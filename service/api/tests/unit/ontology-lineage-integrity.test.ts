import { createHash } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { canonicalJsonString } from '../../../registry/application/services/canonical-json.js';
import { canonicalizeOntologyDocument } from '../../../registry/application/services/ontology-projection.js';
import {
  parseOntologyDocument,
  type OntologyDocument,
} from '../../../registry/application/services/ontology-validator.js';
import type {
  CreateOntologyPackageInput,
  OntologyPackageFormat,
  RegistryOntologyPackageDetails,
} from '../../../registry/application/ports/registry-service.js';
import type {
  GraphEdge,
  GraphNode,
} from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';

const AUTHOR = 'ontology-curator';
const LINEAGE_EDGE = 'sg:supersedesOntologyVersion';
const ONTOLOGY_PACKAGE_VERSION = 'ONTOLOGY_PACKAGE_VERSION';

type OntologyFormat = 'legacy-json-v1' | 'owl-turtle';
type TestApp = Awaited<ReturnType<typeof buildTestApp>>;
type TestDependencies = TestApp['deps'];

type PredecessorEvidence = {
  version: string;
  artifact_urn: string;
  sha256: string;
};

type PackageFixtureOptions = {
  ontology_version: string;
  ontology_format?: OntologyPackageFormat;
  document?: OntologyDocument;
  predecessor?: PredecessorEvidence;
  artifact_urn?: string;
  record_format?: boolean;
  record_canonical_digest?: boolean;
  canonical_digest_override?: string;
  created_by?: string;
  created_at?: string;
};

type ExpectedCas = {
  envelope: string;
  envelope_sha256: string;
  canonical_rdf_sha256: string;
};

const cleanupTasks: Array<() => Promise<void>> = [];

afterEach(async () => {
  for (const cleanup of cleanupTasks.splice(0).reverse()) {
    await cleanup();
  }
});

function legacyOntology(
  concept = 'analyze',
  kind: 'registry_shape' | 'skill_area' = 'skill_area',
): OntologyDocument {
  return { kind, concepts: [{ id: concept }], disjoint: [] };
}

const LEGACY_ONTOLOGY = legacyOntology();

function sha256(bytes: Uint8Array | string) {
  return createHash('sha256').update(bytes).digest('hex');
}

function artifactUrn(contentSha256: string) {
  return `urn:sg:artifact:sha256:${contentSha256}`;
}

async function buildTestApp() {
  const objectsDir = await mkdtemp(join(tmpdir(), 'signet-ontology-lineage-integrity-'));
  cleanupTasks.push(() => rm(objectsDir, { recursive: true, force: true }));
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
    REGISTRY_ARTIFACT_BACKEND: 'fs',
    REGISTRY_OBJECTS_DIR: objectsDir,
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Ontology Lineage Integrity Writer' });
  return { app: buildApp(deps), token, deps, objectsDir };
}

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

function owlOntology(concept = 'analyze') {
  return `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .

<urn:sg:ontology> a owl:Ontology .
<urn:sg:concept:${concept}> a owl:Class .
`;
}

function packageInput(
  ontologyVersion: string,
  format: OntologyFormat = 'legacy-json-v1',
  options: {
    predecessor?: string;
    kind?: 'registry_shape' | 'skill_area';
    concept?: string;
    author?: string;
    description?: string;
  } = {},
): CreateOntologyPackageInput {
  const kind = options.kind ?? 'skill_area';
  const concept = options.concept ?? 'analyze';
  return {
    ontology_version: ontologyVersion,
    author: options.author ?? AUTHOR,
    ...(options.predecessor !== undefined
      ? { supersedes_ontology_version: options.predecessor }
      : {}),
    ...(options.description !== undefined ? { description: options.description } : {}),
    ...(format === 'owl-turtle'
      ? {
          ontology_format: 'owl-turtle' as const,
          ontology_kind: kind,
          ontology: owlOntology(concept),
        }
      : { ontology: legacyOntology(concept, kind) }),
  };
}

async function postPackage(app: TestApp['app'], token: string, input: unknown) {
  return await app.request('/v1/ontology-packages', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify(input),
  });
}

async function createPackage(
  app: TestApp['app'],
  token: string,
  input: CreateOntologyPackageInput,
): Promise<RegistryOntologyPackageDetails> {
  const response = await postPackage(app, token, input);
  expect(response.status).toBe(201);
  const body = (await response.json()) as {
    created: boolean;
    ontology_package: RegistryOntologyPackageDetails;
  };
  expect(body.created).toBe(true);
  return body.ontology_package;
}

async function replayPackage(
  app: TestApp['app'],
  token: string,
  input: CreateOntologyPackageInput,
): Promise<RegistryOntologyPackageDetails> {
  const response = await postPackage(app, token, input);
  expect(response.status).toBe(200);
  const body = (await response.json()) as {
    created: boolean;
    ontology_package: RegistryOntologyPackageDetails;
  };
  expect(body.created).toBe(false);
  return body.ontology_package;
}

async function getPackage(app: TestApp['app'], ontologyVersion: string) {
  const response = await app.request(
    `/v1/ontology-packages/${encodeURIComponent(ontologyVersion)}`,
  );
  expect(response.status).toBe(200);
  return (await response.json()) as RegistryOntologyPackageDetails;
}

async function listPackages(app: TestApp['app']) {
  const response = await app.request('/v1/ontology-packages');
  expect(response.status).toBe(200);
  const body = (await response.json()) as {
    ontology_packages: RegistryOntologyPackageDetails[];
  };
  return body.ontology_packages;
}

async function readCasBytes(deps: TestDependencies, contentSha256: string) {
  const stored = await deps.registryCas.getBySha256(contentSha256);
  expect(stored).not.toBeNull();
  expect(stored?.digest_verified).toBe(true);
  expect(stored?.computed_sha256).toBe(contentSha256);
  return Buffer.from(stored!.bytes);
}

async function removeCasBytes(objectsDir: string, contentSha256: string) {
  await rm(join(objectsDir, contentSha256.slice(0, 2), contentSha256), { force: true });
}

async function expectedLegacyCas(
  ontologyVersion: string,
  ontology: OntologyDocument = LEGACY_ONTOLOGY,
  predecessor?: string,
): Promise<ExpectedCas> {
  const envelope = canonicalJsonString({
    ontology_version: ontologyVersion,
    ...(predecessor !== undefined ? { supersedes_ontology_version: predecessor } : {}),
    ontology,
  });
  const bytes = Buffer.from(envelope, 'utf8');
  const canonical = await canonicalizeOntologyDocument(ontology);
  return {
    envelope,
    envelope_sha256: sha256(bytes),
    canonical_rdf_sha256: canonical.sha256,
  };
}

// Claim URNs are internal. Discover claims by their entity type and public
// ontology_version property, never by assuming a claim URN encoding.
async function packageClaims(deps: TestDependencies, ontologyVersion: string) {
  const nodes = await deps.graph.listNodesByType(ONTOLOGY_PACKAGE_VERSION);
  return nodes.filter((node) => node.properties['ontology_version'] === ontologyVersion);
}

async function packageArtifactNodes(deps: TestDependencies, ontologyVersion: string) {
  const nodes = await deps.graph.listNodesByType('ARTIFACT');
  return nodes.filter(
    (node) =>
      node.properties['governance_role'] === 'ontology_package' &&
      node.properties['ontology_version'] === ontologyVersion,
  );
}

async function allLineageEdges(deps: TestDependencies) {
  const nodes = await deps.graph.listNodesByType('ARTIFACT');
  const edges = await Promise.all(
    nodes.map((node) => deps.graph.listEdgesFrom(node.urn, LINEAGE_EDGE)),
  );
  return edges.flat().map(({ from_urn, to_urn }): [string, string] => [from_urn, to_urn]);
}

async function captureOntologyGraph(deps: TestDependencies) {
  const artifactNodes = await deps.graph.listNodesByType('ARTIFACT');
  const claimNodes = await deps.graph.listNodesByType(ONTOLOGY_PACKAGE_VERSION);
  const lineageEdges = (
    await Promise.all(artifactNodes.map((node) => deps.graph.listEdgesFrom(node.urn, LINEAGE_EDGE)))
  ).flat();
  const byUrn = (left: GraphNode, right: GraphNode) => left.urn.localeCompare(right.urn);
  const byEndpoints = (left: GraphEdge, right: GraphEdge) =>
    `${left.from_urn}\u0000${left.to_urn}`.localeCompare(`${right.from_urn}\u0000${right.to_urn}`);
  return {
    artifact_nodes: [...artifactNodes].sort(byUrn),
    claim_nodes: [...claimNodes].sort(byUrn),
    lineage_edges: [...lineageEdges].sort(byEndpoints),
  };
}

async function expectOnlyLineage(deps: TestDependencies, expected: Array<[string, string]>) {
  const edges = await allLineageEdges(deps);
  const serialize = (pairs: Array<[string, string]>) =>
    pairs.map(([from, to]) => `${from} -> ${to}`).sort();
  expect(serialize(edges)).toEqual(serialize(expected));
  for (const [from, to] of expected) {
    expect(await deps.graph.listEdgesTo(to, LINEAGE_EDGE)).toEqual([
      expect.objectContaining({ from_urn: from, to_urn: to, predicate: LINEAGE_EDGE }),
    ]);
  }
}

async function expectPackageAbsent(deps: TestDependencies, ontologyVersion: string) {
  expect(await packageClaims(deps, ontologyVersion)).toHaveLength(0);
  expect(await packageArtifactNodes(deps, ontologyVersion)).toHaveLength(0);
  expect(
    await deps.registryCore.getOntologyPackage({ ontology_version: ontologyVersion }),
  ).toBeNull();
}

function withoutLineage(details: RegistryOntologyPackageDetails) {
  const {
    supersedes_ontology_version: _predecessor,
    superseded_by_ontology_versions: _successors,
    ...immutable
  } = details;
  return immutable;
}

async function withUnverifiedCas(
  deps: TestDependencies,
  contentSha256: string,
  operation: () => Promise<void>,
) {
  const originalGetBySha256 = deps.registryCas.getBySha256;
  try {
    deps.registryCas.getBySha256 = async (requestedSha256: string) => {
      const stored = await originalGetBySha256.call(deps.registryCas, requestedSha256);
      if (requestedSha256 !== contentSha256 || !stored) return stored;
      return {
        ...stored,
        digest_verified: false,
        computed_sha256: 'corrupt',
      };
    };
    await operation();
  } finally {
    deps.registryCas.getBySha256 = originalGetBySha256;
  }
}

async function fixturePackage(deps: TestDependencies, options: PackageFixtureOptions) {
  const format = options.ontology_format ?? 'legacy-json-v1';
  const document = options.document ?? LEGACY_ONTOLOGY;
  const predecessor = options.predecessor;
  const envelopeObject: Record<string, unknown> = {
    ontology_version: options.ontology_version,
    ...(predecessor ? { supersedes_ontology_version: predecessor.version } : {}),
    ontology: format === 'owl-turtle' ? owlOntology(document.concepts[0]?.id) : document,
    ...(format === 'owl-turtle'
      ? { ontology_format: 'owl-turtle', ontology_kind: document.kind }
      : {}),
  };
  const envelope = canonicalJsonString(envelopeObject);
  const bytes = Buffer.from(envelope, 'utf8');
  const contentSha256 = sha256(bytes);
  const canonical = await canonicalizeOntologyDocument(document);
  const urn = options.artifact_urn ?? artifactUrn(contentSha256);
  const recordedCanonicalSha256 = options.canonical_digest_override ?? canonical.sha256;

  await deps.registryCas.put({ bytes, media_type: 'application/json' });
  await deps.registryCas.put({
    bytes: Buffer.from(canonical.nquads, 'utf8'),
    media_type: 'application/n-quads',
  });
  const node: GraphNode = {
    urn,
    entity_type: 'ARTIFACT',
    properties: {
      sha256: contentSha256,
      size_bytes: bytes.byteLength,
      media_type: 'application/json',
      governance_role: 'ontology_package',
      ontology_version: options.ontology_version,
      ontology_kind: document.kind,
      ...(options.record_format === false ? {} : { ontology_format: format }),
      ...(options.record_canonical_digest === false
        ? {}
        : { canonical_rdf_sha256: recordedCanonicalSha256 }),
      created_by: options.created_by ?? AUTHOR,
      created_at: options.created_at ?? '2026-01-01T00:00:00.000Z',
      ...(predecessor
        ? {
            supersedes_ontology_version: predecessor.version,
            supersedes_ontology_artifact_urn: predecessor.artifact_urn,
            supersedes_ontology_sha256: predecessor.sha256,
          }
        : {}),
    },
  };
  await deps.graph.upsertNode(node);
  if (predecessor) {
    await deps.graph.upsertEdge({
      from_urn: urn,
      to_urn: predecessor.artifact_urn,
      predicate: LINEAGE_EDGE,
      properties: {
        supersedes_ontology_version: predecessor.version,
        supersedes_ontology_sha256: predecessor.sha256,
      },
    });
  }
  return {
    ontology_version: options.ontology_version,
    artifact_urn: urn,
    sha256: contentSha256,
    canonical_rdf_sha256: canonical.sha256,
    envelope,
    envelope_bytes: bytes,
    node,
  };
}

async function expectRejectedWithoutMutation(
  testApp: Pick<TestApp, 'app' | 'token' | 'deps'>,
  input: CreateOntologyPackageInput,
  expectedCas: ExpectedCas,
) {
  const { app, token, deps } = testApp;
  const before = await captureOntologyGraph(deps);
  const response = await postPackage(app, token, input);
  expect(response.status).toBe(400);
  await expect(response.json()).resolves.toMatchObject({
    error: { code: 'ONTOLOGY_PACKAGE_INVALID' },
  });
  expect(await captureOntologyGraph(deps)).toEqual(before);
  await expectPackageAbsent(deps, input.ontology_version);
  expect(await deps.registryCas.getBySha256(expectedCas.envelope_sha256)).toBeNull();
  expect(await deps.registryCas.getBySha256(expectedCas.canonical_rdf_sha256)).toBeNull();
}

describe('ontology package immutable lineage integrity', () => {
  it('omits an unverified successor envelope from predecessor and list reads', async () => {
    const { app, token, deps } = await buildTestApp();
    const predecessor = await createPackage(app, token, packageInput('cas/successor-a'));
    const successor = await createPackage(
      app,
      token,
      packageInput('cas/successor-b', 'legacy-json-v1', { predecessor: predecessor.ontology_version }),
    );
    expect(successor.supersedes_ontology_version).toBe(predecessor.ontology_version);

    await withUnverifiedCas(deps, successor.sha256, async () => {
      const gotSuccessor = await getPackage(app, successor.ontology_version);
      const gotPredecessor = await getPackage(app, predecessor.ontology_version);
      expect(gotSuccessor).not.toHaveProperty('supersedes_ontology_version');
      expect(gotSuccessor.superseded_by_ontology_versions).toEqual([]);
      expect(withoutLineage(gotSuccessor)).toEqual(withoutLineage(successor));
      expect(gotPredecessor.superseded_by_ontology_versions).toEqual([]);

      const listed = await listPackages(app);
      expect(listed.find((item) => item.ontology_version === successor.ontology_version)).toEqual(
        gotSuccessor,
      );
      expect(listed.find((item) => item.ontology_version === predecessor.ontology_version)).toEqual(
        gotPredecessor,
      );
    });

    expect((await getPackage(app, successor.ontology_version)).supersedes_ontology_version).toBe(
      predecessor.ontology_version,
    );
  });

  it('omits predecessor evidence when the predecessor CAS envelope is unverified', async () => {
    const { app, token, deps } = await buildTestApp();
    const predecessor = await createPackage(app, token, packageInput('cas/predecessor-a'));
    const successor = await createPackage(
      app,
      token,
      packageInput('cas/predecessor-b', 'legacy-json-v1', { predecessor: predecessor.ontology_version }),
    );

    await withUnverifiedCas(deps, predecessor.sha256, async () => {
      const gotSuccessor = await getPackage(app, successor.ontology_version);
      expect(gotSuccessor).not.toHaveProperty('supersedes_ontology_version');
      expect(gotSuccessor.superseded_by_ontology_versions).toEqual([]);
      expect(withoutLineage(gotSuccessor)).toEqual(withoutLineage(successor));
      expect(
        (await listPackages(app)).find((item) => item.ontology_version === successor.ontology_version),
      ).toEqual(gotSuccessor);
    });
  });

  it('does not project a forged incoming edge as a successor relationship', async () => {
    const { app, token, deps } = await buildTestApp();
    const predecessor = await createPackage(app, token, packageInput('forged/a'));
    const ordinary = await createPackage(app, token, packageInput('forged/b'));
    await deps.graph.upsertEdge({
      from_urn: ordinary.artifact_urn,
      to_urn: predecessor.artifact_urn,
      predicate: LINEAGE_EDGE,
      properties: {
        supersedes_ontology_version: predecessor.ontology_version,
        supersedes_ontology_sha256: predecessor.sha256,
      },
    });

    const gotPredecessor = await getPackage(app, predecessor.ontology_version);
    expect(gotPredecessor.superseded_by_ontology_versions).toEqual([]);
    expect((await getPackage(app, ordinary.ontology_version)).superseded_by_ontology_versions).toEqual(
      [],
    );
    const listed = await listPackages(app);
    expect(listed.find((item) => item.ontology_version === predecessor.ontology_version)).toEqual(
      gotPredecessor,
    );
    expect(listed.find((item) => item.ontology_version === ordinary.ontology_version)).toEqual(
      await getPackage(app, ordinary.ontology_version),
    );
  });

  it('omits both directions of a real relationship when edge metadata is corrupt, then repairs it', async () => {
    const { app, token, deps } = await buildTestApp();
    const predecessor = await createPackage(app, token, packageInput('edge/a'));
    const successor = await createPackage(
      app,
      token,
      packageInput('edge/b', 'legacy-json-v1', { predecessor: predecessor.ontology_version }),
    );
    const [savedEdge] = await deps.graph.listEdgesFrom(successor.artifact_urn, LINEAGE_EDGE);
    expect(savedEdge).toBeDefined();

    try {
      await deps.graph.upsertEdge({
        ...savedEdge!,
        properties: {
          ...savedEdge!.properties,
          supersedes_ontology_sha256: 'f'.repeat(64),
        },
      });
      const gotSuccessor = await getPackage(app, successor.ontology_version);
      const gotPredecessor = await getPackage(app, predecessor.ontology_version);
      expect(gotSuccessor).not.toHaveProperty('supersedes_ontology_version');
      expect(gotPredecessor.superseded_by_ontology_versions).toEqual([]);
      const listed = await listPackages(app);
      expect(listed.find((item) => item.ontology_version === successor.ontology_version)).toEqual(
        gotSuccessor,
      );
      expect(listed.find((item) => item.ontology_version === predecessor.ontology_version)).toEqual(
        gotPredecessor,
      );
    } finally {
      await deps.graph.upsertEdge(savedEdge!);
    }

    expect((await getPackage(app, successor.ontology_version)).supersedes_ontology_version).toBe(
      predecessor.ontology_version,
    );
    expect(
      (await getPackage(app, predecessor.ontology_version)).superseded_by_ontology_versions,
    ).toEqual([successor.ontology_version]);
  });

  it('rejects a predecessor whose artifact URN disagrees with its content digest with zero mutation', async () => {
    const { app, token, deps } = await buildTestApp();
    const predecessorVersion = 'identity-invalid/predecessor';
    const invalidContentUrn = artifactUrn('e'.repeat(64));
    const predecessor = await fixturePackage(deps, {
      ontology_version: predecessorVersion,
      document: legacyOntology('identity-invalid-middle'),
      artifact_urn: invalidContentUrn,
    });
    expect(predecessor.artifact_urn).toMatch(/^urn:sg:artifact:sha256:[0-9a-f]{64}$/);
    expect(predecessor.artifact_urn).not.toBe(artifactUrn(predecessor.sha256));

    const input = packageInput('identity-invalid/successor', 'legacy-json-v1', {
      predecessor: predecessorVersion,
      concept: 'identity-invalid-rejected',
    });
    const expectedCas = await expectedLegacyCas(
      input.ontology_version,
      parseOntologyDocument(input.ontology),
      predecessorVersion,
    );
    await expectRejectedWithoutMutation({ app, token, deps }, input, expectedCas);
  });

  it('reads and exact-replays a genuine pre-OWL fixture without rewriting its historical identity', async () => {
    const { app, token, deps } = await buildTestApp();
    const predecessorVersion = 'pre-owl/predecessor';
    const author = 'historical-curator';
    const document = legacyOntology('pre-owl-historical');
    const predecessor = await fixturePackage(deps, {
      ontology_version: predecessorVersion,
      document,
      record_format: false,
      record_canonical_digest: false,
      created_by: author,
    });
    const originalNode = await deps.graph.getNode(predecessor.artifact_urn);
    expect(originalNode?.properties).not.toHaveProperty('ontology_format');
    expect(originalNode?.properties).not.toHaveProperty('canonical_rdf_sha256');

    const historical = await getPackage(app, predecessorVersion);
    expect(historical.ontology_format).toBe('legacy-json-v1');
    expect(historical).not.toHaveProperty('supersedes_ontology_version');
    expect(historical.canonical_rdf_sha256).toBe(predecessor.canonical_rdf_sha256);
    expect(historical.superseded_by_ontology_versions).toEqual([]);

    const successor = await createPackage(
      app,
      token,
      packageInput('pre-owl/successor', 'legacy-json-v1', {
        predecessor: predecessorVersion,
        concept: 'pre-owl-replacement',
      }),
    );
    const withSuccessor = await getPackage(app, predecessorVersion);
    expect(withSuccessor).toEqual({
      ...historical,
      superseded_by_ontology_versions: [successor.ontology_version],
    });

    const migrated = await replayPackage(app, token, {
      ontology_version: predecessorVersion,
      author,
      ontology: document,
    });
    expect(migrated).toEqual(withSuccessor);
    expect(migrated.artifact_urn).toBe(predecessor.artifact_urn);
    expect(migrated.created_by).toBe(author);
    expect(migrated.created_at).toBe(historical.created_at);
    expect(await readCasBytes(deps, migrated.sha256)).toEqual(predecessor.envelope_bytes);
    expect(await packageClaims(deps, predecessorVersion)).toHaveLength(1);
    expect(await packageArtifactNodes(deps, predecessorVersion)).toHaveLength(1);
    expect(
      (await listPackages(app)).find((item) => item.ontology_version === predecessorVersion),
    ).toEqual(migrated);
    await expectOnlyLineage(deps, [[successor.artifact_urn, predecessor.artifact_urn]]);
  });

  it('rejects a transitive authored-OWL downgrade before allocating any successor state', async () => {
    const { app, token, deps } = await buildTestApp();
    const ancestor = await fixturePackage(deps, {
      ontology_version: 'transitive-owl/a',
      ontology_format: 'owl-turtle',
      document: legacyOntology('transitive-owl-ancestor'),
      // The semantic-digest mirror is deliberately corrupt; verified envelope
      // traversal must still enforce the authored-OWL ancestor boundary.
      canonical_digest_override: '0'.repeat(64),
    });
    const middleVersion = 'transitive-owl/b';
    const middle = await fixturePackage(deps, {
      ontology_version: middleVersion,
      ontology_format: 'legacy-json-v1',
      document: legacyOntology('transitive-owl-middle'),
      predecessor: {
        version: ancestor.ontology_version,
        artifact_urn: ancestor.artifact_urn,
        sha256: ancestor.sha256,
      },
    });
    const input = packageInput('transitive-owl/c', 'legacy-json-v1', {
      predecessor: middleVersion,
      concept: 'transitive-owl-rejected',
    });
    const expectedCas = await expectedLegacyCas(
      input.ontology_version,
      parseOntologyDocument(input.ontology),
      middleVersion,
    );

    await expectRejectedWithoutMutation({ app, token, deps }, input, expectedCas);
    expect(middle.artifact_urn).toBe(artifactUrn(middle.sha256));
  });

  it.each(['cycle', 'missing-ancestor', 'ancestor-kind'] as const)(
    'rejects a corrupt %s chain before allocating the successor',
    async (corruption) => {
      const { app, token, deps } = await buildTestApp();
      const aVersion = `${corruption}/a`;
      const bVersion = `${corruption}/b`;
      let chainEntry = bVersion;

      if (corruption === 'cycle') {
        const plannedB = await expectedLegacyCas(
          bVersion,
          legacyOntology(`${corruption}-b`),
          aVersion,
        );
        const a = await fixturePackage(deps, {
          ontology_version: aVersion,
          document: legacyOntology(`${corruption}-a`),
          predecessor: {
            version: bVersion,
            artifact_urn: artifactUrn(plannedB.envelope_sha256),
            sha256: plannedB.envelope_sha256,
          },
        });
        await fixturePackage(deps, {
          ontology_version: bVersion,
          document: legacyOntology(`${corruption}-b`),
          predecessor: {
            version: aVersion,
            artifact_urn: a.artifact_urn,
            sha256: a.sha256,
          },
        });
        chainEntry = aVersion;
      } else if (corruption === 'missing-ancestor') {
        await fixturePackage(deps, {
          ontology_version: bVersion,
          document: legacyOntology(`${corruption}-b`),
          predecessor: {
            version: `${corruption}/missing`,
            artifact_urn: artifactUrn('f'.repeat(64)),
            sha256: 'f'.repeat(64),
          },
        });
      } else {
        const a = await fixturePackage(deps, {
          ontology_version: aVersion,
          document: legacyOntology(`${corruption}-a`, 'registry_shape'),
        });
        await fixturePackage(deps, {
          ontology_version: bVersion,
          document: legacyOntology(`${corruption}-b`),
          predecessor: {
            version: aVersion,
            artifact_urn: a.artifact_urn,
            sha256: a.sha256,
          },
        });
      }

      const input = packageInput(`${corruption}/rejected-c`, 'legacy-json-v1', {
        predecessor: chainEntry,
        concept: `${corruption}-rejected`,
      });
      const expectedCas = await expectedLegacyCas(
        input.ontology_version,
        parseOntologyDocument(input.ontology),
        chainEntry,
      );
      await expectRejectedWithoutMutation({ app, token, deps }, input, expectedCas);
    },
  );

  it('recovers an exact replay after materialization fails once following claim allocation', async () => {
    const { app, token, deps } = await buildTestApp();
    const predecessor = await createPackage(app, token, packageInput('crash-node/a'));
    const input = packageInput('crash-node/b', 'legacy-json-v1', {
      predecessor: predecessor.ontology_version,
      concept: 'crash-node-successor',
    });
    const expectedCas = await expectedLegacyCas(
      input.ontology_version,
      parseOntologyDocument(input.ontology),
      predecessor.ontology_version,
    );
    const originalUpsertNode = deps.graph.upsertNode;
    let injected = false;
    try {
      deps.graph.upsertNode = async (node: GraphNode) => {
        if (
          !injected &&
          node.entity_type === 'ARTIFACT' &&
          node.properties['governance_role'] === 'ontology_package' &&
          node.properties['ontology_version'] === input.ontology_version
        ) {
          injected = true;
          throw new Error('injected ontology artifact materialization failure');
        }
        await originalUpsertNode.call(deps.graph, node);
      };
      const failed = await postPackage(app, token, input);
      expect(injected).toBe(true);
      expect(failed.status).toBe(500);
      await expect(failed.json()).resolves.toMatchObject({ error: { code: 'INTERNAL_ERROR' } });
    } finally {
      deps.graph.upsertNode = originalUpsertNode;
    }

    expect(await packageClaims(deps, input.ontology_version)).toHaveLength(1);
    expect(await packageArtifactNodes(deps, input.ontology_version)).toHaveLength(0);
    await expect(allLineageEdges(deps)).resolves.toHaveLength(0);
    expect(
      await deps.registryCore.getOntologyPackage({ ontology_version: input.ontology_version }),
    ).toBeNull();
    expect((await app.request(`/v1/ontology-packages/${input.ontology_version}`)).status).toBe(404);
    expect(
      (await listPackages(app)).some((item) => item.ontology_version === input.ontology_version),
    ).toBe(false);
    expect(
      await readCasBytes(deps, expectedCas.envelope_sha256),
    ).toEqual(Buffer.from(expectedCas.envelope, 'utf8'));

    const repaired = await replayPackage(app, token, input);
    expect(repaired.supersedes_ontology_version).toBe(predecessor.ontology_version);
    expect(await packageClaims(deps, input.ontology_version)).toHaveLength(1);
    expect(await packageArtifactNodes(deps, input.ontology_version)).toHaveLength(1);
    await expectOnlyLineage(deps, [[repaired.artifact_urn, predecessor.artifact_urn]]);
    expect(await getPackage(app, input.ontology_version)).toEqual(repaired);
  });

  it('hides lineage until an exact replay repairs a one-time edge materialization failure', async () => {
    const { app, token, deps } = await buildTestApp();
    const predecessor = await createPackage(app, token, packageInput('crash-edge/a'));
    const input = packageInput('crash-edge/b', 'legacy-json-v1', {
      predecessor: predecessor.ontology_version,
      concept: 'crash-edge-successor',
    });
    const originalUpsertEdge = deps.graph.upsertEdge;
    let injected = false;
    try {
      deps.graph.upsertEdge = async (edge: GraphEdge) => {
        if (!injected && edge.predicate === LINEAGE_EDGE) {
          injected = true;
          throw new Error('injected ontology lineage edge failure');
        }
        await originalUpsertEdge.call(deps.graph, edge);
      };
      const failed = await postPackage(app, token, input);
      expect(injected).toBe(true);
      expect(failed.status).toBe(500);
      await expect(failed.json()).resolves.toMatchObject({ error: { code: 'INTERNAL_ERROR' } });
    } finally {
      deps.graph.upsertEdge = originalUpsertEdge;
    }

    const beforeRepair = await getPackage(app, input.ontology_version);
    expect(beforeRepair).not.toHaveProperty('supersedes_ontology_version');
    expect(beforeRepair.superseded_by_ontology_versions).toEqual([]);
    expect(
      (await getPackage(app, predecessor.ontology_version)).superseded_by_ontology_versions,
    ).toEqual([]);
    expect(
      (await listPackages(app)).find((item) => item.ontology_version === input.ontology_version),
    ).toEqual(beforeRepair);
    expect(await packageClaims(deps, input.ontology_version)).toHaveLength(1);
    expect(await packageArtifactNodes(deps, input.ontology_version)).toHaveLength(1);
    expect(await allLineageEdges(deps)).toEqual([]);

    const repaired = await replayPackage(app, token, input);
    expect(repaired.supersedes_ontology_version).toBe(predecessor.ontology_version);
    expect(await packageClaims(deps, input.ontology_version)).toHaveLength(1);
    expect(await packageArtifactNodes(deps, input.ontology_version)).toHaveLength(1);
    await expectOnlyLineage(deps, [[repaired.artifact_urn, predecessor.artifact_urn]]);
    expect(await getPackage(app, input.ontology_version)).toEqual(repaired);
  });

  it('repairs a missing claimed envelope on exact replay without changing lineage', async () => {
    const { app, token, deps, objectsDir } = await buildTestApp();
    const predecessor = await createPackage(app, token, packageInput('missing-cas-claimed/a'));
    const input = packageInput('missing-cas-claimed/b', 'legacy-json-v1', {
      predecessor: predecessor.ontology_version,
      concept: 'missing-cas-claimed-successor',
    });
    const successor = await createPackage(app, token, input);
    await removeCasBytes(objectsDir, successor.sha256);
    expect(await deps.registryCas.getBySha256(successor.sha256)).toBeNull();

    const repaired = await replayPackage(app, token, input);
    expect(repaired).toEqual(successor);
    const expected = await expectedLegacyCas(
      input.ontology_version,
      parseOntologyDocument(input.ontology),
      predecessor.ontology_version,
    );
    expect(await readCasBytes(deps, repaired.sha256)).toEqual(Buffer.from(expected.envelope, 'utf8'));
    await expectOnlyLineage(deps, [[repaired.artifact_urn, predecessor.artifact_urn]]);
  });

  it('repairs a missing unclaimed legacy envelope while migrating its version claim', async () => {
    const { app, token, deps, objectsDir } = await buildTestApp();
    const ontologyVersion = 'missing-cas-unclaimed/a';
    const document = legacyOntology('missing-cas-unclaimed');
    const fixture = await fixturePackage(deps, {
      ontology_version: ontologyVersion,
      document,
      created_by: 'historical-curator',
    });
    await removeCasBytes(objectsDir, fixture.sha256);
    expect(await deps.registryCas.getBySha256(fixture.sha256)).toBeNull();

    const migrated = await replayPackage(app, token, {
      ontology_version: ontologyVersion,
      author: 'ignored-author',
      ontology: document,
    });
    expect(migrated.artifact_urn).toBe(fixture.artifact_urn);
    expect(migrated.created_by).toBe('historical-curator');
    expect(migrated.superseded_by_ontology_versions).toEqual([]);
    expect(await readCasBytes(deps, fixture.sha256)).toEqual(fixture.envelope_bytes);
    expect(await packageClaims(deps, ontologyVersion)).toHaveLength(1);
    expect(await packageArtifactNodes(deps, ontologyVersion)).toHaveLength(1);
  });

  it('does not write CAS for a concurrent conflicting version-allocation loser', async () => {
    const { token, deps } = await buildTestApp();
    const predecessor = await createPackage(
      // The HTTP surface is the public behavior; allocation is exercised through
      // the same core instance used by the route wrapper.
      buildApp(deps),
      token,
      packageInput('concurrent-cas/a'),
    );
    const left = packageInput('concurrent-cas/b', 'legacy-json-v1', {
      predecessor: predecessor.ontology_version,
      concept: 'concurrent-cas-left',
    });
    const right = packageInput('concurrent-cas/b', 'legacy-json-v1', {
      predecessor: predecessor.ontology_version,
      concept: 'concurrent-cas-right',
    });
    const originalInsert = deps.graph.insertNodeIfAbsent;
    const originalPut = deps.registryCas.put;
    const writes: string[] = [];
    let arrivals = 0;
    let release!: () => void;
    const bothAtAllocation = new Promise<void>((resolve) => { release = resolve; });
    const allocationTimeout = setTimeout(release, 2_000);
    try {
      deps.graph.insertNodeIfAbsent = async (node) => {
        if (node.entity_type === ONTOLOGY_PACKAGE_VERSION && node.properties['ontology_version'] === left.ontology_version) {
          arrivals += 1;
          if (arrivals === 2) release();
          await bothAtAllocation;
        }
        return await originalInsert.call(deps.graph, node);
      };
      deps.registryCas.put = async (input) => {
        writes.push(sha256(input.bytes));
        return await originalPut.call(deps.registryCas, input);
      };
      const results = await Promise.allSettled([
        deps.registryCore.createOntologyPackage(left),
        deps.registryCore.createOntologyPackage(right),
      ]);
      const fulfilled = results.filter(
        (result): result is PromiseFulfilledResult<Awaited<ReturnType<typeof deps.registryCore.createOntologyPackage>>> =>
          result.status === 'fulfilled',
      );
      const rejected = results.filter((result) => result.status === 'rejected');
      expect(fulfilled).toHaveLength(1);
      expect(rejected).toHaveLength(1);
      expect(rejected[0]).toMatchObject({ reason: { code: 'ONTOLOGY_PACKAGE_CONFLICT' } });
      const winner = fulfilled[0]!.value;
      expect(winner.created).toBe(true);
      expect(writes.sort()).toEqual([winner.value.sha256, winner.value.canonical_rdf_sha256].sort());
      expect(arrivals).toBe(2);
    } finally {
      clearTimeout(allocationTimeout);
      release();
      deps.graph.insertNodeIfAbsent = originalInsert;
      deps.registryCas.put = originalPut;
    }
  });

  it('persists claims, envelopes, and immediate lineage through the JSON-file backend', async () => {
    const root = await mkdtemp(join(tmpdir(), 'signet-ontology-lineage-json-'));
    cleanupTasks.push(() => rm(root, { recursive: true, force: true }));
    const environment = () => loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
      REGISTRY_GRAPH_BACKEND: 'json_file',
      REGISTRY_GRAPH_STATE_FILE: join(root, 'graph', 'state.json'),
      REGISTRY_ARTIFACT_BACKEND: 'fs',
      REGISTRY_OBJECTS_DIR: join(root, 'objects'),
      TIME_AWARE_GRAPH_BACKEND: 'memory',
    });
    const first = buildAppDependencies(environment());
    await first.ready();
    const predecessorInput = packageInput('persisted/a');
    const predecessor = await first.registryCore.createOntologyPackage(predecessorInput);
    const successorInput = packageInput('persisted/b', 'legacy-json-v1', {
      predecessor: predecessorInput.ontology_version,
    });
    const successor = await first.registryCore.createOntologyPackage(successorInput);
    expect(successor.created).toBe(true);

    const reloaded = buildAppDependencies(environment());
    await reloaded.ready();
    const expectedPredecessor = {
      ...predecessor.value,
      superseded_by_ontology_versions: [successorInput.ontology_version],
    };
    expect(await reloaded.registryCore.getOntologyPackage({ ontology_version: predecessorInput.ontology_version }))
      .toEqual(expectedPredecessor);
    expect(await reloaded.registryCore.getOntologyPackage({ ontology_version: successorInput.ontology_version }))
      .toEqual(successor.value);
    expect((await reloaded.registryCore.listOntologyPackages()).ontology_packages)
      .toEqual([expectedPredecessor, successor.value]);
    const replay = await reloaded.registryCore.createOntologyPackage({
      ...successorInput,
      author: 'ignored-replay-author',
      description: 'ignored replay metadata',
    });
    expect(replay.created).toBe(false);
    expect(replay.value).toEqual(successor.value);
    expect(await reloaded.graph.listNodesByType(ONTOLOGY_PACKAGE_VERSION)).toHaveLength(2);
  });

  it.each(['edge', 'artifact'] as const)(
    'rejects an exact replay with corrupt %s evidence before any CAS mutation',
    async (corruption) => {
      const { app, token, deps } = await buildTestApp();
      const predecessor = await createPackage(app, token, packageInput(`preflight-${corruption}/a`));
      const successor = await createPackage(
        app,
        token,
        packageInput(`preflight-${corruption}/b`, 'legacy-json-v1', {
          predecessor: predecessor.ontology_version,
        }),
      );
      const input = packageInput(successor.ontology_version, 'legacy-json-v1', {
        predecessor: predecessor.ontology_version,
      });
      const [savedEdge] = await deps.graph.listEdgesFrom(successor.artifact_urn, LINEAGE_EDGE);
      const savedNode = await deps.graph.getNode(successor.artifact_urn);
      expect(savedEdge).toBeDefined();
      expect(savedNode).not.toBeNull();

      if (corruption === 'edge') {
        await deps.graph.upsertEdge({
          ...savedEdge!,
          properties: {
            ...savedEdge!.properties,
            supersedes_ontology_sha256: 'f'.repeat(64),
          },
        });
      } else {
        await deps.graph.upsertNode({
          ...savedNode!,
          properties: {
            ...savedNode!.properties,
            supersedes_ontology_artifact_urn: artifactUrn('f'.repeat(64)),
          },
        });
      }
      const corrupted = await captureOntologyGraph(deps);
      const originalPut = deps.registryCas.put;
      let putCalls = 0;
      try {
        deps.registryCas.put = async (artifact) => {
          putCalls += 1;
          return await originalPut.call(deps.registryCas, artifact);
        };
        const conflict = await postPackage(app, token, input);
        expect(conflict.status).toBe(409);
        await expect(conflict.json()).resolves.toMatchObject({
          error: { code: 'ONTOLOGY_PACKAGE_CONFLICT' },
        });
        expect(putCalls).toBe(0);
        expect(await captureOntologyGraph(deps)).toEqual(corrupted);
      } finally {
        deps.registryCas.put = originalPut;
        if (corruption === 'edge') {
          await deps.graph.upsertEdge(savedEdge!);
        } else {
          await deps.graph.upsertNode(savedNode!);
        }
      }

      expect(await getPackage(app, successor.ontology_version)).toEqual(successor);
      expect(await packageClaims(deps, successor.ontology_version)).toHaveLength(1);
      expect(await packageArtifactNodes(deps, successor.ontology_version)).toHaveLength(1);
      await expectOnlyLineage(deps, [[successor.artifact_urn, predecessor.artifact_urn]]);
    },
  );

  it('leaves graph counts and CAS untouched across normal content and lineage conflicts', async () => {
    const { app, token, deps } = await buildTestApp();
    const predecessor = await createPackage(app, token, packageInput('conflict-cas/a', 'legacy-json-v1', { concept: 'conflict-cas-base' }));
    const alternate = await createPackage(app, token, packageInput('conflict-cas/alternate', 'legacy-json-v1', { concept: 'conflict-cas-alternate' }));
    const existing = await createPackage(
      app,
      token,
      packageInput('conflict-cas/b', 'legacy-json-v1', {
        predecessor: predecessor.ontology_version,
        concept: 'conflict-cas-middle',
      }),
    );
    const before = await captureOntologyGraph(deps);
    const baselineShas = new Set(
      before.artifact_nodes.flatMap((node) =>
        ['sha256', 'canonical_rdf_sha256']
          .map((key) => node.properties[key])
          .filter((value): value is string => typeof value === 'string'),
      ),
    );
    const conflicts = [
      packageInput(existing.ontology_version, 'legacy-json-v1', {
        predecessor: predecessor.ontology_version,
        concept: 'conflict-cas-changed',
      }),
      packageInput(existing.ontology_version, 'legacy-json-v1', {
        concept: 'conflict-cas-middle',
      }),
      packageInput(existing.ontology_version, 'legacy-json-v1', {
        predecessor: alternate.ontology_version,
        concept: 'conflict-cas-middle',
      }),
    ];
    const originalPut = deps.registryCas.put;
    let putCalls = 0;
    try {
      deps.registryCas.put = async (artifact) => {
        putCalls += 1;
        return await originalPut.call(deps.registryCas, artifact);
      };
      for (const conflict of conflicts) {
        const expectedCas = await expectedLegacyCas(
          conflict.ontology_version,
          parseOntologyDocument(conflict.ontology),
          conflict.supersedes_ontology_version,
        );
        const response = await postPackage(app, token, conflict);
        expect(response.status).toBe(409);
        await expect(response.json()).resolves.toMatchObject({
          error: { code: 'ONTOLOGY_PACKAGE_CONFLICT' },
        });
        expect(putCalls).toBe(0);
        expect(await captureOntologyGraph(deps)).toEqual(before);
        expect(await deps.registryCas.getBySha256(expectedCas.envelope_sha256)).toBeNull();
        if (!baselineShas.has(expectedCas.canonical_rdf_sha256)) {
          expect(await deps.registryCas.getBySha256(expectedCas.canonical_rdf_sha256)).toBeNull();
        }
      }
    } finally {
      deps.registryCas.put = originalPut;
    }

    expect(await packageClaims(deps, existing.ontology_version)).toHaveLength(1);
    expect(await packageArtifactNodes(deps, existing.ontology_version)).toHaveLength(1);
    await expectOnlyLineage(deps, [[existing.artifact_urn, predecessor.artifact_urn]]);
  });
});
