import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import type { AppDependencies } from '../../src/app/dependencies.js';
import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { canonicalJsonString } from '../../../registry/application/services/canonical-json.js';
import { canonicalizeOntologyDocument } from '../../../registry/application/services/ontology-projection.js';
import type {
  CreateOntologyPackageInput,
  RegistryOntologyPackageDetails,
} from '../../../registry/application/ports/registry-service.js';

const AUTHOR = 'ontology-curator';
const LINEAGE_EDGE = 'sg:supersedesOntologyVersion';
const LEGACY_ONTOLOGY = {
  kind: 'skill_area' as const,
  concepts: [{ id: 'analyze' }],
  disjoint: [],
};

const FORMATS = ['legacy-json-v1', 'owl-turtle'] as const;

type OntologyFormat = (typeof FORMATS)[number];
type TestApp = Awaited<ReturnType<typeof buildTestApp>>;
type TestDependencies = TestApp['deps'];
type CreateOntologyResult = Awaited<
  ReturnType<AppDependencies['registryCore']['createOntologyPackage']>
>;

// Claim URNs are an internal encoding; discover claims by their entity type and
// public version property only.
const ONTOLOGY_PACKAGE_VERSION = 'ONTOLOGY_PACKAGE_VERSION';

async function buildTestApp() {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Ontology Lineage Writer' });
  return { app: buildApp(deps), token, deps };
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
      : {
          ontology: {
            kind,
            concepts: [{ id: concept }],
            disjoint: [],
          },
        }),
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

async function artifactText(app: TestApp['app'], sha256: string) {
  const response = await app.request(`/v1/artifacts/${sha256}`);
  expect(response.status).toBe(200);
  expect(response.headers.get('x-artifact-digest-verified')).toBe('true');
  return await response.text();
}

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
  const packageNodes = nodes.filter(
    (node) => node.properties['governance_role'] === 'ontology_package',
  );
  const edges = await Promise.all(
    packageNodes.map((node) => deps.graph.listEdgesFrom(node.urn, LINEAGE_EDGE)),
  );
  return edges.flat().map(({ from_urn, to_urn }): [string, string] => [from_urn, to_urn]);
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
  expect(await deps.registryCore.getOntologyPackage({ ontology_version: ontologyVersion })).toBeNull();
}

function withoutDerivedSuccessors(details: RegistryOntologyPackageDetails) {
  const { superseded_by_ontology_versions: _successors, ...immutable } = details;
  return immutable;
}

describe('ontology package lineage over HTTP', () => {
  it.each(FORMATS)('records one predecessor edge for %s packages', async (format) => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('lineage/v1', format));
    expect(v1).not.toHaveProperty('supersedes_ontology_version');
    expect(v1.superseded_by_ontology_versions).toEqual([]);

    const v1ClaimBefore = await packageClaims(deps, v1.ontology_version);
    const v1ArtifactBefore = await deps.graph.getNode(v1.artifact_urn);
    const v1BytesBefore = await artifactText(app, v1.sha256);
    const v1CanonicalBefore = await artifactText(app, v1.canonical_rdf_sha256);

    const v2 = await createPackage(
      app,
      token,
      packageInput('lineage/v2', format, { predecessor: v1.ontology_version }),
    );
    expect(v2.supersedes_ontology_version).toBe('lineage/v1');
    expect(v2.superseded_by_ontology_versions).toEqual([]);

    const v2Envelope = JSON.parse(await artifactText(app, v2.sha256)) as Record<string, unknown>;
    expect(v2Envelope['supersedes_ontology_version']).toBe('lineage/v1');
    expect(await deps.graph.listEdgesFrom(v1.artifact_urn, LINEAGE_EDGE)).toEqual([]);

    const v1After = await getPackage(app, v1.ontology_version);
    expect(v1After.superseded_by_ontology_versions).toEqual(['lineage/v2']);
    expect(withoutDerivedSuccessors(v1After)).toEqual(withoutDerivedSuccessors(v1));
    expect(await packageClaims(deps, v1.ontology_version)).toEqual(v1ClaimBefore);
    expect(await deps.graph.getNode(v1.artifact_urn)).toEqual(v1ArtifactBefore);
    expect(await artifactText(app, v1.sha256)).toBe(v1BytesBefore);
    expect(await artifactText(app, v1.canonical_rdf_sha256)).toBe(v1CanonicalBefore);

    const listed = await listPackages(app);
    expect(listed.find((item) => item.ontology_version === 'lineage/v1')).toEqual(v1After);
    expect(listed.find((item) => item.ontology_version === 'lineage/v2')).toEqual(v2);
    await expectOnlyLineage(deps, [[v2.artifact_urn, v1.artifact_urn]]);
  });

  it('exposes sorted immediate successors and never traverses transitively', async () => {
    const { app, token } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('branch/v1'));
    await createPackage(app, token, packageInput('branch/v2b', 'legacy-json-v1', { predecessor: v1.ontology_version }));
    await createPackage(app, token, packageInput('branch/v2a', 'legacy-json-v1', { predecessor: v1.ontology_version }));
    await createPackage(app, token, packageInput('branch/v3', 'legacy-json-v1', { predecessor: 'branch/v2b' }));

    expect((await getPackage(app, 'branch/v1')).superseded_by_ontology_versions).toEqual([
      'branch/v2a',
      'branch/v2b',
    ]);
    expect((await getPackage(app, 'branch/v2a')).superseded_by_ontology_versions).toEqual([]);
    expect((await getPackage(app, 'branch/v2b')).superseded_by_ontology_versions).toEqual(['branch/v3']);
    expect((await getPackage(app, 'branch/v3')).superseded_by_ontology_versions).toEqual([]);
    const listed = await listPackages(app);
    expect(
      listed.find((item) => item.ontology_version === 'branch/v1')?.superseded_by_ontology_versions,
    ).toEqual(['branch/v2a', 'branch/v2b']);
  });

  it('keeps exact and metadata-only replays idempotent and rejects material differences', async () => {
    const { app, token, deps } = await buildTestApp();
    await createPackage(app, token, packageInput('replay/v0'));
    const v1 = await createPackage(app, token, packageInput('replay/v1'));
    const input = packageInput('replay/v2', 'legacy-json-v1', {
      predecessor: 'replay/v1',
      description: 'original description',
    });
    const v2 = await createPackage(app, token, input);

    for (const replay of [
      input,
      {
        ...input,
        author: 'another-author',
        description: 'changed only descriptive metadata',
      },
    ]) {
      const response = await postPackage(app, token, replay);
      expect(response.status).toBe(200);
      const body = (await response.json()) as {
        created: boolean;
        ontology_package: RegistryOntologyPackageDetails;
      };
      expect(body.created).toBe(false);
      expect(body.ontology_package).toEqual(v2);
    }

    const { supersedes_ontology_version: _removed, ...withoutPredecessor } = input;
    const conflicts = [
      withoutPredecessor,
      { ...input, supersedes_ontology_version: 'replay/v0' },
      packageInput('replay/v2', 'legacy-json-v1', {
        predecessor: 'replay/v1',
        concept: 'changed-content',
      }),
    ];
    for (const conflict of conflicts) {
      const response = await postPackage(app, token, conflict);
      expect(response.status).toBe(409);
      await expect(response.json()).resolves.toMatchObject({
        error: { code: 'ONTOLOGY_PACKAGE_CONFLICT' },
      });
    }

    expect(await getPackage(app, v2.ontology_version)).toEqual(v2);
    expect(await packageClaims(deps, v2.ontology_version)).toHaveLength(1);
    expect(await packageArtifactNodes(deps, v2.ontology_version)).toHaveLength(1);
    await expectOnlyLineage(deps, [[v2.artifact_urn, v1.artifact_urn]]);
  });

  it('rejects recreating a predecessor as a successor without mutating lineage or digests', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('cycle/v1'));
    const v2 = await createPackage(app, token, packageInput('cycle/v2', 'legacy-json-v1', { predecessor: 'cycle/v1' }));
    const before = {
      claim: await packageClaims(deps, v1.ontology_version),
      artifactNode: await deps.graph.getNode(v1.artifact_urn),
      envelope: await artifactText(app, v1.sha256),
      canonical: await artifactText(app, v1.canonical_rdf_sha256),
      details: await getPackage(app, v1.ontology_version),
      edges: await allLineageEdges(deps),
    };

    const cycle = await postPackage(
      app,
      token,
      packageInput('cycle/v1', 'legacy-json-v1', { predecessor: 'cycle/v2' }),
    );
    expect(cycle.status).toBe(409);
    await expect(cycle.json()).resolves.toMatchObject({
      error: { code: 'ONTOLOGY_PACKAGE_CONFLICT' },
    });

    expect(await packageClaims(deps, v1.ontology_version)).toEqual(before.claim);
    expect(await deps.graph.getNode(v1.artifact_urn)).toEqual(before.artifactNode);
    expect(await artifactText(app, v1.sha256)).toBe(before.envelope);
    expect(await artifactText(app, v1.canonical_rdf_sha256)).toBe(before.canonical);
    expect(await getPackage(app, v1.ontology_version)).toEqual(before.details);
    expect(await getPackage(app, v2.ontology_version)).toEqual(v2);
    expect(await allLineageEdges(deps)).toEqual(before.edges);
    await expectOnlyLineage(deps, [[v2.artifact_urn, v1.artifact_urn]]);
  });

  it('accepts predecessor boundaries and validates self, missing, kind, type, and length errors', async () => {
    const { app, token, deps } = await buildTestApp();
    for (const predecessor of ['p', 'p'.repeat(200)]) {
      const target = `target-${predecessor.length}-v2`;
      await createPackage(app, token, packageInput(predecessor));
      const successor = await createPackage(
        app,
        token,
        packageInput(target, 'legacy-json-v1', { predecessor }),
      );
      expect(successor.supersedes_ontology_version).toBe(predecessor);
    }

    const self = await postPackage(
      app,
      token,
      packageInput('invalid/self', 'legacy-json-v1', { predecessor: 'invalid/self' }),
    );
    expect(self.status).toBe(400);
    await expect(self.json()).resolves.toMatchObject({ error: { code: 'ONTOLOGY_PACKAGE_INVALID' } });
    await expectPackageAbsent(deps, 'invalid/self');

    const missing = await postPackage(
      app,
      token,
      packageInput('invalid/missing', 'legacy-json-v1', { predecessor: 'does-not-exist' }),
    );
    expect(missing.status).toBe(404);
    await expect(missing.json()).resolves.toMatchObject({ error: { code: 'ONTOLOGY_PACKAGE_NOT_FOUND' } });
    await expectPackageAbsent(deps, 'invalid/missing');

    await createPackage(app, token, packageInput('invalid/kind-source'));
    const differentKind = await postPackage(
      app,
      token,
      packageInput('invalid/kind-target', 'legacy-json-v1', {
        predecessor: 'invalid/kind-source',
        kind: 'registry_shape',
      }),
    );
    expect(differentKind.status).toBe(400);
    await expectPackageAbsent(deps, 'invalid/kind-target');

    for (const predecessor of ['', 'p'.repeat(201), 42, null, {}, []]) {
      const invalid = await postPackage(app, token, {
        ...packageInput(`invalid/value-${JSON.stringify(predecessor)}`),
        supersedes_ontology_version: predecessor,
      });
      expect(invalid.status).toBe(400);
      await expect(invalid.json()).resolves.toMatchObject({ error: { code: 'VALIDATION_ERROR' } });
    }
  });

  it('refuses a legacy successor of an authored OWL predecessor', async () => {
    const { app, token, deps } = await buildTestApp();
    const owl = await createPackage(app, token, packageInput('downgrade/owl-v1', 'owl-turtle'));
    const refused = await postPackage(
      app,
      token,
      packageInput('downgrade/legacy-v2', 'legacy-json-v1', { predecessor: owl.ontology_version }),
    );
    expect(refused.status).toBe(400);
    await expectPackageAbsent(deps, 'downgrade/legacy-v2');
    expect((await getPackage(app, owl.ontology_version)).superseded_by_ontology_versions).toEqual([]);
  });

  it('keeps canonical RDF digests format-independent with the same predecessor', async () => {
    const { app, token } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('canonical/v1'));
    const legacy = await createPackage(
      app,
      token,
      packageInput('canonical/legacy-v2', 'legacy-json-v1', { predecessor: v1.ontology_version, concept: 'transform' }),
    );
    const owl = await createPackage(
      app,
      token,
      packageInput('canonical/owl-v2', 'owl-turtle', { predecessor: v1.ontology_version, concept: 'transform' }),
    );

    expect(legacy.canonical_rdf_sha256).toBe(owl.canonical_rdf_sha256);
    expect(legacy.sha256).not.toBe(owl.sha256);
    expect(legacy.supersedes_ontology_version).toBe(owl.supersedes_ontology_version);
    expect(legacy.superseded_by_ontology_versions).toEqual([]);
    expect(owl.superseded_by_ontology_versions).toEqual([]);
    for (const successor of [legacy, owl]) {
      const canonical = await artifactText(app, successor.canonical_rdf_sha256);
      expect(createHash('sha256').update(canonical).digest('hex')).toBe(successor.canonical_rdf_sha256);
    }
  });

  it('allows atomic conflicting creates with one winner, one claim, and one public artifact', async () => {
    const { app, token, deps } = await buildTestApp();
    const predecessor = await createPackage(app, token, packageInput('race/v1'));
    const left = packageInput('race/v2', 'legacy-json-v1', {
      predecessor: predecessor.ontology_version,
      concept: 'left',
    });
    const right = packageInput('race/v2', 'legacy-json-v1', {
      predecessor: predecessor.ontology_version,
      concept: 'right',
    });
    const results = await Promise.allSettled([
      deps.registryCore.createOntologyPackage(left),
      deps.registryCore.createOntologyPackage(right),
    ]);
    expect(results.map((result) => result.status).sort()).toEqual(['fulfilled', 'rejected']);

    const fulfilled = results.filter(
      (result): result is PromiseFulfilledResult<CreateOntologyResult> => result.status === 'fulfilled',
    );
    expect(fulfilled).toHaveLength(1);
    const winner = fulfilled[0]!.value;
    expect(winner.created).toBe(true);
    for (const result of results) {
      if (result.status === 'rejected') {
        expect(result.reason).toMatchObject({ code: 'ONTOLOGY_PACKAGE_CONFLICT' });
      }
    }

    const claims = await packageClaims(deps, winner.value.ontology_version);
    const artifacts = await packageArtifactNodes(deps, winner.value.ontology_version);
    expect(claims).toHaveLength(1);
    expect(artifacts).toHaveLength(1);
    expect(artifacts[0]?.urn).toBe(winner.value.artifact_urn);
    expect(await deps.registryCore.getOntologyPackage({ ontology_version: winner.value.ontology_version })).toEqual(winner.value);
    expect(await deps.registryCore.getOntologyPackage({ ontology_version: winner.value.ontology_version })).toEqual(winner.value);
    const listed = await deps.registryCore.listOntologyPackages();
    expect(listed.ontology_packages.filter((item) => item.ontology_version === winner.value.ontology_version)).toEqual([winner.value]);
    expect(await getPackage(app, winner.value.ontology_version)).toEqual(winner.value);
    await expectOnlyLineage(deps, [[winner.value.artifact_urn, predecessor.artifact_urn]]);
  });

  it('makes concurrent exact replays successful while creating one claim and one edge', async () => {
    const { app, token, deps } = await buildTestApp();
    const predecessor = await createPackage(app, token, packageInput('replay-race/v1'));
    const input = packageInput('replay-race/v2', 'owl-turtle', { predecessor: predecessor.ontology_version });
    const results = await Promise.allSettled([
      deps.registryCore.createOntologyPackage(input),
      deps.registryCore.createOntologyPackage(input),
    ]);
    expect(results.map((result) => result.status)).toEqual(['fulfilled', 'fulfilled']);
    const fulfilled = results.filter(
      (result): result is PromiseFulfilledResult<CreateOntologyResult> => result.status === 'fulfilled',
    );
    const createdFlags = fulfilled.map((result) => result.value.created).sort();
    expect(createdFlags).toEqual([false, true]);
    expect(fulfilled[0]!.value.value).toEqual(fulfilled[1]!.value.value);

    const details = fulfilled[0]!.value.value;
    expect(details.supersedes_ontology_version).toBe(predecessor.ontology_version);
    expect(await packageClaims(deps, details.ontology_version)).toHaveLength(1);
    expect(await packageArtifactNodes(deps, details.ontology_version)).toHaveLength(1);
    expect(await getPackage(app, details.ontology_version)).toEqual(details);
    const listed = await listPackages(app);
    expect(listed.find((item) => item.ontology_version === details.ontology_version)).toEqual(details);
    await expectOnlyLineage(deps, [[details.artifact_urn, predecessor.artifact_urn]]);
  });

  it('reads a legacy storage fixture without lineage using the current shape and digest', async () => {
    const { app, deps } = await buildTestApp();
    const ontologyVersion = 'legacy-fixture/v1';
    const createdAt = '2026-01-01T00:00:00.000Z';
    const envelope = canonicalJsonString({ ontology_version: ontologyVersion, ontology: LEGACY_ONTOLOGY });
    const bytes = Buffer.from(envelope, 'utf8');
    const sha256 = createHash('sha256').update(bytes).digest('hex');
    const artifactUrn = `urn:sg:artifact:sha256:${sha256}`;
    await deps.registryCas.put({ bytes, media_type: 'application/json' });
    const canonical = await canonicalizeOntologyDocument(LEGACY_ONTOLOGY);
    await deps.registryCas.put({ bytes: Buffer.from(canonical.nquads, 'utf8'), media_type: 'application/n-quads' });
    // Deliberately fixture the pre-lineage graph shape: one legacy ARTIFACT
    // and no ONTOLOGY_PACKAGE_VERSION claim. No mutation occurs after setup.
    await deps.graph.upsertNode({
      urn: artifactUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256,
        size_bytes: bytes.byteLength,
        media_type: 'application/json',
        governance_role: 'ontology_package',
        ontology_version: ontologyVersion,
        ontology_kind: 'skill_area',
        ontology_format: 'legacy-json-v1',
        canonical_rdf_sha256: canonical.sha256,
        created_by: 'legacy-curator',
        created_at: createdAt,
      },
    });

    const details = await getPackage(app, ontologyVersion);
    expect(details).toEqual({
      artifact_urn: artifactUrn,
      sha256,
      ontology_version: ontologyVersion,
      superseded_by_ontology_versions: [],
      ontology_kind: 'skill_area',
      ontology_format: 'legacy-json-v1',
      reasoning_profile: 'signet-owl-profile-v1',
      normalized_axiom_counts: {
        concepts: 1,
        subclass_relationships: 0,
        disjoint_pairs: 0,
        equivalences: 0,
        subclass_expressions: 0,
      },
      imports: [],
      canonical_rdf_sha256: canonical.sha256,
      canonical_rdf_artifact_urn: `urn:sg:artifact:sha256:${canonical.sha256}`,
      created_by: 'legacy-curator',
      created_at: createdAt,
      ontology: LEGACY_ONTOLOGY,
    });
    expect(details).not.toHaveProperty('supersedes_ontology_version');
    expect(await listPackages(app)).toEqual([details]);
    expect(await artifactText(app, sha256)).toBe(envelope);
    expect(await packageClaims(deps, ontologyVersion)).toHaveLength(0);
    await expectOnlyLineage(deps, []);
  });
});
