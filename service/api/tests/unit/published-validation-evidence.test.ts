import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';

import type { AppDependencies } from '../../src/app/dependencies.js';
import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { BUILTIN_GRAPH_SHAPE_SHA256 } from '../../../registry/application/services/builtin-graph-shape.js';
import {
  loadPublishedValidationEvidence,
  readPublishedValidationReportIdentity,
  type PublishedValidationEvidenceCache,
} from '../../../registry/application/services/published-validation-evidence.js';
import {
  canonicalizeValidationReport,
  projectValidationReportToJsonLd,
  type ValidationReportLayer,
} from '../../../registry/application/services/validation-report-export.js';
import type {
  RegistryOntologyPackageDetails,
  RegistryPolicyPackageDetails,
} from '../../../registry/application/ports/registry-service.js';
import type { GraphNode } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import {
  agentVersionUrn,
  artifactUrn,
  skillVersionUrn,
} from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';

const AUTHOR = 'published-validation-evidence-test';
const POLICY_VERSION = 'published-validation/policy-v1';
const ONTOLOGY_VERSION = 'published-validation/skill-area-v1';
const MAX_POLICY_BYTES = 8_388_608;
const MAX_REPORT_BYTES = 1_048_576;
const MAX_RDF_BYTES = 8_388_608;
const MAX_TOTAL_BYTES = 16_777_216;

type JsonObject = Record<string, unknown>;
type StoredReport = {
  report_urn: string;
  sha256: string;
  node: GraphNode;
  payload: JsonObject;
  bytes: Buffer;
  rdf_sha256: string;
  rdf_bytes: Buffer;
};
type PublishedFixture = {
  urn: string;
  logical_key: string;
  policy: RegistryPolicyPackageDetails;
  ontology: RegistryOntologyPackageDetails;
  report: StoredReport;
};
type ReplaceReportOptions = {
  rebuildRdf?: boolean;
  rdfReportOverride?: unknown;
  rdfMetadataMutate?: (rdf: JsonObject) => void;
  externalRdfSha256?: string;
  attachExternalRdfEdge?: boolean;
  policyPackage?: { artifact_urn: string; sha256: string };
};
type StoredBytes = {
  record: { sha256: string; size_bytes: number };
  bytes: Uint8Array;
  computed_sha256: string;
  digest_verified: boolean;
};

const cleanupTasks: Array<() => Promise<void>> = [];

afterEach(async () => {
  vi.restoreAllMocks();
  for (const cleanup of cleanupTasks.splice(0).reverse()) {
    await cleanup();
  }
});

async function buildTestApp() {
  const root = await mkdtemp(join(tmpdir(), 'signet-published-validation-evidence-'));
  cleanupTasks.push(() => rm(root, { recursive: true, force: true }));
  const deps = buildAppDependencies(loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    AUTH_MODE: 'api_key',
    SCOPE_ENFORCEMENT: 'enforce',
    RATE_LIMIT_ENABLED: 'false',
    REGISTRY_GRAPH_BACKEND: 'memory',
    REGISTRY_ARTIFACT_BACKEND: 'fs',
    REGISTRY_OBJECTS_DIR: join(root, 'objects'),
    TIME_AWARE_GRAPH_BACKEND: 'memory',
    TIME_AWARE_OBJECTS_DIR: join(root, 'time-aware'),
  }));
  cleanupTasks.push(() => deps.db.close());
  await deps.ready();
  const { token } = await deps.apiKeys.create({
    owner_label: 'Published Validation Evidence Writer',
    scopes: ['policies:write', 'ontologies:write', 'skills:write', 'agents:write'],
  });
  return { app: buildApp(deps), deps, token, root };
}

type TestApp = Awaited<ReturnType<typeof buildTestApp>>;

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

async function postJson(app: TestApp['app'], token: string, path: string, body: unknown) {
  return await app.request(path, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify(body),
  });
}

async function createPolicy(test: TestApp): Promise<RegistryPolicyPackageDetails> {
  const response = await postJson(test.app, test.token, '/v1/policy-packages', {
    policy_version: POLICY_VERSION,
    author: AUTHOR,
    shapes: {
      shapes: [{ id: 'policy/published-validation', target: { entity_type: 'SKILL_VERSION' } }],
    },
  });
  expect(response.status, await response.clone().text()).toBe(201);
  return ((await response.json()) as { policy_package: RegistryPolicyPackageDetails }).policy_package;
}

async function registerOntology(test: TestApp): Promise<RegistryOntologyPackageDetails> {
  const response = await postJson(test.app, test.token, '/v1/ontology-packages', {
    ontology_version: ONTOLOGY_VERSION,
    author: AUTHOR,
    ontology: {
      kind: 'skill_area',
      concepts: [{ id: 'analysis', label: 'Analysis' }],
      disjoint: [],
    },
  });
  expect(response.status, await response.clone().text()).toBe(201);
  return ((await response.json()) as { ontology_package: RegistryOntologyPackageDetails }).ontology_package;
}

async function createEntityRoot(test: TestApp, logicalKey: string) {
  const response = await postJson(test.app, test.token, '/v1/skills', {
    skill_key: logicalKey,
    source_path: `skills/${logicalKey.replaceAll(':', '-')}.md`,
    artifact: {
      content: `# ${logicalKey}`,
      original_path: `skills/${logicalKey.replaceAll(':', '-')}.md`,
    },
  });
  expect(response.status, await response.clone().text()).toBe(201);
}

async function createDraft(test: TestApp, logicalKey: string) {
  const response = await postJson(test.app, test.token, `/v1/skills/${encodeURIComponent(logicalKey)}/drafts`, {
    author: AUTHOR,
    artifact: {
      content: `# ${logicalKey} v1`,
      original_path: `skills/${logicalKey.replaceAll(':', '-')}.md`,
    },
    source_path: `skills/${logicalKey.replaceAll(':', '-')}.md`,
    governance: { policy_version: POLICY_VERSION, ontology_version: ONTOLOGY_VERSION },
    capability_claims: ['analysis'],
  });
  expect(response.status, await response.clone().text()).toBe(200);
  const body = (await response.json()) as {
    result: { skill_version: { urn: string; properties: JsonObject } };
  };
  return body.result.skill_version;
}

async function versionAction(test: TestApp, logicalKey: string, action: 'validate' | 'publish') {
  return await postJson(
    test.app,
    test.token,
    `/v1/skills/${encodeURIComponent(logicalKey)}/versions/1/${action}`,
    { author: AUTHOR },
  );
}

async function requireVersion(deps: AppDependencies, urn: string): Promise<GraphNode> {
  const node = await deps.graph.getNode(urn);
  if (!node) throw new Error(`Missing version ${urn}`);
  return node;
}

async function readReport(deps: AppDependencies, reportUrn: string): Promise<StoredReport | null> {
  const node = await deps.graph.getNode(reportUrn);
  if (
    !node ||
    node.entity_type !== 'ARTIFACT' ||
    node.properties['governance_role'] !== 'validation_report' ||
    typeof node.properties['sha256'] !== 'string'
  ) {
    return null;
  }
  const stored = await deps.registryCas.getBySha256(node.properties['sha256']);
  if (!stored?.digest_verified || stored.computed_sha256 !== node.properties['sha256']) return null;
  const bytes = Buffer.from(stored.bytes);
  let wrapper: JsonObject;
  try {
    const decoded: unknown = JSON.parse(bytes.toString('utf8'));
    if (!isRecord(decoded)) return null;
    wrapper = decoded;
  } catch {
    return null;
  }
  const payload = wrapper['payload'];
  if (!isRecord(payload)) return null;
  const rdf = payload['rdf'];
  if (!isRecord(rdf) || typeof rdf['canonical_rdf_sha256'] !== 'string') return null;
  const rdfSha256 = rdf['canonical_rdf_sha256'];
  const rdfStored = await deps.registryCas.getBySha256(rdfSha256);
  return {
    report_urn: reportUrn,
    sha256: node.properties['sha256'],
    node,
    payload,
    bytes,
    rdf_sha256: rdfSha256,
    rdf_bytes: Buffer.from(rdfStored?.bytes ?? []),
  };
}

async function selectValidationReport(
  deps: AppDependencies,
  publicationUrn: string,
  logicalKey: string,
): Promise<StoredReport> {
  const edges = await deps.graph.listEdgesFrom(publicationUrn, 'sg:validatedBy');
  for (const edge of edges) {
    const report = await readReport(deps, edge.to_urn);
    if (!report) continue;
    const wrapper = JSON.parse(report.bytes.toString('utf8')) as JsonObject;
    if (
      wrapper['role'] === 'validation_report' &&
      wrapper['logical_key'] === logicalKey &&
      wrapper['publication_urn'] === publicationUrn &&
      report.payload['validator'] === 'shacl-v1' &&
      report.payload['focus_urn'] === publicationUrn
    ) {
      return report;
    }
  }
  throw new Error(`No shacl-v1 validation report found for ${publicationUrn}`);
}

async function publishFixture(
  test: TestApp,
  logicalKey: string,
  policy: RegistryPolicyPackageDetails,
  ontology: RegistryOntologyPackageDetails,
): Promise<PublishedFixture> {
  await createEntityRoot(test, logicalKey);
  const draft = await createDraft(test, logicalKey);
  const validated = await versionAction(test, logicalKey, 'validate');
  expect(validated.status, await validated.clone().text()).toBe(200);
  const published = await versionAction(test, logicalKey, 'publish');
  expect(published.status, await published.clone().text()).toBe(200);
  expect((await requireVersion(test.deps, draft.urn)).properties['lifecycle_status']).toBe('published');
  return {
    urn: draft.urn,
    logical_key: logicalKey,
    policy,
    ontology,
    report: await selectValidationReport(test.deps, draft.urn, logicalKey),
  };
}

function evidenceDependencies(deps: AppDependencies) {
  return { graph: deps.graph, cas: deps.registryCas };
}

function newCache(): PublishedValidationEvidenceCache {
  return { policyFormats: new Map(), verification_bytes: 0 };
}

function reportInput(payload: JsonObject) {
  return {
    focus_urn: String(payload['focus_urn']),
    entity_type: String(payload['entity_type']),
    validated_at: String(payload['validated_at']),
    validator: String(payload['validator']),
    engine: String(payload['engine']),
    conforms: payload['conforms'] === true,
    layers: payload['layers'] as ValidationReportLayer[],
  };
}

function reportLayer(payload: JsonObject, layerName: 'graph_shape' | 'policy' | 'ontology'): JsonObject {
  const layers = payload['layers'] as JsonObject[];
  const found = layers.filter((layer) => layer['layer'] === layerName);
  if (found.length !== 1) throw new Error(`Expected one ${layerName} layer.`);
  return found[0]!;
}

function mutateLayer(
  wrapper: JsonObject,
  layerName: 'graph_shape' | 'policy' | 'ontology',
  mutate: (layer: JsonObject) => void,
) {
  mutate(reportLayer(wrapper['payload'] as JsonObject, layerName));
}

function contradictoryViolation(publicationUrn: string, message: string): JsonObject {
  return {
    focusNode: publicationUrn,
    resultPath: 'description',
    sourceConstraintComponent: 'MinCountConstraintComponent',
    sourceShape: 'urn:sg:shape:contradictory-evidence',
    severity: 'Violation',
    message,
  };
}

function storedBytes(sha256: string, bytes: Uint8Array, digestVerified = true): StoredBytes {
  return {
    record: { sha256, size_bytes: bytes.byteLength },
    bytes,
    computed_sha256: sha256,
    digest_verified: digestVerified,
  };
}

function padded(bytes: Buffer, targetLength: number): Buffer {
  if (bytes.byteLength > targetLength) throw new Error('Padding target is smaller than source bytes.');
  return Buffer.concat([bytes, Buffer.alloc(targetLength - bytes.byteLength, 0x20)]);
}

async function updateVersion(
  deps: AppDependencies,
  urn: string,
  mutate: (properties: JsonObject) => JsonObject,
): Promise<GraphNode> {
  const node = await requireVersion(deps, urn);
  const updated = { ...node, properties: mutate({ ...node.properties }) };
  await deps.graph.upsertNode(updated);
  return updated;
}

async function replaceReport(
  test: TestApp,
  fixture: PublishedFixture,
  mutate: (wrapper: JsonObject) => void,
  options: ReplaceReportOptions = {},
): Promise<StoredReport> {
  const wrapper: JsonObject = {
    role: 'validation_report',
    logical_key: fixture.logical_key,
    publication_urn: fixture.urn,
    payload: structuredClone(fixture.report.payload),
  };
  mutate(wrapper);
  const payload = wrapper['payload'] as JsonObject;

  if (options.rebuildRdf) {
    const canonical = await canonicalizeValidationReport(reportInput(payload));
    const rdfArtifact = await test.deps.registryCas.put({
      bytes: Buffer.from(canonical.nquads, 'utf8'),
      media_type: 'application/n-quads',
    });
    const rdfUrn = artifactUrn(rdfArtifact.sha256);
    await test.deps.graph.upsertNode({
      urn: rdfUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: rdfArtifact.sha256,
        governance_role: 'validation_report_rdf',
        publication_urn: fixture.urn,
      },
    });
    await test.deps.graph.upsertEdge({
      from_urn: fixture.urn,
      to_urn: rdfUrn,
      predicate: 'sg:hasValidationReportRdf',
      properties: {},
    });
    payload['rdf'] = {
      format: 'jsonld',
      canonical_rdf_sha256: rdfArtifact.sha256,
      canonical_rdf_artifact_urn: rdfUrn,
      report: options.rdfReportOverride ?? projectValidationReportToJsonLd(reportInput(payload)),
    };
    options.rdfMetadataMutate?.(payload['rdf'] as JsonObject);
  } else if (options.externalRdfSha256) {
    const rdf = payload['rdf'] as JsonObject;
    const externalUrn = artifactUrn(options.externalRdfSha256);
    rdf['canonical_rdf_sha256'] = options.externalRdfSha256;
    rdf['canonical_rdf_artifact_urn'] = externalUrn;
    if (options.attachExternalRdfEdge !== false) {
      await test.deps.graph.upsertEdge({
        from_urn: fixture.urn,
        to_urn: externalUrn,
        predicate: 'sg:hasValidationReportRdf',
        properties: {},
      });
    }
  }

  const bytes = Buffer.from(JSON.stringify(wrapper), 'utf8');
  const artifact = await test.deps.registryCas.put({ bytes, media_type: 'application/json' });
  const reportUrn = artifactUrn(artifact.sha256);
  await test.deps.graph.upsertNode({
    urn: reportUrn,
    entity_type: 'ARTIFACT',
    properties: { sha256: artifact.sha256, governance_role: 'validation_report' },
  });
  await test.deps.graph.upsertEdge({
    from_urn: fixture.urn,
    to_urn: reportUrn,
    predicate: 'sg:validatedBy',
    properties: {},
  });
  const report = await readReport(test.deps, reportUrn);
  if (!report) throw new Error('Failed to read replacement validation report.');
  return report;
}

async function replaceRawReport(
  test: TestApp,
  fixture: PublishedFixture,
  bytes: Buffer,
): Promise<string> {
  const artifact = await test.deps.registryCas.put({ bytes, media_type: 'application/json' });
  const reportUrn = artifactUrn(artifact.sha256);
  await test.deps.graph.upsertNode({
    urn: reportUrn,
    entity_type: 'ARTIFACT',
    properties: { sha256: artifact.sha256, governance_role: 'validation_report' },
  });
  await test.deps.graph.upsertEdge({
    from_urn: fixture.urn,
    to_urn: reportUrn,
    predicate: 'sg:validatedBy',
    properties: {},
  });
  return reportUrn;
}

async function replacePolicyArtifact(
  test: TestApp,
  fixture: PublishedFixture,
  mutate: (envelope: JsonObject) => void,
): Promise<{ artifact_urn: string; sha256: string }> {
  const stored = await test.deps.registryCas.getBySha256(fixture.policy.sha256);
  if (!stored?.digest_verified) throw new Error('Missing verified policy bytes.');
  const envelope = JSON.parse(Buffer.from(stored.bytes).toString('utf8')) as JsonObject;
  mutate(envelope);
  const artifact = await test.deps.registryCas.put({
    bytes: Buffer.from(JSON.stringify(envelope), 'utf8'),
    media_type: 'application/json',
  });
  const artifactNodeUrn = artifactUrn(artifact.sha256);
  await test.deps.graph.upsertNode({
    urn: artifactNodeUrn,
    entity_type: 'ARTIFACT',
    properties: {
      sha256: artifact.sha256,
      governance_role: 'policy_package',
      policy_version: fixture.policy.policy_version,
    },
  });
  return { artifact_urn: artifactNodeUrn, sha256: artifact.sha256 };
}

function isRecord(value: unknown): value is JsonObject {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

describe('explicit published validation evidence loader', () => {
  it('loads the selected real shacl-v1 report with exact report and package tuples', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:explicit-report-success', policy, ontology);
    expect(reportLayer(fixture.report.payload, 'graph_shape')['shapes_sha256']).toBe(BUILTIN_GRAPH_SHAPE_SHA256);

    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn))
      .resolves.toEqual({
        report_urn: fixture.report.report_urn,
        artifact_urn: fixture.report.report_urn,
        artifact_sha256: fixture.report.sha256,
        logical_key: fixture.logical_key,
        version: 1,
        lifecycle_status: 'published',
        published_at: (await requireVersion(test.deps, fixture.urn)).properties['published_at'],
        version_ontology_version: ONTOLOGY_VERSION,
        version_policy_version: POLICY_VERSION,
        validated_at: fixture.report.payload['validated_at'],
        ontology_version: ONTOLOGY_VERSION,
        ontology_package_artifact_urn: ontology.artifact_urn,
        ontology_package_sha256: ontology.sha256,
        ontology_canonical_rdf_sha256: ontology.canonical_rdf_sha256,
        policy_version: POLICY_VERSION,
        policy_package_artifact_urn: policy.artifact_urn,
        policy_package_sha256: policy.sha256,
        binding_source: 'exact_validation_report_snapshot',
      });
  });

  it('loads an explicit agent report with strict agent-version identity', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const logicalKey = 'agent:explicit-report-success';
    const created = await postJson(test.app, test.token, '/v1/agents', {
      agent_key: logicalKey,
      source_path: 'agents/explicit-report-success.md',
      artifact: { content: '# Agent v1', original_path: 'agents/explicit-report-success.md' },
    });
    expect(created.status, await created.clone().text()).toBe(201);
    const drafted = await postJson(
      test.app,
      test.token,
      `/v1/agents/${encodeURIComponent(logicalKey)}/drafts`,
      {
        author: AUTHOR,
        artifact: { content: '# Agent v2', original_path: 'agents/explicit-report-success.md' },
        source_path: 'agents/explicit-report-success.md',
        governance: { policy_version: POLICY_VERSION, ontology_version: ONTOLOGY_VERSION },
        capability_claims: ['analysis'],
      },
    );
    expect(drafted.status, await drafted.clone().text()).toBe(200);
    for (const action of ['validate', 'publish'] as const) {
      const response = await postJson(
        test.app,
        test.token,
        `/v1/agents/${encodeURIComponent(logicalKey)}/versions/2/${action}`,
        { author: AUTHOR },
      );
      expect(response.status, await response.clone().text()).toBe(200);
    }
    const urn = agentVersionUrn(logicalKey, 2);
    const report = await selectValidationReport(test.deps, urn, logicalKey);
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), urn, report.report_urn))
      .resolves.toMatchObject({
        report_urn: report.report_urn,
        artifact_urn: report.report_urn,
        artifact_sha256: report.sha256,
        logical_key: logicalKey,
        version: 2,
        version_ontology_version: ONTOLOGY_VERSION,
        version_policy_version: POLICY_VERSION,
        ontology_package_artifact_urn: ontology.artifact_urn,
        ontology_package_sha256: ontology.sha256,
        ontology_canonical_rdf_sha256: ontology.canonical_rdf_sha256,
        policy_package_artifact_urn: policy.artifact_urn,
        policy_package_sha256: policy.sha256,
      });
  });

  it('returns fresh raw version hints without comparing them to the selected report tuples', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:raw-version-hints', policy, ontology);
    await updateVersion(test.deps, fixture.urn, (properties) => ({
      ...properties,
      published_at: '2026-12-16T12:34:56.000Z',
      ontology_version: 'raw-hint/ontology-v9',
      policy_version: 'raw-hint/policy-v9',
    }));

    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn))
      .resolves.toMatchObject({
        report_urn: fixture.report.report_urn,
        published_at: '2026-12-16T12:34:56.000Z',
        version_ontology_version: 'raw-hint/ontology-v9',
        version_policy_version: 'raw-hint/policy-v9',
        ontology_version: ONTOLOGY_VERSION,
        policy_version: POLICY_VERSION,
      });
  });

  it.each(['draft', 'validated', 'certified', 'rejected', 'revoked', 'archived'] as const)(
    'rejects lifecycle %s',
    async (lifecycle) => {
      const test = await buildTestApp();
      const policy = await createPolicy(test);
      const ontology = await registerOntology(test);
      const fixture = await publishFixture(test, `skill:lifecycle-${lifecycle}`, policy, ontology);
      await updateVersion(test.deps, fixture.urn, (properties) => ({ ...properties, lifecycle_status: lifecycle }));
      await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn))
        .resolves.toBeNull();
    },
  );

  it('loads lifecycle-deprecated versions with their exact lifecycle status', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:lifecycle-deprecated', policy, ontology);
    await updateVersion(test.deps, fixture.urn, (properties) => ({
      ...properties,
      lifecycle_status: 'deprecated',
    }));
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn))
      .resolves.toMatchObject({
        report_urn: fixture.report.report_urn,
        logical_key: fixture.logical_key,
        version: 1,
        lifecycle_status: 'deprecated',
        ontology_version: ONTOLOGY_VERSION,
        policy_version: POLICY_VERSION,
      });
    await expect(
      readPublishedValidationReportIdentity(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn),
    ).resolves.toMatchObject({ lifecycle_status: 'deprecated' });
  });

  it.each(['skill_key', 'version'] as const)('rejects a mismatched version %s', async (field) => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, `skill:identity-${field}`, policy, ontology);
    await updateVersion(test.deps, fixture.urn, (properties) => ({
      ...properties,
      [field]: field === 'version' ? 2 : 'skill:other',
    }));
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn))
      .resolves.toBeNull();
  });

  it('rejects missing versions and report URNs without exact lowercase artifact SHA binding', async () => {
    const test = await buildTestApp();
    await expect(loadPublishedValidationEvidence(
      evidenceDependencies(test.deps),
      skillVersionUrn('skill:missing', 1),
      artifactUrn('a'.repeat(64)),
    )).resolves.toBeNull();

    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:report-urn-shape', policy, ontology);
    for (const invalidUrn of [
      'not-an-artifact-urn',
      artifactUrn('A'.repeat(64)),
      `urn:sg:artifact:sha256:${'a'.repeat(63)}`,
    ]) {
      await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, invalidUrn)).resolves.toBeNull();
    }
  });

  it('rejects a report selected without an exact validatedBy edge', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const first = await publishFixture(test, 'skill:selected-edge-first', policy, ontology);
    const second = await publishFixture(test, 'skill:selected-edge-second', policy, ontology);
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), first.urn, second.report.report_urn))
      .resolves.toBeNull();
  });

  it('rejects linked reports with a missing node, wrong role, or wrong node SHA', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);

    const missingNodeUrn = artifactUrn('f'.repeat(64));
    await test.deps.graph.upsertEdge({
      from_urn: skillVersionUrn('skill:missing-report-node', 1),
      to_urn: missingNodeUrn,
      predicate: 'sg:validatedBy',
      properties: {},
    });
    await expect(loadPublishedValidationEvidence(
      evidenceDependencies(test.deps),
      skillVersionUrn('skill:missing-report-node', 1),
      missingNodeUrn,
    )).resolves.toBeNull();

    for (const mutation of ['role', 'sha'] as const) {
      const fixture = await publishFixture(test, `skill:report-node-${mutation}`, policy, ontology);
      await test.deps.graph.upsertNode({
        ...fixture.report.node,
        properties: {
          ...fixture.report.node.properties,
          ...(mutation === 'role'
            ? { governance_role: 'review_evidence' }
            : { sha256: 'e'.repeat(64) }),
        },
      });
      await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn))
        .resolves.toBeNull();
    }
  });

  it('returns null for non-JSON and non-object report wrappers', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:report-wrapper-shape', policy, ontology);
    const invalidJson = await replaceRawReport(test, fixture, Buffer.from('not json', 'utf8'));
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, invalidJson))
      .resolves.toBeNull();
    const nonObject = await replaceRawReport(test, fixture, Buffer.from('[]', 'utf8'));
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, nonObject))
      .resolves.toBeNull();
    const nonObjectPayload = await replaceRawReport(test, fixture, Buffer.from(JSON.stringify({
      role: 'validation_report',
      logical_key: fixture.logical_key,
      publication_urn: fixture.urn,
      payload: [],
    }), 'utf8'));
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, nonObjectPayload))
      .resolves.toBeNull();
  });

  const reportMutations: Array<[string, (wrapper: JsonObject) => void]> = [
    ['wrong wrapper role', (wrapper) => { wrapper['role'] = 'review_evidence'; }],
    ['wrong wrapper logical key', (wrapper) => { wrapper['logical_key'] = 'skill:other'; }],
    ['wrong wrapper publication', (wrapper) => { wrapper['publication_urn'] = skillVersionUrn('skill:other', 1); }],
    ['wrong focus', (wrapper) => { (wrapper['payload'] as JsonObject)['focus_urn'] = skillVersionUrn('skill:other', 1); }],
    ['wrong entity type', (wrapper) => { (wrapper['payload'] as JsonObject)['entity_type'] = 'AGENT_VERSION'; }],
    ['wrong validator', (wrapper) => { (wrapper['payload'] as JsonObject)['validator'] = 'other-v1'; }],
    ['non-conforming report', (wrapper) => { (wrapper['payload'] as JsonObject)['conforms'] = false; }],
    ['missing validated_at', (wrapper) => { delete (wrapper['payload'] as JsonObject)['validated_at']; }],
    ['empty validated_at', (wrapper) => { (wrapper['payload'] as JsonObject)['validated_at'] = ''; }],
    ['missing layers', (wrapper) => { delete (wrapper['payload'] as JsonObject)['layers']; }],
    ['missing graph shape layer', (wrapper) => {
      (wrapper['payload'] as JsonObject)['layers'] = (
        (wrapper['payload'] as JsonObject)['layers'] as JsonObject[]
      ).filter((layer) => layer['layer'] !== 'graph_shape');
    }],
    ['missing policy layer', (wrapper) => {
      (wrapper['payload'] as JsonObject)['layers'] = (
        (wrapper['payload'] as JsonObject)['layers'] as JsonObject[]
      ).filter((layer) => layer['layer'] !== 'policy');
    }],
    ['missing ontology layer', (wrapper) => {
      (wrapper['payload'] as JsonObject)['layers'] = (
        (wrapper['payload'] as JsonObject)['layers'] as JsonObject[]
      ).filter((layer) => layer['layer'] !== 'ontology');
    }],
    ['duplicate policy layer', (wrapper) => {
      const payload = wrapper['payload'] as JsonObject;
      payload['layers'] = [...(payload['layers'] as JsonObject[]), structuredClone(reportLayer(payload, 'policy'))];
    }],
    ['too many layers', (wrapper) => {
      (wrapper['payload'] as JsonObject)['layers'] = Array.from({ length: 65 }, () => ({}));
    }],
    ['invalid layer record', (wrapper) => {
      (wrapper['payload'] as JsonObject)['layers'] = [null];
    }],
    ['wrong built-in shape document', (wrapper) => {
      mutateLayer(wrapper, 'graph_shape', (layer) => { layer['shape_document'] = 'shape/other'; });
    }],
    ['wrong built-in shape format', (wrapper) => {
      mutateLayer(wrapper, 'graph_shape', (layer) => { layer['shapes_format'] = 'legacy-json-v1'; });
    }],
    ['wrong built-in shape fingerprint', (wrapper) => {
      mutateLayer(wrapper, 'graph_shape', (layer) => { layer['shapes_sha256'] = 'd'.repeat(64); });
    }],
    ['deterministic layer without violations', (wrapper) => {
      mutateLayer(wrapper, 'graph_shape', (layer) => { delete layer['violations']; });
    }],
    ['invalid violation severity', (wrapper) => {
      mutateLayer(wrapper, 'ontology', (layer) => {
        layer['violations'] = [{ ...contradictoryViolation('', ''), severity: 'Fatal' }];
      });
    }],
    ['missing engine', (wrapper) => { delete (wrapper['payload'] as JsonObject)['engine']; }],
    ['empty engine', (wrapper) => { (wrapper['payload'] as JsonObject)['engine'] = ''; }],
  ];

  it.each(reportMutations)('rejects %s', async (_name, mutate) => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:strict-report-mutation', policy, ontology);
    const replacement = await replaceReport(test, fixture, mutate);
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, replacement.report_urn))
      .resolves.toBeNull();
  });

  it.each(['graph_shape', 'policy', 'ontology'] as const)(
    'rejects a contradictory %s Violation while conforms remains true',
    async (layerName) => {
      const test = await buildTestApp();
      const policy = await createPolicy(test);
      const ontology = await registerOntology(test);
      const fixture = await publishFixture(test, `skill:contradiction-${layerName}`, policy, ontology);
      const replacement = await replaceReport(test, fixture, (wrapper) => {
        mutateLayer(wrapper, layerName, (layer) => {
          layer['violations'] = [
            ...(layer['violations'] as JsonObject[]),
            contradictoryViolation(fixture.urn, `contradictory_${layerName}`),
          ];
        });
      }, { rebuildRdf: true });
      await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, replacement.report_urn))
        .resolves.toBeNull();
    },
  );

  const policyLayerMutations: Array<[string, (wrapper: JsonObject) => void]> = [
    ['unresolved policy', (wrapper) => {
      mutateLayer(wrapper, 'policy', (layer) => { layer['policy_package_resolved'] = false; });
    }],
    ['wrong policy version', (wrapper) => {
      mutateLayer(wrapper, 'policy', (layer) => { layer['policy_version'] = 'policy/other'; });
    }],
    ['wrong policy artifact URN', (wrapper) => {
      mutateLayer(wrapper, 'policy', (layer) => { layer['policy_package_artifact_urn'] = artifactUrn('c'.repeat(64)); });
    }],
    ['invalid policy SHA syntax', (wrapper) => {
      mutateLayer(wrapper, 'policy', (layer) => { layer['policy_package_sha256'] = 'C'.repeat(64); });
    }],
    ['wrong shapes SHA', (wrapper) => {
      mutateLayer(wrapper, 'policy', (layer) => { layer['shapes_sha256'] = 'b'.repeat(64); });
    }],
    ['wrong shapes format', (wrapper) => {
      mutateLayer(wrapper, 'policy', (layer) => { layer['shapes_format'] = 'shacl-turtle'; });
    }],
  ];

  it.each(policyLayerMutations)('rejects %s', async (_name, mutate) => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:strict-policy-layer', policy, ontology);
    const replacement = await replaceReport(test, fixture, mutate, { rebuildRdf: true });
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, replacement.report_urn))
      .resolves.toBeNull();
  });

  it.each(['missing', 'role', 'sha', 'version'] as const)(
    'rejects a %s policy artifact node',
    async (mutation) => {
      const test = await buildTestApp();
      const policy = await createPolicy(test);
      const ontology = await registerOntology(test);
      const fixture = await publishFixture(test, `skill:policy-node-${mutation}`, policy, ontology);
      if (mutation === 'missing') {
        const urn = artifactUrn('b'.repeat(64));
        const replacement = await replaceReport(test, fixture, (wrapper) => {
          mutateLayer(wrapper, 'policy', (layer) => {
            layer['policy_package_artifact_urn'] = urn;
            layer['policy_package_sha256'] = 'b'.repeat(64);
            layer['shapes_sha256'] = 'b'.repeat(64);
          });
        });
        await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, replacement.report_urn))
          .resolves.toBeNull();
        return;
      }
      const node = await test.deps.graph.getNode(policy.artifact_urn);
      if (!node) throw new Error('Missing policy artifact node.');
      await test.deps.graph.upsertNode({
        ...node,
        properties: {
          ...node.properties,
          ...(mutation === 'role' ? { governance_role: 'review_evidence' } : {}),
          ...(mutation === 'sha' ? { sha256: 'e'.repeat(64) } : {}),
          ...(mutation === 'version' ? { policy_version: 'policy/other' } : {}),
        },
      });
      await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn))
        .resolves.toBeNull();
    },
  );

  it('rejects a policy envelope whose embedded version differs from the report tuple', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:policy-envelope-version', policy, ontology);
    const nextPolicy = await replacePolicyArtifact(test, fixture, (envelope) => {
      envelope['policy_version'] = 'policy/embedded-other';
    });
    const replacement = await replaceReport(test, fixture, (wrapper) => {
      mutateLayer(wrapper, 'policy', (layer) => {
        layer['policy_package_artifact_urn'] = nextPolicy.artifact_urn;
        layer['policy_package_sha256'] = nextPolicy.sha256;
        layer['shapes_sha256'] = nextPolicy.sha256;
      });
    }, { rebuildRdf: true });
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, replacement.report_urn))
      .resolves.toBeNull();
  });

  const ontologyMutations: Array<[string, (layer: JsonObject) => void]> = [
    ['unresolved ontology', (layer) => { layer['ontology_package_resolved'] = false; }],
    ['missing ontology version', (layer) => { delete layer['ontology_version']; }],
    ['wrong ontology artifact URN', (layer) => { layer['ontology_package_artifact_urn'] = artifactUrn('d'.repeat(64)); }],
    ['invalid ontology SHA syntax', (layer) => { layer['ontology_sha256'] = 'D'.repeat(64); }],
    ['invalid canonical RDF SHA syntax', (layer) => { layer['ontology_canonical_rdf_sha256'] = 'E'.repeat(64); }],
  ];

  it.each(ontologyMutations)('rejects %s', async (_name, mutate) => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:strict-ontology-layer', policy, ontology);
    const replacement = await replaceReport(test, fixture, (wrapper) => {
      mutateLayer(wrapper, 'ontology', mutate);
    }, { rebuildRdf: true });
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, replacement.report_urn))
      .resolves.toBeNull();
  });

  const rdfMetadataMutations: Array<[string, (rdf: JsonObject) => void]> = [
    ['wrong RDF format', (rdf) => { rdf['format'] = 'n-quads'; }],
    ['invalid RDF SHA syntax', (rdf) => { rdf['canonical_rdf_sha256'] = 'F'.repeat(64); }],
    ['wrong RDF artifact URN', (rdf) => { rdf['canonical_rdf_artifact_urn'] = artifactUrn('f'.repeat(64)); }],
    ['mismatched report JSON-LD', (rdf) => {
      rdf['report'] = {
        '@context': { sh: 'http://www.w3.org/ns/shacl#' },
        '@graph': [],
      };
    }],
  ];

  it.each(rdfMetadataMutations)('rejects %s', async (_name, mutate) => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:strict-rdf-metadata', policy, ontology);
    const replacement = await replaceReport(test, fixture, () => {}, {
      rebuildRdf: true,
      rdfMetadataMutate: mutate,
    });
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, replacement.report_urn))
      .resolves.toBeNull();
  });

  it('rejects swapped report JSON-LD and another report\'s valid RDF artifact', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:own-rdf', policy, ontology);
    const other = await publishFixture(test, 'skill:other-rdf', policy, ontology);

    const swapped = await replaceReport(test, fixture, () => {}, {
      rebuildRdf: true,
      rdfReportOverride: other.report.payload['rdf']
        ? (other.report.payload['rdf'] as JsonObject)['report']
        : null,
    });
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, swapped.report_urn))
      .resolves.toBeNull();

    const external = await replaceReport(test, fixture, () => {}, {
      externalRdfSha256: other.report.rdf_sha256,
    });
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, external.report_urn))
      .resolves.toBeNull();
  });

  it('rejects missing RDF edges, nodes, roles, SHA bindings, and CAS objects', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);

    for (const mutation of ['edge', 'node', 'role', 'sha', 'cas'] as const) {
      const fixture = await publishFixture(test, `skill:rdf-${mutation}`, policy, ontology);
      const rdfUrn = artifactUrn(fixture.report.rdf_sha256);
      const originalListEdges = test.deps.graph.listEdgesFrom.bind(test.deps.graph);
      const originalGetNode = test.deps.graph.getNode.bind(test.deps.graph);
      const originalGetBytes = test.deps.registryCas.getBySha256.bind(test.deps.registryCas);
      if (mutation === 'edge') {
        vi.spyOn(test.deps.graph, 'listEdgesFrom').mockImplementation(async (from, predicate) =>
          predicate === 'sg:hasValidationReportRdf' ? [] : await originalListEdges(from, predicate),
        );
      } else if (mutation === 'node') {
        vi.spyOn(test.deps.graph, 'getNode').mockImplementation(async (urn) =>
          urn === rdfUrn ? null : await originalGetNode(urn),
        );
      } else if (mutation === 'role' || mutation === 'sha') {
        const rdfNode = await originalGetNode(rdfUrn);
        if (!rdfNode) throw new Error('Missing RDF artifact node.');
        await test.deps.graph.upsertNode({
          ...rdfNode,
          properties: {
            ...rdfNode.properties,
            ...(mutation === 'role'
              ? { governance_role: 'validation_report' }
              : { sha256: 'e'.repeat(64) }),
          },
        });
      } else {
        vi.spyOn(test.deps.registryCas, 'getBySha256').mockImplementation(async (sha256) =>
          sha256 === fixture.report.rdf_sha256 ? null : await originalGetBytes(sha256),
        );
      }
      await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn))
        .resolves.toBeNull();
    }
  });
});

describe('explicit report cache and verification byte budgets', () => {
  it('caches immutable policy identity and reuses it without another policy read', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:cache-hit', policy, ontology);
    const policyBytes = await test.deps.registryCas.getBySha256(policy.sha256);

    const cache = newCache();
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn, cache))
      .resolves.not.toBeNull();
    expect(cache.policyFormats.get(policy.sha256)).toEqual({
      policy_version: POLICY_VERSION,
      shapes_format: 'legacy-json-v1',
    });
    expect(cache.verification_bytes).toBe(
      policyBytes!.bytes.byteLength + fixture.report.bytes.byteLength + fixture.report.rdf_bytes.byteLength,
    );

    const originalGetBytes = test.deps.registryCas.getBySha256.bind(test.deps.registryCas);
    const policyReadsAfterHit = vi.spyOn(test.deps.registryCas, 'getBySha256').mockImplementation(async (sha256) =>
      await originalGetBytes(sha256),
    );
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn, cache))
      .resolves.not.toBeNull();
    expect(policyReadsAfterHit.mock.calls.filter(([sha256]) => sha256 === policy.sha256)).toHaveLength(0);
    expect(cache.verification_bytes).toBe(
      policyBytes!.bytes.byteLength +
        fixture.report.bytes.byteLength * 2 +
        fixture.report.rdf_bytes.byteLength * 2,
    );
  });

  it('does not poison the shared policy cache when a report carries a mismatched policy_version', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:cache-version-mismatch', policy, ontology);
    const mismatch = await replaceReport(test, fixture, (wrapper) => {
      mutateLayer(wrapper, 'policy', (layer) => {
        layer['policy_version'] = 'policy/other';
      });
    }, { rebuildRdf: true });
    const cache = newCache();
    await expect(
      loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, mismatch.report_urn, cache),
    ).resolves.toBeNull();
    expect(cache.policyFormats.has(policy.sha256)).toBe(false);
    expect(cache.verification_bytes).toBe(mismatch.bytes.byteLength);

    await expect(
      loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn, cache),
    ).resolves.not.toBeNull();
    expect(cache.policyFormats.get(policy.sha256)).toEqual({
      policy_version: POLICY_VERSION,
      shapes_format: 'legacy-json-v1',
    });
  });

  it.each(['policy_version', 'shapes_format'] as const)(
    'compares cached policy %s on every hit',
    async (field) => {
      const test = await buildTestApp();
      const policy = await createPolicy(test);
      const ontology = await registerOntology(test);
      const fixture = await publishFixture(test, `skill:cache-mismatch-${field}`, policy, ontology);
      const cache = newCache();
      await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn, cache))
        .resolves.not.toBeNull();

      const replacement = await replaceReport(test, fixture, (wrapper) => {
        mutateLayer(wrapper, 'policy', (layer) => {
          layer[field] = field === 'policy_version' ? 'policy/other' : 'shacl-turtle';
        });
      }, { rebuildRdf: true });
      const originalGetBytes = test.deps.registryCas.getBySha256.bind(test.deps.registryCas);
      const reads = vi.spyOn(test.deps.registryCas, 'getBySha256').mockImplementation(async (sha256) =>
        await originalGetBytes(sha256),
      );
      await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, replacement.report_urn, cache))
        .resolves.toBeNull();
      expect(reads.mock.calls.filter(([sha256]) => sha256 === policy.sha256)).toHaveLength(0);
    },
  );

  it('caches rejected policy verification and fails closed on the next hit', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:cache-null', policy, ontology);
    const originalGetBytes = test.deps.registryCas.getBySha256.bind(test.deps.registryCas);
    const corruptPolicyBytes = Buffer.from('corrupt policy', 'utf8');
    const reads = vi.spyOn(test.deps.registryCas, 'getBySha256').mockImplementation(async (sha256) =>
      sha256 === policy.sha256
        ? storedBytes(policy.sha256, corruptPolicyBytes, false)
        : await originalGetBytes(sha256),
    );
    const cache = newCache();
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn, cache))
      .resolves.toBeNull();
    expect(cache.policyFormats.get(policy.sha256)).toBeNull();
    expect(cache.verification_bytes).toBe(fixture.report.bytes.byteLength + corruptPolicyBytes.byteLength);

    reads.mockRestore();
    const policyReads = vi.spyOn(test.deps.registryCas, 'getBySha256');
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn, cache))
      .resolves.toBeNull();
    expect(policyReads.mock.calls.filter(([sha256]) => sha256 === policy.sha256)).toHaveLength(0);
  });

  it('counts corrupt, unverified, and oversized report reads before rejection', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:report-byte-accounting', policy, ontology);
    const originalGetBytes = test.deps.registryCas.getBySha256.bind(test.deps.registryCas);

    for (const mode of ['corrupt', 'unverified', 'oversized'] as const) {
      const bytes = mode === 'oversized'
        ? Buffer.alloc(MAX_REPORT_BYTES + 1, 0x20)
        : Buffer.from(`corrupt report ${mode}`, 'utf8');
      const reads = vi.spyOn(test.deps.registryCas, 'getBySha256').mockImplementation(async (sha256) =>
        sha256 === fixture.report.sha256
          ? storedBytes(sha256, bytes, mode === 'corrupt')
          : await originalGetBytes(sha256),
      );
      const cache = newCache();
      await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn, cache))
        .resolves.toBeNull();
      expect(cache.verification_bytes).toBe(bytes.byteLength);
      reads.mockRestore();
    }
  });

  it('counts oversized policy reads while enforcing the policy-object cap', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:policy-byte-accounting', policy, ontology);
    const originalGetBytes = test.deps.registryCas.getBySha256.bind(test.deps.registryCas);
    const bytes = Buffer.alloc(MAX_POLICY_BYTES + 1, 0x20);
    vi.spyOn(test.deps.registryCas, 'getBySha256').mockImplementation(async (sha256) =>
      sha256 === policy.sha256 ? storedBytes(sha256, bytes) : await originalGetBytes(sha256),
    );
    const cache = newCache();
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn, cache))
      .resolves.toBeNull();
    expect(cache.verification_bytes).toBe(fixture.report.bytes.byteLength + bytes.byteLength);
    expect(cache.policyFormats.get(policy.sha256)).toBeNull();
  });

  it('counts oversized RDF reads while enforcing the RDF-object cap', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:rdf-byte-accounting', policy, ontology);
    const policyBytes = await test.deps.registryCas.getBySha256(policy.sha256);
    const originalGetBytes = test.deps.registryCas.getBySha256.bind(test.deps.registryCas);
    const bytes = Buffer.alloc(MAX_RDF_BYTES + 1, 0x20);
    vi.spyOn(test.deps.registryCas, 'getBySha256').mockImplementation(async (sha256) =>
      sha256 === fixture.report.rdf_sha256 ? storedBytes(sha256, bytes) : await originalGetBytes(sha256),
    );
    const cache = newCache();
    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn, cache))
      .resolves.toBeNull();
    expect(cache.verification_bytes).toBe(
      fixture.report.bytes.byteLength + policyBytes!.bytes.byteLength + bytes.byteLength,
    );
  });

  it('throws the registry budget code after counting the read that crosses 16MiB', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:combined-byte-budget', policy, ontology);
    const cache = newCache();
    cache.verification_bytes = MAX_TOTAL_BYTES - 100;
    const originalGetBytes = test.deps.registryCas.getBySha256.bind(test.deps.registryCas);
    const reportRead = vi.spyOn(test.deps.registryCas, 'getBySha256').mockImplementation(async (sha256) =>
      await originalGetBytes(sha256),
    );

    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn, cache))
      .rejects.toMatchObject({ code: 'PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE' });
    expect(reportRead).toHaveBeenCalledWith(fixture.report.sha256);
    expect(cache.verification_bytes).toBe(MAX_TOTAL_BYTES - 100 + fixture.report.bytes.byteLength);
  });

  it('counts fresh reads toward the combined budget even without an external cache', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:local-byte-budget', policy, ontology);
    const policyBytes = await test.deps.registryCas.getBySha256(policy.sha256);
    const originalGetBytes = test.deps.registryCas.getBySha256.bind(test.deps.registryCas);
    vi.spyOn(test.deps.registryCas, 'getBySha256').mockImplementation(async (sha256) => {
      if (sha256 === policy.sha256) return storedBytes(sha256, padded(Buffer.from(policyBytes!.bytes), MAX_POLICY_BYTES));
      if (sha256 === fixture.report.sha256) {
        return storedBytes(sha256, padded(fixture.report.bytes, 100_000));
      }
      if (sha256 === fixture.report.rdf_sha256) return storedBytes(sha256, Buffer.alloc(MAX_RDF_BYTES, 0x20));
      return await originalGetBytes(sha256);
    });

    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn))
      .rejects.toMatchObject({ code: 'PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE' });
  });
});

describe('explicit validation report identity and read-only behavior', () => {
  it('returns JSON-serializable fresh identity without CAS reads or RDF execution', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:identity-success', policy, ontology);
    await updateVersion(test.deps, fixture.urn, (properties) => ({
      ...properties,
      published_at: '2026-12-16T12:34:56.000Z',
      ontology_version: 'raw-hint/ontology-v9',
      policy_version: 'raw-hint/policy-v9',
    }));
    const casReads = vi.spyOn(test.deps.registryCas, 'getBySha256');

    const identity = await readPublishedValidationReportIdentity(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn);
    expect(identity).toEqual({
      lifecycle_status: 'published',
      entity_type: 'SKILL_VERSION',
      logical_key: fixture.logical_key,
      version: 1,
      published_at: '2026-12-16T12:34:56.000Z',
      version_ontology_version: 'raw-hint/ontology-v9',
      version_policy_version: 'raw-hint/policy-v9',
      report_urn: fixture.report.report_urn,
      report_sha256: fixture.report.sha256,
      report_artifact_resolves: true,
    });
    expect(JSON.parse(JSON.stringify(identity))).toEqual(identity);
    expect(casReads).not.toHaveBeenCalled();
  });

  it('returns null only for a missing version and reports unresolved report identities', async () => {
    const test = await buildTestApp();
    await expect(readPublishedValidationReportIdentity(
      evidenceDependencies(test.deps),
      skillVersionUrn('skill:missing', 1),
      artifactUrn('a'.repeat(64)),
    )).resolves.toBeNull();

    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:identity-unresolved', policy, ontology);
    await updateVersion(test.deps, fixture.urn, (properties) => ({ ...properties, lifecycle_status: 'certified' }));
    await expect(readPublishedValidationReportIdentity(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn))
      .resolves.toMatchObject({ lifecycle_status: 'certified', report_artifact_resolves: true });

    await test.deps.graph.upsertNode({
      ...fixture.report.node,
      properties: { ...fixture.report.node.properties, governance_role: 'review_evidence' },
    });
    await expect(readPublishedValidationReportIdentity(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn))
      .resolves.toMatchObject({ report_urn: fixture.report.report_urn, report_artifact_resolves: false });
  });

  it('performs no graph or CAS writes in either read helper', async () => {
    const test = await buildTestApp();
    const policy = await createPolicy(test);
    const ontology = await registerOntology(test);
    const fixture = await publishFixture(test, 'skill:read-only-helpers', policy, ontology);
    const mutations = [
      vi.spyOn(test.deps.graph, 'upsertNode').mockRejectedValue(new Error('unexpected node write')),
      vi.spyOn(test.deps.graph, 'insertNodeIfAbsent').mockRejectedValue(new Error('unexpected allocation')),
      vi.spyOn(test.deps.graph, 'updateNodeIfRevision').mockRejectedValue(new Error('unexpected revision write')),
      vi.spyOn(test.deps.graph, 'upsertEdge').mockRejectedValue(new Error('unexpected edge write')),
      vi.spyOn(test.deps.registryCas, 'put').mockRejectedValue(new Error('unexpected CAS write')),
    ];

    await expect(loadPublishedValidationEvidence(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn))
      .resolves.not.toBeNull();
    await expect(readPublishedValidationReportIdentity(evidenceDependencies(test.deps), fixture.urn, fixture.report.report_urn))
      .resolves.toMatchObject({ report_artifact_resolves: true });
    for (const mutation of mutations) expect(mutation).not.toHaveBeenCalled();
  });
});
