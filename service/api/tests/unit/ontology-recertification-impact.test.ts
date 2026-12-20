import { createHash } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';
import type { z } from 'zod';

import type { AppDependencies } from '../../src/app/dependencies.js';
import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { OntologyRecertificationImpactOutputSchema } from '../../src/contracts/ontology-recertification-impact.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { RegistryCoreError } from '../../../registry/application/errors/registry-core-error.js';
import { canonicalJsonString } from '../../../registry/application/services/canonical-json.js';
import type {
  CreateOntologyPackageInput,
  OntologyCurrentDeclaration,
  OntologyDriftChanges,
  OntologyDriftChangeCounts,
  OntologyDriftPackage,
  RegistryOntologyDriftReport,
  RegistryOntologyCurrentDeclarations,
  RegistryOntologyPackageDetails,
} from '../../../registry/application/ports/registry-service.js';
import type {
  GraphEdge,
  GraphNode,
} from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import {
  agentVersionUrn,
  artifactUrn,
  skillVersionUrn,
} from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
import type {
  OntologyDocument,
  OntologyKind,
} from '../../../registry/application/services/ontology-validator.js';

const AUTHOR = 'ontology-impact-fixture';
const CERTIFICATION_POLICY = 'ontology-impact/policy-v1';
const CURRENT_HEAD_URN = 'urn:sg:ontology-current:skill_area';
const CERTIFICATION_EVIDENCE_EDGE = 'sg:certificationEvidence';
const CURRENT_TARGET_EDGE = 'sg:declaresCurrentOntology';

type ImpactReport = z.infer<typeof OntologyRecertificationImpactOutputSchema>;
type TestApp = Awaited<ReturnType<typeof buildTestApp>>;
type TestDependencies = AppDependencies;
type SnapshotResolver = {
  resolveOntologyPackageSnapshot(ontologyVersion: string): Promise<{
    package: OntologyDriftPackage;
    document: OntologyDocument;
  }>;
};
type EvidenceLoader = {
  loadExactOntologyCertificationEvidence(
    publicationUrn: string,
    ontologyVersion: string,
    lifecycle?: 'certified' | 'deprecated' | 'all',
  ): Promise<unknown>;
};

type CurrentInput = {
  declaration_id: string;
  expected: string | null;
  ontology_kind?: OntologyKind;
} & (
  | { action: 'declare'; ontology_version: string }
  | { action: 'clear' }
);

type PackageOptions = {
  kind?: OntologyKind;
  predecessor?: string;
  format?: 'legacy-json-v1' | 'owl-turtle';
  document?: OntologyDocument;
};

type VersionFixture = {
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key: string;
  urn?: string;
  version?: number;
  lifecycle_status: string;
  certified?: boolean;
  certified_by?: string | null;
  ontology_version?: string | null;
  certification_ontology_version?: string | null;
  certified_at?: string | null;
  certification_expires_at?: string | null;
  certification_policy_version?: string | null;
  certification_evidence_artifact_urn?: string | null;
  certification_evidence_sha256?: string | null;
  recertification_hint?: string;
};

type CertifiedFixture = VersionFixture & {
  ontology_package: RegistryOntologyPackageDetails;
  evidence?: EvidenceOptions;
};

type EvidenceOptions = {
  ontologyVersion?: string;
  fingerprintPackage?: RegistryOntologyPackageDetails;
  policy_version?: string | null;
  certified_by?: string | null;
  certification_expires_at?: string | null;
  role?: string;
  publication_urn?: string;
  logical_key?: string;
  omitOntologyFingerprints?: boolean;
  payloadOverrides?: Record<string, unknown>;
};

type EvidenceFixture = {
  artifact_urn: string;
  sha256: string;
  bytes: Buffer;
};

const cleanupTasks: Array<() => Promise<void>> = [];

afterEach(async () => {
  vi.restoreAllMocks();
  for (const cleanup of cleanupTasks.splice(0).reverse()) {
    await cleanup();
  }
});

async function buildTestApp() {
  const root = await mkdtemp(join(tmpdir(), 'signet-ontology-recertification-impact-'));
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
    owner_label: 'Ontology Impact Writer',
    scopes: ['ontologies:write', 'policies:write', 'skills:write', 'agents:write'],
  });
  return { app: buildApp(deps), deps, token, root };
}

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

function emptyCounts(): ImpactReport['counts'] {
  return {
    scanned_count: 0,
    skipped_count: 0,
    unbound_count: 0,
    evidence_invalid_count: 0,
    evidence_mismatch_count: 0,
    aligned_count: 0,
    impacted_count: 0,
    unreadable_count: 0,
  };
}

function emptyChanges(): OntologyDriftChanges {
  return {
    added_concepts: [],
    removed_concepts: [],
    label_changes: [],
    added_parent_relationships: [],
    removed_parent_relationships: [],
    added_disjoint_pairs: [],
    removed_disjoint_pairs: [],
  };
}

function changeCounts(changes: OntologyDriftChanges): OntologyDriftChangeCounts {
  return {
    added_concepts: changes.added_concepts.length,
    removed_concepts: changes.removed_concepts.length,
    label_changes: changes.label_changes.length,
    added_parent_relationships: changes.added_parent_relationships.length,
    removed_parent_relationships: changes.removed_parent_relationships.length,
    added_disjoint_pairs: changes.added_disjoint_pairs.length,
    removed_disjoint_pairs: changes.removed_disjoint_pairs.length,
  };
}

function changesSha256(changes: OntologyDriftChanges) {
  return createHash('sha256').update(canonicalJsonString(changes), 'utf8').digest('hex');
}

function ontologyReference(pkg: RegistryOntologyPackageDetails): OntologyDriftPackage {
  return {
    artifact_urn: pkg.artifact_urn,
    sha256: pkg.sha256,
    ontology_version: pkg.ontology_version,
    ontology_kind: pkg.ontology_kind,
    ontology_format: pkg.ontology_format,
    canonical_rdf_sha256: pkg.canonical_rdf_sha256,
  };
}

function owlTurtle(document: OntologyDocument) {
  const lines = [
    '@prefix owl: <http://www.w3.org/2002/07/owl#> .',
    '@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .',
    '',
    '<urn:sg:ontology-impact-fixture> a owl:Ontology .',
  ];
  for (const concept of document.concepts) {
    const predicates = ['a owl:Class'];
    if (concept.label) predicates.push(`rdfs:label ${JSON.stringify(concept.label)}`);
    for (const parent of concept.parents ?? []) {
      predicates.push(`rdfs:subClassOf <urn:sg:concept:${encodeURIComponent(parent)}>`);
    }
    lines.push(`<urn:sg:concept:${encodeURIComponent(concept.id)}> ${predicates.join(' ; ')} .`);
  }
  for (const [left, right] of document.disjoint) {
    lines.push(`<urn:sg:concept:${encodeURIComponent(left)}> owl:disjointWith <urn:sg:concept:${encodeURIComponent(right)}> .`);
  }
  return `${lines.join('\n')}\n`;
}

function packageInput(
  ontologyVersion: string,
  options: PackageOptions = {},
): CreateOntologyPackageInput {
  const document = options.document ?? {
    kind: options.kind ?? 'skill_area',
    concepts: [{ id: `${ontologyVersion.replaceAll('/', '-')}-concept` }],
    disjoint: [],
  };
  const format = options.format ?? 'legacy-json-v1';
  return {
    ontology_version: ontologyVersion,
    author: AUTHOR,
    ...(options.predecessor ? { supersedes_ontology_version: options.predecessor } : {}),
    ...(format === 'owl-turtle'
      ? {
          ontology_format: 'owl-turtle' as const,
          ontology_kind: document.kind,
          ontology: owlTurtle(document),
        }
      : { ontology: document }),
  };
}

async function postJson(
  app: TestApp['app'],
  token: string,
  path: string,
  body: unknown,
): Promise<Response> {
  return await app.request(path, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify(body),
  });
}

async function createPackage(
  app: TestApp['app'],
  token: string,
  input: CreateOntologyPackageInput,
): Promise<RegistryOntologyPackageDetails> {
  const response = await postJson(app, token, '/v1/ontology-packages', input);
  expect(response.status, await response.clone().text()).toBe(201);
  const body = (await response.json()) as {
    created: boolean;
    ontology_package: RegistryOntologyPackageDetails;
  };
  expect(body.created).toBe(true);
  return body.ontology_package;
}

async function declareCurrent(
  app: TestApp['app'],
  token: string,
  input: CurrentInput,
): Promise<OntologyCurrentDeclaration> {
  const response = await postJson(app, token, '/v1/ontology-current', {
    declaration_id: input.declaration_id,
    ontology_kind: input.ontology_kind ?? 'skill_area',
    expected_current_declaration_sha256: input.expected,
    rationale: input.action === 'clear'
      ? 'Clear the explicit current declaration.'
      : 'Approve this exact ontology package as current.',
    ...(input.action === 'declare'
      ? { action: 'declare' as const, ontology_version: input.ontology_version }
      : { action: 'clear' as const }),
  });
  expect(response.status, await response.clone().text()).toBe(201);
  const body = (await response.json()) as {
    created: boolean;
    declaration: OntologyCurrentDeclaration;
  };
  expect(body.created).toBe(true);
  expect(body.declaration.action).toBe(input.action);
  return body.declaration;
}

async function getCurrent(app: TestApp['app']): Promise<RegistryOntologyCurrentDeclarations> {
  const response = await app.request('/v1/ontology-current');
  expect(response.status, await response.clone().text()).toBe(200);
  return (await response.json()) as RegistryOntologyCurrentDeclarations;
}

function currentStatus(body: RegistryOntologyCurrentDeclarations) {
  const status = body.ontology_current.find((item) => item.ontology_kind === 'skill_area');
  if (!status) throw new Error('Missing skill_area current status.');
  return status;
}

function impactPath(
  params: Record<string, string | number> = { ontology_kind: 'skill_area' },
) {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) query.set(key, String(value));
  return `/v1/recertification/ontology-impact?${query.toString()}`;
}

async function getImpact(
  app: TestApp['app'],
  params: Record<string, string | number> = { ontology_kind: 'skill_area' },
): Promise<ImpactReport> {
  const response = await app.request(impactPath(params));
  expect(response.status, await response.clone().text()).toBe(200);
  const body: unknown = await response.json();
  const parsed = OntologyRecertificationImpactOutputSchema.safeParse(body);
  if (!parsed.success) throw new Error(parsed.error.message);
  return parsed.data;
}

async function seedVersion(deps: TestDependencies, fixture: VersionFixture): Promise<GraphNode> {
  const version = fixture.version ?? 1;
  const urn = fixture.urn ?? (
    fixture.entity_type === 'SKILL_VERSION'
      ? skillVersionUrn(fixture.logical_key, version)
      : agentVersionUrn(fixture.logical_key, version)
  );
  const properties: Record<string, unknown> = {
    [fixture.entity_type === 'SKILL_VERSION' ? 'skill_key' : 'agent_key']: fixture.logical_key,
    version,
    lifecycle_status: fixture.lifecycle_status,
    certified: fixture.certified ?? false,
    certified_by: fixture.certified_by === undefined ? AUTHOR : fixture.certified_by,
    ontology_version: fixture.ontology_version ?? null,
    certification_ontology_version: fixture.certification_ontology_version ?? null,
    certified_at: fixture.certified_at ?? null,
    certification_expires_at: fixture.certification_expires_at ?? null,
    certification_policy_version:
      fixture.certification_policy_version === undefined
        ? CERTIFICATION_POLICY
        : fixture.certification_policy_version,
    ...(fixture.certification_evidence_artifact_urn !== undefined
      ? { certification_evidence_artifact_urn: fixture.certification_evidence_artifact_urn }
      : {}),
    ...(fixture.certification_evidence_sha256 !== undefined
      ? { certification_evidence_sha256: fixture.certification_evidence_sha256 }
      : {}),
    ...(fixture.recertification_hint
      ? { recertification_hint: fixture.recertification_hint }
      : {}),
  };
  await deps.graph.upsertNode({ urn, entity_type: fixture.entity_type, properties });
  return { urn, entity_type: fixture.entity_type, properties };
}

async function seedEvidence(
  deps: TestDependencies,
  publicationUrn: string,
  logicalKey: string,
  pkg: RegistryOntologyPackageDetails,
  options: EvidenceOptions = {},
): Promise<EvidenceFixture> {
  const fingerprint = options.fingerprintPackage ?? pkg;
  const policyVersion = options.policy_version === undefined
    ? CERTIFICATION_POLICY
    : options.policy_version;
  const certifiedBy = options.certified_by === undefined ? AUTHOR : options.certified_by;
  const wrapper = {
    role: options.role ?? 'certification_evidence',
    logical_key: options.logical_key ?? logicalKey,
    publication_urn: options.publication_urn ?? publicationUrn,
    payload: {
      ontology_version: options.ontologyVersion ?? pkg.ontology_version,
      ...(options.omitOntologyFingerprints
        ? {}
        : {
            ontology_package_artifact_urn: fingerprint.artifact_urn,
            ontology_package_sha256: fingerprint.sha256,
            ontology_canonical_rdf_sha256: fingerprint.canonical_rdf_sha256,
          }),
      ...(policyVersion === null ? {} : { policy_version: policyVersion }),
      certified_by: certifiedBy,
      ...(options.certification_expires_at
        ? { certification_expires_at: options.certification_expires_at }
        : {}),
      ...options.payloadOverrides,
    },
  };
  const bytes = Buffer.from(canonicalJsonString(wrapper), 'utf8');
  const artifact = await deps.registryCas.put({
    bytes,
    media_type: 'application/json',
    original_path: `generated/certification_evidence/${encodeURIComponent(publicationUrn)}.json`,
  });
  const evidenceUrn = artifactUrn(artifact.sha256);
  await deps.graph.upsertNode({
    urn: evidenceUrn,
    entity_type: 'ARTIFACT',
    properties: {
      sha256: artifact.sha256,
      size_bytes: artifact.size_bytes,
      media_type: artifact.media_type,
      original_path: artifact.original_path,
      governance_role: 'certification_evidence',
    },
  });
  await deps.graph.upsertEdge({
    from_urn: publicationUrn,
    to_urn: evidenceUrn,
    predicate: CERTIFICATION_EVIDENCE_EDGE,
    properties: {},
  });
  return { artifact_urn: evidenceUrn, sha256: artifact.sha256, bytes };
}

async function seedCertified(
  deps: TestDependencies,
  fixture: CertifiedFixture,
): Promise<{ node: GraphNode; evidence: EvidenceFixture }> {
  const certificationOntologyVersion = fixture.certification_ontology_version === undefined
    ? fixture.ontology_package.ontology_version
    : fixture.certification_ontology_version;
  const node = await seedVersion(deps, {
    ...fixture,
    lifecycle_status: fixture.lifecycle_status,
    certified: true,
    ontology_version: fixture.ontology_version ?? fixture.ontology_package.ontology_version,
    certification_ontology_version: certificationOntologyVersion,
  });
  const evidenceOptions: EvidenceOptions = {
    ...fixture.evidence,
    certification_expires_at: fixture.evidence?.certification_expires_at === undefined
      ? fixture.certification_expires_at ?? null
      : fixture.evidence.certification_expires_at,
    certified_by: fixture.evidence?.certified_by === undefined
      ? fixture.certified_by ?? AUTHOR
      : fixture.evidence.certified_by,
  };
  const evidenceOntologyVersion = evidenceOptions.ontologyVersion ?? certificationOntologyVersion;
  if (evidenceOntologyVersion) evidenceOptions.ontologyVersion = evidenceOntologyVersion;
  const evidence = await seedEvidence(
    deps,
    node.urn,
    fixture.logical_key,
    fixture.ontology_package,
    evidenceOptions,
  );
  // Production records the current artifact pointer in the same version
  // mutation as the certification metadata. Mirror that atomic binding here.
  await deps.graph.upsertNode({
    ...node,
    properties: {
      ...node.properties,
      certification_evidence_artifact_urn: fixture.certification_evidence_artifact_urn === undefined
        ? evidence.artifact_urn
        : fixture.certification_evidence_artifact_urn,
      certification_evidence_sha256: fixture.certification_evidence_sha256 === undefined
        ? evidence.sha256
        : fixture.certification_evidence_sha256,
    },
  });
  return {
    node: {
      ...node,
      properties: {
        ...node.properties,
        certification_evidence_artifact_urn: fixture.certification_evidence_artifact_urn === undefined
          ? evidence.artifact_urn
          : fixture.certification_evidence_artifact_urn,
        certification_evidence_sha256: fixture.certification_evidence_sha256 === undefined
          ? evidence.sha256
          : fixture.certification_evidence_sha256,
      },
    },
    evidence,
  };
}

async function pointVersionAtEvidence(
  deps: TestDependencies,
  node: GraphNode,
  evidence: EvidenceFixture,
): Promise<GraphNode> {
  const latest = await deps.graph.getNode(node.urn);
  if (!latest) throw new Error(`Missing fixture version: ${node.urn}`);
  await deps.graph.upsertNode({
    ...latest,
    properties: {
      ...latest.properties,
      certification_evidence_artifact_urn: evidence.artifact_urn,
      certification_evidence_sha256: evidence.sha256,
    },
  });
  return {
    ...latest,
    properties: {
      ...latest.properties,
      certification_evidence_artifact_urn: evidence.artifact_urn,
      certification_evidence_sha256: evidence.sha256,
    },
  };
}

async function createCertificationPolicy(
  app: TestApp['app'],
  token: string,
  ontologyVersion: string,
  shapeId: string,
) {
  const response = await postJson(app, token, '/v1/policy-packages', {
    policy_version: CERTIFICATION_POLICY,
    author: AUTHOR,
    shapes: {
      shapes: [{ id: shapeId, target: { entity_type: 'SKILL_VERSION' } }],
      required_ontology_version: ontologyVersion,
    },
  });
  expect(response.status, await response.clone().text()).toBe(201);
}

async function createCertifiedSkillViaHttp(
  app: TestApp['app'],
  token: string,
  skillKey: string,
  ontologyVersion: string,
  fileSlug: string,
) {
  const basePath = `/v1/skills/${encodeURIComponent(skillKey)}/versions/1`;
  const draft = await postJson(app, token, `/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
    author: AUTHOR,
    artifact: {
      content: `# ${skillKey}`,
      original_path: `skills/${fileSlug}.md`,
    },
    governance: {
      policy_version: CERTIFICATION_POLICY,
      ontology_version: ontologyVersion,
    },
  });
  expect(draft.status, await draft.clone().text()).toBe(200);
  for (const action of ['validate', 'publish']) {
    const response = await postJson(app, token, `${basePath}/${action}`, { author: AUTHOR });
    expect(response.status, `${action}: ${await response.clone().text()}`).toBe(200);
  }
  const certify = await postJson(app, token, `${basePath}/certify`, {
    author: AUTHOR,
    governance: { certification_expires_at: '2035-01-01T00:00:00.000Z' },
  });
  expect(certify.status, await certify.clone().text()).toBe(200);
  return { basePath, urn: skillVersionUrn(skillKey, 1) };
}

async function createCertifiedAgentViaHttp(
  app: TestApp['app'],
  token: string,
  agentKey: string,
  ontologyVersion: string,
  fileSlug: string,
) {
  const sourcePath = `agents/${fileSlug}.md`;
  const create = await postJson(app, token, '/v1/agents', {
    agent_key: agentKey,
    display_name: agentKey,
    source_path: sourcePath,
    artifact: { content: `# ${agentKey}`, original_path: sourcePath },
    governance: {
      policy_version: CERTIFICATION_POLICY,
      ontology_version: ontologyVersion,
    },
  });
  expect(create.status, await create.clone().text()).toBe(201);
  const draft = await postJson(app, token, `/v1/agents/${encodeURIComponent(agentKey)}/drafts`, {
    author: AUTHOR,
    artifact: {
      content: `# ${agentKey} v2`,
      original_path: sourcePath,
    },
    governance: {
      policy_version: CERTIFICATION_POLICY,
      ontology_version: ontologyVersion,
    },
  });
  expect(draft.status, await draft.clone().text()).toBe(200);
  const basePath = `/v1/agents/${encodeURIComponent(agentKey)}/versions/2`;
  for (const action of ['validate', 'publish']) {
    const response = await postJson(app, token, `${basePath}/${action}`, { author: AUTHOR });
    expect(response.status, `agent ${action}: ${await response.clone().text()}`).toBe(200);
  }
  const certify = await postJson(app, token, `${basePath}/certify`, {
    author: AUTHOR,
    governance: { certification_expires_at: '2035-01-01T00:00:00.000Z' },
  });
  expect(certify.status, await certify.clone().text()).toBe(200);
  return { basePath, urn: agentVersionUrn(agentKey, 2) };
}

async function deprecateViaHttp(
  app: TestApp['app'],
  token: string,
  basePath: string,
  note: string,
) {
  const response = await postJson(app, token, `${basePath}/deprecate`, {
    author: AUTHOR,
    note,
  });
  expect(response.status, await response.clone().text()).toBe(200);
}

function expectedDrift(
  base: RegistryOntologyPackageDetails,
  target: RegistryOntologyPackageDetails,
  declarationSha256: string,
  changes: OntologyDriftChanges = {
    ...emptyChanges(),
    added_concepts: ['new-only'],
    removed_concepts: ['old-only'],
  },
): RegistryOntologyDriftReport {
  return {
    advisory: true,
    read_only: true,
    ontology_kind: 'skill_area',
    status: 'compared',
    base_ontology: ontologyReference(base),
    target_ontology: ontologyReference(target),
    target_source: 'current',
    current_declaration_sha256: declarationSha256,
    authoring_format_changed: false,
    semantic_digest_changed: true,
    drift_detected: true,
    changes,
    changes_truncated: false,
    changes_sha256: changesSha256(changes),
    change_counts: changeCounts(changes),
  };
}

function expectedEvidenceFields(evidence: { artifact_urn: string; sha256: string }) {
  return {
    certification_evidence_artifact_urn: evidence.artifact_urn,
    certification_evidence_sha256: evidence.sha256,
    binding_source: 'exact_certification_snapshot' as const,
  };
}

function expectCounts(
  report: ImpactReport,
  counts: Partial<ImpactReport['counts']>,
) {
  expect(report.counts).toEqual({ ...emptyCounts(), ...counts });
}

function casPath(root: string, sha256: string) {
  return join(root, 'objects', sha256.slice(0, 2), sha256);
}

function compareText(left: string, right: string) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function compareNodes(left: GraphNode, right: GraphNode) {
  return compareText(left.urn, right.urn);
}

function compareEdges(left: GraphEdge, right: GraphEdge) {
  return compareText(
    `${left.from_urn}\u0000${left.predicate}\u0000${left.to_urn}`,
    `${right.from_urn}\u0000${right.predicate}\u0000${right.to_urn}`,
  );
}

async function captureImpactGraph(deps: TestDependencies) {
  const entityTypes = [
    'SKILL_VERSION',
    'AGENT_VERSION',
    'ARTIFACT',
    'ONTOLOGY_PACKAGE_VERSION',
    'ONTOLOGY_CURRENT',
    'ONTOLOGY_CURRENT_DECLARATION',
    'TASK',
    'DEFACTO_TERM',
  ] as const;
  const nodes = (await Promise.all(entityTypes.map((entityType) => deps.graph.listNodesByType(entityType))))
    .flat()
    .sort(compareNodes);
  const edges = (await Promise.all(nodes.map((node) => deps.graph.listEdgesFrom(node.urn))))
    .flat()
    .sort(compareEdges);
  return { nodes, edges };
}

async function captureCasObjects(root: string): Promise<Record<string, Buffer>> {
  const objectsRoot = join(root, 'objects');
  const files: Record<string, Buffer> = {};
  async function visit(relativeDirectory: string): Promise<void> {
    let entries;
    try {
      entries = await readdir(join(objectsRoot, relativeDirectory), { withFileTypes: true });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return;
      throw error;
    }
    entries.sort((left, right) => compareText(left.name, right.name));
    for (const entry of entries) {
      const relativePath = relativeDirectory ? `${relativeDirectory}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        await visit(relativePath);
      } else {
        files[relativePath] = await readFile(join(objectsRoot, relativePath));
      }
    }
  }
  await visit('');
  return files;
}

async function captureCertificationState(deps: TestDependencies, publicationUrn: string) {
  const node = await deps.graph.getNode(publicationUrn);
  const edges = (await deps.graph.listEdgesFrom(publicationUrn, CERTIFICATION_EVIDENCE_EDGE))
    .sort((left, right) => compareText(left.to_urn, right.to_urn));
  const evidence = await Promise.all(edges.map(async (edge) => {
    const artifact = await deps.graph.getNode(edge.to_urn);
    const sha256 = artifact?.properties['sha256'];
    expect(sha256).toEqual(expect.any(String));
    const stored = await deps.registryCas.getBySha256(String(sha256));
    expect(stored?.digest_verified).toBe(true);
    return { artifact, bytes: Buffer.from(stored?.bytes ?? []) };
  }));
  return { node, edges, evidence };
}

async function expectDurableEvidencePointer(
  deps: TestDependencies,
  publicationUrn: string,
  logicalKey: string,
  pkg: RegistryOntologyPackageDetails,
) {
  const version = await deps.graph.getNode(publicationUrn);
  expect(version).not.toBeNull();
  const pointerUrn = version?.properties['certification_evidence_artifact_urn'];
  const pointerSha = version?.properties['certification_evidence_sha256'];
  expect(pointerUrn).toEqual(expect.any(String));
  expect(pointerSha).toMatch(/^[0-9a-f]{64}$/);
  expect(pointerUrn).toBe(artifactUrn(String(pointerSha)));
  expect(version?.properties['certified_by']).toBe(AUTHOR);
  const artifact = await deps.graph.getNode(String(pointerUrn));
  expect(artifact).toMatchObject({
    entity_type: 'ARTIFACT',
    properties: {
      governance_role: 'certification_evidence',
      sha256: pointerSha,
    },
  });
  expect((await deps.graph.listEdgesFrom(publicationUrn, CERTIFICATION_EVIDENCE_EDGE))
    .map((edge) => edge.to_urn)).toContain(String(pointerUrn));
  const stored = await deps.registryCas.getBySha256(String(pointerSha));
  expect(stored?.digest_verified).toBe(true);
  expect(stored?.computed_sha256).toBe(pointerSha);
  const wrapper = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(stored?.bytes)) as {
    role: string;
    logical_key: string;
    publication_urn: string;
    payload: {
      ontology_version: string;
      ontology_package_artifact_urn: string;
      ontology_package_sha256: string;
      ontology_canonical_rdf_sha256: string;
      policy_version: string;
      certified_by: string;
      certification_expires_at?: string;
    };
  };
  expect(wrapper).toMatchObject({
    role: 'certification_evidence',
    logical_key: logicalKey,
    publication_urn: publicationUrn,
    payload: {
      ontology_version: pkg.ontology_version,
      ontology_package_artifact_urn: pkg.artifact_urn,
      ontology_package_sha256: pkg.sha256,
      ontology_canonical_rdf_sha256: pkg.canonical_rdf_sha256,
      policy_version: version?.properties['certification_policy_version'],
      certified_by: AUTHOR,
    },
  });
  if (version?.properties['certification_expires_at']) {
    expect(wrapper.payload.certification_expires_at)
      .toBe(version.properties['certification_expires_at']);
  } else {
    expect(wrapper.payload).not.toHaveProperty('certification_expires_at');
  }
  return { artifact_urn: String(pointerUrn), sha256: String(pointerSha) };
}

async function withNoWrites<T>(deps: TestDependencies, operation: () => Promise<T>): Promise<T> {
  const mutations = [
    vi.spyOn(deps.graph, 'upsertNode').mockRejectedValue(new Error('impact GET attempted a node write')),
    vi.spyOn(deps.graph, 'insertNodeIfAbsent').mockRejectedValue(new Error('impact GET attempted a node allocation')),
    vi.spyOn(deps.graph, 'updateNodeIfRevision').mockRejectedValue(new Error('impact GET attempted a revision write')),
    vi.spyOn(deps.graph, 'upsertEdge').mockRejectedValue(new Error('impact GET attempted an edge write')),
    vi.spyOn(deps.registryCas, 'put').mockRejectedValue(new Error('impact GET attempted a CAS write')),
  ];
  try {
    const result = await operation();
    for (const mutation of mutations) expect(mutation).not.toHaveBeenCalled();
    return result;
  } finally {
    for (const mutation of mutations) mutation.mockRestore();
  }
}

async function getGateHints(app: TestApp['app'], basePath: string) {
  const response = await app.request(`${basePath}/gate-hints`);
  expect(response.status, await response.clone().text()).toBe(200);
  return await response.json();
}

describe('ontology recertification impact over HTTP', () => {
  it('validates the ontology-impact query and serves anonymous reads with default pagination', async () => {
    const { app } = await buildTestApp();
    const invalidQueries = [
      '/v1/recertification/ontology-impact',
      '/v1/recertification/ontology-impact?entity_type=skill',
      '/v1/recertification/ontology-impact?ontology_kind=',
      '/v1/recertification/ontology-impact?ontology_kind=not-a-kind',
      '/v1/recertification/ontology-impact?ontology_kind=skill_area&entity_type=both',
      '/v1/recertification/ontology-impact?ontology_kind=skill_area&entity_type=SKILL',
      '/v1/recertification/ontology-impact?ontology_kind=skill_area&lifecycle=',
      '/v1/recertification/ontology-impact?ontology_kind=skill_area&lifecycle=active',
      '/v1/recertification/ontology-impact?ontology_kind=skill_area&lifecycle=CERTIFIED',
      '/v1/recertification/ontology-impact?ontology_kind=skill_area&lifecycle=certified,deprecated',
      '/v1/recertification/ontology-impact?ontology_kind=skill_area&base_ontology_version=',
      `/v1/recertification/ontology-impact?ontology_kind=skill_area&base_ontology_version=${'b'.repeat(201)}`,
      '/v1/recertification/ontology-impact?ontology_kind=skill_area&limit=0',
      '/v1/recertification/ontology-impact?ontology_kind=skill_area&limit=-1',
      '/v1/recertification/ontology-impact?ontology_kind=skill_area&limit=201',
      '/v1/recertification/ontology-impact?ontology_kind=skill_area&limit=1.5',
      '/v1/recertification/ontology-impact?ontology_kind=skill_area&limit=nope',
      '/v1/recertification/ontology-impact?ontology_kind=skill_area&limit=Infinity',
      '/v1/recertification/ontology-impact?ontology_kind=skill_area&offset=-1',
      '/v1/recertification/ontology-impact?ontology_kind=skill_area&offset=1.5',
      '/v1/recertification/ontology-impact?ontology_kind=skill_area&offset=nope',
      '/v1/recertification/ontology-impact?ontology_kind=skill_area&offset=Infinity',
    ];
    for (const path of invalidQueries) {
      const response = await app.request(path);
      expect(response.status, path).toBe(400);
      await expect(response.json(), path).resolves.toMatchObject({
        error: { code: 'VALIDATION_ERROR' },
      });
    }

    const defaults = await getImpact(app);
    expect(defaults).toEqual({
      advisory: true,
      read_only: true,
      automatic_recertification: false,
      evaluated: false,
      ontology_kind: 'skill_area',
      lifecycle: 'certified',
      base_ontology_version: null,
      current: {
        ontology_kind: 'skill_area',
        status: 'undeclared',
        declaration_sha256: null,
        ontology_package: null,
      },
      counts: emptyCounts(),
      items: [],
      drift_reports: [],
      total: 0,
      limit: 25,
      offset: 0,
    });
    expect(await getImpact(app, { ontology_kind: 'skill_area', entity_type: 'agent', limit: 200, offset: 0 }))
      .toMatchObject({ limit: 200, offset: 0, evaluated: false });
    const explicitCertified = await getImpact(app, {
      ontology_kind: 'skill_area',
      lifecycle: 'certified',
    });
    expect(explicitCertified).toEqual(defaults);
    for (const lifecycle of ['deprecated', 'all'] as const) {
      expect(await getImpact(app, { ontology_kind: 'skill_area', lifecycle })).toEqual({
        ...defaults,
        lifecycle,
      });
    }
  });

  it('does not evaluate certified versions when the current ontology is undeclared', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('undeclared/v1'));
    await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:undeclared-current',
      lifecycle_status: 'certified',
      ontology_package: v1,
      recertification_hint: 'must_not_be_trusted_without_evidence_or_current',
    });

    const report = await getImpact(app);
    expect(report).toEqual({
      advisory: true,
      read_only: true,
      automatic_recertification: false,
      evaluated: false,
      ontology_kind: 'skill_area',
      lifecycle: 'certified',
      base_ontology_version: null,
      current: {
        ontology_kind: 'skill_area',
        status: 'undeclared',
        declaration_sha256: null,
        ontology_package: null,
      },
      counts: emptyCounts(),
      items: [],
      drift_reports: [],
      total: 0,
      limit: 25,
      offset: 0,
    });
    expect(await getImpact(app, { ontology_kind: 'skill_area', limit: 1, offset: 2 })).toMatchObject({
      evaluated: false,
      lifecycle: 'certified',
      counts: emptyCounts(),
      items: [],
      drift_reports: [],
      total: 0,
      limit: 1,
      offset: 2,
    });
    for (const lifecycle of ['deprecated', 'all'] as const) {
      expect(await getImpact(app, {
        ontology_kind: 'skill_area',
        lifecycle,
        limit: 1,
        offset: 2,
      })).toMatchObject({
        evaluated: false,
        lifecycle,
        counts: emptyCounts(),
        items: [],
        drift_reports: [],
        total: 0,
        limit: 1,
        offset: 2,
      });
    }
  });

  it('assesses only exact certified snapshots with evidence, including skills and agents, while excluding all other rows', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('eligible/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'stable' }, { id: 'old-only' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('eligible/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'stable' }, { id: 'new-only' }], disjoint: [] },
    }));
    const declared = await declareCurrent(app, token, {
      declaration_id: 'eligible-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const certifiedAt = '2025-04-03T02:01:00.000Z';
    const expiresAt = '2035-04-03T02:01:00.000Z';
    const skillEvidence = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:drifted',
      lifecycle_status: 'certified',
      ontology_package: v1,
      certified_at: certifiedAt,
      certification_expires_at: expiresAt,
    });
    const agentEvidence = await seedCertified(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:drifted',
      lifecycle_status: 'certified',
      ontology_package: v1,
      certified_at: certifiedAt,
    });
    await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:aligned',
      lifecycle_status: 'certified',
      ontology_package: v2,
      certified_at: '2025-05-01T00:00:00.000Z',
    });
    await seedVersion(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:validated-fallback-only',
      lifecycle_status: 'certified',
      certified: true,
      ontology_version: v1.ontology_version,
    });
    const skippedRows: Array<[string, boolean]> = [
      ['validated', false],
      ['published', true],
      ['draft', true],
      ['rejected', true],
      ['revoked', false],
      ['archived', true],
      ['deprecated', true],
      ['revoked', true],
    ];
    for (const [index, [status, certified]] of skippedRows.entries()) {
      await seedVersion(deps, {
        entity_type: index % 2 === 0 ? 'SKILL_VERSION' : 'AGENT_VERSION',
        logical_key: `${status}:skipped-${index}`,
        lifecycle_status: status,
        certified,
        ontology_version: v1.ontology_version,
        certification_ontology_version: status === 'validated' ? null : v1.ontology_version,
      });
    }
    await seedVersion(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:hint-only',
      lifecycle_status: 'certified',
      certified: true,
      ontology_version: v1.ontology_version,
      certification_ontology_version: v1.ontology_version,
      recertification_hint: 'operator_current_ontology_differs',
    });

    const report = await getImpact(app);
    expect(report).toMatchObject({
      advisory: true,
      read_only: true,
      automatic_recertification: false,
      evaluated: true,
      ontology_kind: 'skill_area',
      lifecycle: 'certified',
      current: {
        ontology_kind: 'skill_area',
        status: 'declared',
        declaration_sha256: declared.declaration_sha256,
        ontology_package: ontologyReference(v2),
      },
      total: 2,
      limit: 25,
      offset: 0,
    });
    expectCounts(report, {
      scanned_count: 13,
      skipped_count: 8,
      unbound_count: 1,
      evidence_invalid_count: 1,
      aligned_count: 1,
      impacted_count: 2,
    });
    expect(report.items).toHaveLength(2);
    expect(report.items.map((item) => item.publication_urn)).toEqual([
      agentEvidence.node.urn,
      skillEvidence.node.urn,
    ]);
    const drift = expectedDrift(v1, v2, declared.declaration_sha256);
    expect(report.drift_reports).toEqual([{
      bound_ontology_version: v1.ontology_version,
      report: drift,
    }]);
    expect(report.items.find((item) => item.publication_urn === skillEvidence.node.urn)).toEqual({
      publication_urn: skillEvidence.node.urn,
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:drifted',
      version: 1,
      lifecycle_status: 'certified',
      certified_at: certifiedAt,
      certification_expires_at: expiresAt,
      version_ontology_version: v1.ontology_version,
      certification_ontology_version: v1.ontology_version,
      bound_ontology_version: v1.ontology_version,
      certification_policy_version: CERTIFICATION_POLICY,
      ...expectedEvidenceFields(skillEvidence.evidence),
      assessment: 'drift_detected',
      reasons: ['operator_current_ontology_differs'],
      drift_ref: {
        bound_ontology_version: v1.ontology_version,
        changes_sha256: drift.changes_sha256,
      },
    });
    expect(report.items.find((item) => item.publication_urn === agentEvidence.node.urn)).toEqual({
      publication_urn: agentEvidence.node.urn,
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:drifted',
      version: 1,
      lifecycle_status: 'certified',
      certified_at: certifiedAt,
      certification_expires_at: null,
      version_ontology_version: v1.ontology_version,
      certification_ontology_version: v1.ontology_version,
      bound_ontology_version: v1.ontology_version,
      certification_policy_version: CERTIFICATION_POLICY,
      ...expectedEvidenceFields(agentEvidence.evidence),
      assessment: 'drift_detected',
      reasons: ['operator_current_ontology_differs'],
      drift_ref: {
        bound_ontology_version: v1.ontology_version,
        changes_sha256: drift.changes_sha256,
      },
    });
  });

  it('binds certification_ontology_version ahead of the version ontology hint and never falls back to that hint', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('binding/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old-only' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('binding/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new-only' }], disjoint: [] },
    }));
    const declared = await declareCurrent(app, token, {
      declaration_id: 'binding-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const selected = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:exact-binding',
      lifecycle_status: 'certified',
      ontology_version: v2.ontology_version,
      certification_ontology_version: v1.ontology_version,
      ontology_package: v1,
      certified_at: '2025-01-01T00:00:00.000Z',
    });
    await seedVersion(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:no-certification-binding',
      lifecycle_status: 'certified',
      certified: true,
      ontology_version: v1.ontology_version,
    });

    const report = await getImpact(app);
    expectCounts(report, { scanned_count: 2, unbound_count: 1, impacted_count: 1 });
    expect(report.total).toBe(1);
    expect(report.items[0]).toEqual({
      publication_urn: selected.node.urn,
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:exact-binding',
      version: 1,
      lifecycle_status: 'certified',
      certified_at: '2025-01-01T00:00:00.000Z',
      certification_expires_at: null,
      version_ontology_version: v2.ontology_version,
      certification_ontology_version: v1.ontology_version,
      bound_ontology_version: v1.ontology_version,
      certification_policy_version: CERTIFICATION_POLICY,
      ...expectedEvidenceFields(selected.evidence),
      assessment: 'drift_detected',
      reasons: ['operator_current_ontology_differs'],
      drift_ref: {
        bound_ontology_version: v1.ontology_version,
        changes_sha256: expect.any(String),
      },
    });
    expect(report.drift_reports).toHaveLength(1);
    expect(report.drift_reports[0]).toMatchObject({
      bound_ontology_version: v1.ontology_version,
      report: {
        base_ontology: ontologyReference(v1),
        target_ontology: ontologyReference(v2),
        target_source: 'current',
        current_declaration_sha256: declared.declaration_sha256,
      },
    });
    expect(report.items[0]?.drift_ref?.changes_sha256)
      .toBe(report.drift_reports[0]?.report.changes_sha256);
  });

  it('counts malformed URN, logical-key, version, and entity fixtures as evidence_invalid instead of assessing them', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('malformed-bindings/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('malformed-bindings/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'malformed-bindings-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const malformed: Array<[string, VersionFixture]> = [
      ['wrong-urn', {
        entity_type: 'SKILL_VERSION',
        logical_key: 'skill:wrong-urn',
        urn: 'urn:sg:skill-version:skill:different-urn@v1',
        lifecycle_status: 'certified',
        certification_ontology_version: v1.ontology_version,
      }],
      ['wrong-key', {
        entity_type: 'SKILL_VERSION',
        logical_key: 'skill:wrong-key',
        urn: skillVersionUrn('skill:different-key', 1),
        lifecycle_status: 'certified',
        certification_ontology_version: v1.ontology_version,
      }],
      ['wrong-version', {
        entity_type: 'SKILL_VERSION',
        logical_key: 'skill:wrong-version',
        version: 2,
        urn: skillVersionUrn('skill:wrong-version', 1),
        lifecycle_status: 'certified',
        certification_ontology_version: v1.ontology_version,
      }],
      ['wrong-entity', {
        entity_type: 'SKILL_VERSION',
        logical_key: 'agent:wrong-entity',
        urn: agentVersionUrn('agent:wrong-entity', 1),
        lifecycle_status: 'certified',
        certification_ontology_version: v1.ontology_version,
      }],
    ];
    for (const [, fixture] of malformed) {
      const node = await seedVersion(deps, fixture);
      const evidence = await seedEvidence(deps, node.urn, fixture.logical_key, v1);
      await pointVersionAtEvidence(deps, node, evidence);
    }

    const report = await getImpact(app);
    expectCounts(report, { scanned_count: 4, evidence_invalid_count: 4 });
    expect(report.items).toEqual([]);
    expect(report.total).toBe(0);
  });

  it('returns an unevaluated cleared posture with the clear declaration digest', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('cleared/v1'));
    const first = await declareCurrent(app, token, {
      declaration_id: 'cleared-declare',
      action: 'declare',
      ontology_version: v1.ontology_version,
      expected: null,
    });
    const cleared = await declareCurrent(app, token, {
      declaration_id: 'cleared-clear',
      action: 'clear',
      expected: first.declaration_sha256,
    });
    await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:cleared-current',
      lifecycle_status: 'certified',
      ontology_package: v1,
    });

    const report = await getImpact(app);
    expect(report).toEqual({
      advisory: true,
      read_only: true,
      automatic_recertification: false,
      evaluated: false,
      ontology_kind: 'skill_area',
      lifecycle: 'certified',
      base_ontology_version: null,
      current: {
        ontology_kind: 'skill_area',
        status: 'cleared',
        declaration_sha256: cleared.declaration_sha256,
        ontology_package: null,
      },
      counts: emptyCounts(),
      items: [],
      drift_reports: [],
      total: 0,
      limit: 25,
      offset: 0,
    });
    for (const lifecycle of ['deprecated', 'all'] as const) {
      expect(await getImpact(app, { ontology_kind: 'skill_area', lifecycle })).toEqual({
        ...report,
        lifecycle,
      });
    }
  });

  it.each(['head', 'declaration CAS', 'target edge'] as const)(
    'fails closed without scanning when current evidence is corrupt at the %s',
    async (corruption) => {
      const { app, token, deps, root } = await buildTestApp();
      const v1 = await createPackage(app, token, packageInput(`invalid-current/${corruption}/v1`));
      const v2 = await createPackage(app, token, packageInput(`invalid-current/${corruption}/v2`, {
        predecessor: v1.ontology_version,
        document: { kind: 'skill_area', concepts: [{ id: 'changed' }], disjoint: [] },
      }));
      const declared = await declareCurrent(app, token, {
        declaration_id: 'invalid-current',
        action: 'declare',
        ontology_version: v2.ontology_version,
        expected: null,
      });
      await seedCertified(deps, {
        entity_type: 'SKILL_VERSION',
        logical_key: 'skill:invalid-current',
        lifecycle_status: 'certified',
        ontology_package: v1,
      });
      const head = await deps.graph.getNode(CURRENT_HEAD_URN);
      expect(head).not.toBeNull();
      const declarationPath = casPath(root, declared.declaration_sha256);
      const declarationBytes = await readFile(declarationPath);
      try {
        if (corruption === 'head') {
          await deps.graph.upsertNode({
            ...head!,
            properties: { ...head!.properties, revision: 'not-a-revision' },
          });
        } else if (corruption === 'declaration CAS') {
          await writeFile(declarationPath, '{"corrupt":true}\n');
        } else {
          await deps.graph.upsertEdge({
            from_urn: declared.declaration_urn,
            to_urn: artifactUrn('0'.repeat(64)),
            predicate: CURRENT_TARGET_EDGE,
            properties: {},
          });
        }
        const graphBefore = await captureImpactGraph(deps);
        const casBefore = await captureCasObjects(root);
        const report = await getImpact(app);
        expect(report).toMatchObject({
          evaluated: false,
          ontology_kind: 'skill_area',
          lifecycle: 'certified',
          current: {
            ontology_kind: 'skill_area',
            status: 'invalid',
            declaration_sha256: null,
            ontology_package: null,
            reason: expect.any(String),
          },
          counts: emptyCounts(),
          items: [],
          drift_reports: [],
          total: 0,
        });
        expect(String(report.current.reason)).not.toBe('');
        expect(await getImpact(app, { ontology_kind: 'skill_area', lifecycle: 'all' })).toMatchObject({
          evaluated: false,
          lifecycle: 'all',
          current: { status: 'invalid' },
          counts: emptyCounts(),
          items: [],
          total: 0,
        });
        expect(await captureImpactGraph(deps)).toEqual(graphBefore);
        expect(await captureCasObjects(root)).toEqual(casBefore);
      } finally {
        if (corruption === 'head') {
          await deps.graph.upsertNode(head!);
        } else if (corruption === 'declaration CAS') {
          await writeFile(declarationPath, declarationBytes);
        }
      }
    },
  );

  it('invalidates a declared current target that becomes unreadable on the explicit second verification without writes', async () => {
    const { app, token, deps, root } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('current-race/v1'));
    const v2 = await createPackage(app, token, packageInput('current-race/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'raced-concept' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'current-race',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:current-race',
      lifecycle_status: 'certified',
      ontology_package: v1,
    });
    const graphBefore = await captureImpactGraph(deps);
    const casBefore = await captureCasObjects(root);
    const core = deps.registryCore as unknown as SnapshotResolver;
    const originalResolve = core.resolveOntologyPackageSnapshot;
    const resolvedVersions: string[] = [];
    let targetReads = 0;
    core.resolveOntologyPackageSnapshot = async (ontologyVersion) => {
      resolvedVersions.push(ontologyVersion);
      if (ontologyVersion === v2.ontology_version) {
        targetReads += 1;
        if (targetReads === 2) {
          throw new RegistryCoreError(
            'ONTOLOGY_PACKAGE_NOT_FOUND',
            'Injected current target disappearance after declaration verification.',
          );
        }
      }
      return await originalResolve.call(core, ontologyVersion);
    };
    try {
      const report = await withNoWrites(deps, async () => await getImpact(app));
      expect(resolvedVersions).toEqual([v2.ontology_version, v2.ontology_version]);
      expect(report).toMatchObject({
        evaluated: false,
        lifecycle: 'certified',
        current: {
          ontology_kind: 'skill_area',
          status: 'invalid',
          declaration_sha256: null,
          ontology_package: null,
          reason: expect.any(String),
        },
        counts: emptyCounts(),
        items: [],
        drift_reports: [],
      });
      expect(await captureImpactGraph(deps)).toEqual(graphBefore);
      expect(await captureCasObjects(root)).toEqual(casBefore);
    } finally {
      core.resolveOntologyPackageSnapshot = originalResolve;
    }
    expect(await getImpact(app)).toMatchObject({
      evaluated: true,
      total: 1,
      counts: { impacted_count: 1 },
    });
  });

  it('fails closed when current advances from v2 to v3 after the initial verification', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('end-race/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('end-race/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'initial-current' }], disjoint: [] },
    }));
    const v3 = await createPackage(app, token, packageInput('end-race/v3', {
      predecessor: v2.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'latest-current' }], disjoint: [] },
    }));
    const initial = await declareCurrent(app, token, {
      declaration_id: 'end-race-v2',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:end-race',
      lifecycle_status: 'certified',
      ontology_package: v1,
    });
    const core = deps.registryCore as unknown as EvidenceLoader;
    const originalLoader = core.loadExactOntologyCertificationEvidence;
    let advanced = false;
    let latest!: OntologyCurrentDeclaration;
    core.loadExactOntologyCertificationEvidence = async (publicationUrn, ontologyVersion, lifecycle) => {
      const evidence = await originalLoader.call(core, publicationUrn, ontologyVersion, lifecycle);
      if (!advanced) {
        advanced = true;
        latest = await declareCurrent(app, token, {
          declaration_id: 'end-race-v3',
          action: 'declare',
          ontology_version: v3.ontology_version,
          expected: initial.declaration_sha256,
        });
      }
      return evidence;
    };
    try {
      const report = await getImpact(app);
      expect(advanced).toBe(true);
      expect(report).toMatchObject({
        evaluated: false,
        lifecycle: 'certified',
        counts: emptyCounts(),
        items: [],
        drift_reports: [],
        total: 0,
        current: {
          ontology_kind: 'skill_area',
          status: 'declared',
          declaration_sha256: latest.declaration_sha256,
          ontology_package: ontologyReference(v3),
          reason: 'Current ontology declaration changed during impact evaluation.',
        },
      });
      expect(currentStatus(await getCurrent(app)).current_declaration?.declaration_sha256)
        .toBe(latest.declaration_sha256);
    } finally {
      core.loadExactOntologyCertificationEvidence = originalLoader;
    }
    expect(await getImpact(app)).toMatchObject({
      evaluated: true,
      lifecycle: 'certified',
      total: 1,
      current: {
        declaration_sha256: latest.declaration_sha256,
        ontology_package: ontologyReference(v3),
      },
    });
  });

  it('requires matching digest-verified evidence and never assesses missing, corrupt, or mismatched evidence rows', async () => {
    const { app, token, deps, root } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('evidence-required/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('evidence-required/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'evidence-required-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const valid = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:valid-evidence',
      lifecycle_status: 'certified',
      ontology_package: v1,
    });
    await seedVersion(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:missing-evidence',
      lifecycle_status: 'certified',
      certified: true,
      certification_ontology_version: v1.ontology_version,
      recertification_hint: 'does_not_replace_certification_evidence',
    });
    const corrupt = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:corrupt-evidence',
      lifecycle_status: 'certified',
      ontology_package: v1,
    });
    await seedCertified(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:wrong-role',
      lifecycle_status: 'certified',
      ontology_package: v1,
      evidence: { role: 'validation_report' },
    });
    await seedCertified(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:wrong-publication',
      lifecycle_status: 'certified',
      ontology_package: v1,
      evidence: { publication_urn: 'urn:sg:skill-version:skill:other@v1' },
    });
    await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:wrong-policy',
      lifecycle_status: 'certified',
      ontology_package: v1,
      evidence: { policy_version: 'different/policy-v1' },
    });
    await seedCertified(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:wrong-version',
      lifecycle_status: 'certified',
      ontology_package: v1,
      evidence: { ontologyVersion: v2.ontology_version },
    });
    await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:wrong-logical-key',
      lifecycle_status: 'certified',
      ontology_package: v1,
      evidence: { logical_key: 'skill:somebody-else' },
    });
    await seedCertified(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:wrong-certifier',
      lifecycle_status: 'certified',
      ontology_package: v1,
      evidence: { certified_by: 'another-certifier' },
    });
    await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:missing-expiry-binding',
      lifecycle_status: 'certified',
      ontology_package: v1,
      certification_expires_at: '2035-01-01T00:00:00.000Z',
      evidence: { certification_expires_at: null },
    });
    await seedCertified(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:unexpected-expiry-binding',
      lifecycle_status: 'certified',
      ontology_package: v1,
      evidence: { certification_expires_at: '2035-01-01T00:00:00.000Z' },
    });
    const wrongPointerSha = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:wrong-pointer-sha',
      lifecycle_status: 'certified',
      ontology_package: v1,
    });
    await deps.graph.upsertNode({
      ...wrongPointerSha.node,
      properties: {
        ...wrongPointerSha.node.properties,
        certification_evidence_sha256: 'f'.repeat(64),
      },
    });
    const wrongArtifactRole = await seedCertified(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:wrong-artifact-role',
      lifecycle_status: 'certified',
      ontology_package: v1,
    });
    const artifactNode = await deps.graph.getNode(wrongArtifactRole.evidence.artifact_urn);
    expect(artifactNode).not.toBeNull();
    await deps.graph.upsertNode({
      ...artifactNode!,
      properties: { ...artifactNode!.properties, governance_role: 'validation_report' },
    });
    const corruptPath = casPath(root, corrupt.evidence.sha256);
    await writeFile(corruptPath, '{"tampered":true}\n');
    try {
      const report = await getImpact(app);
      expectCounts(report, {
        scanned_count: 13,
        evidence_invalid_count: 12,
        impacted_count: 1,
      });
      expect(report.total).toBe(1);
      expect(report.items[0]).toMatchObject({
        publication_urn: valid.node.urn,
        logical_key: 'skill:valid-evidence',
        ...expectedEvidenceFields(valid.evidence),
        assessment: 'drift_detected',
        drift_ref: {
          bound_ontology_version: v1.ontology_version,
          changes_sha256: expect.any(String),
        },
      });
      expect(report.drift_reports).toHaveLength(1);
    } finally {
      await writeFile(corruptPath, corrupt.evidence.bytes);
    }
  });

  it('uses the current evidence pointer rather than artifact URN ordering or historical edges', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('evidence-tuples/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('evidence-tuples/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'evidence-tuples-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const agreeing = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:agreeing-evidence',
      lifecycle_status: 'certified',
      ontology_package: v1,
      certified_at: '2025-01-01T00:00:00.000Z',
    });
    const historical = await seedEvidence(
      deps,
      agreeing.node.urn,
      'skill:agreeing-evidence',
      v1,
      { payloadOverrides: { certification_note: 'historical evidence' } },
    );
    // Whichever digest sorts later becomes the pointer-selected current
    // artifact; the other exact tuple remains a smaller historical edge.
    const selected = compareText(historical.artifact_urn, agreeing.evidence.artifact_urn) < 0
      ? agreeing.evidence
      : historical;
    if (selected.sha256 === historical.sha256) {
      await pointVersionAtEvidence(deps, agreeing.node, historical);
    }
    const historicalArtifact = selected.sha256 === agreeing.evidence.sha256
      ? historical
      : agreeing.evidence;
    expect(compareText(historicalArtifact.artifact_urn, selected.artifact_urn)).toBeLessThan(0);

    const missingPointer = await seedCertified(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:missing-pointer',
      lifecycle_status: 'certified',
      ontology_package: v1,
      certified_at: '2025-02-01T00:00:00.000Z',
    });
    const withoutPointer = { ...missingPointer.node.properties };
    delete withoutPointer['certification_evidence_artifact_urn'];
    delete withoutPointer['certification_evidence_sha256'];
    await deps.graph.upsertNode({ ...missingPointer.node, properties: withoutPointer });

    const report = await getImpact(app);
    expectCounts(report, { scanned_count: 2, evidence_invalid_count: 1, impacted_count: 1 });
    expect(report.total).toBe(1);
    expect(report.items[0]).toMatchObject({
      publication_urn: agreeing.node.urn,
      ...expectedEvidenceFields(selected),
      assessment: 'drift_detected',
    });
    expect(report.drift_reports).toHaveLength(1);
    expect(report.items.some((item) => item.publication_urn === missingPointer.node.urn)).toBe(false);
    expect((await deps.graph.listEdgesFrom(agreeing.node.urn, CERTIFICATION_EVIDENCE_EDGE))
      .map((edge) => edge.to_urn)).toEqual(expect.arrayContaining([
        agreeing.evidence.artifact_urn,
        historical.artifact_urn,
      ]));
  });

  it('rejects a stale current pointer when newer evidence lacks ontology fingerprints despite an exact historical artifact', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('stale-pointer/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('stale-pointer/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'stale-pointer-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const stale = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:stale-pointer',
      lifecycle_status: 'certified',
      ontology_package: v1,
    });
    const incomplete = await seedEvidence(
      deps,
      stale.node.urn,
      'skill:stale-pointer',
      v1,
      { omitOntologyFingerprints: true, payloadOverrides: { certification_note: 'incomplete renewal' } },
    );
    await pointVersionAtEvidence(deps, stale.node, incomplete);

    const report = await getImpact(app);
    expectCounts(report, { scanned_count: 1, evidence_invalid_count: 1 });
    expect(report.items).toEqual([]);
    expect(report.drift_reports).toEqual([]);
    expect(report.total).toBe(0);
  });

  it('evaluates registry_shape impact with exact drift and classifies other-kind evidence as mismatch', async () => {
    const { app, token, deps } = await buildTestApp();
    const shapeV1 = await createPackage(app, token, packageInput('shape-impact/v1', {
      kind: 'registry_shape',
      document: { kind: 'registry_shape', concepts: [{ id: 'lifecycle' }], disjoint: [] },
    }));
    const shapeV2 = await createPackage(app, token, packageInput('shape-impact/v2', {
      kind: 'registry_shape',
      predecessor: shapeV1.ontology_version,
      document: {
        kind: 'registry_shape',
        concepts: [{ id: 'lifecycle' }, { id: 'provenance' }],
        disjoint: [],
      },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'shape-impact-current',
      ontology_kind: 'registry_shape',
      action: 'declare',
      ontology_version: shapeV2.ontology_version,
      expected: null,
    });
    const skillAreaPackage = await createPackage(app, token, packageInput('shape-impact/skill-area', {
      document: { kind: 'skill_area', concepts: [{ id: 'domain' }], disjoint: [] },
    }));
    const driftBound = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:shape-impact',
      lifecycle_status: 'certified',
      ontology_package: shapeV1,
    });
    const mismatchBound = await seedCertified(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:shape-impact',
      lifecycle_status: 'certified',
      ontology_package: skillAreaPackage,
    });

    const report = await getImpact(app, { ontology_kind: 'registry_shape' });
    expect(report.ontology_kind).toBe('registry_shape');
    expect(report.evaluated).toBe(true);
    expect(report.current).toMatchObject({
      ontology_kind: 'registry_shape',
      status: 'declared',
      declaration_sha256: expect.stringMatching(/^[0-9a-f]{64}$/),
    });
    expectCounts(report, {
      scanned_count: 2,
      impacted_count: 1,
      evidence_mismatch_count: 1,
    });
    const driftItem = report.items.find((item) => item.publication_urn === driftBound.node.urn);
    expect(driftItem).toMatchObject({
      assessment: 'drift_detected',
      bound_ontology_version: shapeV1.ontology_version,
      reasons: ['operator_current_ontology_differs'],
    });
    expect(driftItem?.drift_ref?.changes_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(report.drift_reports).toHaveLength(1);
    expect(report.drift_reports[0]?.report.ontology_kind).toBe('registry_shape');
    const mismatchItem = report.items.find((item) => item.publication_urn === mismatchBound.node.urn);
    expect(mismatchItem).toMatchObject({
      assessment: 'evidence_mismatch',
      reasons: ['ontology_evidence_kind_mismatch'],
      reason: 'Certification evidence is bound to an ontology kind outside registry_shape impact scope.',
    });
  });

  it('records exact registry_shape fingerprints through real certification and evaluates drift', async () => {
    const { app, token, deps } = await buildTestApp();
    const shapeV1 = await createPackage(app, token, packageInput('shape-real/v1', {
      kind: 'registry_shape',
      document: { kind: 'registry_shape', concepts: [{ id: 'lifecycle' }], disjoint: [] },
    }));
    const shapeV2 = await createPackage(app, token, packageInput('shape-real/v2', {
      kind: 'registry_shape',
      predecessor: shapeV1.ontology_version,
      document: {
        kind: 'registry_shape',
        concepts: [{ id: 'lifecycle' }, { id: 'provenance' }],
        disjoint: [],
      },
    }));
    const skillKey = 'skill:registry-shape-real';
    const basePath = `/v1/skills/${encodeURIComponent(skillKey)}/versions/1`;
    const draft = await postJson(app, token, `/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
      author: AUTHOR,
      artifact: {
        content: '# registry shape certified skill',
        original_path: 'skills/registry-shape-real.md',
      },
      governance: { ontology_version: shapeV1.ontology_version },
    });
    expect(draft.status, await draft.clone().text()).toBe(200);
    for (const action of ['validate', 'publish']) {
      const response = await postJson(app, token, `${basePath}/${action}`, { author: AUTHOR });
      expect(response.status, `${action}: ${await response.clone().text()}`).toBe(200);
    }
    const certify = await postJson(app, token, `${basePath}/certify`, {
      author: AUTHOR,
      governance: { ontology_version: shapeV1.ontology_version },
    });
    expect(certify.status, await certify.clone().text()).toBe(200);

    const versionNode = await deps.graph.getNode(skillVersionUrn(skillKey, 1));
    const evidenceSha = String(versionNode?.properties['certification_evidence_sha256'] ?? '');
    const storedEvidence = await deps.registryCas.getBySha256(evidenceSha);
    expect(storedEvidence?.digest_verified).toBe(true);
    const evidenceEnvelope = JSON.parse(Buffer.from(storedEvidence?.bytes ?? []).toString('utf8')) as {
      payload: Record<string, unknown>;
    };
    expect(evidenceEnvelope.payload).toMatchObject({
      ontology_version: shapeV1.ontology_version,
      ontology_package_artifact_urn: shapeV1.artifact_urn,
      ontology_package_sha256: shapeV1.sha256,
      ontology_canonical_rdf_sha256: shapeV1.canonical_rdf_sha256,
    });

    await declareCurrent(app, token, {
      declaration_id: 'shape-real-current',
      ontology_kind: 'registry_shape',
      action: 'declare',
      ontology_version: shapeV2.ontology_version,
      expected: null,
    });
    const report = await getImpact(app, { ontology_kind: 'registry_shape' });
    expectCounts(report, { scanned_count: 1, impacted_count: 1 });
    expect(report.items[0]).toMatchObject({
      logical_key: skillKey,
      lifecycle_status: 'certified',
      bound_ontology_version: shapeV1.ontology_version,
      assessment: 'drift_detected',
      reasons: ['operator_current_ontology_differs'],
      certification_evidence_sha256: evidenceSha,
    });
    expect(report.drift_reports).toHaveLength(1);
    expect(report.drift_reports[0]?.report.ontology_kind).toBe('registry_shape');
  });

  it('maps a corrupt governance-supplied ontology package to 400 during certification', async () => {
    const { app, token, root } = await buildTestApp();
    const pkg = await createPackage(app, token, packageInput('corrupt-cert-ontology/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'domain' }], disjoint: [] },
    }));
    const skillKey = 'skill:corrupt-cert-ontology';
    const basePath = `/v1/skills/${encodeURIComponent(skillKey)}/versions/1`;
    const draft = await postJson(app, token, `/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
      author: AUTHOR,
      artifact: {
        content: '# corrupt certification ontology target',
        original_path: 'skills/corrupt-cert-ontology.md',
      },
    });
    expect(draft.status, await draft.clone().text()).toBe(200);
    for (const action of ['validate', 'publish']) {
      const response = await postJson(app, token, `${basePath}/${action}`, { author: AUTHOR });
      expect(response.status, `${action}: ${await response.clone().text()}`).toBe(200);
    }
    await writeFile(join(root, 'objects', pkg.sha256.slice(0, 2), pkg.sha256), '{"tampered":true}');
    const certify = await postJson(app, token, `${basePath}/certify`, {
      author: AUTHOR,
      governance: { ontology_version: pkg.ontology_version },
    });
    expect(certify.status).toBe(400);
    await expect(certify.json()).resolves.toMatchObject({
      error: { code: 'ONTOLOGY_PACKAGE_INVALID' },
    });
  });

  it('fails closed for registry_shape impact when no current declaration is available', async () => {
    const { app } = await buildTestApp();
    const report = await getImpact(app, { ontology_kind: 'registry_shape' });
    expect(report).toMatchObject({
      evaluated: false,
      ontology_kind: 'registry_shape',
      current: {
        ontology_kind: 'registry_shape',
        status: 'undeclared',
      },
      items: [],
      drift_reports: [],
      total: 0,
    });
  });

  it('reports legal registry_shape certification evidence as a soft skill_area evidence mismatch', async () => {
    const { app, token, deps } = await buildTestApp();
    const registryShape = await createPackage(app, token, packageInput('registry-evidence/v1', {
      kind: 'registry_shape',
      document: { kind: 'registry_shape', concepts: [{ id: 'lifecycle' }], disjoint: [] },
    }));
    const current = await createPackage(app, token, packageInput('registry-evidence/current-v2', {
      document: { kind: 'skill_area', concepts: [{ id: 'current' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'registry-evidence-current',
      action: 'declare',
      ontology_version: current.ontology_version,
      expected: null,
    });
    const bound = await seedCertified(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:registry-evidence',
      lifecycle_status: 'certified',
      ontology_package: registryShape,
    });

    const report = await getImpact(app);
    expectCounts(report, { scanned_count: 1, evidence_mismatch_count: 1 });
    expect(report.drift_reports).toEqual([]);
    expect(report.items[0]).toEqual({
      publication_urn: bound.node.urn,
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:registry-evidence',
      version: 1,
      lifecycle_status: 'certified',
      certified_at: null,
      certification_expires_at: null,
      version_ontology_version: registryShape.ontology_version,
      certification_ontology_version: registryShape.ontology_version,
      bound_ontology_version: registryShape.ontology_version,
      certification_policy_version: CERTIFICATION_POLICY,
      ...expectedEvidenceFields(bound.evidence),
      assessment: 'evidence_mismatch',
      reasons: ['ontology_evidence_kind_mismatch'],
      drift_ref: null,
      reason: 'Certification evidence is bound to an ontology kind outside skill_area impact scope.',
    });
  });

  it('reports evidence_mismatch instead of drift when the resolved package differs from evidence fingerprints', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('evidence-mismatch/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('evidence-mismatch/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'evidence-mismatch-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const mismatch = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:evidence-mismatch',
      lifecycle_status: 'certified',
      ontology_package: v1,
      evidence: { fingerprintPackage: v2 },
    });

    const report = await getImpact(app);
    expectCounts(report, { scanned_count: 1, evidence_mismatch_count: 1 });
    expect(report.total).toBe(1);
    expect(report.items[0]).toEqual({
      publication_urn: mismatch.node.urn,
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:evidence-mismatch',
      version: 1,
      lifecycle_status: 'certified',
      certified_at: null,
      certification_expires_at: null,
      version_ontology_version: v1.ontology_version,
      certification_ontology_version: v1.ontology_version,
      bound_ontology_version: v1.ontology_version,
      certification_policy_version: CERTIFICATION_POLICY,
      ...expectedEvidenceFields(mismatch.evidence),
      assessment: 'evidence_mismatch',
      reasons: ['ontology_evidence_package_mismatch'],
      drift_ref: null,
      reason: 'Certification evidence fingerprints do not match the resolved ontology package.',
    });
  });

  it('reports missing and corrupt bound packages as unreadable while preserving corrupt evidence and graph state', async () => {
    const { app, token, deps, root } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('unreadable-base/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('unreadable-base/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    const corruptPkg = await createPackage(app, token, packageInput('unreadable-base/corrupt-v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'corrupt-old' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'unreadable-base-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const drifted = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:readable',
      lifecycle_status: 'certified',
      ontology_package: v1,
      certified_at: '2025-01-01T00:00:00.000Z',
    });
    const missing = await seedVersion(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:missing-package',
      lifecycle_status: 'certified',
      certified: true,
      certification_ontology_version: 'unreadable-base/missing-v1',
      certified_at: '2025-02-01T00:00:00.000Z',
    });
    const missingEvidence = await seedEvidence(deps, missing.urn, missing.properties['agent_key'] as string, v2, {
      ontologyVersion: 'unreadable-base/missing-v1',
    });
    await pointVersionAtEvidence(deps, missing, missingEvidence);
    const corrupt = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:corrupt-package',
      lifecycle_status: 'certified',
      ontology_package: corruptPkg,
      certified_at: '2025-03-01T00:00:00.000Z',
    });
    await seedVersion(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:no-evidence',
      lifecycle_status: 'certified',
      certified: true,
      certification_ontology_version: v1.ontology_version,
      certified_at: '2025-04-01T00:00:00.000Z',
    });
    const graphBeforeCorruption = await captureImpactGraph(deps);
    const casBeforeCorruption = await captureCasObjects(root);
    const corruptObjectPath = casPath(root, corruptPkg.sha256);
    const originalPackageBytes = await readFile(corruptObjectPath);
    try {
      await writeFile(corruptObjectPath, '{"tampered":true}\n');
      const corruptGraph = await captureImpactGraph(deps);
      const corruptCas = await captureCasObjects(root);
      const report = await getImpact(app);
      expectCounts(report, {
        scanned_count: 4,
        evidence_invalid_count: 1,
        impacted_count: 1,
        unreadable_count: 2,
      });
      expect(report.total).toBe(3);
      const unreadable = report.items.filter((item) => item.assessment === 'ontology_unreadable');
      expect(unreadable).toHaveLength(2);
      expect(unreadable).toEqual(expect.arrayContaining([
        expect.objectContaining({
          publication_urn: missing.urn,
          bound_ontology_version: 'unreadable-base/missing-v1',
          ...expectedEvidenceFields(missingEvidence),
          assessment: 'ontology_unreadable',
          reasons: ['bound_ontology_unreadable'],
          drift_ref: null,
          reason: 'Bound ontology package evidence is missing or invalid.',
        }),
        expect.objectContaining({
          publication_urn: corrupt.node.urn,
          bound_ontology_version: corruptPkg.ontology_version,
          ...expectedEvidenceFields(corrupt.evidence),
          assessment: 'ontology_unreadable',
          reasons: ['bound_ontology_unreadable'],
          drift_ref: null,
          reason: 'Bound ontology package evidence is missing or invalid.',
        }),
      ]));
      expect(report.items.find((item) => item.publication_urn === drifted.node.urn))
        .toMatchObject({ assessment: 'drift_detected' });
      expect(await captureImpactGraph(deps)).toEqual(corruptGraph);
      expect(await captureCasObjects(root)).toEqual(corruptCas);
    } finally {
      await writeFile(corruptObjectPath, originalPackageBytes);
    }
    expect(await captureImpactGraph(deps)).toEqual(graphBeforeCorruption);
    expect(await captureCasObjects(root)).toEqual(casBeforeCorruption);
    expect(currentStatus(await getCurrent(app)).current_ontology).toEqual(ontologyReference(v2));
  });

  it.each([
    { scope: 'certified candidate count', otherCandidates: 500, distinctOtherVersions: 1 },
    { scope: 'distinct ontology version count', otherCandidates: 100, distinctOtherVersions: 100 },
  ])('enforces the $scope budget before evidence evaluation and lets base_ontology_version narrow it', async ({ otherCandidates, distinctOtherVersions }) => {
    const { app, token, deps, root } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('budget/base-v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('budget/current-v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'budget-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const selected = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:budget-selected',
      lifecycle_status: 'certified',
      ontology_package: v1,
    });
    for (let index = 0; index < otherCandidates; index += 1) {
      const ontologyVersion = distinctOtherVersions === 1
        ? 'budget/other/v1'
        : `budget/other/v${index}`;
      await seedVersion(deps, {
        entity_type: 'AGENT_VERSION',
        logical_key: `agent:budget-${String(index).padStart(3, '0')}`,
        lifecycle_status: 'certified',
        certified: true,
        ontology_version: ontologyVersion,
        certification_ontology_version: ontologyVersion,
      });
    }
    const graphBefore = await captureImpactGraph(deps);
    const casBefore = await captureCasObjects(root);

    await withNoWrites(deps, async () => {
      const tooLarge = await app.request(impactPath());
      expect(tooLarge.status).toBe(413);
      await expect(tooLarge.json()).resolves.toEqual({
        error: {
          code: 'ONTOLOGY_RECERTIFICATION_IMPACT_TOO_LARGE',
          message: 'Ontology recertification impact scope is too large; narrow lifecycle, entity_type, or base_ontology_version.',
        },
      });
      const filtered = await getImpact(app, {
        ontology_kind: 'skill_area',
        base_ontology_version: v1.ontology_version,
      });
      expect(filtered.base_ontology_version).toBe(v1.ontology_version);
      expectCounts(filtered, {
        scanned_count: otherCandidates + 1,
        skipped_count: otherCandidates,
        impacted_count: 1,
      });
      expect(filtered.items.map((item) => item.publication_urn)).toEqual([selected.node.urn]);
    });

    expect(await captureImpactGraph(deps)).toEqual(graphBefore);
    expect(await captureCasObjects(root)).toEqual(casBefore);
  });

  it('fails fast while scanning candidate 501 instead of evaluating all 601 certified fixtures', async () => {
    const { app, token, deps, root } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('fail-fast/base-v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('fail-fast/current-v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'fail-fast-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const selected = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:fail-fast-selected',
      lifecycle_status: 'certified',
      ontology_package: v1,
    });
    for (let index = 0; index < 600; index += 1) {
      await seedVersion(deps, {
        entity_type: 'AGENT_VERSION',
        logical_key: `agent:fail-fast-${String(index).padStart(3, '0')}`,
        lifecycle_status: 'certified',
        certified: true,
        ontology_version: 'fail-fast/other-v1',
        certification_ontology_version: 'fail-fast/other-v1',
      });
    }
    const graphBefore = await captureImpactGraph(deps);
    const casBefore = await captureCasObjects(root);
    const originalList = deps.graph.listNodesByType;
    let lifecycleReads = 0;
    deps.graph.listNodesByType = async (entityType, options) => {
      const nodes = await originalList.call(deps.graph, entityType, options);
      return nodes.map((node) => {
        const lifecycleStatus = node.properties['lifecycle_status'];
        Object.defineProperty(node.properties, 'lifecycle_status', {
          configurable: true,
          enumerable: true,
          get() {
            lifecycleReads += 1;
            return lifecycleStatus;
          },
        });
        return node;
      });
    };
    try {
      await withNoWrites(deps, async () => {
        const tooLarge = await app.request(impactPath());
        expect(tooLarge.status).toBe(413);
        await expect(tooLarge.json()).resolves.toMatchObject({
          error: { code: 'ONTOLOGY_RECERTIFICATION_IMPACT_TOO_LARGE' },
        });
        expect(lifecycleReads).toBe(501);
        const readsAtBudgetFailure = lifecycleReads;

        const filtered = await getImpact(app, {
          ontology_kind: 'skill_area',
          base_ontology_version: v1.ontology_version,
        });
        expect(lifecycleReads - readsAtBudgetFailure).toBe(601);
        expectCounts(filtered, {
          scanned_count: 601,
          skipped_count: 600,
          impacted_count: 1,
        });
        expect(filtered.items.map((item) => item.publication_urn)).toEqual([selected.node.urn]);
      });
    } finally {
      deps.graph.listNodesByType = originalList;
    }
    expect(await captureImpactGraph(deps)).toEqual(graphBefore);
    expect(await captureCasObjects(root)).toEqual(casBefore);
  });

  it('orders invalid and null certification dates first, then parsed timestamps chronologically, with URN ties', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('ordering/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('ordering/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'ordering-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const orderedFixtures: VersionFixture[] = [
      { entity_type: 'AGENT_VERSION', logical_key: 'agent:a-invalid', lifecycle_status: 'certified', certified_at: 'not-a-date' },
      { entity_type: 'AGENT_VERSION', logical_key: 'agent:a-undated', lifecycle_status: 'certified', certified_at: null },
      { entity_type: 'SKILL_VERSION', logical_key: 'skill:z-undated', lifecycle_status: 'certified', certified_at: '' },
      { entity_type: 'AGENT_VERSION', logical_key: 'agent:a-offset-earlier', lifecycle_status: 'certified', certified_at: '2024-01-01T01:00:00+02:00' },
      { entity_type: 'AGENT_VERSION', logical_key: 'agent:a-old', lifecycle_status: 'certified', certified_at: '2024-01-01T00:00:00.000Z' },
      { entity_type: 'SKILL_VERSION', logical_key: 'skill:z-old', lifecycle_status: 'certified', certified_at: '2024-01-01T00:00:00.000Z' },
      { entity_type: 'AGENT_VERSION', logical_key: 'agent:a-offset-later', lifecycle_status: 'certified', certified_at: '2023-12-31T23:30:00-01:00' },
      { entity_type: 'SKILL_VERSION', logical_key: 'skill:middle', lifecycle_status: 'certified', certified_at: '2025-01-01T00:00:00.000Z' },
      { entity_type: 'AGENT_VERSION', logical_key: 'agent:newest', lifecycle_status: 'certified', certified_at: '2026-01-01T00:00:00.000Z' },
    ];
    for (const fixture of [...orderedFixtures].reverse()) {
      await seedCertified(deps, { ...fixture, ontology_package: v1 });
    }
    const expectedUrns = orderedFixtures.map((fixture) => fixture.entity_type === 'SKILL_VERSION'
      ? skillVersionUrn(fixture.logical_key, 1)
      : agentVersionUrn(fixture.logical_key, 1));
    const all = await getImpact(app);
    expect(all.items.map((item) => item.publication_urn)).toEqual(expectedUrns);
    expect(all).toMatchObject({ total: 9, limit: 25, offset: 0 });
    expectCounts(all, { scanned_count: 9, impacted_count: 9 });

    const page = await getImpact(app, { ontology_kind: 'skill_area', limit: 2, offset: 2 });
    expect(page.items.map((item) => item.publication_urn)).toEqual(expectedUrns.slice(2, 4));
    expect(page).toMatchObject({ total: 9, limit: 2, offset: 2 });
    expectCounts(page, { scanned_count: 9, impacted_count: 9 });
    expect(page.drift_reports).toHaveLength(1);
    expect(page.drift_reports[0]?.bound_ontology_version).toBe(v1.ontology_version);

    const beyond = await getImpact(app, { ontology_kind: 'skill_area', limit: 200, offset: 99 });
    expect(beyond).toMatchObject({ items: [], drift_reports: [], total: 9, limit: 200, offset: 99 });
    expectCounts(beyond, { scanned_count: 9, impacted_count: 9 });
    expect(await getImpact(app)).toEqual(all);
  });

  it('refuses combined drift report serialization above 1MiB without mutating state', async () => {
    const { app, token, deps, root } = await buildTestApp();
    const targetDocument: OntologyDocument = {
      kind: 'skill_area',
      concepts: Array.from({ length: 200 }, (_, index) => ({
        id: `target-${index}-${'t'.repeat(520)}`,
      })),
      disjoint: [],
    };
    const current = await createPackage(app, token, packageInput('report-budget/current-v1', {
      document: targetDocument,
    }));
    await declareCurrent(app, token, {
      declaration_id: 'report-budget-current',
      action: 'declare',
      ontology_version: current.ontology_version,
      expected: null,
    });
    const baseVersions: string[] = [];
    for (let baseIndex = 0; baseIndex < 8; baseIndex += 1) {
      const pkg = await createPackage(app, token, packageInput(`report-budget/base-v${baseIndex}`, {
        document: {
          kind: 'skill_area',
          concepts: Array.from({ length: 200 }, (_, conceptIndex) => ({
            id: `base-${baseIndex}-${conceptIndex}-${'b'.repeat(520)}`,
          })),
          disjoint: [],
        },
      }));
      baseVersions.push(pkg.ontology_version);
      await seedCertified(deps, {
        entity_type: 'SKILL_VERSION',
        logical_key: `skill:report-budget-${baseIndex}`,
        lifecycle_status: 'certified',
        ontology_package: pkg,
      });
    }
    const graphBefore = await captureImpactGraph(deps);
    const casBefore = await captureCasObjects(root);
    await withNoWrites(deps, async () => {
      for (const path of [
        impactPath(),
        // The cap applies to evaluation-wide serialization, not only the page.
        impactPath({ ontology_kind: 'skill_area', limit: 1, offset: 100 }),
      ]) {
        const response = await app.request(path);
        expect(response.status).toBe(413);
        await expect(response.json()).resolves.toEqual({
          error: {
            code: 'ONTOLOGY_RECERTIFICATION_IMPACT_TOO_LARGE',
            message: 'Ontology recertification impact scope is too large; narrow lifecycle, entity_type, or base_ontology_version.',
          },
        });
      }
      const narrowed = await getImpact(app, {
        ontology_kind: 'skill_area',
        base_ontology_version: baseVersions[0]!,
        limit: 1,
      });
      expect(narrowed.base_ontology_version).toBe(baseVersions[0]);
      expectCounts(narrowed, {
        scanned_count: 8,
        skipped_count: 7,
        impacted_count: 1,
      });
      expect(narrowed.drift_reports).toHaveLength(1);
      expect(narrowed.drift_reports[0]?.bound_ontology_version).toBe(baseVersions[0]);
    });
    expect(await captureImpactGraph(deps)).toEqual(graphBefore);
    expect(await captureCasObjects(root)).toEqual(casBefore);
  });

  it('loads the fresh pointer and certification metadata when same-ontology recertification interleaves with the scan', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('interleaving/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('interleaving/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    expect((await postJson(app, token, '/v1/policy-packages', {
      policy_version: CERTIFICATION_POLICY,
      author: AUTHOR,
      shapes: {
        shapes: [{ id: 'policy/interleaving', target: { entity_type: 'SKILL_VERSION' } }],
        required_ontology_version: v1.ontology_version,
      },
    })).status).toBe(201);
    await declareCurrent(app, token, {
      declaration_id: 'interleaving-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const skillKey = 'skill:interleaving';
    const basePath = `/v1/skills/${encodeURIComponent(skillKey)}/versions/1`;
    const draft = await postJson(app, token, `/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
      author: AUTHOR,
      artifact: {
        content: '# interleaved recertification',
        original_path: 'skills/interleaving.md',
      },
      governance: {
        policy_version: CERTIFICATION_POLICY,
        ontology_version: v1.ontology_version,
      },
    });
    expect(draft.status, await draft.clone().text()).toBe(200);
    for (const action of ['validate', 'publish']) {
      const response = await postJson(app, token, `${basePath}/${action}`, { author: AUTHOR });
      expect(response.status, `${action}: ${await response.clone().text()}`).toBe(200);
    }
    const certify = await postJson(app, token, `${basePath}/certify`, {
      author: AUTHOR,
      governance: { certification_expires_at: '2035-01-01T00:00:00.000Z' },
    });
    expect(certify.status, await certify.clone().text()).toBe(200);
    const publicationUrn = skillVersionUrn(skillKey, 1);
    const initialPointer = await expectDurableEvidencePointer(deps, publicationUrn, skillKey, v1);
    const initialMetadata = await deps.graph.getNode(publicationUrn);
    const freshExpiry = '2036-01-01T00:00:00.000Z';
    const core = deps.registryCore as unknown as EvidenceLoader;
    const originalLoader = core.loadExactOntologyCertificationEvidence;
    let interleaved = false;
    core.loadExactOntologyCertificationEvidence = async (evidencePublicationUrn, ontologyVersion, scope) => {
      if (!interleaved) {
        interleaved = true;
        const renewed = await postJson(app, token, `${basePath}/recertify`, {
          author: AUTHOR,
          governance: {
            policy_version: CERTIFICATION_POLICY,
            ontology_version: v1.ontology_version,
            certification_expires_at: freshExpiry,
          },
        });
        expect(renewed.status, await renewed.clone().text()).toBe(200);
      }
      return await originalLoader.call(core, evidencePublicationUrn, ontologyVersion, scope);
    };
    try {
      const report = await getImpact(app);
      expect(interleaved).toBe(true);
      const freshMetadata = await deps.graph.getNode(publicationUrn);
      const freshPointer = await expectDurableEvidencePointer(deps, publicationUrn, skillKey, v1);
      expect(freshPointer.sha256).not.toBe(initialPointer.sha256);
      expect(report).toMatchObject({
        evaluated: true,
        total: 1,
        counts: { scanned_count: 1, impacted_count: 1 },
      });
      expect(report.items[0]).toMatchObject({
        publication_urn: publicationUrn,
        certification_evidence_artifact_urn: freshPointer.artifact_urn,
        certification_evidence_sha256: freshPointer.sha256,
        certified_at: freshMetadata?.properties['certified_at'],
        certification_expires_at: freshExpiry,
        certification_policy_version: CERTIFICATION_POLICY,
        certification_ontology_version: v1.ontology_version,
        version_ontology_version: v1.ontology_version,
        assessment: 'drift_detected',
      });
      expect(report.items[0]?.certified_at).not.toBe(initialMetadata?.properties['certified_at']);
      expect(freshMetadata?.properties['certification_policy_version']).toBe(CERTIFICATION_POLICY);
      expect(report.drift_reports).toHaveLength(1);
    } finally {
      core.loadExactOntologyCertificationEvidence = originalLoader;
    }
  });

  it('writes durable current evidence pointers on skill and agent certification and rotates them on recertification', async () => {
    const { app, token, deps } = await buildTestApp();
    const pkg = await createPackage(app, token, packageInput('lifecycle-pointers/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'stable' }], disjoint: [] },
    }));
    expect((await postJson(app, token, '/v1/policy-packages', {
      policy_version: CERTIFICATION_POLICY,
      author: AUTHOR,
      shapes: {
        shapes: [{ id: 'policy/pointer-lifecycle', target: { entity_type: 'SKILL_VERSION' } }],
        required_ontology_version: pkg.ontology_version,
      },
    })).status).toBe(201);
    await declareCurrent(app, token, {
      declaration_id: 'lifecycle-pointers-current',
      action: 'declare',
      ontology_version: pkg.ontology_version,
      expected: null,
    });

    const skillKey = 'skill:pointer-lifecycle';
    const skillPath = `/v1/skills/${encodeURIComponent(skillKey)}/versions/1`;
    const draft = await postJson(app, token, `/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
      author: AUTHOR,
      artifact: {
        content: '# pointer lifecycle skill',
        original_path: 'skills/pointer-lifecycle.md',
      },
      governance: {
        policy_version: CERTIFICATION_POLICY,
        ontology_version: pkg.ontology_version,
      },
    });
    expect(draft.status, await draft.clone().text()).toBe(200);
    for (const action of ['validate', 'publish']) {
      const response = await postJson(app, token, `${skillPath}/${action}`, { author: AUTHOR });
      expect(response.status, `${action}: ${await response.clone().text()}`).toBe(200);
    }
    const skillCertify = await postJson(app, token, `${skillPath}/certify`, {
      author: AUTHOR,
      governance: { certification_expires_at: '2035-01-01T00:00:00.000Z' },
    });
    expect(skillCertify.status, await skillCertify.clone().text()).toBe(200);
    await expect(skillCertify.json()).resolves.toMatchObject({
      result: {
        skill_version: {
          properties: {
            certification_evidence_artifact_urn: expect.any(String),
            certification_evidence_sha256: expect.any(String),
          },
        },
      },
    });
    const skillUrn = skillVersionUrn(skillKey, 1);
    const firstSkillPointer = await expectDurableEvidencePointer(deps, skillUrn, skillKey, pkg);
    const beforeFailure = await deps.graph.getNode(skillUrn);
    expect(beforeFailure).not.toBeNull();
    const invalidProperties = { ...beforeFailure!.properties };
    delete invalidProperties['source_path'];
    await deps.graph.upsertNode({ ...beforeFailure!, properties: invalidProperties });
    let failedSkillRenew: Response;
    try {
      failedSkillRenew = await postJson(app, token, `${skillPath}/recertify`, {
        author: AUTHOR,
        note: 'validation must not rotate current evidence',
      });
    } finally {
      await deps.graph.upsertNode(beforeFailure!);
    }
    expect(failedSkillRenew.status, await failedSkillRenew.clone().text()).toBe(200);
    await expect(failedSkillRenew.json()).resolves.toMatchObject({
      result: {
        skill_version: {
          properties: {
            revalidation_status: 'failed',
            certification_evidence_artifact_urn: firstSkillPointer.artifact_urn,
            certification_evidence_sha256: firstSkillPointer.sha256,
          },
        },
      },
    });
    expect(await expectDurableEvidencePointer(deps, skillUrn, skillKey, pkg))
      .toEqual(firstSkillPointer);
    expect(await deps.graph.listEdgesFrom(skillUrn, CERTIFICATION_EVIDENCE_EDGE))
      .toHaveLength(1);

    const skillRenew = await postJson(app, token, `${skillPath}/recertify`, {
      author: AUTHOR,
      note: 'rotate current skill evidence',
    });
    expect(skillRenew.status, await skillRenew.clone().text()).toBe(200);
    const renewedSkillPointer = await expectDurableEvidencePointer(deps, skillUrn, skillKey, pkg);
    expect(renewedSkillPointer.sha256).not.toBe(firstSkillPointer.sha256);
    expect((await deps.graph.listEdgesFrom(skillUrn, CERTIFICATION_EVIDENCE_EDGE))
      .map((edge) => edge.to_urn)).toEqual(expect.arrayContaining([
        firstSkillPointer.artifact_urn,
        renewedSkillPointer.artifact_urn,
      ]));
    const noopCertify = await postJson(app, token, `${skillPath}/certify`, {
      author: AUTHOR,
      note: 'already certified; evidence pointer must remain current',
    });
    expect(noopCertify.status, await noopCertify.clone().text()).toBe(200);
    await expect(noopCertify.json()).resolves.toMatchObject({
      task: { task: { properties: { status: 'noop' } } },
    });
    expect(await expectDurableEvidencePointer(deps, skillUrn, skillKey, pkg))
      .toEqual(renewedSkillPointer);
    expect(await deps.graph.listEdgesFrom(skillUrn, CERTIFICATION_EVIDENCE_EDGE))
      .toHaveLength(2);

    const agentKey = 'agent:pointer-lifecycle';
    const agentCreate = await postJson(app, token, '/v1/agents', {
      agent_key: agentKey,
      source_path: 'agents/pointer-lifecycle.md',
      artifact: {
        content: '# pointer lifecycle agent',
        original_path: 'agents/pointer-lifecycle.md',
      },
      governance: {
        policy_version: CERTIFICATION_POLICY,
        ontology_version: pkg.ontology_version,
      },
    });
    expect(agentCreate.status, await agentCreate.clone().text()).toBe(201);
    const agentDraft = await postJson(app, token, `/v1/agents/${encodeURIComponent(agentKey)}/drafts`, {
      author: AUTHOR,
      artifact: {
        content: '# pointer lifecycle agent v2',
        original_path: 'agents/pointer-lifecycle-v2.md',
      },
      governance: {
        policy_version: CERTIFICATION_POLICY,
        ontology_version: pkg.ontology_version,
      },
    });
    expect(agentDraft.status, await agentDraft.clone().text()).toBe(200);
    const agentPath = `/v1/agents/${encodeURIComponent(agentKey)}/versions/2`;
    for (const action of ['validate', 'publish']) {
      const response = await postJson(app, token, `${agentPath}/${action}`, { author: AUTHOR });
      expect(response.status, `agent ${action}: ${await response.clone().text()}`).toBe(200);
    }
    const agentCertify = await postJson(app, token, `${agentPath}/certify`, {
      author: AUTHOR,
      governance: { certification_expires_at: '2035-01-01T00:00:00.000Z' },
    });
    expect(agentCertify.status, await agentCertify.clone().text()).toBe(200);
    await expect(agentCertify.json()).resolves.toMatchObject({
      result: {
        agent_version: {
          properties: {
            certification_evidence_artifact_urn: expect.any(String),
            certification_evidence_sha256: expect.any(String),
          },
        },
      },
    });
    const agentUrn = agentVersionUrn(agentKey, 2);
    const firstAgentPointer = await expectDurableEvidencePointer(deps, agentUrn, agentKey, pkg);
    const agentRenew = await postJson(app, token, `${agentPath}/recertify`, {
      author: AUTHOR,
      note: 'rotate current agent evidence',
    });
    expect(agentRenew.status, await agentRenew.clone().text()).toBe(200);
    const renewedAgentPointer = await expectDurableEvidencePointer(deps, agentUrn, agentKey, pkg);
    expect(renewedAgentPointer.sha256).not.toBe(firstAgentPointer.sha256);
    expect((await deps.graph.listEdgesFrom(agentUrn, CERTIFICATION_EVIDENCE_EDGE))
      .map((edge) => edge.to_urn)).toEqual(expect.arrayContaining([
        firstAgentPointer.artifact_urn,
        renewedAgentPointer.artifact_urn,
      ]));
    const noopAgentCertify = await postJson(app, token, `${agentPath}/certify`, {
      author: AUTHOR,
      note: 'already certified; evidence pointer must remain current',
    });
    expect(noopAgentCertify.status, await noopAgentCertify.clone().text()).toBe(200);
    await expect(noopAgentCertify.json()).resolves.toMatchObject({
      task: { task: { properties: { status: 'noop' } } },
    });
    expect(await expectDurableEvidencePointer(deps, agentUrn, agentKey, pkg))
      .toEqual(renewedAgentPointer);
    expect(await deps.graph.listEdgesFrom(agentUrn, CERTIFICATION_EVIDENCE_EDGE))
      .toHaveLength(2);

    const report = await getImpact(app);
    expect(report.evaluated).toBe(true);
    expect(report.items).toEqual([]);
    expect(report.drift_reports).toEqual([]);
    expectCounts(report, { scanned_count: 3, skipped_count: 1, aligned_count: 2 });
  });

  it('keeps impact and recertification queue reads advisory without changing exact-version gates, expiry, evidence, graph, or CAS', async () => {
    const { app, token, deps, root } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('read-only-gates/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'stable' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('read-only-gates/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new-current-concept' }], disjoint: [] },
    }));
    expect((await postJson(app, token, '/v1/policy-packages', {
      policy_version: CERTIFICATION_POLICY,
      author: AUTHOR,
      shapes: {
        shapes: [{ id: 'policy/impact-skill', target: { entity_type: 'SKILL_VERSION' } }],
        required_ontology_version: v1.ontology_version,
      },
    })).status).toBe(201);
    const skillKey = 'skill:pinned-read-only';
    const basePath = `/v1/skills/${encodeURIComponent(skillKey)}/versions/1`;
    const draft = await postJson(app, token, `/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
      author: AUTHOR,
      artifact: {
        content: '# pinned read-only skill',
        original_path: 'skills/pinned-read-only.md',
      },
      governance: {
        policy_version: CERTIFICATION_POLICY,
        ontology_version: v1.ontology_version,
      },
    });
    expect(draft.status, await draft.clone().text()).toBe(200);
    for (const action of ['validate', 'publish']) {
      const response = await postJson(app, token, `${basePath}/${action}`, { author: AUTHOR });
      expect(response.status, `${action}: ${await response.clone().text()}`).toBe(200);
    }
    const expiry = '2035-01-01T00:00:00.000Z';
    const certify = await postJson(app, token, `${basePath}/certify`, {
      author: AUTHOR,
      governance: { certification_expires_at: expiry },
    });
    expect(certify.status, await certify.clone().text()).toBe(200);
    await declareCurrent(app, token, {
      declaration_id: 'read-only-gates-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const publicationUrn = skillVersionUrn(skillKey, 1);
    const certificationBefore = await captureCertificationState(deps, publicationUrn);
    expect(certificationBefore.evidence.length).toBeGreaterThan(0);
    const hintsBefore = await getGateHints(app, basePath);
    const queueResponseBefore = await app.request('/v1/recertification/queue');
    expect(queueResponseBefore.status).toBe(200);
    const queueBefore = await queueResponseBefore.json();
    const graphBefore = await captureImpactGraph(deps);
    const casBefore = await captureCasObjects(root);

    await withNoWrites(deps, async () => {
      for (let attempt = 0; attempt < 2; attempt += 1) {
        expect(await getImpact(app)).toMatchObject({
          evaluated: true,
          total: 1,
          current: { ontology_package: ontologyReference(v2) },
          counts: { impacted_count: 1 },
        });
      }
      const queueResponse = await app.request('/v1/recertification/queue');
      expect(queueResponse.status).toBe(200);
      expect(await queueResponse.json()).toEqual(queueBefore);
      expect(await getGateHints(app, basePath)).toEqual(hintsBefore);
    });

    expect(await captureImpactGraph(deps)).toEqual(graphBefore);
    expect(await captureCasObjects(root)).toEqual(casBefore);
    expect(await captureCertificationState(deps, publicationUrn)).toEqual(certificationBefore);
    expect((await deps.graph.getNode(publicationUrn))?.properties['certification_expires_at']).toBe(expiry);

    const blocked = await postJson(app, token, `${basePath}/recertify`, {
      author: AUTHOR,
      governance: { ontology_version: v2.ontology_version },
    });
    expect(blocked.status, await blocked.clone().text()).toBe(409);
    await expect(blocked.json()).resolves.toMatchObject({
      error: { code: 'SKILL_VERSION_ONTOLOGY_VERSION_REQUIRED' },
    });
    expect(await captureCertificationState(deps, publicationUrn)).toEqual(certificationBefore);
    expect((await deps.graph.getNode(publicationUrn))?.properties['certification_expires_at']).toBe(expiry);
  });

  it('resolves a shared bound ontology version once rather than once per candidate', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('grouping/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('grouping/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'grouping-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    for (const fixture of [
      { entity_type: 'SKILL_VERSION' as const, logical_key: 'skill:grouped-a' },
      { entity_type: 'AGENT_VERSION' as const, logical_key: 'agent:grouped-b' },
      { entity_type: 'SKILL_VERSION' as const, logical_key: 'skill:grouped-c' },
    ]) {
      await seedCertified(deps, { ...fixture, lifecycle_status: 'certified', ontology_package: v1 });
    }
    const core = deps.registryCore as unknown as SnapshotResolver;
    const originalResolve = core.resolveOntologyPackageSnapshot;
    const resolvedVersions: string[] = [];
    core.resolveOntologyPackageSnapshot = async (ontologyVersion) => {
      resolvedVersions.push(ontologyVersion);
      return await originalResolve.call(core, ontologyVersion);
    };
    const casRead = vi.spyOn(deps.registryCas, 'getBySha256');
    try {
      const report = await getImpact(app);
      expect(resolvedVersions.filter((version) => version === v1.ontology_version)).toHaveLength(1);
      expect(resolvedVersions.filter((version) => version === v2.ontology_version)).toHaveLength(3);
      expect(casRead.mock.calls.filter(([sha256]) => sha256 === v1.sha256)).toHaveLength(1);
      expect(report.total).toBe(3);
      expectCounts(report, { scanned_count: 3, impacted_count: 3 });
      expect(report.drift_reports).toHaveLength(1);
      expect(report.drift_reports[0]?.bound_ontology_version).toBe(v1.ontology_version);
      for (const item of report.items) {
        expect(item.drift_ref).toEqual({
          bound_ontology_version: v1.ontology_version,
          changes_sha256: report.drift_reports[0]?.report.changes_sha256,
        });
      }
    } finally {
      core.resolveOntologyPackageSnapshot = originalResolve;
      casRead.mockRestore();
    }
  });

  it('aligns a certification bound to the same current version without producing drift items', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('same-current/v1'));
    await declareCurrent(app, token, {
      declaration_id: 'same-current',
      action: 'declare',
      ontology_version: v1.ontology_version,
      expected: null,
    });
    await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:same-current',
      lifecycle_status: 'certified',
      ontology_package: v1,
    });

    const report = await getImpact(app);
    expect(report).toMatchObject({
      evaluated: true,
      current: {
        ontology_kind: 'skill_area',
        status: 'declared',
        declaration_sha256: expect.any(String),
        ontology_package: ontologyReference(v1),
      },
      items: [],
      drift_reports: [],
      total: 0,
    });
    expectCounts(report, { scanned_count: 1, aligned_count: 1 });
  });

  it('treats same-content legacy and OWL packages as aligned while retaining real concept drift', async () => {
    const { app, token, deps } = await buildTestApp();
    const document: OntologyDocument = {
      kind: 'skill_area',
      concepts: [
        { id: 'root' },
        { id: 'analysis', label: 'Analysis', parents: ['root'] },
        { id: 'report', label: 'Report', parents: ['analysis', 'root'] },
      ],
      disjoint: [],
    };
    const reordered: OntologyDocument = {
      kind: 'skill_area',
      concepts: [
        { id: 'report', label: 'Report', parents: ['root', 'analysis', 'analysis'] },
        { id: 'analysis', label: 'Analysis', parents: ['root'] },
        { id: 'root' },
      ],
      disjoint: [],
    };
    const legacy = await createPackage(app, token, packageInput('semantic/legacy-v1', { document }));
    const sameContent = await createPackage(app, token, packageInput('semantic/legacy-v2', {
      predecessor: legacy.ontology_version,
      document: reordered,
    }));
    const owl = await createPackage(app, token, packageInput('semantic/owl-v2', {
      predecessor: legacy.ontology_version,
      format: 'owl-turtle',
      document: reordered,
    }));
    const drifted = await createPackage(app, token, packageInput('semantic/drifted-v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'different-concept' }], disjoint: [] },
    }));
    const declared = await declareCurrent(app, token, {
      declaration_id: 'semantic-current',
      action: 'declare',
      ontology_version: owl.ontology_version,
      expected: null,
    });
    for (const [index, pkg] of [legacy, sameContent, owl].entries()) {
      await seedCertified(deps, {
        entity_type: 'SKILL_VERSION',
        logical_key: `skill:semantic-aligned-${index}`,
        lifecycle_status: 'certified',
        ontology_package: pkg,
      });
    }
    const changed = await seedCertified(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:semantic-drift',
      lifecycle_status: 'certified',
      ontology_package: drifted,
    });

    const report = await getImpact(app);
    expectCounts(report, { scanned_count: 4, aligned_count: 3, impacted_count: 1 });
    expect(report.total).toBe(1);
    expect(report.items[0]).toMatchObject({
      publication_urn: changed.node.urn,
      assessment: 'drift_detected',
      drift_ref: {
        bound_ontology_version: drifted.ontology_version,
        changes_sha256: expect.any(String),
      },
    });
    expect(report.drift_reports).toHaveLength(1);
    expect(report.drift_reports[0]).toMatchObject({
      bound_ontology_version: drifted.ontology_version,
      report: {
        base_ontology: ontologyReference(drifted),
        target_ontology: ontologyReference(owl),
        current_declaration_sha256: declared.declaration_sha256,
        authoring_format_changed: true,
        semantic_digest_changed: true,
        changes: {
          ...emptyChanges(),
          added_concepts: [...reordered.concepts.map((concept) => concept.id)].sort(),
          removed_concepts: ['different-concept'],
        },
      },
    });
    expect(report.items[0]?.drift_ref?.changes_sha256)
      .toBe(report.drift_reports[0]?.report.changes_sha256);
    expect(legacy.canonical_rdf_sha256).toBe(sameContent.canonical_rdf_sha256);
    expect(legacy.canonical_rdf_sha256).toBe(owl.canonical_rdf_sha256);
  });

  it('filters scanned nodes, counts, and item entity types by skill and agent', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('entity-filter/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('entity-filter/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'entity-filter-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const skill = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:filtered',
      lifecycle_status: 'certified',
      ontology_package: v1,
    });
    const agent = await seedCertified(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:filtered',
      lifecycle_status: 'certified',
      ontology_package: v1,
    });
    await seedVersion(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:published',
      lifecycle_status: 'published',
      certified: true,
      certification_ontology_version: v1.ontology_version,
    });
    await seedVersion(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:draft',
      lifecycle_status: 'draft',
      certified: true,
      certification_ontology_version: v1.ontology_version,
    });

    const all = await getImpact(app, { ontology_kind: 'skill_area', entity_type: 'all' });
    expectCounts(all, { scanned_count: 4, skipped_count: 2, impacted_count: 2 });
    expect(all.items.map((item) => item.entity_type).sort()).toEqual(['AGENT_VERSION', 'SKILL_VERSION']);

    const skills = await getImpact(app, { ontology_kind: 'skill_area', entity_type: 'skill' });
    expectCounts(skills, { scanned_count: 2, skipped_count: 1, impacted_count: 1 });
    expect(skills.items.map((item) => item.publication_urn)).toEqual([skill.node.urn]);

    const agents = await getImpact(app, { ontology_kind: 'skill_area', entity_type: 'agent' });
    expectCounts(agents, { scanned_count: 2, skipped_count: 1, impacted_count: 1 });
    expect(agents.items.map((item) => item.publication_urn)).toEqual([agent.node.urn]);
  });

  it('assesses deprecated skill and agent versions with exact certification evidence after real deprecation', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('deprecated-lifecycle/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old-only' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('deprecated-lifecycle/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new-only' }], disjoint: [] },
    }));
    const declared = await declareCurrent(app, token, {
      declaration_id: 'deprecated-lifecycle-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    await createCertificationPolicy(app, token, v1.ontology_version, 'policy/deprecated-lifecycle');

    const skillKey = 'skill:deprecated-lifecycle';
    const agentKey = 'agent:deprecated-lifecycle';
    const skill = await createCertifiedSkillViaHttp(
      app,
      token,
      skillKey,
      v1.ontology_version,
      'deprecated-lifecycle-skill',
    );
    const agent = await createCertifiedAgentViaHttp(
      app,
      token,
      agentKey,
      v1.ontology_version,
      'deprecated-lifecycle-agent',
    );
    const skillPointerBefore = await expectDurableEvidencePointer(deps, skill.urn, skillKey, v1);
    const agentPointerBefore = await expectDurableEvidencePointer(deps, agent.urn, agentKey, v1);
    const keptCertified = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:kept-certified',
      lifecycle_status: 'certified',
      ontology_package: v1,
    });
    for (const [index, status] of ['draft', 'validated', 'published', 'revoked', 'archived'].entries()) {
      await seedCertified(deps, {
        entity_type: index % 2 === 0 ? 'SKILL_VERSION' : 'AGENT_VERSION',
        logical_key: `skill:excluded-${status}`,
        lifecycle_status: status,
        ontology_package: v1,
      });
    }

    const beforeDeprecation = await getImpact(app);
    expect(beforeDeprecation.lifecycle).toBe('certified');
    expectCounts(beforeDeprecation, {
      scanned_count: 9,
      skipped_count: 6,
      impacted_count: 3,
    });
    expect(beforeDeprecation.items.map((item) => item.publication_urn).sort()).toEqual([
      agent.urn,
      keptCertified.node.urn,
      skill.urn,
    ].sort());

    await deprecateViaHttp(app, token, skill.basePath, 'Deprecate skill to test lifecycle scope.');
    await deprecateViaHttp(app, token, agent.basePath, 'Deprecate agent to test lifecycle scope.');
    expect(await expectDurableEvidencePointer(deps, skill.urn, skillKey, v1))
      .toEqual(skillPointerBefore);
    expect(await expectDurableEvidencePointer(deps, agent.urn, agentKey, v1))
      .toEqual(agentPointerBefore);
    expect((await deps.graph.getNode(skill.urn))?.properties['lifecycle_status']).toBe('deprecated');
    expect((await deps.graph.getNode(agent.urn))?.properties['lifecycle_status']).toBe('deprecated');

    const defaultReport = await getImpact(app);
    const certifiedReport = await getImpact(app, {
      ontology_kind: 'skill_area',
      lifecycle: 'certified',
    });
    expect(defaultReport).toEqual(certifiedReport);
    expect(defaultReport.lifecycle).toBe('certified');
    expectCounts(defaultReport, { scanned_count: 9, skipped_count: 8, impacted_count: 1 });
    expect(defaultReport.items.map((item) => item.publication_urn)).toEqual([keptCertified.node.urn]);
    expect(defaultReport.items[0]?.lifecycle_status).toBe('certified');

    const deprecated = await getImpact(app, {
      ontology_kind: 'skill_area',
      lifecycle: 'deprecated',
    });
    expect(deprecated.lifecycle).toBe('deprecated');
    expectCounts(deprecated, { scanned_count: 9, skipped_count: 7, impacted_count: 2 });
    const drift = expectedDrift(v1, v2, declared.declaration_sha256);
    expect(deprecated.drift_reports).toEqual([{
      bound_ontology_version: v1.ontology_version,
      report: drift,
    }]);
    const skillMeta = await deps.graph.getNode(skill.urn);
    const deprecatedSkillItem = deprecated.items.find((item) => item.publication_urn === skill.urn);
    expect(deprecatedSkillItem).toEqual({
      publication_urn: skill.urn,
      entity_type: 'SKILL_VERSION',
      logical_key: skillKey,
      version: 1,
      lifecycle_status: 'deprecated',
      certified_at: skillMeta?.properties['certified_at'],
      certification_expires_at: '2035-01-01T00:00:00.000Z',
      version_ontology_version: v1.ontology_version,
      certification_ontology_version: v1.ontology_version,
      bound_ontology_version: v1.ontology_version,
      certification_policy_version: CERTIFICATION_POLICY,
      ...expectedEvidenceFields(skillPointerBefore),
      assessment: 'drift_detected',
      reasons: ['operator_current_ontology_differs'],
      drift_ref: {
        bound_ontology_version: v1.ontology_version,
        changes_sha256: drift.changes_sha256,
      },
    });
    expect(deprecated.items.find((item) => item.publication_urn === agent.urn)).toMatchObject({
      entity_type: 'AGENT_VERSION',
      logical_key: agentKey,
      version: 2,
      lifecycle_status: 'deprecated',
      ...expectedEvidenceFields(agentPointerBefore),
      assessment: 'drift_detected',
      reasons: ['operator_current_ontology_differs'],
      drift_ref: {
        bound_ontology_version: v1.ontology_version,
        changes_sha256: drift.changes_sha256,
      },
    });

    const all = await getImpact(app, { ontology_kind: 'skill_area', lifecycle: 'all' });
    expect(all.lifecycle).toBe('all');
    expectCounts(all, { scanned_count: 9, skipped_count: 6, impacted_count: 3 });
    expect(all.items.map((item) => [item.publication_urn, item.lifecycle_status]).sort())
      .toEqual([
        [agent.urn, 'deprecated'],
        [keptCertified.node.urn, 'certified'],
        [skill.urn, 'deprecated'],
      ].sort());
    expect(all.items.some((item) => item.logical_key.includes('excluded'))).toBe(false);
  });

  it('counts deprecated certification-flagged rows without pointer, evidence, or ontology binding as unbound or evidence_invalid', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('deprecated-unbound/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('deprecated-unbound/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'deprecated-unbound-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    await seedVersion(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:deprecated-no-ontology',
      lifecycle_status: 'deprecated',
      certified: true,
      ontology_version: v1.ontology_version,
      certification_ontology_version: null,
    });
    await seedVersion(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:deprecated-no-pointer',
      lifecycle_status: 'deprecated',
      certified: true,
      ontology_version: v1.ontology_version,
      certification_ontology_version: v1.ontology_version,
    });
    const edgeOnly = await seedVersion(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:deprecated-edge-only',
      lifecycle_status: 'deprecated',
      certified: true,
      ontology_version: v1.ontology_version,
      certification_ontology_version: v1.ontology_version,
    });
    await seedEvidence(deps, edgeOnly.urn, 'skill:deprecated-edge-only', v1);

    const report = await withNoWrites(deps, async () => await getImpact(app, {
      ontology_kind: 'skill_area',
      lifecycle: 'deprecated',
    }));
    expect(report.lifecycle).toBe('deprecated');
    expectCounts(report, {
      scanned_count: 3,
      unbound_count: 1,
      evidence_invalid_count: 2,
    });
    expect(report.items).toEqual([]);
    expect(report.drift_reports).toEqual([]);
    expect(report.total).toBe(0);
  });

  it('rejects a certified candidate that becomes deprecated while loading under the default scope', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('lifecycle-race-certified/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('lifecycle-race-certified/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'lifecycle-race-certified-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    await createCertificationPolicy(app, token, v1.ontology_version, 'policy/lifecycle-race-certified');
    const skillKey = 'skill:lifecycle-race-certified';
    const skill = await createCertifiedSkillViaHttp(
      app,
      token,
      skillKey,
      v1.ontology_version,
      'lifecycle-race-certified',
    );
    const pointer = await expectDurableEvidencePointer(deps, skill.urn, skillKey, v1);
    const core = deps.registryCore as unknown as EvidenceLoader;
    const originalLoader = core.loadExactOntologyCertificationEvidence;
    const observedScopes: Array<string | undefined> = [];
    let raced = false;
    core.loadExactOntologyCertificationEvidence = async (publicationUrn, ontologyVersion, scope) => {
      observedScopes.push(scope);
      if (!raced) {
        raced = true;
        await deprecateViaHttp(app, token, skill.basePath, 'Deprecate during impact evaluation.');
      }
      return await originalLoader.call(core, publicationUrn, ontologyVersion, scope);
    };
    try {
      const report = await getImpact(app);
      expect(raced).toBe(true);
      expect(observedScopes).toEqual(['certified']);
      expect(report).toMatchObject({
        evaluated: true,
        lifecycle: 'certified',
        items: [],
        drift_reports: [],
        total: 0,
      });
      expectCounts(report, { scanned_count: 1, evidence_invalid_count: 1 });
      expect((await deps.graph.getNode(skill.urn))?.properties['lifecycle_status']).toBe('deprecated');
      expect(await expectDurableEvidencePointer(deps, skill.urn, skillKey, v1)).toEqual(pointer);
    } finally {
      core.loadExactOntologyCertificationEvidence = originalLoader;
    }
  });

  it('rejects a deprecated candidate that becomes certified while loading under the deprecated scope', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('lifecycle-race-deprecated/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('lifecycle-race-deprecated/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'lifecycle-race-deprecated-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const deprecated = await seedCertified(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:lifecycle-race-deprecated',
      lifecycle_status: 'deprecated',
      ontology_package: v1,
    });
    const core = deps.registryCore as unknown as EvidenceLoader;
    const originalLoader = core.loadExactOntologyCertificationEvidence;
    const observedScopes: Array<string | undefined> = [];
    let raced = false;
    core.loadExactOntologyCertificationEvidence = async (publicationUrn, ontologyVersion, scope) => {
      observedScopes.push(scope);
      if (!raced) {
        raced = true;
        const latest = await deps.graph.getNode(publicationUrn);
        expect(latest).not.toBeNull();
        await deps.graph.upsertNode({
          ...latest!,
          properties: { ...latest!.properties, lifecycle_status: 'certified' },
        });
      }
      return await originalLoader.call(core, publicationUrn, ontologyVersion, scope);
    };
    try {
      const report = await getImpact(app, {
        ontology_kind: 'skill_area',
        lifecycle: 'deprecated',
      });
      expect(raced).toBe(true);
      expect(observedScopes).toEqual(['deprecated']);
      expect(report).toMatchObject({
        evaluated: true,
        lifecycle: 'deprecated',
        items: [],
        drift_reports: [],
        total: 0,
      });
      expectCounts(report, { scanned_count: 1, evidence_invalid_count: 1 });
      expect((await deps.graph.getNode(deprecated.node.urn))?.properties['lifecycle_status'])
        .toBe('certified');
    } finally {
      core.loadExactOntologyCertificationEvidence = originalLoader;
    }
  });

  it('emits the fresh deprecated lifecycle from the loader under the all scope', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('lifecycle-race-all/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('lifecycle-race-all/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'lifecycle-race-all-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    await createCertificationPolicy(app, token, v1.ontology_version, 'policy/lifecycle-race-all');
    const skillKey = 'skill:lifecycle-race-all';
    const skill = await createCertifiedSkillViaHttp(
      app,
      token,
      skillKey,
      v1.ontology_version,
      'lifecycle-race-all',
    );
    const pointer = await expectDurableEvidencePointer(deps, skill.urn, skillKey, v1);
    const core = deps.registryCore as unknown as EvidenceLoader;
    const originalLoader = core.loadExactOntologyCertificationEvidence;
    const observedScopes: Array<string | undefined> = [];
    let raced = false;
    core.loadExactOntologyCertificationEvidence = async (publicationUrn, ontologyVersion, scope) => {
      observedScopes.push(scope);
      if (!raced) {
        raced = true;
        await deprecateViaHttp(app, token, skill.basePath, 'Deprecate during all-scope evaluation.');
      }
      return await originalLoader.call(core, publicationUrn, ontologyVersion, scope);
    };
    try {
      const report = await getImpact(app, { ontology_kind: 'skill_area', lifecycle: 'all' });
      expect(raced).toBe(true);
      expect(observedScopes).toEqual(['all']);
      expect(report).toMatchObject({
        evaluated: true,
        lifecycle: 'all',
        total: 1,
      });
      expectCounts(report, { scanned_count: 1, impacted_count: 1 });
      expect(report.items[0]).toEqual({
        publication_urn: skill.urn,
        entity_type: 'SKILL_VERSION',
        logical_key: skillKey,
        version: 1,
        lifecycle_status: 'deprecated',
        certified_at: expect.any(String),
        certification_expires_at: '2035-01-01T00:00:00.000Z',
        version_ontology_version: v1.ontology_version,
        certification_ontology_version: v1.ontology_version,
        bound_ontology_version: v1.ontology_version,
        certification_policy_version: CERTIFICATION_POLICY,
        ...expectedEvidenceFields(pointer),
        assessment: 'drift_detected',
        reasons: ['operator_current_ontology_differs'],
        drift_ref: {
          bound_ontology_version: v1.ontology_version,
          changes_sha256: expect.any(String),
        },
      });
    } finally {
      core.loadExactOntologyCertificationEvidence = originalLoader;
    }
  });

  it('combines lifecycle scopes with entity and base ontology filters with scope-relative counts', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('lifecycle-filters/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old-only' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('lifecycle-filters/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new-only' }], disjoint: [] },
    }));
    const alt = await createPackage(app, token, packageInput('lifecycle-filters/alt-v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'alt-only' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'lifecycle-filters-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const skillCertifiedV1 = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:filter-certified-v1',
      lifecycle_status: 'certified',
      ontology_package: v1,
    });
    const skillDeprecatedV1 = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:filter-deprecated-v1',
      lifecycle_status: 'deprecated',
      ontology_package: v1,
    });
    const agentCertifiedV1 = await seedCertified(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:filter-certified-v1',
      lifecycle_status: 'certified',
      ontology_package: v1,
    });
    const agentDeprecatedV1 = await seedCertified(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:filter-deprecated-v1',
      lifecycle_status: 'deprecated',
      ontology_package: v1,
    });
    const skillDeprecatedAlt = await seedCertified(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:filter-deprecated-alt',
      lifecycle_status: 'deprecated',
      ontology_package: alt,
    });
    const agentCertifiedAlt = await seedCertified(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:filter-certified-alt',
      lifecycle_status: 'certified',
      ontology_package: alt,
    });
    await seedVersion(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:filter-published-v1',
      lifecycle_status: 'published',
      certified: true,
      ontology_version: v1.ontology_version,
      certification_ontology_version: v1.ontology_version,
    });
    await seedVersion(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:filter-validated-v1',
      lifecycle_status: 'validated',
      certified: true,
      ontology_version: v1.ontology_version,
      certification_ontology_version: v1.ontology_version,
    });

    const defaultCertified = await getImpact(app, { ontology_kind: 'skill_area' });
    expect(defaultCertified.lifecycle).toBe('certified');
    expect(defaultCertified.base_ontology_version).toBeNull();
    expectCounts(defaultCertified, { scanned_count: 8, skipped_count: 5, impacted_count: 3 });
    expect(defaultCertified.items.map((item) => item.publication_urn).sort()).toEqual([
      agentCertifiedAlt.node.urn,
      agentCertifiedV1.node.urn,
      skillCertifiedV1.node.urn,
    ].sort());

    const deprecated = await getImpact(app, {
      ontology_kind: 'skill_area',
      lifecycle: 'deprecated',
    });
    expect(deprecated.lifecycle).toBe('deprecated');
    expectCounts(deprecated, { scanned_count: 8, skipped_count: 5, impacted_count: 3 });
    expect(deprecated.items.map((item) => item.publication_urn).sort()).toEqual([
      agentDeprecatedV1.node.urn,
      skillDeprecatedAlt.node.urn,
      skillDeprecatedV1.node.urn,
    ].sort());
    expect(deprecated.items.every((item) => item.lifecycle_status === 'deprecated')).toBe(true);

    const all = await getImpact(app, { ontology_kind: 'skill_area', lifecycle: 'all' });
    expect(all.lifecycle).toBe('all');
    expectCounts(all, { scanned_count: 8, skipped_count: 2, impacted_count: 6 });
    expect(all.items).toHaveLength(6);

    const allSkills = await getImpact(app, {
      ontology_kind: 'skill_area',
      lifecycle: 'all',
      entity_type: 'skill',
    });
    expect(allSkills.lifecycle).toBe('all');
    expectCounts(allSkills, { scanned_count: 4, skipped_count: 1, impacted_count: 3 });
    expect(allSkills.items.map((item) => item.publication_urn).sort()).toEqual([
      skillCertifiedV1.node.urn,
      skillDeprecatedAlt.node.urn,
      skillDeprecatedV1.node.urn,
    ].sort());
    expect(allSkills.items.every((item) => item.entity_type === 'SKILL_VERSION')).toBe(true);

    const deprecatedAgents = await getImpact(app, {
      ontology_kind: 'skill_area',
      lifecycle: 'deprecated',
      entity_type: 'agent',
    });
    expect(deprecatedAgents.lifecycle).toBe('deprecated');
    expectCounts(deprecatedAgents, { scanned_count: 4, skipped_count: 3, impacted_count: 1 });
    expect(deprecatedAgents.items.map((item) => item.publication_urn))
      .toEqual([agentDeprecatedV1.node.urn]);

    const allBaseV1 = await getImpact(app, {
      ontology_kind: 'skill_area',
      lifecycle: 'all',
      base_ontology_version: v1.ontology_version,
    });
    expect(allBaseV1).toMatchObject({
      lifecycle: 'all',
      base_ontology_version: v1.ontology_version,
    });
    expectCounts(allBaseV1, { scanned_count: 8, skipped_count: 4, impacted_count: 4 });
    expect(allBaseV1.items.map((item) => item.publication_urn).sort()).toEqual([
      agentCertifiedV1.node.urn,
      agentDeprecatedV1.node.urn,
      skillCertifiedV1.node.urn,
      skillDeprecatedV1.node.urn,
    ].sort());

    const deprecatedBaseV1Skills = await getImpact(app, {
      ontology_kind: 'skill_area',
      lifecycle: 'deprecated',
      entity_type: 'skill',
      base_ontology_version: v1.ontology_version,
    });
    expect(deprecatedBaseV1Skills).toMatchObject({
      lifecycle: 'deprecated',
      base_ontology_version: v1.ontology_version,
    });
    expectCounts(deprecatedBaseV1Skills, { scanned_count: 4, skipped_count: 3, impacted_count: 1 });
    expect(deprecatedBaseV1Skills.items.map((item) => item.publication_urn))
      .toEqual([skillDeprecatedV1.node.urn]);

    const deprecatedBaseAlt = await getImpact(app, {
      ontology_kind: 'skill_area',
      lifecycle: 'deprecated',
      base_ontology_version: alt.ontology_version,
    });
    expect(deprecatedBaseAlt).toMatchObject({
      lifecycle: 'deprecated',
      base_ontology_version: alt.ontology_version,
    });
    expectCounts(deprecatedBaseAlt, { scanned_count: 8, skipped_count: 7, impacted_count: 1 });
    expect(deprecatedBaseAlt.items.map((item) => item.publication_urn))
      .toEqual([skillDeprecatedAlt.node.urn]);
  });

  it('applies the candidate budget across the selected lifecycle scope', async () => {
    const { app, token, deps, root } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('lifecycle-budget/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('lifecycle-budget/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'lifecycle-budget-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    for (let index = 0; index < 300; index += 1) {
      await seedVersion(deps, {
        entity_type: 'SKILL_VERSION',
        logical_key: `skill:lifecycle-budget-certified-${String(index).padStart(3, '0')}`,
        lifecycle_status: 'certified',
        certified: true,
        ontology_version: v1.ontology_version,
        certification_ontology_version: v1.ontology_version,
      });
    }
    for (let index = 0; index < 201; index += 1) {
      await seedVersion(deps, {
        entity_type: 'AGENT_VERSION',
        logical_key: `agent:lifecycle-budget-deprecated-${String(index).padStart(3, '0')}`,
        lifecycle_status: 'deprecated',
        certified: true,
        ontology_version: v1.ontology_version,
        certification_ontology_version: v1.ontology_version,
      });
    }
    const graphBefore = await captureImpactGraph(deps);
    const casBefore = await captureCasObjects(root);
    await withNoWrites(deps, async () => {
      const certified = await getImpact(app, { ontology_kind: 'skill_area' });
      expect(certified.lifecycle).toBe('certified');
      expectCounts(certified, {
        scanned_count: 501,
        skipped_count: 201,
        evidence_invalid_count: 300,
      });
      expect(certified.total).toBe(0);

      const deprecated = await getImpact(app, {
        ontology_kind: 'skill_area',
        lifecycle: 'deprecated',
      });
      expect(deprecated.lifecycle).toBe('deprecated');
      expectCounts(deprecated, {
        scanned_count: 501,
        skipped_count: 300,
        evidence_invalid_count: 201,
      });
      expect(deprecated.total).toBe(0);

      const tooLarge = await app.request(impactPath({
        ontology_kind: 'skill_area',
        lifecycle: 'all',
      }));
      expect(tooLarge.status).toBe(413);
      await expect(tooLarge.json()).resolves.toEqual({
        error: {
          code: 'ONTOLOGY_RECERTIFICATION_IMPACT_TOO_LARGE',
          message: 'Ontology recertification impact scope is too large; narrow lifecycle, entity_type, or base_ontology_version.',
        },
      });
    });
    expect(await captureImpactGraph(deps)).toEqual(graphBefore);
    expect(await captureCasObjects(root)).toEqual(casBefore);
  });

  it('keeps deprecation-path lifecycle reads write-free and certified items byte-compatible', async () => {
    const { app, token, deps, root } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('deprecation-readonly/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('deprecation-readonly/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'deprecation-readonly-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    await createCertificationPolicy(app, token, v1.ontology_version, 'policy/deprecation-readonly');
    const skillKey = 'skill:deprecation-readonly';
    const agentKey = 'agent:deprecation-readonly';
    const skill = await createCertifiedSkillViaHttp(
      app,
      token,
      skillKey,
      v1.ontology_version,
      'deprecation-readonly-skill',
    );
    const agent = await createCertifiedAgentViaHttp(
      app,
      token,
      agentKey,
      v1.ontology_version,
      'deprecation-readonly-agent',
    );
    const agentPointerBefore = await expectDurableEvidencePointer(deps, agent.urn, agentKey, v1);
    const beforeDeprecation = await getImpact(app);
    expectCounts(beforeDeprecation, { scanned_count: 3, skipped_count: 1, impacted_count: 2 });
    const certifiedSkillItemBefore = beforeDeprecation.items
      .find((item) => item.publication_urn === skill.urn);
    expect(certifiedSkillItemBefore).toBeDefined();

    await deprecateViaHttp(app, token, agent.basePath, 'Deprecate before the read-only snapshot.');
    expect(await expectDurableEvidencePointer(deps, agent.urn, agentKey, v1))
      .toEqual(agentPointerBefore);
    const agentBefore = await captureCertificationState(deps, agent.urn);
    const skillBefore = await captureCertificationState(deps, skill.urn);
    expect(agentBefore.node?.properties['lifecycle_status']).toBe('deprecated');
    const graphBefore = await captureImpactGraph(deps);
    const casBefore = await captureCasObjects(root);

    const certified = await getImpact(app);
    const explicitCertified = await getImpact(app, {
      ontology_kind: 'skill_area',
      lifecycle: 'certified',
    });
    expect(certified).toEqual(explicitCertified);
    expect(certified.lifecycle).toBe('certified');
    expectCounts(certified, { scanned_count: 3, skipped_count: 2, impacted_count: 1 });
    expect(certified.items).toEqual([certifiedSkillItemBefore]);

    await withNoWrites(deps, async () => {
      expect(await getImpact(app)).toEqual(certified);
      const deprecated = await getImpact(app, {
        ontology_kind: 'skill_area',
        lifecycle: 'deprecated',
      });
      expect(deprecated.lifecycle).toBe('deprecated');
      expectCounts(deprecated, { scanned_count: 3, skipped_count: 2, impacted_count: 1 });
      expect(deprecated.items).toHaveLength(1);
      expect(deprecated.items[0]).toMatchObject({
        publication_urn: agent.urn,
        lifecycle_status: 'deprecated',
        ...expectedEvidenceFields(agentPointerBefore),
        assessment: 'drift_detected',
      });
      const all = await getImpact(app, {
        ontology_kind: 'skill_area',
        lifecycle: 'all',
      });
      expect(all.lifecycle).toBe('all');
      expectCounts(all, { scanned_count: 3, skipped_count: 1, impacted_count: 2 });
      expect(all.items.map((item) => [item.publication_urn, item.lifecycle_status]).sort())
        .toEqual([
          [agent.urn, 'deprecated'],
          [skill.urn, 'certified'],
        ].sort());
    });

    expect(await captureImpactGraph(deps)).toEqual(graphBefore);
    expect(await captureCasObjects(root)).toEqual(casBefore);
    expect(await captureCertificationState(deps, agent.urn)).toEqual(agentBefore);
    expect(await captureCertificationState(deps, skill.urn)).toEqual(skillBefore);
  });
});
