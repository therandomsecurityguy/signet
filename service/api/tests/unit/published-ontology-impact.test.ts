import { createHash } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';
import type { z } from 'zod';

import type { AppDependencies } from '../../src/app/dependencies.js';
import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import {
  LatestPublishedOntologyImpactOutputSchema,
  PublishedOntologyImpactOutputSchema,
} from '../../src/contracts/published-ontology-recertification-impact.js';
import { OntologyRecertificationImpactOutputSchema } from '../../src/contracts/ontology-recertification-impact.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { canonicalJsonString } from '../../../registry/application/services/canonical-json.js';
import {
  canonicalizeValidationReport,
  projectValidationReportToJsonLd,
  type ValidationReportLayer,
} from '../../../registry/application/services/validation-report-export.js';
import type {
  CreateOntologyPackageInput,
  CreatePolicyPackageInput,
  OntologyCurrentDeclaration,
  OntologyDriftChanges,
  OntologyDriftChangeCounts,
  OntologyDriftPackage,
  OntologyPackageFormat,
  PublishedValidationEvidence,
  PublishedValidationEvidenceReadCache,
  RegistryOntologyCurrentDeclarations,
  RegistryOntologyDriftReport,
  RegistryOntologyPackageDetails,
  RegistryPolicyPackageDetails,
  RegistryValidationReportSelection,
} from '../../../registry/application/ports/registry-service.js';
import type {
  GraphEdge,
  GraphNode,
} from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import { CasIntegrityError } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import {
  agentVersionUrn,
  artifactUrn,
  skillVersionUrn,
} from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
import type {
  OntologyDocument,
  OntologyKind,
} from '../../../registry/application/services/ontology-validator.js';
import { BUILTIN_GRAPH_SHAPE_SHA256 } from '../../../registry/application/services/builtin-graph-shape.js';

const AUTHOR = 'published-impact-fixture';
const POLICY_VERSION = 'published-impact/policy-v1';
const CURRENT_HEAD_URN = 'urn:sg:ontology-current:skill_area';
const REPORT_EDGE = 'sg:validatedBy';
const REPORT_RDF_EDGE = 'sg:hasValidationReportRdf';
const TOO_LARGE_MESSAGE = 'Published ontology impact scope is too large; narrow the selected validation report or ontology target.';
const EVIDENCE_CHANGED_REASON = 'Published validation evidence changed during impact evaluation.';
const NOT_FOUND_MESSAGE = 'Published or deprecated version or selected validation report was not found.';
const INVALID_MESSAGE = 'Selected validation report is not a valid published or deprecated validation snapshot.';

type ImpactReport = z.infer<typeof PublishedOntologyImpactOutputSchema>;
type LatestImpactReport = z.infer<typeof LatestPublishedOntologyImpactOutputSchema>;
type ImpactSelection = RegistryValidationReportSelection & { ontology_kind: 'skill_area' | 'registry_shape' };
type TestApp = Awaited<ReturnType<typeof buildTestApp>>;
type TestDependencies = AppDependencies;
type SnapshotResolver = {
  resolveOntologyPackageSnapshot(ontologyVersion: string): Promise<{
    package: OntologyDriftPackage;
    document: OntologyDocument;
  }>;
};
type PublishedEvidenceLoader = {
  loadPublishedValidationEvidence(
    publicationUrn: string,
    validationReportArtifactUrn: string,
    cache?: PublishedValidationEvidenceReadCache,
  ): Promise<PublishedValidationEvidence | null>;
};
type CurrentInput = {
  declaration_id: string;
  expected: string | null;
  ontology_kind?: 'skill_area' | 'registry_shape';
} & (
  | { action: 'declare'; ontology_version: string }
  | { action: 'clear' }
);

type PackageOptions = {
  kind?: OntologyKind;
  predecessor?: string;
  format?: OntologyPackageFormat;
  document?: OntologyDocument;
};

type VersionFixture = {
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key: string;
  urn?: string;
  version?: number;
  lifecycle_status: string;
  ontology_version?: string | null;
  policy_version?: string | null;
  published_at?: string | null;
};

type PublishedFixture = VersionFixture & {
  lifecycle_status: 'published';
  ontology_package: RegistryOntologyPackageDetails;
  policy_package: RegistryPolicyPackageDetails;
  evidence?: EvidenceOptions;
};

type EvidenceOptions = {
  ontologyVersion?: string;
  fingerprintPackage?: RegistryOntologyPackageDetails;
  policyVersion?: string;
  validatedAt?: string;
  logicalKey?: string;
  publicationUrn?: string;
  role?: string;
  payloadOverrides?: Record<string, unknown>;
  rdfOverrides?: Record<string, unknown>;
  omitPolicyFingerprints?: boolean;
  omitOntologyFingerprints?: boolean;
};

type EvidenceFixture = {
  evidence: PublishedValidationEvidence;
  artifact_urn: string;
  sha256: string;
  bytes: Buffer;
  rdfSha256: string;
  rdfBytes: Buffer;
};

const cleanupTasks: Array<() => Promise<void>> = [];

afterEach(async () => {
  vi.restoreAllMocks();
  for (const cleanup of cleanupTasks.splice(0).reverse()) {
    await cleanup();
  }
});

async function buildTestApp() {
  const root = await mkdtemp(join(tmpdir(), 'signet-published-ontology-impact-'));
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
    owner_label: 'Published Ontology Impact Writer',
    scopes: ['ontologies:write', 'policies:write', 'skills:write', 'agents:write'],
  });
  return { app: buildApp(deps), deps, token, root };
}

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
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
    '<urn:sg:published-impact-fixture> a owl:Ontology .',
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

async function createPolicy(
  app: TestApp['app'],
  token: string,
  options: { policyVersion?: string; requiredOntologyVersion?: string } = {},
): Promise<RegistryPolicyPackageDetails> {
  const policyVersion = options.policyVersion ?? POLICY_VERSION;
  const response = await postJson(app, token, '/v1/policy-packages', {
    policy_version: policyVersion,
    author: AUTHOR,
    shapes: {
      shapes: [{ id: `policy/${policyVersion}`, target: { entity_type: 'SKILL_VERSION' } }],
      ...(options.requiredOntologyVersion
        ? { required_ontology_version: options.requiredOntologyVersion }
        : {}),
    },
  } satisfies CreatePolicyPackageInput);
  expect(response.status, await response.clone().text()).toBe(201);
  const body = (await response.json()) as {
    created: boolean;
    policy_package: RegistryPolicyPackageDetails;
  };
  expect(body.created).toBe(true);
  return body.policy_package;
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

function impactPath(selection: ImpactSelection) {
  const query = new URLSearchParams(selection);
  return `/v1/recertification/published-ontology-impact?${query.toString()}`;
}

async function requestImpact(app: TestApp['app'], selection: ImpactSelection) {
  return await app.request(impactPath(selection));
}

async function getImpact(
  app: TestApp['app'],
  selection: ImpactSelection,
): Promise<ImpactReport> {
  const response = await requestImpact(app, selection);
  expect(response.status, await response.clone().text()).toBe(200);
  const body: unknown = await response.json();
  const parsed = PublishedOntologyImpactOutputSchema.safeParse(body);
  if (!parsed.success) throw new Error(parsed.error.message);
  return parsed.data;
}

async function requestLatest(app: TestApp['app'], query = '') {
  return await app.request(
    `/v1/recertification/published-ontology-impact/latest${query ? `?${query}` : ''}`,
  );
}

async function getLatest(
  app: TestApp['app'],
  query = '',
): Promise<LatestImpactReport> {
  const response = await requestLatest(app, query);
  expect(response.status, await response.clone().text()).toBe(200);
  const parsed = LatestPublishedOntologyImpactOutputSchema.safeParse(await response.json());
  if (!parsed.success) throw new Error(parsed.error.message);
  return parsed.data;
}

async function getCertifiedImpact(app: TestApp['app']) {
  const response = await app.request('/v1/recertification/ontology-impact?ontology_kind=skill_area');
  expect(response.status, await response.clone().text()).toBe(200);
  const parsed = OntologyRecertificationImpactOutputSchema.safeParse(await response.json());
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
    ...(fixture.ontology_version !== undefined ? { ontology_version: fixture.ontology_version } : {}),
    ...(fixture.policy_version !== undefined ? { policy_version: fixture.policy_version } : {}),
    ...(fixture.published_at !== undefined ? { published_at: fixture.published_at } : {}),
  };
  await deps.graph.upsertNode({ urn, entity_type: fixture.entity_type, properties });
  return { urn, entity_type: fixture.entity_type, properties };
}

async function seedValidationEvidence(
  deps: TestDependencies,
  args: {
    node: GraphNode;
    pkg: RegistryOntologyPackageDetails;
    policyPackage: RegistryPolicyPackageDetails;
  },
  options: EvidenceOptions = {},
): Promise<EvidenceFixture> {
  const { node, pkg, policyPackage } = args;
  const fingerprint = options.fingerprintPackage ?? pkg;
  const ontologyVersion = options.ontologyVersion ?? pkg.ontology_version;
  const policyVersion = options.policyVersion ?? policyPackage.policy_version;
  const validatedAt = options.validatedAt ?? '2025-01-01T00:00:00.000Z';
  const publicationUrn = options.publicationUrn ?? node.urn;
  const logicalKey = options.logicalKey ?? String(
    node.properties['skill_key'] ?? node.properties['agent_key'] ?? '',
  );
  const layers: ValidationReportLayer[] = [
    {
      layer: 'graph_shape',
      shape_document: 'registry-graph-shape/builtin',
      shapes_format: 'shacl-turtle',
      shapes_sha256: BUILTIN_GRAPH_SHAPE_SHA256,
      violations: [],
    },
    {
      layer: 'policy',
      policy_version: policyVersion,
      policy_package_resolved: true,
      ...(options.omitPolicyFingerprints
        ? {}
        : {
            policy_package_artifact_urn: policyPackage.artifact_urn,
            policy_package_sha256: policyPackage.sha256,
            shapes_format: policyPackage.shapes_format,
            shapes_sha256: policyPackage.sha256,
          }),
      violations: [],
    },
    {
      layer: 'ontology',
      ontology_version: ontologyVersion,
      ontology_package_resolved: true,
      ...(options.omitOntologyFingerprints
        ? {}
        : {
            ontology_package_artifact_urn: fingerprint.artifact_urn,
            ontology_format: fingerprint.ontology_format,
            ontology_sha256: fingerprint.sha256,
            ontology_canonical_rdf_sha256: fingerprint.canonical_rdf_sha256,
          }),
      violations: [],
    },
  ];
  const engine = 'rdf-validate-shacl';
  const reportInput = {
    focus_urn: node.urn,
    entity_type: node.entity_type,
    validated_at: validatedAt,
    validator: 'shacl-v1',
    engine,
    conforms: true,
    layers,
  };
  const rdfExport = await canonicalizeValidationReport(reportInput);
  const rdfBytes = Buffer.from(rdfExport.nquads, 'utf8');
  const rdfArtifact = await deps.registryCas.put({
    bytes: rdfBytes,
    media_type: 'application/n-quads',
    original_path: `validation-reports/${encodeURIComponent(node.urn)}.nq`,
  });
  expect(rdfArtifact.sha256).toBe(rdfExport.sha256);
  await deps.graph.upsertNode({
    urn: artifactUrn(rdfArtifact.sha256),
    entity_type: 'ARTIFACT',
    properties: {
      sha256: rdfArtifact.sha256,
      governance_role: 'validation_report_rdf',
      publication_urn: node.urn,
    },
  });
  await deps.graph.upsertEdge({
    from_urn: node.urn,
    to_urn: artifactUrn(rdfArtifact.sha256),
    predicate: REPORT_RDF_EDGE,
    properties: {},
  });

  const rdf = {
    format: 'jsonld',
    canonical_rdf_sha256: rdfArtifact.sha256,
    canonical_rdf_artifact_urn: artifactUrn(rdfArtifact.sha256),
    report: projectValidationReportToJsonLd(reportInput),
    ...options.rdfOverrides,
  };
  const wrapper = {
    role: options.role ?? 'validation_report',
    logical_key: logicalKey,
    publication_urn: publicationUrn,
    payload: {
      focus_urn: node.urn,
      entity_type: node.entity_type,
      validated_at: validatedAt,
      validator: 'shacl-v1',
      engine,
      conforms: true,
      layers,
      rdf,
      ...options.payloadOverrides,
    },
  };
  const bytes = Buffer.from(canonicalJsonString(wrapper), 'utf8');
  const artifact = await deps.registryCas.put({
    bytes,
    media_type: 'application/json',
    original_path: `validation-reports/${encodeURIComponent(node.urn)}.json`,
  });
  const artifactNodeUrn = artifactUrn(artifact.sha256);
  await deps.graph.upsertNode({
    urn: artifactNodeUrn,
    entity_type: 'ARTIFACT',
    properties: {
      sha256: artifact.sha256,
      size_bytes: artifact.size_bytes,
      media_type: artifact.media_type,
      original_path: artifact.original_path,
      governance_role: options.role ?? 'validation_report',
    },
  });
  await deps.graph.upsertEdge({
    from_urn: node.urn,
    to_urn: artifactNodeUrn,
    predicate: REPORT_EDGE,
    properties: {},
  });
  return {
    artifact_urn: artifactNodeUrn,
    sha256: artifact.sha256,
    bytes,
    rdfSha256: rdfArtifact.sha256,
    rdfBytes,
    evidence: {
      artifact_urn: artifactNodeUrn,
      artifact_sha256: artifact.sha256,
      logical_key: logicalKey,
      version: Number(node.properties['version'] ?? 1),
      lifecycle_status: node.properties['lifecycle_status'] === 'deprecated'
        ? 'deprecated'
        : 'published',
      published_at: typeof node.properties['published_at'] === 'string'
        ? node.properties['published_at']
        : null,
      version_ontology_version: typeof node.properties['ontology_version'] === 'string'
        ? node.properties['ontology_version']
        : null,
      version_policy_version: typeof node.properties['policy_version'] === 'string'
        ? node.properties['policy_version']
        : null,
      validated_at: validatedAt,
      ontology_version: ontologyVersion,
      ontology_package_artifact_urn: fingerprint.artifact_urn,
      ontology_package_sha256: fingerprint.sha256,
      ontology_canonical_rdf_sha256: fingerprint.canonical_rdf_sha256,
      policy_version: policyVersion,
      policy_package_artifact_urn: policyPackage.artifact_urn,
      policy_package_sha256: policyPackage.sha256,
      binding_source: 'exact_validation_report_snapshot',
    },
  };
}

async function seedPublished(
  deps: TestDependencies,
  fixture: PublishedFixture,
): Promise<{ node: GraphNode; report: EvidenceFixture }> {
  const node = await seedVersion(deps, {
    ...fixture,
    lifecycle_status: 'published',
    ontology_version: fixture.ontology_version ?? fixture.ontology_package.ontology_version,
    policy_version: fixture.policy_version ?? fixture.policy_package.policy_version,
  });
  const report = await seedValidationEvidence(
    deps,
    { node, pkg: fixture.ontology_package, policyPackage: fixture.policy_package },
    fixture.evidence,
  );
  return { node, report };
}

function selection(
  node: GraphNode,
  report: EvidenceFixture,
  ontologyKind: 'skill_area' | 'registry_shape' = 'skill_area',
): ImpactSelection {
  return {
    ontology_kind: ontologyKind,
    publication_urn: node.urn,
    validation_report_artifact_urn: report.artifact_urn,
  };
}

function explicitSelection(
  node: GraphNode,
  report: EvidenceFixture,
  targetOntologyVersion: string,
): ImpactSelection {
  return {
    ...selection(node, report),
    target_ontology_version: targetOntologyVersion,
  };
}

function expectedDrift(
  base: RegistryOntologyPackageDetails,
  target: RegistryOntologyPackageDetails,
  declarationSha256: string | null,
  changes: OntologyDriftChanges = {
    ...emptyChanges(),
    added_concepts: ['new-only'],
    removed_concepts: ['old-only'],
  },
  context: { target_source?: 'current' | 'explicit' } = {},
): RegistryOntologyDriftReport {
  return {
    advisory: true,
    read_only: true,
    ontology_kind: 'skill_area',
    status: 'compared',
    base_ontology: ontologyReference(base),
    target_ontology: ontologyReference(target),
    target_source: context.target_source ?? 'current',
    current_declaration_sha256: declarationSha256,
    authoring_format_changed: base.ontology_format !== target.ontology_format,
    semantic_digest_changed: base.canonical_rdf_sha256 !== target.canonical_rdf_sha256,
    drift_detected: true,
    changes,
    changes_truncated: false,
    changes_sha256: changesSha256(changes),
    change_counts: changeCounts(changes),
  };
}

function expectedEvidenceFields(report: EvidenceFixture) {
  return {
    validation_evidence_artifact_urn: report.artifact_urn,
    validation_evidence_sha256: report.sha256,
    binding_source: 'exact_validation_report_snapshot' as const,
  };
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

describe('operator-selected published validation report ontology impact', () => {
  it('requires a strict anonymous report selection and returns no fake aligned rows', async () => {
    const { app, token, deps } = await buildTestApp();
    const current = await createPackage(app, token, packageInput('query-validation/current-v1'));
    const policy = await createPolicy(app, token);
    const seeded = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:query-validation',
      lifecycle_status: 'published',
      ontology_package: current,
      policy_package: policy,
    });
    const selected = selection(seeded.node, seeded.report);
    const query = new URLSearchParams(selected);
    const validQuery = `ontology_kind=skill_area&publication_urn=${encodeURIComponent(selected.publication_urn)}&validation_report_artifact_urn=${encodeURIComponent(selected.validation_report_artifact_urn)}`;
    expect(query.toString()).toBe(validQuery);
    const prefix = '/v1/recertification/published-ontology-impact?';
    const invalidQueries = [
      prefix,
      `${prefix}ontology_kind=skill_area`,
      `${prefix}publication_urn=${encodeURIComponent(selected.publication_urn)}&validation_report_artifact_urn=${encodeURIComponent(selected.validation_report_artifact_urn)}`,
      `${prefix}ontology_kind=skill_area&publication_urn=${encodeURIComponent(selected.publication_urn)}`,
      `${prefix}ontology_kind=skill_area&validation_report_artifact_urn=${encodeURIComponent(selected.validation_report_artifact_urn)}`,
      `${prefix}ontology_kind=domain&publication_urn=${encodeURIComponent(selected.publication_urn)}&validation_report_artifact_urn=${encodeURIComponent(selected.validation_report_artifact_urn)}`,
      `${prefix}ontology_kind=skill_area&publication_urn=not-a-version-urn&validation_report_artifact_urn=${encodeURIComponent(selected.validation_report_artifact_urn)}`,
      `${prefix}ontology_kind=skill_area&publication_urn=${encodeURIComponent('urn:sg:skill-version:skill:bad@v0')}&validation_report_artifact_urn=${encodeURIComponent(selected.validation_report_artifact_urn)}`,
      `${prefix}ontology_kind=skill_area&publication_urn=${encodeURIComponent(selected.publication_urn)}&validation_report_artifact_urn=urn:sg:artifact:sha256:ABC`,
      `${prefix}ontology_kind=skill_area&publication_urn=${encodeURIComponent(selected.publication_urn)}&validation_report_artifact_urn=${encodeURIComponent('urn:sg:artifact:sha256:' + 'A'.repeat(64))}`,
      `${prefix}ontology_kind=skill_area&publication_urn=${encodeURIComponent(selected.publication_urn)}&validation_report_artifact_urn=${encodeURIComponent(selected.validation_report_artifact_urn)}&entity_type=skill`,
      `${prefix}ontology_kind=skill_area&publication_urn=${encodeURIComponent(selected.publication_urn)}&validation_report_artifact_urn=${encodeURIComponent(selected.validation_report_artifact_urn)}&base_ontology_version=old`,
      `${prefix}ontology_kind=skill_area&publication_urn=${encodeURIComponent(selected.publication_urn)}&validation_report_artifact_urn=${encodeURIComponent(selected.validation_report_artifact_urn)}&limit=1`,
      `${prefix}ontology_kind=skill_area&publication_urn=${encodeURIComponent(selected.publication_urn)}&validation_report_artifact_urn=${encodeURIComponent(selected.validation_report_artifact_urn)}&offset=1`,
      `${prefix}ontology_kind=skill_area&publication_urn=${encodeURIComponent(selected.publication_urn)}&validation_report_artifact_urn=${encodeURIComponent(selected.validation_report_artifact_urn)}&target_ontology_version=`,
      `${prefix}ontology_kind=skill_area&publication_urn=${encodeURIComponent(selected.publication_urn)}&validation_report_artifact_urn=${encodeURIComponent(selected.validation_report_artifact_urn)}&target_ontology_version=${'t'.repeat(201)}`,
    ];
    for (const path of invalidQueries) {
      const response = await app.request(path);
      expect(response.status, path).toBe(400);
      await expect(response.json(), path).resolves.toMatchObject({
        error: { code: 'VALIDATION_ERROR' },
      });
    }
    await declareCurrent(app, token, {
      declaration_id: 'query-validation-current',
      action: 'declare',
      ontology_version: current.ontology_version,
      expected: null,
    });
    await expect(getImpact(app, selected)).resolves.toEqual({
      advisory: true,
      read_only: true,
      automatic_recertification: false,
      automatic_certification: false,
      assessment_scope: 'published_validation_report',
      evidence_kind: 'validation_report',
      evaluated: true,
      ontology_kind: 'skill_area',
      target_source: 'current',
      target_ontology: ontologyReference(current),
      current: {
        ontology_kind: 'skill_area',
        status: 'declared',
        declaration_sha256: expect.any(String),
        ontology_package: ontologyReference(current),
      },
      item: null,
      drift_reports: [],
    });
    const openapi = await app.request('/v1/openapi.json');
    expect(openapi.status).toBe(200);
    const document = await openapi.json() as {
      paths: Record<string, { get?: { responses?: Record<string, unknown> } }>;
    };
    const operation = document.paths['/v1/recertification/published-ontology-impact']?.get;
    expect(operation?.responses).toHaveProperty('404');
    expect(operation?.responses).toHaveProperty('422');
  });

  it('evaluates registry_shape published-report impact with requested kind and explicit target preflight', async () => {
    const { app, token, deps } = await buildTestApp();
    const shapeV1 = await createPackage(app, token, packageInput('shape-report/v1', {
      kind: 'registry_shape',
      document: { kind: 'registry_shape', concepts: [{ id: 'lifecycle' }], disjoint: [] },
    }));
    const shapeV2 = await createPackage(app, token, packageInput('shape-report/v2', {
      kind: 'registry_shape',
      predecessor: shapeV1.ontology_version,
      document: {
        kind: 'registry_shape',
        concepts: [{ id: 'lifecycle' }, { id: 'provenance' }],
        disjoint: [],
      },
    }));
    const skillOntology = await createPackage(app, token, packageInput('shape-report/skill-v1'));
    const policy = await createPolicy(app, token);
    const shapeSeed = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:shape-report-target',
      lifecycle_status: 'published',
      ontology_package: shapeV1,
      policy_package: policy,
    });
    const skillSeed = await seedPublished(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:shape-report-skill-evidence',
      lifecycle_status: 'published',
      ontology_package: skillOntology,
      policy_package: policy,
    });

    await expect(
      getImpact(app, selection(shapeSeed.node, shapeSeed.report, 'registry_shape')),
    ).resolves.toMatchObject({
      evaluated: false,
      ontology_kind: 'registry_shape',
      target_source: 'current',
      target_ontology: null,
      current: {
        ontology_kind: 'registry_shape',
        status: 'undeclared',
        declaration_sha256: null,
        ontology_package: null,
      },
      item: null,
      drift_reports: [],
    });

    const declaration = await declareCurrent(app, token, {
      declaration_id: 'shape-report-current',
      ontology_kind: 'registry_shape',
      action: 'declare',
      ontology_version: shapeV2.ontology_version,
      expected: null,
    });
    const alignedShape = await seedPublished(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:shape-report-aligned',
      lifecycle_status: 'published',
      ontology_package: shapeV2,
      policy_package: policy,
    });
    await expect(
      getImpact(app, selection(alignedShape.node, alignedShape.report, 'registry_shape')),
    ).resolves.toMatchObject({
      evaluated: true,
      ontology_kind: 'registry_shape',
      target_source: 'current',
      target_ontology: ontologyReference(shapeV2),
      item: null,
      drift_reports: [],
    });
    const report = await getImpact(
      app,
      selection(shapeSeed.node, shapeSeed.report, 'registry_shape'),
    );
    expect(report).toMatchObject({
      evaluated: true,
      ontology_kind: 'registry_shape',
      target_source: 'current',
      target_ontology: ontologyReference(shapeV2),
      current: {
        ontology_kind: 'registry_shape',
        status: 'declared',
        declaration_sha256: declaration.declaration_sha256,
        ontology_package: ontologyReference(shapeV2),
      },
      item: {
        publication_urn: shapeSeed.node.urn,
        bound_ontology_version: shapeV1.ontology_version,
        ...expectedEvidenceFields(shapeSeed.report),
        assessment: 'drift_detected',
        reasons: ['operator_current_ontology_differs'],
        drift_ref: {
          bound_ontology_version: shapeV1.ontology_version,
          changes_sha256: expect.any(String),
        },
      },
    });
    expect(report.drift_reports).toHaveLength(1);
    expect(report.drift_reports[0]?.report.ontology_kind).toBe('registry_shape');

    const kindMismatch = await getImpact(
      app,
      selection(skillSeed.node, skillSeed.report, 'registry_shape'),
    );
    expect(kindMismatch.item).toMatchObject({
      publication_urn: skillSeed.node.urn,
      ...expectedEvidenceFields(skillSeed.report),
      assessment: 'evidence_mismatch',
      reasons: ['ontology_evidence_kind_mismatch'],
      drift_ref: null,
      reason: 'Validation evidence is bound to an ontology kind outside registry_shape impact scope.',
    });
    expect(kindMismatch.drift_reports).toEqual([]);

    const explicitAligned = await getImpact(app, {
      ...selection(shapeSeed.node, shapeSeed.report, 'registry_shape'),
      target_ontology_version: shapeV1.ontology_version,
    });
    expect(explicitAligned).toMatchObject({
      evaluated: true,
      ontology_kind: 'registry_shape',
      target_source: 'explicit',
      target_ontology: ontologyReference(shapeV1),
      current: {
        ontology_kind: 'registry_shape',
        status: 'declared',
        ontology_package: ontologyReference(shapeV2),
      },
      item: null,
      drift_reports: [],
    });

    const wrongExplicitTarget = await requestImpact(app, {
      ...selection(shapeSeed.node, shapeSeed.report, 'registry_shape'),
      target_ontology_version: skillOntology.ontology_version,
    });
    expect(wrongExplicitTarget.status).toBe(400);
    await expect(wrongExplicitTarget.json()).resolves.toEqual({
      error: {
        code: 'ONTOLOGY_DRIFT_INVALID',
        message: 'Explicit target ontology must be a registry_shape package.',
      },
    });
  });

  it('does not evaluate a selected report while current is undeclared, cleared, or invalid', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('selected-postures/v1'));
    const policy = await createPolicy(app, token);
    const seeded = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:selected-postures',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
    });
    const selected = selection(seeded.node, seeded.report);
    await expect(getImpact(app, selected)).resolves.toMatchObject({
      evaluated: false,
      target_source: 'current',
      target_ontology: null,
      item: null,
      drift_reports: [],
      current: { status: 'undeclared', declaration_sha256: null, ontology_package: null },
    });
    const declared = await declareCurrent(app, token, {
      declaration_id: 'selected-postures-declare',
      action: 'declare',
      ontology_version: v1.ontology_version,
      expected: null,
    });
    const cleared = await declareCurrent(app, token, {
      declaration_id: 'selected-postures-clear',
      action: 'clear',
      expected: declared.declaration_sha256,
    });
    await expect(getImpact(app, selected)).resolves.toMatchObject({
      evaluated: false,
      target_source: 'current',
      target_ontology: null,
      item: null,
      drift_reports: [],
      current: { status: 'cleared', declaration_sha256: cleared.declaration_sha256, ontology_package: null },
    });
    await declareCurrent(app, token, {
      declaration_id: 'selected-postures-redeclare',
      action: 'declare',
      ontology_version: v1.ontology_version,
      expected: cleared.declaration_sha256,
    });
    const head = await deps.graph.getNode(CURRENT_HEAD_URN);
    expect(head).not.toBeNull();
    await deps.graph.upsertNode({
      ...head!,
      properties: { ...head!.properties, revision: 'not-a-revision' },
    });
    await expect(getImpact(app, selected)).resolves.toMatchObject({
      evaluated: false,
      target_source: 'current',
      target_ontology: null,
      item: null,
      drift_reports: [],
      current: {
        status: 'invalid',
        declaration_sha256: null,
        ontology_package: null,
        reason: expect.any(String),
      },
    });
  });

  it('returns exact skill and agent evidence fields with one explicit drift report', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('exact-selection/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old-only' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('exact-selection/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new-only' }], disjoint: [] },
    }));
    const policy = await createPolicy(app, token);
    const declared = await declareCurrent(app, token, {
      declaration_id: 'exact-selection-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const validatedAt = '2025-02-03T04:05:06.000Z';
    const publishedAt = '2025-02-04T05:06:07.000Z';
    const fixtures = [
      await seedPublished(deps, {
        entity_type: 'SKILL_VERSION',
        logical_key: 'skill:exact-selection',
        lifecycle_status: 'published',
        ontology_package: v1,
        policy_package: policy,
        ontology_version: 'raw/version-ontology-hint',
        policy_version: 'raw/version-policy-hint',
        published_at: publishedAt,
        evidence: { validatedAt },
      }),
      await seedPublished(deps, {
        entity_type: 'AGENT_VERSION',
        logical_key: 'agent:exact-selection',
        lifecycle_status: 'published',
        ontology_package: v1,
        policy_package: policy,
        published_at: null,
        evidence: { validatedAt },
      }),
    ];
    const core = deps.registryCore as unknown as SnapshotResolver;
    const originalResolve = core.resolveOntologyPackageSnapshot;
    const resolvedVersions: string[] = [];
    core.resolveOntologyPackageSnapshot = async (ontologyVersion) => {
      resolvedVersions.push(ontologyVersion);
      return await originalResolve.call(core, ontologyVersion);
    };
    try {
      for (const fixture of fixtures) {
        const report = await getImpact(app, selection(fixture.node, fixture.report));
        expect(report).toMatchObject({
          target_source: 'current',
          target_ontology: ontologyReference(v2),
        });
        expect(report.item).toEqual({
          publication_urn: fixture.node.urn,
          entity_type: fixture.node.entity_type,
          logical_key: fixture.report.evidence.logical_key,
          version: 1,
          lifecycle_status: 'published',
          published_at: fixture.report.evidence.published_at,
          version_ontology_version: fixture.report.evidence.version_ontology_version,
          version_policy_version: fixture.report.evidence.version_policy_version,
          validation_policy_version: policy.policy_version,
          validation_policy_package_artifact_urn: policy.artifact_urn,
          validation_policy_package_sha256: policy.sha256,
          bound_ontology_version: v1.ontology_version,
          validated_at: validatedAt,
          ...expectedEvidenceFields(fixture.report),
          assessment: 'drift_detected',
          reasons: ['operator_current_ontology_differs'],
          drift_ref: {
            bound_ontology_version: v1.ontology_version,
            changes_sha256: expectedDrift(v1, v2, declared.declaration_sha256).changes_sha256,
          },
        });
        expect(report.drift_reports).toEqual([{
          bound_ontology_version: v1.ontology_version,
          report: expectedDrift(v1, v2, declared.declaration_sha256),
        }]);
      }
    } finally {
      core.resolveOntologyPackageSnapshot = originalResolve;
    }
    expect(resolvedVersions.filter((version) => version === v2.ontology_version)).toHaveLength(6);
    expect(resolvedVersions.filter((version) => version === v1.ontology_version)).toHaveLength(2);
  });

  it('scans all strict linked published reports for attention without latest inference', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('attention-scan/v1'));
    const v2 = await createPackage(app, token, packageInput('attention-scan/v2', {
      predecessor: v1.ontology_version,
    }));
    const policy = await createPolicy(app, token);
    const before = await deps.registryCore.getPublishedOntologyImpactAttention();
    expect(before).toMatchObject({
      evaluated: false,
      items: [],
      total: 0,
      current: { status: 'undeclared' },
    });
    await declareCurrent(app, token, {
      declaration_id: 'attention-scan-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const driftSkill = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:attention-scan-drift',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
      evidence: { validatedAt: '2025-01-01T00:00:00.000Z' },
    });
    const alignedReportSameVersion = await seedValidationEvidence(
      deps,
      { node: driftSkill.node, pkg: v2, policyPackage: policy },
      { validatedAt: '2025-02-01T00:00:00.000Z' },
    );
    const invalidLegacy = await seedValidationEvidence(
      deps,
      { node: driftSkill.node, pkg: v1, policyPackage: policy },
      {
        validatedAt: '2025-03-01T00:00:00.000Z',
        payloadOverrides: { validator: 'legacy-v0' },
      },
    );
    const alignedAgent = await seedPublished(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:attention-scan-aligned',
      lifecycle_status: 'published',
      ontology_package: v2,
      policy_package: policy,
      evidence: { validatedAt: '2025-04-01T00:00:00.000Z' },
    });
    const driftAgent = await seedPublished(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:attention-scan-drift',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
      evidence: { validatedAt: '2025-05-01T00:00:00.000Z' },
    });
    const draftNode = await seedVersion(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:attention-scan-draft',
      lifecycle_status: 'validated',
      ontology_version: v1.ontology_version,
      policy_version: policy.policy_version,
    });
    await seedValidationEvidence(
      deps,
      { node: draftNode, pkg: v1, policyPackage: policy },
      { validatedAt: '2025-06-01T00:00:00.000Z' },
    );
    const deprecatedNode = await seedVersion(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:attention-scan-deprecated',
      lifecycle_status: 'deprecated',
      ontology_version: v1.ontology_version,
      policy_version: policy.policy_version,
    });
    await seedValidationEvidence(
      deps,
      { node: deprecatedNode, pkg: v1, policyPackage: policy },
      { validatedAt: '2025-07-01T00:00:00.000Z' },
    );
    await withNoWrites(deps, async () => {
      const scan = await deps.registryCore.getPublishedOntologyImpactAttention({ limit: 1 });
      expect(scan).toMatchObject({
        advisory: true,
        read_only: true,
        automatic_recertification: false,
        automatic_certification: false,
        assessment_scope: 'published_validation_report',
        evidence_kind: 'validation_report',
        evaluated: true,
        ontology_kind: 'skill_area',
        current: {
          ontology_kind: 'skill_area',
          status: 'declared',
          ontology_package: ontologyReference(v2),
        },
        total: 2,
        limit: 1,
        scanned_versions: 3,
        scanned_reports: 5,
        skipped_reports: 1,
        aligned_reports: 2,
      });
      expect(scan.items).toHaveLength(1);
      expect(scan.items[0]).toMatchObject({
        publication_urn: driftSkill.node.urn,
        entity_type: 'SKILL_VERSION',
        logical_key: 'skill:attention-scan-drift',
        version: 1,
        lifecycle_status: 'published',
        bound_ontology_version: v1.ontology_version,
        validated_at: '2025-01-01T00:00:00.000Z',
        ...expectedEvidenceFields(driftSkill.report),
        assessment: 'drift_detected',
        reasons: ['operator_current_ontology_differs'],
        drift_ref: {
          bound_ontology_version: v1.ontology_version,
          changes_sha256: changesSha256({
            ...emptyChanges(),
            added_concepts: ['attention-scan-v2-concept'],
            removed_concepts: ['attention-scan-v1-concept'],
          }),
        },
      });

      const full = await deps.registryCore.getPublishedOntologyImpactAttention({ limit: 200 });
      expect(full.items.map((item) => [item.publication_urn, item.assessment])).toEqual([
        [driftSkill.node.urn, 'drift_detected'],
        [driftAgent.node.urn, 'drift_detected'],
      ]);
      expect(
        full.items.some(
          (item) => item.validation_evidence_artifact_urn === alignedReportSameVersion.artifact_urn,
        ),
      ).toBe(false);
      expect(
        full.items.some((item) => item.validation_evidence_artifact_urn === invalidLegacy.artifact_urn),
      ).toBe(false);
      expect(full.items.some((item) => item.publication_urn === alignedAgent.node.urn)).toBe(false);
      expect(full.items.some((item) => item.publication_urn === draftNode.urn)).toBe(false);
      expect(full.items.some((item) => item.publication_urn === deprecatedNode.urn)).toBe(false);

      const attention = await app.request('/v1/attention?category=ontology');
      expect(attention.status).toBe(200);
      const attentionBody = (await attention.json()) as {
        items: Array<Record<string, unknown>>;
        categories: Array<Record<string, unknown>>;
      };
      expect(attentionBody.items).toHaveLength(2);
      expect(attentionBody.items).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            item_id: `ontology:published_impact:drift_detected:${driftSkill.node.urn}:${driftSkill.report.artifact_urn}`,
            category: 'ontology',
            severity: 'warning',
            reason: 'ontology_published_impact_drift_detected',
            subject: driftSkill.node.urn,
            occurred_at: '2025-01-01T00:00:00.000Z',
            href: `/v1/recertification/published-ontology-impact?${new URLSearchParams({
              ontology_kind: 'skill_area',
              publication_urn: driftSkill.node.urn,
              validation_report_artifact_urn: driftSkill.report.artifact_urn,
            }).toString()}`,
          }),
        ]),
      );
      expect(attentionBody.categories).toEqual([
        expect.objectContaining({
          category: 'ontology',
          status: 'ok',
          critical: 0,
          warning: 2,
          info: 0,
          total: 2,
        }),
      ]);
    });
  });

  it('surfaces unreadable and evidence-mismatch rows during an attention scan', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('attention-soft/v1'));
    const v2 = await createPackage(app, token, packageInput('attention-soft/current-v2', {
      predecessor: v1.ontology_version,
    }));
    const wrongKind = await createPackage(app, token, packageInput('attention-soft/registry-v1', {
      kind: 'registry_shape',
      document: { kind: 'registry_shape', concepts: [{ id: 'lifecycle' }], disjoint: [] },
    }));
    const policy = await createPolicy(app, token);
    await declareCurrent(app, token, {
      declaration_id: 'attention-soft-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const missingNode = await seedVersion(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:attention-scan-missing',
      lifecycle_status: 'published',
      ontology_version: 'attention-soft/missing-v1',
      policy_version: policy.policy_version,
    });
    await seedValidationEvidence(
      deps,
      { node: missingNode, pkg: v2, policyPackage: policy },
      { ontologyVersion: 'attention-soft/missing-v1' },
    );
    const kindMismatch = await seedPublished(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:attention-scan-wrong-kind',
      lifecycle_status: 'published',
      ontology_package: wrongKind,
      policy_package: policy,
    });
    const fingerprintMismatch = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:attention-scan-wrong-fingerprint',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
      evidence: { fingerprintPackage: v2 },
    });
    await withNoWrites(deps, async () => {
      const scan = await deps.registryCore.getPublishedOntologyImpactAttention({ limit: 200 });
      expect(scan).toMatchObject({
        evaluated: true,
        total: 3,
        scanned_versions: 3,
        scanned_reports: 3,
        skipped_reports: 0,
        aligned_reports: 0,
      });
      const byPublication = new Map(scan.items.map((item) => [item.publication_urn, item]));
      expect(byPublication.get(missingNode.urn)).toMatchObject({
        assessment: 'ontology_unreadable',
        reasons: ['bound_ontology_unreadable'],
        bound_ontology_version: 'attention-soft/missing-v1',
        drift_ref: null,
      });
      expect(byPublication.get(kindMismatch.node.urn)).toMatchObject({
        assessment: 'evidence_mismatch',
        reasons: ['ontology_evidence_kind_mismatch'],
        drift_ref: null,
      });
      expect(byPublication.get(fingerprintMismatch.node.urn)).toMatchObject({
        assessment: 'evidence_mismatch',
        reasons: ['ontology_evidence_package_mismatch'],
        drift_ref: null,
      });
    });
  });

  it('scans published validation reports against the requested registry_shape current', async () => {
    const { app, token, deps } = await buildTestApp();
    const shapeV1 = await createPackage(app, token, packageInput('shape-attention/v1', {
      kind: 'registry_shape',
      document: { kind: 'registry_shape', concepts: [{ id: 'lifecycle' }], disjoint: [] },
    }));
    const shapeV2 = await createPackage(app, token, packageInput('shape-attention/v2', {
      kind: 'registry_shape',
      predecessor: shapeV1.ontology_version,
      document: {
        kind: 'registry_shape',
        concepts: [{ id: 'lifecycle' }, { id: 'provenance' }],
        disjoint: [],
      },
    }));
    const skillPackage = await createPackage(app, token, packageInput('shape-attention/skill-v1'));
    const policy = await createPolicy(app, token);

    await expect(
      deps.registryCore.getPublishedOntologyImpactAttention({
        ontology_kind: 'registry_shape',
        limit: 200,
      }),
    ).resolves.toMatchObject({
      evaluated: false,
      ontology_kind: 'registry_shape',
      current: {
        ontology_kind: 'registry_shape',
        status: 'undeclared',
        declaration_sha256: null,
        ontology_package: null,
      },
      items: [],
      total: 0,
    });
    const declaration = await declareCurrent(app, token, {
      declaration_id: 'shape-attention-current',
      ontology_kind: 'registry_shape',
      action: 'declare',
      ontology_version: shapeV2.ontology_version,
      expected: null,
    });

    const driftShape = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:shape-attention-drift',
      lifecycle_status: 'published',
      ontology_package: shapeV1,
      policy_package: policy,
      evidence: { validatedAt: '2025-01-01T00:00:00.000Z' },
    });
    const alignedShape = await seedPublished(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:shape-attention-aligned',
      lifecycle_status: 'published',
      ontology_package: shapeV2,
      policy_package: policy,
      evidence: { validatedAt: '2025-02-01T00:00:00.000Z' },
    });
    const skillEvidence = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:shape-attention-skill-evidence',
      lifecycle_status: 'published',
      ontology_package: skillPackage,
      policy_package: policy,
      evidence: { validatedAt: '2025-03-01T00:00:00.000Z' },
    });

    await withNoWrites(deps, async () => {
      const scan = await deps.registryCore.getPublishedOntologyImpactAttention({
        ontology_kind: 'registry_shape',
        limit: 200,
      });
      expect(scan).toMatchObject({
        advisory: true,
        read_only: true,
        evaluated: true,
        ontology_kind: 'registry_shape',
        current: {
          ontology_kind: 'registry_shape',
          status: 'declared',
          declaration_sha256: declaration.declaration_sha256,
          ontology_package: ontologyReference(shapeV2),
        },
        total: 2,
        scanned_versions: 3,
        scanned_reports: 3,
        skipped_reports: 0,
        aligned_reports: 1,
      });
      const byPublication = new Map(scan.items.map((item) => [item.publication_urn, item]));
      expect(byPublication.get(driftShape.node.urn)).toMatchObject({
        publication_urn: driftShape.node.urn,
        bound_ontology_version: shapeV1.ontology_version,
        ...expectedEvidenceFields(driftShape.report),
        assessment: 'drift_detected',
        reasons: ['operator_current_ontology_differs'],
        drift_ref: {
          bound_ontology_version: shapeV1.ontology_version,
          changes_sha256: changesSha256({
            ...emptyChanges(),
            added_concepts: ['provenance'],
            removed_concepts: [],
          }),
        },
      });
      expect(byPublication.get(skillEvidence.node.urn)).toMatchObject({
        publication_urn: skillEvidence.node.urn,
        bound_ontology_version: skillPackage.ontology_version,
        assessment: 'evidence_mismatch',
        reasons: ['ontology_evidence_kind_mismatch'],
        drift_ref: null,
        reason: 'Validation evidence is bound to an ontology kind outside registry_shape impact scope.',
      });
      expect(byPublication.has(alignedShape.node.urn)).toBe(false);

      // The default scan remains skill_area and fails closed while skill_area is
      // undeclared.
      await expect(
        deps.registryCore.getPublishedOntologyImpactAttention({ limit: 200 }),
      ).resolves.toMatchObject({
        evaluated: false,
        ontology_kind: 'skill_area',
        current: { ontology_kind: 'skill_area', status: 'undeclared' },
        items: [],
        total: 0,
      });
    });

    // With only registry_shape declared, the attention inbox scans that kind;
    // other-kind evidence remains visible as a soft mismatch until its own
    // current is declared.
    const shapeOnlyAttention = await app.request('/v1/attention?category=ontology');
    expect(shapeOnlyAttention.status).toBe(200);
    const shapeOnlyBody = (await shapeOnlyAttention.json()) as {
      items: Array<Record<string, unknown>>;
    };
    expect(
      shapeOnlyBody.items
        .filter((item) =>
          String(item['item_id'] ?? '').startsWith('ontology:published_impact:'),
        )
        .map((item) => [item['subject'], item['reason']]),
    ).toEqual([
      [skillEvidence.node.urn, 'ontology_published_impact_evidence_mismatch'],
      [driftShape.node.urn, 'ontology_published_impact_drift_detected'],
    ]);

    await declareCurrent(app, token, {
      declaration_id: 'shape-attention-skill-current',
      ontology_kind: 'skill_area',
      action: 'declare',
      ontology_version: skillPackage.ontology_version,
      expected: null,
    });
    const attention = await app.request('/v1/attention?category=ontology');
    expect(attention.status).toBe(200);
    const attentionBody = (await attention.json()) as {
      items: Array<Record<string, unknown>>;
    };
    const publishedItems = attentionBody.items.filter((item) =>
      String(item['item_id'] ?? '').startsWith('ontology:published_impact:'),
    );
    expect(publishedItems).toEqual([
      expect.objectContaining({
        item_id: `ontology:published_impact:drift_detected:${driftShape.node.urn}:${driftShape.report.artifact_urn}`,
        severity: 'warning',
        reason: 'ontology_published_impact_drift_detected',
        subject: driftShape.node.urn,
        href: `/v1/recertification/published-ontology-impact?${new URLSearchParams({
          ontology_kind: 'registry_shape',
          publication_urn: driftShape.node.urn,
          validation_report_artifact_urn: driftShape.report.artifact_urn,
        }).toString()}`,
      }),
    ]);
  });

  it('omits other-kind and unreadable attention evidence before pagination and totals', async () => {
    const { app, token, deps } = await buildTestApp();
    const skillV1 = await createPackage(app, token, packageInput('attention-omit/skill-v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old-only' }], disjoint: [] },
    }));
    const skillV2 = await createPackage(app, token, packageInput('attention-omit/skill-v2', {
      predecessor: skillV1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new-only' }], disjoint: [] },
    }));
    const shapePackage = await createPackage(app, token, packageInput('attention-omit/shape-v1', {
      kind: 'registry_shape',
      document: { kind: 'registry_shape', concepts: [{ id: 'lifecycle' }], disjoint: [] },
    }));
    const policy = await createPolicy(app, token);
    await declareCurrent(app, token, {
      declaration_id: 'attention-omit-current',
      ontology_kind: 'skill_area',
      action: 'declare',
      ontology_version: skillV2.ontology_version,
      expected: null,
    });
    const shapeEvidence = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:attention-omit-shape',
      lifecycle_status: 'published',
      ontology_package: shapePackage,
      policy_package: policy,
      evidence: { validatedAt: '2025-01-01T00:00:00.000Z' },
    });
    const missingNode = await seedVersion(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:attention-omit-missing',
      lifecycle_status: 'published',
      ontology_version: 'attention-omit/missing-v1',
      policy_version: policy.policy_version,
    });
    await seedValidationEvidence(
      deps,
      { node: missingNode, pkg: skillV2, policyPackage: policy },
      {
        ontologyVersion: 'attention-omit/missing-v1',
        validatedAt: '2025-01-02T00:00:00.000Z',
      },
    );
    const skillDrift = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:attention-omit-drift',
      lifecycle_status: 'published',
      ontology_package: skillV1,
      policy_package: policy,
      evidence: { validatedAt: '2025-02-01T00:00:00.000Z' },
    });
    await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:attention-omit-aligned',
      lifecycle_status: 'published',
      ontology_package: skillV2,
      policy_package: policy,
      evidence: { validatedAt: '2025-03-01T00:00:00.000Z' },
    });

    await withNoWrites(deps, async () => {
      // Default mode keeps other-kind/unreadable evidence as rows; with a page
      // of one the older cross-kind mismatch occupies the page.
      const unfiltered = await deps.registryCore.getPublishedOntologyImpactAttention({
        ontology_kind: 'skill_area',
        limit: 1,
      });
      expect(unfiltered).toMatchObject({
        evaluated: true,
        ontology_kind: 'skill_area',
        total: 3,
        limit: 1,
        scanned_versions: 4,
        scanned_reports: 4,
        skipped_reports: 0,
        aligned_reports: 1,
      });
      expect(unfiltered.items).toHaveLength(1);
      expect(unfiltered.items[0]).toMatchObject({
        publication_urn: shapeEvidence.node.urn,
        assessment: 'evidence_mismatch',
        reasons: ['ontology_evidence_kind_mismatch'],
      });

      // Omitting both kinds before pagination keeps the own-kind drift finding
      // in the first page and computes totals over retained rows only.
      const filtered = await deps.registryCore.getPublishedOntologyImpactAttention({
        ontology_kind: 'skill_area',
        limit: 1,
        other_kind_evidence: 'omit',
        unreadable_evidence: 'omit',
      });
      expect(filtered).toMatchObject({
        evaluated: true,
        ontology_kind: 'skill_area',
        total: 1,
        limit: 1,
        scanned_versions: 4,
        scanned_reports: 4,
        skipped_reports: 2,
        aligned_reports: 1,
      });
      expect(filtered.items).toHaveLength(1);
      expect(filtered.items[0]).toMatchObject({
        publication_urn: skillDrift.node.urn,
        assessment: 'drift_detected',
        reasons: ['operator_current_ontology_differs'],
        bound_ontology_version: skillV1.ontology_version,
      });

      const omitOtherOnly = await deps.registryCore.getPublishedOntologyImpactAttention({
        ontology_kind: 'skill_area',
        limit: 10,
        other_kind_evidence: 'omit',
      });
      expect(omitOtherOnly.total).toBe(2);
      expect(omitOtherOnly.items.map((item) => [item.publication_urn, item.assessment])).toEqual([
        [missingNode.urn, 'ontology_unreadable'],
        [skillDrift.node.urn, 'drift_detected'],
      ]);
    });
  });

  it('skips a published version that becomes deprecated before attention evidence loading', async () => {
    const { app, token, deps } = await buildTestApp();
    const current = await createPackage(app, token, packageInput('attention-lifecycle-race/v1'));
    const policy = await createPolicy(app, token);
    await declareCurrent(app, token, {
      declaration_id: 'attention-lifecycle-race-current',
      action: 'declare',
      ontology_version: current.ontology_version,
      expected: null,
    });
    const seeded = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:attention-lifecycle-race',
      lifecycle_status: 'published',
      ontology_package: current,
      policy_package: policy,
    });
    const core = deps.registryCore as unknown as PublishedEvidenceLoader;
    const originalLoader = core.loadPublishedValidationEvidence;
    let loads = 0;
    core.loadPublishedValidationEvidence = async (publicationUrn, reportUrn, cache) => {
      loads += 1;
      if (loads === 1) {
        const version = await deps.graph.getNode(seeded.node.urn);
        await deps.graph.upsertNode({
          ...seeded.node,
          properties: { ...version!.properties, lifecycle_status: 'deprecated' },
        });
      }
      return await originalLoader.call(core, publicationUrn, reportUrn, cache);
    };
    try {
      const scan = await deps.registryCore.getPublishedOntologyImpactAttention({ limit: 200 });
      expect(loads).toBe(1);
      expect(scan).toMatchObject({
        evaluated: true,
        items: [],
        total: 0,
        scanned_versions: 1,
        scanned_reports: 1,
        skipped_reports: 1,
        aligned_reports: 0,
      });
    } finally {
      core.loadPublishedValidationEvidence = originalLoader;
    }
  });

  it('fails closed when operator-current advances during an attention scan', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('attention-race/v1'));
    const v2 = await createPackage(app, token, packageInput('attention-race/v2', {
      predecessor: v1.ontology_version,
    }));
    const v3 = await createPackage(app, token, packageInput('attention-race/v3', {
      predecessor: v2.ontology_version,
    }));
    const policy = await createPolicy(app, token);
    const initial = await declareCurrent(app, token, {
      declaration_id: 'attention-race-v2',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const seeded = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:attention-race',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
    });
    const originalGetBySha256 = deps.registryCas.getBySha256;
    let advanced = false;
    let latest!: OntologyCurrentDeclaration;
    deps.registryCas.getBySha256 = async (sha256) => {
      const stored = await originalGetBySha256.call(deps.registryCas, sha256);
      if (!advanced && sha256 === seeded.report.sha256) {
        advanced = true;
        latest = await declareCurrent(app, token, {
          declaration_id: 'attention-race-v3',
          action: 'declare',
          ontology_version: v3.ontology_version,
          expected: initial.declaration_sha256,
        });
      }
      return stored;
    };
    try {
      const scan = await deps.registryCore.getPublishedOntologyImpactAttention({ limit: 200 });
      expect(advanced).toBe(true);
      expect(scan).toMatchObject({
        evaluated: false,
        items: [],
        total: 0,
        reason: 'Current ontology declaration changed during impact evaluation.',
        current: {
          status: 'declared',
          declaration_sha256: latest.declaration_sha256,
          ontology_package: ontologyReference(v3),
        },
        scanned_versions: 1,
        scanned_reports: 1,
        skipped_reports: 0,
        aligned_reports: 0,
      });
      expect(
        currentStatus(await getCurrent(app)).current_declaration?.declaration_sha256,
      ).toBe(latest.declaration_sha256);
    } finally {
      deps.registryCas.getBySha256 = originalGetBySha256;
    }
  });

  it('returns aligned selections as null items and reuses an exactly-current target across formats', async () => {
    const { app, token, deps } = await buildTestApp();
    const document: OntologyDocument = {
      kind: 'skill_area',
      concepts: [{ id: 'stable', label: 'Same label' }],
      disjoint: [],
    };
    const current = await createPackage(app, token, packageInput('aligned-selection/current-v1', { document }));
    const owlEquivalent = await createPackage(app, token, packageInput('aligned-selection/owl-v1', {
      document,
      format: 'owl-turtle',
    }));
    const policy = await createPolicy(app, token);
    await declareCurrent(app, token, {
      declaration_id: 'aligned-selection-current',
      action: 'declare',
      ontology_version: current.ontology_version,
      expected: null,
    });
    const exactCurrent = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:aligned-exact-current',
      lifecycle_status: 'published',
      ontology_package: current,
      policy_package: policy,
    });
    const semanticEqual = await seedPublished(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:aligned-semantic-equal',
      lifecycle_status: 'published',
      ontology_package: owlEquivalent,
      policy_package: policy,
    });
    const core = deps.registryCore as unknown as SnapshotResolver;
    const originalResolve = core.resolveOntologyPackageSnapshot;
    const resolvedVersions: string[] = [];
    core.resolveOntologyPackageSnapshot = async (ontologyVersion) => {
      resolvedVersions.push(ontologyVersion);
      return await originalResolve.call(core, ontologyVersion);
    };
    try {
      for (const fixture of [exactCurrent, semanticEqual]) {
        const report = await getImpact(app, selection(fixture.node, fixture.report));
        expect(report).toMatchObject({
          evaluated: true,
          target_source: 'current',
          target_ontology: ontologyReference(current),
          item: null,
          drift_reports: [],
        });
      }
    } finally {
      core.resolveOntologyPackageSnapshot = originalResolve;
    }
    expect(resolvedVersions.filter((version) => version === current.ontology_version)).toHaveLength(6);
    expect(resolvedVersions.filter((version) => version === owlEquivalent.ontology_version)).toHaveLength(1);
  });

  it('produces identical semantic drift changes for equal legacy and OWL report inputs', async () => {
    const { app, token, deps } = await buildTestApp();
    const baseDocument: OntologyDocument = {
      kind: 'skill_area',
      concepts: [{ id: 'stable' }, { id: 'old-only' }],
      disjoint: [],
    };
    const targetDocument: OntologyDocument = {
      kind: 'skill_area',
      concepts: [{ id: 'stable' }, { id: 'new-only' }],
      disjoint: [],
    };
    const legacyBase = await createPackage(app, token, packageInput('drift-parity/legacy-v1', {
      document: baseDocument,
    }));
    const owlBase = await createPackage(app, token, packageInput('drift-parity/owl-v1', {
      document: baseDocument,
      format: 'owl-turtle',
    }));
    const current = await createPackage(app, token, packageInput('drift-parity/current-v2', {
      predecessor: legacyBase.ontology_version,
      document: targetDocument,
    }));
    const policy = await createPolicy(app, token);
    const declared = await declareCurrent(app, token, {
      declaration_id: 'drift-parity-current',
      action: 'declare',
      ontology_version: current.ontology_version,
      expected: null,
    });
    const legacy = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:drift-parity-legacy',
      lifecycle_status: 'published',
      ontology_package: legacyBase,
      policy_package: policy,
    });
    const owl = await seedPublished(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:drift-parity-owl',
      lifecycle_status: 'published',
      ontology_package: owlBase,
      policy_package: policy,
    });
    const legacyReport = await getImpact(app, selection(legacy.node, legacy.report));
    const owlReport = await getImpact(app, selection(owl.node, owl.report));
    expect(legacyReport.drift_reports).toHaveLength(1);
    expect(owlReport.drift_reports).toHaveLength(1);
    const legacyDrift = legacyReport.drift_reports[0]!;
    const owlDrift = owlReport.drift_reports[0]!;
    expect(legacyDrift.bound_ontology_version).toBe(legacyBase.ontology_version);
    expect(owlDrift.bound_ontology_version).toBe(owlBase.ontology_version);
    expect(legacyDrift.report).toEqual(expectedDrift(legacyBase, current, declared.declaration_sha256));
    expect(owlDrift.report).toMatchObject({
      changes: legacyDrift.report.changes,
      changes_sha256: legacyDrift.report.changes_sha256,
      change_counts: legacyDrift.report.change_counts,
      base_ontology: ontologyReference(owlBase),
    });
  });

  it('distinguishes missing selections (404) from invalid or unlinked reports (422)', async () => {
    const { app, token, deps, root } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('invalid-selection/v1'));
    const current = await createPackage(app, token, packageInput('invalid-selection/current-v2', {
      predecessor: v1.ontology_version,
    }));
    const policy = await createPolicy(app, token);
    await declareCurrent(app, token, {
      declaration_id: 'invalid-selection-current',
      action: 'declare',
      ontology_version: current.ontology_version,
      expected: null,
    });
    const valid = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:valid-selection',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
    });
    const other = await seedPublished(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:other-report',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
    });
    const wrongRole = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:wrong-report-role',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
      evidence: { role: 'certification_evidence' },
    });
    const wrongPublication = await seedPublished(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:wrong-publication',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
      evidence: { publicationUrn: skillVersionUrn('skill:somebody-else', 1) },
    });
    const missingFingerprint = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:missing-policy-fingerprint',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
      evidence: { omitPolicyFingerprints: true },
    });
    const corrupt = await seedPublished(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:corrupt-report',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
    });
    const corruptPath = casPath(root, corrupt.report.sha256);
    await writeFile(corruptPath, '{"tampered":true}\n');
    const missingReportUrn = artifactUrn('0'.repeat(64));
    const notFoundCases: ImpactSelection[] = [
      { ontology_kind: 'skill_area', publication_urn: skillVersionUrn('skill:not-there', 1), validation_report_artifact_urn: valid.report.artifact_urn },
      { ...selection(valid.node, valid.report), validation_report_artifact_urn: missingReportUrn },
    ];
    const invalidCases: ImpactSelection[] = [
      selection(valid.node, other.report),
      selection(wrongRole.node, wrongRole.report),
      selection(wrongPublication.node, wrongPublication.report),
      selection(missingFingerprint.node, missingFingerprint.report),
      selection(corrupt.node, corrupt.report),
    ];
    try {
      for (const selected of notFoundCases) {
        const response = await requestImpact(app, selected);
        expect(response.status).toBe(404);
        await expect(response.json()).resolves.toEqual({
          error: { code: 'PUBLISHED_VALIDATION_EVIDENCE_NOT_FOUND', message: NOT_FOUND_MESSAGE },
        });
      }
      for (const selected of invalidCases) {
        const response = await requestImpact(app, selected);
        expect(response.status).toBe(422);
        await expect(response.json()).resolves.toEqual({
          error: { code: 'PUBLISHED_VALIDATION_EVIDENCE_INVALID', message: INVALID_MESSAGE },
        });
      }
    } finally {
      await writeFile(corruptPath, corrupt.report.bytes);
    }
  });

  it('uses the exact selected historical report without a mirror, head, or latest inference', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('historical-selection/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old-only' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('historical-selection/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new-only' }], disjoint: [] },
    }));
    const v3 = await createPackage(app, token, packageInput('historical-selection/v3', {
      predecessor: v2.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'latest-only' }], disjoint: [] },
    }));
    const policy = await createPolicy(app, token);
    await declareCurrent(app, token, {
      declaration_id: 'historical-selection-current',
      action: 'declare',
      ontology_version: v3.ontology_version,
      expected: null,
    });
    const node = await seedVersion(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:historical-selection',
      lifecycle_status: 'published',
      ontology_version: 'raw/version-hint',
      policy_version: policy.policy_version,
    });
    const older = await seedValidationEvidence(deps, { node, pkg: v1, policyPackage: policy }, {
      validatedAt: '2025-01-01T00:00:00.000Z',
    });
    const newer = await seedValidationEvidence(deps, { node, pkg: v2, policyPackage: policy }, {
      validatedAt: '2025-02-01T00:00:00.000Z',
    });
    expect((await deps.graph.listEdgesFrom(node.urn, REPORT_EDGE)).map((edge) => edge.to_urn))
      .toEqual(expect.arrayContaining([older.artifact_urn, newer.artifact_urn]));
    expect(await deps.graph.getNode(
      `urn:sg:current-validation-evidence:${encodeURIComponent(node.urn)}`,
    )).toBeNull();
    await expect(getImpact(app, selection(node, older))).resolves.toMatchObject({
      evaluated: true,
      target_source: 'current',
      target_ontology: ontologyReference(v3),
      item: {
        publication_urn: node.urn,
        version_ontology_version: 'raw/version-hint',
        bound_ontology_version: v1.ontology_version,
        validated_at: '2025-01-01T00:00:00.000Z',
        ...expectedEvidenceFields(older),
      },
    });
    await expect(getImpact(app, selection(node, newer))).resolves.toMatchObject({
      evaluated: true,
      target_source: 'current',
      target_ontology: ontologyReference(v3),
      item: {
        publication_urn: node.urn,
        bound_ontology_version: v2.ontology_version,
        validated_at: '2025-02-01T00:00:00.000Z',
        ...expectedEvidenceFields(newer),
      },
    });
    const version = await deps.graph.getNode(node.urn);
    expect(version?.properties).not.toHaveProperty('validation_evidence_artifact_urn');
    expect(version?.properties).not.toHaveProperty('validation_evidence_sha256');
  });

  it('returns soft unreadable and evidence-mismatch items for the selected report', async () => {
    const { app, token, deps, root } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('soft-selection/v1'));
    const v2 = await createPackage(app, token, packageInput('soft-selection/current-v2', {
      predecessor: v1.ontology_version,
    }));
    const corruptPackage = await createPackage(app, token, packageInput('soft-selection/corrupt-v1'));
    const wrongKind = await createPackage(app, token, packageInput('soft-selection/registry-v1', {
      kind: 'registry_shape',
      document: { kind: 'registry_shape', concepts: [{ id: 'lifecycle' }], disjoint: [] },
    }));
    const policy = await createPolicy(app, token);
    await declareCurrent(app, token, {
      declaration_id: 'soft-selection-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const missingNode = await seedVersion(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:missing-bound-package',
      lifecycle_status: 'published',
      ontology_version: 'soft-selection/missing-v1',
      policy_version: policy.policy_version,
    });
    const missing = await seedValidationEvidence(deps, {
      node: missingNode,
      pkg: v2,
      policyPackage: policy,
    }, { ontologyVersion: 'soft-selection/missing-v1' });
    const corrupt = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:corrupt-bound-package',
      lifecycle_status: 'published',
      ontology_package: corruptPackage,
      policy_package: policy,
    });
    const kindMismatch = await seedPublished(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:wrong-bound-kind',
      lifecycle_status: 'published',
      ontology_package: wrongKind,
      policy_package: policy,
    });
    const fingerprintMismatch = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:wrong-bound-fingerprint',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
      evidence: { fingerprintPackage: v2 },
    });
    const corruptPath = casPath(root, corruptPackage.sha256);
    const original = await readFile(corruptPath);
    try {
      await writeFile(corruptPath, '{"tampered":true}\n');
      for (const fixture of [
        { node: missingNode, report: missing },
        { node: corrupt.node, report: corrupt.report },
      ]) {
        await expect(getImpact(app, selection(fixture.node, fixture.report))).resolves.toMatchObject({
          evaluated: true,
          target_source: 'current',
          target_ontology: ontologyReference(v2),
          item: {
            publication_urn: fixture.node.urn,
            ...expectedEvidenceFields(fixture.report),
            assessment: 'ontology_unreadable',
            reasons: ['bound_ontology_unreadable'],
            drift_ref: null,
            reason: 'Bound ontology package evidence is missing or invalid.',
          },
          drift_reports: [],
        });
      }
      await expect(getImpact(app, selection(kindMismatch.node, kindMismatch.report))).resolves.toMatchObject({
        evaluated: true,
        target_source: 'current',
        target_ontology: ontologyReference(v2),
        item: {
          publication_urn: kindMismatch.node.urn,
          ...expectedEvidenceFields(kindMismatch.report),
          assessment: 'evidence_mismatch',
          reasons: ['ontology_evidence_kind_mismatch'],
          drift_ref: null,
          reason: 'Validation evidence is bound to an ontology kind outside skill_area impact scope.',
        },
        drift_reports: [],
      });
      await expect(getImpact(app, selection(fingerprintMismatch.node, fingerprintMismatch.report))).resolves.toMatchObject({
        evaluated: true,
        target_source: 'current',
        target_ontology: ontologyReference(v2),
        item: {
          publication_urn: fingerprintMismatch.node.urn,
          ...expectedEvidenceFields(fingerprintMismatch.report),
          assessment: 'evidence_mismatch',
          reasons: ['ontology_evidence_package_mismatch'],
          drift_ref: null,
          reason: 'Validation evidence fingerprints do not match the resolved ontology package.',
        },
        drift_reports: [],
      });
    } finally {
      await writeFile(corruptPath, original);
    }
  });

  it('fails closed when operator-current advances after explicit report verification', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('selected-current-race/v1'));
    const v2 = await createPackage(app, token, packageInput('selected-current-race/v2', {
      predecessor: v1.ontology_version,
    }));
    const v3 = await createPackage(app, token, packageInput('selected-current-race/v3', {
      predecessor: v2.ontology_version,
    }));
    const policy = await createPolicy(app, token);
    const initial = await declareCurrent(app, token, {
      declaration_id: 'selected-current-race-v2',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const seeded = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:selected-current-race',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
    });
    const originalGetBySha256 = deps.registryCas.getBySha256;
    let advanced = false;
    let latest!: OntologyCurrentDeclaration;
    deps.registryCas.getBySha256 = async (sha256) => {
      const stored = await originalGetBySha256.call(deps.registryCas, sha256);
      if (!advanced && sha256 === seeded.report.sha256) {
        advanced = true;
        latest = await declareCurrent(app, token, {
          declaration_id: 'selected-current-race-v3',
          action: 'declare',
          ontology_version: v3.ontology_version,
          expected: initial.declaration_sha256,
        });
      }
      return stored;
    };
    try {
      const report = await getImpact(app, selection(seeded.node, seeded.report));
      expect(advanced).toBe(true);
      expect(report).toMatchObject({
        evaluated: false,
        target_source: 'current',
        target_ontology: null,
        item: null,
        drift_reports: [],
        current: {
          status: 'declared',
          declaration_sha256: latest.declaration_sha256,
          ontology_package: ontologyReference(v3),
          reason: 'Current ontology declaration changed during impact evaluation.',
        },
      });
      expect(currentStatus(await getCurrent(app)).current_declaration?.declaration_sha256)
        .toBe(latest.declaration_sha256);
    } finally {
      deps.registryCas.getBySha256 = originalGetBySha256;
    }
  });

  it('fails closed when the selected current target becomes unreadable during evaluation', async () => {
    const { app, token, deps, root } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('selected-target-race/v1'));
    const v2 = await createPackage(app, token, packageInput('selected-target-race/v2', {
      predecessor: v1.ontology_version,
    }));
    const policy = await createPolicy(app, token);
    await declareCurrent(app, token, {
      declaration_id: 'selected-target-race-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const seeded = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:selected-target-race',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
    });
    const targetPath = casPath(root, v2.sha256);
    const original = await readFile(targetPath);
    const originalGetBySha256 = deps.registryCas.getBySha256;
    let corrupted = false;
    deps.registryCas.getBySha256 = async (sha256) => {
      const stored = await originalGetBySha256.call(deps.registryCas, sha256);
      if (!corrupted && sha256 === seeded.report.sha256) {
        corrupted = true;
        await writeFile(targetPath, '{"tampered-current-target":true}\n');
      }
      return stored;
    };
    try {
      const report = await getImpact(app, selection(seeded.node, seeded.report));
      expect(corrupted).toBe(true);
      expect(report).toMatchObject({
        evaluated: false,
        target_source: 'current',
        target_ontology: null,
        item: null,
        drift_reports: [],
        current: {
          status: 'invalid',
          declaration_sha256: null,
          ontology_package: null,
          reason: expect.any(String),
        },
      });
    } finally {
      deps.registryCas.getBySha256 = originalGetBySha256;
      await writeFile(targetPath, original);
    }
  });

  it.each(['lifecycle', 'missing node', 'unresolved report'] as const)(
    'rejects a selected report when its observed state changes to %s after verification',
    async (interleaving) => {
      const { app, token, deps } = await buildTestApp();
      const raceId = interleaving.replaceAll(' ', '-');
      const current = await createPackage(app, token, packageInput(`selected-identity-race/${raceId}/v1`));
      const policy = await createPolicy(app, token);
      await declareCurrent(app, token, {
        declaration_id: 'selected-identity-race-current',
        action: 'declare',
        ontology_version: current.ontology_version,
        expected: null,
      });
      const seeded = await seedPublished(deps, {
        entity_type: 'SKILL_VERSION',
        logical_key: `skill:selected-identity-${raceId}`,
        lifecycle_status: 'published',
        ontology_package: current,
        policy_package: policy,
      });
      const originalGetBySha256 = deps.registryCas.getBySha256;
      const originalGetNode = deps.graph.getNode;
      let interleaved = false;
      deps.registryCas.getBySha256 = async (sha256) => {
        const stored = await originalGetBySha256.call(deps.registryCas, sha256);
        if (!interleaved && sha256 === seeded.report.rdfSha256) {
          interleaved = true;
          if (interleaving === 'lifecycle') {
            await deps.graph.upsertNode({
              ...seeded.node,
              properties: { ...seeded.node.properties, lifecycle_status: 'certified' },
            });
          } else {
            const missingUrn = interleaving === 'missing node'
              ? seeded.node.urn
              : seeded.report.artifact_urn;
            deps.graph.getNode = async (urn) => urn === missingUrn
              ? null
              : await originalGetNode.call(deps.graph, urn);
          }
        }
        return stored;
      };
      try {
        const report = await getImpact(app, selection(seeded.node, seeded.report));
        expect(interleaved).toBe(true);
        expect(report).toMatchObject({
          evaluated: false,
          target_source: 'current',
          target_ontology: null,
          item: null,
          drift_reports: [],
        });
        expect(report.current.reason).toBe(EVIDENCE_CHANGED_REASON);
      } finally {
        deps.registryCas.getBySha256 = originalGetBySha256;
        deps.graph.getNode = originalGetNode;
      }
    },
  );

  it('maps request-local verification bytes above 16MiB to 413 without partial rows', async () => {
    const { app, token, deps } = await buildTestApp();
    const current = await createPackage(app, token, packageInput('selected-byte-budget/current-v1'));
    const policy = await createPolicy(app, token);
    await declareCurrent(app, token, {
      declaration_id: 'selected-byte-budget-current',
      action: 'declare',
      ontology_version: current.ontology_version,
      expected: null,
    });
    const seeded = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:selected-byte-budget',
      lifecycle_status: 'published',
      ontology_package: current,
      policy_package: policy,
    });
    const core = deps.registryCore as unknown as PublishedEvidenceLoader;
    const originalLoader = core.loadPublishedValidationEvidence;
    let loads = 0;
    core.loadPublishedValidationEvidence = async (_publicationUrn, _reportUrn, cache) => {
      loads += 1;
      if (!cache) throw new Error('Expected the request-local verification cache.');
      // Accounting regression only: simulates verified policy/report/RDF bytes
      // without constructing multi-megabyte CAS fixtures.
      cache.verification_bytes += 16_777_217;
      return null;
    };
    try {
      await withNoWrites(deps, async () => {
        for (const selected of [
          selection(seeded.node, seeded.report),
          explicitSelection(seeded.node, seeded.report, current.ontology_version),
        ]) {
          const response = await requestImpact(app, selected);
          expect(response.status).toBe(413);
          await expect(response.json()).resolves.toEqual({
            error: { code: 'PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE', message: TOO_LARGE_MESSAGE },
          });
        }
        expect(loads).toBe(2);
      });
    } finally {
      core.loadPublishedValidationEvidence = originalLoader;
    }
  });

  it('rejects a single canonical drift report above 1MiB', async () => {
    const { app, token, deps } = await buildTestApp();
    const ids = Array.from({ length: 200 }, (_, index) =>
      `common-${String(index).padStart(3, '0')}-${'c'.repeat(500)}`,
    );
    const baseDocument: OntologyDocument = {
      kind: 'skill_area',
      concepts: [
        ...ids.map((id, index) => ({
          id,
          label: `base-label-${index}-${'b'.repeat(500)}`,
          parents: [`base-parent-${index}-${'p'.repeat(500)}`],
        })),
        ...ids.map((_, index) => ({ id: `base-parent-${index}-${'p'.repeat(500)}` })),
      ],
      disjoint: ids.map((id, index) => [id, ids[(index + 1) % ids.length]!] as [string, string]),
    };
    const targetDocument: OntologyDocument = {
      kind: 'skill_area',
      concepts: [
        ...ids.map((id, index) => ({
          id,
          label: `target-label-${index}-${'t'.repeat(500)}`,
          parents: [`target-parent-${index}-${'q'.repeat(500)}`],
        })),
        ...ids.map((_, index) => ({ id: `target-parent-${index}-${'q'.repeat(500)}` })),
      ],
      disjoint: ids.map((id, index) => [id, ids[(index + 2) % ids.length]!] as [string, string]),
    };
    const base = await createPackage(app, token, packageInput('single-report-budget/base-v1', {
      document: baseDocument,
    }));
    const current = await createPackage(app, token, packageInput('single-report-budget/current-v2', {
      predecessor: base.ontology_version,
      document: targetDocument,
    }));
    const policy = await createPolicy(app, token);
    await declareCurrent(app, token, {
      declaration_id: 'single-report-budget-current',
      action: 'declare',
      ontology_version: current.ontology_version,
      expected: null,
    });
    const seeded = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:single-report-budget',
      lifecycle_status: 'published',
      ontology_package: base,
      policy_package: policy,
    });
    await withNoWrites(deps, async () => {
      for (const selected of [
        selection(seeded.node, seeded.report),
        explicitSelection(seeded.node, seeded.report, current.ontology_version),
      ]) {
        const response = await requestImpact(app, selected);
        expect(response.status).toBe(413);
        await expect(response.json()).resolves.toEqual({
          error: { code: 'PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE', message: TOO_LARGE_MESSAGE },
        });
      }
    });
  }, 30000);

  it('performs zero graph/CAS mutations and leaves the certified endpoint contract unchanged', async () => {
    const { app, token, deps, root } = await buildTestApp();
    const current = await createPackage(app, token, packageInput('selected-read-only/current-v1'));
    const target = await createPackage(app, token, packageInput('selected-read-only/target-v2', {
      predecessor: current.ontology_version,
    }));
    const policy = await createPolicy(app, token);
    const declared = await declareCurrent(app, token, {
      declaration_id: 'selected-read-only-current',
      action: 'declare',
      ontology_version: current.ontology_version,
      expected: null,
    });
    const seeded = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:selected-read-only',
      lifecycle_status: 'published',
      ontology_package: current,
      policy_package: policy,
    });
    const graphBefore = await captureImpactGraph(deps);
    const casBefore = await captureCasObjects(root);
    const currentBefore = await getCurrent(app);
    const certifiedBefore = await getCertifiedImpact(app);
    await withNoWrites(deps, async () => {
      await expect(getImpact(app, selection(seeded.node, seeded.report))).resolves.toMatchObject({
        advisory: true,
        read_only: true,
        automatic_recertification: false,
        automatic_certification: false,
        assessment_scope: 'published_validation_report',
        evidence_kind: 'validation_report',
        evaluated: true,
        target_source: 'current',
        target_ontology: ontologyReference(current),
        item: null,
        drift_reports: [],
      });
      await expect(
        getImpact(app, explicitSelection(seeded.node, seeded.report, target.ontology_version)),
      ).resolves.toMatchObject({
        advisory: true,
        read_only: true,
        automatic_recertification: false,
        automatic_certification: false,
        assessment_scope: 'published_validation_report',
        evidence_kind: 'validation_report',
        evaluated: true,
        target_source: 'explicit',
        target_ontology: ontologyReference(target),
        current: {
          ontology_kind: 'skill_area',
          status: 'declared',
          declaration_sha256: declared.declaration_sha256,
          ontology_package: ontologyReference(current),
        },
        item: {
          publication_urn: seeded.node.urn,
          assessment: 'drift_detected',
          reasons: ['explicit_target_ontology_differs'],
          drift_ref: {
            bound_ontology_version: current.ontology_version,
            changes_sha256: changesSha256({
              ...emptyChanges(),
              added_concepts: ['selected-read-only-target-v2-concept'],
              removed_concepts: ['selected-read-only-current-v1-concept'],
            }),
          },
        },
        drift_reports: [{
          bound_ontology_version: current.ontology_version,
          report: expectedDrift(
            current,
            target,
            null,
            {
              ...emptyChanges(),
              added_concepts: ['selected-read-only-target-v2-concept'],
              removed_concepts: ['selected-read-only-current-v1-concept'],
            },
            { target_source: 'explicit' },
          ),
        }],
      });
      await expect(getCertifiedImpact(app)).resolves.toEqual(certifiedBefore);
    });
    expect(certifiedBefore).toMatchObject({
      advisory: true,
      read_only: true,
      automatic_recertification: false,
      evaluated: true,
      items: [],
      drift_reports: [],
    });
    expect(certifiedBefore).not.toHaveProperty('assessment_scope');
    expect(certifiedBefore).not.toHaveProperty('evidence_kind');
    expect(await getCurrent(app)).toEqual(currentBefore);
    expect(await captureImpactGraph(deps)).toEqual(graphBefore);
    expect(await captureCasObjects(root)).toEqual(casBefore);
  });

  it('never turns an explicit certified-version report into a published impact item', async () => {
    const { app, token, deps } = await buildTestApp();
    const current = await createPackage(app, token, packageInput('certified-exclusion/current-v1'));
    const policy = await createPolicy(app, token);
    await declareCurrent(app, token, {
      declaration_id: 'certified-exclusion-current',
      action: 'declare',
      ontology_version: current.ontology_version,
      expected: null,
    });
    const node = await seedVersion(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:certified-exclusion',
      lifecycle_status: 'certified',
      ontology_version: current.ontology_version,
      policy_version: policy.policy_version,
    });
    const report = await seedValidationEvidence(deps, { node, pkg: current, policyPackage: policy });
    const certifiedBefore = await getCertifiedImpact(app);
    const response = await requestImpact(app, selection(node, report));
    expect(response.status).toBe(422);
    await expect(response.json()).resolves.toEqual({
      error: { code: 'PUBLISHED_VALIDATION_EVIDENCE_INVALID', message: INVALID_MESSAGE },
    });
    await expect(getCertifiedImpact(app)).resolves.toEqual(certifiedBefore);
  });

  it('assesses lifecycle-deprecated versions as published validation-report impact evidence', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('deprecated-inclusion/v1'));
    const current = await createPackage(app, token, packageInput('deprecated-inclusion/current-v2', {
      predecessor: v1.ontology_version,
    }));
    const policy = await createPolicy(app, token);
    await declareCurrent(app, token, {
      declaration_id: 'deprecated-inclusion-current',
      action: 'declare',
      ontology_version: current.ontology_version,
      expected: null,
    });
    const node = await seedVersion(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:deprecated-inclusion',
      lifecycle_status: 'deprecated',
      ontology_version: v1.ontology_version,
      policy_version: policy.policy_version,
      published_at: '2025-01-01T00:00:00.000Z',
    });
    const report = await seedValidationEvidence(deps, { node, pkg: v1, policyPackage: policy });
    const result = await getImpact(app, selection(node, report));
    expect(result).toMatchObject({
      advisory: true,
      read_only: true,
      automatic_recertification: false,
      automatic_certification: false,
      assessment_scope: 'published_validation_report',
      evidence_kind: 'validation_report',
      evaluated: true,
      ontology_kind: 'skill_area',
      target_source: 'current',
      target_ontology: ontologyReference(current),
      current: {
        ontology_kind: 'skill_area',
        status: 'declared',
        ontology_package: ontologyReference(current),
      },
      item: {
        publication_urn: node.urn,
        logical_key: 'skill:deprecated-inclusion',
        version: 1,
        lifecycle_status: 'deprecated',
        published_at: '2025-01-01T00:00:00.000Z',
        bound_ontology_version: v1.ontology_version,
        ...expectedEvidenceFields(report),
        assessment: 'drift_detected',
        reasons: ['operator_current_ontology_differs'],
      },
    });
    expect(result.drift_reports).toHaveLength(1);
    expect(result.drift_reports[0]?.bound_ontology_version).toBe(v1.ontology_version);
  });

  it('fails closed when a selected deprecated lifecycle changes during impact evaluation', async () => {
    const { app, token, deps } = await buildTestApp();
    const current = await createPackage(app, token, packageInput('deprecated-lifecycle-race/v1'));
    const policy = await createPolicy(app, token);
    await declareCurrent(app, token, {
      declaration_id: 'deprecated-lifecycle-race-current',
      action: 'declare',
      ontology_version: current.ontology_version,
      expected: null,
    });
    const node = await seedVersion(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:deprecated-lifecycle-race',
      lifecycle_status: 'deprecated',
      ontology_version: current.ontology_version,
      policy_version: policy.policy_version,
    });
    const report = await seedValidationEvidence(deps, { node, pkg: current, policyPackage: policy });
    const originalGetBySha256 = deps.registryCas.getBySha256;
    let interleaved = false;
    deps.registryCas.getBySha256 = async (sha256) => {
      const stored = await originalGetBySha256.call(deps.registryCas, sha256);
      if (!interleaved && sha256 === report.rdfSha256) {
        interleaved = true;
        await deps.graph.upsertNode({
          ...node,
          properties: { ...node.properties, lifecycle_status: 'published' },
        });
      }
      return stored;
    };
    try {
      const result = await getImpact(app, selection(node, report));
      expect(interleaved).toBe(true);
      expect(result).toMatchObject({
        evaluated: false,
        target_source: 'current',
        target_ontology: null,
        item: null,
        drift_reports: [],
        current: { reason: EVIDENCE_CHANGED_REASON },
      });
    } finally {
      deps.registryCas.getBySha256 = originalGetBySha256;
    }
  });

  it('evaluates an explicit candidate target against operator-current without writes or summary changes', async () => {
    const { app, token, deps, root } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('explicit-drift/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old-only' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('explicit-drift/current-v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'current-only' }], disjoint: [] },
    }));
    const v3 = await createPackage(app, token, packageInput('explicit-drift/candidate-v3', {
      predecessor: v2.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'candidate-only' }], disjoint: [] },
    }));
    const policy = await createPolicy(app, token);
    const declared = await declareCurrent(app, token, {
      declaration_id: 'explicit-drift-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const seeded = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:explicit-drift',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
    });
    const changes: OntologyDriftChanges = {
      ...emptyChanges(),
      added_concepts: ['candidate-only'],
      removed_concepts: ['old-only'],
    };
    const drift = expectedDrift(v1, v3, null, changes, { target_source: 'explicit' });
    const certifiedBefore = await getCertifiedImpact(app);
    const currentBefore = await getCurrent(app);
    const graphBefore = await captureImpactGraph(deps);
    const casBefore = await captureCasObjects(root);
    await withNoWrites(deps, async () => {
      const report = await getImpact(app, explicitSelection(seeded.node, seeded.report, v3.ontology_version));
      expect(report).toEqual({
        advisory: true,
        read_only: true,
        automatic_recertification: false,
        automatic_certification: false,
        assessment_scope: 'published_validation_report',
        evidence_kind: 'validation_report',
        evaluated: true,
        ontology_kind: 'skill_area',
        target_source: 'explicit',
        target_ontology: ontologyReference(v3),
        current: {
          ontology_kind: 'skill_area',
          status: 'declared',
          declaration_sha256: declared.declaration_sha256,
          ontology_package: ontologyReference(v2),
        },
        item: {
          publication_urn: seeded.node.urn,
          entity_type: 'SKILL_VERSION',
          logical_key: seeded.report.evidence.logical_key,
          version: 1,
          lifecycle_status: 'published',
          published_at: seeded.report.evidence.published_at,
          version_ontology_version: seeded.report.evidence.version_ontology_version,
          version_policy_version: seeded.report.evidence.version_policy_version,
          validation_policy_version: policy.policy_version,
          validation_policy_package_artifact_urn: policy.artifact_urn,
          validation_policy_package_sha256: policy.sha256,
          bound_ontology_version: v1.ontology_version,
          validated_at: '2025-01-01T00:00:00.000Z',
          ...expectedEvidenceFields(seeded.report),
          assessment: 'drift_detected',
          reasons: ['explicit_target_ontology_differs'],
          drift_ref: {
            bound_ontology_version: v1.ontology_version,
            changes_sha256: changesSha256(changes),
          },
        },
        drift_reports: [{
          bound_ontology_version: v1.ontology_version,
          report: drift,
        }],
      });
      expect(report.drift_reports[0]?.report.change_counts).toEqual(changeCounts(changes));
      expect(report.drift_reports[0]?.report.target_source).toBe('explicit');
      expect(report.drift_reports[0]?.report.current_declaration_sha256).toBeNull();
      await expect(getCertifiedImpact(app)).resolves.toEqual(certifiedBefore);
    });
    expect(await getCurrent(app)).toEqual(currentBefore);
    expect(currentStatus(await getCurrent(app)).current_declaration?.declaration_sha256)
      .toBe(declared.declaration_sha256);
    expect(await captureImpactGraph(deps)).toEqual(graphBefore);
    expect(await captureCasObjects(root)).toEqual(casBefore);
  });

  it('returns an aligned explicit target result while operator-current is a different package', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('explicit-aligned/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'stable' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('explicit-aligned/current-v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'current-only' }], disjoint: [] },
    }));
    const policy = await createPolicy(app, token);
    const declared = await declareCurrent(app, token, {
      declaration_id: 'explicit-aligned-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const seeded = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:explicit-aligned',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
    });
    await expect(
      getImpact(app, explicitSelection(seeded.node, seeded.report, v1.ontology_version)),
    ).resolves.toEqual({
      advisory: true,
      read_only: true,
      automatic_recertification: false,
      automatic_certification: false,
      assessment_scope: 'published_validation_report',
      evidence_kind: 'validation_report',
      evaluated: true,
      ontology_kind: 'skill_area',
      target_source: 'explicit',
      target_ontology: ontologyReference(v1),
      current: {
        ontology_kind: 'skill_area',
        status: 'declared',
        declaration_sha256: declared.declaration_sha256,
        ontology_package: ontologyReference(v2),
      },
      item: null,
      drift_reports: [],
    });
  });

  it('evaluates an explicit target while operator-current is undeclared, cleared, or invalid', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('explicit-postures/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old-only' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('explicit-postures/target-v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new-only' }], disjoint: [] },
    }));
    const policy = await createPolicy(app, token);
    const seeded = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:explicit-postures',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
    });
    const changes: OntologyDriftChanges = {
      ...emptyChanges(),
      added_concepts: ['new-only'],
      removed_concepts: ['old-only'],
    };
    const drift = expectedDrift(v1, v2, null, changes, { target_source: 'explicit' });
    const expectExplicitEvaluation = async (
      expectedStatus: 'undeclared' | 'cleared' | 'invalid',
      expectedCurrent: Record<string, unknown>,
    ) => {
      await expect(
        getImpact(app, explicitSelection(seeded.node, seeded.report, v2.ontology_version)),
      ).resolves.toMatchObject({
        evaluated: true,
        target_source: 'explicit',
        target_ontology: ontologyReference(v2),
        current: expectedCurrent,
        item: {
          publication_urn: seeded.node.urn,
          assessment: 'drift_detected',
          reasons: ['explicit_target_ontology_differs'],
          drift_ref: {
            bound_ontology_version: v1.ontology_version,
            changes_sha256: changesSha256(changes),
          },
        },
        drift_reports: [{
          bound_ontology_version: v1.ontology_version,
          report: drift,
        }],
      });
      expect(currentStatus(await getCurrent(app)).status).toBe(expectedStatus);
    };

    await expectExplicitEvaluation('undeclared', {
      ontology_kind: 'skill_area',
      status: 'undeclared',
      declaration_sha256: null,
      ontology_package: null,
    });
    const declared = await declareCurrent(app, token, {
      declaration_id: 'explicit-postures-declare',
      action: 'declare',
      ontology_version: v1.ontology_version,
      expected: null,
    });
    const cleared = await declareCurrent(app, token, {
      declaration_id: 'explicit-postures-clear',
      action: 'clear',
      expected: declared.declaration_sha256,
    });
    await expectExplicitEvaluation('cleared', {
      ontology_kind: 'skill_area',
      status: 'cleared',
      declaration_sha256: cleared.declaration_sha256,
      ontology_package: null,
    });
    await declareCurrent(app, token, {
      declaration_id: 'explicit-postures-redeclare',
      action: 'declare',
      ontology_version: v1.ontology_version,
      expected: cleared.declaration_sha256,
    });
    const head = await deps.graph.getNode(CURRENT_HEAD_URN);
    expect(head).not.toBeNull();
    try {
      await deps.graph.upsertNode({
        ...head!,
        properties: { ...head!.properties, revision: 'not-a-revision' },
      });
      await expectExplicitEvaluation('invalid', {
        ontology_kind: 'skill_area',
        status: 'invalid',
        declaration_sha256: null,
        ontology_package: null,
        reason: expect.any(String),
      });
    } finally {
      await deps.graph.upsertNode(head!);
    }
  });

  it('maps explicit target missing, corrupt, CAS-integrity, and wrong-kind failures to explicit errors', async () => {
    const { app, token, deps, root } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('explicit-errors/v1'));
    const v2 = await createPackage(app, token, packageInput('explicit-errors/target-v2', {
      predecessor: v1.ontology_version,
    }));
    const corrupt = await createPackage(app, token, packageInput('explicit-errors/corrupt-v1'));
    const wrongKind = await createPackage(app, token, packageInput('explicit-errors/registry-v1', {
      kind: 'registry_shape',
      document: { kind: 'registry_shape', concepts: [{ id: 'lifecycle' }], disjoint: [] },
    }));
    const policy = await createPolicy(app, token);
    await declareCurrent(app, token, {
      declaration_id: 'explicit-errors-current',
      action: 'declare',
      ontology_version: v1.ontology_version,
      expected: null,
    });
    const seeded = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:explicit-errors',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
    });

    const missing = await requestImpact(
      app,
      explicitSelection(seeded.node, seeded.report, 'explicit-errors/missing-v1'),
    );
    expect(missing.status).toBe(404);
    await expect(missing.json()).resolves.toEqual({
      error: {
        code: 'ONTOLOGY_PACKAGE_NOT_FOUND',
        message: 'Ontology package not found: explicit-errors/missing-v1',
      },
    });

    const wrongKindResponse = await requestImpact(
      app,
      explicitSelection(seeded.node, seeded.report, wrongKind.ontology_version),
    );
    expect(wrongKindResponse.status).toBe(400);
    await expect(wrongKindResponse.json()).resolves.toEqual({
      error: {
        code: 'ONTOLOGY_DRIFT_INVALID',
        message: 'Explicit target ontology must be a skill_area package.',
      },
    });

    const corruptPath = casPath(root, corrupt.sha256);
    const original = await readFile(corruptPath);
    try {
      await writeFile(corruptPath, '{"tampered":true}\n');
      const corruptResponse = await requestImpact(
        app,
        explicitSelection(seeded.node, seeded.report, corrupt.ontology_version),
      );
      expect(corruptResponse.status).toBe(400);
      await expect(corruptResponse.json()).resolves.toEqual({
        error: {
          code: 'ONTOLOGY_PACKAGE_INVALID',
          message: `Ontology package ${corrupt.ontology_version} has invalid CAS bytes.`,
        },
      });
    } finally {
      await writeFile(corruptPath, original);
    }

    const originalGetBySha256 = deps.registryCas.getBySha256;
    deps.registryCas.getBySha256 = async (sha256) => {
      if (sha256 === v2.sha256) {
        throw new CasIntegrityError(v2.sha256, '0'.repeat(64));
      }
      return await originalGetBySha256.call(deps.registryCas, sha256);
    };
    try {
      const integrity = await requestImpact(
        app,
        explicitSelection(seeded.node, seeded.report, v2.ontology_version),
      );
      expect(integrity.status).toBe(400);
      await expect(integrity.json()).resolves.toEqual({
        error: {
          code: 'ONTOLOGY_PACKAGE_INVALID',
          message: 'Ontology package CAS integrity check failed.',
        },
      });
    } finally {
      deps.registryCas.getBySha256 = originalGetBySha256;
    }
  });

  it.each(['changed', 'unreadable'] as const)(
    'fails closed when the explicit target becomes %s during final verification',
    async (interleaving) => {
      const { app, token, deps } = await buildTestApp();
      const v1 = await createPackage(app, token, packageInput(`explicit-target-race/${interleaving}/v1`));
      const v2 = await createPackage(app, token, packageInput(`explicit-target-race/${interleaving}/v2`, {
        predecessor: v1.ontology_version,
      }));
      const other = await createPackage(app, token, packageInput(`explicit-target-race/${interleaving}/other-v3`, {
        predecessor: v2.ontology_version,
        document: {
          kind: 'skill_area',
          concepts: [{ id: `${interleaving}-other-concept` }],
          disjoint: [],
        },
      }));
      const policy = await createPolicy(app, token);
      const declared = await declareCurrent(app, token, {
        declaration_id: `explicit-target-race-${interleaving}-current`,
        action: 'declare',
        ontology_version: v1.ontology_version,
        expected: null,
      });
      const seeded = await seedPublished(deps, {
        entity_type: 'SKILL_VERSION',
        logical_key: `skill:explicit-target-race-${interleaving}`,
        lifecycle_status: 'published',
        ontology_package: v1,
        policy_package: policy,
      });
      const core = deps.registryCore as unknown as SnapshotResolver;
      const originalResolve = core.resolveOntologyPackageSnapshot;
      const otherSnapshot = await originalResolve.call(core, other.ontology_version);
      let targetReads = 0;
      core.resolveOntologyPackageSnapshot = async (ontologyVersion) => {
        if (ontologyVersion === v2.ontology_version) {
          targetReads += 1;
          if (targetReads === 2) {
            if (interleaving === 'changed') return otherSnapshot;
            throw new Error('Injected unreadable explicit target.');
          }
        }
        return await originalResolve.call(core, ontologyVersion);
      };
      try {
        await withNoWrites(deps, async () => {
          const response = await requestImpact(
            app,
            explicitSelection(seeded.node, seeded.report, v2.ontology_version),
          );
          expect(response.status).toBe(200);
          const report = PublishedOntologyImpactOutputSchema.parse(await response.json());
          expect(targetReads).toBe(2);
          expect(report).toEqual({
            advisory: true,
            read_only: true,
            automatic_recertification: false,
            automatic_certification: false,
            assessment_scope: 'published_validation_report',
            evidence_kind: 'validation_report',
            evaluated: false,
            ontology_kind: 'skill_area',
            target_source: 'explicit',
            target_ontology: null,
            current: {
              ontology_kind: 'skill_area',
              status: 'declared',
              declaration_sha256: declared.declaration_sha256,
              ontology_package: ontologyReference(v1),
              reason: 'Explicit ontology target changed during impact evaluation.',
            },
            item: null,
            drift_reports: [],
          });
        });
      } finally {
        core.resolveOntologyPackageSnapshot = originalResolve;
      }
    },
  );

  it('does not abort explicit target evaluation when operator-current advances after report verification', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('explicit-current-race/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old-only' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('explicit-current-race/current-v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'current-only' }], disjoint: [] },
    }));
    const v3 = await createPackage(app, token, packageInput('explicit-current-race/next-v3', {
      predecessor: v2.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'next-only' }], disjoint: [] },
    }));
    const policy = await createPolicy(app, token);
    const initial = await declareCurrent(app, token, {
      declaration_id: 'explicit-current-race-v2',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const seeded = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:explicit-current-race',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
    });
    const changes: OntologyDriftChanges = {
      ...emptyChanges(),
      added_concepts: ['next-only'],
      removed_concepts: ['old-only'],
    };
    const originalGetBySha256 = deps.registryCas.getBySha256;
    let advanced = false;
    let latest!: OntologyCurrentDeclaration;
    deps.registryCas.getBySha256 = async (sha256) => {
      const stored = await originalGetBySha256.call(deps.registryCas, sha256);
      if (!advanced && sha256 === seeded.report.sha256) {
        advanced = true;
        latest = await declareCurrent(app, token, {
          declaration_id: 'explicit-current-race-v3',
          action: 'declare',
          ontology_version: v3.ontology_version,
          expected: initial.declaration_sha256,
        });
      }
      return stored;
    };
    try {
      const report = await getImpact(
        app,
        explicitSelection(seeded.node, seeded.report, v3.ontology_version),
      );
      expect(advanced).toBe(true);
      expect(report).toMatchObject({
        evaluated: true,
        target_source: 'explicit',
        target_ontology: ontologyReference(v3),
        current: {
          ontology_kind: 'skill_area',
          status: 'declared',
          declaration_sha256: latest.declaration_sha256,
          ontology_package: ontologyReference(v3),
        },
        item: {
          publication_urn: seeded.node.urn,
          assessment: 'drift_detected',
          reasons: ['explicit_target_ontology_differs'],
          drift_ref: {
            bound_ontology_version: v1.ontology_version,
            changes_sha256: changesSha256(changes),
          },
        },
        drift_reports: [{
          bound_ontology_version: v1.ontology_version,
          report: expectedDrift(v1, v3, null, changes, { target_source: 'explicit' }),
        }],
      });
      expect(currentStatus(await getCurrent(app)).current_declaration?.declaration_sha256)
        .toBe(latest.declaration_sha256);
    } finally {
      deps.registryCas.getBySha256 = originalGetBySha256;
    }
  });

  it.each(['lifecycle', 'missing node', 'unresolved report'] as const)(
    'rejects an explicit target result when its observed evidence state changes to %s after verification',
    async (interleaving) => {
      const { app, token, deps } = await buildTestApp();
      const raceId = interleaving.replaceAll(' ', '-');
      const v1 = await createPackage(app, token, packageInput(`explicit-identity-race/${raceId}/v1`));
      const v2 = await createPackage(app, token, packageInput(`explicit-identity-race/${raceId}/target-v2`, {
        predecessor: v1.ontology_version,
      }));
      const policy = await createPolicy(app, token);
      const declared = await declareCurrent(app, token, {
        declaration_id: `explicit-identity-race-${raceId}-current`,
        action: 'declare',
        ontology_version: v1.ontology_version,
        expected: null,
      });
      const seeded = await seedPublished(deps, {
        entity_type: 'SKILL_VERSION',
        logical_key: `skill:explicit-identity-${raceId}`,
        lifecycle_status: 'published',
        ontology_package: v1,
        policy_package: policy,
      });
      const originalGetBySha256 = deps.registryCas.getBySha256;
      const originalGetNode = deps.graph.getNode;
      let interleaved = false;
      deps.registryCas.getBySha256 = async (sha256) => {
        const stored = await originalGetBySha256.call(deps.registryCas, sha256);
        if (!interleaved && sha256 === seeded.report.rdfSha256) {
          interleaved = true;
          if (interleaving === 'lifecycle') {
            await deps.graph.upsertNode({
              ...seeded.node,
              properties: { ...seeded.node.properties, lifecycle_status: 'certified' },
            });
          } else {
            const missingUrn = interleaving === 'missing node'
              ? seeded.node.urn
              : seeded.report.artifact_urn;
            deps.graph.getNode = async (urn) => urn === missingUrn
              ? null
              : await originalGetNode.call(deps.graph, urn);
          }
        }
        return stored;
      };
      try {
        const report = await getImpact(
          app,
          explicitSelection(seeded.node, seeded.report, v2.ontology_version),
        );
        expect(interleaved).toBe(true);
        expect(report).toMatchObject({
          evaluated: false,
          target_source: 'explicit',
          target_ontology: null,
          item: null,
          drift_reports: [],
          current: {
            ontology_kind: 'skill_area',
            status: 'declared',
            declaration_sha256: declared.declaration_sha256,
            ontology_package: ontologyReference(v1),
            reason: EVIDENCE_CHANGED_REASON,
          },
        });
      } finally {
        deps.registryCas.getBySha256 = originalGetBySha256;
        deps.graph.getNode = originalGetNode;
      }
    },
  );

  it('selects the latest strict report per published version deterministically with explicit counts and pagination', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('latest-scan/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old-only' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('latest-scan/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new-only' }], disjoint: [] },
    }));
    const policy = await createPolicy(app, token);
    const declared = await declareCurrent(app, token, {
      declaration_id: 'latest-scan-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const skill = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:latest-scan',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
      evidence: { validatedAt: '2025-01-01T00:00:00.000Z' },
    });
    const newerAligned = await seedValidationEvidence(
      deps,
      { node: skill.node, pkg: v2, policyPackage: policy },
      { validatedAt: '2025-02-01T00:00:00.000Z' },
    );
    const newerButNonStrict = await seedValidationEvidence(
      deps,
      { node: skill.node, pkg: v1, policyPackage: policy },
      {
        validatedAt: '2025-03-01T00:00:00.000Z',
        payloadOverrides: { validator: 'legacy-v0' },
      },
    );
    const agentTieA = await seedPublished(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:latest-scan-tie',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
      evidence: { validatedAt: '2025-04-01T00:00:00.000Z' },
    });
    const agentTieB = await seedValidationEvidence(
      deps,
      { node: agentTieA.node, pkg: v2, policyPackage: policy },
      { validatedAt: '2025-04-01T00:00:00.000Z' },
    );
    const onlyInvalid = await seedVersion(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:latest-scan-only-invalid',
      lifecycle_status: 'published',
      ontology_version: v1.ontology_version,
      policy_version: policy.policy_version,
    });
    await seedValidationEvidence(
      deps,
      { node: onlyInvalid, pkg: v1, policyPackage: policy },
      { validatedAt: '2025-05-01T00:00:00.000Z', role: 'advisory' },
    );
    const draft = await seedVersion(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:latest-scan-draft',
      lifecycle_status: 'validated',
      ontology_version: v1.ontology_version,
      policy_version: policy.policy_version,
    });
    await seedValidationEvidence(
      deps,
      { node: draft, pkg: v1, policyPackage: policy },
      { validatedAt: '2025-06-01T00:00:00.000Z' },
    );
    const deprecated = await seedVersion(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:latest-scan-deprecated',
      lifecycle_status: 'deprecated',
      ontology_version: v1.ontology_version,
      policy_version: policy.policy_version,
    });
    await seedValidationEvidence(
      deps,
      { node: deprecated, pkg: v1, policyPackage: policy },
      { validatedAt: '2025-07-01T00:00:00.000Z' },
    );

    await withNoWrites(deps, async () => {
      const report = await getLatest(app);
      expect(report).toMatchObject({
        advisory: true,
        read_only: true,
        automatic_recertification: false,
        automatic_certification: false,
        assessment_scope: 'published_validation_report',
        evidence_kind: 'validation_report',
        evaluated: true,
        selection: 'latest_strict_report_per_published_version',
        ontology_kind: 'skill_area',
        target_source: 'current',
        target_ontology: ontologyReference(v2),
        current: {
          ontology_kind: 'skill_area',
          status: 'declared',
          declaration_sha256: declared.declaration_sha256,
          ontology_package: ontologyReference(v2),
        },
        status: 'complete',
        truncated: false,
        truncation: null,
        total: 2,
        limit: 50,
        offset: 0,
        scanned_versions: 3,
        versions_with_selected_report: 2,
        versions_without_strict_report: 1,
        candidate_reports: 6,
        verified_reports: 4,
        skipped_reports: 2,
      });
      expect(report.selection_sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(report.items.map((item) => item.publication_urn)).toEqual([
        agentTieA.node.urn,
        skill.node.urn,
      ]);
      const skillItem = report.items.find((item) => item.publication_urn === skill.node.urn);
      expect(skillItem).toMatchObject({
        assessment: 'aligned',
        reasons: ['operator_current_ontology_aligned'],
        drift_ref: null,
        selection_basis: 'latest_strict_report_by_validated_at_then_artifact_urn',
        candidate_reports: 3,
        skipped_reports: 1,
        validated_at: '2025-02-01T00:00:00.000Z',
        ...expectedEvidenceFields(newerAligned),
      });
      expect(skillItem?.validation_evidence_artifact_urn).not.toBe(
        newerButNonStrict.artifact_urn,
      );
      const expectedTieSelected = compareText(agentTieA.report.artifact_urn, agentTieB.artifact_urn) >
        0
        ? agentTieA.report
        : agentTieB;
      const agentItem = report.items.find(
        (item) => item.publication_urn === agentTieA.node.urn,
      );
      expect(agentItem).toMatchObject({
        ...expectedEvidenceFields(expectedTieSelected),
        candidate_reports: 2,
        skipped_reports: 0,
      });
      expect(agentItem?.assessment).toBe(
        expectedTieSelected === agentTieA.report ? 'drift_detected' : 'aligned',
      );

      const paged = await getLatest(app, 'limit=1&offset=1');
      expect(paged.items).toHaveLength(1);
      expect(paged.items[0]?.publication_urn).toBe(skill.node.urn);
      expect(paged.total).toBe(2);
      expect(paged.limit).toBe(1);
      expect(paged.offset).toBe(1);
      expect(paged.selection_sha256).toBe(report.selection_sha256);

      const skillsOnly = await getLatest(app, 'entity_type=skill');
      expect(skillsOnly.scanned_versions).toBe(1);
      expect(skillsOnly.total).toBe(1);
      expect(skillsOnly.items[0]?.publication_urn).toBe(skill.node.urn);

      const agentsOnly = await getLatest(app, 'entity_type=agent');
      expect(agentsOnly.scanned_versions).toBe(2);
      expect(agentsOnly.total).toBe(1);
      expect(agentsOnly.versions_without_strict_report).toBe(1);
    });
  });

  it('supports explicit targets, tie-break determinism, fail-closed postures, and request validation', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('latest-postures/v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'old-only' }], disjoint: [] },
    }));
    const v2 = await createPackage(app, token, packageInput('latest-postures/v2', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new-only' }], disjoint: [] },
    }));
    const wrongKind = await createPackage(app, token, packageInput('latest-postures/shape-v1', {
      kind: 'registry_shape',
      document: { kind: 'registry_shape', concepts: [{ id: 'lifecycle' }], disjoint: [] },
    }));
    const policy = await createPolicy(app, token);
    const seeded = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:latest-postures',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
      evidence: { validatedAt: '2025-01-01T00:00:00.000Z' },
    });
    const tie = await seedValidationEvidence(
      deps,
      { node: seeded.node, pkg: v2, policyPackage: policy },
      { validatedAt: '2025-01-01T00:00:00.000Z' },
    );
    const expectedSelected =
      compareText(seeded.report.artifact_urn, tie.artifact_urn) > 0 ? seeded.report : tie;

    const undeclared = await getLatest(app);
    expect(undeclared).toMatchObject({
      evaluated: false,
      status: 'not_evaluated',
      truncated: false,
      truncation: null,
      items: [],
      total: 0,
      target_source: 'current',
      target_ontology: null,
      current: { status: 'undeclared', declaration_sha256: null, ontology_package: null },
    });
    expect(undeclared.selection_sha256).toMatch(/^[0-9a-f]{64}$/);

    const explicit = await getLatest(
      app,
      `target_ontology_version=${encodeURIComponent(v1.ontology_version)}`,
    );
    expect(explicit).toMatchObject({
      evaluated: true,
      status: 'complete',
      target_source: 'explicit',
      target_ontology: ontologyReference(v1),
      current: { status: 'undeclared' },
      total: 1,
    });
    expect(explicit.items[0]).toMatchObject({
      publication_urn: seeded.node.urn,
      assessment: expectedSelected === seeded.report ? 'aligned' : 'drift_detected',
      validation_evidence_artifact_urn: expectedSelected.artifact_urn,
    });
    expect(explicit.selection_sha256).not.toBe(undeclared.selection_sha256);

    const declared = await declareCurrent(app, token, {
      declaration_id: 'latest-postures-declare',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const complete = await getLatest(app);
    expect(complete).toMatchObject({
      evaluated: true,
      status: 'complete',
      current: {
        ontology_kind: 'skill_area',
        status: 'declared',
        declaration_sha256: declared.declaration_sha256,
        ontology_package: ontologyReference(v2),
      },
      total: 1,
    });
    expect(complete.items[0]?.assessment).toBe(
      expectedSelected === seeded.report ? 'drift_detected' : 'aligned',
    );
    const cleared = await declareCurrent(app, token, {
      declaration_id: 'latest-postures-clear',
      action: 'clear',
      expected: declared.declaration_sha256,
    });
    const afterClear = await getLatest(app);
    expect(afterClear).toMatchObject({
      evaluated: false,
      status: 'not_evaluated',
      current: {
        status: 'cleared',
        declaration_sha256: cleared.declaration_sha256,
        ontology_package: null,
      },
    });

    for (const query of [
      'unknown=1',
      'ontology_kind=domain',
      'entity_type=workspace',
      'limit=0',
      'limit=201',
      'offset=-1',
      'offset=100001',
      `target_ontology_version=${'x'.repeat(201)}`,
    ]) {
      const response = await requestLatest(app, query);
      expect(response.status, query).toBe(400);
      await expect(response.json(), query).resolves.toMatchObject({
        error: { code: 'VALIDATION_ERROR' },
      });
    }
    const wrongKindResponse = await requestLatest(
      app,
      `target_ontology_version=${encodeURIComponent(wrongKind.ontology_version)}`,
    );
    expect(wrongKindResponse.status).toBe(400);
    await expect(wrongKindResponse.json()).resolves.toEqual({
      error: {
        code: 'ONTOLOGY_DRIFT_INVALID',
        message: 'Explicit target ontology must be a skill_area package.',
      },
    });
    const missingTarget = await requestLatest(app, 'target_ontology_version=missing%2Fv1');
    expect(missingTarget.status).toBe(404);
    await expect(missingTarget.json()).resolves.toMatchObject({
      error: { code: 'ONTOLOGY_PACKAGE_NOT_FOUND' },
    });
  });

  it('returns explicit truncation and concurrent_modification status with no partial latest claims', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('latest-budget/v1'));
    const policy = await createPolicy(app, token);
    await declareCurrent(app, token, {
      declaration_id: 'latest-budget-current',
      action: 'declare',
      ontology_version: v1.ontology_version,
      expected: null,
    });
    for (let index = 0; index < 501; index += 1) {
      await seedVersion(deps, {
        entity_type: 'SKILL_VERSION',
        logical_key: `skill:latest-budget-${index}`,
        lifecycle_status: 'published',
        ontology_version: v1.ontology_version,
        policy_version: policy.policy_version,
      });
    }
    const truncated = await getLatest(app);
    expect(truncated).toMatchObject({
      evaluated: false,
      status: 'truncated',
      truncated: true,
      truncation: {
        reason: 'versions_budget_exceeded',
        budget: 500,
        observed: 501,
      },
      items: [],
      total: 0,
      scanned_versions: 501,
    });
    expect(truncated.selection_sha256).toMatch(/^[0-9a-f]{64}$/);

    const raceApp = await buildTestApp();
    const raceV1 = await createPackage(raceApp.app, raceApp.token, packageInput('latest-race/v1'));
    const racePolicy = await createPolicy(raceApp.app, raceApp.token);
    await declareCurrent(raceApp.app, raceApp.token, {
      declaration_id: 'latest-race-current',
      action: 'declare',
      ontology_version: raceV1.ontology_version,
      expected: null,
    });
    const seeded = await seedPublished(raceApp.deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:latest-race',
      lifecycle_status: 'published',
      ontology_package: raceV1,
      policy_package: racePolicy,
    });
    const originalList = raceApp.deps.graph.listNodesByType.bind(raceApp.deps.graph);
    let marker = 0;
    vi.spyOn(raceApp.deps.graph, 'listNodesByType').mockImplementation(async (entityType, options) => {
      const result = await originalList(entityType, options);
      if (entityType === 'SKILL_VERSION') {
        marker += 1;
        await raceApp.deps.graph.upsertNode({
          ...seeded.node,
          properties: { ...seeded.node.properties, concurrent_marker: marker },
        });
      }
      return result;
    });
    const concurrent = await getLatest(raceApp.app);
    expect(concurrent).toMatchObject({
      evaluated: false,
      status: 'concurrent_modification',
      truncated: true,
      truncation: {
        reason: 'evidence_or_target_changed_during_scan',
        budget: null,
        observed: 3,
      },
      items: [],
      total: 0,
    });
    expect(concurrent.selection_sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it('reports unreadable, kind-mismatch, and fingerprint-mismatch latest items without aborting other versions', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('latest-soft/v1'));
    const v2 = await createPackage(app, token, packageInput('latest-soft/current-v2', {
      predecessor: v1.ontology_version,
    }));
    const wrongKind = await createPackage(app, token, packageInput('latest-soft/registry-v1', {
      kind: 'registry_shape',
      document: { kind: 'registry_shape', concepts: [{ id: 'lifecycle' }], disjoint: [] },
    }));
    const policy = await createPolicy(app, token);
    await declareCurrent(app, token, {
      declaration_id: 'latest-soft-current',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: null,
    });
    const missingNode = await seedVersion(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:latest-soft-missing',
      lifecycle_status: 'published',
      ontology_version: 'latest-soft/missing-v1',
      policy_version: policy.policy_version,
    });
    await seedValidationEvidence(
      deps,
      { node: missingNode, pkg: v2, policyPackage: policy },
      { ontologyVersion: 'latest-soft/missing-v1' },
    );
    const kindMismatch = await seedPublished(deps, {
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:latest-soft-wrong-kind',
      lifecycle_status: 'published',
      ontology_package: wrongKind,
      policy_package: policy,
    });
    const fingerprintMismatch = await seedPublished(deps, {
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:latest-soft-wrong-fingerprint',
      lifecycle_status: 'published',
      ontology_package: v1,
      policy_package: policy,
      evidence: { fingerprintPackage: v2 },
    });

    await withNoWrites(deps, async () => {
      const report = await getLatest(app);
      expect(report).toMatchObject({
        evaluated: true,
        status: 'complete',
        truncated: false,
        total: 3,
        scanned_versions: 3,
        versions_with_selected_report: 3,
        versions_without_strict_report: 0,
        ontology_unreadable_versions: 1,
        evidence_mismatch_versions: 2,
        aligned_versions: 0,
        drift_detected_versions: 0,
      });
      const byPublication = new Map(
        report.items.map((item) => [item.publication_urn, item]),
      );
      expect(byPublication.get(missingNode.urn)).toMatchObject({
        assessment: 'ontology_unreadable',
        reasons: ['bound_ontology_unreadable'],
        bound_ontology_version: 'latest-soft/missing-v1',
        drift_ref: null,
        selection_basis: 'latest_strict_report_by_validated_at_then_artifact_urn',
      });
      expect(byPublication.get(kindMismatch.node.urn)).toMatchObject({
        assessment: 'evidence_mismatch',
        reasons: ['ontology_evidence_kind_mismatch'],
        drift_ref: null,
      });
      expect(byPublication.get(fingerprintMismatch.node.urn)).toMatchObject({
        assessment: 'evidence_mismatch',
        reasons: ['ontology_evidence_package_mismatch'],
        drift_ref: null,
      });
    });
  });
});
