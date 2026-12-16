import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';

import type { AppDependencies } from '../../src/app/dependencies.js';
import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { OntologyDriftReportSchema } from '../../src/contracts/ontology-drift.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { RegistryCoreError } from '../../../registry/application/errors/registry-core-error.js';
import { canonicalJsonString } from '../../../registry/application/services/canonical-json.js';
import {
  diffOntologyDocuments,
  hasOntologyDriftChanges,
  summarizeOntologyDriftChanges,
} from '../../../registry/application/services/ontology-drift.js';
import type {
  OntologyDocument,
  OntologyKind,
} from '../../../registry/application/services/ontology-validator.js';
import type {
  CreateOntologyPackageInput,
  OntologyCurrentDeclaration,
  OntologyDriftChangeCounts,
  OntologyDriftChanges,
  OntologyDriftPackage,
  OntologyPackageFormat,
  RegistryOntologyCurrentDeclarations,
  RegistryOntologyPackageDetails,
} from '../../../registry/application/ports/registry-service.js';
import type {
  GraphEdge,
  GraphNode,
} from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';

const AUTHOR = 'ontology-curator';
const CURRENT_HEAD_URN = 'urn:sg:ontology-current:skill_area';
const REPORT_FIELDS = [
  'ontology_kind',
  'status',
  'base_ontology',
  'target_ontology',
  'target_source',
  'current_declaration_sha256',
  'authoring_format_changed',
  'semantic_digest_changed',
  'drift_detected',
  'changes',
  'advisory',
  'read_only',
  'changes_truncated',
  'changes_sha256',
  'change_counts',
].sort();

type TestApp = Awaited<ReturnType<typeof buildTestApp>>;
type TestDependencies = AppDependencies;
type SnapshotResolver = {
  resolveOntologyPackageSnapshot(ontologyVersion: string): Promise<{
    package: OntologyDriftPackage;
    document: OntologyDocument;
  }>;
};
type OwlRenderOptions = {
  duplicate_parents?: boolean;
  duplicate_disjoint_pairs?: boolean;
};

type CurrentInput = {
  declaration_id: string;
  expected: string | null;
  ontology_kind?: OntologyKind;
} & (
  | { action: 'declare'; ontology_version: string }
  | { action: 'clear' }
);

const MAX_DISPLAYED_CHANGES = 200;
const MAX_DISPLAYED_STRING_LENGTH = 500;

const cleanupTasks: Array<() => Promise<void>> = [];

afterEach(async () => {
  vi.restoreAllMocks();
  for (const cleanup of cleanupTasks.splice(0).reverse()) {
    await cleanup();
  }
});

async function buildTestApp() {
  const root = await mkdtemp(join(tmpdir(), 'signet-ontology-drift-'));
  cleanupTasks.push(() => rm(root, { recursive: true, force: true }));
  const deps = buildAppDependencies(loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    AUTH_MODE: 'api_key',
    RATE_LIMIT_ENABLED: 'false',
    REGISTRY_GRAPH_BACKEND: 'memory',
    REGISTRY_ARTIFACT_BACKEND: 'fs',
    REGISTRY_OBJECTS_DIR: join(root, 'objects'),
  }));
  cleanupTasks.push(() => deps.db.close());
  await deps.ready();
  const { token } = await deps.apiKeys.create({
    owner_label: 'Ontology Drift Writer',
    scopes: ['ontologies:write'],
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

function changeCounts(changes: OntologyDriftChanges | null): OntologyDriftChangeCounts | null {
  if (changes === null) return null;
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

function currentStatus(
  declarations: RegistryOntologyCurrentDeclarations,
  kind: OntologyKind = 'skill_area',
) {
  const status = declarations.ontology_current.find((item) => item.ontology_kind === kind);
  if (!status) throw new Error(`Missing current ontology posture for ${kind}.`);
  return status;
}

function owlTurtle(document: OntologyDocument, options: OwlRenderOptions = {}) {
  const lines = [
    '@prefix owl: <http://www.w3.org/2002/07/owl#> .',
    '@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .',
    '',
    '<urn:sg:ontology-drift-fixture> a owl:Ontology .',
  ];
  for (const concept of document.concepts) {
    const predicates = ['a owl:Class'];
    if (concept.label !== undefined && concept.label !== '') {
      predicates.push(`rdfs:label ${JSON.stringify(concept.label)}`);
    }
    const parents = concept.parents ?? [];
    const parentsToEmit = options.duplicate_parents ? [...parents, ...parents] : parents;
    for (const parent of parentsToEmit) {
      predicates.push(`rdfs:subClassOf <urn:sg:concept:${encodeURIComponent(parent)}>`);
    }
    lines.push(`<urn:sg:concept:${encodeURIComponent(concept.id)}> ${predicates.join(' ; ')} .`);
  }
  for (const [left, right] of document.disjoint) {
    lines.push(`<urn:sg:concept:${encodeURIComponent(left)}> owl:disjointWith <urn:sg:concept:${encodeURIComponent(right)}> .`);
    if (options.duplicate_disjoint_pairs) {
      lines.push(`<urn:sg:concept:${encodeURIComponent(right)}> owl:disjointWith <urn:sg:concept:${encodeURIComponent(left)}> .`);
    }
  }
  return `${lines.join('\n')}\n`;
}

function packageInput(
  ontologyVersion: string,
  format: OntologyPackageFormat = 'legacy-json-v1',
  options: {
    predecessor?: string;
    document?: OntologyDocument;
    owl?: OwlRenderOptions;
  } = {},
): CreateOntologyPackageInput {
  const document = options.document ?? {
    kind: 'skill_area' as const,
    concepts: [{ id: 'analyze' }],
    disjoint: [],
  };
  return {
    ontology_version: ontologyVersion,
    author: AUTHOR,
    ...(options.predecessor !== undefined
      ? { supersedes_ontology_version: options.predecessor }
      : {}),
    ...(format === 'owl-turtle'
      ? {
          ontology_format: 'owl-turtle' as const,
          ontology_kind: document.kind,
          ontology: owlTurtle(document, options.owl),
        }
      : { ontology: document }),
  };
}

async function postPackage(app: TestApp['app'], token: string, input: CreateOntologyPackageInput) {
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

async function listPackages(app: TestApp['app']) {
  const response = await app.request('/v1/ontology-packages');
  expect(response.status).toBe(200);
  return (await response.json()) as { ontology_packages: RegistryOntologyPackageDetails[] };
}

async function getDrift(
  app: TestApp['app'],
  baseOntologyVersion: string,
  targetOntologyVersion?: string,
) {
  const query = targetOntologyVersion === undefined
    ? ''
    : `?target_ontology_version=${encodeURIComponent(targetOntologyVersion)}`;
  const response = await app.request(
    `/v1/ontology-drift/${encodeURIComponent(baseOntologyVersion)}${query}`,
  );
  expect(response.status, await response.clone().text()).toBe(200);
  const body: unknown = await response.json();
  const parsed = OntologyDriftReportSchema.safeParse(body);
  if (!parsed.success) throw new Error(parsed.error.message);
  const report = parsed.data;
  const expectedFields = [...REPORT_FIELDS];
  if (report.reason !== undefined) expectedFields.push('reason');
  expect(Object.keys(body as Record<string, unknown>).sort()).toEqual(expectedFields.sort());
  return report;
}

async function getCurrent(app: TestApp['app']): Promise<RegistryOntologyCurrentDeclarations> {
  const response = await app.request('/v1/ontology-current');
  expect(response.status).toBe(200);
  return (await response.json()) as RegistryOntologyCurrentDeclarations;
}

async function declareCurrent(
  app: TestApp['app'],
  token: string,
  input: CurrentInput,
): Promise<OntologyCurrentDeclaration> {
  const ontology_kind = input.ontology_kind ?? 'skill_area';
  const common = {
    declaration_id: input.declaration_id,
    ontology_kind,
    expected_current_declaration_sha256: input.expected,
    rationale: input.action === 'clear'
      ? 'Clear the explicit current declaration.'
      : 'Approve this exact ontology package as current.',
  };
  const payload = input.action === 'declare'
    ? { ...common, action: 'declare' as const, ontology_version: input.ontology_version }
    : { ...common, action: 'clear' as const };
  const response = await app.request('/v1/ontology-current', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify(payload),
  });
  expect(response.status, await response.clone().text()).toBe(201);
  const body = (await response.json()) as {
    declaration: OntologyCurrentDeclaration;
    created: boolean;
    ontology_current: RegistryOntologyCurrentDeclarations['ontology_current'];
  };
  expect(body.created).toBe(true);
  expect(body.declaration).toMatchObject({
    declaration_id: input.declaration_id,
    action: input.action,
    ontology_kind,
  });
  return body.declaration;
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

async function edgesFrom(deps: TestDependencies, nodes: GraphNode[]) {
  return (await Promise.all(nodes.map((node) => deps.graph.listEdgesFrom(node.urn))))
    .flat()
    .sort(compareEdges);
}

async function capturePackageGraph(deps: TestDependencies) {
  const artifacts = await deps.graph.listNodesByType('ARTIFACT');
  const claims = await deps.graph.listNodesByType('ONTOLOGY_PACKAGE_VERSION');
  return {
    artifacts: [...artifacts].sort(compareNodes),
    claims: [...claims].sort(compareNodes),
    edges: await edgesFrom(deps, artifacts),
  };
}

async function captureCurrentGraph(deps: TestDependencies) {
  const heads = await deps.graph.listNodesByType('ONTOLOGY_CURRENT');
  const declarations = await deps.graph.listNodesByType('ONTOLOGY_CURRENT_DECLARATION');
  return {
    heads: [...heads].sort(compareNodes),
    declarations: [...declarations].sort(compareNodes),
    edges: await edgesFrom(deps, declarations),
  };
}

async function readCas(deps: TestDependencies, sha256: string) {
  const stored = await deps.registryCas.getBySha256(sha256);
  expect(stored).not.toBeNull();
  expect(stored?.digest_verified).toBe(true);
  expect(stored?.computed_sha256).toBe(sha256);
  return Buffer.from(stored!.bytes);
}

function casPath(root: string, sha256: string) {
  return join(root, 'objects', sha256.slice(0, 2), sha256);
}

async function expectHttpError(
  app: TestApp['app'],
  path: string,
  status: number,
  code: string,
) {
  const response = await app.request(path);
  expect(response.status, await response.clone().text()).toBe(status);
  await expect(response.json()).resolves.toMatchObject({ error: { code } });
}

function twoVersionDocuments() {
  const base: OntologyDocument = {
    kind: 'skill_area',
    concepts: [
      { id: 'removed-label', label: 'Removed label' },
      { id: 'stable-label', label: 'Stable label' },
      { id: 'changed-label', label: 'Before' },
      { id: 'added-label' },
      { id: 'parent-child', parents: ['removed-parent'] },
      { id: 'removed-parent' },
      { id: 'removed-concept' },
      { id: 'pair-old-right' },
      { id: 'pair-old-left' },
    ],
    disjoint: [
      ['pair-old-right', 'pair-old-left'],
      ['changed-label', 'stable-label'],
    ],
  };
  const target: OntologyDocument = {
    kind: 'skill_area',
    concepts: [
      { id: 'pair-new-right' },
      { id: 'added-parent' },
      { id: 'added-label', label: 'Added label' },
      { id: 'changed-label', label: 'After' },
      { id: 'parent-child', parents: ['added-parent'] },
      { id: 'stable-label', label: 'Stable label' },
      { id: 'pair-new-left' },
      { id: 'added-concept' },
      { id: 'removed-label' },
    ],
    disjoint: [
      ['stable-label', 'changed-label'],
      ['pair-new-left', 'pair-new-right'],
    ],
  };
  return { base, target };
}

describe('ontology drift over HTTP', () => {
  it('compares explicit versions with exact digests and deterministic detailed changes', async () => {
    const { app, token } = await buildTestApp();
    const { base: baseDocument, target: targetDocument } = twoVersionDocuments();
    const base = await createPackage(app, token, packageInput('diff/base-v1', 'legacy-json-v1', { document: baseDocument }));
    const target = await createPackage(app, token, packageInput('diff/target-v1', 'legacy-json-v1', { document: targetDocument }));

    const report = await getDrift(app, base.ontology_version, target.ontology_version);
    const expectedChanges: OntologyDriftChanges = {
      added_concepts: ['added-concept', 'added-parent', 'pair-new-left', 'pair-new-right'],
      removed_concepts: ['pair-old-left', 'pair-old-right', 'removed-concept', 'removed-parent'],
      label_changes: [
        { concept_id: 'added-label', base_label: null, target_label: 'Added label' },
        { concept_id: 'changed-label', base_label: 'Before', target_label: 'After' },
        { concept_id: 'removed-label', base_label: 'Removed label', target_label: null },
      ],
      added_parent_relationships: [{ concept_id: 'parent-child', parent_id: 'added-parent' }],
      removed_parent_relationships: [{ concept_id: 'parent-child', parent_id: 'removed-parent' }],
      added_disjoint_pairs: [['pair-new-left', 'pair-new-right']],
      removed_disjoint_pairs: [['pair-old-left', 'pair-old-right']],
    };
    expect(report).toEqual({
      ontology_kind: 'skill_area',
      status: 'compared',
      base_ontology: ontologyReference(base),
      target_ontology: ontologyReference(target),
      target_source: 'explicit',
      current_declaration_sha256: null,
      authoring_format_changed: false,
      semantic_digest_changed: true,
      drift_detected: true,
      changes: expectedChanges,
      advisory: true,
      read_only: true,
      changes_truncated: false,
      changes_sha256: changesSha256(expectedChanges),
      change_counts: changeCounts(expectedChanges),
    });
    expect(report.base_ontology).not.toHaveProperty('ontology');
    expect(report.base_ontology).not.toHaveProperty('superseded_by_ontology_versions');
    expect(report.target_ontology).not.toHaveProperty('ontology');
    expect(report.changes).not.toHaveProperty('ontology');
    expect(await getDrift(app, base.ontology_version, target.ontology_version)).toEqual(report);
    expect(currentStatus(await getCurrent(app)).status).toBe('undeclared');
  });

  it('returns an empty diff and no drift for the same version', async () => {
    const { app, token } = await buildTestApp();
    const pkg = await createPackage(app, token, packageInput('same/v1'));

    const report = await getDrift(app, pkg.ontology_version, pkg.ontology_version);
    expect(report).toEqual({
      ontology_kind: 'skill_area',
      status: 'compared',
      base_ontology: ontologyReference(pkg),
      target_ontology: ontologyReference(pkg),
      target_source: 'explicit',
      current_declaration_sha256: null,
      authoring_format_changed: false,
      semantic_digest_changed: false,
      drift_detected: false,
      changes: emptyChanges(),
      advisory: true,
      read_only: true,
      changes_truncated: false,
      changes_sha256: changesSha256(emptyChanges()),
      change_counts: changeCounts(emptyChanges()),
    });
  });

  it('bounds displayed changes while retaining full counts and a deterministic pre-truncation digest', async () => {
    const { app, token } = await buildTestApp();
    const longBaseLabel = 'B'.repeat(750);
    const longTargetLabel = 'T'.repeat(750);
    const baseDocument: OntologyDocument = {
      kind: 'skill_area',
      concepts: [{ id: 'stable', label: longBaseLabel }],
      disjoint: [],
    };
    const targetDocument: OntologyDocument = {
      kind: 'skill_area',
      concepts: [
        { id: 'stable', label: longTargetLabel },
        ...Array.from({ length: 205 }, (_value, index) => ({
          id: `new-${String(index).padStart(3, '0')}`,
        })),
      ],
      disjoint: [],
    };
    const base = await createPackage(app, token, packageInput('truncated/base-v1', 'legacy-json-v1', {
      document: baseDocument,
    }));
    const target = await createPackage(app, token, packageInput('truncated/target-v1', 'legacy-json-v1', {
      document: targetDocument,
    }));
    const fullChanges = diffOntologyDocuments(baseDocument, targetDocument);
    expect(fullChanges.added_concepts).toHaveLength(205);
    expect(fullChanges.label_changes[0]?.base_label).toHaveLength(750);
    expect(fullChanges.label_changes[0]?.target_label).toHaveLength(750);

    const report = await getDrift(app, base.ontology_version, target.ontology_version);
    const displayed = report.changes;
    if (!displayed) throw new Error('A compared drift report must include display changes.');
    const expectedDisplayedConcepts = fullChanges.added_concepts.slice(0, MAX_DISPLAYED_CHANGES);
    expect(displayed).toEqual({
      ...fullChanges,
      added_concepts: expectedDisplayedConcepts,
      label_changes: [{
        concept_id: 'stable',
        base_label: expect.any(String),
        target_label: expect.any(String),
      }],
    });
    const displayedChange = displayed.label_changes[0];
    if (!displayedChange?.base_label || !displayedChange.target_label) {
      throw new Error('Long labels must remain present as bounded display strings.');
    }
    for (const text of [
      ...displayed.added_concepts,
      displayedChange.concept_id,
      displayedChange.base_label,
      displayedChange.target_label,
    ]) {
      expect(text.length).toBeLessThanOrEqual(MAX_DISPLAYED_STRING_LENGTH);
    }
    expect(displayedChange.base_label).not.toBe(longBaseLabel);
    expect(displayedChange.target_label).not.toBe(longTargetLabel);
    expect(report).toMatchObject({
      advisory: true,
      read_only: true,
      drift_detected: true,
      changes_truncated: true,
      changes_sha256: changesSha256(fullChanges),
      change_counts: {
        added_concepts: 205,
        removed_concepts: 0,
        label_changes: 1,
        added_parent_relationships: 0,
        removed_parent_relationships: 0,
        added_disjoint_pairs: 0,
        removed_disjoint_pairs: 0,
      },
    });
    expect(report.changes_sha256).not.toBe(changesSha256(displayed));
    expect(await getDrift(app, base.ontology_version, target.ontology_version)).toEqual(report);
  });

  it('ignores authoring normalization across legacy JSON and authored OWL', async () => {
    const { app, token } = await buildTestApp();
    const baseDocument: OntologyDocument = {
      kind: 'skill_area',
      concepts: [
        { id: 'transform' },
        { id: 'analysis', label: 'Analysis' },
        { id: 'root' },
        { id: 'empty-label', label: '' },
        { id: 'report', label: 'Report', parents: ['analysis', 'root'] },
      ],
      disjoint: [['analysis', 'transform']],
    };
    const equivalentDocument: OntologyDocument = {
      kind: 'skill_area',
      concepts: [
        { id: 'report', label: 'Report', parents: ['root', 'analysis', 'analysis'] },
        { id: 'transform' },
        { id: 'empty-label' },
        { id: 'root' },
        { id: 'analysis', label: 'Analysis' },
      ],
      disjoint: [
        ['transform', 'analysis'],
        ['analysis', 'transform'],
      ],
    };
    const base = await createPackage(app, token, packageInput('equivalent/legacy-v1', 'legacy-json-v1', {
      document: baseDocument,
    }));
    const equivalent = await createPackage(app, token, packageInput('equivalent/reordered-v2', 'legacy-json-v1', {
      predecessor: base.ontology_version,
      document: equivalentDocument,
    }));
    const owl = await createPackage(app, token, packageInput('equivalent/owl-v2', 'owl-turtle', {
      predecessor: base.ontology_version,
      document: equivalentDocument,
      owl: { duplicate_parents: true, duplicate_disjoint_pairs: true },
    }));

    for (const target of [equivalent, owl]) {
      const report = await getDrift(app, base.ontology_version, target.ontology_version);
      expect(report).toMatchObject({
        status: 'compared',
        base_ontology: ontologyReference(base),
        target_ontology: ontologyReference(target),
        target_source: 'explicit',
        current_declaration_sha256: null,
        authoring_format_changed: target.ontology_format === 'owl-turtle',
        semantic_digest_changed: false,
        drift_detected: false,
        changes: emptyChanges(),
      });
      expect(report.base_ontology.canonical_rdf_sha256).toBe(target.canonical_rdf_sha256);
      expect(report.target_ontology?.canonical_rdf_sha256).toBe(target.canonical_rdf_sha256);
    }
    expect(base.sha256).not.toBe(owl.sha256);
  });

  it('uses only an explicit current declaration and preserves the requested base-to-current direction', async () => {
    const { app, token } = await buildTestApp();
    const v1Document: OntologyDocument = {
      kind: 'skill_area',
      concepts: [{ id: 'keep' }, { id: 'old-only' }],
      disjoint: [],
    };
    const v2Document: OntologyDocument = {
      kind: 'skill_area',
      concepts: [{ id: 'keep' }, { id: 'new-only' }],
      disjoint: [],
    };
    const v1 = await createPackage(app, token, packageInput('current/v1', 'legacy-json-v1', { document: v1Document }));
    const v2 = await createPackage(app, token, packageInput('current/v2', 'legacy-json-v1', {
      predecessor: v1.ontology_version,
      document: v2Document,
    }));

    expect(await getDrift(app, v1.ontology_version)).toEqual({
      ontology_kind: 'skill_area',
      status: 'undeclared',
      base_ontology: ontologyReference(v1),
      target_ontology: null,
      target_source: null,
      current_declaration_sha256: null,
      authoring_format_changed: null,
      semantic_digest_changed: null,
      drift_detected: null,
      changes: null,
      advisory: true,
      read_only: true,
      changes_truncated: false,
      changes_sha256: null,
      change_counts: null,
    });

    const declaredCurrent = await declareCurrent(app, token, {
      declaration_id: 'current-v1',
      action: 'declare',
      ontology_version: v1.ontology_version,
      expected: null,
    });
    const same = await getDrift(app, v1.ontology_version);
    expect(same).toMatchObject({
      status: 'compared',
      base_ontology: ontologyReference(v1),
      target_ontology: ontologyReference(v1),
      target_source: 'current',
      current_declaration_sha256: declaredCurrent.declaration_sha256,
      authoring_format_changed: false,
      semantic_digest_changed: false,
      drift_detected: false,
      changes: emptyChanges(),
    });

    const newerToCurrent = await getDrift(app, v2.ontology_version);
    expect(newerToCurrent).toMatchObject({
      status: 'compared',
      base_ontology: ontologyReference(v2),
      target_ontology: ontologyReference(v1),
      target_source: 'current',
      current_declaration_sha256: declaredCurrent.declaration_sha256,
      drift_detected: true,
      changes: {
        added_concepts: ['old-only'],
        removed_concepts: ['new-only'],
        label_changes: [],
        added_parent_relationships: [],
        removed_parent_relationships: [],
        added_disjoint_pairs: [],
        removed_disjoint_pairs: [],
      },
    });

    const explicit = await getDrift(app, v1.ontology_version, v2.ontology_version);
    expect(explicit).toMatchObject({
      status: 'compared',
      base_ontology: ontologyReference(v1),
      target_ontology: ontologyReference(v2),
      target_source: 'explicit',
      current_declaration_sha256: null,
      changes: {
        added_concepts: ['new-only'],
        removed_concepts: ['old-only'],
        label_changes: [],
        added_parent_relationships: [],
        removed_parent_relationships: [],
        added_disjoint_pairs: [],
        removed_disjoint_pairs: [],
      },
    });
    expect(currentStatus(await getCurrent(app)).current_ontology).toEqual(ontologyReference(v1));
  });

  it('keeps current through newer creates, switches only on declaration, and fails closed when its head is corrupt', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('switch/v1'));
    const first = await declareCurrent(app, token, {
      declaration_id: 'switch-v1',
      action: 'declare',
      ontology_version: v1.ontology_version,
      expected: null,
    });
    const v2 = await createPackage(app, token, packageInput('switch/v2', 'legacy-json-v1', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'newer-concept' }], disjoint: [] },
    }));

    const beforeSwitch = await getDrift(app, v2.ontology_version);
    expect(beforeSwitch).toMatchObject({
      status: 'compared',
      base_ontology: ontologyReference(v2),
      target_ontology: ontologyReference(v1),
      target_source: 'current',
      current_declaration_sha256: first.declaration_sha256,
    });

    const second = await declareCurrent(app, token, {
      declaration_id: 'switch-v2',
      action: 'declare',
      ontology_version: v2.ontology_version,
      expected: first.declaration_sha256,
    });
    expect(await getDrift(app, v1.ontology_version)).toMatchObject({
      status: 'compared',
      base_ontology: ontologyReference(v1),
      target_ontology: ontologyReference(v2),
      target_source: 'current',
      current_declaration_sha256: second.declaration_sha256,
      changes: { added_concepts: ['newer-concept'], removed_concepts: ['analyze'] },
    });

    const cleared = await declareCurrent(app, token, {
      declaration_id: 'switch-clear',
      action: 'clear',
      expected: second.declaration_sha256,
    });
    expect(await getDrift(app, v1.ontology_version)).toEqual({
      ontology_kind: 'skill_area',
      status: 'cleared',
      base_ontology: ontologyReference(v1),
      target_ontology: null,
      target_source: null,
      current_declaration_sha256: cleared.declaration_sha256,
      authoring_format_changed: null,
      semantic_digest_changed: null,
      drift_detected: null,
      changes: null,
      advisory: true,
      read_only: true,
      changes_truncated: false,
      changes_sha256: null,
      change_counts: null,
    });
    expect((await getDrift(app, v1.ontology_version, v1.ontology_version)).status).toBe('compared');

    const restoredDeclaration = await declareCurrent(app, token, {
      declaration_id: 'switch-redeclare',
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
      const invalid = await getDrift(app, v1.ontology_version);
      expect(invalid).toMatchObject({
        status: 'invalid',
        base_ontology: ontologyReference(v1),
        target_ontology: null,
        target_source: null,
        current_declaration_sha256: null,
        authoring_format_changed: null,
        semantic_digest_changed: null,
        drift_detected: null,
        changes: null,
        advisory: true,
        read_only: true,
        changes_truncated: false,
        changes_sha256: null,
        change_counts: null,
      });
      expect(invalid.reason).toEqual(expect.any(String));
      expect(invalid.reason).not.toBe('');

      expect(await getDrift(app, v1.ontology_version, v2.ontology_version)).toMatchObject({
        status: 'compared',
        base_ontology: ontologyReference(v1),
        target_ontology: ontologyReference(v2),
        target_source: 'explicit',
        current_declaration_sha256: null,
        drift_detected: true,
      });
    } finally {
      await deps.graph.upsertNode(head!);
    }
    expect((await getDrift(app, v1.ontology_version)).current_declaration_sha256)
      .toBe(restoredDeclaration.declaration_sha256);
  });

  it('returns invalid without writes when a verified current target fails on its second read', async () => {
    const { app, token, deps } = await buildTestApp();
    const base = await createPackage(app, token, packageInput('target-race/base-v1'));
    const target = await createPackage(app, token, packageInput('target-race/current-v2', 'legacy-json-v1', {
      predecessor: base.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'raced-concept' }], disjoint: [] },
    }));
    await declareCurrent(app, token, {
      declaration_id: 'target-race-current',
      action: 'declare',
      ontology_version: target.ontology_version,
      expected: null,
    });

    const packageGraphBefore = await capturePackageGraph(deps);
    const currentGraphBefore = await captureCurrentGraph(deps);
    const core = deps.registryCore as unknown as SnapshotResolver;
    const originalResolve = core.resolveOntologyPackageSnapshot;
    const snapshotVersions: string[] = [];
    let targetReads = 0;
    core.resolveOntologyPackageSnapshot = async (ontologyVersion) => {
      snapshotVersions.push(ontologyVersion);
      if (ontologyVersion === target.ontology_version) {
        targetReads += 1;
        if (targetReads === 2) {
          throw new RegistryCoreError(
            'ONTOLOGY_PACKAGE_NOT_FOUND',
            'Injected disappearance after current-target verification.',
          );
        }
      }
      return await originalResolve.call(core, ontologyVersion);
    };

    const put = vi.spyOn(deps.registryCas, 'put').mockRejectedValue(new Error('target race attempted a CAS write'));
    const upsertNode = vi.spyOn(deps.graph, 'upsertNode').mockRejectedValue(new Error('target race attempted a node write'));
    const insertNodeIfAbsent = vi.spyOn(deps.graph, 'insertNodeIfAbsent').mockRejectedValue(new Error('target race attempted a node allocation'));
    const upsertEdge = vi.spyOn(deps.graph, 'upsertEdge').mockRejectedValue(new Error('target race attempted an edge write'));
    const updateNodeIfRevision = vi.spyOn(deps.graph, 'updateNodeIfRevision').mockRejectedValue(new Error('target race attempted a revision write'));
    try {
      const invalid = await getDrift(app, base.ontology_version);
      expect(snapshotVersions).toEqual([
        base.ontology_version,
        target.ontology_version,
        target.ontology_version,
      ]);
      expect(invalid).toMatchObject({
        advisory: true,
        read_only: true,
        status: 'invalid',
        base_ontology: ontologyReference(base),
        target_ontology: null,
        target_source: null,
        current_declaration_sha256: null,
        drift_detected: null,
        changes: null,
        changes_truncated: false,
        changes_sha256: null,
        change_counts: null,
      });
      expect(invalid.reason).toEqual(expect.any(String));
      expect(invalid.reason).not.toBe('');

      expect(await getDrift(app, base.ontology_version, target.ontology_version)).toMatchObject({
        status: 'compared',
        base_ontology: ontologyReference(base),
        target_ontology: ontologyReference(target),
        target_source: 'explicit',
        current_declaration_sha256: null,
        drift_detected: true,
        changes: { added_concepts: ['raced-concept'], removed_concepts: ['analyze'] },
      });
      for (const mutation of [put, upsertNode, insertNodeIfAbsent, upsertEdge, updateNodeIfRevision]) {
        expect(mutation).not.toHaveBeenCalled();
      }
    } finally {
      core.resolveOntologyPackageSnapshot = originalResolve;
      put.mockRestore();
      upsertNode.mockRestore();
      insertNodeIfAbsent.mockRestore();
      upsertEdge.mockRestore();
      updateNodeIfRevision.mockRestore();
    }

    expect(await capturePackageGraph(deps)).toEqual(packageGraphBefore);
    expect(await captureCurrentGraph(deps)).toEqual(currentGraphBefore);
    expect(await getDrift(app, base.ontology_version)).toMatchObject({
      status: 'compared',
      base_ontology: ontologyReference(base),
      target_ontology: ontologyReference(target),
      target_source: 'current',
    });
  });

  it('rejects wrong kinds, missing packages, malformed paths, and corrupt package bytes without reporting a diff', async () => {
    const { app, token, deps, root } = await buildTestApp();
    const base = await createPackage(app, token, packageInput('errors/base-v1'));
    const target = await createPackage(app, token, packageInput('errors/target-v1', 'legacy-json-v1', {
      document: { kind: 'skill_area', concepts: [{ id: 'changed' }], disjoint: [] },
    }));
    const wrongKind = await createPackage(app, token, packageInput('errors/registry-v1', 'legacy-json-v1', {
      document: { kind: 'registry_shape', concepts: [{ id: 'registry-concept' }], disjoint: [] },
    }));
    const validReport = await getDrift(app, base.ontology_version, target.ontology_version);

    await expectHttpError(
      app,
      `/v1/ontology-drift/${encodeURIComponent(base.ontology_version)}?target_ontology_version=${encodeURIComponent(wrongKind.ontology_version)}`,
      400,
      'ONTOLOGY_DRIFT_INVALID',
    );
    await expectHttpError(app, '/v1/ontology-drift/missing%2Fbase-v1', 404, 'ONTOLOGY_PACKAGE_NOT_FOUND');
    await expectHttpError(
      app,
      `/v1/ontology-drift/${encodeURIComponent(base.ontology_version)}?target_ontology_version=missing%2Ftarget-v1`,
      404,
      'ONTOLOGY_PACKAGE_NOT_FOUND',
    );
    await expectHttpError(
      app,
      `/v1/ontology-drift/${encodeURIComponent(base.ontology_version)}?target_ontology_version=`,
      400,
      'VALIDATION_ERROR',
    );
    await expectHttpError(
      app,
      `/v1/ontology-drift/${encodeURIComponent(base.ontology_version)}?target_ontology_version=${'t'.repeat(201)}`,
      400,
      'VALIDATION_ERROR',
    );
    await expectHttpError(app, `/v1/ontology-drift/${'b'.repeat(201)}`, 400, 'VALIDATION_ERROR');

    const objectPath = casPath(root, base.sha256);
    const originalBytes = await readFile(objectPath);
    try {
      await writeFile(objectPath, '{"tampered":true}\n');
      const response = await app.request(
        `/v1/ontology-drift/${encodeURIComponent(base.ontology_version)}?target_ontology_version=${encodeURIComponent(target.ontology_version)}`,
      );
      expect(response.status).toBe(400);
      expect(await response.json()).toEqual({
        error: { code: 'ONTOLOGY_PACKAGE_INVALID', message: expect.any(String) },
      });
    } finally {
      await writeFile(objectPath, originalBytes);
    }
    expect(await readFile(objectPath)).toEqual(originalBytes);
    expect(await getDrift(app, base.ontology_version, target.ontology_version)).toEqual(validReport);
    expect((await readCas(deps, base.canonical_rdf_sha256)).byteLength).toBeGreaterThan(0);
  });

  it('returns 404 for an empty base path with no matching endpoint', async () => {
    const { app } = await buildTestApp();
    // Dynamic paths cannot match an empty segment; this follows the framework's
    // normal missing-route behavior instead of inventing a second endpoint.
    const response = await app.request('/v1/ontology-drift/');
    expect(response.status).toBe(404);
    expect(await response.text()).toContain('404');
  });

  it('never infers currency from supersession lineage', async () => {
    const { app, token } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('lineage-only/v1'));
    const v2 = await createPackage(app, token, packageInput('lineage-only/v2', 'legacy-json-v1', {
      predecessor: v1.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'lineage-successor' }], disjoint: [] },
    }));

    expect(await getDrift(app, v2.ontology_version)).toMatchObject({
      status: 'undeclared',
      base_ontology: ontologyReference(v2),
      target_ontology: null,
      target_source: null,
      current_declaration_sha256: null,
      drift_detected: null,
      changes: null,
    });
    expect(currentStatus(await getCurrent(app)).status).toBe('undeclared');
  });

  it('keeps drift reads and package/current lists read-only and deterministic', async () => {
    const { app, token, deps } = await buildTestApp();
    const base = await createPackage(app, token, packageInput('read-only/base-v1'));
    const target = await createPackage(app, token, packageInput('read-only/target-v2', 'legacy-json-v1', {
      predecessor: base.ontology_version,
      document: { kind: 'skill_area', concepts: [{ id: 'new-concept' }], disjoint: [] },
    }));
    const declaration = await declareCurrent(app, token, {
      declaration_id: 'read-only-current',
      action: 'declare',
      ontology_version: base.ontology_version,
      expected: null,
    });
    const explicitBefore = await getDrift(app, base.ontology_version, target.ontology_version);
    const currentBefore = await getDrift(app, target.ontology_version);
    const packagesBefore = await listPackages(app);
    const currentListBefore = await getCurrent(app);
    const packageGraphBefore = await capturePackageGraph(deps);
    const currentGraphBefore = await captureCurrentGraph(deps);
    const packageBytesBefore = await readCas(deps, base.sha256);
    const targetBytesBefore = await readCas(deps, target.sha256);
    const canonicalBytesBefore = await readCas(deps, base.canonical_rdf_sha256);
    const declarationBytesBefore = await readCas(deps, declaration.declaration_sha256);

    const put = vi.spyOn(deps.registryCas, 'put').mockRejectedValue(new Error('drift read attempted a CAS write'));
    const upsertNode = vi.spyOn(deps.graph, 'upsertNode').mockRejectedValue(new Error('drift read attempted a node write'));
    const insertNodeIfAbsent = vi.spyOn(deps.graph, 'insertNodeIfAbsent').mockRejectedValue(new Error('drift read attempted a node allocation'));
    const upsertEdge = vi.spyOn(deps.graph, 'upsertEdge').mockRejectedValue(new Error('drift read attempted an edge write'));
    const updateNodeIfRevision = vi.spyOn(deps.graph, 'updateNodeIfRevision').mockRejectedValue(new Error('drift read attempted a revision write'));
    try {
      for (let attempt = 0; attempt < 2; attempt += 1) {
        expect(await getDrift(app, base.ontology_version, target.ontology_version)).toEqual(explicitBefore);
        expect(await getDrift(app, target.ontology_version)).toEqual(currentBefore);
        expect(await listPackages(app)).toEqual(packagesBefore);
        expect(await getCurrent(app)).toEqual(currentListBefore);
      }
      for (const mutation of [put, upsertNode, insertNodeIfAbsent, upsertEdge, updateNodeIfRevision]) {
        expect(mutation).not.toHaveBeenCalled();
      }
    } finally {
      put.mockRestore();
      upsertNode.mockRestore();
      insertNodeIfAbsent.mockRestore();
      upsertEdge.mockRestore();
      updateNodeIfRevision.mockRestore();
    }

    expect(await capturePackageGraph(deps)).toEqual(packageGraphBefore);
    expect(await captureCurrentGraph(deps)).toEqual(currentGraphBefore);
    expect(await readCas(deps, base.sha256)).toEqual(packageBytesBefore);
    expect(await readCas(deps, target.sha256)).toEqual(targetBytesBefore);
    expect(await readCas(deps, base.canonical_rdf_sha256)).toEqual(canonicalBytesBefore);
    expect(await readCas(deps, declaration.declaration_sha256)).toEqual(declarationBytesBefore);
    expect(createHash('sha256').update(declarationBytesBefore).digest('hex')).toBe(declaration.declaration_sha256);
  });
});

describe('ontology drift document diffing', () => {
  it('reports precise common-concept label and parent changes without treating membership as a label change', () => {
    const base: OntologyDocument = {
      kind: 'skill_area',
      concepts: [
        { id: 'zeta', label: 'Old Z', parents: ['root', 'legacy'] },
        { id: 'alpha', label: '', parents: ['root'] },
        { id: 'stale', label: 'Gone', parents: ['root'] },
        { id: 'root' },
        { id: 'legacy' },
      ],
      disjoint: [],
    };
    const target: OntologyDocument = {
      kind: 'skill_area',
      concepts: [
        { id: 'fresh', label: 'New', parents: ['root'] },
        { id: 'root' },
        { id: 'alpha', parents: ['root'] },
        { id: 'zeta', label: 'New Z', parents: ['root', 'added', 'added'] },
        { id: 'added' },
        { id: 'legacy' },
      ],
      disjoint: [],
    };

    const changes = diffOntologyDocuments(base, target);
    expect(changes).toEqual({
      added_concepts: ['added', 'fresh'],
      removed_concepts: ['stale'],
      label_changes: [{ concept_id: 'zeta', base_label: 'Old Z', target_label: 'New Z' }],
      added_parent_relationships: [{ concept_id: 'zeta', parent_id: 'added' }],
      removed_parent_relationships: [{ concept_id: 'zeta', parent_id: 'legacy' }],
      added_disjoint_pairs: [],
      removed_disjoint_pairs: [],
    });
    expect(hasOntologyDriftChanges(changes)).toBe(true);
  });

  it('normalizes concept order, parent order and duplicates, disjoint direction and duplicates, and empty labels', () => {
    const base: OntologyDocument = {
      kind: 'skill_area',
      concepts: [
        { id: 'beta', label: 'B', parents: ['alpha', 'gamma', 'alpha'] },
        { id: 'alpha', label: 'A', parents: ['gamma'] },
        { id: 'gamma', label: 'G' },
        { id: 'delta', label: '' },
      ],
      disjoint: [['beta', 'alpha'], ['gamma', 'beta'], ['alpha', 'beta']],
    };
    const target: OntologyDocument = {
      kind: 'skill_area',
      concepts: [
        { id: 'delta' },
        { id: 'gamma', label: 'G' },
        { id: 'beta', label: 'B', parents: ['gamma', 'alpha', 'alpha'] },
        { id: 'alpha', label: 'A', parents: ['gamma'] },
      ],
      disjoint: [['beta', 'gamma'], ['alpha', 'beta'], ['beta', 'alpha'], ['gamma', 'beta']],
    };

    expect(diffOntologyDocuments(base, target)).toEqual(emptyChanges());
    expect(hasOntologyDriftChanges(emptyChanges())).toBe(false);
    expect(() => diffOntologyDocuments(base, { ...target, kind: 'registry_shape' })).toThrow(/same ontology_kind/);
  });

  it('does not split surrogate pairs at the display boundary or mutate full changes', () => {
    // The candidate slice ends at code unit 499, slicing between this pair's
    // high surrogate (index 498) and low surrogate (index 499).
    const prefix = 'a'.repeat(MAX_DISPLAYED_STRING_LENGTH - 2);
    const longA = `${prefix}😀alpha-tail`;
    const longB = `${prefix}😀beta-tail`;
    const changes: OntologyDriftChanges = {
      added_concepts: [longA],
      removed_concepts: [longB],
      label_changes: [{ concept_id: longA, base_label: longB, target_label: 'Short target' }],
      added_parent_relationships: [{ concept_id: longA, parent_id: longB }],
      removed_parent_relationships: [{ concept_id: longB, parent_id: longA }],
      added_disjoint_pairs: [[longA, longB]],
      removed_disjoint_pairs: [[longB, longA]],
    };
    const originalChanges = structuredClone(changes);
    const originalCanonical = canonicalJsonString(changes);
    const originalDigest = changesSha256(changes);

    const summary = summarizeOntologyDriftChanges(changes);
    expect(summary.changes_truncated).toBe(true);
    expect(summary.change_counts).toEqual({
      added_concepts: 1,
      removed_concepts: 1,
      label_changes: 1,
      added_parent_relationships: 1,
      removed_parent_relationships: 1,
      added_disjoint_pairs: 1,
      removed_disjoint_pairs: 1,
    });
    expect(summary.change_counts).toEqual(changeCounts(changes));
    expect(summary.changes_sha256).toBe(originalDigest);
    expect(changes).toEqual(originalChanges);
    expect(canonicalJsonString(changes)).toBe(originalCanonical);
    expect(summary.changes.added_concepts[0]).toBe(`${prefix}…`);
    expect(summary.changes.label_changes[0]?.base_label).toBe(`${prefix}…`);
    expect(summary.changes_sha256).not.toBe(changesSha256(summary.changes));

    const displayStrings = (value: unknown): string[] => {
      if (typeof value === 'string') return [value];
      if (Array.isArray(value)) return value.flatMap(displayStrings);
      if (value !== null && typeof value === 'object') {
        return Object.values(value).flatMap(displayStrings);
      }
      return [];
    };
    for (const text of displayStrings(summary.changes)) {
      expect(text.length).toBeLessThanOrEqual(MAX_DISPLAYED_STRING_LENGTH);
      expect(text).not.toMatch(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/);
      expect(text).not.toMatch(/(?:^|[^\uD800-\uDBFF])[\uDC00-\uDFFF]/);
      expect(text).not.toMatch(/[\uD800-\uDBFF]$/);
      const decoded = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(text, 'utf8'));
      expect(decoded).toBe(text);
    }
  });

  const changeCases: Array<[string, OntologyDriftChanges]> = [
    ['added concepts', { ...emptyChanges(), added_concepts: ['new'] }],
    ['removed concepts', { ...emptyChanges(), removed_concepts: ['old'] }],
    ['label changes', {
      ...emptyChanges(),
      label_changes: [{ concept_id: 'common', base_label: null, target_label: 'Label' }],
    }],
    ['added parents', {
      ...emptyChanges(),
      added_parent_relationships: [{ concept_id: 'child', parent_id: 'parent' }],
    }],
    ['removed parents', {
      ...emptyChanges(),
      removed_parent_relationships: [{ concept_id: 'child', parent_id: 'parent' }],
    }],
    ['added disjoint pairs', { ...emptyChanges(), added_disjoint_pairs: [['alpha', 'beta']] }],
    ['removed disjoint pairs', { ...emptyChanges(), removed_disjoint_pairs: [['alpha', 'beta']] }],
  ];

  it.each(changeCases)('detects drift for %s', (_name, changes) => {
    expect(hasOntologyDriftChanges(changes)).toBe(true);
  });
});
