import { afterEach, describe, expect, it, vi } from 'vitest';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { createServer } from 'node:net';
import { serve, type ServerType } from '@hono/node-server';

import type { AppDependencies } from '../../src/app/dependencies.js';
import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { PublishedOntologyImpactOutputSchema } from '../../src/contracts/published-ontology-recertification-impact.js';
import { OntologyRecertificationImpactOutputSchema } from '../../src/contracts/ontology-recertification-impact.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import type { RegistryPublishedOntologyImpact } from '../../../registry/application/ports/registry-service.js';
import { artifactUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';

const AUTHOR = 'published-ontology-impact-blackbox';
const POLICY_VERSION = 'published-impact-blackbox/policy-v1';
const OLD_ONTOLOGY_VERSION = 'published-impact-blackbox/skill-area-v1';
const NEW_ONTOLOGY_VERSION = 'published-impact-blackbox/skill-area-v2';
const V3_ONTOLOGY_VERSION = 'published-impact-blackbox/skill-area-v3';
const IMPACT_PATH = '/v1/recertification/published-ontology-impact';
const CERTIFIED_IMPACT_PATH = '/v1/recertification/ontology-impact?ontology_kind=skill_area';

type JsonObject = Record<string, unknown>;
type EntityKind = 'skill' | 'agent';
type StartedServer = Awaited<ReturnType<typeof startServer>>;
type ImpactReport = RegistryPublishedOntologyImpact;
type GovernanceArtifactRef = { role: string; artifact_urn: string; sha256?: string };
type VersionDetails = { urn: string; properties: JsonObject; governance_artifacts?: GovernanceArtifactRef[] };
type VersionGroup = { skill_version?: VersionDetails; agent_version?: VersionDetails };
type VersionEntry = VersionGroup & { governance_artifacts?: GovernanceArtifactRef[] };
type OperationResult = {
  task: { task: { properties: JsonObject } };
  result: VersionGroup;
};
type VersionsResponse = { versions: VersionEntry[] };
type PolicyPackage = {
  policy_version: string;
  artifact_urn: string;
  sha256: string;
};
type OntologyPackage = {
  ontology_version: string;
  artifact_urn: string;
  sha256: string;
  canonical_rdf_sha256: string;
  ontology_kind: 'skill_area';
  ontology_format: 'legacy-json-v1';
};
type PublishedFixture = {
  entity: EntityKind;
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key: string;
  version: number;
  urn: string;
  published_at: string;
  details: VersionEntry;
};
type NormativeReport = {
  artifact_urn: string;
  sha256: string;
  validated_at: string;
  policy_version: string;
  policy_package_artifact_urn: string;
  policy_package_sha256: string;
  ontology_version: string;
  ontology_package_artifact_urn: string;
  ontology_package_sha256: string;
  ontology_canonical_rdf_sha256: string;
  rdf_canonical_rdf_sha256: string;
  rdf_canonical_rdf_artifact_urn: string;
};
type SelectedFixture = PublishedFixture & { report: NormativeReport };

describe('published validation report ontology impact blackbox', () => {
  const servers: ServerType[] = [];
  const dependencies: AppDependencies[] = [];
  let root: string | undefined;

  afterEach(async () => {
    for (const server of servers.splice(0)) {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    }
    for (const deps of dependencies.splice(0)) {
      await deps.db.close();
    }
    if (root) await rm(root, { recursive: true, force: true });
    root = undefined;
  });

  it('assesses the exact operator-selected public report across explicit target preflight and a json_file HTTP restart', async () => {
    root = await mkdtemp(path.join(os.tmpdir(), 'signet-published-report-impact-blackbox-'));
    const graphStateFile = path.join(root, 'graph', 'state.json');
    const objectsDir = path.join(root, 'objects');
    const databaseUrl = path.join(root, 'api.db');

    const first = await startServer(graphStateFile, objectsDir, databaseUrl, servers, dependencies);
    const policy = await createPolicy(first);
    const oldOntology = await createOntology(first, OLD_ONTOLOGY_VERSION);
    const newOntology = await createOntology(first, NEW_ONTOLOGY_VERSION, OLD_ONTOLOGY_VERSION);
    const declaration = await declareCurrent(first, newOntology);
    const v3Ontology = await createOntology(
      first,
      V3_ONTOLOGY_VERSION,
      NEW_ONTOLOGY_VERSION,
      ['v3-only'],
    );

    await createEntityRoot(first, 'skill', 'skill:selected-report-impact');
    const skillPublication = await createValidatedPublished(
      first, 'skill', 'skill:selected-report-impact', 1,
    );

    // Agent registration retains the legacy direct initial publication. A new
    // validated version gives this drill-down a second independent report.
    await createEntityRoot(first, 'agent', 'agent:selected-report-impact');
    const agentPublication = await createValidatedPublished(
      first, 'agent', 'agent:selected-report-impact', 2,
    );

    // Selection uses only public version governance artifacts plus public CAS
    // artifact bytes. It does not consult version pointers, edge order, or
    // private graph state, and the endpoint's explicit selection makes no
    // claim that this is the publication's latest report. Discovery happens
    // before the zero-write assertion because artifact-byte reads independently
    // record their deployment-local usage signal.
    const skill = await selectNormativeReport(first.baseUrl, skillPublication, policy, oldOntology);
    const agent = await selectNormativeReport(first.baseUrl, agentPublication, policy, oldOntology);
    const reads = await withNoWrites(first.deps, async () => {
      const stateBeforeReads = await capturePersistentState(graphStateFile, objectsDir);
      const skillImpact = await getSelectedImpact(first.baseUrl, skill);
      const agentImpact = await getSelectedImpact(first.baseUrl, agent);
      const explicitSkillImpact = await getSelectedImpact(
        first.baseUrl,
        skill,
        v3Ontology.ontology_version,
      );
      const certified = await getCertifiedImpact(first.baseUrl);
      expect(await capturePersistentState(graphStateFile, objectsDir)).toEqual(stateBeforeReads);
      return { skill, agent, skillImpact, agentImpact, explicitSkillImpact, certified };
    });

    for (const impact of [reads.skillImpact, reads.agentImpact]) {
      expect(impact).toMatchObject({
        advisory: true,
        read_only: true,
        automatic_recertification: false,
        automatic_certification: false,
        assessment_scope: 'published_validation_report',
        evidence_kind: 'validation_report',
        evaluated: true,
        ontology_kind: 'skill_area',
        target_source: 'current',
        target_ontology: ontologyReference(newOntology),
        current: {
          ontology_kind: 'skill_area',
          status: 'declared',
          declaration_sha256: declaration.declaration_sha256,
          ontology_package: ontologyReference(newOntology),
        },
      });
    }
    expectSelectedDrift(
      reads.skillImpact,
      reads.skill,
      policy,
      oldOntology,
      newOntology,
      'current',
      declaration.declaration_sha256,
      { added: ['new-only'], removed: ['old-only'] },
    );
    expectSelectedDrift(
      reads.agentImpact,
      reads.agent,
      policy,
      oldOntology,
      newOntology,
      'current',
      declaration.declaration_sha256,
      { added: ['new-only'], removed: ['old-only'] },
    );

    // Preflight the candidate v3 target while v2 remains operator-current.
    expect(reads.explicitSkillImpact).toMatchObject({
      advisory: true,
      read_only: true,
      automatic_recertification: false,
      automatic_certification: false,
      assessment_scope: 'published_validation_report',
      evidence_kind: 'validation_report',
      evaluated: true,
      ontology_kind: 'skill_area',
      target_source: 'explicit',
      target_ontology: ontologyReference(v3Ontology),
      current: {
        ontology_kind: 'skill_area',
        status: 'declared',
        declaration_sha256: declaration.declaration_sha256,
        ontology_package: ontologyReference(newOntology),
      },
    });
    expectSelectedDrift(
      reads.explicitSkillImpact,
      reads.skill,
      policy,
      oldOntology,
      v3Ontology,
      'explicit',
      null,
      { added: ['v3-only'], removed: ['old-only'] },
    );
    expect(reads.certified).toMatchObject({
      evaluated: true,
      counts: { scanned_count: 3, skipped_count: 3, aligned_count: 0, impacted_count: 0 },
      items: [],
      drift_reports: [],
      total: 0,
    });
    expect(reads.certified).not.toHaveProperty('assessment_scope');
    expect(reads.certified).not.toHaveProperty('evidence_kind');

    const declarationV3 = await declareCurrent(first, v3Ontology, {
      expected: declaration.declaration_sha256,
      declarationId: 'published-report-impact-current-v3',
    });
    const afterDeclaration = await withNoWrites(first.deps, async () => {
      const stateBeforeReads = await capturePersistentState(graphStateFile, objectsDir);
      const skillImpact = await getSelectedImpact(first.baseUrl, reads.skill);
      const agentImpact = await getSelectedImpact(first.baseUrl, reads.agent);
      const explicitSkillImpact = await getSelectedImpact(
        first.baseUrl,
        reads.skill,
        v3Ontology.ontology_version,
      );
      const certified = await getCertifiedImpact(first.baseUrl);
      expect(await capturePersistentState(graphStateFile, objectsDir)).toEqual(stateBeforeReads);
      return { skillImpact, agentImpact, explicitSkillImpact, certified };
    });

    for (const impact of [afterDeclaration.skillImpact, afterDeclaration.agentImpact]) {
      expect(impact).toMatchObject({
        evaluated: true,
        target_source: 'current',
        target_ontology: ontologyReference(v3Ontology),
        current: {
          ontology_kind: 'skill_area',
          status: 'declared',
          declaration_sha256: declarationV3.declaration_sha256,
          ontology_package: ontologyReference(v3Ontology),
        },
      });
    }
    expectSelectedDrift(
      afterDeclaration.skillImpact,
      reads.skill,
      policy,
      oldOntology,
      v3Ontology,
      'current',
      declarationV3.declaration_sha256,
      { added: ['v3-only'], removed: ['old-only'] },
    );
    expectSelectedDrift(
      afterDeclaration.agentImpact,
      reads.agent,
      policy,
      oldOntology,
      v3Ontology,
      'current',
      declarationV3.declaration_sha256,
      { added: ['v3-only'], removed: ['old-only'] },
    );
    expect(afterDeclaration.explicitSkillImpact).toMatchObject({
      evaluated: true,
      target_source: 'explicit',
      target_ontology: ontologyReference(v3Ontology),
      current: {
        ontology_kind: 'skill_area',
        status: 'declared',
        declaration_sha256: declarationV3.declaration_sha256,
        ontology_package: ontologyReference(v3Ontology),
      },
    });
    expectSelectedDrift(
      afterDeclaration.explicitSkillImpact,
      reads.skill,
      policy,
      oldOntology,
      v3Ontology,
      'explicit',
      null,
      { added: ['v3-only'], removed: ['old-only'] },
    );
    expect(afterDeclaration.explicitSkillImpact.drift_reports[0]?.report.changes_sha256)
      .toBe(afterDeclaration.skillImpact.drift_reports[0]?.report.changes_sha256);

    await closeServer(first.server, servers);
    await first.deps.db.close();
    dependencies.splice(dependencies.indexOf(first.deps), 1);

    const second = await startServer(graphStateFile, objectsDir, databaseUrl, servers, dependencies);
    const restartedReads = await withNoWrites(second.deps, async () => {
      const stateBeforeReads = await capturePersistentState(graphStateFile, objectsDir);
      const skillImpact = await getSelectedImpact(second.baseUrl, reads.skill);
      const agentImpact = await getSelectedImpact(second.baseUrl, reads.agent);
      const explicitSkillImpact = await getSelectedImpact(
        second.baseUrl,
        reads.skill,
        v3Ontology.ontology_version,
      );
      const certified = await getCertifiedImpact(second.baseUrl);
      expect(await capturePersistentState(graphStateFile, objectsDir)).toEqual(stateBeforeReads);
      return { skillImpact, agentImpact, explicitSkillImpact, certified };
    });
    expect(restartedReads.skillImpact).toEqual(afterDeclaration.skillImpact);
    expect(restartedReads.agentImpact).toEqual(afterDeclaration.agentImpact);
    expect(restartedReads.explicitSkillImpact).toEqual(afterDeclaration.explicitSkillImpact);
    expect(restartedReads.certified).toEqual(afterDeclaration.certified);
  });
});

async function startServer(
  graphStateFile: string,
  objectsDir: string,
  databaseUrl: string,
  servers: ServerType[],
  dependencies: AppDependencies[],
) {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    HOST: '127.0.0.1',
    PORT: String(await getFreePort()),
    DATABASE_URL: databaseUrl,
    AUTH_MODE: 'api_key',
    SCOPE_ENFORCEMENT: 'enforce',
    RATE_LIMIT_ENABLED: 'false',
    REGISTRY_GRAPH_BACKEND: 'json_file',
    REGISTRY_GRAPH_STATE_FILE: graphStateFile,
    REGISTRY_ARTIFACT_BACKEND: 'fs',
    REGISTRY_OBJECTS_DIR: objectsDir,
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({
    owner_label: 'Published Report Impact Blackbox Writer',
    scopes: ['policies:write', 'ontologies:write', 'skills:write', 'agents:write'],
  });
  dependencies.push(deps);
  const app = buildApp(deps);
  const server = await new Promise<ServerType>((resolve) => {
    const started = serve(
      { fetch: app.fetch, hostname: env.HOST, port: env.PORT },
      () => {
        servers.push(started);
        resolve(started);
      },
    );
  });
  return { server, deps, token, baseUrl: `http://127.0.0.1:${env.PORT}` };
}

async function closeServer(server: ServerType, servers: ServerType[]) {
  const index = servers.indexOf(server);
  if (index >= 0) servers.splice(index, 1);
  await new Promise<void>((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

async function postJson<T>(
  baseUrl: string,
  token: string,
  route: string,
  body: unknown,
  expectedStatus = 200,
): Promise<T> {
  const response = await fetch(`${baseUrl}${route}`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify(body),
  });
  const text = await response.text();
  expect(response.status, `${route} returned ${text}`).toBe(expectedStatus);
  return JSON.parse(text) as T;
}

async function createPolicy(server: StartedServer): Promise<PolicyPackage> {
  const body = await postJson<{ policy_package: PolicyPackage; created: boolean }>(
    server.baseUrl,
    server.token,
    '/v1/policy-packages',
    {
      policy_version: POLICY_VERSION,
      author: AUTHOR,
      shapes: {
        shapes: [{ id: 'policy/selected-report-impact-permissive', target: { entity_type: 'SKILL_VERSION' } }],
      },
    },
    201,
  );
  expect(body.created).toBe(true);
  return body.policy_package;
}

async function createOntology(
  server: StartedServer,
  ontologyVersion: string,
  predecessor?: string,
  concepts?: string[],
): Promise<OntologyPackage> {
  const conceptIds = concepts ?? [predecessor ? 'new-only' : 'old-only'];
  const body = await postJson<{ ontology_package: OntologyPackage; created: boolean }>(
    server.baseUrl,
    server.token,
    '/v1/ontology-packages',
    {
      ontology_version: ontologyVersion,
      author: AUTHOR,
      ...(predecessor ? { supersedes_ontology_version: predecessor } : {}),
      ontology: {
        kind: 'skill_area',
        concepts: conceptIds.map((id) => ({ id })),
        disjoint: [],
      },
    },
    201,
  );
  expect(body.created).toBe(true);
  return body.ontology_package;
}

async function declareCurrent(
  server: StartedServer,
  ontology: OntologyPackage,
  options: { expected?: string | null; declarationId?: string } = {},
) {
  const body = await postJson<{
    declaration: { declaration_sha256: string; action: string };
    created: boolean;
  }>(
    server.baseUrl,
    server.token,
    '/v1/ontology-current',
    {
      declaration_id: options.declarationId ?? 'published-report-impact-current',
      ontology_kind: 'skill_area',
      action: 'declare',
      expected_current_declaration_sha256: options.expected ?? null,
      rationale: 'Select the exact current package for the blackbox fixture.',
      ontology_version: ontology.ontology_version,
    },
    201,
  );
  expect(body.created).toBe(true);
  expect(body.declaration.action).toBe('declare');
  return body.declaration;
}

async function createEntityRoot(server: StartedServer, entity: EntityKind, logicalKey: string) {
  const route = entity === 'skill' ? '/v1/skills' : '/v1/agents';
  const originalPath = `${entity}s/${logicalKey.replaceAll(':', '-')}.md`;
  await postJson(server.baseUrl, server.token, route, {
    [`${entity}_key`]: logicalKey,
    source_path: originalPath,
    artifact: { content: `# ${logicalKey}`, original_path: originalPath },
  }, 201);
}

async function createDraft(
  server: StartedServer,
  entity: EntityKind,
  logicalKey: string,
  version: number,
) {
  const originalPath = `${entity}s/${logicalKey.replaceAll(':', '-')}.md`;
  const body = await postJson<OperationResult>(
    server.baseUrl,
    server.token,
    `/v1/${entity === 'skill' ? 'skills' : 'agents'}/${encodeURIComponent(logicalKey)}/drafts`,
    {
      author: AUTHOR,
      artifact: { content: `# ${logicalKey} v${version}`, original_path: originalPath },
      source_path: originalPath,
      governance: {
        policy_version: POLICY_VERSION,
        ontology_version: OLD_ONTOLOGY_VERSION,
      },
      capability_claims: ['old-only'],
    },
  );
  const draft = resultVersion(body, entity);
  expect(draft.properties['version']).toBe(version);
  return draft;
}

async function createValidatedPublished(
  server: StartedServer,
  entity: EntityKind,
  logicalKey: string,
  version: number,
): Promise<PublishedFixture> {
  await createDraft(server, entity, logicalKey, version);
  const validated = await versionAction(server, entity, logicalKey, version, 'validate');
  expect(validated.task.task.properties['status']).toBe('completed');
  expect(resultVersion(validated, entity).properties['lifecycle_status']).toBe('validated');

  const published = await versionAction(server, entity, logicalKey, version, 'publish');
  expect(published.task.task.properties['status']).toBe('completed');
  expect(resultVersion(published, entity).properties['lifecycle_status']).toBe('published');

  const entry = await readVersion(server, entity, logicalKey, version);
  const persisted = versionFromEntry(entry, entity);
  if (!persisted) throw new Error(`Missing ${entity} version ${logicalKey}@v${version}.`);
  expect(persisted.properties['lifecycle_status']).toBe('published');
  return {
    entity,
    entity_type: entity === 'skill' ? 'SKILL_VERSION' : 'AGENT_VERSION',
    logical_key: logicalKey,
    version,
    urn: persisted.urn,
    published_at: requiredString(persisted.properties, 'published_at'),
    details: entry,
  };
}

async function versionAction<T = OperationResult>(
  server: StartedServer,
  entity: EntityKind,
  logicalKey: string,
  version: number,
  action: 'validate' | 'publish',
): Promise<T> {
  return await postJson<T>(
    server.baseUrl,
    server.token,
    `/v1/${entity === 'skill' ? 'skills' : 'agents'}/${encodeURIComponent(logicalKey)}/versions/${version}/${action}`,
    { author: AUTHOR },
  );
}

async function readVersion(
  server: StartedServer,
  entity: EntityKind,
  logicalKey: string,
  version: number,
): Promise<VersionEntry> {
  const response = await fetch(
    `${server.baseUrl}/v1/${entity === 'skill' ? 'skills' : 'agents'}/${encodeURIComponent(logicalKey)}/versions`,
  );
  expect(response.status, await response.clone().text()).toBe(200);
  const body = await response.json() as VersionsResponse;
  const found = body.versions.find((entry) =>
    versionFromEntry(entry, entity)?.properties['version'] === version);
  if (!found) throw new Error(`Missing ${entity} version ${logicalKey}@v${version}.`);
  return found;
}

function versionFromEntry(entry: VersionGroup, entity: EntityKind): VersionDetails | undefined {
  return entity === 'skill' ? entry.skill_version : entry.agent_version;
}

function resultVersion(body: OperationResult, entity: EntityKind): VersionDetails {
  const version = versionFromEntry(body.result, entity);
  if (!version) throw new Error(`Missing ${entity} operation result.`);
  return version;
}

async function selectNormativeReport(
  baseUrl: string,
  fixture: PublishedFixture,
  policy: PolicyPackage,
  ontology: OntologyPackage,
): Promise<SelectedFixture> {
  const refs = (fixture.details.governance_artifacts ?? [])
    .filter((artifact) => artifact.role === 'validation_report');
  // Publication also attaches a placeholder with the same governance role.
  // The artifact bytes, not that role alone, identify the normative report.
  expect(refs.length, `missing public validation_report refs for ${fixture.urn}`).toBeGreaterThanOrEqual(2);
  const reports: NormativeReport[] = [];
  for (const ref of refs) {
    const sha256 = ref.sha256 ?? artifactShaFromUrn(ref.artifact_urn);
    expect(sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(ref.artifact_urn).toBe(artifactUrn(sha256));
    const wrapper = await readPublicArtifactJson(baseUrl, sha256);
    if (
      wrapper['role'] !== 'validation_report' ||
      wrapper['publication_urn'] !== fixture.urn ||
      wrapper['logical_key'] !== fixture.logical_key
    ) {
      continue;
    }
    const payload = asRecord(wrapper['payload'], 'validation report payload');
    if (
      payload['validator'] !== 'shacl-v1' ||
      payload['conforms'] !== true ||
      payload['focus_urn'] !== fixture.urn ||
      payload['entity_type'] !== fixture.entity_type
    ) {
      continue;
    }
    const layers = payload['layers'];
    if (!Array.isArray(layers)) throw new Error('Normative report has no layers.');
    const graphShape = onlyLayer(layers, 'graph_shape');
    expect(graphShape).toMatchObject({ shapes_format: 'shacl-turtle' });
    const policyLayer = onlyLayer(layers, 'policy');
    expect(policyLayer).toMatchObject({
      policy_version: policy.policy_version,
      policy_package_resolved: true,
      policy_package_artifact_urn: policy.artifact_urn,
      policy_package_sha256: policy.sha256,
      shapes_sha256: policy.sha256,
    });
    const ontologyLayer = onlyLayer(layers, 'ontology');
    expect(ontologyLayer).toMatchObject({
      ontology_version: ontology.ontology_version,
      ontology_package_resolved: true,
      ontology_package_artifact_urn: ontology.artifact_urn,
      ontology_sha256: ontology.sha256,
      ontology_canonical_rdf_sha256: ontology.canonical_rdf_sha256,
    });
    const rdf = asRecord(payload['rdf'], 'validation report RDF');
    const rdfSha256 = requiredString(rdf, 'canonical_rdf_sha256');
    expect(rdfSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(rdf).toMatchObject({
      format: 'jsonld',
      canonical_rdf_artifact_urn: artifactUrn(rdfSha256),
    });
    reports.push({
      artifact_urn: ref.artifact_urn,
      sha256,
      validated_at: requiredString(payload, 'validated_at'),
      policy_version: requiredString(policyLayer, 'policy_version'),
      policy_package_artifact_urn: requiredString(policyLayer, 'policy_package_artifact_urn'),
      policy_package_sha256: requiredString(policyLayer, 'policy_package_sha256'),
      ontology_version: requiredString(ontologyLayer, 'ontology_version'),
      ontology_package_artifact_urn: requiredString(ontologyLayer, 'ontology_package_artifact_urn'),
      ontology_package_sha256: requiredString(ontologyLayer, 'ontology_sha256'),
      ontology_canonical_rdf_sha256: requiredString(ontologyLayer, 'ontology_canonical_rdf_sha256'),
      rdf_canonical_rdf_sha256: rdfSha256,
      rdf_canonical_rdf_artifact_urn: requiredString(rdf, 'canonical_rdf_artifact_urn'),
    });
  }
  expect(reports, 'expected one publicly discoverable normative shacl-v1 report').toHaveLength(1);
  const report = reports[0];
  if (!report) throw new Error('Missing selected normative report.');
  return { ...fixture, report };
}

function artifactShaFromUrn(urn: string): string {
  const match = /^urn:sg:artifact:sha256:([0-9a-f]{64})$/.exec(urn);
  if (!match?.[1]) throw new Error(`Invalid artifact URN: ${urn}`);
  return match[1];
}

async function readPublicArtifactJson(baseUrl: string, sha256: string): Promise<JsonObject> {
  const response = await fetch(`${baseUrl}/v1/artifacts/${sha256}`);
  expect(response.status, await response.clone().text()).toBe(200);
  expect(response.headers.get('x-artifact-digest-verified')).toBe('true');
  return asRecord(await response.json(), `artifact ${sha256}`);
}

function asRecord(value: unknown, label: string): JsonObject {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`Expected ${label} to be an object.`);
  }
  return value as JsonObject;
}

function onlyLayer(layers: unknown[], name: string): JsonObject {
  const matches = layers
    .map((layer) => asRecord(layer, 'validation layer'))
    .filter((layer) => layer['layer'] === name);
  expect(matches, `expected one ${name} layer`).toHaveLength(1);
  const layer = matches[0];
  if (!layer) throw new Error(`Missing ${name} layer.`);
  return layer;
}

function requiredString(properties: JsonObject, key: string): string {
  const value = properties[key];
  if (typeof value !== 'string') throw new Error(`Expected ${key} to be a string.`);
  return value;
}

async function getSelectedImpact(
  baseUrl: string,
  fixture: SelectedFixture,
  targetOntologyVersion?: string,
): Promise<ImpactReport> {
  const query = new URLSearchParams({
    ontology_kind: 'skill_area',
    publication_urn: fixture.urn,
    validation_report_artifact_urn: fixture.report.artifact_urn,
    ...(targetOntologyVersion !== undefined
      ? { target_ontology_version: targetOntologyVersion }
      : {}),
  });
  const response = await fetch(`${baseUrl}${IMPACT_PATH}?${query.toString()}`);
  expect(response.status, await response.clone().text()).toBe(200);
  const body: unknown = await response.json();
  for (const removed of ['counts', 'items', 'total', 'limit', 'offset', 'base_ontology_version']) {
    expect(body).not.toHaveProperty(removed);
  }
  const parsed: unknown = PublishedOntologyImpactOutputSchema.parse(body);
  return parsed as ImpactReport;
}

async function getCertifiedImpact(baseUrl: string) {
  const response = await fetch(`${baseUrl}${CERTIFIED_IMPACT_PATH}`);
  expect(response.status, await response.clone().text()).toBe(200);
  return OntologyRecertificationImpactOutputSchema.parse(await response.json());
}

function ontologyReference(pkg: OntologyPackage) {
  return {
    artifact_urn: pkg.artifact_urn,
    sha256: pkg.sha256,
    ontology_version: pkg.ontology_version,
    ontology_kind: pkg.ontology_kind,
    ontology_format: pkg.ontology_format,
    canonical_rdf_sha256: pkg.canonical_rdf_sha256,
  };
}

function expectSelectedDrift(
  report: ImpactReport,
  fixture: SelectedFixture,
  policy: PolicyPackage,
  oldOntology: OntologyPackage,
  targetOntology: OntologyPackage,
  targetSource: 'current' | 'explicit',
  declarationSha256: string | null,
  changes: { added: string[]; removed: string[] },
) {
  expect(report.evaluated).toBe(true);
  expect(report.target_source).toBe(targetSource);
  expect(report.target_ontology).toEqual(ontologyReference(targetOntology));
  expect(report.item).not.toBeNull();
  expect(report.item).toEqual({
    publication_urn: fixture.urn,
    entity_type: fixture.entity_type,
    logical_key: fixture.logical_key,
    version: fixture.version,
    lifecycle_status: 'published',
    published_at: fixture.published_at,
    version_ontology_version: OLD_ONTOLOGY_VERSION,
    version_policy_version: POLICY_VERSION,
    validation_policy_version: policy.policy_version,
    validation_policy_package_artifact_urn: policy.artifact_urn,
    validation_policy_package_sha256: policy.sha256,
    bound_ontology_version: oldOntology.ontology_version,
    validated_at: fixture.report.validated_at,
    validation_evidence_artifact_urn: fixture.report.artifact_urn,
    validation_evidence_sha256: fixture.report.sha256,
    binding_source: 'exact_validation_report_snapshot',
    assessment: 'drift_detected',
    reasons: [
      targetSource === 'explicit'
        ? 'explicit_target_ontology_differs'
        : 'operator_current_ontology_differs',
    ],
    drift_ref: {
      bound_ontology_version: oldOntology.ontology_version,
      changes_sha256: expect.stringMatching(/^[0-9a-f]{64}$/),
    },
  });
  expect(report.item).toMatchObject({
    validation_policy_version: fixture.report.policy_version,
    validation_policy_package_artifact_urn: fixture.report.policy_package_artifact_urn,
    validation_policy_package_sha256: fixture.report.policy_package_sha256,
    bound_ontology_version: fixture.report.ontology_version,
  });

  expect(report.drift_reports).toHaveLength(1);
  const driftEntry = report.drift_reports[0];
  if (!driftEntry) throw new Error('Missing selected-report drift entry.');
  expect(driftEntry).toEqual({
    bound_ontology_version: oldOntology.ontology_version,
    report: {
      advisory: true,
      read_only: true,
      ontology_kind: 'skill_area',
      status: 'compared',
      base_ontology: ontologyReference(oldOntology),
      target_ontology: ontologyReference(targetOntology),
      target_source: targetSource,
      current_declaration_sha256: declarationSha256,
      authoring_format_changed: false,
      semantic_digest_changed: true,
      drift_detected: true,
      changes: {
        added_concepts: changes.added,
        removed_concepts: changes.removed,
        label_changes: [],
        added_parent_relationships: [],
        removed_parent_relationships: [],
        added_disjoint_pairs: [],
        removed_disjoint_pairs: [],
      },
      changes_truncated: false,
      change_counts: {
        added_concepts: changes.added.length,
        removed_concepts: changes.removed.length,
        label_changes: 0,
        added_parent_relationships: 0,
        removed_parent_relationships: 0,
        added_disjoint_pairs: 0,
        removed_disjoint_pairs: 0,
      },
      changes_sha256: expect.stringMatching(/^[0-9a-f]{64}$/),
    },
  });
  expect(report.drift_reports[0]?.report.base_ontology).toEqual(ontologyReference(oldOntology));
  expect(report.drift_reports[0]?.report.base_ontology).toMatchObject({
    artifact_urn: fixture.report.ontology_package_artifact_urn,
    sha256: fixture.report.ontology_package_sha256,
    canonical_rdf_sha256: fixture.report.ontology_canonical_rdf_sha256,
  });
  expect(report.item?.drift_ref).toEqual({
    bound_ontology_version: driftEntry.bound_ontology_version,
    changes_sha256: driftEntry.report.changes_sha256,
  });
}

type PersistentSnapshot = {
  graph: Buffer;
  objects: Array<{ path: string; bytes: Buffer }>;
};

async function capturePersistentState(graphStateFile: string, objectsDir: string): Promise<PersistentSnapshot> {
  const [graph, objects] = await Promise.all([
    readFile(graphStateFile),
    captureCasObjects(objectsDir),
  ]);
  return { graph, objects };
}

async function captureCasObjects(objectsDir: string): Promise<Array<{ path: string; bytes: Buffer }>> {
  const files: Array<{ path: string; bytes: Buffer }> = [];
  async function visit(relativeDirectory: string): Promise<void> {
    const directory = path.join(objectsDir, relativeDirectory);
    const entries = await readdir(directory, { withFileTypes: true }).catch((error: unknown) => {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return [];
      throw error;
    });
    entries.sort((left, right) => left.name.localeCompare(right.name));
    for (const entry of entries) {
      const relativePath = relativeDirectory ? `${relativeDirectory}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        await visit(relativePath);
      } else {
        files.push({ path: relativePath, bytes: await readFile(path.join(objectsDir, relativePath)) });
      }
    }
  }
  await visit('');
  return files;
}

async function withNoWrites<T>(deps: AppDependencies, operation: () => Promise<T>): Promise<T> {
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

async function getFreePort(): Promise<number> {
  return await new Promise<number>((resolve, reject) => {
    const server = createServer();
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') {
        server.close();
        reject(new Error('Failed to reserve a free port.'));
        return;
      }
      const port = address.port;
      server.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
    server.on('error', reject);
  });
}
