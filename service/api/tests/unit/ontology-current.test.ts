import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import type { CreateOntologyCurrentInput } from '../../src/contracts/ontology-current.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import type {
  CreateOntologyPackageInput,
  OntologyCurrentDeclaration,
  OntologyCurrentTarget,
  RegistryOntologyCurrentStatus,
  RegistryOntologyPackageDetails,
} from '../../../registry/application/ports/registry-service.js';
import type {
  GraphEdge,
  GraphNode,
} from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';

const DECLARES_CURRENT = 'sg:declaresCurrentOntology';
const LINEAGE_EDGE = 'sg:supersedesOntologyVersion';
const ONTOLOGY_PACKAGE_VERSION = 'ONTOLOGY_PACKAGE_VERSION';
const DECLARATION_FIELDS = [
  'declaration_id',
  'declaration_urn',
  'declaration_sha256',
  'generation',
  'ontology_kind',
  'action',
  'declared_by',
  'declared_by_type',
  'declared_at',
  'rationale',
  'previous_declaration_sha256',
  'ontology_package',
].sort();

type TestApp = Awaited<ReturnType<typeof buildTestApp>>;
type TestDependencies = TestApp['deps'];
type OntologyKind = OntologyCurrentTarget['ontology_kind'];
type CurrentResponse = { ontology_current: RegistryOntologyCurrentStatus[] };
type CreateCurrentResponse = CurrentResponse & {
  declaration: OntologyCurrentDeclaration;
  created: boolean;
};

const cleanupTasks: Array<() => Promise<void>> = [];

afterEach(async () => {
  for (const cleanup of cleanupTasks.splice(0).reverse()) {
    await cleanup();
  }
});

function sha256Hex(bytes: Uint8Array | string) {
  return createHash('sha256').update(bytes).digest('hex');
}

function currentHeadUrn(kind: OntologyKind) {
  return `urn:sg:ontology-current:${kind}`;
}

function testEnvironment(root: string, overrides: Record<string, string> = {}) {
  return loadEnv({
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
    ...overrides,
  });
}

async function buildTestApp() {
  const root = await mkdtemp(join(tmpdir(), 'signet-ontology-current-'));
  cleanupTasks.push(() => rm(root, { recursive: true, force: true }));
  const deps = buildAppDependencies(testEnvironment(root));
  await deps.ready();
  const actor = await deps.apiKeys.create({
    owner_label: 'Ontology Current Writer',
    scopes: ['ontologies:write', 'skills:write'],
  });
  return { app: buildApp(deps), deps, token: actor.token, principal: actor.principal, root };
}

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

function packageInput(
  ontologyVersion: string,
  options: {
    kind?: OntologyKind;
    predecessor?: string;
    concept?: string;
    author?: string;
  } = {},
): CreateOntologyPackageInput {
  const kind = options.kind ?? 'skill_area';
  return {
    ontology_version: ontologyVersion,
    author: options.author ?? 'ontology-curator',
    ontology: {
      kind,
      concepts: [{ id: options.concept ?? `${ontologyVersion.replaceAll('/', '-')}-concept` }],
      disjoint: [],
    },
    ...(options.predecessor ? { supersedes_ontology_version: options.predecessor } : {}),
  };
}

function declareInput(
  overrides: {
    declaration_id?: string;
    ontology_kind?: OntologyKind;
    ontology_version?: string;
    expected?: string | null;
    rationale?: string;
  } = {},
): CreateOntologyCurrentInput {
  return {
    declaration_id: overrides.declaration_id ?? 'declare-current-v1',
    ontology_kind: overrides.ontology_kind ?? 'skill_area',
    action: 'declare',
    ontology_version: overrides.ontology_version ?? 'current/v1',
    expected_current_declaration_sha256: overrides.expected ?? null,
    rationale: overrides.rationale ?? 'Approve this exact ontology package as current.',
  };
}

function clearInput(
  overrides: {
    declaration_id?: string;
    ontology_kind?: OntologyKind;
    expected?: string | null;
    rationale?: string;
  } = {},
): CreateOntologyCurrentInput {
  return {
    declaration_id: overrides.declaration_id ?? 'clear-current-v1',
    ontology_kind: overrides.ontology_kind ?? 'skill_area',
    action: 'clear',
    expected_current_declaration_sha256: overrides.expected ?? null,
    rationale: overrides.rationale ?? 'Remove the explicit current ontology declaration.',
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

async function getPackage(
  app: TestApp['app'],
  ontologyVersion: string,
): Promise<RegistryOntologyPackageDetails> {
  const response = await app.request(`/v1/ontology-packages/${encodeURIComponent(ontologyVersion)}`);
  expect(response.status).toBe(200);
  return (await response.json()) as RegistryOntologyPackageDetails;
}

async function postCurrent(app: TestApp['app'], token: string, input: unknown) {
  return await app.request('/v1/ontology-current', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify(input),
  });
}

async function getCurrent(app: TestApp['app']): Promise<CurrentResponse> {
  const response = await app.request('/v1/ontology-current');
  expect(response.status).toBe(200);
  return (await response.json()) as CurrentResponse;
}

async function parseCreateCurrent(
  response: Response,
  expectedStatus: 200 | 201,
): Promise<CreateCurrentResponse> {
  expect(response.status).toBe(expectedStatus);
  const body = (await response.json()) as CreateCurrentResponse;
  expect(body.created).toBe(expectedStatus === 201);
  expect(body.ontology_current.map((item) => item.ontology_kind)).toEqual([
    'registry_shape',
    'skill_area',
  ]);
  return body;
}

function statusFor(body: CurrentResponse, kind: OntologyKind) {
  const status = body.ontology_current.find((item) => item.ontology_kind === kind);
  expect(status).toBeDefined();
  return status!;
}

function targetFor(pkg: RegistryOntologyPackageDetails): OntologyCurrentTarget {
  return {
    artifact_urn: pkg.artifact_urn,
    sha256: pkg.sha256,
    ontology_version: pkg.ontology_version,
    ontology_kind: pkg.ontology_kind,
    ontology_format: pkg.ontology_format,
    canonical_rdf_sha256: pkg.canonical_rdf_sha256,
  };
}

async function artifactText(app: TestApp['app'], contentSha256: string) {
  const response = await app.request(`/v1/artifacts/${contentSha256}`);
  expect(response.status).toBe(200);
  expect(response.headers.get('x-artifact-digest-verified')).toBe('true');
  const text = await response.text();
  expect(sha256Hex(text)).toBe(contentSha256);
  return text;
}

function expectDeclarationShape(declaration: OntologyCurrentDeclaration) {
  expect(Object.keys(declaration).sort()).toEqual(DECLARATION_FIELDS);
  expect(declaration.declaration_sha256).toMatch(/^[0-9a-f]{64}$/);
  expect(declaration.declaration_urn).toMatch(/^urn:sg:ontology-current-declaration:/);
  expect(declaration.generation).toBeGreaterThan(0);
  expect(Number.isFinite(Date.parse(declaration.declared_at))).toBe(true);
}

async function expectCurrentHead(
  deps: TestDependencies,
  declaration: Pick<
    OntologyCurrentDeclaration,
    | 'ontology_kind'
    | 'generation'
    | 'declaration_urn'
    | 'declaration_sha256'
    | 'declared_by'
    | 'declared_by_type'
  >,
) {
  const heads = await deps.graph.listNodesByType('ONTOLOGY_CURRENT');
  expect(heads).toHaveLength(1);
  expect(heads[0]).toMatchObject({
    urn: currentHeadUrn(declaration.ontology_kind),
    entity_type: 'ONTOLOGY_CURRENT',
    properties: {
      ontology_kind: declaration.ontology_kind,
      revision: declaration.generation,
      current_declaration_urn: declaration.declaration_urn,
      current_declaration_sha256: declaration.declaration_sha256,
      updated_by: declaration.declared_by,
      updated_by_type: declaration.declared_by_type,
    },
  });
  expect((await deps.graph.getNode(currentHeadUrn(declaration.ontology_kind)))?.properties)
    .toEqual(heads[0]?.properties);
}

async function expectTargetEdge(
  deps: TestDependencies,
  declaration: OntologyCurrentDeclaration,
) {
  const expected = declaration.ontology_package
    ? [{
        from_urn: declaration.declaration_urn,
        to_urn: declaration.ontology_package.artifact_urn,
        predicate: DECLARES_CURRENT,
        properties: {},
      }]
    : [];
  expect(await deps.graph.listEdgesFrom(declaration.declaration_urn, DECLARES_CURRENT)).toEqual(expected);
  expect(await deps.graph.listEdgesFrom(declaration.declaration_urn)).toEqual(expected);
}

async function expectEvidence(
  app: TestApp['app'],
  declaration: OntologyCurrentDeclaration,
) {
  const text = await artifactText(app, declaration.declaration_sha256);
  const envelope = JSON.parse(text) as Record<string, unknown>;
  expect(envelope).toMatchObject({
    declaration_id: declaration.declaration_id,
    ontology_kind: declaration.ontology_kind,
    action: declaration.action,
    declared_by: declaration.declared_by,
    declared_by_type: declaration.declared_by_type,
    declared_at: declaration.declared_at,
    rationale: declaration.rationale,
    previous_declaration_sha256: declaration.previous_declaration_sha256,
    ontology_package: declaration.ontology_package,
  });
  return text;
}

async function packageClaims(deps: TestDependencies, ontologyVersion: string) {
  const nodes = await deps.graph.listNodesByType(ONTOLOGY_PACKAGE_VERSION);
  return nodes.filter((node) => node.properties['ontology_version'] === ontologyVersion);
}

async function capturePackageState(
  app: TestApp['app'],
  deps: TestDependencies,
  packages: RegistryOntologyPackageDetails[],
) {
  return await Promise.all(packages.map(async (pkg) => ({
    details: await getPackage(app, pkg.ontology_version),
    artifact_node: await deps.graph.getNode(pkg.artifact_urn),
    claims: await packageClaims(deps, pkg.ontology_version),
    envelope: await artifactText(app, pkg.sha256),
    canonical: await artifactText(app, pkg.canonical_rdf_sha256),
  })));
}

async function captureCurrentState(deps: TestDependencies) {
  const heads = await deps.graph.listNodesByType('ONTOLOGY_CURRENT');
  const declarations = await deps.graph.listNodesByType('ONTOLOGY_CURRENT_DECLARATION');
  const edges = (
    await Promise.all(declarations.map((node) => deps.graph.listEdgesFrom(node.urn)))
  ).flat();
  const byUrn = (left: GraphNode, right: GraphNode) => left.urn.localeCompare(right.urn);
  const byEndpoints = (left: GraphEdge, right: GraphEdge) =>
    `${left.from_urn}\u0000${left.predicate}\u0000${left.to_urn}`
      .localeCompare(`${right.from_urn}\u0000${right.predicate}\u0000${right.to_urn}`);
  return {
    heads: [...heads].sort(byUrn),
    declarations: [...declarations].sort(byUrn),
    edges: [...edges].sort(byEndpoints),
  };
}

async function withCasPutCounter(deps: TestDependencies, operation: () => Promise<void>) {
  const originalPut = deps.registryCas.put;
  let putCalls = 0;
  try {
    deps.registryCas.put = async (input) => {
      putCalls += 1;
      return await originalPut.call(deps.registryCas, input);
    };
    await operation();
    return putCalls;
  } finally {
    deps.registryCas.put = originalPut;
  }
}

async function synchronizeDeclarationAllocations<T>(
  deps: TestDependencies,
  declarationIds: readonly string[],
  operation: () => Promise<T>,
): Promise<T> {
  const originalInsert = deps.graph.insertNodeIfAbsent;
  let arrivals = 0;
  let release!: () => void;
  const bothArrived = new Promise<void>((resolve) => { release = resolve; });
  const timeout = setTimeout(release, 3_000);
  try {
    deps.graph.insertNodeIfAbsent = async (node) => {
      if (
        node.entity_type === 'ONTOLOGY_CURRENT_DECLARATION' &&
        declarationIds.includes(String(node.properties['declaration_id']))
      ) {
        arrivals += 1;
        if (arrivals === declarationIds.length) release();
        await bothArrived;
      }
      return await originalInsert.call(deps.graph, node);
    };
    const result = await operation();
    expect(arrivals).toBe(declarationIds.length);
    return result;
  } finally {
    clearTimeout(timeout);
    release();
    deps.graph.insertNodeIfAbsent = originalInsert;
  }
}

async function expectOnlyLineage(deps: TestDependencies, expected: Array<[string, string]>) {
  const artifacts = await deps.graph.listNodesByType('ARTIFACT');
  const packageNodes = artifacts.filter(
    (node) => node.properties['governance_role'] === 'ontology_package',
  );
  const actual = (
    await Promise.all(packageNodes.map((node) => deps.graph.listEdgesFrom(node.urn, LINEAGE_EDGE)))
  ).flat().map((edge): [string, string] => [edge.from_urn, edge.to_urn]);
  const serialize = (pairs: Array<[string, string]>) => pairs.map((pair) => pair.join(' -> ')).sort();
  expect(serialize(actual)).toEqual(serialize(expected));
}

async function validatePinnedSkill(
  app: TestApp['app'],
  token: string,
  skillKey: string,
  ontologyVersion: string,
  claim: string,
) {
  const draft = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      author: 'validation-fixture',
      artifact: { content: `# ${skillKey}\n`, original_path: `skills/${skillKey.replaceAll(':', '-')}.md` },
      capability_claims: [claim],
      governance: { ontology_version: ontologyVersion },
    }),
  });
  expect(draft.status).toBe(200);
  const validate = await app.request(
    `/v1/skills/${encodeURIComponent(skillKey)}/versions/1/validate`,
    { method: 'POST', headers: authHeaders(token), body: JSON.stringify({ author: 'validation-fixture' }) },
  );
  expect(validate.status).toBe(200);
  const body = (await validate.json()) as {
    result: { skill_version: { properties: { lifecycle_status: string; validation_failures?: string[] } } };
  };
  expect(body.result.skill_version.properties.lifecycle_status).toBe('validated');
  expect(body.result.skill_version.properties.validation_failures ?? []).toEqual([]);
}

describe('current ontology declarations over HTTP', () => {
  it('serves legacy undeclared state anonymously and requires an ontology writer for POST', async () => {
    const { app, deps } = await buildTestApp();
    const body = await getCurrent(app);
    expect(body).toEqual({
      ontology_current: ['registry_shape', 'skill_area'].map((ontology_kind) => ({
        ontology_kind,
        status: 'undeclared',
        current_declaration: null,
        current_ontology: null,
        history: [],
      })),
    });
    expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT')).toEqual([]);
    expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT_DECLARATION')).toEqual([]);

    const unauthenticated = await app.request('/v1/ontology-current', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(declareInput()),
    });
    expect(unauthenticated.status).toBe(401);
    await expect(unauthenticated.json()).resolves.toMatchObject({ error: { code: 'AUTH_UNAUTHENTICATED' } });

    const readOnly = await deps.apiKeys.create({ owner_label: 'Reader', scopes: ['read'] });
    const insufficientScope = await postCurrent(app, readOnly.token, declareInput());
    expect(insufficientScope.status).toBe(403);
    await expect(insufficientScope.json()).resolves.toMatchObject({ error: { code: 'INSUFFICIENT_SCOPE' } });

    const skillWriter = await deps.apiKeys.create({ owner_label: 'Skill Writer', scopes: ['skills:write'] });
    expect((await postCurrent(app, skillWriter.token, declareInput())).status).toBe(403);
    expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT')).toEqual([]);
    expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT_DECLARATION')).toEqual([]);
  });

  it('declares a legacy package with immutable evidence, principal-derived actor, and an independent other kind', async () => {
    const { app, token, principal, deps } = await buildTestApp();
    const pkg = await createPackage(app, token, packageInput('current/v1'));
    const registryPkg = await createPackage(
      app,
      token,
      packageInput('registry/v1', { kind: 'registry_shape' }),
    );
    const packagesBefore = await capturePackageState(app, deps, [pkg, registryPkg]);
    const input = declareInput();
    const response = await postCurrent(app, token, {
      ...input,
      author: 'forged-author',
      declared_by: 'forged-author',
      declared_by_type: 'user',
      actor_id: 'forged-actor',
      actor_type: 'user',
    });
    const body = await parseCreateCurrent(response, 201);
    const declaration = body.declaration;
    expectDeclarationShape(declaration);
    expect(declaration).toMatchObject({
      declaration_id: input.declaration_id,
      ontology_kind: 'skill_area',
      action: 'declare',
      generation: 1,
      declared_by: principal.id,
      declared_by_type: 'api_key',
      rationale: input.rationale,
      previous_declaration_sha256: null,
      ontology_package: targetFor(pkg),
    });
    expect(declaration.declared_by).not.toBe('forged-author');
    expect(declaration.declared_by_type).not.toBe('user');

    const skillStatus = statusFor(body, 'skill_area');
    expect(skillStatus).toEqual({
      ontology_kind: 'skill_area',
      status: 'declared',
      current_declaration: declaration,
      current_ontology: targetFor(pkg),
      history: [declaration],
    });
    expect(statusFor(body, 'registry_shape')).toEqual({
      ontology_kind: 'registry_shape',
      status: 'undeclared',
      current_declaration: null,
      current_ontology: null,
      history: [],
    });
    expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT')).toHaveLength(1);
    expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT_DECLARATION')).toHaveLength(1);
    await expectCurrentHead(deps, declaration);
    await expectTargetEdge(deps, declaration);
    await expectEvidence(app, declaration);
    expect(await capturePackageState(app, deps, [pkg, registryPkg])).toEqual(packagesBefore);
    await expectOnlyLineage(deps, []);
  });

  it('makes exact replay idempotent and rejects reused ids and stale expectations without mutation', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('replay/v1'));
    const v2 = await createPackage(app, token, packageInput('replay/v2'));
    const packagesBefore = await capturePackageState(app, deps, [v1, v2]);
    const input = declareInput({ declaration_id: 'replay-id', ontology_version: v1.ontology_version });
    const first = await parseCreateCurrent(await postCurrent(app, token, input), 201);

    const replay = await parseCreateCurrent(await postCurrent(app, token, input), 200);
    expect(replay.declaration).toEqual(first.declaration);
    expect(replay.ontology_current).toEqual(first.ontology_current);
    const declarations = await deps.graph.listNodesByType('ONTOLOGY_CURRENT_DECLARATION');
    expect(declarations).toHaveLength(1);
    expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT')).toHaveLength(1);
    expect(statusFor(await getCurrent(app), 'skill_area').history).toEqual([first.declaration]);

    const otherActor = await deps.apiKeys.create({
      owner_label: 'Different Ontology Writer',
      scopes: ['ontologies:write'],
    });
    const currentBeforeConflicts = await captureCurrentState(deps);
    const conflicts = [
      { ...input, rationale: 'A materially different rationale.' },
      { ...input, ontology_version: v2.ontology_version },
    ];
    let putCalls = 0;
    putCalls = await withCasPutCounter(deps, async () => {
      for (const conflict of conflicts) {
        const response = await postCurrent(app, token, conflict);
        expect(response.status).toBe(409);
        await expect(response.json()).resolves.toMatchObject({ error: { code: 'ONTOLOGY_CURRENT_CONFLICT' } });
      }
      const actorConflict = await postCurrent(app, otherActor.token, input);
      expect(actorConflict.status).toBe(409);
      await expect(actorConflict.json()).resolves.toMatchObject({ error: { code: 'ONTOLOGY_CURRENT_CONFLICT' } });

      const stale = await postCurrent(app, token, declareInput({
        declaration_id: 'stale-new-id',
        ontology_version: v2.ontology_version,
        expected: null,
      }));
      expect(stale.status).toBe(409);
      await expect(stale.json()).resolves.toMatchObject({ error: { code: 'ONTOLOGY_CURRENT_CONFLICT' } });
    });
    expect(putCalls).toBe(0);
    expect(await captureCurrentState(deps)).toEqual(currentBeforeConflicts);
    expect(await capturePackageState(app, deps, [v1, v2])).toEqual(packagesBefore);
    expect(statusFor(await getCurrent(app), 'skill_area')).toEqual(statusFor(first, 'skill_area'));
  });

  it('switches versions through verified previous digests and replays an old declaration without moving the head', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('switch/v1'));
    const v2 = await createPackage(app, token, packageInput('switch/v2', { predecessor: v1.ontology_version }));
    const v1EvidenceBefore = await capturePackageState(app, deps, [v1]);
    const firstInput = declareInput({ declaration_id: 'switch-v1', ontology_version: v1.ontology_version });
    const first = await parseCreateCurrent(await postCurrent(app, token, firstInput), 201);
    const secondInput = declareInput({
      declaration_id: 'switch-v2',
      ontology_version: v2.ontology_version,
      expected: first.declaration.declaration_sha256,
    });
    const second = await parseCreateCurrent(await postCurrent(app, token, secondInput), 201);

    expect(second.declaration.generation).toBe(2);
    expect(second.declaration.previous_declaration_sha256).toBe(first.declaration.declaration_sha256);
    const status = statusFor(second, 'skill_area');
    expect(status.status).toBe('declared');
    expect(status.current_declaration).toEqual(second.declaration);
    expect(status.current_ontology).toEqual(targetFor(v2));
    expect(status.history).toEqual([first.declaration, second.declaration]);
    expect(status.history.map((item) => item.generation)).toEqual([1, 2]);
    expect(status.history.map((item) => item.previous_declaration_sha256)).toEqual([
      null,
      first.declaration.declaration_sha256,
    ]);
    await expectEvidence(app, first.declaration);
    await expectEvidence(app, second.declaration);
    await expectCurrentHead(deps, second.declaration);
    await expectOnlyLineage(deps, [[v2.artifact_urn, v1.artifact_urn]]);
    expect(await capturePackageState(app, deps, [v1])).toEqual(v1EvidenceBefore);

    const oldReplay = await parseCreateCurrent(await postCurrent(app, token, firstInput), 200);
    expect(oldReplay.declaration).toEqual(first.declaration);
    expect(oldReplay.ontology_current).toEqual(second.ontology_current);
    expect(statusFor(oldReplay, 'skill_area').history).toEqual([first.declaration, second.declaration]);
    expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT')).toHaveLength(1);
    expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT_DECLARATION')).toHaveLength(2);
  });

  it('clears explicitly with a generation increment, no target edge, retained history, and idempotent replay', async () => {
    const { app, token, deps } = await buildTestApp();
    const pkg = await createPackage(app, token, packageInput('clear/v1'));
    const declare = declareInput({ declaration_id: 'clear-declare', ontology_version: pkg.ontology_version });
    const first = await parseCreateCurrent(await postCurrent(app, token, declare), 201);
    const before = await captureCurrentState(deps);
    const invalidClear = await postCurrent(app, token, {
      ...clearInput({ declaration_id: 'invalid-clear', expected: first.declaration.declaration_sha256 }),
      ontology_version: pkg.ontology_version,
    });
    expect(invalidClear.status).toBe(400);
    await expect(invalidClear.json()).resolves.toMatchObject({ error: { code: 'VALIDATION_ERROR' } });
    expect(await captureCurrentState(deps)).toEqual(before);

    const input = clearInput({
      declaration_id: 'clear-declaration',
      expected: first.declaration.declaration_sha256,
    });
    const cleared = await parseCreateCurrent(await postCurrent(app, token, input), 201);
    expect(cleared.declaration).toMatchObject({
      generation: 2,
      action: 'clear',
      previous_declaration_sha256: first.declaration.declaration_sha256,
      ontology_package: null,
    });
    const status = statusFor(cleared, 'skill_area');
    expect(status).toEqual({
      ontology_kind: 'skill_area',
      status: 'cleared',
      current_declaration: cleared.declaration,
      current_ontology: null,
      history: [first.declaration, cleared.declaration],
    });
    await expectCurrentHead(deps, cleared.declaration);
    await expectTargetEdge(deps, first.declaration);
    await expectTargetEdge(deps, cleared.declaration);
    await expectEvidence(app, cleared.declaration);
    expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT_DECLARATION')).toHaveLength(2);

    const replay = await parseCreateCurrent(await postCurrent(app, token, input), 200);
    expect(replay.declaration).toEqual(cleared.declaration);
    expect(replay.ontology_current).toEqual(cleared.ontology_current);
    expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT')).toHaveLength(1);
    expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT_DECLARATION')).toHaveLength(2);
    expect(statusFor(await getCurrent(app), 'skill_area').history).toHaveLength(2);
  });

  it('rejects missing packages, wrong kinds, and malformed input without allocating declarations or heads', async () => {
    const { app, token, deps } = await buildTestApp();
    const skillPkg = await createPackage(app, token, packageInput('invalid/skill'));
    const registryPkg = await createPackage(
      app,
      token,
      packageInput('invalid/registry', { kind: 'registry_shape' }),
    );
    const putCalls = await withCasPutCounter(deps, async () => {
      const missing = await postCurrent(app, token, declareInput({
        declaration_id: 'missing-package',
        ontology_version: 'does/not/exist',
      }));
      expect(missing.status).toBe(404);
      await expect(missing.json()).resolves.toMatchObject({ error: { code: 'ONTOLOGY_PACKAGE_NOT_FOUND' } });

      const wrongKind = await postCurrent(app, token, declareInput({
        declaration_id: 'wrong-kind',
        ontology_kind: 'skill_area',
        ontology_version: registryPkg.ontology_version,
      }));
      expect(wrongKind.status).toBe(400);
      await expect(wrongKind.json()).resolves.toMatchObject({ error: { code: 'ONTOLOGY_CURRENT_INVALID' } });

      const valid = declareInput({ declaration_id: 'valid-input', ontology_version: skillPkg.ontology_version });
      const withoutId = { ...valid } as Record<string, unknown>;
      delete withoutId['declaration_id'];
      const malformedPayloads: unknown[] = [
        {},
        withoutId,
        { ...valid, declaration_id: '' },
        { ...valid, declaration_id: 'x'.repeat(201) },
        { ...valid, ontology_kind: 'not-an-ontology-kind' },
        { ...valid, action: 'delete' },
        { ...valid, rationale: '' },
        { ...valid, rationale: 'r'.repeat(2_001) },
        { ...valid, expected_current_declaration_sha256: 'f'.repeat(63) },
        { ...valid, expected_current_declaration_sha256: 'G'.repeat(64) },
        { ...valid, expected_current_declaration_sha256: 42 },
        { ...valid, ontology_version: '' },
        { ...valid, ontology_version: 'x'.repeat(201) },
        { ...valid, action: 'declare', ontology_version: undefined },
        { ...valid, action: 'clear' },
      ];
      for (const payload of malformedPayloads) {
        const response = await postCurrent(app, token, payload);
        expect(response.status).toBe(400);
        await expect(response.json()).resolves.toMatchObject({ error: { code: 'VALIDATION_ERROR' } });
      }

      const malformedJson = await app.request('/v1/ontology-current', {
        method: 'POST',
        headers: authHeaders(token),
        body: '{',
      });
      expect(malformedJson.status).toBe(400);
      await expect(malformedJson.json()).resolves.toMatchObject({ error: { code: 'VALIDATION_ERROR' } });
    });
    expect(putCalls).toBe(0);
    expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT')).toEqual([]);
    expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT_DECLARATION')).toEqual([]);
    expect(statusFor(await getCurrent(app), 'skill_area').status).toBe('undeclared');
    expect(statusFor(await getCurrent(app), 'registry_shape').status).toBe('undeclared');
    await expectOnlyLineage(deps, []);
  });

  it('accepts exactly one of two concurrent different declarations from the same expected head', async () => {
    const { app, token, deps } = await buildTestApp();
    const pkg = await createPackage(app, token, packageInput('concurrent/v1'));
    const leftInput = declareInput({ declaration_id: 'race-left', ontology_version: pkg.ontology_version });
    const rightInput = declareInput({ declaration_id: 'race-right', ontology_version: pkg.ontology_version });

    const responses = await synchronizeDeclarationAllocations(
      deps,
      [leftInput.declaration_id, rightInput.declaration_id],
      async () => await Promise.all([
        postCurrent(app, token, leftInput),
        postCurrent(app, token, rightInput),
      ]),
    );
    expect(responses.map((response) => response.status).sort((left, right) => left - right)).toEqual([201, 409]);
    const winner = await parseCreateCurrent(
      responses.find((response) => response.status === 201)!,
      201,
    );
    const losingResponse = responses.find((response) => response.status === 409)!;
    await expect(losingResponse.json()).resolves.toMatchObject({ error: { code: 'ONTOLOGY_CURRENT_CONFLICT' } });
    const loserId = winner.declaration.declaration_id === leftInput.declaration_id
      ? rightInput.declaration_id
      : leftInput.declaration_id;

    const status = statusFor(await getCurrent(app), 'skill_area');
    expect(status.status).toBe('declared');
    expect(status.current_declaration).toEqual(winner.declaration);
    expect(status.history).toEqual([winner.declaration]);
    expect(status.history.map((item) => item.declaration_id)).not.toContain(loserId);
    expect(status.history.map((item) => item.generation)).toEqual([1]);
    expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT')).toHaveLength(1);
    expect((await deps.graph.getNode(currentHeadUrn('skill_area')))?.properties['revision']).toBe(1);
    await expectCurrentHead(deps, winner.declaration);
    await expectTargetEdge(deps, winner.declaration);
    await expectEvidence(app, winner.declaration);
  });

  it('makes concurrent exact declaration retries both successful with one accepted declaration and head', async () => {
    const { app, token, deps } = await buildTestApp();
    const pkg = await createPackage(app, token, packageInput('concurrent-replay/v1'));
    const input = declareInput({ declaration_id: 'same-id', ontology_version: pkg.ontology_version });

    const responses = await synchronizeDeclarationAllocations(
      deps,
      [input.declaration_id],
      async () => await Promise.all([
        postCurrent(app, token, input),
        postCurrent(app, token, input),
      ]),
    );
    expect(responses.map((response) => response.status).sort((left, right) => left - right)).toEqual([200, 201]);
    const created = await parseCreateCurrent(responses.find((response) => response.status === 201)!, 201);
    const replay = await parseCreateCurrent(responses.find((response) => response.status === 200)!, 200);
    expect(replay.declaration).toEqual(created.declaration);
    expect(replay.ontology_current).toEqual(created.ontology_current);
    expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT')).toHaveLength(1);
    expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT_DECLARATION')).toHaveLength(1);
    expect(statusFor(await getCurrent(app), 'skill_area').history).toEqual([created.declaration]);
    await expectCurrentHead(deps, created.declaration);
    await expectTargetEdge(deps, created.declaration);
    await expectEvidence(app, created.declaration);
  });

  it.each(['same-id retry', 'different declaration id'] as const)(
    'does not wedge the current head after a pre-CAS crash (%s)',
    async (recovery) => {
      const { app, token, deps } = await buildTestApp();
      const seedPkg = await createPackage(app, token, packageInput('crash-cas/v1'));
      const seedInput = declareInput({ declaration_id: 'cas-seed', ontology_version: seedPkg.ontology_version });
      const seed = await parseCreateCurrent(await postCurrent(app, token, seedInput), 201);
      const crashedInput = declareInput({
        declaration_id: 'cas-crashed',
        ontology_version: seedPkg.ontology_version,
        expected: seed.declaration.declaration_sha256,
      });
      const before = await captureCurrentState(deps);
      const originalPut = deps.registryCas.put;
      let injected = false;
      try {
        deps.registryCas.put = async (input) => {
          if (!injected && input.original_path?.startsWith('ontology-current/')) {
            injected = true;
            throw new Error('injected declaration CAS failure');
          }
          return await originalPut.call(deps.registryCas, input);
        };
        const failed = await postCurrent(app, token, crashedInput);
        expect(injected).toBe(true);
        expect(failed.status).toBe(500);
        await expect(failed.json()).resolves.toMatchObject({ error: { code: 'INTERNAL_ERROR' } });
      } finally {
        deps.registryCas.put = originalPut;
      }

      const afterCrash = await captureCurrentState(deps);
      expect(afterCrash.heads).toEqual(before.heads);
      expect(afterCrash.edges).toEqual(before.edges);
      expect(statusFor(await getCurrent(app), 'skill_area').history).toEqual([seed.declaration]);
      const pending = (await deps.graph.listNodesByType('ONTOLOGY_CURRENT_DECLARATION'))
        .find((node) => node.properties['declaration_id'] === crashedInput.declaration_id);
      expect(pending).toMatchObject({ properties: { revision: 2 } });
      expect(pending?.properties).not.toHaveProperty('artifact_urn');
      expect(pending?.properties).not.toHaveProperty('sha256');

      if (recovery === 'same-id retry') {
        const response = await postCurrent(app, token, crashedInput);
        expect([200, 201]).toContain(response.status);
        const repaired = (await response.json()) as CreateCurrentResponse;
        expect(repaired.created).toBe(response.status === 201);
        expect(repaired.declaration.declaration_id).toBe(crashedInput.declaration_id);
        const status = statusFor(repaired, 'skill_area');
        expect(status.history).toEqual([seed.declaration, repaired.declaration]);
        expect(status.current_declaration).toEqual(repaired.declaration);
        expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT_DECLARATION')).toHaveLength(2);
        await expectCurrentHead(deps, repaired.declaration);
        await expectEvidence(app, repaired.declaration);
      } else {
        const replacementInput = declareInput({
          declaration_id: 'cas-replacement',
          ontology_version: seedPkg.ontology_version,
          expected: seed.declaration.declaration_sha256,
        });
        const replacement = await parseCreateCurrent(
          await postCurrent(app, token, replacementInput),
          201,
        );
        const status = statusFor(replacement, 'skill_area');
        expect(status.history).toEqual([seed.declaration, replacement.declaration]);
        expect(status.history.map((item) => item.declaration_id)).not.toContain(crashedInput.declaration_id);
        const staleOriginal = await postCurrent(app, token, crashedInput);
        expect(staleOriginal.status).toBe(409);
        await expect(staleOriginal.json()).resolves.toMatchObject({ error: { code: 'ONTOLOGY_CURRENT_CONFLICT' } });
        expect(statusFor(await getCurrent(app), 'skill_area').history).toEqual([
          seed.declaration,
          replacement.declaration,
        ]);
        expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT')).toHaveLength(1);
        await expectCurrentHead(deps, replacement.declaration);
      }
    },
  );

  it.each(['same-id retry', 'different declaration id'] as const)(
    'recovers after materialization but before head acceptance at most once (%s)',
    async (recovery) => {
      const { app, token, deps } = await buildTestApp();
      const seedPkg = await createPackage(app, token, packageInput('crash-head/v1'));
      const seed = await parseCreateCurrent(await postCurrent(app, token, declareInput({
        declaration_id: 'head-seed',
        ontology_version: seedPkg.ontology_version,
      })), 201);
      const crashedInput = declareInput({
        declaration_id: 'head-crashed',
        ontology_version: seedPkg.ontology_version,
        expected: seed.declaration.declaration_sha256,
      });
      const before = await captureCurrentState(deps);
      const originalUpdate = deps.graph.updateNodeIfRevision;
      let injected = false;
      try {
        deps.graph.updateNodeIfRevision = async (node, expectedRevision) => {
          if (!injected && node.urn === currentHeadUrn('skill_area')) {
            injected = true;
            throw new Error('injected current head acceptance failure');
          }
          return await originalUpdate.call(deps.graph, node, expectedRevision);
        };
        const failed = await postCurrent(app, token, crashedInput);
        expect(injected).toBe(true);
        expect(failed.status).toBe(500);
        await expect(failed.json()).resolves.toMatchObject({ error: { code: 'INTERNAL_ERROR' } });
      } finally {
        deps.graph.updateNodeIfRevision = originalUpdate;
      }

      expect(await captureCurrentState(deps)).not.toEqual(before);
      expect(statusFor(await getCurrent(app), 'skill_area').history).toEqual([seed.declaration]);
      await expectCurrentHead(deps, seed.declaration);
      const materialized = (await deps.graph.listNodesByType('ONTOLOGY_CURRENT_DECLARATION'))
        .find((node) => node.properties['declaration_id'] === crashedInput.declaration_id);
      expect(materialized?.properties['sha256']).toMatch(/^[0-9a-f]{64}$/);
      expect((await deps.graph.getNode(currentHeadUrn('skill_area')))?.properties['revision']).toBe(1);

      if (recovery === 'same-id retry') {
        const response = await postCurrent(app, token, crashedInput);
        expect([200, 201]).toContain(response.status);
        const repaired = (await response.json()) as CreateCurrentResponse;
        expect(repaired.created).toBe(response.status === 201);
        const status = statusFor(repaired, 'skill_area');
        expect(status.history).toEqual([seed.declaration, repaired.declaration]);
        expect(status.current_declaration).toEqual(repaired.declaration);
        expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT_DECLARATION')).toHaveLength(2);
        await expectCurrentHead(deps, repaired.declaration);
        await expectEvidence(app, repaired.declaration);
      } else {
        const replacementInput = declareInput({
          declaration_id: 'head-replacement',
          ontology_version: seedPkg.ontology_version,
          expected: seed.declaration.declaration_sha256,
        });
        const replacement = await parseCreateCurrent(
          await postCurrent(app, token, replacementInput),
          201,
        );
        const status = statusFor(replacement, 'skill_area');
        expect(status.history).toEqual([seed.declaration, replacement.declaration]);
        expect(status.history.map((item) => item.declaration_id)).not.toContain(crashedInput.declaration_id);
        const staleOriginal = await postCurrent(app, token, crashedInput);
        expect(staleOriginal.status).toBe(409);
        await expect(staleOriginal.json()).resolves.toMatchObject({ error: { code: 'ONTOLOGY_CURRENT_CONFLICT' } });
        expect(statusFor(await getCurrent(app), 'skill_area').history).toEqual([
          seed.declaration,
          replacement.declaration,
        ]);
        expect(await deps.graph.listNodesByType('ONTOLOGY_CURRENT')).toHaveLength(1);
        await expectCurrentHead(deps, replacement.declaration);
      }
    },
  );

  it.each(['declaration CAS', 'current head'] as const)(
    'fails closed without mutation when %s is corrupt',
    async (corruption) => {
      const { app, token, deps, root } = await buildTestApp();
      const pkg = await createPackage(app, token, packageInput(`corrupt/${corruption.replace(' ', '-')}/v1`));
      const input = declareInput({
        declaration_id: 'corrupt-current',
        ontology_version: pkg.ontology_version,
      });
      const first = await parseCreateCurrent(await postCurrent(app, token, input), 201);
      const savedHead = await deps.graph.getNode(currentHeadUrn('skill_area'));
      expect(savedHead).not.toBeNull();
      const validState = await captureCurrentState(deps);
      const objectPath = join(root, 'objects', first.declaration.declaration_sha256.slice(0, 2), first.declaration.declaration_sha256);
      const originalBytes = await readFile(objectPath);
      try {
        if (corruption === 'declaration CAS') {
          await writeFile(objectPath, '{"corrupt":true}');
        } else {
          await deps.graph.upsertNode({
            ...savedHead!,
            properties: { ...savedHead!.properties, revision: 'not-a-revision' },
          });
        }
        const corruptState = await captureCurrentState(deps);
        const status = statusFor(await getCurrent(app), 'skill_area');
        expect(status).toMatchObject({
          ontology_kind: 'skill_area',
          status: 'invalid',
          current_declaration: null,
          current_ontology: null,
          history: [],
        });
        expect(status.reason).toEqual(expect.any(String));
        expect(status.reason).not.toBe('');
        expect(statusFor(await getCurrent(app), 'registry_shape').status).toBe('undeclared');

        const putCalls = await withCasPutCounter(deps, async () => {
          const conflict = await postCurrent(app, token, input);
          expect(conflict.status).toBe(409);
          await expect(conflict.json()).resolves.toMatchObject({ error: { code: 'ONTOLOGY_CURRENT_CONFLICT' } });
        });
        expect(putCalls).toBe(0);
        expect(await captureCurrentState(deps)).toEqual(corruptState);
        if (corruption === 'declaration CAS') {
          expect(await readFile(objectPath, 'utf8')).toBe('{"corrupt":true}');
        }
      } finally {
        if (corruption === 'declaration CAS') {
          await writeFile(objectPath, originalBytes);
        } else {
          await deps.graph.upsertNode(savedHead!);
        }
      }

      expect(statusFor(await getCurrent(app), 'skill_area').status).toBe('declared');
      expect(await captureCurrentState(deps)).toEqual(validState);
    },
  );

  it('persists declarations, evidence, replay identity, and clear through JSON-file graph and filesystem CAS reloads', async () => {
    const root = await mkdtemp(join(tmpdir(), 'signet-ontology-current-json-'));
    cleanupTasks.push(() => rm(root, { recursive: true, force: true }));
    const environment = () => testEnvironment(root, {
      DATABASE_URL: join(root, 'auth.db'),
      REGISTRY_GRAPH_BACKEND: 'json_file',
      REGISTRY_GRAPH_STATE_FILE: join(root, 'graph', 'state.json'),
    });
    const instances: Array<ReturnType<typeof buildAppDependencies>> = [];
    cleanupTasks.push(async () => {
      for (const deps of instances.reverse()) {
        await deps.db.close().catch(() => undefined);
      }
    });
    const firstDeps = buildAppDependencies(environment());
    instances.push(firstDeps);
    await firstDeps.ready();
    const firstApp = buildApp(firstDeps);
    const actor = await firstDeps.apiKeys.create({
      owner_label: 'Persistent Ontology Writer',
      scopes: ['ontologies:write'],
    });
    const pkg = await createPackage(firstApp, actor.token, packageInput('persistent/v1'));
    const input = declareInput({ declaration_id: 'persistent-declare', ontology_version: pkg.ontology_version });
    const first = await parseCreateCurrent(await postCurrent(firstApp, actor.token, input), 201);
    const evidence = await expectEvidence(firstApp, first.declaration);
    await firstDeps.db.close();

    const secondDeps = buildAppDependencies(environment());
    instances.push(secondDeps);
    await secondDeps.ready();
    const secondApp = buildApp(secondDeps);
    const reloaded = await getCurrent(secondApp);
    expect(statusFor(reloaded, 'skill_area')).toEqual(statusFor(first, 'skill_area'));
    expect(await artifactText(secondApp, first.declaration.declaration_sha256)).toBe(evidence);
    const replay = await parseCreateCurrent(await postCurrent(secondApp, actor.token, input), 200);
    expect(replay.declaration).toEqual(first.declaration);
    expect(replay.ontology_current).toEqual(first.ontology_current);
    const clear = clearInput({
      declaration_id: 'persistent-clear',
      expected: first.declaration.declaration_sha256,
    });
    const cleared = await parseCreateCurrent(await postCurrent(secondApp, actor.token, clear), 201);
    expect(statusFor(cleared, 'skill_area').status).toBe('cleared');
    await secondDeps.db.close();

    const thirdDeps = buildAppDependencies(environment());
    instances.push(thirdDeps);
    await thirdDeps.ready();
    const thirdApp = buildApp(thirdDeps);
    const persisted = await getCurrent(thirdApp);
    expect(statusFor(persisted, 'skill_area')).toEqual(statusFor(cleared, 'skill_area'));
    expect(statusFor(persisted, 'skill_area').history).toEqual([first.declaration, cleared.declaration]);
    expect(await artifactText(thirdApp, cleared.declaration.declaration_sha256)).toBe(
      await expectEvidence(thirdApp, cleared.declaration),
    );
    await expectTargetEdge(thirdDeps, cleared.declaration);
    expect(await thirdDeps.graph.listNodesByType('ONTOLOGY_CURRENT')).toHaveLength(1);
    expect(await thirdDeps.graph.listNodesByType('ONTOLOGY_CURRENT_DECLARATION')).toHaveLength(2);
  });

  it('does not infer the latest package or alter package lineage, envelope identity, or pinned validation semantics', async () => {
    const { app, token, deps } = await buildTestApp();
    const v1 = await createPackage(app, token, packageInput('independent/v1', { concept: 'stable' }));
    const first = await parseCreateCurrent(await postCurrent(app, token, declareInput({
      declaration_id: 'independent-v1',
      ontology_version: v1.ontology_version,
    })), 201);

    const v2 = await createPackage(app, token, packageInput('independent/v2', {
      predecessor: v1.ontology_version,
      concept: 'new-concept',
    }));
    expect(statusFor(await getCurrent(app), 'skill_area').current_declaration).toEqual(first.declaration);
    expect(statusFor(await getCurrent(app), 'skill_area').current_ontology).toEqual(targetFor(v1));
    await validatePinnedSkill(app, token, 'skill:independent-before-declaration-change', v1.ontology_version, 'stable');

    const packagesBefore = await capturePackageState(app, deps, [v1, v2]);
    const v2Declaration = await parseCreateCurrent(await postCurrent(app, token, declareInput({
      declaration_id: 'independent-v2',
      ontology_version: v2.ontology_version,
      expected: first.declaration.declaration_sha256,
    })), 201);
    expect(statusFor(v2Declaration, 'skill_area').current_ontology).toEqual(targetFor(v2));
    await validatePinnedSkill(app, token, 'skill:independent-while-v2-current', v1.ontology_version, 'stable');
    expect(await capturePackageState(app, deps, [v1, v2])).toEqual(packagesBefore);

    const cleared = await parseCreateCurrent(await postCurrent(app, token, clearInput({
      declaration_id: 'independent-clear',
      expected: v2Declaration.declaration.declaration_sha256,
    })), 201);
    expect(statusFor(cleared, 'skill_area').status).toBe('cleared');
    expect(statusFor(cleared, 'skill_area').current_ontology).toBeNull();
    await validatePinnedSkill(app, token, 'skill:independent-after-clear', v1.ontology_version, 'stable');
    expect(await capturePackageState(app, deps, [v1, v2])).toEqual(packagesBefore);
    await expectOnlyLineage(deps, [[v2.artifact_urn, v1.artifact_urn]]);
  });
});
