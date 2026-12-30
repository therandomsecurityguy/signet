import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { buildAppDependencies, type AppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import {
  revalidationJobUrn,
  skillVersionUrn,
} from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';

const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) {
    await cleanup();
  }
});

async function buildTestApp(overrides: NodeJS.ProcessEnv = {}) {
  const root = await mkdtemp(join(tmpdir(), 'signet-auto-recertify-'));
  cleanups.push(() => rm(root, { recursive: true, force: true }));
  const env = loadEnv({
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
    REVALIDATION_AUTO_RECERTIFY: 'true',
    ...overrides,
  });
  const deps = buildAppDependencies(env);
  cleanups.push(() => deps.db.close());
  await deps.ready();
  const { token } = await deps.apiKeys.create({
    owner_label: 'Auto Recertify Operator',
    scopes: [
      'policies:write',
      'skills:write',
      'agents:write',
      'revalidation:write',
      'ontologies:write',
    ],
  });
  return { app: buildApp(deps), deps, token, objectsDir: join(root, 'objects'), root };
}

type TestApp = Awaited<ReturnType<typeof buildTestApp>>;
type TestDeps = AppDependencies;

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

const DAY_MS = 24 * 60 * 60 * 1000;
const isoFromNow = (days: number) => new Date(Date.now() + days * DAY_MS).toISOString();
const currentWindowKey = () => new Date().toISOString().slice(0, 10);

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

async function createPolicy(
  app: TestApp['app'],
  token: string,
  policyVersion: string,
  renewal?: Record<string, unknown>,
  extra: Record<string, unknown> = {},
): Promise<void> {
  const response = await postJson(app, token, '/v1/policy-packages', {
    policy_version: policyVersion,
    author: 'policy-author',
    shapes: {
      shapes: [
        { id: `policy/${policyVersion}/skill`, target: { entity_type: 'SKILL_VERSION' } },
        { id: `policy/${policyVersion}/agent`, target: { entity_type: 'AGENT_VERSION' } },
      ],
    },
    ...(renewal !== undefined ? { recertification_renewal: renewal } : {}),
    ...extra,
  });
  expect(response.status, await response.clone().text()).toBe(201);
}

async function certifySkill(
  app: TestApp['app'],
  token: string,
  skillKey: string,
  policyVersion: string,
  options: {
    expiresAt?: string;
    ontologyVersion?: string;
  } = {},
): Promise<string> {
  const slug = skillKey.replace(/[^a-zA-Z0-9]+/g, '-');
  const draft = await postJson(app, token, `/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
    author: 'author',
    artifact: { content: `# ${skillKey}\n`, original_path: `skills/${slug}.md` },
    governance: {
      policy_version: policyVersion,
      ...(options.ontologyVersion ? { ontology_version: options.ontologyVersion } : {}),
    },
  });
  expect(draft.status, await draft.clone().text()).toBe(200);
  const base = `/v1/skills/${encodeURIComponent(skillKey)}/versions/1`;
  for (const action of ['validate', 'publish']) {
    const response = await postJson(app, token, `${base}/${action}`, { author: 'author' });
    expect(response.status, `${action}: ${await response.clone().text()}`).toBe(200);
  }
  const certify = await postJson(app, token, `${base}/certify`, {
    author: 'author',
    governance: {
      ...(options.expiresAt ? { certification_expires_at: options.expiresAt } : {}),
      ...(options.ontologyVersion ? { ontology_version: options.ontologyVersion } : {}),
    },
  });
  expect(certify.status, await certify.clone().text()).toBe(200);
  return skillVersionUrn(skillKey, 1);
}

async function certifyAgent(
  app: TestApp['app'],
  token: string,
  agentKey: string,
  policyVersion: string,
  options: { expiresAt?: string; ontologyVersion?: string } = {},
): Promise<string> {
  const sourcePath = `agents/${agentKey.replace(/[^a-zA-Z0-9]+/g, '-')}.md`;
  const create = await postJson(app, token, '/v1/agents', {
    agent_key: agentKey,
    source_path: sourcePath,
    artifact: { content: `# ${agentKey}\n`, original_path: sourcePath },
  });
  expect(create.status, await create.clone().text()).toBe(201);
  const draft = await postJson(app, token, `/v1/agents/${encodeURIComponent(agentKey)}/drafts`, {
    author: 'author',
    artifact: { content: `# ${agentKey} v2\n`, original_path: sourcePath },
    governance: {
      policy_version: policyVersion,
      ...(options.ontologyVersion ? { ontology_version: options.ontologyVersion } : {}),
    },
  });
  expect(draft.status, await draft.clone().text()).toBe(200);
  const base = `/v1/agents/${encodeURIComponent(agentKey)}/versions/2`;
  for (const action of ['validate', 'publish']) {
    const response = await postJson(app, token, `${base}/${action}`, { author: 'author' });
    expect(response.status, `${action}: ${await response.clone().text()}`).toBe(200);
  }
  const certify = await postJson(app, token, `${base}/certify`, {
    author: 'author',
    governance: {
      ...(options.expiresAt ? { certification_expires_at: options.expiresAt } : {}),
      ...(options.ontologyVersion ? { ontology_version: options.ontologyVersion } : {}),
    },
  });
  expect(certify.status, await certify.clone().text()).toBe(200);
  return `urn:sg:agent-version:${agentKey}@v2`;
}

async function versionProperties(
  deps: TestDeps,
  entityType: 'skill' | 'agent',
  key: string,
  version: number,
): Promise<Record<string, unknown>> {
  const urn =
    entityType === 'skill'
      ? skillVersionUrn(key, version)
      : `urn:sg:agent-version:${key}@v${version}`;
  const node = await deps.graph.getNode(urn);
  expect(node, urn).not.toBeNull();
  return node!.properties;
}

function casPath(objectsDir: string, sha256: string): string {
  return join(objectsDir, sha256.slice(0, 2), sha256);
}

describe('automatic recertification renewal', () => {
  it('validates and surfaces policy recertification_renewal metadata for both formats', async () => {
    const { app, token } = await buildTestApp();
    for (const invalid of [
      { recertification_renewal: 'yes' },
      { recertification_renewal: { auto_renew: 'yes' } },
      { recertification_renewal: { auto_renew: true, unknown_field: 1 } },
      { recertification_renewal: { auto_renew: true, max_certifications_per_run: 0 } },
      { recertification_renewal: { auto_renew: true, max_certifications_per_run: 201 } },
      { recertification_renewal: { auto_renew: true, minimum_days_since_certified: -1 } },
      { recertification_renewal: { auto_renew: true, require_review: 'yes' } },
      { recertification_renewal: { auto_renew: true, allowed_entities: [] } },
      { recertification_renewal: { auto_renew: true, allowed_entities: ['skill', 'skill'] } },
      { recertification_renewal: { auto_renew: true, allowed_entities: ['workspace'] } },
      { recertification_renewal: { auto_renew: true, expiry_window_days: 0 } },
      { recertification_renewal: { auto_renew: true, allow_ontology_drift: 'yes' } },
    ]) {
      const response = await postJson(app, token, '/v1/policy-packages', {
        policy_version: `invalid-renewal/${Math.random().toString(36).slice(2)}`,
        author: 'policy-author',
        shapes: { shapes: [] },
        ...invalid,
      });
      expect(response.status, JSON.stringify(invalid)).toBe(400);
    }

    await createPolicy(app, token, 'renewal-default/v1');
    await createPolicy(app, token, 'renewal-legacy/v1', {
      auto_renew: true,
      max_certifications_per_run: 3,
      minimum_days_since_certified: 7,
      require_review: true,
      allowed_entities: ['skill', 'agent'],
      expiry_window_days: 21,
      allow_ontology_drift: true,
    });
    const turtle = await postJson(app, token, '/v1/policy-packages', {
      policy_version: 'renewal-turtle/v1',
      author: 'policy-author',
      shapes_format: 'shacl-turtle',
      shapes:
        '@prefix sh: <http://www.w3.org/ns/shacl#> .\n<urn:policy:renewal-turtle> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ; sh:property [ sh:path <urn:sg:property:nonexistent> ; sh:minCount 0 ] .',
      recertification_renewal: { auto_renew: false, allowed_entities: ['agent'] },
    });
    expect(turtle.status, await turtle.clone().text()).toBe(201);

    const defaultResponse = await app.request('/v1/policy-packages/renewal-default%2Fv1');
    expect(
      ((await defaultResponse.json()) as { recertification_renewal: unknown })
        .recertification_renewal,
    ).toBeNull();
    const legacyResponse = await app.request('/v1/policy-packages/renewal-legacy%2Fv1');
    expect(
      ((await legacyResponse.json()) as { recertification_renewal: unknown })
        .recertification_renewal,
    ).toEqual({
      auto_renew: true,
      max_certifications_per_run: 3,
      minimum_days_since_certified: 7,
      require_review: true,
      allowed_entities: ['agent', 'skill'],
      expiry_window_days: 21,
      allow_ontology_drift: true,
    });
    const turtleResponse = await app.request('/v1/policy-packages/renewal-turtle%2Fv1');
    expect(
      ((await turtleResponse.json()) as { recertification_renewal: unknown })
        .recertification_renewal,
    ).toEqual({
      auto_renew: false,
      minimum_days_since_certified: 0,
      require_review: false,
      allowed_entities: ['agent'],
      allow_ontology_drift: false,
    });
  });

  it('is disabled by default, fails boot on invalid flags, and rejects scoped namespace callers', async () => {
    expect(() =>
      loadEnv({
        NODE_ENV: 'test',
        DATABASE_URL: ':memory:',
        REVALIDATION_AUTO_RECERTIFY: 'yes',
      }),
    ).toThrow();

    const disabled = await buildTestApp({ REVALIDATION_AUTO_RECERTIFY: 'false' });
    for (const [path, body] of [
      ['/v1/revalidation-jobs/auto-recertify', { author: 'scheduler' }],
      ['/v1/revalidation-jobs/drain-planned-auto-recertify', { author: 'scheduler' }],
    ] as const) {
      const response = await postJson(disabled.app, disabled.token, path, body);
      expect(response.status).toBe(403);
      await expect(response.json()).resolves.toEqual({
        error: {
          code: 'REVALIDATION_AUTO_RECERTIFY_DISABLED',
          message: 'Automatic recertification is disabled in this deployment.',
        },
      });
    }
    expect(await disabled.deps.graph.listNodesByType('REVALIDATION_JOB')).toHaveLength(0);

    const namespaced = await buildTestApp({
      REGISTRY_NAMESPACE_ENFORCEMENT: 'true',
      REGISTRY_NAMESPACES: 'global,team-red,team-blue',
    });
    const { token: redKey } = await namespaced.deps.apiKeys.create({
      owner_label: 'scoped-auto',
      namespace_id: 'team-red',
      scopes: ['revalidation:write'],
    });
    for (const [path, body] of [
      ['/v1/revalidation-jobs/auto-recertify', { author: 'scheduler' }],
      ['/v1/revalidation-jobs/drain-planned-auto-recertify', { author: 'scheduler' }],
    ] as const) {
      const response = await postJson(namespaced.app, redKey, path, body);
      expect(response.status).toBe(403);
      await expect(response.json()).resolves.toMatchObject({
        error: { code: 'REVALIDATION_JOB_NAMESPACE_FORBIDDEN' },
      });
    }
    const globalCreate = await postJson(
      namespaced.app,
      namespaced.token,
      '/v1/revalidation-jobs/auto-recertify',
      { author: 'scheduler' },
    );
    expect(globalCreate.status).toBe(403);
    await expect(globalCreate.json()).resolves.toMatchObject({
      error: { code: 'REVALIDATION_JOB_NAMESPACE_FORBIDDEN' },
    });
  });

  it('creates a deterministic window job, snapshots policies, renews eligible versions idempotently, and records event evidence', async () => {
    const { app, token, deps } = await buildTestApp();
    await createPolicy(app, token, 'auto-basic/v1', {
      auto_renew: true,
      expiry_window_days: 30,
      minimum_days_since_certified: 0,
      require_review: false,
      allowed_entities: ['skill', 'agent'],
    });
    const skillUrn = await certifySkill(app, token, 'skill:auto-basic', 'auto-basic/v1', {
      expiresAt: isoFromNow(10),
    });
    const agentUrn = await certifyAgent(app, token, 'agent:auto-basic', 'auto-basic/v1', {
      expiresAt: isoFromNow(5),
    });
    await certifySkill(app, token, 'skill:auto-not-yet', 'auto-basic/v1', {
      expiresAt: isoFromNow(100),
    });
    const beforeSkill = await versionProperties(deps, 'skill', 'skill:auto-basic', 1);
    const beforeAgent = await versionProperties(deps, 'agent', 'agent:auto-basic', 2);

    const created = await postJson(app, token, '/v1/revalidation-jobs/auto-recertify', {
      author: 'scheduler',
      limit: 25,
    });
    expect(created.status, await created.clone().text()).toBe(201);
    const createdBody = (await created.json()) as {
      created: boolean;
      revalidation_job: { urn: string; properties: Record<string, unknown> };
    };
    expect(createdBody.created).toBe(true);
    expect(createdBody.revalidation_job.urn).toBe(
      revalidationJobUrn(`auto-recertify-${currentWindowKey()}`),
    );
    expect(createdBody.revalidation_job.properties).toMatchObject({
      job_id: `auto-recertify-${currentWindowKey()}`,
      author: 'scheduler',
      status: 'planned',
      mode: 'recertify',
      scope: 'auto_recertify',
      origin: 'auto_recertify',
      window_key: currentWindowKey(),
      limit: 25,
      revision: 1,
    });
    expect(createdBody.revalidation_job.properties['renewal_policy_snapshot_sha256']).toMatch(
      /^[0-9a-f]{64}$/,
    );
    const snapshot = createdBody.revalidation_job.properties['renewal_policies'] as Array<
      Record<string, unknown>
    >;
    expect(snapshot).toHaveLength(1);
    expect(snapshot[0]).toMatchObject({
      policy_version: 'auto-basic/v1',
      auto_renew: true,
      expiry_window_days: 30,
      minimum_days_since_certified: 0,
      require_review: false,
      allowed_entities: ['agent', 'skill'],
      allow_ontology_drift: false,
      require_human_review_gate: false,
    });
    expect(snapshot[0]?.['policy_package_sha256']).toMatch(/^[0-9a-f]{64}$/);

    const replay = await postJson(app, token, '/v1/revalidation-jobs/auto-recertify', {
      author: 'scheduler',
      limit: 10,
    });
    expect(replay.status).toBe(200);
    await expect(replay.json()).resolves.toMatchObject({
      created: false,
      revalidation_job: { urn: createdBody.revalidation_job.urn },
    });

    const drained = await postJson(app, token, '/v1/revalidation-jobs/drain-planned-auto-recertify', {
      author: 'scheduler',
    });
    expect(drained.status, await drained.clone().text()).toBe(200);
    const drainedBody = (await drained.json()) as {
      planned_auto_count: number;
      eligible_count: number;
      attempted_count: number;
      completed_count: number;
      failed_count: number;
      skipped_count: number;
      results: Array<Record<string, unknown>>;
    };
    expect(drainedBody).toMatchObject({
      planned_auto_count: 1,
      eligible_count: 1,
      stale_skipped_count: 0,
      attempted_count: 1,
      completed_count: 1,
      failed_count: 0,
      skipped_count: 0,
      deferred_count: 0,
    });
    expect(drainedBody.results[0]).toMatchObject({
      job_id: `auto-recertify-${currentWindowKey()}`,
      window_key: currentWindowKey(),
      outcome: 'completed',
      candidate_count: 2,
      passed_count: 2,
      failed_count: 0,
      skipped_count: 0,
    });

    const afterSkill = await versionProperties(deps, 'skill', 'skill:auto-basic', 1);
    const afterAgent = await versionProperties(deps, 'agent', 'agent:auto-basic', 2);
    expect(afterSkill['lifecycle_status']).toBe('certified');
    expect(afterSkill['certification_expires_at']).toBeUndefined();
    expect(afterSkill['certified_at']).not.toBe(beforeSkill['certified_at']);
    expect(afterAgent['lifecycle_status']).toBe('certified');
    expect(afterAgent['certification_expires_at']).toBeUndefined();
    expect(afterAgent['certified_at']).not.toBe(beforeAgent['certified_at']);
    const nonEligible = await versionProperties(deps, 'skill', 'skill:auto-not-yet', 1);
    expect(nonEligible['certification_expires_at']).toBeDefined();

    const job = await deps.graph.getNode(revalidationJobUrn(`auto-recertify-${currentWindowKey()}`));
    expect(job?.properties).toMatchObject({
      status: 'completed',
      execution_mode: 'recertify',
      executed_by: expect.stringMatching(/^api_key:/),
      candidate_count: 2,
      passed_count: 2,
      failed_count: 0,
      skipped_count: 0,
    });
    expect(job?.properties['results_artifact_urn']).toMatch(
      /^urn:sg:artifact:sha256:[0-9a-f]{64}$/,
    );

    const eventResponse = await app.request(
      `/v1/events?event_type=recertify&publication_urn=${encodeURIComponent(skillUrn)}&limit=10`,
    );
    expect(eventResponse.status).toBe(200);
    const eventsBody = (await eventResponse.json()) as {
      events: Array<Record<string, unknown>>;
    };
    expect(eventsBody.events.length).toBeGreaterThan(0);
    expect(eventsBody.events[0]).toMatchObject({
      event_type: 'recertify',
      publication_urn: skillUrn,
      policy_version: 'auto-basic/v1',
      job_origin: 'auto_recertify',
      job_id: `auto-recertify-${currentWindowKey()}`,
      job_window_key: currentWindowKey(),
      policy_snapshot_sha256:
        createdBody.revalidation_job.properties['renewal_policy_snapshot_sha256'],
    });
    expect(agentUrn).toBe('urn:sg:agent-version:agent:auto-basic@v2');

    const secondDrain = await postJson(
      app,
      token,
      '/v1/revalidation-jobs/drain-planned-auto-recertify',
      { author: 'scheduler' },
    );
    await expect(secondDrain.json()).resolves.toMatchObject({
      planned_auto_count: 0,
      attempted_count: 0,
      completed_count: 0,
    });
    const again = await postJson(app, token, '/v1/revalidation-jobs/auto-recertify', {
      author: 'scheduler',
    });
    await expect(again.json()).resolves.toMatchObject({
      created: false,
      revalidation_job: { properties: { status: 'completed' } },
    });
    const stillAfter = await versionProperties(deps, 'skill', 'skill:auto-basic', 1);
    expect(stillAfter['certified_at']).toBe(afterSkill['certified_at']);
  });

  it('enforces allowed entities, expiry window, per-policy cap, minimum age, review, and ontology drift rules', async () => {
    const { app, token, deps } = await buildTestApp();
    await createPolicy(app, token, 'auto-caps/v1', {
      auto_renew: true,
      expiry_window_days: 100,
      max_certifications_per_run: 1,
      allowed_entities: ['skill'],
    });
    await createPolicy(app, token, 'auto-agent/v1', {
      auto_renew: true,
      expiry_window_days: 100,
      allowed_entities: ['agent'],
    });
    const lateSkill = await certifySkill(app, token, 'skill:cap-late', 'auto-caps/v1', {
      expiresAt: isoFromNow(20),
    });
    const earlySkill = await certifySkill(app, token, 'skill:cap-early', 'auto-caps/v1', {
      expiresAt: isoFromNow(10),
    });
    const farSkill = await certifySkill(app, token, 'skill:cap-far', 'auto-caps/v1', {
      expiresAt: isoFromNow(200),
    });
    const agent = await certifyAgent(app, token, 'agent:cap', 'auto-agent/v1', {
      expiresAt: isoFromNow(15),
    });
    const created = await postJson(app, token, '/v1/revalidation-jobs/auto-recertify', {
      author: 'scheduler',
    });
    expect(created.status).toBe(201);
    const drain = await postJson(app, token, '/v1/revalidation-jobs/drain-planned-auto-recertify', {
      author: 'scheduler',
    });
    const body = (await drain.json()) as {
      results: Array<{ job_id: string }>;
      completed_count: number;
    };
    expect(body.completed_count).toBe(1);
    const jobNode = await deps.graph.getNode(
      revalidationJobUrn(`auto-recertify-${currentWindowKey()}`),
    );
    expect(jobNode?.properties['candidate_count']).toBe(2);
    const earlyProps = await versionProperties(deps, 'skill', 'skill:cap-early', 1);
    const lateProps = await versionProperties(deps, 'skill', 'skill:cap-late', 1);
    const farProps = await versionProperties(deps, 'skill', 'skill:cap-far', 1);
    const agentProps = await versionProperties(deps, 'agent', 'agent:cap', 2);
    expect(earlyProps['certification_expires_at']).toBeUndefined();
    expect(lateProps['certification_expires_at']).toBeDefined();
    expect(farProps['certification_expires_at']).toBeDefined();
    expect(agentProps['certification_expires_at']).toBeUndefined();
    expect(earlySkill).toBe(skillVersionUrn('skill:cap-early', 1));
    expect(lateSkill).toBe(skillVersionUrn('skill:cap-late', 1));
    expect(farSkill).toBe(skillVersionUrn('skill:cap-far', 1));
    expect(agent).toBe('urn:sg:agent-version:agent:cap@v2');

    const second = await buildTestApp();
    await createPolicy(second.app, second.token, 'auto-strict/v1', {
      auto_renew: true,
      expiry_window_days: 30,
      minimum_days_since_certified: 30,
      require_review: true,
      allowed_entities: ['skill'],
    });
    await createPolicy(second.app, second.token, 'auto-drift-allow/v1', {
      auto_renew: true,
      expiry_window_days: 30,
      minimum_days_since_certified: 0,
      allowed_entities: ['skill'],
      allow_ontology_drift: true,
    });
    await createPolicy(second.app, second.token, 'auto-drift-deny/v1', {
      auto_renew: true,
      expiry_window_days: 30,
      minimum_days_since_certified: 0,
      allowed_entities: ['skill'],
      allow_ontology_drift: false,
    });
    const recent = await certifySkill(
      second.app,
      second.token,
      'skill:strict-recent',
      'auto-strict/v1',
      { expiresAt: isoFromNow(5) },
    );
    const oldUnreviewed = await certifySkill(
      second.app,
      second.token,
      'skill:strict-old-unreviewed',
      'auto-strict/v1',
      { expiresAt: isoFromNow(5) },
    );
    const oldApproved = await certifySkill(
      second.app,
      second.token,
      'skill:strict-old-approved',
      'auto-strict/v1',
      { expiresAt: isoFromNow(5) },
    );
    const fortyDaysAgo = isoFromNow(-40);
    for (const urn of [oldUnreviewed, oldApproved]) {
      const node = await second.deps.graph.getNode(urn);
      await second.deps.graph.upsertNode({
        urn,
        entity_type: 'SKILL_VERSION',
        properties: {
          ...node!.properties,
          certified_at: fortyDaysAgo,
          review_status: urn === oldApproved ? 'approved' : 'unset',
        },
      });
    }
    const onto1 = await postJson(second.app, second.token, '/v1/ontology-packages', {
      ontology_version: 'auto-ontology/v1',
      author: 'author',
      ontology: { kind: 'skill_area', concepts: [{ id: 'alpha' }], disjoint: [] },
    });
    expect(onto1.status).toBe(201);
    const onto2 = await postJson(second.app, second.token, '/v1/ontology-packages', {
      ontology_version: 'auto-ontology/v2',
      author: 'author',
      supersedes_ontology_version: 'auto-ontology/v1',
      ontology: { kind: 'skill_area', concepts: [{ id: 'beta' }], disjoint: [] },
    });
    expect(onto2.status).toBe(201);
    const declared = await postJson(second.app, second.token, '/v1/ontology-current', {
      declaration_id: 'auto-ontology-current',
      ontology_kind: 'skill_area',
      expected_current_declaration_sha256: null,
      rationale: 'Select v2 for drift exclusion.',
      action: 'declare',
      ontology_version: 'auto-ontology/v2',
    });
    expect(declared.status).toBe(201);
    const driftDenied = await certifySkill(
      second.app,
      second.token,
      'skill:drift-denied',
      'auto-drift-deny/v1',
      { expiresAt: isoFromNow(5), ontologyVersion: 'auto-ontology/v1' },
    );
    const driftAllowed = await certifySkill(
      second.app,
      second.token,
      'skill:drift-allowed',
      'auto-drift-allow/v1',
      { expiresAt: isoFromNow(5), ontologyVersion: 'auto-ontology/v1' },
    );
    const created2 = await postJson(second.app, second.token, '/v1/revalidation-jobs/auto-recertify', {
      author: 'scheduler',
    });
    expect(created2.status).toBe(201);
    const drain2 = await postJson(
      second.app,
      second.token,
      '/v1/revalidation-jobs/drain-planned-auto-recertify',
      { author: 'scheduler' },
    );
    const body2 = (await drain2.json()) as Record<string, unknown>;
    expect(body2['completed_count']).toBe(1);
    const finalProps = async (key: string) =>
      await versionProperties(second.deps, 'skill', key, 1);
    expect((await finalProps('skill:strict-recent'))['certification_expires_at']).toBeDefined();
    expect(
      (await finalProps('skill:strict-old-unreviewed'))['certification_expires_at'],
    ).toBeDefined();
    expect(
      (await finalProps('skill:strict-old-approved'))['certification_expires_at'],
    ).toBeUndefined();
    expect((await finalProps('skill:drift-denied'))['certification_expires_at']).toBeDefined();
    expect((await finalProps('skill:drift-allowed'))['certification_expires_at']).toBeUndefined();
    expect(recent).toBe(skillVersionUrn('skill:strict-recent', 1));
    expect(driftDenied).toBe(skillVersionUrn('skill:drift-denied', 1));
    expect(driftAllowed).toBe(skillVersionUrn('skill:drift-allowed', 1));
  });

  it('leaves lifecycle unchanged on validation failures and counts failed candidates', async () => {
    const { app, token, deps } = await buildTestApp();
    await createPolicy(app, token, 'auto-fail/v1', {
      auto_renew: true,
      expiry_window_days: 30,
      allowed_entities: ['skill'],
    });
    const urn = await certifySkill(app, token, 'skill:auto-fail', 'auto-fail/v1', {
      expiresAt: isoFromNow(10),
    });
    const before = await versionProperties(deps, 'skill', 'skill:auto-fail', 1);
    const node = await deps.graph.getNode(urn);
    const { source_path: _dropped, ...withoutSource } = node!.properties;
    await deps.graph.upsertNode({
      urn,
      entity_type: 'SKILL_VERSION',
      properties: withoutSource,
    });
    const created = await postJson(app, token, '/v1/revalidation-jobs/auto-recertify', {
      author: 'scheduler',
    });
    expect(created.status).toBe(201);
    const drain = await postJson(app, token, '/v1/revalidation-jobs/drain-planned-auto-recertify', {
      author: 'scheduler',
    });
    expect(drain.status).toBe(200);
    await expect(drain.json()).resolves.toMatchObject({
      completed_count: 1,
      failed_count: 0,
      results: [
        expect.objectContaining({
          outcome: 'completed',
          candidate_count: 1,
          passed_count: 0,
          failed_count: 1,
          skipped_count: 0,
        }),
      ],
    });
    const after = await versionProperties(deps, 'skill', 'skill:auto-fail', 1);
    expect(after['lifecycle_status']).toBe('certified');
    expect(after['certified_at']).toBe(before['certified_at']);
    expect(after['certification_expires_at']).toBe(before['certification_expires_at']);
    expect(after['revalidation_status']).toBe('failed');
    expect(after['revalidation_failures']).toContain('missing_source_path_evidence');
  });

  it('skips stale window and policy snapshots fail-closed without executing', async () => {
    const { app, token, deps } = await buildTestApp();
    await createPolicy(app, token, 'auto-stale/v1', {
      auto_renew: true,
      expiry_window_days: 30,
      allowed_entities: ['skill'],
    });
    const urn = await certifySkill(app, token, 'skill:auto-stale', 'auto-stale/v1', {
      expiresAt: isoFromNow(10),
    });
    const before = await versionProperties(deps, 'skill', 'skill:auto-stale', 1);

    const oldJob = await deps.registryCore.createAutoRecertifyJob({
      author: 'scheduler',
      window_key: '2020-01-01',
    });
    expect(oldJob.created).toBe(true);

    const currentJob = await deps.registryCore.createAutoRecertifyJob({ author: 'scheduler' });
    expect(currentJob.created).toBe(true);

    const currentUrn = currentJob.value.urn;
    const currentNode = await deps.graph.getNode(currentUrn);
    await deps.graph.upsertNode({
      urn: currentUrn,
      entity_type: 'REVALIDATION_JOB',
      properties: {
        ...currentNode!.properties,
        renewal_policy_snapshot_sha256: '0'.repeat(64),
      },
    });
    const drain = await postJson(app, token, '/v1/revalidation-jobs/drain-planned-auto-recertify', {
      author: 'scheduler',
    });
    expect(drain.status).toBe(200);
    await expect(drain.json()).resolves.toMatchObject({
      planned_auto_count: 2,
      eligible_count: 0,
      stale_skipped_count: 2,
      attempted_count: 0,
      completed_count: 0,
      failed_count: 0,
    });
    const afterTampered = await versionProperties(deps, 'skill', 'skill:auto-stale', 1);
    expect(afterTampered['certified_at']).toBe(before['certified_at']);

    const direct = await postJson(
      app,
      token,
      `/v1/revalidation-jobs/${encodeURIComponent(`auto-recertify-${currentWindowKey()}`)}/execute`,
      { author: 'scheduler' },
    );
    expect(direct.status).toBe(409);
    await expect(direct.json()).resolves.toMatchObject({
      error: { code: 'AUTO_RECERTIFY_POLICY_STALE' },
    });
    const released = await deps.graph.getNode(currentUrn);
    expect(released?.properties['status']).toBe('planned');

    const fresh = await buildTestApp();
    await createPolicy(fresh.app, fresh.token, 'auto-unreadable/v1', {
      auto_renew: true,
      expiry_window_days: 30,
      allowed_entities: ['skill'],
    });
    await certifySkill(fresh.app, fresh.token, 'skill:auto-unreadable', 'auto-unreadable/v1', {
      expiresAt: isoFromNow(10),
    });
    const policyResponse = await fresh.app.request('/v1/policy-packages/auto-unreadable%2Fv1');
    const policy = (await policyResponse.json()) as { sha256: string };
    const createdFresh = await postJson(
      fresh.app,
      fresh.token,
      '/v1/revalidation-jobs/auto-recertify',
      { author: 'scheduler' },
    );
    expect(createdFresh.status).toBe(201);
    await rm(casPath(fresh.objectsDir, policy.sha256));
    const staleDrain = await postJson(
      fresh.app,
      fresh.token,
      '/v1/revalidation-jobs/drain-planned-auto-recertify',
      { author: 'scheduler' },
    );
    await expect(staleDrain.json()).resolves.toMatchObject({
      planned_auto_count: 1,
      eligible_count: 0,
      stale_skipped_count: 1,
      attempted_count: 0,
    });
    const freshProps = await versionProperties(fresh.deps, 'skill', 'skill:auto-unreadable', 1);
    expect(freshProps['certification_expires_at']).toBeDefined();
    expect(urn).toBe(skillVersionUrn('skill:auto-stale', 1));
  });

  it('surfaces readiness warnings in the attention inbox when enabled', async () => {
    const { app, token, deps } = await buildTestApp();
    const noPolicy = await app.request('/v1/attention?category=recertification');
    expect(noPolicy.status).toBe(200);
    const noPolicyBody = (await noPolicy.json()) as {
      items: Array<{ reason: string; href: string; severity: string }>;
    };
    expect(noPolicyBody.items).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          reason: 'auto_recertify_misconfigured',
          severity: 'warning',
          href: '/v1/policy-packages',
        }),
      ]),
    );

    await createPolicy(app, token, 'auto-attention/v1', {
      auto_renew: true,
      expiry_window_days: 30,
      allowed_entities: ['skill'],
    });
    await deps.graph.upsertNode({
      urn: revalidationJobUrn('auto-recertify-2026-12-29'),
      entity_type: 'REVALIDATION_JOB',
      properties: {
        job_id: 'auto-recertify-2026-12-29',
        author: 'scheduler',
        created_by: 'scheduler',
        status: 'completed',
        mode: 'recertify',
        scope: 'auto_recertify',
        origin: 'auto_recertify',
        window_key: '2026-12-29',
        limit: 25,
        candidate_count: 25,
        passed_count: 23,
        failed_count: 1,
        skipped_count: 1,
        executed_at: '2026-12-29T04:23:00.000Z',
        revision: 3,
        created_at: '2026-12-29T04:23:00.000Z',
      },
    });
    const withJob = await app.request('/v1/attention?category=recertification');
    const withJobBody = (await withJob.json()) as {
      items: Array<{ reason: string; subject: string; severity: string }>;
    };
    expect(withJobBody.items).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          reason: 'auto_recertify_failures_accumulated',
          subject: 'auto-recertify-2026-12-29',
          severity: 'warning',
        }),
        expect.objectContaining({
          reason: 'auto_recertify_budget_reached',
          subject: 'auto-recertify-2026-12-29',
          severity: 'warning',
        }),
      ]),
    );
    expect(withJobBody.items.some((item) => item.reason === 'auto_recertify_misconfigured')).toBe(
      false,
    );
  });
});
