import { describe, expect, it } from 'vitest';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';

async function buildTestApp() {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Certification Scope Writer' });
  return { app: buildApp(deps), token };
}

type TestApp = ReturnType<typeof buildApp>;

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

const SCOPE_GOVERNANCE = {
  certification_scope: 'Read-only revenue reporting for the finance domain',
  certification_environment: 'prod-us-east-1 / Fuseki 5.x / Postgres 16',
  certification_trust_tier: 'gold',
  // Deliberately unsorted with a case-insensitive duplicate: the registry
  // normalizes (trim, dedupe, sort) before recording evidence.
  certification_systems: ['snowflake:REVENUE', 'kafka:orders-*', 'Snowflake:REVENUE', '  athena:finance  '],
};

async function createPublishedSkill(app: TestApp, token: string, skillKey: string) {
  const draft = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      author: 'governance-team',
      artifact: { content: `# ${skillKey}\nScope fixture.\n`, original_path: `skills/${skillKey}.md` },
    }),
  });
  expect([200, 201]).toContain(draft.status);
  for (const action of ['validate', 'publish']) {
    const step = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/${action}`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'governance-team' }),
    });
    expect(step.status).toBe(200);
  }
}

async function createPublishedAgent(app: TestApp, token: string, agentKey: string) {
  const draft = await app.request(`/v1/agents/${encodeURIComponent(agentKey)}/drafts`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      author: 'governance-team',
      artifact: { content: `# ${agentKey}\nScope fixture.\n`, original_path: `agents/${agentKey}.md` },
    }),
  });
  expect([200, 201]).toContain(draft.status);
  for (const action of ['validate', 'publish']) {
    const step = await app.request(`/v1/agents/${encodeURIComponent(agentKey)}/versions/1/${action}`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'governance-team' }),
    });
    expect(step.status).toBe(200);
  }
}

type VersionBody = {
  skill_version?: { properties: Record<string, unknown> };
  agent_version?: { properties: Record<string, unknown> };
  governance_artifacts?: Array<{ role: string; artifact_urn: string; sha256?: string }>;
};

async function certify(
  app: TestApp,
  token: string,
  basePath: string,
  governance: Record<string, unknown>,
) {
  const res = await app.request(`${basePath}/certify`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({ author: 'governance-team', governance }),
  });
  expect(res.status).toBe(200);
  return (await res.json()) as { result: VersionBody };
}

async function evidencePayloads(app: TestApp, body: VersionBody): Promise<Array<Record<string, unknown>>> {
  const evidenceEntries = (body.governance_artifacts ?? []).filter((entry) => entry.role === 'certification_evidence');
  expect(evidenceEntries.length).toBeGreaterThan(0);
  const payloads: Array<Record<string, unknown>> = [];
  for (const evidence of evidenceEntries) {
    const sha = evidence.sha256 ?? evidence.artifact_urn.split(':').pop()!;
    const res = await app.request(`/v1/artifacts/${sha}`);
    expect(res.status).toBe(200);
    const document = (await res.json()) as { payload: Record<string, unknown> };
    payloads.push(document.payload);
  }
  return payloads;
}

async function evidencePayload(app: TestApp, body: VersionBody): Promise<Record<string, unknown>> {
  const payloads = await evidencePayloads(app, body);
  // Edge iteration order is not guaranteed: prefer the renewal evidence when
  // present, otherwise the (single) initial certification evidence.
  return payloads.find((payload) => payload['recertification'] === true) ?? payloads[payloads.length - 1]!;
}

const NORMALIZED_SYSTEMS = ['athena:finance', 'kafka:orders-*', 'snowflake:REVENUE'];

describe('certification scope/environment metadata', () => {
  it('records scope, environment, trust tier, and systems on properties and evidence', async () => {
    const { app, token } = await buildTestApp();
    await createPublishedSkill(app, token, 'skill:cert-scope');
    const basePath = '/v1/skills/skill:cert-scope/versions/1';
    const { result } = await certify(app, token, basePath, SCOPE_GOVERNANCE);

    expect(result.skill_version?.properties).toMatchObject({
      lifecycle_status: 'certified',
      certification_scope: SCOPE_GOVERNANCE.certification_scope,
      certification_environment: SCOPE_GOVERNANCE.certification_environment,
      certification_trust_tier: 'gold',
      certification_systems: NORMALIZED_SYSTEMS,
    });

    const payload = await evidencePayload(app, result);
    expect(payload).toMatchObject({
      certified_by: 'governance-team',
      certification_scope: SCOPE_GOVERNANCE.certification_scope,
      certification_environment: SCOPE_GOVERNANCE.certification_environment,
      certification_trust_tier: 'gold',
      certification_systems: NORMALIZED_SYSTEMS,
    });

    // Read surfaces carry the declarations (version details + active).
    const details = await app.request(basePath);
    await expect(details.json()).resolves.toMatchObject({
      skill_version: { properties: { certification_trust_tier: 'gold' } },
    });
  });

  it('recertification carries the declaration forward and replaces supplied fields', async () => {
    const { app, token } = await buildTestApp();
    await createPublishedSkill(app, token, 'skill:cert-scope-renew');
    const basePath = '/v1/skills/skill:cert-scope-renew/versions/1';
    await certify(app, token, basePath, SCOPE_GOVERNANCE);

    // Renewal without scope metadata keeps the previous declaration.
    const renew = await app.request(`${basePath}/recertify`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'governance-team' }),
    });
    expect(renew.status).toBe(200);
    const renewed = (await renew.json()) as { result: VersionBody };
    expect(renewed.result.skill_version?.properties).toMatchObject({
      certification_scope: SCOPE_GOVERNANCE.certification_scope,
      certification_environment: SCOPE_GOVERNANCE.certification_environment,
      certification_trust_tier: 'gold',
      certification_systems: NORMALIZED_SYSTEMS,
    });
    const renewPayload = await evidencePayload(app, renewed.result);
    expect(renewPayload).toMatchObject({
      recertification: true,
      certification_trust_tier: 'gold',
      certification_systems: NORMALIZED_SYSTEMS,
    });

    // Supplied fields replace; an explicit empty systems list clears.
    const replace = await app.request(`${basePath}/recertify`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'governance-team',
        governance: { certification_trust_tier: 'silver', certification_systems: [] },
      }),
    });
    expect(replace.status).toBe(200);
    const replaced = (await replace.json()) as { result: VersionBody };
    const props = replaced.result.skill_version?.properties ?? {};
    expect(props['certification_trust_tier']).toBe('silver');
    expect(props['certification_systems']).toBeUndefined();
    expect(props['certification_scope']).toBe(SCOPE_GOVERNANCE.certification_scope);
  });

  it('keeps agent parity for certify and recertify scope metadata', async () => {
    const { app, token } = await buildTestApp();
    await createPublishedAgent(app, token, 'agent:cert-scope');
    const basePath = '/v1/agents/agent:cert-scope/versions/1';
    const { result } = await certify(app, token, basePath, SCOPE_GOVERNANCE);
    expect(result.agent_version?.properties).toMatchObject({
      certification_scope: SCOPE_GOVERNANCE.certification_scope,
      certification_trust_tier: 'gold',
      certification_systems: NORMALIZED_SYSTEMS,
    });
    const payload = await evidencePayload(app, result);
    expect(payload).toMatchObject({ certification_trust_tier: 'gold' });

    const renew = await app.request(`${basePath}/recertify`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'governance-team', governance: { certification_environment: 'staging' } }),
    });
    expect(renew.status).toBe(200);
    const renewed = (await renew.json()) as { result: VersionBody };
    expect(renewed.result.agent_version?.properties).toMatchObject({
      certification_environment: 'staging',
      certification_scope: SCOPE_GOVERNANCE.certification_scope,
      certification_systems: NORMALIZED_SYSTEMS,
    });
  });

  it('rejects malformed scope metadata at the contract boundary', async () => {
    const { app, token } = await buildTestApp();
    await createPublishedSkill(app, token, 'skill:cert-scope-invalid');
    const basePath = '/v1/skills/skill:cert-scope-invalid/versions/1';
    const attempt = async (governance: Record<string, unknown>) =>
      await app.request(`${basePath}/certify`, {
        method: 'POST',
        headers: authHeaders(token),
        body: JSON.stringify({ author: 'governance-team', governance }),
      });

    expect((await attempt({ certification_scope: '' })).status).toBe(400);
    expect((await attempt({ certification_systems: ['ok', ''] })).status).toBe(400);
    expect((await attempt({ certification_systems: Array.from({ length: 51 }, (_, i) => `sys-${i}`) })).status).toBe(400);
    expect((await attempt({ certification_trust_tier: 'x'.repeat(101) })).status).toBe(400);
  });
});