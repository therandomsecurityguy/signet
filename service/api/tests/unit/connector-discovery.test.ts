import { describe, expect, it } from 'vitest';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';

// Connector declarations + connector-filtered discovery (roadmap worksession
// 43): drafts validate `<source>[:<pattern>]` requirements, versions carry
// them, and `GET /v1/search?connector=` narrows skills by their ACTIVE
// version's declarations across both search modes.
async function buildTestApp() {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Connector Discovery' });
  return { app: buildApp(deps), token };
}

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

type TestApp = { request: (i: string, init?: RequestInit) => Promise<Response> | Response };

async function seedSkill(
  app: TestApp,
  token: string,
  skillKey: string,
  connectorRequirements?: string[],
) {
  const draft = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      author: 'pablo',
      description: 'Connector discovery demo skill.',
      artifact: {
        content: `# ${skillKey}`,
        original_path: `skills/${skillKey.replaceAll(':', '-')}.md`,
      },
      ...(connectorRequirements ? { connector_requirements: connectorRequirements } : {}),
    }),
  });
  expect(draft.status).toBe(200);
  const validate = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/validate`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({ author: 'pablo' }),
  });
  expect(validate.status).toBe(200);
  const publish = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/publish`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({ author: 'pablo' }),
  });
  expect(publish.status).toBe(200);
}

type SearchBody = {
  skills: Array<{ skill_key: string; connector_requirements?: string[] }>;
  agents: Array<{ agent_key: string }>;
};

describe('connector declarations and discovery', () => {
  it('refuses malformed connector requirements at draft time', async () => {
    const { app, token } = await buildTestApp();
    const res = await app.request('/v1/skills/skill:bad-connectors/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        artifact: { content: '# bad', original_path: 'skills/bad.md' },
        connector_requirements: ['kafka:orders-*', 'busted:thing'],
      }),
    });
    expect(res.status).toBe(400);
    await expect(res.json()).resolves.toMatchObject({
      error: { code: 'CONNECTOR_REQUIREMENT_INVALID' },
    });
  });

  it('narrows discovery by declared connectors across keyword and semantic modes', async () => {
    const { app, token } = await buildTestApp();
    await seedSkill(app, token, 'skill:connector-orders', ['snowflake', 'kafka:orders-*']);
    await seedSkill(app, token, 'skill:connector-plain');

    // Unfiltered: both skills match the shared query.
    const all = (await (await app.request('/v1/search?query=connector')).json()) as SearchBody;
    expect(all.skills.map((skill) => skill.skill_key).sort()).toEqual([
      'skill:connector-orders',
      'skill:connector-plain',
    ]);

    // Bare source filter: only the declaring skill, with the declarations
    // surfaced in the result.
    const kafka = (await (
      await app.request('/v1/search?query=connector&connector=kafka')
    ).json()) as SearchBody;
    expect(kafka.skills.map((skill) => skill.skill_key)).toEqual(['skill:connector-orders']);
    expect(kafka.skills[0]?.connector_requirements).toEqual(['kafka:orders-*', 'snowflake']);

    // Glob filter matches the full requirement text.
    const globHit = (await (
      await app.request('/v1/search?query=connector&connector=kafka:orders-%')
    ).json()) as SearchBody;
    expect(globHit.skills.map((skill) => skill.skill_key)).toEqual(['skill:connector-orders']);
    const globMiss = (await (
      await app.request('/v1/search?query=connector&connector=kafka:users-%')
    ).json()) as SearchBody;
    expect(globMiss.skills).toEqual([]);

    // Sources nobody declares filter everything out.
    const pinot = (await (
      await app.request('/v1/search?query=connector&connector=pinot')
    ).json()) as SearchBody;
    expect(pinot.skills).toEqual([]);

    // Semantic mode honors the same filter.
    const semantic = (await (
      await app.request('/v1/search?query=connector&mode=semantic&connector=kafka')
    ).json()) as SearchBody;
    expect(semantic.skills.map((skill) => skill.skill_key)).toEqual(['skill:connector-orders']);
  });
});
