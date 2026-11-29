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
  const { token } = await deps.apiKeys.create({ owner_label: 'Task Reader' });
  return { app: buildApp(deps), token };
}

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

type TestApp = { request: (i: string, init?: RequestInit) => Promise<Response> | Response };

// One full lifecycle: draft -> validate -> review (editor) -> publish.
async function seedLifecycle(app: TestApp, token: string, skillKey: string) {
  const draft = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      author: 'pablo',
      description: 'Task lineage demo skill.',
      artifact: { content: `# ${skillKey}`, original_path: `skills/${skillKey.replaceAll(':', '-')}.md` },
    }),
  });
  expect(draft.status).toBe(200);
  const validate = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/validate`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({ author: 'pablo' }),
  });
  expect(validate.status).toBe(200);
  const review = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/review`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({ decision: 'approve', author: 'dana', review_role: 'editor', note: 'looks good' }),
  });
  expect(review.status).toBe(200);
  const publish = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/publish`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({ author: 'pablo' }),
  });
  expect(publish.status).toBe(200);
  const certify = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/certify`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({ author: 'pablo' }),
  });
  expect(certify.status).toBe(200);
}

type TaskRow = {
  urn: string;
  operation: string;
  status: string;
  author: string;
  occurred_at?: string;
  skill_key?: string;
  version?: number;
  target_urn?: string;
  approved_by?: string;
  approved_role?: string;
  agents: Array<{ agent_name?: string; role?: string }>;
  used: Array<{ urn: string; entity_type?: string }>;
};

describe('task lineage surface', () => {
  it('lists lifecycle tasks newest first, with filters and paging', async () => {
    const { app, token } = await buildTestApp();
    await seedLifecycle(app, token, 'skill:tasks-demo');

    const res = await app.request('/v1/tasks');
    expect(res.status).toBe(200);
    const body = (await res.json()) as { tasks: TaskRow[]; total: number };
    expect(body.total).toBe(5);
    expect(body.tasks.map((task) => task.operation).sort()).toEqual([
      'certify',
      'create_draft',
      'publish',
      'review',
      'validate',
    ]);
    // Newest first: occurred_at never increases across the page.
    const times = body.tasks.map((task) => task.occurred_at ?? '');
    expect([...times].sort().reverse()).toEqual(times);
    const publishRow = body.tasks.find((task) => task.operation === 'publish');
    expect(publishRow?.skill_key).toBe('skill:tasks-demo');
    expect(publishRow?.version).toBe(1);
    expect(publishRow?.target_urn).toBe('urn:sg:skill-version:skill:tasks-demo@v1');
    // List rows stay lean: lineage arrays are detail-only.
    expect(publishRow?.agents).toEqual([]);
    expect(publishRow?.used).toEqual([]);

    const filtered = await app.request('/v1/tasks?operation=publish');
    const filteredBody = (await filtered.json()) as { tasks: TaskRow[]; total: number };
    expect(filteredBody.total).toBe(1);
    expect(filteredBody.tasks[0]?.operation).toBe('publish');

    const bySkill = await app.request('/v1/tasks?skill_key=skill:tasks-demo');
    expect(((await bySkill.json()) as { total: number }).total).toBe(5);
    const byOtherSkill = await app.request('/v1/tasks?skill_key=skill:other');
    expect(((await byOtherSkill.json()) as { total: number }).total).toBe(0);

    const paged = await app.request('/v1/tasks?limit=2&offset=2');
    const pagedBody = (await paged.json()) as { tasks: TaskRow[]; total: number };
    expect(pagedBody.total).toBe(5);
    expect(pagedBody.tasks).toHaveLength(2);

    const invalid = await app.request('/v1/tasks?limit=0');
    expect(invalid.status).toBe(400);
  });

  it('serves task detail with actors and used evidence', async () => {
    const { app, token } = await buildTestApp();
    await seedLifecycle(app, token, 'skill:tasks-detail');

    const list = (await (await app.request('/v1/tasks')).json()) as { tasks: TaskRow[] };
    const publishTask = list.tasks.find((task) => task.operation === 'publish');
    expect(publishTask).toBeDefined();

    const detail = await app.request(`/v1/tasks/${encodeURIComponent(publishTask?.urn ?? '')}`);
    expect(detail.status).toBe(200);
    const detailBody = (await detail.json()) as TaskRow;
    expect(detailBody).toMatchObject({
      operation: 'publish',
      status: 'completed',
      author: 'pablo',
      target_urn: 'urn:sg:skill-version:skill:tasks-detail@v1',
    });
    expect(detailBody.agents).toContainEqual(
      expect.objectContaining({ agent_name: 'pablo', role: 'author' }),
    );
    // Publish tasks record the validation report as used evidence.
    expect(detailBody.used.length).toBeGreaterThanOrEqual(1);

    const reviewTask = list.tasks.find((task) => task.operation === 'review');
    const reviewDetail = (await (
      await app.request(`/v1/tasks/${encodeURIComponent(reviewTask?.urn ?? '')}`)
    ).json()) as TaskRow;
    expect(reviewDetail).toMatchObject({ author: 'dana', approved_role: 'editor' });

    const certifyTask = list.tasks.find((task) => task.operation === 'certify');
    const certifyDetail = (await (
      await app.request(`/v1/tasks/${encodeURIComponent(certifyTask?.urn ?? '')}`)
    ).json()) as TaskRow;
    expect(certifyDetail).toMatchObject({ author: 'pablo' });
    // Certify tasks record the certification-evidence artifact as used.
    expect(certifyDetail.used.some((used) => used.entity_type === 'ARTIFACT')).toBe(true);

    const missing = await app.request('/v1/tasks/urn:sg:task:missing');
    expect(missing.status).toBe(404);
    await expect(missing.json()).resolves.toMatchObject({ error: { code: 'TASK_NOT_FOUND' } });
  });
});
