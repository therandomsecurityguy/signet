import { describe, expect, it } from 'vitest';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { skillVersionUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';

async function buildTestApp() {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Feedback Operator' });
  return { app: buildApp(deps), token, deps };
}

type TestApp = Awaited<ReturnType<typeof buildTestApp>>;

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

async function createPublishedSkill(app: TestApp['app'], token: string, skillKey: string) {
  const draft = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      author: 'seed',
      artifact: { content: `# ${skillKey}\nFeedback fixture.\n`, original_path: `skills/${skillKey.replaceAll(':', '-')}.md` },
    }),
  });
  expect([200, 201]).toContain(draft.status);
  for (const action of ['validate', 'publish']) {
    const step = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/${action}`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'seed' }),
    });
    expect(step.status).toBe(200);
  }
}

async function recordFeedback(
  app: TestApp['app'],
  token: string,
  reportId: string,
  publicationUrn: string,
  input: Record<string, unknown> = {},
) {
  return await app.request('/v1/usage-feedback', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      report_id: reportId,
      publication_urn: publicationUrn,
      outcome: 'success',
      occurred_at: new Date().toISOString(),
      environment: 'production',
      invocations: 1,
      ...input,
    }),
  });
}

async function summary(app: TestApp['app'], publicationUrn: string, windowDays: 30 | 90 = 30) {
  const res = await app.request(
    `/v1/usage-feedback?publication_urn=${encodeURIComponent(publicationUrn)}&window_days=${windowDays}`,
  );
  expect(res.status).toBe(200);
  return (await res.json()) as {
    report_count: number;
    distinct_reporters: number;
    invocations: number;
    outcomes: Record<string, number>;
    adverse_report_count: number;
    distinct_adverse_reporters: number;
    environments: Array<{ environment: string; report_count: number; distinct_reporters: number }>;
    recertification: { posture: string; reasons: string[] };
    advisory: true;
    affects_trust_ranking: false;
  };
}

describe('consumer usage feedback', () => {
  it('requires authentication + usage-feedback:write and rejects actor spoofing', async () => {
    const { app, token, deps } = await buildTestApp();
    await createPublishedSkill(app, token, 'skill:feedback-auth');
    const publicationUrn = skillVersionUrn('skill:feedback-auth', 1);
    const reader = (await deps.apiKeys.create({ owner_label: 'Reader', scopes: ['read'] })).token;

    expect((await app.request('/v1/usage-feedback', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({}),
    })).status).toBe(401);
    expect((await recordFeedback(app, reader, 'denied', publicationUrn)).status).toBe(403);
    expect((await recordFeedback(app, token, 'spoof', publicationUrn, { actor_id: 'admin', actor_ref: 'a'.repeat(64) })).status).toBe(400);
    expect((await recordFeedback(app, token, 'ok', publicationUrn, { invocation_count: 1 })).status).toBe(400);
  });

  it('records immutable evidence, is idempotent for identical replay, and conflicts on changed content', async () => {
    const { app, token, deps } = await buildTestApp();
    await createPublishedSkill(app, token, 'skill:feedback-idempotent');
    const publicationUrn = skillVersionUrn('skill:feedback-idempotent', 1);
    const occurredAt = new Date().toISOString();
    const first = await recordFeedback(app, token, 'report-1', publicationUrn, { invocations: 4, occurred_at: occurredAt });
    expect(first.status).toBe(201);
    const firstBody = (await first.json()) as {
      usage_feedback: { report_urn: string; evidence_artifact_urn: string; evidence_sha256: string; actor_type: string };
      created: boolean;
    };
    expect(firstBody.created).toBe(true);
    expect(firstBody.usage_feedback.actor_type).toBe('api_key');

    const nodes = await deps.graph.listNodesByType('USAGE_FEEDBACK_REPORT');
    expect(nodes).toHaveLength(1);
    const props = nodes[0]!.properties;
    expect(props['actor_ref']).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(props)).not.toContain(token);
    expect(JSON.stringify(props)).not.toContain('Feedback Operator');
    const evidence = await app.request(`/v1/artifacts/${firstBody.usage_feedback.evidence_sha256}`);
    expect(evidence.status).toBe(200);
    expect(await evidence.text()).not.toContain(token);

    const replay = await recordFeedback(app, token, 'report-1', publicationUrn, { invocations: 4, occurred_at: occurredAt });
    expect(replay.status).toBe(200);
    expect((await replay.json() as { usage_feedback: { report_urn: string } }).usage_feedback.report_urn).toBe(firstBody.usage_feedback.report_urn);
    expect(await deps.graph.listNodesByType('USAGE_FEEDBACK_REPORT')).toHaveLength(1);

    const conflict = await recordFeedback(app, token, 'report-1', publicationUrn, { invocations: 5, occurred_at: occurredAt });
    expect(conflict.status).toBe(409);
    await expect(conflict.json()).resolves.toMatchObject({ error: { code: 'USAGE_FEEDBACK_CONFLICT' } });

    const publicGraph = await app.request(
      `/v1/graph/subgraph?root_urn=${encodeURIComponent(firstBody.usage_feedback.report_urn)}`,
    );
    expect(publicGraph.status).toBe(404);
  });

  it('aggregates bounded advisory counts with environment privacy and review recommendation', async () => {
    const { app, token, deps } = await buildTestApp();
    await createPublishedSkill(app, token, 'skill:feedback-summary');
    const publicationUrn = skillVersionUrn('skill:feedback-summary', 1);
    await expect(summary(app, publicationUrn)).resolves.toMatchObject({
      report_count: 0,
      distinct_reporters: 0,
      invocations: 0,
      recertification: { posture: 'none', reasons: [] },
    });
    const reporters = [
      token,
      (await deps.apiKeys.create({ owner_label: 'Consumer B', scopes: ['usage-feedback:write'] })).token,
      (await deps.apiKeys.create({ owner_label: 'Consumer C', scopes: ['usage-feedback:write'] })).token,
    ];
    for (const [index, reporter] of reporters.entries()) {
      expect((await recordFeedback(app, reporter, `failure-${index}`, publicationUrn, {
        outcome: index === 2 ? 'blocked' : 'failure',
        failure_code: index === 1 ? 'timeout' : 'dependency_unavailable',
        invocations: index + 2,
      })).status).toBe(201);
    }
    expect((await recordFeedback(app, token, 'success-1', publicationUrn)).status).toBe(201);

    const body = await summary(app, publicationUrn);
    expect(body).toMatchObject({
      advisory: true,
      affects_trust_ranking: false,
      report_count: 4,
      distinct_reporters: 3,
      invocations: 10,
      outcomes: { success: 1, failure: 2, blocked: 1, partial: 0 },
      adverse_report_count: 3,
      distinct_adverse_reporters: 3,
      environments: [{ environment: 'production', report_count: 4, distinct_reporters: 3 }],
      recertification: { posture: 'review_recommended', reasons: ['multiple_independent_failure_reports'] },
    });
    expect(JSON.stringify(body)).not.toMatch(/actor_ref|actor_id|agk_/);

    // One reporter submitting many failures must never manufacture consensus.
    const solo = await buildTestApp();
    await createPublishedSkill(solo.app, solo.token, 'skill:feedback-solo');
    const soloUrn = skillVersionUrn('skill:feedback-solo', 1);
    for (let index = 0; index < 5; index += 1) {
      expect((await recordFeedback(solo.app, solo.token, `solo-${index}`, soloUrn, {
        outcome: 'failure', failure_code: 'timeout', invocations: 1_000_000,
      })).status).toBe(201);
    }
    expect((await summary(solo.app, soloUrn)).recertification.posture).toBe('monitor');

    const invalidWindow = await app.request(`/v1/usage-feedback?publication_urn=${encodeURIComponent(publicationUrn)}&window_days=7`);
    expect(invalidWindow.status).toBe(400);
  });

  it('does not change trust scores, freshness, gates, verification, or default queue membership', async () => {
    const { app, token, deps } = await buildTestApp();
    await createPublishedSkill(app, token, 'skill:feedback-invariants');
    const base = '/v1/skills/skill:feedback-invariants/versions/1';
    const publicationUrn = skillVersionUrn('skill:feedback-invariants', 1);
    const [trustBefore, verificationBefore, queueBefore, gatesBefore] = await Promise.all([
      app.request('/v1/skills/skill%3Afeedback-invariants'),
      app.request(`${base}/verification`),
      app.request('/v1/recertification/queue'),
      app.request(`${base}/gate-hints`),
    ]);
    const trustBeforeBody = await trustBefore.clone().json() as { active_version?: { trust?: unknown; freshness?: unknown } };
    const queueBeforeBody = await queueBefore.clone().json() as { total: number };

    const reporters = [
      token,
      (await deps.apiKeys.create({ owner_label: 'Invariant B', scopes: ['usage-feedback:write'] })).token,
      (await deps.apiKeys.create({ owner_label: 'Invariant C', scopes: ['usage-feedback:write'] })).token,
    ];
    for (const [index, reporter] of reporters.entries()) {
      expect((await recordFeedback(app, reporter, `invariant-${index}`, publicationUrn, {
        outcome: 'failure', failure_code: 'integration_error',
      })).status).toBe(201);
    }

    const [trustAfter, verificationAfter, queueAfter, gatesAfter] = await Promise.all([
      app.request('/v1/skills/skill%3Afeedback-invariants'),
      app.request(`${base}/verification`),
      app.request('/v1/recertification/queue'),
      app.request(`${base}/gate-hints`),
    ]);
    expect(
      ((await trustAfter.json()) as { active_version?: { trust?: unknown; freshness?: unknown } }).active_version,
    ).toEqual(trustBeforeBody.active_version);
    expect(await verificationAfter.json()).toEqual(await verificationBefore.json());
    expect(await gatesAfter.json()).toEqual(await gatesBefore.json());
    expect(((await queueAfter.json()) as { total: number }).total).toBe(queueBeforeBody.total);

    const attention = await app.request('/v1/attention?category=recertification');
    expect(attention.status).toBe(200);
    const attentionBody = (await attention.json()) as { items: Array<{ reason: string; subject: string }> };
    expect(attentionBody.items).toContainEqual(expect.objectContaining({
      reason: 'reliability_review_recommended',
      subject: publicationUrn,
    }));
  });

  it('enriches recertification rows with feedback posture without changing membership or state', async () => {
    const { app, token, deps } = await buildTestApp();
    await createPublishedSkill(app, token, 'skill:feedback-queue');
    const publicationUrn = skillVersionUrn('skill:feedback-queue', 1);
    const versionNode = await deps.graph.getNode(publicationUrn);
    expect(versionNode).toBeTruthy();
    const agedProperties = { ...versionNode!.properties };
    for (const key of ['certified_at', 'revalidated_at', 'published_at', 'validated_at']) {
      if (typeof agedProperties[key] === 'string') {
        agedProperties[key] = new Date(Date.now() - 200 * 24 * 60 * 60 * 1000).toISOString();
      }
    }
    await deps.graph.upsertNode({
      urn: publicationUrn,
      entity_type: 'SKILL_VERSION',
      properties: agedProperties,
    });
    const before = await app.request('/v1/recertification/queue');
    const beforeBody = await before.json() as {
      total: number;
      due_count: number;
      items: Array<{ publication_urn: string; recertification_state: string; reasons: string[] }>;
    };
    expect(beforeBody.total).toBe(1);
    expect(beforeBody.due_count).toBe(1);

    for (let index = 0; index < 3; index += 1) {
      const reporter = index === 0
        ? token
        : (await deps.apiKeys.create({ owner_label: `Queue Consumer ${index}`, scopes: ['usage-feedback:write'] })).token;
      expect((await recordFeedback(app, reporter, `queue-${index}`, publicationUrn, {
        outcome: 'failure', failure_code: 'timeout',
      })).status).toBe(201);
    }

    const after = await app.request('/v1/recertification/queue');
    const afterBody = await after.json() as {
      total: number;
      due_count: number;
      approaching_count: number;
      items: Array<{
        publication_urn: string;
        recertification_state: string;
        reasons: string[];
        usage_feedback_posture?: string;
        distinct_adverse_reporters_30d?: number;
      }>;
    };
    expect(afterBody.total).toBe(beforeBody.total);
    expect(afterBody.due_count).toBe(beforeBody.due_count);
    expect(afterBody.approaching_count).toBe(0);
    expect(afterBody.items[0]).toMatchObject({
      publication_urn: publicationUrn,
      recertification_state: beforeBody.items[0]?.recertification_state,
      reasons: beforeBody.items[0]?.reasons,
      usage_feedback_posture: 'review_recommended',
      distinct_adverse_reporters_30d: 3,
    });
  });

  it('rejects draft/unknown targets and accepts historical reports after revocation', async () => {
    const { app, token } = await buildTestApp();
    const draft = await app.request('/v1/skills/skill:feedback-draft/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'seed', artifact: { content: '# draft', original_path: 'skills/draft.md' } }),
    });
    expect(draft.status).toBe(200);
    const draftUrn = skillVersionUrn('skill:feedback-draft', 1);
    expect((await recordFeedback(app, token, 'draft-report', draftUrn)).status).toBe(409);
    expect((await recordFeedback(app, token, 'missing-report', skillVersionUrn('skill:missing', 9))).status).toBe(404);
    const future = await recordFeedback(app, token, 'future-report', draftUrn, {
      occurred_at: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
    });
    // Existence/publication-state validation precedes the future-time check.
    expect(future.status).toBe(409);

    await createPublishedSkill(app, token, 'skill:feedback-revoked');
    const publicationUrn = skillVersionUrn('skill:feedback-revoked', 1);
    const beforeFeedback = await app.request('/v1/skills/skill%3Afeedback-revoked/versions/1/verification');
    const beforeBody = await beforeFeedback.json() as { canonical_rdf_sha256_matches: boolean };
    expect(beforeBody.canonical_rdf_sha256_matches).toBe(true);
    expect((await recordFeedback(app, token, 'published-report', publicationUrn)).status).toBe(201);
    const afterFeedback = await app.request('/v1/skills/skill%3Afeedback-revoked/versions/1/verification');
    expect(await afterFeedback.json()).toEqual(beforeBody);

    const revoke = await app.request('/v1/skills/skill%3Afeedback-revoked/versions/1/revoke', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'seed' }),
    });
    expect(revoke.status).toBe(200);
    expect((await recordFeedback(app, token, 'revoked-report', publicationUrn)).status).toBe(201);
    expect((await summary(app, publicationUrn)).report_count).toBe(2);

  });
});
