import { describe, expect, it } from 'vitest';

import { buildAppDependencies, type AppDependencyOverrides } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { verifyWebhookRequestSignature } from '../../../registry/application/services/webhook-delivery.js';
import { skillVersionUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';

const SECRET = 'test-webhook-secret-which-is-long-enough';
const ORIGIN = 'https://hooks.example.test';
const ENDPOINT = `${ORIGIN}/signet/events`;

async function buildTestApp(overrides: NodeJS.ProcessEnv = {}, dependencyOverrides: AppDependencyOverrides = {}) {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
    WEBHOOKS_ENABLED: 'true',
    WEBHOOK_SIGNING_SECRET: SECRET,
    WEBHOOK_SIGNING_KEY_ID: 'test-v1',
    WEBHOOK_ALLOWED_ORIGINS: ORIGIN,
    WEBHOOK_MAX_ATTEMPTS: '3',
    WEBHOOK_RETRY_BASE_MS: '1000',
    WEBHOOK_RETRY_MAX_MS: '10000',
    WEBHOOK_DRAIN_BATCH_SIZE: '50',
    ...overrides,
  });
  const deps = buildAppDependencies(env, dependencyOverrides);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Webhook Operator', scopes: ['read', 'write'] });
  return { app: buildApp(deps), token, deps };
}

type TestApp = Awaited<ReturnType<typeof buildTestApp>>;
type CapturedRequest = {
  url: string;
  headers: Headers;
  body: string;
  init?: RequestInit;
};

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

async function createPublishedSkill(app: TestApp['app'], token: string, skillKey: string) {
  const draft = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      author: 'fixture',
      artifact: { content: `# ${skillKey}\nWebhook fixture.\n`, original_path: `skills/${skillKey}.md` },
    }),
  });
  expect([200, 201]).toContain(draft.status);
  for (const action of ['validate', 'publish']) {
    const step = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/${action}`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'fixture' }),
    });
    expect(step.status).toBe(200);
  }
}

async function revokeSkill(app: TestApp['app'], token: string, skillKey: string) {
  const revoke = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/revoke`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({ author: 'fixture', reason: 'webhook test' }),
  });
  expect(revoke.status).toBe(200);
}

async function createSubscription(
  app: TestApp['app'],
  token: string,
  subscriptionId = 'revocations',
  input: Record<string, unknown> = {},
) {
  return await app.request('/v1/webhook-subscriptions', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      subscription_id: subscriptionId,
      endpoint_url: ENDPOINT,
      event_types: ['revoke'],
      ...input,
    }),
  });
}

async function drain(app: TestApp['app'], token: string) {
  const res = await app.request('/v1/webhook-deliveries/drain', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({}),
  });
  expect(res.status).toBe(200);
  return (await res.json()) as {
    status: string;
    subscriptions_scanned: number;
    events_enqueued: number;
    deliveries_attempted: number;
    succeeded: number;
    retrying: number;
    dead: number;
  };
}

describe('signed webhook delivery', () => {
  it('delivers a signed revoke event, exposes delivery history, and drains idempotently', async () => {
    const requests: CapturedRequest[] = [];
    const fetchImpl: typeof fetch = async (input, init) => {
      requests.push({
        url: typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url,
        headers: new Headers(init?.headers),
        body: typeof init?.body === 'string' ? init.body : Buffer.from(init?.body as Uint8Array).toString('utf8'),
        ...(init ? { init } : {}),
      });
      return new Response(null, { status: 204 });
    };
    const { app, token, deps } = await buildTestApp({}, { webhook_fetch_impl: fetchImpl });

    // Configuration is operator-sensitive: reads and writes require auth.
    expect((await app.request('/v1/webhook-subscriptions')).status).toBe(401);
    expect((await createSubscription(app, token)).status).toBe(201);

    // No signing secret ever enters graph properties, CAS, API responses, or logs.
    const subscriptionUrn = 'urn:sg:webhook-subscription:revocations';
    const stored = await deps.graph.getNode(subscriptionUrn);
    expect(stored).toBeTruthy();
    expect(JSON.stringify(stored)).not.toContain(SECRET);
    // Operator-only configuration is also hidden from the PUBLIC graph
    // projection, not merely the authenticated webhook read endpoints.
    const publicGraph = await app.request(
      `/v1/graph/subgraph?root_urn=${encodeURIComponent(subscriptionUrn)}`,
    );
    expect(publicGraph.status).toBe(404);
    const list = await app.request('/v1/webhook-subscriptions', { headers: authHeaders(token) });
    expect(await list.text()).not.toContain(SECRET);

    await createPublishedSkill(app, token, 'skill:webhook-revoke');
    await revokeSkill(app, token, 'skill:webhook-revoke');

    const first = await drain(app, token);
    expect(first).toMatchObject({ status: 'ok', events_enqueued: 1, deliveries_attempted: 1, succeeded: 1, retrying: 0 });
    expect(requests).toHaveLength(1);
    const request = requests[0]!;
    expect(request.url).toBe(ENDPOINT);
    expect(request.init?.method).toBe('POST');
    expect(request.init?.redirect).toBe('error');
    expect(request.init?.signal).toBeInstanceOf(AbortSignal);
    expect(request.headers.get('content-type')).toBe('application/json');
    expect(request.headers.get('x-signet-webhook-key-id')).toBe('test-v1');
    expect(request.headers.get('x-signet-webhook-event-type')).toBe('revoke');
    expect(request.headers.get('x-signet-webhook-event-sha256')).toMatch(/^[0-9a-f]{64}$/);
    const payload = JSON.parse(request.body) as {
      delivery_id: string;
      subscription_id: string;
      generation: number;
      attempt: number;
      event: { event_type: string; publication_urn: string };
    };
    expect(payload).toMatchObject({
      subscription_id: 'revocations',
      generation: 0,
      attempt: 1,
      event: { event_type: 'revoke', publication_urn: skillVersionUrn('skill:webhook-revoke', 1) },
    });
    expect(
      verifyWebhookRequestSignature({
        body: request.body,
        delivery_id: payload.delivery_id,
        event_sha256: request.headers.get('x-signet-webhook-event-sha256')!,
        attempt: 1,
        timestamp: request.headers.get('x-signet-webhook-timestamp')!,
        key_id: request.headers.get('x-signet-webhook-key-id')!,
        signature: request.headers.get('x-signet-webhook-signature')!,
        secret: SECRET,
        now: new Date(),
      }),
    ).toBe(true);
    expect(
      verifyWebhookRequestSignature({
        body: `${request.body} `,
        delivery_id: payload.delivery_id,
        event_sha256: request.headers.get('x-signet-webhook-event-sha256')!,
        attempt: 1,
        timestamp: request.headers.get('x-signet-webhook-timestamp')!,
        key_id: request.headers.get('x-signet-webhook-key-id')!,
        signature: request.headers.get('x-signet-webhook-signature')!,
        secret: SECRET,
        now: new Date(),
      }),
    ).toBe(false);
    expect(
      verifyWebhookRequestSignature({
        body: request.body,
        delivery_id: payload.delivery_id,
        event_sha256: request.headers.get('x-signet-webhook-event-sha256')!,
        attempt: 1,
        timestamp: request.headers.get('x-signet-webhook-timestamp')!,
        key_id: request.headers.get('x-signet-webhook-key-id')!,
        signature: request.headers.get('x-signet-webhook-signature')!,
        secret: `${SECRET}-wrong`,
        now: new Date(),
      }),
    ).toBe(false);
    expect(
      verifyWebhookRequestSignature({
        body: request.body,
        delivery_id: payload.delivery_id,
        event_sha256: request.headers.get('x-signet-webhook-event-sha256')!,
        attempt: 1,
        timestamp: String(Math.floor(Date.now() / 1_000) - 1_000),
        key_id: request.headers.get('x-signet-webhook-key-id')!,
        signature: request.headers.get('x-signet-webhook-signature')!,
        secret: SECRET,
        now: new Date(),
      }),
    ).toBe(false);

    const deliveries = await app.request('/v1/webhook-subscriptions/revocations/deliveries', {
      headers: authHeaders(token),
    });
    const deliveryBody = (await deliveries.json()) as {
      deliveries: Array<{ delivery_urn: string; status: string; attempt_count: number; max_attempts: number }>;
    };
    expect(deliveryBody).toMatchObject({
      deliveries: [{ status: 'succeeded', attempt_count: 1, max_attempts: 3 }],
    });

    const second = await drain(app, token);
    expect(second).toMatchObject({ events_enqueued: 0, deliveries_attempted: 0, succeeded: 0 });
    expect(requests).toHaveLength(1);

    // Replay creates a new generation linked to the succeeded delivery; an
    // identical repeated replay returns the same generation idempotently.
    const deliveryUrn = deliveryBody.deliveries[0]!.delivery_urn;
    const replay = await app.request(`/v1/webhook-deliveries/${encodeURIComponent(deliveryUrn)}/replay`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({}),
    });
    expect(replay.status).toBe(201);
    const replayBody = (await replay.json()) as { delivery_id: string; generation: number; replay_of_delivery_urn: string; status: string };
    expect(replayBody).toMatchObject({ generation: 1, replay_of_delivery_urn: deliveryUrn, status: 'pending' });
    const replayAgain = await app.request(`/v1/webhook-deliveries/${encodeURIComponent(deliveryUrn)}/replay`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({}),
    });
    expect(replayAgain.status).toBe(201);
    expect((await replayAgain.json() as { delivery_id: string }).delivery_id).toBe(replayBody.delivery_id);
  });

  it('persists retry state with backoff and terminal failure at max attempts', async () => {
    let calls = 0;
    const fetchImpl: typeof fetch = async () => {
      calls += 1;
      return new Response(null, { status: calls < 3 ? 500 : 204 });
    };
    const { app, token, deps } = await buildTestApp({ WEBHOOK_MAX_ATTEMPTS: '2' }, { webhook_fetch_impl: fetchImpl });
    await createPublishedSkill(app, token, 'skill:webhook-retry');
    expect((await createSubscription(app, token)).status).toBe(201);
    await revokeSkill(app, token, 'skill:webhook-retry');

    const first = await drain(app, token);
    expect(first).toMatchObject({ events_enqueued: 1, deliveries_attempted: 1, retrying: 1, succeeded: 0, dead: 0 });
    const deliveries1 = await deps.graph.listNodesByType('WEBHOOK_DELIVERY', {});
    expect(deliveries1[0]?.properties).toMatchObject({ status: 'retrying', attempt_count: 1, last_http_status: 500, last_error_code: 'http_500' });
    expect(Date.parse(String(deliveries1[0]?.properties['next_attempt_at']))).toBeGreaterThan(Date.now());

    // Not due yet: drain does not attempt again.
    const immediate = await drain(app, token);
    expect(immediate.deliveries_attempted).toBe(0);
    expect(calls).toBe(1);

    // Make the retry due; second attempt fails terminally at max_attempts.
    await deps.graph.upsertNode({
      urn: deliveries1[0]!.urn,
      entity_type: 'WEBHOOK_DELIVERY',
      properties: { ...deliveries1[0]!.properties, next_attempt_at: new Date(Date.now() - 1).toISOString() },
    });
    const second = await drain(app, token);
    expect(second).toMatchObject({ deliveries_attempted: 1, retrying: 0, dead: 1 });
    const deliveries2 = await deps.graph.listNodesByType('WEBHOOK_DELIVERY', {});
    expect(deliveries2[0]?.properties).toMatchObject({ status: 'dead', attempt_count: 2, last_error_code: 'http_500' });
    expect(calls).toBe(2);
  });

  it('filters events and skips disabled subscriptions', async () => {
    const requests: CapturedRequest[] = [];
    const fetchImpl: typeof fetch = async (input, init) => {
      requests.push({ url: String(input), headers: new Headers(init?.headers), body: String(init?.body) });
      return new Response(null, { status: 204 });
    };
    const { app, token } = await buildTestApp({}, { webhook_fetch_impl: fetchImpl });
    expect((await createSubscription(app, token, 'only-revokes')).status).toBe(201);
    expect((await createSubscription(app, token, 'disabled-revokes', { enabled: false })).status).toBe(201);
    await createPublishedSkill(app, token, 'skill:webhook-filter');
    // deprecate is not in the revoke-only filter, revoke is.
    const deprecate = await app.request('/v1/skills/skill%3Awebhook-filter/versions/1/deprecate', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'fixture' }),
    });
    expect(deprecate.status).toBe(200);
    await revokeSkill(app, token, 'skill:webhook-filter');

    const drained = await drain(app, token);
    expect(drained.events_enqueued).toBe(1);
    expect(drained.succeeded).toBe(1);
    expect(drained.subscriptions_scanned).toBe(1);
    expect(requests).toHaveLength(1);

    // Disable the active subscription; subsequent deliveries remain queued.
    const disable = await app.request('/v1/webhook-subscriptions/only-revokes', {
      method: 'DELETE',
      headers: authHeaders(token),
    });
    expect(disable.status).toBe(200);
    await expect(disable.json()).resolves.toMatchObject({ enabled: false });
    const disabledDrain = await drain(app, token);
    expect(disabledDrain.subscriptions_scanned).toBe(0);
    expect(disabledDrain.deliveries_attempted).toBe(0);
  });

  it('enforces endpoint policy before creating or delivering subscriptions', async () => {
    const { app, token } = await buildTestApp();
    for (const endpoint of [
      'http://hooks.example.test/signet',
      'https://user:pass@hooks.example.test/signet',
      'https://unlisted.example.test/signet',
      'https://127.0.0.1/signet',
      'file:///etc/passwd',
    ]) {
      const res = await createSubscription(app, token, `bad-${Math.random().toString(16).slice(2)}`, { endpoint_url: endpoint });
      expect(res.status).toBe(400);
      await expect(res.json()).resolves.toMatchObject({ error: { code: expect.stringMatching(/^WEBHOOK_ENDPOINT_/) } });
    }

    const privateOrigin = await buildTestApp({ WEBHOOK_ALLOWED_ORIGINS: 'https://127.0.0.1' });
    expect((await createSubscription(privateOrigin.app, privateOrigin.token, 'private', { endpoint_url: 'https://127.0.0.1/x' })).status).toBe(400);

    for (const origin of [
      'https://[::1]',
      'https://[::ffff:7f00:1]',
      'https://[fd00::1]',
      'https://[fe80::1]',
      'https://[64:ff9b::7f00:1]',
      'https://localhost.',
    ]) {
      const privateIpv6 = await buildTestApp({ WEBHOOK_ALLOWED_ORIGINS: origin });
      const response = await createSubscription(
        privateIpv6.app,
        privateIpv6.token,
        `private-${Math.random().toString(16).slice(2)}`,
        { endpoint_url: `${origin}/x` },
      );
      expect(response.status, origin).toBe(400);
    }

    const invalidConfig = () => loadEnv({
      NODE_ENV: 'test',
      DATABASE_URL: ':memory:',
      REGISTRY_GRAPH_BACKEND: 'memory',
      WEBHOOKS_ENABLED: 'true',
    });
    expect(invalidConfig).toThrow();
  });

  it('requires authentication and the webhooks:write scope for mutations', async () => {
    const { app, token, deps } = await buildTestApp();
    const reader = (await deps.apiKeys.create({ owner_label: 'Reader', scopes: ['read'] })).token;
    expect((await app.request('/v1/webhook-subscriptions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ subscription_id: 'nope', endpoint_url: ENDPOINT, event_types: ['revoke'] }),
    })).status).toBe(401);
    const denied = await app.request('/v1/webhook-subscriptions', {
      method: 'POST',
      headers: authHeaders(reader),
      body: JSON.stringify({ subscription_id: 'nope', endpoint_url: ENDPOINT, event_types: ['revoke'] }),
    });
    expect(denied.status).toBe(403);
    await expect(denied.json()).resolves.toMatchObject({ error: { code: 'INSUFFICIENT_SCOPE' } });
    expect((await createSubscription(app, token)).status).toBe(201);
  });

  it('returns disabled drain without side effects when delivery is off', async () => {
    const { app, token } = await buildTestApp({ WEBHOOKS_ENABLED: 'false', WEBHOOK_SIGNING_SECRET: SECRET, WEBHOOK_ALLOWED_ORIGINS: ORIGIN });
    const result = await drain(app, token);
    expect(result).toMatchObject({ status: 'disabled', subscriptions_scanned: 0, deliveries_attempted: 0 });
  });
});
