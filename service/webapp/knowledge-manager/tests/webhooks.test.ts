import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type RegistryApiClient,
  type WebhookDelivery,
  type WebhookSubscription,
} from '../src/server/clients/registry-api.js';
import type { SemanticTurkeyClient } from '../src/server/clients/semantic-turkey.js';
import { InMemoryOperatorSessionStore } from '../src/server/session-store.js';

const env: Env = {
  HOST: '0.0.0.0',
  PORT: 3200,
  LOG_LEVEL: 'silent',
  API_ORIGIN: 'http://api:3100',
  VOCBENCH_UI_URL: 'http://vocbench:1979/vocbench3',
  FUSEKI_URL: 'http://fuseki:3030',
  DATABASE_URL: 'file::memory:',
  AUTH_MODE: 'dual',
  OKTA_MODE: 'mock',
  OKTA_REDIRECT_URI: 'http://localhost:3200/session/callback',
  OKTA_SCOPES: 'openid profile email registry.write',
  OKTA_ADMIN_GROUPS: 'app_signet_admin',
  SESSION_COOKIE_NAME: 'knowledge_manager_session',
  SESSION_TTL_MINUTES: 60,
};

const subscriptionFixture: WebhookSubscription = {
  subscription_id: 'revocations',
  subscription_urn: 'urn:sg:webhook-subscription:revocations',
  endpoint_url: 'https://hooks.example.test/signet',
  event_types: ['revoke', 'certify'],
  publication_urns: ['urn:sg:skill-version:skill:demo@v1'],
  logical_keys: ['skill:demo'],
  enabled: true,
  cursor_position: 42,
  created_at: '2026-12-20T00:00:00.000Z',
  updated_at: '2026-12-21T00:00:00.000Z',
  created_by: 'operator',
};

const deliveryFixture: WebhookDelivery = {
  delivery_id: 'delivery-1',
  delivery_urn: 'urn:sg:webhook-delivery:delivery-1',
  subscription_id: 'revocations',
  subscription_urn: 'urn:sg:webhook-subscription:revocations',
  generation: 1,
  event: {
    position: 17,
    event_artifact_urn: 'urn:sg:artifact:sha256:abc',
    event_sha256: 'a'.repeat(64),
    event_type: 'revoke',
    occurred_at: '2026-12-20T12:00:00.000Z',
    actor: 'operator',
    logical_urn: 'urn:sg:skill:skill:demo',
    entity_type: 'SKILL_VERSION',
    publication_urn: 'urn:sg:skill-version:skill:demo@v1',
    task_urn: 'urn:sg:task:revoke',
  },
  status: 'succeeded',
  attempt_count: 1,
  max_attempts: 5,
  next_attempt_at: '2026-12-20T12:00:00.000Z',
  created_at: '2026-12-20T12:00:00.000Z',
  last_attempt_at: '2026-12-20T12:00:01.000Z',
  delivered_at: '2026-12-20T12:00:01.000Z',
  last_http_status: 204,
};

const retryingDeliveryFixture: WebhookDelivery = {
  delivery_id: 'delivery-2',
  delivery_urn: 'urn:sg:webhook-delivery:delivery-2',
  subscription_id: 'revocations',
  subscription_urn: 'urn:sg:webhook-subscription:revocations',
  generation: 2,
  replay_of_delivery_urn: 'urn:sg:webhook-delivery:delivery-1',
  event: {
    ...deliveryFixture.event,
    position: 18,
    event_type: 'certify',
    occurred_at: '2026-12-20T13:00:00.000Z',
  },
  status: 'retrying',
  attempt_count: 2,
  max_attempts: 5,
  next_attempt_at: '2026-12-20T13:05:00.000Z',
  created_at: '2026-12-20T13:00:00.000Z',
  last_attempt_at: '2026-12-20T13:00:01.000Z',
  last_http_status: 503,
  last_error_code: 'HTTP_503',
};

type WebhookOptions = {
  limit?: number;
  offset?: number;
};

function makeWebhookApp(
  options: {
    list?: (
      opts: WebhookOptions | undefined,
      token: string,
    ) => Promise<{ subscriptions: WebhookSubscription[] }>;
    get?: (subscriptionId: string, token: string) => Promise<WebhookSubscription>;
    deliveries?: (
      subscriptionId: string,
      opts: WebhookOptions | undefined,
      token: string,
    ) => Promise<{ deliveries: WebhookDelivery[] }>;
  } = {},
) {
  const calls = {
    list: [] as Array<{ opts: WebhookOptions | undefined; token: string }>,
    get: [] as Array<{ subscriptionId: string; token: string }>,
    deliveries: [] as Array<{
      subscriptionId: string;
      opts: WebhookOptions | undefined;
      token: string;
    }>,
  };
  const registryApi = {
    health: async () => ({ ok: true }),
    getSession: async () => ({
      auth: { mode: 'api_key', okta_mode: 'mock' },
      principal: {
        type: 'api_key',
        id: 'readonly-principal',
        auth_method: 'api_key',
        scopes: ['read'],
        groups: [],
      },
    }),
    listWebhookSubscriptions: async (opts: WebhookOptions | undefined, token: string) => {
      calls.list.push({ opts, token });
      if (options.list) return await options.list(opts, token);
      return { subscriptions: [subscriptionFixture] };
    },
    getWebhookSubscription: async (subscriptionId: string, token: string) => {
      calls.get.push({ subscriptionId, token });
      if (options.get) return await options.get(subscriptionId, token);
      return subscriptionFixture;
    },
    listWebhookDeliveries: async (
      subscriptionId: string,
      opts: WebhookOptions | undefined,
      token: string,
    ) => {
      calls.deliveries.push({ subscriptionId, opts, token });
      if (options.deliveries) return await options.deliveries(subscriptionId, opts, token);
      return { deliveries: [deliveryFixture, retryingDeliveryFixture] };
    },
  } as unknown as RegistryApiClient;
  const app = buildApp({
    env: { ...env, AUTH_MODE: 'api_key', OKTA_MODE: 'mock' },
    registryApi,
    semanticTurkey: {
      listProjects: async () => ({ status: 'not_configured', projects: [] }),
    } satisfies SemanticTurkeyClient,
    sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
  });
  return { app, calls };
}

async function login(app: ReturnType<typeof buildApp>): Promise<string> {
  const res = await app.request('/session/login', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      api_token: 'agk_webhook_read',
      return_to: '/webhooks',
    }).toString(),
  });
  expect(res.status).toBe(303);
  const cookie = res.headers.get('set-cookie') ?? '';
  expect(cookie).toContain(`${env.SESSION_COOKIE_NAME}=`);
  return cookie.split(';')[0] ?? '';
}

describe('HttpRegistryApiClient webhook reads', () => {
  const apiOrigin = 'https://api.example.test';

  it('GETs subscriptions and deliveries with bearer auth, CF headers, and pagination', async () => {
    const seen: Array<{
      url: string;
      method: string;
      headers: Headers;
      body: unknown;
    }> = [];
    const fetchFn = (async (input: URL | string, init?: RequestInit) => {
      const url = String(input);
      seen.push({
        url,
        method: init?.method ?? 'GET',
        headers: new Headers(init?.headers),
        body: init?.body,
      });
      const pathname = new URL(url).pathname;
      if (pathname.endsWith('/deliveries')) {
        return new Response(JSON.stringify({ deliveries: [deliveryFixture] }), { status: 200 });
      }
      if (pathname === '/v1/webhook-subscriptions') {
        return new Response(JSON.stringify({ subscriptions: [subscriptionFixture] }), { status: 200 });
      }
      return new Response(JSON.stringify(subscriptionFixture), { status: 200 });
    }) as unknown as typeof fetch;
    const client = new HttpRegistryApiClient({
      apiOrigin,
      accessServiceHeaders: {
        'CF-Access-Client-Id': 'st-id.access',
        'CF-Access-Client-Secret': 'st-secret',
      },
      fetchFn,
    });

    await expect(
      client.listWebhookSubscriptions(undefined, 'agk_webhook_read'),
    ).resolves.toEqual({ subscriptions: [subscriptionFixture] });
    await expect(
      client.listWebhookSubscriptions({ limit: 10, offset: 2 }, 'agk_webhook_read'),
    ).resolves.toEqual({ subscriptions: [subscriptionFixture] });
    await expect(
      client.getWebhookSubscription('team/revocations', 'agk_webhook_read'),
    ).resolves.toEqual(subscriptionFixture);
    await expect(
      client.listWebhookDeliveries('team/revocations', undefined, 'agk_webhook_read'),
    ).resolves.toEqual({ deliveries: [deliveryFixture] });
    await expect(
      client.listWebhookDeliveries('team/revocations', { limit: 5, offset: 0 }, 'agk_webhook_read'),
    ).resolves.toEqual({ deliveries: [deliveryFixture] });

    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/webhook-subscriptions`,
      `${apiOrigin}/v1/webhook-subscriptions?limit=10&offset=2`,
      `${apiOrigin}/v1/webhook-subscriptions/team%2Frevocations`,
      `${apiOrigin}/v1/webhook-subscriptions/team%2Frevocations/deliveries`,
      `${apiOrigin}/v1/webhook-subscriptions/team%2Frevocations/deliveries?limit=5&offset=0`,
    ]);
    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.body).toBeUndefined();
      expect(entry.headers.get('accept')).toBe('application/json');
      expect(entry.headers.get('authorization')).toBe('Bearer agk_webhook_read');
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
      expect(entry.headers.get('cf-access-client-secret')).toBe('st-secret');
    }
  });

  it('maps missing-subscription errors to RegistryApiError', async () => {
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(
          JSON.stringify({
            error: {
              code: 'WEBHOOK_SUBSCRIPTION_NOT_FOUND',
              message: 'Webhook subscription not found.',
            },
          }),
          { status: 404, headers: { 'content-type': 'application/json' } },
        )) as unknown as typeof fetch,
    });

    for (const makeCall of [
      () => client.getWebhookSubscription('missing', 'agk_webhook_read'),
      () => client.listWebhookDeliveries('missing', undefined, 'agk_webhook_read'),
    ]) {
      const promise = makeCall();
      await expect(promise).rejects.toBeInstanceOf(RegistryApiError);
      await expect(promise).rejects.toMatchObject({
        status: 404,
        code: 'WEBHOOK_SUBSCRIPTION_NOT_FOUND',
        message: 'Webhook subscription not found.',
      });
    }
  });
});

describe('GET /webhooks', () => {
  it('shows the sign-in notice without calling the API for anonymous visitors', async () => {
    const { app, calls } = makeWebhookApp();

    const res = await app.request('/webhooks');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.list).toEqual([]);
    expect(calls.get).toEqual([]);
    expect(calls.deliveries).toEqual([]);
    expect(html).toContain('Webhooks');
    expect(html).toContain('Read-only webhook delivery inspection');
    expect(html).toContain('Sign in with an API bearer token to inspect webhook subscriptions and deliveries.');
    expect(html).toContain('<a class="nav-link" href="/webhooks" aria-current="page">Webhooks</a>');
    expect(html).not.toContain('<form method="get" action="/webhooks">');
    expect(html).not.toContain('method="post" action="/webhooks"');
  });

  it('lists subscriptions for an authenticated session with the session bearer token', async () => {
    const { app, calls } = makeWebhookApp();
    const cookie = await login(app);

    const res = await app.request('/webhooks?subscription_id=&limit=&offset=', {
      headers: { cookie },
    });
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.list).toEqual([
      { opts: { limit: 200 }, token: 'agk_webhook_read' },
    ]);
    expect(calls.get).toEqual([]);
    expect(calls.deliveries).toEqual([]);
    expect(html).toContain('<form method="get" action="/webhooks">');
    expect(html).toContain('name="subscription_id"');
    expect(html).toContain('name="limit"');
    expect(html).toContain('name="offset"');
    expect(html).toContain('id="webhook-subscriptions-table"');
    expect(html).toContain('revocations');
    expect(html).toContain('urn:sg:webhook-subscription:revocations');
    expect(html).toContain('https://hooks.example.test/signet');
    expect(html).toContain('>revoke</code>');
    expect(html).toContain('>certify</code>');
    expect(html).toContain('urn:sg:skill-version:skill:demo@v1');
    expect(html).toContain('skill:demo');
    expect(html).toContain('enabled');
    expect(html).toContain('>42</code>');
    expect(html).toContain('2026-12-21T00:00:00.000Z');
    expect(html).toContain('/webhooks?subscription_id=revocations');
    expect(html).not.toContain('webhook-deliveries-table');
    expect(html).not.toContain('Selected subscription');
    // GET-only page: the query form is the only route form; sign-out is the
    // only POST form rendered by the shared chrome.
    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags.filter((tag) => tag.includes('/webhooks'))).toEqual([
      '<form method="get" action="/webhooks">',
    ]);
    expect(html).not.toContain('method="post" action="/webhooks"');

    const post = await app.request('/webhooks', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls.list).toHaveLength(1);
    expect(calls.get).toEqual([]);
    expect(calls.deliveries).toEqual([]);
  });

  it('renders the selected subscription, cursor, and delivery generations with pagination', async () => {
    const { app, calls } = makeWebhookApp();
    const cookie = await login(app);

    const res = await app.request(
      '/webhooks?subscription_id=revocations&limit=25&offset=5',
      { headers: { cookie } },
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.list).toEqual([
      { opts: { limit: 200 }, token: 'agk_webhook_read' },
    ]);
    expect(calls.get).toEqual([
      { subscriptionId: 'revocations', token: 'agk_webhook_read' },
    ]);
    expect(calls.deliveries).toEqual([
      {
        subscriptionId: 'revocations',
        opts: { limit: 25, offset: 5 },
        token: 'agk_webhook_read',
      },
    ]);

    expect(html).toContain('Selected subscription');
    expect(html).toContain('Subscription URN');
    expect(html).toContain('Cursor position');
    expect(html).toContain('Publication URN filters');
    expect(html).toContain('Logical key filters');
    expect(html).toContain('Created');
    expect(html).toContain('operator');
    expect(html).toContain('<a role="button" class="secondary" href="/webhooks">Clear selection</a>');

    expect(html).toContain('webhook-deliveries-table');
    expect(html).toContain('delivery-1');
    expect(html).toContain('delivery-2');
    expect(html).toContain('generation 2');
    expect(html).toContain('replay of <code>urn:sg:webhook-delivery:delivery-1</code>');
    expect(html).toContain('>succeeded</span>');
    expect(html).toContain('>retrying</span>');
    expect(html).toContain('<code>1/5</code>');
    expect(html).toContain('<code>2/5</code>');
    expect(html).toContain('>revoke</span>');
    expect(html).toContain('>certify</span>');
    expect(html).toContain('#17');
    expect(html).toContain('#18');
    expect(html).toContain('urn:sg:skill-version:skill:demo@v1');
    expect(html).toContain('2026-12-20T12:00:00.000Z');
    expect(html).toContain('<code>204</code>');
    expect(html).toContain('<code>503</code>');
    expect(html).toContain('<code>HTTP_503</code>');
    expect(html).toContain('last attempt');
    expect(html).toContain('delivered');
    expect(html).toContain('next attempt');
    expect(html).toContain('2026-12-20T12:00:01.000Z');
    expect(html).toContain('2026-12-20T13:05:00.000Z');

    // Read-only boundary: no mutation, drain, or replay controls.
    expect(html).toContain('Creating, updating, disabling, draining, and replaying remain API-only');
    expect(html).toContain('no drain, retry, or replay controls are exposed here');
    expect(html).not.toContain('/v1/webhook-deliveries');
    expect(html).not.toContain('action="/webhook-deliveries');
    expect(html).not.toContain('>Replay<');
    expect(html).not.toContain('>Drain<');
    expect(html).not.toContain('name="endpoint_url"');
  });

  it('defaults delivery pagination to limit 50 and offset 0 when omitted', async () => {
    const { app, calls } = makeWebhookApp();
    const cookie = await login(app);

    const res = await app.request('/webhooks?subscription_id=revocations', {
      headers: { cookie },
    });
    expect(res.status).toBe(200);

    expect(calls.list).toEqual([
      { opts: { limit: 200 }, token: 'agk_webhook_read' },
    ]);
    expect(calls.get).toEqual([
      { subscriptionId: 'revocations', token: 'agk_webhook_read' },
    ]);
    expect(calls.deliveries).toEqual([
      {
        subscriptionId: 'revocations',
        opts: { limit: 50, offset: 0 },
        token: 'agk_webhook_read',
      },
    ]);
  });

  it('trims query values before validation and forwarding', async () => {
    const { app, calls } = makeWebhookApp();
    const cookie = await login(app);

    const res = await app.request(
      '/webhooks?subscription_id=%20revocations%20&limit=%2025%20&offset=%205%20',
      { headers: { cookie } },
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.list).toEqual([
      { opts: { limit: 200 }, token: 'agk_webhook_read' },
    ]);
    expect(calls.get).toEqual([
      { subscriptionId: 'revocations', token: 'agk_webhook_read' },
    ]);
    expect(calls.deliveries).toEqual([
      {
        subscriptionId: 'revocations',
        opts: { limit: 25, offset: 5 },
        token: 'agk_webhook_read',
      },
    ]);
    expect(html).toContain('value="revocations"');
    expect(html).toContain('value="25"');
    expect(html).toContain('value="5"');
  });

  it('accepts boundary pagination values 1/200 and offset 0', async () => {
    const { app, calls } = makeWebhookApp();
    const cookie = await login(app);

    const low = await app.request(
      '/webhooks?subscription_id=revocations&limit=1&offset=0',
      { headers: { cookie } },
    );
    expect(low.status).toBe(200);
    const high = await app.request(
      '/webhooks?subscription_id=revocations&limit=200',
      { headers: { cookie } },
    );
    expect(high.status).toBe(200);

    expect(calls.deliveries.map((entry) => entry.opts)).toEqual([
      { limit: 1, offset: 0 },
      { limit: 200, offset: 0 },
    ]);
  });

  it('accepts a 64-character boundary subscription_id', async () => {
    const { app, calls } = makeWebhookApp();
    const cookie = await login(app);
    const subscriptionId = 'x'.repeat(64);

    const res = await app.request(`/webhooks?subscription_id=${subscriptionId}`, {
      headers: { cookie },
    });
    expect(res.status).toBe(200);

    expect(calls.list).toEqual([
      { opts: { limit: 200 }, token: 'agk_webhook_read' },
    ]);
    expect(calls.get).toEqual([
      { subscriptionId, token: 'agk_webhook_read' },
    ]);
    expect(calls.deliveries).toEqual([
      {
        subscriptionId,
        opts: { limit: 50, offset: 0 },
        token: 'agk_webhook_read',
      },
    ]);
  });

  it('renders an empty subscriptions state and empty delivery history', async () => {
    const { app } = makeWebhookApp({
      list: async () => ({ subscriptions: [] }),
      deliveries: async () => ({ deliveries: [] }),
    });
    const cookie = await login(app);

    const emptyList = await app.request('/webhooks', { headers: { cookie } });
    expect(emptyList.status).toBe(200);
    const emptyListHtml = await emptyList.text();
    expect(emptyListHtml).toContain('No webhook subscriptions are configured.');
    expect(emptyListHtml).not.toContain('webhook-subscriptions-table');

    const emptyDeliveries = await app.request('/webhooks?subscription_id=revocations', {
      headers: { cookie },
    });
    expect(emptyDeliveries.status).toBe(200);
    const emptyDeliveriesHtml = await emptyDeliveries.text();
    expect(emptyDeliveriesHtml).toContain('No delivery attempts recorded for this subscription.');
    expect(emptyDeliveriesHtml).not.toContain('webhook-deliveries-table');
  });

  it('escapes hostile subscription, delivery, and query values', async () => {
    const hostileSubscription: WebhookSubscription = {
      ...subscriptionFixture,
      subscription_id: '<script>alert(1)</script>',
      subscription_urn: 'urn:<script>alert(2)</script>',
      endpoint_url: 'https://hooks.example.test/?q="><script>alert(3)</script>',
      event_types: ['<b>revoke</b>'],
      publication_urns: ['urn:<img src=x onerror=alert(4)>'],
      logical_keys: ['<script>alert(5)</script>'],
      created_by: '<script>alert(6)</script>',
      created_at: '<script>alert(12)</script>',
    };
    const hostileDelivery: WebhookDelivery = {
      ...deliveryFixture,
      delivery_id: '"><script>alert(7)</script>',
      event: {
        ...deliveryFixture.event,
        event_type: '<script>alert(8)</script>',
        publication_urn: '<script>alert(9)</script>',
        occurred_at: '<script>alert(11)</script>',
      },
      created_at: '<script>alert(13)</script>',
      next_attempt_at: '<script>alert(14)</script>',
      last_error_code: '<script>alert(10)</script>',
    };
    const { app, calls } = makeWebhookApp({
      list: async () => ({ subscriptions: [hostileSubscription] }),
      get: async () => hostileSubscription,
      deliveries: async () => ({ deliveries: [hostileDelivery] }),
    });
    const cookie = await login(app);

    const res = await app.request('/webhooks?subscription_id=revocations', {
      headers: { cookie },
    });
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.get).toHaveLength(1);
    expect(html).not.toContain('<script>alert(');
    expect(html).not.toContain('<img src=x onerror=alert(4)>');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).toContain('q=&quot;&gt;&lt;script&gt;alert(3)&lt;/script&gt;');
    expect(html).toContain('&lt;b&gt;revoke&lt;/b&gt;');
    expect(html).toContain('&lt;img src=x onerror=alert(4)&gt;');
    expect(html).toContain('&lt;script&gt;alert(6)&lt;/script&gt;');
    expect(html).toContain('&lt;script&gt;alert(7)&lt;/script&gt;');
    expect(html).toContain('data-copy="&quot;&gt;&lt;script&gt;alert(7)&lt;/script&gt;"');
    expect(html).toContain('&lt;script&gt;alert(10)&lt;/script&gt;');
    expect(html).toContain('&lt;script&gt;alert(11)&lt;/script&gt;');
    expect(html).toContain('&lt;script&gt;alert(12)&lt;/script&gt;');
    expect(html).toContain('&lt;script&gt;alert(13)&lt;/script&gt;');
    expect(html).toContain('&lt;script&gt;alert(14)&lt;/script&gt;');
  });

  it('rejects an overlong subscription_id locally with status 400', async () => {
    const { app, calls } = makeWebhookApp();
    const cookie = await login(app);
    const raw = 'x'.repeat(65);

    const res = await app.request(`/webhooks?subscription_id=${raw}`, {
      headers: { cookie },
    });
    expect(res.status).toBe(400);
    const html = await res.text();

    expect(calls.list).toEqual([]);
    expect(calls.get).toEqual([]);
    expect(calls.deliveries).toEqual([]);
    expect(html).toContain('Subscription id must be at most 64 characters.');
    expect(html).toContain(`value="${raw}"`);
  });

  it.each(['0', '201', 'abc', '-1', '1.5', 'true', '1e2', '99999999999999999999'])(
    'rejects invalid limit=%s locally with status 400 without calling the API',
    async (raw) => {
      const { app, calls } = makeWebhookApp();
      const cookie = await login(app);

      const res = await app.request(
        `/webhooks?subscription_id=revocations&limit=${encodeURIComponent(raw)}`,
        { headers: { cookie } },
      );
      expect(res.status).toBe(400);
      const html = await res.text();

      expect(calls.list).toEqual([]);
      expect(calls.get).toEqual([]);
      expect(calls.deliveries).toEqual([]);
      expect(html).toContain('Limit must be an integer between 1 and 200.');
      expect(html).toContain(`value="${raw}"`);
      expect(html).toContain('value="revocations"');
    },
  );

  it.each(['-1', 'abc', '1.5', 'true', '1e2', '99999999999999999999'])(
    'rejects invalid offset=%s locally with status 400 without calling the API',
    async (raw) => {
      const { app, calls } = makeWebhookApp();
      const cookie = await login(app);

      const res = await app.request(
        `/webhooks?subscription_id=revocations&offset=${encodeURIComponent(raw)}`,
        { headers: { cookie } },
      );
      expect(res.status).toBe(400);
      const html = await res.text();

      expect(calls.list).toEqual([]);
      expect(calls.get).toEqual([]);
      expect(calls.deliveries).toEqual([]);
      expect(html).toContain('Offset must be an integer of 0 or greater.');
      expect(html).toContain(`value="${raw}"`);
    },
  );

  it('joins multiple validation errors and escapes retained raw input', async () => {
    const { app, calls } = makeWebhookApp();
    const cookie = await login(app);

    const res = await app.request(
      `/webhooks?subscription_id=${'x'.repeat(65)}&limit=201&offset=%3Cscript%3Ealert(1)%3C%2Fscript%3E`,
      { headers: { cookie } },
    );
    expect(res.status).toBe(400);
    const html = await res.text();

    expect(calls.list).toEqual([]);
    expect(calls.get).toEqual([]);
    expect(calls.deliveries).toEqual([]);
    expect(html).toContain('Subscription id must be at most 64 characters.');
    expect(html).toContain('Limit must be an integer between 1 and 200.');
    expect(html).toContain('Offset must be an integer of 0 or greater.');
    expect(html).toContain(`value="${'x'.repeat(65)}"`);
    expect(html).toContain('value="201"');
    expect(html).toContain('value="&lt;script&gt;alert(1)&lt;/script&gt;"');
    expect(html).not.toContain('<script>alert(1)</script>');
  });

  it('rejects invalid query input locally even for anonymous sessions', async () => {
    const { app, calls } = makeWebhookApp();

    const res = await app.request('/webhooks?limit=0');
    expect(res.status).toBe(400);
    const html = await res.text();

    expect(calls.list).toEqual([]);
    expect(calls.get).toEqual([]);
    expect(calls.deliveries).toEqual([]);
    expect(html).toContain('Limit must be an integer between 1 and 200.');
    expect(html).toContain('Sign in with an API bearer token to inspect webhook subscriptions and deliveries.');
  });

  it('maps subscription list API errors and renders the mapped status', async () => {
    const { app, calls } = makeWebhookApp({
      list: async () => {
        throw new RegistryApiError(
          'Webhook delivery is not configured for this registry.',
          503,
          'WEBHOOK_DELIVERY_DISABLED',
        );
      },
    });
    const cookie = await login(app);

    const res = await app.request('/webhooks', { headers: { cookie } });
    expect(res.status).toBe(503);
    const html = await res.text();

    expect(calls.list).toHaveLength(1);
    expect(calls.get).toEqual([]);
    expect(calls.deliveries).toEqual([]);
    expect(html).toContain('Webhook delivery is not configured for this registry.');
    expect(html).not.toContain('webhook-subscriptions-table');
    expect(html).not.toContain('No webhook subscriptions are configured.');
  });

  it('maps missing selected subscriptions to 404 while keeping the subscriptions list', async () => {
    const { app, calls } = makeWebhookApp({
      get: async () => {
        throw new RegistryApiError(
          'Webhook subscription not found.',
          404,
          'WEBHOOK_SUBSCRIPTION_NOT_FOUND',
        );
      },
    });
    const cookie = await login(app);

    const res = await app.request('/webhooks?subscription_id=missing', {
      headers: { cookie },
    });
    expect(res.status).toBe(404);
    const html = await res.text();

    expect(calls.list).toHaveLength(1);
    expect(calls.get).toEqual([
      { subscriptionId: 'missing', token: 'agk_webhook_read' },
    ]);
    expect(calls.deliveries).toEqual([
      {
        subscriptionId: 'missing',
        opts: { limit: 50, offset: 0 },
        token: 'agk_webhook_read',
      },
    ]);
    expect(html).toContain('Webhook subscription not found.');
    expect(html).toContain('webhook-subscriptions-table');
    expect(html).not.toContain('Selected subscription');
    expect(html).not.toContain('webhook-deliveries-table');
  });

  it('maps delivery-history API errors while keeping the subscriptions list', async () => {
    const { app, calls } = makeWebhookApp({
      deliveries: async () => {
        throw new RegistryApiError(
          'Delivery history unavailable.',
          500,
          'WEBHOOK_DELIVERY_FAILED',
        );
      },
    });
    const cookie = await login(app);

    const res = await app.request('/webhooks?subscription_id=revocations', {
      headers: { cookie },
    });
    expect(res.status).toBe(500);
    const html = await res.text();

    expect(calls.list).toHaveLength(1);
    expect(calls.get).toHaveLength(1);
    expect(calls.deliveries).toHaveLength(1);
    expect(html).toContain('Delivery history unavailable.');
    expect(html).toContain('webhook-subscriptions-table');
    expect(html).not.toContain('Selected subscription');
    expect(html).not.toContain('webhook-deliveries-table');
  });
});
