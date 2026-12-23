import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type ApiKeySummary,
  type RegistryApiClient,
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

const activeKey: ApiKeySummary = {
  key_id: 'key_active',
  owner_label: 'ci-runner',
  namespace_id: 'global',
  scopes: ['read', 'write'],
  created_at: '2026-01-01T00:00:00.000Z',
  expires_at: '2099-01-01T00:00:00.000Z',
  last_used_at: '2026-06-01T00:00:00.000Z',
  created_by: 'admin-user',
  revoked_at: null,
};

const expiredKey: ApiKeySummary = {
  key_id: 'key_expired',
  owner_label: 'legacy-bot',
  namespace_id: 'platform',
  scopes: ['read'],
  created_at: '2025-01-01T00:00:00.000Z',
  expires_at: '2000-01-01T00:00:00.000Z',
  last_used_at: null,
  created_by: null,
  revoked_at: null,
};

const revokedKey: ApiKeySummary = {
  key_id: 'key_revoked',
  owner_label: 'former-bot',
  namespace_id: 'security',
  scopes: ['lifecycle', 'publications:write'],
  created_at: '2026-02-01T00:00:00.000Z',
  expires_at: null,
  last_used_at: '2026-03-01T00:00:00.000Z',
  created_by: 'other-admin',
  revoked_at: '2026-04-01T00:00:00.000Z',
};

function makeApiKeysApp(
  options: {
    list?: (token: string) => Promise<{ api_keys: ApiKeySummary[] }>;
  } = {},
) {
  const calls = { list: [] as string[] };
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
    listApiKeys: async (token: string) => {
      calls.list.push(token);
      if (options.list) return await options.list(token);
      return { api_keys: [activeKey, expiredKey, revokedKey] };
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
      api_token: 'agk_api_keys_admin',
      return_to: '/api-keys',
    }).toString(),
  });
  expect(res.status).toBe(303);
  const cookie = res.headers.get('set-cookie') ?? '';
  expect(cookie).toContain(`${env.SESSION_COOKIE_NAME}=`);
  return cookie.split(';')[0] ?? '';
}

describe('HttpRegistryApiClient api-key reads', () => {
  const apiOrigin = 'https://api.example.test';

  it('GETs api-key metadata with bearer auth and CF headers', async () => {
    const seen: Array<{ url: string; method: string; headers: Headers }> = [];
    const client = new HttpRegistryApiClient({
      apiOrigin,
      accessServiceHeaders: {
        'CF-Access-Client-Id': 'st-id.access',
        'CF-Access-Client-Secret': 'st-secret',
      },
      fetchFn: (async (input: URL | string, init?: RequestInit) => {
        seen.push({
          url: String(input),
          method: init?.method ?? 'GET',
          headers: new Headers(init?.headers),
        });
        return new Response(JSON.stringify({ api_keys: [activeKey] }), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await expect(client.listApiKeys('agk_api_keys_admin')).resolves.toEqual({
      api_keys: [activeKey],
    });
    expect(seen).toHaveLength(1);
    expect(seen[0]?.url).toBe(`${apiOrigin}/v1/api-keys`);
    expect(seen[0]?.method).toBe('GET');
    expect(seen[0]?.headers.get('accept')).toBe('application/json');
    expect(seen[0]?.headers.get('authorization')).toBe('Bearer agk_api_keys_admin');
    expect(seen[0]?.headers.get('cf-access-client-id')).toBe('st-id.access');
    expect(seen[0]?.headers.get('cf-access-client-secret')).toBe('st-secret');
  });

  it('maps admin-forbidden errors to RegistryApiError', async () => {
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(
          JSON.stringify({
            error: { code: 'AUTH_FORBIDDEN', message: 'Admin access is required.' },
          }),
          { status: 403, headers: { 'content-type': 'application/json' } },
        )) as unknown as typeof fetch,
    });

    const promise = client.listApiKeys('agk_not_admin');
    await expect(promise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(promise).rejects.toMatchObject({
      status: 403,
      code: 'AUTH_FORBIDDEN',
      message: 'Admin access is required.',
    });
  });
});

describe('GET /api-keys', () => {
  it('shows the sign-in notice without calling the API for anonymous visitors', async () => {
    const { app, calls } = makeApiKeysApp();

    const res = await app.request('/api-keys');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.list).toEqual([]);
    expect(html).toContain(
      '<a class="nav-link" href="/api-keys" aria-current="page">API keys</a>',
    );
    expect(html).toContain('Read-only API key metadata');
    expect(html).toContain('Sign in as an administrator to inspect API key metadata.');
    expect(html).not.toContain('<form method="get" action="/api-keys">');
    expect(html).not.toContain('id="api-keys-table"');
    expect(html).not.toContain('id="api-key-detail"');
    expect(html).not.toContain('method="post" action="/api-keys"');

    const post = await app.request('/api-keys', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls.list).toEqual([]);
  });

  it('lists api-key metadata for an authenticated session using the session bearer token', async () => {
    const { app, calls } = makeApiKeysApp();
    const cookie = await login(app);

    const res = await app.request('/api-keys', { headers: { cookie } });
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.list).toEqual(['agk_api_keys_admin']);
    expect(html).toContain('<form method="get" action="/api-keys">');
    expect(html).toContain('name="key_id"');
    expect(html).toContain('type="text" maxlength="200"');
    expect(html).toContain('id="api-keys-table"');
    expect(html).toContain('3 API key records returned');
    expect(html).toContain('key_active');
    expect(html).toContain('ci-runner');
    expect(html).toContain('<code>global</code>');
    expect(html).toContain('<code>read</code>');
    expect(html).toContain('<code>write</code>');
    expect(html).toContain('<span class="state-badge published">active</span>');
    expect(html).toContain('<span class="state-badge pending">expired</span>');
    expect(html).toContain('<span class="state-badge revoked">revoked</span>');
    expect(html).toContain('key_expired');
    expect(html).toContain('legacy-bot');
    expect(html).toContain('key_revoked');
    expect(html).toContain('security');
    expect(html).toContain('/api-keys?key_id=key_active');
    expect(html).toContain('2099-01-01T00:00:00.000Z');
    expect(html).toContain('2026-06-01T00:00:00.000Z');
    expect(html).not.toContain('id="api-key-detail"');
    expect(html).not.toContain('agk_key_active_');

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags.filter((tag) => tag.includes('/api-keys'))).toEqual([
      '<form method="get" action="/api-keys">',
    ]);
    expect(html).not.toContain('method="post" action="/api-keys"');
    expect(html).not.toContain('>Create key<');
    expect(html).not.toContain('>Rotate<');
    expect(html).not.toContain('>Revoke<');

    const post = await app.request('/api-keys', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls.list).toHaveLength(1);
  });

  it('renders exact key metadata for a selected key_id and treats blank values as absent', async () => {
    const { app, calls } = makeApiKeysApp();
    const cookie = await login(app);

    const padded = await app.request(
      `/api-keys?key_id=${encodeURIComponent(' key_active ')}`,
      { headers: { cookie } },
    );
    expect(padded.status).toBe(200);
    const html = await padded.text();

    expect(calls.list).toEqual(['agk_api_keys_admin']);
    expect(html).toContain('id="api-keys-table"');
    expect(html).toContain('id="api-key-detail"');
    expect(html).toContain('API key <code>key_active</code>');
    expect(html).toContain('Owner label');
    expect(html).toContain('ci-runner');
    expect(html).toContain('Namespace');
    expect(html).toContain('Scopes');
    expect(html).toContain('Created at');
    expect(html).toContain('2026-01-01T00:00:00.000Z');
    expect(html).toContain('Expires at');
    expect(html).toContain('2099-01-01T00:00:00.000Z');
    expect(html).toContain('Last used at');
    expect(html).toContain('Created by');
    expect(html).toContain('admin-user');
    expect(html).toContain('Revoked at');
    expect(html).toContain('Metadata only: key secrets are never returned by the list endpoint or rendered here.');
    expect(html).toContain('href="/api-keys">Clear selection</a>');
    expect(html).toContain('value="key_active"');

    const blank = await app.request('/api-keys?key_id=%20', { headers: { cookie } });
    expect(blank.status).toBe(200);
    const blankHtml = await blank.text();
    expect(calls.list).toEqual(['agk_api_keys_admin', 'agk_api_keys_admin']);
    expect(blankHtml).toContain('id="api-keys-table"');
    expect(blankHtml).not.toContain('id="api-key-detail"');

    const empty = makeApiKeysApp({ list: async () => ({ api_keys: [] }) });
    const emptyCookie = await login(empty.app);
    const emptyRes = await empty.app.request('/api-keys', { headers: { cookie: emptyCookie } });
    expect(emptyRes.status).toBe(200);
    const emptyHtml = await emptyRes.text();
    expect(emptyHtml).toContain('0 API key records returned');
    expect(emptyHtml).toContain('No API key records returned.');
    expect(emptyHtml).not.toContain('id="api-keys-table"');
  });

  it('rejects overlong key filters locally without calling the API and escapes hostile input', async () => {
    const { app, calls } = makeApiKeysApp();
    const cookie = await login(app);

    const boundary = 'k'.repeat(200);
    const boundaryRes = await app.request(
      `/api-keys?key_id=${boundary}`,
      { headers: { cookie } },
    );
    expect(boundaryRes.status).toBe(404);
    expect(calls.list).toEqual(['agk_api_keys_admin']);
    expect(await boundaryRes.text()).toContain('API key not found.');

    const hostile = `${'<script>alert(1)</script>'}${'x'.repeat(201)}`;
    const hostileRes = await app.request(
      `/api-keys?key_id=${encodeURIComponent(hostile)}`,
      { headers: { cookie } },
    );
    expect(hostileRes.status).toBe(400);
    const html = await hostileRes.text();
    expect(html).toContain('Key ID must be at most 200 characters.');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).not.toContain('id="api-keys-table"');
    expect(calls.list).toHaveLength(1);

    const anonymousInvalid = await app.request('/api-keys?key_id=%20%20');
    expect(anonymousInvalid.status).toBe(200);
    const anonymousLong = await app.request(
      `/api-keys?key_id=${'k'.repeat(201)}`,
    );
    expect(anonymousLong.status).toBe(400);
    expect(calls.list).toHaveLength(1);
  });

  it('maps missing selected keys with retained list, admin failures, and unavailable errors', async () => {
    const { app, calls } = makeApiKeysApp();
    const cookie = await login(app);

    const missingRes = await app.request('/api-keys?key_id=key_missing', {
      headers: { cookie },
    });
    expect(missingRes.status).toBe(404);
    const missingHtml = await missingRes.text();
    expect(calls.list).toEqual(['agk_api_keys_admin']);
    expect(missingHtml).toContain('API key not found.');
    expect(missingHtml).toContain('id="api-keys-table"');
    expect(missingHtml).not.toContain('id="api-key-detail"');
    expect(missingHtml).toContain('value="key_missing"');

    const forbidden = makeApiKeysApp({
      list: async () => {
        throw new RegistryApiError('Admin access is required.', 403, 'AUTH_FORBIDDEN');
      },
    });
    const forbiddenCookie = await login(forbidden.app);
    const forbiddenRes = await forbidden.app.request('/api-keys', {
      headers: { cookie: forbiddenCookie },
    });
    expect(forbiddenRes.status).toBe(403);
    const forbiddenHtml = await forbiddenRes.text();
    expect(forbiddenHtml).toContain('Admin access is required.');
    expect(forbiddenHtml).not.toContain('id="api-keys-table"');

    const unavailable = makeApiKeysApp({
      list: async () => {
        throw new RegistryApiError('API key store unavailable.', 503, 'API_KEYS_UNAVAILABLE');
      },
    });
    const unavailableCookie = await login(unavailable.app);
    const unavailableRes = await unavailable.app.request('/api-keys', {
      headers: { cookie: unavailableCookie },
    });
    expect(unavailableRes.status).toBe(503);
    const unavailableHtml = await unavailableRes.text();
    expect(unavailableHtml).toContain('API key store unavailable.');
    expect(unavailableHtml).not.toContain('id="api-keys-table"');
  });

  it('escapes hostile metadata fields in the list, detail, and data-copy attributes', async () => {
    const hostileKey: ApiKeySummary = {
      key_id: '<script>alert(1)</script>',
      owner_label: '<script>alert(2)</script>',
      namespace_id: '<script>alert(3)</script>',
      scopes: ['<script>alert(4)</script>'],
      created_at: '<script>alert(5)</script>',
      expires_at: '<script>alert(6)</script>',
      last_used_at: '<script>alert(7)</script>',
      created_by: '<script>alert(8)</script>',
      revoked_at: '<script>alert(9)</script>',
    };
    const hostile = makeApiKeysApp({ list: async () => ({ api_keys: [hostileKey] }) });
    const cookie = await login(hostile.app);

    const res = await hostile.app.request(
      `/api-keys?key_id=${encodeURIComponent(hostileKey.key_id)}`,
      { headers: { cookie } },
    );
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).not.toContain('<script>alert(');
    for (let marker = 1; marker <= 9; marker += 1) {
      expect(html).toContain(`&lt;script&gt;alert(${marker})&lt;/script&gt;`);
    }
    expect(html).toContain('data-copy="&lt;script&gt;alert(1)&lt;/script&gt;"');
    expect(html).toContain('id="api-key-detail"');
  });
});
