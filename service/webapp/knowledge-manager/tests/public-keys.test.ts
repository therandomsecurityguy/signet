import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type RegistryApiClient,
  type TrustedPublicKeyDetails,
  type TrustedPublicKeySummary,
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

const keySummaryFixture: TrustedPublicKeySummary = {
  key_urn: 'urn:sg:public-key:kms-registry-key',
  key_ref: 'kms://registry/key',
  algorithm: 'ed25519',
  trust_status: 'trusted',
  owner: 'security-team',
};

const secondKeySummary: TrustedPublicKeySummary = {
  key_urn: 'urn:sg:public-key:kms-registry-old',
  key_ref: 'kms://registry/old',
  algorithm: 'ml-dsa-65',
  trust_status: 'revoked',
};

const keyDetailsFixture: TrustedPublicKeyDetails = {
  public_key: {
    urn: 'urn:sg:public-key:kms-registry-key',
    properties: {
      key_ref: 'kms://registry/key',
      key_urn: 'urn:sg:public-key:kms-registry-key',
      algorithm: 'ed25519',
      trust_status: 'trusted',
      owner: 'security-team',
      public_key_pem: '-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----',
      valid_from: '2026-01-01T00:00:00.000Z',
    },
  },
  artifacts: [
    {
      artifact_urn: `urn:sg:artifact:sha256:${'a'.repeat(64)}`,
      sha256: 'a'.repeat(64),
    },
    { artifact_urn: 'urn:sg:artifact:sha256:missing' },
  ],
};

type ListOptions = { limit?: number; offset?: number };

function makePublicKeysApp(
  options: {
    list?: (
      opts?: ListOptions,
    ) => Promise<{ public_keys: TrustedPublicKeySummary[] }>;
    get?: (keyRef: string) => Promise<TrustedPublicKeyDetails>;
  } = {},
) {
  const calls = {
    list: [] as Array<{ opts: ListOptions | undefined }>,
    get: [] as Array<{ keyRef: string }>,
  };
  const registryApi = {
    listPublicKeys: async (opts?: ListOptions) => {
      calls.list.push({ opts });
      if (options.list) return await options.list(opts);
      return { public_keys: [keySummaryFixture, secondKeySummary] };
    },
    getPublicKey: async (keyRef: string) => {
      calls.get.push({ keyRef });
      if (options.get) return await options.get(keyRef);
      return keyDetailsFixture;
    },
  } as unknown as RegistryApiClient;
  const app = buildApp({
    env,
    registryApi,
    semanticTurkey: {
      listProjects: async () => ({ status: 'not_configured', projects: [] }),
    } satisfies SemanticTurkeyClient,
    sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
  });
  return { app, calls };
}

describe('HttpRegistryApiClient public key record reads', () => {
  const apiOrigin = 'https://api.example.test';

  it('GETs public key lists and encoded key records with CF headers', async () => {
    const seen: Array<{ url: string; method: string; headers: Headers }> = [];
    const client = new HttpRegistryApiClient({
      apiOrigin,
      accessServiceHeaders: {
        'CF-Access-Client-Id': 'st-id.access',
        'CF-Access-Client-Secret': 'st-secret',
      },
      fetchFn: (async (input: URL | string, init?: RequestInit) => {
        const url = String(input);
        seen.push({
          url,
          method: init?.method ?? 'GET',
          headers: new Headers(init?.headers),
        });
        if (new URL(url).pathname === '/v1/public-keys') {
          return new Response(JSON.stringify({ public_keys: [keySummaryFixture] }), {
            status: 200,
          });
        }
        return new Response(JSON.stringify(keyDetailsFixture), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await expect(client.listPublicKeys()).resolves.toEqual({
      public_keys: [keySummaryFixture],
    });
    await expect(client.listPublicKeys({ limit: 10, offset: 2 })).resolves.toEqual({
      public_keys: [keySummaryFixture],
    });
    await expect(client.getPublicKey('kms://registry/key with/slash')).resolves.toEqual(
      keyDetailsFixture,
    );

    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/public-keys`,
      `${apiOrigin}/v1/public-keys?limit=10&offset=2`,
      `${apiOrigin}/v1/public-keys/kms%3A%2F%2Fregistry%2Fkey%20with%2Fslash`,
    ]);
    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.headers.get('accept')).toBe('application/json');
      expect(entry.headers.get('authorization')).toBeNull();
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
      expect(entry.headers.get('cf-access-client-secret')).toBe('st-secret');
    }
  });

  it('maps missing-key errors to RegistryApiError', async () => {
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(
          JSON.stringify({
            error: {
              code: 'PUBLIC_KEY_NOT_FOUND',
              message: 'Trusted public key not found.',
            },
          }),
          { status: 404, headers: { 'content-type': 'application/json' } },
        )) as unknown as typeof fetch,
    });

    const promise = client.getPublicKey('missing');
    await expect(promise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(promise).rejects.toMatchObject({
      status: 404,
      code: 'PUBLIC_KEY_NOT_FOUND',
      message: 'Trusted public key not found.',
    });
  });
});

describe('GET /public-keys', () => {
  it('lists trusted public keys with the default bounded page and a GET-only form', async () => {
    const { app, calls } = makePublicKeysApp();

    const res = await app.request('/public-keys');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.list).toEqual([{ opts: { limit: 100, offset: 0 } }]);
    expect(calls.get).toEqual([]);
    expect(html).toContain(
      '<a class="nav-link" href="/public-keys" aria-current="page">Public keys</a>',
    );
    expect(html).toContain('<form method="get" action="/public-keys">');
    expect(html).toContain('name="key_ref"');
    expect(html).toContain('type="text" maxlength="500"');
    expect(html).toContain('name="limit"');
    expect(html).toContain('min="1" max="500" step="1"');
    expect(html).toContain('placeholder="100"');
    expect(html).toContain('name="offset"');
    expect(html).toContain('type="number" min="0" step="1"');
    expect(html).toContain('Nothing on this page registers, rotates, or revokes keys');
    expect(html).toContain('id="public-keys-table"');
    expect(html).toContain('kms://registry/key');
    expect(html).toContain('urn:sg:public-key:kms-registry-key');
    expect(html).toContain('<code>ed25519</code>');
    expect(html).toContain('<code>ml-dsa-65</code>');
    expect(html).toContain('<span class="state-badge published">trusted</span>');
    expect(html).toContain('<span class="state-badge revoked">revoked</span>');
    expect(html).toContain('security-team');
    expect(html).toContain('/public-keys?key_ref=kms%3A%2F%2Fregistry%2Fkey');
    expect(html).not.toContain('Selected public key');

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/public-keys">']);
    expect(html).not.toContain('action="/v1/public-keys"');
    expect(html).not.toContain('>Register<');
    expect(html).not.toContain('>Rotate<');
    expect(html).not.toContain('>Revoke<');
    expect(html).not.toContain('method="post"');

    const post = await app.request('/public-keys', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls.list).toHaveLength(1);
  });

  it('renders a selected public key record with properties and linked artifacts', async () => {
    const { app, calls } = makePublicKeysApp();

    const res = await app.request(
      '/public-keys?key_ref=kms%3A%2F%2Fregistry%2Fkey&limit=25&offset=5',
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.list).toEqual([{ opts: { limit: 25, offset: 5 } }]);
    expect(calls.get).toEqual([{ keyRef: 'kms://registry/key' }]);

    expect(html).toContain('Selected public key <code>kms://registry/key</code>');
    expect(html).toContain('Public key URN <code>urn:sg:public-key:kms-registry-key</code>');
    expect(html).toContain('<span class="state-badge published">trusted</span>');
    expect(html).toContain('public_key_pem');
    expect(html).toContain('-----BEGIN PUBLIC KEY-----');
    expect(html).toContain('security-team');
    expect(html).toContain('2026-01-01T00:00:00.000Z');
    expect(html).toContain('id="public-key-artifacts-table"');
    expect(html).toContain(`urn:sg:artifact:sha256:${'a'.repeat(64)}`);
    expect(html).toContain('aaaaaaaaaaaa…');
    expect(html).toContain('urn:sg:artifact:sha256:missing');
    expect(html).toContain('<a role="button" class="secondary" href="/public-keys">Clear selection</a>');

    expect(html).toContain('value="kms://registry/key"');
    expect(html).toContain('value="25"');
    expect(html).toContain('value="5"');
  });

  it('defaults pagination when selected, trims inputs, and accepts 500-char/1/500/0 boundaries', async () => {
    const { app, calls } = makePublicKeysApp();

    const defaulted = await app.request('/public-keys?key_ref=kms%3A%2F%2Fregistry%2Fkey');
    expect(defaulted.status).toBe(200);

    const trimmed = await app.request(
      '/public-keys?key_ref=%20kms%3A%2F%2Fregistry%2Fkey%20&limit=%201%20&offset=%200%20',
    );
    expect(trimmed.status).toBe(200);
    const trimmedHtml = await trimmed.text();
    expect(trimmedHtml).toContain('value="kms://registry/key"');
    expect(trimmedHtml).toContain('value="1"');
    expect(trimmedHtml).toContain('value="0"');

    const longKeyRef = 'k'.repeat(500);
    const longKey = await app.request(`/public-keys?key_ref=${longKeyRef}`);
    expect(longKey.status).toBe(200);

    const highLimit = await app.request('/public-keys?limit=500');
    expect(highLimit.status).toBe(200);

    expect(calls.list).toEqual([
      { opts: { limit: 100, offset: 0 } },
      { opts: { limit: 1, offset: 0 } },
      { opts: { limit: 100, offset: 0 } },
      { opts: { limit: 500, offset: 0 } },
    ]);
    expect(calls.get).toEqual([
      { keyRef: 'kms://registry/key' },
      { keyRef: 'kms://registry/key' },
      { keyRef: longKeyRef },
    ]);
  });

  it('renders empty public key and empty-record states with fallback key reference', async () => {
    const { app } = makePublicKeysApp({
      list: async () => ({ public_keys: [] }),
      get: async () => ({
        public_key: {
          urn: 'urn:sg:public-key:fallback',
          properties: {},
        },
        artifacts: [],
      }),
    });

    const emptyList = await app.request('/public-keys');
    expect(emptyList.status).toBe(200);
    const emptyListHtml = await emptyList.text();
    expect(emptyListHtml).toContain('No trusted public keys are registered.');
    expect(emptyListHtml).not.toContain('id="public-keys-table"');

    const emptyRecord = await app.request('/public-keys?key_ref=fallback');
    expect(emptyRecord.status).toBe(200);
    const emptyRecordHtml = await emptyRecord.text();
    expect(emptyRecordHtml).toContain('Selected public key <code>fallback</code>');
    expect(emptyRecordHtml).toContain('No properties.');
    expect(emptyRecordHtml).toContain('No linked artifacts recorded.');
    expect(emptyRecordHtml).not.toContain('id="public-key-artifacts-table"');
  });

  it('escapes hostile public-key summaries, properties, and artifact references', async () => {
    const hostileSummary: TrustedPublicKeySummary = {
      key_ref: '"><script>alert(1)</script>',
      key_urn: '<script>alert(2)</script>',
      algorithm: '<script>alert(3)</script>',
      trust_status: '<script>alert(4)</script>',
      owner: '<script>alert(5)</script>',
    };
    const hostileDetails: TrustedPublicKeyDetails = {
      public_key: {
        urn: '<script>alert(6)</script>',
        properties: {
          key_ref: '"><script>alert(7)</script>',
          trust_status: '<script>alert(8)</script>',
          custom: '<script>alert(9)</script>',
          quoted: '"><script>alert(10)</script>',
        },
      },
      artifacts: [
        {
          artifact_urn: '"><script>alert(11)</script>',
          sha256: '<script>alert(12)</script>',
        },
      ],
    };
    const { app } = makePublicKeysApp({
      list: async () => ({ public_keys: [hostileSummary] }),
      get: async () => hostileDetails,
    });

    const res = await app.request('/public-keys?key_ref=hostile');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).not.toContain('<script>alert(');
    for (const marker of [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]) {
      expect(html).toContain(`&lt;script&gt;alert(${marker})&lt;/script&gt;`);
    }
    expect(html).toContain('data-copy="&quot;&gt;&lt;script&gt;alert(11)&lt;/script&gt;"');
  });

  it('rejects overlong key_ref, invalid limit/offset, and joined hostile errors locally', async () => {
    const { app, calls } = makePublicKeysApp();

    const overlong = 'k'.repeat(501);
    const overlongRes = await app.request(`/public-keys?key_ref=${overlong}`);
    expect(overlongRes.status).toBe(400);
    const overlongHtml = await overlongRes.text();
    expect(overlongHtml).toContain('Key reference must be at most 500 characters.');
    expect(overlongHtml).toContain(`value="${overlong}"`);

    for (const raw of ['0', '501', 'abc', '-1', '1.5', 'true', '1e2', '99999999999999999999']) {
      const res = await app.request(`/public-keys?limit=${encodeURIComponent(raw)}`);
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain('Limit must be an integer between 1 and 500.');
      expect(html).toContain(`value="${raw}"`);
    }

    for (const raw of ['-1', 'abc', '1.5', 'true', '1e2', '99999999999999999999']) {
      const res = await app.request(`/public-keys?offset=${encodeURIComponent(raw)}`);
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain('Offset must be an integer of 0 or greater.');
      expect(html).toContain(`value="${raw}"`);
    }

    const hostileKeyRef = `"><script>alert(1)</script>${'x'.repeat(500)}`;
    const joined = await app.request(
      `/public-keys?key_ref=${encodeURIComponent(hostileKeyRef)}&limit=501&offset=%3Cscript%3Ealert(2)%3C%2Fscript%3E`,
    );
    expect(joined.status).toBe(400);
    const joinedHtml = await joined.text();
    expect(joinedHtml).toContain('Key reference must be at most 500 characters.');
    expect(joinedHtml).toContain('Limit must be an integer between 1 and 500.');
    expect(joinedHtml).toContain('Offset must be an integer of 0 or greater.');
    expect(joinedHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(joinedHtml).toContain('value="&lt;script&gt;alert(2)&lt;/script&gt;"');
    expect(joinedHtml).not.toContain('<script>alert(');
    expect(calls.list).toEqual([]);
    expect(calls.get).toEqual([]);
  });

  it('maps list and missing-selected-key errors while retaining the list on selected 404', async () => {
    const listFailure = makePublicKeysApp({
      list: async () => {
        throw new RegistryApiError(
          'Public key store unavailable.',
          503,
          'PUBLIC_KEY_STORE_UNAVAILABLE',
        );
      },
    });
    const listRes = await listFailure.app.request('/public-keys?limit=25');
    expect(listRes.status).toBe(503);
    const listHtml = await listRes.text();
    expect(listHtml).toContain('Public key store unavailable.');
    expect(listHtml).toContain('value="25"');
    expect(listHtml).not.toContain('id="public-keys-table"');
    expect(listHtml).not.toContain('Selected public key');

    const missing = makePublicKeysApp({
      get: async () => {
        throw new RegistryApiError(
          'Trusted public key not found.',
          404,
          'PUBLIC_KEY_NOT_FOUND',
        );
      },
    });
    const missRes = await missing.app.request('/public-keys?key_ref=missing');
    expect(missRes.status).toBe(404);
    const missHtml = await missRes.text();
    expect(missHtml).toContain('Trusted public key not found.');
    expect(missHtml).toContain('id="public-keys-table"');
    expect(missHtml).not.toContain('Selected public key');
    expect(missHtml).toContain('value="missing"');
    expect(missing.calls.list).toHaveLength(1);
    expect(missing.calls.get).toEqual([{ keyRef: 'missing' }]);

    const unavailable = makePublicKeysApp({
      get: async () => {
        throw new RegistryApiError(
          'Public key detail store unavailable.',
          503,
          'PUBLIC_KEY_STORE_UNAVAILABLE',
        );
      },
    });
    const unavailableRes = await unavailable.app.request('/public-keys?key_ref=selected&limit=10');
    expect(unavailableRes.status).toBe(503);
    const unavailableHtml = await unavailableRes.text();
    expect(unavailableHtml).toContain('Public key detail store unavailable.');
    expect(unavailableHtml).toContain('id="public-keys-table"');
    expect(unavailableHtml).not.toContain('Selected public key');
    expect(unavailableHtml).toContain('value="selected"');
    expect(unavailableHtml).toContain('value="10"');
  });

  it('shows the requested key reference in the selected heading and tolerates lone surrogates in links', async () => {
    const { app } = makePublicKeysApp({
      list: async () => ({
        public_keys: [
          {
            ...keySummaryFixture,
            key_ref: 'kms://registry/\uD800',
          },
        ],
      }),
      get: async () => ({
        public_key: {
          urn: 'urn:sg:public-key:requested',
          properties: {
            key_ref: 'kms://registry/different-property',
            trust_status: 'trusted',
          },
        },
        artifacts: [],
      }),
    });

    const listRes = await app.request('/public-keys');
    expect(listRes.status).toBe(200);
    const listHtml = await listRes.text();
    expect(listHtml).toContain('/public-keys?key_ref=kms%3A%2F%2Fregistry%2F%EF%BF%BD');

    const detailRes = await app.request('/public-keys?key_ref=kms%3A%2F%2Fregistry%2Frequested');
    expect(detailRes.status).toBe(200);
    const detailHtml = await detailRes.text();
    expect(detailHtml).toContain('Selected public key <code>kms://registry/requested</code>');
    expect(detailHtml).toContain('kms://registry/different-property');
  });
});
