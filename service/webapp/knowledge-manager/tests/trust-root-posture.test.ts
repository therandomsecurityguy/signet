import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type RegistryApiClient,
  type TrustRootPosture,
  type TrustRootPostureKey,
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

const rotationSha = 'a'.repeat(64);

const trustedKey: TrustRootPostureKey = {
  key_ref: 'kms://trust/current',
  key_urn: 'urn:sg:public-key:kms-trust-current',
  algorithm: 'ed25519',
  trust_status: 'trusted',
  owner: 'Security team',
  valid_from: '2026-01-01T00:00:00.000Z',
  valid_to: '2026-12-31T00:00:00.000Z',
  days_until_expiry: 10,
  supersedes_key_ref: 'kms://trust/previous',
  rotation_evidence: [
    {
      artifact_urn: `urn:sg:artifact:sha256:${rotationSha}`,
      sha256: rotationSha,
      rotated_at: '2026-12-01T00:00:00.000Z',
    },
  ],
};

const revokedKey: TrustRootPostureKey = {
  key_ref: 'kms://trust/revoked',
  key_urn: 'urn:sg:public-key:kms-trust-revoked',
  algorithm: 'ecdsa-p256',
  trust_status: 'revoked',
  owner: 'Legacy',
  valid_from: '2025-01-01T00:00:00.000Z',
  valid_to: '2027-01-01T00:00:00.000Z',
  days_until_expiry: 300,
  revoked_at: '2026-06-01T00:00:00.000Z',
  rotation_evidence: [],
};

const supersededKey: TrustRootPostureKey = {
  key_ref: 'kms://trust/old',
  key_urn: 'urn:sg:public-key:kms-trust-old',
  algorithm: 'ed25519',
  trust_status: 'superseded',
  valid_from: '2025-01-01T00:00:00.000Z',
  superseded_by_key_ref: 'kms://trust/retired-successor',
  superseded_at: '2026-11-01T00:00:00.000Z',
  days_until_expiry: null,
  rotation_evidence: [],
};

const unboundedKey: TrustRootPostureKey = {
  key_ref: 'kms://trust/unbounded',
  key_urn: 'urn:sg:public-key:kms-trust-unbounded',
  algorithm: 'ed25519',
  trust_status: 'trusted',
  days_until_expiry: null,
  rotation_evidence: [],
};

const expiredKey: TrustRootPostureKey = {
  key_ref: 'kms://trust/expired',
  key_urn: 'urn:sg:public-key:kms-trust-expired',
  algorithm: 'ed25519',
  trust_status: 'trusted',
  owner: 'Security team',
  valid_from: '2024-01-01T00:00:00.000Z',
  valid_to: '2025-01-01T00:00:00.000Z',
  days_until_expiry: -5,
  rotation_evidence: [],
};

const postureFixture: TrustRootPosture = {
  evaluated_at: '2026-12-21T00:00:00.000Z',
  expiring_within_days: 30,
  keys: [trustedKey, expiredKey, supersededKey, revokedKey, unboundedKey],
  attention: [
    {
      key_ref: 'kms://trust/current',
      reason: 'expiring_soon',
      detail: 'expires in 10 day(s) (2026-12-31T00:00:00.000Z); register a successor with supersedes_key_ref',
    },
    {
      key_ref: 'kms://trust/expired',
      reason: 'expired',
      detail: 'valid_to 2025-01-01T00:00:00.000Z has passed; signatures attached inside the window still verify historically',
    },
    {
      key_ref: 'kms://trust/old',
      reason: 'superseded_without_successor',
      detail: 'successor kms://trust/retired-successor is not a live trusted key',
    },
    {
      key_ref: 'kms://trust/revoked',
      reason: 'revoked',
      detail: 'revoked at 2026-06-01T00:00:00.000Z',
    },
  ],
};

type PostureOptions = { expiringWithinDays?: number };

function makeTrustRootsApp(
  options: {
    getTrustRootPosture?: (opts?: PostureOptions) => Promise<TrustRootPosture>;
  } = {},
) {
  const calls: Array<{ method: 'getTrustRootPosture'; opts: PostureOptions | undefined }> = [];
  const registryApi = {
    getTrustRootPosture: async (opts?: PostureOptions) => {
      calls.push({ method: 'getTrustRootPosture', opts });
      if (options.getTrustRootPosture) return await options.getTrustRootPosture(opts);
      return opts?.expiringWithinDays !== undefined
        ? { ...postureFixture, expiring_within_days: opts.expiringWithinDays }
        : postureFixture;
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

describe('HttpRegistryApiClient trust-root posture', () => {
  const apiOrigin = 'https://api.example.test';

  it('builds exact query strings and omits unset filters', async () => {
    const seen: Array<{ url: string; method: string; headers: Headers }> = [];
    const client = new HttpRegistryApiClient({
      apiOrigin,
      accessServiceHeaders: {
        'CF-Access-Client-Id': 'st-id.access',
        'CF-Access-Client-Secret': 'st-secret',
      },
      fetchFn: (async (url: URL | string, init?: RequestInit) => {
        seen.push({
          url: String(url),
          method: init?.method ?? 'GET',
          headers: new Headers(init?.headers),
        });
        return new Response(JSON.stringify(postureFixture), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await expect(client.getTrustRootPosture()).resolves.toEqual(postureFixture);
    await expect(client.getTrustRootPosture({})).resolves.toEqual(postureFixture);
    await expect(client.getTrustRootPosture({ expiringWithinDays: 14 })).resolves.toEqual(
      postureFixture,
    );
    await expect(client.getTrustRootPosture({ expiringWithinDays: 365 })).resolves.toEqual(
      postureFixture,
    );

    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/public-keys/trust-root-posture`,
      `${apiOrigin}/v1/public-keys/trust-root-posture`,
      `${apiOrigin}/v1/public-keys/trust-root-posture?expiring_within_days=14`,
      `${apiOrigin}/v1/public-keys/trust-root-posture?expiring_within_days=365`,
    ]);
    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.headers.get('accept')).toBe('application/json');
      expect(entry.headers.get('authorization')).toBeNull();
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
      expect(entry.headers.get('cf-access-client-secret')).toBe('st-secret');
    }
  });
});

describe('GET /trust-roots', () => {
  it('renders the posture, attention list, keys, and GET-only filter form at the default window', async () => {
    const { app, calls } = makeTrustRootsApp();

    const res = await app.request('/trust-roots');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual([{ method: 'getTrustRootPosture', opts: {} }]);
    expect(html).toContain('<a class="nav-link" href="/trust-roots" aria-current="page">Trust roots</a>');
    expect(html).toContain('<form method="get" action="/trust-roots">');
    expect(html).toContain('name="expiring_within_days"');
    expect(html).toContain('type="number" min="1" max="365" step="1"');
    expect(html).toContain('placeholder="30"');
    expect(html).toContain('Apply window');
    expect(html).toContain('Reset window');
    expect(html).toContain('Nothing on this page registers, rotates, revokes, or writes keys');

    expect(html).toContain('Evaluated: 2026-12-21T00:00:00.000Z');
    expect(html).toContain('Window: 30 day(s)');
    expect(html).toContain('Keys: 5');
    expect(html).toContain('Attention: 4');
    expect(html).toContain('id="trust-root-attention-table"');
    expect(html).toContain('<span class="chip chip-warn">expiring_soon</span>');
    expect(html).toContain('<span class="chip chip-attention">expired</span>');
    expect(html).toContain('<span class="chip chip-attention">revoked</span>');
    expect(html).toContain(
      '<span class="chip chip-attention">superseded_without_successor</span>',
    );
    expect(html).toContain('expires in 10 day(s)');
    expect(html).toContain(
      'valid_to 2025-01-01T00:00:00.000Z has passed; signatures attached inside the window still verify historically',
    );
    expect(html).toContain('revoked at 2026-06-01T00:00:00.000Z');
    expect(html).toContain('successor kms://trust/retired-successor is not a live trusted key');

    expect(html).toContain('id="trust-root-keys-table"');
    for (const value of [
      'kms://trust/current',
      'urn:sg:public-key:kms-trust-current',
      'ed25519',
      'Security team',
      '2026-01-01T00:00:00.000Z',
      '2026-12-31T00:00:00.000Z',
      'kms://trust/previous',
      'urn:sg:artifact:sha256:' + rotationSha,
      '2026-12-01T00:00:00.000Z',
      'kms://trust/revoked',
      'ecdsa-p256',
      'Legacy',
      'kms://trust/old',
      'kms://trust/retired-successor',
      'kms://trust/unbounded',
      'urn:sg:public-key:kms-trust-unbounded',
      'kms://trust/expired',
      'urn:sg:public-key:kms-trust-expired',
    ]) {
      expect(html).toContain(value);
    }
    expect(html).toContain('/public-keys?key_ref=kms%3A%2F%2Ftrust%2Fcurrent');
    expect(html).toContain('<span class="state-badge published">trusted</span>');
    expect(html).toContain('<span class="state-badge revoked">revoked</span>');
    expect(html).toContain('<span class="state-badge draft">superseded</span>');
    expect(html).toContain('supersedes <code>kms://trust/previous</code>');
    expect(html).toContain('superseded by <code>kms://trust/retired-successor</code>');
    expect(html).toContain('<span class="muted">unbounded</span>');
    expect(html).toContain('revoked 2026-06-01T00:00:00.000Z');
    expect(html).toContain('superseded 2026-11-01T00:00:00.000Z');
    expect(html).toContain('<code>10</code>');
    expect(html).toContain('<code>300</code>');
    expect(html).toContain('<code>-5</code>');
    expect(html).toContain('aaaaaaaaaaaa…');

    // Anonymous page: only the GET query form is present; no write controls.
    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/trust-roots">']);
    expect(html).toContain('no write or key-management controls are exposed');
    expect(html).not.toContain('action="/v1/public-keys"');
    expect(html).not.toContain('>Revoke<');
    expect(html).not.toContain('>Register key<');
    expect(html).not.toContain('>Rotate<');

    const post = await app.request('/trust-roots', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls).toHaveLength(1);
  });

  it('forwards valid expiry windows and retains the selected value', async () => {
    const { app, calls } = makeTrustRootsApp();

    const res = await app.request('/trust-roots?expiring_within_days=7');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual([
      { method: 'getTrustRootPosture', opts: { expiringWithinDays: 7 } },
    ]);
    expect(html).toContain(
      'name="expiring_within_days" type="number" min="1" max="365" step="1" value="7"',
    );
    expect(html).toContain('Window: 7 day(s)');
  });

  it('trims query values and treats whitespace-only input as the default window', async () => {
    const { app, calls } = makeTrustRootsApp();

    const trimmed = await app.request('/trust-roots?expiring_within_days=%207%20');
    expect(trimmed.status).toBe(200);
    const blank = await app.request('/trust-roots?expiring_within_days=%20%20');
    expect(blank.status).toBe(200);

    expect(calls).toEqual([
      { method: 'getTrustRootPosture', opts: { expiringWithinDays: 7 } },
      { method: 'getTrustRootPosture', opts: {} },
    ]);
  });

  it('accepts boundary windows 1 and 365', async () => {
    const { app, calls } = makeTrustRootsApp();

    const low = await app.request('/trust-roots?expiring_within_days=1');
    expect(low.status).toBe(200);
    const high = await app.request('/trust-roots?expiring_within_days=365');
    expect(high.status).toBe(200);

    expect(calls).toEqual([
      { method: 'getTrustRootPosture', opts: { expiringWithinDays: 1 } },
      { method: 'getTrustRootPosture', opts: { expiringWithinDays: 365 } },
    ]);
  });

  it.each(['0', '366', 'abc', '-1', '1.5', 'true', '1e2', '99999999999999999999'])(
    'rejects invalid expiring_within_days=%s locally with status 400 and no API call',
    async (raw) => {
      const { app, calls } = makeTrustRootsApp();

      const res = await app.request(
        `/trust-roots?expiring_within_days=${encodeURIComponent(raw)}`,
      );
      expect(res.status).toBe(400);
      const html = await res.text();

      expect(calls).toEqual([]);
      expect(html).toContain(
        'Trust-root expiry window (expiring_within_days) must be an integer between 1 and 365.',
      );
      expect(html).toContain(`value="${raw}"`);
      expect(html).toContain('<form method="get" action="/trust-roots">');
      expect(html).not.toContain('trust-root-keys-table');
    },
  );

  it('escapes invalid raw input values', async () => {
    const { app, calls } = makeTrustRootsApp();

    const res = await app.request(
      '/trust-roots?expiring_within_days=%3Cscript%3Ealert(1)%3C%2Fscript%3E',
    );
    expect(res.status).toBe(400);
    const html = await res.text();

    expect(calls).toEqual([]);
    expect(html).toContain('value="&lt;script&gt;alert(1)&lt;/script&gt;"');
    expect(html).not.toContain('<script>alert(1)</script>');
  });

  it('renders empty posture states without tables', async () => {
    const { app } = makeTrustRootsApp({
      getTrustRootPosture: async () => ({
        evaluated_at: '2026-12-21T00:00:00.000Z',
        expiring_within_days: 14,
        keys: [],
        attention: [],
      }),
    });

    const res = await app.request('/trust-roots?expiring_within_days=14');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).toContain('Window: 14 day(s)');
    expect(html).toContain('Keys: 0');
    expect(html).toContain('Attention: 0');
    expect(html).toContain('No trust-root attention items for this window.');
    expect(html).toContain('No public keys are registered.');
    expect(html).not.toContain('trust-root-attention-table');
    expect(html).not.toContain('trust-root-keys-table');
  });

  it('escapes hostile posture values including attributes and detail text', async () => {
    const hostileKey: TrustRootPostureKey = {
      ...trustedKey,
      key_ref: '"><script>alert(1)</script>',
      key_urn: '<script>alert(2)</script>',
      algorithm: '<script>alert(3)</script>',
      trust_status: '<script>alert(4)</script>',
      owner: '<script>alert(5)</script>',
      valid_from: '<script>alert(6)</script>',
      valid_to: '<script>alert(7)</script>',
      supersedes_key_ref: '<script>alert(8)</script>',
      superseded_by_key_ref: '<script>alert(9)</script>',
      superseded_at: '<script>alert(10)</script>',
      revoked_at: '<script>alert(11)</script>',
      rotation_evidence: [
        {
          artifact_urn: '<script>alert(12)</script>',
          sha256: '<script>alert(13)</script>',
          rotated_at: '<script>alert(14)</script>',
        },
      ],
    };
    const { app } = makeTrustRootsApp({
      getTrustRootPosture: async () => ({
        evaluated_at: '<script>alert(15)</script>',
        expiring_within_days: 12,
        keys: [hostileKey],
        attention: [
          {
            key_ref: '<script>alert(16)</script>',
            reason: 'expiring_soon',
            detail: '<script>alert(17)</script>',
          },
        ],
      }),
    });

    const res = await app.request('/trust-roots');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).not.toContain('<script>alert(');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).toContain('&lt;script&gt;alert(5)&lt;/script&gt;');
    expect(html).toContain('&lt;script&gt;alert(14)&lt;/script&gt;');
    expect(html).toContain('&lt;script&gt;alert(17)&lt;/script&gt;');
    expect(html).toContain(
      'data-copy="&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"',
    );
  });

  it('maps API errors and preserves the selected window in the error render', async () => {
    const { app, calls } = makeTrustRootsApp({
      getTrustRootPosture: async () => {
        throw new RegistryApiError(
          'Trust-root posture unavailable.',
          503,
          'TRUST_ROOT_POSTURE_UNAVAILABLE',
        );
      },
    });

    const res = await app.request('/trust-roots?expiring_within_days=7');
    expect(res.status).toBe(503);
    const html = await res.text();

    expect(calls).toEqual([
      { method: 'getTrustRootPosture', opts: { expiringWithinDays: 7 } },
    ]);
    expect(html).toContain('Trust-root posture unavailable.');
    expect(html).toContain('value="7"');
    expect(html).toContain('<form method="get" action="/trust-roots">');
    expect(html).not.toContain('trust-root-keys-table');
    expect(html).not.toContain('trust-root-attention-table');
  });
});
