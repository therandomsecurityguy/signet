import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type AdvisoryRecord,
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

const advisoryFixture: AdvisoryRecord = {
  advisory_urn: 'urn:sg:advisory:GHSA-test-0001',
  advisory_sha256: 'd'.repeat(64),
  advisory_id: 'GHSA-test-0001',
  source: 'ghsa',
  severity: 'critical',
  summary: 'Remote code execution in demo skill.',
  published_at: '2026-12-19T00:00:00.000Z',
  references: ['https://example.test/advisories/GHSA-test-0001'],
  signer: 'threat-intel',
  key_ref: 'kms://trust/advisory',
  algorithm: 'ed25519',
  signature: 'base64:sig',
  signature_valid: true,
  mode: 'enforce',
  ingested_at: '2026-12-20T00:00:00.000Z',
  matches: [
    {
      publication_urn: 'urn:sg:skill-version:skill:demo@v1',
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:demo',
      version: 1,
      matched_by: 'artifact_sha256',
      status: 'published',
      outcome: 'revoked',
    },
    {
      publication_urn: 'urn:sg:agent-version:cursor:test@v2',
      entity_type: 'AGENT_VERSION',
      logical_key: 'cursor:test',
      version: 2,
      matched_by: 'identifier',
      status: 'certified',
      outcome: 'not_revocable',
    },
  ],
};

const reportAdvisoryFixture: AdvisoryRecord = {
  ...advisoryFixture,
  advisory_urn: 'urn:sg:advisory:GHSA-test-0002',
  advisory_sha256: 'e'.repeat(64),
  advisory_id: 'GHSA-test-0002',
  source: 'osv',
  severity: 'moderate',
  summary: 'Reported vulnerability in demo dependency.',
  signature_valid: false,
  mode: 'report',
  ingested_at: '2026-12-18T00:00:00.000Z',
  matches: [
    {
      publication_urn: 'urn:sg:skill-version:skill:other@v3',
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:other',
      version: 3,
      matched_by: 'identifier',
      status: 'validated',
      outcome: 'reported',
    },
  ],
};

type ListOptions = { limit?: number; offset?: number };

function makeAdvisoriesApp(
  options: {
    list?: (opts?: ListOptions) => Promise<{ advisories: AdvisoryRecord[] }>;
    get?: (advisoryId: string) => Promise<{ advisory: AdvisoryRecord }>;
  } = {},
) {
  const calls = {
    list: [] as Array<{ opts: ListOptions | undefined }>,
    get: [] as Array<{ advisoryId: string }>,
  };
  const registryApi = {
    listAdvisories: async (opts?: ListOptions) => {
      calls.list.push({ opts });
      if (options.list) return await options.list(opts);
      return { advisories: [advisoryFixture, reportAdvisoryFixture] };
    },
    getAdvisory: async (advisoryId: string) => {
      calls.get.push({ advisoryId });
      if (options.get) return await options.get(advisoryId);
      return { advisory: advisoryFixture };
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

describe('HttpRegistryApiClient advisory reads', () => {
  const apiOrigin = 'https://api.example.test';

  it('GETs advisory lists and details with encoded IDs and CF headers', async () => {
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
        const pathname = new URL(url).pathname;
        if (pathname === '/v1/advisories') {
          return new Response(JSON.stringify({ advisories: [advisoryFixture] }), { status: 200 });
        }
        return new Response(JSON.stringify({ advisory: advisoryFixture }), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await expect(client.listAdvisories()).resolves.toEqual({ advisories: [advisoryFixture] });
    await expect(client.listAdvisories({ limit: 10, offset: 2 })).resolves.toEqual({
      advisories: [advisoryFixture],
    });
    await expect(client.getAdvisory('GHSA/test 1')).resolves.toEqual({
      advisory: advisoryFixture,
    });

    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/advisories`,
      `${apiOrigin}/v1/advisories?limit=10&offset=2`,
      `${apiOrigin}/v1/advisories/GHSA%2Ftest%201`,
    ]);
    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.headers.get('accept')).toBe('application/json');
      expect(entry.headers.get('authorization')).toBeNull();
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
      expect(entry.headers.get('cf-access-client-secret')).toBe('st-secret');
    }
  });

  it('maps missing-advisory errors to RegistryApiError', async () => {
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(
          JSON.stringify({
            error: {
              code: 'ADVISORY_NOT_FOUND',
              message: 'Advisory not found.',
            },
          }),
          { status: 404, headers: { 'content-type': 'application/json' } },
        )) as unknown as typeof fetch,
    });

    const promise = client.getAdvisory('missing');
    await expect(promise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(promise).rejects.toMatchObject({
      status: 404,
      code: 'ADVISORY_NOT_FOUND',
      message: 'Advisory not found.',
    });
  });
});

describe('GET /advisories', () => {
  it('lists advisory records with the default bounded page and a GET-only form', async () => {
    const { app, calls } = makeAdvisoriesApp();

    const res = await app.request('/advisories');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.list).toEqual([{ opts: { limit: 100, offset: 0 } }]);
    expect(calls.get).toEqual([]);
    expect(html).toContain('<a class="nav-link" href="/advisories" aria-current="page">Advisories</a>');
    expect(html).toContain('<form method="get" action="/advisories">');
    expect(html).toContain('name="advisory_id"');
    expect(html).toContain('type="text" maxlength="200"');
    expect(html).toContain('name="limit"');
    expect(html).toContain('name="offset"');
    expect(html).toContain('min="1" max="200" step="1"');
    expect(html).toContain('placeholder="100"');
    expect(html).toContain('Nothing on this page ingests, signs, enforces, revokes, or otherwise writes advisories');
    expect(html).toContain('id="advisories-table"');
    expect(html).toContain('GHSA-test-0001');
    expect(html).toContain('urn:sg:advisory:GHSA-test-0001');
    expect(html).toContain('GHSA-test-0002');
    expect(html).toContain('ghsa');
    expect(html).toContain('osv');
    expect(html).toContain('<span class="state-badge revoked">critical</span>');
    expect(html).toContain('<span class="state-badge pending">moderate</span>');
    expect(html).toContain('<span class="chip">enforce</span>');
    expect(html).toContain('<span class="chip">report</span>');
    expect(html).toContain('<span class="state-badge published">valid</span>');
    expect(html).toContain('<span class="state-badge revoked">invalid</span>');
    expect(html).toContain('<code>2</code>');
    expect(html).toContain('<code>1</code>');
    expect(html).toContain('2026-12-20T00:00:00.000Z');
    expect(html).toContain('2026-12-18T00:00:00.000Z');
    expect(html).toContain('/advisories?advisory_id=GHSA-test-0001');
    expect(html).not.toContain('Selected advisory');

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/advisories">']);
    expect(html).not.toContain('action="/v1/advisories"');
    expect(html).not.toContain('>Ingest<');
    expect(html).not.toContain('>Enforce<');
    expect(html).not.toContain('method="post"');

    const post = await app.request('/advisories', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls.list).toHaveLength(1);
  });

  it('renders a selected advisory, signature state, references, and matched publications', async () => {
    const { app, calls } = makeAdvisoriesApp();

    const res = await app.request('/advisories?advisory_id=GHSA-test-0001&limit=25&offset=5');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.list).toEqual([{ opts: { limit: 25, offset: 5 } }]);
    expect(calls.get).toEqual([{ advisoryId: 'GHSA-test-0001' }]);

    expect(html).toContain('Selected advisory <code>GHSA-test-0001</code>');
    expect(html).toContain('Advisory URN');
    expect(html).toContain('urn:sg:advisory:GHSA-test-0001');
    expect(html).toContain('Advisory SHA-256');
    expect(html).toContain('dddddddddddd…');
    expect(html).toContain('Remote code execution in demo skill.');
    expect(html).toContain('https://example.test/advisories/GHSA-test-0001');
    expect(html).toContain('threat-intel');
    expect(html).toContain('kms://trust/advisory');
    expect(html).toContain('ed25519');
    expect(html).toContain('2026-12-19T00:00:00.000Z');
    expect(html).toContain('2026-12-20T00:00:00.000Z');
    expect(html).toContain('Signature valid');
    expect(html).toContain('<span class="state-badge published">valid</span>');
    expect(html).toContain('<span class="chip">enforce</span>');
    expect(html).toContain('id="advisory-matches-table"');
    expect(html).toContain('urn:sg:skill-version:skill:demo@v1');
    expect(html).toContain('skill:demo');
    expect(html).toContain('<code>1</code>');
    expect(html).toContain('SKILL_VERSION');
    expect(html).toContain('artifact_sha256');
    expect(html).toContain('published');
    expect(html).toContain('<span class="chip">revoked</span>');
    expect(html).toContain('urn:sg:agent-version:cursor:test@v2');
    expect(html).toContain('cursor:test');
    expect(html).toContain('AGENT_VERSION');
    expect(html).toContain('identifier');
    expect(html).toContain('certified');
    expect(html).toContain('<span class="chip chip-attention">not_revocable</span>');
    expect(html).toContain('<a role="button" class="secondary" href="/advisories">Clear selection</a>');

    expect(html).toContain('value="GHSA-test-0001"');
    expect(html).toContain('value="25"');
    expect(html).toContain('value="5"');
    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/advisories">']);
  });

  it('defaults the list to limit 100 and offset 0 when an advisory is selected without pagination', async () => {
    const { app, calls } = makeAdvisoriesApp();

    const res = await app.request('/advisories?advisory_id=GHSA-test-0001');
    expect(res.status).toBe(200);

    expect(calls.list).toEqual([{ opts: { limit: 100, offset: 0 } }]);
    expect(calls.get).toEqual([{ advisoryId: 'GHSA-test-0001' }]);
  });

  it('trims query values before validation and forwarding', async () => {
    const { app, calls } = makeAdvisoriesApp();

    const res = await app.request(
      '/advisories?advisory_id=%20GHSA-test-0001%20&limit=%2025%20&offset=%205%20',
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.list).toEqual([{ opts: { limit: 25, offset: 5 } }]);
    expect(calls.get).toEqual([{ advisoryId: 'GHSA-test-0001' }]);
    expect(html).toContain('value="GHSA-test-0001"');
    expect(html).toContain('value="25"');
    expect(html).toContain('value="5"');
  });

  it('accepts boundary pagination values 1, 200, offset 0, and a 200-character advisory id', async () => {
    const { app, calls } = makeAdvisoriesApp();

    const low = await app.request('/advisories?limit=1&offset=0');
    expect(low.status).toBe(200);
    const high = await app.request('/advisories?limit=200');
    expect(high.status).toBe(200);
    const longId = 'x'.repeat(200);
    const selected = await app.request(`/advisories?advisory_id=${longId}`);
    expect(selected.status).toBe(200);

    expect(calls.list).toEqual([
      { opts: { limit: 1, offset: 0 } },
      { opts: { limit: 200, offset: 0 } },
      { opts: { limit: 100, offset: 0 } },
    ]);
    expect(calls.get).toEqual([{ advisoryId: longId }]);
  });

  it('renders empty advisory and selected-match states', async () => {
    const { app } = makeAdvisoriesApp({
      list: async () => ({ advisories: [] }),
      get: async (advisoryId) => ({
        advisory: {
          advisory_urn: `urn:sg:advisory:${advisoryId}`,
          advisory_sha256: 'f'.repeat(64),
          advisory_id: advisoryId,
          source: 'osv',
          severity: 'low',
          summary: 'No affected publications.',
          references: [],
          signer: 'threat-intel',
          key_ref: 'kms://trust/advisory',
          algorithm: 'ed25519',
          signature: 'sig',
          signature_valid: false,
          mode: 'report',
          ingested_at: '2026-12-20T00:00:00.000Z',
          matches: [],
        },
      }),
    });

    const emptyList = await app.request('/advisories');
    expect(emptyList.status).toBe(200);
    const emptyListHtml = await emptyList.text();
    expect(emptyListHtml).toContain('No advisories are recorded.');
    expect(emptyListHtml).not.toContain('id="advisories-table"');

    const emptyMatches = await app.request('/advisories?advisory_id=GHSA-empty');
    expect(emptyMatches.status).toBe(200);
    const emptyMatchesHtml = await emptyMatches.text();
    expect(emptyMatchesHtml).toContain('No matched publications recorded.');
    expect(emptyMatchesHtml).not.toContain('id="advisory-matches-table"');
    expect(emptyMatchesHtml).toContain('<span class="state-badge revoked">invalid</span>');
    expect(emptyMatchesHtml).toContain(
      '<span class="kv-key">Published at</span><div class="kv-value"><span class="muted">—</span></div>',
    );
    expect(emptyMatchesHtml).toContain(
      '<span class="kv-key">References</span><div class="kv-value"><span class="muted">—</span></div>',
    );
  });

  it('escapes hostile advisory and match values including attributes', async () => {
    const hostileAdvisory: AdvisoryRecord = {
      ...advisoryFixture,
      advisory_id: '"><script>alert(1)</script>',
      advisory_urn: '<script>alert(2)</script>',
      advisory_sha256: '<script>alert(3)</script>',
      source: '<script>alert(4)</script>',
      summary: '<script>alert(5)</script>',
      published_at: '<script>alert(6)</script>',
      references: ['"><script>alert(7)</script>'],
      signer: '<script>alert(8)</script>',
      key_ref: '<script>alert(9)</script>',
      algorithm: '<script>alert(10)</script>',
      ingested_at: '<script>alert(11)</script>',
      matches: [
        {
          publication_urn: '<script>alert(12)</script>',
          entity_type: 'SKILL_VERSION',
          logical_key: '<script>alert(13)</script>',
          version: 1,
          matched_by: 'artifact_sha256',
          status: '<script>alert(14)</script>',
          outcome: 'not_revocable',
        },
      ],
    };
    const { app } = makeAdvisoriesApp({
      list: async () => ({ advisories: [hostileAdvisory] }),
      get: async () => ({ advisory: hostileAdvisory }),
    });

    const res = await app.request('/advisories?advisory_id=sg-test');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).not.toContain('<script>alert(');
    for (const marker of [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]) {
      expect(html).toContain(`&lt;script&gt;alert(${marker})&lt;/script&gt;`);
    }
    expect(html).toContain('data-copy="&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"');
    expect(html).toContain('data-copy="&quot;&gt;&lt;script&gt;alert(7)&lt;/script&gt;"');
    expect(html).toContain('<span class="chip chip-attention">not_revocable</span>');
  });

  it('renders reported outcomes, report mode, and high/low severity tones', async () => {
    const highAdvisory: AdvisoryRecord = {
      ...reportAdvisoryFixture,
      advisory_id: 'GHSA-high',
      severity: 'high',
    };
    const lowAdvisory: AdvisoryRecord = {
      ...reportAdvisoryFixture,
      advisory_id: 'GHSA-low',
      severity: 'low',
    };
    const { app } = makeAdvisoriesApp({
      list: async () => ({ advisories: [highAdvisory, lowAdvisory] }),
      get: async () => ({ advisory: reportAdvisoryFixture }),
    });

    const listHtml = await (await app.request('/advisories')).text();
    expect(listHtml).toContain('<span class="state-badge revoked">high</span>');
    expect(listHtml).toContain('<span class="state-badge draft">low</span>');

    const selectedHtml = await (
      await app.request('/advisories?advisory_id=GHSA-test-0002')
    ).text();
    expect(selectedHtml).toContain('<span class="chip">report</span>');
    expect(selectedHtml).toContain('<span class="state-badge revoked">invalid</span>');
    expect(selectedHtml).toContain('id="advisory-matches-table"');
    expect(selectedHtml).toContain('<span class="chip chip-warn">reported</span>');
  });

  it.each(['0', '201', 'abc', '-1', '1.5', 'true', '1e2', '99999999999999999999'])(
    'rejects invalid limit=%s locally with status 400 and no API call',
    async (raw) => {
      const { app, calls } = makeAdvisoriesApp();

      const res = await app.request(
        `/advisories?advisory_id=GHSA-test-0001&limit=${encodeURIComponent(raw)}`,
      );
      expect(res.status).toBe(400);
      const html = await res.text();

      expect(calls.list).toEqual([]);
      expect(calls.get).toEqual([]);
      expect(html).toContain('Limit must be an integer between 1 and 200.');
      expect(html).toContain(`value="${raw}"`);
      expect(html).toContain('value="GHSA-test-0001"');
    },
  );

  it.each(['-1', 'abc', '1.5', 'true', '1e2', '99999999999999999999'])(
    'rejects invalid offset=%s locally with status 400 and no API call',
    async (raw) => {
      const { app, calls } = makeAdvisoriesApp();

      const res = await app.request(
        `/advisories?advisory_id=GHSA-test-0001&offset=${encodeURIComponent(raw)}`,
      );
      expect(res.status).toBe(400);
      const html = await res.text();

      expect(calls.list).toEqual([]);
      expect(calls.get).toEqual([]);
      expect(html).toContain('Offset must be an integer of 0 or greater.');
      expect(html).toContain(`value="${raw}"`);
    },
  );

  it('rejects an overlong advisory_id locally and escapes joined error values', async () => {
    const { app, calls } = makeAdvisoriesApp();
    const overlong = 'x'.repeat(201);

    const overlongRes = await app.request(`/advisories?advisory_id=${overlong}`);
    expect(overlongRes.status).toBe(400);
    const overlongHtml = await overlongRes.text();
    expect(calls.list).toEqual([]);
    expect(calls.get).toEqual([]);
    expect(overlongHtml).toContain('Advisory id must be at most 200 characters.');
    expect(overlongHtml).toContain(`value="${overlong}"`);

    const joined = await app.request(
      `/advisories?advisory_id=${'x'.repeat(201)}&limit=201&offset=%3Cscript%3Ealert(1)%3C%2Fscript%3E`,
    );
    expect(joined.status).toBe(400);
    const joinedHtml = await joined.text();
    expect(calls.list).toEqual([]);
    expect(calls.get).toEqual([]);
    expect(joinedHtml).toContain('Advisory id must be at most 200 characters.');
    expect(joinedHtml).toContain('Limit must be an integer between 1 and 200.');
    expect(joinedHtml).toContain('Offset must be an integer of 0 or greater.');
    expect(joinedHtml).toContain('value="&lt;script&gt;alert(1)&lt;/script&gt;"');
    expect(joinedHtml).not.toContain('<script>alert(1)</script>');
  });

  it('maps list API errors with the mapped status', async () => {
    const { app, calls } = makeAdvisoriesApp({
      list: async () => {
        throw new RegistryApiError(
          'Advisory store unavailable.',
          503,
          'ADVISORIES_UNAVAILABLE',
        );
      },
    });

    const res = await app.request('/advisories?limit=25');
    expect(res.status).toBe(503);
    const html = await res.text();

    expect(calls.list).toHaveLength(1);
    expect(calls.get).toEqual([]);
    expect(html).toContain('Advisory store unavailable.');
    expect(html).toContain('value="25"');
    expect(html).not.toContain('id="advisories-table"');
    expect(html).not.toContain('Selected advisory');
  });

  it('maps missing selected advisories to 404 while keeping the advisory list', async () => {
    const { app, calls } = makeAdvisoriesApp({
      get: async () => {
        throw new RegistryApiError('Advisory not found.', 404, 'ADVISORY_NOT_FOUND');
      },
    });

    const res = await app.request('/advisories?advisory_id=missing');
    expect(res.status).toBe(404);
    const html = await res.text();

    expect(calls.list).toHaveLength(1);
    expect(calls.get).toEqual([{ advisoryId: 'missing' }]);
    expect(html).toContain('Advisory not found.');
    expect(html).toContain('id="advisories-table"');
    expect(html).not.toContain('Selected advisory');
    expect(html).not.toContain('id="advisory-matches-table"');
  });

  it('maps selected advisory API errors while keeping the advisory list', async () => {
    const { app, calls } = makeAdvisoriesApp({
      get: async () => {
        throw new RegistryApiError('Advisory detail unavailable.', 503, 'ADVISORY_UNAVAILABLE');
      },
    });

    const res = await app.request('/advisories?advisory_id=GHSA-test-0001');
    expect(res.status).toBe(503);
    const html = await res.text();

    expect(calls.list).toHaveLength(1);
    expect(calls.get).toEqual([{ advisoryId: 'GHSA-test-0001' }]);
    expect(html).toContain('Advisory detail unavailable.');
    expect(html).toContain('id="advisories-table"');
    expect(html).not.toContain('Selected advisory');
    expect(html).not.toContain('id="advisory-matches-table"');
  });

  it('links advisory attention inbox items to /advisories', async () => {
    const registryApi = {
      getAttention: async () => ({
        evaluated_at: '2026-12-21T00:00:00.000Z',
        items: [
          {
            item_id: 'advisories:action_required:GHSA-test-0001',
            category: 'advisories',
            severity: 'critical',
            reason: 'advisory_action_required',
            subject: 'GHSA-test-0001',
            title: 'Advisory GHSA-test-0001 (critical, report)',
            detail: '1 affected publication(s) await a revocation decision.',
            href: '/v1/advisories/GHSA-test-0001',
          },
        ],
        categories: [],
        totals: { critical: 1, warning: 0, info: 0, total: 1, unavailable_categories: 0 },
      }),
    } as unknown as RegistryApiClient;
    const app = buildApp({
      env,
      registryApi,
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const res = await app.request('/attention');
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('<a role="button" href="/advisories">Open operator page</a>');
    expect(html).toContain('href="/v1/advisories/GHSA-test-0001"');
  });
});
