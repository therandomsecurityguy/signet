import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type AttentionCategory,
  type AttentionInbox,
  type AttentionSeverity,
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

const inboxFixture: AttentionInbox = {
  evaluated_at: '2026-12-15T00:00:00.000Z',
  items: [
    {
      item_id: 'ontology:current_undeclared:skill_area',
      category: 'ontology',
      severity: 'warning',
      reason: 'ontology_current_undeclared',
      subject: 'skill_area',
      title: 'Operator-current skill-area ontology undeclared',
      detail: 'Operator-current skill_area ontology is undeclared; impact reads fail closed.',
      href: '/v1/ontology-current',
    },
  ],
  categories: [
    { category: 'trust_roots', status: 'ok', critical: 0, warning: 0, info: 0, total: 0 },
    { category: 'recertification', status: 'ok', critical: 0, warning: 0, info: 0, total: 0 },
    { category: 'ontology', status: 'ok', critical: 0, warning: 1, info: 0, total: 1 },
    { category: 'reviews', status: 'ok', critical: 0, warning: 0, info: 0, total: 0 },
    { category: 'advisories', status: 'ok', critical: 0, warning: 0, info: 0, total: 0 },
    { category: 'transparency', status: 'ok', critical: 0, warning: 0, info: 0, total: 0 },
  ],
  totals: { critical: 0, warning: 1, info: 0, total: 1, unavailable_categories: 0 },
};

type AttentionOptions = {
  category?: AttentionCategory;
  severity?: AttentionSeverity;
  expiringWithinDays?: number;
};

type AttentionCalls = Array<{ method: 'getAttention'; args: unknown[] }>;

function makeAttentionApp(
  options: {
    getAttention?: (opts?: AttentionOptions) => Promise<AttentionInbox>;
  } = {},
) {
  const calls: AttentionCalls = [];
  const registryApi = {
    getAttention: async (opts?: AttentionOptions) => {
      calls.push({ method: 'getAttention', args: [opts] });
      if (options.getAttention) return await options.getAttention(opts);
      return inboxFixture;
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

describe('HttpRegistryApiClient attention filters', () => {
  const apiOrigin = 'https://api.example.test';

  function makeClient() {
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
        return new Response(JSON.stringify(inboxFixture), { status: 200 });
      }) as unknown as typeof fetch,
    });
    return { client, seen };
  }

  it('builds exact query strings and omits unset filters', async () => {
    const { client, seen } = makeClient();

    await client.getAttention();
    await client.getAttention({});
    await client.getAttention({ category: 'ontology' });
    await client.getAttention({ severity: 'warning' });
    await client.getAttention({ expiringWithinDays: 7 });
    await client.getAttention({ category: 'trust_roots', severity: 'critical', expiringWithinDays: 365 });

    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/attention`,
      `${apiOrigin}/v1/attention`,
      `${apiOrigin}/v1/attention?category=ontology`,
      `${apiOrigin}/v1/attention?severity=warning`,
      `${apiOrigin}/v1/attention?expiring_within_days=7`,
      `${apiOrigin}/v1/attention?category=trust_roots&severity=critical&expiring_within_days=365`,
    ]);
    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.headers.get('authorization')).toBeNull();
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
      expect(entry.headers.get('cf-access-client-secret')).toBe('st-secret');
    }
  });
});

describe('GET /attention filters', () => {
  it('renders the GET-only filter form and calls getAttention with an empty options object by default', async () => {
    const { app, calls } = makeAttentionApp();

    const res = await app.request('/attention');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual([{ method: 'getAttention', args: [{}] }]);
    expect(html).toContain('Attention Inbox');
    expect(html).toContain('Operator-current skill-area ontology undeclared');
    expect(html).toContain('<form method="get" action="/attention">');
    expect(html).toContain('name="category"');
    expect(html).toContain('name="severity"');
    expect(html).toContain('name="expiring_within_days"');
    expect(html).toContain('type="number" min="1" max="365" step="1"');
    expect(html).toContain('placeholder="30"');
    expect(html).toContain('Apply filters');
    expect(html).toContain('href="/attention"');
    expect(html).toContain('<option value="" selected>All categories</option>');
    expect(html).toContain('<option value="" selected>All severities</option>');
    for (const category of [
      'trust_roots',
      'recertification',
      'ontology',
      'reviews',
      'advisories',
      'transparency',
    ]) {
      expect(html).toContain(`<option value="${category}"`);
    }
    for (const severity of ['critical', 'warning', 'info']) {
      expect(html).toContain(`<option value="${severity}"`);
    }

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toHaveLength(1);
    expect(formTags[0]).toBe('<form method="get" action="/attention">');
    expect(html).not.toContain('method="post"');

    const post = await app.request('/attention', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls).toEqual([{ method: 'getAttention', args: [{}] }]);
  });

  it('forwards valid category, severity, and expiry filters and retains the selected values', async () => {
    const { app, calls } = makeAttentionApp();

    const res = await app.request(
      '/attention?category=ontology&severity=warning&expiring_within_days=7',
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual([
      {
        method: 'getAttention',
        args: [{ category: 'ontology', severity: 'warning', expiringWithinDays: 7 }],
      },
    ]);
    expect(html).toContain('<option value="ontology" selected>Ontology governance</option>');
    expect(html).toContain('<option value="warning" selected>warning</option>');
    expect(html).toContain('name="expiring_within_days" type="number" min="1" max="365" step="1" value="7"');
    expect(html).toContain('Operator-current skill-area ontology undeclared');
  });

  it('trims query values before validation and forwarding', async () => {
    const { app, calls } = makeAttentionApp();

    const res = await app.request(
      '/attention?category=%20ontology%20&severity=%20warning%20&expiring_within_days=%207%20',
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual([
      {
        method: 'getAttention',
        args: [{ category: 'ontology', severity: 'warning', expiringWithinDays: 7 }],
      },
    ]);
    expect(html).toContain('<option value="ontology" selected>Ontology governance</option>');
    expect(html).toContain('value="7"');
  });

  it('treats blank filters as no filters without error', async () => {
    const { app, calls } = makeAttentionApp();

    const res = await app.request('/attention?category=&severity=&expiring_within_days=');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual([{ method: 'getAttention', args: [{}] }]);
    expect(html).toContain('<option value="" selected>All categories</option>');
    expect(html).toContain('<option value="" selected>All severities</option>');
    expect(html).toContain('value="" placeholder="30"');
    expect(html).not.toContain('class="error"');
  });

  it('accepts expiring_within_days boundary values 1 and 365', async () => {
    const { app, calls } = makeAttentionApp();

    const low = await app.request('/attention?expiring_within_days=1');
    expect(low.status).toBe(200);
    const high = await app.request('/attention?expiring_within_days=365');
    expect(high.status).toBe(200);

    expect(calls).toEqual([
      { method: 'getAttention', args: [{ expiringWithinDays: 1 }] },
      { method: 'getAttention', args: [{ expiringWithinDays: 365 }] },
    ]);
  });

  it('rejects an invalid category locally with status 400 and preserves valid filters', async () => {
    const { app, calls } = makeAttentionApp();

    const res = await app.request('/attention?category=bogus&severity=warning&expiring_within_days=7');
    expect(res.status).toBe(400);
    const html = await res.text();

    expect(calls).toEqual([]);
    expect(html).toContain(
      'Category must be trust_roots, recertification, ontology, reviews, advisories, or transparency.',
    );
    // Invalid category is not selected; valid filters and page chrome survive.
    expect(html).toContain('<option value="" selected>All categories</option>');
    expect(html).toContain('<option value="warning" selected>warning</option>');
    expect(html).toContain('value="7"');
    expect(html).toContain('Attention Inbox');
  });

  it('rejects an invalid severity locally with status 400', async () => {
    const { app, calls } = makeAttentionApp();

    const res = await app.request('/attention?category=ontology&severity=urgent');
    expect(res.status).toBe(400);
    const html = await res.text();

    expect(calls).toEqual([]);
    expect(html).toContain('Severity must be critical, warning, or info.');
    expect(html).toContain('<option value="ontology" selected>Ontology governance</option>');
    expect(html).toContain('<option value="" selected>All severities</option>');
  });

  it.each(['0', '366', 'abc', '-1', '1.5', 'true'])(
    'rejects invalid expiring_within_days=%s locally with status 400 and retains the raw value',
    async (raw) => {
      const { app, calls } = makeAttentionApp();

      const res = await app.request(
        `/attention?category=ontology&expiring_within_days=${encodeURIComponent(raw)}`,
      );
      expect(res.status).toBe(400);
      const html = await res.text();

      expect(calls).toEqual([]);
      expect(html).toContain(
        'Trust-root expiry window (expiring_within_days) must be an integer between 1 and 365.',
      );
      expect(html).toContain(`value="${raw}"`);
      expect(html).toContain('<option value="ontology" selected>Ontology governance</option>');
      expect(html).toContain('Attention Inbox');
    },
  );

  it('escapes invalid raw input values and joins multiple validation errors', async () => {
    const { app, calls } = makeAttentionApp();

    const res = await app.request(
      '/attention?category=bogus&expiring_within_days=%3Cscript%3Ealert(1)%3C%2Fscript%3E',
    );
    expect(res.status).toBe(400);
    const html = await res.text();

    expect(calls).toEqual([]);
    expect(html).toContain(
      'Category must be trust_roots, recertification, ontology, reviews, advisories, or transparency.',
    );
    expect(html).toContain(
      'Trust-root expiry window (expiring_within_days) must be an integer between 1 and 365.',
    );
    expect(html).toContain('value="&lt;script&gt;alert(1)&lt;/script&gt;"');
    expect(html).not.toContain('<script>alert(1)</script>');
  });

  it('maps API errors and preserves filter selections in the error render', async () => {
    const { app, calls } = makeAttentionApp({
      getAttention: async () => {
        throw new RegistryApiError('Attention source unavailable.', 503, 'ATTENTION_UNAVAILABLE');
      },
    });

    const res = await app.request(
      '/attention?category=ontology&severity=warning&expiring_within_days=7',
    );
    expect(res.status).toBe(503);
    const html = await res.text();

    expect(calls).toEqual([
      {
        method: 'getAttention',
        args: [{ category: 'ontology', severity: 'warning', expiringWithinDays: 7 }],
      },
    ]);
    expect(html).toContain('Attention source unavailable.');
    expect(html).toContain('<option value="ontology" selected>Ontology governance</option>');
    expect(html).toContain('<option value="warning" selected>warning</option>');
    expect(html).toContain('value="7"');
    expect(html).toContain('method="get" action="/attention"');
  });
});
