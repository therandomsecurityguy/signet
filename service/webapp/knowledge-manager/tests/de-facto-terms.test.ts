import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type DeFactoTermDetails,
  type DeFactoVocabularyAnalysis,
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

const termFixtures: DeFactoTermDetails[] = [
  {
    urn: 'urn:sg:de-facto-term:teleportation',
    term: 'teleportation',
    status: 'candidate',
    first_seen_at: '2026-02-01T00:00:00.000Z',
    last_seen_at: '2026-02-10T00:00:00.000Z',
    seen_count: 4,
    example_publication_urns: ['urn:sg:skill-version:skill:demo@v1'],
  },
  {
    urn: 'urn:sg:de-facto-term:prompt-injection',
    term: 'prompt-injection',
    status: 'promoted',
    first_seen_at: '2026-01-01T00:00:00.000Z',
    last_seen_at: '2026-01-20T00:00:00.000Z',
    seen_count: 9,
    example_publication_urns: [
      'urn:sg:skill-version:skill:prompt@v1',
      'urn:sg:skill-version:skill:prompt@v2',
    ],
    reviewed_by: 'reviewer-alice',
    reviewed_at: '2026-01-21T00:00:00.000Z',
    promoted_into_ontology_version: 'skill-area/v2',
  },
  {
    urn: 'urn:sg:de-facto-term:legacy-claim',
    term: 'legacy-claim',
    status: 'rejected',
    first_seen_at: '2025-12-01T00:00:00.000Z',
    last_seen_at: '2025-12-05T00:00:00.000Z',
    seen_count: 1,
    example_publication_urns: [],
    reviewed_by: 'reviewer-bob',
    reviewed_at: '2025-12-06T00:00:00.000Z',
  },
];

const analysisFixture: DeFactoVocabularyAnalysis = {
  totals: {
    versions_analyzed: 12,
    versions_with_claims: 9,
    versions_without_ontology: 2,
    claims_total: 31,
    distinct_claims: 8,
    bound_claims: 25,
    unbound_claims: 6,
  },
  candidates: [
    {
      term: 'teleportation',
      occurrences: 4,
      bound_in: ['skill-area/v1'],
      unbound_in: ['skill-area/v2'],
      example_version_urns: [
        'urn:sg:skill-version:skill:demo@v1',
        'urn:sg:skill-version:skill:demo@v2',
      ],
    },
    {
      term: 'otel',
      occurrences: 2,
      bound_in: [],
      unbound_in: ['skill-area/v1'],
      example_version_urns: ['urn:sg:skill-version:skill:otel@v1'],
    },
  ],
  ontology_versions: [
    {
      ontology_version: 'skill-area/v1',
      versions_analyzed: 7,
      claims_total: 19,
      distinct_claims: 5,
      unbound_claims: 1,
      unbound_terms: ['otel'],
    },
    {
      ontology_version: 'skill-area/v2',
      versions_analyzed: 5,
      claims_total: 12,
      distinct_claims: 3,
      unbound_claims: 5,
      unbound_terms: ['teleportation', 'unmapped-claim'],
    },
  ],
};

const emptyAnalysis: DeFactoVocabularyAnalysis = {
  totals: {
    versions_analyzed: 0,
    versions_with_claims: 0,
    versions_without_ontology: 0,
    claims_total: 0,
    distinct_claims: 0,
    bound_claims: 0,
    unbound_claims: 0,
  },
  candidates: [],
  ontology_versions: [],
};

type StatusFilter = 'candidate' | 'promoted' | 'rejected';
type AnalysisOptions = {
  ontologyVersion?: string;
  origin?: 'draft_validation' | 'runtime_observation' | 'all';
  since?: string;
  until?: string;
  windowDays?: number;
};

function makeDeFactoTermsApp(
  options: {
    listTerms?: (opts?: { status?: StatusFilter }) => Promise<{ terms: DeFactoTermDetails[] }>;
    analysis?: (opts?: AnalysisOptions) => Promise<DeFactoVocabularyAnalysis>;
  } = {},
) {
  const calls = {
    lists: [] as Array<{ status?: StatusFilter } | undefined>,
    analyses: [] as Array<AnalysisOptions | undefined>,
  };
  const registryApi = {
    listDeFactoTerms: async (opts?: { status?: StatusFilter }) => {
      calls.lists.push(opts);
      if (options.listTerms) return await options.listTerms(opts);
      return { terms: termFixtures };
    },
    getDeFactoTermsAnalysis: async (opts?: AnalysisOptions) => {
      calls.analyses.push(opts);
      if (options.analysis) return await options.analysis(opts);
      return analysisFixture;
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

describe('HttpRegistryApiClient de facto vocabulary reads', () => {
  const apiOrigin = 'https://api.example.test';

  it('GETs filtered terms and analysis with CF headers', async () => {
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
        if (new URL(url).pathname === '/v1/de-facto-terms') {
          return new Response(JSON.stringify({ terms: [termFixtures[0]] }), { status: 200 });
        }
        return new Response(JSON.stringify(analysisFixture), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await expect(client.listDeFactoTerms()).resolves.toEqual({ terms: [termFixtures[0]] });
    await expect(client.listDeFactoTerms({ status: 'candidate' })).resolves.toEqual({
      terms: [termFixtures[0]],
    });
    await expect(client.getDeFactoTermsAnalysis()).resolves.toEqual(analysisFixture);
    await expect(
      client.getDeFactoTermsAnalysis({ ontologyVersion: 'skill-area/v1 beta' }),
    ).resolves.toEqual(analysisFixture);
    await expect(
      client.getDeFactoTermsAnalysis({
        origin: 'runtime_observation',
        since: '2026-01-01T00:00:00.000Z',
        until: '2026-12-31T00:00:00.000Z',
        windowDays: 30,
      }),
    ).resolves.toEqual(analysisFixture);

    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/de-facto-terms`,
      `${apiOrigin}/v1/de-facto-terms?status=candidate`,
      `${apiOrigin}/v1/de-facto-terms/analysis`,
      `${apiOrigin}/v1/de-facto-terms/analysis?ontology_version=skill-area%2Fv1+beta`,
      `${apiOrigin}/v1/de-facto-terms/analysis?origin=runtime_observation&since=2026-01-01T00%3A00%3A00.000Z&until=2026-12-31T00%3A00%3A00.000Z&window_days=30`,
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

describe('GET /de-facto-terms', () => {
  it('lists terms and analysis read-only with a GET-only form and no review controls', async () => {
    const { app, calls } = makeDeFactoTermsApp();

    const res = await app.request('/de-facto-terms');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.lists).toEqual([undefined]);
    expect(calls.analyses).toEqual([undefined]);
    expect(html).toContain(
      '<a class="nav-link" href="/de-facto-terms" aria-current="page">De facto</a>',
    );
    expect(html).toContain('<form method="get" action="/de-facto-terms">');
    expect(html).toContain('name="status"');
    expect(html).toContain('<option value="" selected>All statuses</option>');
    expect(html).toContain('<option value="candidate">candidate</option>');
    expect(html).toContain('<option value="promoted">promoted</option>');
    expect(html).toContain('<option value="rejected">rejected</option>');
    expect(html).toContain('name="ontology_version"');
    expect(html).toContain('type="text" maxlength="200"');
    expect(html).toContain(
      'Nothing on this page records candidates, reviews or promotes terms',
    );
    expect(html).toContain('id="de-facto-terms-table"');
    expect(html).toContain('id="de-facto-candidates-table"');
    expect(html).toContain('id="de-facto-ontology-analysis-table"');

    const legacyUrnIndex = html.indexOf('urn:sg:de-facto-term:legacy-claim');
    const promptUrnIndex = html.indexOf('urn:sg:de-facto-term:prompt-injection');
    const teleportationUrnIndex = html.indexOf('urn:sg:de-facto-term:teleportation');
    expect(legacyUrnIndex).toBeGreaterThanOrEqual(0);
    expect(promptUrnIndex).toBeGreaterThan(legacyUrnIndex);
    expect(teleportationUrnIndex).toBeGreaterThan(promptUrnIndex);

    expect(html).toContain('<span class="state-badge pending">candidate</span>');
    expect(html).toContain('<span class="state-badge published">promoted</span>');
    expect(html).toContain('<span class="state-badge revoked">rejected</span>');
    expect(html).toContain('2026-02-01T00:00:00.000Z');
    expect(html).toContain('reviewer-alice · 2026-01-21T00:00:00.000Z');
    expect(html).toContain('/packages?ontology_version=skill-area%2Fv2');
    expect(html).toContain('urn:sg:skill-version:skill:prompt@v1');
    expect(html).toContain('urn:sg:skill-version:skill:otel@v1');

    for (const [label, value] of [
      ['versions_analyzed', 12],
      ['versions_with_claims', 9],
      ['versions_without_ontology', 2],
      ['claims_total', 31],
      ['distinct_claims', 8],
      ['bound_claims', 25],
      ['unbound_claims', 6],
    ] as const) {
      expect(html).toContain(
        `<div class="kv-row"><span class="kv-key">${label}</span><div class="kv-value"><code>${value}</code></div></div>`,
      );
    }
    expect(html).toContain('skill-area/v1');
    expect(html).toContain('skill-area/v2');
    expect(html).toContain('unmapped-claim');

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/de-facto-terms">']);
    expect(html).not.toContain('action="/v1/de-facto-terms"');
    expect(html).not.toContain('method="post"');
    expect(html).not.toContain('>Promote<');
    expect(html).not.toContain('>Reject<');
    expect(html).not.toContain('>Review<');

    const post = await app.request('/de-facto-terms', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls.lists).toHaveLength(1);
    expect(calls.analyses).toHaveLength(1);
  });

  it('forwards trimmed status and ontology_version filters and accepts boundaries and blanks', async () => {
    const { app, calls } = makeDeFactoTermsApp();

    const filtered = await app.request(
      '/de-facto-terms?status=%20candidate%20&ontology_version=%20skill-area%2Fv1%20',
    );
    expect(filtered.status).toBe(200);
    const filteredHtml = await filtered.text();
    expect(calls.lists).toEqual([{ status: 'candidate' }]);
    expect(calls.analyses).toEqual([{ ontologyVersion: 'skill-area/v1' }]);
    expect(filteredHtml).toContain('<option value="candidate" selected>candidate</option>');
    expect(filteredHtml).toContain('value="skill-area/v1"');
    expect(filteredHtml).toContain('for status <code>candidate</code>');
    expect(filteredHtml).toContain('Filtered to ontology version <code>skill-area/v1</code>');

    for (const status of ['candidate', 'promoted', 'rejected'] as const) {
      const res = await app.request(`/de-facto-terms?status=${status}`);
      expect(res.status).toBe(200);
    }
    expect(calls.lists.slice(1)).toEqual([
      { status: 'candidate' },
      { status: 'promoted' },
      { status: 'rejected' },
    ]);

    const longOntology = 'o'.repeat(200);
    const boundary = await app.request(`/de-facto-terms?ontology_version=${longOntology}`);
    expect(boundary.status).toBe(200);
    expect(calls.analyses.at(-1)).toEqual({ ontologyVersion: longOntology });

    const blank = await app.request(
      '/de-facto-terms?status=%20%20&ontology_version=%20',
    );
    expect(blank.status).toBe(200);
    expect(calls.lists.at(-1)).toBeUndefined();
    expect(calls.analyses.at(-1)).toBeUndefined();
  });

  it('rejects invalid statuses, overlong ontology versions, and joined hostile errors locally', async () => {
    const { app, calls } = makeDeFactoTermsApp();

    for (const raw of ['all', 'unknown', 'CANDIDATE', 'candidate,promoted', '<script>x</script>']) {
      const res = await app.request(`/de-facto-terms?status=${encodeURIComponent(raw)}`);
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain('Status must be candidate, promoted, or rejected.');
      expect(html).not.toContain('<script>x</script>');
      expect(html).not.toContain('id="de-facto-terms-table"');
    }

    const longOntology = 'o'.repeat(201);
    const overlong = await app.request(`/de-facto-terms?ontology_version=${longOntology}`);
    expect(overlong.status).toBe(400);
    const overlongHtml = await overlong.text();
    expect(overlongHtml).toContain('Ontology version must be at most 200 characters.');
    expect(overlongHtml).toContain(`value="${longOntology}"`);
    expect(overlongHtml).not.toContain('id="de-facto-terms-table"');

    const hostileOntology = `"><script>alert(1)</script>${'o'.repeat(200)}`;
    const joined = await app.request(
      `/de-facto-terms?status=bogus&ontology_version=${encodeURIComponent(hostileOntology)}`,
    );
    expect(joined.status).toBe(400);
    const joinedHtml = await joined.text();
    expect(joinedHtml).toContain('Status must be candidate, promoted, or rejected.');
    expect(joinedHtml).toContain('Ontology version must be at most 200 characters.');
    expect(joinedHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(joinedHtml).not.toContain('<script>alert(');

    expect(calls.lists).toEqual([]);
    expect(calls.analyses).toEqual([]);
  });

  it('forwards and locally validates runtime analysis filters and renders runtime summaries', async () => {
    const runtimeAnalysis: DeFactoVocabularyAnalysis = {
      ...analysisFixture,
      candidates: [
        {
          ...analysisFixture.candidates[0]!,
          origin: 'mixed',
          runtime_observations: 3,
          runtime_sources: { mcp_search: 2, api_search: 1, mcp_load: 0, custom: 0 },
          runtime_first_observed_at: '2026-02-01T00:00:00.000Z',
          runtime_last_observed_at: '2026-02-10T00:00:00.000Z',
          runtime_distinct_principals: '3-5',
        },
        analysisFixture.candidates[1]!,
      ],
      filters: {
        origin: 'runtime_observation',
        since: '2026-01-01T00:00:00.000Z',
        until: '2026-12-31T00:00:00.000Z',
        window_days: 30,
      },
      runtime_observations: {
        window_days: 30,
        since: '2026-01-01T00:00:00.000Z',
        until: '2026-12-31T00:00:00.000Z',
        total_observations: 3,
        distinct_terms: 1,
        sources: { mcp_search: 2, api_search: 1, mcp_load: 0, custom: 0 },
        first_observed_at: '2026-02-01T00:00:00.000Z',
        last_observed_at: '2026-02-10T00:00:00.000Z',
        distinct_principals: '3-5',
        ontology_versions: [
          {
            ontology_version: 'skill-area/v1',
            observations: 3,
            bound_observations: 1,
            unbound_observations: 2,
            unclassified_observations: 0,
            distinct_terms: 1,
          },
        ],
      },
    };
    const { app, calls } = makeDeFactoTermsApp({ analysis: async () => runtimeAnalysis });

    const filtered = await app.request(
      '/de-facto-terms?origin=runtime_observation&since=2026-01-01T00%3A00%3A00.000Z&until=2026-12-31T00%3A00%3A00.000Z&window_days=30',
    );
    expect(filtered.status).toBe(200);
    expect(calls.analyses).toEqual([
      {
        origin: 'runtime_observation',
        since: '2026-01-01T00:00:00.000Z',
        until: '2026-12-31T00:00:00.000Z',
        windowDays: 30,
      },
    ]);
    const html = await filtered.text();
    expect(html).toContain('id="de-facto-runtime-ontology-table"');
    expect(html).toContain('total_observations');
    expect(html).toContain('mcp_search=2');
    expect(html).toContain('3-5');
    expect(html).toContain('runtime_observation');

    for (const [query, message] of [
      ['origin=bogus', 'Origin must be draft_validation, runtime_observation, or all.'],
      ['since=not-a-date', 'Since must be a valid timestamp.'],
      ['until=not-a-date', 'Until must be a valid timestamp.'],
      ['since=2026-12-31T00%3A00%3A00Z&until=2026-01-01T00%3A00%3A00Z', 'Since must not be later than until.'],
      ['window_days=0', 'Window days must be an integer between 1 and 365.'],
      ['window_days=366', 'Window days must be an integer between 1 and 365.'],
      ['window_days=abc', 'Window days must be an integer between 1 and 365.'],
    ] as const) {
      const res = await app.request(`/de-facto-terms?${query}`);
      expect(res.status).toBe(400);
      expect(await res.text()).toContain(message);
    }
    expect(calls.analyses).toHaveLength(1);
  });

  it('renders empty terms and empty analysis states with zero totals', async () => {
    const { app } = makeDeFactoTermsApp({
      listTerms: async () => ({ terms: [] }),
      analysis: async () => emptyAnalysis,
    });

    const res = await app.request('/de-facto-terms');
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('No de facto terms recorded.');
    expect(html).toContain('No candidate terms recorded for this analysis.');
    expect(html).toContain('No ontology versions analyzed.');
    expect(html).not.toContain('id="de-facto-terms-table"');
    expect(html).not.toContain('id="de-facto-candidates-table"');
    expect(html).not.toContain('id="de-facto-ontology-analysis-table"');
  });

  it('escapes hostile term records, analysis entries, and links', async () => {
    const hostileTerm: DeFactoTermDetails = {
      urn: '<script>alert(2)</script>',
      term: '<script>alert(1)</script>',
      status: 'candidate',
      first_seen_at: '<script>alert(3)</script>',
      last_seen_at: '<script>alert(4)</script>',
      seen_count: 7,
      example_publication_urns: ['<script>alert(5)</script>'],
      reviewed_by: '<script>alert(6)</script>',
      reviewed_at: '<script>alert(7)</script>',
      promoted_into_ontology_version: '<script>alert(8)</script>',
    };
    const hostileAnalysis: DeFactoVocabularyAnalysis = {
      totals: {
        versions_analyzed: 1,
        versions_with_claims: 1,
        versions_without_ontology: 0,
        claims_total: 2,
        distinct_claims: 1,
        bound_claims: 0,
        unbound_claims: 2,
      },
      candidates: [
        {
          term: '<script>alert(9)</script>',
          occurrences: 2,
          bound_in: ['<script>alert(10)</script>'],
          unbound_in: ['<script>alert(11)</script>'],
          example_version_urns: ['<script>alert(12)</script>'],
        },
      ],
      ontology_versions: [
        {
          ontology_version: '<script>alert(13)</script>',
          versions_analyzed: 1,
          claims_total: 2,
          distinct_claims: 1,
          unbound_claims: 2,
          unbound_terms: ['<script>alert(14)</script>'],
        },
      ],
    };
    const { app } = makeDeFactoTermsApp({
      listTerms: async () => ({ terms: [hostileTerm] }),
      analysis: async () => hostileAnalysis,
    });

    const res = await app.request('/de-facto-terms?ontology_version=hostile');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).not.toContain('<script>alert(');
    for (let marker = 1; marker <= 14; marker += 1) {
      expect(html).toContain(`&lt;script&gt;alert(${marker})&lt;/script&gt;`);
    }
    expect(html).toContain('data-copy="&lt;script&gt;alert(5)&lt;/script&gt;"');
    expect(html).toContain(
      `/packages?ontology_version=${encodeURIComponent('<script>alert(8)</script>')}`,
    );
    expect(html).toContain(
      `/packages?ontology_version=${encodeURIComponent('<script>alert(13)</script>')}`,
    );
  });

  it('tolerates lone surrogates in promoted and analyzed ontology version links', async () => {
    const { app } = makeDeFactoTermsApp({
      listTerms: async () => ({
        terms: [
          {
            ...termFixtures[1]!,
            promoted_into_ontology_version: 'skill/\uD800',
          },
        ],
      }),
      analysis: async () => ({
        ...emptyAnalysis,
        ontology_versions: [
          {
            ontology_version: 'skill/\uDC00',
            versions_analyzed: 1,
            claims_total: 1,
            distinct_claims: 1,
            unbound_claims: 1,
            unbound_terms: [],
          },
        ],
      }),
    });

    const res = await app.request('/de-facto-terms');
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('/packages?ontology_version=skill%2F%EF%BF%BD');
  });

  it('fails soft per section and maps failures while retaining successful sections', async () => {
    const listFailure = makeDeFactoTermsApp({
      listTerms: async () => {
        throw new RegistryApiError(
          'De facto vocabulary store unavailable.',
          503,
          'DE_FACTO_VOCABULARY_STORE_UNAVAILABLE',
        );
      },
    });
    const listRes = await listFailure.app.request('/de-facto-terms?ontology_version=skill-area%2Fv1');
    expect(listRes.status).toBe(503);
    const listHtml = await listRes.text();
    expect(listHtml).toContain('De facto vocabulary store unavailable.');
    expect(listHtml).toContain('value="skill-area/v1"');
    expect(listHtml).not.toContain('id="de-facto-terms-table"');
    expect(listHtml).toContain('id="de-facto-candidates-table"');
    expect(listHtml).toContain('id="de-facto-ontology-analysis-table"');
    expect(listFailure.calls.analyses).toEqual([{ ontologyVersion: 'skill-area/v1' }]);

    const analysisFailure = makeDeFactoTermsApp({
      analysis: async () => {
        throw new RegistryApiError(
          'De facto analysis unavailable.',
          500,
          'DE_FACTO_ANALYSIS_UNAVAILABLE',
        );
      },
    });
    const analysisRes = await analysisFailure.app.request('/de-facto-terms?status=promoted');
    expect(analysisRes.status).toBe(500);
    const analysisHtml = await analysisRes.text();
    expect(analysisHtml).toContain('De facto analysis unavailable.');
    expect(analysisHtml).toContain('id="de-facto-terms-table"');
    expect(analysisHtml).not.toContain('id="de-facto-candidates-table"');
    expect(analysisHtml).not.toContain('Advisory corpus analysis');
    expect(analysisHtml).toContain('<option value="promoted" selected>promoted</option>');

    const bothFailure = makeDeFactoTermsApp({
      listTerms: async () => {
        throw new RegistryApiError(
          'De facto vocabulary store unavailable.',
          404,
          'DE_FACTO_VOCABULARY_NOT_FOUND',
        );
      },
      analysis: async () => {
        throw new RegistryApiError(
          'De facto analysis unavailable.',
          503,
          'DE_FACTO_ANALYSIS_UNAVAILABLE',
        );
      },
    });
    const bothRes = await bothFailure.app.request('/de-facto-terms');
    expect(bothRes.status).toBe(503);
    const bothHtml = await bothRes.text();
    expect(bothHtml).toContain(
      'De facto vocabulary store unavailable. De facto analysis unavailable.',
    );
    expect(bothHtml).not.toContain('id="de-facto-terms-table"');
    expect(bothHtml).not.toContain('id="de-facto-candidates-table"');
  });
});
