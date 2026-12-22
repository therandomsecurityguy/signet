import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type RegistryApiClient,
  type TimeAwareGcPlanPreview,
  type TimeAwareGcPlanReason,
  type TimeAwareRetentionRootAnalysis,
  type TimeAwareSummary,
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

const manifestFixture: TimeAwareSummary = {
  urn: 'urn:sg:artifact-manifest:m-1',
  properties: {
    manifest_id: 'm-1',
    author: 'alice',
    created_at: '2026-03-01T00:00:00.000Z',
  },
};
const candidateManifestFixture: TimeAwareSummary = {
  urn: 'urn:sg:artifact-manifest:m-old',
  properties: { manifest_id: 'm-old', author: 'old-author' },
};
const blobA: TimeAwareSummary = {
  urn: `urn:sg:artifact-blob:sha256:${'a'.repeat(64)}`,
  properties: { sha256: 'a'.repeat(64), size_bytes: 42 },
};
const blobB: TimeAwareSummary = {
  urn: `urn:sg:artifact-blob:sha256:${'b'.repeat(64)}`,
  properties: { sha256: 'b'.repeat(64), size_bytes: 7 },
};
const root1: TimeAwareSummary = {
  urn: 'urn:sg:retention-root:root-1',
  properties: {
    root_id: 'root-1',
    root_kind: 'release',
    description: 'Release retention root',
  },
};
const root2: TimeAwareSummary = {
  urn: 'urn:sg:retention-root:root-2',
  properties: { root_id: 'root-2', root_kind: 'archive' },
};
const commitMain: TimeAwareSummary = {
  urn: 'urn:sg:commit:c-main',
  properties: { commit_id: 'c-main', author: 'alice' },
};
const commitChild: TimeAwareSummary = {
  urn: 'urn:sg:commit:c-child',
  properties: { commit_id: 'c-child', author: 'bob' },
};
const refMain: TimeAwareSummary = {
  urn: 'urn:sg:ref:main',
  properties: { ref_name: 'main', author: 'alice' },
};
const tagV1: TimeAwareSummary = {
  urn: 'urn:sg:tag:v1',
  properties: { tag_name: 'v1', author: 'bob' },
};
const workspaceWs1: TimeAwareSummary = {
  urn: 'urn:sg:workspace:ws-1',
  properties: { workspace_id: 'ws-1', owner: 'carol' },
};
const gcJobFixture: TimeAwareSummary = {
  urn: 'urn:sg:gc-job:job-1',
  properties: {
    job_id: 'job-1',
    author: 'ops',
    status: 'planned',
    grace_period_days: 7,
  },
};

const protectReason: TimeAwareGcPlanReason = {
  code: 'retention_root_protects_commit',
  detail: 'Reachable from retention root',
  related_urns: ['urn:sg:retention-root:root-1'],
};
const candidateReason: TimeAwareGcPlanReason = {
  code: 'manifest_unreachable_from_retention_root',
  detail: 'No retention path',
  related_urns: [],
};
const blockerReason: TimeAwareGcPlanReason = {
  code: 'ref_blocks_manifest',
  detail: 'Referenced by ref main',
  related_urns: ['urn:sg:ref:main'],
};

const analysisFixture: TimeAwareRetentionRootAnalysis = {
  retention_root: root1,
  direct_commits: [commitMain],
  reachable_commits: [commitMain, commitChild],
  reachable_manifests: [manifestFixture],
  direct_blobs: [blobA],
  reachable_blobs: [blobA, blobB],
  refs: [refMain],
  tags: [tagV1],
  workspaces: [workspaceWs1],
};
const gcPlanFixture: TimeAwareGcPlanPreview = {
  retention_root: root1,
  protected_commits: [{ object: commitMain, reasons: [protectReason] }],
  protected_manifests: [{ object: manifestFixture, reasons: [protectReason] }],
  protected_blobs: [{ object: blobA, reasons: [protectReason] }],
  candidate_manifests: [{ object: candidateManifestFixture, reasons: [candidateReason] }],
  candidate_blobs: [{ object: blobB, reasons: [candidateReason] }],
  blockers: [{ blocker_kind: 'REF', blocker: refMain, reasons: [blockerReason] }],
};
const emptyAnalysis: TimeAwareRetentionRootAnalysis = {
  retention_root: root1,
  direct_commits: [],
  reachable_commits: [],
  reachable_manifests: [],
  direct_blobs: [],
  reachable_blobs: [],
  refs: [],
  tags: [],
  workspaces: [],
};
const emptyGcPlan: TimeAwareGcPlanPreview = {
  retention_root: root1,
  protected_commits: [],
  protected_manifests: [],
  protected_blobs: [],
  candidate_manifests: [],
  candidate_blobs: [],
  blockers: [],
};

type TemporalOpts = { validAt?: string; transactionAsOf?: string };

function makeRetentionApp(
  options: {
    listManifests?: () => Promise<{ manifests: TimeAwareSummary[] }>;
    listRoots?: () => Promise<{ retention_roots: TimeAwareSummary[] }>;
    listJobs?: () => Promise<{ gc_jobs: TimeAwareSummary[] }>;
    analyze?: (
      rootId: string,
      opts?: TemporalOpts,
    ) => Promise<TimeAwareRetentionRootAnalysis>;
    gcPlan?: (rootId: string, opts?: TemporalOpts) => Promise<TimeAwareGcPlanPreview>;
  } = {},
) {
  const calls = {
    manifests: 0,
    roots: 0,
    jobs: 0,
    analyses: [] as Array<{ rootId: string; opts: TemporalOpts | undefined }>,
    plans: [] as Array<{ rootId: string; opts: TemporalOpts | undefined }>,
  };
  const registryApi = {
    listArtifactManifests: async () => {
      calls.manifests += 1;
      if (options.listManifests) return await options.listManifests();
      return { manifests: [manifestFixture] };
    },
    listRetentionRoots: async () => {
      calls.roots += 1;
      if (options.listRoots) return await options.listRoots();
      return { retention_roots: [root1, root2] };
    },
    listGcJobs: async () => {
      calls.jobs += 1;
      if (options.listJobs) return await options.listJobs();
      return { gc_jobs: [gcJobFixture] };
    },
    analyzeRetentionRoot: async (rootId: string, opts?: TemporalOpts) => {
      calls.analyses.push({ rootId, opts });
      if (options.analyze) return await options.analyze(rootId, opts);
      return analysisFixture;
    },
    previewGcPlan: async (rootId: string, opts?: TemporalOpts) => {
      calls.plans.push({ rootId, opts });
      if (options.gcPlan) return await options.gcPlan(rootId, opts);
      return gcPlanFixture;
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

describe('HttpRegistryApiClient retention and GC planning reads', () => {
  const apiOrigin = 'https://api.example.test';

  it('GETs manifests, retention roots, root analysis/gc-plan, and GC jobs with CF headers', async () => {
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
        let body: unknown = {};
        if (pathname === '/v1/time-aware/manifests') body = { manifests: [manifestFixture] };
        else if (pathname === '/v1/time-aware/retention-roots') {
          body = { retention_roots: [root1] };
        } else if (pathname.endsWith('/analysis')) body = analysisFixture;
        else if (pathname.endsWith('/gc-plan')) body = gcPlanFixture;
        else body = { gc_jobs: [gcJobFixture] };
        return new Response(JSON.stringify(body), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await expect(client.listArtifactManifests()).resolves.toEqual({
      manifests: [manifestFixture],
    });
    await expect(client.listRetentionRoots()).resolves.toEqual({
      retention_roots: [root1],
    });
    await expect(
      client.analyzeRetentionRoot('root/1', {
        validAt: '2026-03-03T00:00:00Z',
        transactionAsOf: '2026-03-10T00:00:00Z',
      }),
    ).resolves.toEqual(analysisFixture);
    await expect(client.previewGcPlan('root/1')).resolves.toEqual(gcPlanFixture);
    await expect(
      client.previewGcPlan('root-1', { validAt: '2026-03-03T00:00:00Z' }),
    ).resolves.toEqual(gcPlanFixture);
    await expect(client.listGcJobs()).resolves.toEqual({ gc_jobs: [gcJobFixture] });

    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/time-aware/manifests`,
      `${apiOrigin}/v1/time-aware/retention-roots`,
      `${apiOrigin}/v1/time-aware/retention-roots/root%2F1/analysis?valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/retention-roots/root%2F1/gc-plan`,
      `${apiOrigin}/v1/time-aware/retention-roots/root-1/gc-plan?valid_at=2026-03-03T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/gc-jobs`,
    ]);
    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.headers.get('accept')).toBe('application/json');
      expect(entry.headers.get('authorization')).toBeNull();
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
      expect(entry.headers.get('cf-access-client-secret')).toBe('st-secret');
    }
  });

  it('maps missing retention root errors to RegistryApiError', async () => {
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(
          JSON.stringify({
            error: {
              code: 'RETENTION_ROOT_NOT_FOUND',
              message: 'Retention root not found.',
            },
          }),
          { status: 404, headers: { 'content-type': 'application/json' } },
        )) as unknown as typeof fetch,
    });

    const promise = client.analyzeRetentionRoot('missing');
    await expect(promise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(promise).rejects.toMatchObject({
      status: 404,
      code: 'RETENTION_ROOT_NOT_FOUND',
      message: 'Retention root not found.',
    });
  });
});

describe('GET /retention', () => {
  it('lists manifests, retention roots, and GC jobs read-only with a GET-only form and no write controls', async () => {
    const { app, calls } = makeRetentionApp();

    const res = await app.request('/retention');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual({
      manifests: 1,
      roots: 1,
      jobs: 1,
      analyses: [],
      plans: [],
    });
    expect(html).toContain(
      '<a class="nav-link" href="/retention" aria-current="page">Retention</a>',
    );
    expect(html).toContain('<form method="get" action="/retention">');
    expect(html).toContain('name="valid_at"');
    expect(html).toContain('name="transaction_as_of"');
    expect(html).toContain('name="root_id"');
    expect(html).toContain('type="text" maxlength="100"');
    expect(html).toContain('type="text" maxlength="500"');
    expect(html).toContain(
      'Nothing on this page creates or executes GC jobs, deletes objects, or creates drafts',
    );
    expect(html).toContain('id="retention-manifests-table"');
    expect(html).toContain('id="retention-roots-table"');
    expect(html).toContain('id="retention-gc-jobs-table"');
    expect(html).toContain('urn:sg:artifact-manifest:m-1');
    expect(html).toContain('urn:sg:retention-root:root-1');
    expect(html).toContain('Release retention root');
    expect(html).toContain('urn:sg:gc-job:job-1');
    expect(html).toContain('planned');
    expect(html).toContain('grace_period_days');
    expect(html).toContain('/retention?root_id=root-1');
    expect(html).toContain('/retention?root_id=root-2');
    expect(html).not.toContain('<h2>Retention root analysis');
    expect(html).not.toContain('<h2>GC plan preview');

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/retention">']);
    expect(html).not.toContain('action="/v1/time-aware"');
    expect(html).not.toContain('method="post"');
    expect(html).not.toContain('>Create<');
    expect(html).not.toContain('>Execute<');
    expect(html).not.toContain('>Delete<');
    expect(html).not.toContain('>Draft<');

    const post = await app.request('/retention', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls.manifests).toBe(1);
    expect(calls.roots).toBe(1);
    expect(calls.jobs).toBe(1);
  });

  it('forwards temporal filters and root selection and renders analysis plus GC plan preview', async () => {
    const { app, calls } = makeRetentionApp();

    const res = await app.request(
      '/retention?valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z&root_id=root-1',
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    const expectedOpts = {
      validAt: '2026-03-03T00:00:00Z',
      transactionAsOf: '2026-03-10T00:00:00Z',
    };
    expect(calls.analyses).toEqual([{ rootId: 'root-1', opts: expectedOpts }]);
    expect(calls.plans).toEqual([{ rootId: 'root-1', opts: expectedOpts }]);

    expect(html).toContain('Retention root analysis <code>root-1</code>');
    expect(html).toContain('GC plan preview <code>root-1</code>');
    expect(html).toContain(
      'Read-only plan preview: nothing is deleted or executed from this page.',
    );
    for (const tableId of [
      'retention-direct-commits',
      'retention-reachable-commits',
      'retention-reachable-manifests',
      'retention-direct-blobs',
      'retention-reachable-blobs',
      'retention-analysis-refs',
      'retention-analysis-tags',
      'retention-analysis-workspaces',
      'retention-gc-protected-commits',
      'retention-gc-protected-manifests',
      'retention-gc-protected-blobs',
      'retention-gc-candidate-manifests',
      'retention-gc-candidate-blobs',
      'retention-gc-blockers',
    ]) {
      expect(html).toContain(`id="${tableId}"`);
    }
    expect(html).toContain('urn:sg:commit:c-main');
    expect(html).toContain('urn:sg:commit:c-child');
    expect(html).toContain('urn:sg:artifact-manifest:m-1');
    expect(html).toContain('urn:sg:artifact-manifest:m-old');
    expect(html).toContain(`urn:sg:artifact-blob:sha256:${'a'.repeat(64)}`);
    expect(html).toContain(`urn:sg:artifact-blob:sha256:${'b'.repeat(64)}`);
    expect(html).toContain('urn:sg:ref:main');
    expect(html).toContain('urn:sg:tag:v1');
    expect(html).toContain('urn:sg:workspace:ws-1');
    expect(html).toContain('retention_root_protects_commit');
    expect(html).toContain('Reachable from retention root');
    expect(html).toContain('manifest_unreachable_from_retention_root');
    expect(html).toContain('ref_blocks_manifest');
    expect(html).toContain('<code>REF</code>');
    expect(html).toContain('value="2026-03-03T00:00:00Z"');
    expect(html).toContain('value="2026-03-10T00:00:00Z"');
    expect(html).toContain('value="root-1"');

    expect(
      html.match(
        /href="\/retention\?valid_at=2026-03-03T00%3A00%3A00Z&amp;transaction_as_of=2026-03-10T00%3A00%3A00Z"/g,
      ),
    ).toHaveLength(1);
    expect(html.match(/Clear root selection/g)).toHaveLength(1);
    expect(html).toContain(
      'href="/retention?valid_at=2026-03-03T00%3A00%3A00Z&amp;transaction_as_of=2026-03-10T00%3A00%3A00Z&amp;root_id=root-2"',
    );
  });

  it('trims inputs, accepts 100/500-char boundaries, and treats blanks as absent', async () => {
    const { app, calls } = makeRetentionApp();

    const padded = await app.request(
      `/retention?valid_at=${encodeURIComponent(' 2026-03-03T00:00:00Z ')}&transaction_as_of=${encodeURIComponent(
        ' 2026-03-10T00:00:00Z ',
      )}&root_id=${encodeURIComponent(' root-1 ')}`,
    );
    expect(padded.status).toBe(200);
    const paddedHtml = await padded.text();
    expect(paddedHtml).toContain('value="2026-03-03T00:00:00Z"');
    expect(paddedHtml).toContain('value="2026-03-10T00:00:00Z"');
    expect(paddedHtml).toContain('value="root-1"');
    expect(calls.analyses).toEqual([
      {
        rootId: 'root-1',
        opts: { validAt: '2026-03-03T00:00:00Z', transactionAsOf: '2026-03-10T00:00:00Z' },
      },
    ]);
    expect(calls.plans).toEqual([
      {
        rootId: 'root-1',
        opts: { validAt: '2026-03-03T00:00:00Z', transactionAsOf: '2026-03-10T00:00:00Z' },
      },
    ]);

    const longDate = `2026-03-03T00:00:00.${'0'.repeat(79)}Z`;
    expect(longDate).toHaveLength(100);
    const longRootId = 'r'.repeat(500);
    const boundary = await app.request(
      `/retention?valid_at=${longDate}&transaction_as_of=${longDate}&root_id=${longRootId}`,
    );
    expect(boundary.status).toBe(200);
    expect(calls.analyses.at(-1)).toEqual({
      rootId: longRootId,
      opts: { validAt: longDate, transactionAsOf: longDate },
    });
    expect(calls.plans.at(-1)).toEqual({
      rootId: longRootId,
      opts: { validAt: longDate, transactionAsOf: longDate },
    });

    const analysisCount = calls.analyses.length;
    const planCount = calls.plans.length;
    const blank = await app.request(
      '/retention?valid_at=%20&transaction_as_of=%20&root_id=%20',
    );
    expect(blank.status).toBe(200);
    expect(calls.analyses).toHaveLength(analysisCount);
    expect(calls.plans).toHaveLength(planCount);
    expect(calls.manifests).toBe(3);
    expect(calls.roots).toBe(3);
    expect(calls.jobs).toBe(3);
  });

  it('rejects invalid temporal values, overlong root ids, and joined hostile errors locally', async () => {
    const { app, calls } = makeRetentionApp();

    for (const param of ['valid_at', 'transaction_as_of'] as const) {
      for (const raw of ['not-a-date', '2026-13-99', 'abc']) {
        const res = await app.request(`/retention?${param}=${encodeURIComponent(raw)}`);
        expect(res.status).toBe(400);
        const html = await res.text();
        expect(html).toContain(`${param} must be an ISO-like datetime.`);
        expect(html).toContain(`value="${raw}"`);
      }
      const longDate = `2026-03-03T00:00:00.${'0'.repeat(80)}Z`;
      const res = await app.request(`/retention?${param}=${encodeURIComponent(longDate)}`);
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain(`${param} must be at most 100 characters.`);
    }

    const overlongRoot = await app.request(`/retention?root_id=${'r'.repeat(501)}`);
    expect(overlongRoot.status).toBe(400);
    const overlongHtml = await overlongRoot.text();
    expect(overlongHtml).toContain('Retention root id must be at most 500 characters.');
    expect(overlongHtml).not.toContain('id="retention-manifests-table"');

    const hostileRootId = `"><script>alert(2)</script>${'r'.repeat(500)}`;
    const joined = await app.request(
      `/retention?valid_at=${encodeURIComponent('<script>alert(1)</script>')}&root_id=${encodeURIComponent(
        hostileRootId,
      )}`,
    );
    expect(joined.status).toBe(400);
    const joinedHtml = await joined.text();
    expect(joinedHtml).toContain('valid_at must be an ISO-like datetime.');
    expect(joinedHtml).toContain('Retention root id must be at most 500 characters.');
    expect(joinedHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(joinedHtml).toContain('&lt;script&gt;alert(2)&lt;/script&gt;');
    expect(joinedHtml).not.toContain('<script>alert(');

    expect(calls).toEqual({
      manifests: 0,
      roots: 0,
      jobs: 0,
      analyses: [],
      plans: [],
    });
  });

  it('renders empty list, analysis, and GC plan states', async () => {
    const { app } = makeRetentionApp({
      listManifests: async () => ({ manifests: [] }),
      listRoots: async () => ({ retention_roots: [] }),
      listJobs: async () => ({ gc_jobs: [] }),
      analyze: async () => emptyAnalysis,
      gcPlan: async () => emptyGcPlan,
    });

    const res = await app.request('/retention?root_id=root-1');
    expect(res.status).toBe(200);
    const html = await res.text();
    for (const message of [
      'No artifact manifests recorded.',
      'No retention roots recorded.',
      'No GC jobs recorded.',
      'No direct commits recorded.',
      'No reachable commits recorded.',
      'No reachable manifests recorded.',
      'No direct blobs recorded.',
      'No reachable blobs recorded.',
      'No refs recorded.',
      'No tags recorded.',
      'No workspaces recorded.',
      'No protected commits recorded.',
      'No protected manifests recorded.',
      'No protected blobs recorded.',
      'No candidate manifests recorded.',
      'No candidate blobs recorded.',
      'No GC blockers recorded.',
    ]) {
      expect(html).toContain(message);
    }
    for (const tableId of [
      'retention-manifests-table',
      'retention-roots-table',
      'retention-gc-jobs-table',
      'retention-direct-commits',
      'retention-reachable-commits',
      'retention-reachable-manifests',
      'retention-direct-blobs',
      'retention-reachable-blobs',
      'retention-analysis-refs',
      'retention-analysis-tags',
      'retention-analysis-workspaces',
      'retention-gc-protected-commits',
      'retention-gc-protected-manifests',
      'retention-gc-protected-blobs',
      'retention-gc-candidate-manifests',
      'retention-gc-candidate-blobs',
      'retention-gc-blockers',
    ]) {
      expect(html).not.toContain(`id="${tableId}"`);
    }
  });

  it('fails soft per list/root section, dedupes repeated missing-root errors, and applies 5xx precedence', async () => {
    const manifestFailure = makeRetentionApp({
      listManifests: async () => {
        throw new RegistryApiError(
          'Manifest store unavailable.',
          503,
          'MANIFEST_STORE_UNAVAILABLE',
        );
      },
    });
    const manifestRes = await manifestFailure.app.request('/retention');
    expect(manifestRes.status).toBe(503);
    const manifestHtml = await manifestRes.text();
    expect(manifestHtml).toContain('Manifest store unavailable.');
    expect(manifestHtml).not.toContain('id="retention-manifests-table"');
    expect(manifestHtml).toContain('id="retention-roots-table"');
    expect(manifestHtml).toContain('id="retention-gc-jobs-table"');

    const missingRoot = makeRetentionApp({
      analyze: async () => {
        throw new RegistryApiError(
          'Retention root not found.',
          404,
          'RETENTION_ROOT_NOT_FOUND',
        );
      },
      gcPlan: async () => {
        throw new RegistryApiError(
          'Retention root not found.',
          404,
          'RETENTION_ROOT_NOT_FOUND',
        );
      },
    });
    const missingRes = await missingRoot.app.request('/retention?root_id=missing-root');
    expect(missingRes.status).toBe(404);
    const missingHtml = await missingRes.text();
    expect(missingHtml.match(/Retention root not found\./g)).toHaveLength(1);
    expect(missingHtml).toContain('id="retention-manifests-table"');
    expect(missingHtml).toContain('id="retention-roots-table"');
    expect(missingHtml).toContain('id="retention-gc-jobs-table"');
    expect(missingHtml).not.toContain('<h2>Retention root analysis');
    expect(missingHtml).not.toContain('<h2>GC plan preview');
    expect(missingHtml).toContain('value="missing-root"');

    const planFailure = makeRetentionApp({
      gcPlan: async () => {
        throw new RegistryApiError(
          'GC plan preview unavailable.',
          503,
          'GC_PLAN_UNAVAILABLE',
        );
      },
    });
    const planRes = await planFailure.app.request('/retention?root_id=root-1');
    expect(planRes.status).toBe(503);
    const planHtml = await planRes.text();
    expect(planHtml).toContain('GC plan preview unavailable.');
    expect(planHtml).toContain('Retention root analysis <code>root-1</code>');
    expect(planHtml).toContain('id="retention-direct-commits"');
    expect(planHtml).toContain('Clear root selection');
    expect(planHtml).not.toContain('<h2>GC plan preview');
    expect(planHtml).not.toContain('id="retention-gc-protected-commits"');

    const analysisFailure = makeRetentionApp({
      analyze: async () => {
        throw new RegistryApiError(
          'Retention root not found.',
          404,
          'RETENTION_ROOT_NOT_FOUND',
        );
      },
    });
    const analysisRes = await analysisFailure.app.request('/retention?root_id=root-1');
    expect(analysisRes.status).toBe(404);
    const analysisHtml = await analysisRes.text();
    expect(analysisHtml).toContain('Retention root not found.');
    expect(analysisHtml).not.toContain('<h2>Retention root analysis');
    expect(analysisHtml).toContain('GC plan preview <code>root-1</code>');
    expect(analysisHtml).toContain('id="retention-gc-protected-commits"');
    expect(analysisHtml).toContain('Clear root selection');

    const precedence = makeRetentionApp({
      analyze: async () => {
        throw new RegistryApiError(
          'Retention root not found.',
          404,
          'RETENTION_ROOT_NOT_FOUND',
        );
      },
      gcPlan: async () => {
        throw new RegistryApiError(
          'GC plan preview unavailable.',
          503,
          'GC_PLAN_UNAVAILABLE',
        );
      },
    });
    const precedenceRes = await precedence.app.request('/retention?root_id=root-1');
    expect(precedenceRes.status).toBe(503);
    const precedenceHtml = await precedenceRes.text();
    expect(precedenceHtml).toContain(
      'Retention root not found. GC plan preview unavailable.',
    );
    expect(precedenceHtml).not.toContain('<h2>Retention root analysis');
    expect(precedenceHtml).not.toContain('<h2>GC plan preview');
  });

  it('escapes hostile manifests, retention roots, analysis, GC plan items/reasons/blockers, and jobs', async () => {
    const hostileManifest: TimeAwareSummary = {
      urn: '<script>alert(1)</script>',
      properties: { manifest_id: 'm-hostile', note: '<script>alert(2)</script>' },
    };
    const hostileRoot: TimeAwareSummary = {
      urn: '<script>alert(3)</script>',
      properties: {
        root_id: '<script>alert(16)</script>',
        description: '<script>alert(4)</script>',
      },
    };
    const hostileJob: TimeAwareSummary = {
      urn: '<script>alert(14)</script>',
      properties: { job_id: 'job-hostile', author: '<script>alert(15)</script>' },
    };
    const hostileAnalysis: TimeAwareRetentionRootAnalysis = {
      ...emptyAnalysis,
      retention_root: hostileRoot,
      direct_commits: [{ urn: '<script>alert(5)</script>', properties: {} }],
      refs: [{ urn: '<script>alert(6)</script>', properties: {} }],
      workspaces: [{ urn: '<script>alert(7)</script>', properties: {} }],
    };
    const hostileGcPlan: TimeAwareGcPlanPreview = {
      ...emptyGcPlan,
      retention_root: hostileRoot,
      protected_commits: [
        {
          object: { urn: '<script>alert(8)</script>', properties: {} },
          reasons: [
            {
              code: '<script>alert(9)</script>',
              detail: '<script>alert(10)</script>',
              related_urns: ['<script>alert(11)</script>'],
            },
          ],
        },
      ],
      blockers: [
        {
          blocker_kind: 'REF',
          blocker: { urn: '<script>alert(12)</script>', properties: {} },
          reasons: [
            {
              code: 'REF_BLOCK',
              detail: '<script>alert(13)</script>',
              related_urns: [],
            },
          ],
        },
      ],
    };
    const { app } = makeRetentionApp({
      listManifests: async () => ({ manifests: [hostileManifest] }),
      listRoots: async () => ({ retention_roots: [hostileRoot] }),
      listJobs: async () => ({ gc_jobs: [hostileJob] }),
      analyze: async () => hostileAnalysis,
      gcPlan: async () => hostileGcPlan,
    });

    const res = await app.request('/retention?root_id=hostile-root');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).not.toContain('<script>alert(');
    for (let marker = 1; marker <= 16; marker += 1) {
      expect(html).toContain(`&lt;script&gt;alert(${marker})&lt;/script&gt;`);
    }
    expect(html).toContain('data-copy="&lt;script&gt;alert(1)&lt;/script&gt;"');
    expect(html).toContain(
      `href="/retention?root_id=${encodeURIComponent('<script>alert(16)</script>')}"`,
    );
  });

  it('tolerates lone surrogates in retention root links', async () => {
    const { app } = makeRetentionApp({
      listRoots: async () => ({
        retention_roots: [
          { ...root1, properties: { root_id: 'root/\uD800', root_kind: 'release' } },
        ],
      }),
    });

    const res = await app.request('/retention');
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('/retention?root_id=root%2F%EF%BF%BD');
  });
});
