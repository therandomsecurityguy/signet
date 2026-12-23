import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type RegistryApiClient,
  type RevalidationJobSummary,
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

const plannedJob: RevalidationJobSummary = {
  urn: 'urn:sg:revalidation-job:job-1',
  properties: {
    job_id: 'job-1',
    author: 'ops',
    scope: 'due',
    entity_type: 'all',
    status: 'planned',
    created_at: '2026-05-01T00:00:00.000Z',
  },
};

const executedJob: RevalidationJobSummary = {
  urn: 'urn:sg:revalidation-job:job-2',
  properties: {
    job_id: 'job-2',
    author: 'ops',
    scope: 'approaching',
    entity_type: 'skill',
    status: 'completed',
    created_at: '2026-05-01T00:00:00.000Z',
    executed_at: '2026-05-02T00:00:00.000Z',
    summary: { scanned: 3, revalidated: 2, failed: 1 },
  },
};

function makeRevalidationApp(
  options: {
    list?: () => Promise<{ jobs: RevalidationJobSummary[] }>;
    get?: (jobId: string) => Promise<{ revalidation_job: RevalidationJobSummary }>;
  } = {},
) {
  const calls = {
    lists: 0,
    gets: [] as string[],
  };
  const registryApi = {
    listRevalidationJobs: async () => {
      calls.lists += 1;
      if (options.list) return await options.list();
      return { jobs: [plannedJob, executedJob] };
    },
    getRevalidationJob: async (jobId: string) => {
      calls.gets.push(jobId);
      if (options.get) return await options.get(jobId);
      return { revalidation_job: executedJob };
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

describe('HttpRegistryApiClient revalidation job reads', () => {
  const apiOrigin = 'https://api.example.test';

  it('GETs revalidation job lists and encoded job detail with CF headers', async () => {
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
        if (new URL(url).pathname === '/v1/revalidation-jobs') {
          return new Response(JSON.stringify({ jobs: [plannedJob] }), { status: 200 });
        }
        return new Response(JSON.stringify({ revalidation_job: executedJob }), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await expect(client.listRevalidationJobs()).resolves.toEqual({ jobs: [plannedJob] });
    await expect(client.getRevalidationJob('job/2')).resolves.toEqual({
      revalidation_job: executedJob,
    });
    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/revalidation-jobs`,
      `${apiOrigin}/v1/revalidation-jobs/job%2F2`,
    ]);
    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.headers.get('accept')).toBe('application/json');
      expect(entry.headers.get('authorization')).toBeNull();
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
      expect(entry.headers.get('cf-access-client-secret')).toBe('st-secret');
    }
  });

  it('maps missing revalidation job errors to RegistryApiError', async () => {
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(
          JSON.stringify({
            error: {
              code: 'REVALIDATION_JOB_NOT_FOUND',
              message: 'Revalidation job not found.',
            },
          }),
          { status: 404, headers: { 'content-type': 'application/json' } },
        )) as unknown as typeof fetch,
    });

    const promise = client.getRevalidationJob('missing');
    await expect(promise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(promise).rejects.toMatchObject({
      status: 404,
      code: 'REVALIDATION_JOB_NOT_FOUND',
      message: 'Revalidation job not found.',
    });
  });
});

describe('GET /revalidation', () => {
  it('lists revalidation jobs read-only with a GET-only form and no write controls', async () => {
    const { app, calls } = makeRevalidationApp();

    const res = await app.request('/revalidation');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual({ lists: 1, gets: [] });
    expect(html).toContain(
      '<a class="nav-link" href="/revalidation" aria-current="page">Revalidation</a>',
    );
    expect(html).toContain('<form method="get" action="/revalidation">');
    expect(html).toContain('name="job_id"');
    expect(html).toContain('type="text" maxlength="200"');
    expect(html).toContain('id="revalidation-jobs-table"');
    expect(html).toContain('urn:sg:revalidation-job:job-1');
    expect(html).toContain('urn:sg:revalidation-job:job-2');
    expect(html).toContain('planned');
    expect(html).toContain('completed');
    expect(html).toContain('/revalidation?job_id=job-1');
    expect(html).toContain('/revalidation?job_id=job-2');
    expect(html).not.toContain('id="revalidation-job-panel"');
    expect(html).toContain(
      'Nothing on this page creates or executes revalidation jobs',
    );

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/revalidation">']);
    expect(html).not.toContain('action="/v1/revalidation-jobs"');
    expect(html).not.toContain('method="post"');
    expect(html).not.toContain('>Create<');
    expect(html).not.toContain('>Execute<');
    expect(html).not.toContain('>Run<');

    const post = await app.request('/revalidation', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls).toEqual({ lists: 1, gets: [] });
  });

  it('renders a selected revalidation job detail with URN, properties, and clear selection', async () => {
    const { app, calls } = makeRevalidationApp();

    const res = await app.request('/revalidation?job_id=job-2');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual({ lists: 1, gets: ['job-2'] });
    expect(html).toContain('id="revalidation-jobs-table"');
    expect(html).toContain('id="revalidation-job-panel"');
    expect(html).toContain('Selected revalidation job <code>job-2</code>');
    expect(html).toContain('urn:sg:revalidation-job:job-2');
    expect(html).toContain('executed_at');
    expect(html).toContain('2026-05-02T00:00:00.000Z');
    expect(html).toContain('summary');
    expect(html).toContain('{&quot;scanned&quot;:3,&quot;revalidated&quot;:2,&quot;failed&quot;:1}');
    expect(html).toContain(
      '<a role="button" class="secondary" href="/revalidation">Clear selection</a>',
    );
    expect(html).toContain('value="job-2"');
  });

  it('trims job ids, accepts the 200-char boundary, and treats blanks as absent', async () => {
    const { app, calls } = makeRevalidationApp();

    const padded = await app.request('/revalidation?job_id=%20job-2%20');
    expect(padded.status).toBe(200);
    const paddedHtml = await padded.text();
    expect(calls.gets).toEqual(['job-2']);
    expect(paddedHtml).toContain('value="job-2"');
    expect(paddedHtml).toContain('Selected revalidation job <code>job-2</code>');

    const longJobId = 'j'.repeat(200);
    const boundary = await app.request(`/revalidation?job_id=${longJobId}`);
    expect(boundary.status).toBe(200);
    expect(calls.gets.at(-1)).toBe(longJobId);

    const blank = await app.request('/revalidation?job_id=%20');
    expect(blank.status).toBe(200);
    const blankHtml = await blank.text();
    expect(calls.gets).toHaveLength(2);
    expect(blankHtml).not.toContain('id="revalidation-job-panel"');
    expect(blankHtml).toContain('id="revalidation-jobs-table"');
  });

  it('rejects overlong and hostile job ids locally with no API calls', async () => {
    const { app, calls } = makeRevalidationApp();

    const overlong = await app.request(`/revalidation?job_id=${'j'.repeat(201)}`);
    expect(overlong.status).toBe(400);
    const overlongHtml = await overlong.text();
    expect(overlongHtml).toContain('Job id must be at most 200 characters.');
    expect(overlongHtml).toContain(`value="${'j'.repeat(201)}"`);
    expect(overlongHtml).not.toContain('id="revalidation-jobs-table"');

    const hostileJobId = `"><script>alert(1)</script>${'j'.repeat(200)}`;
    const hostile = await app.request(
      `/revalidation?job_id=${encodeURIComponent(hostileJobId)}`,
    );
    expect(hostile.status).toBe(400);
    const hostileHtml = await hostile.text();
    expect(hostileHtml).toContain('Job id must be at most 200 characters.');
    expect(hostileHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(hostileHtml).not.toContain('<script>alert(');

    expect(calls).toEqual({ lists: 0, gets: [] });
  });

  it('renders an empty revalidation jobs state', async () => {
    const { app } = makeRevalidationApp({
      list: async () => ({ jobs: [] }),
    });

    const res = await app.request('/revalidation');
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('No revalidation jobs recorded.');
    expect(html).not.toContain('id="revalidation-jobs-table"');
    expect(html).not.toContain('id="revalidation-job-panel"');
  });

  it('fails soft across list and detail reads with joined errors, 404 retention, and 5xx precedence', async () => {
    const missing = makeRevalidationApp({
      get: async () => {
        throw new RegistryApiError(
          'Revalidation job not found.',
          404,
          'REVALIDATION_JOB_NOT_FOUND',
        );
      },
    });
    const missingRes = await missing.app.request('/revalidation?job_id=missing');
    expect(missingRes.status).toBe(404);
    const missingHtml = await missingRes.text();
    expect(missingHtml).toContain('Revalidation job not found.');
    expect(missingHtml).toContain('id="revalidation-jobs-table"');
    expect(missingHtml).not.toContain('id="revalidation-job-panel"');
    expect(missingHtml).toContain('value="missing"');
    expect(missing.calls.gets).toEqual(['missing']);

    const listFailure = makeRevalidationApp({
      list: async () => {
        throw new RegistryApiError(
          'Revalidation job store unavailable.',
          503,
          'REVALIDATION_STORE_UNAVAILABLE',
        );
      },
    });
    const listRes = await listFailure.app.request('/revalidation');
    expect(listRes.status).toBe(503);
    const listHtml = await listRes.text();
    expect(listHtml).toContain('Revalidation job store unavailable.');
    expect(listHtml).not.toContain('id="revalidation-jobs-table"');
    expect(listFailure.calls.gets).toEqual([]);

    const listFailureWithDetail = makeRevalidationApp({
      list: async () => {
        throw new RegistryApiError(
          'Revalidation job store unavailable.',
          503,
          'REVALIDATION_STORE_UNAVAILABLE',
        );
      },
      get: async () => ({ revalidation_job: executedJob }),
    });
    const selectedRes = await listFailureWithDetail.app.request('/revalidation?job_id=job-2');
    expect(selectedRes.status).toBe(503);
    const selectedHtml = await selectedRes.text();
    expect(selectedHtml).toContain('Revalidation job store unavailable.');
    expect(selectedHtml).not.toContain('id="revalidation-jobs-table"');
    expect(selectedHtml).toContain('id="revalidation-job-panel"');
    expect(selectedHtml).toContain('Selected revalidation job <code>job-2</code>');
    expect(listFailureWithDetail.calls.gets).toEqual(['job-2']);

    const detailFailure = makeRevalidationApp({
      get: async () => {
        throw new RegistryApiError(
          'Revalidation job detail unavailable.',
          503,
          'REVALIDATION_STORE_UNAVAILABLE',
        );
      },
    });
    const detailRes = await detailFailure.app.request('/revalidation?job_id=job-2');
    expect(detailRes.status).toBe(503);
    const detailHtml = await detailRes.text();
    expect(detailHtml).toContain('Revalidation job detail unavailable.');
    expect(detailHtml).toContain('id="revalidation-jobs-table"');
    expect(detailHtml).not.toContain('id="revalidation-job-panel"');

    const precedence = makeRevalidationApp({
      list: async () => {
        throw new RegistryApiError('Revalidation list not found.', 404, 'LIST_NOT_FOUND');
      },
      get: async () => {
        throw new RegistryApiError(
          'Revalidation job store unavailable.',
          503,
          'REVALIDATION_STORE_UNAVAILABLE',
        );
      },
    });
    const precedenceRes = await precedence.app.request('/revalidation?job_id=job-2');
    expect(precedenceRes.status).toBe(503);
    const precedenceHtml = await precedenceRes.text();
    expect(precedenceHtml).toContain(
      'Revalidation list not found. Revalidation job store unavailable.',
    );
    expect(precedenceHtml).not.toContain('id="revalidation-jobs-table"');
    expect(precedenceHtml).not.toContain('id="revalidation-job-panel"');
  });

  it('escapes hostile job records, detail properties, inspect links, and form values', async () => {
    const hostileJob: RevalidationJobSummary = {
      urn: '<script>alert(1)</script>',
      properties: {
        job_id: '"><script>alert(2)</script>',
        scope: '<script>alert(3)</script>',
        summary: '<script>alert(4)</script>',
      },
    };
    const { app } = makeRevalidationApp({
      list: async () => ({ jobs: [hostileJob] }),
      get: async () => ({ revalidation_job: hostileJob }),
    });
    const hostileFormValue = '<script>alert(5)</script>';

    const res = await app.request(
      `/revalidation?job_id=${encodeURIComponent(hostileFormValue)}`,
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).not.toContain('<script>alert(');
    for (let marker = 1; marker <= 5; marker += 1) {
      expect(html).toContain(`&lt;script&gt;alert(${marker})&lt;/script&gt;`);
    }
    expect(html).toContain('data-copy="&lt;script&gt;alert(1)&lt;/script&gt;"');
    expect(html).toContain(
      `/revalidation?job_id=${encodeURIComponent('"><script>alert(2)</script>')}`,
    );
  });

  it('tolerates lone surrogates in revalidation job inspect links', async () => {
    const { app } = makeRevalidationApp({
      list: async () => ({
        jobs: [
          {
            ...plannedJob,
            properties: { job_id: 'job/\uD800', status: 'planned' },
          },
        ],
      }),
    });

    const res = await app.request('/revalidation');
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('/revalidation?job_id=job%2F%EF%BF%BD');
  });
});
