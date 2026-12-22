import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type RegistryApiClient,
  type TimeAwareCommitDetails,
  type TimeAwareRefDetails,
  type TimeAwareSummary,
  type TimeAwareTagDetails,
  type TimeAwareWorkspaceDetails,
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

const commitMain: TimeAwareSummary = {
  urn: 'urn:sg:commit:c-main',
  properties: {
    commit_id: 'c-main',
    author: 'alice',
    message: 'Main commit',
    transaction_time: '2026-03-01T00:00:00.000Z',
    valid_from: '2026-03-02T00:00:00.000Z',
  },
};
const commitParent: TimeAwareSummary = {
  urn: 'urn:sg:commit:c-root',
  properties: { commit_id: 'c-root', author: 'root-author', message: 'Root commit' },
};
const commitChild: TimeAwareSummary = {
  urn: 'urn:sg:commit:c-child',
  properties: { commit_id: 'c-child', author: 'child-author', message: 'Child commit' },
};
const manifestFixture: TimeAwareSummary = {
  urn: 'urn:sg:artifact-manifest:m-1',
  properties: { manifest_id: 'm-1', author: 'alice', created_at: '2026-03-01T00:00:00.000Z' },
};
const blobSha = 'a'.repeat(64);
const blobFixture: TimeAwareSummary = {
  urn: `urn:sg:artifact-blob:sha256:${blobSha}`,
  properties: { sha256: blobSha, size_bytes: 42, media_type: 'text/markdown' },
};
const refMain: TimeAwareSummary = {
  urn: 'urn:sg:ref:main',
  properties: { ref_name: 'main', author: 'alice', updated_at: '2026-03-02T00:00:00.000Z' },
};
const tagV1: TimeAwareSummary = {
  urn: 'urn:sg:tag:v1',
  properties: { tag_name: 'v1', author: 'bob', immutable_reason: 'release' },
};
const workspaceWs1: TimeAwareSummary = {
  urn: 'urn:sg:workspace:ws-1',
  properties: {
    workspace_id: 'ws-1',
    owner: 'carol',
    expires_at: '2026-06-01T00:00:00.000Z',
    promotion_path: 'main',
  },
};

const commitDetailsFixture: TimeAwareCommitDetails = {
  commit: commitMain,
  parent_commits: [commitParent],
  child_commits: [commitChild],
  manifests: [manifestFixture],
  blobs: [blobFixture],
  refs: [refMain],
  tags: [tagV1],
  workspaces: [workspaceWs1],
};
const refDetailsFixture: TimeAwareRefDetails = {
  ref: refMain,
  target_commit: commitMain,
  target_commit_parents: [commitParent],
};
const tagDetailsFixture: TimeAwareTagDetails = {
  tag: tagV1,
  target_commit: commitMain,
  target_commit_parents: [commitParent],
};
const workspaceDetailsFixture: TimeAwareWorkspaceDetails = {
  workspace: workspaceWs1,
  base_commit: commitMain,
  base_commit_parents: [commitParent],
};

type TemporalOpts = { validAt?: string; transactionAsOf?: string };
type RefFilterOpts = { commitUrn?: string; validAt?: string; transactionAsOf?: string };
type WorkspaceFilterOpts = { baseCommitUrn?: string; validAt?: string; transactionAsOf?: string };

function makeTimeAwareApp(
  options: {
    listCommits?: (opts?: TemporalOpts) => Promise<{ commits: TimeAwareSummary[] }>;
    getCommit?: (commitId: string, opts?: TemporalOpts) => Promise<TimeAwareCommitDetails>;
    listRefs?: (opts?: RefFilterOpts) => Promise<{ refs: TimeAwareSummary[] }>;
    getRef?: (refName: string) => Promise<TimeAwareRefDetails>;
    listTags?: (opts?: RefFilterOpts) => Promise<{ tags: TimeAwareSummary[] }>;
    getTag?: (tagName: string) => Promise<TimeAwareTagDetails>;
    listWorkspaces?: (opts?: WorkspaceFilterOpts) => Promise<{ workspaces: TimeAwareSummary[] }>;
    getWorkspace?: (workspaceId: string) => Promise<TimeAwareWorkspaceDetails>;
  } = {},
) {
  const calls = {
    commits: [] as Array<TemporalOpts | undefined>,
    refs: [] as Array<RefFilterOpts | undefined>,
    tags: [] as Array<RefFilterOpts | undefined>,
    workspaces: [] as Array<WorkspaceFilterOpts | undefined>,
    getCommits: [] as Array<{ commitId: string; opts: TemporalOpts | undefined }>,
    getRefs: [] as string[],
    getTags: [] as string[],
    getWorkspaces: [] as string[],
  };
  const registryApi = {
    listCommits: async (opts?: TemporalOpts) => {
      calls.commits.push(opts);
      if (options.listCommits) return await options.listCommits(opts);
      return { commits: [commitMain, commitParent] };
    },
    getCommit: async (commitId: string, opts?: TemporalOpts) => {
      calls.getCommits.push({ commitId, opts });
      if (options.getCommit) return await options.getCommit(commitId, opts);
      return commitDetailsFixture;
    },
    listRefs: async (opts?: RefFilterOpts) => {
      calls.refs.push(opts);
      if (options.listRefs) return await options.listRefs(opts);
      return { refs: [refMain] };
    },
    getRef: async (refName: string) => {
      calls.getRefs.push(refName);
      if (options.getRef) return await options.getRef(refName);
      return refDetailsFixture;
    },
    listTags: async (opts?: RefFilterOpts) => {
      calls.tags.push(opts);
      if (options.listTags) return await options.listTags(opts);
      return { tags: [tagV1] };
    },
    getTag: async (tagName: string) => {
      calls.getTags.push(tagName);
      if (options.getTag) return await options.getTag(tagName);
      return tagDetailsFixture;
    },
    listWorkspaces: async (opts?: WorkspaceFilterOpts) => {
      calls.workspaces.push(opts);
      if (options.listWorkspaces) return await options.listWorkspaces(opts);
      return { workspaces: [workspaceWs1] };
    },
    getWorkspace: async (workspaceId: string) => {
      calls.getWorkspaces.push(workspaceId);
      if (options.getWorkspace) return await options.getWorkspace(workspaceId);
      return workspaceDetailsFixture;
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

describe('HttpRegistryApiClient time-aware reads', () => {
  const apiOrigin = 'https://api.example.test';

  it('GETs time-aware lists and encoded details with temporal filters and CF headers', async () => {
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
        if (pathname === '/v1/time-aware/commits') body = { commits: [commitMain] };
        else if (pathname.startsWith('/v1/time-aware/commits/')) body = commitDetailsFixture;
        else if (pathname === '/v1/time-aware/refs') body = { refs: [refMain] };
        else if (pathname.startsWith('/v1/time-aware/refs/')) body = refDetailsFixture;
        else if (pathname === '/v1/time-aware/tags') body = { tags: [tagV1] };
        else if (pathname.startsWith('/v1/time-aware/tags/')) body = tagDetailsFixture;
        else if (pathname === '/v1/time-aware/workspaces') body = { workspaces: [workspaceWs1] };
        else body = workspaceDetailsFixture;
        return new Response(JSON.stringify(body), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await expect(client.listCommits()).resolves.toEqual({ commits: [commitMain] });
    await expect(
      client.listCommits({
        validAt: '2026-03-03T00:00:00Z',
        transactionAsOf: '2026-03-10T00:00:00Z',
      }),
    ).resolves.toEqual({ commits: [commitMain] });
    await expect(
      client.getCommit('c/1', { validAt: '2026-03-03T00:00:00Z' }),
    ).resolves.toEqual(commitDetailsFixture);
    await expect(
      client.listRefs({ commitUrn: 'urn:sg:commit:c-main', validAt: '2026-03-03T00:00:00Z' }),
    ).resolves.toEqual({ refs: [refMain] });
    await expect(client.getRef('refs/main')).resolves.toEqual(refDetailsFixture);
    await expect(
      client.listTags({
        commitUrn: 'urn:sg:commit:c-main',
        transactionAsOf: '2026-03-10T00:00:00Z',
      }),
    ).resolves.toEqual({ tags: [tagV1] });
    await expect(client.getTag('release/v1')).resolves.toEqual(tagDetailsFixture);
    await expect(
      client.listWorkspaces({
        baseCommitUrn: 'urn:sg:commit:c-main',
        validAt: '2026-03-03T00:00:00Z',
      }),
    ).resolves.toEqual({ workspaces: [workspaceWs1] });
    await expect(client.getWorkspace('ws/1')).resolves.toEqual(workspaceDetailsFixture);

    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/time-aware/commits`,
      `${apiOrigin}/v1/time-aware/commits?valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/commits/c%2F1?valid_at=2026-03-03T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/refs?commit_urn=urn%3Asg%3Acommit%3Ac-main&valid_at=2026-03-03T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/refs/refs%2Fmain`,
      `${apiOrigin}/v1/time-aware/tags?commit_urn=urn%3Asg%3Acommit%3Ac-main&transaction_as_of=2026-03-10T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/tags/release%2Fv1`,
      `${apiOrigin}/v1/time-aware/workspaces?base_commit_urn=urn%3Asg%3Acommit%3Ac-main&valid_at=2026-03-03T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/workspaces/ws%2F1`,
    ]);
    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.headers.get('accept')).toBe('application/json');
      expect(entry.headers.get('authorization')).toBeNull();
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
      expect(entry.headers.get('cf-access-client-secret')).toBe('st-secret');
    }
  });

  it('maps missing time-aware entity errors to RegistryApiError', async () => {
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(
          JSON.stringify({
            error: { code: 'COMMIT_NOT_FOUND', message: 'Commit not found.' },
          }),
          { status: 404, headers: { 'content-type': 'application/json' } },
        )) as unknown as typeof fetch,
    });

    const promise = client.getCommit('missing');
    await expect(promise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(promise).rejects.toMatchObject({
      status: 404,
      code: 'COMMIT_NOT_FOUND',
      message: 'Commit not found.',
    });
  });
});

describe('GET /time-aware', () => {
  it('lists commits, refs, tags, and workspaces read-only with a GET-only form and no write controls', async () => {
    const { app, calls } = makeTimeAwareApp();

    const res = await app.request('/time-aware');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.commits).toEqual([{}]);
    expect(calls.refs).toEqual([{}]);
    expect(calls.tags).toEqual([{}]);
    expect(calls.workspaces).toEqual([{}]);
    expect(calls.getCommits).toEqual([]);
    expect(calls.getRefs).toEqual([]);
    expect(calls.getTags).toEqual([]);
    expect(calls.getWorkspaces).toEqual([]);

    expect(html).toContain(
      '<a class="nav-link" href="/time-aware" aria-current="page">Time-aware</a>',
    );
    expect(html).toContain('<form method="get" action="/time-aware">');
    for (const [name, maxLength] of [
      ['valid_at', 100],
      ['transaction_as_of', 100],
      ['commit_urn', 500],
      ['base_commit_urn', 500],
      ['commit_id', 500],
      ['ref_name', 500],
      ['tag_name', 500],
      ['workspace_id', 500],
    ] as const) {
      expect(html).toContain(`name="${name}"`);
      expect(html).toContain(`type="text" maxlength="${maxLength}"`);
    }
    expect(html).toContain(
      'Nothing on this page creates commits, refs, tags, workspaces, GC jobs, or drafts',
    );
    expect(html).toContain('id="time-aware-commits-table"');
    expect(html).toContain('id="time-aware-refs-table"');
    expect(html).toContain('id="time-aware-tags-table"');
    expect(html).toContain('id="time-aware-workspaces-table"');
    expect(html).toContain('urn:sg:commit:c-main');
    expect(html).toContain('Main commit');
    expect(html).toContain('urn:sg:ref:main');
    expect(html).toContain('urn:sg:tag:v1');
    expect(html).toContain('urn:sg:workspace:ws-1');
    expect(html).toContain('/time-aware?commit_id=c-main');
    expect(html).toContain('/time-aware?commit_id=c-root');
    expect(html).toContain('/time-aware?ref_name=main');
    expect(html).toContain('/time-aware?tag_name=v1');
    expect(html).toContain('/time-aware?workspace_id=ws-1');
    expect(html).not.toContain('Selected commit');
    expect(html).not.toContain('Selected ref');
    expect(html).not.toContain('Selected tag');
    expect(html).not.toContain('Selected workspace');

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/time-aware">']);
    expect(html).not.toContain('action="/v1/time-aware"');
    expect(html).not.toContain('method="post"');
    expect(html).not.toContain('>Create<');
    expect(html).not.toContain('>Execute<');
    expect(html).not.toContain('>Draft<');

    const post = await app.request('/time-aware', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls.commits).toHaveLength(1);
    expect(calls.refs).toHaveLength(1);
  });

  it('forwards temporal and entity filters and renders all four selected detail records', async () => {
    const { app, calls } = makeTimeAwareApp();

    const res = await app.request(
      '/time-aware?valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z&commit_urn=urn%3Asg%3Acommit%3Ac-main&base_commit_urn=urn%3Asg%3Acommit%3Ac-main&commit_id=c-main&ref_name=main&tag_name=v1&workspace_id=ws-1',
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.commits).toEqual([
      { validAt: '2026-03-03T00:00:00Z', transactionAsOf: '2026-03-10T00:00:00Z' },
    ]);
    expect(calls.refs).toEqual([
      {
        commitUrn: 'urn:sg:commit:c-main',
        validAt: '2026-03-03T00:00:00Z',
        transactionAsOf: '2026-03-10T00:00:00Z',
      },
    ]);
    expect(calls.tags).toEqual([
      {
        commitUrn: 'urn:sg:commit:c-main',
        validAt: '2026-03-03T00:00:00Z',
        transactionAsOf: '2026-03-10T00:00:00Z',
      },
    ]);
    expect(calls.workspaces).toEqual([
      {
        baseCommitUrn: 'urn:sg:commit:c-main',
        validAt: '2026-03-03T00:00:00Z',
        transactionAsOf: '2026-03-10T00:00:00Z',
      },
    ]);
    expect(calls.getCommits).toEqual([
      {
        commitId: 'c-main',
        opts: { validAt: '2026-03-03T00:00:00Z', transactionAsOf: '2026-03-10T00:00:00Z' },
      },
    ]);
    expect(calls.getRefs).toEqual(['main']);
    expect(calls.getTags).toEqual(['v1']);
    expect(calls.getWorkspaces).toEqual(['ws-1']);

    expect(html).toContain('Selected commit <code>c-main</code>');
    expect(html).toContain('id="time-aware-commit-parents"');
    expect(html).toContain('id="time-aware-commit-children"');
    expect(html).toContain('id="time-aware-commit-manifests"');
    expect(html).toContain('id="time-aware-commit-blobs"');
    expect(html).toContain('id="time-aware-commit-refs"');
    expect(html).toContain('id="time-aware-commit-tags"');
    expect(html).toContain('id="time-aware-commit-workspaces"');
    expect(html).toContain('urn:sg:commit:c-root');
    expect(html).toContain('urn:sg:commit:c-child');
    expect(html).toContain('urn:sg:artifact-manifest:m-1');
    expect(html).toContain(`urn:sg:artifact-blob:sha256:${blobSha}`);
    expect(html).toContain('id="time-aware-ref-target-parents"');
    expect(html).toContain('id="time-aware-tag-target-parents"');
    expect(html).toContain('id="time-aware-workspace-base-parents"');
    expect(html).toContain('Selected ref <code>main</code>');
    expect(html).toContain('Selected tag <code>v1</code>');
    expect(html).toContain('Selected workspace <code>ws-1</code>');
    expect(html).toContain('Target commit');
    expect(html).toContain('Base commit');
    expect(html).toContain('immutable_reason');
    expect(html).toContain('release');
    expect(html).toContain('promotion_path');
    expect(html).toContain('value="2026-03-03T00:00:00Z"');
    expect(html).toContain('value="2026-03-10T00:00:00Z"');
    expect(html).toContain('value="urn:sg:commit:c-main"');
    expect(html).toContain('value="c-main"');
    expect(html).toContain('value="main"');
    expect(html).toContain('value="v1"');
    expect(html).toContain('value="ws-1"');
  });

  it('trims inputs, accepts 100/500-char boundaries, and treats blanks as absent', async () => {
    const { app, calls } = makeTimeAwareApp();

    const padded = await app.request(
      `/time-aware?valid_at=${encodeURIComponent(' 2026-03-03T00:00:00Z ')}&transaction_as_of=${encodeURIComponent(
        ' 2026-03-10T00:00:00Z ',
      )}&commit_urn=${encodeURIComponent(' urn:sg:commit:c-main ')}&base_commit_urn=${encodeURIComponent(
        ' urn:sg:commit:c-main ',
      )}&commit_id=${encodeURIComponent(' c-main ')}&ref_name=${encodeURIComponent(
        ' main ',
      )}&tag_name=${encodeURIComponent(' v1 ')}&workspace_id=${encodeURIComponent(' ws-1 ')}`,
    );
    expect(padded.status).toBe(200);
    const paddedHtml = await padded.text();
    expect(paddedHtml).toContain('value="2026-03-03T00:00:00Z"');
    expect(paddedHtml).toContain('value="c-main"');
    expect(paddedHtml).toContain('value="main"');
    expect(calls.refs).toEqual([
      {
        commitUrn: 'urn:sg:commit:c-main',
        validAt: '2026-03-03T00:00:00Z',
        transactionAsOf: '2026-03-10T00:00:00Z',
      },
    ]);
    expect(calls.getRefs).toEqual(['main']);
    expect(calls.getTags).toEqual(['v1']);
    expect(calls.getWorkspaces).toEqual(['ws-1']);

    const longDate = `2026-03-03T00:00:00.${'0'.repeat(79)}Z`;
    expect(longDate).toHaveLength(100);
    const longId = 'x'.repeat(500);
    const boundary = await app.request(
      `/time-aware?valid_at=${longDate}&transaction_as_of=${longDate}&commit_urn=${longId}&base_commit_urn=${longId}&commit_id=${longId}&ref_name=${longId}&tag_name=${longId}&workspace_id=${longId}`,
    );
    expect(boundary.status).toBe(200);
    expect(calls.commits.at(-1)).toEqual({
      validAt: longDate,
      transactionAsOf: longDate,
    });
    expect(calls.refs.at(-1)).toEqual({
      commitUrn: longId,
      validAt: longDate,
      transactionAsOf: longDate,
    });
    expect(calls.workspaces.at(-1)).toEqual({
      baseCommitUrn: longId,
      validAt: longDate,
      transactionAsOf: longDate,
    });
    expect(calls.getCommits.at(-1)?.commitId).toBe(longId);
    expect(calls.getRefs.at(-1)).toBe(longId);
    expect(calls.getTags.at(-1)).toBe(longId);
    expect(calls.getWorkspaces.at(-1)).toBe(longId);

    const callsBeforeBlank = {
      commits: calls.commits.length,
      refs: calls.refs.length,
      tags: calls.tags.length,
      workspaces: calls.workspaces.length,
      getCommits: calls.getCommits.length,
      getRefs: calls.getRefs.length,
      getTags: calls.getTags.length,
      getWorkspaces: calls.getWorkspaces.length,
    };
    const blank = await app.request(
      '/time-aware?valid_at=%20&transaction_as_of=%20&commit_urn=%20&base_commit_urn=%20&commit_id=%20&ref_name=%20&tag_name=%20&workspace_id=%20',
    );
    expect(blank.status).toBe(200);
    expect(calls.commits.at(-1)).toEqual({});
    expect(calls.refs.at(-1)).toEqual({});
    expect(calls.tags.at(-1)).toEqual({});
    expect(calls.workspaces.at(-1)).toEqual({});
    expect(calls.getCommits).toHaveLength(callsBeforeBlank.getCommits);
    expect(calls.getRefs).toHaveLength(callsBeforeBlank.getRefs);
    expect(calls.getTags).toHaveLength(callsBeforeBlank.getTags);
    expect(calls.getWorkspaces).toHaveLength(callsBeforeBlank.getWorkspaces);
  });

  it('rejects invalid temporal values, overlong identifiers, and joined hostile errors locally', async () => {
    const { app, calls } = makeTimeAwareApp();

    for (const param of ['valid_at', 'transaction_as_of'] as const) {
      for (const raw of ['not-a-date', '2026-13-99', 'abc']) {
        const res = await app.request(`/time-aware?${param}=${encodeURIComponent(raw)}`);
        expect(res.status).toBe(400);
        const html = await res.text();
        expect(html).toContain(`${param} must be an ISO-like datetime.`);
        expect(html).toContain(`value="${raw}"`);
      }
      const longDate = `2026-03-03T00:00:00.${'0'.repeat(80)}Z`;
      const res = await app.request(`/time-aware?${param}=${encodeURIComponent(longDate)}`);
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain(`${param} must be at most 100 characters.`);
    }

    for (const [param, message] of [
      ['commit_urn', 'Commit URN must be at most 500 characters.'],
      ['base_commit_urn', 'Base commit URN must be at most 500 characters.'],
      ['commit_id', 'Commit id must be at most 500 characters.'],
      ['ref_name', 'Ref name must be at most 500 characters.'],
      ['tag_name', 'Tag name must be at most 500 characters.'],
      ['workspace_id', 'Workspace id must be at most 500 characters.'],
    ] as const) {
      const res = await app.request(`/time-aware?${param}=${'x'.repeat(501)}`);
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain(message);
      expect(html).not.toContain('id="time-aware-commits-table"');
    }

    const hostileCommitUrn = `"><script>alert(1)</script>${'x'.repeat(500)}`;
    const hostileWorkspaceId = `"><script>alert(3)</script>${'w'.repeat(500)}`;
    const joined = await app.request(
      `/time-aware?valid_at=${encodeURIComponent('<script>alert(2)</script>')}&commit_urn=${encodeURIComponent(
        hostileCommitUrn,
      )}&workspace_id=${encodeURIComponent(hostileWorkspaceId)}`,
    );
    expect(joined.status).toBe(400);
    const joinedHtml = await joined.text();
    expect(joinedHtml).toContain('valid_at must be an ISO-like datetime.');
    expect(joinedHtml).toContain('Commit URN must be at most 500 characters.');
    expect(joinedHtml).toContain('Workspace id must be at most 500 characters.');
    expect(joinedHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(joinedHtml).toContain('&lt;script&gt;alert(2)&lt;/script&gt;');
    expect(joinedHtml).toContain('&lt;script&gt;alert(3)&lt;/script&gt;');
    expect(joinedHtml).not.toContain('<script>alert(');

    expect(calls).toEqual({
      commits: [],
      refs: [],
      tags: [],
      workspaces: [],
      getCommits: [],
      getRefs: [],
      getTags: [],
      getWorkspaces: [],
    });
  });

  it('renders empty list states and empty ref/tag/workspace target states', async () => {
    const { app } = makeTimeAwareApp({
      listCommits: async () => ({ commits: [] }),
      listRefs: async () => ({ refs: [] }),
      listTags: async () => ({ tags: [] }),
      listWorkspaces: async () => ({ workspaces: [] }),
      getRef: async () => ({
        ref: refMain,
        target_commit: null,
        target_commit_parents: [],
      }),
      getTag: async () => ({
        tag: tagV1,
        target_commit: null,
        target_commit_parents: [],
      }),
      getWorkspace: async () => ({
        workspace: workspaceWs1,
        base_commit: null,
        base_commit_parents: [],
      }),
    });

    const res = await app.request(
      '/time-aware?ref_name=main&tag_name=v1&workspace_id=ws-1',
    );
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('No commits recorded.');
    expect(html).toContain('No refs recorded.');
    expect(html).toContain('No tags recorded.');
    expect(html).toContain('No workspaces recorded.');
    expect(html).not.toContain('id="time-aware-commits-table"');
    expect(html).not.toContain('id="time-aware-refs-table"');
    expect(html).not.toContain('id="time-aware-tags-table"');
    expect(html).not.toContain('id="time-aware-workspaces-table"');
    expect(html.match(/No target commit recorded\./g)).toHaveLength(2);
    expect(html.match(/No target commit parents recorded\./g)).toHaveLength(2);
    expect(html).not.toContain('id="time-aware-ref-target-parents"');
    expect(html).not.toContain('id="time-aware-tag-target-parents"');
    expect(html).toContain('Selected ref <code>main</code>');
    expect(html).toContain('Selected tag <code>v1</code>');
    expect(html).toContain('Selected workspace <code>ws-1</code>');
    expect(html).toContain('No base commit recorded.');
    expect(html).toContain('No base commit parents recorded.');
    expect(html).not.toContain('id="time-aware-workspace-base-parents"');
  });

  it('fails soft per list/detail section and maps missing selections while retaining successful records', async () => {
    const missingRef = makeTimeAwareApp({
      getRef: async () => {
        throw new RegistryApiError('Ref not found.', 404, 'REF_NOT_FOUND');
      },
    });
    const missingRefRes = await missingRef.app.request('/time-aware?ref_name=missing');
    expect(missingRefRes.status).toBe(404);
    const missingRefHtml = await missingRefRes.text();
    expect(missingRefHtml).toContain('Ref not found.');
    expect(missingRefHtml).toContain('id="time-aware-commits-table"');
    expect(missingRefHtml).toContain('id="time-aware-refs-table"');
    expect(missingRefHtml).toContain('id="time-aware-tags-table"');
    expect(missingRefHtml).toContain('id="time-aware-workspaces-table"');
    expect(missingRefHtml).not.toContain('Selected ref');
    expect(missingRefHtml).toContain('value="missing"');
    expect(missingRef.calls.getRefs).toEqual(['missing']);

    const mixed = makeTimeAwareApp({
      getCommit: async () => {
        throw new RegistryApiError('Commit not found.', 404, 'COMMIT_NOT_FOUND');
      },
    });
    const mixedRes = await mixed.app.request(
      '/time-aware?commit_id=missing-commit&workspace_id=ws-1',
    );
    expect(mixedRes.status).toBe(404);
    const mixedHtml = await mixedRes.text();
    expect(mixedHtml).toContain('Commit not found.');
    expect(mixedHtml).toContain('id="time-aware-commits-table"');
    expect(mixedHtml).not.toContain('Selected commit');
    expect(mixedHtml).toContain('Selected workspace <code>ws-1</code>');

    const listFailure = makeTimeAwareApp({
      listCommits: async () => {
        throw new RegistryApiError(
          'Commit store unavailable.',
          503,
          'COMMIT_STORE_UNAVAILABLE',
        );
      },
    });
    const listRes = await listFailure.app.request('/time-aware');
    expect(listRes.status).toBe(503);
    const listHtml = await listRes.text();
    expect(listHtml).toContain('Commit store unavailable.');
    expect(listHtml).not.toContain('id="time-aware-commits-table"');
    expect(listHtml).toContain('id="time-aware-refs-table"');
    expect(listHtml).toContain('id="time-aware-tags-table"');
    expect(listHtml).toContain('id="time-aware-workspaces-table"');

    const precedence = makeTimeAwareApp({
      listRefs: async () => {
        throw new RegistryApiError('Ref list unavailable.', 404, 'REF_LIST_NOT_FOUND');
      },
      getTag: async () => {
        throw new RegistryApiError('Tag detail unavailable.', 503, 'TAG_STORE_UNAVAILABLE');
      },
    });
    const precedenceRes = await precedence.app.request('/time-aware?tag_name=v1');
    expect(precedenceRes.status).toBe(503);
    const precedenceHtml = await precedenceRes.text();
    expect(precedenceHtml).toContain('Ref list unavailable. Tag detail unavailable.');
    expect(precedenceHtml).toContain('id="time-aware-commits-table"');
    expect(precedenceHtml).not.toContain('id="time-aware-refs-table"');
    expect(precedenceHtml).toContain('id="time-aware-tags-table"');
    expect(precedenceHtml).not.toContain('Selected tag');

    const reversePrecedence = makeTimeAwareApp({
      listRefs: async () => {
        throw new RegistryApiError('Ref list unavailable.', 503, 'REF_LIST_UNAVAILABLE');
      },
      getTag: async () => {
        throw new RegistryApiError('Tag not found.', 404, 'TAG_NOT_FOUND');
      },
    });
    const reverseRes = await reversePrecedence.app.request('/time-aware?tag_name=missing');
    expect(reverseRes.status).toBe(503);
    const reverseHtml = await reverseRes.text();
    expect(reverseHtml).toContain('Ref list unavailable. Tag not found.');
    expect(reverseHtml).not.toContain('id="time-aware-refs-table"');
    expect(reverseHtml).not.toContain('Selected tag');
  });

  it('escapes hostile time-aware records, targets, parents, and inspect links', async () => {
    const hostileCommit: TimeAwareSummary = {
      urn: '<script>alert(1)</script>',
      properties: {
        commit_id: '"><script>alert(2)</script>',
        message: '<script>alert(3)</script>',
      },
    };
    const hostileRefSummary: TimeAwareSummary = {
      urn: '<script>alert(4)</script>',
      properties: {
        ref_name: '<script>alert(5)</script>',
        author: '<script>alert(6)</script>',
      },
    };
    const hostileRefDetails: TimeAwareRefDetails = {
      ref: hostileRefSummary,
      target_commit: {
        urn: '<script>alert(7)</script>',
        properties: { message: '<script>alert(8)</script>' },
      },
      target_commit_parents: [
        {
          urn: '<script>alert(9)</script>',
          properties: {},
        },
      ],
    };
    const { app } = makeTimeAwareApp({
      listCommits: async () => ({ commits: [hostileCommit] }),
      listRefs: async () => ({ refs: [hostileRefSummary] }),
      getRef: async () => hostileRefDetails,
    });

    const res = await app.request('/time-aware?ref_name=hostile');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).not.toContain('<script>alert(');
    for (let marker = 1; marker <= 9; marker += 1) {
      expect(html).toContain(`&lt;script&gt;alert(${marker})&lt;/script&gt;`);
    }
    expect(html).toContain('data-copy="&lt;script&gt;alert(1)&lt;/script&gt;"');
    expect(html).toContain(
      `/time-aware?commit_id=${encodeURIComponent('"><script>alert(2)</script>')}&amp;ref_name=hostile`,
    );
  });

  it('tolerates lone surrogates in entity selection links and preserves other selections on clear', async () => {
    const loneSurrogateApp = makeTimeAwareApp({
      listCommits: async () => ({
        commits: [{ ...commitMain, properties: { commit_id: 'c/\uD800' } }],
      }),
      listRefs: async () => ({
        refs: [{ ...refMain, properties: { ref_name: 'r/\uDC00' } }],
      }),
      listTags: async () => ({
        tags: [{ ...tagV1, properties: { tag_name: 't/\uD800' } }],
      }),
      listWorkspaces: async () => ({
        workspaces: [{ ...workspaceWs1, properties: { workspace_id: 'w/\uDC00' } }],
      }),
    });
    const listRes = await loneSurrogateApp.app.request('/time-aware');
    expect(listRes.status).toBe(200);
    const listHtml = await listRes.text();
    expect(listHtml).toContain('/time-aware?commit_id=c%2F%EF%BF%BD');
    expect(listHtml).toContain('/time-aware?ref_name=r%2F%EF%BF%BD');
    expect(listHtml).toContain('/time-aware?tag_name=t%2F%EF%BF%BD');
    expect(listHtml).toContain('/time-aware?workspace_id=w%2F%EF%BF%BD');

    const clearApp = makeTimeAwareApp();
    const clearRes = await clearApp.app.request(
      '/time-aware?valid_at=2026-03-03T00%3A00%3A00Z&commit_id=c-main&ref_name=main',
    );
    expect(clearRes.status).toBe(200);
    const clearHtml = await clearRes.text();
    expect(clearHtml).toContain(
      '<a role="button" class="secondary" href="/time-aware?valid_at=2026-03-03T00%3A00%3A00Z&amp;ref_name=main">Clear selection</a>',
    );
    expect(clearHtml).toContain(
      '<a role="button" class="secondary" href="/time-aware?valid_at=2026-03-03T00%3A00%3A00Z&amp;commit_id=c-main">Clear selection</a>',
    );
  });

  it('preserves temporal and list filters in inspect links', async () => {
    const { app } = makeTimeAwareApp();

    const res = await app.request(
      '/time-aware?valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z&commit_urn=urn%3Asg%3Acommit%3Ac-main&base_commit_urn=urn%3Asg%3Acommit%3Ac-main',
    );
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain(
      'href="/time-aware?valid_at=2026-03-03T00%3A00%3A00Z&amp;transaction_as_of=2026-03-10T00%3A00%3A00Z&amp;commit_urn=urn%3Asg%3Acommit%3Ac-main&amp;base_commit_urn=urn%3Asg%3Acommit%3Ac-main&amp;commit_id=c-main"',
    );
    expect(html).toContain(
      'href="/time-aware?valid_at=2026-03-03T00%3A00%3A00Z&amp;transaction_as_of=2026-03-10T00%3A00%3A00Z&amp;commit_urn=urn%3Asg%3Acommit%3Ac-main&amp;base_commit_urn=urn%3Asg%3Acommit%3Ac-main&amp;ref_name=main"',
    );
    expect(html).toContain(
      'href="/time-aware?valid_at=2026-03-03T00%3A00%3A00Z&amp;transaction_as_of=2026-03-10T00%3A00%3A00Z&amp;commit_urn=urn%3Asg%3Acommit%3Ac-main&amp;base_commit_urn=urn%3Asg%3Acommit%3Ac-main&amp;tag_name=v1"',
    );
    expect(html).toContain(
      'href="/time-aware?valid_at=2026-03-03T00%3A00%3A00Z&amp;transaction_as_of=2026-03-10T00%3A00%3A00Z&amp;commit_urn=urn%3Asg%3Acommit%3Ac-main&amp;base_commit_urn=urn%3Asg%3Acommit%3Ac-main&amp;workspace_id=ws-1"',
    );
  });
});
