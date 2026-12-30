import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type RegistryApiClient,
  type TimeAwareCommitAncestry,
  type TimeAwareCommitDescendants,
  type TimeAwareCommitDetails,
  type TimeAwareCommitMergeBase,
  type TimeAwareCommitRange,
  type TimeAwareCommitDiff,
  type TimeAwarePointerTimeline,
  type TimeAwareRefDetails,
  type TimeAwareSummary,
  type TimeAwareTagDetails,
  type TimeAwareWorkspaceDetails,
  type TimeAwareWorkspaceHistory,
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
const commitDiffFixture: TimeAwareCommitDiff = {
  commit: commitMain,
  base_commit: commitParent,
  manifests: {
    added: [manifestFixture],
    removed: [],
    changed: [],
    unchanged: [],
  },
  blobs: {
    added: [blobFixture],
    removed: [],
    changed: [],
    unchanged: [],
  },
};
const commitAncestryFixture: TimeAwareCommitAncestry = {
  commit: commitMain,
  max_depth: 10,
  max_nodes: 200,
  truncated: false,
  ancestors: [{ commit: commitParent, depth: 1 }],
  parent_edges: [{ commit_urn: commitMain.urn, parent_commit_urn: commitParent.urn }],
};
const commitDescendantsFixture: TimeAwareCommitDescendants = {
  commit: commitMain,
  max_depth: 10,
  max_nodes: 200,
  truncated: false,
  descendants: [{ commit: commitChild, depth: 1 }],
  child_edges: [{ parent_commit_urn: commitMain.urn, child_commit_urn: commitChild.urn }],
};
const commitMergeBaseFixture: TimeAwareCommitMergeBase = {
  commit: commitMain,
  other_commit: commitChild,
  max_depth: 10,
  max_nodes: 200,
  truncated: false,
  merge_bases: [
    {
      commit: commitParent,
      depth_from_commit: 1,
      depth_from_other: 1,
    },
  ],
};
const commitRangeFixture: TimeAwareCommitRange = {
  commit: commitMain,
  base_commit: commitParent,
  max_depth: 10,
  max_nodes: 200,
  truncated: false,
  commits: [{ commit: commitMain, depth: 0 }],
};
const pointerTimelineFixture: TimeAwarePointerTimeline = {
  entries: [
    {
      pointer_kind: 'ref',
      pointer_name: 'main',
      pointer_urn: refMain.urn,
      pointer_version: 2,
      operation: 'move',
      author: 'alice',
      recorded_at: '2026-03-05T00:00:00.000Z',
      target_commit_urn: commitMain.urn,
      previous_target_urn: commitParent.urn,
      status: null,
      previous_status: null,
      history_entry: {
        urn: 'urn:sg:pointer-history:ref:main:v2',
        properties: {
          pointer_kind: 'REF',
          pointer_name: 'main',
          pointer_version: 2,
          operation: 'move',
          target_commit_urn: commitMain.urn,
        },
      },
    },
    {
      pointer_kind: 'workspace',
      pointer_name: 'ws-1',
      pointer_urn: workspaceWs1.urn,
      pointer_version: 2,
      operation: 'transition',
      author: 'carol',
      recorded_at: '2026-03-04T00:00:00.000Z',
      target_commit_urn: commitMain.urn,
      previous_target_urn: commitMain.urn,
      status: 'promoted',
      previous_status: 'active',
      history_entry: {
        urn: 'urn:sg:pointer-history:workspace:ws-1:v2',
        properties: {
          pointer_kind: 'WORKSPACE',
          pointer_name: 'ws-1',
          pointer_version: 2,
          operation: 'transition',
          status: 'promoted',
        },
      },
    },
  ],
  total: 2,
  limit: 50,
  offset: 0,
  has_more: false,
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
const workspaceHistoryFixture: TimeAwareWorkspaceHistory = {
  workspace: workspaceWs1,
  pointer_version: 2,
  history: [
    {
      urn: 'urn:sg:pointer-history:workspace:ws-1:v1',
      properties: {
        pointer_kind: 'WORKSPACE',
        pointer_name: 'ws-1',
        pointer_version: 1,
        operation: 'create',
        status: 'active',
        previous_status: null,
        target_commit_urn: commitMain.urn,
      },
    },
    {
      urn: 'urn:sg:pointer-history:workspace:ws-1:v2',
      properties: {
        pointer_kind: 'WORKSPACE',
        pointer_name: 'ws-1',
        pointer_version: 2,
        operation: 'transition',
        status: 'promoted',
        previous_status: 'active',
        target_commit_urn: commitMain.urn,
      },
    },
  ],
};

type TemporalOpts = { validAt?: string; transactionAsOf?: string };
type AncestryOpts = TemporalOpts & { maxDepth?: number; maxNodes?: number };
type TimelineOpts = TemporalOpts & {
  pointerKind?: 'ref' | 'workspace';
  pointerName?: string;
  author?: string;
  since?: string;
  until?: string;
  limit?: number;
  offset?: number;
};
type RefFilterOpts = { commitUrn?: string; validAt?: string; transactionAsOf?: string };
type WorkspaceFilterOpts = { baseCommitUrn?: string; validAt?: string; transactionAsOf?: string };

function makeTimeAwareApp(
  options: {
    listCommits?: (opts?: TemporalOpts) => Promise<{ commits: TimeAwareSummary[] }>;
    getCommit?: (commitId: string, opts?: TemporalOpts) => Promise<TimeAwareCommitDetails>;
    getCommitDiff?: (
      commitId: string,
      opts?: TemporalOpts & { baseCommitId?: string },
    ) => Promise<TimeAwareCommitDiff>;
    getCommitAncestry?: (
      commitId: string,
      opts?: AncestryOpts,
    ) => Promise<TimeAwareCommitAncestry>;
    getCommitDescendants?: (
      commitId: string,
      opts?: AncestryOpts,
    ) => Promise<TimeAwareCommitDescendants>;
    getCommitMergeBase?: (
      commitId: string,
      otherCommitId: string,
      opts?: AncestryOpts,
    ) => Promise<TimeAwareCommitMergeBase>;
    getCommitRange?: (
      commitId: string,
      baseCommitId: string,
      opts?: AncestryOpts,
    ) => Promise<TimeAwareCommitRange>;
    getPointerTimeline?: (opts?: TimelineOpts) => Promise<TimeAwarePointerTimeline>;
    listRefs?: (opts?: RefFilterOpts) => Promise<{ refs: TimeAwareSummary[] }>;
    getRef?: (refName: string, opts?: TemporalOpts) => Promise<TimeAwareRefDetails>;
    getRefHistory?: (refName: string, opts?: TemporalOpts) => Promise<{
      ref: TimeAwareSummary;
      pointer_version: number;
      history: TimeAwareSummary[];
    }>;
    listTags?: (opts?: RefFilterOpts) => Promise<{ tags: TimeAwareSummary[] }>;
    getTag?: (tagName: string, opts?: TemporalOpts) => Promise<TimeAwareTagDetails>;
    listWorkspaces?: (opts?: WorkspaceFilterOpts) => Promise<{ workspaces: TimeAwareSummary[] }>;
    getWorkspace?: (workspaceId: string, opts?: TemporalOpts) => Promise<TimeAwareWorkspaceDetails>;
    getWorkspaceHistory?: (
      workspaceId: string,
      opts?: TemporalOpts,
    ) => Promise<TimeAwareWorkspaceHistory>;
  } = {},
) {
  const calls = {
    commits: [] as Array<TemporalOpts | undefined>,
    refs: [] as Array<RefFilterOpts | undefined>,
    tags: [] as Array<RefFilterOpts | undefined>,
    workspaces: [] as Array<WorkspaceFilterOpts | undefined>,
    getCommits: [] as Array<{ commitId: string; opts: TemporalOpts | undefined }>,
    getCommitDiffs: [] as Array<{
      commitId: string;
      opts: (TemporalOpts & { baseCommitId?: string }) | undefined;
    }>,
    getCommitAncestries: [] as Array<{
      commitId: string;
      opts: AncestryOpts | undefined;
    }>,
    getPointerTimelines: [] as Array<TimelineOpts | undefined>,
    getCommitDescendants: [] as Array<{
      commitId: string;
      opts: AncestryOpts | undefined;
    }>,
    getCommitMergeBases: [] as Array<{
      commitId: string;
      otherCommitId: string;
      opts: AncestryOpts | undefined;
    }>,
    getCommitRanges: [] as Array<{
      commitId: string;
      baseCommitId: string;
      opts: AncestryOpts | undefined;
    }>,
    getRefs: [] as Array<{ refName: string; opts: TemporalOpts | undefined }>,
    getRefHistories: [] as Array<{ refName: string; opts: TemporalOpts | undefined }>,
    getTags: [] as Array<{ tagName: string; opts: TemporalOpts | undefined }>,
    getWorkspaces: [] as Array<{ workspaceId: string; opts: TemporalOpts | undefined }>,
    getWorkspaceHistories: [] as Array<{ workspaceId: string; opts: TemporalOpts | undefined }>,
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
    getCommitDiff: async (
      commitId: string,
      opts?: TemporalOpts & { baseCommitId?: string },
    ) => {
      calls.getCommitDiffs.push({ commitId, opts });
      if (options.getCommitDiff) return await options.getCommitDiff(commitId, opts);
      return commitDiffFixture;
    },
    getCommitAncestry: async (commitId: string, opts?: AncestryOpts) => {
      calls.getCommitAncestries.push({ commitId, opts });
      if (options.getCommitAncestry) return await options.getCommitAncestry(commitId, opts);
      return commitAncestryFixture;
    },
    getCommitDescendants: async (commitId: string, opts?: AncestryOpts) => {
      calls.getCommitDescendants.push({ commitId, opts });
      if (options.getCommitDescendants) return await options.getCommitDescendants(commitId, opts);
      return commitDescendantsFixture;
    },
    getCommitMergeBase: async (
      commitId: string,
      otherCommitId: string,
      opts?: AncestryOpts,
    ) => {
      calls.getCommitMergeBases.push({ commitId, otherCommitId, opts });
      if (options.getCommitMergeBase) {
        return await options.getCommitMergeBase(commitId, otherCommitId, opts);
      }
      return commitMergeBaseFixture;
    },
    getCommitRange: async (
      commitId: string,
      baseCommitId: string,
      opts?: AncestryOpts,
    ) => {
      calls.getCommitRanges.push({ commitId, baseCommitId, opts });
      if (options.getCommitRange) {
        return await options.getCommitRange(commitId, baseCommitId, opts);
      }
      return commitRangeFixture;
    },
    getPointerTimeline: async (opts?: TimelineOpts) => {
      calls.getPointerTimelines.push(opts);
      if (options.getPointerTimeline) return await options.getPointerTimeline(opts);
      return pointerTimelineFixture;
    },
    listRefs: async (opts?: RefFilterOpts) => {
      calls.refs.push(opts);
      if (options.listRefs) return await options.listRefs(opts);
      return { refs: [refMain] };
    },
    getRef: async (refName: string, opts?: TemporalOpts) => {
      calls.getRefs.push({ refName, opts });
      if (options.getRef) return await options.getRef(refName, opts);
      return refDetailsFixture;
    },
    getRefHistory: async (refName: string, opts?: TemporalOpts) => {
      calls.getRefHistories.push({ refName, opts });
      if (options.getRefHistory) return await options.getRefHistory(refName, opts);
      return {
        ref: refMain,
        pointer_version: 2,
        history: [
          {
            urn: 'urn:sg:pointer-history:ref:main:v1',
            properties: {
              pointer_kind: 'REF',
              pointer_name: 'main',
              pointer_version: 1,
              operation: 'create',
              previous_target_urn: null,
              target_commit_urn: commitParent.urn,
            },
          },
          {
            urn: 'urn:sg:pointer-history:ref:main:v2',
            properties: {
              pointer_kind: 'REF',
              pointer_name: 'main',
              pointer_version: 2,
              operation: 'move',
              previous_target_urn: commitParent.urn,
              target_commit_urn: commitMain.urn,
            },
          },
        ],
      };
    },
    listTags: async (opts?: RefFilterOpts) => {
      calls.tags.push(opts);
      if (options.listTags) return await options.listTags(opts);
      return { tags: [tagV1] };
    },
    getTag: async (tagName: string, opts?: TemporalOpts) => {
      calls.getTags.push({ tagName, opts });
      if (options.getTag) return await options.getTag(tagName, opts);
      return tagDetailsFixture;
    },
    listWorkspaces: async (opts?: WorkspaceFilterOpts) => {
      calls.workspaces.push(opts);
      if (options.listWorkspaces) return await options.listWorkspaces(opts);
      return { workspaces: [workspaceWs1] };
    },
    getWorkspace: async (workspaceId: string, opts?: TemporalOpts) => {
      calls.getWorkspaces.push({ workspaceId, opts });
      if (options.getWorkspace) return await options.getWorkspace(workspaceId, opts);
      return workspaceDetailsFixture;
    },
    getWorkspaceHistory: async (workspaceId: string, opts?: TemporalOpts) => {
      calls.getWorkspaceHistories.push({ workspaceId, opts });
      if (options.getWorkspaceHistory) return await options.getWorkspaceHistory(workspaceId, opts);
      return workspaceHistoryFixture;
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
        else if (pathname === '/v1/time-aware/commits/c%2F1/diff') body = commitDiffFixture;
        else if (pathname === '/v1/time-aware/commits/c%2F1/ancestry') body = commitAncestryFixture;
        else if (pathname === '/v1/time-aware/commits/c%2F1/descendants') body = commitDescendantsFixture;
        else if (pathname === '/v1/time-aware/commits/c%2F1/merge-base') body = commitMergeBaseFixture;
        else if (pathname === '/v1/time-aware/commits/c%2F1/range') body = commitRangeFixture;
        else if (pathname === '/v1/time-aware/timeline') body = pointerTimelineFixture;
        else if (pathname.startsWith('/v1/time-aware/commits/')) body = commitDetailsFixture;
        else if (pathname === '/v1/time-aware/refs') body = { refs: [refMain] };
        else if (pathname === '/v1/time-aware/workspaces/ws%2F1/history') body = {
          workspace: workspaceWs1,
          pointer_version: 2,
          history: [
            { urn: 'urn:sg:pointer-history:workspace:ws-1:v1', properties: { pointer_version: 1 } },
            { urn: 'urn:sg:pointer-history:workspace:ws-1:v2', properties: { pointer_version: 2 } },
          ],
        };
        else if (pathname.endsWith('/history')) body = {
          ref: refMain,
          pointer_version: 2,
          history: [
            { urn: 'urn:sg:pointer-history:ref:main:v1', properties: { pointer_version: 1 } },
            { urn: 'urn:sg:pointer-history:ref:main:v2', properties: { pointer_version: 2 } },
          ],
        };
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
      client.getCommitDiff('c/1', {
        baseCommitId: 'c-root',
        validAt: '2026-03-03T00:00:00Z',
      }),
    ).resolves.toEqual(commitDiffFixture);
    await expect(
      client.getCommitAncestry('c/1', {
        maxDepth: 3,
        maxNodes: 50,
        validAt: '2026-03-03T00:00:00Z',
        transactionAsOf: '2026-03-10T00:00:00Z',
      }),
    ).resolves.toEqual(commitAncestryFixture);
    await expect(
      client.getCommitDescendants('c/1', {
        maxDepth: 3,
        maxNodes: 50,
        validAt: '2026-03-03T00:00:00Z',
        transactionAsOf: '2026-03-10T00:00:00Z',
      }),
    ).resolves.toEqual(commitDescendantsFixture);
    await expect(
      client.getCommitMergeBase('c/1', 'c/0', {
        maxDepth: 3,
        maxNodes: 50,
        validAt: '2026-03-03T00:00:00Z',
        transactionAsOf: '2026-03-10T00:00:00Z',
      }),
    ).resolves.toEqual(commitMergeBaseFixture);
    await expect(
      client.getCommitRange('c/1', 'c/0', {
        maxDepth: 3,
        maxNodes: 50,
        validAt: '2026-03-03T00:00:00Z',
        transactionAsOf: '2026-03-10T00:00:00Z',
      }),
    ).resolves.toEqual(commitRangeFixture);
    await expect(
      client.getPointerTimeline({
        pointerKind: 'ref',
        pointerName: 'main',
        author: 'alice',
        since: '2026-03-01T00:00:00Z',
        until: '2026-03-10T00:00:00Z',
        limit: 10,
        offset: 2,
        validAt: '2026-03-03T00:00:00Z',
        transactionAsOf: '2026-03-10T00:00:00Z',
      }),
    ).resolves.toEqual(pointerTimelineFixture);
    await expect(
      client.listRefs({ commitUrn: 'urn:sg:commit:c-main', validAt: '2026-03-03T00:00:00Z' }),
    ).resolves.toEqual({ refs: [refMain] });
    await expect(
      client.getRef('refs/main', { validAt: '2026-03-03T00:00:00Z' }),
    ).resolves.toEqual(refDetailsFixture);
    await expect(
      client.getRefHistory('refs/main', { transactionAsOf: '2026-03-10T00:00:00Z' }),
    ).resolves.toEqual({
      ref: refMain,
      pointer_version: 2,
      history: [
        { urn: 'urn:sg:pointer-history:ref:main:v1', properties: { pointer_version: 1 } },
        { urn: 'urn:sg:pointer-history:ref:main:v2', properties: { pointer_version: 2 } },
      ],
    });
    await expect(
      client.listTags({
        commitUrn: 'urn:sg:commit:c-main',
        transactionAsOf: '2026-03-10T00:00:00Z',
      }),
    ).resolves.toEqual({ tags: [tagV1] });
    await expect(
      client.getTag('release/v1', { transactionAsOf: '2026-03-10T00:00:00Z' }),
    ).resolves.toEqual(tagDetailsFixture);
    await expect(
      client.listWorkspaces({
        baseCommitUrn: 'urn:sg:commit:c-main',
        validAt: '2026-03-03T00:00:00Z',
      }),
    ).resolves.toEqual({ workspaces: [workspaceWs1] });
    await expect(
      client.getWorkspace('ws/1', { validAt: '2026-03-03T00:00:00Z' }),
    ).resolves.toEqual(workspaceDetailsFixture);
    await expect(
      client.getWorkspaceHistory('ws/1', { transactionAsOf: '2026-03-10T00:00:00Z' }),
    ).resolves.toMatchObject({
      workspace: workspaceWs1,
      pointer_version: 2,
    });

    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/time-aware/commits`,
      `${apiOrigin}/v1/time-aware/commits?valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/commits/c%2F1?valid_at=2026-03-03T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/commits/c%2F1/diff?base_commit_id=c-root&valid_at=2026-03-03T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/commits/c%2F1/ancestry?max_depth=3&max_nodes=50&valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/commits/c%2F1/descendants?max_depth=3&max_nodes=50&valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/commits/c%2F1/merge-base?other_commit_id=c%2F0&max_depth=3&max_nodes=50&valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/commits/c%2F1/range?base_commit_id=c%2F0&max_depth=3&max_nodes=50&valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/timeline?pointer_kind=ref&pointer_name=main&author=alice&since=2026-03-01T00%3A00%3A00Z&until=2026-03-10T00%3A00%3A00Z&limit=10&offset=2&valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/refs?commit_urn=urn%3Asg%3Acommit%3Ac-main&valid_at=2026-03-03T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/refs/refs%2Fmain?valid_at=2026-03-03T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/refs/refs%2Fmain/history?transaction_as_of=2026-03-10T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/tags?commit_urn=urn%3Asg%3Acommit%3Ac-main&transaction_as_of=2026-03-10T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/tags/release%2Fv1?transaction_as_of=2026-03-10T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/workspaces?base_commit_urn=urn%3Asg%3Acommit%3Ac-main&valid_at=2026-03-03T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/workspaces/ws%2F1?valid_at=2026-03-03T00%3A00%3A00Z`,
      `${apiOrigin}/v1/time-aware/workspaces/ws%2F1/history?transaction_as_of=2026-03-10T00%3A00%3A00Z`,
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
    expect(calls.getPointerTimelines).toEqual([{}]);
    expect(calls.refs).toEqual([{}]);
    expect(calls.tags).toEqual([{}]);
    expect(calls.workspaces).toEqual([{}]);
    expect(calls.getCommits).toEqual([]);
    expect(calls.getCommitDescendants).toEqual([]);
    expect(calls.getCommitMergeBases).toEqual([]);
    expect(calls.getCommitRanges).toEqual([]);
    expect(calls.getRefs).toEqual([]);
    expect(calls.getTags).toEqual([]);
    expect(calls.getWorkspaces).toEqual([]);
    expect(calls.getWorkspaceHistories).toEqual([]);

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
      ['base_commit_id', 500],
      ['other_commit_id', 500],
      ['max_depth', 2],
      ['max_nodes', 3],
      ['pointer_kind', 20],
      ['pointer_name', 500],
      ['author', 200],
      ['since', 100],
      ['until', 100],
      ['limit', 3],
      ['offset', 9],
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
    expect(html).toContain('id="time-aware-pointer-timeline-panel"');
    expect(html).toContain('id="time-aware-pointer-timeline-table"');
    expect(html).toContain('urn:sg:pointer-history:ref:main:v2');
    expect(html).toContain('urn:sg:pointer-history:workspace:ws-1:v2');
    expect(html).toContain('active → promoted');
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
      '/time-aware?valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z&commit_urn=urn%3Asg%3Acommit%3Ac-main&base_commit_urn=urn%3Asg%3Acommit%3Ac-main&commit_id=c-main&base_commit_id=c-root&other_commit_id=c-child&max_depth=3&max_nodes=50&pointer_kind=ref&pointer_name=main&author=alice&since=2026-03-01T00%3A00%3A00Z&until=2026-03-10T00%3A00%3A00Z&limit=10&offset=2&ref_name=main&tag_name=v1&workspace_id=ws-1',
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.commits).toEqual([
      { validAt: '2026-03-03T00:00:00Z', transactionAsOf: '2026-03-10T00:00:00Z' },
    ]);
    expect(calls.getPointerTimelines).toEqual([
      {
        pointerKind: 'ref',
        pointerName: 'main',
        author: 'alice',
        since: '2026-03-01T00:00:00Z',
        until: '2026-03-10T00:00:00Z',
        limit: 10,
        offset: 2,
        validAt: '2026-03-03T00:00:00Z',
        transactionAsOf: '2026-03-10T00:00:00Z',
      },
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
    expect(calls.getCommitDiffs).toEqual([
      {
        commitId: 'c-main',
        opts: {
          baseCommitId: 'c-root',
          validAt: '2026-03-03T00:00:00Z',
          transactionAsOf: '2026-03-10T00:00:00Z',
        },
      },
    ]);
    expect(calls.getCommitAncestries).toEqual([
      {
        commitId: 'c-main',
        opts: {
          maxDepth: 3,
          maxNodes: 50,
          validAt: '2026-03-03T00:00:00Z',
          transactionAsOf: '2026-03-10T00:00:00Z',
        },
      },
    ]);
    expect(calls.getCommitDescendants).toEqual([
      {
        commitId: 'c-main',
        opts: {
          maxDepth: 3,
          maxNodes: 50,
          validAt: '2026-03-03T00:00:00Z',
          transactionAsOf: '2026-03-10T00:00:00Z',
        },
      },
    ]);
    expect(calls.getCommitMergeBases).toEqual([
      {
        commitId: 'c-main',
        otherCommitId: 'c-child',
        opts: {
          maxDepth: 3,
          maxNodes: 50,
          validAt: '2026-03-03T00:00:00Z',
          transactionAsOf: '2026-03-10T00:00:00Z',
        },
      },
    ]);
    expect(calls.getCommitRanges).toEqual([
      {
        commitId: 'c-main',
        baseCommitId: 'c-root',
        opts: {
          maxDepth: 3,
          maxNodes: 50,
          validAt: '2026-03-03T00:00:00Z',
          transactionAsOf: '2026-03-10T00:00:00Z',
        },
      },
    ]);
    expect(calls.getRefs).toEqual([
      {
        refName: 'main',
        opts: { validAt: '2026-03-03T00:00:00Z', transactionAsOf: '2026-03-10T00:00:00Z' },
      },
    ]);
    expect(calls.getRefHistories).toEqual([
      {
        refName: 'main',
        opts: { validAt: '2026-03-03T00:00:00Z', transactionAsOf: '2026-03-10T00:00:00Z' },
      },
    ]);
    expect(calls.getTags).toEqual([
      {
        tagName: 'v1',
        opts: { validAt: '2026-03-03T00:00:00Z', transactionAsOf: '2026-03-10T00:00:00Z' },
      },
    ]);
    expect(calls.getWorkspaces).toEqual([
      {
        workspaceId: 'ws-1',
        opts: { validAt: '2026-03-03T00:00:00Z', transactionAsOf: '2026-03-10T00:00:00Z' },
      },
    ]);
    expect(calls.getWorkspaceHistories).toEqual([
      {
        workspaceId: 'ws-1',
        opts: { validAt: '2026-03-03T00:00:00Z', transactionAsOf: '2026-03-10T00:00:00Z' },
      },
    ]);

    expect(html).toContain('Selected commit <code>c-main</code>');
    expect(html).toContain('id="time-aware-commit-parents"');
    expect(html).toContain('id="time-aware-commit-children"');
    expect(html).toContain('id="time-aware-commit-manifests"');
    expect(html).toContain('id="time-aware-commit-blobs"');
    expect(html).toContain('id="time-aware-commit-refs"');
    expect(html).toContain('id="time-aware-commit-tags"');
    expect(html).toContain('id="time-aware-commit-workspaces"');
    expect(html).toContain('id="time-aware-commit-diff-panel"');
    expect(html).toContain('Manifest-first commit diff <code>c-main</code> against <code>c-root</code>');
    expect(html).toContain('id="time-aware-commit-ancestry-panel"');
    expect(html).toContain('Commit ancestry graph <code>c-main</code>');
    expect(html).toContain('id="time-aware-commit-ancestry-ancestors"');
    expect(html).toContain('id="time-aware-commit-ancestry-edges"');
    expect(html).toContain('id="time-aware-commit-descendants-panel"');
    expect(html).toContain('Commit descendants graph <code>c-main</code>');
    expect(html).toContain('id="time-aware-commit-descendants-descendants"');
    expect(html).toContain('id="time-aware-commit-descendants-edges"');
    expect(html).toContain(
      'Bounded breadth-first reverse-lineage descendants (max depth 10, max nodes 200); no matching descendants fell outside the requested bounds.',
    );
    expect(html).toContain('id="time-aware-commit-merge-base-panel"');
    expect(html).toContain(
      'Commit merge base <code>c-main</code> and <code>c-child</code>',
    );
    expect(html).toContain('id="time-aware-commit-merge-base"');
    expect(html).toContain(
      'Bounded breadth-first lowest common ancestors (max depth 10, max nodes 200); no matching ancestors fell outside the requested bounds.',
    );
    expect(html).toContain('id="time-aware-commit-range-panel"');
    expect(html).toContain('Commit range <code>c-root</code>..<code>c-main</code>');
    expect(html).toContain('id="time-aware-commit-range"');
    expect(html).toContain(
      'Bounded breadth-first commits reachable from the commit and excluding the base commit and its reachable ancestors (max depth 10, max nodes 200); no matching commits fell outside the requested bounds.',
    );
    expect(html).toContain('value="c-child"');
    expect(html).toContain('id="time-aware-pointer-timeline-panel"');
    expect(html).toContain('id="time-aware-pointer-timeline-table"');
    expect(html).toContain('Showing 2 of 2 matching entries (limit 50, offset 0, no more entries)');
    expect(html).toContain('urn:sg:pointer-history:ref:main:v2');
    expect(html).toContain('active → promoted');
    expect(html).toContain('value="3"');
    expect(html).toContain('value="50"');
    expect(html).toContain('value="ref"');
    expect(html).toContain('value="alice"');
    expect(html).toContain('value="2026-03-01T00:00:00Z"');
    expect(html).toContain('value="10"');
    expect(html).toContain('value="2"');
    expect(html).toContain('id="time-aware-manifest-diff-added"');
    expect(html).toContain('id="time-aware-blob-diff-added"');
    expect(html).toContain('urn:sg:commit:c-root');
    expect(html).toContain('urn:sg:commit:c-child');
    expect(html).toContain('urn:sg:artifact-manifest:m-1');
    expect(html).toContain(`urn:sg:artifact-blob:sha256:${blobSha}`);
    expect(html).toContain('id="time-aware-ref-target-parents"');
    expect(html).toContain('id="time-aware-ref-history-panel"');
    expect(html).toContain('id="time-aware-ref-history"');
    expect(html).toContain('id="time-aware-tag-target-parents"');
    expect(html).toContain('id="time-aware-workspace-base-parents"');
    expect(html).toContain('id="time-aware-workspace-history-panel"');
    expect(html).toContain('id="time-aware-workspace-history"');
    expect(html).toContain('urn:sg:pointer-history:workspace:ws-1:v2');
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
    expect(html).toContain('value="c-root"');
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
    expect(calls.getRefs).toEqual([
      {
        refName: 'main',
        opts: { validAt: '2026-03-03T00:00:00Z', transactionAsOf: '2026-03-10T00:00:00Z' },
      },
    ]);
    expect(calls.getTags).toEqual([
      {
        tagName: 'v1',
        opts: { validAt: '2026-03-03T00:00:00Z', transactionAsOf: '2026-03-10T00:00:00Z' },
      },
    ]);
    expect(calls.getWorkspaces).toEqual([
      {
        workspaceId: 'ws-1',
        opts: { validAt: '2026-03-03T00:00:00Z', transactionAsOf: '2026-03-10T00:00:00Z' },
      },
    ]);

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
    expect(calls.getRefs.at(-1)).toEqual({
      refName: longId,
      opts: { validAt: longDate, transactionAsOf: longDate },
    });
    expect(calls.getTags.at(-1)).toEqual({
      tagName: longId,
      opts: { validAt: longDate, transactionAsOf: longDate },
    });
    expect(calls.getWorkspaces.at(-1)).toEqual({
      workspaceId: longId,
      opts: { validAt: longDate, transactionAsOf: longDate },
    });

    const callsBeforeBlank = {
      commits: calls.commits.length,
      getPointerTimelines: calls.getPointerTimelines.length,
      refs: calls.refs.length,
      tags: calls.tags.length,
      workspaces: calls.workspaces.length,
      getCommits: calls.getCommits.length,
      getRefs: calls.getRefs.length,
      getTags: calls.getTags.length,
      getWorkspaces: calls.getWorkspaces.length,
      getWorkspaceHistories: calls.getWorkspaceHistories.length,
    };
    const blank = await app.request(
      '/time-aware?valid_at=%20&transaction_as_of=%20&commit_urn=%20&base_commit_urn=%20&commit_id=%20&ref_name=%20&tag_name=%20&workspace_id=%20',
    );
    expect(blank.status).toBe(200);
    expect(calls.commits.at(-1)).toEqual({});
    expect(calls.getPointerTimelines).toHaveLength(callsBeforeBlank.getPointerTimelines + 1);
    expect(calls.getPointerTimelines.at(-1)).toEqual({});
    expect(calls.refs.at(-1)).toEqual({});
    expect(calls.tags.at(-1)).toEqual({});
    expect(calls.workspaces.at(-1)).toEqual({});
    expect(calls.getCommits).toHaveLength(callsBeforeBlank.getCommits);
    expect(calls.getRefs).toHaveLength(callsBeforeBlank.getRefs);
    expect(calls.getTags).toHaveLength(callsBeforeBlank.getTags);
    expect(calls.getWorkspaces).toHaveLength(callsBeforeBlank.getWorkspaces);
    expect(calls.getWorkspaceHistories).toHaveLength(callsBeforeBlank.getWorkspaceHistories);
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

    for (const param of ['since', 'until'] as const) {
      for (const raw of ['not-a-date', '2026-13-99']) {
        const res = await app.request(`/time-aware?${param}=${encodeURIComponent(raw)}`);
        expect(res.status).toBe(400);
        const html = await res.text();
        expect(html).toContain(`${param} must be an ISO-like datetime.`);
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
      ['other_commit_id', 'Other commit id must be at most 500 characters.'],
      ['pointer_name', 'pointer_name must be at most 500 characters.'],
      ['author', 'author must be at most 200 characters.'],
      ['ref_name', 'Ref name must be at most 500 characters.'],
      ['tag_name', 'Tag name must be at most 500 characters.'],
      ['workspace_id', 'Workspace id must be at most 500 characters.'],
    ] as const) {
      const res = await app.request(
        `/time-aware?${param}=${encodeURIComponent(
          param === 'author' ? 'x'.repeat(201) : 'x'.repeat(501),
        )}`,
      );
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain(message);
      expect(html).not.toContain('id="time-aware-commits-table"');
    }

    for (const [param, raw, message] of [
      ['max_depth', '0', 'max_depth must be an integer between 1 and 25.'],
      ['max_depth', '26', 'max_depth must be an integer between 1 and 25.'],
      ['max_depth', 'abc', 'max_depth must be an integer between 1 and 25.'],
      ['max_nodes', '0', 'max_nodes must be an integer between 1 and 500.'],
      ['max_nodes', '501', 'max_nodes must be an integer between 1 and 500.'],
      ['limit', '0', 'limit must be an integer between 1 and 200.'],
      ['limit', '201', 'limit must be an integer between 1 and 200.'],
      ['limit', 'abc', 'limit must be an integer between 1 and 200.'],
      ['offset', '-1', 'offset must be a non-negative integer.'],
      ['offset', 'abc', 'offset must be a non-negative integer.'],
    ] as const) {
      const res = await app.request(`/time-aware?${param}=${raw}`);
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain(message);
      expect(html).not.toContain('id="time-aware-commits-table"');
    }
    for (const [query, message] of [
      ['pointer_kind=tag', 'pointer_kind must be ref or workspace.'],
      [
        'since=2026-03-05T00%3A00%3A00Z&until=2026-03-01T00%3A00%3A00Z',
        'since must not be after until.',
      ],
    ] as const) {
      const res = await app.request(`/time-aware?${query}`);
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
      getCommitDiffs: [],
      getCommitAncestries: [],
      getCommitDescendants: [],
      getCommitMergeBases: [],
      getCommitRanges: [],
      getPointerTimelines: [],
      getRefs: [],
      getRefHistories: [],
      getTags: [],
      getWorkspaces: [],
      getWorkspaceHistories: [],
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
    expect(missingRefHtml).toContain('id="time-aware-ref-history-panel"');
    expect(missingRefHtml).toContain('urn:sg:pointer-history:ref:main:v2');
    expect(missingRef.calls.getRefs).toEqual([{ refName: 'missing', opts: {} }]);
    expect(missingRef.calls.getRefHistories).toEqual([{ refName: 'missing', opts: {} }]);

    const historyFailure = makeTimeAwareApp({
      getRefHistory: async () => {
        throw new RegistryApiError('Ref history unavailable.', 503, 'REF_HISTORY_UNAVAILABLE');
      },
    });
    const historyFailureRes = await historyFailure.app.request('/time-aware?ref_name=main');
    expect(historyFailureRes.status).toBe(503);
    const historyFailureHtml = await historyFailureRes.text();
    expect(historyFailureHtml).toContain('Ref history unavailable.');
    expect(historyFailureHtml).toContain('Selected ref <code>main</code>');
    expect(historyFailureHtml).toContain('id="time-aware-commits-table"');
    expect(historyFailureHtml).not.toContain('id="time-aware-ref-history-panel"');

    const workspaceHistoryFailure = makeTimeAwareApp({
      getWorkspaceHistory: async () => {
        throw new RegistryApiError(
          'Workspace history unavailable.',
          503,
          'WORKSPACE_HISTORY_UNAVAILABLE',
        );
      },
    });
    const workspaceHistoryFailureRes = await workspaceHistoryFailure.app.request(
      '/time-aware?workspace_id=ws-1',
    );
    expect(workspaceHistoryFailureRes.status).toBe(503);
    const workspaceHistoryFailureHtml = await workspaceHistoryFailureRes.text();
    expect(workspaceHistoryFailureHtml).toContain('Workspace history unavailable.');
    expect(workspaceHistoryFailureHtml).toContain('Selected workspace <code>ws-1</code>');
    expect(workspaceHistoryFailureHtml).not.toContain('id="time-aware-workspace-history-panel"');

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

    const descendantsFailure = makeTimeAwareApp({
      getCommitDescendants: async () => {
        throw new RegistryApiError(
          'Commit descendants unavailable.',
          503,
          'COMMIT_DESCENDANTS_UNAVAILABLE',
        );
      },
    });
    const descendantsFailureRes = await descendantsFailure.app.request(
      '/time-aware?commit_id=c-main',
    );
    expect(descendantsFailureRes.status).toBe(503);
    const descendantsFailureHtml = await descendantsFailureRes.text();
    expect(descendantsFailureHtml).toContain('Commit descendants unavailable.');
    expect(descendantsFailureHtml).not.toContain('id="time-aware-commit-descendants-panel"');
    expect(descendantsFailureHtml).toContain('id="time-aware-commit-ancestry-panel"');
    expect(descendantsFailureHtml).toContain('Selected commit <code>c-main</code>');

    const mergeBaseFailure = makeTimeAwareApp({
      getCommitMergeBase: async () => {
        throw new RegistryApiError(
          'Commit merge base unavailable.',
          503,
          'COMMIT_MERGE_BASE_UNAVAILABLE',
        );
      },
    });
    const mergeBaseFailureRes = await mergeBaseFailure.app.request(
      '/time-aware?commit_id=c-main&other_commit_id=c-child',
    );
    expect(mergeBaseFailureRes.status).toBe(503);
    const mergeBaseFailureHtml = await mergeBaseFailureRes.text();
    expect(mergeBaseFailureHtml).toContain('Commit merge base unavailable.');
    expect(mergeBaseFailureHtml).not.toContain('id="time-aware-commit-merge-base-panel"');
    expect(mergeBaseFailureHtml).toContain('id="time-aware-commit-descendants-panel"');

    const rangeFailure = makeTimeAwareApp({
      getCommitRange: async () => {
        throw new RegistryApiError(
          'Commit range unavailable.',
          503,
          'COMMIT_RANGE_UNAVAILABLE',
        );
      },
    });
    const rangeFailureRes = await rangeFailure.app.request(
      '/time-aware?commit_id=c-main&base_commit_id=c-root',
    );
    expect(rangeFailureRes.status).toBe(503);
    const rangeFailureHtml = await rangeFailureRes.text();
    expect(rangeFailureHtml).toContain('Commit range unavailable.');
    expect(rangeFailureHtml).not.toContain('id="time-aware-commit-range-panel"');
    expect(rangeFailureHtml).toContain('id="time-aware-commit-diff-panel"');

    const timelineFailure = makeTimeAwareApp({
      getPointerTimeline: async () => {
        throw new RegistryApiError(
          'Pointer timeline unavailable.',
          503,
          'POINTER_TIMELINE_UNAVAILABLE',
        );
      },
    });
    const timelineFailureRes = await timelineFailure.app.request('/time-aware');
    expect(timelineFailureRes.status).toBe(503);
    const timelineFailureHtml = await timelineFailureRes.text();
    expect(timelineFailureHtml).toContain('Pointer timeline unavailable.');
    expect(timelineFailureHtml).not.toContain('id="time-aware-pointer-timeline-panel"');
    expect(timelineFailureHtml).toContain('id="time-aware-commits-table"');
    expect(timelineFailureHtml).toContain('id="time-aware-refs-table"');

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
