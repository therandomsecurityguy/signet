import { describe, expect, it } from 'vitest';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import {
  HttpRegistryOperatorApiClient,
  RegistryOperatorApiError,
} from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import { parseArgs, runCli } from '../src/operator.js';
import {
  TIME_AWARE_USAGE,
  resolveTimeAwareAction,
  runTimeAwareCommand,
  type TimeAwareAction,
} from '../src/time-aware.js';

type CapturedCall = {
  url: string;
  method: string;
  headers: Headers;
  body: unknown;
};

function makeFetch(payload: Record<string, unknown> = { ok: true }) {
  const calls: CapturedCall[] = [];
  const fetchFn: typeof fetch = async (input, init) => {
    const url =
      input instanceof URL
        ? input.toString()
        : typeof input === 'string'
          ? input
          : input.url;
    calls.push({
      url,
      method: init?.method ?? 'GET',
      headers: new Headers(init?.headers),
      body: init?.body,
    });
    return new Response(JSON.stringify(payload), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };
  return { calls, fetchFn };
}

const cfEnv: Env = {
  API_ORIGIN: 'https://api.example.test',
  MCP_ORIGIN: 'https://mcp.example.test',
  WEBAPP_ORIGIN: 'https://webapp.example.test',
  REPO_ROOT: '/tmp/signet',
  API_ENV_FILE: '/tmp/api.env',
  WEBAPP_ENV_FILE: '/tmp/webapp.env',
  MCP_ENV_FILE: '/tmp/mcp.env',
  SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
  SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
};

async function captureCli(
  argv: string[],
  envOverrides: Record<string, string | undefined>,
  payload: Record<string, unknown> = { ok: true },
) {
  const originalFetch = globalThis.fetch;
  const originalLog = console.log;
  const previous = new Map<string, string | undefined>();
  const { calls, fetchFn } = makeFetch(payload);
  const logs: unknown[] = [];
  globalThis.fetch = fetchFn;
  console.log = (value?: unknown) => {
    logs.push(value);
  };
  for (const [key, value] of Object.entries(envOverrides)) {
    previous.set(key, process.env[key]);
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  try {
    await runCli(argv);
  } finally {
    globalThis.fetch = originalFetch;
    console.log = originalLog;
    for (const [key, value] of previous) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
  return { calls, logs };
}

describe('time-aware CLI parsing', () => {
  it('accepts every nested time-aware resource action', () => {
    expect(parseArgs(['time-aware', 'commits', 'list'])).toEqual({
      group: 'time-aware',
      action: 'commits-list',
      args: {},
    });
    expect(
      parseArgs([
        'time-aware',
        'commits',
        'get',
        '--commit-id',
        'c1',
        '--valid-at',
        '2026-03-03T00:00:00Z',
      ]),
    ).toEqual({
      group: 'time-aware',
      action: 'commits-get',
      args: { 'commit-id': 'c1', 'valid-at': '2026-03-03T00:00:00Z' },
    });
    expect(
      parseArgs([
        'time-aware',
        'commits',
        'diff',
        '--commit-id',
        'c1',
        '--base-commit-id',
        'c0',
        '--valid-at',
        '2026-03-03T00:00:00Z',
      ]),
    ).toEqual({
      group: 'time-aware',
      action: 'commits-diff',
      args: {
        'commit-id': 'c1',
        'base-commit-id': 'c0',
        'valid-at': '2026-03-03T00:00:00Z',
      },
    });
    expect(
      parseArgs([
        'time-aware',
        'commits',
        'ancestry',
        '--commit-id',
        'c1',
        '--max-depth',
        '3',
        '--max-nodes',
        '50',
        '--valid-at',
        '2026-03-03T00:00:00Z',
      ]),
    ).toEqual({
      group: 'time-aware',
      action: 'commits-ancestry',
      args: {
        'commit-id': 'c1',
        'max-depth': '3',
        'max-nodes': '50',
        'valid-at': '2026-03-03T00:00:00Z',
      },
    });
    expect(
      parseArgs([
        'time-aware',
        'commits',
        'descendants',
        '--commit-id',
        'c0',
        '--max-depth',
        '3',
        '--max-nodes',
        '50',
        '--valid-at',
        '2026-03-03T00:00:00Z',
      ]),
    ).toEqual({
      group: 'time-aware',
      action: 'commits-descendants',
      args: {
        'commit-id': 'c0',
        'max-depth': '3',
        'max-nodes': '50',
        'valid-at': '2026-03-03T00:00:00Z',
      },
    });
    expect(
      parseArgs([
        'time-aware',
        'commits',
        'merge-base',
        '--commit-id',
        'c1',
        '--other-commit-id',
        'c0',
        '--max-depth',
        '3',
        '--max-nodes',
        '50',
        '--valid-at',
        '2026-03-03T00:00:00Z',
      ]),
    ).toEqual({
      group: 'time-aware',
      action: 'commits-merge-base',
      args: {
        'commit-id': 'c1',
        'other-commit-id': 'c0',
        'max-depth': '3',
        'max-nodes': '50',
        'valid-at': '2026-03-03T00:00:00Z',
      },
    });
    expect(
      parseArgs([
        'time-aware',
        'commits',
        'range',
        '--commit-id',
        'c1',
        '--base-commit-id',
        'c0',
        '--max-depth',
        '3',
        '--max-nodes',
        '50',
        '--valid-at',
        '2026-03-03T00:00:00Z',
      ]),
    ).toEqual({
      group: 'time-aware',
      action: 'commits-range',
      args: {
        'commit-id': 'c1',
        'base-commit-id': 'c0',
        'max-depth': '3',
        'max-nodes': '50',
        'valid-at': '2026-03-03T00:00:00Z',
      },
    });
    expect(
      parseArgs([
        'time-aware',
        'timeline',
        'get',
        '--pointer-kind',
        'ref',
        '--pointer-name',
        'main',
        '--author',
        'alice',
        '--since',
        '2026-03-01T00:00:00Z',
        '--until',
        '2026-03-10T00:00:00Z',
        '--limit',
        '10',
        '--offset',
        '2',
        '--valid-at',
        '2026-03-03T00:00:00Z',
      ]),
    ).toEqual({
      group: 'time-aware',
      action: 'timeline-get',
      args: {
        'pointer-kind': 'ref',
        'pointer-name': 'main',
        author: 'alice',
        since: '2026-03-01T00:00:00Z',
        until: '2026-03-10T00:00:00Z',
        limit: '10',
        offset: '2',
        'valid-at': '2026-03-03T00:00:00Z',
      },
    });
    expect(parseArgs(['time-aware', 'refs', 'list', '--commit-urn', 'urn:sg:commit:c1'])).toEqual({
      group: 'time-aware',
      action: 'refs-list',
      args: { 'commit-urn': 'urn:sg:commit:c1' },
    });
    expect(parseArgs(['time-aware', 'refs', 'get', '--ref-name', 'main'])).toEqual({
      group: 'time-aware',
      action: 'refs-get',
      args: { 'ref-name': 'main' },
    });
    expect(parseArgs(['time-aware', 'refs', 'history', '--ref-name', 'main'])).toEqual({
      group: 'time-aware',
      action: 'refs-history',
      args: { 'ref-name': 'main' },
    });
    expect(parseArgs(['time-aware', 'tags', 'list'])).toEqual({
      group: 'time-aware',
      action: 'tags-list',
      args: {},
    });
    expect(parseArgs(['time-aware', 'tags', 'get', '--tag-name', 'release-1'])).toEqual({
      group: 'time-aware',
      action: 'tags-get',
      args: { 'tag-name': 'release-1' },
    });
    expect(parseArgs(['time-aware', 'workspaces', 'list'])).toEqual({
      group: 'time-aware',
      action: 'workspaces-list',
      args: {},
    });
    expect(
      parseArgs(['time-aware', 'workspaces', 'get', '--workspace-id', 'team-alpha']),
    ).toEqual({
      group: 'time-aware',
      action: 'workspaces-get',
      args: { 'workspace-id': 'team-alpha' },
    });
    expect(
      parseArgs(['time-aware', 'workspaces', 'history', '--workspace-id', 'team-alpha']),
    ).toEqual({
      group: 'time-aware',
      action: 'workspaces-history',
      args: { 'workspace-id': 'team-alpha' },
    });
    expect(parseArgs(['time-aware', 'manifests', 'list'])).toEqual({
      group: 'time-aware',
      action: 'manifests-list',
      args: {},
    });
    expect(parseArgs(['time-aware', 'retention-roots', 'list'])).toEqual({
      group: 'time-aware',
      action: 'retention-roots-list',
      args: {},
    });
    expect(
      parseArgs(['time-aware', 'retention-roots', 'analysis', '--root-id', 'root-1']),
    ).toEqual({
      group: 'time-aware',
      action: 'retention-roots-analysis',
      args: { 'root-id': 'root-1' },
    });
    expect(
      parseArgs(['time-aware', 'retention-roots', 'gc-plan', '--root-id', 'root-1']),
    ).toEqual({
      group: 'time-aware',
      action: 'retention-roots-gc-plan',
      args: { 'root-id': 'root-1' },
    });
    expect(parseArgs(['time-aware', 'gc-jobs', 'list'])).toEqual({
      group: 'time-aware',
      action: 'gc-jobs-list',
      args: {},
    });
    expect(parseArgs(['time-aware', 'manifests', 'get', '--manifest-id', 'manifest-1'])).toEqual({
      group: 'time-aware',
      action: 'manifests-get',
      args: { 'manifest-id': 'manifest-1' },
    });
    expect(
      parseArgs([
        'time-aware',
        'manifests',
        'diff',
        '--manifest-id',
        'manifest-2',
        '--base-manifest-id',
        'manifest-1',
      ]),
    ).toEqual({
      group: 'time-aware',
      action: 'manifests-diff',
      args: { 'manifest-id': 'manifest-2', 'base-manifest-id': 'manifest-1' },
    });
    expect(
      parseArgs([
        'time-aware',
        'commits',
        'create',
        '--file',
        'commit.json',
        '--api-token',
        'agk_x',
      ]),
    ).toEqual({
      group: 'time-aware',
      action: 'commits-create',
      args: { file: 'commit.json', 'api-token': 'agk_x' },
    });
    expect(
      parseArgs([
        'time-aware',
        'workspaces',
        'draft',
        '--ref-name',
        'main',
        '--workspace-id',
        'ws-1',
        '--file',
        'draft.json',
        '--api-token',
        'agk_x',
      ]),
    ).toEqual({
      group: 'time-aware',
      action: 'workspaces-draft',
      args: {
        'ref-name': 'main',
        'workspace-id': 'ws-1',
        file: 'draft.json',
        'api-token': 'agk_x',
      },
    });
    expect(
      parseArgs([
        'time-aware',
        'gc-jobs',
        'reclamation-approval',
        '--job-id',
        'job-1',
        '--file',
        'approval.json',
        '--api-token',
        'agk_x',
      ]),
    ).toEqual({
      group: 'time-aware',
      action: 'gc-jobs-reclamation-approval',
      args: { 'job-id': 'job-1', file: 'approval.json', 'api-token': 'agk_x' },
    });
    expect(parseArgs(['time-aware', 'gc-jobs', 'get', '--job-id', 'job-1'])).toEqual({
      group: 'time-aware',
      action: 'gc-jobs-get',
      args: { 'job-id': 'job-1' },
    });
    expect(parseArgs(['time-aware', 'gc-jobs', 'executions', '--job-id', 'job/1'])).toEqual({
      group: 'time-aware',
      action: 'gc-jobs-executions',
      args: { 'job-id': 'job/1' },
    });
    expect(
      parseArgs(['time-aware', 'gc-jobs', 'reclamation-preview', '--job-id', 'job/1']),
    ).toEqual({
      group: 'time-aware',
      action: 'gc-jobs-reclamation-preview',
      args: { 'job-id': 'job/1' },
    });
    expect(
      parseArgs(['time-aware', 'gc-jobs', 'reclamations', '--job-id', 'job/1']),
    ).toEqual({
      group: 'time-aware',
      action: 'gc-jobs-reclamations',
      args: { 'job-id': 'job/1' },
    });
    expect(
      parseArgs(['time-aware', 'gc-jobs', 'reclamation-approvals', '--job-id', 'job/1']),
    ).toEqual({
      group: 'time-aware',
      action: 'gc-jobs-reclamation-approvals',
      args: { 'job-id': 'job/1' },
    });
  });

  it('rejects malformed time-aware command shapes', () => {
    for (const argv of [
      ['time-aware'],
      ['time-aware', 'commits'],
      ['time-aware', 'commits', '--valid-at', '2026-03-03T00:00:00Z'],
      ['time-aware', '--flag', 'list'],
      ['time-aware', 'commits', 'bogus'],
      ['time-aware', 'bogus', 'list'],
    ]) {
      expect(() => parseArgs(argv), JSON.stringify(argv)).toThrow(/Usage: registry-operator time-aware|Unknown command: time-aware/);
    }
    expect(resolveTimeAwareAction('unknown', 'list')).toBeNull();
    expect(resolveTimeAwareAction('commits', 'analysis')).toBeNull();
    expect(resolveTimeAwareAction('retention-roots', 'gc-plan')).toBe(
      'retention-roots-gc-plan',
    );
  });
});

describe('HttpRegistryOperatorApiClient time-aware reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('GETs every time-aware endpoint anonymously with encoded ids and query filters', async () => {
    const payload = { ok: true };
    const { calls, fetchFn } = makeFetch(payload);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await client.listCommits();
    await client.listCommits({
      validAt: '2026-03-03T00:00:00Z',
      transactionAsOf: '2026-03-10T00:00:00Z',
    });
    await client.getCommit('c/1', { validAt: '2026-03-03T00:00:00Z' });
    await client.getCommitDiff('c/1', {
      baseCommitId: 'c0',
      validAt: '2026-03-03T00:00:00Z',
    });
    await client.listRefs({ commitUrn: 'urn:sg:commit:c1' });
    await client.getRef('main', { validAt: '2026-03-03T00:00:00Z' });
    await client.getRefHistory('refs/main', { transactionAsOf: '2026-03-10T00:00:00Z' });
    await client.listTags({ transactionAsOf: '2026-03-10T00:00:00Z' });
    await client.getTag('release-1', { transactionAsOf: '2026-03-10T00:00:00Z' });
    await client.listWorkspaces({ baseCommitUrn: 'urn:sg:commit:c1' });
    await client.getWorkspace('team-alpha', { validAt: '2026-03-03T00:00:00Z' });
    await client.getWorkspaceHistory('team-alpha', { transactionAsOf: '2026-03-10T00:00:00Z' });
    await client.listArtifactManifests();
    await client.getArtifactManifest('manifest/1');
    await client.getArtifactManifestDiff('manifest/2', { baseManifestId: 'manifest/1' });
    await client.listRetentionRoots();
    await client.analyzeRetentionRoot('root-1', { validAt: '2026-03-03T00:00:00Z' });
    await client.previewGcPlan('root-1', { transactionAsOf: '2026-03-10T00:00:00Z' });
    await client.listGcJobs();
    await client.getGcJob('job/1');
    await client.listGcJobExecutions('job/1');
    await client.getGcJobReclamationPreview('job/1');
    await client.listGcJobReclamations('job/1');
    await client.listGcJobReclamationApprovals('job/1');
    await client.getCommitAncestry('c/1', {
      maxDepth: 3,
      maxNodes: 50,
      validAt: '2026-03-03T00:00:00Z',
      transactionAsOf: '2026-03-10T00:00:00Z',
    });
    await client.getCommitDescendants('c/0', {
      maxDepth: 3,
      maxNodes: 50,
      validAt: '2026-03-03T00:00:00Z',
      transactionAsOf: '2026-03-10T00:00:00Z',
    });
    await client.getCommitMergeBase('c/1', 'c/0', {
      maxDepth: 3,
      maxNodes: 50,
      validAt: '2026-03-03T00:00:00Z',
      transactionAsOf: '2026-03-10T00:00:00Z',
    });
    await client.getCommitRange('c/1', 'c/0', {
      maxDepth: 3,
      maxNodes: 50,
      validAt: '2026-03-03T00:00:00Z',
      transactionAsOf: '2026-03-10T00:00:00Z',
    });
    await client.getPointerTimeline({
      pointerKind: 'ref',
      pointerName: 'main',
      author: 'alice',
      since: '2026-03-01T00:00:00Z',
      until: '2026-03-10T00:00:00Z',
      limit: 10,
      offset: 2,
      validAt: '2026-03-03T00:00:00Z',
      transactionAsOf: '2026-03-10T00:00:00Z',
    });

    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/time-aware/commits',
      'https://api.example.test/v1/time-aware/commits?valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/commits/c%2F1?valid_at=2026-03-03T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/commits/c%2F1/diff?base_commit_id=c0&valid_at=2026-03-03T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/refs?commit_urn=urn%3Asg%3Acommit%3Ac1',
      'https://api.example.test/v1/time-aware/refs/main?valid_at=2026-03-03T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/refs/refs%2Fmain/history?transaction_as_of=2026-03-10T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/tags?transaction_as_of=2026-03-10T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/tags/release-1?transaction_as_of=2026-03-10T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/workspaces?base_commit_urn=urn%3Asg%3Acommit%3Ac1',
      'https://api.example.test/v1/time-aware/workspaces/team-alpha?valid_at=2026-03-03T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/workspaces/team-alpha/history?transaction_as_of=2026-03-10T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/manifests',
      'https://api.example.test/v1/time-aware/manifests/manifest%2F1',
      'https://api.example.test/v1/time-aware/manifests/manifest%2F2/diff?base_manifest_id=manifest%2F1',
      'https://api.example.test/v1/time-aware/retention-roots',
      'https://api.example.test/v1/time-aware/retention-roots/root-1/analysis?valid_at=2026-03-03T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/retention-roots/root-1/gc-plan?transaction_as_of=2026-03-10T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/gc-jobs',
      'https://api.example.test/v1/time-aware/gc-jobs/job%2F1',
      'https://api.example.test/v1/time-aware/gc-jobs/job%2F1/executions',
      'https://api.example.test/v1/time-aware/gc-jobs/job%2F1/reclamation-preview',
      'https://api.example.test/v1/time-aware/gc-jobs/job%2F1/reclamations',
      'https://api.example.test/v1/time-aware/gc-jobs/job%2F1/reclamation-approvals',
      'https://api.example.test/v1/time-aware/commits/c%2F1/ancestry?max_depth=3&max_nodes=50&valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/commits/c%2F0/descendants?max_depth=3&max_nodes=50&valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/commits/c%2F1/merge-base?other_commit_id=c%2F0&max_depth=3&max_nodes=50&valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/commits/c%2F1/range?base_commit_id=c%2F0&max_depth=3&max_nodes=50&valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/timeline?pointer_kind=ref&pointer_name=main&author=alice&since=2026-03-01T00%3A00%3A00Z&until=2026-03-10T00%3A00%3A00Z&limit=10&offset=2&valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z',
    ]);
    for (const call of calls) {
      expect(call.method).toBe('GET');
      expect(call.body).toBeUndefined();
      expect(call.headers.get('accept')).toBe('application/json');
      expect(call.headers.get('cf-access-client-id')).toBe('cf-id');
      expect(call.headers.get('cf-access-client-secret')).toBe('cf-secret');
      expect(call.headers.get('authorization')).toBeNull();
    }
  });

  it('surfaces time-aware not-found errors', async () => {
    for (const [code, message, call] of [
      ['COMMIT_NOT_FOUND', 'Commit not found.', 'commit'],
      ['REF_NOT_FOUND', 'Ref not found.', 'ref'],
      ['TAG_NOT_FOUND', 'Tag not found.', 'tag'],
      ['WORKSPACE_NOT_FOUND', 'Workspace not found.', 'workspace'],
      ['RETENTION_ROOT_NOT_FOUND', 'Retention root not found.', 'root'],
      ['ARTIFACT_MANIFEST_NOT_FOUND', 'Artifact manifest not found.', 'manifest'],
      ['GC_JOB_NOT_FOUND', 'GC job not found.', 'job'],
    ] as const) {
      const fetchFn: typeof fetch = async () =>
        new Response(JSON.stringify({ error: { code, message } }), {
          status: 404,
          headers: { 'content-type': 'application/json' },
        });
      const client = new HttpRegistryOperatorApiClient({
        apiOrigin: 'https://api.example.test',
        fetchFn,
        extraHeaders,
      });
      const makeCall = () =>
        call === 'commit'
          ? client.getCommit('missing')
          : call === 'ref'
            ? client.getRef('missing')
            : call === 'tag'
              ? client.getTag('missing')
              : call === 'workspace'
                ? client.getWorkspace('missing')
                : call === 'manifest'
                  ? client.getArtifactManifest('missing')
                  : call === 'job'
                    ? client.getGcJob('missing')
                    : client.analyzeRetentionRoot('missing');
      await expect(makeCall()).rejects.toBeInstanceOf(RegistryOperatorApiError);
      await expect(makeCall()).rejects.toMatchObject({ status: 404, code });
    }
  });
});

describe('runTimeAwareCommand', () => {
  const cases: Array<{
    action: TimeAwareAction;
    args: Record<string, string>;
    url: string;
    payload: Record<string, unknown>;
  }> = [
    {
      action: 'commits-list',
      args: { 'valid-at': '2026-03-03T00:00:00Z' },
      url: 'https://api.example.test/v1/time-aware/commits?valid_at=2026-03-03T00%3A00%3A00Z',
      payload: { commits: [] },
    },
    {
      action: 'commits-get',
      args: { 'commit-id': 'c1', 'transaction-as-of': '2026-03-10T00:00:00Z' },
      url: 'https://api.example.test/v1/time-aware/commits/c1?transaction_as_of=2026-03-10T00%3A00%3A00Z',
      payload: { commit: { urn: 'urn:sg:commit:c1', properties: {} } },
    },
    {
      action: 'commits-diff',
      args: {
        'commit-id': 'c1',
        'base-commit-id': 'c0',
        'transaction-as-of': '2026-03-10T00:00:00Z',
      },
      url: 'https://api.example.test/v1/time-aware/commits/c1/diff?base_commit_id=c0&transaction_as_of=2026-03-10T00%3A00%3A00Z',
      payload: { commit: { urn: 'urn:sg:commit:c1', properties: {} }, base_commit: null },
    },
    {
      action: 'commits-ancestry',
      args: {
        'commit-id': 'c1',
        'max-depth': '3',
        'max-nodes': '50',
        'transaction-as-of': '2026-03-10T00:00:00Z',
      },
      url: 'https://api.example.test/v1/time-aware/commits/c1/ancestry?max_depth=3&max_nodes=50&transaction_as_of=2026-03-10T00%3A00%3A00Z',
      payload: { commit: { urn: 'urn:sg:commit:c1', properties: {} }, ancestors: [] },
    },
    {
      action: 'commits-descendants',
      args: {
        'commit-id': 'c0',
        'max-depth': '3',
        'max-nodes': '50',
        'transaction-as-of': '2026-03-10T00:00:00Z',
      },
      url: 'https://api.example.test/v1/time-aware/commits/c0/descendants?max_depth=3&max_nodes=50&transaction_as_of=2026-03-10T00%3A00%3A00Z',
      payload: { commit: { urn: 'urn:sg:commit:c0', properties: {} }, descendants: [] },
    },
    {
      action: 'commits-merge-base',
      args: {
        'commit-id': 'c1',
        'other-commit-id': 'c0',
        'max-depth': '3',
        'max-nodes': '50',
        'transaction-as-of': '2026-03-10T00:00:00Z',
      },
      url: 'https://api.example.test/v1/time-aware/commits/c1/merge-base?other_commit_id=c0&max_depth=3&max_nodes=50&transaction_as_of=2026-03-10T00%3A00%3A00Z',
      payload: {
        commit: { urn: 'urn:sg:commit:c1', properties: {} },
        other_commit: { urn: 'urn:sg:commit:c0', properties: {} },
        merge_bases: [],
      },
    },
    {
      action: 'commits-range',
      args: {
        'commit-id': 'c1',
        'base-commit-id': 'c0',
        'max-depth': '3',
        'max-nodes': '50',
        'transaction-as-of': '2026-03-10T00:00:00Z',
      },
      url: 'https://api.example.test/v1/time-aware/commits/c1/range?base_commit_id=c0&max_depth=3&max_nodes=50&transaction_as_of=2026-03-10T00%3A00%3A00Z',
      payload: {
        commit: { urn: 'urn:sg:commit:c1', properties: {} },
        base_commit: { urn: 'urn:sg:commit:c0', properties: {} },
        commits: [],
      },
    },
    {
      action: 'timeline-get',
      args: {
        'pointer-kind': 'ref',
        'pointer-name': 'main',
        author: 'alice',
        since: '2026-03-01T00:00:00Z',
        until: '2026-03-10T00:00:00Z',
        limit: '10',
        offset: '2',
        'transaction-as-of': '2026-03-10T00:00:00Z',
      },
      url: 'https://api.example.test/v1/time-aware/timeline?pointer_kind=ref&pointer_name=main&author=alice&since=2026-03-01T00%3A00%3A00Z&until=2026-03-10T00%3A00%3A00Z&limit=10&offset=2&transaction_as_of=2026-03-10T00%3A00%3A00Z',
      payload: { entries: [], total: 0, limit: 10, offset: 2, has_more: false },
    },
    {
      action: 'refs-list',
      args: { 'commit-urn': 'urn:sg:commit:c1' },
      url: 'https://api.example.test/v1/time-aware/refs?commit_urn=urn%3Asg%3Acommit%3Ac1',
      payload: { refs: [] },
    },
    {
      action: 'refs-get',
      args: { 'ref-name': 'main', 'valid-at': '2026-03-03T00:00:00Z' },
      url: 'https://api.example.test/v1/time-aware/refs/main?valid_at=2026-03-03T00%3A00%3A00Z',
      payload: { ref: { urn: 'urn:sg:ref:main', properties: {} } },
    },
    {
      action: 'refs-history',
      args: { 'ref-name': 'refs/main', 'transaction-as-of': '2026-03-10T00:00:00Z' },
      url: 'https://api.example.test/v1/time-aware/refs/refs%2Fmain/history?transaction_as_of=2026-03-10T00%3A00%3A00Z',
      payload: { ref: { urn: 'urn:sg:ref:refs/main', properties: {} }, pointer_version: 2, history: [] },
    },
    {
      action: 'tags-list',
      args: { 'valid-at': '2026-03-03T00:00:00Z' },
      url: 'https://api.example.test/v1/time-aware/tags?valid_at=2026-03-03T00%3A00%3A00Z',
      payload: { tags: [] },
    },
    {
      action: 'tags-get',
      args: { 'tag-name': 'release-1', 'transaction-as-of': '2026-03-10T00:00:00Z' },
      url: 'https://api.example.test/v1/time-aware/tags/release-1?transaction_as_of=2026-03-10T00%3A00%3A00Z',
      payload: { tag: { urn: 'urn:sg:tag:release-1', properties: {} } },
    },
    {
      action: 'workspaces-list',
      args: { 'base-commit-urn': 'urn:sg:commit:c1' },
      url: 'https://api.example.test/v1/time-aware/workspaces?base_commit_urn=urn%3Asg%3Acommit%3Ac1',
      payload: { workspaces: [] },
    },
    {
      action: 'workspaces-get',
      args: { 'workspace-id': 'team-alpha', 'valid-at': '2026-03-03T00:00:00Z' },
      url: 'https://api.example.test/v1/time-aware/workspaces/team-alpha?valid_at=2026-03-03T00%3A00%3A00Z',
      payload: { workspace: { urn: 'urn:sg:workspace:team-alpha', properties: {} } },
    },
    {
      action: 'workspaces-history',
      args: { 'workspace-id': 'team/alpha', 'transaction-as-of': '2026-03-10T00:00:00Z' },
      url: 'https://api.example.test/v1/time-aware/workspaces/team%2Falpha/history?transaction_as_of=2026-03-10T00%3A00%3A00Z',
      payload: {
        workspace: { urn: 'urn:sg:workspace:team/alpha', properties: {} },
        pointer_version: 2,
        history: [],
      },
    },
    {
      action: 'manifests-list',
      args: {},
      url: 'https://api.example.test/v1/time-aware/manifests',
      payload: { manifests: [] },
    },
    {
      action: 'manifests-get',
      args: { 'manifest-id': 'manifest-1' },
      url: 'https://api.example.test/v1/time-aware/manifests/manifest-1',
      payload: {
        manifest: { urn: 'urn:sg:artifact-manifest:manifest-1', properties: {} },
        blobs: [],
        included_by_commits: [],
      },
    },
    {
      action: 'manifests-diff',
      args: { 'manifest-id': 'manifest/2', 'base-manifest-id': 'manifest/1' },
      url: 'https://api.example.test/v1/time-aware/manifests/manifest%2F2/diff?base_manifest_id=manifest%2F1',
      payload: { manifest: { urn: 'urn:sg:artifact-manifest:manifest/2', properties: {} }, blobs: [] },
    },
    {
      action: 'retention-roots-list',
      args: {},
      url: 'https://api.example.test/v1/time-aware/retention-roots',
      payload: { retention_roots: [] },
    },
    {
      action: 'retention-roots-analysis',
      args: { 'root-id': 'root-1', 'valid-at': '2026-03-03T00:00:00Z' },
      url: 'https://api.example.test/v1/time-aware/retention-roots/root-1/analysis?valid_at=2026-03-03T00%3A00%3A00Z',
      payload: { retention_root: { urn: 'urn:sg:retention-root:root-1', properties: {} } },
    },
    {
      action: 'retention-roots-gc-plan',
      args: { 'root-id': 'root-1', 'transaction-as-of': '2026-03-10T00:00:00Z' },
      url: 'https://api.example.test/v1/time-aware/retention-roots/root-1/gc-plan?transaction_as_of=2026-03-10T00%3A00%3A00Z',
      payload: { retention_root: { urn: 'urn:sg:retention-root:root-1', properties: {} } },
    },
    {
      action: 'gc-jobs-list',
      args: {},
      url: 'https://api.example.test/v1/time-aware/gc-jobs',
      payload: { gc_jobs: [] },
    },
    {
      action: 'gc-jobs-get',
      args: { 'job-id': 'job-1' },
      url: 'https://api.example.test/v1/time-aware/gc-jobs/job-1',
      payload: {
        gc_job: { urn: 'urn:sg:gc-job:job-1', properties: {} },
        retention_roots: [],
      },
    },
    {
      action: 'gc-jobs-executions',
      args: { 'job-id': 'job/1' },
      url: 'https://api.example.test/v1/time-aware/gc-jobs/job%2F1/executions',
      payload: {
        gc_job: { urn: 'urn:sg:gc-job:job%2F1', properties: {} },
        execution_version: 1,
        executions: [],
      },
    },
    {
      action: 'gc-jobs-reclamation-preview',
      args: { 'job-id': 'job/1' },
      url: 'https://api.example.test/v1/time-aware/gc-jobs/job%2F1/reclamation-preview',
      payload: {
        gc_job: { urn: 'urn:sg:gc-job:job%2F1', properties: {} },
        execution_version: 1,
        reclamation_version: 0,
        plan_digest: 'a'.repeat(64),
        reclaimable: true,
        candidate_blobs: [],
        candidate_count: 0,
        candidate_bytes: 0,
        blockers: [],
        guard_blockers: [],
        grace_period_days: 0,
        grace_period_elapsed: true,
      },
    },
    {
      action: 'gc-jobs-reclamations',
      args: { 'job-id': 'job/1' },
      url: 'https://api.example.test/v1/time-aware/gc-jobs/job%2F1/reclamations',
      payload: {
        gc_job: { urn: 'urn:sg:gc-job:job%2F1', properties: {} },
        reclamation_version: 1,
        reclamations: [],
      },
    },
    {
      action: 'gc-jobs-reclamation-approvals',
      args: { 'job-id': 'job/1' },
      url: 'https://api.example.test/v1/time-aware/gc-jobs/job%2F1/reclamation-approvals',
      payload: {
        gc_job: { urn: 'urn:sg:gc-job:job%2F1', properties: {} },
        approval_version: 1,
        approvals: [],
      },
    },
  ];

  for (const testCase of cases) {
    it(`prints pretty JSON for ${testCase.action} with CF headers and no auth`, async () => {
      const { calls, fetchFn } = makeFetch(testCase.payload);
      const logs: string[] = [];
      const result = await runTimeAwareCommand(
        cfEnv,
        testCase.action,
        { ...testCase.args, 'unknown-flag': 'ignored' },
        { fetchFn, log: (line) => logs.push(line) },
      );
      expect(result).toEqual(testCase.payload);
      expect(JSON.parse(logs[0] ?? '')).toEqual(testCase.payload);
      expect(logs[0]).toBe(JSON.stringify(testCase.payload, null, 2));
      expect(calls).toHaveLength(1);
      expect(calls[0]?.url).toBe(testCase.url);
      expect(calls[0]?.method).toBe('GET');
      expect(calls[0]?.body).toBeUndefined();
      expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
      expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
      expect(calls[0]?.headers.get('authorization')).toBeNull();
    });
  }

  it('propagates missing entity errors without logging', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: { code: 'COMMIT_NOT_FOUND', message: 'Commit not found.' },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];
    await expect(
      runTimeAwareCommand(
        cfEnv,
        'commits-get',
        { 'commit-id': 'missing' },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toMatchObject({ status: 404, code: 'COMMIT_NOT_FOUND' });
    expect(logs).toHaveLength(0);
  });

  const invalidCases: Array<{
    action: TimeAwareAction;
    name: string;
    args: Record<string, string | boolean | string[] | undefined>;
    message: RegExp;
  }> = [
    {
      action: 'commits-list',
      name: 'invalid valid-at',
      args: { 'valid-at': 'not-a-date' },
      message: /--valid-at must be an ISO-like datetime/,
    },
    {
      action: 'commits-list',
      name: 'invalid transaction-as-of',
      args: { 'transaction-as-of': 'nope' },
      message: /--transaction-as-of must be an ISO-like datetime/,
    },
    {
      action: 'commits-get',
      name: 'missing commit id',
      args: {},
      message: /missing required --commit-id/,
    },
    {
      action: 'commits-diff',
      name: 'missing diff commit id',
      args: {},
      message: /missing required --commit-id/,
    },
    {
      action: 'commits-diff',
      name: 'invalid diff temporal filter',
      args: { 'commit-id': 'c1', 'transaction-as-of': 'nope' },
      message: /--transaction-as-of must be an ISO-like datetime/,
    },
    {
      action: 'commits-ancestry',
      name: 'missing ancestry commit id',
      args: {},
      message: /missing required --commit-id/,
    },
    {
      action: 'commits-ancestry',
      name: 'invalid ancestry max depth',
      args: { 'commit-id': 'c1', 'max-depth': '26' },
      message: /--max-depth must be an integer between 1 and 25/,
    },
    {
      action: 'commits-ancestry',
      name: 'invalid ancestry max nodes',
      args: { 'commit-id': 'c1', 'max-nodes': '0' },
      message: /--max-nodes must be an integer between 1 and 500/,
    },
    {
      action: 'commits-ancestry',
      name: 'non-integer ancestry max depth',
      args: { 'commit-id': 'c1', 'max-depth': '1.5' },
      message: /--max-depth must be an integer between 1 and 25/,
    },
    {
      action: 'commits-descendants',
      name: 'missing descendants commit id',
      args: {},
      message: /missing required --commit-id/,
    },
    {
      action: 'commits-descendants',
      name: 'invalid descendants max depth',
      args: { 'commit-id': 'c0', 'max-depth': '26' },
      message: /--max-depth must be an integer between 1 and 25/,
    },
    {
      action: 'commits-descendants',
      name: 'invalid descendants max nodes',
      args: { 'commit-id': 'c0', 'max-nodes': '0' },
      message: /--max-nodes must be an integer between 1 and 500/,
    },
    {
      action: 'commits-merge-base',
      name: 'missing merge-base commit id',
      args: { 'other-commit-id': 'c0' },
      message: /missing required --commit-id/,
    },
    {
      action: 'commits-merge-base',
      name: 'missing merge-base other commit id',
      args: { 'commit-id': 'c1' },
      message: /missing required --other-commit-id/,
    },
    {
      action: 'commits-merge-base',
      name: 'invalid merge-base max depth',
      args: { 'commit-id': 'c1', 'other-commit-id': 'c0', 'max-depth': '26' },
      message: /--max-depth must be an integer between 1 and 25/,
    },
    {
      action: 'commits-merge-base',
      name: 'invalid merge-base max nodes',
      args: { 'commit-id': 'c1', 'other-commit-id': 'c0', 'max-nodes': '0' },
      message: /--max-nodes must be an integer between 1 and 500/,
    },
    {
      action: 'commits-range',
      name: 'missing range commit id',
      args: { 'base-commit-id': 'c0' },
      message: /missing required --commit-id/,
    },
    {
      action: 'commits-range',
      name: 'missing range base commit id',
      args: { 'commit-id': 'c1' },
      message: /missing required --base-commit-id/,
    },
    {
      action: 'commits-range',
      name: 'invalid range max depth',
      args: { 'commit-id': 'c1', 'base-commit-id': 'c0', 'max-depth': '26' },
      message: /--max-depth must be an integer between 1 and 25/,
    },
    {
      action: 'commits-range',
      name: 'invalid range max nodes',
      args: { 'commit-id': 'c1', 'base-commit-id': 'c0', 'max-nodes': '0' },
      message: /--max-nodes must be an integer between 1 and 500/,
    },
    {
      action: 'timeline-get',
      name: 'invalid timeline pointer kind',
      args: { 'pointer-kind': 'tag' },
      message: /--pointer-kind must be ref or workspace/,
    },
    {
      action: 'timeline-get',
      name: 'empty timeline pointer name',
      args: { 'pointer-name': '' },
      message: /--pointer-name requires a non-empty value/,
    },
    {
      action: 'timeline-get',
      name: 'overlong timeline author',
      args: { author: 'x'.repeat(201) },
      message: /--author must be 1-200 characters/,
    },
    {
      action: 'timeline-get',
      name: 'invalid timeline since',
      args: { since: 'nope' },
      message: /--since must be an ISO-like datetime/,
    },
    {
      action: 'timeline-get',
      name: 'invalid timeline until',
      args: { until: 'nope' },
      message: /--until must be an ISO-like datetime/,
    },
    {
      action: 'timeline-get',
      name: 'timeline since after until',
      args: { since: '2026-03-05T00:00:00Z', until: '2026-03-01T00:00:00Z' },
      message: /--since must not be after --until/,
    },
    {
      action: 'timeline-get',
      name: 'invalid timeline limit',
      args: { limit: '201' },
      message: /--limit must be an integer between 1 and 200/,
    },
    {
      action: 'timeline-get',
      name: 'invalid timeline offset format',
      args: { offset: '1.5' },
      message: /--offset must be a non-negative integer/,
    },
    {
      action: 'timeline-get',
      name: 'negative timeline offset',
      args: { offset: '-1' },
      message: /--offset must be a non-negative integer/,
    },
    {
      action: 'commits-get',
      name: 'empty commit id',
      args: { 'commit-id': '' },
      message: /--commit-id requires a non-empty value/,
    },
    {
      action: 'commits-get',
      name: 'overlong commit id',
      args: { 'commit-id': 'x'.repeat(501) },
      message: /--commit-id must be 1-500 characters/,
    },
    {
      action: 'commits-get',
      name: 'repeated commit id',
      args: { 'commit-id': ['a', 'b'] },
      message: /--commit-id requires a non-empty value/,
    },
    {
      action: 'manifests-diff',
      name: 'missing diff manifest id',
      args: {},
      message: /missing required --manifest-id/,
    },
    {
      action: 'manifests-diff',
      name: 'empty base manifest id',
      args: { 'manifest-id': 'manifest-1', 'base-manifest-id': '' },
      message: /--base-manifest-id requires a non-empty value/,
    },
    {
      action: 'refs-list',
      name: 'empty commit urn',
      args: { 'commit-urn': '' },
      message: /--commit-urn requires a non-empty value/,
    },
    {
      action: 'refs-get',
      name: 'missing ref name',
      args: {},
      message: /missing required --ref-name/,
    },
    {
      action: 'refs-get',
      name: 'invalid ref temporal option',
      args: { 'ref-name': 'main', 'valid-at': 'bad' },
      message: /--valid-at must be an ISO-like datetime/,
    },
    {
      action: 'refs-history',
      name: 'missing ref name for history',
      args: {},
      message: /missing required --ref-name/,
    },
    {
      action: 'tags-list',
      name: 'overlong commit urn',
      args: { 'commit-urn': 'x'.repeat(501) },
      message: /--commit-urn must be 1-500 characters/,
    },
    {
      action: 'tags-get',
      name: 'empty tag name',
      args: { 'tag-name': '' },
      message: /--tag-name requires a non-empty value/,
    },
    {
      action: 'workspaces-list',
      name: 'empty base commit urn',
      args: { 'base-commit-urn': '' },
      message: /--base-commit-urn requires a non-empty value/,
    },
    {
      action: 'workspaces-get',
      name: 'missing workspace id',
      args: {},
      message: /missing required --workspace-id/,
    },
    {
      action: 'workspaces-history',
      name: 'missing workspace id for history',
      args: {},
      message: /missing required --workspace-id/,
    },
    {
      action: 'retention-roots-analysis',
      name: 'missing root id',
      args: {},
      message: /missing required --root-id/,
    },
    {
      action: 'retention-roots-analysis',
      name: 'invalid temporal option',
      args: { 'root-id': 'root-1', 'valid-at': 'bad' },
      message: /--valid-at must be an ISO-like datetime/,
    },
    {
      action: 'retention-roots-gc-plan',
      name: 'boolean root id',
      args: { 'root-id': true },
      message: /--root-id requires a non-empty value/,
    },
    {
      action: 'retention-roots-gc-plan',
      name: 'empty root id',
      args: { 'root-id': '' },
      message: /--root-id requires a non-empty value/,
    },
    {
      action: 'manifests-get',
      name: 'missing manifest id',
      args: {},
      message: /missing required --manifest-id/,
    },
    {
      action: 'manifests-get',
      name: 'overlong manifest id',
      args: { 'manifest-id': 'x'.repeat(501) },
      message: /--manifest-id must be 1-500 characters/,
    },
    {
      action: 'gc-jobs-get',
      name: 'missing job id',
      args: {},
      message: /missing required --job-id/,
    },
    {
      action: 'gc-jobs-get',
      name: 'empty job id',
      args: { 'job-id': '' },
      message: /--job-id requires a non-empty value/,
    },
    {
      action: 'gc-jobs-executions',
      name: 'missing job id for executions',
      args: {},
      message: /missing required --job-id/,
    },
    {
      action: 'gc-jobs-reclamation-preview',
      name: 'missing job id for reclamation preview',
      args: {},
      message: /missing required --job-id/,
    },
    {
      action: 'gc-jobs-reclamation-preview',
      name: 'overlong job id for reclamation preview',
      args: { 'job-id': 'x'.repeat(501) },
      message: /--job-id must be 1-500 characters/,
    },
    {
      action: 'gc-jobs-reclamations',
      name: 'missing job id for reclamations',
      args: {},
      message: /missing required --job-id/,
    },
    {
      action: 'gc-jobs-reclamation-approvals',
      name: 'missing job id for reclamation approvals',
      args: {},
      message: /missing required --job-id/,
    },
    {
      action: 'gc-jobs-reclamation-approvals',
      name: 'overlong job id for reclamation approvals',
      args: { 'job-id': 'x'.repeat(501) },
      message: /--job-id must be 1-500 characters/,
    },
  ];

  for (const testCase of invalidCases) {
    it(`rejects ${testCase.name} without issuing a request or logging`, async () => {
      const { calls, fetchFn } = makeFetch();
      const logs: string[] = [];
      await expect(
        runTimeAwareCommand(cfEnv, testCase.action, testCase.args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(testCase.message);
      expect(calls).toHaveLength(0);
      expect(logs).toHaveLength(0);
    });
  }

  it('writes opt-in time-aware authoring and GC records with explicit POST bodies and auth', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'signet-time-aware-cli-writes-'));
    try {
      const bodyFile = path.join(tmp, 'body.json');
      const body = { author: 'alice', commit_urn: 'urn:sg:commit:c1' };
      await writeFile(bodyFile, JSON.stringify(body));
      const cases: Array<{
        action: TimeAwareAction;
        args: Record<string, string>;
        url: string;
      }> = [
        {
          action: 'commits-create',
          args: {},
          url: 'https://api.example.test/v1/time-aware/commits',
        },
        {
          action: 'manifests-create',
          args: {},
          url: 'https://api.example.test/v1/time-aware/manifests',
        },
        {
          action: 'retention-roots-create',
          args: {},
          url: 'https://api.example.test/v1/time-aware/retention-roots',
        },
        {
          action: 'refs-create',
          args: {},
          url: 'https://api.example.test/v1/time-aware/refs',
        },
        {
          action: 'refs-move',
          args: { 'ref-name': 'refs/main' },
          url: 'https://api.example.test/v1/time-aware/refs/refs%2Fmain/move',
        },
        {
          action: 'tags-create',
          args: {},
          url: 'https://api.example.test/v1/time-aware/tags',
        },
        {
          action: 'workspaces-create',
          args: {},
          url: 'https://api.example.test/v1/time-aware/workspaces',
        },
        {
          action: 'workspaces-draft',
          args: { 'ref-name': 'main', 'workspace-id': 'ws/1' },
          url: 'https://api.example.test/v1/time-aware/refs/main/workspaces/ws%2F1/draft',
        },
        {
          action: 'workspaces-transition',
          args: { 'workspace-id': 'ws/1' },
          url: 'https://api.example.test/v1/time-aware/workspaces/ws%2F1/transition',
        },
        {
          action: 'workspaces-expire-due',
          args: {},
          url: 'https://api.example.test/v1/time-aware/workspaces/expire-due',
        },
        {
          action: 'gc-jobs-create',
          args: {},
          url: 'https://api.example.test/v1/time-aware/gc-jobs',
        },
        {
          action: 'gc-jobs-execute',
          args: { 'job-id': 'job/1' },
          url: 'https://api.example.test/v1/time-aware/gc-jobs/job%2F1/execute',
        },
        {
          action: 'gc-jobs-replan',
          args: { 'job-id': 'job/1' },
          url: 'https://api.example.test/v1/time-aware/gc-jobs/job%2F1/replan',
        },
        {
          action: 'gc-jobs-reclamation-approval',
          args: { 'job-id': 'job/1' },
          url: 'https://api.example.test/v1/time-aware/gc-jobs/job%2F1/reclamation-approvals',
        },
        {
          action: 'gc-jobs-reclaim',
          args: { 'job-id': 'job/1' },
          url: 'https://api.example.test/v1/time-aware/gc-jobs/job%2F1/reclaim',
        },
      ];
      for (const testCase of cases) {
        const { calls, fetchFn } = makeFetch({ ok: true });
        const logs: string[] = [];
        await expect(
          runTimeAwareCommand(
            cfEnv,
            testCase.action,
            { ...testCase.args, file: bodyFile, 'api-token': 'agk_write' },
            { fetchFn, log: (line) => logs.push(line) },
          ),
        ).resolves.toEqual({ ok: true });
        expect(calls, testCase.action).toHaveLength(1);
        expect(calls[0]?.url).toBe(testCase.url);
        expect(calls[0]?.method).toBe('POST');
        expect(calls[0]?.body).toBe(JSON.stringify(body));
        expect(calls[0]?.headers.get('authorization')).toBe('Bearer agk_write');
        expect(calls[0]?.headers.get('content-type')).toBe('application/json');
        expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
        expect(JSON.parse(logs[0] ?? '')).toEqual({ ok: true });
      }

      for (const [args, expected] of [
        [{ 'api-token': 'agk_write' }, /missing required --file/],
        [{ file: path.join(tmp, 'missing.json'), 'api-token': 'agk_write' }, /--file could not be read/],
        [{ file: bodyFile }, /missing required --api-token/],
      ] as const) {
        const { calls, fetchFn } = makeFetch();
        await expect(
          runTimeAwareCommand(cfEnv, 'commits-create', args, { fetchFn, log: () => {} }),
        ).rejects.toThrow(expected);
        expect(calls).toHaveLength(0);
      }

      const invalidJson = path.join(tmp, 'invalid.json');
      await writeFile(invalidJson, '{not-json');
      await expect(
        runTimeAwareCommand(
          cfEnv,
          'commits-create',
          { file: invalidJson, 'api-token': 'agk_write' },
          { fetchFn: makeFetch().fetchFn, log: () => {} },
        ),
      ).rejects.toThrow(/--file must contain valid JSON/);

      const arrayJson = path.join(tmp, 'array.json');
      await writeFile(arrayJson, '[]');
      await expect(
        runTimeAwareCommand(
          cfEnv,
          'commits-create',
          { file: arrayJson, 'api-token': 'agk_write' },
          { fetchFn: makeFetch().fetchFn, log: () => {} },
        ),
      ).rejects.toThrow(/--file must contain a JSON object/);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('exports usage strings for every action', () => {
    expect(Object.keys(TIME_AWARE_USAGE)).toHaveLength(43);
    expect(TIME_AWARE_USAGE['commits-create']).toBe(
      'registry-operator time-aware commits create --file <json> --api-token <token>',
    );
    expect(TIME_AWARE_USAGE['gc-jobs-reclaim']).toBe(
      'registry-operator time-aware gc-jobs reclaim --job-id <id> --file <json> --api-token <token>',
    );
    expect(TIME_AWARE_USAGE['commits-list']).toBe(
      'registry-operator time-aware commits list [--valid-at <iso>] [--transaction-as-of <iso>]',
    );
    expect(TIME_AWARE_USAGE['commits-get']).toBe(
      'registry-operator time-aware commits get --commit-id <id> [--valid-at <iso>] [--transaction-as-of <iso>]',
    );
    expect(TIME_AWARE_USAGE['commits-diff']).toBe(
      'registry-operator time-aware commits diff --commit-id <id> [--base-commit-id <id>] [--valid-at <iso>] [--transaction-as-of <iso>]',
    );
    expect(TIME_AWARE_USAGE['commits-ancestry']).toBe(
      'registry-operator time-aware commits ancestry --commit-id <id> [--max-depth <1..25>] [--max-nodes <1..500>] [--valid-at <iso>] [--transaction-as-of <iso>]',
    );
    expect(TIME_AWARE_USAGE['commits-descendants']).toBe(
      'registry-operator time-aware commits descendants --commit-id <id> [--max-depth <1..25>] [--max-nodes <1..500>] [--valid-at <iso>] [--transaction-as-of <iso>]',
    );
    expect(TIME_AWARE_USAGE['commits-merge-base']).toBe(
      'registry-operator time-aware commits merge-base --commit-id <id> --other-commit-id <id> [--max-depth <1..25>] [--max-nodes <1..500>] [--valid-at <iso>] [--transaction-as-of <iso>]',
    );
    expect(TIME_AWARE_USAGE['commits-range']).toBe(
      'registry-operator time-aware commits range --commit-id <id> --base-commit-id <id> [--max-depth <1..25>] [--max-nodes <1..500>] [--valid-at <iso>] [--transaction-as-of <iso>]',
    );
    expect(TIME_AWARE_USAGE['timeline-get']).toBe(
      'registry-operator time-aware timeline get [--pointer-kind ref|workspace] [--pointer-name <name>] [--author <name>] [--since <iso>] [--until <iso>] [--valid-at <iso>] [--transaction-as-of <iso>] [--limit 1..200] [--offset >=0]',
    );
    expect(TIME_AWARE_USAGE['manifests-diff']).toBe(
      'registry-operator time-aware manifests diff --manifest-id <id> [--base-manifest-id <id>]',
    );
    expect(TIME_AWARE_USAGE['refs-get']).toBe(
      'registry-operator time-aware refs get --ref-name <name> [--valid-at <iso>] [--transaction-as-of <iso>]',
    );
    expect(TIME_AWARE_USAGE['refs-history']).toBe(
      'registry-operator time-aware refs history --ref-name <name> [--valid-at <iso>] [--transaction-as-of <iso>]',
    );
    expect(TIME_AWARE_USAGE['workspaces-history']).toBe(
      'registry-operator time-aware workspaces history --workspace-id <id> [--valid-at <iso>] [--transaction-as-of <iso>]',
    );
    expect(TIME_AWARE_USAGE['retention-roots-gc-plan']).toBe(
      'registry-operator time-aware retention-roots gc-plan --root-id <id> [--valid-at <iso>] [--transaction-as-of <iso>]',
    );
    expect(TIME_AWARE_USAGE['manifests-get']).toBe(
      'registry-operator time-aware manifests get --manifest-id <id>',
    );
    expect(TIME_AWARE_USAGE['gc-jobs-get']).toBe(
      'registry-operator time-aware gc-jobs get --job-id <id>',
    );
    expect(TIME_AWARE_USAGE['gc-jobs-executions']).toBe(
      'registry-operator time-aware gc-jobs executions --job-id <id>',
    );
    expect(TIME_AWARE_USAGE['gc-jobs-reclamation-preview']).toBe(
      'registry-operator time-aware gc-jobs reclamation-preview --job-id <id>',
    );
    expect(TIME_AWARE_USAGE['gc-jobs-reclamations']).toBe(
      'registry-operator time-aware gc-jobs reclamations --job-id <id>',
    );
    expect(TIME_AWARE_USAGE['gc-jobs-reclamation-approvals']).toBe(
      'registry-operator time-aware gc-jobs reclamation-approvals --job-id <id>',
    );
    for (const usage of Object.values(TIME_AWARE_USAGE)) {
      expect(usage.startsWith('registry-operator time-aware ')).toBe(true);
    }
  });
});

describe('runCli time-aware dispatch', () => {
  it('dispatches time-aware commits list read-only with env CF Access headers', async () => {
    const payload = { commits: [{ urn: 'urn:sg:commit:c0', properties: {} }] };
    const { calls, logs } = await captureCli(
      ['time-aware', 'commits', 'list', '--valid-at', '2026-03-03T00:00:00Z'],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
      },
      payload,
    );
    expect(JSON.parse(String(logs[0]))).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/time-aware/commits?valid_at=2026-03-03T00%3A00%3A00Z',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });

  it('dispatches time-aware retention analysis read-only with env CF Access headers', async () => {
    const payload = { retention_root: { urn: 'urn:sg:retention-root:root-1', properties: {} } };
    const { calls, logs } = await captureCli(
      ['time-aware', 'retention-roots', 'analysis', '--root-id', 'root-1'],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
      },
      payload,
    );
    expect(JSON.parse(String(logs[0]))).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/time-aware/retention-roots/root-1/analysis',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });

  it('propagates local time-aware validation failures through runCli without a request', async () => {
    await expect(
      captureCli(['time-aware', 'retention-roots', 'analysis'], {}),
    ).rejects.toThrow(/missing required --root-id/);
  });
});
