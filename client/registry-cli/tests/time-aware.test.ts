import { describe, expect, it } from 'vitest';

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
  });

  it('rejects malformed time-aware command shapes', () => {
    for (const argv of [
      ['time-aware'],
      ['time-aware', 'commits'],
      ['time-aware', 'commits', '--valid-at', '2026-03-03T00:00:00Z'],
      ['time-aware', '--flag', 'list'],
      ['time-aware', 'commits', 'bogus'],
      ['time-aware', 'bogus', 'list'],
      ['time-aware', 'manifests', 'get'],
      ['time-aware', 'gc-jobs', 'get'],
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
    await client.listRefs({ commitUrn: 'urn:sg:commit:c1' });
    await client.getRef('main');
    await client.listTags({ transactionAsOf: '2026-03-10T00:00:00Z' });
    await client.getTag('release-1');
    await client.listWorkspaces({ baseCommitUrn: 'urn:sg:commit:c1' });
    await client.getWorkspace('team-alpha');
    await client.listArtifactManifests();
    await client.listRetentionRoots();
    await client.analyzeRetentionRoot('root-1', { validAt: '2026-03-03T00:00:00Z' });
    await client.previewGcPlan('root-1', { transactionAsOf: '2026-03-10T00:00:00Z' });
    await client.listGcJobs();

    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/time-aware/commits',
      'https://api.example.test/v1/time-aware/commits?valid_at=2026-03-03T00%3A00%3A00Z&transaction_as_of=2026-03-10T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/commits/c%2F1?valid_at=2026-03-03T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/refs?commit_urn=urn%3Asg%3Acommit%3Ac1',
      'https://api.example.test/v1/time-aware/refs/main',
      'https://api.example.test/v1/time-aware/tags?transaction_as_of=2026-03-10T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/tags/release-1',
      'https://api.example.test/v1/time-aware/workspaces?base_commit_urn=urn%3Asg%3Acommit%3Ac1',
      'https://api.example.test/v1/time-aware/workspaces/team-alpha',
      'https://api.example.test/v1/time-aware/manifests',
      'https://api.example.test/v1/time-aware/retention-roots',
      'https://api.example.test/v1/time-aware/retention-roots/root-1/analysis?valid_at=2026-03-03T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/retention-roots/root-1/gc-plan?transaction_as_of=2026-03-10T00%3A00%3A00Z',
      'https://api.example.test/v1/time-aware/gc-jobs',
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
      const promise =
        call === 'commit'
          ? client.getCommit('missing')
          : call === 'ref'
            ? client.getRef('missing')
            : call === 'tag'
              ? client.getTag('missing')
              : call === 'workspace'
                ? client.getWorkspace('missing')
                : client.analyzeRetentionRoot('missing');
      await expect(promise).rejects.toBeInstanceOf(RegistryOperatorApiError);
      await expect(
        call === 'commit'
          ? client.getCommit('missing')
          : call === 'ref'
            ? client.getRef('missing')
            : call === 'tag'
              ? client.getTag('missing')
              : call === 'workspace'
                ? client.getWorkspace('missing')
                : client.analyzeRetentionRoot('missing'),
      ).rejects.toMatchObject({ status: 404, code });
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
      action: 'refs-list',
      args: { 'commit-urn': 'urn:sg:commit:c1' },
      url: 'https://api.example.test/v1/time-aware/refs?commit_urn=urn%3Asg%3Acommit%3Ac1',
      payload: { refs: [] },
    },
    {
      action: 'refs-get',
      args: { 'ref-name': 'main' },
      url: 'https://api.example.test/v1/time-aware/refs/main',
      payload: { ref: { urn: 'urn:sg:ref:main', properties: {} } },
    },
    {
      action: 'tags-list',
      args: { 'valid-at': '2026-03-03T00:00:00Z' },
      url: 'https://api.example.test/v1/time-aware/tags?valid_at=2026-03-03T00%3A00%3A00Z',
      payload: { tags: [] },
    },
    {
      action: 'tags-get',
      args: { 'tag-name': 'release-1' },
      url: 'https://api.example.test/v1/time-aware/tags/release-1',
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
      args: { 'workspace-id': 'team-alpha' },
      url: 'https://api.example.test/v1/time-aware/workspaces/team-alpha',
      payload: { workspace: { urn: 'urn:sg:workspace:team-alpha', properties: {} } },
    },
    {
      action: 'manifests-list',
      args: {},
      url: 'https://api.example.test/v1/time-aware/manifests',
      payload: { manifests: [] },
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

  it('exports usage strings for every action', () => {
    expect(Object.keys(TIME_AWARE_USAGE)).toHaveLength(13);
    expect(TIME_AWARE_USAGE['commits-list']).toBe(
      'registry-operator time-aware commits list [--valid-at <iso>] [--transaction-as-of <iso>]',
    );
    expect(TIME_AWARE_USAGE['commits-get']).toBe(
      'registry-operator time-aware commits get --commit-id <id> [--valid-at <iso>] [--transaction-as-of <iso>]',
    );
    expect(TIME_AWARE_USAGE['retention-roots-gc-plan']).toBe(
      'registry-operator time-aware retention-roots gc-plan --root-id <id> [--valid-at <iso>] [--transaction-as-of <iso>]',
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
