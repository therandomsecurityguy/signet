import { describe, expect, it } from 'vitest';

import {
  HttpRegistryOperatorApiClient,
  RegistryOperatorApiError,
} from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import { GRAPH_USAGE, runGraphCommand } from '../src/graph.js';
import { parseArgs, runCli } from '../src/operator.js';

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

describe('graph CLI parsing', () => {
  it('accepts graph subgraph with required root urn and optional depth', () => {
    expect(parseArgs(['graph', 'subgraph', '--root-urn', 'urn:sg:agent:cursor:demo'])).toEqual({
      group: 'graph',
      action: 'subgraph',
      args: { 'root-urn': 'urn:sg:agent:cursor:demo' },
    });
    expect(
      parseArgs(['graph', 'subgraph', '--root-urn', 'urn:sg:agent:cursor:demo', '--depth', '2']),
    ).toEqual({
      group: 'graph',
      action: 'subgraph',
      args: { 'root-urn': 'urn:sg:agent:cursor:demo', depth: '2' },
    });
  });

  it('rejects missing or unknown graph actions', () => {
    expect(() => parseArgs(['graph'])).toThrow(/Usage: registry-operator/);
    expect(() => parseArgs(['graph', 'bogus'])).toThrow(/Unknown command: graph bogus/);
  });
});

describe('HttpRegistryOperatorApiClient graph subgraph reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('GETs a subgraph with encoded root urn, omits depth by default, and sends no auth', async () => {
    const payload = { root_urn: 'urn:sg:agent:cursor:demo', depth: 3, nodes: [], edges: [] };
    const { calls, fetchFn } = makeFetch(payload);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(client.getGraphSubgraph('urn:sg:agent:cursor:demo')).resolves.toEqual(payload);
    await client.getGraphSubgraph('urn:sg:agent:cursor:demo', 2);
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/graph/subgraph?root_urn=urn%3Asg%3Aagent%3Acursor%3Ademo',
      'https://api.example.test/v1/graph/subgraph?root_urn=urn%3Asg%3Aagent%3Acursor%3Ademo&depth=2',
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

  it('surfaces GRAPH_ROOT_NOT_FOUND on a missing root', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: { code: 'GRAPH_ROOT_NOT_FOUND', message: 'Graph root not found.' },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(client.getGraphSubgraph('urn:sg:missing')).rejects.toBeInstanceOf(
      RegistryOperatorApiError,
    );
    await expect(client.getGraphSubgraph('urn:sg:missing')).rejects.toMatchObject({
      name: 'RegistryOperatorApiError',
      status: 404,
      code: 'GRAPH_ROOT_NOT_FOUND',
    });
  });
});

describe('runGraphCommand', () => {
  it('prints pretty JSON for subgraph reads with CF headers and no auth or mutation', async () => {
    const payload = {
      root_urn: 'urn:sg:agent:cursor:demo',
      depth: 2,
      nodes: [{ urn: 'urn:sg:agent:cursor:demo' }],
      edges: [],
    };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    const result = await runGraphCommand(
      cfEnv,
      'subgraph',
      { 'root-urn': 'urn:sg:agent:cursor:demo', depth: '2', 'unknown-flag': 'ignored' },
      { fetchFn, log: (line) => logs.push(line) },
    );

    expect(result).toEqual(payload);
    expect(JSON.parse(logs[0] ?? '')).toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/graph/subgraph?root_urn=urn%3Asg%3Aagent%3Acursor%3Ademo&depth=2',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('surfaces GRAPH_ROOT_NOT_FOUND without logging', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: { code: 'GRAPH_ROOT_NOT_FOUND', message: 'Graph root not found.' },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];

    await expect(
      runGraphCommand(cfEnv, 'subgraph', { 'root-urn': 'urn:sg:missing' }, {
        fetchFn,
        log: (line) => logs.push(line),
      }),
    ).rejects.toMatchObject({
      name: 'RegistryOperatorApiError',
      status: 404,
      code: 'GRAPH_ROOT_NOT_FOUND',
    });
    expect(logs).toHaveLength(0);
  });

  const invalidCases: Array<{
    name: string;
    args: Record<string, string | boolean | string[] | undefined>;
    message: RegExp;
  }> = [
    {
      name: 'missing root urn',
      args: {},
      message: /missing required --root-urn/,
    },
    {
      name: 'empty root urn',
      args: { 'root-urn': '' },
      message: /requires a non-empty value/,
    },
    {
      name: 'missing root urn value',
      args: { 'root-urn': true },
      message: /requires a non-empty value/,
    },
    {
      name: 'repeated root urn',
      args: { 'root-urn': ['a', 'b'] },
      message: /requires a non-empty value/,
    },
    {
      name: 'depth zero',
      args: { 'root-urn': 'urn:sg:agent:cursor:demo', depth: '0' },
      message: /must be between 1 and 5/,
    },
    {
      name: 'depth too high',
      args: { 'root-urn': 'urn:sg:agent:cursor:demo', depth: '6' },
      message: /must be between 1 and 5/,
    },
    {
      name: 'depth negative',
      args: { 'root-urn': 'urn:sg:agent:cursor:demo', depth: '-1' },
      message: /must be between 1 and 5/,
    },
    {
      name: 'depth non-integer',
      args: { 'root-urn': 'urn:sg:agent:cursor:demo', depth: '1.5' },
      message: /must be an integer/,
    },
    {
      name: 'depth non-numeric',
      args: { 'root-urn': 'urn:sg:agent:cursor:demo', depth: 'deep' },
      message: /must be an integer/,
    },
    {
      name: 'depth empty',
      args: { 'root-urn': 'urn:sg:agent:cursor:demo', depth: '' },
      message: /requires a non-empty value/,
    },
    {
      name: 'depth missing value',
      args: { 'root-urn': 'urn:sg:agent:cursor:demo', depth: true },
      message: /requires a non-empty value/,
    },
    {
      name: 'depth repeated',
      args: { 'root-urn': 'urn:sg:agent:cursor:demo', depth: ['1', '2'] },
      message: /requires a non-empty value/,
    },
  ];

  for (const testCase of invalidCases) {
    it(`rejects ${testCase.name} without issuing a request or logging`, async () => {
      const { calls, fetchFn } = makeFetch();
      const logs: string[] = [];
      await expect(
        runGraphCommand(cfEnv, 'subgraph', testCase.args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(testCase.message);
      expect(calls).toHaveLength(0);
      expect(logs).toHaveLength(0);
    });
  }

  it('exports a usage string matching the accepted command shape', () => {
    expect(GRAPH_USAGE.subgraph).toBe(
      'registry-operator graph subgraph --root-urn <urn> [--depth 1..5]',
    );
  });
});

describe('runCli graph dispatch', () => {
  it('dispatches graph subgraph read-only with env CF Access headers', async () => {
    const payload = { root_urn: 'urn:sg:agent:cursor:demo', depth: 1, nodes: [], edges: [] };
    const { calls, logs } = await captureCli(
      ['graph', 'subgraph', '--root-urn', 'urn:sg:agent:cursor:demo', '--depth', '1'],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
      },
      payload,
    );

    expect(JSON.parse(String(logs[0]))).toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/graph/subgraph?root_urn=urn%3Asg%3Aagent%3Acursor%3Ademo&depth=1',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });
});
