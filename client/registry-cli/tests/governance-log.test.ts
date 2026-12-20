import { describe, expect, it } from 'vitest';

import {
  HttpRegistryOperatorApiClient,
  RegistryOperatorApiError,
} from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import {
  GOVERNANCE_LOG_USAGE,
  runGovernanceLogCommand,
} from '../src/governance-log.js';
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

describe('governance log CLI parsing', () => {
  it('accepts state, proof, and replay actions', () => {
    expect(parseArgs(['governance-log', 'state'])).toEqual({
      group: 'governance-log',
      action: 'state',
      args: {},
    });
    expect(parseArgs(['governance-log', 'proof', '--leaf-index', '2'])).toEqual({
      group: 'governance-log',
      action: 'proof',
      args: { 'leaf-index': '2' },
    });
    expect(parseArgs(['governance-log', 'replay'])).toEqual({
      group: 'governance-log',
      action: 'replay',
      args: {},
    });
  });

  it('rejects unknown governance-log actions', () => {
    expect(() => parseArgs(['governance-log', 'bogus'])).toThrow(
      /Unknown command: governance-log bogus/,
    );
  });
});

describe('HttpRegistryOperatorApiClient governance log reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('GETs state, proofs, and replay anonymously with CF headers', async () => {
    const payload = { ok: true };
    const { calls, fetchFn } = makeFetch(payload);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(client.getGovernanceLog()).resolves.toEqual(payload);
    await expect(client.getGovernanceLogProof(2)).resolves.toEqual(payload);
    await expect(client.replayGovernanceLog()).resolves.toEqual(payload);
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/governance-log',
      'https://api.example.test/v1/governance-log/proofs/2',
      'https://api.example.test/v1/governance-log/replay',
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

  it('surfaces the 404 governance-log-leaf-not-found error', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: {
            code: 'GOVERNANCE_LOG_LEAF_NOT_FOUND',
            message: 'Governance log leaf not found.',
          },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
    });
    await expect(client.getGovernanceLogProof(99)).rejects.toMatchObject({
      name: 'RegistryOperatorApiError',
      status: 404,
      code: 'GOVERNANCE_LOG_LEAF_NOT_FOUND',
    });
  });
});

describe('runGovernanceLogCommand', () => {
  it('prints pretty JSON for state and replay with CF headers', async () => {
    const payload = { log_id: 'registry-governance' };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    await expect(
      runGovernanceLogCommand(cfEnv, 'state', {}, { fetchFn, log: (line) => logs.push(line) }),
    ).resolves.toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls[0]?.url).toBe('https://api.example.test/v1/governance-log');

    logs.length = 0;
    await runGovernanceLogCommand(cfEnv, 'replay', {}, { fetchFn, log: (line) => logs.push(line) });
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls[1]?.url).toBe('https://api.example.test/v1/governance-log/replay');
    expect(calls[1]?.headers.get('authorization')).toBeNull();
    expect(calls[1]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });

  it('prints pretty JSON for proof with a valid leaf index', async () => {
    const payload = { leaf_index: 2 };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    await expect(
      runGovernanceLogCommand(
        cfEnv,
        'proof',
        { 'leaf-index': '2', 'unknown-flag': 'ignored' },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).resolves.toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/governance-log/proofs/2');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });

  it('rejects invalid or missing --leaf-index without issuing a request', async () => {
    const { calls, fetchFn } = makeFetch();
    const logs: string[] = [];
    for (const args of [
      {},
      { 'leaf-index': '' },
      { 'leaf-index': '-1' },
      { 'leaf-index': '1.5' },
      { 'leaf-index': 'two' },
      { 'leaf-index': true },
      { 'leaf-index': ['1', '2'] },
      { 'leaf-index': '9007199254740992' },
    ]) {
      await expect(
        runGovernanceLogCommand(cfEnv, 'proof', args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(GOVERNANCE_LOG_USAGE.proof);
    }
    expect(calls).toHaveLength(0);
    expect(logs).toHaveLength(0);
  });

  it('propagates API errors without logging', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: {
            code: 'GOVERNANCE_LOG_LEAF_NOT_FOUND',
            message: 'Governance log leaf not found.',
          },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];
    await expect(
      runGovernanceLogCommand(cfEnv, 'proof', { 'leaf-index': '99' }, {
        fetchFn,
        log: (line) => logs.push(line),
      }),
    ).rejects.toBeInstanceOf(RegistryOperatorApiError);
    expect(logs).toHaveLength(0);
  });
});

describe('runCli governance log dispatch', () => {
  it('dispatches governance-log proof with env CF Access headers', async () => {
    const payload = { leaf_index: 2 };
    const { calls, logs } = await captureCli(
      ['governance-log', 'proof', '--leaf-index', '2'],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
      },
      payload,
    );
    expect(JSON.parse(String(logs[0]))).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/governance-log/proofs/2');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });

  it('dispatches governance-log replay with env CF Access headers', async () => {
    const payload = { consistent: true };
    const { calls, logs } = await captureCli(
      ['governance-log', 'replay'],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
      },
      payload,
    );
    expect(JSON.parse(String(logs[0]))).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/governance-log/replay');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });
});
