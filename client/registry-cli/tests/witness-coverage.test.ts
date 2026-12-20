import { describe, expect, it } from 'vitest';

import { HttpRegistryOperatorApiClient } from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import { parseArgs, runCli } from '../src/operator.js';
import {
  WITNESS_COVERAGE_USAGE,
  runWitnessCoverageCommand,
} from '../src/witness-coverage.js';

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

describe('transparency coverage CLI parsing', () => {
  it('accepts transparency coverage with optional scoring flag', () => {
    expect(parseArgs(['transparency', 'coverage'])).toEqual({
      group: 'transparency',
      action: 'coverage',
      args: {},
    });
    expect(parseArgs(['transparency', 'coverage', '--include-scoring'])).toEqual({
      group: 'transparency',
      action: 'coverage',
      args: { 'include-scoring': true },
    });
  });

  it('rejects missing or unknown transparency actions', () => {
    expect(() => parseArgs(['transparency'])).toThrow(/Usage: registry-operator/);
    expect(() => parseArgs(['transparency', 'bogus'])).toThrow(
      /Unknown command: transparency bogus/,
    );
  });
});

describe('HttpRegistryOperatorApiClient witness coverage reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('GETs witness coverage without auth and omits defaults', async () => {
    const payload = {
      totals: { logs: 0, witnesses: 0, cross_log_witnesses: 0 },
      witnesses: [],
    };
    const { calls, fetchFn } = makeFetch(payload);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(client.getWitnessCoverage()).resolves.toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/transparency-logs/witness/coverage',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('accept')).toBe('application/json');
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('GETs witness coverage with the scoring query only when enabled', async () => {
    const { calls, fetchFn } = makeFetch({ witnesses: [] });
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await client.getWitnessCoverage({ includeScoring: true });
    await client.getWitnessCoverage({ includeScoring: false });
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/transparency-logs/witness/coverage?include_scoring=true',
      'https://api.example.test/v1/transparency-logs/witness/coverage',
    ]);
  });
});

describe('runWitnessCoverageCommand', () => {
  it('runs coverage with no query, pretty JSON, CF headers, no auth or mutation', async () => {
    const payload = {
      totals: { logs: 2, witnesses: 2, cross_log_witnesses: 1 },
      witnesses: [],
    };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    const result = await runWitnessCoverageCommand(cfEnv, {}, {
      fetchFn,
      log: (line) => logs.push(line),
    });

    expect(result).toEqual(payload);
    expect(JSON.parse(logs[0] ?? '')).toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/transparency-logs/witness/coverage',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('adds the scoring query when --include-scoring is set and ignores unknown flags', async () => {
    const payload = {
      totals: { logs: 2, witnesses: 1, cross_log_witnesses: 1 },
      witnesses: [],
    };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    const result = await runWitnessCoverageCommand(
      cfEnv,
      { 'include-scoring': true, 'unknown-flag': 'ignored' },
      { fetchFn, log: (line) => logs.push(line) },
    );

    expect(result).toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/transparency-logs/witness/coverage?include_scoring=true',
    );
  });

  const invalidCases: Array<{
    name: string;
    args: Record<string, string | boolean | string[] | undefined>;
  }> = [
    { name: 'explicit true value', args: { 'include-scoring': 'true' } },
    { name: 'explicit false value', args: { 'include-scoring': 'false' } },
    { name: 'empty value', args: { 'include-scoring': '' } },
    { name: 'repeated flag', args: { 'include-scoring': ['true', 'false'] } },
    { name: 'inline equals syntax', args: { 'include-scoring=true': true } },
  ];

  for (const testCase of invalidCases) {
    it(`rejects ${testCase.name} without issuing a request or logging`, async () => {
      const { calls, fetchFn } = makeFetch();
      const logs: string[] = [];
      await expect(
        runWitnessCoverageCommand(cfEnv, testCase.args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(new RegExp(`${WITNESS_COVERAGE_USAGE.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}.*boolean flag`));
      expect(calls).toHaveLength(0);
      expect(logs).toHaveLength(0);
    });
  }
});

describe('runCli transparency coverage dispatch', () => {
  it('dispatches transparency coverage read-only with env CF Access headers', async () => {
    const payload = {
      totals: { logs: 1, witnesses: 1, cross_log_witnesses: 0 },
      witnesses: [],
    };
    const { calls, logs } = await captureCli(
      ['transparency', 'coverage', '--include-scoring'],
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
      'https://api.example.test/v1/transparency-logs/witness/coverage?include_scoring=true',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });
});
