import { describe, expect, it } from 'vitest';

import {
  HttpRegistryOperatorApiClient,
  RegistryOperatorApiError,
} from '../src/clients/api.js';
import { ADVISORIES_USAGE, runAdvisoriesCommand } from '../src/advisories.js';
import type { Env } from '../src/config/env.js';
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

describe('advisories CLI parsing', () => {
  it('accepts advisories list with pagination and get with advisory id', () => {
    expect(parseArgs(['advisories', 'list'])).toEqual({
      group: 'advisories',
      action: 'list',
      args: {},
    });
    expect(parseArgs(['advisories', 'list', '--limit', '10', '--offset', '2'])).toEqual({
      group: 'advisories',
      action: 'list',
      args: { limit: '10', offset: '2' },
    });
    expect(parseArgs(['advisories', 'get', '--advisory-id', 'GHSA-test-0001'])).toEqual({
      group: 'advisories',
      action: 'get',
      args: { 'advisory-id': 'GHSA-test-0001' },
    });
  });

  it('rejects unknown advisories actions', () => {
    expect(() => parseArgs(['advisories', 'bogus'])).toThrow(
      /Unknown command: advisories bogus/,
    );
  });
});

describe('HttpRegistryOperatorApiClient advisory reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('lists advisories with optional pagination and no auth', async () => {
    const payload = { advisories: [] };
    const { calls, fetchFn } = makeFetch(payload);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(client.listAdvisories()).resolves.toEqual(payload);
    await expect(client.listAdvisories({ limit: 10, offset: 2 })).resolves.toEqual(payload);
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/advisories',
      'https://api.example.test/v1/advisories?limit=10&offset=2',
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

  it('reads one advisory with encoded id and surfaces ADVISORY_NOT_FOUND', async () => {
    const { calls, fetchFn } = makeFetch({ advisory: { advisory_id: 'GHSA/test' } });
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });
    await expect(client.getAdvisory('GHSA/test')).resolves.toEqual({
      advisory: { advisory_id: 'GHSA/test' },
    });
    expect(calls[0]?.url).toBe('https://api.example.test/v1/advisories/GHSA%2Ftest');

    const errorClient = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn: async () =>
        new Response(
          JSON.stringify({
            error: { code: 'ADVISORY_NOT_FOUND', message: 'Advisory not found.' },
          }),
          { status: 404, headers: { 'content-type': 'application/json' } },
        ),
    });
    await expect(errorClient.getAdvisory('missing')).rejects.toMatchObject({
      name: 'RegistryOperatorApiError',
      status: 404,
      code: 'ADVISORY_NOT_FOUND',
    });
  });
});

describe('runAdvisoriesCommand', () => {
  it('prints pretty JSON for list and detail with CF headers and no auth', async () => {
    const listPayload = { advisories: [] };
    const { calls, fetchFn } = makeFetch(listPayload);
    const logs: string[] = [];
    await runAdvisoriesCommand(cfEnv, 'list', {}, { fetchFn, log: (line) => logs.push(line) });
    expect(logs[0]).toBe(JSON.stringify(listPayload, null, 2));
    expect(calls[0]?.url).toBe('https://api.example.test/v1/advisories');

    logs.length = 0;
    await runAdvisoriesCommand(
      cfEnv,
      'list',
      { limit: '5', offset: '1' },
      { fetchFn, log: (line) => logs.push(line) },
    );
    expect(logs[0]).toBe(JSON.stringify(listPayload, null, 2));
    expect(calls[1]?.url).toBe('https://api.example.test/v1/advisories?limit=5&offset=1');
    expect(calls[1]?.headers.get('authorization')).toBeNull();
    expect(calls[1]?.headers.get('cf-access-client-id')).toBe('cf-id');

    const detailPayload = { advisory: { advisory_id: 'GHSA-test-0001', matches: [] } };
    const detailFetch = makeFetch(detailPayload);
    logs.length = 0;
    await runAdvisoriesCommand(
      cfEnv,
      'get',
      { 'advisory-id': 'GHSA-test-0001' },
      { fetchFn: detailFetch.fetchFn, log: (line) => logs.push(line) },
    );
    expect(logs[0]).toBe(JSON.stringify(detailPayload, null, 2));
    expect(detailFetch.calls[0]?.url).toBe(
      'https://api.example.test/v1/advisories/GHSA-test-0001',
    );
    expect(detailFetch.calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('rejects invalid list pagination without issuing a request', async () => {
    const { calls, fetchFn } = makeFetch();
    const logs: string[] = [];
    for (const args of [
      { limit: '0' },
      { limit: '-1' },
      { limit: '1.5' },
      { limit: '' },
      { limit: true },
      { limit: ['1', '2'] },
      { offset: '-1' },
      { offset: '1.5' },
      { offset: '' },
      { offset: true },
      { offset: ['0', '1'] },
    ]) {
      await expect(
        runAdvisoriesCommand(cfEnv, 'list', args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(ADVISORIES_USAGE.list);
    }
    expect(calls).toHaveLength(0);
    expect(logs).toHaveLength(0);
  });

  it('rejects invalid or missing --advisory-id without issuing a request', async () => {
    const { calls, fetchFn } = makeFetch();
    const logs: string[] = [];
    for (const args of [
      {},
      { 'advisory-id': '' },
      { 'advisory-id': true },
      { 'advisory-id': ['a', 'b'] },
      { 'advisory-id': 'x'.repeat(201) },
    ]) {
      await expect(
        runAdvisoriesCommand(cfEnv, 'get', args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(ADVISORIES_USAGE.get);
    }
    expect(calls).toHaveLength(0);
    expect(logs).toHaveLength(0);
  });

  it('propagates API errors without logging', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: { code: 'ADVISORY_NOT_FOUND', message: 'Advisory not found.' },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];
    await expect(
      runAdvisoriesCommand(cfEnv, 'get', { 'advisory-id': 'missing' }, {
        fetchFn,
        log: (line) => logs.push(line),
      }),
    ).rejects.toBeInstanceOf(RegistryOperatorApiError);
    expect(logs).toHaveLength(0);
  });
});

describe('runCli advisories dispatch', () => {
  it('dispatches advisories list with env CF Access headers', async () => {
    const payload = { advisories: [] };
    const { calls, logs } = await captureCli(
      ['advisories', 'list', '--limit', '10'],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
      },
      payload,
    );
    expect(JSON.parse(String(logs[0]))).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/advisories?limit=10');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });

  it('dispatches advisories get with env CF Access headers', async () => {
    const payload = { advisory: { advisory_id: 'GHSA-test-0001' } };
    const { calls, logs } = await captureCli(
      ['advisories', 'get', '--advisory-id', 'GHSA-test-0001'],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
      },
      payload,
    );
    expect(JSON.parse(String(logs[0]))).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/advisories/GHSA-test-0001');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });
});
