import { describe, expect, it } from 'vitest';

import {
  HttpRegistryOperatorApiClient,
  RegistryOperatorApiError,
} from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import { parseArgs, runCli } from '../src/operator.js';
import {
  TRANSPARENCY_LOGS_USAGE,
  runTransparencyLogsCommand,
  type TransparencyLogsAction,
} from '../src/transparency-logs.js';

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

describe('transparency log CLI parsing', () => {
  it('accepts logs, log, log-verification, and log-timeline actions', () => {
    expect(parseArgs(['transparency', 'logs'])).toEqual({
      group: 'transparency',
      action: 'logs',
      args: {},
    });
    expect(parseArgs(['transparency', 'logs', '--limit', '10', '--offset', '5'])).toEqual({
      group: 'transparency',
      action: 'logs',
      args: { limit: '10', offset: '5' },
    });
    expect(parseArgs(['transparency', 'log', '--log-id', 'sg-main-log'])).toEqual({
      group: 'transparency',
      action: 'log',
      args: { 'log-id': 'sg-main-log' },
    });
    expect(parseArgs(['transparency', 'log-verification', '--log-id', 'sg-main-log'])).toEqual({
      group: 'transparency',
      action: 'log-verification',
      args: { 'log-id': 'sg-main-log' },
    });
    expect(parseArgs(['transparency', 'log-timeline', '--log-id', 'sg-main-log'])).toEqual({
      group: 'transparency',
      action: 'log-timeline',
      args: { 'log-id': 'sg-main-log' },
    });
  });

  it('rejects unknown transparency actions', () => {
    expect(() => parseArgs(['transparency', 'bogus'])).toThrow(
      /Unknown command: transparency bogus/,
    );
  });
});

describe('HttpRegistryOperatorApiClient transparency log reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('lists transparency logs with optional query params and no auth', async () => {
    const payload = { transparency_logs: [] };
    const { calls, fetchFn } = makeFetch(payload);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(client.listTransparencyLogs()).resolves.toEqual(payload);
    await expect(client.listTransparencyLogs({ limit: 10, offset: 2 })).resolves.toEqual(payload);
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/transparency-logs',
      'https://api.example.test/v1/transparency-logs?limit=10&offset=2',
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

  it('reads log details, verification, and timeline anonymously with encoded ids', async () => {
    const { calls, fetchFn } = makeFetch({ ok: true });
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await client.getTransparencyLog('sg/main log');
    await client.getTransparencyLogVerification('sg/main log');
    await client.getTransparencyLogTimeline('sg/main log');
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/transparency-logs/sg%2Fmain%20log',
      'https://api.example.test/v1/transparency-logs/sg%2Fmain%20log/verification',
      'https://api.example.test/v1/transparency-logs/sg%2Fmain%20log/timeline',
    ]);
    for (const call of calls) {
      expect(call.headers.get('authorization')).toBeNull();
      expect(call.headers.get('cf-access-client-id')).toBe('cf-id');
    }
  });

  it('surfaces the 404 transparency-log-not-found error', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: {
            code: 'TRANSPARENCY_LOG_NOT_FOUND',
            message: 'Transparency log not found.',
          },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
    });

    await expect(client.getTransparencyLog('missing')).rejects.toMatchObject({
      name: 'RegistryOperatorApiError',
      status: 404,
      code: 'TRANSPARENCY_LOG_NOT_FOUND',
    });
  });
});

describe('runTransparencyLogsCommand', () => {
  it('prints pretty JSON for logs with plain and filtered queries', async () => {
    const payload = { transparency_logs: [] };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    await expect(
      runTransparencyLogsCommand(cfEnv, 'logs', {}, { fetchFn, log: (line) => logs.push(line) }),
    ).resolves.toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls[0]?.url).toBe('https://api.example.test/v1/transparency-logs');

    logs.length = 0;
    await runTransparencyLogsCommand(
      cfEnv,
      'logs',
      { limit: '10', offset: '3', 'unknown-flag': 'ignored' },
      { fetchFn, log: (line) => logs.push(line) },
    );
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls[1]?.url).toBe(
      'https://api.example.test/v1/transparency-logs?limit=10&offset=3',
    );
  });

  const readCases: Array<{
    action: TransparencyLogsAction;
    suffix: string;
  }> = [
    { action: 'log', suffix: '' },
    { action: 'log-verification', suffix: '/verification' },
    { action: 'log-timeline', suffix: '/timeline' },
  ];

  for (const testCase of readCases) {
    it(`prints pretty JSON for transparency ${testCase.action}`, async () => {
      const payload = { ok: testCase.action };
      const { calls, fetchFn } = makeFetch(payload);
      const logs: string[] = [];

      const result = await runTransparencyLogsCommand(
        cfEnv,
        testCase.action,
        { 'log-id': 'sg-main-log' },
        { fetchFn, log: (line) => logs.push(line) },
      );
      expect(result).toEqual(payload);
      expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
      expect(calls).toHaveLength(1);
      expect(calls[0]?.url).toBe(
        `https://api.example.test/v1/transparency-logs/sg-main-log${testCase.suffix}`,
      );
      expect(calls[0]?.method).toBe('GET');
      expect(calls[0]?.body).toBeUndefined();
      expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
      expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
      expect(calls[0]?.headers.get('authorization')).toBeNull();
    });

    it(`requires a valid --log-id for transparency ${testCase.action}`, async () => {
      const { calls, fetchFn } = makeFetch();
      const logs: string[] = [];
      for (const args of [
        {},
        { 'log-id': '' },
        { 'log-id': true },
        { 'log-id': ['a', 'b'] },
        { 'log-id': 'x'.repeat(501) },
      ]) {
        await expect(
          runTransparencyLogsCommand(cfEnv, testCase.action, args, {
            fetchFn,
            log: (line) => logs.push(line),
          }),
        ).rejects.toThrow(TRANSPARENCY_LOGS_USAGE[testCase.action]);
      }
      expect(calls).toHaveLength(0);
      expect(logs).toHaveLength(0);
    });
  }

  it('rejects invalid pagination values without issuing a request', async () => {
    const { calls, fetchFn } = makeFetch();
    const logs: string[] = [];
    for (const args of [
      { limit: '0' },
      { limit: '501' },
      { limit: '1.5' },
      { limit: 'ten' },
      { limit: '' },
      { limit: true },
      { limit: ['1', '2'] },
      { offset: '-1' },
      { offset: '1.5' },
      { offset: 'soon' },
      { offset: '' },
      { offset: true },
      { offset: ['0', '1'] },
    ]) {
      await expect(
        runTransparencyLogsCommand(cfEnv, 'logs', args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(TRANSPARENCY_LOGS_USAGE.logs);
    }
    expect(calls).toHaveLength(0);
    expect(logs).toHaveLength(0);
  });

  it('propagates API errors without logging', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: { code: 'TRANSPARENCY_LOG_NOT_FOUND', message: 'Transparency log not found.' },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];
    await expect(
      runTransparencyLogsCommand(cfEnv, 'log', { 'log-id': 'missing' }, {
        fetchFn,
        log: (line) => logs.push(line),
      }),
    ).rejects.toBeInstanceOf(RegistryOperatorApiError);
    expect(logs).toHaveLength(0);
  });
});

describe('runCli transparency log dispatch', () => {
  it('dispatches transparency logs with env CF Access headers', async () => {
    const payload = { transparency_logs: [] };
    const { calls, logs } = await captureCli(
      ['transparency', 'logs', '--limit', '5'],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
      },
      payload,
    );
    expect(JSON.parse(String(logs[0]))).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/transparency-logs?limit=5');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });

  it('dispatches transparency log-verification with env CF Access headers', async () => {
    const payload = { verification_status: 'verified' };
    const { calls, logs } = await captureCli(
      ['transparency', 'log-verification', '--log-id', 'sg-main-log'],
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
      'https://api.example.test/v1/transparency-logs/sg-main-log/verification',
    );
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });
});
