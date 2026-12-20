import { describe, expect, it } from 'vitest';

import { HttpRegistryOperatorApiClient } from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import { parseArgs, runCli } from '../src/operator.js';
import { runTrustRootCommand } from '../src/trust-root.js';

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

describe('trust-root CLI parsing', () => {
  it('accepts trust-root posture with optional expiry window', () => {
    expect(parseArgs(['trust-root', 'posture'])).toEqual({
      group: 'trust-root',
      action: 'posture',
      args: {},
    });
    expect(parseArgs(['trust-root', 'posture', '--expiring-within-days', '7'])).toEqual({
      group: 'trust-root',
      action: 'posture',
      args: { 'expiring-within-days': '7' },
    });
  });

  it('rejects missing or unknown trust-root actions', () => {
    expect(() => parseArgs(['trust-root'])).toThrow(/Usage: registry-operator/);
    expect(() => parseArgs(['trust-root', 'bogus'])).toThrow(/Unknown command: trust-root bogus/);
  });
});

describe('HttpRegistryOperatorApiClient trust-root posture reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('GETs trust-root posture without auth and omits defaults', async () => {
    const payload = { expiring_within_days: 30, keys: [], attention: [] };
    const { calls, fetchFn } = makeFetch(payload);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(client.getTrustRootPosture()).resolves.toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/public-keys/trust-root-posture');
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('accept')).toBe('application/json');
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('GETs trust-root posture with an exact expiry query parameter', async () => {
    const { calls, fetchFn } = makeFetch({ keys: [], attention: [] });
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await client.getTrustRootPosture({ expiringWithinDays: 14 });
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/public-keys/trust-root-posture?expiring_within_days=14',
    ]);
  });
});

describe('runTrustRootCommand', () => {
  it('runs trust-root posture with no query, pretty JSON, CF headers, no auth or mutation', async () => {
    const payload = { expiring_within_days: 30, keys: [], attention: [] };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    const result = await runTrustRootCommand(cfEnv, {}, {
      fetchFn,
      log: (line) => logs.push(line),
    });

    expect(result).toEqual(payload);
    expect(JSON.parse(logs[0] ?? '')).toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/public-keys/trust-root-posture');
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('passes the expiry window as a typed query parameter and ignores unknown flags', async () => {
    const payload = { expiring_within_days: 7, keys: [], attention: [] };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    const result = await runTrustRootCommand(
      cfEnv,
      { 'expiring-within-days': '7', 'unknown-flag': 'ignored' },
      { fetchFn, log: (line) => logs.push(line) },
    );

    expect(result).toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/public-keys/trust-root-posture?expiring_within_days=7',
    );
  });

  const invalidCases: Array<{
    name: string;
    args: Record<string, string | boolean | string[] | undefined>;
    message: RegExp;
  }> = [
    {
      name: 'expiring within days zero',
      args: { 'expiring-within-days': '0' },
      message: /must be between 1 and 365/,
    },
    {
      name: 'expiring within days too high',
      args: { 'expiring-within-days': '366' },
      message: /must be between 1 and 365/,
    },
    {
      name: 'expiring within days non-integer',
      args: { 'expiring-within-days': '1.5' },
      message: /must be an integer/,
    },
    {
      name: 'expiring within days non-numeric',
      args: { 'expiring-within-days': 'soon' },
      message: /must be an integer/,
    },
    {
      name: 'expiring within days empty',
      args: { 'expiring-within-days': '' },
      message: /requires a non-empty value/,
    },
    {
      name: 'expiring within days missing value',
      args: { 'expiring-within-days': true },
      message: /requires a non-empty value/,
    },
    {
      name: 'expiring within days repeated',
      args: { 'expiring-within-days': ['7', '14'] },
      message: /requires a non-empty value/,
    },
  ];

  for (const testCase of invalidCases) {
    it(`rejects ${testCase.name} without issuing a request or logging`, async () => {
      const { calls, fetchFn } = makeFetch();
      const logs: string[] = [];
      await expect(
        runTrustRootCommand(cfEnv, testCase.args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(testCase.message);
      expect(calls).toHaveLength(0);
      expect(logs).toHaveLength(0);
    });
  }
});

describe('runCli trust-root dispatch', () => {
  it('dispatches trust-root posture read-only with env CF Access headers', async () => {
    const payload = { expiring_within_days: 14, keys: [], attention: [] };
    const { calls, logs } = await captureCli(
      ['trust-root', 'posture', '--expiring-within-days', '14'],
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
      'https://api.example.test/v1/public-keys/trust-root-posture?expiring_within_days=14',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });
});
