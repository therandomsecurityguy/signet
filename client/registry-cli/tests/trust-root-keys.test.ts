import { describe, expect, it } from 'vitest';

import { HttpRegistryOperatorApiClient } from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import { parseArgs, runCli } from '../src/operator.js';
import { runTrustRootKeysCommand } from '../src/trust-root-keys.js';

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

describe('trust-root keys CLI parsing', () => {
  it('accepts trust-root keys and key with their options', () => {
    expect(parseArgs(['trust-root', 'keys'])).toEqual({
      group: 'trust-root',
      action: 'keys',
      args: {},
    });
    expect(parseArgs(['trust-root', 'keys', '--limit', '25', '--offset', '50'])).toEqual({
      group: 'trust-root',
      action: 'keys',
      args: { limit: '25', offset: '50' },
    });
    expect(parseArgs(['trust-root', 'key', '--key-ref', 'kms://keys/team-1'])).toEqual({
      group: 'trust-root',
      action: 'key',
      args: { 'key-ref': 'kms://keys/team-1' },
    });
  });
});

describe('HttpRegistryOperatorApiClient public key reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('GETs the public key list without auth and omits defaults', async () => {
    const payload = { public_keys: [] };
    const { calls, fetchFn } = makeFetch(payload);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(client.listPublicKeys()).resolves.toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/public-keys');
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('accept')).toBe('application/json');
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('GETs the public key list with exact pagination query parameters', async () => {
    const { calls, fetchFn } = makeFetch({ public_keys: [] });
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await client.listPublicKeys({ limit: 25, offset: 50 });
    await client.listPublicKeys({ offset: 0 });
    await client.listPublicKeys({ limit: 500 });
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/public-keys?limit=25&offset=50',
      'https://api.example.test/v1/public-keys?offset=0',
      'https://api.example.test/v1/public-keys?limit=500',
    ]);
  });

  it('forwards an explicit token for authenticated list reads', async () => {
    const { calls, fetchFn } = makeFetch({ public_keys: [] });
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await client.listPublicKeys({ limit: 1 }, 'tok-123');
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/public-keys?limit=1',
    ]);
    expect(calls[0]?.headers.get('authorization')).toBe('Bearer tok-123');
  });

  it('GETs one encoded public key reference without auth', async () => {
    const payload = { public_key: { urn: 'urn:sg:public-key:x', properties: {} }, artifacts: [] };
    const { calls, fetchFn } = makeFetch(payload);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(client.getPublicKey('kms://keys/team 1')).resolves.toEqual(payload);
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/public-keys/kms%3A%2F%2Fkeys%2Fteam%201',
    ]);
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('surfaces PUBLIC_KEY_NOT_FOUND on a missing key detail', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: { code: 'PUBLIC_KEY_NOT_FOUND', message: 'Trusted public key not found.' },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(client.getPublicKey('kms://keys/missing')).rejects.toMatchObject({
      name: 'RegistryOperatorApiError',
      status: 404,
      code: 'PUBLIC_KEY_NOT_FOUND',
    });
  });
});

describe('runTrustRootKeysCommand', () => {
  it('lists public keys with no query, pretty JSON, CF headers, no auth or mutation', async () => {
    const payload = { public_keys: [] };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    const result = await runTrustRootKeysCommand(cfEnv, 'keys', {}, {
      fetchFn,
      log: (line) => logs.push(line),
    });

    expect(result).toEqual(payload);
    expect(JSON.parse(logs[0] ?? '')).toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/public-keys');
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('passes pagination as typed query parameters and ignores unknown flags', async () => {
    const payload = { public_keys: [{ key_ref: 'kms://keys/team-1' }] };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    const result = await runTrustRootKeysCommand(
      cfEnv,
      'keys',
      { limit: '10', offset: '2', 'unknown-flag': 'ignored' },
      { fetchFn, log: (line) => logs.push(line) },
    );

    expect(result).toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/public-keys?limit=10&offset=2',
    );
  });

  it('gets one public key by reference with pretty JSON, CF headers, no auth or mutation', async () => {
    const payload = {
      public_key: { urn: 'urn:sg:public-key:kms://keys/team-1', properties: { algorithm: 'ed25519' } },
      artifacts: [],
    };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    const result = await runTrustRootKeysCommand(
      cfEnv,
      'key',
      { 'key-ref': 'kms://keys/team-1' },
      { fetchFn, log: (line) => logs.push(line) },
    );

    expect(result).toEqual(payload);
    expect(JSON.parse(logs[0] ?? '')).toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/public-keys/kms%3A%2F%2Fkeys%2Fteam-1',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('surfaces PUBLIC_KEY_NOT_FOUND from the key command without logging', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: { code: 'PUBLIC_KEY_NOT_FOUND', message: 'Trusted public key not found.' },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];

    await expect(
      runTrustRootKeysCommand(cfEnv, 'key', { 'key-ref': 'kms://keys/missing' }, {
        fetchFn,
        log: (line) => logs.push(line),
      }),
    ).rejects.toMatchObject({
      name: 'RegistryOperatorApiError',
      status: 404,
      code: 'PUBLIC_KEY_NOT_FOUND',
    });
    expect(logs).toHaveLength(0);
  });

  const invalidListCases: Array<{
    name: string;
    args: Record<string, string | boolean | string[] | undefined>;
    message: RegExp;
  }> = [
    {
      name: 'limit zero',
      args: { limit: '0' },
      message: /must be between 1 and 500/,
    },
    {
      name: 'limit too high',
      args: { limit: '501' },
      message: /must be between 1 and 500/,
    },
    {
      name: 'limit non-integer',
      args: { limit: '1.5' },
      message: /must be an integer/,
    },
    {
      name: 'limit non-numeric',
      args: { limit: 'many' },
      message: /must be an integer/,
    },
    {
      name: 'limit empty',
      args: { limit: '' },
      message: /requires a non-empty value/,
    },
    {
      name: 'limit missing value',
      args: { limit: true },
      message: /requires a non-empty value/,
    },
    {
      name: 'limit repeated',
      args: { limit: ['1', '2'] },
      message: /requires a non-empty value/,
    },
    {
      name: 'offset negative',
      args: { offset: '-1' },
      message: /must be >= 0/,
    },
    {
      name: 'offset non-integer',
      args: { offset: '1.5' },
      message: /must be an integer/,
    },
    {
      name: 'offset empty',
      args: { offset: '' },
      message: /requires a non-empty value/,
    },
  ];

  for (const testCase of invalidListCases) {
    it(`rejects ${testCase.name} without issuing a request or logging`, async () => {
      const { calls, fetchFn } = makeFetch();
      const logs: string[] = [];
      await expect(
        runTrustRootKeysCommand(cfEnv, 'keys', testCase.args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(testCase.message);
      expect(calls).toHaveLength(0);
      expect(logs).toHaveLength(0);
    });
  }

  const invalidKeyCases: Array<{
    name: string;
    args: Record<string, string | boolean | string[] | undefined>;
    message: RegExp;
  }> = [
    {
      name: 'missing key-ref',
      args: {},
      message: /missing required --key-ref/,
    },
    {
      name: 'empty key-ref',
      args: { 'key-ref': '' },
      message: /requires a non-empty value/,
    },
    {
      name: 'missing key-ref value',
      args: { 'key-ref': true },
      message: /requires a non-empty value/,
    },
    {
      name: 'repeated key-ref',
      args: { 'key-ref': ['a', 'b'] },
      message: /requires a non-empty value/,
    },
    {
      name: 'overlong key-ref',
      args: { 'key-ref': 'x'.repeat(501) },
      message: /must be 1-500 characters/,
    },
  ];

  for (const testCase of invalidKeyCases) {
    it(`rejects ${testCase.name} without issuing a request or logging`, async () => {
      const { calls, fetchFn } = makeFetch();
      const logs: string[] = [];
      await expect(
        runTrustRootKeysCommand(cfEnv, 'key', testCase.args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(testCase.message);
      expect(calls).toHaveLength(0);
      expect(logs).toHaveLength(0);
    });
  }
});

describe('runCli trust-root keys dispatch', () => {
  it('dispatches trust-root keys read-only with env CF Access headers', async () => {
    const payload = { public_keys: [] };
    const { calls, logs } = await captureCli(
      ['trust-root', 'keys', '--limit', '25', '--offset', '50'],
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
      'https://api.example.test/v1/public-keys?limit=25&offset=50',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('dispatches trust-root key read-only with env CF Access headers', async () => {
    const payload = { public_key: { urn: 'urn:sg:public-key:kms', properties: {} }, artifacts: [] };
    const { calls, logs } = await captureCli(
      ['trust-root', 'key', '--key-ref', 'kms://keys/team-1'],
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
      'https://api.example.test/v1/public-keys/kms%3A%2F%2Fkeys%2Fteam-1',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });
});
