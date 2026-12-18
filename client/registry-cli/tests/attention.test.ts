import { describe, expect, it } from 'vitest';

import { HttpRegistryOperatorApiClient } from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import { runAttentionCommand } from '../src/attention.js';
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

describe('attention CLI parsing', () => {
  it('accepts bare attention as the inbox action', () => {
    expect(parseArgs(['attention'])).toEqual({
      group: 'attention',
      action: 'inbox',
      args: {},
    });
  });

  it('accepts attention filters as options', () => {
    expect(
      parseArgs([
        'attention',
        '--category',
        'ontology',
        '--severity',
        'warning',
        '--expiring-within-days',
        '7',
      ]),
    ).toEqual({
      group: 'attention',
      action: 'inbox',
      args: {
        category: 'ontology',
        severity: 'warning',
        'expiring-within-days': '7',
      },
    });
  });

  it('rejects positional arguments on attention', () => {
    expect(() => parseArgs(['attention', 'foo'])).toThrow(/Unknown command: attention foo/);
  });
});

describe('HttpRegistryOperatorApiClient attention reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('GETs /v1/attention without auth and omits defaults', async () => {
    const { calls, fetchFn } = makeFetch({ items: [] });
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    const result = await client.getAttention();

    expect(result).toEqual({ items: [] });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/attention');
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('accept')).toBe('application/json');
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('GETs /v1/attention with exact query params for supplied options', async () => {
    const { calls, fetchFn } = makeFetch({ items: [] });
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await client.getAttention({ category: 'reviews' });
    await client.getAttention({
      category: 'ontology',
      severity: 'warning',
      expiringWithinDays: 7,
    });

    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/attention?category=reviews',
      'https://api.example.test/v1/attention?category=ontology&severity=warning&expiring_within_days=7',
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
});

describe('runAttentionCommand', () => {
  it('runs bare attention with no query, pretty JSON, CF headers, no auth or mutation', async () => {
    const payload = { items: [], categories: {} };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    const result = await runAttentionCommand(cfEnv, {}, {
      fetchFn,
      log: (line) => logs.push(line),
    });

    expect(result).toEqual(payload);
    expect(JSON.parse(logs[0] ?? '')).toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/attention');
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls.every((call) => call.method === 'GET')).toBe(true);
  });

  it('passes supplied filters as typed query params and ignores unknown flags', async () => {
    const payload = { items: [{ severity: 'warning' }] };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    const result = await runAttentionCommand(
      cfEnv,
      {
        category: 'ontology',
        severity: 'warning',
        'expiring-within-days': '7',
        'unknown-flag': 'ignored',
      },
      { fetchFn, log: (line) => logs.push(line) },
    );

    expect(result).toEqual(payload);
    expect(JSON.parse(logs[0] ?? '')).toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/attention?category=ontology&severity=warning&expiring_within_days=7',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  const invalidCases: Array<{
    name: string;
    args: Record<string, string | boolean | string[] | undefined>;
    message: RegExp;
  }> = [
    {
      name: 'invalid category',
      args: { category: 'bogus' },
      message:
        /Usage: registry-operator attention.*--category must be one of: trust_roots, recertification, ontology, reviews, advisories, transparency/,
    },
    {
      name: 'boolean category',
      args: { category: true },
      message: /Usage: registry-operator attention.*--category requires a non-empty value/,
    },
    {
      name: 'empty category',
      args: { category: '' },
      message: /Usage: registry-operator attention.*--category requires a non-empty value/,
    },
    {
      name: 'repeated category',
      args: { category: ['ontology', 'reviews'] },
      message: /Usage: registry-operator attention.*--category requires a non-empty value/,
    },
    {
      name: 'invalid severity',
      args: { severity: 'high' },
      message: /Usage: registry-operator attention.*--severity must be one of: critical, warning, info/,
    },
    {
      name: 'boolean severity',
      args: { severity: true },
      message: /Usage: registry-operator attention.*--severity requires a non-empty value/,
    },
    {
      name: 'empty severity',
      args: { severity: false },
      message: /Usage: registry-operator attention.*--severity requires a non-empty value/,
    },
    {
      name: 'expiring within days zero',
      args: { 'expiring-within-days': '0' },
      message: /Usage: registry-operator attention.*--expiring-within-days must be between 1 and 365/,
    },
    {
      name: 'expiring within days too high',
      args: { 'expiring-within-days': '366' },
      message: /Usage: registry-operator attention.*--expiring-within-days must be between 1 and 365/,
    },
    {
      name: 'expiring within days non-integer',
      args: { 'expiring-within-days': '1.5' },
      message: /Usage: registry-operator attention.*--expiring-within-days must be an integer/,
    },
    {
      name: 'expiring within days negative',
      args: { 'expiring-within-days': '-1' },
      message: /Usage: registry-operator attention.*--expiring-within-days must be an integer/,
    },
    {
      name: 'expiring within days non-numeric',
      args: { 'expiring-within-days': 'soon' },
      message: /Usage: registry-operator attention.*--expiring-within-days must be an integer/,
    },
    {
      name: 'expiring within days empty',
      args: { 'expiring-within-days': '' },
      message: /Usage: registry-operator attention.*--expiring-within-days requires a non-empty value/,
    },
    {
      name: 'expiring within days missing value',
      args: { 'expiring-within-days': true },
      message: /Usage: registry-operator attention.*--expiring-within-days requires a non-empty value/,
    },
    {
      name: 'expiring within days repeated',
      args: { 'expiring-within-days': ['7', '14'] },
      message: /Usage: registry-operator attention.*--expiring-within-days requires a non-empty value/,
    },
  ];

  for (const testCase of invalidCases) {
    it(`rejects ${testCase.name} without issuing a request or logging`, async () => {
      const { calls, fetchFn } = makeFetch();
      const logs: string[] = [];
      await expect(
        runAttentionCommand(cfEnv, testCase.args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(testCase.message);
      expect(calls).toHaveLength(0);
      expect(logs).toHaveLength(0);
    });
  }
});

describe('runCli attention dispatch', () => {
  it('dispatches attention read-only with env CF Access headers', async () => {
    const payload = { items: [{ category: 'ontology' }] };
    const { calls, logs } = await captureCli(
      ['attention', '--category', 'ontology', '--severity', 'warning'],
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
      'https://api.example.test/v1/attention?category=ontology&severity=warning',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('lets CF Access flags override env headers for attention', async () => {
    const payload = { items: [] };
    const { calls, logs } = await captureCli(
      [
        'attention',
        '--expiring-within-days',
        '30',
        '--cf-access-client-id',
        'flag-id',
        '--cf-access-client-secret',
        'flag-secret',
      ],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'env-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'env-secret',
      },
      payload,
    );

    expect(JSON.parse(String(logs[0]))).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/attention?expiring_within_days=30',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('flag-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('flag-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });
});
