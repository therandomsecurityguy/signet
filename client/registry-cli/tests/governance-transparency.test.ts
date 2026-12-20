import { describe, expect, it } from 'vitest';

import {
  HttpRegistryOperatorApiClient,
  RegistryOperatorApiError,
} from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import {
  GOVERNANCE_TRANSPARENCY_USAGE,
  runGovernanceTransparencyCommand,
} from '../src/governance-transparency.js';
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

const comparison = {
  log_id: 'signet-governance',
  internal_tree_size: 2,
  companion_tree_size: 3,
  internal_events_anchored: 2,
  missing_anchors: [],
  missing_anchor_count: 0,
  companion_records_verified: 3,
  companion_record_mismatches: [],
  status: 'consistent',
  compared_at: '2026-12-20T00:00:00.000Z',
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

describe('transparency comparison CLI parsing', () => {
  it('accepts transparency comparison', () => {
    expect(parseArgs(['transparency', 'comparison'])).toEqual({
      group: 'transparency',
      action: 'comparison',
      args: {},
    });
  });
});

describe('HttpRegistryOperatorApiClient governance transparency comparison', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('GETs the comparison without auth', async () => {
    const { calls, fetchFn } = makeFetch(comparison);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(client.getGovernanceTransparencyComparison()).resolves.toEqual(comparison);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/governance-log/transparency-comparison',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('accept')).toBe('application/json');
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('surfaces the 409 companion-not-configured error', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: {
            code: 'TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED',
            message: 'comparison requires a companion log',
          },
        }),
        { status: 409, headers: { 'content-type': 'application/json' } },
      );
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
    });

    await expect(client.getGovernanceTransparencyComparison()).rejects.toMatchObject({
      name: 'RegistryOperatorApiError',
      status: 409,
      code: 'TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED',
    });
  });
});

describe('runGovernanceTransparencyCommand', () => {
  it('prints pretty JSON, applies CF headers, and sends no auth or mutation', async () => {
    const { calls, fetchFn } = makeFetch(comparison);
    const logs: string[] = [];

    const result = await runGovernanceTransparencyCommand(cfEnv, {}, {
      fetchFn,
      log: (line) => logs.push(line),
    });

    expect(result).toEqual(comparison);
    expect(JSON.parse(logs[0] ?? '')).toEqual(comparison);
    expect(logs[0]).toBe(JSON.stringify(comparison, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/governance-log/transparency-comparison',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('rejects with the API error when the companion is not configured', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: {
            code: 'TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED',
            message: 'comparison requires a companion log',
          },
        }),
        { status: 409, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];
    await expect(
      runGovernanceTransparencyCommand(cfEnv, {}, {
        fetchFn,
        log: (line) => logs.push(line),
      }),
    ).rejects.toBeInstanceOf(RegistryOperatorApiError);
    expect(logs).toHaveLength(0);
  });

  it('documents its usage string', () => {
    expect(GOVERNANCE_TRANSPARENCY_USAGE).toBe('registry-operator transparency comparison');
  });
});

describe('runCli transparency comparison dispatch', () => {
  it('dispatches transparency comparison read-only with env CF Access headers', async () => {
    const { calls, logs } = await captureCli(
      ['transparency', 'comparison'],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
      },
      comparison,
    );

    expect(JSON.parse(String(logs[0]))).toEqual(comparison);
    expect(logs[0]).toBe(JSON.stringify(comparison, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/governance-log/transparency-comparison',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });
});
