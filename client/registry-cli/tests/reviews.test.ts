import { describe, expect, it } from 'vitest';

import { HttpRegistryOperatorApiClient } from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import { parseArgs, runCli } from '../src/operator.js';
import { runReviewsCommand } from '../src/reviews.js';

type CapturedCall = {
  url: string;
  method: string;
  headers: Headers;
  body: unknown;
};

function makeFetch(payload: Record<string, unknown> = { pending: [] }) {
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
  payload: Record<string, unknown> = { pending: [] },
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

describe('reviews CLI parsing', () => {
  it('accepts reviews pending and rejects unknown actions', () => {
    expect(parseArgs(['reviews', 'pending'])).toEqual({
      group: 'reviews',
      action: 'pending',
      args: {},
    });
    expect(() => parseArgs(['reviews', 'approve'])).toThrow(
      /Unknown command: reviews approve/,
    );
  });
});

describe('HttpRegistryOperatorApiClient pending review reads', () => {
  it('reads pending reviews anonymously with CF Access headers', async () => {
    const payload = { pending: [] };
    const { calls, fetchFn } = makeFetch(payload);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders: {
        'CF-Access-Client-Id': 'cf-id',
        'CF-Access-Client-Secret': 'cf-secret',
      },
    });
    await expect(client.listPendingReviews()).resolves.toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/reviews/pending');
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
  });
});

describe('runReviewsCommand', () => {
  it('prints pretty JSON with CF headers and no auth', async () => {
    const payload = {
      pending: [
        {
          publication_urn: 'urn:sg:skill-version:skill:demo@v1',
          entity_type: 'SKILL_VERSION',
          logical_key: 'skill:demo',
          lifecycle_status: 'published',
          review_status: 'pending',
        },
      ],
    };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];
    await expect(
      runReviewsCommand(cfEnv, 'pending', {}, { fetchFn, log: (line) => logs.push(line) }),
    ).resolves.toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });

  it('propagates API errors without logging', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({ error: { code: 'INTERNAL_ERROR', message: 'Internal error.' } }),
        { status: 500, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];
    await expect(
      runReviewsCommand(cfEnv, 'pending', {}, { fetchFn, log: (line) => logs.push(line) }),
    ).rejects.toMatchObject({ name: 'RegistryOperatorApiError', status: 500 });
    expect(logs).toHaveLength(0);
  });
});

describe('runCli reviews dispatch', () => {
  it('dispatches reviews pending with env CF Access headers', async () => {
    const payload = { pending: [] };
    const { calls, logs } = await captureCli(
      ['reviews', 'pending'],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
      },
      payload,
    );
    expect(JSON.parse(String(logs[0]))).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/reviews/pending');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });
});
