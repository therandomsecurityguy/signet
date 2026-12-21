import { describe, expect, it } from 'vitest';

import {
  HttpRegistryOperatorApiClient,
  RegistryOperatorApiError,
} from '../src/clients/api.js';
import { EVENTS_USAGE, runEventsCommand } from '../src/events.js';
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

describe('events CLI parsing', () => {
  it('accepts events list with filters and rejects unknown actions', () => {
    expect(parseArgs(['events', 'list'])).toEqual({
      group: 'events',
      action: 'list',
      args: {},
    });
    expect(
      parseArgs([
        'events',
        'list',
        '--event-type',
        'publish',
        '--publication-urn',
        'urn:sg:skill-version:skill:demo@v1',
        '--logical-key',
        'skill:demo',
        '--since',
        '2026-01-01',
        '--until',
        '2026-12-31',
        '--after-position',
        '0',
        '--limit',
        '10',
      ]),
    ).toEqual({
      group: 'events',
      action: 'list',
      args: {
        'event-type': 'publish',
        'publication-urn': 'urn:sg:skill-version:skill:demo@v1',
        'logical-key': 'skill:demo',
        since: '2026-01-01',
        until: '2026-12-31',
        'after-position': '0',
        limit: '10',
      },
    });
    expect(() => parseArgs(['events', 'get'])).toThrow(/Unknown command: events get/);
  });
});

describe('HttpRegistryOperatorApiClient event reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('lists events with optional filters and no auth', async () => {
    const payload = { events: [], latest_position: null };
    const { calls, fetchFn } = makeFetch(payload);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(client.listEvents()).resolves.toEqual(payload);
    await expect(
      client.listEvents({
        eventType: 'publish',
        publicationUrn: 'urn:test',
        logicalKey: 'skill:demo',
        since: '2026-01-01',
        until: '2026-12-31',
        afterPosition: 0,
        limit: 10,
      }),
    ).resolves.toEqual(payload);
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/events',
      'https://api.example.test/v1/events?event_type=publish&publication_urn=urn%3Atest&logical_key=skill%3Ademo&since=2026-01-01&until=2026-12-31&after_position=0&limit=10',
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

describe('runEventsCommand', () => {
  it('prints pretty JSON with filters, CF headers, and no auth', async () => {
    const payload = { events: [], latest_position: null };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];
    await runEventsCommand(cfEnv, 'list', {}, { fetchFn, log: (line) => logs.push(line) });
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls[0]?.url).toBe('https://api.example.test/v1/events');

    logs.length = 0;
    await runEventsCommand(
      cfEnv,
      'list',
      {
        'event-type': 'publish',
        'publication-urn': 'urn:test',
        'logical-key': 'skill:demo',
        since: '2026-01-01',
        until: '2026-12-31',
        'after-position': '0',
        limit: '10',
      },
      { fetchFn, log: (line) => logs.push(line) },
    );
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls[1]?.url).toBe(
      'https://api.example.test/v1/events?event_type=publish&publication_urn=urn%3Atest&logical_key=skill%3Ademo&since=2026-01-01&until=2026-12-31&after_position=0&limit=10',
    );
    expect(calls[1]?.headers.get('authorization')).toBeNull();
    expect(calls[1]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });

  it('rejects invalid filters without issuing a request', async () => {
    const { calls, fetchFn } = makeFetch();
    const logs: string[] = [];
    for (const args of [
      { 'event-type': '' },
      { 'event-type': 'x'.repeat(101) },
      { 'event-type': true },
      { 'event-type': ['a', 'b'] },
      { 'publication-urn': '' },
      { 'publication-urn': 'x'.repeat(501) },
      { 'logical-key': '' },
      { 'logical-key': 'x'.repeat(501) },
      { since: '' },
      { since: 'x'.repeat(101) },
      { until: '' },
      { until: 'x'.repeat(101) },
      { 'after-position': '-1' },
      { 'after-position': '1.5' },
      { 'after-position': '' },
      { 'after-position': true },
      { 'after-position': ['0', '1'] },
      { limit: '0' },
      { limit: '201' },
      { limit: '1.5' },
      { limit: '' },
      { limit: true },
      { limit: ['1', '2'] },
    ]) {
      await expect(
        runEventsCommand(cfEnv, 'list', args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(EVENTS_USAGE.list);
    }
    expect(calls).toHaveLength(0);
    expect(logs).toHaveLength(0);
  });

  it('propagates API errors without logging', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: { code: 'VALIDATION_ERROR', message: 'Invalid event query parameters.' },
        }),
        { status: 400, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];
    await expect(
      runEventsCommand(cfEnv, 'list', { limit: '10' }, {
        fetchFn,
        log: (line) => logs.push(line),
      }),
    ).rejects.toBeInstanceOf(RegistryOperatorApiError);
    expect(logs).toHaveLength(0);
  });
});

describe('runCli events dispatch', () => {
  it('dispatches events list with env CF Access headers', async () => {
    const payload = { events: [], latest_position: null };
    const { calls, logs } = await captureCli(
      ['events', 'list', '--event-type', 'publish', '--limit', '10'],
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
      'https://api.example.test/v1/events?event_type=publish&limit=10',
    );
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });
});
