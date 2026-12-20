import { describe, expect, it } from 'vitest';

import {
  HttpRegistryOperatorApiClient,
  RegistryOperatorApiError,
} from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import { parseArgs, runCli } from '../src/operator.js';
import {
  RECERTIFICATION_USAGE,
  REVALIDATION_USAGE,
  runRecertificationCommand,
  runRevalidationCommand,
} from '../src/revalidation.js';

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

describe('revalidation CLI parsing', () => {
  it('accepts recertification queue and revalidation jobs/job commands', () => {
    expect(parseArgs(['recertification', 'queue'])).toEqual({
      group: 'recertification',
      action: 'queue',
      args: {},
    });
    expect(
      parseArgs([
        'recertification',
        'queue',
        '--state',
        'due',
        '--entity-type',
        'agent',
        '--limit',
        '10',
        '--offset',
        '5',
      ]),
    ).toEqual({
      group: 'recertification',
      action: 'queue',
      args: { state: 'due', 'entity-type': 'agent', limit: '10', offset: '5' },
    });
    expect(parseArgs(['revalidation', 'jobs'])).toEqual({
      group: 'revalidation',
      action: 'jobs',
      args: {},
    });
    expect(parseArgs(['revalidation', 'job', '--job-id', 'job-1'])).toEqual({
      group: 'revalidation',
      action: 'job',
      args: { 'job-id': 'job-1' },
    });
  });

  it('rejects unknown recertification/revalidation actions', () => {
    expect(() => parseArgs(['recertification', 'bogus'])).toThrow(
      /Unknown command: recertification bogus/,
    );
    expect(() => parseArgs(['revalidation', 'bogus'])).toThrow(
      /Unknown command: revalidation bogus/,
    );
  });
});

describe('HttpRegistryOperatorApiClient revalidation reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('reads the recertification queue with optional filters and no auth', async () => {
    const payload = { items: [], total: 0, due_count: 0, approaching_count: 0 };
    const { calls, fetchFn } = makeFetch(payload);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(client.getRecertificationQueue()).resolves.toEqual(payload);
    await expect(
      client.getRecertificationQueue({
        state: 'due',
        entityType: 'agent',
        limit: 10,
        offset: 5,
      }),
    ).resolves.toEqual(payload);
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/recertification/queue',
      'https://api.example.test/v1/recertification/queue?state=due&entity_type=agent&limit=10&offset=5',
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

  it('lists revalidation jobs and reads one job by encoded id', async () => {
    const { calls, fetchFn } = makeFetch({ ok: true });
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await client.listRevalidationJobs();
    await client.getRevalidationJob('job/1');
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/revalidation-jobs',
      'https://api.example.test/v1/revalidation-jobs/job%2F1',
    ]);
  });

  it('surfaces the 404 revalidation-job-not-found error', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: {
            code: 'REVALIDATION_JOB_NOT_FOUND',
            message: 'Revalidation job not found.',
          },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
    });
    await expect(client.getRevalidationJob('missing')).rejects.toMatchObject({
      name: 'RegistryOperatorApiError',
      status: 404,
      code: 'REVALIDATION_JOB_NOT_FOUND',
    });
  });
});

describe('runRecertificationCommand', () => {
  it('prints pretty JSON for defaults and filters with CF headers', async () => {
    const payload = { items: [], total: 0, due_count: 0, approaching_count: 0 };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    await expect(
      runRecertificationCommand(cfEnv, {}, { fetchFn, log: (line) => logs.push(line) }),
    ).resolves.toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls[0]?.url).toBe('https://api.example.test/v1/recertification/queue');

    logs.length = 0;
    await runRecertificationCommand(
      cfEnv,
      { state: 'approaching', 'entity-type': 'skill', limit: '25', offset: '0' },
      { fetchFn, log: (line) => logs.push(line) },
    );
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls[1]?.url).toBe(
      'https://api.example.test/v1/recertification/queue?state=approaching&entity_type=skill&limit=25&offset=0',
    );
    expect(calls[1]?.headers.get('authorization')).toBeNull();
    expect(calls[1]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });

  it('rejects invalid queue filters without issuing a request', async () => {
    const { calls, fetchFn } = makeFetch();
    const logs: string[] = [];
    for (const args of [
      { state: 'bogus' },
      { state: '' },
      { state: true },
      { 'entity-type': 'bogus' },
      { 'entity-type': '' },
      { 'entity-type': ['skill', 'agent'] },
      { limit: '0' },
      { limit: '201' },
      { limit: '1.5' },
      { limit: '' },
      { limit: true },
      { offset: '-1' },
      { offset: '1.5' },
      { offset: '' },
      { offset: ['0', '1'] },
    ]) {
      await expect(
        runRecertificationCommand(cfEnv, args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(RECERTIFICATION_USAGE);
    }
    expect(calls).toHaveLength(0);
    expect(logs).toHaveLength(0);
  });
});

describe('runRevalidationCommand', () => {
  it('prints pretty JSON for jobs and one job with CF headers and no auth', async () => {
    const payload = { jobs: [] };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    await expect(
      runRevalidationCommand(cfEnv, 'jobs', {}, { fetchFn, log: (line) => logs.push(line) }),
    ).resolves.toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls[0]?.url).toBe('https://api.example.test/v1/revalidation-jobs');

    logs.length = 0;
    const jobPayload = { revalidation_job: { urn: 'urn', properties: {} } };
    const jobFetch = makeFetch(jobPayload);
    await expect(
      runRevalidationCommand(
        cfEnv,
        'job',
        { 'job-id': 'job-1' },
        { fetchFn: jobFetch.fetchFn, log: (line) => logs.push(line) },
      ),
    ).resolves.toEqual(jobPayload);
    expect(logs[0]).toBe(JSON.stringify(jobPayload, null, 2));
    expect(jobFetch.calls[0]?.url).toBe('https://api.example.test/v1/revalidation-jobs/job-1');
    expect(jobFetch.calls[0]?.headers.get('authorization')).toBeNull();
    expect(jobFetch.calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });

  it('rejects invalid or missing --job-id without issuing a request', async () => {
    const { calls, fetchFn } = makeFetch();
    const logs: string[] = [];
    for (const args of [
      {},
      { 'job-id': '' },
      { 'job-id': true },
      { 'job-id': ['a', 'b'] },
      { 'job-id': 'x'.repeat(201) },
    ]) {
      await expect(
        runRevalidationCommand(cfEnv, 'job', args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(REVALIDATION_USAGE.job);
    }
    expect(calls).toHaveLength(0);
    expect(logs).toHaveLength(0);
  });

  it('propagates API errors without logging', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: { code: 'REVALIDATION_JOB_NOT_FOUND', message: 'Revalidation job not found.' },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];
    await expect(
      runRevalidationCommand(cfEnv, 'job', { 'job-id': 'missing' }, {
        fetchFn,
        log: (line) => logs.push(line),
      }),
    ).rejects.toBeInstanceOf(RegistryOperatorApiError);
    expect(logs).toHaveLength(0);
  });
});

describe('runCli revalidation dispatch', () => {
  it('dispatches recertification queue with env CF Access headers', async () => {
    const payload = { items: [], total: 0, due_count: 0, approaching_count: 0 };
    const { calls, logs } = await captureCli(
      ['recertification', 'queue', '--state', 'due'],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
      },
      payload,
    );
    expect(JSON.parse(String(logs[0]))).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/recertification/queue?state=due');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });

  it('dispatches revalidation job with env CF Access headers', async () => {
    const payload = { revalidation_job: { urn: 'urn', properties: {} } };
    const { calls, logs } = await captureCli(
      ['revalidation', 'job', '--job-id', 'job-1'],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
      },
      payload,
    );
    expect(JSON.parse(String(logs[0]))).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/revalidation-jobs/job-1');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });
});
