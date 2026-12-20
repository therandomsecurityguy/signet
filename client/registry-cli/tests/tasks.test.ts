import { describe, expect, it } from 'vitest';

import {
  HttpRegistryOperatorApiClient,
  RegistryOperatorApiError,
} from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import { parseArgs, runCli } from '../src/operator.js';
import { TASKS_USAGE, runTasksCommand } from '../src/tasks.js';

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

describe('tasks CLI parsing', () => {
  it('accepts tasks list with filters and tasks get with task urn', () => {
    expect(parseArgs(['tasks', 'list'])).toEqual({
      group: 'tasks',
      action: 'list',
      args: {},
    });
    expect(
      parseArgs([
        'tasks',
        'list',
        '--operation',
        'publish',
        '--skill-key',
        'skill:demo',
        '--agent-key',
        'agent:demo',
        '--limit',
        '10',
        '--offset',
        '2',
      ]),
    ).toEqual({
      group: 'tasks',
      action: 'list',
      args: {
        operation: 'publish',
        'skill-key': 'skill:demo',
        'agent-key': 'agent:demo',
        limit: '10',
        offset: '2',
      },
    });
    expect(parseArgs(['tasks', 'get', '--task-urn', 'urn:sg:task:abc'])).toEqual({
      group: 'tasks',
      action: 'get',
      args: { 'task-urn': 'urn:sg:task:abc' },
    });
  });

  it('rejects unknown tasks actions', () => {
    expect(() => parseArgs(['tasks', 'bogus'])).toThrow(/Unknown command: tasks bogus/);
  });
});

describe('HttpRegistryOperatorApiClient task reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('lists tasks with optional filters and no auth', async () => {
    const payload = { tasks: [], total: 0 };
    const { calls, fetchFn } = makeFetch(payload);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(client.listTasks()).resolves.toEqual(payload);
    await expect(
      client.listTasks({
        limit: 10,
        offset: 2,
        operation: 'publish',
        skillKey: 'skill:demo',
        agentKey: 'agent:demo',
      }),
    ).resolves.toEqual(payload);
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/tasks',
      'https://api.example.test/v1/tasks?limit=10&offset=2&operation=publish&skill_key=skill%3Ademo&agent_key=agent%3Ademo',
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

  it('reads one task with encoded urn and surfaces TASK_NOT_FOUND', async () => {
    const { calls, fetchFn } = makeFetch({ urn: 'urn:sg:task:abc' });
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(client.getTask('urn:sg:task:abc')).resolves.toEqual({ urn: 'urn:sg:task:abc' });
    expect(calls[0]?.url).toBe('https://api.example.test/v1/tasks/urn%3Asg%3Atask%3Aabc');

    const errorClient = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn: async () =>
        new Response(
          JSON.stringify({
            error: { code: 'TASK_NOT_FOUND', message: 'Task not found.' },
          }),
          { status: 404, headers: { 'content-type': 'application/json' } },
        ),
    });
    await expect(errorClient.getTask('urn:sg:task:missing')).rejects.toMatchObject({
      name: 'RegistryOperatorApiError',
      status: 404,
      code: 'TASK_NOT_FOUND',
    });
  });
});

describe('runTasksCommand', () => {
  it('prints pretty JSON for list and detail with CF headers and no auth', async () => {
    const listPayload = { tasks: [], total: 0 };
    const { calls, fetchFn } = makeFetch(listPayload);
    const logs: string[] = [];

    await expect(
      runTasksCommand(cfEnv, 'list', {}, { fetchFn, log: (line) => logs.push(line) }),
    ).resolves.toEqual(listPayload);
    expect(logs[0]).toBe(JSON.stringify(listPayload, null, 2));
    expect(calls[0]?.url).toBe('https://api.example.test/v1/tasks');

    logs.length = 0;
    await runTasksCommand(
      cfEnv,
      'list',
      { operation: 'publish', 'skill-key': 'skill:demo', limit: '5', offset: '0' },
      { fetchFn, log: (line) => logs.push(line) },
    );
    expect(logs[0]).toBe(JSON.stringify(listPayload, null, 2));
    expect(calls[1]?.url).toBe(
      'https://api.example.test/v1/tasks?limit=5&offset=0&operation=publish&skill_key=skill%3Ademo',
    );
    expect(calls[1]?.headers.get('authorization')).toBeNull();
    expect(calls[1]?.headers.get('cf-access-client-id')).toBe('cf-id');

    const detailPayload = { urn: 'urn:sg:task:abc', agents: [], used: [] };
    const detailFetch = makeFetch(detailPayload);
    logs.length = 0;
    await runTasksCommand(
      cfEnv,
      'get',
      { 'task-urn': 'urn:sg:task:abc' },
      { fetchFn: detailFetch.fetchFn, log: (line) => logs.push(line) },
    );
    expect(logs[0]).toBe(JSON.stringify(detailPayload, null, 2));
    expect(detailFetch.calls[0]?.url).toBe(
      'https://api.example.test/v1/tasks/urn%3Asg%3Atask%3Aabc',
    );
    expect(detailFetch.calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('rejects invalid list filters without issuing a request', async () => {
    const { calls, fetchFn } = makeFetch();
    const logs: string[] = [];
    for (const args of [
      { limit: '0' },
      { limit: '201' },
      { limit: '1.5' },
      { limit: '' },
      { limit: true },
      { offset: '-1' },
      { offset: '1.5' },
      { offset: '' },
      { offset: ['0', '1'] },
      { operation: '' },
      { operation: 'x'.repeat(101) },
      { 'skill-key': '' },
      { 'skill-key': 'x'.repeat(301) },
      { 'agent-key': '' },
      { 'agent-key': 'x'.repeat(301) },
    ]) {
      await expect(
        runTasksCommand(cfEnv, 'list', args, { fetchFn, log: (line) => logs.push(line) }),
      ).rejects.toThrow(TASKS_USAGE.list);
    }
    expect(calls).toHaveLength(0);
    expect(logs).toHaveLength(0);
  });

  it('rejects invalid or missing --task-urn without issuing a request', async () => {
    const { calls, fetchFn } = makeFetch();
    const logs: string[] = [];
    for (const args of [
      {},
      { 'task-urn': '' },
      { 'task-urn': true },
      { 'task-urn': ['a', 'b'] },
      { 'task-urn': 'x'.repeat(301) },
    ]) {
      await expect(
        runTasksCommand(cfEnv, 'get', args, { fetchFn, log: (line) => logs.push(line) }),
      ).rejects.toThrow(TASKS_USAGE.get);
    }
    expect(calls).toHaveLength(0);
    expect(logs).toHaveLength(0);
  });

  it('propagates API errors without logging', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: { code: 'TASK_NOT_FOUND', message: 'Task not found.' },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];
    await expect(
      runTasksCommand(cfEnv, 'get', { 'task-urn': 'urn:sg:task:missing' }, {
        fetchFn,
        log: (line) => logs.push(line),
      }),
    ).rejects.toBeInstanceOf(RegistryOperatorApiError);
    expect(logs).toHaveLength(0);
  });
});

describe('runCli tasks dispatch', () => {
  it('dispatches tasks list with env CF Access headers', async () => {
    const payload = { tasks: [], total: 0 };
    const { calls, logs } = await captureCli(
      ['tasks', 'list', '--operation', 'publish'],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
      },
      payload,
    );
    expect(JSON.parse(String(logs[0]))).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/tasks?operation=publish');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });

  it('dispatches tasks get with env CF Access headers', async () => {
    const payload = { urn: 'urn:sg:task:abc', agents: [], used: [] };
    const { calls, logs } = await captureCli(
      ['tasks', 'get', '--task-urn', 'urn:sg:task:abc'],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
      },
      payload,
    );
    expect(JSON.parse(String(logs[0]))).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/tasks/urn%3Asg%3Atask%3Aabc');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });
});
