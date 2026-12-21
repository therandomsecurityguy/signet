import { describe, expect, it } from 'vitest';

import { HttpRegistryOperatorApiClient } from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import { GATE_HINTS_USAGE, runGateHintsCommand } from '../src/gate-hints.js';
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

const permissive = {
  publication_urn: 'urn:sg:skill-version:skill:demo@v1',
  policy_version: null,
  gates: [],
  would_publish: true,
  would_certify: true,
};

describe('gate-hints CLI parsing', () => {
  it('accepts gate-hints get for skills and agents', () => {
    expect(
      parseArgs(['gate-hints', 'get', '--skill', 'skill:demo', '--version', '1']),
    ).toEqual({
      group: 'gate-hints',
      action: 'get',
      args: { skill: 'skill:demo', version: '1' },
    });
    expect(
      parseArgs(['gate-hints', 'get', '--agent', 'agent:demo', '--version', '2']),
    ).toEqual({
      group: 'gate-hints',
      action: 'get',
      args: { agent: 'agent:demo', version: '2' },
    });
  });

  it('rejects unknown actions', () => {
    expect(() => parseArgs(['gate-hints', 'simulate'])).toThrow(
      /Unknown command: gate-hints simulate/,
    );
  });
});

describe('HttpRegistryOperatorApiClient gate-hint reads', () => {
  it('reads skill and agent gate hints anonymously with encoded keys', async () => {
    const { calls, fetchFn } = makeFetch(permissive);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders: {
        'CF-Access-Client-Id': 'cf-id',
        'CF-Access-Client-Secret': 'cf-secret',
      },
    });
    await expect(client.getSkillGateHints('skill:demo', 1)).resolves.toEqual(permissive);
    await expect(client.getAgentGateHints('agent/demo', 3)).resolves.toEqual(permissive);
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/skills/skill%3Ademo/versions/1/gate-hints',
      'https://api.example.test/v1/agents/agent%2Fdemo/versions/3/gate-hints',
    ]);
    for (const call of calls) {
      expect(call.method).toBe('GET');
      expect(call.body).toBeUndefined();
      expect(call.headers.get('authorization')).toBeNull();
      expect(call.headers.get('cf-access-client-id')).toBe('cf-id');
    }
  });
});

describe('runGateHintsCommand', () => {
  it('prints pretty JSON for skill and agent hints with CF headers and no auth', async () => {
    for (const args of [
      { skill: 'skill:demo', version: '1' },
      { agent: 'agent:demo', version: '2' },
    ]) {
      const { calls, fetchFn } = makeFetch(permissive);
      const logs: string[] = [];
      await expect(
        runGateHintsCommand(cfEnv, 'get', args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).resolves.toEqual(permissive);
      expect(logs[0]).toBe(JSON.stringify(permissive, null, 2));
      expect(calls).toHaveLength(1);
      expect(calls[0]?.headers.get('authorization')).toBeNull();
      expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    }
  });

  it('rejects invalid or missing entity/version args without issuing a request', async () => {
    const { calls, fetchFn } = makeFetch();
    const logs: string[] = [];
    for (const args of [
      {},
      { version: '1' },
      { skill: 'skill:demo' },
      { skill: 'skill:demo', agent: 'agent:demo', version: '1' },
      { skill: '', version: '1' },
      { skill: '-bad', version: '1' },
      { skill: 'bad key', version: '1' },
      { skill: 'x'.repeat(201), version: '1' },
      { agent: '', version: '1' },
      { agent: 'bad key', version: '1' },
      { skill: true, version: '1' },
      { skill: ['a', 'b'], version: '1' },
      { skill: 'skill:demo', version: '0' },
      { skill: 'skill:demo', version: '-1' },
      { skill: 'skill:demo', version: '1.5' },
      { skill: 'skill:demo', version: '' },
      { skill: 'skill:demo', version: true },
      { skill: 'skill:demo', version: ['1', '2'] },
    ]) {
      await expect(
        runGateHintsCommand(cfEnv, 'get', args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(GATE_HINTS_USAGE.get);
    }
    expect(calls).toHaveLength(0);
    expect(logs).toHaveLength(0);
  });

  it('propagates API errors without logging', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: { code: 'SKILL_VERSION_NOT_FOUND', message: 'Skill version not found.' },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];
    await expect(
      runGateHintsCommand(
        cfEnv,
        'get',
        { skill: 'skill:missing', version: '1' },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toMatchObject({
      name: 'RegistryOperatorApiError',
      status: 404,
      code: 'SKILL_VERSION_NOT_FOUND',
    });
    expect(logs).toHaveLength(0);
  });
});

describe('runCli gate-hints dispatch', () => {
  it('dispatches gate-hints get with env CF Access headers', async () => {
    const { calls, logs } = await captureCli(
      ['gate-hints', 'get', '--skill', 'skill:demo', '--version', '1'],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
      },
      permissive,
    );
    expect(JSON.parse(String(logs[0]))).toEqual(permissive);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/skills/skill%3Ademo/versions/1/gate-hints',
    );
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });
});
