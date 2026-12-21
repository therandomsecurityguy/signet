import { describe, expect, it } from 'vitest';

import {
  HttpRegistryOperatorApiClient,
  RegistryOperatorApiError,
} from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import { parseArgs, runCli } from '../src/operator.js';
import { VERSION_USAGE, runVersionCommand } from '../src/versions.js';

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

describe('version CLI parsing', () => {
  it('accepts skill and agent version actions', () => {
    expect(parseArgs(['skill-versions', 'list', '--skill-key', 'skill:demo'])).toEqual({
      group: 'skill-versions',
      action: 'list',
      args: { 'skill-key': 'skill:demo' },
    });
    expect(
      parseArgs(['skill-versions', 'get', '--skill-key', 'skill:demo', '--version', '2']),
    ).toEqual({
      group: 'skill-versions',
      action: 'get',
      args: { 'skill-key': 'skill:demo', version: '2' },
    });
    expect(parseArgs(['skill-versions', 'active', '--skill-key', 'skill:demo'])).toEqual({
      group: 'skill-versions',
      action: 'active',
      args: { 'skill-key': 'skill:demo' },
    });
    expect(parseArgs(['agent-versions', 'list', '--agent-key', 'agent:demo'])).toEqual({
      group: 'agent-versions',
      action: 'list',
      args: { 'agent-key': 'agent:demo' },
    });
    expect(parseArgs(['agent-versions', 'active', '--agent-key', 'agent:demo'])).toEqual({
      group: 'agent-versions',
      action: 'active',
      args: { 'agent-key': 'agent:demo' },
    });
  });

  it('rejects missing or unsupported version actions', () => {
    expect(() => parseArgs(['skill-versions'])).toThrow(/Usage: registry-operator/);
    expect(() => parseArgs(['agent-versions'])).toThrow(/Usage: registry-operator/);
    expect(() => parseArgs(['skill-versions', 'bogus'])).toThrow(
      /Unknown command: skill-versions bogus/,
    );
    expect(() => parseArgs(['agent-versions', 'get'])).toThrow(
      /Unknown command: agent-versions get/,
    );
  });
});

describe('HttpRegistryOperatorApiClient version reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('GETs skill and agent version reads anonymously with encoded path segments', async () => {
    const payload = { versions: [] };
    const { calls, fetchFn } = makeFetch(payload);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await client.listSkillVersions('skill:demo');
    await client.getSkillVersion('skill:demo', 2);
    await client.getActiveSkillVersion('skill:demo');
    await client.getAgentVersions('agent:demo');
    await client.getActiveAgentVersion('agent:demo');
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/skills/skill%3Ademo/versions',
      'https://api.example.test/v1/skills/skill%3Ademo/versions/2',
      'https://api.example.test/v1/skills/skill%3Ademo/active',
      'https://api.example.test/v1/agents/agent%3Ademo/versions',
      'https://api.example.test/v1/agents/agent%3Ademo/active',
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

  it('surfaces version not-found errors', async () => {
    for (const [code, message, call] of [
      ['SKILL_VERSION_NOT_FOUND', 'Skill version not found.', 'skill-version'],
      ['SKILL_ACTIVE_VERSION_NOT_FOUND', 'Active skill version not found.', 'skill-active'],
      ['AGENT_ACTIVE_VERSION_NOT_FOUND', 'Active agent version not found.', 'agent-active'],
    ] as const) {
      const fetchFn: typeof fetch = async () =>
        new Response(JSON.stringify({ error: { code, message } }), {
          status: 404,
          headers: { 'content-type': 'application/json' },
        });
      const client = new HttpRegistryOperatorApiClient({
        apiOrigin: 'https://api.example.test',
        fetchFn,
        extraHeaders,
      });
      const promise =
        call === 'skill-version'
          ? client.getSkillVersion('skill:missing', 1)
          : call === 'skill-active'
            ? client.getActiveSkillVersion('skill:missing')
            : client.getActiveAgentVersion('agent:missing');
      await expect(promise).rejects.toBeInstanceOf(RegistryOperatorApiError);
      await expect(
        call === 'skill-version'
          ? client.getSkillVersion('skill:missing', 1)
          : call === 'skill-active'
            ? client.getActiveSkillVersion('skill:missing')
            : client.getActiveAgentVersion('agent:missing'),
      ).rejects.toMatchObject({
        name: 'RegistryOperatorApiError',
        status: 404,
        code,
      });
    }
  });
});

describe('runVersionCommand', () => {
  const cases: Array<{
    kind: 'skill' | 'agent';
    action: 'list' | 'get' | 'active';
    args: Record<string, string>;
    url: string;
    payload: Record<string, unknown>;
  }> = [
    {
      kind: 'skill',
      action: 'list',
      args: { 'skill-key': 'skill:demo' },
      url: 'https://api.example.test/v1/skills/skill%3Ademo/versions',
      payload: { versions: [] },
    },
    {
      kind: 'skill',
      action: 'get',
      args: { 'skill-key': 'skill:demo', version: '2' },
      url: 'https://api.example.test/v1/skills/skill%3Ademo/versions/2',
      payload: { skill_version: { urn: 'urn:sg:skill-version:skill:demo@v2', properties: {} } },
    },
    {
      kind: 'skill',
      action: 'active',
      args: { 'skill-key': 'skill:demo' },
      url: 'https://api.example.test/v1/skills/skill%3Ademo/active',
      payload: { skill_version: { urn: 'urn:sg:skill-version:skill:demo@v2', properties: {} } },
    },
    {
      kind: 'agent',
      action: 'list',
      args: { 'agent-key': 'agent:demo' },
      url: 'https://api.example.test/v1/agents/agent%3Ademo/versions',
      payload: { versions: [] },
    },
    {
      kind: 'agent',
      action: 'active',
      args: { 'agent-key': 'agent:demo' },
      url: 'https://api.example.test/v1/agents/agent%3Ademo/active',
      payload: { agent_version: { urn: 'urn:sg:agent-version:agent:demo@v1', properties: {} } },
    },
  ];

  for (const testCase of cases) {
    it(`prints pretty JSON for ${testCase.kind} ${testCase.action} with CF headers and no auth`, async () => {
      const { calls, fetchFn } = makeFetch(testCase.payload);
      const logs: string[] = [];
      const result = await runVersionCommand(
        cfEnv,
        testCase.kind,
        testCase.action,
        { ...testCase.args, 'unknown-flag': 'ignored' },
        { fetchFn, log: (line) => logs.push(line) },
      );
      expect(result).toEqual(testCase.payload);
      expect(JSON.parse(logs[0] ?? '')).toEqual(testCase.payload);
      expect(logs[0]).toBe(JSON.stringify(testCase.payload, null, 2));
      expect(calls).toHaveLength(1);
      expect(calls[0]?.url).toBe(testCase.url);
      expect(calls[0]?.method).toBe('GET');
      expect(calls[0]?.body).toBeUndefined();
      expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
      expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
      expect(calls[0]?.headers.get('authorization')).toBeNull();
    });
  }

  it('propagates missing version errors without logging', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: { code: 'SKILL_ACTIVE_VERSION_NOT_FOUND', message: 'Active skill version not found.' },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];
    await expect(
      runVersionCommand(cfEnv, 'skill', 'active', { 'skill-key': 'skill:missing' }, {
        fetchFn,
        log: (line) => logs.push(line),
      }),
    ).rejects.toMatchObject({ status: 404, code: 'SKILL_ACTIVE_VERSION_NOT_FOUND' });
    expect(logs).toHaveLength(0);
  });

  const invalidCases: Array<{
    kind: 'skill' | 'agent';
    action: 'list' | 'get' | 'active';
    name: string;
    args: Record<string, string | boolean | string[] | undefined>;
    message: RegExp;
  }> = [
    {
      kind: 'skill',
      action: 'list',
      name: 'missing skill key',
      args: {},
      message: /missing required --skill-key/,
    },
    {
      kind: 'skill',
      action: 'list',
      name: 'invalid skill key',
      args: { 'skill-key': 'bad key' },
      message: /--skill-key may only contain letters, digits/,
    },
    {
      kind: 'skill',
      action: 'list',
      name: 'overlong skill key',
      args: { 'skill-key': 'x'.repeat(201) },
      message: /--skill-key must be 1-200 characters/,
    },
    {
      kind: 'skill',
      action: 'list',
      name: 'empty skill key',
      args: { 'skill-key': '' },
      message: /requires a non-empty value/,
    },
    {
      kind: 'skill',
      action: 'list',
      name: 'repeated skill key',
      args: { 'skill-key': ['a', 'b'] },
      message: /requires a non-empty value/,
    },
    {
      kind: 'skill',
      action: 'get',
      name: 'missing skill version',
      args: { 'skill-key': 'skill:demo' },
      message: /missing required --version/,
    },
    {
      kind: 'skill',
      action: 'get',
      name: 'zero skill version',
      args: { 'skill-key': 'skill:demo', version: '0' },
      message: /--version must be >= 1/,
    },
    {
      kind: 'skill',
      action: 'get',
      name: 'negative skill version',
      args: { 'skill-key': 'skill:demo', version: '-1' },
      message: /--version must be >= 1/,
    },
    {
      kind: 'skill',
      action: 'get',
      name: 'non-integer skill version',
      args: { 'skill-key': 'skill:demo', version: '1.5' },
      message: /--version must be an integer/,
    },
    {
      kind: 'skill',
      action: 'get',
      name: 'unsafe skill version',
      args: { 'skill-key': 'skill:demo', version: '99999999999999999999' },
      message: /--version must be a safe integer/,
    },
    {
      kind: 'skill',
      action: 'get',
      name: 'empty skill version',
      args: { 'skill-key': 'skill:demo', version: '' },
      message: /requires a non-empty value/,
    },
    {
      kind: 'skill',
      action: 'get',
      name: 'missing skill version value',
      args: { 'skill-key': 'skill:demo', version: true },
      message: /requires a non-empty value/,
    },
    {
      kind: 'agent',
      action: 'list',
      name: 'missing agent key',
      args: {},
      message: /missing required --agent-key/,
    },
    {
      kind: 'agent',
      action: 'active',
      name: 'invalid agent key',
      args: { 'agent-key': 'bad key' },
      message: /--agent-key may only contain letters, digits/,
    },
    {
      kind: 'agent',
      action: 'active',
      name: 'overlong agent key',
      args: { 'agent-key': 'x'.repeat(201) },
      message: /--agent-key must be 1-200 characters/,
    },
    {
      kind: 'agent',
      action: 'active',
      name: 'empty agent key',
      args: { 'agent-key': '' },
      message: /requires a non-empty value/,
    },
  ];

  for (const testCase of invalidCases) {
    it(`rejects ${testCase.kind} ${testCase.name} without issuing a request or logging`, async () => {
      const { calls, fetchFn } = makeFetch();
      const logs: string[] = [];
      await expect(
        runVersionCommand(cfEnv, testCase.kind, testCase.action, testCase.args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(testCase.message);
      expect(calls).toHaveLength(0);
      expect(logs).toHaveLength(0);
    });
  }

  it('rejects unsupported direct actions', async () => {
    const { calls, fetchFn } = makeFetch();
    await expect(
      runVersionCommand(cfEnv, 'agent', 'get', { 'agent-key': 'agent:demo' }, { fetchFn }),
    ).rejects.toThrow(/Unknown command: agent-versions get/);
    await expect(
      runVersionCommand(cfEnv, 'skill', 'bogus' as 'list', { 'skill-key': 'skill:demo' }, { fetchFn }),
    ).rejects.toThrow(/Unknown command: skill-versions bogus/);
    expect(calls).toHaveLength(0);
  });

  it('exports usage strings for every action', () => {
    expect(VERSION_USAGE.skill.list).toBe(
      'registry-operator skill-versions list --skill-key <key>',
    );
    expect(VERSION_USAGE.skill.get).toBe(
      'registry-operator skill-versions get --skill-key <key> --version <n>',
    );
    expect(VERSION_USAGE.skill.active).toBe(
      'registry-operator skill-versions active --skill-key <key>',
    );
    expect(VERSION_USAGE.agent.list).toBe(
      'registry-operator agent-versions list --agent-key <key>',
    );
    expect(VERSION_USAGE.agent.active).toBe(
      'registry-operator agent-versions active --agent-key <key>',
    );
  });
});

describe('runCli version dispatch', () => {
  it('dispatches skill-versions get read-only with env CF Access headers', async () => {
    const payload = { skill_version: { urn: 'urn:sg:skill-version:skill:demo@v2', properties: {} } };
    const { calls, logs } = await captureCli(
      ['skill-versions', 'get', '--skill-key', 'skill:demo', '--version', '2'],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
      },
      payload,
    );
    expect(JSON.parse(String(logs[0]))).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/skills/skill%3Ademo/versions/2');
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });

  it('propagates local validation failures through runCli without a request', async () => {
    await expect(
      captureCli(['skill-versions', 'get', '--skill-key', 'skill:demo'], {}),
    ).rejects.toThrow(/missing required --version/);
  });

  it('dispatches agent-versions active read-only with env CF Access headers', async () => {
    const payload = { agent_version: { urn: 'urn:sg:agent-version:agent:demo@v1', properties: {} } };
    const { calls, logs } = await captureCli(
      ['agent-versions', 'active', '--agent-key', 'agent:demo'],
      {
        API_ORIGIN: 'https://api.example.test',
        SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
        SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
      },
      payload,
    );
    expect(JSON.parse(String(logs[0]))).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/agents/agent%3Ademo/active');
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });
});
