import { describe, expect, it } from 'vitest';

import {
  HttpRegistryOperatorApiClient,
  RegistryOperatorApiError,
} from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import {
  ARTIFACT_RETENTION_USAGE,
  runArtifactRetentionCommand,
} from '../src/artifact-retention.js';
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

const SHA = 'a'.repeat(64);
const URN = `urn:sg:artifact:sha256:${SHA}`;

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

describe('artifact retention CLI parsing', () => {
  it('accepts artifact retention by sha256 or artifact urn', () => {
    expect(parseArgs(['artifact', 'retention', '--sha256', SHA])).toEqual({
      group: 'artifact',
      action: 'retention',
      args: { sha256: SHA },
    });
    expect(parseArgs(['artifact', 'retention', '--artifact-urn', URN])).toEqual({
      group: 'artifact',
      action: 'retention',
      args: { 'artifact-urn': URN },
    });
  });

  it('rejects missing or unknown artifact actions', () => {
    expect(() => parseArgs(['artifact'])).toThrow(/Usage: registry-operator/);
    expect(() => parseArgs(['artifact', 'bogus'])).toThrow(/Unknown command: artifact bogus/);
  });
});

describe('HttpRegistryOperatorApiClient artifact retention reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('GETs retention with no auth and Cloudflare Access headers', async () => {
    const payload = {
      sha256: SHA,
      present: true,
      object_lock: null,
      immutability_enforced: false,
    };
    const { calls, fetchFn } = makeFetch(payload);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(client.getArtifactRetention(SHA)).resolves.toEqual(payload);
    expect(calls.map((call) => call.url)).toEqual([
      `https://api.example.test/v1/artifacts/${SHA}/retention`,
    ]);
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('accept')).toBe('application/json');
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('surfaces ARTIFACT_NOT_FOUND on a missing artifact', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: { code: 'ARTIFACT_NOT_FOUND', message: 'Artifact not found.' },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(client.getArtifactRetention('b'.repeat(64))).rejects.toBeInstanceOf(
      RegistryOperatorApiError,
    );
    await expect(client.getArtifactRetention('b'.repeat(64))).rejects.toMatchObject({
      name: 'RegistryOperatorApiError',
      status: 404,
      code: 'ARTIFACT_NOT_FOUND',
    });
  });
});

describe('runArtifactRetentionCommand', () => {
  it('prints pretty JSON for retention reads with CF headers, no auth, and no mutation', async () => {
    const payload = {
      sha256: SHA,
      present: true,
      object_lock: {
        mode: 'GOVERNANCE',
        retain_until: '2030-01-01T00:00:00.000Z',
        legal_hold: false,
      },
      immutability_enforced: true,
    };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    const result = await runArtifactRetentionCommand(
      cfEnv,
      'retention',
      { 'artifact-urn': URN, 'unknown-flag': 'ignored' },
      { fetchFn, log: (line) => logs.push(line) },
    );

    expect(result).toEqual(payload);
    expect(JSON.parse(logs[0] ?? '')).toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      `https://api.example.test/v1/artifacts/${SHA}/retention`,
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('surfaces ARTIFACT_NOT_FOUND without logging', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: { code: 'ARTIFACT_NOT_FOUND', message: 'Artifact not found.' },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];

    await expect(
      runArtifactRetentionCommand(
        cfEnv,
        'retention',
        { sha256: 'b'.repeat(64) },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toMatchObject({
      name: 'RegistryOperatorApiError',
      status: 404,
      code: 'ARTIFACT_NOT_FOUND',
    });
    expect(logs).toHaveLength(0);
  });

  const invalidCases: Array<{
    name: string;
    args: Record<string, string | boolean | string[] | undefined>;
    message: RegExp;
  }> = [
    {
      name: 'missing both targets',
      args: {},
      message: /provide exactly one of --sha256 or --artifact-urn/,
    },
    {
      name: 'both targets provided',
      args: { sha256: SHA, 'artifact-urn': URN },
      message: /provide exactly one of --sha256 or --artifact-urn/,
    },
    {
      name: 'invalid sha256',
      args: { sha256: 'not-a-digest' },
      message: /--sha256 must be 64 lowercase hex characters/,
    },
    {
      name: 'uppercase sha256',
      args: { sha256: 'A'.repeat(64) },
      message: /--sha256 must be 64 lowercase hex characters/,
    },
    {
      name: 'empty sha256',
      args: { sha256: '' },
      message: /requires a non-empty value/,
    },
    {
      name: 'missing sha256 value',
      args: { sha256: true },
      message: /requires a non-empty value/,
    },
    {
      name: 'repeated sha256',
      args: { sha256: [SHA, SHA] },
      message: /requires a non-empty value/,
    },
    {
      name: 'invalid artifact urn prefix',
      args: { 'artifact-urn': `urn:sg:other:${SHA}` },
      message: /--artifact-urn must be urn:sg:artifact:sha256:<64 lowercase hex characters>/,
    },
    {
      name: 'invalid artifact urn digest',
      args: { 'artifact-urn': 'urn:sg:artifact:sha256:short' },
      message: /--artifact-urn must be urn:sg:artifact:sha256:<64 lowercase hex characters>/,
    },
    {
      name: 'empty artifact urn',
      args: { 'artifact-urn': '' },
      message: /requires a non-empty value/,
    },
    {
      name: 'missing artifact urn value',
      args: { 'artifact-urn': true },
      message: /requires a non-empty value/,
    },
    {
      name: 'repeated artifact urn',
      args: { 'artifact-urn': [URN, URN] },
      message: /requires a non-empty value/,
    },
  ];

  for (const testCase of invalidCases) {
    it(`rejects ${testCase.name} without issuing a request or logging`, async () => {
      const { calls, fetchFn } = makeFetch();
      const logs: string[] = [];
      await expect(
        runArtifactRetentionCommand(cfEnv, 'retention', testCase.args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(testCase.message);
      expect(calls).toHaveLength(0);
      expect(logs).toHaveLength(0);
    });
  }

  it('exports the accepted usage string', () => {
    expect(ARTIFACT_RETENTION_USAGE).toBe(
      'registry-operator artifact retention (--sha256 <hex> | --artifact-urn <urn>)',
    );
  });
});

describe('runCli artifact retention dispatch', () => {
  it('dispatches artifact retention read-only with env CF Access headers', async () => {
    const payload = {
      sha256: SHA,
      present: true,
      object_lock: null,
      immutability_enforced: false,
    };
    const { calls, logs } = await captureCli(
      ['artifact', 'retention', '--sha256', SHA],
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
      `https://api.example.test/v1/artifacts/${SHA}/retention`,
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });
});
