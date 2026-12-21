import { describe, expect, it } from 'vitest';

import { HttpRegistryOperatorApiClient } from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import { parseArgs, runCli } from '../src/operator.js';
import {
  USAGE_FEEDBACK_USAGE,
  USAGE_SIGNALS_USAGE,
  runUsageFeedbackCommand,
  runUsageSignalsCommand,
} from '../src/usage.js';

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

describe('usage CLI parsing', () => {
  it('accepts usage-signals get and usage-feedback get', () => {
    expect(
      parseArgs(['usage-signals', 'get', '--publication-urn', 'urn:sg:skill-version:skill:demo@v1']),
    ).toEqual({
      group: 'usage-signals',
      action: 'get',
      args: { 'publication-urn': 'urn:sg:skill-version:skill:demo@v1' },
    });
    expect(
      parseArgs(['usage-signals', 'get', '--artifact-sha256', 'a'.repeat(64)]),
    ).toEqual({
      group: 'usage-signals',
      action: 'get',
      args: { 'artifact-sha256': 'a'.repeat(64) },
    });
    expect(
      parseArgs([
        'usage-feedback',
        'get',
        '--publication-urn',
        'urn:sg:skill-version:skill:demo@v1',
        '--window-days',
        '90',
      ]),
    ).toEqual({
      group: 'usage-feedback',
      action: 'get',
      args: {
        'publication-urn': 'urn:sg:skill-version:skill:demo@v1',
        'window-days': '90',
      },
    });
  });

  it('rejects unknown usage actions', () => {
    expect(() => parseArgs(['usage-signals', 'list'])).toThrow(
      /Unknown command: usage-signals list/,
    );
    expect(() => parseArgs(['usage-feedback', 'record'])).toThrow(
      /Unknown command: usage-feedback record/,
    );
  });
});

describe('HttpRegistryOperatorApiClient usage reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('lists usage signals and feedback summaries anonymously with query encoding', async () => {
    const { calls, fetchFn } = makeFetch();
    const payloads = [
      { usage: null },
      { usage: null },
      { report_count: 0 },
      { report_count: 0 },
    ];
    let index = 0;
    const sequencedFetch: typeof fetch = async (input, init) => {
      const response = await fetchFn(input, init);
      return new Response(JSON.stringify(payloads[index++] ?? {}), {
        status: response.status,
        headers: response.headers,
      });
    };
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn: sequencedFetch,
      extraHeaders,
    });
    const urn = 'urn:sg:skill-version:skill:demo@v1';
    const sha = 'a'.repeat(64);

    await expect(client.getUsageSignal({ publicationUrn: urn })).resolves.toEqual({
      usage: null,
    });
    await expect(client.getUsageSignal({ artifactSha256: sha })).resolves.toEqual({
      usage: null,
    });
    await expect(client.getUsageFeedback({ publicationUrn: urn })).resolves.toEqual({
      report_count: 0,
    });
    await expect(
      client.getUsageFeedback({ publicationUrn: urn, windowDays: 90 }),
    ).resolves.toEqual({ report_count: 0 });
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/usage-signals?publication_urn=urn%3Asg%3Askill-version%3Askill%3Ademo%40v1',
      `https://api.example.test/v1/usage-signals?artifact_sha256=${sha}`,
      'https://api.example.test/v1/usage-feedback?publication_urn=urn%3Asg%3Askill-version%3Askill%3Ademo%40v1',
      'https://api.example.test/v1/usage-feedback?publication_urn=urn%3Asg%3Askill-version%3Askill%3Ademo%40v1&window_days=90',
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

describe('runUsageSignalsCommand and runUsageFeedbackCommand', () => {
  it('prints pretty JSON with CF headers and no auth', async () => {
    const urn = 'urn:sg:skill-version:skill:demo@v1';
    for (const [run, action, args, payload] of [
      [
        runUsageSignalsCommand,
        'get',
        { 'publication-urn': urn },
        { usage: null },
      ],
      [
        runUsageSignalsCommand,
        'get',
        { 'artifact-sha256': 'a'.repeat(64) },
        { usage: null },
      ],
      [
        runUsageFeedbackCommand,
        'get',
        { 'publication-urn': urn },
        { report_count: 0 },
      ],
      [
        runUsageFeedbackCommand,
        'get',
        { 'publication-urn': urn, 'window-days': '90' },
        { report_count: 0 },
      ],
    ] as const) {
      const { calls, fetchFn } = makeFetch(payload);
      const logs: string[] = [];
      await expect(
        run(cfEnv, action, args, { fetchFn, log: (line) => logs.push(line) }),
      ).resolves.toEqual(payload);
      expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
      expect(calls).toHaveLength(1);
      expect(calls[0]?.method).toBe('GET');
      expect(calls[0]?.headers.get('authorization')).toBeNull();
      expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    }
  });

  it('rejects invalid usage filters without issuing a request', async () => {
    const { calls, fetchFn } = makeFetch();
    const logs: string[] = [];
    for (const [run, args, usage] of [
      [runUsageSignalsCommand, {}, USAGE_SIGNALS_USAGE.get],
      [
        runUsageSignalsCommand,
        { 'publication-urn': 'urn', 'artifact-sha256': 'a'.repeat(64) },
        USAGE_SIGNALS_USAGE.get,
      ],
      [runUsageSignalsCommand, { 'publication-urn': '' }, USAGE_SIGNALS_USAGE.get],
      [
        runUsageSignalsCommand,
        { 'publication-urn': 'x'.repeat(501) },
        USAGE_SIGNALS_USAGE.get,
      ],
      [runUsageSignalsCommand, { 'publication-urn': true }, USAGE_SIGNALS_USAGE.get],
      [
        runUsageSignalsCommand,
        { 'artifact-sha256': 'short' },
        USAGE_SIGNALS_USAGE.get,
      ],
      [
        runUsageSignalsCommand,
        { 'artifact-sha256': 'g'.repeat(64) },
        USAGE_SIGNALS_USAGE.get,
      ],
      [
        runUsageSignalsCommand,
        { 'artifact-sha256': ['a', 'b'] },
        USAGE_SIGNALS_USAGE.get,
      ],
      [runUsageFeedbackCommand, {}, USAGE_FEEDBACK_USAGE.get],
      [runUsageFeedbackCommand, { 'publication-urn': '' }, USAGE_FEEDBACK_USAGE.get],
      [
        runUsageFeedbackCommand,
        { 'publication-urn': 'x'.repeat(501) },
        USAGE_FEEDBACK_USAGE.get,
      ],
      [
        runUsageFeedbackCommand,
        { 'publication-urn': 'urn', 'window-days': '60' },
        USAGE_FEEDBACK_USAGE.get,
      ],
      [
        runUsageFeedbackCommand,
        { 'publication-urn': 'urn', 'window-days': '' },
        USAGE_FEEDBACK_USAGE.get,
      ],
      [
        runUsageFeedbackCommand,
        { 'publication-urn': 'urn', 'window-days': true },
        USAGE_FEEDBACK_USAGE.get,
      ],
    ] as const) {
      await expect(
        run(cfEnv, 'get', args as Record<string, string | boolean | string[] | undefined>, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(usage);
    }
    expect(calls).toHaveLength(0);
    expect(logs).toHaveLength(0);
  });

  it('propagates API errors without logging', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: {
            code: 'USAGE_FEEDBACK_PUBLICATION_NOT_FOUND',
            message: 'Exact publication version not found.',
          },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];
    await expect(
      runUsageFeedbackCommand(
        cfEnv,
        'get',
        { 'publication-urn': 'urn:missing' },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toMatchObject({
      name: 'RegistryOperatorApiError',
      status: 404,
      code: 'USAGE_FEEDBACK_PUBLICATION_NOT_FOUND',
    });
    expect(logs).toHaveLength(0);
  });
});

describe('runCli usage dispatch', () => {
  it('dispatches usage-signals and usage-feedback get with env CF Access headers', async () => {
    const urn = 'urn:sg:skill-version:skill:demo@v1';
    for (const [argv, url, payload] of [
      [
        ['usage-signals', 'get', '--publication-urn', urn],
        'https://api.example.test/v1/usage-signals?publication_urn=urn%3Asg%3Askill-version%3Askill%3Ademo%40v1',
        { usage: null },
      ],
      [
        ['usage-feedback', 'get', '--publication-urn', urn, '--window-days', '30'],
        'https://api.example.test/v1/usage-feedback?publication_urn=urn%3Asg%3Askill-version%3Askill%3Ademo%40v1&window_days=30',
        { report_count: 0 },
      ],
    ] as const) {
      const { calls, logs } = await captureCli(
        [...argv],
        {
          API_ORIGIN: 'https://api.example.test',
          SIGNET_CF_ACCESS_CLIENT_ID: 'cf-id',
          SIGNET_CF_ACCESS_CLIENT_SECRET: 'cf-secret',
        },
        payload,
      );
      expect(JSON.parse(String(logs[0]))).toEqual(payload);
      expect(calls).toHaveLength(1);
      expect(calls[0]?.url).toBe(url);
      expect(calls[0]?.headers.get('authorization')).toBeNull();
      expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    }
  });
});
