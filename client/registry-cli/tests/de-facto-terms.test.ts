import { describe, expect, it } from 'vitest';

import {
  HttpRegistryOperatorApiClient,
  RegistryOperatorApiError,
} from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import {
  DE_FACTO_TERMS_USAGE,
  runDeFactoTermsCommand,
} from '../src/de-facto-terms.js';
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

describe('de-facto-terms CLI parsing', () => {
  it('accepts list and analysis actions with optional filters', () => {
    expect(parseArgs(['de-facto-terms', 'list'])).toEqual({
      group: 'de-facto-terms',
      action: 'list',
      args: {},
    });
    expect(parseArgs(['de-facto-terms', 'list', '--status', 'promoted'])).toEqual({
      group: 'de-facto-terms',
      action: 'list',
      args: { status: 'promoted' },
    });
    expect(parseArgs(['de-facto-terms', 'analysis'])).toEqual({
      group: 'de-facto-terms',
      action: 'analysis',
      args: {},
    });
    expect(
      parseArgs(['de-facto-terms', 'analysis', '--ontology-version', 'skill-area/v1']),
    ).toEqual({
      group: 'de-facto-terms',
      action: 'analysis',
      args: { 'ontology-version': 'skill-area/v1' },
    });
    expect(
      parseArgs([
        'de-facto-terms',
        'analysis',
        '--origin',
        'runtime_observation',
        '--since',
        '2026-01-01T00:00:00Z',
        '--until',
        '2026-12-31T00:00:00Z',
        '--window-days',
        '30',
      ]),
    ).toEqual({
      group: 'de-facto-terms',
      action: 'analysis',
      args: {
        origin: 'runtime_observation',
        since: '2026-01-01T00:00:00Z',
        until: '2026-12-31T00:00:00Z',
        'window-days': '30',
      },
    });
  });

  it('rejects unknown actions', () => {
    expect(() => parseArgs(['de-facto-terms', 'promote'])).toThrow(
      /Unknown command: de-facto-terms promote/,
    );
  });
});

describe('HttpRegistryOperatorApiClient de facto vocabulary reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('lists terms and analysis anonymously with optional query filters', async () => {
    const { calls, fetchFn } = makeFetch();
    const payloads = [
      { terms: [] },
      { terms: [] },
      { totals: {}, candidates: [], ontology_versions: [] },
      { totals: {}, candidates: [], ontology_versions: [] },
      { totals: {}, candidates: [], ontology_versions: [] },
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

    await expect(client.listDeFactoTerms()).resolves.toEqual({ terms: [] });
    await expect(client.listDeFactoTerms({ status: 'promoted' })).resolves.toEqual({
      terms: [],
    });
    await expect(client.getDeFactoTermsAnalysis()).resolves.toMatchObject({
      candidates: [],
    });
    await expect(
      client.getDeFactoTermsAnalysis({ ontologyVersion: 'skill-area/v1' }),
    ).resolves.toMatchObject({ candidates: [] });
    await expect(
      client.getDeFactoTermsAnalysis({
        origin: 'runtime_observation',
        since: '2026-01-01T00:00:00Z',
        until: '2026-12-31T00:00:00Z',
        windowDays: 30,
      }),
    ).resolves.toMatchObject({ candidates: [] });
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/de-facto-terms',
      'https://api.example.test/v1/de-facto-terms?status=promoted',
      'https://api.example.test/v1/de-facto-terms/analysis',
      'https://api.example.test/v1/de-facto-terms/analysis?ontology_version=skill-area%2Fv1',
      'https://api.example.test/v1/de-facto-terms/analysis?origin=runtime_observation&since=2026-01-01T00%3A00%3A00Z&until=2026-12-31T00%3A00%3A00Z&window_days=30',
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

describe('runDeFactoTermsCommand', () => {
  it('prints pretty JSON for list and analysis with CF headers and no auth', async () => {
    for (const [action, args, payload] of [
      ['list', {}, { terms: [] }],
      ['list', { status: 'candidate' }, { terms: [] }],
      ['analysis', {}, { totals: {}, candidates: [], ontology_versions: [] }],
      [
        'analysis',
        { 'ontology-version': 'skill-area/v1' },
        { totals: {}, candidates: [], ontology_versions: [] },
      ],
      [
        'analysis',
        {
          origin: 'runtime_observation',
          since: '2026-01-01T00:00:00Z',
          until: '2026-12-31T00:00:00Z',
          'window-days': '30',
        },
        { totals: {}, candidates: [], ontology_versions: [] },
      ],
    ] as const) {
      const { calls, fetchFn } = makeFetch(payload);
      const logs: string[] = [];
      await expect(
        runDeFactoTermsCommand(cfEnv, action, args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).resolves.toEqual(payload);
      expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
      expect(calls).toHaveLength(1);
      expect(calls[0]?.method).toBe('GET');
      expect(calls[0]?.headers.get('authorization')).toBeNull();
      expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    }
  });

  it('rejects invalid filters without issuing a request', async () => {
    const { calls, fetchFn } = makeFetch();
    const logs: string[] = [];
    for (const [action, args, usage] of [
      ['list', { status: '' }, DE_FACTO_TERMS_USAGE.list],
      ['list', { status: 'bogus' }, DE_FACTO_TERMS_USAGE.list],
      ['list', { status: true }, DE_FACTO_TERMS_USAGE.list],
      ['list', { status: ['candidate', 'promoted'] }, DE_FACTO_TERMS_USAGE.list],
      ['analysis', { 'ontology-version': '' }, DE_FACTO_TERMS_USAGE.analysis],
      [
        'analysis',
        { 'ontology-version': 'x'.repeat(201) },
        DE_FACTO_TERMS_USAGE.analysis,
      ],
      ['analysis', { 'ontology-version': true }, DE_FACTO_TERMS_USAGE.analysis],
      [
        'analysis',
        { 'ontology-version': ['a', 'b'] },
        DE_FACTO_TERMS_USAGE.analysis,
      ],
      ['analysis', { origin: '' }, DE_FACTO_TERMS_USAGE.analysis],
      ['analysis', { origin: 'bogus' }, DE_FACTO_TERMS_USAGE.analysis],
      ['analysis', { origin: true }, DE_FACTO_TERMS_USAGE.analysis],
      ['analysis', { since: '' }, DE_FACTO_TERMS_USAGE.analysis],
      ['analysis', { since: 'not-a-date' }, DE_FACTO_TERMS_USAGE.analysis],
      ['analysis', { since: 'x'.repeat(101) }, DE_FACTO_TERMS_USAGE.analysis],
      ['analysis', { until: 'not-a-date' }, DE_FACTO_TERMS_USAGE.analysis],
      [
        'analysis',
        { since: '2026-12-31T00:00:00Z', until: '2026-01-01T00:00:00Z' },
        DE_FACTO_TERMS_USAGE.analysis,
      ],
      ['analysis', { 'window-days': '0' }, DE_FACTO_TERMS_USAGE.analysis],
      ['analysis', { 'window-days': '366' }, DE_FACTO_TERMS_USAGE.analysis],
      ['analysis', { 'window-days': 'abc' }, DE_FACTO_TERMS_USAGE.analysis],
      ['analysis', { 'window-days': '30.5' }, DE_FACTO_TERMS_USAGE.analysis],
      ['analysis', { 'window-days': true }, DE_FACTO_TERMS_USAGE.analysis],
      [
        'analysis',
        { 'window-days': ['30'] },
        DE_FACTO_TERMS_USAGE.analysis,
      ],
    ] as const) {
      await expect(
        runDeFactoTermsCommand(cfEnv, action, args, {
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
          error: { code: 'VALIDATION_ERROR', message: 'Invalid status filter.' },
        }),
        { status: 400, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];
    await expect(
      runDeFactoTermsCommand(
        cfEnv,
        'list',
        { status: 'promoted' },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toBeInstanceOf(RegistryOperatorApiError);
    expect(logs).toHaveLength(0);
  });
});

describe('runCli de-facto-terms dispatch', () => {
  it('dispatches list and analysis with env CF Access headers', async () => {
    for (const [argv, url, payload] of [
      [
        ['de-facto-terms', 'list', '--status', 'promoted'],
        'https://api.example.test/v1/de-facto-terms?status=promoted',
        { terms: [] },
      ],
      [
        ['de-facto-terms', 'analysis', '--ontology-version', 'skill-area/v1'],
        'https://api.example.test/v1/de-facto-terms/analysis?ontology_version=skill-area%2Fv1',
        { totals: {}, candidates: [], ontology_versions: [] },
      ],
      [
        [
          'de-facto-terms',
          'analysis',
          '--origin',
          'runtime_observation',
          '--window-days',
          '30',
        ],
        'https://api.example.test/v1/de-facto-terms/analysis?origin=runtime_observation&window_days=30',
        { totals: {}, candidates: [], ontology_versions: [] },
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
