import { describe, expect, it } from 'vitest';

import {
  HttpRegistryOperatorApiClient,
  RegistryOperatorApiError,
} from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import { parseArgs, runCli } from '../src/operator.js';
import {
  WEBHOOKS_USAGE,
  runWebhooksCommand,
  type WebhooksAction,
} from '../src/webhooks.js';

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

describe('webhook CLI parsing', () => {
  it('accepts webhook list, get, and deliveries actions', () => {
    expect(parseArgs(['webhooks', 'list', '--api-token', 'tok-1'])).toEqual({
      group: 'webhooks',
      action: 'list',
      args: { 'api-token': 'tok-1' },
    });
    expect(
      parseArgs([
        'webhooks',
        'get',
        '--subscription-id',
        'revocations',
        '--api-token',
        'tok-1',
      ]),
    ).toEqual({
      group: 'webhooks',
      action: 'get',
      args: { 'subscription-id': 'revocations', 'api-token': 'tok-1' },
    });
    expect(
      parseArgs([
        'webhooks',
        'deliveries',
        '--subscription-id',
        'revocations',
        '--limit',
        '10',
        '--offset',
        '2',
        '--api-token',
        'tok-1',
      ]),
    ).toEqual({
      group: 'webhooks',
      action: 'deliveries',
      args: {
        'subscription-id': 'revocations',
        limit: '10',
        offset: '2',
        'api-token': 'tok-1',
      },
    });
  });

  it('rejects unsupported webhook actions', () => {
    for (const argv of [
      ['webhooks'],
      ['webhooks', 'create'],
      ['webhooks', 'drain'],
      ['webhooks', 'replay'],
    ]) {
      expect(() => parseArgs(argv), JSON.stringify(argv)).toThrow(
        /Unknown command: webhooks|Usage: registry-operator/,
      );
    }
  });
});

describe('HttpRegistryOperatorApiClient webhook reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('GETs subscriptions and deliveries with bearer auth, CF headers, and encoded paths', async () => {
    const payload = { subscriptions: [], deliveries: [] };
    const { calls, fetchFn } = makeFetch(payload);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await client.listWebhookSubscriptions(undefined, 'tok-1');
    await client.listWebhookSubscriptions({ limit: 10, offset: 2 }, 'tok-1');
    await client.getWebhookSubscription('team/revocations', 'tok-1');
    await client.listWebhookDeliveries('team/revocations', undefined, 'tok-1');
    await client.listWebhookDeliveries('team/revocations', { limit: 5, offset: 0 }, 'tok-1');

    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/webhook-subscriptions',
      'https://api.example.test/v1/webhook-subscriptions?limit=10&offset=2',
      'https://api.example.test/v1/webhook-subscriptions/team%2Frevocations',
      'https://api.example.test/v1/webhook-subscriptions/team%2Frevocations/deliveries',
      'https://api.example.test/v1/webhook-subscriptions/team%2Frevocations/deliveries?limit=5&offset=0',
    ]);
    for (const call of calls) {
      expect(call.method).toBe('GET');
      expect(call.body).toBeUndefined();
      expect(call.headers.get('accept')).toBe('application/json');
      expect(call.headers.get('authorization')).toBe('Bearer tok-1');
      expect(call.headers.get('cf-access-client-id')).toBe('cf-id');
      expect(call.headers.get('cf-access-client-secret')).toBe('cf-secret');
    }
  });

  it('surfaces missing subscription errors', async () => {
    for (const [code, message, call] of [
      ['WEBHOOK_SUBSCRIPTION_NOT_FOUND', 'Webhook subscription not found.', 'subscription'],
      ['WEBHOOK_SUBSCRIPTION_NOT_FOUND', 'Webhook subscription not found.', 'deliveries'],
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
        call === 'subscription'
          ? client.getWebhookSubscription('missing', 'tok-1')
          : client.listWebhookDeliveries('missing', undefined, 'tok-1');
      await expect(promise).rejects.toBeInstanceOf(RegistryOperatorApiError);
      await expect(promise).rejects.toMatchObject({ status: 404, code });
    }
  });
});

describe('runWebhooksCommand', () => {
  const cases: Array<{
    action: WebhooksAction;
    args: Record<string, string>;
    url: string;
    payload: Record<string, unknown>;
  }> = [
    {
      action: 'list',
      args: { 'api-token': 'tok-1' },
      url: 'https://api.example.test/v1/webhook-subscriptions',
      payload: { subscriptions: [] },
    },
    {
      action: 'list',
      args: { 'api-token': 'tok-1', limit: '10', offset: '3' },
      url: 'https://api.example.test/v1/webhook-subscriptions?limit=10&offset=3',
      payload: { subscriptions: [] },
    },
    {
      action: 'get',
      args: { 'subscription-id': 'revocations', 'api-token': 'tok-1' },
      url: 'https://api.example.test/v1/webhook-subscriptions/revocations',
      payload: { subscription_id: 'revocations' },
    },
    {
      action: 'deliveries',
      args: { 'subscription-id': 'revocations', 'api-token': 'tok-1' },
      url: 'https://api.example.test/v1/webhook-subscriptions/revocations/deliveries',
      payload: { deliveries: [] },
    },
    {
      action: 'deliveries',
      args: {
        'subscription-id': 'revocations',
        'api-token': 'tok-1',
        limit: '25',
        offset: '5',
      },
      url: 'https://api.example.test/v1/webhook-subscriptions/revocations/deliveries?limit=25&offset=5',
      payload: { deliveries: [] },
    },
  ];

  for (const testCase of cases) {
    it(`prints pretty JSON for webhooks ${testCase.action} with bearer auth and CF headers`, async () => {
      const { calls, fetchFn } = makeFetch(testCase.payload);
      const logs: string[] = [];
      const result = await runWebhooksCommand(cfEnv, testCase.action, testCase.args, {
        fetchFn,
        log: (line) => logs.push(line),
      });
      expect(result).toEqual(testCase.payload);
      expect(JSON.parse(logs[0] ?? '')).toEqual(testCase.payload);
      expect(logs[0]).toBe(JSON.stringify(testCase.payload, null, 2));
      expect(calls).toHaveLength(1);
      expect(calls[0]?.url).toBe(testCase.url);
      expect(calls[0]?.method).toBe('GET');
      expect(calls[0]?.body).toBeUndefined();
      expect(calls[0]?.headers.get('authorization')).toBe('Bearer tok-1');
      expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
      expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    });
  }

  it('propagates missing subscription errors without logging', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: {
            code: 'WEBHOOK_SUBSCRIPTION_NOT_FOUND',
            message: 'Webhook subscription not found.',
          },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];
    await expect(
      runWebhooksCommand(
        cfEnv,
        'get',
        { 'subscription-id': 'missing', 'api-token': 'tok-1' },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toMatchObject({ status: 404, code: 'WEBHOOK_SUBSCRIPTION_NOT_FOUND' });
    expect(logs).toHaveLength(0);
  });

  const invalidCases: Array<{
    action: WebhooksAction;
    name: string;
    args: Record<string, string | boolean | string[] | undefined>;
    message: RegExp;
  }> = [
    {
      action: 'list',
      name: 'missing token',
      args: {},
      message: /missing required --api-token/,
    },
    {
      action: 'list',
      name: 'empty token',
      args: { 'api-token': '' },
      message: /--api-token requires a non-empty value/,
    },
    {
      action: 'list',
      name: 'repeated token',
      args: { 'api-token': ['a', 'b'] },
      message: /--api-token requires a non-empty value/,
    },
    {
      action: 'list',
      name: 'zero limit',
      args: { 'api-token': 'tok-1', limit: '0' },
      message: /--limit must be between 1 and 200/,
    },
    {
      action: 'list',
      name: 'limit too high',
      args: { 'api-token': 'tok-1', limit: '201' },
      message: /--limit must be between 1 and 200/,
    },
    {
      action: 'list',
      name: 'fractional limit',
      args: { 'api-token': 'tok-1', limit: '1.5' },
      message: /--limit must be an integer/,
    },
    {
      action: 'list',
      name: 'unsafe limit',
      args: { 'api-token': 'tok-1', limit: '99999999999999999999' },
      message: /--limit must be a safe integer/,
    },
    {
      action: 'list',
      name: 'negative offset',
      args: { 'api-token': 'tok-1', offset: '-1' },
      message: /--offset must be >= 0/,
    },
    {
      action: 'list',
      name: 'boolean offset',
      args: { 'api-token': 'tok-1', offset: true },
      message: /--offset requires a non-empty value/,
    },
    {
      action: 'get',
      name: 'missing subscription id',
      args: { 'api-token': 'tok-1' },
      message: /missing required --subscription-id/,
    },
    {
      action: 'get',
      name: 'empty subscription id',
      args: { 'subscription-id': '', 'api-token': 'tok-1' },
      message: /--subscription-id requires a non-empty value/,
    },
    {
      action: 'get',
      name: 'overlong subscription id',
      args: { 'subscription-id': 'x'.repeat(65), 'api-token': 'tok-1' },
      message: /--subscription-id must be 1-64 characters/,
    },
    {
      action: 'get',
      name: 'repeated subscription id',
      args: { 'subscription-id': ['a', 'b'], 'api-token': 'tok-1' },
      message: /--subscription-id requires a non-empty value/,
    },
    {
      action: 'get',
      name: 'boolean subscription id',
      args: { 'subscription-id': true, 'api-token': 'tok-1' },
      message: /--subscription-id requires a non-empty value/,
    },
    {
      action: 'deliveries',
      name: 'missing subscription id',
      args: { 'api-token': 'tok-1' },
      message: /missing required --subscription-id/,
    },
    {
      action: 'deliveries',
      name: 'zero limit',
      args: { 'subscription-id': 'revocations', 'api-token': 'tok-1', limit: '0' },
      message: /--limit must be between 1 and 200/,
    },
  ];

  for (const testCase of invalidCases) {
    it(`rejects ${testCase.name} without issuing a request or logging`, async () => {
      const { calls, fetchFn } = makeFetch();
      const logs: string[] = [];
      await expect(
        runWebhooksCommand(cfEnv, testCase.action, testCase.args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(testCase.message);
      expect(calls).toHaveLength(0);
      expect(logs).toHaveLength(0);
    });
  }

  it('accepts boundary pagination values', async () => {
    for (const [action, args, url] of [
      [
        'list',
        { 'api-token': 'tok-1', limit: '1', offset: '0' },
        'https://api.example.test/v1/webhook-subscriptions?limit=1&offset=0',
      ],
      [
        'deliveries',
        { 'subscription-id': 'revocations', 'api-token': 'tok-1', limit: '200' },
        'https://api.example.test/v1/webhook-subscriptions/revocations/deliveries?limit=200',
      ],
    ] as const) {
      const { calls, fetchFn } = makeFetch();
      await runWebhooksCommand(cfEnv, action, args, { fetchFn, log: () => {} });
      expect(calls[0]?.url).toBe(url);
    }
  });

  it('exports usage strings for every action', () => {
    expect(WEBHOOKS_USAGE.list).toContain('--api-token <token>');
    expect(WEBHOOKS_USAGE.get).toContain('--subscription-id <id>');
    expect(WEBHOOKS_USAGE.deliveries).toContain('[--limit 1..200] [--offset >=0]');
  });
});

describe('runCli webhook dispatch', () => {
  it('dispatches webhooks list with token and env CF Access headers', async () => {
    const payload = { subscriptions: [] };
    const { calls, logs } = await captureCli(
      ['webhooks', 'list', '--limit', '10', '--api-token', 'tok-1'],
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
      'https://api.example.test/v1/webhook-subscriptions?limit=10',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.headers.get('authorization')).toBe('Bearer tok-1');
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
  });

  it('propagates local webhook validation failures through runCli without a request', async () => {
    await expect(
      captureCli(['webhooks', 'deliveries', '--subscription-id', 'revocations'], {}),
    ).rejects.toThrow(/missing required --api-token/);
  });
});
