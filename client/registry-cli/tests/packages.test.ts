import { describe, expect, it } from 'vitest';

import {
  HttpRegistryOperatorApiClient,
  RegistryOperatorApiError,
} from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import { parseArgs, runCli } from '../src/operator.js';
import {
  ONTOLOGY_PACKAGES_USAGE,
  POLICY_PACKAGES_USAGE,
  runOntologyPackagesCommand,
  runPolicyPackagesCommand,
} from '../src/packages.js';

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

describe('package CLI parsing', () => {
  it('accepts policy-packages and ontology-packages list/get', () => {
    expect(parseArgs(['policy-packages', 'list'])).toEqual({
      group: 'policy-packages',
      action: 'list',
      args: {},
    });
    expect(
      parseArgs(['policy-packages', 'get', '--policy-version', 'policy/v1']),
    ).toEqual({
      group: 'policy-packages',
      action: 'get',
      args: { 'policy-version': 'policy/v1' },
    });
    expect(
      parseArgs([
        'policy-packages',
        'simulate',
        '--policy-version',
        'policy/v1',
        '--publication-urn',
        'urn:one',
        '--publication-urn',
        'urn:two',
        '--api-token',
        'tok-1',
      ]),
    ).toEqual({
      group: 'policy-packages',
      action: 'simulate',
      args: {
        'policy-version': 'policy/v1',
        'publication-urn': ['urn:one', 'urn:two'],
        'api-token': 'tok-1',
      },
    });
    expect(parseArgs(['ontology-packages', 'list'])).toEqual({
      group: 'ontology-packages',
      action: 'list',
      args: {},
    });
    expect(
      parseArgs(['ontology-packages', 'get', '--ontology-version', 'skill-area/v1']),
    ).toEqual({
      group: 'ontology-packages',
      action: 'get',
      args: { 'ontology-version': 'skill-area/v1' },
    });
  });

  it('rejects unknown package actions', () => {
    expect(() => parseArgs(['policy-packages', 'delete'])).toThrow(
      /Unknown command: policy-packages delete/,
    );
    expect(() => parseArgs(['ontology-packages', 'bogus'])).toThrow(
      /Unknown command: ontology-packages bogus/,
    );
  });
});

describe('HttpRegistryOperatorApiClient package reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('lists and gets packages anonymously with encoded version paths', async () => {
    const policyPayload = { policy_packages: [] };
    const policyDetail = { policy_version: 'policy/v1', gates: null };
    const ontologyPayload = { ontology_packages: [] };
    const ontologyDetail = {
      ontology_version: 'skill-area/v1',
      superseded_by_ontology_versions: [],
    };
    const { calls, fetchFn } = makeFetch();
    const payloads = [policyPayload, policyDetail, ontologyPayload, ontologyDetail];
    let index = 0;
    const sequencedFetch: typeof fetch = async (input, init) => {
      const response = await fetchFn(input, init);
      const payload = payloads[index++] ?? {};
      return new Response(JSON.stringify(payload), {
        status: response.status,
        headers: response.headers,
      });
    };
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn: sequencedFetch,
      extraHeaders,
    });

    await expect(client.listPolicyPackages()).resolves.toEqual(policyPayload);
    await expect(client.getPolicyPackage('policy/v1')).resolves.toEqual(policyDetail);
    await expect(client.listOntologyPackages()).resolves.toEqual(ontologyPayload);
    await expect(client.getOntologyPackage('skill-area/v1')).resolves.toEqual(
      ontologyDetail,
    );
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/policy-packages',
      'https://api.example.test/v1/policy-packages/policy%2Fv1',
      'https://api.example.test/v1/ontology-packages',
      'https://api.example.test/v1/ontology-packages/skill-area%2Fv1',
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

  it('POSTs policy simulation with encoded version path, bearer token, and JSON body', async () => {
    const payload = { policy_version: 'policy/v1', conforms: true, targets: [] };
    const { calls, fetchFn } = makeFetch(payload);
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await expect(
      client.simulatePolicyPackage('policy/v1', ['urn:one', 'urn:two'], 'tok-1'),
    ).resolves.toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/policy-packages/policy%2Fv1/simulate',
    );
    expect(calls[0]?.method).toBe('POST');
    expect(calls[0]?.headers.get('accept')).toBe('application/json');
    expect(calls[0]?.headers.get('content-type')).toBe('application/json');
    expect(calls[0]?.headers.get('authorization')).toBe('Bearer tok-1');
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.body).toBe(JSON.stringify({ publication_urns: ['urn:one', 'urn:two'] }));
  });
});

describe('runPolicyPackagesCommand and runOntologyPackagesCommand', () => {
  it('prints pretty JSON for list and detail with CF headers and no auth', async () => {
    const policyList = { policy_packages: [] };
    const policyDetail = { policy_version: 'policy/v1' };
    const ontologyList = { ontology_packages: [] };
    const ontologyDetail = { ontology_version: 'skill-area/v1' };

    for (const [run, action, args, payload] of [
      [runPolicyPackagesCommand, 'list', {}, policyList],
      [runPolicyPackagesCommand, 'get', { 'policy-version': 'policy/v1' }, policyDetail],
      [runOntologyPackagesCommand, 'list', {}, ontologyList],
      [
        runOntologyPackagesCommand,
        'get',
        { 'ontology-version': 'skill-area/v1' },
        ontologyDetail,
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

  it('rejects invalid or missing version args without issuing a request', async () => {
    const { calls, fetchFn } = makeFetch();
    const logs: string[] = [];
    for (const [run, args, usage] of [
      [runPolicyPackagesCommand, {}, POLICY_PACKAGES_USAGE.get],
      [runPolicyPackagesCommand, { 'policy-version': '' }, POLICY_PACKAGES_USAGE.get],
      [runPolicyPackagesCommand, { 'policy-version': true }, POLICY_PACKAGES_USAGE.get],
      [runPolicyPackagesCommand, { 'policy-version': ['a', 'b'] }, POLICY_PACKAGES_USAGE.get],
      [
        runPolicyPackagesCommand,
        { 'policy-version': 'x'.repeat(201) },
        POLICY_PACKAGES_USAGE.get,
      ],
      [runOntologyPackagesCommand, {}, ONTOLOGY_PACKAGES_USAGE.get],
      [
        runOntologyPackagesCommand,
        { 'ontology-version': '' },
        ONTOLOGY_PACKAGES_USAGE.get,
      ],
      [
        runOntologyPackagesCommand,
        { 'ontology-version': true },
        ONTOLOGY_PACKAGES_USAGE.get,
      ],
      [
        runOntologyPackagesCommand,
        { 'ontology-version': ['a', 'b'] },
        ONTOLOGY_PACKAGES_USAGE.get,
      ],
      [
        runOntologyPackagesCommand,
        { 'ontology-version': 'x'.repeat(201) },
        ONTOLOGY_PACKAGES_USAGE.get,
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

  it('runs policy simulation with a bearer token and zero state assumptions in the CLI', async () => {
    const payload = {
      policy_version: 'policy/v1',
      policy_package_sha256: 'a'.repeat(64),
      conforms: false,
      targets: [],
    };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];
    await expect(
      runPolicyPackagesCommand(
        cfEnv,
        'simulate',
        {
          'policy-version': 'policy/v1',
          'publication-urn': ['urn:one', 'urn:two'],
          'api-token': 'tok-1',
        },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).resolves.toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.method).toBe('POST');
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/policy-packages/policy%2Fv1/simulate',
    );
    expect(calls[0]?.headers.get('authorization')).toBe('Bearer tok-1');
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(JSON.parse(String(calls[0]?.body))).toEqual({
      publication_urns: ['urn:one', 'urn:two'],
    });
  });

  it('rejects invalid or missing simulation args without issuing a request', async () => {
    const { calls, fetchFn } = makeFetch();
    const logs: string[] = [];
    const valid = {
      'policy-version': 'policy/v1',
      'publication-urn': 'urn:one',
      'api-token': 'tok-1',
    };
    for (const args of [
      { ...valid, 'policy-version': undefined },
      { ...valid, 'policy-version': '' },
      { ...valid, 'policy-version': 'x'.repeat(201) },
      { ...valid, 'publication-urn': undefined },
      { ...valid, 'publication-urn': '' },
      { ...valid, 'publication-urn': true },
      { ...valid, 'publication-urn': 'x'.repeat(501) },
      { ...valid, 'publication-urn': ['urn:one', ''] },
      { ...valid, 'publication-urn': Array.from({ length: 26 }, (_v, i) => `urn:${i}`) },
      { ...valid, 'api-token': undefined },
      { ...valid, 'api-token': '' },
      { ...valid, 'api-token': true },
    ] as const) {
      await expect(
        runPolicyPackagesCommand(cfEnv, 'simulate', args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(POLICY_PACKAGES_USAGE.simulate);
    }
    expect(calls).toHaveLength(0);
    expect(logs).toHaveLength(0);
  });

  it('propagates API errors without logging', async () => {
    const fetchFn: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: { code: 'POLICY_PACKAGE_NOT_FOUND', message: 'Policy package not found.' },
        }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    const logs: string[] = [];
    await expect(
      runPolicyPackagesCommand(
        cfEnv,
        'get',
        { 'policy-version': 'missing' },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toBeInstanceOf(RegistryOperatorApiError);
    await expect(
      runPolicyPackagesCommand(
        cfEnv,
        'simulate',
        {
          'policy-version': 'missing',
          'publication-urn': 'urn:one',
          'api-token': 'tok-1',
        },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toBeInstanceOf(RegistryOperatorApiError);
    expect(logs).toHaveLength(0);
  });
});

describe('runCli package dispatch', () => {
  it('dispatches policy-packages and ontology-packages get with env CF Access headers', async () => {
    for (const [argv, url, payload] of [
      [
        ['policy-packages', 'get', '--policy-version', 'policy/v1'],
        'https://api.example.test/v1/policy-packages/policy%2Fv1',
        { policy_version: 'policy/v1' },
      ],
      [
        ['ontology-packages', 'get', '--ontology-version', 'skill-area/v1'],
        'https://api.example.test/v1/ontology-packages/skill-area%2Fv1',
        { ontology_version: 'skill-area/v1' },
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

  it('dispatches policy-packages simulate with provided token and repeated publication URNs', async () => {
    const payload = {
      policy_version: 'policy/v1',
      policy_package_sha256: 'a'.repeat(64),
      conforms: true,
      targets: [],
    };
    const { calls, logs } = await captureCli(
      [
        'policy-packages',
        'simulate',
        '--policy-version',
        'policy/v1',
        '--publication-urn',
        'urn:one',
        '--publication-urn',
        'urn:two',
        '--api-token',
        'tok-1',
      ],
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
      'https://api.example.test/v1/policy-packages/policy%2Fv1/simulate',
    );
    expect(calls[0]?.method).toBe('POST');
    expect(calls[0]?.headers.get('authorization')).toBe('Bearer tok-1');
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(JSON.parse(String(calls[0]?.body))).toEqual({
      publication_urns: ['urn:one', 'urn:two'],
    });
  });
});
