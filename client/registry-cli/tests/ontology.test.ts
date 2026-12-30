import { describe, expect, it } from 'vitest';

import { HttpRegistryOperatorApiClient } from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import { runOntologyCommand } from '../src/ontology.js';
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

describe('ontology CLI parsing', () => {
  it('accepts all four ontology actions', () => {
    expect(parseArgs(['ontology', 'current'])).toEqual({
      group: 'ontology',
      action: 'current',
      args: {},
    });
    expect(
      parseArgs([
        'ontology',
        'drift',
        '--base-ontology-version',
        'ontology:v1',
        '--target-ontology-version',
        'ontology:v2',
      ]),
    ).toEqual({
      group: 'ontology',
      action: 'drift',
      args: {
        'base-ontology-version': 'ontology:v1',
        'target-ontology-version': 'ontology:v2',
      },
    });
    expect(
      parseArgs(['ontology', 'impact', '--lifecycle', 'deprecated', '--limit', '10']),
    ).toEqual({
      group: 'ontology',
      action: 'impact',
      args: { lifecycle: 'deprecated', limit: '10' },
    });
    expect(
      parseArgs([
        'ontology',
        'report-impact',
        '--publication-urn',
        'urn:sg:skill-version:skill:demo@v1',
        '--validation-report-artifact-urn',
        'urn:sg:artifact:sha256:abc',
      ]),
    ).toEqual({
      group: 'ontology',
      action: 'report-impact',
      args: {
        'publication-urn': 'urn:sg:skill-version:skill:demo@v1',
        'validation-report-artifact-urn': 'urn:sg:artifact:sha256:abc',
      },
    });
  });

  it('rejects unknown ontology actions', () => {
    expect(() => parseArgs(['ontology', 'bogus'])).toThrow(/Unknown command: ontology bogus/);
    expect(() => parseArgs(['ontology'])).toThrow(/Usage: registry-operator/);
  });
});

describe('HttpRegistryOperatorApiClient ontology reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('GETs /v1/ontology-current without auth', async () => {
    const { calls, fetchFn } = makeFetch({ declarations: [] });
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    const result = await client.getOntologyCurrent();

    expect(result).toEqual({ declarations: [] });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/ontology-current');
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('accept')).toBe('application/json');
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('GETs ontology drift with an encoded base path and optional target query', async () => {
    const { calls, fetchFn } = makeFetch({ drift: true });
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await client.getOntologyDrift('ontology:base/v1');
    await client.getOntologyDrift('ontology:base/v1', {
      targetOntologyVersion: 'ontology:target/v2',
    });

    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/ontology-drift/ontology%3Abase%2Fv1',
      'https://api.example.test/v1/ontology-drift/ontology%3Abase%2Fv1?target_ontology_version=ontology%3Atarget%2Fv2',
    ]);
    for (const call of calls) {
      expect(call.method).toBe('GET');
      expect(call.headers.get('cf-access-client-id')).toBe('cf-id');
      expect(call.headers.get('authorization')).toBeNull();
    }
  });

  it('GETs ontology impact with skill_area base query and all supplied options', async () => {
    const { calls, fetchFn } = makeFetch({ items: [] });
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await client.getOntologyImpact();
    await client.getOntologyImpact({
      ontologyKind: 'registry_shape',
      lifecycle: 'deprecated',
      entityType: 'agent',
      baseOntologyVersion: 'ontology:v1',
      limit: 25,
      offset: 10,
    });

    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/recertification/ontology-impact?ontology_kind=skill_area',
      'https://api.example.test/v1/recertification/ontology-impact?ontology_kind=registry_shape&lifecycle=deprecated&entity_type=agent&base_ontology_version=ontology%3Av1&limit=25&offset=10',
    ]);
    for (const call of calls) {
      expect(call.method).toBe('GET');
      expect(call.headers.get('cf-access-client-secret')).toBe('cf-secret');
      expect(call.headers.get('authorization')).toBeNull();
    }
  });

  it('GETs latest published ontology impact with encoded query parameters', async () => {
    const { calls, fetchFn } = makeFetch({ evaluated: true });
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await client.getLatestPublishedOntologyImpact();
    await client.getLatestPublishedOntologyImpact({
      ontologyKind: 'registry_shape',
      targetOntologyVersion: 'ontology:v3',
      entityType: 'agent',
      limit: 25,
      offset: 10,
    });

    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/recertification/published-ontology-impact/latest?ontology_kind=skill_area',
      'https://api.example.test/v1/recertification/published-ontology-impact/latest?ontology_kind=registry_shape&target_ontology_version=ontology%3Av3&entity_type=agent&limit=25&offset=10',
    ]);
    for (const call of calls) {
      expect(call.method).toBe('GET');
      expect(call.headers.get('cf-access-client-id')).toBe('cf-id');
      expect(call.headers.get('authorization')).toBeNull();
    }
  });

  it('GETs published ontology impact with encoded query parameters', async () => {
    const { calls, fetchFn } = makeFetch({ evaluated: true });
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    await client.getPublishedOntologyImpact({
      publicationUrn: 'urn:sg:skill-version:skill:demo@v2',
      validationReportArtifactUrn: 'urn:sg:artifact:sha256:abcdef',
    });
    await client.getPublishedOntologyImpact({
      publicationUrn: 'urn:sg:skill-version:skill:demo@v2',
      validationReportArtifactUrn: 'urn:sg:artifact:sha256:abcdef',
      targetOntologyVersion: 'ontology:v3',
    });

    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/recertification/published-ontology-impact?ontology_kind=skill_area&publication_urn=urn%3Asg%3Askill-version%3Askill%3Ademo%40v2&validation_report_artifact_urn=urn%3Asg%3Aartifact%3Asha256%3Aabcdef',
      'https://api.example.test/v1/recertification/published-ontology-impact?ontology_kind=skill_area&publication_urn=urn%3Asg%3Askill-version%3Askill%3Ademo%40v2&validation_report_artifact_urn=urn%3Asg%3Aartifact%3Asha256%3Aabcdef&target_ontology_version=ontology%3Av3',
    ]);
    for (const call of calls) {
      expect(call.method).toBe('GET');
      expect(call.headers.get('cf-access-client-id')).toBe('cf-id');
      expect(call.headers.get('authorization')).toBeNull();
    }
  });
});

describe('runOntologyCommand', () => {
  it('runs current, prints pretty JSON, and propagates CF Access headers with no auth or mutation', async () => {
    const payload = { declarations: [{ ontology_kind: 'skill_area' }] };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    const result = await runOntologyCommand(cfEnv, 'current', {}, {
      fetchFn,
      log: (line) => logs.push(line),
    });

    expect(result).toEqual(payload);
    expect(JSON.parse(logs[0] ?? '')).toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/ontology-current');
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
    expect(calls.every((call) => call.method === 'GET')).toBe(true);
  });

  it('runs drift with required base and optional target', async () => {
    const payload = { drift: [] };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    const result = await runOntologyCommand(
      cfEnv,
      'drift',
      {
        'base-ontology-version': 'ontology:base/v1',
        'target-ontology-version': 'ontology:target/v2',
      },
      { fetchFn, log: (line) => logs.push(line) },
    );

    expect(result).toEqual(payload);
    expect(JSON.parse(logs[0] ?? '')).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/ontology-drift/ontology%3Abase%2Fv1?target_ontology_version=ontology%3Atarget%2Fv2',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('runs drift without target and omits target query', async () => {
    const { calls, fetchFn } = makeFetch({ drift: [] });
    const logs: string[] = [];

    await runOntologyCommand(
      cfEnv,
      'drift',
      { 'base-ontology-version': 'ontology:base/v1' },
      { fetchFn, log: (line) => logs.push(line) },
    );

    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/ontology-drift/ontology%3Abase%2Fv1',
    );
    expect(calls[0]?.method).toBe('GET');
  });

  it('runs impact omitting defaults when no options are supplied', async () => {
    const payload = { advisory: true, items: [] };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    const result = await runOntologyCommand(cfEnv, 'impact', {}, {
      fetchFn,
      log: (line) => logs.push(line),
    });

    expect(result).toEqual(payload);
    expect(JSON.parse(logs[0] ?? '')).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/recertification/ontology-impact?ontology_kind=skill_area',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('runs impact with every supplied option', async () => {
    const payload = { advisory: true, total: 0 };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    const result = await runOntologyCommand(
      cfEnv,
      'impact',
      {
        'ontology-kind': 'registry_shape',
        lifecycle: 'all',
        'entity-type': 'skill',
        'base-ontology-version': 'ontology:v1',
        limit: '200',
        offset: '0',
      },
      { fetchFn, log: (line) => logs.push(line) },
    );

    expect(result).toEqual(payload);
    expect(JSON.parse(logs[0] ?? '')).toEqual(payload);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/recertification/ontology-impact?ontology_kind=registry_shape&lifecycle=all&entity_type=skill&base_ontology_version=ontology%3Av1&limit=200&offset=0',
    );
    expect(calls[0]?.method).toBe('GET');
  });

  it('runs report-impact with required URNs and optional target', async () => {
    const payload = { advisory: true, evaluated: true };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    const result = await runOntologyCommand(
      cfEnv,
      'report-impact',
      {
        'publication-urn': 'urn:sg:skill-version:skill:demo@v2',
        'validation-report-artifact-urn': 'urn:sg:artifact:sha256:abcdef',
        'target-ontology-version': 'ontology:v3',
      },
      { fetchFn, log: (line) => logs.push(line) },
    );

    expect(result).toEqual(payload);
    expect(JSON.parse(logs[0] ?? '')).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/recertification/published-ontology-impact?ontology_kind=skill_area&publication_urn=urn%3Asg%3Askill-version%3Askill%3Ademo%40v2&validation_report_artifact_urn=urn%3Asg%3Aartifact%3Asha256%3Aabcdef&target_ontology_version=ontology%3Av3',
    );
    expect(calls[0]?.method).toBe('GET');
  });

  it('runs report-impact for registry_shape and forwards the kind query', async () => {
    const payload = { advisory: true, ontology_kind: 'registry_shape' };
    const { calls, fetchFn } = makeFetch(payload);

    const result = await runOntologyCommand(
      cfEnv,
      'report-impact',
      {
        'ontology-kind': 'registry_shape',
        'publication-urn': 'urn:sg:skill-version:skill:demo@v2',
        'validation-report-artifact-urn': 'urn:sg:artifact:sha256:abcdef',
      },
      { fetchFn, log: () => undefined },
    );

    expect(result).toEqual(payload);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/recertification/published-ontology-impact?ontology_kind=registry_shape&publication_urn=urn%3Asg%3Askill-version%3Askill%3Ademo%40v2&validation_report_artifact_urn=urn%3Asg%3Aartifact%3Asha256%3Aabcdef',
    );
  });

  it('runs report-impact without target and omits target query', async () => {
    const { calls, fetchFn } = makeFetch({ advisory: true });
    const logs: string[] = [];

    await runOntologyCommand(
      cfEnv,
      'report-impact',
      {
        'publication-urn': 'urn:sg:agent-version:agent:demo@v1',
        'validation-report-artifact-urn': 'urn:sg:artifact:sha256:abcdef',
      },
      { fetchFn, log: (line) => logs.push(line) },
    );

    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/recertification/published-ontology-impact?ontology_kind=skill_area&publication_urn=urn%3Asg%3Aagent-version%3Aagent%3Ademo%40v1&validation_report_artifact_urn=urn%3Asg%3Aartifact%3Asha256%3Aabcdef',
    );
    expect(calls[0]?.method).toBe('GET');
  });

  it('runs report-impact --latest with filters and encoded query', async () => {
    const payload = { advisory: true, selection_sha256: 'a'.repeat(64) };
    const { calls, fetchFn } = makeFetch(payload);
    const logs: string[] = [];

    const result = await runOntologyCommand(
      cfEnv,
      'report-impact',
      {
        latest: true,
        'ontology-kind': 'registry_shape',
        'target-ontology-version': 'ontology:v3',
        'entity-type': 'agent',
        limit: '25',
        offset: '10',
      },
      { fetchFn, log: (line) => logs.push(line) },
    );

    expect(result).toEqual(payload);
    expect(JSON.parse(logs[0] ?? '')).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/recertification/published-ontology-impact/latest?ontology_kind=registry_shape&target_ontology_version=ontology%3Av3&entity_type=agent&limit=25&offset=10',
    );
    expect(calls[0]?.method).toBe('GET');
  });

  it('runs report-impact --latest with defaults and no explicit URNs', async () => {
    const { calls, fetchFn } = makeFetch({ advisory: true });
    await runOntologyCommand(
      cfEnv,
      'report-impact',
      { latest: true },
      { fetchFn, log: () => undefined },
    );
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/recertification/published-ontology-impact/latest?ontology_kind=skill_area',
    );
  });

  const invalidCases: Array<{
    name: string;
    action: 'drift' | 'impact' | 'report-impact';
    args: Record<string, string | boolean | string[] | undefined>;
    message: RegExp;
  }> = [
    {
      name: 'drift missing base ontology version',
      action: 'drift',
      args: {},
      message: /Usage: registry-operator ontology drift.*missing required --base-ontology-version/,
    },
    {
      name: 'drift empty base ontology version',
      action: 'drift',
      args: { 'base-ontology-version': true },
      message: /Usage: registry-operator ontology drift.*non-empty/,
    },
    {
      name: 'drift numeric raw value for base',
      action: 'drift',
      args: { 'base-ontology-version': '' },
      message: /Usage: registry-operator ontology drift.*non-empty/,
    },
    {
      name: 'drift empty target ontology version',
      action: 'drift',
      args: { 'base-ontology-version': 'ontology:v1', 'target-ontology-version': true },
      message: /Usage: registry-operator ontology drift.*non-empty/,
    },
    {
      name: 'impact invalid ontology kind',
      action: 'impact',
      args: { 'ontology-kind': 'domain' },
      message: /Usage: registry-operator ontology impact.*--ontology-kind must be one of/,
    },
    {
      name: 'impact invalid lifecycle',
      action: 'impact',
      args: { lifecycle: 'published' },
      message: /Usage: registry-operator ontology impact.*--lifecycle must be one of/,
    },
    {
      name: 'impact invalid entity type',
      action: 'impact',
      args: { 'entity-type': 'model' },
      message: /Usage: registry-operator ontology impact.*--entity-type must be one of/,
    },
    {
      name: 'impact missing lifecycle value',
      action: 'impact',
      args: { lifecycle: true },
      message: /Usage: registry-operator ontology impact.*non-empty/,
    },
    {
      name: 'impact limit zero',
      action: 'impact',
      args: { limit: '0' },
      message: /Usage: registry-operator ontology impact.*--limit must be between 1 and 200/,
    },
    {
      name: 'impact limit too high',
      action: 'impact',
      args: { limit: '201' },
      message: /Usage: registry-operator ontology impact.*--limit must be between 1 and 200/,
    },
    {
      name: 'impact limit non-integer',
      action: 'impact',
      args: { limit: '1.5' },
      message: /Usage: registry-operator ontology impact.*--limit must be an integer/,
    },
    {
      name: 'impact limit missing value',
      action: 'impact',
      args: { limit: true },
      message: /Usage: registry-operator ontology impact.*non-empty/,
    },
    {
      name: 'impact offset negative',
      action: 'impact',
      args: { offset: '-1' },
      message: /Usage: registry-operator ontology impact.*--offset must be an integer/,
    },
    {
      name: 'impact offset non-numeric',
      action: 'impact',
      args: { offset: 'abc' },
      message: /Usage: registry-operator ontology impact.*--offset must be an integer/,
    },
    {
      name: 'impact offset missing value',
      action: 'impact',
      args: { offset: true },
      message: /Usage: registry-operator ontology impact.*non-empty/,
    },
    {
      name: 'impact empty base ontology version',
      action: 'impact',
      args: { 'base-ontology-version': true },
      message: /Usage: registry-operator ontology impact.*non-empty/,
    },
    {
      name: 'report-impact missing publication urn',
      action: 'report-impact',
      args: { 'validation-report-artifact-urn': 'urn:sg:artifact:sha256:abcdef' },
      message: /Usage: registry-operator ontology report-impact.*missing required --publication-urn/,
    },
    {
      name: 'report-impact missing validation report urn',
      action: 'report-impact',
      args: { 'publication-urn': 'urn:sg:skill-version:skill:demo@v1' },
      message: /Usage: registry-operator ontology report-impact.*missing required --validation-report-artifact-urn/,
    },
    {
      name: 'report-impact empty publication urn',
      action: 'report-impact',
      args: {
        'publication-urn': true,
        'validation-report-artifact-urn': 'urn:sg:artifact:sha256:abcdef',
      },
      message: /Usage: registry-operator ontology report-impact.*non-empty/,
    },
    {
      name: 'report-impact empty validation report urn',
      action: 'report-impact',
      args: {
        'publication-urn': 'urn:sg:skill-version:skill:demo@v1',
        'validation-report-artifact-urn': true,
      },
      message: /Usage: registry-operator ontology report-impact.*non-empty/,
    },
    {
      name: 'report-impact empty target ontology version',
      action: 'report-impact',
      args: {
        'publication-urn': 'urn:sg:skill-version:skill:demo@v1',
        'validation-report-artifact-urn': 'urn:sg:artifact:sha256:abcdef',
        'target-ontology-version': true,
      },
      message: /Usage: registry-operator ontology report-impact.*non-empty/,
    },
    {
      name: 'report-impact --latest combined with publication urn',
      action: 'report-impact',
      args: {
        latest: true,
        'publication-urn': 'urn:sg:skill-version:skill:demo@v1',
      },
      message: /Usage: registry-operator ontology report-impact.*--latest cannot be combined/,
    },
    {
      name: 'report-impact --latest combined with validation report urn',
      action: 'report-impact',
      args: {
        latest: true,
        'validation-report-artifact-urn': 'urn:sg:artifact:sha256:abcdef',
      },
      message: /Usage: registry-operator ontology report-impact.*--latest cannot be combined/,
    },
    {
      name: 'report-impact --latest non-flag value',
      action: 'report-impact',
      args: { latest: 'yes' },
      message: /Usage: registry-operator ontology report-impact.*--latest is a flag/,
    },
    {
      name: 'report-impact --latest invalid entity type',
      action: 'report-impact',
      args: { latest: true, 'entity-type': 'workspace' },
      message: /Usage: registry-operator ontology report-impact.*entity-type must be one of/,
    },
    {
      name: 'report-impact --latest limit out of range',
      action: 'report-impact',
      args: { latest: true, limit: '201' },
      message: /Usage: registry-operator ontology report-impact.*--limit must be between 1 and 200/,
    },
    {
      name: 'report-impact --latest offset out of range',
      action: 'report-impact',
      args: { latest: true, offset: '100001' },
      message: /Usage: registry-operator ontology report-impact.*--offset must be between 0 and 100000/,
    },
    {
      name: 'report-impact latest-only filters require --latest',
      action: 'report-impact',
      args: {
        'publication-urn': 'urn:sg:skill-version:skill:demo@v1',
        'validation-report-artifact-urn': 'urn:sg:artifact:sha256:abcdef',
        limit: '10',
      },
      message: /Usage: registry-operator ontology report-impact.*require --latest/,
    },
    {
      name: 'report-impact --latest empty target ontology version',
      action: 'report-impact',
      args: { latest: true, 'target-ontology-version': true },
      message: /Usage: registry-operator ontology report-impact.*non-empty/,
    },
    {
      name: 'report-impact invalid ontology kind',
      action: 'report-impact',
      args: {
        'ontology-kind': 'domain',
        'publication-urn': 'urn:sg:skill-version:skill:demo@v1',
        'validation-report-artifact-urn': 'urn:sg:artifact:sha256:abcdef',
      },
      message: /Usage: registry-operator ontology report-impact.*ontology-kind must be one of/,
    },
  ];

  for (const testCase of invalidCases) {
    it(`rejects ${testCase.name} without issuing a request`, async () => {
      const { calls, fetchFn } = makeFetch();
      const logs: string[] = [];
      await expect(
        runOntologyCommand(cfEnv, testCase.action, testCase.args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(testCase.message);
      expect(calls).toHaveLength(0);
      expect(logs).toHaveLength(0);
    });
  }

  it('dispatches ontology commands through runCli read-only with CF headers', async () => {
    const originalFetch = globalThis.fetch;
    const originalLog = console.log;
    const originalApiOrigin = process.env.API_ORIGIN;
    const originalCfId = process.env.SIGNET_CF_ACCESS_CLIENT_ID;
    const originalCfSecret = process.env.SIGNET_CF_ACCESS_CLIENT_SECRET;
    const { calls, fetchFn } = makeFetch({ declarations: [] });
    const logs: unknown[] = [];
    globalThis.fetch = fetchFn;
    console.log = (value?: unknown) => {
      logs.push(value);
    };
    process.env.API_ORIGIN = 'https://api.example.test';
    process.env.SIGNET_CF_ACCESS_CLIENT_ID = 'cf-id';
    process.env.SIGNET_CF_ACCESS_CLIENT_SECRET = 'cf-secret';
    try {
      await runCli(['ontology', 'current']);
    } finally {
      globalThis.fetch = originalFetch;
      console.log = originalLog;
      if (originalApiOrigin === undefined) delete process.env.API_ORIGIN;
      else process.env.API_ORIGIN = originalApiOrigin;
      if (originalCfId === undefined) delete process.env.SIGNET_CF_ACCESS_CLIENT_ID;
      else process.env.SIGNET_CF_ACCESS_CLIENT_ID = originalCfId;
      if (originalCfSecret === undefined) delete process.env.SIGNET_CF_ACCESS_CLIENT_SECRET;
      else process.env.SIGNET_CF_ACCESS_CLIENT_SECRET = originalCfSecret;
    }

    expect(JSON.parse(String(logs[0]))).toEqual({ declarations: [] });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/ontology-current');
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });
});
