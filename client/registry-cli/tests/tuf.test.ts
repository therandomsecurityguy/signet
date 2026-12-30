import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { HttpRegistryOperatorApiClient } from '../src/clients/api.js';
import type { Env } from '../src/config/env.js';
import { parseArgs, runCli } from '../src/operator.js';
import { runTufCommand } from '../src/tuf.js';

type CapturedCall = {
  url: string;
  method: string;
  headers: Headers;
  body: unknown;
};

type MockRoute =
  | { kind: 'json'; body: unknown }
  | { kind: 'raw'; text: string; contentDigest?: string };

function makeFetch(routes: Record<string, MockRoute> = {}) {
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
    const route = routes[url];
    if (!route) {
      return new Response(
        JSON.stringify({ error: { code: 'NOT_FOUND', message: 'Missing mock route.' } }),
        { status: 404, headers: { 'content-type': 'application/json' } },
      );
    }
    if (route.kind === 'json') {
      return new Response(JSON.stringify(route.body), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response(route.text, {
      status: 200,
      headers: {
        'content-type': 'application/json',
        ...(route.contentDigest ? { 'content-digest': route.contentDigest } : {}),
      },
    });
  };
  return { calls, fetchFn };
}

function digestHeader(text: string): string {
  const sha = createHash('sha256').update(text, 'utf8').digest('hex');
  return `sha-256=:${Buffer.from(sha, 'hex').toString('base64')}:`;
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

describe('tuf CLI parsing', () => {
  it('accepts tuf actions', () => {
    expect(parseArgs(['tuf', 'status', '--repository-id', 'signet'])).toEqual({
      group: 'tuf',
      action: 'status',
      args: { 'repository-id': 'signet' },
    });
    expect(
      parseArgs([
        'tuf',
        'metadata',
        '--repository-id',
        'signet',
        '--role',
        'targets',
        '--version',
        '2',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'metadata',
      args: { 'repository-id': 'signet', role: 'targets', version: '2' },
    });
    expect(
      parseArgs([
        'tuf',
        'target-content',
        '--repository-id',
        'signet',
        '--target-path',
        'skill-demo-v1.json',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'target-content',
      args: { 'repository-id': 'signet', 'target-path': 'skill-demo-v1.json' },
    });
    expect(
      parseArgs([
        'tuf',
        'verify-target',
        '--repository-id',
        'signet',
        '--target-path',
        'skill-demo-v1.json',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'verify-target',
      args: { 'repository-id': 'signet', 'target-path': 'skill-demo-v1.json' },
    });
    expect(
      parseArgs([
        'tuf',
        'fetch',
        '--root',
        '/tmp/root.json',
        '--root-sha256',
        'a'.repeat(64),
        '--mirrors',
        '/tmp/mirrors.json',
        '--kind',
        'metadata',
        '--path',
        '2.targets.json',
        '--output',
        '/tmp/out.json',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'fetch',
      args: {
        root: '/tmp/root.json',
        'root-sha256': 'a'.repeat(64),
        mirrors: '/tmp/mirrors.json',
        kind: 'metadata',
        path: '2.targets.json',
        output: '/tmp/out.json',
      },
    });
    expect(
      parseArgs([
        'tuf',
        'sync-metadata',
        '--root',
        '/tmp/root.json',
        '--root-sha256',
        'a'.repeat(64),
        '--mirrors',
        '/tmp/mirrors.json',
        '--output-dir',
        '/tmp/tuf-meta',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'sync-metadata',
      args: {
        root: '/tmp/root.json',
        'root-sha256': 'a'.repeat(64),
        mirrors: '/tmp/mirrors.json',
        'output-dir': '/tmp/tuf-meta',
      },
    });
    expect(
      parseArgs([
        'tuf',
        'update-root',
        '--root',
        '/tmp/root.json',
        '--root-sha256',
        'a'.repeat(64),
        '--mirrors',
        '/tmp/mirrors.json',
        '--output',
        '/tmp/root-new.json',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'update-root',
      args: {
        root: '/tmp/root.json',
        'root-sha256': 'a'.repeat(64),
        mirrors: '/tmp/mirrors.json',
        output: '/tmp/root-new.json',
      },
    });
    expect(
      parseArgs([
        'tuf',
        'verify-installed-targets',
        '--install-state',
        '/tmp/install-state.json',
        '--output-dir',
        '/tmp/installed',
        '--max-bytes',
        '4096',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'verify-installed-targets',
      args: {
        'install-state': '/tmp/install-state.json',
        'output-dir': '/tmp/installed',
        'max-bytes': '4096',
      },
    });
    expect(
      parseArgs([
        'tuf',
        'scan-installed-targets',
        '--install-state',
        '/tmp/install-state.json',
        '--output-dir',
        '/tmp/installed',
        '--max-bytes',
        '4096',
        '--max-entries',
        '64',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'scan-installed-targets',
      args: {
        'install-state': '/tmp/install-state.json',
        'output-dir': '/tmp/installed',
        'max-bytes': '4096',
        'max-entries': '64',
      },
    });
    expect(
      parseArgs([
        'tuf',
        'prune-unrecorded-targets',
        '--install-state',
        '/tmp/install-state.json',
        '--output-dir',
        '/tmp/installed',
        '--target-path',
        'extra.json',
        '--max-entries',
        '64',
        '--dry-run',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'prune-unrecorded-targets',
      args: {
        'install-state': '/tmp/install-state.json',
        'output-dir': '/tmp/installed',
        'target-path': 'extra.json',
        'max-entries': '64',
        'dry-run': true,
      },
    });
    expect(
      parseArgs([
        'tuf',
        'prune-unrecorded-entries',
        '--install-state',
        '/tmp/install-state.json',
        '--output-dir',
        '/tmp/installed',
        '--entry',
        '.tuf-prune-unrecorded-123.bak',
        '--entry',
        'empty dir',
        '--max-entries',
        '64',
        '--dry-run',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'prune-unrecorded-entries',
      args: {
        'install-state': '/tmp/install-state.json',
        'output-dir': '/tmp/installed',
        entry: ['.tuf-prune-unrecorded-123.bak', 'empty dir'],
        'max-entries': '64',
        'dry-run': true,
      },
    });
    expect(
      parseArgs([
        'tuf',
        'prune-installed-targets',
        '--install-state',
        '/tmp/install-state.json',
        '--output-dir',
        '/tmp/installed',
        '--target-path',
        'alpha.json',
        '--target-path',
        'beta.json',
        '--max-bytes',
        '4096',
        '--dry-run',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'prune-installed-targets',
      args: {
        'install-state': '/tmp/install-state.json',
        'output-dir': '/tmp/installed',
        'target-path': ['alpha.json', 'beta.json'],
        'max-bytes': '4096',
        'dry-run': true,
      },
    });
    expect(
      parseArgs([
        'tuf',
        'refresh',
        '--root',
        '/tmp/root.json',
        '--root-sha256',
        'a'.repeat(64),
        '--mirrors',
        '/tmp/mirrors.json',
        '--root-output',
        '/tmp/root-v2.json',
        '--output-dir',
        '/tmp/tuf-meta',
        '--updated-mirrors',
        '/tmp/mirrors-v2.json',
        '--state',
        '/tmp/state.json',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'refresh',
      args: {
        root: '/tmp/root.json',
        'root-sha256': 'a'.repeat(64),
        mirrors: '/tmp/mirrors.json',
        'root-output': '/tmp/root-v2.json',
        'output-dir': '/tmp/tuf-meta',
        'updated-mirrors': '/tmp/mirrors-v2.json',
        state: '/tmp/state.json',
      },
    });
    expect(
      parseArgs([
        'tuf',
        'update',
        '--root',
        '/tmp/root.json',
        '--root-sha256',
        'a'.repeat(64),
        '--mirrors',
        '/tmp/mirrors.json',
        '--root-output',
        '/tmp/root-v2.json',
        '--mirrors-output',
        '/tmp/mirrors-v2.json',
        '--output-dir',
        '/tmp/updated',
        '--target-path',
        'alpha.json',
        '--target-path',
        'beta.json',
        '--install-state',
        '/tmp/install-state.json',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'update',
      args: {
        root: '/tmp/root.json',
        'root-sha256': 'a'.repeat(64),
        mirrors: '/tmp/mirrors.json',
        'root-output': '/tmp/root-v2.json',
        'mirrors-output': '/tmp/mirrors-v2.json',
        'output-dir': '/tmp/updated',
        'target-path': ['alpha.json', 'beta.json'],
        'install-state': '/tmp/install-state.json',
      },
    });
    expect(
      parseArgs([
        'tuf',
        'fetch-targets',
        '--root',
        '/tmp/root.json',
        '--root-sha256',
        'a'.repeat(64),
        '--mirrors',
        '/tmp/mirrors.json',
        '--target-path',
        'alpha.json',
        '--target-path',
        'beta.json',
        '--output-dir',
        '/tmp/installed',
        '--install-state',
        '/tmp/install-state.json',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'fetch-targets',
      args: {
        root: '/tmp/root.json',
        'root-sha256': 'a'.repeat(64),
        mirrors: '/tmp/mirrors.json',
        'target-path': ['alpha.json', 'beta.json'],
        'output-dir': '/tmp/installed',
        'install-state': '/tmp/install-state.json',
      },
    });
    expect(
      parseArgs([
        'tuf',
        'fetch-target',
        '--root',
        '/tmp/root.json',
        '--root-sha256',
        'a'.repeat(64),
        '--mirrors',
        '/tmp/mirrors.json',
        '--target-path',
        'skill-demo.json',
        '--output',
        '/tmp/skill-demo.json',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'fetch-target',
      args: {
        root: '/tmp/root.json',
        'root-sha256': 'a'.repeat(64),
        mirrors: '/tmp/mirrors.json',
        'target-path': 'skill-demo.json',
        output: '/tmp/skill-demo.json',
      },
    });
  });

  it('rejects unknown or missing tuf actions', () => {
    expect(() => parseArgs(['tuf', 'bogus'])).toThrow(/Unknown command: tuf bogus/);
    expect(() => parseArgs(['tuf'])).toThrow(/Usage: registry-operator/);
  });
});

describe('HttpRegistryOperatorApiClient TUF reads', () => {
  const extraHeaders = {
    'CF-Access-Client-Id': 'cf-id',
    'CF-Access-Client-Secret': 'cf-secret',
  };

  it('GETs status, metadata, target content, and verification without auth', async () => {
    const rootText = '{\n  "signed": {"_type": "root", "version": 1},\n  "signatures": []\n}';
    const targetsText = '{"signed":{"_type":"targets","version":2},"signatures":[]}';
    const delegatedText = '{"signed":{"_type":"targets","version":3,"role_name":"skill-targets"},"signatures":[]}';
    const mirrorsText = '{"signed":{"_type":"mirrors","version":5,"mirrors":[]},"signatures":[]}';
    const targetText = '{"publication_urn":"urn:sg:skill-version:skill:demo@v1"}';
    const status = {
      repository_id: 'signet',
      profile: 'signet-root-targets-v1',
      root_valid: true,
      targets_valid: true,
      snapshot_valid: true,
      timestamp_valid: true,
      mirrors_valid: true,
    };
    const verdict = {
      repository_id: 'signet',
      target_path: 'skill-demo-v1.json',
      valid: true,
      reason: 'verified',
    };
    const { calls, fetchFn } = makeFetch({
      'https://api.example.test/v1/tuf/repositories/signet/status': { kind: 'json', body: status },
      'https://api.example.test/v1/tuf/repositories/signet/root': {
        kind: 'raw',
        text: rootText,
        contentDigest: digestHeader(rootText),
      },
      'https://api.example.test/v1/tuf/repositories/signet/targets/2': {
        kind: 'raw',
        text: targetsText,
        contentDigest: digestHeader(targetsText),
      },
      'https://api.example.test/v1/tuf/repositories/signet/delegated/skill-targets/3': {
        kind: 'raw',
        text: delegatedText,
        contentDigest: digestHeader(delegatedText),
      },
      'https://api.example.test/v1/tuf/repositories/signet/mirrors/5': {
        kind: 'raw',
        text: mirrorsText,
        contentDigest: digestHeader(mirrorsText),
      },
      'https://api.example.test/v1/tuf/repositories/signet/target-content/skill-demo-v1.json': {
        kind: 'raw',
        text: targetText,
        contentDigest: digestHeader(targetText),
      },
      'https://api.example.test/v1/tuf/repositories/signet/verify/skill-demo-v1.json': {
        kind: 'json',
        body: verdict,
      },
    });
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
      extraHeaders,
    });

    expect(await client.getTufStatus('signet')).toEqual(status);
    const metadata = await client.getTufMetadata({ repositoryId: 'signet', role: 'root' });
    expect(metadata.text).toBe(rootText);
    expect(Buffer.from(metadata.bytes).toString('utf8')).toBe(rootText);
    expect(metadata.contentDigest).toBe(digestHeader(rootText));
    expect(
      await client.getTufMetadata({ repositoryId: 'signet', role: 'targets', version: 2 }),
    ).toMatchObject({ text: targetsText, contentDigest: digestHeader(targetsText) });
    expect(
      await client.getTufMetadata({
        repositoryId: 'signet',
        role: 'targets',
        roleName: 'skill-targets',
        version: 3,
      }),
    ).toMatchObject({ text: delegatedText, contentDigest: digestHeader(delegatedText) });
    expect(
      await client.getTufMetadata({ repositoryId: 'signet', role: 'mirrors', version: 5 }),
    ).toMatchObject({ text: mirrorsText, contentDigest: digestHeader(mirrorsText) });
    expect(
      await client.getTufTargetContent({ repositoryId: 'signet', targetPath: 'skill-demo-v1.json' }),
    ).toMatchObject({ text: targetText, contentDigest: digestHeader(targetText) });
    expect(
      await client.verifyTufTarget({ repositoryId: 'signet', targetPath: 'skill-demo-v1.json' }),
    ).toEqual(verdict);

    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/tuf/repositories/signet/status',
      'https://api.example.test/v1/tuf/repositories/signet/root',
      'https://api.example.test/v1/tuf/repositories/signet/targets/2',
      'https://api.example.test/v1/tuf/repositories/signet/delegated/skill-targets/3',
      'https://api.example.test/v1/tuf/repositories/signet/mirrors/5',
      'https://api.example.test/v1/tuf/repositories/signet/target-content/skill-demo-v1.json',
      'https://api.example.test/v1/tuf/repositories/signet/verify/skill-demo-v1.json',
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

  it('surfaces API errors on TUF raw reads', async () => {
    const { fetchFn } = makeFetch({});
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'https://api.example.test',
      fetchFn,
    });
    await expect(client.getTufMetadata({ repositoryId: 'signet', role: 'root' })).rejects.toMatchObject({
      name: 'RegistryOperatorApiError',
      status: 404,
      code: 'NOT_FOUND',
    });
  });
});

describe('runTufCommand', () => {
  it('runs status with pretty JSON, CF headers, and no auth or mutation', async () => {
    const payload = { repository_id: 'signet', profile: 'signet-root-targets-v1' };
    const { calls, fetchFn } = makeFetch({
      'https://api.example.test/v1/tuf/repositories/signet/status': { kind: 'json', body: payload },
    });
    const logs: string[] = [];

    const result = await runTufCommand(
      cfEnv,
      'status',
      { 'repository-id': 'signet' },
      { fetchFn, log: (line) => logs.push(line) },
    );

    expect(result).toEqual(payload);
    expect(logs[0]).toBe(JSON.stringify(payload, null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/tuf/repositories/signet/status');
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('reads metadata latest or explicit version after local Content-Digest verification', async () => {
    const rootText = '{\n  "signed": {"_type": "root", "version": 1},\n  "signatures": []\n}';
    const targetsText = '{"signed":{"_type":"targets","version":2},"signatures":[]}';
    const snapshotText = '{"signed":{"_type":"snapshot","version":3},"signatures":[]}';
    const timestampText = '{"signed":{"_type":"timestamp","version":4},"signatures":[]}';
    const mirrorsText = '{"signed":{"_type":"mirrors","version":5,"mirrors":[]},"signatures":[]}';
    const { calls, fetchFn } = makeFetch({
      'https://api.example.test/v1/tuf/repositories/signet/root': {
        kind: 'raw',
        text: rootText,
        contentDigest: digestHeader(rootText),
      },
      'https://api.example.test/v1/tuf/repositories/signet/targets/2': {
        kind: 'raw',
        text: targetsText,
        contentDigest: digestHeader(targetsText),
      },
      'https://api.example.test/v1/tuf/repositories/signet/snapshot/3': {
        kind: 'raw',
        text: snapshotText,
        contentDigest: digestHeader(snapshotText),
      },
      'https://api.example.test/v1/tuf/repositories/signet/timestamp': {
        kind: 'raw',
        text: timestampText,
        contentDigest: digestHeader(timestampText),
      },
      'https://api.example.test/v1/tuf/repositories/signet/mirrors/5': {
        kind: 'raw',
        text: mirrorsText,
        contentDigest: digestHeader(mirrorsText),
      },
    });
    const logs: string[] = [];
    const root = await runTufCommand(
      cfEnv,
      'metadata',
      { 'repository-id': 'signet', role: 'root' },
      { fetchFn, log: (line) => logs.push(line) },
    );
    const targets = await runTufCommand(
      cfEnv,
      'metadata',
      { 'repository-id': 'signet', role: 'targets', version: '2' },
      { fetchFn, log: (line) => logs.push(line) },
    );
    const snapshot = await runTufCommand(
      cfEnv,
      'metadata',
      { 'repository-id': 'signet', role: 'snapshot', version: '3' },
      { fetchFn, log: (line) => logs.push(line) },
    );
    const timestamp = await runTufCommand(
      cfEnv,
      'metadata',
      { 'repository-id': 'signet', role: 'timestamp' },
      { fetchFn, log: (line) => logs.push(line) },
    );
    const mirrors = await runTufCommand(
      cfEnv,
      'metadata',
      { 'repository-id': 'signet', role: 'mirrors', version: '5' },
      { fetchFn, log: (line) => logs.push(line) },
    );

    expect(root).toEqual(JSON.parse(rootText));
    expect(targets).toEqual(JSON.parse(targetsText));
    expect(snapshot).toEqual(JSON.parse(snapshotText));
    expect(timestamp).toEqual(JSON.parse(timestampText));
    expect(mirrors).toEqual(JSON.parse(mirrorsText));
    expect(logs.map((line) => JSON.parse(line))).toEqual([
      JSON.parse(rootText),
      JSON.parse(targetsText),
      JSON.parse(snapshotText),
      JSON.parse(timestampText),
      JSON.parse(mirrorsText),
    ]);
    expect(calls.map((call) => call.url)).toEqual([
      'https://api.example.test/v1/tuf/repositories/signet/root',
      'https://api.example.test/v1/tuf/repositories/signet/targets/2',
      'https://api.example.test/v1/tuf/repositories/signet/snapshot/3',
      'https://api.example.test/v1/tuf/repositories/signet/timestamp',
      'https://api.example.test/v1/tuf/repositories/signet/mirrors/5',
    ]);
    for (const call of calls) {
      expect(call.method).toBe('GET');
      expect(call.headers.get('authorization')).toBeNull();
      expect(call.headers.get('cf-access-client-id')).toBe('cf-id');
    }
  });

  it('reads exact target content after local digest verification', async () => {
    const targetText = '{"publication_urn":"urn:sg:skill-version:skill:demo@v1"}';
    const { calls, fetchFn } = makeFetch({
      'https://api.example.test/v1/tuf/repositories/signet/target-content/skill-demo-v1.json': {
        kind: 'raw',
        text: targetText,
        contentDigest: digestHeader(targetText),
      },
    });
    const logs: string[] = [];

    const result = await runTufCommand(
      cfEnv,
      'target-content',
      { 'repository-id': 'signet', 'target-path': 'skill-demo-v1.json' },
      { fetchFn, log: (line) => logs.push(line) },
    );

    expect(result).toEqual(JSON.parse(targetText));
    expect(logs[0]).toBe(JSON.stringify(JSON.parse(targetText), null, 2));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/tuf/repositories/signet/target-content/skill-demo-v1.json',
    );
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });

  it('reads nested target content with one canonical URL-encoded path segment', async () => {
    const targetPath = 'nested/dir/skill-demo-v1.json';
    const targetText = '{"publication_urn":"urn:sg:skill-version:skill:demo@v1"}';
    const { calls, fetchFn } = makeFetch({
      'https://api.example.test/v1/tuf/repositories/signet/target-content/nested%2Fdir%2Fskill-demo-v1.json': {
        kind: 'raw',
        text: targetText,
        contentDigest: digestHeader(targetText),
      },
    });
    const result = await runTufCommand(
      cfEnv,
      'target-content',
      { 'repository-id': 'signet', 'target-path': targetPath },
      { fetchFn, log: () => {} },
    );
    expect(result).toEqual(JSON.parse(targetText));
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      'https://api.example.test/v1/tuf/repositories/signet/target-content/nested%2Fdir%2Fskill-demo-v1.json',
    );
  });

  it('fails closed on metadata/target digest mismatch, missing digest, or invalid JSON', async () => {
    const metadataText = '{"signed":{"_type":"root","version":1},"signatures":[]}';
    const targetText = '{"publication_urn":"urn:sg:skill-version:skill:demo@v1"}';
    const wrongDigest = digestHeader('different bytes');
    const { calls, fetchFn } = makeFetch({
      'https://api.example.test/v1/tuf/repositories/signet/root': {
        kind: 'raw',
        text: metadataText,
        contentDigest: wrongDigest,
      },
      'https://api.example.test/v1/tuf/repositories/signet/targets': {
        kind: 'raw',
        text: metadataText,
      },
      'https://api.example.test/v1/tuf/repositories/signet/targets/1': {
        kind: 'raw',
        text: 'not json',
        contentDigest: digestHeader('not json'),
      },
      'https://api.example.test/v1/tuf/repositories/signet/target-content/skill-demo-v1.json': {
        kind: 'raw',
        text: targetText,
        contentDigest: wrongDigest,
      },
    });
    const logs: string[] = [];

    await expect(
      runTufCommand(
        cfEnv,
        'metadata',
        { 'repository-id': 'signet', role: 'root' },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF metadata response failed Content-Digest verification/);
    await expect(
      runTufCommand(
        cfEnv,
        'metadata',
        { 'repository-id': 'signet', role: 'targets' },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF metadata response failed Content-Digest verification/);
    await expect(
      runTufCommand(
        cfEnv,
        'metadata',
        { 'repository-id': 'signet', role: 'targets', version: '1' },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF metadata response was not a valid JSON object/);
    await expect(
      runTufCommand(
        cfEnv,
        'target-content',
        { 'repository-id': 'signet', 'target-path': 'skill-demo-v1.json' },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF target content response failed Content-Digest verification/);
    expect(calls).toHaveLength(4);
    expect(logs).toHaveLength(0);
  });

  it('prints verify-target verdict and exits non-zero when invalid', async () => {
    const validVerdict = {
      repository_id: 'signet',
      target_path: 'skill-demo-v1.json',
      valid: true,
      reason: 'verified',
    };
    const invalidVerdict = {
      repository_id: 'signet',
      target_path: 'skill-demo-v1.json',
      valid: false,
      reason: 'TUF_PUBLICATION_REVOKED',
    };
    let calls = 0;
    const fetchFn: typeof fetch = async () => {
      calls += 1;
      const body = calls === 1 ? validVerdict : invalidVerdict;
      return new Response(JSON.stringify(body), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };
    const logs: string[] = [];

    const valid = await runTufCommand(
      cfEnv,
      'verify-target',
      { 'repository-id': 'signet', 'target-path': 'skill-demo-v1.json' },
      { fetchFn, log: (line) => logs.push(line) },
    );
    expect(valid).toEqual(validVerdict);

    await expect(
      runTufCommand(
        cfEnv,
        'verify-target',
        { 'repository-id': 'signet', 'target-path': 'skill-demo-v1.json' },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF target verification failed: TUF_PUBLICATION_REVOKED/);
    expect(logs.map((line) => JSON.parse(line))).toEqual([validVerdict, invalidVerdict]);
  });

  const invalidCases: Array<{
    name: string;
    action: 'status' | 'metadata' | 'target-content' | 'verify-target';
    args: Record<string, string | boolean | string[] | undefined>;
    message: RegExp;
  }> = [
    {
      name: 'status missing repository id',
      action: 'status',
      args: {},
      message: /Usage: registry-operator tuf status.*missing required --repository-id/,
    },
    {
      name: 'status invalid repository id',
      action: 'status',
      args: { 'repository-id': 'Bad_ID' },
      message: /Usage: registry-operator tuf status.*--repository-id must be/,
    },
    {
      name: 'status non-string repository id',
      action: 'status',
      args: { 'repository-id': true },
      message: /Usage: registry-operator tuf status.*--repository-id requires a non-empty value/,
    },
    {
      name: 'metadata missing repository id',
      action: 'metadata',
      args: { role: 'root' },
      message: /Usage: registry-operator tuf metadata.*missing required --repository-id/,
    },
    {
      name: 'metadata missing role',
      action: 'metadata',
      args: { 'repository-id': 'signet' },
      message: /Usage: registry-operator tuf metadata.*missing required --role/,
    },
    {
      name: 'metadata invalid role',
      action: 'metadata',
      args: { 'repository-id': 'signet', role: 'mirror' },
      message: /Usage: registry-operator tuf metadata.*--role must be one of: root, targets, snapshot, timestamp, mirrors/,
    },
    {
      name: 'metadata role-name requires targets',
      action: 'metadata',
      args: { 'repository-id': 'signet', role: 'root', 'role-name': 'skill-targets' },
      message: /Usage: registry-operator tuf metadata.*--role-name requires --role targets/,
    },
    {
      name: 'metadata role-name rejects reserved role',
      action: 'metadata',
      args: { 'repository-id': 'signet', role: 'targets', 'role-name': 'root' },
      message: /Usage: registry-operator tuf metadata.*--role-name must be a safe delegated role name/,
    },
    {
      name: 'metadata role-name rejects mirrors top-level role',
      action: 'metadata',
      args: { 'repository-id': 'signet', role: 'targets', 'role-name': 'mirrors' },
      message: /Usage: registry-operator tuf metadata.*--role-name must be a safe delegated role name/,
    },
    {
      name: 'metadata version zero',
      action: 'metadata',
      args: { 'repository-id': 'signet', role: 'root', version: '0' },
      message: /Usage: registry-operator tuf metadata.*--version must be between 1 and 2147483647/,
    },
    {
      name: 'metadata version too high',
      action: 'metadata',
      args: { 'repository-id': 'signet', role: 'root', version: '2147483648' },
      message: /Usage: registry-operator tuf metadata.*--version must be between 1 and 2147483647/,
    },
    {
      name: 'metadata version non-integer',
      action: 'metadata',
      args: { 'repository-id': 'signet', role: 'root', version: '1.5' },
      message: /Usage: registry-operator tuf metadata.*--version must be an integer/,
    },
    {
      name: 'metadata version boolean',
      action: 'metadata',
      args: { 'repository-id': 'signet', role: 'root', version: true },
      message: /Usage: registry-operator tuf metadata.*--version requires a non-empty value/,
    },
    {
      name: 'target-content missing target path',
      action: 'target-content',
      args: { 'repository-id': 'signet' },
      message: /Usage: registry-operator tuf target-content.*missing required --target-path/,
    },
    {
      name: 'target-content parent traversal',
      action: 'target-content',
      args: { 'repository-id': 'signet', 'target-path': '..' },
      message: /Usage: registry-operator tuf target-content.*1-16 safe relative segments/,
    },
    {
      name: 'target-content reserved windows name',
      action: 'target-content',
      args: { 'repository-id': 'signet', 'target-path': 'COM1.json' },
      message: /Usage: registry-operator tuf target-content.*1-16 safe relative segments/,
    },
    {
      name: 'target-content trailing dot',
      action: 'target-content',
      args: { 'repository-id': 'signet', 'target-path': 'file.' },
      message: /Usage: registry-operator tuf target-content.*1-16 safe relative segments/,
    },
    {
      name: 'verify-target missing target path',
      action: 'verify-target',
      args: { 'repository-id': 'signet' },
      message: /Usage: registry-operator tuf verify-target.*missing required --target-path/,
    },
    {
      name: 'verify-target invalid repository id',
      action: 'verify-target',
      args: { 'repository-id': 'x', 'target-path': 'skill-demo-v1.json' },
      message: /Usage: registry-operator tuf verify-target.*--repository-id must be/,
    },
  ];

  for (const testCase of invalidCases) {
    it(`rejects ${testCase.name} without issuing a request or logging`, async () => {
      const { calls, fetchFn } = makeFetch();
      const logs: string[] = [];
      await expect(
        runTufCommand(cfEnv, testCase.action, testCase.args, {
          fetchFn,
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(testCase.message);
      expect(calls).toHaveLength(0);
      expect(logs).toHaveLength(0);
    });
  }
});

describe('runCli tuf dispatch', () => {
  it('dispatches tuf status read-only with env CF Access headers', async () => {
    const payload = { repository_id: 'signet', profile: 'signet-root-targets-v1' };
    const originalFetch = globalThis.fetch;
    const originalLog = console.log;
    const originalApiOrigin = process.env.API_ORIGIN;
    const originalCfId = process.env.SIGNET_CF_ACCESS_CLIENT_ID;
    const originalCfSecret = process.env.SIGNET_CF_ACCESS_CLIENT_SECRET;
    const { calls, fetchFn } = makeFetch({
      'https://api.example.test/v1/tuf/repositories/signet/status': { kind: 'json', body: payload },
    });
    const logs: unknown[] = [];
    globalThis.fetch = fetchFn;
    console.log = (value?: unknown) => {
      logs.push(value);
    };
    process.env.API_ORIGIN = 'https://api.example.test';
    process.env.SIGNET_CF_ACCESS_CLIENT_ID = 'cf-id';
    process.env.SIGNET_CF_ACCESS_CLIENT_SECRET = 'cf-secret';
    try {
      await runCli(['tuf', 'status', '--repository-id', 'signet']);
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

    expect(JSON.parse(String(logs[0]))).toEqual(payload);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://api.example.test/v1/tuf/repositories/signet/status');
    expect(calls[0]?.method).toBe('GET');
    expect(calls[0]?.body).toBeUndefined();
    expect(calls[0]?.headers.get('cf-access-client-id')).toBe('cf-id');
    expect(calls[0]?.headers.get('cf-access-client-secret')).toBe('cf-secret');
    expect(calls[0]?.headers.get('authorization')).toBeNull();
  });
});
