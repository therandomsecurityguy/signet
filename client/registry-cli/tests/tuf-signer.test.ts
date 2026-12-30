import { createHash, generateKeyPairSync, verify as verifyBytes } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { parseArgs } from '../src/operator.js';
import { runTufCommand } from '../src/tuf.js';
import { startTufLocalSignerServer } from '../src/tuf-signer.js';
import { canonicalJsonString } from '../src/tuf-verify.js';

const tempDirs: string[] = [];
const env = {
  API_ORIGIN: 'https://api.example.test',
  MCP_ORIGIN: 'https://mcp.example.test',
  WEBAPP_ORIGIN: 'https://webapp.example.test',
  REPO_ROOT: '/tmp/signet',
  API_ENV_FILE: '/tmp/api.env',
  WEBAPP_ENV_FILE: '/tmp/webapp.env',
  MCP_ENV_FILE: '/tmp/mcp.env',
} as never;

afterEach(async () => {
  for (const dir of tempDirs.splice(0)) {
    await rm(dir, { recursive: true, force: true });
  }
});

function sha256Hex(value: string | Uint8Array): string {
  return createHash('sha256').update(value).digest('hex');
}

describe('TUF timestamp renewal CLI', () => {
  it('parses tuf timestamp renew and posts bounded input to the API', async () => {
    const parsed = parseArgs([
      'tuf',
      'timestamp',
      'renew',
      '--repository-id',
      'signet-demo',
      '--api-token',
      'agk_renew',
    ]);
    expect(parsed).toMatchObject({ group: 'tuf', action: 'timestamp-renew' });
    const calls: Array<{
      url: string;
      method: string;
      auth: string | null;
      body: unknown;
    }> = [];
    const logs: string[] = [];
    const fetchFn: typeof fetch = async (input, init) => {
      const request = input instanceof Request ? input : new Request(input, init);
      calls.push({
        url: request.url,
        method: request.method,
        auth: request.headers.get('authorization'),
        body: await request.clone().json(),
      });
      return new Response(
        JSON.stringify({
          repository_id: 'signet-demo',
          renewed: true,
          skipped: false,
          created: true,
          reason: 'renewed',
          details: { repository_id: 'signet-demo', role: 'timestamp', version: 2 },
          previous_version: 1,
          version: 2,
          expires: '2030-01-01T01:00:00Z',
          root_version: 1,
          root_sha256: 'a'.repeat(64),
          snapshot_version: 1,
          snapshot_sha256: 'b'.repeat(64),
          lifetime_seconds: 3600,
          max_lifetime_seconds: 7200,
          clamped_by_root: false,
          clamped_by_snapshot: false,
        }),
        { status: 201, headers: { 'content-type': 'application/json' } },
      );
    };
    const result = await runTufCommand(
      env,
      'timestamp-renew',
      {
        'repository-id': 'signet-demo',
        'api-token': 'agk_renew',
        'min-remaining-seconds': '1800',
        'lifetime-seconds': '3600',
      },
      { fetchFn, log: (line) => logs.push(line) },
    );
    expect(result).toMatchObject({
      repository_id: 'signet-demo',
      renewed: true,
      version: 2,
    });
    expect(calls).toEqual([
      {
        url: 'https://api.example.test/v1/tuf/repositories/signet-demo/timestamp/renew',
        method: 'POST',
        auth: 'Bearer agk_renew',
        body: { min_remaining_seconds: 1800, lifetime_seconds: 3600 },
      },
    ]);
    expect(JSON.parse(logs.at(-1)!)).toMatchObject({
      repository_id: 'signet-demo',
      version: 2,
    });
  });

  it('rejects missing or invalid renewal arguments before network access', async () => {
    let called = false;
    const fetchFn: typeof fetch = async () => {
      called = true;
      return new Response('{}', { status: 200 });
    };
    for (const args of [
      { 'api-token': 'tok' },
      { 'repository-id': 'signet-demo' },
      { 'repository-id': 'Bad', 'api-token': 'tok' },
      { 'repository-id': 'signet-demo', 'api-token': 'tok', 'min-remaining-seconds': '-1' },
      { 'repository-id': 'signet-demo', 'api-token': 'tok', 'lifetime-seconds': '0' },
    ]) {
      await expect(
        runTufCommand(env, 'timestamp-renew', args, {
          fetchFn,
          log: () => undefined,
        }),
      ).rejects.toThrow(/Usage:/);
    }
    expect(called).toBe(false);
  });
});

describe('local-dev TUF signer helper', () => {
  it('serves the strict signer protocol over loopback and signs canonical signed bytes', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-local-signer-'));
    tempDirs.push(dir);
    const keyFilePath = path.join(dir, 'signer-key.pem');
    await writeFile(
      keyFilePath,
      privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
      { mode: 0o600 },
    );
    const keyid = 'b'.repeat(64);
    const server = await startTufLocalSignerServer({
      keyFilePath,
      keyid,
      repositoryIds: ['signet-demo'],
      keyRef: 'local-dev-test',
      port: 0,
    });
    try {
      const signed = {
        _type: 'timestamp',
        spec_version: '1.0.37',
        version: 1,
        expires: '2030-01-01T00:00:00Z',
        meta: {
          'snapshot.json': {
            version: 1,
            length: 10,
            hashes: { sha256: 'c'.repeat(64) },
          },
        },
        signet: {
          profile: 'signet-root-targets-v1',
          repository_id: 'signet-demo',
          root_version: 1,
          root_sha256: 'd'.repeat(64),
        },
      };
      const signedBytes = Buffer.from(canonicalJsonString(signed), 'utf8');
      const request = {
        protocol: 'signet-tuf-signer-v1',
        request_id: 'tuf-timestamp-test-1',
        repository_id: 'signet-demo',
        role: 'timestamp',
        signed,
        signed_sha256: sha256Hex(signedBytes),
        expires: '2030-01-01T00:00:00Z',
        keyids: [keyid],
        threshold: 1,
        require_pqc: false,
      };
      const response = await fetch(server.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(request),
      });
      expect(response.status).toBe(200);
      const body = (await response.json()) as {
        protocol: string;
        request_id: string;
        signatures: Array<{ keyid: string; sig: string }>;
        signer: { key_refs: string[]; algorithms: string[]; signed_at: string };
      };
      expect(body).toMatchObject({
        protocol: 'signet-tuf-signer-v1',
        request_id: 'tuf-timestamp-test-1',
        signatures: [{ keyid }],
        signer: {
          key_refs: ['local-dev-test'],
          algorithms: ['ed25519'],
        },
      });
      expect(
        verifyBytes(
          null,
          signedBytes,
          publicKey,
          Buffer.from(body.signatures[0]!.sig, 'hex'),
        ),
      ).toBe(true);

      const unauthorized = await fetch(server.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ...request, repository_id: 'other-demo' }),
      });
      expect(unauthorized.status).toBe(400);
      const badDigest = await fetch(server.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ...request, signed_sha256: 'e'.repeat(64) }),
      });
      expect(badDigest.status).toBe(400);
      const wrongPath = await fetch(server.url.replace('/sign', '/other'), {
        method: 'POST',
        body: '{}',
      });
      expect(wrongPath.status).toBe(404);
    } finally {
      await server.close();
    }
  });

  it('rejects non-loopback binding and invalid repository configuration', async () => {
    await expect(
      startTufLocalSignerServer({
        keyFilePath: '/nonexistent/key.pem',
        keyid: 'b'.repeat(64),
        repositoryIds: ['signet-demo'],
        host: '0.0.0.0',
      }),
    ).rejects.toThrow(/loopback/);
    await expect(
      startTufLocalSignerServer({
        keyFilePath: '/nonexistent/key.pem',
        keyid: 'b'.repeat(64),
        repositoryIds: ['Bad'],
      }),
    ).rejects.toThrow(/repository IDs/);
  });
});
