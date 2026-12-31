import { afterEach, describe, expect, it } from 'vitest';
import { sign as signBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import type { AppDependencies } from '../../src/app/dependencies.js';
import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import type { TufTimestampRenewal } from '../../src/contracts/tuf.js';
import type { TufSignerRequest, TufSignerResponse } from '../../../registry/application/ports/tuf-signer.js';
import { canonicalJsonString } from '../../../registry/application/services/canonical-json.js';
import {
  createRootDocument,
  createSnapshotDocument,
  createTargetsDocument,
  createTimestampDocument,
  createTufKey,
  createTufRepositoryWithSnapshotRoles,
  sha256Text,
  type TufTestKey,
} from '../helpers/tuf-fixtures.js';

const tempDirs: string[] = [];
const dbProviders: AppDependencies['db'][] = [];

afterEach(async () => {
  for (const provider of dbProviders.splice(0).reverse()) await provider.close();
  for (const dir of tempDirs.splice(0)) await rm(dir, { recursive: true, force: true });
});

type SignerMode =
  | 'valid'
  | 'wrong-key'
  | 'wrong-request-id'
  | 'http-500'
  | 'invalid-json';

function signTufBytes(key: TufTestKey, signed: unknown): string {
  const bytes = Buffer.from(canonicalJsonString(signed), 'utf8');
  if (key.key.keytype === 'ed25519') {
    return signBytes(null, bytes, key.privateKey).toString('hex');
  }
  throw new Error(`Test signer does not implement ${String(key.key.keytype)}.`);
}

function makeSignerFetch(timestampKey: TufTestKey, mode: SignerMode) {
  const calls: TufSignerRequest[] = [];
  const wrongKey = createTufKey('ed25519');
  const fetchImpl: typeof fetch = async (_input, init) => {
    if (mode === 'http-500') {
      return new Response('unavailable', { status: 500 });
    }
    const request = JSON.parse(String(init?.body)) as TufSignerRequest;
    calls.push(request);
    if (mode === 'invalid-json') {
      return new Response('{not json', { status: 200 });
    }
    if (request.protocol !== 'signet-tuf-signer-v1' || request.role !== 'timestamp') {
      return new Response('bad request', { status: 400 });
    }
    const expectedSha = sha256Text(canonicalJsonString(request.signed));
    if (request.signed_sha256 !== expectedSha) {
      return new Response('bad digest', { status: 400 });
    }
    const signingKey = mode === 'wrong-key' ? wrongKey : timestampKey;
    const response: TufSignerResponse = {
      protocol: 'signet-tuf-signer-v1',
      request_id: mode === 'wrong-request-id' ? 'other-request' : request.request_id,
      signatures: [
        {
          keyid: timestampKey.keyid,
          sig: signTufBytes(signingKey, request.signed),
        },
      ],
      signer: {
        key_refs: ['test-kms://timestamp-key'],
        algorithms: ['ed25519'],
        signed_at: '2026-12-30T12:00:00Z',
      },
    };
    return new Response(JSON.stringify(response), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };
  return { calls, fetchImpl };
}

async function buildRenewalApp(input: {
  fixture?: ReturnType<typeof createTufRepositoryWithSnapshotRoles>;
  signerMode?: SignerMode;
  withSigner?: boolean;
  requirePqc?: boolean;
  extraEnv?: Record<string, string>;
} = {}) {
  const fixture = input.fixture ?? createTufRepositoryWithSnapshotRoles();
  const repositoryId = fixture.root.signed.signet.repository_id;
  const signer = makeSignerFetch(fixture.timestampKey, input.signerMode ?? 'valid');
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-renewal-'));
  tempDirs.push(tmp);
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    AUTH_MODE: 'api_key',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
    REGISTRY_OBJECTS_DIR: path.join(tmp, 'objects'),
    TIME_AWARE_GRAPH_BACKEND: 'memory',
    TIME_AWARE_OBJECTS_DIR: path.join(tmp, 'time-aware-objects'),
    RATE_LIMIT_ENABLED: 'false',
    TUF_ENABLED: 'true',
    TUF_REQUIRE_PQC: input.requirePqc === true ? 'true' : 'false',
    TUF_ROOT_BOOTSTRAP: JSON.stringify({ [repositoryId]: fixture.root.document_sha256 }),
    ...(input.withSigner === false
      ? {}
      : {
          TUF_SIGNER_URL: 'https://signer.example.test/sign',
          TUF_SIGNER_ALLOWED_ORIGINS: 'https://signer.example.test',
          TUF_SIGNER_TOKEN: 'signer-secret-token',
          TUF_SIGNER_TIMEOUT_MS: '1000',
          TUF_SIGNER_MAX_ATTEMPTS: '1',
          TUF_TIMESTAMP_DEFAULT_LIFETIME_SECONDS: '3600',
          TUF_TIMESTAMP_MAX_LIFETIME_SECONDS: '7200',
          TUF_TIMESTAMP_EXPIRING_WITHIN_SECONDS: '1800',
        }),
    ...(input.extraEnv ?? {}),
  });
  const deps = buildAppDependencies(env, {
    tuf_signer_fetch_impl: signer.fetchImpl,
  });
  dbProviders.push(deps.db);
  await deps.ready();
  const app = buildApp(deps);
  const writerCreated = await deps.apiKeys.create({
    owner_label: 'tuf-timestamp-writer',
    scopes: ['tuf:write'],
  });
  const readerCreated = await deps.apiKeys.create({
    owner_label: 'tuf-timestamp-reader',
    scopes: ['read'],
  });
  const writer = { token: writerCreated.token, keyId: writerCreated.metadata.key_id };
  const reader = { token: readerCreated.token, keyId: readerCreated.metadata.key_id };
  return { app, deps, fixture, repositoryId, writer, reader, signer };
}

function headers(token?: string) {
  return {
    'content-type': 'application/json',
    ...(token ? { authorization: `Bearer ${token}` } : {}),
  };
}

async function seedRepository(
  app: ReturnType<typeof buildApp>,
  repositoryId: string,
  fixture: ReturnType<typeof createTufRepositoryWithSnapshotRoles>,
  token: string,
) {
  for (const [action, document] of [
    ['bootstrap', fixture.root.text],
    ['targets', fixture.targets.text],
    ['snapshot', fixture.snapshot.text],
  ] as const) {
    const response = await app.request(
      `/v1/tuf/repositories/${repositoryId}/${action}`,
      { method: 'POST', headers: headers(token), body: document },
    );
    expect(response.status, `${action}: ${await response.clone().text()}`).toBe(201);
  }
}

function renewalRequest(
  app: ReturnType<typeof buildApp>,
  repositoryId: string,
  token: string | undefined,
  body: Record<string, unknown>,
) {
  return app.request(
    `/v1/tuf/repositories/${repositoryId}/timestamp/renew`,
    {
      method: 'POST',
      headers: headers(token),
      body: JSON.stringify(body),
    },
  );
}

describe('TUF online timestamp renewal API', () => {
  it('renews through the external signer seam, skips fresh timestamps, and records expiry posture', async () => {
    const { app, fixture, repositoryId, writer, signer } = await buildRenewalApp();
    await seedRepository(app, repositoryId, fixture, writer.token);

    // No timestamp yet: renewal creates version 1.
    const renewed = await renewalRequest(app, repositoryId, writer.token, {});
    expect(renewed.status, await renewed.clone().text()).toBe(201);
    const body = (await renewed.json()) as TufTimestampRenewal;
    expect(body).toMatchObject({
      repository_id: repositoryId,
      renewed: true,
      skipped: false,
      created: true,
      reason: 'renewed',
      previous_version: null,
      version: 1,
      root_version: 1,
      root_sha256: fixture.root.document_sha256,
      snapshot_version: 1,
      snapshot_sha256: fixture.snapshot.document_sha256,
      lifetime_seconds: 3600,
      max_lifetime_seconds: 7200,
      clamped_by_root: false,
      clamped_by_snapshot: false,
      details: {
        repository_id: repositoryId,
        role: 'timestamp',
        version: 1,
        actor: writer.keyId,
        valid_signature_count: 1,
        threshold: 1,
      },
      signer: {
        key_refs: ['test-kms://timestamp-key'],
        algorithms: ['ed25519'],
        signed_at: '2026-12-30T12:00:00Z',
        valid_signature_count: 1,
        threshold: 1,
      },
    });
    expect(body.expires).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    expect(body.remaining_seconds).toBeGreaterThanOrEqual(3590);
    expect(body.remaining_seconds).toBeLessThanOrEqual(3600);
    expect(signer.calls).toHaveLength(1);
    expect(signer.calls[0]).toMatchObject({
      protocol: 'signet-tuf-signer-v1',
      repository_id: repositoryId,
      role: 'timestamp',
      expires: body.expires,
      keyids: [fixture.timestampKey.keyid],
      threshold: 1,
      require_pqc: false,
    });
    expect(signer.calls[0]!.signed).toMatchObject({
      _type: 'timestamp',
      version: 1,
      expires: body.expires,
      meta: {
        'snapshot.json': {
          version: 1,
          length: Buffer.byteLength(fixture.snapshot.text, 'utf8'),
          hashes: { sha256: fixture.snapshot.document_sha256 },
        },
      },
      signet: {
        repository_id: repositoryId,
        root_version: 1,
        root_sha256: fixture.root.document_sha256,
      },
    });
    expect(typeof signer.calls[0]!.request_id).toBe('string');
    expect(signer.calls[0]!.request_id).toMatch(/^tuf-timestamp-[0-9a-f]{40}$/);

    // The accepted bytes verify and status surfaces expiry warnings.
    const raw = await app.request(`/v1/tuf/repositories/${repositoryId}/timestamp`);
    expect(raw.status).toBe(200);
    const statusResponse = await app.request(`/v1/tuf/repositories/${repositoryId}/status`);
    expect(statusResponse.status).toBe(200);
    const status = (await statusResponse.json()) as {
      timestamp_valid: boolean;
      expiry_posture?: {
        timestamp?: { expires: string; remaining_seconds: number; state: string };
        snapshot?: { state: string };
      };
    };
    expect(status.timestamp_valid).toBe(true);
    expect(status.expiry_posture?.timestamp).toMatchObject({
      expires: body.expires,
      state: 'ok',
    });
    expect(status.expiry_posture?.snapshot?.state).toBe('ok');

    // Fresh timestamp skip: no signer call, no metadata mutation.
    const skipped = await renewalRequest(app, repositoryId, writer.token, {
      min_remaining_seconds: 1800,
    });
    expect(skipped.status).toBe(200);
    await expect(skipped.json()).resolves.toMatchObject({
      renewed: false,
      skipped: true,
      reason: 'timestamp_fresh',
      previous_version: 1,
      version: 1,
      expires: body.expires,
    });
    expect(signer.calls).toHaveLength(1);

    // Explicit lifetime advances version monotonically.
    const advanced = await renewalRequest(app, repositoryId, writer.token, {
      lifetime_seconds: 7200,
    });
    expect(advanced.status, await advanced.clone().text()).toBe(201);
    await expect(advanced.json()).resolves.toMatchObject({
      renewed: true,
      skipped: false,
      created: true,
      reason: 'renewed',
      previous_version: 1,
      version: 2,
      expires: signer.calls[1]!.expires,
      lifetime_seconds: 7200,
      max_lifetime_seconds: 7200,
    });
    expect(signer.calls).toHaveLength(2);

    // Bounded lifetime validation before signer use.
    const tooLong = await renewalRequest(app, repositoryId, writer.token, {
      lifetime_seconds: 7201,
    });
    expect(tooLong.status).toBe(400);
    await expect(tooLong.json()).resolves.toMatchObject({
      error: { code: 'TUF_TIMESTAMP_RENEWAL_INVALID' },
    });
    expect(signer.calls).toHaveLength(2);
  });

  it('enforces authentication and tuf:write scope on renewal', async () => {
    const { app, fixture, repositoryId, writer, reader } = await buildRenewalApp();
    await seedRepository(app, repositoryId, fixture, writer.token);

    const anonymous = await renewalRequest(app, repositoryId, undefined, {});
    expect(anonymous.status).toBe(401);

    const readOnly = await renewalRequest(app, repositoryId, reader.token, {});
    expect(readOnly.status).toBe(403);
    await expect(readOnly.json()).resolves.toMatchObject({
      error: { code: 'INSUFFICIENT_SCOPE' },
    });
  });

  it('leaves timestamp state unchanged on wrong signatures and invalid signer responses', async () => {
    const wrongKey = await buildRenewalApp({ signerMode: 'wrong-key' });
    await seedRepository(wrongKey.app, wrongKey.repositoryId, wrongKey.fixture, wrongKey.writer.token);
    const wrongSignature = await renewalRequest(
      wrongKey.app,
      wrongKey.repositoryId,
      wrongKey.writer.token,
      {},
    );
    expect(wrongSignature.status).toBe(409);
    await expect(wrongSignature.json()).resolves.toMatchObject({
      error: { code: 'TUF_THRESHOLD_NOT_MET' },
    });
    expect(
      (await wrongKey.app.request(`/v1/tuf/repositories/${wrongKey.repositoryId}/timestamp`)).status,
    ).toBe(404);

    const invalidProtocol = await buildRenewalApp({ signerMode: 'wrong-request-id' });
    await seedRepository(
      invalidProtocol.app,
      invalidProtocol.repositoryId,
      invalidProtocol.fixture,
      invalidProtocol.writer.token,
    );
    const mismatched = await renewalRequest(
      invalidProtocol.app,
      invalidProtocol.repositoryId,
      invalidProtocol.writer.token,
      {},
    );
    expect(mismatched.status).toBe(502);
    await expect(mismatched.json()).resolves.toMatchObject({
      error: { code: 'TUF_SIGNER_RESPONSE_INVALID' },
    });
    expect(
      (await invalidProtocol.app.request(`/v1/tuf/repositories/${invalidProtocol.repositoryId}/timestamp`)).status,
    ).toBe(404);

    const invalidJson = await buildRenewalApp({ signerMode: 'invalid-json' });
    await seedRepository(
      invalidJson.app,
      invalidJson.repositoryId,
      invalidJson.fixture,
      invalidJson.writer.token,
    );
    const badJson = await renewalRequest(
      invalidJson.app,
      invalidJson.repositoryId,
      invalidJson.writer.token,
      {},
    );
    expect(badJson.status).toBe(502);
    await expect(badJson.json()).resolves.toMatchObject({
      error: { code: 'TUF_SIGNER_RESPONSE_INVALID' },
    });

    const unavailable = await buildRenewalApp({ signerMode: 'http-500' });
    await seedRepository(
      unavailable.app,
      unavailable.repositoryId,
      unavailable.fixture,
      unavailable.writer.token,
    );
    const failed = await renewalRequest(
      unavailable.app,
      unavailable.repositoryId,
      unavailable.writer.token,
      {},
    );
    expect(failed.status).toBe(502);
    await expect(failed.json()).resolves.toMatchObject({
      error: { code: 'TUF_SIGNER_UNAVAILABLE' },
    });
  });

  it('fails closed when no external signer is configured', async () => {
    const { app, fixture, repositoryId, writer } = await buildRenewalApp({
      withSigner: false,
    });
    await seedRepository(app, repositoryId, fixture, writer.token);
    const response = await renewalRequest(app, repositoryId, writer.token, {});
    expect(response.status).toBe(503);
    await expect(response.json()).resolves.toMatchObject({
      error: { code: 'TUF_SIGNER_NOT_CONFIGURED' },
    });
  });

  it('enforces deployment PQC policy on signer-returned timestamp signatures', async () => {
    const rootKey = createTufKey('ml-dsa-65');
    const targetsKey = createTufKey('ml-dsa-65');
    const snapshotKey = createTufKey('ml-dsa-65');
    const timestampKey = createTufKey('ed25519');
    const root = createRootDocument({
      root_keys: [rootKey],
      targets_keys: [targetsKey],
      snapshot_keys: [snapshotKey],
      timestamp_keys: [timestampKey],
    });
    const targets = createTargetsDocument({ root, targets_keys: [targetsKey] });
    const snapshot = createSnapshotDocument({
      root,
      targets,
      snapshot_keys: [snapshotKey],
    });
    const timestamp = createTimestampDocument({
      root,
      snapshot,
      timestamp_keys: [timestampKey],
    });
    // Make a structurally compatible fixture object for the renewal helper.
    const fixture = {
      rootKey,
      targetsKey,
      snapshotKey,
      timestampKey,
      root,
      targets,
      snapshot,
      timestamp,
    };
    const { app, repositoryId, writer, signer } = await buildRenewalApp({
      fixture: fixture as unknown as ReturnType<typeof createTufRepositoryWithSnapshotRoles>,
      requirePqc: true,
    });
    // Root/targets/snapshot use ML-DSA-65 and pass; timestamp role is classical.
    await seedRepository(
      app,
      repositoryId,
      fixture as unknown as ReturnType<typeof createTufRepositoryWithSnapshotRoles>,
      writer.token,
    );
    const response = await renewalRequest(app, repositoryId, writer.token, {});
    expect(response.status).toBe(409);
    await expect(response.json()).resolves.toMatchObject({
      error: { code: 'TUF_PQC_THRESHOLD_NOT_MET' },
    });
    expect(signer.calls).toHaveLength(1);
    expect(
      (await app.request(`/v1/tuf/repositories/${repositoryId}/timestamp`)).status,
    ).toBe(404);
  });
});

