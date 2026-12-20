import { afterEach, describe, expect, it } from 'vitest';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import type { AppDependencies } from '../../src/app/dependencies.js';
import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import type {
  TufMetadataAccepted,
  TufTargetVerification,
} from '../../src/contracts/tuf.js';
import type { PublicationEnvelope, PublicationVerification } from '../../src/contracts/publication/envelope.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import type { DbProvider } from '../../src/infrastructure/persistence/db-provider.js';
import type { TufRootSigned } from '../../../registry/application/ports/tuf-metadata.js';
import { canonicalJsonString } from '../../../registry/application/services/canonical-json.js';
import { TUF_METADATA_LIMITS } from '../../../registry/application/services/tuf-metadata-format.js';
import {
  TUF_REPOSITORY_ID,
  TUF_ROOT_EXPIRES,
  createPublicationTarget,
  createRootDocument,
  createSnapshotDocument,
  createTargetsDocument,
  createTimestampDocument,
  createTufKey,
  createTufRepository,
  createTufRepositoryWithSnapshotRoles,
  sha256Text,
  type TufTestDocument,
} from '../helpers/tuf-fixtures.js';

const tempDirs: string[] = [];
const dbProviders: DbProvider[] = [];
const PUBLICATION_TARGET_PATH = 'skill-publication.json';
const ROTATED_ROOT_EXPIRES = '2099-01-03T03:04:05Z';

type TestApp = ReturnType<typeof buildApp>;
type TufWriteAction = 'bootstrap' | 'root' | 'targets' | 'snapshot' | 'timestamp';

afterEach(async () => {
  for (const provider of dbProviders.splice(0).reverse()) await provider.close();
  for (const dir of tempDirs.splice(0)) await rm(dir, { recursive: true, force: true });
});

async function buildTufApp(input: {
  root: TufTestDocument<TufRootSigned>;
  enabled?: boolean;
}) {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-http-'));
  tempDirs.push(tmp);
  const objectsDir = path.join(tmp, 'objects');
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    AUTH_MODE: 'api_key',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
    REGISTRY_OBJECTS_DIR: objectsDir,
    TIME_AWARE_GRAPH_BACKEND: 'memory',
    TIME_AWARE_OBJECTS_DIR: path.join(tmp, 'time-aware-objects'),
    RATE_LIMIT_ENABLED: 'false',
    TUF_ENABLED: input.enabled === false ? 'false' : 'true',
    TUF_ROOT_BOOTSTRAP: JSON.stringify({
      [input.root.signed.signet.repository_id]: input.root.document_sha256,
    }),
  });
  const deps = buildAppDependencies(env);
  dbProviders.push(deps.db);
  await deps.ready();
  return { app: buildApp(deps), deps, objectsDir };
}

async function createScopedKey(deps: AppDependencies, ownerLabel: string, scopes: string[]) {
  const created = await deps.apiKeys.create({ owner_label: ownerLabel, scopes });
  return { token: created.token, keyId: created.metadata.key_id };
}

function headers(token?: string, extra: Record<string, string> = {}): Record<string, string> {
  return {
    'content-type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...extra,
  };
}

async function postTuf(
  app: TestApp,
  repositoryId: string,
  action: TufWriteAction,
  token: string | undefined,
  document: string | Uint8Array,
  extraHeaders: Record<string, string> = {},
) {
  return await app.request(`/v1/tuf/repositories/${repositoryId}/${action}`, {
    method: 'POST',
    headers: headers(token, extraHeaders),
    body: document,
  });
}

async function postJson(
  app: TestApp,
  requestPath: string,
  token: string | undefined,
  body: unknown,
) {
  return await app.request(requestPath, {
    method: 'POST',
    headers: headers(token),
    body: JSON.stringify(body),
  });
}

async function expectStatus(response: Response, status: number, label: string): Promise<void> {
  if (response.status !== status) {
    const body = await response.clone().text();
    expect(response.status, `${label}: ${body}`).toBe(status);
  }
}

async function expectHttpError(response: Response, status: number, code: string): Promise<void> {
  await expectStatus(response, status, code);
  await expect(response.json()).resolves.toMatchObject({ error: { code } });
}

function sha256Bytes(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function contentDigest(text: string): string {
  return `sha-256=:${Buffer.from(sha256Text(text), 'hex').toString('base64')}:`;
}

async function expectRawMetadata(app: TestApp, requestPath: string, expectedText: string): Promise<Buffer> {
  const response = await app.request(requestPath);
  await expectStatus(response, 200, `GET ${requestPath}`);
  expect(response.headers.get('content-digest')).toBe(contentDigest(expectedText));
  expect(response.headers.get('x-signet-digest-verified')).toBe('true');
  expect(response.headers.get('content-length')).toBe(String(Buffer.byteLength(expectedText, 'utf8')));
  const bytes = Buffer.from(await response.arrayBuffer());
  expect(bytes.toString('utf8')).toBe(expectedText);
  return bytes;
}

async function bootstrap(
  app: TestApp,
  repositoryId: string,
  root: TufTestDocument<TufRootSigned>,
  token: string,
): Promise<TufMetadataAccepted> {
  const response = await postTuf(app, repositoryId, 'bootstrap', token, root.text);
  await expectStatus(response, 201, 'bootstrap root');
  return await response.json() as TufMetadataAccepted;
}

async function verifyTarget(app: TestApp, repositoryId: string, targetPath = PUBLICATION_TARGET_PATH) {
  const response = await app.request(`/v1/tuf/repositories/${repositoryId}/verify/${targetPath}`);
  await expectStatus(response, 200, `verify ${targetPath}`);
  return await response.json() as TufTargetVerification;
}

async function publishSkill(
  app: TestApp,
  skillKey: string,
  token: string,
  signPublication = true,
): Promise<{ envelope: PublicationEnvelope; frozenBytes: Buffer; artifactDigests: string[] }> {
  const skillPath = `/v1/skills/${encodeURIComponent(skillKey)}`;
  const draft = await postJson(app, `${skillPath}/drafts`, token, {
    author: 'tuf-integration',
    description: 'Frozen publication used by the TUF HTTP integration slice',
    artifact: {
      content: `# ${skillKey}\n\nThis artifact must remain bound to its frozen publication envelope.\n`,
      encoding: 'utf8',
      media_type: 'text/markdown',
      original_path: `skills/${skillKey}.md`,
    },
  });
  await expectStatus(draft, 200, 'create skill draft');

  for (const action of ['validate', 'publish']) {
    const response = await postJson(app, `${skillPath}/versions/1/${action}`, token, {
      author: 'tuf-integration',
    });
    await expectStatus(response, 200, `${action} skill`);
  }

  const envelopeResponse = await app.request(`${skillPath}/versions/1/publication-envelope`);
  await expectStatus(envelopeResponse, 200, 'read frozen publication envelope');
  const envelope = await envelopeResponse.json() as PublicationEnvelope;
  const envelopeSha256 = envelope.publication_envelope_sha256;
  expect(envelopeSha256).toMatch(/^[0-9a-f]{64}$/);

  const artifactResponse = await app.request(`/v1/artifacts/${envelopeSha256}`);
  await expectStatus(artifactResponse, 200, 'read frozen publication envelope bytes');
  const frozenBytes = Buffer.from(await artifactResponse.arrayBuffer());
  expect(sha256Text(frozenBytes.toString('utf8'))).toBe(envelopeSha256);

  const artifactDigests = envelope.artifacts
    .map((artifact) => artifact.sha256)
    .filter((digest): digest is string => typeof digest === 'string');
  expect(artifactDigests.length).toBeGreaterThan(0);

  if (signPublication) {
    // Keep this a genuinely verified publication rather than relying on the
    // empty-signature-list behavior of publication verification.
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const keyRef = `kms://tuf-integration/${skillKey}`;
    const registerKey = await postJson(app, '/v1/public-keys', token, {
      key_ref: keyRef,
      algorithm: 'ed25519',
      public_key_pem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      owner: 'tuf-integration',
    });
    await expectStatus(registerKey, 201, 'register publication verification key');

    const signature = `base64:${sign(null, Buffer.from(envelope.canonical_json, 'utf8'), privateKey).toString('base64')}`;
    const attachSignature = await postJson(app, `${skillPath}/versions/1/signatures`, token, {
      signer: 'tuf-integration',
      key_ref: keyRef,
      algorithm: 'ed25519',
      signed_payload: 'canonical_json',
      signature,
    });
    await expectStatus(attachSignature, 200, 'attach publication signature');

    const verificationResponse = await app.request(`${skillPath}/versions/1/verification`);
    await expectStatus(verificationResponse, 200, 'verify signed publication');
    const verification = await verificationResponse.json() as PublicationVerification;
    expect(verification).toMatchObject({
      verification_status: 'verified',
      publication_envelope_artifact_sha256_matches: true,
      all_detached_signatures_verified: true,
    });
  }

  return { envelope, frozenBytes, artifactDigests };
}

async function acceptPublicationTargets(input: {
  app: TestApp;
  token: string;
  fixture: ReturnType<typeof createTufRepository>;
  publication: Awaited<ReturnType<typeof publishSkill>>;
  repositoryId?: string;
}) {
  const repositoryId = input.repositoryId ?? input.fixture.root.signed.signet.repository_id;
  const publication = input.publication;
  const target = createPublicationTarget({
    repository_id: repositoryId,
    publication_urn: publication.envelope.publication_urn,
    publication_version: 1,
    envelope_sha256: publication.envelope.publication_envelope_sha256!,
    envelope_length: publication.frozenBytes.byteLength,
    artifact_sha256: publication.artifactDigests,
  });
  const targets = createTargetsDocument({
    root: input.fixture.root,
    targets_keys: [input.fixture.targetsKey],
    targets: { [PUBLICATION_TARGET_PATH]: target },
  });
  const response = await postTuf(input.app, repositoryId, 'targets', input.token, targets.text);
  await expectStatus(response, 201, 'submit publication targets');
  return { targets, target };
}

async function withCorruptedCasObject(
  objectsDir: string,
  sha256: string,
  assertions: () => Promise<void>,
): Promise<void> {
  const objectPath = path.join(objectsDir, sha256.slice(0, 2), sha256);
  const original = await readFile(objectPath);
  const corrupted = Buffer.from(original);
  corrupted.writeUInt8(corrupted.readUInt8(0) ^ 0xff, 0);
  try {
    await writeFile(objectPath, corrupted);
    await assertions();
  } finally {
    await writeFile(objectPath, original);
  }
}

describe('TUF root/targets HTTP integration', () => {
  it('returns 503 when disabled and denies unauthenticated writes', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root, enabled: false });
    const writer = await createScopedKey(deps, 'disabled-tuf-writer', ['tuf:write']);

    for (const action of ['bootstrap', 'root', 'targets'] as const) {
      await expectHttpError(
        await postTuf(app, TUF_REPOSITORY_ID, action, undefined, action === 'targets' ? fixture.targets.text : fixture.root.text),
        401,
        'AUTH_UNAUTHENTICATED',
      );
    }

    // The public read posture is also unavailable when the feature is off.
    await expectHttpError(await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`), 503, 'TUF_DISABLED');
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'bootstrap', writer.token, fixture.root.text),
      503,
      'TUF_DISABLED',
    );
  });

  it('enforces the exact bootstrap digest, preserves raw root bytes, and replays identically', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-bootstrap-writer', ['tuf:write']);

    // A semantically identical document is still the wrong out-of-band pin.
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'bootstrap', writer.token, `${fixture.root.text}\n`),
      409,
      'TUF_BOOTSTRAP_DIGEST_MISMATCH',
    );

    const first = await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, writer.token);
    expect(first).toMatchObject({
      created: true,
      details: {
        repository_id: TUF_REPOSITORY_ID,
        role: 'root',
        version: 1,
        actor: writer.keyId,
        document_sha256: fixture.root.document_sha256,
        signed_sha256: sha256Text(canonicalJsonString(fixture.root.signed)),
        length: Buffer.byteLength(fixture.root.text, 'utf8'),
        valid_signature_count: 1,
        threshold: 1,
      },
    });

    const replayResponse = await postTuf(app, TUF_REPOSITORY_ID, 'bootstrap', writer.token, fixture.root.text);
    await expectStatus(replayResponse, 200, 'identical bootstrap replay');
    const replay = await replayResponse.json() as TufMetadataAccepted;
    expect(replay).toEqual({ ...first, created: false });

    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/root`, fixture.root.text);
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/root/1`, fixture.root.text);

    const statusResponse = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(statusResponse, 200, 'read repository status');
    await expect(statusResponse.json()).resolves.toMatchObject({
      repository_id: TUF_REPOSITORY_ID,
      root_valid: true,
      targets_valid: false,
      root: { version: 1, document_sha256: fixture.root.document_sha256 },
    });
  });

  it('pins raw wire bytes and rejects BOM-prefixed or malformed-UTF-8 uploads', async () => {
    const fixture = createTufRepository();
    const malformedUtf8 = Buffer.concat([
      Buffer.from(fixture.root.text.slice(0, -1)),
      Buffer.from(',"transport_extension":"'),
      Buffer.from([0xc3, 0x28]),
      Buffer.from('"}'),
    ]);
    const malformedApp = await buildTufApp({
      root: { ...fixture.root, document_sha256: sha256Bytes(malformedUtf8) },
    });
    const writer = await createScopedKey(malformedApp.deps, 'tuf-wire-bytes-writer', ['tuf:write']);
    await expectHttpError(
      await postTuf(malformedApp.app, TUF_REPOSITORY_ID, 'bootstrap', writer.token, malformedUtf8),
      400,
      'TUF_DOCUMENT_ENCODING_INVALID',
    );
    const db = await malformedApp.deps.db.getDb();
    const audit = await db.all<Array<{ input_preview_redacted: string }>>(
      "SELECT input_preview_redacted FROM audit_events WHERE event_type = 'api_write' AND path = ? AND error_code = 'TUF_DOCUMENT_ENCODING_INVALID'",
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/bootstrap`,
    );
    expect(JSON.parse(audit[0]!.input_preview_redacted)).toMatchObject({
      document_sha256: sha256Bytes(malformedUtf8),
      document_length: malformedUtf8.byteLength,
    });

    const bomPrefixed = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(fixture.root.text)]);
    const bomApp = await buildTufApp({
      root: { ...fixture.root, document_sha256: sha256Bytes(bomPrefixed) },
    });
    const bomWriter = await createScopedKey(bomApp.deps, 'tuf-bom-writer', ['tuf:write']);
    await expectHttpError(
      await postTuf(bomApp.app, TUF_REPOSITORY_ID, 'bootstrap', bomWriter.token, bomPrefixed),
      400,
      'TUF_DOCUMENT_JSON_INVALID',
    );
  });

  it('rejects oversized TUF request bodies before JSON validation and audits the denial', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-body-limit-writer', ['tuf:write']);
    const oversized = Buffer.alloc(TUF_METADATA_LIMITS.max_document_bytes + 1, 0x20);
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'bootstrap', writer.token, oversized),
      413,
      'TUF_DOCUMENT_TOO_LARGE',
    );
    const db = await deps.db.getDb();
    const audits = await db.all<Array<{ error_code: string }>>(
      "SELECT error_code FROM audit_events WHERE event_type = 'api_write' AND path = ? AND error_code = 'TUF_DOCUMENT_TOO_LARGE'",
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/bootstrap`,
    );
    expect(audits).toHaveLength(1);
  });

  it('returns not-found for inherited target names and rejects ambiguous paths', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-target-path-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, writer.token);
    await expectStatus(await postTuf(app, TUF_REPOSITORY_ID, 'targets', writer.token, fixture.targets.text), 201, 'publish empty targets');

    for (const path of ['constructor', 'toString']) {
      await expectHttpError(
        await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/target-content/${path}`),
        404,
        'TUF_TARGET_NOT_FOUND',
      );
      await expectHttpError(
        await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/verify/${path}`),
        404,
        'TUF_TARGET_NOT_FOUND',
      );
    }
    await expectHttpError(
      await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/target-content/a..b`),
      400,
      'VALIDATION_ERROR',
    );
  });

  it('enforces root version progression, both signature thresholds, and expiry regression', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-root-rotation-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, writer.token);
    const newRootKey = createTufKey();
    const rotatedKeys = [fixture.rootKey, newRootKey];

    const skippedVersion = createRootDocument({
      version: 3,
      root_keys: rotatedKeys,
      targets_keys: [fixture.targetsKey],
      signers: [fixture.rootKey],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'root', writer.token, skippedVersion.text),
      409,
      'TUF_VERSION_ROLLBACK',
    );

    const oldKeyOnly = createRootDocument({
      version: 2,
      root_keys: rotatedKeys,
      root_threshold: 2,
      targets_keys: [fixture.targetsKey],
      signers: [fixture.rootKey],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'root', writer.token, oldKeyOnly.text),
      409,
      'TUF_THRESHOLD_NOT_MET',
    );

    const newKeyOnly = createRootDocument({
      version: 2,
      root_keys: rotatedKeys,
      root_threshold: 2,
      targets_keys: [fixture.targetsKey],
      signers: [newRootKey],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'root', writer.token, newKeyOnly.text),
      409,
      'TUF_THRESHOLD_NOT_MET',
    );

    // A new root that satisfies only its own threshold (e.g. a fresh key
    // replacing the old root role) must still be rejected without signatures
    // meeting the old root role's threshold over the new signed bytes.
    const unilateralRoot = createRootDocument({
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      root_keys: [newRootKey],
      root_threshold: 1,
      targets_keys: [fixture.targetsKey],
      signers: [newRootKey],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'root', writer.token, unilateralRoot.text),
      409,
      'TUF_THRESHOLD_NOT_MET',
    );

    const dualThreshold = createRootDocument({
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      root_keys: rotatedKeys,
      root_threshold: 2,
      targets_keys: [fixture.targetsKey],
      signers: rotatedKeys,
    });
    const rotatedResponse = await postTuf(app, TUF_REPOSITORY_ID, 'root', writer.token, dualThreshold.text);
    await expectStatus(rotatedResponse, 201, 'dual-threshold root rotation');
    await expect(rotatedResponse.json()).resolves.toMatchObject({
      created: true,
      details: { version: 2, valid_signature_count: 2, threshold: 2 },
    });

    const expiryRegression = createRootDocument({
      version: 3,
      expires: TUF_ROOT_EXPIRES,
      root_keys: rotatedKeys,
      root_threshold: 2,
      targets_keys: [fixture.targetsKey],
      signers: rotatedKeys,
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'root', writer.token, expiryRegression.text),
      409,
      'TUF_ROOT_EXPIRY_REGRESSION',
    );

    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/root/1`, fixture.root.text);
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/root`, dualThreshold.text);
  });

  it('accepts a root rotation signed by both the old and new root roles', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-cross-signed-rotation-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, writer.token);
    const newRootKey = createTufKey();

    const crossSigned = createRootDocument({
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      root_keys: [newRootKey],
      root_threshold: 1,
      targets_keys: [fixture.targetsKey],
      signers: [fixture.rootKey, newRootKey],
    });
    const response = await postTuf(app, TUF_REPOSITORY_ID, 'root', writer.token, crossSigned.text);
    await expectStatus(response, 201, 'cross-signed root rotation');
    await expect(response.json()).resolves.toMatchObject({
      created: true,
      details: { version: 2, valid_signature_count: 1, threshold: 1 },
    });
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/root`, crossSigned.text);
  });

  it('leaves exactly one winner for concurrent conflicting same-version rotations', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-concurrent-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, writer.token);

    const firstNewKey = createTufKey();
    const secondNewKey = createTufKey();
    const first = createRootDocument({
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      root_keys: [fixture.rootKey, firstNewKey],
      root_threshold: 2,
      targets_keys: [fixture.targetsKey],
      signers: [fixture.rootKey, firstNewKey],
    });
    const second = createRootDocument({
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      root_keys: [fixture.rootKey, secondNewKey],
      root_threshold: 2,
      targets_keys: [fixture.targetsKey],
      signers: [fixture.rootKey, secondNewKey],
    });
    expect(first.document_sha256).not.toBe(second.document_sha256);

    const responses = await Promise.all([
      postTuf(app, TUF_REPOSITORY_ID, 'root', writer.token, first.text),
      postTuf(app, TUF_REPOSITORY_ID, 'root', writer.token, second.text),
    ]);
    const results = await Promise.all(responses.map(async (response) => ({
      status: response.status,
      body: await response.json() as TufMetadataAccepted | { error: { code: string; message: string } },
    })));
    expect(results.map((result) => result.status).sort()).toEqual([201, 409]);

    const winner = results.find((result) => result.status === 201);
    const loser = results.find((result) => result.status === 409);
    if (!winner || !('details' in winner.body) || !loser || !('error' in loser.body)) {
      throw new Error('Concurrent rotation did not produce one accepted document and one conflict.');
    }
    expect(winner.body).toMatchObject({ created: true, details: { version: 2, threshold: 2 } });
    expect(loser.body.error.code).toBe('TUF_VERSION_CONFLICT');
    const winningDocument = winner.body.details.document_sha256 === first.document_sha256 ? first : second;
    expect(winner.body.details.document_sha256).toBe(winningDocument.document_sha256);
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/root`, winningDocument.text);

    const statusResponse = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(statusResponse, 200, 'read status after concurrent rotation');
    await expect(statusResponse.json()).resolves.toMatchObject({
      root_valid: true,
      root: { version: 2, document_sha256: winningDocument.document_sha256 },
    });
  });

  it('requires the snapshot/timestamp chain for target reads and verification when roles are configured', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-chain-writer', ['tuf:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-chain-skill-writer', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);

    const initialStatus = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(initialStatus, 200, 'initial status with optional roles');
    await expect(initialStatus.json()).resolves.toMatchObject({
      root_valid: true,
      targets_valid: false,
      snapshot_valid: false,
      timestamp_valid: false,
      root: { version: 1 },
    });

    const publication = await publishSkill(app, 'tuf-chain-publication', skillWriter.token);
    const target = createPublicationTarget({
      repository_id: TUF_REPOSITORY_ID,
      publication_urn: publication.envelope.publication_urn,
      publication_version: 1,
      envelope_sha256: publication.envelope.publication_envelope_sha256!,
      envelope_length: publication.frozenBytes.byteLength,
      artifact_sha256: publication.artifactDigests,
    });
    const targets = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, targets.text),
      201,
      'submit targets under chain root',
    );
    expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({
      valid: false,
      reason: 'TUF_SNAPSHOT_METADATA_NOT_FOUND',
    });
    await expectHttpError(
      await app.request(
        `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/target-content/${PUBLICATION_TARGET_PATH}`,
      ),
      404,
      'TUF_SNAPSHOT_METADATA_NOT_FOUND',
    );

    const snapshot = createSnapshotDocument({
      root: fixture.root,
      targets,
      snapshot_keys: [fixture.snapshotKey],
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', tufWriter.token, snapshot.text),
      201,
      'submit snapshot',
    );
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/snapshot`, snapshot.text);
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/snapshot/1`, snapshot.text);
    const snapshotStatus = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(snapshotStatus, 200, 'status after snapshot before timestamp');
    await expect(snapshotStatus.json()).resolves.toMatchObject({
      root_valid: true,
      targets_valid: true,
      snapshot_valid: true,
      timestamp_valid: false,
    });
    expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({
      valid: false,
      reason: 'TUF_TIMESTAMP_METADATA_NOT_FOUND',
    });

    const timestamp = createTimestampDocument({
      root: fixture.root,
      snapshot,
      timestamp_keys: [fixture.timestampKey],
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', tufWriter.token, timestamp.text),
      201,
      'submit timestamp',
    );
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/timestamp`, timestamp.text);
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/timestamp/1`, timestamp.text);
    const finalStatus = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(finalStatus, 200, 'status after full chain');
    await expect(finalStatus.json()).resolves.toMatchObject({
      root_valid: true,
      targets_valid: true,
      snapshot_valid: true,
      timestamp_valid: true,
      snapshot: { role: 'snapshot', version: 1 },
      timestamp: { role: 'timestamp', version: 1 },
    });
    expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({
      valid: true,
      reason: 'verified',
      publication_urn: publication.envelope.publication_urn,
    });
    await expectStatus(
      await app.request(
        `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/target-content/${PUBLICATION_TARGET_PATH}`,
      ),
      200,
      'read target through full snapshot/timestamp chain',
    );

    // A newer target set requires a new snapshot and timestamp before target
    // reads or verification become valid again.
    const newTargets = createTargetsDocument({
      root: fixture.root,
      version: 2,
      targets_keys: [fixture.targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, newTargets.text),
      201,
      'submit targets v2',
    );
    expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({
      valid: false,
      reason: 'TUF_SNAPSHOT_TARGETS_MISMATCH',
    });
    const staleTimestamp = createTimestampDocument({
      root: fixture.root,
      snapshot,
      version: 2,
      timestamp_keys: [fixture.timestampKey],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', tufWriter.token, staleTimestamp.text),
      409,
      'TUF_SNAPSHOT_TARGETS_MISMATCH',
    );
  });

  it('invalidates a snapshot/timestamp chain on root rotation until reissued under the new root', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-chain-rotation-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, writer.token);
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', writer.token, fixture.targets.text),
      201,
      'submit targets v1',
    );
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', writer.token, fixture.snapshot.text),
      201,
      'submit snapshot v1',
    );
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', writer.token, fixture.timestamp.text),
      201,
      'submit timestamp v1',
    );

    const newRootKey = createTufKey();
    const rotatedRoot = createRootDocument({
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      root_keys: [fixture.rootKey, newRootKey],
      root_threshold: 2,
      targets_keys: [fixture.targetsKey],
      snapshot_keys: [fixture.snapshotKey],
      timestamp_keys: [fixture.timestampKey],
      signers: [fixture.rootKey, newRootKey],
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'root', writer.token, rotatedRoot.text),
      201,
      'rotate root with snapshot/timestamp roles',
    );
    const staleStatus = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(staleStatus, 200, 'status after chain root rotation');
    await expect(staleStatus.json()).resolves.toMatchObject({
      root_valid: true,
      targets_valid: false,
      snapshot_valid: false,
      timestamp_valid: false,
      root: { version: 2 },
    });

    const rotatedTargets = createTargetsDocument({
      root: rotatedRoot,
      version: 2,
      targets_keys: [fixture.targetsKey],
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', writer.token, rotatedTargets.text),
      201,
      'resubmit targets under rotated root',
    );
    const rotatedSnapshot = createSnapshotDocument({
      root: rotatedRoot,
      targets: rotatedTargets,
      version: 2,
      snapshot_keys: [fixture.snapshotKey],
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', writer.token, rotatedSnapshot.text),
      201,
      'resubmit snapshot under rotated root',
    );
    const rotatedTimestamp = createTimestampDocument({
      root: rotatedRoot,
      snapshot: rotatedSnapshot,
      version: 2,
      timestamp_keys: [fixture.timestampKey],
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', writer.token, rotatedTimestamp.text),
      201,
      'resubmit timestamp under rotated root',
    );
    const recoveredStatus = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(recoveredStatus, 200, 'status after chain repair');
    await expect(recoveredStatus.json()).resolves.toMatchObject({
      root_valid: true,
      targets_valid: true,
      snapshot_valid: true,
      timestamp_valid: true,
      root: { version: 2 },
      targets: { version: 2 },
      snapshot: { version: 2 },
      timestamp: { version: 2 },
    });
  });

  it('rejects snapshot/timestamp role misuse, binding mismatches, rollback, and expiry violations', async () => {
    const legacy = createTufRepository();
    const legacyApp = await buildTufApp({ root: legacy.root });
    const legacyWriter = await createScopedKey(legacyApp.deps, 'tuf-legacy-writer', ['tuf:write']);
    await bootstrap(legacyApp.app, TUF_REPOSITORY_ID, legacy.root, legacyWriter.token);
    await expectStatus(
      await postTuf(legacyApp.app, TUF_REPOSITORY_ID, 'targets', legacyWriter.token, legacy.targets.text),
      201,
      'submit legacy targets',
    );
    const legacySnapshot = createSnapshotDocument({
      root: legacy.root,
      targets: legacy.targets,
      snapshot_keys: [legacy.targetsKey],
    });
    await expectHttpError(
      await postTuf(legacyApp.app, TUF_REPOSITORY_ID, 'snapshot', legacyWriter.token, legacySnapshot.text),
      409,
      'TUF_SNAPSHOT_ROLE_NOT_CONFIGURED',
    );
    const legacyTimestamp = createTimestampDocument({
      root: legacy.root,
      snapshot: legacySnapshot,
      timestamp_keys: [legacy.targetsKey],
    });
    await expectHttpError(
      await postTuf(legacyApp.app, TUF_REPOSITORY_ID, 'timestamp', legacyWriter.token, legacyTimestamp.text),
      409,
      'TUF_TIMESTAMP_ROLE_NOT_CONFIGURED',
    );

    const fixture = createTufRepositoryWithSnapshotRoles();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-chain-errors-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, writer.token);
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', writer.token, fixture.targets.text),
      201,
      'submit targets',
    );

    const wrongRootBindingSnapshot = createSnapshotDocument({
      root: fixture.root,
      targets: fixture.targets,
      snapshot_keys: [fixture.snapshotKey],
      root_binding: { root_version: 2, root_sha256: fixture.root.document_sha256 },
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', writer.token, wrongRootBindingSnapshot.text),
      409,
      'TUF_SNAPSHOT_ROOT_MISMATCH',
    );
    const wrongTargetsMeta = createSnapshotDocument({
      root: fixture.root,
      targets: fixture.targets,
      snapshot_keys: [fixture.snapshotKey],
      targets_meta: { sha256: '00'.repeat(32) },
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', writer.token, wrongTargetsMeta.text),
      409,
      'TUF_SNAPSHOT_TARGETS_MISMATCH',
    );
    const outlivingSnapshot = createSnapshotDocument({
      root: fixture.root,
      targets: fixture.targets,
      snapshot_keys: [fixture.snapshotKey],
      expires: '2099-01-03T03:04:05Z',
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', writer.token, outlivingSnapshot.text),
      409,
      'TUF_SNAPSHOT_EXPIRY_INVALID',
    );
    const wrongSignerSnapshot = createSnapshotDocument({
      root: fixture.root,
      targets: fixture.targets,
      snapshot_keys: [fixture.snapshotKey],
      signers: [fixture.timestampKey],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', writer.token, wrongSignerSnapshot.text),
      409,
      'TUF_THRESHOLD_NOT_MET',
    );
    const snapshot = createSnapshotDocument({
      root: fixture.root,
      targets: fixture.targets,
      snapshot_keys: [fixture.snapshotKey],
    });
    const acceptedSnapshot = await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', writer.token, snapshot.text);
    await expectStatus(acceptedSnapshot, 201, 'submit snapshot');
    const snapshotReplay = await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', writer.token, snapshot.text);
    await expectStatus(snapshotReplay, 200, 'identical snapshot replay');
    await expect(snapshotReplay.json()).resolves.toMatchObject({ created: false });
    const skippedSnapshot = createSnapshotDocument({
      root: fixture.root,
      targets: fixture.targets,
      version: 3,
      snapshot_keys: [fixture.snapshotKey],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', writer.token, skippedSnapshot.text),
      409,
      'TUF_VERSION_ROLLBACK',
    );

    const wrongRootBindingTimestamp = createTimestampDocument({
      root: fixture.root,
      snapshot,
      timestamp_keys: [fixture.timestampKey],
      root_binding: { root_version: 2, root_sha256: fixture.root.document_sha256 },
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', writer.token, wrongRootBindingTimestamp.text),
      409,
      'TUF_TIMESTAMP_ROOT_MISMATCH',
    );
    const wrongSnapshotMeta = createTimestampDocument({
      root: fixture.root,
      snapshot,
      timestamp_keys: [fixture.timestampKey],
      snapshot_meta: { sha256: '00'.repeat(32) },
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', writer.token, wrongSnapshotMeta.text),
      409,
      'TUF_TIMESTAMP_SNAPSHOT_MISMATCH',
    );
    const outlivingTimestamp = createTimestampDocument({
      root: fixture.root,
      snapshot,
      timestamp_keys: [fixture.timestampKey],
      expires: '2098-06-01T00:00:01Z',
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', writer.token, outlivingTimestamp.text),
      409,
      'TUF_TIMESTAMP_EXPIRY_INVALID',
    );
    const wrongSignerTimestamp = createTimestampDocument({
      root: fixture.root,
      snapshot,
      timestamp_keys: [fixture.timestampKey],
      signers: [fixture.snapshotKey],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', writer.token, wrongSignerTimestamp.text),
      409,
      'TUF_THRESHOLD_NOT_MET',
    );
    const expiredTimestamp = createTimestampDocument({
      root: fixture.root,
      snapshot,
      timestamp_keys: [fixture.timestampKey],
      expires: '2020-01-01T00:00:00Z',
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', writer.token, expiredTimestamp.text),
      409,
      'TUF_METADATA_EXPIRED',
    );
    const timestamp = createTimestampDocument({
      root: fixture.root,
      snapshot,
      timestamp_keys: [fixture.timestampKey],
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', writer.token, timestamp.text),
      201,
      'submit timestamp',
    );
    const timestampReplay = await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', writer.token, timestamp.text);
    await expectStatus(timestampReplay, 200, 'identical timestamp replay');
    await expect(timestampReplay.json()).resolves.toMatchObject({ created: false });
    const conflictingTimestamp = createTimestampDocument({
      root: fixture.root,
      snapshot,
      timestamp_keys: [fixture.timestampKey],
      expires: '2097-01-01T00:00:00Z',
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', writer.token, conflictingTimestamp.text),
      409,
      'TUF_VERSION_CONFLICT',
    );

    // An expired snapshot is rejected before it can be accepted as the basis
    // for a timestamp.
    const fixtureApp = await buildTufApp({ root: fixture.root });
    const expiredWriter = await createScopedKey(fixtureApp.deps, 'tuf-expired-writer', ['tuf:write']);
    await bootstrap(fixtureApp.app, TUF_REPOSITORY_ID, fixture.root, expiredWriter.token);
    await expectStatus(
      await postTuf(fixtureApp.app, TUF_REPOSITORY_ID, 'targets', expiredWriter.token, fixture.targets.text),
      201,
      'submit targets for expiry check',
    );
    const expiredSnapshot = createSnapshotDocument({
      root: fixture.root,
      targets: fixture.targets,
      snapshot_keys: [fixture.snapshotKey],
      expires: '2020-01-01T00:00:00Z',
    });
    await expectHttpError(
      await postTuf(fixtureApp.app, TUF_REPOSITORY_ID, 'snapshot', expiredWriter.token, expiredSnapshot.text),
      409,
      'TUF_METADATA_EXPIRED',
    );
  });

  it('allows an authorized root rotation to remove snapshot/timestamp roles and return to legacy enforcement', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-role-removal-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, writer.token);
    for (const action of ['targets', 'snapshot', 'timestamp'] as const) {
      const document = action === 'targets' ? fixture.targets : action === 'snapshot' ? fixture.snapshot : fixture.timestamp;
      await expectStatus(
        await postTuf(app, TUF_REPOSITORY_ID, action, writer.token, document.text),
        201,
        `submit ${action} before role removal`,
      );
    }

    const newRootKey = createTufKey();
    const downgradedRoot = createRootDocument({
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      root_keys: [newRootKey],
      targets_keys: [fixture.targetsKey],
      signers: [fixture.rootKey, newRootKey],
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'root', writer.token, downgradedRoot.text),
      201,
      'rotate to root without snapshot/timestamp roles',
    );
    const staleStatus = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(staleStatus, 200, 'status after role removal');
    await expect(staleStatus.json()).resolves.toMatchObject({
      root_valid: true,
      targets_valid: false,
      snapshot_valid: false,
      timestamp_valid: false,
      snapshot: { version: 1 },
      timestamp: { version: 1 },
    });

    const legacyTargets = createTargetsDocument({
      root: downgradedRoot,
      version: 2,
      targets_keys: [fixture.targetsKey],
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', writer.token, legacyTargets.text),
      201,
      'submit targets under downgraded root',
    );
    const legacyStatus = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(legacyStatus, 200, 'status after targets rebind');
    await expect(legacyStatus.json()).resolves.toMatchObject({
      root_valid: true,
      targets_valid: true,
      snapshot_valid: false,
      timestamp_valid: false,
    });
    await expectHttpError(
      await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/verify/${PUBLICATION_TARGET_PATH}`),
      404,
      'TUF_TARGET_NOT_FOUND',
    );
  });

  it('keeps metadata reads anonymous while enforcing and auditing tuf:write scopes', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const wrongScope = await createScopedKey(deps, 'skills-only-writer', ['skills:write']);
    const writer = await createScopedKey(deps, 'tuf-writer', ['tuf:write']);

    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'bootstrap', wrongScope.token, fixture.root.text),
      403,
      'INSUFFICIENT_SCOPE',
    );

    const requestId = 'tuf-bootstrap-audit-request';
    const acceptedResponse = await postTuf(
      app,
      TUF_REPOSITORY_ID,
      'bootstrap',
      writer.token,
      fixture.root.text,
      { 'x-request-id': requestId },
    );
    await expectStatus(acceptedResponse, 201, 'scoped TUF bootstrap');
    const accepted = await acceptedResponse.json() as TufMetadataAccepted;
    expect(accepted.details).toMatchObject({ actor: writer.keyId, request_id: requestId });

    const statusResponse = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(statusResponse, 200, 'anonymous status read');
    await expect(statusResponse.json()).resolves.toMatchObject({ root_valid: true });

    const targetsResponse = await postTuf(app, TUF_REPOSITORY_ID, 'targets', writer.token, fixture.targets.text);
    await expectStatus(targetsResponse, 201, 'scoped targets write');
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/root`, fixture.root.text);
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/targets`, fixture.targets.text);

    const db = await deps.db.getDb();
    const rows = await db.all<Array<{
      principal_id: string;
      path: string;
      policy_effect: string;
      policy_reason: string;
      input_preview_redacted: string;
    }>>("SELECT principal_id, path, policy_effect, policy_reason, input_preview_redacted FROM audit_events WHERE event_type = 'api_write' ORDER BY rowid");
    const bootstrapAudit = rows.find((row) => row.path === `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/bootstrap`);
    expect(bootstrapAudit).toMatchObject({
      principal_id: writer.keyId,
      policy_effect: 'allow',
      policy_reason: 'created',
    });
    expect(JSON.parse(bootstrapAudit!.input_preview_redacted)).toEqual({
      repository_id: TUF_REPOSITORY_ID,
      document_sha256: fixture.root.document_sha256,
      document_length: Buffer.byteLength(fixture.root.text, 'utf8'),
    });
    expect(rows.filter((row) => row.path.startsWith(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/`)))
      .toEqual(expect.arrayContaining([
        expect.objectContaining({ principal_id: writer.keyId, path: expect.stringContaining('/targets') }),
      ]));
  });

  it('binds a normally published frozen skill envelope and serves verifiable target bytes', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-publication-writer', ['tuf:write']);
    const skillWriter = await createScopedKey(deps, 'skill-publication-writer', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-frozen-publication', skillWriter.token);
    const { targets } = await acceptPublicationTargets({
      app,
      token: tufWriter.token,
      fixture,
      publication,
    });

    const targetResponse = await app.request(
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/target-content/${PUBLICATION_TARGET_PATH}`,
    );
    await expectStatus(targetResponse, 200, 'read target envelope bytes');
    expect(Buffer.from(await targetResponse.arrayBuffer())).toEqual(publication.frozenBytes);
    expect(targetResponse.headers.get('content-digest')).toBe(contentDigest(publication.frozenBytes.toString('utf8')));
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/targets`, targets.text);

    const verdict = await verifyTarget(app, TUF_REPOSITORY_ID);
    expect(verdict).toMatchObject({
      valid: true,
      reason: 'verified',
      root_version: 1,
      targets_version: 1,
      target_sha256: publication.envelope.publication_envelope_sha256,
      publication_urn: publication.envelope.publication_urn,
      publication_verification_status: 'verified',
    });
    expect(verdict.artifact_digest_checks).toEqual(
      [...new Set(publication.artifactDigests)].sort().map((sha256) => ({ sha256, valid: true })),
    );
  });

  it('does not inherit the empty-signature-list publication verdict for TUF targets', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-unsigned-writer', ['tuf:write']);
    const skillWriter = await createScopedKey(deps, 'unsigned-skill-writer', ['skills:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-unsigned-publication', skillWriter.token, false);
    await acceptPublicationTargets({ app, token: tufWriter.token, fixture, publication });

    // Existing publication verification has a legacy vacuous pass over zero
    // signature checks. The opt-in TUF contract deliberately does not inherit
    // that false positive.
    const verificationResponse = await app.request('/v1/skills/tuf-unsigned-publication/versions/1/verification');
    await expectStatus(verificationResponse, 200, 'read legacy unsigned publication verdict');
    await expect(verificationResponse.json()).resolves.toMatchObject({
      verification_status: 'verified',
      signature_checks: [],
    });
    expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({
      valid: false,
      reason: 'TUF_PUBLICATION_NOT_VERIFIED',
      publication_urn: publication.envelope.publication_urn,
    });
  });

  it('fails closed when root metadata, targets metadata, envelope, or skill artifact CAS bytes are tampered', async () => {
    const fixture = createTufRepository();
    const { app, deps, objectsDir } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-tamper-writer', ['tuf:write']);
    const skillWriter = await createScopedKey(deps, 'skill-tamper-writer', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-tampered-publication', skillWriter.token);
    const { targets } = await acceptPublicationTargets({ app, token: tufWriter.token, fixture, publication });
    expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({ valid: true });

    await withCorruptedCasObject(objectsDir, fixture.root.document_sha256, async () => {
      await expectHttpError(
        await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/root`),
        409,
        'TUF_ARTIFACT_DIGEST_MISMATCH',
      );
      await expectHttpError(
        await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/target-content/${PUBLICATION_TARGET_PATH}`),
        409,
        'TUF_ARTIFACT_DIGEST_MISMATCH',
      );
      expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({
        valid: false,
        reason: 'TUF_ARTIFACT_DIGEST_MISMATCH',
      });
    });

    await withCorruptedCasObject(objectsDir, targets.document_sha256, async () => {
      await expectHttpError(
        await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/targets`),
        409,
        'TUF_ARTIFACT_DIGEST_MISMATCH',
      );
      await expectHttpError(
        await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/target-content/${PUBLICATION_TARGET_PATH}`),
        409,
        'TUF_ARTIFACT_DIGEST_MISMATCH',
      );
      expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({
        valid: false,
        reason: 'TUF_ARTIFACT_DIGEST_MISMATCH',
      });
      const status = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
      await expectStatus(status, 200, 'tampered targets posture');
      await expect(status.json()).resolves.toMatchObject({ root_valid: true, targets_valid: false });
    });

    await withCorruptedCasObject(objectsDir, publication.envelope.publication_envelope_sha256!, async () => {
      await expectHttpError(
        await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/target-content/${PUBLICATION_TARGET_PATH}`),
        409,
        'TUF_ARTIFACT_DIGEST_MISMATCH',
      );
      expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({
        valid: false,
        reason: 'TUF_ARTIFACT_DIGEST_MISMATCH',
      });
    });

    const skillArtifactDigest = publication.artifactDigests[0]!;
    await withCorruptedCasObject(objectsDir, skillArtifactDigest, async () => {
      const verdict = await verifyTarget(app, TUF_REPOSITORY_ID);
      expect(verdict).toMatchObject({
        valid: false,
        reason: 'TUF_ARTIFACT_DIGEST_MISMATCH',
      });
      expect(verdict.artifact_digest_checks).toEqual(
        expect.arrayContaining([{ sha256: skillArtifactDigest, valid: false }]),
      );
    });

    expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({ valid: true, reason: 'verified' });
  });

  it('rejects targets bound to the wrong publication or artifact set without poisoning the next version', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-binding-writer', ['tuf:write']);
    const skillWriter = await createScopedKey(deps, 'skill-binding-writer', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-binding-publication', skillWriter.token);

    const wrongArtifactSet = createPublicationTarget({
      repository_id: TUF_REPOSITORY_ID,
      publication_urn: publication.envelope.publication_urn,
      publication_version: 1,
      envelope_sha256: publication.envelope.publication_envelope_sha256!,
      envelope_length: publication.frozenBytes.byteLength,
      artifact_sha256: ['ff'.repeat(32)],
    });
    const wrongArtifacts = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: wrongArtifactSet },
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, wrongArtifacts.text),
      409,
      'TUF_PUBLICATION_BINDING_INVALID',
    );

    const wrongPublication = createPublicationTarget({
      repository_id: TUF_REPOSITORY_ID,
      publication_urn: 'urn:sg:skill-version:missing-publication@v1',
      publication_version: 1,
      envelope_sha256: publication.envelope.publication_envelope_sha256!,
      envelope_length: publication.frozenBytes.byteLength,
      artifact_sha256: publication.artifactDigests,
    });
    const wrongPublicationTargets = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: wrongPublication },
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, wrongPublicationTargets.text),
      409,
      'TUF_PUBLICATION_BINDING_INVALID',
    );

    await expectHttpError(
      await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/targets`),
      404,
      'TUF_METADATA_NOT_FOUND',
    );
    const { targets } = await acceptPublicationTargets({
      app,
      token: tufWriter.token,
      fixture,
      publication,
    });
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/targets`, targets.text);
    expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({ valid: true });
  });

  it('denies verify-target after publication revocation even though the targets metadata remains valid', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-revoke-writer', ['tuf:write']);
    const skillWriter = await createScopedKey(deps, 'skill-revoke-writer', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-revoked-publication', skillWriter.token);
    const { targets } = await acceptPublicationTargets({ app, token: tufWriter.token, fixture, publication });
    expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({ valid: true });

    const revoke = await postJson(app, '/v1/skills/tuf-revoked-publication/versions/1/revoke', skillWriter.token, {
      author: 'security-team',
      reason: 'TUF revocation integration check',
    });
    await expectStatus(revoke, 200, 'revoke target publication');

    const status = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(status, 200, 'status after publication revocation');
    await expect(status.json()).resolves.toMatchObject({
      root_valid: true,
      targets_valid: true,
      targets: { version: 1 },
    });
    // The accepted targets bytes and their validity are unchanged by revocation.
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/targets`, targets.text);
    expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({
      valid: false,
      reason: 'TUF_PUBLICATION_REVOKED',
      publication_urn: publication.envelope.publication_urn,
    });
  });

  it('rejects duplicate JSON keys and malformed targets root bindings over HTTP', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-malformed-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, writer.token);

    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'root', writer.token, '{"signed":'),
      400,
      'VALIDATION_ERROR',
    );
    const malformedAudit = await (await deps.db.getDb()).all<Array<{ count: number }>>(
      "SELECT COUNT(*) AS count FROM audit_events WHERE event_type = 'api_write' AND path = ? AND error_code = 'VALIDATION_ERROR'",
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/root`,
    );
    expect(malformedAudit[0]?.count).toBe(1);

    const duplicateKey = fixture.root.text.replace('"version": 1', '"version": 1, "version": 2');
    expect(duplicateKey).not.toBe(fixture.root.text);
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'root', writer.token, duplicateKey),
      400,
      'TUF_DOCUMENT_DUPLICATE_KEY',
    );

    const wrongVersion = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      root_binding: { root_version: 2, root_sha256: fixture.root.document_sha256 },
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', writer.token, wrongVersion.text),
      409,
      'TUF_TARGETS_ROOT_MISMATCH',
    );

    const wrongDigest = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      root_binding: { root_version: 1, root_sha256: '00'.repeat(32) },
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', writer.token, wrongDigest.text),
      409,
      'TUF_TARGETS_ROOT_MISMATCH',
    );

    // Rejected inputs did not allocate targets v1 or alter the current root.
    const validTargets = await postTuf(app, TUF_REPOSITORY_ID, 'targets', writer.token, fixture.targets.text);
    await expectStatus(validTargets, 201, 'submit valid targets after rejected bindings');
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/root`, fixture.root.text);
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/targets`, fixture.targets.text);
  });
});
