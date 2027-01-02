import { afterEach, describe, expect, it } from 'vitest';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import type { AppDependencies } from '../../src/app/dependencies.js';
import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import type {
  TufMetadataAccepted,
  TufTargetsMetadataAccepted,
  TufTargetVerification,
} from '../../src/contracts/tuf.js';
import type { PublicationEnvelope, PublicationVerification } from '../../src/contracts/publication/envelope.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import type { DbProvider } from '../../src/infrastructure/persistence/db-provider.js';
import type { TufDelegations, TufRootSigned } from '../../../registry/application/ports/tuf-metadata.js';
import { canonicalJsonString } from '../../../registry/application/services/canonical-json.js';
import { TUF_METADATA_LIMITS } from '../../../registry/application/services/tuf-metadata-format.js';
import {
  TUF_REPOSITORY_ID,
  TUF_ROOT_EXPIRES,
  createMirrorEntry,
  createMirrorsDocument,
  createPublicationTarget,
  createRootDocument,
  createSnapshotDocument,
  createTargetsDocument,
  createTimestampDocument,
  createTufKey,
  createTufRepository,
  createTufRepositoryWithMirrorsRoles,
  createTufRepositoryWithSnapshotRoles,
  sha256Text,
  type TufTestDocument,
  type TufTestKeyAlgorithm,
} from '../helpers/tuf-fixtures.js';

const tempDirs: string[] = [];
const dbProviders: DbProvider[] = [];
const PUBLICATION_TARGET_PATH = 'skill-publication.json';
const ROTATED_ROOT_EXPIRES = '2099-01-03T03:04:05Z';
const ROTATED_TWICE_ROOT_EXPIRES = '2099-01-04T03:04:05Z';

type TestApp = ReturnType<typeof buildApp>;
type TufWriteAction = 'bootstrap' | 'root' | 'targets' | 'snapshot' | 'timestamp' | 'mirrors';

afterEach(async () => {
  for (const provider of dbProviders.splice(0).reverse()) await provider.close();
  for (const dir of tempDirs.splice(0)) await rm(dir, { recursive: true, force: true });
});

async function buildTufApp(input: {
  root: TufTestDocument<TufRootSigned>;
  enabled?: boolean;
  requirePqc?: boolean;
  omitRequirePqcEnv?: boolean;
  extraEnv?: Record<string, string>;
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
    ...(input.omitRequirePqcEnv
      ? {}
      : { TUF_REQUIRE_PQC: input.requirePqc === true ? 'true' : 'false' }),
    TUF_ROOT_BOOTSTRAP: JSON.stringify({
      [input.root.signed.signet.repository_id]: input.root.document_sha256,
    }),
    ...(input.extraEnv ?? {}),
  });
  const deps = buildAppDependencies(env);
  dbProviders.push(deps.db);
  await deps.ready();
  return { app: buildApp(deps), deps, objectsDir };
}

async function createScopedKey(
  deps: AppDependencies,
  ownerLabel: string,
  scopes: string[],
  namespace_id?: string,
) {
  const created = await deps.apiKeys.create({
    owner_label: ownerLabel,
    scopes,
    ...(namespace_id ? { namespace_id } : {}),
  });
  return { token: created.token, keyId: created.metadata.key_id };
}

async function postDelegatedTuf(
  app: TestApp,
  roleName: string,
  token: string,
  document: string,
) {
  return await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/delegated/${roleName}`, {
    method: 'POST',
    headers: headers(token),
    body: document,
  });
}

function publicationTargetRecord(
  publication: Awaited<ReturnType<typeof publishSkill>>,
  repositoryId = TUF_REPOSITORY_ID,
) {
  const versionMatch = /@v([1-9][0-9]*)$/.exec(publication.envelope.publication_urn);
  if (!versionMatch) throw new Error('Publication URN is missing a version suffix.');
  return createPublicationTarget({
    repository_id: repositoryId,
    publication_urn: publication.envelope.publication_urn,
    publication_version: Number(versionMatch[1]),
    envelope_sha256: publication.envelope.publication_envelope_sha256!,
    envelope_length: publication.frozenBytes.byteLength,
    artifact_sha256: publication.artifactDigests,
  });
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

async function publishAgent(
  app: TestApp,
  agentKey: string,
  token: string,
): Promise<{ envelope: PublicationEnvelope; frozenBytes: Buffer; artifactDigests: string[] }> {
  const create = await postJson(app, '/v1/agents', token, {
    agent_key: agentKey,
    display_name: 'TUF integration agent',
    source_path: `agents/${agentKey}.md`,
  });
  await expectStatus(create, 201, 'create agent');
  const draft = await postJson(
    app,
    `/v1/agents/${encodeURIComponent(agentKey)}/drafts`,
    token,
    {
      author: 'tuf-integration',
      artifact: {
        content: `# ${agentKey}\n\nAgent publication used by the TUF auto-revocation slice.\n`,
        encoding: 'utf8',
        media_type: 'text/markdown',
        original_path: `agents/${agentKey}.md`,
      },
    },
  );
  await expectStatus(draft, 200, 'create agent draft');
  const agentPath = `/v1/agents/${encodeURIComponent(agentKey)}/versions/2`;
  for (const action of ['validate', 'publish']) {
    const response = await postJson(app, `${agentPath}/${action}`, token, {
      author: 'tuf-integration',
    });
    await expectStatus(response, 200, `${action} agent`);
  }
  const envelopeResponse = await app.request(`${agentPath}/publication-envelope`);
  await expectStatus(envelopeResponse, 200, 'read frozen agent publication envelope');
  const envelope = await envelopeResponse.json() as PublicationEnvelope;
  const envelopeSha256 = envelope.publication_envelope_sha256;
  expect(envelopeSha256).toMatch(/^[0-9a-f]{64}$/);
  const artifactResponse = await app.request(`/v1/artifacts/${envelopeSha256}`);
  await expectStatus(artifactResponse, 200, 'read frozen agent publication envelope bytes');
  const frozenBytes = Buffer.from(await artifactResponse.arrayBuffer());
  expect(sha256Text(frozenBytes.toString('utf8'))).toBe(envelopeSha256);
  const artifactDigests = envelope.artifacts
    .map((artifact) => artifact.sha256)
    .filter((digest): digest is string => typeof digest === 'string');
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

  it('reports a full standard-canonical P-384/RSA repository as externally compatible', async () => {
    const repositoryId = 'signet-standard-pem-fixture';
    const rootKey = createTufKey('ecdsa-p384', { standardKeyId: true });
    const targetsKey = createTufKey('rsa', { standardKeyId: true });
    const snapshotKey = createTufKey('ecdsa-p384', { standardKeyId: true });
    const timestampKey = createTufKey('rsa', { standardKeyId: true });
    const root = createRootDocument({
      repository_id: repositoryId,
      root_keys: [rootKey],
      targets_keys: [targetsKey],
      snapshot_keys: [snapshotKey],
      timestamp_keys: [timestampKey],
      canonicalization: 'securesystemslib',
    });
    const { app, deps } = await buildTufApp({ root, requirePqc: false });
    const tufWriter = await createScopedKey(deps, 'tuf-standard-pem-writer', ['tuf:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-standard-pem-skill-writer', [
      'skills:write',
      'public-keys:write',
    ]);
    await bootstrap(app, repositoryId, root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-standard-pem-publication', skillWriter.token);
    const target = createPublicationTarget({
      repository_id: repositoryId,
      publication_urn: publication.envelope.publication_urn,
      publication_version: 1,
      envelope_sha256: publication.envelope.publication_envelope_sha256!,
      envelope_length: publication.frozenBytes.byteLength,
      artifact_sha256: publication.artifactDigests,
    });
    const targets = createTargetsDocument({
      root,
      targets_keys: [targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
      canonicalization: 'securesystemslib',
    });
    const snapshot = createSnapshotDocument({
      root,
      targets,
      snapshot_keys: [snapshotKey],
      canonicalization: 'securesystemslib',
    });
    const timestamp = createTimestampDocument({
      root,
      snapshot,
      timestamp_keys: [timestampKey],
      canonicalization: 'securesystemslib',
    });
    await expectStatus(
      await postTuf(app, repositoryId, 'targets', tufWriter.token, targets.text),
      201,
      'submit standard-canonical targets',
    );
    await expectStatus(
      await postTuf(app, repositoryId, 'snapshot', tufWriter.token, snapshot.text),
      201,
      'submit standard-canonical snapshot',
    );
    await expectStatus(
      await postTuf(app, repositoryId, 'timestamp', tufWriter.token, timestamp.text),
      201,
      'submit standard-canonical timestamp',
    );
    const status = await app.request(`/v1/tuf/repositories/${repositoryId}/status`);
    await expectStatus(status, 200, 'standard-canonical PEM status');
    await expect(status.json()).resolves.toMatchObject({
      root_valid: true,
      targets_valid: true,
      snapshot_valid: true,
      timestamp_valid: true,
      external_updater: {
        compatible: true,
        blockers: [],
      },
    });
  });

  it('reports a full standard-canonical TAP21 ML-DSA repository as externally compatible with PQC required', async () => {
    const repositoryId = 'signet-standard-tap21-fixture';
    const rootKey = createTufKey('ml-dsa-44/1', { standardKeyId: true });
    const targetsKey = createTufKey('ml-dsa-65/1', { standardKeyId: true });
    const snapshotKey = createTufKey('ml-dsa-44/1', { standardKeyId: true });
    const timestampKey = createTufKey('ml-dsa-65/1', { standardKeyId: true });
    const root = createRootDocument({
      repository_id: repositoryId,
      root_keys: [rootKey],
      targets_keys: [targetsKey],
      snapshot_keys: [snapshotKey],
      timestamp_keys: [timestampKey],
      canonicalization: 'securesystemslib',
    });
    const { app, deps } = await buildTufApp({ root, requirePqc: true });
    const tufWriter = await createScopedKey(deps, 'tuf-standard-tap21-writer', ['tuf:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-standard-tap21-skill-writer', [
      'skills:write',
      'public-keys:write',
    ]);
    await bootstrap(app, repositoryId, root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-standard-tap21-publication', skillWriter.token);
    const target = createPublicationTarget({
      repository_id: repositoryId,
      publication_urn: publication.envelope.publication_urn,
      publication_version: 1,
      envelope_sha256: publication.envelope.publication_envelope_sha256!,
      envelope_length: publication.frozenBytes.byteLength,
      artifact_sha256: publication.artifactDigests,
    });
    const targets = createTargetsDocument({
      root,
      targets_keys: [targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
      canonicalization: 'securesystemslib',
    });
    const snapshot = createSnapshotDocument({
      root,
      targets,
      snapshot_keys: [snapshotKey],
      canonicalization: 'securesystemslib',
    });
    const timestamp = createTimestampDocument({
      root,
      snapshot,
      timestamp_keys: [timestampKey],
      canonicalization: 'securesystemslib',
    });
    await expectStatus(
      await postTuf(app, repositoryId, 'targets', tufWriter.token, targets.text),
      201,
      'submit TAP21 targets',
    );
    await expectStatus(
      await postTuf(app, repositoryId, 'snapshot', tufWriter.token, snapshot.text),
      201,
      'submit TAP21 snapshot',
    );
    await expectStatus(
      await postTuf(app, repositoryId, 'timestamp', tufWriter.token, timestamp.text),
      201,
      'submit TAP21 timestamp',
    );
    const status = await app.request(`/v1/tuf/repositories/${repositoryId}/status`);
    await expectStatus(status, 200, 'TAP21 status');
    await expect(status.json()).resolves.toMatchObject({
      root_valid: true,
      targets_valid: true,
      snapshot_valid: true,
      timestamp_valid: true,
      external_updater: {
        compatible: true,
        blockers: [],
      },
    });
  });

  it('reports non-integer numeric lexemes as canonicalization-incompatible', async () => {
    const fixture = JSON.parse(
      readFileSync(
        new URL('../../../../security/tuf-interop-vectors/external-updater-fixtures.json', import.meta.url),
        'utf8',
      ),
    ) as {
      repository_id: string;
      releases: Record<string, { root: { text: string } }>;
    };
    const repositoryId = fixture.repository_id;
    const original = fixture.releases['1']!.root.text;
    const mutated = original.replace('"version":1', '"version":1.0');
    expect(mutated).not.toBe(original);
    const parsedRoot = JSON.parse(mutated) as {
      signed: TufRootSigned;
      signatures: unknown[];
    };
    const rootDocument = {
      envelope: parsedRoot,
      signed: parsedRoot.signed,
      text: mutated,
      document_sha256: sha256Text(mutated),
    } as TufTestDocument<TufRootSigned>;
    const { app, deps } = await buildTufApp({ root: rootDocument, requirePqc: false });
    const writer = await createScopedKey(deps, 'tuf-lexeme-writer', ['tuf:write']);
    await bootstrap(app, repositoryId, rootDocument, writer.token);
    const status = await app.request(`/v1/tuf/repositories/${repositoryId}/status`);
    await expectStatus(status, 200, 'numeric lexeme status');
    const body = await status.json() as {
      root_valid: boolean;
      external_updater: { compatible: boolean; blockers: string[] };
    };
    expect(body.root_valid).toBe(true);
    expect(body.external_updater.compatible).toBe(false);
    expect(body.external_updater.blockers).toContain('canonicalization_incompatible');
    expect(body.external_updater.blockers).not.toContain('unsupported_key_algorithm');
  });

  it('reports JCS-signed PEM-key metadata as canonicalization-incompatible for external updaters', async () => {
    const repositoryId = 'signet-jcs-p384';
    const rootKey = createTufKey('ecdsa-p384');
    const targetsKey = createTufKey('ecdsa-p384');
    const snapshotKey = createTufKey('ecdsa-p384');
    const timestampKey = createTufKey('ecdsa-p384');
    const root = createRootDocument({
      repository_id: repositoryId,
      root_keys: [rootKey],
      targets_keys: [targetsKey],
      snapshot_keys: [snapshotKey],
      timestamp_keys: [timestampKey],
    });
    const targets = createTargetsDocument({ root, targets_keys: [targetsKey] });
    const snapshot = createSnapshotDocument({ root, targets, snapshot_keys: [snapshotKey] });
    const timestamp = createTimestampDocument({ root, snapshot, timestamp_keys: [timestampKey] });
    const { app, deps } = await buildTufApp({ root, requirePqc: false });
    const writer = await createScopedKey(deps, 'tuf-jcs-p384-writer', ['tuf:write']);
    await bootstrap(app, repositoryId, root, writer.token);
    await expectStatus(await postTuf(app, repositoryId, 'targets', writer.token, targets.text), 201, 'submit JCS targets');
    await expectStatus(await postTuf(app, repositoryId, 'snapshot', writer.token, snapshot.text), 201, 'submit JCS snapshot');
    await expectStatus(await postTuf(app, repositoryId, 'timestamp', writer.token, timestamp.text), 201, 'submit JCS timestamp');
    const status = await app.request(`/v1/tuf/repositories/${repositoryId}/status`);
    await expectStatus(status, 200, 'JCS PEM status');
    await expect(status.json()).resolves.toMatchObject({
      root_valid: true,
      targets_valid: true,
      snapshot_valid: true,
      timestamp_valid: true,
      external_updater: {
        compatible: false,
        blockers: ['canonicalization_incompatible'],
      },
    });
  });

  it('enforces TUF_REQUIRE_PQC for every role threshold', async () => {
    const classical = createTufRepository();
    const classicalApp = await buildTufApp({ root: classical.root, requirePqc: true });
    const classicalWriter = await createScopedKey(classicalApp.deps, 'tuf-pqc-classical-writer', ['tuf:write']);
    await expectHttpError(
      await postTuf(classicalApp.app, TUF_REPOSITORY_ID, 'bootstrap', classicalWriter.token, classical.root.text),
      409,
      'TUF_PQC_THRESHOLD_NOT_MET',
    );

    const defaultPqcApp = await buildTufApp({ root: classical.root, omitRequirePqcEnv: true });
    const defaultWriter = await createScopedKey(defaultPqcApp.deps, 'tuf-pqc-default-writer', ['tuf:write']);
    await expectHttpError(
      await postTuf(defaultPqcApp.app, TUF_REPOSITORY_ID, 'bootstrap', defaultWriter.token, classical.root.text),
      409,
      'TUF_PQC_THRESHOLD_NOT_MET',
    );

    const rootKey = createTufKey('ml-dsa-65');
    const pqcTargetsKey = createTufKey('ml-dsa-65');
    const classicalTargetsKey = createTufKey();
    const pqcSnapshotKey = createTufKey('ml-dsa-65');
    const classicalSnapshotKey = createTufKey();
    const pqcTimestampKey = createTufKey('ml-dsa-65');
    const classicalTimestampKey = createTufKey();
    const pqcMirrorKey = createTufKey('ml-dsa-65');
    const classicalMirrorKey = createTufKey();
    const root = createRootDocument({
      root_keys: [rootKey],
      targets_keys: [pqcTargetsKey, classicalTargetsKey],
      targets_threshold: 1,
      snapshot_keys: [pqcSnapshotKey, classicalSnapshotKey],
      snapshot_threshold: 1,
      timestamp_keys: [pqcTimestampKey, classicalTimestampKey],
      timestamp_threshold: 1,
      mirrors_keys: [pqcMirrorKey, classicalMirrorKey],
      mirrors_threshold: 1,
    });
    const { app, deps } = await buildTufApp({ root, requirePqc: true });
    const writer = await createScopedKey(deps, 'tuf-pqc-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, root, writer.token);

    const classicalTargets = createTargetsDocument({
      root,
      targets_keys: [pqcTargetsKey, classicalTargetsKey],
      signers: [classicalTargetsKey],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', writer.token, classicalTargets.text),
      409,
      'TUF_PQC_THRESHOLD_NOT_MET',
    );

    const pqcTargets = createTargetsDocument({
      root,
      targets_keys: [pqcTargetsKey, classicalTargetsKey],
      signers: [pqcTargetsKey],
    });
    const accepted = await postTuf(app, TUF_REPOSITORY_ID, 'targets', writer.token, pqcTargets.text);
    await expectStatus(accepted, 201, 'submit PQC-signed targets');
    await expect((await accepted.json() as TufMetadataAccepted).details).toMatchObject({
      valid_signature_count: 1,
      threshold: 1,
    });

    const classicalSnapshot = createSnapshotDocument({
      root,
      targets: pqcTargets,
      snapshot_keys: [pqcSnapshotKey, classicalSnapshotKey],
      signers: [classicalSnapshotKey],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', writer.token, classicalSnapshot.text),
      409,
      'TUF_PQC_THRESHOLD_NOT_MET',
    );
    const pqcSnapshot = createSnapshotDocument({
      root,
      targets: pqcTargets,
      snapshot_keys: [pqcSnapshotKey, classicalSnapshotKey],
      signers: [pqcSnapshotKey],
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', writer.token, pqcSnapshot.text),
      201,
      'submit PQC-signed snapshot',
    );

    const classicalTimestamp = createTimestampDocument({
      root,
      snapshot: pqcSnapshot,
      timestamp_keys: [pqcTimestampKey, classicalTimestampKey],
      signers: [classicalTimestampKey],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', writer.token, classicalTimestamp.text),
      409,
      'TUF_PQC_THRESHOLD_NOT_MET',
    );
    await expectStatus(
      await postTuf(
        app,
        TUF_REPOSITORY_ID,
        'timestamp',
        writer.token,
        createTimestampDocument({
          root,
          snapshot: pqcSnapshot,
          timestamp_keys: [pqcTimestampKey, classicalTimestampKey],
          signers: [pqcTimestampKey],
        }).text,
      ),
      201,
      'submit PQC-signed timestamp',
    );

    const classicalMirrors = createMirrorsDocument({
      root,
      mirrors_keys: [pqcMirrorKey, classicalMirrorKey],
      signers: [classicalMirrorKey],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, classicalMirrors.text),
      409,
      'TUF_PQC_THRESHOLD_NOT_MET',
    );
    await expectStatus(
      await postTuf(
        app,
        TUF_REPOSITORY_ID,
        'mirrors',
        writer.token,
        createMirrorsDocument({
          root,
          mirrors_keys: [pqcMirrorKey, classicalMirrorKey],
          signers: [pqcMirrorKey],
        }).text,
      ),
      201,
      'submit PQC-signed mirrors',
    );

    const status = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(status, 200, 'read PQC repository status');
    await expect(status.json()).resolves.toMatchObject({
      root_valid: true,
      targets_valid: true,
      snapshot_valid: true,
      timestamp_valid: true,
      mirrors_valid: true,
    });
  });

  it('accepts Ed448, RSA-PSS, and ML-DSA-44/65/87 role keys through TUF writes and reads', async () => {
    const algorithms: TufTestKeyAlgorithm[] = [
      'ed448',
      'rsa',
      'ml-dsa-44',
      'ml-dsa-65',
      'ml-dsa-87',
    ];
    for (const algorithm of algorithms) {
      const repositoryId = `signet-${algorithm}`;
      const rootKey = createTufKey(algorithm);
      const targetsKey = createTufKey(algorithm);
      const root = createRootDocument({
        repository_id: repositoryId,
        root_keys: [rootKey],
        targets_keys: [targetsKey],
      });
      const targets = createTargetsDocument({ root, targets_keys: [targetsKey] });
      const pqc = algorithm.startsWith('ml-dsa');

      if (!pqc) {
        const strict = await buildTufApp({ root, requirePqc: true });
        const strictWriter = await createScopedKey(
          strict.deps,
          `tuf-${algorithm}-strict-writer`,
          ['tuf:write'],
        );
        await expectHttpError(
          await postTuf(
            strict.app,
            repositoryId,
            'bootstrap',
            strictWriter.token,
            root.text,
          ),
          409,
          'TUF_PQC_THRESHOLD_NOT_MET',
        );
      }

      const { app, deps } = await buildTufApp({ root, requirePqc: pqc });
      const writer = await createScopedKey(deps, `tuf-${algorithm}-writer`, ['tuf:write']);
      await bootstrap(app, repositoryId, root, writer.token);
      await expectStatus(
        await postTuf(app, repositoryId, 'targets', writer.token, targets.text),
        201,
        `submit ${algorithm} targets`,
      );
      const status = await app.request(`/v1/tuf/repositories/${repositoryId}/status`);
      await expectStatus(status, 200, `read ${algorithm} repository status`);
      await expect(status.json()).resolves.toMatchObject({
        repository_id: repositoryId,
        root_valid: true,
        targets_valid: true,
        external_updater: {
          compatible: false,
          blockers: [
            'missing_snapshot_timestamp_roles',
            algorithm === 'rsa' ? 'canonicalization_incompatible' : 'unsupported_key_algorithm',
          ],
        },
      });
    }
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

  it('rejects unsigned publications in both publication and TUF target verification', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-unsigned-writer', ['tuf:write']);
    const skillWriter = await createScopedKey(deps, 'unsigned-skill-writer', ['skills:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-unsigned-publication', skillWriter.token, false);
    await acceptPublicationTargets({ app, token: tufWriter.token, fixture, publication });

    const verificationResponse = await app.request('/v1/skills/tuf-unsigned-publication/versions/1/verification');
    await expectStatus(verificationResponse, 200, 'read unsigned publication verdict');
    await expect(verificationResponse.json()).resolves.toMatchObject({
      verification_status: 'signature_mismatch',
      transparency_verification_status: 'missing',
      canonical_json_sha256_matches: true,
      all_detached_signatures_match_envelope: false,
      all_detached_signatures_resolve_trusted_key: false,
      all_detached_signatures_verify_cryptographically: false,
      all_detached_signatures_verified: false,
      all_detached_signatures_have_inclusion_proof: false,
      all_detached_signatures_validate_transparency_proof: false,
      signature_checks: [],
    });
    expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({
      valid: false,
      reason: 'TUF_PUBLICATION_NOT_VERIFIED',
      publication_verification_status: 'signature_mismatch',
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

  it('auto-revokes removed top-level target publications and stays idempotent on replay', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-removal-writer', ['tuf:write', 'skills:write', 'agents:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-removal-skill-writer', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-removed-target', skillWriter.token);
    const target = createPublicationTarget({
      repository_id: TUF_REPOSITORY_ID,
      publication_urn: publication.envelope.publication_urn,
      publication_version: 1,
      envelope_sha256: publication.envelope.publication_envelope_sha256!,
      envelope_length: publication.frozenBytes.byteLength,
      artifact_sha256: publication.artifactDigests,
    });
    const targetsV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
    });
    const acceptedV1 = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, targetsV1.text);
    await expectStatus(acceptedV1, 201, 'submit targets v1');
    expect(await acceptedV1.json()).not.toHaveProperty('revoked_publications');

    const targetsV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
    });
    const acceptedV2 = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, targetsV2.text);
    await expectStatus(acceptedV2, 201, 'submit targets v2 without removed target');
    const acceptedV2Body = await acceptedV2.json() as TufTargetsMetadataAccepted;
    expect(acceptedV2Body.revoked_publications).toEqual([publication.envelope.publication_urn]);

    const version = await app.request('/v1/skills/tuf-removed-target/versions/1');
    await expectStatus(version, 200, 'read auto-revoked version');
    await expect(version.json()).resolves.toMatchObject({
      skill_version: {
        properties: {
          lifecycle_status: 'revoked',
          revoked_by: expect.any(String),
          revocation_reason: expect.stringContaining(
            'auto-revoked: TUF target removed from repository',
          ),
        },
      },
    });

    const replay = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, targetsV2.text);
    await expectStatus(replay, 200, 'replay targets v2');
    const replayBody = await replay.json() as TufTargetsMetadataAccepted;
    expect(replayBody).toMatchObject({ created: false });
    expect(replayBody.revoked_publications).toEqual([publication.envelope.publication_urn]);
  });

  it('fails with retryable TUF_AUTO_REVOCATION_FAILED and completes revocations on exact replay', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-auto-revoke-retry-writer', ['tuf:write', 'skills:write', 'agents:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-auto-revoke-retry-skill', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-retry-target', skillWriter.token);
    const target = createPublicationTarget({
      repository_id: TUF_REPOSITORY_ID,
      publication_urn: publication.envelope.publication_urn,
      publication_version: 1,
      envelope_sha256: publication.envelope.publication_envelope_sha256!,
      envelope_length: publication.frozenBytes.byteLength,
      artifact_sha256: publication.artifactDigests,
    });
    const targetsV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, targetsV1.text),
      201,
      'submit targets v1 before retry test',
    );
    const targetsV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
    });
    const originalRevoke = deps.registryCore.revokeSkillVersion.bind(deps.registryCore);
    let failOnce = true;
    deps.registryCore.revokeSkillVersion = async (input) => {
      if (failOnce) {
        failOnce = false;
        throw new Error('transient revocation backend failure');
      }
      return await originalRevoke(input);
    };
    try {
      const failed = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, targetsV2.text);
      await expectHttpError(failed.clone(), 500, 'TUF_AUTO_REVOCATION_FAILED');
      await expect(failed.json()).resolves.toMatchObject({
        error: {
          code: 'TUF_AUTO_REVOCATION_FAILED',
          message: expect.stringContaining('retrying this request or any later TUF write for this repository is safe and idempotent'),
        },
      });
      const db = await deps.db.getDb();
      const audits = await db.all<Array<{ policy_effect: string; policy_reason: string }>>(
        "SELECT policy_effect, policy_reason FROM audit_events WHERE event_type = 'api_write' AND path = ? AND error_code = ?",
        `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/targets`,
        'TUF_AUTO_REVOCATION_FAILED',
      );
      expect(audits).toContainEqual({
        policy_effect: 'allow',
        policy_reason: 'accepted_auto_revocation_failed',
      });
      const notYetRevoked = await app.request('/v1/skills/tuf-retry-target/versions/1');
      await expectStatus(notYetRevoked, 200, 'read version after failed revocation');
      await expect(notYetRevoked.json()).resolves.toMatchObject({
        skill_version: { properties: { lifecycle_status: 'published' } },
      });

      const replay = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, targetsV2.text);
      await expectStatus(replay, 200, 'exact replay completes revocation');
      await expect(replay.json()).resolves.toMatchObject({
        created: false,
        revoked_publications: [publication.envelope.publication_urn],
      });
      const revoked = await app.request('/v1/skills/tuf-retry-target/versions/1');
      await expectStatus(revoked, 200, 'read version after replay');
      await expect(revoked.json()).resolves.toMatchObject({
        skill_version: { properties: { lifecycle_status: 'revoked' } },
      });
    } finally {
      deps.registryCore.revokeSkillVersion = originalRevoke;
    }
  });

  it('does not revoke a publication still reachable through an active delegation', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles(TUF_REPOSITORY_ID);
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-shared-target-writer', ['tuf:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-shared-target-skill-writer', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-shared-target', skillWriter.token);
    const target = createPublicationTarget({
      repository_id: TUF_REPOSITORY_ID,
      publication_urn: publication.envelope.publication_urn,
      publication_version: 1,
      envelope_sha256: publication.envelope.publication_envelope_sha256!,
      envelope_length: publication.frozenBytes.byteLength,
      artifact_sha256: publication.artifactDigests,
    });
    const delegatedKey = createTufKey();
    const delegations: TufDelegations = {
      keys: { [delegatedKey.keyid]: delegatedKey.key },
      roles: [{
        name: 'shared-targets',
        keyids: [delegatedKey.keyid],
        threshold: 1,
        terminating: false,
        paths: ['skill-*.json'],
      }],
    };
    const topV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
      delegations,
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV1.text),
      201,
      'submit top targets with delegation and target',
    );
    const delegatedV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [delegatedKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
      role_name: 'shared-targets',
    });
    await expectStatus(
      await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/delegated/shared-targets`, {
        method: 'POST',
        headers: headers(tufWriter.token),
        body: delegatedV1.text,
      }),
      201,
      'submit delegated target sharing publication',
    );

    const topV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
      delegations,
    });
    const acceptedV2 = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV2.text);
    await expectStatus(acceptedV2, 201, 'remove top-level target while delegated binding remains');
    expect(await acceptedV2.json()).not.toHaveProperty('revoked_publications');

    const version = await app.request('/v1/skills/tuf-shared-target/versions/1');
    await expectStatus(version, 200, 'read still-published delegated target');
    await expect(version.json()).resolves.toMatchObject({
      skill_version: { properties: { lifecycle_status: 'published' } },
    });
  });

  it('auto-revokes removed delegated targets and publications from removed delegations', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles(TUF_REPOSITORY_ID);
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-delegated-removal-writer', ['tuf:write', 'skills:write', 'agents:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-delegated-removal-skill-writer', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publicationA = await publishSkill(app, 'tuf-delegated-removed-target', skillWriter.token);
    const publicationB = await publishSkill(app, 'tuf-delegated-removed-role', skillWriter.token);
    const targetA = createPublicationTarget({
      repository_id: TUF_REPOSITORY_ID,
      publication_urn: publicationA.envelope.publication_urn,
      publication_version: 1,
      envelope_sha256: publicationA.envelope.publication_envelope_sha256!,
      envelope_length: publicationA.frozenBytes.byteLength,
      artifact_sha256: publicationA.artifactDigests,
    });
    const targetB = createPublicationTarget({
      repository_id: TUF_REPOSITORY_ID,
      publication_urn: publicationB.envelope.publication_urn,
      publication_version: 1,
      envelope_sha256: publicationB.envelope.publication_envelope_sha256!,
      envelope_length: publicationB.frozenBytes.byteLength,
      artifact_sha256: publicationB.artifactDigests,
    });
    const delegatedKeyA = createTufKey();
    const delegatedKeyB = createTufKey();
    const delegationsV1: TufDelegations = {
      keys: {
        [delegatedKeyA.keyid]: delegatedKeyA.key,
        [delegatedKeyB.keyid]: delegatedKeyB.key,
      },
      roles: [
        {
          name: 'removed-target-role',
          keyids: [delegatedKeyA.keyid],
          threshold: 1,
          terminating: false,
          paths: ['skill-*.json'],
        },
        {
          name: 'removed-delegation-role',
          keyids: [delegatedKeyB.keyid],
          threshold: 1,
          terminating: false,
          paths: ['skill-*.json'],
        },
      ],
    };
    const topV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: {},
      delegations: delegationsV1,
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV1.text),
      201,
      'submit top targets with two delegations',
    );
    const postDelegated = async (roleName: string, document: string) =>
      await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/delegated/${roleName}`, {
        method: 'POST',
        headers: headers(tufWriter.token),
        body: document,
      });
    await expectStatus(
      await postDelegated('removed-target-role', createTargetsDocument({
        root: fixture.root,
        targets_keys: [delegatedKeyA],
        targets: { [PUBLICATION_TARGET_PATH]: targetA },
        role_name: 'removed-target-role',
      }).text),
      201,
      'submit delegated target A',
    );
    await expectStatus(
      await postDelegated('removed-delegation-role', createTargetsDocument({
        root: fixture.root,
        targets_keys: [delegatedKeyB],
        targets: { [PUBLICATION_TARGET_PATH]: targetB },
        role_name: 'removed-delegation-role',
      }).text),
      201,
      'submit delegated target B',
    );

    // Removing a target from a delegated targets document revokes its publication.
    const delegatedV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [delegatedKeyA],
      version: 2,
      targets: {},
      role_name: 'removed-target-role',
    });
    const removedTarget = await postDelegated('removed-target-role', delegatedV2.text);
    await expectStatus(removedTarget, 201, 'remove delegated target');
    await expect(removedTarget.json()).resolves.toMatchObject({
      revoked_publications: [publicationA.envelope.publication_urn],
    });

    // Removing the second delegation from targets revokes the publication only
    // reachable through that delegated role.
    const topV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
      delegations: {
        keys: { [delegatedKeyA.keyid]: delegatedKeyA.key },
        roles: [delegationsV1.roles[0]!],
      },
    });
    const removedDelegation = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV2.text);
    await expectStatus(removedDelegation, 201, 'remove delegation from targets');
    await expect(removedDelegation.json()).resolves.toMatchObject({
      revoked_publications: [publicationB.envelope.publication_urn],
    });

    for (const [skillKey, publication] of [
      ['tuf-delegated-removed-target', publicationA],
      ['tuf-delegated-removed-role', publicationB],
    ] as const) {
      const version = await app.request(`/v1/skills/${skillKey}/versions/1`);
      await expectStatus(version, 200, `read auto-revoked ${skillKey}`);
      await expect(version.json()).resolves.toMatchObject({
        skill_version: {
          properties: {
            lifecycle_status: 'revoked',
            revocation_reason: expect.stringContaining('auto-revoked: TUF target removed'),
          },
        },
      });
      expect(publication.envelope.publication_urn).toMatch(/^urn:sg:skill-version:/);
    }
  });

  it('drains durable pending revocations before accepting a later targets version', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-pending-writer', ['tuf:write', 'skills:write', 'agents:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-pending-skill-writer', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-pending-target', skillWriter.token);
    const target = publicationTargetRecord(publication);
    const targetsV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, targetsV1.text),
      201,
      'submit targets v1 for pending drain test',
    );
    const targetsV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
    });
    const targetsV3 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 3,
      targets: {},
    });
    const originalRevoke = deps.registryCore.revokeSkillVersion.bind(deps.registryCore);
    let failuresRemaining = 2;
    deps.registryCore.revokeSkillVersion = async (input) => {
      if (failuresRemaining > 0) {
        failuresRemaining -= 1;
        throw new Error('transient revocation backend failure');
      }
      return await originalRevoke(input);
    };
    try {
      const failedV2 = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, targetsV2.text);
      await expectHttpError(failedV2, 500, 'TUF_AUTO_REVOCATION_FAILED');

      // Pending revocation from accepted v2 blocks acceptance of v3 when it
      // still cannot be completed, and v3 is not committed.
      const failedV3 = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, targetsV3.text);
      await expectHttpError(failedV3, 500, 'TUF_AUTO_REVOCATION_PENDING_FAILED');
      const status = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
      await expectStatus(status, 200, 'status after pending revocation failure');
      await expect(status.json()).resolves.toMatchObject({ targets: { version: 2 } });
      const stillPublished = await app.request('/v1/skills/tuf-pending-target/versions/1');
      await expect(stillPublished.json()).resolves.toMatchObject({
        skill_version: { properties: { lifecycle_status: 'published' } },
      });

      // A later valid metadata write drains the durable v2 intent before
      // accepting v3, even though v3 itself removes nothing.
      const acceptedV3 = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, targetsV3.text);
      await expectStatus(acceptedV3, 201, 'submit targets v3 after pending drain recovers');
      expect(await acceptedV3.json()).not.toHaveProperty('revoked_publications');
      const revoked = await app.request('/v1/skills/tuf-pending-target/versions/1');
      await expect(revoked.json()).resolves.toMatchObject({
        skill_version: { properties: { lifecycle_status: 'revoked' } },
      });
    } finally {
      deps.registryCore.revokeSkillVersion = originalRevoke;
    }
  });

  it('requires lifecycle revoke scope before accepting targets that auto-revoke publications', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufOnlyWriter = await createScopedKey(deps, 'tuf-only-no-revoke', ['tuf:write']);
    const authorizedWriter = await createScopedKey(deps, 'tuf-and-skill-revoke', ['tuf:write', 'skills:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-scope-skill-writer', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufOnlyWriter.token);
    const publication = await publishSkill(app, 'tuf-scope-target', skillWriter.token);
    const target = publicationTargetRecord(publication);
    const targetsV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufOnlyWriter.token, targetsV1.text),
      201,
      'submit targets v1 with tuf-only writer',
    );
    const targetsV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufOnlyWriter.token, targetsV2.text),
      403,
      'TUF_AUTO_REVOCATION_FORBIDDEN',
    );
    const status = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expect(status.json()).resolves.toMatchObject({ targets: { version: 1 } });
    const stillPublished = await app.request('/v1/skills/tuf-scope-target/versions/1');
    await expect(stillPublished.json()).resolves.toMatchObject({
      skill_version: { properties: { lifecycle_status: 'published' } },
    });

    const accepted = await postTuf(app, TUF_REPOSITORY_ID, 'targets', authorizedWriter.token, targetsV2.text);
    await expectStatus(accepted, 201, 'submit targets v2 with lifecycle revoke scope');
    await expect(accepted.json()).resolves.toMatchObject({
      revoked_publications: [publication.envelope.publication_urn],
    });
  });

  it('enforces publication namespace write authority for automatic revocation', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({
      root: fixture.root,
      extraEnv: {
        REGISTRY_NAMESPACE_ENFORCEMENT: 'true',
        REGISTRY_NAMESPACES: 'global,team-red,team-blue',
      },
    });
    const redSkillWriter = await createScopedKey(
      deps,
      'tuf-namespace-red-skill',
      ['skills:write', 'public-keys:write'],
      'team-red',
    );
    const blueTufWriter = await createScopedKey(
      deps,
      'tuf-namespace-blue-writer',
      ['tuf:write', 'skills:write', 'agents:write'],
      'team-blue',
    );
    const redTufWriter = await createScopedKey(
      deps,
      'tuf-namespace-red-writer',
      ['tuf:write', 'skills:write', 'agents:write'],
      'team-red',
    );
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, blueTufWriter.token);
    const publication = await publishSkill(app, 'tuf-namespace-target', redSkillWriter.token);
    const target = publicationTargetRecord(publication);
    const targetsV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', blueTufWriter.token, targetsV1.text),
      201,
      'submit targets v1 across namespace',
    );
    const targetsV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', blueTufWriter.token, targetsV2.text),
      403,
      'TUF_AUTO_REVOCATION_FORBIDDEN',
    );
    const status = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expect(status.json()).resolves.toMatchObject({ targets: { version: 1 } });

    const accepted = await postTuf(app, TUF_REPOSITORY_ID, 'targets', redTufWriter.token, targetsV2.text);
    await expectStatus(accepted, 201, 'submit targets v2 with matching namespace authority');
    await expect(accepted.json()).resolves.toMatchObject({
      revoked_publications: [publication.envelope.publication_urn],
    });
  });

  it('revokes publications made unreachable by narrowed delegated path scopes', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles(TUF_REPOSITORY_ID);
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-scope-narrow-writer', ['tuf:write', 'skills:write', 'agents:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-scope-narrow-skill', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-scope-narrowed', skillWriter.token);
    const target = publicationTargetRecord(publication);
    const delegatedKey = createTufKey();
    const delegations = (paths: string[]): TufDelegations => ({
      keys: { [delegatedKey.keyid]: delegatedKey.key },
      roles: [{
        name: 'scoped-role',
        keyids: [delegatedKey.keyid],
        threshold: 1,
        terminating: false,
        paths,
      }],
    });
    const topV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: {},
      delegations: delegations(['skill-*.json']),
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV1.text),
      201,
      'submit top targets with matching delegated scope',
    );
    await expectStatus(
      await postDelegatedTuf(app, 'scoped-role', tufWriter.token, createTargetsDocument({
        root: fixture.root,
        targets_keys: [delegatedKey],
        targets: { [PUBLICATION_TARGET_PATH]: target },
        role_name: 'scoped-role',
      }).text),
      201,
      'submit delegated target under matching scope',
    );
    const topV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
      delegations: delegations(['other-*.json']),
    });
    const acceptedV2 = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV2.text);
    await expectStatus(acceptedV2, 201, 'narrow delegated scope');
    await expect(acceptedV2.json()).resolves.toMatchObject({
      revoked_publications: [publication.envelope.publication_urn],
    });
  });

  it('does not treat out-of-scope delegated targets as preserving a removed top-level publication', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles(TUF_REPOSITORY_ID);
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-out-of-scope-writer', ['tuf:write', 'skills:write', 'agents:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-out-of-scope-skill', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-out-of-scope-target', skillWriter.token);
    const target = publicationTargetRecord(publication);
    const delegatedKey = createTufKey();
    const delegations: TufDelegations = {
      keys: { [delegatedKey.keyid]: delegatedKey.key },
      roles: [{
        name: 'out-of-scope-role',
        keyids: [delegatedKey.keyid],
        threshold: 1,
        terminating: false,
        paths: ['other-*.json'],
      }],
    };
    const topV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
      delegations,
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV1.text),
      201,
      'submit top targets with out-of-scope delegation',
    );
    await expectStatus(
      await postDelegatedTuf(app, 'out-of-scope-role', tufWriter.token, createTargetsDocument({
        root: fixture.root,
        targets_keys: [delegatedKey],
        targets: { [PUBLICATION_TARGET_PATH]: target },
        role_name: 'out-of-scope-role',
      }).text),
      201,
      'submit out-of-scope delegated target binding',
    );
    const topV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
      delegations,
    });
    const acceptedV2 = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV2.text);
    await expectStatus(acceptedV2, 201, 'remove top-level target shadowed only by out-of-scope role');
    await expect(acceptedV2.json()).resolves.toMatchObject({
      revoked_publications: [publication.envelope.publication_urn],
    });
  });

  it('revokes a publication shadowed by a terminating delegation even when a later role binds it', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles(TUF_REPOSITORY_ID);
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-terminating-writer', ['tuf:write', 'skills:write', 'agents:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-terminating-skill', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-terminating-target', skillWriter.token);
    const target = publicationTargetRecord(publication);
    const terminatingKey = createTufKey();
    const fallbackKey = createTufKey();
    const delegations: TufDelegations = {
      keys: {
        [terminatingKey.keyid]: terminatingKey.key,
        [fallbackKey.keyid]: fallbackKey.key,
      },
      roles: [
        {
          name: 'terminating-empty',
          keyids: [terminatingKey.keyid],
          threshold: 1,
          terminating: true,
          paths: ['skill-*.json'],
        },
        {
          name: 'fallback-role',
          keyids: [fallbackKey.keyid],
          threshold: 1,
          terminating: false,
          paths: ['skill-*.json'],
        },
      ],
    };
    const topV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
      delegations,
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV1.text),
      201,
      'submit top targets with terminating and fallback roles',
    );
    await expectStatus(
      await postDelegatedTuf(app, 'terminating-empty', tufWriter.token, createTargetsDocument({
        root: fixture.root,
        targets_keys: [terminatingKey],
        targets: {},
        role_name: 'terminating-empty',
      }).text),
      201,
      'submit empty terminating role',
    );
    await expectStatus(
      await postDelegatedTuf(app, 'fallback-role', tufWriter.token, createTargetsDocument({
        root: fixture.root,
        targets_keys: [fallbackKey],
        targets: { [PUBLICATION_TARGET_PATH]: target },
        role_name: 'fallback-role',
      }).text),
      201,
      'submit fallback role binding target',
    );
    const topV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
      delegations,
    });
    const acceptedV2 = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV2.text);
    await expectStatus(acceptedV2, 201, 'remove top-level target shadowed by terminating role');
    await expect(acceptedV2.json()).resolves.toMatchObject({
      revoked_publications: [publication.envelope.publication_urn],
    });
  });

  it('revokes delegated publications whose role no longer verifies after delegation key rotation', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles(TUF_REPOSITORY_ID);
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-rotation-writer', ['tuf:write', 'skills:write', 'agents:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-rotation-skill', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-rotation-target', skillWriter.token);
    const target = publicationTargetRecord(publication);
    const oldDelegatedKey = createTufKey();
    const newDelegatedKey = createTufKey();
    const delegations = (key: ReturnType<typeof createTufKey>): TufDelegations => ({
      keys: { [key.keyid]: key.key },
      roles: [{
        name: 'rotated-role',
        keyids: [key.keyid],
        threshold: 1,
        terminating: false,
        paths: ['skill-*.json'],
      }],
    });
    const topV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: {},
      delegations: delegations(oldDelegatedKey),
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV1.text),
      201,
      'submit top targets with old delegated key',
    );
    await expectStatus(
      await postDelegatedTuf(app, 'rotated-role', tufWriter.token, createTargetsDocument({
        root: fixture.root,
        targets_keys: [oldDelegatedKey],
        targets: { [PUBLICATION_TARGET_PATH]: target },
        role_name: 'rotated-role',
      }).text),
      201,
      'submit delegated target signed by old key',
    );
    const topV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
      delegations: delegations(newDelegatedKey),
    });
    const acceptedV2 = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV2.text);
    await expectStatus(acceptedV2, 201, 'rotate delegated key while old delegated document remains stored');
    await expect(acceptedV2.json()).resolves.toMatchObject({
      revoked_publications: [publication.envelope.publication_urn],
    });
  });

  it('revokes a delegated publication stale under a rotated root when newer targets keep the role', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles(TUF_REPOSITORY_ID);
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-root-stale-writer', ['tuf:write', 'skills:write', 'agents:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-root-stale-skill', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-root-stale-target', skillWriter.token);
    const target = publicationTargetRecord(publication);
    const delegatedKey = createTufKey();
    const delegations: TufDelegations = {
      keys: { [delegatedKey.keyid]: delegatedKey.key },
      roles: [{
        name: 'stale-root-role',
        keyids: [delegatedKey.keyid],
        threshold: 1,
        terminating: false,
        paths: ['skill-*.json'],
      }],
    };
    const topV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: {},
      delegations,
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV1.text),
      201,
      'submit targets v1 before root rotation',
    );
    await expectStatus(
      await postDelegatedTuf(app, 'stale-root-role', tufWriter.token, createTargetsDocument({
        root: fixture.root,
        targets_keys: [delegatedKey],
        targets: { [PUBLICATION_TARGET_PATH]: target },
        role_name: 'stale-root-role',
      }).text),
      201,
      'submit delegated target bound to old root',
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
      await postTuf(app, TUF_REPOSITORY_ID, 'root', tufWriter.token, rotatedRoot.text),
      201,
      'rotate root over repository with delegated target',
    );
    const topV2 = createTargetsDocument({
      root: rotatedRoot,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
      delegations,
    });
    const acceptedV2 = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV2.text);
    await expectStatus(acceptedV2, 201, 'submit targets v2 under rotated root with stale delegated claim');
    await expect(acceptedV2.json()).resolves.toMatchObject({
      revoked_publications: [publication.envelope.publication_urn],
    });
  });

  it('preserves fallback role publications when a newly declared non-terminating role has no metadata', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles(TUF_REPOSITORY_ID);
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-fallback-missing-writer', ['tuf:write', 'skills:write', 'agents:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-fallback-missing-skill', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-fallback-missing', skillWriter.token);
    const target = publicationTargetRecord(publication);
    const fallbackKey = createTufKey();
    const newRoleKey = createTufKey();
    const fallbackDelegations: TufDelegations = {
      keys: { [fallbackKey.keyid]: fallbackKey.key },
      roles: [{
        name: 'fallback-role',
        keyids: [fallbackKey.keyid],
        threshold: 1,
        terminating: false,
        paths: ['skill-*.json'],
      }],
    };
    const topV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: {},
      delegations: fallbackDelegations,
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV1.text),
      201,
      'submit top targets v1 with fallback role',
    );
    await expectStatus(
      await postDelegatedTuf(app, 'fallback-role', tufWriter.token, createTargetsDocument({
        root: fixture.root,
        targets_keys: [fallbackKey],
        targets: { [PUBLICATION_TARGET_PATH]: target },
        role_name: 'fallback-role',
      }).text),
      201,
      'submit fallback delegated target',
    );
    const topV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
      delegations: {
        keys: {
          [newRoleKey.keyid]: newRoleKey.key,
          [fallbackKey.keyid]: fallbackKey.key,
        },
        roles: [
          {
            name: 'new-role',
            keyids: [newRoleKey.keyid],
            threshold: 1,
            terminating: false,
            paths: ['skill-*.json'],
          },
          fallbackDelegations.roles[0]!,
        ],
      },
    });
    const acceptedV2 = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV2.text);
    await expectStatus(acceptedV2, 201, 'prepend unpublished non-terminating role');
    expect(await acceptedV2.json()).not.toHaveProperty('revoked_publications');
    const current = await app.request('/v1/skills/tuf-fallback-missing/versions/1');
    await expect(current.json()).resolves.toMatchObject({
      skill_version: { properties: { lifecycle_status: 'published' } },
    });
  });

  it('preserves fallback role publications when an earlier delegated role becomes stale', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles(TUF_REPOSITORY_ID);
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-fallback-stale-writer', ['tuf:write', 'skills:write', 'agents:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-fallback-stale-skill', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-fallback-stale', skillWriter.token);
    const target = publicationTargetRecord(publication);
    const staleRoleKey = createTufKey();
    const rotatedStaleRoleKey = createTufKey();
    const fallbackKey = createTufKey();
    const delegations = (
      staleKey: ReturnType<typeof createTufKey>,
    ): TufDelegations => ({
      keys: {
        [staleKey.keyid]: staleKey.key,
        [fallbackKey.keyid]: fallbackKey.key,
      },
      roles: [
        {
          name: 'stale-role',
          keyids: [staleKey.keyid],
          threshold: 1,
          terminating: false,
          paths: ['skill-*.json'],
        },
        {
          name: 'fallback-role',
          keyids: [fallbackKey.keyid],
          threshold: 1,
          terminating: false,
          paths: ['skill-*.json'],
        },
      ],
    });
    const topV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: {},
      delegations: delegations(staleRoleKey),
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV1.text),
      201,
      'submit top targets with stale-role and fallback-role',
    );
    await expectStatus(
      await postDelegatedTuf(app, 'stale-role', tufWriter.token, createTargetsDocument({
        root: fixture.root,
        targets_keys: [staleRoleKey],
        targets: { [PUBLICATION_TARGET_PATH]: target },
        role_name: 'stale-role',
      }).text),
      201,
      'submit stale-role delegated target',
    );
    await expectStatus(
      await postDelegatedTuf(app, 'fallback-role', tufWriter.token, createTargetsDocument({
        root: fixture.root,
        targets_keys: [fallbackKey],
        targets: { [PUBLICATION_TARGET_PATH]: target },
        role_name: 'fallback-role',
      }).text),
      201,
      'submit fallback-role delegated target',
    );
    const topV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
      delegations: delegations(rotatedStaleRoleKey),
    });
    const acceptedV2 = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV2.text);
    await expectStatus(acceptedV2, 201, 'rotate stale-role key while fallback still binds publication');
    expect(await acceptedV2.json()).not.toHaveProperty('revoked_publications');
    const current = await app.request('/v1/skills/tuf-fallback-stale/versions/1');
    await expect(current.json()).resolves.toMatchObject({
      skill_version: { properties: { lifecycle_status: 'published' } },
    });
  });

  it('preserves bindings through cyclic delegated metadata and still enforces removal authority', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles(TUF_REPOSITORY_ID);
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufOnlyWriter = await createScopedKey(deps, 'tuf-cycle-only-writer', ['tuf:write']);
    const authorizedWriter = await createScopedKey(deps, 'tuf-cycle-authorized-writer', ['tuf:write', 'skills:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-cycle-skill-writer', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufOnlyWriter.token);
    const topPublication = await publishSkill(app, 'tuf-cycle-top-target', skillWriter.token);
    const delegatedPublication = await publishSkill(app, 'tuf-cycle-delegated-target', skillWriter.token);
    const topTarget = publicationTargetRecord(topPublication);
    const delegatedTarget = publicationTargetRecord(delegatedPublication);
    const cycleKey = createTufKey();
    const delegations: TufDelegations = {
      keys: { [cycleKey.keyid]: cycleKey.key },
      roles: [{
        name: 'cycle-role',
        keyids: [cycleKey.keyid],
        threshold: 1,
        terminating: false,
        paths: ['*.json'],
      }],
    };
    const topV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: topTarget },
      delegations,
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufOnlyWriter.token, topV1.text),
      201,
      'submit top targets before cyclic delegated metadata',
    );
    const cyclicDelegated = createTargetsDocument({
      root: fixture.root,
      targets_keys: [cycleKey],
      targets: { 'cycle-publication.json': delegatedTarget },
      role_name: 'cycle-role',
      delegations,
    });
    const delegatedResponse = await postDelegatedTuf(app, 'cycle-role', tufOnlyWriter.token, cyclicDelegated.text);
    await expectStatus(delegatedResponse, 201, 'submit self-cyclic delegated metadata');
    expect(await delegatedResponse.json()).not.toHaveProperty('revoked_publications');
    const topAfterCycle = await app.request('/v1/skills/tuf-cycle-top-target/versions/1');
    await expect(topAfterCycle.json()).resolves.toMatchObject({
      skill_version: { properties: { lifecycle_status: 'published' } },
    });
    const delegatedAfterCycle = await app.request('/v1/skills/tuf-cycle-delegated-target/versions/1');
    await expect(delegatedAfterCycle.json()).resolves.toMatchObject({
      skill_version: { properties: { lifecycle_status: 'published' } },
    });

    const topV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufOnlyWriter.token, topV2.text),
      403,
      'TUF_AUTO_REVOCATION_FORBIDDEN',
    );
    const status = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expect(status.json()).resolves.toMatchObject({ targets: { version: 1 } });
    const acceptedV2 = await postTuf(app, TUF_REPOSITORY_ID, 'targets', authorizedWriter.token, topV2.text);
    await expectStatus(acceptedV2, 201, 'remove targets and cyclic delegation with authority');
    await expect(acceptedV2.json()).resolves.toMatchObject({
      revoked_publications: [
        topPublication.envelope.publication_urn,
        delegatedPublication.envelope.publication_urn,
      ].sort(),
    });
  });

  it('still requires revoke authority and revokes removed targets after the previous targets metadata expires', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufOnlyWriter = await createScopedKey(deps, 'tuf-expired-top-only', ['tuf:write']);
    const authorizedWriter = await createScopedKey(deps, 'tuf-expired-top-authorized', ['tuf:write', 'skills:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-expired-top-skill', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufOnlyWriter.token);
    const publication = await publishSkill(app, 'tuf-expired-top-target', skillWriter.token);
    const target = publicationTargetRecord(publication);
    const targetsV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufOnlyWriter.token, targetsV1.text),
      201,
      'submit targets v1 before expiry clock advance',
    );
    const clock = deps.tuf as unknown as { deps: { config: { now?: () => Date } } };
    clock.deps.config.now = () => new Date('2099-01-01T12:00:00Z');
    const targetsV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      expires: '2099-01-02T00:00:00Z',
      targets: {},
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufOnlyWriter.token, targetsV2.text),
      403,
      'TUF_AUTO_REVOCATION_FORBIDDEN',
    );
    const status = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expect(status.json()).resolves.toMatchObject({ targets: { version: 1 } });
    const accepted = await postTuf(app, TUF_REPOSITORY_ID, 'targets', authorizedWriter.token, targetsV2.text);
    await expectStatus(accepted, 201, 'remove target after prior metadata expiry with authority');
    await expect(accepted.json()).resolves.toMatchObject({
      revoked_publications: [publication.envelope.publication_urn],
    });
  });

  it('still revokes an expired delegated target removed by newer targets metadata', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles(TUF_REPOSITORY_ID);
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufOnlyWriter = await createScopedKey(deps, 'tuf-expired-delegated-only', ['tuf:write']);
    const authorizedWriter = await createScopedKey(deps, 'tuf-expired-delegated-authorized', ['tuf:write', 'skills:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-expired-delegated-skill', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufOnlyWriter.token);
    const publication = await publishSkill(app, 'tuf-expired-delegated-target', skillWriter.token);
    const target = publicationTargetRecord(publication);
    const delegatedKey = createTufKey();
    const delegations: TufDelegations = {
      keys: { [delegatedKey.keyid]: delegatedKey.key },
      roles: [{
        name: 'expired-role',
        keyids: [delegatedKey.keyid],
        threshold: 1,
        terminating: false,
        paths: ['skill-*.json'],
      }],
    };
    const topV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: {},
      delegations,
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufOnlyWriter.token, topV1.text),
      201,
      'submit top targets before delegated expiry',
    );
    await expectStatus(
      await postDelegatedTuf(app, 'expired-role', tufOnlyWriter.token, createTargetsDocument({
        root: fixture.root,
        targets_keys: [delegatedKey],
        expires: '2098-06-01T00:00:00Z',
        targets: { [PUBLICATION_TARGET_PATH]: target },
        role_name: 'expired-role',
      }).text),
      201,
      'submit short-lived delegated target',
    );
    const clock = deps.tuf as unknown as { deps: { config: { now?: () => Date } } };
    clock.deps.config.now = () => new Date('2098-07-01T00:00:00Z');
    const topV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufOnlyWriter.token, topV2.text),
      403,
      'TUF_AUTO_REVOCATION_FORBIDDEN',
    );
    const accepted = await postTuf(app, TUF_REPOSITORY_ID, 'targets', authorizedWriter.token, topV2.text);
    await expectStatus(accepted, 201, 'remove expired delegated role with authority');
    await expect(accepted.json()).resolves.toMatchObject({
      revoked_publications: [publication.envelope.publication_urn],
    });
  });

  it('revokes only the replaced publication when a target path is rebound', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-rebind-writer', ['tuf:write', 'skills:write', 'agents:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-rebind-skill', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publicationA = await publishSkill(app, 'tuf-rebind-old', skillWriter.token);
    const publicationB = await publishSkill(app, 'tuf-rebind-new', skillWriter.token);
    const targetA = publicationTargetRecord(publicationA);
    const targetB = publicationTargetRecord(publicationB);
    const targetsV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: targetA },
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, targetsV1.text),
      201,
      'submit targets v1 bound to publication A',
    );
    const targetsV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: { [PUBLICATION_TARGET_PATH]: targetB },
    });
    const acceptedV2 = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, targetsV2.text);
    await expectStatus(acceptedV2, 201, 'rebind target path to publication B');
    await expect(acceptedV2.json()).resolves.toMatchObject({
      revoked_publications: [publicationA.envelope.publication_urn],
    });
    const oldVersion = await app.request('/v1/skills/tuf-rebind-old/versions/1');
    await expect(oldVersion.json()).resolves.toMatchObject({
      skill_version: { properties: { lifecycle_status: 'revoked' } },
    });
    const newVersion = await app.request('/v1/skills/tuf-rebind-new/versions/1');
    await expect(newVersion.json()).resolves.toMatchObject({
      skill_version: { properties: { lifecycle_status: 'published' } },
    });
  });

  it('auto-revokes removed agent publication targets', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-agent-removal-writer', ['tuf:write', 'agents:write']);
    const agentWriter = await createScopedKey(deps, 'tuf-agent-removal-agent', ['agents:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishAgent(app, 'agent:tuf-auto-revoke', agentWriter.token);
    const target = publicationTargetRecord(publication);
    const targetsV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, targetsV1.text),
      201,
      'submit agent targets v1',
    );
    const targetsV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
    });
    const acceptedV2 = await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, targetsV2.text);
    await expectStatus(acceptedV2, 201, 'remove agent target publication');
    await expect(acceptedV2.json()).resolves.toMatchObject({
      revoked_publications: [publication.envelope.publication_urn],
    });
    const versionsResponse = await app.request('/v1/agents/agent%3Atuf-auto-revoke/versions');
    await expectStatus(versionsResponse, 200, 'list agent versions after auto-revocation');
    const versionsBody = await versionsResponse.json() as {
      versions: Array<{ agent_version: { properties: Record<string, unknown> } }>;
    };
    const revokedAgent = versionsBody.versions.find(
      (entry) => entry.agent_version.properties['version'] === 2,
    );
    expect(revokedAgent?.agent_version.properties).toMatchObject({
      lifecycle_status: 'revoked',
      revocation_reason: expect.stringContaining('auto-revoked: TUF target removed'),
    });
  });

  it('fails delegated post-accept revocation retryably and completes it on exact replay', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles(TUF_REPOSITORY_ID);
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-delegated-retry-writer', ['tuf:write', 'skills:write', 'agents:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-delegated-retry-skill', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-delegated-retry-target', skillWriter.token);
    const target = publicationTargetRecord(publication);
    const delegatedKey = createTufKey();
    const delegations: TufDelegations = {
      keys: { [delegatedKey.keyid]: delegatedKey.key },
      roles: [{
        name: 'delegated-retry',
        keyids: [delegatedKey.keyid],
        threshold: 1,
        terminating: false,
        paths: ['skill-*.json'],
      }],
    };
    const topV1 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: {},
      delegations,
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topV1.text),
      201,
      'submit top targets for delegated retry',
    );
    await expectStatus(
      await postDelegatedTuf(app, 'delegated-retry', tufWriter.token, createTargetsDocument({
        root: fixture.root,
        targets_keys: [delegatedKey],
        targets: { [PUBLICATION_TARGET_PATH]: target },
        role_name: 'delegated-retry',
      }).text),
      201,
      'submit delegated target before retry',
    );
    const delegatedV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [delegatedKey],
      version: 2,
      targets: {},
      role_name: 'delegated-retry',
    });
    const originalRevoke = deps.registryCore.revokeSkillVersion.bind(deps.registryCore);
    let failOnce = true;
    deps.registryCore.revokeSkillVersion = async (input) => {
      if (failOnce) {
        failOnce = false;
        throw new Error('transient delegated revocation failure');
      }
      return await originalRevoke(input);
    };
    try {
      const failed = await postDelegatedTuf(app, 'delegated-retry', tufWriter.token, delegatedV2.text);
      await expectHttpError(failed, 500, 'TUF_AUTO_REVOCATION_FAILED');
      const replay = await postDelegatedTuf(app, 'delegated-retry', tufWriter.token, delegatedV2.text);
      await expectStatus(replay, 200, 'replay delegated v2 after revocation failure');
      await expect(replay.json()).resolves.toMatchObject({
        created: false,
        revoked_publications: [publication.envelope.publication_urn],
      });
      const revoked = await app.request('/v1/skills/tuf-delegated-retry-target/versions/1');
      await expect(revoked.json()).resolves.toMatchObject({
        skill_version: { properties: { lifecycle_status: 'revoked' } },
      });
    } finally {
      deps.registryCore.revokeSkillVersion = originalRevoke;
    }
  });

  it('serves consistent snapshot repository layout filenames and rejects consistent_snapshot downgrade', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles(TUF_REPOSITORY_ID, { consistent_snapshot: true });
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-consistent-writer', ['tuf:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-consistent-skill-writer', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);

    const status = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(status, 200, 'consistent snapshot status');
    await expect(status.json()).resolves.toMatchObject({ consistent_snapshot: true });

    const publication = await publishSkill(app, 'tuf-consistent-publication', skillWriter.token);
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
    const snapshot = createSnapshotDocument({
      root: fixture.root,
      targets,
      snapshot_keys: [fixture.snapshotKey],
    });
    const timestamp = createTimestampDocument({
      root: fixture.root,
      snapshot,
      timestamp_keys: [fixture.timestampKey],
    });
    for (const [action, document] of [['targets', targets], ['snapshot', snapshot]] as const) {
      await expectStatus(
        await postTuf(app, TUF_REPOSITORY_ID, action, tufWriter.token, document.text),
        201,
        `submit ${action} for consistent snapshot`,
      );
    }
    await expectHttpError(
      await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/1.timestamp.json`),
      404,
      'TUF_METADATA_NOT_FOUND',
    );
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', tufWriter.token, timestamp.text),
      201,
      'submit timestamp for consistent snapshot',
    );

    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/1.root.json`, fixture.root.text);
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/1.targets.json`, targets.text);
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/1.snapshot.json`, snapshot.text);
    const timestampLayout = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/timestamp.json`);
    await expectStatus(timestampLayout, 200, 'consistent timestamp layout');
    expect(timestampLayout.headers.get('x-signet-tuf-filename')).toBe('timestamp.json');
    expect(await timestampLayout.text()).toBe(timestamp.text);
    const versionedTimestampLayout = await app.request(
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/1.timestamp.json`,
    );
    await expectStatus(versionedTimestampLayout, 200, 'consistent versioned timestamp layout');
    expect(versionedTimestampLayout.headers.get('x-signet-tuf-filename')).toBe('1.timestamp.json');
    expect(versionedTimestampLayout.headers.get('content-digest')).toBe(contentDigest(timestamp.text));
    expect(versionedTimestampLayout.headers.get('x-signet-digest-verified')).toBe('true');
    expect(await versionedTimestampLayout.text()).toBe(timestamp.text);
    await expectHttpError(
      await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/2.timestamp.json`),
      404,
      'TUF_METADATA_NOT_FOUND',
    );

    for (const badPath of [
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/root.json`,
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/targets.json`,
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/0.timestamp.json`,
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/01.timestamp.json`,
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/..%2Froot.json`,
    ]) {
      const response = await app.request(badPath);
      await expectStatus(response, 400, `reject non-consistent layout path ${badPath}`);
    }

    const targetFilename = `${publication.envelope.publication_envelope_sha256}.${PUBLICATION_TARGET_PATH}`;
    const targetLayout = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/targets/${targetFilename}`);
    await expectStatus(targetLayout, 200, 'hash-prefixed consistent target layout');
    expect(targetLayout.headers.get('x-signet-tuf-filename')).toBe(targetFilename);
    expect(targetLayout.headers.get('content-digest')).toBe(contentDigest(publication.frozenBytes.toString('utf8')));
    expect(Buffer.from(await targetLayout.arrayBuffer())).toEqual(publication.frozenBytes);

    await expectHttpError(
      await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/targets/${'0'.repeat(64)}.${PUBLICATION_TARGET_PATH}`),
      409,
      'TUF_TARGET_DIGEST_MISMATCH',
    );
    await expectHttpError(
      await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/targets/${PUBLICATION_TARGET_PATH}`),
      400,
      'TUF_LAYOUT_PATH_INVALID',
    );

    const timestampV2 = createTimestampDocument({
      root: fixture.root,
      snapshot,
      version: 2,
      timestamp_keys: [fixture.timestampKey],
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', tufWriter.token, timestampV2.text),
      201,
      'submit timestamp v2 for consistent snapshot',
    );
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/timestamp.json`, timestampV2.text);
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/1.timestamp.json`, timestamp.text);
    const versionedTimestampV2 = await app.request(
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/2.timestamp.json`,
    );
    await expectStatus(versionedTimestampV2, 200, 'consistent timestamp v2 layout');
    expect(versionedTimestampV2.headers.get('x-signet-tuf-filename')).toBe('2.timestamp.json');
    expect(await versionedTimestampV2.text()).toBe(timestampV2.text);
    await expectHttpError(
      await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/3.timestamp.json`),
      404,
      'TUF_METADATA_NOT_FOUND',
    );

    const newRootKey = createTufKey();
    const downgradedRoot = createRootDocument({
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      consistent_snapshot: false,
      root_keys: [newRootKey],
      targets_keys: [fixture.targetsKey],
      snapshot_keys: [fixture.snapshotKey],
      timestamp_keys: [fixture.timestampKey],
      signers: [fixture.rootKey, newRootKey],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'root', tufWriter.token, downgradedRoot.text),
      409,
      'TUF_CONSISTENT_SNAPSHOT_DOWNGRADE',
    );
  });

  it('supports nested target paths via encoded routes and hash-prefixed basename layout', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles(TUF_REPOSITORY_ID, { consistent_snapshot: true });
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-nested-path-writer', ['tuf:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-nested-path-skill-writer', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-nested-path-publication', skillWriter.token);
    const target = createPublicationTarget({
      repository_id: TUF_REPOSITORY_ID,
      publication_urn: publication.envelope.publication_urn,
      publication_version: 1,
      envelope_sha256: publication.envelope.publication_envelope_sha256!,
      envelope_length: publication.frozenBytes.byteLength,
      artifact_sha256: publication.artifactDigests,
    });
    const nestedPath = 'nested/dir/skill-publication.json';
    const roleKey = createTufKey();
    const topTargets = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: {},
      delegations: {
        keys: { [roleKey.keyid]: roleKey.key },
        roles: [{
          name: 'nested-path-role',
          keyids: [roleKey.keyid],
          threshold: 1,
          terminating: false,
          paths: ['nested/**/*.json'],
        }],
      },
    });
    const delegatedTargets = createTargetsDocument({
      root: fixture.root,
      targets_keys: [roleKey],
      targets: { [nestedPath]: target },
      role_name: 'nested-path-role',
    });
    const snapshot = createSnapshotDocument({
      root: fixture.root,
      targets: topTargets,
      snapshot_keys: [fixture.snapshotKey],
      delegated: { 'nested-path-role': delegatedTargets },
    });
    const timestamp = createTimestampDocument({ root: fixture.root, snapshot, timestamp_keys: [fixture.timestampKey] });
    await expectStatus(await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topTargets.text), 201, 'submit nested-path top targets');
    await expectStatus(await postDelegatedTuf(app, 'nested-path-role', tufWriter.token, delegatedTargets.text), 201, 'submit nested-path delegated targets');
    await expectStatus(await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', tufWriter.token, snapshot.text), 201, 'submit nested-path snapshot');
    await expectStatus(await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', tufWriter.token, timestamp.text), 201, 'submit nested-path timestamp');

    const encodedPath = encodeURIComponent(nestedPath);
    const content = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/target-content/${encodedPath}`);
    await expectStatus(content, 200, 'read nested target content via encoded path');
    expect(Buffer.from(await content.arrayBuffer())).toEqual(publication.frozenBytes);

    const verification = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/verify/${encodedPath}`);
    await expectStatus(verification, 200, 'verify nested target via encoded path');
    expect(await verification.json()).toMatchObject({
      valid: true,
      reason: 'verified',
      target_path: nestedPath,
      targets_role: 'nested-path-role',
      targets_version: 1,
      publication_urn: publication.envelope.publication_urn,
    });

    const digest = publication.envelope.publication_envelope_sha256!;
    const layoutFilename = `nested/dir/${digest}.skill-publication.json`;
    const layout = await app.request(
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/targets/${encodeURIComponent(layoutFilename)}`,
    );
    await expectStatus(layout, 200, 'read nested consistent-snapshot target layout');
    expect(layout.headers.get('x-signet-tuf-filename')).toBe(layoutFilename);
    expect(layout.headers.get('content-digest')).toBe(contentDigest(publication.frozenBytes.toString('utf8')));
    expect(Buffer.from(await layout.arrayBuffer())).toEqual(publication.frozenBytes);

    // Standard external TUF updaters (for example python-tuf) request nested
    // consistent-snapshot target filenames as literal path segments rather
    // than one %2F-encoded segment.
    const rawLayout = await app.request(
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/targets/${layoutFilename}`,
    );
    await expectStatus(rawLayout, 200, 'read nested target layout via literal path segments');
    expect(rawLayout.headers.get('x-signet-tuf-filename')).toBe(layoutFilename);
    expect(rawLayout.headers.get('content-digest')).toBe(contentDigest(publication.frozenBytes.toString('utf8')));
    expect(Buffer.from(await rawLayout.arrayBuffer())).toEqual(publication.frozenBytes);
    await expectHttpError(
      await app.request(
        `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/targets/nested/..%2Fescape.json`,
      ),
      400,
      'TUF_LAYOUT_PATH_INVALID',
    );

    // Whole-path hash prefixes and traversal encodings are rejected fail-closed.
    for (const bad of [
      `${digest}.${nestedPath}`,
      `nested/../escape.json`,
      'nested/%2e%2e/escape.json',
    ]) {
      const response = await app.request(
        `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/targets/${encodeURIComponent(bad)}`,
      );
      expect([400, 404]).toContain(response.status);
    }
    for (const badTarget of ['nested/../escape.json', 'nested/%2e%2e/escape.json', 'nested%2F..%2Fescape.json']) {
      const response = await app.request(
        `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/target-content/${encodeURIComponent(badTarget)}`,
      );
      expect(response.status).toBe(400);
    }
  });

  it('serves unversioned repository layout filenames for legacy roots', async () => {
    const fixture = createTufRepository();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-legacy-layout-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, writer.token);
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', writer.token, fixture.targets.text),
      201,
      'submit legacy targets',
    );
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/root.json`, fixture.root.text);
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/targets.json`, fixture.targets.text);
    await expectHttpError(
      await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/1.root.json`),
      400,
      'TUF_LAYOUT_PATH_INVALID',
    );
    await expectHttpError(
      await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/1.timestamp.json`),
      400,
      'TUF_LAYOUT_PATH_INVALID',
    );

    const snapshotFixture = createTufRepositoryWithSnapshotRoles(TUF_REPOSITORY_ID);
    const snapshotApp = await buildTufApp({ root: snapshotFixture.root });
    const snapshotWriter = await createScopedKey(snapshotApp.deps, 'tuf-legacy-snapshot-layout-writer', ['tuf:write']);
    await bootstrap(snapshotApp.app, TUF_REPOSITORY_ID, snapshotFixture.root, snapshotWriter.token);
    await expectStatus(
      await postTuf(snapshotApp.app, TUF_REPOSITORY_ID, 'targets', snapshotWriter.token, snapshotFixture.targets.text),
      201,
      'submit legacy snapshot-role targets',
    );
    await expectStatus(
      await postTuf(snapshotApp.app, TUF_REPOSITORY_ID, 'snapshot', snapshotWriter.token, snapshotFixture.snapshot.text),
      201,
      'submit legacy snapshot-role snapshot',
    );
    await expectStatus(
      await postTuf(snapshotApp.app, TUF_REPOSITORY_ID, 'timestamp', snapshotWriter.token, snapshotFixture.timestamp.text),
      201,
      'submit legacy snapshot-role timestamp',
    );
    await expectRawMetadata(
      snapshotApp.app,
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/timestamp.json`,
      snapshotFixture.timestamp.text,
    );
    await expectHttpError(
      await snapshotApp.app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/1.timestamp.json`),
      400,
      'TUF_LAYOUT_PATH_INVALID',
    );
  });

  it('routes target reads and verification through delegated targets with snapshot metadata bindings', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles(TUF_REPOSITORY_ID, { consistent_snapshot: true });
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-delegated-writer', ['tuf:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-delegated-skill-writer', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-delegated-publication', skillWriter.token);
    const target = createPublicationTarget({
      repository_id: TUF_REPOSITORY_ID,
      publication_urn: publication.envelope.publication_urn,
      publication_version: 1,
      envelope_sha256: publication.envelope.publication_envelope_sha256!,
      envelope_length: publication.frozenBytes.byteLength,
      artifact_sha256: publication.artifactDigests,
    });
    const delegatedKey = createTufKey();
    const delegations: TufDelegations = {
      keys: { [delegatedKey.keyid]: delegatedKey.key },
      roles: [{
        name: 'skill-targets',
        keyids: [delegatedKey.keyid],
        threshold: 1,
        terminating: false,
        paths: ['skill-*.json'],
      }],
    };
    const topTargets = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: {},
      delegations,
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topTargets.text),
      201,
      'submit top-level targets with delegation',
    );

    const delegatedTargets = createTargetsDocument({
      root: fixture.root,
      targets_keys: [delegatedKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
      role_name: 'skill-targets',
    });
    const postDelegated = async (roleName: string, document: string) =>
      await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/delegated/${roleName}`, {
        method: 'POST',
        headers: headers(tufWriter.token),
        body: document,
      });

    const wrongRole = createTargetsDocument({
      root: fixture.root,
      targets_keys: [delegatedKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
      role_name: 'other-role',
    });
    await expectHttpError(await postDelegated('skill-targets', wrongRole.text), 409, 'TUF_DELEGATED_ROLE_MISMATCH');
    const wrongSigner = createTargetsDocument({
      root: fixture.root,
      targets_keys: [delegatedKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
      role_name: 'skill-targets',
      signers: [fixture.targetsKey],
    });
    await expectHttpError(await postDelegated('skill-targets', wrongSigner.text), 409, 'TUF_THRESHOLD_NOT_MET');
    const unauthorizedRole = createTargetsDocument({
      root: fixture.root,
      targets_keys: [delegatedKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
      role_name: 'other-role',
    });
    await expectHttpError(await postDelegated('other-role', unauthorizedRole.text), 409, 'TUF_DELEGATED_ROLE_NOT_AUTHORIZED');
    const topRoleName = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      role_name: 'skill-targets',
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topRoleName.text),
      409,
      'TUF_TARGETS_ROLE_MISMATCH',
    );

    const acceptedDelegated = await postDelegated('skill-targets', delegatedTargets.text);
    await expectStatus(acceptedDelegated, 201, 'submit delegated targets');
    await expect(acceptedDelegated.json()).resolves.toMatchObject({
      created: true,
      details: {
        role: 'targets',
        role_name: 'skill-targets',
        version: 1,
        valid_signature_count: 1,
        threshold: 1,
      },
    });
    const replayDelegated = await postDelegated('skill-targets', delegatedTargets.text);
    await expectStatus(replayDelegated, 200, 'replay delegated targets');
    await expect(replayDelegated.json()).resolves.toMatchObject({ created: false });

    const snapshotMissingDelegated = createSnapshotDocument({
      root: fixture.root,
      targets: topTargets,
      snapshot_keys: [fixture.snapshotKey],
      omit_delegated_meta: true,
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', tufWriter.token, snapshotMissingDelegated.text),
      409,
      'TUF_SNAPSHOT_ROLE_SET_MISMATCH',
    );

    const snapshot = createSnapshotDocument({
      root: fixture.root,
      targets: topTargets,
      snapshot_keys: [fixture.snapshotKey],
      delegated: { 'skill-targets': delegatedTargets },
    });
    const timestamp = createTimestampDocument({
      root: fixture.root,
      snapshot,
      timestamp_keys: [fixture.timestampKey],
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', tufWriter.token, snapshot.text),
      201,
      'submit snapshot with delegated metadata',
    );
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', tufWriter.token, timestamp.text),
      201,
      'submit timestamp with delegated metadata',
    );

    await expectRawMetadata(
      app,
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/delegated/skill-targets`,
      delegatedTargets.text,
    );
    await expectRawMetadata(
      app,
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/delegated/skill-targets/1`,
      delegatedTargets.text,
    );
    await expectRawMetadata(
      app,
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/1.skill-targets.json`,
      delegatedTargets.text,
    );

    const delegatedStatus = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(delegatedStatus, 200, 'status with delegated targets');
    await expect(delegatedStatus.json()).resolves.toMatchObject({
      consistent_snapshot: true,
      root_valid: true,
      targets_valid: true,
      snapshot_valid: true,
      timestamp_valid: true,
      delegated_targets: [{
        role_name: 'skill-targets',
        valid: true,
        details: { role: 'targets', role_name: 'skill-targets', version: 1 },
      }],
      external_updater: {
        compatible: true,
        blockers: [],
        metadata_base_path: `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/`,
        target_base_path: `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/targets/`,
        target_filename_style: 'hash_prefixed_basename',
      },
    });

    const content = await app.request(
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/target-content/${PUBLICATION_TARGET_PATH}`,
    );
    await expectStatus(content, 200, 'read delegated target bytes');
    expect(Buffer.from(await content.arrayBuffer())).toEqual(publication.frozenBytes);
    const targetLayout = await app.request(
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/targets/${publication.envelope.publication_envelope_sha256}.${PUBLICATION_TARGET_PATH}`,
    );
    await expectStatus(targetLayout, 200, 'read delegated target through consistent layout');
    expect(Buffer.from(await targetLayout.arrayBuffer())).toEqual(publication.frozenBytes);

    expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({
      valid: true,
      reason: 'verified',
      targets_role: 'skill-targets',
      targets_version: 1,
      publication_urn: publication.envelope.publication_urn,
    });

    await expectRawMetadata(
      app,
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/1.skill-targets.json`,
      delegatedTargets.text,
    );

    // A newer delegated targets version invalidates the snapshot binding until
    // a new snapshot and timestamp are published.
    const delegatedV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [delegatedKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
      role_name: 'skill-targets',
      version: 2,
    });
    await expectStatus(await postDelegated('skill-targets', delegatedV2.text), 201, 'submit delegated targets v2');
    expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({
      valid: false,
      reason: 'TUF_SNAPSHOT_DELEGATED_MISMATCH',
    });
  });

  it('requires snapshot roles for delegation and enforces path scopes and terminating delegation order', async () => {
    const legacy = createTufRepository();
    const legacyApp = await buildTufApp({ root: legacy.root });
    const legacyWriter = await createScopedKey(legacyApp.deps, 'tuf-legacy-delegation-writer', ['tuf:write']);
    await bootstrap(legacyApp.app, TUF_REPOSITORY_ID, legacy.root, legacyWriter.token);
    const legacyDelegated = createTufKey();
    const legacyDelegations: TufDelegations = {
      keys: { [legacyDelegated.keyid]: legacyDelegated.key },
      roles: [{
        name: 'legacy-role',
        keyids: [legacyDelegated.keyid],
        threshold: 1,
        terminating: false,
        paths: ['*'],
      }],
    };
    const legacyTargets = createTargetsDocument({
      root: legacy.root,
      targets_keys: [legacy.targetsKey],
      delegations: legacyDelegations,
    });
    await expectHttpError(
      await postTuf(legacyApp.app, TUF_REPOSITORY_ID, 'targets', legacyWriter.token, legacyTargets.text),
      409,
      'TUF_SNAPSHOT_ROLE_NOT_CONFIGURED',
    );

    const fixture = createTufRepositoryWithSnapshotRoles();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-terminating-writer', ['tuf:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-terminating-skill-writer', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-terminating-publication', skillWriter.token);
    const target = createPublicationTarget({
      repository_id: TUF_REPOSITORY_ID,
      publication_urn: publication.envelope.publication_urn,
      publication_version: 1,
      envelope_sha256: publication.envelope.publication_envelope_sha256!,
      envelope_length: publication.frozenBytes.byteLength,
      artifact_sha256: publication.artifactDigests,
    });
    const firstKey = createTufKey();
    const secondKey = createTufKey();
    const targetHashPrefix = sha256Text(PUBLICATION_TARGET_PATH);
    const makeDelegations = (firstTerminating: boolean): TufDelegations => ({
      keys: {
        [firstKey.keyid]: firstKey.key,
        [secondKey.keyid]: secondKey.key,
      },
      roles: [
        {
          name: 'first-role',
          keyids: [firstKey.keyid],
          threshold: 1,
          terminating: firstTerminating,
          paths: ['skill-*.json'],
        },
        {
          name: 'second-role',
          keyids: [secondKey.keyid],
          threshold: 1,
          terminating: false,
          path_hash_prefixes: [targetHashPrefix.slice(0, 16)],
        },
      ],
    });
    const firstDelegated = createTargetsDocument({
      root: fixture.root,
      targets_keys: [firstKey],
      targets: {},
      role_name: 'first-role',
    });
    const secondDelegated = createTargetsDocument({
      root: fixture.root,
      targets_keys: [secondKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
      role_name: 'second-role',
    });
    const topTargets = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: {},
      delegations: makeDelegations(true),
    });
    await expectStatus(await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topTargets.text), 201, 'submit terminating top targets');
    for (const [roleName, document] of [['first-role', firstDelegated], ['second-role', secondDelegated]] as const) {
      const response = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/delegated/${roleName}`, {
        method: 'POST',
        headers: headers(tufWriter.token),
        body: document.text,
      });
      await expectStatus(response, 201, `submit delegated role ${roleName}`);
    }
    const snapshot1 = createSnapshotDocument({
      root: fixture.root,
      targets: topTargets,
      snapshot_keys: [fixture.snapshotKey],
      delegated: { 'first-role': firstDelegated, 'second-role': secondDelegated },
    });
    const timestamp1 = createTimestampDocument({ root: fixture.root, snapshot: snapshot1, timestamp_keys: [fixture.timestampKey] });
    await expectStatus(await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', tufWriter.token, snapshot1.text), 201, 'submit snapshot 1');
    await expectStatus(await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', tufWriter.token, timestamp1.text), 201, 'submit timestamp 1');
    await expectHttpError(
      await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/verify/${PUBLICATION_TARGET_PATH}`),
      404,
      'TUF_TARGET_NOT_FOUND',
    );

    const topTargetsV2 = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      version: 2,
      targets: {},
      delegations: makeDelegations(false),
    });
    await expectStatus(await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topTargetsV2.text), 201, 'submit non-terminating top targets');
    const snapshot2 = createSnapshotDocument({
      root: fixture.root,
      targets: topTargetsV2,
      version: 2,
      snapshot_keys: [fixture.snapshotKey],
      delegated: { 'first-role': firstDelegated, 'second-role': secondDelegated },
    });
    const timestamp2 = createTimestampDocument({ root: fixture.root, snapshot: snapshot2, version: 2, timestamp_keys: [fixture.timestampKey] });
    await expectStatus(await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', tufWriter.token, snapshot2.text), 201, 'submit snapshot 2');
    await expectStatus(await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', tufWriter.token, timestamp2.text), 201, 'submit timestamp 2');
    expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({
      valid: true,
      targets_role: 'second-role',
      targets_version: 1,
    });
  });

  it('rejects snapshots with missing delegated metadata or delegation cycles', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-delegation-cycle-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, writer.token);
    const cycleKey = createTufKey();
    const topTargets = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: {},
      delegations: {
        keys: { [cycleKey.keyid]: cycleKey.key },
        roles: [{
          name: 'cycle-role',
          keyids: [cycleKey.keyid],
          threshold: 1,
          terminating: false,
          paths: ['*'],
        }],
      },
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', writer.token, topTargets.text),
      201,
      'submit cycle top-level targets',
    );
    const missingDelegatedSnapshot = createSnapshotDocument({
      root: fixture.root,
      targets: topTargets,
      snapshot_keys: [fixture.snapshotKey],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', writer.token, missingDelegatedSnapshot.text),
      404,
      'TUF_DELEGATED_METADATA_NOT_FOUND',
    );

    const cycleDelegated = createTargetsDocument({
      root: fixture.root,
      targets_keys: [cycleKey],
      targets: {},
      role_name: 'cycle-role',
      delegations: {
        keys: { [cycleKey.keyid]: cycleKey.key },
        roles: [{
          name: 'cycle-role',
          keyids: [cycleKey.keyid],
          threshold: 1,
          terminating: false,
          paths: ['*'],
        }],
      },
    });
    const delegatedResponse = await app.request(
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/delegated/cycle-role`,
      {
        method: 'POST',
        headers: headers(writer.token),
        body: cycleDelegated.text,
      },
    );
    await expectStatus(delegatedResponse, 201, 'submit cycle delegated metadata');
    const cycleSnapshot = createSnapshotDocument({
      root: fixture.root,
      targets: topTargets,
      snapshot_keys: [fixture.snapshotKey],
      delegated: { 'cycle-role': cycleDelegated },
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', writer.token, cycleSnapshot.text),
      409,
      'TUF_DELEGATION_CYCLE',
    );
  });

  it('stops the full delegation search when a nested terminating role yields no target', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-nested-terminating-writer', ['tuf:write', 'skills:write', 'agents:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-nested-terminating-skill-writer', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-nested-terminating-publication', skillWriter.token);
    const target = createPublicationTarget({
      repository_id: TUF_REPOSITORY_ID,
      publication_urn: publication.envelope.publication_urn,
      publication_version: 1,
      envelope_sha256: publication.envelope.publication_envelope_sha256!,
      envelope_length: publication.frozenBytes.byteLength,
      artifact_sha256: publication.artifactDigests,
    });
    const roleAKey = createTufKey();
    const roleBKey = createTufKey();
    const roleCKey = createTufKey();
    const topTargets = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: {},
      delegations: {
        keys: {
          [roleAKey.keyid]: roleAKey.key,
          [roleBKey.keyid]: roleBKey.key,
        },
        roles: [
          { name: 'role-a', keyids: [roleAKey.keyid], threshold: 1, terminating: false, paths: ['*'] },
          { name: 'role-b', keyids: [roleBKey.keyid], threshold: 1, terminating: false, paths: ['*'] },
        ],
      },
    });
    const roleADelegated = createTargetsDocument({
      root: fixture.root,
      targets_keys: [roleAKey],
      targets: {},
      role_name: 'role-a',
      delegations: {
        keys: { [roleCKey.keyid]: roleCKey.key },
        roles: [
          { name: 'role-c', keyids: [roleCKey.keyid], threshold: 1, terminating: true, paths: ['*'] },
        ],
      },
    });
    const roleBDelegated = createTargetsDocument({
      root: fixture.root,
      targets_keys: [roleBKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
      role_name: 'role-b',
    });
    const roleCDelegated = createTargetsDocument({
      root: fixture.root,
      targets_keys: [roleCKey],
      targets: {},
      role_name: 'role-c',
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topTargets.text),
      201,
      'submit nested-terminating top targets',
    );
    for (const [roleName, document] of [
      ['role-a', roleADelegated],
      ['role-b', roleBDelegated],
      ['role-c', roleCDelegated],
    ] as const) {
      const response = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/delegated/${roleName}`, {
        method: 'POST',
        headers: headers(tufWriter.token),
        body: document.text,
      });
      await expectStatus(response, 201, `submit delegated role ${roleName}`);
    }
    const snapshot = createSnapshotDocument({
      root: fixture.root,
      targets: topTargets,
      snapshot_keys: [fixture.snapshotKey],
      delegated: {
        'role-a': roleADelegated,
        'role-b': roleBDelegated,
        'role-c': roleCDelegated,
      },
    });
    const timestamp = createTimestampDocument({
      root: fixture.root,
      snapshot,
      timestamp_keys: [fixture.timestampKey],
    });
    await expectStatus(await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', tufWriter.token, snapshot.text), 201, 'submit nested-terminating snapshot');
    await expectStatus(await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', tufWriter.token, timestamp.text), 201, 'submit nested-terminating timestamp');

    for (const path of [
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/target-content/${PUBLICATION_TARGET_PATH}`,
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/verify/${PUBLICATION_TARGET_PATH}`,
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/targets/${PUBLICATION_TARGET_PATH}`,
    ]) {
      await expectHttpError(await app.request(path), 404, 'TUF_TARGET_NOT_FOUND');
    }
  });

  it('rejects delegated metadata bound to the wrong root or outliving its parent targets', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-delegated-binding-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, writer.token);
    const roleKey = createTufKey();
    const topTargets = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: {},
      delegations: {
        keys: { [roleKey.keyid]: roleKey.key },
        roles: [
          { name: 'binding-role', keyids: [roleKey.keyid], threshold: 1, terminating: false, paths: ['*'] },
        ],
      },
    });
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'targets', writer.token, topTargets.text),
      201,
      'submit binding top targets',
    );
    const postDelegated = async (document: string) =>
      await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/delegated/binding-role`, {
        method: 'POST',
        headers: headers(writer.token),
        body: document,
      });
    const wrongRoot = createTargetsDocument({
      root: fixture.root,
      targets_keys: [roleKey],
      targets: {},
      role_name: 'binding-role',
      root_binding: { root_version: 2, root_sha256: fixture.root.document_sha256 },
    });
    await expectHttpError(await postDelegated(wrongRoot.text), 409, 'TUF_DELEGATED_ROOT_MISMATCH');
    const outlivesParent = createTargetsDocument({
      root: fixture.root,
      targets_keys: [roleKey],
      targets: {},
      role_name: 'binding-role',
      expires: '2099-01-02T00:00:00Z',
    });
    await expectHttpError(await postDelegated(outlivesParent.text), 409, 'TUF_DELEGATED_EXPIRY_INVALID');
  });

  it('supports nested delegated targets metadata', async () => {
    const fixture = createTufRepositoryWithSnapshotRoles();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const tufWriter = await createScopedKey(deps, 'tuf-nested-writer', ['tuf:write']);
    const skillWriter = await createScopedKey(deps, 'tuf-nested-skill-writer', ['skills:write', 'public-keys:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, tufWriter.token);
    const publication = await publishSkill(app, 'tuf-nested-publication', skillWriter.token);
    const target = createPublicationTarget({
      repository_id: TUF_REPOSITORY_ID,
      publication_urn: publication.envelope.publication_urn,
      publication_version: 1,
      envelope_sha256: publication.envelope.publication_envelope_sha256!,
      envelope_length: publication.frozenBytes.byteLength,
      artifact_sha256: publication.artifactDigests,
    });
    const parentKey = createTufKey();
    const childKey = createTufKey();
    const topTargets = createTargetsDocument({
      root: fixture.root,
      targets_keys: [fixture.targetsKey],
      targets: {},
      delegations: {
        keys: { [parentKey.keyid]: parentKey.key },
        roles: [{
          name: 'parent-role',
          keyids: [parentKey.keyid],
          threshold: 1,
          terminating: false,
          paths: ['*'],
        }],
      },
    });
    const parentDelegated = createTargetsDocument({
      root: fixture.root,
      targets_keys: [parentKey],
      targets: {},
      role_name: 'parent-role',
      delegations: {
        keys: { [childKey.keyid]: childKey.key },
        roles: [{
          name: 'child-role',
          keyids: [childKey.keyid],
          threshold: 1,
          terminating: false,
          paths: ['skill-*.json'],
        }],
      },
    });
    const childDelegated = createTargetsDocument({
      root: fixture.root,
      targets_keys: [childKey],
      targets: { [PUBLICATION_TARGET_PATH]: target },
      role_name: 'child-role',
    });
    await expectStatus(await postTuf(app, TUF_REPOSITORY_ID, 'targets', tufWriter.token, topTargets.text), 201, 'submit nested top targets');
    for (const [roleName, document] of [['parent-role', parentDelegated], ['child-role', childDelegated]] as const) {
      const response = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/delegated/${roleName}`, {
        method: 'POST',
        headers: headers(tufWriter.token),
        body: document.text,
      });
      await expectStatus(response, 201, `submit nested delegated role ${roleName}`);
    }
    const snapshot = createSnapshotDocument({
      root: fixture.root,
      targets: topTargets,
      snapshot_keys: [fixture.snapshotKey],
      delegated: { 'parent-role': parentDelegated, 'child-role': childDelegated },
    });
    const timestamp = createTimestampDocument({ root: fixture.root, snapshot, timestamp_keys: [fixture.timestampKey] });
    await expectStatus(await postTuf(app, TUF_REPOSITORY_ID, 'snapshot', tufWriter.token, snapshot.text), 201, 'submit nested snapshot');
    await expectStatus(await postTuf(app, TUF_REPOSITORY_ID, 'timestamp', tufWriter.token, timestamp.text), 201, 'submit nested timestamp');
    expect(await verifyTarget(app, TUF_REPOSITORY_ID)).toMatchObject({
      valid: true,
      targets_role: 'child-role',
      targets_version: 1,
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

  it('accepts standard-compatible signet.mirrors_role extension roots with mirrors metadata and status', async () => {
    const rootKey = createTufKey();
    const targetsKey = createTufKey();
    const snapshotKey = createTufKey();
    const timestampKey = createTufKey();
    const mirrorsKey = createTufKey();
    const root = createRootDocument({
      consistent_snapshot: true,
      root_keys: [rootKey],
      targets_keys: [targetsKey],
      snapshot_keys: [snapshotKey],
      timestamp_keys: [timestampKey],
      mirrors_keys: [mirrorsKey],
      mirrors_role_encoding: 'signet_extension',
    });
    expect(root.signed.roles.mirrors).toBeUndefined();
    expect(root.signed.signet.mirrors_role).toEqual({
      keyids: [mirrorsKey.keyid],
      threshold: 1,
    });
    const targets = createTargetsDocument({ root, targets_keys: [targetsKey] });
    const snapshot = createSnapshotDocument({ root, targets, snapshot_keys: [snapshotKey] });
    const timestamp = createTimestampDocument({ root, snapshot, timestamp_keys: [timestampKey] });
    const mirrors = createMirrorsDocument({ root, mirrors_keys: [mirrorsKey] });
    const { app, deps } = await buildTufApp({ root });
    const writer = await createScopedKey(deps, 'tuf-extension-mirrors-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, root, writer.token);
    for (const [action, document] of [
      ['targets', targets],
      ['snapshot', snapshot],
      ['timestamp', timestamp],
      ['mirrors', mirrors],
    ] as const) {
      await expectStatus(
        await postTuf(app, TUF_REPOSITORY_ID, action, writer.token, document.text),
        201,
        `submit ${action} for extension mirrors root`,
      );
    }
    const status = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(status, 200, 'status for extension mirrors root');
    await expect(status.json()).resolves.toMatchObject({
      root_valid: true,
      targets_valid: true,
      snapshot_valid: true,
      timestamp_valid: true,
      mirrors_valid: true,
      external_updater: {
        compatible: true,
        blockers: [],
        metadata_base_path: `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/`,
        target_base_path: `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/targets/`,
        target_filename_style: 'hash_prefixed_basename',
      },
    });
    const layout = await app.request(
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/1.mirrors.json`,
    );
    await expectStatus(layout, 200, 'consistent mirrors layout for extension mirrors root');
    expect(await layout.text()).toBe(mirrors.text);
  });

  it('accepts root-bound mirrors metadata with replay, version progression, raw/layout reads, and status', async () => {
    const fixture = createTufRepositoryWithMirrorsRoles();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-mirrors-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, writer.token);

    const initialStatus = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(initialStatus, 200, 'initial mirrors status');
    const initialStatusBody = await initialStatus.json() as Record<string, unknown>;
    expect(initialStatusBody).toMatchObject({
      root_valid: true,
      mirrors_valid: false,
      external_updater: {
        compatible: false,
        blockers: ['missing_snapshot_timestamp_roles', 'mirrors_role_present', 'targets_invalid'],
      },
    });
    expect(initialStatusBody).not.toHaveProperty('mirrors');

    const first = fixture.mirrors;
    const firstResponse = await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, first.text);
    await expectStatus(firstResponse, 201, 'submit mirrors v1');
    await expect(firstResponse.json()).resolves.toMatchObject({
      created: true,
      details: {
        repository_id: TUF_REPOSITORY_ID,
        role: 'mirrors',
        version: 1,
        document_sha256: first.document_sha256,
        root_version: 1,
        root_sha256: fixture.root.document_sha256,
        valid_signature_count: 1,
        threshold: 1,
      },
    });

    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/mirrors`, first.text);
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/mirrors/1`, first.text);
    const layout = await app.request(
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/mirrors.json`,
    );
    await expectStatus(layout, 200, 'legacy mirrors layout read');
    expect(layout.headers.get('x-signet-tuf-filename')).toBe('mirrors.json');
    expect(layout.headers.get('content-digest')).toBe(contentDigest(first.text));
    expect(await layout.text()).toBe(first.text);
    await expectHttpError(
      await app.request(
        `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/1.mirrors.json`,
      ),
      400,
      'TUF_LAYOUT_PATH_INVALID',
    );

    const status = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(status, 200, 'mirrors status');
    await expect(status.json()).resolves.toMatchObject({
      root_valid: true,
      mirrors_valid: true,
      mirrors: { role: 'mirrors', version: 1, document_sha256: first.document_sha256 },
    });

    const replay = await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, first.text);
    await expectStatus(replay, 200, 'identical mirrors replay');
    await expect(replay.json()).resolves.toMatchObject({
      created: false,
      details: { document_sha256: first.document_sha256, version: 1 },
    });

    const conflicting = createMirrorsDocument({
      root: fixture.root,
      mirrors_keys: [fixture.mirrorsKey],
      version: 1,
      mirrors: [createMirrorEntry({ urlbase: 'https://other-mirror.example.test' })],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, conflicting.text),
      409,
      'TUF_VERSION_CONFLICT',
    );

    const skipped = createMirrorsDocument({
      root: fixture.root,
      mirrors_keys: [fixture.mirrorsKey],
      version: 3,
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, skipped.text),
      409,
      'TUF_VERSION_ROLLBACK',
    );

    const second = createMirrorsDocument({
      root: fixture.root,
      mirrors_keys: [fixture.mirrorsKey],
      version: 2,
      mirrors: [
        createMirrorEntry({
          urlbase: 'https://cdn.example.test',
          metapath: '',
          targetspath: 'repo/targets/',
          metacontent: ['root.json', '*.targets.json'],
          targetscontent: ['*.json'],
          custom: { region: 'us-east' },
        }),
        createMirrorEntry({
          urlbase: 'http://mirror-2.example.test',
          targetspath: '',
          targetscontent: ['skill-*'],
        }),
      ],
    });
    const secondResponse = await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, second.text);
    await expectStatus(secondResponse, 201, 'submit mirrors v2');
    await expect(secondResponse.json()).resolves.toMatchObject({
      created: true,
      details: { role: 'mirrors', version: 2, root_version: 1 },
    });
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/mirrors`, second.text);
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/mirrors/1`, first.text);
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/mirrors/2`, second.text);
    const finalStatus = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(finalStatus, 200, 'updated mirrors status');
    await expect(finalStatus.json()).resolves.toMatchObject({
      mirrors_valid: true,
      mirrors: { role: 'mirrors', version: 2, document_sha256: second.document_sha256 },
    });
  });

  it('enforces the root-configured mirrors threshold', async () => {
    const rootKey = createTufKey();
    const targetsKey = createTufKey();
    const mirrorKeyA = createTufKey();
    const mirrorKeyB = createTufKey();
    const root = createRootDocument({
      repository_id: TUF_REPOSITORY_ID,
      root_keys: [rootKey],
      targets_keys: [targetsKey],
      mirrors_keys: [mirrorKeyA, mirrorKeyB],
      mirrors_threshold: 2,
    });
    const { app, deps } = await buildTufApp({ root });
    const writer = await createScopedKey(deps, 'tuf-mirrors-threshold-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, root, writer.token);

    const underThreshold = createMirrorsDocument({
      root,
      mirrors_keys: [mirrorKeyA, mirrorKeyB],
      signers: [mirrorKeyA],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, underThreshold.text),
      409,
      'TUF_THRESHOLD_NOT_MET',
    );

    const accepted = createMirrorsDocument({
      root,
      mirrors_keys: [mirrorKeyA, mirrorKeyB],
    });
    const acceptedResponse = await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, accepted.text);
    await expectStatus(acceptedResponse, 201, 'submit mirrors meeting threshold 2');
    await expect(acceptedResponse.json()).resolves.toMatchObject({
      created: true,
      details: {
        role: 'mirrors',
        version: 1,
        valid_signature_count: 2,
        threshold: 2,
      },
    });
  });

  it('serves version-prefixed mirrors layout filenames when consistent_snapshot is enabled', async () => {
    const fixture = createTufRepositoryWithMirrorsRoles(TUF_REPOSITORY_ID, {
      consistent_snapshot: true,
    });
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-mirrors-consistent-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, writer.token);
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, fixture.mirrors.text),
      201,
      'submit mirrors under consistent snapshot root',
    );
    const layout = await app.request(
      `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/1.mirrors.json`,
    );
    await expectStatus(layout, 200, 'consistent mirrors layout read');
    expect(layout.headers.get('x-signet-tuf-filename')).toBe('1.mirrors.json');
    expect(layout.headers.get('content-digest')).toBe(contentDigest(fixture.mirrors.text));
    expect(await layout.text()).toBe(fixture.mirrors.text);
    await expectHttpError(
      await app.request(
        `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/repository/metadata/mirrors.json`,
      ),
      400,
      'TUF_LAYOUT_PATH_INVALID',
    );
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/mirrors`, fixture.mirrors.text);
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/mirrors/1`, fixture.mirrors.text);
  });

  it('rejects mirrors metadata without a configured role, with a wrong signer, mismatched root binding, or invalid expiry/mirrors', async () => {
    const legacy = createTufRepository();
    const legacyApp = await buildTufApp({ root: legacy.root });
    const legacyWriter = await createScopedKey(legacyApp.deps, 'tuf-mirrors-legacy-writer', ['tuf:write']);
    await bootstrap(legacyApp.app, TUF_REPOSITORY_ID, legacy.root, legacyWriter.token);
    const unconfigured = createMirrorsDocument({
      root: legacy.root,
      mirrors_keys: [createTufKey()],
    });
    await expectHttpError(
      await postTuf(legacyApp.app, TUF_REPOSITORY_ID, 'mirrors', legacyWriter.token, unconfigured.text),
      409,
      'TUF_MIRRORS_ROLE_NOT_CONFIGURED',
    );
    const legacyStatus = await legacyApp.app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(legacyStatus, 200, 'status without mirrors role');
    const legacyStatusBody = await legacyStatus.json() as Record<string, unknown>;
    expect(legacyStatusBody).toMatchObject({ mirrors_valid: false });
    expect(legacyStatusBody).not.toHaveProperty('mirrors');
    await expectHttpError(
      await postTuf(legacyApp.app, TUF_REPOSITORY_ID, 'delegated/mirrors' as TufWriteAction, legacyWriter.token, legacy.targets.text),
      400,
      'VALIDATION_ERROR',
    );

    const fixture = createTufRepositoryWithMirrorsRoles();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-mirrors-invalid-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, writer.token);

    const wrongSigner = createMirrorsDocument({
      root: fixture.root,
      mirrors_keys: [fixture.mirrorsKey],
      signers: [fixture.targetsKey],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, wrongSigner.text),
      409,
      'TUF_THRESHOLD_NOT_MET',
    );

    for (const root_binding of [
      { root_version: 2, root_sha256: fixture.root.document_sha256 },
      { root_version: 1, root_sha256: '00'.repeat(32) },
    ]) {
      const wrongRoot = createMirrorsDocument({
        root: fixture.root,
        mirrors_keys: [fixture.mirrorsKey],
        root_binding,
      });
      await expectHttpError(
        await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, wrongRoot.text),
        409,
        'TUF_MIRRORS_ROOT_MISMATCH',
      );
    }

    const outlivesRoot = createMirrorsDocument({
      root: fixture.root,
      mirrors_keys: [fixture.mirrorsKey],
      expires: ROTATED_ROOT_EXPIRES,
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, outlivesRoot.text),
      409,
      'TUF_MIRRORS_EXPIRY_INVALID',
    );

    const expired = createMirrorsDocument({
      root: fixture.root,
      mirrors_keys: [fixture.mirrorsKey],
      expires: '2000-01-01T00:00:00Z',
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, expired.text),
      409,
      'TUF_METADATA_EXPIRED',
    );

    const emptyMirrors = createMirrorsDocument({
      root: fixture.root,
      mirrors_keys: [fixture.mirrorsKey],
      mirrors: [],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, emptyMirrors.text),
      400,
      'TUF_MIRRORS_METADATA_INVALID',
    );

    const tooManyMirrors = createMirrorsDocument({
      root: fixture.root,
      mirrors_keys: [fixture.mirrorsKey],
      mirrors: Array.from({ length: TUF_METADATA_LIMITS.max_mirrors + 1 }, (_, index) =>
        createMirrorEntry({ urlbase: `https://mirror-${index}.example.test` })),
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, tooManyMirrors.text),
      400,
      'TUF_MIRRORS_COUNT_EXCEEDED',
    );

    const invalidEntries = [
      { urlbase: 'ftp://mirror.example.test' },
      { urlbase: 'https://user:pass@mirror.example.test' },
      { urlbase: 'https://mirror.example.test/?token=secret' },
      { urlbase: 'https://mirror.example.test/?' },
      { urlbase: 'https://mirror.example.test/#fragment' },
      { urlbase: 'https://mirror.example.test/#' },
      { urlbase: 'https://@mirror.example.test' },
      { urlbase: 'https:mirror.example.test' },
      { urlbase: 'https://mirror.example.test\\evil' },
      { urlbase: 'https://exa|mple.test' },
      { urlbase: 'https://exa%mple.test' },
      { urlbase: 'https://999.999.999.999/x' },
      { urlbase: 'http:///example.com' },
      { urlbase: 'https:////example.com' },
      { metapath: '../escape' },
      { metapath: '/absolute' },
      { targetspath: 'bad segment' },
      { metacontent: [] as string[], targetscontent: [] as string[] },
      { metacontent: ['/absolute'] },
      { targetscontent: ['../escape'] },
      { targetscontent: ['dupe', 'dupe'] },
      { targetscontent: ['bad segment'] },
    ];
    for (const override of invalidEntries) {
      const invalid = createMirrorsDocument({
        root: fixture.root,
        mirrors_keys: [fixture.mirrorsKey],
        mirrors: [createMirrorEntry(override)],
      });
      await expectHttpError(
        await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, invalid.text),
        400,
        'TUF_MIRROR_INVALID',
      );
    }
    const invalidCustom = createMirrorsDocument({
      root: fixture.root,
      mirrors_keys: [fixture.mirrorsKey],
      mirrors: [{ ...createMirrorEntry(), custom: 'not-an-object' as unknown as Record<string, unknown> }],
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, invalidCustom.text),
      400,
      'TUF_MIRROR_INVALID',
    );

    // No rejected mirrors document allocated version 1.
    const accepted = await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, fixture.mirrors.text);
    await expectStatus(accepted, 201, 'submit valid mirrors after rejected inputs');
    await expect(accepted.json()).resolves.toMatchObject({
      created: true,
      details: { role: 'mirrors', version: 1 },
    });
  });

  it('invalidates mirrors metadata on root rotation until reissued under the new root', async () => {
    const fixture = createTufRepositoryWithMirrorsRoles();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-mirrors-rotation-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, writer.token);
    const first = await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, fixture.mirrors.text);
    await expectStatus(first, 201, 'submit mirrors under root v1');

    const newRootKey = createTufKey();
    const rotatedRoot = createRootDocument({
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      root_keys: [newRootKey],
      targets_keys: [fixture.targetsKey],
      mirrors_keys: [fixture.mirrorsKey],
      signers: [fixture.rootKey, newRootKey],
    });
    const rotation = await postTuf(app, TUF_REPOSITORY_ID, 'root', writer.token, rotatedRoot.text);
    await expectStatus(rotation, 201, 'rotate root with existing mirrors role');

    const staleStatus = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(staleStatus, 200, 'status after root rotation with stale mirrors');
    await expect(staleStatus.json()).resolves.toMatchObject({
      root_valid: true,
      mirrors_valid: false,
      mirrors: { role: 'mirrors', version: 1, root_version: 1 },
    });

    const staleV2 = createMirrorsDocument({
      root: rotatedRoot,
      mirrors_keys: [fixture.mirrorsKey],
      version: 2,
      root_binding: { root_version: 1, root_sha256: fixture.root.document_sha256 },
    });
    // Signed for the new root but declaring the old root binding must fail closed.
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, staleV2.text),
      409,
      'TUF_MIRRORS_ROOT_MISMATCH',
    );

    const reissued = createMirrorsDocument({
      root: rotatedRoot,
      mirrors_keys: [fixture.mirrorsKey],
      version: 2,
    });
    const reissuedResponse = await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, reissued.text);
    await expectStatus(reissuedResponse, 201, 'reissue mirrors under root v2');
    await expect(reissuedResponse.json()).resolves.toMatchObject({
      details: { role: 'mirrors', version: 2, root_version: 2, root_sha256: rotatedRoot.document_sha256 },
    });
    const currentStatus = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(currentStatus, 200, 'status after mirrors reissue');
    await expect(currentStatus.json()).resolves.toMatchObject({
      root_valid: true,
      mirrors_valid: true,
      mirrors: { role: 'mirrors', version: 2, root_version: 2 },
    });
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/mirrors/1`, fixture.mirrors.text);

    const nextRootKey = createTufKey();
    const rootWithoutMirrors = createRootDocument({
      version: 3,
      expires: ROTATED_TWICE_ROOT_EXPIRES,
      root_keys: [nextRootKey],
      targets_keys: [fixture.targetsKey],
      signers: [newRootKey, nextRootKey],
    });
    const roleRemoval = await postTuf(app, TUF_REPOSITORY_ID, 'root', writer.token, rootWithoutMirrors.text);
    await expectStatus(roleRemoval, 201, 'rotate root to remove mirrors role');
    const noRoleStatus = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(noRoleStatus, 200, 'status after mirrors role removal');
    await expect(noRoleStatus.json()).resolves.toMatchObject({
      root_valid: true,
      mirrors_valid: false,
      mirrors: { role: 'mirrors', version: 2, root_version: 2 },
    });
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/mirrors/1`, fixture.mirrors.text);
    const afterRoleRemoval = createMirrorsDocument({
      root: rootWithoutMirrors,
      mirrors_keys: [fixture.mirrorsKey],
      version: 3,
    });
    await expectHttpError(
      await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, afterRoleRemoval.text),
      409,
      'TUF_MIRRORS_ROLE_NOT_CONFIGURED',
    );
  });

  it('reports mirrors_valid false after accepted mirrors metadata expires', async () => {
    const fixture = createTufRepositoryWithMirrorsRoles();
    const { app, deps } = await buildTufApp({ root: fixture.root });
    const writer = await createScopedKey(deps, 'tuf-mirrors-expiry-writer', ['tuf:write']);
    await bootstrap(app, TUF_REPOSITORY_ID, fixture.root, writer.token);
    await expectStatus(
      await postTuf(app, TUF_REPOSITORY_ID, 'mirrors', writer.token, fixture.mirrors.text),
      201,
      'submit mirrors before expiry clock advance',
    );
    const liveStatus = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(liveStatus, 200, 'mirrors status before expiry');
    await expect(liveStatus.json()).resolves.toMatchObject({ root_valid: true, mirrors_valid: true });

    const clock = deps.tuf as unknown as { deps: { config: { now?: () => Date } } };
    clock.deps.config.now = () => new Date('2098-03-01T00:00:00Z');
    const expiredStatus = await app.request(`/v1/tuf/repositories/${TUF_REPOSITORY_ID}/status`);
    await expectStatus(expiredStatus, 200, 'mirrors status after expiry');
    await expect(expiredStatus.json()).resolves.toMatchObject({
      root_valid: true,
      mirrors_valid: false,
      mirrors: { role: 'mirrors', version: 1 },
    });
    await expectRawMetadata(app, `/v1/tuf/repositories/${TUF_REPOSITORY_ID}/mirrors/1`, fixture.mirrors.text);
  });
});
