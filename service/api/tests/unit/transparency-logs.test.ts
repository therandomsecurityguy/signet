import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as signBytes } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { buildAppDependencies, type AppDependencyOverrides } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { GetTransparencyWitnessCoverageOutputSchema } from '../../src/contracts/transparency-logs/get-transparency-witness-coverage.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import type {
  ArtifactRecord,
  ArtifactStore,
  GetArtifactResult,
  PutArtifactInput,
} from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';

// Shared oracle with the Go runtime tests (service/tessera-runtime).
const SPEC_FIXTURE = JSON.parse(
  readFileSync(new URL('../../../tessera-runtime/testdata/signed-notes/spec-note-v1.json', import.meta.url), 'utf8'),
) as {
  name: string;
  tree_size: number;
  root_hash_hex: string;
  seed_hex: string;
  key_hash_hex: string;
  note_body: string;
  signed_note: string;
};

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

type TestAppLike = {
  request: (input: string, init?: RequestInit) => Response | Promise<Response>;
};

class TestArtifactStore implements ArtifactStore {
  private readonly objects = new Map<string, { record: ArtifactRecord; bytes: Uint8Array }>();
  readonly hidden = new Set<string>();

  async put(input: PutArtifactInput): Promise<ArtifactRecord> {
    const bytes = new Uint8Array(input.bytes);
    const sha256 = createHash('sha256').update(bytes).digest('hex');
    const record: ArtifactRecord = {
      sha256,
      size_bytes: bytes.byteLength,
      ...(input.media_type ? { media_type: input.media_type } : {}),
      ...(input.original_path ? { original_path: input.original_path } : {}),
    };
    this.objects.set(sha256, { record, bytes });
    return { ...record };
  }

  async getBySha256(sha256: string): Promise<GetArtifactResult | null> {
    if (this.hidden.has(sha256)) return null;
    const object = this.objects.get(sha256);
    if (!object) return null;
    const computed_sha256 = createHash('sha256').update(object.bytes).digest('hex');
    return {
      record: { ...object.record },
      bytes: new Uint8Array(object.bytes),
      computed_sha256,
      digest_verified: computed_sha256 === sha256,
    };
  }
}

async function buildTestApp(overrides?: AppDependencyOverrides) {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
  });
  const deps = buildAppDependencies(env, overrides);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Transparency Writer' });
  return { app: buildApp(deps), token, deps };
}

async function createTrustedKey(
  app: TestAppLike,
  token: string,
  input: { keyRef: string; owner: string; validFrom?: string; validTo?: string; supersedesKeyRef?: string },
) {
  const pair = generateKeyPairSync('ed25519');
  const publicKeyPem = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const create = await app.request('/v1/public-keys', {
    method: 'POST',
    headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      key_ref: input.keyRef,
      algorithm: 'ed25519',
      public_key_pem: publicKeyPem,
      owner: input.owner,
      ...(input.validFrom ? { valid_from: input.validFrom } : {}),
      ...(input.validTo ? { valid_to: input.validTo } : {}),
      ...(input.supersedesKeyRef ? { supersedes_key_ref: input.supersedesKeyRef } : {}),
    }),
  });
  expect(create.status).toBe(201);
  return pair.privateKey;
}

function leafHash(payload: string) {
  return createHash('sha256').update(Buffer.concat([Buffer.from([0x00]), Buffer.from(payload, 'utf8')])).digest();
}

function nodeHash(left: Uint8Array, right: Uint8Array) {
  return createHash('sha256').update(Buffer.concat([Buffer.from([0x01]), Buffer.from(left), Buffer.from(right)])).digest();
}

function checkpointBody(origin: string, treeSize: number, rootHash: string) {
  return `${origin}\n${treeSize}\n${rootHash}\n`;
}

function signedCheckpointNote(
  body: string,
  signatures:
    | string
    | Array<{
        signer: string;
        detachedSignature: string;
        keyHintBytes?: number[];
      }>,
) {
  const entries = typeof signatures === 'string' ? [{ signer: 'sg-main-log', detachedSignature: signatures }] : signatures;
  const signatureLines = entries.map((entry, index) => {
    const raw = Buffer.from(entry.detachedSignature.replace(/^base64:/, ''), 'base64');
    const keyHint = Buffer.from(entry.keyHintBytes ?? [0, 0, 0, index]);
    const withKeyHint = Buffer.concat([keyHint, raw]).toString('base64');
    return `— ${entry.signer} ${withKeyHint}`;
  });
  return `${body}\n${signatureLines.join('\n')}\n`;
}

/**
 * Spec note-key hint (bigendian32(SHA256(origin + "\n" + 0x01||pubkey))[:4]).
 * Signed-note submissions for Ed25519 trusted keys must carry it — the seam
 * binds note signatures to key identity per the transparency-dev spec.
 */
function specKeyHint(origin: string, privateKey: KeyObject): number[] {
  const publicDer = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
  const keyData = Buffer.concat([Buffer.from([0x01]), publicDer.subarray(publicDer.length - 32)]);
  return [...createHash('sha256').update(origin).update('\n').update(keyData).digest().subarray(0, 4)];
}

describe('transparency log routes', () => {
  it('registers checkpoints, verifies append-only evolution, and validates witness quorum', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKeyV1 = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-v1',
      owner: 'security-team',
    });
    const witnessKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-v1',
      owner: 'witness-ops',
    });

    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-main-log',
        origin: 'sg-main-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-v1',
        log_type: 'tessera',
        witness_quorum: 1,
      }),
    });
    expect(createLog.status).toBe(201);

    const attachWitness = await app.request('/v1/transparency-logs/sg-main-log/witnesses', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        witness_id: 'witness-alpha',
        key_ref: 'kms://registry/witness-v1',
        witness_type: 'witness',
      }),
    });
    expect(attachWitness.status).toBe(201);

    const leafOne = leafHash('entry-1');
    const rootOne = `base64:${leafOne.toString('base64')}`;
    const checkpointBodyOne = checkpointBody('sg-main-log', 1, rootOne);
    const checkpointSigOne = `base64:${signBytes(null, Buffer.from(checkpointBodyOne, 'utf8'), checkpointKeyV1).toString('base64')}`;
    const witnessSigOne = `base64:${signBytes(null, Buffer.from(checkpointBodyOne, 'utf8'), witnessKey).toString('base64')}`;

    const createCheckpointOne = await app.request('/v1/transparency-logs/sg-main-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        checkpoint_body: checkpointBodyOne,
        checkpoint_signature: checkpointSigOne,
        witness_attestations: [{ witness_id: 'witness-alpha', signature: witnessSigOne }],
      }),
    });
    expect(createCheckpointOne.status).toBe(200);

    const leafTwo = leafHash('entry-2');
    const rootTwoHash = nodeHash(leafOne, leafTwo);
    const rootTwo = `base64:${rootTwoHash.toString('base64')}`;
    const checkpointBodyTwo = checkpointBody('sg-main-log', 2, rootTwo);
    const checkpointSigTwo = `base64:${signBytes(null, Buffer.from(checkpointBodyTwo, 'utf8'), checkpointKeyV1).toString('base64')}`;
    const witnessSigTwo = `base64:${signBytes(null, Buffer.from(checkpointBodyTwo, 'utf8'), witnessKey).toString('base64')}`;

    const createCheckpointTwo = await app.request('/v1/transparency-logs/sg-main-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        checkpoint_body: checkpointBodyTwo,
        checkpoint_signature: checkpointSigTwo,
        consistency_proof: {
          previous_tree_size: 1,
          previous_root_hash: rootOne,
          proof_hashes: [rootOne, `base64:${leafTwo.toString('base64')}`],
        },
        witness_attestations: [{ witness_id: 'witness-alpha', signature: witnessSigTwo }],
      }),
    });
    expect(createCheckpointTwo.status).toBe(200);
    const checkpointTwoCreated = (await createCheckpointTwo.json()) as {
      checkpoint_artifact_urn: string;
    };
    const replayCheckpointTwo = await app.request('/v1/transparency-logs/sg-main-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        checkpoint_body: checkpointBodyTwo,
        checkpoint_signature: checkpointSigTwo,
        consistency_proof: {
          previous_tree_size: 1,
          previous_root_hash: rootOne,
          proof_hashes: [rootOne, `base64:${leafTwo.toString('base64')}`],
        },
        witness_attestations: [{ witness_id: 'witness-alpha', signature: witnessSigTwo }],
      }),
    });
    expect(replayCheckpointTwo.status).toBe(200);
    await expect(replayCheckpointTwo.json()).resolves.toMatchObject({
      checkpoint_artifact_urn: checkpointTwoCreated.checkpoint_artifact_urn,
    });

    const leafTwoAlt = leafHash('entry-2-alt');
    const rootTwoAlt = `base64:${nodeHash(leafOne, leafTwoAlt).toString('base64')}`;
    const checkpointBodyObserved = checkpointBody('sg-main-log', 2, rootTwoAlt);
    const checkpointSigObserved = `base64:${signBytes(null, Buffer.from(checkpointBodyObserved, 'utf8'), checkpointKeyV1).toString('base64')}`;
    const observeConflict = await app.request('/v1/transparency-logs/sg-main-log/observations', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        checkpoint_body: checkpointBodyObserved,
        checkpoint_signature: checkpointSigObserved,
        observed_from_type: 'peer',
        observed_from_id: 'observer-beta',
      }),
    });
    expect(observeConflict.status).toBe(200);

    const gossip = await app.request('/v1/transparency-logs/sg-main-log/gossip-events', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        from_witness_id: 'witness-alpha',
        to_witness_id: 'witness-alpha',
        checkpoint_artifact_urn: checkpointTwoCreated.checkpoint_artifact_urn,
      }),
    });
    expect(gossip.status).toBe(200);
    await expect(gossip.json()).resolves.toMatchObject({
      log_id: 'sg-main-log',
      from_witness_id: 'witness-alpha',
      to_witness_id: 'witness-alpha',
      event_type: 'checkpoint_gossip',
    });

    const getLog = await app.request('/v1/transparency-logs/sg-main-log');
    expect(getLog.status).toBe(200);
    await expect(getLog.json()).resolves.toMatchObject({
      transparency_log: {
        properties: {
          log_id: 'sg-main-log',
          checkpoint_key_ref: 'kms://registry/checkpoint-v1',
          witness_quorum: 1,
        },
      },
      current_checkpoint: {
        tree_size: 2,
        root_hash: rootTwo,
        checkpoint_signature_valid: true,
        append_only_verified: true,
      },
      checkpoints: expect.arrayContaining([
        expect.objectContaining({ tree_size: 1, root_hash: rootOne }),
        expect.objectContaining({ tree_size: 2, root_hash: rootTwo }),
      ]),
      witnesses: [
        expect.objectContaining({
          witness_id: 'witness-alpha',
          key_ref: 'kms://registry/witness-v1',
        }),
      ],
    });

    const verifyLog = await app.request('/v1/transparency-logs/sg-main-log/verification');
    expect(verifyLog.status).toBe(200);
    await expect(verifyLog.json()).resolves.toMatchObject({
      checkpoint_signature_valid: true,
      checkpoint_consistency_verified: true,
      trusted_checkpoint_key_resolved: true,
      witness_quorum_required: 1,
      witness_quorum_met: true,
      verification_status: 'consistency_failure',
      checkpoint_chain: {
        status: 'verified',
        verified: true,
        total_checkpoints: 2,
        body_bindings_verified: true,
        checkpoint_signatures_verified: true,
        consistency_links_verified: true,
        entries: expect.arrayContaining([
          expect.objectContaining({
            tree_size: 1,
            root_hash: rootOne,
            body_binding_verified: true,
            checkpoint_signature_verified: true,
          }),
          expect.objectContaining({
            tree_size: 2,
            root_hash: rootTwo,
            body_binding_verified: true,
            checkpoint_signature_verified: true,
          }),
        ]),
        links: [
          expect.objectContaining({
            from_tree_size: 1,
            to_tree_size: 2,
            relation: 'growth',
            root_consistent: true,
            consistency_proof_verified: true,
          }),
        ],
      },
      checkpoint_history: expect.arrayContaining([
        expect.objectContaining({ tree_size: 1, root_hash: rootOne }),
        expect.objectContaining({ tree_size: 2, root_hash: rootTwo }),
      ]),
      observations: expect.arrayContaining([
        expect.objectContaining({
          observed_from_type: 'peer',
          observed_from_id: 'observer-beta',
          tree_size: 2,
          root_hash: rootTwoAlt,
        }),
      ]),
      disagreements: expect.arrayContaining([
        expect.objectContaining({
          kind: 'same_size_different_root',
          log_id: 'sg-main-log',
        }),
      ]),
      gossip_events: expect.arrayContaining([
        expect.objectContaining({
          log_id: 'sg-main-log',
          from_witness_id: 'witness-alpha',
          to_witness_id: 'witness-alpha',
        }),
      ]),
      witness_checks: [
        expect.objectContaining({
          witness_id: 'witness-alpha',
          trusted_witness_resolved: true,
          trusted_key_resolved: true,
          signature_valid: true,
          verification_status: 'verified',
        }),
      ],
    });

    const timeline = await app.request('/v1/transparency-logs/sg-main-log/timeline');
    expect(timeline.status).toBe(200);
    await expect(timeline.json()).resolves.toMatchObject({
      events: expect.arrayContaining([
        expect.objectContaining({ kind: 'checkpoint' }),
        expect.objectContaining({ kind: 'observation' }),
        expect.objectContaining({ kind: 'witness_attestation' }),
        expect.objectContaining({ kind: 'gossip' }),
        expect.objectContaining({ kind: 'disagreement' }),
      ]),
    });
  });

  it('analyzes checkpoint-chain continuity for same-size divergence', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-chain-conflict',
      owner: 'security-team',
    });
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-chain-conflict-log',
        origin: 'sg-chain-conflict-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-chain-conflict',
      }),
    });
    expect(createLog.status).toBe(201);

    for (const payload of ['entry-a', 'entry-b']) {
      const root = `base64:${leafHash(payload).toString('base64')}`;
      const body = checkpointBody('sg-chain-conflict-log', 1, root);
      const signature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`;
      const created = await app.request('/v1/transparency-logs/sg-chain-conflict-log/checkpoints', {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ checkpoint_body: body, checkpoint_signature: signature }),
      });
      expect(created.status).toBe(200);
    }

    const verifyLog = await app.request('/v1/transparency-logs/sg-chain-conflict-log/verification');
    expect(verifyLog.status).toBe(200);
    await expect(verifyLog.json()).resolves.toMatchObject({
      verification_status: 'consistency_failure',
      checkpoint_chain: {
        status: 'consistency_failure',
        verified: false,
        total_checkpoints: 2,
        body_bindings_verified: true,
        checkpoint_signatures_verified: true,
        consistency_links_verified: false,
        entries: [
          expect.objectContaining({ body_binding_verified: true, checkpoint_signature_verified: true }),
          expect.objectContaining({ body_binding_verified: true, checkpoint_signature_verified: true }),
        ],
        links: [
          expect.objectContaining({
            from_tree_size: 1,
            to_tree_size: 1,
            relation: 'same_tree_size',
            root_consistent: false,
            consistency_proof_verified: null,
            reason: expect.stringContaining('different root hashes'),
          }),
        ],
      },
    });
  });

  it('detects a linked consistency-proof artifact that is missing from CAS', async () => {
    const store = new TestArtifactStore();
    const { app, token, deps } = await buildTestApp({ artifact_store: store });
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-chain-proof',
      owner: 'security-team',
    });
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-chain-proof-log',
        origin: 'sg-chain-proof-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-chain-proof',
      }),
    });
    expect(createLog.status).toBe(201);
    const rootOne = `base64:${leafHash('entry-one').toString('base64')}`;
    const bodyOne = checkpointBody('sg-chain-proof-log', 1, rootOne);
    const signatureOne = `base64:${signBytes(null, Buffer.from(bodyOne, 'utf8'), checkpointKey).toString('base64')}`;
    expect(
      (
        await app.request('/v1/transparency-logs/sg-chain-proof-log/checkpoints', {
          method: 'POST',
          headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
          body: JSON.stringify({ checkpoint_body: bodyOne, checkpoint_signature: signatureOne }),
        })
      ).status,
    ).toBe(200);

    const leafTwo = leafHash('entry-two');
    const rootTwo = `base64:${nodeHash(leafHash('entry-one'), leafTwo).toString('base64')}`;
    const bodyTwo = checkpointBody('sg-chain-proof-log', 2, rootTwo);
    const signatureTwo = `base64:${signBytes(null, Buffer.from(bodyTwo, 'utf8'), checkpointKey).toString('base64')}`;
    const createdTwo = await app.request('/v1/transparency-logs/sg-chain-proof-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        checkpoint_body: bodyTwo,
        checkpoint_signature: signatureTwo,
        consistency_proof: {
          previous_tree_size: 1,
          previous_root_hash: rootOne,
          proof_hashes: [rootOne, `base64:${leafTwo.toString('base64')}`],
        },
      }),
    });
    expect(createdTwo.status).toBe(200);
    const checkpointTwoUrn = (await createdTwo.json() as { checkpoint_artifact_urn: string })
      .checkpoint_artifact_urn;
    const proofEdges = await deps.graph.listEdgesFrom(checkpointTwoUrn, 'sg:hasConsistencyProof');
    expect(proofEdges).toHaveLength(1);
    const proofNode = await deps.graph.getNode(proofEdges[0]!.to_urn);
    expect(proofNode).not.toBeNull();
    const proofSha = String(proofNode!.properties['sha256']);
    store.hidden.add(proofSha);

    const verifyLog = await app.request('/v1/transparency-logs/sg-chain-proof-log/verification');
    expect(verifyLog.status).toBe(200);
    await expect(verifyLog.json()).resolves.toMatchObject({
      checkpoint_chain: {
        status: 'consistency_failure',
        verified: false,
        total_checkpoints: 2,
        body_bindings_verified: true,
        checkpoint_signatures_verified: true,
        consistency_links_verified: false,
        links: [
          expect.objectContaining({
            from_tree_size: 1,
            to_tree_size: 2,
            relation: 'growth',
            root_consistent: false,
            consistency_proof_artifact_urn: proofNode!.urn,
            consistency_proof_verified: false,
            reason: expect.stringContaining('missing or do not match their digest'),
          }),
        ],
      },
    });
  });

  it('rejects multiple or non-proof-role consistency proof links', async () => {
    const { app, token, deps } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-chain-multi-proof',
      owner: 'security-team',
    });
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-chain-multi-proof-log',
        origin: 'sg-chain-multi-proof-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-chain-multi-proof',
      }),
    });
    expect(createLog.status).toBe(201);
    const rootOne = `base64:${leafHash('entry-one').toString('base64')}`;
    const bodyOne = checkpointBody('sg-chain-multi-proof-log', 1, rootOne);
    const signatureOne = `base64:${signBytes(null, Buffer.from(bodyOne, 'utf8'), checkpointKey).toString('base64')}`;
    expect(
      (
        await app.request('/v1/transparency-logs/sg-chain-multi-proof-log/checkpoints', {
          method: 'POST',
          headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
          body: JSON.stringify({ checkpoint_body: bodyOne, checkpoint_signature: signatureOne }),
        })
      ).status,
    ).toBe(200);
    const leafTwo = leafHash('entry-two');
    const rootTwo = `base64:${nodeHash(leafHash('entry-one'), leafTwo).toString('base64')}`;
    const bodyTwo = checkpointBody('sg-chain-multi-proof-log', 2, rootTwo);
    const signatureTwo = `base64:${signBytes(null, Buffer.from(bodyTwo, 'utf8'), checkpointKey).toString('base64')}`;
    const createdTwo = await app.request('/v1/transparency-logs/sg-chain-multi-proof-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        checkpoint_body: bodyTwo,
        checkpoint_signature: signatureTwo,
        consistency_proof: {
          previous_tree_size: 1,
          previous_root_hash: rootOne,
          proof_hashes: [rootOne, `base64:${leafTwo.toString('base64')}`],
        },
      }),
    });
    expect(createdTwo.status).toBe(200);
    const checkpointTwoUrn = (await createdTwo.json() as { checkpoint_artifact_urn: string })
      .checkpoint_artifact_urn;

    const extraSha = 'f'.repeat(64);
    const extraUrn = `urn:sg:artifact:sha256:${extraSha}`;
    await deps.graph.upsertNode({
      urn: extraUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: extraSha,
        governance_role: 'transparency_consistency_proof',
      },
    });
    await deps.graph.upsertEdge({
      from_urn: checkpointTwoUrn,
      to_urn: extraUrn,
      predicate: 'sg:hasConsistencyProof',
      properties: {},
    });
    const verifyLog = await app.request('/v1/transparency-logs/sg-chain-multi-proof-log/verification');
    expect(verifyLog.status).toBe(200);
    await expect(verifyLog.json()).resolves.toMatchObject({
      checkpoint_chain: {
        status: 'consistency_failure',
        consistency_links_verified: false,
        links: [
          expect.objectContaining({
            relation: 'growth',
            root_consistent: false,
            consistency_proof_verified: false,
            reason: 'Multiple consistency proof artifacts are linked to the checkpoint.',
          }),
        ],
      },
    });

    // Replace the multiple-link scenario in a fresh single-proof log by
    // marking its one proof artifact with the wrong governance role.
    const single = await buildTestApp();
    const singleKey = await createTrustedKey(single.app, single.token, {
      keyRef: 'kms://registry/checkpoint-chain-bad-proof-role',
      owner: 'security-team',
    });
    expect(
      (
        await single.app.request('/v1/transparency-logs', {
          method: 'POST',
          headers: { 'content-type': 'application/json', Authorization: `Bearer ${single.token}` },
          body: JSON.stringify({
            log_id: 'sg-chain-bad-proof-role-log',
            origin: 'sg-chain-bad-proof-role-log',
            checkpoint_key_ref: 'kms://registry/checkpoint-chain-bad-proof-role',
          }),
        })
      ).status,
    ).toBe(201);
    const roleRootOne = `base64:${leafHash('role-entry-one').toString('base64')}`;
    const roleBodyOne = checkpointBody('sg-chain-bad-proof-role-log', 1, roleRootOne);
    const roleSigOne = `base64:${signBytes(null, Buffer.from(roleBodyOne, 'utf8'), singleKey).toString('base64')}`;
    expect(
      (
        await single.app.request('/v1/transparency-logs/sg-chain-bad-proof-role-log/checkpoints', {
          method: 'POST',
          headers: { 'content-type': 'application/json', Authorization: `Bearer ${single.token}` },
          body: JSON.stringify({ checkpoint_body: roleBodyOne, checkpoint_signature: roleSigOne }),
        })
      ).status,
    ).toBe(200);
    const roleLeafTwo = leafHash('role-entry-two');
    const roleRootTwo = `base64:${nodeHash(leafHash('role-entry-one'), roleLeafTwo).toString('base64')}`;
    const roleBodyTwo = checkpointBody('sg-chain-bad-proof-role-log', 2, roleRootTwo);
    const roleSigTwo = `base64:${signBytes(null, Buffer.from(roleBodyTwo, 'utf8'), singleKey).toString('base64')}`;
    const roleCreatedTwo = await single.app.request(
      '/v1/transparency-logs/sg-chain-bad-proof-role-log/checkpoints',
      {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${single.token}` },
        body: JSON.stringify({
          checkpoint_body: roleBodyTwo,
          checkpoint_signature: roleSigTwo,
          consistency_proof: {
            previous_tree_size: 1,
            previous_root_hash: roleRootOne,
            proof_hashes: [roleRootOne, `base64:${roleLeafTwo.toString('base64')}`],
          },
        }),
      },
    );
    expect(roleCreatedTwo.status).toBe(200);
    const roleCheckpointTwoUrn = (await roleCreatedTwo.json() as { checkpoint_artifact_urn: string })
      .checkpoint_artifact_urn;
    const roleProofEdges = await single.deps.graph.listEdgesFrom(
      roleCheckpointTwoUrn,
      'sg:hasConsistencyProof',
    );
    const roleProofNode = await single.deps.graph.getNode(roleProofEdges[0]!.to_urn);
    await single.deps.graph.upsertNode({
      ...roleProofNode!,
      properties: { ...roleProofNode!.properties, governance_role: 'transparency_checkpoint' },
    });
    const roleVerify = await single.app.request(
      '/v1/transparency-logs/sg-chain-bad-proof-role-log/verification',
    );
    await expect(roleVerify.json()).resolves.toMatchObject({
      checkpoint_chain: {
        status: 'consistency_failure',
        links: [
          expect.objectContaining({
            consistency_proof_verified: false,
            reason: 'Consistency proof artifact role is invalid.',
          }),
        ],
      },
    });
  });

  it('marks body/signature tampering as checkpoint_invalid in checkpoint-chain analysis', async () => {
    const { app, token, deps } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-chain-tampered',
      owner: 'security-team',
    });
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-chain-tampered-log',
        origin: 'sg-chain-tampered-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-chain-tampered',
      }),
    });
    expect(createLog.status).toBe(201);
    const root = `base64:${leafHash('tampered-entry').toString('base64')}`;
    const body = checkpointBody('sg-chain-tampered-log', 1, root);
    const signature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`;
    const created = await app.request('/v1/transparency-logs/sg-chain-tampered-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ checkpoint_body: body, checkpoint_signature: signature }),
    });
    expect(created.status).toBe(200);
    const checkpointUrn = (await created.json() as { checkpoint_artifact_urn: string })
      .checkpoint_artifact_urn;
    const checkpointNode = await deps.graph.getNode(checkpointUrn);
    await deps.graph.upsertNode({
      ...checkpointNode!,
      properties: {
        ...checkpointNode!.properties,
        checkpoint_body: `${body}tampered-tail\n`,
      },
    });
    const verifyLog = await app.request('/v1/transparency-logs/sg-chain-tampered-log/verification');
    expect(verifyLog.status).toBe(200);
    await expect(verifyLog.json()).resolves.toMatchObject({
      verification_status: 'checkpoint_signature_invalid',
      checkpoint_chain: {
        status: 'checkpoint_invalid',
        verified: false,
        total_checkpoints: 1,
        body_bindings_verified: true,
        checkpoint_signatures_verified: false,
        consistency_links_verified: true,
        entries: [
          expect.objectContaining({
            tree_size: 1,
            root_hash: root,
            body_binding_verified: true,
            checkpoint_signature_verified: false,
          }),
        ],
      },
    });
  });

  it('reports missing_checkpoint_key in checkpoint-chain analysis after key revocation', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-chain-revoked',
      owner: 'security-team',
    });
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-chain-revoked-log',
        origin: 'sg-chain-revoked-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-chain-revoked',
      }),
    });
    expect(createLog.status).toBe(201);
    const root = `base64:${leafHash('entry-revoked').toString('base64')}`;
    const body = checkpointBody('sg-chain-revoked-log', 1, root);
    const signature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`;
    const created = await app.request('/v1/transparency-logs/sg-chain-revoked-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ checkpoint_body: body, checkpoint_signature: signature }),
    });
    expect(created.status).toBe(200);

    const revoke = await app.request(
      `/v1/public-keys/${encodeURIComponent('kms://registry/checkpoint-chain-revoked')}/revoke`,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ author: 'security', reason: 'key compromise' }),
      },
    );
    expect(revoke.status).toBe(200);

    const verifyLog = await app.request('/v1/transparency-logs/sg-chain-revoked-log/verification');
    expect(verifyLog.status).toBe(200);
    await expect(verifyLog.json()).resolves.toMatchObject({
      trusted_checkpoint_key_resolved: false,
      verification_status: 'missing_checkpoint_key',
      checkpoint_chain: {
        status: 'missing_checkpoint_key',
        verified: false,
        total_checkpoints: 1,
        body_bindings_verified: true,
        checkpoint_signatures_verified: null,
        consistency_links_verified: true,
        entries: [
          expect.objectContaining({
            tree_size: 1,
            root_hash: root,
            body_binding_verified: true,
            checkpoint_signature_verified: null,
          }),
        ],
        links: [],
      },
    });
  });

  it('accepts a minimal signed-note checkpoint input and normalizes it', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-note',
      owner: 'security-team',
    });
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-note-log',
        origin: 'sg-note-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-note',
      }),
    });
    expect(createLog.status).toBe(201);

    const root = `base64:${leafHash('entry-note').toString('base64')}`;
    const body = checkpointBody('sg-note-log', 1, root);
    const detachedSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`;
    const note = signedCheckpointNote(body, [
      { signer: 'sg-note-log', detachedSignature, keyHintBytes: specKeyHint('sg-note-log', checkpointKey) },
    ]);

    const createCheckpoint = await app.request('/v1/transparency-logs/sg-note-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        signed_note: note,
      }),
    });
    expect(createCheckpoint.status).toBe(200);
    await expect(createCheckpoint.json()).resolves.toMatchObject({
      tree_size: 1,
      root_hash: root,
      checkpoint_signature_valid: true,
    });

    const verifyLog = await app.request('/v1/transparency-logs/sg-note-log/verification');
    expect(verifyLog.status).toBe(200);
    await expect(verifyLog.json()).resolves.toMatchObject({
      checkpoint_signature_valid: true,
      trusted_checkpoint_key_resolved: true,
    });
  });

  it('accepts a CRLF signed note with ASCII hyphen signature lines', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-crlf-note',
      owner: 'security-team',
    });
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-crlf-log',
        origin: 'sg-crlf-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-crlf-note',
      }),
    });
    expect(createLog.status).toBe(201);

    const root = `base64:${leafHash('entry-crlf').toString('base64')}`;
    const body = checkpointBody('sg-crlf-log', 1, root);
    const detachedSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`;
    const note = signedCheckpointNote(body, [
      { signer: 'sg-crlf-log', detachedSignature, keyHintBytes: specKeyHint('sg-crlf-log', checkpointKey) },
    ]).replace(/\n/g, '\r\n').replace('— ', '- ');

    const createCheckpoint = await app.request('/v1/transparency-logs/sg-crlf-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        signed_note: note,
      }),
    });
    expect(createCheckpoint.status).toBe(200);
    await expect(createCheckpoint.json()).resolves.toMatchObject({
      tree_size: 1,
      root_hash: root,
      checkpoint_signature_valid: true,
      note_format: 'raw_signed_note',
    });
  });

  it('rejects checkpoint payloads that mix signed notes with detached body/signature fields', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-ambiguous',
      owner: 'security-team',
    });
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-ambiguous-log',
        origin: 'sg-ambiguous-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-ambiguous',
      }),
    });
    expect(createLog.status).toBe(201);

    const root = `base64:${leafHash('entry-ambiguous').toString('base64')}`;
    const body = checkpointBody('sg-ambiguous-log', 1, root);
    const detachedSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`;
    const note = signedCheckpointNote(body, detachedSignature);

    const createCheckpoint = await app.request('/v1/transparency-logs/sg-ambiguous-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        signed_note: note,
        checkpoint_body: body,
        checkpoint_signature: detachedSignature,
      }),
    });
    expect(createCheckpoint.status).toBe(400);
    await expect(createCheckpoint.json()).resolves.toMatchObject({
      error: {
        code: 'VALIDATION_ERROR',
      },
    });
  });

  it('detects temporal witness disagreement, regression, and quorum drift', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-temporal',
      owner: 'security-team',
    });
    const witnessAlphaKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-alpha-temporal',
      owner: 'witness-ops',
    });
    const witnessBetaKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-beta-temporal',
      owner: 'witness-ops',
    });

    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-temporal-log',
        origin: 'sg-temporal-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-temporal',
        witness_quorum: 2,
      }),
    });
    expect(createLog.status).toBe(201);

    for (const witness of [
      { witness_id: 'witness-alpha', key_ref: 'kms://registry/witness-alpha-temporal' },
      { witness_id: 'witness-beta', key_ref: 'kms://registry/witness-beta-temporal' },
    ]) {
      const attachWitness = await app.request('/v1/transparency-logs/sg-temporal-log/witnesses', {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({
          ...witness,
          witness_type: 'witness',
        }),
      });
      expect(attachWitness.status).toBe(201);
    }

    const leafOne = leafHash('temporal-entry-1');
    const rootOne = `base64:${leafOne.toString('base64')}`;
    const checkpointBodyOne = checkpointBody('sg-temporal-log', 1, rootOne);
    const checkpointSigOne = `base64:${signBytes(null, Buffer.from(checkpointBodyOne, 'utf8'), checkpointKey).toString('base64')}`;
    const witnessAlphaSigOne = `base64:${signBytes(null, Buffer.from(checkpointBodyOne, 'utf8'), witnessAlphaKey).toString('base64')}`;
    const createCheckpointOne = await app.request('/v1/transparency-logs/sg-temporal-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        checkpoint_body: checkpointBodyOne,
        checkpoint_signature: checkpointSigOne,
        witness_attestations: [{ witness_id: 'witness-alpha', signature: witnessAlphaSigOne }],
      }),
    });
    expect(createCheckpointOne.status).toBe(200);

    const leafTwo = leafHash('temporal-entry-2');
    const rootTwoHash = nodeHash(leafOne, leafTwo);
    const rootTwo = `base64:${rootTwoHash.toString('base64')}`;
    const checkpointBodyTwo = checkpointBody('sg-temporal-log', 2, rootTwo);
    const checkpointSigTwo = `base64:${signBytes(null, Buffer.from(checkpointBodyTwo, 'utf8'), checkpointKey).toString('base64')}`;
    const witnessAlphaSigTwo = `base64:${signBytes(null, Buffer.from(checkpointBodyTwo, 'utf8'), witnessAlphaKey).toString('base64')}`;
    const witnessBetaSigTwo = `base64:${signBytes(null, Buffer.from(checkpointBodyTwo, 'utf8'), witnessBetaKey).toString('base64')}`;
    const createCheckpointTwo = await app.request('/v1/transparency-logs/sg-temporal-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        checkpoint_body: checkpointBodyTwo,
        checkpoint_signature: checkpointSigTwo,
        consistency_proof: {
          previous_tree_size: 1,
          previous_root_hash: rootOne,
          proof_hashes: [rootOne, `base64:${leafTwo.toString('base64')}`],
        },
        witness_attestations: [
          { witness_id: 'witness-alpha', signature: witnessAlphaSigTwo },
          { witness_id: 'witness-beta', signature: witnessBetaSigTwo },
        ],
      }),
    });
    expect(createCheckpointTwo.status).toBe(200);

    const leafTwoAlt = leafHash('temporal-entry-2-alt');
    const rootTwoAlt = `base64:${nodeHash(leafOne, leafTwoAlt).toString('base64')}`;
    const checkpointBodyTwoAlt = checkpointBody('sg-temporal-log', 2, rootTwoAlt);
    const checkpointSigTwoAlt = `base64:${signBytes(null, Buffer.from(checkpointBodyTwoAlt, 'utf8'), checkpointKey).toString('base64')}`;
    const times = {
      witnessAlphaRootTwo: '2026-01-01T00:00:00.000Z',
      witnessBetaRootTwoAlt: '2026-01-01T00:01:00.000Z',
      witnessAlphaRootTwoAlt: '2026-01-01T00:02:00.000Z',
      witnessAlphaRegression: '2026-01-01T00:03:00.000Z',
    };

    for (const observation of [
      {
        checkpoint_body: checkpointBodyTwo,
        checkpoint_signature: checkpointSigTwo,
        observed_from_type: 'witness',
        observed_from_id: 'witness-alpha',
        observed_at: times.witnessAlphaRootTwo,
      },
      {
        checkpoint_body: checkpointBodyTwoAlt,
        checkpoint_signature: checkpointSigTwoAlt,
        observed_from_type: 'witness',
        observed_from_id: 'witness-beta',
        observed_at: times.witnessBetaRootTwoAlt,
      },
      {
        checkpoint_body: checkpointBodyTwoAlt,
        checkpoint_signature: checkpointSigTwoAlt,
        observed_from_type: 'witness',
        observed_from_id: 'witness-alpha',
        observed_at: times.witnessAlphaRootTwoAlt,
      },
      {
        checkpoint_body: checkpointBodyOne,
        checkpoint_signature: checkpointSigOne,
        observed_from_type: 'witness',
        observed_from_id: 'witness-alpha',
        observed_at: times.witnessAlphaRegression,
      },
    ]) {
      const createObservation = await app.request('/v1/transparency-logs/sg-temporal-log/observations', {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify(observation),
      });
      expect(createObservation.status).toBe(200);
    }

    const verifyLog = await app.request('/v1/transparency-logs/sg-temporal-log/verification');
    expect(verifyLog.status).toBe(200);
    const verification = (await verifyLog.json()) as {
      verification_status: string;
      checkpoint_history: Array<{
        tree_size: number;
        witness_quorum_satisfied?: boolean;
      }>;
      disagreements: Array<{
        kind: string;
        reason: string;
        occurred_at?: string;
        source_ids?: string[];
      }>;
      observation_provenance: Array<{
        source_key: string;
        observed_from_type: string;
        observed_from_id: string;
        observations: number;
        distinct_roots: number;
        tree_sizes: number[];
        min_tree_size: number;
        max_tree_size: number;
        latest_tree_size: number;
        latest_root_hash: string;
        latest_observed_at: string;
        conflicting_tree_sizes: number[];
        equivocation_detected: boolean;
        regression_detected: boolean;
      }>;
      split_view: {
        status: string;
        checkpoints: number;
        observations: number;
        evidence_sources: number;
        observation_sources: number;
        distinct_roots: number;
        conflicting_tree_sizes: number[];
        conflicting_sources: string[];
        equivocating_sources: string[];
        regressing_sources: string[];
        witness_equivocation_ids: string[];
        disagreement_kinds: string[];
      };
    };
    expect(verification.verification_status).toBe('consistency_failure');
    expect(verification.checkpoint_history).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          tree_size: 1,
          witness_quorum_satisfied: false,
        }),
        expect.objectContaining({
          tree_size: 2,
          witness_quorum_satisfied: true,
        }),
      ]),
    );
    expect(verification.disagreements).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          kind: 'witness_disagreement',
          source_ids: expect.arrayContaining(['witness-alpha', 'witness-beta']),
        }),
        expect.objectContaining({
          kind: 'witness_equivocation',
          source_ids: ['witness-alpha'],
          occurred_at: times.witnessAlphaRootTwoAlt,
        }),
        expect.objectContaining({
          kind: 'checkpoint_regression',
          source_ids: ['witness-alpha'],
          occurred_at: times.witnessAlphaRegression,
        }),
        expect.objectContaining({
          kind: 'quorum_drift',
          source_ids: ['sg-temporal-log'],
          reason: expect.stringContaining('2/2 valid witness attestations'),
        }),
      ]),
    );
    expect(verification.observation_provenance).toEqual([
      expect.objectContaining({
        source_key: 'witness:witness-alpha',
        observed_from_type: 'witness',
        observed_from_id: 'witness-alpha',
        observations: 3,
        distinct_roots: 3,
        tree_sizes: [1, 2],
        min_tree_size: 1,
        max_tree_size: 2,
        latest_tree_size: 1,
        latest_root_hash: rootOne,
        latest_observed_at: times.witnessAlphaRegression,
        conflicting_tree_sizes: [2],
        equivocation_detected: true,
        regression_detected: true,
      }),
      expect.objectContaining({
        source_key: 'witness:witness-beta',
        observed_from_type: 'witness',
        observed_from_id: 'witness-beta',
        observations: 1,
        distinct_roots: 1,
        tree_sizes: [2],
        latest_tree_size: 2,
        latest_root_hash: rootTwoAlt,
        latest_observed_at: times.witnessBetaRootTwoAlt,
        conflicting_tree_sizes: [2],
        equivocation_detected: false,
        regression_detected: false,
      }),
    ]);
    expect(verification.split_view).toEqual({
      status: 'conflicting_roots',
      checkpoints: 2,
      observations: 4,
      evidence_sources: 3,
      observation_sources: 2,
      distinct_roots: 3,
      conflicting_tree_sizes: [2],
      conflicting_sources: [
        'log:sg-temporal-log',
        'witness:witness-alpha',
        'witness:witness-beta',
      ],
      equivocating_sources: ['witness:witness-alpha'],
      regressing_sources: ['witness:witness-alpha'],
      witness_equivocation_ids: ['witness-alpha'],
      disagreement_kinds: [
        'checkpoint_regression',
        'quorum_drift',
        'same_size_different_root',
        'witness_disagreement',
        'witness_equivocation',
      ],
    });

    const timeline = await app.request('/v1/transparency-logs/sg-temporal-log/timeline');
    expect(timeline.status).toBe(200);
    await expect(timeline.json()).resolves.toMatchObject({
      events: expect.arrayContaining([
        expect.objectContaining({
          kind: 'disagreement',
          occurred_at: times.witnessAlphaRegression,
        }),
      ]),
    });
  });

  it('preserves richer provenance on observations and gossip events', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-provenance',
      owner: 'security-team',
    });
    const witnessAlphaKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-provenance-alpha',
      owner: 'witness-ops',
    });
    await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-provenance-beta',
      owner: 'witness-ops',
    });

    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-provenance-log',
        origin: 'sg-provenance-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-provenance',
      }),
    });
    expect(createLog.status).toBe(201);

    for (const witness of [
      { witness_id: 'witness-alpha', key_ref: 'kms://registry/witness-provenance-alpha' },
      { witness_id: 'witness-beta', key_ref: 'kms://registry/witness-provenance-beta' },
    ]) {
      const attachWitness = await app.request('/v1/transparency-logs/sg-provenance-log/witnesses', {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({
          ...witness,
          witness_type: 'witness',
        }),
      });
      expect(attachWitness.status).toBe(201);
    }

    const root = `base64:${leafHash('entry-provenance').toString('base64')}`;
    const body = checkpointBody('sg-provenance-log', 1, root);
    const detachedSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`;
    const note = signedCheckpointNote(body, [
      { signer: 'sg-provenance-log', detachedSignature, keyHintBytes: specKeyHint('sg-provenance-log', checkpointKey) },
    ]);
    const expectedPayloadSha = createHash('sha256').update(note, 'utf8').digest('hex');

    const createCheckpoint = await app.request('/v1/transparency-logs/sg-provenance-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        signed_note: note,
        // Gossip provenance requires the source witness to have endorsed the
        // checkpoint: alpha attests here so it may gossip it below.
        witness_attestations: [
          {
            witness_id: 'witness-alpha',
            signature: `base64:${signBytes(null, Buffer.from(body, 'utf8'), witnessAlphaKey).toString('base64')}`,
          },
        ],
      }),
    });
    expect(createCheckpoint.status).toBe(200);
    const checkpointArtifactUrn = (await createCheckpoint.json() as { checkpoint_artifact_urn: string }).checkpoint_artifact_urn;

    const createObservation = await app.request('/v1/transparency-logs/sg-provenance-log/observations', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        signed_note: note,
        observed_from_type: 'peer',
        observed_from_id: 'observer-beta',
        observed_at: '2026-01-02T00:10:00.000Z',
        source_channel: 'https_poll',
        observer_id: 'collector-1',
        observer_type: 'system',
        relay_from_type: 'distributor',
        relay_from_id: 'mirror-a',
        relay_hop_count: 2,
        source_checkpoint_occurred_at: '2026-01-02T00:00:00.000Z',
      }),
    });
    expect(createObservation.status).toBe(200);
    await expect(createObservation.json()).resolves.toMatchObject({
      observed_from_type: 'peer',
      observed_from_id: 'observer-beta',
      note_format: 'raw_signed_note',
      parse_strategy: 'signed_note',
      payload_sha256: expectedPayloadSha,
      source_channel: 'https_poll',
      observer_id: 'collector-1',
      observer_type: 'system',
      relay_from_type: 'distributor',
      relay_from_id: 'mirror-a',
      relay_hop_count: 2,
      source_checkpoint_occurred_at: '2026-01-02T00:00:00.000Z',
    });

    const createGossip = await app.request('/v1/transparency-logs/sg-provenance-log/gossip-events', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        from_witness_id: 'witness-alpha',
        to_witness_id: 'witness-beta',
        checkpoint_artifact_urn: checkpointArtifactUrn,
        occurred_at: '2026-01-02T00:11:00.000Z',
        source_channel: 'witness_rpc',
        source_checkpoint_occurred_at: '2026-01-02T00:00:00.000Z',
      }),
    });
    expect(createGossip.status).toBe(200);
    await expect(createGossip.json()).resolves.toMatchObject({
      from_witness_id: 'witness-alpha',
      to_witness_id: 'witness-beta',
      note_format: 'raw_signed_note',
      parse_strategy: 'signed_note',
      payload_sha256: expectedPayloadSha,
      source_channel: 'witness_rpc',
      relay_hop_count: 1,
      source_checkpoint_occurred_at: '2026-01-02T00:00:00.000Z',
    });

    const verifyLog = await app.request('/v1/transparency-logs/sg-provenance-log/verification');
    expect(verifyLog.status).toBe(200);
    await expect(verifyLog.json()).resolves.toMatchObject({
      observations: expect.arrayContaining([
        expect.objectContaining({
          observed_from_id: 'observer-beta',
          note_format: 'raw_signed_note',
          parse_strategy: 'signed_note',
          payload_sha256: expectedPayloadSha,
          source_channel: 'https_poll',
          observer_id: 'collector-1',
          observer_type: 'system',
          relay_from_type: 'distributor',
          relay_from_id: 'mirror-a',
          relay_hop_count: 2,
          source_checkpoint_occurred_at: '2026-01-02T00:00:00.000Z',
        }),
      ]),
      gossip_events: expect.arrayContaining([
        expect.objectContaining({
          from_witness_id: 'witness-alpha',
          to_witness_id: 'witness-beta',
          note_format: 'raw_signed_note',
          parse_strategy: 'signed_note',
          payload_sha256: expectedPayloadSha,
          source_channel: 'witness_rpc',
          relay_hop_count: 1,
          source_checkpoint_occurred_at: '2026-01-02T00:00:00.000Z',
        }),
      ]),
      observation_provenance: [
        expect.objectContaining({
          source_key: 'peer:observer-beta',
          observed_from_type: 'peer',
          observed_from_id: 'observer-beta',
          observations: 1,
          distinct_roots: 1,
          tree_sizes: [1],
          min_tree_size: 1,
          max_tree_size: 1,
          latest_tree_size: 1,
          latest_root_hash: root,
          latest_observed_at: '2026-01-02T00:10:00.000Z',
          source_channels: ['https_poll'],
          observer_ids: ['collector-1'],
          observer_types: ['system'],
          max_relay_hop_count: 2,
          conflicting_tree_sizes: [],
          equivocation_detected: false,
          regression_detected: false,
        }),
      ],
      split_view: {
        status: 'consistent',
        checkpoints: 1,
        observations: 1,
        evidence_sources: 2,
        observation_sources: 1,
        distinct_roots: 1,
        conflicting_tree_sizes: [],
        conflicting_sources: [],
        equivocating_sources: [],
        regressing_sources: [],
        witness_equivocation_ids: [],
        disagreement_kinds: [],
      },
    });
  });

  it('verifies gossip provenance fail-closed: attachment, source evidence, and relay chains', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-gossip',
      owner: 'security-team',
    });
    const alphaKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-gossip-alpha',
      owner: 'witness-ops',
    });
    const betaKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-gossip-beta',
      owner: 'witness-ops',
    });
    const gatewayKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-gossip-gateway',
      owner: 'witness-ops',
    });
    await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-gossip-gamma',
      owner: 'witness-ops',
    });
    await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-gossip-outsider',
      owner: 'stranger',
    });
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-gossip-log',
        origin: 'sg-gossip-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-gossip',
      }),
    });
    expect(createLog.status).toBe(201);
    for (const [witnessId, keyRef] of [
      ['witness-gossip-alpha', 'kms://registry/witness-gossip-alpha'],
      ['witness-gossip-beta', 'kms://registry/witness-gossip-beta'],
      ['witness-gossip-gateway', 'kms://registry/witness-gossip-gateway'],
      ['witness-gossip-gamma', 'kms://registry/witness-gossip-gamma'],
    ] as const) {
      const attach = await app.request('/v1/transparency-logs/sg-gossip-log/witnesses', {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ witness_id: witnessId, key_ref: keyRef }),
      });
      expect(attach.status).toBe(201);
    }

    const root = `base64:${leafHash('entry-gossip').toString('base64')}`;
    const body = checkpointBody('sg-gossip-log', 1, root);
    const detachedSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`;
    const attest = (key: KeyObject) => `base64:${signBytes(null, Buffer.from(body, 'utf8'), key).toString('base64')}`;
    const createCheckpoint = await app.request('/v1/transparency-logs/sg-gossip-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        checkpoint_body: body,
        checkpoint_signature: detachedSignature,
        witness_attestations: [
          { witness_id: 'witness-gossip-alpha', signature: attest(alphaKey) },
          { witness_id: 'witness-gossip-beta', signature: attest(betaKey) },
          { witness_id: 'witness-gossip-gateway', signature: attest(gatewayKey) },
        ],
      }),
    });
    expect(createCheckpoint.status).toBe(200);
    const checkpointUrn = ((await createCheckpoint.json()) as { checkpoint_artifact_urn: string }).checkpoint_artifact_urn;

    const gossip = (fields: Record<string, unknown>) =>
      app.request('/v1/transparency-logs/sg-gossip-log/gossip-events', {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ checkpoint_artifact_urn: checkpointUrn, ...fields }),
      });

    // A registered witness of a DIFFERENT log may not gossip for this one.
    const otherLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-other-gossip-log',
        origin: 'sg-other-gossip-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-gossip',
      }),
    });
    expect(otherLog.status).toBe(201);
    const attachOutsider = await app.request('/v1/transparency-logs/sg-other-gossip-log/witnesses', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        witness_id: 'witness-gossip-outsider',
        key_ref: 'kms://registry/witness-gossip-outsider',
      }),
    });
    expect(attachOutsider.status).toBe(201);

    // Witnesses not attached to the log may not gossip.
    const outsider = await gossip({ from_witness_id: 'witness-gossip-outsider', to_witness_id: 'witness-gossip-beta' });
    expect(outsider.status).toBe(409);
    await expect(outsider.json()).resolves.toMatchObject({ error: { code: 'TRANSPARENCY_GOSSIP_UNTRUSTED_WITNESS' } });

    // Attached but without checkpoint evidence (gamma never attested).
    const unverified = await gossip({ from_witness_id: 'witness-gossip-gamma', to_witness_id: 'witness-gossip-beta' });
    expect(unverified.status).toBe(409);
    await expect(unverified.json()).resolves.toMatchObject({ error: { code: 'TRANSPARENCY_GOSSIP_UNVERIFIED_SOURCE' } });

    // Direct gossip: chain depth 1, idempotent per delivery tuple.
    const first = await gossip({ from_witness_id: 'witness-gossip-gateway', to_witness_id: 'witness-gossip-alpha' });
    expect(first.status).toBe(200);
    const firstBody = (await first.json()) as { gossip_event_urn: string; relay_hop_count: number };
    expect(firstBody.relay_hop_count).toBe(1);
    const repeatedDirect = await gossip({
      from_witness_id: 'witness-gossip-gateway',
      to_witness_id: 'witness-gossip-alpha',
    });
    expect(repeatedDirect.status).toBe(200);
    const repeatedDirectBody = (await repeatedDirect.json()) as { gossip_event_urn: string };
    expect(repeatedDirectBody.gossip_event_urn).toBe(firstBody.gossip_event_urn);
    const [concurrentA, concurrentB] = await Promise.all([
      gossip({ from_witness_id: 'witness-gossip-gateway', to_witness_id: 'witness-gossip-beta' }),
      gossip({ from_witness_id: 'witness-gossip-gateway', to_witness_id: 'witness-gossip-beta' }),
    ]);
    expect(concurrentA.status).toBe(200);
    expect(concurrentB.status).toBe(200);
    const concurrentBodyA = (await concurrentA.json()) as { gossip_event_urn: string };
    const concurrentBodyB = (await concurrentB.json()) as { gossip_event_urn: string };
    expect(concurrentBodyA.gossip_event_urn).toBe(concurrentBodyB.gossip_event_urn);

    // Verified relay: gateway handed it to alpha, alpha relays to beta.
    const second = await gossip({
      from_witness_id: 'witness-gossip-alpha',
      to_witness_id: 'witness-gossip-beta',
      relayed_by_id: 'witness-gossip-gateway',
      relay_hop_count: 2,
    });
    expect(second.status).toBe(200);
    const secondBody = (await second.json()) as {
      gossip_event_urn: string;
      relay_hop_count: number;
      relayed_by_id: string;
      relayed_from_event_urn: string;
    };
    expect(secondBody).toMatchObject({
      relay_hop_count: 2,
      relayed_by_id: 'witness-gossip-gateway',
      relayed_from_event_urn: firstBody.gossip_event_urn,
    });
    const repeatedRelay = await gossip({
      from_witness_id: 'witness-gossip-alpha',
      to_witness_id: 'witness-gossip-beta',
      relayed_by_id: 'witness-gossip-gateway',
      relay_hop_count: 2,
    });
    expect(repeatedRelay.status).toBe(200);
    const repeatedRelayBody = (await repeatedRelay.json()) as { gossip_event_urn: string };
    expect(repeatedRelayBody.gossip_event_urn).toBe(secondBody.gossip_event_urn);

    // Hop counts must match the verified chain.
    const wrongHop = await gossip({
      from_witness_id: 'witness-gossip-alpha',
      to_witness_id: 'witness-gossip-beta',
      relayed_by_id: 'witness-gossip-gateway',
      relay_hop_count: 5,
    });
    expect(wrongHop.status).toBe(409);
    await expect(wrongHop.json()).resolves.toMatchObject({ error: { code: 'TRANSPARENCY_GOSSIP_RELAY_HOP_INVALID' } });

    // Relayer without a prior event for this checkpoint cannot be claimed.
    const unlinked = await gossip({
      from_witness_id: 'witness-gossip-alpha',
      to_witness_id: 'witness-gossip-beta',
      relayed_by_id: 'witness-gossip-gamma',
    });
    expect(unlinked.status).toBe(409);
    await expect(unlinked.json()).resolves.toMatchObject({ error: { code: 'TRANSPARENCY_GOSSIP_RELAY_UNVERIFIED' } });

    // Direct gossip cannot claim a multi-hop depth.
    const inflated = await gossip({
      from_witness_id: 'witness-gossip-beta',
      to_witness_id: 'witness-gossip-alpha',
      relay_hop_count: 4,
    });
    expect(inflated.status).toBe(409);
    await expect(inflated.json()).resolves.toMatchObject({ error: { code: 'TRANSPARENCY_GOSSIP_RELAY_HOP_INVALID' } });

    // The chain is exposed on the log's timeline.
    const getLog = await app.request('/v1/transparency-logs/sg-gossip-log');
    const getLogBody = (await getLog.json()) as { gossip_events: Array<Record<string, unknown>> };
    expect(getLogBody).toMatchObject({
      gossip_events: expect.arrayContaining([
        expect.objectContaining({
          from_witness_id: 'witness-gossip-alpha',
          to_witness_id: 'witness-gossip-beta',
          relay_hop_count: 2,
          relayed_from_event_urn: firstBody.gossip_event_urn,
        }),
      ]),
    });
    expect(
      getLogBody.gossip_events.filter(
        (event) =>
          event['from_witness_id'] === 'witness-gossip-gateway' &&
          event['to_witness_id'] === 'witness-gossip-beta',
      ),
    ).toHaveLength(1);
  });

  it('preserves parsed multi-signature note metadata while keeping primary checkpoint verification compatible', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-multisig',
      owner: 'security-team',
    });
    const cosignerKey = generateKeyPairSync('ed25519').privateKey;
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-multisig-log',
        origin: 'sg-multisig-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-multisig',
      }),
    });
    expect(createLog.status).toBe(201);

    const root = `base64:${leafHash('entry-multisig').toString('base64')}`;
    const body = checkpointBody('sg-multisig-log', 1, root);
    const detachedSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`;
    const cosignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), cosignerKey).toString('base64')}`;
    const primaryHint = specKeyHint('sg-multisig-log', checkpointKey);
    const note = signedCheckpointNote(body, [
      {
        signer: 'sg-multisig-log',
        detachedSignature,
        keyHintBytes: primaryHint,
      },
      {
        signer: 'witness-beta',
        detachedSignature: cosignature,
        keyHintBytes: [0, 0, 0, 2],
      },
    ]);

    const createCheckpoint = await app.request('/v1/transparency-logs/sg-multisig-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        signed_note: note,
      }),
    });
    expect(createCheckpoint.status).toBe(200);
    await expect(createCheckpoint.json()).resolves.toMatchObject({
      tree_size: 1,
      root_hash: root,
      checkpoint_signature_valid: true,
      note_format: 'raw_signed_note',
      signature_count: 2,
      signed_note_signer: 'sg-multisig-log',
      signed_note_key_hint: `base64:${Buffer.from(primaryHint).toString('base64')}`,
      signatures: [
        expect.objectContaining({
          signature_index: 0,
          signature_role: 'checkpoint',
          signer: 'sg-multisig-log',
          key_hint: `base64:${Buffer.from(primaryHint).toString('base64')}`,
        }),
        expect.objectContaining({
          signature_index: 1,
          signature_role: 'cosignature',
          signer: 'witness-beta',
          key_hint: 'base64:AAAAAg==',
        }),
      ],
    });
  });

  it('rejects signed notes that do not bind to the trusted Ed25519 key hint', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-hint',
      owner: 'security-team',
    });
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-hint-log',
        origin: 'sg-hint-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-hint',
      }),
    });
    expect(createLog.status).toBe(201);

    const root = `base64:${leafHash('entry-hint').toString('base64')}`;
    const body = checkpointBody('sg-hint-log', 1, root);
    const detachedSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`;
    const note = signedCheckpointNote(body, [
      { signer: 'sg-hint-log', detachedSignature, keyHintBytes: [0, 0, 0, 9] },
    ]);

    const createCheckpoint = await app.request('/v1/transparency-logs/sg-hint-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ signed_note: note }),
    });
    expect(createCheckpoint.status).toBe(409);
    await expect(createCheckpoint.json()).resolves.toMatchObject({
      error: { code: 'CHECKPOINT_NOTE_KEY_HINT_MISMATCH' },
    });
  });

  it('accepts a real transparency-dev fixture note for a matching Ed25519 key', async () => {
    const { app, token } = await buildTestApp();
    const privateKey = createPrivateKey({
      key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(SPEC_FIXTURE.seed_hex, 'hex')]),
      format: 'der',
      type: 'pkcs8',
    });
    const publicKeyPem = createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }).toString();
    const registerKey = await app.request('/v1/public-keys', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        key_ref: 'kms://registry/checkpoint-spec-fixture',
        algorithm: 'ed25519',
        public_key_pem: publicKeyPem,
        owner: 'security-team',
      }),
    });
    expect(registerKey.status).toBe(201);
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'spec-fixture-log',
        origin: SPEC_FIXTURE.name,
        checkpoint_key_ref: 'kms://registry/checkpoint-spec-fixture',
      }),
    });
    expect(createLog.status).toBe(201);

    const createCheckpoint = await app.request('/v1/transparency-logs/spec-fixture-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ signed_note: SPEC_FIXTURE.signed_note }),
    });
    expect(createCheckpoint.status).toBe(200);
    await expect(createCheckpoint.json()).resolves.toMatchObject({
      tree_size: SPEC_FIXTURE.tree_size,
      root_hash: Buffer.from(SPEC_FIXTURE.root_hash_hex, 'hex').toString('base64'),
      checkpoint_signature_valid: true,
      note_format: 'raw_signed_note',
      signed_note_signer: SPEC_FIXTURE.name,
      signed_note_key_hint: `base64:${Buffer.from(SPEC_FIXTURE.key_hash_hex, 'hex').toString('base64')}`,
    });
  });

  it('verifies waxing-style witness cosignatures and counts them for quorum', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-cosig',
      owner: 'security-team',
    });
    const witnessKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-cosig',
      owner: 'witness-ops',
    });
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-cosig-log',
        origin: 'sg-cosig-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-cosig',
        witness_quorum: 1,
      }),
    });
    expect(createLog.status).toBe(201);
    const attachWitness = await app.request('/v1/transparency-logs/sg-cosig-log/witnesses', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ witness_id: 'witness-cosig', key_ref: 'kms://registry/witness-cosig' }),
    });
    expect(attachWitness.status).toBe(201);

    const root = `base64:${leafHash('entry-cosig').toString('base64')}`;
    const body = checkpointBody('sg-cosig-log', 1, root);
    const detachedSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`;
    const witnessSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), witnessKey).toString('base64')}`;
    const note = signedCheckpointNote(body, [
      { signer: 'sg-cosig-log', detachedSignature, keyHintBytes: specKeyHint('sg-cosig-log', checkpointKey) },
      { signer: 'witness-cosig', detachedSignature: witnessSignature, keyHintBytes: specKeyHint('witness-cosig', witnessKey) },
    ]);

    const createCheckpoint = await app.request('/v1/transparency-logs/sg-cosig-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ signed_note: note }),
    });
    expect(createCheckpoint.status).toBe(200);
    await expect(createCheckpoint.json()).resolves.toMatchObject({
      checkpoint_signature_valid: true,
      signature_count: 2,
      valid_witness_attestation_count: 0,
      valid_witness_count: 1,
      witness_quorum_required: 1,
      witness_quorum_satisfied: true,
      signatures: [
        expect.objectContaining({ signature_role: 'checkpoint' }),
        expect.objectContaining({
          signature_index: 1,
          signature_role: 'cosignature',
          signer: 'witness-cosig',
          verification: { status: 'verified', witness_id: 'witness-cosig' },
        }),
      ],
    });

    // The verification read must count the verified note cosignature toward
    // quorum (same distinct-witness semantics as checkpoint details).
    const verification = await app.request('/v1/transparency-logs/sg-cosig-log/verification');
    expect(verification.status).toBe(200);
    await expect(verification.json()).resolves.toMatchObject({
      witness_quorum_required: 1,
      witness_quorum_met: true,
      verification_status: 'verified',
      witness_checks: [
        expect.objectContaining({
          witness_id: 'witness-cosig',
          trusted_witness_resolved: true,
          trusted_key_resolved: true,
          signature_valid: false,
          note_cosignature_verified: true,
          verification_status: 'verified',
        }),
      ],
    });
  });

  it('preserves mixed witness evidence across same-body resubmissions and ignores shadowing invalid attestations', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-mixed-mode',
      owner: 'security-team',
    });
    const witnessAKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-mixed-a',
      owner: 'witness-ops',
    });
    const witnessBKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-mixed-b',
      owner: 'witness-ops',
    });
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-mixed-mode-log',
        origin: 'sg-mixed-mode-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-mixed-mode',
        witness_quorum: 2,
      }),
    });
    expect(createLog.status).toBe(201);
    for (const [witnessId, keyRef] of [
      ['witness-mixed-a', 'kms://registry/witness-mixed-a'],
      ['witness-mixed-b', 'kms://registry/witness-mixed-b'],
    ] as const) {
      const attach = await app.request('/v1/transparency-logs/sg-mixed-mode-log/witnesses', {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ witness_id: witnessId, key_ref: keyRef }),
      });
      expect(attach.status).toBe(201);
    }
    const root = `base64:${leafHash('entry-mixed-mode').toString('base64')}`;
    const body = checkpointBody('sg-mixed-mode-log', 1, root);
    const logSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`;
    const witnessASignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), witnessAKey).toString('base64')}`;
    const witnessBSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), witnessBKey).toString('base64')}`;
    const signedNote = signedCheckpointNote(body, [
      { signer: 'sg-mixed-mode-log', detachedSignature: logSignature, keyHintBytes: specKeyHint('sg-mixed-mode-log', checkpointKey) },
      { signer: 'witness-mixed-a', detachedSignature: witnessASignature, keyHintBytes: specKeyHint('witness-mixed-a', witnessAKey) },
    ]);
    const createCheckpoint = await app.request('/v1/transparency-logs/sg-mixed-mode-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ signed_note: signedNote }),
    });
    expect(createCheckpoint.status).toBe(200);
    const createdBody = (await createCheckpoint.json()) as { checkpoint_artifact_urn: string };
    expect(createdBody).toMatchObject({ valid_witness_count: 1, witness_quorum_satisfied: false });

    // Detached attestation-only same-body resubmission preserves the signed
    // note cosignature line and combines it with witness-b's attestation.
    const resubmitted = await app.request('/v1/transparency-logs/sg-mixed-mode-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        checkpoint_body: body,
        checkpoint_signature: logSignature,
        witness_attestations: [{ witness_id: 'witness-mixed-b', signature: witnessBSignature }],
      }),
    });
    expect(resubmitted.status).toBe(200);
    const resubmittedBody = (await resubmitted.json()) as {
      checkpoint_artifact_urn: string;
      signed_note?: string;
      note_format?: string;
      valid_witness_count: number;
      witness_quorum_satisfied: boolean;
      signatures?: Array<Record<string, unknown>>;
    };
    expect(resubmittedBody).toMatchObject({
      signed_note: signedNote,
      note_format: 'raw_signed_note',
      valid_witness_count: 2,
      witness_quorum_satisfied: true,
    });
    expect(resubmittedBody.signatures).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          signature_role: 'cosignature',
          signer: 'witness-mixed-a',
          verification: { status: 'verified', witness_id: 'witness-mixed-a' },
        }),
      ]),
    );
    const verified = await app.request('/v1/transparency-logs/sg-mixed-mode-log/verification');
    await expect(verified.json()).resolves.toMatchObject({
      verification_status: 'verified',
      witness_checks: expect.arrayContaining([
        expect.objectContaining({ witness_id: 'witness-mixed-a', note_cosignature_verified: true, verification_status: 'verified' }),
        expect.objectContaining({ witness_id: 'witness-mixed-b', signature_valid: true, verification_status: 'verified' }),
      ]),
    });

    // A raw same-body note containing only the primary line merges missing
    // prior cosignature lines and returns the existing current checkpoint.
    const primaryOnlyNote = signedCheckpointNote(body, [
      {
        signer: 'sg-mixed-mode-log',
        detachedSignature: logSignature,
        keyHintBytes: specKeyHint('sg-mixed-mode-log', checkpointKey),
      },
    ]);
    const rawReplay = await app.request('/v1/transparency-logs/sg-mixed-mode-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ signed_note: primaryOnlyNote }),
    });
    expect(rawReplay.status).toBe(200);
    await expect(rawReplay.json()).resolves.toMatchObject({
      checkpoint_artifact_urn: resubmittedBody.checkpoint_artifact_urn,
      signed_note: signedNote,
      valid_witness_count: 2,
      witness_quorum_satisfied: true,
    });

    // An invalid attestation for witness-b on the same body must not shadow or
    // erase witness-b's prior valid evidence.
    const invalidShadow = await app.request('/v1/transparency-logs/sg-mixed-mode-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        checkpoint_body: body,
        checkpoint_signature: logSignature,
        witness_attestations: [
          { witness_id: 'witness-mixed-b', signature: `base64:${Buffer.alloc(64, 1).toString('base64')}` },
        ],
      }),
    });
    expect(invalidShadow.status).toBe(200);
    await expect(invalidShadow.json()).resolves.toMatchObject({
      valid_witness_count: 2,
      witness_quorum_satisfied: true,
    });
    const afterInvalid = await app.request('/v1/transparency-logs/sg-mixed-mode-log/verification');
    await expect(afterInvalid.json()).resolves.toMatchObject({
      verification_status: 'verified',
      witness_checks: expect.arrayContaining([
        expect.objectContaining({ witness_id: 'witness-mixed-b', signature_valid: true, verification_status: 'verified' }),
      ]),
    });
  });

  it('revokes an attached witness immediately, rejects reattachment, and recomputes verification', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-revoke-witness',
      owner: 'security-team',
    });
    const alphaKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-revoke-alpha',
      owner: 'witness-ops',
    });
    await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-revoke-beta',
      owner: 'witness-ops',
    });
    const createLog = (logId: string) =>
      app.request('/v1/transparency-logs', {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({
          log_id: logId,
          origin: logId,
          checkpoint_key_ref: 'kms://registry/checkpoint-revoke-witness',
          witness_quorum: 1,
        }),
      });
    expect((await createLog('sg-revoke-witness-log')).status).toBe(201);
    expect((await createLog('sg-revoke-witness-other')).status).toBe(201);
    const attach = (logId: string, witnessId: string, keyRef: string) =>
      app.request(`/v1/transparency-logs/${logId}/witnesses`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ witness_id: witnessId, key_ref: keyRef }),
      });
    expect((await attach('sg-revoke-witness-log', 'witness-revoke-alpha', 'kms://registry/witness-revoke-alpha')).status).toBe(201);
    expect((await attach('sg-revoke-witness-log', 'witness-revoke-beta', 'kms://registry/witness-revoke-beta')).status).toBe(201);
    expect((await attach('sg-revoke-witness-other', 'witness-revoke-alpha', 'kms://registry/witness-revoke-alpha')).status).toBe(200);

    const root = `base64:${leafHash('entry-revoke-witness').toString('base64')}`;
    const body = checkpointBody('sg-revoke-witness-log', 1, root);
    const checkpointSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`;
    const alphaSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), alphaKey).toString('base64')}`;
    const createCheckpoint = await app.request('/v1/transparency-logs/sg-revoke-witness-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        checkpoint_body: body,
        checkpoint_signature: checkpointSignature,
        witness_attestations: [{ witness_id: 'witness-revoke-alpha', signature: alphaSignature }],
      }),
    });
    expect(createCheckpoint.status).toBe(200);
    const checkpointUrn = (await createCheckpoint.json() as { checkpoint_artifact_urn: string })
      .checkpoint_artifact_urn;

    const before = await app.request('/v1/transparency-logs/sg-revoke-witness-log/verification');
    expect(before.status).toBe(200);
    await expect(before.json()).resolves.toMatchObject({ witness_quorum_met: true, verification_status: 'verified' });

    const gossip = await app.request('/v1/transparency-logs/sg-revoke-witness-log/gossip-events', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        from_witness_id: 'witness-revoke-alpha',
        to_witness_id: 'witness-revoke-beta',
        checkpoint_artifact_urn: checkpointUrn,
      }),
    });
    expect(gossip.status).toBe(200);

    const revoke = await app.request(
      '/v1/transparency-logs/sg-revoke-witness-log/witnesses/witness-revoke-alpha/revoke',
      {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ author: 'security', reason: 'witness key compromise' }),
      },
    );
    expect(revoke.status).toBe(200);
    await expect(revoke.json()).resolves.toMatchObject({
      witnesses: expect.arrayContaining([
        expect.objectContaining({
          witness_id: 'witness-revoke-alpha',
          trust_status: 'revoked',
          revoked_by: 'security',
          revoked_reason: 'witness key compromise',
          revoked_at: expect.any(String),
        }),
      ]),
    });

    // Revocation is immediate on every read surface: checkpoint quorum
    // evidence, verification, log details, and gossip all stop trusting it.
    const getLog = await app.request('/v1/transparency-logs/sg-revoke-witness-log');
    await expect(getLog.json()).resolves.toMatchObject({
      current_checkpoint: {
        valid_witness_attestation_count: 0,
        valid_witness_count: 0,
        witness_quorum_required: 1,
        witness_quorum_satisfied: false,
      },
    });
    const otherLog = await app.request('/v1/transparency-logs/sg-revoke-witness-other');
    await expect(otherLog.json()).resolves.toMatchObject({
      witnesses: [
        expect.objectContaining({ witness_id: 'witness-revoke-alpha', trust_status: 'revoked' }),
      ],
    });
    const after = await app.request('/v1/transparency-logs/sg-revoke-witness-log/verification');
    await expect(after.json()).resolves.toMatchObject({
      witness_quorum_met: false,
      verification_status: 'witness_quorum_unmet',
      witness_checks: expect.arrayContaining([
        expect.objectContaining({
          witness_id: 'witness-revoke-alpha',
          trusted_witness_resolved: false,
          verification_status: 'missing_witness',
        }),
        expect.objectContaining({
          witness_id: 'witness-revoke-beta',
          trusted_witness_resolved: true,
          verification_status: 'cryptographic_failure',
        }),
      ]),
    });

    const revokedGossip = await app.request('/v1/transparency-logs/sg-revoke-witness-log/gossip-events', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        from_witness_id: 'witness-revoke-alpha',
        to_witness_id: 'witness-revoke-beta',
        checkpoint_artifact_urn: checkpointUrn,
      }),
    });
    expect(revokedGossip.status).toBe(409);
    await expect(revokedGossip.json()).resolves.toMatchObject({
      error: { code: 'TRANSPARENCY_GOSSIP_UNTRUSTED_WITNESS' },
    });

    const reattach = await attach(
      'sg-revoke-witness-log',
      'witness-revoke-alpha',
      'kms://registry/witness-revoke-alpha',
    );
    expect(reattach.status).toBe(409);
    await expect(reattach.json()).resolves.toMatchObject({
      error: { code: 'TRANSPARENCY_WITNESS_REVOKED' },
    });

    // Idempotent revoke preserves the original revocation evidence.
    const again = await app.request(
      '/v1/transparency-logs/sg-revoke-witness-log/witnesses/witness-revoke-alpha/revoke',
      {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ author: 'someone-else', reason: 'different reason' }),
      },
    );
    expect(again.status).toBe(200);
    await expect(again.json()).resolves.toMatchObject({
      witnesses: expect.arrayContaining([
        expect.objectContaining({
          witness_id: 'witness-revoke-alpha',
          trust_status: 'revoked',
          revoked_by: 'security',
          revoked_reason: 'witness key compromise',
        }),
      ]),
    });

    const missingWitness = await app.request(
      '/v1/transparency-logs/sg-revoke-witness-log/witnesses/no-such-witness/revoke',
      {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ author: 'security' }),
      },
    );
    expect(missingWitness.status).toBe(404);
    await expect(missingWitness.json()).resolves.toMatchObject({
      error: { code: 'TRANSPARENCY_WITNESS_NOT_FOUND' },
    });
    const missingLog = await app.request(
      '/v1/transparency-logs/no-such-log/witnesses/witness-revoke-alpha/revoke',
      {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ author: 'security' }),
      },
    );
    expect(missingLog.status).toBe(404);
    await expect(missingLog.json()).resolves.toMatchObject({
      error: { code: 'TRANSPARENCY_LOG_NOT_FOUND' },
    });
  });

  it('revokes a transparency log, fails verification closed, and rejects trust-state writes', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-revoke-log',
      owner: 'security-team',
    });
    const witnessKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-revoke-log',
      owner: 'witness-ops',
    });
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-revoke-log',
        origin: 'sg-revoke-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-revoke-log',
        witness_quorum: 1,
      }),
    });
    expect(createLog.status).toBe(201);
    const attachWitness = await app.request('/v1/transparency-logs/sg-revoke-log/witnesses', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ witness_id: 'witness-revoke-log', key_ref: 'kms://registry/witness-revoke-log' }),
    });
    expect(attachWitness.status).toBe(201);

    const root = `base64:${leafHash('entry-revoke-log').toString('base64')}`;
    const body = checkpointBody('sg-revoke-log', 1, root);
    const checkpoint = await app.request('/v1/transparency-logs/sg-revoke-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        checkpoint_body: body,
        checkpoint_signature: `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`,
        witness_attestations: [
          {
            witness_id: 'witness-revoke-log',
            signature: `base64:${signBytes(null, Buffer.from(body, 'utf8'), witnessKey).toString('base64')}`,
          },
        ],
      }),
    });
    expect(checkpoint.status).toBe(200);
    const checkpointUrn = (await checkpoint.json() as { checkpoint_artifact_urn: string })
      .checkpoint_artifact_urn;
    const before = await app.request('/v1/transparency-logs/sg-revoke-log/verification');
    await expect(before.json()).resolves.toMatchObject({ verification_status: 'verified' });

    const revoke = await app.request('/v1/transparency-logs/sg-revoke-log/revoke', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ author: 'security', reason: 'log retired' }),
    });
    expect(revoke.status).toBe(200);
    await expect(revoke.json()).resolves.toMatchObject({
      transparency_log: {
        properties: {
          log_id: 'sg-revoke-log',
          trust_status: 'revoked',
          revoked_by: 'security',
          revoked_reason: 'log retired',
          revoked_at: expect.any(String),
        },
      },
    });

    const list = await app.request('/v1/transparency-logs');
    await expect(list.json()).resolves.toMatchObject({
      transparency_logs: expect.arrayContaining([
        expect.objectContaining({
          log_id: 'sg-revoke-log',
          trust_status: 'revoked',
          revoked_by: 'security',
          revoked_reason: 'log retired',
        }),
      ]),
    });

    const after = await app.request('/v1/transparency-logs/sg-revoke-log/verification');
    expect(after.status).toBe(200);
    await expect(after.json()).resolves.toMatchObject({
      verification_status: 'log_revoked',
      checkpoint_signature_valid: true,
      witness_quorum_met: true,
      checkpoint_chain: { status: 'verified', verified: true },
    });

    // Idempotent revoke preserves original revocation evidence.
    const again = await app.request('/v1/transparency-logs/sg-revoke-log/revoke', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ author: 'someone-else', reason: 'different reason' }),
    });
    expect(again.status).toBe(200);
    await expect(again.json()).resolves.toMatchObject({
      transparency_log: {
        properties: {
          trust_status: 'revoked',
          revoked_by: 'security',
          revoked_reason: 'log retired',
        },
      },
    });

    const header = { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
    const recreate = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: header,
      body: JSON.stringify({
        log_id: 'sg-revoke-log',
        origin: 'sg-revoke-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-revoke-log',
        witness_quorum: 1,
      }),
    });
    expect(recreate.status).toBe(409);
    await expect(recreate.json()).resolves.toMatchObject({ error: { code: 'TRANSPARENCY_LOG_REVOKED' } });
    for (const attempt of [
      () =>
        app.request('/v1/transparency-logs/sg-revoke-log/witnesses', {
          method: 'POST',
          headers: header,
          body: JSON.stringify({ witness_id: 'witness-new', key_ref: 'kms://registry/witness-revoke-log' }),
        }),
      () =>
        app.request('/v1/transparency-logs/sg-revoke-log/checkpoints', {
          method: 'POST',
          headers: header,
          body: JSON.stringify({
            checkpoint_body: body,
            checkpoint_signature: `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`,
          }),
        }),
      () =>
        app.request('/v1/transparency-logs/sg-revoke-log/observations', {
          method: 'POST',
          headers: header,
          body: JSON.stringify({
            checkpoint_body: body,
            checkpoint_signature: `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`,
            observed_from_type: 'peer',
            observed_from_id: 'peer-a',
          }),
        }),
      () =>
        app.request('/v1/transparency-logs/sg-revoke-log/gossip-events', {
          method: 'POST',
          headers: header,
          body: JSON.stringify({
            from_witness_id: 'witness-revoke-log',
            to_witness_id: 'witness-revoke-log',
            checkpoint_artifact_urn: checkpointUrn,
          }),
        }),
    ]) {
      const res = await attempt();
      expect(res.status).toBe(409);
      await expect(res.json()).resolves.toMatchObject({ error: { code: 'TRANSPARENCY_LOG_REVOKED' } });
    }

    const missing = await app.request('/v1/transparency-logs/no-such-log/revoke', {
      method: 'POST',
      headers: header,
      body: JSON.stringify({ author: 'security' }),
    });
    expect(missing.status).toBe(404);
    await expect(missing.json()).resolves.toMatchObject({ error: { code: 'TRANSPARENCY_LOG_NOT_FOUND' } });

    // Out-of-window logs fail closed as untrusted and reject trust-state writes.
    const expiredLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: header,
      body: JSON.stringify({
        log_id: 'sg-expired-log',
        origin: 'sg-expired-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-revoke-log',
        valid_to: '2020-01-01T00:00:00.000Z',
      }),
    });
    expect(expiredLog.status).toBe(201);
    const expiredAttach = await app.request('/v1/transparency-logs/sg-expired-log/witnesses', {
      method: 'POST',
      headers: header,
      body: JSON.stringify({ witness_id: 'witness-expired-log', key_ref: 'kms://registry/witness-revoke-log' }),
    });
    expect(expiredAttach.status).toBe(409);
    await expect(expiredAttach.json()).resolves.toMatchObject({
      error: { code: 'TRANSPARENCY_LOG_UNTRUSTED' },
    });
    const expiredVerification = await app.request('/v1/transparency-logs/sg-expired-log/verification');
    expect(expiredVerification.status).toBe(200);
    await expect(expiredVerification.json()).resolves.toMatchObject({
      verification_status: 'log_untrusted',
    });
  });

  it('validates transparency trust windows and reports trust-aware witness coverage', async () => {
    const { app, token } = await buildTestApp();
    const header = { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-trust-coverage',
      owner: 'security-team',
    });
    const alphaKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-trust-coverage-alpha',
      owner: 'witness-ops',
    });
    const betaKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-trust-coverage-beta',
      owner: 'witness-ops',
    });

    for (const window of [
      { valid_from: 'not-a-date' },
      { valid_to: 'not-a-date' },
      { valid_from: '2027-01-02T00:00:00.000Z', valid_to: '2027-01-01T00:00:00.000Z' },
    ]) {
      const invalidLog = await app.request('/v1/transparency-logs', {
        method: 'POST',
        headers: header,
        body: JSON.stringify({
          log_id: 'sg-invalid-window-log',
          origin: 'sg-invalid-window-log',
          checkpoint_key_ref: 'kms://registry/checkpoint-trust-coverage',
          ...window,
        }),
      });
      expect(invalidLog.status).toBe(400);
      await expect(invalidLog.json()).resolves.toMatchObject({
        error: { code: 'TRANSPARENCY_WINDOW_INVALID' },
      });
    }

    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: header,
      body: JSON.stringify({
        log_id: 'sg-trust-coverage-log',
        origin: 'sg-trust-coverage-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-trust-coverage',
      }),
    });
    expect(createLog.status).toBe(201);

    for (const window of [
      { valid_from: 'not-a-date' },
      { valid_from: '2027-01-02T00:00:00.000Z', valid_to: '2027-01-01T00:00:00.000Z' },
    ]) {
      const invalidWitness = await app.request('/v1/transparency-logs/sg-trust-coverage-log/witnesses', {
        method: 'POST',
        headers: header,
        body: JSON.stringify({
          witness_id: 'witness-trust-invalid-window',
          key_ref: 'kms://registry/witness-trust-coverage-alpha',
          ...window,
        }),
      });
      expect(invalidWitness.status).toBe(400);
      await expect(invalidWitness.json()).resolves.toMatchObject({
        error: { code: 'TRANSPARENCY_WINDOW_INVALID' },
      });
    }

    for (const [witnessId, keyRef] of [
      ['witness-trust-coverage-alpha', 'kms://registry/witness-trust-coverage-alpha'],
      ['witness-trust-coverage-beta', 'kms://registry/witness-trust-coverage-beta'],
    ] as const) {
      const attach = await app.request('/v1/transparency-logs/sg-trust-coverage-log/witnesses', {
        method: 'POST',
        headers: header,
        body: JSON.stringify({ witness_id: witnessId, key_ref: keyRef }),
      });
      expect(attach.status).toBe(201);
    }

    const root = `base64:${leafHash('entry-trust-coverage').toString('base64')}`;
    const body = checkpointBody('sg-trust-coverage-log', 1, root);
    const checkpoint = await app.request('/v1/transparency-logs/sg-trust-coverage-log/checkpoints', {
      method: 'POST',
      headers: header,
      body: JSON.stringify({
        checkpoint_body: body,
        checkpoint_signature: `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`,
        witness_attestations: [
          {
            witness_id: 'witness-trust-coverage-alpha',
            signature: `base64:${signBytes(null, Buffer.from(body, 'utf8'), alphaKey).toString('base64')}`,
          },
          {
            witness_id: 'witness-trust-coverage-beta',
            signature: `base64:${signBytes(null, Buffer.from(body, 'utf8'), betaKey).toString('base64')}`,
          },
        ],
      }),
    });
    expect(checkpoint.status).toBe(200);

    const initial = await app.request('/v1/transparency-logs/witness/coverage');
    expect(initial.status).toBe(200);
    const initialBody = (await initial.json()) as {
      witnesses: Array<{
        witness_id: string;
        trust_status?: string;
        logs: Array<{ log_id: string; log_trust_status?: string; checkpoints_witnessed: number }>;
        logs_witnessed: number;
        checkpoints_witnessed: number;
      }>;
    };
    for (const witnessId of ['witness-trust-coverage-alpha', 'witness-trust-coverage-beta']) {
      const entry = initialBody.witnesses.find((witness) => witness.witness_id === witnessId);
      expect(entry).toMatchObject({
        trust_status: 'trusted',
        logs: [
          {
            log_id: 'sg-trust-coverage-log',
            log_trust_status: 'trusted',
            checkpoints_witnessed: 1,
          },
        ],
        logs_witnessed: 1,
        checkpoints_witnessed: 1,
      });
    }

    const revokeWitness = await app.request(
      '/v1/transparency-logs/sg-trust-coverage-log/witnesses/witness-trust-coverage-alpha/revoke',
      {
        method: 'POST',
        headers: header,
        body: JSON.stringify({ author: 'security', reason: 'witness rotated' }),
      },
    );
    expect(revokeWitness.status).toBe(200);
    const afterWitnessRevoke = await app.request('/v1/transparency-logs/witness/coverage');
    const afterWitnessRevokeBody = (await afterWitnessRevoke.json()) as typeof initialBody;
    const revokedAlpha = afterWitnessRevokeBody.witnesses.find(
      (witness) => witness.witness_id === 'witness-trust-coverage-alpha',
    );
    expect(revokedAlpha).toMatchObject({
      trust_status: 'revoked',
      logs: [
        {
          log_id: 'sg-trust-coverage-log',
          log_trust_status: 'trusted',
          checkpoints_witnessed: 0,
        },
      ],
      logs_witnessed: 0,
      checkpoints_witnessed: 0,
    });
    const remainingBeta = afterWitnessRevokeBody.witnesses.find(
      (witness) => witness.witness_id === 'witness-trust-coverage-beta',
    );
    expect(remainingBeta).toMatchObject({
      trust_status: 'trusted',
      logs_witnessed: 1,
      checkpoints_witnessed: 1,
    });

    const afterWitnessRevokeScored = await app.request(
      '/v1/transparency-logs/witness/coverage?include_scoring=true',
    );
    const afterWitnessRevokeScoredBody = (await afterWitnessRevokeScored.json()) as {
      witnesses: Array<{
        witness_id: string;
        scoring?: { score: number; evidence: Record<string, unknown> };
      }>;
    };
    const revokedAlphaScored = afterWitnessRevokeScoredBody.witnesses.find(
      (witness) => witness.witness_id === 'witness-trust-coverage-alpha',
    );
    expect(revokedAlphaScored?.scoring).toMatchObject({
      score: 0,
      evidence: {
        logs_attached: 1,
        logs_total: 1,
        logs_witnessed: 0,
        checkpoints_witnessed: 0,
        checkpoints_available: 1,
      },
    });
    const trustedBetaScored = afterWitnessRevokeScoredBody.witnesses.find(
      (witness) => witness.witness_id === 'witness-trust-coverage-beta',
    );
    expect(trustedBetaScored?.scoring).toMatchObject({
      score: 100,
      evidence: {
        logs_attached: 1,
        logs_total: 1,
        logs_witnessed: 1,
        checkpoints_witnessed: 1,
        checkpoints_available: 1,
      },
    });

    const revokeLog = await app.request('/v1/transparency-logs/sg-trust-coverage-log/revoke', {
      method: 'POST',
      headers: header,
      body: JSON.stringify({ author: 'security', reason: 'log retired' }),
    });
    expect(revokeLog.status).toBe(200);
    const afterLogRevoke = await app.request('/v1/transparency-logs/witness/coverage');
    const afterLogRevokeBody = (await afterLogRevoke.json()) as typeof initialBody;
    for (const witnessId of ['witness-trust-coverage-alpha', 'witness-trust-coverage-beta']) {
      const entry = afterLogRevokeBody.witnesses.find((witness) => witness.witness_id === witnessId);
      expect(entry).toMatchObject({
        logs: [
          {
            log_id: 'sg-trust-coverage-log',
            log_trust_status: 'revoked',
            checkpoints_witnessed: 0,
          },
        ],
        logs_witnessed: 0,
        checkpoints_witnessed: 0,
      });
    }
    const afterLogRevokeScored = await app.request(
      '/v1/transparency-logs/witness/coverage?include_scoring=true',
    );
    const afterLogRevokeScoredBody = (await afterLogRevokeScored.json()) as {
      witnesses: Array<{ witness_id: string; scoring?: { score: number; evidence: Record<string, unknown> } }>;
    };
    for (const witnessId of ['witness-trust-coverage-alpha', 'witness-trust-coverage-beta']) {
      const entry = afterLogRevokeScoredBody.witnesses.find(
        (witness) => witness.witness_id === witnessId,
      );
      expect(entry?.scoring).toMatchObject({
        score: 0,
        evidence: {
          logs_attached: 1,
          logs_total: 1,
          logs_witnessed: 0,
          checkpoints_witnessed: 0,
          checkpoints_available: 0,
        },
      });
    }
  });

  it('does not count witness attestations from witnesses not attached to the log', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-unattached-witness',
      owner: 'security-team',
    });
    const outsiderKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-unattached',
      owner: 'witness-ops',
    });
    for (const logId of ['sg-unattached-target', 'sg-unattached-other'] as const) {
      const createLog = await app.request('/v1/transparency-logs', {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({
          log_id: logId,
          origin: logId,
          checkpoint_key_ref: 'kms://registry/checkpoint-unattached-witness',
          witness_quorum: 1,
        }),
      });
      expect(createLog.status).toBe(201);
    }
    const attach = await app.request('/v1/transparency-logs/sg-unattached-other/witnesses', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ witness_id: 'witness-unattached', key_ref: 'kms://registry/witness-unattached' }),
    });
    expect(attach.status).toBe(201);

    const root = `base64:${leafHash('entry-unattached-witness').toString('base64')}`;
    const body = checkpointBody('sg-unattached-target', 1, root);
    const createCheckpoint = await app.request('/v1/transparency-logs/sg-unattached-target/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        checkpoint_body: body,
        checkpoint_signature: `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`,
        witness_attestations: [
          {
            witness_id: 'witness-unattached',
            signature: `base64:${signBytes(null, Buffer.from(body, 'utf8'), outsiderKey).toString('base64')}`,
          },
        ],
      }),
    });
    expect(createCheckpoint.status).toBe(200);
    await expect(createCheckpoint.json()).resolves.toMatchObject({
      valid_witness_attestation_count: 0,
      valid_witness_count: 0,
      witness_quorum_required: 1,
      witness_quorum_satisfied: false,
    });
    const verification = await app.request('/v1/transparency-logs/sg-unattached-target/verification');
    await expect(verification.json()).resolves.toMatchObject({
      witness_quorum_met: false,
      witness_checks: [],
      verification_status: 'witness_quorum_unmet',
    });
  });

  it('does not let a single witness satisfy quorum twice', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-double',
      owner: 'security-team',
    });
    const witnessKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-double',
      owner: 'witness-ops',
    });
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-double-log',
        origin: 'sg-double-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-double',
        witness_quorum: 2,
      }),
    });
    expect(createLog.status).toBe(201);
    const attachWitness = await app.request('/v1/transparency-logs/sg-double-log/witnesses', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ witness_id: 'witness-double', key_ref: 'kms://registry/witness-double' }),
    });
    expect(attachWitness.status).toBe(201);

    const root = `base64:${leafHash('entry-double').toString('base64')}`;
    const body = checkpointBody('sg-double-log', 1, root);
    const detachedSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`;
    const witnessSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), witnessKey).toString('base64')}`;
    const note = signedCheckpointNote(body, [
      { signer: 'sg-double-log', detachedSignature, keyHintBytes: specKeyHint('sg-double-log', checkpointKey) },
      { signer: 'witness-double', detachedSignature: witnessSignature, keyHintBytes: specKeyHint('witness-double', witnessKey) },
    ]);

    // The SAME witness via two channels (note cosignature + attestation):
    // both verify, but the quorum counts one distinct witness.
    const createCheckpoint = await app.request('/v1/transparency-logs/sg-double-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        signed_note: note,
        witness_attestations: [{ witness_id: 'witness-double', signature: witnessSignature }],
      }),
    });
    expect(createCheckpoint.status).toBe(200);
    await expect(createCheckpoint.json()).resolves.toMatchObject({
      valid_witness_attestation_count: 1,
      valid_witness_count: 1,
      witness_quorum_required: 2,
      witness_quorum_satisfied: false,
    });
  });

  it('rejects cryptographically invalid witness cosignatures', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-badcosig',
      owner: 'security-team',
    });
    const witnessKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/witness-badcosig',
      owner: 'witness-ops',
    });
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-badcosig-log',
        origin: 'sg-badcosig-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-badcosig',
      }),
    });
    expect(createLog.status).toBe(201);
    const attachWitness = await app.request('/v1/transparency-logs/sg-badcosig-log/witnesses', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ witness_id: 'witness-badcosig', key_ref: 'kms://registry/witness-badcosig' }),
    });
    expect(attachWitness.status).toBe(201);

    const root = `base64:${leafHash('entry-badcosig').toString('base64')}`;
    const body = checkpointBody('sg-badcosig-log', 1, root);
    const detachedSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`;
    const witnessSignature = Buffer.from(signBytes(null, Buffer.from(body, 'utf8'), witnessKey));
    witnessSignature[0] = (witnessSignature[0] as number) ^ 0x01;
    const note = signedCheckpointNote(body, [
      { signer: 'sg-badcosig-log', detachedSignature, keyHintBytes: specKeyHint('sg-badcosig-log', checkpointKey) },
      {
        signer: 'witness-badcosig',
        detachedSignature: `base64:${witnessSignature.toString('base64')}`,
        keyHintBytes: specKeyHint('witness-badcosig', witnessKey),
      },
    ]);

    const createCheckpoint = await app.request('/v1/transparency-logs/sg-badcosig-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ signed_note: note }),
    });
    expect(createCheckpoint.status).toBe(409);
    await expect(createCheckpoint.json()).resolves.toMatchObject({
      error: { code: 'CHECKPOINT_COSIGNATURE_INVALID' },
    });
  });

  it('accepts legacy EC witness cosignatures via the SPKI hint', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-ec',
      owner: 'security-team',
    });
    const ecPair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const ecPublicPem = ecPair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const registerEc = await app.request('/v1/public-keys', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        key_ref: 'kms://registry/witness-ec',
        algorithm: 'ecdsa-p256-sha256',
        public_key_pem: ecPublicPem,
        owner: 'witness-ops',
      }),
    });
    expect(registerEc.status).toBe(201);
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-ec-cosig-log',
        origin: 'sg-ec-cosig-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-ec',
        witness_quorum: 1,
      }),
    });
    expect(createLog.status).toBe(201);
    const attachWitness = await app.request('/v1/transparency-logs/sg-ec-cosig-log/witnesses', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ witness_id: 'witness-ec', key_ref: 'kms://registry/witness-ec' }),
    });
    expect(attachWitness.status).toBe(201);

    const root = `base64:${leafHash('entry-ec-cosig').toString('base64')}`;
    const body = checkpointBody('sg-ec-cosig-log', 1, root);
    const detachedSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`;
    // Legacy EC cosignature: SPKI-derived hint, ECDSA-SHA256 signature.
    const ecSpki = ecPair.publicKey.export({ type: 'spki', format: 'der' });
    const legacyHint = [...createHash('sha256').update(ecSpki).digest().subarray(0, 4)];
    const ecSignature = `base64:${signBytes('sha256', Buffer.from(body, 'utf8'), ecPair.privateKey).toString('base64')}`;
    const note = signedCheckpointNote(body, [
      { signer: 'sg-ec-cosig-log', detachedSignature, keyHintBytes: specKeyHint('sg-ec-cosig-log', checkpointKey) },
      { signer: 'witness-ec', detachedSignature: ecSignature, keyHintBytes: legacyHint },
    ]);

    const createCheckpoint = await app.request('/v1/transparency-logs/sg-ec-cosig-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ signed_note: note }),
    });
    expect(createCheckpoint.status).toBe(200);
    await expect(createCheckpoint.json()).resolves.toMatchObject({
      valid_witness_count: 1,
      witness_quorum_satisfied: true,
      signatures: [
        expect.objectContaining({ signature_role: 'checkpoint' }),
        expect.objectContaining({
          signature_role: 'cosignature',
          signer: 'witness-ec',
          verification: { status: 'verified', witness_id: 'witness-ec' },
        }),
      ],
    });
  });

  it('leaves unattached cosignature lines unmatched and uncounted', async () => {
    const { app, token } = await buildTestApp();
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/checkpoint-unmatched',
      owner: 'security-team',
    });
    const strangerKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/stranger-unmatched',
      owner: 'stranger',
    });
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        log_id: 'sg-unmatched-log',
        origin: 'sg-unmatched-log',
        checkpoint_key_ref: 'kms://registry/checkpoint-unmatched',
        witness_quorum: 1,
      }),
    });
    expect(createLog.status).toBe(201);

    const root = `base64:${leafHash('entry-unmatched').toString('base64')}`;
    const body = checkpointBody('sg-unmatched-log', 1, root);
    const detachedSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`;
    const strangerSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), strangerKey).toString('base64')}`;
    const note = signedCheckpointNote(body, [
      { signer: 'sg-unmatched-log', detachedSignature, keyHintBytes: specKeyHint('sg-unmatched-log', checkpointKey) },
      { signer: 'not-a-witness', detachedSignature: strangerSignature, keyHintBytes: specKeyHint('not-a-witness', strangerKey) },
    ]);

    const createCheckpoint = await app.request('/v1/transparency-logs/sg-unmatched-log/checkpoints', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ signed_note: note }),
    });
    expect(createCheckpoint.status).toBe(200);
    await expect(createCheckpoint.json()).resolves.toMatchObject({
      signature_count: 2,
      valid_witness_count: 0,
      witness_quorum_required: 1,
      witness_quorum_satisfied: false,
      signatures: [
        expect.objectContaining({ signature_role: 'checkpoint' }),
        expect.objectContaining({
          signature_index: 1,
          signature_role: 'cosignature',
          signer: 'not-a-witness',
          verification: { status: 'unmatched' },
        }),
      ],
    });
  });

  it('enforces witness independence: one key material per log', async () => {
    const { app, token } = await buildTestApp();
    const registerKey = async (keyRef: string, publicKeyPem: string) =>
      await app.request('/v1/public-keys', {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ key_ref: keyRef, algorithm: 'ed25519', public_key_pem: publicKeyPem, owner: 'witness-ops' }),
      });
    const primaryPem = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const checkpointPem = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }).toString();
    expect((await registerKey('kms://registry/independence-k1', primaryPem)).status).toBe(201);
    // Same key material under a DIFFERENT reference still counts as one party.
    expect((await registerKey('kms://registry/independence-k2', primaryPem)).status).toBe(201);
    expect((await registerKey('kms://registry/independence-checkpoint', checkpointPem)).status).toBe(201);

    const createLog = async (logId: string) =>
      await app.request('/v1/transparency-logs', {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ log_id: logId, origin: logId, checkpoint_key_ref: 'kms://registry/independence-checkpoint' }),
      });
    expect((await createLog('sg-independence-log')).status).toBe(201);
    expect((await createLog('sg-independence-other')).status).toBe(201);

    const attach = async (logId: string, witnessId: string, keyRef: string) =>
      await app.request(`/v1/transparency-logs/${logId}/witnesses`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ witness_id: witnessId, key_ref: keyRef }),
      });

    expect((await attach('sg-independence-log', 'witness-one', 'kms://registry/independence-k1')).status).toBe(201);
    const sameRef = await attach('sg-independence-log', 'witness-two', 'kms://registry/independence-k1');
    expect(sameRef.status).toBe(409);
    await expect(sameRef.json()).resolves.toMatchObject({ error: { code: 'TRANSPARENCY_WITNESS_DUPLICATE_KEY' } });
    const samePem = await attach('sg-independence-log', 'witness-three', 'kms://registry/independence-k2');
    expect(samePem.status).toBe(409);
    await expect(samePem.json()).resolves.toMatchObject({ error: { code: 'TRANSPARENCY_WITNESS_DUPLICATE_KEY' } });
    // A genuinely distinct key attaches fine.
    expect(
      (await attach('sg-independence-log', 'witness-four', 'kms://registry/independence-checkpoint')).status,
    ).toBe(201);
    // The same key may witness a DIFFERENT log (independence is per log).
    expect((await attach('sg-independence-other', 'witness-five', 'kms://registry/independence-k1')).status).toBe(201);
    // Idempotent re-attach of an existing witness stays a no-op.
    expect((await attach('sg-independence-log', 'witness-one', 'kms://registry/independence-k1')).status).toBe(200);
  });

  it('reports cross-log witness coverage from cryptographic evidence', async () => {
    const { app, token } = await buildTestApp();
    const alphaKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/coverage-alpha',
      owner: 'witness-ops',
    });
    const betaKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/coverage-beta',
      owner: 'witness-ops',
    });
    const checkpointKey = await createTrustedKey(app, token, {
      keyRef: 'kms://registry/coverage-checkpoint',
      owner: 'security-team',
    });
    void betaKey;
    for (const logId of ['sg-coverage-a', 'sg-coverage-b'] as const) {
      const createLog = await app.request('/v1/transparency-logs', {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ log_id: logId, origin: logId, checkpoint_key_ref: 'kms://registry/coverage-checkpoint' }),
      });
      expect(createLog.status).toBe(201);
    }
    // Alpha witnesses both logs; beta is attached to log A but never attests.
    // Attaching an already-registered witness to another log is edge-level
    // (the witness node exists) and returns 200 for the second log.
    for (const [logId, witnessId, keyRef, expectedStatus] of [
      ['sg-coverage-a', 'coverage-alpha', 'kms://registry/coverage-alpha', 201],
      ['sg-coverage-b', 'coverage-alpha', 'kms://registry/coverage-alpha', 200],
      ['sg-coverage-a', 'coverage-beta', 'kms://registry/coverage-beta', 201],
    ] as const) {
      const attach = await app.request(`/v1/transparency-logs/${logId}/witnesses`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ witness_id: witnessId, key_ref: keyRef }),
      });
      expect(attach.status).toBe(expectedStatus);
    }
    for (const logId of ['sg-coverage-a', 'sg-coverage-b'] as const) {
      const root = `base64:${leafHash(`coverage-${logId}`).toString('base64')}`;
      const body = checkpointBody(logId, 1, root);
      const createCheckpoint = await app.request(`/v1/transparency-logs/${logId}/checkpoints`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({
          checkpoint_body: body,
          checkpoint_signature: `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointKey).toString('base64')}`,
          witness_attestations: [
            {
              witness_id: 'coverage-alpha',
              signature: `base64:${signBytes(null, Buffer.from(body, 'utf8'), alphaKey).toString('base64')}`,
            },
          ],
        }),
      });
      expect(createCheckpoint.status).toBe(200);
    }

    const coverage = await app.request('/v1/transparency-logs/witness/coverage');
    expect(coverage.status).toBe(200);
    const body = (await coverage.json()) as {
      totals: { logs: number; witnesses: number; cross_log_witnesses: number };
      witnesses: Array<{
        witness_id: string;
        trust_status?: string;
        logs: Array<{
          log_id: string;
          log_trust_status?: string;
          checkpoints_witnessed: number;
          last_witnessed_at?: string;
        }>;
        logs_witnessed: number;
        checkpoints_witnessed: number;
        last_witnessed_at?: string;
        scoring?: {
          score: number;
          components: { breadth: number; participation: number; recency: number };
          weights: { breadth: number; participation: number; recency: number };
          evidence: Record<string, unknown>;
        };
      }>;
    };
    expect(GetTransparencyWitnessCoverageOutputSchema.safeParse(body).success).toBe(true);
    expect(body.totals).toEqual({ logs: 2, witnesses: 2, cross_log_witnesses: 1 });
    const alpha = body.witnesses[0] as (typeof body.witnesses)[number];
    expect(alpha.witness_id).toBe('coverage-alpha');
    expect(alpha.trust_status).toBe('trusted');
    expect(alpha.logs.map((log) => log.log_id)).toEqual(['sg-coverage-a', 'sg-coverage-b']);
    expect(alpha.logs.map((log) => log.checkpoints_witnessed)).toEqual([1, 1]);
    expect(alpha.logs.every((log) => log.log_trust_status === 'trusted')).toBe(true);
    expect(alpha.logs_witnessed).toBe(2);
    expect(alpha.checkpoints_witnessed).toBe(2);
    expect(alpha.last_witnessed_at).toBeTruthy();
    const beta = body.witnesses[1] as (typeof body.witnesses)[number];
    expect(beta.witness_id).toBe('coverage-beta');
    expect(beta.logs).toEqual([
      { log_id: 'sg-coverage-a', log_trust_status: 'trusted', checkpoints_witnessed: 0 },
    ]);
    expect(beta.logs_witnessed).toBe(0);
    expect(beta.checkpoints_witnessed).toBe(0);
    expect(beta.last_witnessed_at).toBeUndefined();
    // Coverage is unscored by default; scoring is advisory and opt-in.
    expect(alpha.scoring).toBeUndefined();
    expect(beta.scoring).toBeUndefined();

    const scored = await app.request('/v1/transparency-logs/witness/coverage?include_scoring=true');
    expect(scored.status).toBe(200);
    const scoredBody = (await scored.json()) as typeof body;
    expect(GetTransparencyWitnessCoverageOutputSchema.safeParse(scoredBody).success).toBe(true);
    const scoredAlpha = scoredBody.witnesses[0] as (typeof body.witnesses)[number];
    expect(scoredAlpha.scoring?.score).toBe(100);
    expect(scoredAlpha.scoring?.components).toEqual({ breadth: 1, participation: 1, recency: 1 });
    expect(scoredAlpha.scoring?.weights).toEqual({ breadth: 0.4, participation: 0.4, recency: 0.2 });
    expect(scoredAlpha.scoring?.evidence).toMatchObject({
      logs_attached: 2,
      logs_total: 2,
      logs_witnessed: 2,
      checkpoints_witnessed: 2,
      checkpoints_available: 2,
    });
    const scoredBeta = scoredBody.witnesses[1] as (typeof body.witnesses)[number];
    expect(scoredBeta.scoring?.score).toBe(0);

    const invalid = await app.request('/v1/transparency-logs/witness/coverage?include_scoring=maybe');
    expect(invalid.status).toBe(400);
  });
});
