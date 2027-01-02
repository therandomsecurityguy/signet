import { afterEach, describe, expect, it } from 'vitest';
import { generateKeyPairSync, sign as signBytes, type KeyObject } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { NAMESPACE_HEADER } from '../../src/domain/principal/namespaces.js';

const tempDirs: string[] = [];

afterEach(async () => {
  for (const dir of tempDirs.splice(0)) {
    await rm(dir, { recursive: true, force: true });
  }
});

async function buildTestApp(overrides: NodeJS.ProcessEnv = {}) {
  const objectsDir = await mkdtemp(path.join(os.tmpdir(), 'signet-attestations-'));
  tempDirs.push(objectsDir);
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
    REGISTRY_OBJECTS_DIR: objectsDir,
    ...overrides,
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Attestation Writer' });
  const red = await deps.apiKeys.create({ owner_label: 'Red Writer', namespace_id: 'team-red' });
  const blue = await deps.apiKeys.create({ owner_label: 'Blue Writer', namespace_id: 'team-blue' });
  return { app: buildApp(deps), deps, token, redToken: red.token, blueToken: blue.token };
}

type TestAppLike = {
  request: (input: string, init?: RequestInit) => Response | Promise<Response>;
};

async function registerTrustedEd25519Key(app: TestAppLike, token: string, keyRef: string) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const create = await app.request('/v1/public-keys', {
    method: 'POST',
    headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      key_ref: keyRef,
      algorithm: 'ed25519',
      public_key_pem: publicKeyPem,
      owner: 'build-team',
      trust_scope: 'skill-publication',
    }),
  });
  expect(create.status).toBe(201);
  return { privateKey };
}

async function publishSkill(app: TestAppLike, token: string, skillKey: string, policyVersion?: string): Promise<string> {
  const auth = { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
  const draft = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
    method: 'POST',
    headers: auth,
    body: JSON.stringify({
      author: 'pablo',
      display_name: 'Attestation demo',
      ...(policyVersion ? { governance: { policy_version: policyVersion } } : {}),
      artifact: { content: '# Attestation demo\n', original_path: 'skills/attestation-demo.md' },
    }),
  });
  expect(draft.status).toBe(200);
  const publish = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/publish`, {
    method: 'POST',
    headers: auth,
    body: JSON.stringify({ author: 'pablo' }),
  });
  expect(publish.status).toBe(200);
  const version = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1`);
  const body = (await version.json()) as { artifacts: Array<{ sha256?: string }> };
  const sha256 = body.artifacts[0]?.sha256;
  if (!sha256) throw new Error('Expected a published artifact digest.');
  return sha256;
}

function buildDsseEnvelope(input: {
  statement: Record<string, unknown>;
  privateKey: KeyObject;
  signInstead?: Buffer;
}) {
  const payload = Buffer.from(JSON.stringify(input.statement), 'utf8');
  const payloadType = 'application/vnd.in-toto+json';
  const pae = Buffer.concat([
    Buffer.from(`DSSEv1 ${Buffer.byteLength(payloadType)} ${payloadType} ${payload.length} `, 'utf8'),
    payload,
  ]);
  const signedBytes = input.signInstead ?? pae;
  const sig = signBytes(null, signedBytes, input.privateKey).toString('base64');
  return {
    payload_type: payloadType,
    payload: payload.toString('base64'),
    signatures: [{ sig: `base64:${sig}` }],
  };
}

function slsaStatement(artifactSha256: string) {
  return {
    _type: 'https://in-toto.io/Statement/v1',
    predicateType: 'https://slsa.dev/provenance/v1',
    subject: [{ name: 'signet/skill', digest: { sha256: artifactSha256 } }],
    predicate: { buildType: 'https://signet.dev/build/v1', builder: { id: 'github-actions' } },
  };
}

describe('publication attestations', () => {
  it.each([
    ['require_build_provenance', 'unsigned predicate type'],
    ['require_build_provenance', 'artifact linked after publication'],
    ['require_sbom', 'unsigned predicate type'],
    ['require_sbom', 'artifact linked after publication'],
    ['require_sbom', 'missing subject'],
  ])('rejects %s evidence with %s', async (gate, reason) => {
    const { app, deps, token } = await buildTestApp();
    const { value: policy } = await deps.registryCore.createPolicyPackage({
      policy_version: 'build/v1', author: 'admin',
      shapes: { shapes: [{ id: 'build', target: { entity_type: 'SKILL_VERSION' } }], [gate]: true },
    });
    const skillKey = 'skill:build';
    const publication_urn = `urn:sg:skill-version:${skillKey}@v1`;
    const digest = await publishSkill(app, token, skillKey, policy.policy_version);
    const key_ref = 'kms://build/key';
    const { privateKey } = await registerTrustedEd25519Key(app, token, key_ref);
    const { predicateType: slsa, ...withoutPredicateType } = slsaStatement(digest);
    const predicateType = gate === 'require_sbom' ? 'https://spdx.dev/Document' : slsa;
    let statement: Record<string, unknown> = withoutPredicateType;
    if (reason === 'artifact linked after publication') {
      await deps.graph.upsertEdge({
        from_urn: publication_urn, to_urn: policy.artifact_urn, predicate: 'sg:implementedBy', properties: {},
      });
      statement = { ...slsaStatement(policy.sha256), predicateType };
    } else if (reason === 'missing subject') {
      statement = { ...withoutPredicateType, predicateType, subject: [] };
    }
    const { attestation } = await deps.registryCore.attachAttestation({
      publication_urn, key_ref, signer: 'build-bot', algorithm: 'ed25519', predicate_type: predicateType,
      envelope: buildDsseEnvelope({ statement, privateKey }),
    });
    expect(attestation).toMatchObject({ signature_valid: true, subject_bound: reason !== 'missing subject' });
    const hints = await deps.registryCore.getPublicationGateHints({ publication_urn });
    expect.soft(hints?.would_certify).toBe(false);
    await expect(deps.registryCore.certifySkillVersion({ skill_key: skillKey, version: 1, author: 'certifier' }))
      .rejects.toMatchObject({ code: gate === 'require_sbom' ? 'SKILL_VERSION_SBOM_REQUIRED' : 'SKILL_VERSION_BUILD_PROVENANCE_REQUIRED' });
  });

  it('enforces the publication logical-root namespace before attaching evidence', async () => {
    const { app, deps, token, redToken, blueToken } = await buildTestApp({
      REGISTRY_NAMESPACE_ENFORCEMENT: 'true',
      REGISTRY_NAMESPACES: 'global,team-red,team-blue',
    });
    const skillKey = 'skill:namespace-attested';
    const publicationUrn = `urn:sg:skill-version:${skillKey}@v1`;
    const artifactSha = await publishSkill(app, redToken, skillKey);
    const { privateKey } = await registerTrustedEd25519Key(app, token, 'kms://build/namespace-key');
    const body = JSON.stringify({
      publication_urn: publicationUrn,
      signer: 'build-bot',
      key_ref: 'kms://build/namespace-key',
      algorithm: 'ed25519',
      envelope: buildDsseEnvelope({ statement: slsaStatement(artifactSha), privateKey }),
    });

    const denied = await app.request('/v1/attestations', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        Authorization: `Bearer ${blueToken}`,
        [NAMESPACE_HEADER]: 'team-red',
      },
      body,
    });
    expect(denied.status).toBe(403);
    await expect(denied.json()).resolves.toMatchObject({ error: { code: 'NAMESPACE_FORBIDDEN' } });
    expect(await deps.skillLifecycle.listAttestations({ skill_key: skillKey, version: 1 })).toMatchObject({ attestations: [] });

    // For an existing publication the root decides the namespace; the owner's
    // spoofed header is ignored.
    const allowed = await app.request('/v1/attestations', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        Authorization: `Bearer ${redToken}`,
        [NAMESPACE_HEADER]: 'team-blue',
      },
      body,
    });
    expect(allowed.status).toBe(200);
    expect(await deps.skillLifecycle.listAttestations({ skill_key: skillKey, version: 1 })).toMatchObject({
      attestations: [expect.objectContaining({ subject_bound: true, signature_valid: true })],
    });
  });

  it('verifies, stores, and surfaces a DSSE in-toto attestation', async () => {
    const { app, token } = await buildTestApp();
    const skillKey = 'skill:attested';
    const artifactSha = await publishSkill(app, token, skillKey);
    const { privateKey } = await registerTrustedEd25519Key(app, token, 'kms://build/attestation-key');

    const attach = await app.request('/v1/attestations', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        publication_urn: `urn:sg:skill-version:${skillKey}@v1`,
        signer: 'build-bot',
        key_ref: 'kms://build/attestation-key',
        algorithm: 'ed25519',
        envelope: buildDsseEnvelope({ statement: slsaStatement(artifactSha), privateKey }),
        note: 'slsa provenance',
      }),
    });
    expect(attach.status).toBe(200);
    const attached = (await attach.json()) as {
      attestation: {
        predicate_type: string;
        signature_valid: boolean;
        subject_bound: boolean;
        subject_digests: string[];
      };
    };
    expect(attached.attestation.predicate_type).toBe('https://slsa.dev/provenance/v1');
    expect(attached.attestation.signature_valid).toBe(true);
    expect(attached.attestation.subject_bound).toBe(true);
    expect(attached.attestation.subject_digests).toEqual([artifactSha]);

    const list = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/attestations`);
    expect(list.status).toBe(200);
    await expect(list.json()).resolves.toMatchObject({
      attestations: [
        expect.objectContaining({
          predicate_type: 'https://slsa.dev/provenance/v1',
          signer: 'build-bot',
          key_ref: 'kms://build/attestation-key',
          signature_valid: true,
          subject_bound: true,
        }),
      ],
    });

    const verification = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/verification`);
    expect(verification.status).toBe(200);
    await expect(verification.json()).resolves.toMatchObject({
      all_attestation_signatures_valid: true,
      attestations: [expect.objectContaining({ predicate_type: 'https://slsa.dev/provenance/v1' })],
    });
  });

  it('rejects invalid signatures, unknown keys, subjects that do not match, and unpublished versions', async () => {
    const { app, token } = await buildTestApp();
    const skillKey = 'skill:attestation-guards';
    const artifactSha = await publishSkill(app, token, skillKey);
    const { privateKey } = await registerTrustedEd25519Key(app, token, 'kms://build/guard-key');
    const auth = { 'content-type': 'application/json', Authorization: `Bearer ${token}` };

    const badSignature = await app.request('/v1/attestations', {
      method: 'POST',
      headers: auth,
      body: JSON.stringify({
        publication_urn: `urn:sg:skill-version:${skillKey}@v1`,
        signer: 'build-bot',
        key_ref: 'kms://build/guard-key',
        algorithm: 'ed25519',
        envelope: buildDsseEnvelope({
          statement: slsaStatement(artifactSha),
          privateKey,
          signInstead: Buffer.from('not the payload', 'utf8'),
        }),
      }),
    });
    expect(badSignature.status).toBe(409);
    await expect(badSignature.json()).resolves.toMatchObject({
      error: { code: 'ATTESTATION_SIGNATURE_INVALID' },
    });

    const unknownKey = await app.request('/v1/attestations', {
      method: 'POST',
      headers: auth,
      body: JSON.stringify({
        publication_urn: `urn:sg:skill-version:${skillKey}@v1`,
        signer: 'build-bot',
        key_ref: 'kms://build/missing-key',
        algorithm: 'ed25519',
        envelope: buildDsseEnvelope({ statement: slsaStatement(artifactSha), privateKey }),
      }),
    });
    expect(unknownKey.status).toBe(409);
    await expect(unknownKey.json()).resolves.toMatchObject({
      error: { code: 'ATTESTATION_TRUSTED_KEY_NOT_FOUND' },
    });

    const mismatch = await app.request('/v1/attestations', {
      method: 'POST',
      headers: auth,
      body: JSON.stringify({
        publication_urn: `urn:sg:skill-version:${skillKey}@v1`,
        signer: 'build-bot',
        key_ref: 'kms://build/guard-key',
        algorithm: 'ed25519',
        envelope: buildDsseEnvelope({
          statement: slsaStatement('a'.repeat(64)),
          privateKey,
        }),
      }),
    });
    expect(mismatch.status).toBe(409);
    await expect(mismatch.json()).resolves.toMatchObject({
      error: { code: 'ATTESTATION_SUBJECT_MISMATCH' },
    });

    // A draft-only version is not attestable evidence yet.
    const draftOnly = await app.request('/v1/skills/skill:attestation-draft/drafts', {
      method: 'POST',
      headers: auth,
      body: JSON.stringify({
        author: 'pablo',
        artifact: { content: '# Draft only\n' },
      }),
    });
    expect(draftOnly.status).toBe(200);
    const conflict = await app.request('/v1/attestations', {
      method: 'POST',
      headers: auth,
      body: JSON.stringify({
        publication_urn: 'urn:sg:skill-version:skill:attestation-draft@v1',
        signer: 'build-bot',
        key_ref: 'kms://build/guard-key',
        algorithm: 'ed25519',
        envelope: buildDsseEnvelope({ statement: slsaStatement(artifactSha), privateKey }),
      }),
    });
    expect(conflict.status).toBe(409);
    await expect(conflict.json()).resolves.toMatchObject({ error: { code: 'ATTESTATION_CONFLICT' } });

    const missing = await app.request('/v1/attestations', {
      method: 'POST',
      headers: auth,
      body: JSON.stringify({
        publication_urn: 'urn:sg:skill-version:skill:missing@v1',
        signer: 'build-bot',
        key_ref: 'kms://build/guard-key',
        algorithm: 'ed25519',
        envelope: buildDsseEnvelope({ statement: slsaStatement(artifactSha), privateKey }),
      }),
    });
    expect(missing.status).toBe(404);
    await expect(missing.json()).resolves.toMatchObject({
      error: { code: 'ATTESTATION_PUBLICATION_NOT_FOUND' },
    });
  });
});
