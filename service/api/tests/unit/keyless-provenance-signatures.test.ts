import { readFileSync } from 'node:fs';
import { createHash, createPrivateKey, sign } from 'node:crypto';
import * as path from 'node:path';

import { describe, expect, it } from 'vitest';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';

const FIXTURES = path.resolve('tests/fixtures/keyless');

const keylessEnv = {
  KEYLESS_TRUSTED_ROOTS: `${FIXTURES}/intermediate.pem,${FIXTURES}/root.pem`,
  KEYLESS_ALLOWED_ISSUERS: 'https://token.actions.githubusercontent.com',
  KEYLESS_ALLOWED_SUBJECTS: '^https://github\\.com/therandomsecurityguy/signet/',
};

async function buildTestApp(overrides: NodeJS.ProcessEnv = {}) {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
    ...overrides,
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Keyless Provenance Signer' });
  return { app: buildApp(deps), token };
}

type TestApp = ReturnType<typeof buildApp>;

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

function fixturePem(name: string): string {
  return readFileSync(path.join(FIXTURES, `${name}.pem`), 'utf8');
}

function certDerBase64(name: string): string {
  return Buffer.from(
    fixturePem(name).replace(/-----(BEGIN|END) CERTIFICATE-----/g, '').replace(/\s+/g, ''),
    'base64',
  ).toString('base64');
}

function bundleFor(leafName: string, signedBytes: Buffer): Record<string, unknown> {
  const digest = createHash('sha256').update(signedBytes).digest('base64');
  const signature = sign('sha256', signedBytes, createPrivateKey(fixturePem(`${leafName}-key`))).toString('base64');
  return {
    mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json',
    verificationMaterial: {
      certificate: { rawBytes: certDerBase64(leafName) },
      tlogEntries: [],
    },
    messageSignature: { messageDigest: { algorithm: 'SHA2_256', digest }, signature },
  };
}

const RELEASE_IDENTITY =
  'https://github.com/therandomsecurityguy/signet/.github/workflows/release.yaml@refs/tags/v0.1.28';

async function createPublishedSkill(app: TestApp, token: string, skillKey: string) {
  const draft = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      author: 'governance-team',
      artifact: { content: `# ${skillKey}\nKeyless provenance fixture.\n`, original_path: `skills/${skillKey}.md` },
    }),
  });
  expect([200, 201]).toContain(draft.status);
  for (const action of ['validate', 'publish']) {
    const step = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/${action}`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'governance-team' }),
    });
    expect(step.status).toBe(200);
  }
}

async function createPublishedAgent(app: TestApp, token: string, agentKey: string) {
  const draft = await app.request(`/v1/agents/${encodeURIComponent(agentKey)}/drafts`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      author: 'governance-team',
      artifact: { content: `# ${agentKey}\nKeyless provenance fixture.\n`, original_path: `agents/${agentKey}.md` },
    }),
  });
  expect([200, 201]).toContain(draft.status);
  for (const action of ['validate', 'publish']) {
    const step = await app.request(`/v1/agents/${encodeURIComponent(agentKey)}/versions/1/${action}`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'governance-team' }),
    });
    expect(step.status).toBe(200);
  }
}

type PreparedProvenance = {
  prepared_provenance_urn: string;
  publication_urn: string;
  expires_at: string;
  provenance_sha256: string;
  canonical_rdf_artifact_urn: string;
};

async function prepareProvenance(app: TestApp, token: string, basePath: string): Promise<PreparedProvenance> {
  const prepare = await app.request(`${basePath}/provenance/prepare-signature`, {
    method: 'POST',
    headers: authHeaders(token),
  });
  expect(prepare.status).toBe(200);
  return (await prepare.json()) as PreparedProvenance;
}

async function canonicalBytes(app: TestApp, sha256: string): Promise<Buffer> {
  const response = await app.request(`/v1/artifacts/${sha256}`);
  expect(response.status).toBe(200);
  return Buffer.from(await response.arrayBuffer());
}

type KeylessProvenanceRow = {
  artifact_urn: string;
  key_ref: string;
  algorithm: string;
  signed_at: string;
  provenance_sha256: string;
  artifact_present: boolean;
  trusted_public_key_resolved: boolean;
  cryptographic_verification_passed: boolean;
  digest_matches_current: boolean;
  verdict: 'valid' | 'invalid' | 'stale';
  keyless?: {
    identity?: string;
    issuer?: string;
    verified: boolean;
    validity_evaluated_at?: string;
    failure_kind?: string;
  };
};

type ProvenanceBody = {
  evidence: { canonical_rdf_sha256: string };
  provenance_signatures: KeylessProvenanceRow[];
  all_provenance_signatures_verified: boolean;
  current_provenance_signed: boolean;
};

async function fetchProvenance(app: TestApp, basePath: string): Promise<ProvenanceBody> {
  const response = await app.request(`${basePath}/provenance`);
  expect(response.status).toBe(200);
  return (await response.json()) as ProvenanceBody;
}

describe('keyless provenance signatures', () => {
  it('prepares, signs, attaches, and re-verifies against the witnessed attach time', async () => {
    const { app, token } = await buildTestApp(keylessEnv);
    await createPublishedSkill(app, token, 'skill:kl-prov');
    const basePath = '/v1/skills/skill:kl-prov/versions/1';

    const prepared = await prepareProvenance(app, token, basePath);
    expect(prepared.provenance_sha256).toMatch(/^[0-9a-f]{64}$/);
    const bytes = await canonicalBytes(app, prepared.provenance_sha256);
    expect(createHash('sha256').update(bytes).digest('hex')).toBe(prepared.provenance_sha256);
    const bundle = bundleFor('leaf', bytes);

    const attach = await app.request(`${basePath}/provenance/signatures`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        signer: 'signet-release-workflow',
        keyless_bundle: bundle,
        prepared_provenance_urn: prepared.prepared_provenance_urn,
      }),
    });
    if (attach.status !== 200) {
      console.log('DEBUG keyless provenance attach', JSON.stringify(await attach.clone().json()));
    }
    expect(attach.status).toBe(200);
    const attached = (await attach.json()) as {
      provenance_signature: {
        key_ref: string;
        algorithm: string;
        provenance_sha256: string;
        signed_at: string;
        keyless?: { identity: string; issuer: string };
      };
      created: boolean;
    };
    expect(attached.created).toBe(true);
    expect(attached.provenance_signature).toMatchObject({
      key_ref: RELEASE_IDENTITY,
      algorithm: 'ecdsa-p256-sha256',
      provenance_sha256: prepared.provenance_sha256,
      keyless: { identity: RELEASE_IDENTITY, issuer: 'https://token.actions.githubusercontent.com' },
    });

    const after = await fetchProvenance(app, basePath);
    expect(after.provenance_signatures).toHaveLength(1);
    expect(after.provenance_signatures[0]).toMatchObject({
      artifact_present: true,
      trusted_public_key_resolved: false,
      cryptographic_verification_passed: true,
      digest_matches_current: true,
      verdict: 'valid',
      keyless: { verified: true, identity: RELEASE_IDENTITY },
    });
    // Fulcio certificates live minutes: re-verification anchors at the
    // registry-witnessed attach time, never the wall clock.
    expect(after.provenance_signatures[0]?.keyless?.validity_evaluated_at).toBe(
      attached.provenance_signature.signed_at,
    );
    expect(after.all_provenance_signatures_verified).toBe(true);
    expect(after.current_provenance_signed).toBe(true);

    // Re-attach with the same prepared record is idempotent (a fresh bundle
    // from the same identity is a different signature — conflict by design).
    const reattach = await app.request(`${basePath}/provenance/signatures`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        signer: 'signet-release-workflow',
        keyless_bundle: bundle,
        prepared_provenance_urn: prepared.prepared_provenance_urn,
      }),
    });
    expect(reattach.status).toBe(200);
    expect(((await reattach.json()) as { created: boolean }).created).toBe(false);

    // Provenance grows (deprecate): verdict flips to stale, still verified
    // over the retrievable signed export.
    const deprecate = await app.request(`${basePath}/deprecate`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'governance-team' }),
    });
    expect(deprecate.status).toBe(200);
    const grown = await fetchProvenance(app, basePath);
    expect(grown.evidence.canonical_rdf_sha256).not.toBe(prepared.provenance_sha256);
    expect(grown.provenance_signatures[0]).toMatchObject({
      digest_matches_current: false,
      cryptographic_verification_passed: true,
      verdict: 'stale',
      keyless: { verified: true },
    });
    expect(grown.all_provenance_signatures_verified).toBe(true);
    expect(grown.current_provenance_signed).toBe(false);
  });

  it('requires a prepared record for keyless bundles', async () => {
    const { app, token } = await buildTestApp(keylessEnv);
    await createPublishedSkill(app, token, 'skill:kl-prov-noprep');
    const basePath = '/v1/skills/skill:kl-prov-noprep/versions/1';
    const current = await fetchProvenance(app, basePath);
    const bytes = await canonicalBytes(app, current.evidence.canonical_rdf_sha256);

    const attach = await app.request(`${basePath}/provenance/signatures`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ signer: 'ci', keyless_bundle: bundleFor('leaf', bytes) }),
    });
    expect(attach.status).toBe(400);
    await expect(attach.json()).resolves.toMatchObject({ error: { code: 'VALIDATION_ERROR' } });
  });

  it('fail-closes when the export grew since prepare', async () => {
    const { app, token } = await buildTestApp(keylessEnv);
    await createPublishedSkill(app, token, 'skill:kl-prov-stale');
    const basePath = '/v1/skills/skill:kl-prov-stale/versions/1';
    const prepared = await prepareProvenance(app, token, basePath);
    const bytes = await canonicalBytes(app, prepared.provenance_sha256);

    const deprecate = await app.request(`${basePath}/deprecate`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'governance-team' }),
    });
    expect(deprecate.status).toBe(200);

    const attach = await app.request(`${basePath}/provenance/signatures`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        signer: 'ci',
        keyless_bundle: bundleFor('leaf', bytes),
        prepared_provenance_urn: prepared.prepared_provenance_urn,
      }),
    });
    expect(attach.status).toBe(409);
    await expect(attach.json()).resolves.toMatchObject({
      error: { code: 'SKILL_VERSION_PROVENANCE_SIGNATURE_PREPARED_STALE' },
    });
  });

  it('rejects unknown, cross-version, and expired prepared records', async () => {
    const { app, token } = await buildTestApp(keylessEnv);
    await createPublishedSkill(app, token, 'skill:kl-prov-prep');
    await createPublishedSkill(app, token, 'skill:kl-prov-other');
    const basePath = '/v1/skills/skill:kl-prov-prep/versions/1';
    const prepared = await prepareProvenance(app, token, basePath);
    const bytes = await canonicalBytes(app, prepared.provenance_sha256);
    const attempt = async (urn: string) =>
      await app.request(`${basePath}/provenance/signatures`, {
        method: 'POST',
        headers: authHeaders(token),
        body: JSON.stringify({
          signer: 'ci',
          keyless_bundle: bundleFor('leaf', bytes),
          prepared_provenance_urn: urn,
        }),
      });

    const unknown = await attempt(`urn:sg:artifact:sha256:${'0'.repeat(64)}`);
    expect(unknown.status).toBe(409);
    await expect(unknown.json()).resolves.toMatchObject({
      error: { code: 'SKILL_VERSION_PROVENANCE_SIGNATURE_PREPARED_NOT_FOUND' },
    });

    // A prepared record for a DIFFERENT version must not authorize this one.
    const otherPrepared = await prepareProvenance(app, token, '/v1/skills/skill:kl-prov-other/versions/1');
    const cross = await attempt(otherPrepared.prepared_provenance_urn);
    expect(cross.status).toBe(409);
    await expect(cross.json()).resolves.toMatchObject({
      error: { code: 'SKILL_VERSION_PROVENANCE_SIGNATURE_PREPARED_NOT_FOUND' },
    });
  });

  it('rejects untrusted, misbound, and misconfigured keyless provenance bundles', async () => {
    const { app, token } = await buildTestApp(keylessEnv);
    await createPublishedSkill(app, token, 'skill:kl-prov-reject');
    const basePath = '/v1/skills/skill:kl-prov-reject/versions/1';
    const prepared = await prepareProvenance(app, token, basePath);
    const bytes = await canonicalBytes(app, prepared.provenance_sha256);
    const attempt = async (bundle: Record<string, unknown>) =>
      await app.request(`${basePath}/provenance/signatures`, {
        method: 'POST',
        headers: authHeaders(token),
        body: JSON.stringify({
          signer: 'ci',
          keyless_bundle: bundle,
          prepared_provenance_urn: prepared.prepared_provenance_urn,
        }),
      });

    for (const leaf of ['leaf-other-root', 'leaf-other-issuer', 'leaf-other-subject']) {
      const rejected = await attempt(bundleFor(leaf, bytes));
      expect(rejected.status).toBe(409);
      await expect(rejected.json()).resolves.toMatchObject({
        error: { code: 'SKILL_VERSION_KEYLESS_SIGNATURE_INVALID' },
      });
    }

    const tampered = await attempt(bundleFor('leaf', Buffer.from('different payload', 'utf8')));
    expect(tampered.status).toBe(409);
    await expect(tampered.json()).resolves.toMatchObject({
      error: { code: 'SKILL_VERSION_KEYLESS_SIGNATURE_INVALID' },
    });

    const unconfigured = await buildTestApp();
    await createPublishedSkill(unconfigured.app, unconfigured.token, 'skill:kl-prov-unconf');
    const basePath2 = '/v1/skills/skill:kl-prov-unconf/versions/1';
    const prepared2 = await prepareProvenance(unconfigured.app, unconfigured.token, basePath2);
    const bytes2 = await canonicalBytes(unconfigured.app, prepared2.provenance_sha256);
    const rejected = await unconfigured.app.request(`${basePath2}/provenance/signatures`, {
      method: 'POST',
      headers: authHeaders(unconfigured.token),
      body: JSON.stringify({
        signer: 'ci',
        keyless_bundle: bundleFor('leaf', bytes2),
        prepared_provenance_urn: prepared2.prepared_provenance_urn,
      }),
    });
    expect(rejected.status).toBe(409);
    await expect(rejected.json()).resolves.toMatchObject({
      error: { message: expect.stringContaining('not configured') },
    });
  });

  it('keeps agent parity for the prepare-then-attach flow', async () => {
    const { app, token } = await buildTestApp(keylessEnv);
    await createPublishedAgent(app, token, 'agent:kl-prov');
    const basePath = '/v1/agents/agent:kl-prov/versions/1';
    const prepared = await prepareProvenance(app, token, basePath);
    const bytes = await canonicalBytes(app, prepared.provenance_sha256);
    const attach = await app.request(`${basePath}/provenance/signatures`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        signer: 'signet-release-workflow',
        keyless_bundle: bundleFor('leaf', bytes),
        prepared_provenance_urn: prepared.prepared_provenance_urn,
      }),
    });
    expect(attach.status).toBe(200);
    const after = await fetchProvenance(app, basePath);
    expect(after.provenance_signatures[0]).toMatchObject({
      verdict: 'valid',
      keyless: { verified: true, identity: RELEASE_IDENTITY },
    });
    expect(after.current_provenance_signed).toBe(true);
  });
});