import { describe, expect, it } from 'vitest';
import { generateKeyPairSync, sign as signBytes, type KeyObject } from 'node:crypto';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';

async function buildTestApp() {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Rotation Policy' });
  return { app: buildApp(deps), token };
}

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

type TestApp = ReturnType<typeof buildApp>;

function ed25519() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { pem: publicKey.export({ type: 'spki', format: 'pem' }).toString(), privateKey };
}

async function registerKey(
  app: TestApp,
  token: string,
  keyRef: string,
  extra: Record<string, unknown> = {},
): Promise<{ status: number; body: Record<string, unknown>; privateKey?: KeyObject }> {
  const { pem, privateKey } = ed25519();
  const res = await app.request('/v1/public-keys', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      key_ref: keyRef,
      algorithm: 'ed25519',
      public_key_pem: pem,
      owner: 'security-team',
      ...extra,
    }),
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown>, privateKey };
}

async function createPublishedSkill(app: TestApp, token: string, skillKey: string) {
  const draft = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      author: 'pablo',
      artifact: { content: '# rotation policy test', original_path: `skills/${skillKey}.md` },
    }),
  });
  expect(draft.status).toBe(200);
  for (const action of ['validate', 'publish']) {
    const step = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/${action}`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'pablo' }),
    });
    expect(step.status).toBe(200);
  }
}

async function attachSignature(app: TestApp, token: string, skillKey: string, keyRef: string, privateKey: KeyObject) {
  const envelope = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/publication-envelope`);
  const body = (await envelope.json()) as { canonical_json: string };
  const signature = `base64:${signBytes(null, Buffer.from(body.canonical_json, 'utf8'), privateKey).toString('base64')}`;
  return await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/signatures`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({ signer: 'pablo', key_ref: keyRef, algorithm: 'ed25519', signature }),
  });
}

type SignatureCheck = {
  key_ref: string;
  verification_status: string;
  trusted_public_key_resolved: boolean;
  cryptographic_verification_passed: boolean;
  key_trusted_at_signing?: boolean;
  key_trust_status?: string;
};

async function signatureChecks(app: TestApp, skillKey: string): Promise<SignatureCheck[]> {
  const res = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/verification`);
  expect(res.status).toBe(200);
  return ((await res.json()) as { signature_checks: SignatureCheck[] }).signature_checks;
}

describe('trust-root rotation policy', () => {
  it('rejects a declared algorithm that does not match the key material', async () => {
    const { app, token } = await buildTestApp();
    const { pem } = ed25519();
    const res = await app.request('/v1/public-keys', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ key_ref: 'kms://rot/mismatch', algorithm: 'ml-dsa-65', public_key_pem: pem }),
    });
    expect(res.status).toBe(400);
    await expect(res.json()).resolves.toMatchObject({ error: { code: 'PUBLIC_KEY_ALGORITHM_MISMATCH' } });
  });

  it('rejects invalid and unordered validity windows', async () => {
    const { app, token } = await buildTestApp();
    const bad = await registerKey(app, token, 'kms://rot/bad-window', { valid_from: 'not-a-date' });
    expect(bad.status).toBe(400);
    expect((bad.body as { error: { code: string } }).error.code).toBe('PUBLIC_KEY_WINDOW_INVALID');

    const unordered = await registerKey(app, token, 'kms://rot/unordered', {
      valid_from: '2027-01-02T00:00:00.000Z',
      valid_to: '2027-01-01T00:00:00.000Z',
    });
    expect(unordered.status).toBe(400);
    expect((unordered.body as { error: { code: string } }).error.code).toBe('PUBLIC_KEY_WINDOW_INVALID');
  });

  it('rejects self-supersession, superseding a revoked key, and same-PEM rotation', async () => {
    const { app, token } = await buildTestApp();
    const self = await registerKey(app, token, 'kms://rot/self', { supersedes_key_ref: 'kms://rot/self' });
    expect(self.status).toBe(409);
    expect((self.body as { error: { code: string } }).error.code).toBe('PUBLIC_KEY_ROTATION_INVALID');

    const first = await registerKey(app, token, 'kms://rot/v1');
    expect(first.status).toBe(201);
    const revoke = await app.request(`/v1/public-keys/${encodeURIComponent('kms://rot/v1')}/revoke`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'security', reason: 'compromised' }),
    });
    expect(revoke.status).toBe(200);
    const afterRevoke = await registerKey(app, token, 'kms://rot/v2-after-revoke', {
      supersedes_key_ref: 'kms://rot/v1',
    });
    expect(afterRevoke.status).toBe(409);
    expect((afterRevoke.body as { error: { code: string } }).error.code).toBe('PUBLIC_KEY_ROTATION_INVALID');

    // Same-PEM "rotation": register v3, then try to supersede it with its own
    // PEM under a new key_ref. The CAS is content-addressed, so the duplicate
    // PEM surfaces as a create conflict (the key material already exists) —
    // either refusal shape blocks the trust-weight multiplication.
    const v3 = ed25519();
    const created = await app.request('/v1/public-keys', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ key_ref: 'kms://rot/v3', algorithm: 'ed25519', public_key_pem: v3.pem }),
    });
    expect(created.status).toBe(201);
    const samePem = await app.request('/v1/public-keys', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        key_ref: 'kms://rot/v4-same-pem',
        algorithm: 'ed25519',
        public_key_pem: v3.pem,
        supersedes_key_ref: 'kms://rot/v3',
      }),
    });
    expect(samePem.status).toBe(409);
    const samePemBody = (await samePem.json()) as { error: { code: string } };
    expect(['PUBLIC_KEY_ROTATION_INVALID', 'PUBLIC_KEY_CREATE_CONFLICT']).toContain(samePemBody.error.code);
    // v3 must NOT have been superseded by the rejected rotation.
    const v3After = await app.request(`/v1/public-keys/${encodeURIComponent('kms://rot/v3')}`);
    const v3Body = (await v3After.json()) as { public_key: { properties: { trust_status: string } } };
    expect(v3Body.public_key.properties.trust_status).toBe('trusted');
  });

  it('rotation records evidence, closes the old window, and keeps historical signatures verifying', async () => {
    const { app, token } = await buildTestApp();
    const v1 = await registerKey(app, token, 'kms://rot/live-v1');
    expect(v1.status).toBe(201);
    await createPublishedSkill(app, token, 'skill:rot-history');
    const signed = await attachSignature(app, token, 'skill:rot-history', 'kms://rot/live-v1', v1.privateKey!);
    expect(signed.status).toBe(200);

    const before = await signatureChecks(app, 'skill:rot-history');
    expect(before[0]).toMatchObject({
      verification_status: 'verified',
      key_trusted_at_signing: true,
      key_trust_status: 'trusted',
    });

    // Rotate: v2 supersedes v1.
    const v2 = await registerKey(app, token, 'kms://rot/live-v2', { supersedes_key_ref: 'kms://rot/live-v1' });
    expect(v2.status).toBe(201);

    const oldKey = await app.request(`/v1/public-keys/${encodeURIComponent('kms://rot/live-v1')}`);
    const oldBody = (await oldKey.json()) as { public_key: { properties: Record<string, unknown> } };
    expect(oldBody.public_key.properties).toMatchObject({
      trust_status: 'superseded',
      superseded_by_key_ref: 'kms://rot/live-v2',
    });
    expect(typeof oldBody.public_key.properties['valid_to']).toBe('string');

    // The signature attached while v1 was trusted STILL verifies (historical
    // resolution), but the posture flags it as no longer currently trusted.
    const after = await signatureChecks(app, 'skill:rot-history');
    expect(after[0]).toMatchObject({
      verification_status: 'verified',
      cryptographic_verification_passed: true,
      trusted_public_key_resolved: true,
      key_trusted_at_signing: false,
      key_trust_status: 'superseded',
    });

    // New signatures with the superseded key are refused (attach-time gate).
    await createPublishedSkill(app, token, 'skill:rot-new');
    const refused = await attachSignature(app, token, 'skill:rot-new', 'kms://rot/live-v1', v1.privateKey!);
    expect(refused.status).toBe(409);

    // Rotation evidence artifact exists and is linked.
    const posture = await app.request('/v1/public-keys/trust-root-posture');
    expect(posture.status).toBe(200);
    const postureBody = (await posture.json()) as {
      keys: Array<{ key_ref: string; trust_status: string; rotation_evidence: Array<{ artifact_urn: string }> }>;
    };
    const v2Entry = postureBody.keys.find((k) => k.key_ref === 'kms://rot/live-v2');
    expect(v2Entry?.rotation_evidence.length).toBe(1);
    const evidenceUrn = v2Entry!.rotation_evidence[0]!.artifact_urn;
    const sha = evidenceUrn.split(':').pop()!;
    const evidence = await app.request(`/v1/artifacts/${sha}`);
    expect(evidence.status).toBe(200);
    await expect(evidence.json()).resolves.toMatchObject({
      key_ref: 'kms://rot/live-v2',
      supersedes_key_ref: 'kms://rot/live-v1',
    });
  });

  it('revocation stops historical verification everywhere (compromise signal)', async () => {
    const { app, token } = await buildTestApp();
    const key = await registerKey(app, token, 'kms://rot/compromised');
    expect(key.status).toBe(201);
    await createPublishedSkill(app, token, 'skill:rot-revoked');
    expect((await attachSignature(app, token, 'skill:rot-revoked', 'kms://rot/compromised', key.privateKey!)).status).toBe(200);

    const revoke = await app.request(`/v1/public-keys/${encodeURIComponent('kms://rot/compromised')}/revoke`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'security', reason: 'key compromise' }),
    });
    expect(revoke.status).toBe(200);

    const checks = await signatureChecks(app, 'skill:rot-revoked');
    expect(checks[0]).toMatchObject({
      verification_status: 'missing_trusted_key',
      trusted_public_key_resolved: false,
      cryptographic_verification_passed: false,
    });
  });

  it('posture reports expiring, expired, and revoked keys with attention reasons', async () => {
    const { app, token } = await buildTestApp();
    const soon = new Date(Date.now() + 5 * 86_400_000).toISOString();
    const past = new Date(Date.now() - 5 * 86_400_000).toISOString();
    expect((await registerKey(app, token, 'kms://rot/expiring', { valid_to: soon })).status).toBe(201);
    expect((await registerKey(app, token, 'kms://rot/expired', { valid_to: past })).status).toBe(201);
    expect((await registerKey(app, token, 'kms://rot/unbounded')).status).toBe(201);
    const revoked = await registerKey(app, token, 'kms://rot/revoked-entry');
    expect(revoked.status).toBe(201);
    await app.request(`/v1/public-keys/${encodeURIComponent('kms://rot/revoked-entry')}/revoke`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'security' }),
    });

    const res = await app.request('/v1/public-keys/trust-root-posture?expiring_within_days=30');
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      expiring_within_days: number;
      keys: Array<{ key_ref: string; days_until_expiry: number | null }>;
      attention: Array<{ key_ref: string; reason: string }>;
    };
    expect(body.expiring_within_days).toBe(30);
    const byRef = new Map(body.keys.map((k) => [k.key_ref, k]));
    expect(byRef.get('kms://rot/expiring')!.days_until_expiry).toBeLessThanOrEqual(5);
    expect(byRef.get('kms://rot/expired')!.days_until_expiry).toBeLessThan(0);
    expect(byRef.get('kms://rot/unbounded')!.days_until_expiry).toBeNull();
    const reasons = new Map(body.attention.map((a) => [a.key_ref, a.reason]));
    expect(reasons.get('kms://rot/expiring')).toBe('expiring_soon');
    expect(reasons.get('kms://rot/expired')).toBe('expired');
    expect(reasons.get('kms://rot/revoked-entry')).toBe('revoked');
    expect(reasons.has('kms://rot/unbounded')).toBe(false);
  });

  it('a signature attached inside the window still verifies after expiry, but new ones are refused', async () => {
    const { app, token } = await buildTestApp();
    // Window that closes in 2s: attach inside it, then wait for expiry.
    const validTo = new Date(Date.now() + 2_000).toISOString();
    const key = await registerKey(app, token, 'kms://rot/short-window', { valid_to: validTo });
    expect(key.status).toBe(201);
    await createPublishedSkill(app, token, 'skill:rot-window');
    expect((await attachSignature(app, token, 'skill:rot-window', 'kms://rot/short-window', key.privateKey!)).status).toBe(200);

    await new Promise((resolve) => setTimeout(resolve, 2_200));

    const checks = await signatureChecks(app, 'skill:rot-window');
    expect(checks[0]).toMatchObject({
      verification_status: 'verified',
      key_trusted_at_signing: false,
      key_trust_status: 'trusted',
    });

    await createPublishedSkill(app, token, 'skill:rot-window-new');
    const refused = await attachSignature(app, token, 'skill:rot-window-new', 'kms://rot/short-window', key.privateKey!);
    expect(refused.status).toBe(409);
  });
});