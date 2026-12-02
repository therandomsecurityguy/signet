import { createSign, generateKeyPairSync, type webcrypto } from 'node:crypto';
import { describe, expect, it } from 'vitest';

import { AccessJwtVerifier } from '../../src/infrastructure/auth/access-jwt-verifier.js';

const TEAM = 'randomsecurity.cloudflareaccess.com';
const AUD = 'test-aud';

const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = {
  ...publicKey.export({ format: 'jwk' }),
  kid: 'test-kid',
  alg: 'RS256',
  use: 'sig',
} as webcrypto.JsonWebKey;

const b64url = (input: Buffer | string): string => Buffer.from(input).toString('base64url');

function makeToken(
  payload: Record<string, unknown>,
  opts: { kid?: string; alg?: string; tamper?: boolean; key?: typeof privateKey } = {},
): string {
  const header = b64url(JSON.stringify({ alg: opts.alg ?? 'RS256', kid: opts.kid ?? 'test-kid', typ: 'JWT' }));
  const body = b64url(JSON.stringify(payload));
  const data = `${header}.${body}`;
  const signature = opts.tamper
    ? b64url('definitely-not-the-signature')
    : b64url(createSign('RSA-SHA256').update(data).sign(opts.key ?? privateKey));
  return `${data}.${signature}`;
}

const now = (): number => Math.floor(Date.now() / 1000);
const baseClaims = (): Record<string, unknown> => ({
  sub: 'user-1',
  email: 'derek.chamorro@gmail.com',
  aud: AUD,
  iss: `https://${TEAM}`,
  exp: now() + 600,
  nbf: now() - 10,
  iat: now(),
  type: 'app',
});

const verifier = (opts: { keys?: unknown[]; status?: number } = {}): AccessJwtVerifier =>
  new AccessJwtVerifier({
    team_domain: TEAM,
    aud: AUD,
    fetch_fn: (async () =>
      new Response(JSON.stringify({ keys: opts.keys ?? [jwk] }), { status: opts.status ?? 200 })) as typeof fetch,
  });

describe('AccessJwtVerifier', () => {
  it('accepts a valid assertion and returns its claims', async () => {
    const result = await verifier().verify(makeToken(baseClaims()));
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.claims.email).toBe('derek.chamorro@gmail.com');
      expect(result.claims.aud).toBe(AUD);
    }
  });

  it('rejects a wrong audience, issuer, or expiry window', async () => {
    await expect(verifier().verify(makeToken({ ...baseClaims(), aud: 'other' }))).resolves.toEqual({ ok: false, reason: 'aud_mismatch' });
    await expect(verifier().verify(makeToken({ ...baseClaims(), iss: 'https://evil.example.com' }))).resolves.toEqual({ ok: false, reason: 'issuer_mismatch' });
    await expect(verifier().verify(makeToken({ ...baseClaims(), exp: now() - 3600 }))).resolves.toEqual({ ok: false, reason: 'expired' });
    await expect(verifier().verify(makeToken({ ...baseClaims(), nbf: now() + 3600 }))).resolves.toEqual({ ok: false, reason: 'not_yet_valid' });
  });

  it('rejects tampered signatures, wrong algorithms, and unknown kids', async () => {
    await expect(verifier().verify(makeToken(baseClaims(), { tamper: true }))).resolves.toEqual({ ok: false, reason: 'signature' });
    await expect(verifier().verify(makeToken(baseClaims(), { alg: 'HS256' }))).resolves.toEqual({ ok: false, reason: 'unsupported_alg' });
    await expect(verifier().verify(makeToken(baseClaims(), { kid: 'rotated-kid' }))).resolves.toEqual({ ok: false, reason: 'unknown_kid' });
    await expect(verifier().verify('not-a-jwt')).resolves.toEqual({ ok: false, reason: 'malformed' });
  });

  it('fails closed when the JWKS cannot be fetched', async () => {
    const failing = new AccessJwtVerifier({
      team_domain: TEAM,
      aud: AUD,
      fetch_fn: (async () => new Response('nope', { status: 502 })) as typeof fetch,
    });
    await expect(failing.verify(makeToken(baseClaims()))).resolves.toEqual({ ok: false, reason: 'jwks_fetch_failed' });
  });

  it('requires a subject', async () => {
    const claims = { ...baseClaims() };
    delete claims.sub;
    await expect(verifier().verify(makeToken(claims))).resolves.toEqual({ ok: false, reason: 'missing_subject' });
  });
});
