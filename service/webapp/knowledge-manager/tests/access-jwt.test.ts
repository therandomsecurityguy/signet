import { createSign, generateKeyPairSync, type webcrypto } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';

import { AccessJwtVerifier } from '../src/server/auth/access-jwt-verifier.js';

const TEAM = 'team.cloudflareaccess.com';
const AUD = 'webapp-aud';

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
  email: 'operator@example.com',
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

describe('AccessJwtVerifier (webapp)', () => {
  it('accepts a valid assertion and returns its claims', async () => {
    const result = await verifier().verify(makeToken(baseClaims()));
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.claims.email).toBe('operator@example.com');
      expect(result.claims.aud).toBe(AUD);
    }
  });

  it('rejects a wrong audience, issuer, or expiry window', async () => {
    await expect(verifier().verify(makeToken({ ...baseClaims(), aud: 'other' }))).resolves.toEqual({
      ok: false,
      reason: 'aud_mismatch',
    });
    await expect(verifier().verify(makeToken({ ...baseClaims(), iss: 'https://evil.example.com' }))).resolves.toEqual({
      ok: false,
      reason: 'issuer_mismatch',
    });
    await expect(verifier().verify(makeToken({ ...baseClaims(), exp: now() - 3600 }))).resolves.toEqual({
      ok: false,
      reason: 'expired',
    });
    await expect(verifier().verify(makeToken({ ...baseClaims(), nbf: now() + 3600 }))).resolves.toEqual({
      ok: false,
      reason: 'not_yet_valid',
    });
  });

  it('rejects tampered signatures, wrong algorithms, and unknown kids', async () => {
    await expect(verifier().verify(makeToken(baseClaims(), { tamper: true }))).resolves.toEqual({
      ok: false,
      reason: 'signature',
    });
    await expect(verifier().verify(makeToken(baseClaims(), { alg: 'HS256' }))).resolves.toEqual({
      ok: false,
      reason: 'unsupported_alg',
    });
    await expect(verifier().verify(makeToken(baseClaims(), { kid: 'rotated-kid' }))).resolves.toEqual({
      ok: false,
      reason: 'unknown_kid',
    });
    await expect(verifier().verify('not-a-jwt')).resolves.toEqual({ ok: false, reason: 'malformed' });
  });

  it('fails closed when the JWKS cannot be fetched', async () => {
    const failing = new AccessJwtVerifier({
      team_domain: TEAM,
      aud: AUD,
      fetch_fn: (async () => new Response('nope', { status: 502 })) as typeof fetch,
    });
    const result = await failing.verify(makeToken(baseClaims()));
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toMatch(/^jwks_fetch_failed:HTTP 502/);
  });

  it('invokes the global fetch with a proper receiver (workerd Illegal invocation guard)', async () => {
    const seen: string[] = [];
    const strictFetch = function (this: unknown, url: string) {
      // workerd rejects a detached native fetch; the old stored-detached
      // call arrived here with `this` bound to the verifier instance.
      if (this !== undefined && this !== globalThis) throw new TypeError('Illegal invocation');
      seen.push(url);
      return Promise.resolve(new Response(JSON.stringify({ keys: [jwk] }), { status: 200 }));
    };
    vi.stubGlobal('fetch', strictFetch as unknown as typeof fetch);
    try {
      const plain = new AccessJwtVerifier({ team_domain: TEAM, aud: AUD });
      const result = await plain.verify(makeToken(baseClaims()));
      expect(result.ok).toBe(true);
      expect(seen[0]).toContain('/cdn-cgi/access/certs');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('requires a subject', async () => {
    const claims = { ...baseClaims() };
    delete claims.sub;
    await expect(verifier().verify(makeToken(claims))).resolves.toEqual({ ok: false, reason: 'missing_subject' });
  });
});
