// Cloudflare Access JWT verification (origin-side human identity).
//
// Mirrors service/api's verifier — requests that reach the webapp through
// Cloudflare Access carry the signed user assertion in the
// `Cf-Access-Jwt-Assertion` header. Verifying it here (against the team's
// JWKS, audience, issuer, and validity window) lets the webapp accept the
// edge-authenticated human (Google via Access) as the operator identity — no
// Okta, no second login. Keys are cached and re-fetched on an unknown kid;
// everything is WebCrypto so the same code runs in workerd and in Node 22
// (tests).
export type AccessJwtClaims = {
  sub: string;
  aud: string | string[];
  iss: string;
  email?: string;
  exp?: number;
  nbf?: number;
  iat?: number;
  groups?: unknown;
  [key: string]: unknown;
};

export type AccessJwtVerifyResult =
  | { ok: true; claims: AccessJwtClaims }
  | { ok: false; reason: string };

export type AccessJwtVerifierOptions = {
  /** Team domain, e.g. `randomsecurity.cloudflareaccess.com`. */
  team_domain: string;
  /** The Access application's audience tag (AUD). */
  aud: string;
  /** Test seam. */
  fetch_fn?: typeof fetch;
  /** Test seam: current time in seconds. */
  now?: () => number;
  /** JWKS cache TTL (default 5 minutes). */
  jwks_ttl_ms?: number;
  /** Clock-skew leeway in seconds (default 60). */
  leeway_seconds?: number;
};

import type { webcrypto } from 'node:crypto';

type JwkKey = webcrypto.JsonWebKey & { kid?: string };

const RS256 = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' } as const;

// Copy into an explicitly ArrayBuffer-backed view: Buffer/TextEncoder views
// are ArrayBufferLike-typed, which strict lib defs reject where BufferSource
// (ArrayBuffer-backed) is required.
function toBytes(source: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(source.byteLength);
  out.set(source);
  return out;
}

function decodeSegment(segment: string): { ok: true; value: unknown } | { ok: false } {
  try {
    return { ok: true, value: JSON.parse(Buffer.from(segment, 'base64url').toString('utf8')) };
  } catch {
    return { ok: false };
  }
}

export class AccessJwtVerifier {
  private readonly fetchFn: typeof fetch;
  private readonly now: () => number;
  private readonly jwksTtlMs: number;
  private readonly leeway: number;
  private keys = new Map<string, CryptoKey>();
  private keysFetchedAt = 0;

  constructor(private readonly options: AccessJwtVerifierOptions) {
    // Wrap the global fetch instead of storing it detached: workerd (unlike
    // Node) rejects a detached native fetch with "Illegal invocation".
    this.fetchFn = options.fetch_fn ?? ((input, init) => fetch(input, init));
    this.now = options.now ?? (() => Math.floor(Date.now() / 1000));
    this.jwksTtlMs = options.jwks_ttl_ms ?? 5 * 60_000;
    this.leeway = options.leeway_seconds ?? 60;
  }

  async verify(token: string): Promise<AccessJwtVerifyResult> {
    const parts = token.split('.');
    if (parts.length !== 3) return { ok: false, reason: 'malformed' };
    const [headerPart, payloadPart, signaturePart] = parts as [string, string, string];

    const header = decodeSegment(headerPart);
    if (!header.ok || typeof header.value !== 'object' || header.value === null) {
      return { ok: false, reason: 'malformed' };
    }
    const { alg, kid } = header.value as { alg?: unknown; kid?: unknown };
    if (alg !== 'RS256') return { ok: false, reason: 'unsupported_alg' };
    if (typeof kid !== 'string' || kid.length === 0) return { ok: false, reason: 'missing_kid' };

    let key = this.keys.get(kid);
    if (!key) {
      // Unknown kid: refresh once (rate-limited) — handles key rotation.
      const stale = this.now() * 1000 - this.keysFetchedAt > 30_000;
      if (stale) {
        try {
          await this.fetchKeys();
        } catch (error) {
          // Diagnostic detail rides in the reason (audit-visible); the gate
          // itself stays fail-closed either way.
          return {
            ok: false,
            reason: `jwks_fetch_failed:${error instanceof Error ? error.message : String(error)}`,
          };
        }
        key = this.keys.get(kid);
      }
      if (!key) return { ok: false, reason: 'unknown_kid' };
    }

    let signature: Uint8Array<ArrayBuffer>;
    try {
      signature = toBytes(Buffer.from(signaturePart, 'base64url'));
    } catch {
      return { ok: false, reason: 'malformed' };
    }
    const signed = toBytes(new TextEncoder().encode(`${headerPart}.${payloadPart}`));
    const valid = await crypto.subtle.verify(RS256, key, signature, signed);
    if (!valid) return { ok: false, reason: 'signature' };

    const payload = decodeSegment(payloadPart);
    if (!payload.ok || typeof payload.value !== 'object' || payload.value === null) {
      return { ok: false, reason: 'malformed' };
    }
    const claims = payload.value as AccessJwtClaims;

    const expectedIssuer = `https://${this.options.team_domain}`;
    if (claims.iss !== expectedIssuer) return { ok: false, reason: 'issuer_mismatch' };
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!audiences.includes(this.options.aud)) return { ok: false, reason: 'aud_mismatch' };
    const now = this.now();
    if (typeof claims.exp === 'number' && now > claims.exp + this.leeway) {
      return { ok: false, reason: 'expired' };
    }
    if (typeof claims.nbf === 'number' && now < claims.nbf - this.leeway) {
      return { ok: false, reason: 'not_yet_valid' };
    }
    if (typeof claims.sub !== 'string' || claims.sub.length === 0) {
      return { ok: false, reason: 'missing_subject' };
    }
    return { ok: true, claims };
  }

  private async fetchKeys(): Promise<void> {
    const url = `https://${this.options.team_domain}/cdn-cgi/access/certs`;
    const response = await this.fetchFn(url);
    if (!response.ok) {
      const detail = await response.text().catch(() => '');
      throw new Error(`HTTP ${response.status} ${detail.slice(0, 120)}`);
    }
    const body = (await response.json()) as { keys?: JwkKey[] };
    const next = new Map<string, CryptoKey>();
    for (const jwk of body.keys ?? []) {
      if (typeof jwk.kid !== 'string' || !jwk.kid) continue;
      const imported = await crypto.subtle.importKey(
        'jwk',
        { ...jwk, alg: 'RS256', ext: true } as webcrypto.JsonWebKey,
        RS256,
        false,
        ['verify'],
      );
      next.set(jwk.kid, imported);
    }
    this.keys = next;
    this.keysFetchedAt = this.now() * 1000;
  }
}
