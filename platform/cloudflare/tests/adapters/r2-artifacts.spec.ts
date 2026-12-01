import { env } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';

import { sha256Hex } from '../../../../service/registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import { R2CasArtifactStore } from '../../adapters/r2-artifacts.js';

// Runs against the real R2 binding inside workerd (miniflare R2 for tests):
// no mocks, the same binding type production uses.
describe('R2CasArtifactStore (workerd R2 binding)', () => {
  it('round-trips bytes and verifies the content address', async () => {
    const store = new R2CasArtifactStore(env.BUCKET);
    const bytes = new TextEncoder().encode('{"envelope":"r2-cas"}');

    const record = await store.put({
      bytes,
      media_type: 'application/json',
      original_path: 'artifacts/envelope.json',
    });
    expect(record.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(record.size_bytes).toBe(bytes.byteLength);

    const got = await store.getBySha256(record.sha256);
    expect(got).not.toBeNull();
    expect(got?.digest_verified).toBe(true);
    expect(got?.computed_sha256).toBe(record.sha256);
    expect(got?.record.media_type).toBe('application/json');
    expect(got?.record.original_path).toBe('artifacts/envelope.json');
    expect(new TextDecoder().decode(got?.bytes)).toBe('{"envelope":"r2-cas"}');
  });

  it('stores under the [prefix/]ab/<sha256> layout', async () => {
    const store = new R2CasArtifactStore(env.BUCKET, { prefix: '/signet/' });
    const record = await store.put({ bytes: new TextEncoder().encode('prefixed') });
    const raw = await env.BUCKET.get(`signet/${record.sha256.slice(0, 2)}/${record.sha256}`);
    expect(raw).not.toBeNull();
    // The default store reads the same object only without the prefix.
    const unprefixed = new R2CasArtifactStore(env.BUCKET);
    await expect(unprefixed.getBySha256(record.sha256)).resolves.toBeNull();
  });

  it('returns null for unknown and malformed addresses', async () => {
    const store = new R2CasArtifactStore(env.BUCKET);
    await expect(store.getBySha256('0'.repeat(64))).resolves.toBeNull();
    // A crafted address can never reach outside the CAS layout.
    await expect(store.getBySha256('../../etc/passwd')).resolves.toBeNull();
    await expect(store.getBySha256('A'.repeat(64))).resolves.toBeNull();
  });

  it('warn mode reports tampered bytes; enforce mode refuses them', async () => {
    const sha256 = sha256Hex(new TextEncoder().encode('original'));
    await env.BUCKET.put(
      `${sha256.slice(0, 2)}/${sha256}`,
      new TextEncoder().encode('tampered'),
    );

    const warn = new R2CasArtifactStore(env.BUCKET);
    const got = await warn.getBySha256(sha256);
    expect(got?.digest_verified).toBe(false);
    expect(got?.computed_sha256).toBe(sha256Hex(new TextEncoder().encode('tampered')));

    const enforce = new R2CasArtifactStore(env.BUCKET, { integrity_mode: 'enforce' });
    await expect(enforce.getBySha256(sha256)).rejects.toThrow('CAS integrity check failed');
  });
});
