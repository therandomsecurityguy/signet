import { describe, expect, it } from 'vitest';

import { HttpRegistryOperatorApiClient } from '../src/clients/api.js';

describe('HttpRegistryOperatorApiClient artifact conditional requests', () => {
  const sha256 = 'a'.repeat(64);
  const etag = `"sha256:${sha256}"`;

  it('sends If-None-Match and maps 304/200 artifact responses', async () => {
    const seen: Array<{ url: string; headers: Headers }> = [];
    const fetchFn = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      const headers = new Headers(init?.headers);
      seen.push({ url, headers });
      if (headers.get('if-none-match') === etag) {
        return new Response(null, {
          status: 304,
          headers: {
            etag,
            'content-digest': 'sha-256=:abc:',
          },
        });
      }
      return new Response(new Uint8Array([1, 2, 3]), {
        status: 200,
        headers: {
          etag,
          'content-digest': 'sha-256=:abc:',
          'content-type': 'text/markdown; charset=utf-8',
        },
      });
    }) as unknown as typeof fetch;
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'http://api.test',
      fetchFn,
      extraHeaders: { 'cf-access-client-id': 'cf-id' },
    });

    const notModified = await client.getArtifactBytes(sha256, 'tok', { ifNoneMatch: etag });
    expect(notModified).toMatchObject({
      notModified: true,
      etag,
      contentDigest: 'sha-256=:abc:',
    });
    expect(notModified.bytes.byteLength).toBe(0);
    expect(seen[0]?.url).toBe(`http://api.test/v1/artifacts/${sha256}`);
    expect(seen[0]?.headers.get('if-none-match')).toBe(etag);
    expect(seen[0]?.headers.get('authorization')).toBe('Bearer tok');
    expect(seen[0]?.headers.get('cf-access-client-id')).toBe('cf-id');

    const full = await client.getArtifactBytes(sha256, 'tok');
    expect(full.notModified).toBeUndefined();
    expect(full.etag).toBe(etag);
    expect(full.mediaType).toBe('text/markdown');
    expect(full.contentDigest).toBe('sha-256=:abc:');
    expect(Array.from(full.bytes)).toEqual([1, 2, 3]);
    expect(seen[1]?.headers.get('if-none-match')).toBeNull();
  });

  it('maps non-ok artifact responses to RegistryOperatorApiError', async () => {
    const fetchFn = (async () =>
      new Response(
        JSON.stringify({
          error: { code: 'ARTIFACT_DIGEST_MISMATCH', message: 'Artifact failed its digest verification.' },
        }),
        { status: 409, headers: { 'content-type': 'application/json' } },
      )) as unknown as typeof fetch;
    const client = new HttpRegistryOperatorApiClient({
      apiOrigin: 'http://api.test',
      fetchFn,
    });

    await expect(client.getArtifactBytes(sha256)).rejects.toMatchObject({
      status: 409,
      code: 'ARTIFACT_DIGEST_MISMATCH',
      message: 'Artifact failed its digest verification.',
    });
  });
});
