import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  ARTIFACT_PREVIEW_MAX_BYTES,
  HttpRegistryApiClient,
  RegistryApiError,
  type ArtifactBytesFetch,
  type RegistryApiClient,
} from '../src/server/clients/registry-api.js';
import type { SemanticTurkeyClient } from '../src/server/clients/semantic-turkey.js';
import { InMemoryOperatorSessionStore } from '../src/server/session-store.js';

const env: Env = {
  HOST: '0.0.0.0',
  PORT: 3200,
  LOG_LEVEL: 'silent',
  API_ORIGIN: 'http://api:3100',
  VOCBENCH_UI_URL: 'http://vocbench:1979/vocbench3',
  FUSEKI_URL: 'http://fuseki:3030',
  DATABASE_URL: 'file::memory:',
  AUTH_MODE: 'dual',
  OKTA_MODE: 'mock',
  OKTA_REDIRECT_URI: 'http://localhost:3200/session/callback',
  OKTA_SCOPES: 'openid profile email registry.write',
  OKTA_ADMIN_GROUPS: 'app_signet_admin',
  SESSION_COOKIE_NAME: 'knowledge_manager_session',
  SESSION_TTL_MINUTES: 60,
};

function sha256Hex(content: string | Uint8Array): string {
  return createHash('sha256').update(content).digest('hex');
}

function contentDigestFor(sha256: string): string {
  return `sha-256=:${Buffer.from(sha256, 'hex').toString('base64')}:`;
}

function artifactFetch(
  content: string | Uint8Array,
  overrides: Partial<ArtifactBytesFetch> = {},
): ArtifactBytesFetch {
  const bytes = typeof content === 'string' ? new TextEncoder().encode(content) : content;
  const sha256 = overrides.sha256 ?? sha256Hex(bytes);
  return {
    sha256,
    preview_bytes: bytes.slice(0, ARTIFACT_PREVIEW_MAX_BYTES),
    byte_length: bytes.byteLength,
    media_type: 'text/markdown',
    content_digest: contentDigestFor(sha256),
    etag: `"sha256:${sha256}"`,
    ...overrides,
  };
}

function makeArtifactsApp(
  options: {
    fetch?: (sha256: string) => Promise<ArtifactBytesFetch>;
  } = {},
) {
  const calls = { fetches: [] as string[] };
  const registryApi = {
    fetchArtifactBytes: async (requestedSha256: string) => {
      calls.fetches.push(requestedSha256);
      if (options.fetch) return await options.fetch(requestedSha256);
      return artifactFetch('hello artifact');
    },
  } as unknown as RegistryApiClient;
  const app = buildApp({
    env,
    registryApi,
    semanticTurkey: {
      listProjects: async () => ({ status: 'not_configured', projects: [] }),
    } satisfies SemanticTurkeyClient,
    sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
  });
  return { app, calls };
}

describe('HttpRegistryApiClient artifact bytes reads', () => {
  const apiOrigin = 'https://api.example.test';

  it('GETs artifact bytes with CF headers and locally verifies Content-Digest', async () => {
    const seen: Array<{ url: string; method: string; headers: Headers }> = [];
    const content = '# Skill body\n\nHello.\n';
    const bytes = new TextEncoder().encode(content);
    const sha256 = sha256Hex(bytes);
    const client = new HttpRegistryApiClient({
      apiOrigin,
      accessServiceHeaders: {
        'CF-Access-Client-Id': 'st-id.access',
        'CF-Access-Client-Secret': 'st-secret',
      },
      fetchFn: (async (input: URL | string, init?: RequestInit) => {
        seen.push({
          url: String(input),
          method: init?.method ?? 'GET',
          headers: new Headers(init?.headers),
        });
        return new Response(bytes, {
          status: 200,
          headers: {
            'content-type': 'text/markdown; charset=utf-8',
            'content-digest': contentDigestFor(sha256),
            'x-artifact-digest-verified': 'true',
            etag: `"sha256:${sha256}"`,
          },
        });
      }) as unknown as typeof fetch,
    });

    const artifact = await client.fetchArtifactBytes(sha256);
    expect(artifact.sha256).toBe(sha256);
    expect(Array.from(artifact.preview_bytes)).toEqual(Array.from(bytes));
    expect(artifact.byte_length).toBe(bytes.byteLength);
    expect(artifact.media_type).toBe('text/markdown');
    expect(artifact.content_digest).toBe(contentDigestFor(sha256));
    expect(artifact.etag).toBe(`"sha256:${sha256}"`);
    expect(seen).toHaveLength(1);
    expect(seen[0]?.url).toBe(`${apiOrigin}/v1/artifacts/${sha256}`);
    expect(seen[0]?.method).toBe('GET');
    expect(seen[0]?.headers.get('accept')).toBe('*/*');
    expect(seen[0]?.headers.get('authorization')).toBeNull();
    expect(seen[0]?.headers.get('cf-access-client-id')).toBe('st-id.access');
    expect(seen[0]?.headers.get('cf-access-client-secret')).toBe('st-secret');
  });

  it('streams large artifacts, verifies the full digest, and retains only the 64 KiB preview', async () => {
    const chunkA = new Uint8Array(ARTIFACT_PREVIEW_MAX_BYTES).fill(0x61);
    const chunkB = new TextEncoder().encode('tail-bytes');
    const total = new Uint8Array(chunkA.byteLength + chunkB.byteLength);
    total.set(chunkA, 0);
    total.set(chunkB, chunkA.byteLength);
    const sha256 = sha256Hex(total);
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(chunkA);
              controller.enqueue(chunkB);
              controller.close();
            },
          }),
          {
            status: 200,
            headers: {
              'content-type': 'application/octet-stream',
              'content-digest': contentDigestFor(sha256),
            },
          },
        )) as unknown as typeof fetch,
    });

    const artifact = await client.fetchArtifactBytes(sha256);
    expect(artifact.sha256).toBe(sha256);
    expect(artifact.byte_length).toBe(total.byteLength);
    expect(artifact.preview_bytes.byteLength).toBe(ARTIFACT_PREVIEW_MAX_BYTES);
    expect(artifact.preview_bytes.every((byte) => byte === 0x61)).toBe(true);
    expect(artifact.media_type).toBe('application/octet-stream');
  });

  it('defaults missing Content-Type to application/octet-stream', async () => {
    const bytes = new TextEncoder().encode('no content type');
    const sha256 = sha256Hex(bytes);
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(bytes, {
          status: 200,
          headers: { 'content-digest': contentDigestFor(sha256) },
        })) as unknown as typeof fetch,
    });

    const artifact = await client.fetchArtifactBytes(sha256);
    expect(artifact.media_type).toBe('application/octet-stream');
  });

  it('fails closed when Content-Digest is missing or mismatched', async () => {
    const bytes = new TextEncoder().encode('tampered');
    const sha256 = sha256Hex(bytes);
    for (const header of [null, contentDigestFor('0'.repeat(64))]) {
      const client = new HttpRegistryApiClient({
        apiOrigin,
        fetchFn: (async () =>
          new Response(bytes, {
            status: 200,
            headers: {
              'content-type': 'text/plain',
              ...(header ? { 'content-digest': header } : {}),
            },
          })) as unknown as typeof fetch,
      });
      const promise = client.fetchArtifactBytes(sha256);
      await expect(promise).rejects.toBeInstanceOf(RegistryApiError);
      await expect(promise).rejects.toMatchObject({
        status: 502,
        code: 'ARTIFACT_DIGEST_MISMATCH',
        message: 'Artifact response failed Content-Digest verification.',
      });
    }
  });

  it('fails closed when verified bytes do not match the requested SHA-256', async () => {
    const bytes = new TextEncoder().encode('other artifact');
    const actualSha = sha256Hex(bytes);
    const requestedSha = 'f'.repeat(64);
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(bytes, {
          status: 200,
          headers: {
            'content-type': 'text/plain',
            'content-digest': contentDigestFor(actualSha),
          },
        })) as unknown as typeof fetch,
    });

    const promise = client.fetchArtifactBytes(requestedSha);
    await expect(promise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(promise).rejects.toMatchObject({
      status: 502,
      code: 'ARTIFACT_DIGEST_MISMATCH',
      message: 'Artifact bytes did not match the requested SHA-256.',
    });
  });

  it('maps missing and unverified artifact API errors to RegistryApiError', async () => {
    for (const [status, code, message] of [
      [404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.'],
      [409, 'ARTIFACT_DIGEST_MISMATCH', 'Artifact failed its digest verification.'],
    ] as const) {
      const client = new HttpRegistryApiClient({
        apiOrigin,
        fetchFn: (async () =>
          new Response(JSON.stringify({ error: { code, message } }), {
            status,
            headers: { 'content-type': 'application/json' },
          })) as unknown as typeof fetch,
      });
      const promise = client.fetchArtifactBytes('a'.repeat(64));
      await expect(promise).rejects.toBeInstanceOf(RegistryApiError);
      await expect(promise).rejects.toMatchObject({ status, code, message });
    }
  });

  it('maps non-JSON error responses and stream read failures to RegistryApiError', async () => {
    const plainError = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response('gateway exploded', { status: 500 })) as unknown as typeof fetch,
    });
    const plainPromise = plainError.fetchArtifactBytes('a'.repeat(64));
    await expect(plainPromise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(plainPromise).rejects.toMatchObject({
      status: 500,
      message: 'Registry API request failed (500)',
    });

    const brokenStream = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(controller) {
              controller.error(new Error('connection reset'));
            },
          }),
          { status: 200 },
        )) as unknown as typeof fetch,
    });
    const streamPromise = brokenStream.fetchArtifactBytes('a'.repeat(64));
    await expect(streamPromise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(streamPromise).rejects.toMatchObject({
      status: 502,
      code: 'ARTIFACT_STREAM_FAILED',
      message: 'Artifact response body could not be read.',
    });
  });
});

describe('GET /artifacts', () => {
  const defaultSha = sha256Hex('hello artifact');

  it('links skill artifact rows to the artifact bytes viewer', async () => {
    const skillArtifactSha = sha256Hex('hello artifact');
    const registryApi = {
      getSkill: async () => ({
        skill: {
          urn: 'urn:sg:skill:skill:demo',
          properties: { skill_key: 'skill:demo' },
        },
        artifacts: [
          {
            artifact_urn: `urn:sg:artifact:sha256:${skillArtifactSha}`,
            sha256: skillArtifactSha,
          },
        ],
      }),
      listSkillVersions: async () => ({ versions: [] }),
      getActiveSkillVersion: async () => null,
      listAgents: async () => ({ agents: [] }),
    } as unknown as RegistryApiClient;
    const app = buildApp({
      env,
      registryApi,
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    const res = await app.request('/skills/skill%3Ademo');
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain(
      `href="/artifacts?sha256=${skillArtifactSha}">Inspect bytes</a>`,
    );
  });

  it('renders a GET-only lookup form with guidance and no API calls when no target is provided', async () => {
    const { app, calls } = makeArtifactsApp();

    const res = await app.request('/artifacts');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.fetches).toEqual([]);
    expect(html).toContain(
      '<a class="nav-link" href="/artifacts" aria-current="page">Artifacts</a>',
    );
    expect(html).toContain('<form method="get" action="/artifacts">');
    expect(html).toContain('name="sha256"');
    expect(html).toContain('type="text" maxlength="64"');
    expect(html).toContain('name="artifact_urn"');
    expect(html).toContain('type="text" maxlength="500"');
    expect(html).toContain('Enter an artifact SHA-256 or artifact URN to inspect its verified bytes.');
    expect(html).not.toContain('id="artifact-bytes-panel"');

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/artifacts">']);
    expect(html).not.toContain('action="/v1/artifacts');
    expect(html).not.toContain('method="post"');
    expect(html).not.toContain('>Upload<');
    expect(html).not.toContain('>Delete<');

    const post = await app.request('/artifacts', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls.fetches).toEqual([]);
  });

  it('renders verified text bytes with metadata, preview, and WORM cross-link', async () => {
    const { app, calls } = makeArtifactsApp();

    const res = await app.request(`/artifacts?sha256=${defaultSha}`);
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.fetches).toEqual([defaultSha]);
    expect(html).toContain('id="artifact-bytes-panel"');
    expect(html).toContain('<span class="state-badge published">digest verified</span>');
    expect(html).toContain(`<code>urn:sg:artifact:sha256:${defaultSha}</code>`);
    expect(html).toContain(`<code>${defaultSha}</code>`);
    expect(html).toContain('<code>14</code>');
    expect(html).toContain('<code>text/markdown</code>');
    expect(html).toContain(`<code>${contentDigestFor(defaultSha)}</code>`);
    expect(html).toContain(`<code>&quot;sha256:${defaultSha}&quot;</code>`);
    expect(html).toContain('<pre class="code-block">hello artifact</pre>');
    expect(html).toContain(
      'Each successful fetch records the aggregate <code>artifact_fetch</code> usage signal on the API',
    );
    expect(html).toContain(
      `href="/artifact-retention?sha256=${defaultSha}">Inspect WORM immutability</a>`,
    );
    expect(html).toContain(`value="${defaultSha}"`);
    expect(html).not.toContain('Enter an artifact SHA-256');
    expect(html).not.toContain('Preview truncated');
    expect(html).not.toContain('No inline preview');
  });

  it('resolves an artifact URN to its digest and renders a null ETag', async () => {
    const { app, calls } = makeArtifactsApp({
      fetch: async () => artifactFetch('hello artifact', { etag: null }),
    });
    const urn = `urn:sg:artifact:sha256:${defaultSha}`;

    const res = await app.request(`/artifacts?artifact_urn=${encodeURIComponent(urn)}`);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(calls.fetches).toEqual([defaultSha]);
    expect(html).toContain('id="artifact-bytes-panel"');
    expect(html).toContain(`value="${urn}"`);
    expect(html).toContain('ETag');
    expect(html).toContain('<span class="muted">—</span>');
  });

  it('previews octet-stream artifacts when they decode as safe UTF-8 text and suppresses binary content', async () => {
    const sniffable = makeArtifactsApp({
      fetch: async () => artifactFetch('plain text body', { media_type: 'application/octet-stream' }),
    });
    const sniffRes = await sniffable.app.request('/artifacts?sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
    expect(sniffRes.status).toBe(200);
    const sniffHtml = await sniffRes.text();
    expect(sniffHtml).toContain('<code>application/octet-stream</code>');
    expect(sniffHtml).toContain('<pre class="code-block">plain text body</pre>');

    const binary = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01]);
    const binaryApp = makeArtifactsApp({
      fetch: async () => artifactFetch(binary, { media_type: 'application/octet-stream' }),
    });
    const binaryRes = await binaryApp.app.request(
      '/artifacts?sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    );
    expect(binaryRes.status).toBe(200);
    const binaryHtml = await binaryRes.text();
    expect(binaryHtml).toContain('No inline preview for media type <code>application/octet-stream</code>');
    expect(binaryHtml).not.toContain('<pre class="code-block">');

    const explicitImage = makeArtifactsApp({
      fetch: async () => artifactFetch('not really an image', { media_type: 'image/png' }),
    });
    const imageRes = await explicitImage.app.request(
      '/artifacts?sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    );
    expect(imageRes.status).toBe(200);
    const imageHtml = await imageRes.text();
    expect(imageHtml).toContain('No inline preview for media type <code>image/png</code>');
    expect(imageHtml).not.toContain('<pre class="code-block">');

    const invalidLarge = makeArtifactsApp({
      fetch: async () =>
        artifactFetch(new Uint8Array(ARTIFACT_PREVIEW_MAX_BYTES + 16).fill(0xff), {
          media_type: 'application/octet-stream',
        }),
    });
    const invalidLargeRes = await invalidLarge.app.request(
      '/artifacts?sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    );
    expect(invalidLargeRes.status).toBe(200);
    const invalidLargeHtml = await invalidLargeRes.text();
    expect(invalidLargeHtml).toContain(
      'No inline preview for media type <code>application/octet-stream</code>',
    );
    expect(invalidLargeHtml).not.toContain('<pre class="code-block">');

    const controlChar = makeArtifactsApp({
      fetch: async () =>
        artifactFetch(new TextEncoder().encode('text\u007fbody'), {
          media_type: 'application/octet-stream',
        }),
    });
    const controlRes = await controlChar.app.request(
      '/artifacts?sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    );
    expect(controlRes.status).toBe(200);
    expect(await controlRes.text()).not.toContain('<pre class="code-block">');
  });

  it('renders an empty artifact state and truncates previews over the byte cap', async () => {
    const empty = makeArtifactsApp({
      fetch: async () => artifactFetch(new Uint8Array()),
    });
    const emptyRes = await empty.app.request(
      '/artifacts?sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    );
    expect(emptyRes.status).toBe(200);
    const emptyHtml = await emptyRes.text();
    expect(emptyHtml).toContain('Artifact is empty (0 bytes).');
    expect(emptyHtml).not.toContain('<pre class="code-block">');

    const largeContent = 'a'.repeat(64 * 1024 + 10);
    const large = makeArtifactsApp({
      fetch: async () => artifactFetch(largeContent),
    });
    const largeRes = await large.app.request(
      '/artifacts?sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    );
    expect(largeRes.status).toBe(200);
    const largeHtml = await largeRes.text();
    expect(largeHtml).toContain('Preview truncated: showing the first 65536 of 65546 bytes.');
    expect(largeHtml).toContain(`<pre class="code-block">${'a'.repeat(64 * 1024)}</pre>`);
    expect(largeHtml).not.toContain('a'.repeat(64 * 1024 + 1));

    const multibyteBoundary = `${'a'.repeat(ARTIFACT_PREVIEW_MAX_BYTES - 1)}é${'b'.repeat(10)}`;
    const boundary = makeArtifactsApp({
      fetch: async () => artifactFetch(multibyteBoundary),
    });
    const boundaryRes = await boundary.app.request(
      '/artifacts?sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    );
    expect(boundaryRes.status).toBe(200);
    const boundaryHtml = await boundaryRes.text();
    expect(boundaryHtml).toContain('Preview truncated: showing the first 65536 of 65547 bytes.');
    expect(boundaryHtml).toContain(
      `<pre class="code-block">${'a'.repeat(ARTIFACT_PREVIEW_MAX_BYTES - 1)}\uFFFD</pre>`,
    );
  });

  it('escapes hostile text previews, metadata fields, and data-copy attributes', async () => {
    const hostileBody = '<script>alert(1)</script>';
    const sha = sha256Hex(hostileBody);
    const hostile = makeArtifactsApp({
      fetch: async () =>
        artifactFetch(hostileBody, {
          sha256: '<script>alert(2)</script>',
          media_type: 'text/plain<script>alert(3)</script>',
          content_digest: '<script>alert(4)</script>',
          etag: '<script>alert(5)</script>',
        }),
    });
    const res = await hostile.app.request(`/artifacts?sha256=${sha}`);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).not.toContain('<script>alert(');
    for (let marker = 1; marker <= 5; marker += 1) {
      expect(html).toContain(`&lt;script&gt;alert(${marker})&lt;/script&gt;`);
    }
    expect(html).toContain('data-copy="&lt;script&gt;alert(2)&lt;/script&gt;"');
  });

  it('trims inputs and treats blank values as absent', async () => {
    const { app, calls } = makeArtifactsApp();

    const padded = await app.request(
      `/artifacts?sha256=${encodeURIComponent(` ${defaultSha} `)}`,
    );
    expect(padded.status).toBe(200);
    const paddedHtml = await padded.text();
    expect(calls.fetches).toEqual([defaultSha]);
    expect(paddedHtml).toContain(`value="${defaultSha}"`);

    const urn = `urn:sg:artifact:sha256:${defaultSha}`;
    const paddedUrn = await app.request(
      `/artifacts?artifact_urn=${encodeURIComponent(` ${urn} `)}`,
    );
    expect(paddedUrn.status).toBe(200);
    expect(calls.fetches).toEqual([defaultSha, defaultSha]);
    expect(await paddedUrn.text()).toContain(`value="${urn}"`);

    const blank = await app.request('/artifacts?sha256=%20&artifact_urn=%20');
    expect(blank.status).toBe(200);
    expect(calls.fetches).toHaveLength(2);
    expect(await blank.text()).toContain('Enter an artifact SHA-256');
  });

  it('rejects dual targets, malformed SHA-256/URN values, and joined hostile errors locally', async () => {
    const { app, calls } = makeArtifactsApp();

    const dual = await app.request(
      `/artifacts?sha256=${defaultSha}&artifact_urn=${encodeURIComponent(
        `urn:sg:artifact:sha256:${defaultSha}`,
      )}`,
    );
    expect(dual.status).toBe(400);
    expect(await dual.text()).toContain('Provide either sha256 or artifact_urn, not both.');

    for (const raw of ['abc', 'a'.repeat(63), 'a'.repeat(65), 'A'.repeat(64), 'g'.repeat(64)]) {
      const res = await app.request(`/artifacts?sha256=${encodeURIComponent(raw)}`);
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain('SHA-256 must be 64 lowercase hex characters.');
      expect(html).toContain(`value="${raw}"`);
      expect(html).not.toContain('id="artifact-bytes-panel"');
    }

    for (const raw of [
      'urn:sg:artifact:sha256:abc',
      `urn:sg:artifact:sha256:${'A'.repeat(64)}`,
      `urn:sg:artifact:md5:${defaultSha}`,
      defaultSha,
    ]) {
      const res = await app.request(`/artifacts?artifact_urn=${encodeURIComponent(raw)}`);
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain(
        'Artifact URN must be urn:sg:artifact:sha256:&lt;64 lowercase hex characters&gt;.',
      );
      expect(html).toContain(`value="${raw}"`);
    }

    const hostileSha = '"><script>alert(1)</script>';
    const hostileUrn = '"><script>alert(2)</script>';
    const joined = await app.request(
      `/artifacts?sha256=${encodeURIComponent(hostileSha)}&artifact_urn=${encodeURIComponent(
        hostileUrn,
      )}`,
    );
    expect(joined.status).toBe(400);
    const joinedHtml = await joined.text();
    expect(joinedHtml).toContain('Provide either sha256 or artifact_urn, not both.');
    expect(joinedHtml).toContain('SHA-256 must be 64 lowercase hex characters.');
    expect(joinedHtml).toContain(
      'Artifact URN must be urn:sg:artifact:sha256:&lt;64 lowercase hex characters&gt;.',
    );
    expect(joinedHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(joinedHtml).toContain('&lt;script&gt;alert(2)&lt;/script&gt;');
    expect(joinedHtml).not.toContain('<script>alert(');

    expect(calls.fetches).toEqual([]);
  });

  it('maps missing artifacts, digest mismatches, and service failures with retained input', async () => {
    const missing = makeArtifactsApp({
      fetch: async () => {
        throw new RegistryApiError('Artifact not found.', 404, 'ARTIFACT_NOT_FOUND');
      },
    });
    const missingRes = await missing.app.request(`/artifacts?sha256=${defaultSha}`);
    expect(missingRes.status).toBe(404);
    const missingHtml = await missingRes.text();
    expect(missingHtml).toContain('Artifact not found.');
    expect(missingHtml).not.toContain('id="artifact-bytes-panel"');
    expect(missingHtml).toContain(`value="${defaultSha}"`);
    expect(missing.calls.fetches).toEqual([defaultSha]);

    const mismatch = makeArtifactsApp({
      fetch: async () => {
        throw new RegistryApiError(
          'Artifact response failed Content-Digest verification.',
          502,
          'ARTIFACT_DIGEST_MISMATCH',
        );
      },
    });
    const mismatchRes = await mismatch.app.request(
      `/artifacts?artifact_urn=${encodeURIComponent(`urn:sg:artifact:sha256:${defaultSha}`)}`,
    );
    expect(mismatchRes.status).toBe(502);
    const mismatchHtml = await mismatchRes.text();
    expect(mismatchHtml).toContain('Artifact response failed Content-Digest verification.');
    expect(mismatchHtml).not.toContain('id="artifact-bytes-panel"');
    expect(mismatchHtml).toContain(
      `value="urn:sg:artifact:sha256:${defaultSha}"`,
    );

    const unavailable = makeArtifactsApp({
      fetch: async () => {
        throw new RegistryApiError('Artifact store unavailable.', 503, 'ARTIFACT_STORE_UNAVAILABLE');
      },
    });
    const unavailableRes = await unavailable.app.request(`/artifacts?sha256=${defaultSha}`);
    expect(unavailableRes.status).toBe(503);
    const unavailableHtml = await unavailableRes.text();
    expect(unavailableHtml).toContain('Artifact store unavailable.');
    expect(unavailableHtml).not.toContain('id="artifact-bytes-panel"');
  });
});
