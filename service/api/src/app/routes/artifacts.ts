import type { Context } from 'hono';
import type { OpenAPIHono } from '@hono/zod-openapi';
import { createRoute } from '@hono/zod-openapi';
import { z } from 'zod';

import { RegistryCoreError } from '../../../../registry/application/errors/registry-core-error.js';
import type { RegistryService } from '../../../../registry/application/ports/registry-service.js';
import { artifactUrn } from '../../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
import { ErrorResponseSchema } from '../../contracts/error.js';
import type { AppEnv } from '../server.js';

const ARTIFACT_SHA256_PATTERN = /^[0-9a-f]{64}$/;
const IMMUTABLE_CACHE_CONTROL = 'public, max-age=31536000, immutable';

const artifactParamsSchema = z.object({
  sha256: z.string().regex(ARTIFACT_SHA256_PATTERN).openapi({
    example: 'f5335ed75c09e3ffdbd28f8414bfb8dc8bc3e89d87b9b83753e7c8c3327e1c06',
  }),
});

const getArtifactRoute = createRoute({
  method: 'get',
  path: '/v1/artifacts/{sha256}',
  request: { params: artifactParamsSchema },
  responses: {
    200: {
      content: { 'application/octet-stream': { schema: z.string().openapi({ format: 'binary' }) } },
      description: 'Artifact bytes (content-addressed; see Content-Digest and ETag headers)',
    },
    304: { description: 'Not modified (If-None-Match matched the verified artifact ETag)' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid artifact digest' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Artifact not found' },
    409: {
      content: { 'application/json': { schema: ErrorResponseSchema } },
      description: 'Artifact failed its digest verification and is not served',
    },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

const getArtifactRetentionRoute = createRoute({
  method: 'get',
  path: '/v1/artifacts/{sha256}/retention',
  request: { params: artifactParamsSchema },
  responses: {
    200: {
      content: { 'application/json': { schema: z.any() } },
      description: 'Immutability report (S3 Object Lock retention) for the artifact',
    },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid artifact digest' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Artifact not found' },
  },
});

export function registerArtifactRoutes(
  app: OpenAPIHono<AppEnv>,
  deps: {
    registry: RegistryService;
  },
) {
  app.openapi(getArtifactRoute, async (c) => {
    const sha256 = c.req.param('sha256').toLowerCase();
    if (!ARTIFACT_SHA256_PATTERN.test(sha256)) {
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid artifact digest.' } }, 400);
    }

    const linked = await deps.registry.getArtifactReferences({ artifact_urn: artifactUrn(sha256) });
    const publications = linked?.references.filter((reference) => reference.implementation) ?? [];
    if (publications.length && !publications.some((reference) => reference.eligible)) {
      return c.json({ error: { code: 'ARTIFACT_NOT_FOUND', message: 'Artifact not found.' } }, 404);
    }
    const artifact = await loadVerifiedArtifact(c, deps, sha256);
    if (!('bytes' in artifact)) {
      return artifact.response;
    }

    const etag = artifactEtag(sha256);
    c.header('content-digest', contentDigestHeader(sha256));
    c.header('x-artifact-digest-verified', 'true');
    c.header('etag', etag);
    c.header('cache-control', publications.length ? 'private, no-cache, must-revalidate' : IMMUTABLE_CACHE_CONTROL);
    if (ifNoneMatchMatches(c.req.header('if-none-match'), etag)) {
      return c.body(null, 304);
    }

    c.header('content-type', artifact.media_type ?? 'application/octet-stream');
    c.header('content-length', String(artifact.bytes.byteLength));
    // Aggregate usage signal (build plan 3.1): count served bytes fetches.
    // Best-effort — a read must never fail because counting did.
    try {
      await deps.registry.recordUsageSignal({ artifact_sha256: sha256, signal: 'artifact_fetch' });
    } catch {
      // Ignored by design.
    }
    return c.body(new Uint8Array(artifact.bytes), 200);
  });
  // HEAD is served by Hono's automatic GET dispatch, which reuses these
  // headers (including Content-Length) with a null body.

  app.openapi(getArtifactRetentionRoute, async (c) => {
    const sha256 = c.req.param('sha256').toLowerCase();
    if (!ARTIFACT_SHA256_PATTERN.test(sha256)) {
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid artifact digest.' } }, 400);
    }
    const retention = await deps.registry.getArtifactRetention({ sha256 });
    if (!retention) {
      return c.json({ error: { code: 'ARTIFACT_NOT_FOUND', message: 'Artifact not found.' } }, 404);
    }
    return c.json(retention, 200);
  });
}

type ArtifactLoadResult =
  | { bytes: Uint8Array; media_type?: string }
  | { response: Response };

async function loadVerifiedArtifact(
  c: Context<AppEnv>,
  deps: { registry: RegistryService },
  sha256: string,
): Promise<ArtifactLoadResult> {
  let artifact;
  try {
    artifact = await deps.registry.getArtifactBytes({ sha256 });
  } catch (err) {
    if (err instanceof RegistryCoreError && err.code === 'ARTIFACT_DIGEST_MISMATCH') {
      return {
        response: c.json({ error: { code: err.code, message: 'Artifact failed its digest verification.' } }, 409),
      };
    }
    throw err;
  }

  if (!artifact) {
    return {
      response: c.json({ error: { code: 'ARTIFACT_NOT_FOUND', message: 'Artifact not found.' } }, 404),
    };
  }

  // Never transport bytes that failed their own integrity check, even in
  // warn mode: the download surface is fail-closed by design.
  if (!artifact.digest_verified) {
    return {
      response: c.json(
        { error: { code: 'ARTIFACT_DIGEST_MISMATCH', message: 'Artifact failed its digest verification.' } },
        409,
      ),
    };
  }

  return {
    bytes: artifact.bytes,
    ...(artifact.media_type ? { media_type: artifact.media_type } : {}),
  };
}

function contentDigestHeader(sha256: string): string {
  // RFC 9530 structured field: sha-256=:BASE64:
  return `sha-256=:${Buffer.from(sha256, 'hex').toString('base64')}:`;
}

function artifactEtag(sha256: string): string {
  return `"sha256:${sha256}"`;
}

function ifNoneMatchMatches(header: string | undefined, etag: string): boolean {
  if (!header) return false;
  const tags = parseEntityTagList(header);
  if (!tags) return false;
  if (tags.includes('*')) return true;
  // If-None-Match uses weak comparison; compare opaque tags without W/.
  return tags.some((tag) => (tag.startsWith('W/') ? tag.slice(2) : tag) === etag);
}

// Strict RFC 9110 entity-tag list parser: `*` alone, or a comma-separated list
// of quoted tags (each optionally prefixed with uppercase `W/`). Malformed
// lists are ignored (no match) rather than coerced.
function parseEntityTagList(header: string): string[] | null {
  const input = header.trim();
  if (!input) return null;
  if (input === '*') return ['*'];
  const tags: string[] = [];
  let index = 0;
  while (index < input.length) {
    index = skipWhitespace(input, index);
    if (index >= input.length) return null;
    let weak = false;
    if (input.startsWith('W/', index)) {
      weak = true;
      index += 2;
      if (index < input.length && isWhitespace(input[index] ?? '')) return null;
    }
    if (input[index] !== '"') return null;
    index += 1;
    const opaqueStart = index;
    let closed = false;
    while (index < input.length) {
      const char = input[index] ?? '';
      if (char === '"') {
        closed = true;
        break;
      }
      const code = char.charCodeAt(0);
      // etagc = %x21 / %x23-7E / %x80-FF (no DQUOTE, no whitespace/controls)
      if (!(code === 0x21 || (code >= 0x23 && code <= 0x7e) || code >= 0x80)) return null;
      index += 1;
    }
    if (!closed) return null;
    const opaque = input.slice(opaqueStart, index);
    tags.push(weak ? `W/"${opaque}"` : `"${opaque}"`);
    index += 1;
    index = skipWhitespace(input, index);
    if (index >= input.length) break;
    if (input[index] !== ',') return null;
    index += 1;
    if (skipWhitespace(input, index) >= input.length) return null;
  }
  return tags;
}

function skipWhitespace(input: string, start: number): number {
  let index = start;
  while (index < input.length && isWhitespace(input[index] ?? '')) index += 1;
  return index;
}

function isWhitespace(char: string): boolean {
  return char === ' ' || char === '\t';
}
