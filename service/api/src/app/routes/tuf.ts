import { createHash } from 'node:crypto';
import type { Context, MiddlewareHandler } from 'hono';
import { HTTPException } from 'hono/http-exception';
import type { OpenAPIHono } from '@hono/zod-openapi';
import { createRoute } from '@hono/zod-openapi';
import { z } from 'zod';

import { RegistryCoreError } from '../../../../registry/application/errors/registry-core-error.js';
import {
  TufAutoRevocationError,
  type TufMetadataAccepted,
  type TufMetadataService,
  type TufRevocationAuthority,
} from '../../../../registry/application/services/tuf-metadata-service.js';
import type { TufRole } from '../../../../registry/application/ports/tuf-metadata.js';
import { TUF_METADATA_LIMITS } from '../../../../registry/application/services/tuf-metadata-format.js';
import type { AuditPublisher } from '../../application/ports/audit-publisher.js';
import type { Principal } from '../../domain/principal/principal.js';
import { keyHasWriteScope } from '../../domain/principal/scopes.js';
import {
  GLOBAL_NAMESPACE,
  isPlatformNamespaceAdmin,
  normalizeNamespaceIds,
  writerNamespacesFor,
} from '../../domain/principal/namespaces.js';
import type { Env } from '../../infrastructure/config/env.js';
import { ErrorResponseSchema } from '../../contracts/error.js';
import {
  TufDelegatedRoleParamsSchema,
  TufDelegatedVersionParamsSchema,
  TufMetadataAcceptedSchema,
  TufMetadataVersionParamsSchema,
  TufRepositoryMetadataParamsSchema,
  TufRepositoryParamsSchema,
  TufRepositoryStatusSchema,
  TufRepositoryTargetParamsSchema,
  TufTargetsMetadataAcceptedSchema,
  TufTargetContentParamsSchema,
  TufTargetVerificationSchema,
  TufTimestampRenewalInputSchema,
  TufTimestampRenewalSchema,
  TufVerifyTargetParamsSchema,
} from '../../contracts/tuf.js';
import type { AppEnv } from '../server.js';
import { auditApiWrite } from './audit.js';

const acceptedResponse = {
  content: { 'application/json': { schema: TufMetadataAcceptedSchema } },
  description: 'TUF metadata accepted or identically replayed',
};
const targetsAcceptedResponse = {
  content: { 'application/json': { schema: TufTargetsMetadataAcceptedSchema } },
  description: 'TUF targets metadata accepted or identically replayed, with any automatically revoked removed target publications',
};
const readErrorResponses = {
  400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid TUF metadata or parameters' },
  404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Repository, metadata, or target not found' },
  409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'TUF threshold, version, expiry, root-binding, or digest conflict' },
  502: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'External TUF signer unavailable or returned an invalid response' },
  503: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'TUF is disabled, not bootstrapped, or no signer is configured' },
  413: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'TUF metadata exceeds the request-body byte limit' },
  500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
};
const errorResponses = {
  ...readErrorResponses,
  401: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Authentication required' },
  403: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'tuf:write scope and lifecycle revoke authority (scope and namespace) for automatic target-removal revocation required' },
};

function metadataResponse() {
  return {
    content: { 'application/json': { schema: z.any() } },
    description: 'Exact digest-verified TUF metadata bytes (JSON document)',
  };
}

/**
 * TUF bootstrap/version identity is pinned to wire bytes. Capture a bounded
 * raw body before Hono's JSON validator runs, then expose those exact bytes to
 * the core through the normal request cache. The OpenAPI validator may still
 * parse JSON for the documented object shape, but its lossy text decoding is
 * never used for hashing, UTF-8 validation, or storage.
 */
function cacheTufRequestBody(c: Context<AppEnv>, body: ArrayBuffer): void {
  // Hono's runtime cache stores promises (while its public type describes the
  // resolved values). Cache the raw ArrayBuffer so both its JSON validator and
  // the byte-preserving handler can consume the request without re-reading it.
  const cache = c.req.bodyCache as unknown as { arrayBuffer?: Promise<ArrayBuffer> };
  cache.arrayBuffer = Promise.resolve(body);
}

const captureTufRequestBody: MiddlewareHandler<AppEnv> = async (c, next) => {
  const reader = c.req.raw.body?.getReader();
  if (!reader) {
    cacheTufRequestBody(c, new ArrayBuffer(0));
    await next();
    return;
  }
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > TUF_METADATA_LIMITS.max_document_bytes) {
        await reader.cancel();
        throw new HTTPException(413, { message: 'TUF metadata request body exceeds the byte limit.' });
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  cacheTufRequestBody(c, bytes.buffer);
  await next();
};

const bootstrapRoute = createRoute({
  middleware: captureTufRequestBody,
  method: 'post',
  path: '/v1/tuf/repositories/{repositoryId}/bootstrap',
  request: { params: TufRepositoryParamsSchema, body: { content: { 'application/json': { schema: z.any() } }, required: true } },
  responses: { 200: acceptedResponse, 201: acceptedResponse, ...errorResponses },
});

const rootWriteRoute = createRoute({
  middleware: captureTufRequestBody,
  method: 'post',
  path: '/v1/tuf/repositories/{repositoryId}/root',
  request: { params: TufRepositoryParamsSchema, body: { content: { 'application/json': { schema: z.any() } }, required: true } },
  responses: { 200: acceptedResponse, 201: acceptedResponse, ...errorResponses },
});

const targetsWriteRoute = createRoute({
  middleware: captureTufRequestBody,
  method: 'post',
  path: '/v1/tuf/repositories/{repositoryId}/targets',
  request: { params: TufRepositoryParamsSchema, body: { content: { 'application/json': { schema: z.any() } }, required: true } },
  responses: { 200: targetsAcceptedResponse, 201: targetsAcceptedResponse, ...errorResponses },
});

const delegatedTargetsWriteRoute = createRoute({
  middleware: captureTufRequestBody,
  method: 'post',
  path: '/v1/tuf/repositories/{repositoryId}/delegated/{roleName}',
  request: { params: TufDelegatedRoleParamsSchema, body: { content: { 'application/json': { schema: z.any() } }, required: true } },
  responses: { 200: targetsAcceptedResponse, 201: targetsAcceptedResponse, ...errorResponses },
});

const snapshotWriteRoute = createRoute({
  middleware: captureTufRequestBody,
  method: 'post',
  path: '/v1/tuf/repositories/{repositoryId}/snapshot',
  request: { params: TufRepositoryParamsSchema, body: { content: { 'application/json': { schema: z.any() } }, required: true } },
  responses: { 200: acceptedResponse, 201: acceptedResponse, ...errorResponses },
});

const timestampWriteRoute = createRoute({
  middleware: captureTufRequestBody,
  method: 'post',
  path: '/v1/tuf/repositories/{repositoryId}/timestamp',
  request: { params: TufRepositoryParamsSchema, body: { content: { 'application/json': { schema: z.any() } }, required: true } },
  responses: { 200: acceptedResponse, 201: acceptedResponse, ...errorResponses },
});

const timestampRenewRoute = createRoute({
  method: 'post',
  path: '/v1/tuf/repositories/{repositoryId}/timestamp/renew',
  request: {
    params: TufRepositoryParamsSchema,
    body: { content: { 'application/json': { schema: TufTimestampRenewalInputSchema } }, required: true },
  },
  responses: {
    200: { content: { 'application/json': { schema: TufTimestampRenewalSchema } }, description: 'Timestamp skipped as fresh or exact identical replay' },
    201: { content: { 'application/json': { schema: TufTimestampRenewalSchema } }, description: 'Online timestamp metadata renewed and accepted' },
    ...errorResponses,
  },
});

const mirrorsWriteRoute = createRoute({
  middleware: captureTufRequestBody,
  method: 'post',
  path: '/v1/tuf/repositories/{repositoryId}/mirrors',
  request: { params: TufRepositoryParamsSchema, body: { content: { 'application/json': { schema: z.any() } }, required: true } },
  responses: { 200: acceptedResponse, 201: acceptedResponse, ...errorResponses },
});

const statusRoute = createRoute({
  method: 'get',
  path: '/v1/tuf/repositories/{repositoryId}/status',
  request: { params: TufRepositoryParamsSchema },
  responses: {
    200: { content: { 'application/json': { schema: TufRepositoryStatusSchema } }, description: 'Current TUF metadata posture (read-only)' },
    ...readErrorResponses,
  },
});

const rootLatestRoute = createRoute({
  method: 'get',
  path: '/v1/tuf/repositories/{repositoryId}/root',
  request: { params: TufRepositoryParamsSchema },
  responses: { 200: metadataResponse(), ...readErrorResponses },
});

const rootVersionRoute = createRoute({
  method: 'get',
  path: '/v1/tuf/repositories/{repositoryId}/root/{version}',
  request: { params: TufMetadataVersionParamsSchema },
  responses: { 200: metadataResponse(), ...readErrorResponses },
});

const targetsLatestRoute = createRoute({
  method: 'get',
  path: '/v1/tuf/repositories/{repositoryId}/targets',
  request: { params: TufRepositoryParamsSchema },
  responses: { 200: metadataResponse(), ...readErrorResponses },
});

const targetsVersionRoute = createRoute({
  method: 'get',
  path: '/v1/tuf/repositories/{repositoryId}/targets/{version}',
  request: { params: TufMetadataVersionParamsSchema },
  responses: { 200: metadataResponse(), ...readErrorResponses },
});

const delegatedTargetsLatestRoute = createRoute({
  method: 'get',
  path: '/v1/tuf/repositories/{repositoryId}/delegated/{roleName}',
  request: { params: TufDelegatedRoleParamsSchema },
  responses: { 200: metadataResponse(), ...readErrorResponses },
});

const delegatedTargetsVersionRoute = createRoute({
  method: 'get',
  path: '/v1/tuf/repositories/{repositoryId}/delegated/{roleName}/{version}',
  request: { params: TufDelegatedVersionParamsSchema },
  responses: { 200: metadataResponse(), ...readErrorResponses },
});

const snapshotLatestRoute = createRoute({
  method: 'get',
  path: '/v1/tuf/repositories/{repositoryId}/snapshot',
  request: { params: TufRepositoryParamsSchema },
  responses: { 200: metadataResponse(), ...readErrorResponses },
});

const snapshotVersionRoute = createRoute({
  method: 'get',
  path: '/v1/tuf/repositories/{repositoryId}/snapshot/{version}',
  request: { params: TufMetadataVersionParamsSchema },
  responses: { 200: metadataResponse(), ...readErrorResponses },
});

const timestampLatestRoute = createRoute({
  method: 'get',
  path: '/v1/tuf/repositories/{repositoryId}/timestamp',
  request: { params: TufRepositoryParamsSchema },
  responses: { 200: metadataResponse(), ...readErrorResponses },
});

const timestampVersionRoute = createRoute({
  method: 'get',
  path: '/v1/tuf/repositories/{repositoryId}/timestamp/{version}',
  request: { params: TufMetadataVersionParamsSchema },
  responses: { 200: metadataResponse(), ...readErrorResponses },
});

const mirrorsLatestRoute = createRoute({
  method: 'get',
  path: '/v1/tuf/repositories/{repositoryId}/mirrors',
  request: { params: TufRepositoryParamsSchema },
  responses: { 200: metadataResponse(), ...readErrorResponses },
});

const mirrorsVersionRoute = createRoute({
  method: 'get',
  path: '/v1/tuf/repositories/{repositoryId}/mirrors/{version}',
  request: { params: TufMetadataVersionParamsSchema },
  responses: { 200: metadataResponse(), ...readErrorResponses },
});

const targetBytesRoute = createRoute({
  method: 'get',
  path: '/v1/tuf/repositories/{repositoryId}/target-content/{targetPath}',
  request: { params: TufTargetContentParamsSchema },
  responses: { 200: metadataResponse(), ...readErrorResponses },
});

const verifyTargetRoute = createRoute({
  method: 'get',
  path: '/v1/tuf/repositories/{repositoryId}/verify/{targetPath}',
  request: { params: TufVerifyTargetParamsSchema },
  responses: {
    200: { content: { 'application/json': { schema: TufTargetVerificationSchema } }, description: 'Opt-in TUF target verification verdict (read-only)' },
    ...readErrorResponses,
  },
});

const repositoryMetadataRoute = createRoute({
  method: 'get',
  path: '/v1/tuf/repositories/{repositoryId}/repository/metadata/{filename}',
  request: { params: TufRepositoryMetadataParamsSchema },
  responses: { 200: metadataResponse(), ...readErrorResponses },
});

const repositoryTargetRoute = createRoute({
  method: 'get',
  path: '/v1/tuf/repositories/{repositoryId}/repository/targets/{filename}',
  request: { params: TufRepositoryTargetParamsSchema },
  responses: { 200: metadataResponse(), ...readErrorResponses },
});

export function registerTufRoutes(
  app: OpenAPIHono<AppEnv>,
  deps: { tuf: TufMetadataService; audit: AuditPublisher; env: Env },
) {
  app.openapi(bootstrapRoute, (c) => handleWrite(c, deps, 'bootstrap'));
  app.openapi(rootWriteRoute, (c) => handleWrite(c, deps, 'root'));
  app.openapi(targetsWriteRoute, (c) => handleWrite(c, deps, 'targets'));
  app.openapi(delegatedTargetsWriteRoute, (c) => handleWrite(c, deps, 'delegated'));
  app.openapi(snapshotWriteRoute, (c) => handleWrite(c, deps, 'snapshot'));
  app.openapi(timestampWriteRoute, (c) => handleWrite(c, deps, 'timestamp'));
  app.openapi(timestampRenewRoute, async (c) => await handleTimestampRenewal(c, deps));
  app.openapi(mirrorsWriteRoute, (c) => handleWrite(c, deps, 'mirrors'));

  app.openapi(statusRoute, async (c) => {
    try {
      return c.json(await deps.tuf.getStatus(c.req.valid('param').repositoryId), 200);
    } catch (err) {
      return errorResponse(c, err);
    }
  });

  app.openapi(rootLatestRoute, async (c) => await handleMetadataRead(c, deps, {
    repository_id: c.req.valid('param').repositoryId,
    role: 'root',
  }));
  app.openapi(rootVersionRoute, async (c) => await handleMetadataRead(c, deps, {
    repository_id: c.req.valid('param').repositoryId,
    role: 'root',
    version: c.req.valid('param').version,
  }));
  app.openapi(targetsLatestRoute, async (c) => await handleMetadataRead(c, deps, {
    repository_id: c.req.valid('param').repositoryId,
    role: 'targets',
  }));
  app.openapi(targetsVersionRoute, async (c) => await handleMetadataRead(c, deps, {
    repository_id: c.req.valid('param').repositoryId,
    role: 'targets',
    version: c.req.valid('param').version,
  }));
  app.openapi(delegatedTargetsLatestRoute, async (c) => await handleMetadataRead(c, deps, {
    repository_id: c.req.valid('param').repositoryId,
    role: 'targets',
    role_name: c.req.valid('param').roleName,
  }));
  app.openapi(delegatedTargetsVersionRoute, async (c) => await handleMetadataRead(c, deps, {
    repository_id: c.req.valid('param').repositoryId,
    role: 'targets',
    role_name: c.req.valid('param').roleName,
    version: c.req.valid('param').version,
  }));
  app.openapi(snapshotLatestRoute, async (c) => await handleMetadataRead(c, deps, {
    repository_id: c.req.valid('param').repositoryId,
    role: 'snapshot',
  }));
  app.openapi(snapshotVersionRoute, async (c) => await handleMetadataRead(c, deps, {
    repository_id: c.req.valid('param').repositoryId,
    role: 'snapshot',
    version: c.req.valid('param').version,
  }));
  app.openapi(timestampLatestRoute, async (c) => await handleMetadataRead(c, deps, {
    repository_id: c.req.valid('param').repositoryId,
    role: 'timestamp',
  }));
  app.openapi(timestampVersionRoute, async (c) => await handleMetadataRead(c, deps, {
    repository_id: c.req.valid('param').repositoryId,
    role: 'timestamp',
    version: c.req.valid('param').version,
  }));
  app.openapi(mirrorsLatestRoute, async (c) => await handleMetadataRead(c, deps, {
    repository_id: c.req.valid('param').repositoryId,
    role: 'mirrors',
  }));
  app.openapi(mirrorsVersionRoute, async (c) => await handleMetadataRead(c, deps, {
    repository_id: c.req.valid('param').repositoryId,
    role: 'mirrors',
    version: c.req.valid('param').version,
  }));

  app.openapi(targetBytesRoute, async (c) => {
    const { repositoryId, targetPath } = c.req.valid('param');
    try {
      const target = await deps.tuf.getTargetBytes({ repository_id: repositoryId, target_path: targetPath });
      return metadataBytes(c, target.text, target.target_sha256, target.length);
    } catch (err) {
      return errorResponse(c, err);
    }
  });

  app.openapi(verifyTargetRoute, async (c) => {
    const { repositoryId, targetPath } = c.req.valid('param');
    try {
      return c.json(await deps.tuf.verifyTarget({ repository_id: repositoryId, target_path: targetPath }), 200);
    } catch (err) {
      return errorResponse(c, err);
    }
  });

  app.openapi(repositoryMetadataRoute, async (c) => {
    const { repositoryId, filename } = c.req.valid('param');
    try {
      const metadata = await deps.tuf.getRepositoryMetadata({ repository_id: repositoryId, filename });
      return metadataBytes(c, metadata.text, metadata.details.document_sha256, metadata.details.length, metadata.filename);
    } catch (err) {
      return errorResponse(c, err);
    }
  });

  app.openapi(repositoryTargetRoute, async (c) => {
    const { repositoryId, filename } = c.req.valid('param');
    return await handleRepositoryTargetRead(c, deps, repositoryId, filename);
  });

  // Standard TUF updaters request nested consistent-snapshot target filenames
  // as literal slash-separated path segments (for example
  // nested/dir/<sha256>.file.json) rather than one %2F-encoded segment. Keep
  // the OpenAPI single-segment route above for documented clients and accept
  // the standard multi-segment request form here.
  app.get('/v1/tuf/repositories/:repositoryId/repository/targets/:filename{.+}', async (c) => {
    return await handleRepositoryTargetRead(
      c,
      deps,
      c.req.param('repositoryId') ?? '',
      c.req.param('filename') ?? '',
    );
  });
}

async function handleRepositoryTargetRead(
  c: Context<AppEnv>,
  deps: { tuf: TufMetadataService; audit: AuditPublisher; env: Env },
  repositoryId: string,
  filename: string,
) {
  try {
    const target = await deps.tuf.getRepositoryTargetBytes({ repository_id: repositoryId, filename });
    return metadataBytes(c, target.text, target.target_sha256, target.length, target.filename);
  } catch (err) {
    return errorResponse(c, err);
  }
}

async function handleTimestampRenewal(
  c: Context<AppEnv>,
  deps: { tuf: TufMetadataService; audit: AuditPublisher; env: Env },
) {
  const repositoryId = c.req.param('repositoryId') ?? '';
  const parsedBody = TufTimestampRenewalInputSchema.safeParse(
    await c.req.json().catch(() => undefined),
  );
  if (!parsedBody.success) {
    return c.json(
      {
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Invalid TUF timestamp renewal request body.',
        },
      },
      400,
    );
  }
  const body = parsedBody.data;
  const principal = c.get('principal');
  if (!principal) {
    return c.json(
      { error: { code: 'AUTH_UNAUTHENTICATED', message: 'Authentication is required.' } },
      401,
    );
  }
  const auditInput = {
    repository_id: repositoryId,
    ...(body.min_remaining_seconds !== undefined
      ? { min_remaining_seconds: body.min_remaining_seconds }
      : {}),
    ...(body.lifetime_seconds !== undefined
      ? { lifetime_seconds: body.lifetime_seconds }
      : {}),
  };
  try {
    const result = await deps.tuf.renewTimestamp({
      repository_id: repositoryId,
      actor: principal.id,
      request_id: c.get('requestId'),
      ...(body.min_remaining_seconds !== undefined
        ? { min_remaining_seconds: body.min_remaining_seconds }
        : {}),
      ...(body.lifetime_seconds !== undefined
        ? { lifetime_seconds: body.lifetime_seconds }
        : {}),
    });
    await auditApiWrite({
      audit: deps.audit,
      request_id: c.get('requestId'),
      client_name: c.req.header('X-Agent-Client') ?? 'unknown',
      principal,
      path: c.req.path,
      method: 'POST',
      raw_input: {
        ...auditInput,
        ...(result.signer
          ? {
              signer_request_id: result.signer.request_id,
              signer_key_refs: result.signer.key_refs,
              signer_algorithms: result.signer.algorithms,
              ...(result.signer.signed_at ? { signer_signed_at: result.signer.signed_at } : {}),
            }
          : {}),
      },
      policy_effect: 'allow',
      policy_reason: result.skipped
        ? 'timestamp_fresh'
        : result.created === false
          ? 'idempotent'
          : 'created',
    });
    return c.json(result, result.created === true ? 201 : 200);
  } catch (err) {
    const mapped = mapTufError(err);
    await auditApiWrite({
      audit: deps.audit,
      request_id: c.get('requestId'),
      client_name: c.req.header('X-Agent-Client') ?? 'unknown',
      principal,
      path: c.req.path,
      method: 'POST',
      raw_input: auditInput,
      policy_effect: 'deny',
      policy_reason: mapped.code,
      error_code: mapped.code,
    });
    return c.json({ error: { code: mapped.code, message: mapped.message } }, mapped.status);
  }
}

function revocationAuthorityFor(principal: Principal, env: Env): TufRevocationAuthority {
  const canRevokeSkillScope =
    principal.type !== 'api_key' ||
    keyHasWriteScope({ scopes: principal.scopes, required: 'skills:write' });
  const canRevokeAgentScope =
    principal.type !== 'api_key' ||
    keyHasWriteScope({ scopes: principal.scopes, required: 'agents:write' });
  const namespaceEnforcement = env.REGISTRY_NAMESPACE_ENFORCEMENT === true;
  const configured = normalizeNamespaceIds([
    GLOBAL_NAMESPACE,
    ...(env.REGISTRY_NAMESPACES ?? GLOBAL_NAMESPACE).split(',').map((entry) => entry.trim()),
  ]);
  if (!namespaceEnforcement) {
    return {
      can_revoke_skill: canRevokeSkillScope,
      can_revoke_agent: canRevokeAgentScope,
      namespace_enforcement: false,
      allowed_namespaces: [],
    };
  }
  const allowedNamespaces = isPlatformNamespaceAdmin(principal)
    ? configured
    : (() => {
        const grants = writerNamespacesFor(principal);
        return configured.filter((namespace) => grants.includes(namespace));
      })();
  return {
    can_revoke_skill: canRevokeSkillScope,
    can_revoke_agent: canRevokeAgentScope,
    namespace_enforcement: true,
    allowed_namespaces: allowedNamespaces,
  };
}

async function handleWrite(
  c: Context<AppEnv>,
  deps: { tuf: TufMetadataService; audit: AuditPublisher; env: Env },
  action: 'bootstrap' | 'root' | 'targets' | 'delegated' | 'snapshot' | 'timestamp' | 'mirrors',
) {
  const repositoryId = c.req.param('repositoryId')!;
  const roleName = action === 'delegated' ? c.req.param('roleName')! : undefined;
  const document = new Uint8Array(await c.req.arrayBuffer().catch(() => new ArrayBuffer(0)));
  const documentSha256 = createHash('sha256').update(document).digest('hex');
  const auditInput = {
    repository_id: repositoryId,
    ...(roleName !== undefined ? { role_name: roleName } : {}),
    document_sha256: documentSha256,
    document_length: document.byteLength,
  };
  const principal = c.get('principal');
  if (!principal) {
    return c.json({ error: { code: 'AUTH_UNAUTHENTICATED', message: 'Authentication is required.' } }, 401);
  }
  const input = {
    repository_id: repositoryId,
    document,
    actor: principal.id,
    request_id: c.get('requestId'),
    revocation_authority: revocationAuthorityFor(principal, deps.env),
    ...(roleName !== undefined ? { role_name: roleName } : {}),
  };
  let result: TufMetadataAccepted;
  try {
    result = action === 'bootstrap'
      ? await deps.tuf.bootstrap(input)
      : action === 'root'
        ? await deps.tuf.submitRoot(input)
        : action === 'targets'
          ? await deps.tuf.submitTargets(input)
          : action === 'delegated'
            ? await deps.tuf.submitDelegatedTargets({ ...input, role_name: roleName! })
            : action === 'snapshot'
              ? await deps.tuf.submitSnapshot(input)
              : action === 'timestamp'
                ? await deps.tuf.submitTimestamp(input)
                : await deps.tuf.submitMirrors(input);
  } catch (err) {
    const mapped = err instanceof RegistryCoreError && err.code === 'TUF_AUTO_REVOCATION_FORBIDDEN'
      ? { status: 403 as const, code: err.code, message: err.message }
      : mapTufError(err);
    const metadataAccepted = err instanceof TufAutoRevocationError && err.metadata_accepted;
    if (metadataAccepted) {
      // The immutable metadata claim was committed before revocation failed;
      // record the request as accepted (with pending revocation evidence)
      // rather than misreporting the trust mutation as denied.
      try {
        await auditApiWrite({
          audit: deps.audit,
          request_id: c.get('requestId'),
          client_name: c.req.header('X-Agent-Client') ?? 'unknown',
          principal,
          path: c.req.path,
          method: 'POST',
          raw_input: auditInput,
          policy_effect: 'allow',
          policy_reason: 'accepted_auto_revocation_failed',
          error_code: mapped.code,
        });
      } catch {
        return c.json({
          error: {
            code: 'TUF_AUDIT_DELIVERY_FAILED',
            message: 'TUF metadata was accepted, but automatic revocation and audit delivery failed. Retrying this request or any later TUF write for this repository is safe and idempotent.',
          },
        }, 500);
      }
    } else {
      await auditApiWrite({
        audit: deps.audit,
        request_id: c.get('requestId'),
        client_name: c.req.header('X-Agent-Client') ?? 'unknown',
        principal,
        path: c.req.path,
        method: 'POST',
        raw_input: auditInput,
        policy_effect: 'deny',
        policy_reason: mapped.code,
        error_code: mapped.code,
      });
    }
    return c.json({ error: { code: mapped.code, message: mapped.message } }, mapped.status);
  }

  // Once the immutable claim is accepted, an audit-delivery failure must not
  // be misreported as a rejected trust mutation. The claim itself records the
  // actor/request ID, and an exact retry is safe and idempotent.
  try {
    await auditApiWrite({
      audit: deps.audit,
      request_id: c.get('requestId'),
      client_name: c.req.header('X-Agent-Client') ?? 'unknown',
      principal,
      path: c.req.path,
      method: 'POST',
      raw_input: auditInput,
      policy_effect: 'allow',
      policy_reason: result.created ? 'created' : 'idempotent',
    });
  } catch {
    return c.json({
      error: {
        code: 'TUF_AUDIT_DELIVERY_FAILED',
        message: 'TUF metadata was accepted, but audit delivery failed. Retrying this exact request is safe and idempotent.',
      },
    }, 500);
  }
  return c.json(result, result.created ? 201 : 200);
}

async function handleMetadataRead(
  c: Context<AppEnv>,
  deps: { tuf: TufMetadataService; audit: AuditPublisher },
  input: { repository_id: string; role: TufRole; version?: number; role_name?: string },
) {
  try {
    const metadata = await deps.tuf.getMetadata(input);
    return metadataBytes(
      c,
      metadata.text,
      metadata.details.document_sha256,
      metadata.details.length,
    );
  } catch (err) {
    return errorResponse(c, err);
  }
}

function metadataBytes(
  c: Context<AppEnv>,
  text: string,
  sha256: string,
  length: number,
  tufFilename?: string,
) {
  c.header('content-type', 'application/json');
  c.header('content-digest', `sha-256=:${Buffer.from(sha256, 'hex').toString('base64')}:`);
  c.header('x-signet-digest-verified', 'true');
  c.header('content-length', String(length));
  if (tufFilename !== undefined) c.header('x-signet-tuf-filename', tufFilename);
  // This is a byte-preserving JSON transport, not Hono's reserializing JSON
  // responder (which would change the CAS bytes).
  return c.body(text, 200) as never;
}

function errorResponse(c: Context<AppEnv>, err: unknown) {
  const mapped = mapTufError(err);
  return c.json({ error: { code: mapped.code, message: mapped.message } }, mapped.status);
}

function mapTufError(err: unknown): { status: 400 | 404 | 409 | 413 | 500 | 502 | 503; code: string; message: string } {
  if (err instanceof RegistryCoreError) {
    if (err.code === 'TUF_DISABLED' || err.code === 'TUF_BOOTSTRAP_NOT_CONFIGURED' || err.code === 'TUF_REPOSITORY_NOT_BOOTSTRAPPED' || err.code === 'TUF_SIGNER_NOT_CONFIGURED') {
      return { status: 503, code: err.code, message: err.message };
    }
    if (
      err.code === 'TUF_SIGNER_UNAVAILABLE' ||
      err.code === 'TUF_SIGNER_TIMEOUT' ||
      err.code === 'TUF_SIGNER_RESPONSE_INVALID'
    ) {
      return { status: 502, code: err.code, message: err.message };
    }
    if (
      err.code === 'TUF_METADATA_NOT_FOUND' ||
      err.code === 'TUF_TARGET_NOT_FOUND' ||
      err.code === 'TUF_PUBLICATION_NOT_FOUND' ||
      err.code === 'TUF_SNAPSHOT_METADATA_NOT_FOUND' ||
      err.code === 'TUF_TIMESTAMP_METADATA_NOT_FOUND' ||
      err.code === 'TUF_DELEGATED_METADATA_NOT_FOUND'
    ) {
      return { status: 404, code: err.code, message: err.message };
    }
    if (err.code === 'TUF_STATE_INVALID') return { status: 500, code: err.code, message: 'TUF repository state is invalid.' };
    if (
      err.code === 'TUF_AUTO_REVOCATION_FAILED' ||
      err.code === 'TUF_AUTO_REVOCATION_PENDING_FAILED'
    ) {
      return { status: 500, code: err.code, message: err.message };
    }
    if (err.code === 'TUF_DOCUMENT_TOO_LARGE') return { status: 413, code: err.code, message: err.message };
    if (
      err.code === 'TUF_REPOSITORY_ALREADY_BOOTSTRAPPED' ||
      err.code === 'TUF_PQC_THRESHOLD_NOT_MET' ||
      err.code.startsWith('TUF_THRESHOLD_') ||
      err.code.startsWith('TUF_VERSION_') ||
      err.code === 'TUF_TARGETS_ROOT_MISMATCH' ||
      err.code === 'TUF_TARGETS_EXPIRY_INVALID' ||
      err.code === 'TUF_SNAPSHOT_ROLE_NOT_CONFIGURED' ||
      err.code === 'TUF_TIMESTAMP_ROLE_NOT_CONFIGURED' ||
      err.code === 'TUF_SNAPSHOT_ROOT_MISMATCH' ||
      err.code === 'TUF_TIMESTAMP_ROOT_MISMATCH' ||
      err.code === 'TUF_SNAPSHOT_TARGETS_MISMATCH' ||
      err.code === 'TUF_TIMESTAMP_SNAPSHOT_MISMATCH' ||
      err.code === 'TUF_SNAPSHOT_EXPIRY_INVALID' ||
      err.code === 'TUF_TIMESTAMP_EXPIRY_INVALID' ||
      err.code === 'TUF_MIRRORS_ROLE_NOT_CONFIGURED' ||
      err.code === 'TUF_MIRRORS_ROOT_MISMATCH' ||
      err.code === 'TUF_MIRRORS_EXPIRY_INVALID' ||
      err.code === 'TUF_CONSISTENT_SNAPSHOT_DOWNGRADE' ||
      err.code === 'TUF_DELEGATED_ROLE_NOT_AUTHORIZED' ||
      err.code === 'TUF_DELEGATED_ROLE_MISMATCH' ||
      err.code === 'TUF_DELEGATED_ROOT_MISMATCH' ||
      err.code === 'TUF_DELEGATED_EXPIRY_INVALID' ||
      err.code === 'TUF_TARGETS_ROLE_MISMATCH' ||
      err.code === 'TUF_DELEGATION_ROLE_AMBIGUOUS' ||
      err.code === 'TUF_DELEGATION_DEPTH_EXCEEDED' ||
      err.code === 'TUF_DELEGATION_ROLE_LIMIT' ||
      err.code === 'TUF_DELEGATION_CYCLE' ||
      err.code === 'TUF_SNAPSHOT_ROLE_SET_MISMATCH' ||
      err.code === 'TUF_SNAPSHOT_DELEGATED_MISMATCH' ||
      err.code === 'TUF_TARGET_LENGTH_MISMATCH' ||
      err.code === 'TUF_TARGET_DIGEST_MISMATCH' ||
      err.code.startsWith('TUF_ARTIFACT_') ||
      err.code.startsWith('TUF_PUBLICATION_') ||
      err.code === 'TUF_BOOTSTRAP_DIGEST_MISMATCH' ||
      err.code === 'TUF_ROOT_EXPIRED' ||
      err.code === 'TUF_METADATA_EXPIRED' ||
      err.code === 'TUF_ROOT_EXPIRY_REGRESSION' ||
      err.code === 'TUF_TIMESTAMP_RENEWAL_BLOCKED'
    ) {
      return { status: 409, code: err.code, message: err.message };
    }
    if (err.code.startsWith('TUF_')) return { status: 400, code: err.code, message: err.message };
    return { status: 500, code: err.code, message: err.message };
  }
  return { status: 500, code: 'INTERNAL_ERROR', message: 'Internal error.' };
}
