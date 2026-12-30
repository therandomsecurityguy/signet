import { createHash } from 'node:crypto';

import type { Context, MiddlewareHandler } from 'hono';
import { HTTPException } from 'hono/http-exception';
import type { OpenAPIHono } from '@hono/zod-openapi';
import { createRoute } from '@hono/zod-openapi';
import { z } from 'zod';

import type { AuditPublisher } from '../../application/ports/audit-publisher.js';
import type { CompileUseCase, DeFactoTermsUseCase } from '../../application/usecases/compile.js';
import { ApiError } from '../../domain/errors/api-error.js';
import { RegistryCoreError } from '../../../../registry/application/errors/registry-core-error.js';
import { CompileSkillInputSchema, ReviewDeFactoTermInputSchema } from '../../contracts/compile.js';
import {
  AnalyzeDeFactoTermsQuerySchema,
  CreateDeFactoObservationsInputSchema,
  DeFactoObservationReceiptSchema,
  DeFactoTermDetailsSchema,
  DeFactoVocabularyAnalysisSchema,
  ListDeFactoTermsOutputSchema,
  ListDeFactoTermsQuerySchema,
} from '../../contracts/de-facto-terms.js';
import { ErrorResponseSchema } from '../../contracts/error.js';
import { NamespaceHeadersSchema } from '../../contracts/namespace.js';
import type { AppEnv } from '../server.js';
import { auditApiWrite } from './audit.js';

const compileSkillRoute = createRoute({
  method: 'post',
  path: '/v1/compile/skill',
  request: {
    headers: NamespaceHeadersSchema,
    body: { content: { 'application/json': { schema: CompileSkillInputSchema } } },
  },
  responses: {
    200: { content: { 'application/json': { schema: z.any() } }, description: 'Compiled skill' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid compile payload' },
    403: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Write scope or namespace denied' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Not found' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Conflict' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

const listDeFactoTermsRoute = createRoute({
  method: 'get',
  path: '/v1/de-facto-terms',
  request: {
    query: ListDeFactoTermsQuerySchema,
  },
  responses: {
    200: {
      content: { 'application/json': { schema: ListDeFactoTermsOutputSchema } },
      description: 'List de facto terms',
    },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid status filter' },
  },
});

const analyzeDeFactoTermsRoute = createRoute({
  method: 'get',
  path: '/v1/de-facto-terms/analysis',
  request: {
    query: AnalyzeDeFactoTermsQuerySchema,
  },
  responses: {
    200: {
      content: { 'application/json': { schema: DeFactoVocabularyAnalysisSchema } },
      description: 'Read-only corpus analysis of capability claims and bounded runtime observations against resolved skill-area ontologies',
    },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid query parameters' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

// Request bodies are allowlisted and bounded to 50 observations; cap raw
// bytes before JSON parsing so oversized/unknown payloads are refused without
// buffering them in full.
const DE_FACTO_OBSERVATION_REQUEST_BODY_MAX_BYTES = 128 * 1024;

const captureDeFactoObservationBody: MiddlewareHandler<AppEnv> = async (c, next) => {
  const reader = c.req.raw.body?.getReader();
  if (!reader) {
    cacheObservationRequestBody(c, new ArrayBuffer(0));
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
      if (length > DE_FACTO_OBSERVATION_REQUEST_BODY_MAX_BYTES) {
        await reader.cancel();
        throw new HTTPException(413, {
          message: 'De facto observation request body exceeds the byte limit.',
        });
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
  cacheObservationRequestBody(c, bytes.buffer);
  await next();
};

function cacheObservationRequestBody(c: Context<AppEnv>, body: ArrayBuffer): void {
  const cache = c.req.bodyCache as unknown as { arrayBuffer?: Promise<ArrayBuffer> };
  cache.arrayBuffer = Promise.resolve(body);
}

const recordDeFactoObservationsRoute = createRoute({
  middleware: captureDeFactoObservationBody,
  method: 'post',
  path: '/v1/de-facto-terms/observations',
  request: {
    body: {
      content: { 'application/json': { schema: CreateDeFactoObservationsInputSchema } },
      required: true,
    },
  },
  responses: {
    200: {
      content: { 'application/json': { schema: DeFactoObservationReceiptSchema } },
      description: 'Identical observation batch replay (idempotent)',
    },
    201: {
      content: { 'application/json': { schema: DeFactoObservationReceiptSchema } },
      description: 'Bounded runtime vocabulary observations recorded',
    },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid observation batch' },
    401: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Authentication required' },
    403: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'de-facto:write scope or namespace denied' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'request_id conflict' },
    413: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Observation batch exceeds the byte limit' },
    429: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Observation rate limit exceeded' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

const reviewDeFactoTermRoute = createRoute({
  method: 'post',
  path: '/v1/de-facto-terms/{term}/review',
  request: {
    // Terms are free-form claims; the URN builder strictly percent-encodes
    // them, so only length/shape sanity is enforced here.
    params: z.object({ term: z.string().min(1).max(200) }),
    body: { content: { 'application/json': { schema: ReviewDeFactoTermInputSchema } } },
  },
  responses: {
    200: { content: { 'application/json': { schema: DeFactoTermDetailsSchema } }, description: 'De facto term reviewed' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid review payload' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Not found' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Conflict' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

export function registerCompileRoutes(
  app: OpenAPIHono<AppEnv>,
  deps: {
    compile: CompileUseCase;
    deFactoTerms: DeFactoTermsUseCase;
    audit: AuditPublisher;
  },
) {
  app.openapi(compileSkillRoute, async (c) => {
    const raw = await c.req.json().catch(() => undefined);
    const parsed = CompileSkillInputSchema.safeParse(raw);
    const principal = c.get('principal');

    if (!parsed.success) {
      if (principal) {
        await auditApiWrite({
          audit: deps.audit,
          request_id: c.get('requestId'),
          client_name: c.req.header('X-Agent-Client') ?? 'unknown',
          principal,
          path: c.req.path,
          method: 'POST',
          raw_input: raw,
          policy_effect: 'deny',
          policy_reason: 'validation_error',
          error_code: 'VALIDATION_ERROR',
        });
      }
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid compile payload.' } }, 400);
    }

    const namespace = c.get('namespace');
    const auditInput = namespace ? { ...parsed.data, namespace_id: namespace } : parsed.data;
    try {
      const result = await deps.compile.compileSkill(parsed.data, namespace ? { namespace_id: namespace } : undefined);
      if (principal) {
        await auditApiWrite({
          audit: deps.audit,
          request_id: c.get('requestId'),
          client_name: c.req.header('X-Agent-Client') ?? 'unknown',
          principal,
          path: c.req.path,
          method: 'POST',
          raw_input: auditInput,
          policy_effect: 'allow',
          policy_reason: 'operation_completed',
        });
      }
      return c.json(result, 200);
    } catch (err) {
      const apiError = toCompileApiError(err);
      if (principal) {
        await auditApiWrite({
          audit: deps.audit,
          request_id: c.get('requestId'),
          client_name: c.req.header('X-Agent-Client') ?? 'unknown',
          principal,
          path: c.req.path,
          method: 'POST',
          raw_input: auditInput,
          policy_effect: 'deny',
          policy_reason: apiError.code,
          error_code: apiError.code,
        });
      }
      return c.json({ error: { code: apiError.code, message: apiError.message } }, apiError.httpStatus as 400 | 404 | 409 | 500);
    }
  });

  app.openapi(listDeFactoTermsRoute, async (c) => {
    const status = c.req.query('status');
    if (status && status !== 'candidate' && status !== 'promoted' && status !== 'rejected') {
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid status filter.' } }, 400);
    }
    return c.json(await deps.deFactoTerms.list(status ? { status: status as 'candidate' | 'promoted' | 'rejected' } : undefined), 200);
  });

  app.openapi(analyzeDeFactoTermsRoute, async (c) => {
    const parsed = AnalyzeDeFactoTermsQuerySchema.safeParse(c.req.query());
    if (!parsed.success) {
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid de facto analysis query parameters.' } }, 400);
    }
    try {
      return c.json(
        await deps.deFactoTerms.analyze({
          ...(parsed.data.ontology_version !== undefined
            ? { ontology_version: parsed.data.ontology_version }
            : {}),
          ...(parsed.data.origin !== undefined ? { origin: parsed.data.origin } : {}),
          ...(parsed.data.since !== undefined ? { since: parsed.data.since } : {}),
          ...(parsed.data.until !== undefined ? { until: parsed.data.until } : {}),
          ...(parsed.data.window_days !== undefined
            ? { window_days: parsed.data.window_days }
            : {}),
        }),
        200,
      );
    } catch (err) {
      const apiError = toCompileApiError(err);
      if (apiError.httpStatus === 400) {
        return c.json({ error: { code: apiError.code, message: apiError.message } }, 400);
      }
      return c.json({ error: { code: apiError.code, message: apiError.message } }, 500);
    }
  });

  app.openapi(recordDeFactoObservationsRoute, async (c) => {
    const principal = c.get('principal');
    if (!principal) {
      return c.json({ error: { code: 'AUTH_UNAUTHENTICATED', message: 'Authentication is required.' } }, 401);
    }
    const raw = await c.req.json().catch(() => undefined);
    const parsed = CreateDeFactoObservationsInputSchema.safeParse(raw);
    const safeInputSummary = summarizeObservationPayloadForAudit(raw);
    if (!parsed.success) {
      await auditApiWrite({
        audit: deps.audit,
        request_id: c.get('requestId'),
        client_name: c.req.header('X-Agent-Client') ?? 'unknown',
        principal,
        path: c.req.path,
        method: 'POST',
        raw_input: safeInputSummary,
        policy_effect: 'deny',
        policy_reason: 'validation_error',
        error_code: 'VALIDATION_ERROR',
      });
      return c.json(
        { error: { code: 'VALIDATION_ERROR', message: 'Invalid de facto observation payload.' } },
        400,
      );
    }
    // Pseudonymous stable attribution: API-key rotation preserves key_id;
    // human principals contribute an irreversible SHA-256 reference. Raw
    // principal id/email/token stays only in authenticated audit storage and
    // never enters graph nodes or CAS.
    const actorRef = createHash('sha256')
      .update(`${principal.type}:${principal.id}`, 'utf8')
      .digest('hex');
    try {
      const result = await deps.deFactoTerms.observe({
        actor_type: principal.type,
        actor_ref: actorRef,
        ...(parsed.data.request_id ? { request_id: parsed.data.request_id } : {}),
        observations: parsed.data.observations,
      });
      await auditApiWrite({
        audit: deps.audit,
        request_id: c.get('requestId'),
        client_name: c.req.header('X-Agent-Client') ?? 'unknown',
        principal,
        path: c.req.path,
        method: 'POST',
        raw_input: {
          observation_count: parsed.data.observations.length,
          accepted: result.accepted,
          dropped: result.dropped,
          dropped_reasons: result.dropped_reasons,
          terms_recorded: result.terms_recorded,
          request_id_present: Boolean(parsed.data.request_id),
          created: result.created,
        },
        policy_effect: 'allow',
        policy_reason: result.created ? 'recorded' : 'idempotent',
      });
      return c.json(result, result.created ? 201 : 200);
    } catch (err) {
      const apiError = toCompileApiError(err);
      await auditApiWrite({
        audit: deps.audit,
        request_id: c.get('requestId'),
        client_name: c.req.header('X-Agent-Client') ?? 'unknown',
        principal,
        path: c.req.path,
        method: 'POST',
        raw_input: safeInputSummary,
        policy_effect: 'deny',
        policy_reason: apiError.code,
        error_code: apiError.code,
      });
      if (apiError.httpStatus === 400) {
        return c.json({ error: { code: apiError.code, message: apiError.message } }, 400);
      }
      if (apiError.httpStatus === 409) {
        return c.json({ error: { code: apiError.code, message: apiError.message } }, 409);
      }
      return c.json({ error: { code: apiError.code, message: apiError.message } }, 500);
    }
  });

  app.openapi(reviewDeFactoTermRoute, async (c) => {
    const raw = await c.req.json().catch(() => undefined);
    const parsed = ReviewDeFactoTermInputSchema.safeParse(raw);
    const term = c.req.param('term');
    const principal = c.get('principal');

    if (!parsed.success || !term) {
      if (principal) {
        await auditApiWrite({
          audit: deps.audit,
          request_id: c.get('requestId'),
          client_name: c.req.header('X-Agent-Client') ?? 'unknown',
          principal,
          path: c.req.path,
          method: 'POST',
          raw_input: raw,
          policy_effect: 'deny',
          policy_reason: 'validation_error',
          error_code: 'VALIDATION_ERROR',
        });
      }
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid de facto term review payload.' } }, 400);
    }

    try {
      const result = await deps.deFactoTerms.review({ term, ...parsed.data });
      if (principal) {
        await auditApiWrite({
          audit: deps.audit,
          request_id: c.get('requestId'),
          client_name: c.req.header('X-Agent-Client') ?? 'unknown',
          principal,
          path: c.req.path,
          method: 'POST',
          raw_input: parsed.data,
          policy_effect: 'allow',
          policy_reason: 'operation_completed',
        });
      }
      return c.json(result, 200);
    } catch (err) {
      const apiError = toCompileApiError(err);
      if (principal) {
        await auditApiWrite({
          audit: deps.audit,
          request_id: c.get('requestId'),
          client_name: c.req.header('X-Agent-Client') ?? 'unknown',
          principal,
          path: c.req.path,
          method: 'POST',
          raw_input: parsed.data,
          policy_effect: 'deny',
          policy_reason: apiError.code,
          error_code: apiError.code,
        });
      }
      return c.json({ error: { code: apiError.code, message: apiError.message } }, apiError.httpStatus as 400 | 404 | 409 | 500);
    }
  });
}

function summarizeObservationPayloadForAudit(raw: unknown): Record<string, unknown> {
  const record =
    raw && typeof raw === 'object' && !Array.isArray(raw)
      ? (raw as Record<string, unknown>)
      : null;
  const observations =
    record && Array.isArray(record['observations']) ? record['observations'] : [];
  return {
    observation_count: Math.min(observations.length, 1_000),
    request_id_present: typeof record?.['request_id'] === 'string',
    payload_present: raw !== undefined,
  };
}

function toCompileApiError(err: unknown): ApiError {
  if (err instanceof RegistryCoreError) {
    switch (err.code) {
      case 'SEMANTIC_COMPILE_INVALID':
      case 'NAMESPACE_INVALID':
      case 'DEFACTO_TERM_PROMOTE_INVALID':
      case 'DEFACTO_OBSERVATION_INVALID':
      case 'DEFACTO_ANALYSIS_INVALID':
        return new ApiError(err.code, 400, err.message);
      case 'DEFACTO_TERM_NOT_FOUND':
      case 'ONTOLOGY_PACKAGE_NOT_FOUND':
        return new ApiError(err.code, 404, err.message);
      case 'DEFACTO_TERM_REVIEW_CONFLICT':
      case 'DEFACTO_TERM_PROMOTE_CONFLICT':
      case 'DEFACTO_OBSERVATION_CONFLICT':
      case 'SKILL_CREATE_CONFLICT':
      case 'ONTOLOGY_PACKAGE_CONFLICT':
        return new ApiError(err.code, 409, err.message);
      default:
        return new ApiError(err.code, 500, err.message);
    }
  }
  if (err instanceof ApiError) return err;
  return new ApiError('INTERNAL_ERROR', 500, 'Internal error.');
}
