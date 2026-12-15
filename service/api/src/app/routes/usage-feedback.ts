import { createHash } from 'node:crypto';

import type { Context } from 'hono';
import type { OpenAPIHono } from '@hono/zod-openapi';
import { createRoute } from '@hono/zod-openapi';

import type { AuditPublisher } from '../../application/ports/audit-publisher.js';
import type { UsageFeedbackUseCase } from '../../application/usecases/usage-feedback.js';
import { ApiError } from '../../domain/errors/api-error.js';
import { RegistryCoreError } from '../../../../registry/application/errors/registry-core-error.js';
import {
  CreateUsageFeedbackInputSchema,
  CreateUsageFeedbackOutputSchema,
  UsageFeedbackQuerySchema,
  UsageFeedbackSummarySchema,
} from '../../contracts/usage-feedback.js';
import { ErrorResponseSchema } from '../../contracts/error.js';
import type { AppEnv } from '../server.js';
import { auditApiWrite } from './audit.js';

const recordUsageFeedbackRoute = createRoute({
  method: 'post',
  path: '/v1/usage-feedback',
  request: { body: { content: { 'application/json': { schema: CreateUsageFeedbackInputSchema } } } },
  responses: {
    401: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Authentication required' },
    201: { content: { 'application/json': { schema: CreateUsageFeedbackOutputSchema } }, description: 'Usage feedback evidence recorded' },
    200: { content: { 'application/json': { schema: CreateUsageFeedbackOutputSchema } }, description: 'Identical report replay (idempotent)' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid feedback payload/target/time' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Exact publication version not found' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'report_id conflict or target not published' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

const getUsageFeedbackRoute = createRoute({
  method: 'get',
  path: '/v1/usage-feedback',
  request: { query: UsageFeedbackQuerySchema },
  responses: {
    200: { content: { 'application/json': { schema: UsageFeedbackSummarySchema } }, description: 'Bounded advisory feedback summary (no actor list/free text)' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid summary query' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Exact publication version not found' },
  },
});

export function registerUsageFeedbackRoutes(
  app: OpenAPIHono<AppEnv>,
  deps: { usageFeedback: UsageFeedbackUseCase; audit: AuditPublisher },
) {
  app.openapi(recordUsageFeedbackRoute, async (c) => {
    const principal = c.get('principal');
    const raw = await c.req.json().catch(() => undefined);
    const parsed = CreateUsageFeedbackInputSchema.safeParse(raw);
    if (!principal) {
      return c.json({ error: { code: 'AUTH_UNAUTHENTICATED', message: 'Authentication is required.' } }, 401);
    }
    if (!parsed.success) {
      await audit(c, deps.audit, 'deny', 'validation_error', 'VALIDATION_ERROR', raw);
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid usage feedback payload.' } }, 400);
    }
    // Pseudonymous stable attribution: API-key rotation preserves key_id;
    // human principals contribute an irreversible SHA-256 reference. Raw
    // principal id/email/token stays only in authenticated audit storage.
    const actorRef = createHash('sha256').update(`${principal.type}:${principal.id}`, 'utf8').digest('hex');
    try {
      const created = await deps.usageFeedback.record({
        ...parsed.data,
        actor_type: principal.type,
        actor_ref: actorRef,
      });
      await audit(c, deps.audit, 'allow', created.created ? 'recorded' : 'idempotent', undefined, parsed.data);
      return c.json(created, created.created ? 201 : 200);
    } catch (err) {
      const mapped = toApiError(err);
      await audit(c, deps.audit, 'deny', mapped.code, mapped.code, parsed.data);
      return c.json({ error: { code: mapped.code, message: mapped.message } }, mapped.httpStatus as 400 | 404 | 409 | 500);
    }
  });

  app.openapi(getUsageFeedbackRoute, async (c) => {
    const parsed = UsageFeedbackQuerySchema.safeParse(c.req.query());
    if (!parsed.success) {
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'publication_urn is required and window_days must be 30 or 90.' } }, 400);
    }
    const summary = await deps.usageFeedback.get({
      publication_urn: parsed.data.publication_urn,
      ...(parsed.data.window_days ? { window_days: parsed.data.window_days } : {}),
    });
    if (!summary) {
      return c.json({ error: { code: 'USAGE_FEEDBACK_PUBLICATION_NOT_FOUND', message: 'Exact publication version not found.' } }, 404);
    }
    return c.json(summary, 200);
  });
}

async function audit(
  c: Context<AppEnv>,
  publisher: AuditPublisher,
  policy_effect: 'allow' | 'deny',
  policy_reason: string,
  error_code: string | undefined,
  raw_input: unknown,
) {
  const principal = c.get('principal');
  if (!principal) return;
  await auditApiWrite({
    audit: publisher,
    request_id: c.get('requestId'),
    client_name: c.req.header('X-Agent-Client') ?? 'unknown',
    principal,
    path: c.req.path,
    method: 'POST',
    raw_input,
    policy_effect,
    policy_reason,
    ...(error_code ? { error_code } : {}),
  });
}

function toApiError(err: unknown): ApiError {
  if (err instanceof RegistryCoreError) {
    if (err.code.includes('INVALID')) return new ApiError(err.code, 400, err.message);
    if (err.code.includes('NOT_FOUND')) return new ApiError(err.code, 404, err.message);
    if (err.code.includes('CONFLICT') || err.code.includes('NOT_PUBLISHED')) return new ApiError(err.code, 409, err.message);
    return new ApiError(err.code, 500, err.message);
  }
  return new ApiError('INTERNAL_ERROR', 500, 'Internal error.');
}
