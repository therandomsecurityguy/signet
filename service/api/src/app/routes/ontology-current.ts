import type { OpenAPIHono } from '@hono/zod-openapi';
import { createRoute } from '@hono/zod-openapi';

import type { AuditPublisher } from '../../application/ports/audit-publisher.js';
import type { OntologyPackageUseCase } from '../../application/usecases/ontology-packages.js';
import {
  CreateOntologyCurrentInputSchema,
  CreateOntologyCurrentOutputSchema,
  ListOntologyCurrentOutputSchema,
} from '../../contracts/ontology-current.js';
import { ErrorResponseSchema } from '../../contracts/error.js';
import { ApiError } from '../../domain/errors/api-error.js';
import { RegistryCoreError } from '../../../../registry/application/errors/registry-core-error.js';
import type { AppEnv } from '../server.js';
import { auditApiWrite } from './audit.js';

const listOntologyCurrentRoute = createRoute({
  method: 'get',
  path: '/v1/ontology-current',
  responses: {
    200: { content: { 'application/json': { schema: ListOntologyCurrentOutputSchema } }, description: 'List current ontology declarations' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

const createOntologyCurrentRoute = createRoute({
  method: 'post',
  path: '/v1/ontology-current',
  request: { body: { content: { 'application/json': { schema: CreateOntologyCurrentInputSchema } } } },
  responses: {
    200: { content: { 'application/json': { schema: CreateOntologyCurrentOutputSchema } }, description: 'Declaration replay (idempotent)' },
    201: { content: { 'application/json': { schema: CreateOntologyCurrentOutputSchema } }, description: 'Ontology declaration recorded' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid ontology declaration payload' },
    401: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Authentication required' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Ontology package not found' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Ontology declaration conflict' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

export function registerOntologyCurrentRoutes(
  app: OpenAPIHono<AppEnv>,
  deps: {
    ontologyPackages: OntologyPackageUseCase;
    audit: AuditPublisher;
  },
) {
  app.openapi(listOntologyCurrentRoute, async (c) => {
    try {
      return c.json(await deps.ontologyPackages.listCurrent(), 200);
    } catch {
      return c.json({ error: { code: 'INTERNAL_ERROR', message: 'Internal error.' } }, 500);
    }
  });

  app.openapi(createOntologyCurrentRoute, async (c) => {
    const principal = c.get('principal');
    if (!principal) {
      return c.json({ error: { code: 'AUTH_UNAUTHENTICATED', message: 'Authentication is required.' } }, 401);
    }

    const raw = await c.req.json().catch(() => undefined);
    const parsed = CreateOntologyCurrentInputSchema.safeParse(raw);
    if (!parsed.success) {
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
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid ontology declaration payload.' } }, 400);
    }

    try {
      const result = await deps.ontologyPackages.declareCurrent(parsed.data, {
        id: principal.id,
        type: principal.type,
      });
      await auditApiWrite({
        audit: deps.audit,
        request_id: c.get('requestId'),
        client_name: c.req.header('X-Agent-Client') ?? 'unknown',
        principal,
        path: c.req.path,
        method: 'POST',
        raw_input: parsed.data,
        policy_effect: 'allow',
        policy_reason: result.created ? 'created' : 'idempotent',
      });
      return c.json(result, result.created ? 201 : 200);
    } catch (err) {
      const apiError = toOntologyCurrentApiError(err);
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
      return c.json(
        { error: { code: apiError.code, message: apiError.message } },
        apiError.httpStatus as 400 | 404 | 409 | 500,
      );
    }
  });
}

function toOntologyCurrentApiError(err: unknown): ApiError {
  if (err instanceof RegistryCoreError) {
    switch (err.code) {
      case 'ONTOLOGY_CURRENT_INVALID':
      case 'ONTOLOGY_PACKAGE_INVALID':
        return new ApiError(err.code, 400, err.message);
      case 'ONTOLOGY_CURRENT_CONFLICT':
        return new ApiError(err.code, 409, err.message);
      case 'ONTOLOGY_PACKAGE_NOT_FOUND':
        return new ApiError(err.code, 404, err.message);
      default:
        return new ApiError(err.code, 500, err.message);
    }
  }
  if (err instanceof ApiError) return err;
  return new ApiError('INTERNAL_ERROR', 500, 'Internal error.');
}
