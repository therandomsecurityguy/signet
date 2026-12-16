import type { OpenAPIHono } from '@hono/zod-openapi';
import { createRoute } from '@hono/zod-openapi';
import { z } from 'zod';

import type { OntologyPackageUseCase } from '../../application/usecases/ontology-packages.js';
import { OntologyDriftQuerySchema, OntologyDriftReportSchema } from '../../contracts/ontology-drift.js';
import { ErrorResponseSchema } from '../../contracts/error.js';
import { ApiError } from '../../domain/errors/api-error.js';
import { RegistryCoreError } from '../../../../registry/application/errors/registry-core-error.js';
import { CasIntegrityError } from '../../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { AppEnv } from '../server.js';

const getOntologyDriftRoute = createRoute({
  method: 'get',
  path: '/v1/ontology-drift/{baseOntologyVersion}',
  request: {
    params: z.object({ baseOntologyVersion: z.string().min(1).max(200) }),
    query: OntologyDriftQuerySchema,
  },
  responses: {
    200: {
      content: { 'application/json': { schema: OntologyDriftReportSchema } },
      description: 'Read-only advisory ontology drift report',
    },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid ontology drift request' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Ontology package not found' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

export function registerOntologyDriftRoutes(
  app: OpenAPIHono<AppEnv>,
  deps: {
    ontologyPackages: OntologyPackageUseCase;
  },
) {
  app.openapi(getOntologyDriftRoute, async (c) => {
    const { baseOntologyVersion } = c.req.valid('param');
    const { target_ontology_version: targetOntologyVersion } = c.req.valid('query');

    try {
      const report = await deps.ontologyPackages.drift({
        base_ontology_version: baseOntologyVersion,
        ...(targetOntologyVersion ? { target_ontology_version: targetOntologyVersion } : {}),
      });
      return c.json(report, 200);
    } catch (err) {
      const apiError = toOntologyDriftApiError(err);
      return c.json({ error: { code: apiError.code, message: apiError.message } }, apiError.httpStatus as 400 | 404 | 500);
    }
  });
}

function toOntologyDriftApiError(err: unknown): ApiError {
  if (err instanceof CasIntegrityError) {
    return new ApiError('ONTOLOGY_PACKAGE_INVALID', 400, 'Ontology package CAS integrity check failed.');
  }
  if (err instanceof RegistryCoreError) {
    switch (err.code) {
      case 'ONTOLOGY_DRIFT_INVALID':
      case 'ONTOLOGY_PACKAGE_INVALID':
        return new ApiError(err.code, 400, err.message);
      case 'ONTOLOGY_PACKAGE_NOT_FOUND':
        return new ApiError(err.code, 404, err.message);
      default:
        return new ApiError(err.code, 500, err.message);
    }
  }
  if (err instanceof ApiError) return err;
  return new ApiError('INTERNAL_ERROR', 500, 'Internal error.');
}
