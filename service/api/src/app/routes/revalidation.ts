import type { Context } from 'hono';
import type { OpenAPIHono } from '@hono/zod-openapi';
import { createRoute } from '@hono/zod-openapi';
import { z } from 'zod';

import type { AuditPublisher } from '../../application/ports/audit-publisher.js';
import type { RevalidationUseCase } from '../../application/usecases/revalidation.js';
import { ApiError } from '../../domain/errors/api-error.js';
import type { Principal } from '../../domain/principal/principal.js';
import {
  GLOBAL_NAMESPACE,
  isPlatformNamespaceAdmin,
  normalizeNamespaceIds,
  writerNamespacesFor,
} from '../../domain/principal/namespaces.js';
import type { Env } from '../../infrastructure/config/env.js';
import type { RegistryRevalidationJobAuthority } from '../../../../registry/application/ports/registry-service.js';
import { RegistryCoreError } from '../../../../registry/application/errors/registry-core-error.js';
import {
  AutoRecertifyJobDrainResultSchema,
  AutoRecertifyJobInputSchema,
  AutoRecertifyJobOutputSchema,
  CreateRevalidationJobInputSchema,
  CreateRevalidationJobOutputSchema,
  DrainPlannedAutoRecertifyJobsInputSchema,
  DrainPlannedOntologyImpactJobsInputSchema,
  ExecuteRevalidationJobInputSchema,
  ExecuteRevalidationJobOutputSchema,
  GetRevalidationJobOutputSchema,
  ListRevalidationJobsOutputSchema,
  OntologyImpactJobDrainResultSchema,
  RecertificationQueueOutputSchema,
  RecertificationQueueQuerySchema,
} from '../../contracts/revalidation.js';
import {
  OntologyRecertificationImpactOutputSchema,
  OntologyRecertificationImpactQuerySchema,
} from '../../contracts/ontology-recertification-impact.js';
import {
  LatestPublishedOntologyImpactOutputSchema,
  LatestPublishedOntologyImpactQuerySchema,
  PublishedOntologyImpactOutputSchema,
  PublishedOntologyImpactQuerySchema,
} from '../../contracts/published-ontology-recertification-impact.js';
import { ErrorResponseSchema } from '../../contracts/error.js';
import { CasIntegrityError } from '../../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { AppEnv } from '../server.js';
import { auditApiWrite } from './audit.js';

const getRecertificationQueueRoute = createRoute({
  method: 'get',
  path: '/v1/recertification/queue',
  request: { query: RecertificationQueueQuerySchema },
  responses: {
    200: { content: { 'application/json': { schema: RecertificationQueueOutputSchema } }, description: 'Recertification queue (due first, then approaching)' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid queue query parameters' },
  },
});

const getOntologyRecertificationImpactRoute = createRoute({
  method: 'get',
  path: '/v1/recertification/ontology-impact',
  request: { query: OntologyRecertificationImpactQuerySchema },
  responses: {
    200: {
      content: { 'application/json': { schema: OntologyRecertificationImpactOutputSchema } },
      description: 'Read-only advisory ontology recertification impact',
    },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid ontology impact query parameters' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Ontology current declaration conflict' },
    413: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Ontology impact evaluation scope is too large' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

const getPublishedOntologyImpactRoute = createRoute({
  method: 'get',
  path: '/v1/recertification/published-ontology-impact',
  request: { query: PublishedOntologyImpactQuerySchema },
  responses: {
    200: {
      content: { 'application/json': { schema: PublishedOntologyImpactOutputSchema } },
      description: 'Read-only advisory impact of operator-current or an explicit target on one selected validation report from a lifecycle-published or lifecycle-deprecated version',
    },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid published ontology impact query or explicit target ontology' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Published or deprecated version, selected validation report, or explicit target ontology not found' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Ontology current declaration conflict' },
    422: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Selected validation report is invalid for a published or deprecated version' },
    413: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Published ontology impact evaluation scope is too large' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

const getLatestPublishedOntologyImpactRoute = createRoute({
  method: 'get',
  path: '/v1/recertification/published-ontology-impact/latest',
  request: { query: LatestPublishedOntologyImpactQuerySchema },
  responses: {
    200: {
      content: { 'application/json': { schema: LatestPublishedOntologyImpactOutputSchema } },
      description:
        'Read-only corpus-wide selection of the latest strict validation report per lifecycle-published version against operator-current or an explicit target ontology (explicit truncation/concurrency status; no writes)',
    },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid latest published ontology impact query or explicit target ontology' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Explicit target ontology not found' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Ontology current declaration conflict' },
    413: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Published ontology impact evaluation scope is too large' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

const createRevalidationJobRoute = createRoute({
  method: 'post',
  path: '/v1/revalidation-jobs',
  request: { body: { content: { 'application/json': { schema: CreateRevalidationJobInputSchema } } } },
  responses: {
    200: { content: { 'application/json': { schema: CreateRevalidationJobOutputSchema } }, description: 'Revalidation job already exists (idempotent)' },
    201: { content: { 'application/json': { schema: CreateRevalidationJobOutputSchema } }, description: 'Revalidation job created' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid revalidation job payload' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Not found' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Conflict' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

const executeRevalidationJobRoute = createRoute({
  method: 'post',
  path: '/v1/revalidation-jobs/{jobId}/execute',
  request: {
    params: z.object({ jobId: z.string() }),
    body: { content: { 'application/json': { schema: ExecuteRevalidationJobInputSchema } } },
  },
  responses: {
    200: { content: { 'application/json': { schema: ExecuteRevalidationJobOutputSchema } }, description: 'Revalidation job executed (idempotent on replay)' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid revalidation job execute payload' },
    403: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Forbidden by namespace authority' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Not found' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Conflict' },
    413: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Ontology impact evaluation scope is too large' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

const drainPlannedOntologyImpactJobsRoute = createRoute({
  method: 'post',
  path: '/v1/revalidation-jobs/drain-planned-ontology-impact',
  request: {
    body: {
      content: {
        'application/json': { schema: DrainPlannedOntologyImpactJobsInputSchema },
      },
    },
  },
  responses: {
    200: {
      content: { 'application/json': { schema: OntologyImpactJobDrainResultSchema } },
      description: 'Drain bounded planned automatic ontology-impact revalidation jobs',
    },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid drain payload or invalid current ontology posture' },
    403: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Forbidden by namespace authority' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Conflict' },
    413: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Ontology impact evaluation scope or drain job scan bound exceeded' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

const createAutoRecertifyJobRoute = createRoute({
  method: 'post',
  path: '/v1/revalidation-jobs/auto-recertify',
  request: {
    body: { content: { 'application/json': { schema: AutoRecertifyJobInputSchema } } },
  },
  responses: {
    200: { content: { 'application/json': { schema: AutoRecertifyJobOutputSchema } }, description: 'Auto-recertify job for this window already exists (idempotent)' },
    201: { content: { 'application/json': { schema: AutoRecertifyJobOutputSchema } }, description: 'Auto-recertify job created' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid auto-recertify job payload' },
    403: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Auto-recertify disabled or forbidden by namespace authority' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Conflict' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

const drainPlannedAutoRecertifyJobsRoute = createRoute({
  method: 'post',
  path: '/v1/revalidation-jobs/drain-planned-auto-recertify',
  request: {
    body: {
      content: {
        'application/json': { schema: DrainPlannedAutoRecertifyJobsInputSchema },
      },
    },
  },
  responses: {
    200: {
      content: { 'application/json': { schema: AutoRecertifyJobDrainResultSchema } },
      description: 'Drain bounded planned automatic recertification jobs for the current window',
    },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid drain payload' },
    403: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Auto-recertify disabled or forbidden by namespace authority' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Conflict' },
    413: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Revalidation job drain scan bound exceeded' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

const listRevalidationJobsRoute = createRoute({
  method: 'get',
  path: '/v1/revalidation-jobs',
  responses: {
    200: { content: { 'application/json': { schema: ListRevalidationJobsOutputSchema } }, description: 'List revalidation jobs' },
  },
});

const getRevalidationJobRoute = createRoute({
  method: 'get',
  path: '/v1/revalidation-jobs/{jobId}',
  request: { params: z.object({ jobId: z.string() }) },
  responses: {
    200: { content: { 'application/json': { schema: GetRevalidationJobOutputSchema } }, description: 'Get revalidation job' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Not found' },
  },
});

export function registerRevalidationRoutes(
  app: OpenAPIHono<AppEnv>,
  deps: { revalidation: RevalidationUseCase; audit: AuditPublisher; env: Env },
) {
  app.openapi(getRecertificationQueueRoute, async (c) => {
    const parsed = RecertificationQueueQuerySchema.safeParse(c.req.query());
    if (!parsed.success) {
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid queue query parameters.' } }, 400);
    }
    return c.json(
      await deps.revalidation.getQueue({
        state: parsed.data.state,
        entity_type: parsed.data.entity_type,
        ...(parsed.data.limit !== undefined ? { limit: parsed.data.limit } : {}),
        ...(parsed.data.offset !== undefined ? { offset: parsed.data.offset } : {}),
      }),
      200,
    );
  });

  app.openapi(getOntologyRecertificationImpactRoute, async (c) => {
    const parsed = c.req.valid('query');
    try {
      const report = await deps.revalidation.getOntologyImpact({
        ontology_kind: parsed.ontology_kind,
        lifecycle: parsed.lifecycle,
        entity_type: parsed.entity_type,
        ...(parsed.base_ontology_version !== undefined
          ? { base_ontology_version: parsed.base_ontology_version }
          : {}),
        ...(parsed.limit !== undefined ? { limit: parsed.limit } : {}),
        ...(parsed.offset !== undefined ? { offset: parsed.offset } : {}),
      });
      return c.json(report, 200);
    } catch (err) {
      const mapped = toOntologyImpactApiError(err);
      return c.json(
        { error: { code: mapped.code, message: mapped.message } },
        mapped.httpStatus as 400 | 409 | 413 | 500,
      );
    }
  });

  app.openapi(getPublishedOntologyImpactRoute, async (c) => {
    const parsed = c.req.valid('query');
    try {
      const report = await deps.revalidation.getPublishedOntologyImpact({
        ontology_kind: parsed.ontology_kind,
        publication_urn: parsed.publication_urn,
        validation_report_artifact_urn: parsed.validation_report_artifact_urn,
        ...(parsed.target_ontology_version !== undefined
          ? { target_ontology_version: parsed.target_ontology_version }
          : {}),
      });
      return c.json(report, 200);
    } catch (err) {
      const mapped = toOntologyImpactApiError(err);
      return c.json(
        { error: { code: mapped.code, message: mapped.message } },
        mapped.httpStatus as 400 | 404 | 409 | 413 | 422 | 500,
      );
    }
  });

  app.openapi(getLatestPublishedOntologyImpactRoute, async (c) => {
    const parsed = c.req.valid('query');
    try {
      const report = await deps.revalidation.getLatestPublishedOntologyImpact({
        ...(parsed.ontology_kind !== undefined ? { ontology_kind: parsed.ontology_kind } : {}),
        ...(parsed.target_ontology_version !== undefined
          ? { target_ontology_version: parsed.target_ontology_version }
          : {}),
        ...(parsed.entity_type !== undefined ? { entity_type: parsed.entity_type } : {}),
        ...(parsed.limit !== undefined ? { limit: parsed.limit } : {}),
        ...(parsed.offset !== undefined ? { offset: parsed.offset } : {}),
      });
      return c.json(report, 200);
    } catch (err) {
      const mapped = toOntologyImpactApiError(err);
      const status =
        mapped.httpStatus === 400 ||
        mapped.httpStatus === 404 ||
        mapped.httpStatus === 409 ||
        mapped.httpStatus === 413
          ? mapped.httpStatus
          : 500;
      return c.json({ error: { code: mapped.code, message: mapped.message } }, status);
    }
  });

  app.openapi(createRevalidationJobRoute, async (c) => {
    const raw = await parseJsonBody(c);
    const parsed = CreateRevalidationJobInputSchema.safeParse(raw);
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
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid revalidation job payload.' } }, 400);
    }
    try {
      const created = await deps.revalidation.createJob({
        job_id: parsed.data.job_id,
        author: parsed.data.author,
        ...(principal ? { created_by: principalActor(principal) } : {}),
        scope: parsed.data.scope,
        entity_type: parsed.data.entity_type,
        mode: parsed.data.mode,
        ...(parsed.data.limit !== undefined ? { limit: parsed.data.limit } : {}),
        ...(parsed.data.ontology_kind !== undefined
          ? { ontology_kind: parsed.data.ontology_kind }
          : {}),
        ...(parsed.data.base_ontology_version !== undefined
          ? { base_ontology_version: parsed.data.base_ontology_version }
          : {}),
      });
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
          policy_reason: created.created ? 'created' : 'idempotent',
        });
      }
      return c.json({ revalidation_job: created.value, created: created.created }, created.created ? 201 : 200);
    } catch (err) {
      const mapped = toRevalidationApiError(err);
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
          policy_reason: mapped.code,
          error_code: mapped.code,
        });
      }
      return c.json(
        { error: { code: mapped.code, message: mapped.message } },
        mapped.httpStatus as 400 | 404 | 409 | 500,
      );
    }
  });

  app.openapi(executeRevalidationJobRoute, async (c) => {
    const raw = await parseJsonBody(c);
    const parsed = ExecuteRevalidationJobInputSchema.safeParse(raw);
    const principal = c.get('principal');
    const jobId = c.req.param('jobId');
    if (!parsed.success || !jobId) {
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
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid revalidation job execute payload.' } }, 400);
    }
    try {
      const job = await deps.revalidation.executeJob({
        job_id: jobId,
        author: parsed.data.author,
        ...(principal ? { authority: revalidationJobAuthorityFor(principal, deps.env) } : {}),
      });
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
      return c.json({ revalidation_job: job }, 200);
    } catch (err) {
      const mapped = toRevalidationApiError(err);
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
          policy_reason: mapped.code,
          error_code: mapped.code,
        });
      }
      return c.json(
        { error: { code: mapped.code, message: mapped.message } },
        mapped.httpStatus as 400 | 403 | 404 | 409 | 413 | 500,
      );
    }
  });

  app.openapi(drainPlannedOntologyImpactJobsRoute, async (c) => {
    const raw = await parseJsonBody(c);
    const parsed = DrainPlannedOntologyImpactJobsInputSchema.safeParse(raw);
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
      return c.json(
        { error: { code: 'VALIDATION_ERROR', message: 'Invalid ontology-impact drain payload.' } },
        400,
      );
    }
    try {
      const result = await deps.revalidation.drainPlannedOntologyImpactJobs({
        author: parsed.data.author,
        ...(principal ? { authority: revalidationJobAuthorityFor(principal, deps.env) } : {}),
        ...(parsed.data.limit !== undefined ? { limit: parsed.data.limit } : {}),
      });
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
      const mapped = toRevalidationApiError(err);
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
          policy_reason: mapped.code,
          error_code: mapped.code,
        });
      }
      return c.json(
        { error: { code: mapped.code, message: mapped.message } },
        mapped.httpStatus as 400 | 403 | 409 | 413 | 500,
      );
    }
  });

  app.openapi(createAutoRecertifyJobRoute, async (c) => {
    const raw = await parseJsonBody(c);
    const parsed = AutoRecertifyJobInputSchema.safeParse(raw);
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
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid auto-recertify job payload.' } }, 400);
    }
    if (!deps.env.REVALIDATION_AUTO_RECERTIFY) {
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
          policy_reason: 'REVALIDATION_AUTO_RECERTIFY_DISABLED',
          error_code: 'REVALIDATION_AUTO_RECERTIFY_DISABLED',
        });
      }
      return c.json(
        {
          error: {
            code: 'REVALIDATION_AUTO_RECERTIFY_DISABLED',
            message: 'Automatic recertification is disabled in this deployment.',
          },
        },
        403,
      );
    }
    if (principal) {
      const authority = revalidationJobAuthorityFor(principal, deps.env);
      if (authority.namespace_enforcement && !authority.all_namespaces) {
        await auditApiWrite({
          audit: deps.audit,
          request_id: c.get('requestId'),
          client_name: c.req.header('X-Agent-Client') ?? 'unknown',
          principal,
          path: c.req.path,
          method: 'POST',
          raw_input: parsed.data,
          policy_effect: 'deny',
          policy_reason: 'REVALIDATION_JOB_NAMESPACE_FORBIDDEN',
          error_code: 'REVALIDATION_JOB_NAMESPACE_FORBIDDEN',
        });
        return c.json(
          {
            error: {
              code: 'REVALIDATION_JOB_NAMESPACE_FORBIDDEN',
              message: 'Automatic recertification jobs require global namespace authority.',
            },
          },
          403,
        );
      }
    }
    try {
      const created = await deps.revalidation.createAutoRecertifyJob({
        author: parsed.data.author,
        ...(principal ? { created_by: principalActor(principal) } : {}),
        ...(parsed.data.limit !== undefined ? { limit: parsed.data.limit } : {}),
      });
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
          policy_reason: created.created ? 'created' : 'idempotent',
        });
      }
      return c.json(
        { revalidation_job: created.value, created: created.created },
        created.created ? 201 : 200,
      );
    } catch (err) {
      const mapped = toRevalidationApiError(err);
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
          policy_reason: mapped.code,
          error_code: mapped.code,
        });
      }
      return c.json(
        { error: { code: mapped.code, message: mapped.message } },
        mapped.httpStatus as 400 | 403 | 409 | 500,
      );
    }
  });

  app.openapi(drainPlannedAutoRecertifyJobsRoute, async (c) => {
    const raw = await parseJsonBody(c);
    const parsed = DrainPlannedAutoRecertifyJobsInputSchema.safeParse(raw);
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
      return c.json(
        { error: { code: 'VALIDATION_ERROR', message: 'Invalid auto-recertify drain payload.' } },
        400,
      );
    }
    if (!deps.env.REVALIDATION_AUTO_RECERTIFY) {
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
          policy_reason: 'REVALIDATION_AUTO_RECERTIFY_DISABLED',
          error_code: 'REVALIDATION_AUTO_RECERTIFY_DISABLED',
        });
      }
      return c.json(
        {
          error: {
            code: 'REVALIDATION_AUTO_RECERTIFY_DISABLED',
            message: 'Automatic recertification is disabled in this deployment.',
          },
        },
        403,
      );
    }
    try {
      const result = await deps.revalidation.drainPlannedAutoRecertifyJobs({
        author: parsed.data.author,
        ...(principal ? { authority: revalidationJobAuthorityFor(principal, deps.env) } : {}),
        ...(parsed.data.limit !== undefined ? { limit: parsed.data.limit } : {}),
      });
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
      const mapped = toRevalidationApiError(err);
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
          policy_reason: mapped.code,
          error_code: mapped.code,
        });
      }
      return c.json(
        { error: { code: mapped.code, message: mapped.message } },
        mapped.httpStatus as 400 | 403 | 413 | 500,
      );
    }
  });

  app.openapi(listRevalidationJobsRoute, async (c) => c.json(await deps.revalidation.listJobs(), 200));

  app.openapi(getRevalidationJobRoute, async (c) => {
    const jobId = c.req.param('jobId');
    const got = await deps.revalidation.getJob({ job_id: jobId });
    if (!got) {
      return c.json({ error: { code: 'REVALIDATION_JOB_NOT_FOUND', message: 'Revalidation job not found.' } }, 404);
    }
    return c.json({ revalidation_job: got }, 200);
  });
}

function principalActor(principal: Principal): string {
  if (principal.type === 'api_key') return `api_key:${principal.id}`;
  if (principal.type === 'okta_user' || principal.type === 'access_user') {
    return principal.email ?? principal.displayName ?? principal.id;
  }
  return principal.id;
}

function revalidationJobAuthorityFor(
  principal: Principal,
  env: Env,
): RegistryRevalidationJobAuthority {
  const actor = principalActor(principal);
  if (!env.REGISTRY_NAMESPACE_ENFORCEMENT) {
    return {
      actor,
      namespace_enforcement: false,
      allowed_namespaces: [],
      all_namespaces: true,
    };
  }
  const configured = normalizeNamespaceIds([
    GLOBAL_NAMESPACE,
    ...(env.REGISTRY_NAMESPACES ?? GLOBAL_NAMESPACE).split(',').map((entry) => entry.trim()),
  ]);
  const platformAdmin = isPlatformNamespaceAdmin(principal);
  const allowedNamespaces = platformAdmin
    ? configured
    : (() => {
        const grants = writerNamespacesFor(principal);
        return configured.filter((namespace) => grants.includes(namespace));
      })();
  return {
    actor,
    namespace_enforcement: true,
    allowed_namespaces: allowedNamespaces,
    all_namespaces:
      platformAdmin ||
      configured.every((namespace) => allowedNamespaces.includes(namespace)),
  };
}

function toRevalidationApiError(err: unknown): ApiError {
  if (err instanceof CasIntegrityError) {
    return new ApiError('ONTOLOGY_PACKAGE_INVALID', 400, 'Ontology package CAS integrity check failed.');
  }
  if (err instanceof RegistryCoreError) {
    switch (err.code) {
      case 'REVALIDATION_JOB_NOT_FOUND':
        return new ApiError(err.code, 404, err.message);
      case 'REVALIDATION_JOB_CREATE_CONFLICT':
      case 'REVALIDATION_JOB_EXECUTE_CONFLICT':
      case 'ONTOLOGY_IMPACT_SOURCE_DECLARATION_STALE':
      case 'AUTO_RECERTIFY_POLICY_STALE':
        return new ApiError(err.code, 409, err.message);
      case 'REVALIDATION_JOB_NAMESPACE_FORBIDDEN':
        return new ApiError(err.code, 403, err.message);
      case 'REVALIDATION_JOB_MODE_INVALID':
      case 'REVALIDATION_JOB_SCOPE_INVALID':
      case 'REVALIDATION_JOB_ID_RESERVED':
      case 'ONTOLOGY_CURRENT_INVALID':
      case 'ONTOLOGY_DRIFT_INVALID':
      case 'ONTOLOGY_PACKAGE_INVALID':
        return new ApiError(err.code, 400, err.message);
      case 'ONTOLOGY_IMPACT_NOT_EVALUATED':
      case 'ONTOLOGY_CURRENT_CONFLICT':
        return new ApiError(err.code, 409, err.message);
      case 'ONTOLOGY_RECERTIFICATION_IMPACT_TOO_LARGE':
      case 'REVALIDATION_JOB_DRAIN_SCAN_LIMIT':
        return new ApiError(err.code, 413, err.message);
      default:
        return new ApiError(err.code, 500, err.message);
    }
  }
  if (err instanceof ApiError) return err;
  return new ApiError('INTERNAL_ERROR', 500, 'Internal error.');
}

function toOntologyImpactApiError(err: unknown): ApiError {
  if (err instanceof CasIntegrityError) {
    return new ApiError('ONTOLOGY_PACKAGE_INVALID', 400, 'Ontology package CAS integrity check failed.');
  }
  if (err instanceof RegistryCoreError) {
    switch (err.code) {
      case 'ONTOLOGY_CURRENT_INVALID':
      case 'ONTOLOGY_DRIFT_INVALID':
      case 'ONTOLOGY_PACKAGE_INVALID':
        return new ApiError(err.code, 400, err.message);
      case 'ONTOLOGY_PACKAGE_NOT_FOUND':
        return new ApiError(err.code, 404, err.message);
      case 'ONTOLOGY_CURRENT_CONFLICT':
        return new ApiError(err.code, 409, err.message);
      case 'PUBLISHED_VALIDATION_EVIDENCE_NOT_FOUND':
        return new ApiError(err.code, 404, err.message);
      case 'PUBLISHED_VALIDATION_EVIDENCE_INVALID':
        return new ApiError(err.code, 422, err.message);
      case 'ONTOLOGY_RECERTIFICATION_IMPACT_TOO_LARGE':
      case 'PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE':
        return new ApiError(err.code, 413, err.message);
      default:
        return new ApiError(err.code, 500, err.message);
    }
  }
  if (err instanceof ApiError) return err;
  return new ApiError('INTERNAL_ERROR', 500, 'Internal error.');
}

async function parseJsonBody(c: Context<AppEnv>) {
  try {
    return await c.req.json();
  } catch {
    const text = await c.req.text().catch(() => '');
    if (!text) return undefined;
    try {
      return JSON.parse(text) as unknown;
    } catch {
      return undefined;
    }
  }
}
