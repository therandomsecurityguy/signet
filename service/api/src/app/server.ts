import { timingSafeEqual } from 'node:crypto';

import type { Logger } from 'pino';
import type { Context } from 'hono';
import { HTTPException } from 'hono/http-exception';
import { OpenAPIHono } from '@hono/zod-openapi';
import { swaggerUI } from '@hono/swagger-ui';
import { cors } from 'hono/cors';
import { requestId } from 'hono/request-id';
import { routePath } from 'hono/route';

import type { AppDependencies } from './dependencies.js';
import type { Principal } from '../domain/principal/principal.js';
import { logger as baseLogger } from '../infrastructure/logging/pino.js';
import {
  httpRequestDurationSeconds,
  httpRequestsTotal,
  registry,
} from '../infrastructure/telemetry/metrics.js';
import { registerAgentRoutes } from './routes/agents.js';
import { registerArtifactRoutes } from './routes/artifacts.js';
import { registerAdvisoryRoutes } from './routes/advisories.js';
import { registerAttestationRoutes } from './routes/attestations.js';
import { registerAgentLifecycleRoutes } from './routes/agent-lifecycle.js';
import { registerCompileRoutes } from './routes/compile.js';
import { registerReviewRoutes } from './routes/reviews.js';
import { registerTaskRoutes } from './routes/tasks.js';
import { registerGovernanceLogRoutes } from './routes/governance-log.js';
import { registerEventRoutes } from './routes/events.js';
import { registerUsageRoutes } from './routes/usage.js';
import { registerAttentionRoutes } from './routes/attention.js';
import { registerWebhookRoutes } from './routes/webhooks.js';
import { registerUsageFeedbackRoutes } from './routes/usage-feedback.js';
import { registerOntologyPackageRoutes } from './routes/ontology-packages.js';
import { registerOntologyCurrentRoutes } from './routes/ontology-current.js';
import { registerOntologyDriftRoutes } from './routes/ontology-drift.js';
import { registerPolicyPackageRoutes } from './routes/policy-packages.js';
import { registerAgentPublicationRoutes } from './routes/agent-publication.js';
import { registerApiKeyRoutes } from './routes/api-keys.js';
import { registerSkillRoutes } from './routes/skills.js';
import { registerSearchRoutes } from './routes/search.js';
import { registerTagRoutes } from './routes/tags.js';
import { registerSkillLifecycleRoutes } from './routes/skill-lifecycle.js';
import { registerTimeAwareRoutes } from './routes/time-aware.js';
import { registerRevalidationRoutes } from './routes/revalidation.js';
import { registerGraphRoutes } from './routes/graph.js';
import { registerPublicKeyRoutes } from './routes/public-keys.js';
import { registerTufRoutes } from './routes/tuf.js';
import { registerTufClientStateRoutes } from './routes/tuf-client-state.js';
import { registerTransparencyLogRoutes } from './routes/transparency-logs.js';
import { buildAuthMiddleware, buildWriteAuthMiddleware, buildApiKeyPrincipalGuard, buildAdminAuth } from './middleware/auth.js';
import { buildRateLimitMiddleware } from './middleware/rate-limit.js';
import { buildNamespaceWriteMiddleware } from './middleware/namespace.js';
import { auditApiWrite } from './routes/audit.js';

const SECURITY_HEADERS = {
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'X-XSS-Protection': '1; mode=block',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; object-src 'none'",
};

export type AppEnv = {
  Variables: {
    requestId: string;
    logger: Logger;
    principal?: Principal;
    /** Active writer namespace, installed only when namespace enforcement is enabled. */
    namespace?: string;
    namespacePlatformAdmin?: boolean;
  };
};

function metricsAuthorized(expectedToken: string | undefined, header: string | undefined): boolean {
  if (!expectedToken) return true;
  const token = header?.startsWith('Bearer ') ? header.slice(7) : (header ?? '');
  const provided = Buffer.from(token);
  const expected = Buffer.from(expectedToken);
  return provided.length === expected.length && timingSafeEqual(provided, expected);
}

async function auditValidationDenial(
  c: Context<AppEnv>,
  deps: AppDependencies,
  raw_input: Record<string, unknown>,
  error: { code: string; reason: string } = { code: 'VALIDATION_ERROR', reason: 'validation_error' },
): Promise<void> {
  const principal = c.get('principal');
  const method = c.req.method;
  if (!principal || !isWriteMethod(method)) return;
  await auditApiWrite({
    audit: deps.audit,
    request_id: c.get('requestId'),
    client_name: c.req.header('X-Agent-Client') ?? 'unknown',
    principal,
    path: c.req.path,
    method,
    raw_input,
    policy_effect: 'deny',
    policy_reason: error.reason,
    error_code: error.code,
  });
}

function isWriteMethod(method: string): method is 'POST' | 'PUT' | 'PATCH' | 'DELETE' {
  return method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE';
}

export function buildApp(deps: AppDependencies) {
  const app = new OpenAPIHono<AppEnv>({
    defaultHook: async (result, c) => {
      if (!result.success) {
        // Route-handler validation is audited there; central OpenAPI
        // validation short-circuits before the handler, so record authenticated
        // write denials here as well rather than silently losing them.
        await auditValidationDenial(c, deps, { validation_error_count: result.error.issues.length });
        return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid request.' } }, 400);
      }
      return undefined;
    },
  });

  app.onError(async (err, c) => {
    // Hono's JSON/FormData validators throw before the OpenAPI default hook.
    // Normalize malformed-body responses to the same public error envelope as
    // schema validation and preserve the audit trail for authenticated writes.
    if (
      err instanceof HTTPException &&
      err.status === 400 &&
      (err.message === 'Malformed JSON in request body' || err.message.startsWith('Malformed FormData request.'))
    ) {
      await auditValidationDenial(c, deps, { malformed_request_body: true });
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid request.' } }, 400);
    }
    if (err instanceof HTTPException && err.status === 413 && c.req.path.startsWith('/v1/tuf/')) {
      await auditValidationDenial(
        c,
        deps,
        { request_body_too_large: true },
        { code: 'TUF_DOCUMENT_TOO_LARGE', reason: 'request_body_too_large' },
      );
      return c.json({ error: { code: 'TUF_DOCUMENT_TOO_LARGE', message: 'TUF metadata request body exceeds the byte limit.' } }, 413);
    }
    if (err instanceof HTTPException && err.status === 413 && c.req.path.startsWith('/v1/tuf-client-state/')) {
      await auditValidationDenial(
        c,
        deps,
        { request_body_too_large: true },
        { code: 'TUF_CLIENT_STATE_TOO_LARGE', reason: 'request_body_too_large' },
      );
      return c.json({ error: { code: 'TUF_CLIENT_STATE_TOO_LARGE', message: 'TUF client state request body exceeds the byte limit.' } }, 413);
    }
    if (
      err instanceof HTTPException &&
      err.status === 413 &&
      c.req.path === '/v1/de-facto-terms/observations'
    ) {
      await auditValidationDenial(
        c,
        deps,
        { request_body_too_large: true },
        { code: 'DEFACTO_OBSERVATION_TOO_LARGE', reason: 'request_body_too_large' },
      );
      return c.json(
        {
          error: {
            code: 'DEFACTO_OBSERVATION_TOO_LARGE',
            message: 'De facto observation request body exceeds the byte limit.',
          },
        },
        413,
      );
    }
    // Preserve Hono's default behavior for every other error.
    if (err instanceof HTTPException) {
      const response = err.getResponse();
      return c.newResponse(response.body, response);
    }
    console.error(err);
    return c.text('Internal Server Error', 500);
  });

  app.use('*', requestId());
  app.use('*', cors({
    origin: deps.env.CORS_ALLOWED_ORIGINS
      ? deps.env.CORS_ALLOWED_ORIGINS.split(',').map((o) => o.trim()).filter(Boolean)
      : '*',
    allowMethods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowHeaders: ['Content-Type', 'Authorization', 'X-Agent-Client', 'X-Signet-Namespace'],
  }));
  app.use('*', buildRateLimitMiddleware(deps.env, deps.rateLimitStore));

  app.use('*', async (c, next) => {
    for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
      c.res.headers.set(key, value);
    }
    await next();
  });

  app.use('*', async (c, next) => {
    const requestLogger = baseLogger.child({
      request_id: c.get('requestId'),
      client_name: c.req.header('X-Agent-Client') ?? 'unknown',
    });
    c.set('logger', requestLogger);
    await next();
  });

  app.use('*', async (c, next) => {
    const start = Date.now();
    await next();
    const route = routePath(c, -1) || c.req.path;
    const labels = {
      method: c.req.method,
      route,
      status: String(c.res.status),
    };
    httpRequestsTotal.inc(labels);
    httpRequestDurationSeconds.observe(labels, (Date.now() - start) / 1000);
  });

  app.get('/healthz', (c) => c.json({ ok: true }));
  app.get('/readyz', (c) => c.json({ ok: true }));
  app.get('/metrics', async (c) => {
    if (!metricsAuthorized(deps.env.METRICS_AUTH_TOKEN, c.req.header('authorization'))) {
      return c.json({ error: { code: 'AUTH_UNAUTHENTICATED', message: 'Unauthorized.' } }, 401);
    }
    c.header('content-type', registry.contentType);
    return c.body(await registry.metrics());
  });

  app.doc('/v1/openapi.json', {
    openapi: '3.1.0',
    info: {
      title: 'Signet Registry API',
      version: '1.0.0',
      description:
        'Programmatic management plane for the Signet agent/skill registry: lifecycle, certification, transparency, provenance, and time-aware operations.',
    },
    servers: [{ url: '/' }],
  });
  app.get('/v1/docs', swaggerUI({ url: '/v1/openapi.json' }));

  const writeAuth = buildWriteAuthMiddleware({
    env: deps.env,
    apiKeys: deps.apiKeys,
    audit: deps.audit,
  });
  const sessionAuth = buildAuthMiddleware({
    env: deps.env,
    apiKeys: deps.apiKeys,
    audit: deps.audit,
  });
  const namespaceAuth = buildNamespaceWriteMiddleware({
    env: deps.env,
    graph: deps.graph,
    audit: deps.audit,
  });
  app.use('/v1/agents', writeAuth);
  app.use('/v1/agents/*', writeAuth);
  app.use('/v1/advisories', writeAuth);
  app.use('/v1/advisories/*', writeAuth);
  app.use('/v1/attestations', writeAuth);
  app.use('/v1/public-keys', writeAuth);
  app.use('/v1/public-keys/*', writeAuth);
  app.use('/v1/tuf', writeAuth);
  app.use('/v1/tuf/*', writeAuth);
  app.use('/v1/skills', writeAuth);
  app.use('/v1/skills/*', writeAuth);
  app.use('/v1/transparency-logs', writeAuth);
  app.use('/v1/transparency-logs/*', writeAuth);
  app.use('/v1/time-aware', writeAuth);
  app.use('/v1/time-aware/*', writeAuth);
  app.use('/v1/revalidation-jobs', writeAuth);
  app.use('/v1/revalidation-jobs/*', writeAuth);
  app.use('/v1/policy-packages', writeAuth);
  app.use('/v1/policy-packages/*', writeAuth);
  app.use('/v1/ontology-packages', writeAuth);
  app.use('/v1/ontology-packages/*', writeAuth);
  app.use('/v1/ontology-current', writeAuth);
  app.use('/v1/compile', writeAuth);
  app.use('/v1/compile/*', writeAuth);
  app.use('/v1/de-facto-terms', writeAuth);
  app.use('/v1/de-facto-terms/*', writeAuth);
  app.use('/v1/usage-feedback', writeAuth);
  app.use('/v1/skills', namespaceAuth);
  app.use('/v1/skills/*', namespaceAuth);
  app.use('/v1/agents', namespaceAuth);
  app.use('/v1/agents/*', namespaceAuth);
  app.use('/v1/compile', namespaceAuth);
  app.use('/v1/compile/*', namespaceAuth);
  app.use('/v1/attestations', namespaceAuth);
  app.use('/v1/attestations/*', namespaceAuth);
  app.use('/v1/session', sessionAuth);
  // Webhook configuration and delivery diagnostics are operator-sensitive;
  // both reads and writes require a principal. Write-scope enforcement still
  // applies (webhooks:write) through this same middleware.
  app.use('/v1/webhook-subscriptions', sessionAuth);
  app.use('/v1/webhook-subscriptions/*', sessionAuth);
  app.use('/v1/webhook-deliveries', sessionAuth);
  app.use('/v1/webhook-deliveries/*', sessionAuth);
  // TUF client-state custody is per-principal authenticated storage: reads
  // require authentication (unlike anonymous TUF metadata reads) and writes
  // require the tuf:write scope through sessionAuth's write-scope check.
  app.use('/v1/tuf-client-state', sessionAuth);
  app.use('/v1/tuf-client-state/*', sessionAuth);
  // API-key management: Okta admin only; API keys cannot manage API keys.
  app.use('/v1/api-keys', buildApiKeyPrincipalGuard({ audit: deps.audit }));
  app.use('/v1/api-keys', buildAdminAuth({ env: deps.env, apiKeys: deps.apiKeys, audit: deps.audit }));
  app.use('/v1/api-keys/*', buildApiKeyPrincipalGuard({ audit: deps.audit }));
  app.use('/v1/api-keys/*', buildAdminAuth({ env: deps.env, apiKeys: deps.apiKeys, audit: deps.audit }));
  registerApiKeyRoutes(app, { apiKeys: deps.apiKeyManagement, audit: deps.audit });
  registerAgentRoutes(app, {
    listAgents: deps.listAgents,
    getAgent: deps.getAgent,
    createAgent: deps.createAgent,
    audit: deps.audit,
  });
  registerAgentPublicationRoutes(app, {
    publication: deps.agentPublication,
    audit: deps.audit,
  });
  registerAgentLifecycleRoutes(app, {
    lifecycle: deps.agentLifecycle,
    audit: deps.audit,
  });
  registerPolicyPackageRoutes(app, {
    policyPackages: deps.policyPackages,
    audit: deps.audit,
  });
  registerOntologyPackageRoutes(app, {
    ontologyPackages: deps.ontologyPackages,
    audit: deps.audit,
  });
  registerOntologyCurrentRoutes(app, {
    ontologyPackages: deps.ontologyPackages,
    audit: deps.audit,
  });
  registerOntologyDriftRoutes(app, {
    ontologyPackages: deps.ontologyPackages,
  });
  registerGovernanceLogRoutes(app, {
    governanceLog: deps.governanceLog,
  });
  registerEventRoutes(app, {
    events: deps.governanceLog,
    env: deps.env,
  });
  registerUsageRoutes(app, {
    registry: deps.registryCore,
  });
  registerAttentionRoutes(app, {
    attention: deps.attention,
  });
  registerWebhookRoutes(app, {
    registry: deps.registryCore,
    audit: deps.audit,
  });
  registerUsageFeedbackRoutes(app, {
    usageFeedback: deps.usageFeedback,
    audit: deps.audit,
  });
  registerCompileRoutes(app, {
    compile: deps.compile,
    deFactoTerms: deps.deFactoTerms,
    audit: deps.audit,
  });
  registerReviewRoutes(app, {
    reviews: deps.reviews,
  });
  registerTaskRoutes(app, {
    tasks: deps.tasks,
  });
  registerTufRoutes(app, { tuf: deps.tuf, audit: deps.audit, env: deps.env });
  registerTufClientStateRoutes(app, { tufClientState: deps.tufClientState, audit: deps.audit });
  registerPublicKeyRoutes(app, {
    listPublicKeys: deps.listPublicKeys,
    getPublicKey: deps.getPublicKey,
    createPublicKey: deps.createPublicKey,
    revokePublicKey: deps.revokePublicKey,
    trustRootPosture: deps.trustRootPosture,
    audit: deps.audit,
  });
  registerTransparencyLogRoutes(app, {
    listTransparencyLogs: deps.listTransparencyLogs,
    getTransparencyLog: deps.getTransparencyLog,
    getTransparencyWitnessCoverage: deps.getTransparencyWitnessCoverage,
    createTransparencyLog: deps.createTransparencyLog,
    createTransparencyObservation: deps.createTransparencyObservation,
    createTransparencyGossipEvent: deps.createTransparencyGossipEvent,
    createTransparencyWitness: deps.createTransparencyWitness,
    revokeTransparencyLog: deps.revokeTransparencyLog,
    revokeTransparencyWitness: deps.revokeTransparencyWitness,
    createTransparencyCheckpoint: deps.createTransparencyCheckpoint,
    createGossipPeerAnnouncement: deps.createGossipPeerAnnouncement,
    listGossipPeerAnnouncements: deps.listGossipPeerAnnouncements,
    createTransparencyWitnessPolicy: deps.createTransparencyWitnessPolicy,
    getTransparencyWitnessPolicy: deps.getTransparencyWitnessPolicy,
    getTransparencyLogTimeline: deps.getTransparencyLogTimeline,
    getTransparencyLogVerification: deps.getTransparencyLogVerification,
    reconcilePublicationTransparency: deps.reconcilePublicationTransparency,
    audit: deps.audit,
  });
  registerSkillRoutes(app, {
    listSkills: deps.listSkills,
    getSkill: deps.getSkill,
    createSkill: deps.createSkill,
    audit: deps.audit,
  });
  registerSearchRoutes(app, {
    search: deps.search,
  });
  registerTagRoutes(app, {
    tags: deps.setTags,
    audit: deps.audit,
  });
  registerSkillLifecycleRoutes(app, {
    lifecycle: deps.skillLifecycle,
    audit: deps.audit,
  });
  registerAttestationRoutes(app, {
    skills: deps.skillLifecycle,
    agents: deps.agentPublication,
    audit: deps.audit,
  });
  registerAdvisoryRoutes(app, {
    advisories: deps.advisories,
    audit: deps.audit,
  });
  registerTimeAwareRoutes(app, {
    timeAware: deps.timeAwareRegistry,
    audit: deps.audit,
  });
  registerRevalidationRoutes(app, {
    revalidation: deps.revalidation,
    audit: deps.audit,
    env: deps.env,
  });
  registerGraphRoutes(app, {
    readGraphSubgraph: deps.readGraphSubgraph,
  });
  registerArtifactRoutes(app, {
    registry: deps.registryCore,
  });

  app.get('/v1', (c) =>
    c.json({
      service: 'signet-api',
      status: 'agents-and-skills-metadata-slice',
      purpose: 'Programmatic CRUD and operational API for registry entities.',
      auth: {
        mode: deps.env.AUTH_MODE,
        okta_mode: deps.env.OKTA_MODE,
      },
      owns: [
        'Machine-to-machine registry operations',
        'Versioned HTTP contracts for registry entities',
        'Programmatic workflows for CICD, scanners, and CLIs',
      ],
      does_not_own: [
        'MCP protocol exposure',
        'Tool API execution against external data warehouses',
        'Registry graph/CAS storage implementation details',
      ],
      depends_on: ['service/registry'],
      adjacent_services: {
        mcp: 'tool-based agent access and MCP transport',
        registry: 'domain model, graph metadata, artifact storage, and ingestion seams',
      },
      next_steps: [
        'Extend from agent and skill metadata to wider entity CRUD',
        'Deepen route-level authorization beyond the current write guard',
        'Evolve from in-memory registry adapter to persistent graph-backed API flows',
      ],
      endpoints: [
        'GET /v1/agents',
        'GET /v1/agents/:agentKey',
        'GET /v1/agents/:agentKey/versions',
        'GET /v1/agents/:agentKey/active',
        'GET /v1/agents/:agentKey/versions/:version/publication-envelope',
        'GET /v1/agents/:agentKey/versions/:version/verification',
        'POST /v1/agents/:agentKey/versions/:version/signatures',
        'GET /v1/public-keys',
        'GET /v1/public-keys/:keyRef',
        'POST /v1/public-keys',
        'POST /v1/public-keys/:keyRef/revoke',
        'GET /v1/transparency-logs',
        'GET /v1/transparency-logs/:logId',
        'GET /v1/transparency-logs/:logId/verification',
        'GET /v1/transparency-logs/:logId/timeline',
        'GET /v1/transparency-logs/gossip-peer-announcements',
        'GET /v1/transparency-logs/:logId/gossip-peer-announcements',
        'POST /v1/transparency-logs/:logId/gossip-peer-announcements',
        'GET /v1/transparency-logs/:logId/witness-policy',
        'POST /v1/transparency-logs/:logId/witness-policy',
        'POST /v1/transparency-logs',
        'POST /v1/transparency-logs/:logId/revoke',
        'POST /v1/transparency-logs/:logId/witnesses',
        'POST /v1/transparency-logs/:logId/witnesses/:witnessId/revoke',
        'POST /v1/transparency-logs/:logId/checkpoints',
        'POST /v1/transparency-logs/:logId/observations',
        'POST /v1/transparency-logs/:logId/gossip-events',
        'POST /v1/transparency-logs/reconcile',
        'POST /v1/agents',
        'GET /v1/session',
        'GET /v1/skills',
        'GET /v1/skills/:skillKey',
        'POST /v1/skills',
        'GET /v1/skills/:skillKey/versions',
        'GET /v1/skills/:skillKey/versions/:version',
        'GET /v1/skills/:skillKey/versions/:version/publication-envelope',
        'GET /v1/skills/:skillKey/versions/:version/verification',
        'GET /v1/skills/:skillKey/active',
        'POST /v1/skills/:skillKey/drafts',
        'POST /v1/skills/:skillKey/versions/:version/signatures',
        'POST /v1/skills/:skillKey/versions/:version/validate',
        'POST /v1/skills/:skillKey/versions/:version/revalidate',
        'POST /v1/skills/:skillKey/versions/:version/publish',
        'POST /v1/skills/:skillKey/versions/:version/promote',
        'POST /v1/skills/:skillKey/versions/:version/deprecate',
        'POST /v1/skills/:skillKey/versions/:version/certify',
        'POST /v1/skills/:skillKey/versions/:version/recertify',
        'POST /v1/skills/:skillKey/versions/:version/revoke',
        'POST /v1/agents/:agentKey/versions/:version/revalidate',
        'POST /v1/agents/:agentKey/versions/:version/recertify',
        'GET /v1/recertification/queue',
        'GET /v1/attention',
        'POST /v1/webhook-subscriptions',
        'GET /v1/webhook-subscriptions',
        'GET /v1/webhook-subscriptions/:subscription_id',
        'PATCH /v1/webhook-subscriptions/:subscription_id',
        'DELETE /v1/webhook-subscriptions/:subscription_id',
        'GET /v1/webhook-subscriptions/:subscription_id/deliveries',
        'POST /v1/webhook-deliveries/drain',
        'POST /v1/webhook-deliveries/:delivery_id/replay',
        'GET /v1/usage-feedback',
        'POST /v1/usage-feedback',
        'GET /v1/revalidation-jobs',
        'GET /v1/revalidation-jobs/:jobId',
        'POST /v1/revalidation-jobs',
        'POST /v1/revalidation-jobs/auto-recertify',
        'POST /v1/revalidation-jobs/drain-planned-auto-recertify',
        'POST /v1/revalidation-jobs/drain-planned-ontology-impact',
        'POST /v1/revalidation-jobs/:jobId/execute',
        'GET /v1/time-aware/commits',
        'POST /v1/time-aware/commits',
        'GET /v1/time-aware/commits/:commitId',
        'GET /v1/time-aware/commits/:commitId/diff',
        'GET /v1/time-aware/commits/:commitId/ancestry',
        'GET /v1/time-aware/commits/:commitId/descendants',
        'GET /v1/time-aware/commits/:commitId/merge-base',
        'GET /v1/time-aware/commits/:commitId/range',
        'GET /v1/time-aware/timeline',
        'GET /v1/time-aware/refs',
        'POST /v1/time-aware/refs',
        'GET /v1/time-aware/refs/:refName',
        'GET /v1/time-aware/refs/:refName/history',
        'POST /v1/time-aware/refs/:refName/move',
        'GET /v1/time-aware/tags',
        'POST /v1/time-aware/tags',
        'GET /v1/time-aware/tags/:tagName',
        'GET /v1/time-aware/workspaces',
        'POST /v1/time-aware/workspaces',
        'GET /v1/time-aware/workspaces/:workspaceId',
        'GET /v1/time-aware/workspaces/:workspaceId/history',
        'POST /v1/time-aware/workspaces/expire-due',
        'POST /v1/time-aware/workspaces/:workspaceId/transition',
        'GET /v1/time-aware/manifests',
        'POST /v1/time-aware/manifests',
        'GET /v1/time-aware/manifests/:manifestId',
        'GET /v1/time-aware/manifests/:manifestId/diff',
        'GET /v1/time-aware/retention-roots',
        'POST /v1/time-aware/retention-roots',
        'GET /v1/time-aware/retention-roots/:rootId/analysis',
        'GET /v1/time-aware/retention-roots/:rootId/gc-plan',
        'GET /v1/time-aware/gc-jobs',
        'GET /v1/time-aware/gc-jobs/:jobId',
        'GET /v1/time-aware/gc-jobs/:jobId/executions',
        'GET /v1/time-aware/gc-jobs/:jobId/reclamation-preview',
        'GET /v1/time-aware/gc-jobs/:jobId/reclamations',
        'GET /v1/time-aware/gc-jobs/:jobId/reclamation-approvals',
        'POST /v1/time-aware/gc-jobs/:jobId/reclamation-approvals',
        'POST /v1/time-aware/gc-jobs/:jobId/reclaim',
        'POST /v1/time-aware/gc-jobs/:jobId/replan',
        'GET /v1/graph/subgraph',
        'POST /v1/time-aware/refs/:refName/workspaces/:workspaceId/draft',
      ],
    }),
  );

  app.get('/v1/session', (c) => {
    const principal = c.get('principal');
    if (!principal) {
      return c.json({ error: { code: 'AUTH_UNAUTHENTICATED', message: 'Unauthorized.' } }, 401);
    }

    return c.json(
      {
        auth: {
          mode: deps.env.AUTH_MODE,
          okta_mode: deps.env.OKTA_MODE,
        },
        principal: {
          type: principal.type,
          id: principal.id,
          ...('email' in principal && principal.email ? { email: principal.email } : {}),
          ...('displayName' in principal && principal.displayName ? { display_name: principal.displayName } : {}),
          auth_method: principal.authMethod,
          scopes: principal.scopes,
          groups: principal.groups,
        },
      },
      200,
    );
  });

  return app;
}
