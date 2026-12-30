import type { AppDependencies } from '../../../service/api/src/app/dependencies.js';
import { buildAppDependencies } from '../../../service/api/src/app/dependencies.js';
import { buildApp } from '../../../service/api/src/app/server.js';
import { loadEnv } from '../../../service/api/src/infrastructure/config/env.js';
import {
  GLOBAL_NAMESPACE,
  normalizeNamespaceIds,
} from '../../../service/api/src/domain/principal/namespaces.js';
import { createD1BindingClient } from '../adapters/d1-binding.js';
import { DurableObjectRateLimitStore } from '../adapters/rate-limit-do.js';
import { R2CasArtifactStore } from '../adapters/r2-artifacts.js';

// The DO class must be exported from the Worker entry for the runtime to
// register it (wrangler `[[migrations]]`/`durable_objects` reference the
// class name).
export { RateLimiterDO } from '../adapters/rate-limit-do.js';

// Cloudflare-native api Worker (management plane).
//
// Same composition root as the mcp entry, over the api service: the wrangler
// bindings back all storage lanes behind the existing seams — registry graph
// (D1), SQL stores (D1: API keys, audit), artifact CAS (R2) — and the
// management surface (OpenAPI routes, `/v1/*`) runs unchanged. Node-only
// packages stay inert through the shims/aliases (see shims/, wrangler
// [alias], vitest.config.ts).
type Bindings = {
  DB: D1Database;
  BUCKET: R2BucketLike;
  RATE_LIMITER: DurableObjectNamespaceLike;
} & Record<string, unknown>;

// One composition per isolate; migrations apply once through the D1 batch
// path. Failed inits are not cached, so the next request (or cron run)
// retries.
let depsPromise: Promise<AppDependencies> | undefined;
let appPromise: Promise<ReturnType<typeof buildApp>> | undefined;

function getDeps(env: Bindings): Promise<AppDependencies> {
  if (!depsPromise) {
    depsPromise = (async () => {
      const parsed = loadEnv(env as unknown as NodeJS.ProcessEnv);
      const d1 = createD1BindingClient(env.DB);
      const artifacts = new R2CasArtifactStore(env.BUCKET, {
        integrity_mode: parsed.REGISTRY_ARTIFACT_INTEGRITY_MODE,
      });
      const rateLimit = new DurableObjectRateLimitStore(env.RATE_LIMITER);
      const deps = buildAppDependencies(parsed, {
        d1_client: d1,
        artifact_store: artifacts,
        rate_limit_store: rateLimit,
      });
      await deps.ready();
      return deps;
    })().catch((error: unknown) => {
      depsPromise = undefined;
      throw error;
    });
  }
  return depsPromise;
}

function getApp(env: Bindings): Promise<ReturnType<typeof buildApp>> {
  if (!appPromise) {
    appPromise = getDeps(env).then(buildApp).catch((error: unknown) => {
      appPromise = undefined;
      throw error;
    });
  }
  return appPromise;
}

export type RevalidationRunResult = {
  job_id: string;
  created: boolean;
  status: string;
  ontology_impact_drain?: Awaited<
    ReturnType<ReturnType<typeof buildAppDependencies>['registryCore']['drainPlannedOntologyImpactJobs']>
  >;
  auto_recertify_job_id?: string;
  auto_recertify_drain?: Awaited<
    ReturnType<ReturnType<typeof buildAppDependencies>['registryCore']['drainPlannedAutoRecertifyJobs']>
  >;
};

function parseRevalidationBooleanFlag(value: unknown, name: string): boolean {
  if (value === undefined || value === '' || value === false || value === 'false') return false;
  if (value === true || value === 'true') return true;
  throw new Error(`invalid ${name}: ${String(value)}`);
}

export type WebhookRunResult = Awaited<ReturnType<ReturnType<typeof buildAppDependencies>['registryCore']['drainWebhookDeliveries']>>;

export type WorkspaceExpiryRunResult =
  | { status: 'disabled' }
  | Awaited<ReturnType<ReturnType<typeof buildAppDependencies>['timeAwareCore']['expireDueWorkspaces']>>;

// Opt-in scheduled workspace lifecycle expiry sweep. Disabled unless
// WORKSPACE_EXPIRY_ENABLED=true; limit comes from WORKSPACE_EXPIRY_LIMIT
// (1..200, default 50). Uses the same bounded core seam as the k8s CronJob's
// POST /v1/time-aware/workspaces/expire-due call.
export async function runScheduledWorkspaceExpiry(env: Bindings): Promise<WorkspaceExpiryRunResult> {
  const enabled = parseRevalidationBooleanFlag(
    env.WORKSPACE_EXPIRY_ENABLED,
    'WORKSPACE_EXPIRY_ENABLED',
  );
  if (!enabled) return { status: 'disabled' };
  const rawLimit = env.WORKSPACE_EXPIRY_LIMIT;
  const limitValue = Number(rawLimit === undefined || rawLimit === '' ? 50 : rawLimit);
  if (!Number.isSafeInteger(limitValue) || limitValue < 1 || limitValue > 200) {
    throw new Error(`invalid WORKSPACE_EXPIRY_LIMIT: ${String(rawLimit)}`);
  }
  const deps = await getDeps(env);
  return await deps.timeAwareCore.expireDueWorkspaces({
    author: 'workspace-expiry-cron',
    limit: limitValue,
  });
}

// Scheduled re-validation/recertification (the k8s lane runs the same
// create→execute flow from a CronJob over HTTP; on Workers the handler drives
// the use case in-process, so no API key or loopback request is involved).
// `mode: revalidate` (default) records fresh validation runs and never changes
// lifecycle status; `mode: recertify` opts into automatic certification renewal
// through the same validation, review, and publication trust gates. Trigger +
// parameters come from wrangler (`[triggers].crons`, REVALIDATION_MODE /
// REVALIDATION_SCOPE / REVALIDATION_LIMIT).
export async function runScheduledRevalidation(env: Bindings): Promise<RevalidationRunResult> {
  const scope = typeof env.REVALIDATION_SCOPE === 'string' && env.REVALIDATION_SCOPE ? env.REVALIDATION_SCOPE : 'due';
  const limitValue = Number(env.REVALIDATION_LIMIT);
  const limit = Number.isFinite(limitValue) && limitValue > 0 ? limitValue : 25;
  const rawMode = typeof env.REVALIDATION_MODE === 'string' && env.REVALIDATION_MODE
    ? env.REVALIDATION_MODE
    : 'revalidate';
  if (rawMode !== 'revalidate' && rawMode !== 'recertify') {
    throw new Error(`invalid REVALIDATION_MODE: ${rawMode}`);
  }
  const executePlannedOntologyImpact = parseRevalidationBooleanFlag(
    env.REVALIDATION_EXECUTE_PLANNED_ONTOLOGY_IMPACT,
    'REVALIDATION_EXECUTE_PLANNED_ONTOLOGY_IMPACT',
  );
  const autoRecertify = parseRevalidationBooleanFlag(
    env.REVALIDATION_AUTO_RECERTIFY,
    'REVALIDATION_AUTO_RECERTIFY',
  );
  if (autoRecertify && rawMode === 'recertify') {
    throw new Error('REVALIDATION_AUTO_RECERTIFY cannot be combined with REVALIDATION_MODE=recertify');
  }
  const deps = await getDeps(env);
  const mode = rawMode;
  const jobId = `${mode === 'recertify' ? 'recertify-cron' : 'revalidate-cron'}-${new Date()
    .toISOString()
    .replace(/[:.]/g, '-')}`;

  const { created } = await deps.revalidation.createJob({
    job_id: jobId,
    author: 'revalidation-cron',
    created_by: 'revalidation-cron',
    mode,
    scope: scope as 'due' | 'approaching' | 'all',
    limit,
  });
  const configuredNamespaces = normalizeNamespaceIds([
    GLOBAL_NAMESPACE,
    ...(deps.env.REGISTRY_NAMESPACES ?? GLOBAL_NAMESPACE).split(',').map((entry) => entry.trim()),
  ]);
  const authority = {
    actor: 'revalidation-cron',
    namespace_enforcement: deps.env.REGISTRY_NAMESPACE_ENFORCEMENT,
    allowed_namespaces: deps.env.REGISTRY_NAMESPACE_ENFORCEMENT
      ? configuredNamespaces
      : [],
    all_namespaces: true,
  };
  const summary = await deps.revalidation.executeJob({
    job_id: jobId,
    author: 'revalidation-cron',
    authority,
  });
  let autoRecertifyJobId: string | undefined;
  let autoRecertifyDrain: RevalidationRunResult['auto_recertify_drain'];
  if (autoRecertify) {
    const createdAuto = await deps.revalidation.createAutoRecertifyJob({
      author: 'revalidation-cron',
      created_by: 'revalidation-cron',
      limit,
    });
    autoRecertifyJobId = String(createdAuto.value.properties['job_id'] ?? '');
    autoRecertifyDrain = await deps.revalidation.drainPlannedAutoRecertifyJobs({
      author: 'revalidation-cron',
      authority,
      limit: 25,
    });
    if (autoRecertifyDrain.failed_count > 0) {
      throw new Error(
        `scheduled auto-recertify drain failed for ${autoRecertifyDrain.failed_count} job(s)`,
      );
    }
  }
  let ontologyImpactDrain: RevalidationRunResult['ontology_impact_drain'];
  if (executePlannedOntologyImpact) {
    ontologyImpactDrain = await deps.revalidation.drainPlannedOntologyImpactJobs({
      author: 'revalidation-cron',
      authority,
      limit: 25,
    });
    if (ontologyImpactDrain.failed_count > 0) {
      throw new Error(
        `scheduled ontology-impact drain failed for ${ontologyImpactDrain.failed_count} job(s)`,
      );
    }
  }
  return {
    job_id: jobId,
    created,
    status: typeof summary.properties['status'] === 'string' ? summary.properties['status'] : 'unknown',
    ...(ontologyImpactDrain ? { ontology_impact_drain: ontologyImpactDrain } : {}),
    ...(autoRecertifyJobId ? { auto_recertify_job_id: autoRecertifyJobId } : {}),
    ...(autoRecertifyDrain ? { auto_recertify_drain: autoRecertifyDrain } : {}),
  };
}

// Durable webhook drain: uses the same in-process core seam as the scoped
// HTTP endpoint. Delivery is disabled (a no-op) unless explicitly configured
// with an origin allowlist + deployment-managed signing secret.
export async function runScheduledWebhookDelivery(env: Bindings): Promise<WebhookRunResult> {
  const deps = await getDeps(env);
  const rawLimit = Number(env.WEBHOOK_DRAIN_BATCH_SIZE);
  const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? rawLimit : undefined;
  return await deps.registryCore.drainWebhookDeliveries(limit !== undefined ? { limit } : undefined);
}

export default {
  async fetch(request: Request, env: Bindings, ctx: ExecutionContext): Promise<Response> {
    let app: ReturnType<typeof buildApp>;
    try {
      app = await getApp(env);
    } catch (error) {
      const message = error instanceof Error ? error.message : 'initialization failed';
      return Response.json({ error: { code: 'INIT_FAILED', message } }, { status: 500 });
    }
    return app.fetch(request, env, ctx);
  },

  async scheduled(_controller: ScheduledController, env: Bindings, ctx: ExecutionContext): Promise<void> {
    // No catch: a failed run rejects the scheduled invocation, which the
    // platform records (and retries per cron semantics) instead of losing the
    // failure in a log line.
    const revalidation = runScheduledRevalidation(env).then((result) => {
      console.log(JSON.stringify({ event: 'revalidation_cron', ...result }));
    });
    const webhooks = runScheduledWebhookDelivery(env).then((result) => {
      console.log(JSON.stringify({ event: 'webhook_cron', ...result }));
    });
    const workspaceExpiry = runScheduledWorkspaceExpiry(env).then((result) => {
      console.log(JSON.stringify({ event: 'workspace_expiry_cron', ...result }));
    });
    // Promise.all preserves cron-failure visibility: any lane rejecting
    // rejects the scheduled invocation (the platform can retry it).
    ctx.waitUntil(Promise.all([revalidation, webhooks, workspaceExpiry]));
  },
};
