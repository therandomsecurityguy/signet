import type { AppDependencies } from '../../../service/api/src/app/dependencies.js';
import { buildAppDependencies } from '../../../service/api/src/app/dependencies.js';
import { buildApp } from '../../../service/api/src/app/server.js';
import { loadEnv } from '../../../service/api/src/infrastructure/config/env.js';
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
};

export type WebhookRunResult = Awaited<ReturnType<ReturnType<typeof buildAppDependencies>['registryCore']['drainWebhookDeliveries']>>;

// Scheduled re-validation (the k8s lane runs the same create→execute flow
// from a CronJob over HTTP; on Workers the handler drives the use case
// in-process, so no API key or loopback request is involved). Non-destructive
// by design: re-validation records fresh validation runs and never changes
// lifecycle status. Trigger + parameters come from wrangler
// (`[triggers].crons`, REVALIDATION_SCOPE / REVALIDATION_LIMIT).
export async function runScheduledRevalidation(env: Bindings): Promise<RevalidationRunResult> {
  const deps = await getDeps(env);
  const scope = typeof env.REVALIDATION_SCOPE === 'string' && env.REVALIDATION_SCOPE ? env.REVALIDATION_SCOPE : 'due';
  const limitValue = Number(env.REVALIDATION_LIMIT);
  const limit = Number.isFinite(limitValue) && limitValue > 0 ? limitValue : 25;
  const jobId = `revalidate-cron-${new Date().toISOString().replace(/[:.]/g, '-')}`;

  const { created } = await deps.revalidation.createJob({
    job_id: jobId,
    author: 'revalidation-cron',
    scope: scope as 'due' | 'approaching' | 'all',
    limit,
  });
  const summary = await deps.revalidation.executeJob({ job_id: jobId, author: 'revalidation-cron' });
  return {
    job_id: jobId,
    created,
    status: typeof summary.properties['status'] === 'string' ? summary.properties['status'] : 'unknown',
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
    // Promise.all preserves cron-failure visibility: either lane rejecting
    // rejects the scheduled invocation (the platform can retry it).
    ctx.waitUntil(Promise.all([revalidation, webhooks]));
  },
};
