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
// path. A failed init is not cached, so the next request retries.
let appPromise: Promise<ReturnType<typeof buildApp>> | undefined;

function getApp(env: Bindings): Promise<ReturnType<typeof buildApp>> {
  if (!appPromise) {
    appPromise = (async () => {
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
      return buildApp(deps);
    })().catch((error: unknown) => {
      appPromise = undefined;
      throw error;
    });
  }
  return appPromise;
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
};
