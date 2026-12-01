import { buildAppDependencies } from '../../../service/mcp/src/app/dependencies.js';
import { buildApp } from '../../../service/mcp/src/app/server.js';
import { loadEnv } from '../../../service/mcp/src/infrastructure/config/env.js';
import { createD1BindingClient } from '../adapters/d1-binding.js';
import { DurableObjectRateLimitStore } from '../adapters/rate-limit-do.js';
import { R2CasArtifactStore } from '../adapters/r2-artifacts.js';

// The DO class must be exported from the Worker entry for the runtime to
// register it (wrangler `[[migrations]]`/`durable_objects` reference the
// class name).
export { RateLimiterDO } from '../adapters/rate-limit-do.js';

// Cloudflare-native mcp read plane.
//
// The wrangler `env` carries the service configuration as text vars plus the
// bindings. The bindings back ALL storage lanes behind the service's existing
// seams — the registry graph (`REGISTRY_GRAPH_BACKEND=d1`), the SQL stores
// (`DATABASE_URL=d1://…`, API keys + audit), and the artifact CAS (R2) — with
// no Cloudflare API token, no REST proxy, and no Postgres. The composition
// root is the same `buildAppDependencies` the Node service uses; the binding
// adapters arrive through `AppDependencyOverrides`.
type Bindings = {
  DB: D1Database;
  BUCKET: R2BucketLike;
  RATE_LIMITER: DurableObjectNamespaceLike;
} & Record<string, unknown>;

// One composition per isolate: `ready()` applies migrations once (atomic D1
// batches), then every request shares the app — the standard Worker lifetime
// for module state. A failed init is not cached, so the next request retries.
let appPromise: Promise<ReturnType<typeof buildApp>> | undefined;

function getApp(env: Bindings): Promise<ReturnType<typeof buildApp>> {
  if (!appPromise) {
    appPromise = (async () => {
      // loadEnv reads the service config from the vars (bindings are ignored).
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
