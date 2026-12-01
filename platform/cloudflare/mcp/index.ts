import { buildAppDependencies } from '../../../service/mcp/src/app/dependencies.js';
import { buildApp } from '../../../service/mcp/src/app/server.js';
import { loadEnv } from '../../../service/mcp/src/infrastructure/config/env.js';
import { createD1BindingClient } from '../adapters/d1-binding.js';

// Cloudflare-native mcp read plane.
//
// The wrangler `env` carries the service configuration as text vars plus the
// DB binding. The binding backs BOTH storage lanes behind the service's
// existing seams — the registry graph (`REGISTRY_GRAPH_BACKEND=d1`) and the
// SQL stores (`DATABASE_URL=d1://…`, API keys + audit) — with no Cloudflare
// API token, no REST proxy, and no Postgres. The composition root is the same
// `buildAppDependencies` the Node service uses; the binding arrives through
// `AppDependencyOverrides`.
type Bindings = {
  DB: D1Database;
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
      const deps = buildAppDependencies(parsed, { d1_client: d1 });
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
