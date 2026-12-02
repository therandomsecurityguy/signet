import { Container } from '@cloudflare/containers';

// Container class for the Signet knowledge-manager webapp on the
// Cloudflare-native lane.
//
// The container runs the exact image the k8s lane ships
// (service/webapp/knowledge-manager, repo-root build context) — no port, no
// fork. Cloudflare Access fronts the custom domain; the webapp itself
// verifies the edge assertion (AUTH_MODE=access), so this Worker forwards
// requests unchanged.
//
// Sessions live in Cloudflare D1 (DATABASE_URL=d1://... + D1_API_TOKEN), so
// the container disk stays ephemeral and the single instance is
// interchangeable; sleepAfter scales it to zero between operator visits and
// keeps a working session warm while someone is using it.
//
// Configuration reaches the container process through the Worker's vars and
// secrets (bindings are not passed). Only string vars with allowlisted
// prefixes are forwarded, so exposing a new variable to the container is an
// explicit act — see sidecars/containers.ts for the same pattern.
function containerEnv(source: Cloudflare.Env, prefixes: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(source as unknown as Record<string, unknown>)) {
    if (typeof value !== 'string') continue;
    if (prefixes.some((prefix) => key.startsWith(prefix))) out[key] = value;
  }
  return out;
}

export class WebappContainer extends Container {
  constructor(ctx: unknown, env: Cloudflare.Env) {
    super(ctx, env);
    // The webapp image listens on 3200 (knowledge-manager Dockerfile).
    this.defaultPort = 3200;
    // Operators visit in bursts; 30m keeps an active session free of cold
    // starts without paying for idle time.
    this.sleepAfter = '30m';
    this.envVars = containerEnv(env, [
      'API_',
      'AUTH_MODE',
      'ACCESS_',
      'REGISTRY_API_TOKEN',
      'WEBAPP_ADMIN_EMAILS',
      'DATABASE_URL',
      'D1_API_TOKEN',
      'SESSION_',
      'OKTA_',
      'ALLOW_MOCK_AUTH',
      'FUSEKI_URL',
      'VOCBENCH_UI_URL',
      'MCP_URL',
      'SEMANTIC_TURKEY_',
      'HOST',
      'PORT',
      'LOG_LEVEL',
      'NODE_ENV',
    ]);
  }
}
