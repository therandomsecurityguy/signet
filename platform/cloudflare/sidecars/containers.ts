import { Container } from '@cloudflare/containers';

// Container classes for the Signet sidecars on the Cloudflare-native lane.
//
// The containers run the exact images the k8s lane ships
// (service/tessera-sidecar, service/shacl-runtime) — no port, no fork. The
// sidecars keep their own auth (`TESSERA_SIDECAR_AUTH_TOKEN`,
// `SHACL_RUNTIME_TOKEN`): this Worker forwards requests, it is transport,
// not an identity.
//
// Configuration reaches the container processes through the Worker's vars
// and secrets (bindings are not passed). Only string vars with allowlisted
// prefixes are forwarded, so exposing a new variable to a container is an
// explicit act — see `containerEnv` below.
function containerEnv(source: Cloudflare.Env, prefixes: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(source as unknown as Record<string, unknown>)) {
    if (typeof value !== 'string') continue;
    if (prefixes.some((prefix) => key.startsWith(prefix))) out[key] = value;
  }
  return out;
}

export class TesseraSidecar extends Container {
  constructor(ctx: unknown, env: Cloudflare.Env) {
    super(ctx, env);
    // The sidecar image listens on 3400 (service/tessera-sidecar Dockerfile).
    this.defaultPort = 3400;
    this.sleepAfter = '10m';
    // State lives in R2 through its S3 API (TESSERA_SIDECAR_BUCKET +
    // TESSERA_SIDECAR_AWS_* — see README), so the container itself stays
    // stateless and interchangeable.
    this.envVars = containerEnv(env, [
      'TESSERA_',
      'S3_',
      'AWS_',
      'PORT',
      'HOST',
      'LOG_LEVEL',
      'NODE_ENV',
    ]);
  }
}

export class ShaclRuntime extends Container {
  constructor(ctx: unknown, env: Cloudflare.Env) {
    super(ctx, env);
    // The SHACL-AF runtime image listens on 3300 (infra/Dockerfile).
    this.defaultPort = 3300;
    this.sleepAfter = '10m';
    this.envVars = containerEnv(env, ['SHACL_', 'PORT', 'HOST', 'LOG_LEVEL', 'NODE_ENV']);
  }
}
