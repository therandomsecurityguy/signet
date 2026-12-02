import { serve } from '@hono/node-server';

import { buildApp } from './app.js';
import { loadEnv } from './config/env.js';
import { logger } from './logging/pino.js';
import { HttpRegistryApiClient } from './clients/registry-api.js';
import { HttpSemanticTurkeyClient } from './clients/semantic-turkey.js';
import { D1OperatorSessionStore, SqliteOperatorSessionStore } from './session-store.js';

const env = loadEnv();
// Session persistence lane: SQLite on disk (dev / k8s with a volume) or
// Cloudflare D1 over the REST API (container deployments — the container
// disk is ephemeral, sessions must not ride on it).
const sessionStore = env.DATABASE_URL.startsWith('d1://')
  ? await D1OperatorSessionStore.create({
      databaseUrl: env.DATABASE_URL,
      apiToken: requireD1Token(env.D1_API_TOKEN),
      ttlMinutes: env.SESSION_TTL_MINUTES,
    })
  : await SqliteOperatorSessionStore.create({
      databaseUrl: env.DATABASE_URL,
      ttlMinutes: env.SESSION_TTL_MINUTES,
    });

function requireD1Token(token: string | undefined): string {
  if (!token) {
    throw new Error('D1_API_TOKEN is required when DATABASE_URL uses d1://');
  }
  return token;
}

const app = buildApp({
  env,
  registryApi: new HttpRegistryApiClient({
    apiOrigin: env.API_ORIGIN,
    // The registry API is Access-fronted in production; the dedicated
    // service token carries the webapp through the edge as a machine.
    ...(env.ACCESS_SERVICE_TOKEN_ID && env.ACCESS_SERVICE_TOKEN_SECRET
      ? {
          accessServiceHeaders: {
            'CF-Access-Client-Id': env.ACCESS_SERVICE_TOKEN_ID,
            'CF-Access-Client-Secret': env.ACCESS_SERVICE_TOKEN_SECRET,
          },
        }
      : {}),
  }),
  semanticTurkey: new HttpSemanticTurkeyClient({
    ...(env.SEMANTIC_TURKEY_BASE_URL ? { baseUrl: env.SEMANTIC_TURKEY_BASE_URL } : {}),
    ...(env.SEMANTIC_TURKEY_EMAIL ? { email: env.SEMANTIC_TURKEY_EMAIL } : {}),
    ...(env.SEMANTIC_TURKEY_PASSWORD ? { password: env.SEMANTIC_TURKEY_PASSWORD } : {}),
  }),
  sessionStore,
});

serve(
  {
    fetch: app.fetch,
    hostname: env.HOST,
    port: env.PORT,
  },
  (info) => {
    logger.info({ port: info.port }, 'knowledge-manager listening');
  },
);
