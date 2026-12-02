import { z } from 'zod';

const EnvSchema = z.object({
  NODE_ENV: z.string().optional(),
  HOST: z.string().default('0.0.0.0'),
  PORT: z.coerce.number().int().positive().max(65535).default(3200),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
  API_ORIGIN: z.string().url().default('http://localhost:3100'),
  // VocBench UI link, shown only when set (ontology authoring is opt-in).
  VOCBENCH_UI_URL: z.string().url().optional(),
  // Fuseki endpoint shown on the query-shortcuts page. Cluster-internal in prod.
  FUSEKI_URL: z.string().url().default('http://localhost:3030'),
  // Optional links surfaced on the home page (API docs / MCP endpoint).
  API_DOCS_URL: z.string().optional(),
  MCP_URL: z.string().optional(),
  DATABASE_URL: z.string().default('file:./var/knowledge-manager.db'),
  // Cloudflare D1 session lane (container deployments): token with D1
  // Read/Write on the session database. Required when DATABASE_URL uses
  // d1://<account_id>/<database_id>.
  D1_API_TOKEN: z.string().optional(),
  AUTH_MODE: z.enum(['api_key', 'okta', 'dual', 'access']).default('api_key'),
  OKTA_MODE: z.enum(['mock', 'real']).default('mock'),
  // Mock auth is dev/test-only; any other environment (staging, prod, unset)
  // must opt in explicitly with ALLOW_MOCK_AUTH=true.
  ALLOW_MOCK_AUTH: z.string().optional(),
  OKTA_ISSUER: z.string().url().optional(),
  OKTA_CLIENT_ID: z.string().optional(),
  OKTA_CLIENT_SECRET: z.string().optional(),
  OKTA_REDIRECT_URI: z.string().url().default('http://localhost:3200/session/callback'),
  OKTA_SCOPES: z.string().default('openid profile email'),
  OKTA_ADMIN_GROUPS: z.string().default('app_signet_admin'),
  // Cloudflare Access identity path (AUTH_MODE=access): the webapp verifies
  // the edge-signed `Cf-Access-Jwt-Assertion` against the team JWKS and this
  // application's audience tag, then binds the server session to the
  // verified email.
  ACCESS_TEAM_DOMAIN: z.string().optional(),
  ACCESS_AUD: z.string().optional(),
  // The API token the operator session acts through (validated at login via
  // `GET /v1/session`) and the service-token pair used to reach an
  // Access-fronted `service/api`.
  REGISTRY_API_TOKEN: z.string().optional(),
  ACCESS_SERVICE_TOKEN_ID: z.string().optional(),
  ACCESS_SERVICE_TOKEN_SECRET: z.string().optional(),
  // Comma-separated operator emails allowed into admin-only routes. Unset
  // fails closed (nobody is an admin).
  WEBAPP_ADMIN_EMAILS: z.string().optional(),
  SESSION_COOKIE_NAME: z.string().min(1).default('knowledge_manager_session'),
  SESSION_TTL_MINUTES: z.coerce.number().int().positive().default(480),
  SEMANTIC_TURKEY_BASE_URL: z.string().url().optional(),
  SEMANTIC_TURKEY_EMAIL: z.string().optional(),
  SEMANTIC_TURKEY_PASSWORD: z.string().optional(),
}).superRefine((env, ctx) => {
  // Mock auth is dev/test-only when Okta auth is actually selected: staging,
  // prod, or any unrecognized NODE_ENV requires an explicit opt-in.
  if (
    env.OKTA_MODE === 'mock' &&
    (env.AUTH_MODE === 'okta' || env.AUTH_MODE === 'dual') &&
    env.NODE_ENV !== 'test' &&
    env.NODE_ENV !== 'development' &&
    env.ALLOW_MOCK_AUTH !== 'true'
  ) {
    ctx.addIssue({
      code: 'custom',
      message: 'OKTA_MODE=mock is only allowed in test/development or with ALLOW_MOCK_AUTH=true.',
    });
  }
  if (env.NODE_ENV === 'production') {
    if (env.OKTA_MODE === 'mock' && (env.AUTH_MODE === 'okta' || env.AUTH_MODE === 'dual')) {
      ctx.addIssue({
        code: 'custom',
        message: 'OKTA_MODE=mock is not allowed in production; set OKTA_MODE=real.',
      });
    }
    if (env.AUTH_MODE === 'api_key') {
      ctx.addIssue({
        code: 'custom',
        message: 'AUTH_MODE=api_key is not allowed in production; use okta, dual, or access.',
      });
    }
    if (env.AUTH_MODE === 'access') {
      for (const [name, value] of [
        ['ACCESS_TEAM_DOMAIN', env.ACCESS_TEAM_DOMAIN],
        ['ACCESS_AUD', env.ACCESS_AUD],
        ['REGISTRY_API_TOKEN', env.REGISTRY_API_TOKEN],
      ] as const) {
        if (!value) {
          ctx.addIssue({
            code: 'custom',
            message: `${name} is required for AUTH_MODE=access in production.`,
          });
        }
      }
    }
  }
  // The Access service-token pair is all-or-nothing: half a credential can
  // only fail confusingly at request time.
  if (Boolean(env.ACCESS_SERVICE_TOKEN_ID) !== Boolean(env.ACCESS_SERVICE_TOKEN_SECRET)) {
    ctx.addIssue({
      code: 'custom',
      message: 'ACCESS_SERVICE_TOKEN_ID and ACCESS_SERVICE_TOKEN_SECRET must be set together.',
    });
  }
});

export type Env = z.infer<typeof EnvSchema>;

export function loadEnv(input: NodeJS.ProcessEnv = process.env): Env {
  return EnvSchema.parse(input);
}
