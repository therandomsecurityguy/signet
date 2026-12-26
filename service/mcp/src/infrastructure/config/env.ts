import { z } from 'zod';

import { parseTufBootstrapRoots } from '../../../../registry/application/services/tuf-metadata-service.js';

const EnvSchema = z.object({
  NODE_ENV: z.string().optional(),
  HOST: z.string().default('0.0.0.0'),
  PORT: z.coerce.number().int().positive().max(65535).default(3000),
  LOG_LEVEL: z
    .enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'])
    .default('info'),
  SERVICE_NAME: z.string().default('signet-mcp'),
  DATABASE_URL: z.string().default('file:./var/signet-mcp.db'),
  // Path to a PEM bundle of CAs for Postgres TLS (RDS regional CA). When set,
  // connections force sslmode=verify-full against that bundle.
  DATABASE_SSL_ROOT_CERT: z.string().optional(),
  // Peppers the API-key hash (HMAC-SHA256); must match service/api. Required in production.
  API_KEY_PEPPER: z.string().optional(),
  // Observability. When OTEL_EXPORTER_OTLP_ENDPOINT is set, traces are exported
  // to that OTLP/HTTP collector; otherwise they fall back to the console (dev).
  OTEL_EXPORTER_OTLP_ENDPOINT: z.string().optional(),
  MAX_ROWS_DEFAULT: z.coerce.number().int().positive().default(50),
  MAX_ROWS_HARD_MAX: z.coerce.number().int().positive().default(500),
  TOOL_TIMEOUT_MS_DEFAULT: z.coerce.number().int().positive().default(15_000),
  TOOL_TIMEOUT_MS_HARD_MAX: z.coerce.number().int().positive().default(60_000),
  MAX_OUTPUT_BYTES: z.coerce.number().int().positive().default(65_536),

  // Auth mode
  AUTH_MODE: z.enum(['api_key', 'okta', 'dual']).default('api_key'),

  // Okta (Stage 2)
  OKTA_MODE: z.enum(['mock', 'real']).default('mock'),
  // Mock auth is dev/test-only; any other environment (staging, prod, unset)
  // must opt in explicitly with ALLOW_MOCK_AUTH=true.
  ALLOW_MOCK_AUTH: z.string().optional(),
  OKTA_ISSUER: z.string().optional(),
  OKTA_AUDIENCE: z.string().optional(),
  OKTA_REQUIRED_SCOPES: z.string().optional(), // space-separated
  OKTA_GROUPS_CLAIM: z.string().default('groups'),
  // Cloudflare Access identity at the origin (the edge-authenticated human):
  // requests through Access carry a signed assertion the services verify.
  // Both must be set together (team domain + the app's audience tag).
  ACCESS_TEAM_DOMAIN: z.string().optional(),
  ACCESS_AUD: z.string().optional(),
  AUTHZ_RULES_JSON: z.string().optional(),

  // Registry (graph + CAS)
  REGISTRY_GRAPH_BACKEND: z.enum(['memory', 'json_file', 'sparql', 'd1']).default('memory'),
  REGISTRY_GRAPH_STATE_FILE: z.string().default('../../data/registry/graph/registry-state.json'),
  REGISTRY_SPARQL_QUERY_URL: z.string().optional(),
  REGISTRY_SPARQL_UPDATE_URL: z.string().optional(),
  REGISTRY_SPARQL_USERNAME: z.string().optional(),
  REGISTRY_SPARQL_PASSWORD: z.string().optional(),
  // Cloudflare D1 (REST API lane; the Cloudflare-native target uses
  // bindings instead). Required when REGISTRY_GRAPH_BACKEND=d1; the token
  // needs D1 Read/D1 Write permissions and is never committed.
  D1_ACCOUNT_ID: z.string().optional(),
  D1_DATABASE_ID: z.string().optional(),
  D1_API_TOKEN: z.string().optional(),
  REGISTRY_ARTIFACT_BACKEND: z.enum(['fs', 's3']).default('fs'),
  REGISTRY_OBJECTS_DIR: z.string().default('../../data/registry/objects'),
  REGISTRY_ARTIFACT_INTEGRITY_MODE: z.enum(['warn', 'enforce']).default('warn'),
  REGISTRY_S3_BUCKET: z.string().optional(),
  REGISTRY_S3_PREFIX: z.string().optional(),
  REGISTRY_S3_REGION: z.string().optional(),
  REGISTRY_S3_ENDPOINT: z.string().optional(),
  REGISTRY_S3_FORCE_PATH_STYLE: z
    .string()
    .optional()
    .transform((value) => (value === undefined ? undefined : value === 'true')),
  REGISTRY_S3_ACCESS_KEY_ID: z.string().optional(),
  REGISTRY_S3_SECRET_ACCESS_KEY: z.string().optional(),
  REGISTRY_S3_SESSION_TOKEN: z.string().optional(),

  // Time-aware read plane, mirroring service/api. MCP exposes read-only
  // inspection over the same canonical internal time-aware core.
  TIME_AWARE_GRAPH_BACKEND: z.enum(['json_file', 'memory', 'sparql']).default('json_file'),
  TIME_AWARE_GRAPH_STATE_FILE: z.string().default('../../data/registry/graph/time-aware-state.json'),
  TIME_AWARE_SPARQL_QUERY_URL: z.string().optional(),
  TIME_AWARE_SPARQL_UPDATE_URL: z.string().optional(),
  TIME_AWARE_SPARQL_USERNAME: z.string().optional(),
  TIME_AWARE_SPARQL_PASSWORD: z.string().optional(),
  TIME_AWARE_OBJECTS_DIR: z.string().default('../../data/registry/objects'),

  // Optional Tessera companion log, mirroring service/api. Enables the
  // read-only governance-log/companion-log anchoring comparison when
  // TESSERA_SIDECAR_URL, TRANSPARENCY_APPEND_LOG_ID, and one checkpoint trust
  // key (legacy PEM or spec note verifier) are set.
  TESSERA_SIDECAR_URL: z.string().optional(),
  TESSERA_SIDECAR_AUTH_TOKEN: z.string().optional(),
  TRANSPARENCY_APPEND_LOG_ID: z.string().optional(),
  TESSERA_LOG_PUBLIC_KEY: z.string().optional(),
  TESSERA_LOG_NOTE_VERIFIER: z.string().optional(),

  // Signet TUF-style root/targets profile. Disabled by default; bootstrap
  // digests are pinned out of band so a metadata upload cannot create trust.
  // MCP exposes read-only inspection only; TUF writes remain API-only.
  TUF_ENABLED: z
    .string()
    .optional()
    .transform((value) => value === 'true'),
  TUF_ROOT_BOOTSTRAP: z.string().default('{}'),
  // Mirror the API deployment's TUF signing policy so MCP read validation
  // fails closed with the same PQC-required threshold semantics.
  TUF_REQUIRE_PQC: z
    .enum(['true', 'false'])
    .optional()
    .transform((value) => value === 'true'),

  // Keyless (sigstore) signature trust policy, mirroring service/api.
  // KEYLESS_TRUSTED_ROOTS is a comma-separated list of PEM file paths
  // (roots/intermediates); KEYLESS_ALLOWED_ISSUERS and
  // KEYLESS_ALLOWED_SUBJECTS are comma-separated exact values / regular
  // expressions matched against the certificate identity. KEYLESS_REKOR_PUBLIC_KEY
  // (path to a PEM file) and KEYLESS_REKOR_LOG_ID (hex) are required together;
  // tlog-carrying bundles fail closed without them.
  KEYLESS_TRUSTED_ROOTS: z.string().optional(),
  KEYLESS_ALLOWED_ISSUERS: z.string().optional(),
  KEYLESS_ALLOWED_SUBJECTS: z.string().optional(),
  KEYLESS_REKOR_PUBLIC_KEY: z.string().optional(),
  KEYLESS_REKOR_LOG_ID: z.string().optional(),

  // Read gates. Revocation denial is on by default: serving revoked
  // publications unchecked is treated as a bug, not a policy choice. Set
  // REGISTRY_READ_DENY_REVOKED=false to restore the legacy fail-open
  // behaviour. The verification gate stays opt-in
  // (REGISTRY_READ_REQUIRE_VERIFIED=true): how strict verification must be is
  // a deployment policy. Setting both gives a default-deny posture.
  REGISTRY_READ_DENY_REVOKED: z
    .enum(['true', 'false'])
    .optional()
    .transform((value) => (value === undefined ? true : value === 'true')),
  REGISTRY_READ_REQUIRE_VERIFIED: z
    .enum(['true', 'false'])
    .optional()
    .transform((value) => (value === undefined ? undefined : value === 'true')),

  // Connector modes (worksession 02 default: mock)
  SNOWFLAKE_MODE: z.enum(['mock', 'real']).default('mock'),
  ATHENA_MODE: z.enum(['mock', 'real']).default('mock'),
  MOTHERDUCK_MODE: z.enum(['mock', 'real']).default('mock'),
  PINOT_MODE: z.enum(['mock', 'real']).default('mock'),

  // Pinot (required only when PINOT_MODE=real): the controller serves table
  // metadata, the broker serves /query/sql. The optional bearer token covers
  // auth-gated deployments.
  PINOT_CONTROLLER_URL: z.string().optional(),
  PINOT_BROKER_URL: z.string().optional(),
  PINOT_AUTH_TOKEN: z.string().optional(),

  // Kafka (required only when KAFKA_MODE=real): the metadata-only connector.
  // data.query is refused by the connector contract regardless of mode.
  // SASL/SSL material stays deployment secrets; the schema registry is
  // optional (topic record schemas become describe_table columns when set).
  KAFKA_MODE: z.enum(['mock', 'real']).default('mock'),
  KAFKA_BOOTSTRAP_SERVERS: z.string().optional(),
  KAFKA_CLIENT_ID: z.string().optional(),
  KAFKA_SCHEMA_REGISTRY_URL: z.string().optional(),
  KAFKA_SASL_MECHANISM: z.enum(['plain', 'scram-sha-256', 'scram-sha-512']).optional(),
  KAFKA_SASL_USERNAME: z.string().optional(),
  KAFKA_SASL_PASSWORD: z.string().optional(),
  KAFKA_SSL: z
    .string()
    .optional()
    .transform((value) => value === 'true'),
  // Bounded message sampling (docs/data-peek-design.md): off by default.
  // When off, data.peek refuses with PEEK_NOT_ENABLED_FOR_SOURCE.
  KAFKA_PEEK_ENABLED: z
    .string()
    .optional()
    .transform((value) => value === 'true'),

  // Kinesis (required only when KINESIS_MODE=real): the metadata-only stream
  // connector. AWS credentials and region come from the standard AWS chain
  // (shared with Athena); the optional prefix scopes listings by default.
  // Consumer lag is read best-effort from CloudWatch
  // (GetRecords.IteratorAgeMilliseconds); the period is clamped to
  // [60, 3600] seconds and the window is three periods.
  KINESIS_MODE: z.enum(['mock', 'real']).default('mock'),
  KINESIS_STREAM_NAME_PREFIX: z.string().optional(),
  KINESIS_LAG_PERIOD_SECONDS: z.coerce.number().int().positive().optional(),
  // Bounded message sampling (docs/data-peek-design.md): off by default.
  KINESIS_PEEK_ENABLED: z
    .string()
    .optional()
    .transform((value) => value === 'true'),

  // Snowflake (required only when SNOWFLAKE_MODE=real)
  SNOWFLAKE_ACCOUNT: z.string().optional(),
  SNOWFLAKE_USERNAME: z.string().optional(),
  SNOWFLAKE_PASSWORD: z.string().optional(),
  SNOWFLAKE_WAREHOUSE: z.string().optional(),
  SNOWFLAKE_DATABASE: z.string().optional(),
  SNOWFLAKE_SCHEMA: z.string().optional(),
  SNOWFLAKE_ROLE: z.string().optional(),

  // Athena (required only when ATHENA_MODE=real); credentials and region come
  // from the standard AWS environment chain (AWS_REGION, AWS_ACCESS_KEY_ID /
  // AWS_PROFILE / instance role, …).
  ATHENA_WORKGROUP: z.string().optional(),
  ATHENA_OUTPUT_S3: z.string().optional(),
  AWS_REGION: z.string().optional(),

  // MotherDuck (token required only when MOTHERDUCK_MODE=real); the token is
  // passed to the DuckDB driver config explicitly. MOTHERDUCK_DATABASE
  // defaults to the MotherDuck example database name.
  MOTHERDUCK_DATABASE: z.string().optional(),
  MOTHERDUCK_TOKEN: z.string().optional(),

  // Rate limiting
  RATE_LIMIT_ENABLED: z
    .string()
    .optional()
    .transform((value) => value !== 'false'),
  RATE_LIMIT_REQUESTS: z.coerce.number().int().positive().default(100),
  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().positive().default(60_000),
  // Bounded sampling gets its own, smaller bucket on top of the general
  // per-credential limit (docs/data-peek-design.md): it is the most
  // operationally expensive tool.
  PEEK_RATE_LIMIT_REQUESTS: z.coerce.number().int().positive().default(10),
  // Credential-guessing budget: failed authentications per client address
  // before the limiter rejects with 429. Independent of the per-credential
  // bucket, which cannot see guessing attempts (each guess is a new key).
  AUTH_FAILURE_LIMIT: z.coerce.number().int().positive().default(20),
  AUTH_FAILURE_WINDOW_MS: z.coerce.number().int().positive().default(15 * 60_000),
  REDIS_URL: z.string().optional(),
  // Optional bearer token protecting /metrics. When unset, /metrics stays
  // open and must be restricted at the network layer (the chart's
  // NetworkPolicies allow only ingress-controller and Prometheus namespaces).
  METRICS_AUTH_TOKEN: z.string().optional(),

  // CORS. Comma-separated allowlist of origins. When unset, CORS falls back to
  // '*' (dev only); production must set an explicit allowlist.
  CORS_ALLOWED_ORIGINS: z.string().optional(),

  // Cognitive layer (context management)
  COGNITIVE_LAYER_ENABLED: z
    .string()
    .optional()
    .transform((value) => value === 'true'),
  CONTEXT_BUDGET_TOKENS: z.coerce.number().int().positive().default(8_000),
  COGNITIVE_CACHE_TTL_MS: z.coerce.number().int().positive().default(300_000),
  COGNITIVE_CACHE_MAX_ENTRIES: z.coerce.number().int().positive().default(500),
}).superRefine((env, ctx) => {
  try {
    const bootstrapRoots = parseTufBootstrapRoots(env.TUF_ROOT_BOOTSTRAP);
    if (env.TUF_ENABLED && Object.keys(bootstrapRoots).length === 0) {
      ctx.addIssue({
        code: 'custom',
        message: 'TUF_ENABLED=true requires at least one TUF_ROOT_BOOTSTRAP entry.',
      });
    }
    if (env.TUF_REQUIRE_PQC && !env.TUF_ENABLED) {
      ctx.addIssue({
        code: 'custom',
        message: 'TUF_REQUIRE_PQC=true requires TUF_ENABLED=true.',
      });
    }
  } catch (err) {
    ctx.addIssue({
      code: 'custom',
      message: err instanceof Error ? err.message : 'Invalid TUF_ROOT_BOOTSTRAP.',
    });
  }
  if (env.TESSERA_LOG_PUBLIC_KEY && env.TESSERA_LOG_NOTE_VERIFIER) {
    ctx.addIssue({
      code: 'custom',
      message:
        'TESSERA_LOG_PUBLIC_KEY and TESSERA_LOG_NOTE_VERIFIER are mutually exclusive; configure the spec note verifier key or the legacy PEM, not both.',
    });
  }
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
    if (env.OKTA_MODE === 'mock') {
      ctx.addIssue({
        code: 'custom',
        message: 'OKTA_MODE=mock is not allowed in production; set OKTA_MODE=real.',
      });
    }
    if (env.AUTH_MODE === 'api_key') {
      ctx.addIssue({
        code: 'custom',
        message: 'AUTH_MODE=api_key is not allowed in production; use okta or dual.',
      });
    }
    if (!env.CORS_ALLOWED_ORIGINS) {
      ctx.addIssue({
        code: 'custom',
        message: 'CORS_ALLOWED_ORIGINS must be set to an explicit allowlist in production.',
      });
    }
    if (!env.API_KEY_PEPPER) {
      ctx.addIssue({
        code: 'custom',
        message: 'API_KEY_PEPPER must be set in production (peppers the API-key hash).',
      });
    }
  }
});

export type Env = z.infer<typeof EnvSchema>;

export function loadEnv(input: NodeJS.ProcessEnv = process.env): Env {
  return EnvSchema.parse(input);
}

