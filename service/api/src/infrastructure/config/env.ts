import { z } from 'zod';

import { normalizeNamespaceIds } from '../../../../registry/domain/signet/db/graph/freeform/registry/namespaces.js';
import { parseTufBootstrapRoots } from '../../../../registry/application/services/tuf-metadata-service.js';
import {
  normalizeTufSignerAllowedOrigins,
  validateTufSignerUrl,
} from '../../../../registry/application/services/tuf-http-signer.js';
import { parseGcReclamationApprovalPolicies } from '../../../../registry/application/time-aware/gc-reclamation-approval-policy.js';

const EnvSchema = z.object({
  NODE_ENV: z.string().optional(),
  HOST: z.string().default('0.0.0.0'),
  PORT: z.coerce.number().int().positive().max(65535).default(3100),
  LOG_LEVEL: z
    .enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'])
    .default('info'),
  SERVICE_NAME: z.string().default('signet-api'),
  DATABASE_URL: z.string().default('file:./var/signet-api.db'),
  // Path to a PEM bundle of CAs for Postgres TLS (RDS regional CA). When set,
  // connections force sslmode=verify-full against that bundle.
  DATABASE_SSL_ROOT_CERT: z.string().optional(),
  // Observability. When OTEL_EXPORTER_OTLP_ENDPOINT is set, traces are exported
  // to that OTLP/HTTP collector; otherwise they fall back to the console (dev).
  OTEL_EXPORTER_OTLP_ENDPOINT: z.string().optional(),
  AUTH_MODE: z.enum(['api_key', 'okta', 'dual']).default('api_key'),
  OKTA_MODE: z.enum(['mock', 'real']).default('mock'),
  // Mock auth is dev/test-only; any other environment (staging, prod, unset)
  // must opt in explicitly with ALLOW_MOCK_AUTH=true.
  ALLOW_MOCK_AUTH: z.string().optional(),
  OKTA_ISSUER: z.string().optional(),
  OKTA_AUDIENCE: z.string().optional(),
  OKTA_REQUIRED_SCOPES: z.string().optional(),
  OKTA_GROUPS_CLAIM: z.string().default('groups'),
  OKTA_ADMIN_GROUPS: z.string().optional(),
  // Cloudflare Access identity at the origin (the edge-authenticated human):
  // requests through Access carry a signed assertion the services verify.
  // Both must be set together (team domain + the app's audience tag).
  ACCESS_TEAM_DOMAIN: z.string().optional(),
  ACCESS_AUD: z.string().optional(),
  // Self-serve API keys. The pepper is the salt for the scrypt-based key hash
  // so a database leak alone cannot verify guesses; it is required in
  // production.
  // During a pepper rotation window, API_KEY_PREVIOUS_PEPPER holds the old
  // pepper: hashes matching it still authenticate and are transparently
  // rehashed to API_KEY_PEPPER on successful resolve.
  // TTL is the default expiry applied to newly minted keys (days).
  API_KEY_PEPPER: z.string().optional(),
  API_KEY_PREVIOUS_PEPPER: z
    .string()
    .optional()
    .transform((value) => (value === '' ? undefined : value)),
  API_KEY_DEFAULT_TTL_DAYS: z.coerce.number().int().positive().default(90),
  REGISTRY_GRAPH_BACKEND: z.enum(['json_file', 'memory', 'sparql', 'd1']).default('json_file'),
  REGISTRY_GRAPH_STATE_FILE: z.string().default('../../data/registry/graph/api-state.json'),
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
  TESSERA_SIDECAR_URL: z.string().optional(),
  // Shared bearer token for registry <-> tessera-sidecar calls; must match
  // the sidecar's TESSERA_SIDECAR_AUTH_TOKEN when the sidecar enforces auth.
  TESSERA_SIDECAR_AUTH_TOKEN: z.string().optional(),
  // Keyless (sigstore) signature trust policy: KEYLESS_TRUSTED_ROOTS is a
  // comma-separated list of PEM file paths (roots/intermediates);
  // KEYLESS_ALLOWED_ISSUERS and KEYLESS_ALLOWED_SUBJECTS are comma-separated
  // exact values / regular expressions.
  // API-key write-scope enforcement: `enforce` (default) rejects writes whose
  // key lacks the required fine-grained scope with 403 INSUFFICIENT_SCOPE;
  // `warn` records scope_warning auth events and allows (compat/migration mode).
  SCOPE_ENFORCEMENT: z.enum(['warn', 'enforce']).default('enforce'),
  // Opt-in writer isolation for the skill/agent publication plane. Public
  // catalog reads remain anonymous; namespace metadata lives on logical
  // roots, never inside signed version properties.
  REGISTRY_NAMESPACE_ENFORCEMENT: z
    .string()
    .optional()
    .transform((value) => value === 'true'),
  REGISTRY_NAMESPACES: z
    .string()
    .default('global')
    .refine((value) => {
      const entries = value.split(',').map((entry) => entry.trim()).filter(Boolean);
      return entries.length > 0 && entries.every((entry) => normalizeNamespaceIds([entry]).length === 1);
    }, { message: 'REGISTRY_NAMESPACES must be a comma-separated list of valid namespace IDs.' }),
  // Signet TUF-style root/targets profile. Disabled by default; bootstrap
  // digests are pinned out of band so a metadata upload cannot create trust.
  TUF_ENABLED: z.string().optional().transform((value) => value === 'true'),
  TUF_ROOT_BOOTSTRAP: z.string().default('{}'),
  // Deployment-wide TUF signing policy: require every role threshold to be
  // met by valid ML-DSA-65 signatures alone. Defaults to true; set false to
  // explicitly allow classical threshold signatures.
  TUF_REQUIRE_PQC: z
    .enum(['true', 'false'])
    .optional()
    .transform((value) => value !== 'false'),
  // Optional external TUF signer seam (discrete key custody; no private key
  // material in the registry, graph, or CAS). Disabled when URL is unset.
  TUF_SIGNER_URL: z.string().url().optional(),
  TUF_SIGNER_ALLOWED_ORIGINS: z.string().optional(),
  TUF_SIGNER_TOKEN: z
    .string()
    .optional()
    .transform((value) => (value === '' ? undefined : value)),
  TUF_SIGNER_TIMEOUT_MS: z.coerce.number().int().min(100).max(30_000).default(5_000),
  TUF_SIGNER_MAX_ATTEMPTS: z.coerce.number().int().min(1).max(5).default(2),
  TUF_SIGNER_ALLOW_HTTP: z
    .string()
    .optional()
    .transform((value) => value === 'true'),
  // Bounded online timestamp renewal validity windows.
  TUF_TIMESTAMP_DEFAULT_LIFETIME_SECONDS: z.coerce
    .number()
    .int()
    .min(1)
    .max(31_536_000)
    .default(86_400),
  TUF_TIMESTAMP_MAX_LIFETIME_SECONDS: z.coerce
    .number()
    .int()
    .min(1)
    .max(31_536_000)
    .default(604_800),
  TUF_TIMESTAMP_EXPIRING_WITHIN_SECONDS: z.coerce
    .number()
    .int()
    .min(1)
    .max(31_536_000)
    .default(86_400),
  // Named GC reclamation approval quorum policies as a JSON object:
  // {"<policy-id>": {"quorum": 2, "description": "optional"}}. Jobs can bind
  // a policy id to snapshot its quorum into immutable job properties.
  GC_RECLAMATION_APPROVAL_POLICIES: z.string().default('{}'),
  // Explicit deployment opt-in for policy-controlled scheduled automatic
  // recertification jobs. Default false; invalid values fail boot closed.
  REVALIDATION_AUTO_RECERTIFY: z
    .enum(['true', 'false'])
    .optional()
    .transform((value) => value === 'true'),
  KEYLESS_TRUSTED_ROOTS: z.string().optional(),
  KEYLESS_ALLOWED_ISSUERS: z.string().optional(),
  KEYLESS_ALLOWED_SUBJECTS: z.string().optional(),
  // Rekor transparency-log trust for keyless bundles: the log's public key
  // (path to a PEM file) and the log id (hex). Both are required together;
  // tlog-carrying bundles fail closed without them.
  KEYLESS_REKOR_PUBLIC_KEY: z.string().optional(),
  KEYLESS_REKOR_LOG_ID: z.string().optional(),
  TRANSPARENCY_APPEND_LOG_ID: z.string().optional(),
  // Optional SHACL-AF runtime sidecar (service/shacl-runtime): executes
  // rules, SPARQL functions, custom constraint components, and bounded
  // sh:expression node expressions. Policies using those constructs fail
  // closed validation without it.
  SHACL_RUNTIME_URL: z.string().url().optional(),
  SHACL_RUNTIME_TOKEN: z.string().optional(),
  // PEM content of the native companion log's checkpoint key; enables
  // transparency reconciliation when set alongside TESSERA_SIDECAR_URL and
  // TRANSPARENCY_APPEND_LOG_ID. Legacy key identity (SPKI-derived hint).
  TESSERA_LOG_PUBLIC_KEY: z.string().optional(),
  // Spec transparency-dev verifier key (`<name>+<hash8hex>+<base64>`) for the
  // companion log's Ed25519 checkpoint key; mutually exclusive with
  // TESSERA_LOG_PUBLIC_KEY. Preferred: binds signatures to key identity per
  // the signed-note spec.
  TESSERA_LOG_NOTE_VERIFIER: z.string().optional(),
  // Optional advisory LLM validation backend (never blocks validation; the
  // deterministic heuristic is the always-on fallback).
  // - llm_validator_provider: 'http' (generic {prompt,input} JSON seam) or
  //   'openai-compatible' (Chat Completions: OpenAI, vLLM, Ollama /v1, ...)
  // - llm_validator_api_key: bearer token for the endpoint (secret; never
  //   logged or recorded in evidence)
  // - llm_validator_json_mode: request response_format json_object
  LLM_VALIDATOR_URL: z.string().url().optional(),
  LLM_VALIDATOR_MODEL: z.string().optional(),
  LLM_VALIDATOR_PROVIDER: z.enum(['http', 'openai-compatible']).default('http'),
  LLM_VALIDATOR_API_KEY: z.string().optional(),
  LLM_VALIDATOR_JSON_MODE: z
    .string()
    .optional()
    .transform((value) => value === 'true'),
  TIME_AWARE_GRAPH_BACKEND: z.enum(['json_file', 'memory', 'sparql']).default('json_file'),
  TIME_AWARE_GRAPH_STATE_FILE: z.string().default('../../data/registry/graph/time-aware-state.json'),
  TIME_AWARE_SPARQL_QUERY_URL: z.string().optional(),
  TIME_AWARE_SPARQL_UPDATE_URL: z.string().optional(),
  TIME_AWARE_SPARQL_USERNAME: z.string().optional(),
  TIME_AWARE_SPARQL_PASSWORD: z.string().optional(),
  TIME_AWARE_OBJECTS_DIR: z.string().default('../../data/registry/objects'),
  // Optional storage-backed GraphWriteGate lease. When enabled, wrapped
  // registry/time-aware graph mutations, CAS puts, and exclusive reclamation
  // deletion serialize across independent API processes/Worker isolates that
  // share the SQL database. Disabled by default (in-process gate only).
  WRITE_GATE_LEASE_ENABLED: z
    .enum(['true', 'false'])
    .optional()
    .transform((value) => value === 'true'),
  WRITE_GATE_LEASE_KEY: z
    .string()
    .min(1)
    .max(200)
    .default('signet:graph-write-gate'),
  WRITE_GATE_LEASE_TTL_MS: z.coerce.number().int().min(100).max(600_000).default(30_000),
  WRITE_GATE_LEASE_ACQUIRE_TIMEOUT_MS: z.coerce
    .number()
    .int()
    .min(100)
    .max(600_000)
    .default(30_000),
  WRITE_GATE_LEASE_RETRY_MS: z.coerce.number().int().min(1).max(10_000).default(25),

  // Rate limiting. When REDIS_URL is set, the limiter is distributed across
  // replicas via Redis; otherwise it falls back to an in-memory store (dev).
  RATE_LIMIT_ENABLED: z
    .string()
    .optional()
    .transform((value) => value !== 'false'),
  RATE_LIMIT_REQUESTS: z.coerce.number().int().positive().default(100),
  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().positive().default(60_000),
  // Credential-guessing budget: failed authentications per client address
  // before the limiter rejects with 429. Independent of the per-credential
  // bucket, which cannot see guessing attempts (each guess is a new key).
  AUTH_FAILURE_LIMIT: z.coerce.number().int().positive().default(20),
  AUTH_FAILURE_WINDOW_MS: z.coerce.number().int().positive().default(15 * 60_000),
  // Runtime de facto observation feed limits: bounded daily aggregates,
  // per-principal quota, and a dedicated per-credential rate bucket.
  DE_FACTO_OBSERVATION_RETENTION_DAYS: z.coerce.number().int().min(1).max(365).default(90),
  DE_FACTO_OBSERVATION_MAX_TERMS: z.coerce.number().int().min(1).max(10_000).default(2_000),
  DE_FACTO_OBSERVATION_PRINCIPAL_DAILY_LIMIT: z.coerce.number().int().min(1).max(100_000).default(1_000),
  DE_FACTO_OBSERVATION_RATE_LIMIT_REQUESTS: z.coerce.number().int().positive().max(1_000).default(60),
  REDIS_URL: z.string().optional(),
  // Trust event feed: the SSE stream polls the shared governance log for new
  // events on this cadence (cross-replica safe; delivery latency = cadence).
  EVENTS_STREAM_POLL_MS: z.coerce.number().int().positive().default(3000),
  // Signed webhook delivery (management plane only). Disabled by default;
  // enabling requires an explicit origin allowlist and a deployment-managed
  // HMAC secret (never stored in graph nodes/CAS or echoed by the API).
  WEBHOOKS_ENABLED: z
    .string()
    .optional()
    .transform((value) => value === 'true'),
  WEBHOOK_SIGNING_KEY_ID: z.string().min(1).max(100).default('signet-v1'),
  WEBHOOK_SIGNING_SECRET: z.string().min(32).optional(),
  WEBHOOK_ALLOWED_ORIGINS: z.string().optional(),
  WEBHOOK_TIMEOUT_MS: z.coerce.number().int().positive().default(5_000),
  WEBHOOK_MAX_ATTEMPTS: z.coerce.number().int().positive().max(100).default(8),
  WEBHOOK_RETRY_BASE_MS: z.coerce.number().int().positive().default(1_000),
  WEBHOOK_RETRY_MAX_MS: z.coerce.number().int().positive().default(60_000),
  WEBHOOK_DRAIN_BATCH_SIZE: z.coerce.number().int().positive().max(1_000).default(50),
  // Development-only escape hatch; production validation rejects it.
  WEBHOOK_ALLOW_HTTP: z
    .string()
    .optional()
    .transform((value) => value === 'true'),
  // Optional bearer token protecting /metrics. When unset, /metrics stays
  // open and must be restricted at the network layer (the chart's
  // NetworkPolicies allow only ingress-controller and Prometheus namespaces).
  METRICS_AUTH_TOKEN: z.string().optional(),

  // CORS. Comma-separated allowlist of origins. When unset, CORS falls back to
  // '*' (dev only); production must set an explicit allowlist.
  CORS_ALLOWED_ORIGINS: z.string().optional(),
}).superRefine((env, ctx) => {
  try {
    const bootstrapRoots = parseTufBootstrapRoots(env.TUF_ROOT_BOOTSTRAP);
    if (env.TUF_ENABLED && Object.keys(bootstrapRoots).length === 0) {
      ctx.addIssue({ code: 'custom', message: 'TUF_ENABLED=true requires at least one TUF_ROOT_BOOTSTRAP entry.' });
    }
  } catch (err) {
    ctx.addIssue({ code: 'custom', message: err instanceof Error ? err.message : 'Invalid TUF_ROOT_BOOTSTRAP.' });
  }
  if (env.TUF_TIMESTAMP_DEFAULT_LIFETIME_SECONDS > env.TUF_TIMESTAMP_MAX_LIFETIME_SECONDS) {
    ctx.addIssue({
      code: 'custom',
      message:
        'TUF_TIMESTAMP_DEFAULT_LIFETIME_SECONDS cannot exceed TUF_TIMESTAMP_MAX_LIFETIME_SECONDS.',
    });
  }
  if (env.TUF_SIGNER_TOKEN && !env.TUF_SIGNER_URL) {
    ctx.addIssue({
      code: 'custom',
      message: 'TUF_SIGNER_TOKEN requires TUF_SIGNER_URL to be set.',
    });
  }
  try {
    const allowedOrigins = normalizeTufSignerAllowedOrigins(env.TUF_SIGNER_ALLOWED_ORIGINS);
    if (env.TUF_SIGNER_URL) {
      validateTufSignerUrl(env.TUF_SIGNER_URL, {
        allow_http: env.TUF_SIGNER_ALLOW_HTTP,
        allowed_origins: allowedOrigins,
      });
    }
  } catch (err) {
    ctx.addIssue({
      code: 'custom',
      message: err instanceof Error ? err.message : 'Invalid TUF signer configuration.',
    });
  }
  try {
    parseGcReclamationApprovalPolicies(env.GC_RECLAMATION_APPROVAL_POLICIES);
  } catch (err) {
    ctx.addIssue({
      code: 'custom',
      message:
        err instanceof Error ? err.message : 'Invalid GC_RECLAMATION_APPROVAL_POLICIES.',
    });
  }
  if (env.LLM_VALIDATOR_PROVIDER !== 'http' && !env.LLM_VALIDATOR_URL) {
    ctx.addIssue({
      code: 'custom',
      message: 'LLM_VALIDATOR_PROVIDER requires LLM_VALIDATOR_URL to be set.',
    });
  }
  if (env.LLM_VALIDATOR_API_KEY && !env.LLM_VALIDATOR_URL) {
    ctx.addIssue({
      code: 'custom',
      message: 'LLM_VALIDATOR_API_KEY requires LLM_VALIDATOR_URL to be set.',
    });
  }
  if (env.TESSERA_LOG_PUBLIC_KEY && env.TESSERA_LOG_NOTE_VERIFIER) {
    ctx.addIssue({
      code: 'custom',
      message:
        'TESSERA_LOG_PUBLIC_KEY and TESSERA_LOG_NOTE_VERIFIER are mutually exclusive; configure the spec note verifier key or the legacy PEM, not both.',
    });
  }
  if (env.API_KEY_PREVIOUS_PEPPER && !env.API_KEY_PEPPER) {
    ctx.addIssue({
      code: 'custom',
      message: 'API_KEY_PREVIOUS_PEPPER requires API_KEY_PEPPER to be set.',
    });
  }
  if (env.API_KEY_PREVIOUS_PEPPER && env.API_KEY_PREVIOUS_PEPPER === env.API_KEY_PEPPER) {
    ctx.addIssue({
      code: 'custom',
      message: 'API_KEY_PREVIOUS_PEPPER must differ from API_KEY_PEPPER.',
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
  if (env.WEBHOOKS_ENABLED && !env.WEBHOOK_ALLOWED_ORIGINS) {
    ctx.addIssue({
      code: 'custom',
      message: 'WEBHOOK_ALLOWED_ORIGINS must be set when WEBHOOKS_ENABLED is true.',
    });
  }
  if (env.WEBHOOKS_ENABLED && !env.WEBHOOK_SIGNING_SECRET) {
    ctx.addIssue({
      code: 'custom',
      message: 'WEBHOOK_SIGNING_SECRET (>=32 characters) must be set when WEBHOOKS_ENABLED is true.',
    });
  }
  if (env.NODE_ENV === 'production') {
    if (env.WEBHOOK_ALLOW_HTTP === true) {
      ctx.addIssue({
        code: 'custom',
        message: 'WEBHOOK_ALLOW_HTTP is not allowed in production.',
      });
    }
    if (env.TUF_SIGNER_ALLOW_HTTP === true) {
      ctx.addIssue({
        code: 'custom',
        message: 'TUF_SIGNER_ALLOW_HTTP is not allowed in production.',
      });
    }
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
