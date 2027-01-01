# Signet chart — secrets

Signet's secrets live in **AWS Secrets Manager** and are injected into the
`signet` Kubernetes Secret by an ExternalSecret (ESO). The chart renders the
SecretStore and ExternalSecret when `secrets.external.enabled: true` (set in
`values-<env>.yaml`); the workloads reference the `signet` Secret via
`secretKeyRef`.

The SecretStore is **owned by this release** (`secrets.external.createSecretStore:
true`) and authenticates to AWS with **IRSA** — the release ServiceAccount
carries `eks.amazonaws.com/role-arn`, bound by the `signet-data` Terraform module
to a role allowed to read the secret prefix. There is no platform-provisioned
store and no static AWS credentials in the chart.

## Secrets Manager keys

One Secrets Manager secret per key, under `<secret_prefix>/` (default
`signet-<env>/runtime`):

| Secrets Manager key (`<prefix>/<key>`) | k8s Secret key | Used by |
|---|---|---|
| `okta-client-secret` | `okta-client-secret` | webapp |
| `database-url` | `database-url` | api, mcp |
| `fuseki-admin-password` | `fuseki-admin-password` | fuseki |
| `redis-url` | `redis-url` | api, mcp |
| `api-key-pepper` | `api-key-pepper` | api, mcp |
| `api-key-previous-pepper` | `api-key-previous-pepper` | api, mcp (pepper rotation window only) |
| `tessera-log-private-key` | `tessera-log-private-key` | tessera-sidecar |
| `tessera-log-note-key` | `tessera-log-note-key` | tessera-sidecar (note mode) |
| `tessera-sidecar-auth-token` | `tessera-sidecar-auth-token` | api, tessera-sidecar |
| `shacl-runtime-token` | `shacl-runtime-token` | api, shacl-runtime |
| `d1-api-token` | `d1-api-token` | api, mcp (D1 lane only) |
| `witness-gossip-api-key` | `witness-gossip-api-key` | witness-gossip CronJob (only when `witnessGossip.enabled`) |
| `witness-gossip-directory-token` (optional) | `witness-gossip-directory-token` | witness-gossip CronJob peer-directory feed auth (only when `witnessGossip.peerDirectoryUrl` and `peerDirectoryTokenSecretKey` are set) |

S3 artifact access uses **IRSA**, not static keys: the release ServiceAccount's
role (from the `signet-data` module) grants the artifact-bucket policy, and the
AWS SDK picks up the web-identity credentials automatically. There are no
`s3-*` secret keys.

## Who owns which secret

- **Terraform-generated** (values in state, rotated by Terraform):
  `database-url`, `fuseki-admin-password`, `redis-url`, `api-key-pepper`. Created
  by the `signet-data` module.
- **Operator-seeded** (never in Terraform state, never in Helm values):
  `okta-client-secret`, `tessera-log-private-key`, `tessera-log-note-key`,
  `tessera-sidecar-auth-token`, `shacl-runtime-token`, `d1-api-token`,
  `api-key-previous-pepper` (only versioned during a pepper rotation window;
  see `docs/runbooks/secret-rotation.md`),
  `witness-gossip-api-key` (a registry API key with transparency write scope;
  only needed when `witnessGossip.enabled`), and optionally
  `witness-gossip-directory-token` (bearer token for a private peer-directory
  feed, only when `witnessGossip.peerDirectoryUrl` sets
  `peerDirectoryTokenSecretKey`), and optionally
  `witness-gossip-directory-keys` / `witness-gossip-directory-tokens` (signed
  peer-directory trusted public-key map and local token-ref map, only when
  `witnessGossip.peerDirectoryUrl` sets
  `peerDirectoryTrustedKeysSecretKey` / `peerDirectoryTokensSecretKey`),
  and optionally `witness-agent-witness-id` / `witness-agent-private-key`
  (witness-agent mode identity and private key, only when `witnessAgent.enabled`;
  supplied only as process env secret refs and never persisted to graph/CAS;
  `witnessAgent.signatureMode` and optional `witnessAgent.gossipTargets` are
  non-secret configuration values).

The `revalidation`, `webhookDelivery`, `workspaceExpiry`, and `tufTimestamp`
CronJobs are the
exceptions: they read operator credentials from **separate in-namespace
Secrets** named by their `apiKeySecretRef` values (keys
`revalidation-api-key` / `webhook-api-key` / `tuf-timestamp-api-key` /
`workspace-expiry-api-key`), not the release secret. Mint their keys with
`npm run create-api-key`; the `workspaceExpiry` key must carry
`time-aware:write` (legacy `write`/`lifecycle` keys also work); the revalidation key must carry
`revalidation:write` (legacy `write`/`lifecycle` keys also work, and
`revalidation.mode: recertify` should use a key you intend to have lifecycle
renewal authority; `revalidation.autoRecertify: true` (policy-controlled
scheduled renewal, cannot be combined with `revalidation.mode: recertify`)
also requires this key to have global/full configured namespace span because
the deterministic auto-recertify job and drain endpoints are global
governance triggers; when namespace enforcement is enabled, candidates are
restricted to the key's namespace; `revalidation.executePlannedOntologyImpact:
true` reuses this same key to drain only current-head automatic `revalidate`
jobs, which requires full configured namespace span — because an API key has
one immutable namespace, the key can drain automatic jobs only when the
configured namespace set is covered by that key, e.g. a `global`-only
deployment; a multi-namespace deployment must run the drain with a platform
credential instead or the CronJob exits non-zero with
`REVALIDATION_JOB_NAMESPACE_FORBIDDEN`), and the webhook drain key must carry
`webhooks:write`.
The `tufTimestamp` CronJob key must carry `tuf:write` (legacy
write/lifecycle keys also work). The optional external TUF signer bearer token
is also a separate in-namespace Secret named by `tuf.signer.tokenSecretRef`
(key `tuf.signer.tokenSecretKey`, default `tuf-signer-token`), not the release
Secret; keep it out of values/Terraform/graph/CAS/logs and rotate it with the
signer service.
Webhook signing also requires a separate Secret referenced by
`webhookDelivery.signingSecretRef` (default key `webhook-signing-secret`)
containing a random value of at least 32 characters. The signing secret is
used for outbound HMAC only and must never be placed in Helm values,
Terraform state, graph nodes, CAS evidence, or logs. Rotate it out-of-band and
coordinate the `WEBHOOK_SIGNING_KEY_ID` with receivers; pending retries use the
currently configured key.

## Seeding operator secrets

Seed once per env with the AWS CLI (values are not committed anywhere):

```bash
aws secretsmanager put-secret-value \
  --secret-id signet-prod/runtime/okta-client-secret \
  --secret-string "<okta-client-secret>"

# Transparency-log signer key. This MUST be byte-identical to the key used by
# the deployment you are migrating from — a different key breaks the signature
# chain. Export it from the source path, do not regenerate.
aws secretsmanager put-secret-value \
  --secret-id signet-prod/runtime/tessera-log-private-key \
  --secret-string file:///secure/path/tessera-log-key.pem
```

Rotate by updating the Secrets Manager value; ESO re-syncs on `refreshInterval`.
Set `secrets.external.refreshInterval` to control how quickly.

The tessera-sidecar fails closed: without `tessera-sidecar-auth-token`,
`/v1/*` returns 401. Seed it to enable bearer auth (the api presents the same
token on append/reconcile calls), or set
`tesseraSidecar.allowUnauthenticated: true` for local-development clusters
only:

```bash
aws secretsmanager put-secret-value \
  --secret-id signet-prod/runtime/tessera-sidecar-auth-token \
  --secret-string "$(openssl rand -hex 32)"
```

The k8s env is `optional: true` so pods start before the key is seeded — but
the sidecar then rejects `/v1/*` with `SIDECAR_AUTH_NOT_CONFIGURED` until the
token (or the explicit local-development opt-out) is configured.

The optional SHACL-AF runtime sidecar (`shaclRuntime.enabled`) reads the same
pattern: seed `shacl-runtime-token` and the api presents it on `/v1/validate`
calls (the runtime stays open when the token is unset — local development
only):

```bash
aws secretsmanager put-secret-value \
  --secret-id signet-prod/runtime/shacl-runtime-token \
  --secret-string "$(openssl rand -hex 32)"
```

Without `shaclRuntime.enabled` there is no `SHACL_RUNTIME_URL` on the api,
and policies using SHACL-AF rules, SPARQL functions, or custom SPARQL-based
constraint components fail closed validation with an explicit runtime
violation.

The matching checkpoint **public** key is not a secret. Set
`tesseraSidecar.logPublicKeyPem` to its PEM content (derive from the seeded
private key with `openssl pkey -pubout`) to enable registry-side transparency
reconciliation (`POST /v1/transparency-logs/reconcile`). For
transparency-dev note mode instead: generate a key with
`node scripts/make-tessera-note-key.mjs <log-origin>` (see
`docs/runbooks/secret-rotation.md`), seed the signer string as
`tessera-log-note-key`, set `tesseraSidecar.logNoteKeyFromSecret: true` (this
suppresses the PEM injection — one signing mode per deployment), and set the
public verifier string as `tesseraSidecar.logNoteVerifier` (mutually
exclusive with `logPublicKeyPem`).

## Cloudflare D1 lane

Signet's graph backend and its SQL stores (API keys, audit) can run on
Cloudflare D1 (SQLite) instead of Fuseki + Postgres — the
Cloudflare-native / self-hosted lane. No Java, no Postgres.

- Graph on D1: `registryGraph.backend: d1` plus `d1.accountId` /
  `d1.databaseId` (both required; the chart fails closed without them).
  Set `fuseki.enabled: false` — the bundled Fuseki is then unused.
- SQL stores on D1: `secrets.databaseUrl: d1://<account_id>/<database_id>`
  and `d1.enabled: true` (injects the token for the SQL provider).
  Mutually exclusive with the Postgres RDS URL.

Either lane needs the operator-seeded API token (D1 Read / D1 Write, never
in values) — seed it *before* enabling the lane; when the lane is active
the chart refuses to render without it (`secrets.create`) or the
ExternalSecret sync fails loudly (`secrets.external`, key mapped only when
the lane is active):

```bash
aws secretsmanager put-secret-value \
  --secret-id signet-prod/runtime/d1-api-token \
  --secret-string "<cloudflare-api-token>"
```

The token is injected as `D1_API_TOKEN`; the graph lane also consumes
`D1_ACCOUNT_ID` / `D1_DATABASE_ID` from the values above. Runtime access is
the Cloudflare REST API (`api.cloudflare.com`), so outbound egress to it
must be allowed in `networkPolicies.egressCidrs`-governed environments.
Operational notes: D1 databases cap at 10 GB and have no interactive
transactions (Signet applies migrations as atomic batches, which D1
guarantees all-or-nothing); back up with D1 Time Travel (30 days) — the
`fusekiBackup` CronJob is Fuseki-only and stays disabled on this lane.

## Non-secret per-env values

`values-<env>.yaml` carries non-secret placeholders filled by the environment
repo:

- `image.registry` — the ECR account, e.g. `<account-id>.dkr.ecr.<region>.amazonaws.com`
- `auth.oktaIssuer` / `auth.oktaClientId` — from your OIDC app
- `artifacts.s3.bucket` — the S3 artifact bucket
- `serviceAccount.roleArn` — the ESO IRSA role from `signet-data`
- `secrets.external.prefix` — the Secrets Manager prefix from `signet-data`
- `networkPolicies.egressCidrs` — the VPC CIDRs hosting Postgres/Redis
