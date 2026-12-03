# Signet on Cloudflare — first deployment

From-zero setup for the Cloudflare-native target (`platform/cloudflare/`):
four Workers over one Signet instance — the mcp read plane, the api
management plane, the sidecars, and the knowledge-manager webapp (a
Container behind Cloudflare Access). This runbook covers account setup,
resources, secrets, first deploy, smoke tests, and the hardening path; the
target's boundaries and test story live in `platform/cloudflare/README.md`.

## What gets created

| Resource | Committed default name | Used by |
|---|---|---|
| D1 database | `signet-poc` | mcp + api — registry graph, API keys, audit |
| R2 bucket (artifacts) | `signet-poc-artifacts` | content-addressed artifact CAS |
| R2 bucket (tessera state) | `signet-poc-tessera` | sidecar tree state via R2's S3 API |
| Durable Object namespace `RATE_LIMITER` | per Worker | rate limiting |
| Container apps `TesseraSidecar`, `ShaclRuntime` | sidecars Worker | transparency + SHACL-AF |
| Container app `WebappContainer` | webapp Worker | knowledge-manager browser surface |
| Cloudflare Access apps (mcp/api/webapp) | Zero Trust | human login + machine service tokens |
| Cron trigger | api Worker | scheduled re-validation |

## Prerequisites

- **Cloudflare account with the Workers Paid plan** (~$5/mo): required for
  Containers; Durable Objects, D1, and R2 run within their plan allowances
  (R2 must be enabled once; Time Travel covers D1 for 30 days).
- Node 22 + this repo at a pinned tag (`git checkout v0.1.115` or later —
  releases carry signed prebuilt bundles too, see "Deploys from releases").
- Install the packages the Workers resolve through (no root workspace):

  ```bash
  cd platform/cloudflare && npm ci
  (cd ../../service/registry && npm ci)
  (cd ../../service/mcp && npm ci)
  (cd ../../service/api && npm ci)
  ```

- `npx wrangler login` (from `platform/cloudflare/`).
- Docker running — needed for the sidecars and webapp image builds.
- Decide names: the committed configs use `signet-*-poc`; Worker names are
  global per account and are the deployment identity — rename before the
  first deploy if you want different ones (all three configs + the bucket
  names).

## Step 0 — pick the posture

- **Internal smoke test (fastest):** keep `NODE_ENV=development` as
  committed, set a strong `API_KEY_PEPPER`, use the `*.workers.dev` URLs,
  share nothing publicly.
- **Production:** `NODE_ENV=production` is strict by design — it refuses
  `AUTH_MODE=api_key` (use `okta` or `dual`), requires `OKTA_MODE=real` +
  `OKTA_*` values, an explicit `CORS_ALLOWED_ORIGINS`, and
  `API_KEY_PEPPER`. Plan the Okta app + custom domain before switching.

## Step 1 — create the resources

```bash
cd platform/cloudflare
npx wrangler d1 create signet-<env>                 # record the database_id
npx wrangler r2 bucket create signet-<env>-artifacts
npx wrangler r2 bucket create signet-<env>-tessera  # sidecars only
```

For the WORM tier, enable **bucket locks** on the artifacts bucket
(dashboard → R2 → bucket → Settings). R2 has no S3 Object Lock API; locks are
bucket-level and account-editable — the target's README states that boundary.

## Step 2 — wire names/ids into the configs

Edit `wrangler.toml` **and** `wrangler.api.toml` (plus
`wrangler.sidecars.toml` for the state bucket and `wrangler.webapp.toml`
for the webapp — `API_ORIGIN`, `AUTH_MODE=access`, `ACCESS_TEAM_DOMAIN`,
`ACCESS_AUD`, `DATABASE_URL=d1://…`, `WEBAPP_ADMIN_EMAILS`):

- `database_name` / `database_id` → your D1 database (the committed
  `database_id` is a placeholder; `wrangler d1 create` prints the real one).
- `bucket_name` → your buckets. mcp and api MUST point at the SAME D1
  database and artifacts bucket — one instance, two surfaces.
- `name` → your Worker names (used in the URLs below).

Pre-flight locally: `npm test` (workerd suites) and
`npm run deploy:dry-run` (mcp + api bundles) from `platform/cloudflare/`.

## Step 3 — secrets (same value across the Workers that share it)

```bash
# The pepper peppers API-key hashes — set the SAME value on both planes
# (one shared key store), never in the config file.
npx wrangler secret put API_KEY_PEPPER --config wrangler.toml
npx wrangler secret put API_KEY_PEPPER --config wrangler.api.toml
```

Sidecars Worker (only when wiring transparency/SHACL-AF):

```bash
# Generate the companion-log signing key (note mode) and record the printed
# verifier string:
node ../../scripts/make-tessera-note-key.mjs <log-origin>
npx wrangler secret put TESSERA_LOG_NOTE_KEY --config wrangler.sidecars.toml
npx wrangler secret put TESSERA_SIDECAR_AUTH_TOKEN --config wrangler.sidecars.toml
npx wrangler secret put SHACL_RUNTIME_TOKEN --config wrangler.sidecars.toml
# R2 S3 credentials for the sidecar's tree state: create an R2 API token
# (dashboard → R2 → Manage API Tokens; Object Read & Write on the state
# bucket) and seed its access key pair:
npx wrangler secret put TESSERA_SIDECAR_AWS_ACCESS_KEY_ID --config wrangler.sidecars.toml
npx wrangler secret put TESSERA_SIDECAR_AWS_SECRET_ACCESS_KEY --config wrangler.sidecars.toml
```

Webapp Worker (`AUTH_MODE=access`; the service token is created in Zero
Trust → Access → Service Auth and must also be allowed on the api app's
machine policy, or webapp → api calls fail closed at sign-in):

```bash
npx wrangler secret put D1_API_TOKEN --config wrangler.webapp.toml            # D1 Read+Write for the session lane
npx wrangler secret put REGISTRY_API_TOKEN --config wrangler.webapp.toml      # dedicated agk_ key sessions act through
npx wrangler secret put ACCESS_SERVICE_TOKEN_ID --config wrangler.webapp.toml
npx wrangler secret put ACCESS_SERVICE_TOKEN_SECRET --config wrangler.webapp.toml
```

Set the non-secret companion vars in `wrangler.sidecars.toml`:
`TESSERA_LOG_ORIGIN`, `TESSERA_SIDECAR_AWS_ENDPOINT=https://<account_id>.r2.cloudflarestorage.com`
(region/path-style are already set for R2).

Wire the planes to the sidecars (vars on mcp + api configs; secrets matching
the sidecars' tokens):

```
TESSERA_SIDECAR_URL   = https://<sidecars-worker>.<subdomain>.workers.dev/tessera
SHACL_RUNTIME_URL     = https://<sidecars-worker>.<subdomain>.workers.dev/shacl
TESSERA_SIDECAR_AUTH_TOKEN, SHACL_RUNTIME_TOKEN   (secrets)
TESSERA_LOG_NOTE_VERIFIER = <verifier printed above>   (var)
```

## Step 4 — deploy

```bash
npx wrangler deploy --config wrangler.toml           # mcp (read plane)
npx wrangler deploy --config wrangler.api.toml       # api (management plane)
npx wrangler deploy --config wrangler.sidecars.toml  # sidecars (builds + pushes images; Docker)
npx wrangler deploy --config wrangler.webapp.toml    # webapp (builds + pushes its image; Docker)
```

Migrations apply automatically on the first request through the D1 batch
path (that first hit is slower). Deploying api before mcp or vice versa
doesn't matter — the schema is shared and idempotent.

## Step 5 — smoke test + first API key

```bash
curl -sf https://<mcp-worker>.<subdomain>.workers.dev/healthz
curl -sf https://<api-worker>.<subdomain>.workers.dev/healthz
curl -sf https://<sidecars-worker>.<subdomain>.workers.dev/healthz
```

The webapp is Access-fronted, so its smoke is the browser round-trip: load
the custom domain, sign in through Access, confirm the "Continue as …" panel
opens an operator session (the row lands in the D1 `webapp_sessions` table),
and navigation stays fast after the first container cold start.

Mint the first API key **against the deployed D1** from your laptop — the
services' key script supports the D1 REST lane (`d1://` URL + a Cloudflare
API token with D1 Read+Edit, created in the dashboard):

```bash
cd service/api        # or service/mcp — same store
DATABASE_URL='d1://<account_id>/<database_id>' \
D1_API_TOKEN='<cloudflare-api-token>' \
API_KEY_PEPPER='<the same pepper>' \
npm run create-api-key -- --owner-label "first-key"
```

Then smoke the surfaces:

```bash
curl -s -H "Authorization: Bearer agk_..." \
  https://<mcp-worker>.<subdomain>.workers.dev/v1/tools
curl -s -X POST -H "Authorization: Bearer agk_..." -H 'content-type: application/json' \
  -d '{}' https://<mcp-worker>.<subdomain>.workers.dev/v1/tools/registry.list_skills:execute
```

(Empty skill list is correct on a fresh instance; it proves auth + D1 graph
reads. The api's `GET /v1/skills` is public by design.)

## Step 6 — hardening and operations

- **Production posture**: switch `NODE_ENV=production`, `AUTH_MODE=okta|dual`,
  `OKTA_MODE=real` + `OKTA_*`, `CORS_ALLOWED_ORIGINS`; redeploy. Verify the
  production guards locally first (`helm`-free: `npm run deploy:dry-run` and
  a `wrangler dev` boot).
- **Zone transport hardening**: on the zone, enable Always Use HTTPS, HSTS
  (`max-age=31536000; includeSubDomains`), and a minimum TLS version of 1.2
  (plus automatic HTTPS rewrites). These are zone toggles — they gate the
  first visit to every auth surface; Worker/Access settings do not cover
  them.
- **Artifact integrity**: `REGISTRY_ARTIFACT_INTEGRITY_MODE=warn` reports CAS
  digest drift; production registries should set `enforce` so mismatched
  bytes are refused instead of served with a marker.
- **Access + custom domains**: front api/mcp with Cloudflare Access and
  custom hostnames before sharing broadly; the sidecars Worker is
  token-protected but should still stay internal.
- **Webapp sessions & cold starts**: sessions live in D1 (`webapp_sessions`,
  TTL via `SESSION_TTL_MINUTES`), so container restarts and image swaps never
  log operators out; the instance sleeps after 30m idle
  (`webapp/containers.ts`). Keeping it warm around the clock is a one-hook
  change (`onActivityExpired`) — idle cost is memory + disk while running;
  CPU bills only when active.
- **Webapp credential rotation**: rotate the `agk_` key with the
  create-api-key script against D1, the D1 token in the Cloudflare dashboard,
  and the Access service token in Zero Trust (re-allow the new token on the
  api app's machine policy). Two allowlists: the Access app's email policy
  controls who can sign in; `WEBAPP_ADMIN_EMAILS` controls admin-only routes
  (unset = nobody is an admin).
- **Observability**: Workers Logs are enabled (query strings redacted);
  add dashboards/alerts on error rate, and keep an eye on D1 rows-read.
- **Rate limits**: defaults are 100 requests / 60s per credential (Durable
  Object limiter); tune with `RATE_LIMIT_*` / `AUTH_FAILURE_*` vars.
- **Deploys from releases** (once the release wiring is in): download the
  signed bundles, `scripts/verify-cloudflare-bundles.sh <tag>`, then
  `npx wrangler versions upload --no-bundle --config wrangler.<env>.toml`
  and promote with `wrangler versions deploy` (gradual rollout — the same
  safety move as a chart bump).
- **Deploy credentials**: run `wrangler deploy` with a Workers-scoped API
  token (Workers Scripts + Containers write, routes, zone read) rather than
  an account-admin token; keep the D1 token and registry keys as separate
  least-privilege credentials, vaulted and rotated outside the configs.
- **Rollback**: `npx wrangler versions list` / `npx wrangler rollback`.
- **D1 backups**: Time Travel (30 days) covers point-in-time restore;
  artifacts on R2 persist independently.

## Pitfalls

- `NODE_ENV=production` **refuses** `AUTH_MODE=api_key` — that is the
  service's posture, not a config bug.
- The pepper must be identical on mcp and api, or API keys resolve on one
  plane and 401 on the other.
- Worker names are the identity: renaming after deploy creates a new Worker
  (old URLs/versions stay).
- The sidecars Worker builds images locally on deploy (Docker) and pushes
  them to Cloudflare's managed registry; container environments only receive
  string vars with the allowlisted prefixes (`TESSERA_`/`S3_`/`AWS_`,
  `SHACL_`).
- The committed `database_id`/bucket names are placeholders for the test
  lane; the deploy lane in an account needs real ones (Step 1–2).
- The webapp's container env only receives allowlisted var prefixes — a new
  variable must be added to the list in `webapp/containers.ts` before it
  reaches the app.
- An Access service token that is not listed on the api app's machine policy
  makes the webapp's own sign-in fail: the login validates the server key
  live before opening a session.
