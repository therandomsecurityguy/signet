# Cloudflare-native Signet (in-repo target)

Signet's **Cloudflare-native target**: Workers entries and Cloudflare adapters
over the **same canonical core** the k8s services use. This is not a fork —
the registry semantics live in `service/registry` and the mcp read plane in
`service/mcp`; this package only supplies the runtime surface (Workers entry,
bindings, aliases) for them. The k8s chart/release flow is untouched.

> Status: **track complete — release-wired.** The release workflow now also
> builds + signs all four Worker bundles (mcp, api, sidecars, webapp) and
> attaches them to GitHub
> releases (verify with `scripts/verify-cloudflare-bundles.sh`). The released
> sidecar images
> run as Cloudflare Containers behind a thin transport Worker, the api Worker
> runs the scheduled re-validation cron **in-process** (same create→execute
> flow as the k8s CronJob, no API key or loopback call), and all four
> Workers enable structured Workers Logs. mcp and api boot under workerd
> against real Cloudflare
> bindings: D1 carries the registry graph and the SQL stores (API keys,
> audit), **R2 carries the artifact CAS** (same content-addressing and
> read-time digest verification as the fs/s3 stores), **rate limiting runs on
> Durable Objects** (strictly ordered per key across isolates, alarm-cleaned
> windows), migrations apply through D1 batch, and the production surfaces
> answer from them — mcp's `/v1/tools` + `/mcp` and the api's OpenAPI routes
> (public reads, D1-backed write auth, fail-closed `/v1/artifacts/{sha256}`).

## Layout

```
platform/cloudflare/
  mcp/index.ts         # Workers entry for the read plane (Hono fetch handler)
  api/index.ts         # Workers entry for the management plane (OpenAPIHono)
  adapters/            # Cloudflare-side port implementations
    d1-binding.ts      #   DB binding → D1ClientLike (graph + SQL stores)
    r2-artifacts.ts    #   BUCKET binding → ArtifactStore (content-addressed CAS)
    rate-limit-do.ts   #   RATE_LIMITER namespace → RateLimitStore (Durable Object)
  shims/               # Node-only packages made loadable-but-inert (see below)
  sidecars/index.ts    # transport Worker for the containerized sidecars
  sidecars/containers.ts # Container classes (tessera-sidecar, shacl-runtime)
  webapp/index.ts      # transport Worker for the knowledge-manager Container
  webapp/containers.ts # WebappContainer (port 3200, sleeps after 30m idle)
  tests/               # vitest, running inside workerd via @cloudflare/vitest-plugin
    mcp/               #   mcp entry e2e + module-graph guard
    api/               #   api entry e2e + module-graph guard
    sidecars/          #   routing contract (container stubs; live needs Docker)
    webapp/            #   transport contract (same container-stub approach)
    adapters/          #   D1/R2/DO adapter suites (run under the mcp project)
  wrangler.toml        # bindings + vars for BOTH `wrangler deploy` and the tests
  wrangler.api.toml    #   same, for the api Worker (shared resource names)
  wrangler.sidecars.toml # container apps + DO bindings for the sidecars Worker
  wrangler.webapp.toml # container app + DO binding for the webapp Worker
  vitest.config.ts     # one project per Worker, same wrangler configs as deploy
  env.d.ts             # curated Workers typings (D1, R2, env, cloudflare:workers)
```

## Running it

```bash
# once: the shared core resolves through these installs (no root workspace)
(cd ../../service/registry && npm ci)
(cd ../../service/mcp && npm ci)
(cd ../../service/api && npm ci)   # the api Worker entry imports service/api
npm install          # this package

npm run typecheck    # tsc over this package + the shared core it imports
npm test             # vitest: workerd runtime, real (miniflare) D1 binding
npm run deploy:dry-run   # what `wrangler deploy` would upload
```

`npm test` runs three vitest projects — `mcp` (including the adapter
suites), `api`, and `containers` (sidecars + webapp transport contracts) —
each against its own wrangler config, covering:

- `tests/adapters/d1-binding.spec.ts` — the binding adapter against real D1 SQL:
  round-trips, **transactional batch** (a failing statement rolls the batch
  back), the service migrator's batch path, and an API-key store round-trip.
- `tests/adapters/r2-artifacts.spec.ts` — the CAS adapter against the real R2
  binding: round-trip + content address, `[prefix/]ab/<sha256>` layout,
  null for unknown/malformed addresses, and tamper handling (warn reports
  `digest_verified: false`, enforce refuses the read).
- `tests/adapters/rate-limit-do.spec.ts` — the Durable Object limiter: fixed window
  with a stable reset, per-key isolation, **strict per-key ordering under
  concurrent increments** (counts are exactly 1..10), and window expiry.
- `tests/mcp/mcp-worker.spec.ts` — end-to-end through the real entry
  (`exports.default` service binding): boot + migrations, D1-backed API-key
  auth, authenticated tool listing, D1 graph seed, `registry.list_skills`
  returning the seeded skill over HTTP, and `registry.get_artifact` serving
  bytes put through the R2 store with `digest_verified: true` from a live
  re-hash (unknown addresses follow the tool's error envelope).
- `tests/api/api-worker.spec.ts` — the api entry end-to-end: public reads on
  D1, write auth with a D1-backed key (401 without; created skill visible on
  the next read), DO-backed rate-limit headers, and `/v1/artifacts/{sha256}`
  over R2 with the fail-closed HTTP contract (`Content-Digest` + verified
  marker, strong ETag/immutable caching, verified `If-None-Match` 304s;
  tampered bytes → 409, even in `warn` mode).
- `tests/{mcp,api}/*-module-graph.spec.ts` — regression guards: both
  Workers' shared module graphs (composition root, HTTP app, registry core)
  stay loadable under workerd.
- `tests/sidecars/routing.spec.ts` — the transport contract: prefix
  stripping, header (auth) passthrough, singleton instance names, and 404s
  that never touch a container. Live container behavior needs Docker and is
  exercised by `wrangler dev`/deploy, not CI.
- `tests/webapp/routing.spec.ts` — the webapp transport contract: every
  request (path, query, headers — the Access assertion included) is
  forwarded unchanged to the singleton container instance. Runs under the
  containers project (workerd, stubbed container stub).
- `tests/api/revalidation-cron.spec.ts` — the scheduled runner against real
  bindings: creates + executes a re-validation job over the D1-backed graph
  and the recorded evidence (author, scope, limit, completed status) is
  read back from D1.

## How the shared code runs here

- **One composition root.** `mcp/index.ts` calls the same
  `buildAppDependencies(env, overrides)` the Node services use; the D1 binding
  arrives through `AppDependencyOverrides.d1_client` and backs **both** lanes:
  the registry graph (`REGISTRY_GRAPH_BACKEND=d1`) and the SQL stores
  (`DATABASE_URL=d1://…` — API keys, audit). No Cloudflare API token, no REST
  proxy, no Postgres. The Node services pass no overrides and keep the REST
  lane.
- **Writer coordination across isolates.** `wrangler.api.toml` sets
  `WRITE_GATE_LEASE_ENABLED=true`, so wrapped graph/CAS mutations and guarded
  reclamation deletion take an exclusive `write_gate_leases` lease row in the
  shared D1 database (atomic `INSERT ... ON CONFLICT ... RETURNING` /
  owner-checked `UPDATE`/`DELETE`, heartbeat renewed). This serializes
  cooperating Worker isolates and API replicas; direct out-of-band D1/R2
  writers and lease TTL/clock assumptions remain outside that cooperative
  fence.
- **D1 semantics.** The binding client implements the shared `D1ClientLike`
  seam: single statements for reads/writes, `batch` for the transactional
  path. D1 has no interactive transactions, which is why the migrator applies
  each migration as one atomic batch (see `service/*/persistence/migrator.ts`).
- **Config.** `wrangler.toml`'s `[vars]` carry the service configuration
  (`loadEnv` reads them; bindings are ignored). Production deployments
  override `API_KEY_PEPPER` (and optionally set `API_KEY_PREVIOUS_PEPPER` on
  both Workers during a rotation window), set `NODE_ENV=production` (which the service
  validates strictly: real Okta, CORS allowlist, explicit pepper), and keep
  secrets out of the committed file. The API Worker also exposes opt-in
  writer isolation via `REGISTRY_NAMESPACE_ENFORCEMENT` and
  `REGISTRY_NAMESPACES` (default `global`); public reads remain anonymous,
  and existing API keys/logical roots migrate to `global`. See
  `docs/namespaces.md`.
- **Workers-safe metrics.** `process`-level default metrics are skipped where
  the runtime cannot provide them (`process.cpuUsage` probe in the shared
  telemetry module); the service's own counters/histograms work everywhere.
- **Signed webhook cron.** The API scheduled handler also drains the durable
  management-plane webhook outbox through the same core seam as
  `POST /v1/webhook-deliveries/drain`. It is a no-op until
  `WEBHOOKS_ENABLED=true`, `WEBHOOK_ALLOWED_ORIGINS`, and a deployment-managed
  `WEBHOOK_SIGNING_SECRET` are configured; see
  `docs/webhook-delivery.md`. No MCP write tools are introduced.

## Shims: Node-only packages made inert

The service's composition root reaches a few Node-only packages (native
addons, TCP clients, userland stream/OTel builds). Under workerd they must
neither crash the module graph nor pretend to work. `shims/*.js` + aliases in
`vitest.config.ts` (`resolve.alias`) and `wrangler.toml` (`[alias]`) make them
loadable and **fail loudly on use** — the k8s lane keeps the real packages:

| package | why it cannot run | shape of the shim |
|---|---|---|
| `sqlite3`, `pg` | native addon / `node:net`; this lane is D1 | throws on use |
| `ioredis` | TCP; this lane rate-limits through the Durable Object limiter | throws on construction |
| `snowflake-sdk` | native TCP driver + unloadable winston tree; stays container-side | throws on connect |
| `@duckdb/node-api` | native NAPI addon; stays container-side | throws on instance creation |
| `readable-stream` | userland primordials clash with workerd's `node:util` | re-exports `node:stream` (same behavior the package delegates to on Node ≥ 16) |
| `@opentelemetry/api` | bundler-style extensionless ESM imports break the raw loader | no-op `trace`/`context` (no provider is registered on this lane — identical semantics) |

Rules for these files: plain JS (they are loaded by the runtime's CJS/ESM
shim without a TypeScript transform), small, and either behaviorally exact
for this lane or an explicit failure — never silent. Workerd compatibility is
verified by `tests/mcp/worker-module-graph.spec.ts` and
`tests/api/api-module-graph.spec.ts`; add a shim only when a real
package cannot load, and document it here.

## Sidecar containers

The two stateful sidecars from the k8s lane run as Cloudflare Containers
behind one transport Worker (`sidecars/index.ts`, `wrangler.sidecars.toml`),
built from the **same released Dockerfiles**:

- `service/tessera-sidecar` (port 3400) — native transparency log, checkpoint
  notes, reconciliation endpoint. Its tree state lives in **R2 through R2's
  S3 API** (`TESSERA_SIDECAR_BUCKET`, `TESSERA_SIDECAR_AWS_ENDPOINT=https://<account>.r2.cloudflarestorage.com`,
  `TESSERA_SIDECAR_REGION=auto`, `TESSERA_SIDECAR_FORCE_PATH_STYLE=true`,
  plus `TESSERA_SIDECAR_AWS_ACCESS_KEY_ID/SECRET` as secrets), so the
  container is stateless and interchangeable.
- `service/shacl-runtime` (port 3300) — pyshacl SHACL-AF execution.

Routing: `/tessera/*` and `/shacl/*` proxy to one named instance per sidecar
(prefix stripped, `Authorization` forwarded — the sidecars keep their own
tokens, this Worker is transport, not identity). Container configuration
arrives through the Worker's vars/secrets; only string vars with allowlisted
prefixes (`TESSERA_`/`S3_`/`AWS_`, `SHACL_`) are passed in.

Wire the planes at the deployers' discretion:

- api/mcp: `TESSERA_SIDECAR_URL=https://<sidecars-worker>/tessera` +
  `TESSERA_SIDECAR_AUTH_TOKEN`, `SHACL_RUNTIME_URL=https://<sidecars-worker>/shacl`
  + `SHACL_RUNTIME_TOKEN` (both Worker envs), and the log trust keys
  (`TESSERA_LOG_PUBLIC_KEY` or the spec note verifier) as on the k8s lane.
- Deploy: `wrangler deploy --config wrangler.sidecars.toml` builds and pushes
  both images to the account's managed registry (or `wrangler containers
  build` / `push` standalone); images are linux/amd64. `instance_type = "lite"`
  is POC sizing — pick a real size before dependents point at it.
- Local: `wrangler dev` on the sidecars config needs Docker (and pulls the
  images); the CI job builds both images on every change to validate the
  container config, while the routing tests run without Docker.

## Webapp container

The human-facing knowledge-manager runs as a Cloudflare Container behind a
thin transport Worker (`webapp/index.ts`, `wrangler.webapp.toml`), built from
the same `service/webapp/knowledge-manager/Dockerfile` (repo-root context) as
the k8s lane:

- **Stateless by design**: sessions live in **D1** through the `d1://` REST
  lane (`DATABASE_URL` + `D1_API_TOKEN`), so the container disk stays
  ephemeral, the single instance is interchangeable, and restarts/image
  swaps never log operators out. `sleepAfter = 30m` scales to zero between
  visits; keeping an instance warm around the clock is an available
  trade-off (idle cost is memory + disk while running, CPU bills only when
  active).
- **Identity**: the custom domain is Cloudflare Access-fronted (Google
  login) and the webapp verifies the edge assertion itself
  (`AUTH_MODE=access`); admin-only routes gate on `WEBAPP_ADMIN_EMAILS`
  (unset fails closed). Outbound calls to the Access-fronted api carry the
  dedicated `CF-Access-Client-Id/Secret` service-token pair; sessions act
  through a dedicated `agk_` key (`REGISTRY_API_TOKEN`).
- **Env surface**: container configuration arrives through allowlisted
  prefixes (`API_`, `ACCESS_`, `REGISTRY_API_TOKEN`, `WEBAPP_ADMIN_EMAILS`,
  `DATABASE_URL`, `D1_API_TOKEN`, `SESSION_`, `OKTA_`, `HOST`, `PORT`,
  `LOG_LEVEL`, `NODE_ENV`) — see `webapp/containers.ts`.
- **Image**: the runtime stage prunes dev dependencies
  (`npm prune --omit=dev`) — ~115 MiB distribution versus ~183 MiB with the
  build tree. `wrangler deploy --config wrangler.webapp.toml` builds and
  pushes it (Docker required); the release's webapp Worker bundle is
  Docker-free and carries code only.
- Local: the routing spec runs under workerd without Docker; `wrangler dev`
  on the webapp config needs Docker and pulls the image.

## Scheduled re-validation (cron)

`wrangler.api.toml` carries the trigger (`[triggers].crons`, chart-default
schedule) and the api Worker's `scheduled` handler runs the same
create→execute flow the k8s CronJob drives over HTTP — but **in-process**
against the same `RevalidationUseCase`, so there is no API key to seed and no
loopback request:

- mode/scope/limit come from `REVALIDATION_MODE` (default `revalidate`;
  `recertify` opts into automatic certification renewal through the same
  validation/review/trust gates) / `REVALIDATION_SCOPE` / `REVALIDATION_LIMIT` (chart
  defaults: `due` / `25`). The in-process scheduled runner has deployment-wide
  authority over configured namespaces (or all namespaces when namespace
  enforcement is disabled).
- Default `revalidate` mode is non-destructive: it records fresh validation
  runs and never changes lifecycle status. `recertify` mode renews certified
  queue candidates only (validation failures never renew). The failure mode is
  the platform's: a failed run or invalid `REVALIDATION_MODE` rejects the
  scheduled invocation (recorded, retried per cron semantics) instead of a
  swallowed log line.
- Opt-in `REVALIDATION_EXECUTE_PLANNED_ONTOLOGY_IMPACT=true` (Helm
  `revalidation.executePlannedOntologyImpact: true`) also drains up to 25
  planned automatic ontology-impact revalidation jobs whose source declaration
  is still current via the same in-process core seam (or the k8s CronJob's
  drain endpoint call). Stale planned jobs, explicit recertify jobs, and
  concurrent claim conflicts are not executed/failed automatically; any failed
  drain job rejects the invocation. The in-process runner has full configured
  namespace span. Invalid flag values fail closed before dependency
  initialization or creating the scheduled queue job.
- Opt-in `REVALIDATION_AUTO_RECERTIFY=true` (default false, strict boolean,
  invalid values fail closed before job creation, cannot be combined with
  `REVALIDATION_MODE=recertify`) creates the deterministic UTC-day
  `auto-recertify-<YYYY-MM-DD>` job from verified policy
  `recertification_renewal.auto_renew` metadata and drains current-window
  planned auto-recertify jobs in-process; policy snapshots are re-verified
  fail-closed, stale windows/snapshots are skipped, and drain failures reject
  the scheduled invocation. Helm `revalidation.autoRecertify` and API
  `REVALIDATION_AUTO_RECERTIFY` mirror this opt-in and pass the flag to API
  attention readiness.
- Opt-in `TUF_TIMESTAMP_ENABLED=true` (default false, strict boolean;
  requires `TUF_ENABLED=true` and an external `TUF_SIGNER_URL` signer via
  `TUF_SIGNER_ALLOWED_ORIGINS` / optional `TUF_SIGNER_TOKEN` and bounded
  timeout/retry vars) runs bounded online timestamp renewal in-process for
  `TUF_TIMESTAMP_REPOSITORIES` (comma-separated, no duplicates, at most
  `TUF_TIMESTAMP_MAX_REPOSITORIES` 1..200 default 50), skipping timestamps with
  at least `TUF_TIMESTAMP_MIN_REMAINING_SECONDS` (0..31536000 default 3600).
  Fresh timestamps skip; any repository failure rejects the scheduled
  invocation with metadata unchanged and failure audit rows. The scheduled
  handler runs this lane alongside revalidation/webhooks/workspace expiry.
  See `docs/tuf-signer-custody.md`.
- Opt-in `WORKSPACE_EXPIRY_ENABLED=true` (default false; invalid values fail
  closed) also runs the bounded workspace expiry sweep in-process on the
  scheduled handler with `author: "workspace-expiry-cron"` and
  `WORKSPACE_EXPIRY_LIMIT` (1..200, default 50), matching the Helm
  `workspaceExpiry` CronJob over
  `POST /v1/time-aware/workspaces/expire-due`.
- Disable by removing the `[triggers]` block on a deployment.

## Observability

All four Workers enable `[observability]` (Workers Logs) with
`redact_query_string = true` — the services log structured JSON (pino +
audit log publisher), and container lifecycle events surface for the
sidecars Worker. The services' own `/metrics` Prometheus endpoint still
exists per Worker; long-term sinks (Logpush, tail workers, and scraping
strategy) are deployment choices, documented here rather than baked in.

## Deliberate boundaries (current)

- **No TCP.** Kafka, DuckDB/MotherDuck, Postgres, Redis, and the native
  SQLite driver cannot run on Workers; the tools that need them stay
  container-side. The shims fail explicitly.
- **Artifact bytes.** The CAS lives on R2 through the injected store —
  identical semantics to the fs/s3 stores (shared content-addressing and
  digest-verification helpers, not reimplemented). One boundary: R2 exposes
  no per-object Object Lock retention to bindings (bucket locks are
  bucket-level and account-editable), so `getRetention` is omitted and
  per-artifact WORM reporting on this lane is a bucket-administration
  concern, not a read path.
- **SHACL.** CPU-heavy SHACL/SHACL-AF execution stays the containerized
  `shacl-runtime`; policies route to it over HTTP (`SHACL_RUNTIME_URL`).
- **Rate limiting is per plane.** Each Worker hosts its own `RateLimiterDO`
  class, so mcp and api enforce independent buckets; sharing one limiter
  across both planes means binding one Worker's DO class from the other via
  `script_name` — a deployment-coupling choice left out of the POC.
- **Transparency.** The Tessera sidecar is a Node/TypeScript service (the
  single-writer native RFC 6962 log) running as a Container; the separate Go
  `service/tessera-runtime` is the experimental Tessera appender companion.
  Append intents are no-ops without the sidecar, exactly as on the Node
  services.

## Deploying

For account setup from zero (resources, secrets, smoke tests, hardening),
follow **`docs/runbooks/cloudflare-deploy.md`**. In short:

One deployment per Worker: `wrangler deploy` for mcp (`wrangler.toml`),
`wrangler deploy --config wrangler.api.toml` for api, `wrangler deploy
--config wrangler.sidecars.toml` for the sidecars, and `wrangler deploy
--config wrangler.webapp.toml` for the webapp (or `wrangler versions
upload` for staged rollouts); mcp and api bind the same D1 database and R2
bucket — one Signet instance, two surfaces — the sidecars Worker runs the
two released sidecar images, and the webapp Worker runs the knowledge-manager
Container (its image is built and pushed by `wrangler deploy`). `env.DB` must
point at the Signet D1 database for the environment.

### Deploying from a release (recommended)

The release workflow builds all four Worker bundles at the tag and attaches
them to the GitHub release — **publish artifacts here, deploy with your own
credentials** (no Cloudflare account in this repo's CI), the same model as
the images and chart:

- Assets per release: `signet-{mcp,api,sidecars,webapp}-worker-vX.Y.Z.tar.gz`
  (`index.js` + source map + `DEPLOY.md`), each with a keyless cosign
  `.sigstore.json` signature bundle, a per-bundle SPDX SBOM
  (`cloudflare-*-bundle.spdx.json`), and `cloudflare-bundles-SHA256SUMS`.
  The tarballs are deterministic (fixed timestamps/ordering) and carry
  GitHub build-provenance attestations.
- Verify first: `scripts/verify-cloudflare-bundles.sh vX.Y.Z` (checksums +
  keyless signatures against the release workflow identity).
- Deploy: extract a bundle and upload it with your environment's wrangler
  config — bindings, vars, and routes stay yours:

  ```bash
  npx wrangler versions upload --no-bundle --config wrangler.<env>.toml
  ```

  then promote the version (`wrangler versions deploy`) with gradual rollout
  — the same safety move as a chart bump. The `DEPLOY.md` inside each tarball
  lists the binding set the bundle expects.

When deploying to production: `wrangler secret put` for every secret-shaped
var (pepper first), review the `[vars]` block per environment, and remember
the sidecars' container images are their own deployment concern (released as
signed images; Cloudflare pulls them from a configured registry).
