# Cloudflare-native Signet (in-repo target)

Signet's **Cloudflare-native target**: Workers entries and Cloudflare adapters
over the **same canonical core** the k8s services use. This is not a fork —
the registry semantics live in `service/registry` and the mcp read plane in
`service/mcp`; this package only supplies the runtime surface (Workers entry,
bindings, aliases) for them. The k8s chart/release flow is untouched.

> Status: **slice 6 — both planes on Workers with the storage and limiter
> lanes done.** mcp and api boot under workerd against real Cloudflare
> bindings: D1 carries the registry graph and the SQL stores (API keys,
> audit), **R2 carries the artifact CAS** (same content-addressing and
> read-time digest verification as the fs/s3 stores), **rate limiting runs on
> Durable Objects** (strictly ordered per key across isolates, alarm-cleaned
> windows), migrations apply through D1 batch, and the production surfaces
> answer from them — mcp's `/v1/tools` + `/mcp` and the api's OpenAPI routes
> (public reads, D1-backed write auth, fail-closed `/v1/artifacts/{sha256}`).
> Cron close-out and Containers for the sidecars are the following slices.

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
  tests/               # vitest, running inside workerd via @cloudflare/vitest-plugin
    mcp/               #   mcp entry e2e + module-graph guard
    api/               #   api entry e2e + module-graph guard
    adapters/          #   D1/R2 adapter suites (run under the mcp project)
  wrangler.toml        # bindings + vars for BOTH `wrangler deploy` and the tests
  wrangler.api.toml    #   same, for the api Worker (shared resource names)
  vitest.config.ts     # one project per Worker, same wrangler configs as deploy
  env.d.ts             # curated Workers typings (D1, R2, env, cloudflare:workers)
```

## Running it

```bash
# once: the shared core resolves through these installs (no root workspace)
(cd ../../service/registry && npm ci)
(cd ../../service/mcp && npm ci)
npm install          # this package

npm run typecheck    # tsc over this package + the shared core it imports
npm test             # vitest: workerd runtime, real (miniflare) D1 binding
npm run deploy:dry-run   # what `wrangler deploy` would upload
```

`npm test` runs one vitest project per Worker (mcp + api), each against its
own wrangler config, and covers three layers:

- `tests/d1-binding.spec.ts` — the binding adapter against real D1 SQL:
  round-trips, **transactional batch** (a failing statement rolls the batch
  back), the service migrator's batch path, and an API-key store round-trip.
- `tests/r2-artifacts.spec.ts` — the CAS adapter against the real R2
  binding: round-trip + content address, `[prefix/]ab/<sha256>` layout,
  null for unknown/malformed addresses, and tamper handling (warn reports
  `digest_verified: false`, enforce refuses the read).
- `tests/rate-limit-do.spec.ts` — the Durable Object limiter: fixed window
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
  marker; tampered bytes → 409, even in `warn` mode).
- `tests/{mcp,api}/*-module-graph.spec.ts` — regression guards: both
  Workers' shared module graphs (composition root, HTTP app, registry core)
  stay loadable under workerd.

## How the shared code runs here

- **One composition root.** `mcp/index.ts` calls the same
  `buildAppDependencies(env, overrides)` the Node services use; the D1 binding
  arrives through `AppDependencyOverrides.d1_client` and backs **both** lanes:
  the registry graph (`REGISTRY_GRAPH_BACKEND=d1`) and the SQL stores
  (`DATABASE_URL=d1://…` — API keys, audit). No Cloudflare API token, no REST
  proxy, no Postgres. The Node services pass no overrides and keep the REST
  lane.
- **D1 semantics.** The binding client implements the shared `D1ClientLike`
  seam: single statements for reads/writes, `batch` for the transactional
  path. D1 has no interactive transactions, which is why the migrator applies
  each migration as one atomic batch (see `service/*/persistence/migrator.ts`).
- **Config.** `wrangler.toml`'s `[vars]` carry the service configuration
  (`loadEnv` reads them; bindings are ignored). Production deployments
  override `API_KEY_PEPPER`, set `NODE_ENV=production` (which the service
  validates strictly: real Okta, CORS allowlist, explicit pepper), and keep
  secrets out of the committed file.
- **Workers-safe metrics.** `process`-level default metrics are skipped where
  the runtime cannot provide them (`process.cpuUsage` probe in the shared
  telemetry module); the service's own counters/histograms work everywhere.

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
verified by `tests/worker-module-graph.spec.ts`; add a shim only when a real
package cannot load, and document it here.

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
- **Transparency.** The Tessera sidecar is a Go binary on ephemeral-friendly
  infrastructure (Containers slice); append intents are no-ops without it,
  exactly as on the Node services.

## Deploying

One deployment per Worker: `wrangler deploy` for mcp (`wrangler.toml`) and
`wrangler deploy --config wrangler.api.toml` for api (or `wrangler versions
upload` for staged rollouts) from a pinned commit; both bind the same D1
database and R2 bucket — one Signet instance, two surfaces. `env.DB` must
point at the Signet D1 database for the environment. The release workflow does not build this target yet — deploys
are independent (see the hosting plan's "parallelism mechanics"). When
deploying to production: `wrangler secret put` for every secret-shaped var
(pepper first), review the `[vars]` block per environment, and use `wrangler
versions` + gradual rollout for the same safety move as a chart bump.
