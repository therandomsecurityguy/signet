# Hosting Signet on Cloudflare at `signet.randomsecurity.dev` — plan for review

> **Status: plan for review — nothing here is implemented.** This document
> plans a secure Cloudflare-hosted deployment of the released artifacts.
> Deployment authority stays where it is today: the environment repo owns
> Terraform state/apply and pins this repo's chart version + image digests
> (`docs/runbooks/deploy.md`). Cloudflare is the **secure edge**, not the
> compute platform.

## 1. Shape of the solution

Cloudflare fronts a small Kubernetes deployment of the released chart:

- **Zero public ingress** — a Cloudflare Tunnel (`cloudflared`) connects
  outbound-only; no LoadBalancer, no public ALB, no open ports on the origin.
- **Edge access layer** — Cloudflare Access gates every hostname
  (SSO for the webapp, service tokens for machines), exactly the two-layer
  model `docs/adoption.md` already documents.
- **Edge hardening** — WAF, rate limiting, TLS policy, HSTS at the edge;
  the app's own limits/read gates stay authoritative underneath.
- **Compute** — the `charts/signet` release on k8s. Three viable
  substrates: the existing AWS/EKS path (`signet-eks`/`signet-data` modules,
  §6), a single-node k3s VPS with in-cluster data (§6), or — minimal
  footprint — a single Docker host running the released images (compose);
  the chart path is the one the release pipeline is tested against.

**Why not all-Cloudflare?** Containers are now GA (2026-04-13) and can run
the released images — but the platform's current shape collides with three
load-bearing requirements (durable local state for the graph/DB tier,
service-to-service topology, and the deploy/verification/WORM story).
Assessed in detail, with sources and revisit criteria, in **Appendix A**.

## 2. Hostnames and surfaces

| Hostname (`randomsecurity.dev` zone) | Routes to (k8s Service) | Edge access | App auth |
|---|---|---|---|
| `signet.randomsecurity.dev` | webapp | Access — human SSO (IdP) | existing app sessions (Okta mode) |
| `api.signet.randomsecurity.dev` | api | Access — service token (machines) | `agk_` API keys / OIDC |
| `mcp.signet.randomsecurity.dev` | mcp `/mcp` + tool API | Access — service token (machines) | `agk_` API keys |
| `tlog.signet.randomsecurity.dev` *(optional, §7)* | tessera-sidecar `/tiles/*` only | **public, read-only** (no Access) | none — append-only public data |

**Never routed through the tunnel:** Fuseki (admin + SPARQL), the SHACL
runtime, tessera-sidecar admin/reconcile surfaces, Postgres/Redis, and any
`/metrics` surface. East–west traffic stays in-cluster (the webapp already
talks to the API and Fuseki over Service DNS — `webapp-deployment.yaml`).

**Tunnel routes map hostname → Service directly.** With a tunnel there is no
need for a Kubernetes Ingress controller at all — `ingress.enabled: false`,
no ALB. This also sidesteps the current ingress template, which routes `/`
and `/mcp` to api/mcp on one host and does not route the webapp; with tunnel
routing each surface gets its own hostname and its own Access policy.

## 3. Network path and origin exposure

1. `cloudflared` runs in a dedicated namespace (`cloudflare-tunnel`, 2
   replicas) with a remotely-managed tunnel token from the secret manager.
2. The chart's network policies already gate ingress to api/mcp/webapp from
   `networkPolicies.ingressControllerNamespaces` — set it to
   `["cloudflare-tunnel"]` so **only the tunnel connector** can reach the
   three surfaces; Fuseki/sidecar ingress stays restricted to in-cluster
   components (already enforced by the chart).
3. Egress policies stay as shipped (DNS, in-cluster, HTTPS to the CF edge
   and IdP/hosting dependencies, `egressCidrs` for managed data services).
4. TLS: browser → Cloudflare (TLS 1.2+; HSTS with a conscious max-age);
   Cloudflare → origin via the tunnel (encrypted; optional origin
   certificate if the tunnel terminates at an in-cluster reverse proxy).
5. Access audit logs on; optional Logpush to durable storage. Alerts on
   Access denial spikes and tunnel connector outages.

## 4. Access model (two layers, both required)

**Edge (Cloudflare Access):**

- One Access application per hostname; default-deny policies.
- Humans on the webapp: SSO via an IdP (GitHub org or Okta — the webapp is
  already Okta-capable, so Okta gives one identity source end to end).
- Machines on api/mcp: Access **service tokens** with expiry and rotation
  (the CLI already sends `SIGNET_CF_ACCESS_CLIENT_ID/SECRET`; harnesses send
  the `CF-Access-Client-Id/Secret` headers per `docs/mcp-onboarding.md`).
- Upgrade path: client-certificate (mTLS) Access policies for machines,
  pinned to an internal CA; adopt when the machine fleet grows.
- Optional hardening follow-up (repo change): validate
  `Cf-Access-Jwt-Assertion` inside api/mcp/webapp as defense in depth, so a
  request originating inside the cluster cannot bypass the app's own auth
  expectations.

**Application (unchanged):** `AUTH_MODE=dual`, Okta groups
(`app_signet_admin`/`app_signet_viewer`), per-principal `agk_` keys, tool
rate limits (including the `data.peek` bucket), MCP read gates, audit
trails. The edge is a gate, never the authority.

## 5. Secrets and supply chain

- **Cloudflare-side secrets:** tunnel token (k8s Secret in the tunnel
  namespace, ideally injected by ESO like everything else), Access service
  token id/secret (env repo secret manager; clients), one scoped CF API
  token for the env repo's Terraform (`Access: Apps Edit`, `Tunnel: Edit`,
  `DNS: Edit` on the zone only), rotated on a calendar.
- **App secrets:** unchanged inventory (`charts/signet/SECRETS.md`).
- **Supply chain:** deploys pin the released chart version + image digests
  and run `scripts/verify-release-signatures.sh` first (keyless cosign +
  provenance + SBOMs); the chart already supports pinned keyless trust
  roots (`keyless-trust.yaml`). GHCR pull credentials are read-only;
  consider an image proxy later if provenance requires it.
- **No secret ever lands in Helm values, Terraform state, git, or chat.**

## 6. Compute and data substrate options

| Piece | Option A — existing AWS/EKS path | Option B — k3s VPS (recommended for this domain) |
|---|---|---|
| Cluster | `signet-eks` module; nodes sized for Fuseki + 6 workloads | single-node k3s on a small VPS (4–8 GB), `cloudflared` alongside |
| Postgres/Redis | RDS + ElastiCache via `signet-data` (IRSA, backups, alarms) | in-cluster Postgres/Redis with PVCs + scheduled dumps to object storage |
| Artifacts + tlog state | S3 with **Object Lock** (WORM reporting stays honest) | S3 (Object Lock, WORM honest) or R2 (cheap; **no Object Lock → `immutability_enforced` stays null — a documented downgrade, not a silent one**) |
| Secrets | Secrets Manager + ESO + IRSA (unchanged) | SOPS+age or sealed-secrets in the env repo; tunnel/service tokens likewise |
| Cost (order of magnitude) | ≈ $150–300+/mo | ≈ $10–25/mo |
| Trade-off | managed everything, existing modules, least new work | cheap, still zero public ingress; single-node SPOF → needs backup/restore discipline |

Both options keep §3/§4 identical. Choose A if operations should stay
managed; B if cost dominates and a documented backup/restore drill is
acceptable.

## 7. Optional: public transparency endpoint

A read-only `tlog.signet.randomsecurity.dev` serving only the companion
log's tiles + checkpoint (C2SP tlog-tiles API, already fixture-verified)
strengthens the trust story: any third party can verify inclusion without
credentials. It is append-only public data — no Access. Required controls:
route **only** `/tiles/*` (and the checkpoint) from the tunnel; the rest of
the sidecar stays internal; WAF + generous-but-finite edge rate limits;
cache at the edge; the app's auth token still protects reconcile/admin
surfaces. If the team prefers full privacy, skip it — nothing else depends
on it.

## 8. Edge hardening checklist (Cloudflare-side)

- WAF managed ruleset (OWASP) + a small custom ruleset (block obvious
  scanner patterns on Access-hosted hosts).
- Rate limiting rules per hostname as a coarse outer bound (the app keeps
  its per-principal limits).
- Bot Fight Mode on; TLS min 1.2 (1.3 preferred) + Always Use HTTPS +
  HSTS; opportunistic encryption off.
- Access sessions: short lifetimes for humans; service tokens expiring.
- Zone hygiene: the tunnel only answers the four hostnames; other records
  unaffected; DNS proxy enabled for routed names.
- Logging: Access audit log retention; optional Logpush; alert on
  denials/connector disconnects.

## 9. Application-side hardening checklist (deployment-side)

- Verify-before-load: signature/manifest verification in the deploy
  pipeline; digest pins in the env repo.
- NetworkPolicies on (shipped) with `ingressControllerNamespaces` =
  the tunnel namespace; egress CIDRs filled per substrate.
- Readiness battery (`scripts/beta-readiness.sh`) as the go-live and
  post-deploy gate; existing cronjobs (revalidation, fuseki backup,
  sidecar watchdog) scheduled.
- Backups + **restore drill**: object storage (WORM where available),
  Postgres dumps, Fuseki snapshots; document RPO/RTO and exercise a
  restore before go-live.
- Observability: ServiceMonitor/alarms where available; otherwise the
  readiness script + connector health checks.

## 10. Threat-model quick pass

| Concern | Control |
|---|---|
| Internet scans / exploit attempts | No public ingress at all (tunnel is egress-only); Cloudflare terminates at the edge; WAF in front |
| Stolen machine credential | Two layers: CF service token **and** `agk_` key; token scope/expiry/rotation; Access + app audit |
| CI compromise | Env repo uses OIDC for cloud auth where possible; CF API token scoped to zone resources; no prod kube credentials in app repos |
| Compromised pod | NetworkPolicies (only tunnel reaches surfaces; Fuseki/sidecar in-cluster only); least-privilege secrets; no IMDS exposure on k3s |
| Data exfiltration via tools | Shape-only peek + Tier 1 fingerprints; raw values rejected for this plane; per-principal rate limits + audit |
| Webapp session theft / XSS | Access SSO + app sessions; CSP already shipped; keep app auth authoritative |
| Supply chain | Signed releases, digest pins, SBOM + attestation verification before apply |
| Denial of service | Edge WAF/rate limits + app limits; HPA (EKS) or resource-quota discipline (k3s) |
| Stale transparency state | Sidecar watchdog + reconcile endpoint (already shipped, internal) |

## 11. Deliverables and phases

**Phase 0 — decisions (this review).** Substrate (§6), artifact storage
(§6 WORM choice), human IdP (§4), public tlog yes/no (§7), mTLS now/later
(§4).

**Phase 1 — repo work (this repository, small PRs).**
1. This runbook, finalized after review.
2. Optional: reusable Terraform module `signet-cloudflare` — tunnel, DNS
   records, Access apps/policies/service tokens via the Cloudflare
   provider (same pattern as `signet-eks`/`signet-data`; state stays in the
   env repo).
3. Optional: chart/documentation follow-ups — a tunnel-based values
   overlay example; Access-JWT validation middleware (security slice);
   extend the ingress template for the webapp only if the ALB path is kept.

**Phase 2 — environment repo.** Provision zone records + tunnel + Access;
seed the tunnel token; deploy the released chart with digest pins; smoke
with the readiness battery.

**Phase 3 — hardening verification.** WAF/rate-limit rules; Access policy
tests (deny-by-default proofs); restore drill; credential rotation runbook;
tunnel outage drill.

**Phase 4 — go-live review.** Cross-check `docs/beta-trustability.md`
guarantees in the hosted context; short scoped red-team pass on the edge
policy; publish operator runbook deltas (rotate tokens, restore, revoke).

## 12. Cost sketch (monthly, order of magnitude)

- Option B: VPS €6–15 + Cloudflare free tier (Access free for small teams)
  + object storage pennies + existing domain.
- Option A: EKS control plane ≈ $73 + nodes + RDS + ElastiCache (ALB removed
  by the tunnel) — typically $150–300+.

## 13. Open questions for review

1. **Substrate**: keep the AWS/EKS modules (Option A) or a single small
   server — k3s, or even a compose host (Option B)? — *recommendation for
   this domain: B, with the backup drill as the gate.*
2. **Artifacts**: AWS S3 (Object Lock — WORM stays honest) vs R2 (cheap,
   WORM reported null)? — *recommendation: S3 for the artifact bucket; R2
   acceptable for non-WORM state (e.g. tlog state copies) if desired.*
3. **Human IdP**: Okta (one identity source, webapp already supports it) or
   GitHub org SSO? — *recommendation: Okta if the webapp identity matters;
   GitHub if speed matters more.*
4. **Public transparency endpoint** at `tlog.…` (read-only tiles)? —
   *recommendation: yes; it is the trust story's strongest public artifact,
   and it exposes only append-only public data.*
5. **Machine auth**: service tokens now with mTLS as a later upgrade, or
   mTLS from day one? — *recommendation: service tokens first; mTLS when
   the fleet grows.*
6. **Access-JWT validation at the origin** (small repo slice): add now or
   later? — *recommendation: later, after the hosting lands; the two-layer
   model does not depend on it.*

## Appendix A — Could it run entirely on Cloudflare? (assessed 2026-11-30)

Cloudflare Containers went GA on 2026-04-13 and run arbitrary Linux images,
so "all Cloudflare" is no longer trivially impossible: the released images
could, in principle, execute as Containers behind a Worker. It is still
**not a drop-in**, because of three load-bearing requirements.

### A.1 Durable local state has no home there today

- **Fuseki (the registry graph)** is a JVM service on a real filesystem.
  Cloudflare Containers treat **all disk as ephemeral** — each start gets a
  fresh disk from the image; durable data must live in KV/R2/D1/Durable
  Objects, FUSE-to-R2 is explicitly not SSD-like, and snapshots are
  immutable point-in-time images (beta, `durable_object` policy) rather than
  a live filesystem a database can run on. Containers also carry no
  instance-lifetime guarantee: a host restart can stop one. A governance
  graph that can roll back to an older snapshot between writes is not
  acceptable, and the registry has no event-log-to-graph replay tooling to
  make rebuilds safe.
- **Postgres** (api keys, audit) has no first-party home — D1 is SQLite and
  Hyperdrive proxies an *external* Postgres. **D1 itself is a plausible
  answer for this tier** (assessed below): the stores' SQL is already
  SQLite and the `Db` seam is five methods (`exec/run/get/all/close`), so a
  D1 storage provider is a scoped slice rather than a rewrite — with three
  concrete caveats: (1) **transactions are batch-only** — D1 rejects
  `BEGIN`/`COMMIT`/`SAVEPOINT`, so the migrator's `BEGIN…COMMIT` pattern
  must become one `batch()` per migration (the stores themselves use single
  statements; no interactive transactions today, which D1 cannot do);
  (2) access from services *outside* Workers is best via a small **proxy
  Worker** (the built-in REST API is administrative and rate-limited), or
  keep those services as Containers and use bindings; (3) plan limits
  shape design — 10 GB per database (not raisable), 2 MB rows, 100 KB
  statements, 50-byte `LIKE`/`GLOB` patterns, single-threaded execution —
  all comfortable at registry scale, and **Time Travel gives 30 days of
  point-in-time recovery**. Redis's rate-limit role is separately pluggable
  (memory fallback; a DO/KV adapter would be small).
- **Net effect:** D1 + R2 + containerized stateless services would leave
  **Fuseki as the single stateful outlier** — and there is nowhere on
  Cloudflare today to run a durable JVM SPARQL store. That is the sharpest
  way to state the remaining gap: the platform answer to "can it all run on
  Cloudflare" currently reduces to "who hosts the graph".
- **Artifacts + WORM**: R2 is S3-compatible but **does not implement S3
  Object Lock** (`PutObjectLockConfiguration` and the
  `x-amz-object-lock-*` headers are unimplemented, and
  `GET /v1/artifacts/{sha256}/retention` reads Object Lock straight from
  the bucket). R2's own **bucket locks** are prefix-based retention rules —
  useful against leaked app keys, but account admins can lift them and
  there is no compliance mode; the repo does not speak that mechanism.
  WORM reporting would degrade to null.

### A.2 There is no service mesh

Every Container request routes through a Worker + Durable Object; end-users
cannot open non-HTTP connections to a container, and containers reach
bindings/resources via outbound handlers — not service DNS. Signet's
east–west graph (webapp → api → Fuseki/sidecar; api → shacl-runtime) and
the chart's Services + NetworkPolicies would be re-plumbed hop-by-hop
through Workers. That is a new topology, not a port.

### A.3 The deploy and trust model would fork

Deploys today are the released chart with digest pins, verified by the env
repo (`verify-release-signatures.sh`) and exercised by CI. A Containers
deployment is a parallel `wrangler` path outside that verification; the
scheduled jobs (revalidation, fuseki backup, sidecar watchdog) become Cron
Triggers/Workflows rewrites; container logs carry their own retention; and
readiness checks against the k8s surface would be re-implemented.

### A.4 What "Cloudflare-maximal" honestly looks like today

A hybrid can move *stateless* work to Containers while an origin keeps the
stateful tier: `shacl-runtime` (stateless), `tessera-sidecar` (S3 state →
R2), possibly `mcp`/`api` (with external Postgres and a remote SPARQL
endpoint), `webapp` (session store aside). But **Fuseki and Postgres still
need a real home** — so an origin, however small, remains in the picture,
which is exactly the §3 architecture. Minimal footprint does not mean
k3s-as-such: a **single small Docker host** (the repo's compose file, fed
by released images) behind the tunnel gives the same security model.

### A.5 Revisit criteria

Re-open this question when Cloudflare ships (a) container durable volumes /
snapshots that behave like a live filesystem with instance-lifetime
guarantees, (b) a first-party managed Postgres (D1 adapters across the
stores would cover the SQL tier — a scoped slice, see A.1), (c)
container-to-container service networking, and (d) S3 Object Lock in R2 (or
the repo adopts R2 bucket locks explicitly, with the account-takeover
caveat documented). Any two would justify a design spike; all four would
make Cloudflare-native the better default — but Fuseki's durable
filesystem remains the gating item even then.

### A.6 Cloudflare storage services mapped to Signet's needs

| Signet storage need | Cloudflare service | Verdict |
|---|---|---|
| Relational stores (api keys, audit, webapp sessions; SQLite today, Postgres option) | **D1** | Viable with a scoped adapter (A.1): SQLite dialect already, five-method seam, batch-only transactions, proxy Worker for non-Worker access |
| The same stores, zero code change | **Hyperdrive** → an external Postgres/MySQL | Hyperdrive is a connection pool + query cache in front of a database hosted *elsewhere* (AWS, Neon, Supabase, …). Official glue: the repo's `pg` path works as-is from Workers/Containers — but it gives Postgres no home on Cloudflare |
| Rate limiting (Redis optional) | Durable Objects (atomic counters) — KV is unsuitable (no atomic increments) | Small adapter (store pluggable; memory fallback exists) |
| Registry graph (Fuseki TDB, SPARQL) | **none** | The irreducible gap |
| Artifacts CAS + WORM | R2 | Usable, but no S3 Object Lock (A.1) — WORM reporting degrades; bucket locks are a weaker, account-editable mechanism |
| Transparency-log state | R2 | Fine (append-only state via the S3 API) |
| Cognitive-layer summary cache (in-memory today) | KV / Durable Objects | Natural fit |
| Semantic-search embeddings (existing opt-in port) | Vectorize | Optional, aligned with that port |
| Scheduled work (currently cronjobs) | Cron Triggers (+ Queues) | Straightforward rewrites |
| LLM validator seam (OpenAI-compatible) | Workers AI | Optional drop-in |

**Net:** with every Cloudflare storage service on the table, exactly two hard
gaps remain — **Fuseki's durable filesystem** and **S3 Object Lock for
WORM** — plus the topology/deploy concerns (A.2/A.3). D1-vs-Hyperdrive is the
real fork for the SQL tier: D1 is all-Cloudflare with adapter work;
Hyperdrive keeps the existing `pg` code untouched but the database stays
outside Cloudflare.

## Related

- `docs/adoption.md` — the two-auth-layer model and CF service-token usage
- `docs/runbooks/deploy.md` — release/deploy flow (env repo pins chart + digests)
- `charts/signet/SECRETS.md` — secret inventory and ownership
- `docs/beta-trustability.md` — the guarantees to re-verify in the hosted context
- `infra/terraform/modules/` — existing `signet-eks` / `signet-data` / registry modules
