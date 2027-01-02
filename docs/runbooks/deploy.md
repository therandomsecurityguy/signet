# Signet — Deploy runbook

How Signet is deployed and what to check when it isn't. Signet follows the
**two-repo rule**: this repo ships release-tagged artifacts; the environment repo
that owns Terraform state and applies them.

> Migrating off the legacy platform pipeline? See
> [`migration-cutover.md`](./migration-cutover.md).

## Topology

- This repo publishes on release: immutable, digest-pinned component images and
  the Helm chart to **GHCR** (`.github/workflows/release.yaml`) under
  `ghcr.io/<owner>/signet/…`, authenticated with the workflow's `GITHUB_TOKEN`
  — no cloud account, no static credentials, no shared reusable workflow.
- The environment repo pins the released chart version and applies the `signet-eks`
  Terraform module (which calls `helm_release`) into the `signet` namespace.
- Workloads: `api`, `mcp`, `webapp`, `tessera-sidecar` (Deployments), optional
  `shacl-runtime` (Deployment, `shaclRuntime.enabled`) + `fuseki`
  (StatefulSet). Optional CronJobs: `revalidation` (scheduled re-validation; `revalidation.mode: recertify` opts into automatic renewal),
  `workspaceExpiry` (bounded workspace expiry sweep; needs
  `workspace-expiry-api-key` with `time-aware:write` seeded),
  `sidecarWatchdog` (health metric), `fusekiBackup` (graph backup),
  `witnessGossip` (peer checkpoint gossip transport — needs
  `witness-gossip-api-key` seeded; optional `witnessGossip.peerDirectoryUrl`
  discovers additional peers from a bounded monitor directory feed, with
  optional `peerDirectoryTokenSecretKey` bearer auth and optional
  `peerDirectoryTrustedKeysSecretKey`/`peerDirectoryTokensSecretKey` signed
  directory verification; `witnessGossip.registryPeerAnnouncements` opts into
  signed registry-hosted peer announcements); optional `witnessAgent` CronJob
  (disabled default; needs operator-seeded `witness-agent-witness-id` and
  `witness-agent-private-key` plus a `transparency-logs:write` API key;
  `witnessAgent.signatureMode` selects `attestation` (default),
  `cosignature`, or `both`, and optional `witnessAgent.gossipTargets` is a
  JSON object mapping log ids to target witness ids for per-run bounded
  witness-to-witness gossip; attachment/trust is enforced by the registry at
  gossip time and repeated direct/relayed gossip events are idempotent). Backing stores: RDS Postgres, ElastiCache
  Redis, S3 artifacts, Secrets Manager — all provisioned by the `signet-data`
  module.
  - Cloudflare-native / self-hosted lane (no AWS, no Java, no Postgres): the
    registry graph and SQL stores can run on Cloudflare D1 instead — set
    `registryGraph.backend: d1` + `d1.accountId`/`d1.databaseId` and
    `fuseki.enabled: false`; see `charts/signet/SECRETS.md` for the token.
- Chart source: `charts/signet`. Terraform modules: `infra/terraform/modules/signet-{registry,data,eks}`.

## Configuration

- Non-secret per-env values: `charts/signet/values-<env>.yaml`
  (`image.registry`, `auth.okta*`, `artifacts.s3.bucket`, `serviceAccount.roleArn`,
  `secrets.external.prefix`, `networkPolicies.egressCidrs`).
- CAS read integrity: `artifacts.integrityMode` (`warn` default, `enforce` to
  fail reads on a digest mismatch). Start on `warn`, review findings, then
  move prod to `enforce`.
- Workspace expiry sweeps: `workspaceExpiry.enabled` (default false) runs the
  chart CronJob calling `POST /v1/time-aware/workspaces/expire-due` with the
  `workspace-expiry-api-key` Secret key; `workspaceExpiry.schedule` and
  `workspaceExpiry.limit` (1..200, default 50) tune cadence/batch size. On
  Cloudflare the same bounded sweep is opt-in via
  `WORKSPACE_EXPIRY_ENABLED=true` (default false) and
  `WORKSPACE_EXPIRY_LIMIT` (default 50).
- Scheduled jobs: `revalidation.mode` is `revalidate` (default, validation-only)
  or `recertify` (opt-in automatic renewal through the same validation, review,
  and publication trust gates; failures never renew and non-certified queue
  rows are excluded before the limit). Separately opt-in
  `revalidation.autoRecertify` (default false, strict boolean; conflicts with
  `mode: recertify`; also passed to the API as `REVALIDATION_AUTO_RECERTIFY`)
  creates/reuses one deterministic UTC-day policy-controlled `auto-recertify`
  job from verified policy `recertification_renewal.auto_renew` metadata and
  drains it; stale/tampered/unreadable policy snapshots or window mismatches
  are skipped fail-closed, and the flag/API endpoints fail closed when
  disabled or invalid. The `revalidation-api-key` secret should carry
  `revalidation:write` (legacy `write`/`lifecycle` keys also work) and is
  namespace-scoped when namespace enforcement is enabled; API execution records
  the principal-derived actor on recertification evidence and claims each job
  atomically. Automation drains require an API key spanning every configured
  namespace when namespace enforcement is enabled (for example a `global`-only
  deployment; use a platform credential for multi-namespace deployments).
- MCP read gates: `mcp.readGates.denyRevoked` (**true by default**: revoked
  publications are refused on the MCP read path; set false only for legacy
  fail-open) and `mcp.readGates.requireVerified` (opt-in: also refuse
  publications that do not verify). Denials surface as
  `REGISTRY_READ_DENIED_REVOKED` / `REGISTRY_READ_DENIED_UNVERIFIED`;
  verification itself is never gated.
- Database lane: `DATABASE_URL` accepts `postgres://`/`postgresql://` (RDS),
  `file:` (SQLite, local dev), or `d1://<account_id>/<database_id>` (Cloudflare
  D1 — API token from `charts/signet/SECRETS.md`; migrations apply as atomic
  batches). Multi-replica API / Worker-isolate writer coordination: opt-in
  `WRITE_GATE_LEASE_ENABLED=true` adds an exclusive SQL/D1 `write_gate_leases`
  lease (heartbeat renewed, fail-closed acquire timeout) around wrapped
  registry/time-aware graph mutations, CAS puts, and guarded reclamation
  deletion; tune `WRITE_GATE_LEASE_KEY` (default
  `signet:graph-write-gate`), `WRITE_GATE_LEASE_TTL_MS` (default 30000),
  `WRITE_GATE_LEASE_ACQUIRE_TIMEOUT_MS` (default 30000), and
  `WRITE_GATE_LEASE_RETRY_MS` (default 25). Direct out-of-band storage writers
  and non-transactional backends still require storage-level fencing. On the
  chart set these under `api.env` (for example
  `api.env.WRITE_GATE_LEASE_ENABLED: "true"`); the Cloudflare api POC enables
  the D1-backed lease in `platform/cloudflare/wrangler.api.toml`. Postgres TLS:
  the RDS instance chains to a **regional** CA
  (`Amazon RDS us-west-2 Root CA RSA2048 G1`) that public trust stores do not
  know, so verified TLS needs the region bundle: set
  `database.sslRootCert.enabled: true` (bundles `us-west-2-bundle.pem`, mounts
  it into api/mcp, pins `sslmode=verify-full`). Without it, verified
  connections fail (never runs with an unverified fallback).
- Secrets: signet-owned AWS Secrets Manager at `signet-<env>/runtime/*`, injected
  into the `signet` Secret by ESO. See `charts/signet/SECRETS.md`. API-key
  pepper rotation uses `API_KEY_PREVIOUS_PEPPER`; enable
  `secrets.external.syncPreviousPepper` only during the rehash window (see
  `docs/runbooks/secret-rotation.md`).
- Exposure: internal ALB ingress with TLS at
  `signet{,.dev,.staging}.internal.example.com` (`ingress.className: alb`,
  `alb.ingress.kubernetes.io/scheme: internal`).
- Ontology authoring (optional, off by default): set `webapp.vocbenchUiUrl` and
  `webapp.semanticTurkey.baseUrl`/`email` to enable the VocBench link and
  Semantic Turkey project list. Enabling the project list also requires
  `SEMANTIC_TURKEY_PASSWORD`, which is a secret: add it as a secret key in the
  `signet` Secret (ESO `signet-<env>/runtime/semantic-turkey-password`) and wire
  it into the webapp env. Until configured, the webapp shows ontology authoring
  as "not enabled" rather than a broken link.

## Release a new version

1. Merge to `main`. Pushes run release-please in **tag-only mode**: they never
   open or update a release PR, and they tag + release a release PR the moment
   it is merged. Release PRs are (re)generated on the **weekly schedule**
   (Mondays 15:00 UTC) — one combined PR covering the root, the SDK, and the
   CLI — or on demand via the `Release` workflow (`prepare_release`), so a
   release batches as many updates as you like.
2. Merge the release PR when the batch is worth releasing — release-please
   creates the tags and GitHub releases (root + client packages).
3. The `Release` workflow pushes digest-pinned images + the OCI chart to GHCR
   as `ghcr.io/<owner>/signet/{api,mcp,webapp,tessera-sidecar}` and
   `…/charts/signet`, attaches `release-manifest.json`, signs the images,
   chart, and manifest keyless (GitHub OIDC via cosign), creates GitHub
   build-provenance attestations for the images and chart, and attaches SPDX
   SBOMs (syft) to the images and to the GitHub release.
4. In the environment repo, bump the pinned chart version and apply.

Required repo variables: none for publishing (the workflow uses its
`GITHUB_TOKEN`). Optional: `SIGNET_IMAGE_NAMESPACE` / `SIGNET_CHART_REPOSITORY`
if you mirror the pipeline to a different registry layout.

## Verify release signatures before applying

Every release is signed and attested; verify a tag before pinning or applying
its digests (your environment repo's PR gate should run the same check):

```bash
scripts/verify-release-signatures.sh v0.1.118
```

(The script pulls the signed manifest from the GitHub release and verifies the
keyless signatures on it, every component image, and the chart against the
release workflow's OIDC identity. GHCR images are public for this repository;
`docker login ghcr.io` first if you mirror packages privately.) Provenance and
SBOMs are verifiable with:

```bash
gh attestation verify oci://ghcr.io/therandomsecurityguy/signet/api@sha256:...
cosign verify-attestation --type spdxjson \
  --certificate-identity-regexp '^https://github.com/therandomsecurityguy/signet/\.github/workflows/release\.yaml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/therandomsecurityguy/signet/api@sha256:...
```

A signature failure is a stop: do not apply the pin. Re-run the release
(`workflow_dispatch` with the tag) or investigate before proceeding.

## Pre-deploy checklist

1. The OIDC app exists in your identity provider and you have the issuer,
   client ID, and client secret.
2. Operator secrets are seeded (`charts/signet/SECRETS.md`) — especially
   `tessera-log-private-key`, which must match the signer you are migrating from.
   To enable registry-side transparency reconciliation, set
   `tesseraSidecar.logPublicKeyPem` to the matching public key PEM (public, not
   a secret; derive with `openssl pkey -pubout`) — or, for a
   transparency-dev note key, `tesseraSidecar.logNoteVerifier` to the spec
   verifier string (`node scripts/make-tessera-note-key.mjs <origin>` prints
   both halves; the two settings are mutually exclusive) — and optionally
   `tesseraSidecar.logOrigin`. Without a verifier key the sidecar still stages
   append intents and runs the native log, but
   `POST /v1/transparency-logs/reconcile` returns 409.
   Seed `tessera-sidecar-auth-token` (Secrets Manager); the sidecar fails
   closed without it (`/v1/*` → 401), so publishes would fail until the
   token is seeded. Local-development clusters may instead set
   `tesseraSidecar.allowUnauthenticated: true`.
3. `values-<env>.yaml` placeholders are filled.
4. The `signet-registry` and `signet-data` modules have been applied.

## Verify a deploy

```bash
kubectl -n signet get deploy,statefulset,pods
kubectl -n signet get externalsecret signet
kubectl -n signet get secretstore signet-secretsmanager
kubectl -n signet get secret signet -o jsonpath='{.data}' | jq 'keys'
curl -s https://signet.<env>.internal.example.com/healthz
```

## Verify alerting

- `docs/runbooks/alerting.md` — expected alarms, SNS subscription state, and
  the sidecar watchdog (dead-man's switch).
- After applies that change secrets or the sidecar: run the ESO force-sync +
  restart sequence from `docs/runbooks/sidecar-degraded-mode.md`.
- Rotation recipes live in `docs/runbooks/secret-rotation.md`.

- The ExternalSecret should be `Ready`; the `signet` Secret should contain the keys.
- If the ExternalSecret is not Ready, check the SecretStore exists and that the
  release ServiceAccount carries the IRSA (`eks.amazonaws.com/role-arn`) annotation.

## Rollback

Helm chart versions are immutable. Roll back by pinning the previous chart version
in the environment repo and re-applying (`helm_release` with `atomic = true` rolls back on
a failed upgrade).
