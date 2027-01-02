# Signet

<p align="center">
  <img src="docs/images/signet-lockup.png" alt="Signet — the seal of approval for agents and skills" width="720">
</p>

<a href="https://github.com/therandomsecurityguy/signet/actions/workflows/test.yml"><img src="https://github.com/therandomsecurityguy/signet/actions/workflows/test.yml/badge.svg" alt="CI"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/License-BSD_3--Clause-blue.svg" alt="BSD 3-Clause"></a>
<a href="https://nodejs.org"><img src="https://img.shields.io/badge/Node.js-24-339933.svg" alt="Node.js 24"></a>
<a href="https://www.typescriptlang.org"><img src="https://img.shields.io/badge/TypeScript-3178C6.svg?logo=typescript&logoColor=white" alt="TypeScript"></a>

**The seal of approval for agents and skills.**

Signet is a graph-first **semantic governance system** for autonomous agents
and computational skills. It goes beyond cataloging: it governs **meaning,
release state, and evidence**, and makes every trusted publication
verifiable, replayable, and loadable by both humans and AI agents.

- **Durable identity, immutable releases.** Logical `AGENT` / `SKILL`
  identities are separated from immutable `AGENT_VERSION` /
  `SKILL_VERSION` snapshots with real lifecycle semantics
  (`draft → validated → published → certified`, plus `deprecated`,
  `revoked`, `archived`, and `rejected`).
- **Layered validation, not a single approval.** W3C SHACL graph-shape and
  policy validation, dual-ontology validation, advisory LLM analysis, and
  human review produce machine-readable evidence at every stage.
- **Cryptographic trust.** Publication envelopes are canonicalized as JSON
  (RFC 8785 JCS) and RDF (RDFC-1.0), signed with detached operational or
  semantic signatures, and verified against trusted keys, including native
  ML-DSA-65 PQC signatures.
- **Transparency-logged governance.** Every lifecycle operation emits a
  canonical event into an append-only Merkle log with inclusion proofs and
  verifier replay, anchored to a Tessera-backed transparency log with
  checkpoints, witnesses, quorum, gossip, and split-view detection.
- **Replayable provenance.** PROV-O links snapshots to the activities,
  agents, policies, ontologies, and evidence that produced them, with
  canonical RDF exports and detached provenance signatures.

## Why Signet exists

Useful agent files, skills, runbooks, and process knowledge proliferate
faster than governance. Teams end up not knowing what exists, which
artifacts are current and trustworthy, or what evidence supports using
them. Signet gives humans and agents one governed source of truth for
discovery, artifact loading, provenance, lifecycle, and certification.

The intended skill happy path is: **discover → inspect → load → trust → use
→ certify → recertify.**

## Quick start

### Fastest local path (no Docker, no AWS, no Kubernetes)

Requires Node.js 24+.

```bash
for d in service/api service/mcp service/webapp/knowledge-manager client/registry-cli; do
  (cd "$d" && npm ci)
done
scripts/demo-local.sh demo
```

This starts `service/api` (`:3100`), `service/mcp` (`:3000`), and the webapp
(`:3200`) against local SQLite, JSON-file graph, and filesystem CAS backends,
then seeds the recommended demo pack (one agent, two published skills validated
through W3C SHACL) with `registry-operator`.

```bash
curl -s http://localhost:3000/healthz
curl -s http://localhost:3100/healthz
curl -s http://localhost:3200/healthz
```

See [`docs/local-demo.md`](docs/local-demo.md) for host, Docker Compose, and
local Kubernetes (kind) variants plus the verified SHACL policy walkthrough.
For the full Docker Compose demo story, use
[`docs/recommended-demo-path.md`](docs/recommended-demo-path.md) and
[`DEMO.md`](DEMO.md).

A recorded 92-second walkthrough (terminal: SHACL policy registration,
rejected draft, validation report, ontology-current declaration with
auto-created revalidation job, drain, verified publication; browser:
dashboard, skills, graph, agents, ontology governance, revalidation job,
packages, transparency, governance log, verified artifact bytes, API docs) is
available at [`docs/demo/signet-demo.mp4`](docs/demo/signet-demo.mp4) with a
preview GIF at [`docs/demo/signet-demo.gif`](docs/demo/signet-demo.gif). See
[`docs/demo/README.md`](docs/demo/README.md) for the chapter list and
regeneration commands.

### Proof runs

The human proof commands (committed transparency sample, happy-path and
tamper-evident lifecycle tests, and persistent/Fuseki e2e proofs) live in
[`service/api/README.md`](service/api/README.md) and
[`client/registry-cli/examples/transparency/README.md`](client/registry-cli/examples/transparency/README.md).
For the readiness battery and safe-to-use read surfaces, see
[`docs/beta-trustability.md`](docs/beta-trustability.md).

## What Signet provides

### Registry, lifecycle, and governance

- Skill and agent publication parity with lifecycle transitions,
  supersession guards, certification expiry/scope metadata, active-version
  resolution, optimistic revisions, and writer-isolated namespaces.
- Policy packages in legacy JSON and authored W3C SHACL Turtle, with a
  registration-tested template library in [`docs/policy-templates/`](docs/policy-templates/README.md).
- W3C SHACL Core validation in-process, SPARQL constraints/targets on a
  hybrid `shacl-engine` adapter, and SHACL-AF rules, SPARQL functions, custom
  components, and bounded `sh:expression` constraints (including
  `sh:filterShape`/`sh:nodes`, bounded property-path node expressions, and
  bounded SHACL 1.2 `shnex:` `exists`/`if`/`distinct`/`remove`/`count`/
  `pathValues`/`var`/`concat`/`filterShape`/`instancesOf`/`min`/`max`/`sum`/
  `EmptyExpression`/`limit`/`offset`/`orderBy`/`flatMap`/`findFirst`/`matchAll`/
  `nodesMatching`/`conformsToShape`/`arg` operators, custom named/list
  parameter node-expression functions, constant list expressions, and
  `sh:nodeByExpression` constraints) through the optional fail-closed pyshacl runtime
  sidecar (`service/shacl-runtime`); see
  [`docs/shacl-node-expression-compatibility.md`](docs/shacl-node-expression-compatibility.md).
- Policy-driven publish/certify gates, non-throwing gate hints, zero-side-effect
  dry-run policy simulation, and registration-time refusal of unexecuted
  semantics (`sh:js` with structured `SHACL_JS_UNSUPPORTED`, other unsupported
  node-expression operators, unsafe SPARQL).
- Dual ontology packages (`registry_shape` and `skill_area`) in legacy JSON
  and authored OWL Turtle with canonical RDF digests, supersession lineage,
  operator-approved current declarations (which auto-create deterministic
  planned non-destructive ontology-impact revalidation jobs, with opt-in
  scheduled runner drain), deterministic
  drift reports, certified-impact queues, per-declared-kind attention scans,
  exact-evidence published validation-report impact, and read-only corpus-wide
  deterministic latest strict-report selection per lifecycle-published version
  (explicit truncation/concurrency statuses, no partial latest claims) for both
  kinds.
- Capability-claim ontology binding, disjoint-combination checks, de facto
  vocabulary mining with human-reviewed promotion, bounded privacy-preserving
  API-only runtime de facto observation feeds (allowlisted canonical term
  batches, pseudonymous attribution, idempotent replay, deployment caps, and
  additive privacy-bucketed analysis merge without automatic ontology
  mutation), advisory LLM validation, human review workflow, pending-review
  queue, tags, freshness signals, and recertification/revalidation jobs
  (opt-in automatic recertification via job `mode=recertify`, plus separately
  opt-in policy-controlled scheduled `auto_recertify` renewal with
  deterministic UTC-day jobs, verified policy snapshots, bounded drain, and
  readiness attention warnings).
- Read-only operator attention inbox (`GET /v1/attention`) aggregating trust
  posture, recertification, ontology governance, reviews, advisories, and
  transparency signals.

### Trust, evidence, and supply chain

- Framework-free publication envelopes with operational (JCS) and semantic
  (RDFC-1.0) canonicalization, frozen CAS envelope artifacts, and
  multi-algorithm detached verification including ML-DSA-65 PQC signatures.
- Keyless (Fulcio/Rekor) publication signatures, trusted-key rotation policy,
  trust-root posture reporting, and verify-then-load consumer helpers
  (`registry-operator pull`, `lock`, and SDK verification).
- DSSE/in-toto attestations (SLSA provenance, SBOMs, scans), signed validation
  reports, and canonical PROV-O provenance with traversal, audit replay, and
  detached provenance signatures.
- Internal append-only governance Merkle log with RFC 6962 inclusion proofs
  and verifier replay; Tessera-backed companion transparency log with native
  sidecar, C2SP tlog-tiles read API, checkpoints, consistency proofs, witness
  quorum/independence, fail-closed gossip provenance, and cross-log coverage
  (including opt-in advisory scoring).
- Signed webhook delivery of governance events with durable retries/replay.
- Opt-in TUF-style root/targets metadata (`signet-root-targets-v1`):
  threshold roles with PQC-required thresholds by default, snapshot/timestamp
  chains, mirrors, consistent-snapshot layout, canonical multi-segment target
  paths, bounded delegations with segment-aware `*`/`?`/`**` globs,
  digest-pinned bootstrap, automatic terminal revocation of removed target
  publications, durable pending revocations, and read-only/offline
  verification plus bounded refresh/update/fetch/install-state tooling
  (including nested target install, verification, scan, and pruning), a
  bounded local staged updater with immutable generations/lock/journal
  recovery and explicit bounded old-generation pruning, a checked-in
  `python-tuf` interoperability fixture corpus, checked-in standard-profile
  external-updater fixtures (Ed25519 exercised by the real `python-tuf 7.0.1`
  and `go-tuf/v2 v2.6.0` updaters; ECDSA P-384/RSA-PSS with securesystemslib
  canonical JSON and TAP21 `ml-dsa` ML-DSA-44/65/87/1 with SPKI PEM and
  prehashed signatures exercised by `python-tuf 7.0.1`; P-256 intentionally
  excluded) using `signet.mirrors_role` extended mirrors authorization, literal
  multi-segment layout target URLs, and `status.external_updater` compatibility
  posture, and an
  opt-in external signer seam with bounded online timestamp renewal,
  disabled-default schedulers, and read-only expiry posture. See
  [`docs/tuf-metadata.md`](docs/tuf-metadata.md),
  [`docs/tuf-staged-updater-design.md`](docs/tuf-staged-updater-design.md), and
  [`docs/tuf-signer-custody.md`](docs/tuf-signer-custody.md).

### Discovery, operations, and interfaces

- Trust-ranked lists/search with recency and bounded aggregate usage signals,
  ontology-aware semantic search, consumer reliability feedback (advisory
  only), governance event feed + SSE stream, time-aware commits/refs/tags/
  workspaces/manifests/retention-roots/GC-job planning (including optimistic
  API-only manifest-first authoring writes (manifests, commits, retention roots,
  refs, tags, workspaces with strict validation and idempotent replay),
  optimistic mutable ref pointer moves and versioned workspace lifecycle
  transitions (including validated `expires_at` and expiry-guarded terminal
  `expired`) with append-only `POINTER_HISTORY` and versioned history reads, plus immutable GC
  job execution history, explicit plan-only replanning, guarded physical blob
  reclamation with optional policy-package-backed approval rules, signed
  approval evidence (verified/re-verified with revocation fail-closed), and
  an in-process write gate serializing reclamation deletion against wrapped
  graph/CAS writes, and read-only reclamation preview/history parity), and
  per-artifact WORM reporting.
- Canonical management API with generated OpenAPI 3.1 spec and Swagger UI
  (`GET /v1/openapi.json`, `GET /v1/docs`).
- Read-only AI-facing MCP gateway (`service/mcp`) with `registry.*` tools,
  native resources, an optional cognitive layer, and an approved data-access
  gateway (`data.query`, table listing/description, bounded stream sampling).
- Typed read-first SDKs for TypeScript ([`client/registry-sdk`](client/registry-sdk/README.md))
  and Python ([`client/registry-sdk-py`](client/registry-sdk-py/README.md)).
- Operator CLI ([`client/registry-cli`](client/registry-cli/README.md)) for
  bootstrap/seeding, lifecycle operations, verification, ontology governance,
  attention/read surfaces, TUF inspection/offline helpers, and local client
  state/install management.
- Human webapp (`service/webapp/knowledge-manager`) with browser lifecycle,
  graph/search, ontology governance, trust/transparency, policy playground,
  and read-only inspection pages.
- Cloudflare-native API Worker + D1 adapter lane, Helm chart
  (`charts/signet`), Terraform deployment modules, and a two-repo
  release/deploy model.

## Architecture and canonical boundaries

```mermaid
flowchart LR
  Human["Human / Webapp"] --> API["service/api :3100<br/>management plane"]
  Agent["AI Agents / SDKs / CLI"] --> MCP["service/mcp :3000<br/>AI read plane"]
  Webapp["knowledge-manager :3200"] --> API
  API --> Core["service/registry<br/>canonical core"]
  MCP --> Core
  Core --> Graph["Graph store<br/>JSON-file / Fuseki / D1"]
  Core --> CAS["Content-addressed artifact store<br/>filesystem / S3 / R2"]
  Core --> Sidecar["Optional:<br/>Tessera transparency + SHACL-AF runtime"]
```

- `service/registry` — canonical internal governance and publication core.
- `service/api` — canonical external management plane for humans, webapps,
  and CI/CD.
- `service/mcp` — canonical AI-facing read plane; thin adapter, no writes.
- `service/webapp/knowledge-manager` — human browser surface over
  `service/api`.

Key invariants: `service/api` and `service/mcp` consume shared registry logic
directly rather than `service/mcp` calling `service/api` over HTTP; Jena/Fuseki
stays behind adapters rather than the public contract; metadata stays separate
from artifact bytes; and trust/certification are first-class evidence. See
[`docs/service-map.md`](docs/service-map.md) and
[`docs/registry-model.md`](docs/registry-model.md).

## Production deployment

This repository publishes release-tagged artifacts only: immutable,
digest-pinned images and the Helm chart (`charts/signet`), published to GHCR
(`ghcr.io/<owner>/signet/...`) by the release workflow with its
`GITHUB_TOKEN` — no cloud account or static credentials required. Releases
are signed keyless (cosign) with build-provenance attestations and SPDX
SBOMs; verify with `scripts/verify-release-signatures.sh <tag>` before
pinning or applying a release.

The environment repository owns Terraform state/apply and pins the released
chart and image digests; bumping a release means updating those pins there in
one PR — merging is the deploy. Reusable Terraform modules live under
`infra/terraform/modules/` (`signet-registry`, `signet-data`, `signet-eks`)
for the AWS/EKS path. Deploy runbook:
[`docs/runbooks/deploy.md`](docs/runbooks/deploy.md); secrets:
[`charts/signet/SECRETS.md`](charts/signet/SECRETS.md).

## Documentation

- Full docs index: [`docs/README.md`](docs/README.md)
- Start here: [`docs/quick-value-roadmap.md`](docs/quick-value-roadmap.md),
  [`docs/governance-model.md`](docs/governance-model.md),
  [`docs/recommended-demo-path.md`](docs/recommended-demo-path.md),
  [`docs/local-development.md`](docs/local-development.md)
- Reference: [`docs/api-reference.md`](docs/api-reference.md),
  [`docs/mcp-onboarding.md`](docs/mcp-onboarding.md),
  [`docs/mcp-data-access.md`](docs/mcp-data-access.md),
  [`docs/registry-model.md`](docs/registry-model.md),
  [`docs/service-map.md`](docs/service-map.md)
- Security and evidence: [`SECURITY.md`](SECURITY.md),
  [`docs/supply-chain-model.md`](docs/supply-chain-model.md),
  [`docs/beta-trustability.md`](docs/beta-trustability.md),
  [`docs/tessera.md`](docs/tessera.md),
  [`docs/tuf-metadata.md`](docs/tuf-metadata.md),
  [`docs/namespaces.md`](docs/namespaces.md),
  [`docs/webhook-delivery.md`](docs/webhook-delivery.md)
- Agent-oriented repo guide: [`AGENTS.md`](AGENTS.md)
- Service entrypoints: [`service/api`](service/api/README.md),
  [`service/mcp`](service/mcp/README.md),
  [`service/registry`](service/registry/README.md),
  [`service/shacl-runtime`](service/shacl-runtime/README.md),
  [`service/tessera-sidecar`](service/tessera-sidecar/README.md),
  [`service/tessera-runtime`](service/tessera-runtime/README.md),
  [`service/webapp/knowledge-manager`](service/webapp/knowledge-manager/README.md)
- Client entrypoints: [`client/registry-cli`](client/registry-cli/README.md),
  [`client/registry-sdk`](client/registry-sdk/README.md),
  [`client/registry-sdk-py`](client/registry-sdk-py/README.md)

## Current scope and explicit non-goals

- SHACL-AF execution stays out-of-process on the optional pyshacl runtime
  sidecar; `sh:js` (permanent governance-policy non-feature, structured
  `SHACL_JS_UNSUPPORTED`), remaining unsupported SHACL 1.2 node-expression
  operators, and unsafe SPARQL are refused at registration rather than
  silently skipped (see
  [`docs/shacl-node-expression-compatibility.md`](docs/shacl-node-expression-compatibility.md)).
- Automatic ontology-impact job creation on accepted current-head ontology
  declarations is delivered (a deterministic planned, non-destructive
  `scope=ontology_impact` revalidation job), and the Helm/Cloudflare scheduled
  runners can opt in to a bounded drain of current-head planned automatic
  `revalidate` jobs (`revalidation.executePlannedOntologyImpact` /
  `REVALIDATION_EXECUTE_PLANNED_ONTOLOGY_IMPACT`, default false; requires full
  configured namespace span under namespace enforcement). Policy-controlled
  scheduled automatic recertification renewal is separately opt-in
  (`REVALIDATION_AUTO_RECERTIFY` + policy `recertification_renewal` metadata;
  default disabled, deterministic UTC-day jobs, verified snapshot drain), while
  explicit `mode=recertify` remains separate; mutable report pointers, legacy
  Trillian backend support, and full external TUF updater feature parity
  (beyond the standard Ed25519, P-384/RSA-PSS, and TAP21 ML-DSA
  external-updater compatibility fixtures and posture) remain deferred;
  corpus-wide latest strict-report selection
  is delivered as a separate bounded read-only surface (local TUF
  client state can be
  re-authenticated offline against a pinned root and stored through
  authenticated owner-scoped API/SDK/CLI custody; custody snapshots are
  content-addressed artifacts retrievable by digest, not secret storage);
  opt-in scheduled recertification jobs (`mode=recertify`) are
  available, and each surface states its precise implemented bounds in the
  docs above.
- The webapp's real Okta-backed ontology access via VocBench / Semantic
  Turkey remains externalized and deferred.
- External warehouse/Okta connections may run in MOCK mode for early phases;
  see `service/mcp/README.md`.

## Credits

Signet is built by [Derek C.](https://github.com/therandomsecurityguy) and
[Pablo Ferrari](https://github.com/pabshazon).
