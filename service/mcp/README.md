## `service/mcp` — Agent Data Access Gateway (MCP + Tool API)

This package is the **Agent Data Access Gateway**:
- **Canonical Tool API** (source of truth)
- **MCP adapter** (thin; implemented — Streamable HTTP at `/mcp` with
  black-box coverage)

Registry note:
- `service/mcp` is the canonical AI-facing plane
- registry reads now flow through the shared internal registry core rooted in `service/registry`
- `service/mcp` does not call `service/api` over HTTP

### Get value fast

```bash
cd signet/service/mcp
npm install
npm run dev
```

Health check:

```bash
curl -s http://localhost:3000/healthz
curl -s http://localhost:3000/v1/tools -H "Authorization: Bearer <token>"
```

Create a Stage 1 API key:

```bash
cd signet/service/mcp
npm run create-api-key -- --owner-label "Jane Doe"
```

Use it as:

```bash
Authorization: Bearer <token>
```

### Current status
- **PHASE 0**: service skeleton is green (Hono + Pino + minimal OTel + tests).
- **PHASE 1**: Tool API + tool registry + stub connector are implemented (tests included).
- **PHASE 2**: Stage 1 API key auth + persistent audit store + migrations (green).
- **PHASE 3**: SQL read-only validator + limits (timeout/rows/bytes) (green).
- registry ingestion + graph-backed agent/skill tools (mock-first) are implemented.
- registry reads now fail explicitly when entities or artifacts are missing.
- real `/mcp` black-box coverage now exists for registry discovery/load behavior.
- registry bootstrap now supports repeatable ingest into the configured graph backend (`json_file` or `sparql`) instead of an in-memory-only run.

### Mocked connections
To stay unblocked while wiring end-to-end seams, warehouse connections and Okta validation may run in **MOCK** mode by default. Set the corresponding `*_MODE` env vars to switch them to real integrations.

### Endpoints (today)
- `GET /healthz`
- `GET /readyz`
- `ALL /mcp` (Streamable HTTP transport)
- `GET /v1/tools`
- `POST /v1/tools/{toolName}:execute`
- `GET /v1/data-sources` (per-source readiness: mode + missing-config names)

### Tools
- `data.query`
- `data.list_tables`
- `data.describe_table`
- `data.peek` (bounded stream sampling; off by default, gated per source)

Registry (graph + CAS, mock-first):
- `registry.list_agents`
- `registry.get_agent`
- `registry.get_agent_gate_hints`
- `registry.list_agent_versions`
- `registry.get_active_agent_version`
- `registry.list_skills`
- `registry.get_skill`
- `registry.get_skill_gate_hints`
- `registry.list_skill_versions`
- `registry.get_skill_version`
- `registry.get_active_skill_version`
- `registry.get_artifact`
- `registry.get_artifact_retention`
- `registry.get_provenance`
- `registry.get_graph_subgraph`
- `registry.list_commits`
- `registry.get_commit`
- `registry.list_refs`
- `registry.get_ref`
- `registry.list_ref_history`
- `registry.list_tags`
- `registry.get_tag`
- `registry.list_workspaces`
- `registry.get_workspace`
- `registry.list_workspace_history`
- `registry.list_artifact_manifests`
- `registry.list_retention_roots`
- `registry.analyze_retention_root`
- `registry.preview_gc_plan`
- `registry.list_gc_jobs`
- `registry.get_gc_job`
- `registry.list_gc_job_executions`
- `registry.get_gc_job_reclamation_preview`
- `registry.list_gc_job_reclamations`
- `registry.list_gc_job_reclamation_approvals`
- `registry.list_tasks`
- `registry.get_task`
- `registry.verify_publication`
- `registry.get_attestations`
- `registry.list_advisories`
- `registry.get_advisory`
- `registry.list_policy_packages`
- `registry.get_policy_package`
- `registry.simulate_policy_package`
- `registry.list_ontology_packages`
- `registry.get_ontology_package`
- `registry.list_de_facto_terms`
- `registry.get_de_facto_terms_analysis`
- `registry.get_usage_signal`
- `registry.get_usage_feedback`
- `registry.get_ontology_current`
- `registry.get_ontology_drift`
- `registry.get_ontology_impact`
- `registry.get_published_ontology_impact`
- `registry.get_latest_published_ontology_impact`
- `registry.list_pending_reviews`
- `registry.get_attention`
- `registry.list_public_keys`
- `registry.get_public_key`
- `registry.get_trust_root_posture`
- `registry.get_witness_coverage`
- `registry.get_governance_transparency_comparison`
- `registry.get_governance_log`
- `registry.get_governance_log_proof`
- `registry.get_governance_log_replay`
- `registry.list_events`
- `registry.list_transparency_logs`
- `registry.get_transparency_log`
- `registry.get_transparency_log_verification`
- `registry.get_transparency_log_timeline`
- `registry.get_recertification_queue`
- `registry.list_revalidation_jobs`
- `registry.get_revalidation_job`
- `registry.get_tuf_status`
- `registry.get_tuf_metadata`
- `registry.get_tuf_target_content`
- `registry.verify_tuf_target`
- `registry.search`

Current registry behavior:
- missing registry entities now return explicit not-found errors instead of empty placeholders
- publication gate hints are read-only over the shared registry core: `registry.get_skill_gate_hints` and `registry.get_agent_gate_hints` return a non-throwing mirror of bound-policy publish/certify gates (`publication_urn`, bound `policy_version` or null, gate applicability/satisfaction/reasons with non-applicable gates normalized to `satisfied: true`, `would_publish`, `would_certify`); missing versions return `SKILL_VERSION_NOT_FOUND`/`AGENT_VERSION_NOT_FOUND`. No publishing, certifying, gate execution, or writes
- registry tools remain read-only and now participate in the same policy/audit envelope as the warehouse tools
- skill/agent version history reads are read-only over the shared registry core: `registry.list_skill_versions`, `registry.get_skill_version`, `registry.get_active_skill_version`, `registry.list_agent_versions`, and `registry.get_active_agent_version` return chronological version-ascending detail records (linked artifacts, upstream versions/skills, governance artifacts, optional freshness); missing versions return `SKILL_VERSION_NOT_FOUND`/`SKILL_ACTIVE_VERSION_NOT_FOUND`/`AGENT_ACTIVE_VERSION_NOT_FOUND`; configured read gates apply to lists and exact reads. No writes
- artifact retention reads are read-only over the shared registry core: `registry.get_artifact_retention` resolves `sha256` or `artifact_urn` and returns `sha256`, `present`, `object_lock` (`{mode, retain_until, legal_hold}` or null on non-WORM backends), and `immutability_enforced`; missing artifacts return `REGISTRY_ARTIFACT_NOT_FOUND`. No writes
- threat-intel advisory records are read-only over the shared registry core: `registry.list_advisories` lists recorded advisories newest-ingest-first with optional positive `limit` and non-negative `offset`; `registry.get_advisory` returns one advisory by exact `advisory_id` including signature verification state and matched publications/outcomes (missing advisories return `ADVISORY_NOT_FOUND`). No writes
- policy package reads expose normalized `recertification_renewal` metadata (or null) and automatic-recertification readiness warnings appear in the `recertification` attention category when the API deployment enables the opt-in; `registry.list_events` also surfaces optional auto-recertify job provenance fields (`job_origin`, `job_id`, `job_window_key`, `policy_snapshot_sha256`)
- ontology governance tools are read-only advisory projections of the shared registry core: fail-closed current declarations (never fall back to latest), deterministic drift and exact-evidence impact views, and corpus-wide latest strict-report selection per lifecycle-published version (`registry.get_latest_published_ontology_impact`, explicit `complete`/`truncated`/`concurrent_modification`/`not_evaluated` statuses, `truncation`, per-version assessments with `candidate_reports`/`skipped_reports`, and deterministic `selection_sha256`, no partial latest claims); no writes, gates, usage signals, or automatic recertification/certification/validation (`registry.get_ontology_impact`, `registry.get_published_ontology_impact`, and `registry.get_latest_published_ontology_impact` default to `ontology_kind=skill_area` and accept `registry_shape`; the attention inbox scans published validation reports separately for each declared ontology kind and does not infer latest)
- graph subgraph reads are read-only over the shared registry core: `registry.get_graph_subgraph` returns the bounded deterministic sorted node/edge projection rooted at `root_urn` (depth 1..5, default 3), excluding operator-only webhook configuration/delivery, usage-feedback, and TUF client-state custody entities and relation edges; missing or operator-only roots return `GRAPH_ROOT_NOT_FOUND`. No writes
- time-aware reads are read-only over the canonical internal time-aware core (configured like `service/api` via `TIME_AWARE_GRAPH_BACKEND`, `TIME_AWARE_GRAPH_STATE_FILE`, `TIME_AWARE_SPARQL_*`, and `TIME_AWARE_OBJECTS_DIR`; point MCP at the same time-aware state as the API or reads see an empty store): `registry.list_commits`/`list_refs`/`list_tags`/`list_workspaces` accept optional ISO-like `valid_at`/`transaction_as_of` filters (plus `commit_urn`/`base_commit_urn`; pointer lists require pointer metadata and target/base commit visibility), `registry.get_commit`/`get_ref`/`get_tag`/`get_workspace` return navigation details and accept optional temporal filters, `registry.get_commit_ancestry` returns a bounded deterministic breadth-first commit ancestry graph (`max_depth` 1..25 default 10, `max_nodes` 1..500 default 200, optional temporal filters; `COMMIT_NOT_FOUND` for hidden/missing focus commits and `VALIDATION_ERROR` for invalid bounds), `registry.get_commit_descendants` returns a bounded deterministic breadth-first reverse-lineage commit descendants graph (`max_depth` 1..25 default 10, `max_nodes` 1..500 default 200, optional temporal filters; `COMMIT_NOT_FOUND` for hidden/missing focus commits and `VALIDATION_ERROR` for invalid bounds), `registry.get_commit_merge_base` returns bounded deterministic lowest common ancestors for `commit_id` and `other_commit_id` (`max_depth` 1..25 default 10, `max_nodes` 1..500 default 200, optional temporal filters; `COMMIT_NOT_FOUND` for hidden/missing commits and `VALIDATION_ERROR` for invalid bounds), `registry.get_commit_range` returns bounded deterministic commits reachable from `commit_id` excluding `base_commit_id` and its reachable ancestors (`max_depth` 1..25 default 10, `max_nodes` 1..500 default 200, optional temporal filters; `COMMIT_NOT_FOUND` for hidden/missing commits and `VALIDATION_ERROR` for invalid bounds), `registry.get_pointer_timeline` returns a bounded newest-first immutable ref/workspace pointer activity timeline (`pointer_kind`, `pointer_name`, `author`, inclusive `since`/`until` recorded-at bounds, temporal filters, `limit` 1..200 default 50, `offset` >=0 default 0, with `total`/`has_more`; malformed/hidden entries omitted and `VALIDATION_ERROR` for invalid queries), `registry.list_ref_history`/`registry.list_workspace_history` return version-sorted append-only ref/workspace history (current summary/pointer_version + history snapshots; version ascending) with optional temporal filters (`REF_NOT_FOUND`/`WORKSPACE_NOT_FOUND` when missing), `registry.list_artifact_manifests`/`list_retention_roots`/`list_gc_jobs` return summaries, `registry.get_artifact_manifest` returns manifest detail (blobs and including commits), `registry.get_gc_job` returns GC job detail (linked retention roots and plan-only execution state), `registry.list_gc_job_executions` returns version-sorted immutable GC execution snapshots (job/version plus author, counts, and per-root summaries; corrupted job/execution state fails closed with `GC_JOB_EXECUTION_CONFLICT`), `registry.get_gc_job_reclamation_preview` returns the deterministic guarded reclamation preview (candidate blobs, byte totals, plan blockers, CAS reference/WORM guard blockers across composed time-aware + registry graphs, grace-period state, reclaimable flag, approval posture (`approval_required`, `approval_mode`, `approval_quorum`, qualifying `approval_approvers`, `approval_policy_id`, `approval_policy_version`, `approval_policy_sha256`, `approval_require_signatures`, `approval_allowed_key_refs`, `approval_satisfied`, latest `approval` decision summary including optional verified signature evidence), and SHA-256 plan digest) and `registry.list_gc_job_reclamations` returns version-sorted immutable `GC_JOB_RECLAMATION` attempt history and `registry.list_gc_job_reclamation_approvals` returns version-sorted immutable `GC_JOB_RECLAMATION_APPROVAL` decisions including optional signature evidence fields (corrupted reclamation/approval state fails closed with `GC_JOB_RECLAMATION_CONFLICT`), and `registry.analyze_retention_root`/`preview_gc_plan` return reachability analysis and read-only GC plan previews. Missing entities return `COMMIT_NOT_FOUND`/`REF_NOT_FOUND`/`TAG_NOT_FOUND`/`WORKSPACE_NOT_FOUND`/`RETENTION_ROOT_NOT_FOUND`/`ARTIFACT_MANIFEST_NOT_FOUND`/`GC_JOB_NOT_FOUND`. No writes, job execution/replanning, reclamation execution, or deletion, workspace lifecycle transitions, ref moves, or draft-workspace creation; manifest-first authoring creates (`POST /v1/time-aware/manifests`, `/commits`, `/retention-roots`, `/refs`, `/tags`, `/workspaces`) are API-only and become visible through these reads
- task lineage is read-only over the shared registry core: `registry.list_tasks` returns lifecycle tasks newest-first with optional `limit` (1..200), `offset`, and exact `operation`/`skill_key`/`agent_key` filters (list rows carry empty lineage arrays); `registry.get_task` returns full task detail with actors/roles and used evidence for an exact `task_urn` (missing tasks return `TASK_NOT_FOUND`). No writes
- pending human-review queue reads are read-only over the shared registry core: `registry.list_pending_reviews` returns validated/published versions whose `review_status` is not approved, sorted by `publication_urn`, with entity type, logical key, lifecycle/review status, and optional `policy_version`. Reading never decides reviews, changes lifecycle state, evaluates gates, or writes
- `registry.get_attention` exposes the same read-only fail-soft operator attention inbox as API `GET /v1/attention`, through one shared registry-core aggregation: trust-root posture, recertification queue/feedback, ontology governance, pending reviews, advisories, and transparency verification/disagreements, with optional `category`/`severity`/`expiring_within_days` filters. Failing categories degrade to `unavailable`; no writes, gates, or automatic recertification/certification/validation
- trusted public-key record reads are read-only over the shared registry core: `registry.list_public_keys` lists trusted public keys with optional `limit` (1..500) and `offset` (>=0) pagination (key URN, `key_ref`, algorithm, optional trust status/owner); `registry.get_public_key` returns one key's graph node (URN/properties) and linked artifact references by exact `key_ref` (missing keys return `PUBLIC_KEY_NOT_FOUND`). No writes, rotation, or revocation
- `registry.get_trust_root_posture` exposes read-only trust-root rotation posture over the shared registry core: key windows, supersession chain links and rotation evidence, and the expiring/expired/revoked/superseded-without-successor attention list, with optional `expiring_within_days` (1..365); no writes, gates, or secrets
- `registry.get_witness_coverage` exposes read-only trust-aware cross-log witness coverage from currently-trusted cryptographic evidence over the shared registry core: per-witness per-log and total checkpoints witnessed, last-witnessed recency, and cross-log witness totals, with `trust_status`/revocation metadata and per-log `log_trust_status` shown for revoked/untrusted entries (which contribute zero counts); optional boolean `include_scoring` adds advisory deterministic trust scoring derived from the trusted evidence (breadth, participation, data-relative recency components, weights, and evidence), which nothing in validation, quorum, or gating reads; no writes
- `registry.get_governance_transparency_comparison` exposes the read-only governance-log/companion-log anchoring comparison over the shared registry core: every internal event (position + event artifact urn) must be anchored by a companion record with the same position and urn, companion leaf hashes are re-derived from served record bytes, verdicts are `consistent`/`companion_empty`/`divergent`, and a missing companion configuration maps to an explicit `TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED` tool error (matching the API's 409); no writes
- policy and ontology package reads are read-only over the shared registry core: `registry.list_policy_packages` returns packages sorted by `policy_version` with artifact URN/digest, `shapes_format`, `shapes`, and normalized `gates` (`null` when the envelope is unreadable; audit/readiness configuration only, never gate execution); `registry.get_policy_package` returns one package by exact `policy_version` (missing return `POLICY_PACKAGE_NOT_FOUND`); `registry.list_ontology_packages` returns packages sorted by `ontology_version` with lineage, kind/format, canonical RDF digest/artifact URN, and ontology document; and `registry.get_ontology_package` returns one package by exact `ontology_version` (missing return `ONTOLOGY_PACKAGE_NOT_FOUND`). `registry.simulate_policy_package` dry-runs one exact policy against 1..25 publication URNs and returns per-target `found`/`conforms`/`failures`/SHACL violations plus resolved policy layer details with zero lifecycle side effects (missing policies return `POLICY_PACKAGE_NOT_FOUND`; malformed/missing targets report `INVALID_PUBLICATION_URN`/`PUBLICATION_NOT_FOUND`). MCP authorization follows auth/`AUTHZ_RULES` rather than the HTTP route's `policies:write` scope check, so include or exclude this tool in allowlists accordingly. No writes, lifecycle gate execution, currency inference, or recertification
- de facto vocabulary reads are read-only over the shared registry core: `registry.list_de_facto_terms` lists terms sorted by term with status (candidate/promoted/rejected), first/last seen timestamps, `seen_count`, example publication URNs, and optional review/promotion metadata (optional exact status filter); `registry.get_de_facto_terms_analysis` returns advisory corpus-mining totals, per-term occurrences with bound/unbound ontology versions and example version URNs, and per-ontology stats (optional exact `ontology_version` filter). No writes, candidate recording, term review/promotion, or ontology mutation
- usage signal and reliability feedback reads are read-only over the shared registry core: `registry.get_usage_signal` requires exactly one of `publication_urn` or `artifact_sha256` and returns `{ usage }` with aggregate deployment-local counts/timestamps for the target (`usage: null` when none recorded; no identities); `registry.get_usage_feedback` returns the advisory 30/90-day summary for one exact `publication_urn` (counts, privacy-suppressed environment buckets with at least three distinct reporters, advisory recertification posture/reasons; `advisory: true`, `affects_trust_ranking: false`; missing versions return `USAGE_FEEDBACK_PUBLICATION_NOT_FOUND`). No writes, no actor identities, and nothing here is read by trust ranking or gates
- governance event feed reads are read-only over the shared registry core: `registry.list_events` returns lifecycle governance events newest-first (or ascending with `after_position`) with exact `event_type`/`publication_urn`/`logical_key` filters, inclusive `since`/`until` bounds on newest-first reads (not applied with `after_position`), `limit` (1..200), event positions/digests/artifact URNs, and `latest_position`. No writes and no SSE stream (SSE remains API-only)
- internal governance Merkle log inspection is read-only over the shared registry core: `registry.get_governance_log` returns log state (`log_id`, `tree_size`, current `root_hash` or null, optional `updated_at`, and leaves with leaf index, RFC 6962 leaf hash, and event artifact URN); `registry.get_governance_log_proof` returns the inclusion proof for one leaf by `leaf_index` (missing leaves return `GOVERNANCE_LOG_LEAF_NOT_FOUND`); and `registry.get_governance_log_replay` recomputes the root from recorded leaves and reports `recorded_root_hash`, `recomputed_root_hash`, and `consistent`. No writes
- transparency log inspection is read-only over the shared registry core: `registry.list_transparency_logs` lists registered logs with optional `limit` (1..500) and `offset` pagination; `registry.get_transparency_log` returns log properties, checkpoint key reference, current checkpoint, checkpoint history (including signature/quorum metadata), witnesses (including optional trust and revocation metadata), and gossip events; `registry.get_transparency_log_verification` returns the full verification verdict (signature/consistency checks, trusted key resolution, distinct-witness quorum across attestations and verified note cosignatures and per-witness checks re-resolved against current witness/key trust, fail-closed `log_revoked`/`log_untrusted` log trust precedence, read-time `checkpoint_chain` analysis of body bindings/signatures/adjacent roots/linked consistency proofs, observations, per-source observation provenance, split-view forensics summary, deduped disagreements, gossip events, `verification_status`); and `registry.get_transparency_log_timeline` returns the chronological checkpoint/observation/witness_attestation/gossip/disagreement timeline. Missing logs return `TRANSPARENCY_LOG_NOT_FOUND`; no writes (log/witness revocation remains API-only)
- recertification/revalidation inspection is read-only over the shared registry core: `registry.get_recertification_queue` returns the freshness-derived due/approaching queue with optional `state`, `entity_type`, `limit` (1..200), and `offset` filters; `registry.list_revalidation_jobs` lists durable scheduled revalidation job records (including explicit `scope=ontology_impact` jobs with their `ontology_kind`/`base_ontology_version` and current-ontology execution evidence properties); and `registry.get_revalidation_job` inspects one job by exact `job_id` (missing jobs return `REVALIDATION_JOB_NOT_FOUND`). No writes, job execution, or automatic recertification
- TUF metadata inspection is read-only over the shared registry core: `registry.get_tuf_status` returns current root/targets plus optional snapshot/timestamp/mirrors/delegated posture (`consistent_snapshot`, `delegated_targets`, optional `mirrors`, `root_valid`/`targets_valid`/`snapshot_valid`/`timestamp_valid`/`mirrors_valid`), `registry.get_tuf_metadata` returns digest-verified details plus the exact JSON document for `root`, `targets`, `snapshot`, `timestamp`, or `mirrors` (delegated targets metadata uses `role: "targets"` plus optional `role_name`), `registry.get_tuf_target_content` returns digest-verified target content (`repository_id`, `target_path`, signed `target_sha256`, byte `length`, and parsed JSON document) for one canonical relative target path (1–16 safe segments, total at most 512 ASCII characters; resolves delegated roles; missing targets return `TUF_TARGET_NOT_FOUND`), and `registry.verify_tuf_target` returns the opt-in target verification verdict for one canonical relative target path (including `targets_role`; requiring the full snapshot/timestamp chain when the root declares those roles). MCP uses the same `TUF_ENABLED` / `TUF_REQUIRE_PQC` (default true) / `TUF_ROOT_BOOTSTRAP` environment configuration for reads; disabled TUF fails explicitly with `TUF_DISABLED` and unbootstrapped repositories fail explicitly (including `TUF_REPOSITORY_NOT_BOOTSTRAPPED`). TUF writes (bootstrap/root/targets/delegated/snapshot/timestamp/mirrors) and authenticated per-principal client-state custody (`/v1/tuf-client-state/{repositoryId}`) remain outside MCP (management API/SDK/CLI); MCP exposes no TUF writes, client-state custody, or key custody.

### Run locally

```bash
cd signet/service/mcp
npm install
npm run dev
```

Important local env defaults:
- `DATABASE_URL=file:./var/signet-mcp.db`
- `AUTH_MODE=api_key`
- `OKTA_MODE=mock`
- `REGISTRY_GRAPH_BACKEND=json_file`
- `REGISTRY_GRAPH_STATE_FILE=../../data/registry/graph/registry-state.json`
- `REGISTRY_OBJECTS_DIR=../../data/registry/objects`
- `TIME_AWARE_GRAPH_BACKEND=json_file`
- `TIME_AWARE_GRAPH_STATE_FILE=../../data/registry/graph/time-aware-state.json`
- `TIME_AWARE_OBJECTS_DIR=../../data/registry/objects`

### Run with Docker Compose (system infra)

```bash
cd signet/infra
make up
```

MCP will be available at:
- `http://localhost:3000`

If port `3000` is already in use:

```bash
MCP_PORT=3300 make up
```

Direct compose usage remains available via:

```bash
docker compose -f docker-compose.yml -f docker-compose.override.yml up --build -d
```

See also:
- `docs/governance-model.md`
- `docs/local-development.md`
- `docs/service-map.md`

### Auth modes (Stage 1 + Stage 2)

- **Stage 1 (default)**: `AUTH_MODE=api_key` (Bearer token from `npm run create-api-key`)
- **Stage 2 (mock-first)**: `AUTH_MODE=okta` and `OKTA_MODE=mock` (any Bearer token is accepted)
- **Dual**: `AUTH_MODE=dual` (tokens starting with `agk_` are treated as API keys; others as Okta)

### OAuth protected resource metadata (Stage 2)

- `GET /.well-known/oauth-protected-resource`

### Cognitive layer (context management)

The gateway includes an opt-in cognitive layer that estimates the token cost of
each tool result and, when it would exceed a configured LLM context budget,
returns a summarized form instead of the full payload. Summaries are cached
ephemerally (keyed by principal + tool + input hash) so repeated identical
requests do not re-summarize.

Config (env):
- `COGNITIVE_LAYER_ENABLED` — set to `true` to enable (default: disabled)
- `CONTEXT_BUDGET_TOKENS` — token budget per tool result (default: `8000`)
- `COGNITIVE_CACHE_TTL_MS` — summary cache TTL (default: `300000`)
- `COGNITIVE_CACHE_MAX_ENTRIES` — summary cache max entries (default: `500`)

The cognitive layer is read-only and non-blocking: it shapes the result after
execution and never changes tool behavior, policy, or audit.

### Create a Stage 1 API key

```bash
npm run create-api-key -- --owner-label "Jane Doe"
```

### Test

```bash
npm run lint
npm run typecheck
npm test
```

### Registry ingest (local)

Ingest the checked-in `agent/` and `skills/` roots into the configured registry graph backend plus CAS:

```bash
cd signet/service/mcp
npm run registry-ingest
```

Docker Compose one-shot job (from `infra/`):

```bash
make ingest
```

This runs the `registry-ingest` service under the `ingest` profile with this
service's `infra/.env` and the shared `data/` mount, then exits. For the
default `json_file` backend run it while API/MCP are idle (or before starting
the stack); for `sparql`, start the stack/Fuseki first.

Useful flags:

```bash
npm run registry-ingest -- --agent-root ./agent --skill-root ./skills
npm run registry-ingest -- --objects-dir ../../data/registry/objects
```

Default local durable path:
- `REGISTRY_GRAPH_BACKEND=json_file`
- `REGISTRY_GRAPH_STATE_FILE=../../data/registry/graph/registry-state.json`
- `REGISTRY_ARTIFACT_BACKEND=fs`
- `REGISTRY_OBJECTS_DIR=../../data/registry/objects`

Optional SPARQL lane:
- `REGISTRY_GRAPH_BACKEND=sparql`
- `REGISTRY_SPARQL_QUERY_URL=http://localhost:3030/registry/sparql`
- `REGISTRY_SPARQL_UPDATE_URL=http://localhost:3030/registry/update`
- `REGISTRY_SPARQL_USERNAME=admin`
- `REGISTRY_SPARQL_PASSWORD=admin`

Optional JSON-file fallback:

```bash
REGISTRY_GRAPH_BACKEND=json_file \
REGISTRY_GRAPH_STATE_FILE=../../data/registry/graph/registry-state.json \
npm run registry-ingest
```

Optional S3 artifact path:

```bash
REGISTRY_ARTIFACT_BACKEND=s3 \
REGISTRY_S3_BUCKET=signet-artifacts \
REGISTRY_S3_PREFIX=signet/dev \
REGISTRY_S3_REGION=us-west-2 \
npm run registry-ingest
```

The Terraform module/example under `infra/terraform/` now outputs the equivalent env block for copy/paste or remote-state consumption.

This is the current repeatable beta bootstrap path for registry discovery/load data.

Important current bootstrap note:
- this ingest CLI is useful for durable content population from checked-in roots
- but the first operator bootstrap workflow is moving toward lifecycle-aware seeding through `service/api`
- the intended operator sequence is:
  1. seed lifecycle-aware skills through `service/api`
  2. seed agents that reference those skills through `service/api`
  3. verify discovery/load through the real `/mcp` surface
- the current operator wrapper for that sequence now lives under `client/registry-cli`
- that operator wrapper now supports richer multi-pack bootstrap manifests and a separate real-Okta verification lane for the registry-admin surface

### Governance note
This service is a read-only trust surface, not the publication authority.

Current governance expectations:
- `registry.*` tools surface publication and trust metadata from the shared registry core
- MCP reads can expose active publication snapshots and linked artifacts
- MCP does not approve, publish, certify, revoke, or supersede registry state
- agent and skill read contracts may now include active publication snapshot details in addition to logical identity details

Semantic-governance evidence flows through the shared registry core and appears here as readable evidence, not as write behavior: `registry.get_provenance` exposes PROV-O provenance, and verification payloads surface policy/ontology validation and dual canonical-signature results. Future governance layers should follow the same rule.

### Quick Tool API examples

```bash
curl -s localhost:3000/v1/tools \
  -H "Authorization: Bearer <token>"

# Which data sources are reachable right now (mode + readiness; no values)
curl -s localhost:3000/v1/data-sources \
  -H "Authorization: Bearer <token>"

# Credential-free locally: every source defaults to mock mode with
# deterministic answers. See docs/mcp-data-access.md for the golden path.
curl -s -X POST localhost:3000/v1/tools/data.query:execute \
  -H 'content-type: application/json' \
  -H 'x-agent-client: curl' \
  -H "Authorization: Bearer <token>" \
  -d '{"data_source":"snowflake","sql":"select 1"}'
```

### Inspector smoke test

`npm run smoke:inspector` drives the **official MCP Inspector CLI** (pinned
release, one-shot JSON mode) against a running server and fails fast with the
Inspector's stable exit-code classes: handshake (`initialize`), strict
`tools/list` (required tools present and no error-severity schema-portability
findings), one representative read-only `data.query` call with a payload
assertion, and one refusal (`drop table users` must fail with the tool-error
class, never a crash). Requires `jq` and network access for the pinned
Inspector release.

```bash
# against a local server (mock Okta deployments accept any bearer token)
MCP_URL=http://127.0.0.1:3000/mcp MCP_TOKEN=local bash scripts/inspector-smoke.sh

# against the k8s demo (see docs/local-demo.md)
kubectl -n signet port-forward svc/signet-mcp 3000:3000 &
MCP_URL=http://127.0.0.1:3000/mcp MCP_TOKEN=demo bash scripts/inspector-smoke.sh
```

`MCP_URL` defaults to `http://127.0.0.1:3000/mcp`; `INSPECTOR_VERSION`
overrides the pinned Inspector release.

### MCP endpoint (local)

This server exposes a Streamable HTTP MCP endpoint at:
- `http://localhost:3000/mcp`

Stage 1 auth is the same bearer token header:
- `Authorization: Bearer <token>`

In Okta mode, unauthenticated `/mcp` requests include a `WWW-Authenticate` challenge pointing at the protected resource metadata endpoint.

