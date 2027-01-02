## Quick Value Roadmap

This document answers four human questions:

1. Why should people inside the company care about this project?
2. What can it already do today?
3. What are the strongest “killer app” directions?
4. What future worksessions should we execute to make those directions real?

## Project promise

**Signet** should become the trusted internal open-source layer that helps humans and AI agents:
- discover useful skills
- load the actual implementation artifacts
- understand provenance and trust
- access approved data and process capabilities safely
- reuse certified operational knowledge instead of reinventing it

The registry matters when it reduces time-to-value, not only when it stores metadata.

## Quick value today

### 1. Trusted MCP discovery and load
Today the project already provides:
- an MCP-facing registry plane in `service/mcp`
- registry discovery/load over:
  - `registry.list_agents`
  - `registry.get_agent`
  - `registry.list_skills`
  - `registry.get_skill`
  - `registry.get_artifact`
- linked artifact content for real demo skills

Human value:
- a harness user can find what exists
- load what matters
- inspect enough metadata and bytes to decide whether to trust and use it

### 2. Thin human registry admin surface
Today the project also provides:
- a browser admin surface in `service/webapp/knowledge-manager`
- registry browsing for agents and skills
- lifecycle actions for skill versions
- graph exploration and Fuseki query shortcuts
- authenticated read-only signed-webhook inspection (`GET /v1/webhook-subscriptions`, `/v1/webhook-subscriptions/{subscription_id}`, `/v1/webhook-subscriptions/{subscription_id}/deliveries`) exposed through TS/Python SDK (`listWebhookSubscriptions`/`list_webhook_subscriptions`, `getWebhookSubscription`/`get_webhook_subscription`, `listWebhookDeliveries`/`list_webhook_deliveries`), CLI `registry-operator webhooks list|get|deliveries --api-token <token>`, and the read-only authenticated webapp page `/webhooks` (GET-only pagination, no signing secret returned, missing subscriptions fail with `WEBHOOK_SUBSCRIPTION_NOT_FOUND`, no MCP webhook tools or mutation/replay commands exposed; anonymous visitors get a sign-in notice with no API call)
- time-aware navigation/planning inspection plus API-only manifest-first authoring writes (`POST /v1/time-aware/manifests`, `/commits`, `/retention-roots`, `/refs`, `/tags`, and `/workspaces`: authenticated `time-aware:write`, strict bounded payloads, 201 created vs 200 exact idempotent replay, 409 `<RESOURCE>_CREATE_CONFLICT`, temporal validation, referenced-target existence checks, CAS blob persistence for manifest inputs; authored records visible through the existing read surfaces) and API-only mutable ref pointer moves and workspace lifecycle transitions (read-only temporal `valid_at`/`transaction_as_of` filters over commits/refs/tags/workspaces and first-class pointer temporal metadata, commit/ref/tag/workspace details with optional temporal visibility filters, mutable ref pointer moves with optimistic `expected_version` + append-only `POINTER_HISTORY` snapshots (`POST /v1/time-aware/refs/{refName}/move`, API-only `time-aware:write`) and version-sorted ref history reads (`GET /v1/time-aware/refs/{refName}/history`), versioned workspace lifecycle status transitions (`active`/`promoted`/`abandoned`/`expired`, with `expires_at` ISO-like validation and expiry-guarded `expired` transitions returning `WORKSPACE_EXPIRY_CONFLICT` until the expiry time is reached) with append-only `POINTER_HISTORY` snapshots (`POST /v1/time-aware/workspaces/{workspaceId}/transition`, API-only `time-aware:write`) and history reads (`GET /v1/time-aware/workspaces/{workspaceId}/history`; GC plan blockers exclude explicit terminal `promoted`/`abandoned`/`expired` workspaces while legacy/unknown statuses and unexpired/incomplete transitions block fail-safe), manifest/retention-root/GC-job lists plus manifest detail with blobs/including commits, GC job detail with linked retention roots and plan-only execution state, immutable versioned GC job execution history (`GET /v1/time-aware/gc-jobs/{jobId}/executions`) with API-only optimistic replan snapshots (`POST /v1/time-aware/gc-jobs/{jobId}/replan`) plus API-only guarded physical blob reclamation (`GET /v1/time-aware/gc-jobs/{jobId}/reclamation-preview`, `POST /v1/time-aware/gc-jobs/{jobId}/reclaim`, `GET /v1/time-aware/gc-jobs/{jobId}/reclamations`, `POST|GET /v1/time-aware/gc-jobs/{jobId}/reclamation-approvals`; deterministic preview digest/confirmation/grace, global reference/WORM guards, immutable `GC_JOB_RECLAMATION` records, optional per-job approval gate (legacy latest-decision, distinct-approver `reclamation_approval_quorum` 1..10, named `reclamation_approval_policy_id` from boot-validated `GC_RECLAMATION_APPROVAL_POLICIES`, or registered policy-package `reclamation_approval_policy_version` rule with quorum/signature-requirement/allowed-key snapshot; per-job `reclamation_approval_require_signatures`; canonical-JCS signed approval evidence accepting trusted-key signatures or keyless/Fulcio bundles (CAS-stored bundles; keyless validity anchored at the recorded approval time; trusted-key revocation fail-closed; distinct signer keys/identities across quorum approvers)) with immutable `GC_JOB_RECLAMATION_APPROVAL` decisions and `GC_RECLAMATION_APPROVAL_REQUIRED`, blob tombstones; guarded reclamation deletion serialized against wrapped graph/CAS writes via shared `GraphWriteGate` (in-process by default; opt-in `WRITE_GATE_LEASE_ENABLED` SQL/D1 exclusive lease coordinates cooperating API processes/Worker isolates, while direct out-of-band writers and non-transactional storage remain follow-up); read-only preview/history/approval-history parity across MCP/SDK/CLI/webapp including preview approval posture; approval writes API-only), retention-root reachability analysis, and GC plan preview) exposed via API `GET /v1/time-aware/*`, TS/Python SDK time-aware read methods (`getRefHistory`/`get_ref_history`, `getWorkspaceHistory`/`get_workspace_history`, `listGcJobExecutions`/`list_gc_job_executions`, `getGcJobReclamationPreview`/`get_gc_job_reclamation_preview`, `listGcJobReclamations`/`list_gc_job_reclamations`, and `listGcJobReclamationApprovals`/`list_gc_job_reclamation_approvals` included), MCP `registry.list_commits`/`get_commit`/`list_refs`/`get_ref`/`list_ref_history`/`list_tags`/`get_tag`/`list_workspaces`/`get_workspace`/`list_workspace_history`/`list_artifact_manifests`/`get_artifact_manifest`/`list_retention_roots`/`analyze_retention_root`/`preview_gc_plan`/`list_gc_jobs`/`get_gc_job`/`list_gc_job_executions`/`get_gc_job_reclamation_preview`/`list_gc_job_reclamations`/`list_gc_job_reclamation_approvals`, CLI `registry-operator time-aware ...` (including `refs history`, `workspaces history`, `gc-jobs executions`, `gc-jobs reclamation-preview`, `gc-jobs reclamations`, and `gc-jobs reclamation-approvals`), and the anonymous read-only webapp pages `/time-aware` (commits/refs/tags/workspaces lists, exact details, ref pointer history, and workspace lifecycle history) and `/retention` (manifests, exact manifest/GC job details, GC job execution history, read-only reclamation preview, immutable reclamation attempt history, immutable reclamation approval decision history, retention roots, root reachability analysis, GC plan preview, and GC job summaries) (reads GET-only; ref moves, workspace transitions, GC replans, approval recording, and GC reclamation execution API-only; local temporal/identifier validation with 400 and no API call on invalid input; fail-soft sections); missing entities fail explicitly, MCP mirrors the API `TIME_AWARE_*` graph/CAS configuration, and no create/execute/replan/approval-reclaim/delete/draft writes are exposed on read surfaces (manifest-first authoring creates are API-only `POST` writes)
- manifest-first time-aware browsing/diff views (`GET /v1/time-aware/commits/{commitId}/diff` and `GET /v1/time-aware/manifests/{manifestId}/diff`): deterministic added/removed/changed/unchanged manifest and blob deltas, blob content changes paired by `original_path`, single-parent/empty-baseline defaults with explicit merge baselines; exposed read-only via MCP `registry.get_commit_diff`/`registry.get_artifact_manifest_diff`, TS/Python SDK (`getCommitDiff`/`get_commit_diff`, `getArtifactManifestDiff`/`get_artifact_manifest_diff`), CLI `time-aware commits diff`/`manifests diff`, and the read-only webapp `/time-aware`/`/retention` diff panels
- bounded time-aware commit ancestry graph reads (`GET /v1/time-aware/commits/{commitId}/ancestry`, optional `max_depth` 1..25 default 10 and `max_nodes` 1..500 default 200 plus temporal filters): deterministic breadth-first minimum-depth ancestors and parent edges with truncation reporting; exposed read-only via MCP `registry.get_commit_ancestry`, TS/Python SDK (`getCommitAncestry`/`get_commit_ancestry`), CLI `time-aware commits ancestry`, and the read-only webapp `/time-aware` ancestry panel
- bounded time-aware commit descendants graph reads (`GET /v1/time-aware/commits/{commitId}/descendants`, optional `max_depth` 1..25 default 10 and `max_nodes` 1..500 default 200 plus temporal filters): deterministic breadth-first reverse `sg:parentCommit` traversal with minimum-depth descendants, child edges among included commits, and truncation reporting; exposed read-only via MCP `registry.get_commit_descendants`, TS/Python SDK (`getCommitDescendants`/`get_commit_descendants`), CLI `time-aware commits descendants`, and the read-only webapp `/time-aware` descendants panel
- bounded time-aware commit merge-base reads (`GET /v1/time-aware/commits/{commitId}/merge-base?other_commit_id=<id>`, optional `max_depth` 1..25 default 10 and `max_nodes` 1..500 default 200 plus temporal filters): deterministic lowest common ancestors with per-side depths and truncation reporting; exposed read-only via MCP `registry.get_commit_merge_base`, TS/Python SDK (`getCommitMergeBase`/`get_commit_merge_base`), CLI `time-aware commits merge-base`, and the read-only webapp `/time-aware` merge-base panel
- bounded time-aware commit range reads (`GET /v1/time-aware/commits/{commitId}/range?base_commit_id=<id>`, optional `max_depth` 1..25 default 10 and `max_nodes` 1..500 default 200 plus temporal filters): deterministic breadth-first commits reachable from the commit excluding the base commit and its reachable ancestors, with depths and truncation reporting; exposed read-only via MCP `registry.get_commit_range`, TS/Python SDK (`getCommitRange`/`get_commit_range`), CLI `time-aware commits range`, and the read-only webapp `/time-aware` range panel
- bounded pointer activity timeline reads (`GET /v1/time-aware/timeline`): newest-first immutable ref/workspace pointer history entries with optional `pointer_kind` (`ref`/`workspace`), exact `pointer_name`/`author`, inclusive `recorded_at` `since`/`until`, `valid_at`/`transaction_as_of` visibility filters, and `limit` 1..200 default 50 / `offset` ≥0 pagination (`total`/`has_more`); exposed read-only via MCP `registry.get_pointer_timeline`, TS/Python SDK (`getPointerTimeline`/`get_pointer_timeline`), CLI `time-aware timeline get`, and the read-only webapp `/time-aware` timeline panel
- bounded workspace expiry sweeps (`POST /v1/time-aware/workspaces/expire-due`, `time-aware:write`, audited, limit 1..200 default 50): deterministic expiry/URN ordering transitions due active workspaces to terminal `expired` with append-only history and skip/conflict reporting; opt-in Helm `workspaceExpiry` CronJob and Cloudflare `WORKSPACE_EXPIRY_ENABLED`/`WORKSPACE_EXPIRY_LIMIT` scheduled lanes
- opt-in TS/Python SDK and CLI client write commands over the API-only time-aware authoring, ref move, workspace transition/draft/expiry sweep, and GC job create/execute/replan/reclamation-approval/reclaim routes (CLI `--file <json> --api-token <token>`); MCP and the webapp remain read-only
- cross-backend persistent time-aware/reclamation validation pack (`service/api/tests/support/time-aware-backend-pack.ts`): exercises protected/candidate blobs, policy quorum approvals, immutable histories, guarded deletion, reopen persistence, and write-gate composition against in-memory, JSON-file, D1/SQLite, and live SPARQL backends (see `docs/backend-validation-pack.md`)
- cross-backend persistent TUF metadata/client-state validation pack (`service/api/tests/support/tuf-backend-pack.ts`): exercises consistent-snapshot bootstrap, all five top-level roles, immutable metadata versions/layout reads (including nested multi-segment target paths with hash-prefixed basenames), dual-threshold root rotation with role reissue, owner-scoped client-state custody revisions/tombstone, CAS snapshots, reopen persistence, and write-gate composition against in-memory, JSON-file, D1/SQLite, and live SPARQL backends (see `docs/backend-validation-pack.md`)
- cross-backend persistent governance/certification validation pack (`service/api/tests/support/governance-backend-pack.ts`): exercises trusted key, ontology lineage, OWL profile v2–v12 registration/persistence (local immutable import; object properties/simple restrictions; SKOS aliases; imported IRI resolution/equivalentProperty; bounded nested expressions; property characteristics/`owl:inverseOf`; propertyDisjointWith/propertyChainAxiom; object cardinality/`hasSelf`; bounded data properties/restrictions; bounded named individuals/assertions/hasValue/oneOf/hasKey/disjointUnionOf) and unsatisfiable-ontology fail-closed rejection, policy gates, skill validation/publish/sign/certify, publication verification/provenance, ontology-current declaration, automatic ontology-impact revalidation execution, governance log replay, and reopen persistence against in-memory, JSON-file, D1/SQLite, and live SPARQL backends (see `docs/backend-validation-pack.md`)
- cross-backend persistent transparency/witness validation pack (`service/api/tests/support/transparency-backend-pack.ts`): exercises trusted checkpoint/witness keys, quorum log/witness setup, signed-note cosignature + attestation checkpoint growth with consistency proofs, gossip/coverage, conflicting observation disagreement evidence, API-only witness and transparency-log revocation with immediate current-trust reverification, timeline events, and reopen persistence against in-memory, JSON-file, D1/SQLite, and live SPARQL backends (see `docs/backend-validation-pack.md`)
- cross-backend persistent trustability/advisory validation pack (`service/api/tests/support/trustability-backend-pack.ts`): exercises ontology lineage/current declarations/drift/impact, policy-package dry-run simulation with zero side effects, de-facto vocabulary candidates/analysis plus idempotent bounded runtime observation aggregation/privacy-bucketed analysis merge, signed threat-intel advisories, aggregate usage signals, consumer reliability feedback/privacy/posture, recertification queue enrichment, fail-soft attention inbox aggregation/filtering, deterministic policy-controlled automatic recertification job creation/drain renewal, governance-log state, and reopen persistence against in-memory, JSON-file, D1/SQLite, live SPARQL, and write-gate composition
- bounded read-only graph subgraph inspection (`GET /v1/graph/subgraph` with `root_urn` and optional depth 1..5 default 3) shared by API, MCP (`registry.get_graph_subgraph`), TS/Python SDK (`getGraphSubgraph`/`get_graph_subgraph`), and CLI (`registry-operator graph subgraph`); deterministic sorted nodes/edges, operator-only webhook configuration/delivery, usage-feedback, and TUF client-state custody entities excluded, missing or operator-only roots fail with `GRAPH_ROOT_NOT_FOUND`, and no writes are exposed

Human value:
- operators can inspect and manage registry metadata without only using curl or raw Fuseki

### 3. Read-only data access gateway base
The MCP/tool plane already has the base for a practical data-access story:
- `data.query`
- `data.list_tables`
- `data.describe_table`

Implemented connectors (six sources):
- MotherDuck, Snowflake, Athena (query engines)
- Pinot, Kafka, Kinesis (delivered in WS43 — query/list/describe plus
  bounded `data.peek` sampling on the stream sources)

Human value:
- the foundation exists for “ask questions over approved data sources through trusted tools”

### 4. Transparency and trust inspection
Today the project also provides a real first transparency/governance trust layer:
- trusted `PUBLIC_KEY`, `TRANSPARENCY_LOG`, and `TRANSPARENCY_WITNESS` records
- skill/agent version history inspection (chronological ascending version records with linked artifacts, upstream versions or linked skills, governance artifacts, and optional freshness; missing exact/active versions fail explicitly) exposed read-only via API (`GET /v1/skills/{skillKey}/versions`, `/versions/{version}`, `/active`, `GET /v1/agents/{agentKey}/versions`, `/active`), TS/Python SDK version read methods, MCP (`registry.list_skill_versions`, `registry.get_skill_version`, `registry.get_active_skill_version`, `registry.list_agent_versions`, `registry.get_active_agent_version`), and CLI (`registry-operator skill-versions list|get|active` / `agent-versions list|active`); configured MCP read gates apply and no writes are exposed
- trusted public-key record inspection (paginated key summaries and exact-reference detail with linked artifact references; missing keys fail with `PUBLIC_KEY_NOT_FOUND`) exposed read-only via API (`GET /v1/public-keys`, `GET /v1/public-keys/{keyRef}`), TS/Python SDK (`listPublicKeys`/`list_public_keys`, `getPublicKey`/`get_public_key`), MCP (`registry.list_public_keys`, `registry.get_public_key`), and CLI (`registry-operator trust-root keys|key`); no registration, rotation, revocation, or writes on these read surfaces
- read-only webapp trust-root posture page at `/trust-roots` over `GET /v1/public-keys/trust-root-posture` (key status/windows/rotation chain/evidence and expiring/expired/revoked/superseded attention list; optional `expiring_within_days` 1–365 validated locally with status 400 and no API call on invalid input; anonymous, GET-only, and no key-management controls; key references link to `/public-keys?key_ref=...`)
- read-only webapp trusted public-key records page at `/public-keys` over `GET /v1/public-keys` and `GET /v1/public-keys/{keyRef}` (bounded paginated summaries plus optional exact-reference detail with properties and linked artifact references; `key_ref` ≤500, `limit` 1–500 default 100, and `offset` ≥0 default 0 validated locally with status 400 and no API call on invalid input; missing selected keys preserve the fetched list; anonymous, GET-only, and no key-management controls)
- per-artifact WORM immutability reporting (`GET /v1/artifacts/{sha256}/retention`: `sha256`, `present`, `object_lock` mode/retention/legal-hold or null on non-WORM backends, and `immutability_enforced`) exposed read-only via MCP (`registry.get_artifact_retention` by `sha256` or `artifact_urn`), TS/Python SDK (`getArtifactRetention`/`get_artifact_retention`), CLI (`registry-operator artifact retention (--sha256 <hex>|--artifact-urn <urn>)`), and the anonymous read-only webapp page `/artifact-retention` (GET-only `sha256`/`artifact_urn` lookup with local validation, 400 and no API call on invalid input, blank-target guidance, and non-WORM backend notice); missing artifacts fail explicitly and no writes are exposed
- read-only artifact bytes inspection via the anonymous webapp page `/artifacts` over `GET /v1/artifacts/{sha256}` (GET-only `sha256`/`artifact_urn` lookup with local validation, 400 and no API call on invalid or dual-target input; blank guidance; response streamed with only the first 64 KiB retained and verified locally against required `Content-Digest` and the requested SHA-256 fail-closed before rendering metadata and an escaped text preview capped at 64 KiB, with truncation notice, binary no-preview notice, and empty state; `/artifact-retention` and skill/agent artifact tables link to it; each successful fetch records the API's best-effort aggregate `artifact_fetch` usage signal; no upload/delete or retention controls)
- publication attestation inspection (predicate type, signer/key/algorithm, verification flags recorded by the registry at attach time, subject digests, artifact reference/digest, and attached timestamp for exact skill/agent versions) exposed read-only via MCP `registry.get_attestations` and the anonymous read-only webapp page `/attestations` (GET-only exact version lookup with local entity/version validation, 400 and no API call on invalid or partial input; empty and missing-version states; skill version cards and agent active versions link to it); no attach, validation, or write controls
- checkpoint registration, checkpoint history, append-only consistency validation, and read-time historical `checkpoint_chain` analysis (body bindings, checkpoint signatures, adjacent root consistency, and linked CAS consistency-proof verification; read-only)
- witness attestations and quorum-aware verification (distinct-witness counting in checkpoint details and verification; per-log key independence enforced — one key material per party, same key across different logs allowed; counts re-resolve current witness/key trust, ignore unattached witness attestations, and count verified note cosignatures toward quorum; API-only witness revocation at `POST /v1/transparency-logs/{logId}/witnesses/{witnessId}/revoke` records global revocation metadata (`revoked_at`/`revoked_by`/`revoked_reason`), rejects reattachment with `TRANSPARENCY_WITNESS_REVOKED`, and takes effect immediately across logs on quorum, verification, cosignature matching, and gossip trust checks)
- trust-aware cross-log witness coverage reporting from currently-trusted cryptographic evidence (checkpoints witnessed per log, recency, cross-log totals; revoked/untrusted log and witness entries remain visible with `trust_status`/revocation metadata and `log_trust_status` but contribute zero counts) with opt-in advisory trust scoring derived only from trusted evidence — transparent components/weights/evidence, never read by gating; exposed read-only via MCP `registry.get_witness_coverage`, TS/Python SDK `getWitnessCoverage`/`get_witness_coverage`, CLI `registry-operator transparency coverage [--include-scoring]`, and the anonymous read-only webapp page `/transparency` (optional advisory scoring select, local validation and inline error fallback); transparency log and witness creation validate `valid_from`/`valid_to` windows (`TRANSPARENCY_WINDOW_INVALID`, 400)
- governance-log/companion-log anchoring comparison (`consistent`/`companion_empty`/`divergent`, read-only, fails explicitly when the companion is not configured); exposed read-only via MCP `registry.get_governance_transparency_comparison`, TS/Python SDK `getGovernanceTransparencyComparison`/`get_governance_transparency_comparison`, CLI `registry-operator transparency comparison`, and the anonymous read-only webapp page `/transparency` (inline unavailable/not-configured display)
- policy and ontology package inspection (sorted lists with normalized policy gates and ontology lineage/kind/format/canonical RDF digest; exact-version detail) exposed read-only via API, TS/Python SDK (`listPolicyPackages`/`list_policy_packages`, `getPolicyPackage`/`get_policy_package`, `listOntologyPackages`/`list_ontology_packages`, `getOntologyPackage`/`get_ontology_package`), MCP (`registry.list_policy_packages`, `registry.get_policy_package`, `registry.list_ontology_packages`, `registry.get_ontology_package`), CLI (`registry-operator policy-packages list|get --policy-version <v>` / `ontology-packages list|get --ontology-version <v>`), and the anonymous read-only webapp page `/packages` (GET-only; local `policy_version`/`ontology_version` validation with 400 and no API call on invalid input; gates, optional `reclamation_approval`/`recertification_renewal` metadata, shapes/ontology documents, digests, and lineage; missing selections preserve the fetched lists); missing packages fail explicitly, package writes stay API-only, and no gates, currency inference, or recertification are triggered
- dry-run policy simulation parity (`POST /v1/policy-packages/{policyVersion}/simulate`, 1–25 publication URNs, zero lifecycle side effects) exposed via MCP `registry.simulate_policy_package`, TS/Python SDK (`simulatePolicyPackage`/`simulate_policy_package`), and CLI `registry-operator policy-packages simulate --policy-version <v> --publication-urn <urn> ... --api-token <token>`; missing policies fail with `POLICY_PACKAGE_NOT_FOUND`, malformed/missing targets are reported per target, and package creation remains API-only
- de facto vocabulary inspection (terms sorted by term with optional exact status filter plus origin/runtime_observation_count; advisory corpus analysis totals, per-term occurrences plus additive runtime totals/sources/observed timestamps/privacy-bucketed distinct principals and bound-unbound ontology versions, per-ontology validation stats, and privacy-bucketed `runtime_observations`/`filters` summaries with optional exact `ontology_version`, `origin` all/draft_validation/runtime_observation, `since`/`until`, and `window_days` 1..365 filters) exposed read-only via typed API outputs, TS/Python SDK (`listDeFactoTerms`/`list_de_facto_terms`, `getDeFactoTermsAnalysis`/`get_de_facto_terms_analysis`), MCP (`registry.list_de_facto_terms`, `registry.get_de_facto_terms_analysis`), CLI (`registry-operator de-facto-terms list|analysis` with analysis filters), and the anonymous read-only webapp page `/de-facto-terms` (GET-only; local status/ontology_version/origin/since/until/window_days validation with 400 and no API call on invalid input; fail-soft term/analysis/runtime sections); bounded privacy-preserving runtime demand ingestion is API-only via authenticated/audited `POST /v1/de-facto-terms/observations` (`de-facto:write`, 1..50 allowlisted canonical observations, optional per-actor `request_id` idempotency, bounded aggregates/retention/term/principal/rate caps with explicit dropped counts, no raw prompts/secrets/tokens/emails/display names, no automatic ontology mutation or promotion); no read surface records candidates, reviews/promotes, mutates ontologies, or writes state
- usage signal and consumer reliability feedback inspection (`GET /v1/usage-signals` with exactly one publication/artifact target; `GET /v1/usage-feedback` for one exact publication version with optional 30/90-day window) exposed read-only via MCP (`registry.get_usage_signal`, `registry.get_usage_feedback`), TS/Python SDK (`getUsageSignal`/`get_usage_signal`, `getUsageFeedback`/`get_usage_feedback`), CLI (`registry-operator usage-signals get` / `usage-feedback get`), and the anonymous read-only webapp page `/usage` (GET-only; local target/window validation with 400 and no API call on invalid input; unrecorded usage state and fail-soft signal/feedback sections); counts/timestamps only (no identities), privacy-suppressed feedback buckets, advisory posture never read by gates, explicit missing-version failure, and no writes
- publication gate-hint inspection (non-throwing bound-policy publish/certify gate applicability/satisfaction mirror with reasons and `would_publish`/`would_certify`; missing versions fail explicitly) exposed read-only via API, TS/Python SDK (`getSkillGateHints`/`get_skill_gate_hints`, `getAgentGateHints`/`get_agent_gate_hints`), MCP (`registry.get_skill_gate_hints`, `registry.get_agent_gate_hints`), and CLI (`registry-operator gate-hints get (--skill <key>|--agent <key>) --version <n>`); no publishing, certifying, gate execution, or writes
- pending human-review queue inspection (sorted validated/published versions whose review status is not approved, with lifecycle/review status and optional policy version) exposed read-only via typed API output, TS/Python SDK (`listPendingReviews`/`list_pending_reviews`), MCP (`registry.list_pending_reviews`), and CLI (`registry-operator reviews pending`); no review decisions, lifecycle changes, gate evaluation, or writes
- governance event feed inspection (`GET /v1/events`, newest-first with exact filters and inclusive `since`/`until` bounds, or ascending with `after_position` — `since`/`until` apply to newest-first reads only — and `limit` 1..200) exposed read-only via API, TS/Python SDK (`listEvents`/`list_events`), MCP (`registry.list_events`), CLI (`registry-operator events list [...]`), and the anonymous read-only webapp page `/events` (local filter length/cursor/limit validation with 400 and no API call on invalid input; no write controls); the `/v1/events/stream` SSE feed remains API-only and no writes are exposed
- internal governance Merkle log inspection (state, per-leaf RFC 6962 inclusion proof, replay root check) exposed read-only via typed OpenAPI/SDK reads, MCP (`registry.get_governance_log`, `registry.get_governance_log_proof`, `registry.get_governance_log_replay`), CLI (`registry-operator governance-log state|proof --leaf-index <n>|replay`), and the anonymous read-only webapp page `/governance-log` (local leaf-index validation with 400 and no API call on invalid input; no append/write controls); missing leaves fail explicitly and no writes are exposed
- threat-intel advisory record inspection (list with pagination, exact-id detail with signature verification state and matched publications/outcomes) exposed read-only via API, TS/Python SDK, MCP (`registry.list_advisories`, `registry.get_advisory`), CLI (`registry-operator advisories list [--limit <n>] [--offset >=0]` / `advisories get --advisory-id <id>`), and the anonymous read-only webapp page `/advisories` (GET-only; local `advisory_id`/`limit`/`offset` validation with 400 and no API call on invalid input; no ingest/enforce/revoke or write controls); missing advisories fail explicitly and no ingest/enforce writes are exposed
- transparency log inspection (list, per-log details, verification verdict, chronological timeline) exposed read-only via API, TS/Python SDK, MCP (`registry.list_transparency_logs`, `registry.get_transparency_log`, `registry.get_transparency_log_verification`, `registry.get_transparency_log_timeline`), CLI (`registry-operator transparency logs|log|log-verification|log-timeline`), and the anonymous read-only webapp page `/transparency` (GET-only; local `log_id`/`limit`/`offset`/`include_scoring` validation with 400 and no API call on invalid input; also renders witness coverage and governance-log comparison; no write controls); missing logs fail explicitly and none of these inspection surfaces writes transparency state; API-only transparency-log revocation (`POST /v1/transparency-logs/{logId}/revoke`) records idempotent revocation metadata on log summaries/properties, drives fail-closed `log_revoked`/`log_untrusted` verification verdicts, and rejects trust-state writes on revoked/untrusted logs
- observed checkpoints, disagreement evidence, and split-view-style detection surfaces
- read-only per-source observation provenance and split-view forensics in transparency-log verification (`observation_provenance` and `split_view`: per-source counts/tree sizes/latest root/source channels/observers/relay hops/conflicting tree sizes/equivocation/regression flags, plus split-view status, conflicting/equivocating/regressing sources, witness equivocation IDs, and disagreement kinds derived deterministically on read from registered checkpoints and observations; no writes)
- witness gossip events and timeline-style provenance views (fail-closed: attached witnesses only, source checkpoint evidence required, verified relay chains with consistent hop depths surfaced as `relayed_from_event_urn`)
- bounded witness-gossip monitor peer-directory discovery (`TESSERA_GOSSIP_PEER_DIRECTORY_URL`, optional bearer token; validated/deduped/merged with static peers under a 64-peer cap; Directory CronJob fails closed on fetch/validation errors), signed `signet-peer-directory-v1` directory verification (detached Ed25519/ECDSA P-256 keys, sequence/expiry/HTTPS/private-literal URL/redirect/bounds checks, local `token_ref` resolution), and API-only signed gossip peer announcements (`POST /v1/transparency-logs/{logId}/gossip-peer-announcements` with `transparency-logs:write`, audited; monotonic per-log sequence; CAS + `GOSSIP_PEER_ANNOUNCEMENT` graph persistence; read-only global/per-log active listing, TS/Python SDK methods, and opt-in sidecar `TESSERA_GOSSIP_REGISTRY_PEER_ANNOUNCEMENTS` discovery)
- signed-note checkpoint ingestion that preserves raw note bytes while normalizing the checkpoint, with fail-closed transparency-dev spec key-identity binding (Ed25519 name-bound key hash) alongside the legacy SPKI-hint format; the native sidecar emits spec notes in note mode (fixture-verified against golang's note library)
- fuller multi-signature parsing plus stronger observation/gossip provenance; waxing-style witness cosignatures on signed notes are verified against attached witnesses with fail-closed handling and distinct-witness quorum counting, and the native sidecar serves the C2SP tlog-tiles read API (checkpoint, hash tiles, entry bundles, fixture-verified against transparency-dev's layout packages)

Human value:
- operators can inspect why a checkpoint is trusted, not only whether it is trusted
- humans and agents can follow the trust story across time instead of only reading the current verdict
- the project now has the start of a real network-aware transparency model, not only lifecycle metadata

## Killer app candidates

These are the strongest near-term value paths.

### Killer app A. MCP access to trusted data skills

Story:
- a human opens Cursor or Claude Code
- discovers a certified data skill
- that skill tells the harness which approved tools and data sources to use
- the harness can then read data safely from approved sources

Examples:
- “show me daily revenue from MotherDuck”
- “list Snowflake tables for this domain”
- “describe the Athena table behind this dashboard”

What makes it valuable:
- fast time-to-first-answer
- less tribal knowledge
- safer access path than ad hoc credentials and one-off scripts

### Killer app B. Trusted process skills for content and data pipelines

Story:
- a human discovers a skill for an operational process
- the skill encodes how to run a process safely and repeatedly
- the skill links to the actual artifact/runbook/implementation

Examples:
- semantic sync / ontology maintenance flows
- content pipeline procedures
- data publishing or promotion checklists
- operational recovery playbooks

What makes it valuable:
- turns fragile runbooks into discoverable, linked, trustable assets

### Killer app C. Intent-driven workflow creation

Story:
- a human states an intent like:
  - “create a new stream processor with SDK v3”
  - “bootstrap a new pipeline”
  - “wire a content flow”
- the system discovers and orchestrates the needed certified skills
- future automation executes the steps with strong traceability

What makes it valuable:
- moves the registry from catalog to execution-enablement layer

### Killer app D. Cross-source access layer beyond the first three connectors (delivered)

Delivered expansion (WS43):
- Pinot
- Kafka
- Kinesis

What makes it valuable:
- the same discovery/trust surface fronts more than only warehouse-style systems
- unifies structured data access and streaming/process access under one internal mental model

## Skill happy path

A good skill experience should be:

1. Discoverable
2. Loadable
3. Understandable
4. Trustable
5. Usable
6. Certifiable
7. Recertifiable

For humans and agents, that means a strong happy path looks like:

1. Discover a skill by intent or domain.
2. Inspect metadata:
   - owner
   - description
   - source path
   - provenance
   - lifecycle status
3. Load the linked artifact body.
4. Understand the expected usage pattern.
5. Use the skill with the relevant MCP tools or operational workflow.
6. See whether it is certified and who certified it.
7. Feed back reliability signals for later recertification. Delivered via
   authenticated, append-only `POST /v1/usage-feedback` reports and bounded
   advisory summaries (`monitor` / `review_recommended` posture).

## Trust and certification

This project should treat trust as a first-class concern.

Skill metadata should eventually make it easy to answer:
- who owns this skill?
- what does it operate on?
- when was it last verified?
- what environment was it validated in?
- which connectors, systems, or datasets does it depend on?
- who certified it?
- is it currently recommended, deprecated, or stale?

### Existing lifecycle base
The registry now has a full certification state machine for skills and agents:
- draft, validated, rejected, published, certified, deprecated, revoked, archived
- deterministic draft rejection with recorded validation failures
- supersession guards (revoked snapshots are never superseded)
- full agent-version lifecycle parity with skills

### Delivered trust layer
Certification is now operationally meaningful, not a boolean flag:
- certification bound to concrete policy and ontology versions
- optional certification expiry
- certification evidence artifacts linked via `sg:certificationEvidence`
- validation and review evidence linked via `sg:validatedBy` and `sg:reviewedBy`
- W3C SHACL policy validation: legacy JSON shape documents and authored SHACL Turtle policies execute as W3C SHACL Core (`rdf-validate-shacl`) with RE2-governed patterns, and authored policies may use SPARQL constraints and SPARQL-based targets (SPARQL-capable hybrid engine with the plugin always loaded; registration refuses unexecuted features); SHACL-AF rules, SPARQL functions, custom SPARQL-based constraint components, and the bounded `sh:expression`/`sh:nodeByExpression` node-expression subset (including `sh:filterShape`/`sh:nodes`, bounded `sh:path` property-path expressions: sequence, inverse, alternative, zero-or-more/one-or-more/zero-or-one, and bounded SHACL 1.2 `shnex:` `exists`/`if`/`distinct`/`remove`/`count`/`pathValues`/`var`/`concat`/`filterShape`/`instancesOf`/`min`/`max`/`sum`/`EmptyExpression`/`orderBy`/`limit`/`offset`/`flatMap`/`findFirst`/`matchAll`/`nodesMatching`/`conformsToShape` operators with constant list expressions, custom named/list parameter functions, and the deterministic safe built-in `sparql:` list-parameter subset; explicitly refused `sparql:regex`/`replace`, nondeterministic and RDF 1.2 term/direction functions) execute on the optional pyshacl runtime sidecar (`service/shacl-runtime`, prepared shapes only, fail-closed without it; `sh:js` permanently refused with structured `SHACL_JS_UNSUPPORTED`; see `docs/shacl-node-expression-compatibility.md`); validation reports record the validator, engine version per layer, and per-layer shapes fingerprints
- canonical provenance export + signatures: PROV-O export with an RDFC-1.0 canonical digest and content-addressed artifact (plus `?format=jsonld`), detached signatures with `valid`/`stale`/`invalid` verdicts re-computed on every read, and local verification via the operator CLI and the SDK
- validation reports as standardized RDF: `sh:ValidationReport` JSON-LD with its own canonical digest and artifact; report artifacts are signable by trusted keys over that canonical RDF and re-verified (`valid`/`invalid` — reports are immutable), with provenance exports, provenance signatures, report RDF, and report signatures all covered by Tessera append intents + reconciliation
- first-class RDF/OWL vocabularies: ontology packages can be authored as OWL Turtle (versioned, totally-projected profiles with stable registration-time refusal codes; v1 historical subset, opt-in `signet-owl-profile-v2` named equivalences, `owl:AllDisjointClasses`, and flat union/intersection/complement class expressions with bounded normalized closure, unsatisfiable-class fail-closed registration, and normalized reasoning evidence, `signet-owl-profile-v3` exact local immutable package imports with version/package-sha256 binding, cycle/depth/closure limits, additive merge with label-conflict fail-closed, effective canonical import-ref projection, and writer/promotion preservation, and `signet-owl-profile-v4` bounded named `owl:ObjectProperty` axioms (`rdfs:subPropertyOf`/`rdfs:domain`/`rdfs:range`/label) plus anonymous `owl:Restriction` `owl:someValuesFrom`/`owl:allValuesFrom` class expressions with subproperty/domain/reverse-equivalence inference, fail-closed existential unsatisfiability, property/restriction canonical projection, drift property categories, and writer/promotion preservation, `signet-owl-profile-v5` bounded SKOS mapping with `skos:Concept`/`prefLabel`/`altLabel` aliases/broader-narrower hierarchy, drift alias categories, and writer/projection preservation, `signet-owl-profile-v6` cross-package imported IRI resolution across the exact local immutable import closure with conflict-free IRI maps and `owl:equivalentProperty` property equivalence groups, `signet-owl-profile-v7` bounded nested class expressions (depth 4, 4096 nodes) compiled to internal synthetic nodes with filtered public model output, recursive projection/writer/drift, and pairwise/joint claim compatibility checks, `signet-owl-profile-v8` bounded property characteristics and `owl:inverseOf` (inverse role groups, functional witness sharing, transitive existential chains, inverse/symmetric universal propagation, reflexive and empty-role semantics, projection/writer/drift), and `signet-owl-profile-v9` bounded `owl:propertyDisjointWith` and `owl:propertyChainAxiom` (symmetric/inverse/asymmetric disjointness, empty-role closure, length-1 subproperty chains, bounded length 2–8 existential chain propagation with inverse mirrors), `signet-owl-profile-v10` bounded object cardinality restrictions and `owl:hasSelf` (qualified/unqualified min/max/exact, disjoint witness counting, range/universal/functional interactions), and `signet-owl-profile-v11` bounded datatype properties and data restrictions (`owl:DatatypeProperty` with four bounded XSD datatypes, `owl:FunctionalProperty`, typed `owl:hasValue`, data `someValuesFrom`/`allValuesFrom`, unqualified/qualified data cardinality with `owl:onDataRange`, canonical value-space literals, distinct-value/qualified lower bounds, and reverse data equivalence matching), and `signet-owl-profile-v12` bounded named individuals and individual axioms (`owl:NamedIndividual`, class types, object/data assertions, `owl:sameAs`/`owl:differentFrom`/`owl:AllDifferent`, object `owl:hasValue`, `owl:oneOf`, `owl:hasKey`, `owl:disjointUnionOf`, bounded individual reasoning with `OWL_INDIVIDUAL_INCONSISTENT`, imported individual IRIs, projection/writer/drift) alongside legacy JSON; every package carries an RDFC-1.0 format-independent canonical semantic digest + artifact recorded on details and the validation report; claim validation rejects disjoint combinations transitively through the normalized subclass closure (with the disjoint ancestor pair as evidence where applicable); bound skill-area ontologies are exposed to SHACL execution (claim concept IRIs + subclass taxonomy for `sh:class` hierarchy semantics), and de-facto promotion defaults to the source's format (authored-OWL sources keep class/property/individual IRIs and profile v2–v12 axioms via a deterministic writer) with a one-way cross-format legacy JSON → authored OWL conversion (`target_ontology_format`; the reverse direction is refused); full profile matrix in `docs/owl-profiles.md`

Implemented scope/environment metadata (delivered): `certification_scope`,
`certification_environment`, `certification_trust_tier` (operator-declared
label), and normalized `certification_systems` (supported
connectors/systems) — recorded on certification evidence + version
properties at certify/recertify and surfaced on every read surface; see
`docs/governance-model.md` (certification policy dimensions).

## Writer-isolated catalog v1 (delivered)

Opt-in writer namespaces now cover every skill/agent mutation (including
lifecycle, signatures, reviews, tags, and compile), while anonymous public
reads remain unchanged. Legacy records/API keys resolve to `global`, namespace
metadata stays on logical roots outside signed payloads, and list/search expose
an optional public `namespace_id` filter applied before limits. Private-read
tenancy, tenant CAS authorization, and per-user webapp identity remain explicit
non-goals; see `docs/namespaces.md`.

## TUF-style trust metadata (delivered)

The opt-in `signet-root-targets-v1` profile now supports threshold-signed root
and targets documents plus optional paired snapshot/timestamp roles and an
optional root-authorized `mirrors` role with root-bound signed mirrors metadata
(bounded mirror entries, `mirrors_valid` posture, root rotation invalidation),
optional consistent-snapshot repository filenames (version-prefixed metadata
including timestamp copies and `mirrors.json`, and hash-prefixed target
basenames in canonical parent directories; downgrade refused), canonical
multi-segment target paths (`tuf-path-v2`: 1..16 safe relative segments, total
at most 512 ASCII characters, shared vectors in
`security/tuf-path-vectors/vectors.json`), bounded delegated targets metadata
(delegation keys/thresholds, segment-aware `*`/`?` and whole-segment `**` path
globs or path-hash-prefix scopes, nested roles, pre-order resolution,
terminating semantics, and exact snapshot role-set bindings), out-of-band digest-pinned bootstrap, monotonic immutable versions,
dual-threshold root rotation, expiry/root-binding checks, full
root→targets→snapshot→timestamp chain enforcement for target reads/verification
when those roles are configured, automatic terminal revocation of target
publications that TUF pre-order resolution no longer selects after a targets or
delegated update (including scope/terminating/delegation/key-rotation changes;
with lifecycle revoke scope + namespace authority, durable pending intents,
`revoked_publications`, and idempotent replay), and signed allowlisting of
exact frozen publication envelopes. Read-only MCP inspection tools (`registry.get_tuf_status`,
`registry.get_tuf_metadata`, `registry.get_tuf_target_content`,
`registry.verify_tuf_target`), read-only TS/Python SDK methods, and
`registry-operator tuf status|metadata|target-content|verify-target` anonymous
CLI reads and the anonymous read-only webapp page `/tuf` (local validation,
fail-closed `Content-Digest` verification on raw reads) are delivered over the
same core (metadata role input accepts `root`, `targets`, `snapshot`,
`timestamp`, or `mirrors`, plus delegated role names), plus offline
`registry-operator verify tuf-root|tuf-snapshot|tuf-timestamp|tuf-targets|tuf-mirrors|tuf-client-state`
metadata/client-state verification (`--delegated-role name=file`, optional
`--previous-delegated-role name=file`, optional `--previous-mirrors file`,
optional `--select-kind metadata|target --select-path <path>`) and
TypeScript/Python SDK verifier helpers
(`verifyTufRootMetadata`/`verifyTufSnapshotMetadata`/
`verifyTufTimestampMetadata`/`verifyTufTargetsMetadata`/`verifyTufMirrorsMetadata`/`verifyTufClientState`,
`verify_tuf_root_metadata`/`verify_tuf_snapshot_metadata`/
`verify_tuf_timestamp_metadata`/`verify_tuf_targets_metadata`/
`verify_tuf_mirrors_metadata`/`verify_tuf_client_state`, plus
`selectTufMirrorCandidates`/`select_tuf_mirror_candidates`) for root pins,
self/old-root thresholds, standalone root-bound snapshot/timestamp
verification (optional binding checks against supplied targets/delegated/snapshot
documents and previous-version progression), consistent-snapshot
parsing/downgrade checks, expiry,
root binding, version progression, full snapshot/timestamp chain verification,
delegated targets verification with optional previous-delegated version
progression, mirrors metadata verification with optional previous-mirrors
progression/replay, and ordered offline mirror candidate/URL selection when
configured, plus bounded single-resource mirror fetch
(`fetchTufMirrorResource`/`fetch_tuf_mirror_resource` and `registry-operator tuf
fetch`) with redirect refusal, size/timeout caps, and optional expected
length/SHA-256 verification, and bounded verified metadata bundle sync
(`fetchTufVerifiedMetadata`/`fetch_tuf_verified_metadata`, `registry-operator
tuf sync-metadata`) fetching/verifying timestamp/snapshot/targets/delegated
metadata under a shared fetch timeout budget with optional previous-metadata
progression inputs, bounded verified root update
(`fetchTufVerifiedRootUpdate`/`fetch_tuf_verified_root_update`,
`registry-operator tuf update-root`) advancing the pinned root through a
bounded next-version chain with dual-threshold/version/expiry/downgrade checks,
bounded verified target fetch (`fetchTufVerifiedTarget`/
`fetch_tuf_verified_target`, `registry-operator tuf fetch-target`) resolving
top-level/delegated targets and downloading verified target content with
signed length/SHA-256 checks, bounded client refresh across root rotation
(`refreshTufClient`/`refresh_tuf_client`, `registry-operator tuf refresh`;
root update → per-root reissued/auto-fetched mirrors verification across
multi-root chains → metadata sync → new state under one shared fetch-attempt
timeout, atomic CLI root/mirrors-output/metadata/state writes), bounded
client update orchestration (`updateTufClient`/`update_tuf_client`,
`registry-operator tuf update`; refresh + verified target batch reusing
refreshed metadata + install-state merge under one shared timeout, atomic CLI
outputs and byte-stripped summary), bounded multi-target verified fetch and atomic
directory installation (`fetchTufVerifiedTargets`/`fetch_tuf_verified_targets`,
`registry-operator tuf fetch-targets`; 1..32 unique canonical multi-segment
target paths with case-insensitive exact/prefix collision rejection, one
metadata sync, shared fetch-attempt timeout budget with per-target mirror
selection crypto overhead outside fetch calls not metered, atomic logical-path
files plus optional state, nested paths creating journaled parent directories
below `--output-dir` after rejecting symlink/non-directory parents), bounded
target install inventory (SDK
`createTufInstallState`/`parseTufInstallState`/`serializeTufInstallState` and
Python equivalents, plus optional `--install-state <file>` on
`tuf fetch-targets`; deterministic sorted bounded target map with per-entry
root/target verification context, structural validation only, merge preserving
unrequested entries, atomic co-commit with targets/state), bounded read-only
installed-target verification (`verifyTufInstallState`/
`verify_tuf_install_state`, `registry-operator tuf verify-installed-targets`;
regular-file/contained-nested-path and `--max-bytes` checks, length/SHA-256
verification, no writes/deletion/pruning), bounded explicit-target
installed-target pruning (`pruneTufInstallState`/`prune_tuf_install_state` pure
in-memory state-entry removal; `registry-operator tuf
prune-installed-targets [--dry-run]` verifies selected recorded files, allows
missing state-only removal, aborts all changes on any existing file failure,
stages/re-verifies file backups and commits rewritten state through a durable
write-ahead prune transaction journal with rollback/roll-forward crash recovery
on the next invocation, then removes empty parent directories of pruned nested
targets; no unrecorded scanning or deletion or metadata re-auth), and bounded
read-only installed-directory reconciliation scanning (`registry-operator tuf
scan-installed-targets`; entry-capped bounded recursive walk into
recorded/container directories with depth limit 16, recorded targets verified
with the same bounded contained-path inspection, sorted unrecorded relative
`file`/`directory`/`symlink`/`other` entries reported without reading content
and unrecorded directories never descended, zero writes/deletions/network,
report-only), bounded explicit unrecorded regular-file pruning
(`registry-operator tuf prune-unrecorded-targets [--dry-run]`; exact selected
bounded-recursive-scan-classified unrecorded regular files including nested
targets, with real-directory parent revalidation, recorded/missing/
not-regular/unreadable selections abort all changes, state never modified,
content never read, backup identity verification with best-effort rollback, no
automatic/wildcard/recursive/symlink deletion),
bounded explicit unrecorded entry pruning (`registry-operator tuf
prune-unrecorded-entries [--allow-non-empty-directory] [--allow-special-file]
[--dry-run]`; exact named unrecorded regular files, symlinks, and empty
directories including non-target-grammar names, explicit opt-ins for recursive
removal of selected non-empty directory trees after identity verification with
nested symlinks unlinked not followed and for identity-verified special
FIFO/socket/device unlink, state never modified, file/symlink content never
read, directory checks inspect entries, backup identity verification with
best-effort rollback, no automatic/wildcard deletion or unflagged
recursive-directory/special-file removal), and bounded local
client state persistence (SDK `createTufClientState`/`parseTufClientState`/
`serializeTufClientState`/`tufClientStatePreviousInputs` and Python
equivalents, plus optional `--state <file>` on `tuf sync-metadata`/
`fetch-target`/`fetch-targets`; caller-managed local state, structural
validation only, atomic write only on success), offline client-state
re-authentication against a pinned root (SDK `verifyTufClientState`/
`verify_tuf_client_state`, CLI `verify tuf-client-state`), authenticated
owner-scoped client-state custody (`GET|PUT|DELETE /v1/tuf-client-state/{repositoryId}`
plus SDK `getTufClientState`/`putTufClientState`/`deleteTufClientState` and
Python equivalents, CLI `tuf client-state get|put|clear` and `--remote-state`
on sync/fetch/refresh/update; revisioned CAS-backed pointer storage, 1 MiB canonical /
2 MiB raw-body cap, clear tombstones, optimistic concurrency; not a
cryptographic authenticator, and snapshot bytes live in the shared
public-by-digest CAS so custody is not a secret store), and a bounded local
staged updater (SDK `checkTufStagedUpdate`/`createTufStagedUpdate`/
`verifyTufStagedUpdate`/`parseTufGenerationManifest`/
`validateTufStagedUpdateHighWater` and Python equivalents; CLI `tuf staged
check|stage|apply|status|discard|prune`; immutable content-addressed generations
under `.tuf-generations/`, exclusive local lock with stale recovery, prepared/
committed apply journal rollback/roll-forward, pending protection/discard,
explicit bounded old-generation pruning with lineage retention and read-only
dry-run, re-authenticated high-water checks, preserved-target self-contained
copies, and non-atomic remote custody publication after local commit) with a
checked-in
external `python-tuf 7.0.1` + `securesystemslib 1.6.0` interoperability fixture
corpus (`security/tuf-interop-vectors/`) plus a standard-profile fixture
exercised by the real `python-tuf 7.0.1` and `go-tuf/v2 v2.6.0` updaters
(Ed25519 four-role roots using `signet.mirrors_role` extended mirrors
authorization), a P-384/RSA-PSS standard-canonical PEM-key fixture, and a
TAP21 ML-DSA fixture exercised by `python-tuf 7.0.1` (P-256 intentionally
excluded), literal multi-segment repository target URLs, and
`status.external_updater` compatibility posture/blockers covering root rotation,
consistent
snapshot, delegated roles/globs, nested target paths, mirrors, expiry,
malformed/mismatch/rollback verdict tuples across core/API, SDK, staged updater,
and CLI tests. Opt-in online timestamp renewal is delivered through an
external `signet-tuf-signer-v1` signer seam (`POST
/v1/tuf/repositories/{id}/timestamp/renew`, SDK `renewTufTimestamp`/
`renew_tuf_timestamp`, CLI `tuf timestamp renew`), strict HTTPS/origin/token/
timeout/retry bounds, untrusted signer output re-verified against current root
role keys/threshold/PQC, monotonic version/expiry cap/fresh skip/identical
replay semantics, disabled-default Helm and Cloudflare schedulers, read-only
status `expiry_posture` warnings (webapp/MCP/SDK/CLI), and a loopback dev-only
`tuf signer serve` helper; private keys stay in external custody, never the
registry/graph/CAS (`docs/tuf-signer-custody.md`,
`docs/runbooks/tuf-timestamp-rotation.md`). TUF repository-metadata writes
remain API-only. Raw reads re-hash exact bytes locally and fail closed without
a matching `Content-Digest`. Existing `PUBLIC_KEY` and publication verification
semantics are unchanged. A complete external-updater-compatible install/update
protocol beyond this bounded staged updater, online signing of roles beyond
timestamp/built-in production key custody, automatic/unattended old-generation
deletion (explicit bounded `tuf staged prune --keep <n> [--dry-run]` is
implemented), automatic/unattended pruning or deletion, journaled crash recovery for
unrecorded-file/entry pruning, and full external-updater feature parity beyond
the standard-profile fixture conformance (external consumption of Signet
mirrors metadata, Ed448/Signet-native ML-DSA external key formats, and
arbitrary updater profiles; ECDSA P-256 is intentionally excluded) remain
follow-up work. See `docs/tuf-metadata.md`,
`docs/tuf-staged-updater-design.md`, and `docs/tuf-signer-custody.md`.

## Opt-in automatic recertification jobs (delivered)

Revalidation jobs now accept `mode: "recertify"` (default `"revalidate"`):
pending/due certified skill and agent versions on the recertification queue can
be renewed automatically by a bounded job or the chart CronJob
(`revalidation.mode: recertify`) through the same validation-first flow,
human-review gate, publication trust gates, and audit/evidence trail as manual
recertification (or the Cloudflare scheduled runner with
`REVALIDATION_MODE=recertify`). Validation failures are recorded without
renewal; non-certified queue rows are excluded before the job limit (so they
cannot starve certified candidates and remain handled by revalidate mode);
successful renewal refreshes certification timestamps and clears a prior
certification expiry because the job supplies no new deadline. Candidate
selection respects namespace authority before the limit, API execution derives
the lifecycle actor from the authenticated principal rather than the request
author, and a durable `planned -> running` claim (revisioned CAS, with an
atomic legacy claim node) prevents concurrent execute calls from double
renewing. Job idempotency includes mode and creator, completed jobs record
`execution_mode` and execution evidence, and `/v1/revalidation-jobs` writes
require the `revalidation:write` scope. Revalidation jobs also accept
`scope: "ontology_impact"` with required `ontology_kind` (`skill_area` or
`registry_shape`) and optional `base_ontology_version`: execution selects only
lifecycle-certified exact `drift_detected` rows from the operator-current
ontology impact query, preserves impact ordering while enforcing namespace
authority/mode eligibility before the limit (namespace scoping also applies
before impact budget charging), pins each recertified row's existing bound
ontology so evidence fingerprints persist without rebinding ontology or
clearing drift, records
current declaration/ontology evidence and per-result drift metadata, and fails
closed (releasing the planned claim) when impact is unevaluated, too large, or
changes across pages. Accepted current-head ontology declarations automatically
create or confirm a deterministic planned non-destructive ontology-impact job
for their kind (`origin: "ontology_current_declaration"`, `source_declaration_*`
properties, response `auto_revalidation_job`; idempotent replay repairs a
missing job, while clears and non-current replays create none); `ontology-impact-`
job IDs are reserved for these automatic jobs and conflicts fail explicitly
without overwrite; execution is explicit or via the bounded
`POST /v1/revalidation-jobs/drain-planned-ontology-impact` drain (opt-in
`revalidation.executePlannedOntologyImpact` / Cloudflare
`REVALIDATION_EXECUTE_PLANNED_ONTOLOGY_IMPACT` scheduled runner flag, default
false), which executes only current-head planned automatic `revalidate` jobs,
skips stale/recertify/concurrent-conflict jobs, fails closed on invalid current
posture, and requires full configured namespace span under namespace
enforcement; explicit `mode: "recertify"` jobs remain opt-in API writes.
Policy-controlled scheduled automatic recertification renewal is delivered
separately and disabled by default: enabling `REVALIDATION_AUTO_RECERTIFY=true`
/ `revalidation.autoRecertify: true` snapshots verified policy packages whose
`recertification_renewal.auto_renew` is true into one deterministic UTC-day
`auto-recertify-<YYYY-MM-DD>` job (`origin`/`scope` `auto_recertify`, mode
`recertify`), renews only certified versions that pass policy
entity/expiry-window/minimum-age/review/ontology-drift/namespace eligibility
and per-policy/overall caps through all existing validation/review/trust gates,
preserves bound policy/ontology evidence, rejects unreadable/invalid policy
metadata fail-closed, skips stale/tampered/unreadable policy snapshots on
drain, and adds readiness warnings to attention. Scheduled `mode=recertify`
remains explicit and cannot be combined with the auto opt-in. Its bounded drain
endpoint is `POST /v1/revalidation-jobs/drain-planned-auto-recertify`
(Helm/Cloudflare scheduled runners create/drain when opted in).

## Exact ontology-version certification gate (delivered)

Immutable policy packages may now set `required_ontology_version` to pin
certify/recertify to the exact skill-area ontology package already used to
validate the publication. The gate is certify-only in hints, rejects a
different certification-time ontology rebind, and records package URN plus
package and semantic digests in certification evidence. Existing policies and
ontology rebinding behavior remain unchanged when the field is absent.
Automatic creation of a planned non-destructive ontology-impact job on an
accepted current-head ontology declaration and the opt-in bounded scheduled
drain of those current-head revalidate jobs are delivered above (explicit
recertify remains opt-in); immutable supersession lineage,
operator-approved currency declarations, and advisory drift analysis are
delivered separately below.

## OWL normalized profile v2 (delivered)

Authored OWL now supports twelve versioned, totally-projected class/property/
vocabulary/data/individual profiles (`docs/owl-profiles.md`): historical
`signet-owl-profile-v1`; `signet-owl-profile-v2` adding named
`owl:equivalentClass`, `owl:AllDisjointClasses` (lowered pairwise), and flat
`owl:unionOf`/`owl:intersectionOf`/`owl:complementOf` class expressions over
declared classes; `signet-owl-profile-v3` adding exact local immutable package
imports; `signet-owl-profile-v4` adding bounded named `owl:ObjectProperty`
axioms (`rdfs:subPropertyOf`/`rdfs:domain`/`rdfs:range`/label) and anonymous
`owl:Restriction` `owl:someValuesFrom`/`owl:allValuesFrom` class expressions;
`signet-owl-profile-v5` adding bounded SKOS mapping (`skos:Concept`,
`skos:prefLabel`, `skos:altLabel` search aliases, `skos:broader`/`narrower`);
`signet-owl-profile-v6` adding cross-package imported IRI resolution and
`owl:equivalentProperty` equivalence groups; `signet-owl-profile-v7`
adding bounded recursive nested class expressions (depth 4/4096 nodes) with
internal synthetic-node compilation and public-model filtering; and
`signet-owl-profile-v8` adding bounded property characteristics and
`owl:inverseOf` role semantics (including inverse domain/range swap,
functional witness sharing, transitive chains, inverse/symmetric universal
propagation, and reflexive/empty-role handling); `signet-owl-profile-v9`
adding bounded `owl:propertyDisjointWith`/`owl:propertyChainAxiom`
(equivalence/inverse/asymmetric role disjointness, empty-role closure,
length-1 subproperty chains, and bounded 2–8 role chain propagation with
inverse mirrors); and `signet-owl-profile-v10` adding bounded object
cardinality restrictions (qualified/unqualified min/max/exact, values
0–100) and `owl:hasSelf` with open-world witness/counting conflict checks; and
`signet-owl-profile-v11` adding bounded datatype properties (`owl:DatatypeProperty`,
`owl:FunctionalProperty`, four bounded XSD datatypes), typed `owl:hasValue`,
data `someValuesFrom`/`allValuesFrom`, and unqualified/qualified data
cardinality with `owl:onDataRange` plus canonical value-space literal checks
and reverse data equivalence matching; and `signet-owl-profile-v12` adding
bounded named individuals, class types, object/data assertions,
`owl:sameAs`/`owl:differentFrom`/`owl:AllDifferent`, object `owl:hasValue`,
`owl:oneOf`, `owl:hasKey`, and `owl:disjointUnionOf` with bounded individual
reasoning (`OWL_INDIVIDUAL_INCONSISTENT` fail-closed), imported individual
IRI resolution, and canonical projection/writer/drift support. Both authoring
formats share one bounded deterministic normalized model (equivalence groups,
complement parity, union constraints/elimination plus v7 common-superclass
inference, intersection subsumption, disjointness, aliases, equivalent
properties, inverse/characteristic role groups, disjointness/chains,
cardinality/`hasSelf` witness facts, bounded data property facts, bounded
individual/sameAs/assertion/key facts, and the property/data/individual
fragment), unsatisfiable classes fail registration closed, v12 individual
reasoning contradictions fail closed with `OWL_INDIVIDUAL_INCONSISTENT`, and
claim validation/search use the normalized closure with v7 pairwise/joint
compatibility checks against the internal model.
Unsupported constructs (annotation properties, datatypes outside the bounded
four-type data fragment, data-property object-only axioms, individual
labels/annotations, SKOS terms outside the bounded mapping, nested expressions
beyond v7 bounds, expression subjects, arbitrary blank nodes, network imports,
and incomplete role/individual interactions outside the bounded rules) are
refused with stable codes. Canonical RDFC-1.0 projection remains
format-independent (v2 expressions/lists use deterministic skolem IRIs),
the writer round-trips v2–v12 axioms and source IRIs, and de-facto promotion
preserves profile/axioms. Package details expose `reasoning_profile`,
`normalized_axiom_counts` (including v12 individual/assertion/class-key
counts), and empty `imports`; v2 validation reports carry
reasoning evidence; v2 drift adds equivalence/subclass-expression changes,
counts, and `reasoning_profile_changed` without altering legacy v1 drift
shapes. Read surfaces (API/MCP/SDK/CLI/webapp) stay read-only; package
creation remains API-only.

## Versioned transparency witness policy and witness-agent mode (delivered)

Transparency logs now support API-only versioned witness policies
(`POST|GET /v1/transparency-logs/{logId}/witness-policy`,
`transparency-logs:write`, audited, CAS artifacts + `TRANSPARENCY_WITNESS_POLICY`
records, optimistic `expected_version`, idempotent replay): bounded required
quorum, optional allowed witness ids, optional allowed witness key algorithms,
and optional max checkpoint age. Verification evaluates policies additively
after built-in trust/revocation/distinctness/quorum checks, exposes a
`witness_policy` block (eligible witnesses/count, checkpoint age, violations),
and fails closed with `verification_status: "witness_policy_unmet"` when unmet;
log details and the `/transparency` page expose the current policy, and
TS/Python SDK reads (`getTransparencyWitnessPolicy`/`get_transparency_witness_policy`)
plus MCP log/verification schemas carry the fields. Optional disabled-default
sidecar witness-agent mode (`witnessAgent` chart CronJob) uses operator-secret
env refs for witness identity/private key (never graph/CAS), requires its own
attached/trusted/key-resolved witness check, verifies registry verification
output, skips already-verified or policy-excluded witnesses, submits bounded
detached attestations and/or signed-note witness cosignatures through the
API-only checkpoint route and confirms evidence acceptance, with optional
per-run bounded configured witness-to-witness gossip events whose target
attachment/trust is enforced by the registry (deterministically idempotent per
delivery tuple with atomic insertion, including concurrent repeats). Same-body
checkpoint resubmissions preserve prior signed-note cosignature lines and valid
detached attestations (reusing evidence artifacts; exact identical replay is
idempotent).

## Immutable ontology supersession lineage (delivered)

New ontology packages may declare `supersedes_ontology_version`. The package
CAS envelope records the exact predecessor, a forward-only graph edge links the
successor and predecessor artifacts, and package details expose sorted immediate
successors. Atomic per-version allocation claims prevent concurrent creation
from selecting different artifacts for one version. Promotion through de-facto
term review now records its source package as predecessor. Existing packages,
publication digests, validation, certification, trust ranking, and namespaces
are unchanged. There is still no current/head pointer, transitive public
traversal, drift scoring, or automatic recertification.

## Operator-approved current ontology declarations (delivered)

Each ontology kind now supports an explicit current-declaration head. Operators
declare an exact package or clear the current selection with an authenticated,
audited `POST /v1/ontology-current`; `GET /v1/ontology-current` exposes the
verified head and immutable CAS-backed history. Revision compare-and-swap plus
an expected previous digest makes concurrent transitions deterministic, and
corrupt evidence fails closed. Creation, supersession, and de-facto promotion do
not imply currency. Validation, certification gates, trust ranking, publication
digests, and namespaces still resolve only the exact version they are given.
The read-only MCP tool `registry.get_ontology_current` and the typed SDK
methods (`getOntologyCurrent` in TypeScript, `get_ontology_current` in Python)
expose the same fail-closed declarations and history.

## Advisory ontology drift analysis (delivered)

`GET /v1/ontology-drift/{baseOntologyVersion}` now produces deterministic,
read-only structural differences against an optional exact target or, by
default, the verified operator-current package. Reports include sorted concept,
label, parent, and disjoint-pair changes plus exact package/semantic digests.
Undeclared, cleared, and invalid current postures never fall back to “latest”.
The endpoint writes nothing, scores nothing, and changes no validation,
certification, trust, or publication behavior. The read-only MCP tool
`registry.get_ontology_drift` and the typed SDK methods (`getOntologyDrift` in
TypeScript, `get_ontology_drift` in Python) expose the same advisory
comparison. Accepted current-head declarations automatically create a
deterministic planned non-destructive ontology-impact revalidation job
(executed explicitly or by the opt-in bounded scheduled current-head drain;
opt-in recertification jobs remain explicit and opt-in scheduled
recertification jobs are delivered separately).

## Advisory ontology recertification impact (delivered)

`GET /v1/recertification/ontology-impact` turns the delivered drift/current
surfaces into a bounded operator inspection queue for lifecycle-certified skill
and agent versions, with opt-in `lifecycle=deprecated` or
`lifecycle=all` (the two certification-bearing lifecycles) because deprecated
versions retain exact certification evidence and remain recertifiable. It
accepts `ontology_kind=skill_area|registry_shape` (required), requires an
atomically recorded current-artifact pointer to exact
`sg:certificationEvidence` CAS bytes with package and canonical-RDF
fingerprints, compares each distinct bound ontology of the requested kind once
per request (evidence bound to the other kind is a soft `evidence_mismatch`),
and exposes sorted exact-evidence rows, complete counts, pagination, and one
de-duplicated drift report per bound ontology. The loader verifies selected
lifecycle afresh. Legacy, stale, hint-only, published, and otherwise unassessable
rows are counted rather than guessed from historical artifacts. Current
undeclared, cleared, invalid, target-race, and post-evaluation
declaration-advancement postures fail closed; hard candidate/package/report
budgets return 413 instead of partial totals or amplified responses. Scope can
be narrowed by lifecycle, entity type, or base ontology. Nothing is validated,
recertified, revoked, or written by the read. The operator CLI
(`registry-operator ontology current|drift|impact|report-impact`), the webapp
`/ontology-governance` page, the typed TS/Python SDK convenience methods
(`getOntologyCurrent`/`get_ontology_current`,
`getOntologyDrift`/`get_ontology_drift`,
`getOntologyImpact`/`get_ontology_impact`,
`getPublishedOntologyImpact`/`get_published_ontology_impact`, and
`getLatestPublishedOntologyImpact`/`get_latest_published_ontology_impact`), and
the read-only MCP tools (`registry.get_ontology_current`,
`registry.get_ontology_drift`, `registry.get_ontology_impact`,
`registry.get_published_ontology_impact`, and
`registry.get_latest_published_ontology_impact`) wrap the ontology governance
GETs (current, drift, impact, explicit published validation-report impact, and
corpus-wide latest strict-report selection) as read-only advisory surfaces; all
impact wrappers default to `skill_area` and accept `registry_shape` (CLI
`--ontology-kind`, SDK `ontology_kind`, MCP input, and webapp kind selectors). The operator attention inbox (`GET /v1/attention`)
now includes an `ontology` category surfacing invalid operator-current
declarations (critical), undeclared/cleared `skill_area` current posture
(warning), and certified impact rows for each declared `skill_area` and/or
`registry_shape` current (`evidence_mismatch` critical,
`drift_detected`/`ontology_unreadable` warning, kind-labeled truncation info
and fail-closed `ontology_impact_not_evaluated`/per-kind
`ontology_impact_unavailable` warnings; legal publications bound to the other
declared kind are omitted before pagination and totals rather than surfaced as
cross-kind mismatches even when aligned, and duplicate unreadable rows are
emitted once). For each declared `skill_area`
and/or `registry_shape` current, the inbox also evaluates every strict
`shacl-v1` validation report linked to a lifecycle-published version against
verified operator-current ontology of that kind (bounded per-kind scan: 500
published versions, 500 candidate report links, 100 distinct bound ontology
versions, 16 MiB verification bytes, 1 MiB deduplicated drift-report bytes;
cross-kind legal evidence hidden when both kinds are declared and unreadable
reports emitted once; legacy/advisory/invalid reports skipped; no inferred
latest report), surfacing kind-labeled `ontology_published_impact_*` rows with
canonical published-impact drill-down hrefs, truncation info, and fail-closed
not-evaluated/unavailable warnings that preserve other ontology items. The
read-only operator CLI
(`registry-operator attention` with
`--category`/`--severity`/`--expiring-within-days` filters, anonymous JSON
output) wraps the same inbox and writes nothing; the webapp `/attention`
page exposes a read-only GET filter form for the same `category`, `severity`,
and `expiring_within_days` filters (validated locally, forwarded to the API,
no writes). The authenticated MCP tool `registry.get_attention` exposes the
same read-only fail-soft inbox and filters through the shared registry-core
aggregation (no writes, gates, or automatic recertification/certification/
validation). Accepted current-head ontology declarations automatically create a
deterministic planned non-destructive ontology-impact revalidation job
(executed explicitly or by the opt-in bounded scheduled current-head drain),
while explicit opt-in scheduled recertification jobs are delivered separately
and policy-controlled scheduled automatic recertification renewal is separately
opt-in via `REVALIDATION_AUTO_RECERTIFY` + `recertification_renewal` policy
metadata (documented below). Corpus-wide latest strict-report selection is
delivered as the separate read-only
`GET /v1/recertification/published-ontology-impact/latest` route below.

## Advisory published validation-report impact (delivered)

`GET /v1/recertification/published-ontology-impact` is an operator-selected
drill-down for lifecycle-published and lifecycle-deprecated skill and agent
versions; the returned item preserves the selected version's
`lifecycle_status` (`published` or `deprecated`). The caller supplies
both the publication URN and the exact validation-report artifact URN; the server
proves the `sg:validatedBy` link, CAS digest, version/report identity, built-in
shape fingerprint, policy-envelope tuple, ontology package fingerprints, and
recomputed canonical report RDF without claiming that the report is the newest.
It requires `ontology_kind=skill_area|registry_shape` and returns one
exact-evidence item, a bounded drift reference/report, explicit
not-found/invalid/too-large errors, and fail-closed target/evidence rechecks.
Evidence bound to the other ontology kind is a soft `evidence_mismatch`; the
attention scan evaluates every strict published report for each declared
`skill_area` and/or `registry_shape` current (hiding cross-kind evidence when
both kinds are declared). An optional
`target_ontology_version` runs preflight drift against an exact candidate
package of the requested kind without requiring or changing operator-current;
outputs expose `target_source` and the resolved `target_ontology` even for an
aligned result. The drill-down itself performs no corpus scan, mutable report
pointer, or new allocation primitive, so the same contract works on JSON-file,
D1, and Fuseki; the separate attention scan above is bounded and explicit. The
operator CLI (`registry-operator ontology report-impact`), the webapp
`/ontology-governance` page, the typed SDK methods
(`getPublishedOntologyImpact` in TypeScript,
`get_published_ontology_impact` in Python), and the read-only MCP tool
`registry.get_published_ontology_impact` expose this read-only GET. The
operator attention inbox also evaluates every strict validation report linked
to a lifecycle-published version against verified operator-current ontology for
each declared `skill_area` and/or `registry_shape` current within per-kind
bounded scan budgets (no latest-report inference in attention; cross-kind legal
evidence hidden when both kinds are declared and unreadable reports emitted
once; legacy/advisory/invalid reports skipped;
truncation/not-evaluated/unavailable warnings preserve other ontology items).
Mutable report pointers remain deferred; the GET never runs validation,
certification, or lifecycle mutations.

## Advisory latest strict validation-report selection (delivered)

`GET /v1/recertification/published-ontology-impact/latest` provides the
corpus-wide deterministic latest strict report per lifecycle-published
skill/agent version for verified operator-current or an optional explicit target
of the requested `ontology_kind` (default `skill_area`; optional `entity_type`,
`limit` 1..200 default 50, `offset` 0..100000). Each linked `sg:validatedBy`
artifact is verified through the shared strict report/policy/graph/RDF helper;
non-strict, legacy, advisory, unreadable, or non-report artifacts are skipped
and counted. Selection sorts strict reports by verified `validated_at` and then
artifact URN (greatest wins) without consulting mutable report pointers or link
order. Rows expose exact selected-report evidence, `assessment`
(`aligned`/`drift_detected`/`evidence_mismatch`/`ontology_unreadable`),
`candidate_reports`, `skipped_reports`, and `drift_ref`; the response exposes
explicit `status` (`complete`/`truncated`/`concurrent_modification`/
`not_evaluated`), `truncation {reason,budget,observed}`, global counts, and a
deterministic unpaginated `selection_sha256`. Per-request budgets (500
published versions, 2,000 candidate report links, 100 distinct bound ontology
versions, 16 MiB verification bytes, 1 MiB deduplicated drift-report bytes,
10 seconds) and up-to-three optimistic scope/target consistency rechecks fail
closed with `evaluated: false`, `items: []`, and no partial latest claims;
these guards are best-effort snapshot protection rather than a linearizable
cross-writer boundary. Operator-current undeclared/cleared/invalid postures
return `not_evaluated` unless an explicit target is supplied; other-kind bound
ontology evidence is a soft `evidence_mismatch`; missing/unreadable bound
packages return `ontology_unreadable`. Exposed read-only via MCP
`registry.get_latest_published_ontology_impact`, TS/Python SDK
`getLatestPublishedOntologyImpact`/`get_latest_published_ontology_impact`, CLI
`registry-operator ontology report-impact --latest`, and the webapp
`/ontology-governance` latest-report panel (`latest_run=1`; local filter
validation, status/truncation rendering, no partial rows). No validation,
certification, recertification, lifecycle, trust, gate, or write action occurs.

## Recommended future worksessions

These are proposed worksessions for future implementation. They are not yet completed.

### Worksession 38. Human entrypoint and product-story hardening

**Delivered (across the Tier 1–3 documentation refreshes):** the root README
reworked into a feature inventory with an explicit implemented-now list,
quick-start surfaces, and doc links; the docs index (`docs/README.md`) with a
canonical-architecture shortcut and per-surface guides; the delivery log and
status in the build plan (§11); and the "what is next" story carried by this
roadmap's worksessions with per-session delivered/remaining notes.
**Worksession complete.**

Goal:
- finish reshaping the project docs around quick value and internal adoption

Outputs:
- stronger root README
- clearer “what works today” story
- clearer “what is next” story

### Worksession 39. Data-access golden path

**Delivered so far:** per-source golden paths (Snowflake / Athena /
MotherDuck) proven end to end through the real execution path (auth +
policy + audit, deterministic mock answers so the whole flow runs
credential-free); a read-only `GET /v1/data-sources` readiness surface
(mode + missing-config presence, never values); the operator guide
`docs/mcp-data-access.md` with demo prompts and troubleshooting; the
**MotherDuck real driver** (`@duckdb/node-api`): queries, catalog listing,
and describe run against MotherDuck with a bounded connect sequence and
statement timeouts; **real-mode catalog parity for Snowflake and
Athena** (`information_schema` with bound/escaped filters, per-database
scoping, real query path unchanged), covered by driver-seam suites; and
the **official MCP Inspector smoke** (`npm run smoke:inspector` +
CI step): handshake, strict `tools/list` (required tools + zero
error-severity schema-portability findings), a read-only query, and a
write-SQL refusal asserted by the Inspector's exit-code class.
**Worksession complete.**

Goal:
- create one great happy path for data access through MCP

Suggested slice:
- one MotherDuck happy path
- one Snowflake happy path
- one Athena happy path
- operator docs and demo prompts

### Worksession 40. Skill trust and certification metadata

**Delivered (across earlier slices, surfaced by the beta package):** trust
fields on every read surface (`trust_summary` with per-component evidence,
freshness and usage signals, trust-ranked listings); the certification
evidence model (certification bound to concrete policy/ontology versions,
`certification_evidence` artifacts, report signatures over canonical RDF,
DSSE attestations folded into verification); the recertification posture
(freshness signals → revalidation queue → in-UI revalidate/recertify →
expiry); and the consolidated **"safe to use" read surfaces** table in
`docs/beta-trustability.md`.
**Worksession complete.**

Goal:
- deepen certification beyond a thin lifecycle event

Suggested slice:
- trust fields
- certification evidence model
- recertification posture
- “safe to use” read surfaces

### Worksession 41. Process and content-pipeline skills

**Delivered:** the content-pipeline skill pack — four stage skills
(`skill:content-brief`, `skill:content-draft`, `skill:editorial-review`,
`skill:content-publish`) plus the `opencode:content-pipeline-agent` driver,
seeded through the demo pack (`content` profile, included in `default`) and
run through the full lifecycle like every other skill; the operational
happy-path walkthrough (`docs/process-skills.md`), verified live (draft →
validate → editorial approval → publish → certify → verify → pull); and the
**process/task lineage view** — `GET /v1/tasks` (filters + paging) and
`GET /v1/tasks/{taskUrn}` over the TASK/PROV-O records, exposed read-only via MCP `registry.list_tasks`/`registry.get_task`, TS/Python SDK task reads, and CLI `registry-operator tasks list|get --task-urn <urn>` (missing tasks fail explicitly; no writes), plus the webapp
**Activity** surface listing lifecycle tasks with a per-task detail view
(actors with roles, used evidence), with typed SDK methods.
**Worksession complete.**

Goal:
- make process skills first-class and demonstrably useful

Suggested slice:
- content-pipeline example skill pack
- process/task lineage view
- operational happy path docs

### Worksession 42. SDK v3 killer-app specification

**Delivered:** `docs/intent-driven-workflows.md` — the end-to-end story
(human intent → discovered, trust-triaged, composed skills → governed
authoring → verify-then-load execution), the exact interaction map
(MCP vs HTTP vs CLI per step), the required-skills table (what the demo
pack covers today and the two visible gaps: a
`skill:stream-processor-authoring` recipe and streaming-connector
onboarding), the trust/certification checkpoints (discovery, load, query,
authoring, review, release, consumption, recency), an explicit
implemented-now vs proposed-next table, success criteria, and non-goals.
Grounded in the shipped surfaces (roadmap killer app C).
**Follow-up delivered:** the `skill:stream-processor-authoring` recipe (demo
pack) that the required-skills table listed as a gap — it encodes the
consume → enrich → emit composition, the read-only data-context grounding
step, the governed-authoring path, and declares its connector requirements
(`kafka:orders-*`, `snowflake:REVENUE`); the seed-manifest CLI gained a
`connectors` key so packs can declare them.
**Worksession complete.**

Goal:
- specify the intent-driven workflow story for "create a new stream processor with SDK v3"

Suggested slice:
- end-to-end user story
- required skills
- required MCP/tool interactions
- trust/certification checkpoints

### Worksession 43. Connector expansion specification

**Delivered:** `docs/connector-expansion.md` — how Pinot, Kafka, and Kinesis
fit the model: Pinot as a query engine (the existing port fits 1:1); Kafka
and Kinesis as a new **stream-metadata** connector class (topics/streams as
"tables", `data.query` refused by the contract) so catalog reads stay safe
while the firehose stays out of the read plane; the **contract direction**
(per-source capability flags with explicit refusal codes, unchanged tool
names, env/readiness conventions); the **read-only vs operational boundary**
table (metadata reads allowed; produce/consume/offset/admin refused; bounded
sampling proposed, policy-gated, unscheduled); the **registry metadata
fields** (authz `topics`/`consumer_groups` patterns — stream names use `topics`, a
`connectors` frontmatter field compiled into `connector_requirements` for
discovery, readiness rows, ordinary ontology vocabulary); an implementation
slicing plan; and implemented-now vs proposed-next. Pairs with WS42's SDK v3
story. **Follow-up delivered:** the Pinot connector (mock + real query path
via the broker's `/query/sql`, controller metadata, readiness row, bearer
token support, golden-path + fetch-seam tests), the **capability-flag
contract** (the router refuses unsupported verbs before dispatch with
explicit codes), and the **Kafka stream-metadata connector** (topics,
partitions/config/Schema-Registry/lag detail, contract refusal for
`data.query`, admin seam + fake tests), plus the **Kinesis stream-metadata
connector** (streams with prefix/paging, summary + bounded shard detail,
best-effort CloudWatch `IteratorAge` consumer lag — three-period window,
clamped period, degrade-not-fail — contract refusal), and the **connector
declarations follow-up**: the `connectors` frontmatter/manifest key compiles
into `connector_requirements` (invalid entries dropped with warnings),
skill drafts accept and validate the field (malformed entries refused with
`CONNECTOR_REQUIREMENT_INVALID`), and `GET /v1/search` / `registry.search`
filter skills by their active version's declarations (bare `<source>`
matches the source; `<source>:<glob>` matches the requirement text; agents
unaffected). **Authz follow-ups delivered:** Kafka consumer-group authz is
enforced — `AUTHZ_RULES_JSON` `consumer_groups` patterns are threaded through
the policy decision and bound both the consumer-group lag reads and the
`data.describe_table` detail (explicit grant; absent exposes none; truncation
counts only visible groups) — and `data.list_tables` results are filtered to
the effective object allowlist (`topics` when set, otherwise `tables`) across
all connectors before limit/truncation. Object-pattern resolution is unified:
`data.query` now honors `topics` the same way as describe/list, so a rule
configuring `topics` cannot leave queries on the default `tables` wildcard;
query references that omit a restricted database/schema scope fail closed
instead of resolving against connector defaults.
**Worksession complete.**

Goal:
- define how Pinot, Kafka, and Kinesis fit the model

Suggested slice:
- connector contract direction
- read-only vs operational boundaries
- registry metadata fields needed for these systems

### Worksession 44. Graph UX deepening

**Delivered:** edge-type filters (per-predicate toggles built from the loaded
subgraph), a demo-only toggle (server-computed `signet-demo` provenance
marker; hides non-demo skills/agents/versions while structural nodes stay as
context), expand-neighbors (button or double-click fetches one hop through
the webapp's `/api/registry/graph` proxy and merges it into the live canvas
with a re-layout), and node-detail navigation (copy URN, "Re-root here",
canonical detail link); the node/edge chips report total vs visible counts
live. Covered by the unit render tests plus headless-browser smoke checks
(filters change visible counts; expand reports its merge), and verified
live against the demo.
**Worksession complete.**

Goal:
- make the graph explorer more useful for daily operator work

Suggested slice:
- edge-type filters
- demo-only toggle
- expand-neighbors interaction
- better node detail navigation

### Worksession 45. Beta trustability package

**Follow-up delivered:** recertification queue and revalidation job inspection
is exposed read-only through MCP (`registry.get_recertification_queue`,
`registry.list_revalidation_jobs`, `registry.get_revalidation_job`), TS/Python
SDKs, CLI (`registry-operator recertification queue`,
`revalidation jobs|job`), and the anonymous read-only webapp page
`/revalidation` (list + exact job detail with local `job_id` validation and
fail-soft sections; `/recertification` links to it), with missing jobs failing
explicitly and no writes or job execution.

**Delivered:** `docs/beta-trustability.md` + `scripts/beta-readiness.sh` —
the operator-facing package: the five beta guarantees and where they bind; an
**14-check readiness battery** (ok / WARN / FAIL with evidence; WARNs honest
but non-blocking, FAILs exit non-zero) covering health, the boundary
fingerprint, the MCP tool surface, trust roots, transparency posture, policy
package gate readability/coverage, recertification queue posture,
operator-current ontology declarations, ontology impact attention (certified
drift/unreadable/evidence-mismatch rows), certification share, review queue,
data-source readiness, advisories, and the optional lock doctor — runnable after every deploy and in
the environment pipeline, **verified live** against the demo in the historical
pre-expansion 11-check run (7 ok / 4 warn / 0 fail, demo warns expected); the certification workflow recipe (policy →
predict → validate → review → sign → certify → prove → hand off → recertify)
with each step's evidence; the safe-to-use read surfaces table; and the beta
exit checklist with honest boundaries.
**Follow-up delivered:** bootstrap manifests can register `ontology_packages`
and `policy_packages` (legacy JSON or authored Turtle formats, with package
lineage/gates) and bind `governance` policy/ontology versions and metadata into
seeded skills and agents; packages seed before skills/agents and bootstrap
reports include seeded package identities. Artifact retrieval hardening:
`GET|HEAD /v1/artifacts/{sha256}` now serves a strong `ETag` and immutable
`Cache-Control` with digest-verified `If-None-Match` 304 responses, and
`registry-operator pull` reuses locally re-hashed unchanged artifacts via
conditional GETs.
**Worksession complete.**

Goal:
- prepare a credible internal beta around trusted discovery/load and approved data/process skills

Suggested slice:
- stronger trust docs
- stronger operational readiness checks
- stronger certification workflows

## Practical recommendation

If the project wants quick internal adoption, the best short path is:

1. Make one or two killer apps work extremely well.
2. Make their skills obviously trustworthy.
3. Make discovery/load dead simple through MCP.
4. Keep the graph and metadata explainable to humans.

The strongest immediate bet is:
- trusted MCP data access over approved sources
- plus a smaller operational/process skill story
- while continuing the trust/transparency line far enough to validate a realistic sample graph against a persistent backend

That gives “quick time to great value” much faster than trying to make the registry solve every knowledge-management problem at once.
