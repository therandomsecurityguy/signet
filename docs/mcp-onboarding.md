# MCP Onboarding

How to connect any MCP-capable agent harness to the Signet registry via
`service/mcp` (the AI-facing read plane).

- **Endpoint:** `http://localhost:3000/mcp` (Streamable HTTP transport)
- **Auth:** `Authorization: Bearer <token>` (Stage 1 API key)
- **Health:** `GET http://localhost:3000/healthz`

> **Deployed:** `https://signet-mcp.example.com/mcp`
> behind Cloudflare Access. See `adoption.md` for the CF-Access service-token
> headers required for machine clients outside the edge access layer.

## 1. Create an API key

```bash
cd service/mcp
npm run create-api-key -- --owner-label "Jane Doe"
```

Use the returned token as the bearer token in your harness config.

## 2. Available tools

All tools are read-only. The canonical list is the source of truth
(`service/mcp/src/domain/tools/tool-registry.ts`).

### Registry (discovery / load / trust)
- `registry.search` — keyword or deterministic semantic search; semantic mode can expand bound skill claims through their skill-area ontology labels/subclass hierarchy and returns additive relation/path evidence. Skills can be narrowed by declared connector requirements (`connector`)
- `registry.list_agents` — list agents
- `registry.get_agent` — get an agent and its linked entities, including a
  `trust_summary` for the active version
- `registry.get_agent_gate_hints` — read-only non-throwing mirror of
  policy-driven publish/certify gates for one exact agent version: bound
  `policy_version` (or null), gate hints (`gate`, `operation`, `applicable`,
  `satisfied`, `reason`; non-applicable gates normalized to `satisfied: true`),
  `would_publish`, and `would_certify`; missing versions return
  `AGENT_VERSION_NOT_FOUND`; never publishes, certifies, executes gates, or
  writes
- `registry.list_agent_versions` — read-only chronological (version
  ascending) list of version records for one exact `agent_key` (agent_version
  node, linked skills, artifacts, harnesses, governance artifacts, optional
  freshness); honors configured read gates; unknown keys yield an empty list;
  no writes
- `registry.get_active_agent_version` — read-only active version record for
  one exact `agent_key`; missing active versions return
  `AGENT_ACTIVE_VERSION_NOT_FOUND`; honors configured read gates; no writes
- `registry.list_skills` — list skills
- `registry.get_skill` — get a skill and its linked artifacts, including a
  `trust_summary` for the active version
- `registry.get_skill_gate_hints` — read-only non-throwing mirror of
  policy-driven publish/certify gates for one exact skill version (same shape
  as agent hints); missing versions return `SKILL_VERSION_NOT_FOUND`; never
  publishes, certifies, executes gates, or writes
- `registry.list_skill_versions` — read-only chronological (version
  ascending) list of version records for one exact `skill_key`
  (skill_version node, linked implementation artifacts, upstream versions,
  governance artifacts, optional freshness); honors configured read gates;
  unknown keys yield an empty list; no writes
- `registry.get_skill_version` — read-only exact version record for
  `skill_key` and positive `version`; missing versions return
  `SKILL_VERSION_NOT_FOUND`; honors configured read gates; no writes
- `registry.get_active_skill_version` — read-only active version record for
  one exact `skill_key`; missing active versions return
  `SKILL_ACTIVE_VERSION_NOT_FOUND`; honors configured read gates; no writes
- `registry.get_artifact` — fetch an artifact (content-addressed file)
- `registry.get_artifact_retention` — read-only WORM immutability report for
  one content-addressed artifact by `sha256` or `artifact_urn`: `sha256`,
  `present`, `object_lock` (`{mode, retain_until, legal_hold}` or null on
  backends that cannot report Object Lock), and `immutability_enforced` (true
  for COMPLIANCE or active GOVERNANCE retention); missing artifacts return
  `REGISTRY_ARTIFACT_NOT_FOUND`; no writes
- `registry.get_provenance` — PROV-O provenance chain and audit replay
- `registry.get_graph_subgraph` — read-only bounded graph subgraph rooted at
  `root_urn` (optional `depth` 1..5, default 3): deterministic sorted nodes
  (`id`, `urn`, `entity_type`, `label`, `properties`) and outbound edges (`id`,
  `from_urn`, `to_urn`, `predicate`, `label`); operator-only webhook
  configuration/delivery, usage-feedback, runtime de facto observation
  aggregate/state, and TUF client-state custody entities and relation edges are
  excluded; missing or operator-only roots return
  `GRAPH_ROOT_NOT_FOUND`; no writes
- `registry.list_commits` — read-only time-aware commit summaries with optional
  ISO-like `valid_at` and `transaction_as_of` temporal filters; no writes
- `registry.get_commit` — read-only commit detail for `commit_id` (optional
  temporal filters): parent/child commits, manifests, blobs, refs, tags, and
  workspaces; missing commits return `COMMIT_NOT_FOUND`; no writes
- `registry.get_commit_diff` — read-only manifest-first commit diff for
  `commit_id` against optional `base_commit_id` (defaults to the single parent
  or an empty baseline for root commits; merge commits require an explicit
  base and otherwise return `VALIDATION_ERROR`): deterministic sorted
  added/removed/changed/unchanged manifests and blobs, with blob content
  changes paired by `original_path`; optional `valid_at`/`transaction_as_of`
  filters target/base visibility; missing commits return `COMMIT_NOT_FOUND`;
  no writes
- `registry.get_commit_ancestry` — read-only bounded breadth-first commit
  ancestry graph for `commit_id`: optional `max_depth` (1..25, default 10) and
  `max_nodes` (1..500, default 200), returning the focus `commit`, minimum-depth
  sorted `ancestors` (`{ commit, depth }`), sorted `parent_edges`
  (`{ commit_urn, parent_commit_urn }`), and `truncated` when matching parents
  fall outside the bounds; optional `valid_at`/`transaction_as_of` filters hide
  the focus commit (`COMMIT_NOT_FOUND`) and ancestors; invalid bounds return
  `VALIDATION_ERROR`; no writes
- `registry.get_commit_descendants` — read-only bounded breadth-first reverse
  descendants graph for `commit_id`: optional `max_depth` (1..25, default 10)
  and `max_nodes` (1..500, default 200), returning the focus `commit`,
  minimum-depth sorted `descendants` (`{ commit, depth }`), sorted `child_edges`
  (`{ parent_commit_urn, child_commit_urn }`), and `truncated` when matching
  children fall outside the bounds; optional `valid_at`/`transaction_as_of`
  filters hide the focus commit (`COMMIT_NOT_FOUND`) and descendants; invalid
  bounds return `VALIDATION_ERROR`; no writes
- `registry.get_commit_merge_base` — read-only bounded lowest-common-ancestor
  query for `commit_id` and `other_commit_id`: optional `max_depth` (1..25,
  default 10) and `max_nodes` (1..500, default 200), returning the two focus
  commits, `merge_bases` (`{ commit, depth_from_commit, depth_from_other }`),
  and `truncated` when either ancestor traversal hits the bounds; optional
  `valid_at`/`transaction_as_of` filters hide the focus commit
  (`COMMIT_NOT_FOUND`) and other commit (`COMMIT_NOT_FOUND` tool mapping);
  invalid parameters return `VALIDATION_ERROR`; no writes
- `registry.get_commit_range` — read-only bounded commit range
  (`base_commit_id..commit_id`) query: optional `max_depth` (1..25, default 10)
  and `max_nodes` (1..500, default 200), returning the two focus commits,
  deterministic breadth-first `commits` (`{ commit, depth }`) reachable from
  `commit_id` excluding `base_commit_id` and its reachable ancestors, and
  `truncated` when either traversal hits the bounds; optional
  `valid_at`/`transaction_as_of` filters hide the focus/base commits
  (`COMMIT_NOT_FOUND` tool mapping) and excluded ancestors are not traversed;
  invalid parameters return `VALIDATION_ERROR`; no writes
- `registry.get_pointer_timeline` — read-only bounded pointer activity
  timeline over immutable ref and workspace history records: newest-first
  `entries` (with pointer kind/name/version, operation, author, `recorded_at`,
  target/previous commits, lifecycle status transitions, and the underlying
  `history_entry`) plus `total`, `limit`, `offset`, and `has_more`; optional
  exact `pointer_kind` (`ref`/`workspace`), `pointer_name`, `author`, inclusive
  `recorded_at` `since`/`until`, `valid_at`/`transaction_as_of` visibility
  filters, `limit` (1..200, default 50), and `offset` (>=0, default 0);
  malformed history records and hidden pointer/target-commit entries are
  omitted; invalid queries return `VALIDATION_ERROR`; no writes
- `registry.list_refs` / `registry.get_ref` — read-only ref summaries (optional
  `commit_urn` and temporal filters over pointer metadata and target commit
  visibility) and ref detail for `ref_name` (optional temporal filters) with
  target commit and parents; missing refs return `REF_NOT_FOUND`; no writes
- `registry.list_ref_history` — read-only version-sorted append-only ref
  pointer history for `ref_name` (current ref summary and `pointer_version`
  plus version-ascending `history` snapshots; optional temporal filters over
  snapshot metadata and target commit visibility; missing refs return
  `REF_NOT_FOUND`); ref creation and moves are API-only writes (`POST
  /v1/time-aware/refs` and `/v1/time-aware/refs/{refName}/move`,
  `time-aware:write`); no writes
- `registry.list_tags` / `registry.get_tag` — read-only tag summaries (optional
  `commit_urn` and temporal filters over pointer metadata and target commit
  visibility) and tag detail for `tag_name` (optional temporal filters) with
  target commit and parents; missing tags return `TAG_NOT_FOUND`; no writes
- `registry.list_workspaces` / `registry.get_workspace` — read-only workspace
  summaries (optional `base_commit_urn` and temporal filters over pointer
  metadata and base commit visibility) and workspace detail for `workspace_id`
  (optional temporal filters) with base commit and parents; missing workspaces
  return `WORKSPACE_NOT_FOUND`; no writes
- `registry.list_workspace_history` — read-only version-sorted append-only
  workspace lifecycle history for `workspace_id` (current workspace summary and
  `pointer_version` plus version-ascending `history` snapshots; optional
  temporal filters over snapshot metadata and base commit visibility; missing
  workspaces return `WORKSPACE_NOT_FOUND`); workspace lifecycle transitions are
  API-only writes (`POST /v1/time-aware/workspaces/{workspaceId}/transition`,
  `time-aware:write`; `active`→`promoted`/`abandoned`/expiry-guarded `expired`,
  with `expires_at` validated ISO-like ≤100 and `expired` requiring elapsed
  expiry via `WORKSPACE_EXPIRY_CONFLICT`; workspace creation is also API-only
  `POST /v1/time-aware/workspaces`, and bounded expiry sweeps are an API-only
  `POST /v1/time-aware/workspaces/expire-due` write); no writes
- `registry.list_artifact_manifests` — read-only list of time-aware artifact
  manifest summaries; no writes
- `registry.get_artifact_manifest` — read-only artifact manifest detail for
  `manifest_id`: manifest summary, contained blobs, and commits including the
  manifest (sorted by URN); missing manifests return
  `ARTIFACT_MANIFEST_NOT_FOUND`; no writes
- `registry.get_artifact_manifest_diff` — read-only artifact manifest blob
  diff for `manifest_id` against optional `base_manifest_id` (defaults to an
  empty baseline): deterministic sorted added/removed/changed/unchanged blobs,
  with content changes paired by `original_path`; missing manifests return
  `ARTIFACT_MANIFEST_NOT_FOUND`; no writes
- `registry.list_retention_roots` — read-only list of time-aware retention-root
  summaries; no writes
- `registry.analyze_retention_root` — read-only retention-root reachability
  analysis for `root_id` (optional temporal filters): direct/reachable commits,
  reachable manifests/blobs, direct blobs, and pointing refs/tags/workspaces;
  missing roots return `RETENTION_ROOT_NOT_FOUND`; no writes
- `registry.preview_gc_plan` — read-only GC plan preview for `root_id`
  (optional temporal filters): protected/candidate commits, manifests, and
  blobs with reasons plus blockers; missing roots return
  `RETENTION_ROOT_NOT_FOUND`; preview only, no job execution or writes
- `registry.list_gc_jobs` — read-only list of durable GC job summaries
  (including plan-only execution state); no writes, job creation, or execution
- `registry.get_gc_job` — read-only GC job detail for `job_id`: job summary
  (status/plan-only execution evidence) plus linked retention-root summaries;
  missing jobs return `GC_JOB_NOT_FOUND`; no writes, job creation, or execution
- `registry.list_gc_job_executions` — read-only version-sorted immutable GC
  job execution history for `job_id` (current job summary and
  `execution_version` plus per-execution operation/author/counts/per-root
  summaries; missing jobs return `GC_JOB_NOT_FOUND`, corrupted job/execution
  state fails closed with `GC_JOB_EXECUTION_CONFLICT`); GC replanning is an
  API-only write (`POST /v1/time-aware/gc-jobs/{jobId}/replan`,
  `time-aware:write`); no writes, execution, or physical deletion
- `registry.get_gc_job_reclamation_preview` — read-only guarded GC blob
  reclamation preview for `job_id`: deterministic candidate blobs (excluding
  tombstoned reclaimed blobs), candidate/byte totals, plan blockers, CAS
  reference/WORM guard blockers across composed graphs, grace-period state,
  `reclaimable`, approval posture (`approval_required`, `approval_mode`
  `none`/`latest`/`quorum`, `approval_quorum`, qualifying sorted
  `approval_approvers`, `approval_policy_id`, `approval_policy_version`,
  `approval_policy_sha256`, `approval_require_signatures`,
  `approval_allowed_key_refs`, `approval_satisfied`, and latest `approval`
  decision summary including optional verified signature evidence or null),
  and SHA-256 `plan_digest`;
  missing jobs return `GC_JOB_NOT_FOUND`, corrupted reclamation state fails
  closed with `GC_JOB_RECLAMATION_CONFLICT`; no writes, approval recording,
  reclamation execution, or deletion
- `registry.list_gc_job_reclamations` — read-only version-sorted immutable GC
  job reclamation attempt history for `job_id` (current job summary,
  `reclamation_version`, and attempt records with plan digest, source
  execution version, author, candidate/result outcomes, counts/bytes, and
  status); missing jobs return `GC_JOB_NOT_FOUND`, corrupted history fails
  closed with `GC_JOB_RECLAMATION_CONFLICT`; physical reclamation is an
  API-only write (`POST /v1/time-aware/gc-jobs/{jobId}/reclaim`,
  `time-aware:write`); no writes, reclamation execution, or deletion
- `registry.list_gc_job_reclamation_approvals` — read-only version-sorted
  immutable GC job reclamation approval decision history for `job_id`
  (current job summary, `approval_version`, and decision records with
  execution version, plan digest, approver, `approved`/`rejected` decision,
  optional note, optional signature evidence `{key_ref, algorithm, signature,
  payload_sha256}` plus optional keyless `{identity, issuer, bundle_sha256}`,
  and recorded timestamp); missing jobs return
  `GC_JOB_NOT_FOUND`, corrupted approval state fails closed with
  `GC_JOB_RECLAMATION_CONFLICT`; approval recording is an API-only write
  (`POST /v1/time-aware/gc-jobs/{jobId}/reclamation-approvals`,
  `time-aware:write`); no writes, approval recording, reclamation execution,
  or deletion

Time-aware tools mirror the API `TIME_AWARE_*` graph/CAS configuration
(`TIME_AWARE_GRAPH_BACKEND`, `TIME_AWARE_GRAPH_STATE_FILE`,
`TIME_AWARE_SPARQL_*`, `TIME_AWARE_OBJECTS_DIR`); point MCP at the same
time-aware state as the API (shared state file/SPARQL) or reads will see an
empty store. Manifest-first authoring creation (`POST
/v1/time-aware/manifests`, `/commits`, `/retention-roots`, `/refs`, `/tags`,
`/workspaces`), draft-workspace (whose optional body fields include
`transaction_time`/`valid_from`/`valid_to`), workspace-lifecycle transition,
ref-move, GC-execution, and GC-replan routes remain API-only.

- `registry.verify_publication` — verify a published version before use (envelope
  digests, frozen-envelope artifact, detached signatures, transparency proofs)
- `registry.get_attestations` — list attached DSSE/in-toto attestations (build
  provenance, SBOMs, scan results) with their verification status
- `registry.list_advisories` — read-only list of recorded threat-intel
  advisories newest-ingest-first (advisory URN/digest/id, source, severity,
  summary, references, signature verification state, mode report/enforce,
  ingested_at, and matched publications/outcomes); optional positive `limit`
  and non-negative `offset`; no writes
- `registry.get_advisory` — read-only inspection of one recorded threat-intel
  advisory by exact `advisory_id`; missing advisories return
  `ADVISORY_NOT_FOUND`; no writes
- `registry.list_policy_packages` — read-only list of registered policy
  packages sorted by `policy_version` (artifact URN/digest, created_by/at,
  optional description, `shapes_format`, shapes document, normalized `gates`
  — `null` when the envelope is unreadable — and optional normalized
  `reclamation_approval` and `recertification_renewal` rule metadata — `null`
  when absent/unreadable; configuration only, never gate execution); no writes
- `registry.get_policy_package` — read-only inspection of one policy package
  by exact `policy_version` including normalized `gates` and optional
  `reclamation_approval`/`recertification_renewal` rule metadata; missing
  packages return `POLICY_PACKAGE_NOT_FOUND`; no writes or gate execution
- `registry.simulate_policy_package` — read-only dry-run of one exact
  `policy_version` against 1..25 `publication_urns`: per-target `found`,
  `conforms`, `failures`, SHACL `violations`, and resolved policy layer
  (`resolved`, `shapes_format`, `shapes_sha256`, `engine`); malformed/missing
  targets report `INVALID_PUBLICATION_URN`/`PUBLICATION_NOT_FOUND` per target;
  missing policies return `POLICY_PACKAGE_NOT_FOUND`; zero lifecycle side
  effects (no reports, artifacts, tasks, events, or node writes). MCP runs
  this dry-run over the shared core; authorization follows MCP
  auth/`AUTHZ_RULES` rather than the HTTP route's `policies:write` scope
  check, so include or exclude `registry.simulate_policy_package` in tool
  allowlists accordingly
- `registry.list_ontology_packages` — read-only list of registered ontology
  packages sorted by `ontology_version` (artifact URN/digest, supersession
  lineage, `ontology_kind`, `ontology_format`, canonical RDF
  digest/artifact URN, created_by/at, optional description, and ontology
  document); no writes, gates, currency inference, or recertification
- `registry.get_ontology_package` — read-only inspection of one ontology
  package by exact `ontology_version`; missing packages return
  `ONTOLOGY_PACKAGE_NOT_FOUND`; no writes, gates, currency inference, or
  recertification
- `registry.list_de_facto_terms` — read-only list of de facto vocabulary terms
  sorted by term: URN, term, status (candidate/promoted/rejected), first/last
  seen timestamps, seen_count, example publication URNs, optional
  origin/runtime_observation_count, and optional review/promotion metadata;
  optional exact `status` filter; no writes, candidate recording, or promotion
- `registry.get_de_facto_terms_analysis` — read-only advisory analysis over
  skill/agent version snapshots and bounded runtime de facto observation
  aggregates: validation totals, per-term occurrences plus additive runtime
  totals/sources/first-last/privacy-bucketed distinct principals with
  bound/unbound ontology versions and example version URNs, per-ontology
  validation statistics, and an additive `runtime_observations` summary plus
  `filters`; optional exact `ontology_version`, `origin`
  (all/draft_validation/runtime_observation), inclusive `since`/`until`, and
  `window_days` 1..365 filters; no writes, candidate recording, promotion,
  ontology mutation, raw runtime content, or actor identities (runtime
  ingestion itself is API-only and not exposed as an MCP write tool)
- `registry.get_usage_signal` — read-only aggregate deployment-local usage
  counts for exactly one target (`publication_urn` or `artifact_sha256`):
  kind, load/artifact-fetch/verify/verify-failure counts, last-* timestamps,
  and `updated_at`; returns `usage: null` when none recorded; counts and
  timestamps only (no identities), no writes
- `registry.get_usage_feedback` — read-only advisory consumer reliability
  feedback summary for one exact `publication_urn` over 30 (default) or 90
  days: report/distinct-reporter/invocation counts, outcome counts,
  privacy-suppressed environment buckets (minimum three distinct reporters),
  last-reported timestamps, and advisory recertification posture/reasons
  (`advisory: true`, `affects_trust_ranking: false`); missing exact versions
  return `USAGE_FEEDBACK_PUBLICATION_NOT_FOUND`; no writes, no actor
  identities, and never read by trust ranking or gates
- `registry.get_ontology_current` — read-only advisory operator-current ontology
  declarations and immutable history for both kinds; current state fails closed
  and never falls back to the latest package
- `registry.get_ontology_drift` — read-only advisory structural drift of an
  exact base ontology package against an explicit target or the verified
  operator-current package; undeclared/cleared/invalid current never falls back
  to latest
- `registry.get_ontology_impact` — bounded read-only advisory queue of
  lifecycle-certified (or opt-in deprecated/all) skill/agent versions with exact
  certification evidence compared against the operator-current ontology for the
  requested kind (`skill_area` default or `registry_shape`); never triggers
  recertification, certification, validation, or writes
- `registry.get_published_ontology_impact` — read-only advisory impact of one
  exact operator-selected validation report from a lifecycle-published or
  lifecycle-deprecated version against operator-current or an explicit target
  ontology for the requested kind (`skill_area` default or `registry_shape`);
  never infers the latest report and never triggers validation, certification,
  recertification, or writes
- `registry.get_latest_published_ontology_impact` — read-only advisory
  corpus-wide deterministic selection of the latest strict validation report
  per lifecycle-published skill/agent version (verified `validated_at` desc,
  then artifact URN tie-break) against operator-current or an optional explicit
  target for the requested kind (`skill_area` default or `registry_shape`),
  with optional `entity_type`, `limit` 1..200 (default 50), and `offset`;
  non-strict/legacy/advisory/unreadable linked artifacts are counted, bounded
  budgets and optimistic consistency rechecks return explicit
  `truncated`/`concurrent_modification`/`not_evaluated` statuses with no
  partial latest claims and no mixed snapshot, and `selection_sha256` binds the
  full result; best-effort read guards do not bound out-of-band writers; never
  writes, gates, or triggers validation, certification, or recertification
- `registry.list_pending_reviews` — read-only pending human-review queue sorted
  by `publication_urn`: publication URN, entity type (SKILL_VERSION/
  AGENT_VERSION), logical key, lifecycle status, review status, and optional
  policy version; lists validated/published versions whose review status is not
  approved; reading never decides reviews, changes lifecycle state, evaluates
  gates, or writes
- `registry.get_attention` — authenticated read-only, fail-soft operator/AI
  attention inbox sharing the same registry-core aggregation as API
  `GET /v1/attention`: trust-root posture, recertification queue and reliability
  feedback (plus readiness warnings when the API enables opt-in automatic
  recertification), ontology governance (operator-current posture, certified
  `skill_area`/`registry_shape` impact per declared current, and per declared
  current a bounded exact scan of strict validation reports linked to
  lifecycle-published versions, never inferring a latest report), pending
  human reviews, advisories, and transparency
  verification/disagreements. Optional `category`, `severity`
  (`critical`/`warning`/`info`), and trust-root `expiring_within_days` (1..365)
  filters; failing categories degrade to `unavailable` instead of failing the
  call. No writes, gates, or automatic recertification/certification/validation
- `registry.list_tasks` — read-only lifecycle tasks newest-first (task URN,
  operation, status, author, occurred_at, optional version/skill/agent/note/
  review/policy/target fields); optional `limit` (1..200), `offset`, and exact
  `operation`/`skill_key`/`agent_key` filters; list rows carry empty lineage
  arrays; no writes
- `registry.get_task` — read-only lifecycle task detail by exact `task_urn`
  including actors/roles and used evidence; missing tasks return
  `TASK_NOT_FOUND`; no writes
- `registry.list_public_keys` — read-only list of trusted public keys with
  optional `limit` (1..500) and `offset` (>=0) pagination: key URN, `key_ref`,
  algorithm, and optional trust status/owner; no writes or key mutations
- `registry.get_public_key` — read-only inspection of one trusted public key
  by exact `key_ref`: public key graph node (URN and properties) and linked
  artifact references (artifact URN and optional `sha256`); missing keys
  return `PUBLIC_KEY_NOT_FOUND`; no writes or key mutations
- `registry.get_trust_root_posture` — read-only trust-root rotation posture:
  key windows, supersession chain links and rotation evidence, and the
  expiring/expired/revoked/superseded-without-successor attention list;
  optional `expiring_within_days` (1..365) sets the expiry warning window; no
  writes, gates, or secrets
- `registry.get_witness_coverage` — read-only cross-log witness coverage
  derived only from cryptographic evidence: per-witness per-log and total
  checkpoints witnessed, last-witnessed recency, and cross-log witness
  totals; optional boolean `include_scoring` adds advisory deterministic trust
  scoring (components, weights, evidence) that nothing in validation, quorum,
  or gating reads; no writes
- `registry.get_governance_transparency_comparison` — read-only cross-log
  anchoring comparison of the internal governance Merkle log against the
  companion transparency log: every internal event (position + event artifact
  urn) must be anchored by a companion record with the same position and urn,
  companion leaf hashes are re-derived from served record bytes, and verdicts
  are `consistent`, `companion_empty`, or `divergent`; fails with
  `TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED` when the companion log is not
  configured (matching the API's 409); no writes
- `registry.get_governance_log` — read-only internal governance Merkle log
  state: log_id, tree_size, current root hash (or null), optional updated_at,
  and leaves with leaf index, RFC 6962 leaf hash, and event artifact URN; no
  writes
- `registry.get_governance_log_proof` — read-only RFC 6962 inclusion proof for
  one internal governance log leaf by `leaf_index`; missing leaves return
  `GOVERNANCE_LOG_LEAF_NOT_FOUND`; no writes
- `registry.get_governance_log_replay` — read-only replay check recomputing
  the Merkle root from recorded leaves and reporting `recorded_root_hash`,
  `recomputed_root_hash`, and `consistent`; no writes
- `registry.list_events` — read-only governance lifecycle event feed from the
  internal Merkle log, newest-first (ascending when `after_position` is set):
  event position, artifact URN/digest, `event_type`, `occurred_at`, `actor`,
  logical/publication/task URNs, optional policy/ontology/envelope fields
  (including auto-recertify job provenance `job_origin`/`job_id`/
  `job_window_key`/`policy_snapshot_sha256` when present), and
  `latest_position`; optional exact `event_type`/`publication_urn`/
  `logical_key` filters, inclusive `since`/`until` timestamps on newest-first
  reads (not applied with `after_position`), exclusive ascending
  `after_position` cursor, and `limit` (1..200); no writes and no SSE stream
  (the `/v1/events/stream` SSE feed remains API-only)
  Optional auto-recertify job provenance fields (`job_origin`, `job_id`,
  `job_window_key`, `policy_snapshot_sha256`) are exposed when present.
- `registry.list_transparency_logs` — read-only list of registered
  transparency logs (log URN, log_id, origin, checkpoint_key_ref, optional
  trust_status) with optional `limit` (1..500) and `offset` pagination; no
  writes
- `registry.get_transparency_log` — read-only inspection of one transparency
  log: log properties, optional checkpoint key reference, current checkpoint,
  checkpoint history with signature/quorum metadata, attached witnesses
  (including optional `trust_status` and `revoked_at`/`revoked_by`/
  `revoked_reason` revocation metadata), and gossip events; missing logs
  return `TRANSPARENCY_LOG_NOT_FOUND`; no writes
- `registry.get_transparency_log_verification` — read-only verification
  verdict for one transparency log: checkpoint signature/consistency checks,
  trusted checkpoint key resolution, distinct-witness quorum across
  attestations and verified note cosignatures and per-witness checks
  re-resolved against current witness/key trust, read-time `checkpoint_chain`
  analysis (body bindings, per-checkpoint signature verification, adjacent
  same-size root checks, and linked CAS consistency-proof verification for
  growth links), checkpoint history, observations, per-source observation
  provenance, split-view forensics summary, deduped disagreements,
  gossip events, and `verification_status` (including fail-closed
  `log_revoked`/`log_untrusted` precedence and optional log/witness revocation
  metadata on reads); missing logs return `TRANSPARENCY_LOG_NOT_FOUND`; no writes
- `registry.get_transparency_log_timeline` — read-only chronological timeline
  for one transparency log (`checkpoint`, `observation`,
  `witness_attestation`, `gossip`, `disagreement`) with related URNs; missing
  logs return `TRANSPARENCY_LOG_NOT_FOUND`; no writes
- `registry.get_recertification_queue` — read-only recertification queue
  derived on read from version freshness: live skill/agent versions whose
  verification is due or approaching, ordered worst-first with freshness
  reasons, revalidation status, and aggregate usage/reliability context;
  optional `state` (`due`/`approaching`/`all`), `entity_type`
  (`skill`/`agent`/`all`), `limit` (1..200), and `offset` pagination; no writes
  and no automatic recertification
- `registry.list_revalidation_jobs` — read-only list of durable scheduled
  revalidation jobs (URN plus recorded properties, including `scope: "ontology_impact"`
  jobs with their `ontology_kind`/`base_ontology_version` and current-ontology
  evidence); no writes or job execution
- `registry.get_revalidation_job` — read-only inspection of one revalidation
  job by exact `job_id`; missing jobs return `REVALIDATION_JOB_NOT_FOUND`; no
  writes or job execution
- `registry.get_tuf_status` — read-only TUF root/targets plus optional
  snapshot/timestamp/mirrors/delegated posture (current metadata details,
  `consistent_snapshot`, `delegated_targets`, optional `mirrors`,
  `root_valid`/`targets_valid`/`snapshot_valid`/`timestamp_valid`/`mirrors_valid`,
  and optional read-only `expiry_posture` timestamp/snapshot warnings with
  `expires`/`remaining_seconds`/`state` `ok`/`expiring`/`expired`) for a
  repository; disabled or unbootstrapped repositories fail explicitly
- `registry.get_tuf_metadata` — read-only digest-verified TUF `root`, `targets`,
  `snapshot`, `timestamp`, or `mirrors` metadata details plus the exact JSON
  document (latest or explicit version); delegated targets metadata uses
  `role: "targets"` with optional `role_name`; disabled/unbootstrapped fail
  explicitly
- `registry.get_tuf_target_content` — read-only digest-verified TUF target
  content for one canonical relative `target_path` (1–16 safe segments, total
  at most 512 ASCII characters): repository_id,
  target_path, signed `target_sha256`, byte `length`, and parsed JSON document
  (resolves delegated roles); missing targets return `TUF_TARGET_NOT_FOUND`;
  disabled/unbootstrapped repositories fail explicitly; no writes
- `registry.verify_tuf_target` — read-only opt-in TUF target verification
  verdict for one canonical relative target path (1–16 safe segments, total at
  most 512 ASCII characters; signed metadata, delegated
  resolution with `targets_role`, publication binding, artifact digests);
  returns `valid`/`reason` unchanged, including
  `TUF_REPOSITORY_NOT_BOOTSTRAPPED` when unbootstrapped

TUF writes (including opt-in online timestamp renewal through the external
signer seam) and authenticated per-principal TUF client-state custody are not
exposed through MCP; custody and `POST .../timestamp/renew` are available only
through the authenticated management API, TS/Python SDK clients, and operator
CLI (`/v1/tuf-client-state/{repositoryId}`, `tuf timestamp renew`).

The ontology governance tools are advisory metadata reads: they never write,
validate, certify, recertify, or change gates, record no usage signals, and are
not publication reads subject to the read gates. `registry.get_attention` is
likewise read-only and writes nothing, gates nothing, and recertifies nothing.

`registry.search`, `registry.list_skills`, and `registry.list_agents` accept an
optional public `namespace_id` discovery filter and return `namespace_id` on
summaries. This does not make reads private: omitting the filter returns the
cross-namespace public catalog subject to the existing read gates. See
`docs/namespaces.md` for the writer-isolation boundary.

### Resources

Harnesses can attach registry content natively instead of copying bodies out of
tool responses:

- `resources/templates/list` exposes `signet://skill/{skill_key}` and
  `signet://agent/{agent_key}`; reading one returns the **active version's
  body** (mimeType from the artifact), fetched through the exact same tool
  execution path — so read gates (revoked/publication-verification), artifact
  digest verification, and audit all apply. A body that fails verification is
  refused, never served.
- `resources/list` exposes `signet://index` — a JSON catalog of published
  skills and agents with their resource URIs, for discovery in one read.

Example resource attach (Claude Code / Cursor style):

```json
{ "mcpServers": { "signet": { "url": "http://localhost:3000/mcp",
  "headers": { "Authorization": "Bearer <mcp token>" } } } }
```

then reference `signet://skill/skill:registry-mcp` as a resource.

### Read gates

Two environment flags harden the read path:

- `REGISTRY_READ_DENY_REVOKED` — **on by default**: `registry.get_skill`,
  `registry.get_agent`, and `registry.get_artifact` refuse revoked publications
  (`REGISTRY_READ_DENIED_REVOKED`). A draft referencing the same bytes as a
  revoked implementation cannot restore access. An eligible published or
  certified version must reference the implementation.
- `REGISTRY_READ_REQUIRE_VERIFIED` — **opt-in** (`true`): the same tools refuse
  publications whose verification does not pass
  (`REGISTRY_READ_DENIED_UNVERIFIED`). An artifact is refused when no live
  referencing publication verifies. Whether verification strictness is required
  is a deployment policy, so it stays opt-in.

Both flags apply to governed publications. The harness still checks the exact
version it will load. `registry.search` and `registry.list_skills` / `registry.list_agents`
omit entries whose active publication is denied by the enabled gates, so a
denied publication is not discoverable through search or listing.
`registry.verify_publication` is never gated: verification is how a reader
discovers that something is revoked or unverified.

### Data (warehouse, read-only)
- `data.query`
- `data.list_tables`
- `data.describe_table`
- `data.peek` — bounded message sampling from stream sources (shape-only, off
  by default; see `docs/data-peek-design.md`)

Before the first data call, `GET /v1/data-sources` reports each approved
source's mode (`mock`/`real`) and readiness (`missing_config` names, never
values). Sources default to `mock` locally with deterministic answers, so
the whole path works before any warehouse credentials exist. The full
golden path — readiness → list → describe → query, per source, with demo
prompts and troubleshooting — is in `docs/mcp-data-access.md`.

## 3. Harness config

### Claude Code

```bash
claude mcp add \
  --transport http \
  signet-registry \
  http://localhost:3000/mcp \
  --header "Authorization: Bearer <token>" \
  --header "X-Agent-Client: claude-code"
```

### Cursor

Add to your MCP config (e.g. `~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "signet-registry": {
      "url": "http://localhost:3000/mcp",
      "headers": {
        "Authorization": "Bearer <token>",
        "X-Agent-Client": "cursor"
      }
    }
  }
}
```

### opencode

Add to your opencode config (e.g. `opencode.json`):

```json
{
  "mcp": {
    "signet-registry": {
      "type": "remote",
      "url": "http://localhost:3000/mcp",
      "headers": {
        "Authorization": "Bearer <token>",
        "X-Agent-Client": "opencode"
      }
    }
  }
}
```

### Generic MCP client

Use the Streamable HTTP transport against `http://localhost:3000/mcp` with the
`Authorization: Bearer <token>` header. The server speaks the MCP protocol
over HTTP; any MCP client that supports remote HTTP servers can connect.

## 4. First-prompt pattern (self-orientation)

Follow the [verify-then-load contract](adoption.md#verify-then-load-contract-for-agents)
for the agent and every selected skill.

1. Discover candidates with `registry.search`. Inspect metadata and pin each
   exact publication version, envelope digest and artifact digest.
2. Call `registry.verify_publication` for each pin. Require a verified signature,
   matching digests and the proofs your policy requires. Check current lifecycle
   status and `registry.get_provenance`. Stop on revocation, expiry or missing
   required evidence.
3. Have the harness fetch `registry.get_artifact` outside the model context.
   Require complete bytes, a positive digest check and a local hash matching
   the signed pin. Load only those bytes. If tool results enter context
   automatically, use a verifying loader instead.

Example prompt for discovery and review

> Find skills for infrastructure setup. Report the exact versions, verified
> publishers, certification evidence and any missing checks. Leave the
> implementation unloaded until the harness verifies it.

## 5. Auth modes

- **Stage 1 (default):** `AUTH_MODE=api_key` — opaque bearer API keys
- **Stage 2 (mock-first):** `AUTH_MODE=okta` + `OKTA_MODE=mock` — any bearer token accepted
- **Dual:** `AUTH_MODE=dual` — tokens starting with `agk_` are API keys; others are Okta

In Okta mode, unauthenticated `/mcp` requests include a `WWW-Authenticate`
challenge pointing at the protected resource metadata endpoint
(`GET /.well-known/oauth-protected-resource`).

## Related

- `service/mcp/README.md` — operator guide and local setup
- `docs/api-reference.md` — the management-plane API (writes, lifecycle)
- `client/registry-sdk/README.md` — typed SDK for programmatic reads
