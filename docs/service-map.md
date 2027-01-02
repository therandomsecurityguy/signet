## Service Map

This document explains the intended roles of the services under `service/` in **Signet**.

### Current service layout
- `service/mcp`
- `service/registry`
- `service/api`
- `service/webapp`
- `service/shacl-runtime` (optional companion — SHACL-AF execution)
- `service/tessera-sidecar` (optional companion — transparency append staging + native RFC 6962 log + tlog-tiles read API + witness gossip dialer CronJob)
- `service/tessera-runtime` (optional companion — Go Tessera appender, experimental)

### Runtime targets
- `platform/cloudflare`
  - the Cloudflare-native target: Workers entries + Cloudflare adapters (D1
    graph/SQL lanes, ...) hosting the same services over the canonical core
    by path — additive, not a fork, and not a new canonical boundary
  - see `platform/cloudflare/README.md` for status and boundaries

### Canonical boundaries
- `service/registry`
  - canonical internal registry core
  - owns validation, idempotency, versioning direction, policy direction, and storage abstraction
- `service/api`
  - canonical external management plane for humans, webapp flows, CI/CD, and automation
- `service/mcp`
  - canonical AI-facing plane
  - should remain thin and should not call `service/api` over HTTP

### `service/mcp`
Primary purpose:
- expose the current **Agent Data Access Gateway**
- provide the canonical Tool API over HTTP
- expose the same tools through the MCP adapter

Current responsibilities:
- authenticate requests
- enforce policy and SQL safety
- audit every request
- dispatch canonical tools
- expose registry read tools such as `registry.*`
- expose read-only advisory ontology governance reads
  (`registry.get_ontology_current`, `registry.get_ontology_drift`,
  `registry.get_ontology_impact`, `registry.get_published_ontology_impact`)
  from the shared registry core; fail-closed current, no writes, gates, usage
  signals, or automatic recertification/certification/validation
- expose the authenticated read-only fail-soft operator attention inbox as
  `registry.get_attention` through the same shared registry-core aggregation
  as `GET /v1/attention` (category/severity/expiring-within-days filters;
  trust roots, recertification, ontology governance, reviews, advisories,
  transparency; no writes, gates, or automatic recertification)
- expose read-only threat-intel advisory records as
  `registry.list_advisories` and `registry.get_advisory` over the shared
  registry core (optional pagination; missing advisories return
  `ADVISORY_NOT_FOUND`; no writes)
- expose read-only policy and ontology package inspection as
  `registry.list_policy_packages`, `registry.get_policy_package`,
  `registry.list_ontology_packages`, and `registry.get_ontology_package`, plus
  dry-run policy simulation as `registry.simulate_policy_package`, over the
  shared registry core (sorted lists; normalized policy gates; ontology
  lineage/kind/format/canonical RDF digest; missing packages return
  `POLICY_PACKAGE_NOT_FOUND`/`ONTOLOGY_PACKAGE_NOT_FOUND`; simulation accepts
  1..25 publication URNs, returns per-target `found`/`conforms`/`failures`/SHACL
  violations and resolved policy layer, and has zero lifecycle side effects; no
  package writes, lifecycle gate execution, currency inference, or
  recertification)
- expose read-only de facto vocabulary inspection as
  `registry.list_de_facto_terms` and `registry.get_de_facto_terms_analysis`
  over the shared registry core (optional exact status / ontology_version
  filters; typed OpenAPI outputs; no writes, candidate recording, review,
  promotion, or ontology mutation)
- expose read-only usage signal and reliability feedback inspection as
  `registry.get_usage_signal` (exactly one target; aggregate counts/timestamps
  only) and `registry.get_usage_feedback` (exact publication version; optional
  30/90-day window; missing versions return
  `USAGE_FEEDBACK_PUBLICATION_NOT_FOUND`; privacy-suppressed buckets and
  advisory posture only; no writes or actor identities)
- expose read-only skill/agent version history as
  `registry.list_skill_versions`, `registry.get_skill_version`,
  `registry.get_active_skill_version`, `registry.list_agent_versions`, and
  `registry.get_active_agent_version` over the shared registry core
  (chronological version-ascending records with linked artifacts/upstream
  versions/skills, governance artifacts, and optional freshness; missing
  versions return `SKILL_VERSION_NOT_FOUND`/`SKILL_ACTIVE_VERSION_NOT_FOUND`/
  `AGENT_ACTIVE_VERSION_NOT_FOUND`; configured read gates apply; no writes)
- expose read-only publication gate hints as `registry.get_skill_gate_hints`
  and `registry.get_agent_gate_hints` over the shared registry core
  (non-throwing bound-policy gate applicability/satisfaction mirror with
  reasons and `would_publish`/`would_certify`; missing versions return
  `SKILL_VERSION_NOT_FOUND`/`AGENT_VERSION_NOT_FOUND`; no publishing,
  certifying, gate execution, or writes)
- expose the read-only pending human-review queue as
  `registry.list_pending_reviews` over the shared registry core (sorted
  validated/published versions whose review status is not approved; typed
  OpenAPI output; no review decisions, lifecycle changes, gate evaluation, or
  writes)
- expose read-only per-artifact WORM immutability reporting as
  `registry.get_artifact_retention` over the shared registry core (by `sha256`
  or `artifact_urn`: `sha256`, `present`, `object_lock`
  mode/retention/legal-hold or null, and `immutability_enforced`; missing
  artifacts return `REGISTRY_ARTIFACT_NOT_FOUND`; no writes)
- expose read-only bounded graph subgraph projection as
  `registry.get_graph_subgraph` over the shared registry core (root_urn plus
  optional depth 1..5, default 3; deterministic sorted nodes/edges;
  operator-only webhook configuration/delivery, usage-feedback, and TUF
  client-state custody entities and relation edges excluded; missing or
  operator-only roots return
  `GRAPH_ROOT_NOT_FOUND`; no writes)
- expose read-only time-aware navigation and planning as
  `registry.list_commits`, `registry.get_commit`, `registry.get_commit_diff`,
  `registry.get_commit_ancestry`, `registry.get_commit_descendants`,
  `registry.get_commit_merge_base`, `registry.get_pointer_timeline`,
  `registry.get_artifact_manifest_diff`, `registry.list_refs`,
  `registry.get_ref`, `registry.list_ref_history`, `registry.list_tags`, `registry.get_tag`,
  `registry.list_workspaces`, `registry.get_workspace`,
  `registry.list_workspace_history`, `registry.list_artifact_manifests`,
  `registry.get_artifact_manifest`,
  `registry.list_retention_roots`, `registry.analyze_retention_root`,
  `registry.preview_gc_plan`, `registry.list_gc_jobs`,
  `registry.get_gc_job`, `registry.list_gc_job_executions`,
  `registry.get_gc_job_reclamation_preview`,
  `registry.list_gc_job_reclamations`, and
  `registry.list_gc_job_reclamation_approvals` over the canonical internal
  time-aware core
  (optional ISO-like `valid_at`/`transaction_as_of` temporal filters,
  navigation details, manifest-first commit/manifest diff views, manifest
  detail with blobs/including commits, retention
  reachability, GC plan preview, GC job summary/detail with linked roots,
  version-sorted immutable GC execution history, and read-only GC reclamation
  preview (including approval posture)/attempt history/approval decision
  history;
  missing entities return `COMMIT_NOT_FOUND`/`REF_NOT_FOUND`/`TAG_NOT_FOUND`/
  `WORKSPACE_NOT_FOUND`/`RETENTION_ROOT_NOT_FOUND`/
  `ARTIFACT_MANIFEST_NOT_FOUND`/`GC_JOB_NOT_FOUND`; corrupted GC
  execution/reclamation state fails closed with
  `GC_JOB_EXECUTION_CONFLICT`/`GC_JOB_RECLAMATION_CONFLICT`; MCP mirrors API
  `TIME_AWARE_*` graph/CAS configuration plus composed reclamation guard
  graphs; no writes, job execution/replanning, reclamation execution, or draft
  creation)
- expose read-only lifecycle task lineage as `registry.list_tasks` and
  `registry.get_task` over the shared registry core (newest-first filters and
  task detail with actors/used evidence; missing tasks return `TASK_NOT_FOUND`;
  no writes)
- expose read-only trusted public-key record reads as
  `registry.list_public_keys` (optional `limit` 1..500 and `offset` >=0
  pagination) and `registry.get_public_key` (exact `key_ref`; missing keys
  return `PUBLIC_KEY_NOT_FOUND`) over the shared registry core; no writes,
  rotation, or revocation
- expose read-only trust-root rotation posture as
  `registry.get_trust_root_posture` over the shared registry core (key
  windows, rotation chain evidence, and expiring/expired/revoked/superseded
  attention list; optional `expiring_within_days` 1..365; no writes)
- expose read-only cross-log witness coverage as
  `registry.get_witness_coverage` over the shared registry core (per-witness
  per-log/total evidence counts, recency, cross-log totals, optional advisory
  scoring opt-in; no writes)
- expose read-only governance-log/companion-log anchoring comparison as
  `registry.get_governance_transparency_comparison` over the shared registry
  core (`consistent`/`companion_empty`/`divergent`; explicit
  `TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED` tool error matching the API's
  409 when the companion is not configured; no writes)
- expose the read-only governance event feed as `registry.list_events` over
  the shared registry core (newest-first, or ascending with `after_position`;
  exact event/publication/logical-key filters, inclusive `since`/`until` on
  newest-first reads only, `limit` 1..200; no writes and SSE remains API-only)
- expose read-only internal governance Merkle log inspection as
  `registry.get_governance_log`, `registry.get_governance_log_proof`, and
  `registry.get_governance_log_replay` over the shared registry core; missing
  leaves return `GOVERNANCE_LOG_LEAF_NOT_FOUND`, and no writes are exposed
- expose read-only transparency log inspection tools
  (`registry.list_transparency_logs`, `registry.get_transparency_log`,
  `registry.get_transparency_log_verification`,
  `registry.get_transparency_log_timeline`) over the shared registry core;
  missing logs return `TRANSPARENCY_LOG_NOT_FOUND`, and no writes or
  transparency mutations are exposed
- expose read-only recertification/revalidation inspection tools
  (`registry.get_recertification_queue`, `registry.list_revalidation_jobs`,
  `registry.get_revalidation_job`) over the shared registry core; missing jobs
  return `REVALIDATION_JOB_NOT_FOUND`, and no writes or job execution are
  exposed
- expose read-only TUF metadata/target inspection tools
  (`registry.get_tuf_status`, `registry.get_tuf_metadata`,
  `registry.get_tuf_target_content`, `registry.verify_tuf_target`) over the
  shared registry core (metadata reads accept all five top-level roles
  including `mirrors`; delegated metadata reads use `role: "targets"` plus
  optional `role_name`); disabled or unbootstrapped repositories fail
  explicitly and TUF writes
  (bootstrap/root/targets/delegated/snapshot/timestamp/mirrors) stay API-only

Important boundaries:
- MCP must remain a thin adapter
- tool contracts are the source of truth
- business behavior belongs in application/domain layers, not in protocol glue
- MCP is not the publication authority for governance-controlled registry state

Current runtime status:
- runnable locally
- backed by `service/mcp/infra/`
- orchestrated by `infra/docker-compose.yml`

### `service/registry`
Primary purpose:
- hold the canonical internal registry domain/application layer and storage seams for:
  - graph metadata
  - bounded read-only graph subgraph projection shared by API and MCP
    (`root_urn`, depth 1..5; operator-only webhook/usage-feedback/TUF
    client-state entities excluded)
  - content-addressed artifacts
  - ingestion logic

Current responsibilities:
- entity/relation specifications
- shared registry semantics and application logic direction
- in-memory graph store
- persistent local JSON graph store (the API local default)
- SPARQL/Jena-backed graph persistence seam
- D1 graph store (Cloudflare-native lane, binding or REST)
- filesystem CAS artifact store (local default) and S3/R2 CAS with WORM reporting
- ingest logic and URN conventions
- Signet TUF-style root/targets profile: optional paired snapshot/timestamp
  roles with full-chain target read/verification enforcement, optional
  root-authorized mirrors metadata, strict canonical verification,
  threshold/expiry/version enforcement, pinned bootstrap, and immutable
  CAS-backed acceptance claims (`docs/tuf-metadata.md`)

Important boundaries:
- this area is not the main user-facing HTTP runtime
- both `service/api` and `service/mcp` should consume shared registry logic rooted here
- Jena/Fuseki stays behind adapters here rather than becoming the external public contract
- governance semantics for publication, evidence, and trust belong here first before surfacing outward

Current runtime status:
- represented in local infra as a dev container/workspace seam
- not yet a standalone HTTP service

### `service/api`
Primary purpose:
- provide the canonical external management plane for registry entities and lifecycle operations
- support CICD, GitHub Actions, scanners, CLIs, and other machine clients

Current responsibilities:
- expose a bootstrap HTTP runtime with health endpoints
- expose a machine-readable boundary descriptor at `GET /v1`
- expose the first versioned `agents` metadata HTTP contracts:
  - `GET /v1/agents`
  - `GET /v1/agents/:agentKey`
  - `POST /v1/agents`
- expose the first versioned `skills` metadata HTTP contracts:
  - `GET /v1/skills`
  - `GET /v1/skills/:skillKey`
  - `POST /v1/skills`
- expose the full lifecycle management plane for skills and agents:
  - draft, validate, publish, promote, deprecate, certify, revoke, archive, review
  - deterministic draft rejection and certification bound to policy/ontology versions
  - resolve active version
  - publication envelopes, detached signatures, and verification
  - provenance traversal and audit replay (`GET .../versions/:v/provenance`)
- expose the first time-aware management-plane operations:
  - author manifests (inline blobs persisted to CAS), commits (referenced parents/manifests + optional temporal metadata), retention roots (referenced commits/blobs), refs, tags, and workspaces through API-only `POST /v1/time-aware/manifests|commits|retention-roots|refs|tags|workspaces` with strict bounded payloads, idempotent replay/conflict checks, temporal validation, and referenced-target existence validation
  - list commits/refs/tags/workspaces/manifests/retention roots/gc jobs
  - read commit/ref/tag/workspace navigation details with optional temporal visibility filters
  - read artifact manifest details (blobs and including commits) and GC job details (linked retention roots and plan-only execution state)
  - resolve commit-attached manifests and blobs
  - filter refs/tags/workspaces by target/base commit and first-class pointer temporal metadata (`transaction_time`/`valid_from`/`valid_to`)
  - move ref pointers with optimistic `expected_version` + append-only `POINTER_HISTORY` snapshots (`POST /v1/time-aware/refs/{refName}/move`) and read version-sorted ref pointer history (`GET /v1/time-aware/refs/{refName}/history`)
  - transition workspace lifecycle status (`active`/`promoted`/`abandoned`/`expired`) with optimistic `expected_version`, validated ISO-like `expires_at`, expiry-guarded `expired` transitions (`WORKSPACE_EXPIRY_CONFLICT` until expiry), and append-only `POINTER_HISTORY` snapshots (`POST /v1/time-aware/workspaces/{workspaceId}/transition`), plus read version-sorted workspace lifecycle history (`GET /v1/time-aware/workspaces/{workspaceId}/history`); GC plan blockers exclude explicit terminal `promoted`/`abandoned`/`expired` workspaces (legacy/unknown statuses still block fail-safe)
  - apply `valid_at` and `transaction_as_of` query operators over pointer metadata and commit-backed time-aware reads
  - analyze retention-root reachability across commit ancestry and artifact manifests
  - preview read-only GC planning sets and blockers from a retention root
  - create and execute durable GC jobs (`POST /v1/time-aware/gc-jobs`, `POST /v1/time-aware/gc-jobs/:jobId/execute`), explicitly replan completed jobs with optimistic execution versions (`POST /v1/time-aware/gc-jobs/:jobId/replan`), read immutable version-sorted execution history (`GET /v1/time-aware/gc-jobs/:jobId/executions`), and perform explicit guarded physical blob reclamation with optional per-job approval (`reclamation_approval_required`, `reclamation_approval_quorum` 1..10, `reclamation_approval_policy_id` resolved from `GC_RECLAMATION_APPROVAL_POLICIES`, or `reclamation_approval_policy_version` bound to a registered policy package's `reclamation_approval` rule; optional `reclamation_approval_require_signatures`; canonical-JCS signed approval evidence accepting trusted-key signatures or keyless/Fulcio bundles (keyless bundles stored in time-aware CAS, re-verified anchored at the recorded approval time, identity checked against allowed key refs) verified/re-verified with allowed-key/identity, distinct-signer, and trusted-key revocation fail-closed checks; `GET /v1/time-aware/gc-jobs/:jobId/reclamation-preview` with approval posture including policy version/digest/signature requirements/allowed keys/verified signature evidence, `POST /v1/time-aware/gc-jobs/:jobId/reclaim`, `GET /v1/time-aware/gc-jobs/:jobId/reclamations`, `POST /v1/time-aware/gc-jobs/:jobId/reclamation-approvals` decision writes with read-only `GET` history parity; guarded deletion serialized against wrapped graph/CAS writes via shared `GraphWriteGate` (in-process by default; opt-in `WRITE_GATE_LEASE_ENABLED` SQL/D1 exclusive lease coordinates cooperating API processes/Worker isolates, while direct out-of-band writers and non-transactional storage still need storage-level fencing); blob bytes only, metadata tombstones retained)
  - create draft workspace from ref (optional pointer temporal metadata fields)
  - read manifest-first commit/manifest diff views (`GET /v1/time-aware/commits/{commitId}/diff` and `GET /v1/time-aware/manifests/{manifestId}/diff`, exposed via SDK/Python/CLI/MCP/webapp)
  - read bounded deterministic commit ancestry graphs (`GET /v1/time-aware/commits/{commitId}/ancestry` with optional depth/node bounds and temporal filters, exposed via SDK/Python/CLI/MCP/webapp)
  - read bounded deterministic commit descendants graphs (`GET /v1/time-aware/commits/{commitId}/descendants` with optional depth/node bounds and temporal filters, exposed via SDK/Python/CLI/MCP/webapp)
  - read bounded deterministic commit merge bases (`GET /v1/time-aware/commits/{commitId}/merge-base?other_commit_id=<id>` with optional depth/node bounds and temporal filters, exposed via SDK/Python/CLI/MCP/webapp)
  - read bounded deterministic commit ranges (`GET /v1/time-aware/commits/{commitId}/range?base_commit_id=<id>` with optional depth/node bounds and temporal filters, exposed via SDK/Python/CLI/MCP/webapp)
  - read a bounded pointer activity timeline across ref and workspace immutable history (`GET /v1/time-aware/timeline` with optional pointer kind/name, author, inclusive recorded-at bounds, temporal filters, and limit/offset pagination, exposed via SDK/Python/CLI/MCP/webapp)
  - sweep due active workspaces in deterministic bounded order with append-only expiry history (`POST /v1/time-aware/workspaces/expire-due`, opt-in Helm `workspaceExpiry` CronJob and Cloudflare `WORKSPACE_EXPIRY_ENABLED`/`WORKSPACE_EXPIRY_LIMIT` scheduled lane)
  - opt-in TS/Python SDK and CLI write commands (`--file <json> --api-token <token>`) wrapping the API-only time-aware authoring, pointer/workspace lifecycle, and GC job write routes; MCP and webapp remain read-only
- expose the current trust/transparency management-plane operations:
  - trusted public-key create/read/revoke flows with rotation policy
    (algorithm/window validation, supersession chains, rotation evidence),
    read-only paginated list/detail record reads (`GET /v1/public-keys`,
    `GET /v1/public-keys/{keyRef}`), and the read-only trust-root-posture
    report
  - transparency log and witness registration
  - transparency checkpoint registration with consistency-proof and witness-attestation support
  - transparency checkpoint observations and gossip events
  - transparency verification and timeline inspection
- expose the semantic-governance management-plane operations:
  - policy packages — legacy JSON and authored W3C SHACL Turtle (`/v1/policy-packages`) with optional GC reclamation approval and automatic recertification renewal (`recertification_renewal`) metadata; opt-in policy-controlled automatic recertification jobs and bounded drain (`/v1/revalidation-jobs/auto-recertify`, `/v1/revalidation-jobs/drain-planned-auto-recertify`)
  - dual ontology packages (`/v1/ontology-packages`) with immutable supersession lineage and atomic per-version claims, plus operator-approved current declarations (`/v1/ontology-current`) with immutable CAS history and a compare-and-swap head per kind (accepted current-head declarations also auto-create or confirm a deterministic planned non-destructive ontology-impact revalidation job, returned as `auto_revalidation_job`), plus read-only advisory structural drift against an exact target or operator-current (`/v1/ontology-drift/{baseOntologyVersion}`) and bounded exact-evidence inspection queues for certified or opt-in deprecated versions (`/v1/recertification/ontology-impact`) and an operator-selected exact published or deprecated validation report compared for the requested `skill_area` or `registry_shape` ontology (`/v1/recertification/published-ontology-impact`)
  - semantic compiler ingestion (`POST /v1/compile/skill`)
  - de facto vocabulary queue (`/v1/de-facto-terms*`)
  - human review (`POST .../versions/:v/review`, `GET /v1/reviews/pending`)
  - internal governance Merkle log (`/v1/governance-log*`)
  - read-only operator attention inbox (`GET /v1/attention`) aggregating
    trust-root posture, recertification queue, ontology governance
    (operator-current posture, certified `skill_area`/`registry_shape` impact
    per declared current cross-kind-safe and per-kind isolated, and for each
    declared current a per-kind bounded exact scan of strict validation
    reports linked to lifecycle-published versions without latest-report
    inference), pending reviews, advisories, and transparency verification
    fail-soft per category;
    the same aggregation is exposed via the authenticated MCP tool
    `registry.get_attention` (no writes, gates, or automatic recertification)
- enforce auth on write routes and persist audit/auth state for those writes
- enforce opt-in writer-isolated namespaces over the complete skill/agent/compile/publication-attestation write plane while keeping public catalog reads anonymous (`docs/namespaces.md`)
- manage opt-in Signet TUF-style root/targets metadata through the canonical core, with digest-pinned bootstrap, API-only audited writes, public metadata/target/consistent-layout verification routes (including version-prefixed timestamp copies), bounded consistent-snapshot, mirrors, and delegated-targets metadata, matching read-only MCP, SDK, CLI, and webapp inspection surfaces, and offline CLI/SDK metadata verification (including standalone snapshot/timestamp checks, delegated roles, mirrors metadata, ordered mirror candidate selection, bounded single-resource mirror fetch, bounded verified root update, bounded verified metadata bundle sync, bounded verified target fetch, bounded multi-target verified fetch/atomic directory installation, bounded client refresh across root rotation helpers/`tuf refresh` (including reachable per-root reissued mirrors across multi-root chains), bounded client update orchestration helpers/`tuf update` (refresh + verified target batch + install-state merge), bounded local staged updater helpers and CLI `tuf staged check|stage|apply|status|discard|prune` (immutable generations, lock/journal recovery, high-water checks, pending protection, explicit bounded old-generation pruning with lineage retention/dry-run, non-atomic remote custody publication), `python-tuf` interoperability fixture corpus including a standard-profile fixture with `signet.mirrors_role` extension mirrors verified with the real `python-tuf` and `go-tuf/v2` updaters, literal multi-segment repository-layout target URL support, read-only `status.external_updater` standard-updater compatibility posture/blockers, external `TufSigner` seam and bounded online timestamp renewal (`POST /v1/tuf/repositories/{id}/timestamp/renew`, strict HTTPS/origin/token/timeout/retry bounds, signer output re-verified against trusted root keys/PQC, fresh skip and deterministic replay, disabled-default Helm/Cloudflare schedulers, read-only status expiry posture, loopback dev-only CLI signer helper, no private key custody in registry), canonical multi-segment target paths and hash-prefixed basename layout reads, nested target installation/verification/scan/pruning with contained path checks and journaled parent directories, bounded target install inventory helpers/`--install-state`, bounded read-only installed-target verification helpers/`tuf verify-installed-targets`, bounded explicit-target installed-target pruning helpers/`tuf prune-installed-targets`, read-only installed-directory reconciliation scanning/`tuf scan-installed-targets`, explicit unrecorded regular-file pruning/`tuf prune-unrecorded-targets`, explicit unrecorded entry pruning (with opt-in non-empty-directory/special-file flags)/`tuf prune-unrecorded-entries`, and bounded local client state persistence helpers/`--state`) (`docs/tuf-metadata.md`, `docs/tuf-staged-updater-design.md`)

Planned responsibilities:
- broader non-agent system-client integration surfaces (the deterministic
  management/lifecycle operations and CI/CD workflows are implemented —
  see Current responsibilities above and `docs/api-reference.md`)

Important boundaries:
- this API is distinct from `service/mcp`
- `service/api` is for management-plane and operational integrations
- `service/mcp` is for tool-based agent access
- `service/api` should call shared registry logic directly, not become a storage facade over Jena
- `service/api` is the canonical write/publication authority for governed registry changes

### `service/webapp`
Primary purpose:
- provide human-facing registry browsing and operational launchpad UX
- consume `service/api` as the canonical management-plane surface
- optionally deep-link or lightly integrate with external ontology-authoring tools such as VocBench / Semantic Turkey

Current responsibilities:
- thin human UI over registry metadata
- first-value pages for agents, skills, and ontology project status
- read-only ontology governance view at `/ontology-governance` over the
  anonymous current/drift/impact/published-impact GETs (advisory, GET-query
  forms only; no writes or gates)
- read-only operator attention inbox at `/attention` over `GET /v1/attention`,
  with GET query filters (`category`/`severity`/`expiring_within_days`)
  validated locally and forwarded to the API, including trust-root items
  mapped to `/trust-roots`, transparency items mapped to `/transparency`,
  advisory items mapped to `/advisories`, and ontology governance items mapped
  to `/ontology-governance`
- anonymous read-only trust-root posture page at `/trust-roots` over
  `GET /v1/public-keys/trust-root-posture`: key status/windows/rotation
  chain/evidence and the expiring/expired/revoked/superseded attention list;
  optional `expiring_within_days` (1–365) validated locally with 400 and no
  API call on invalid input; no key registration, rotation, revocation, or
  write controls; key references link to `/public-keys?key_ref=...`
- anonymous read-only trusted public-key records page at `/public-keys` over
  `GET /v1/public-keys` and `GET /v1/public-keys/{keyRef}`: bounded paginated
  key summaries and optional exact-reference detail with public-key properties
  and linked artifact references; `key_ref` (≤500), `limit` (1–500, default
  100), and `offset` (≥0, default 0) validated locally with 400 and no API
  call on invalid input; missing selected keys preserve the fetched list; no
  registration, rotation, revocation, or key-management controls
- anonymous read-only policy and ontology packages page at `/packages` over
  `GET /v1/policy-packages`, `GET /v1/policy-packages/{policyVersion}`,
  `GET /v1/ontology-packages`, and `GET /v1/ontology-packages/{ontologyVersion}`:
  sorted lists plus optional exact `policy_version`/`ontology_version`
  selection (each ≤200 characters) validated locally with 400 and no API call
  on invalid input; renders normalized policy gates, shapes/ontology
  documents, package/canonical RDF digests, and ontology lineage; missing
  selected packages fail explicitly while retaining the fetched lists and any
  successful selection; no package registration, mutation, gate execution,
  currency inference, or recertification controls; ontology page package
  versions link to `/packages?ontology_version=...`
- anonymous read-only de facto vocabulary page at `/de-facto-terms` over
  `GET /v1/de-facto-terms` and `GET /v1/de-facto-terms/analysis`: sorted term
  records with optional exact `status` filter and advisory corpus analysis
  with optional exact `ontology_version` filter (up to 200 characters)
  validated locally with 400 and no API call on invalid input; renders status/
  review/promotion metadata and example publications plus analysis totals,
  candidate bound/unbound versions/example version URNs, and per-ontology
  stats linked to `/packages`; section failures fail soft while retaining any
  successful section; no candidate recording, review/promotion, ontology
  mutation, or write controls; ontology page links to `/de-facto-terms`
- anonymous read-only time-aware navigation page at `/time-aware` over
  `GET /v1/time-aware/commits`, `/commits/{commitId}`,
  `/commits/{commitId}/diff`, `/commits/{commitId}/ancestry`,
  `/commits/{commitId}/descendants`, `/commits/{commitId}/merge-base`,
  `/commits/{commitId}/range`,
  `/v1/time-aware/timeline`, `/refs`,
  `/refs/{refName}`, `/refs/{refName}/history`, `/tags`, `/tags/{tagName}`,
  `/workspaces`, `/workspaces/{workspaceId}`, and
  `/workspaces/{workspaceId}/history`: optional `valid_at`/`transaction_as_of`
  temporal filters (ISO-like ≤100), optional `max_depth` (1..25)/`max_nodes`
  (1..500) commit graph bounds (applied to ancestry and descendants), optional timeline filters
  `pointer_kind` (`ref`/`workspace`)/`pointer_name` (≤500)/`author` (≤200)/
  `since`/`until` (ISO-like ≤100)/`limit` (1..200)/`offset` (≥0), and
  `commit_urn`/`base_commit_urn` list filters,
  plus optional exact detail selections `commit_id`/`base_commit_id`/`other_commit_id`/`ref_name`/
  `tag_name`/`workspace_id` (≤500) validated locally with 400 and no API call
  on invalid input; renders list summaries with inspect links,
  commit/ref/tag/workspace detail sections, a manifest-first commit diff panel,
  bounded commit ancestry, descendants, merge-base, and range panels, a bounded pointer activity timeline panel,
  the selected ref's pointer history panel,
  and the selected workspace's lifecycle history panel;
  failures fail soft per section; missing selections retain lists and
  successful selections; clear links preserve other selections; no create,
  execute, move, or draft controls; manifest/retention
  root/GC planning reads are on `/retention`
- anonymous read-only retention and GC planning page at `/retention` over
  `GET /v1/time-aware/manifests`, `/manifests/{manifestId}`,
  `/manifests/{manifestId}/diff`, `/retention-roots`,
  `/retention-roots/{rootId}/analysis`, `/retention-roots/{rootId}/gc-plan`,
  `/gc-jobs`, `/gc-jobs/{jobId}`, `/gc-jobs/{jobId}/executions`,
  `/gc-jobs/{jobId}/reclamation-preview`, `/gc-jobs/{jobId}/reclamations`,
  and `/gc-jobs/{jobId}/reclamation-approvals`: lists manifests/roots/GC jobs
  with inspect links plus exact manifest detail (blobs and including commits)
  and a manifest blob diff panel (optional `base_manifest_id`), GC job detail
  (linked retention roots and plan-only execution state), the
  selected GC job's version-sorted execution history panel, read-only
  reclamation preview (candidates/blockers/guard blockers/plan digest/grace
  state/approval posture/latest approval decision), immutable reclamation
  attempt history, and immutable approval decision history; optional
  `valid_at`/`transaction_as_of` (ISO-like ≤100) and
  `root_id`/`manifest_id`/`base_manifest_id`/`gc_job_id` (≤500) validated
  locally with 400 and no API call on invalid input; renders root reachability analysis and GC plan
  preview with empty states and clear links preserving other selections;
  failures fail soft with joined/deduped errors and 5xx precedence; no GC job
  creation/execution/replanning, approval recording, reclamation execution,
  deletion, or draft controls
- anonymous read-only usage signal and reliability feedback page at `/usage`
  over `GET /v1/usage-signals` and `GET /v1/usage-feedback`: optional exact
  `publication_urn` (≤500) or `artifact_sha256` (64 hex) target plus optional
  `window_days` (`30`/`90`) validated locally; invalid or dual-target input
  returns 400 with no API calls and a blank target renders guidance without
  API calls; publication targets fetch signal + advisory feedback, artifact
  targets fetch the signal only; renders unrecorded usage (`null`), aggregate
  counts/timestamps, feedback outcomes/reporters/adverse counts,
  privacy-suppressed environment buckets, and advisory posture with explicit
  non-ranking notes; fail-soft sections with joined/deduped errors and 5xx
  precedence; no feedback recording, actor identity exposure, or write controls
- anonymous read-only artifact retention page at `/artifact-retention` over
  `GET /v1/artifacts/{sha256}/retention`: optional `sha256` (64 lowercase hex)
  or `artifact_urn` lookup trimmed and validated locally (blank renders
  guidance without API calls; invalid/dual-target returns 400 without API
  calls); resolves artifact URNs to digests and renders presence,
  `immutability_enforced`, Object Lock mode/retention/legal hold (or non-WORM
  notice) with mapped 404/503 errors; escaped output; no write/retention
  controls
- anonymous read-only artifact bytes page at `/artifacts` over
  `GET /v1/artifacts/{sha256}`: optional `sha256` or `artifact_urn` trimmed
  and validated locally (blank renders guidance without API calls;
  invalid/dual-target returns 400 without API calls); the response is
  streamed while hashing so only the first 64 KiB is retained, then verified
  locally against the required `Content-Digest` header and the requested
  SHA-256 before rendering (local/stream failures map to 502; API-reported
  404/409/503 errors pass through). Renders byte length, media type,
  `Content-Digest`, ETag, and an escaped text preview capped at 64 KiB
  (truncation notice) for text-like media types and safe UTF-8 octet-stream
  content (invalid UTF-8 or control bytes suppress preview), or a no-preview
  notice for binary content and an empty state; links to `/artifact-retention`;
  each successful fetch records the API's best-effort aggregate
  `artifact_fetch` usage signal; no upload/delete or retention controls;
  `/artifact-retention` and skill/agent artifact tables link to
  `/artifacts?sha256=...`
- anonymous read-only revalidation jobs page at `/revalidation` over
  `GET /v1/revalidation-jobs` and `/v1/revalidation-jobs/{jobId}`: lists job
  URNs/properties with inspect links and renders selected job detail; optional
  `job_id` (≤200) validated locally with 400 and no API call on invalid input;
  fail-soft list/detail with joined/deduped errors and 5xx precedence; missing
  jobs map to 404 retaining the list; no create/execute/lifecycle controls;
  recertification page links to `/revalidation`
- anonymous read-only publication attestations page at `/attestations` over
  `GET /v1/skills/{skillKey}/versions/{version}/attestations` and
  `GET /v1/agents/{agentKey}/versions/{version}/attestations`: exact
  `entity_type`/`entity_key`/positive `version` lookup validated locally
  (entity key charset/length matching the API contract) with 400 and no API
  call on invalid or partial input; blank renders guidance; renders predicate
  type, signer/key/algorithm, verification flags recorded at attach time
  (signature/subject badges or neutral no-subjects badge), subject digests,
  artifact URN/digest, and attached timestamp with empty state; missing
  versions map to 404; no attach/verify/write controls; skill
  version cards and agent active versions link to `/attestations?...`
- anonymous read-only transparency page at `/transparency` over the
  transparency log list/detail/verification/timeline, governance comparison,
  and witness coverage GET routes: optional `log_id` (up to 500 characters),
  log-list `limit` (1–500, default 100) / `offset` (>=0, default 0), and
  `include_scoring` (`true`/`false`) validated locally with 400 and no API
  calls on invalid input; renders log details, current checkpoint, witness
  checks, verification verdict, historical checkpoint chain analysis (body
  bindings, signatures, adjacent root agreement, linked consistency proofs),
  checkpoint history, disagreements,
  observation/gossip counts, timeline, comparison anchors/mismatches, and
  witness coverage with optional advisory scoring components/weights/evidence;
  coverage/comparison failures render inline while logs stay visible; no
  log/witness/checkpoint/reconcile or write controls
- anonymous read-only threat-intel advisories page at `/advisories` over
  `GET /v1/advisories` and `/v1/advisories/{advisoryId}`: optional
  `advisory_id` (up to 200 characters) and `limit` (1–200, default 100) /
  `offset` (>=0, default 0) validated locally with 400 and no API calls on
  invalid input; renders advisory signature verification state, signer/key/
  algorithm, summary, references, and matched publications/outcomes; no
  ingest/enforce/revoke or write controls
- anonymous read-only governance event feed page at `/events` over
  `GET /v1/events`: optional exact filters `event_type` (≤100),
  `publication_urn`/`logical_key` (≤500), `since`/`until` (≤100, newest-first
  only), ascending `after_position` (≥0), and `limit` (1–200, API default 50)
  validated locally with 400 and no API calls on invalid input; renders event
  positions, types, timestamps, actors, publication/logical/task URNs,
  digests/artifact URNs, and policy/ontology/envelope evidence; no writes or
  SSE stream controls
- anonymous read-only TUF inspection page at `/tuf` over the TUF
  status/metadata/delegated-target/target-content/verify GET routes: local
  validation for `repository_id` (3–63 lowercase/digits/dashes), optional
  `role` (`root`/`targets`/`snapshot`/`timestamp`/`mirrors`), optional `version`
  (1–2147483647; requires role), optional delegated `role_name` (requires
  role `targets`), and optional canonical `target_path` (1–16 safe relative
  segments, total at most 512 ASCII characters) with 400 and no API calls on
  invalid input; raw metadata and target reads verify required
  `Content-Digest` headers and JSON objects fail-closed; renders accepted
  metadata posture/table (`consistent_snapshot`, `mirrors`/`mirrors_valid`,
  `delegated_targets`),
  digest-verified
  documents, and target verification with artifact digest checks; no TUF
  write/bootstrap/rotation controls
- anonymous read-only governance Merkle log page at `/governance-log` over
  `GET /v1/governance-log`, `/proofs/{leafIndex}`, and `/replay`: optional
  `leaf_index` (integer ≥0) validated locally with 400 and no API calls on
  invalid input; renders tree size/root/leaves, replay consistency, and
  requested RFC 6962 inclusion proof hashes; no append/write controls
- authenticated read-only webhook inspection page at `/webhooks` over the
  webhook subscription/cursor and delivery-history GET routes using the
  operator session bearer token (anonymous visitors see a sign-in notice with
  no API call; `subscription_id`, `limit`, and `offset` validated locally with
  400 and no API calls on invalid input; no signing secret or
  mutation/replay controls)
- companion integration path for knowledge-authoring tooling

Important boundaries:
- `service/webapp` is not the canonical management plane
- it should consume `service/api`, not `service/registry` directly
- ontology authoring authority, when present, stays outside this repo UI unless explicitly brought in later
- Okta/browser auth alignment currently applies to the registry-admin surface over `service/api`, not to the Semantic Turkey / VocBench companion runtime

Current runtime status:
- runnable locally
- backed by `service/api/infra/`
- orchestrated by `infra/docker-compose.yml`
- defaults to a persistent local graph file for API metadata writes
- currently keeps ontology access/auth as a separate companion concern rather than a unified identity surface

### `service/shacl-runtime` (optional companion)
Primary purpose:
- execute authored SHACL shapes with advanced features — SHACL-AF rules, SPARQL functions, custom SPARQL-based constraint components, and bounded `sh:expression`/`sh:nodeByExpression` node-expression constraints (including `sh:filterShape`/`sh:nodes` and bounded SHACL 1.2 `shnex:` `exists`/`if`/`distinct`/`remove`/`count`/`pathValues`/`var`/`concat`/`filterShape`/`instancesOf`/`min`/`max`/`sum`/`EmptyExpression`/`orderBy`/`limit`/`offset`/`flatMap`/`findFirst`/`matchAll`/`nodesMatching`/`conformsToShape` operators with constant list expressions, custom named/list parameter functions, and the deterministic safe built-in `sparql:` list-parameter subset) — that no in-process engine implements

Current responsibilities:
- validate PREPARED shapes and N-Quads datasets on `POST /v1/validate` (pyshacl, `advanced=True`) and return deterministic, spec-shaped results
- run every validation in an rlimit-bounded worker subprocess with hard-kill timeouts (forkserver-preloaded workers; `/healthz` reports worker stats)
- refuse federated queries (`SERVICE`) as defense in depth; registry registration refuses regex-backed `REGEX()`/`REPLACE()` (the registry's RE2 layer owns regex)

Important boundaries:
- optional: when it is not configured, the registry fails closed on policies using SHACL-AF constructs — never a silent conform
- receives prepared shapes only (targeting rewritten to focus nodes, `sh:pattern` stripped)
- not a write plane: it evaluates and reports, nothing else

Current runtime status:
- runnable locally via `infra/docker-compose.yml` (profile `shacl-af`)
- deployable from `charts/signet` via the `shaclRuntime` option
- wired into `service/api` through `SHACL_RUNTIME_URL` / `SHACL_RUNTIME_TOKEN`

### Relationship between services
```mermaid
flowchart LR
  Humans[HumansAndWebapp]
  CiCd[GithubActionsAndCicd]
  AiHarnesses[AiHarnessesAndAgents]

  Api[service_api_management_plane]
  Mcp[service_mcp_ai_plane]
  RegistryCore[service_registry_internal_core]
  GraphStore[GraphStoreAdapters]
  ArtifactStore[ArtifactStoreAdapters]
  DataSources[ExternalDataSources]

  Humans --> Api
  Humans --> Webapp
  CiCd --> Api
  AiHarnesses --> Mcp

  Webapp --> Api
  Api --> RegistryCore
  Mcp --> RegistryCore
  RegistryCore --> GraphStore
  RegistryCore --> ArtifactStore
  Mcp --> DataSources
```

### Practical rule of thumb
- Need tool-based agent access or MCP compatibility? Use `service/mcp`.
- Need canonical internal registry logic or storage adapters? Work in `service/registry`.
- Need management-plane machine integration? Use `service/api`.

### Related docs
- `docs/local-development.md`
- `docs/registry-model.md`
- `service/mcp/README.md`
- `service/api/README.md`
- `service/api/AGENTS.md`
