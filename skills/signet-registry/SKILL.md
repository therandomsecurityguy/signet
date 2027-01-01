---
name: signet-registry
description: Discover, inspect, load, trust, and use skills and agents from the Signet registry via the MCP gateway. Use when you need to find a capability that already exists, load its real implementation, verify its certification/provenance before relying on it, or onboard onto the Signet registry as a new agent.
---
# Signet Registry

## Goal
Use the Signet registry as the single source of truth for agents and skills.
Follow the canonical happy path — **discover → inspect → load → trust → use** —
so you never duplicate a capability that already exists, and you only rely on
artifacts whose certification and provenance you have checked.

## Use this skill when
- You need a capability (skill, runbook, process knowledge) and want to check whether it already exists before writing it yourself.
- You want to load the real implementation of a skill or agent.
- You need to verify that a skill/agent is current, certified, and trustworthy before using it.
- You are onboarding onto the Signet registry as a new agent.

## Connect
All reads go through the MCP gateway (`service/mcp`) at `http://localhost:3000/mcp`
(Streamable HTTP transport) with `Authorization: Bearer <token>`.
See `docs/mcp-onboarding.md` for per-harness config (Claude Code, Cursor, opencode, generic MCP clients).

## Canonical flow

### 1. Discover
Find what already exists. Do not write a new skill until you have searched.
- `registry.search` — search skills and agents by name, key, or description; optionally narrow skills by declared connector requirements (`connector: "kafka"` or `"kafka:orders-*"`). Start here.
- `registry.list_skills` / `registry.list_agents` — browse the full catalog.

Example: `registry.search` with `{ "query": "infra bootstrap", "type": "all" }`.

### 2. Inspect
Understand a candidate before loading it.
- `registry.get_skill` — get a skill and its linked artifacts (and active version).
- `registry.get_agent` — get an agent and its linked skills/artifacts/harnesses.
- Version history (read-only): `registry.list_skill_versions`,
  `registry.get_skill_version`, and `registry.get_active_skill_version` read
  skill version records; `registry.list_agent_versions` and
  `registry.get_active_agent_version` read agent version records. Lists are
  chronological (version ascending); missing versions return
  `SKILL_VERSION_NOT_FOUND`/`SKILL_ACTIVE_VERSION_NOT_FOUND`/
  `AGENT_ACTIVE_VERSION_NOT_FOUND`; configured read gates apply; no writes.
- Time-aware reads (read-only): `registry.list_commits`/`get_commit`,
  `registry.list_refs`/`get_ref`, `registry.list_ref_history`,
  `registry.list_tags`/`get_tag`,
  `registry.list_workspaces`/`get_workspace`/`list_workspace_history`,
  `registry.list_artifact_manifests`/
  `get_artifact_manifest`, `registry.list_retention_roots`,
  `registry.analyze_retention_root`, `registry.preview_gc_plan`,
  `registry.list_gc_jobs`, `registry.get_gc_job`, and
  `registry.list_gc_job_executions` expose temporal navigation,
  manifest/GC job details, GC execution history, and planning reads (optional
  ISO-like `valid_at` / `transaction_as_of` filters). Missing entities return
  `COMMIT_NOT_FOUND`/`REF_NOT_FOUND`/`TAG_NOT_FOUND`/`WORKSPACE_NOT_FOUND`/
  `RETENTION_ROOT_NOT_FOUND`/`ARTIFACT_MANIFEST_NOT_FOUND`/`GC_JOB_NOT_FOUND`;
  no writes, job execution/replanning, workspace lifecycle transitions, ref
  moves, or draft creation.

Check the metadata: does it do what you need? Is there an active version?

### 3. Load and verify bytes
Fetch the real implementation bytes and make them prove themselves.
- `registry.get_artifact` — fetch an artifact (content-addressed file) by sha256/URN. The response re-hashes the bytes; treat `digest_verified: false` as untrusted.
- `registry.get_artifact_retention` — read-only WORM immutability report by sha256 or artifact_urn (`sha256`, `present`, `object_lock` mode/retention/legal-hold or null on non-WORM backends, and `immutability_enforced`); missing artifacts return `REGISTRY_ARTIFACT_NOT_FOUND`; no writes.

### 4. Trust
Verify the publication before relying on the artifact.
- `registry.verify_publication` — envelope digests, frozen-envelope artifact, detached signatures, and transparency proofs for a version. Treat anything other than `verification_status: verified` as untrusted.
- `registry.get_attestations` — build provenance and SBOM attestations attached to the version.
- `registry.get_provenance` — PROV-O provenance chain and audit replay.
- Graph subgraph (read-only): `registry.get_graph_subgraph` returns the
  bounded deterministic node/edge projection rooted at `root_urn` (depth
  1..5, default 3); operator-only webhook configuration/delivery and
  usage-feedback entities and relation edges are excluded, missing or
  operator-only roots return `GRAPH_ROOT_NOT_FOUND`, and reading never writes.
- Ontology governance (read-only advisory): `registry.get_ontology_current` /
  `registry.get_ontology_drift` expose fail-closed current declarations and
  drift reports; `registry.get_ontology_impact` and
  `registry.get_published_ontology_impact` surface advisory impact views from
  exact certification/validation evidence without triggering recertification,
  certification, validation, or inferring a latest report.
- Policy and ontology packages (read-only): `registry.list_policy_packages`
  and `registry.get_policy_package` inspect registered policy packages
  (normalized gates are `null` when the envelope is unreadable; missing
  packages return `POLICY_PACKAGE_NOT_FOUND`); `registry.simulate_policy_package`
  dry-runs one exact policy against 1–25 publication URNs with per-target
  verdicts/violations and zero lifecycle side effects (missing policies return
  `POLICY_PACKAGE_NOT_FOUND`); `registry.list_ontology_packages`
  and `registry.get_ontology_package` inspect ontology packages with
  lineage/kind/format/canonical RDF digest (missing packages return
  `ONTOLOGY_PACKAGE_NOT_FOUND`). No writes, gate execution, currency
  inference, or recertification.
- De facto vocabulary (read-only): `registry.list_de_facto_terms` lists
  vocabulary terms sorted by term with optional exact status filter
  (`candidate`/`promoted`/`rejected`); `registry.get_de_facto_terms_analysis`
  returns advisory corpus-mining totals, per-term bound/unbound ontology
  versions, and per-ontology stats with optional exact `ontology_version`
  filter. No writes, candidate recording, review/promotion, or ontology
  mutation.
- Gate hints (read-only): `registry.get_skill_gate_hints` and
  `registry.get_agent_gate_hints` return a non-throwing mirror of bound-policy
  publish/certify gates for one exact version (gate applicability, satisfaction,
  reasons, and `would_publish`/`would_certify`; missing versions return
  `SKILL_VERSION_NOT_FOUND`/`AGENT_VERSION_NOT_FOUND`). No publishing,
  certifying, gate execution, or writes.
- Pending reviews (read-only): `registry.list_pending_reviews` returns
  validated/published versions whose review status is not approved, sorted by
  publication URN, with entity type, logical key, lifecycle/review status, and
  optional policy version. Reading never decides reviews, changes lifecycle
  state, evaluates gates, or writes.
- Usage and reliability feedback (read-only): `registry.get_usage_signal`
  returns aggregate deployment-local counts/timestamps for exactly one
  `publication_urn` or `artifact_sha256` (`usage: null` when unrecorded; no
  identities); `registry.get_usage_feedback` returns the advisory 30/90-day
  reliability summary for one exact `publication_urn` (privacy-suppressed
  environment buckets, advisory recertification posture; missing versions
  return `USAGE_FEEDBACK_PUBLICATION_NOT_FOUND`). No writes; feedback is never
  read by trust ranking or gates.
- Threat-intel advisories (read-only): `registry.list_advisories` lists
  recorded advisories newest-ingest-first with optional limit/offset;
  `registry.get_advisory` returns one advisory by exact `advisory_id` with
  signature verification state and matched publications/outcomes. Missing
  advisories return `ADVISORY_NOT_FOUND`; no ingest or enforce writes.
- Task lineage (read-only): `registry.list_tasks` returns lifecycle tasks
  newest-first with optional operation/skill/agent filters and pagination
  (list rows have empty lineage arrays); `registry.get_task` returns task
  detail with actors/roles and used evidence. Missing tasks return
  `TASK_NOT_FOUND`; no writes.
- Operator attention (read-only, fail-soft): `registry.get_attention` surfaces
  trust-root, recertification, ontology governance, pending-review, advisory,
  and transparency attention items with optional `category`/`severity`/
  `expiring_within_days` filters; nothing is written, gated, or recertified.
- Trusted public-key records (read-only): `registry.list_public_keys` lists
  trusted public keys with optional `limit` (1..500) and `offset` pagination
  (key URN, `key_ref`, algorithm, optional trust status/owner);
  `registry.get_public_key` returns one key's graph-node record and linked
  artifact references by exact `key_ref`. Missing keys return
  `PUBLIC_KEY_NOT_FOUND`; no writes or key mutations.
- Trust-root rotation posture (read-only): `registry.get_trust_root_posture`
  reports key windows, rotation chain evidence, and the
  expiring/expired/revoked/superseded attention list with optional
  `expiring_within_days` (1..365); no writes, gates, or secrets.
- Cross-log witness coverage (read-only): `registry.get_witness_coverage`
  reports per-log/total checkpoints witnessed from cryptographic evidence,
  recency, and cross-log totals; optional boolean `include_scoring` adds
  advisory deterministic scoring that nothing in validation, quorum, or
  gating reads.
- Governance event feed (read-only): `registry.list_events` returns lifecycle
  governance events newest-first (or ascending with `after_position`) with
  optional exact `event_type`/`publication_urn`/`logical_key` filters,
  inclusive `since`/`until` bounds on newest-first reads (not applied with
  `after_position`), `limit` 1..200, and Merkle positions; no writes and SSE
  remains API-only.
- Governance log inspection (read-only): `registry.get_governance_log`
  returns internal governance Merkle log state/leaves;
  `registry.get_governance_log_proof` returns a leaf inclusion proof (missing
  leaves return `GOVERNANCE_LOG_LEAF_NOT_FOUND`); and
  `registry.get_governance_log_replay` recomputes the root and reports
  `consistent`. No writes.
- Governance transparency comparison (read-only):
  `registry.get_governance_transparency_comparison` reports whether every
  internal governance event is anchored in the companion transparency log
  (`consistent`/`companion_empty`/`divergent`); a missing companion returns an
  explicit `TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED` tool error (the API
  returns 409).
- Transparency log inspection (read-only): `registry.list_transparency_logs`
  lists logs with optional pagination; `registry.get_transparency_log` returns
  details/checkpoints/witnesses/gossip; `registry.get_transparency_log_verification`
  returns the re-verified verdict including witness checks and disagreements;
  `registry.get_transparency_log_timeline` returns the chronological timeline.
  Missing logs return `TRANSPARENCY_LOG_NOT_FOUND`; no writes.
- Recertification/revalidation inspection (read-only):
  `registry.get_recertification_queue` returns the freshness-derived
  due/approaching queue with optional state/entity_type/limit/offset filters;
  `registry.list_revalidation_jobs` and `registry.get_revalidation_job` expose
  durable job records (missing jobs return `REVALIDATION_JOB_NOT_FOUND`). No
  writes, job execution, or automatic recertification.
- TUF metadata (read-only): `registry.get_tuf_status` reports root/targets
  plus optional snapshot/timestamp/mirrors/delegated posture
  (`consistent_snapshot`, `delegated_targets`, optional `mirrors`, and
  validity including `mirrors_valid`); `registry.get_tuf_metadata` returns
  digest-verified details and the exact JSON document for `root`, `targets`,
  `snapshot`, `timestamp`, or `mirrors` (delegated targets metadata uses
  `role: "targets"` plus optional `role_name`; `mirrors` is reserved from
  delegated role names);
  `registry.get_tuf_target_content` returns digest-verified target content
  (repository_id, target_path, signed target_sha256, byte length, parsed JSON
  document; canonical relative target paths of 1–16 safe segments/total at most
  512 ASCII characters; obeying path scopes/terminating delegation rules;
  missing targets return `TUF_TARGET_NOT_FOUND`); `registry.verify_tuf_target` returns the
  opt-in target verification verdict for one canonical relative target path
  (1–16 safe segments, total at most 512 ASCII characters; including
  `targets_role`; requiring the full snapshot/timestamp chain when the root
  declares those roles). Disabled or unbootstrapped TUF repositories fail
  explicitly; TUF writes (bootstrap/root/targets/delegated/snapshot/timestamp)
  stay API-only. The local operator CLI (`registry-operator tuf staged
  check|stage|apply|status|discard|prune`) provides a bounded local staged
  updater with immutable `.tuf-generations/<generation_id>/` generations,
  lock/journal recovery, high-water checks, explicit bounded old-generation
  pruning with lineage retention/dry-run, and non-atomic remote client-state
  publication;
  the checked-in `python-tuf` interoperability fixture corpus lives under
  `security/tuf-interop-vectors/`; standard external-updater compatibility is
  implemented with a separate four-role Ed25519 fixture exercised by the real
  `python-tuf 7.0.1` and `go-tuf/v2 v2.6.0` updaters, a P-384/RSA-PSS
  standard-canonical PEM-key fixture, and a TAP21 ML-DSA fixture exercised by
  `python-tuf 7.0.1`, standard-client-safe `signet.mirrors_role`
  extended mirrors authorization, literal multi-segment repository layout
  target URLs, and read-only `status.external_updater` posture/blockers (legacy
  top-level `roles.mirrors`, unsupported key algorithms, and JCS-only PEM
  signed bytes block standard clients—Ed25519, ECDSA P-384, RSA-PSS SHA-256,
  and TAP21 `ml-dsa/ml-dsa-{44,65,87}/1` are supported, with ECDSA P-256
  intentionally excluded as legacy Signet-profile only; classical metadata
  requires `TUF_REQUIRE_PQC=false`; full updater feature parity remains
  bounded). Online timestamp renewal (`tuf timestamp renew`, API
  `POST /v1/tuf/repositories/{id}/timestamp/renew`) is opt-in through an
  external `signet-tuf-signer-v1` signer seam; private keys stay outside the
  registry and signer output is re-verified against trusted root keys/PQC;
  optional Helm/Cloudflare schedulers are disabled by default and status
  exposes read-only timestamp/snapshot `expiry_posture` warnings.
- Validation evidence: `registry.get_skill` / `registry.get_agent` list the
  version's `governance_artifacts`; the `validation_report` entries linked via
  `sg:validatedBy` are machine-readable reports of the W3C SHACL execution
  that gated publication — `validator: shacl-v1`, the engine identity,
  `conforms`, and per-layer violations (graph shape + policy, with
  `shapes_format`/`shapes_sha256` fingerprints). Fetch one by its `sha256`
  with `registry.get_artifact` if you need the per-layer detail.

Check: is the version `certified` (not just `draft`/`published`) — and
`validation_status: passed`? Validation executes W3C SHACL over the
publication graph; `Violation`-severity results (graph-shape or policy
layer) block publication, so a certified version passed those checks. Are
the verification verdicts clean (frozen-envelope digest match, signatures
valid)?
Advisory signals (for example LLM scorecards in the validation report) are
evidence only — they never gate publication, so treat them as hints, not
verdicts.
If trust signals are missing, or the version is deprecated/revoked (some
environments deny revoked reads outright), do not use it — surface that to
the human instead.

### 5. Use
Only after discover → inspect → load → trust:
- Apply the loaded skill/agent content to your task.
- Cite the `skill_key`/`agent_key` and version you used so the human can trace it.

## Recertify
Certification is not permanent. If you rely on a skill long-term, note that it
may need recertification (versions can be deprecated, revoked, or superseded).
Re-run the trust step when a skill changes.

## Tools reference (read-only)
- `registry.search`
- `registry.list_agents` / `registry.get_agent`
- `registry.list_agent_versions` / `registry.get_active_agent_version`
- `registry.list_skills` / `registry.get_skill`
- `registry.list_skill_versions` / `registry.get_skill_version` / `registry.get_active_skill_version`
- `registry.get_skill_gate_hints`
- `registry.get_agent_gate_hints`
- `registry.get_artifact`
- `registry.get_artifact_retention`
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
- `registry.get_provenance`
- `registry.get_graph_subgraph`
- `registry.list_commits` / `registry.get_commit`
- `registry.list_refs` / `registry.get_ref`
- `registry.list_ref_history`
- `registry.list_tags` / `registry.get_tag`
- `registry.list_workspaces` / `registry.get_workspace`
- `registry.list_workspace_history`
- `registry.list_artifact_manifests`
- `registry.get_artifact_manifest`
- `registry.list_retention_roots`
- `registry.analyze_retention_root`
- `registry.preview_gc_plan`
- `registry.list_gc_jobs`
- `registry.list_gc_job_executions`
- `registry.get_gc_job`
- `registry.list_tasks`
- `registry.get_task`
- `registry.get_ontology_current`
- `registry.get_ontology_drift`
- `registry.get_ontology_impact`
- `registry.get_published_ontology_impact`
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

The MCP gateway is a read-only trust surface. It does not publish, certify,
revoke, or supersede registry state — those go through the management-plane API
(`service/api`) with operator credentials, not from agent workflows.

## Output checklist
- [ ] Searched the registry before writing anything new
- [ ] Inspected the candidate's metadata and active version
- [ ] Loaded the real artifact bytes
- [ ] Verified certification status and provenance chain
- [ ] Cited the skill/agent key and version used
