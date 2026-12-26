# Signet

<p align="center">
  <img src="docs/images/signet-lockup.png" alt="Signet — the seal of approval for agents and skills" width="720">
</p>

<a href="https://github.com/therandomsecurityguy/signet/actions/workflows/test.yml"><img src="https://github.com/therandomsecurityguy/signet/actions/workflows/test.yml/badge.svg" alt="CI"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/License-BSD_3--Clause-blue.svg" alt="BSD 3-Clause"></a>
<a href="https://nodejs.org"><img src="https://img.shields.io/badge/Node.js-24-339933.svg" alt="Node.js 24"></a>
<a href="https://www.typescriptlang.org"><img src="https://img.shields.io/badge/TypeScript-3178C6.svg?logo=typescript&logoColor=white" alt="TypeScript"></a>

**The seal of approval for agents and skills.**

Signet is a graph-first **semantic governance system** for autonomous
agents and computational skills. Most registries are catalogs: metadata
in, search out. Signet governs *meaning, release state, and evidence* —
and stamps every trusted publication with the proof to back it up.

What makes it different:

- **Logical identity ≠ publication snapshot.** Durable `AGENT`/`SKILL`
  identities are separated from immutable `AGENT_VERSION`/`SKILL_VERSION`
  snapshots, with real lifecycle semantics: supersession, revocation,
  archival.
- **Five-layer validation, not single approval.** Every version passes
  W3C SHACL graph-shape and policy validation, ontology validation,
  advisory LLM semantic analysis, and human review before it can be
  certified — with machine-readable evidence stored at each layer.
- **Cryptographic trust, not vibes.** Publication envelopes are
  canonicalized twice — operational JSON (RFC 8785 JCS) and semantic RDF
  (RDFC-1.0) — digested, and signed with detached signatures verified
  against trusted keys. Tampering is detected, not hoped away.
- **Transparency-logged governance.** Every lifecycle operation emits a
  canonical governance event into an append-only Merkle log with
  inclusion proofs and verifier replay; events anchor to a Tessera-backed
  external transparency log with checkpoints, witnesses, quorum, and
  split-view detection.
- **Dual ontologies.** Normative `registry_shape` and `skill_area`
  ontology packages govern what claims are publishable; unmapped claims
  are captured as de facto vocabulary candidates and promoted only
  through human review.
- **Certification is a pipeline, not a flag.** Versions move through
  `draft → validated → published → certified` (with `rejected`,
  `deprecated`, `revoked`, `archived`) with evidence requirements and
  policy/ontology binding at each stage.
- **Provenance you can replay.** PROV-O modeling links every snapshot to
  the activities, agents, policies, and ontologies that produced it —
  with traversal and audit-replay endpoints.

Signet is valuable when humans and AI agents can:
- discover useful capabilities quickly
- load the real implementation artifacts
- understand provenance and trust
- use approved data and process skills safely

### Why this exists

Inside the company, useful agent files, skills, runbooks, and process knowledge tend to proliferate faster than governance.

That creates three problems:
- people do not know what already exists
- agents cannot tell which artifacts are current and trustworthy
- operational knowledge becomes stale or duplicated

Signet is the answer we are building:
- metadata that is discoverable
- artifacts that are linked and loadable
- lifecycle and certification signals that make trust visible
- MCP and API planes that let humans and agents use the same source of truth

### Trust model

This project is not only about metadata.

It is about:
- discoverability
- artifact availability
- provenance
- currentness
- certification
- operator confidence

The skill happy path should be:
1. discover
2. inspect
3. load
4. trust
5. use
6. certify
7. recertify

See:
- `docs/governance-model.md`
- `docs/artifact-storage.md`

### Implemented now

Publication and lifecycle:
- lifecycle-aware publication for skills **and** agents with full parity
- certification state machine: `draft`, `validated`, `rejected`,
  `published`, `certified`, `deprecated`, `revoked`, `archived`
- deterministic draft rejection with recorded validation failures
- supersession guards (revoked snapshots are never superseded)
- certification bound to concrete policy and ontology versions, with
  optional expiry
- publication envelopes with detached signatures (outside the canonical
  payload), provenance/revocation/supersession references, and
  multi-algorithm cryptographic verification
- authenticated/audited writes
- read-only skill/agent version history inspection (`GET /v1/skills/{skillKey}/versions`,
  `/versions/{version}`, `/active`, `GET /v1/agents/{agentKey}/versions`, `/active`)
  with chronological ascending detail records, linked artifacts, governance
  artifacts, and optional freshness, exposed through MCP
  `registry.list_skill_versions`/`registry.get_skill_version`/`registry.get_active_skill_version`/`registry.list_agent_versions`/`registry.get_active_agent_version`,
  TS/Python SDK version read methods, and CLI `skill-versions list|get|active` /
  `agent-versions list|active` (missing versions fail explicitly; no writes)
- read-only time-aware navigation and planning reads (`GET /v1/time-aware/commits`,
  `/commits/{commitId}`, `/refs`, `/refs/{refName}`, `/tags`, `/tags/{tagName}`,
  `/workspaces`, `/workspaces/{workspaceId}`, `/manifests`, `/retention-roots`,
  `/retention-roots/{rootId}/analysis`, `/retention-roots/{rootId}/gc-plan`,
  `/gc-jobs`): temporal `valid_at`/`transaction_as_of` filters, navigation
  details, retention-root reachability analysis, GC plan preview, and GC job
  summaries, exposed through MCP `registry.list_commits`/`registry.get_commit`/
  `registry.list_refs`/`registry.get_ref`/`registry.list_tags`/`registry.get_tag`/
  `registry.list_workspaces`/`registry.get_workspace`/`registry.list_artifact_manifests`/
  `registry.list_retention_roots`/`registry.analyze_retention_root`/
  `registry.preview_gc_plan`/`registry.list_gc_jobs` (MCP mirrors the API
  `TIME_AWARE_*` graph/CAS configuration), TS/Python SDK time-aware read
  methods, CLI `time-aware ...` subcommands, and the anonymous read-only
  webapp pages `/time-aware` (commits/refs/tags/workspaces lists and exact
  details) and `/retention` (manifests, retention roots, root reachability
  analysis, GC plan preview, and GC job summaries) (no create, execute,
  delete, or draft writes)
- opt-in Signet TUF-style root/targets metadata with threshold roles and
  PQC-required threshold enforcement by default (`TUF_REQUIRE_PQC`/
  `requirePqc`/`require_pqc` default true; explicit classical opt-outs false or
  CLI `--allow-classical`; valid ML-DSA-65 signatures alone must meet every
  role threshold, including old-root rotation),
  optional paired snapshot/timestamp roles (full root→targets→snapshot→timestamp
  chain required for target reads/verification when configured), optional
  root-authorized mirrors metadata (bounded mirror entries, root-bound
  `mirrors_valid` posture, invalidation after root rotation), optional
  `consistent_snapshot` repository layout filenames (version-prefixed metadata
  including timestamp copies and hash-prefixed targets; downgrade refused;
  `timestamp.json` remains the latest entry), bounded delegated targets
  metadata (delegation keys/thresholds, path or path-hash-prefix scopes, nested
  roles, terminating semantics, exact snapshot bindings), digest-pinned
  bootstrap, immutable versions, automatic terminal revocation of target
  publications no longer selected by TUF pre-order target resolution (with
  lifecycle revoke scope + namespace authority and durable pending intents),
  exact frozen-publication target binding, API-only audited writes, and
  read-only inspection surfaces over the same
  core: MCP tools (`registry.get_tuf_status`, `registry.get_tuf_metadata`,
  `registry.get_tuf_target_content`, `registry.verify_tuf_target`), TS/Python
  SDK reads, `registry-operator tuf status|metadata|target-content|verify-target`,
  the anonymous read-only webapp page `/tuf` (local validation, fail-closed
  `Content-Digest` verification for raw reads), offline
  `registry-operator verify
  tuf-root|tuf-snapshot|tuf-timestamp|tuf-targets|tuf-mirrors` metadata
  verification (including `--delegated-role name=file`, optional
  `--previous-delegated-role name=file`, optional `--previous-mirrors file`, and
  optional `--select-kind metadata|target --select-path <path>`), and
  TypeScript/Python SDK offline TUF helpers
  (`verifyTufRootMetadata`/`verifyTufSnapshotMetadata`/
  `verifyTufTimestampMetadata`/`verifyTufTargetsMetadata`/
  `verifyTufMirrorsMetadata`, `verify_tuf_root_metadata`/
  `verify_tuf_snapshot_metadata`/`verify_tuf_timestamp_metadata`/
  `verify_tuf_targets_metadata`/`verify_tuf_mirrors_metadata`,
  `selectTufMirrorCandidates`/`select_tuf_mirror_candidates`, including
  standalone snapshot/timestamp verification plus consistent-snapshot
  downgrade, snapshot/timestamp chain, delegated targets, mirrors verification,
  ordered mirror candidate selection with optional previous progression, and
  bounded single-resource mirror fetch (`fetchTufMirrorResource`/
  `fetch_tuf_mirror_resource`, `registry-operator tuf fetch`) with redirect
  refusal, size/timeout caps, and optional expected length/SHA-256, plus
  bounded verified metadata bundle sync (`fetchTufVerifiedMetadata`/
  `fetch_tuf_verified_metadata`, `registry-operator tuf sync-metadata`)
  fetching/verifying timestamp/snapshot/targets/delegated metadata under a
  shared fetch timeout budget, bounded verified target fetch
  (`fetchTufVerifiedTarget`/`fetch_tuf_verified_target`, `registry-operator tuf
  fetch-target`) resolving top-level/delegated targets and downloading verified
  content under a shared metadata-sync + target budget, bounded multi-target
  verified fetch with atomic directory installation
  (`fetchTufVerifiedTargets`/`fetch_tuf_verified_targets`, `registry-operator
  tuf fetch-targets`; shared fetch-attempt budget, per-target mirror selection
  crypto outside fetch calls not metered), bounded verified root update
  (`fetchTufVerifiedRootUpdate`/`fetch_tuf_verified_root_update`,
  `registry-operator tuf update-root`) advancing the pinned root through a
  bounded next-version chain with dual-threshold/version/expiry/downgrade
  checks and legacy 400/404 versioned fallback, bounded client refresh across
  root rotation (`refreshTufClient`/`refresh_tuf_client`,
  `registry-operator tuf refresh`; root update → per-root reissued/auto-fetched
  mirrors verification across multi-root chains → metadata sync → new state
  under one shared fetch-attempt timeout, CLI atomic
  root/mirrors/metadata/state writes), and bounded local client state
  persistence (`createTufClientState`/`parseTufClientState`/
  `serializeTufClientState`/`tufClientStatePreviousInputs` and Python
  `create_tuf_client_state`/`parse_tuf_client_state`/
  `serialize_tuf_client_state`/`tuf_client_state_previous_inputs`, plus
  `--state <file>` on `tuf sync-metadata`/`tuf fetch-target`/`tuf
  fetch-targets`; caller-managed local state, structural validation only, not
  cryptographically authenticated), and bounded target install inventory
  (`createTufInstallState`/`parseTufInstallState`/`serializeTufInstallState`
  and Python `create_tuf_install_state`/`parse_tuf_install_state`/
  `serialize_tuf_install_state`, plus `--install-state <file>` on
  `tuf fetch-targets`; bounded deterministic entries with per-entry root/target
  verification context, merge preserving unrequested entries, structural
  validation only, max 256 entries; target pruning is a separate explicit
  command), bounded read-only installed-target verification
  (`verifyTufInstallState`/`verify_tuf_install_state`, `registry-operator tuf
  verify-installed-targets`; hashes caller-supplied bytes or bounded regular
  files under `--output-dir` against recorded length/SHA-256 without
  writes/deletion), and bounded explicit-target installed-target pruning
  (`pruneTufInstallState`/`prune_tuf_install_state` pure in-memory state-entry
  removal; `registry-operator tuf prune-installed-targets [--dry-run]` verifies
  selected recorded files, permits missing state-only removal, stages and
  re-verifies file backups, commits state, and rolls back best-effort on
  failure; unrecorded files are never scanned/deleted by recorded-target pruning), and bounded
  read-only installed-directory reconciliation scanning (`registry-operator
  tuf scan-installed-targets`; entry-capped non-recursive top-level scan,
  recorded-target verification with the same bounded inspection, sorted
  unrecorded `file`/`directory`/`symlink`/`other` entries reported without
  reading content, zero writes/deletions/network, report-only), and bounded
  explicit unrecorded regular-file pruning (`registry-operator tuf
  prune-unrecorded-targets [--dry-run]`; deletes only exact named unrecorded
  regular files validated by the scan rule, never edits install state or
  touches recorded/directory/symlink entries, backup identity verification with
  best-effort rollback; no automatic/wildcard/recursive deletion), and bounded
  explicit unrecorded entry pruning (`registry-operator tuf
  prune-unrecorded-entries [--allow-non-empty-directory] [--allow-special-file]
  [--dry-run]`; exact named unrecorded regular files, symlinks, and empty
  directories including non-target-grammar names, with explicit opt-ins for
  recursive removal of selected non-empty directory trees after identity
  verification with nested symlinks unlinked not followed and for
  identity-verified special FIFO/socket/device unlink; default recorded/missing/
  non-empty-directory/special-file/unreadable selections abort all changes,
  state unchanged, file/symlink content never read, backup identity
  verification with best-effort rollback; no automatic/wildcard deletion or
  unflagged recursive/special-file removal);
  `docs/tuf-metadata.md`; bounded profile, not full TUF; no signing-key custody
  or background timestamp/update scheduler)
- opt-in writer-isolated namespaces for every skill/agent mutation, with
  immutable logical-root ownership outside signed payloads, legacy `global`
  compatibility, and unchanged anonymous public reads; see `docs/namespaces.md`

Canonicalization and signatures:
- RFC 8785 (JCS) canonical JSON for publication envelopes and governance
  events, with per-publication `canonicalization_algorithm` and legacy
  fallback
- canonical RDF (RDFC-1.0) projection of publication graphs with semantic
  digests recorded at publish and certify
- frozen publication envelope artifacts at publish, CAS digest verification on
  every read (`warn` by default, `enforce` opt-in), and explicit live-drift
  reporting in publication verification
- HTTP artifact byte access (`GET|HEAD /v1/artifacts/{sha256}`) with
  `Content-Digest`, strong `ETag` + immutable caching with verified
  `If-None-Match` 304s, and fail-closed verification (unverified bytes are
  never transported)
- DSSE/in-toto attestation ingestion (`POST /v1/attestations`) with PAE
  signature verification against trusted keys, subject binding to publication
  artifacts, `sg:attestedBy` evidence links, and aggregates in publication
  verification; read-only inspection via MCP `registry.get_attestations` and
  the anonymous webapp page `/attestations`
- policy-driven trust gates: `require_validation` at publish and
  `require_signature` / `require_trusted_publisher` / `require_build_provenance`
  / `require_sbom` / `require_pqc_signature` at certification, evaluated
  against verified signatures and DSSE attestations (the PQC gate demands a
  verified trusted-key ML-DSA-65 signature; keyless signatures do not
  satisfy it); `required_ontology_version` additionally pins certify and
  recertify to the publication's already-validated skill-area ontology
  package, recording its package and semantic digests in certification evidence
- verify-then-load consumer contract: SDK verification helpers
  (`verifyEnvelopeSignatures`, `verifyDetachedSignature`,
  `verifyRfc6962InclusionProof`, `fetchArtifact` with local re-hashing in
  `@signet-registry/sdk`, plus the Python `signet-registry` SDK with the
  same verdict semantics) and
  `registry-operator verify publication|artifact`; see
  `docs/supply-chain-model.md`
- `signet.lock`: per-consumer pins of exact publications
  (`registry-operator lock --skill key[@v]`, also `--agent`) recording
  `{type, key, version, publication_urn, envelope_sha256, artifact
  sha256s}`, with `registry-operator verify lock` as a fail-closed doctor —
  missing/revoked/drifted/expired pins fail with a non-zero exit;
  deprecated and newer-active versions warn (fail under `--strict`); run in
  CI for repos and at session start for agents
- `registry-operator pull skill:foo[@2] --out .signet/skills/`: materialize
  verified bytes in one command — revocation, envelope digest (recomputed
  locally against the frozen publication anchor), detached signatures
  (trusted keys verified locally, keyless verdicts from the registry), and
  a local re-hash of every artifact are all checked **before anything is
  written**; writes the artifact files (named by source basename),
  `envelope.json` (the exact served frozen bytes), and a `manifest.json`
  integrity manifest; `--strict` additionally requires the full
  publication-verification contract (server-verified + a valid signature)
- `registry-operator ontology current|drift|impact|report-impact`: read-only,
  anonymous advisory ontology governance queries (operator-current
  declarations, drift reports, skill_area or registry_shape recertification
  impact queue and published validation-report impact) with JSON output
- `registry-operator graph subgraph --root-urn <urn> [--depth 1..5]`:
  read-only, anonymous bounded graph subgraph (deterministic sorted nodes and
  edges rooted at one URN; operator-only webhook configuration/delivery and
  usage-feedback entities excluded; missing roots fail with
  `GRAPH_ROOT_NOT_FOUND`) with JSON output and no writes
- `registry-operator artifact retention (--sha256 <hex> | --artifact-urn <urn>)`:
  read-only, anonymous per-artifact WORM immutability report (S3 Object Lock
  mode/retention/legal hold or null on non-WORM backends, and
  `immutability_enforced`; missing artifacts fail with `ARTIFACT_NOT_FOUND`)
  with JSON output and no writes
- `registry-operator skill-versions list --skill-key <key>` /
  `skill-versions get --skill-key <key> --version <n>` /
  `skill-versions active --skill-key <key>` and
  `agent-versions list --agent-key <key>` / `agent-versions active --agent-key <key>`:
  read-only, anonymous version history and active-version records (chronological
  ascending lists with linked artifacts, upstream versions/skills, governance
  artifacts, and optional freshness; missing versions fail with
  `SKILL_VERSION_NOT_FOUND`/`SKILL_ACTIVE_VERSION_NOT_FOUND`/`AGENT_ACTIVE_VERSION_NOT_FOUND`)
  with JSON output and no writes
- `registry-operator time-aware commits|refs|tags|workspaces list|get`,
  `manifests|retention-roots|gc-jobs list`, `retention-roots analysis|gc-plan`:
  read-only, anonymous time-aware reads over the `/v1/time-aware/*` GETs
  (optional `--valid-at`/`--transaction-as-of` temporal filters, commit/base
  filters, commit-id/ref-name/tag-name/workspace-id/root-id detail and
  analysis selectors; missing entities fail explicitly) with JSON output and no
  writes
- `registry-operator trust-root keys [--limit 1..500] [--offset >=0]` and
  `registry-operator trust-root key --key-ref <ref>`: read-only, anonymous
  trusted public-key records (paginated summaries and exact-reference detail
  with linked artifact references; missing keys fail with
  `PUBLIC_KEY_NOT_FOUND`) with JSON output and no writes
- `registry-operator trust-root posture [--expiring-within-days 1..365]`:
  read-only, anonymous trust-root rotation posture (key windows, rotation
  chain evidence, expiring/expired/revoked/superseded attention list) with
  JSON output and no writes
- `registry-operator transparency coverage [--include-scoring]`: read-only,
  anonymous cross-log witness coverage from cryptographic evidence (per-log
  and total checkpoints witnessed, recency, cross-log totals) with optional
  advisory deterministic trust scoring and no writes
- `registry-operator transparency comparison`: read-only, anonymous
  governance-log/companion-log anchoring comparison (`consistent` /
  `companion_empty` / `divergent`) with JSON output and no writes
- `registry-operator advisories list [--limit <n>] [--offset >=0]` and
  `registry-operator advisories get --advisory-id <id>`: read-only, anonymous
  threat-intel advisory record reads (list with pagination; detail with
  signature verification state and matched publications/outcomes) with JSON
  output, explicit `ADVISORY_NOT_FOUND` failures, and no writes
- `registry-operator policy-packages list` and
  `registry-operator policy-packages get --policy-version <version>`:
  read-only, anonymous policy package reads (normalized gates including
  `null` for unreadable envelopes; no writes or gate execution) with JSON
  output and explicit `POLICY_PACKAGE_NOT_FOUND` failures
- `registry-operator policy-packages simulate --policy-version <version> --publication-urn <urn> [--publication-urn <urn> ...] --api-token <token>`:
  dry-run a registered policy against 1–25 publication URNs (per-target
  conformity/failures/violations and policy layer resolution; zero lifecycle
  side effects; requires an authenticated `policies:write` principal)
- `registry-operator ontology-packages list` and
  `registry-operator ontology-packages get --ontology-version <version>`:
  read-only, anonymous ontology package reads (kind/format, canonical RDF
  digest, supersession lineage) with JSON output and explicit
  `ONTOLOGY_PACKAGE_NOT_FOUND` failures; no writes, currency inference, or
  recertification
- `registry-operator de-facto-terms list [--status candidate|promoted|rejected]`
  and `registry-operator de-facto-terms analysis [--ontology-version <version>]`:
  read-only, anonymous de facto vocabulary reads (sorted terms with review/
  promotion state; advisory corpus mining totals, per-term occurrences, and
  per-ontology drift stats) with JSON output and no writes, candidate
  recording, review, promotion, or ontology mutation
- `registry-operator usage-signals get (--publication-urn <urn> | --artifact-sha256 <hex>)`:
  read-only, anonymous aggregate deployment-local usage counts/timestamps for
  exactly one target (`usage: null` when unrecorded; no identities and no
  writes)
- `registry-operator usage-feedback get --publication-urn <urn> [--window-days 30|90]`:
  read-only, anonymous advisory consumer reliability summary (bounded 30/90-day
  counts, privacy-suppressed environment buckets, advisory recertification
  posture; explicit `USAGE_FEEDBACK_PUBLICATION_NOT_FOUND` failure; no actor
  identities and no writes)
- `registry-operator reviews pending`: read-only, anonymous pending human-review
  queue (validated/published versions not approved, sorted by publication URN,
  with lifecycle/review status and optional policy version) with JSON output
  and no review decisions or writes
- `registry-operator gate-hints get (--skill <key> | --agent <key>) --version <n>`:
  read-only, anonymous non-throwing mirror of policy-driven publish/certify
  gates (applicable/satisfied/reason per gate, `would_publish`/`would_certify`)
  with JSON output, explicit missing-version failures, and no writes or gate
  execution
- `registry-operator events list [--event-type <type>] [--publication-urn <urn>] [--logical-key <key>] [--since <iso>] [--until <iso>] [--after-position >=0] [--limit 1..200]`:
  read-only, anonymous governance event feed reads (newest-first, or ascending
  with `--after-position`; Merkle log positions and event artifact digests)
  with JSON output and no writes
- `registry-operator webhooks list [--limit 1..200] [--offset >=0] --api-token <token>`,
  `webhooks get --subscription-id <id> --api-token <token>`, and
  `webhooks deliveries --subscription-id <id> [--limit 1..200] [--offset >=0] --api-token <token>`:
  authenticated read-only inspection of webhook subscriptions/cursors and
  durable delivery history (GET-only; missing subscriptions fail with
  `WEBHOOK_SUBSCRIPTION_NOT_FOUND`; no HMAC secrets or mutations exposed)
  with JSON output
- `registry-operator tasks list|get --task-urn <urn>`: read-only, anonymous
  lifecycle task lineage reads (newest-first list with exact
  operation/skill/agent filters and pagination; detail with actors/roles and
  used evidence) with JSON output, explicit `TASK_NOT_FOUND` failures, and no
  writes
- `registry-operator governance-log state|proof --leaf-index <n>|replay`:
  read-only, anonymous internal governance Merkle log reads (log state,
  per-leaf RFC 6962 inclusion proof, replay root check) with JSON output,
  explicit `GOVERNANCE_LOG_LEAF_NOT_FOUND` failures, and no writes
- `registry-operator transparency logs|log|log-verification|log-timeline`:
  read-only, anonymous transparency log inspection (list with pagination,
  per-log details, verification verdict, and chronological timeline) with
  JSON output, explicit `TRANSPARENCY_LOG_NOT_FOUND` failures, and no writes
- `registry-operator tuf status|metadata|target-content|verify-target`:
  read-only, anonymous TUF inspection commands with local argument validation
  (`metadata --role root|targets|snapshot|timestamp|mirrors [--role-name <delegated-role>]`),
  local `Content-Digest` verification for raw reads, JSON output, and no TUF writes
- `registry-operator verify tuf-root|tuf-snapshot|tuf-timestamp|tuf-targets|tuf-mirrors`:
  offline local TUF metadata verification (root pins, old/new root thresholds,
  standalone root-bound snapshot/timestamp checks with optional binding and
  previous-version progression, consistent-snapshot downgrade checks, expiry,
  root binding, version progression, snapshot/timestamp chain checks,
  `--delegated-role name=file` delegated targets checks,
  `--previous-delegated-role name=file` delegated progression,
  `--previous-mirrors file` mirrors progression/replay, and
  `--select-kind metadata|target --select-path <path>` mirror candidate
  selection) with JSON verdicts and non-zero exits on failure
- `registry-operator tuf fetch`: bounded single-resource download from verified
  mirror candidates (redirect refusal, size/timeout caps, optional expected
  length/SHA-256, local `--output` written only on success, JSON summary)
- `registry-operator tuf update-root`: bounded verified root update chain
  (pinned current root → next-version root documents via verified mirrors,
  dual-threshold/version/expiry/downgrade verification per step, consistent
  snapshot `<n>.root.json` chain with next-version 404 end detection, legacy
  `root.json` step with 400/404 versioned fallback, max-updates/timeout bounds,
  final root written to `--output` only on success without overwriting inputs,
  byte-stripped JSON summary)
- `registry-operator tuf refresh`: bounded client refresh across root rotation
  (root update → per-root reissued mirrors verification via `--updated-mirrors`
  for the final step or automatic next-version mirrors fetch for each applied
  root, including reachable multi-root chains → metadata sync → new state under one
  shared fetch-attempt timeout; writes final root to `--root-output`, final
  verified mirrors metadata to `--mirrors-output`, metadata files into
  `--output-dir`, and optional `--state` atomically with best-effort rollback;
  rejects output/state collisions with inputs or each other before network and
  metadata output collisions before writing; byte-stripped JSON summary; no
  target/install writes)
- `registry-operator tuf sync-metadata`: verified metadata bundle sync
  (pinned root → timestamp → snapshot → targets → snapshot-bound delegated
  roles; shared fetch timeout budget; optional previous-metadata progression
  inputs or `--state <file>` caller-managed local client state; verified
  documents staged and renamed into `--output-dir` only on full success with
  rollback on write failure, without deleting unrelated files; state written
  atomically after success only)
- `registry-operator tuf fetch-target`: verified target download (verified
  metadata sync → top-level/pre-order delegated target resolution → hash-prefixed
  or legacy target fetch with signed length/SHA-256 checks; local `--output`
  written only on success; optional `--state <file>` local client state load
  and atomic write-back on success)
- `registry-operator tuf verify-installed-targets`: read-only local
  verification of installed target files against install-state length/SHA-256
  (regular-file and `--max-bytes` cap checks, per-target
  verified/missing/length_mismatch/digest_mismatch/too_large/not-regular
  verdicts and counts; no network, API token, writes, or deletion/pruning)
- `registry-operator tuf scan-installed-targets`: local read-only
  installed-directory reconciliation (same bounded verification of recorded
  targets, non-recursive top-level entry scan under `--max-entries` 1..4096
  default 1024, sorted unrecorded entries by kind without reading content,
  exits non-zero on recorded drift or unrecorded entries; no network/API token,
  writes, deletions, metadata re-auth, or unrecorded content reads)
- `registry-operator tuf prune-unrecorded-targets`: local explicit deletion of
  1..32 named unrecorded regular files that exactly match scan-classified
  top-level entries (recorded/missing/directory/symlink/unreadable selections
  abort all changes; `--dry-run` planned output; state never modified; backup
  identity verification and best-effort rollback; no network/API token, content
  reads, wildcard/automatic/recursive/symlink deletion, or crash-atomic
  transaction)
- `registry-operator tuf prune-unrecorded-entries`: local explicit deletion of
  1..32 unique named unrecorded entries under a bounded safe single-segment
  name grammar (1..255 UTF-8 bytes, not `.`/`..`, no `/`, `\`, or ASCII control
  characters, not starting with `--`, not ending with `.` or space, no `:`, and
  no Windows reserved device stems such as `CON`/`NUL`/`COM1`/`LPT1` including
  dot-suffixed forms; admits non-target-grammar names) that exactly match
  scan-classified top-level entries; supports regular files, symbolic links
  (without following/touching the target), and empty directories (checked
  non-recursively); explicit `--allow-non-empty-directory` opt-in permits
  selected non-empty directory trees (recursive removal after identity
  verification, nested symlinks unlinked not followed) and
  `--allow-special-file` permits selected FIFO/socket/device entries
  (identity-verified unlink); default recorded/missing/non-empty-directory/
  special-file/unreadable selections abort all changes; `--dry-run` planned
  output; state never modified; backup identity verification and best-effort
  rollback; no network/API token, wildcard/automatic or unflagged recursive/
  special-file deletion, file/symlink content reads, metadata re-auth, or
  crash-atomic transaction
- `registry-operator tuf prune-installed-targets`: local bounded pruning of
  1..32 explicitly selected recorded installed targets (same regular-file,
  no-follow/non-blocking, bounded read, and length/SHA-256 checks; missing
  files remove only state entries; any existing file failure aborts all
  changes; `--dry-run` plan-only; apply stages verified file backups, commits
  rewritten install state, best-effort rollback/cleanup; no network/API token,
  no scanning/deleting unrecorded files, no metadata/signature re-auth or
  crash-atomic transaction)
- `registry-operator tuf fetch-targets`: bounded verified multi-target fetch
  and atomic directory installation (1..32 unique safe target paths; one
  metadata sync; all paths resolved before downloads; sequential signed
  length/SHA-256-verified target fetches under one shared timeout budget;
  logical `<target-path>` files plus optional `--state` metadata cache and
  `--install-state` inventory staged and committed atomically only when every
  target succeeds; install inventory merges preserving unrequested entries
  (max 256, repository-bound, structural validation only; target pruning is
  separate via `tuf prune-installed-targets`); byte-stripped JSON summary;
  outputs/state/install state preserved on failure)
- read-only webapp ontology governance page (`GET /ontology-governance` in
  `service/webapp/knowledge-manager`): GET-query forms and panels over the
  same anonymous ontology governance GETs (operator-current declarations,
  drift, certified/deprecated impact queue, published validation-report
  impact); advisory only, no writes, gates, or automatic
  recertification/certification/validation
- read-only webapp trust-root posture page (`GET /trust-roots` in
  `service/webapp/knowledge-manager`): anonymous view over
  `GET /v1/public-keys/trust-root-posture` showing key status, ownership,
  validity windows, days until expiry, rotation chain links/evidence, and the
  expiring/expired/revoked/superseded attention list; optional
  `expiring_within_days` (1–365) validated locally with status 400 and no API
  call on invalid input; no key registration, rotation, revocation, or write
  controls; attention items in the `trust_roots` category link to `/trust-roots`
  and key references in the keys table link to `/public-keys?key_ref=...`
- read-only webapp trusted public-key records page (`GET /public-keys` in
  `service/webapp/knowledge-manager`): anonymous server-rendered view over
  `GET /v1/public-keys` and `GET /v1/public-keys/{keyRef}` with bounded
  paginated summaries and optional exact-reference detail showing public-key
  properties and linked artifact references; optional `key_ref` (up to 500
  characters) and list `limit` (1–500, default 100) / `offset` (>=0, default
  0) are validated locally with status 400 and no API call on invalid input;
  missing selected keys map to 404 while retaining the fetched key list; no
  key registration, rotation, revocation, or write controls
- read-only webapp policy and ontology packages page (`GET /packages` in
  `service/webapp/knowledge-manager`): anonymous server-rendered view over
  `GET /v1/policy-packages`, `GET /v1/policy-packages/{policyVersion}`,
  `GET /v1/ontology-packages`, and
  `GET /v1/ontology-packages/{ontologyVersion}` with sorted lists and optional
  exact-version detail showing normalized policy gates, shapes/ontology
  documents, package and canonical RDF digests, and ontology lineage; optional
  `policy_version` and `ontology_version` (up to 200 characters each) are
  validated locally with status 400 and no API call on invalid input; missing
  selected packages map to 404 while retaining the fetched lists and any
  successful selection; no package registration, mutation, gate execution, or
  write controls
- read-only webapp de facto vocabulary page (`GET /de-facto-terms` in
  `service/webapp/knowledge-manager`): anonymous server-rendered view over
  `GET /v1/de-facto-terms` and `GET /v1/de-facto-terms/analysis` with sorted
  term records (optional exact `status` filter) and advisory corpus analysis
  (optional exact `ontology_version` filter up to 200 characters); local
  validation returns status 400 with joined errors and no API call on invalid
  input; renders status/review/promotion metadata, example publications,
  analysis totals, candidate bound/unbound versions, and per-ontology stats
  linked to `/packages`; list/analysis failures fail soft per section while
  retaining successful sections; no candidate recording, review/promotion,
  ontology mutation, or write controls
- read-only webapp time-aware navigation page (`GET /time-aware` in
  `service/webapp/knowledge-manager`): anonymous server-rendered view over
  `GET /v1/time-aware/commits`, `/commits/{commitId}`, `/refs`,
  `/refs/{refName}`, `/tags`, `/tags/{tagName}`, `/workspaces`, and
  `/workspaces/{workspaceId}` with optional temporal filters (`valid_at`,
  `transaction_as_of`; ISO-like, up to 100 characters), list filters
  (`commit_urn`, `base_commit_urn`; up to 500), and exact detail selections
  (`commit_id`, `ref_name`, `tag_name`, `workspace_id`; up to 500); local
  validation returns status 400 with joined errors and no API call on invalid
  input; renders list tables with inspect links plus commit/ref/tag/workspace
  detail sections, with fail-soft sections retaining successful reads and
  clear links preserving other selections; no create, execute, or draft
  controls (manifest/retention-root/GC planning reads are on `/retention`)
- read-only webapp retention and GC planning page (`GET /retention` in
  `service/webapp/knowledge-manager`): anonymous server-rendered view over
  `GET /v1/time-aware/manifests`, `/retention-roots`,
  `/retention-roots/{rootId}/analysis`, `/retention-roots/{rootId}/gc-plan`,
  and `/gc-jobs`; lists manifests, retention roots with inspect-plan links, and
  GC jobs; optional `valid_at`/`transaction_as_of` (ISO-like, up to 100
  characters) and `root_id` (up to 500 characters) are validated locally with
  status 400 and no API call on invalid input; renders root reachability
  analysis and GC plan preview (protected/candidate items, reasons, blockers)
  with empty states and clear links preserving temporal filters; fail-soft
  sections; no GC job creation/execution, deletion, or draft controls
- read-only webapp usage and reliability feedback page (`GET /usage` in
  `service/webapp/knowledge-manager`): anonymous server-rendered view over
  `GET /v1/usage-signals` and `GET /v1/usage-feedback`; optional exact
  `publication_urn` (up to 500 characters) or `artifact_sha256` (64 hex
  characters) target plus optional `window_days` (`30` or `90`, default 30)
  validated locally with status 400 and no API call on invalid input; a blank
  target renders guidance without API calls; publication targets fetch the
  usage signal plus bounded advisory feedback while artifact targets fetch
  only the signal; renders unrecorded usage, aggregate counts/timestamps with
  no identities, feedback outcome/reporter/adverse counts, privacy-suppressed
  environment buckets, and advisory recertification posture with explicit
  non-ranking notes; fail-soft sections; no feedback recording or actor
  identity controls
- read-only webapp artifact retention page (`GET /artifact-retention` in
  `service/webapp/knowledge-manager`): anonymous server-rendered view over
  `GET /v1/artifacts/{sha256}/retention`; optional `sha256` (64 lowercase hex)
  or `artifact_urn` (`urn:sg:artifact:sha256:<64 lowercase hex>`) trimmed and
  validated locally with status 400 and no API call on invalid input; blank
  target renders guidance; resolves URNs to digests and renders presence,
  `immutability_enforced`, Object Lock mode/retention/legal hold or a non-WORM
  backend notice; mapped 404/503 errors; no write or retention controls
- read-only webapp artifact bytes page (`GET /artifacts` in
  `service/webapp/knowledge-manager`): anonymous server-rendered view over
  `GET /v1/artifacts/{sha256}`; optional `sha256` or `artifact_urn` trimmed
  and validated locally with status 400 and no API call on invalid or
  dual-target input (blank renders guidance without API calls); streams
  bytes while hashing (only the first 64 KiB retained) and verifies the full
  response locally against the required `Content-Digest` header and the
  requested SHA-256 before rendering, failing closed on mismatch (502); renders
  byte length, media type, `Content-Digest`, ETag, and an escaped text
  preview capped at 64 KiB (truncation notice) for text-like media types and
  safe UTF-8 octet-stream content, or a binary no-preview notice and empty
  state; each fetch records the API's best-effort aggregate `artifact_fetch`
  usage signal; links to `/artifact-retention`; the artifact is never modified
  and no upload, delete, or retention controls exist; `/artifact-retention`
  and skill/agent artifact tables link to it
- read-only webapp revalidation jobs page (`GET /revalidation` in
  `service/webapp/knowledge-manager`): anonymous server-rendered view over
  `GET /v1/revalidation-jobs` and `/v1/revalidation-jobs/{jobId}` with job
  list/properties, inspect links, and exact job detail; optional `job_id` (up
  to 200 characters) validated locally with status 400 and no API call on
  invalid input; fail-soft list/detail with joined/deduped errors and 5xx
  precedence; missing jobs map to 404 while retaining the list; no
  create/execute/lifecycle controls; the recertification page links to
  `/revalidation`
- read-only webapp publication attestations page (`GET /attestations` in
  `service/webapp/knowledge-manager`): anonymous server-rendered view over
  `GET /v1/skills/{skillKey}/versions/{version}/attestations` and
  `GET /v1/agents/{agentKey}/versions/{version}/attestations`; exact
  `entity_type` (`skill`/`agent`), `entity_key` (1–200 API-charset
  characters), and positive integer `version` lookup validated locally with
  status 400 and no API call on invalid or partial input; blank target renders
  guidance; renders predicate type, signer/key/algorithm, verification flags
  recorded by the registry at attach time (signature-valid and subject-bound
  badges, or a neutral no-subjects badge), subject digests, artifact
  URN/SHA-256, and attached timestamp with empty state; missing versions map
  to 404; no attach, verify, or write controls; skill version cards and agent
  active versions link to it
- read-only webapp transparency page (`GET /transparency` in
  `service/webapp/knowledge-manager`): anonymous view over the transparency log
  list/detail/verification/timeline, witness coverage, and governance-log
  comparison GETs with optional `log_id` (up to 500 characters), log-list
  `limit` (1–500, default 100) / `offset` (>=0, default 0), and
  `include_scoring` (`true`/`false`) validated locally with status 400 and no
  API call on invalid input; renders log properties, checkpoint key/current
  checkpoint, witness list, verification verdict, witness checks, checkpoint
  chain analysis, checkpoint history, disagreements, observation/gossip
  counts, timeline, comparison verdict/anchors/mismatches, and witness
  coverage with optional advisory scoring components/weights/evidence;
  coverage/comparison failures render
  inline while logs remain visible; missing selected logs map to 404 while
  retaining the fetched list; no log/witness/checkpoint/reconcile or write
  controls; attention items in the `transparency` category link to
  `/transparency`
- read-only webapp threat-intel advisories page (`GET /advisories` in
  `service/webapp/knowledge-manager`): anonymous view over `GET /v1/advisories`
  and `/v1/advisories/{advisoryId}` with optional `advisory_id` (up to 200
  characters) and list `limit` (1–200, default 100) / `offset` (>=0, default 0)
  validated locally with status 400 and no API call on invalid input; renders
  signature verification state, signer/key/algorithm, summary, references, and
  matched publications/outcomes; missing selected advisories map to 404 while
  retaining the fetched list; no ingest/enforce/revoke or write controls;
  attention items in the `advisories` category link to `/advisories`
- read-only webapp governance event feed page (`GET /events` in
  `service/webapp/knowledge-manager`): anonymous view over `GET /v1/events`
  with optional exact filters `event_type` (≤100), `publication_urn` and
  `logical_key` (≤500), inclusive `since`/`until` bounds (≤100, newest-first
  only), ascending `after_position` (≥0), and `limit` (1–200, API default 50)
  validated locally with status 400 and no API call on invalid input; renders
  ordering, latest log position, and per-event position, type, occurrence
  time, actor, publication/logical/task URNs, event digest/artifact URN, and
  optional policy/ontology/envelope evidence; all values escaped; no writes
  and no SSE stream controls
- read-only webapp TUF inspection page (`GET /tuf` in
  `service/webapp/knowledge-manager`): anonymous view over TUF status, raw
  metadata (`root`/`targets`/`snapshot`/`timestamp`/`mirrors` role, optional
  version and delegated role name), target-content, and target-verification
  GETs with local validation for `repository_id` (3–63 lowercase
  letters/digits/dashes), optional `role`, optional `version`
  (1–2147483647; requires role), optional delegated `role_name` (requires role
  `targets`), and optional safe single-segment `target_path` returning status
  400 and no API calls on invalid input; raw metadata/target reads verify
  required `Content-Digest` headers locally and parse JSON objects fail-closed
  (502 on mismatch or invalid JSON); renders validity posture
  (`consistent_snapshot`, `mirrors_valid`/`mirrors`, `delegated_targets`),
  accepted metadata table, digest-verified documents, and verification verdict
  (`targets_role`) with artifact digest checks; no TUF
  bootstrap/rotation/publication or write controls
- read-only webapp governance Merkle log page (`GET /governance-log` in
  `service/webapp/knowledge-manager`): anonymous view over `GET
  /v1/governance-log`, `/v1/governance-log/proofs/{leafIndex}`, and
  `/v1/governance-log/replay` with optional `leaf_index` (integer ≥0)
  validated locally with status 400 and no API call on invalid input; renders
  log tree size/root/leaves, replay consistency (recorded vs recomputed
  roots), and a requested RFC 6962 inclusion proof with proof hashes; missing
  proof leaves map to 404 while retaining state/replay panels; no append or
  write controls
- read-only webapp webhook inspection page (`GET /webhooks` in
  `service/webapp/knowledge-manager`): authenticated GET-only view over the
  webhook subscription/cursor and delivery-history routes using the operator
  session bearer token (anonymous visitors see a sign-in notice with no API
  call; optional `subscription_id` 1–64 and delivery `limit` 1–200 / `offset`
  >=0 validated locally with status 400 without API calls; subscriptions
  bounded to 200, deliveries default to limit 50/offset 0; never renders the
  HMAC signing secret; no create/update/disable/drain/replay controls; MCP
  remains without webhook tools)
- dual signatures: detached signatures over operational (JSON) or
  semantic (RDF) canonical bytes with cross-verification

Validation (five layers):
- built-in graph-shape validation (authored as W3C SHACL Turtle) and
  policy packages as versioned CAS artifacts
  (`POST /v1/policy-packages`) in legacy JSON and authored SHACL Turtle
  formats; a **template library** of common starting points
  (description-required, human-review-required, sbom-required,
  trusted-publisher, pqc-required) lives in `docs/policy-templates/` and is
  registration-tested on every build
- W3C SHACL Core execution (`rdf-validate-shacl`, in-process) over
  derived RDF with focus-scoped targeting and RE2-backed pattern
  execution (ReDoS-safe by construction); SPARQL constraints/targets run
  on a hybrid `shacl-engine` adapter, and SHACL-AF rules, SPARQL
  functions, and custom SPARQL-based constraint components execute on an
  optional pyshacl runtime sidecar (`service/shacl-runtime`) that
  receives prepared shapes only — those policies fail closed without it
- machine-readable violation reports (SHACL result vocabulary; recorded
  `validator: shacl-v1`, engine id, and per-layer shapes fingerprints)
  stored in the CAS and linked via `sg:validatedBy`
- policy dry-run: `POST /v1/policy-packages/{version}/simulate` executes a
  registered policy against selected versions (up to 25 publication URNs)
  and returns the standard per-target verdicts and violations with **zero
  lifecycle side effects** — no reports, artifacts, tasks, events, or node
  writes; the execution path is the exact one validation uses, so a
  simulation verdict matches what `validate` would decide for the shapes.
  The same dry-run is exposed through MCP `registry.simulate_policy_package`,
  TS/Python SDK `simulatePolicyPackage`/`simulate_policy_package`, and CLI
  `registry-operator policy-packages simulate`
- policy package list/get/create responses expose normalized `gates` parsed
  from digest-verified policy envelopes (`null` when unreadable) for
  audit/readiness without executing gates
- publish-time gate hints: `GET /v1/{skills|agents}/{key}/versions/{v}/gate-hints`
  is a non-throwing, read-only mirror of the policy-driven gate enforcement —
  each configured gate (`require_human_review`, `require_validation`,
  `require_signature`, `require_trusted_publisher`,
  `require_build_provenance`, `require_sbom`, `require_pqc_signature`,
  `required_ontology_version`)
  reports `applicable`,
  `satisfied`, and a human-readable `reason`, plus `would_publish` /
  `would_certify`, so consumers can ask "which gate would reject this, and
  why" before attempting; unconfigured gates are normalized out of the
  verdict, and nothing is recorded
- webapp policy playground (`service/webapp/knowledge-manager`):
  `/policy-playground` dry-runs a registered policy against selected
  versions through the simulate API, and skill/agent detail pages render the
  per-version gate hints next to the lifecycle actions
- dual ontology packages (`registry_shape` / `skill_area`) as versioned
  CAS artifacts (`POST /v1/ontology-packages`) in two authoring formats:
  legacy JSON documents and authored OWL Turtle (`ontology_format:
  "owl-turtle"`, a totally-projected subset with registration-time
  refusals); every package carries an RDFC-1.0 canonical semantic
  projection (format-independent digest + artifact); new packages may declare
  `supersedes_ontology_version`, preserving immutable predecessor evidence in
  their CAS envelope and a forward-only `sg:supersedesOntologyVersion` edge,
  with sorted immediate successors on package reads
- operator-approved current ontology declarations (`GET|POST
  /v1/ontology-current`) with immutable CAS history, an atomic per-kind
  revision head, explicit clear semantics, and fail-closed evidence reads;
  package creation or promotion never implies currency, and validation,
  certification, trust ranking, and publication digests remain exact-version;
  exposed read-only via MCP `registry.get_ontology_current` and the typed
  TS/Python SDKs (`getOntologyCurrent` / `get_ontology_current`)
- read-only advisory ontology drift reports
  (`GET /v1/ontology-drift/{baseOntologyVersion}`) comparing exact packages or
  a package to operator-current, with deterministic concept, label, parent, and
  disjoint-pair differences plus exact digests; no compatibility score, write,
  gate, currency inference, or automatic recertification; exposed read-only via
  MCP `registry.get_ontology_drift` and the typed TS/Python SDKs
  (`getOntologyDrift` / `get_ontology_drift`)
- read-only advisory ontology recertification impact
  (`GET /v1/recertification/ontology-impact`) for `skill_area` or
  `registry_shape` certification evidence on lifecycle-certified skill/agent
  versions (opt-in `lifecycle=deprecated|all` for still-recertifiable deprecated
  rows) with atomically selected current-artifact pointers and exact
  certification CAS fingerprints, de-duplicated bounded drift reports,
  deterministic pagination, and fail-closed current/evidence postures; it only
  queues review evidence and never runs validation or recertification; exposed
  read-only via MCP `registry.get_ontology_impact`, the operator CLI, webapp,
  and the typed TS/Python SDKs (`getOntologyImpact` / `get_ontology_impact`)
- read-only advisory published ontology impact
  (`GET /v1/recertification/published-ontology-impact`) for lifecycle-published
  and lifecycle-deprecated versions: one operator-selected validation report for
  the requested `skill_area` or `registry_shape` ontology linked to a published
  or deprecated skill/agent version after digest, policy-envelope, graph-shape,
  ontology, and canonical-RDF verification, with optional exact
  `target_ontology_version` preflight against a candidate of the requested kind
  without changing current; it never infers a latest report or runs
  validation/certification; exposed read-only via MCP
  `registry.get_published_ontology_impact`, CLI `ontology report-impact
  [--ontology-kind ...]`, webapp `/ontology-governance`, and the typed TS/Python
  SDKs (`getPublishedOntologyImpact` / `get_published_ontology_impact`); the
  operator attention inbox also scans every strict validation report linked to
  lifecycle-published versions against operator-current `skill_area` ontology
  within bounded budgets (never inferring a latest report)
- ontology validation of `capability_claims`: concept binding, disjoint
  combination rejection (propagated through the subclass hierarchy with
  the disjoint ancestor pair as evidence), de facto candidate recording;
  bound ontologies are also exposed to SHACL execution (claim concept
  IRIs + subclass taxonomy) so policies can use `sh:class` with hierarchy
  semantics
- advisory LLM validation (model-agnostic port, deterministic heuristic
  default) with a generic HTTP JSON seam and an OpenAI-compatible Chat
  Completions backend (sanitized model responses; any failure falls back
  to the heuristic) emitting scorecard/prompt/confidence evidence
- human review workflow: review decisions as first-class
  `review_evidence` artifacts via `sg:reviewedBy`, policy-driven
  `require_human_review` gating at publish/certify, and a pending-review
  queue (`/v1/reviews/pending`)
- operator attention inbox (`GET /v1/attention`): read-only, fail-soft
  aggregate of trust-root posture, recertification queue, pending reviews,
  advisories, transparency verification, and ontology governance signals
  (invalid operator-current declarations critical, undeclared/cleared
  `skill_area` current warning, certified ontology impact rows for each
  declared `skill_area`/`registry_shape` current — `evidence_mismatch`
  critical, `drift_detected`/`ontology_unreadable` warning, truncation info,
  fail-closed not-evaluated and per-kind unavailable warnings — and, when
  `skill_area` current is declared, bounded exact scan of strict validation
  reports linked to lifecycle-published versions, surfacing
  `ontology_published_impact_*` rows with truncation/not-evaluated/unavailable
  warnings and no inferred latest report); deterministic
  ids, canonical-surface
  hrefs, category/severity/expiring-within-days filters, and no writes or
  gating; exposed read-only via the operator CLI (`registry-operator
  attention`, anonymous with Cloudflare Access headers when configured), the
  authenticated MCP tool `registry.get_attention` (same shared registry-core
  aggregation and filters; no writes, gates, or automatic recertification),
  and surfaced in the webapp Attention tile and filterable `/attention` page
  (GET-only filter form for `category`/`severity`/`expiring_within_days`,
  validated locally and forwarded to the API; trust-root items link to
  `/trust-roots`, transparency items link to `/transparency`, advisory items
  link to `/advisories`, and ontology items link to `/ontology-governance`)

Authored Turtle policies are registered with `POST /v1/policy-packages`
(`shapes_format: "shacl-turtle"`). A minimal policy — require a description
on every skill version — looks like:

```turtle
@prefix sh: <http://www.w3.org/ns/shacl#> .

<urn:policy:description> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:property [
        sh:path <urn:sg:property:description> ;
        sh:minCount 1 ;
        sh:message "description_required_by_policy" ;
    ] .
```

The [local demo walkthrough](docs/local-demo.md#shacl-policy-walkthrough-verified)
registers this policy end to end and inspects the resulting validation report.
A recorded run of the same walkthrough — plus the browser console — is in
[`docs/demo/signet-demo.mp4`](docs/demo/signet-demo.mp4).

Transparency and provenance:
- trusted `PUBLIC_KEY`, `TRANSPARENCY_LOG`, and `TRANSPARENCY_WITNESS`
  trust roots, with a key-rotation policy: registration validates
  algorithm-vs-material and validity windows; rotation requires new key
  material, closes the old window, and records immutable rotation
  evidence; signature attach requires a currently-trusted in-window key
  while re-verification resolves keys at the recorded signing time
  (superseded/expired keys verify historically; revocation stops
  verification everywhere immediately);
  `GET /v1/public-keys/trust-root-posture` reports expiring/expired/revoked
  keys needing attention, with read-only parity through MCP
  `registry.get_trust_root_posture`, TS/Python SDK
  `getTrustRootPosture`/`get_trust_root_posture`, CLI
  `registry-operator trust-root posture [--expiring-within-days 1..365]`, and
  the anonymous read-only webapp page `/trust-roots`
- trusted public-key record reads: `GET /v1/public-keys?limit=...&offset=...`
  and `GET /v1/public-keys/{keyRef}` with read-only parity through MCP
  `registry.list_public_keys`/`registry.get_public_key`, TS/Python SDK
  `listPublicKeys`/`list_public_keys` and `getPublicKey`/`get_public_key`,
  `registry-operator trust-root keys|key`, and the anonymous read-only webapp
  page `/public-keys` (local query validation; missing keys fail with
  `PUBLIC_KEY_NOT_FOUND`; no writes or key mutations)
- bounded read-only graph subgraph projection:
  `GET /v1/graph/subgraph?root_urn=...&depth=1..5` (default 3) returns
  deterministic sorted nodes/edges rooted at one URN and excludes operator-only
  webhook configuration/delivery and usage-feedback entities and edges, with
  read-only parity through MCP `registry.get_graph_subgraph`, TS/Python SDK
  `getGraphSubgraph`/`get_graph_subgraph`, and
  `registry-operator graph subgraph --root-urn <urn> [--depth 1..5]` (missing
  roots fail with `GRAPH_ROOT_NOT_FOUND`; no writes)
- time-aware management-plane read parity: `GET /v1/time-aware/commits`,
  `/commits/{commitId}`, `/refs`, `/refs/{refName}`, `/tags`, `/tags/{tagName}`,
  `/workspaces`, `/workspaces/{workspaceId}`, `/manifests`, `/retention-roots`,
  `/retention-roots/{rootId}/analysis`, `/retention-roots/{rootId}/gc-plan`,
  and `/gc-jobs` (temporal `valid_at`/`transaction_as_of` filters, navigation
  details, retention analysis, GC plan preview, job summaries) with read-only
  parity through MCP `registry.list_commits`/`get_commit`/`list_refs`/`get_ref`/
  `list_tags`/`get_tag`/`list_workspaces`/`get_workspace`/`list_artifact_manifests`/
  `list_retention_roots`/`analyze_retention_root`/`preview_gc_plan`/`list_gc_jobs`,
  TS/Python SDK time-aware read methods,
  `registry-operator time-aware ...`, and the anonymous read-only webapp pages
  `/time-aware` (commits/refs/tags/workspaces lists and exact detail records)
  and `/retention` (manifests, retention roots, root reachability analysis, GC
  plan preview, and GC job summaries) with local validation and fail-soft
  sections (missing entities fail explicitly; no creates, job execution,
  deletion, or draft writes)
- authenticated read-only webhook delivery inspection (`GET /v1/webhook-subscriptions`,
  `GET /v1/webhook-subscriptions/{subscriptionId}`,
  `GET /v1/webhook-subscriptions/{subscriptionId}/deliveries`): subscription
  configuration/cursors and durable delivery generations/attempt status with
  no secrets returned, exposed through TS/Python SDK
  (`listWebhookSubscriptions`/`list_webhook_subscriptions`,
  `getWebhookSubscription`/`get_webhook_subscription`,
  `listWebhookDeliveries`/`list_webhook_deliveries`), CLI
  `registry-operator webhooks list|get|deliveries --api-token <token>`, and the
  read-only authenticated webapp page `/webhooks` (authenticated reads only;
  missing subscriptions fail explicitly; MCP remains read-only with no webhook
  tools and no mutation surface is added)
- cross-log witness coverage from cryptographic evidence only (per-witness
  per-log/total checkpoints witnessed, last-witnessed recency, cross-log
  totals; optional advisory deterministic trust scoring via
  `include_scoring`, never read by gates), with read-only parity through MCP
  `registry.get_witness_coverage`, TS/Python SDK
  `getWitnessCoverage`/`get_witness_coverage`, CLI
  `registry-operator transparency coverage [--include-scoring]`, and the
  anonymous read-only webapp page `/transparency` (optional advisory scoring
  select with local validation and inline error fallback)
- policy and ontology package inspection (`GET /v1/policy-packages`,
  `/v1/policy-packages/{policyVersion}`, `/v1/ontology-packages`,
  `/v1/ontology-packages/{ontologyVersion}`) exposed read-only through MCP
  `registry.list_policy_packages`/`registry.get_policy_package`/
  `registry.list_ontology_packages`/`registry.get_ontology_package`,
  TS/Python SDK (`listPolicyPackages`/`list_policy_packages`,
  `getPolicyPackage`/`get_policy_package`, `listOntologyPackages`/
  `list_ontology_packages`, `getOntologyPackage`/`get_ontology_package`),
  CLI `registry-operator policy-packages list|get --policy-version <v>`
  and `ontology-packages list|get --ontology-version <v>`, and the anonymous
  read-only webapp page `/packages` (GET-only with local query validation,
  gates, shapes/ontology documents, digests, and lineage; missing selections
  preserve the fetched lists); missing packages fail explicitly, package
  creation stays API-only, and these reads execute no gates, infer no current
  ontology, and trigger no recertification
- dry-run policy simulation parity (`POST /v1/policy-packages/{policyVersion}/simulate`):
  one exact policy against 1–25 publication URNs with per-target
  `found`/`conforms`/`failures`/SHACL violations and resolved policy layer,
  **zero lifecycle side effects** (no reports, artifacts, tasks, events, or
  node writes), exposed through MCP `registry.simulate_policy_package`,
  TS/Python SDK (`simulatePolicyPackage`/`simulate_policy_package`), and CLI
  `registry-operator policy-packages simulate --policy-version <v>
  --publication-urn <urn> ... --api-token <token>`; API route requires
  `policies:write`, missing packages fail with `POLICY_PACKAGE_NOT_FOUND`, and
  malformed/missing targets are reported per target
- de facto vocabulary reads (typed OpenAPI `GET /v1/de-facto-terms` and
  `GET /v1/de-facto-terms/analysis`; optional exact status / ontology-version
  filters) exposed read-only through MCP `registry.list_de_facto_terms` and
  `registry.get_de_facto_terms_analysis`, TS/Python SDK
  (`listDeFactoTerms`/`list_de_facto_terms`,
  `getDeFactoTermsAnalysis`/`get_de_facto_terms_analysis`), and CLI
  `registry-operator de-facto-terms list|analysis`, and the anonymous
  read-only webapp page `/de-facto-terms` (GET-only with local filter
  validation and fail-soft sections); these reads never record candidates,
  review or promote terms, mutate ontologies, or write state
- usage signal and consumer reliability feedback reads (`GET /v1/usage-signals`
  and `GET /v1/usage-feedback`) exposed read-only through MCP
  `registry.get_usage_signal`/`registry.get_usage_feedback`, TS/Python SDK
  (`getUsageSignal`/`get_usage_signal`,
  `getUsageFeedback`/`get_usage_feedback`), CLI
  `registry-operator usage-signals get` / `usage-feedback get`, and the
  anonymous read-only webapp page `/usage` (GET-only with local target/window
  validation and fail-soft signal/feedback sections); usage signals require
  exactly one target and return aggregate counts/timestamps only (no
  identities), feedback summaries require an exact version and fail explicitly
  (`USAGE_FEEDBACK_PUBLICATION_NOT_FOUND`) when missing, and none of these
  reads writes state or affects trust ranking, freshness, gates, or
  recertification
- publication gate-hint reads (`GET .../versions/{version}/gate-hints` for
  skills and agents) exposed through MCP `registry.get_skill_gate_hints`/
  `registry.get_agent_gate_hints`, TS/Python SDK
  (`getSkillGateHints`/`get_skill_gate_hints`,
  `getAgentGateHints`/`get_agent_gate_hints`), and CLI
  `registry-operator gate-hints get (--skill <key> | --agent <key>)
  --version <n>`; the non-throwing readiness mirror reports gate
  applicability/satisfaction/reasons and `would_publish`/`would_certify`,
  missing versions fail explicitly, and none of these reads publishes,
  certifies, executes gates, or writes state
- pending human-review queue reads (typed OpenAPI `GET /v1/reviews/pending`)
  exposed read-only through MCP `registry.list_pending_reviews`, TS/Python SDK
  (`listPendingReviews`/`list_pending_reviews`), and CLI
  `registry-operator reviews pending`; the queue lists validated/published
  versions whose review status is not approved, sorted by publication URN, and
  reading it never decides reviews, changes lifecycle state, evaluates gates,
  or writes
- governance event feed reads (typed OpenAPI `GET /v1/events`, webapp `/events`, MCP
  `registry.list_events`, TS/Python SDK `listEvents`/`list_events`, and
  `registry-operator events list [...]`; newest-first with exact filters,
  inclusive `since`/`until` on newest-first reads only, ascending
  `after_position` cursor, and `limit` 1..200; no writes and the SSE stream
  remains API-only)
- internal governance Merkle log state/proof/replay inspection (typed OpenAPI
  reads, MCP `registry.get_governance_log`/`registry.get_governance_log_proof`/`registry.get_governance_log_replay`,
  TS/Python SDK `getGovernanceLogProof`/`get_governance_log_proof` and
  `replayGovernanceLog`/`replay_governance_log`,
  `registry-operator governance-log state|proof --leaf-index <n>|replay`, and
  the anonymous read-only webapp page `/governance-log`; missing leaves fail
  explicitly; no writes)
- internal-governance-log ⇄ companion-log anchoring comparison, with
  read-only parity through MCP `registry.get_governance_transparency_comparison`,
  TS/Python SDK `getGovernanceTransparencyComparison`/`get_governance_transparency_comparison`,
  `registry-operator transparency comparison`, and the anonymous read-only
  webapp page `/transparency` (verdict/anchors/mismatches with inline
  unavailable/not-configured display; fails explicitly when the companion is
  not configured)
- transparency checkpoint registration, checkpoint history, and
  RFC 6962 consistency-proof validation, including read-time
  `checkpoint_chain` analysis in the verification response (body bindings,
  per-checkpoint signatures, adjacent same-size root checks, and linked CAS
  consistency-proof verification for growth links; read-only); read-only
  transparency log inspection (list, per-log details, verification verdict,
  chronological timeline) is exposed through the API, TS/Python SDKs, MCP
  `registry.list_transparency_logs`/`registry.get_transparency_log`/`registry.get_transparency_log_verification`/`registry.get_transparency_log_timeline`,
  and `registry-operator transparency logs|log|log-verification|log-timeline`
  (missing logs fail explicitly; no writes)
- witness attestations, quorum checks, checkpoint observations,
  disagreement evidence, gossip events, and timeline/provenance views;
  gossip stores fail closed (attached witnesses only, source must hold
  checkpoint evidence, relay chains verified with consistent hop depths and
  exposed as `relayed_from_event_urn`); waxing-style witness cosignatures
  on signed notes are verified against attached witnesses with fail-closed
  handling and distinct-witness quorum counting; cross-log coverage
  reporting with opt-in advisory trust scoring
- external witness gossip transport: the sidecar's gossip dialer
  (`TESSERA_GOSSIP_PEERS`, chart `witnessGossip.enabled`) fetches configured
  peer logs' C2SP tlog-tiles checkpoints and submits them as peer
  observations — the registry's fail-closed ingestion verifies checkpoint
  signatures + cosignatures; the dialer only transports bytes
- minimal signed-note checkpoint ingestion seam that verifies the
  transparency-dev spec note format (Ed25519, name-bound key hash,
  `<name>+<hash8hex>+<base64>` verifier keys) alongside the legacy
  SPKI-hint format, with fail-closed hint binding and
  `TESSERA_LOG_NOTE_VERIFIER` for spec reconciliation; the native sidecar
  emits spec notes when configured with `TESSERA_LOG_NOTE_KEY` (signing
  byte-verified against golang's note library with a shared fixture) and
  serves the C2SP tlog-tiles read API (`/tiles/<logId>/…`: checkpoint
  note, hash tiles, entry bundles — fixture-verified against
  transparency-dev's `tessera/api` layout)
- canonical governance events for every lifecycle operation, stored as
  immutable CAS artifacts and appended to an internal Merkle log with
  RFC 6962 inclusion-proof generation and verifier replay
  (`/v1/governance-log*`)
- governance-event digests staged through the Tessera sidecar for all
  lifecycle operations when configured
- PROV-O provenance: `prov:wasDerivedFrom` / `prov:wasGeneratedBy` /
  `prov:used` / `prov:wasAssociatedWith` edges written at every lifecycle
  operation, plus export-side version lineage (`prov:wasRevisionOf` between
  same-entity versions, `prov:specializationOf` to logical entity URNs),
  qualified associations (`prov:Association` nodes with agent + role), and
  revocation invalidation (`prov:wasInvalidatedBy`), with traversal +
  audit-replay endpoints and the read-only `registry.get_provenance` MCP
  tool
- canonical provenance export: the read view projects to a deterministic
  PROV-O graph — RDFC-1.0 canonical N-Quads with a content-addressed
  artifact and digest on every response, plus a JSON-LD representation
  (`?format=jsonld`); **detached provenance signatures** bind that digest
  (reads re-verify with `valid` / `invalid` / `stale` verdicts — stale
  marks signatures made before the trail grew, and the signed export
  stays retrievable); `registry-operator verify provenance` and the SDK's
  `verifyProvenanceSignature` reproduce verdicts locally; evidence
  artifacts (exports, signatures, report RDF) also stage transparency
  append intents and reconcile against the companion log
- validation reports as standardized RDF: every report artifact carries a
  `sh:ValidationReport` JSON-LD representation of its layers and results
  with its own RDFC-1.0 canonical digest + artifact; report artifacts are
  signable by trusted keys over that canonical RDF
  (`GET|POST .../report-signatures`) and re-verifiable locally
  (`registry-operator verify report-signatures`)

Ingestion and vocabulary:
- semantic compiler ingestion: markdown frontmatter and tool manifests
  compile to normalized capability claims at `POST /v1/compile/skill`
- de facto vocabulary store with human-reviewed promotion into new
  normative ontology versions (`/v1/de-facto-terms*`): within the source's
  authoring format (authored-OWL sources promote into new authored-OWL
  versions via the deterministic writer) or one-way cross-format legacy
  JSON → authored OWL via `target_ontology_format`, with the source package
  recorded as an immutable predecessor; read-only corpus
  mining (`GET /v1/de-facto-terms/analysis`) classifies every claim across
  version snapshots as bound/unbound with occurrence and drift stats

Discovery and freshness:
- trust-ranked lists and search (`sort=trust`): structural tier dominance
  (certification state outranks freshness), 180-day recency decay, and a
  **bounded usage component** (aggregate loads, 100 saturate at +0.5 —
  together with recency this can never cross a tier); score components
  always exposed next to the score; default ordering for MCP search
- reliability signals (aggregate only): API and MCP read surfaces record
  deployment-local counts for loads (`get_skill`/`get_agent`),
  artifact fetches (byte access + `get_artifact`), and verify
  encounters/failures (verification reads + `verify_publication`) as
  `USAGE_SIGNAL` nodes — counts and timestamps only, never identities;
  they feed the ranking's usage component and surface via
  `GET /v1/usage-signals` (exactly one target per request; null when
  unrecorded), recertification-queue evidence (`usage_loads` /
  `last_loaded_at`), the MCP `trust_summary` on `get_skill`/`get_agent`,
  and a "loaded N×" chip on webapp details pages
- consumer reliability feedback: authenticated, append-only `POST
  /v1/usage-feedback` reports with pseudonymous actor evidence, bounded
  30/90-day summaries, privacy-suppressed environment buckets, and advisory
  `monitor` / `review_recommended` posture surfaced in MCP details, the
  webapp, recertification rows, and the attention inbox — never a trust,
  freshness, lifecycle, verification, or queue-membership input
- deterministic semantic search (`mode=keyword|semantic`) over
  descriptions and capability claims, with **bounded ontology-aware
  expansion** for bound skills: query concept IDs/labels traverse the
  skill-area subclass hierarchy and return additive score components
  (`base_score` / `expansion_score`), expanded claims/terms, and explicit
  relation/path evidence under `ontology_expansion`; keyword behavior and
  direct-match semantics preserved (`matched_claims` / `matched_terms`)
- advisory dedupe detection at validation: near-duplicate candidates are
  recorded as evidence, never blocking
- operator-curated tags: normalized free-form tags with list/search
  filters and webapp chips
- freshness/staleness signals per version: derived from `certified_at` /
  `published_at` / `validated_at` (now recorded on the version node at
  validation) with fresh → aging → stale windows (90/180 days) and
  certification-expiry tracking (`certification_expired`,
  `expires_in_days`); exposed on API version details, version lists,
  ranked lists, and search, on MCP `registry.search` and
  `registry.get_skill` / `registry.get_agent` (which additionally carry a
  `trust_summary` for the active version — `verified_at`, `revoked`,
  `newer_available` with the latest trusted version as evidence, and
  `expires_at`), and as webapp chips
- trust event feed: `GET /v1/events` reads the recorded governance
  events (publication, revocation, deprecation, certification,
  revalidation, recertification, …) newest-first with filters
  (`event_type`, `publication_urn`, `logical_key`, `since`/`until`) and
  their Merkle log positions (so consumers can request inclusion proofs
  for exactly the events they act on); the same read-only feed is exposed
  through MCP `registry.list_events`, TS/Python SDK
  `listEvents`/`list_events`, and CLI `registry-operator events list
  [--event-type <type>] [--publication-urn <urn>] [--logical-key <key>]
  [--since <iso>] [--until <iso>] [--after-position >=0] [--limit 1..200]`
  (newest-first — `since`/`until` apply on newest-first reads only — or
  ascending with `after_position`; no writes);
  `GET /v1/events/stream` is a Server-Sent Events stream over the same
  filters with a position cursor (`since_position`, `-1` replays from the
  start) — poll-backed against the shared log, so it is cross-replica safe
  with delivery latency equal to the poll cadence
  (`EVENTS_STREAM_POLL_MS`, default 3s); SSE remains API-only
- recertification queue + scheduled re-validation: `GET
  /v1/recertification/queue` ranks live versions whose verification is
  aging (`approaching`) or stale/expired/failed (`due`); recorded
  `revalidate` operations (`POST .../versions/:v/revalidate`) re-run the
  validation layers and store the outcome (`revalidated_at`,
  `revalidation_status`, failures as evidence) without ever changing
  lifecycle status, and restart the freshness clock; `recertify` (`POST
  .../versions/:v/recertify`) runs validation first and — only when it
  passes — renews the certification in place (fresh `certified_at`, a
  supplied `certification_expires_at` replacing the old deadline, fresh
  certification evidence, same gates as certify); bounded revalidation
  jobs (`/v1/revalidation-jobs`, durable planned → completed with a
  results evidence artifact, idempotent replay) run the queue on demand
  and from a chart CronJob (`revalidation.enabled`, disabled by default);
  the webapp surfaces the queue at `/recertification` with one-click
  Revalidate/Recertify forms, and certified version cards offer both
  actions; queue and job records are also inspectable read-only via MCP
  `registry.get_recertification_queue`/`registry.list_revalidation_jobs`/`registry.get_revalidation_job`,
  TS/Python SDK `getRecertificationQueue`/`get_recertification_queue`,
  `listRevalidationJobs`/`list_revalidation_jobs`, and
  `getRevalidationJob`/`get_revalidation_job`, and CLI
  `registry-operator recertification queue` / `revalidation jobs|job`, and
  the anonymous read-only webapp page `/revalidation` (list + exact job detail;
  `/recertification` links to it); missing jobs fail explicitly and no writes
  or job execution occur

Storage and operations:
- content-addressed artifact storage (filesystem or S3) with per-artifact WORM reporting: `GET /v1/artifacts/{sha256}/retention` surfaces S3 Object Lock mode/retention/legal hold straight from the bucket, so immutability is provable per artifact, with read-only parity through MCP `registry.get_artifact_retention`, TS/Python SDK `getArtifactRetention`/`get_artifact_retention`, CLI `registry-operator artifact retention`, and the anonymous read-only webapp page `/artifact-retention`
- Fuseki-backed metadata by default, with a persistent local JSON-file
  backend for development
- time-aware object slice: commits, refs, tags, workspaces, manifests,
  retention roots
- durable, non-destructive GC job execution seam
- GitHub Actions CI for service/api, service/mcp (both cognitive-layer
  lanes), service/shacl-runtime, service/tessera-sidecar,
  service/tessera-runtime (Go), client/registry-sdk, client/registry-cli,
  client/registry-sdk-py, the webapp, and both Cloudflare lanes — the SDK,
  CLI, and Python jobs each run the shared verification conformance corpus
  (`security/verification-vectors/`), plus an OpenAPI/SDK type-sync gate

Proposed next (not implemented yet):
- `sh:js` and unsupported node-expression forms (refused at registration;
  the bounded `sh:expression` node-expression subset ships via the pyshacl
  runtime sidecar); AF execution intentionally stays out-of-process —
  decided in `docs/shacl-af-in-process-design.md`
- legacy Trillian log backend support (Tessera is the implemented transparency backend; reconciliation, cross-log anchoring, and WORM reporting are shipped)

### Get it to run

If you want the quickest local path — no Docker, no AWS, no Kubernetes:

```bash
for d in service/api service/mcp service/webapp/knowledge-manager client/registry-cli; do
  (cd "$d" && npm ci)
done
scripts/demo-local.sh demo
```

That starts api (:3100), mcp (:3000), and the webapp (:3200) against local
SQLite/JSON-file/filesystem backends and seeds the blessed demo pack
(1 agent, 2 published skills — each validated through the W3C SHACL engine)
with `registry-operator`. See
`docs/local-demo.md` for the Docker Compose and local-Kubernetes (kind)
variants that keep the same no-AWS property, and for the verified
SHACL policy walkthrough.

<p align="center">
  <a href="docs/demo/signet-demo.mp4">
    <img src="docs/demo/signet-demo.gif" alt="Signet demo — the operator shell registers a W3C SHACL Turtle policy, a draft is rejected, the publication verifies, then the web console" width="760">
  </a>
</p>

Recorded walkthrough (65s, click for full quality): the operator shell runs
`scripts/demo-local.sh status`, registers an authored **W3C SHACL Turtle
policy**, shows a draft **rejected with the policy's message**, prints the
machine-readable report (`validator: shacl-v1` + engine + policy shapes),
and `registry-operator verify publication` returns `verdict: verified` —
followed by the web console, graph explorer, and OpenAPI docs.
Full video: [`docs/demo/signet-demo.mp4`](docs/demo/signet-demo.mp4)
(source script: `service/webapp/knowledge-manager/scripts/demo-video.ts`).

Then verify:

```bash
curl -s http://localhost:3000/healthz
curl -s http://localhost:3100/healthz
curl -s http://localhost:3200/healthz
```

Expected:
- `service/mcp` on `http://localhost:3000`
- `service/api` on `http://localhost:3100`
- `service/webapp/knowledge-manager` on `http://localhost:3200`

Current local metadata defaults:
- `service/api` in compose defaults to the persistent local `json_file` graph state at `data/registry/graph/registry-state.json`
- local Fuseki-backed `sparql` remains available as the optional inspection and live-validation backend for operators
- optional local Tessera profile (`cd infra && make up-tessera`, using the local-only `infra/docker-compose.tessera.yml` overlay): self-contained S3-compatible store, bucket bootstrap, generated local signed-note key, native sidecar companion log, and API/MCP append/reconciliation wiring; `cd infra && make ingest` runs the one-shot registry ingest job (default and AWS env-file wiring untouched)

Current artifact default:
- filesystem CAS under `data/registry/objects/`

### Best human entrypoints

Start here:
- `docs/governance-model.md`
- `docs/tessera.md`
- `DEMO.md`
- `docs/quick-value-roadmap.md`
- `docs/blessed-demo-path.md`
- `docs/fuseki-query-pack.md`
- `docs/graph-ui-plan.md`

### Human Proof Runs

The current team-facing proof story has four lanes:
1. inspect the committed real sample shape
2. seed that sample through the real operator path and print reports
3. run happy-path and unhappy-path verification tests
4. run realistic sample-graph integration proofs

#### 1. Inspect the committed real sample

Run from:

```bash
cd signet/client/registry-cli
```

Print the committed transparency sample without requiring the stack or an API token:

```bash
npm run dev -- seed transparency-sample --spec examples/transparency/sample-graph.spec.json --dry-run
```

This uses the checked-in sample under:
- `client/registry-cli/examples/transparency/sample-graph.spec.json`

#### 2. Seed the real sample and print reports

Create a write API key first if you do not already have one:

```bash
cd signet/service/api
npm run create-api-key -- --owner-label "Teammate Sample Run"
```

Then seed the committed sample through the real operator path:

```bash
cd signet/client/registry-cli
npm run dev -- seed transparency-sample --api-token "<api-token>" --spec examples/transparency/sample-graph.spec.json
```

That prints:
- the seeded sample metadata
- the transparency log payload
- the verification payload
- the timeline payload

For a smaller human-facing report instead of the full JSON payloads:

```bash
cd signet/client/registry-cli
npm run dev -- seed transparency-sample --api-token "<api-token>" --spec examples/transparency/sample-graph.spec.json --human-proof-report
```

What the seeded real sample models:
- one transparency log
- one trusted checkpoint key
- two witnesses
- two checkpoints
- one conflicting same-size-different-root observation
- one witness-to-witness gossip event

#### 3. Run happy-path and unhappy-path trust tests

Run these from:

```bash
cd signet/service/api
```

Happy path for a markdown-backed skill publication:

```bash
npx vitest run tests/unit/skill-lifecycle.test.ts -t "shows a happy-path trust story for a markdown skill publication" --reporter=verbose
```

This proves:
- the publication envelope still matches the signed state
- a trusted public key is resolved
- cryptographic verification passes
- the transparency proof validates against the trusted checkpoint/log model

Unhappy path showing tamper-evident failure after a signed publication changes:

```bash
npx vitest run tests/unit/skill-lifecycle.test.ts -t "shows tamper-evident failure for a signed markdown skill publication after state changes" --reporter=verbose
```

This proves:
- the later mutation is detected
- `verification_status: signature_mismatch`
- `transparency_verification_status: mismatch`
- signer, key, log, and proof context remain visible for human inspection

#### 4. Run realistic sample-graph integration proofs

Persistent local proof over real HTTP with the `json_file` backend:

```bash
npx vitest run tests/e2e/transparency-blackbox.test.ts --reporter=verbose
```

Live Fuseki/SPARQL proof:

```bash
ENABLE_LIVE_SPARQL_E2E=1 \
REGISTRY_SPARQL_QUERY_URL=http://127.0.0.1:3030/registry/sparql \
REGISTRY_SPARQL_UPDATE_URL=http://127.0.0.1:3030/registry/update \
REGISTRY_SPARQL_USERNAME=admin \
REGISTRY_SPARQL_PASSWORD=admin \
npx vitest run tests/e2e/api-sparql-live.test.ts --reporter=verbose
```

What these prove today:
- the operator CLI can seed a committed real sample that teammates can inspect and replay
- the happy-path skill test shows a valid signed and transparency-verified publication
- the unhappy-path skill test shows a tamper-evident trust failure with preserved forensic context
- the e2e lanes prove the same trust story over realistic sample graphs, first with persistent local `json_file`, then with live Fuseki/SPARQL

### Fast demo path

If you want the current blessed demo:

```bash
cd signet/client/registry-cli
npm install
npm run dev -- bootstrap test --reset --force --up
```

That command seeds:
- one demo agent: `cursor:registry-agent`
- one MCP usage skill: `skill:registry-mcp`
- one fun proof skill: `skill:tame-llama`

The operator CLI now also supports:
- richer multi-skill / multi-agent bootstrap packs with profiles and dependency-aware planning
- bootstrap manifest ontology/policy package registration and skill/agent governance binding
- a second real-Okta bootstrap verification lane for the registry-admin surface

### Fresh bootstrap path
For a fresh local registry bootstrap, the intended operator sequence is:
1. start the stack with `cd signet/infra && make up`
2. mint write credentials for `service/api`
3. seed lifecycle-aware skills first
4. seed agents that reference those skills
5. verify discovery/load through `service/mcp`

Important bootstrap rule:
- skills must be seeded before agents that reference them
- lifecycle-aware bootstrap should use the skill lifecycle endpoints, not only `POST /v1/skills`
- this workflow lives in `client/registry-cli` (`seed bootstrap` with dependency-aware planning and profiles)

### High-level architecture (intended)
- **Domains**: registry entities and relationships (graph-first metadata model).
- **Connect**:
  - **MCP** adapter(s) for agent harnesses (Cursor, Claude Code, etc.)
  - **API** surfaces for programmatic interaction (canonical contracts)
- **Human interfaces**:
  - Web UI for browsing/operating the registry
  - current thin launchpad under `service/webapp/knowledge-manager`
- **Data/Storage**:
  - Graph database for registry metadata and relationships (implemented: JSON-file default, SPARQL/Fuseki, D1)
  - Content-addressable artifact store for agent/skill source files (implemented: filesystem, S3/R2, with WORM reporting)
- **Processes**:
  - Validation/certification and other operational processes (implemented: SHACL validation, certification state machine, policy gates, provenance)

### Agent Data Access Gateway (this repo area)
Under `service/mcp/` we are building the **Agent Data Access Gateway** as specified in the spec pack at `service/mcp/AGENTS/`.

### Canonical boundaries
- `service/registry`
  - canonical internal registry core
- `service/api`
  - canonical external management plane for humans, webapp flows, and CI/CD
- `service/mcp`
  - canonical AI-facing plane

Current rule:
- `service/api` and `service/mcp` should consume shared registry logic directly
- `service/mcp` should not call `service/api` over HTTP inside the same service
- Jena/Fuseki stays behind adapters, not as the public contract

Key invariants:
- **MCP stays thin**: it is an adapter only.
- **Canonical Tool API is the source of truth**.
- **Read-only + auditability** are hard release gates.

Current implementation status (incremental):
- `service/mcp/`: PHASE 0–9 implemented and green (Tool API + MCP + auth + audit + safety + mock-first connectors + Stage 2 seams).
- `service/api/`: bootstrap skeleton plus first versioned `agents` and `skills` metadata API slices implemented and green, including artifact attachment semantics, skill linkage, and idempotent create behavior.
- `service/api/`: lifecycle-oriented management plane for skills **and** agents with full parity (draft/validate/publish/promote/deprecate/certify/revoke/archive/active-version resolution).
- `service/api/`: the certification state machine now covers `draft`/`validated`/`rejected`/`published`/`certified`/`deprecated`/`revoked`/`archived` with deterministic draft rejection, supersession guards, and policy/ontology-bound certification.
- `service/api/`: policy packages are first-class versioned artifacts (`POST /v1/policy-packages`) in legacy JSON and authored W3C SHACL Turtle formats; draft validation executes W3C SHACL Core for the built-in graph shape and policy shapes, stores machine-readable violation reports in the CAS, and links them via `sg:validatedBy`.
- `service/api/`: dual ontology packages (`registry_shape` / `skill_area`) are versioned artifacts (`POST /v1/ontology-packages`) in legacy JSON and authored OWL Turtle formats, each carrying a format-independent canonical semantic digest; draft validation checks `capability_claims` bind to known skill-area concepts, rejects disjoint combinations, records de facto candidates, and binds certification to registered ontology packages.
- `service/api/`: advisory LLM validation runs as a fourth, always-non-blocking layer with scorecard evidence artifacts; human review records decisions as `review_evidence` artifacts with policy-driven gating and a pending-review queue.
- `service/api/`: semantic compiler ingestion (`POST /v1/compile/skill`) normalizes markdown and tool manifests into typed proposals, with a de facto vocabulary store and human-reviewed promotion.
- `service/registry` and `service/api` now expose the first time-aware object slice (commits, refs, tags, workspaces, manifests, retention roots, GC jobs) with a first public draft-workspace operation and a durable, non-destructive GC job execution seam.
- `service/api/` now defaults to a persistent local graph adapter for metadata writes in local development.
- `service/api/` also exposes an optional SPARQL-backed graph seam, with the default testsuite now including a black-box e2e API test.
- local Fuseki/Jena is now available in compose, and the env-gated live SPARQL API e2e path has been validated successfully.
- `service/api/` write routes now require auth and persist audit/auth state in SQLite.
- `service/mcp/` now includes a repeatable registry bootstrap CLI that can seed the configured persistent graph backend plus CAS for beta environments.
- `service/webapp/knowledge-manager/` now goes beyond browsing and exposes first registry-admin read/write flows over `service/api` (agent registration, skill registration, and skill draft creation).
- `service/registry` and `service/api` now expose a real transparency/governance trust layer with trusted public keys, transparency logs, transparency witnesses, checkpoint history, consistency proofs, witness attestations, observations, disagreement evidence, gossip events, timeline inspection, signed-note compatibility, richer note parsing, temporal witness forensics, and stronger provenance on observations and gossip.
- `service/registry` now emits canonical governance events for every lifecycle operation into an internal append-only Merkle log, with inclusion-proof generation and verifier replay over `/v1/governance-log*`.
- `service/registry` now projects publication graphs to canonical RDF (RDFC-1.0) with semantic digests, and verifies dual (operational/semantic) detached signatures.
- `service/registry` now tracks PROV-O provenance for all lifecycle operations, with traversal and audit-replay endpoints and the read-only `registry.get_provenance` MCP tool.
- `service/api` now serves a generated OpenAPI 3.1 spec at `GET /v1/openapi.json` and a Swagger UI at `GET /v1/docs`, derived from the route contracts via `@hono/zod-openapi`.
- `client/registry-sdk` now provides a typed, read-first client SDK (`@signet-registry/sdk`) generated from the OpenAPI spec, with a CI publish workflow on `registry-sdk-v*` tags. Publishes are OIDC-authenticated (no `NPM_TOKEN`), carry `--provenance` attestations, and are **staged by default**: a maintainer's 2FA approval (`npm stage approve`) is what makes a version public — see `docs/runbooks/npm-release.md`.
- `service/mcp` now exposes a `registry.search` discovery tool so a fresh agent can self-orient by searching skills and agents, plus a read-only `registry.verify_publication` tool that returns envelope digest, signature, and transparency verdicts for a version.
- `service/mcp` now includes an opt-in cognitive layer that estimates tool-result token cost and summarizes payloads that exceed a configured LLM context budget, with ephemeral summary caching.
- the repo now includes Terraform for a locked-down shared S3 bucket seam, Aurora/Secrets Manager wiring for the Tessera AWS backend state, optional `tessera-sidecar` / `tessera-runtime` companions, a self-contained local compose `tessera` profile (`make up-tessera`), and a one-shot compose ingest job (`make ingest`).
- publish/certify flows can now stage real publication/governance append intents through the sidecar and preserve the returned S3 references in the trust model when the sidecar is configured.
- Note: external warehouse connections and Okta validation may run in **MOCK** mode in early phases to stay unblocked (documented in `service/mcp/README.md`).

### Agent integration surfaces
Signet is designed to be available to every agent workflow. The current surfaces:
- **OpenAPI 3.1 spec + Swagger UI** — `GET /v1/openapi.json` and `GET /v1/docs` on `service/api`. See `docs/api-reference.md`.
- **Typed read-first SDKs** — `@signet-registry/sdk` under `client/registry-sdk` (generated from the spec) and the Python `signet-registry` SDK under `client/registry-sdk-py`; both include the read-only advisory ontology governance reads (`getOntologyCurrent`/`get_ontology_current`, `getOntologyDrift`/`get_ontology_drift`, `getOntologyImpact`/`get_ontology_impact`, `getPublishedOntologyImpact`/`get_published_ontology_impact`), read-only trusted public-key record reads (`listPublicKeys`/`list_public_keys`, `getPublicKey`/`get_public_key`), read-only bounded graph subgraph reads (`getGraphSubgraph`/`get_graph_subgraph`), read-only time-aware navigation/planning reads (`listCommits`/`list_commits`, `getCommit`/`get_commit`, `listRefs`/`list_refs`, `getRef`/`get_ref`, `listTags`/`list_tags`, `getTag`/`get_tag`, `listWorkspaces`/`list_workspaces`, `getWorkspace`/`get_workspace`, `listArtifactManifests`/`list_artifact_manifests`, `listRetentionRoots`/`list_retention_roots`, `analyzeRetentionRoot`/`analyze_retention_root`, `previewGcPlan`/`preview_gc_plan`, `listGcJobs`/`list_gc_jobs`), read-only skill/agent version history reads (`listSkillVersions`/`list_skill_versions`, `getSkillVersion`/`get_skill_version`, `getActiveSkillVersion`/`get_active_skill_version`, `listAgentVersions`/`list_agent_versions`, `getActiveAgentVersion`/`get_active_agent_version`), read-only per-artifact WORM retention reads (`getArtifactRetention`/`get_artifact_retention`), read-only trust-root rotation posture (`getTrustRootPosture`/`get_trust_root_posture`), read-only cross-log witness coverage (`getWitnessCoverage`/`get_witness_coverage`), read-only lifecycle task lineage (`listTasks`/`list_tasks`, `getTask`/`get_task`), read-only threat-intel advisory reads (`listAdvisories`/`list_advisories`, `getAdvisory`/`get_advisory`), read-only policy/ontology package reads (`listPolicyPackages`/`list_policy_packages`, `getPolicyPackage`/`get_policy_package`, `listOntologyPackages`/`list_ontology_packages`, `getOntologyPackage`/`get_ontology_package`), dry-run policy simulation (`simulatePolicyPackage`/`simulate_policy_package`), read-only de facto vocabulary reads (`listDeFactoTerms`/`list_de_facto_terms`, `getDeFactoTermsAnalysis`/`get_de_facto_terms_analysis`), read-only usage signal and reliability feedback reads (`getUsageSignal`/`get_usage_signal`, `getUsageFeedback`/`get_usage_feedback`), read-only pending review queue reads (`listPendingReviews`/`list_pending_reviews`), read-only publish/certify gate-hint reads (`getSkillGateHints`/`get_skill_gate_hints`, `getAgentGateHints`/`get_agent_gate_hints`), read-only governance event feed reads (`listEvents`/`list_events`), authenticated read-only signed-webhook inspection reads (`listWebhookSubscriptions`/`list_webhook_subscriptions`, `getWebhookSubscription`/`get_webhook_subscription`, `listWebhookDeliveries`/`list_webhook_deliveries`), read-only governance log state/proof/replay reads (`getGovernanceLog`/`get_governance_log`, `getGovernanceLogProof`/`get_governance_log_proof`, `replayGovernanceLog`/`replay_governance_log`), read-only governance transparency comparison (`getGovernanceTransparencyComparison`/`get_governance_transparency_comparison`), read-only transparency log inspection (`listTransparencyLogs`/`list_transparency_logs`, `getTransparencyLog`/`get_transparency_log`, `getTransparencyLogVerification`/`get_transparency_log_verification`, `getTransparencyLogTimeline`/`get_transparency_log_timeline`), read-only recertification/revalidation reads (`getRecertificationQueue`/`get_recertification_queue`, `listRevalidationJobs`/`list_revalidation_jobs`, `getRevalidationJob`/`get_revalidation_job`), and read-only TUF inspection reads (`getTufStatus`/`get_tuf_status`, `getTufMetadata`/`get_tuf_metadata`, `fetchTufMetadata`/`fetch_tuf_metadata` across `root`/`targets`/`snapshot`/`timestamp`/`mirrors` plus optional delegated `roleName`/`role_name`, `fetchTufTargetContent`/`fetch_tuf_target_content`, `verifyTufTarget`/`verify_tuf_target`), and offline/bounded-fetch TUF helpers in TypeScript (`verifyTufRootMetadata`/`verifyTufSnapshotMetadata`/`verifyTufTimestampMetadata`/`verifyTufTargetsMetadata`/`verifyTufMirrorsMetadata`/`selectTufMirrorCandidates`/`fetchTufMirrorResource`/`fetchTufVerifiedMetadata`/`fetchTufVerifiedTarget`) and Python (`verify_tuf_root_metadata`/`verify_tuf_snapshot_metadata`/`verify_tuf_timestamp_metadata`/`verify_tuf_targets_metadata`/`verify_tuf_mirrors_metadata`/`select_tuf_mirror_candidates`/`fetch_tuf_mirror_resource`/`fetch_tuf_verified_metadata`/`fetch_tuf_verified_target`), bounded multi-target verified fetch helpers (`fetchTufVerifiedTargets`/`fetch_tuf_verified_targets`), bounded verified root update helpers (`fetchTufVerifiedRootUpdate`/`fetch_tuf_verified_root_update`), bounded client refresh helpers (`refreshTufClient`/`refresh_tuf_client`), plus bounded local TUF client state helpers (`createTufClientState`/`parseTufClientState`/`serializeTufClientState`/`tufClientStatePreviousInputs` in TypeScript and `create_tuf_client_state`/`parse_tuf_client_state`/`serialize_tuf_client_state`/`tuf_client_state_previous_inputs` in Python), and bounded target install inventory helpers (`createTufInstallState`/`parseTufInstallState`/`serializeTufInstallState` in TypeScript and `create_tuf_install_state`/`parse_tuf_install_state`/`serialize_tuf_install_state` in Python), bounded read-only installed-target verification (`verifyTufInstallState`/`verify_tuf_install_state`), and bounded in-memory install-state pruning (`pruneTufInstallState`/`prune_tuf_install_state`). See `client/registry-sdk/README.md` and `client/registry-sdk-py/README.md`.
- **MCP gateway** — `service/mcp` exposes read-only `registry.*` tools (including `registry.search`, the read-only publish/certify gate-hint tools `registry.get_skill_gate_hints` and `registry.get_agent_gate_hints` (non-throwing bound-policy gate readiness mirror; missing versions fail explicitly; no lifecycle writes), `registry.verify_publication`, `registry.get_attestations`, the read-only advisory ontology governance tools `registry.get_ontology_current`, `registry.get_ontology_drift`, `registry.get_ontology_impact`, and `registry.get_published_ontology_impact`, the read-only pending human-review queue tool `registry.list_pending_reviews` (never decides reviews, changes lifecycle, or writes), the read-only fail-soft attention inbox tool `registry.get_attention` sharing the API attention aggregation with category/severity/expiry filters and no writes or gates, the read-only trusted public-key record tools `registry.list_public_keys` (optional `limit` 1..500 and `offset` >=0 pagination) and `registry.get_public_key` (exact `key_ref`; missing keys fail with `PUBLIC_KEY_NOT_FOUND`; no writes or key mutations), the read-only bounded graph subgraph tool `registry.get_graph_subgraph` (root_urn plus optional depth 1..5 default 3; deterministic sorted nodes/edges; operator-only webhook/usage-feedback entities excluded; missing roots fail with `GRAPH_ROOT_NOT_FOUND`; no writes), the read-only time-aware navigation/planning tools `registry.list_commits`, `registry.get_commit`, `registry.list_refs`, `registry.get_ref`, `registry.list_tags`, `registry.get_tag`, `registry.list_workspaces`, `registry.get_workspace`, `registry.list_artifact_manifests`, `registry.list_retention_roots`, `registry.analyze_retention_root`, `registry.preview_gc_plan`, and `registry.list_gc_jobs` (optional ISO-like `valid_at`/`transaction_as_of` filters; navigation details, retention-root reachability analysis, read-only GC plan preview, and GC job summaries; missing entities fail explicitly; MCP mirrors the API `TIME_AWARE_*` graph/CAS configuration; no writes, job execution, or draft creation), the read-only skill/agent version history tools `registry.list_skill_versions`/`registry.get_skill_version`/`registry.get_active_skill_version`/`registry.list_agent_versions`/`registry.get_active_agent_version` (chronological version-ascending records with linked artifacts, governance artifacts, and optional freshness; missing versions fail explicitly; configured read gates apply; no writes), the read-only per-artifact WORM retention tool `registry.get_artifact_retention` (by `sha256` or `artifact_urn`; returns `sha256`, `present`, `object_lock` mode/retention/legal-hold or null, and `immutability_enforced`; missing artifacts fail with `REGISTRY_ARTIFACT_NOT_FOUND`; no writes), the read-only trust-root rotation-posture tool `registry.get_trust_root_posture` (optional `expiring_within_days` 1..365), the read-only cross-log witness-coverage tool `registry.get_witness_coverage` (optional boolean `include_scoring` for advisory scoring never read by gates), the read-only task lineage tools `registry.list_tasks` and `registry.get_task`, the read-only threat-intel advisory tools `registry.list_advisories` and `registry.get_advisory`, the read-only policy/ontology package inspection tools `registry.list_policy_packages`, `registry.get_policy_package`, `registry.list_ontology_packages`, and `registry.get_ontology_package` (missing packages fail explicitly; no writes, gates, currency inference, or recertification), the dry-run policy simulation tool `registry.simulate_policy_package` (one exact policy against 1–25 publication URNs; per-target conformity/failures/violations and resolved policy layer with zero lifecycle side effects; missing policies fail explicitly; malformed/missing targets reported per target), the read-only de facto vocabulary tools `registry.list_de_facto_terms` and `registry.get_de_facto_terms_analysis` (optional exact status / ontology_version filters; no writes, candidate recording, promotion, or ontology mutation), the read-only usage signal tool `registry.get_usage_signal` (exactly one target; aggregate counts/timestamps only) and consumer reliability feedback tool `registry.get_usage_feedback` (exact version, optional 30/90-day window; privacy-suppressed buckets, advisory posture only, missing versions fail explicitly; no actor identities), the read-only governance event feed tool `registry.list_events` (newest-first or ascending with `after_position`; exact filters, inclusive `since`/`until` on newest-first reads only, `limit` 1..200; no writes and SSE remains API-only), the read-only internal governance Merkle log tools `registry.get_governance_log`, `registry.get_governance_log_proof`, and `registry.get_governance_log_replay`, the read-only governance transparency comparison tool `registry.get_governance_transparency_comparison` (governance-log/companion anchoring verdicts; explicit `TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED` tool error matching the API's 409 when the companion is not configured), the read-only transparency log inspection tools `registry.list_transparency_logs`, `registry.get_transparency_log`, `registry.get_transparency_log_verification`, and `registry.get_transparency_log_timeline`, the read-only recertification/revalidation tools `registry.get_recertification_queue`, `registry.list_revalidation_jobs`, and `registry.get_revalidation_job`, and the read-only TUF inspection tools `registry.get_tuf_status` (including `consistent_snapshot`, `mirrors_valid`/`mirrors`, and delegated-target posture), `registry.get_tuf_metadata` (roles `root`/`targets`/`snapshot`/`timestamp`/`mirrors`, plus optional delegated `role_name` with `role: "targets"`), `registry.get_tuf_target_content` (digest-verified target content as repository_id, target_path, signed target_sha256, length, and parsed JSON document; resolves delegated roles), and `registry.verify_tuf_target` (including `targets_role`) using the same `TUF_ENABLED`/`TUF_REQUIRE_PQC`/`TUF_ROOT_BOOTSTRAP` configuration with no TUF writes via MCP) over Streamable HTTP at `/mcp`, plus native resources (`signet://skill/{key}`, `signet://agent/{key}`, and the `signet://index` catalog) so harnesses can attach verified bodies directly. The same gateway serves approved **data sources** read-only (`data.query`, `data.list_tables`, `data.describe_table`, and bounded `data.peek` sampling for stream sources — off by default; `GET /v1/data-sources` reports per-source readiness) — see `docs/mcp-data-access.md` for the golden path and `docs/mcp-onboarding.md` for per-harness config (Claude Code, Cursor, opencode, generic MCP clients).
- **Cognitive layer** — opt-in token-context estimation + summarization in `service/mcp` (see `service/mcp/README.md`).
- **Operator CLI** — `@signet-registry/operator` under `client/registry-cli`, packaged for CLI-first agents, including read-only ontology governance, attention, pending reviews, gate hints, policy dry-run simulation, skill/agent version history, time-aware navigation/planning, graph subgraph, webhook subscription/delivery inspection, artifact retention, trust-root key records and posture, transparency coverage, transparency comparison, transparency logs, task lineage, advisory records, policy and ontology packages, de facto vocabulary, usage signals and reliability feedback, governance event feed, governance-log inspection, recertification/revalidation inspection, `tuf status|metadata|target-content|verify-target` inspection reads, offline `verify tuf-*` checks, bounded `tuf fetch` mirror downloads, `tuf update-root` bounded root update chains, `tuf refresh` bounded client refresh across root rotation, `tuf verify-installed-targets` read-only installed-file verification, `tuf scan-installed-targets` read-only installed-directory reconciliation, `tuf prune-unrecorded-targets` bounded explicit unrecorded regular-file pruning, `tuf prune-unrecorded-entries` bounded explicit unrecorded entry pruning, `tuf prune-installed-targets` bounded explicit-target pruning with `--dry-run`/state update, `tuf fetch-targets` bounded multi-target directory installs with optional `--install-state` inventory, and `tuf sync-metadata`/`fetch-target` verified sync with optional `--state` local client state (see `client/registry-cli/README.md`).
- **Onboarding skill** — a distributable `signet-registry` skill teaching the discover → inspect → load → trust → use flow (see `skills/` and `.cursor/skills/signet-registry/`).

### Infrastructure
- System-level infra (compose, shared networking, shared volumes, env wiring): `infra/`
- Per-service infra:
  - `service/mcp/infra/`
  - `service/api/infra/`
  - `service/registry/infra/`
  - `service/webapp/knowledge-manager/infra/`
- Local operator entrypoint:
  - `cd infra && make up` (uses base + override compose files)

### Production deployment (two-repo rule)
- This repo ships release-tagged artifacts only: immutable, digest-pinned images
  and the Helm chart (`charts/signet`), published to GHCR
  (`ghcr.io/<owner>/signet/…`) by `.github/workflows/release.yaml` with the
  workflow's `GITHUB_TOKEN` — no cloud account or static credentials.
- The environment repo that owns Terraform state applies the pinned
  chart via the `signet-eks` module.
- Reusable Terraform modules live under `infra/terraform/modules/` (needed only
  for the AWS/EKS deployment path — the release pipeline itself is provider-free):
  - `signet-registry` — immutable ECR repos + GitHub OIDC publish role (optional ECR mirror)
  - `signet-data` — KMS, Secrets Manager, S3 artifacts, RDS Postgres, ElastiCache Redis, IRSA
  - `signet-eks` — version-pinned Helm release wrapper
- Deploy runbook: `docs/runbooks/deploy.md`; secrets: `charts/signet/SECRETS.md`.

### Human docs
- local operator guide: `docs/local-development.md`
- adopting the deployed registry: `docs/adoption.md`
- deploy runbook: `docs/runbooks/deploy.md`
- demo data reseed: `docs/runbooks/demo-reseed.md`
- WORM artifact storage (S3 Object Lock): `docs/runbooks/worm-artifacts.md`
- off-platform migration/cutover: `docs/runbooks/migration-cutover.md`
- service boundaries: `docs/service-map.md`
- registry domain/storage model: `docs/registry-model.md`
- SHACL-AF execution boundary (in-process vs sidecar): `docs/shacl-af-in-process-design.md`
- API reference: `docs/api-reference.md`
- MCP onboarding: `docs/mcp-onboarding.md`
- MCP data access (golden path: readiness → list → describe → query per source, with demo prompts): `docs/mcp-data-access.md`
- Process skills (the content pipeline, with the verified operational walkthrough): `docs/process-skills.md`
- Intent-driven workflows (the "SDK v3" killer app: end-to-end story, interaction map, trust checkpoints): `docs/intent-driven-workflows.md`
- Connector expansion (Pinot / Kafka / Kinesis: contract direction, read-only vs operational boundaries): `docs/connector-expansion.md`
- Bounded message sampling (`data.peek`, delivered slices 1–3; design record): `docs/data-peek-design.md`
- Beta trustability package (readiness battery `scripts/beta-readiness.sh`, certification recipe, safe-to-use read surfaces): `docs/beta-trustability.md`
- beta-v1 readiness and scope: `docs/beta-v1-readiness.md`
- docs index: `docs/README.md`

### Service entrypoints
- `service/mcp/README.md`
- `service/api/README.md`
- `service/registry/README.md`
- `service/shacl-runtime/README.md`
- `service/tessera-sidecar/README.md`
- `service/tessera-runtime/README.md`
- `service/webapp/README.md`
- `service/webapp/knowledge-manager/README.md`
- `client/registry-cli/README.md`
- `client/registry-sdk/README.md`

### Registry (agents/skills) direction
We are extending the system to provide a **graph-first registry** of agents and skills, exposed via canonical `registry.*` tools and the MCP adapter.

### Beta v1 recommendation
The most credible first beta should be scoped narrowly to:
- authenticated AI agents discovering agents and skills through `service/mcp`
- those agents loading linked artifact content from the registry
- internal operators managing registry metadata through `service/api`

The broader human knowledge-manager track under `service/webapp/knowledge-manager/` should be treated as a parallel product track, not as a release gate for the first internal beta unless explicitly expanded.

Current implementation note:
- the webapp now exists as a thin runnable admin surface over `service/api`
- the webapp now supports a minimal server-side management session and browser-driven skill lifecycle operations
- the webapp auth/session flow now aligns to the `service/api` auth direction: API-key fallback for local mode, Okta-style session acquisition for `okta` / `dual`
- the webapp session store is now durable via local SQLite persistence
- real Okta-backed ontology access via the Semantic Turkey / VocBench companion remains intentionally deferred
- ontology authoring is still intentionally externalized to VocBench / Semantic Turkey rather than rebuilt inside the repo webapp
- optional local VocBench / Semantic Turkey can be enabled as a compose companion for ontology-authoring experiments

### Credits

Signet is built by [Derek C.](https://github.com/therandomsecurityguy) and
[Pablo Ferrari](https://github.com/pabshazon).
