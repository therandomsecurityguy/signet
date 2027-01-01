# Signet registry — Python SDK

Typed read client plus client-side verification for Signet publications, for
the Python-heavy agent ecosystem. The verification helpers mirror the
TypeScript SDK (`@signet-registry/sdk`) verdict semantics exactly, and
`RegistryClient` exposes the same discovery/trust read surfaces.

```python
from datetime import datetime, timezone

from signet_registry import (
    RegistryClient,
    sha256_hex,
    verify_detached_signature,
    verify_envelope_signatures,
    verify_rfc6962_inclusion_proof,
    create_tuf_client_state,
    create_tuf_install_state,
    fetch_tuf_mirror_resource,
    fetch_tuf_verified_metadata,
    fetch_tuf_verified_root_update,
    fetch_tuf_verified_target,
    fetch_tuf_verified_targets,
    parse_tuf_client_state,
    parse_tuf_install_state,
    prune_tuf_install_state,
    refresh_tuf_client,
    update_tuf_client,
    select_tuf_mirror_candidates,
    serialize_tuf_client_state,
    serialize_tuf_install_state,
    verify_tuf_client_state,
    verify_tuf_install_state,
    tuf_client_state_previous_inputs,
    verify_tuf_mirrors_metadata,
    verify_tuf_root_metadata,
    verify_tuf_snapshot_metadata,
    verify_tuf_targets_metadata,
    verify_tuf_timestamp_metadata,
)

client = RegistryClient("http://localhost:3100")

# 1. Fetch the publication envelope through the typed read client.
envelope = client.get_skill_publication_envelope("skill:foo", 1)

# 2. Reproduce the registry's verification verdict locally.
# The operator's default demo signing key is ML-DSA-65 (PQC); a manifest
# with signing.algorithm="ed25519" uses demo-signing-key.pem instead.
pems = {"demo://signet/demo-pqc-signing-key": open("demo-pqc-signing-key.pem").read()}
verdict = verify_envelope_signatures(
    envelope=envelope,
    resolve_public_key=lambda key_ref: pems.get(key_ref),
)
assert verdict.canonical_json_sha256_matches and verdict.all_signatures_valid

# 3. Fetch artifact bytes with a local re-hash (never trust transport).
artifact = client.fetch_artifact(sha256=envelope["artifacts"][0]["sha256"])
assert artifact.digest_verified

# Discovery, graph, activity, attention, and advisory reliability summaries
results = client.search("pii handling", mode="semantic", entity_type="skill")
tasks = client.list_tasks(operation="publish", limit=10)
task = client.get_task("urn:sg:task:abc")
graph = client.get_graph_subgraph("urn:sg:skill:skill:foo", depth=2)
commits = client.list_commits(valid_at="2026-03-03T00:00:00Z")
commit = client.get_commit("c1", transaction_as_of="2026-03-10T00:00:00Z")
analysis = client.analyze_retention_root("root-1")
inbox = client.get_attention(category="recertification")
feedback = client.get_usage_feedback("urn:sg:skill-version:skill:foo@v1", window_days=30)

# Read-only advisory ontology governance
current = client.get_ontology_current()
drift = client.get_ontology_drift("skill-area/v1", target_ontology_version="skill-area/v2")
impact = client.get_ontology_impact(
    ontology_kind="skill_area",  # or "registry_shape"
    lifecycle="certified",
    entity_type="skill",
    limit=25,
)
published = client.get_published_ontology_impact(
    "urn:sg:skill-version:skill:foo@v1",
    "urn:sg:artifact:sha256:<64 lowercase hex>",
    ontology_kind="skill_area",  # or "registry_shape"
    target_ontology_version="skill-area/v2",
)
latest_published = client.get_latest_published_ontology_impact(
    ontology_kind="skill_area",
    entity_type="skill",
    limit=25,
    offset=0,
)

# Read-only TUF metadata inspection (local Content-Digest verification)
tuf_status = client.get_tuf_status("signet")
root = client.get_tuf_metadata("signet", role="root")
targets = client.get_tuf_metadata("signet", role="targets", version=2)
delegated = client.get_tuf_metadata(
    "signet", role="targets", role_name="skill-targets", version=1
)
raw_root = client.fetch_tuf_metadata("signet", role="root")
assert raw_root.digest_verified
target_content = client.fetch_tuf_target_content("signet", "skill-demo-v1.json")
tuf_verdict = client.verify_tuf_target("signet", "skill-demo-v1.json")

# Offline TUF metadata verification (bytes or UTF-8 text, no network)
local_root = verify_tuf_root_metadata(
    root=root_bytes,
    expected_sha256="<64-hex-root-sha256>",
    now=datetime.now(timezone.utc),
)
local_targets = verify_tuf_targets_metadata(
    root=root_bytes,
    targets=targets_bytes,
    # Required when the root declares snapshot/timestamp roles:
    snapshot=snapshot_bytes,
    timestamp=timestamp_bytes,
    # Required for declared delegation roles (keyed by role name):
    delegated_roles={"skill-targets": delegated_bytes},
    # Optional previous delegated metadata for version progression/replay checks:
    previous_delegated_roles={"skill-targets": previous_delegated_bytes},
    expected_root_sha256="<64-hex-root-sha256>",
    previous_targets=previous_targets_bytes,
    previous_snapshot=previous_snapshot_bytes,
    previous_timestamp=previous_timestamp_bytes,
    now=datetime.now(timezone.utc),
)
assert local_root.valid and local_targets.valid
local_mirrors = verify_tuf_mirrors_metadata(
    root=root_bytes,
    mirrors=mirrors_bytes,
    expected_root_sha256="<64-hex-root-sha256>",
    previous_mirrors=previous_mirrors_bytes,
    now=datetime.now(timezone.utc),
)
assert local_mirrors.valid
mirror_selection = select_tuf_mirror_candidates(
    root=root_bytes,
    mirrors=mirrors_bytes,
    expected_root_sha256="<64-hex-root-sha256>",
    kind="metadata",
    path="2.targets.json",
    now=datetime.now(timezone.utc),
)
assert mirror_selection.valid
fetched = fetch_tuf_mirror_resource(
    root=root_bytes,
    mirrors=mirrors_bytes,
    expected_root_sha256="<64-hex-root-sha256>",
    kind="metadata",
    path="2.targets.json",
    expected_sha256="<64-hex-sha256>",
    max_bytes=1024 * 1024,
    timeout_ms=10_000,
    now=datetime.now(timezone.utc),
)
assert fetched.valid
# Verify fetched.bytes with verify_tuf_*_metadata before trusting metadata.
synced = fetch_tuf_verified_metadata(
    root=root_bytes,
    mirrors=mirrors_bytes,
    expected_root_sha256="<64-hex-root-sha256>",
    previous_targets=previous_targets_bytes,
    previous_snapshot=previous_snapshot_bytes,
    previous_timestamp=previous_timestamp_bytes,
    previous_delegated_roles={"skill-targets": previous_delegated_role_bytes},
    max_bytes=1024 * 1024,
    timeout_ms=10_000,
    now=datetime.now(timezone.utc),
)
assert synced.valid
target = fetch_tuf_verified_target(
    root=root_bytes,
    mirrors=mirrors_bytes,
    expected_root_sha256="<64-hex-root-sha256>",
    target_path="skill-publication.json",
    max_bytes=4 * 1024 * 1024,
    timeout_ms=10_000,
    now=datetime.now(timezone.utc),
)
assert target.valid
root_update = fetch_tuf_verified_root_update(
    root=root_bytes,
    mirrors=mirrors_bytes,
    expected_root_sha256="<64-hex-root-sha256>",
    max_root_updates=8,
    max_bytes=1024 * 1024,
    timeout_ms=10_000,
    now=datetime.now(timezone.utc),
)
assert root_update.valid
# root_update.root.bytes is the final verified root (current root if up to date).
updated = update_tuf_client(
    root=root_bytes,
    mirrors=mirrors_bytes,
    expected_root_sha256="<64-hex-root-sha256>",
    target_paths=("alpha.json", "skill-beta.json"),
    now=datetime.now(timezone.utc),
)
assert updated.valid
# updated.refresh, updated.targets, and optional updated.install_state are verified.
state = create_tuf_client_state(synced)
state_text = serialize_tuf_client_state(state)
previous_inputs = tuf_client_state_previous_inputs(parse_tuf_client_state(state_text))
# Pass previous_inputs keys to fetch_tuf_verified_metadata/fetch_tuf_verified_target.
state_verdict = verify_tuf_client_state(
    state=state_text,
    root=root_bytes,
    expected_root_sha256="<64-hex-root-sha256>",
    now=datetime.now(timezone.utc),
)
```

What you get:

- `verify_envelope_signatures` — canonical-JSON digest recomputation, per
  signature digest match, and crypto over the canonical bytes (ed25519,
  ed448, rsa-sha256, ecdsa p-256/p-384, and **ml-dsa-65** — FIPS 204
  post-quantum) against keys you trust. Key type binds strictly to the
  algorithm label; encodings are canonical `base64:`/`hex:` only.
- `verify_provenance_signature` — the registry's `valid` / `stale` /
  `invalid` verdict logic for provenance exports.
- `verify_rfc6962_inclusion_proof` + `rfc6962_leaf_hash` — transparency-log
  inclusion proofs (the same tree math the registry and Tessera use).
- `RegistryClient.fetch_artifact` — content-addressed byte access with a
  local re-hash and `Content-Digest` header agreement check.
- `RegistryClient.get_artifact_retention(sha256=... | artifact_urn=...)` — read-only WORM
  immutability report (`sha256`, `present`, `object_lock` mode/retention/
  legal-hold or null on non-WORM backends, and `immutability_enforced`; 404
  `ARTIFACT_NOT_FOUND` for missing artifacts; no writes).
- `RegistryClient.renew_tuf_timestamp(repository_id, *,
  min_remaining_seconds=None, lifetime_seconds=None)` — authenticated
  management-plane online timestamp renewal (`tuf:write`). Validates repository
  ID and 0..31536000 / 1..31536000 integer bounds locally before POSTing
  `/v1/tuf/repositories/{id}/timestamp/renew`; returns the accepted/skipped
  summary (versions, expiry, clamping flags, sanitized signer metadata).
  Requires the API deployment to configure an external `TUF_SIGNER_URL`
  signer; signer output is re-verified against trusted root keys/threshold/PQC.
  Fresh timestamps skip (`skipped: true`), exact deterministic replay returns
  `created: false`, and signer/threshold/PQC/conflict errors surface as
  `RegistryClientError` with their HTTP status/code. See
  `docs/tuf-signer-custody.md`.
- `RegistryClient` TUF reads — `get_tuf_status`, `get_tuf_metadata`,
  `fetch_tuf_metadata` (exact bytes, parsed document, local SHA-256, and
  `digest_verified`; roles `root`, `targets`, `snapshot`, `timestamp`, or
  `mirrors`, plus delegated targets via `role="targets", role_name=...`),
  `fetch_tuf_target_content`, and `verify_tuf_target` (includes `targets_role`
  for delegated resolution). Parsed metadata reads fail closed when
  `Content-Digest` is missing or mismatched; no TUF repository-metadata writes
  are exposed.
- `RegistryClient` TUF client-state custody — authenticated, per-principal
  custody over `/v1/tuf-client-state/{repository_id}` (requires an API token):
  `get_tuf_client_state`, `put_tuf_client_state(repository_id, state, expected_revision=...)`,
  and `delete_tuf_client_state(repository_id, expected_revision=...)`. Custody
  pointers/records are owner-scoped and revision-CAS guarded; writes require
  the `tuf:write` scope and store canonical JCS JSON snapshots in CAS under a
  1 MiB cap (raw request body 2 MiB); deletes write a cleared tombstone while
  CAS snapshots remain immutable, and a later PUT recreates at the next revision
  (with or without the tombstone revision). A PUT with `expected_revision` on
  an absent record fails 404 `TUF_CLIENT_STATE_NOT_FOUND`. Snapshot bytes live
  in the shared content-addressed artifact store and are retrievable by digest
  through the anonymous artifact API, so custody is not a secret store. Custody
  validates only the minimal v1 envelope (not the full SDK parser) and is not
  cryptographic authentication — re-verify retrieved state with
  `verify_tuf_client_state` against a pinned root.
- Offline TUF verifiers — `verify_tuf_root_metadata`,
  `verify_tuf_snapshot_metadata`, `verify_tuf_timestamp_metadata`,
  `verify_tuf_targets_metadata`, and `verify_tuf_mirrors_metadata` (plus the
  verified mirror/fetch/update/refresh helpers below) require PQC-only
  thresholds by default (`require_pqc=True`): every role threshold—including
  both old and new root thresholds during rotation—must be met by valid
  ML-DSA (FIPS 204: ML-DSA-44/65/87) signatures alone. Classical signatures are
  still verified/reported but do not count; insufficient PQC fails closed with
  `TUF_PQC_THRESHOLD_NOT_MET`. Pass `require_pqc=False` only as an explicit
  interoperability/testing opt-out for classical signatures. `require_pqc` must
  be a boolean (`TUF_OPTION_INVALID` otherwise). These helpers reproduce the
  TS SDK/CLI bounded parser and crypto semantics locally: root digest pin or
  `previous_root` anchor (required), self/old-root thresholds, dual-threshold
  rotation, standalone root-bound snapshot/timestamp verification (role
  configuration, threshold, root binding, expiry bounds, optional binding
  checks against supplied `targets`/`delegated_roles`/`snapshot` documents
  (structurally parsed, caller-trusted inputs), and optional
  previous-snapshot/timestamp version `+1` progression), consistent-snapshot
  parsing/downgrade checks, expiry, root binding,
  version progression, full snapshot/timestamp chain verification, delegated
  targets verification via `delegated_roles` (including optional
  `previous_snapshot`/`previous_timestamp` progression and
  `previous_delegated_roles` version `+1` progression or identical replay for
  still-active roles, reported as
  `checks.delegated_version_progression_verified`), and mirrors metadata
  verification against a pinned root (mirrors role threshold, root binding,
  expiry, optional `previous_mirrors` version `+1` or identical replay;
  conflicting same-version bytes fail `TUF_VERSION_CONFLICT`, rollback/skip
  fails `TUF_VERSION_ROLLBACK`) when configured. `previous_mirrors` is parsed
  as a caller-trusted local version hint and is not re-authenticated against
  the pinned root.
- Offline mirror candidate selection — `select_tuf_mirror_candidates(...)`
  runs root-pinned mirrors verification and returns ordered matching
  `TufMirrorCandidate` entries (`mirror_index`, `urlbase`, `path_prefix`, `url`,
  `matched_pattern`, optional `custom`) for a safe relative metadata/target
  path with `*`/`?` pattern matching and `urlbase` + `metapath`/`targetspath`
  URL construction. Patterns match the repository-layout path (including
  `<parent-dirs>/<sha256>.<basename>` consistent-snapshot targets); selection
  paths allow 1-16 segments up to 300 characters each and total length at most
  600 characters, and mirror content patterns are capped at 600 characters and
  16 segments. Invalid requests fail `TUF_MIRROR_SELECTION_INVALID`; no
  match fails `TUF_MIRROR_NOT_FOUND`; no network requests or downloads occur.
- Bounded single-resource mirror fetch — `fetch_tuf_mirror_resource(...)` runs
  selection first, then fetches the selected metadata/target path in mirror
  order within one shared timeout budget (default 10,000 ms; 1..60,000).
  Redirects (3xx) and non-200 responses are refused; bodies are size-capped
  (default 1 MiB; max 16 MiB) and timeout-cancelled; optional `expected_length`
  and `expected_sha256` fail closed with failover to the next candidate.
  Returns `TufMirrorFetchResult` (`valid`, `reason`, `fetched`, `url`,
  `sha256`, `length`, `attempts`, `bytes`); invalid options fail
  `TUF_MIRROR_FETCH_INVALID`, exhausted candidates fail
  `TUF_MIRROR_FETCH_FAILED`, and success reason is `fetched`. The helper does
  not verify TUF metadata signatures itself.
- Bounded verified metadata bundle sync — `fetch_tuf_verified_metadata(...)`
  verifies the pinned root, then fetches+verifies `timestamp.json` → snapshot
  → targets → snapshot-bound delegated roles in dependency order through
  verified mirrors using consistent-snapshot versioned filenames (or legacy
  unversioned `targets.json`), with optional previous-metadata progression
  inputs and one shared fetch-attempt timeout budget (expired budget before a
  document fetch or final verification fails `TUF_METADATA_SYNC_TIMEOUT`;
  crypto/selection overhead outside fetch calls is not separately metered);
  signed snapshot/targets/delegated length/SHA-256 metadata are forwarded as
  expected fetch checks so corrupt mirror bytes fail over before final chain
  verification. Returns `TufMetadataSyncResult` with
  verified `timestamp`/`snapshot`/`targets`/`delegated` `TufSyncedMetadataDocument`
  entries (`path`, `url`, `sha256`, `length`, `attempts`, `bytes`), aggregate
  `attempts`, and full-chain `verification`. Consistent roots without paired
  snapshot/timestamp roles fail `TUF_METADATA_SYNC_REQUIRES_SNAPSHOT_ROLES`;
  invalid options fail `TUF_METADATA_SYNC_INVALID`; fetch and
  timestamp/snapshot/legacy-targets verification failures fail closed with
  `failed_path`/`attempts`, and final full-chain verification failures attach
  `verification` without `failed_path`. Root rotation is handled by the
  separate `fetch_tuf_verified_root_update` helper; multi-target installation
  and timestamp scheduling are not performed by this helper (use
  `fetch_tuf_verified_targets` and `create_tuf_install_state` for bounded
  target installation/inventory); the verified result can be persisted locally
  with `create_tuf_client_state`.
- Bounded verified target fetch — `fetch_tuf_verified_target(...)` runs
  verified metadata sync, resolves a canonical relative `target_path` (1-16
  safe segments, total at most 512 ASCII characters) through top-level or
  pre-order delegated targets (segment-aware `*`/`?`/`**` path globs or hash
  prefixes, terminating semantics, cycle/depth bounds), and downloads the
  hash-prefixed basename `<parent-dirs>/<sha256>.<basename>` consistent or plain
  legacy target filenames through verified mirrors using signed length/SHA-256
  checks under a shared metadata-sync + target timeout.
  Returns `TufVerifiedTargetResult` with `targets_role`, `targets_version`,
  `target_sha256`, `length`, verified `document` (`TufSyncedMetadataDocument`),
  `metadata`, and aggregate `attempts`. Invalid paths fail
  `TUF_TARGET_PATH_INVALID`, missing targets `TUF_TARGET_NOT_FOUND`, oversized
  targets `TUF_MIRROR_FETCH_TOO_LARGE`, and metadata/target fetch failures
  carry `failed_path`; path-validation and target-resolution failures leave
  `failed_path` unset. Mirror-fetch timeout attempts report
  `TUF_MIRROR_FETCH_FAILED` with `TUF_MIRROR_FETCH_TIMEOUT`;
  `TUF_TARGET_FETCH_TIMEOUT` fires only when the shared budget is exhausted
  before target download starts. Publication verification/revocation are not
  performed; `result.metadata` can be persisted locally with
  `create_tuf_client_state`. Use `fetch_tuf_verified_targets` for a bounded
  multi-target batch and `create_tuf_install_state` for bounded target install
  inventory.
- Bounded verified multi-target fetch — `fetch_tuf_verified_targets(...)`
  validates 1..32 unique canonical `target_paths` before any network request
  (1-16 safe relative segments, total at most 512 ASCII characters;
  case-insensitive exact and file/directory prefix collisions rejected),
  resolves all paths through top-level or pre-order delegated targets
  before downloading any target, and runs one verified metadata sync plus
  sequential verified target downloads with signed length/SHA-256 checks under
  one shared timeout budget across metadata sync and all target downloads
  (bounds fetch attempts; mirror selection/verification crypto overhead outside
  fetch calls is not separately metered and is incurred per target).
  `max_bytes` applies per metadata document and per target (retained bytes
  bounded by `max_bytes × (up to 67 metadata documents + 32 targets)`). Returns
  `TufVerifiedTargetsResult` (`valid`, `reason`, root/repository context,
  `target_paths`, per-target `TufVerifiedTargetEntry` items with role/version/
  digest/length/verified `document`/target-fetch `attempts`, aggregate
  `attempts`, `metadata`, `failed_path` layout filename and `failed_target_path`
  logical path). Invalid/duplicate/over-32 path batches fail
  `TUF_TARGET_PATHS_INVALID` (or `TUF_TARGET_PATH_INVALID`) before network;
  resolution failures fail before any target download; signed target length
  above `max_bytes` is checked per target during the download loop (earlier
  targets may already be fetched and retained in `targets` for diagnostics);
  download failures return previously verified entries plus the failing entry
  while overall `valid` is false. Publication verification/revocation are not
  performed; `create_tuf_install_state` persists or merges bounded install
  inventory from the result.
  Missing required chain inputs fail closed with
  `TUF_SNAPSHOT_REQUIRED`/`TUF_TIMESTAMP_REQUIRED`; supplying chain inputs for
  a legacy root fails closed with `TUF_SNAPSHOT_TIMESTAMP_UNEXPECTED`; missing
  delegated metadata fails with `TUF_DELEGATED_METADATA_REQUIRED`.
  Missing anchors and profile/crypto failures return structured `valid=False`
  verdicts
  (`TUF_ROOT_ANCHOR_REQUIRED` when unanchored) rather than throwing; no
  network request is made.
- Bounded target install inventory — `create_tuf_install_state(result,
  previous_state=None)`, `serialize_tuf_install_state(state)`, and
  `parse_tuf_install_state(document)` persist and merge bounded install
  inventory from a successful `TufVerifiedTargetsResult` as `TufInstallState`
  (`state_version=1`, `repository_id`, and sorted `targets` mapping canonical
  multi-segment target path -> `TufInstallStateTarget` with `sha256`, `length`,
  `targets_role`, `targets_version`, `root_sha256`, and `root_version` from the
  verified batch that installed/updated the entry). `create_tuf_install_state`
  requires 1..32 successfully verified batch entries, checks each document
  digest/length/layout, and optionally merges a previous state: repository ID
  must match, previously recorded entries not in the new batch are preserved,
  requested paths replace their entries with the new context, and
  case-insensitive path conflicts are rejected. Parsing/serializing validates
  strict JSON/UTF-8/schema/allowed fields, safe-integer versions/lengths,
  case-insensitively unique canonical target paths without file/directory
  prefix conflicts, 64-hex digests, at most 256
  accumulated entries, and a 1 MiB document size cap (with bounded JSON
  depth/node/string limits); serialization produces deterministic sorted key
  order (TS JavaScript integer-index-like keys follow JS object ordering, so
  cross-language bytes may differ in order for such paths while parsing is
  order-independent). Failures raise `TufInstallStateError`
  (`code = "TUF_INSTALL_STATE_INVALID"`).
  State is caller-managed local inventory (not cryptographically
  authenticated): parsing is structural only, does not re-verify metadata
  signatures/root trust, does not itself inspect installed files on disk (see
  `verify_tuf_install_state` below for caller-supplied byte/length/digest
  verification), and is not a substitute for verifying metadata/targets; the
  SDK inventory helpers do not delete/prune files on disk or reconcile files
  absent from the inventory (see `prune_tuf_install_state` below for in-memory
  state-entry removal; CLI `tuf prune-installed-targets` performs bounded local
  verified deletion).
- Bounded read-only installed-target verification —
  `verify_tuf_install_state(state, files)` validates install state structurally
  (invalid state raises `TufInstallStateError`) and verifies caller-supplied
  bytes/UTF-8 text for each recorded target path against its recorded length
  and SHA-256. Returns `TufInstallStateVerificationResult` (`valid`, `reason`,
  `message?`, `repository_id`, `checked`, `verified`, `failed`, `missing`, and
  sorted `targets` of `TufInstalledTargetVerdict` with `target_path`, `valid`,
  `status` `verified`/`missing`/`length_mismatch`/`digest_mismatch`/`invalid`,
  `reason`, `message?`, expected/actual digest/length, and recorded
  role/version/root context). Missing files report
  `TUF_INSTALLED_TARGET_MISSING`; mismatches report
  `TUF_INSTALLED_TARGET_LENGTH_MISMATCH`/`TUF_INSTALLED_TARGET_DIGEST_MISMATCH`;
  invalid values or files mappings report `TUF_INSTALLED_TARGET_INVALID`.
  `failed` includes missing entries; extra files not recorded in state are
  ignored. Verification is read-only and structural: it does not re-verify
  metadata/signatures/root trust or touch files.
- Bounded in-memory install-state pruning — `prune_tuf_install_state(state,
  target_paths)` validates state structurally (invalid state raises
  `TufInstallStateError`) and requires 1..32 unique canonical target paths
  (case-insensitive duplicate/prefix rejection) that are all recorded in state
  (invalid selection raises `TufInstallPruneError`, `code =
  "TUF_INSTALL_PRUNE_INVALID"`). It returns `TufInstallStatePruneResult`
  (`state`, sorted `removed` tuple of `TufInstallStateRemovedTarget` with
  `target_path`, `sha256`, `length`, `targets_role`, `targets_version`,
  `root_sha256`, and `root_version`, and sorted `remaining_target_paths`)
  without mutating the input; pruning all entries yields an empty `targets`
  map. This is a pure in-memory state transformation: it does not inspect,
  verify, or delete files and does not re-verify metadata signatures/root
  trust.
- Bounded verified root update — `fetch_tuf_verified_root_update(...)` verifies
  the pinned current root before any fetch and fetches a bounded next-version
  root update chain through mirrors metadata verified against that pinned root
  (original root/mirrors URL allowlist reused; mirrors metadata must authorize
  root paths or selection fails with `TUF_MIRROR_NOT_FOUND`). Consistent-
  snapshot roots fetch sequential `<n>.root.json` files and stop when every
  matching mirror returns HTTP 404 for the next version; legacy roots fetch
  unversioned `root.json` once (identical digest reports `up_to_date`; skipped
  versions fail `TUF_VERSION_ROLLBACK`), with a bounded fallback to
  `<version+1>.root.json` when every matching mirror returns HTTP 400 or 404
  (legacy→consistent transitions and lagging legacy clients with available
  intermediate versioned roots; unversioned roots that enable
  `consistent_snapshot` continue versioned updates, and all-404 after at least
  one applied fallback update ends the chain). Each applied update verifies old-root/new-root
  thresholds, version `+1`, strictly later expiry progression, and no
  consistent-snapshot downgrade, with fetched bytes cross-checked against the
  fetch result SHA-256. Options include shared `timeout_ms` budget (default
  10,000; max 60,000; selection/crypto overhead outside fetch calls is not
  separately metered), per-document `max_bytes` (default 1 MiB; max 16 MiB;
  retained update bytes bounded by `max_root_updates × max_bytes`), and
  `max_root_updates` 1..32 (default 8; one bounded probe detects
  `TUF_ROOT_UPDATE_LIMIT_EXCEEDED`). Returns `TufRootUpdateResult` (`valid`,
  `reason = "updated"|"up_to_date"`, final `root` `TufVerifiedRootDocument`,
  `updates` `TufSyncedRootDocument` chain (including per-root
  `consistent_snapshot`), aggregate `attempts`,
  previous/final root context). Failures are all-or-nothing: base pinned-root
  context with `valid=False`, empty `updates`, `root=None`, and aggregate
  `attempts`; fetch/verification failures carry `failed_path`, while
  pre-network root-pin/option failures do not. Invalid options fail
  `TUF_ROOT_UPDATE_INVALID`. `TUF_ROOT_UPDATE_TIMEOUT` fires only when the
  shared budget is exhausted before a fetch starts; an in-fetch mirror/body
  timeout yields `TUF_MIRROR_FETCH_FAILED` with a
  `TUF_MIRROR_FETCH_TIMEOUT` attempt. It does not itself re-sync metadata or
  update client state after rotation; use `refresh_tuf_client` below to compose
  root update, reissued mirrors verification, metadata sync, and new state.
- Bounded client refresh across root rotation — `refresh_tuf_client(root=...,
  mirrors=..., expected_root_sha256=..., updated_mirrors=None,
  previous_state=None, previous_mirrors=None, previous_targets=None,
  previous_snapshot=None, previous_timestamp=None,
  previous_delegated_roles=None, repository_id=None, now=None,
  max_root_updates=None, max_bytes=None, timeout_ms=None)` composes bounded
  root update, per-root mirrors verification, metadata sync, and
  `TufClientState` creation under one shared fetch-attempt timeout budget. It
  verifies input mirrors against the starting root, then traverses each
  applied root update in order: for each root it fetches the next-version
  reissued mirrors document (`<previous_mirrors_version+1>.mirrors.json` for
  consistent-snapshot roots or `mirrors.json` for legacy) through the currently
  verified mirrors/root pair and verifies it under that root with
  previous-mirrors progression, carrying the verified document into the next
  step. `updated_mirrors` replaces only the final step's fetch (verified
  locally under the final root from preceding verified mirrors); intermediate
  steps are still auto-fetched/verified and fail closed when missing or
  invalid. When the root is unchanged and `updated_mirrors` is omitted, input
  mirrors are reused; with `updated_mirrors` on an unchanged root it verifies
  against input mirrors. Multi-root chains with per-root reissued mirrors are
  traversed when each successive mirrors document is reachable through the
  preceding verified mirrors (consistent-snapshot versioned files or legacy
  mirror URLs serving each reissue); legacy `mirrors.json` serving only the
  latest version fails closed. Root documents themselves are still fetched
  through the starting root-pinned mirrors. Metadata sync runs under final
  root/verified mirrors with remaining budget
  and optional previous inputs or `previous_state` (converted to previous
  inputs; must match starting root context and conflicts with raw previous
  inputs). Returns `TufClientRefreshResult` (`valid`, `reason="refreshed"` on
  success, `root_updated`, previous/final root context, `root_update`,
  `mirrors_verification`, `mirrors` `TufVerifiedMirrorsDocument`, `metadata`,
  `state`, `failed_path`, aggregate `attempts`). Failures propagate stage
  reasons (`TUF_ROOT_UPDATE_*`, `TUF_MIRROR_FETCH_*`/`TUF_MIRROR_NOT_FOUND` for
  auto mirrors fetch, `TUF_MIRRORS_*`, metadata sync codes), use
  `TUF_CLIENT_REFRESH_TIMEOUT` when shared budget is exhausted before a
  subsequent stage fetch, `TUF_CLIENT_REFRESH_INVALID` for invalid input/state
  conflicts, and `TufClientStateError` code `TUF_CLIENT_STATE_INVALID` for
  invalid/mismatched previous state; failures retain completed earlier-stage
  context but omit state. Missing/invalid intermediate mirrors fail closed
  preserving completed `root_update` context and aggregate `attempts`;
  verification failures expose the failing intermediate `mirrors_verification`.
  State is returned but not persisted; target content and install inventory are
  untouched.
- Bounded client update orchestration — `update_tuf_client(root=...,
  mirrors=..., expected_root_sha256=..., target_paths=..., updated_mirrors=None,
  previous_state=None, previous_install_state=None, previous_mirrors=None,
  previous_targets=None, previous_snapshot=None, previous_timestamp=None,
  previous_delegated_roles=None, repository_id=None, now=None,
  max_root_updates=None, max_bytes=None, timeout_ms=None,
  require_pqc=True)` composes refresh across root rotation with verified target
  resolution/download and bounded install-state creation/merge under one shared
  timeout budget. It validates 1..32 unique canonical target paths and optional
  previous install state (case-insensitive exact/prefix path conflicts, 256-entry bound, and
  repository mismatch against `repository_id`/`previous_state`) before network, reuses
  the refreshed verified metadata bundle without a second metadata sync,
  downloads target content using the final verified root/mirrors context and
  remaining budget, and returns `TufClientUpdateResult` (`valid`,
  `reason="updated"`, root/previous context, `target_paths`, `refresh`,
  `targets`, optional merged `install_state`, `failed_path`,
  `failed_target_path`, aggregate `attempts`). Failures propagate refresh or
  target stage reasons; `TUF_CLIENT_UPDATE_TIMEOUT` fires when the budget is
  exhausted before target fetch and `TUF_CLIENT_UPDATE_INVALID` for missing
  refresh context; target failures preserve valid refresh context and omit
  `install_state`. It does not schedule timestamps, persist files, prune
  targets, or implement a complete TUF updater protocol.
- Bounded local staged updater — `check_tuf_staged_update(...)` plans a
  verified staged update without writes (re-authenticates `previous_state`
  against the pinned root, refreshes metadata, enforces high-water
  byte-identical same-version replay or exact `+1` progression, rejects raw
  previous-metadata inputs, returns `TufStagedUpdatePlan` with target
  `install`/`update`/`unchanged` actions and versions);
  `create_tuf_staged_update(update=..., previous_generation_id=None,
  previous_state=None, previous_target_files=None, now=None,
  require_pqc=True)` builds a self-contained immutable generation bundle
  (`TufStagedUpdateResult` with `generation_id`, canonical
  `manifest_bytes`, bounded `files` mapping, client/install state) including
  preserved target bytes; `parse_tuf_generation_manifest(document)`,
  `verify_tuf_staged_update(manifest=..., files=..., generation_id=None,
  now=None, require_pqc=None)` (`TufStagedUpdateVerification`), and
  `validate_tuf_staged_update_high_water(previous_state, next_state)` mirror
  the TypeScript SDK manifest/bounds/error semantics (`TufStagedUpdateError`,
  `TUF_STAGED_UPDATE_*`, `TUF_GENERATION_CORRUPT`). The same checked-in
  `python-tuf 7.0.1`/`securesystemslib 1.6.0` fixture corpus under
  `security/tuf-interop-vectors/` is exercised by the Python SDK verifier
  tests; the directory also contains standard-profile Ed25519,
  P-384/RSA-PSS standard-canonical PEM-key, and TAP21 ML-DSA fixtures verified
  with the real `python-tuf` updater (and `go-tuf/v2` for the Ed25519 fixture),
  and `get_tuf_status` returns the read-only `external_updater` compatibility
  posture/blockers.
- Bounded local TUF client state — `create_tuf_client_state(metadata),
  `serialize_tuf_client_state(state)`, `parse_tuf_client_state(document)`, and
  `tuf_client_state_previous_inputs(state)` persist/restore a successful
  `TufMetadataSyncResult` as `TufClientState` (`state_version=1`, repository and
  root pin context, consistent-snapshot flag, optional `timestamp`/`snapshot`,
  `targets`, and optional sorted `delegated` `TufClientStateEntry` records with
  `version`, `sha256`, `length`, `expires`, `text`). Validation enforces strict
  JSON/schema/allowed fields, safe-integer/document length/SHA-256/expiry/version
  consistency, top-level vs delegated `role_name`, root-context binding of
  every embedded document, timestamp/snapshot pairing (both or neither;
  consistent-snapshot states require both; delegated roles require both),
  timestamp expires-within-snapshot order, snapshot targets/delegated meta
  bindings, timestamp snapshot binding, and active delegation-declaration role
  set match; chain-enabled legacy-layout bundles (`consistent_snapshot=False`
  with snapshot/timestamp/delegated metadata) are supported. Failures raise
  `TufClientStateError` (`code = "TUF_CLIENT_STATE_INVALID"`). `tuf_client_state_previous_inputs` returns a
  dict with `previous_targets` plus optional `previous_snapshot`,
  `previous_timestamp`, and `previous_delegated_roles` suitable for
  `fetch_tuf_verified_metadata`/`fetch_tuf_verified_target`. State is
  caller-managed local cache, not server-custodied trust state: parsing is
  structural and does not re-verify signatures/root trust, and previous inputs
  remain caller-trusted progression hints; it excludes mirrors metadata,
  target install inventory, and root rotation state. Use
  `verify_tuf_client_state` (below) to re-authenticate persisted state offline
  against a pinned root.
- Offline client-state re-authentication — `verify_tuf_client_state(state=...,
  root=..., expected_root_sha256=..., repository_id=None, now=None,
  require_pqc=True)` parses/validates the state (`TufClientState`, JSON
  mapping, UTF-8 text, or bytes), requires the root digest pin, matches state root context
  (`root_sha256`/`root_version`/`repository_id`/`consistent_snapshot`) against
  the pinned root metadata, and runs full TUF chain verification over embedded
  timestamp/snapshot/targets/delegated metadata. Returns
  `TufClientStateVerification` (`valid`, `reason`, `state_version`,
  `repository_id`, `root_sha256`, `root_version`, `consistent_snapshot`,
  `checks: TufClientStateVerificationChecks`, `message`, `chain`) with
  structured `valid=False` failures, no network calls, and no writes. This is
  offline local-state re-authentication (separate from the authenticated custody
  methods above); it does not enforce a trusted version high-water mark, so
  rollback/freshness protection requires caller-maintained progression state.
- Read-only time-aware navigation and planning reads:
  `list_commits(valid_at=..., transaction_as_of=...)`,
  `get_commit(commit_id, valid_at=..., transaction_as_of=...)`,
  `list_refs(commit_urn=..., valid_at=..., transaction_as_of=...)`,
  `get_ref(ref_name, valid_at=..., transaction_as_of=...)`,
  `get_ref_history(ref_name, valid_at=..., transaction_as_of=...)`,
  `list_tags(commit_urn=..., valid_at=..., transaction_as_of=...)`,
  `get_tag(tag_name, valid_at=..., transaction_as_of=...)`,
  `list_workspaces(base_commit_urn=..., valid_at=..., transaction_as_of=...)`,
  `get_workspace(workspace_id, valid_at=..., transaction_as_of=...)`,
  `get_workspace_history(workspace_id, valid_at=..., transaction_as_of=...)`,
  `list_artifact_manifests()`, `get_artifact_manifest(manifest_id)`,
  `list_retention_roots()`,
  `analyze_retention_root(root_id, valid_at=..., transaction_as_of=...)`,
  `preview_gc_plan(root_id, valid_at=..., transaction_as_of=...)`,
  `list_gc_jobs()`, `get_gc_job(job_id)`,
  `list_gc_job_executions(job_id)`,
  `get_gc_job_reclamation_preview(job_id)`,
  `list_gc_job_reclamations(job_id)`, and
  `list_gc_job_reclamation_approvals(job_id)`. These wrap the anonymous
  `/v1/time-aware/*` reads
  (pointer list/detail filters honor `transaction_time`/`valid_from`/`valid_to`
  metadata alongside target/base commit visibility) and never create
  commits/workspaces/GC jobs or execute/replan/reclaim GC.
- `list_public_keys(limit=..., offset=...)` / `get_public_key(key_ref)` —
  read-only trusted public-key record reads (optional pagination with
  client-side validation for limit 1..500 and non-negative offset; detail
  returns the key node and linked artifact references; missing keys fail with
  404 `PUBLIC_KEY_NOT_FOUND`; no writes, rotation, or revocation).
- `get_trust_root_posture(expiring_within_days=...)` — read-only trust-root
  rotation posture: key windows, rotation chain links/evidence, and the
  expiring/expired/revoked/superseded-without-successor attention list
  (optional 1..365-day expiry window); no writes or secrets.
- `get_witness_coverage(include_scoring=...)` — read-only trust-aware cross-log
  witness coverage from currently-trusted cryptographic evidence
  (per-log/total checkpoints witnessed, recency, cross-log totals, witness/log
  trust status; revoked/untrusted entries contribute zero counts); optional
  keyword boolean `include_scoring` adds advisory deterministic trust scoring
  never read by gates.
- `list_policy_packages()` / `get_policy_package(policy_version)` — read-only
  policy packages with normalized gates (`null` when unreadable) and shapes
  (404 `POLICY_PACKAGE_NOT_FOUND` for missing records; no gate execution or
  writes).
- `simulate_policy_package(policy_version, publication_urns)` — dry-run one
  exact registered policy against 1..25 publication URNs with zero lifecycle
  side effects; returns per-target conformity/failures/violations and policy
  layer resolution (client-side input bounds; HTTP route requires an
  authenticated `policies:write` principal; missing policies fail with
  `POLICY_PACKAGE_NOT_FOUND`).
- `list_ontology_packages()` / `get_ontology_package(ontology_version)` —
  read-only ontology packages with supersession lineage, kind/format,
  canonical RDF digest, and document (404 `ONTOLOGY_PACKAGE_NOT_FOUND` for
  missing records; no writes, currency inference, or recertification).
- `list_de_facto_terms(status=...)` /
  `get_de_facto_terms_analysis(ontology_version=..., origin=..., since=...,
  until=..., window_days=...)` — read-only de facto vocabulary terms and
  advisory corpus analysis with additive privacy-bucketed runtime observation
  summaries (optional exact status/ontology-version, origin
  all/draft_validation/runtime_observation, since/until, and window_days
  1..365 filters with client-side validation; no writes, candidate recording,
  review/promotion, or ontology mutation; runtime ingestion is API-only).
- `list_advisories(limit=..., offset=...)` / `get_advisory(advisory_id)` —
  read-only recorded threat-intel advisories with signature verification state
  and matched publications/outcomes (404 `ADVISORY_NOT_FOUND` for missing
  records; client-side validation for positive limit/non-negative offset).
- `get_skill_gate_hints(skill_key, version)` /
  `get_agent_gate_hints(agent_key, version)` — read-only non-throwing mirror of
  bound-policy publish/certify gates (applicability/satisfaction/reasons and
  `would_publish`/`would_certify`; missing versions fail with
  `SKILL_VERSION_NOT_FOUND`/`AGENT_VERSION_NOT_FOUND`; no publishing,
  certifying, gate execution, or writes).
- `list_pending_reviews()` — read-only pending human-review queue (sorted
  validated/published versions whose review status is not approved; no review
  decisions, lifecycle changes, gate evaluation, or writes).
- `get_usage_signal(publication_urn=... | artifact_sha256=...)` —
  read-only aggregate deployment-local usage counts/timestamps for one target
  (returns the signal or `None` when unrecorded; no identities or writes).
- `get_usage_feedback(publication_urn, window_days=30|90)` — read-only bounded
  advisory consumer reliability summary (404 `USAGE_FEEDBACK_PUBLICATION_NOT_FOUND`
  for missing versions; privacy-suppressed environment buckets; no actor
  identities, writes, or trust-ranking effect).
- `list_webhook_subscriptions(limit=..., offset=...)`,
  `get_webhook_subscription(subscription_id)`, and
  `list_webhook_deliveries(subscription_id, limit=..., offset=...)` —
  authenticated read-only webhook subscription/cursor and durable delivery
  history inspection (GET-only; client-side bounds validation; no signing
  secret returned; 404 `WEBHOOK_SUBSCRIPTION_NOT_FOUND` for missing
  subscriptions; no MCP exposure or mutations).
- `list_events(event_type=..., publication_urn=..., logical_key=..., since=..., until=..., after_position=..., limit=...)`
  — read-only governance lifecycle event feed (newest-first, or ascending with
  `after_position`; exact filters, inclusive `since`/`until` on newest-first
  reads only, `limit` 1..200, client-side numeric validation; no writes and
  SSE remains API-only).
- `get_governance_log()` / `get_governance_log_proof(leaf_index)` /
  `replay_governance_log()` — read-only internal governance Merkle log state,
  per-leaf RFC 6962 inclusion proof, and root-recomputation replay check
  (404 `GOVERNANCE_LOG_LEAF_NOT_FOUND` for missing leaves; no writes).
- `get_governance_transparency_comparison()` — read-only
  governance-log/companion-log anchoring comparison
  (`consistent`/`companion_empty`/`divergent`; 409
  `TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED` when the companion is not
  configured).
- `get_recertification_queue(state=..., entity_type=..., limit=..., offset=...)`
  — read-only freshness-derived recertification queue; no writes or automatic
  recertification.
- `list_revalidation_jobs()` / `get_revalidation_job(job_id)` — read-only
  durable revalidation job records (including explicit `scope: "ontology_impact"`
  jobs and their recorded ontology-impact/count properties); no writes or job
  execution.
- `RegistryClient` read parity with the TS SDK: skills/agents and versions,
  publication envelopes/verification/gate hints/provenance, `search`,
  task lineage, public keys, transparency logs/history, graph subgraphs,
  attention inbox, usage signals, advisory usage feedback, and read-only
  advisory ontology governance reads (`get_ontology_current`,
  `get_ontology_drift`, `get_ontology_impact`,
  `get_published_ontology_impact`, and
  `get_latest_published_ontology_impact` — impact and latest reads default to
  `skill_area` and accept `registry_shape`; fail-closed, explicit
  truncation/concurrency statuses on latest selection, no writes or automatic
  recertification). Path segments and query filters are encoded correctly;
  `api_token` and custom headers are propagated, and HTTP error envelopes
  become `RegistryClientError`.

No network access happens inside the verification helpers: fetch what you
need, then hand the bytes over.

## Development

Dependencies are hash-pinned (`pip-compile --generate-hashes`); regenerate
`requirements*.txt` from `requirements*.in` after changing pins. Tests:

```bash
python -m pip install --require-hashes -r requirements-dev.txt
python -m pip install -e . --no-deps
python -m pytest tests -q
```
