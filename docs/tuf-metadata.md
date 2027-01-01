# Signet TUF-style root/targets metadata

Signet provides an **opt-in, TUF-style metadata profile** for operators and
consumers that want independently threshold-signed trust roots, an exact
publication allowlist, optional snapshot/timestamp freshness chaining, an
optional root-authorized mirrors metadata role, consistent-snapshot repository
filenames, and bounded delegated targets roles.

This is deliberately a bounded profile named
`signet-root-targets-v1`, not a complete TUF repository or an automatically
enforced replacement for Signet's existing trust model. Roots without
snapshot/timestamp roles keep the original root/targets behavior; roots that
declare snapshot and timestamp roles opt into the full chain. A dual-threshold
root rotation is the only way to add or remove those roles: adding them starts
chain enforcement, while removing them returns to legacy root/targets
enforcement (historical snapshot/timestamp claims remain readable, status
reports `snapshot_valid: false` / `timestamp_valid: false`, and targets must
still be bound to the new root). Delegated targets require the paired
snapshot/timestamp roles. The optional `mirrors` role is independent of the
snapshot/timestamp pairing: root rotation or role removal invalidates accepted
mirrors metadata (`mirrors_valid: false`) while historical versions remain
readable, and reissuing binds it to the current root. A bounded local staged
updater (check/stage/apply/status/discard with immutable generations, exclusive
locking, durable apply journals, and re-authenticated high-water checks) and an
external `python-tuf` interoperability fixture corpus are implemented below;
the standard-profile external updater fixtures — Ed25519, PEM-key (ECDSA
P-384/RSA-PSS signed with securesystemslib canonical JSON), and TAP21 ML-DSA
(`ml-dsa` keytype, `ml-dsa-{44,65,87}/1` schemes, SPKI PEM keys, SHA-512
prehash payload) — verified by the real `python-tuf 7.0.1` updater,
`go-tuf/v2 v2.6.0` conformance on the Ed25519 fixture, dual
JCS/standard-canonical signature and key-ID verification, literal multi-segment
repository target paths, and `status.external_updater` compatibility posture
start standard external-updater compatibility. This remains a bounded profile, not full Python/Go TUF updater
feature parity (see `tuf-staged-updater-design.md`). Opt-in online timestamp renewal through an
external signer/key-custody seam (`signet-tuf-signer-v1`), bounded Helm and
Cloudflare schedulers, and read-only timestamp/snapshot expiry posture are also
implemented (`tuf-signer-custody.md`); production custody stays outside the
registry.

## What is implemented now

- TUF `signed` / `signatures` envelopes over canonical JSON (`RFC 8785` JCS of
  only the `signed` member).
- Self-contained `root` and `targets` roles with per-role thresholds, plus
  optional paired `snapshot` and `timestamp` roles and an optional `mirrors`
  role in the root (key material must be distinct across all declared
  top-level roles).
- Snapshot metadata bound to the exact current targets version, length, and
  SHA-256 plus the signing root version/digest; timestamp metadata bound to the
  exact current snapshot version, length, and SHA-256 plus the signing root
  version/digest. Snapshot and timestamp versions advance by exactly one,
  replay identically, and cannot outlive their signing root; timestamps also
  cannot outlive the bound snapshot.
- Opt-in online timestamp renewal (`POST /v1/tuf/repositories/{id}/timestamp/renew`,
  `tuf:write`, audited) through an external `TufSigner` port and strict
  `signet-tuf-signer-v1` HTTP(S) adapter: bounded timeout/retries/response size,
  HTTPS + optional exact-origin allowlist + optional bearer secret, untrusted
  signer output verified against current root role keys/threshold/PQC before
  acceptance, monotonic version/expiry bounded by configured lifetime and
  root/snapshot expiry, fresh-timestamp skips (`min_remaining_seconds`), exact
  deterministic replay/conflict semantics, no private key material in the
  registry/graph/CAS, explicit disabled/not-configured failures, and sanitized
  signer audit metadata. Optional disabled-default Helm and Cloudflare
  schedulers call the same bounded operation; read-only TUF status includes
  `expiry_posture` warnings for timestamp/snapshot (`ok`/`expiring`/`expired`).
  See `tuf-signer-custody.md` and `runbooks/tuf-timestamp-rotation.md`.
- Optional root-authorized `mirrors` metadata (`_type: "mirrors"`): a root may
  declare the mirrors role with its own keys/threshold either in the legacy
  top-level `roles.mirrors` or in the signed standard-compatible
  `signet.mirrors_role` extension (exactly one; declaring both fails closed
  with `TUF_ROLE_DEFINITION_INVALID`; the extension role goes through the same
  key/threshold/material-distinctness validation). Standard TUF clients such as
  `python-tuf` reject an extra top-level `roles.mirrors`, so
  `signet.mirrors_role` lets mirrors-enabled roots remain externally
  parseable; `roles.mirrors` remains accepted for existing roots. Mirrors
  documents bind the exact signing root version/digest, are signed by that
  role's keys and threshold, advance by exactly one version (byte-identical
  replay permitted), and cannot outlive their signing root. A root rotation invalidates
  the current mirrors metadata (`mirrors_valid: false`) until it is reissued
  under the new root; historical versions remain readable. Each document
  contains 1-64 bounded mirror entries (`urlbase`, `metapath`, `targetspath`,
  `metacontent`, `targetscontent`, optional `custom`): `urlbase` must be an
  absolute `http`/`https` URL without credentials, query, fragment, or
  whitespace; `metapath` and `targetspath` are safe relative path prefixes;
  `metacontent` and `targetscontent` are unique safe relative path patterns
  (`*`/`?` globs), and the two lists together must contain at least one pattern
  (one list may be empty). Writes fail closed with
  `TUF_MIRRORS_ROLE_NOT_CONFIGURED`, `TUF_MIRRORS_ROOT_MISMATCH`,
  `TUF_MIRRORS_EXPIRY_INVALID`, `TUF_MIRRORS_METADATA_INVALID`,
  `TUF_MIRRORS_COUNT_EXCEEDED`, or `TUF_MIRROR_INVALID`. Client SDK/CLI helpers
  verify mirrors metadata against a pinned root, resolve ordered mirror
  candidates/URLs offline, can fetch one bounded metadata/target resource
  from those candidates, can sync/verify the current metadata bundle
  (timestamp, snapshot, targets, and snapshot-bound delegated roles), can
  fetch verified target content resolved from that bundle for a pinned root
  (including bounded multi-target sets), can persist/restore bounded local
  client state from a verified bundle, store/retrieve/clear owner-scoped client
  state through authenticated API/SDK/CLI custody, re-authenticate persisted local
  state offline against a pinned root, and convert it into previous-metadata
  progression inputs, can persist/restore bounded target install inventory from
  verified multi-target batch results, can verify caller-supplied installed
  target bytes against that inventory, can prune explicitly selected recorded
  targets from that inventory (CLI verifies and deletes selected files with
  state update), can delete explicitly named unrecorded regular files from an
  installed directory (without modifying state), can delete explicitly named
  unrecorded entries (regular files, symlinks, or empty directories, including
  non-target-grammar names) without modifying state, can scan an installed
  directory read-only to reconcile recorded targets and report unrecorded
  entries, can fetch and verify a
  bounded next-version root update chain from verified mirrors, and can
  refresh the
  client across root rotation (root update → reissued mirrors verification →
  metadata sync → new client state, with automatic next-version mirrors fetch
  or caller-supplied updated mirrors); they do not implement a full updater.
  Authenticated owner-scoped client-state custody is provided separately by
  the management API, SDKs, and operator CLI (described below).
- Optional TUF `consistent_snapshot` boolean in root metadata (absent/false by
  default). Once enabled, a later root rotation cannot disable it
  (`TUF_CONSISTENT_SNAPSHOT_DOWNGRADE`). Consistent repositories expose a
  strict TUF-style layout over API reads:
  - metadata filenames are version-prefixed (`1.root.json`,
    `2.targets.json`, `3.snapshot.json`, `2.mirrors.json`, `1.timestamp.json`,
    `2.skill-targets.json` for delegated roles), while `timestamp.json` remains
    the unversioned latest timestamp entry alongside its version-prefixed
    copies (latest and historical);
  - target filenames use the real TUF hash-prefixed basename layout
    (`<parent-dirs>/<sha256>.<basename>`, identical to
    `<sha256>.<targetPath>` for single-segment paths), and the digest prefix
    must match the resolved signed target digest;
  - non-consistent repositories serve the same exact bytes under unversioned
    filenames (`root.json`, `targets.json`, `snapshot.json`, `timestamp.json`,
    `mirrors.json`, `<delegated-role>.json`, and the plain logical target path).
  Signed metadata fields keep ordinary names (`targets.json`,
  `snapshot.json`) per the TUF consistent-snapshot rule; only repository
  filenames carry version/hash prefixes.
- Bounded delegated targets metadata:
  - `targets.delegations` carries a bounded key map and an ordered role list
    (`name`, `keyids`, `threshold`, `terminating`, and exactly one of `paths`
    or `path_hash_prefixes`). Delegated role names are safe single-segment
    lowercase names (`[a-z][a-z0-9_-]{0,63}`) and cannot reuse a top-level role
    name; role names must be unique in a document and unambiguous across the
    active delegation graph.
  - Delegated metadata uses the same `_type: "targets"` format, binds the exact
    signing root version/digest, and carries `signet.role_name` equal to its
    delegated role name. Top-level targets metadata must omit `role_name`.
  - Delegated role metadata is submitted separately under
    `/delegated/{roleName}`, must be signed by that role's delegation keys and
    threshold, cannot outlive its signing root or delegating targets metadata,
    and has its own monotonic immutable version history.
  - Delegated targets require paired snapshot/timestamp roles. Snapshot
    `meta` binds `targets.json` plus every active delegated metadata file as
    `<roleName>.json` (version, length, and SHA-256); missing, extra, or
    mismatched role entries fail closed.
  - Target content and verification resolve targets in TUF pre-order: top-level
    targets first, then delegations in declared order. Path scopes support
    segment-aware `*` (any run within one segment) and `?` (one character
    within one segment) globs, plus a whole `**` segment matching zero or more
    whole segments, or `path_hash_prefixes` over SHA-256 of the exact canonical
    target path; nested delegations are bounded by depth 8 and 64 roles,
    cycles are rejected, and a matching `terminating` role stops later
    delegation search when it yields no target.
    Verification results report `targets_role` and the resolving metadata
    version.
  - Targeted publication evidence remains exact: every top-level or delegated
    target record binds a frozen Signet publication envelope and its
    implementation-artifact digest set.
- Ed25519, Ed448, ECDSA P-256 (legacy Signet-profile only; excluded from
  external-updater compatibility), P-384, RSA-PSS SHA-256, Signet-native
  ML-DSA-44/65/87, and TAP21 `ml-dsa` (`ml-dsa-44/1`, `ml-dsa-65/1`,
  `ml-dsa-87/1`) keys in TUF wire format:
  `ed25519` (raw 32-byte lowercase-hex public key, 64-byte signature),
  `ed448` (keytype and scheme `ed448`, raw 57-byte lowercase-hex public key,
  114-byte pure Ed448 signature),
  `ecdsa-sha2-nistp256` (SHA-256 signatures),
  `ecdsa-sha2-nistp384` (SHA-384 signatures),
  `rsassa-pss-sha256` (keytype `rsa`; canonical SPKI PEM public key with a
  2048–8192-bit modulus; RSASSA-PSS with SHA-256/MGF1-SHA-256 and
  digest-length salt; signature exactly the modulus byte length), and
  `ml-dsa-44` / `ml-dsa-65` / `ml-dsa-87` (Signet-native keytype and scheme
  matching each variant; FIPS 204 pure ML-DSA signatures over raw signed bytes
  with no pre-hash, exactly 2420/3309/4627 signature bytes), and TAP21
  `ml-dsa` keys (`keytype: "ml-dsa"`, scheme `ml-dsa-44/1` / `ml-dsa-65/1` /
  `ml-dsa-87/1`, SPKI PEM public key, FIPS 204 signatures over the TAP21
  version-1 payload `"tuf" || 0x01 || SHA-512(canonical signed bytes)`). ECDSA, RSA, and ML-DSA public keys are
  canonical SPKI PEM keys: ECDSA curves must match the declared scheme, RSA
  moduli must be 2048–8192 bits, and ML-DSA keys must parse as the declared
  variant with re-exported canonical SPKI DER equal to the decoded PEM DER.
  ECDSA signatures require strict canonical DER with per-curve integer bounds
  (33-byte P-256, 49-byte P-384 integers; at most 72/104 signature bytes).
  Ed448 and ML-DSA-44/65/87 signature byte lengths are enforced exactly. ML-DSA
  and Ed448 require Node >= 24 / OpenSSL >= 3.5 on TypeScript surfaces and
  `cryptography >= 50` on Python; unsupported runtimes fail closed. Key IDs
  are SHA-256 of the canonical complete key object and public-material reuse
  detection spans curves and algorithms.
- PQC-required threshold policy by default (`requirePqc` / `require_pqc`
  default true, deployment `TUF_REQUIRE_PQC` default true): every role threshold
  verification — root, targets, delegated targets, snapshot, timestamp,
  mirrors, and both old/new root thresholds during rotation — must be met by
  valid ML-DSA (FIPS 204) signatures alone (Signet-native ML-DSA-44/65/87 and
  TAP21 `ml-dsa-44/1`, `ml-dsa-65/1`, `ml-dsa-87/1`; all variants count toward
  the PQC threshold). Classical
  signatures (Ed25519, Ed448, ECDSA, RSA-PSS) are still verified and reported,
  and any invalid signature still fails closed, but classical signatures do
  not count toward a threshold; insufficient ML-DSA signatures fail with
  `TUF_PQC_THRESHOLD_NOT_MET` (409 on TUF API writes). Explicit opt-outs are
  `requirePqc: false` / `require_pqc=False`, CLI `--allow-classical`, or
  `TUF_REQUIRE_PQC=false` for interoperability/testing. Classical-only
  roots/metadata fail closed by default (reads that require verification fail
  with `TUF_PQC_THRESHOLD_NOT_MET`, status reports invalid posture). Because
  the old-root threshold is also enforced, an existing classical deployment
  must rotate and reissue all roles with ML-DSA keys before relying on the
  default policy (or explicitly opt out while migrating).
  This policy does not change publication `require_pqc_signature` gates or make
  transparency/witness/Fulcio/Rekor/TLS/OIDC surfaces post-quantum.
- Out-of-band root bootstrap pinned to the exact request bytes; TUF
  repository-metadata writes are streamed under the 1 MiB body cap before JSON
  parsing, then fatal-decoded as
  UTF-8 in the core (BOMs are rejected, not stripped).
- Monotonic root/targets/delegated-targets/snapshot/timestamp/mirrors versions,
  expiry checks, root dual-threshold rotation, and immutable accepted-version
  claims backed by exact CAS bytes.
- Targets binding to a specific root version/digest.
- Authenticated, scoped (`tuf:write`), audited management-plane writes.
- Anonymous, digest-verified raw metadata reads and a read-only opt-in target
  verification verdict. When a root declares snapshot/timestamp roles, current
  target reads and target verification require the full
  root → targets (+ delegated graph) → snapshot → timestamp chain; status
  reports `consistent_snapshot`, `delegated_targets`, and
  `snapshot_valid`/`timestamp_valid`/`mirrors_valid` alongside
  `root_valid`/`targets_valid` (with optional `mirrors` details when mirrors
  metadata has been accepted).
  Each `delegated_targets` row reports whether that role's latest accepted
  metadata is currently reachable and valid in the active delegation graph
  (root binding, delegating threshold, and expiry), independent of the
  `snapshot_valid`/`timestamp_valid` freshness flags. Status reports at most 64
  rows (active roles first); removed/stale role claims remain visible as
  `valid: false` audit posture, and reusing a role name continues its monotonic
  version high-water mark.
- Read-only MCP inspection tools (`registry.get_tuf_status`,
  `registry.get_tuf_metadata`, `registry.get_tuf_target_content`,
  `registry.verify_tuf_target`) over the same canonical core; metadata reads
  accept `root`, `targets`, `snapshot`, `timestamp`, `mirrors`, or delegated
  targets via `role: "targets"` plus `role_name`; no TUF repository-metadata
  writes or client-state custody via MCP.
- Read-only SDK inspection reads in TypeScript (`getTufStatus`,
  `getTufMetadata`/`fetchTufMetadata`, `fetchTufTargetContent`,
  `verifyTufTarget`) and Python (`get_tuf_status`,
  `get_tuf_metadata`/`fetch_tuf_metadata`, `fetch_tuf_target_content`,
  `verify_tuf_target`) with local `Content-Digest` verification; metadata reads
  accept `root`, `targets`, `snapshot`, `timestamp`, `mirrors`, or delegated
  targets with an optional `roleName`/`role_name`.
- Read-only anonymous CLI inspection commands (`registry-operator tuf
  status|metadata|target-content|verify-target`) with local argument
  validation, Cloudflare Access header propagation, and no mutation calls;
  `tuf metadata` accepts all five top-level roles (`root`, `targets`,
  `snapshot`, `timestamp`, `mirrors`) plus `--role-name` for delegated targets
  metadata.
- Offline CLI verification commands (`registry-operator verify tuf-root`,
  `verify tuf-snapshot`, `verify tuf-timestamp`, `verify tuf-targets`,
  `verify tuf-mirrors`, and `verify tuf-client-state`) over local metadata
  files: root pins, self/old-root thresholds, expiry, root binding, version
  progression, consistent-snapshot downgrade rejection, standalone root-bound
  snapshot/timestamp verification with optional targets/delegated/snapshot
  binding checks and previous-version progression, the full snapshot/timestamp
  chain when the root declares those optional roles, delegated targets
  verification with repeated `--delegated-role <name>=<file>` inputs plus
  optional repeated `--previous-delegated-role <name>=<file>` progression
  inputs, root-authorized mirrors metadata verification with optional
  `--previous-mirrors <file>` progression and optional
  `--select-kind metadata|target --select-path <path>` candidate selection,
  and offline re-authentication of persisted local client state against a
  pinned root (`--state <file>` + `--root` + `--root-sha256`; state context
  and embedded metadata chain verified). All offline verifiers require PQC
  thresholds by default and accept `--allow-classical` as an explicit opt-out
  (`--require-pqc` is accepted as an explicit redundant enforcement flag).
- Offline SDK helpers in TypeScript (`verifyTufRootMetadata`,
  `verifyTufSnapshotMetadata`, `verifyTufTimestampMetadata`,
  `verifyTufTargetsMetadata`, `verifyTufMirrorsMetadata`, and
  `verifyTufClientState`) and Python
  (`verify_tuf_root_metadata`, `verify_tuf_snapshot_metadata`,
  `verify_tuf_timestamp_metadata`, `verify_tuf_targets_metadata`,
  `verify_tuf_mirrors_metadata`, and `verify_tuf_client_state`) with the same
  bounded parser/threshold checks,
  accepting raw bytes or UTF-8 metadata text, including standalone
  snapshot/timestamp verification (role configuration, threshold, root
  binding, expiry bounds, optional previous-version progression, and optional
  binding checks against supplied targets/delegated/snapshot documents
  (structurally parsed caller-trusted inputs; full-chain authentication stays
  in `verifyTufTargetsMetadata`), consistent snapshot
  parsing/downgrade checks, snapshot/timestamp chain provenance, delegated
  targets verification via `delegatedRoles`/`delegated_roles`, optional
  previous delegated role progression via
  `previousDelegatedRoles`/`previous_delegated_roles`, and mirrors metadata
  verification against a pinned root (root threshold/expiry, root-configured
  mirrors role, mirrors threshold/root binding/expiry bounds, and optional
  previous mirrors progression with byte-identical replay); every offline
  verifier and verified fetch/update/refresh helper requires ML-DSA (FIPS
  204)-only threshold counts by default and accepts `requirePqc`/`require_pqc`
  (set false to explicitly allow classical signatures for
  interoperability/testing), plus deterministic
  offline mirror candidate selection (`selectTufMirrorCandidates`/
  `select_tuf_mirror_candidates`) returning ordered candidates and constructed
  metadata/target URLs without fetching. Root parsers accept an optional
  `roles.mirrors` definition.
- SDK verified metadata sync helper in TypeScript
  (`fetchTufVerifiedMetadata`) and Python (`fetch_tuf_verified_metadata`)
  returning verified timestamp/snapshot/targets/delegated documents, root
  context, aggregate per-attempt logs, and the full targets-chain verification
  verdict.
- SDK verified target fetch helper in TypeScript (`fetchTufVerifiedTarget`)
  and Python (`fetch_tuf_verified_target`) returning verified target content
  bytes resolved through top-level or delegated targets with target role/version
  and metadata context.
- Bounded verified root update in TypeScript (`fetchTufVerifiedRootUpdate`)
  and Python (`fetch_tuf_verified_root_update`) plus `registry-operator tuf
  update-root`: verifies the pinned current root (root threshold/expiry and
  exact digest) before any network request, then fetches the next root
  version(s) through mirrors metadata verified against that original pinned
  root (the original pinned root/mirrors URL allowlist is reused across the
  chain, so mirrors metadata must authorize the root paths). Every applied
  update must pass old-root and new-root thresholds, version `+1`, strictly
  later expiry progression, and consistent-snapshot downgrade checks; the
  fetched bytes are also cross-checked against the fetch result SHA-256.
  Consistent-snapshot roots fetch version-prefixed `<n>.root.json`
  sequentially and stop when every matching mirror returns HTTP 404 for the
  next version (a mirror with no matching root path fails closed with
  `TUF_MIRROR_NOT_FOUND`, not `up_to_date`). Legacy roots fetch unversioned
  `root.json` once: identical digest reports `up_to_date`, version `+1` applies
  one update, and skipped versions fail `TUF_VERSION_ROLLBACK`. If every
  matching mirror returns HTTP 400 or 404 for unversioned `root.json`, a
  bounded fallback probes `${version+1}.root.json` (and continues sequential
  versioned updates) so legacy→consistent-snapshot transitions and lagging
  legacy clients with available intermediate versioned roots can update; an
  unversioned root that enables `consistent_snapshot` continues through
  sequential versioned updates, and an all-404 next-version probe after at
  least one applied fallback update ends the chain as `updated`. A legacy
  repository that skipped multiple rotations and serves only the latest
  unversioned root remains unsupported and fails closed. Bounds: shared
  `timeoutMs`/`timeout_ms` budget across all fetch attempts (default 10,000 ms;
  max 60,000; selection/crypto overhead outside fetch calls is not separately
  metered), `maxBytes`/`max_bytes` per document (default 1 MiB; max 16 MiB;
  retained update bytes are bounded by `maxRootUpdates × maxBytes`), and
  `maxRootUpdates`/`max_root_updates` 1..32 (default 8) with one bounded probe
  of the next version to distinguish completion from
  `TUF_ROOT_UPDATE_LIMIT_EXCEEDED`. Results on success report `reason:
  "updated"` or `"up_to_date"`, final root bytes context (`root`), fetched
  `updates` chain (each entry includes `consistent_snapshot`), and aggregate
  `attempts`. Failures are all-or-nothing: base
  pinned-root context is returned with `valid: false`, `updated: false`, empty
  `updates`, no `root`, and aggregate `attempts` (including any intermediate
  fetched/verified attempts); fetch/verification failures carry `failed_path`,
  while pre-network pinned-root/option failures do not. `TUF_ROOT_UPDATE_TIMEOUT`
  fires only when the shared budget is exhausted before a fetch starts; an
  in-fetch mirror/body timeout yields `TUF_MIRROR_FETCH_FAILED` with a
  `TUF_MIRROR_FETCH_TIMEOUT` attempt (matching metadata sync). It does not
  itself re-sync metadata or update client state after rotation (use the
  client-refresh helper below to compose root update + reissued mirrors +
  metadata sync + new state); after rotation mirrors metadata must be reissued
  bound to the new root. `tuf update-root` writes the
  final verified root atomically to `--output` (current root bytes when up to
  date), rejects `--output` paths that overwrite `--root`, `--mirrors`, or
  `--previous-mirrors`, and strips raw bytes from its JSON summary.
- Bounded client refresh across root rotation (`refreshTufClient`/
  `refresh_tuf_client` and `registry-operator tuf refresh`): composes bounded
  verified root update, reissued mirrors verification, verified metadata bundle
  sync, and `TufClientState` creation in one call under one shared
  fetch-attempt timeout budget (`timeoutMs`/`timeout_ms`, default 10,000 ms;
  root-update fetch attempts, per-root reissued mirrors fetch attempts, and
  metadata fetch attempts share the budget; mirror selection/verification
  crypto overhead outside fetch calls is not separately metered). It verifies the
  pinned root, applies the bounded root-update chain using the input
  root-pinned `mirrors` metadata, verifies the input mirrors against the
  starting root (with optional `previousMirrors`/`previous_mirrors`
  progression), then traverses the applied root-update steps in order to
  choose final mirrors. For each applied root version it requires the
  next-version reissued mirrors document
  (`<previousMirrorsVersion+1>.mirrors.json` when that root uses consistent
  snapshots, or `mirrors.json` for legacy roots), fetched automatically
  through the currently verified mirrors/root pair within the shared budget
  and verified under the updated root with previous-mirrors progression; the
  verified document becomes the mirror context for the next step. The
  currently verified mirrors metadata's `metacontent` patterns must authorize
  that mirrors path (`TUF_MIRROR_NOT_FOUND` otherwise, for example a legacy
  mirrors document authorizing only `mirrors.json` facing a versioned
  `<n>.mirrors.json` transition). Callers may
  supply `updatedMirrors` to replace only the final step's network fetch
  (verified locally under the final root with previous-mirrors progression
  from the preceding verified mirrors); intermediate steps are still
  auto-fetched and verified, and fail closed if missing or invalid. When the
  root is unchanged and `updatedMirrors` is omitted, the input mirrors
  metadata is reused; when `updatedMirrors` is supplied with an unchanged
  root, it is verified under that root against the input mirrors. Multi-root
  chains whose intermediate roots each received reissued mirrors are therefore
  traversed when each successive mirrors document is reachable through the
  preceding verified mirrors (consistent-snapshot versioned mirrors files, or
  legacy layouts where the preceding mirror URL serves the next reissue);
  missing/invalid intermediate mirrors fail closed preserving the completed
  `root_update` and aggregate attempts. Root documents themselves are still
  fetched through the starting root-pinned `mirrors` metadata. Final mirrors
  metadata verifies under the final root with previous-mirrors progression
  from the preceding verified mirrors (`+1` or identical replay; root rotation
  requires a new version). Metadata sync then runs under the final root and
  verified mirrors with remaining shared budget, optional previous metadata
  inputs, optional `previousState`/`previous_state` (which converts to
  previous inputs and must carry starting-root context; conflicts with raw
  previous inputs), and produces a new `TufClientState`. Options include
  `repositoryId`/`repository_id`, `now`, `maxRootUpdates`/`max_root_updates`,
  `maxBytes`/`max_bytes`, and `fetchFn` (TS/CLI). Results report `valid`,
  `reason` (`refreshed` on success), `root_updated`, final/previous root
  context, `root_update` (whose `updates` entries include per-root
  `consistent_snapshot`), `mirrors_verification` (final root on success, or
  the failing intermediate root on intermediate verification failure while
  top-level root fields remain the final root context), verified `mirrors`
  document bytes (`version`, `sha256`, `length`, `bytes`),
  `metadata`, `state`,
  `failed_path`, and aggregate `attempts`. Failure reasons propagate from the
  failing stage (root update codes such as `TUF_ROOT_UPDATE_INVALID`/timeout,
  `TUF_MIRROR_FETCH_FAILED`/`TUF_MIRROR_NOT_FOUND` for automatic reissued
  mirrors fetch, `TUF_MIRRORS_*` verification failures, metadata sync failure
  codes such as `TUF_METADATA_SYNC_TIMEOUT`), `TUF_CLIENT_REFRESH_TIMEOUT`
  when the shared budget is exhausted before a subsequent stage fetch,
  `TUF_CLIENT_REFRESH_INVALID` for invalid input/state-conflict contracts, and
  `TUF_CLIENT_STATE_INVALID` for invalid or root-mismatched previous state;
  failures retain completed earlier-stage context (for example a valid
  `root_update` when metadata sync fails) but omit `state` and never write
  local files in SDK helpers. CLI `tuf refresh` requires `--root`,
  `--root-sha256`, `--mirrors`, `--root-output <file>`,
  `--mirrors-output <file>`, and `--output-dir <dir>`, with optional
  `--updated-mirrors <file>`, `--state <file>`, `--previous-*`,
  `--max-updates` (1..32, default 8), `--max-bytes`, `--timeout-ms`,
  `--repository-id`, and `--now`. It reads previous client state before
  network (root context must match `--root-sha256`; repository context must
  match `--repository-id` when supplied; conflicts with any `--previous-*`
  flag), rejects `--root-output`, `--mirrors-output`, and `--state` paths
  colliding with any input file (`--root`, `--mirrors`, `--updated-mirrors`,
  `--previous-*` including delegated-role files) or each other before
  network, and rejects metadata output paths that would collide with input
  files, root/mirrors/state outputs, or each other before writing. On success
  it writes the final verified root to `--root-output`, the final verified
  mirrors metadata (auto-fetched, supplied, or reused) to `--mirrors-output`,
  verified metadata documents with repository-layout filenames into
  `--output-dir`, and (when requested) the new state to `--state` in one
  journaled multi-file commit (write-ahead transaction journal, staged temp
  files, rollback on failure, automatic rollback/roll-forward recovery on the
  next invocation for the same output paths); on fetch/verification
  failure it logs a byte-stripped summary and exits non-zero without writing
  any output; on write failure it logs `write_error` and exits non-zero
  without committing new files/state. The summary strips raw bytes
  (root/update/metadata/mirrors documents and drops the inline `state` object)
  and reports `root_output`, `mirrors_output`, `output_dir`, and
  `state_file` when requested. `--mirrors-output` supplies the verified
  mirrors document needed by the next CLI operation after rotation (state still
  excludes mirrors metadata). SDK client refresh does not itself write target
  content, install inventory, or remote client-state custody (its returned
  state can be re-authenticated offline against the pinned root and stored
  separately via the custody API/SDK/CLI; CLI `tuf refresh --remote-state`
  stores it after local outputs commit), and does not schedule timestamps.

- Bounded client update orchestration (`updateTufClient`/`update_tuf_client`
  and `registry-operator tuf update`): composes bounded client refresh across
  root rotation with verified target resolution/download and bounded install
  inventory creation/merge under one shared timeout budget
  (`timeoutMs`/`timeout_ms`, default 10,000 ms). Target resolution and
  downloads reuse the verified metadata bundle returned by refresh (no second
  metadata sync), verify target bytes against signed length/SHA-256 using the
  final verified root/mirrors context, and use the remaining refresh budget
  (`TUF_CLIENT_UPDATE_TIMEOUT` when exhausted before target content fetch;
  refresh failures propagate their stage reasons and skip target fetches).
  Inputs validate 1..32 unique canonical target paths (1..16 safe relative
  segments, total at most 512 ASCII characters) and optional previous install
  state before network (`TUF_TARGET_PATHS_INVALID` or
  `TUF_TARGET_PATH_INVALID`, with case-insensitive duplicate and file/directory
  prefix conflicts rejected as `TUF_TARGET_PATHS_INVALID`,
  `TUF_INSTALL_STATE_INVALID` including case-insensitive existing-path/prefix
  conflicts, 256-entry overflow, and repository mismatch against
  `repositoryId`/`previousState`); `TUF_CLIENT_UPDATE_INVALID` reports missing
  refresh context or invalid `timeoutMs`/`timeout_ms`.
  Results report `valid`, `reason` (`updated` on success), root/previous-root
  context, `root_updated`, `target_paths`, `refresh` (complete refresh
  result), `targets` (same verified target entries/documents as
  `fetchTufVerifiedTargets` with metadata reused), optional `install_state`
  (created or merged via `createTufInstallState` preserving unrequested
  entries), `failed_path`/`failed_target_path`, and aggregate `attempts`
  (refresh attempts plus target fetch attempts without duplicate metadata
  attempts); target failures retain valid refresh context and omit
  `install_state`. CLI `tuf update` requires the refresh flags plus 1..32
  `--target-path` repetitions and accepts optional `--install-state <file>`
  and `--remote-state --api-token <token>`. Before network it validates
  target paths and existing previous client/install state (root/repository
  context) and rejects output/state/install-state/target collisions
  (case-insensitively across full paths, including file/directory prefix
  conflicts) with input files or each other; target paths and metadata documents
  are checked for collision with every other output before writing. Nested
  target paths create only missing parent directories below `--output-dir`
  after rejecting symlink/non-directory parents; created parent directories are
  journaled and removed on rollback. On success it writes
  final root (`--root-output`), final verified mirrors (`--mirrors-output`),
  metadata documents (`--output-dir`), verified logical target files, optional
  `--state`, and optional merged `--install-state` in one journaled multi-file
  commit (write-ahead journal, staged temps, rollback on failure, automatic
  recovery on the next invocation for the same output paths); failures log a
  byte-stripped summary
  (inline `state`/`install_state` and document bytes removed) and exit
  non-zero without writing outputs; `install_state_file`/sorted
  `install_state_targets` appear on success. Remote-state custody writes after
  local commit (remote write failures remain non-atomic with local outputs,
  matching refresh). The helper does not schedule timestamps, persist files,
  prune/delete targets, or claim full TUF updater interoperability.
- Bounded local client state persistence in TypeScript
  (`createTufClientState`, `serializeTufClientState`, `parseTufClientState`,
  `tufClientStatePreviousInputs`, error code `TUF_CLIENT_STATE_INVALID` via
  `TufVerificationError`) and Python (`create_tuf_client_state`,
  `serialize_tuf_client_state`, `parse_tuf_client_state`,
  `tuf_client_state_previous_inputs`, `TufClientStateError`) plus optional
  `--state <file>` on `registry-operator tuf sync-metadata`,
  `tuf fetch-target`, and `tuf fetch-targets`: persists a verified metadata bundle as deterministic
  JSON (`state_version: 1`) carrying repository/root pin context, root version,
  consistent-snapshot flag, timestamp/snapshot/targets, and snapshot-bound
  delegated roles (version, length, SHA-256, expiry, text per document).
  Parsing/serializing validates strict JSON/schema/allowed fields (Python state
  JSON parsing is bounded for depth/nodes/strings), safe-integer
  versions/lengths, document length/digest/expiry/version consistency,
  top-level vs delegated
  `role_name`, root-context binding of every embedded document,
  timestamp/snapshot pairing (both or neither; consistent-snapshot states
  require both; delegated roles require both), timestamp expires-within-snapshot
  order, snapshot targets/delegated meta bindings, timestamp snapshot binding,
  and active delegation-declaration role set match; chain-enabled legacy-layout
  bundles (`consistent_snapshot: false` with snapshot/timestamp/delegated
  metadata) are supported. State converts into previous-metadata progression
  inputs. State is caller-managed local cache, not server-custodied state:
  parsing is structural and does not re-verify metadata signatures or root
  trust, and previous-metadata inputs remain caller-trusted progression hints.
  Persisted state can be re-authenticated offline against a caller-pinned root
  with `verifyTufClientState`/`verify_tuf_client_state` (or CLI
  `verify tuf-client-state`): it validates the state document, requires a root
  digest pin, checks the state root context (`root_sha256`, `root_version`,
  `repository_id`, `consistent_snapshot`) against the pinned root metadata, and
  runs full chain verification over the embedded metadata (thresholds/root
  bindings/expiry/delegated roles), returning `valid`/`reason`/`checks` plus
  the chain verdict. It writes nothing and does not provide remote custody.
  Re-authentication proves authenticity, root context, and expiry against the
  pinned root; it does not infer a trusted version high-water mark, so callers
  needing rollback/freshness protection must enforce their own progression
  state (for example by passing prior state into refresh/sync helpers).
  CLI `--state` reads an existing file as bytes with strict UTF-8/schema
  validation, treats a missing file as empty
  state, fails before network on invalid state or `--root-sha256` mismatch,
  conflicts with `--previous-*` flags (checked before reading previous-metadata
  files), and reports `state_file` in the JSON summary. Verified outputs and
  state are staged to temporary files and committed together with best-effort
  rollback of prior files on write/rename failure; write failures exit non-zero
  with structured `write_error` logging and do not leave new outputs committed.
  State does not include mirrors metadata, target install inventory (kept
  separately in install state), or root rotation state.
- Authenticated client-state custody (`GET | PUT | DELETE
  /v1/tuf-client-state/{repositoryId}` plus SDK
  `getTufClientState`/`putTufClientState`/`deleteTufClientState` and Python
  `get_tuf_client_state`/`put_tuf_client_state`/`delete_tuf_client_state`):
  owner-scoped by a SHA-256 reference of the authenticated principal
  (`principal.type:principal.id`; API-key rotation preserves the key id, and a
  revoked key can no longer resolve), isolated per repository ID. Reads require
  an authenticated principal (unlike anonymous TUF metadata reads); PUT and
  DELETE require the `tuf:write` API-key scope and are audited. PUT validates
  the minimal v1 state envelope (`state_version: 1`, matching `repository_id`,
  64-hex `root_sha256`, positive `root_version`, boolean
  `consistent_snapshot`, object `targets`, and optional object
  `timestamp`/`snapshot`/`delegated`), canonicalizes the state as RFC 8785 JCS
  JSON under a 1 MiB cap (`TUF_CLIENT_STATE_TOO_LARGE`; the raw PUT request
  body is separately bounded at 2 MiB before JSON parsing, with an audited
  413 denial), stores the immutable snapshot in CAS, and advances a revisioned
  `TUF_CLIENT_STATE` graph pointer. Creation starts at revision 1; a PUT with
  `expected_revision` when no record exists fails 404
  `TUF_CLIENT_STATE_NOT_FOUND`; replacing a live record requires
  `expected_revision`, and mismatch/concurrent writers fail with
  `TUF_CLIENT_STATE_CONFLICT` (`WHERE revision` CAS). DELETE requires
  `expected_revision` and writes a cleared tombstone revision (subsequent GET
  returns 404 `TUF_CLIENT_STATE_NOT_FOUND`); a later PUT recreates at the next
  revision, either without `expected_revision` or with the tombstone revision,
  while concurrent recreate writers still serialize through the same revision
  CAS. CAS snapshots remain immutable and are not deleted. Disabled TUF or an
  unbootstrapped repository fails closed with
  `TUF_DISABLED`/`TUF_REPOSITORY_NOT_BOOTSTRAPPED`. Custody responses carry
  `Cache-Control: no-store`.
  Custody validates only the minimal v1 state envelope (unknown fields are
  preserved) and does not run the full client-state schema/binding checks or
  cryptographically authenticate the state; callers should re-authenticate the
  retrieved document offline with `verifyTufClientState`/
  `verify_tuf_client_state` against a pinned root. Snapshots live in the shared
  content-addressed artifact store (immutable, retrievable by digest through the
  artifact API), so custody is not a secret store; do not place secrets in TUF
  client state. Custody pointers (`TUF_CLIENT_STATE`) are excluded from public
  graph subgraph projections. The custody endpoints are not exposed through MCP
  or the webapp; the operator CLI exposes `tuf client-state get|put|clear`
  (authenticated `--api-token`) and `--remote-state` on `tuf sync-metadata`,
  `tuf fetch-target`, `tuf fetch-targets`, `tuf refresh`, and `tuf update`. CLI remote-state
  reads occur before mirror network (only a `404` carrying
  `TUF_CLIENT_STATE_NOT_FOUND` means no previous state; other 404/API failures
  fail before mirror network), verify
  record digest/length, strict client-state schema, repository/root context,
  and feed previous inputs; after local outputs commit, the CLI PUTs the new
  state with the prior record's `expected_revision` (omitted when absent).
  Remote write conflicts/failures exit non-zero after local outputs remain
  committed (local files and remote custody are not one transaction); remote
  read/validation failures write nothing. `tuf client-state get --output`
  writes a validated local state file for `--state`/`verify tuf-client-state`;
  summaries omit state bytes and API tokens. As with local `--state`, remote
  state parsing is structural, not full cryptographic re-authentication.
- Bounded single-resource mirror fetching (`fetchTufMirrorResource`/
  `fetch_tuf_mirror_resource` and `registry-operator tuf fetch`) layered on
  verified mirrors candidate selection: tries matching mirrors in declared
  priority order within one total timeout budget, refuses redirects, requires
  HTTP 200, streams under a byte cap, optionally enforces expected length and
  SHA-256, and returns the fetched bytes with URL/digest/length/per-attempt
  reasons. It does not verify metadata signatures itself, persists no state,
  and does not implement a multi-file update protocol.
- Bounded verified metadata bundle sync (`fetchTufVerifiedMetadata`/
  `fetch_tuf_verified_metadata` and `registry-operator tuf sync-metadata`):
  verifies the pinned root, then fetches and verifies `timestamp.json` →
  snapshot → targets → snapshot-bound delegated roles in dependency order
  through verified mirrors (consistent-snapshot versioned filenames or legacy
  unversioned `targets.json`), validating signatures/thresholds/root
  bindings/expiry/full chain (plus optional previous metadata progression
  inputs) under one shared fetch timeout budget. The sync helper itself does
  not update/rotate the root, install target content, persist state, verify
  target content, or schedule timestamps; its verified result can be persisted
  with `createTufClientState` or CLI `--state`.
- Bounded verified target fetch (`fetchTufVerifiedTarget`/
  `fetch_tuf_verified_target` and `registry-operator tuf fetch-target`): runs
  verified metadata bundle sync, validates one canonical target path (1-16
  safe relative segments, total at most 512 ASCII characters), resolves it
  through top-level targets or pre-order delegated targets (path glob with
  `*`/`?`/`**` segment semantics, path-hash-prefix scopes, terminating
  semantics, cycle/depth bounds), fetches the hash-prefixed basename target
  filename for consistent snapshots (or plain target path for legacy roots)
  through verified mirrors with signed target
  length/SHA-256 checks under a shared timeout budget across metadata sync and
  target download, and returns verified bytes plus target role/version and
  metadata context. It does not update/rotate the root, install a multi-target
  layout (handled by the separate multi-target helper below), or perform
  registry publication verification/revocation checks; callers can persist its
  verified metadata context locally with the SDK state helpers or CLI
  `--state`.
- Bounded verified multi-target fetch and atomic directory installation
  (`fetchTufVerifiedTargets`/`fetch_tuf_verified_targets` and
  `registry-operator tuf fetch-targets`): validates 1..32 unique canonical
  target paths (1-16 safe relative segments, total at most 512 ASCII
  characters; case-insensitive exact and file/directory prefix collisions
  rejected) before any network request, resolves every path
  through top-level targets or pre-order delegated targets before downloading
  any target, and performs one verified metadata bundle sync plus sequential
  verified target downloads with signed length/SHA-256 checks under one shared
  timeout budget across metadata sync and all target downloads (bounds fetch
  attempts; mirror selection/verification crypto overhead outside fetch calls
  is not separately metered and is incurred per target). `maxBytes`/
  `max_bytes` applies per metadata document and per target; retained bytes are
  bounded by `maxBytes × (metadata documents + targets)` (up to 67 metadata
  documents plus 32 targets). Results report
  overall `valid`/`reason`, `target_paths`, per-target `targets` entries
  (`valid`, `reason`, target role/version/digest/length, verified `document`,
  target-fetch `attempts`), aggregate `attempts`, `metadata`, and
  `failed_path` (repository layout filename) / `failed_target_path` (logical
  target path). Invalid/duplicate/over-32 path batches fail
  `TUF_TARGET_PATHS_INVALID` (or `TUF_TARGET_PATH_INVALID`) before network;
  resolution failures fail before any target download; a signed target length
  above `maxBytes` is checked per target during the download loop (earlier
  targets may already have been fetched and retained in `targets` for
  diagnostics); a target download failure returns previously verified entries
  plus the failing entry for diagnostics while top-level `valid` is false. CLI `tuf fetch-targets` writes
  verified target bytes to logical `<target-path>` files under `--output-dir`
  (nested paths create validated parent directories below `--output-dir`,
  rejecting symlink/non-directory parents and journaling created directories
  for rollback) only when every target succeeds, staging target files and
  optional `--state` metadata cache in a journaled transaction with
  rollback/recovery (prior outputs are restored on failure), and rejecting
  output/state paths that collide (including case-insensitive full-path and
  file/directory prefix conflicts and existing-path/symlink aliases) with any
  input file (`--root`, `--mirrors`, `--previous-mirrors`,
  `--previous-targets`, `--previous-snapshot`, `--previous-timestamp`,
  `--previous-delegated-role` files) or target outputs. Registry publication
  verification/revocation are not performed; bounded target install inventory
  is handled by the separate install-state helpers below.

- Bounded target install inventory/state in TypeScript (`createTufInstallState`,
  `serializeTufInstallState`, `parseTufInstallState`, `TufInstallState`,
  `TufInstallStateTarget`, error code `TUF_INSTALL_STATE_INVALID` via
  `TufVerificationError`) and Python (`create_tuf_install_state`,
  `serialize_tuf_install_state`, `parse_tuf_install_state`, `TufInstallState`,
  `TufInstallStateTarget`, `TufInstallStateError`) plus optional
  `--install-state <file>` on `registry-operator tuf fetch-targets`: persists a
  deterministic JSON inventory (`state_version: 1`, `repository_id`, and a
  `targets` object keyed by canonical relative target path (1-16 safe
  segments); each entry records
  `sha256`, `length`, `targets_role`, `targets_version`, `root_sha256`, and
  `root_version` from the verified batch that installed/updated it).
  `createTufInstallState(result)` requires a successful verified multi-target
  batch result (1..32 entries), validates each entry's document digest, length,
  and layout, and optionally accepts a previous state to merge: repository ID
  must match, previously recorded entries not in the new batch are preserved,
  requested paths replace their entries with the new verification context, and
  case-insensitive path conflicts are rejected. Parsing/serializing validates
  strict JSON/UTF-8/schema/allowed fields, safe-integer versions/lengths,
  case-insensitively unique canonical target paths without file/directory
  prefix conflicts, 64-hex digests, at most 256 accumulated target entries,
  and a 1 MiB document size cap
  (Python parsing also applies bounded JSON depth/node/string limits);
  serialization orders target paths for deterministic output (JavaScript object
  key ordering places integer-index-like target paths numerically, so TS and
  Python serialized bytes may differ in key order for such paths; each SDK is
  deterministic and parsing is order-independent). State is
  caller-managed local inventory, not authenticated server state: parsing is
  structural only, does not re-authenticate metadata signatures or root trust,
  does not itself inspect installed files on disk, and is not an authorization
  proof to skip metadata/target verification. Read-only installed-file
  verification is provided by the separate installed-target verification
  helper below, bounded explicit-target pruning by the prune helpers/command,
  read-only directory reconciliation by the scan command, explicit unrecorded
  regular-file pruning by `prune-unrecorded-targets`, and explicit unrecorded
  entry pruning (regular files, symlinks, and empty directories, including
  non-target-grammar names) by `prune-unrecorded-entries` below;
  `tuf fetch-targets --install-state` still does not delete/prune files, scan
  for unrecorded files, or reconcile files absent from the inventory, and
  callers remain responsible for managing installed files and trusted version
  high-water marks. CLI
  `--install-state` on `tuf fetch-targets` reads an existing file as bytes
  before network (missing starts empty; invalid UTF-8/schema or
  `repository_id` mismatch with `--repository-id` fails before network), merges
  the verified batch with existing entries, and stages target files plus
  optional `--state` metadata cache and install state together with best-effort
  rollback; failures (including repository mismatch discovered after
  verification) log a byte-stripped summary with `write_error` and exit
  non-zero without committing target files or state. The summary reports
  `install_state_file` and `install_state_targets` after a successful commit
  (on fetch or write failure it echoes only `install_state_file` when
  requested). Output/state/
  install-state paths that collide (including case-insensitive/existing-path/
  symlink aliases) with any input file (`--root`, `--mirrors`, `--previous-*`
  including delegated-role files), target outputs, or each other are rejected
  before network. `tuf sync-metadata` and `tuf fetch-target` do not write
  install state.
- Bounded read-only installed-target verification in TypeScript
  (`verifyTufInstallState(state, files)`, `TufInstalledTargetVerdict`,
  `TufInstallStateVerificationResult`) and Python
  (`verify_tuf_install_state(state, files)`, `TufInstalledTargetVerdict`,
  `TufInstallStateVerificationResult`) plus CLI
  `registry-operator tuf verify-installed-targets --install-state <file>
  --output-dir <dir> [--max-bytes <n>]`. The SDK helpers validate the install
  state structurally (invalid state throws `TUF_INSTALL_STATE_INVALID`), then
  compare caller-supplied bytes/UTF-8 text for each recorded target path against
  its recorded length and SHA-256. Results contain overall `valid`/`reason`
  (first failure reason or `verified`), `repository_id`, counts `checked`,
  `verified`, `failed`, and `missing` (`failed` includes missing), and sorted
  per-target verdicts (`target_path`, `valid`, `status`
  `verified`/`missing`/`length_mismatch`/`digest_mismatch`/`invalid`, `reason`,
  `message?`, expected/actual digest/length, and recorded role/version/root
  context). Failure codes are `TUF_INSTALLED_TARGET_MISSING`,
  `TUF_INSTALLED_TARGET_LENGTH_MISMATCH`,
  `TUF_INSTALLED_TARGET_DIGEST_MISMATCH`, and
  `TUF_INSTALLED_TARGET_INVALID` (invalid files mapping/value or lossy UTF-8
  text); extra files not recorded in state are ignored, and an empty state
  verifies with zero counts. The CLI command is local/read-only (no API/MCP
  calls or writes; logs a byte-stripped JSON summary with `output_dir`,
  `install_state_file`, and `max_bytes`; exits non-zero on any invalid entry
  after logging the summary; missing/invalid state-file errors still fail
  before inspection without a target summary). It reads state with the same
  strict validation as other install-state commands (missing file fails;
  invalid state fails before reading any target file), sorts target paths
  lexicographically, and verifies one target at a time so only one per-file
  buffer (at most `--max-bytes + 1` bytes) is retained. For each recorded path
  it first inspects `<output-dir>/<target-path>` with `lstat`: missing paths
  are reported `missing`; non-regular files (including symlinks/directories)
  are `TUF_INSTALLED_TARGET_NOT_REGULAR` (`status: invalid`); expected lengths
  and actual file sizes above `--max-bytes` (1..16777216, default 1048576) are
  `TUF_INSTALLED_TARGET_TOO_LARGE` (`status: too_large`) without reading file
  content (expected-length check happens before `lstat`; file-size checks use
  `lstat` before open and `fstat` after open). Regular files are opened read-only with no-follow and
  non-blocking flags where supported, re-checked with `fstat`, and read through
  a bounded `maxBytes + 1` buffer; a file growing past the cap during the read
  is reported `too_large`. Inspection/open/read errors other than missing
  (for example `ENOTDIR` or permission errors) are reported per target as
  `TUF_INSTALLED_TARGET_UNREADABLE` (`status: invalid`), and all verdicts are
  still summarized. Because the default verification cap matches the default
  fetch cap (1 MiB), an installation created with a larger
  `tuf fetch-targets --max-bytes` needs a matching or larger verification
  `--max-bytes`. The CLI does not scan for unrecorded files or check state
  against metadata/signatures/root trust; it never modifies, deletes, or
  prunes installed files or state.
- Bounded installed-target prune state helper and CLI command in TypeScript
  (`pruneTufInstallState(state, targetPaths)`,
  `TufInstallStatePruneResult`, `TufInstallStateRemovedTarget`, error code
  `TUF_INSTALL_PRUNE_INVALID` via `TufVerificationError`) and Python
  (`prune_tuf_install_state(state, target_paths)`,
  `TufInstallStatePruneResult`, `TufInstallStateRemovedTarget`,
  `TufInstallPruneError`), plus CLI
  `registry-operator tuf prune-installed-targets --install-state <file>
  --output-dir <dir> --target-path <path> [--target-path <path> ...]
  [--max-bytes <n>] [--dry-run]`. The SDK helpers are pure in-memory state
  transformations: they validate state structurally (invalid state throws
  `TUF_INSTALL_STATE_INVALID`), require 1..32 unique canonical target paths
  (case-insensitive duplicate/prefix rejection) that are all recorded in state
  (invalid selection throws `TUF_INSTALL_PRUNE_INVALID`), and return a new
  normalized `state` without mutating the input, sorted `removed` entries
  (`target_path` plus the recorded `sha256`, `length`, `targets_role`,
  `targets_version`, `root_sha256`, and `root_version`), and sorted
  `remaining_target_paths`; pruning all entries yields an empty `targets` map.
  The SDK helpers do not inspect, verify, or delete files on disk and do not
  re-authenticate metadata/signatures/root trust.
- CLI `tuf prune-installed-targets` is local-only (no network or API/MCP token)
  and requires an existing valid install state and an existing `--output-dir`
  directory; missing/invalid state or invalid selection/usage fails before
  file inspection, and `--install-state` resolving to any recorded target
  file path is rejected. It selects 1..32 recorded targets, verifies them
  sequentially in lexicographic order with the same bounded regular-file,
  `lstat`/open no-follow/non-blocking/fstat, `--max-bytes` (1..16777216,
  default 1048576), and length/SHA-256 inspection as
  `tuf verify-installed-targets`, retaining one `maxBytes + 1` buffer. Missing
  files are allowed and result in state-entry removal only; any existing
  selected file failing verification (length/digest mismatch, `too_large`,
  `not_regular`, `unreadable`, or `invalid`) aborts the whole operation without
  changing files or state, logs a byte-stripped summary, and exits non-zero.
  `--dry-run` performs the same inspection and logs a planned summary without
  any writes or deletions. On apply, the command stages the new state bytes to
  a temporary file, renames each verified target file to a temporary hidden
  `.tuf-prune-<uuid>.bak` backup name in `--output-dir` and re-verifies the
  moved backup bytes, commits the
  state via temporary file plus state-backup replace, then best-effort removes
  the target and state backups. Before moving files it writes a durable
  write-ahead transaction journal at
  `<install-state>.tuf-prune-transaction.json` recording the staged/backup
  paths; a caught failure rolls back through that journal, and a later
  invocation for the same install state/output directory recovers an
  interrupted transaction automatically (prepared → rollback to the original
  files/state; committed → finish backup/journal cleanup). `--dry-run` refuses
  to mutate a pending journal and fails with an explicit recovery message
  until a non-dry-run invocation recovers it. This is crash-recoverable
  journaled semantics, not an instantaneous filesystem-level atomic swap
  across arbitrary processes. A commit/staging failure
  returns a summary with `valid: false`, `reason:
  TUF_INSTALL_PRUNE_COMMIT_FAILED`, `message`/`write_error`, `state_updated:
  false`, empty `removed_target_paths`/`deleted_target_paths`, and
  `rollback_complete`; when rollback completes, `remaining_target_paths` is
  the original set, while an incomplete rollback sets `rollback_complete:
  false`, records `rollback_errors`, and omits `remaining_target_paths`. The
  JSON summary reports `valid`, `reason` (`planned` for dry-run success,
  `pruned` on apply success, `TUF_INSTALL_PRUNE_COMMIT_FAILED` on commit
  failure, otherwise the first verification failure code), `dry_run`,
  `state_updated`, `repository_id`,
  `install_state_file`, `output_dir`, `max_bytes`, `target_paths`,
  `verified_target_paths` (files passing pre-prune inspection, including on
  failure), `missing_target_paths`, `removed_target_paths` and
  `deleted_target_paths` (empty on dry-run/verification failure; actually
  removed/deleted on apply success; commit failures use the
  `rollback_complete`/`rollback_errors` fields above),
  `remaining_target_paths` (planned remaining on dry-run success, actual
  remaining after apply, original entries on verification failure or complete
  commit-failure rollback, omitted on incomplete rollback),
  `checked`/`verified`/`failed`/`missing` counts (`failed` excludes missing),
  per-target `targets` verdicts, `write_error` on commit failure, and
  `cleanup_errors` when post-commit backup cleanup fails. Unrecorded files are
  never scanned or deleted by recorded-target pruning; no metadata/signatures/root trust are
  re-authenticated.
- Bounded read-only installed-target reconciliation scan in CLI
  `registry-operator tuf scan-installed-targets --install-state <file>
  --output-dir <dir> [--max-bytes <n>] [--max-entries <n>]`: local-only (no
  network, API token, writes, or deletions) and requires an existing valid
  install state plus an existing `--output-dir` directory (missing/invalid
  state or output-dir fails before scanning without a summary). It streams
  direct top-level directory entries with `opendir` (not recursive), enforces
  `--max-entries` (1..4096, default 1024) and fails closed before target
  inspection if the directory contains more entries, and classifies each entry
  from its directory-entry type without following symlinks as `file`,
  `directory`, `symlink`, or `other` (filesystems without a usable entry type
  fall back to `other`). Entry names are matched exactly to recorded target
  paths first; only when the exact-cased recorded path is absent does a single
  ASCII-only case-insensitive candidate absorb as recorded (preserving
  case-insensitive filesystem behavior). Case-variant duplicates when the exact
  entry is present, multiple case-insensitive candidates, and non-ASCII or
  Unicode fold-equivalent names are reported as unrecorded. All remaining
  entries are reported sorted in `unrecorded_entries` as `{name, kind}` without
  opening or hashing their content. Recorded targets are verified sequentially
  in lexicographic order
  with the same bounded regular-file/no-follow/non-blocking/fstat/read and
  `--max-bytes` (1..16777216, default 1048576) length/SHA-256 inspection as
  `tuf verify-installed-targets`, retaining one `maxBytes + 1` buffer. The
  summary reports `valid`, `reason` (`reconciled` only when every recorded
  target verifies and no unrecorded entries exist; otherwise the first target
  failure code, or `TUF_INSTALLED_TARGET_UNRECORDED` when only unrecorded
  entries exist), `message?`, `repository_id`, `install_state_file`,
  `output_dir`, `max_bytes`, `max_entries`, `directory_entries`, `target_paths`
  (all recorded state target paths sorted), `checked`/`verified`/`failed`/
  `missing` counts (`failed` includes missing), `unrecorded_count`,
  `unrecorded_entries`, and per-target
  `targets` verdicts. It logs the summary and exits non-zero when not valid;
  it never modifies, deletes, or prunes files or state, performs a bounded
  recursive walk only into recorded/container directories (depth limit 16,
  entry cap `--max-entries`) so nested recorded targets reconcile and
  unrecorded entries report relative paths, never descends into unrecorded
  directories, does not authenticate metadata/signatures/root trust, and does
  not delete unrecorded entries (reconciliation is report-only).
- Bounded explicit unrecorded-target pruning in CLI
  `registry-operator tuf prune-unrecorded-targets --install-state <file>
  --output-dir <dir> --target-path <path> [--target-path <path> ...]
  [--max-entries <n>] [--dry-run]`: local-only (no network or API/MCP token)
  and requires an existing valid install state plus an existing `--output-dir`
  directory. It selects 1..32 unique canonical target paths (1-16 safe relative
  segments; selected paths must match exact entries reported by the bounded
  recursive scan, including nested unrecorded targets inside recorded container
  directories, and never modify the install state). It validates
  state/selection, rejects `--install-state` resolving to a selected target
  file path, then scans under `--max-entries` (1..4096, default 1024; larger
  directories fail before target inspection without a summary) with the same
  recorded-container recursion and exact-first/single-ASCII-case-insensitive
  classification rule as `tuf scan-installed-targets`. Each selected path must
  match an exact unrecorded entry and be a regular file (`lstat`, no follow);
  recorded entries (`TUF_UNRECORDED_TARGET_RECORDED`), missing entries
  (`TUF_UNRECORDED_TARGET_MISSING`), non-regular entries such as
  directories/symlinks (`TUF_UNRECORDED_TARGET_NOT_REGULAR`), or unreadable
  entries (`TUF_UNRECORDED_TARGET_UNREADABLE`) fail the whole operation with a
  summary and non-zero exit before any change. Unrecorded file content is
  never read or hashed; recorded targets, unrecorded directories/symlinks/other
  entries, and install state are never modified or deleted. `--dry-run` logs a
  planned summary without writes. Apply renames each validated file to a
  temporary backup name in `--output-dir`, verifies the backup is still the
  same regular file identity (device/inode/size/mtime), then deletes backups;
  pre-deletion failures roll back moved backups best-effort and report
  `valid: false`, `reason: TUF_UNRECORDED_PRUNE_COMMIT_FAILED`,
  `message`/`write_error`, empty `deleted_target_paths`, and
  `rollback_complete` (plus `rollback_errors` when rollback is incomplete);
  post-move backup deletion failures are reported in `cleanup_errors` and may
  leave hidden `.tuf-prune-unrecorded-<uuid>.bak` entries in `--output-dir`.
  The summary reports `valid`,
  `reason` (`planned`, `pruned`, `TUF_UNRECORDED_PRUNE_COMMIT_FAILED`, or the
  first validation failure code), `message?`, `dry_run`, `repository_id`,
  `install_state_file`, `output_dir`, `max_entries`, `target_paths` (selected
  sorted), `present_target_paths` (validated unrecorded regular files),
  `deleted_target_paths` (actual deletions; empty on dry-run/failure),
  `checked`/`verified`/`failed`/`missing` counts, per-target `targets` verdicts
  (`status` `unrecorded`/`missing`/`recorded`/`not_regular`/`unreadable`,
  reason, message?, kind?, length?), `write_error`/`rollback_complete`/
  `rollback_errors` on apply failure, and `cleanup_errors` on cleanup failure.
  It is explicit and bounded (no automatic/unattended deletion, wildcard,
  recursive directory, symlink, or non-target-grammar-name removal) and does
  not re-authenticate metadata/signatures/root trust.
- Bounded explicit unrecorded-entry pruning in CLI
  `registry-operator tuf prune-unrecorded-entries --install-state <file>
  --output-dir <dir> --entry <name> [--entry <name> ...]
  [--max-entries <n>] [--allow-non-empty-directory] [--allow-special-file]
  [--dry-run]`: local-only (no network or API/MCP token)
  and requires an existing valid install state plus an existing `--output-dir`
  directory. It selects 1..32 unique exact top-level directory entry names
  under a bounded safe single-segment name grammar (non-empty, at most 255
  UTF-8 bytes, not `.`/`..`, no `/` or `\`, no ASCII control characters, no
  leading `--`, no trailing `.` or space, no `:`, and no Windows reserved
  device stems such as `CON`/`NUL`/`COM1`/`LPT1` including dot-suffixed forms;
  this intentionally admits non-target-grammar names such as hidden files,
  interior spaces, and leftover `.tuf-prune-*` backups) and never modifies
  the install state. It validates state/selection, rejects `--install-state`
  resolving to a selected entry path, scans direct top-level entries with
  `opendir` under `--max-entries` (1..4096, default 1024; larger directories
  fail before entry inspection without a summary), and classifies recorded vs
  unrecorded entries with the same exact-first/single-ASCII-case-insensitive
  fallback rule as `tuf scan-installed-targets`. Each selected name must match
  an exact unrecorded directory entry. By default supported kinds are regular
  files (`file`), symbolic links (`symlink`, removed without following the link
  or touching its target), and empty directories (`directory`, checked for
  emptiness without recursion). `--allow-non-empty-directory` additionally
  permits selected non-empty unrecorded directories: apply recursively removes
  the renamed directory tree using standard recursive-delete filesystem
  semantics (nested symlinks are unlinked rather than followed; nested mount
  points may be traversed). `--allow-special-file` additionally permits selected special
  entries such as FIFOs/sockets/devices (`other`, identity-verified then
  unlinked). Without those flags, recorded entries
  (`TUF_UNRECORDED_ENTRY_RECORDED`), missing entries
  (`TUF_UNRECORDED_ENTRY_MISSING`), non-empty directories
  (`TUF_UNRECORDED_ENTRY_DIRECTORY_NOT_EMPTY`), special entries
  (`TUF_UNRECORDED_ENTRY_UNSUPPORTED_KIND`), and unreadable entries
  (`TUF_UNRECORDED_ENTRY_UNREADABLE`) fail the whole operation with a summary
  and non-zero exit before any change. File/symlink content is never read or
  hashed; directory emptiness checks and recursive directory removal inspect
  only directory entries without following nested symlinks; recorded targets,
  unselected entries, and install state are never modified or deleted.
  `--dry-run` logs a planned summary without writes. Apply renames each
  validated entry to a temporary hidden `.tuf-prune-entry-<uuid>.bak` backup
  name in `--output-dir`, verifies the backup still matches the original
  kind/identity (device/inode plus size/mtime for files, symlink identity/target
  for links, directory identity and (unless `--allow-non-empty-directory`)
  emptiness for directories, type and device/inode for special entries), then
  unlinks files/symlinks/special entries or removes directories (non-recursive
  `rmdir` by default, recursive removal of the renamed tree only with
  `--allow-non-empty-directory`); pre-deletion failures roll back moved backups
  best-effort and report `valid: false`, `reason:
  TUF_UNRECORDED_ENTRY_PRUNE_COMMIT_FAILED`, `message`/`write_error`, empty
  `deleted_entry_names`, and `rollback_complete` (plus `rollback_errors`
  including backup paths when rollback is incomplete); post-move backup removal
  failures (including the selected entry name and backup path, with `ENOENT`
  treated as already removed) are reported in `cleanup_errors` and may leave
  hidden `.tuf-prune-entry-<uuid>.bak` entries (including directory trees;
  recursive cleanup failures can leave partially deleted hidden backup
  trees).
  The summary reports `valid`, `reason` (`planned`, `pruned`,
  `TUF_UNRECORDED_ENTRY_PRUNE_COMMIT_FAILED`, or the first validation failure
  code), `message?`, `dry_run`, `repository_id`, `install_state_file`,
  `output_dir`, `max_entries`, `allow_non_empty_directory`,
  `allow_special_file`, `entry_names` (selected sorted), `present_entry_names`
  (validated candidates), `deleted_entry_names` (entries whose original names
  were removed; empty on dry-run/validation/commit failure),
  `checked`/`verified`/`failed`/`missing` counts (`failed` includes missing),
  per-entry `entries` verdicts (`entry_name`, `valid`, `status`
  `unrecorded`/`missing`/`recorded`/`directory_not_empty`/`unsupported_kind`/
  `unreadable`, `reason`, `message?`, `kind?`, `length?`),
  `write_error`/`rollback_complete`/`rollback_errors` on apply failure, and
  `cleanup_errors` on cleanup failure. It is explicit and bounded (only
  selected entries; recursive directory removal requires
  `--allow-non-empty-directory`, special-file removal requires
  `--allow-special-file`; no automatic/unattended deletion or wildcard
  deletion) and does not re-authenticate metadata/signatures/root trust.

## What is not implemented

This profile does **not** claim full `python-tuf` / `go-tuf` updater
compatibility. In particular, it does not provide:

- a complete TUF updater protocol interoperable with external
  `python-tuf`/`go-tuf` updaters beyond the bounded local staged updater
  (`tuf staged check|stage|apply|status|discard|prune`, immutable generation layout,
  lock/journal recovery, high-water checks, and fixture corpus) and the
  bounded refresh + verified target-batch orchestration, or online signing of
  roles beyond timestamp / built-in production key custody (bounded
  single-resource mirror fetch,
  bounded verified root update chains, bounded client refresh with root
  rotation + reissued/auto-fetched mirrors + metadata sync + state creation,
  bounded client update orchestration with verified target fetch +
  install-state merge, bounded verified metadata bundle sync, bounded verified
  single-target and multi-target content fetch, bounded local client state
  persistence, bounded staged generations, and bounded target install inventory
  with verification, explicit-target pruning, explicit unrecorded regular-file
  pruning, explicit unrecorded entry pruning (regular files, symlinks, empty
  directories, and opt-in explicit non-empty directories/special files,
  including non-target-grammar names), and read-only reconciliation scanning
  are available; see above);
- delegated role names containing paths/characters outside the bounded
  single-segment grammar, or arbitrary `fnmatch`-style multi-segment
  `path_hash_prefixes`/glob extensions beyond the documented `*`/`?`/`**`
  segment grammar;
- PQC protection beyond publication signatures and opt-in TUF role thresholds
  (Tessera checkpoints/signed notes/witnesses, Rekor/Fulcio, TLS/OIDC, and
  keyless release signing remain classical; see `docs/supply-chain-model.md`);
- automatic replacement of `PUBLIC_KEY`, publication verification, certification
  gates, read gates, transparency/witness trust, or trust ranking;
- a complete external-updater-compatible staged/authenticated protocol: the
  bounded local staged updater is implemented below (`checkTufStagedUpdate`/
  `createTufStagedUpdate`/`verifyTufStagedUpdate` and CLI `tuf staged ...`),
  and the standard Ed25519-profile fixture is verified with the real
  `python-tuf 7.0.1` and `go-tuf/v2 v2.6.0` updaters plus the P-384/RSA-PSS
  standard-canonical PEM-key fixture and TAP21 ML-DSA fixture with `python-tuf
  7.0.1` (see “Standard external TUF updater compatibility (started)”), while
  full `python-tuf`/`go-tuf` feature parity beyond those fixtures (external
  consumption of Signet mirrors metadata, Ed448/Signet-native ML-DSA external
  key formats, arbitrary updater plugin/profile behavior, and ECDSA P-256
  intentionally excluded from external compatibility), two-phase local/remote
  commit, automatic old-generation deletion/retention (explicit bounded
  `tuf staged prune --keep <n> [--dry-run]` is implemented), distributed lock
  fencing, online signing of root/targets/snapshot/mirrors roles, built-in
  production key custody, and automatic key rotation/repair remain follow-up
  work (online timestamp renewal through an external signer seam, schedulers,
  and expiry posture are implemented above). Authenticated owner-scoped
  remote client-state custody is implemented through the API, SDK methods, and
  operator CLI (`tuf client-state get|put|clear`, `--remote-state` on
  sync/fetch/refresh/update) described above (revisioned CAS-backed storage; not a
  cryptographic authenticator of the stored state). Bounded local client state persistence
  (including delegated target metadata) is implemented via the SDK state
  helpers and CLI `--state`;
  persisted state can be re-authenticated offline against a pinned root via
  `verifyTufClientState`/`verify_tuf_client_state` (and CLI
  `verify tuf-client-state`). Parsing alone remains structural validation
  (schema and metadata/binding consistency without signature/root
  verification), and previous-metadata inputs remain caller-trusted progression
  hints. Install state is likewise caller-managed local inventory with
  structural validation, optional read-only installed-target verification,
  bounded explicit-target pruning with pre-delete verification and a durable
  write-ahead prune transaction journal for crash recovery, a bounded
  read-only reconciliation scan that reports unrecorded entries, and bounded
  explicit pruning of named unrecorded regular files/entries (regular files,
  symlinks, empty directories, and—with explicit opt-in flags—non-empty
  directories and special FIFO/socket/device entries, including
  non-target-grammar names, without modifying state); it does not provide
  automatic/unattended pruning or deletion or authorization semantics, and
  unrecorded-file/entry pruning remains best-effort rollback without a
  transaction journal. Callers
  must protect state files, retain only metadata they previously verified, and
  enforce their own trusted version high-water mark.

Root/targets-only clients must retain their own version high-water marks and
reject versions lower than the highest version they have already trusted.
Unchanged, unexpired metadata can be replayed until expiration. Signet's
server-side high-water marks are only as durable as its graph state: losing or
restoring that state to an older point can re-enable an older metadata version,
so backups/recovery are part of the trust boundary. Signet still recommends its
publication verification, lock doctor, and revocation surfaces.

## Configuration

TUF is disabled by default:

```bash
TUF_ENABLED=true
# Defaults to true; set false only to explicitly allow classical signatures.
TUF_REQUIRE_PQC=true
TUF_ROOT_BOOTSTRAP='{"signet":"<64-lowercase-hex-sha256-of-root.json>"}'
# Optional external TUF signer seam (online timestamp renewal)
TUF_SIGNER_URL='https://signer.internal.example/sign'
TUF_SIGNER_ALLOWED_ORIGINS='https://signer.internal.example'
TUF_SIGNER_TOKEN='<deployment-secret>'
TUF_SIGNER_TIMEOUT_MS=5000
TUF_SIGNER_MAX_ATTEMPTS=2
TUF_TIMESTAMP_DEFAULT_LIFETIME_SECONDS=86400
TUF_TIMESTAMP_MAX_LIFETIME_SECONDS=604800
TUF_TIMESTAMP_EXPIRING_WITHIN_SECONDS=86400
```

`TUF_REQUIRE_PQC` defaults to `true` (strict `true`/`false`, invalid values
fail configuration loading) and applies to API writes, MCP read verification,
and status posture over the shared core when TUF is enabled. It is a deployment
policy, not a metadata field: classical-only roots or role metadata fail closed
with `TUF_PQC_THRESHOLD_NOT_MET`, and root rotation requires both old and new
root thresholds to be met by ML-DSA (FIPS 204: Signet-native ML-DSA-44/65/87 and TAP21 `ml-dsa-44/1`/`ml-dsa-65/1`/`ml-dsa-87/1`) signatures.
Set `TUF_REQUIRE_PQC=false` only for an explicit interoperability/testing
opt-out; an existing classical deployment must opt out while migrating to
ML-DSA roles.

The bootstrap digest is deployment-owned and must be compared out of band. An
operator cannot create trust by uploading a self-signed root: the uploaded bytes
must hash to the configured value and independently satisfy the root role's
threshold. Once a repository has a current root, bootstrap only permits an
identical replay; replacing a deployment pin and calling bootstrap again does
not rotate trust. Every later root must use the root endpoint and satisfy both
the old and new root-role thresholds over the new root's canonical signed bytes
plus the version and expiry rules below.

Helm values:

```yaml
tuf:
  enabled: true
  requirePqc: true
  bootstrapRoots:
    signet: "<64-lowercase-hex-sha256-of-root.json>"
  timestampRenewal:
    defaultLifetimeSeconds: 86400
    maxLifetimeSeconds: 604800
    expiringWithinSeconds: 86400
  signer:
    url: "https://signer.internal.example/sign"
    allowedOrigins: "https://signer.internal.example"
    tokenSecretRef: "signet-tuf-signer"
    tokenSecretKey: "tuf-signer-token"
    timeoutMs: 5000
    maxAttempts: 2
    allowHttp: false
tufTimestamp:
  enabled: false
  schedule: "*/30 * * * *"
  repositories: "signet"
  minRemainingSeconds: 3600
  maxRepositories: 50
  apiKeySecretRef: "signet-tuf-timestamp"
```

The Cloudflare API and MCP Workers expose the same `TUF_ENABLED`,
`TUF_REQUIRE_PQC` (default `"true"`), and `TUF_ROOT_BOOTSTRAP` variables, and
the Helm chart wires the same values into both API and MCP deployments
(`requirePqc` defaults true; set false for an explicit classical opt-out).
Enabling TUF without at least one configured anchor fails configuration
loading. The MCP gateway uses the same `TUF_ENABLED` / `TUF_REQUIRE_PQC` /
`TUF_ROOT_BOOTSTRAP` variables for read-only inspection; TUF repository-metadata
writes remain API-only and are never exposed through MCP (client-state custody is
also absent from MCP and lives on the authenticated management API/SDK).

## Management API

All writes require normal registry authentication plus `tuf:write`. The actor is
derived from the authenticated principal, never from metadata. Every write is
audited. Accepting newer targets/delegated targets metadata that removes a
revocable publication additionally requires lifecycle revoke authority for each
affected publication (see “Automatic target-removal revocation” below).
Accepted writes and core-rejected documents include the repository ID and exact
submitted-byte SHA-256; pre-handler syntax/body-limit denials record the failure
category without buffering or hashing an invalid/oversized body.

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/tuf/repositories/{repositoryId}/bootstrap` | Install the digest-pinned initial root |
| POST | `/v1/tuf/repositories/{repositoryId}/root` | Rotate root by exactly one version |
| POST | `/v1/tuf/repositories/{repositoryId}/targets` | Publish the next signed target set (may declare delegations; auto-revokes removed target publications) |
| POST | `/v1/tuf/repositories/{repositoryId}/delegated/{roleName}` | Publish the next signed delegated targets set (auto-revokes removed target publications) |
| POST | `/v1/tuf/repositories/{repositoryId}/snapshot` | Publish the next signed snapshot set (requires root snapshot/timestamp roles) |
| POST | `/v1/tuf/repositories/{repositoryId}/timestamp` | Publish the next signed timestamp (requires root snapshot/timestamp roles) |
| POST | `/v1/tuf/repositories/{repositoryId}/timestamp/renew` | Online timestamp renewal through configured external signer (fresh-skip/idempotent replay/bounded expiry; `tuf:write`, audited) |
| POST | `/v1/tuf/repositories/{repositoryId}/mirrors` | Publish the next signed mirrors document (requires root mirrors authorization in `signet.mirrors_role` or legacy `roles.mirrors`) |
| GET | `/v1/tuf/repositories/{repositoryId}/status` | Root/targets/snapshot/timestamp/mirrors/delegated validity posture plus optional `expiry_posture` timestamp/snapshot warnings and read-only `external_updater` compatibility posture (`compatible`, `blockers`, repository layout base paths, target filename style) |
| GET | `/v1/tuf/repositories/{repositoryId}/root` | Latest exact root bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/root/{version}` | Historical exact root bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/targets` | Latest exact targets bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/targets/{version}` | Historical exact targets bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/delegated/{roleName}` | Latest exact delegated targets bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/delegated/{roleName}/{version}` | Historical exact delegated targets bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/snapshot` | Latest exact snapshot bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/snapshot/{version}` | Historical exact snapshot bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/timestamp` | Latest exact timestamp bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/timestamp/{version}` | Historical exact timestamp bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/mirrors` | Latest exact mirrors bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/mirrors/{version}` | Historical exact mirrors bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/target-content/{targetPath}` | Current signed target bytes (resolves delegated roles; requires the full chain when snapshot/timestamp roles are configured) |
| GET | `/v1/tuf/repositories/{repositoryId}/verify/{targetPath}` | Opt-in target/publication/artifact verification verdict (resolves delegated roles; requires the full chain when configured) |
| GET | `/v1/tuf/repositories/{repositoryId}/repository/metadata/{filename}` | TUF repository-layout metadata read (version-prefixed when consistent snapshots are enabled, including `<version>.timestamp.json` latest and historical copies; `timestamp.json` serves the latest timestamp) |
| GET | `/v1/tuf/repositories/{repositoryId}/repository/targets/{filename}` | TUF repository-layout target read (`<parent-dirs>/<sha256>.<basename>` when consistent snapshots are enabled, otherwise the logical target path). Nested paths may be sent as literal slash-separated URL segments (standard external TUF updater request style) or as one percent-encoded segment; either form is decoded once and validated against the canonical layout. |
| GET | `/v1/tuf-client-state/{repositoryId}` | Authenticated owner-scoped current client-state custody record (404 when absent/cleared) |
| PUT | `/v1/tuf-client-state/{repositoryId}` | Create or replace caller's client state (`expected_revision` required for live state; optional when recreating after clear; `tuf:write`) |
| DELETE | `/v1/tuf-client-state/{repositoryId}?expected_revision=<n>` | Clear caller's client-state pointer at the expected revision (`tuf:write`; CAS snapshots remain immutable) |

Raw metadata responses include `Content-Digest` and
`x-signet-digest-verified: true`; layout responses also include
`x-signet-tuf-filename`. CAS digest failures fail closed even when the
registry's ordinary artifact integrity mode is `warn`. Public TUF metadata
reads require no principal; client-state custody reads require an authenticated
principal and are isolated to that principal's own state. Custody writes
require `tuf:write` and are audited; state snapshots are stored as canonical
JSON CAS artifacts under a 1 MiB canonical / 2 MiB raw-body cap with revision
CAS and cleared tombstones, and responses are marked `Cache-Control: no-store`.

### Automatic target-removal revocation

When a new top-level targets or delegated targets document is accepted, the
service compares the publication URNs that TUF target resolution selects before
the change with those it selects after the change. For each state it evaluates
every target path present in the state's valid top-level and reachable delegated
targets documents using the same pre-order resolution as target reads: top-level
targets win; delegated roles contribute only when their accepted document
verifies under that state's delegations and root (role name, signature
threshold, root binding, structural expiry bounds, and parent expiry), and path
scopes, path-hash prefixes, nesting, and terminating role order determine
whether a delegated target is selected. Missing, stale, or unauthorized
delegated roles are skipped and contribute no selected targets; later
non-terminating verified roles can still be selected, and an out-of-scope
stored target is never selected. Recursive declarations that exceed
cycle/duplicate/depth/role limits are skipped rather than aborting the
comparison, so they cannot discard otherwise valid top-level or sibling
bindings or bypass removal authority; normal reads and snapshot writes still
fail closed on structurally invalid delegation graphs. The “after” state uses the newly
accepted metadata under the current verified root. The “before” state is the
previously accepted targets graph (with the prior delegated document for
delegated updates) evaluated under its accepted root binding; if that historical
root claim is missing or does not verify it contributes no resolvable targets
(CAS/storage corruption still fails the write closed). Wall-clock expiration is
deliberately ignored for reachability membership on both sides and for the
historical root lookup, so expiry alone neither auto-revokes a publication nor
turns a removal into a no-op that bypasses revocation or authority; structural
expiry bounds (a document may not outlive its root or delegator) still
disqualify it. Thus root rotation alone does not auto-revoke publications, but a
subsequent targets update is compared against what the superseded root-bound
targets graph selected and revokes publications the new state no longer selects
(including stale delegated documents still bound to the old root).
Publications selected before and not selected after are removal candidates,
including replacement bindings, narrowed scopes, terminating-role shadowing,
delegation key rotation, removed delegations, and nested role removal. Snapshots
and timestamps are not involved in this reachability comparison.

Only candidates currently lifecycle-`published`, `certified`, or `deprecated`
are auto-revocable. Before accepting the metadata, the request must carry
lifecycle revoke authority for every such candidate:

- `tuf:write`, plus `skills:write` for skill publications or `agents:write` for
  agent publications (API-key scope checks are strict; legacy full-access keys
  qualify through the normal scope rules); and
- when `REGISTRY_NAMESPACE_ENFORCEMENT=true`, namespace write authority for the
  publication's logical-root namespace (configured namespace plus key/principal
  grant, or platform namespace admin).

If authority is missing the request fails with `403
TUF_AUTO_REVOCATION_FORBIDDEN` before any metadata is accepted. Non-revocable
candidates (draft, validated, rejected, archived, missing, or already revoked)
are not modified, require no revoke authority, and are omitted from
`revoked_publications`. Human principals follow normal write-auth rules, with
the namespace check still applied when enabled.

Authorized candidate URNs are stored in the immutable accepted targets claim
(`auto_revoke_publications`) and the service immediately revokes them through
the registry lifecycle using the metadata submitter as actor and an
`auto-revoked: TUF target removed from repository ...` reason. Each attempted
publication writes a deterministic `TUF_REVOCATION` completion record keyed by
the metadata claim and publication URN with outcome `revoked`,
`already_revoked`, or `skipped` (when the publication became non-revocable
between authorization/acceptance and drain or retry). The accepted
targets/delegated metadata response includes an optional sorted
`revoked_publications` list of publications confirmed `revoked` or
`already_revoked`; candidates already revoked or non-revocable before
acceptance are omitted and never stored as intents, and `already_revoked` in a
response arises when a publication is revoked externally between acceptance and
drain/retry.

Target removal is terminal: re-adding the same publication later does not clear
its revocation. Publications still selected by any other resolvable target are
preserved. Revocation happens when target metadata is accepted, not when
snapshot/timestamp metadata is later reissued. To move a publication into
delegated metadata without revoking it, publish the new binding first and remove
the old binding in a later metadata version.

#### Durable pending revocations and failures

The accepted metadata claim is the durable revocation intent; there is no
background worker or signer scheduler. Before a write is accepted, the service
drains any pending revocation intents for the repository:

- If revocation fails **after** new metadata is accepted, the request returns
  `500 TUF_AUTO_REVOCATION_FAILED`. The metadata claim remains accepted, any
  completed revocations keep their completion records, and remaining intents
  stay pending on the claim. The audit event records the accepted change
  (`policy_effect: allow`, `policy_reason: accepted_auto_revocation_failed`,
  `error_code: TUF_AUTO_REVOCATION_FAILED`) rather than denying a committed
  mutation.
- If draining an older pending intent fails **before** accepting a newer write,
  the request returns `500 TUF_AUTO_REVOCATION_PENDING_FAILED`, the newer
  metadata is not accepted, and the request is audited as denied. Any partial
  progress is retained in completion records.
- Exact replay of the accepted targets/delegated request while it still passes
  normal validation is idempotent: it drains pending intents and returns the
  same metadata result and `revoked_publications` list. Any later valid TUF
  write for the repository (bootstrap/root/targets/delegated/snapshot/timestamp/
  mirrors) drains pending intents before its own mutation can be accepted, even
  if the newer metadata removes nothing. Advancing targets versions, rotating
  the root, or changing/removing delegations therefore cannot drop an accepted
  pending revocation. A request rejected by normal validation (for example an
  expired exact replay) does not drain pending intents; they remain durable
  until a valid TUF write reaches the drain step.

This policy does not replace `PUBLIC_KEY`, publication verification, or explicit
operator revocation controls.

### MCP read-only inspection

The authenticated MCP gateway exposes four read-only TUF inspection tools
over the same registry core:

| Tool | Purpose |
|---|---|
| `registry.get_tuf_status` | Current root/targets/snapshot/timestamp/mirrors/delegated metadata details, `consistent_snapshot`, validity posture, and `external_updater` compatibility posture for a repository |
| `registry.get_tuf_metadata` | Digest-verified details plus the exact JSON document for `root`, `targets`, `snapshot`, `timestamp`, or `mirrors` (latest or explicit version); delegated targets metadata is addressed with `role: "targets"` and optional `role_name` |
| `registry.get_tuf_target_content` | Digest-verified target content (`repository_id`, `target_path`, signed `target_sha256`, byte `length`, parsed JSON document) for one canonical target path (1-16 safe relative segments, total at most 512 ASCII characters) |
| `registry.verify_tuf_target` | Read-only opt-in target verification verdict for one canonical target path (1-16 safe relative segments; including `targets_role` for delegated resolution) |

MCP uses the same `TUF_ENABLED` / `TUF_REQUIRE_PQC` (default true) /
`TUF_ROOT_BOOTSTRAP` environment configuration for read inspection. When TUF is disabled, calls fail explicitly
with `TUF_DISABLED`; unbootstrapped repositories fail explicitly (status reports
`root_valid: false`, metadata reads return `TUF_METADATA_NOT_FOUND`,
target-content reads return `TUF_REPOSITORY_NOT_BOOTSTRAPPED`, and target
verification returns a `valid: false` verdict with
`TUF_REPOSITORY_NOT_BOOTSTRAPPED`). Missing targets return
`TUF_TARGET_NOT_FOUND`; active-graph target-content/verification resolution
with a missing delegated role metadata claim reports
`TUF_DELEGATED_METADATA_NOT_FOUND`, while an exact delegated
`registry.get_tuf_metadata` lookup with no accepted version returns
`TUF_METADATA_NOT_FOUND`; non-JSON or non-object target content returns
`TUF_DOCUMENT_INVALID` (`TUF target content document is invalid.`). MCP
exposes no TUF repository-metadata writes: bootstrap, root rotation,
targets/delegated-targets publication, snapshot/timestamp publication, and
mirrors publication remain API-only (`tuf:write`) and audited; client-state
custody is likewise not exposed through MCP; online timestamp renewal is API-only
(`tuf:write`) with SDK/CLI wrappers and optional bounded schedulers, while
private signing-key custody remains external to the registry (see
`tuf-signer-custody.md`).

### SDK and CLI read-only inspection

The TypeScript SDK exposes `getTufStatus(repositoryId)`,
`fetchTufMetadata(repositoryId, { role, version?, roleName? })`,
`getTufMetadata(repositoryId, { role, version?, roleName? })`,
`fetchTufTargetContent(repositoryId, targetPath)`, and
`verifyTufTarget(repositoryId, targetPath)`. The Python SDK exposes the same
read surface as `get_tuf_status`, `fetch_tuf_metadata`, `get_tuf_metadata`,
`fetch_tuf_target_content`, and `verify_tuf_target`; metadata methods accept an
optional delegated `role_name` (requires `role="targets"`).

`fetchTufMetadata` / `fetch_tuf_metadata` return the exact wire bytes, the
parsed document, the local SHA-256, and `digest_verified` (true only when a
`Content-Digest` header is present and matches the local re-hash). The parsed
getters fail closed when the digest is missing or mismatched;
`fetchTufTargetContent` / `fetch_tuf_target_content` likewise return exact
signed target bytes with a local digest verdict. None of these methods write
metadata or expose signing keys.

The operator CLI exposes the same anonymous GETs (no API token required;
configured Cloudflare Access service-token headers are propagated):

```bash
registry-operator tuf status --repository-id <id>
registry-operator tuf metadata --repository-id <id> --role root|targets|snapshot|timestamp|mirrors [--version <n>] [--role-name <delegated-role>]
registry-operator tuf target-content --repository-id <id> --target-path <path>
registry-operator tuf verify-target --repository-id <id> --target-path <path>
```

Commands validate repository IDs, role, version, delegated role name (requires
`--role targets`), and canonical target paths (1-16 safe relative segments,
total at most 512 ASCII characters; URL path parameters are encoded as one
segment) locally, print JSON to stdout, and verify `Content-Digest` for
metadata and target-content reads.
`verify-target` prints the verdict and exits non-zero when `valid` is false. No
CLI TUF command performs a write.

### Webapp read-only inspection

The webapp page `/tuf` in `service/webapp/knowledge-manager` wraps the same
anonymous GETs in a server-rendered read-only view: repository status and
accepted metadata posture (including `consistent_snapshot` and delegated
target rows), raw metadata documents (role, optional delegated role name, and
optional version), target content, and target verification verdicts. It
validates repository IDs, role, version, delegated role name (requires role
`targets`), and canonical target paths (1-16 safe relative segments, total at
most 512 ASCII characters) locally (400 with no API call on invalid input);
raw metadata and target reads verify the required
`Content-Digest` header against a local SHA-256 re-hash and parse JSON objects
fail-closed (502 on mismatch or invalid JSON). No TUF bootstrap, root rotation,
or targets/delegated-targets/snapshot/timestamp/mirrors publication controls
are exposed.

### Offline verification, mirror fetch, metadata sync, target fetch, and client state (SDK and CLI)

Both SDKs export offline verification helpers, bounded single-resource mirror
fetch, bounded verified root update, bounded verified metadata sync, verified
target fetch, and bounded local client state helpers with the same bounded
parser and crypto semantics (Python state JSON parsing additionally enforces
JSON depth/node/string bounds):

```ts
import {
  createTufClientState,
  fetchTufMirrorResource,
  fetchTufVerifiedMetadata,
  fetchTufVerifiedRootUpdate,
  fetchTufVerifiedTarget,
  parseTufClientState,
  selectTufMirrorCandidates,
  serializeTufClientState,
  tufClientStatePreviousInputs,
  verifyTufMirrorsMetadata,
  verifyTufRootMetadata,
  verifyTufSnapshotMetadata,
  verifyTufClientState,
  verifyTufTargetsMetadata,
  verifyTufTimestampMetadata,
} from '@signet-registry/sdk';

const rootVerdict = verifyTufRootMetadata({
  root: rootBytes, // Uint8Array or UTF-8 metadata text
  expectedSha256: '<64-hex-root-sha256>',
  now: new Date(),
});

const snapshotVerdict = verifyTufSnapshotMetadata({
  root: rootBytes,
  snapshot: snapshotBytes,
  expectedRootSha256: '<64-hex-root-sha256>',
  // Optional exact bindings and previous snapshot progression:
  targets: targetsBytes,
  delegatedRoles: { 'skill-targets': delegatedRoleBytes },
  previousSnapshot: previousSnapshotBytes,
  now: new Date(),
});

const timestampVerdict = verifyTufTimestampMetadata({
  root: rootBytes,
  timestamp: timestampBytes,
  expectedRootSha256: '<64-hex-root-sha256>',
  // Optional exact snapshot binding and previous timestamp progression:
  snapshot: snapshotBytes,
  previousTimestamp: previousTimestampBytes,
  now: new Date(),
});

const targetsVerdict = verifyTufTargetsMetadata({
  root: rootBytes,
  targets: targetsBytes,
  // Required when the root declares snapshot/timestamp roles:
  snapshot: snapshotBytes,
  timestamp: timestampBytes,
  // Required for declared delegation roles (keyed by delegated role name):
  delegatedRoles: { 'skill-targets': delegatedRoleBytes },
  // Optional previous delegated metadata for version progression/replay checks:
  previousDelegatedRoles: { 'skill-targets': previousDelegatedRoleBytes },
  expectedRootSha256: '<64-hex-root-sha256>',
  previousTargets: previousTargetsBytes,
  previousSnapshot: previousSnapshotBytes,
  previousTimestamp: previousTimestampBytes,
  now: new Date(),
});

const mirrorsVerdict = verifyTufMirrorsMetadata({
  root: rootBytes,
  mirrors: mirrorsBytes,
  expectedRootSha256: '<64-hex-root-sha256>',
  // Optional previous mirrors document for version progression/replay checks:
  previousMirrors: previousMirrorsBytes,
  now: new Date(),
});

const mirrorSelection = selectTufMirrorCandidates({
  root: rootBytes,
  mirrors: mirrorsBytes,
  expectedRootSha256: '<64-hex-root-sha256>',
  kind: 'metadata', // or 'target'
  path: '2.targets.json',
  previousMirrors: previousMirrorsBytes,
  now: new Date(),
});

const fetched = await fetchTufMirrorResource({
  root: rootBytes,
  mirrors: mirrorsBytes,
  expectedRootSha256: '<64-hex-root-sha256>',
  kind: 'metadata', // or 'target'
  path: '2.targets.json',
  // Optional integrity checks and bounds (defaults: 1 MiB, 10,000 ms):
  expectedSha256: '<64-hex-sha256>',
  maxBytes: 1024 * 1024,
  timeoutMs: 10_000,
  now: new Date(),
});
// Verify fetched.bytes with verifyTuf*Metadata before trusting metadata.

const synced = await fetchTufVerifiedMetadata({
  root: rootBytes,
  mirrors: mirrorsBytes,
  expectedRootSha256: '<64-hex-root-sha256>',
  // Optional previous metadata inputs for version progression checks:
  previousTargets: previousTargetsBytes,
  previousSnapshot: previousSnapshotBytes,
  previousTimestamp: previousTimestampBytes,
  previousDelegatedRoles: { 'skill-targets': previousDelegatedRoleBytes },
  maxBytes: 1024 * 1024,
  timeoutMs: 10_000,
  now: new Date(),
});
// synced.timestamp / synced.snapshot / synced.targets / synced.delegated
// carry verified document bytes and fetch metadata when valid.

const target = await fetchTufVerifiedTarget({
  root: rootBytes,
  mirrors: mirrorsBytes,
  expectedRootSha256: '<64-hex-root-sha256>',
  targetPath: 'skill-publication.json',
  maxBytes: 4 * 1024 * 1024, // applies to metadata documents and target content
  timeoutMs: 10_000, // shared metadata-sync + target-download budget
  now: new Date(),
});
// target.document.bytes carries verified target content when valid.

// Advance the pinned root by a bounded verified root-update chain (consistent-
// snapshot roots fetch 2.root.json, 3.root.json, ... until next-version 404;
// legacy roots fetch unversioned root.json once).
const rootUpdate = await fetchTufVerifiedRootUpdate({
  root: rootBytes,
  mirrors: mirrorsBytes,
  expectedRootSha256: '<64-hex-root-sha256>',
  maxRootUpdates: 8,
  maxBytes: 1024 * 1024,
  timeoutMs: 10_000,
  now: new Date(),
});
// rootUpdate.root.bytes is the final verified root (current root if up_to_date).

// Persist verified metadata bundle as caller-managed local state and reuse it
// as previous-metadata inputs on the next fetch:
const state = createTufClientState(synced);
const stateText = serializeTufClientState(state);
const previousInputs = tufClientStatePreviousInputs(parseTufClientState(stateText));
// Pass previousInputs (previousTargets, previousSnapshot?, previousTimestamp?,
// previousDelegatedRoles?) to fetchTufVerifiedMetadata/fetchTufVerifiedTarget.

// Re-authenticate persisted state offline against the pinned root.
const stateVerdict = verifyTufClientState({
  state: stateText,
  root: rootBytes,
  expectedRootSha256: '<64-hex-root-sha256>',
  now: new Date(),
});
```

```python
from datetime import datetime, timezone
from signet_registry import (
    create_tuf_client_state,
    fetch_tuf_mirror_resource,
    fetch_tuf_verified_metadata,
    fetch_tuf_verified_root_update,
    fetch_tuf_verified_target,
    parse_tuf_client_state,
    select_tuf_mirror_candidates,
    serialize_tuf_client_state,
    tuf_client_state_previous_inputs,
    verify_tuf_mirrors_metadata,
    verify_tuf_root_metadata,
    verify_tuf_snapshot_metadata,
    verify_tuf_client_state,
    verify_tuf_targets_metadata,
    verify_tuf_timestamp_metadata,
)

root_verdict = verify_tuf_root_metadata(
    root=root_bytes,  # bytes or UTF-8 text
    expected_sha256="<64-hex-root-sha256>",
    now=datetime.now(timezone.utc),
)

snapshot_verdict = verify_tuf_snapshot_metadata(
    root=root_bytes,
    snapshot=snapshot_bytes,
    expected_root_sha256="<64-hex-root-sha256>",
    # Optional exact bindings and previous snapshot progression:
    targets=targets_bytes,
    delegated_roles={"skill-targets": delegated_role_bytes},
    previous_snapshot=previous_snapshot_bytes,
    now=datetime.now(timezone.utc),
)

timestamp_verdict = verify_tuf_timestamp_metadata(
    root=root_bytes,
    timestamp=timestamp_bytes,
    expected_root_sha256="<64-hex-root-sha256>",
    # Optional exact snapshot binding and previous timestamp progression:
    snapshot=snapshot_bytes,
    previous_timestamp=previous_timestamp_bytes,
    now=datetime.now(timezone.utc),
)

targets_verdict = verify_tuf_targets_metadata(
    root=root_bytes,
    targets=targets_bytes,
    # Required when the root declares snapshot/timestamp roles:
    snapshot=snapshot_bytes,
    timestamp=timestamp_bytes,
    # Required for declared delegation roles (keyed by delegated role name):
    delegated_roles={"skill-targets": delegated_role_bytes},
    # Optional previous delegated metadata for version progression/replay checks:
    previous_delegated_roles={"skill-targets": previous_delegated_role_bytes},
    expected_root_sha256="<64-hex-root-sha256>",
    previous_targets=previous_targets_bytes,
    previous_snapshot=previous_snapshot_bytes,
    previous_timestamp=previous_timestamp_bytes,
    now=datetime.now(timezone.utc),
)

mirrors_verdict = verify_tuf_mirrors_metadata(
    root=root_bytes,
    mirrors=mirrors_bytes,
    expected_root_sha256="<64-hex-root-sha256>",
    # Optional previous mirrors document for version progression/replay checks:
    previous_mirrors=previous_mirrors_bytes,
    now=datetime.now(timezone.utc),
)
mirror_selection = select_tuf_mirror_candidates(
    root=root_bytes,
    mirrors=mirrors_bytes,
    expected_root_sha256="<64-hex-root-sha256>",
    kind="metadata",  # or "target"
    path="2.targets.json",
    previous_mirrors=previous_mirrors_bytes,
    now=datetime.now(timezone.utc),
)
fetched = fetch_tuf_mirror_resource(
    root=root_bytes,
    mirrors=mirrors_bytes,
    expected_root_sha256="<64-hex-root-sha256>",
    kind="metadata",  # or "target"
    path="2.targets.json",
    expected_sha256="<64-hex-sha256>",
    max_bytes=1024 * 1024,
    timeout_ms=10_000,
    now=datetime.now(timezone.utc),
)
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
# synced.timestamp / synced.snapshot / synced.targets / synced.delegated
# carry verified document bytes and fetch metadata when valid.

target = fetch_tuf_verified_target(
    root=root_bytes,
    mirrors=mirrors_bytes,
    expected_root_sha256="<64-hex-root-sha256>",
    target_path="skill-publication.json",
    max_bytes=4 * 1024 * 1024,
    timeout_ms=10_000,
    now=datetime.now(timezone.utc),
)
# target.document.bytes carries verified target content when valid.

# Advance the pinned root by a bounded verified root-update chain.
root_update = fetch_tuf_verified_root_update(
    root=root_bytes,
    mirrors=mirrors_bytes,
    expected_root_sha256="<64-hex-root-sha256>",
    max_root_updates=8,
    max_bytes=1024 * 1024,
    timeout_ms=10_000,
    now=datetime.now(timezone.utc),
)
# root_update.root.bytes is the final verified root (current root if up_to_date).

# Persist verified metadata bundle as caller-managed local state and reuse it
# as previous-metadata inputs on the next fetch:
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

# Persist a bounded target install inventory from a verified multi-target batch
# and merge a later batch while preserving unrequested installed entries:
targets_batch = fetch_tuf_verified_targets(
    root=root_bytes,
    mirrors=mirrors_bytes,
    expected_root_sha256="<64-hex-root-sha256>",
    target_paths=["alpha.json", "skill-beta.json"],
    now=datetime.now(timezone.utc),
)
install_state = create_tuf_install_state(targets_batch)
install_state_text = serialize_tuf_install_state(install_state)
merged_install_state = create_tuf_install_state(
    later_batch,
    parse_tuf_install_state(install_state_text),
)
```

Root verification requires either `expectedSha256`/`expected_sha256` (root
digest pin) or `previousRoot`/`previous_root` (or both); `previousRoot`
additionally verifies dual-threshold rotation, version `+1`, expiry
progression, and rejects disabling `consistent_snapshot` with
`TUF_CONSISTENT_SNAPSHOT_DOWNGRADE`. Verdicts report
`consistent_snapshot` and `checks.consistent_snapshot_preserved`. Roots with
paired snapshot/timestamp roles parse and verify their root threshold here.
Targets verification requires `expectedRootSha256`/`expected_root_sha256` and
checks root threshold/expiry, targets threshold under the root role/keys, exact
root version/digest binding, targets expiry within root expiry, top-level
`signet.role_name` absence, and optional `previousTargets`/`previous_targets`
version progression. When the root declares snapshot/timestamp roles,
`snapshot` and `timestamp` inputs are required and must verify
snapshot/timestamp thresholds, root bindings, expiry bounds, exact
targets/snapshot chain bindings, and optional
`previousSnapshot`/`previous_snapshot`/`previousTimestamp`/`previous_timestamp`
version `+1` progression. Missing required inputs fail closed with
`TUF_SNAPSHOT_REQUIRED`/`TUF_TIMESTAMP_REQUIRED`; supplying chain inputs for a
legacy root fails closed with `TUF_SNAPSHOT_TIMESTAMP_UNEXPECTED`.

Delegated targets metadata verification walks the active delegation graph from
the top-level targets document. Every referenced role must be supplied under
`delegatedRoles`/`delegated_roles`; the parser verifies each delegated
`signed.role_name`, exact root binding, threshold under the delegating role's
keys/threshold, expiry bounds, nested delegation declarations, and exact
snapshot `<roleName>.json` version/length/SHA-256 bindings. Missing delegated
metadata fails with `TUF_DELEGATED_METADATA_REQUIRED`; extra unreferenced role
inputs fail with `TUF_DELEGATED_ROLE_UNEXPECTED`; delegation without paired
snapshot/timestamp roles fails with `TUF_SNAPSHOT_ROLE_NOT_CONFIGURED`.
Optional `previousDelegatedRoles`/`previous_delegated_roles` (CLI repeated
`--previous-delegated-role <name>=<file>`) are keyed by delegated role name;
each supplied previous document is parsed and must declare the matching
`signet.role_name`. Every role still active in the current delegation graph
must advance by exactly one version (otherwise `TUF_VERSION_ROLLBACK`);
byte-identical same-version replay for an unchanged role is accepted, while
different bytes at the same version fail. Previously supplied roles no longer
active are ignored (delegation removal), and newly active roles need no
previous entry. Successful verdicts include
`delegated_roles` summaries and `checks.delegated_roles_verified`; supplied
previous inputs report `checks.delegated_version_progression_verified`
(`null` when omitted, empty, or not evaluated). Mirrors verification requires
`expectedRootSha256`/`expected_root_sha256` and a root declaring `roles.mirrors`;
it verifies root threshold/expiry, the mirrors role threshold under the root
keys, exact root version/digest binding, mirrors expiry within root expiry, and
optional `previousMirrors`/`previous_mirrors` progression (version `+1` or
byte-identical replay; different bytes at the same version fail
`TUF_VERSION_CONFLICT`, skipped/rollback versions fail `TUF_VERSION_ROLLBACK`).
Standalone snapshot/timestamp verifiers require a pinned root digest and a
root-configured `snapshot`/`timestamp` role respectively (missing role fails
`TUF_SNAPSHOT_ROLE_NOT_CONFIGURED`/`TUF_TIMESTAMP_ROLE_NOT_CONFIGURED`). They
verify root threshold/expiry, document threshold under the root role/keys,
exact root version/digest binding, document non-expiry and expiry within root
expiry, and optional `previousSnapshot`/`previous_snapshot` or
`previousTimestamp`/`previous_timestamp` version `+1` progression
(`TUF_VERSION_ROLLBACK` otherwise). Snapshot verification optionally checks
exact `targets` meta binding (`TUF_SNAPSHOT_TARGETS_MISMATCH`) and supplied
`delegatedRoles`/`delegated_roles` meta bindings
(`TUF_SNAPSHOT_DELEGATED_MISMATCH`); timestamp verification optionally checks
the exact `snapshot` meta binding (`TUF_TIMESTAMP_SNAPSHOT_MISMATCH`) and
timestamp expiry within the supplied snapshot expiry
(`TUF_TIMESTAMP_EXPIRY_INVALID`). Supplied targets/snapshot/delegated binding
documents are caller-trusted local inputs (structurally parsed; use
`verifyTufTargetsMetadata` for full-chain authentication). Result checks expose
`root_sha256_matches`, `root_threshold_verified`, `root_not_expired`,
`*_role_configured`, `*_threshold_verified`, `root_binding_verified`,
`*_expiry_within_root`, `not_expired`, `version_progression_verified`, and the
optional binding checks (`null` when omitted). Mirrors verdicts report
`mirror_count` and checks including
`mirrors_role_configured`, `mirrors_threshold_verified`,
`root_binding_verified`, `mirrors_expiry_within_root`, `not_expired`, and
`version_progression_verified`. Missing root role fails
`TUF_MIRRORS_ROLE_NOT_CONFIGURED`; mirrors-specific malformed documents fail
with `TUF_MIRRORS_METADATA_INVALID`, `TUF_MIRRORS_COUNT_EXCEEDED`, or
`TUF_MIRROR_INVALID`, while shared envelope/base validation failures retain
their generic `TUF_*` codes. Mirror selection
(`selectTufMirrorCandidates`/`select_tuf_mirror_candidates`) runs full
root-pinned mirrors verification, then validates `kind` (`metadata` or
`target`) and a bounded safe relative `path` (1-16 segments; no absolute path,
traversal, whitespace, or backslash). It returns matching mirrors in declared
priority order with `mirror_index`, `urlbase`, `path_prefix` (`metapath` for
metadata, `targetspath` for target), constructed `url`, `matched_pattern`, and
optional `custom`. `metacontent`/`targetscontent` use bounded segment-scoped `*` (any run within
a segment) and `?` (one character within a segment) globs (wildcards never
cross `/`), matched without regex backtracking, with at most one candidate per
mirror (the first matching pattern). Patterns are matched against the requested
repository-layout path: metadata filenames (`timestamp.json`,
`2.targets.json`, …) or target filenames (legacy `<targetPath>`, or
`<parent-dirs>/<sha256>.<basename>` for consistent snapshots — use segment
patterns such as `nested/dir/*.json` or `*.json` for flat targets; `*` never
crosses `/`). Selection paths allow 1-16 segments with each segment up to 300
characters and total length at most 600 characters (covering 265-character
hash-prefixed target basenames and nested target paths); mirror content
patterns are capped at 64 unique paths, 600 characters, and 16 segments. The CLI prevalidates `--select-kind`/
`--select-path` pairing and kind syntax as usage errors before reading files,
then uses the same verify-first selection. Invalid selection requests fail
`TUF_MIRROR_SELECTION_INVALID`; no matching mirror fails `TUF_MIRROR_NOT_FOUND`;
failed metadata verification propagates its reason with empty candidates.
Selection performs no network requests or downloads. Bounded mirror fetch
(`fetchTufMirrorResource`/`fetch_tuf_mirror_resource`) runs selection first,
then tries candidates in declared priority order within one shared
`timeoutMs`/`timeout_ms` budget (default 10,000 ms; 1..60,000). Requests are
`GET` without credentials or auth headers; HTTP redirects (3xx) are refused;
only HTTP 200 is accepted. Response bodies are streamed under
`maxBytes`/`max_bytes` (default 1 MiB; 1..16 MiB) and the timeout aborts/cancels
in-flight reads. Optional `expectedLength`/`expected_length` (0..maxBytes) and
`expectedSha256`/`expected_sha256` (64 lowercase hex) fail an attempt closed;
failed attempts move to the next candidate while the shared timeout budget
remains. Fetch options are validated after mirrors verification/selection, so
selection failures propagate with empty candidates/attempts; invalid fetch
options return `TUF_MIRROR_FETCH_INVALID`; exhausted candidates return
`TUF_MIRROR_FETCH_FAILED` with per-attempt `attempts`
(`TUF_MIRROR_FETCH_HTTP_STATUS`, `TUF_MIRROR_FETCH_REDIRECT`,
`TUF_MIRROR_FETCH_TIMEOUT`, `TUF_MIRROR_FETCH_NETWORK`,
`TUF_MIRROR_FETCH_TOO_LARGE`, `TUF_MIRROR_FETCH_LENGTH_MISMATCH`,
`TUF_MIRROR_FETCH_DIGEST_MISMATCH`, or `fetched`) and empty `bytes`. Success
returns `valid: true`, `reason: "fetched"`, `url`, `sha256`, `length`,
`attempts`, and `bytes`; the fetch helper does not verify TUF metadata
signatures. Verified metadata bundle sync
(`fetchTufVerifiedMetadata`/`fetch_tuf_verified_metadata`) verifies the pinned
root first, validates fetch bounds (`TUF_METADATA_SYNC_INVALID`), and then
fetches/verifies documents in dependency order through the bounded mirror
fetch path: unversioned `timestamp.json`; snapshot as
`<version>.snapshot.json` when consistent-snapshot is enabled (otherwise
`snapshot.json`); targets as `<version>.targets.json` (otherwise
`targets.json`); and every snapshot-bound delegated role as
`<version>.<roleName>.json` (otherwise `<roleName>.json`) in sorted role order.
Consistent-snapshot roots without paired snapshot/timestamp roles fail
`TUF_METADATA_SYNC_REQUIRES_SNAPSHOT_ROLES` because the versioned filenames
cannot be discovered; legacy root/targets repositories sync unversioned
`targets.json`. One shared timeout budget (`timeoutMs`/`timeout_ms`, default
10,000 ms, max 60,000) bounds fetch attempts across all documents (expired
budget before a document fetch or final verification fails
`TUF_METADATA_SYNC_TIMEOUT`; crypto/selection overhead outside fetch calls is
not separately metered); each document is size-capped by `maxBytes`/`max_bytes`
(default 1 MiB, max 16 MiB). Signed snapshot/targets/delegated length and
SHA-256 metadata are forwarded as expected fetch checks so corrupt mirror bytes
fail over to the next verified mirror before final chain verification (which
still re-checks all bindings). Fetch
selection/transport failures propagate their reason with `failed_path` and
aggregated `attempts`; timestamp/snapshot verification failures and legacy
targets verification failures fail closed with `failed_path`; final full-chain
verification failures attach the `verification` verdict and leave `failed_path`
unset (the failing link may be a delegated role). Success returns `reason:
"synced"` with verified
`timestamp`/`snapshot`/`targets`/`delegated` documents (`path`, `url`,
`sha256`, `length`, per-document `attempts`, `bytes`), root context, aggregate
`attempts`, and the full `verification` result. This helper does not renew or
schedule server-side timestamp metadata (see the online timestamp renewal
section above for the API/schedulers); callers can persist the verified bundle
locally with the SDK
state helpers or CLI `--state`, optionally store it through authenticated
client-state custody (API/SDK/CLI), re-authenticate it offline against the pinned
root with `verifyTufClientState`/`verify_tuf_client_state` (or CLI
`verify tuf-client-state`), use the separate root update and client-refresh
helpers to advance the pinned root
and transition state across rotation, and persist verified multi-target install
inventory with the separate install-state helpers or CLI `--install-state`. Verified target fetch
(`fetchTufVerifiedTarget`/`fetch_tuf_verified_target`) runs the same metadata
sync first, validates the canonical target path (1-16 safe relative segments,
total at most 512 ASCII characters; `TUF_TARGET_PATH_INVALID`), resolves it
through top-level targets or pre-order delegated targets (segment-aware
`*`/`?`/`**` glob and path-hash-prefix matching, terminating semantics,
cycle/depth bounds; missing targets fail `TUF_TARGET_NOT_FOUND`, missing
delegated metadata fails `TUF_DELEGATED_METADATA_NOT_FOUND`), then downloads the
consistent-snapshot hash-prefixed basename filename
`<parent-dirs>/<sha256>.<basename>` (or plain `<targetPath>` for legacy roots)
through the bounded mirror fetch path using
the signed target length/SHA-256 as expected checks. The remaining shared
timeout budget spans metadata sync and the target download (exhausted budget
fails `TUF_TARGET_FETCH_TIMEOUT`); target content larger than `maxBytes` fails
`TUF_MIRROR_FETCH_TOO_LARGE`. Metadata/target fetch and oversized-target
failures propagate with `failed_path`, metadata context, and aggregate
attempts; path-validation and target-resolution failures leave `failed_path`
unset. A target download timeout inside mirror fetch reports
`TUF_MIRROR_FETCH_FAILED` with a `TUF_MIRROR_FETCH_TIMEOUT` attempt;
`TUF_TARGET_FETCH_TIMEOUT` fires only when the shared budget is already
exhausted before target download starts. Success returns `reason: "fetched"`
with `targets_role`, `targets_version`, `target_sha256`, `length`, verified
`document`, `metadata`, and `attempts`. Target fetch verifies signed target
digest/length only; callers still verify registry publication state,
signatures, and revocation separately. Chain checks are reported under the same
`checks` object (`snapshot_*`/`timestamp_*` fields, `null` for legacy roots)
with optional snapshot/timestamp document details. Both accept repository
pinning and `now` (TS `Date`/ISO string/epoch-ms; Python aware/naive-UTC
`datetime`, strict UTC string, or epoch-ms), return structured verdicts with
`valid`/`reason`/`checks` (missing anchors and profile/crypto failures return
`valid: false`; unanchored root verification reports `TUF_ROOT_ANCHOR_REQUIRED`),
and never perform network requests. Except for `previousRoot`/`previous_root`
(which is threshold-verified during root rotation checks), previous metadata
inputs (`previousTargets`, `previousSnapshot`, `previousTimestamp`,
`previousDelegatedRoles`, `previousMirrors`, and their CLI equivalents) are
caller-trusted local version-progression hints: the verifier parses them
structurally and compares version/document digest, but does not re-authenticate
them against the pinned root. Callers should retain only metadata they
previously verified and enforce their own trusted version high-water mark. The
SDK state helpers and CLI `--state` persist a verified bundle as a local
caller-managed state file and map it back to these previous inputs. Parsing is
structural only; callers should re-authenticate persisted state against the
pinned root with `verifyTufClientState`/`verify_tuf_client_state` (or CLI
`verify tuf-client-state`) before trusting it, and protect it as local trust
state. Authenticated owner-scoped API/SDK/CLI custody is available (snapshots
are content-addressed CAS artifacts retrievable by digest, not secret storage),
and retrieved state remains untrusted until re-authenticated against the pinned
root. The CLI exposes `tuf client-state get|put|clear` and `--remote-state` on
sync/fetch/refresh/update (strict state validation, optimistic concurrency, non-atomic
local-vs-remote commit on remote write failure).

The operator CLI verifies TUF metadata files without network access, fetches
one metadata/target resource from verified mirror candidates, syncs and
verifies metadata bundles, and provides bounded root-update and client-refresh
helpers (not a full install/update protocol):

```bash
registry-operator verify tuf-root \
  --root root.json --sha256 <64-hex-root-sha256>

registry-operator verify tuf-root \
  --root root-v2.json --previous-root root.json

registry-operator verify tuf-snapshot \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --snapshot snapshot.json --targets targets.json --previous-snapshot snapshot-v1.json

registry-operator verify tuf-timestamp \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --timestamp timestamp.json --snapshot snapshot.json --previous-timestamp timestamp-v1.json

registry-operator verify tuf-targets \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --targets targets.json --previous-targets targets-v1.json

# Root with snapshot/timestamp roles: pass the full chain and optional
# previous snapshot/timestamp files for version +1 progression.
registry-operator verify tuf-targets \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --targets targets.json --snapshot snapshot.json --timestamp timestamp.json \
  --previous-snapshot snapshot-v1.json --previous-timestamp timestamp-v1.json

# Delegated targets: pass every active delegated role metadata file, with
# optional previous files for version +1 progression.
registry-operator verify tuf-targets \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --targets targets.json --snapshot snapshot.json --timestamp timestamp.json \
  --delegated-role skill-targets=skill-targets.json \
  --previous-delegated-role skill-targets=skill-targets-v1.json

# Mirrors metadata: pin the root and optionally check previous version progression.
registry-operator verify tuf-mirrors \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --mirrors mirrors.json --previous-mirrors mirrors-v1.json

# Re-authenticate a persisted local client state against the pinned root.
registry-operator verify tuf-client-state \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --state ./tuf-state.json

# Select ordered mirror candidates for a metadata or target path (offline; no fetch).
registry-operator verify tuf-mirrors \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --mirrors mirrors.json --select-kind metadata --select-path 2.targets.json

# Fetch one metadata/target resource from verified mirror candidates (bounded; no redirects).
registry-operator tuf fetch \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --mirrors mirrors.json --kind metadata --path 2.targets.json \
  --output 2.targets.json --sha256 <64-hex-sha256>

# Fetch and verify a bounded next-version root update chain (writes final root).
registry-operator tuf update-root \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --mirrors mirrors.json --output updated-root.json --max-updates 8

# Sync and verify the current metadata bundle into a local output directory,
# persisting verified bundle state for progression checks on the next run.
registry-operator tuf sync-metadata \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --mirrors mirrors.json --output-dir ./tuf-metadata \
  --state ./tuf-state.json

# Sync verified metadata and download one verified target to a local file,
# persisting verified bundle state for progression checks on the next run.
registry-operator tuf fetch-target \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --mirrors mirrors.json --target-path skill-publication.json \
  --output skill-publication.json --state ./tuf-state.json

# Refresh across root rotation: bounded root update, automatic next-version
# reissued mirrors fetch (or --updated-mirrors), metadata sync, and state.
registry-operator tuf refresh \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --mirrors mirrors.json --root-output root-v2.json \
  --mirrors-output mirrors-v2.json \
  --output-dir ./tuf-metadata --state ./tuf-state.json

registry-operator tuf update \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --mirrors mirrors.json --root-output root-v2.json \
  --mirrors-output mirrors-v2.json --output-dir ./tuf-update \
  --target-path alpha.json --target-path skill-beta.json \
  --state ./tuf-state.json --install-state ./install-state.json

# Fetch and atomically install multiple verified targets into a directory.
registry-operator tuf fetch-targets \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --mirrors mirrors.json \
  --target-path alpha.json --target-path skill-beta.json \
  --output-dir ./installed-targets --install-state ./install-state.json

# Verify installed files on disk against the recorded install inventory (read-only).
registry-operator tuf verify-installed-targets \
  --install-state ./install-state.json --output-dir ./installed-targets

# Plan and apply bounded pruning of explicitly selected installed targets.
registry-operator tuf prune-installed-targets \
  --install-state ./install-state.json --output-dir ./installed-targets \
  --target-path skill-beta.json --dry-run
registry-operator tuf prune-installed-targets \
  --install-state ./install-state.json --output-dir ./installed-targets \
  --target-path skill-beta.json

# Read-only reconciliation: verify recorded targets and report unrecorded entries.
registry-operator tuf scan-installed-targets \
  --install-state ./install-state.json --output-dir ./installed-targets

# Explicitly delete named unrecorded regular files without editing install state.
registry-operator tuf prune-unrecorded-targets \
  --install-state ./install-state.json --output-dir ./installed-targets \
  --target-path extra.json --dry-run
registry-operator tuf prune-unrecorded-targets \
  --install-state ./install-state.json --output-dir ./installed-targets \
  --target-path extra.json

# Explicitly delete named unrecorded entries (files, symlinks, empty dirs;
# including non-target-grammar names) without editing install state.
registry-operator tuf prune-unrecorded-entries \
  --install-state ./install-state.json --output-dir ./installed-targets \
  --entry "extra file.txt" --entry empty-dir --dry-run
registry-operator tuf prune-unrecorded-entries \
  --install-state ./install-state.json --output-dir ./installed-targets \
  --entry "extra file.txt" --entry empty-dir

# Extended explicit kinds require opt-in flags (plan first, then apply).
registry-operator tuf prune-unrecorded-entries \
  --install-state ./install-state.json --output-dir ./installed-targets \
  --entry scratch-tree --allow-non-empty-directory --dry-run
registry-operator tuf prune-unrecorded-entries \
  --install-state ./install-state.json --output-dir ./installed-targets \
  --entry scratch-tree --allow-non-empty-directory
registry-operator tuf prune-unrecorded-entries \
  --install-state ./install-state.json --output-dir ./installed-targets \
  --entry stale.pipe --allow-special-file --dry-run
```

- `verify tuf-root` requires `--sha256` (exact root document pin) or
  `--previous-root` (or both). With `--previous-root`, it verifies the old root
  self-threshold, the new root's own threshold, the old root role's threshold
  over the new root bytes (dual-threshold rotation), version `+1`,
  non-shortened expiry, and no `consistent_snapshot` downgrade.
- `verify tuf-snapshot` requires `--root`, `--root-sha256`, and `--snapshot`.
  It verifies root threshold/expiry, the root-configured snapshot role,
  snapshot threshold/root binding/expiry bounds, optional
  `--previous-snapshot` version `+1` progression, optional `--targets` exact
  `targets.json` meta binding, and optional repeated
  `--delegated-role <name>=<file>` snapshot meta bindings.
- `verify tuf-timestamp` requires `--root`, `--root-sha256`, and `--timestamp`.
  It verifies root threshold/expiry, the root-configured timestamp role,
  timestamp threshold/root binding/expiry bounds, optional
  `--previous-timestamp` version `+1` progression, and optional `--snapshot`
  exact snapshot meta binding and timestamp-within-snapshot expiry bound.
- `verify tuf-targets` requires `--root` and `--root-sha256` plus `--targets`.
  It verifies the root self-threshold and non-expiry, targets threshold under
  the root's targets role/keys, exact targets root version/digest binding,
  targets non-expiry and expiry within root expiry, and optional
  `--previous-targets` version `+1` progression. For roots that declare
  snapshot/timestamp roles, `--snapshot` and `--timestamp` are required and the
  full chain (plus optional `--previous-snapshot`/`--previous-timestamp`
  version progression) is verified; missing inputs fail closed. Each
  `--delegated-role <name>=<file>` supplies one active delegated role metadata
  file; all roles reachable from the top-level targets must be supplied.
  Repeated `--previous-delegated-role <name>=<file>` inputs optionally enforce
  version `+1` progression (or byte-identical replay) for active delegated
  roles and report `checks.delegated_version_progression_verified`.
- `verify tuf-mirrors` requires `--root`, `--root-sha256`, and `--mirrors`.
  It verifies root threshold/expiry, the root-configured mirrors role, mirrors
  threshold under the root role/keys, exact root version/digest binding,
  mirrors non-expiry and expiry within root expiry, and optional
  `--previous-mirrors` progression (version `+1` or byte-identical replay;
  conflicting same-version bytes fail `TUF_VERSION_CONFLICT`, skipped or
  rollback versions fail `TUF_VERSION_ROLLBACK`). Optional
  `--select-kind metadata|target --select-path <path>` (both required together)
  selects ordered mirror candidates for that path and reports
  `TUF_MIRROR_SELECTION_INVALID` or `TUF_MIRROR_NOT_FOUND` on invalid/no-match
  requests; selection does not fetch or download anything.
- `tuf fetch` requires `--root`, `--root-sha256`, `--mirrors`,
  `--kind metadata|target`, `--path`, and `--output`. It verifies/selects
  mirror candidates and downloads the resource under the bounded fetch rules
  above, writing `--output` only after a successful fetch and optional
  `--length`/`--sha256` verification. Optional flags: `--previous-mirrors`,
  `--max-bytes` (1..16777216), `--timeout-ms` (1..60000), `--repository-id`,
  and `--now`. On failure it logs the structured result and exits non-zero
  without modifying `--output`.
- `tuf update-root` requires `--root`, `--root-sha256`, `--mirrors`, and
  `--output`. It verifies the pinned current root and runs bounded verified
  root-update fetching: consistent-snapshot roots fetch sequential
  version-prefixed `<n>.root.json` files until every matching mirror returns
  HTTP 404 for the next version; legacy roots fetch unversioned `root.json`
  once (same digest = up to date; skipped versions fail) and fall back to
  probing `<version+1>.root.json` when every matching mirror returns HTTP 400
  or 404 (legacy→consistent transition and lagging legacy clients). Each
  applied update must verify dual thresholds, version `+1`, strictly later
  expiry, and no consistent-snapshot downgrade. Optional flags:
  `--previous-mirrors`, `--max-updates` (1..32, default 8), `--max-bytes`
  (1..16777216), `--timeout-ms` (1..60000), `--repository-id`, and `--now`.
  `--output` must not resolve to `--root`, `--mirrors`, or `--previous-mirrors`.
  Success writes the final verified root atomically to `--output` (current root
  bytes when already up to date) and logs a byte-stripped JSON summary
  (`reason: "updated"|"up_to_date"`, `root`, `updates`, `attempts`, `output`);
  failures log the summary (all-or-nothing base root context, empty `updates`,
  `valid: false`) and exit non-zero without modifying `--output`.
  `TUF_ROOT_UPDATE_TIMEOUT` fires only when the shared budget is exhausted
  before a fetch starts; an in-fetch timeout propagates
  `TUF_MIRROR_FETCH_FAILED` with a `TUF_MIRROR_FETCH_TIMEOUT` attempt. It does
  not itself re-sync metadata or update client state after root rotation; use
  `tuf refresh` (or reissue mirrors metadata for the new root and run the
  metadata/state helpers separately).
- `tuf refresh` requires `--root`, `--root-sha256`, `--mirrors`,
  `--root-output <file>`, `--mirrors-output <file>`, and `--output-dir <dir>`.
  It runs bounded client refresh (root update → per-root mirrors
  verification/reissued mirrors fetch → metadata sync → new state) under one
  shared `--timeout-ms` fetch-attempt budget with `--max-updates` (1..32,
  default 8) and per-document/target `--max-bytes`. Optional
  `--updated-mirrors <file>` supplies reissued mirrors metadata under the
  final root and skips only the final mirrors fetch; otherwise each applied
  root update auto-fetches the next-version mirrors document through the
  currently verified mirrors (versioned `<n>.mirrors.json` for consistent
  snapshots or `mirrors.json` for legacy), verifying each under its root
  before continuing. Multi-root chains are traversed when successive
  intermediate mirrors documents are reachable through the preceding verified
  mirrors; missing/invalid intermediate mirrors fail closed, and a legacy
  `mirrors.json` that only serves the latest version fails closed rather than
  skipping progression. Optional `--state <file>` reads/tracks previous state (root
  context must match `--root-sha256`, repository context must match
  `--repository-id` when supplied, conflicts with `--previous-*`) and writes
  the new state; alternatively use `--previous-*` progression inputs.
  `--root-output`, `--mirrors-output`, and `--state` are rejected if they
  resolve to any input file or each other before network; metadata output
  paths are checked for collisions (including canonical/symlink/
  case-insensitive aliases) with inputs and other outputs before writing. On
  success the final verified root, final verified mirrors metadata, metadata
  documents, and optional state are committed together in a journaled
  multi-file transaction (write-ahead journal, staged temps, rollback on
  failure, automatic recovery on the next invocation for the same output
  paths); failures log a byte-stripped summary and exit non-zero
  without committing files (write failures log `write_error`). The summary
  reports `root_output`, `mirrors_output`, `output_dir`, and `state_file` when
  requested.
- `tuf sync-metadata` requires `--root`, `--root-sha256`, `--mirrors`, and
  `--output-dir`. It runs verified metadata bundle sync and writes the verified
  documents into `--output-dir` (created as needed before staging) using their
  repository-layout filenames: all documents and optional `--state <file>` are
  staged to temporary files and then committed in a journaled multi-file
  transaction (rollback restores prior files on a write/rename failure;
  interrupted transactions recover automatically on the next invocation for the
  same output paths). It does not delete unrelated or older-generation files already in
  `--output-dir`. On metadata sync failure it logs the structured result and
  exits non-zero without writing metadata or state files. Optional flags:
  `--state <file>`,
  `--previous-mirrors`, `--previous-targets`, `--previous-snapshot`,
  `--previous-timestamp`, repeated `--previous-delegated-role <name>=<file>`,
  `--max-bytes` (1..16777216), `--timeout-ms` (1..60000), `--repository-id`,
  and `--now`.
- `tuf fetch-target` requires `--root`, `--root-sha256`, `--mirrors`,
  `--target-path`, and `--output`. It runs verified metadata sync and verified
  target fetch under one shared timeout budget, staging verified target bytes
  (and optional `--state <file>`) to temporary files and committing them
  together in a journaled multi-file transaction with rollback of prior files
  on write/rename failure and automatic recovery on the next invocation for the
  same output paths; on failure it logs the structured result (metadata
  documents stripped of bytes) and exits non-zero without committing new
  `--output` or state. Optional flags
  match `tuf sync-metadata` (including `--state <file>`) plus
  `--max-bytes`/`--timeout-ms` (defaults 1 MiB / 10,000 ms; max 16 MiB /
  60,000 ms) and `--repository-id`/`--now`.
- `tuf fetch-targets` requires `--root`, `--root-sha256`, `--mirrors`, one
  or more `--target-path <path>` (1..32 unique canonical paths of 1-16 safe
  relative segments, total at most 512 ASCII characters, no case-insensitive
  full-path or file/directory prefix collisions), and
  `--output-dir <dir>`. It creates missing parent directories below
  `--output-dir` only after rejecting symlink/non-directory parents, journals
  created directories for rollback, and verifies metadata once, resolves all requested paths
  before downloading any target, and fetches targets sequentially under one
  shared `--timeout-ms` fetch-attempt budget (mirror selection/verification
  crypto overhead outside fetch calls is not separately metered and is incurred
  per target) with `--max-bytes` per document/target, writing logical
  `<target-path>` files into `--output-dir` (and optional `--state` metadata
  cache and `--install-state` inventory) in a journaled multi-file transaction
  only when every target succeeds. Failures log a byte-stripped summary (`targets`
  entries/`failed_target_path`/`failed_path`; `write_error` on write/state
  failure) and exit non-zero without committing target files or state; output/
  state/install-state paths that collide (including case-insensitive/
  existing-path/symlink aliases) with any input file (`--root`, `--mirrors`,
  `--previous-*` including delegated-role files), target outputs, or each
  other are rejected before network. `--install-state <file>` reads an existing
  inventory before network (missing starts empty; invalid state or
  `repository_id` mismatch with `--repository-id` fails closed), merges the
  verified batch preserving unrequested entries, and reports
  `install_state_file`/`install_state_targets` in the summary.
- `tuf verify-installed-targets` requires `--install-state <file>` and
  `--output-dir <dir>`, with optional `--max-bytes` (1..16777216, default
  1048576). It is local and read-only (no network, API/MCP token, or writes):
  it loads/validates the install state before inspecting files, checks
  contained nested paths (rejecting symlink/non-directory parent components),
  and verifies each recorded `<output-dir>/<target-path>` file for regular-file type,
  `--max-bytes` cap, length, and SHA-256, reporting `verified`, `missing`,
  `length_mismatch`, `digest_mismatch`, `too_large`, or invalid/not-regular
  per-target verdicts with `checked`/`verified`/`failed`/`missing` counts and
  `output_dir`/`install_state_file`/`max_bytes` in the JSON summary. It logs the
  summary and exits non-zero when any entry fails; it does not scan unrecorded
  files, modify/delete/prune files, or re-authenticate metadata/signatures/root
  trust.
- `tuf prune-installed-targets` requires `--install-state <file>`,
  `--output-dir <dir>` (an existing directory), and one or more `--target-path
  <path>` (1..32 unique recorded canonical paths), with optional
  `--max-bytes` (1..16777216, default 1048576) and `--dry-run`. It is local
  (no network or API/MCP token), validates state/selection/output directory
  and rejects `--install-state` resolving to any recorded target file path,
  then verifies selected files sequentially with the same bounded regular-file/
  no-follow/non-blocking/fstat/read and length/SHA-256 checks; missing files
  remove only the state entry, and any existing file failure aborts the whole
  operation with no file/state changes. `--dry-run` logs the planned summary
  without writes/deletions; apply stages the new state, renames verified files
  to temporary backups in `--output-dir` and re-verifies backup bytes, commits
  the state via backup replace, then best-effort removes backups and empty
  parent directories created for nested targets (never removing `--output-dir`
  or non-empty directories), rolling back
  prior moves/state best-effort on pre-commit failure (`valid: false` with
  `reason: TUF_INSTALL_PRUNE_COMMIT_FAILED`, `message`/`write_error`, and
  `rollback_complete`; incomplete rollback adds `rollback_errors` and omits
  `remaining_target_paths`; `cleanup_errors` reports post-commit backup cleanup
  failure). The summary includes `valid`, `reason`
  (`planned`/`pruned`/`TUF_INSTALL_PRUNE_COMMIT_FAILED`/verification failure
  code), `dry_run`,
  `state_updated`, `repository_id`, `install_state_file`, `output_dir`,
  `max_bytes`, `target_paths`, `verified_target_paths`,
  `missing_target_paths`, `removed_target_paths`, `deleted_target_paths`,
  `remaining_target_paths`, `checked`/`verified`/`failed`/`missing` counts
  (`failed` excludes missing), and per-target `targets` verdicts. It writes a
  durable prune transaction journal for crash rollback/roll-forward recovery on
  the next invocation; after success it removes empty parent directories of
  pruned nested targets (never `--output-dir` or non-empty directories). It
  does not scan/delete unrecorded files or re-authenticate
  metadata/signatures/root trust.
- `tuf scan-installed-targets` requires `--install-state <file>` and an
  existing directory `--output-dir <dir>`, with optional `--max-bytes`
  (1..16777216, default 1048576) and `--max-entries` (1..4096, default 1024).
  It is local and read-only (no network, API/MCP token, writes, or
  deletions): validates state/output-dir, walks relative directory entries
  under the entry cap, descending only into recorded container directories
  (depth limit 16), classifies unrecorded entries as
  `file`/`directory`/`symlink`/`other` without following symlinks, verifies
  recorded targets with the same bounded contained-path inspection, logs the
  summary, and exits non-zero when any recorded target fails/missing or
  unrecorded entries exist (`reason: reconciled` only when clean). Unrecorded
  entries are never opened/read/deleted; entry matching is exact-first with a
  single ASCII-only case-insensitive fallback only when the exact-cased
  recorded relative path is absent; `target_paths` lists all recorded state
  target paths sorted; nested recorded targets are reconciled via the bounded
  recursive walk into recorded container directories (depth limit 16), while
  unrecorded directories are reported once at their relative path without
  descending. It does not re-authenticate metadata/signatures/root trust.
- `tuf prune-unrecorded-targets` requires `--install-state <file>`, existing
  directory `--output-dir <dir>`, and one or more `--target-path <path>` (1..32
  unique canonical target paths matching exact entries from the bounded
  recursive scan, including nested unrecorded targets inside recorded container
  directories), with optional `--max-entries` (1..4096, default 1024) and
  `--dry-run`. It is local-only (no network/API/MCP token or state change):
  validates state/selection, rejects `--install-state` resolving to a selected
  target file path, scans under the entry cap using the same bounded
  recursive/matching/classification rule as `tuf scan-installed-targets`, and
  requires each selected path to be an exact unrecorded regular file with
  real-directory parent components (symlink/non-directory parents rejected and
  revalidated before moves); recorded, missing, non-regular, or unreadable
  selections abort the whole operation with a summary and no changes.
  Unrecorded content is never read/hashed. `--dry-run` logs the planned summary
  without writes; apply renames validated files to temporary backups, verifies
  backup regular-file identity, then deletes backups, rolling back best-effort
  on pre-deletion failure (`TUF_UNRECORDED_PRUNE_COMMIT_FAILED`,
  `rollback_complete`, `rollback_errors`) and reporting post-move cleanup
  failures in `cleanup_errors`. Summary fields: `valid`, `reason`
  (`planned`/`pruned`/`TUF_UNRECORDED_PRUNE_COMMIT_FAILED`/validation failure
  code), `message?`, `dry_run`, `repository_id`, `install_state_file`,
  `output_dir`, `max_entries`, `target_paths`, `present_target_paths`,
  `deleted_target_paths`, `checked`/`verified`/`failed`/`missing`, and
  per-target `targets` verdicts (`unrecorded`/`missing`/`recorded`/
  `not_regular`/`unreadable`). It never modifies install state, recorded
  targets, directories, symlinks, or other unrecorded entries, and provides no
  automatic pruning, metadata re-auth, or crash-atomic transaction.
- `tuf prune-unrecorded-entries` requires `--install-state <file>`, existing
  directory `--output-dir <dir>`, and one or more `--entry <name>` (1..32
  unique exact top-level directory entry names; 1..255 UTF-8 bytes, not
  `.`/`..`, no `/`, `\`, or ASCII control characters, not starting with
  `--`, not ending with `.` or space, no `:`, and no Windows reserved device
  stems such as `CON`/`NUL`/`COM1`/`LPT1` including dot-suffixed forms), with
  optional `--max-entries` (1..4096, default 1024),
  `--allow-non-empty-directory`, `--allow-special-file`, and `--dry-run`.
  It is local-only (no network/API/MCP token; state is never modified):
  validates state/selection, rejects `--install-state` resolving to a selected
  entry path, scans top-level entries under the entry cap using the same
  matching/classification rule as `tuf scan-installed-targets`, and requires
  each selected name to match an exact unrecorded directory entry. By default
  it deletes only selected regular files (`file`), symbolic links (`symlink`,
  without following or deleting the link target), and empty directories
  (`directory`, checked non-recursively via `opendir`). With
  `--allow-non-empty-directory`, selected non-empty unrecorded directories are
  also permitted and apply recursively removes the renamed directory tree using
  standard recursive-delete filesystem semantics (nested symlinks are unlinked
  rather than followed; nested mount points may be traversed). With
  `--allow-special-file`, selected special entries such as FIFOs/sockets/
  devices (`other`) are permitted and removed via identity-verified unlink.
  Without the corresponding flag, recorded (`TUF_UNRECORDED_ENTRY_RECORDED`),
  missing (`TUF_UNRECORDED_ENTRY_MISSING`), non-empty directory
  (`TUF_UNRECORDED_ENTRY_DIRECTORY_NOT_EMPTY`), special-file
  (`TUF_UNRECORDED_ENTRY_UNSUPPORTED_KIND`), or unreadable
  (`TUF_UNRECORDED_ENTRY_UNREADABLE`) selections abort the whole operation with
  a summary and no changes. File/symlink content is never read/hashed;
  directory checks/removal inspect only directory entries and do not follow
  nested symlinks. `--dry-run` logs planned output only; apply renames
  validated entries to hidden `.tuf-prune-entry-<uuid>.bak` backups in
  `--output-dir`, verifies backup identity (device/inode plus size/mtime for
  files, link identity/target for symlinks, directory identity and—unless
  allowed—emptiness for directories, type/device/inode for special entries),
  then unlinks files/symlinks/special entries or removes directories
  (non-recursive unless `--allow-non-empty-directory`), rolling back
  best-effort on pre-deletion failure
  (`TUF_UNRECORDED_ENTRY_PRUNE_COMMIT_FAILED`, `rollback_complete`,
  `rollback_errors` with backup paths) and reporting post-move cleanup failures
  in `cleanup_errors` (messages include the selected entry name and backup
  path, `ENOENT` is treated as already removed, and leftovers may be hidden
  `.tuf-prune-entry-<uuid>.bak` entries or partially/fully deleted directory
  trees). Summary fields:
  `valid`, `reason`
  (`planned`/`pruned`/`TUF_UNRECORDED_ENTRY_PRUNE_COMMIT_FAILED`/validation
  failure code), `message?`, `dry_run`, `repository_id`, `install_state_file`,
  `output_dir`, `max_entries`, `allow_non_empty_directory`,
  `allow_special_file`, `entry_names`, `present_entry_names`,
  `deleted_entry_names`, `checked`/`verified`/`failed`/`missing` (`failed`
  includes missing), and per-entry `entries` verdicts (`entry_name`, `valid`, `status`
  `unrecorded`/`missing`/`recorded`/`directory_not_empty`/`unsupported_kind`/
  `unreadable`, `reason`, `message?`, `kind?`, `length?`). It never modifies
  install state, recorded targets, unselected entries, or link targets, and
  does not perform automatic/unattended or wildcard deletion; recursive
  directory removal and special-file removal require their explicit opt-in
  flags. It provides no metadata re-auth or crash-atomic transaction.
- `--state <file>` on `tuf sync-metadata`/`tuf fetch-target`/`tuf fetch-targets`/`tuf refresh`/`tuf update` loads a persisted
  client state document before any network request. A missing file starts with
  no previous inputs; an existing file must pass strict state validation and
  its `root_sha256` must match `--root-sha256`, otherwise the command fails
  without fetching or modifying the state file. State supplies previous
  timestamp/snapshot/targets/delegated progression inputs and cannot be
  combined with any `--previous-*` flag. State JSON (`state_version: 1`) stores
  the verified bundle metadata and root/repository context but not mirrors
  metadata, target install inventory (stored separately via `--install-state`),
  or root-rotation state; CLI `tuf refresh`/`tuf update` persist final
  verified mirrors metadata separately via `--mirrors-output`. On success,
  verified output files and state are staged and committed together in a
  journaled multi-file transaction (rollback restores prior files on
  write/rename failure; interrupted transactions recover automatically on the
  next invocation for the same output paths), and the JSON summary reports
  `state_file`; state write
  failures exit non-zero with structured `write_error` logging without
  committing new outputs. State parsing is structural/consistency validation
  only and does not re-authenticate metadata signatures or root trust.
- Optional `--repository-id` pins the expected repository ID and `--now`
  accepts a deterministic UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`). The commands
  re-use the bounded `signet-root-targets-v1` parser (strict JSON/UTF-8,
  canonical key IDs, allowed algorithms/roles/target paths/delegation grammar)
  and print a JSON verdict with `valid`/`reason`/`checks`; failures exit
  non-zero.

### Required profile fields

Root document fields include the optional boolean `consistent_snapshot`
(omitted/false = unversioned layout; true = consistent repository layout).
Root and targets documents additionally carry:

```json
{
  "signet": {
    "profile": "signet-root-targets-v1",
    "repository_id": "signet"
  }
}
```

Targets, delegated targets, snapshot, and timestamp documents also pin their
signing root:

```json
{
  "signet": {
    "profile": "signet-root-targets-v1",
    "repository_id": "signet",
    "root_version": 1,
    "root_sha256": "<root.json sha256>"
  }
}
```

Delegated targets metadata additionally carries `"role_name": "<delegated-role>"`
inside `signet`; top-level targets metadata must not declare `role_name`.

Delegations use the bounded TUF shape:

```json
{
  "delegations": {
    "keys": {
      "<keyid>": { "keytype": "ed25519", "scheme": "ed25519", "keyval": { "public": "<32-byte hex>" } }
    },
    "roles": [
      {
        "name": "skill-targets",
        "keyids": ["<keyid>"],
        "threshold": 1,
        "terminating": false,
        "paths": ["skill-*.json"]
      }
    ]
  }
}
```

Exactly one of `paths` or `path_hash_prefixes` is required per role:
`paths` contains 1-64 bounded segment-aware patterns (1-16 `/`-separated
segments, total at most 512 characters; each segment uses letters, digits,
dots, underscores, dashes, `*` any run within one segment, and `?` one
character within one segment; a whole `**` segment matches zero or more whole
segments and is rejected inline like `a**b`), and `path_hash_prefixes` contains
1-64 distinct lowercase hex prefixes (1-64 characters) matched against SHA-256
of the exact canonical target path (including `/` separators). `terminating` is
required and boolean. Delegated role names are unique per document and must
not collide with top-level role names; a role name may be declared only once
across the active delegation graph.

When a root declares `roles.mirrors`, mirrors metadata uses `_type: "mirrors"`
with a non-empty `mirrors` array. Each entry carries `urlbase`, `metapath`,
`targetspath`, `metacontent`, `targetscontent`, and optional `custom`:

```json
{
  "_type": "mirrors",
  "spec_version": "1.0.37",
  "version": 1,
  "expires": "2098-02-01T00:00:00Z",
  "mirrors": [
    {
      "urlbase": "https://mirror.example.test/signet",
      "metapath": "metadata/",
      "targetspath": "targets/",
      "metacontent": ["*.json"],
      "targetscontent": ["*"]
    }
  ],
  "signet": {
    "profile": "signet-root-targets-v1",
    "repository_id": "signet",
    "root_version": 1,
    "root_sha256": "<root.json sha256>"
  }
}
```

`urlbase` must be an absolute `http` or `https` URL without credentials,
query, fragment, or whitespace; `metapath`/`targetspath` are safe relative path
prefixes; `metacontent`/`targetscontent` contain up to 64 unique relative path
patterns (`*`/`?` globs), and the two lists together must contain at least one
pattern (one list may be empty). Root `roles.mirrors` keys must be distinct from every other top-level
role's key material. Root rotation binds mirrors metadata to the new root, so
mirrors metadata must be reissued before `mirrors_valid` becomes true again.

When a root declares paired `roles.snapshot` and `roles.timestamp` (they must
appear together or not at all), snapshot metadata uses
`_type: "snapshot"` with `meta["targets.json"]` carrying the exact top-level
targets `version`, `length`, and `hashes.sha256`, and `meta["<delegated-role>.json"]`
entries binding every active delegated metadata file exactly. Timestamp
metadata uses `_type: "timestamp"` with `meta["snapshot.json"]` carrying the
exact snapshot `version`, `length`, and `hashes.sha256`. Snapshot meta keys are
limited to `targets.json` and valid delegated `<role>.json` names (at most 65
entries); timestamp meta remains restricted to `snapshot.json`. Root rotation
binds the chain and mirrors metadata to the new root version/digest, so
targets, delegated targets, snapshot, timestamp, and mirrors must be reissued
before target reads/verification or `mirrors_valid` become valid again.

Each target carries its Signet binding in `custom.signet`:

```json
{
  "profile": "signet-root-targets-v1",
  "repository_id": "signet",
  "publication_urn": "urn:sg:skill-version:skill:example@v1",
  "entity_type": "SKILL_VERSION",
  "publication_version": 1,
  "publication_envelope_sha256": "<frozen-envelope sha256>",
  "artifact_sha256": ["<implementation-artifact sha256>"]
}
```

The bounded `tuf-path-v2` target path grammar accepts 1..16 `/`-separated
relative segments, total length at most 512 ASCII characters; each segment is
1..200 characters matching `[A-Za-z0-9][A-Za-z0-9._-]{0,199}` with no `..`
substring, no trailing `.`, and no Windows reserved device stem (`CON`, `COM1`,
`LPT1`, and similar). Empty segments, leading/trailing `/`, backslashes,
control/whitespace characters, absolute paths, and percent-encoded tricks are
rejected; single-segment legacy paths remain valid unchanged. Shared canonical
path/glob vectors live in `security/tuf-path-vectors/vectors.json` and are
checked by the registry core, TypeScript SDK, operator CLI, and Python SDK
verifier suites. Consistent-snapshot target layout filenames use the real TUF
hash-prefixed basename form (`<parent-dirs>/<sha256>.<basename>`).

## Online timestamp renewal, external signer seam, and schedulers

Detailed decision record and protocol: `docs/tuf-signer-custody.md`. Operator
custody/rotation runbook: `docs/runbooks/tuf-timestamp-rotation.md`.

- **Custody boundary**: the registry never stores or receives private TUF key
  material. `TUF_SIGNER_URL` points at an external signer service (KMS/HSM/
  secret-manager backed in production) implementing `signet-tuf-signer-v1`.
  `TUF_SIGNER_TOKEN` (optional bearer secret), `TUF_SIGNER_ALLOWED_ORIGINS`
  (exact-origin allowlist), `TUF_SIGNER_TIMEOUT_MS` (100..30000, default 5000),
  and `TUF_SIGNER_MAX_ATTEMPTS` (1..5, default 2) bound transport behavior.
  Signer output is untrusted input: returned signatures are verified against the
  current trusted root role definitions/threshold/PQC policy through the normal
  timestamp acceptance path before acceptance. Failures are explicit
  (`TUF_SIGNER_NOT_CONFIGURED` 503; `TUF_SIGNER_UNAVAILABLE`/`_TIMEOUT`/
  `_RESPONSE_INVALID` 502; existing threshold/PQC/expiry/conflict errors 409)
  and leave current metadata unchanged.
- **Renewal route**: `POST /v1/tuf/repositories/{repositoryId}/timestamp/renew`
  (`tuf:write`, audited) accepts optional `{ min_remaining_seconds?:
  0..31536000, lifetime_seconds?: 1..31536000 }`. Requires TUF enabled, configured
  signer, unexpired root and snapshot (with valid targets/delegated chain), and
  paired snapshot/timestamp roles. Current timestamp claims are validated for
  role/root/snapshot binding and threshold even when expired; expired current
  timestamps may be renewed, while invalid chains fail closed without repair.
  Fresh timestamps meeting `min_remaining_seconds` skip with `200`,
  `skipped: true`, `reason: "timestamp_fresh"`, and no signer call/write.
  Otherwise version advances by exactly one (or `1` when absent), expiry is
  `floor(now)+lifetime_seconds` clamped to snapshot/root expiry and never
  shortened below current expiry, bounded by `TUF_TIMESTAMP_DEFAULT_LIFETIME_SECONDS`
  (default 86400) and `TUF_TIMESTAMP_MAX_LIFETIME_SECONDS` (default 604800,
  default must not exceed max). Created returns `201` with accepted details and
  renewal summary (versions, expiry, clamping flags, remaining seconds, signer
  audit key refs/algorithms/signed_at); exact identical deterministic replay is
  `200` (`created: false`, `reason: "replayed"`); conflicting bytes fail 409.
  `TUF_TIMESTAMP_RENEWAL_INVALID` (400) and `TUF_TIMESTAMP_RENEWAL_BLOCKED`
  (409) cover bounds/no-window failures.
- **Read-only expiry posture**: `GET /v1/tuf/repositories/{repositoryId}/status`
  adds optional `expiry_posture.timestamp`/`expiry_posture.snapshot`
  (`expires`, whole `remaining_seconds` — negative when expired — and `state`
  `ok`/`expiring`/`expired` using
  `TUF_TIMESTAMP_EXPIRING_WITHIN_SECONDS`, default 86400). The `/tuf` webapp,
  CLI `tuf status`, MCP `registry.get_tuf_status`, and SDK status types expose
  it read-only; nothing auto-repairs chains or rotates keys.
- **Schedulers (disabled default)**: Helm
  `tufTimestamp.enabled=false`/`schedule`/`repositories`/
  `minRemainingSeconds`/`maxRepositories` (1..200 default 50)/
  `apiKeySecretRef` (key `tuf-timestamp-api-key`), requiring
  `tuf.enabled=true` + `tuf.signer.url` + non-empty repositories + secret ref;
  the CronJob loops repositories calling the renewal route, skips fresh
  timestamps, and exits non-zero on failure. Cloudflare scheduled handler
  `TUF_TIMESTAMP_ENABLED` (false default, strict boolean),
  `TUF_TIMESTAMP_REPOSITORIES`, `TUF_TIMESTAMP_MIN_REMAINING_SECONDS` (default
  3600), `TUF_TIMESTAMP_MAX_REPOSITORIES` (default 50) runs the same core
  operation in-process, attempts all configured repositories, and rejects the
  invocation on any failure. Neither scheduler bootstraps/rotates root or
  renews snapshot metadata.
- **Local dev-only signer helper**:
  `registry-operator tuf signer serve --key-file <pem> --keyid <hex>
  --repository-id <id> [--repository-id ...] [--host 127.0.0.1|::1|localhost]
  [--port 8787] [--key-ref <label>]` serves `POST /sign` on loopback only,
  requires JSON content type, validates strict signer requests/digests/role/
  repository allowlist, signs canonical signed bytes with the local key, and
  emits no key material. Never use for production custody.
- **Client parity**: SDKs add `renewTufTimestamp`/`renew_tuf_timestamp`; CLI
  adds `tuf timestamp renew --repository-id <id> --api-token <token>
  [--min-remaining-seconds <n>] [--lifetime-seconds <n>]`. MCP/webapp remain
  read-only (no renewal write tools/forms; webapp only renders status expiry
  posture).

## Standard external TUF updater compatibility (started)

Standard TUF 1.0 updaters can consume the standard Signet profile when the
repository uses the four standard top-level roles (`root`, `targets`, `snapshot`,
`timestamp`), uses only externally compatible role keys
(`ed25519/ed25519`, `ecdsa/ecdsa-sha2-nistp384`,
`rsa/rsassa-pss-sha256`, or TAP21 `ml-dsa/ml-dsa-{44,65,87}/1`), signs metadata
with securesystemslib canonical JSON for PEM-key metadata (Signet accepts both
JCS and standard canonical signed bytes/key IDs), and does **not** declare the
Signet-only `roles.mirrors` role.
ECDSA P-256 remains accepted only for legacy Signet-profile compatibility and
is intentionally excluded from external-updater compatibility. The first
implemented compatibility slice is:

- **Literal multi-segment target layout URLs.** External updaters request
  consistent-snapshot target filenames as literal slash-separated path segments
  (`/repository/targets/nested/dir/<sha256>.file.json`). The repository layout
  target route now accepts both that standard request form and the existing
  single percent-encoded segment (`...%2F...`) form; both are decoded once and
  validated against the canonical repository layout, with the same
  `Content-Digest`, `x-signet-tuf-filename`, and fail-closed behavior.
- **Compatibility posture in repository status.**
  `GET /v1/tuf/repositories/{repositoryId}/status` includes an
  `external_updater` object (also surfaced through MCP `registry.get_tuf_status`,
  SDK status types, CLI `tuf status`, and the webapp `/tuf` status panel):
  - `compatible: boolean` — true only when the standard TUF 1.0 updater
    prerequisites below are satisfied and Signet validity flags all pass.
  - `blockers: string[]` — deterministic subset of `root_invalid`,
    `targets_invalid`, `snapshot_invalid`, `timestamp_invalid`,
    `missing_snapshot_timestamp_roles`, `mirrors_role_present`,
    `unsupported_key_algorithm`, and `canonicalization_incompatible`.
  - `mirrors_role_present` reports only the legacy extra top-level
    `roles.mirrors` role that standard clients reject; roots using
    `signet.mirrors_role` (with the standard four-role set) do not receive
    that blocker and can remain externally consumable while retaining Signet
    mirrors authorization. Standard external updaters ignore Signet mirrors
    metadata itself (they use their configured snapshot/targets URLs).
  - `metadata_base_path` / `target_base_path` — repository-relative base paths
    to give an external updater (`.../repository/metadata/` and
    `.../repository/targets/` by default).
  - `target_filename_style` — `hash_prefixed_basename` when
    `consistent_snapshot` is enabled, otherwise `logical_path`.
  The posture is advisory/read-only and never changes TUF validity or gates.
  External standard TUF clients supported for compatibility checks use
  `ed25519/ed25519`, `ecdsa/ecdsa-sha2-nistp384`,
  `rsa/rsassa-pss-sha256`, and TAP21 `ml-dsa/ml-dsa-{44,65,87}/1` keys
  (TAP21 signatures verify the SHA-512 prehash payload). Signet verifies signatures against both
  Signet's RFC 8785 JCS bytes and securesystemslib canonical JSON bytes, and
  accepts key IDs derived from either canonical key object (Ed25519 encodings
  coincide; PEM encodings differ; standard IDs hash only
  `{keytype, scheme, keyval}`, matching securesystemslib
  `compute_default_keyid`; repositories whose declared key IDs do not match the
  standard securesystemslib derivation are reported as
  `canonicalization_incompatible`). Standard canonical JSON sorts keys by Unicode code
  point, escapes only backslash/quote (leaving PEM newlines raw), and supports
  only safe integer numeric lexemes; non-integer/exponent numeric tokens and
  integers outside the JavaScript safe-integer range are treated as JCS-only
  and reported as `canonicalization_incompatible` because standard external
  updaters parse them differently or reject them. Metadata verified only under
  JCS for a supported key set is likewise reported as
  `canonicalization_incompatible` because standard external updaters
  canonicalize signed bytes differently. ECDSA
  P-256 is intentionally excluded from external-updater compatibility even
  though legacy Signet-profile parsing still accepts it; Signet-profile Ed448
  and Signet-native ML-DSA keytypes/schemes (`ml-dsa-44`/`ml-dsa-65`/`ml-dsa-87`)
  are reported as `unsupported_key_algorithm`; Ed448 external-format alignment
  remains follow-up work. Because Signet requires
  PQC-only role thresholds by default (`TUF_REQUIRE_PQC=true`), a classical
  externally consumable repository requires the explicit
  `TUF_REQUIRE_PQC=false` opt-out; otherwise status validity reports
  `root_invalid` for classical metadata. Standard clients also require paired
  snapshot/timestamp roles, so legacy root/targets repositories report
  `missing_snapshot_timestamp_roles`. A root carrying legacy top-level
  `roles.mirrors` is rejected by `python-tuf` with “Role names must be the
  top-level metadata roles”, so it reports `mirrors_role_present`; use the
  signed `signet.mirrors_role` extension instead to keep the standard four-role
  root shape (both declared together are rejected). Signet extension fields
  (`signet`, `custom.signet`) are ignored by standard clients while remaining
  bound by the signed bytes; standard external updaters do not consume Signet
  mirrors metadata itself.
- **Checked-in standard-profile fixtures and real `python-tuf` / `go-tuf`
  conformance.**
  `security/tuf-interop-vectors/external-updater-fixtures.json` is generated by
  `generate_external_updater_fixtures.py` with the standard four-role root and
  `consistent_snapshot` v1/v2 releases (old+new root threshold rotation,
  top-level/delegated/nested targets, hash-prefixed basename filenames).
  `security/tuf-interop-vectors/verify_external_updater.py` runs the real
  `tuf.ngclient.Updater` from `python-tuf 7.0.1`: a v1 client refresh/downloads
  all targets, a fresh v1-root-pinned client rotates to root v2 and downloads
  v2 targets through literal multi-segment URLs, and a control asserts the
  legacy Signet root with `roles.mirrors` is rejected by `python-tuf`. The
  PEM-key fixture `external-updater-pem-fixtures.json` is generated by
  `generate_external_pem_fixtures.py` with ECDSA P-384 and RSA-PSS SHA-256
  keys only (P-256 intentionally excluded) and metadata signed using
  securesystemslib canonical JSON; `verify_external_pem_updater.py` exercises
  the same v1/v1-pinned-v2 `python-tuf` `Updater` flow against it. The TAP21
  ML-DSA fixture `external-updater-tap21-fixtures.json` is generated by
  `generate_external_tap21_fixtures.py` with `keytype: "ml-dsa"`,
  `ml-dsa-44/1` / `ml-dsa-65/1` / `ml-dsa-87/1` schemes, SPKI PEM keys, and
  TAP21 prehashed signatures; `verify_external_tap21_updater.py` exercises the
  same `python-tuf` `Updater` flow against it. CI job
  `tuf-external-updater-interop` runs all three scripts with hash-pinned
  tooling; the core parser/threshold tests also parse and verify all three
  fixtures.
  `security/tuf-interop-vectors/go-tuf-conformance` runs the same v1 and
  v1-pinned-v2 rotation/download flow on the Ed25519 standard-profile fixture
  with the real `github.com/theupdateframework/go-tuf/v2` `v2.6.0` updater (Go
  `1.27.5`, `go.sum`-pinned, CI job `tuf-go-tuf-interop`, `go vet` and
  `govulncheck`). See `security/tuf-interop-vectors/README.md`.
- **Current external-updater boundaries (follow-up):** full parity with every
  `python-tuf`/`go-tuf` feature beyond the standard-profile fixture conformance
  and arbitrary profiles is not claimed; external consumption of Signet mirrors
  metadata (standard clients ignore it and use their configured snapshot/targets
  base URLs), Ed448 and Signet-native ML-DSA external-compatible key encodings,
  ECDSA P-256 (intentionally excluded as legacy Signet-profile only),
  delegated role names
  outside the bounded single-segment grammar, arbitrary target path grammar,
  and a complete staged/authenticated update protocol remain future work. Root
  extra top-level roles remain outside the standard four-role profile and are
  reported as `mirrors_role_present` (`python-tuf` rejects them);
  `signet.mirrors_role` is the standard-compatible extension representation for
  Signet mirrors.

## Staged updater, immutable generations, and interoperability fixtures

The bounded local staged updater is additive to the one-shot commands and is
documented in full in `docs/tuf-staged-updater-design.md`. It stores immutable
generations under `<output-dir>/.tuf-generations/`:

- `active.json` — canonical pointer `{format: "signet-tuf-active-generation-v1",
  generation_id, manifest_sha256}` to the active immutable generation directory
  `<output-dir>/.tuf-generations/<generation_id>/`.
- each generation directory contains canonical `generation.json` (content-
  addressed SHA-256 is the generation ID), final `root.json`, final
  `mirrors.json`, verified `metadata/<layout-name>` documents, verified
  `targets/<target-path>` files for every install-state target (preserved targets
  are copied from the active generation so each generation is self-contained),
  canonical deterministic `client-state.json`, and canonical deterministic
  `install-state.json`. Generation manifest fields bind repository ID, root
  digest/version, `consistent_snapshot`, `require_pqc`, `previous_generation_id`,
  `previous_root_sha256`, `root_updated`, metadata versions (root/targets/
  snapshot/timestamp/sorted delegated roles), metadata role entries, target
  entries, client/install-state digests, and a sorted bounded file list
  (path/digest/length/kind).
- `pending/` — at most one complete verified staged generation awaiting apply;
  `.stage-incomplete/` — private temporary staging directory removed on failure
  or next recovery; `apply-transaction.json` — durable apply journal
  (`prepared`/`committed`) used to roll back or roll forward interrupted applies;
  `updater.lock` — exclusive local lock (`version`, `pid`, `hostname`,
  `started_at`, `token`) with same-host dead-PID and cross-host stale-time
  detection.

Phases and CLI commands:

- `registry-operator tuf staged check --root <file> --root-sha256 <hex>
  --mirrors <file> --output-dir <dir> --target-path <path> [...] [--updated-mirrors
  <file>] [--max-updates <n>] [--max-bytes <n>] [--timeout-ms <n>]
  [--repository-id <id>] [--now ...] [--allow-classical]` — read-only plan
  (`checkTufStagedUpdate`/`check_tuf_staged_update`): later runs load and
  re-authenticate the active generation's client state against the pinned root,
  refresh/verify metadata without downloads or writes, apply high-water rules,
  and report `install`/`update`/`unchanged` target actions and preserved
  install-state targets. Raw `--state`/`--previous-*` flags are rejected.
- `registry-operator tuf staged stage ...` — holds the lock, recovers any
  interrupted apply/stage state, verifies the active generation, runs bounded
  refresh + verified target fetch + install-state merge, builds and re-verifies
  the generation bundle (`createTufStagedUpdate`/`create_tuf_staged_update`),
  and atomically promotes the complete staging directory to `pending/`. Live
  generations and `active.json` are unchanged. A pending update blocks further
  staging with `TUF_STAGED_UPDATE_PENDING` until applied or discarded.
- `registry-operator tuf staged apply --output-dir <dir> [--remote-state
  --api-token <token> --repository-id <id>] [--now ...] [--allow-classical]` —
  holds the lock, recovers apply/staging artifacts, verifies the pending
  generation offline under the caller's PQC policy, enforces active-generation
  concurrency/high-water checks, writes `apply-transaction.json` (`prepared`),
  renames `pending/` to `<generation_id>/`, atomically replaces `active.json`,
  marks the journal `committed`, and removes it. Exact replay of the active
  generation returns `already_applied` and removes the duplicate pending dir.
  `--remote-state` reads the remote custody revision before local apply and
  publishes the staged client state after local commit; failures set
  `local_commit_complete: true` and report `remote_state_write_error` (not a
  two-phase commit).
- `registry-operator tuf staged status --output-dir <dir> [--now ...]
  [--allow-classical]` — read-only (`inspectTufGenerationStatus`): reports active
  and pending summaries, `pending_matches_active`, `apply_transaction`,
  `recovery_needed`, `incomplete_staging`, and lock presence/invalidity; never
  locks or mutates, and corrupt/invalid active/pending generations report
  `valid: false` with a reason.
- `registry-operator tuf staged discard --output-dir <dir>` — holds the lock,
  recovers journals/staging temp, and removes only `pending/`.
- `registry-operator tuf staged prune --output-dir <dir> [--keep <n>]
  [--dry-run]` — holds the lock (except read-only dry-run) and recovers
  journals/staging temp, then keeps the active generation plus up to `--keep`
  (default 1, 0..64) archived generations along the manifest
  `previous_generation_id` lineage and removes other 64-hex generation
  directories via the bounded safe tree remover (`pruneTufGenerations`).
  `pending/`, `active.json`, lock/journal/temp entries, and unknown entries are
  never touched; dry-run writes nothing and reports `reason: "planned"` with
  kept/pruned lists, failing closed on locks or recovery-needed state. Prune
  fails closed on orphaned generation directories without an active pointer,
  corrupt/cyclic lineage manifests, digest mismatches, or symlink/non-directory
  64-hex entries, and real removal is not one crash-atomic multi-directory
  transaction.

Both SDKs expose the staged helpers (`checkTufStagedUpdate`/
`createTufStagedUpdate`/`verifyTufStagedUpdate`/`parseTufGenerationManifest`/
`validateTufStagedUpdateHighWater` and `check_tuf_staged_update`/
`create_tuf_staged_update`/`verify_tuf_staged_update`/
`parse_tuf_generation_manifest`/`validate_tuf_staged_update_high_water`). Input
validation and verification fail closed with `TUF_STAGED_UPDATE_INVALID`,
`TUF_STAGED_UPDATE_ID_MISMATCH`, `TUF_STAGED_UPDATE_PQC_MISMATCH`,
`TUF_GENERATION_CORRUPT`, `TUF_GENERATION_CONFLICT`,
`TUF_APPLY_TRANSACTION_INVALID`, `TUF_STAGED_UPDATE_PENDING`,
`TUF_STAGED_UPDATE_NONE`, `TUF_STAGED_UPDATE_STALE`, `TUF_STAGED_UPDATE_APPLY_FAILED`,
`TUF_STAGED_UPDATE_RECOVERY_REQUIRED`, `TUF_UPDATER_LOCKED`, or propagated TUF
verification reasons. Bounds: manifest
1 MiB, 512 files, 16 MiB per file, 256 MiB total, 256 install-state targets, 129
metadata entries, directory walk depth 20 / 2048 entries. Pure SDK
verification rejects non-canonical/schema-invalid manifests, missing/mismatched
file entries, path-unsafe manifest paths, digest/length mismatches,
metadata-file/state text mismatches, and target/install-state mismatches; the
CLI generation directory reader additionally rejects symlinks/non-regular
files, unexpected directories/files, and missing files.

High-water checks (`validateTufStagedUpdateHighWater`) reject repository changes,
root version regression or same-version root byte changes, consistent-snapshot
downgrade, metadata version skips/regressions, conflicting same-version replay,
delegated role removal without a targets advance, and snapshot/timestamp
roles appearing without root rotation; exact byte-identical same-version replay
is allowed. Staged target verification binds every install-state target to
verified metadata resolution (digest/length/role/non-future version) when
resolvable; apply also requires unresolved preserved targets to match the active
generation exactly. Apply additionally requires the pending manifest's
`previous_generation_id` and `previous_root_sha256` to match the active
generation, matching `require_pqc` policy, verified root rotation from the
active root when `root_updated` is set, and high-water validation against the
active client state.

Crash recovery: `apply-transaction.json` prepared recovery restores the previous
active pointer (or removes it), moves an already-renamed generation directory
back to `pending/`, and removes the journal; committed recovery verifies the
active pointer/generation and removes the journal. Journal paths/fields are
strictly validated before any rename/unlink. Interrupted staging temp cleanup is
reported as `incomplete_staging_removed`; `status` reports pending recovery
read-only. Old generation directories are retained (no automatic deletion).

Interoperability fixture corpus: `security/tuf-interop-vectors/fixtures.json` is
generated by `security/tuf-interop-vectors/generate.py` using pinned
`python-tuf 7.0.1` and `securesystemslib 1.6.0` metadata/signer tooling (a small
Signet profile adapter adds the required `signet` fields and mirrors
role/metadata before signing with the same external signer). It covers root
rotation, consistent snapshot, delegated roles with `**`/`*` globs, multi-segment
target paths, mirrors, expiry, malformed/tampered documents, mismatches, and
rollback vectors with full expected verdict tuples; registry core/API parser +
threshold tests, both SDKs, and the CLI offline verifier tests consume the same
corpus, and the TypeScript SDK also runs the staged updater against the fixture
repository. The separate standard-profile corpus
`security/tuf-interop-vectors/external-updater-fixtures.json` (standard
four-role root without `roles.mirrors`, v1/v2 rotation, literal nested target
layout) is generated by `generate_external_updater_fixtures.py` and consumed by
`verify_external_updater.py` with the real `python-tuf` `Updater` and by
`go-tuf-conformance` with the real `go-tuf/v2` updater as described above. The
PEM-key corpus `security/tuf-interop-vectors/external-updater-pem-fixtures.json`
is generated by `generate_external_pem_fixtures.py` with P-384/RSA-PSS keys and
standard canonical JSON signatures and consumed by
`verify_external_pem_updater.py`. See `security/tuf-interop-vectors/README.md`.

## Verification boundaries

When `verify/{targetPath}` is used, Signet requires all of the following:

1. Current root threshold and expiry are valid.
2. Current targets threshold, expiry, and root binding are valid.
3. When the root declares snapshot/timestamp roles, current snapshot and
   timestamp thresholds, root bindings, expiries, exact targets/snapshot
   version/length/digest chain bindings, and exact active delegated-role meta
   bindings are valid; target reads fail closed until the chain is complete.
4. The target resolves from top-level targets or through the bounded delegation
   graph (pre-order, path-scope matched, cycle/ambiguity rejected, terminating
   delegation respected); if resolved from a delegated role, that role's
   threshold under its delegating keys, root binding, expiry, and
   `signet.role_name` binding are valid.
5. The target's length and SHA-256 match the resolving signed targets entry.
6. The exact publication exists and binds to the declared frozen envelope and
   implementation-artifact set.
7. Existing Signet publication verification reports `verified` **and has at
   least one verified detached/keyless publication signature** (zero signatures
   never satisfy the opt-in TUF target verifier).
8. The publication is not revoked.
9. Every declared implementation artifact re-hashes locally.

A failed verdict is returned as `{ "valid": false, "reason": "TUF_*" }`.
Removing a target from newer targets metadata (or removing a delegation)
automatically revokes lifecycle-revocable removed publications as described in
“Automatic target-removal revocation” above (pre-authentication, pending
draining, and failure semantics included), and registry revocation still wins
over a TUF target entry.

## Explicit non-goals and follow-up work

- No automatic migration of `PUBLIC_KEY` records; TUF role keys are not
  publication-signing keys unless independently registered as such.
- No built-in production signing-key custody, HSM/KMS client SDK, or automatic
  root/snapshot/targets/snapshot/mirrors online signing in the registry. Online
  timestamp renewal uses an external `signet-tuf-signer-v1` signer service;
  the local key-file signer CLI helper is loopback dev/test-only and optional
  Helm/Cloudflare schedulers are disabled by default (`tuf-signer-custody.md`).
- No private namespace partitioning of TUF repositories in this slice.
- Read-only MCP, SDK, and CLI TUF inspection surfaces, offline CLI
  verification commands (`verify tuf-root|tuf-snapshot|tuf-timestamp|tuf-targets|tuf-mirrors|tuf-client-state`),
  authenticated client-state custody (API/SDK/CLI owner-scoped read/write/clear;
  CLI `tuf client-state get|put|clear` and `--remote-state`),
  bounded single-resource mirror fetch (`tuf fetch`, `fetchTufMirrorResource`,
  `fetch_tuf_mirror_resource`), bounded verified root update (`tuf update-root`,
  `fetchTufVerifiedRootUpdate`, `fetch_tuf_verified_root_update`), verified
  metadata bundle sync (`tuf sync-metadata`, `fetchTufVerifiedMetadata`,
  `fetch_tuf_verified_metadata`), verified target fetch (`tuf fetch-target`,
  `fetchTufVerifiedTarget`, `fetch_tuf_verified_target`), bounded multi-target verified fetch and atomic
  directory installation (`tuf fetch-targets`, `fetchTufVerifiedTargets`,
  `fetch_tuf_verified_targets`), bounded client refresh across root rotation
  (SDK `refreshTufClient`/`refresh_tuf_client` plus CLI `tuf refresh`), bounded
  client update orchestration with verified target fetch and install-state
  merge (SDK `updateTufClient`/`update_tuf_client` plus CLI `tuf update`),
  bounded local client state persistence and offline re-authentication (SDK
  `createTufClientState`/`create_tuf_client_state` plus
  `verifyTufClientState`/`verify_tuf_client_state` and CLI `--state` /
  `verify tuf-client-state`), bounded target install inventory (SDK
  `createTufInstallState`/`create_tuf_install_state` and related helpers plus
  CLI `--install-state` on `tuf fetch-targets`), bounded read-only
  installed-target verification (SDK `verifyTufInstallState`/
  `verify_tuf_install_state` plus CLI `tuf verify-installed-targets`), bounded
  explicit-target installed-target pruning (SDK `pruneTufInstallState`/
  `prune_tuf_install_state` plus CLI `tuf prune-installed-targets`), read-only
  installed-target reconciliation scan (CLI `tuf scan-installed-targets`),
  explicit unrecorded regular-file pruning (CLI `tuf prune-unrecorded-targets`),
  explicit unrecorded entry pruning (CLI `tuf prune-unrecorded-entries`), and
  offline TypeScript/Python SDK verifier helpers are implemented and expose
  no API writes
  (bootstrap/root/targets/delegated-targets/snapshot/timestamp/mirrors writes
  stay API-only; `tuf fetch`, `tuf update-root`, and `tuf fetch-target` write
  only their local `--output` files, `tuf refresh` writes `--root-output`,
  `--mirrors-output`, metadata documents into `--output-dir`, and optional
  `--state` atomically, `tuf update` writes `--root-output`, `--mirrors-output`,
  metadata documents, verified target files, optional `--state`, and optional
  merged `--install-state` atomically,
  `tuf fetch-targets` writes target files and optional install state into
  `--output-dir`/paths, `tuf verify-installed-targets` and
  `tuf scan-installed-targets` write nothing,
  `tuf prune-installed-targets --dry-run` writes/deletes nothing while apply
  deletes selected verified files and updates `--install-state` (preserving
  unrecorded files), `tuf prune-unrecorded-targets --dry-run` writes/deletes
  nothing while apply deletes selected validated unrecorded regular files
  without modifying `--install-state`,
  `tuf prune-unrecorded-entries --dry-run` writes/deletes nothing while apply
  removes selected validated unrecorded regular files/symlinks/empty
  directories (and, with explicit opt-in flags, selected non-empty directory
  trees or special files) without modifying `--install-state`,
  `tuf sync-metadata` writes verified metadata files into `--output-dir` on
  success, and
  `tuf sync-metadata`/`tuf fetch-target`/`tuf fetch-targets`/`tuf refresh`/`tuf update`
  write `--state` files only on success).
- Interoperability testing against a complete external TUF updater is
  partially delivered: real `python-tuf 7.0.1` and `go-tuf/v2 v2.6.0` updater
  conformance tests cover the Ed25519 standard-profile fixture and
  `python-tuf` covers the P-384/RSA-PSS standard-canonical PEM-key fixture and
  the TAP21 ML-DSA fixture with root rotation, consistent snapshots,
  top-level/delegated/nested targets, literal multi-segment target URLs, and
  `status.external_updater` compatibility posture
  (`security/tuf-interop-vectors/`). Full parity beyond those fixtures (Signet
  mirrors metadata consumption by external clients, Ed448/Signet-native ML-DSA
  external key formats, arbitrary updater plugin/profile behavior, and a
  complete staged/authenticated protocol) remains follow-up work. The
  checked-in `python-tuf` fixture corpus and bounded staged
  updater are implemented; server-side snapshot/timestamp roles, consistent
  snapshot layout endpoints (including version-prefixed timestamp copies),
  root-authorized mirrors metadata, bounded delegated targets,
  standalone offline snapshot/timestamp verification, offline chain/delegation
  verification (including optional previous-delegated version progression),
  offline mirrors metadata verification and candidate selection (including
  optional previous-mirrors progression), bounded single-resource mirror
  fetching/downloading, bounded verified root update chains, bounded verified
  metadata bundle sync, bounded client refresh across root rotation, bounded
  client update orchestration with verified target fetch and install-state
  merge, bounded verified single-target and multi-target content fetch with atomic directory
  installation, bounded local client state persistence and offline
  re-authentication for verified metadata bundles, bounded target install
  inventory, bounded read-only installed-target
  verification, bounded explicit-target pruning, read-only reconciliation
  scanning, explicit unrecorded regular-file pruning, explicit unrecorded entry
  pruning (regular files, symlinks, empty directories, and opt-in explicit
  non-empty directories/special files including non-target-grammar names), and
  consistent-snapshot downgrade checks, journaled crash-recoverable local
  multi-file writes and recorded-target prune transactions, bounded staged
  updater immutable generations with lock/journal recovery and high-water
  checks, and authenticated owner-scoped client state custody are implemented.
  A complete install/update client protocol interoperable with external
  `python-tuf`/`go-tuf` updaters beyond this bounded staged updater and the
  standard Ed25519 profile conformance fixture (`python-tuf` and `go-tuf/v2`),
  online
  signing of roles beyond timestamp, built-in production key custody/automatic
  rotation, automatic/unattended pruning or deletion, automatic old-generation
  retention/deletion (explicit bounded `tuf staged prune --keep <n> [--dry-run]`
  is implemented), and crash-recoverable journaling for
  unrecorded-file/entry pruning remain follow-up work.
