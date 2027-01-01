# Signet TUF staged updater and generation layout

Status: implemented bounded profile (2026-12-30). This is a decision record and
behavior reference for the local staged updater; it is not a claim of full
`python-tuf`/`go-tuf` updater feature parity. Standard external-updater
compatibility is implemented separately for the standard four-role profile:
an Ed25519 fixture verified by the real `python-tuf 7.0.1` and `go-tuf/v2
v2.6.0` updaters, a P-384/RSA-PSS standard-canonical PEM-key fixture, and a
TAP21 ML-DSA (`ml-dsa`, `ml-dsa-44/1`/`ml-dsa-65/1`/`ml-dsa-87/1`) fixture
verified by `python-tuf 7.0.1` (P-256 intentionally excluded), literal
multi-segment repository target URLs, and `status.external_updater` posture;
see `docs/tuf-metadata.md`.

## Scope

The staged updater adds an explicit **check → stage → apply** workflow plus
read-only **status**, explicit **discard**, and bounded **prune** over the
existing verified TUF client primitives. It is additive: the existing
flat-layout one-shot commands
(`tuf update`, `tuf refresh`, `tuf fetch-targets`, etc.) remain the default and
unchanged.

The staged layout is an immutable generation store under
`<output-dir>/.tuf-generations/`:

```text
<output-dir>/.tuf-generations/
  updater.lock                 # exclusive local updater lock (JSON, removed on release)
  active.json                  # canonical pointer to the active generation
  apply-transaction.json       # durable apply journal while applying/recovering
  .stage-incomplete/           # temporary staging dir; removed on failure/recovery
  pending/                     # one verified staged generation awaiting apply
    generation.json            # canonical generation manifest (content-addressed)
    root.json                  # final verified root bytes
    mirrors.json               # final verified mirrors bytes
    metadata/<layout-name>     # verified metadata documents (timestamp/snapshot/targets/...)
    targets/<target-path>      # verified target bytes (including preserved targets)
    client-state.json          # canonical deterministic TUF client state
    install-state.json         # canonical deterministic install inventory
  <generation_id>/             # immutable applied generation (same file layout)
```

## Update phases

- **`check`** (`checkTufStagedUpdate`/`check_tuf_staged_update`, CLI
  `tuf staged check`): validates the previous active client state against the
  pinned root (`verifyTufClientState`), refreshes/verifies metadata without
  modifying outputs, applies the high-water rules below, and computes a plan
  without downloading target bytes or creating output directories. Plans
  classify requested targets as `install`, `update`, or `unchanged`, and list
  preserved install-state targets.
- **`stage`** (`tuf staged stage`): holds the local updater lock, recovers any
  interrupted apply/stage artifacts, verifies the active generation if present,
  performs the bounded verified refresh + target batch fetch + install-state
  merge, builds the canonical generation manifest and file bundle
  (`createTufStagedUpdate`/`create_tuf_staged_update`), verifies every staged
  file and binding again, and atomically renames the complete staging directory
  to `pending/`. Live generations and `active.json` are never modified by
  staging. A pending update blocks further staging (`TUF_STAGED_UPDATE_PENDING`)
  until applied or discarded.
- **`apply`** (CLI `tuf staged apply`, `applyTufPendingGeneration`): holds the
  lock, recovers any apply journal/stale staging temp, verifies the pending
  generation under the caller's PQC policy, enforces active-generation
  concurrency/high-water checks, writes `apply-transaction.json` (`prepared`),
  renames `pending/` to `<generation_id>/`, atomically replaces `active.json`,
  marks the journal `committed`, and removes the journal. An exact replay of
  the active generation is idempotent (`already_applied`, pending removed).
- **`status`** (CLI `tuf staged status`, `inspectTufGenerationStatus`):
  read-only inspection of active/pending generations, lock presence, apply
  journal, and incomplete staging artifacts; it never locks, mutates, or
  deletes. Invalid/corrupt active/pending generations fail closed with
  `valid: false` and an explicit reason.
- **`discard`** (CLI `tuf staged discard`, `discardTufPendingGeneration`):
  holds the lock, recovers any journal/stale staging temp, and removes only the
  verified `pending/` directory tree. It never modifies the active generation.
- **`prune`** (CLI `tuf staged prune --output-dir <dir> [--keep <n>]
  [--dry-run]`, `pruneTufGenerations`): holds the lock (except read-only
  `--dry-run`) and recovers any apply journal/stale staging temp first, then
  keeps the active generation plus up to `--keep` (default 1, 0..64) archived
  generations along the manifest `previous_generation_id` lineage. Other
  64-hex generation directories are removed through the bounded safe tree
  remover; `pending/`, `active.json`, lock/journal/temp entries, and unknown
  directory entries are never touched. `--dry-run` writes nothing and reports
  `reason: "planned"` plus the kept/pruned generation id lists; it fails
  closed with `TUF_UPDATER_LOCKED` when locked or
  `TUF_STAGED_UPDATE_RECOVERY_REQUIRED` when a journal/incomplete staging
  directory needs recovery. Pruning fails closed on a missing active pointer
  when generation directories exist, missing active/corrupt/cyclic lineage
  manifests, digest mismatches, or symlink/non-directory 64-hex entries, and
  never deletes the active or pending generation. Real removal is idempotent
  per remaining candidate list but not one crash-atomic multi-directory
  transaction.

## Generation manifest and verification

`generation.json` is canonical JSON (`RFC 8785`-compatible canonical ordering)
with `format: "signet-tuf-generation-v1"` and fixed fields: repository ID,
root digest/version, `consistent_snapshot`, `require_pqc`,
`previous_generation_id`, `previous_root_sha256`, `root_updated`, metadata
versions (`root`/`targets`/`snapshot`/`timestamp`/sorted `delegated`),
metadata role entries (role/role_name/version/digest/length/path), target
entries (target_path/digest/length/targets_role/targets_version/path),
client-state and install-state digests, and the sorted bounded file list
(path/digest/length/kind). The generation ID is the SHA-256 of the canonical
manifest bytes; the generation directory name is that digest and
`active.json` records both `generation_id` and `manifest_sha256`.

Verification (`verifyTufStagedUpdate`/`verify_tuf_staged_update`) fails closed
on non-canonical/schema-invalid manifests, missing/mismatched file entries,
path-unsafe manifest paths, file length/digest mismatches, root/mirrors/state
verification failures, metadata file/state text mismatches,
target/install-state mismatches, and target byte digest/length mismatches.
Every install-state target is additionally checked against verified
top-level/delegated targets metadata resolution (digest, length, role, and
non-future targets version) when resolvable; unresolved targets are allowed in
standalone verification only for a non-initial generation manifest
(`previous_generation_id` set), and `apply` requires each such target to be
byte-identical (manifest digest/length/role/version and verified bytes) to the
active generation's preserved target entry. The CLI generation directory reader
additionally walks the directory under depth/entry bounds and rejects
symlinks/non-regular entries, unexpected directories/files, path escapes, and
missing files; removal revalidates that `.tuf-generations` is a real directory
and never follows symlinks. `PQC` policy must match the manifest's recorded
`require_pqc` (classical generations require explicit `--allow-classical` at
stage/apply/status).

Bounds: manifest at most 1 MiB, at most 512 files, at most 16 MiB per file,
at most 256 MiB total, at most 256 install-state targets, at most 129 metadata
entries, and directory walks bounded to depth 20 / 2048 entries. Each preserved
target's bytes are copied from the active generation into the new generation so
each immutable generation is self-contained; staged builds use the same bounded
metadata/target fetch limits as the underlying one-shot commands.

## Crash recovery and locking

- `apply-transaction.json` is a canonical durable journal with
  `status: "prepared" | "committed"`, the planned `generation_id` /
  `manifest_sha256`, and a validated `previous_active` pointer (or null).
  `prepared` recovery rolls back: restores the previous active pointer (or
  removes it), renames an already-moved generation directory back to
  `pending/`, and removes the journal. `committed` recovery verifies the active
  pointer/generation and removes the journal (`rolled_forward`). Journals with
  unexpected/invalid fields or paths outside the generation root fail closed.
- `updater.lock` is created with exclusive `open(..., 'wx')` and contains
  `{version, pid, hostname, started_at, token}`. Concurrent mutating runs fail
  with `TUF_UPDATER_LOCKED`. A lock is considered stale when its owner is the
  same host and the PID no longer exists, or when the host differs and the
  start time is older than the stale threshold (default 5 minutes); malformed
  old lock files are also cleared. Release only removes a lock whose random
  token still matches. This is a local cooperative lock, not distributed
  fencing storage; process crashes/reboots and clock assumptions remain
  documented limitations.
- `.stage-incomplete/` is private staging. A failed stage cleans it up; the
  next mutating command removes a stale incomplete directory and reports the
  recovery (`incomplete_staging_removed`). `status` reports it read-only.

## State authentication and high-water rules

Before using persisted state, `check` and `stage` re-authenticate the active
generation's client state against the operator-pinned root and digest
(`verifyTufClientState`), and apply verifies staged root/mirrors/state/target
install bindings offline. The high-water helper
(`validateTufStagedUpdateHighWater`/`validate_tuf_staged_update_high_water`)
requires:

- repository ID unchanged; root version non-decreasing, and same-version root
  bytes identical; `consistent_snapshot` cannot be disabled;
- targets/snapshot/timestamp/delegated metadata either advances by exactly one
  version or replays byte-identical state text at the same version; rollback,
  skip, or conflicting same-version bytes fail with `TUF_VERSION_ROLLBACK`;
- delegated role removal requires a targets metadata version advance;
  snapshot/timestamp roles cannot appear without a root version advance.

Apply additionally requires the pending manifest's `previous_generation_id` to
match the active generation ID (`TUF_STAGED_UPDATE_STALE`), its
`previous_root_sha256` to match the active root digest, matching `require_pqc`
policy, a root rotation verified against the active root (old-root threshold,
exact `+1` version, expiry progression, consistent-snapshot preservation) when
`root_updated` is set, pending targets bound to verified metadata or the active
generation, and `validateTufStagedUpdateHighWater` against the active client
state (byte-identical same-version replay or exact `+1` metadata progression,
non-regression, no consistent-snapshot downgrade, no delegated removal without a
targets advance). Staged generations are immutable; old generation directories
are retained unless explicitly removed with bounded `tuf staged prune
--keep <n> [--dry-run]` (no automatic timer/policy deletion).

## Remote client-state custody

`tuf staged apply --remote-state --api-token <token> --repository-id <id>`
reads the current remote custody record before local apply (including its
optimistic revision, or absent), then after the local transaction commits
publishes the staged client state using that expected revision. Remote failure
does not roll back the local generation; summaries set
`local_commit_complete: true` and report `remote_state_write_error` (or the
remote revision on success). This is intentionally not a two-phase commit
across local files and the API.

## Interoperability fixture harness

`security/tuf-interop-vectors/fixtures.json` is generated by
`security/tuf-interop-vectors/generate.py` using pinned `python-tuf 7.0.1` and
`securesystemslib 1.6.0` metadata/signer tooling with a small Signet profile
adapter (documented in that directory's README). The corpus covers root
rotation, consistent snapshot, delegated roles with `**`/`*` globs, nested
target paths, mirrors, expiry, malformed/tampered documents, mismatches, and
rollback vectors with full expected verdict tuples. Registry core/API
parser/threshold tests, both SDKs, and the CLI offline verifier tests consume
the same checked-in corpus; the TypeScript SDK also runs its staged updater
against the fixture repository.

`security/tuf-interop-vectors/external-updater-fixtures.json` is generated by
`generate_external_updater_fixtures.py` with the standard four-role root set
(no top-level `roles.mirrors`), `signet.mirrors_role` extension authorization
with root-bound mirrors metadata, and v1/v2 consistent-snapshot releases. The
checked-in `verify_external_updater.py` runs the real `python-tuf` `Updater`
through v1 refresh/downloads, a fresh v1-root-pinned client root rotation to
v2, and literal nested/delegated target URL requests (CI job
`tuf-external-updater-interop`). It also verifies that `python-tuf` rejects a
legacy Signet root with top-level `roles.mirrors`; repository status reports
that as `external_updater.blockers` including `mirrors_role_present`, while
roots using `signet.mirrors_role` remain compatible. The checked-in
`go-tuf-conformance` Go command runs the same v1 and v1-pinned-v2
rotation/download flow with `github.com/theupdateframework/go-tuf/v2` `v2.6.0`
(CI job `tuf-go-tuf-interop`, `go.sum`-pinned, `go vet` and `govulncheck`).

`security/tuf-interop-vectors/external-updater-pem-fixtures.json` is generated
by `generate_external_pem_fixtures.py` with ECDSA P-384 and RSA-PSS SHA-256
keys (P-256 intentionally excluded) and metadata signed using securesystemslib
canonical JSON, plus standard key IDs. `verify_external_pem_updater.py` runs the
same real `python-tuf 7.0.1` `Updater` flow against it (v1 refresh/downloads and
fresh v1-root-pinned client rotation to v2). Signet verifies threshold
signatures over both JCS and securesystemslib canonical bytes and accepts key
IDs from either canonical key object; repositories with supported PEM keys
signed only with JCS are reported as `canonicalization_incompatible` in
`status.external_updater.blockers` rather than as externally compatible.

## Explicit limits

This is a bounded staged updater, not a complete TUF updater:

- no private signing-key custody, built-in KMS/HSM signer SDK, or online signing
  of roles beyond the separate online timestamp renewal slice
  (`docs/tuf-signer-custody.md`); the staged updater itself starts no timers
  and performs no signing or automatic timestamp scheduling;
- no automatic publication verification/revocation checks beyond documented TUF
  bindings;
- no automatic/unattended old-generation deletion/retention timer or policy
  (explicit bounded `tuf staged prune --keep <n> [--dry-run]` is implemented;
  multi-directory prune removal is not a single crash-atomic transaction);
- no two-phase local/remote commit or distributed lock fencing;
- no compatibility claim for arbitrary `python-tuf`/`go-tuf` plugin/extensions,
  non-Signet profiles, external consumption of Signet mirrors metadata,
  Ed448/Signet-native ML-DSA external key encodings, ECDSA P-256 (intentionally
  excluded from external compatibility), or fully interoperable staged updater
  protocols; the standard Ed25519-profile fixture (verified with `python-tuf
  7.0.1` and `go-tuf/v2 v2.6.0` updaters), the P-384/RSA-PSS standard-canonical
  fixture and TAP21 ML-DSA fixture (verified with `python-tuf 7.0.1`), and
  `status.external_updater` posture are the implemented external-updater
  compatibility slice, with legacy `roles.mirrors`, unsupported key algorithms,
  and JCS-only PEM signed bytes reported as blockers (`signet.mirrors_role`
  keeps mirrors-enabled roots parseable while standard clients ignore the
  mirrors metadata);
- legacy flat layout commands remain the default; staged generations live under
  `.tuf-generations/` and are addressed through the manifest/active pointer,
  not symlinked into the flat output root.
