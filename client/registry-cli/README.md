## `client/registry-cli` — Registry Operator CLI

This package is the operator/assistant CLI for **Signet**.

Its first job is local-first bootstrap:
- bring the stack up or down
- clean local state safely
- create write credentials
- seed lifecycle-aware skills
- seed agents that reference those skills
- verify API and MCP discovery/load

### Current direction
- target `service/api` for all management-plane writes
- target `service/mcp` for discovery/load verification
- keep bootstrap local-first
- keep real live-Okta proof as a second lane after the basic bootstrap path is green

### Command shape
- `registry-operator local up`
- `registry-operator local down`
- `registry-operator local reset --force`
- `registry-operator auth create-api-key`
- `registry-operator seed skill`
- `registry-operator seed agent`
- `registry-operator seed bootstrap` — with `signing.enabled` in the
  manifest, published skills are signed with a persisted demo key. The
  default signing algorithm is **ml-dsa-65** (FIPS 204 post-quantum); set
  `signing.algorithm: "ed25519"` for a classical-only demo. Each algorithm
  uses its own key file + trusted key_ref under `data/registry-operator/`.
- `registry-operator seed transparency-sample`
- `registry-operator verify api`
- `registry-operator verify mcp` — checks the required MCP tool surface
  (including ontology governance, attention, advisory records, policy and
  ontology packages, policy dry-run simulation, de facto vocabulary, usage signals and reliability
  feedback, pending reviews, gate hints, skill/agent version history,
  time-aware navigation/planning, governance event feed, bounded graph
  subgraph reads, artifact retention reads, trusted public-key records,
  trust-root posture, witness coverage, task lineage, governance-log inspection,
  governance transparency comparison, transparency log inspection,
  recertification/revalidation inspection, and TUF inspection reads) and
  re-hashes every fetched artifact locally (`digest_verified` plus a content
  hash when not truncated)
- `registry-operator verify publication (--skill <key> | --agent <key>) --version <n> [--strict]`
  — server verdicts plus client-side checks (canonical digest recomputation,
  detached-signature verification against trusted keys fetched from the
  registry). Reports `pqc_signatures` / `pqc_verified` (verified trusted-key
  ML-DSA-65 coverage; keyless signatures never count). `--strict` additionally
  requires the server verdict, at least one valid signature, and a matching
  frozen-envelope artifact; the command exits non-zero when the publication
  does not verify.
- `registry-operator verify artifact (--sha256 <hex> | --artifact-urn <urn>)`
  — downloads the bytes from `GET /v1/artifacts/{sha256}` and re-hashes them,
  including the `Content-Digest` header when present; exits non-zero on
  mismatch.
- `registry-operator artifact retention (--sha256 <hex> | --artifact-urn <urn>)`
  — read-only per-artifact WORM immutability report
  (`GET /v1/artifacts/{sha256}/retention`; `object_lock` mode/retention/legal
  hold or null on non-WORM backends, and `immutability_enforced`; missing
  artifacts fail with `ARTIFACT_NOT_FOUND`)
- `registry-operator skill-versions list --skill-key <key>` /
  `skill-versions get --skill-key <key> --version <n>` /
  `skill-versions active --skill-key <key>`
  — read-only skill version history and active-version reads
  (`GET /v1/skills/{skillKey}/versions`, `/versions/{version}`, `/active`;
  missing versions fail with `SKILL_VERSION_NOT_FOUND`/`SKILL_ACTIVE_VERSION_NOT_FOUND`)
- `registry-operator agent-versions list --agent-key <key>` /
  `agent-versions active --agent-key <key>`
  — read-only agent version history and active-version reads
  (`GET /v1/agents/{agentKey}/versions`, `/active`; missing active versions fail
  with `AGENT_ACTIVE_VERSION_NOT_FOUND`)
- `registry-operator verify provenance (--skill <key> | --agent <key>) --version <n> [--strict]`
  — re-verifies detached provenance signatures over the canonical RDF export
  and re-derives the signed export digest locally; `stale` marks signatures
  made before the trail grew (the signed export stays fetchable at its digest).
- `registry-operator verify report-signatures (--skill <key> | --agent <key>) --version <n> [--strict]`
  — reproduces validated-report signature verdicts locally against the
  canonical report RDF.
- `registry-operator verify tuf-root --root <file> (--sha256 <hex> | --previous-root <file>) [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]`
  — offline root verification (pin/self-threshold/expiry and optional
  dual-threshold rotation/version/expiry progression)
- `registry-operator verify tuf-snapshot --root <file> --root-sha256 <hex> --snapshot <file> [--targets <file>] [--delegated-role <name>=<file> ...] [--previous-snapshot <file>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]`
  — offline snapshot verification against root threshold/expiry/binding,
  root-configured snapshot role threshold, snapshot expiry bounds, optional
  previous-snapshot progression, and optional binding checks against supplied
  targets/delegated documents (structurally parsed, caller-trusted inputs)
- `registry-operator verify tuf-timestamp --root <file> --root-sha256 <hex> --timestamp <file> [--snapshot <file>] [--previous-timestamp <file>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]`
  — offline timestamp verification against root threshold/expiry/binding,
  root-configured timestamp role threshold, timestamp expiry bounds, optional
  previous-timestamp progression, and optional binding check against a supplied
  snapshot document (structurally parsed, caller-trusted input)
- `registry-operator verify tuf-targets --root <file> --root-sha256 <hex> --targets <file> [--snapshot <file> --timestamp <file>] [--previous-targets <file>] [--previous-snapshot <file>] [--previous-timestamp <file>] [--delegated-role <name>=<file> ...] [--previous-delegated-role <name>=<file> ...] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]`
  — offline targets verification against root threshold/expiry/binding,
  targets threshold/expiry, optional version progression, and full
  snapshot/timestamp chain verification when configured
- `registry-operator verify tuf-mirrors --root <file> --root-sha256 <hex> --mirrors <file> [--previous-mirrors <file>] [--select-kind metadata|target --select-path <path>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]`
  — offline mirrors verification against root threshold/expiry/binding,
  root-configured mirrors role threshold, mirrors expiry bounds, optional
  previous-mirrors progression or byte-identical replay, and optional ordered
  mirror candidate selection/URL resolution without fetching
- `registry-operator verify tuf-client-state --root <file> --root-sha256 <hex> --state <file> [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]`
  — offline re-authentication of a persisted local TUF client state against a
  pinned root (state schema/context match + full embedded metadata chain
  verification; no network or writes; local `--state` files only — remote
  authenticated custody is available through `tuf client-state get|put|clear`
  and `--remote-state` on `tuf sync-metadata`/`fetch-target`/`fetch-targets`/`refresh`/`update`)
- `registry-operator tuf client-state get --repository-id <id> --api-token <token> [--output <file>]`
  — authenticated read of the caller's remote TUF client-state custody record
  (prints a state-stripped summary; verifies the record digest/length and
  strict state schema, and with `--output` atomically writes a local state file
  usable with `--state`/`verify tuf-client-state`)
- `registry-operator tuf client-state put --repository-id <id> --api-token <token> --state <file> [--expected-revision <n>]`
  — validate a local client state file strictly and store it remotely
  (optional `expected_revision` optimistic concurrency; 404 on an absent record
  with `expected_revision`, 409 on conflict; writes require `tuf:write`)
- `registry-operator tuf client-state clear --repository-id <id> --api-token <token> --expected-revision <n>`
  — clear the caller's remote client-state pointer at the expected revision
  (CAS snapshots remain immutable; `tuf:write` required)
- `registry-operator tuf fetch --root <file> --root-sha256 <hex> --mirrors <file> --kind metadata|target --path <path> --output <file> [--previous-mirrors <file>] [--sha256 <hex>] [--length <n>] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]`
  — bounded single-resource download from verified mirror candidates (redirect
  refusal, size/timeout caps, optional expected length/SHA-256, output written
  only on success)
- `registry-operator tuf update-root --root <file> --root-sha256 <hex> --mirrors <file> --output <file> [--previous-mirrors <file>] [--max-updates <n>] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]`
  — bounded verified root update chain (verifies pinned current root, fetches
  sequential consistent-snapshot `<n>.root.json` files until next-version 404
  or one legacy unversioned `root.json` with bounded versioned fallback on
  400/404, verifies dual thresholds/version `+1`/strictly later expiry/
  downgrade per step, rejects `--output` overwriting input files, writes
  final verified root to `--output` only on success)
- `registry-operator tuf refresh --root <file> --root-sha256 <hex> --mirrors <file> --root-output <file> --mirrors-output <file> --output-dir <dir> [--updated-mirrors <file>] [--state <file>] [--remote-state --api-token <token>] [--previous-mirrors <file>] [--previous-targets <file>] [--previous-snapshot <file>] [--previous-timestamp <file>] [--previous-delegated-role <name>=<file> ...] [--max-updates <n>] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]`
  — bounded client refresh across root rotation (root update → reissued/auto-fetched mirrors verification → metadata sync → new client state under one shared fetch-attempt timeout; writes final root to `--root-output`, final verified mirrors metadata to `--mirrors-output`, repository-layout metadata files into `--output-dir`, and optional `--state` in one journaled multi-file commit with rollback and automatic recovery on the next invocation for the same output paths)
- `registry-operator tuf update --root <file> --root-sha256 <hex> --mirrors <file> --root-output <file> --mirrors-output <file> --output-dir <dir> --target-path <path> [--target-path <path> ...] [--updated-mirrors <file>] [--state <file>] [--remote-state --api-token <token>] [--install-state <file>] [--previous-mirrors <file>] [--previous-targets <file>] [--previous-snapshot <file>] [--previous-timestamp <file>] [--previous-delegated-role <name>=<file> ...] [--max-updates <n>] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]`
  — bounded client update orchestration (refresh across root rotation +
  verified target batch reusing refreshed metadata + optional install-state
  merge under one shared timeout; writes final root, final verified mirrors,
  metadata documents, verified target files, optional `--state`, and optional
  `--install-state` in one journaled multi-file commit with collision checks and byte-stripped
  summary; failures preserve existing outputs)
- `registry-operator tuf timestamp renew --repository-id <id> --api-token <token> [--min-remaining-seconds <n>] [--lifetime-seconds <n>]`
  — authenticated management-plane online timestamp renewal (`tuf:write`).
  Sends bounded `{min_remaining_seconds?, lifetime_seconds?}` to
  `POST /v1/tuf/repositories/{id}/timestamp/renew`; the API requires a
  configured external `signet-tuf-signer-v1` signer and verifies returned
  signatures against trusted root role keys/threshold/PQC. Fresh timestamps
  skip (`200`, `skipped: true`, `reason: "timestamp_fresh"`); created renewals
  return `201`; identical deterministic replay is `200` (`created: false`).
  Explicit errors: `TUF_SIGNER_NOT_CONFIGURED` (503),
  `TUF_SIGNER_UNAVAILABLE`/`_TIMEOUT`/`_RESPONSE_INVALID` (502),
  `TUF_TIMESTAMP_RENEWAL_INVALID` (400), `TUF_TIMESTAMP_RENEWAL_BLOCKED` /
  threshold/PQC/version/expiry (409).
- `registry-operator tuf signer serve --key-file <pem> --keyid <hex> --repository-id <id> [--repository-id <id> ...] [--host 127.0.0.1|::1|localhost] [--port <n>] [--key-ref <label>]`
  — local-dev-only loopback `signet-tuf-signer-v1` HTTP signer helper for
  `POST /sign`. Requires JSON content type, validates protocol/request digest/
  expiry/role/repository allowlist/authorized keyid, supports Ed25519/Ed448/
  ECDSA P-256/P-384/RSA-PSS/ML-DSA keys from the key file, and never logs key
  material. Never use for production custody; production KMS/HSM/secret-manager
  signers implement the same protocol over HTTPS.
- `registry-operator tuf staged check|stage|apply|status|discard|prune ...`
  — bounded local staged updater over immutable generations under
  `<output-dir>/.tuf-generations/` (canonical content-addressed
  `generation.json`, verified root/mirrors/metadata/targets/client-state/
  install-state files, `active.json` pointer, one `pending/` staged update,
  exclusive `updater.lock` with stale recovery, and durable
  `apply-transaction.json` rollback/roll-forward journal). `check` (root,
  root-sha256, mirrors, output-dir, target-path(s), optional updated-mirrors/
  max-updates/max-bytes/timeout-ms/repository-id/now/allow-classical) is
  read-only and reports `install`/`update`/`unchanged` target actions after
  re-authenticating active state against the pinned root; `stage` runs bounded
  refresh + verified target fetch + install-state merge, builds/verifies the
  generation bundle, and atomically promotes it to `pending/` without touching
  live generations; `apply` (output-dir, optional `--remote-state --api-token
  --repository-id`, `--now`, `--allow-classical`) verifies pending under the
  caller PQC policy, enforces active-generation staleness/high-water checks,
  commits via journaled rename + atomic active pointer replacement, and removes
  the journal (exact active replay returns `already_applied`); `status` is
  read-only (active/pending summaries, `apply_transaction`, `recovery_needed`,
  `incomplete_staging`, lock state); `discard` removes only `pending/`.
  `--remote-state` reads remote custody revision before local apply and
  publishes staged client state after local commit; remote failure sets
  `local_commit_complete: true` and reports `remote_state_write_error` (not a
  two-phase commit). Raw `--state`/`--previous-*` flags are rejected. Bounds:
  1 MiB manifest, 512 files, 16 MiB/file, 256 MiB total, 256 install targets,
  129 metadata entries, walk depth 20 / 2048 entries; corrupt/symlinked/extra
  generation files fail closed with `TUF_GENERATION_CORRUPT`/TUF staged error
  codes.
- `registry-operator tuf sync-metadata --root <file> --root-sha256 <hex> --mirrors <file> --output-dir <dir> [--state <file>] [--remote-state --api-token <token>] [--previous-mirrors <file>] [--previous-targets <file>] [--previous-snapshot <file>] [--previous-timestamp <file>] [--previous-delegated-role <name>=<file> ...] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]`
  — bounded verified metadata bundle sync (fetches/verifies timestamp,
  snapshot, targets, and snapshot-bound delegated metadata under one shared
  fetch timeout budget; stages verified files to temporary names and renames
  into `--output-dir` only after full verification success, with rollback on
  write failure; does not delete unrelated/older files in `--output-dir`;
  optional `--state <file>` loads/writes caller-managed local client state)
- `registry-operator tuf fetch-target --root <file> --root-sha256 <hex> --mirrors <file> --target-path <path> --output <file> [--state <file>] [--remote-state --api-token <token>] [--previous-mirrors <file>] [--previous-targets <file>] [--previous-snapshot <file>] [--previous-timestamp <file>] [--previous-delegated-role <name>=<file> ...] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]`
  — bounded verified target fetch (syncs/verifies metadata, resolves
  top-level/delegated target path, downloads signed length/SHA-256-verified
  target content under a shared timeout budget, writes `--output` only on
  success, and optionally loads/writes caller-managed local client state)
- `registry-operator tuf fetch-targets --root <file> --root-sha256 <hex> --mirrors <file> --target-path <path> [--target-path <path> ...] --output-dir <dir> [--state <file>] [--remote-state --api-token <token>] [--install-state <file>] [--previous-mirrors <file>] [--previous-targets <file>] [--previous-snapshot <file>] [--previous-timestamp <file>] [--previous-delegated-role <name>=<file> ...] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]`
  — bounded verified multi-target fetch and journaled atomic directory installation
  (1..32 unique canonical multi-segment target paths, case-insensitively unique
  with file/directory prefix collisions rejected; metadata synced once; all
  paths resolved before downloads; target fetch attempts share one timeout
  budget, excluding per-target mirror selection/verification crypto overhead
  outside fetch calls; logical `<target-path>` files staged with optional client
  state and bounded install inventory (`--install-state`), nested paths creating
  journaled parent directories below `--output-dir` after rejecting symlink/
  non-directory parents, and committed only if every target verifies)
- `registry-operator tuf verify-installed-targets --install-state <file> --output-dir <dir> [--max-bytes <n>]`
  — local read-only verification of installed target files against recorded
  install-state lengths/SHA-256 (regular-file check, missing/length/digest/
  not-regular/too-large statuses, per-file `--max-bytes` cap default 1 MiB max
  16 MiB, JSON summary with counts/paths; no network, API token, writes, or
  deletion/pruning)
- `registry-operator tuf scan-installed-targets --install-state <file> --output-dir <dir> [--max-bytes <n>] [--max-entries <n>]`
  — local read-only installed-directory reconciliation: verifies recorded
  targets with the same contained nested-path bounded inspection, walks
  relative directory entries under a cap (default 1024, max 4096) descending
  only into recorded container directories (depth limit 16), reports sorted
  unrecorded relative entries by kind (`file`/`directory`/`symlink`/`other`)
  without reading content and without descending into unrecorded directories,
  exits non-zero when any recorded target fails/missing or unrecorded entries
  exist; no network, API token, writes, deletion/pruning, metadata re-auth, or
  unrecorded content reads
- `registry-operator tuf prune-unrecorded-targets --install-state <file> --output-dir <dir> --target-path <path> [--target-path <path> ...] [--max-entries <n>] [--dry-run]`
  — local explicit deletion of named unrecorded regular files: validates state
  and canonical target paths, scans under the entry cap using the bounded
  recursive scan matching rule, revalidates real-directory parent components
  before moves, deletes only exact selected unrecorded regular files including
  nested targets inside recorded container directories (recorded/missing/
  directory/symlink/unreadable selections abort all changes), supports
  `--dry-run`, leaves install state and other entries untouched, verifies
  backup identity and rolls back best-effort on pre-deletion failure; no
  network/API token, automatic/wildcard/recursive/symlink deletion, content
  reads, metadata re-auth, or crash-atomic transaction
- `registry-operator tuf prune-unrecorded-entries --install-state <file> --output-dir <dir> --entry <name> [--entry <name> ...] [--max-entries <n>] [--allow-non-empty-directory] [--allow-special-file] [--dry-run]`
  — local explicit deletion of named unrecorded entries: validates state and a
  bounded safe single-segment name grammar (1..255 UTF-8 bytes, not `.`/`..`,
  no `/`, `\`, or ASCII control characters, not starting with `--`, not ending
  with `.` or space, no `:`, and no Windows reserved device stems such as
  `CON`/`NUL`/`COM1`/`LPT1` including dot-suffixed forms; admits
  non-target-grammar names), scans top-level entries under the entry cap using
  the scan matching rule, and deletes only exact selected unrecorded regular
  files, symbolic links (without following/touching the link target), and empty
  directories (checked non-recursively) by default; `--allow-non-empty-directory`
  also permits selected non-empty directory trees (recursive removal after
  identity verification using standard recursive-delete filesystem semantics:
  nested symlinks are unlinked rather than followed and nested mount points may
  be traversed); `--allow-special-file` also permits selected FIFO/socket/device entries
  (identity-verified unlink). Without the corresponding flag, recorded/missing/
  non-empty-directory/special-file/unreadable selections abort all changes;
  supports `--dry-run`, leaves install state, recorded targets, unselected
  entries, and link targets untouched, verifies backup identity and rolls back
  best-effort on pre-deletion failure; no network/API token,
  automatic/wildcard/unflagged recursive directory/special-file deletion,
  file/symlink content reads, metadata re-auth, or crash-atomic transaction
- `registry-operator tuf prune-installed-targets --install-state <file> --output-dir <dir> --target-path <path> [--target-path <path> ...] [--max-bytes <n>] [--dry-run]`
  — local bounded pruning of explicitly selected recorded installed targets:
  verifies selected files (regular-file/no-follow/bounded reads/length/SHA-256,
  missing allowed as state-only removal), aborts all changes on any file
  failure, stages/commits state and verified file backups with a durable
  write-ahead prune transaction journal (automatic rollback/roll-forward
  recovery on the next invocation for the same install state/output directory;
  dry-run refuses to mutate a pending journal), supports `--dry-run`; no
  network/API token, never scans or deletes unrecorded files, no
  metadata/signature re-auth
- `registry-operator verify lock [--strict]` — the fail-closed `signet.lock`
  doctor: missing/revoked/envelope-drift/artifact-drift/expired pins fail
  (non-zero exit, machine-readable report); deprecated and newer-active
  versions warn (`--strict` escalates warnings and requires `verified`)
- `registry-operator lock (--skill <key>[@<v>] | --agent <key>[@<v>])` —
  write/update `signet.lock` pins (upsert by key; other pins preserved)
- `registry-operator pull <target> --out <dir>` — materialize verified
  bytes: revocation, frozen-envelope digest, detached signatures, and every
  artifact re-hash are checked before anything is written; outputs the
  artifacts, the exact frozen `envelope.json`, and a `manifest.json`.
  Repeated pulls reuse locally re-hashed unchanged artifacts via conditional
  `If-None-Match` GETs (recorded as `reused: true`), and refetch when the local
  copy is missing or corrupt
- `registry-operator ontology current` — list operator-approved current
  ontology declarations (read-only, anonymous)
- `registry-operator ontology drift --base-ontology-version <v> [--target-ontology-version <v>]`
  — advisory ontology drift report between two packages or a package and
  operator-current
- `registry-operator ontology impact [--ontology-kind skill_area|registry_shape] [--lifecycle certified|deprecated|all] [--entity-type skill|agent|all] [--base-ontology-version <v>] [--limit 1..200] [--offset >=0]`
  — read-only `skill_area` (default) or `registry_shape` ontology recertification impact queue
- `registry-operator ontology report-impact [--ontology-kind skill_area|registry_shape] --publication-urn <urn> --validation-report-artifact-urn <urn> [--target-ontology-version <v>]`
  — read-only advisory impact of operator-current (or an explicit target
  ontology of the requested kind, default `skill_area`) on one selected
  published or lifecycle-deprecated validation report
- `registry-operator ontology report-impact --latest [--ontology-kind skill_area|registry_shape] [--target-ontology-version <v>] [--entity-type skill|agent|all] [--limit 1..200] [--offset >=0]`
  — read-only deterministic latest strict validation-report selection per
  lifecycle-published version (explicit `complete`/`truncated`/`concurrent_modification`/`not_evaluated`
  status with truncation metadata and no partial latest claims; `--latest`
  cannot be combined with explicit URN flags)
- `registry-operator attention [--category trust_roots|recertification|ontology|reviews|advisories|transparency] [--severity critical|warning|info] [--expiring-within-days 1..365]`
  — read-only operator attention inbox (`GET /v1/attention`)
- `registry-operator recertification queue [--state due|approaching|all] [--entity-type skill|agent|all] [--limit 1..200] [--offset >=0]`
  — read-only freshness-derived recertification queue (`GET /v1/recertification/queue`)
- `registry-operator revalidation jobs`
  — read-only list of durable revalidation/recertification jobs (`GET /v1/revalidation-jobs`)
- `registry-operator revalidation job --job-id <id>`
  — read-only inspection of one revalidation/recertification job (`GET /v1/revalidation-jobs/{jobId}`)
- `registry-operator trust-root keys [--limit 1..500] [--offset >=0]`
  — read-only list of trusted public keys (`GET /v1/public-keys`)
- `registry-operator trust-root key --key-ref <ref>`
  — read-only trusted public-key detail with linked artifact references
  (`GET /v1/public-keys/{keyRef}`; missing keys fail with
  `PUBLIC_KEY_NOT_FOUND`)
- `registry-operator trust-root posture [--expiring-within-days 1..365]`
  — read-only trust-root rotation posture: key windows, rotation chain
  links/evidence, and the expiring/expired/revoked/superseded attention list
  (`GET /v1/public-keys/trust-root-posture`)
- `registry-operator transparency coverage [--include-scoring]`
  — read-only trust-aware cross-log witness coverage from currently-trusted
  cryptographic evidence (`GET /v1/transparency-logs/witness/coverage`; trust
  status shown for revoked/untrusted entries; optional advisory scoring)
- `registry-operator transparency comparison`
  — read-only governance-log/companion-log anchoring comparison
  (`GET /v1/governance-log/transparency-comparison`)
- `registry-operator advisories list [--limit <n>] [--offset >=0]`
  — read-only list of recorded threat-intel advisories (`GET /v1/advisories`)
- `registry-operator advisories get --advisory-id <id>`
  — read-only advisory detail with matched publications/outcomes
  (`GET /v1/advisories/{advisoryId}`)
- `registry-operator policy-packages list`
  — read-only list of registered policy packages with normalized gates
  (`GET /v1/policy-packages`)
- `registry-operator policy-packages get --policy-version <version>`
  — read-only policy package detail (`GET /v1/policy-packages/{policyVersion}`)
- `registry-operator policy-packages simulate --policy-version <version> --publication-urn <urn> [--publication-urn <urn> ...] --api-token <token>`
  — dry-run a registered policy against 1–25 publication URNs
  (`POST /v1/policy-packages/{policyVersion}/simulate`; per-target verdicts
  and SHACL violations with zero lifecycle side effects; requires
  `policies:write`, missing policies fail with `POLICY_PACKAGE_NOT_FOUND`)
- `registry-operator ontology-packages list`
  — read-only list of registered ontology packages with lineage and canonical
  RDF digests (`GET /v1/ontology-packages`)
- `registry-operator ontology-packages get --ontology-version <version>`
  — read-only ontology package detail
  (`GET /v1/ontology-packages/{ontologyVersion}`)
- `registry-operator de-facto-terms list [--status candidate|promoted|rejected]`
  — read-only de facto vocabulary terms (`GET /v1/de-facto-terms`)
- `registry-operator de-facto-terms analysis [--ontology-version <version>] [--origin draft_validation|runtime_observation|all] [--since <iso>] [--until <iso>] [--window-days 1..365]`
  — read-only advisory analysis including bounded runtime observations
  (`GET /v1/de-facto-terms/analysis`)
- `registry-operator usage-signals get (--publication-urn <urn> | --artifact-sha256 <hex>)`
  — read-only aggregate deployment-local usage counts/timestamps for exactly
  one target (`GET /v1/usage-signals`; `usage: null` when unrecorded)
- `registry-operator usage-feedback get --publication-urn <urn> [--window-days 30|90]`
  — read-only advisory consumer reliability summary
  (`GET /v1/usage-feedback`; missing versions fail with
  `USAGE_FEEDBACK_PUBLICATION_NOT_FOUND`)
- `registry-operator reviews pending`
  — read-only pending human-review queue (`GET /v1/reviews/pending`)
- `registry-operator gate-hints get (--skill <key> | --agent <key>) --version <n>`
  — read-only non-throwing publish/certify gate mirror
  (`GET .../versions/{version}/gate-hints`)
- `registry-operator events list [--event-type <type>] [--publication-urn <urn>] [--logical-key <key>] [--since <iso>] [--until <iso>] [--after-position >=0] [--limit 1..200]`
  — read-only governance event feed (`GET /v1/events`; newest-first, or
  ascending with `--after-position`; no writes and no SSE stream)
- `registry-operator webhooks list [--limit 1..200] [--offset >=0] --api-token <token>`
  / `registry-operator webhooks get --subscription-id <id> --api-token <token>`
  / `registry-operator webhooks deliveries --subscription-id <id> [--limit 1..200] [--offset >=0] --api-token <token>`
  — authenticated, GET-only webhook subscription/cursor and durable delivery
  history inspection (`GET /v1/webhook-subscriptions`,
  `/v1/webhook-subscriptions/{subscription_id}`,
  `/v1/webhook-subscriptions/{subscription_id}/deliveries`; no secrets or
  mutations)
- `registry-operator tasks list [--operation <name>] [--skill-key <key>] [--agent-key <key>] [--limit 1..200] [--offset >=0]`
  — read-only lifecycle task list (`GET /v1/tasks`)
- `registry-operator tasks get --task-urn <urn>`
  — read-only task detail with actors/roles and used evidence
  (`GET /v1/tasks/{taskUrn}`)
- `registry-operator time-aware commits|refs|tags|workspaces list|get`
  — read-only time-aware commit/ref/tag/workspace summaries and navigation
  details (`GET /v1/time-aware/commits`, `/commits/{commitId}`, `/refs`,
  `/refs/{refName}`, `/tags`, `/tags/{tagName}`, `/workspaces`,
  `/workspaces/{workspaceId}`; optional `--valid-at`/`--transaction-as-of`
  filters and commit/base-commit filters)
- `registry-operator time-aware commits ancestry --commit-id <id> [--max-depth <1..25>] [--max-nodes <1..500>] [--valid-at <iso>] [--transaction-as-of <iso>]`
  — read-only bounded commit ancestry graph (`GET
  /v1/time-aware/commits/{commitId}/ancestry`; deterministic breadth-first
  ancestors/edges with truncation reporting)
- `registry-operator time-aware commits descendants --commit-id <id> [--max-depth <1..25>] [--max-nodes <1..500>] [--valid-at <iso>] [--transaction-as-of <iso>]`
  — read-only bounded commit descendants graph (`GET
  /v1/time-aware/commits/{commitId}/descendants`; deterministic breadth-first
  reverse-lineage descendants/child edges with truncation reporting)
- `registry-operator time-aware commits merge-base --commit-id <id> --other-commit-id <id> [--max-depth <1..25>] [--max-nodes <1..500>] [--valid-at <iso>] [--transaction-as-of <iso>]`
  — read-only bounded commit merge-base query (`GET
  /v1/time-aware/commits/{commitId}/merge-base?other_commit_id=<id>`;
  deterministic lowest common ancestors with per-side depths and truncation)
- `registry-operator time-aware commits range --commit-id <id> --base-commit-id <id> [--max-depth <1..25>] [--max-nodes <1..500>] [--valid-at <iso>] [--transaction-as-of <iso>]`
  — read-only bounded commit range query (`GET
  /v1/time-aware/commits/{commitId}/range?base_commit_id=<id>`;
  deterministic breadth-first commits reachable from the commit excluding the
  base closure, with depths and truncation reporting)
- `registry-operator time-aware timeline get [--pointer-kind ref|workspace] [--pointer-name <name>] [--author <name>] [--since <iso>] [--until <iso>] [--valid-at <iso>] [--transaction-as-of <iso>] [--limit 1..200] [--offset >=0]`
  — read-only bounded pointer activity timeline (`GET /v1/time-aware/timeline`;
  newest-first ref/workspace pointer history entries with optional exact
  filters, inclusive recorded-at bounds, temporal visibility, and limit/offset
  pagination)
- `registry-operator time-aware refs history --ref-name <name> [--valid-at <iso>] [--transaction-as-of <iso>]`
  — read-only version-sorted append-only ref pointer history
  (`GET /v1/time-aware/refs/{refName}/history`; ref moves remain API-only writes)
- `registry-operator time-aware workspaces history --workspace-id <id> [--valid-at <iso>] [--transaction-as-of <iso>]`
  — read-only version-sorted append-only workspace lifecycle history
  (`GET /v1/time-aware/workspaces/{workspaceId}/history`; workspace lifecycle
  transitions remain API-only writes)
- `registry-operator time-aware manifests|retention-roots|gc-jobs list`,
  `manifests get --manifest-id <id>`, `gc-jobs get --job-id <id>`,
  `gc-jobs executions --job-id <id>`,
  `gc-jobs reclamation-preview --job-id <id>`,
  `gc-jobs reclamations --job-id <id>`,
  `gc-jobs reclamation-approvals --job-id <id>`, and
  `retention-roots analysis|gc-plan --root-id <id>`
  — read-only manifest/retention-root/GC-job lists and manifest/GC job details,
  GC execution history, GC reclamation preview and immutable reclamation
  attempt history, retention reachability analysis, and GC plan preview
  (`GET /v1/time-aware/manifests`, `/manifests/{manifestId}`,
  `/retention-roots`, `/retention-roots/{rootId}/analysis`,
  `/retention-roots/{rootId}/gc-plan`, `/gc-jobs`, `/gc-jobs/{jobId}`,
  `/gc-jobs/{jobId}/executions`, `/gc-jobs/{jobId}/reclamation-preview`,
  `/gc-jobs/{jobId}/reclamations`, `/gc-jobs/{jobId}/reclamation-approvals`;
  no job execution, replanning, approval recording, reclamation execution, or
  writes)
- `registry-operator graph subgraph --root-urn <urn> [--depth 1..5]`
  — read-only bounded graph subgraph rooted at a URN
  (`GET /v1/graph/subgraph`; operator-only webhook/usage-feedback entities
  excluded; missing roots fail with `GRAPH_ROOT_NOT_FOUND`)
- `registry-operator governance-log state`
  — read-only internal governance Merkle log state (`GET /v1/governance-log`)
- `registry-operator governance-log proof --leaf-index <n>`
  — read-only RFC 6962 inclusion proof for one governance log leaf
  (`GET /v1/governance-log/proofs/{leafIndex}`)
- `registry-operator governance-log replay`
  — read-only governance log replay/root check
  (`GET /v1/governance-log/replay`)
- `registry-operator transparency logs [--limit 1..500] [--offset >=0]`
  — read-only transparency log list (`GET /v1/transparency-logs`)
- `registry-operator transparency log --log-id <id>`
  — read-only transparency log details (`GET /v1/transparency-logs/{logId}`)
- `registry-operator transparency log-verification --log-id <id>`
  — read-only transparency log verification verdict including read-time
  `checkpoint_chain` analysis, per-source observation provenance, and
  split-view forensics summary (`GET /v1/transparency-logs/{logId}/verification`)
- `registry-operator transparency log-timeline --log-id <id>`
  — read-only transparency log timeline
  (`GET /v1/transparency-logs/{logId}/timeline`)
- `registry-operator tuf status --repository-id <id>` — read-only TUF
  root/targets/snapshot/timestamp/mirrors/delegated validity posture
- `registry-operator tuf metadata --repository-id <id> --role root|targets|snapshot|timestamp|mirrors [--version <n>] [--role-name <delegated-role>]`
  — digest-verified TUF metadata document (latest or explicit version;
  delegated targets use `--role targets --role-name <role>`)
- `registry-operator tuf target-content --repository-id <id> --target-path <path>`
  — current signed target JSON document after local `Content-Digest`
  verification (pretty-printed JSON output)
- `registry-operator tuf verify-target --repository-id <id> --target-path <path>`
  — read-only target publication/artifact verdict (exits non-zero when invalid)
- `registry-operator tuf client-state get|put|clear --repository-id <id> --api-token <token> ...`
  — authenticated per-principal remote client-state custody (get optionally
  writes a validated local state file with `--output`; put validates `--state`
  with optional `--expected-revision`; clear requires `--expected-revision`;
  writes require `tuf:write`; state is owner-scoped pointer custody, not secret
  storage)
- `registry-operator verify okta-config`
- `registry-operator verify browser-session`
- `registry-operator sign keyless` — sign-then-publish in CI (Fulcio via
  OIDC; optional Rekor upload)
- `registry-operator sign provenance-keyless` — keyless provenance signing
  in CI: prepare pins the canonical export digest, the exact N-Quads bytes
  are re-hashed locally and signed via Fulcio, and the bundle is attached
  with the prepared record (fail-closed if the trail grew in between)
- `registry-operator sign gc-approval-keyless --job-id <id> --author <actor>
  --decision approved|rejected --expected-execution-version <n>
  --expected-plan-digest <sha256> --api-token <token> [--note <text>]` —
  sign the canonical GC reclamation approval payload via Fulcio and submit
  the approval decision with `signature: { keyless_bundle }`
- `registry-operator bootstrap test`

### Ontology governance reads

`ontology` commands are read-only, anonymous GET queries against `service/api`
(no API token required; Cloudflare Access service-token headers are applied
when configured via env or `--cf-access-client-id`/`--cf-access-client-secret`).
Every command prints pretty-printed JSON to stdout. Results are advisory: they
never mutate current declarations, trigger recertification, or gate
publications.

```bash
registry-operator ontology current

registry-operator ontology drift \
  --base-ontology-version ontology:skill-area:v1 \
  --target-ontology-version ontology:skill-area:v2

registry-operator ontology impact \
  --ontology-kind registry_shape \
  --lifecycle certified --entity-type skill --limit 25 --offset 0

registry-operator ontology report-impact \
  --publication-urn urn:sg:skill-version:skill:demo@v2 \
  --validation-report-artifact-urn urn:sg:artifact:sha256:<64-hex>

registry-operator ontology report-impact --latest \
  --ontology-kind registry_shape --entity-type skill --limit 25 --offset 0
```

### Operator attention inbox

`registry-operator attention` calls `GET /v1/attention` read-only and
anonymously (no API token required; Cloudflare Access service-token headers
are applied when configured via env or `--cf-access-client-id`/
`--cf-access-client-secret`). It prints the full response as pretty JSON and
never writes or triggers lifecycle actions. Unspecified filters are omitted so
the server applies its defaults.

```bash
registry-operator attention

registry-operator attention --category ontology --severity warning

registry-operator attention --expiring-within-days 30
```

Filters: `--category` (`trust_roots` | `recertification` | `ontology` |
`reviews` | `advisories` | `transparency`), `--severity` (`critical` |
`warning` | `info`), and `--expiring-within-days` (integer 1..365, forwarded
to the trust-root posture window).

### Recertification queue and revalidation jobs

`registry-operator recertification queue` and
`registry-operator revalidation jobs|job` wrap the anonymous read-only
`GET /v1/recertification/queue` and `/v1/revalidation-jobs` endpoints
(Cloudflare Access headers applied when configured, JSON stdout, no writes or
job execution). Queue filters are validated locally (`--state`
`due`/`approaching`/`all`, `--entity-type` `skill`/`agent`/`all`, `--limit`
1..200, `--offset` >=0). Job inspection returns recorded properties as-is,
including queue-scoped jobs and explicit `scope: "ontology_impact"` jobs
(`ontology_kind`, optional `base_ontology_version`, current-ontology execution
evidence, and per-candidate drift results in the referenced evidence artifact).
Missing jobs fail with the API's `REVALIDATION_JOB_NOT_FOUND` error.

```bash
registry-operator recertification queue --state due --entity-type skill

registry-operator revalidation jobs

registry-operator revalidation job --job-id job-1
```

### Artifact retention

`registry-operator artifact retention` wraps the anonymous read-only
`GET /v1/artifacts/{sha256}/retention` endpoint (Cloudflare Access headers
applied when configured, JSON stdout, no writes). Provide exactly one of
`--sha256` (64 lowercase hex) or `--artifact-urn`; both are validated locally
before any request. The report returns `sha256`, `present`, `object_lock`
(`{mode, retain_until, legal_hold}` or null on backends that cannot report
Object Lock), and `immutability_enforced`. Missing artifacts fail with the
API's `ARTIFACT_NOT_FOUND` error.

```bash
registry-operator artifact retention --sha256 <64-hex-sha256>

registry-operator artifact retention --artifact-urn urn:sg:artifact:sha256:<64-hex-sha256>
```

### Version history reads

`registry-operator skill-versions list|get|active` and
`registry-operator agent-versions list|active` wrap the anonymous read-only
`GET /v1/skills/{skillKey}/versions`, `/versions/{version}`, `/active`,
`GET /v1/agents/{agentKey}/versions`, and `/active` endpoints (Cloudflare
Access headers applied when configured, JSON stdout, no writes). Keys and
versions are validated locally before any request; lists are chronological
(version ascending) with linked artifacts, upstream versions or linked skills,
governance artifacts, and optional freshness. Missing exact/active versions
surface `SKILL_VERSION_NOT_FOUND`/`SKILL_ACTIVE_VERSION_NOT_FOUND`/
`AGENT_ACTIVE_VERSION_NOT_FOUND`.

```bash
registry-operator skill-versions list --skill-key skill:demo

registry-operator skill-versions get --skill-key skill:demo --version 2

registry-operator skill-versions active --skill-key skill:demo

registry-operator agent-versions list --agent-key agent:demo

registry-operator agent-versions active --agent-key agent:demo
```

### Time-aware reads

`registry-operator time-aware commits|refs|tags|workspaces`, `refs history`,
`workspaces history`, `manifests`, `retention-roots`, and `gc-jobs` wrap the
anonymous read-only
`GET /v1/time-aware/*` management GETs (Cloudflare Access headers applied when
configured, JSON stdout, no writes). Optional temporal filters `--valid-at`
and `--transaction-as-of` are validated locally as ISO-like datetimes and apply
to both list and detail reads (pointer lists/details honor first-class pointer
metadata + target/base commit visibility);
`refs list`/`tags list` accept `--commit-urn`, and `workspaces list` accepts
`--base-commit-urn`. Detail/analysis commands require their exact identifier
(`--commit-id`, `--ref-name`, `--tag-name`, `--workspace-id`, `--root-id`,
`--manifest-id`, `--job-id`); identifiers/URNs are capped at 500 characters and
temporal values at 100 characters locally.
Missing entities surface the API's `COMMIT_NOT_FOUND`/`REF_NOT_FOUND`/
`TAG_NOT_FOUND`/`WORKSPACE_NOT_FOUND`/`RETENTION_ROOT_NOT_FOUND`/
`ARTIFACT_MANIFEST_NOT_FOUND`/`GC_JOB_NOT_FOUND` errors; corrupted GC
reclamation state surfaces `GC_JOB_RECLAMATION_CONFLICT`. No creation, job
execution, replanning, reclamation execution, ref-move, workspace-transition,
or draft-workspace writes are exposed.

```bash
registry-operator time-aware commits list --valid-at 2026-03-03T00:00:00Z

registry-operator time-aware commits get --commit-id c1 --transaction-as-of 2026-03-10T00:00:00Z

registry-operator time-aware refs list --commit-urn urn:sg:commit:c1

registry-operator time-aware refs get --ref-name main --valid-at 2026-03-03T00:00:00Z
registry-operator time-aware refs history --ref-name main

registry-operator time-aware tags get --tag-name release-1 --transaction-as-of 2026-03-10T00:00:00Z

registry-operator time-aware workspaces get --workspace-id team-alpha --valid-at 2026-03-03T00:00:00Z
registry-operator time-aware workspaces history --workspace-id team-alpha

registry-operator time-aware manifests list

registry-operator time-aware manifests get --manifest-id manifest-1

registry-operator time-aware retention-roots list

registry-operator time-aware retention-roots analysis --root-id root-1

registry-operator time-aware retention-roots gc-plan --root-id root-1

registry-operator time-aware gc-jobs list

registry-operator time-aware gc-jobs get --job-id job-1
registry-operator time-aware gc-jobs executions --job-id job-1
registry-operator time-aware gc-jobs reclamation-preview --job-id job-1
registry-operator time-aware gc-jobs reclamations --job-id job-1
registry-operator time-aware gc-jobs reclamation-approvals --job-id job-1

registry-operator sign gc-approval-keyless \
  --job-id job-1 --author approver --decision approved \
  --expected-execution-version 1 --expected-plan-digest <64-hex> \
  --api-token "$REGISTRY_API_TOKEN"
```

### Trusted public-key records

`registry-operator trust-root keys` and `registry-operator trust-root key`
wrap the anonymous read-only `GET /v1/public-keys` and
`GET /v1/public-keys/{keyRef}` endpoints (Cloudflare Access headers applied
when configured, JSON stdout, no writes). The list accepts `--limit` 1..500
and `--offset` >=0; the detail returns the public key graph node and linked
artifact references, and missing keys fail explicitly with
`PUBLIC_KEY_NOT_FOUND`.

```bash
registry-operator trust-root keys --limit 25 --offset 0

registry-operator trust-root key --key-ref kms://keys/team-1
```

### Trust-root rotation posture

`registry-operator trust-root posture` wraps the anonymous read-only
`GET /v1/public-keys/trust-root-posture` endpoint (Cloudflare Access headers
applied when configured, JSON stdout, no writes). It reports key windows,
supersession chain links and rotation evidence, and the
expiring/expired/revoked/superseded-without-successor attention list.

```bash
registry-operator trust-root posture

registry-operator trust-root posture --expiring-within-days 7
```

### Witness coverage

`registry-operator transparency coverage` wraps the anonymous read-only
`GET /v1/transparency-logs/witness/coverage` endpoint (Cloudflare Access
headers applied when configured, JSON stdout, no writes). It reports
per-witness per-log and total checkpoints witnessed from currently-trusted
cryptographic evidence, last-witnessed recency, cross-log witness totals, and
witness/log trust status (revoked/untrusted entries contribute zero counts).
Passing `--include-scoring` adds advisory deterministic trust scoring derived
from trusted evidence (components, weights, evidence); nothing in validation,
quorum, or gating reads it.

```bash
registry-operator transparency coverage

registry-operator transparency coverage --include-scoring
```

### Governance transparency comparison

`registry-operator transparency comparison` wraps the anonymous read-only
`GET /v1/governance-log/transparency-comparison` endpoint (Cloudflare Access
headers applied when configured, JSON stdout, no writes). It reports
`consistent`, `companion_empty`, or `divergent` anchoring of the internal
governance Merkle log in the companion transparency log, and exits non-zero
when the companion log is not configured (print-side message carries the API
error; the structured error code is `TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED`).

```bash
registry-operator transparency comparison
```

### Advisory record reads

`registry-operator advisories list|get` wrap the anonymous read-only
`GET /v1/advisories` and `/v1/advisories/{advisoryId}` endpoints (Cloudflare
Access headers applied when configured, JSON stdout, no writes). `list` accepts
optional positive `--limit` and non-negative `--offset`; `get` requires a
1-200 character `--advisory-id`. Missing advisories fail with the API's
`ADVISORY_NOT_FOUND` error.

```bash
registry-operator advisories list --limit 10

registry-operator advisories get --advisory-id GHSA-test-0001
```

### Policy and ontology package reads

`registry-operator policy-packages list|get` and
`registry-operator ontology-packages list|get` wrap the anonymous read-only
`GET /v1/policy-packages`, `/v1/policy-packages/{policyVersion}`,
`GET /v1/ontology-packages`, and `/v1/ontology-packages/{ontologyVersion}`
endpoints (Cloudflare Access headers applied when configured, JSON stdout, no
writes). Lists are sorted by version; detail commands require a 1-200
character `--policy-version` or `--ontology-version`. Missing packages fail
with the API's `POLICY_PACKAGE_NOT_FOUND` / `ONTOLOGY_PACKAGE_NOT_FOUND`
errors. Package creation remains API-only; these reads execute no gates,
infer no current ontology, and trigger no recertification.

`registry-operator policy-packages simulate` dry-runs one exact registered
policy against 1–25 `--publication-urn` values through
`POST /v1/policy-packages/{policyVersion}/simulate` (requires
`--api-token` with `policies:write`; local bounds validation; JSON stdout).
It returns per-target `found`/`conforms`/`failures`/SHACL `violations` and
policy layer resolution with zero lifecycle side effects; missing policies
fail with `POLICY_PACKAGE_NOT_FOUND` and malformed/missing targets are
reported per target.

```bash
registry-operator policy-packages list

registry-operator policy-packages get --policy-version policy/v1

registry-operator policy-packages simulate \
  --policy-version policy/v1 \
  --publication-urn urn:sg:skill-version:skill:demo@v1 \
  --api-token "$API_TOKEN"

registry-operator ontology-packages list

registry-operator ontology-packages get --ontology-version skill-area/v1
```

### De facto vocabulary reads

`registry-operator de-facto-terms list` and
`registry-operator de-facto-terms analysis` wrap the anonymous read-only
`GET /v1/de-facto-terms` and `GET /v1/de-facto-terms/analysis` endpoints
(Cloudflare Access headers applied when configured, JSON stdout, no writes).
`list` accepts an optional exact `--status candidate|promoted|rejected`;
`analysis` accepts optional 1-200 character `--ontology-version`,
`--origin draft_validation|runtime_observation|all`, parseable
`--since`/`--until` timestamps (≤100 chars, ordered), and
`--window-days 1..365` filters. These reads never record candidates, review
or promote terms, mutate ontologies, or write state (runtime observation
ingestion is API-only via `POST /v1/de-facto-terms/observations`).

```bash
registry-operator de-facto-terms list --status promoted

registry-operator de-facto-terms analysis --ontology-version skill-area/v1
```

### Usage signal and reliability feedback reads

`registry-operator usage-signals get` and
`registry-operator usage-feedback get` wrap the anonymous read-only
`GET /v1/usage-signals` and `GET /v1/usage-feedback` endpoints (Cloudflare
Access headers applied when configured, JSON stdout, no writes). Usage signal
reads require exactly one of `--publication-urn` or `--artifact-sha256`
(64 hex characters) and return aggregate counts/timestamps only (never
identities; `usage: null` when unrecorded). Feedback reads require a 1-500
character `--publication-urn` and optional `--window-days` (30 or 90); missing
exact versions fail with the API's `USAGE_FEEDBACK_PUBLICATION_NOT_FOUND`
error. Feedback summaries stay advisory and never affect trust ranking,
freshness, gates, or recertification.

```bash
registry-operator usage-signals get --publication-urn urn:sg:skill-version:skill:demo@v1

registry-operator usage-signals get --artifact-sha256 <64-hex>

registry-operator usage-feedback get --publication-urn urn:sg:skill-version:skill:demo@v1 --window-days 90
```

### Gate hint reads

`registry-operator gate-hints get` wraps the anonymous read-only
`GET /v1/skills/{skillKey}/versions/{version}/gate-hints` and
`GET /v1/agents/{agentKey}/versions/{version}/gate-hints` endpoints
(Cloudflare Access headers applied when configured, JSON stdout, no writes).
Exactly one of `--skill` or `--agent` (1-200 IRI-safe characters) and a
positive integer `--version` are required and validated locally. The
non-throwing mirror reports bound-policy gate applicability, satisfaction, and
reasons plus `would_publish`/`would_certify`; missing versions fail with the
API's `SKILL_VERSION_NOT_FOUND`/`AGENT_VERSION_NOT_FOUND` error. It never
publishes, certifies, executes gates, or writes state.

```bash
registry-operator gate-hints get --skill skill:demo --version 1

registry-operator gate-hints get --agent agent:demo --version 2
```

### Pending review queue reads

`registry-operator reviews pending` wraps the anonymous read-only
`GET /v1/reviews/pending` endpoint (Cloudflare Access headers applied when
configured, JSON stdout, no writes). It lists validated/published versions
whose review status is not approved, sorted by publication URN, with entity
type, logical key, lifecycle/review status, and optional policy version.
Reading the queue never decides reviews, changes lifecycle state, evaluates
policy gates, or writes state.

```bash
registry-operator reviews pending
```

### Governance event feed reads

`registry-operator events list` wraps the anonymous read-only `GET /v1/events`
endpoint (Cloudflare Access headers applied when configured, JSON stdout, no
writes). It returns lifecycle governance events newest-first, or ascending
with `--after-position`; optional exact `--event-type`, `--publication-urn`,
and `--logical-key` filters, inclusive `--since`/`--until` bounds on
newest-first reads (not applied with `--after-position`), and `--limit`
(1..200) are validated locally. The `/v1/events/stream` SSE feed remains
API-only.

```bash
registry-operator events list --event-type publish --limit 10

registry-operator events list --after-position 42 --limit 50
```

### Webhook delivery inspection

`registry-operator webhooks list|get|deliveries` wrap the authenticated
GET-only webhook inspection routes
(`GET /v1/webhook-subscriptions`, `/v1/webhook-subscriptions/{subscription_id}`,
and `/v1/webhook-subscriptions/{subscription_id}/deliveries`; Cloudflare Access
headers applied when configured, JSON stdout, no mutations). `--api-token` is
required (the routes are operator-sensitive and require an authenticated
principal), `--subscription-id` is validated locally as 1–64 characters, and
`--limit`/`--offset` are validated locally (1–200 and >=0). Returns
subscription configuration/cursors and durable delivery generations/attempt
status, never the HMAC signing secret; missing subscriptions fail with
`WEBHOOK_SUBSCRIPTION_NOT_FOUND`. MCP exposes no webhook tools.

```bash
registry-operator webhooks list --limit 25 --api-token "$API_TOKEN"

registry-operator webhooks get --subscription-id revocations --api-token "$API_TOKEN"

registry-operator webhooks deliveries --subscription-id revocations --limit 50 --offset 0 --api-token "$API_TOKEN"
```

### Task lineage reads

`registry-operator tasks list|get` wrap the anonymous read-only
`GET /v1/tasks` and `/v1/tasks/{taskUrn}` endpoints (Cloudflare Access headers
applied when configured, JSON stdout, no writes). List rows are lean (empty
lineage arrays) and accept exact `--operation`, `--skill-key`, and
`--agent-key` filters plus `--limit` (1..200) and `--offset` (>=0); detail
rows include actors/roles and used evidence. Missing tasks fail with the API's
`TASK_NOT_FOUND` error.

```bash
registry-operator tasks list --operation publish --limit 10

registry-operator tasks get --task-urn urn:sg:task:abc
```

### Graph subgraph reads

`registry-operator graph subgraph` wraps the anonymous read-only
`GET /v1/graph/subgraph` endpoint (Cloudflare Access headers applied when
configured, JSON stdout, no writes). `--root-urn` is required; `--depth` is
validated locally as an integer 1..5 and omitted by default so the API applies
its default depth of 3. The response is a deterministic sorted node/edge
projection rooted at the URN; operator-only webhook configuration/delivery and
usage-feedback entities and relation edges are excluded. Missing or
operator-only roots fail explicitly with `GRAPH_ROOT_NOT_FOUND`.

```bash
registry-operator graph subgraph --root-urn urn:sg:agent:cursor:demo

registry-operator graph subgraph --root-urn urn:sg:agent:cursor:demo --depth 2
```

### Governance log reads

`registry-operator governance-log state|proof|replay` wrap the anonymous
read-only `GET /v1/governance-log`, `/proofs/{leafIndex}`, and `/replay`
endpoints (Cloudflare Access headers applied when configured, JSON stdout, no
writes). `proof` validates `--leaf-index` locally as a non-negative integer;
missing leaves fail with the API's `GOVERNANCE_LOG_LEAF_NOT_FOUND` error.

```bash
registry-operator governance-log state

registry-operator governance-log proof --leaf-index 0

registry-operator governance-log replay
```

### Transparency log reads

`registry-operator transparency logs|log|log-verification|log-timeline` wrap
the anonymous read-only transparency log GETs (Cloudflare Access headers
applied when configured, JSON stdout, no writes). Log IDs are validated
locally as 1-500 characters; `logs` accepts optional integer `--limit`
(1..500) and `--offset` (>=0) pagination. Missing logs fail with the API's
`TRANSPARENCY_LOG_NOT_FOUND` error.

```bash
registry-operator transparency logs

registry-operator transparency logs --limit 10 --offset 0

registry-operator transparency log --log-id signet-governance-dev

registry-operator transparency log-verification --log-id signet-governance-dev

registry-operator transparency log-timeline --log-id signet-governance-dev
```

### TUF metadata reads

`registry-operator tuf ...` wraps the anonymous read-only TUF GETs (no API
token required; Cloudflare Access service-token headers are applied when
configured via env or `--cf-access-client-id`/`--cf-access-client-secret`).
Repository IDs, roles, versions, delegated role names (requires
`--role targets`), and canonical target paths (1-16 safe relative segments,
total at most 512 ASCII characters; nested path parameters are URL-encoded as
one segment) are validated locally before any request. Every command prints
JSON to stdout and never writes TUF metadata.

```bash
registry-operator tuf status --repository-id signet

registry-operator tuf metadata \
  --repository-id signet --role root

registry-operator tuf metadata \
  --repository-id signet --role targets --version 2

registry-operator tuf metadata \
  --repository-id signet --role targets --role-name skill-targets --version 1

registry-operator tuf metadata \
  --repository-id signet --role mirrors --version 1

registry-operator tuf target-content \
  --repository-id signet --target-path skill-demo-v1.json

registry-operator tuf verify-target \
  --repository-id signet --target-path skill-demo-v1.json
```

Metadata and target-content reads re-hash the exact returned bytes and fail
closed unless the response carries a matching `Content-Digest`. `verify-target`
prints the API verdict and exits non-zero when `valid` is false (for example
`TUF_PUBLICATION_REVOKED` or a missing/unverified publication). TUF
repository-metadata writes
(`bootstrap`/`root`/`targets`/`delegated`/`snapshot`/`timestamp`/`mirrors`)
remain API-only (authenticated client-state custody is available through `tuf
client-state` and `--remote-state`).

### Local TUF metadata verification and bounded mirror fetch

`registry-operator verify tuf-root`, `verify tuf-snapshot`,
`verify tuf-timestamp`, `verify tuf-targets`, `verify tuf-mirrors`, and
`verify tuf-client-state` verify local TUF metadata or persisted client state
offline (no API/MCP request or token). They re-use the bounded
`signet-root-targets-v1` parser/verifier and print a JSON verdict; failed
verification prints the verdict and exits non-zero. `verify tuf-client-state`
re-authenticates a persisted client state file against a pinned root digest and
full embedded metadata chain (state root context must match; no network/writes;
local `--state` files only). `verify tuf-mirrors`
verifies root-authorized
mirrors metadata against the pinned root digest, mirrors role threshold,
root binding, expiry bounds, and optional previous-mirrors progression/replay.
`registry-operator tuf fetch` verifies/selects mirror candidates and downloads
one resource to a local output file (no API/MCP token; bounded redirect
refusal, size/timeout caps, and optional expected length/SHA-256).
`registry-operator tuf update-root` verifies the pinned current root and runs
a bounded next-version root update chain through verified mirrors metadata:
consistent-snapshot roots fetch sequential `<n>.root.json` files until every
matching mirror returns 404 for the next version, legacy roots fetch
unversioned `root.json` once (identical digest = up to date; skipped versions
fail; when every mirror returns 400 or 404 a bounded fallback probes
`<version+1>.root.json` and continues versioned updates for legacy→consistent
transitions and lagging legacy clients; an unversioned root enabling
`consistent_snapshot` continues versioned updates and all-404 after an applied
fallback update ends the chain), and every step verifies dual thresholds,
version `+1`, strictly later expiry progression, and no consistent-snapshot
downgrade. It writes the final verified root atomically to
`--output` (current root bytes when up to date), bounds updates with
`--max-updates` (1..32, default 8) and one probe, rejects `--output` paths
resolving to `--root`, `--mirrors`, or `--previous-mirrors`, and does not
itself re-sync metadata or update client state after rotation; use
`registry-operator tuf refresh` to compose root update, reissued mirrors,
metadata sync, and new state.
`registry-operator tuf refresh` runs bounded client refresh across root
rotation under one shared timeout budget (`--max-updates` 1..32 default 8,
`--max-bytes`, `--timeout-ms`): bounded root update using the input mirrors,
then per applied root update auto-fetching the next-version reissued mirrors
document through the currently verified mirrors (or using `--updated-mirrors`
for only the final step, verified locally under the final root), verifying each
under its root with previous-mirrors progression, metadata sync under the
final root/mirrors, and new client state creation. Multi-root chains are
traversed when successive intermediate mirrors documents are reachable through
the preceding verified mirrors (consistent-snapshot versioned mirrors files or
legacy mirrors URLs serving each reissue); missing/invalid intermediate mirrors
fail closed, and a legacy `mirrors.json` serving only the latest version fails
closed. Optional
`--state <file>` loads/validates previous state before network (root context
must match `--root-sha256`, repository context must match `--repository-id`
when supplied, conflicts with `--previous-*`) and writes the new state;
otherwise use `--previous-*` progression inputs. `--root-output`,
`--mirrors-output`, and `--state` must not resolve to any input file
(`--root`, `--mirrors`, `--updated-mirrors`, `--previous-*` including
delegated-role files) or each other before network; metadata output paths are
checked for collisions with inputs and other outputs before writing. On
success final root (`--root-output`), final verified mirrors metadata
(`--mirrors-output`, required for the next CLI operation after rotation),
metadata documents (`--output-dir`), and optional state are committed together
in one journaled multi-file transaction (staged temps, rollback on failure,
automatic recovery on the next invocation for the same output paths);
fetch/verification failures log a byte-stripped summary and exit non-zero
without writing outputs; write failures log `write_error` and exit non-zero
without committing files. Summary
strips raw document bytes and inline state, reporting `root_output`,
`mirrors_output`, `output_dir`, and `state_file` when requested.
`registry-operator tuf update` composes bounded refresh across root rotation
with a verified target batch and optional install-state merge under one shared
timeout budget. It reuses the verified metadata produced by refresh (no second
metadata sync), requires 1..32 canonical `--target-path` flags, validates
optional `--install-state` before network (existing inventory is merged
preserving unrequested targets), rejects output/state/install-state/target
collisions (case-insensitively across full paths, including file/directory
prefix conflicts and existing-path/symlink aliases) with inputs and each other,
creates/journal missing parent directories below `--output-dir` for nested
target outputs after rejecting symlink/non-directory parents, and writes final
root, final verified mirrors, metadata documents, verified logical target
files, optional `--state`, and optional merged `--install-state` in one
journaled multi-file commit (staged temps, rollback on failure, automatic
recovery on the next invocation for the same output paths). Failures log a byte-stripped summary and exit non-zero without
writing outputs; `--remote-state --api-token <token>` stores client state via
authenticated custody after local commit (remote failures remain non-atomic
with local outputs, matching `tuf refresh`).
`registry-operator tuf fetch-targets` verifies metadata once, resolves 1..32
unique canonical target paths (1-16 safe relative segments, total at most 512
ASCII characters; case-insensitive exact and file/directory prefix collisions
rejected) before downloading any target, then downloads each target under one
shared timeout budget (bounds fetch attempts; per-target mirror selection/
verification crypto overhead outside fetch calls is not separately metered) and
stages logical `<target-path>` files (plus optional `--state` metadata cache and
`--install-state` inventory) into `--output-dir`/paths, creating/journaling
missing nested parent directories below `--output-dir` after rejecting symlink/
non-directory parents (removed on rollback), and committing only when every
target verifies in one journaled multi-file transaction (write-ahead journal,
rollback on failure, automatic recovery on the next invocation for the same
output paths). Failures log a byte-stripped summary and exit non-zero without writing
target files; output/state/install-state paths colliding (case-insensitively
across full paths, including file/directory prefix conflicts, or via
existing-path/symlink aliases) with any input file (`--root`, `--mirrors`,
`--previous-*` files), target outputs, or each other are rejected before
network. With `--install-state <file>`, an existing inventory is
loaded/validated before network (missing starts empty), merged with the
verified batch preserving unrequested entries, and committed in the same
journaled transaction with targets and optional `--state`; summary fields `install_state_file` and sorted
`install_state_targets` report the inventory, and post-verification merge
failures (for example repository mismatch) log `write_error` and exit non-zero
without committing files.
`registry-operator tuf sync-metadata` verifies the pinned root and runs bounded
verified metadata bundle sync, staging verified timestamp/snapshot/targets/
delegated documents to temporary files and renaming them into `--output-dir`
only after full verification success, in a journaled multi-file transaction
with rollback and automatic recovery on the next invocation for the same output
paths (no API/MCP token; one shared fetch timeout
budget; optional previous-metadata progression inputs or `--state <file>`
caller-managed local client state; does not delete unrelated/older files; no
client refresh across root rotation via `tuf refresh`; bounded multi-target
directory installation and target install inventory are available via
`tuf fetch-targets --install-state`, not `sync-metadata`; state parsing is
structural only and does not re-authenticate metadata signatures/root trust).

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

registry-operator verify tuf-targets \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --targets targets.json --snapshot snapshot.json --timestamp timestamp.json \
  --previous-snapshot snapshot-v1.json --previous-timestamp timestamp-v1.json

registry-operator verify tuf-targets \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --targets targets.json --snapshot snapshot.json --timestamp timestamp.json \
  --delegated-role skill-targets=skill-targets.json \
  --previous-delegated-role skill-targets=skill-targets-v1.json

registry-operator verify tuf-mirrors \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --mirrors mirrors.json --previous-mirrors mirrors-v1.json

registry-operator verify tuf-mirrors \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --mirrors mirrors.json --select-kind metadata --select-path 2.targets.json

registry-operator verify tuf-client-state \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --state ./tuf-state.json

registry-operator tuf fetch \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --mirrors mirrors.json --kind metadata --path 2.targets.json \
  --output 2.targets.json --sha256 <64-hex-sha256>

registry-operator tuf update-root \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --mirrors mirrors.json --output updated-root.json --max-updates 8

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

registry-operator tuf sync-metadata \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --mirrors mirrors.json --output-dir ./tuf-metadata \
  --state ./tuf-state.json

registry-operator tuf fetch-target \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --mirrors mirrors.json --target-path skill-publication.json \
  --output skill-publication.json --state ./tuf-state.json

registry-operator tuf fetch-targets \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --mirrors mirrors.json \
  --target-path alpha.json --target-path skill-beta.json \
  --output-dir ./installed-targets --state ./tuf-state.json \
  --install-state ./install-state.json

registry-operator tuf verify-installed-targets \
  --install-state ./install-state.json --output-dir ./installed-targets

registry-operator tuf scan-installed-targets \
  --install-state ./install-state.json --output-dir ./installed-targets

registry-operator tuf prune-installed-targets \
  --install-state ./install-state.json --output-dir ./installed-targets \
  --target-path skill-beta.json --dry-run
registry-operator tuf prune-installed-targets \
  --install-state ./install-state.json --output-dir ./installed-targets \
  --target-path skill-beta.json

# Explicitly delete named unrecorded regular files (state stays unchanged).
registry-operator tuf prune-unrecorded-targets \
  --install-state ./install-state.json --output-dir ./installed-targets \
  --target-path extra.json --dry-run
registry-operator tuf prune-unrecorded-targets \
  --install-state ./install-state.json --output-dir ./installed-targets \
  --target-path extra.json

# Explicitly delete named unrecorded entries (files, symlinks, empty dirs;
# including non-target-grammar names). Install state stays unchanged.
registry-operator tuf prune-unrecorded-entries \
  --install-state ./install-state.json --output-dir ./installed-targets \
  --entry "extra file.txt" --entry empty-dir --dry-run
registry-operator tuf prune-unrecorded-entries \
  --install-state ./install-state.json --output-dir ./installed-targets \
  --entry "extra file.txt" --entry empty-dir

# Extended explicit kinds require opt-in flags.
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

Every offline `verify tuf-*` command and every verified fetch/update/refresh
command (`tuf fetch|update-root|refresh|update|sync-metadata|fetch-target|fetch-targets`)
requires PQC-only thresholds by default: every role threshold—including both
old and new root thresholds during rotation—must be met by valid ML-DSA
(FIPS 204: ML-DSA-44/65/87) signatures alone. Classical signatures are still
verified and reported, but
they do not count toward a threshold; insufficient PQC fails closed with
`TUF_PQC_THRESHOLD_NOT_MET`. Pass `--allow-classical` (a valueless flag) only
as an explicit interoperability/testing opt-out for classical signatures.
`--require-pqc` is accepted as an explicit redundant enforcement flag and
cannot be combined with `--allow-classical`; value forms such as
`--require-pqc=true` or `--allow-classical=true` are usage errors.

`verify tuf-root` requires `--sha256` or `--previous-root` (or both). With
`--previous-root` it checks the previous root self-threshold, the new root
threshold, the previous root role's threshold over the new signed bytes,
version `+1`, non-shortened expiry, and no `consistent_snapshot` downgrade.
`verify tuf-snapshot` requires `--root-sha256` and checks root threshold/expiry,
the root-configured snapshot role, snapshot threshold/root binding/expiry
bounds, optional `--previous-snapshot` version `+1` progression, optional
`--targets` exact meta binding, and optional repeated
`--delegated-role <name>=<file>` snapshot meta bindings. `verify
tuf-timestamp` requires `--root-sha256` and checks root threshold/expiry, the
root-configured timestamp role, timestamp threshold/root binding/expiry
bounds, optional `--previous-timestamp` version `+1` progression, and optional
`--snapshot` exact meta binding and timestamp-within-snapshot expiry bound.
`verify tuf-targets` requires `--root-sha256` and checks root threshold/expiry,
targets threshold under the root's targets role/keys, exact root version/digest
binding, targets expiry within root expiry, and optional `--previous-targets`
version `+1`. For roots declaring snapshot/timestamp roles, `--snapshot` and
`--timestamp` are required and verify the full chain (plus optional
`--previous-snapshot`/`--previous-timestamp` version `+1` progression); missing
inputs fail closed. Repeat `--delegated-role <name>=<file>` for every active
delegated role; delegated documents are verified for `role_name`, root binding,
delegating threshold/expiry, nested delegations, and exact snapshot meta
bindings. Optional repeated `--previous-delegated-role <name>=<file>` inputs
require active delegated roles to advance by exactly one version or replay
identical bytes (otherwise `TUF_VERSION_ROLLBACK`) and report
`checks.delegated_version_progression_verified`; removed roles are ignored.
`verify tuf-mirrors` requires `--root`, `--root-sha256`, and `--mirrors`; it
verifies root threshold/expiry, the root-configured mirrors role, mirrors
threshold under the root role/keys, exact root version/digest binding, mirrors
expiry within the root, and optional `--previous-mirrors` version `+1` or
byte-identical replay (`TUF_VERSION_CONFLICT` for different same-version bytes;
`TUF_VERSION_ROLLBACK` for skipped or rollback versions). Optional
`--select-kind metadata|target --select-path <path>` (both required together)
returns ordered mirror candidates with constructed URLs and matched patterns
(patterns match the requested repository-layout path, including
hash-prefixed basename consistent-snapshot target layout; selection paths
allow 1-16 segments up to 300 characters each and total length at most 600
characters; mirror content patterns are capped at 600 characters and 16
segments),
failing with `TUF_MIRROR_SELECTION_INVALID` or `TUF_MIRROR_NOT_FOUND` when
invalid/no mirror matches; no fetch occurs. `verify tuf-client-state` requires
`--root`, `--root-sha256`, and `--state`; it parses/validates the persisted
client state, requires the root digest pin, matches the state root context
(`root_sha256`/`root_version`/`repository_id`/`consistent_snapshot`) to the
pinned root metadata, and runs full TUF chain verification over embedded
timestamp/snapshot/targets/delegated metadata. It prints a JSON verdict with
`checks` and the `chain` verdict, exits non-zero on failure, performs no
network calls or writes. Remote authenticated client-state custody is
available through `tuf client-state get|put|clear` and `--remote-state` on
`tuf sync-metadata`/`fetch-target`/`fetch-targets`/`refresh`/`update` (see the remote
state section below); local `--state` files remain caller-managed. `tuf fetch` requires `--root`,
`--root-sha256`, `--mirrors`, `--kind metadata|target`, `--path`, and
`--output`; it verifies/selects mirror candidates, fetches the resource with
redirect refusal, a shared timeout budget (`--timeout-ms`, 1..60000, default
10000), a byte cap (`--max-bytes`, 1..16777216, default 1048576), and optional
`--length`/`--sha256` verification, writing `--output` only on success. On
failure it logs the structured result and exits non-zero without modifying the
output file. The fetch helper does not verify TUF metadata signatures itself.
`tuf update-root` requires `--root`, `--root-sha256`, `--mirrors`, and
`--output`. It verifies the pinned current root and runs bounded verified root
update fetching with `--max-updates` (1..32, default 8), `--max-bytes`
(1..16777216, default 1048576), `--timeout-ms` (1..60000, default 10000,
shared across all attempts; selection/crypto overhead outside fetch calls is
not separately metered), and optional `--previous-mirrors`, `--repository-id`,
and `--now`. Consistent-snapshot roots fetch sequential version-prefixed
`<n>.root.json` files until every matching mirror returns HTTP 404 for the next
version; legacy roots fetch unversioned `root.json` once (same digest = up to
date; skipped versions fail) and fall back to probing `<version+1>.root.json`
when every matching mirror returns HTTP 400 or 404 (legacy→consistent
transition and lagging legacy clients). `--output` must not resolve to
`--root`, `--mirrors`, or `--previous-mirrors`. Unversioned roots that enable
`consistent_snapshot` continue versioned updates, and all-404 after at least
one applied fallback update ends the chain. Each applied update must verify
old-root/new-root thresholds, version `+1`, strictly later expiry progression,
and no consistent-snapshot downgrade. Success writes final verified root bytes
atomically to `--output` (current root bytes when up to date) and logs a
byte-stripped JSON summary (`reason: "updated"|"up_to_date"`, `root`,
`updates` entries including `consistent_snapshot`, `attempts`, `output`);
failure is all-or-nothing base root context
with empty `updates`, logs the summary, and exits non-zero without modifying
`--output`. Fetch/verification failures carry `failed_path`; pre-network
pinned-root/option failures do not. `TUF_ROOT_UPDATE_TIMEOUT` fires only when
the shared budget is exhausted before a fetch starts; an in-fetch timeout
propagates `TUF_MIRROR_FETCH_FAILED` with a `TUF_MIRROR_FETCH_TIMEOUT` attempt.
It does not itself re-sync metadata or update client state after root
rotation; `tuf refresh` composes root update, reissued mirrors verification,
metadata sync, and new state.
`tuf refresh` requires `--root`, `--root-sha256`, `--mirrors`,
`--root-output <file>`, `--mirrors-output <file>`, and `--output-dir <dir>`.
It runs bounded client refresh with shared `--timeout-ms` fetch-attempt
budget, `--max-updates` (1..32, default 8), and `--max-bytes` per document.
Optional `--updated-mirrors <file>` supplies final-root reissued mirrors
metadata (verified locally without a final mirrors fetch); intermediate root
mirrors documents are still auto-fetched/verified. Otherwise each applied root
update auto-fetches the next-version reissued mirrors document through the
currently verified mirrors and verifies it under its root before continuing.
Multi-root chains are traversed when successive intermediate mirrors documents
are reachable through the preceding verified mirrors; missing/invalid
intermediate mirrors fail closed. Optional `--state <file>`
reads/writes caller-managed client state (starting root context must match
`--root-sha256`, repository context must match `--repository-id` when
supplied; conflicts with `--previous-*`), or use `--previous-*` progression
flags. `--root-output`, `--mirrors-output`, and `--state` collisions with
input files or each other are rejected before network; metadata output path
collisions are rejected before writing. Success writes final root bytes to
`--root-output`, final verified mirrors metadata to `--mirrors-output`,
verified metadata documents with repository-layout filenames into
`--output-dir`, and optional new state to `--state` in one journaled
multi-file commit (staged temps, rollback on failure, automatic recovery on the
next invocation for the same output paths); failures log a byte-stripped
summary and exit non-zero without writing outputs (write failures add
`write_error`).
Summary reports `root_output`, `mirrors_output`, `output_dir`, and
`state_file` when requested, with raw bytes/inline state stripped.
`tuf fetch-target` requires `--root`, `--root-sha256`, `--mirrors`,
`--target-path`, and `--output`; it runs verified metadata sync and target
fetch with the same optional previous-metadata flags (or `--state <file>`),
`--max-bytes`/`--timeout-ms` bounds, writes verified target bytes atomically to
`--output` only on success, and logs a byte-stripped structured summary
(including metadata result) with non-zero exit on failure without modifying
`--output`. `tuf sync-metadata` requires `--root`, `--root-sha256`, `--mirrors`,
and `--output-dir`, fetches/verifies metadata in dependency order with
`--max-bytes` (1..16777216, default 1048576) and `--timeout-ms` (1..60000,
default 10000, shared across all document fetch attempts), and writes verified
documents to `--output-dir` using repository-layout filenames only on full
success. Write failures log the structured summary with `write_error`, clean up
staged files, and roll back files written/backed up by that run; unrelated or
older-generation files already in `--output-dir` are not deleted. On sync
failure it logs the structured result and exits non-zero without writing
metadata files.
`tuf fetch-targets` requires `--root`, `--root-sha256`, `--mirrors`, one or
more `--target-path <path>` (1..32 unique canonical multi-segment paths),
and `--output-dir <dir>`. It syncs/verifies metadata once, resolves all paths before
downloading any target, and downloads targets sequentially with signed
length/SHA-256 checks under one shared `--timeout-ms` fetch-attempt budget
(`--max-bytes` applies per document and target; mirror selection/verification
crypto overhead outside fetch calls is not separately metered and is incurred
per target). On full success it stages logical `<target-path>` files plus
optional `--state` metadata cache and `--install-state` inventory into
`--output-dir`/paths and commits them together in one journaled multi-file
transaction (rollback on failure, automatic recovery on the next invocation
for the same output paths); on failure it logs a byte-stripped summary (`targets` entries including partial
successes/failing entry, `failed_target_path`/`failed_path`; `write_error` on
write/state failure) and exits non-zero without writing target files or state.
Output/state/install-state paths resolving (including case-insensitive/
existing-path/symlink aliases) to any input file (`--root`, `--mirrors`,
`--previous-*` including delegated-role files), a target output path, or each
other are rejected before network. Signed target length above `--max-bytes` is
checked per target during the download loop (earlier targets may be
fetched/retained for diagnostics). `--install-state <file>` loads an existing
inventory before network (missing starts empty; invalid UTF-8/schema or
`repository_id` mismatch with `--repository-id` fails before network), merges
the verified batch with existing entries (preserving unrequested previously
recorded targets, replacing requested paths, rejecting repository mismatch and
case-insensitive conflicts, capped at 256 accumulated entries), and commits it
in the same journaled transaction with target files and optional `--state`; the summary reports
`install_state_file` and (only after a successful commit) `install_state_targets`
(summary ordering is lexicographic; serialized install-state maps follow each
SDK's deterministic key order, with TS integer-index-like keys using JavaScript
ordering). Other TUF actions reject `--install-state` as unsupported. Install
state is caller-managed local inventory with structural validation, optional
read-only installed-target verification via `tuf verify-installed-targets` (or
SDK `verifyTufInstallState`), read-only directory reconciliation via
`tuf scan-installed-targets`, explicit recorded-target pruning via
`tuf prune-installed-targets` (or SDK `pruneTufInstallState` for in-memory
state entries), explicit unrecorded regular-file pruning via
`tuf prune-unrecorded-targets`, and explicit unrecorded entry pruning via
`tuf prune-unrecorded-entries` (both never edit state): `fetch-targets`,
verification, and recorded-target pruning do not re-authenticate
metadata/signatures, authorize skipping metadata/target verification, delete
files, scan/reconcile unrecorded files (scanning is the separate read-only
command), or prune automatically.
`tuf verify-installed-targets` requires `--install-state <file>` and
`--output-dir <dir>` with optional `--max-bytes` (1..16777216, default 1048576).
It is local/read-only and writes nothing: it validates the install state
(missing/invalid state fails before target inspection without a target
summary), then verifies recorded targets one at a time in lexicographic path
order so only one per-file read buffer (`maxBytes + 1` bytes at most) is
retained. Each `<output-dir>/<target-path>` is checked with `lstat`, opened
read-only with no-follow/non-blocking flags where supported, re-checked with
`fstat`, and read through a bounded buffer. Reported statuses are `verified`,
`missing`, `length_mismatch`, `digest_mismatch`, `too_large`
(`TUF_INSTALLED_TARGET_TOO_LARGE`; expected or actual size above the cap,
without reading large files) and `invalid` (`TUF_INSTALLED_TARGET_NOT_REGULAR`
for symlinks/directories, `TUF_INSTALLED_TARGET_UNREADABLE` for
inspection/open/read errors, or `TUF_INSTALLED_TARGET_INVALID`); summary carries
`checked`/`verified`/`failed`/`missing` counts plus
`output_dir`/`install_state_file`/`max_bytes`. All verdict failures log the
summary and exit non-zero; unrecorded files are not scanned and files/state are
never modified or pruned. The default cap matches the default fetch cap; pass a
matching/larger `--max-bytes` when verifying installs fetched with a larger
`tuf fetch-targets --max-bytes`. `tuf prune-installed-targets` requires
`--install-state <file>`, an existing directory `--output-dir`, and one or more
`--target-path <path>` (1..32 unique recorded canonical paths), with
optional `--max-bytes` (1..16777216, default 1048576) and `--dry-run`. It is
local-only (no network or API/MCP token): it validates state/selection and
rejects `--install-state` resolving to any recorded target file path before
inspection, then verifies selected targets sequentially in lexicographic order
using the same bounded regular-file/no-follow/non-blocking/fstat/read and
length/SHA-256 checks. Missing files are allowed and remove only the state
entry; any existing file failure (length/digest mismatch, `too_large`,
`not_regular`, `unreadable`, `invalid`) aborts the entire operation without
changing files or state, logging a byte-stripped summary and exiting non-zero.
`--dry-run` logs the planned summary with no writes/deletions. On apply, the
command stages new state bytes next to `--install-state`, writes a durable
write-ahead transaction journal at
`<install-state>.tuf-prune-transaction.json` recording staged/backup paths,
renames verified target files to temporary hidden `.tuf-prune-<uuid>.bak`
backups in `--output-dir` and re-verifies moved backup bytes, commits the state
via state backup replace, marks the journal committed, then removes backups and
the journal (cleanup failures may leave hidden `.tuf-prune-<uuid>.bak` entries
and a committed journal so the next non-dry-run invocation can finish cleanup);
failures before commit roll back through the journal (commit/staging failure
summaries report `valid: false`, `reason: TUF_INSTALL_PRUNE_COMMIT_FAILED`,
`message`/`write_error`, and `rollback_complete`; incomplete rollback adds
`rollback_errors` and omits `remaining_target_paths`; `cleanup_errors` reports
post-commit backup cleanup failure). A later invocation for the same install
state/output directory automatically recovers an interrupted journal
(prepared → restore original files/state; committed → finish cleanup), and a
`--dry-run` over a pending journal fails with a recovery message without
mutating anything; this is crash-recoverable journaled semantics rather than
an instantaneous filesystem-level atomic swap across arbitrary processes.
Summary fields: `valid`, `reason`
(`planned`/`pruned`/`TUF_INSTALL_PRUNE_COMMIT_FAILED`/verification failure
code), `dry_run`,
`state_updated`, `repository_id`, `install_state_file`, `output_dir`,
`max_bytes`, `target_paths`, `verified_target_paths`, `missing_target_paths`,
`removed_target_paths`, `deleted_target_paths`, `remaining_target_paths`
(planned remaining on dry-run success, actual remaining after apply, original
entries on verification failure or complete commit-failure rollback, omitted
on incomplete rollback; commit failure uses `rollback_complete`/`rollback_errors`),
`checked`/`verified`/`failed`/`missing` counts (`failed` excludes missing), and
per-target `targets` verdicts. Unrecorded files are
never scanned or deleted by recorded-target pruning; metadata/signatures/root trust are not
re-authenticated. `tuf scan-installed-targets` requires `--install-state
<file>` and an existing directory `--output-dir <dir>`, with optional
`--max-bytes` (1..16777216, default 1048576) and `--max-entries` (1..4096,
default 1024). It is local and read-only (no network/API token/writes): it
validates state and output directory, walks relative directory entries with
`opendir` under the entry cap (failing before target inspection if exceeded),
descending only into recorded container directories up to depth 16, verifies
recorded targets with the same contained nested-path bounded sequential
inspection, and classifies non-recorded entries without following symlinks as
`file`/`directory`/`symlink`/`other` (entry-type fallback `other`;
`unrecorded_entries` sorted by relative path; unrecorded directories are
reported once without descending). Entry matching is exact-first with a
single ASCII-only case-insensitive fallback only when the exact-cased recorded
relative path is absent, so case-variant duplicates and non-ASCII/Unicode fold
variants are reported unrecorded. Summary fields include
`valid`, `reason` (`reconciled` only when every recorded target verifies and
no unrecorded entries exist; otherwise the first target failure code or
`TUF_INSTALLED_TARGET_UNRECORDED`), `message?`, `repository_id`,
`install_state_file`, `output_dir`, `max_bytes`, `max_entries`,
`directory_entries`, `target_paths` (all recorded state target paths sorted),
`checked`/`verified`/`failed`/`missing` (`failed` includes missing),
`unrecorded_count`, `unrecorded_entries`, and
`targets` verdicts. It logs the summary and exits non-zero when not valid;
unrecorded entry content is never opened/read and nothing is modified,
deleted, or pruned. `tuf prune-unrecorded-targets` requires `--install-state
<file>`, an existing directory `--output-dir <dir>`, and one or more
`--target-path <path>` (1..32 unique canonical target paths matching exact
entries from the bounded recursive scan, including nested targets inside
recorded container directories), with optional `--max-entries` (1..4096,
default 1024) and `--dry-run`. It is local-only (no network/API token; state is
never modified): validates state/selection, rejects `--install-state` resolving
to a selected target file path, scans under the cap with the bounded recursive
scan matching rule, revalidates real-directory parent components (rejecting
symlink/non-directory parents) before inspection and moves, and requires each
selected path to be an exact unrecorded regular file; recorded
(`TUF_UNRECORDED_TARGET_RECORDED`), missing (`TUF_UNRECORDED_TARGET_MISSING`),
non-regular (`TUF_UNRECORDED_TARGET_NOT_REGULAR` for directories/symlinks/
other), or unreadable (`TUF_UNRECORDED_TARGET_UNREADABLE`) selections abort the
whole operation with a summary and no changes. Unrecorded
content is never read/hashed. `--dry-run` logs planned output only; apply
renames validated files to temporary backups, verifies same regular-file
identity, then deletes backups, rolling back best-effort on pre-deletion
failure (`TUF_UNRECORDED_PRUNE_COMMIT_FAILED`, `rollback_complete`,
`rollback_errors`) and reporting post-move cleanup failures in
`cleanup_errors` (which may leave hidden `.tuf-prune-unrecorded-<uuid>.bak`
entries in `--output-dir`). Summary fields: `valid`, `reason`
(`planned`/`pruned`/`TUF_UNRECORDED_PRUNE_COMMIT_FAILED`/validation failure
code), `message?`, `dry_run`, `repository_id`, `install_state_file`,
`output_dir`, `max_entries`, `target_paths`, `present_target_paths`,
`deleted_target_paths`, `checked`/`verified`/`failed`/`missing`, and per-target
verdicts (`unrecorded`/`missing`/`recorded`/`not_regular`/`unreadable`). It
never deletes directories, symlinks, recorded targets, or other unrecorded
entries, and provides no automatic pruning, metadata re-auth, or crash-atomic
transaction. `tuf prune-unrecorded-entries`
requires `--install-state <file>`, an existing directory `--output-dir <dir>`,
and one or more `--entry <name>` (1..32 unique exact top-level entry names;
1..255 UTF-8 bytes, not `.`/`..`, no `/`, `\`, or ASCII control characters,
not starting with `--`, not ending with `.` or space, no `:`, and no Windows
reserved device stems such as `CON`/`NUL`/`COM1`/`LPT1` including dot-suffixed
forms), with optional `--max-entries` (1..4096, default 1024),
`--allow-non-empty-directory`, `--allow-special-file`, and `--dry-run`. It is
local-only (no network/API token; state is never modified): validates
state/selection, rejects `--install-state` resolving to a selected entry path,
scans top-level entries under the cap with the scan matching rule, and requires
each selected name to match an exact unrecorded directory entry. By default it
deletes only selected regular files (`file`), symbolic links (`symlink`,
without following or deleting the target), and empty directories (`directory`,
checked non-recursively). With `--allow-non-empty-directory`, selected
non-empty unrecorded directories are also permitted and apply recursively
removes the renamed directory tree using standard recursive-delete filesystem
semantics (nested symlinks are unlinked rather than followed; nested mount
points may be traversed); with `--allow-special-file`, selected special entries such as
FIFOs/sockets/devices (`other`) are permitted and removed via
identity-verified unlink. Without the corresponding flag, recorded
(`TUF_UNRECORDED_ENTRY_RECORDED`), missing (`TUF_UNRECORDED_ENTRY_MISSING`),
non-empty directory (`TUF_UNRECORDED_ENTRY_DIRECTORY_NOT_EMPTY`), special-file
(`TUF_UNRECORDED_ENTRY_UNSUPPORTED_KIND`), or unreadable
(`TUF_UNRECORDED_ENTRY_UNREADABLE`) selections abort the whole operation with a
summary and no changes. File/symlink content is never read/hashed; directory
checks/removal inspect directory entries and do not follow nested symlinks.
`--dry-run` logs planned output only; apply renames validated entries to hidden
`.tuf-prune-entry-<uuid>.bak` backups in `--output-dir`, verifies backup
identity (device/inode plus size/mtime for files, link identity/target for
symlinks, directory identity and—unless allowed—emptiness for directories,
type/device/inode for special entries), then unlinks files/symlinks/special
entries or removes directories (non-recursive unless
`--allow-non-empty-directory`), rolling back best-effort on pre-deletion failure
(`TUF_UNRECORDED_ENTRY_PRUNE_COMMIT_FAILED`, `rollback_complete`,
`rollback_errors` with backup paths) and reporting post-move cleanup failures
in `cleanup_errors` (messages include the selected entry name and backup path,
`ENOENT` is treated as already removed, and leftovers may be hidden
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
install state, recorded targets, unselected entries, or link targets, and does
not perform automatic/unattended or wildcard deletion; recursive directory and
special-file removal require their explicit opt-in flags. It provides no
metadata re-auth or crash-atomic transaction. `--install-state` is accepted by
`tuf fetch-targets`, `tuf update`, `tuf verify-installed-targets`,
`tuf scan-installed-targets`, `tuf prune-installed-targets`,
`tuf prune-unrecorded-targets`, and `tuf prune-unrecorded-entries` only.
`--state <file>` on `tuf sync-metadata`/`tuf fetch-target`/`tuf fetch-targets`/`tuf refresh`/`tuf update` loads caller-managed
local client state before any network request: a missing file starts with no
previous inputs, while an existing file must pass strict UTF-8/schema state
validation and its `root_sha256` must match `--root-sha256` and its
`repository_id` must match `--repository-id` when supplied (otherwise the
command fails without fetching or modifying the file). State supplies previous
timestamp/snapshot/targets/delegated progression inputs and cannot be combined
with any `--previous-*` flag. State JSON (`state_version: 1`) records verified
bundle metadata plus repository/root context but no mirrors metadata (CLI
`tuf refresh`/`tuf update` persist final verified mirrors separately via `--mirrors-output`),
target install inventory (stored separately via `--install-state`), or
root-rotation state; validation is structural (including root-context and
chain/delegation bindings) and does not re-authenticate metadata signatures/root
trust. Use `verify tuf-client-state` (or SDK `verifyTufClientState`/
`verify_tuf_client_state`) to re-authenticate a persisted state file offline
against a pinned root before trusting it.
Remote authenticated custody is available through `tuf client-state
get|put|clear` and `--remote-state`:

- `tuf client-state get --repository-id <id> --api-token <token> [--output <file>]`
  calls `GET /v1/tuf-client-state/{repositoryId}`, verifies record
  `state_sha256`/`length` against the canonical state, validates the strict
  client-state schema and repository context, prints a state-stripped summary,
  and with `--output` atomically writes a local state file compatible with
  `--state`/`verify tuf-client-state` (fail-closed on incomplete/malformed
  records).
- `tuf client-state put --repository-id <id> --api-token <token> --state <file> [--expected-revision <n>]`
  validates the local file strictly and repository context, then calls
  `PUT /v1/tuf-client-state/{repositoryId}` (optional optimistic-concurrency
  `expected_revision`; 404 when supplied for an absent record, 409 conflict;
  `tuf:write` required).
- `tuf client-state clear --repository-id <id> --api-token <token> --expected-revision <n>`
  calls `DELETE /v1/tuf-client-state/{repositoryId}?expected_revision=<n>`
  (monotonic cleared tombstone; CAS snapshots remain immutable; `tuf:write`
  required).
- `--remote-state` on `tuf sync-metadata`/`fetch-target`/`fetch-targets`/`refresh`/`update`
  requires `--repository-id` and `--api-token`, and cannot be combined with
  `--state` or any `--previous-*` flag. It reads custody before mirror network:
  an absent/cleared record (`404` with error code `TUF_CLIENT_STATE_NOT_FOUND`)
  starts with no previous inputs; any other 404/API failure fails before mirror
  network; otherwise the record digest/length,
  strict state schema, repository ID, and `root_sha256` matching
  `--root-sha256` are verified and previous inputs feed progression. After
  local outputs commit, the new state is stored with the prior record's
  `expected_revision` (omitted when no prior live record exists). Remote write
  conflicts/failures log `remote_state_write_error` and exit non-zero with
  local outputs already committed (local files and remote custody are not one
  transaction); remote read/validation failures occur before mirror network
  and write nothing. Summaries include `remote_state` (`repository_id`,
  `previous_revision`, `revision`, `state_sha256`, `length`, timestamps, and
  `created` when present) and never include state bytes or the API token.
  Remote state parsing is structural like local `--state` (not full
  cryptographic re-authentication); use `tuf client-state get --output` then
  `verify tuf-client-state` when full re-authentication is required.

Verified outputs and state are staged to temporary files and committed
together in a journaled multi-file transaction (rollback on write/rename
failure; automatic recovery on the next invocation for the same output paths);
the JSON summary includes `state_file`, and write failures exit non-zero with
structured `write_error` logging without committing new outputs.
Optional `--repository-id` pins the repository and `--now` supplies a
deterministic `YYYY-MM-DDTHH:MM:SSZ` clock.

### Staged updater and immutable generations

The local staged updater is additive to the one-shot `tuf update` flow (legacy
flat outputs remain the default). Generations are immutable directories under
`<output-dir>/.tuf-generations/<generation_id>/`, identified by the SHA-256 of
canonical `generation.json`; `active.json` points at the active generation and
preserved target bytes are copied into each new generation so it is
self-contained. Old generations are retained until explicitly pruned with
bounded `tuf staged prune --output-dir <dir> [--keep <n>] [--dry-run]`
(default `--keep 1` archive plus the active generation; dry-run is read-only).

```bash
# Read-only plan (re-authenticates active state against the pinned root)
registry-operator tuf staged check \
  --root root.json --root-sha256 <hex> --mirrors mirrors.json \
  --output-dir installed --target-path nested/dir/skill-demo.json \
  --now 2030-01-01T00:00:00Z

# Stage verified metadata + targets into pending/ (no live changes)
registry-operator tuf staged stage \
  --root root.json --root-sha256 <hex> --mirrors mirrors.json \
  --output-dir installed --target-path nested/dir/skill-demo.json \
  --now 2030-01-01T00:00:00Z

# Inspect active/pending/journal/lock state without mutating anything
registry-operator tuf staged status --output-dir installed --now 2030-01-01T00:00:00Z

# Apply pending atomically through the journal, optionally publishing client state
registry-operator tuf staged apply --output-dir installed \
  --remote-state --repository-id signet --api-token "$TOKEN"

# Remove an unwanted pending stage without touching the active generation
registry-operator tuf staged discard --output-dir installed

# Plan or remove old immutable generations (keeps active + 1 previous by default)
registry-operator tuf staged prune --output-dir installed --keep 1 --dry-run
registry-operator tuf staged prune --output-dir installed --keep 1
```

Staging is blocked while a pending update exists (`TUF_STAGED_UPDATE_PENDING`);
use `apply` or `discard`. `prune` keeps the active generation plus up to
`--keep` (0..64, default 1) archived generations along the manifest
`previous_generation_id` lineage, removes other 64-hex generation directories
only (never pending/active/unknown entries), and fails closed on orphaned
generation directories, corrupt/cyclic lineage, digest mismatches, or
symlink/non-directory generation entries; dry-run writes nothing and fails with
`TUF_STAGED_UPDATE_RECOVERY_REQUIRED` if a journal/incomplete stage needs
recovery. Concurrent mutating commands fail with
`TUF_UPDATER_LOCKED` (same-host dead PID or cross-host stale-time locks can be
recovered; release only removes the matching random lock token). `apply`
recovers a `prepared` apply journal by restoring the previous active pointer and
moving an already-renamed generation directory back to `pending/`, or finishes a
`committed` journal (`rolled_back`/`rolled_forward`); incomplete staging temp
directories are reported by `status` and removed by the next mutating command
(`incomplete_staging_removed`). `check`/`stage` verify the active state against
the pinned root and enforce byte-identical same-version replay or exact `+1`
metadata progression (root/targets/snapshot/timestamp/delegated; no
consistent-snapshot downgrade, no delegated removal without targets advance);
`apply` additionally requires matching `previous_generation_id`/
`previous_root_sha256`, matching PQC policy, and non-regressing versions. The
checked-in `python-tuf 7.0.1`/`securesystemslib 1.6.0` interoperability corpus
under `security/tuf-interop-vectors/` is exercised by the CLI offline
verification tests; the same directory contains a standard-profile Ed25519
fixture verified with the real `python-tuf` and `go-tuf/v2` updaters plus
P-384/RSA-PSS standard-canonical PEM-key and TAP21 ML-DSA fixtures verified
with `python-tuf` (P-256 intentionally excluded), and `tuf status` includes the
read-only
`external_updater` compatibility posture/blockers. See
`docs/tuf-staged-updater-design.md` for the full state
machine and limits.

### Online timestamp renewal and local signer helper

```bash
# Renew (or skip if fresh) through the deployment's configured external signer
registry-operator tuf timestamp renew \
  --repository-id signet \
  --api-token "$API_TOKEN" \
  --min-remaining-seconds 1800 \
  --lifetime-seconds 3600

# Local dev only: serve signet-tuf-signer-v1 on loopback for API TUF_SIGNER_URL
registry-operator tuf signer serve \
  --key-file ./timestamp-key.pem \
  --keyid <64-hex-role-keyid> \
  --repository-id signet \
  --port 8787
```

`TUF_SIGNER_URL=http://127.0.0.1:8787/sign` with `TUF_SIGNER_ALLOW_HTTP=true`
(dev/test only) points an API at the local helper. TLS/signature custody and
key rotation runbook: `docs/tuf-signer-custody.md` and
`docs/runbooks/tuf-timestamp-rotation.md`.

### Install / use as a CLI

The CLI is published as the npm package `@signet-registry/operator` with a
`registry-operator` bin. **Requires Node >= 24** (OpenSSL >= 3.5): the
default seed signing and verification use native ML-DSA-65, which older
runtimes cannot parse — verification fails closed there, never silently.
Releases are OIDC-published with `--provenance` attestations and staged for
maintainer approval (`docs/runbooks/npm-release.md`).

Run without installing (npx):

```bash
npx @signet-registry/operator --help
```

Or install globally:

```bash
npm install -g @signet-registry/operator
registry-operator --help
```

A pre-built release tarball is also packaged under `release/` (via `npm pack`):

```bash
npm run build
npm pack --pack-destination release/
npm install -g release/signet-registry-operator-<version>.tgz
```

### Deployed environments (edge access)

Deployed API/MCP hosts may sit behind an edge access layer (for example
Cloudflare Access). Machines outside the trusted network pass a service token;
the CLI applies it to both the API and MCP clients:

```bash
export SIGNET_CF_ACCESS_CLIENT_ID=...
export SIGNET_CF_ACCESS_CLIENT_SECRET=...
export API_ORIGIN=https://signet-api.example.com
export MCP_ORIGIN=https://signet-mcp.example.com
```

Or per-invocation flags: `--cf-access-client-id`, `--cf-access-client-secret`.
See `docs/adoption.md`.

### Run locally

```bash
cd signet/client/registry-cli
npm install
npm run dev -- bootstrap test --reset --force --up
```

Default behavior:
- `bootstrap test` now points at the recommended first-user demo manifest
- default manifest: `examples/demo/demo.manifest.json`
- source-of-truth walkthrough: `../../docs/recommended-demo-path.md`
- CLI output now includes `graph_backend`, `cursor_mcp_config`, `next_prompts`, and token-safe artifact file paths
- when `--up` is used, the CLI now waits for `api`, `mcp`, and SPARQL/Fuseki readiness before seeding
- when `--reset` is used on a SPARQL-backed run, the CLI explicitly clears the dataset before bringing the stack back

### Richer bootstrap packs
The bootstrap manifest now supports:
- pack metadata
- reusable defaults
- multi-skill / multi-agent packs
- item ids and dependency ordering
- profile-based selection
- skill refs by `skill_item_id`, `skill_key`, or `skill_urn`
- `ontology_packages` registration (legacy JSON or `ontology_format: "owl-turtle"` with `ontology_kind`, optional `reasoning_profile` `signet-owl-profile-v1`–`signet-owl-profile-v11`, optional `supersedes_ontology_version`, author/description; paths relative to the manifest)
- `policy_packages` registration (legacy JSON or `shapes_format: "shacl-turtle"` with optional top-level lifecycle gates including `required_ontology_version`)
- skill `governance` bindings (`policy_version`, `ontology_version`, publisher/approver/certification metadata) carried through draft → validate → publish → certify, and agent `governance` bindings supported by `POST /v1/agents` (`publisher`, `policy_version`, review/approval metadata)
- packages are seeded before skills/agents; package `author` defaults to `registry-operator`; ontology packages superseding another package in the same manifest are seeded after their predecessor (cyclic lineage is rejected)
- `bootstrap test --lane okta-browser` for the real-Okta verification lane

Example governed manifest fragment:

```json
{
  "ontology_packages": [
    {
      "ontology_version": "ontology:skill-area:v1",
      "ontology_path": "ontologies/skill-area.json"
    }
  ],
  "policy_packages": [
    {
      "policy_version": "policy:governed:v1",
      "shapes_path": "policies/governed.ttl",
      "shapes_format": "shacl-turtle",
      "require_validation": true,
      "required_ontology_version": "ontology:skill-area:v1"
    }
  ],
  "skills": [
    {
      "skill_key": "skill:demo",
      "artifact_path": "skills/demo.md",
      "governance": {
        "policy_version": "policy:governed:v1",
        "ontology_version": "ontology:skill-area:v1",
        "approver": "reviewer"
      }
    }
  ]
}
```

Top-level policy gates require `shapes_format: "shacl-turtle"` (legacy JSON
policies carry gates inside the shapes document). `ontology_kind` and
`reasoning_profile` are required/accepted only with `owl-turtle` and rejected
for legacy JSON ontology documents (legacy JSON v2 documents carry
`reasoning_profile` inside the document).

Recommended demo dry run:

```bash
npm run dev -- bootstrap test --dry-run
```

Legacy example pack dry run:

```bash
npm run dev -- seed bootstrap --manifest examples/bootstrap/bootstrap.manifest.json --profile minimal --api-token "<token>" --dry-run
```

Recommended demo proof:

```bash
npm run dev -- bootstrap test --reset --force --up
```

Transparency sample graph proof:

```bash
npm run dev -- seed transparency-sample --api-token "<api-token>"
```

Canonical committed transparency sample spec:

```bash
npm run dev -- seed transparency-sample --spec examples/transparency/sample-graph.spec.json --dry-run
```

This prints the committed sample shape without requiring the stack or an API token.

Seed that same committed sample through the real operator path:

```bash
npm run dev -- seed transparency-sample --api-token "<api-token>" --spec examples/transparency/sample-graph.spec.json
```

Optional smaller human-facing report instead of the full JSON payloads:

```bash
npm run dev -- seed transparency-sample --api-token "<api-token>" --human-proof-report
```

Optional explicit sample id and day:

```bash
npm run dev -- seed transparency-sample --api-token "<api-token>" --sample-slug "demo" --day "2026-01-06"
```

What this command does:
- seeds trusted public keys, a transparency log, witnesses, checkpoints, observations, and gossip over the real API
- prints the seeded sample metadata plus the resulting log, verification, and timeline payloads by default
- with `--human-proof-report`, prints a smaller proof-oriented summary for humans instead of the full payloads
- uses the same trust-story shape exercised by the transparency sample-graph e2e tests
- can also seed the committed sample spec under `examples/transparency/sample-graph.spec.json`

### Real Okta bootstrap lane
The CLI now also supports a second operator lane for real Okta-backed bootstrap verification guidance.

It does not replace the browser flow.

Instead, it helps operators:
- validate the required API and webapp env/config state
- check stack health before the browser proof
- seed bootstrap content locally first if desired
- then follow the real browser-based proof documented in:
  - `service/webapp/knowledge-manager/OKTA_BROWSER_FLOW_RUNBOOK.md`

Example:

```bash
npm run dev -- verify okta-config
npm run dev -- verify browser-session
npm run dev -- bootstrap test --lane okta-browser --api-token "<api-token>" --mcp-token "<mcp-token>"
```

Important boundary:
- this Okta lane is for the registry-admin surface
- it does not change the current decision to defer real Okta-backed ontology access through the Semantic Turkey / VocBench companion runtime
