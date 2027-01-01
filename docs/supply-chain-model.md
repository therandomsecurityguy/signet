# Supply chain model

How Signet protects the agent supply chain: what travels through the registry,
where trust is established, and which controls exist today versus what is
proposed next.

The model covers four control points, in the order content moves through them:

| Control point | Question | Signet controls |
| --- | --- | --- |
| **Publish** | Is this release what it claims to be, and is the publisher authorized? | signed/frozen publication envelopes, DSSE/in-toto attestations, policy trust gates, trusted publishers, human review, transparency log |
| **Resolve** | Does a consumer get exactly the verified bytes? | verification API, `registry.verify_publication`, MCP read gates for revoked/unverified content, frozen envelope artifacts, pinned versions |
| **Execute** | Does the runtime check before loading? | verify-then-load contract: SDK/CLI verification helpers, artifact digest checks, `verify mcp` re-hashing |
| **Operate** | Is what we deploy what we released? | digest-pinned immutable releases, keyless cosign signatures, GitHub build provenance, SPDX SBOMs, release signature verification before apply |

## Publish

- Publishing freezes the canonical JSON envelope as a CAS artifact and records
  its digest (`publication_envelope_artifact_urn`,
  `publication_envelope_sha256`). Later evidence (reviews, certification,
  attestations) never mutates the published bytes.
- Detached signatures cover canonical JSON (JCS/RFC 8785) or canonical RDF
  (RDFC-1.0) bytes; verification resolves keys through trusted `PUBLIC_KEY`
  records with trust windows and revocation. Signature trust is two-phase:
  **attach** requires a currently-trusted in-window key
  (`*_SIGNATURE_KEY_UNTRUSTED`), while **re-verification** resolves the key
  at the recorded signing time — superseded/expired keys verify historically
  (`key_trusted_at_signing` / `key_trust_status` on the check), and
  revocation stops verification everywhere immediately. Rotation policy
  (new material required, immutable evidence, posture report) is documented
  in `docs/api-reference.md` and `docs/runbooks/secret-rotation.md`.
- **DSSE/in-toto attestations** (`POST /v1/attestations`) carry build
  provenance, SBOMs, and scan results. Signatures are verified over DSSE PAE
  bytes; subjects must match the publication's artifacts; only verified
  evidence is stored (`sg:attestedBy`).
- **Policy trust gates** bind at publication time: `require_validation` blocks
  publish for drafts; `require_signature`, `require_trusted_publisher`,
  `require_build_provenance`, `require_sbom`, and `require_pqc_signature` bind
  at certification against the frozen envelope and the evidence attached
  after publish. When a policy requires a trusted publisher, signatures are
  only accepted from a trusted key whose owner matches the publication's
  publisher. `require_pqc_signature` demands at least one verified
  trusted-key signature using a post-quantum algorithm (ML-DSA-65, FIPS 204);
  keyless/Fulcio signatures do not satisfy it until the sigstore ecosystem
  migrates. The recommended secure default for new deployments is the
  `pqc-required.ttl` policy template. An optional
  `required_ontology_version` gate pins certify/recertify to the exact
  skill-area ontology package used for publication validation, refuses a
  different certification-time rebind, and records the package URN plus
  package and canonical-RDF digests in certification evidence.
- **Keyless (sigstore) signatures**: signatures may carry a sigstore bundle
  whose certificate chains to a configured trust policy (trusted roots,
  allowed OIDC issuers, allowed subject patterns). The registry verifies the
  chain, validity window, issuer extension (v1/v2), SAN identity, and the
  bundle's message digest + signature over the frozen bytes; keyless
  signatures count for `require_signature` and record the signing identity
  instead of a registered key. Fulcio certificates live minutes, so stored
  records are re-verified against the registry-witnessed attach time
  (`signed_at`, exposed as `keyless.validity_evaluated_at`) rather than the
  wall clock — attach itself verifies chain, policy, digest, and signature
  against the current time and fails closed. Bundles are stored in the
  signature CAS document. CI signing is built in: `registry-operator sign
  keyless` exchanges the workflow's GitHub OIDC identity at Fulcio, signs the
  prepared candidate bytes, and publishes in one request (optional
  `--certify`, optional Rekor upload); see
  `docs/runbooks/keyless-publishing.md`. The same keyless trust policy also
  covers GC reclamation approval signatures: a `signature: { keyless_bundle }`
  is verified over the canonical approval payload at submission (live-clock
  certificate validity), its canonical bundle JSON is stored in the
  time-aware CAS, and preview/reclaim re-verify it anchored at the recorded
  approval time; the verified identity becomes `key_ref` for allowlist and
  distinct-signer checks (`registry-operator sign gc-approval-keyless`).
  Rekor anchoring is verified when
  configured (`KEYLESS_REKOR_PUBLIC_KEY`/`_LOG_ID`): signed entry timestamps
  are checked against the log's public key whenever present, inclusion proofs
  + checkpoints additionally when present, the hashedrekord entry must be
  bound to the signed payload, and certificate validity anchors at the
  attested integratedTime only when the SET authenticated it (proof-only
  entries use the witnessed attach time; attach always requires live-clock
  validity); bundles carrying a tlog entry fail closed when Rekor trust is
  not configured.
- **Single-request sign-then-publish**: `POST
  /v1/{skills|agents}/{key}/versions/{version}/prepare-publication` pins the
  exact envelope publish would freeze (including the server-volatile values —
  `published_at`, `updated_at`, and reserved transparency append intents) as a
  prepared-publication artifact. The client signs those bytes, then the single
  mutating publish accepts `prepared_publication_urn` plus
  `detached_signatures`; publish re-derives the candidate from current state
  and refuses to proceed (`*_PUBLISH_PREPARED_STALE`) unless the bytes are
  identical, validates each signature over the prepared payload
  (trusted key, cryptographic verification, publisher binding —
  `*_SIGNATURE_INVALID` / `*_SIGNATURE_PUBLISHER_MISMATCH`), and freezes the
  signed envelope in the same request. The legacy publish → sign → certify
  flow keeps working, and the operator CLI seals seeded skills with the
  single request (falling back to envelope-attach when re-seeding an
  already-published version).
- Governance events are appended to an RFC 6962 Merkle log with checkpoints,
  witness quorum, and consistency proofs; publication append intents are
  staged through the Tessera sidecar when configured, and the sidecar can run
  a native RFC 6962 companion log (S3-backed tree state, signed-note
  checkpoints, per-entry inclusion proofs) when `TESSERA_LOG_PRIVATE_KEY` is
  configured.
- `POST /v1/transparency-logs/reconcile` reconciles a published version
  against that companion log: it re-fetches each recorded append intent's
  entry, re-derives the staged record digest and leaf hash, validates the
  RFC 6962 inclusion proof against the signed checkpoint, verifies the
  checkpoint signature against the trusted `TESSERA_LOG_PUBLIC_KEY`, and
  stores the per-intent outcomes as CAS evidence linked
  `sg:hasTransparencyReconciliation` (envelopes are not modified).
- **External witness gossip transport**: the sidecar's gossip dialer
  (`TESSERA_GOSSIP_PEERS` plus optional bounded
  `TESSERA_GOSSIP_PEER_DIRECTORY_URL` monitor-directory discovery, chart
  `witnessGossip.enabled`) fetches configured/discovered peer logs' C2SP
  tlog-tiles checkpoints and submits them as peer observations. The registry's
  fail-closed ingestion verifies checkpoint signatures + witness cosignatures
  before storing anything — the dialer only transports bytes, with tree-size
  dedup and a 64-peer merge bound.

## Resolve

- `GET …/versions/:v/verification` and the MCP tool
  `registry.verify_publication` return the trust verdicts: envelope digests,
  frozen-envelope presence/digest match, live drift, per-signature
  cryptographic and transparency results, and attestation summaries.
- `GET /v1/artifacts/{sha256}` transports bytes with `Content-Digest`, strong
  `ETag` + immutable caching, verified `If-None-Match` 304s, and fail-closed
  digest verification; CAS reads re-hash and can be set to `enforce`
  (`REGISTRY_ARTIFACT_INTEGRITY_MODE`).
- **Read gates** deny unsafe content before it leaves the read plane:
  revoked publications are denied by default (`REGISTRY_READ_DENY_REVOKED`,
  opt out with `false`), and unverified publications can be denied with
  `REGISTRY_READ_REQUIRE_VERIFIED=true`. `registry.verify_publication` itself
  is never gated: verification is how a consumer discovers a problem.

## Execute

The verify-then-load contract (see `adoption.md`) moves verification to the
consumer:

- `@signet-registry/sdk` ships `verifyEnvelopeSignatures`,
  `verifyDetachedSignature`, `verifyProvenanceSignature`,
  `verifyRfc6962InclusionProof`, and
  `fetchArtifact` (local re-hash against the requested digest and the
  `Content-Digest` header). The Python SDK
  (`client/registry-sdk-py`, `pip install signet-registry`) mirrors the
  same verdict semantics for the Python-heavy agent ecosystem: envelope
  digests, detached signatures (ed25519/ed448, rsa-sha256, ecdsa
  p-256/p-384, ml-dsa-65), provenance verdicts, RFC 6962 inclusion proofs,
  and a typed read client (discovery, lifecycle, verification, provenance,
  transparency, graph/tasks, attention, and advisory feedback) with local
  artifact re-hashing.
- **Shared conformance corpus** (`security/verification-vectors/`): the
  registry core, the TS SDK, the operator CLI, and the Python SDK all run
  the same content-addressed vector set in their own CI jobs, asserting the
  full verdict tuple (not just a boolean). Strict signature encodings and
  key-type/algorithm binding are normative everywhere; a mutation harness
  (`mutation_check.py`) proves each check is independently caught by exactly
  its intended vectors. Keyless (Fulcio/Rekor) bundle verification is
  server-only — no client reimplements it — and its negatives live in the
  core's own suite; see `MAPPING.md` for the honest coverage accounting.
- `registry-operator verify publication (--skill|--agent) --version <n>
  [--strict]` reproduces the verdict in the CLI,
  `registry-operator verify provenance (--skill|--agent) --version <n>
  [--strict]` re-checks the canonical provenance export and every detached
  provenance signature locally (transport digest + per-signature crypto;
  keyless rows delegate the bundle verdict to the server's re-verified
  `keyless` block; `--strict` requires a signature over the current export),
  `registry-operator verify report-signatures (--skill|--agent) --version <n>
  [--strict]` re-checks signatures over validation-report RDF locally, and
  `registry-operator verify artifact` checks bytes.
- `verify mcp` re-hashes every artifact fetched through MCP instead of only
  checking tool success.
- **`signet.lock`** pins the exact publications a consumer depends on:
  `registry-operator lock (--skill <key>[@<v>] | --agent <key>[@<v>])`
  writes/updates `{type, key, version, publication_urn, envelope_sha256,
  artifact sha256s}` entries (upsert by key; other pins are preserved), and
  `registry-operator verify lock [--strict]` is the fail-closed **doctor**:
  missing / revoked / envelope-drift / artifact-drift / expired pins fail
  (non-zero exit, machine-readable report), while deprecated and
  newer-active versions warn — `--strict` escalates warnings and requires a
  `verified` publication. Run it in CI for repos and at session start for
  agents.
- **Signed webhook revocation delivery** closes the pull-only window: the
  management plane pushes the canonical `revoke` event to HTTPS subscribers
  with HMAC-SHA256 signatures, durable retry/dead-letter state, and manual
  replay. Delivery is at least once (receivers deduplicate by `delivery_id`),
  and the existing `/v1/events` + `/v1/events/stream` feeds remain the
  lossless pull/resume recovery path. See
  [`webhook-delivery.md`](webhook-delivery.md).
- **`registry-operator pull <target> --out <dir>`** materializes verified
  bytes: revocation, the frozen-envelope digest, detached signatures, and
  every artifact re-hash are checked before anything is written; the output
  directory carries the artifacts, the exact frozen `envelope.json`, and a
  `manifest.json` recording digests, signature counts, and frozen-envelope
  facts for later comparison. Repeated pulls reuse locally re-hashed unchanged
  artifacts via conditional `If-None-Match` GETs (digest-verified server-side
  before 304; `reused: true` in the manifest), falling back to a full fetch
  when the local copy is missing or corrupt.
- Validation reports carry a `sh:ValidationReport` JSON-LD representation
  with its own RDFC-1.0 canonical digest + artifact, and are signable by
  trusted keys over that canonical RDF (`GET|POST .../report-signatures`),
  so validation evidence is portable, standard, and verifiable RDF.

## Post-quantum posture

Decision record: `docs/pqc-native-design.md` (alternatives considered,
runtime floor rationale, gate semantics, implementation order).

Signet's publication signatures are **PQC-native**: ML-DSA-65 (FIPS 204,
CNSA 2.0-aligned) is a first-class detached-signature algorithm in the
registry core and all three client verifiers, frozen by the shared
conformance corpus (positives, encoding strictness, cross-boundary
key-binding negatives, hybrid envelopes, PQC provenance verdicts). The
`require_pqc_signature` certification gate demands at least one verified
trusted-key ML-DSA-65 signature; the recommended secure default for new
deployments is the `pqc-required.ttl` policy template. Hybrid signing
(classical + ML-DSA detached signatures over the same envelope) is a policy
choice, not a wire format — the existing multi-signature machinery handles
it unchanged.

TUF metadata role keys also support Signet-native ML-DSA-44/65/87
(`ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, FIPS 204, raw signed payload) and TAP21
`ml-dsa` keys (`ml-dsa-44/1`, `ml-dsa-65/1`, `ml-dsa-87/1`, SPKI PEM
material, SHA-512 prehash payload) across the registry core and all client
verifiers, alongside Ed25519, Ed448, ECDSA P-256 (legacy Signet-profile only;
excluded from external-updater compatibility), P-384, and RSA-PSS SHA-256
(`rsassa-pss-sha256`). TUF verification requires PQC-only thresholds by default
(`TUF_REQUIRE_PQC` default true server-side, `requirePqc`/`require_pqc`
default true in SDK helpers, and CLI default): each role threshold—including
both old and new root thresholds during rotation—must be met by valid ML-DSA
(FIPS 204) signatures alone (ML-DSA-44/65/87 all count as PQC; classical
signatures are still verified/reported but do not count; insufficient PQC
fails closed with `TUF_PQC_THRESHOLD_NOT_MET`). Classical TUF keys/signatures
remain available only through explicit opt-outs (`TUF_REQUIRE_PQC=false`,
`requirePqc: false` / `require_pqc=False`, or CLI `--allow-classical`) for
interoperability/testing.
This does not change publication/certification gates and does not make
transparency, witness, or transport surfaces PQC.

Honest boundaries:

- **Hashes stay SHA-256.** Grover's algorithm gives only a quadratic
  speedup; SHA-256 retains ~128-bit post-quantum resistance and is
  PQC-acceptable. Replacing it would break content addressing, RFC 6962,
  and every digest-pinned artifact for no security gain.
- **Transparency/Rekor/Fulcio stay classical until upstream migrates.**
  Tessera signed notes are Ed25519 (C2SP spec), Rekor SETs are ECDSA, Fulcio
  leaf certs are ECDSA P-256, and cosign release signatures are keyless
  ECDSA. Keyless signatures therefore do NOT satisfy `require_pqc_signature`.
  The log's pre-Q-day witnessed anchoring + witness quorum is the forgery
  defense for these surfaces: a post-Q-day forgery cannot obtain an
  inclusion proof in a pre-Q-day witnessed checkpoint.
- **No application-layer payload encryption exists to make PQC.** CAS
  stores plaintext bytes; transport PQC (X25519MLKEM768 hybrid key
  exchange) is a TLS-terminator concern (proxies, RDS, Cloudflare), not
  registry code. ML-KEM would matter only if encrypted artifact transport
  is added later.
- **Runtime floor:** Node >= 24 (OpenSSL >= 3.5 ships ML-DSA natively) for
  the TS implementations; `cryptography >= 50` for Python. On older Node
  runtimes ML-DSA keys fail to parse and verification fails closed — never
  a silent acceptance. Cross-runtime interop is fixture-verified (Node
  verifies Python-produced ML-DSA signatures over identical bytes).
- **Size impact:** ML-DSA-65 public keys are ~1.9 KB and signatures ~3.3 KB
  (vs 32/64 bytes for Ed25519); envelopes and CAS artifacts grow accordingly.

## Operate

- Releases publish immutable, digest-pinned images and the OCI chart.
- Every release is **keyless-signed** (cosign via GitHub OIDC): images, chart,
  and `release-manifest.json` (with its Sigstore bundle).
- **GitHub build provenance** attestations are created for the images and the
  chart; **SPDX SBOMs** (syft) are attached to the registry and uploaded with
  the release.
- `scripts/verify-release-signatures.sh <tag>` verifies the manifest bundle,
  every image, and the chart against the release workflow's OIDC identity.
  A CI gate in the environment repo should run the same check on every PR
  touching a signet unit, and the runbook makes it a stop before manual
  applies.
- **Client npm releases** are OIDC-authenticated (no `NPM_TOKEN`), carry
  `--provenance` attestations, and are **staged by default**: CI stages the
  version, a maintainer inspects the exact tarball (`npm stage download`)
  and approves with 2FA (`npm stage approve`) — a compromised CI pipeline
  cannot publish without human proof-of-presence.
  `scripts/verify-npm-provenance.sh <sdk-version> <operator-version>` is the
  post-approval gate. See `docs/runbooks/npm-release.md`.
- **Trust-root rotation**: publication signing keys rotate through the
  registry's rotation policy (new material required, old window closed,
  immutable rotation evidence; historical signatures keep verifying,
  revocation is immediate everywhere). Operators watch
  `GET /v1/public-keys/trust-root-posture` for expiring keys; the recipe is
  in `docs/runbooks/secret-rotation.md`.
- **Runtime dependency audit gate**: `scripts/npm-audit-gate.sh <workspace>`
  runs `npm audit --omit=dev` at moderate-and-up for every service/client
  workspace in CI and fails closed on any advisory not explicitly waived.
  Waivers live in `security/npm-audit-allowlist.json` — each entry names the
  package(s), every waived GHSA, an expiry date, and why no adoptable fix
  exists; expired entries fail the gate so waivers cannot rot silently. The
  current tar-family waiver covers install-time-only extraction-hardening
  advisories fixed only in tar 8.x (whose API rewrite prebuild-install /
  node-gyp cannot consume); it expires 2027-03-01 and is re-reviewed when
  upstream adopts tar 8 or a 7.x backport lands.
- **Threat-intel advisories**: `POST /v1/advisories` accepts signed advisory
  documents (signature over the JCS-canonical bytes, verified against trusted
  keys), maps them to publications by exact artifact digest first and
  identifiers (skill/agent key with an optional version lock) second, and
  records the advisory as immutable CAS evidence (`GET /v1/advisories[/{id}]`).
  `mode: "enforce"` auto-revokes revocable matches with actor `threat-intel`,
  cites the advisory in the revocation reason, and records
  `revocation_advisory_urn` on the version; MCP read gates already deny
  revoked publications by default. `report` (the default) returns the
  affected set without mutating anything, so a bad feed can be reviewed
  before enforcement.

## What is not implemented (proposed next)

- ~~TUF-style trust-root metadata~~ **implemented as a bounded subset**: the
  opt-in `signet-root-targets-v1` profile provides threshold-signed root and
  targets envelopes plus optional paired snapshot/timestamp roles and an
  optional root-authorized mirrors metadata role, optional consistent-snapshot
  repository layout filenames (version-prefixed metadata including timestamp
  copies, hash-prefixed target basenames in canonical parent directories,
  downgrade refusal), canonical multi-segment target paths (`tuf-path-v2`:
  1..16 safe relative segments, total at most 512 ASCII characters, shared
  vectors in `security/tuf-path-vectors/vectors.json`), bounded delegated
  targets metadata (delegation keys/thresholds, segment-aware `*`/`?` and
  whole-segment `**` path globs or path-hash-prefix scopes, nested roles,
  terminating semantics, exact snapshot role-set bindings),
  Ed25519/Ed448/P-256 (legacy Signet-profile only)/P-384/RSA-PSS/Signet-native
  ML-DSA-44/65/87/TAP21 ml-dsa-44/65/87/1 role keys with PQC-required threshold enforcement by default
  (`requirePqc`/`require_pqc` default true, `TUF_REQUIRE_PQC` default true;
  explicit classical opt-outs via false or CLI `--allow-classical`),
  out-of-band digest-pinned bootstrap, monotonic
  immutable versions, dual-threshold root rotation, expiry/root-binding checks,
  full root→targets→snapshot→timestamp chain enforcement for target reads when
  those roles are configured, and signed allowlisting of exact frozen
  publication envelopes, with read-only HTTP/MCP/SDK/CLI inspection surfaces
  and offline root/snapshot/timestamp/targets/delegated/mirrors metadata
  verification via `registry-operator verify
  tuf-root|tuf-snapshot|tuf-timestamp|tuf-targets|tuf-mirrors|tuf-client-state`
  (`--delegated-role name=file`, optional `--previous-delegated-role name=file`,
  optional `--previous-mirrors file`) and TypeScript/Python SDK verifier
  helpers (including standalone snapshot/timestamp verification and offline
  client-state re-authentication against a pinned root) plus offline
  mirror candidate selection, bounded single-resource mirror
  fetch (`registry-operator tuf fetch`, `fetchTufMirrorResource`/
  `fetch_tuf_mirror_resource`), bounded verified root update
  (`registry-operator tuf update-root`, `fetchTufVerifiedRootUpdate`/
  `fetch_tuf_verified_root_update`), bounded client refresh across root
  rotation (`registry-operator tuf refresh`, `refreshTufClient`/
  `refresh_tuf_client`; root update → per-root reissued/auto-fetched mirrors
  verification across multi-root chains → metadata sync → new state under one
  shared fetch-attempt timeout, atomic CLI
  root/mirrors-output/metadata/state writes), bounded client update
  orchestration (`registry-operator tuf update`, `updateTufClient`/
  `update_tuf_client`; refresh + verified target batch reusing refreshed
  metadata + install-state merge under one shared timeout), bounded verified metadata
  bundle sync
  (`registry-operator tuf sync-metadata`, `fetchTufVerifiedMetadata`/
  `fetch_tuf_verified_metadata`), bounded verified target fetch
  (`registry-operator tuf fetch-target`, `fetchTufVerifiedTarget`/
  `fetch_tuf_verified_target`), bounded multi-target verified fetch and atomic
  directory installation (`registry-operator tuf fetch-targets`,
  `fetchTufVerifiedTargets`/`fetch_tuf_verified_targets`; shared fetch-attempt timeout budget, per-target mirror selection crypto outside fetch calls not metered), bounded target install inventory (SDK
  `createTufInstallState`/`parseTufInstallState`/`serializeTufInstallState` and
  Python equivalents plus `--install-state <file>` on `tuf fetch-targets`;
  bounded deterministic target map with per-entry root/target context, merge
  preserving unrequested entries, structural validation only, atomic co-commit
  with targets/state; target pruning is a separate explicit operation),
  bounded read-only installed-target verification (`verifyTufInstallState`/
  `verify_tuf_install_state`, `registry-operator tuf verify-installed-targets`;
  caller-supplied bytes or bounded regular files under `--output-dir` hashed
  against recorded length/SHA-256 with contained nested-path, regular-file,
  and max-bytes checks, no writes or deletion), bounded explicit-target pruning
  (`pruneTufInstallState`/`prune_tuf_install_state` pure in-memory state-entry
  removal; `registry-operator tuf prune-installed-targets [--dry-run]` verifies
  selected recorded files, allows missing state-only removal, aborts all
  changes on any existing file failure, stages/re-verifies backups and commits
  rewritten state with best-effort rollback/cleanup; no unrecorded scan/delete,
  metadata re-auth, or crash-atomic transaction), bounded read-only
  installed-directory reconciliation scanning (`registry-operator tuf
  scan-installed-targets`; entry-capped bounded recursive walk into
  recorded/container directories with depth limit 16, same bounded
  contained-path recorded-target verification, sorted unrecorded relative
  `file`/`directory`/`symlink`/`other` entries without reading content and
  unrecorded directories never descended, zero writes/deletions/network,
  report-only), bounded explicit unrecorded regular-file pruning
  (`registry-operator tuf prune-unrecorded-targets [--dry-run]`; exact
  canonical target paths matching bounded-recursive-scan-classified unrecorded
  regular files including nested targets, real-directory parent revalidation,
  state never modified, content never read, backup identity verification with
  best-effort rollback, no automatic/wildcard/recursive/symlink deletion),
  bounded explicit unrecorded entry pruning (`registry-operator tuf
  prune-unrecorded-entries [--allow-non-empty-directory] [--allow-special-file]
  [--dry-run]`; exact named unrecorded regular files, symlinks, and empty
  directories including non-target-grammar names, explicit opt-ins for
  recursive removal of selected non-empty directory trees after identity
  verification with nested symlinks unlinked not followed and identity-verified
  special FIFO/socket/device unlink, state never modified, file/symlink content
  never read, directory checks inspect entries, backup identity verification
  with best-effort rollback, no automatic/wildcard deletion or unflagged
  recursive-directory/special-file removal), and bounded local
  TUF client state persistence and offline re-authentication against a pinned
  root (SDK state helpers plus `verifyTufClientState`/`verify_tuf_client_state`,
  CLI `--state <file>` and `verify tuf-client-state`; caller-managed local
  state, structural validation only, atomic write only on success),
  authenticated owner-scoped client-state custody (`GET|PUT|DELETE
  /v1/tuf-client-state/{repositoryId}` plus SDK methods and CLI `tuf
  client-state get|put|clear` / `--remote-state` on sync/fetch/refresh/update;
  revisioned CAS-backed pointer storage on the API, no cryptographic state
  authentication, snapshot bytes in the shared public-by-digest CAS so not
  secret storage), and a bounded local staged updater (check/stage/apply/
  status/discard/prune with immutable content-addressed generations under
  `.tuf-generations/`, canonical manifests/digests, exclusive local lock with
  stale recovery, prepared/committed apply journal rollback/roll-forward,
  explicit bounded old-generation pruning (`--keep <n> [--dry-run]`),
  re-authenticated high-water checks, preserved-target copies, and non-atomic
  remote custody publication) with a checked-in `python-tuf 7.0.1` +
  `securesystemslib 1.6.0` interoperability fixture corpus consumed by
  core/API, SDK, staged updater, and CLI tests, plus a standard-profile
  Ed25519 fixture using `signet.mirrors_role` extended mirrors authorization
  exercised by the real `python-tuf 7.0.1` and `go-tuf/v2 v2.6.0` updaters, a
  P-384/RSA-PSS standard-canonical PEM-key fixture, and a TAP21 ML-DSA
  (`ml-dsa`, `ml-dsa-44/1`/`ml-dsa-65/1`/`ml-dsa-87/1`) fixture exercised by
  `python-tuf 7.0.1` (ECDSA P-256 intentionally excluded from external
  compatibility); v1/v2 root rotation, consistent snapshot,
  top-level/delegated/nested targets via literal multi-segment repository target
  URLs, dual JCS/securesystemslib signature and key-ID verification, and
  `status.external_updater` compatibility posture/blockers including
  `canonicalization_incompatible`. Opt-in online timestamp renewal
  uses an external `signet-tuf-signer-v1` signer/key-custody seam (strict
  HTTPS/origin/token/timeout/retry bounds; signer output is untrusted input
  re-verified against current root role keys/threshold/PQC; monotonic version
  and snapshot/root-capped expiry; fresh skip; deterministic identical replay;
  disabled-default Helm/Cloudflare schedulers; read-only status expiry posture;
  loopback dev-only CLI signer helper; no private key material in
  registry/graph/CAS). It does not replace `PUBLIC_KEY` or existing publication
  verification. A complete external-updater-compatible install/update protocol
  beyond this bounded staged updater, online signing of roles beyond timestamp
  plus built-in production key custody, automatic/unattended old-generation
  deletion (explicit bounded `tuf staged prune --keep <n> [--dry-run]` is
  implemented), automatic/unattended pruning or deletion, crash-atomic multi-file prune
  transactions, and full `python-tuf`/`go-tuf` feature parity beyond the
  standard-profile fixture conformance (external consumption of Signet mirrors
  metadata, Ed448/Signet-native ML-DSA external key formats, arbitrary updater
  profiles; ECDSA P-256 is intentionally excluded) remain follow-up work; see
  `docs/tuf-metadata.md`,
  `docs/tuf-staged-updater-design.md`,
  and `docs/tuf-signer-custody.md`. Key-rotation POLICY for detached publication keys
  remains independently implemented.
- First-class external witness policy integration (witness attestations,
  cosignatures, quorum, and independence enforcement are implemented).
  Checkpoint gossip TRANSPORT is implemented: the sidecar's gossip dialer
  fetches configured peer logs' tlog-tiles checkpoints and submits them as
  peer observations (registry verifies fail-closed), with bounded monitor
  peer-directory discovery (`TESSERA_GOSSIP_PEER_DIRECTORY_URL`); open
  peer-to-peer discovery beyond static peers and a peer directory remains
  proposed.
- ~~Staged npm publishing~~ **implemented**: the publish workflows stage by
  default (`npm stage publish --access public --provenance`); the OIDC trust
  token is stage-only, and a maintainer's 2FA approval (`npm stage approve`)
  is what makes a version public — a compromised CI pipeline cannot publish
  without human proof-of-presence. `direct` remains an explicit dispatch
  opt-out. OIDC auth and `--provenance` attestations are implemented (the
  repo is public); versions published while it was internal (up to sdk
  0.1.26 / operator 0.1.13) carry registry signatures but no provenance —
  expected, not retro-addable. See `docs/runbooks/npm-release.md` and
  `scripts/configure-npm-trusted-publishing.sh`.
