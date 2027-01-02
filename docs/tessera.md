## Tessera In Signet

### What Tessera is

Tessera is a Go library for building tile-based transparency logs (`tlog-tiles`). It is positioned by the Transparency.dev / TrustFabric team as the logical successor to Trillian v1 for new transparency-log deployments.

Important properties called out by the Tessera project:
- library-first, not a microservice stack
- native `tlog-tiles` read path
- support for AWS, GCP, and POSIX storage drivers
- append, sequencing, integration, publishing, and witness support
- lower operational complexity than older multi-service transparency stacks

Useful primary references:
- [Introducing Trillian Tessera](https://blog.transparency.dev/introducing-trillian-tessera)
- [Tessera repository](https://github.com/transparency-dev/tessera)

### Why it matters to this project

Signet already has a real transparency model:
- trusted public keys
- transparency log identities
- transparency witness identities
- checkpoint history
- consistency proofs
- witness attestations
- observations
- disagreement and gossip evidence
- publication verification tied to transparency proofs

Today, most of that logic is modeled and validated inside the registry core and the API.

Tessera matters because it offers a plausible next operational backend for the append-only transparency side of that model, especially when we want:
- a real external append target for governance-event digests
- published checkpoints with witness countersignatures
- a concrete tiles-based transparency backend instead of only internal evidence simulation

### What Tessera is not for here

Tessera is not a replacement for:
- the registry metadata graph
- Fuseki/SPARQL metadata storage
- the management-plane API
- the canonical trust/governance read models in `service/registry`

In this repo, Tessera should be treated as a **transparency backend companion**, not the new source of truth for all registry state.

The canonical split should remain:
- `service/registry`
  - trust/governance semantics
  - graph/CAS modeling
  - publication and verification logic
- Tessera
  - append-only transparency-log backend
  - checkpoints / witness publication path
  - tiles-native log serving

### Tessera concepts that matter for our design

#### 1. Sequencing

Entries are durably assigned indices before they are fully integrated into the published tree.

Why this matters here:
- we should not assume "append request succeeded" means "final checkpoint published"
- registry evidence models may eventually need to distinguish:
  - requested append
  - sequenced entry
  - integrated entry
  - published checkpoint

#### 2. Integration

Integrated entries become part of the Merkle tree state.

Why this matters here:
- inclusion-proof references should map to a real integrated tree state, not only an abstract proof blob

#### 3. Publishing

Tessera publishes checkpoints and can collect witness countersignatures before considering a checkpoint public.

Why this matters here:
- our current witness/quorum model fits naturally with Tessera’s checkpoint publishing story
- the current registry witness model is a good conceptual bridge to a real Tessera witness-policy setup later

#### 4. Witnessing

Tessera supports witnesses and witness policies as first-class concepts.

Why this matters here:
- the current registry disagreement / gossip / provenance work is not wasted
- it can become the higher-level interpretation layer over a real witness-backed log backend

#### 5. POSIX driver

Tessera explicitly supports a POSIX filesystem backend.

Why this matters here:
- this is the best low-friction local development option for this repo
- it avoids forcing cloud drivers into local laptop/dev-container workflows

### Current status in Signet

Implemented now:
- minimal signed-note checkpoint ingestion seam
- richer signed-note parsing
- compatibility-preserving normalization into current checkpoint verification
- realistic transparency sample graph over HTTP
- persistent `json_file` proof lane
- live Fuseki/SPARQL proof lane for the registry metadata side
- Terraform for a locked-down shared S3 bucket seam for registry artifacts and Tessera companion data
- an optional `tessera-sidecar` Docker companion that stages append-intent objects into S3 for future Tessera-facing workflows
- the first real registry-to-sidecar append flow for publication envelopes and governance artifacts during publish/certify
- an optional `tessera-runtime` companion that can accept those append intents and return entry plus checkpoint metadata
- Aurora MySQL + Secrets Manager Terraform for the Tessera AWS backend state, plus runtime support for resolving DB config indirectly from `TESSERA_DB_SECRET_ARN`
- a self-contained local compose `tessera` profile (`cd infra && make up-tessera`) using the separate `infra/docker-compose.tessera.yml` overlay (default and AWS env-file wiring untouched): digest-pinned S3-compatible `motoserver/moto` store (in-memory; default host port 5055) with a one-shot bucket bootstrap, MySQL 8.4 with healthcheck, generated gitignored local signed-note key under `data/tessera/` (origin override `TESSERA_LOCAL_ORIGIN`), bearer-auth sidecar with its native companion log enabled, and overlay environment wiring for API/MCP append intents, reconciliation, and governance-log comparison; the runtime shares the generated note signer and its returned checkpoint URL honors `TESSERA_PUBLIC_URL` (or the request host), and `LOCAL_TESSERA_RUNTIME_ADD_URL=http://tessera-runtime:2024/v1/entries` opts the sidecar into submitting to the Go runtime instead of the native log (experimental append/checkpoint path; not mirrored into the native log, so reconciliation/comparison require the native default)

Implemented since:
- canonical governance event JSON (RFC 8785 JCS) and SHA-256 digests for every lifecycle operation (create_draft, validate, publish, certify, promote/supersede, deprecate, revoke, archive), stored as immutable CAS artifacts
- an internal append-only Merkle log (`urn:sg:governance-log:registry`) over those events with RFC 6962 inclusion-proof generation (`GET /v1/governance-log/proofs/:leafIndex`), log state (`GET /v1/governance-log`), and verifier replay (`GET /v1/governance-log/replay`) that recomputes the root from the event stream
- governance-event digests staged through the sidecar for all lifecycle operations when the sidecar is configured, anchoring the internal log to the external transparency backend

Implemented since (transparency hardening):
- native RFC 6962 companion log in the sidecar (S3-backed tree state, signed-note checkpoints, per-entry inclusion proofs; `TESSERA_LOG_PRIVATE_KEY` / `TESSERA_LOG_NOTE_KEY`)
- the C2SP tlog-tiles read API per log (`/tiles/<logId>/checkpoint` + hash tiles + entry bundles), fixture-verified against the real transparency-dev layout from Go and TypeScript tests
- registry-side reconciliation (`POST /v1/transparency-logs/reconcile`): every recorded append intent is re-fetched, its leaf hash re-derived, its inclusion proof validated against the signed checkpoint, and per-intent outcomes stored as CAS evidence
- read-time historical `checkpoint_chain` analysis in `GET /v1/transparency-logs/{logId}/verification`: re-parses checkpoint bodies, re-verifies checkpoint signatures, checks same-size root agreement, and loads linked CAS consistency-proof artifacts to cryptographically verify growth transitions between adjacent checkpoints (read-only; `verified`/`empty`/`missing_checkpoint_key`/`checkpoint_invalid`/`consistency_failure`)
- witness attestations, cosignature verification (fail-closed), quorum with distinct-witness counting, key-independence enforcement, gossip provenance chains, and trust-aware cross-log coverage reporting (revoked/untrusted logs and witnesses stay visible but contribute zero coverage or scoring evidence; log/witness validity windows validated at creation)
- per-source observation provenance and split-view forensics in `GET /v1/transparency-logs/{logId}/verification` (deterministic read-time per-source counts/tree sizes/latest root/channels/observers/relay hops/conflicts/equivocation/regression plus a split-view summary over registered checkpoints and observations; surfaced read-only in MCP, SDK/CLI JSON, and the webapp `/transparency` page; no writes)

Implemented since (gossip transport):
- external witness gossip dialer (`service/tessera-sidecar/src/gossip.ts`,
  `gossip-main.ts` CronJob): fetches configured peer logs' C2SP tlog-tiles
  checkpoints and submits them to the registry as peer observations; the
  registry's fail-closed ingestion verifies signatures/cosignatures. Opt-in
  via `TESSERA_GOSSIP_PEERS` / chart `witnessGossip.enabled`.
- bounded peer-directory discovery feed (`TESSERA_GOSSIP_PEER_DIRECTORY_URL`,
  optional `TESSERA_GOSSIP_PEER_DIRECTORY_TOKEN`; chart
  `witnessGossip.peerDirectoryUrl` + optional `peerDirectoryTokenSecretKey`):
  fetches a JSON `{ "peers": [{ "log_id", "tiles_base_url", "token"? }] }`
  document (up to 64 entries / 256 KiB / 10s timeout, validated
  http/https URLs without credentials/query/fragment), dedupes and merges it
  with static peers (still bounded at 64 total); a configured directory that
  fails to load fails the CronJob closed, and the directory still only
  supplies candidate peers whose checkpoints the registry verifies
  fail-closed.
- signed peer-directory verification (optional `TESSERA_GOSSIP_PEER_DIRECTORY_KEYS`
  trusted public-key map): detached Ed25519/ECDSA P-256 signature over the
  canonical `signet-peer-directory-v1` envelope with sequence, validity
  window, peer `witness_ids`/opaque `token_ref` (tokens resolved locally, never
  inline), HTTPS-only default, private/loopback/link-local literal URL
  rejection, redirect refusal, and bounded size/peer counts; optional
  `TESSERA_GOSSIP_PEER_DIRECTORY_SEQUENCE_FILE` persists the last accepted
  sequence to refuse downgrades; explicit dev opt-in
  `TESSERA_GOSSIP_ALLOW_INSECURE_HTTP`; chart `witnessGossip.peerDirectoryTrustedKeysSecretKey`/
  `peerDirectoryTokensSecretKey`/`allowInsecureHttp`.
- API-only signed gossip peer announcements: trusted transparency log
  checkpoint keys sign canonical `signet.gossip-peer-announcement.v1` payloads
  over a public HTTPS tiles base URL (`POST /v1/transparency-logs/{logId}/gossip-peer-announcements`,
  `transparency-logs:write`, audited); announcements are stored as CAS
  artifacts + `GOSSIP_PEER_ANNOUNCEMENT` graph records with monotonic per-log
  sequence, bounded validity windows (≤365 days), replay idempotency, and
  explicit conflict/untrusted/invalid error codes. Read-only listing
  (`GET /v1/transparency-logs/gossip-peer-announcements?active_only=true`,
  per-log route, TS/Python SDK `listGossipPeerAnnouncements`/`list_gossip_peer_announcements`)
  drives opt-in sidecar discovery (`TESSERA_GOSSIP_REGISTRY_PEER_ANNOUNCEMENTS`);
  announcements are candidate hints only — the registry remains the fail-closed
  checkpoint/cosignature verifier. Chart `witnessGossip.registryPeerAnnouncements`.

- versioned API-only witness policies (`POST /v1/transparency-logs/{logId}/witness-policy`,
  `transparency-logs:write`, audited; optimistic `expected_version` with
  idempotent replay; CAS artifact + `TRANSPARENCY_WITNESS_POLICY` graph record
  with monotonic versions): bounded required quorum (1..1000), optional allowed
  witness ids (≤200), optional allowed witness key algorithms (trusted-key
  algorithm strings), and optional max checkpoint age (1..365 days). Built-in
  witness trust/revocation/distinctness/key-window/quorum checks are never
  relaxed; policy evaluation is additive. `GET .../witness-policy` returns
  current + immutable history; log details include the current policy;
  verification includes an optional `witness_policy` block (`satisfied`,
  `eligible_witness_ids`/count, checkpoint age, violations) and fails closed
  with `verification_status: "witness_policy_unmet"` when unmet. Read-only
  verification/log types are exposed through API/OpenAPI, MCP log/verification
  tools, TS/Python SDK (`getTransparencyWitnessPolicy`/`get_transparency_witness_policy`),
  and the webapp `/transparency` panels.
- optional sidecar witness-agent mode (`witness-agent-main.ts`, disabled
  default via chart `witnessAgent.enabled`): operator-provided witness id and
  private key from deployment secret env refs only (never persisted to
  graph/CAS), observes configured logs (≤32) through the registry verification
  endpoint, fails closed on untrusted/revoked/invalid checkpoints, requires
  the configured witness to be attached, currently trusted, and key-resolved,
  skips witness identities/algorithms excluded by the active policy or already
  verified, and submits detached witness attestations and/or signed-note
  witness cosignatures (`TESSERA_WITNESS_AGENT_SIGNATURE_MODE` =
  `attestation` default / `cosignature` / `both`) through the API-only
  checkpoint route for ed25519 or ecdsa-p256-sha256 with a bounded per-run
  submission cap. It confirms acceptance via the registry verification read
  (including the exact submitted checkpoint URN) before reporting success.
  Optional witness-to-witness gossip targets
  (`TESSERA_WITNESS_AGENT_GOSSIP_TARGETS`) emit configured checkpoint gossip
  events (`source_channel: "witness_agent"`); per-run emissions are bounded,
  target attachment/trust is enforced by the registry at gossip time, direct
  and relayed gossip events are idempotent per delivery tuple (deterministic
  event id plus atomic insert, including concurrent repeats), and same-body
  checkpoint resubmissions preserve prior signed-note cosignature lines and
  valid detached attestations (reusing evidence artifacts; exact identical
  replay is idempotent). The registry still verifies
  attachment/trust/policy/signature/cosignature/gossip provenance fail-closed.

Not implemented yet:
- open peer-to-peer gossip discovery beyond static peers, signed directories,
  registry-hosted signed announcements, and explicit configured witness-agent
  gossip targets (no arbitrary unauthenticated peer exchange)
- split-view forensics beyond the registered checkpoint/observation evidence
  set (per-log deterministic observation provenance and split-view summary are
  implemented; cross-network discovery/monitoring remains proposed)

### AWS deployment shape now supported

The repo now has a minimal but credible AWS deployment seam for the current companion architecture:
- one shared S3 bucket for registry CAS objects plus Tessera tiles/checkpoints and append-intent staging
- one Aurora MySQL Serverless v2 cluster for the Tessera runtime state
- one Secrets Manager secret containing the runtime DB connection payload

The intended wiring is:
- `service/api`
  - uses the registry artifact S3 env block
- `service/tessera-sidecar`
  - uses the bucket + prefix env block
- `service/tessera-runtime`
  - uses `TESSERA_BUCKET`
  - uses `TESSERA_AWS_REGION`
  - uses `TESSERA_DB_SECRET_ARN`

The most useful operator entrypoint is now:
- `infra/terraform/examples/dev/registry-tessera-aws-backend`

That example gives humans two indirection choices:
- remote-state consume the outputs directly
- copy/paste the emitted env blocks while keeping the DB credentials hidden behind the secret ARN and the bucket layout optionally hidden behind SSM parameter names

Inside this repo, the next real deployment step is now wired to the compose-backed operator path:
- run `terraform apply` in `infra/terraform/examples/dev/registry-tessera-aws-backend`
- then run `cd signet/infra && make wire-tessera-aws`

That command writes managed Terraform-backed env overrides into:
- `service/api/infra/.env`
- `service/tessera-sidecar/infra/.env`
- `service/tessera-runtime/infra/.env`

So the current local/operator runtime path can consume the AWS bucket/prefix/secret outputs without manual editing.

### Recommended local dev direction

#### Short answer

For local dev, start with an **optional Docker companion** that uses an S3-backed sidecar seam first, then graduate to a real Tessera personality once the narrow append/reference flow is proven.

#### Why S3-first now

The repo already supports S3-backed artifact storage, and the immediate goal has shifted from "prove a local Tessera process exists" to "move registry artifacts off local disk and reserve a real bucket/prefix layout for future Tessera work".

That makes an S3-first companion path the better next move because it:
- aligns with the existing `S3CasArtifactStore`
- avoids investing in a POSIX-only local layout we already know we do not want as the main direction
- gives us a real shared storage seam for both registry artifacts and future Tessera tiles/append objects
- keeps the future Tessera personality work focused on append/checkpoint semantics rather than redoing storage decisions

#### What to avoid first

Do **not** start by:
- introducing a new canonical `service/tessera` authority for registry logic
- forcing a cloud driver into local dev before we prove the personality/API fit
- trying to replace Fuseki with Tessera

### Proposed dev plan

#### Phase 0. Keep the current registry trust story as the truth layer

Continue using:
- `service/registry`
- `service/api`
- current transparency sample graph

This remains the baseline proof and regression layer.

#### Phase 1. Add an optional local Tessera companion profile

Recommended shape:
- Docker compose profile, not always-on default service
- S3-backed companion sidecar first
- one exposed HTTP port for sidecar health/config/append-intent staging
- shared bucket/prefixes reserved for:
  - registry artifact CAS
  - future Tessera tiles/checkpoints
  - append-intent/request objects

Why optional:
- most developers do not need Tessera running for ordinary registry work
- transparency-backend experiments should not make the default stack heavier

#### Phase 2. Add a tiny bridge, not a new authority

The first integration should be narrow:
- append or stage a canonical governance or publication digest into the Tessera-sidecar/S3 seam
- reserve the prefix and object shape that a future Tessera personality can consume
- later read back checkpoint/proof references
- store those references in the registry evidence model

This first real bridge now exists in the repo:
- publish/certify flows can call the sidecar
- the sidecar returns an S3 reference for the append-intent object
- the sidecar can also submit into the runtime and return entry/checkpoint metadata
- those references are preserved on publication envelopes and governance artifacts

Publication verification can now expose a stronger statement than only:
- "submitted to Tessera"

It can now also expose:
- "committed by checkpoint X"

through returned checkpoint URL / tree size / root hash / checkpoint-note digest metadata when the runtime observes a published checkpoint for the submitted entry.

The stronger proof object now includes:
- a checkpoint artifact stored in the registry CAS when the checkpoint note can be fetched
- a publication-level append-intent verification summary
- governance-artifact append-intent verification summaries

That gives us a much more useful human trust story than only a raw sidecar response.

This should be treated as a companion integration path, not a takeover of verification semantics.

#### Phase 3. Add focused local proofs

Once Phase 2 exists, add tests that prove:
- registry event digest appended to Tessera
- checkpoint/proof references stored in registry artifacts
- registry verification surfaces can explain the linkage

#### Phase 4. Only then consider broader productization

After the companion path is stable:
- decide whether to keep Tessera as a tool/companion process
- or promote it into a more formal local service profile with clearer operator commands

### Suggested compose shape

Implemented now:
- a `tessera` profile under `infra/docker-compose.yml`: `make up-tessera` adds the self-contained local overlay, while `make up-tessera-aws` starts the profile from env-file/Terraform AWS values
- `service/tessera-sidecar` behind a bearer token
- a local S3-compatible store (`tessera-s3`, digest-pinned moto) plus one-shot
  bucket bootstrap (`tessera-s3-init`) so no AWS account/credentials are needed
- a generated local dev signed-note key (`scripts/ensure-local-tessera-key.mjs`
  → `data/tessera/`, gitignored) and API/MCP verifier/auth/URL wiring supplied
  by the make target
- host ports exposed only for local dev and tests
- a shared local bucket/prefix layout for append-intent staging, native log
  state, and tlog-tiles reads

Implemented since:
- the sidecar runs a native RFC 6962 log (S3-backed tree state, signed-note
  checkpoints, inclusion proofs, tlog-tiles read API), and a real Go Tessera
  runtime companion exists (`service/tessera-runtime`, compose profile +
  Terraform seam)
- the local profile uses the native sidecar log by default for registry
  reconciliation/comparison; set
  `LOCAL_TESSERA_RUNTIME_ADD_URL=http://tessera-runtime:2024/v1/entries` to
  route append intents through the Go runtime companion instead (experimental
  append/checkpoint verification only; reconciliation and comparison require the
  native sidecar log, so leave it unset for those flows)
- the transparency companion stays separated from the `registry-graph`
  Fuseki container

Still intentionally next:
- productization choices: keep Tessera as a tool/companion process or promote
  it into a more formal local service profile with clearer operator commands

Conceptually:
- `registry-graph`
  - metadata graph inspection and persistence seam
- `tessera`
  - append-only transparency backend companion

### Recommended next implementation steps

1. Provision the shared S3 bucket/prefix layout. (done — Terraform module)
2. Move the registry artifact backend to S3 where desired. (done — S3 CAS lane)
3. Use the optional `tessera-sidecar` profile to validate bucket wiring and append-intent staging. (done)
4. Append a narrow class of registry governance-event digests into the sidecar seam first. (done — all lifecycle operations stage intents)
5. Add a real Tessera personality/runtime once the S3-backed integration contract is stable. (done — `service/tessera-runtime` + the sidecar's native log)

### Guidance for future agents

When integrating Tessera:
- keep `service/registry` as the canonical governance core
- keep `service/api` as the write authority
- treat Tessera as a companion append-only backend
- prefer the shared S3 bucket seam before adding a full Tessera runtime
- do not over-rotate into a separate platform before the narrow digest-append path is proven
