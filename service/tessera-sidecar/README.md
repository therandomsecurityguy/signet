## `service/tessera-sidecar` - Tessera S3 Companion

This service is a narrow companion for **Signet** transparency work.

It is **not** a full Tessera deployment.

Implemented now:
- health and readiness endpoints
- config summary endpoint
- append-intent staging into an S3 prefix reserved for Tessera-related workflows
- real registry publish/certify flows can now call this sidecar when `TESSERA_SIDECAR_URL` and `TRANSPARENCY_APPEND_LOG_ID` are configured in `service/api`
- when a Tessera runtime is configured, the sidecar can submit the append-intent record and return published-checkpoint metadata when available
- native RFC 6962 companion log (activated by `TESSERA_LOG_PRIVATE_KEY` or `TESSERA_LOG_NOTE_KEY`): append-intent records are appended as leaves with S3-backed tree state, signed checkpoints are published (`TESSERA_LOG_ORIGIN` sets the note origin), and per-entry inclusion proofs are served on `GET /v1/logs/*`
- `service/api` can reconcile recorded append intents against this log (`POST /v1/transparency-logs/reconcile`), verifying record digests, leaf hashes, inclusion proofs, and checkpoint signatures against a trusted `TESSERA_LOG_PUBLIC_KEY`

Auth is fail-closed: `healthz`, `readyz`, `/v1`, and `/v1/config` stay open
for probes/discovery; every other `/v1/*` route returns 401 unless the shared
bearer token matches. Without `TESSERA_SIDECAR_AUTH_TOKEN` the sidecar also
returns 401 (`SIDECAR_AUTH_NOT_CONFIGURED`) until
`TESSERA_SIDECAR_ALLOW_UNAUTHENTICATED=true` explicitly opts out for local
development. Within a cluster, the chart's network policy additionally limits
ingress to the api/mcp pods.

External witness gossip transport (implemented):
- `gossip-main.ts` CronJob entry dials configured peer logs' C2SP tlog-tiles
  checkpoints (`GET <tilesBaseUrl>/checkpoint`) and submits the raw signed
  notes to the registry as peer observations
  (`POST /v1/transparency-logs/{logId}/observations`, `observed_from_type:
  'peer'`). The registry verifies checkpoint signatures + witness
  cosignatures fail-closed before storing anything — the dialer only
  transports bytes and never decides trust.
- Env: `TESSERA_GOSSIP_PEERS` (comma-separated `<logId>=<tilesBaseUrl>[#token]`,
  at most 64 peers), optional `TESSERA_GOSSIP_PEER_DIRECTORY_URL` /
  `TESSERA_GOSSIP_PEER_DIRECTORY_TOKEN` for a bounded monitor peer-directory
  feed, `TESSERA_GOSSIP_API_ORIGIN`,
  `TESSERA_GOSSIP_API_TOKEN` (transparency write scope),
  `TESSERA_GOSSIP_OBSERVER_ID`.
- Signed peer directory profile (`TESSERA_GOSSIP_PEER_DIRECTORY_KEYS` JSON map
  `key_id -> { algorithm: "ed25519" | "ecdsa-p256-sha256", public_key_pem }`):
  verifies a detached signature over the canonical JSON
  `{ "version": "signet-peer-directory-v1", "sequence", "issued_at",
  "expires_at", "peers": [{ "log_id", "origin?", "tiles_base_url",
  "witness_ids"?, "token_ref"? }] }` envelope. Rejects expiry/not-yet-valid,
  sequence downgrade (against optional
  `TESSERA_GOSSIP_PEER_DIRECTORY_SEQUENCE_FILE` state), untrusted keys, inline
  tokens (only local `token_ref` resolution via
  `TESSERA_GOSSIP_PEER_DIRECTORY_TOKENS` JSON map), malformed/extra fields,
  non-HTTPS or private/loopback/link-local literal URLs (unless explicit
  `TESSERA_GOSSIP_ALLOW_INSECURE_HTTP=true` local-dev opt-in), and oversized
  responses (256 KiB / 64 peers / 10s). Redirects are refused.
- Registry peer announcements: with
  `TESSERA_GOSSIP_REGISTRY_PEER_ANNOUNCEMENTS=true` the dialer also fetches
  active signed announcements from
  `GET /v1/transparency-logs/gossip-peer-announcements?active_only=true` and
  merges them with static/directory peers under the 64-peer cap. Without peers
  the job is a no-op success; a configured directory/announcement feed that
  fails to load fails the job closed. Chart: `witnessGossip.enabled` +
  `witnessGossip.peers` / `peerDirectoryUrl` / optional
  `peerDirectoryTokenSecretKey` / `peerDirectoryTrustedKeysSecretKey` /
  `peerDirectoryTokensSecretKey` / `registryPeerAnnouncements` /
  `allowInsecureHttp` (CronJob `witness-gossip-cronjob.yaml`).
- Tree-size dedup: a checkpoint not newer than the last observed size is
  skipped (no redundant submissions).

- optional witness-agent mode (`witness-agent-main.ts`, chart `witnessAgent.enabled`
  default false): `TESSERA_WITNESS_ID`, `TESSERA_WITNESS_PRIVATE_KEY_PEM`
  (secret env only; never graph/CAS), `TESSERA_WITNESS_ALGORITHM`
  (`ed25519` default or `ecdsa-p256-sha256`), `TESSERA_WITNESS_AGENT_LOG_IDS`
  (comma-separated ≤32), `TESSERA_GOSSIP_API_ORIGIN`/`TESSERA_GOSSIP_API_TOKEN`
  (`transparency-logs:write`), optional `TESSERA_WITNESS_AGENT_SIGNATURE_MODE`
  (`attestation` default, `cosignature`, or `both`), optional
  `TESSERA_WITNESS_AGENT_GOSSIP_TARGETS` (JSON object mapping log ids to
  attached target witness-id arrays, bounded 32 logs / 8 targets per log),
  and optional `TESSERA_WITNESS_AGENT_MAX_SUBMISSIONS` (1..64, default 32).
  Observes `GET /v1/transparency-logs/{logId}/verification`, refuses
  untrusted/revoked/clean-checkpoint-failed logs, fails closed unless the
  configured witness is attached, currently trusted, and key-resolved,
  skips already-verified or policy-excluded witness identities/algorithms,
  and submits detached attestations and/or signed-note witness cosignatures
  through the API-only checkpoint route (Ed25519 name-bound spec hints or
  legacy ECDSA SPKI hints). After submission it re-reads verification to
  confirm the registry counted this witness's evidence before reporting
  success (matching the exact returned checkpoint URN). When configured, it
  emits per-run bounded witness-to-witness gossip events
  (`source_channel: "witness_agent"`) for the evidenced checkpoint artifact;
  target attachment/trust is enforced by the registry at gossip time, and
  direct/relayed gossip events use deterministic tuple event ids with atomic
  insertion so repeated/concurrent scheduled runs converge on one event.
  Same-body checkpoint resubmissions preserve prior signed-note cosignature
  lines and valid detached attestations (reusing evidence artifacts; exact
  identical replay is idempotent). The registry still verifies attachment,
  trust, policy, signatures, cosignatures, and gossip provenance fail-closed.

Not implemented yet:
- witness-policy storage/evaluation is owned by the registry; the sidecar only
  reads verification output to avoid excluded submissions
- arbitrary peer-to-peer exchange or unauthenticated URL discovery beyond static
  peers, signed directories, registry announcements, and explicit configured
  witness-to-witness gossip targets

### Why it exists

Tessera is a library, not a drop-in microservice stack.

This sidecar gives the repo a practical bridge:
- the registry can move artifact storage to S3
- transparency-related append intents can be staged in the same locked-down bucket
- local/dev environments can validate bucket wiring and the future integration seam without over-claiming that Tessera itself is fully wired in-process

### Run locally

```bash
cd signet/service/tessera-sidecar
npm install
npm run dev
```

Self-contained Docker Compose profile (from `infra/`):

```bash
make up-tessera
```

That target adds the local-only `infra/docker-compose.tessera.yml` overlay,
generates a gitignored local signed-note key under `data/tessera/` (origin
override `TESSERA_LOCAL_ORIGIN`), starts the S3-compatible store + bucket
bootstrap (`tessera-s3-init` runs the `ensure-bucket` helper), starts the
sidecar with bearer auth and its native companion log enabled, and wires
API/MCP with the sidecar URL, auth token, append log id, and verifier key. Set
`LOCAL_TESSERA_RUNTIME_ADD_URL=http://tessera-runtime:2024/v1/entries` to route
append intents through the Go runtime instead of the native sidecar log
(experimental append/checkpoint path; reconciliation/comparison require the
native log, so leave it unset for those flows). The default `make up` stack and
AWS env-file wiring are unaffected; the local moto S3 store is in-memory and
resets when its container is recreated.

### Example env

See:
- `../../infra/.env.example`

Important values:
- `TESSERA_SIDECAR_BUCKET`
- `TESSERA_SIDECAR_REGION`
- `TESSERA_SIDECAR_TILES_PREFIX`
- `TESSERA_SIDECAR_REQUESTS_PREFIX`
- `TESSERA_LOG_PRIVATE_KEY` (legacy PEM; enables the native companion log with SPKI-hint checkpoints)
- `TESSERA_LOG_NOTE_KEY` (transparency-dev spec note key, `PRIVATE+KEY+<name>+<hash8hex>+<base64>`; enables spec-format checkpoints — pure Ed25519 with the name-bound key hash, byte-identical to x/mod sumdb/note output. Mutually exclusive with `TESSERA_LOG_PRIVATE_KEY`; the key name must equal `TESSERA_LOG_ORIGIN`. Generate with `node scripts/make-tessera-note-key.mjs <origin>`)
- `TESSERA_LOG_ORIGIN` (checkpoint note origin, default `signet-tessera.local`)
- `TESSERA_SIDECAR_AUTH_TOKEN` (shared bearer token; `/v1/*` calls must present it — the registry sends it from its own `TESSERA_SIDECAR_AUTH_TOKEN`)
- `TESSERA_SIDECAR_ALLOW_UNAUTHENTICATED=true` (explicit local-development opt-out; without it a missing token fails closed)

If you used the Terraform AWS backend example, the fastest operator path is:

```bash
cd signet/infra
make wire-tessera-aws
```

That updates the compose-backed service env files directly instead of requiring manual copy/paste from `terraform output`.

### Endpoints

- `GET /healthz`
- `GET /readyz`
- `GET /v1`
- `GET /v1/config`
- `POST /v1/append-intents`
- `GET /v1/logs` (501 unless the native log is configured)
- `GET /v1/logs/{logId}`
- `GET /v1/logs/{logId}/entries/{index}`

### tlog-tiles read API (C2SP layout)

Per-log static base `GET /tiles/{logId}/…`, served from current state so
ecosystem tooling (witnesses, verifiers, tessera/hammer clients) can consume
the companion log:

- `GET /tiles/{logId}/checkpoint` — the current signed checkpoint note
  (text/plain)
- `GET /tiles/{logId}/tile/{L}/{N}[.p/{w}]` — hash tiles: the row of node
  hashes at tree level `L*8`, up to 256 per tile, with the spec's grouped
  decimal indexes (`x%03d/…/%03d`) and partial suffixes for the rightmost
  incomplete tile at the current tree size (`application/octet-stream`)
- `GET /tiles/{logId}/tile/entries/{N}[.p/{w}]` — entry bundles: the log's
  leaf DATA (Signet's canonical append-intent record bytes), each prefixed
  with a big-endian uint16 length

Stale partial widths, non-canonical paths, and tiles beyond the current tree
size return 404; the same bearer-auth policy as `/v1/*` applies. The layout
is fixture-verified against the real transparency-dev `tessera/api` +
`api/layout` packages (`service/tessera-runtime/testdata/tiles/`).

### First real integration path

The current intended first real flow is:
1. `service/api` publishes or certifies a governed agent/skill version
2. `service/registry` builds the publication envelope and governance artifacts
3. the registry calls `POST /v1/append-intents`
4. the sidecar stores an append-intent object in S3
5. the sidecar either submits that record to `tessera-runtime` (when `TESSERA_RUNTIME_ADD_URL` is set) or appends it to the native companion log and returns signed-checkpoint metadata
6. the returned S3 and Tessera metadata is preserved back into the registry evidence model
7. `POST /v1/transparency-logs/reconcile` re-fetches each recorded entry and re-verifies digest, inclusion, and checkpoint signature end to end

This is still a companion bridge, but it is now beyond staging-only behavior.
