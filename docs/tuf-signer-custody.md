# Signet TUF external signer and timestamp renewal decision record

Status: implemented bounded profile (2026-12-30). This decision record defines
the custody boundary, external signer protocol, online timestamp renewal
behavior, scheduler bounds, and explicit non-goals for TUF signing.

## Decision

The registry never stores, receives, logs, or persists private TUF signing key
material. Online signing is opt-in and goes through an external `TufSigner`
port:

- **Production custody** belongs in an external signer service backed by
  KMS/HSM/secret-manager infrastructure (for example an AWS KMS asymmetric
  signing service, PKCS#11/HSM signer, or Vault-backed signer). The signer
  service exposes the strict HTTP(S) protocol below; the registry only holds
  the endpoint URL, optional exact-origin allowlist, optional bearer token in
  deployment secrets, timeout, and retry bounds.
- **Local development** uses the operator CLI helper
  `registry-operator tuf signer serve`, which binds loopback only and reads a
  local private-key PEM file. It is explicitly dev/test-only and is not a
  production custody solution.
- **Signer output is untrusted input.** Every returned signature is verified
  against the repository's current trusted root role keys, role threshold, and
  deployment PQC policy (`TUF_REQUIRE_PQC`, default true) through the existing
  accepted-metadata write path before any metadata is persisted. A signer can
  refuse or return invalid signatures; it cannot bypass root trust, expiry,
  root/snapshot binding, monotonic versions, or PQC policy.

The first implemented online operation is **timestamp renewal** for
repositories with paired snapshot/timestamp roles. Root, targets, delegated
targets, snapshot, and mirrors online signing remain follow-up work; callers
still submit those signed envelopes through the existing API-only write routes.

## `TufSigner` port and HTTP protocol

Core port: `service/registry/application/ports/tuf-signer.ts`.

Protocol identifier: `signet-tuf-signer-v1`.

Request (`POST` JSON to `TUF_SIGNER_URL`):

```json
{
  "protocol": "signet-tuf-signer-v1",
  "request_id": "tuf-timestamp-<deterministic-hash>",
  "repository_id": "signet",
  "role": "timestamp",
  "signed": {
    "_type": "timestamp",
    "spec_version": "1.0.37",
    "version": 2,
    "expires": "2030-01-01T01:00:00Z",
    "meta": {
      "snapshot.json": {
        "version": 1,
        "length": 1234,
        "hashes": { "sha256": "<64 hex>" }
      }
    },
    "signet": {
      "profile": "signet-root-targets-v1",
      "repository_id": "signet",
      "root_version": 1,
      "root_sha256": "<64 hex>"
    }
  },
  "signed_sha256": "<sha256 of canonical JCS signed bytes>",
  "expires": "2030-01-01T01:00:00Z",
  "keyids": ["<authorized timestamp role key id>"],
  "threshold": 1,
  "require_pqc": true
}
```

`request_id` is deterministic from the signing inputs (repository, role,
canonical signed SHA-256, expiry, authorized key IDs) so retries are
idempotent and cannot be confused with another payload.

Response:

```json
{
  "protocol": "signet-tuf-signer-v1",
  "request_id": "tuf-timestamp-<deterministic-hash>",
  "signatures": [
    { "keyid": "<64 lowercase hex>", "sig": "<lowercase even-length hex>" }
  ],
  "signer": {
    "key_refs": ["kms://signet/timestamp-key"],
    "algorithms": ["ml-dsa-65"],
    "signed_at": "2030-01-01T00:00:00Z"
  }
}
```

Strict adapter behavior (`HttpTufSigner`):

- `TUF_SIGNER_URL` must be `https` (explicit `TUF_SIGNER_ALLOW_HTTP=true` only
  for dev/test; rejected in production), with no embedded credentials or
  fragment. Optional `TUF_SIGNER_ALLOWED_ORIGINS` is an exact-origin allowlist
  and the configured signer origin must be included.
- HTTP redirects are refused (`redirect: "error"`). The request body is sent
  as JSON with optional `Authorization: Bearer` from `TUF_SIGNER_TOKEN`; the
  token is never logged or recorded.
- Timeout `TUF_SIGNER_TIMEOUT_MS` (100..30000, default 5000) bounds each
  attempt; `TUF_SIGNER_MAX_ATTEMPTS` (1..5, default 2) retries only network,
  timeout, 408, 429, and 5xx failures with a short bounded backoff.
- Responses are bounded to 64 KiB, valid UTF-8 JSON, with exact protocol and
  request ID, 1..64 unique lowercase-hex signatures, no extension fields, and
  sanitized signer audit metadata (`key_refs`/`algorithms` bounded labels,
  optional UTC `signed_at`). Malformed output fails with
  `TUF_SIGNER_RESPONSE_INVALID`.
- Signer errors surface as `TUF_SIGNER_NOT_CONFIGURED` (503),
  `TUF_SIGNER_UNAVAILABLE`/`TUF_SIGNER_TIMEOUT`/`TUF_SIGNER_RESPONSE_INVALID`
  (502), or the existing trusted-metadata verification errors (for example
  `TUF_THRESHOLD_NOT_MET` / `TUF_PQC_THRESHOLD_NOT_MET`, 409). Signer failures
  never modify current metadata; failed renewals are audited as denied writes.

## Online timestamp renewal

Route: `POST /v1/tuf/repositories/{repositoryId}/timestamp/renew` (`tuf:write`,
audited; JSON body optionally `{ "min_remaining_seconds": 0..31536000,
"lifetime_seconds": 1..31536000 }`).

Operation:

1. Require TUF enabled, a configured external signer, a valid unexpired root,
   a valid unexpired snapshot with valid targets/delegated chain, and paired
   snapshot/timestamp roles.
2. Load the current timestamp claim if present and validate its role, root
   binding, root-configured timestamp threshold/PQC, expiry bounds against
   root/snapshot, and snapshot meta binding. An expired current timestamp is
   allowed to be renewed; an invalid chain (bad threshold, wrong root/snapshot
   binding, unsupported roles) fails closed and is never silently repaired.
3. If `min_remaining_seconds` is supplied and the current timestamp is not
   expired and has at least that much lifetime remaining, return `200` with
   `renewed: false`, `skipped: true`, `reason: "timestamp_fresh"`, current
   details, and remaining seconds without calling the signer or writing.
4. Compute the next timestamp: `version = current + 1` (or `1` when no
   timestamp claims exist), expiry = `floor(now to second) +
   lifetime_seconds`, clamped to root and snapshot expiry and never shortened
   below the current timestamp expiry. Default lifetime and maximum lifetime
   come from `TUF_TIMESTAMP_DEFAULT_LIFETIME_SECONDS` (default 86400) and
   `TUF_TIMESTAMP_MAX_LIFETIME_SECONDS` (default 604800); the default cannot
   exceed the maximum. Requested lifetime above the configured maximum fails
   with `TUF_TIMESTAMP_RENEWAL_INVALID` before signer use. No future validity
   window before snapshot/root expiry fails with
   `TUF_TIMESTAMP_RENEWAL_BLOCKED` (409).
5. Request signatures from the configured signer for the canonical signed
   timestamp payload, validate the untrusted response shape, build the
   canonical JSON envelope, and submit it through the existing timestamp
   acceptance path (signature threshold, PQC policy, expiry, root binding,
   snapshot binding, monotonic version allocation, exact identical replay).
   A concurrent/retried request that generates the same signed payload and
   deterministic signatures can replay idempotently (`created: false`,
   `reason: "replayed"`, 200); conflicting bytes for one version fail with
   `TUF_VERSION_CONFLICT` (409). Successful creation returns `201` with
   accepted details and renewal summary (signer audit key refs/algorithms,
   versions, expiry, clamping flags, remaining seconds).
6. Audit every request: raw input carries repository ID and optional bounds;
   successful/ skipped renewal audit events add sanitized signer request ID,
   key refs, algorithms, and timestamp (never secrets or private material).

## Schedulers and read-only posture

Both schedulers are disabled by default and only call the same bounded core
renewal operation:

- **Helm**: `tufTimestamp.enabled=false` default; enabling requires
  `tuf.enabled=true`, `tuf.signer.url`, non-empty comma-separated
  `tufTimestamp.repositories`, and `tufTimestamp.apiKeySecretRef` (Secret key
  `tuf-timestamp-api-key`, API key with `tuf:write` or legacy write/full
  access). `tufTimestamp.maxRepositories` (1..200, default 50),
  `tufTimestamp.minRemainingSeconds` (0..31536000, default 3600), and
  `tufTimestamp.schedule` bound each run. The CronJob calls
  `POST .../timestamp/renew` per repository in order, skips fresh timestamps,
  and exits non-zero on any failure with metadata unchanged.
- **Cloudflare Workers**: `TUF_TIMESTAMP_ENABLED=false` default; invalid
  boolean/config values fail the scheduled invocation before work. Enabling
  requires `TUF_ENABLED=true`, valid `TUF_TIMESTAMP_REPOSITORIES`
  (comma-separated, no duplicates, 1..`TUF_TIMESTAMP_MAX_REPOSITORIES`
  default 50), and an external signer configured through the same env vars.
  `TUF_TIMESTAMP_MIN_REMAINING_SECONDS` defaults 3600. The scheduled handler
  attempts all configured repositories, logs per-repository outcomes, and
  rejects the invocation when any repository fails.
- **Read-only posture**: `GET /v1/tuf/repositories/{repositoryId}/status`
  includes optional `expiry_posture.timestamp` and
  `expiry_posture.snapshot` (`expires`, whole `remaining_seconds` including
  negative when expired, `state: "ok"|"expiring"|"expired"` relative to
  `TUF_TIMESTAMP_EXPIRING_WITHIN_SECONDS`, default 86400). The `/tuf` webapp
  page renders these warnings read-only; MCP `registry.get_tuf_status` and
  SDK status types expose the same field. This is awareness/readiness only —
  nothing automatically repairs an invalid chain or rotates root keys.

## Secret/configuration reference

| Variable | Default | Purpose |
|---|---|---|
| `TUF_SIGNER_URL` | unset | External signer endpoint; unset disables online signing |
| `TUF_SIGNER_ALLOWED_ORIGINS` | unset | Comma-separated exact origins allowed for the signer URL |
| `TUF_SIGNER_TOKEN` | unset | Optional bearer token from deployment secrets |
| `TUF_SIGNER_TIMEOUT_MS` | `5000` | Per-attempt timeout (100..30000) |
| `TUF_SIGNER_MAX_ATTEMPTS` | `2` | Bounded retry attempts (1..5) |
| `TUF_SIGNER_ALLOW_HTTP` | `false` | Dev/test-only HTTP opt-in; rejected in production |
| `TUF_TIMESTAMP_DEFAULT_LIFETIME_SECONDS` | `86400` | Default renewal lifetime |
| `TUF_TIMESTAMP_MAX_LIFETIME_SECONDS` | `604800` | Maximum requested/default lifetime |
| `TUF_TIMESTAMP_EXPIRING_WITHIN_SECONDS` | `86400` | Status expiry warning threshold |

## Local development signer

`registry-operator tuf signer serve --key-file <pem> --keyid <hex>
--repository-id <id> [--repository-id ...] [--host 127.0.0.1|::1|localhost]
[--port 8787] [--key-ref local-dev-key-file]` serves `POST /sign` on loopback
only. It accepts Ed25519, Ed448, ECDSA P-256/P-384, RSA-PSS (2048..8192-bit),
and ML-DSA-44/65/87 private keys, signs only `timestamp` requests for the
authorized repository IDs whose canonical signed digest and expiry match the
request and whose `keyids` include the configured key ID, and requires
`Content-Type: application/json`. It logs the listening URL and public
metadata only. Never use it for production custody or expose it beyond
loopback.

## Key rotation and compromise runbook

See `docs/runbooks/tuf-timestamp-rotation.md` for the operator procedure:
rotate root role keys through the existing dual-threshold root rotation route,
update the external signer key mapping out of band, verify the new role keys
and a timestamp renewal, then retire old key refs. On compromise, rotate the
root/affected roles immediately through the API (old-root threshold required),
update signer configuration, and verify renewed metadata and audit records;
the registry never performs automatic root rotation or key revocation.

## Explicit limits

- Only online **timestamp** renewal is implemented. Online root, targets,
  delegated targets, snapshot, and mirrors signing are not implemented.
- No private-key custody, HSM/KMS client SDK, or signer service is built into
  the registry, MCP, webapp, or CLI server (beyond the loopback dev helper);
  production custody is an external service implementing the protocol.
- No automatic bootstrap, root rotation, snapshot renewal, chain repair,
  rollback recovery, or old-key revocation.
- No two-party distributed signer quorum protocol beyond returning signatures
  for independent verification; the signer must hold/access the role keys.
- Scheduler bounds are per-run caps; neither scheduler provides exactly-once
  delivery across retries (freshness skip + monotonic single-version claims
  keep retries safe and conflict-free).
