# TUF timestamp signer custody and key rotation runbook

This runbook covers enabling online TUF timestamp renewal, operating the
external signer seam, and rotating/compromising TUF role keys. The registry
never stores private TUF keys; custody stays in your external signer service
(KMS/HSM/secret manager) or, for local development only, the loopback
`registry-operator tuf signer serve` helper.

## 1. Prerequisites

1. TUF is enabled (`TUF_ENABLED=true` / `tuf.enabled=true`) with out-of-band
   pinned bootstrap root digests (`TUF_ROOT_BOOTSTRAP`) and a repository whose
   root declares paired `snapshot` and `timestamp` roles.
2. An external signer service implements `signet-tuf-signer-v1` (see
   `docs/tuf-signer-custody.md`) with timestamp role keys held in
   KMS/HSM/secret manager. It must return hex signatures compatible with the
   root role key type (ML-DSA-44/65/87 when `TUF_REQUIRE_PQC=true`, the default).
3. The signer endpoint is HTTPS with an exact origin allowlist
   (`TUF_SIGNER_ALLOWED_ORIGINS`). Put the bearer token, if any, in a
   deployment Secret (`TUF_SIGNER_TOKEN`); never put tokens or private keys in
   chart values, graph nodes, or CAS.
4. A management-plane API key with `tuf:write` (or legacy write/full access)
   is available for manual renewal and the scheduler secret
   (`tuf-timestamp-api-key` in the Helm `tufTimestamp.apiKeySecretRef` Secret).

## 2. Enable online renewal

### Manual API / CLI / SDK

```bash
# Optional manual renewal (no min_remaining_seconds means renew now)
registry-operator tuf timestamp renew \
  --repository-id signet \
  --api-token "$SIGNET_API_TOKEN" \
  --lifetime-seconds 3600
```

The same call is available through:
- API: `POST /v1/tuf/repositories/{repositoryId}/timestamp/renew`
- TS SDK: `client.renewTufTimestamp('signet', { min_remaining_seconds, lifetime_seconds })`
- Python SDK: `client.renew_tuf_timestamp('signet', min_remaining_seconds=..., lifetime_seconds=...)`

Pass `min_remaining_seconds` to skip renewal when the current timestamp is
still fresh enough (returns `200` with `skipped: true` and
`reason: "timestamp_fresh"`).

### Helm scheduler

Set values (see `values.yaml` schema):

```yaml
tuf:
  enabled: true
  bootstrapRoots:
    signet: "<64-hex-root-doc-sha256>"
  signer:
    url: "https://signer.internal.example/sign"
    allowedOrigins: "https://signer.internal.example"
    tokenSecretRef: "signet-tuf-signer"   # key: tuf-signer-token
    tokenSecretKey: "tuf-signer-token"
    timeoutMs: 5000
    maxAttempts: 2
    allowHttp: false
  timestampRenewal:
    defaultLifetimeSeconds: 86400
    maxLifetimeSeconds: 604800
    expiringWithinSeconds: 86400
tufTimestamp:
  enabled: true
  schedule: "*/30 * * * *"
  repositories: "signet"
  minRemainingSeconds: 3600
  maxRepositories: 50
  apiKeySecretRef: "signet-tuf-timestamp"   # key: tuf-timestamp-api-key
```

The chart fails rendering when `tufTimestamp.enabled` is missing
`TUF_ENABLED`/`tuf.enabled`, `tuf.signer.url`, repositories, or the API key
Secret reference. The CronJob calls renewal for each repository, logs bounded
summaries, exits non-zero on failure, and never performs root rotation or
snapshot renewal.

### Cloudflare Workers scheduler

Set API Worker vars/secrets:

- `TUF_ENABLED=true`, `TUF_ROOT_BOOTSTRAP`, `TUF_REQUIRE_PQC`
- `TUF_SIGNER_URL`, `TUF_SIGNER_ALLOWED_ORIGINS`, optional `TUF_SIGNER_TOKEN`,
  `TUF_SIGNER_TIMEOUT_MS`, `TUF_SIGNER_MAX_ATTEMPTS`
- `TUF_TIMESTAMP_ENABLED=true`
- `TUF_TIMESTAMP_REPOSITORIES=signet` (comma-separated, max
  `TUF_TIMESTAMP_MAX_REPOSITORIES` default 50)
- `TUF_TIMESTAMP_MIN_REMAINING_SECONDS=3600` (0..31536000)
- `TUF_TIMESTAMP_DEFAULT_LIFETIME_SECONDS`,
  `TUF_TIMESTAMP_MAX_LIFETIME_SECONDS`,
  `TUF_TIMESTAMP_EXPIRING_WITHIN_SECONDS`

The scheduled handler runs in-process over the same core operation, attempts
all configured repositories, and rejects the scheduled invocation when any
repository fails. It requires an existing `[triggers]` cron block in
`wrangler.api.toml`.

## 3. Verify posture and readiness

- `GET /v1/tuf/repositories/{repositoryId}/status` (anonymous, read-only)
  includes `expiry_posture.timestamp`/`expiry_posture.snapshot` with
  `expires`, `remaining_seconds`, and `state` (`ok`/`expiring`/`expired`).
- `registry-operator tuf status --repository-id <id>` and the webapp `/tuf`
  page render the same warnings; MCP `registry.get_tuf_status` exposes them
  read-only.
- Check audit events for `/timestamp/renew`: successful/skipped requests carry
  sanitized signer `key_refs`, `algorithms`, `request_id`, and `signed_at`;
  denied failures carry the explicit `TUF_SIGNER_*`/`TUF_*` error code.
- Confirm renewed metadata verifies:
  `registry-operator verify tuf-timestamp --root <root> --root-sha256 <hex> --timestamp <timestamp> --snapshot <snapshot> --now <utc>`.
- If renewal repeatedly fails (signer unreachable, `TUF_SIGNER_RESPONSE_INVALID`,
  `TUF_PQC_THRESHOLD_NOT_MET`, expired snapshot/root), current metadata remains
  unchanged. Fix the signer or submit a fresh signed snapshot through the
  existing API write before timestamp renewal can succeed; do not bypass PQC
  policy to force acceptance.

## 4. Key rotation procedure

1. **Prepare new root/key material** out of band. Stage the new timestamp role
   key in the signer service and record its `keyid` (canonical key object hash)
   and key ref.
2. **Rotate root** through the existing dual-threshold root rotation route
   (`POST /v1/tuf/repositories/{repositoryId}/root`), signed by the current
   root key and the new root role threshold, with the new timestamp role
   definition. Root rotation invalidates existing timestamp metadata until it
   is reissued bound to the new root (`TUF_TIMESTAMP_ROOT_MISMATCH`).
3. **Reissue snapshot** bound to the new root if needed, then update the
   external signer mapping so it signs with the new timestamp role keys and
   authorizes only the intended repository IDs.
4. **Renew timestamp** via the API route or scheduler. Verify `201`/`200`
   response `root_version`/`root_sha256` match the new root, status
   `timestamp_valid: true`, `expiry_posture` state is appropriate, and the
   stored signatures validate under the new root threshold.
5. **Retire old key refs** in the signer/KMS after the new timestamp is live
   and monitored. Remove old deployment secret values; keep audit/change
   records. Never reuse a superseded/revoked key.

## 5. Compromise procedure

1. Treat exposed role keys as compromised immediately. If a root role key is
   compromised, perform dual-threshold root rotation using remaining trusted
   root keys; if the threshold cannot be met, follow your incident process
   (the registry will not bypass threshold verification).
2. Rotate the affected role key(s) in the signer/KMS, update
   `TUF_SIGNER_*` endpoint/token secrets, and issue fresh metadata bound to
   the new root through the API (snapshot if needed, then renew timestamp;
   reissue targets/delegated/mirrors if their keys were affected).
3. Verify `status`, raw metadata signatures, and audit logs. Invalidate old
   signer credentials; do not place the compromised key material in graph,
   CAS, logs, or tickets.
4. Record the incident, timeline, affected repositories, and rotation
   evidence in your normal change/incident system.

## 6. Failure handling

- **Signer unavailable/timeout/invalid response (502) or not configured
  (503)**: current timestamp is unchanged; fix signer connectivity/config or
  token secret and retry. Ensure `TUF_SIGNER_ALLOWED_ORIGINS` includes the
  exact signer origin.
- **Threshold/PQC failure (409)**: signer did not return enough valid trusted
  role signatures under `TUF_REQUIRE_PQC`; check key ID mapping, algorithm,
  and policy. Do not disable PQC to bypass a misconfigured signer.
- **Root/snapshot expired or blocked (409)**: renewal cannot extend past
  snapshot/root expiry; rotate/issue snapshot through the signed API routes
  first.
- **Version conflict (409)**: another writer advanced the timestamp version;
  re-read status and retry a fresh renewal. Exact deterministic replay of the
  same signed payload is idempotent (`200`, `created: false`).
- **Clock skew**: timestamps/validity use the API server clock; ensure API
  nodes are NTP-synchronized and scheduler clocks are reasonable.
