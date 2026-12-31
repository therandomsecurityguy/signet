# Secret rotation

Rotation recipes for the operator-seeded secrets (see
`charts/signet/SECRETS.md` for seeding). All values live in AWS Secrets
Manager under `<prefix>/` and reach pods via External Secrets; pods only read
env at start, so **rotations need an ESO force-sync + rollout restart** of the
affected workloads.

## General sequence

```bash
# 1. rotate in Secrets Manager
aws secretsmanager put-secret-value --secret-id <prefix>/<key> --secret-string <value>
# 2. force ESO to re-read now (default refresh is 1h)
kubectl -n signet annotate externalsecret signet force-sync=$(date +%s) --overwrite
# 3. confirm the k8s secret has the new value, then restart readers
kubectl -n signet rollout restart deploy/<affected>
```

## Tessera checkpoint key (`tessera-log-private-key`)

Signs the native transparency log's checkpoints. The registry verifies them
against `tesseraSidecar.logPublicKeyPem` (legacy mode) or
`tesseraSidecar.logNoteVerifier` (spec note-key mode).

**Rotation is breaking unless the registry trust is updated in the same
change** — there is no key-overlap today.

Two key modes exist side by side:

**Spec note-key mode (preferred for new deployments)** — a transparency-dev
signed-note Ed25519 key (`<name>+<hash8hex>+<base64>` identity). The Node
sidecar signs with it when `tesseraSidecar.logNoteKeyFromSecret` is true
(the PEM injection is suppressed; the two modes are mutually exclusive), and
the Go `service/tessera-runtime` takes the string as
`TESSERA_LOG_PRIVATE_KEY`.

1. Generate a note key with the log origin as its name:

   ```bash
   node scripts/make-tessera-note-key.mjs signet-<env>-log
   # signer key  -> PRIVATE+KEY+...        (secret)
   # verifier key -> <name>+<hash8hex>+... (public)
   ```

2. Seed the signer string at `<prefix>/tessera-log-note-key`, set
   `tesseraSidecar.logNoteKeyFromSecret: true` (sidecar signer) — or feed it
   to the Go runtime as `TESSERA_LOG_PRIVATE_KEY` — and set
   `tesseraSidecar.logNoteVerifier` to the verifier string (registry side);
   apply and restart the sidecar + api.
3. `TESSERA_LOG_PUBLIC_KEY` and `TESSERA_LOG_NOTE_VERIFIER` are mutually
   exclusive — clear the legacy PEM when switching.
4. Historical checkpoints signed with the old key stop verifying until the
   trust is updated; keep the old key recorded if you need to audit them.

**Legacy mode** — an EC P-256 PEM (note key-hint = sha256(SPKI DER)[0:4]):

1. Generate: `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out log-key.pem`
   (EC P-256; this signer uses `sha256` digests, so do not use Ed25519).
2. `aws secretsmanager put-secret-value --secret-id <prefix>/tessera-log-private-key --secret-string file://log-key.pem`
3. Derive the public key: `openssl pkey -in log-key.pem -pubout` and update
   `tesseraSidecar.logPublicKeyPem` in the environment values, then apply.
4. ESO force-sync + restart the sidecar.
5. Historical checkpoints signed with the old key will no longer verify —
   treat pre-rotation reconcile runs as expected-to-fail and keep the old
   PEM recorded if you need to audit them.

## Sidecar shared token (`tessera-sidecar-auth-token`)

Bearer auth between the registry and the sidecar. Both reader pods must move
together; during the window between secret sync and the second restart,
appends fail loudly (401).

1. `aws secretsmanager put-secret-value --secret-id <prefix>/tessera-sidecar-auth-token --secret-string "$(openssl rand -hex 32)"`
2. ESO force-sync, confirm the key, then restart **both**
   `deploy/signet-tessera-sidecar` and `deploy/signet-api` in the same
   rollout (they read the same release secret).
3. Verify: watchdog job logs `{"healthy":true}`; a test publish reconciles
   `verified`.

## Trusted publication signing keys (registry PUBLIC_KEY rotation)

Publication/provenance/report signing keys rotate through the registry's
own rotation policy, not ESO — see `docs/api-reference.md` (Key rotation
policy). The end-to-end sequence:

1. Register the successor with `POST /v1/public-keys` and
   `supersedes_key_ref: <old key_ref>` (new key material required; the
   algorithm must match the PEM; a revoked key cannot be superseded).
2. The old key becomes `superseded` with `valid_to` closed at the rotation
   instant; an immutable `key_rotation_evidence` artifact records the hop.
3. Signatures attached **before** rotation keep verifying (historical
   resolution at the recorded signing time, surfaced as
   `key_trusted_at_signing: false`); new attaches with the old key are
   refused (`*_SIGNATURE_KEY_UNTRUSTED`).
4. Watch `GET /v1/public-keys/trust-root-posture` — it flags keys expiring
   within 30 days (default) so rotation happens before the window closes.

**Compromise is different from rotation:** `POST /v1/public-keys/{keyRef}/revoke`
stops verification of that key's signatures **everywhere, immediately** —
including historical ones. Revoke first, then register a fresh key (do not
supersede a revoked key; the registry refuses it).

The Tessera checkpoint key below is a separate trust root (log signatures,
not publication signatures) and still rotates via ESO as described.

## Okta client secret

Rotate in the Okta app first, then update `<prefix>/okta-client-secret`,
force-sync, and restart `deploy/signet-webapp` (and `deploy/signet-api` if it
holds a copy). Old credentials keep working until the okta app's rotation
window closes only if Okta issued a grace period — otherwise webapp logins
fail until the new value lands.

## API key pepper (`api-key-pepper`)

API-key hashes are verified and transparently rehashed to the current pepper
during a rotation window:

- `API_KEY_PEPPER` is the current pepper (used for new keys, key rotations,
  and the target of every rehash).
- `API_KEY_PREVIOUS_PEPPER` optionally holds the **old** pepper during the
  window. Verification tries the current pepper first, then the previous
  pepper. A successful legacy or previous-pepper match is rehashed in place to
  the current pepper; revoked/expired rows do not authenticate or rehash.
- `API_KEY_PREVIOUS_PEPPER` must be paired with a different `API_KEY_PEPPER`
  (startup fails if it is set without a current pepper or equals it). Once
  every live key has authenticated at least once during the window, clear the
  previous pepper; remaining old-pepper hashes stop verifying.
- Lazy rehash has no dedicated progress counter: track the window until every
  active key has made a successful request (or rotate/revoke idle keys through
  `/v1/api-keys/{keyId}/rotate`). Include long-interval automation keys
  (webhook drain, revalidation, witness gossip CronJobs) and use
  `GET /v1/api-keys` `last_used_at` as a rough progress check. Keep api and mcp
  on the same new+old pepper pair and restart both together; a key rehashed by
  an updated pod is rejected by a not-yet-restarted pod that only knows the old
  pepper.

### Helm / ESO deployment

1. Apply the module update if needed so the `api-key-previous-pepper` secret
   container exists, then seed the old pepper as the previous-pepper secret
   before changing the current value:

   ```bash
   OLD=$(aws secretsmanager get-secret-value --secret-id <prefix>/api-key-pepper \
     --query SecretString --output text)
   aws secretsmanager put-secret-value --secret-id <prefix>/api-key-previous-pepper \
     --secret-string "$OLD"
   ```

2. Rotate `<prefix>/api-key-pepper` to the **new** pepper first (replace the
   Terraform-managed `random_password.api_key_pepper`, e.g. with
   `terraform apply -replace=<module>.random_password.api_key_pepper`, or
   update the secret when it is operator-managed). Confirm the remote
   `api-key-pepper` value now differs from the seeded previous pepper, then
   set `secrets.external.syncPreviousPepper: true` in the environment values
   so ESO maps `<prefix>/api-key-previous-pepper` into the release Secret.
   Both api and mcp deployments already read optional
   `API_KEY_PREVIOUS_PEPPER`. Enabling the sync before rotating the current
   pepper would momentarily expose two identical values, which startup
   validation rejects.
3. Force-sync the ExternalSecret, confirm the synced `signet` Secret contains
   the new current pepper and the old previous pepper (and that they differ),
   then restart **api and mcp together**;

   ```bash
   kubectl -n signet annotate externalsecret signet force-sync=$(date +%s) --overwrite
   kubectl -n signet rollout restart deploy/signet-api deploy/signet-mcp
   kubectl -n signet rollout status deploy/signet-api deploy/signet-mcp
   ```

4. After the migration window (all live keys verified at least once), set
   `secrets.external.syncPreviousPepper: false`, remove the remote previous
   pepper version/key, force-sync, confirm `api-key-previous-pepper` is gone
   from the `signet` Secret, and restart api/mcp again so the old pepper is no
   longer loaded.

For a local/non-ESO chart Secret (`secrets.create: true`, local/dev only —
operator secrets never belong in production Helm values), set
`secrets.apiKeyPepper` to the new value and `secrets.apiKeyPreviousPepper` to
the old value for the window, then `helm upgrade` and restart
`deploy/signet-api` and `deploy/signet-mcp` so pods load the change. Clearing
requires the same `helm upgrade` + rollout restart; otherwise running pods
keep accepting the old pepper until an unrelated restart.

### Cloudflare-native lane

The api and mcp Workers share the same D1 key store. Each `wrangler secret put`
deploys a new Worker version immediately, so write **both** the new current
pepper and the old previous pepper in one `wrangler secret bulk` call per
Worker to avoid a version that rejects all existing keys. Prepare a private
JSON file outside the repo (mode 600) containing both values:

```json
{ "API_KEY_PEPPER": "<new-pepper>", "API_KEY_PREVIOUS_PEPPER": "<old-pepper>" }
```

Then apply it to both Workers back-to-back during a low-traffic window:

```bash
npx wrangler secret bulk /secure/path/wrangler-pepper-secrets.json --config wrangler.toml
npx wrangler secret bulk /secure/path/wrangler-pepper-secrets.json --config wrangler.api.toml
```

Securely delete the temporary JSON file (and avoid shell history) once both
commands succeed.

Between those two commands one Worker has new+old while the other is still
old-only; a key rehashed by the updated Worker is rejected by the old-only
Worker until the second command completes (clients should retry). Let the
rehash window run, then remove the previous pepper explicitly from both
Workers:

```bash
npx wrangler secret delete API_KEY_PREVIOUS_PEPPER --config wrangler.toml
npx wrangler secret delete API_KEY_PREVIOUS_PEPPER --config wrangler.api.toml
```

This works with existing keys; if you want an immediate cutover instead,
rotate/revoke the affected keys through the API-key management endpoints.

## Witness gossip API key (`witness-gossip-api-key`)

Only when `witnessGossip.enabled`: the gossip CronJob submits peer
checkpoint observations to the registry with this key (transparency write
scope). Rotate by minting a new registry API key
(`npm run create-api-key -- --owner-label witness-gossip`), updating
`<prefix>/witness-gossip-api-key`, force-syncing ESO, and revoking the old
key through `DELETE /v1/api-keys/{keyId}`. The next CronJob run picks up the
new value (jobs read env at start; no long-running pod to restart).

## RDS / Redis / Fuseki credentials

- `database-url` / `redis-url` are Terraform-generated (`signet-data`
  module). Rotating them means changing the generated password and the
  consumers in the same apply; the module currently regenerates only when
  replaced (`-replace`) — coordinate with a maintenance window.
- `fuseki-admin-password` is similarly Terraform-owned; webapp/api/mcp read
  it from the release secret.


## TUF signing keys and external signer token

TUF role private keys are never stored in the registry or release secrets;
follow `docs/runbooks/tuf-timestamp-rotation.md` for external signer custody,
key rotation/compromise, and rotating `TUF_SIGNER_TOKEN` out of band with the
external `signet-tuf-signer-v1` service.
