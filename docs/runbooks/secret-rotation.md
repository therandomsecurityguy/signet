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

**Do not rotate today.** The hash verification accepts a single pepper, so
rotation invalidates every existing API key. Rotating requires first shipping
dual-pepper verification (accept old + new during a migration window) plus a
rehash path — tracked as future work in the ecosystem review.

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
