# Signet TUF-style root/targets metadata

Signet provides an **opt-in, TUF-style root/targets metadata profile** for
operators and consumers that want independently threshold-signed trust roots
and an exact publication allowlist.

This is deliberately a bounded profile named
`signet-root-targets-v1`, not a complete TUF repository or an automatically
enforced replacement for Signet's existing trust model.

## What is implemented now

- TUF `signed` / `signatures` envelopes over canonical JSON (`RFC 8785` JCS of
  only the `signed` member).
- Self-contained `root` and `targets` roles with per-role thresholds.
- Ed25519 and ECDSA P-256 keys in TUF wire format; key IDs are SHA-256 of the
  canonical complete key object.
- Out-of-band root bootstrap pinned to the exact request bytes; TUF writes are
  streamed under the 1 MiB body cap before JSON parsing, then fatal-decoded as
  UTF-8 in the core (BOMs are rejected, not stripped).
- Monotonic root/targets versions, expiry checks, root dual-threshold rotation,
  and immutable accepted-version claims backed by exact CAS bytes.
- Targets binding to a specific root version/digest.
- Targets entries bound to exact frozen Signet publication-envelope bytes and
  their implementation-artifact digest sets.
- Authenticated, scoped (`tuf:write`), audited management-plane writes.
- Anonymous, digest-verified raw metadata reads and a read-only opt-in target
  verification verdict.
- Read-only MCP inspection tools (`registry.get_tuf_status`,
  `registry.get_tuf_metadata`, `registry.verify_tuf_target`) over the same
  canonical core; no TUF writes via MCP.
- Read-only SDK inspection reads in TypeScript (`getTufStatus`,
  `getTufMetadata`/`fetchTufMetadata`, `fetchTufTargetContent`,
  `verifyTufTarget`) and Python (`get_tuf_status`,
  `get_tuf_metadata`/`fetch_tuf_metadata`, `fetch_tuf_target_content`,
  `verify_tuf_target`) with local `Content-Digest` verification.
- Read-only anonymous CLI inspection commands (`registry-operator tuf
  status|metadata|target-content|verify-target`) with local argument
  validation, Cloudflare Access header propagation, and no mutation calls.
- Offline CLI verification commands (`registry-operator verify tuf-root` and
  `verify tuf-targets`) over local metadata files: root pins, self/old-root
  thresholds, expiry, root binding, and version progression.
- Offline SDK helpers in TypeScript (`verifyTufRootMetadata` and
  `verifyTufTargetsMetadata`) and Python (`verify_tuf_root_metadata` and
  `verify_tuf_targets_metadata`) with the same bounded parser/threshold
  checks, accepting raw bytes or UTF-8 metadata text.

## What is not implemented

This profile does **not** claim full `python-tuf` / `go-tuf` updater
compatibility. In particular, it does not provide:

- `snapshot` or `timestamp` roles, so timestamp/snapshot mix-and-match and
  full freeze-resistance guarantees do not apply;
- consistent snapshots, delegated targets, mirrors, an install protocol, or an
  online timestamp signer;
- RSA-PSS, Ed448, P-384, or ML-DSA TUF key schemes;
- automatic replacement of `PUBLIC_KEY`, publication verification, certification
  gates, read gates, transparency/witness trust, or trust ranking;
- automatic revocation when a target disappears from a newer targets document.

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
TUF_ROOT_BOOTSTRAP='{"signet":"<64-lowercase-hex-sha256-of-root.json>"}'
```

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
  bootstrapRoots:
    signet: "<64-lowercase-hex-sha256-of-root.json>"
```

The Cloudflare API and MCP Workers expose the same `TUF_ENABLED` and
`TUF_ROOT_BOOTSTRAP` variables, and the Helm chart wires the same values into
both API and MCP deployments. Enabling TUF without at least one configured
anchor fails configuration loading. The MCP gateway uses the same
`TUF_ENABLED` and `TUF_ROOT_BOOTSTRAP` variables for read-only inspection;
TUF writes remain API-only and are never exposed through MCP.

## Management API

All writes require normal registry authentication plus `tuf:write`. The actor is
derived from the authenticated principal, never from metadata. Every write is
audited. Accepted writes and core-rejected documents include the repository ID
and exact submitted-byte SHA-256; pre-handler syntax/body-limit denials record
the failure category without buffering or hashing an invalid/oversized body.

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/tuf/repositories/{repositoryId}/bootstrap` | Install the digest-pinned initial root |
| POST | `/v1/tuf/repositories/{repositoryId}/root` | Rotate root by exactly one version |
| POST | `/v1/tuf/repositories/{repositoryId}/targets` | Publish the next signed target set |
| GET | `/v1/tuf/repositories/{repositoryId}/status` | Current root/targets validity posture |
| GET | `/v1/tuf/repositories/{repositoryId}/root` | Latest exact root bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/root/{version}` | Historical exact root bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/targets` | Latest exact targets bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/targets/{version}` | Historical exact targets bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/target-content/{targetPath}` | Current signed target bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/verify/{targetPath}` | Opt-in target/publication/artifact verification verdict |

Raw metadata responses include `Content-Digest` and
`x-signet-digest-verified: true`. CAS digest failures fail closed even when the
registry's ordinary artifact integrity mode is `warn`.

### MCP read-only inspection

The authenticated MCP gateway exposes three read-only TUF inspection tools
over the same registry core:

| Tool | Purpose |
|---|---|
| `registry.get_tuf_status` | Current root/targets metadata details and validity posture for a repository |
| `registry.get_tuf_metadata` | Digest-verified details plus the exact JSON document for `root` or `targets` (latest or explicit version) |
| `registry.verify_tuf_target` | Read-only opt-in target verification verdict for one safe single-segment target path |

MCP uses the same `TUF_ENABLED` / `TUF_ROOT_BOOTSTRAP` environment
configuration for read inspection. When TUF is disabled, calls fail explicitly
with `TUF_DISABLED`; unbootstrapped repositories fail explicitly (status reports
`root_valid: false`, metadata reads return `TUF_METADATA_NOT_FOUND`, and target
verification returns a `valid: false` verdict with
`TUF_REPOSITORY_NOT_BOOTSTRAPPED`). MCP exposes no TUF writes: bootstrap, root
rotation, and targets publication remain API-only (`tuf:write`) and audited.
No signing-key custody is added.

### SDK and CLI read-only inspection

The TypeScript SDK exposes `getTufStatus(repositoryId)`,
`fetchTufMetadata(repositoryId, { role, version? })`,
`getTufMetadata(repositoryId, { role, version? })`,
`fetchTufTargetContent(repositoryId, targetPath)`, and
`verifyTufTarget(repositoryId, targetPath)`. The Python SDK exposes the same
read surface as `get_tuf_status`, `fetch_tuf_metadata`, `get_tuf_metadata`,
`fetch_tuf_target_content`, and `verify_tuf_target`.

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
registry-operator tuf metadata --repository-id <id> --role root|targets [--version <n>]
registry-operator tuf target-content --repository-id <id> --target-path <path>
registry-operator tuf verify-target --repository-id <id> --target-path <path>
```

Commands validate repository IDs, role, version, and safe single-segment target
paths locally, print JSON to stdout, and verify `Content-Digest` for metadata
and target-content reads. `verify-target` prints the verdict and exits non-zero
when `valid` is false. No CLI TUF command performs a write.

### Offline verification (SDK and CLI)

Both SDKs export offline helpers with the same bounded parser and crypto
semantics:

```ts
import { verifyTufRootMetadata, verifyTufTargetsMetadata } from '@signet-registry/sdk';

const rootVerdict = verifyTufRootMetadata({
  root: rootBytes, // Uint8Array or UTF-8 metadata text
  expectedSha256: '<64-hex-root-sha256>',
  now: new Date(),
});

const targetsVerdict = verifyTufTargetsMetadata({
  root: rootBytes,
  targets: targetsBytes,
  expectedRootSha256: '<64-hex-root-sha256>',
  previousTargets: previousTargetsBytes,
  now: new Date(),
});
```

```python
from datetime import datetime, timezone
from signet_registry import verify_tuf_root_metadata, verify_tuf_targets_metadata

root_verdict = verify_tuf_root_metadata(
    root=root_bytes,  # bytes or UTF-8 text
    expected_sha256="<64-hex-root-sha256>",
    now=datetime.now(timezone.utc),
)

targets_verdict = verify_tuf_targets_metadata(
    root=root_bytes,
    targets=targets_bytes,
    expected_root_sha256="<64-hex-root-sha256>",
    previous_targets=previous_targets_bytes,
    now=datetime.now(timezone.utc),
)
```

Root verification requires either `expectedSha256`/`expected_sha256` (root
digest pin) or `previousRoot`/`previous_root` (or both); `previousRoot`
additionally verifies dual-threshold rotation, version `+1`, and expiry
progression. Targets verification requires
`expectedRootSha256`/`expected_root_sha256` and checks root threshold/expiry,
targets threshold under the root role/keys, exact root version/digest binding,
targets expiry within root expiry, and optional `previousTargets`/
`previous_targets` version progression. Both accept repository pinning and
`now` (TS `Date`/ISO string/epoch-ms; Python aware/naive-UTC `datetime`, strict
UTC string, or epoch-ms), return structured verdicts with
`valid`/`reason`/`checks` (missing anchors and profile/crypto failures return
`valid: false`; unanchored root verification reports
`TUF_ROOT_ANCHOR_REQUIRED`), and never perform network requests.

The operator CLI verifies TUF metadata files without network access:

```bash
registry-operator verify tuf-root \
  --root root.json --sha256 <64-hex-root-sha256>

registry-operator verify tuf-root \
  --root root-v2.json --previous-root root.json

registry-operator verify tuf-targets \
  --root root.json --root-sha256 <64-hex-root-sha256> \
  --targets targets.json --previous-targets targets-v1.json
```

- `verify tuf-root` requires `--sha256` (exact root document pin) or
  `--previous-root` (or both). With `--previous-root`, it verifies the old root
  self-threshold, the new root's own threshold, the old root role's threshold
  over the new root bytes (dual-threshold rotation), version `+1`, and
  non-shortened expiry.
- `verify tuf-targets` requires `--root` and `--root-sha256` plus `--targets`.
  It verifies the root self-threshold and non-expiry, targets threshold under
  the root's targets role/keys, exact targets root version/digest binding,
  targets non-expiry and expiry within root expiry, and optional
  `--previous-targets` version `+1` progression.
- Optional `--repository-id` pins the expected repository ID and `--now`
  accepts a deterministic UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`). The commands
  re-use the bounded `signet-root-targets-v1` parser (strict JSON/UTF-8,
  canonical key IDs, allowed algorithms/roles/target paths) and print a JSON
  verdict with `valid`/`reason`/`checks`; failures exit non-zero.

### Required profile fields

Root and targets documents additionally carry:

```json
{
  "signet": {
    "profile": "signet-root-targets-v1",
    "repository_id": "signet"
  }
}
```

Targets also pin their signing root:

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

V1 target paths are a single safe relative segment matching
`[A-Za-z0-9][A-Za-z0-9._-]{0,199}`; `..` anywhere, trailing dots, nested paths,
control characters, and Windows reserved device stems (`CON`, `COM1`, `LPT1`,
and similar) are rejected.

## Verification boundaries

When `verify/{targetPath}` is used, Signet requires all of the following:

1. Current root threshold and expiry are valid.
2. Current targets threshold, expiry, and root binding are valid.
3. The target's length and SHA-256 match the signed targets entry.
4. The exact publication exists and binds to the declared frozen envelope and
   implementation-artifact set.
5. Existing Signet publication verification reports `verified` **and has at
   least one verified detached/keyless publication signature** (zero signatures
   never satisfy the opt-in TUF target verifier).
6. The publication is not revoked.
7. Every declared implementation artifact re-hashes locally.

A failed verdict is returned as `{ "valid": false, "reason": "TUF_*" }`.
Removing a target from newer targets metadata does not revoke it in the
registry, and registry revocation still wins over a TUF target entry.

## Explicit non-goals and follow-up work

- No automatic migration of `PUBLIC_KEY` records; TUF role keys are not
  publication-signing keys unless independently registered as such.
- No signing-key custody, signer service, or timestamp scheduler in Signet.
- No private namespace partitioning of TUF repositories in this slice.
- Read-only MCP, SDK, and CLI TUF inspection surfaces, offline CLI
  verification commands (`verify tuf-root|tuf-targets`), and offline
  TypeScript/Python SDK verifier helpers are implemented and expose no writes
  (bootstrap/root/targets writes stay API-only).
- Snapshot/timestamp roles and interoperability testing against a complete TUF
  updater require a separate design and delivery increment.
