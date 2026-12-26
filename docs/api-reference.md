# Signet Registry API Reference

The Signet registry API (`service/api`) is the programmatic management plane for
agents and skills. It is the canonical write/publication authority and the
source of truth for the typed SDK.

- **Base URL (local):** `http://localhost:3100`
- **OpenAPI spec:** `GET /v1/openapi.json` (OpenAPI 3.1)
- **Swagger UI:** `GET /v1/docs`
- **Auth:** `Authorization: Bearer <token>` on all write routes (and reads that
  require a principal)

> **Deployed:** `https://signet-api.example.com` behind
> Cloudflare Access. See `adoption.md` for the CF-Access service-token headers
> and API-key setup.

## Quickstart

### Create a write API key

```bash
cd service/api
npm run create-api-key -- --owner-label "Jane Doe"
```

### List skills (curl)

```bash
curl -s http://localhost:3100/v1/skills
```

### Create a skill (curl, authenticated)

```bash
curl -s -X POST http://localhost:3100/v1/skills \
  -H 'content-type: application/json' \
  -H "Authorization: Bearer <token>" \
  -d '{
    "skill_key": "skill:example",
    "display_name": "Example Skill",
    "artifact": {
      "content": "# Skill file\n\nhello",
      "encoding": "utf8",
      "media_type": "text/markdown",
      "original_path": "skills/example.md"
    }
  }'
```

### Use the typed SDK

```ts
import { RegistryClient } from '@signet-registry/sdk';

const client = new RegistryClient({ baseUrl: 'http://localhost:3100', apiToken: '<token>' });
const skills = await client.listSkills();
const skill = await client.getSkill('skill:example');
const verification = await client.getSkillVerification('skill:example', 1);
```

## Writer-isolated namespaces (opt-in)

Set `REGISTRY_NAMESPACE_ENFORCEMENT=true` and configure the active IDs with
`REGISTRY_NAMESPACES=global,platform,security`. API keys have an immutable
mint-time `namespace_id` (legacy keys migrate to `global`); verified human
writers use `signet_namespace_writers` or `signet:ns:<id>:write` grants.
Creation/compile requests select a namespace with `X-Signet-Namespace`, while
existing-resource writes derive it from the logical root. Enforcing namespaces
does not make reads private: list/search still work anonymously and accept an
optional `namespace_id` catalog filter. Summaries expose `namespace_id`.

Namespace metadata lives only on logical roots, never in signed version
payloads or URNs. See `docs/namespaces.md` for key rotation, grants, errors,
platform administrators, and the explicit v1 non-goals.

## Auth modes

- `AUTH_MODE=api_key` (default): opaque bearer API keys from `npm run create-api-key`
- `AUTH_MODE=okta`: Okta access tokens
- `AUTH_MODE=dual`: tokens starting with `agk_` are API keys; others are Okta

## Endpoints

### Service / meta
| Method | Path | Description |
|---|---|---|
| GET | `/healthz` | Liveness |
| GET | `/readyz` | Readiness |
| GET | `/v1` | Service boundary descriptor |
| GET | `/v1/openapi.json` | Generated OpenAPI 3.1 spec |
| GET | `/v1/docs` | Swagger UI |
| GET | `/v1/session` | Resolve current principal |

### Agents
| Method | Path | Description |
|---|---|---|
| GET | `/v1/agents` | List agents |
| GET | `/v1/agents/{agentKey}` | Get agent |
| POST | `/v1/agents` | Create agent (idempotent) |
| GET | `/v1/agents/{agentKey}/versions` | List agent versions |
| GET | `/v1/agents/{agentKey}/active` | Resolve active version |
| GET | `/v1/agents/{agentKey}/versions/{version}/publication-envelope` | Publication envelope |
| GET | `/v1/agents/{agentKey}/versions/{version}/verification` | Publication verification |
| GET | `/v1/agents/{agentKey}/versions/{version}/gate-hints` | Publish/certify gate hints (read-only) |
| GET | `/v1/agents/{agentKey}/versions/{version}/provenance` | PROV-O provenance (structured or `?format=jsonld`) |
| POST | `/v1/agents/{agentKey}/versions/{version}/provenance/signatures` | Attach a detached provenance signature (trusted key or prepared keyless bundle) |
| POST | `/v1/agents/{agentKey}/versions/{version}/provenance/prepare-signature` | Pin the canonical export digest for keyless sign-then-attach |
| GET | `/v1/agents/{agentKey}/versions/{version}/report-signatures` | Validation-report signatures, re-verified on read |
| POST | `/v1/agents/{agentKey}/versions/{version}/report-signatures` | Attach a signature over a report's canonical RDF |
| POST | `/v1/agents/{agentKey}/drafts` | Create draft version |
| POST | `/v1/agents/{agentKey}/versions/{version}/signatures` | Attach detached signature |
| POST | `/v1/agents/{agentKey}/versions/{version}/validate` | Validate version |
| POST | `/v1/agents/{agentKey}/versions/{version}/publish` | Publish version |
| POST | `/v1/agents/{agentKey}/versions/{version}/promote` | Promote to active |
| POST | `/v1/agents/{agentKey}/versions/{version}/deprecate` | Deprecate version |
| POST | `/v1/agents/{agentKey}/versions/{version}/certify` | Certify version |
| POST | `/v1/agents/{agentKey}/versions/{version}/revoke` | Revoke version |
| POST | `/v1/agents/{agentKey}/versions/{version}/archive` | Archive version |
| POST | `/v1/agents/{agentKey}/versions/{version}/review` | Human review decision |
| POST | `/v1/agents/{agentKey}/versions/{version}/revalidate` | Re-run validation on a published/certified version |
| POST | `/v1/agents/{agentKey}/versions/{version}/recertify` | Re-certify with fresh evidence (optional new expiry) |
| POST | `/v1/agents/{agentKey}/versions/{version}/prepare-publication` | Pin the candidate frozen envelope for sign-then-publish |
| PUT | `/v1/agents/{agentKey}/tags` | Replace the agent's curated discovery tags |

### Skills
| Method | Path | Description |
|---|---|---|
| GET | `/v1/skills` | List skills |
| GET | `/v1/skills/{skillKey}` | Get skill |
| POST | `/v1/skills` | Create skill (idempotent) |
| GET | `/v1/skills/{skillKey}/versions` | List skill versions |
| GET | `/v1/skills/{skillKey}/versions/{version}` | Get skill version |
| GET | `/v1/skills/{skillKey}/active` | Resolve active version |
| GET | `/v1/skills/{skillKey}/versions/{version}/publication-envelope` | Publication envelope |
| GET | `/v1/skills/{skillKey}/versions/{version}/verification` | Publication verification |
| GET | `/v1/skills/{skillKey}/versions/{version}/gate-hints` | Publish/certify gate hints (read-only) |
| GET | `/v1/skills/{skillKey}/versions/{version}/provenance` | PROV-O provenance (structured or `?format=jsonld`) |
| POST | `/v1/skills/{skillKey}/versions/{version}/provenance/signatures` | Attach a detached provenance signature (trusted key or prepared keyless bundle) |
| POST | `/v1/skills/{skillKey}/versions/{version}/provenance/prepare-signature` | Pin the canonical export digest for keyless sign-then-attach |
| GET | `/v1/skills/{skillKey}/versions/{version}/report-signatures` | Validation-report signatures, re-verified on read |
| POST | `/v1/skills/{skillKey}/versions/{version}/report-signatures` | Attach a signature over a report's canonical RDF |
| POST | `/v1/skills/{skillKey}/drafts` | Create draft version |
| POST | `/v1/skills/{skillKey}/versions/{version}/signatures` | Attach detached signature |
| POST | `/v1/skills/{skillKey}/versions/{version}/validate` | Validate version |
| POST | `/v1/skills/{skillKey}/versions/{version}/publish` | Publish version |
| POST | `/v1/skills/{skillKey}/versions/{version}/promote` | Promote to active |
| POST | `/v1/skills/{skillKey}/versions/{version}/deprecate` | Deprecate version |
| POST | `/v1/skills/{skillKey}/versions/{version}/certify` | Certify version |
| POST | `/v1/skills/{skillKey}/versions/{version}/revoke` | Revoke version |
| POST | `/v1/skills/{skillKey}/versions/{version}/archive` | Archive version |
| POST | `/v1/skills/{skillKey}/versions/{version}/review` | Human review decision |
| POST | `/v1/skills/{skillKey}/versions/{version}/revalidate` | Re-run validation on a published/certified version |
| POST | `/v1/skills/{skillKey}/versions/{version}/recertify` | Re-certify with fresh evidence (optional new expiry) |
| POST | `/v1/skills/{skillKey}/versions/{version}/prepare-publication` | Pin the candidate frozen envelope for sign-then-publish |
| PUT | `/v1/skills/{skillKey}/tags` | Replace the skill's curated discovery tags |

### Version history reads

The read-only skill/agent version history endpoints are `GET
/v1/skills/{skillKey}/versions` (all version records sorted ascending by
version), `GET /v1/skills/{skillKey}/versions/{version}`,
`GET /v1/skills/{skillKey}/active`, `GET /v1/agents/{agentKey}/versions`, and
`GET /v1/agents/{agentKey}/active`. Each record includes the version node and
properties, linked implementation artifacts, upstream versions (skills) or
linked skills/harnesses (agents), governance artifacts, and optional freshness.
Unknown keys return an empty version list; missing exact versions return 404
`SKILL_VERSION_NOT_FOUND`, missing active versions return 404
`SKILL_ACTIVE_VERSION_NOT_FOUND`/`AGENT_ACTIVE_VERSION_NOT_FOUND`. The same
reads are exposed through MCP `registry.list_skill_versions`,
`registry.get_skill_version`, `registry.get_active_skill_version`,
`registry.list_agent_versions`, and `registry.get_active_agent_version`
(configured MCP read gates apply), TS/Python SDK version read methods, and
anonymous CLI `registry-operator skill-versions list|get|active` /
`agent-versions list|active`; none of these read surfaces writes state.

### Trust / transparency
| Method | Path | Description |
|---|---|---|
| GET | `/v1/public-keys` | List trusted public keys |
| GET | `/v1/public-keys/{keyRef}` | Get trusted public key |
| GET | `/v1/public-keys/trust-root-posture` | Rotation posture: windows, chain links, expiring/expired/revoked attention list (read-only) |
| POST | `/v1/public-keys` | Register trusted public key |
| POST | `/v1/public-keys/{keyRef}/revoke` | Revoke trusted public key |

The anonymous read-only trusted public-key record reads are
`GET /v1/public-keys` (optional `limit` 1..500 and `offset` >=0; summaries
with `key_urn`, `key_ref`, `algorithm`, and optional `trust_status`/`owner`)
and `GET /v1/public-keys/{keyRef}` (public key graph node URN/properties plus
linked artifact references with optional `sha256`; missing keys return 404
`PUBLIC_KEY_NOT_FOUND`). The same reads are exposed through MCP
`registry.list_public_keys` and `registry.get_public_key`, TS/Python SDK
`listPublicKeys`/`list_public_keys` and `getPublicKey`/`get_public_key`, and
anonymous CLI `registry-operator trust-root keys [--limit 1..500] [--offset >=0]`
/ `trust-root key --key-ref <ref>`, and the anonymous read-only webapp page
`/public-keys` (GET-only; local `key_ref`/`limit`/`offset` validation with 400
and no API call on invalid input; no writes or key-management controls);
none of these read surfaces writes, rotates, or revokes keys.

### TUF-style root/targets metadata

The opt-in `signet-root-targets-v1` profile supports threshold-signed root and
targets documents plus optional paired `snapshot` and `timestamp` roles, an
optional root-authorized `mirrors` role, optional `consistent_snapshot`
repository filenames, bounded delegated targets roles, out-of-band
digest-pinned bootstrap, monotonic versions, expiry/root-binding checks,
immutable CAS-backed history, and exact frozen publication-envelope target
binding. When a root declares snapshot/timestamp roles, `snapshot_valid`
requires root → targets (+ active delegated graph) → snapshot, while
`timestamp_valid` and current target reads/verification require the full root →
targets → snapshot → timestamp chain; status reports `consistent_snapshot`,
optional `delegated_targets`, `mirrors_valid`/optional `mirrors`, and
`root_valid`/`targets_valid`/`snapshot_valid`/`timestamp_valid`. Mirrors
metadata is root-bound and role-signed, accepts bounded mirror entries, and
becomes invalid after root rotation or role removal until reissued (status
reports `mirrors_valid: false` for stale, expired, or unconfigured mirrors;
mirrors writes reject with `TUF_MIRRORS_ROLE_NOT_CONFIGURED`,
`TUF_MIRRORS_ROOT_MISMATCH`, `TUF_MIRRORS_EXPIRY_INVALID`,
`TUF_MIRRORS_METADATA_INVALID`, `TUF_MIRRORS_COUNT_EXCEEDED`, or
`TUF_MIRROR_INVALID`). Dual-threshold
root rotation can add or remove the optional roles (removal returns to legacy
root/targets enforcement and leaves historical claims readable but invalid);
once enabled, `consistent_snapshot` cannot be disabled by a later root
rotation. Delegated targets require paired snapshot/timestamp roles and are
resolved in TUF pre-order with bounded path scopes and terminating semantics.
It is a bounded TUF-style subset, not a full TUF repository or automatic
replacement for `PUBLIC_KEY`.

| Method | Path | Description |
|---|---|---|
| POST | `/v1/tuf/repositories/{repositoryId}/bootstrap` | Install the configured digest-pinned root |
| POST | `/v1/tuf/repositories/{repositoryId}/root` | Rotate root by exactly one version |
| POST | `/v1/tuf/repositories/{repositoryId}/targets` | Publish the next signed target set (may declare bounded delegations; auto-revokes removed target publications) |
| POST | `/v1/tuf/repositories/{repositoryId}/delegated/{roleName}` | Publish the next signed delegated targets set (auto-revokes removed target publications) |
| POST | `/v1/tuf/repositories/{repositoryId}/snapshot` | Publish the next signed snapshot set |
| POST | `/v1/tuf/repositories/{repositoryId}/timestamp` | Publish the next signed timestamp |
| POST | `/v1/tuf/repositories/{repositoryId}/mirrors` | Publish the next signed mirrors document (requires root `mirrors` role) |
| GET | `/v1/tuf/repositories/{repositoryId}/status` | Root/targets/snapshot/timestamp/mirrors validity posture |
| GET | `/v1/tuf/repositories/{repositoryId}/root` | Latest exact root bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/root/{version}` | Historical root bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/targets` | Latest exact targets bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/targets/{version}` | Historical targets bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/delegated/{roleName}` | Latest exact delegated targets bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/delegated/{roleName}/{version}` | Historical delegated targets bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/snapshot` | Latest exact snapshot bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/snapshot/{version}` | Historical snapshot bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/timestamp` | Latest exact timestamp bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/timestamp/{version}` | Historical timestamp bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/mirrors` | Latest exact mirrors bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/mirrors/{version}` | Historical mirrors bytes |
| GET | `/v1/tuf/repositories/{repositoryId}/target-content/{targetPath}` | Current signed target bytes (resolves delegated roles) |
| GET | `/v1/tuf/repositories/{repositoryId}/verify/{targetPath}` | Opt-in target verification verdict (resolves delegated roles) |
| GET | `/v1/tuf/repositories/{repositoryId}/repository/metadata/{filename}` | TUF layout metadata read (`root`/`targets`/`snapshot`/`timestamp`/`mirrors` plus delegated metadata; version-prefixed when `consistent_snapshot` is true, including `<version>.timestamp.json` latest and historical copies; `timestamp.json` serves the latest timestamp) |
| GET | `/v1/tuf/repositories/{repositoryId}/repository/targets/{filename}` | TUF layout target read (`<sha256>.<targetPath>` when `consistent_snapshot` is true) |

The same read-only inspection surface is exposed through MCP as
`registry.get_tuf_status`, `registry.get_tuf_metadata` (all five top-level
roles `root`/`targets`/`snapshot`/`timestamp`/`mirrors`, plus optional
`role_name` for delegated targets), `registry.get_tuf_target_content`, and
`registry.verify_tuf_target` (same `TUF_ENABLED`/`TUF_REQUIRE_PQC`/
`TUF_ROOT_BOOTSTRAP` configuration, with `TUF_REQUIRE_PQC` defaulting true; disabled/unbootstrapped repositories fail explicitly; target
content returns repository_id, target_path, signed target_sha256, byte length,
and the parsed JSON document; verification reports `targets_role` for delegated
resolution),
through
the TS/Python SDKs (`getTufStatus`/`get_tuf_status`,
`getTufMetadata`/`get_tuf_metadata`, `fetchTufMetadata`/`fetch_tuf_metadata`,
`fetchTufTargetContent`/`fetch_tuf_target_content`,
`verifyTufTarget`/`verify_tuf_target`), through the anonymous CLI commands
`registry-operator tuf status|metadata|target-content|verify-target` (local
argument validation, JSON output, and local `Content-Digest` verification for
raw reads; metadata accepts `root`, `targets`, `snapshot`, `timestamp`, or
`mirrors` plus optional `--role-name` for delegated targets), and through the
anonymous
read-only webapp page `/tuf` (local repository/role/version/delegated-role/
target-path validation with 400 and no API call on invalid input; local
fail-closed `Content-Digest` + JSON validation for raw reads). TUF writes stay
API-only and are never exposed through MCP, SDK, CLI, or the webapp.

Writes require `tuf:write`, are audited, and derive the actor from the
authenticated principal. Upload bytes are streamed under a 1 MiB cap and pinned
exactly; oversized bodies return `413 TUF_DOCUMENT_TOO_LARGE`, while malformed
UTF-8, BOM-prefixed JSON, and invalid metadata return `400`. Accepting newer
top-level or delegated targets metadata automatically revokes revocable
publications that were selected by TUF target resolution before the change but
are no longer selected after it (actual pre-order resolution over valid
metadata: scopes, path-hash prefixes, terminating order, delegation removal,
key rotation, and nested role removal all count), returning an optional sorted
`revoked_publications` list on targets/delegated responses. Target removal is
terminal, remaining resolvable bindings are preserved, non-revocable lifecycles
are skipped, and the accepted metadata claim durably records pending revocation
intents. Automatic revocation additionally requires lifecycle revoke scope
(`skills:write`/`agents:write`) for each affected publication type and, when
namespace enforcement is enabled, namespace write authority for its logical
root; otherwise the request fails `403 TUF_AUTO_REVOCATION_FORBIDDEN` before
acceptance. A post-accept revocation failure returns
`500 TUF_AUTO_REVOCATION_FAILED` (audited as an accepted change with pending
revocations; exact replay and later valid TUF writes drain them idempotently),
while a failure draining older pending revocations before a newer write returns
`500 TUF_AUTO_REVOCATION_PENDING_FAILED` without accepting the newer metadata.
Public reads require no principal. Raw metadata responses are
digest-verified and carry `Content-Digest`. See
`docs/tuf-metadata.md` for profile fields, configuration, consistent-snapshot
layout and delegated-target rules, and explicit limitations (authenticated
client state custody, and a complete install/update protocol, online timestamp
scheduling, and full updater compatibility remain follow-up; bounded
multi-target verified fetch and atomic directory installation, bounded target
install inventory with read-only installed-target verification and bounded
explicit-target pruning, and bounded client refresh across root rotation are
available). Offline CLI/SDK verification covers root, snapshot, timestamp, targets, and
mirrors metadata, including standalone snapshot/timestamp verification
(`registry-operator verify tuf-snapshot|tuf-timestamp`,
`verifyTufSnapshotMetadata`/`verify_tuf_snapshot_metadata`,
`verifyTufTimestampMetadata`/`verify_tuf_timestamp_metadata` with optional
binding checks against supplied targets/delegated/snapshot documents
(structurally parsed caller-trusted inputs) and previous-version progression),
and mirrors verification with pinned root, mirrors role
threshold/binding/expiry, and optional previous-mirrors progression;
`selectTufMirrorCandidates`/`select_tuf_mirror_candidates` and
`--select-kind metadata|target --select-path <path>` resolve ordered mirror
candidate URLs offline, bounded single-resource mirror fetch
(`fetchTufMirrorResource`/`fetch_tuf_mirror_resource`, `registry-operator tuf
fetch`) downloads one metadata or target resource with redirect refusal, size
and timeout bounds, and optional expected length/SHA-256 verification, and
bounded verified root update (`fetchTufVerifiedRootUpdate`/
`fetch_tuf_verified_root_update`, `registry-operator tuf update-root`) advances
the pinned root through a bounded next-version chain with dual-threshold/
version/expiry/downgrade checks, bounded client refresh across root rotation
(`refreshTufClient`/`refresh_tuf_client`, `registry-operator tuf refresh`)
composes root update, per-root reissued/auto-fetched mirrors verification
across multi-root chains, metadata sync, and new client state under one shared
fetch-attempt timeout with atomic CLI root/mirrors-output/metadata/state
writes, verified metadata bundle sync
(`fetchTufVerifiedMetadata`/`fetch_tuf_verified_metadata`, `registry-operator
tuf sync-metadata`) fetches and verifies timestamp/snapshot/targets/delegated
metadata in dependency order under a shared fetch timeout budget, and verified
target fetch (`fetchTufVerifiedTarget`/`fetch_tuf_verified_target`,
`registry-operator tuf fetch-target`) resolves top-level/delegated targets and
downloads verified target content with signed length/SHA-256 checks, bounded
multi-target verified fetch and atomic directory installation
(`fetchTufVerifiedTargets`/`fetch_tuf_verified_targets`, `registry-operator tuf
fetch-targets`) handles 1..32 unique targets with one metadata sync and one
shared fetch-attempt timeout budget (per-target mirror selection crypto
overhead outside fetch calls is not separately metered); bounded local client state persistence is available
through SDK state helpers (`createTufClientState`/
`parseTufClientState`/`serializeTufClientState`/`tufClientStatePreviousInputs`
and Python `create_tuf_client_state`/`parse_tuf_client_state`/
`serialize_tuf_client_state`/`tuf_client_state_previous_inputs`) and CLI
`--state <file>` on `tuf sync-metadata`/`tuf fetch-target`/`tuf fetch-targets`
(caller-managed local cache, structural validation only, atomic write only on
success); bounded target install inventory is available through SDK
`createTufInstallState`/`parseTufInstallState`/`serializeTufInstallState` and
Python `create_tuf_install_state`/`parse_tuf_install_state`/
`serialize_tuf_install_state` plus CLI `--install-state <file>` on
`tuf fetch-targets` (deterministic bounded target map with per-entry verification
context, max 256 entries, structural validation only, atomic co-commit with
targets/state; target pruning is a separate explicit operation); read-only
installed-target verification is available through SDK
`verifyTufInstallState`/`verify_tuf_install_state` and CLI
`tuf verify-installed-targets` (hashes caller-supplied bytes or bounded
regular files under `--output-dir` against recorded length/SHA-256, reports
verified/missing/length_mismatch/digest_mismatch/too_large/invalid verdicts
without writes or deletion). Bounded explicit-target pruning is available
through SDK `pruneTufInstallState`/`prune_tuf_install_state` (pure in-memory
state-entry removal requiring 1..32 unique recorded target paths; invalid
selection `TUF_INSTALL_PRUNE_INVALID`) and CLI
`tuf prune-installed-targets [--dry-run]` (local-only bounded verification of
selected recorded files, missing files state-only removal, any existing file
failure aborts all changes, apply stages/re-verifies backups and commits
rewritten state with best-effort rollback/cleanup; never scans/deletes
unrecorded files, re-authenticates metadata/signatures/root trust, or provides
a crash-atomic multi-file transaction). Read-only installed-directory
reconciliation is available via CLI `tuf scan-installed-targets` (existing
state + existing output-dir, non-recursive opendir top-level scan under
`--max-entries` 1..4096 default 1024, recorded targets verified with the same
bounded inspection, sorted unrecorded `file`/`directory`/`symlink`/`other`
entries reported without reading content; exits non-zero on drift or
unrecorded entries; no writes/deletions/network or metadata re-auth).
Explicit unrecorded regular-file pruning is available via CLI
`tuf prune-unrecorded-targets [--dry-run]` (validates named exact unrecorded
regular files with the scan rule and deletes only those files, leaving install
state and recorded/directory/symlink entries untouched; backup identity
verification with best-effort rollback; no automatic/wildcard/recursive/symlink
deletion, content reads, network, metadata re-auth, or crash-atomic
transaction). Explicit unrecorded entry pruning is available via CLI
`tuf prune-unrecorded-entries [--allow-non-empty-directory] [--allow-special-file]
[--dry-run]` (bounded safe single-segment names, including non-target-grammar
names; validates named exact unrecorded regular files, symlinks, or empty
directories with the scan rule and deletes only those entries without following
symlinks, touching link targets, or modifying install state; explicit
`--allow-non-empty-directory` permits recursive removal of selected renamed
directory trees with nested symlinks unlinked rather than followed, and
`--allow-special-file` permits identity-verified unlink of selected
FIFO/socket/device entries; backup identity verification with best-effort
rollback; no automatic/wildcard deletion, unflagged recursive/special-file
removal, file/symlink content reads, network, metadata re-auth, or crash-atomic
transaction).

**Key rotation policy.** Registration validates the declared algorithm against
the actual key material (`PUBLIC_KEY_ALGORITHM_MISMATCH`), validity windows
(`PUBLIC_KEY_WINDOW_INVALID`), and rotation preconditions
(`PUBLIC_KEY_ROTATION_INVALID`): a key cannot supersede itself, a revoked key
cannot be superseded (revocation is a compromise signal), and a rotation must
introduce new key material. A successful rotation marks the previous key
`superseded`, closes its `valid_to` at the rotation instant, records an
immutable `key_rotation_evidence` CAS artifact (`sg:hasRotationEvidence`), and
links the chain with `sg:supersedesKey`.

Signature trust is two-phase: **attach** requires a key that is trusted and
inside its window *now* (`*_SIGNATURE_KEY_UNTRUSTED` otherwise);
**re-verification** of already-stored signatures resolves the key at its
recorded `signed_at` — a superseded or expired key's signatures keep verifying
when the signing time fell inside its window, surfaced as
`key_trusted_at_signing: false` + `key_trust_status` on the signature check.
**Revocation is immediate everywhere**: a revoked key never resolves, even
historically. `GET /v1/public-keys/trust-root-posture?expiring_within_days=N`
(default 30) reports every key's window, days-until-expiry, chain links, and
rotation evidence, plus an attention list (`expiring_soon`, `expired`,
`superseded_without_successor`, `revoked`). The same read-only posture is
exposed through MCP `registry.get_trust_root_posture`, TS/Python SDK
`getTrustRootPosture`/`get_trust_root_posture`, anonymous CLI
`registry-operator trust-root posture [--expiring-within-days 1..365]`, and
the anonymous read-only webapp page `/trust-roots` (GET-only; local
`expiring_within_days` validation 1–365 with 400 and no API call on invalid
input); none of these surfaces writes metadata or exposes signing keys.
| GET | `/v1/transparency-logs` | List transparency logs |
| GET | `/v1/transparency-logs/witness/coverage` | Cross-log witness coverage from cryptographic evidence |
| GET | `/v1/transparency-logs/{logId}` | Get transparency log |
| GET | `/v1/transparency-logs/{logId}/verification` | Log verification |
| GET | `/v1/transparency-logs/{logId}/timeline` | Log timeline |
| POST | `/v1/transparency-logs` | Create transparency log |
| POST | `/v1/transparency-logs/{logId}/witnesses` | Add witness |
| POST | `/v1/transparency-logs/{logId}/checkpoints` | Register checkpoint |
| POST | `/v1/transparency-logs/{logId}/observations` | Record observation |
| POST | `/v1/transparency-logs/reconcile` | Reconcile a publication against the native companion log |
| POST | `/v1/transparency-logs/{logId}/gossip-events` | Record gossip event |

The read-only transparency log inspection endpoints (`GET /v1/transparency-logs`,
`GET /v1/transparency-logs/{logId}`, `/verification`, and `/timeline`) are
also exposed through MCP `registry.list_transparency_logs`,
`registry.get_transparency_log`, `registry.get_transparency_log_verification`,
and `registry.get_transparency_log_timeline`, the TS/Python SDKs, anonymous
CLI `registry-operator transparency logs|log|log-verification|log-timeline`,
and the anonymous read-only webapp page `/transparency` (GET-only; local
`log_id`/`limit`/`offset`/`include_scoring` validation with 400 and no API
call on invalid input; also renders witness coverage and governance-log
comparison from their read-only GETs). Missing logs fail explicitly
(`TRANSPARENCY_LOG_NOT_FOUND`); none of these surfaces writes transparency
state.

`GET /v1/transparency-logs/{logId}/verification` also performs a read-time
historical checkpoint-chain analysis (`checkpoint_chain`), independent of the
stored registration-time `append_only_verified` flags. It re-parses every
registered checkpoint body, verifies the body binding to the stored tree
size/root hash and origin, re-verifies each checkpoint signature against the
resolved checkpoint key, and orders the history by tree size to check adjacent
links: same-size links must have identical roots, while growth links must carry
a linked, digest-verified CAS consistency-proof artifact whose previous/new
tree size, roots, log ID, and proof hashes verify cryptographically. The
analysis reports `status` (`verified`, `empty`, `missing_checkpoint_key`,
`checkpoint_invalid`, or `consistency_failure`), `verified`, per-entry
`body_binding_verified` / `checkpoint_signature_verified`, per-link
`root_consistent` / `consistency_proof_verified` and reasons, plus summary
counts. When the checkpoint key cannot be resolved (missing, revoked, expired,
or superseded), signature checks are `null`; `missing_checkpoint_key` is
reported only when checkpoint bodies and chain links also verify, because
`checkpoint_invalid` and `consistency_failure` take precedence. A failed,
missing, multiple, or non-proof-role proof artifact link marks the link
inconsistent and the chain `consistency_failure`. The analysis is read-only and
does not change `verification_status`.

**Gossip provenance is fail-closed.** Gossip requires both witnesses to be
attached to the log (`TRANSPARENCY_GOSSIP_UNTRUSTED_WITNESS`), the source
witness to hold cryptographic evidence for the checkpoint — a valid
attestation or verified note cosignature (`TRANSPARENCY_GOSSIP_UNVERIFIED_SOURCE`)
— and relay claims to be verifiable: `relayed_by_id` must resolve to a prior
gossip event delivering the same checkpoint to the source witness
(`TRANSPARENCY_GOSSIP_RELAY_UNVERIFIED`) and `relay_hop_count`, when
provided, must equal the verified chain depth (`TRANSPARENCY_GOSSIP_RELAY_HOP_INVALID`;
direct gossip is depth 1). Verified chains are recorded as
`relayed_from_event_urn` and surfaced on the log timeline.

Checkpoint submissions accept either a `signed_note` (a transparency-dev
signed note — spec Ed25519 notes and the legacy SPKI-hint format are both
verified) or a detached `checkpoint_body` + `checkpoint_signature` pair. For
Ed25519 trusted keys, signed notes must carry a signature whose 4-byte key
hint is the **name-bound spec key hash**
(`bigendian32(SHA256(origin + "\n" + 0x01||pubkey))[:4]`); submissions that
do not bind fail closed with `CHECKPOINT_NOTE_KEY_HINT_MISMATCH`. Generate
spec keys with `node scripts/make-tessera-note-key.mjs <log-origin>`;
reconciliation verifies the companion log's checkpoints against
`TESSERA_LOG_PUBLIC_KEY` (legacy PEM) or `TESSERA_LOG_NOTE_VERIFIER` (spec
verifier string; mutually exclusive). The native sidecar emits spec notes
when configured with `TESSERA_LOG_NOTE_KEY` — its signatures are
fixture-verified to match golang's `x/mod/sumdb/note` byte-for-byte.

**Waxing-style witness cosignatures**: additional signature lines in a
signed note are verified against the log's attached witnesses (Ed25519 keys
by the name-bound spec hint of the line's signer, legacy PEMs by the SPKI
hint). Unknown signer lines are stored as `unmatched`; a matched key with an
invalid signature or an ambiguous match across witnesses fails the
submission closed with `CHECKPOINT_COSIGNATURE_INVALID`. Witness quorum
counts **distinct** witnesses across valid attestations and verified
cosignatures (`valid_witness_count`), so one witness can never satisfy a
quorum alone. Witness independence is enforced at attachment: a second
witness id bound to the same key material (same key reference or identical
PEM) on one log is rejected with `TRANSPARENCY_WITNESS_DUPLICATE_KEY`; the
same key may witness different logs.

**Cross-log witness coverage** is read-only observability:
`GET /v1/transparency-logs/witness/coverage` lists every witness attached
to any log with per-log and total counts of checkpoints it holds
cryptographic evidence for (valid attestation or verified cosignature),
last-witnessed recency, and cross-log witness totals. It performs no
scoring by default and writes nothing. Passing `?include_scoring=true` adds
per-witness advisory trust scoring: deterministic components (breadth =
logs witnessed / logs; participation = checkpoints witnessed / checkpoints
available across attached logs; recency = 1 - age/30d against the newest
checkpoint in the network, never wall clock), documented weights
(0.4/0.4/0.2), and the raw evidence — nothing in validation, quorum, or
gating reads it. The same read-only coverage is exposed through MCP
`registry.get_witness_coverage` (optional boolean `include_scoring`),
TS/Python SDK `getWitnessCoverage`/`get_witness_coverage`, anonymous CLI
`registry-operator transparency coverage [--include-scoring]`, and the
anonymous read-only webapp page `/transparency` (optional advisory scoring
select with local `include_scoring` validation and inline error fallback).
| GET | `/v1/governance-log` | Internal governance Merkle log |
| GET | `/v1/governance-log/proofs/{leafIndex}` | Inclusion proof |
| GET | `/v1/governance-log/replay` | Verifier replay |
| GET | `/v1/governance-log/transparency-comparison` | Cross-log anchoring comparison against the companion transparency log |

The read-only internal governance log reads (`GET /v1/governance-log`,
`GET /v1/governance-log/proofs/{leafIndex}`, and
`GET /v1/governance-log/replay`) are also exposed through MCP
`registry.get_governance_log`, `registry.get_governance_log_proof`, and
`registry.get_governance_log_replay`, the TS/Python SDKs
(`getGovernanceLogProof`/`get_governance_log_proof`,
`replayGovernanceLog`/`replay_governance_log`), anonymous CLI
`registry-operator governance-log state|proof --leaf-index <n>|replay`, and
the anonymous read-only webapp page `/governance-log` (GET-only; optional
`leaf_index` integer ≥0 validated locally with 400 and no API call on invalid
input). Missing leaves fail explicitly (`GOVERNANCE_LOG_LEAF_NOT_FOUND`); none
of these surfaces writes log state. State responses expose bare 64-hex
`root_hash`/`leaves[].leaf_hash` values, while inclusion proofs use
`hex:`-prefixed `leaf_hash`, `proof_hashes`, and `root_hash` values.

**Cross-log comparison** (`GET /v1/governance-log/transparency-comparison`,
read-only): the internal governance Merkle log hashes canonical
governance-event bytes while the companion stages append-intent records, so
the trees are not byte-comparable; the checkable invariant is **anchoring** —
every internal event (log position + `event_artifact_urn`) must appear in a
companion record carrying the same position and urn. Companion leaf hashes
are additionally re-derived from the record bytes served, so a lying hash is
reported (`companion_record_mismatches`) rather than trusted. Verdicts:
`consistent`, `companion_empty` (nothing staged), or `divergent`
(missing/mis-indexed anchors or record mismatches); 409 when the companion
log is not configured. The same read-only comparison is exposed through MCP
`registry.get_governance_transparency_comparison`, TS/Python SDK
`getGovernanceTransparencyComparison`/`get_governance_transparency_comparison`,
anonymous CLI `registry-operator transparency comparison`, and the anonymous
read-only webapp page `/transparency` (verdict/anchors/mismatches with inline
unavailable/not-configured display). The MCP tool maps a missing companion
configuration to an explicit `TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED`
tool error matching this route's 409; no writes.
| GET | `/v1/governance-log/transparency-comparison` | Cross-log anchoring comparison against the companion transparency log |

Publication verification responses include frozen-envelope fields:
`publication_envelope_artifact_present`,
`publication_envelope_artifact_sha256_matches`, and
`live_envelope_matches_frozen_artifact`. The envelope response exposes
`publication_envelope_artifact_urn` and `publication_envelope_sha256`; see
`docs/registry-model.md` for the freeze semantics.

### Provenance evidence

`GET .../versions/:v/provenance` returns the structured PROV view plus an
`evidence` block: `canonical_rdf_sha256` (SHA-256 over the RDFC-1.0
canonical N-Quads of the export) and `canonical_rdf_artifact_urn` (fetch the
canonical bytes via `GET /v1/artifacts/{sha256}`). `?format=jsonld` serves
the same triple list as a PROV-O JSON-LD document.

Detached signatures over the canonical export are attached at
`POST .../versions/:v/provenance/signatures` with
`{ signer, key_ref, algorithm, signature, provenance_sha256? }`:

- the key must resolve to a trusted, unexpired public key and the signature
  must verify over the **current** canonical export; an explicit
  `provenance_sha256` that is not current is rejected as stale
  (`..._PROVENANCE_SIGNATURE_STALE`) — re-fetch and re-sign;
- identical re-attach is idempotent; a different valid signature from the
  same key over the same digest returns `409 ..._CONFLICT`;
- reads re-verify every signature and return `provenance_signatures[]` rows
  with `verdict: "valid" | "invalid" | "stale"` (`stale` = verified over an
  earlier export that the trail has since outgrown; the signed export stays
  retrievable at its digest), plus `all_provenance_signatures_verified`
  (at least one signature, none invalid) and `current_provenance_signed`.

Keyless (sigstore/Fulcio) provenance signatures use a prepare-then-attach
seam, mirroring `prepare-publication`:

1. `POST .../versions/:v/provenance/prepare-signature` pins the current
   canonical export digest and returns `{ prepared_provenance_urn,
   provenance_sha256, canonical_rdf_artifact_urn, expires_at }` (30-minute
   TTL). Sign exactly the canonical N-Quads bytes at `provenance_sha256`.
2. `POST .../versions/:v/provenance/signatures` with `{ signer,
   keyless_bundle, prepared_provenance_urn }`: the bundle is verified over
   the pinned bytes against the configured keyless trust policy, with
   live-clock certificate validity at attach. Fail-closed codes:
   `..._PROVENANCE_SIGNATURE_PREPARED_REQUIRED` (bundle without a prepared
   record), `..._PREPARED_NOT_FOUND` / `..._PREPARED_EXPIRED`,
   `..._PROVENANCE_SIGNATURE_PREPARED_STALE` (the export grew since prepare
   — prepare again and re-sign), `..._KEYLESS_SIGNATURE_INVALID`.
3. Reads re-verify keyless rows against the stored bundle anchored at the
   registry-witnessed attach time (`keyless.validity_evaluated_at`), never
   the wall clock; rows carry a `keyless` block (identity, issuer, verified,
   tlog evidence). Bundle verification is server-side; the SDK/CLI reproduce
   the verdict from the server's `keyless` block plus a local digest re-hash
   (`registry-operator sign provenance-keyless` runs the whole CI flow).

Validation report artifacts (linked via `sg:validatedBy`) carry an `rdf`
block: `format: "jsonld"`, a `sh:ValidationReport` document mapping each
layer and `sh:ValidationResult` 1:1 (SHACL result vocabulary; layer
metadata as `urn:sg:` literals), plus its own `canonical_rdf_sha256` and
canonical artifact (RDFC-1.0 over the same triple list).

Report signatures set `{ report_artifact_urn, signer, key_ref, algorithm,
signature }` at `POST .../versions/:v/report-signatures`: the target must
be one of the version's SHACL report artifacts, the key must be trusted
and unexpired, and the signature must verify over the report's canonical
N-Quads bytes (reports are immutable — verdicts are `valid`/`invalid`,
never stale). `GET .../report-signatures` returns
`report_signatures[]` rows re-verified on every read
(`report_artifact_present`, `canonical_artifact_present`,
`trusted_public_key_resolved`, `cryptographic_verification_passed`,
`verdict`); `registry-operator verify report-signatures [--strict]`
reproduces the verdicts locally.

### Activity (process/task lineage)

| Method | Path | Description |
|---|---|---|
| GET | `/v1/tasks` | Lifecycle tasks, newest first (`limit`, `offset`, `operation`, `skill_key`, `agent_key`) |
| GET | `/v1/tasks/{taskUrn}` | Task detail with actors (roles) and used evidence |

Every lifecycle operation records a TASK — a `prov:Activity` — with its
target version (`sg:targets` / `prov:wasGeneratedBy`), associated actors
(`prov:wasAssociatedWith`, carrying roles; review tasks also record
`approved_by`/`approved_role`), and used evidence (`prov:used`: policy and
ontology packages, validation reports, certification evidence, …). List
rows carry the core properties plus the target; detail rows add the actor
and used-entity sets. The webapp `/activity` surface reads this directly.
The same read-only task reads are exposed through MCP `registry.list_tasks`
and `registry.get_task`, the TS/Python SDKs (`listTasks`/`list_tasks`,
`getTask`/`get_task`), and anonymous CLI `registry-operator tasks list`
(with optional exact filters and pagination) and
`registry-operator tasks get --task-urn <urn>`; missing tasks fail explicitly
(`TASK_NOT_FOUND`) and none of these surfaces writes task state.

### Policy / ontology / vocabulary

| Method | Path | Description |
|---|---|---|
| GET | `/v1/policy-packages` | List policy packages |
| GET | `/v1/policy-packages/{policyVersion}` | Get policy package |
| POST | `/v1/policy-packages` | Create policy package |
| POST | `/v1/policy-packages/{policyVersion}/simulate` | Dry-run a policy against selected versions (zero side effects) |
| GET | `/v1/ontology-packages` | List ontology packages |
| GET | `/v1/ontology-packages/{ontologyVersion}` | Get ontology package |
| POST | `/v1/ontology-packages` | Create ontology package |
| GET | `/v1/ontology-drift/{baseOntologyVersion}` | Compare two exact ontology packages or a package to operator-current |
| GET | `/v1/ontology-current` | Read operator-approved current ontology declarations and history |
| POST | `/v1/ontology-current` | Declare or explicitly clear the current ontology for a kind |

Policy packages:

- `GET /v1/policy-packages`, `GET /v1/policy-packages/{policyVersion}`, and
  create responses expose a normalized `gates` object parsed from the
  digest-verified policy CAS envelope (authored Turtle top-level fields or
  legacy JSON document fields): the seven boolean gates default to `false` when
  undeclared and `required_ontology_version` is the exact string or `null`.
  `gates` is `null` when the CAS envelope is missing, corrupt, or fails its
  digest check, so unreadable policies never appear gate-free. This is declared
  policy configuration for audit/readiness only; it does not execute gates or
  replace per-version `gate-hints`. Every listed field is present in the
  normalized shape.

Policy dry-run and publish-time hints:

- `POST /v1/policy-packages/{policyVersion}/simulate` executes the
  registered policy against 1–25 publication URNs and returns the standard
  per-target verdicts (`found`, `conforms`, `failures`, full SHACL
  `violations`, plus the policy layer's `resolved` / `shapes_format` /
  `shapes_sha256` / `engine`) with **zero lifecycle side effects** — no
  reports, artifacts, tasks, events, or node writes. Malformed or missing
  targets are reported per entry (`INVALID_PUBLICATION_URN` /
  `PUBLICATION_NOT_FOUND`) without failing the batch. The route requires an
  authenticated principal with `policies:write`; the same dry-run is exposed
  through MCP `registry.simulate_policy_package`, TS/Python SDK
  (`simulatePolicyPackage`/`simulate_policy_package`), and CLI
  `registry-operator policy-packages simulate --policy-version <version>
  --publication-urn <urn> ... --api-token <token>` (local 1–25 URN
  validation). Missing policies fail with `POLICY_PACKAGE_NOT_FOUND` and none
  of these surfaces writes validation evidence or changes lifecycle state.
- `GET .../versions/{version}/gate-hints` (skills and agents) is a
  non-throwing, read-only mirror of the policy-driven gate enforcement: for
  each gate the bound policy configures (`require_human_review`,
  `require_validation`, `require_signature`, `require_trusted_publisher`,
  `require_build_provenance`, `require_sbom`, `require_pqc_signature`,
  `required_ontology_version`) it reports `applicable`,
  `satisfied`, and a human-readable `reason`, plus `would_publish` /
  `would_certify`. Gates the policy does not configure are normalized to
  `applicable: false, satisfied: true`; nothing is recorded. The same read-only
  hints are exposed through MCP `registry.get_skill_gate_hints` and
  `registry.get_agent_gate_hints`, the TS/Python SDKs
  (`getSkillGateHints`/`get_skill_gate_hints`,
  `getAgentGateHints`/`get_agent_gate_hints`), and anonymous CLI
  `registry-operator gate-hints get (--skill <key> | --agent <key>)
  --version <n>`; missing versions fail explicitly
  (`SKILL_VERSION_NOT_FOUND`/`AGENT_VERSION_NOT_FOUND`) and none of these
  surfaces publishes, certifies, executes gates, or writes state.

`required_ontology_version` is a certify/recertify-only gate. When set, the
publication's validated `ontology_version` must exactly match and resolve to a
registered, readable `skill_area` package. Supplying a different ontology at
certification time is rejected rather than silently rebinding a version that
was not validated against it; changing ontology bindings requires a newly
validated publication version. Successful gated certification records the
ontology package URN, package SHA-256, and canonical RDF SHA-256 in immutable
certification evidence. Gated certification also re-runs validation against the
required package, so a package registered after the original validation cannot
silently legitimize earlier claims. Initial certification failures return
`*_ONTOLOGY_VALIDATION_FAILED`; recertification keeps the existing renewal
semantics: HTTP 200 with `revalidation_status: "failed"`, recorded failures, and
no renewed certification timestamps. Missing or mismatched requirements return
`*_ONTOLOGY_VERSION_REQUIRED`; an explicitly named but absent package retains
`ONTOLOGY_PACKAGE_NOT_FOUND` (404), while wrong-kind or corrupt package bytes
fail the certification gate. Attempting to replace the enforcing policy during
certification, or to introduce this gate through a certification-time policy
override, returns `*_ONTOLOGY_POLICY_MISMATCH`. A rejected gated validation
may leave immutable validation-report evidence, but does not change lifecycle or
certification timestamps. The ontology condition never blocks publish or changes
`would_publish`; an unreadable gated policy instead fails closed because none of
its lifecycle gates can be evaluated safely.

Ontology packages come in two authoring formats:

- **Legacy JSON documents** (omit `ontology_format`): `{ kind:
  "registry_shape" | "skill_area", concepts: [{ id, label?, parents? }],
  disjoint: [[a, b]] }` — the kind lives inside the document.
- **Authored OWL Turtle** (`ontology_format: "owl-turtle"`, `ontology` is
  a Turtle string, `ontology_kind` required): a totally-projected subset —
  `owl:Class` concepts, `rdfs:subClassOf` between declared classes,
  `owl:disjointWith` (symmetric, normalized), `rdfs:label`, an optional
  `urn:sg:property:concept-id` override, and an `owl:Ontology` header.
  Concept ids default to class-IRI local names; ambiguous ids are refused.
  Registration rejects everything outside the subset (`owl:equivalentClass`,
  unions/intersections/complements/restrictions, `owl:imports`,
  `owl:AllDisjointClasses`, `skos:*`, external or blank-node superclasses)
  — a normative ontology is never silently narrowed.

Details include `ontology_format`, `canonical_rdf_sha256` (RDFC-1.0 digest
over the format-independent semantic projection — equivalent JSON and OWL
documents digest identically) and `canonical_rdf_artifact_urn` (fetch via
`GET /v1/artifacts/{sha256}`).

The read-only policy and ontology package reads (`GET /v1/policy-packages`,
`GET /v1/policy-packages/{policyVersion}`, `GET /v1/ontology-packages`, and
`GET /v1/ontology-packages/{ontologyVersion}`) are also exposed through MCP
`registry.list_policy_packages`, `registry.get_policy_package`,
`registry.list_ontology_packages`, and `registry.get_ontology_package`, the
TS/Python SDKs (`listPolicyPackages`/`list_policy_packages`,
`getPolicyPackage`/`get_policy_package`, `listOntologyPackages`/
`list_ontology_packages`, `getOntologyPackage`/`get_ontology_package`), and
anonymous CLI `registry-operator policy-packages list|get --policy-version
<version>` and `ontology-packages list|get --ontology-version <version>`, and
the anonymous read-only webapp page `/packages` (GET-only; local
`policy_version`/`ontology_version` validation with 400 and no API call on
invalid input; no package writes, gate execution, currency inference, or
recertification controls). Missing packages fail explicitly
(`POLICY_PACKAGE_NOT_FOUND` / `ONTOLOGY_PACKAGE_NOT_FOUND`); package creation
remains API-only, and none of these read surfaces executes gates, infers
current ontology, or triggers recertification. Policy dry-run simulation is
exposed separately through MCP
`registry.simulate_policy_package`, TS/Python SDK
(`simulatePolicyPackage`/`simulate_policy_package`), and CLI
`registry-operator policy-packages simulate` (see policy dry-run above).

New packages may also set `supersedes_ontology_version` (1–200 characters) to
identify an existing immediate predecessor of the same `ontology_kind`. The
declaration is stored in the content-addressed package envelope and represented
by a forward-only `sg:supersedesOntologyVersion` edge from the successor
package envelope artifact to the predecessor. Package details include optional
`supersedes_ontology_version` and always include
`superseded_by_ontology_versions`, a sorted, de-duplicated list of immediate
successors (empty for leaves). Adding a successor does not mutate the
predecessor's package bytes, semantic digest, creation metadata, or its own
predecessor field. Lineage fields are derived only after the CAS envelope,
allocation/artifact identity, predecessor identity, and graph edge agree; corrupt
or unverifiable evidence is omitted rather than exposed (successors then read
as `[]`), while ordinary package metadata remains available. Creation still
validates the complete ancestor chain, including transitive format downgrades.

Self-supersession returns `ONTOLOGY_PACKAGE_INVALID` (400); a missing predecessor
returns `ONTOLOGY_PACKAGE_NOT_FOUND` (404). Cross-kind predecessors, corrupt
predecessor chains, cycles, and authored-OWL → legacy downgrades return
`ONTOLOGY_PACKAGE_INVALID` (400). Replaying a version with different content or
a different predecessor returns `ONTOLOGY_PACKAGE_CONFLICT` (409), while exact
and author/description-only replays remain idempotent with first-writer metadata
unchanged. An internal `ONTOLOGY_PACKAGE_VERSION` claim makes allocation atomic
without changing the existing envelope `ARTIFACT` URN/SHA-256 identity.

Lineage is historical evidence only. It does not designate a current ontology,
change validation or certification, alter trust ranking/publication digests, or
trigger drift/recertification. Existing global namespace semantics are
unchanged. De-facto promotion
(`POST /v1/de-facto-terms/{term}/review`, `action: "promote"`) appends the
term to a NEW version of the source package: within the source's format by
default (authored-OWL sources keep their class IRIs via the deterministic
writer), or one-way cross-format legacy JSON → authored OWL by passing
`target_ontology_format: "owl-turtle"` (converted through the writer;
`"legacy-json-v1"` against an OWL source is refused so class IRIs are never
silently dropped).
| POST | `/v1/compile/skill` | Compile markdown/tool manifest to capability claims |
| GET | `/v1/de-facto-terms` | List de facto vocabulary terms (optional exact status filter) |
| GET | `/v1/de-facto-terms/analysis` | Read-only corpus analysis of claims against resolved skill-area ontologies |
| POST | `/v1/de-facto-terms/{term}/review` | Review a de facto term |
| GET | `/v1/reviews/pending` | Pending human-review queue |

The read-only de facto vocabulary reads (`GET /v1/de-facto-terms` with optional
exact `status` filter, and `GET /v1/de-facto-terms/analysis` with optional
exact `ontology_version` filter) return typed OpenAPI outputs: term URN/term/
status, first/last-seen timestamps, seen_count, example publication URNs, and
optional review/promotion metadata; or corpus-mining totals, per-term
occurrences with bound/unbound ontology versions and example version URNs
(occurrences desc, then term asc), and per-ontology statistics. They are also
exposed through MCP `registry.list_de_facto_terms` and
`registry.get_de_facto_terms_analysis`, the TS/Python SDKs
(`listDeFactoTerms`/`list_de_facto_terms`,
`getDeFactoTermsAnalysis`/`get_de_facto_terms_analysis`), anonymous CLI
`registry-operator de-facto-terms list [--status candidate|promoted|rejected]`
and `de-facto-terms analysis [--ontology-version <version>]`, and the
anonymous read-only webapp page `/de-facto-terms` (GET-only; local `status`/
`ontology_version` validation with 400 and no API call on invalid input;
fail-soft term/analysis sections). None of these read surfaces records
candidates, reviews or promotes terms, mutates ontologies, or writes state.

The read-only pending review queue (`GET /v1/reviews/pending`) returns a typed
OpenAPI output: validated/published versions whose `review_status` is not
approved, sorted by `publication_urn`, with entity type, logical key,
lifecycle status, review status, and optional `policy_version`. It is also
exposed through MCP `registry.list_pending_reviews`, the TS/Python SDKs
(`listPendingReviews`/`list_pending_reviews`), and anonymous CLI
`registry-operator reviews pending`. Reading the queue never decides reviews,
changes lifecycle state, evaluates policy gates, or writes state.

### Operator-approved current ontology declarations

`GET /v1/ontology-current` is anonymous and returns one status per independent
`ontology_kind` (`registry_shape` and `skill_area`):

- `undeclared` — no operator declaration exists;
- `declared` — the head approves an exact registered package;
- `cleared` — the head explicitly withdraws a previous current package;
- `invalid` — head, CAS, target, or chain evidence failed verification; current
  and history remain null/empty rather than exposing unverifiable state.

`POST /v1/ontology-current` requires normal registry authentication and
`ontologies:write`. The actor is derived from the authenticated principal. The
request contains:

- `declaration_id` — caller-supplied immutable idempotency identity (1–200
  characters; generate and retain it for retries);
- `ontology_kind`;
- `expected_current_declaration_sha256` — `null` for an undeclared kind, otherwise
  the exact head digest returned by GET;
- `rationale` (1–2,000 characters);
- `action: "declare"` plus the exact `ontology_version`, or `action: "clear"`
  without `ontology_version`.

Each accepted transition appends immutable canonical-JSON CAS evidence at the
returned `declaration_sha256` (fetchable through `GET /v1/artifacts/{sha256}`)
and advances that kind's head using an atomic revision compare-and-swap. A stale
expected head or conflicting concurrent declaration returns
`ONTOLOGY_CURRENT_CONFLICT` (409). An exact retry of an accepted declaration
returns `200` with `created: false` without rewinding the head. A retry of an
orphaned proposal can finish only when its predecessor is still current; it can
never displace a newer declaration. Missing packages return
`ONTOLOGY_PACKAGE_NOT_FOUND` (404); wrong-kind or unreadable packages return
`ONTOLOGY_CURRENT_INVALID` / `ONTOLOGY_PACKAGE_INVALID` (400).

The head and its immutable CAS history are operator evidence only. Creating a
newer package, changing lineage, or promoting a de-facto term never advances the
head implicitly. Package reads, validation, certification, exact
`required_ontology_version` gates, trust ranking, publication digests, and
namespaces are unchanged. A clear is explicit evidence, not package revocation.
The read-only MCP tool `registry.get_ontology_current` and the typed SDK
clients (`RegistryClient.getOntologyCurrent` in TypeScript,
`RegistryClient.get_ontology_current` in Python) expose the same fail-closed
statuses and history without writes or gates.

### Advisory ontology drift analysis

`GET /v1/ontology-drift/{baseOntologyVersion}` compares an exact base package
with either:

- the optional `target_ontology_version` query parameter (`target_source:
  "explicit"`), or
- the verified operator-approved current target for the base package's kind
  (`target_source: "current"`). It never falls back to the newest package or to
  supersession lineage.

A successful comparison returns `status: "compared"` plus exact base/target
package URNs, package SHA-256 values, canonical RDF digests, and authoring
formats. It reports sorted added/removed concepts, per-common-concept label
changes, added/removed parent relationships, and added/removed symmetric
disjoint pairs. Concept order, duplicate/reordered parents, duplicate/reversed
disjoint pairs, and empty-label/absent-label equivalence do not create drift.
Equivalent legacy JSON and authored OWL packages can therefore report no drift
while still calling out `authoring_format_changed: true`. Authored class IRIs that resolve to the same
concept IDs are not semantic drift; the package SHA-256 still distinguishes the
authoring bytes.

`drift_detected`, `semantic_digest_changed`, and `changes` describe structural
evidence only. They are not a compatibility judgement, severity score, gate, or
recertification instruction. Every report carries `advisory: true` and
`read_only: true`. Display changes are capped at 200 entries per category and
500 characters per string; `changes_truncated` says whether that cap was hit,
`change_counts` always contains complete pre-cap counts, and `changes_sha256`
is SHA-256 over the RFC 8785/JCS canonical JSON encoding of the complete
deterministic pre-truncation `changes` object. Exact package
fingerprints allow callers to reproduce the comparison independently. Explicit
comparisons do not use and therefore do not report a current declaration digest.

When no target query is supplied, valid non-comparison postures are:
`undeclared` (no operator current), `cleared` (current was explicitly cleared),
and `invalid` (current evidence failed verification or its target became
unreadable during the comparison). These return no diff or target rather than
guessing one; `cleared` retains the clear declaration digest, while `invalid`
always reports a null current declaration digest.
Wrong-kind explicit targets return `ONTOLOGY_DRIFT_INVALID` (400), missing
packages return `ONTOLOGY_PACKAGE_NOT_FOUND` (404), and corrupt packages return
`ONTOLOGY_PACKAGE_INVALID` (400). This endpoint is anonymous and read-only.

The comparison never writes graph/CAS state, updates declarations, changes
trust or publication digests, or alters validation/certification behavior.
The read-only MCP tool `registry.get_ontology_drift` and the typed SDK clients
(`RegistryClient.getOntologyDrift` in TypeScript,
`RegistryClient.get_ontology_drift` in Python) expose the same advisory
comparison (explicit target or operator-current; non-comparison postures never
fall back to latest). Automatic recertification remains deferred.

Policy packages come in two authoring formats, selected with
`shapes_format`:

- **Legacy JSON shape documents** (omit `shapes_format`): the historical
  format. Lifecycle gates (`require_human_review`, `require_validation`,
  `require_signature`, `require_trusted_publisher`,
  `require_build_provenance`, `require_sbom`, `require_pqc_signature`,
  `required_ontology_version`) live inside the shapes document. The gate
  declaration is mirrored onto the policy's graph artifact node so later CAS
  corruption cannot silently remove the gate. Replaying an identical
  registration is idempotent and repairs that mirror on an artifact node that
  predates it.
- **Authored W3C SHACL Turtle** (`shapes_format: "shacl-turtle"`, `shapes`
  is a Turtle string): shapes target entity types with `sh:targetClass`
  over `urn:sg:entity-type:` IRIs and use simple `urn:sg:property:` /
  `urn:sg:predicate:` paths; explicit node targeting and complex paths are
  rejected at registration, and `sh:pattern` is RE2-compiled up front
  (backreferences and lookarounds unsupported). Lifecycle gates are
  top-level request fields in this format.

Authored policies may additionally use SPARQL features, executed on the
`shacl-engine` hybrid adapter with its SPARQL plugin always loaded:

- **Node-shape `sh:sparql` constraints**: `sh:select` required;
  `sh:prefixes` must resolve to `sh:declare` blocks (`sh:prefix` +
  xsd:anyURI `sh:namespace`) in the document; `$this` binds the focus
  node, `?path`/`?value` results are carried into the report, and
  `{$this}`-style placeholders are interpolated in messages.
- **SPARQL-based targets**: `sh:target` must reference a node declaring
  `sh:select`; results are focus-filtered, so edge targets (for example
  version-to-version lineage targets sharing the entity type) are never
  validated incidentally.

Authored policies may also use SHACL-AF features, executed by the
optional SHACL-AF runtime sidecar (`service/shacl-runtime`; configure
`SHACL_RUNTIME_URL` / `SHACL_RUNTIME_TOKEN` on `service/api`, or
`shaclRuntime.enabled` in `charts/signet`):

- **Rules** (`sh:rule`): `sh:TripleRule` and `sh:SPARQLRule` with
  `sh:construct` (`$this` binds the focus node; `sh:prefixes` resolution
  as above).
- **SPARQL functions** (`sh:function`): `sh:SPARQLFunction` with
  `sh:select`; parameter `sh:path` IRIs must end in a derivable local
  name (contain `#` or `/`).
- **Custom constraint components** (`sh:ConstraintComponent`): parameter
  declarations with fragment/path IRIs; validators must be
  `sh:SPARQLSelectValidator` (via `sh:propertyValidator` /
  `sh:nodeValidator`) or `sh:SPARQLAskValidator` (generic
  `sh:validator`).
- **Node-expression constraints** (`sh:expression`): a bounded,
  fail-closed subset — `sh:this` or IRI/literal constants, simple
  `urn:sg:property:`/`urn:sg:predicate:` `sh:path`, `sh:union` /
  `sh:intersection` RDF lists of supported expressions, and calls to
  `sh:SPARQLFunction`s declared in the same document (argument lists of
  supported expressions). Optional expression-node `sh:message` must be at
  most one string literal; nesting depth is bounded at 16 (with
  `sh:union`/`sh:intersection` refused beyond evaluation depth 8 to match
  pyshacl's limit), union/intersection lists at 64 items, function argument
  lists at 1–32 items, and the total node-expression graph is capped at 1024
  validation visits per document. `sh:filterShape` / `sh:nodes`, other
  node-expression operators, undeclared function references, zero-argument
  function calls, and extra expression predicates are refused at
  registration.

Shapes documents using these constructs (including `sh:expression`) are
detected per document and routed to the runtime (pyshacl, `advanced=True`)
with PREPARED shapes
only: targeting is rewritten to the validated focus nodes and
`sh:pattern` is stripped (RE2 remains the regex owner). The runtime re-scans
queries and refuses `SERVICE` as defense in depth; registration refuses
regex-backed SPARQL `REGEX()`/`REPLACE()` (the RE2-backed `sh:pattern`
remains the regex path).
Without a configured runtime — or when it errors — those policies fail
closed validation with a `ShaclRuntimeConstraintComponent` violation;
they are never silently skipped. Validation report policy layers record
`pyshacl@…+shacl-runtime` for AF layers.

When a skill-area ontology is bound to the version (`ontology_version`),
authored policies may also express **ontology-aware constraints**: every
capability claim that binds to a known concept is additionally emitted as
a concept IRI under `urn:sg:property:capability_claim_concepts`, and
every `urn:sg:concept:{id}` is typed as itself with `rdfs:subClassOf`
edges to its declared parents. `sh:class` over these IRIs follows the
ontology hierarchy — a claim on a subclass satisfies a constraint on its
parent:

```turtle
<urn:policy:analysis-family> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:property [
        sh:path <urn:sg:property:capability_claim_concepts> ;
        sh:class <urn:sg:concept:analysis> ;
        sh:message "claims must be within the analysis family" ;
    ] .
```

The literal `capability_claims` values are untouched (count/in
constraints written against them keep their exact semantics), and
unbound claims are not exposed — they already fail the ontology binding
layer.

Registration rejects: property-shape `sh:sparql` (the engine evaluates
those outside the W3C prebinding model — put the constraint on the node
shape and traverse in the query), regex-backed SPARQL `REGEX()`/`REPLACE()`
(backtracking regex; the RE2-backed `sh:pattern` remains the regex path), and
`sh:js` (not executed — a policy is never accepted with features that would
be silently ignored). SHACL-AF constructs are structurally validated at
registration, including typed `sh:SPARQLFunction` SPARQL blocks (unsafe
`SERVICE`/`REGEX()`/`REPLACE()` queries are refused; `sh:SPARQLFunction` must
declare exactly one `sh:select` or `sh:ask`); unsupported node-expression
forms are refused rather than guessed.
Validation report policy layers record the engine that ran them
(`rdf-validate-shacl@…`, `shacl-engine@…+sparql`, or
`pyshacl@…+shacl-runtime`).

Example (legacy JSON document, gates inside the document):

```json
{
  "policy_version": "strict/v1",
  "author": "pablo",
  "shapes": {
    "shapes": [
      {
        "id": "policy/description",
        "target": { "entity_type": "SKILL_VERSION" },
        "properties": [
          { "path": "description", "minCount": 1, "message": "description_required_by_policy" }
        ]
      }
    ],
    "require_validation": true,
    "required_ontology_version": "skill-area/v1"
  }
}
```

Example (authored Turtle):

```json
{
  "policy_version": "demo-shacl/v1",
  "author": "demo",
  "shapes_format": "shacl-turtle",
  "require_validation": true,
  "required_ontology_version": "skill-area/v1",
  "shapes": "@prefix sh: <http://www.w3.org/ns/shacl#> .\n<urn:policy:description> a sh:NodeShape ;\n    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;\n    sh:property [ sh:path <urn:sg:property:description> ; sh:minCount 1 ; sh:message \"description_required_by_policy\" ] ."
}
```

Draft validation executes the built-in graph shape and the resolved policy
as W3C SHACL Core and stores a machine-readable report per run
(`validator: shacl-v1`, engine id, per-layer `shapes_format` /
`shapes_sha256`), linked to the version via `sg:validatedBy`; see
`docs/governance-model.md` for the validation rules.

### Artifacts
| Method | Path | Description |
|---|---|---|
| GET, HEAD | `/v1/artifacts/{sha256}` | Fetch content-addressed artifact bytes (ETag / immutable cache / conditional 304 supported) |
| GET | `/v1/artifacts/{sha256}/retention` | Immutability report (S3 Object Lock mode/retention/legal hold) for the artifact |

`GET /v1/artifacts/{sha256}/retention` reports what the storage backend
enforces for one artifact: `{sha256, present, object_lock: {mode, retain_until,
legal_hold} | null, immutability_enforced}`; missing artifacts return 404
`ARTIFACT_NOT_FOUND`. `object_lock` is null on backends that cannot report
Object Lock (file system, dev only); `immutability_enforced` is true for
COMPLIANCE mode and for GOVERNANCE while its retention window is active. The
same read-only report is exposed through MCP `registry.get_artifact_retention`
(by `sha256` or `artifact_urn`; missing artifacts return
`REGISTRY_ARTIFACT_NOT_FOUND`), TS/Python SDK
`getArtifactRetention`/`get_artifact_retention`, anonymous CLI
`registry-operator artifact retention (--sha256 <hex> | --artifact-urn <urn>)`,
and the anonymous read-only webapp page `/artifact-retention` (GET-only;
optional `sha256` or `artifact_urn` validated locally with 400 and no API call
on invalid input; blank target renders guidance; renders Object Lock/non-WORM
and `immutability_enforced` posture; no write or retention controls). None of
these read surfaces writes state. See `docs/runbooks/worm-artifacts.md`
for enabling Object Lock on the artifact bucket.

`GET /v1/artifacts/{sha256}` returns the raw object bytes with
`Content-Digest` (RFC 9530, `sha-256=:...:`) and
`x-artifact-digest-verified: true`, plus a strong `ETag: "sha256:<hex>"` and
`Cache-Control: public, max-age=31536000, immutable` (artifacts are
content-addressed and anonymous-read at the origin). `public` reflects that
origin-level read model: deployments that gate `/v1/artifacts/*` at an edge
(such as Cloudflare Access) should not enable shared edge caching on that
path, or should replace the cache directive at the edge. A matching
`If-None-Match` value (strong, weak `W/`, list, or `*`; malformed entity-tag
lists are ignored) returns `304 Not Modified` with no body and the same
validator/digest headers. Digest verification runs before the
conditional check, so a stored object that fails verification is never
reported as unchanged: the endpoint answers `409 ARTIFACT_DIGEST_MISMATCH`
instead (independent of the CAS `warn`/`enforce` mode). HEAD returns the same
headers and status with no body. Unknown digests return `404`, malformed
digests `400`. `registry-operator pull` uses this conditional path to reuse
locally re-hashed unchanged artifacts on repeated pulls. Bytes and metadata
stay separate planes; this endpoint is transport only. Each successful `200`
GET body records the best-effort aggregate `artifact_fetch` usage signal
(`304`/`HEAD` responses do not). The anonymous read-only webapp page
`/artifacts` streams one artifact's bytes via this route, hashing incrementally
so only the first 64 KiB is retained, and verifies the full response locally
against the required `Content-Digest` header and the requested SHA-256 before
rendering (local verification/stream failures map to 502; API-reported
404/409/503 errors pass through). It shows byte
length/media type/`Content-Digest`/ETag plus an escaped text preview capped at
64 KiB (or a no-preview notice for binary content and an empty state). It
accepts a `sha256` or `artifact_urn` GET query validated locally with 400 and
no API call on invalid or dual-target input; `/artifact-retention` and
skill/agent artifact tables link to it; each page fetch records the aggregate
`artifact_fetch` usage signal; no upload/delete or retention controls are
exposed.

### Attestations
| Method | Path | Description |
|---|---|---|
| POST | `/v1/attestations` | Attach a verified DSSE/in-toto attestation to a publication |
| GET | `/v1/skills/{skillKey}/versions/{version}/attestations` | List skill publication attestations |
| GET | `/v1/agents/{agentKey}/versions/{version}/attestations` | List agent publication attestations |

`POST /v1/attestations` ingests a **DSSE envelope** whose payload is a JSON
in-toto statement (SLSA provenance, SPDX/CycloneDX SBOM, scan results). The
signature is verified over the DSSE PAE bytes against a **trusted registry
key** (`key_ref`), the statement `predicateType` is recorded, and — when the
statement declares subjects — at least one `sha256` subject digest must match
an artifact of the publication. Only verified evidence is stored, as a CAS
artifact linked `sg:attestedBy`, and it is folded into the publication
verification payload (`attestations`,
`all_attestation_signatures_valid`). Rejections: `404` unknown publication;
`409` `ATTESTATION_TRUSTED_KEY_NOT_FOUND`, `ATTESTATION_SIGNATURE_INVALID`,
`ATTESTATION_PAYLOAD_INVALID`, `ATTESTATION_PREDICATE_TYPE_REQUIRED`,
`ATTESTATION_SUBJECT_MISMATCH`, `ATTESTATION_CONFLICT`.

The read-only publication attestation list reads are also exposed through MCP
`registry.get_attestations` and the anonymous read-only webapp page
`/attestations` (GET-only exact skill/agent version lookup; local
`entity_type`/`entity_key`/`version` validation with 400 and no API call on
invalid or partial input; renders predicate/signer/verification/subject/
artifact details; no attach, validation, or write controls); skill version
cards and agent active versions link to it.

### Advisories (threat intel)
| Method | Path | Description |
|---|---|---|
| POST | `/v1/advisories` | Ingest a signed advisory; `report` (default) lists affected publications, `enforce` auto-revokes revocable matches |
| GET | `/v1/advisories` | List advisory records |
| GET | `/v1/advisories/{advisoryId}` | Get one advisory record |

The read-only advisory reads (`GET /v1/advisories`, `GET /v1/advisories/{advisoryId}`)
are also exposed through MCP `registry.list_advisories` and
`registry.get_advisory`, the TS/Python SDKs (`listAdvisories`/`list_advisories`,
`getAdvisory`/`get_advisory`), anonymous CLI
`registry-operator advisories list [--limit <n>] [--offset >=0]` and
`registry-operator advisories get --advisory-id <id>`, and the anonymous
read-only webapp page `/advisories` (GET-only; local `advisory_id`/`limit`/
`offset` validation with 400 and no API call on invalid input). Missing
advisories fail explicitly (`ADVISORY_NOT_FOUND`); none of these read surfaces
ingests or enforces advisories.

### Events / audit / usage
| Method | Path | Description |
|---|---|---|
| GET | `/v1/events` | Governance event feed (filterable) |
| GET | `/v1/events/stream` | Server-sent events stream of governance events |
| GET | `/v1/usage-signals` | Read-only usage signals (counts/timestamps, never identities) |
| GET | `/v1/api-keys` | List API keys (admin) |
| POST | `/v1/api-keys` | Mint an API key (admin) |
| DELETE | `/v1/api-keys/{keyId}` | Revoke an API key (admin) |
| POST | `/v1/api-keys/{keyId}/rotate` | Rotate an API key (admin) |

The read-only governance event feed (`GET /v1/events`) is also exposed through
MCP `registry.list_events`, the TS/Python SDKs (`listEvents`/`list_events`),
anonymous CLI `registry-operator events list [--event-type <type>]
[--publication-urn <urn>] [--logical-key <key>] [--since <iso>]
[--until <iso>] [--after-position >=0] [--limit 1..200]`, and the anonymous
read-only webapp page `/events` (GET-only; local filter-length and
`after_position`/`limit` validation with 400 and no API call on invalid
input). It returns governance events newest-first (ascending when
`after_position` is set) with exact
`event_type`/`publication_urn`/`logical_key` filters, inclusive
`since`/`until` bounds on newest-first reads (not applied with
`after_position`), `limit` 1..200, and `latest_position`. None of these read
surfaces writes state, and the `/v1/events/stream` SSE feed remains API-only.

The read-only aggregate usage read (`GET /v1/usage-signals`) is also exposed
through MCP `registry.get_usage_signal`, the TS/Python SDKs
(`getUsageSignal`/`get_usage_signal`), anonymous CLI
`registry-operator usage-signals get (--publication-urn <urn> |
--artifact-sha256 <hex>)`, and the anonymous read-only webapp page `/usage`
(GET-only; local `publication_urn`/`artifact_sha256`/`window_days` validation
with 400 and no API call on invalid input; renders aggregate counts/timestamps
or the unrecorded null state; no writes). Exactly one target is required;
responses carry deployment-local counts and timestamps only (never
identities), with `usage: null` when none is recorded. None of these surfaces
writes state.

### Signed webhook delivery
| Method | Path | Description |
|---|---|---|
| POST | `/v1/webhook-subscriptions` | Create a signed webhook subscription (`webhooks:write`) |
| GET | `/v1/webhook-subscriptions` | List subscriptions (authenticated) |
| GET | `/v1/webhook-subscriptions/{subscription_id}` | Get one subscription + resume cursor (authenticated) |
| PATCH | `/v1/webhook-subscriptions/{subscription_id}` | Update endpoint/filters/enabled (`webhooks:write`) |
| DELETE | `/v1/webhook-subscriptions/{subscription_id}` | Disable a subscription, retaining audit history |
| GET | `/v1/webhook-subscriptions/{subscription_id}/deliveries` | Durable delivery history for a subscription (authenticated) |
| POST | `/v1/webhook-deliveries/drain` | Bounded due-delivery drain (`webhooks:write`; cron seam) |
| POST | `/v1/webhook-deliveries/{delivery_id}/replay` | Create a fresh replay generation (`webhooks:write`) |

All webhook routes require authentication; mutations require
`webhooks:write`. Subscriptions persist endpoint/filter configuration and a
canonical event cursor — never the HMAC signing secret. The read-only
inspection GETs (`/v1/webhook-subscriptions`,
`/v1/webhook-subscriptions/{subscription_id}`, and
`/v1/webhook-subscriptions/{subscription_id}/deliveries`; the list and
deliveries routes accept optional `limit` 1..200 / `offset` >=0, while the
single-subscription route has no pagination) are exposed through TS/Python SDK
(`listWebhookSubscriptions`/`list_webhook_subscriptions`,
`getWebhookSubscription`/`get_webhook_subscription`,
`listWebhookDeliveries`/`list_webhook_deliveries`), CLI
`registry-operator webhooks list|get|deliveries --api-token <token>`, and the
read-only authenticated webapp page `/webhooks` (operator session bearer
token; local query validation; anonymous visitors see a sign-in notice with
no API call); missing subscriptions return 404 `WEBHOOK_SUBSCRIPTION_NOT_FOUND`.
These surfaces never return the signing secret, expose no mutation or replay
commands, and MCP remains read-only with no webhook tools. Delivery pulls the
same governance events exposed by `/v1/events`, including `revoke` and
threat-intel-generated revocations. Each outbox row is deterministic per
(subscription, event position, event digest, generation); retries preserve the
delivery id, persist attempt/status/backoff evidence, and become `dead` at the
configured maximum. Delivery is **at least once**; receivers deduplicate by
`delivery_id`.

Requests are HMAC-SHA256 signed over
`timestamp.delivery_id.event_sha256.attempt.raw_body`, with `X-Signet-Webhook-*`
headers and a 300-second receiver timestamp window. Delivery is disabled by
default and requires `WEBHOOKS_ENABLED`, an exact HTTPS
`WEBHOOK_ALLOWED_ORIGINS` allowlist, and a deployment-managed
`WEBHOOK_SIGNING_SECRET` (>=32 chars). Redirects and direct private/loopback/link-
local targets are refused; no receiver response body is retained. See
[`webhook-delivery.md`](webhook-delivery.md) for the complete contract,
configuration, chart setup, and scheduling.

### Consumer usage feedback
| Method | Path | Description |
|---|---|---|
| GET | `/v1/usage-feedback` | Bounded advisory reliability summary for one exact publication version |
| POST | `/v1/usage-feedback` | Record append-only consumer feedback evidence (`usage-feedback:write`) |

`POST /v1/usage-feedback` accepts a caller `report_id`, exact immutable
`publication_urn`, `outcome` (`success` / `partial` / `failure` / `blocked`),
`occurred_at`, optional `environment`, bounded `invocations`, and a closed
`failure_code` enum. The actor is derived exclusively from the authenticated
principal and stored as an irreversible SHA-256 reference — request-supplied
actor fields, free text, logs, URLs, tokens, and emails are not accepted.
Identical replay is idempotent; the same actor/report/publication with different
semantic content returns `409 USAGE_FEEDBACK_CONFLICT`. Historical reports remain
valid for superseded/revoked/archived versions; drafts are rejected.

`GET /v1/usage-feedback?publication_urn=<exact-version-urn>&window_days=30|90`
returns counts, invocations, outcome distribution, distinct pseudonymous reporter
counts, privacy-bucketed environments, and advisory recertification posture.
Environment buckets with fewer than three distinct reporters are suppressed;
no actor list, actor ids, email, or free text is returned. The summary is marked
`advisory: true` and `affects_trust_ranking: false`.

The read-only feedback read (`GET /v1/usage-feedback`) is also exposed through
MCP `registry.get_usage_feedback`, the TS/Python SDKs
(`getUsageFeedback`/`get_usage_feedback`), anonymous CLI
`registry-operator usage-feedback get --publication-urn <urn>
[--window-days 30|90]`, and the anonymous read-only webapp page `/usage`
(exact publication/artifact target selection; local validation for
`publication_urn`/`artifact_sha256`/`window_days` with 400 and no API call on
invalid input; advisory feedback only with privacy-suppressed buckets and no
actor identities or writes). Missing exact versions fail explicitly
(`USAGE_FEEDBACK_PUBLICATION_NOT_FOUND`); none of these read surfaces writes
state and no actor identities are returned.

Feedback **never** changes trust ranking, freshness, lifecycle state,
verification verdicts, publication/ certification gates, or default
recertification queue membership/order. Three or more distinct authenticated
reporters with failure/blocked outcomes in 30 days produce
`review_recommended`; this appears in the operator attention inbox, and existing
queue rows gain compact advisory posture fields. Report evidence is append-only
CAS + graph data and is excluded from canonical publication/RDF signatures.

### Recertification / revalidation
| Method | Path | Description |
|---|---|---|
| GET | `/v1/recertification/queue` | Versions due/approaching certification expiry |
| GET | `/v1/recertification/ontology-impact` | Read-only certified/deprecated-version impact against operator-current skill-area or registry-shape ontology |
| GET | `/v1/recertification/published-ontology-impact` | Read-only impact for an operator-selected exact published or deprecated validation report |
| GET | `/v1/revalidation-jobs` | List scheduled revalidation jobs |
| POST | `/v1/revalidation-jobs` | Create a revalidation job |
| GET | `/v1/revalidation-jobs/{jobId}` | Get a revalidation job |
| POST | `/v1/revalidation-jobs/{jobId}/execute` | Execute a revalidation job |

The read-only recertification/revalidation reads (`GET /v1/recertification/queue`,
`GET /v1/revalidation-jobs`, `GET /v1/revalidation-jobs/{jobId}`) are also
exposed through MCP `registry.get_recertification_queue`,
`registry.list_revalidation_jobs`, and `registry.get_revalidation_job`, the
TS/Python SDKs, anonymous CLI
`registry-operator recertification queue [--state ...] [--entity-type ...] [--limit ...] [--offset ...]`
and `registry-operator revalidation jobs|job --job-id <id>`, and the anonymous
read-only webapp page `/revalidation` (GET-only revalidation job list and
exact job detail; optional `job_id` ≤200 validated locally with 400 and no API
call on invalid input; fail-soft list/detail; no create/execute/lifecycle
controls; the `/recertification` page links to `/revalidation`). Missing jobs
fail explicitly (`REVALIDATION_JOB_NOT_FOUND`); queue defaults are
`state=all`, `entity_type=all`; none of these read surfaces writes jobs or
runs revalidation.

#### Advisory ontology recertification impact

`GET /v1/recertification/ontology-impact` requires
`ontology_kind=skill_area|registry_shape` and accepts
`lifecycle=certified|deprecated|all` (default `certified`),
`entity_type=skill|agent|all` (default `all`), optional `base_ontology_version`
to narrow the selected set, `limit` (1–200, default 25), and `offset`. The
response echoes the effective `lifecycle`. It is anonymous and explicitly marked
`advisory: true`, `read_only: true`, and `automatic_recertification: false`.
`lifecycle=all` means the two certification-bearing lifecycles, `certified` and
`deprecated`, never every lifecycle state.

The query assesses lifecycle-`certified` versions by default and can opt in to
lifecycle-`deprecated` versions, which retain their exact certification pointer
and may still be recertified through the normal lifecycle. Eligible rows need a
`certification_ontology_version` and a digest-verified
`sg:certificationEvidence` artifact carrying exact package URN/package
SHA/canonical-RDF SHA fingerprints. `certify` and `recertify` atomically record
the current evidence artifact URN/SHA on the skill or agent version alongside
the current certification metadata. Impact reads require that pointer, its
exact certification edge, a matching logical/publication identity, policy,
certifier, expiry, and CAS bytes; historical artifacts are never selected by
URN ordering or inferred from task chronology. Versions without a current
pointer or with stale/incomplete evidence are counted as unassessable.
Published, validated, revoked, archived, draft, rejected, certified-flag-only,
hint-only, and legacy pre-pointer rows are not guessed into the queue. The
evidence loader rechecks the selected lifecycle afresh when loading evidence, so
a version that moved out of the requested scope before that load is not returned
as a stale row; changes after the load remain outside this best-effort read
snapshot. Counts distinguish skipped, unbound, invalid-evidence,
evidence-mismatch, aligned, impacted, and unreadable rows. `scanned_count`
covers all scanned version nodes; `skipped_count` reflects scan-time lifecycle
or base-ontology filtering, while a candidate rejected by the fresh lifecycle
check is counted as invalid evidence.

With a verified operator-current target of the requested kind, the query
groups candidates by bound version, resolves each package once, and compares it
through the same normalized drift logic as
`GET /v1/ontology-drift/{baseOntologyVersion}`.
Impact items carry the exact current certification artifact identity,
`binding_source: "exact_certification_snapshot"`, bound/certification versions
(including `version_ontology_version`, the raw version-property hint that is
never used as evidence), policy/timestamp metadata, and a compact `drift_ref`.
The full report is emitted once per distinct bound ontology in `drift_reports`;
multiple items reference the same report instead of duplicating it. Results are
ordered chronologically by oldest valid `certified_at` (missing/invalid first),
then publication URN, before pagination. Equivalent-different packages are
aligned, not drift findings.

Undeclared, cleared, invalid, or unreadable current state yields
`evaluated: false` with no impact rows. The pinned current declaration and target
are rechecked after evaluation; any advancement, clear, or newly invalid state
fails closed instead of returning rows from a mixed snapshot. Missing/corrupt
bound packages become `ontology_unreadable` rows; incompatible evidence kinds or
fingerprint disagreements become `evidence_mismatch` rows. Neither exposes an
unverified comparison.

The endpoint writes nothing: no validation, recertification, tasks, evidence,
append intents, gate/trust changes, or current-head changes. The operator CLI
(`registry-operator ontology impact --ontology-kind skill_area|registry_shape`),
the webapp `/ontology-governance` page (ontology-kind selector for the impact
form), the typed SDK clients (`RegistryClient.getOntologyImpact` in TypeScript,
`RegistryClient.get_ontology_impact` in Python; each defaults to `skill_area`
and accepts `registry_shape`), and the read-only MCP tool
`registry.get_ontology_impact` (same default/optional kind) wrap this GET as
read-only advisory surfaces; automatic recertification and corpus-wide
latest-report inference remain deferred; the attention inbox surfaces
operator-current posture, certified impact rows for every declared current
kind, and for each declared current a per-kind bounded scan of every strict
validation report linked to a lifecycle-published version — evaluated against
that kind's operator-current ontology, never as a single inferred latest
report. To
bound evaluation, requests exceeding 500 selected certification-bearing
candidates or 100 distinct bound ontology versions are refused as soon as the
next candidate crosses the
budget with `ONTOLOGY_RECERTIFICATION_IMPACT_TOO_LARGE` (413). The generic graph
backend still materializes each selected version list; evaluation work stops at
the bound. Distinct drift reports also share a 1 MiB serialized response budget
rather than being repeated per publication. This is an evaluation-wide budget
charged before pagination, so an off-page or empty-page request can still be
refused when the evaluated drift set is too large. Callers can narrow
`lifecycle`, `entity_type`, and/or `base_ontology_version`.

#### Advisory published validation-report impact

`GET /v1/recertification/published-ontology-impact` inspects one explicit,
operator-selected validation report against verified operator-current or an
optional exact `target_ontology_version` for preflight simulation. It requires
`ontology_kind=skill_area|registry_shape`, a lifecycle-`published` or lifecycle-`deprecated`
skill/agent `publication_urn`,
a `validation_report_artifact_urn` in `urn:sg:artifact:sha256:<64 lowercase hex>`
form, and optional `target_ontology_version` (1–200 characters). The response is marked
`assessment_scope: "published_validation_report"`,
`evidence_kind: "validation_report"`, `advisory: true`, `read_only: true`,
`automatic_certification: false`, and `automatic_recertification: false`.

This drill-down deliberately does not infer the latest report from publication
hints, historical edge order, timestamps, or mutable current-pointer metadata.
The operator chooses exactly which validation evidence to inspect;
the server proves that evidence but makes no claim that it is the newest or
currently selected report. New validation reports record exact policy package
URN/SHA and ontology package URN fields in their normative layers.

Output identifies the comparison target with `target_source: "current" | "explicit"`
and `target_ontology` (the exact package reference when evaluated, otherwise
`null`). With no target parameter, verified operator-current is required and the
existing fail-closed current postures/rechecks apply. With an explicit target,
that exact package of the requested `ontology_kind` is resolved and compared
without requiring operator-current to be declared or valid; `current` is still
returned as informational posture, the drift report records `target_source: "explicit"` and
`current_declaration_sha256: null`, drift items use
`reasons: ["explicit_target_ontology_differs"]` rather than a current-differs
claim, and operator-current changes do not abort the simulation. The explicit target is re-resolved after comparison; a changed or
unreadable target returns `evaluated: false` with no item/reports. An explicit
aligned result still exposes `target_ontology` even though `item` is `null`.
Missing explicit packages return `ONTOLOGY_PACKAGE_NOT_FOUND` (404); invalid
packages/CAS integrity fail with `ONTOLOGY_PACKAGE_INVALID` (400), and an
explicit target whose kind differs from `ontology_kind` fails with
`ONTOLOGY_DRIFT_INVALID` (400). No target or current declaration is written.

The report must be linked to the exact version by `sg:validatedBy` and pass all
of the following checks: strict version URN/key/number identity; exact report
artifact role/SHA and digest-verified CAS bytes; wrapper publication/logical
identity; report focus/entity/version, `validator: "shacl-v1"`,
`conforms: true`, and validated timestamp; one built-in graph-shape layer with
the exact document/format/fingerprint and no contradictory blocking violation;
one resolved policy layer whose graph node, SHA, parsed envelope version/format,
and report tuple agree; one exact ontology package tuple of the requested
`ontology_kind` (evidence bound to the other kind is a soft
`evidence_mismatch`); and canonical report RDF whose deterministic JSON-LD
mapping and canonical N-Quads recompute to the recorded digest and bytes. Placeholders, advisory LLM reports,
unresolved policy/ontology evidence, and legacy reports without explicit package
URNs are refused rather than guessed.

A verified report produces at most one `item` with `lifecycle_status:
"published" | "deprecated"`, `published_at`, raw version
ontology/policy hints, exact validation report identity, policy/ontology
fingerprints, `validated_at`, `binding_source:
"exact_validation_report_snapshot"`, and a compact `drift_ref`. Equivalent
content is aligned, real structural/semantic drift appears as
`assessment: "drift_detected"`, and its full report appears once in
`drift_reports`. Missing/corrupt bound packages return `ontology_unreadable`;
report evidence bound to the other ontology kind or a package fingerprint
disagreement returns `evidence_mismatch` without an unverified comparison.

Missing/unreadable versions or reports return
`PUBLISHED_VALIDATION_EVIDENCE_NOT_FOUND` (404); linked evidence that fails a
strict check returns `PUBLISHED_VALIDATION_EVIDENCE_INVALID` (422). The single
report's verified CAS reads are capped at 16 MiB including rejected bytes,
report output is capped at 1 MiB, and exceeding either returns
`PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE` (413). The selected-report drill-down
itself performs no corpus scan, mutable report pointer, or new backend
primitive; the separate attention scan above is bounded and explicit.

In default operator-current mode, undeclared, cleared, invalid, or unreadable
current state yields `evaluated: false`, `item: null`, and no drift reports.
After comparison that mode rechecks operator-current; both modes recheck the
selected target ontology (when explicit) and report/version identity, and
observed changes fail closed with no mixed rows. These checks are best-effort snapshot protection,
not a linearizable cross-writer snapshot; later or unobserved out-and-back
changes remain outside that boundary.

The GET executes no validation, certification, recertification, revalidation,
graph/CAS writes, tasks, append intents, gate/trust changes, or automatic action.
The operator CLI (`registry-operator ontology report-impact [--ontology-kind
skill_area|registry_shape]`, default `skill_area`), the webapp
`/ontology-governance` page (ontology-kind selector for the published-report
form), the typed SDK clients (`RegistryClient.getPublishedOntologyImpact` in
TypeScript, `RegistryClient.get_published_ontology_impact` in Python; both
default to `skill_area` and accept `registry_shape`), and the read-only MCP tool
`registry.get_published_ontology_impact` (same default/optional kind) expose
this read-only surface.
The operator attention inbox evaluates every strict validation report linked
(`sg:validatedBy`) to a lifecycle-published skill/agent version against
verified operator-current ontology for each declared `skill_area` and/or
`registry_shape` current, within per-kind bounded scan budgets (at most 500
published versions scanned, 500 candidate report links, 100 distinct bound
ontology versions, 16 MiB total verification bytes, and 1 MiB deduplicated
drift-report bytes per declared kind) and emits `ontology_published_impact_*`
items without claiming any report is the newest; legacy/advisory/invalid
reports are skipped and, when both kinds are declared, legal evidence bound to
the other kind is never surfaced as a cross-kind mismatch (an unreadable
report is emitted once). The attention scan remains bounded to
lifecycle-published versions; selected lifecycle-deprecated versions are
available through the drill-down. Corpus-wide latest-report inference and
mutable report-pointer mutation remain deferred.

### Operator attention inbox
| Method | Path | Description |
|---|---|---|
| GET | `/v1/attention` | Read-only aggregate of attention surfaces (fail-soft per category) |

`GET /v1/attention` aggregates the registry's existing attention surfaces
into one deterministic, severity-ordered list: trust-root posture
(expiring/expired/revoked/superseded-without-successor keys), the
recertification queue (due/approaching), ontology governance, pending human
reviews, threat-intel advisories (report-mode advisories with live matches
are `action_required`; enforce-mode records are informational), and
transparency verification (non-verified logs and witness disagreements).
Query filters: `category` (`trust_roots` | `recertification` | `ontology` |
`reviews` | `advisories` | `transparency`), `severity` (`critical` |
`warning` | `info`), and `expiring_within_days` (forwarded to the trust-root
posture window).

The ontology category re-presents existing read-only evidence and writes
nothing:
- invalid operator-current declarations for either kind emit a `critical`
  `ontology_current_invalid` item (`href` `/v1/ontology-current`; the detail
  includes the fail-closed reason and notes that drift/impact reads fail
  closed until repaired);
- an undeclared or cleared `skill_area` current emits a `warning`
  `ontology_current_undeclared` / `ontology_current_cleared` item (no
  equivalent warning for `registry_shape`);
- for each declared `skill_area` and/or `registry_shape` current, that kind's
  certified impact queue is read (`lifecycle=certified`, `limit=200`) and each
  row emits `ontology_impact_<assessment>` (`evidence_mismatch` is `critical`;
  `drift_detected` and `ontology_unreadable` are `warning`; `href`
  `/v1/recertification/ontology-impact?ontology_kind=<kind>`; the detail
  carries lifecycle, bound/current ontology versions, and reasons); when both
  kinds are declared, a legal publication bound to the other kind is never
  surfaced as a cross-kind mismatch (even when it is aligned in its own kind
  and emits no row), and an identical `ontology_unreadable` row for one
  publication is emitted once across declared kinds; more effective rows than
  returned rows adds one kind-labeled `info` `ontology_impact_truncated:<kind>`
  item, and `evaluated: false` adds a kind-labeled `warning`
  `ontology_impact_not_evaluated:<kind>` item with the current posture reason.
  If one declared kind's impact read fails while the other succeeds, the
  category stays `ok` with the successful items plus a kind-labeled warning
  `ontology_impact_unavailable:<kind>`; if every declared-kind impact read
  fails, the category degrades to `unavailable` as before.
- for each declared `skill_area` and/or `registry_shape` current, strict
  `shacl-v1` validation reports linked (`sg:validatedBy`) to
  lifecycle-published skill/agent versions are evaluated against verified
  operator-current ontology of that kind in a bounded deterministic scan (each
  declared kind is scanned separately; all qualifying linked reports are
  evaluated exactly; no latest report is inferred from timestamps, link order,
  or pointers; legacy/advisory/invalid reports are skipped). When both kinds
  are declared, legal evidence bound to the other kind is hidden rather than
  surfaced as a cross-kind mismatch, and an unreadable report is emitted once
  across kinds. Each affected report emits
  `ontology_published_impact_<assessment>` (`evidence_mismatch` is `critical`;
  `drift_detected` and `ontology_unreadable` are `warning`; `href` is
  `/v1/recertification/published-ontology-impact?ontology_kind=<kind>&publication_urn=...&validation_report_artifact_urn=...`;
  the detail carries the report artifact URN, bound/current ontology versions,
  reasons, optional detail, and validation timestamp). More effective affected
  reports than returned rows adds one kind-labeled `info`
  `ontology_published_impact_truncated:<kind>` item; `evaluated: false` adds a
  kind-labeled `warning` `ontology_published_impact_not_evaluated:<kind>` item
  (`href` `/v1/ontology-current`); a scan failure adds a kind-labeled `warning`
  `ontology_published_impact_unavailable:<kind>` item while retaining other
  ontology items. Scan budgets are per declared kind: 500 published versions
  scanned, 500 candidate report links, 100 distinct bound ontology versions,
  16 MiB total verification bytes, and 1 MiB deduplicated drift-report bytes.

Each item carries a deterministic `item_id`, severity, reason, subject, and
an `href` to the canonical API surface that produced it. The response
includes per-category summaries and totals. **Fail-soft**: a failing source
degrades that category to `status: "unavailable"` (with the error message)
instead of failing the request, including ontology current/impact read
failures. Nothing is written and no new trust machinery exists here — the
inbox only re-presents existing evidence. The webapp surfaces it as an
Attention dashboard tile and `/attention` page, and maps ontology items to
its `/ontology-governance` page. The webapp `/attention` page also accepts the
same GET query filters as the API — `category`, `severity`, and
`expiring_within_days` — through a GET-only form; it validates them locally
(invalid input renders a 400 error page without calling the API) and forwards
valid values to `GET /v1/attention`. The operator CLI exposes the same
read-only inbox as `registry-operator attention [--category ...]
[--severity ...] [--expiring-within-days 1..365]` (anonymous, Cloudflare
Access service-token headers when configured, pretty JSON, no write calls).
The authenticated MCP gateway exposes the same read-only inbox as
`registry.get_attention` (same optional `category`/`severity`/
`expiring_within_days` filters, same fail-soft categories including ontology
governance, sharing the registry-core aggregation; no writes, gates, or
automatic recertification/certification/validation). API, CLI, and webapp GET
reads remain anonymous; the MCP tool is authenticated.

### Discovery
| Method | Path | Description |
|---|---|---|
| GET | `/v1/search` | Search skills/agents (keyword or semantic; trust-ranked) |

`GET /v1/search` accepts `query`, `type` (`skill` | `agent` | `all`), `mode`
(`keyword` | `semantic`), `sort`, `limit`, and — skills only — a `connector`
filter: a bare `<source>` matches any declared connector requirement on the
skill's **active version**, and `<source>:<glob>` matches the full
requirement text (e.g. `kafka` or `kafka:orders-*`). Matched skills surface
their `connector_requirements` in the result. Declarations flow in through
the compile path (`connectors` frontmatter/manifest key) and the
`connector_requirements` field on `POST /v1/skills/{skillKey}/drafts`, where
malformed entries are refused with `CONNECTOR_REQUIREMENT_INVALID` → HTTP
400.

**Semantic ontology expansion** applies to skills whose active version binds
`governance.ontology_version`. The registry resolves that exact skill-area
ontology (legacy JSON or authored OWL Turtle), matches the query against
concept IDs and labels, and traverses subclass/superclass relations with
bounded depth/visited sets. `matched_claims` keeps its original meaning —
directly covered stored claims. Expansion is reported separately:

- `base_score` — exact legacy score;
- `expansion_score` — additive, capped at +6;
- `expanded_claims` / `expanded_terms`;
- `ontology_expansion` — applied flag, version/package/canonical digests,
  per-claim relation (`equivalent`, `claim_is_subclass_of_query`,
  `claim_is_superclass_of_query`), distance/path, matched surface
  (`concept_id` or `label`), and a truncation flag.

Keyword mode is unchanged; unresolved/wrong-kind/missing ontologies fail soft
to the legacy score and report `applied: false`. Labels are supported;
synonyms are not an ontology feature. Expansion is request-local/read-only:
it never changes claim metadata, trust, certification, or read gates.

### Time-aware / graph
| Method | Path | Description |
|---|---|---|
| GET | `/v1/time-aware/commits` | List commits |
| GET | `/v1/time-aware/commits/{commitId}` | Get commit |
| GET | `/v1/time-aware/refs` | List refs |
| GET | `/v1/time-aware/refs/{refName}` | Get ref |
| GET | `/v1/time-aware/tags` | List tags |
| GET | `/v1/time-aware/tags/{tagName}` | Get tag |
| GET | `/v1/time-aware/workspaces` | List workspaces |
| GET | `/v1/time-aware/workspaces/{workspaceId}` | Get workspace |
| GET | `/v1/time-aware/manifests` | List artifact manifests |
| GET | `/v1/time-aware/retention-roots` | List retention roots |
| GET | `/v1/time-aware/retention-roots/{rootId}/analysis` | Retention analysis |
| GET | `/v1/time-aware/retention-roots/{rootId}/gc-plan` | GC plan preview |
| GET | `/v1/time-aware/gc-jobs` | List GC jobs |
| POST | `/v1/time-aware/gc-jobs` | Create GC job |
| POST | `/v1/time-aware/gc-jobs/{jobId}/execute` | Execute GC job |
| POST | `/v1/time-aware/refs/{refName}/workspaces/{workspaceId}/draft` | Create draft workspace |
| GET | `/v1/graph/subgraph` | Read graph subgraph |

The time-aware read GETs listed above (`/commits`, `/refs`, `/tags`,
`/workspaces`, `/manifests`, `/retention-roots`, `/retention-roots/{rootId}/analysis`,
`/retention-roots/{rootId}/gc-plan`, and `/gc-jobs`) are exposed read-only
through MCP `registry.list_commits`, `registry.get_commit`, `registry.list_refs`,
`registry.get_ref`, `registry.list_tags`, `registry.get_tag`,
`registry.list_workspaces`, `registry.get_workspace`,
`registry.list_artifact_manifests`, `registry.list_retention_roots`,
`registry.analyze_retention_root`, `registry.preview_gc_plan`, and
`registry.list_gc_jobs` (list, commit-detail, analysis, and GC-plan preview
reads accept optional `valid_at`/`transaction_as_of` ISO-like temporal filters;
missing entities return `COMMIT_NOT_FOUND`, `REF_NOT_FOUND`, `TAG_NOT_FOUND`,
`WORKSPACE_NOT_FOUND`, or `RETENTION_ROOT_NOT_FOUND`; MCP mirrors the API
`TIME_AWARE_*` graph/CAS configuration and exposes no writes, job execution,
or draft creation), TS/Python SDK time-aware read methods, anonymous CLI
`registry-operator time-aware ...` subcommands, and the anonymous read-only
webapp page `/time-aware` (GET-only commits/refs/tags/workspaces lists and
exact detail records; local validation for `valid_at`/`transaction_as_of`
ISO-like ≤100 and `commit_urn`/`base_commit_urn`/`commit_id`/`ref_name`/
`tag_name`/`workspace_id` ≤500 with 400 and no API call on invalid input;
fail-soft sections; no create, execute, or draft controls), and the
anonymous read-only webapp page `/retention` (GET-only manifests, retention
roots, root reachability analysis/GC plan preview, and GC jobs; optional
`valid_at`/`transaction_as_of` ISO-like ≤100 and `root_id` ≤500 validated
locally with 400 and no API call on invalid input; fail-soft sections; no
create, execute, delete, or draft controls). Creation and execution routes
(`POST /v1/time-aware/*`) remain API-only.

The anonymous read-only graph subgraph endpoint is
`GET /v1/graph/subgraph?root_urn=<urn>&depth=<1..5>` (default depth 3):
deterministic sorted nodes (`id`, `urn`, `entity_type`, `label`,
`properties`) and outbound edges (`id`, `from_urn`, `to_urn`, `predicate`,
`label`) rooted at `root_urn`. Operator-only webhook configuration/delivery
and usage-feedback entities (and their relation edges) are excluded from the
public projection. Missing or operator-only roots return 404
`GRAPH_ROOT_NOT_FOUND`. The same read-only projection is exposed through MCP
`registry.get_graph_subgraph`, TS/Python SDK
`getGraphSubgraph`/`get_graph_subgraph`, and anonymous CLI
`registry-operator graph subgraph --root-urn <urn> [--depth 1..5]`; none of
these read surfaces modifies graph state.

## Error model

Errors use a stable machine-readable shape:

```json
{
  "error": {
    "code": "SKILL_NOT_FOUND",
    "message": "Skill not found."
  }
}
```

Common codes:
- `VALIDATION_ERROR` — request failed schema validation (400)
- `AUTH_UNAUTHENTICATED` — missing/invalid bearer token (401)
- `AUTH_FORBIDDEN` — authenticated but not allowed (403)
- `*_NOT_FOUND` — entity not found (404)
- `*_CONFLICT` — conflicting state (409)
- `ONTOLOGY_RECERTIFICATION_IMPACT_TOO_LARGE` — certified impact evaluation budget exceeded (413; narrow scope)
- `PUBLISHED_VALIDATION_EVIDENCE_NOT_FOUND` — publication or report artifact not found (404)
- `PUBLISHED_VALIDATION_EVIDENCE_INVALID` — selected report is not exact normative published evidence (422)
- `PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE` — single-report verification/output budget exceeded (413)
- `INTERNAL_ERROR` — unexpected failure (500)

## API-key management (self-serve)

Admin-only and Okta-authenticated — API keys cannot manage API keys.

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/v1/api-keys` | Mint a key (secret returned once) |
| `GET` | `/v1/api-keys` | List key metadata (never the secret) |
| `POST` | `/v1/api-keys/{keyId}/rotate` | Issue a new secret for an existing key |
| `DELETE` | `/v1/api-keys/{keyId}` | Revoke a key |

Create body: `{ owner_label, scopes?: ["read"|"write"|"lifecycle"|<area>:write], ttl_days? }`.
Default scope is `read`; default TTL is `API_KEY_DEFAULT_TTL_DAYS`. Secrets are
stored only as `scrypt` hashes with a random per-key salt and the
`API_KEY_PEPPER` mixed into the salt material (the pepper is required in
production); legacy pepper-salted hashes are verified and upgraded in place on
their first successful use. The plaintext token (`agk_<key_id>_<secret>`) is
returned once.

**Write scopes** are fine-grained per area: `skills:write`, `agents:write`,
`advisories:write`, `attestations:write`, `public-keys:write`,
`transparency-logs:write`, `time-aware:write`, `ontologies:write`,
`policies:write`, `webhooks:write`, `usage-feedback:write`. A write requires the scope for
its area; the legacy coarse scopes `write`/`lifecycle` (and keys stored
without any scopes) grant full write access. Reads are not scope-gated by
default; **webhook subscription and delivery reads are the exception** and
require an authenticated principal because endpoint configuration and
delivery diagnostics are operator-sensitive.

Enforcement is controlled by `SCOPE_ENFORCEMENT`: `enforce` (default) rejects
writes from keys missing the required scope with `403 INSUFFICIENT_SCOPE`;
`warn` records a `scope_warning` auth event and allows the request (compat
mode for migration windows).

## Lifecycle states

Versions move through: `draft → validated → published → certified`, with
`rejected`, `deprecated`, `revoked`, and `archived` as terminal/alternate
states. Certification is bound to concrete policy and ontology versions.

Certify/recertify accept optional scope/environment metadata under
`governance`: `certification_scope` (what the certification covers),
`certification_environment` (environment verified), `certification_trust_tier`
(operator-declared tier label, distinct from the computed lifecycle
`tier_weight`), and `certification_systems` (supported connectors/systems;
normalized — trimmed, case-insensitively deduped, sorted). Declarations are
recorded on the certification-evidence artifact and as `certification_*`
version properties (visible on every read surface); they are descriptive
evidence, never read by trust ranking or gates. Recertification carries an
unchanged declaration forward; supplied fields replace, and an explicit
empty `certification_systems` list clears the systems declaration.

## Related

- `service/api/README.md` — operator guide and local setup
- `client/registry-sdk/README.md` — typed SDK usage
- `docs/governance-model.md` — governance and trust model
