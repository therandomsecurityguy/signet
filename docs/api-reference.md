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
repository filenames (including hash-prefixed target basenames in canonical
parent directories), canonical multi-segment target paths (`tuf-path-v2`:
1–16 safe relative segments, total ≤512 ASCII characters), bounded delegated
targets roles with segment-aware `*`/`?`/`**` path globs, out-of-band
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
mirrors authorization may be declared in `signet.mirrors_role` inside the signed
root (the standard-client-safe encoding, keeping `roles` to the four standard
TUF roles) or the legacy top-level `roles.mirrors` (exactly one; both together
fail closed with `TUF_ROLE_DEFINITION_INVALID`); mirrors writes reject with
`TUF_MIRRORS_ROLE_NOT_CONFIGURED`,
`TUF_MIRRORS_ROOT_MISMATCH`, `TUF_MIRRORS_EXPIRY_INVALID`,
`TUF_MIRRORS_METADATA_INVALID`, `TUF_MIRRORS_COUNT_EXCEEDED`, or
`TUF_MIRROR_INVALID`). Dual-threshold
root rotation can add or remove the optional roles (removal returns to legacy
root/targets enforcement and leaves historical claims readable but invalid);
once enabled, `consistent_snapshot` cannot be disabled by a later root
rotation. Delegated targets require paired snapshot/timestamp roles and are
resolved in TUF pre-order with bounded path scopes and terminating semantics.
It is a bounded TUF-style subset, not a full TUF repository or automatic
replacement for `PUBLIC_KEY`. Local clients can use the bounded operator CLI
staged updater (`registry-operator tuf staged check|stage|apply|status|discard|prune`)
with immutable `.tuf-generations/<generation_id>/` generations, lock/journal
recovery, high-water checks, explicit bounded old-generation pruning
(`--keep <n> [--dry-run]`), and non-atomic remote client-state custody
publication (`docs/tuf-staged-updater-design.md`); the checked-in
`python-tuf` interoperability fixture corpus lives under
`security/tuf-interop-vectors/`. Standard external-updater compatibility is
implemented with a standalone Ed25519-profile fixture exercised by the real
`python-tuf 7.0.1` and `go-tuf/v2 v2.6.0` updaters, a P-384/RSA-PSS
standard-canonical PEM-key fixture, and a TAP21 ML-DSA fixture exercised by
`python-tuf 7.0.1`, literal multi-segment repository layout target URLs, and
read-only `status.external_updater` compatibility posture
(`compatible`, `blockers`, metadata/target base paths, target filename style;
blockers cover invalid posture, missing snapshot/timestamp roles, a legacy
top-level `roles.mirrors`, key algorithms unsupported by standard external
clients—`ed25519/ed25519`, `ecdsa/ecdsa-sha2-nistp384`,
`rsa/rsassa-pss-sha256`, and TAP21 `ml-dsa/ml-dsa-{44,65,87}/1` are supported,
with ECDSA P-256 intentionally excluded as legacy Signet-profile only and
Ed448/Signet-native ML-DSA reported as `unsupported_key_algorithm`—and
`canonicalization_incompatible` when supported PEM-key metadata verifies only
under Signet's JCS signed bytes rather than securesystemslib canonical JSON;
repositories using classical metadata require `TUF_REQUIRE_PQC=false` and may
use signed `signet.mirrors_role` to retain mirrors authorization with the
standard four-role root shape). Opt-in online timestamp renewal through an
external `signet-tuf-signer-v1` signer seam, bounded Helm/Cloudflare
schedulers, and read-only timestamp/snapshot `expiry_posture` warnings in
status are documented in `docs/tuf-signer-custody.md`; private key custody
remains external and signer output is untrusted input verified against trusted
root role keys/threshold/PQC before acceptance.

| Method | Path | Description |
|---|---|---|
| POST | `/v1/tuf/repositories/{repositoryId}/bootstrap` | Install the configured digest-pinned root |
| POST | `/v1/tuf/repositories/{repositoryId}/root` | Rotate root by exactly one version |
| POST | `/v1/tuf/repositories/{repositoryId}/targets` | Publish the next signed target set (may declare bounded delegations; auto-revokes removed target publications) |
| POST | `/v1/tuf/repositories/{repositoryId}/delegated/{roleName}` | Publish the next signed delegated targets set (auto-revokes removed target publications) |
| POST | `/v1/tuf/repositories/{repositoryId}/snapshot` | Publish the next signed snapshot set |
| POST | `/v1/tuf/repositories/{repositoryId}/timestamp` | Publish the next signed timestamp |
| POST | `/v1/tuf/repositories/{repositoryId}/timestamp/renew` | Online timestamp renewal through the configured external signer (`tuf:write`, audited; body optional `{min_remaining_seconds?, lifetime_seconds?}`; fresh-skip `200`, created `201`, deterministic identical replay `200`; explicit `TUF_SIGNER_*`/threshold/PQC/expiry/version errors) |
| POST | `/v1/tuf/repositories/{repositoryId}/mirrors` | Publish the next signed mirrors document (requires root mirrors authorization in `signet.mirrors_role` or legacy `roles.mirrors`) |
| GET | `/v1/tuf/repositories/{repositoryId}/status` | Root/targets/snapshot/timestamp/mirrors validity posture plus read-only `expiry_posture` timestamp/snapshot warnings (`ok`/`expiring`/`expired`, `remaining_seconds`) and `external_updater` standard-updater compatibility posture (`compatible`, `blockers`, metadata/target base paths, target filename style) |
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
| GET | `/v1/tuf/repositories/{repositoryId}/target-content/{targetPath}` | Current signed target bytes (resolves delegated roles); encode a nested canonical target path as one URL path segment (slashes as `%2F`) |
| GET | `/v1/tuf/repositories/{repositoryId}/verify/{targetPath}` | Opt-in target verification verdict (resolves delegated roles); encode a nested canonical target path as one URL path segment |
| GET | `/v1/tuf/repositories/{repositoryId}/repository/metadata/{filename}` | TUF layout metadata read (`root`/`targets`/`snapshot`/`timestamp`/`mirrors` plus delegated metadata; version-prefixed when `consistent_snapshot` is true, including `<version>.timestamp.json` latest and historical copies; `timestamp.json` serves the latest timestamp) |
| GET | `/v1/tuf/repositories/{repositoryId}/repository/targets/{filename}` | TUF layout target read (`<parent-dirs>/<sha256>.<basename>` when `consistent_snapshot` is true, otherwise the logical target path). Nested paths may be sent as literal slash-separated URL segments (standard external TUF updater requests) or as one percent-encoded segment; either form is decoded once and validated against the canonical layout |
| GET | `/v1/tuf-client-state/{repositoryId}` | Authenticated owner-scoped current TUF client-state custody record |
| PUT | `/v1/tuf-client-state/{repositoryId}` | Create/replace caller TUF client state (`expected_revision` for live state; optional when recreating after clear; `tuf:write`) |
| DELETE | `/v1/tuf-client-state/{repositoryId}?expected_revision={n}` | Clear caller TUF client-state pointer at the expected revision (`tuf:write`; CAS snapshots remain) |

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
canonical target-path validation with 400 and no API call on invalid input; local
fail-closed `Content-Digest` + JSON validation for raw reads). TUF repository
metadata writes stay API-only and are never exposed through MCP, SDK, CLI, or
the webapp. Online timestamp renewal is the sole online signing operation:
`POST .../timestamp/renew` requires an external signer configured via
`TUF_SIGNER_URL` (HTTPS; optional exact-origin allowlist and bearer secret),
bounded lifetime (`TUF_TIMESTAMP_DEFAULT_LIFETIME_SECONDS`/
`TUF_TIMESTAMP_MAX_LIFETIME_SECONDS`) and timeout/retry bounds. SDK
(`renewTufTimestamp`/`renew_tuf_timestamp`) and CLI
(`tuf timestamp renew`) wrap it; MCP/webapp expose no renewal writes and the
webapp renders only status `expiry_posture`. See `docs/tuf-signer-custody.md`.

Authenticated TUF client-state custody (`GET | PUT | DELETE
/v1/tuf-client-state/{repositoryId}`; SDK `getTufClientState`/
`putTufClientState`/`deleteTufClientState` and Python
`get_tuf_client_state`/`put_tuf_client_state`/`delete_tuf_client_state`) is
owner-scoped to the authenticated principal (SHA-256 reference of
`principal.type:principal.id`) and repository ID. Unlike anonymous TUF metadata
reads, custody reads require authentication; PUT/DELETE require `tuf:write` and
are audited. PUT accepts `{ state, expected_revision? }` (body revision must be
a JSON integer, not a coerced string/boolean), validates the minimal v1 state
envelope, canonicalizes the state as JCS JSON under a 1 MiB cap, stores it as
an immutable CAS snapshot, and advances a revisioned `TUF_CLIENT_STATE` pointer.
The raw PUT request body is bounded at 2 MiB before JSON parsing (audited 413).
Creation starts at revision 1 (a PUT carrying `expected_revision` when no
record exists returns 404 `TUF_CLIENT_STATE_NOT_FOUND`); replacing live state requires
`expected_revision`, with `409 TUF_CLIENT_STATE_CONFLICT` on revision mismatch
or concurrent writers. DELETE requires `expected_revision` and writes a cleared
tombstone revision (GET then returns 404 `TUF_CLIENT_STATE_NOT_FOUND`); a later
PUT recreates at the next revision, either without `expected_revision` or with
the tombstone revision, while concurrent recreate writers still serialize
through the same revision CAS. CAS snapshots remain immutable. Custody
responses carry `Cache-Control: no-store`. Explicit errors:
`TUF_CLIENT_STATE_INVALID` (400), `TUF_CLIENT_STATE_TOO_LARGE` (413),
`TUF_CLIENT_STATE_CONFLICT` (409), `TUF_CLIENT_STATE_NOT_FOUND` (404),
`TUF_CLIENT_STATE_CORRUPT` (500), `TUF_DISABLED`/
`TUF_REPOSITORY_NOT_BOOTSTRAPPED` (503). Custody validates only the minimal v1
envelope (unknown fields are preserved) and is durable access-controlled
storage plus optimistic concurrency, not full schema validation or
cryptographic authentication: clients re-authenticate the state offline with
`verifyTufClientState`/`verify_tuf_client_state` against a pinned root.
Snapshots use the shared content-addressed artifact store (immutable and
retrievable by digest through the artifact API), so custody is not a secret
store. The custody endpoints are not exposed through MCP or the webapp; the
operator CLI exposes `tuf client-state get|put|clear` (authenticated
`--api-token`) and `--remote-state` on `tuf sync-metadata`/`fetch-target`/
`fetch-targets`/`refresh`/`update` (read previous state before mirror network, validate
record digest/length + strict state schema + repository/root context, then PUT
new state with the prior record's `expected_revision` after local outputs
commit; remote write failures exit non-zero after local outputs remain
committed). The TS/Python SDKs expose custody methods as well.

TUF metadata writes require `tuf:write`, are audited, and derive the actor from the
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
layout and delegated-target rules, and explicit limitations (a complete
install/update protocol beyond bounded refresh + target-batch update
orchestration, online signing of roles beyond timestamp, built-in production
key custody/automatic rotation, and full updater compatibility remain
follow-up; opt-in online timestamp renewal through an external
`signet-tuf-signer-v1` signer seam, bounded Helm/Cloudflare schedulers, and
read-only status `expiry_posture` warnings are available; authenticated
owner-scoped API/SDK/CLI
client-state custody is available;
bounded multi-target verified fetch and atomic directory installation, bounded
target install inventory with read-only installed-target verification and
bounded explicit-target pruning, bounded client refresh across root rotation,
bounded client update orchestration (refresh + verified target batch +
install-state merge), and offline re-authentication of persisted local client
state against a pinned root via `verifyTufClientState`/`verify_tuf_client_state`
and CLI `verify tuf-client-state` are available). Offline CLI/SDK verification covers root, snapshot, timestamp, targets,
mirrors, and persisted client-state metadata, including standalone snapshot/timestamp verification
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
writes, bounded client update orchestration
(`updateTufClient`/`update_tuf_client`, `registry-operator tuf update`)
composes refresh with verified target-batch fetch reusing refreshed metadata
plus optional install-state creation/merge under one shared timeout with
atomic CLI root/mirrors/metadata/target/state/install-state writes, verified metadata bundle sync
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
`--state <file>` on `tuf sync-metadata`/`tuf fetch-target`/`tuf fetch-targets`/`tuf refresh`/`tuf update`
(caller-managed local cache, structural validation only, atomic write only on
success); bounded target install inventory is available through SDK
`createTufInstallState`/`parseTufInstallState`/`serializeTufInstallState` and
Python `create_tuf_install_state`/`parse_tuf_install_state`/
`serialize_tuf_install_state` plus CLI `--install-state <file>` on
`tuf fetch-targets`/`tuf update` (deterministic bounded target map with per-entry verification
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
state + existing output-dir, bounded recursive walk into recorded/container
directories with depth limit 16 and `--max-entries` 1..4096 default 1024,
recorded targets verified with the same bounded contained-path inspection,
sorted unrecorded relative `file`/`directory`/`symlink`/`other` entries
reported without reading content and unrecorded directories never descended;
exits non-zero on drift or unrecorded entries; no writes/deletions/network or
metadata re-auth).
Explicit unrecorded regular-file pruning is available via CLI
`tuf prune-unrecorded-targets [--dry-run]` (validates exact canonical target
paths matching bounded-recursive-scan-classified unrecorded regular files
including nested targets with real-directory parent revalidation and deletes
only those files, leaving install state and recorded/directory/symlink entries
untouched; backup identity verification with best-effort rollback; no
automatic/wildcard/recursive/symlink deletion, content reads, network, metadata
re-auth, or crash-atomic transaction). Explicit unrecorded entry pruning is available via CLI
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
| GET | `/v1/transparency-logs/{logId}/witness-policy` | Current and historical witness policy |
| POST | `/v1/transparency-logs/{logId}/witness-policy` | Create a new witness policy version (API-only write) |
| GET | `/v1/transparency-logs/gossip-peer-announcements` | List signed gossip peer announcements (optional `log_id`, `active_only`) |
| GET | `/v1/transparency-logs/{logId}/gossip-peer-announcements` | List one log's signed gossip peer announcements |
| POST | `/v1/transparency-logs/{logId}/gossip-peer-announcements` | Record a signed gossip peer announcement (API-only write) |
| POST | `/v1/transparency-logs` | Create transparency log |
| POST | `/v1/transparency-logs/{logId}/revoke` | Revoke a transparency log (API-only write) |
| POST | `/v1/transparency-logs/{logId}/witnesses` | Add witness |
| POST | `/v1/transparency-logs/{logId}/witnesses/{witnessId}/revoke` | Revoke a transparency witness (API-only write) |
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
call on invalid input; also renders observation provenance, split-view
forensics, witness coverage, and governance-log comparison from their
read-only GETs). Missing logs fail explicitly
(`TRANSPARENCY_LOG_NOT_FOUND`); none of these surfaces writes transparency
state.

`GET /v1/transparency-logs/{logId}/verification` fails closed on the log's own
trust posture (`log_revoked` / `log_untrusted` take precedence over the
checkpoint, chain, witness, and disagreement verdicts), reports deterministic
read-time observation provenance and split-view forensics (`observation_provenance`
and `split_view`), and also performs a read-time historical checkpoint-chain
analysis (`checkpoint_chain`), independent of the stored
registration-time `append_only_verified` flags. `observation_provenance`
summarizes each observation source (`source_key` as `<type>:<id>`, observation
count, distinct roots, tree sizes, latest tree size/root/timestamp/artifact,
source channels, observer IDs/types, optional max relay hop count, conflicting
tree sizes, and equivocation/regression flags). `split_view` summarizes all
registered checkpoint and observation evidence (`status`:
`no_evidence`/`consistent`/`conflicting_roots`/`source_regression`/
`disagreement_detected`, checkpoints, observations, evidence/observation
source counts, distinct roots, conflicting tree sizes/sources, equivocating
sources, regressing sources, witness equivocation IDs, and disagreement
kinds). Both are derived on read from existing evidence and write nothing. It
re-parses every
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
attached to the log and currently trusted (identity `trusted`, in-window, and
bound to a currently-trusted key; `TRANSPARENCY_GOSSIP_UNTRUSTED_WITNESS`), the
source witness to hold cryptographic evidence for the checkpoint — a valid
attestation or verified note cosignature (`TRANSPARENCY_GOSSIP_UNVERIFIED_SOURCE`)
— and relay claims to be verifiable: `relayed_by_id` must resolve to a
currently-trusted witness with a prior gossip event delivering the same
checkpoint to the source witness (`TRANSPARENCY_GOSSIP_RELAY_UNVERIFIED`) and
`relay_hop_count`, when
provided, must equal the verified chain depth (`TRANSPARENCY_GOSSIP_RELAY_HOP_INVALID`;
direct gossip is depth 1). Verified chains are recorded as
`relayed_from_event_urn` and surfaced on the log timeline. Direct and relayed
gossip writes are idempotent per `(log, from, to, checkpoint_artifact_urn)` (and
relay source/event for relays), using a deterministic tuple-derived event id
plus atomic insert: repeated or concurrent identical writes return the existing
event rather than creating duplicates; a corrupt stored event identity conflict
fails closed with `TRANSPARENCY_GOSSIP_EVENT_CONFLICT`.

Checkpoint submissions accept either a `signed_note` (a transparency-dev
signed note — spec Ed25519 notes and the legacy SPKI-hint format are both
verified) or a detached `checkpoint_body` + `checkpoint_signature` pair.
The `current_checkpoint` on log details and verification reads exposes
optional `signed_note`, `signed_note_signer`, `signed_note_key_hint`,
`note_format`, and `signature_count` fields so witness agents can append valid
cosignature lines; per-checkpoint history arrays omit the raw `signed_note`
and per-signature arrays to bound response size. Same-body checkpoint
resubmissions preserve existing signed-note cosignature lines (raw note subsets
are merged with missing prior cosignature lines) and carry forward prior valid
detached witness attestations (reusing their immutable CAS artifacts);
identical same-body replays are idempotent and return the current checkpoint
(consistency proofs are validated on tree-size growth; equal-size replays do
not revalidate supplied proofs). Quorum-drift disagreements are evaluated only
across tree-size growth. For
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
cosignatures (`valid_witness_count`, and `witness_quorum_met` in the
verification read), so one witness can never satisfy a quorum alone. Only
attestations from witnesses attached to the log and currently trusted
(in-window, bound to a currently-trusted key) count. Witness independence is
enforced at attachment: a second witness id bound to the same key material
(same key reference or identical PEM) on one log is rejected with
`TRANSPARENCY_WITNESS_DUPLICATE_KEY`; the same key may witness different
logs.

Versioned witness policies (`POST /v1/transparency-logs/{logId}/witness-policy`,
`transparency-logs:write`, audited) require `expected_version` (0 for first
policy; optimistic concurrency, exact replay idempotent, stale/different 409
`TRANSPARENCY_WITNESS_POLICY_CONFLICT`) and a strict `policy` object: bounded
`required_quorum` 1..1000, optional `allowed_witness_ids` (≤200), optional
`allowed_witness_algorithms` (supported trusted-key algorithms), and optional
`max_checkpoint_age_seconds` 1..31536000. Invalid input returns 400
`TRANSPARENCY_WITNESS_POLICY_INVALID`. Policies are immutable CAS artifacts +
`TRANSPARENCY_WITNESS_POLICY` graph records with monotonic versions; built-in
witness checks are never relaxed. `GET /v1/transparency-logs/{logId}/witness-policy`
returns `current_policy` and immutable `history`; log details expose
`witness_policy`; `GET .../verification` adds `witness_policy`
(`satisfied`, `eligible_witness_ids`/count, `checkpoint_age_seconds`,
`violations`) and returns `verification_status: "witness_policy_unmet"` when
the policy is not satisfied (after built-in trust/quorum checks).

Signed gossip peer announcements (`POST /v1/transparency-logs/{logId}/gossip-peer-announcements`,
`transparency-logs:write`, audited) require an existing trusted log, the log's
currently-trusted checkpoint key as signer over the canonical
`signet.gossip-peer-announcement.v1` payload (`log_id`, normalized public HTTPS
`tiles_base_url`, sorted `witness_ids`, `valid_from`/`valid_until` ≤365 days,
positive monotonic `sequence`), and a detached signature. They are stored as
CAS artifacts + `GOSSIP_PEER_ANNOUNCEMENT` records; exact replay is idempotent
(200), conflicting content conflicts (409 `GOSSIP_PEER_ANNOUNCEMENT_CONFLICT`),
lower sequences conflict (409 `GOSSIP_PEER_ANNOUNCEMENT_SEQUENCE_CONFLICT`), and
untrusted keys/invalid signatures/windows/URLs return 400. Read-only listing
shows computed `active`/`pending`/`expired`/`superseded` status; announcements
are sidecar discovery hints only and never establish trust.

**Transparency-log and witness revocation** are API-only management writes
(`transparency-logs:write`). `POST /v1/transparency-logs/{logId}/revoke` with
`{ author, reason? }` marks the log `revoked` and records `revoked_at` /
`revoked_by` / optional `revoked_reason` (idempotent; missing logs return
`TRANSPARENCY_LOG_NOT_FOUND`). Revocation is fail-closed and immediate: log
verification reports `verification_status: "log_revoked"` in preference to
other statuses; re-creating the revoked log or attaching witnesses, checkpoints,
observations, or gossip events fails with `TRANSPARENCY_LOG_REVOKED`; and logs
outside their configured trust window/status report `log_untrusted` and refuse
trust-state writes with `TRANSPARENCY_LOG_UNTRUSTED`. Log list summaries expose
optional `revoked_at` / `revoked_by` / `revoked_reason` revocation metadata.
Log and witness creation validate optional `valid_from` / `valid_to` windows
(parseable ISO-8601 timestamps, with `valid_from` before `valid_to` when both
are supplied); malformed or inverted windows fail with `TRANSPARENCY_WINDOW_INVALID`
(400).

`POST /v1/transparency-logs/{logId}/witnesses/{witnessId}/revoke` with
`{ author, reason? }` marks the attached witness identity `revoked` and records
`revoked_at` / `revoked_by` / optional `revoked_reason` (idempotent; missing
logs return `TRANSPARENCY_LOG_NOT_FOUND`, missing or unattached witnesses
return `TRANSPARENCY_WITNESS_NOT_FOUND`, and re-attaching a revoked witness
identity fails with `TRANSPARENCY_WITNESS_REVOKED`). Witness identities are
global across logs: revocation takes effect immediately on every log for
current checkpoint witness counts/quorum, verification `witness_checks` and
`witness_quorum_met`, note-cosignature matching, and gossip source/target/relay
trust checks. Log detail witnesses expose the revocation metadata; these
reads remain read-only and no MCP/SDK/CLI write controls are added.

**Cross-log witness coverage** is read-only observability:
`GET /v1/transparency-logs/witness/coverage` lists every witness attached
to any log with per-log and total counts of checkpoints it holds
currently-trusted cryptographic evidence for (valid attestation or verified
cosignature), last-witnessed recency, and cross-log witness totals. Coverage
is trust-aware: revoked or out-of-window witnesses and untrusted/revoked or
out-of-window logs remain listed with `trust_status` / revocation metadata
and per-log `log_trust_status`, but contribute zero counts. It performs no
scoring by default and writes nothing. Passing `?include_scoring=true` adds
per-witness advisory trust scoring from the trusted evidence only:
deterministic components (breadth = logs witnessed / logs; participation =
checkpoints witnessed / checkpoints available across attached currently-trusted
logs; recency = 1 - age/30d against the newest checkpoint on a currently-trusted
log, never wall clock), documented weights (0.4/0.4/0.2), and the raw evidence
— nothing in validation, quorum, or gating reads it. The same read-only coverage is exposed through MCP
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
   The same keyless trust policy also verifies GC reclamation approval
   `signature: { keyless_bundle }` submissions (see the GC reclamation
   approval contract above; `registry-operator sign gc-approval-keyless` runs
   that CI flow).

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
  digest check, so unreadable policies never appear gate-free. Policy
  registration also accepts optional top-level `reclamation_approval` metadata
  for both formats (`{ quorum: 1..10, require_signed_approvals?,
  allowed_approver_key_refs? }`); `allowed_approver_key_refs` requires
  `require_signed_approvals: true`, contains 1..64 unique non-empty key refs,
  and is normalized sorted. Reads expose normalized `reclamation_approval`
  (`{ quorum, require_signed_approvals, allowed_approver_key_refs? }`) or
  `null` when absent/unreadable; unreadable policy rules fail closed for GC job
  binding. Policy registration also accepts optional top-level
  `recertification_renewal` metadata for both formats: `auto_renew` (boolean,
  default false), optional `max_certifications_per_run` (1..200), optional
  `minimum_days_since_certified` (0..3650, default 0), optional `require_review`
  (boolean, default false), optional `allowed_entities` (`["skill"|"agent"]`,
  1 or 2 unique entries, normalized sorted, default both), optional
  `expiry_window_days` (1..3650), and optional `allow_ontology_drift` (boolean,
  default false). Reads expose normalized `recertification_renewal` or `null`
  when absent/unreadable; unreadable/digest-unverified policy envelopes never
  contribute an automatic-renewal snapshot. This is declared policy
  configuration for audit/readiness only; it does not execute publication gates
  or replace per-version `gate-hints`.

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
  disjoint: [[a, b]] }` — the kind lives inside the document. Profiles
  v2–v12 legacy documents may set `reasoning_profile` with
  `equivalences: [{ class_id, expression }]` and
  `subclass_expressions: [{ class_id, expression }]`; v3+ add
  `imports: [{ ontology_version, sha256 }]`; v4+ add
  `properties: [{ id, kind?, label?, super_properties?, equivalent_properties?, inverse_of?, characteristics?, disjoint_properties?, property_chains?, domain?, range? }]`
  and restriction expressions
  `{ type: "restriction", property, quantifier: "some" | "all", target }`;
  v5 adds concept `aliases: string[]`; v6 adds property
  `equivalent_properties: string[]`; v7 adds nested expression forms
  `{ type: "union" | "intersection", operands: expression[] }`,
  `{ type: "complement", operand: expression }`, and
  `{ type: "restriction", property, quantifier, operand: expression }`;
  v8 adds property `inverse_of: string` and `characteristics: string[]`
  (`functional`, `inverse_functional`, `transitive`, `symmetric`,
  `asymmetric`, `reflexive`, `irreflexive`); v9 adds property
  `disjoint_properties: string[]` and `property_chains: string[][]`; v10 adds
  expression forms `{ type: "hasSelf", property }` and
  `{ type: "cardinality", property, kind: "min" | "max" | "exact", value, target? }`;
  v11 adds `kind: "data"` datatype properties (`owl:DatatypeProperty`) with
  bounded XSD `string`/`boolean`/`integer`/`decimal` `range` datatypes and
  `FunctionalProperty`, plus expression forms
  `{ type: "dataRestriction", property, quantifier: "some" | "all", datatype }`,
  `{ type: "dataHasValue", property, value, datatype }`, and
  `{ type: "dataCardinality", property, kind: "min" | "max" | "exact", value, datatype? }`;
  v12 adds named individuals (`individuals: [{ id, types? }]`),
  `individual_same_as`/`individual_different_from` pairs,
  `object_property_assertions: [{ subject, property, object }]`,
  `data_property_assertions: [{ subject, property, value, datatype }]`,
  `class_keys: [{ class_id, properties }]`, `disjoint_unions: [{ class_id, members }]`,
  and expression forms `{ type: "objectHasValue", property, individual }` and
  `{ type: "oneOf", individuals }`. Individual/assertion/key fields are
  refused on pre-v12 profiles with stable codes; `disjoint_unions` is lowered
  during parsing to a union equivalence plus pairwise disjointness.
- **Authored OWL Turtle** (`ontology_format: "owl-turtle"`, `ontology` is
  a Turtle string, `ontology_kind` required, optional `reasoning_profile`):
  - `signet-owl-profile-v1` is the default and historical subset —
    `owl:Class` concepts, `rdfs:subClassOf` between declared classes,
    `owl:disjointWith` (symmetric, normalized), `rdfs:label`, an optional
    `urn:sg:property:concept-id` override, and an `owl:Ontology` header;
    historical rejections are unchanged.
  - `signet-owl-profile-v2` adds named-class `owl:equivalentClass`,
    `owl:AllDisjointClasses` (lowered to pairwise disjointness), and flat
    `owl:unionOf`/`owl:intersectionOf`/`owl:complementOf` class expressions
    over declared classes in the object position of `rdfs:subClassOf`/
    `owl:equivalentClass`.
  - `signet-owl-profile-v3` adds exact local immutable package imports
    (`owl:imports <urn:sg:ontology-import:<encoded-version>:sha256:<digest>>`
    on the `owl:Ontology` header; legacy JSON v3 carries
    `imports: [{ ontology_version, sha256 }]`): bounded direct/closure/depth
    limits, same-kind/exact-package-digest binding, cycle rejection, additive
    concept-axiom merge with label-conflict fail-closed, effective canonical
    digest (import refs + merged axioms), and `imports`/`normalized_axiom_counts`
    over the effective document.
  - `signet-owl-profile-v4` adds bounded named `owl:ObjectProperty`
    declarations (`rdfs:subPropertyOf`, `rdfs:domain`, `rdfs:range`,
    `rdfs:label`, optional `urn:sg:property:property-id`) and anonymous
    `owl:Restriction` blank nodes with exactly one `owl:onProperty` and one
    `owl:someValuesFrom`/`owl:allValuesFrom` declared class in
    `rdfs:subClassOf`/`owl:equivalentClass` object position. Normalized
    semantics add subproperty propagation, effective domain inference,
    inverse restriction-equivalence consequences, and fail-closed
    existential/range/universal unsatisfiability.
  - `signet-owl-profile-v5` adds bounded SKOS mapping: named `skos:Concept`
    declarations, one `skos:prefLabel` (or `rdfs:label`) mapped to the concept
    label, bounded `skos:altLabel` string aliases used by semantic search, and
    `skos:broader`/`skos:narrower` parent edges. Other SKOS terms
    (`related`, `definition`, `hiddenLabel`, `inScheme`/`topConceptOf`,
    `ConceptScheme`, `broaderTransitive`, mapping properties) are refused with
    `OWL_SKOS_UNSUPPORTED`; malformed/duplicate labels (involving
    `skos:prefLabel`), non-string aliases, and non-IRI broader/narrower targets
    fail with `OWL_SKOS_MAPPING_CONFLICT` (duplicate `rdfs:label` remains
    `OWL_AXIOM_UNSUPPORTED`).
  - `signet-owl-profile-v6` adds cross-package **imported IRI resolution**
    across the exact local immutable import closure (conflict-free IRI→id maps;
    imported class/property IRIs usable in axiom/restriction objects and as
    axiom subjects; unresolved external IRIs refused; conflicting IRI mappings
    fail `ONTOLOGY_IMPORT_IRI_CONFLICT`; imported-only subjects cannot be
    redeclared/labeled) and `owl:equivalentProperty` property equivalence
    groups (group cycles/self-equivalence fail `OWL_PROPERTY_CYCLE`).
  - `signet-owl-profile-v7` adds bounded recursive nested class expressions
    (depth 4, 4096 total nodes; blank-node cycles fail
    `OWL_EXPRESSION_CYCLE`), compiled to deterministic internal synthetic
    classes for bounded reasoning with public output filtered to declared
    concepts; v7 also performs union common-superclass inference and
    pairwise/joint claim-context compatibility checks.
  - `signet-owl-profile-v8` adds bounded object-property semantics:
    `owl:inverseOf` and the seven OWL 2 property characteristics
    (`owl:FunctionalProperty`, `owl:InverseFunctionalProperty`,
    `owl:TransitiveProperty`, `owl:SymmetricProperty`,
    `owl:AsymmetricProperty`, `owl:ReflexiveProperty`,
    `owl:IrreflexiveProperty`). Equivalence/inverse role groups propagate
    domains/ranges, characteristic inheritance (inverse swaps
    functional/inverse-functional, subproperties inherit
    functional/inverse-functional/asymmetric/irreflexive, superproperties
    inherit reflexive), functional witness sharing, transitive existential
    chains, inverse/symmetric universal propagation, reflexive universal and
    domain/range constraints, and empty/inconsistent role detection
    (`OWL_PROPERTY_INVERSE_CONFLICT` for conflicting inverses; bounded
    consequences are detailed in `docs/owl-profiles.md`).
  - `signet-owl-profile-v9` adds bounded property disjointness and chains:
    `owl:propertyDisjointWith` (symmetric/equivalence/inverse/asymmetric role
    disjointness with empty-role and subrole consequences) and
    `owl:propertyChainAxiom` RDF lists (length 1–8, max 256 chain axioms;
    length-1 subproperty edges, length 2–8 bounded existential chain
    propagation including inverse mirrors; caps of 4096 derived facts and
    50,000 disjoint pairs; `OWL_PROPERTY_CHAIN_INVALID` for malformed chains).
  - `signet-owl-profile-v10` adds bounded object cardinality restrictions
    (`owl:minCardinality`, `owl:maxCardinality`, `owl:cardinality`,
    `owl:minQualifiedCardinality`, `owl:maxQualifiedCardinality`,
    `owl:qualifiedCardinality` + named `owl:onClass`; values 0–100) and
    `owl:hasSelf true`; bounded open-world numeric/qualified/disjoint-witness
    conflict checks, `hasSelf` domain/range/universal/single-witness rules,
    recursive nested-expression support, canonical projection/writer/drift, and
    `OWL_RESTRICTION_INVALID`/`OWL_LIMIT_EXCEEDED`/`OWL_RESTRICTION_UNSUPPORTED`
    fail-closed boundaries.
  - `signet-owl-profile-v11` adds bounded `owl:DatatypeProperty` declarations
    (bounded XSD `string`/`boolean`/`integer`/`decimal` `rdfs:range`,
    `rdfs:subPropertyOf`/`rdfs:domain`/`rdfs:label`, optional property-id,
    `owl:FunctionalProperty`), data `owl:someValuesFrom`/`owl:allValuesFrom`
    datatype restrictions, typed `owl:hasValue`, and unqualified/qualified
    data cardinality with `owl:onDataRange` (values 0–100; canonicalized
    bounded literals with integer/decimal value-space membership); data
    subproperty/domain/range/functional propagation, distinct-value/qualified
    lower bounds, reverse data equivalence matching, canonical projection,
    writer round-trip, drift, and imports preserving property kinds;
    `OWL_DATA_RANGE_UNSUPPORTED`/`OWL_DATA_VALUE_INVALID`/
    `OWL_PROPERTY_KIND_MISMATCH` fail-closed boundaries.
  - `signet-owl-profile-v12` adds bounded named `owl:NamedIndividual` declarations
    (optional `urn:sg:property:individual-id` override), individual class types,
    object/data property assertions, `owl:sameAs`/`owl:differentFrom`, anonymous
    `owl:AllDifferent` (`owl:members`/`owl:distinctMembers`), object `owl:hasValue`
    restrictions with named individual targets, `owl:oneOf` expressions,
    `owl:hasKey` class keys (1–16 properties), and `owl:disjointUnionOf`
    (lowered to union equivalence + pairwise disjointness), plus imported
    individual IRI resolution. Bounded individual reasoning closes
    sameAs groups, assertions, property characteristics/chains, `objectHasValue`/
    `oneOf` consequences (including reverse `some`/data/`hasSelf`/minimum
    cardinality equivalences with forced-distinct counting for cardinality ≥2,
    `min 0` top-class semantics, sound exact/max reverse inference only with a
    known upper bound (including subproperty-propagated maxima and
    universal/effective-range-combined qualified maxima), and
    compatibility-aware no-unique-name
    `oneOf` satisfiability re-evaluated with final inferred types and final
    forced-merge groups/propagated `differentFrom`), domain/range/
    universals (including qualified `hasValue` maxima and full declared,
    domain/range, and individual-inferred target types at class level with
    post-reasoning fixpoint propagation to dependent classes and individuals),
    cross-subproperty data universal constraints, batched
    functional/cardinality/key merges, existential/data restrictions, and class
    keys, failing closed with `OWL_INDIVIDUAL_INCONSISTENT`; unpaired-surrogate
    ids, labels, aliases, authored IRIs, and literal values are rejected;
    control characters are rejected in concept/property/individual ids, and
    imported class/property/individual maps reject both IRI→id and id→IRI
    collisions.
    Individual limits are 512 individuals, 8,192 deduplicated
    assertions/edges/pairs, 256 deduplicated class keys, 16 key properties, and
    1,024 rounds. Canonical projection/writer/drift include individuals,
    assertions, pairs, class keys, and `objectHasValue`/`oneOf` expressions.
  All profiles refuse everything outside their subset (`docs/owl-profiles.md`
  refusal matrix); imports may only target packages whose profile rank is ≤
  the root (`ONTOLOGY_IMPORT_PROFILE_MISMATCH` otherwise). Registration fails
  closed with `ONTOLOGY_PACKAGE_INVALID` when any declared class is
  unsatisfiable under the bounded normalized closure (or merged imported
  semantics), and v12 individual reasoning contradictions fail closed with
  `OWL_INDIVIDUAL_INCONSISTENT`. Annotation properties, datatypes outside the
  bounded four-type data fragment, data-property object-only axioms,
  individual labels/annotations, unbounded SKOS terms outside the bounded
  mapping, nested expressions beyond v7 bounds, incomplete role/individual
  interactions outside the bounded v8/v9/v10/v11/v12 rules, and network
  imports remain refused with stable codes.
  `reasoning_profile` is rejected on legacy JSON registration
  (`VALIDATION_ERROR`, 400); use the document-level field there.
  Concept ids default to class-IRI local names; ambiguous ids are refused.

Details include `ontology_format`, `reasoning_profile`,
`normalized_axiom_counts` (`concepts`, `subclass_relationships`,
`disjoint_pairs`, `equivalences`, `subclass_expressions`, plus v4+
`properties`/`property_restrictions` counting object and data
properties/restrictions, and v12+ `individuals`/`individual_assertions`/
`class_keys`), `imports` (sorted local
`version@sha256:<hex>` refs for v3+; empty for v1/v2),
`canonical_rdf_sha256` (RDFC-1.0 digest over the format-independent semantic
projection — equivalent JSON and OWL documents and profiles for the same
semantics digest identically; v2–v12 expressions/lists use deterministic
`urn:sg:class-expression:`/`urn:sg:rdf-list:` skolem IRIs, v4+ properties
use `urn:sg:property-definition:` IRIs, v5 aliases project as `skos:altLabel`,
v6 equivalent properties as `owl:equivalentProperty`, v7 nested
expressions project recursively, v8 projects characteristic classes and
`owl:inverseOf` pairs, v9 projects `owl:propertyDisjointWith` pairs and
`owl:propertyChainAxiom` RDF lists, v10 projects `owl:hasSelf` and
cardinality/`owl:onClass` restrictions, v11 projects `owl:DatatypeProperty`
nodes/datatype ranges, typed `owl:hasValue` literals, and `owl:onDataRange`
cardinalities, and v12 projects `urn:sg:individual:` nodes/class types,
`owl:sameAs`/`owl:differentFrom`, assertion triples, and `owl:hasKey` RDF lists)
and `canonical_rdf_artifact_urn`
(fetch via `GET /v1/artifacts/{sha256}`). Profile v2–v12 validation-report
ontology layers add `ontology_reasoning_profile`,
`ontology_normalized_axiom_counts`, and `ontology_normalized_model_sha256`.
Profile v2–v12 drift comparisons add `reasoning_profile_changed`, optional
`added_equivalences`/`removed_equivalences`/
`added_subclass_expressions`/`removed_subclass_expressions`, v5+
`alias_changes`, v4+ `added_properties`/`removed_properties`/
`changed_properties` (including property `kind`, equivalent property lists,
and v8 `inverse_of`/`characteristics`/`disjoint_properties`/`property_chains`
fields) change categories/counts, v10 recursive expression changes include
`hasSelf`/`cardinality`, v11 adds data expressions/property kinds, and v12
adds individual/assertion/pair/class-key change categories and
`objectHasValue`/`oneOf` expression shapes; nested v7 expressions in drift
responses are recursive; legacy v1 drift responses keep their exact
historical shape. Full profile semantics, limits,
refusal codes, and writer/promotion behavior are documented in
`docs/owl-profiles.md`.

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
| GET | `/v1/de-facto-terms/analysis` | Read-only corpus analysis of claims and bounded runtime observations against resolved skill-area ontologies |
| POST | `/v1/de-facto-terms/observations` | Record a bounded, privacy-preserving runtime observation batch (`de-facto:write`) |
| POST | `/v1/de-facto-terms/{term}/review` | Review a de facto term |
| GET | `/v1/reviews/pending` | Pending human-review queue |

The read-only de facto vocabulary reads (`GET /v1/de-facto-terms` with optional
exact `status` filter, and `GET /v1/de-facto-terms/analysis` with optional
exact `ontology_version`, `origin` (`all`/`draft_validation`/
`runtime_observation`), `since`/`until` timestamps, and `window_days` 1..365
filters) return typed OpenAPI outputs: term URN/term/status, first/last-seen
timestamps, seen_count, example publication URNs, optional origin/
runtime_observation_count, and optional review/promotion metadata; or
corpus-mining totals, per-term occurrences with bound/unbound ontology versions
and example version URNs plus additive `origin`, `runtime_observations`,
`runtime_sources`, `runtime_first_observed_at`/`runtime_last_observed_at`, and
privacy-bucketed `runtime_distinct_principals`, per-ontology validation
statistics, and an additive `runtime_observations` window/source/first-last/
privacy-bucketed principal summary with per-ontology runtime stats plus
`filters`. Candidates are ordered by combined occurrences plus runtime
observations desc, then term asc. They are also exposed through MCP
`registry.list_de_facto_terms` and `registry.get_de_facto_terms_analysis`, the
TS/Python SDKs (`listDeFactoTerms`/`list_de_facto_terms`,
`getDeFactoTermsAnalysis`/`get_de_facto_terms_analysis`), anonymous CLI
`registry-operator de-facto-terms list [--status candidate|promoted|rejected]`
and `de-facto-terms analysis [--ontology-version <version>] [--origin ...]
[--since <iso>] [--until <iso>] [--window-days 1..365]`, and the anonymous
read-only webapp page `/de-facto-terms` (GET-only; local `status`/
`ontology_version`/`origin`/`since`/`until`/`window_days` validation with 400
and no API call on invalid input; fail-soft term/analysis sections). None of
these read surfaces records candidates, reviews or promotes terms, mutates
ontologies, or writes state.

`POST /v1/de-facto-terms/observations` is the API-only runtime vocabulary
demand feed (`de-facto:write`, authenticated, audited). It accepts a strict
JSON object with optional `request_id` (`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$`)
and `observations` (1..50 entries, body hard-capped at 128 KiB -> `413
DEFACTO_OBSERVATION_TOO_LARGE`); each entry allows only `term`, `source`
(`mcp_search`/`api_search`/`mcp_load`/`custom`), optional `ontology_version`,
optional `ontology_kind` (`skill_area`/`registry_shape`), and optional
`observed_at` — unknown fields, raw prompts/descriptions/bodies, actor fields,
tokens, and control characters are rejected with `400
DEFACTO_OBSERVATION_INVALID`/`VALIDATION_ERROR`. Terms are trimmed and
normalized to canonical concept-id style (`1..200` ASCII letters/digits/space/
underscore/hyphen). `observed_at` must parse and be no more than five minutes
in the future, and is clamped into the server-owned retention window so client
clocks cannot create future buckets or resurrect expired history. The server
derives a pseudonymous SHA-256 `actor_ref` from the authenticated principal and
never stores tokens, emails, display names, or raw input; audit events record
only counts/metadata. Identical replay of the same actor + `request_id` returns
`200` with `created: false`; changed content returns `409
DEFACTO_OBSERVATION_CONFLICT`.

Observations aggregate into bounded per-term daily buckets in operator-only
`DEFACTO_OBSERVATION_TERM` nodes plus one `DEFACTO_OBSERVATION_STATE` node
(bounded idempotency ledger of the 256 most recent request keys for 7 days and
per-day principal counters); both entity types are excluded from public graph
subgraphs. New observed terms create reviewable `DEFACTO_TERM` candidates with
`origin: runtime_observation` and are never added to an ontology automatically.
The feed enforces deployment limits from environment configuration:
`DE_FACTO_OBSERVATION_RETENTION_DAYS` (default 90, 1..365),
`DE_FACTO_OBSERVATION_MAX_TERMS` (default 2000, 1..10000),
`DE_FACTO_OBSERVATION_PRINCIPAL_DAILY_LIMIT` (default 1000, 1..100000), and a
dedicated per-credential request bucket `DE_FACTO_OBSERVATION_RATE_LIMIT_REQUESTS`
(default 60 per `RATE_LIMIT_WINDOW_MS`, separate from the general limiter).
Excess observations are explicitly reported in the receipt's `dropped` count
and `dropped_reasons` (`term_limit`/`principal_daily_limit`) rather than
silently growing state. Buckets keep bounded per-day source/ontology-version
counters and up to 11 pseudonymous principal references per day (overflow is
bucketed as `11+` on read; exact principal ids are never exposed). The receipt
is marked `advisory: true` and `affects_ontology: false`; observations never
change trust ranking, lifecycle, gates, verification, or promotion.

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

Every accepted `action: "declare"` declaration that is the current head also
creates (or confirms) a deterministic planned revalidation job for the same
`ontology_kind`:
`job_id = "ontology-impact-<ontology_kind>-<declaration_sha256>"` with
`scope: "ontology_impact"`, `entity_type: "all"`, `limit: 25`, `mode:
"revalidate"`, `author`/`created_by` set to the declaration's principal-derived
`declared_by`, `origin: "ontology_current_declaration"`,
`source_declaration_id`, `source_declaration_urn`,
`source_declaration_sha256`, and `source_ontology_version`. The create response
includes `auto_revalidation_job: { revalidation_job, created }` for declaration
responses, or `null` for clears and for replays of declarations that are no
longer the current head. Creation is idempotent across exact replays; if a
declaration was accepted but job creation failed, replaying that current
declaration repairs the missing deterministic job (with `created: true` for the
job) without duplicating it. Old declaration replays and clears never create a
job. The deterministic `ontology-impact-` job-id prefix is reserved for these
automatic jobs: manual `POST /v1/revalidation-jobs` requests using it fail with
`400 VALIDATION_ERROR` (direct core calls fail with
`REVALIDATION_JOB_ID_RESERVED`), and a pre-existing conflicting record at the
deterministic URN fails automatic creation explicitly with
`409 REVALIDATION_JOB_CREATE_CONFLICT` without being overwritten. The head is
rechecked immediately before creating the job; under concurrent declaration
advances automatic job creation is best-effort (a declaration superseded
before that recheck creates none), and execution always evaluates the
operator-current ontology at execution time and records that execution
snapshot separately from the declaration origin/source provenance. Job
creation itself is a planned, non-destructive `revalidate` write only:
execution happens through an explicit `POST /v1/revalidation-jobs/{jobId}/execute`
call or the opt-in bounded scheduled drain below under the normal
`revalidation:write`, namespace-authority, actor, and claim semantics (opt-in
`mode: "recertify"` remains an explicit job request), and no job executes
automatically from this trigger alone.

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
fall back to latest). Accepted current-head declarations now automatically
create a deterministic planned, non-destructive `ontology_impact` revalidation
job (see the current-declaration section above); execution is explicit or via
the opt-in bounded scheduled drain, and opt-in `mode: "recertify"` execution
remains explicit (scheduled recertification jobs are available separately).

Policy packages come in two authoring formats, selected with
`shapes_format`:

- **Legacy JSON shape documents** (omit `shapes_format`): the historical
  format. Lifecycle gates (`require_human_review`, `require_validation`,
  `require_signature`, `require_trusted_publisher`,
  `require_build_provenance`, `require_sbom`, `require_pqc_signature`,
  `required_ontology_version`) live inside the shapes document; optional
  `reclamation_approval` and `recertification_renewal` rule metadata are
  top-level envelope metadata for both formats. The gate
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
- **Node-expression constraints** (`sh:expression` and `sh:TripleRule`
  subject/predicate/object expressions): a bounded, fail-closed subset —
  `sh:this` or IRI/literal constants, `sh:path` **property-path expressions**
  (an `urn:sg:property:`/`urn:sg:predicate:` IRI, sequence RDF list of
  2–64 paths, or `sh:inversePath` / `sh:alternativePath` (2–64 paths) /
  `sh:zeroOrMorePath` / `sh:oneOrMorePath` / `sh:zeroOrOnePath`, nested up to
  depth 8), `sh:union` / `sh:intersection` RDF lists of supported
  expressions, `sh:filterShape` / `sh:nodes` filter-shape expressions, calls
  to `sh:SPARQLFunction`s declared in the same document (argument lists of
  supported expressions), and a bounded subset of SHACL 1.2 node-expression
  operators under the `shnex:` namespace
  (`http://www.w3.org/ns/shacl-node-expr#`): `shnex:exists`,
  `shnex:if` with optional `shnex:then`/`shnex:else` (lazy branch evaluation;
  only the sole literal `true` selects `shnex:then`), `shnex:distinct`,
  `shnex:remove` + `shnex:nodes`, `shnex:count`, `shnex:pathValues` with
  optional `shnex:focusNode` (reusing the bounded property-path grammar),
  `shnex:var` (`"focusNode"` only; other names yield empty), `shnex:arg`
  (parameter IRI or nonnegative safe `xsd:integer`: named-function arguments resolve to
  the passed node expression evaluated with empty scope; list-function
  integer indexes return the pre-evaluated node; unresolved/out-of-scope keys
  yield empty),
  `shnex:concat` (RDF list of 0–64 expressions, order preserved, 1024-node
  result cap), constant RDF list expressions (1–64 IRI/literal members),
  `shnex:filterShape` + `shnex:nodes` (same constraints as legacy filter
  shapes; preserves input order), `shnex:instancesOf` (class IRI expression;
  includes `rdfs:subClassOf` subclasses; 1024 class/result cap), and
  `shnex:min`/`shnex:max`/`shnex:sum` aggregates (1024-node input cap,
  SPARQL ordering/numeric promotion, empty sum `0` `xsd:integer`, errors
  fail closed), `shnex:EmptyExpression` (empty blank node -> empty output),
  `shnex:limit`/`shnex:offset` (nonnegative `xsd:integer` literals plus
  `shnex:nodes`), `shnex:orderBy` + `shnex:nodes` + optional `shnex:desc`
  (`xsd:boolean`; SPARQL term ordering, unbound keys smaller), and bounded
  sequence operations `shnex:flatMap` (1–1024 input nodes, optional
  `shnex:nodes` defaulting to focus node, expression re-evaluated per input
  node as focus node, duplicates preserved, 1024-node result cap),
  `shnex:findFirst`/`shnex:matchAll` (explicitly typed `sh:NodeShape` with
  the same filter-shape restrictions, optional `shnex:nodes`, 1024-node input
  cap; `matchAll` returns `(true)` for empty input), `shnex:nodesMatching`
  (explicitly typed `sh:NodeShape`; scans distinct graph
  subjects/predicates/objects with a 1024-node cap, charges each triple scan
  to the evaluation budget, and returns conforming nodes deterministically
  sorted), and `shnex:conformsToShape` (RDF list of two node-expression
  arguments evaluated before empty-argument handling, each producing at most
  one value; shape must resolve to a shape IRI with the same explicit
  `sh:NodeShape`/no-targets/rules/patterns/`sh:deactivated` restrictions;
  constant shape IRIs other than `sh:this` are validated at registration,
  empty arguments yield empty, otherwise `(true)`/`(false)`), and custom
  named/list parameter node-expression functions (`sh:NamedParameterExpressionFunction`
  / `sh:ListParameterExpressionFunction` with exactly one `sh:bodyExpression`;
  named functions use IRIs outside reserved SHACL/SHNEX/RDF/RDFS/SPARQL
  namespaces, declare 1–64 unique localname-derivable parameter paths
  containing `#` or `/` outside reserved namespaces, at least one key
  parameter, and globally disjoint key parameters; list functions accept
  0–64 list arguments (strict `rdf:first`/`rdf:rest` cells) or a
  single-expression shorthand and validate optional `shnex:argN` parameter
  docs; custom call cycles and call chains deeper than 16 are rejected at
  registration and fail closed at runtime; arguments/body share evaluation
  budgets and fail closed on multi-valued/unknown/malformed forms), and a
  deterministic safe subset of built-in `sparql:` list-parameter node
  expressions (`sparql:abs`, `bound`, `ceil`, `coalesce`, `concat`, `contains`,
  `datatype`, `day`, `divide`, `encode-for-uri`, `equals`, `floor`,
  `greater-than`, `greater-than-or-equal`, `hasLang`, `hours`, `if`, `iri`,
  `isBlank`, `isIRI`, `isLiteral`, `isNumeric`, `isURI`, `lang`, `langMatches`,
  `lcase`, `less-than`, `less-than-or-equal`, `logical-and`, `logical-not`,
  `logical-or`, `md5`, `minutes`, `month`, `multiply`, `not-equals`, `plus`,
  `round`, `sameTerm`, `sameValue`, `seconds`, `sha1`, `sha256`, `sha384`,
  `sha512`, `str`, `strafter`, `strbefore`, `strdt`, `strends`, `strlang`,
  `strlen`, `strstarts`, `substr`, `subtract`, `timezone`, `tz`, `ucase`,
  `unary-minus`, `unary-plus`, `uri`, `year`; list-parameter syntax `()`,
  strict RDF list, or single-expression shorthand; registration/runtime arity
  checks; SPARQL error/unbound precedence with lazy `sparql:if`,
  error/unbound-skipping `sparql:coalesce`, unbound-aware `bound` and
  `logical-and`/`logical-or`; safety/budget errors fail closed; `sparql:regex`/
  `sparql:replace`, nondeterministic `sparql:now`/`rand`/`uuid`/`struuid`/`bnode`,
  and RDF 1.2 triple-term/base-direction functions are explicitly refused;
  scalar arguments/results are capped at 1,000,000 UTF-8 bytes, numeric
  literals/results at 4,096 characters, scalar work is budget-charged per KiB,
  date functions accept `xsd:dateTime`/`xsd:dateTimeStamp`, `sparql:timezone`
  yields empty output without a timezone, `sparql:lang` returns `""` for
  non-literals, and `sparql:sameValue` treats NaN as same value). Every leaf
  path IRI in `sh:path`/`shnex:pathValues` must remain under
  `urn:sg:property:`/`urn:sg:predicate:`. Filter shapes must be explicitly
  typed `sh:NodeShape`s and must not declare targets, `sh:rule`,
  `sh:pattern`, or `sh:deactivated` (patterns are not evaluated inside filter
  shapes, and deactivation is refused rather than silently accepting every
  candidate); their supported shape constraints are evaluated for each
  candidate node from `sh:nodes`. Optional expression-node `sh:message` must
  be at most one string literal; nesting depth is bounded at 16 (with
  `sh:union`/`sh:intersection`/`sh:filterShape`/`shnex:filterShape` refused
  beyond evaluation depth 8 to match pyshacl's limit and the runtime
  filter-depth bound), union/intersection lists at 64 items, function
  argument lists at 1–32 items, list expressions at 1–64 members, concat
  lists at 0–64 expressions, and the total node-expression graph (including
  filter-shape graphs and property paths) is capped at 1024 validation
  visits per document; order-sensitive sequence inputs/results are capped at
  1024 nodes; custom function bodies are validated node expressions and
  `shnex:arg` follows the bounded parameter rules. The runtime charges nested
  child evaluation, custom argument/body evaluation, `nodesMatching`
  triple scans, filter-shape graph traversal (deduplicated per shape within
  one validation), and shape candidate checks against a 16384-step
  per-evaluation budget and a 65536-step cumulative per-validation budget.
  Unknown or refused built-in `sparql:` list-parameter node-expression
  functions, `sparql:` predicates outside supported expressions,
  `sh:SPARQLFunction` declarations in the reserved `sparql:` namespace,
  `shnex:` predicates outside a supported expression, list expressions with non-constant members/extra predicates,
  unsupported property-path predicates, path literals, undeclared function
  references, zero-argument `sh:SPARQLFunction` calls, and extra/mixed
  expression predicates are refused at registration (custom list functions
  support `()` and single-expression shorthand). `sh:nodeByExpression` constraints
  (node or property shapes) evaluate one or more supported node expressions
  with each value node as focus, require each output to be an IRI of a
  well-formed, non-deactivated shape (max 64 expressions per shape, 1024
  outputs per evaluation), and report `sh:NodeByExpressionConstraintComponent`
  violations with the produced shape in `sourceConstraint` (propagated through
  validation-report export and policy simulation; expression-level
  `sh:message` is honored); missing, non-IRI, deactivated, or malformed
  outputs fail closed. Non-expression shape constraints
  still require simple `sh:path` IRIs. The full matrix and evaluation bounds
  are recorded in `docs/shacl-node-expression-compatibility.md`.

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
`sh:js` and JavaScript-associated SHACL predicates/types with the structured
error code `SHACL_JS_UNSUPPORTED` (HTTP 400 — a policy is never accepted with
features that would be silently ignored; `sh:js` is a permanent
governance-policy non-feature, see
`docs/shacl-node-expression-compatibility.md`). SHACL-AF constructs are
structurally validated at registration, including typed `sh:SPARQLFunction`
SPARQL blocks (unsafe `SERVICE`/`REGEX()`/`REPLACE()` queries are refused;
`sh:SPARQLFunction` must declare exactly one `sh:select` or `sh:ask`);
unsupported node-expression forms are refused rather than guessed.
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
| GET | `/v1/recertification/published-ontology-impact/latest` | Read-only deterministic latest strict validation-report selection per lifecycle-published version (explicit truncation/concurrency status) |
| GET | `/v1/revalidation-jobs` | List scheduled revalidation/recertification jobs |
| POST | `/v1/revalidation-jobs` | Create a bounded job (`revalidation:write`; `scope=due|approaching|all|ontology_impact`, `mode=revalidate|recertify`; `ontology-impact-`/`auto-recertify-` job-id prefixes reserved) |
| POST | `/v1/revalidation-jobs/auto-recertify` | Create or confirm the deterministic policy-controlled automatic recertification job for the current UTC window (`revalidation:write`; requires `REVALIDATION_AUTO_RECERTIFY=true` and full namespace authority) |
| POST | `/v1/revalidation-jobs/drain-planned-auto-recertify` | Drain up to `limit` (1–100, default 25) planned automatic recertification jobs for the current UTC window (`revalidation:write`; requires `REVALIDATION_AUTO_RECERTIFY=true`, full namespace authority, and fresh verified policy snapshots) |
| GET | `/v1/revalidation-jobs/{jobId}` | Get a revalidation/recertification job |
| POST | `/v1/revalidation-jobs/drain-planned-ontology-impact` | Drain up to `limit` (1–100, default 25) eligible planned automatic ontology-impact `revalidate` jobs (`revalidation:write`; full namespace span required under namespace enforcement) |
| POST | `/v1/revalidation-jobs/{jobId}/execute` | Execute a job (`revalidation:write`; idempotent on replay) |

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

Job creation body:
`{ job_id, author, scope?, entity_type?, limit?, mode?, ontology_kind?, base_ontology_version? }`.
`scope` defaults to `due`, `entity_type` to `all`, `limit` is clamped to
1..200, and `mode` defaults to `revalidate`. Queue scopes (`due`,
`approaching`, `all`) process the recertification queue; `scope:
"ontology_impact"` selects lifecycle-`certified` versions with exact
`assessment: "drift_detected"` rows against verified operator-current ontology
(detailed below). Both share the mode semantics:

- `mode: "revalidate"` records fresh validation outcomes only; lifecycle status
  is unchanged (the existing non-destructive scheduled re-validation path).
- `mode: "recertify"` opts into **automatic recertification**: eligible
  certified queue candidates are run through `recertify` (validation first;
  the same human-review and publication trust gates apply; a validation
  failure records a failed revalidation and never renews certification).
  Successful renewal follows manual recertify semantics: certification
  timestamps refresh and any previous `certification_expires_at` is cleared
  because the job supplies no new deadline; the job does not create a fresh
  human review approval (an existing approved review is required only when the
  policy requires human review, per the normal recertify gate semantics).
  Non-certified and deprecated queue rows are not selected for recertify jobs
  and therefore cannot consume the job limit or starve renewable candidates;
  only lifecycle-`certified` snapshots are automatically renewed (deprecated /
  other rows remain eligible for manual recertify or `mode: "revalidate"`). Other per-candidate recertify exceptions
  are recorded as `skipped` with the message and structured `error_code`.

Candidate selection is authorized and filtered **before** the job limit is
applied: when namespace enforcement is enabled, execution only considers
candidates whose logical entity namespace is in the executing principal's
allowed namespaces (caller-supplied `author` cannot widen authority). For API
execution the lifecycle actor is derived from the authenticated principal
(`certified_by`, task author, `created_by`/`executed_by`) instead of the
free-text request author, so certification evidence cannot be attributed to an
arbitrary author. Execution claims the job durably (`planned -> running`) via
a revisioned compare-and-swap (or an atomic claim node for legacy planned jobs
without a revision) before any side effects; a concurrent execute receives
`409 REVALIDATION_JOB_EXECUTE_CONFLICT`, while replay after completion returns
the recorded run idempotently.

#### Ontology-impact-targeted jobs (`scope: "ontology_impact"`)

`scope: "ontology_impact"` requires `ontology_kind=skill_area|registry_shape`
(API schema rejects a missing kind with `400 VALIDATION_ERROR`; direct core
calls reject invalid scope/kind/base or ontology fields on a queue scope with
`REVALIDATION_JOB_SCOPE_INVALID`, also 400). Optional
`base_ontology_version` (1–200 characters) narrows the selection to versions
whose certification evidence is bound to that exact ontology version.
`entity_type`, `limit`, and `mode` apply as above; `mode` still defaults to
`revalidate`. `ontology_kind` and `base_ontology_version` are forbidden on
queue scopes, stored on the planned job, and included in job
idempotency/conflict comparison with `scope`/`entity_type`/`limit`/`mode`.
Manual job creation rejects the reserved `ontology-impact-` job-id prefix
(`400 VALIDATION_ERROR`; direct core `REVALIDATION_JOB_ID_RESERVED`).

Execution recomputes the same bounded exact-evidence ontology impact as
`GET /v1/recertification/ontology-impact` with `lifecycle=certified` (read-only
rows, paged 200 items at a time) and targets only
`assessment: "drift_detected"` rows; aligned rows and
`ontology_unreadable`/`evidence_mismatch` rows are never guessed into a
renewal, and deprecated/other lifecycles are excluded. Impact order is
preserved (oldest valid `certified_at` first, then publication URN), while
namespace authority and mode eligibility are filtered **before** the job limit
is applied so unauthorized rows cannot starve eligible candidates; namespace
authority is also applied during impact candidate evaluation so
out-of-namespace rows are skipped before impact evaluation budgets are
charged. Each targeted row then runs the normal `revalidate` or `recertify`
operation with the same validation-first, human-review,
publication-trust, actor-attribution, audit, and per-candidate `skipped` error
semantics as queue-scoped jobs. For `mode: "recertify"`, the job passes each
targeted version's exact existing `bound_ontology_version` as the
recertification governance ontology so exact certification-evidence
fingerprints are preserved even when the bound policy has no
`required_ontology_version` gate; policy-required ontology gates still apply
and reject a conflicting rebind. The job does not silently rebind
certification to operator-current ontology, and semantic drift is not cleared
by refreshing validation or certification evidence.

Selection fails closed before any per-version side effects if the current
ontology is undeclared/cleared/invalid or cannot be evaluated, if the current
declaration or impact set changes between selection pages (fetched pages are
re-verified for identical ordered item content and snapshot before any side
effects), or if the impact evaluation budget is exceeded. Duplicate selected
publications across pages also fail closed. The revisioned claim is released back to
`planned` (with a new revision and no `executed_at`/results) so the job can be
retried, and the execute request returns `409 ONTOLOGY_IMPACT_NOT_EVALUATED`
or `413 ONTOLOGY_RECERTIFICATION_IMPACT_TOO_LARGE`. Malformed pre-revision legacy
records with `scope: "ontology_impact"` are refused with
`409 REVALIDATION_JOB_EXECUTE_CONFLICT` before claiming. Completed jobs record
`current_ontology_declaration_sha256` and `current_ontology_version` in
addition to the target fields; result entries add `assessment: "drift_detected"`,
`bound_ontology_version`, and `drift_changes_sha256`, and the execution evidence
artifact includes `ontology_kind`, `base_ontology_version` (or null), the
current declaration/ontology snapshot, and per-candidate outcomes. Accepted
current-head ontology declarations automatically create a deterministic planned
revalidation job for the declared kind (`origin: "ontology_current_declaration"`,
`source_declaration_*` provenance properties, `mode: "revalidate"`, limit 25;
see the current-declaration section above); execution is explicit or via the
opt-in scheduled drain for current-head auto jobs, and `mode: "recertify"` jobs
are still explicit API writes.

Automatic jobs are global governance triggers: when namespace enforcement is
enabled, executing one directly or draining automatic jobs requires authority
spanning every configured namespace (`all_namespaces`, e.g. a platform admin or
the internal scheduled runner). A namespace-restricted principal receives
`403 REVALIDATION_JOB_NAMESPACE_FORBIDDEN` before any claim, so it can never
complete an automatic job with partial or zero candidate coverage. Direct
execution of an automatic job also fails closed with
`409 ONTOLOGY_IMPACT_SOURCE_DECLARATION_STALE` when its source declaration is
no longer the current head (or its source-declaration metadata is missing or
invalid), `409 REVALIDATION_JOB_EXECUTE_CONFLICT` when an automatic-origin
record is not a revalidate ontology-impact job, and
`400 ONTOLOGY_CURRENT_INVALID` on invalid current-declaration posture.

`POST /v1/revalidation-jobs/drain-planned-ontology-impact` accepts
`{ author, limit? }` (`limit` 1–100, default 25; the body `limit` must be a
JSON integer) and requires `revalidation:write`; the authenticated principal
supplies namespace/actor authority exactly as job execution does. Under
namespace enforcement, a principal without full configured namespace span
receives `403 REVALIDATION_JOB_NAMESPACE_FORBIDDEN` and no jobs are executed.
Any invalid current-declaration posture fails the drain closed with
`400 ONTOLOGY_CURRENT_INVALID` before executing any job (it is never silently
counted as stale). Job selection pages through `REVALIDATION_JOB` records in
bounded pages of 200 and fails closed with `413
REVALIDATION_JOB_DRAIN_SCAN_LIMIT` if more than 5,000 records exist; only the
affected ontology kind is re-verified before each attempted job. The endpoint
selects only planned jobs with
`origin: "ontology_current_declaration"`, `scope: "ontology_impact"`, and
`mode: "revalidate"` (explicit recertify jobs are never drained), then keeps
only jobs whose `ontology_kind` current declaration is still `declared` with
`declaration_sha256` matching the job's `source_declaration_sha256`
(stale/superseded/cleared-declaration jobs are counted in
`stale_skipped_count` and left planned). It attempts up to `limit` eligible
jobs (oldest `created_at` first, then URN), rechecks the current declaration
before each job, executes them through the same normal job execution path, and
returns `{ max_jobs, planned_auto_count, eligible_count, stale_skipped_count,
attempted_count, completed_count, failed_count, skipped_count, deferred_count,
results }`; `results` records per-job
`job_id`/`ontology_kind`/`source_declaration_sha256`/`outcome` plus completion
counts or structured `error_code`/`error`. `outcome` is `completed`, `failed`,
or `skipped` (a declaration that changed mid-drain yields
`ONTOLOGY_IMPACT_SOURCE_DECLARATION_STALE`; a concurrent executor/status
conflict yields `REVALIDATION_JOB_EXECUTE_CONFLICT` and is never counted as a
scheduled failure). `completed_count + failed_count + skipped_count =
attempted_count`, and `deferred_count = eligible_count - attempted_count`.
Revisioned jobs released after a post-claim failure return to `planned` so they
can be retried; per-job failures are reported in `failed_count` with HTTP 200
so the caller/scheduler can decide how to surface them, while a hard process
abort during execution can still leave a job `running` (no stale-lease
recovery is implemented) and legacy non-revisioned jobs have no revision to
release and remain `running` with their one-way claim node after a post-claim
failure. The endpoint performs no other job execution; policy-controlled
automatic recertification is the separate opt-in surfaces described next,
while manual `mode: "recertify"` jobs remain explicit.

Job idempotency/conflict checks include `mode`, the ontology-impact target
fields, internal origin/source-declaration provenance when present, and the
principal-derived creator; the planned job records `mode`, `created_by`,
`ontology_kind`/`base_ontology_version` for ontology-impact jobs, optional
`origin`/`source_declaration_id`/`source_declaration_urn`/
`source_declaration_sha256`/`source_ontology_version` for automatically created
jobs, and `revision`, and completed jobs record `execution_mode` (plus
`results_sha256` and `results_artifact_urn` for the execution evidence
artifact, which also records the mode and per-candidate outcomes). Both write
routes require the `revalidation:write` API-key scope (legacy `write`/`lifecycle`
keys retain full access). The Helm CronJob (`revalidation.mode: recertify`) and
the Cloudflare scheduled runner (`REVALIDATION_MODE=recertify`) expose the same
opt-in (default `revalidate`) queue-scoped modes; they do not create
ontology-impact-targeted jobs automatically. Both scheduled runners accept an
opt-in `revalidation.executePlannedOntologyImpact: true` /
`REVALIDATION_EXECUTE_PLANNED_ONTOLOGY_IMPACT=true` flag (default false;
invalid values fail closed before creating/executing the normal queue job) that
calls this drain endpoint (Helm) or the same in-process core drain (Cloudflare,
which has full configured namespace span) and rejects the scheduled invocation
if the drain reports failed jobs or encounters an error (stale/claim-conflict
`skipped` outcomes do not fail it). Under namespace enforcement, the Helm
CronJob's API key has one immutable namespace and must therefore cover the
configured namespace set (e.g. a `global`-only deployment); otherwise its drain
call fails closed with `403 REVALIDATION_JOB_NAMESPACE_FORBIDDEN` and the
scheduled job exits non-zero. Both scheduled runners also support the separate
policy-controlled automatic recertification opt-in described below
(`revalidation.autoRecertify: true` / `REVALIDATION_AUTO_RECERTIFY=true`,
default false, strict boolean, invalid values fail closed before creating a
job, cannot be combined with an explicit scheduled `mode=recertify` run). Read
job records remain read-only and never execute or renew anything.

#### Policy-controlled automatic recertification renewal

Automatic renewal beyond the explicit `mode: "recertify"` job request is
deployment opt-in and policy-gated:

- **Deployment flag:** API `REVALIDATION_AUTO_RECERTIFY`, Helm
  `revalidation.autoRecertify`, and Cloudflare `REVALIDATION_AUTO_RECERTIFY`
  default false; invalid boolean strings fail boot (API/loadEnv) or the
  scheduled invocation before a job is created. The API passes the flag into
  attention readiness; the dedicated API routes fail closed with
  `403 REVALIDATION_AUTO_RECERTIFY_DISABLED` when disabled. Enabling it with
  `revalidation.mode`/`REVALIDATION_MODE=recertify` in the scheduler is
  rejected as a conflicting configuration.
- **Policy rule:** only versions bound to a registered policy package whose
  digest-verified envelope declares `recertification_renewal.auto_renew: true`
  are candidates. Invalid policy metadata is rejected at registration; an
  unreadable/digest-unverified policy package is skipped and fails closed (never
  auto-renewed), and automatic job execution re-verifies every snapshotted
  policy package's artifact URN, SHA-256, normalized rule, and
  `require_human_review` gate against the digest-verified resolution before
  touching any version (otherwise `409 AUTO_RECERTIFY_POLICY_STALE` with the
  claim released back to `planned`).
- **Deterministic window job:** `POST /v1/revalidation-jobs/auto-recertify`
  accepts `{ author, limit? }` (`limit` 1..200, default 25) and creates or
  confirms the single planned job for the current UTC day:
  `job_id: "auto-recertify-<YYYY-MM-DD>"`, `origin: "auto_recertify"`,
  `scope: "auto_recertify"`, `mode: "recertify"`, `window_key`,
  `window_started_at`/`window_ends_at`, and a bounded (max 200 policies)
  snapshot `renewal_policies` of all currently verified `auto_renew` policy
  rules (each with `policy_version`, artifact URN/SHA-256, normalized rule
  fields, and `require_human_review_gate`) plus its deterministic
  `renewal_policy_snapshot_sha256 = SHA-256(JCS(snapshot))`. Replays for the
  same window return the existing job with `created: false` (including a
  completed job; 200 vs 201), so retries/crash recovery never mint duplicate
  renewals. The `auto-recertify-` job-id prefix and `auto_recertify` scope/origin
  are reserved for these internal jobs (manual `POST /v1/revalidation-jobs`
  rejects the prefix/scope). Requires `revalidation:write` and full configured
  namespace span under namespace enforcement (`403
  REVALIDATION_JOB_NAMESPACE_FORBIDDEN` otherwise).
- **Candidate selection:** execution recomputes eligible candidates at
  execution time: lifecycle-`certified` skill/agent versions only (published,
  draft, deprecated, revoked, etc. excluded), whose certification policy
  matches a snapshotted policy, whose entity kind is listed in
  `allowed_entities`, whose namespace is authorized (filtered before limits),
  whose `certified_at` is at least `minimum_days_since_certified` days old
  (missing/unparseable excluded), whose `review_status` is `approved` when the
  renewal rule or bound policy requires human review, and whose
  `certification_expires_at` is already expired or within
  `expiry_window_days` when configured (when omitted, the version must be in
  the recertification queue as `due` or `approaching`). Versions bound to a
  different ontology version than the declared operator-current package of
  their ontology kind are excluded when `allow_ontology_drift` is false
  (unresolvable bound package fails closed; when true the renewal preserves
  the existing bound ontology). Candidates are ordered earliest
  `certification_expires_at`, then oldest `certified_at`, then publication URN;
  each policy's `max_certifications_per_run` and the overall job `limit` cap
  selections.
- **Execution and safety:** selected versions run the normal `recertify`
  operation with the job's actor attribution, preserving the snapshotted
  policy version and existing bound ontology (so certification evidence
  fingerprints persist) through all existing validation, human-review,
  publication-trust, signature/PQC, and ontology gates. Validation failures
  record failure evidence and leave lifecycle/certification unchanged (job
  result `failed`); gate errors skip the candidate without partial renewal
  (`skipped`). Results/evidence include per-candidate `origin: "auto_recertify"`,
  `window_key`, `policy_version`, `policy_package_sha256`, and
  `policy_snapshot_sha256`; governance events for renewed versions include
  optional `job_origin`, `job_id`, `job_window_key`, and
  `policy_snapshot_sha256` alongside `policy_version`. Job detail remains
  read-only and exposes the snapshot, window, execution mode, counts, and
  result artifact digest.
- **Drain:** `POST /v1/revalidation-jobs/drain-planned-auto-recertify` accepts
  `{ author, limit? }` (`limit` 1..100, default 25), requires
  `revalidation:write`/full namespace span and the deployment flag, scans at
  most 5,000 job records in pages of 200
  (`413 REVALIDATION_JOB_DRAIN_SCAN_LIMIT` beyond that), selects only planned
  `origin: "auto_recertify"`/`scope: "auto_recertify"`/`mode: "recertify"`
  jobs for the current UTC window (`window_key` mismatch is counted stale and
  skipped), re-verifies the job's policy snapshot digest and current verified
  policy packages before each batch (malformed/tampered/stale/unreadable
  snapshots are counted `stale_skipped_count` and left planned, never
  executed), executes up to `limit` eligible jobs oldest `created_at` first,
  and returns `{ max_jobs, planned_auto_count, eligible_count,
  stale_skipped_count, attempted_count, completed_count, failed_count,
  skipped_count, deferred_count, results }` with per-job
  `job_id`/`window_key`/`outcome` plus completion counts or structured
  `error_code`/`error`. Concurrent-executor conflicts and policy-stale races
  are `skipped`; other execution errors are `failed` (job claim released to
  planned) and reported with HTTP 200 so the scheduler decides fail behavior.
- **Attention readiness:** when the API deployment enables
  `REVALIDATION_AUTO_RECERTIFY`, the `recertification` attention category adds
  warnings for unreadable policy envelopes, enabled-but-misconfigured state
  (no verified `auto_renew` policy), latest completed auto job failures, and a
  latest completed auto job that hit its `limit` budget; read failures for the
  policy/job readiness inputs degrade to warning items rather than hiding
  existing recertification items. Nothing in attention writes state.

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
or base-ontology filtering and internal attention-scan kind/unreadable
omissions, while a candidate rejected by the fresh lifecycle check is counted
as invalid evidence.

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
read-only advisory surfaces; explicit ontology-impact-targeted
revalidation/recertification jobs (`POST /v1/revalidation-jobs` with
`scope: "ontology_impact"`) select certified drift rows separately without
rebinding ontology; accepted current-head declarations automatically create a
deterministic planned revalidation job for their kind (executed explicitly or
by the opt-in bounded scheduled current-head drain; scheduled recertification
stays explicit; policy-controlled scheduled automatic recertification renewal
is separately opt-in via `REVALIDATION_AUTO_RECERTIFY` and
`recertification_renewal` policy metadata as documented above; corpus-wide
latest strict-report selection is the separate read-only
`/v1/recertification/published-ontology-impact/latest` surface documented
below); the attention inbox surfaces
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

#### Advisory latest strict validation-report selection

`GET /v1/recertification/published-ontology-impact/latest` is the separate
read-only corpus-wide selection surface. It accepts optional
`ontology_kind=skill_area|registry_shape` (default `skill_area`), optional
`target_ontology_version` (1–200 characters; an explicit target of the requested
kind without requiring or mutating operator-current), optional
`entity_type=skill|agent|all` (default `all`), `limit` (1–200, default 50), and
`offset` (0–100000, default 0). It scans lifecycle-`published` skill/agent
versions only (certified, deprecated, revoked, validated, and draft versions are
outside this selection scope) and returns explicit truncation and concurrency
outcomes instead of partial latest claims.

For each lifecycle-published version, the scan enumerates linked
`sg:validatedBy` report artifacts and runs the same strict verifier as the
explicit drill-down. Non-strict, legacy, advisory, non-validation-report, or
unreadable linked artifacts are skipped and counted; only strict `shacl-v1`
reports whose report/policy/graph/ontology fingerprints and canonical RDF verify
against the exact version snapshot are selection candidates. The selected report
is deterministic: greatest verified `validated_at`, then lexicographically
greatest report artifact URN as tie-break
(`selection_basis: "latest_strict_report_by_validated_at_then_artifact_urn"`).
No mutable latest-report pointer, link order, or historical pointer is
consulted.

The response marks `selection: "latest_strict_report_per_published_version"`,
`advisory: true`, `read_only: true`, `automatic_certification: false`, and
`automatic_recertification: false`; includes `target_source`,
`target_ontology`, current posture, `status`
(`complete|truncated|concurrent_modification|not_evaluated`), `truncated`,
optional `truncation {reason, budget, observed}`, per-version rows (preserving
exact version/report identity, `validated_at`, `candidate_reports` including
skipped linked artifacts, `skipped_reports`, `assessment`
`aligned|drift_detected|evidence_mismatch|ontology_unreadable`, reasons, and
`drift_ref`), global counts (`scanned_versions`,
`versions_with_selected_report`, `versions_without_strict_report`,
`candidate_reports`, `verified_reports`, `skipped_reports`, assessment totals),
and a deterministic `selection_sha256` over the full unpaginated result (target,
current, status, truncation, counts, and all selected items). Rows are sorted
by `publication_urn`; `items` are paginated only when `status: "complete"`.
Non-complete statuses return `evaluated: false`, `items: []`, and `total: 0`
with any observed counts/truncation reason. Other-kind bound ontology evidence
is a soft `evidence_mismatch`, unreadable bound packages are
`ontology_unreadable`, and undeclared/cleared/invalid operator-current state is
`not_evaluated` when no explicit target is supplied.

Scan budgets are per request: 500 lifecycle-published versions, 2,000 candidate
report links, 100 distinct bound ontology versions (including the target), 16
MiB total verification bytes, 1 MiB deduplicated drift-report bytes, and 10
seconds; exceeding any budget returns `status: "truncated"` with explicit
truncation metadata and no rows. The service captures version property digests
and linked report URN sets at scan start, re-checks them after selection, and
re-checks the current declaration or explicit target package; changes trigger
up to three bounded attempts and then fail closed with
`status: "concurrent_modification"` (no mixed snapshot). These guards are
best-effort optimistic consistency checks over graph/CAS backends rather than a
linearizable cross-writer snapshot; out-of-band writers remain outside that
boundary. Read failures return explicit 400/404/409/413 errors as on the
explicit drill-down. The route performs no validation, certification,
recertification, revalidation, graph/CAS writes, tasks, append intents, or
gate/trust changes.

This read-only surface is exposed through MCP
`registry.get_latest_published_ontology_impact`, TS
`RegistryClient.getLatestPublishedOntologyImpact`, Python
`RegistryClient.get_latest_published_ontology_impact`, CLI
`registry-operator ontology report-impact --latest [--ontology-kind ...]
[--target-ontology-version <v>] [--entity-type skill|agent|all]
[--limit 1..200] [--offset >=0]` (explicit URN flags cannot be combined with
`--latest`), and the webapp `/ontology-governance` page's latest-report form
(`latest_run=1` with local validation of all filters and status/truncation
rendering; no partial rows on non-complete statuses).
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
available through the drill-down. Mutable report-pointer mutation remains
deferred; corpus-wide latest strict-report selection is the separate read-only
`/v1/recertification/published-ontology-impact/latest` route documented above.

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
  certified impact queue is read (`lifecycle=certified`, `limit=200`; when both
  kinds are declared, legal evidence bound to the other kind is omitted inside
  the core scan before pagination and totals, and unreadable evidence is
  omitted from later declared-kind scans after a successful scan so an
  identical `ontology_unreadable` row is emitted once) and each retained row
  emits `ontology_impact_<assessment>` (`evidence_mismatch` is `critical`;
  `drift_detected` and `ontology_unreadable` are `warning`; `href`
  `/v1/recertification/ontology-impact?ontology_kind=<kind>`; the detail
  carries lifecycle, bound/current ontology versions, and reasons); more
  retained rows than returned rows adds one kind-labeled `info`
  `ontology_impact_truncated:<kind>` item, and `evaluated: false` adds a
  kind-labeled `warning` `ontology_impact_not_evaluated:<kind>` item with the
  current posture reason.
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
| POST | `/v1/time-aware/commits` | Create a commit with referenced parents/manifests (`time-aware:write`) |
| GET | `/v1/time-aware/commits/{commitId}` | Get commit |
| GET | `/v1/time-aware/commits/{commitId}/diff` | Read manifest-first commit manifest/blob diff (optional `base_commit_id`; merge commits require explicit base) |
| GET | `/v1/time-aware/commits/{commitId}/ancestry` | Read bounded deterministic commit ancestry graph (optional `max_depth` 1..25 default 10, `max_nodes` 1..500 default 200, temporal filters) |
| GET | `/v1/time-aware/commits/{commitId}/descendants` | Read bounded deterministic commit descendants graph (optional `max_depth` 1..25 default 10, `max_nodes` 1..500 default 200, temporal filters) |
| GET | `/v1/time-aware/commits/{commitId}/merge-base` | Read bounded deterministic commit merge bases (`other_commit_id` required; optional `max_depth` 1..25 default 10, `max_nodes` 1..500 default 200, temporal filters) |
| GET | `/v1/time-aware/commits/{commitId}/range` | Read bounded deterministic commit range (`base_commit_id` required; optional `max_depth` 1..25 default 10, `max_nodes` 1..500 default 200, temporal filters) |
| GET | `/v1/time-aware/timeline` | Read bounded pointer activity timeline across ref/workspace history (optional `pointer_kind`, `pointer_name`, `author`, `since`/`until`, temporal filters, `limit` 1..200 default 50, `offset` >=0) |
| GET | `/v1/time-aware/refs` | List refs |
| POST | `/v1/time-aware/refs` | Create a ref pointer to a commit with v1 history (`time-aware:write`) |
| GET | `/v1/time-aware/refs/{refName}` | Get ref |
| GET | `/v1/time-aware/refs/{refName}/history` | Read version-sorted append-only ref pointer history |
| POST | `/v1/time-aware/refs/{refName}/move` | Move a ref to a commit with optimistic version + append-only history (`time-aware:write`) |
| GET | `/v1/time-aware/tags` | List tags |
| POST | `/v1/time-aware/tags` | Create a tag pointer to a commit (`time-aware:write`) |
| GET | `/v1/time-aware/tags/{tagName}` | Get tag |
| GET | `/v1/time-aware/workspaces` | List workspaces |
| POST | `/v1/time-aware/workspaces` | Create an active workspace based on a commit with v1 history (`time-aware:write`) |
| GET | `/v1/time-aware/workspaces/{workspaceId}` | Get workspace |
| GET | `/v1/time-aware/workspaces/{workspaceId}/history` | Read version-sorted append-only workspace lifecycle history |
| POST | `/v1/time-aware/workspaces/expire-due` | Bounded deterministic workspace expiry sweep (`time-aware:write`) |
| POST | `/v1/time-aware/workspaces/{workspaceId}/transition` | Transition workspace lifecycle (`promoted`/`abandoned`/expiry-guarded `expired`) with optimistic version + append-only history (`time-aware:write`) |
| GET | `/v1/time-aware/manifests` | List artifact manifests |
| POST | `/v1/time-aware/manifests` | Create an artifact manifest with inline blobs (`time-aware:write`) |
| GET | `/v1/time-aware/manifests/{manifestId}` | Get artifact manifest details (manifest, blobs, including commits) |
| GET | `/v1/time-aware/manifests/{manifestId}/diff` | Read artifact manifest blob diff (optional `base_manifest_id`) |
| GET | `/v1/time-aware/retention-roots` | List retention roots |
| POST | `/v1/time-aware/retention-roots` | Create a retention root over referenced commits/blobs (`time-aware:write`) |
| GET | `/v1/time-aware/retention-roots/{rootId}/analysis` | Retention analysis |
| GET | `/v1/time-aware/retention-roots/{rootId}/gc-plan` | GC plan preview |
| GET | `/v1/time-aware/gc-jobs` | List GC jobs |
| GET | `/v1/time-aware/gc-jobs/{jobId}` | Get GC job details (job, linked retention roots) |
| GET | `/v1/time-aware/gc-jobs/{jobId}/executions` | Read version-sorted immutable GC job execution history |
| GET | `/v1/time-aware/gc-jobs/{jobId}/reclamation-preview` | Read deterministic guarded blob reclamation preview, approval posture, and plan digest |
| GET | `/v1/time-aware/gc-jobs/{jobId}/reclamations` | Read immutable GC job reclamation attempt history |
| GET | `/v1/time-aware/gc-jobs/{jobId}/reclamation-approvals` | Read immutable GC reclamation approval decision history |
| POST | `/v1/time-aware/gc-jobs/{jobId}/reclamation-approvals` | Record an immutable GC reclamation approval/rejection decision (`time-aware:write`) |
| POST | `/v1/time-aware/gc-jobs` | Create GC job |
| POST | `/v1/time-aware/gc-jobs/{jobId}/execute` | Execute GC job (records immutable plan-only execution snapshot) |
| POST | `/v1/time-aware/gc-jobs/{jobId}/replan` | Re-plan completed GC job with optimistic execution version + append-only execution snapshot (`time-aware:write`) |
| POST | `/v1/time-aware/gc-jobs/{jobId}/reclaim` | Reclaim eligible candidate blob bytes with preview digest + confirmation (`time-aware:write`) |
| POST | `/v1/time-aware/refs/{refName}/workspaces/{workspaceId}/draft` | Create draft workspace |
| GET | `/v1/graph/subgraph` | Read graph subgraph |

Manifest-first authoring writes (`POST /v1/time-aware/manifests`,
`/commits`, `/retention-roots`, `/refs`, `/tags`, and `/workspaces`) require
authentication and `time-aware:write`, are audited on allow and deny paths,
and accept strict JSON bodies (unknown fields return 400 `VALIDATION_ERROR`).
Each returns `{ <resource>, created }` with `201` on creation and `200` on an
exact idempotent replay; re-creating the same id/name with different
state returns 409 (`MANIFEST_CREATE_CONFLICT`, `COMMIT_CREATE_CONFLICT`,
`RETENTION_ROOT_CREATE_CONFLICT`, `REF_CREATE_CONFLICT`,
`TAG_CREATE_CONFLICT`, `WORKSPACE_CREATE_CONFLICT`). Bodies:

- manifests: `{ manifest_id, author, artifact_blobs: [{ content, encoding:
  "utf8" | "base64", media_type?, original_path? }] }` (1..100 blobs,
  content ≤1,000,000 characters, valid base64 when `encoding: "base64"`);
  blobs are stored in the time-aware CAS and linked by `sg:containsBlob`;
  replay checks manifest id/author and the contained blob URN set
- commits: `{ commit_id, author, message, parent_commit_urns?, manifest_urns?,
  ontology_version?, validation_rules_version?, transaction_time?,
  valid_from?, valid_to? }`; referenced parents must be commits (404
  `COMMIT_PARENT_NOT_FOUND`) and referenced manifests must exist (404
  `COMMIT_MANIFEST_NOT_FOUND`)
- retention roots: `{ root_id, root_kind, description?, commit_urns?,
  blob_urns? }`; referenced commits/blobs must exist (404
  `RETENTION_ROOT_COMMIT_NOT_FOUND` / `RETENTION_ROOT_BLOB_NOT_FOUND`);
  replay checks both property equality and kept-commit/blob edge sets
- refs: `{ ref_name, commit_urn, author, transaction_time?, valid_from?,
  valid_to? }`; target must be an existing commit (404
  `REF_TARGET_COMMIT_NOT_FOUND`); creation appends a v1 `POINTER_HISTORY`
  `create` snapshot
- tags: `{ tag_name, commit_urn, author, immutable_reason?,
  transaction_time?, valid_from?, valid_to? }`; target must be an existing
  commit (404 `TAG_TARGET_COMMIT_NOT_FOUND`)
- workspaces: `{ workspace_id, base_commit_urn, owner, expires_at?,
  promotion_path?, transaction_time?, valid_from?, valid_to? }`; base must be
  an existing commit (404 `WORKSPACE_BASE_COMMIT_NOT_FOUND`); `expires_at` must
  be an ISO-like datetime of at most 100 characters (400
  `WORKSPACE_EXPIRY_INVALID`); creation records active/v1 workspace properties
  and a v1 `POINTER_HISTORY` `create` snapshot

Authored records are immediately visible through the existing time-aware read
GETs, MCP tools, SDK methods, CLI commands, and read-only webapp pages; these
write endpoints remain API-only authorities (opt-in TS/Python SDK methods and
`registry-operator time-aware ... --file <json> --api-token <token>` write
actions wrap these routes; MCP and the webapp remain read-only).

Manifest-first diff reads are anonymous/read-only:
`GET /v1/time-aware/commits/{commitId}/diff` (optional `base_commit_id`,
`valid_at`, `transaction_as_of`; defaults to the single parent or an empty
baseline for root commits, while merge commits require an explicit base and
otherwise return 400 `COMMIT_DIFF_BASE_REQUIRED`) and
`GET /v1/time-aware/manifests/{manifestId}/diff` (optional
`base_manifest_id`). Both return deterministic URN-sorted
`added`/`removed`/`changed`/`unchanged` deltas; manifest diff contains
`manifest`, `base_manifest`, and `blobs`; commit diff contains `commit`,
`base_commit`, `manifests`, and `blobs`. Blob additions/removals sharing an
`original_path` are paired into `changed: [{ original_path, before, after }]`.
Missing targets/bases return 404 `COMMIT_NOT_FOUND`/`COMMIT_BASE_NOT_FOUND`/
`ARTIFACT_MANIFEST_NOT_FOUND`/`ARTIFACT_MANIFEST_BASE_NOT_FOUND`.

Commit ancestry reads are anonymous/read-only:
`GET /v1/time-aware/commits/{commitId}/ancestry` accepts optional `max_depth`
(1..25, default 10), `max_nodes` (1..500, default 200), `valid_at`, and
`transaction_as_of`. It returns `{ commit, max_depth, max_nodes, truncated,
ancestors: [{ commit, depth }], parent_edges: [{ commit_urn,
parent_commit_urn }] }`, traversing `sg:parentCommit` breadth-first from the
focus commit in deterministic URN order. Ancestors carry their minimum depth
(depth ≥1) and are sorted by depth then URN; parent edges connect included
commits and are sorted by commit then parent URN. Temporal filters hide the
focus commit (404 `COMMIT_NOT_FOUND`) and excluded ancestors (traversal does
not continue through hidden parents). `truncated` is true when one or more
matching parent commits fall outside `max_depth` or `max_nodes`. Invalid
bounds or temporal values return 400 `VALIDATION_ERROR`.

Commit descendants reads are anonymous/read-only:
`GET /v1/time-aware/commits/{commitId}/descendants` accepts optional `max_depth`
(1..25, default 10), `max_nodes` (1..500, default 200), `valid_at`, and
`transaction_as_of`. It returns `{ commit, max_depth, max_nodes, truncated,
descendants: [{ commit, depth }], child_edges: [{ parent_commit_urn,
child_commit_urn }] }`, traversing `sg:parentCommit` in reverse (from parent to
children) breadth-first from the focus commit in deterministic URN order.
Descendants carry their minimum depth (depth ≥1) and are sorted by depth then
URN; child edges connect included commits and are sorted by parent then child
URN. Temporal filters hide the focus commit (404 `COMMIT_NOT_FOUND`) and
excluded descendants (traversal does not continue through hidden children).
`truncated` is true when one or more matching children fall outside `max_depth`
or `max_nodes`. Invalid bounds or temporal values return 400
`VALIDATION_ERROR`.

Commit merge-base reads are anonymous/read-only:
`GET /v1/time-aware/commits/{commitId}/merge-base` requires
`other_commit_id` and accepts optional `max_depth` (1..25, default 10),
`max_nodes` (1..500, default 200), `valid_at`, and `transaction_as_of`. It
returns `{ commit, other_commit, max_depth, max_nodes, truncated, merge_bases:
[{ commit, depth_from_commit, depth_from_other }] }` with lowest common
ancestors computed from bounded breadth-first ancestor traversals of both
commits in deterministic URN order. Common ancestors that are ancestors of
another common ancestor are omitted; entries are sorted by depth then URN.
Temporal filters hide the focus commit (404 `COMMIT_NOT_FOUND`) and other
commit (404 `COMMIT_BASE_NOT_FOUND`), and excluded ancestors are not traversed.
`truncated` is true when either traversal hits `max_depth` or `max_nodes`; an
identical commit pair returns that commit with depths 0/0. Invalid parameters
return 400 `VALIDATION_ERROR`.

Commit range reads are anonymous/read-only:
`GET /v1/time-aware/commits/{commitId}/range` requires `base_commit_id` and
accepts optional `max_depth` (1..25, default 10), `max_nodes` (1..500, default
200), `valid_at`, and `transaction_as_of`. It returns `{ commit, base_commit,
max_depth, max_nodes, truncated, commits: [{ commit, depth }] }`: commits
reachable from `commitId` in deterministic breadth-first URN order, excluding
`base_commit_id` and everything reachable from it (each traversal is bounded by
the same depth/node limits). Entries include the focus commit at depth 0 and
are sorted by depth then URN; `truncated` is true when either traversal hits
`max_depth` or `max_nodes`. Temporal filters hide the focus commit (404
`COMMIT_NOT_FOUND`) and base commit (404 `COMMIT_BASE_NOT_FOUND`), and excluded
ancestors are not traversed. Invalid parameters return 400 `VALIDATION_ERROR`.

Pointer activity timeline reads are anonymous/read-only:
`GET /v1/time-aware/timeline` returns `{ entries, total, limit, offset,
has_more }` over immutable `POINTER_HISTORY` records for refs and workspaces,
ordered newest-first by `recorded_at` (ties broken deterministically by entry
URN). Each entry contains `pointer_kind` (`ref`/`workspace`), `pointer_name`,
`pointer_urn`, `pointer_version`, `operation`, `author`, `recorded_at`,
`target_commit_urn`, `previous_target_urn`, `status`, `previous_status`, and
the underlying `history_entry`. Optional exact filters `pointer_kind`,
`pointer_name`, and `author`; inclusive `recorded_at` bounds `since`/`until`;
and `valid_at`/`transaction_as_of` filters apply to the history record plus
pointer and target commit visibility (mirroring ref/workspace history reads).
`limit` is 1..200 (default 50) and `offset` is >=0 (default 0); malformed
pointer-history records and entries whose pointer or target commit is hidden
are omitted. Invalid queries return 400 `VALIDATION_ERROR`.

Workspace expiry sweeps (`POST /v1/time-aware/workspaces/expire-due`, requires
`time-aware:write`, audited) accept strict `{ author, as_of?, limit? }`
(`limit` 1..200, default 50; `as_of` ISO-like ≤100 or 400
`TIME_AWARE_TEMPORAL_INVALID`). They deterministically transition up to
`limit` active workspaces with a valid `expires_at <= as_of` (default now)
ordered by expiry then URN to terminal `expired` with append-only
`POINTER_HISTORY` snapshots, skipping malformed/conflicting/terminal
candidates with explicit codes, and return `{ as_of, limit, scanned_count,
due_count, expired_count, skipped_count, has_more, expired, skipped }`.
Repeated sweeps are idempotent no-ops once due workspaces are expired.

REF, TAG, WORKSPACE, and COMMIT nodes carry optional first-class temporal
metadata: `transaction_time`, `valid_from`, and `valid_to` (ISO-like datetimes
of at most 100 characters; when both bounds are present `valid_from` must
precede `valid_to`). Empty/over-length/non-ISO temporal values and invalid
windows return `400 TIME_AWARE_TEMPORAL_INVALID` (wrong JSON types remain
schema `VALIDATION_ERROR`). `POST /v1/time-aware/commits`, `/refs`, `/tags`,
`/workspaces`, and
`/v1/time-aware/refs/{refName}/workspaces/{workspaceId}/draft` accept these
optional temporal fields alongside their resource fields. Workspaces also
accept optional `expires_at` (ISO-like ≤100 characters; invalid values return
`400 WORKSPACE_EXPIRY_INVALID`). Pointer list
and detail reads require both the pointer node and its target/base commit to
match the temporal query (detail reads return 404 when hidden and filter target
commit parents by the query); commit-detail linked pointers, retention-root
analyses, and GC plan blockers honor pointer temporal metadata as well.
Existing objects without temporal fields keep their prior behavior.

Refs are movable versioned pointers (`POST /v1/time-aware/refs/{refName}/move`,
requires authentication and `time-aware:write`, audited): the body is
`{ commit_urn, author, expected_version, transaction_time?, valid_from?,
valid_to? }`. The target commit must exist (`404
REF_TARGET_COMMIT_NOT_FOUND`), the ref must exist (`404 REF_NOT_FOUND`),
temporal metadata is validated (`400 TIME_AWARE_TEMPORAL_INVALID`), and
`expected_version` must match the current `pointer_version` (`409
REF_MOVE_CONFLICT`; legacy refs without `pointer_version` are version 1). A
successful move increments `pointer_version`, replaces the ref node's
`author`/`updated_at`/temporal window and the `sg:pointsToCommit` edge target
with the new commit, and appends an immutable `POINTER_HISTORY` snapshot node
(`urn:sg:pointer-history:ref:<encoded-ref-name>:v<version>`, linked from the ref
via `sg:hasPointerHistory`) recording `pointer_kind`, `pointer_urn`,
`pointer_name`, `pointer_version`, `operation` (`create`/`move`/`baseline`),
`previous_target_urn`, `target_commit_urn`, `author`, `recorded_at`, and the
snapshot temporal fields. Ref node advancement is a conditional compare-and-swap on the exact prior
node properties, and target/history edge linking reconciles to the current
`pointer_version` in a bounded loop, so a stale or concurrent request cannot
roll back a newer move. Replaying the same move with the previous
`expected_version` after the pointer advanced is idempotent (`200`, `moved:
false`) and repairs partial edge linking; replaying it after a newer move has
advanced the pointer fails 409 `REF_MOVE_CONFLICT`, as does a stale
`expected_version` or conflicting transition. Edge replacement/reconciliation
is idempotent-convergent rather than a single graph transaction. Legacy refs
without history return an empty `history` until their first move; moving a
legacy ref that has a current target commit records (or validates and
re-links) a `baseline` v1 snapshot, rejecting a conflicting existing baseline
with 409 `REF_MOVE_CONFLICT`.
Response: `{ ref, pointer_version, moved, history_entry }`.

Workspaces carry an explicit lifecycle status
(`active`/`promoted`/`abandoned`/`expired`) and version (`status`,
`pointer_version`, defaulting to `active`/1 for legacy nodes); new workspaces
and drafts record a `create` v1 `POINTER_HISTORY` snapshot linked via
`sg:hasPointerHistory`, and `expires_at` is validated as an ISO-like datetime
of at most 100 characters (invalid values fail 400
`WORKSPACE_EXPIRY_INVALID`). `POST
/v1/time-aware/workspaces/{workspaceId}/transition` (authenticated
`time-aware:write`, audited) accepts `{ status, author, expected_version,
promotion_path?, transaction_time?, valid_from?, valid_to? }`. Only `active`
can transition (to `promoted`, `abandoned`, or `expired`); terminal states
(including `expired`) and same-state transitions fail 409
`WORKSPACE_LIFECYCLE_CONFLICT`. A transition to `expired` requires a valid
`expires_at` that has been reached; missing/malformed/not-yet-elapsed expiry
fails 409 `WORKSPACE_EXPIRY_CONFLICT` (exact replay of an applied expiry
remains idempotent). The endpoint uses
conditional compare-and-swap on exact prior workspace properties, appends an
immutable `POINTER_HISTORY` snapshot (`urn:sg:pointer-history:workspace:<encoded-workspace-id>:v<n>`)
with `previous_status`/`status`, base `target_commit_urn`, resulting
`promotion_path`, `author`, `recorded_at`, and temporal fields, and replays the
exact same transition idempotently with the previous `expected_version`
(`changed: false`). Legacy workspaces without status/version return an empty history and capture a
`baseline` v1 snapshot on idempotent creation replay or first transition (the
workspace summary still returns raw properties until transition materializes
`status`/`pointer_version`); replay validates the full history chain; stale or
conflicting transitions and missing/corrupted baselines fail 409; missing
workspaces fail 404
`WORKSPACE_NOT_FOUND`; invalid temporal values fail 400
`TIME_AWARE_TEMPORAL_INVALID`. Response: `{ workspace, pointer_version,
changed, history_entry }`. `GET /v1/time-aware/workspaces/{workspaceId}/history`
is anonymous/read-only and returns `{ workspace, pointer_version, history }`
sorted by `pointer_version` ascending with optional `valid_at`/
`transaction_as_of` filtering of snapshots and base-commit visibility (the
current workspace summary is returned even when its own current window is
outside the query). GC plan
blockers exclude explicit terminal `promoted`/`abandoned`/`expired` workspaces
(legacy workspaces without status, still-active workspaces whose expiry time
has passed but were not explicitly transitioned, and malformed/unknown
statuses still block GC fail-safe); closed workspaces remain visible in
lists/details/analysis.

`GET /v1/time-aware/refs/{refName}/history` is anonymous/read-only and returns
`{ ref, pointer_version, history }` sorted by `pointer_version` ascending
(`404 REF_NOT_FOUND` for a missing ref). Optional `valid_at`/
`transaction_as_of` filters apply to each history snapshot's temporal metadata
and target-commit visibility; the current ref summary is returned even when its
own current window is outside the query.

Manifest and GC job detail reads are deterministic and read-only:
`GET /v1/time-aware/manifests/{manifestId}` returns `{ manifest, blobs,
included_by_commits }` where blobs are resolved from `sg:containsBlob` and
commits from incoming `sg:includesManifest` edges (both sorted by URN; missing
manifest returns 404 `ARTIFACT_MANIFEST_NOT_FOUND`), and
`GET /v1/time-aware/gc-jobs/{jobId}` returns `{ gc_job, retention_roots }` where
roots are resolved from `sg:analyzesRetentionRoot` (sorted by URN; missing job
returns 404 `GC_JOB_NOT_FOUND`). GC job properties include durable `planned` /
`completed` state, latest `plan_only` execution evidence, and `execution_version`
(default 0 for legacy completed jobs). Each execution is an immutable
`GC_JOB_EXECUTION` node (`urn:sg:gc-job-execution:<encoded-job-id>:v<n>`, linked
from the job via `sg:hasGcExecution`) recording `job_id`/`job_urn`,
`execution_version`, `operation` (`execute`/`replan`), `execution_mode:
"plan_only"`, `author`, `recorded_at`, aggregate counts, and sorted
`root_summaries` (`retention_root_urn`, `candidate_blob_count`,
`protected_blob_count`, `blocker_count`). The GC job URN also uses an encoded
job-id segment (`urn:sg:gc-job:<encoded-job-id>`), with legacy raw `urn:sg:gc-job:<job-id>` lookups accepted for pre-existing jobs; execution versions are bounded to `10000`. `POST .../execute` commits
v1 with exact-property CAS on the job completion transition, storing a frozen
pending execution snapshot on the job before materializing the immutable node
and `sg:hasGcExecution` edge (replacing any uncommitted orphan allocation) and
clearing the pending snapshot; a failed node materialization remains
recoverable by re-execution/replanning, and re-execution validates and stays
idempotent on completed jobs. `POST /v1/time-aware/gc-jobs/{jobId}/replan`
(authenticated `time-aware:write`, audited) accepts strict `{ author,
expected_version }` (unknown fields rejected) for a completed job, recomputes
the plan-only snapshot, appends the next execution version, validates the
existing canonical execution chain (shape, counts, `root_summaries`,
operation/version rules including v2+ = `replan`) plus job latest execution
state, and replays the exact same transition idempotently (`changed: false`);
stale/conflicting/planned or corrupted-chain transitions fail 409
`GC_JOB_REPLAN_CONFLICT`, invalid payloads fail 400, missing jobs fail 404
`GC_JOB_NOT_FOUND`. Response: `{ gc_job, execution_version, changed,
execution_entry }`, with `gc_job` reflecting the committed transition snapshot.
`GET /v1/time-aware/gc-jobs/{jobId}/executions` is anonymous/read-only and
returns `{ gc_job, execution_version, executions }` sorted by execution version
ascending by validating the canonical committed chain `1..execution_version`
(independent of edge links and with a pending committed snapshot served
authoritatively instead of stale orphans); corrupted job identity/latest state
or missing/invalid execution snapshots fail closed with 409
`GC_JOB_EXECUTION_CONFLICT` (missing job 404 `GC_JOB_NOT_FOUND`). Guarded
physical blob reclamation extends this seam: `GET
/v1/time-aware/gc-jobs/{jobId}/reclamation-preview` returns deterministic
candidate blobs (excluding tombstoned `reclaimed_at` nodes), blocker and CAS
guard blockers across the time-aware and registry graphs, grace-period state,
byte totals, a SHA-256 `plan_digest`, and approval posture
(`approval_required`, `approval_mode` `none`/`latest`/`quorum`,
`approval_quorum`, qualifying sorted `approval_approvers`,
`approval_policy_id`, `approval_policy_version`, `approval_policy_sha256`,
`approval_require_signatures`, `approval_allowed_key_refs`,
`approval_satisfied`, and the latest `approval` decision summary or null;
signed approval summaries include `signature: { key_ref, algorithm,
signature, payload_sha256, verified }` plus optional `keyless: { identity,
issuer, bundle_sha256 }` for keyless approvals); already-reclaimed jobs
remain readable. GC jobs created with
`reclamation_approval_required: true` opt into an approval gate:
`POST /v1/time-aware/gc-jobs/{jobId}/reclamation-approvals` (authenticated
`time-aware:write`, audited) accepts strict `{ author, decision,
expected_execution_version, expected_plan_digest, note?, signature? }`
(`decision` is `approved` or `rejected`; `signature` is either strict
`{ key_ref, algorithm, signature }` or strict `{ keyless_bundle }`),
requires a completed approval-gated job, a current
reclaimable plan preview with matching execution version and plan digest, and
an approver distinct from the GC job author. Decisions are stored as immutable
versioned `GC_JOB_RECLAMATION_APPROVAL` records
(`urn:sg:gc-job-reclamation-approval:<encoded-job-id>:v<n>`) through a
crash-safe pending claim. A job created with only
`reclamation_approval_required: true` keeps legacy latest-decision mode
(`approval_mode: latest`, `approval_quorum: 1`): the latest decision supersedes
earlier ones, and exact latest-decision replay returns `changed:false`. A job
created with `reclamation_approval_required: true` and
`reclamation_approval_quorum: 1..10` uses per-approver quorum mode
(`approval_mode: quorum`): `approval_approvers` lists distinct approvers whose
most recent decision for the current execution version + plan digest is
`approved` (and who differ from the job author); a later rejection by that
approver removes their approval, quorum satisfaction requires at least
`approval_quorum` qualifying approvers, and exact replay of an approver's
current matching decision returns `changed:false` even when other approvers
have acted since. GC job creation can bind
`reclamation_approval_policy_id` to a named deployment policy from
`GC_RECLAMATION_APPROVAL_POLICIES` (`{"<policy-id>":{"quorum":1..10,
"description?":"..."}}`) or bind `reclamation_approval_policy_version` to a
registered policy package carrying `reclamation_approval` metadata; the
resolved quorum (and for policy packages the policy version, digest,
signature requirement, and allowed key refs) is snapshotted into job
properties. Unknown/deployment-policy ids or missing/unreadable/no-rule policy
packages fail 409 `GC_JOB_CREATE_CONFLICT`; policy binding cannot combine with
explicit quorum, `reclamation_approval_required=false`, another policy binding,
or a conflicting `reclamation_approval_require_signatures: false`. Per-job
`reclamation_approval_require_signatures: true` can require signatures on
direct or deployment-policy gates (and cannot be set without an approval
gate). When signatures are required, approvals must carry verified signature
evidence; missing signatures fail 409
`GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_REQUIRED`, untrusted/disallowed/bad
signatures fail 409 `GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID`, and reusing
another approver's signing key for the same plan fails 409
`GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_CONFLICT`. Clients sign the UTF-8 JCS
canonical JSON object `{ type: "signet.gc-reclamation-approval.v1", job_id,
author, decision, expected_execution_version, expected_plan_digest, note? }`
with a currently trusted key (`base64:` or `hex:` signature encoding) or
with a keyless/Fulcio sigstore bundle (`signature: { keyless_bundle }`)
verified against the configured `KEYLESS_*` trust policy (trusted roots,
allowed OIDC issuers/subjects, optional Rekor trust; live-clock certificate
validity required at submission, and tlog-carrying bundles fail closed when
Rekor trust is not configured). Stored approval records carry `signature:
{ key_ref, algorithm, signature, payload_sha256 }` for trusted-key approvals
or the same fields plus `keyless: { identity, issuer, bundle_sha256 }` for
keyless approvals; the canonical keyless bundle JSON is stored in the
time-aware CAS and the verified certificate identity is recorded as `key_ref`.
Preview/reclaim re-verify signatures (trusted-key historical rotation allowed
within key windows with revocation invalidating immediately; keyless bundles
re-verified from CAS anchored at the recorded approval time, never the wall
clock), enforce any policy `allowed_approver_key_refs` (matched against the
key ref or keyless identity), and require distinct signing keys/identities
across distinct qualifying quorum approvers. `registry-operator sign
gc-approval-keyless` performs the Fulcio signing flow and submits the
approval. Stale digest/version, self-approval,
non-opted jobs, and concurrent conflicts fail 409
`GC_JOB_RECLAMATION_CONFLICT`, non-eligible plans fail 409
`GC_RECLAMATION_BLOCKED`. Approvals become stale automatically when a replan
or partial/failed reclamation retry changes the preview digest or execution
version. `GET /v1/time-aware/gc-jobs/{jobId}/reclamation-approvals`
returns `{ gc_job, approval_version, approvals }` version-ascending (missing
jobs 404 `GC_JOB_NOT_FOUND`; corrupt history 409
`GC_JOB_RECLAMATION_CONFLICT`). `POST
/v1/time-aware/gc-jobs/{jobId}/reclaim` (authenticated
`time-aware:write`, audited) accepts strict `{ author,
expected_execution_version, expected_plan_digest, confirm_job_id }` (unknown
fields rejected; `confirm_job_id` must match the job id), requires a completed
job with elapsed grace period, zero plan blockers and zero CAS reference/WORM
guard blockers, and a fresh preview digest matching the request. It claims the
job via exact-property CAS with a frozen `pending_reclamation` snapshot,
deletes only candidate blob bytes through guarded `ArtifactStore.deleteBySha256`
(re-assessing references/locks immediately before each store delete; API
composition holds a shared `GraphWriteGate` exclusive slot around that
re-check and delete while all wrapped registry/time-aware graph mutations and
CAS puts acquire mutation slots, preventing overlapping writers; default
coordination is in-process, and opt-in `WRITE_GATE_LEASE_ENABLED=true` adds an
owner-checked SQL/D1 `write_gate_leases` exclusive lease with heartbeat renewal
so cooperating API processes/Worker isolates sharing one database serialize;
direct out-of-band writers and non-transactional backends still require
storage-level fencing),
marks blob nodes with `reclaimed_at`/`reclaimed_by`/`reclamation_urn`
tombstones, writes an immutable `GC_JOB_RECLAMATION` attempt record
(`urn:sg:gc-job-reclamation:<encoded-job-id>:v<n>`) with per-blob outcomes,
counts and bytes, and finalizes the job as terminal `reclaimed` only when all
candidates succeeded (`deleted`/`not_found`) or retryable `completed` with
`last_reclamation_status` on partial/failed attempts. Exact replay on a
reclaimed job returns `changed:false`; stale/version/concurrent conflicts fail
409 `GC_JOB_RECLAMATION_CONFLICT`, blocked plans/WORM/references fail 409
`GC_RECLAMATION_BLOCKED`, confirmation mismatch fails 400
`GC_RECLAMATION_CONFIRMATION_REQUIRED`, approval-gated reclaim without a
matching current `approved` decision (or when the reclaiming author equals the
approver or any qualifying approver) fails 409
`GC_RECLAMATION_APPROVAL_REQUIRED`, and execute/replan on a reclaimed job fail
409 `GC_JOB_RECLAIMED_CONFLICT`. `GET
/v1/time-aware/gc-jobs/{jobId}/reclamations` returns version-sorted immutable
attempts (missing job 404 `GC_JOB_NOT_FOUND`; corrupt history 409
`GC_JOB_RECLAMATION_CONFLICT`). Only candidate `ARTIFACT_BLOB` bytes are
deleted; commits, manifests, roots, execution/reclamation records, and other
graph metadata are retained. Read-only reclamation preview and attempt history
parity is exposed through MCP `registry.get_gc_job_reclamation_preview` and
`registry.list_gc_job_reclamations`, TS/Python SDK
`getGcJobReclamationPreview`/`get_gc_job_reclamation_preview` and
`listGcJobReclamations`/`list_gc_job_reclamations`, CLI
`registry-operator time-aware gc-jobs reclamation-preview|reclamations
--job-id <id>`, and the webapp `/retention` read-only panels; preview
approval posture fields are returned uniformly across those read surfaces.
Read-only approval decision history is exposed through MCP
`registry.list_gc_job_reclamation_approvals`, TS/Python SDK
`listGcJobReclamationApprovals`/`list_gc_job_reclamation_approvals`, CLI
`registry-operator time-aware gc-jobs reclamation-approvals --job-id <id>`,
and the webapp `/retention` approval-history panel. Approval decision
recording (`POST /v1/time-aware/gc-jobs/{jobId}/reclamation-approvals`) and
reclamation execution (`POST /v1/time-aware/gc-jobs/{jobId}/reclaim`) remain
API-only. A reusable cross-backend persistence/conformance pack covering this
flow across in-memory, JSON-file, D1/SQLite, live SPARQL, and serialized
write-gate compositions is documented in
[`docs/backend-validation-pack.md`](backend-validation-pack.md).

The time-aware read GETs listed above (`/commits`,
`/commits/{commitId}/diff`, `/commits/{commitId}/ancestry`,
`/commits/{commitId}/descendants`, `/commits/{commitId}/merge-base`, `/commits/{commitId}/range`, `/timeline`, `/refs`,
`/refs/{refName}/history`, `/tags`,
`/workspaces`, `/workspaces/{workspaceId}`,
`/workspaces/{workspaceId}/history`, `/manifests`,
`/manifests/{manifestId}`, `/manifests/{manifestId}/diff`,
`/retention-roots`, `/retention-roots/{rootId}/analysis`,
`/retention-roots/{rootId}/gc-plan`, `/gc-jobs`, `/gc-jobs/{jobId}`,
`/gc-jobs/{jobId}/executions`, `/gc-jobs/{jobId}/reclamation-preview`,
`/gc-jobs/{jobId}/reclamations`, and `/gc-jobs/{jobId}/reclamation-approvals`)
are exposed read-only through MCP `registry.list_commits`,
`registry.get_commit`, `registry.get_commit_diff`,
`registry.get_commit_ancestry`, `registry.get_commit_descendants`,
`registry.get_commit_merge_base`, `registry.get_commit_range`, `registry.get_pointer_timeline`,
`registry.list_refs`,
`registry.get_ref`, `registry.list_ref_history`, `registry.list_tags`,
`registry.get_tag`, `registry.list_workspaces`, `registry.get_workspace`,
`registry.list_workspace_history`, `registry.list_artifact_manifests`,
`registry.get_artifact_manifest`, `registry.get_artifact_manifest_diff`,
`registry.list_retention_roots`, `registry.analyze_retention_root`,
`registry.preview_gc_plan`, `registry.list_gc_jobs`,
`registry.get_gc_job`, `registry.list_gc_job_executions`,
`registry.get_gc_job_reclamation_preview`,
`registry.list_gc_job_reclamations`, and
`registry.list_gc_job_reclamation_approvals` (list,
commit/ref/tag/workspace-detail, analysis, and
GC-plan preview reads accept optional `valid_at`/`transaction_as_of` ISO-like
temporal filters; detail reads return 404 outside visibility; missing entities
return `COMMIT_NOT_FOUND`, `REF_NOT_FOUND`, `TAG_NOT_FOUND`,
`WORKSPACE_NOT_FOUND`, `RETENTION_ROOT_NOT_FOUND`,
`ARTIFACT_MANIFEST_NOT_FOUND`, or `GC_JOB_NOT_FOUND`, and corrupted GC
execution/reclamation state fails closed with
`GC_JOB_EXECUTION_CONFLICT`/`GC_JOB_RECLAMATION_CONFLICT`; MCP mirrors the API
`TIME_AWARE_*` graph/CAS configuration and exposes no writes, job execution,
approval recording, reclamation, or draft creation), TS/Python SDK time-aware
read methods (including `getCommitDiff`/`get_commit_diff`,
`getCommitAncestry`/`get_commit_ancestry`,
`getCommitDescendants`/`get_commit_descendants`,
`getCommitMergeBase`/`get_commit_merge_base`,
`getCommitRange`/`get_commit_range`,
`getPointerTimeline`/`get_pointer_timeline`,
`getArtifactManifestDiff`/`get_artifact_manifest_diff`,
`getRefHistory`/`get_ref_history`,
`getWorkspaceHistory`/`get_workspace_history`,
`getArtifactManifest`/`get_artifact_manifest`, `getGcJob`/`get_gc_job`,
`listGcJobExecutions`/`list_gc_job_executions`,
`getGcJobReclamationPreview`/`get_gc_job_reclamation_preview`,
`listGcJobReclamations`/`list_gc_job_reclamations`, and
`listGcJobReclamationApprovals`/`list_gc_job_reclamation_approvals`) plus
opt-in typed SDK write methods wrapping the API POST routes
(`createArtifactManifest`/`create_artifact_manifest`,
`createCommit`/`create_commit`,
`createRetentionRoot`/`create_retention_root`, `createRef`/`create_ref`,
`moveRef`/`move_ref`, `createTag`/`create_tag`,
`createWorkspace`/`create_workspace`,
`createDraftWorkspaceFromRef`/`create_draft_workspace_from_ref`,
`transitionWorkspace`/`transition_workspace`,
`expireDueWorkspaces`/`expire_due_workspaces`,
`createGcJob`/`create_gc_job`, `executeGcJob`/`execute_gc_job`,
`replanGcJob`/`replan_gc_job`,
`submitGcJobReclamationApproval`/`submit_gc_job_reclamation_approval`,
`reclaimGcJob`/`reclaim_gc_job`), anonymous CLI
`registry-operator time-aware ...` read subcommands (including `commits diff`,
`commits ancestry --commit-id <id> [--max-depth <1..25>] [--max-nodes <1..500>]`,
`commits descendants --commit-id <id> [--max-depth <1..25>] [--max-nodes <1..500>]`,
`commits merge-base --commit-id <id> --other-commit-id <id> [--max-depth <1..25>] [--max-nodes <1..500>]`,
`commits range --commit-id <id> --base-commit-id <id> [--max-depth <1..25>] [--max-nodes <1..500>]`,
`timeline get [--pointer-kind ref|workspace] [--pointer-name <name>] [--author <name>] [--since <iso>] [--until <iso>] [--valid-at <iso>] [--transaction-as-of <iso>] [--limit 1..200] [--offset >=0]`,
`manifests diff`, `refs history --ref-name <name>`,
`workspaces history --workspace-id <id>`, `manifests get --manifest-id <id>`,
`gc-jobs get --job-id <id>`, `gc-jobs executions --job-id <id>`,
`gc-jobs reclamation-preview --job-id <id>`,
`gc-jobs reclamations --job-id <id>`, and
`gc-jobs reclamation-approvals --job-id <id>`) plus opt-in CLI write actions
(`--file <json> --api-token <token>` for manifest/commit/retention-root/ref/
tag/workspace create, ref move, workspace draft/transition/expire-due, and GC
job create/execute/replan/reclamation-approval/reclaim), and the
anonymous read-only webapp page `/time-aware` (GET-only
commits/refs/tags/workspaces lists and exact detail records, including the
version-sorted ref pointer and workspace lifecycle history panels plus a
manifest-first commit diff panel with optional `base_commit_id` and a bounded
commit ancestry, descendants, merge-base, and range panels with optional shared `max_depth`
(1..25) / `max_nodes` (1..500) and optional `other_commit_id`/`base_commit_id` (≤500), plus a pointer activity timeline panel with optional `pointer_kind`
(`ref`/`workspace`), `pointer_name` (≤500), `author` (≤200), `since`/`until`
(ISO-like ≤100), `limit` (1..200), and `offset` (≥0); temporal filters are
forwarded to commit/ref/tag/workspace detail, diff, ancestry, descendants,
merge-base, range, and timeline reads; local validation for
`valid_at`/`transaction_as_of`/`since`/`until` ISO-like ≤100,
`max_depth`/`max_nodes`/`limit`/`offset` integer bounds,
`pointer_kind`, and
`commit_urn`/`base_commit_urn`/`commit_id`/`base_commit_id`/`other_commit_id`/`pointer_name`/
`author`/`ref_name`/`tag_name`/`workspace_id` length bounds with 400 and no
API call on invalid input;
fail-soft sections; no create, execute, or draft controls), and the anonymous
read-only webapp page `/retention` (GET-only manifests, exact manifest detail
plus a blob diff panel with optional `base_manifest_id`, retention roots, root
reachability analysis/GC plan preview, GC jobs, exact GC job detail, the
selected GC job's version-sorted execution history panel, read-only GC
reclamation preview, immutable reclamation attempt history, and immutable
reclamation approval decision history panels; optional
`valid_at`/`transaction_as_of` ISO-like ≤100 and
`root_id`/`manifest_id`/`base_manifest_id`/`gc_job_id` ≤500 validated locally
with 400 and no API call on invalid input; renders manifest
blobs/including commits/diff deltas, GC job retention roots, execution
snapshots, candidate/guard blockers, plan digest, grace state, reclamation
attempts, and approval decisions; fail-soft sections; no create, execute,
replan, approval recording, reclaim, delete, or draft controls). Authoring
creation (manifest, commit, retention root, ref, tag, workspace), execution,
replanning, approval recording, reclamation execution, ref-move,
workspace-transition, workspace-expiry-sweep, and draft routes
(`POST /v1/time-aware/*`) remain API-only writes (the opt-in SDK/CLI write
commands call those routes); MCP and the webapp remain read-only.

The anonymous read-only graph subgraph endpoint is
`GET /v1/graph/subgraph?root_urn=<urn>&depth=<1..5>` (default depth 3):
deterministic sorted nodes (`id`, `urn`, `entity_type`, `label`,
`properties`) and outbound edges (`id`, `from_urn`, `to_urn`, `predicate`,
`label`) rooted at `root_urn`. Operator-only webhook configuration/delivery, usage-feedback,
runtime de facto observation aggregate/state entities, and
TUF client-state custody entities (and their relation edges) are excluded from
the public projection. Missing or operator-only roots return 404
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
- `REVALIDATION_JOB_SCOPE_INVALID` — invalid revalidation job scope, ontology-impact target, or ontology fields on a queue scope (400)
- `REVALIDATION_JOB_MODE_INVALID` — invalid revalidation job mode (400)
- `REVALIDATION_JOB_ID_RESERVED` — manual revalidation job uses the reserved automatic `ontology-impact-` prefix (400; direct core calls; API schema returns `VALIDATION_ERROR`)
- `ONTOLOGY_IMPACT_NOT_EVALUATED` — ontology-impact job execution could not evaluate or pin a stable current impact snapshot (409; claim released back to planned)
- `TIME_AWARE_TEMPORAL_INVALID` — invalid time-aware commit/pointer temporal metadata content/size or window (400; wrong JSON types remain `VALIDATION_ERROR`)
- `REF_MOVE_CONFLICT` — ref move `expected_version` mismatch, concurrent advance, conflicting history transition, or conflicting legacy baseline (409)
- `REF_TARGET_COMMIT_NOT_FOUND` — ref create or move target commit does not exist (404)
- `TAG_TARGET_COMMIT_NOT_FOUND` / `WORKSPACE_BASE_COMMIT_NOT_FOUND` / `COMMIT_PARENT_NOT_FOUND` / `COMMIT_MANIFEST_NOT_FOUND` / `RETENTION_ROOT_COMMIT_NOT_FOUND` / `RETENTION_ROOT_BLOB_NOT_FOUND` — time-aware authoring create references a missing or wrong-type target (404)
- `WORKSPACE_EXPIRY_INVALID` — workspace `expires_at` is empty, over 100 chars, or not ISO-like (400)
- `WORKSPACE_EXPIRY_CONFLICT` — workspace expiry transition is missing a valid `expires_at` or the expiry time has not been reached (409)
- `GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_REQUIRED` — approval-gated job requires signed approval evidence but none was supplied (409)
- `GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID` — approval signature or keyless bundle is malformed, untrusted/expired/revoked, disallowed by the policy allowlist, or fails cryptographic verification (409)
- `GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_CONFLICT` — approval signing key or keyless identity is already bound to another approver for the same execution version + plan digest (409)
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
their first successful use. During a pepper rotation window,
`API_KEY_PREVIOUS_PEPPER` may hold the old pepper: verification accepts the
current pepper first and then the previous pepper, and a successful legacy or
previous-pepper match is transparently rehashed to the current pepper while
updating `last_used_at` (revoked/expired rows never authenticate or rehash).
`API_KEY_PREVIOUS_PEPPER` requires `API_KEY_PEPPER` and must differ from it.
The plaintext token (`agk_<key_id>_<secret>`) is returned once.

**Write scopes** are fine-grained per area: `skills:write`, `agents:write`,
`advisories:write`, `attestations:write`, `public-keys:write`,
`transparency-logs:write`, `time-aware:write`, `ontologies:write`,
`policies:write`, `webhooks:write`, `usage-feedback:write`,
`revalidation:write`, `de-facto:write`. A write requires the scope for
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
