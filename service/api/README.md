## `service/api` — Registry Programmatic API

This service is the **programmatic HTTP API** for the registry.

It is intended for:
- CICD pipelines
- GitHub Actions and scanners
- CLIs
- other machine-to-machine integrations

### Current status
- full lifecycle management plane for skills and agents: draft/validate/publish/promote/deprecate/certify/revoke/archive/review
- bounded revalidation/recertification jobs over queue scopes (`due`/`approaching`/`all`) or ontology-impact drift selection (`scope=ontology_impact` with required `ontology_kind` and optional `base_ontology_version`; certified `drift_detected` rows only, fail-closed claim release, no silent ontology rebind); accepted current-head ontology declarations auto-create or confirm a deterministic planned non-destructive ontology-impact revalidation job (returned in `auto_revalidation_job` and recorded with declaration origin/source provenance; reserved `ontology-impact-` job-id prefix); explicit execution and bounded scheduled drain (`POST /v1/revalidation-jobs/drain-planned-ontology-impact`) cover current-head automatic revalidate jobs only (full configured namespace span required under namespace enforcement; invalid current posture and concurrent conflicts handled fail-closed/skipped without false drain failures), while explicit `mode=recertify` remains opt-in; policy-controlled scheduled automatic recertification renewal is separately opt-in via `REVALIDATION_AUTO_RECERTIFY` (default false, strict boolean) and digest-verified policy `recertification_renewal.auto_renew` metadata, with deterministic UTC-day `auto-recertify-<date>` job creation (`POST /v1/revalidation-jobs/auto-recertify`) and current-window bounded drain (`POST /v1/revalidation-jobs/drain-planned-auto-recertify`) that fail closed on unreadable/stale policies and never partially renew
- certification state machine with deterministic draft rejection, supersession guards, and policy/ontology-bound certification
- policy packages (legacy JSON + authored W3C SHACL Turtle), dual ontology packages, semantic compile, de facto vocabulary queue, and human review workflow
- RFC 8785 (JCS) + RDFC-1.0 canonicalization with dual detached signatures and verification endpoints
- PROV-O provenance traversal and audit replay, plus the internal governance Merkle log with inclusion proofs and replay
- durable, non-destructive GC job execution seam
- API writes default to a persistent local graph adapter; SPARQL-backed graph backend is the optional lane
- write routes require authentication and are audited
- black-box e2e coverage exists for the public API surface
- local infra is wired; health endpoints are live; service boundaries are documented through `GET /v1`

### Useful test lanes

Run all of the following from:

```bash
cd signet/service/api
```

Persistent local transparency sample graph:

```bash
npm test -- tests/e2e/transparency-blackbox.test.ts
```

This lane seeds a realistic transparency sample graph over the real HTTP API, restarts the server against the same persistent `json_file` graph/object state, and verifies that the transparency log, verification, and timeline surfaces still read back correctly.

First-class operator path for the same sample graph:

```bash
cd signet/client/registry-cli
npm run dev -- seed transparency-sample --api-token "<api-token>"
```

This uses the operator CLI to seed the same trust-story shape through `service/api` and prints the resulting log, verification, and timeline payloads for human inspection.

Optional smaller proof-oriented report:

```bash
cd signet/client/registry-cli
npm run dev -- seed transparency-sample --api-token "<api-token>" --human-proof-report
```

Happy-path markdown skill trust proof:

```bash
npx vitest run tests/unit/skill-lifecycle.test.ts -t "shows a happy-path trust story for a markdown skill publication" --reporter=verbose
```

This lane proves that a markdown-backed skill publication can be trusted because:
- the publication envelope still matches the signed state
- the detached signature resolves a trusted public key
- cryptographic verification passes
- the transparency proof validates against the trusted transparency log/checkpoint model

Tamper-evident markdown skill trust failure:

```bash
npx vitest run tests/unit/skill-lifecycle.test.ts -t "shows tamper-evident failure for a signed markdown skill publication after state changes" --reporter=verbose
```

This lane proves the unhappy path by signing a published markdown-backed skill and then mutating the publication state afterward. The verification output then shows:
- `verification_status: signature_mismatch`
- `transparency_verification_status: mismatch`
- preserved signer/key/log/proof metadata so a human can still inspect who signed what, when, and through which trust path

Live Fuseki/SPARQL transparency sample graph:

```bash
ENABLE_LIVE_SPARQL_E2E=1 \
REGISTRY_SPARQL_QUERY_URL=http://127.0.0.1:3030/registry/sparql \
REGISTRY_SPARQL_UPDATE_URL=http://127.0.0.1:3030/registry/update \
REGISTRY_SPARQL_USERNAME=admin \
REGISTRY_SPARQL_PASSWORD=admin \
npx vitest run tests/e2e/api-sparql-live.test.ts --reporter=verbose
```

This env-gated lane reuses the realistic transparency sample graph against a real Fuseki/SPARQL backend instead of the local `json_file` graph backend.

### Get value fast

```bash
cd signet/service/api
npm install
npm run dev
```

Health check:

```bash
curl -s http://localhost:3100/healthz
```

Create a write API key:

```bash
cd signet/service/api
npm run create-api-key -- --owner-label "Jane Doe"
```

Use it as:

```bash
Authorization: Bearer <token>
```

### What this service owns
- CRUD-style registry operations and the full skills/agents lifecycle
  (draft → validate → publish → certify → deprecate/revoke/archive, with
  revalidate/recertify and sign-then-publish)
- machine-oriented endpoints over registry entities and workflows
- programmatic integration surface outside MCP harness use cases

### What this service does not own
- MCP transport and agent-tool protocol behavior
- warehouse query execution
- registry graph/CAS persistence internals

### Adjacent services
- `service/mcp`
  - tool-based agent access and MCP exposure
- `service/registry`
  - domain model, graph metadata, artifact storage, and ingestion seams

### Endpoints today

The authoritative, complete inventory is the generated OpenAPI spec
(`GET /v1/openapi.json`, Swagger UI at `/v1/docs`) and `docs/api-reference.md`.
The list below is the original bootstrap surface, kept for orientation; it
is not exhaustive — artifact bytes/retention, attestations, prepare-publication,
gate-hints, provenance/report signatures, revalidate/recertify, recertification
queue + revalidation jobs, events (+SSE), advisories, search, usage-signals,
api-keys, tasks, tags, policy simulate, de-facto analysis, governance-log
transparency-comparison, transparency reconcile/witness-coverage/gossip, and
graph/subgraph are all implemented and documented in the reference.

- `GET /healthz`
- `GET /readyz`
- `GET /v1`
- `GET /v1/openapi.json` (generated OpenAPI 3.1 spec)
- `GET /v1/docs` (Swagger UI)
- `GET /v1/agents`
- `GET /v1/agents/:agentKey`
- `GET /v1/agents/:agentKey/versions`
- `GET /v1/agents/:agentKey/versions/:version/publication-envelope`
- `GET /v1/agents/:agentKey/versions/:version/verification`
- `GET /v1/agents/:agentKey/active`
- `POST /v1/agents/:agentKey/versions/:version/signatures`
- `GET /v1/public-keys`
- `GET /v1/public-keys/:keyRef`
- `GET /v1/public-keys/trust-root-posture` (rotation posture + attention list)
- `POST /v1/public-keys` (rotation policy: algorithm/window validation, supersession chains, rotation evidence)
- `POST /v1/public-keys/:keyRef/revoke`
- `GET /v1/transparency-logs`
- `GET /v1/transparency-logs/:logId`
- `GET /v1/transparency-logs/:logId/verification`
- `POST /v1/transparency-logs`
- `POST /v1/transparency-logs/:logId/revoke`
- `POST /v1/transparency-logs/:logId/witnesses`
- `POST /v1/transparency-logs/:logId/witnesses/:witnessId/revoke`
- `POST /v1/transparency-logs/:logId/checkpoints`
- `POST /v1/transparency-logs/:logId/observations`
- `POST /v1/agents`
- `GET /v1/session`
- `GET /v1/skills`
- `GET /v1/skills/:skillKey`
- `POST /v1/skills`
- `GET /v1/skills/:skillKey/versions`
- `GET /v1/skills/:skillKey/versions/:version`
- `GET /v1/skills/:skillKey/versions/:version/publication-envelope`
- `GET /v1/skills/:skillKey/versions/:version/verification`
- `GET /v1/skills/:skillKey/active`
- `POST /v1/skills/:skillKey/drafts`
- `POST /v1/skills/:skillKey/versions/:version/signatures`
- `POST /v1/skills/:skillKey/versions/:version/validate`
- `POST /v1/skills/:skillKey/versions/:version/publish`
- `POST /v1/skills/:skillKey/versions/:version/promote`
- `POST /v1/skills/:skillKey/versions/:version/deprecate`
- `POST /v1/skills/:skillKey/versions/:version/certify`
- `POST /v1/skills/:skillKey/versions/:version/revoke`
- `POST /v1/skills/:skillKey/versions/:version/archive`
- `POST /v1/skills/:skillKey/versions/:version/review`
- `GET /v1/skills/:skillKey/versions/:version/provenance`
- `GET /v1/agents/:agentKey/versions/:version/provenance`
- `POST /v1/agents/:agentKey/drafts`
- `POST /v1/agents/:agentKey/versions/:version/validate`
- `POST /v1/agents/:agentKey/versions/:version/publish`
- `POST /v1/agents/:agentKey/versions/:version/promote`
- `POST /v1/agents/:agentKey/versions/:version/deprecate`
- `POST /v1/agents/:agentKey/versions/:version/certify`
- `POST /v1/agents/:agentKey/versions/:version/revoke`
- `POST /v1/agents/:agentKey/versions/:version/archive`
- `POST /v1/agents/:agentKey/versions/:version/review`
- `GET /v1/policy-packages`
- `GET /v1/policy-packages/:policyVersion`
- `POST /v1/policy-packages`
- `GET /v1/ontology-packages`
- `GET /v1/ontology-packages/:ontologyVersion`
- `POST /v1/ontology-packages`
- `POST /v1/compile/skill`
- `GET /v1/de-facto-terms`
- `POST /v1/de-facto-terms/:term/review`
- `GET /v1/reviews/pending`
- `GET /v1/governance-log`
- `GET /v1/governance-log/proofs/:leafIndex`
- `GET /v1/governance-log/replay`
- `POST /v1/time-aware/gc-jobs`
- `POST /v1/time-aware/gc-jobs/:jobId/execute`
- `POST /v1/time-aware/gc-jobs/:jobId/replan`
- `POST /v1/time-aware/gc-jobs/:jobId/reclaim`
- `POST /v1/time-aware/gc-jobs/:jobId/reclamation-approvals`
- `GET /v1/time-aware/commits`
- `POST /v1/time-aware/commits`
- `GET /v1/time-aware/commits/:commitId`
- `GET /v1/time-aware/refs`
- `POST /v1/time-aware/refs`
- `GET /v1/time-aware/refs/:refName`
- `GET /v1/time-aware/refs/:refName/history`
- `POST /v1/time-aware/refs/:refName/move`
- `GET /v1/time-aware/tags`
- `POST /v1/time-aware/tags`
- `GET /v1/time-aware/tags/:tagName`
- `GET /v1/time-aware/workspaces`
- `POST /v1/time-aware/workspaces`
- `GET /v1/time-aware/workspaces/:workspaceId`
- `GET /v1/time-aware/workspaces/:workspaceId/history`
- `POST /v1/time-aware/workspaces/:workspaceId/transition`
- `GET /v1/time-aware/manifests`
- `POST /v1/time-aware/manifests`
- `GET /v1/time-aware/manifests/:manifestId`
- `GET /v1/time-aware/retention-roots`
- `POST /v1/time-aware/retention-roots`
- `GET /v1/time-aware/retention-roots/:rootId/analysis`
- `GET /v1/time-aware/retention-roots/:rootId/gc-plan`
- `GET /v1/time-aware/gc-jobs`
- `GET /v1/time-aware/gc-jobs/:jobId`
- `GET /v1/time-aware/gc-jobs/:jobId/executions`
- `GET /v1/time-aware/gc-jobs/:jobId/reclamation-preview`
- `GET /v1/time-aware/gc-jobs/:jobId/reclamations`
- `GET /v1/time-aware/gc-jobs/:jobId/reclamation-approvals`
- `POST /v1/time-aware/refs/:refName/workspaces/:workspaceId/draft`

### Current write trust boundary
Protected write routes today:
- `POST /v1/agents`
- `POST /v1/agents/:agentKey/versions/:version/signatures`
- `POST /v1/public-keys`
- `POST /v1/public-keys/:keyRef/revoke`
- `POST /v1/skills`
- `POST /v1/transparency-logs`
- `POST /v1/transparency-logs/:logId/revoke`
- `POST /v1/transparency-logs/:logId/witnesses`
- `POST /v1/transparency-logs/:logId/witnesses/:witnessId/revoke`
- `POST /v1/transparency-logs/:logId/checkpoints`
- `POST /v1/transparency-logs/:logId/observations`
- `POST /v1/skills/:skillKey/drafts`
- `POST /v1/skills/:skillKey/versions/:version/signatures`
- `POST /v1/skills/:skillKey/versions/:version/validate`
- `POST /v1/skills/:skillKey/versions/:version/publish`
- `POST /v1/skills/:skillKey/versions/:version/promote`
- `POST /v1/skills/:skillKey/versions/:version/deprecate`
- `POST /v1/skills/:skillKey/versions/:version/certify`
- `POST /v1/skills/:skillKey/versions/:version/revoke`
- `POST /v1/skills/:skillKey/versions/:version/archive`
- `POST /v1/skills/:skillKey/versions/:version/review`
- `POST /v1/agents/:agentKey/drafts`
- `POST /v1/agents/:agentKey/versions/:version/validate`
- `POST /v1/agents/:agentKey/versions/:version/publish`
- `POST /v1/agents/:agentKey/versions/:version/promote`
- `POST /v1/agents/:agentKey/versions/:version/deprecate`
- `POST /v1/agents/:agentKey/versions/:version/certify`
- `POST /v1/agents/:agentKey/versions/:version/revoke`
- `POST /v1/agents/:agentKey/versions/:version/archive`
- `POST /v1/agents/:agentKey/versions/:version/review`
- `POST /v1/policy-packages`
- `POST /v1/ontology-packages`
- `POST /v1/compile/skill`
- `POST /v1/de-facto-terms/:term/review`
- `POST /v1/time-aware/gc-jobs`
- `POST /v1/time-aware/gc-jobs/:jobId/execute`
- `POST /v1/time-aware/gc-jobs/:jobId/replan`
- `POST /v1/time-aware/gc-jobs/:jobId/reclaim`
- `POST /v1/time-aware/gc-jobs/:jobId/reclamation-approvals`
- `POST /v1/time-aware/manifests`
- `POST /v1/time-aware/commits`
- `POST /v1/time-aware/retention-roots`
- `POST /v1/time-aware/refs`
- `POST /v1/time-aware/tags`
- `POST /v1/time-aware/workspaces`
- `POST /v1/time-aware/refs/:refName/move`
- `POST /v1/time-aware/refs/:refName/workspaces/:workspaceId/draft`

Current guarantees:
- missing/invalid bearer tokens are denied and audited
- successful writes are audited
- validation/conflict/not-found write failures are audited
- nested lifecycle and time-aware write routes are protected by the same write-auth middleware as top-level create routes
- governance routes (policy packages, ontology packages, semantic compilation, de-facto term review) are protected by the same write-auth middleware; API keys need the matching fine-grained scope (`policies:write`, `ontologies:write`, `skills:write`) and scope enforcement defaults to `enforce` (`SCOPE_ENFORCEMENT=warn` is a compat opt-in)

Current auth modes:
- `AUTH_MODE=api_key`
- `AUTH_MODE=okta`
- `AUTH_MODE=dual`

Session validation endpoint:
- `GET /v1/session`
- requires the same bearer token that would be used on protected writes
- returns the resolved principal plus the current API auth mode
- used by `service/webapp/knowledge-manager` to align browser sessions to the real `service/api` auth boundary

### Current `agents` slice
This first slice is intentionally narrow:
- list agents
- get a single agent by `agent_key`
- create agent metadata in the persistent local graph adapter by default
- optionally attach an artifact and persist it into the registry CAS
- optionally attach skill references by `skill_key` or `skill_urn`
- validate that referenced skills already exist
- treat repeated identical create requests as idempotent

Current create payload:

```json
{
  "agent_key": "cursor:cyborg",
  "harness_name": "cursor",
  "display_name": "Cyborg",
  "description": "A programmatic registry agent.",
  "source_path": "service/mcp/agent/cyborg/cursor/AGENTS.md",
  "artifact": {
    "content": "# Agent file\\n\\nhello",
    "encoding": "utf8",
    "media_type": "text/markdown",
    "original_path": "service/mcp/agent/cyborg/cursor/AGENTS.md"
  },
  "skill_refs": [
    { "skill_key": "skill:repo-move-reference-repair" },
    { "skill_urn": "urn:sg:skill:skill:local-infra-bootstrap" }
  ]
}
```

Current limitations:
- graph storage now defaults to a shared persistent local JSON graph file under `data/registry/graph/registry-state.json`
- attached artifact bytes are persisted into the filesystem CAS under `data/registry/objects/`
- attached skills are currently graph-link semantics only; this slice does not create skill artifacts
- write auth and audit are in place; fine-grained authorization policy is still limited
- no multipart/binary upload flow yet; current artifact attachment is request-body content based

Bootstrap recommendation:
- seed skills first
- then create agents with `skill_refs`
- agent create returns `SKILL_NOT_FOUND` when referenced skills do not already exist
- the current operator-friendly wrapper for this flow now lives under `client/registry-cli`

### Current `skills` slice
This mirrored slice supports:
- list skills
- get a single skill by `skill_key`
- create skill metadata in the persistent local graph adapter
- optionally attach a skill artifact and persist it into the registry CAS
- treat repeated identical create requests as idempotent

Bootstrap recommendation:
- use `POST /v1/skills/:skillKey/drafts` for lifecycle-aware first-use seeding
- then move the created version through `validate`, `publish`, and optional `certify`
- use `POST /v1/skills` only when you explicitly want logical skill metadata without an initial version transition
- the operator CLI now supports richer bootstrap packs with profile-based selection on top of this API surface

### Lifecycle management-plane slice
The full lifecycle management plane is implemented for skills and agents with parity.

Current operations:
- create draft version
- validate version (deterministic graph-shape + policy + ontology checks; failures transition to `rejected`)
- publish version
- promote version to active
- deprecate version
- certify version (bound to policy and ontology versions, optional expiry)
- revoke version
- archive version
- review version (human approve/reject, policy-gated)
- resolve active version

Current lifecycle backing concepts:
- `SKILL_VERSION` / `AGENT_VERSION`
- `TASK`
- `PROV_AGENT` and PROV-O provenance edges
- optional lineage metadata on draft creation
- `capability_claims` and ontology binding on drafts

### Time-aware management-plane slice
The first time-aware management-plane slice is now implemented.

Current scope:
- author artifact manifests (inline UTF-8/base64 blobs persisted to CAS), commits (referenced parents/manifests and optional temporal metadata), retention roots (referenced commits/blobs), and refs/tags/workspaces through API-only `POST` routes with strict bounded contracts, idempotent replay/conflict detection, temporal validation, and referenced-target existence checks (opt-in TS/Python SDK and CLI write commands wrap the same API routes; MCP/webapp remain read-only)
- list commits
- get commit details with parents, children, refs, tags, workspaces, manifests, and blobs
- read manifest-first commit and manifest blob diffs (`GET /v1/time-aware/commits/:commitId/diff` and `GET /v1/time-aware/manifests/:manifestId/diff`): deterministic added/removed/changed/unchanged deltas, single-parent/empty-baseline defaults, explicit merge base required, blob changes paired by `original_path`
- sweep due active workspaces in deterministic bounded order (`POST /v1/time-aware/workspaces/expire-due`, `time-aware:write`, audited, limit 1..200 default 50) with append-only expiry history and skipped/conflict reporting; opt-in Helm `workspaceExpiry` CronJob and Cloudflare `WORKSPACE_EXPIRY_ENABLED`/`WORKSPACE_EXPIRY_LIMIT` scheduled lanes
- list refs
- get ref details and filter refs by target commit and optional pointer temporal metadata
- move a ref with optimistic `expected_version`, replacing its target edge and appending immutable `POINTER_HISTORY` snapshots (idempotent replay; legacy baseline capture; API-only `time-aware:write`)
- read version-sorted ref pointer history with optional temporal filters
- list tags
- get tag details and filter tags by target commit and optional pointer temporal metadata
- list workspaces
- get workspace details and filter workspaces by base commit and optional pointer temporal metadata
- transition workspace lifecycle status (`active`/`promoted`/`abandoned`/`expired`) with optimistic `expected_version`, CAS node advancement, expiry-guarded `expired` transitions, and append-only `POINTER_HISTORY` snapshots (idempotent replay; legacy baseline capture; API-only `time-aware:write`)
- read version-sorted workspace lifecycle history with optional temporal filters
- list artifact manifests and get manifest details (contained blobs and including commits)
- list retention roots
- analyze a retention root across direct and inherited commit retention plus commit-linked manifests/blobs
- preview a read-only GC plan from a retention root
- list GC jobs and get GC job details (linked retention roots and plan-only execution state)
- execute GC jobs with immutable versioned plan-only execution snapshots, replan completed jobs with optimistic execution versions, and explicitly reclaim eligible candidate blob bytes through guarded preview/reclaim/reclamation-history APIs (metadata nodes retained as tombstones)
- read version-sorted GC job execution history with per-root summaries
- create a draft workspace from a ref

Temporal query operators now supported on commit- and pointer-backed time-aware reads:
- `valid_at=<iso-datetime>`
- `transaction_as_of=<iso-datetime>`

REF, TAG, WORKSPACE, and COMMIT nodes support optional first-class temporal
metadata `transaction_time`, `valid_from`, and `valid_to` (ISO-like, at most
100 characters; `valid_from < valid_to` when both are present; invalid content
or windows return `TIME_AWARE_TEMPORAL_INVALID`). `POST
/v1/time-aware/commits`, `/refs`, `/tags`, `/workspaces`, and
`/v1/time-aware/refs/:refName/workspaces/:workspaceId/draft` accept these
optional fields.

Current behavior:
- `POST /v1/time-aware/manifests` (`{ manifest_id, author, artifact_blobs }`), `/commits` (`{ commit_id, author, message, parent_commit_urns?, manifest_urns?, ontology_version?, validation_rules_version?, transaction_time?, valid_from?, valid_to? }`), `/retention-roots` (`{ root_id, root_kind, description?, commit_urns?, blob_urns? }`), `/refs` (`{ ref_name, commit_urn, author, temporal? }`), `/tags` (`{ tag_name, commit_urn, author, immutable_reason?, temporal? }`), and `/workspaces` (`{ workspace_id, base_commit_urn, owner, expires_at?, promotion_path?, temporal? }`) require `time-aware:write`, are audited on allow/deny paths, reject unknown fields with 400 `VALIDATION_ERROR`, and return `{ <resource>, created }` with 201 on create / 200 on exact idempotent replay or 409 `<RESOURCE>_CREATE_CONFLICT` when the id/name exists with different state. Manifest bodies allow 1..100 blobs (content <=1,000,000 characters, valid base64 when `encoding: "base64"`) and persist blobs before linking `sg:containsBlob`; manifest/commit/retention-root replay is edge-aware (contained blob URN set, parent/manifest sets, kept commit/blob sets). Commits validate temporal metadata (`TIME_AWARE_TEMPORAL_INVALID`) and referenced parents/manifests (`404 COMMIT_PARENT_NOT_FOUND`/`COMMIT_MANIFEST_NOT_FOUND`); retention roots require existing commits/blobs (`404 RETENTION_ROOT_COMMIT_NOT_FOUND`/`RETENTION_ROOT_BLOB_NOT_FOUND`); refs/tags/workspaces require an existing target/base commit (`404 REF_TARGET_COMMIT_NOT_FOUND`/`TAG_TARGET_COMMIT_NOT_FOUND`/`WORKSPACE_BASE_COMMIT_NOT_FOUND`), workspace `expires_at` must be ISO-like ≤100 (`400 WORKSPACE_EXPIRY_INVALID`; also enforced for draft workspaces), and new refs/workspaces append v1 `POINTER_HISTORY` `create` snapshots. Authored records flow through the existing read APIs without client changes; these create writes remain API-only.
- `GET /v1/time-aware/commits` supports temporal filtering
- `GET /v1/time-aware/commits/:commitId` can resolve commit details as of a transaction/valid-time query and returns `404` when the commit is not visible under that query; linked pointers honor pointer temporal metadata
- `GET /v1/time-aware/commits/:commitId/diff` returns `{ commit, base_commit, manifests: { added, removed, changed, unchanged }, blobs: { added, removed, changed, unchanged } }` with deterministic URN sorting; optional `base_commit_id` selects the baseline, omitted base uses the single parent (root commits diff against an empty baseline) and merge commits require an explicit base (`400 COMMIT_DIFF_BASE_REQUIRED`); optional `valid_at`/`transaction_as_of` filters target/base visibility; missing target/base return `404 COMMIT_NOT_FOUND`/`COMMIT_BASE_NOT_FOUND`; blob changes sharing `original_path` are paired into `changed: [{ original_path, before, after }]`; manifests are immutable and paired into `changed` only for same-`manifest_id` records with differing URNs
- `GET /v1/time-aware/manifests/:manifestId/diff` returns `{ manifest, base_manifest, blobs }` using the same deterministic blob-delta shape; optional `base_manifest_id` defaults to an empty baseline; missing target/base return `404 ARTIFACT_MANIFEST_NOT_FOUND`/`ARTIFACT_MANIFEST_BASE_NOT_FOUND`
- `GET /v1/time-aware/commits/:commitId/ancestry` returns `{ commit, max_depth, max_nodes, truncated, ancestors: [{ commit, depth }], parent_edges: [{ commit_urn, parent_commit_urn }] }` with deterministic breadth-first traversal of `sg:parentCommit` in URN order; optional `max_depth` (1..25, default 10), `max_nodes` (1..500, default 200), and `valid_at`/`transaction_as_of` filters hide the focus commit (`404 COMMIT_NOT_FOUND`) and ancestors, while `truncated` reports matching parents outside the bounds; invalid bounds/temporal values return `400 VALIDATION_ERROR`
- `GET /v1/time-aware/commits/:commitId/descendants` returns `{ commit, max_depth, max_nodes, truncated, descendants: [{ commit, depth }], child_edges: [{ parent_commit_urn, child_commit_urn }] }` with deterministic breadth-first reverse traversal of `sg:parentCommit` in URN order; optional `max_depth` (1..25, default 10), `max_nodes` (1..500, default 200), and `valid_at`/`transaction_as_of` filters hide the focus commit (`404 COMMIT_NOT_FOUND`) and descendants, while `truncated` reports matching children outside the bounds; invalid bounds/temporal values return `400 VALIDATION_ERROR`
- `GET /v1/time-aware/commits/:commitId/merge-base` requires `other_commit_id` and returns `{ commit, other_commit, max_depth, max_nodes, truncated, merge_bases: [{ commit, depth_from_commit, depth_from_other }] }` with deterministic bounded breadth-first lowest common ancestors; optional `max_depth` (1..25, default 10), `max_nodes` (1..500, default 200), and `valid_at`/`transaction_as_of` filters hide focus (`404 COMMIT_NOT_FOUND`) and other (`404 COMMIT_BASE_NOT_FOUND`) commits; `truncated` reports ancestors outside the bounds and invalid parameters return `400 VALIDATION_ERROR`
- `GET /v1/time-aware/commits/:commitId/range` requires `base_commit_id` and returns `{ commit, base_commit, max_depth, max_nodes, truncated, commits: [{ commit, depth }] }` with deterministic breadth-first commits reachable from the focus commit excluding the base commit and its reachable ancestors; optional `max_depth` (1..25, default 10), `max_nodes` (1..500, default 200), and `valid_at`/`transaction_as_of` filters hide focus (`404 COMMIT_NOT_FOUND`) and base (`404 COMMIT_BASE_NOT_FOUND`) commits; `truncated` reports either bounded traversal hitting its bounds and invalid parameters return `400 VALIDATION_ERROR`
- `GET /v1/time-aware/timeline` returns `{ entries, total, limit, offset, has_more }` over immutable ref/workspace `POINTER_HISTORY` records ordered newest-first by `recorded_at` (ties by entry URN); each entry carries `pointer_kind` (`ref`/`workspace`), `pointer_name`, `pointer_urn`, `pointer_version`, `operation`, `author`, `recorded_at`, target/previous commit URNs, `status`/`previous_status`, and `history_entry`; optional exact `pointer_kind`/`pointer_name`/`author`, inclusive `recorded_at` `since`/`until`, `valid_at`/`transaction_as_of` visibility filters (pointer and target commit visibility), `limit` (1..200, default 50), and `offset` (>=0, default 0); malformed records and hidden entries are omitted and invalid queries return `400 VALIDATION_ERROR`
- `GET /v1/time-aware/refs`, `/refs/:refName`, `/tags`, `/tags/:tagName`, `/workspaces`, and `/workspaces/:workspaceId` support optional temporal filters requiring both pointer and target/base commit visibility; hidden detail reads return `404` and detail parents are filtered by the query
- `POST /v1/time-aware/refs/:refName/move` requires `time-aware:write`, guards ref advancement with a conditional exact-properties compare-and-swap and optimistic `expected_version`, appends immutable `POINTER_HISTORY` snapshots (`urn:sg:pointer-history:ref:<encoded-ref-name>:v<n>`, `sg:hasPointerHistory`), reconciles target/history edges to the current pointer version, validates/re-links a legacy baseline snapshot, and replays the exact same move idempotently with the previous `expected_version` (`moved:false`); stale replays after a newer move or conflicting transitions fail 409. `GET /v1/time-aware/refs/:refName/history` returns version-sorted snapshots with optional temporal filtering of snapshot metadata and target commit visibility
- `GET /v1/time-aware/retention-roots/:rootId/analysis` applies temporal filtering before ancestry/manifests/blob reachability are expanded and honors pointer temporal metadata in pointer sets
- `POST /v1/time-aware/workspaces/expire-due` requires `time-aware:write`, is audited, and accepts strict `{ author, as_of?, limit? }` (`limit` 1..200, default 50); it scans active workspaces with a valid `expires_at <= as_of` (default now), orders by expiry then URN, transitions at most `limit` to terminal `expired` with append-only history snapshots, skips malformed/conflicting/terminal candidates with explicit codes, and returns `{ as_of, limit, scanned_count, due_count, expired_count, skipped_count, has_more, expired, skipped }` (`as_of` ISO-like ≤100 or `400 TIME_AWARE_TEMPORAL_INVALID`); second runs are no-ops
- `POST /v1/time-aware/workspaces/:workspaceId/transition` requires `time-aware:write`, validates `active`→`promoted`/`abandoned`/`expired` transitions with optimistic `expected_version`, appends immutable `POINTER_HISTORY` snapshots (`urn:sg:pointer-history:workspace:<encoded-workspace-id>:v<n>`, `sg:hasPointerHistory`) including previous/resulting status, promotion path, base commit, author, temporal window, and idempotent replay (`changed:false`); `expired` requires a valid `expires_at` that has elapsed (`409 WORKSPACE_EXPIRY_CONFLICT` otherwise; exact replay remains idempotent) and `expires_at` validation on create/draft rejects malformed values with `400 WORKSPACE_EXPIRY_INVALID`; legacy workspaces capture a `baseline` v1 snapshot on first transition; terminal/stale/conflicting transitions fail 409 `WORKSPACE_LIFECYCLE_CONFLICT`; `GET /v1/time-aware/workspaces/:workspaceId/history` returns version-sorted snapshots with optional temporal filtering
- `POST /v1/time-aware/gc-jobs/:jobId/execute` advances a planned job with CAS semantics using a frozen pending snapshot, materializes the immutable `GC_JOB_EXECUTION` v1 snapshot (`urn:sg:gc-job-execution:<encoded-job-id>:v1`, `sg:hasGcExecution`) with plan-only counts and per-root summaries, heals pending materialization on retry, validates completed state, and stays idempotent on re-execution (corrupt completed state fails 409 `GC_JOB_EXECUTE_CONFLICT`)
- `POST /v1/time-aware/gc-jobs/:jobId/replan` requires `time-aware:write`, a completed job, and optimistic `expected_version` (legacy completed jobs default to 0; unknown body fields are rejected), recomputes the plan-only snapshot, appends immutable execution versions, validates the existing execution chain and job latest execution state, replays exactly idempotently (`changed:false`), and fails stale/terminal/conflicting/planned/corrupted-chain requests with 409 `GC_JOB_REPLAN_CONFLICT`; failed node materialization is recovered from the frozen pending snapshot; no bytes are deleted or reclaimed
- `GET /v1/time-aware/gc-jobs/:jobId/executions` returns `{ gc_job, execution_version, executions }` sorted by execution version ascending by validating the canonical chain `1..execution_version` (missing jobs 404 `GC_JOB_NOT_FOUND`; corrupted job identity/latest state or missing/invalid snapshots 409 `GC_JOB_EXECUTION_CONFLICT`)
- `GET /v1/time-aware/gc-jobs/:jobId/reclamation-preview` is anonymous/read-only and returns deterministic candidate blobs, byte totals, plan blockers, Slice-1 guard blockers, grace-period state, approval posture (`approval_required`, `approval_mode` `none`/`latest`/`quorum`, `approval_quorum`, qualifying sorted `approval_approvers`, `approval_policy_id`, `approval_policy_version`, `approval_policy_sha256`, `approval_require_signatures`, `approval_allowed_key_refs`, `approval_satisfied`, latest `approval` decision summary or null including optional `signature: { key_ref, algorithm, signature, payload_sha256, verified }` plus optional keyless `{ identity, issuer, bundle_sha256 }`), and a SHA-256 plan digest; already-reclaimed blob tombstones are excluded from candidates
- `POST /v1/time-aware/gc-jobs/:jobId/reclamation-approvals` requires `time-aware:write`, audited, strict body `{ author, decision, expected_execution_version, expected_plan_digest, note?, signature? }` (`decision` is `approved` or `rejected`; `signature` is either strict `{ key_ref, algorithm, signature }` or strict `{ keyless_bundle }`), requires a completed approval-gated job, a currently reclaimable matching preview, and an approver distinct from the GC job author; records an immutable `GC_JOB_RECLAMATION_APPROVAL` decision (`urn:sg:gc-job-reclamation-approval:<encoded-job-id>:v<n>`) through a crash-safe pending claim and updates the latest approval pointer; exact replay returns `changed:false` (latest decision in legacy mode, or that approver's latest matching decision in quorum mode); stale digest/version, self-approval, non-opted jobs, and concurrent conflicts return 409 `GC_JOB_RECLAMATION_CONFLICT`; blocked/ineligible plans return 409 `GC_RECLAMATION_BLOCKED`; replan or partial/failed reclamation changes the plan digest/execution version and invalidates stale approvals. Required signatures reject unsigned approvals with 409 `GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_REQUIRED`, invalid/untrusted/disallowed/failed signatures with 409 `GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID`, and cross-approver signing-key reuse for the same plan with 409 `GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_CONFLICT`; clients sign the UTF-8 JCS canonical JSON `{ type: "signet.gc-reclamation-approval.v1", job_id, author, decision, expected_execution_version, expected_plan_digest, note? }` with either a trusted key or a keyless/Fulcio sigstore bundle (same `KEYLESS_*` trust policy; live-clock certificate validity at submission; tlog-carrying bundles require Rekor trust); keyless bundles are stored as canonical JSON in the time-aware CAS with `signature.keyless: { identity, issuer, bundle_sha256 }`, the verified identity is recorded as `key_ref` and checked against `allowed_approver_key_refs`, and stored records carry `signature: { key_ref, algorithm, signature, payload_sha256 }` (plus keyless metadata), verified at submission and re-verified on preview/reclaim (trusted-key historical key windows allowed; revocation invalidates; keyless bundles re-verified from CAS anchored at the recorded approval time; distinct signer keys/identities required across quorum approvers). `registry-operator sign gc-approval-keyless` performs the Fulcio signing flow and submits the approval. `POST /v1/time-aware/gc-jobs` accepts `reclamation_approval_required: true` (legacy latest-decision mode), `reclamation_approval_quorum: 1..10` (distinct-approver quorum requiring `reclamation_approval_required: true`), `reclamation_approval_policy_id` referencing a boot-validated policy from `GC_RECLAMATION_APPROVAL_POLICIES` JSON config, or `reclamation_approval_policy_version` referencing a registered policy package's `reclamation_approval` rule (quorum, signature requirement, allowed signer key refs, policy version/digest snapshotted; missing/no-rule/unreadable packages conflict; cannot combine policy bindings or explicit quorum or `reclamation_approval_required=false`), plus optional per-job `reclamation_approval_require_signatures: true` (requires an approval gate; conflicts with a non-signature policy package rule when explicitly false)
- `GET /v1/time-aware/gc-jobs/:jobId/reclamation-approvals` is anonymous/read-only and returns `{ gc_job, approval_version, approvals }` sorted by approval version ascending (missing jobs 404 `GC_JOB_NOT_FOUND`; corrupt records 409 `GC_JOB_RECLAMATION_CONFLICT`)
- `POST /v1/time-aware/gc-jobs/:jobId/reclaim` requires `time-aware:write`, audited, strict body `{ author, expected_execution_version, expected_plan_digest, confirm_job_id }` (`confirm_job_id` must match the job id; unknown fields rejected), requires a completed job with elapsed grace period, zero plan blockers, and zero CAS reference/WORM guard blockers, verifies the fresh preview digest, enforces the optional approval gate (legacy latest-decision mode or distinct-approver quorum: all qualifying approvers must match current execution version + plan digest, differ from the job author, differ from the reclaiming author, and pass signature/allowlist re-verification when signatures are required; otherwise 409 `GC_RECLAMATION_APPROVAL_REQUIRED`), claims the job via CAS with a frozen pending reclamation snapshot, holds the API composition root's shared `GraphWriteGate` exclusive slot around guarded reference/WORM re-check and blob deletion (wrapped registry/time-aware graph mutations and CAS puts serialize against it in-process; opt-in `WRITE_GATE_LEASE_ENABLED=true` adds an owner-checked SQL/D1 `write_gate_leases` exclusive lease with heartbeat renewal so cooperating API processes/Worker isolates sharing one database serialize, while direct out-of-band writers and non-transactional storage still need storage-level fencing), deletes only candidate blob bytes through the guarded store primitive, marks blob nodes with `reclaimed_at`/`reclaimed_by`/`reclamation_urn` tombstones, records an immutable `GC_JOB_RECLAMATION` attempt (`urn:sg:gc-job-reclamation:<encoded-job-id>:v<n>`), and finalizes the job as terminal `reclaimed` on full success or retryable `completed` with `last_reclamation_status` on partial/failed attempts; exact replay on a reclaimed job returns `changed:false`, stale/version/concurrent conflicts return 409 `GC_JOB_RECLAMATION_CONFLICT`, blocked plans/WORM/guards return 409 `GC_RECLAMATION_BLOCKED`, confirmation mismatch returns 400 `GC_RECLAMATION_CONFIRMATION_REQUIRED`, and execute/replan on a reclaimed job return 409 `GC_JOB_RECLAIMED_CONFLICT`
- `GET /v1/time-aware/gc-jobs/:jobId/reclamations` is anonymous/read-only and returns `{ gc_job, reclamation_version, reclamations }` sorted by reclamation version ascending (missing jobs 404 `GC_JOB_NOT_FOUND`; corrupt records 409 `GC_JOB_RECLAMATION_CONFLICT`)
- Reclamation preview/history/approval-history read parity is exposed through MCP `registry.get_gc_job_reclamation_preview`/`registry.list_gc_job_reclamations`/`registry.list_gc_job_reclamation_approvals`, TS/Python SDK `getGcJobReclamationPreview`/`get_gc_job_reclamation_preview`, `listGcJobReclamations`/`list_gc_job_reclamations`, and `listGcJobReclamationApprovals`/`list_gc_job_reclamation_approvals`, CLI `time-aware gc-jobs reclamation-preview|reclamations|reclamation-approvals`, and webapp `/retention` read-only panels (including preview approval posture/policy version/digest/signature requirement/allowed keys/latest decision with verified signature summary and immutable approval decision history); approval decision recording and reclamation execution remain API-only
- `GET /v1/time-aware/retention-roots/:rootId/gc-plan` derives protected sets, global candidate manifests/blobs, and blockers from the current retention graph under the same temporal query, including pointer temporal metadata; workspace blockers exclude explicit terminal `promoted`/`abandoned`/`expired` workspaces while legacy/unknown statuses and active-but-not-yet-transitioned workspaces block fail-safe

Current time-aware backing concepts:
- `COMMIT`
- `REF`
- `POINTER_HISTORY`
- `TAG`
- `WORKSPACE`
- `ARTIFACT_BLOB`
- `ARTIFACT_MANIFEST`
- `RETENTION_ROOT`
- `GC_JOB`
- `GC_JOB_EXECUTION`
- `GC_JOB_RECLAMATION`
- `GC_JOB_RECLAMATION_APPROVAL`

Ref move example:

```bash
curl -s -X POST "http://localhost:3100/v1/time-aware/refs/main/move" \
  -H 'content-type: application/json' \
  -H "Authorization: Bearer <token>" \
  -d '{
    "commit_urn": "urn:sg:commit:c2",
    "author": "pablo",
    "expected_version": 1,
    "transaction_time": "2026-03-10T00:00:00Z",
    "valid_from": "2026-03-10T00:00:00Z"
  }'
```

Draft workspace example:

```bash
curl -s -X POST "http://localhost:3100/v1/time-aware/refs/main/workspaces/team-alpha/draft" \
  -H 'content-type: application/json' \
  -H "Authorization: Bearer <token>" \
  -d '{
    "owner": "alpha",
    "expires_at": "2026-12-31T00:00:00Z",
    "promotion_path": "main>approved"
  }'
```

Draft creation example:

```bash
curl -s -X POST "http://localhost:3100/v1/skills/skill:example/drafts" \
  -H 'content-type: application/json' \
  -H "Authorization: Bearer <token>" \
  -d '{
    "author": "jane",
    "commit_sha": "abc123",
    "git_tag": "v0.1.0-rc1",
    "artifact_signature": "sig-1",
    "artifact": {
      "content": "# Skill file\n\nhello",
      "encoding": "utf8",
      "media_type": "text/markdown",
      "original_path": "skills/example.md"
    },
    "lineage": {
      "upstream_skill_version_urns": [],
      "openlineage": {
        "job_namespace": "sg",
        "job_name": "skill-build",
        "run_id": "run-1"
      }
    }
  }'
```

Current skill create payload:

```json
{
  "skill_key": "skill:example-skill",
  "display_name": "Example Skill",
  "description": "A programmatic registry skill.",
  "source_path": "skills/example-skill.md",
  "artifact": {
    "content": "# Skill file\\n\\nhello",
    "encoding": "utf8",
    "media_type": "text/markdown",
    "original_path": "skills/example-skill.md"
  }
}
```

### Local operator path

```bash
cd signet/service/api
npm install
npm run dev
```

Important env defaults:
- `DATABASE_URL=file:./var/signet-api.db`
- `AUTH_MODE=api_key`
- `OKTA_MODE=mock`
- `REGISTRY_GRAPH_BACKEND=json_file`
- `REGISTRY_GRAPH_STATE_FILE=../../data/registry/graph/registry-state.json`
- `REGISTRY_ARTIFACT_BACKEND=fs`
- `REGISTRY_OBJECTS_DIR=../../data/registry/objects`

Optional SPARQL lane (inspection and live validation):
- `REGISTRY_GRAPH_BACKEND=sparql`
- `REGISTRY_SPARQL_QUERY_URL=http://localhost:3030/registry/sparql`
- `REGISTRY_SPARQL_UPDATE_URL=http://localhost:3030/registry/update`
- `REGISTRY_SPARQL_USERNAME=admin`
- `REGISTRY_SPARQL_PASSWORD=admin`

Optional advisory LLM validator seam (falls back to the heuristic validator
on any failure; the layer never blocks validation):
- `LLM_VALIDATOR_PROVIDER=http|openai-compatible` (default `http`)
- `LLM_VALIDATOR_URL=<model endpoint>`
- `LLM_VALIDATOR_MODEL=<model id>` (openai-compatible)
- `LLM_VALIDATOR_API_KEY=<key>` (openai-compatible)
- `LLM_VALIDATOR_JSON_MODE=true|false` (request JSON-object responses)

Optional S3 artifact seam:
- `REGISTRY_ARTIFACT_BACKEND=s3`
- `REGISTRY_S3_BUCKET=signet-artifacts`
- `REGISTRY_S3_PREFIX=signet/dev`
- `REGISTRY_S3_REGION=us-west-2`
- optional `REGISTRY_S3_ENDPOINT`, `REGISTRY_S3_FORCE_PATH_STYLE`, `REGISTRY_S3_ACCESS_KEY_ID`, `REGISTRY_S3_SECRET_ACCESS_KEY`
- the Terraform module/example under `infra/terraform/` now outputs a copy/paste `registry_artifact_env` block for this
- if you also run the optional `tessera-sidecar`, use the same bucket with separate Tessera prefixes rather than a second ad hoc bucket

Optional real append-intent bridge to the sidecar:
- `TESSERA_SIDECAR_URL=http://tessera-sidecar:3400`
- `TESSERA_SIDECAR_AUTH_TOKEN=<shared token>` — required when the sidecar
  enforces auth (it fails closed without it; omitting this yields 401s on
  publish/certify staging)
- `TRANSPARENCY_APPEND_LOG_ID=registry-governance-dev`

Reconciliation against the native companion log additionally needs the
log's trusted verification key (mutually exclusive):
- `TESSERA_LOG_PUBLIC_KEY=<legacy PEM>` or
- `TESSERA_LOG_NOTE_VERIFIER=<name>+<hash8hex>+<base64>` (spec note verifier)

Optional SHACL-AF runtime sidecar (AF policies fail closed without it):
- `SHACL_RUNTIME_URL=http://shacl-runtime:3500`
- `SHACL_RUNTIME_TOKEN=<shared token>`

When these are set, publish/certify flows can stage real publication/governance append intents through the sidecar and preserve the returned S3 reference in the registry evidence model.
When the sidecar is connected to the optional `tessera-runtime`, the publication verification model can also surface:
- Tessera entry index
- checkpoint URL
- checkpoint tree size
- checkpoint root hash
- checkpoint-note SHA256
- checkpoint artifact URN when the checkpoint note is fetched and stored in the registry CAS

Human-facing verification summary now also includes:
- `publication_append_intent`
- `governance_append_intents`
- `append_intent_verification_status`

This lets a human see not only that a publication was sent to the sidecar/runtime, but whether it was actually committed by an observed checkpoint.

### Create a write API key locally

```bash
cd signet/service/api
npm run create-api-key -- --owner-label "Jane Doe"
```

Use the returned token as:

```bash
Authorization: Bearer <token>
```

### Run with Docker Compose

```bash
cd signet/infra
make up
```

API will be available at:
- `http://localhost:3100`

If port `3100` is already in use:

```bash
cd signet/infra
API_PORT=3200 make up
```

### Validate

```bash
npm run lint
npm run typecheck
npm test
```

The current API test suite includes:
- unit tests
- route-level tests
- black-box e2e HTTP test against the real API server

Optional live SPARQL e2e path:

```bash
REGISTRY_SPARQL_QUERY_URL=http://localhost:3030/registry/sparql \
REGISTRY_SPARQL_UPDATE_URL=http://localhost:3030/registry/update \
REGISTRY_SPARQL_USERNAME=admin \
REGISTRY_SPARQL_PASSWORD=admin \
npm run test:live-sparql
```

### Governance note
This service is the canonical write/publication authority for the registry.

Current governance baseline:
- authenticated and audited writes
- lifecycle-aware skill publication
- first-class agent publication snapshots
- publication evidence fields surfaced from the shared registry core
- active publication reads for both agents and skills

Policy packages (legacy JSON + authored W3C SHACL Turtle), PROV-O provenance, and dual canonical signatures are implemented here by consuming `service/registry` — not by bypassing it. Future governance layers should follow the same rule.

### Related docs
- `docs/governance-model.md`
- `docs/local-development.md`
- `docs/service-map.md`
- `service/api/AGENTS.md`
