## `service/webapp/knowledge-manager` — Thin Registry Admin And Ontology Launchpad

This service is the first runnable human-facing surface for the repo.

It is intentionally thin:
- a home dashboard with live work-queue signals: registered agent/skill
  counts, pending human reviews, recertification due/approaching counts,
  and an attention-inbox aggregate (attention-toned tiles when a queue
  needs a human), plus a registry API health indicator with copyable
  environment endpoints — every probe is best-effort and degrades to
  "unavailable" without blocking the launchpad
- an operator attention inbox (`/attention`) over `GET /v1/attention`:
  severity-ordered items from trust-root posture, recertification, ontology
  governance (including published/deprecated validation-report ontology impact),
  pending reviews, advisories, and transparency verification,
  each linking to its canonical API surface (and to the operator page where
  one exists). A read-only GET filter form validates and forwards `category`
  (`trust_roots` | `recertification` | `ontology` | `reviews` | `advisories`
  | `transparency`), `severity` (`critical` | `warning` | `info`), and
  `expiring_within_days` (integer 1–365) to the API; invalid input is rejected
  locally with status 400 and never calls the API
- an anonymous read-only trust-root posture page (`/trust-roots`) over
  `GET /v1/public-keys/trust-root-posture`: trust status, ownership,
  validity windows, days until expiry, rotation chain links and evidence,
  and the expiring/expired/revoked/superseded attention list. The optional
  `expiring_within_days` GET query (1–365) is validated locally and invalid
  input returns status 400 without calling the API; all values are escaped
  and no key registration, rotation, revocation, or write controls are
  exposed; key references in the keys table link to `/public-keys?key_ref=...`
- an anonymous read-only trusted public-key records page (`/public-keys`)
  over `GET /v1/public-keys` and `GET /v1/public-keys/{keyRef}`: paginated
  summaries (`limit` 1–500, default 100; `offset` >=0, default 0) and an
  optional exact `key_ref` selection (up to 500 characters) showing the
  public-key properties and linked artifact references. Inputs are trimmed and
  validated locally; invalid input returns status 400 with joined errors and
  makes no API calls. List failures render an error without the table, while a
  missing selected key preserves the fetched list; all values are escaped and
  no registration, rotation, revocation, or key-management controls are
  exposed
- an anonymous read-only policy and ontology packages page (`/packages`) over
  `GET /v1/policy-packages`, `GET /v1/policy-packages/{policyVersion}`,
  `GET /v1/ontology-packages`, and
  `GET /v1/ontology-packages/{ontologyVersion}`: sorted policy and ontology
  package lists with optional exact-version selection (`policy_version` and
  `ontology_version`, each up to 200 characters, trimmed and validated locally
  with status 400 and no API call on invalid input). Renders normalized policy
  gates, shapes/legacy JSON documents, package digests, ontology
  kind/format/lineage, canonical RDF digests, and ontology documents; missing
  selected packages map to 404 while retaining both lists and any successful
  selection; all values are escaped and no package registration, mutation,
  gate execution, or other write controls are exposed
- an anonymous read-only de facto vocabulary page (`/de-facto-terms`) over
  `GET /v1/de-facto-terms` and `GET /v1/de-facto-terms/analysis`: sorted term
  records with origin/runtime counts and optional exact `status` filter
  (`candidate`/`promoted`/`rejected`) plus advisory corpus analysis with
  optional exact `ontology_version` filter (up to 200 characters), `origin`
  (`all`/`draft_validation`/`runtime_observation`), `since`/`until` timestamps
  (up to 100 characters, parseable, ordered), and `window_days` (1..365).
  Inputs are trimmed and validated locally; invalid input returns status 400
  with joined errors and makes no API calls. Renders status/review/promotion
  metadata and example publications, analysis totals, candidate bound/unbound
  ontology versions/example version URNs, runtime counts/sources/bucketed
  principals, per-ontology stats linked to package inspection, and a
  privacy-bucketed runtime observations panel; read failures render fail-soft
  per section while retaining any successful section; all values are escaped
  and no candidate recording, review/promotion, ontology mutation, or write
  controls are exposed (runtime ingestion remains API-only)
- an anonymous read-only time-aware navigation page (`/time-aware`) over
  `GET /v1/time-aware/commits`, `/commits/{commitId}`,
  `/commits/{commitId}/diff`, `/commits/{commitId}/ancestry`,
  `/commits/{commitId}/descendants`, `/commits/{commitId}/merge-base`,
  `/commits/{commitId}/range`, `/v1/time-aware/timeline`, `/refs`,
  `/refs/{refName}`, `/refs/{refName}/history` (ref pointer history panel),
  `/tags`, `/tags/{tagName}`, `/workspaces`, `/workspaces/{workspaceId}`, and
  `/workspaces/{workspaceId}/history` (workspace lifecycle history panel):
  optional `valid_at`/`transaction_as_of`
  temporal filters (ISO-like datetime, up to 100 characters), optional
  `max_depth` (1..25) / `max_nodes` (1..500) commit graph bounds shared by
  ancestry/descendants/merge-base/range, optional `other_commit_id` (up to 500), optional
  timeline filters (`pointer_kind` `ref`/`workspace`, `pointer_name` up to 500,
  `author` up to 200, ISO-like `since`/`until` up to 100, `limit` 1..200,
  `offset` >=0), optional
  `commit_urn`/`base_commit_urn` list filters, and optional exact detail
  selections (`commit_id`, `base_commit_id`, `ref_name`, `tag_name`,
  `workspace_id`; each up to 500 characters), all trimmed and validated
  locally with joined status 400 errors and no API calls on invalid input.
  Renders commits/refs/tags/workspaces lists with properties and inspect links,
  plus selected commit details (parent/child commits, manifests, blobs,
  pointing refs/tags, based-on workspaces), bounded commit ancestry,
  descendants, merge-base, and range panels, a bounded pointer activity timeline panel,
  commit diff panel, ref/tag details (target commit and parents), workspace
  details (base commit and parents), and the selected ref's pointer history
  plus the selected workspace's lifecycle history; section failures fail soft while
  retaining successful lists/details; missing selected entities retain lists
  and any other successful selections; clear links preserve other selections;
  all values are escaped and no create, execute, move, transition, or draft
  controls are exposed (manifest/retention-root/GC planning reads are on
  `/retention`)
- an anonymous read-only retention and GC planning page (`/retention`) over
  `GET /v1/time-aware/manifests`, `/manifests/{manifestId}`, `/retention-roots`,
  `/retention-roots/{rootId}/analysis`, `/retention-roots/{rootId}/gc-plan`,
  `/gc-jobs`, `/gc-jobs/{jobId}`, `/gc-jobs/{jobId}/executions`,
  `/gc-jobs/{jobId}/reclamation-preview`, `/gc-jobs/{jobId}/reclamations`,
  and `/gc-jobs/{jobId}/reclamation-approvals`:
  lists artifact manifests, retention roots (with inspect-plan links), and GC
  jobs, plus exact manifest detail (blobs and including commits), exact GC job
  detail (linked retention roots and plan-only execution state), the selected
  GC job's version-sorted execution history panel, read-only reclamation
  preview (candidate blobs, plan/guard blockers, grace state, plan digest,
  approval required/mode/quorum/qualifying approvers/policy/policy
  version/digest/signature requirement/allowed signer keys/satisfied posture,
  and latest approval decision/note including signature key/algorithm/payload
  digest/verification state), immutable reclamation attempt
  history panel, and immutable reclamation approval decision history panel;
  optional
  `valid_at`/`transaction_as_of` temporal
  filters (ISO-like, up to 100 characters) and optional
  `root_id`/`manifest_id`/`gc_job_id` selection (up to 500 characters each) are
  trimmed and validated locally with joined status
  400 errors and no API calls on invalid input. Renders retention-root
  reachability analysis (direct/reachable commits, reachable manifests,
  direct/reachable blobs, refs/tags/workspaces) and GC plan preview
  (protected commits, protected/candidate manifests and blobs, reasons, and
  blockers) with
  empty states and clear-selection links preserving temporal filters; read
  failures fail soft per list/root section with joined/deduped errors and 5xx
  status precedence; all values are escaped and no approval recording, GC job
  creation/execution/replanning, reclamation execution, deletion, or draft
  controls are exposed
- an anonymous read-only usage signals and reliability feedback page
  (`/usage`) over `GET /v1/usage-signals` and `GET /v1/usage-feedback`:
  optional exact `publication_urn` (up to 500 characters) or
  `artifact_sha256` (64 hex characters) target plus optional `window_days`
  (`30` or `90`, default 30; applies to publication feedback reads and is
  ignored for artifact-only signal lookups) are trimmed and validated locally;
  invalid input
  (overlong URN, dual targets, malformed SHA-256, unsupported window) returns
  status 400 with joined errors and no API calls, while a blank target renders
  guidance without API calls. A publication target inspects both the aggregate
  usage signal and bounded advisory feedback summary; an artifact target
  inspects only the artifact usage signal. Renders unrecorded usage
  (`usage: null`), aggregate counts/timestamps with no identities, feedback
  outcome/reporter/adverse counts, privacy-suppressed environment buckets, and
  advisory recertification posture with explicit advisory/non-ranking notes;
  signal/feedback read failures fail soft with joined/deduped errors and 5xx
  precedence; all values are escaped and no feedback recording, actor
  identity, or write controls are exposed
- an anonymous read-only artifact retention page (`/artifact-retention`) over
  `GET /v1/artifacts/{sha256}/retention`: accepts optional `sha256` (64
  lowercase hex characters) or `artifact_urn`
  (`urn:sg:artifact:sha256:<64 lowercase hex>`), trimmed and validated
  locally; invalid or dual-target input returns status 400 with joined errors
  and no API calls, while a blank target renders guidance without API calls.
  Resolves an artifact URN to its digest and renders presence,
  `immutability_enforced`, Object Lock mode/retention/legal hold when reported
  (or a non-WORM backend notice), with mapped 404/503 errors; all values are
  escaped and no write, retention, or legal-hold controls are exposed
- an anonymous read-only artifact bytes page (`/artifacts`) over
  `GET /v1/artifacts/{sha256}`: accepts optional `sha256` (64 lowercase hex
  characters) or `artifact_urn` (`urn:sg:artifact:sha256:<64 lowercase hex>`),
  trimmed and validated locally with the same 400/blank/no-API-call behavior
  as `/artifact-retention`. Streams raw bytes, hashing incrementally over the
  full response so only the first 64 KiB is retained for preview, and verifies
  them locally against the required `Content-Digest` header and the requested
  SHA-256 before rendering; missing/mismatched `Content-Digest`, digest
  mismatch, or stream-read failures map to 502, while API-reported 404/409/503
  errors pass through with retained input. Renders byte length, media type,
  `Content-Digest`, ETag, and an escaped text preview capped at 64 KiB (with
  truncation notice) for text-like media types and safe UTF-8 octet-stream
  content (invalid UTF-8 or control bytes suppress the preview), or a
  no-preview notice for binary content and an empty state for zero-byte
  artifacts; links to `/artifact-retention?sha256=...`. Each successful fetch
  records the API's best-effort aggregate `artifact_fetch` usage signal
  (counts/timestamps only); the artifact and its retention are never modified
  and no upload, delete, or retention controls are exposed.
  `/artifact-retention` and skill/agent artifact tables link to
  `/artifacts?sha256=...`
- an anonymous read-only revalidation jobs page (`/revalidation`) over
  `GET /v1/revalidation-jobs` and `GET /v1/revalidation-jobs/{jobId}`: lists
  durable job records with properties (including requested `scope` such as
  `ontology_impact`, `ontology_kind`/`base_ontology_version`, requested `mode`,
  and recorded `execution_mode`) and inspect links; optional `job_id`
  (up to 200 characters) is trimmed and validated locally with status 400 and
  no API call on invalid input (200-char boundary accepted), and an exact job
  selection renders its URN/properties with a clear-selection link. List and
  detail failures fail soft with joined/deduped errors and 5xx precedence;
  missing jobs map to 404 while retaining the list; all values are escaped and
  no job creation, execution, or lifecycle/certification controls are exposed;
  the recertification page links to `/revalidation`
- an anonymous read-only publication attestations page (`/attestations`) over
  `GET /v1/skills/{skillKey}/versions/{version}/attestations` and
  `GET /v1/agents/{agentKey}/versions/{version}/attestations`: exact lookup by
  `entity_type` (`skill`/`agent`), `entity_key` (1–200 characters, matching
  the API entity-key charset), and positive integer `version`, trimmed and
  validated locally with status 400 joined errors and no API calls on invalid
  or partial input; blank targets render guidance without API calls. Renders
  DSSE/in-toto predicate type, signer/key reference/algorithm, verification
  flags recorded by the registry at attach time (signature-valid and
  subject-bound badges, or a neutral no-subjects badge for subjectless
  attestations), subject digests, artifact
  URN/SHA-256, and attached timestamp, or an empty state; missing versions map
  to 404 (`SKILL_VERSION_NOT_FOUND`/`AGENT_VERSION_NOT_FOUND`); all values are
  escaped and no attestation attach/verify/write controls are exposed; skill
  version cards and agent active versions link to `/attestations?...`
- an anonymous read-only transparency page (`/transparency`) over the
  transparency log, witness coverage, and governance comparison GET routes:
  bounded log listing with optional `log_id` selection (trust status plus
  escaped revocation metadata), selected log properties/checkpoint key/current
  checkpoint/witnesses (including trust status and revocation metadata),
  verification verdict (including fail-closed `log_revoked`/`log_untrusted`
  statuses, flags, witness
  checks, historical checkpoint chain analysis, checkpoint history,
  split-view forensics, observation provenance, disagreements,
  observation/gossip counts), and chronological timeline, plus governance-log
  comparison verdict/anchors/mismatches and trust-aware cross-log witness
  coverage (witness trust/revocation status and per-log trust status shown;
  revoked/untrusted entries contribute zero counts) with optional advisory
  scoring (`include_scoring=true|false` select; scoring
  components/weights/evidence clearly advisory). Optional `log_id` (up to 500
  characters), log-list `limit` (1–500, default 100) / `offset` (>=0, default
  0), and `include_scoring` (`true`/`false`) are validated locally and invalid
  input returns status 400 without calling the API. Coverage and comparison
  failures render inline errors while keeping the logs view (including an
  explicit not-configured comparison message); all values are escaped and no
  log, witness, checkpoint, reconcile, or write controls are exposed
- an anonymous read-only threat-intel advisories page (`/advisories`) over
  `GET /v1/advisories` and `GET /v1/advisories/{advisoryId}`: bounded list
  with optional `advisory_id` selection (up to 200 characters) and pagination
  (`limit` 1–200, default 100; `offset` >=0, default 0), plus selected
  advisory signature verification state, signer/key/algorithm, summary,
  references, and matched publications with outcomes. Invalid input returns
  status 400 without calling the API; all values are escaped and no
  ingest/enforce/revoke/write controls are exposed
- an anonymous read-only governance event feed page (`/events`) over
  `GET /v1/events`: optional exact filters `event_type` (up to 100 chars),
  `publication_urn` (up to 500), `logical_key` (up to 500), inclusive
  `since`/`until` bounds (up to 100, newest-first reads only), ascending
  `after_position` (>=0), and `limit` (1–200, API default 50), all validated
  locally with status 400 and no API call on invalid input. Renders ordering
  (newest-first or ascending after position), latest log position, and
  per-event position, type, occurrence time, actor, publication/logical URNs,
  task URN, event digest, artifact URN, and optional policy/ontology/envelope
  evidence; all values are escaped and no writes or SSE stream control are
  exposed
- an anonymous read-only TUF inspection page (`/tuf`) over the TUF status,
  raw metadata (including delegated targets), target-content, and
  target-verification GET routes: local validation for `repository_id` (3–63
  lowercase letters, digits, or dashes, starting with a letter), optional
  `role` (`root`/`targets`/`snapshot`/`timestamp`/`mirrors`), optional `version`
  (1–2147483647; requires a role), optional delegated `role_name` (requires
  role `targets`), and optional canonical `target_path` (1–16 safe relative
  segments, total at most 512 ASCII characters); invalid input returns status
  400 without calling the API. Raw metadata and target
  reads verify required `Content-Digest` headers and parse JSON objects
  fail-closed locally; status renders `consistent_snapshot`, `mirrors_valid`
  (with optional `mirrors` details), and `delegated_targets` validity,
  verification renders `targets_role`; all values are escaped and no TUF
  bootstrap/rotation/publication/write controls are exposed
- an anonymous read-only governance Merkle log page (`/governance-log`) over
  `GET /v1/governance-log`, `/v1/governance-log/proofs/{leafIndex}`, and
  `/v1/governance-log/replay`: optional `leaf_index` (integer >=0) validated
  locally with status 400 and no API call on invalid input; renders log state
  (tree size, root hash, leaves/digests/artifact URNs), replay consistency
  (recorded vs recomputed roots), and a requested RFC 6962 inclusion proof
  with proof hashes. All values escaped; read-only with no append/write
  controls
- an authenticated read-only webhook inspection page (`/webhooks`) over
  `GET /v1/webhook-subscriptions`,
  `GET /v1/webhook-subscriptions/{subscription_id}`, and
  `GET /v1/webhook-subscriptions/{subscription_id}/deliveries` using the
  operator session bearer token: lists subscriptions (bounded to 200), the
  selected subscription's configuration/cursor, and durable delivery
  generations/attempts (status, attempt counts, event, HTTP status, error
  code, timestamps), with all values escaped. Anonymous visitors see a
  sign-in notice and no API call is made; optional `subscription_id` (1–64
  characters) and delivery `limit` (1–200, default 50) / `offset` (>=0,
  default 0) are validated locally and rejected with status 400 without
  calling the API. The HMAC signing secret is never returned or rendered, and
  no create/update/disable/drain/replay controls are exposed (MCP has no
  webhook tools)
- browse registry `agents` and `skills` through `service/api`
- inspect agent and skill detail pages
- register agents and skills through browser forms that proxy to `service/api`
- create new skill drafts through the lifecycle management-plane API
- operate skill lifecycle transitions from the browser: validate, publish, promote, deprecate, certify, revalidate, recertify
- work the human-review queue (`/reviews`) and the recertification queue
  (`/recertification`) from the browser
- inspect bounded advisory consumer-reliability feedback on version details
  and queue rows (never presented as a trust verdict; actor identities are
  not rendered)
- keep a minimal server-side management session so operators do not need to paste a bearer token into every form
- align browser session acquisition to the same `api_key` / `okta` / `dual` auth direction used by `service/api`
- expose a minimal Semantic Turkey / VocBench companion integration path
- deep-link users into VocBench for real ontology editing
- expose a read-only advisory ontology governance page (`/ontology-governance`)
  over the anonymous ontology governance GET endpoints: operator-current
  declarations, structural drift reports, the certified/deprecated impact
  queue for `skill_area` or `registry_shape`, and published or deprecated
  validation-report impact for `skill_area` or `registry_shape` (with local
  invalid-kind validation and no API call on invalid input). Query forms use GET only
  (`drift_run`, `impact_run`, `report_run`) and never mutate current
  declarations or trigger recertification, certification, or validation

It is **not** yet a full ontology/model/data authoring product.

### Known limits and deferred items
- real Okta-backed ontology access through the Semantic Turkey / VocBench companion is intentionally deferred
- the Okta browser work in this repo currently applies to the registry-admin surface over `service/api`, not to companion ontology-authoring access
- Semantic Turkey / VocBench still uses its own runtime/session model and remains a separate authority for ontology work
- browser sessions for registry-admin work are durable now, but that does not imply shared identity/session across the companion tooling

### Get value fast

```bash
cd signet/service/webapp/knowledge-manager
npm install
npm run dev
```

Then open:

```text
http://localhost:3200
```

For local `api_key` mode, first mint an API key:

```bash
cd signet/service/api
npm run create-api-key -- --owner-label "Jane Doe"
```

Then open the webapp, start a management session once with that bearer token, and use the registry-admin forms from there.

For internal-beta-like auth alignment:
- set the webapp auth env to mirror `service/api`
- preferred operator path is `AUTH_MODE=dual` or `AUTH_MODE=okta`
- behind Cloudflare Access (the Cloudflare-native deployment), `AUTH_MODE=access` verifies the edge `Cf-Access-Jwt-Assertion` and binds the session to the Google-verified email; admin-only routes then gate on the `WEBAPP_ADMIN_EMAILS` allowlist (unset fails closed)
- in `OKTA_MODE=mock`, the webapp can start a mock Okta-backed session without manual token paste
- in `OKTA_MODE=real`, the webapp uses an Okta authorization-code + PKCE browser flow and then validates the access token through `service/api`

### Local env
Copy or create values from:

```text
service/webapp/knowledge-manager/infra/.env.example
```

Most important values:
- `API_ORIGIN=http://localhost:3100` for direct local service use
- `VOCBENCH_UI_URL=http://localhost:1979/vocbench3`
- `DATABASE_URL=file:./var/knowledge-manager.db` for direct local service use
- `AUTH_MODE=api_key|okta|dual|access`
- `OKTA_MODE=mock|real`
- `OKTA_REDIRECT_URI=http://localhost:3200/session/callback`
- `OKTA_SCOPES=openid profile email`
- `SESSION_COOKIE_NAME=knowledge_manager_session`
- `SESSION_TTL_MINUTES=480`
- optional `OKTA_ISSUER`, `OKTA_CLIENT_ID` for real Okta login
- optional `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, `REGISTRY_API_TOKEN` for `AUTH_MODE=access` (required in production)
- optional `ACCESS_SERVICE_TOKEN_ID` / `ACCESS_SERVICE_TOKEN_SECRET` to reach an Access-fronted `service/api`
- optional `WEBAPP_ADMIN_EMAILS` (comma-separated; unset means nobody is an admin)
- optional `SEMANTIC_TURKEY_BASE_URL`, `SEMANTIC_TURKEY_EMAIL`, `SEMANTIC_TURKEY_PASSWORD`

### What it uses
- `service/api` as the canonical management-plane source for registry metadata
- Semantic Turkey Web API as an optional read-only companion path for ontology project visibility
- VocBench UI as the human editing authority for ontology authoring

### Metadata vs bytes

```mermaid
flowchart LR
  Browser["Browser User"]
  Webapp["Knowledge Manager"]
  API["service/api"]
  Fuseki["Fuseki / Jena<br/>registry dataset"]
  CAS["Artifact Store<br/>FS CAS or S3 CAS"]

  Browser --> Webapp
  Webapp --> API
  API --> Fuseki
  API --> CAS
```

Current local default:
- metadata and relationships live in the local `json_file` graph state (Fuseki/SPARQL is the optional lane)
- artifact bytes live in the artifact store
- the webapp itself only talks to `service/api`

Useful follow-up doc:
- `docs/fuseki-query-pack.md`
- `docs/graph-ui-plan.md`

Current lightweight graph UI:
- `GET /graph`
- `GET /fuseki-queries`
- the graph page is a thin rooted visual explorer driven by `service/api`
  with node-type, edge-type, and demo-only filters; **expand neighbors**
  fetches one extra hop through `GET /api/registry/graph` and merges it into
  the live canvas; the detail panel offers copy-URN, re-root, and canonical
  detail links
- the Fuseki queries page is a copy-paste operator shortcut surface
- agent and skill detail pages now include contextual `View graph` links

### Current routes
- `GET /healthz`
- `GET /readyz`
- `GET /` (dashboard: counts, work queues, API health, endpoints)
- `GET /login`
- `POST /session/login`
- `GET /session/callback`
- `POST /session/logout`
- `GET /agents`
- `GET /agents/new`
- `POST /agents/new`
- `GET /agents/:agentKey`
- `POST /agents/:agentKey/tags`
- `GET /skills`
- `GET /skills/new`
- `POST /skills/new`
- `GET /skills/:skillKey`
- `POST /skills/:skillKey/tags`
- `GET /graph`
- `POST /skills/:skillKey/drafts`
- `POST /skills/:skillKey/versions/:version/validate`
- `POST /skills/:skillKey/versions/:version/publish`
- `POST /skills/:skillKey/versions/:version/promote`
- `POST /skills/:skillKey/versions/:version/deprecate`
- `POST /skills/:skillKey/versions/:version/certify`
- `POST /skills/:skillKey/versions/:version/revalidate`
- `POST /skills/:skillKey/versions/:version/recertify`
- `GET /reviews` (pending human-review queue)
- `POST /reviews/:entityType/:key/versions/:version` (approve/reject)
- `GET /recertification` (due/approaching queue; links to `/revalidation`)
- `POST /recertification/:entityType/:key/versions/:version/:action`
- `GET /revalidation` (anonymous read-only revalidation job list/detail over `GET /v1/revalidation-jobs` and `GET /v1/revalidation-jobs/{jobId}`; GET query parameter `job_id` (≤200) validated locally with 400 and no API call on invalid input; fail-soft sections; no create/execute/lifecycle controls)
- `GET /attention` (read-only attention inbox; GET query filters `category`, `severity`, `expiring_within_days` validated locally and forwarded to `GET /v1/attention`; trust-root items link to `/trust-roots`, transparency items to `/transparency`, and advisory items to `/advisories`)
- `GET /trust-roots` (anonymous read-only trust-root rotation posture over `GET /v1/public-keys/trust-root-posture`; GET query `expiring_within_days` validated locally as 1–365 and no key-management controls; key references link to `/public-keys?key_ref=...`)
- `GET /public-keys` (anonymous read-only trusted public-key record list/detail over `GET /v1/public-keys` and `GET /v1/public-keys/{keyRef}` with linked artifact references; GET query parameters `key_ref` (≤500), `limit` (1–500, default 100), and `offset` (>=0, default 0) validated locally with 400 and no API call on invalid input; no key-management controls)
- `GET /packages` (anonymous read-only policy and ontology package list/detail over `GET /v1/policy-packages`, `GET /v1/policy-packages/{policyVersion}`, `GET /v1/ontology-packages`, and `GET /v1/ontology-packages/{ontologyVersion}`; GET query parameters `policy_version` and `ontology_version` (each ≤200) validated locally with 400 and no API call on invalid input; renders lifecycle gates, optional GC reclamation approval rule metadata, optional automatic recertification renewal rule metadata, shapes/ontology documents, digests, and lineage; no package writes, gate execution, or management controls)
- `GET /attestations` (anonymous read-only skill/agent version attestation list over `GET /v1/skills/{skillKey}/versions/{version}/attestations` and `GET /v1/agents/{agentKey}/versions/{version}/attestations`; GET query parameters `entity_type` (`skill`/`agent`), `entity_key` (1–200 API-charset characters), and positive integer `version` validated locally with 400 and no API call on invalid or partial input; renders predicate/verification/subject/artifact details; no attach/verify/write controls)
- `GET /de-facto-terms` (anonymous read-only de facto vocabulary terms and advisory corpus analysis over `GET /v1/de-facto-terms` and `GET /v1/de-facto-terms/analysis`; GET query parameters `status` (`candidate`/`promoted`/`rejected`), `ontology_version` (≤200), `origin` (`all`/`draft_validation`/`runtime_observation`), `since`/`until` (≤100, parseable, ordered), and `window_days` (1..365) validated locally with 400 and no API call on invalid input; renders origin/runtime fields and privacy-bucketed runtime panels; fail-soft per section; no recording, review/promotion, ontology mutation, or write controls)
- `GET /time-aware` (anonymous read-only time-aware navigation for commits/refs/tags/workspaces over the corresponding `/v1/time-aware/*` GET routes, including the selected ref's version-sorted pointer history panel via `GET /v1/time-aware/refs/{refName}/history`, the selected workspace's lifecycle history panel via `GET /v1/time-aware/workspaces/{workspaceId}/history`, commit ancestry/descendants/merge-base/range panels sharing optional `max_depth` 1..25 / `max_nodes` 1..500 and `other_commit_id`/`base_commit_id`, and the pointer activity timeline; GET query parameters `valid_at`/`transaction_as_of` (ISO-like, ≤100; applied to list visibility and forwarded to commit/ref/tag/workspace detail, graph, range, and history reads), `commit_urn`/`base_commit_urn` (≤500), and `commit_id`/`base_commit_id`/`other_commit_id`/`ref_name`/`tag_name`/`workspace_id` (≤500) validated locally with 400 and no API call on invalid input; fail-soft sections; no create/execute/move/transition/draft controls)
- `GET /retention` (anonymous read-only time-aware retention/GC planning over `GET /v1/time-aware/manifests`, `/manifests/{manifestId}`, `/retention-roots`, `/retention-roots/{rootId}/analysis`, `/retention-roots/{rootId}/gc-plan`, `/gc-jobs`, `/gc-jobs/{jobId}`, `/gc-jobs/{jobId}/executions`, `/gc-jobs/{jobId}/reclamation-preview`, `/gc-jobs/{jobId}/reclamations`, and `/gc-jobs/{jobId}/reclamation-approvals`; GET query parameters `valid_at`/`transaction_as_of` (ISO-like, ≤100) and `root_id`/`manifest_id`/`gc_job_id` (≤500 each) validated locally with 400 and no API call on invalid input; renders exact manifest detail with blobs/including commits, exact GC job detail with linked retention roots, the selected GC job's version-sorted execution history, read-only reclamation preview (including approval posture and latest approval decision), immutable reclamation attempt history, and immutable reclamation approval decision history panels; fail-soft sections; no approval recording/reclaim/create/execute/replan/delete/draft controls)
- `GET /usage` (anonymous read-only usage signal and reliability feedback inspection over `GET /v1/usage-signals` and `GET /v1/usage-feedback`; GET query parameters `publication_urn` (≤500), `artifact_sha256` (64 hex), and `window_days` (`30`/`90`) validated locally with 400 and no API call on invalid input; at most one target, blank renders guidance without API calls; fail-soft signal/feedback sections; advisory feedback only, no writes)
- `GET /artifact-retention` (anonymous read-only artifact WORM immutability report over `GET /v1/artifacts/{sha256}/retention`; GET query parameters `sha256` (64 lowercase hex) or `artifact_urn` (`urn:sg:artifact:sha256:<64 lowercase hex>`) validated locally with 400 and no API call on invalid input; blank renders guidance without API calls; no write/retention controls)
- `GET /artifacts` (anonymous read-only artifact bytes viewer over `GET /v1/artifacts/{sha256}`; GET query parameters `sha256` or `artifact_urn` validated locally with 400 and no API call on invalid or dual-target input; blank renders guidance without API calls; response streamed with only the first 64 KiB retained and verified locally against required `Content-Digest` and the requested SHA-256 fail-closed, escaped text preview capped at 64 KiB with binary/empty states; each successful fetch records the API's best-effort aggregate `artifact_fetch` usage signal; no upload/delete/retention controls)
- `GET /transparency` (anonymous read-only transparency log list/detail/verification/timeline, governance comparison, and witness coverage inspection; GET query parameters `log_id`, `limit` (1–500, default 100), `offset` (>=0, default 0), and `include_scoring` (true/false) validated locally with 400 and no API call on invalid input; no write controls)
- `GET /advisories` (anonymous read-only advisory list/detail inspection with signature state and matched publications; GET query parameters `advisory_id` (≤200), `limit` (1–200, default 100), `offset` (>=0, default 0) validated locally with 400 and no API call on invalid input; no ingest/enforce controls)
- `GET /events` (anonymous read-only governance event feed inspection; GET query parameters `event_type` (≤100), `publication_urn`/`logical_key` (≤500), `since`/`until` (≤100), `after_position` (≥0), and `limit` (1–200) validated locally with 400 and no API call on invalid input; no writes and no SSE stream control)
- `GET /tuf` (anonymous read-only TUF repository status including read-only timestamp/snapshot `expiry_posture` warnings, metadata document, mirrors metadata, delegated targets metadata, target content, and target verification inspection; GET query parameters `repository_id`, `role` (`root`/`targets`/`snapshot`/`timestamp`/`mirrors`), `version`, `role_name`, `target_path` validated locally with 400 and no API call on invalid input; raw reads verify `Content-Digest` locally and fail closed; no TUF writes or renewal controls)
- `GET /governance-log` (anonymous read-only governance Merkle log state, replay consistency, and optional per-leaf inclusion proof inspection; GET query parameter `leaf_index` (integer ≥0) validated locally with 400 and no API call on invalid input; no append/write controls)
- `GET /webhooks` (authenticated read-only webhook subscription/cursor and delivery-history inspection; GET query parameters `subscription_id`, `limit`, `offset` validated locally and forwarded to the authenticated webhook GETs with the session bearer token)
- `GET /ontology-projects`
- `GET /ontology-governance` (read-only advisory ontology current/drift/impact/published-report and corpus-wide latest strict-report selection views; GET query forms only; latest form `latest_run=1` with `latest_ontology_kind`/`latest_target`/`latest_entity_type`/`latest_limit`/`latest_offset` validated locally and non-complete statuses rendered without partial rows; no writes, gates, or automatic recertification/certification/validation)
- `POST /ontology-projects/terms/:term/review` (de facto promotion)
- `GET /activity`
- `GET /activity/:taskUrn`
- `GET /policy-playground`
- `POST /policy-playground`
- `GET /fuseki-queries`
- `GET /api/registry/agents`
- `GET /api/registry/skills`
- `GET /api/registry/graph`
- `GET /api/knowledge/ontology-projects`

### Important boundary
This webapp does **not** call `service/registry` directly.

It should:
- use `service/api` for registry management-plane views
- use `service/api` to validate the operator session principal and auth mode
- use Semantic Turkey / VocBench only for the knowledge-authoring companion path

### Durable session note
The knowledge-manager now persists browser sessions server-side in SQLite.

Default local-dev style path:
- direct local run: `DATABASE_URL=file:./var/knowledge-manager.db`
- compose path: `DATABASE_URL=file:/workspace/data/webapp/knowledge-manager.db`

Important:
- the DB stores server-side bearer/access tokens as an operator convenience cache
- this improves restart durability, but it is not a separate auth authority

### Live Okta proof
For a real Okta browser-flow exercise, see:
- `service/webapp/knowledge-manager/OKTA_BROWSER_FLOW_RUNBOOK.md`

That runbook is currently for the registry-admin surface only.

It is **not** a current operator path for Semantic Turkey / VocBench ontology access, which remains intentionally separate for now.

### Mock Okta browser demo
For the local first-user demo path, there is now a small browser automation script for the mock-Okta lane:

```bash
npx playwright install chromium
npm run demo:mock-okta
```

Default target:
- `WEBAPP_ORIGIN=http://localhost:3200`

This script proves:
- the mock-Okta login button is present
- a browser session is established
- the `agents` and `skills` pages are reachable
- logout works

### Demo video
`scripts/demo-video.ts` records a captioned two-act walkthrough of the
running demo:

1. **Terminal segment** — an operator shell runs the real commands against
   the demo: service status, registering an authored W3C SHACL Turtle
   policy, a draft rejected by it, the machine-readable validation report
   (`validator: shacl-v1`), registering/declaring an operator-current ontology
   (which auto-creates a planned ontology-impact job), draining that automatic
   revalidation job, and `registry-operator verify publication`. Commands
   execute before recording; their captured output is typed onto a styled
   terminal surface. A hidden baseline fixture registers a baseline ontology,
   a policy bound to it, and one certified skill so the automatic job has a
   real drifted candidate (`candidate_count: 1`).
2. **Browser segment** — login → dashboard → skills → skill detail → graph →
   agents → ontology governance (current + drift + impact) → automatic
   revalidation job detail → packages → transparency → governance log →
   verified artifact bytes → Swagger.

```bash
npx playwright install chromium
# start from a fresh demo so policy/ontology creation shows created: true:
scripts/demo-local.sh demo
# in API-key mode pass the seed's api_token (required for the terminal act):
DEMO_API_TOKEN=<agk_…> npm run demo:video
# raw WebM lands in data/demo-video/; encode the committed MP4 + preview GIF:
RAW=$(ls data/demo-video/page@*.webm | head -1)
ffmpeg -y -i "$RAW" -c:v libx264 -pix_fmt yuv420p -crf 23 -preset medium \
  -movflags +faststart ../../../docs/demo/signet-demo.mp4
ffmpeg -y -i ../../../docs/demo/signet-demo.mp4 \
  -vf "fps=8,scale=960:-1:flags=lanczos,palettegen=stats_mode=diff" /tmp/palette.png
ffmpeg -y -i ../../../docs/demo/signet-demo.mp4 -i /tmp/palette.png \
  -lavfi "fps=8,scale=960:-1:flags=lanczos [x]; [x][1:v] paletteuse=dither=bayer:bayer_scale=5" \
  ../../../docs/demo/signet-demo.gif
```

`VIDEO_DIR` overrides the raw-video output directory; `DEBUG_VIDEO=1` writes
per-page screenshots. The committed copy lives at `docs/demo/signet-demo.mp4`
with an inline GIF preview next to it — refresh both when the demo surfaces
change, and see `docs/demo/README.md` for the chapter list and sync steps.

### Test

```bash
npm run lint
npm run typecheck
npm test
```

Browser-level interaction smoke (skill-detail tabs, copy-to-clipboard, list
filtering, graph canvas, login card) against the real HTTP app with a real
headless Chromium — the registry API is stubbed with fixtures, no external
services needed:

```bash
npx playwright install chromium   # once per machine
npm run test:interactions
```
