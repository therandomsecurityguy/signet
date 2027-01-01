# `@signet-registry/sdk`

Typed, **read-first** client SDK for the Signet registry API.

It is generated from the OpenAPI 3.1 spec served by `service/api` at
`GET /v1/openapi.json`, so the types never drift from the API contract.

Requires **Node >= 24** (native ML-DSA-65 PQC verification via OpenSSL >= 3.5).
Releases are OIDC-published with `--provenance` attestations and staged for
maintainer approval — verify a version before relying on it:
`scripts/verify-npm-provenance.sh <sdk-version> <operator-version>`
(see `docs/runbooks/npm-release.md`).

## Install

```bash
npm install @signet-registry/sdk
```

## Quick start

```ts
import { RegistryClient } from '@signet-registry/sdk';

const client = new RegistryClient({
  baseUrl: 'http://localhost:3100',
  apiToken: '<write-or-read-token>',
});
```

For the deployed tunnels (behind Cloudflare Access), pass the service-token
headers as well:

```ts
const client = new RegistryClient({
  baseUrl: 'https://signet-api.example.com',
  apiToken: process.env.SIGNET_KEY,
  headers: {
    'CF-Access-Client-Id': process.env.SIGNET_CF_ACCESS_CLIENT_ID!,
    'CF-Access-Client-Secret': process.env.SIGNET_CF_ACCESS_CLIENT_SECRET!,
  },
});
```

```ts
// Discover
const skills = await client.listSkills();
const agents = await client.listAgents();

// Inspect
const skill = await client.getSkill('skill:example');
const active = await client.getActiveSkillVersion('skill:example');

// Trust
const verification = await client.getSkillVerification('skill:example', 1);
const provenance = await client.getSkillProvenance('skill:example', 1);
const log = await client.getTransparencyLog('registry-governance-dev');
```

## Read methods

### Skills
- `listSkills({ limit?, offset?, sort?, tag?, namespace_id? })`
- `getSkill(skillKey)`
- `listSkillVersions(skillKey)`
- `getSkillVersion(skillKey, version)`
- `getActiveSkillVersion(skillKey)`
- `getSkillPublicationEnvelope(skillKey, version)`
- `getSkillVerification(skillKey, version)`
- `getSkillProvenance(skillKey, version)`
- `getSkillGateHints(skillKey, version)` — read-only publish/certify gate mirror

### Agents
- `listAgents({ harness_name?, limit?, offset?, sort?, tag?, namespace_id? })`
- `getAgent(agentKey)`
- `listAgentVersions(agentKey)`
- `getActiveAgentVersion(agentKey)`
- `getAgentPublicationEnvelope(agentKey, version)`
- `getAgentVerification(agentKey, version)`
- `getAgentProvenance(agentKey, version)`
- `getAgentGateHints(agentKey, version)` — read-only publish/certify gate mirror

### Time-aware (read-only)
- `listCommits({ valid_at?, transaction_as_of? })`
- `getCommit(commitId, { valid_at?, transaction_as_of? })`
- `listRefs({ commit_urn?, valid_at?, transaction_as_of? })`
- `getRef(refName, { valid_at?, transaction_as_of? })`
- `getRefHistory(refName, { valid_at?, transaction_as_of? })`
- `listTags({ commit_urn?, valid_at?, transaction_as_of? })`
- `getTag(tagName, { valid_at?, transaction_as_of? })`
- `listWorkspaces({ base_commit_urn?, valid_at?, transaction_as_of? })`
- `getWorkspace(workspaceId, { valid_at?, transaction_as_of? })`
- `getWorkspaceHistory(workspaceId, { valid_at?, transaction_as_of? })`
- `listArtifactManifests()`
- `getArtifactManifest(manifestId)` — manifest summary, blobs, including commits
- `listRetentionRoots()`
- `analyzeRetentionRoot(rootId, { valid_at?, transaction_as_of? })`
- `previewGcPlan(rootId, { valid_at?, transaction_as_of? })`
- `listGcJobs()`
- `getGcJob(jobId)` — GC job summary and linked retention roots
- `listGcJobExecutions(jobId)` — GC job summary plus version-sorted immutable plan-only execution history
- `getGcJobReclamationPreview(jobId)` — read-only guarded reclamation preview (candidates, blockers, guard blockers, grace state, plan digest)
- `listGcJobReclamations(jobId)` — version-sorted immutable GC reclamation attempt history
- `listGcJobReclamationApprovals(jobId)` — version-sorted immutable GC reclamation approval decision history

These wrap the anonymous read-only `/v1/time-aware/*` management reads
(temporal filters over commit and pointer metadata, navigation details,
version-sorted ref and workspace lifecycle history, manifest/GC job details,
GC job execution history, GC reclamation preview and attempt history,
retention-root analysis, GC plan preview, and GC job summaries). List filters
require both pointer metadata and target/base commit visibility; detail reads
return 404 outside visibility. They never create commits, workspaces, or GC
jobs and never execute or reclaim GC.

### Discovery
- `search({ query, type?, mode?, sort?, connector?, namespace_id?, limit? })` — keyword substring or deterministic semantic search; semantic results include bounded ontology-expansion evidence when the skill's active version binds a skill-area ontology

`namespace_id` is an optional public catalog filter, not a private-read
authorization boundary. Summaries include `namespace_id`; legacy records report
`global`. See `docs/namespaces.md`.

### Ontology governance
Read-only, advisory ontology governance reads over the anonymous API GETs:
fail-closed postures, no writes, gates, or automatic recertification. The
client still propagates its configured `apiToken` and extra headers (e.g.
Cloudflare Access service tokens).

- `getOntologyCurrent()` — operator-approved current declarations and immutable history
- `getOntologyDrift(baseOntologyVersion, { target_ontology_version? })` — structural drift against an explicit target or verified operator-current
- `getOntologyImpact({ ontology_kind?, lifecycle?, entity_type?, base_ontology_version?, limit?, offset? })` — bounded recertification impact queue for `skill_area` (default) or `registry_shape`
- `getPublishedOntologyImpact({ ontology_kind?, publication_urn, validation_report_artifact_urn, target_ontology_version? })` — one exact published or lifecycle-deprecated validation report against operator-current or an explicit target for `skill_area` (default) or `registry_shape` (`ontology_kind`; item preserves `lifecycle_status`)
- `getLatestPublishedOntologyImpact({ ontology_kind?, target_ontology_version?, entity_type?, limit?, offset? })` — read-only deterministic latest strict report per lifecycle-published version (`complete`/`truncated`/`concurrent_modification`/`not_evaluated` status, explicit truncation metadata, per-version assessments with `candidate_reports`/`skipped_reports`, deterministic `selection_sha256`; no partial latest claims, no writes)

### TUF metadata (read-only)
Read-only inspection over the anonymous TUF GETs; no TUF repository-metadata
writes or signing-key custody. The client propagates its configured `apiToken`
and extra headers (e.g. Cloudflare Access service tokens), and exposes the
API's explicit disabled/unbootstrapped errors as `RegistryClientError`.

- `getTufStatus(repositoryId)` — current root/targets plus optional snapshot/timestamp/mirrors/delegated metadata details and validity posture (`consistent_snapshot`, `delegated_targets`, optional `mirrors`, `root_valid`/`targets_valid`/`snapshot_valid`/`timestamp_valid`/`mirrors_valid`)
- `fetchTufMetadata(repositoryId, { role, version?, roleName? })` — exact wire bytes, parsed document, local SHA-256, and `digest_verified` (`true` only when `Content-Digest` matches the local re-hash); roles are `root`, `targets`, `snapshot`, `timestamp`, or `mirrors`; delegated targets metadata uses `role: 'targets'` plus `roleName`
- `getTufMetadata(repositoryId, { role, version?, roleName? })` — parsed document; fails closed (502) when the `Content-Digest` header is missing or mismatched
- `fetchTufTargetContent(repositoryId, targetPath)` — exact signed target bytes with a local re-hash and `digest_verified` (resolves delegated roles)
- `verifyTufTarget(repositoryId, targetPath)` — opt-in target/publication/artifact verification verdict including `targets_role` for delegated resolution (registry revocation still wins)

### TUF online timestamp renewal (authenticated)

- `renewTufTimestamp(repositoryId, { min_remaining_seconds?, lifetime_seconds? })`
  sends `POST /v1/tuf/repositories/{id}/timestamp/renew` with the client's
  bearer token; local validation enforces repository ID shape and bounded
  0..31536000 / 1..31536000 integer inputs before network. The API requires
  TUF + configured external `TUF_SIGNER_URL` signer; signer output is untrusted
  and re-verified against current trusted root role keys/threshold/PQC.
  Returns the accepted/skipped renewal summary (`renewed`/`skipped`/`created`,
  `reason`, accepted `details`, versions, expiry, clamping flags, remaining
  seconds, sanitized `signer` metadata). Fresh timestamp -> `200` skipped;
  created -> `201`; identical deterministic replay -> `200`; signer failures
  `502`/`503`; threshold/PQC/expiry/version conflicts `409`. See
  `docs/tuf-signer-custody.md`.

### TUF client-state custody (authenticated, per-principal)
Authenticated custody over `/v1/tuf-client-state/{repositoryId}` (the client
must be constructed with an `apiToken`). Custody pointers and records are
isolated to the authenticated principal and repository; reads require
authentication and writes require the `tuf:write` scope. The server validates
the minimal v1 state envelope, stores a canonical JCS JSON snapshot in CAS
under a 1 MiB cap (raw request body 2 MiB), and advances a revisioned pointer
with optimistic concurrency. Snapshot bytes live in the shared content-addressed
artifact store and are retrievable by digest through the anonymous artifact API,
so custody is not a secret store; do not place secrets in state. Custody does
not run the SDK full schema/binding parser or cryptographically authenticate the
state — verify retrieved state offline with `verifyTufClientState` against a
pinned root before trusting it.

- `getTufClientState(repositoryId)` — latest custody record (`repository_id`, `revision`, `state_sha256`, `length`, `state`, timestamps); 404 `TUF_CLIENT_STATE_NOT_FOUND` when absent or cleared
- `putTufClientState(repositoryId, { state, expectedRevision? })` — create at revision 1 (201), or replace live state at `expectedRevision` (200); an `expectedRevision` on an absent record fails 404 `TUF_CLIENT_STATE_NOT_FOUND`, and missing/stale revisions fail 409 `TUF_CLIENT_STATE_CONFLICT`; after a clear, a PUT recreates at the next revision (with or without the tombstone `expectedRevision`); 400/413 validation/limit errors, 503 disabled/unbootstrapped
- `deleteTufClientState(repositoryId, { expectedRevision })` — clear the pointer at the expected revision (monotonic tombstone; CAS snapshots remain immutable; a later PUT recreates at the next revision)

### Trust / transparency
- `listPublicKeys({ limit?, offset? })` — read-only trusted public key summaries (optional pagination; `PUBLIC_KEY_NOT_FOUND` is a 404 on detail reads)
- `getPublicKey(keyRef)` — read-only trusted public key record with linked artifact references (404 `PUBLIC_KEY_NOT_FOUND` for missing keys)
- `getTrustRootPosture({ expiring_within_days? })` — read-only key windows, rotation chain links/evidence, and expiring/expired/revoked/superseded-without-successor attention list (optional 1..365-day expiry window)
- `getAttention({ category?, severity?, expiring_within_days? })` — read-only fail-soft attention inbox aggregate
- `listTransparencyLogs()`
- `getTransparencyLog(logId)`
- `getTransparencyLogVerification(logId)` — read-only verification verdict plus read-time historical `checkpoint_chain` analysis (body bindings, checkpoint signatures, adjacent same-size/growth links, and linked CAS consistency-proof verification), per-source observation provenance, and split-view forensics summary
- `getTransparencyLogTimeline(logId)`
- `getWitnessCoverage({ include_scoring? })` — read-only trust-aware cross-log witness coverage from currently-trusted cryptographic evidence (per-log/total checkpoints witnessed, recency, cross-log totals, witness/log trust status; revoked/untrusted entries contribute zero counts); optional boolean `include_scoring` adds advisory deterministic trust scoring never read by gates
- `listAdvisories({ limit?, offset? })` / `getAdvisory(advisoryId)` — read-only recorded threat-intel advisories with signature verification state and matched publications/outcomes (404 `ADVISORY_NOT_FOUND` for missing records)
- `listPolicyPackages()` / `getPolicyPackage(policyVersion)` — read-only policy packages with normalized gates (`null` when unreadable) and shapes (`POLICY_PACKAGE_NOT_FOUND` for missing records; no gate execution or writes)
- `simulatePolicyPackage(policyVersion, { publication_urns })` — dry-run a registered policy against 1..25 publication URNs with zero lifecycle side effects (per-target conformity/failures/violations and policy layer resolution; 404 `POLICY_PACKAGE_NOT_FOUND` for missing policies; requires an API token with `policies:write` scope on the HTTP route)
- `listOntologyPackages()` / `getOntologyPackage(ontologyVersion)` — read-only ontology packages with supersession lineage, kind/format, canonical RDF digest, and document (`ONTOLOGY_PACKAGE_NOT_FOUND` for missing records; no writes, currency inference, or recertification)
- `listDeFactoTerms({ status? })` / `getDeFactoTermsAnalysis({ ontology_version?, origin?, since?, until?, window_days? })` — read-only de facto vocabulary terms and advisory corpus analysis with additive privacy-bucketed runtime observation summaries (optional exact status/ontology-version, origin all/draft_validation/runtime_observation, since/until, and window_days 1..365 filters; no writes, candidate recording, review/promotion, or ontology mutation; runtime ingestion is API-only)
- `listEvents({ event_type?, publication_urn?, logical_key?, since?, until?, after_position?, limit? })` — read-only governance lifecycle event feed (newest-first, or ascending with `after_position`; exact filters, inclusive `since`/`until` on newest-first reads only, `limit` 1..200; no writes and SSE remains API-only)
- `listWebhookSubscriptions({ limit?, offset? })`, `getWebhookSubscription(subscriptionId)`, `listWebhookDeliveries(subscriptionId, { limit?, offset? })` — authenticated read-only webhook subscription/cursor and durable delivery history inspection (GET-only; no signing secret returned; 404 `WEBHOOK_SUBSCRIPTION_NOT_FOUND` for missing subscriptions; no MCP exposure or mutations)
- `getGovernanceLog()`
- `getGovernanceLogProof(leafIndex)` / `replayGovernanceLog()` — read-only RFC 6962 inclusion proof and root-recomputation replay check for the internal governance Merkle log (404 `GOVERNANCE_LOG_LEAF_NOT_FOUND` for missing leaves)
- `getGovernanceTransparencyComparison()` — read-only governance-log/companion-log anchoring comparison (`consistent`/`companion_empty`/`divergent`; 409 `TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED` when the companion is not configured)
- `getRecertificationQueue({ state?, entity_type?, limit?, offset? })` — read-only freshness-derived due/approaching recertification queue (`state`: `due`/`approaching`/`all`, `entity_type`: `skill`/`agent`/`all`, `limit` 1..200); no writes or automatic recertification
- `listRevalidationJobs()` / `getRevalidationJob(jobId)` — read-only durable revalidation job records (including explicit `scope: "ontology_impact"` jobs and their recorded ontology-impact/count properties); no writes or job execution
- `getGraphSubgraph({ root_urn, depth? })`
- `listTasks({ limit?, offset?, operation?, skill_key?, agent_key? })` / `getTask(taskUrn)` — lifecycle task lineage
- `getUsageSignal({ publication_urn?, artifact_sha256? })` — read-only aggregate usage counts/timestamps for exactly one target; returns the signal or `null` when unrecorded (no identities)
- `listPendingReviews()` — read-only pending human-review queue (sorted validated/published versions not approved; no review decisions or writes)
- `getUsageFeedback({ publication_urn, window_days? })` — bounded advisory consumer reliability summary; no actor identities (404 `USAGE_FEEDBACK_PUBLICATION_NOT_FOUND` for missing versions)
- `fetchArtifact({ sha256 | artifact_urn })` — bytes re-hashed locally
- `getArtifactRetention({ sha256 | artifact_urn })` — read-only WORM immutability report (`sha256`, `present`, `object_lock` mode/retention/legal-hold or null, `immutability_enforced`; 404 `ARTIFACT_NOT_FOUND` for missing artifacts)

## Client-side verification (verify before load)

Do not trust a publication just because the API served it — reproduce the
verdict locally:

```ts
import {
  RegistryClient,
  sha256Hex,
  verifyDetachedSignature,
  verifyEnvelopeSignatures,
  verifyRfc6962InclusionProof,
  selectTufMirrorCandidates,
  verifyTufClientState,
  verifyTufMirrorsMetadata,
  verifyTufRootMetadata,
  verifyTufTargetsMetadata,
  rfc6962LeafHash,
} from '@signet-registry/sdk';

const client = new RegistryClient({ baseUrl, apiToken });
const envelope = await client.getSkillPublicationEnvelope('skill:access-review', 1);

// Trusted keys are registry records whose PEM lives in CAS.
const keys = await client.listPublicKeys();
const keyRef = keys.public_keys[0].key_ref;
const key = await client.getPublicKey(keyRef);
const pemArtifact = await client.fetchArtifact({ artifact_urn: key.artifacts[0].artifact_urn });
const pem = new TextDecoder().decode(pemArtifact.bytes);

const verdict = verifyEnvelopeSignatures({
  envelope,
  resolvePublicKey: (ref) => (ref === keyRef ? pem : undefined),
});
if (!verdict.canonical_json_sha256_matches || !verdict.all_signatures_valid) {
  throw new Error('publication did not verify');
}

const artifact = await client.fetchArtifact({ sha256: envelope.artifacts[0].sha256 });
if (!artifact.digest_verified) throw new Error('artifact bytes do not match their digest');
```

All offline TUF verifiers and verified mirror/fetch/update/refresh helpers
require PQC-only thresholds by default (`requirePqc` defaults true; Python SDK
`require_pqc=True`). Every role threshold—root, targets, delegated targets,
snapshot, timestamp, mirrors, and both old/new root thresholds during
rotation—must be met by valid ML-DSA (FIPS 204: ML-DSA-44/65/87) signatures
alone; classical signatures are still verified/reported but do not count, and
insufficient PQC fails
closed with `TUF_PQC_THRESHOLD_NOT_MET`. Pass `requirePqc: false` only as an
explicit interoperability/testing opt-out for classical signatures.
Non-boolean values fail with `TUF_OPTION_INVALID`.

- `verifyTufRootMetadata({ root, expectedSha256 | previousRoot, previousRoot?, repositoryId?, now?, requirePqc? })`
  verifies a local TUF root offline (bytes or UTF-8 text) and requires at least
  one trust anchor: exact `expectedSha256` root digest pin or `previousRoot`
  (or both). Checks root self-threshold, non-expiry, and, with `previousRoot`,
  old-root self-threshold, dual-threshold rotation (old root keys/role over
  new signed bytes), version `+1`, non-shortened expiry, and consistent-
  snapshot downgrade rejection. Returns `{ valid, consistent_snapshot, reason,
  checks, ... }`; missing anchors and profile/crypto failures return
  `valid: false` (`TUF_ROOT_ANCHOR_REQUIRED` when unanchored) rather than
  throwing.
- `verifyTufSnapshotMetadata({ root, snapshot, expectedRootSha256, targets?, delegatedRoles?, previousSnapshot?, repositoryId?, now? })`
  verifies a local snapshot document against the pinned root: root
  threshold/expiry, root-configured snapshot role, snapshot threshold/root
  binding/expiry bounds, optional `previousSnapshot` version `+1` progression
  (`TUF_VERSION_ROLLBACK`), optional exact `targets.json` meta binding
  (`TUF_SNAPSHOT_TARGETS_MISMATCH`), and optional supplied `delegatedRoles`
  meta bindings (`TUF_SNAPSHOT_DELEGATED_MISMATCH`). Missing role fails
  `TUF_SNAPSHOT_ROLE_NOT_CONFIGURED`; supplied targets/delegated documents are
  caller-trusted local binding inputs.
- `verifyTufTimestampMetadata({ root, timestamp, expectedRootSha256, snapshot?, previousTimestamp?, repositoryId?, now? })`
  verifies a local timestamp document against the pinned root: root
  threshold/expiry, root-configured timestamp role, timestamp threshold/root
  binding/expiry bounds, optional `previousTimestamp` version `+1` progression
  (`TUF_VERSION_ROLLBACK`), and optional exact `snapshot` meta binding plus
  timestamp-within-snapshot expiry bound (`TUF_TIMESTAMP_SNAPSHOT_MISMATCH` /
  `TUF_TIMESTAMP_EXPIRY_INVALID`). Missing role fails
  `TUF_TIMESTAMP_ROLE_NOT_CONFIGURED`; the supplied snapshot is a
  caller-trusted local binding input.
- `verifyTufMirrorsMetadata({ root, mirrors, expectedRootSha256, previousMirrors?, repositoryId?, now? })`
  verifies local mirrors metadata against the pinned root digest: root
  threshold/expiry, root-configured mirrors role, mirrors threshold under the
  root role/keys, exact root version/digest binding, mirrors non-expiry and
  expiry within root expiry, and optional `previousMirrors` version `+1` or
  byte-identical replay (`TUF_VERSION_CONFLICT` for different same-version
  bytes; `TUF_VERSION_ROLLBACK` for skipped/rollback versions). Returns a
  structured `TufMirrorsVerification` including `mirror_count` and checks
  (`mirrors_role_configured`, `mirrors_threshold_verified`,
  `root_binding_verified`, `mirrors_expiry_within_root`, `not_expired`,
  `version_progression_verified`). `previousMirrors` is parsed as a
  caller-trusted local version hint and is not re-authenticated against the
  pinned root.
- `selectTufMirrorCandidates({ root, mirrors, expectedRootSha256, kind, path, previousMirrors?, repositoryId?, now? })`
  verifies mirrors metadata offline and returns ordered matching mirror
  candidates (`mirror_index`, `urlbase`, `path_prefix`, constructed `url`,
  `matched_pattern`, optional `custom`) for a safe relative metadata/target
  `path`, with `*`/`?` content-pattern matching and URL construction from
  `urlbase` plus `metapath`/`targetspath`. Patterns match the requested
  repository-layout path (metadata filenames or target filenames, including the
  `<parent-dirs>/<sha256>.<basename>` consistent-snapshot target layout);
  selection paths allow 1-16 segments up to 300 characters each and total
  length at most 600 characters (covering 265-character hash-prefixed target
  basenames and nested target paths); mirror content patterns are capped at
  600 characters and 16 segments. Invalid requests fail
  `TUF_MIRROR_SELECTION_INVALID`; no match fails `TUF_MIRROR_NOT_FOUND`; failed
  metadata verification propagates its reason with empty candidates. No
  network requests or downloads.
- `fetchTufMirrorResource({ root, mirrors, expectedRootSha256, kind, path, previousMirrors?, repositoryId?, now?, expectedSha256?, expectedLength?, maxBytes?, timeoutMs?, fetchFn? })`
  verifies mirrors metadata/selects candidates offline first, then fetches one
  metadata or target resource from matching mirrors in declared priority order
  within one shared timeout budget (default 10,000 ms; 1..60,000). Requests use
  `GET` with no credentials/auth headers; redirects (3xx) and non-200
  responses are refused; bodies are streamed under `maxBytes` (default 1 MiB;
  1..16 MiB) with timeout cancellation; optional `expectedLength` and
  `expectedSha256` checks fail closed and allow failover to the next mirror.
  Returns `{ valid, reason, fetched, url, sha256, length, attempts, bytes }`
  (selection failures propagate with empty candidates/attempts; invalid fetch
  options fail `TUF_MIRROR_FETCH_INVALID`; exhausted candidates fail
  `TUF_MIRROR_FETCH_FAILED`; success reason is `fetched`). The fetch helper
  does not verify TUF metadata signatures itself.
- `fetchTufVerifiedMetadata({ root, mirrors, expectedRootSha256, previousMirrors?, previousTargets?, previousSnapshot?, previousTimestamp?, previousDelegatedRoles?, repositoryId?, now?, maxBytes?, timeoutMs?, fetchFn? })`
  verifies the pinned root and fetches+verifies the current metadata bundle in
  dependency order through the bounded mirror fetch path: `timestamp.json` →
  snapshot (`<version>.snapshot.json` for consistent snapshots, else
  `snapshot.json`) → targets (`<version>.targets.json`, else `targets.json`) →
  sorted snapshot-bound delegated roles (`<version>.<role>.json`, else
  `<role>.json`). One shared timeout budget (default 10,000 ms; 1..60,000)
  bounds fetch attempts across all documents (expired budget before a document
  fetch or final verification fails `TUF_METADATA_SYNC_TIMEOUT`; crypto/
  selection overhead outside fetch calls is not separately metered); each
  document is size-capped by `maxBytes` (default 1 MiB; 1..16 MiB). Signed
  snapshot/targets/delegated length and SHA-256 metadata are forwarded as
  expected fetch checks so corrupt mirror bytes fail over before final chain
  verification. Legacy root/targets repositories sync unversioned
  `targets.json`; consistent roots without paired snapshot/timestamp roles fail
  `TUF_METADATA_SYNC_REQUIRES_SNAPSHOT_ROLES`. Invalid options fail
  `TUF_METADATA_SYNC_INVALID`; fetch/timestamp/snapshot/legacy-targets
  verification failures propagate with `failed_path` and aggregate `attempts`;
  final full-chain verification failures attach `verification` without
  `failed_path`.
  Success returns `{ valid, reason: 'synced', root_sha256, root_version,
  repository_id, consistent_snapshot, timestamp?, snapshot?, targets?,
  delegated?, verification, attempts }`, where each document carries `path`,
  `url`, `sha256`, `length`, `attempts`, and verified `bytes`. Root rotation
  is handled by the separate `fetchTufVerifiedRootUpdate` helper; multi-target
  installation and timestamp scheduling are not performed by this helper (use
  `fetchTufVerifiedTargets` and `createTufInstallState` for bounded target
  installation/inventory); the verified result can be persisted locally with
  `createTufClientState`.
- `fetchTufVerifiedTarget({ root, mirrors, expectedRootSha256, targetPath, previousMirrors?, previousTargets?, previousSnapshot?, previousTimestamp?, previousDelegatedRoles?, repositoryId?, now?, maxBytes?, timeoutMs?, fetchFn? })`
  runs `fetchTufVerifiedMetadata` first, validates the canonical relative
  target path (1-16 safe segments, total at most 512 ASCII characters;
  `TUF_TARGET_PATH_INVALID`), resolves it through top-level targets or
  pre-order delegated targets (segment-aware `*`/`?` and whole-segment `**`
  path globs, path-hash-prefix scopes, terminating semantics, cycle/depth
  bounds; not found fails `TUF_TARGET_NOT_FOUND`), then downloads the
  hash-prefixed basename
  `<parent-dirs>/<sha256>.<basename>` filename for consistent snapshots
  (plain `<targetPath>` for legacy roots) through the bounded mirror fetch path using
  signed target length/SHA-256 checks. The shared timeout budget spans metadata
  sync and target download (exhausted before target download fails
  `TUF_TARGET_FETCH_TIMEOUT`); target content larger than `maxBytes` fails
  `TUF_MIRROR_FETCH_TOO_LARGE`. Metadata/target fetch and oversized-target
  failures carry `failed_path`, metadata context, and aggregate attempts;
  path-validation and target-resolution failures leave `failed_path` unset.
  A target download timeout inside mirror fetch reports
  `TUF_MIRROR_FETCH_FAILED` with a `TUF_MIRROR_FETCH_TIMEOUT` attempt;
  `TUF_TARGET_FETCH_TIMEOUT` fires only when the shared budget is already
  exhausted before target download starts. Success returns
  `{ valid, reason: 'fetched',
  root_sha256, root_version, repository_id, consistent_snapshot, target_path,
  targets_role, targets_version, target_sha256, length, document, metadata,
  attempts }`, where `document` carries `path`, `url`, `sha256`, `length`,
  `attempts`, and verified `bytes`. Only signed target digest/length are
  verified; registry publication verification/revocation remain separate.
  `result.metadata` can be persisted locally with `createTufClientState`.
  Use `fetchTufVerifiedTargets` for a bounded multi-target batch and
  `createTufInstallState` for bounded target install inventory.
- `fetchTufVerifiedTargets({ root, mirrors, expectedRootSha256, targetPaths, previousMirrors?, previousTargets?, previousSnapshot?, previousTimestamp?, previousDelegatedRoles?, repositoryId?, now?, maxBytes?, timeoutMs?, fetchFn? })`
  validates 1..32 unique canonical `targetPaths` before any network request
  (1-16 safe relative segments, total at most 512 ASCII characters;
  case-insensitive exact and file/directory prefix collisions rejected), resolves
  every path through top-level or pre-order delegated targets
  before downloading any target, and runs one verified metadata sync plus
  sequential verified target downloads with signed length/SHA-256 checks under
  one shared timeout budget across metadata sync and all target downloads
  (bounds fetch attempts; mirror selection/verification crypto overhead outside
  fetch calls is not separately metered and is incurred per target).
  `maxBytes` applies per metadata document and per target; retained bytes are
  bounded by `maxBytes × (metadata documents + targets)` (up to 67 metadata
  documents plus 32 targets). Returns
  `{ valid, reason, root_sha256, root_version?, repository_id?,
  consistent_snapshot?, target_paths, targets, failed_path?,
  failed_target_path?, metadata?, attempts }`, where each `targets` entry has
  `{ target_path, valid, reason, message?, targets_role?, targets_version?,
  target_sha256?, length?, failed_path?, document?, attempts }` (per-target
  `attempts` are target-fetch attempts). Invalid/duplicate/over-32 path batches
  fail `TUF_TARGET_PATHS_INVALID` (or `TUF_TARGET_PATH_INVALID`) before network;
  resolution failures fail before any target download; signed target length
  above `maxBytes` is checked per target during the download loop (earlier
  targets may already be fetched and retained in `targets` for diagnostics);
  download failures return previously verified entries plus the failing entry
  while overall `valid` is false. Publication verification/revocation are not
  performed; `createTufInstallState` persists or merges bounded install
  inventory from the result.
- `createTufInstallState(result, previousState?)`, `serializeTufInstallState(state)`, and `parseTufInstallState(document)`
  persist and merge bounded target install inventory from a successful
  `TufVerifiedTargetsResult` (`state_version: 1`, `repository_id`, and sorted
  `targets` keyed by canonical multi-segment target path with `sha256`, `length`,
  `targets_role`, `targets_version`, `root_sha256`, and `root_version` from the
  verified batch that installed/updated the entry). `createTufInstallState`
  requires 1..32 successfully verified batch entries, checks each document
  digest/length/layout, and optionally merges a previous state: repository ID
  must match, previously recorded entries not in the new batch are preserved,
  requested paths replace their entries with the new context, and
  case-insensitive path conflicts are rejected. Parsing/serializing validates
  strict JSON/UTF-8/schema/allowed fields, safe-integer versions/lengths,
  case-insensitively unique canonical target paths without file/directory
  prefix conflicts, 64-hex digests, at most 256
  accumulated entries, and a 1 MiB document size cap; serialization produces
  deterministic key order (JavaScript integer-index-like keys follow JS object
  ordering, so TS/Python bytes may differ in order for such paths while
  parsing is order-independent). Validation failures throw
  `TufVerificationError` with code `TUF_INSTALL_STATE_INVALID`. State is
  caller-managed local inventory (not cryptographically authenticated):
  parsing is structural only, does not re-verify metadata signatures/root
  trust, does not itself inspect installed files on disk (see
  `verifyTufInstallState` below for caller-supplied byte/length/digest
  verification), and is not a substitute for verifying metadata/targets; the
  SDK inventory helpers do not delete/prune files on disk or reconcile files
  absent from the inventory (see `pruneTufInstallState` below for in-memory
  state-entry removal; CLI `tuf prune-installed-targets` performs bounded local
  verified deletion).
- `verifyTufInstallState(state, files)` validates install state structurally
  (invalid state throws `TufVerificationError` with code
  `TUF_INSTALL_STATE_INVALID`) and verifies caller-supplied bytes/UTF-8 text for
  each recorded target path against its recorded length and SHA-256. Returns
  `{ valid, reason, message?, repository_id, checked, verified, failed,
  missing, targets }` where `targets` are sorted verdicts `{ target_path, valid,
  status: 'verified'|'missing'|'length_mismatch'|'digest_mismatch'|'invalid',
  reason, message?, expected_sha256, expected_length, actual_sha256?,
  actual_length?, targets_role, targets_version, root_sha256, root_version }`.
  Missing files report `TUF_INSTALLED_TARGET_MISSING`; mismatches report
  `TUF_INSTALLED_TARGET_LENGTH_MISMATCH`/`TUF_INSTALLED_TARGET_DIGEST_MISMATCH`;
  invalid values or files mappings report `TUF_INSTALLED_TARGET_INVALID`.
  `failed` includes missing entries; extra files not recorded in state are
  ignored. Verification is read-only and structural: it does not re-verify
  metadata/signatures/root trust or touch files.
- `pruneTufInstallState(state, targetPaths)` removes explicitly selected
  recorded targets from an install-state inventory in memory. It validates the
  state structurally (invalid state throws `TufVerificationError` with code
  `TUF_INSTALL_STATE_INVALID`), requires 1..32 unique canonical target paths
  (case-insensitive duplicate and prefix rejection) that are all recorded in state
  (invalid selection throws code `TUF_INSTALL_PRUNE_INVALID`), and returns
  `{ state, removed, remaining_target_paths }` without mutating the input:
  `state` is the new normalized pruned inventory (possibly with empty
  `targets`), `removed` lists sorted `{ target_path, sha256, length,
  targets_role, targets_version, root_sha256, root_version }` entries, and
  `remaining_target_paths` lists sorted remaining paths. It is a pure
  in-memory state transformation: it does not inspect, verify, or delete files
  and does not re-verify metadata/signatures/root trust.
- `fetchTufVerifiedRootUpdate({ root, mirrors, expectedRootSha256, previousMirrors?, repositoryId?, now?, maxRootUpdates?, maxBytes?, timeoutMs?, fetchFn? })`
  verifies the pinned current root before any fetch and fetches a bounded
  next-version root update chain through mirrors metadata verified against the
  current pinned root (the original root/mirrors URL allowlist is reused;
  mirrors metadata must authorize the root paths or selection fails with
  `TUF_MIRROR_NOT_FOUND`). Consistent-snapshot roots fetch sequential
  `<n>.root.json` files and stop when every matching mirror returns HTTP 404
  for the next version; legacy roots fetch unversioned `root.json` once
  (identical digest reports `up_to_date`; skipped versions fail
  `TUF_VERSION_ROLLBACK`), and when every matching mirror returns HTTP 400 or
  404 for `root.json` a bounded fallback probes `<version+1>.root.json` and
  continues versioned updates (legacy→consistent transitions and lagging
  legacy clients with available intermediate roots; unversioned roots that
  enable `consistent_snapshot` continue versioned updates, and all-404 after
  at least one applied fallback update ends the chain). Each applied update is
  verified with old-root/new-root thresholds, version `+1`, strictly later
  expiry progression, and no consistent-snapshot downgrade, with fetched bytes
  cross-checked against the fetch result SHA-256. Options include shared
  timeout budget (default 10,000 ms; max 60,000; selection/crypto overhead
  outside fetch calls is not separately metered), per-document `maxBytes`
  (default 1 MiB; max 16 MiB; retained update bytes bounded by
  `maxRootUpdates × maxBytes`), and `maxRootUpdates` 1..32 (default 8; one
  bounded probe detects `TUF_ROOT_UPDATE_LIMIT_EXCEEDED`). Returns `{ valid,
  reason: 'updated'|'up_to_date', repository_id?, consistent_snapshot?,
  previous_root_sha256, previous_root_version?, root_sha256, root_version?,
  updated, root, updates, failed_path?, attempts }`, where `root` is the final
  verified root bytes context (`{ version, sha256, length, bytes }`) and
  `updates` lists fetched updates (`path`, `url`, `version`, `sha256`,
  `length`, `consistent_snapshot`, `attempts`, `bytes`). Failures are all-or-nothing: base pinned-root
  context with `valid: false`, empty `updates`, no `root`, and aggregate
  `attempts`; fetch/verification failures carry `failed_path`, while
  pre-network root-pin/option failures do not. Invalid options fail
  `TUF_ROOT_UPDATE_INVALID`. `TUF_ROOT_UPDATE_TIMEOUT` fires only when the
  shared budget is exhausted before a fetch starts; an in-fetch mirror/body
  timeout yields `TUF_MIRROR_FETCH_FAILED` with a `TUF_MIRROR_FETCH_TIMEOUT`
  attempt. It does not itself re-sync metadata or update client state after
  rotation; use `refreshTufClient` below to compose root update, reissued
  mirrors verification, metadata sync, and new client state.
- `refreshTufClient({ root, mirrors, expectedRootSha256, updatedMirrors?, previousState?, previousMirrors?, previousTargets?, previousSnapshot?, previousTimestamp?, previousDelegatedRoles?, repositoryId?, now?, maxRootUpdates?, maxBytes?, timeoutMs?, fetchFn? })`
  composes a bounded root update, per-root mirrors verification, verified
  metadata sync, and `TufClientState` creation under one shared fetch-attempt timeout
  budget. It verifies the input mirrors against the starting root, then
  traverses each applied root update in order: for each root it fetches the
  next-version reissued mirrors document
  (`<previousMirrorsVersion+1>.mirrors.json` for consistent-snapshot roots or
  `mirrors.json` for legacy) through the currently verified mirrors/root pair
  and verifies it under that root with previous-mirrors progression, carrying
  the verified document into the next step. `updatedMirrors` replaces only the
  final step's fetch (verified locally under the final root with
  previous-mirrors progression from the preceding verified mirrors);
  intermediate steps are still auto-fetched/verified and fail closed when
  missing or invalid. When the root is unchanged and `updatedMirrors` is
  omitted, input mirrors are reused; with `updatedMirrors` supplied on an
  unchanged root it is verified against input mirrors. Multi-root chains with
  per-root reissued mirrors are traversed when each successive mirrors document
  is reachable through the preceding verified mirrors (consistent-snapshot
  versioned files or legacy mirror URLs serving each reissue); legacy
  `mirrors.json` serving only the latest version fails closed. Root documents
  themselves are still fetched through the starting root-pinned mirrors.
  Metadata sync runs under the final root/verified mirrors with remaining
  budget and optional previous inputs or `previousState` (converted to previous
  inputs; must match starting root context and conflicts with raw previous
  inputs). Returns `{ valid, reason: 'refreshed', previous_root_sha256,
  previous_root_version?, root_sha256, root_version?, repository_id?,
  consistent_snapshot?, root_updated, root_update, mirrors_verification,
  mirrors, metadata, state?, failed_path?, attempts }` (`mirrors` is
  `{ version, sha256, length, bytes }`; aggregate `attempts` spans root update,
  optional mirrors fetch, and metadata sync). Failures propagate stage reasons
  (`TUF_ROOT_UPDATE_*`, `TUF_MIRROR_FETCH_*`/`TUF_MIRROR_NOT_FOUND` for auto
  mirrors fetch, `TUF_MIRRORS_*`, metadata sync codes), use
  `TUF_CLIENT_REFRESH_TIMEOUT` when the shared budget is exhausted before a
  subsequent stage fetch, `TUF_CLIENT_REFRESH_INVALID` for invalid input/state
  conflicts, and `TUF_CLIENT_STATE_INVALID` for invalid/mismatched previous
  state; failures retain completed earlier-stage context but omit `state`.
  Missing/invalid intermediate mirrors fail closed preserving completed
  `root_update` context and aggregate `attempts`; verification failures expose
  the failing intermediate `mirrors_verification`. State is returned but not
  persisted; target content and install inventory are untouched.
- `updateTufClient({ ...refreshTufClientInput, targetPaths, previousInstallState? })`
  composes refresh across root rotation with verified target resolution/download
  and bounded install-state creation/merge under one shared timeout budget.
  It validates 1..32 unique safe `targetPaths` and optional
  `previousInstallState` (case-insensitive path conflicts, 256-entry bound, and
  repository mismatch against `repositoryId`/`previousState`) before network, reuses
  the verified `refresh.metadata` bundle without a second metadata sync,
  downloads target content using the final verified root/mirrors context and
  remaining budget, and fails closed with refresh/target stage reasons,
  `TUF_CLIENT_UPDATE_TIMEOUT` when the budget is exhausted before target fetch,
  or `TUF_CLIENT_UPDATE_INVALID` for missing refresh context. Returns
  `{ valid, reason: 'updated', previous_root_sha256, root_sha256, root_version?,
  repository_id?, consistent_snapshot?, root_updated, target_paths, refresh,
  targets?, install_state?, failed_path?, failed_target_path?, attempts }`;
  target failures retain valid refresh context and omit `install_state`.
  Aggregate `attempts` combine refresh attempts with target fetch attempts
  without duplicating metadata attempts. It does not schedule timestamps,
  persist files, prune targets, or implement a complete TUF updater protocol.
- `checkTufStagedUpdate(input)` plans a bounded staged update without writes: it
  re-authenticates `previousState` against the pinned root, refreshes/verifies
  metadata, applies high-water rules (byte-identical same-version replay or
  exact `+1` root/targets/snapshot/timestamp/delegated progression; no
  consistent-snapshot downgrade or repository change), and returns
  `{ valid, reason: 'planned', previous_generation_id, previous_root_sha256,
  root_sha256, root_version?, repository_id?, consistent_snapshot?, root_updated,
  target_paths, targets (install/update/unchanged actions), install_target_paths,
  update_target_paths, unchanged_target_paths, all_install_target_paths,
  preserved_target_paths, versions, previous_versions?, state, attempts }`.
  It rejects raw previous-metadata inputs; CLI/UI callers should delete `state`
  before displaying summaries.
- `createTufStagedUpdate({ update, previousGenerationId?, previousState?,
  previousTargetFiles?, now?, requirePqc? })` builds an immutable staged
  generation bundle from a successful `updateTufClient` result. Preserved
  install-state targets must be supplied through `previousTargetFiles` (or come
  from the update batch); every target byte is checked against install state,
  client state is verified offline against the staged root, and the canonical
  manifest + file digests are re-verified before returning
  `{ valid, reason: 'staged', generation_id, manifest_sha256, repository_id,
  root_sha256, root_version, consistent_snapshot, require_pqc,
  previous_generation_id, previous_root_sha256, root_updated, versions,
  target_paths, file_count, total_bytes, manifest, manifest_bytes, files,
  client_state, install_state }`.
- `parseTufGenerationManifest(document)`, `verifyTufStagedUpdate({ manifest,
  files, generationId?, now?, requirePqc? })`, and
  `validateTufStagedUpdateHighWater(previousState, nextState)` verify staged
  generation manifests/file maps offline and expose the high-water rules. The
  canonical manifest (`signet-tuf-generation-v1`) binds repository/root/
  mirrors/metadata/targets/client-state/install-state digests and bounds
  (1 MiB manifest, 512 files, 16 MiB/file, 256 MiB total, 256 targets, 129
  metadata entries). Verification fails closed with
  `TUF_STAGED_UPDATE_INVALID`/`_ID_MISMATCH`/`_PQC_MISMATCH`,
  `TUF_GENERATION_CORRUPT`, and propagated TUF verdict reasons. The
  `security/tuf-interop-vectors/fixtures.json` corpus (external `python-tuf
  7.0.1` metadata + `securesystemslib 1.6.0` signatures) is used by the SDK
  verifier and staged-updater tests; the directory also includes standard
  Ed25519, P-384/RSA-PSS standard-canonical PEM-key, and TAP21 ML-DSA fixtures;
  `status.external_updater` reports the read-only standard-updater
  compatibility posture/blockers (including `canonicalization_incompatible`),
  and repository-layout
  target reads accept literal multi-segment paths used by external updaters.
- `createTufClientState(metadata)`, `serializeTufClientState(state)`, `parseTufClientState(document)`, and `tufClientStatePreviousInputs(state)`
  persist and restore bounded local TUF client state from a successful
  `TufMetadataSyncResult` (`state_version: 1`, `repository_id`, `root_sha256`,
  `root_version`, `consistent_snapshot`, optional `timestamp`/`snapshot`,
  `targets`, and optional sorted `delegated` role entries with `version`,
  `sha256`, `length`, `expires`, and UTF-8 `text`). Parsing/serializing
  validates strict schema/allowed fields, safe-integer/document
  length/SHA-256/expiry/version consistency, top-level vs delegated `role_name`,
  root-context binding of every embedded document, timestamp/snapshot pairing
  (both or neither; consistent-snapshot states require both; delegated roles
  require both), timestamp expires-within-snapshot order, snapshot
  targets/delegated meta bindings, timestamp snapshot binding, and active
  delegation-declaration role set match; chain-enabled legacy-layout bundles
  (`consistent_snapshot: false` with snapshot/timestamp/delegated metadata) are
  supported. Validation failures throw `TufVerificationError` with code
  `TUF_CLIENT_STATE_INVALID`. `tufClientStatePreviousInputs` returns
  `{ previousTargets, previousSnapshot?, previousTimestamp?,
  previousDelegatedRoles? }` suitable for passing to
  `fetchTufVerifiedMetadata`/`fetchTufVerifiedTarget`. State is caller-managed
  local cache, not server-custodied trust state: parsing is structural and does
  not re-verify metadata signatures or root trust, and previous inputs remain
  caller-trusted progression hints. It does not include mirrors metadata,
  target install inventory, or root rotation state. Use `verifyTufClientState`
  (below) to re-authenticate persisted state offline against a pinned root.
- `verifyTufClientState({ state, root, expectedRootSha256, repositoryId?, now?, requirePqc? })`
  parses/validates `state` (object, UTF-8 text, or bytes), requires the pinned
  root digest, matches the state root context (`root_sha256`, `root_version`,
  `repository_id`, `consistent_snapshot`) against the pinned root metadata, and
  runs full TUF chain verification over the embedded timestamp/snapshot/
  targets/delegated metadata. Returns `{ valid, reason, state_version,
  repository_id, root_sha256, root_version, consistent_snapshot, checks:
  { state_valid, root_sha256_matches_pin, state_root_sha256_matches,
  state_root_version_matches, state_repository_id_matches,
  state_consistent_snapshot_matches, metadata_verified }, chain? }`; failures
  return `valid: false` with an explicit reason and no writes/network calls.
  This is offline local-state re-authentication (separate from the authenticated
  custody methods above); it does not enforce a trusted version high-water mark,
  so rollback/freshness protection requires caller-maintained progression state.
- `verifyTufTargetsMetadata({ root, targets, snapshot?, timestamp?, delegatedRoles?, previousDelegatedRoles?, expectedRootSha256, previousTargets?, previousSnapshot?, previousTimestamp?, repositoryId?, now? })`
  verifies local targets offline against the required pinned root digest:
  root threshold/expiry, targets threshold under the root's targets role/keys,
  exact root version/digest binding, targets non-expiry and expiry within root
  expiry, top-level `role_name` absence, and optional `previousTargets` version
  `+1`. When the root declares snapshot/timestamp roles, `snapshot` and
  `timestamp` are required and verify the full chain (thresholds, root
  bindings, expiry bounds, exact targets/snapshot bindings, and optional
  previous snapshot/timestamp `+1` progression). Delegated roles reachable from
  `targets.delegations` must be supplied in `delegatedRoles` keyed by role name;
  each delegated document is checked for `signet.role_name`, root binding,
  delegating threshold, expiry bounds, nested delegations, and exact snapshot
  `<roleName>.json` version/length/SHA-256 binding. Optional
  `previousDelegatedRoles` inputs (keyed by role name) require every still-active
  delegated role to advance by exactly one version or replay identical bytes
  (`TUF_VERSION_ROLLBACK` otherwise), check the previous document's matching
  `signet.role_name`, and report
  `checks.delegated_version_progression_verified` (`null` when omitted, empty,
  or not evaluated); removed roles are ignored. Missing required chain
  inputs fail closed with `TUF_SNAPSHOT_REQUIRED`/`TUF_TIMESTAMP_REQUIRED`;
  supplying chain inputs for a legacy root fails closed with
  `TUF_SNAPSHOT_TIMESTAMP_UNEXPECTED`; missing delegated metadata fails with
  `TUF_DELEGATED_METADATA_REQUIRED`.
- `verifyEnvelopeSignatures` recomputes the canonical JSON digest from the
  served bytes and checks every detached signature (digest match + Ed25519 /
  Ed448 / RSA / ECDSA / **ML-DSA-65** verification) against your trusted keys.
  Canonical-RDF signatures additionally need `canonicalRdfBytes`.
- `verifyDetachedSignature` verifies a single `base64:`/`hex:` signature over
  arbitrary bytes. Algorithms: `ed25519`, `ed448`, `rsa-sha256`,
  `ecdsa-p256-sha256`/`ecdsa-sha256`, `ecdsa-p384-sha384`/`ecdsa-sha384`, and
  `ml-dsa-65` (FIPS 204 post-quantum; requires Node >= 24 / OpenSSL >= 3.5).
  Key type binds strictly to the algorithm label; encodings must be canonical
  (even-length hex, padded base64, no whitespace or garbage).
- `verifyProvenanceSignature` classifies a detached provenance signature as
  `valid` / `stale` / `invalid` against the canonical export bytes and the
  current export digest (fetch the signed artifact at `provenance_sha256`).
- `fetchArtifact` re-hashes the downloaded bytes and compares them with the
  requested digest and the `Content-Digest` header.
- `rfc6962LeafHash` + `verifyRfc6962InclusionProof` verify transparency-log
  inclusion proofs given the leaf payload/hash and the checkpoint root.

## Errors

All methods throw `RegistryClientError` on non-2xx responses:

```ts
try {
  await client.getSkill('skill:missing');
} catch (err) {
  if (err instanceof RegistryClientError) {
    console.log(err.status, err.code, err.message); // 404 SKILL_NOT_FOUND ...
  }
}
```

## Regenerating types

The committed `openapi.json` is the source of truth. To regenerate the typed
client after the API contract changes:

```bash
# 1. Dump the latest spec from service/api
cd service/api
npm run dump-openapi -- ../../client/registry-sdk/openapi.json

# 2. Regenerate types
cd ../../client/registry-sdk
npm run generate:types
```

## Development

```bash
npm run lint
npm run typecheck
npm test
npm run build
```
