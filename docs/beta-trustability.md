# Beta trustability package

> **Status:** delivered (roadmap worksession 45; folds in worksession 40's
> "safe to use" read surfaces). The readiness battery below is runnable today
> — the transcript is a real run against the local OrbStack demo.

This is the operator-facing package for a credible internal beta around
**trusted discovery/load and approved data/process skills**: what the beta
asserts, the checks that prove it, the certification recipe, and the read
surfaces that answer "is this safe to use?".

## 1. What the beta asserts

| Guarantee | Where it binds |
|---|---|
| **You can find it** | `registry.search` (+ semantic mode), tags, `signet://index`, trust-ranked listings |
| **You can trust the bytes** | frozen-envelope digest + detached/keyless signatures + transparency verdicts (`registry.verify_publication`, CLI, SDKs); verified-tolerant read gates |
| **You can prove where it came from** | PROV-O provenance + canonical RDF digest, review/validation/certification evidence, DSSE attestations |
| **Gates, not conventions** | policy packages drive publish/certify gates (`require_validation`, `require_human_review`, `require_signature`, `require_trusted_publisher`, `require_build_provenance`, `require_sbom`, `require_pqc_signature`, `required_ontology_version`); gate hints mirror lifecycle gate conditions, while `simulate` dry-runs shape validation only |
| **Bad news travels** | revocation + advisories, trust-event feed (+ SSE), `signet.lock` doctor failing closed within one CI cycle |

## 2. The readiness battery

`scripts/beta-readiness.sh` verifies a **running deployment's** trustability
posture — API + MCP health, the boundary fingerprint, the MCP tool surface
(including ontology governance, attention, threat-intel advisory records, skill/agent version history reads, time-aware navigation/planning reads, trusted public-key record reads, bounded graph subgraph reads, artifact retention reads, trust-root posture, witness coverage, task lineage, governance log inspection, governance transparency comparison, transparency log inspection, recertification/revalidation inspection, and TUF inspection reads), trust roots,
transparency posture, policy package gate readability and
PQC/ontology-gate coverage, recertification queue due/approaching counts,
operator-current ontology declaration status, ontology impact attention
(certified drift/unreadable/evidence-mismatch rows; current posture is checked
separately), certification share, review queue, data-source readiness,
advisories, and (when a lock file is given) the fail-closed lock doctor.

```bash
API_ORIGIN=http://127.0.0.1:3100 MCP_ORIGIN=http://127.0.0.1:3000 \
  API_TOKEN=... MCP_TOKEN=... LOCK_FILE=signet.lock \
  bash scripts/beta-readiness.sh
```

Every check prints `ok` / `WARN` / `FAIL` with its evidence. **WARN** is
honest but non-blocking (empty trust store, optional transparency sidecar,
beta metric targets); **FAIL** means the deployment is not safely operable
and exits non-zero. Run it after every deploy, before a beta demo, and in the
environment repo's pipeline.

Verified against the local demo in a historical **pre-expansion** run
(the transcript below has 11 results and predates the added policy-gate
readability detail plus recertification-queue, operator-current ontology, and
ontology impact attention checks; the tool-surface line reflects the current
74-tool list and data rows are otherwise older). Re-run
`scripts/beta-readiness.sh` for the current 14-check state:

```text
== beta readiness: api http://127.0.0.1:3100, mcp http://127.0.0.1:3000
ok    api /healthz
ok    mcp /healthz
ok    api boundary descriptor (auth dual / okta mock)
ok    mcp tool surface complete (74 tools)
ok    trusted public keys: 1
WARN  no transparency log registered (reconciliation reports companion_empty; embedding an external log is optional)
WARN  no policy packages registered (versions fall back to the unregistered default policy; gates are permissive)
WARN  certification share: 0/15 skills report a certified active version (beta target: >=90%)
WARN  review queue has 21 pending item(s)
ok    data sources ready (snowflake:mock athena:mock motherduck:mock)
ok    advisories: 0 recorded
== summary: 7 ok, 4 warn, 0 fail
```

(Current surface: 74 tools including `data.peek`, and six data-source
readiness rows — snowflake, athena, motherduck, pinot, kafka, kinesis.)

The demo's warnings are expected (no sidecar, no bound policy, seeded
versions are published rather than certified) — the battery reports state, it
does not paper over it.

## 3. Certification workflow (operator recipe)

What "certify it properly" means, end to end, with the evidence each step
leaves behind:

| Step | Command | Evidence produced |
|---|---|---|
| 1. Decide the gate policy | `POST /v1/policy-packages` (start from `docs/policy-templates/`) | versioned policy package (CAS digest) |
| 2. Predict the gates | `POST /v1/policy-packages/{v}/simulate` (also MCP `registry.simulate_policy_package`, TS/Python SDK `simulatePolicyPackage`/`simulate_policy_package`, CLI `registry-operator policy-packages simulate`), `GET .../versions/{v}/gate-hints` | shape-validation verdicts + lifecycle gate conditions explaining what would block — zero side effects |
| 3. Bind + validate | draft `governance.policy_version`, `POST .../validate` | `sh:ValidationReport` (graph + policy + ontology layers), RDFC-1.0 digest |
| 4. Human review | `POST .../review` (`review_role`) | `review_evidence` artifact (`sg:reviewedBy`) |
| 5. Sign | `POST .../signatures` (or `sign keyless` sign-then-publish in CI) | detached/keyless signature over the frozen envelope |
| 6. Certify | `POST .../certify` | `certification_evidence` (policy/ontology versions bound; optional expiry); evidence gates enforced here |
| 7. Prove it | `registry-operator verify publication` / `verify provenance` / `verify report-signatures`; `POST /v1/attestations` | locally re-computed verdicts; SLSA/SBOM attestations |
| 8. Hand off | `registry-operator pull`, `registry-operator lock` | verified bytes; pinned `signet.lock`; doctor in CI |
| 9. Keep it true | freshness signals → revalidation queue → `recertify` | re-certification evidence with a fresh window |

## 4. Safe-to-use read surfaces (worksession 40 fold-in)

| Question | Surface |
|---|---|
| Is it revoked / stale / unverified? | `GET .../versions/{v}/verification`, `registry.verify_publication` (verdicts re-computed on read; read gates deny revoked by default) |
| What's its trust posture in one read? | `trust_summary` on `registry.get_skill` / `registry.get_agent` (lifecycle, certification, freshness, usage, components exposed) |
| Which trusted public keys are registered, and what is one key's record? | API `GET /v1/public-keys?limit=<1..500>&offset=<>=0` and `GET /v1/public-keys/{keyRef}`, MCP `registry.list_public_keys` and `registry.get_public_key`, TS/Python SDK `listPublicKeys`/`list_public_keys` and `getPublicKey`/`get_public_key`, CLI `registry-operator trust-root keys [--limit 1..500] [--offset >=0]` / `trust-root key --key-ref <ref>`, or the anonymous read-only webapp page `/public-keys` (GET-only with local query validation, linked artifact references, missing selection 404 retaining the fetched list, and no writes or key-management controls) |
| What trust-root rotation posture applies? | `GET /v1/public-keys/trust-root-posture?expiring_within_days=N`, MCP `registry.get_trust_root_posture`, TS/Python SDK `getTrustRootPosture`/`get_trust_root_posture`, `registry-operator trust-root posture [--expiring-within-days 1..365]`, or the anonymous read-only webapp page `/trust-roots` (read-only key windows, rotation chain evidence, and expiring/expired/revoked/superseded attention list; webapp expiry-window filter validated locally with 400 and no API call on invalid input; no writes or secrets) |
| What cross-log witness coverage and advisory scoring exist? | `GET /v1/transparency-logs/witness/coverage[?include_scoring=true]`, MCP `registry.get_witness_coverage` (optional boolean `include_scoring`), TS/Python SDK `getWitnessCoverage`/`get_witness_coverage`, CLI `registry-operator transparency coverage [--include-scoring]`, or the anonymous read-only webapp page `/transparency` (optional advisory scoring select, local `include_scoring` validation with 400 and no API call on invalid input; read-only cryptographic-evidence coverage: per-log/total checkpoints witnessed, recency, cross-log totals, optional advisory deterministic scoring with components/weights/evidence; never read by gates) |
| Which policy and ontology packages are registered, and what do they contain? | API `GET /v1/policy-packages`, `GET /v1/policy-packages/{policyVersion}`, `GET /v1/ontology-packages`, `GET /v1/ontology-packages/{ontologyVersion}`, MCP `registry.list_policy_packages`, `registry.get_policy_package`, `registry.list_ontology_packages`, `registry.get_ontology_package`, TS/Python SDK `listPolicyPackages`/`list_policy_packages`, `getPolicyPackage`/`get_policy_package`, `listOntologyPackages`/`list_ontology_packages`, `getOntologyPackage`/`get_ontology_package`, CLI `registry-operator policy-packages list|get --policy-version <version>` / `ontology-packages list|get --ontology-version <version>`, or the anonymous read-only webapp page `/packages` (GET-only; local `policy_version`/`ontology_version` validation with 400 and no API call on invalid input; normalized policy gates null when unreadable; ontology lineage/kind/format/canonical RDF digest; missing selected packages preserve the fetched lists; no writes, gate execution, currency inference, or recertification) |
| Would a registered policy accept these versions (dry-run)? | API `POST /v1/policy-packages/{policyVersion}/simulate` (1–25 publication URNs), MCP `registry.simulate_policy_package`, TS/Python SDK `simulatePolicyPackage`/`simulate_policy_package`, or CLI `registry-operator policy-packages simulate --policy-version <version> --publication-urn <urn> ... --api-token <token>` (per-target conformity/failures/violations and resolved policy layer; `POLICY_PACKAGE_NOT_FOUND` for missing policies; malformed/missing targets reported per target; zero lifecycle side effects; API route requires `policies:write`) |
| Which de facto vocabulary claims exist, and where are they bound or unbound? | API `GET /v1/de-facto-terms[?status=...]`, `GET /v1/de-facto-terms/analysis[?ontology_version=...]`, MCP `registry.list_de_facto_terms`, `registry.get_de_facto_terms_analysis`, TS/Python SDK `listDeFactoTerms`/`list_de_facto_terms`, `getDeFactoTermsAnalysis`/`get_de_facto_terms_analysis`, CLI `registry-operator de-facto-terms list [--status ...]` / `analysis [--ontology-version ...]`, or the anonymous read-only webapp page `/de-facto-terms` (GET-only; local `status`/`ontology_version` validation with 400 and no API call on invalid input; sorted term records and fail-soft advisory corpus analysis; no writes, candidate recording, review/promotion, or ontology mutation) |
| How is a publication or artifact being used, and what reliability feedback exists? | API `GET /v1/usage-signals` (exactly one publication or artifact target), `GET /v1/usage-feedback` (exact publication version, optional 30/90-day window), MCP `registry.get_usage_signal`, `registry.get_usage_feedback`, TS/Python SDK `getUsageSignal`/`get_usage_signal`, `getUsageFeedback`/`get_usage_feedback`, CLI `registry-operator usage-signals get` (publication or artifact target) / `usage-feedback get --publication-urn <urn> [--window-days 30 or 90]`, or the anonymous read-only webapp page `/usage` (GET-only; local `publication_urn`/`artifact_sha256`/`window_days` validation with 400 and no API call on invalid input; unrecorded usage state, fail-soft signal/feedback sections, advisory feedback only; aggregate counts/timestamps only with no identities; privacy-suppressed feedback buckets and advisory posture never read by gates; missing feedback versions fail explicitly; no writes) |
| What governance events happened, and where are they anchored? | `GET /v1/events`, MCP `registry.list_events`, TS/Python SDK `listEvents`/`list_events`, CLI `registry-operator events list [--event-type <type>] [--publication-urn <urn>] [--logical-key <key>] [--since <iso>] [--until <iso>] [--after-position >=0] [--limit 1..200]`, or the anonymous read-only webapp page `/events` (read-only newest-first event feed, or ascending with `after_position`; exact filters, inclusive `since`/`until` on newest-first reads only, Merkle log positions/digests, local filter-length/cursor/limit validation with 400 and no API call on invalid input; no writes; the `/v1/events/stream` SSE feed remains API-only) |
| What is the internal governance Merkle log state, are leaf proofs available, and does replay match? | `GET /v1/governance-log`, `/v1/governance-log/proofs/{leafIndex}`, `/v1/governance-log/replay`, MCP `registry.get_governance_log`, `registry.get_governance_log_proof`, `registry.get_governance_log_replay`, TS/Python SDK `getGovernanceLog`, `getGovernanceLogProof`/`get_governance_log_proof`, `replayGovernanceLog`/`replay_governance_log`, CLI `registry-operator governance-log state|proof --leaf-index <n>|replay`, or the anonymous read-only webapp page `/governance-log` (read-only; local `leaf_index` validation with 400 and no API call on invalid input; missing leaves fail explicitly, retaining state/replay panels; no writes) |
| Is the internal governance log anchored in the companion transparency log? | `GET /v1/governance-log/transparency-comparison`, MCP `registry.get_governance_transparency_comparison`, TS/Python SDK `getGovernanceTransparencyComparison`/`get_governance_transparency_comparison`, CLI `registry-operator transparency comparison`, or the anonymous read-only webapp page `/transparency` (read-only anchoring verdicts `consistent`/`companion_empty`/`divergent`; a missing companion fails explicitly with `TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED`, matching the API's 409, and the webapp renders that inline while keeping logs visible) |
| Which transparency logs exist, are they verified, and what happened over time? | API `GET /v1/transparency-logs`, `/v1/transparency-logs/{logId}`, `/verification`, `/timeline`, MCP `registry.list_transparency_logs`, `registry.get_transparency_log`, `registry.get_transparency_log_verification`, `registry.get_transparency_log_timeline`, TS/Python SDK `listTransparencyLogs`/`list_transparency_logs`, `getTransparencyLog`/`get_transparency_log`, `getTransparencyLogVerification`/`get_transparency_log_verification`, `getTransparencyLogTimeline`/`get_transparency_log_timeline`, CLI `registry-operator transparency logs|log|log-verification|log-timeline`, or the anonymous read-only webapp page `/transparency` (GET-only; local `log_id`/`limit`/`offset`/`include_scoring` validation with 400 and no API call on invalid input; also renders witness coverage and governance-log comparison; read-only; missing logs fail explicitly; no writes; verification includes read-time `checkpoint_chain` analysis of body bindings, checkpoint signatures, same-size root agreement, and linked consistency-proof checks) |
| Which versions are due or approaching recertification, and what revalidation jobs exist? | API `GET /v1/recertification/queue`, `GET /v1/revalidation-jobs`, `GET /v1/revalidation-jobs/{jobId}`, MCP `registry.get_recertification_queue`, `registry.list_revalidation_jobs`, `registry.get_revalidation_job`, TS/Python SDK `getRecertificationQueue`/`get_recertification_queue`, `listRevalidationJobs`/`list_revalidation_jobs`, `getRevalidationJob`/`get_revalidation_job`, CLI `registry-operator recertification queue [--state ...] [--entity-type ...] [--limit ...] [--offset ...]` / `revalidation jobs|job --job-id <id>`, or the anonymous read-only webapp page `/revalidation` (GET-only job list and exact job detail with local `job_id` ≤200 validation, 400 and no API call on invalid input, and fail-soft sections; read-only; missing jobs fail explicitly; no writes, job execution, or automatic recertification) |
| What TUF root/targets/snapshot/timestamp/mirrors/delegated posture and target verdicts apply? | API `GET /v1/tuf/repositories/{repositoryId}/status`, `/root`, `/targets`, `/delegated/{roleName}`, `/snapshot`, `/timestamp`, `/mirrors`, `/target-content/{targetPath}`, `/verify/{targetPath}`, layout `/repository/metadata/{filename}` and `/repository/targets/{filename}`, MCP `registry.get_tuf_status`, `registry.get_tuf_metadata`, `registry.get_tuf_target_content`, `registry.verify_tuf_target`, TS/Python SDK TUF read methods, CLI `registry-operator tuf status|metadata|target-content|verify-target`, or the anonymous read-only webapp page `/tuf` (read-only; same `TUF_ENABLED`/`TUF_ROOT_BOOTSTRAP` config; disabled/unbootstrapped fail explicitly; raw SDK/CLI/webapp reads verify `Content-Digest` locally fail-closed, webapp returns 400 with no API call on invalid repository/role/version/delegated-role/path input and 502 on digest/JSON failures; TUF writes stay API-only) and offline local metadata verification via `registry-operator verify tuf-root|tuf-snapshot|tuf-timestamp|tuf-targets|tuf-mirrors` (`--delegated-role name=file`, `--previous-delegated-role name=file`, `--previous-mirrors file`) or TS/Python SDK verifier helpers (`verifyTufRootMetadata`/`verifyTufSnapshotMetadata`/`verifyTufTimestampMetadata`/`verifyTufTargetsMetadata`/`verifyTufMirrorsMetadata`, `verify_tuf_root_metadata`/`verify_tuf_snapshot_metadata`/`verify_tuf_timestamp_metadata`/`verify_tuf_targets_metadata`/`verify_tuf_mirrors_metadata`) for standalone snapshot/timestamp checks, pins, dual-threshold rotation, consistent-snapshot downgrade checks, expiry, binding, version progression, snapshot/timestamp chain verification, delegated targets verification (including optional previous-delegated progression), and mirrors metadata verification/candidate selection (`registry-operator verify tuf-mirrors [--select-kind ... --select-path ...]`, `verifyTufMirrorsMetadata`/`verify_tuf_mirrors_metadata`, `selectTufMirrorCandidates`/`select_tuf_mirror_candidates`) plus bounded single-resource mirror fetch (`registry-operator tuf fetch`, `fetchTufMirrorResource`/`fetch_tuf_mirror_resource`; redirect refusal, size/timeout caps, optional expected length/SHA-256) and bounded verified metadata bundle sync (`registry-operator tuf sync-metadata`, `fetchTufVerifiedMetadata`/`fetch_tuf_verified_metadata`; pinned-root fetch+verify of timestamp/snapshot/targets/delegated metadata under one timeout budget, verified files written only on success), bounded verified root update (`registry-operator tuf update-root`, `fetchTufVerifiedRootUpdate`/`fetch_tuf_verified_root_update`; verifies pinned current root then fetches next-version root chain via root-pinned mirrors metadata with dual-threshold/version/expiry/downgrade checks, max-update/shared-timeout bounds, consistent-snapshot next-version 404 end detection, legacy unversioned step with 400/404 versioned fallback; output written only on success and must not overwrite inputs), plus bounded verified target fetch (`registry-operator tuf fetch-target`, `fetchTufVerifiedTarget`/`fetch_tuf_verified_target`; resolves top-level/delegated targets and downloads signed-digest/length-verified target content under a shared metadata-sync + target timeout), and bounded local client state persistence (`registry-operator tuf sync-metadata|fetch-target --state <file>` and SDK `createTufClientState`/`parseTufClientState`/`serializeTufClientState`/`tufClientStatePreviousInputs` or Python equivalents; caller-managed local state, structural validation only, atomic write only on success) when configured |
| Does exact certification evidence predate operator-current ontology semantics? | `GET /v1/recertification/ontology-impact?ontology_kind=skill_area|registry_shape`, CLI `ontology impact [--ontology-kind ...]`, webapp `/ontology-governance`, or MCP `registry.get_ontology_impact` (read-only, exact CAS fingerprints, bounded scope; `lifecycle=deprecated|all` opts in still-recertifiable deprecated rows; never triggers recertification) |
| Did an exact published validation report use ontology semantics older than operator-current? | `GET /v1/recertification/published-ontology-impact` or MCP `registry.get_published_ontology_impact` (operator-selected report URN; read-only, strict CAS evidence; never infers the latest report), or the operator attention inbox's bounded `ontology` scan over strict validation reports linked to lifecycle-published versions (`ontology_published_impact_*` rows plus truncation/not-evaluated/unavailable warnings; every strict linked report evaluated, legacy/advisory/invalid skipped) |
| Where can a human inspect ontology current/drift/impact read-only? | webapp `/ontology-governance` (anonymous advisory GET view over operator-current declarations, drift, certified/deprecated impact queue, and published validation-report impact; no writes, gates, or automatic recertification) |
| Where can an agent inspect ontology governance read-only? | MCP `registry.get_ontology_current`, `registry.get_ontology_drift`, `registry.get_ontology_impact`, `registry.get_published_ontology_impact` (authenticated MCP reads over the anonymous API GETs; fail-closed current; no writes, gates, or automatic recertification/certification/validation) |
| Which versions are waiting for a human review decision? | API `GET /v1/reviews/pending`, MCP `registry.list_pending_reviews`, TS/Python SDK `listPendingReviews`/`list_pending_reviews`, or CLI `registry-operator reviews pending` (read-only; sorted validated/published versions whose review status is not approved; never decides reviews, changes lifecycle state, evaluates gates, or writes) |
| What governance attention needs a human decision right now? | `GET /v1/attention`, `registry-operator attention` (read-only anonymous CLI with `--category`/`--severity`/`--expiring-within-days` filters), MCP `registry.get_attention` (authenticated read-only fail-soft read of the same shared inbox/filters, including ontology governance; no writes, gates, or automatic recertification), or webapp `/attention` (read-only, fail-soft per category, with a GET-only filter form for `category`/`severity`/`expiring_within_days` validated locally and forwarded to the API; the `ontology` category surfaces invalid operator-current declarations, undeclared/cleared `skill_area` current posture, certified `skill_area`/`registry_shape` ontology impact rows for each declared current (cross-kind legal rows not duplicated, unreadable rows emitted once, per-kind unavailable warnings), and bounded exact drift/unreadable/mismatch rows for strict validation reports linked to published versions when `skill_area` current is declared, without inferring a latest report); nothing is written or recertified) |
| How fresh is the active version? | freshness chips in the webapp; freshness fields in list APIs |
| Is anyone actually using it? | aggregate usage signals (ranking component + read surfaces) |
| Would a release be blocked, and why? | API `GET .../versions/{version}/gate-hints`, MCP `registry.get_skill_gate_hints`, `registry.get_agent_gate_hints`, TS/Python SDK `getSkillGateHints`/`get_skill_gate_hints`, `getAgentGateHints`/`get_agent_gate_hints`, or CLI `registry-operator gate-hints get (--skill <key> or --agent <key>) --version <n>` (read-only non-throwing lifecycle-gate mirror; missing versions fail explicitly; no publishing, certifying, gate execution, or writes); policy dry-run simulation (`POST /v1/policy-packages/{policyVersion}/simulate`, MCP `registry.simulate_policy_package`, TS/Python SDK `simulatePolicyPackage`/`simulate_policy_package`, CLI `registry-operator policy-packages simulate`) separately predicts shape-violation failures with zero lifecycle side effects |
| What's the security posture right now? | `GET /v1/advisories`, `GET /v1/advisories/{advisoryId}`, MCP `registry.list_advisories`/`registry.get_advisory`, TS/Python SDK `listAdvisories`/`list_advisories` and `getAdvisory`/`get_advisory`, CLI `registry-operator advisories list` / `advisories get --advisory-id <id>`, or the anonymous read-only webapp page `/advisories` (read-only recorded advisories with signature verification state and matched publications/outcomes; webapp query validation gives 400 and no API call on invalid input; missing advisories fail explicitly; no ingest/enforce/revoke or write controls); trust-event feed `GET /v1/events` (+ SSE) |
| Are signed webhook subscriptions and delivery attempts healthy? | API authenticated reads `GET /v1/webhook-subscriptions`, `/v1/webhook-subscriptions/{subscription_id}`, `/v1/webhook-subscriptions/{subscription_id}/deliveries`, TS/Python SDK `listWebhookSubscriptions`/`list_webhook_subscriptions`, `getWebhookSubscription`/`get_webhook_subscription`, `listWebhookDeliveries`/`list_webhook_deliveries`, CLI `registry-operator webhooks list|get|deliveries --api-token <token>`, or the read-only authenticated webapp page `/webhooks` (GET-only, authenticated, pagination 1..200/offset >=0, local webapp validation with 400 and no API calls on invalid input, no signing secret returned, missing subscriptions fail with `WEBHOOK_SUBSCRIPTION_NOT_FOUND`, no MCP tools or mutations) |
| What lifecycle tasks happened, with actors and used evidence? | `GET /v1/tasks`, `GET /v1/tasks/{taskUrn}`, MCP `registry.list_tasks`, `registry.get_task`, TS/Python SDK `listTasks`/`list_tasks`, `getTask`/`get_task`, or CLI `registry-operator tasks list [--operation ...] [--skill-key ...] [--agent-key ...] [--limit ...] [--offset ...]` / `tasks get --task-urn <urn>` (read-only; list rows are lean, detail rows include actors/roles and used evidence; missing tasks fail explicitly; no writes) |
| Which versions exist for a skill or agent, and which is active? | API `GET /v1/skills/{skillKey}/versions`, `/versions/{version}`, `/active`, `GET /v1/agents/{agentKey}/versions`, `/active`, MCP `registry.list_skill_versions`, `registry.get_skill_version`, `registry.get_active_skill_version`, `registry.list_agent_versions`, `registry.get_active_agent_version`, TS/Python SDK version read methods, or CLI `registry-operator skill-versions list|get|active` / `agent-versions list|active` (read-only chronological version-ascending records with linked artifacts/upstream versions/skills, governance artifacts, and optional freshness; missing versions fail explicitly; configured MCP read gates apply; no writes) |
| How is a registry entity linked to its neighbors? | API `GET /v1/graph/subgraph?root_urn=<urn>&depth=<1..5>`, MCP `registry.get_graph_subgraph`, TS/Python SDK `getGraphSubgraph`/`get_graph_subgraph`, or CLI `registry-operator graph subgraph --root-urn <urn> [--depth 1..5]` (read-only bounded deterministic node/edge projection, default depth 3; operator-only webhook configuration/delivery and usage-feedback entities excluded; missing or operator-only roots fail with `GRAPH_ROOT_NOT_FOUND`; no writes) |
| What time-aware commits, refs, tags, workspaces, manifests, retention roots, and GC plans exist? | API `GET /v1/time-aware/commits`, `/commits/{commitId}`, `/refs`, `/refs/{refName}`, `/tags`, `/tags/{tagName}`, `/workspaces`, `/workspaces/{workspaceId}`, `/manifests`, `/retention-roots`, `/retention-roots/{rootId}/analysis`, `/retention-roots/{rootId}/gc-plan`, `/gc-jobs`, MCP `registry.list_commits`, `registry.get_commit`, `registry.list_refs`, `registry.get_ref`, `registry.list_tags`, `registry.get_tag`, `registry.list_workspaces`, `registry.get_workspace`, `registry.list_artifact_manifests`, `registry.list_retention_roots`, `registry.analyze_retention_root`, `registry.preview_gc_plan`, `registry.list_gc_jobs`, TS/Python SDK time-aware read methods, CLI `registry-operator time-aware ...`, or the anonymous read-only webapp pages `/time-aware` (commits/refs/tags/workspaces lists and exact details) and `/retention` (manifests/retention roots/GC jobs lists plus root reachability analysis and GC plan preview) (GET-only; local temporal/identifier validation with 400 and no API call on invalid input; fail-soft sections; missing entities fail explicitly; MCP mirrors API `TIME_AWARE_*` graph/CAS configuration; no creates, job execution, deletion, or draft writes) |
| Is an artifact provably immutable (WORM)? | API `GET /v1/artifacts/{sha256}/retention`, MCP `registry.get_artifact_retention` (by `sha256` or `artifact_urn`; missing artifacts return `REGISTRY_ARTIFACT_NOT_FOUND`), TS/Python SDK `getArtifactRetention`/`get_artifact_retention`, CLI `registry-operator artifact retention (--sha256 <hex> | --artifact-urn <urn>)`, or the anonymous read-only webapp page `/artifact-retention` (GET-only `sha256`/`artifact_urn` lookup validated locally with 400 and no API call on invalid input; renders `sha256`, `present`, `object_lock` mode/retention/legal-hold or non-WORM backend notice, and `immutability_enforced`; no writes or retention controls) |
| What bytes does an artifact contain, and do they verify? | API `GET /v1/artifacts/{sha256}` (`Content-Digest`, strong `ETag`, fail-closed digest verification; successful `200` body reads record the aggregate `artifact_fetch` usage signal) or the anonymous read-only webapp page `/artifacts` (GET-only `sha256`/`artifact_urn` lookup validated locally with 400 and no API call on invalid or dual-target input; streams bytes with only the first 64 KiB retained and verifies the full response locally against required `Content-Digest` and the requested SHA-256 before rendering metadata and an escaped text preview capped at 64 KiB, with truncation, binary no-preview, and empty states; each fetch records the `artifact_fetch` usage signal; the artifact is never modified and no upload/delete or retention controls exist) |
| What attestations are attached to a version, and what verification state was recorded? | API `GET /v1/skills/{skillKey}/versions/{version}/attestations`, `GET /v1/agents/{agentKey}/versions/{version}/attestations`, MCP `registry.get_attestations`, or the anonymous read-only webapp page `/attestations` (GET-only exact skill/agent version lookup; local `entity_type`/`entity_key`/`version` validation with 400 and no API call on invalid or partial input; renders predicate type, signer/key/algorithm, verification flags recorded by the registry at attach time, subject digests, artifact URN/SHA-256, and attached timestamp; missing versions fail explicitly; no attach, validation, or write controls) |
| Where did this version come from? | `GET .../versions/{v}/provenance` (+ provenance signatures; Activity view for the task trail) |

## 5. Beta exit checklist

A deployment is beta-ready when:

1. `scripts/beta-readiness.sh` exits 0 with **0 FAIL** and every remaining
   WARN consciously triaged (e.g. trusted key present for signature policies;
   a policy package bound for the gated flows; review queue drained;
   certification share trending to the T2.1 target).
2. `npm run smoke:inspector` (service/mcp) passes against the deployment.
3. The local-demo walkthroughs work end to end (`docs/local-demo.md`,
   `docs/mcp-data-access.md`, `docs/process-skills.md`).
4. The revocation drill holds: the lock doctor fails closed within one CI
   cycle of a revocation, and the event feed reports it.
5. The environment repo pins released chart + image digests and gates applies
   on `scripts/verify-release-signatures.sh` (`docs/runbooks/deploy.md`).

## 6. Honest boundaries

- The battery **reports, it does not remediate** — a fresh deployment will
  show warns until keys/policies/certifications exist; that is the point.
- Local demo warns (sidecar, policy, certification share) are expected; a
  *staging* beta run should have them resolved or explicitly accepted.
- Everything here stays inside the read-plane and secret-handling
  invariants (`docs/governance-model.md`, `charts/signet/SECRETS.md`);
  cloud/IAM readiness is the environment repo's concern (`docs/runbooks`).

## Related

- `docs/intent-driven-workflows.md` — the stories this package makes runnable
- `docs/supply-chain-model.md` — verify-then-load, lock doctor, advisories
- `docs/policy-templates/README.md` — gate policies to start from
- `docs/mcp-data-access.md` — the approved data path the battery checks
- `docs/beta-v1-readiness.md` — original beta scope notes
