## Registry Model

This document explains the current registry model implemented under `service/registry/`.

### Core idea
The registry is split into two complementary parts:
- **graph metadata**
  - entities, aspects, and relationships
- **content-addressed artifacts**
  - raw file bytes stored by SHA-256

The intended long-term direction is:
- graph DB as the system of record for registry metadata
- CAS as the durable store for file contents

### Canonical layers
- `service/registry`
  - canonical internal registry core
  - owns registry semantics, validation direction, idempotency direction, and storage abstraction
- `service/api`
  - canonical external management plane
  - should expose registry operations and lifecycle semantics over the shared core
- `service/mcp`
  - canonical AI-facing plane
  - should consume the same shared core through thin adapters

### Main entity types
Current in-memory graph model supports:
- `AGENT`
- `AGENT_VERSION`
- `SKILL`
- `SKILL_VERSION`
- `TASK`
- `ARTIFACT`
 - `ARTIFACT_BLOB`
 - `ARTIFACT_MANIFEST`
 - `COMMIT`
 - `REF`
 - `TAG`
 - `WORKSPACE`
 - `RETENTION_ROOT`
 - `GC_JOB`
 - `GC_JOB_EXECUTION`
 - `GC_JOB_RECLAMATION`
- `HARNESS`
- `TOOL`
- `PUBLIC_KEY`
- `TRANSPARENCY_LOG`
- `TRANSPARENCY_WITNESS`

These show up in the graph store as:
- nodes with `urn`, `entity_type`, and `properties`
- edges with `from_urn`, `to_urn`, `predicate`, and `properties`

### URN scheme
Current URN conventions:
- agent:
  - `urn:sg:agent:<agent_key>`
- skill:
  - `urn:sg:skill:<skill_key>`
- artifact:
  - `urn:sg:artifact:sha256:<sha256>`
- harness:
  - `urn:sg:harness:<harness_name>`
- tool:
  - `urn:sg:tool:<tool_name>`

### Writer-isolated namespace metadata

With `REGISTRY_NAMESPACE_ENFORCEMENT=true`, logical `SKILL` and `AGENT` roots
carry an immutable `namespace_id`. All versions inherit ownership from their
logical root; the ID is never inserted into signed version properties, URNs,
canonical publication JSON/RDF, or governance-event payloads. Legacy roots
without the field resolve to the reserved `global` namespace.

Namespaces authorize writers only. Public catalog reads remain anonymous and
accept an optional `namespace_id` discovery filter applied before pagination.
See `docs/namespaces.md` for the complete v1 contract and non-goals.

### Relationship model
Graph-store atomic claim and compare-and-swap semantics are implemented in
each backend. The JSON-file backend serializes writes within one store instance,
as before; sharing one JSON state file across independent processes is not an
atomic multi-writer deployment and remains outside the supported model.

The API composition root additionally shares one `GraphWriteGate` between the
wrapped registry and time-aware graphs and CAS stores: every wrapped graph
mutation and CAS `put` acquires a shared in-process mutation slot, while
guarded reclamation deletion acquires an exclusive slot around its reference/
WORM re-check and store delete. This serializes overlapping in-process writers
against deletion.

For cooperating independent API processes or Worker isolates sharing one SQL
database (SQLite, Postgres, or D1), opt-in `WRITE_GATE_LEASE_ENABLED=true`
back the gate with an exclusive `write_gate_leases` table lease
(`WRITE_GATE_LEASE_KEY`, `WRITE_GATE_LEASE_TTL_MS`,
`WRITE_GATE_LEASE_ACQUIRE_TIMEOUT_MS`, `WRITE_GATE_LEASE_RETRY_MS`):
acquire/renew/release are atomic owner-checked SQL statements, leases renew by
heartbeat while a write runs, and acquisition times out fail-closed. This
serializes all cooperating wrapped writers and guarded deletion across
processes/isolates. Direct out-of-band storage writers, non-transactional
backends, and lease TTL/clock assumptions remain outside that fence and still
need storage-level fencing or transactional guarantees.

Current relationships include:
- agent defined by artifact
  - predicate: `sg:definedBy`
- agent has version
  - predicate: `sg:hasVersion`
- agent runs on harness
  - predicate: `sg:runsOn`
- agent version defined by artifact
  - predicate: `sg:definedBy`
- agent version runs on harness
  - predicate: `sg:runsOn`
- agent version uses skill
  - predicate: `sg:usesSkill`
- agent version has detached signature
  - predicate: `sg:hasDetachedSignature`
- skill implemented by artifact
  - predicate: `sg:implementedBy`
- skill has version
  - predicate: `sg:hasVersion`
- task targets skill version
  - predicate: `sg:targets`
- skill version depends on skill version
  - predicate: `sg:dependsOnVersion`
- skill version has detached signature
  - predicate: `sg:hasDetachedSignature`
- public key defined by artifact
  - predicate: `sg:definedBy`
- public key supersedes public key
  - predicate: `sg:supersedesKey`
- ontology package envelope supersedes an earlier ontology package envelope
  - predicate: `sg:supersedesOntologyVersion`
  - forward-only; reverse successor lists are derived on reads, never stored on the predecessor
- current-ontology declaration names the exact package envelope artifact it approves
  - from: `ONTOLOGY_CURRENT_DECLARATION`
  - predicate: `sg:declaresCurrentOntology`
  - clear declarations have no target; the `ONTOLOGY_CURRENT` head is a compare-and-swap revision pointer over immutable CAS-backed declarations, never over package bytes
- public key has rotation evidence artifact
  - predicate: `sg:hasRotationEvidence`
- transparency log uses checkpoint key
  - predicate: `sg:usesCheckpointKey`
- transparency log trusted by witness
  - predicate: `sg:trustedByWitness`
- transparency witness uses key
  - predicate: `sg:usesWitnessKey`
- transparency log has checkpoint
  - predicate: `sg:hasCheckpoint`
- detached signature artifact has inclusion proof artifact
  - predicate: `sg:hasInclusionProof`
- checkpoint artifact has consistency proof
  - predicate: `sg:hasConsistencyProof`
- checkpoint artifact has witness attestation
  - predicate: `sg:hasWitnessAttestation`
- ref points to commit
  - predicate: `sg:pointsToCommit`
- tag points to commit
  - predicate: `sg:pointsToCommit`
- commit has parent commit
  - predicate: `sg:parentCommit`
- workspace based on commit
  - predicate: `sg:basedOnCommit`
- commit includes manifest
  - predicate: `sg:includesManifest`
- manifest contains blob
  - predicate: `sg:containsBlob`
- retention root keeps commit
  - predicate: `sg:keepsCommit`
- retention root keeps blob
  - predicate: `sg:keepsBlob`
- gc job analyzes retention root
  - predicate: `sg:analyzesRetentionRoot`

The `.ent` and `.rel` files under `service/registry/domain/signet/` are **spec files** describing the model. They are not the runtime database.

### Graph store today
Current runtime graph backends:
- `InMemoryGraphStore`
- `JsonFileGraphStore`
- `SparqlGraphStore`
- `D1GraphStore` — Cloudflare D1 (SQLite) behind the `D1ClientLike` seam:
  the Workers binding in the Cloudflare-native target, or the Cloudflare
  REST client (`createD1RestClient`) for services running outside Workers.
  Selected with `REGISTRY_GRAPH_BACKEND=d1` plus `D1_ACCOUNT_ID` /
  `D1_DATABASE_ID` / `D1_API_TOKEN` (REST lane); it is the lane for
  deployments without Java/SPARQL or Postgres. Rows are ordered
  deterministically by URN (D1 offers no insertion order).

Current documented local default:
- persistent local `json_file` graph state (the API default); Fuseki-backed
  `sparql` is the optional inspection/live-validation backend and the
  chart-deployment default

Capabilities:
- upsert node
- get node by URN
- list nodes by entity type
- upsert edge
- traverse edges from a source URN
- traverse edges to a target URN

### CAS artifact store today
Current runtime CAS store:
- `FsCasArtifactStore`
- `S3CasArtifactStore`

Behavior:
- computes SHA-256 from raw bytes
- writes the object to `objectsRootDir/<prefix2>/<sha256>`
- returns metadata such as `sha256`, `size_bytes`, and optional `media_type` / `original_path`
- recomputes the digest on every read and reports `digest_verified`; with
  `REGISTRY_ARTIFACT_INTEGRITY_MODE=enforce` a mismatch fails the read
  (`ARTIFACT_DIGEST_MISMATCH`) instead of returning tampered bytes

Example object layout:
- `data/registry/objects/ab/ab12...`

### Frozen publication envelopes today

Publishing freezes the publication envelope bytes as a CAS artifact
(`governance_role: 'publication_envelope'`, edge `sg:hasPublicationEnvelope`).
The version records `publication_envelope_artifact_urn` and
`publication_envelope_sha256`, and the envelope endpoint serves those frozen
bytes as `canonical_json`. Later evidence attachment (review, certification)
changes the live derivation, not the published payload:

- detached signatures stay valid because they cover the frozen bytes
- publication verification reports `publication_envelope_artifact_present`,
  `publication_envelope_artifact_sha256_matches`, and
  `live_envelope_matches_frozen_artifact` so drift is explicit rather than
  silently re-derived
- the envelope artifact reference is excluded from the canonical JSON and the
  canonical RDF projection (like detached signatures), so it cannot
  self-reference or shift the semantic digest

Artifact bytes are transported by `service/api` at
`GET|HEAD /v1/artifacts/{sha256}` with `Content-Digest`,
`x-artifact-digest-verified`, strong `ETag`, immutable caching, and verified
`If-None-Match` 304s; objects that fail their digest check are never served or
reported unchanged (see `docs/artifact-storage.md`).

### Ingest behavior today
The current ingest flow:
1. scan roots for agent and skill files
2. read file bytes
3. write artifact bytes to the CAS
4. create an `ARTIFACT` node
5. create an `AGENT` or `SKILL` node depending on the scan root
6. create relationship edges linking entity to artifact
7. create a `HARNESS` node/edge for agents when a harness can be inferred from the path

### Important current limitation
The project now supports durable graph metadata, but the stronger semantic-governance layer is still incomplete.

Current gaps are not “no persistence” and they are no longer “no transparency checkpoint workflows”.

Implemented now already includes:
- trusted `PUBLIC_KEY`, `TRANSPARENCY_LOG`, and `TRANSPARENCY_WITNESS` trust roots
- checkpoint registration, checkpoint history, and append-only consistency validation
- witness attestations and quorum-aware checkpoint verification
- observed checkpoints, disagreement evidence, gossip events, and timeline/provenance views
- signed-note checkpoint compatibility, richer note parsing, temporal witness disagreement, and stronger provenance fields on observations and gossip
- RFC 8785 (JCS) canonical JSON for publication envelopes and governance events, with a recorded `canonicalization_algorithm` per publication and legacy fallback for pre-JCS envelopes
- publication envelope references for provenance (upstream versions and OpenLineage), revocation, and supersession
- a certification state machine for skill and agent versions (`draft`, `validated`, `rejected`, `published`, `certified`, `deprecated`, `revoked`, `archived`) with deterministic rejection, supersession guards, and certification bound to policy and ontology versions
- full agent-version lifecycle parity with skills, including dependency validation for linked skills
- a durable, non-destructive GC job execution seam over retention-root plans
- policy packages (legacy JSON shape documents and authored W3C SHACL Turtle) as versioned CAS artifacts with normalized lifecycle gates and optional GC `reclamation_approval` plus automatic recertification `recertification_renewal` rule metadata exposed on list/get from digest-verified envelopes (`null` when absent/unreadable), W3C SHACL Core execution for graph-shape + policy validation gating `draft` → `validated` (focus-scoped targeting, RE2-governed patterns), and CAS-stored violation reports linked via `sg:validatedBy`
- dual ontology packages (`registry_shape` / `skill_area`) as versioned CAS artifacts, ontology validation of `capability_claims` with de facto candidate recording, and certification bound to registered ontology packages; optional immutable supersession lineage (`supersedes_ontology_version` in the package envelope plus a forward-only `sg:supersedesOntologyVersion` edge), with sorted immediate successors on package reads and atomic per-version allocation claims; separate `ONTOLOGY_CURRENT` compare-and-swap heads and immutable `ONTOLOGY_CURRENT_DECLARATION` CAS evidence support explicit operator-approved current declarations per kind without changing exact-version resolution (accepted current-head declarations auto-create or confirm a deterministic planned non-destructive `scope=ontology_impact` revalidation job with declaration provenance, surfaced as `auto_revalidation_job`; replay repairs a missing job and clears/non-current replays create none; execution is explicit or via the opt-in bounded scheduled current-head drain, requiring full configured namespace span under namespace enforcement); anonymous read-only drift reports compare exact package snapshots or operator-current with deterministic normalized concept, label, parent, and disjoint-pair differences and no mutation or gating; `GET /v1/recertification/ontology-impact` scans lifecycle-certified skill/agent versions by default (or opt-in lifecycle-deprecated/all certification-bearing versions, with fresh lifecycle verification) for the requested `ontology_kind` (`skill_area` or `registry_shape`), whose atomically recorded current-artifact pointer resolves to digest-verified exact certification snapshots, groups by bound package, returns de-duplicated drift reports with hard scope/response limits and post-evaluation current rechecks, treats other-kind evidence as a soft mismatch, and leaves evidence and lifecycle state untouched; `GET /v1/recertification/published-ontology-impact` evaluates one operator-selected `shacl-v1` report linked to a lifecycle-published or lifecycle-deprecated version for the requested `ontology_kind` (`skill_area` or `registry_shape`, with other-kind evidence as a soft mismatch) only after proving strict version/report identity, digest-verified policy bytes, graph-shape fingerprint, ontology package tuple, and canonical RDF consistency; it compares to operator-current or an optional exact preflight target of the requested kind, does not infer a latest report or use mutable pointers, and rechecks the selected target/current posture plus explicit evidence identity before returning its bounded advisory row; `/v1/revalidation-jobs/auto-recertify` and `/v1/revalidation-jobs/drain-planned-auto-recertify` provide opt-in policy-controlled automatic recertification renewal (`REVALIDATION_AUTO_RECERTIFY`, deterministic UTC-day `auto-recertify-<date>` jobs with verified policy snapshots, bounded eligibility/drain, fail-closed stale-policy/window handling, governance-event job provenance, and attention readiness warnings when enabled; explicit `mode=recertify` remains separate and conflicts with the scheduled auto opt-in)
- PROV-O provenance edges (`prov:wasDerivedFrom`, `prov:wasGeneratedBy`, `prov:used`, `prov:wasAssociatedWith`) written at lifecycle operations, with traversal and audit-replay endpoints and a read-only MCP tool
- canonical governance events for all lifecycle operations stored as immutable CAS artifacts, an internal append-only Merkle log with RFC 6962 inclusion-proof generation, and verifier replay
- canonical RDF (RDFC-1.0) projection with semantic digests and dual (operational/semantic) detached signatures
- frozen publication envelope artifacts with digest verification on CAS reads (warn by default, `enforce` opt-in), keeping published bytes stable while later evidence is attached and reporting live drift explicitly
- DSSE/in-toto attestations as publication evidence: verified over DSSE PAE bytes against trusted keys, predicate types recorded (SLSA provenance, SPDX/CycloneDX SBOMs, scans), subjects bound to publication artifacts, stored in CAS and linked `sg:attestedBy`, surfaced in publication verification
- opt-in Signet TUF-style root/targets metadata: threshold roles with PQC-required threshold enforcement by default (`TUF_REQUIRE_PQC`/`requirePqc`/`require_pqc` default true; explicit classical opt-outs false or CLI `--allow-classical`), optional paired snapshot/timestamp roles with full-chain target read/verification and offline SDK/CLI verification enforcement, optional root-authorized `mirrors` role (legacy `roles.mirrors` or signed standard-compatible `signet.mirrors_role` extension, exactly one) and root-bound signed mirrors metadata (bounded mirror entries, `mirrors_valid` posture, root-bound invalidation, offline mirrors metadata verification, offline ordered mirror candidate selection, bounded single-resource mirror fetch, bounded verified root update, bounded verified metadata bundle sync, bounded verified target fetch, bounded multi-target verified fetch/atomic directory installation, bounded client refresh across root rotation (including reachable multi-root chains with per-root reissued mirrors), bounded client update orchestration (refresh + verified target batch reusing refreshed metadata + install-state merge under one shared timeout), bounded local staged updater (`check`/`stage`/`apply`/`status`/`discard`/`prune`; immutable `.tuf-generations/<digest>` layout, canonical generation manifest, exclusive lock with stale recovery, prepared/committed apply journal rollback/roll-forward, high-water checks, preserved-target copies, explicit bounded old-generation pruning with lineage retention and read-only dry-run, non-atomic client-state custody publish), `python-tuf` interoperability fixture corpus (`security/tuf-interop-vectors/`), standard-profile external-updater fixture with `signet.mirrors_role` extension mirrors verified with the real `python-tuf 7.0.1` and `go-tuf/v2 v2.6.0` updaters, literal multi-segment repository-layout target URL reads, read-only `status.external_updater` compatibility posture/blockers, opt-in external signer seam and bounded online timestamp renewal (`POST /v1/tuf/repositories/{id}/timestamp/renew`, strict `signet-tuf-signer-v1` HTTPS/origin/token/timeout/retry bounds, untrusted signer output verified against trusted root role keys/threshold/PQC, monotonic version and snapshot/root-capped expiry, fresh skip, deterministic identical replay, disabled-default Helm/Cloudflare schedulers, read-only status `expiry_posture`, loopback dev-only signer helper, no private key material in registry/graph/CAS), bounded target install inventory, bounded read-only installed-target verification, bounded explicit-target installed-target pruning, bounded read-only installed-directory reconciliation scanning, explicit unrecorded regular-file pruning, explicit unrecorded entry pruning (regular files, symlinks, empty directories, and opt-in explicit non-empty directories/special files including non-target-grammar names), and bounded local client state persistence), optional `consistent_snapshot` repository layout filenames (version-prefixed metadata including timestamp copies and hash-prefixed target basenames in canonical parent directories; downgrade refused), canonical multi-segment target paths (`tuf-path-v2`: 1..16 safe relative segments, total at most 512 ASCII characters; shared vectors in `security/tuf-path-vectors/vectors.json`), bounded delegated targets metadata (delegation keys/thresholds, segment-aware `*`/`?`/`**` path-glob or path-hash-prefix scopes, pre-order resolution, terminating semantics, nested roles with cycle/depth bounds, snapshot role-set bindings, offline delegated verification with optional previous-delegated version progression, and standalone offline snapshot/timestamp verification with optional binding and previous-version progression), pinned bootstrap, immutable accepted versions in CAS, expiry/rollback/root-binding checks, automatic terminal revocation of publications no longer selected by TUF pre-order target resolution after a newer targets/delegated document (including scopes, terminating order, delegation key rotation, and nested delegation removal; remaining resolvable bindings preserved; durable pending revocation intents; lifecycle revoke scope plus namespace authority required before acceptance), and exact frozen-publication target authorization (bounded profile; a complete external-updater-compatible install/update protocol beyond the bounded staged updater and refresh + target-batch orchestration, online signing of roles beyond timestamp, built-in production key custody/automatic rotation, automatic/unattended old-generation deletion (explicit bounded `tuf staged prune` is implemented), and full updater compatibility are not implemented, while persisted local client state can be re-authenticated offline against a pinned root via `verifyTufClientState`/`verify_tuf_client_state` / CLI `verify tuf-client-state` and stored through authenticated owner-scoped custody (`GET|PUT|DELETE /v1/tuf-client-state/{repositoryId}` plus SDK methods and CLI `tuf client-state get|put|clear` / `--remote-state` on sync/fetch/refresh; snapshot bytes live in the shared public-by-digest CAS so custody is not secret storage); bounded single-resource mirror fetch, bounded verified root update, bounded client refresh across root rotation (including reachable multi-root chains with per-root reissued mirrors), verified metadata bundle sync, verified target fetch, bounded multi-target verified fetch/atomic directory installation, bounded target install inventory, bounded read-only installed-target verification, bounded explicit-target installed-target pruning, bounded read-only installed-directory reconciliation scanning, explicit unrecorded regular-file pruning, explicit unrecorded entry pruning (regular files, symlinks, empty directories, and opt-in explicit non-empty directories/special files including non-target-grammar names), and bounded local client state persistence are available)
- policy-driven publication trust gates: `require_validation` at publish, and `require_signature`, `require_trusted_publisher`, `require_build_provenance`, `require_sbom`, `require_pqc_signature` at certification against verified signatures and attestations (the PQC gate demands a verified trusted-key ML-DSA-65 signature; keyless signatures do not satisfy it), plus trusted-publisher binding enforced when attaching detached signatures; the opt-in `required_ontology_version` gate pins certify/recertify to the publication's already-validated skill-area ontology package and records its package/semantic digests in certification evidence
- semantic compiler ingestion (markdown frontmatter + tool manifests) and a de facto vocabulary store with human-reviewed promotion into new normative ontology versions
- advisory LLM validation (heuristic default + HTTP seam) with scorecard evidence artifacts, and a human review workflow with policy-driven gating and a pending-review queue

The remaining gaps are things like:
- unsupported SHACL 1.2 node-expression library pieces beyond the delivered bounded `sh:expression`/`sh:nodeByExpression`/custom-function subset (legacy `sh:this`/constants, sg `sh:path` property paths, `sh:union`/`sh:intersection`, `sh:filterShape`/`sh:nodes`, `sh:SPARQLFunction` calls, bounded `shnex:` `exists`, `if`/`then`/`else`, `distinct`, `remove`/`nodes`, `count`, `pathValues`/`focusNode`, `var`, `arg`, `concat` with constant list expressions, `filterShape`/`nodes`, `instancesOf`, `min`/`max`/`sum`, `EmptyExpression`, `orderBy`/`limit`/`offset`, `flatMap`/`findFirst`/`matchAll`, `nodesMatching`/`conformsToShape`, custom named/list parameter node-expression functions, and `sh:nodeByExpression`; remaining built-in `sparql:` list-parameter node-expression functions); SHACL-SPARQL and SHACL-AF are implemented — hybrid `shacl-engine` adapter plus the pyshacl runtime sidecar; `sh:js` is a permanent governance-policy non-feature with structured refusal `SHACL_JS_UNSUPPORTED` (compatibility matrix in `docs/shacl-node-expression-compatibility.md`)
- scheduled gossip to a broader external monitor network beyond configured peers (the peer checkpoint dialer is implemented — see below)
- larger realistic sample-graph fixtures and additional persistent-backend validation packs beyond the time-aware/reclamation, TUF metadata/client-state, governance/certification, and transparency/witness packs

(Shipped since this list was first written: PROV-O JSON-LD export + canonical-RDF provenance signatures; the native RFC 6962 companion log with tlog-tiles read API and registry-side reconciliation; key-rotation policy enforcement + trust-root-posture report; external witness gossip transport — the sidecar dialer fetches configured peer logs' tlog-tiles checkpoints and submits them as peer observations, registry-verified fail-closed.)

### Skill ingest conventions
- `AGENTS.md` under skill roots is treated as guidance, not as a skill entity definition
- file extensions currently mapped to media types:
  - `.md` -> `text/markdown`
  - `.af` -> `text/plain`
  - `.json` -> `application/json`

### Current data flow

```mermaid
flowchart LR
  SourceFiles[AgentAndSkillFiles]
  Ingest[RegistryIngest]
  Cas[FilesystemCas]
  Graph[InMemoryGraph]
  Mcp[McpRegistryTools]

  SourceFiles --> Ingest
  Ingest --> Cas
  Ingest --> Graph
  Graph --> Mcp
  Cas --> Mcp
```

### How MCP uses the registry today
`service/mcp` exposes registry read tools such as:
- `registry.list_agents`
- `registry.get_agent`
- `registry.list_skills`
- `registry.get_skill`
- `registry.get_artifact`

These tools read through the shared registry adapters; the configured
backend lanes are the graph stores above (`json_file` local default,
`memory`, `sparql`, `d1`) and the CAS lanes (filesystem local default,
S3/R2) — see the backend sections above and `docs/artifact-storage.md`.

### How API writes into the registry today
`service/api` now supports narrow `agents` and `skills` metadata slices with optional attached artifact content.

Current behavior:
- `POST /v1/agents` can create an `AGENT` node
- if `harness_name` is provided, it also creates a `HARNESS` node and `sg:runsOn` edge
- if `skill_refs` are provided, the API validates that the referenced skills already exist, then creates `sg:usesSkill` edges
- if an `artifact` payload is provided, it:
  - writes the bytes into the CAS
  - creates an `ARTIFACT` node
  - creates `AGENT --sg:definedBy--> ARTIFACT`
- `POST /v1/skills` can create a `SKILL` node
- if a skill `artifact` payload is provided, it:
  - writes the bytes into the CAS
  - creates an `ARTIFACT` node
  - creates `SKILL --sg:implementedBy--> ARTIFACT`

### Lifecycle management-plane model today
The lifecycle slice is implemented for skills **and agents with full parity**
(draft/validate/publish/promote/deprecate/certify/revoke/archive, linked-skill
dependency validation, and active-version resolution).

Core ideas:
- `SKILL` is the logical root
- `SKILL_VERSION` captures versioned management-plane state
- `TASK` captures operation execution metadata

Current version properties include fields such as:
- `version`
- `lifecycle_status`
- `active`
- `certified`
- `author`
- `created_at`
- `updated_at`
- `commit_sha`
- `git_tag`
- `artifact_signature`
- optional lineage metadata
- publication evidence fields such as:
  - `publisher`
  - `published_at`
  - `policy_version`
  - `validation_status`
  - `validation_report`
  - `canonical_json_sha256`
  - optional signature / approver references

### Agent publication model today

Agents now have a first publication-snapshot layer too.

Core ideas:
- `AGENT` is the logical root
- `AGENT_VERSION` is the immutable publication snapshot
- `AGENT.active_version_urn` points to the current active publication

Current `AGENT_VERSION` properties include fields such as:
- `version`
- `publication_status`
- `active`
- `publisher`
- `published_at`
- `policy_version`
- `validation_status`
- `validation_report`
- `canonical_json_sha256`
- optional `signature_ref`
- optional approver fields
- standard descriptive fields:
  - `display_name`
  - `description`
  - `source_path`

Current task properties include fields such as:
- `operation`
- `status`
- `author`
- `occurred_at`
- `skill_key`
- `version`
- evidence fields like commit/tag/signature/artifact sha

### Trusted public key model today

The registry now includes a first-class trusted key layer.

Core ideas:
- `PUBLIC_KEY` is the trusted key record
- PEM key bytes live in CAS as an `ARTIFACT`
- `PUBLIC_KEY --sg:definedBy--> ARTIFACT`
- detached signatures refer to trusted key material through `key_ref`

Current `PUBLIC_KEY` properties include fields such as:
- `key_ref`
- `algorithm`
- `trust_status`
- optional `owner`
- optional `trust_scope`
- optional `transparency_log_ref`
- optional `inclusion_proof_ref`
- optional `supersedes_key_ref`
- optional `superseded_by_key_ref`
- optional revocation metadata

Current trust-root lifecycle semantics (rotation policy enforced):
- `trusted` keys are used for new signature attaches only while inside their
  `valid_from` / `valid_to` window (`*_SIGNATURE_KEY_UNTRUSTED` otherwise)
- `superseded` keys cannot attach new signatures; already-stored signatures
  keep verifying when the recorded signing time fell inside the key's window
  (historical resolution, surfaced as `key_trusted_at_signing: false` +
  `key_trust_status` on signature checks)
- `revoked` keys are never accepted — revocation stops verification
  everywhere immediately, including historical signatures
- rotation (`supersedes_key_ref`) requires new key material, refuses
  self-supersession and superseding revoked keys, closes the old key's
  `valid_to` at the rotation instant, and records an immutable
  `key_rotation_evidence` CAS artifact (`sg:hasRotationEvidence`)
- registration validates the declared algorithm against the key material
  (`PUBLIC_KEY_ALGORITHM_MISMATCH`) and window ordering
  (`PUBLIC_KEY_WINDOW_INVALID`)
- `GET /v1/public-keys/trust-root-posture` reports every key's window,
  days-until-expiry, chain links, and rotation evidence, plus an attention
  list (`expiring_soon`, `expired`, `superseded_without_successor`, `revoked`)

### Transparency log trust model today

The registry now includes a first-class transparency log identity layer.

Core ideas:
- `TRANSPARENCY_LOG` is the trusted log identity record
- each log carries a `checkpoint_key_ref`
- `TRANSPARENCY_LOG --sg:usesCheckpointKey--> PUBLIC_KEY`
- `TRANSPARENCY_LOG --sg:trustedByWitness--> TRANSPARENCY_WITNESS`
- `TRANSPARENCY_LOG --sg:hasCheckpoint--> ARTIFACT`

Current `TRANSPARENCY_LOG` properties include fields such as:
- `log_id`
- `origin`
- `checkpoint_key_ref`
- `trust_status`
- optional `log_type`
- optional `trust_scope`
- optional `valid_from`
- optional `valid_to`
- optional `witness_quorum`

### Transparency witness model today

The registry now includes a first-class witness layer.

Core ideas:
- `TRANSPARENCY_WITNESS` is the trusted witness identity
- `TRANSPARENCY_WITNESS --sg:usesWitnessKey--> PUBLIC_KEY`
- witness attestations are stored as artifacts linked from checkpoint artifacts

Current `TRANSPARENCY_WITNESS` properties include fields such as:
- `witness_id`
- `key_ref`
- `trust_status`
- optional `witness_type`
- optional `valid_from`
- optional `valid_to`
- optional `revoked_at`, `revoked_by`, `revoked_reason` (set by API-only witness revocation)

Current verification behavior:
- publication verification recomputes canonical envelope digests
- detached signature records must point at the same envelope digest
- trusted key material is resolved from graph metadata plus CAS bytes
- detached signatures are cryptographically verified against that trusted key material
- inclusion-proof references may point to artifact-backed proof payloads
- artifact-backed proof payloads are structurally validated against:
  - the envelope digest
  - stable detached-signature claim fields
  - the detached signature artifact URN
  - the transparency-log reference when both are present
- trusted transparency log identity is resolved by `log_id`
- checkpoint signatures are cryptographically verified against the trusted checkpoint key
- Merkle inclusion proofs are verified against the checkpoint root using RFC6962-style hashing
- checkpoint history is now explicitly registerable per transparency log
- checkpoint growth beyond the current trusted checkpoint requires a consistency proof
- witness attestations are cryptographically verified against trusted witness keys attached to the log; counts and quorum re-resolve current witness/key trust and ignore unattached witnesses
- configured witness quorum is checked in the transparency-log verification view, counting distinct witnesses across attestations and verified note cosignatures
- transparency logs carry `trust_status` plus API-only revocation metadata (`revoked_at`/`revoked_by`/`revoked_reason`; `POST /v1/transparency-logs/{logId}/revoke` idempotent, missing log returns `TRANSPARENCY_LOG_NOT_FOUND`); verification fails closed with `log_revoked` or `log_untrusted` before other verdicts, and revoked/untrusted logs reject re-creation and witness/checkpoint/observation/gossip writes (`TRANSPARENCY_LOG_REVOKED`/`TRANSPARENCY_LOG_UNTRUSTED`)
- API-only witness revocation (`POST /v1/transparency-logs/{logId}/witnesses/{witnessId}/revoke`) marks a witness identity `revoked` with `revoked_at`/`revoked_by`/optional `revoked_reason` globally and immediately across logs (idempotent; reattachment refused with `TRANSPARENCY_WITNESS_REVOKED`; missing/unattached witness returns `TRANSPARENCY_WITNESS_NOT_FOUND`); gossip requires currently-trusted attached source/target/relay witnesses and log witness reads expose revocation metadata
- externally observed checkpoints can now be ingested as first-class observations
- same-size/different-root observations are surfaced as disagreement evidence
- minimal signed-note checkpoint input is accepted and normalized into the internal checkpoint model while preserving raw note bytes; both key-identity conventions are verified (legacy SPKI-hint and the transparency-dev spec note format), fail-closed on mismatch
- waxing-style witness cosignatures are verified against attached witnesses with distinct-witness quorum counting and key-independence enforcement; the native sidecar serves the C2SP tlog-tiles read API and the registry reconciles append intents against signed checkpoints
- external witness gossip transport: the sidecar's gossip dialer (`TESSERA_GOSSIP_PEERS` plus optional bounded `TESSERA_GOSSIP_PEER_DIRECTORY_URL` monitor-directory feed, chart `witnessGossip.enabled`) fetches configured/discovered peer logs' tlog-tiles checkpoints and submits them as peer observations — the registry's fail-closed ingestion verifies signatures/cosignatures; tree-size dedup skips stale checkpoints
- still intentionally next: scheduled gossip to a broader external monitor network beyond configured peers

### Time-aware platform model today
The first time-aware slice is implemented inside the canonical internal core.

Current platform objects:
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

Current interpretation:
- `Commit`
  - immutable semantic state transition
- `Ref`
  - versioned mutable pointer to a commit with optional `transaction_time`/`valid_from`/`valid_to` temporal metadata; moves increment `pointer_version`, replace the target edge, and append immutable `POINTER_HISTORY` snapshots (`sg:hasPointerHistory`)
- `PointerHistory`
  - immutable versioned snapshot of a ref target (`operation` create/move/baseline, previous/target commit URNs, author, recorded_at, temporal metadata)
- `Tag`
  - immutable named pointer to a commit with optional temporal metadata
- `Workspace`
  - mutable overlay or draft area based on a commit with optional temporal metadata
- `ArtifactBlob`
  - content-addressed payload unit
- `ArtifactManifest`
  - logical grouping of blobs
- `RetentionRoot`
  - object that keeps commits/blobs reachable
- `GCJob`
  - planned reachability analysis or purge workflow
- `GCJobExecution`
  - immutable versioned plan-only execution snapshot for a GC job (`execute`/`replan`, author, recorded_at, aggregate counts, per-root summaries; linked via `sg:hasGcExecution`)
- `GCJobReclamation`
  - immutable versioned physical blob reclamation attempt (`urn:sg:gc-job-reclamation:<encoded-job-id>:v<n>`) recording plan digest, source execution version, author, candidates/results, outcome counts/bytes, and succeeded/partial/failed status; reclaimed `ARTIFACT_BLOB` nodes retain metadata with `reclaimed_at`/`reclaimed_by`/`reclamation_urn` tombstones
- `GCJobReclamationApproval`
  - immutable versioned reclamation decision (`urn:sg:gc-job-reclamation-approval:<encoded-job-id>:v<n>`) for opt-in approval-gated jobs (`reclamation_approval_required`, inline quorum, deployment policy, or policy-package `reclamation_approval` rule), binding `execution_version`, `plan_digest`, approver, `approved`/`rejected` decision, optional note, optional verified `signature` evidence (`key_ref`, `algorithm`, `signature`, `payload_sha256`, plus optional keyless `{ identity, issuer, bundle_sha256 }`), and timestamp; approver must differ from job author and reclaiming author; signed approvals accept trusted-key signatures or keyless/Fulcio bundles (canonical bundle JSON stored in time-aware CAS), verified at submission and re-verified on preview/reclaim with `allowed_approver_key_refs` enforcement (keyed refs or keyless identity), keyless validity anchored at the recorded approval time, and distinct signer keys/identities across quorum approvers (trusted-key revocation invalidates immediately); latest matching decision gates reclamation, and replan/partial retry invalidates stale approvals

Current history/navigation layer:
- `Commit` can point to one or more parent commits to form a DAG-style lineage seam
- `Commit` can include one or more artifact manifests that describe reproducible payload state
- `Ref`, `Tag`, and `Workspace` can now be queried as navigational pointers over commits
- the first retention-root analysis can explain:
  - direct commits and blobs kept by a root
  - commit ancestry retained through parent traversal
  - manifests reachable from retained commits
  - blobs reachable through those manifests
  - refs, tags, and workspaces that still point into the retained commit set

Current management-plane read surface now includes:
- list summaries for commits/refs/tags/workspaces/manifests/retention roots/gc jobs
- API-only manifest-first authoring writes: `POST /v1/time-aware/manifests`, `/commits`, `/retention-roots`, `/refs`, `/tags`, and `/workspaces` (authenticated `time-aware:write`, audited allow/deny, strict bounded payloads; 201 created vs 200 exact idempotent replay; 409 `<RESOURCE>_CREATE_CONFLICT` on differing re-create; edge-aware manifest/commit/retention-root replay; commit/pointer temporal validation; referential-integrity 404 checks for parent commits, manifests, target commits, base commits, retained commits/blobs; new refs/workspaces append v1 `POINTER_HISTORY`; authored records flow into the existing read surfaces while create writes stay API-only)
- manifest-first browsing/diff views: `GET /v1/time-aware/commits/{commitId}/diff` (optional `base_commit_id`; defaults to the single parent or an empty baseline for root commits, while merge commits require an explicit base and otherwise return 400 `COMMIT_DIFF_BASE_REQUIRED`) and `GET /v1/time-aware/manifests/{manifestId}/diff` (optional `base_manifest_id`) return deterministic added/removed/changed/unchanged manifest and blob deltas sorted by URN, pairing blob content changes that share the same `original_path` into changed entries and pairing same-`manifest_id` manifest records when present; missing target/base entities fail with explicit 404 codes (`COMMIT_NOT_FOUND`/`COMMIT_BASE_NOT_FOUND`/`ARTIFACT_MANIFEST_NOT_FOUND`/`ARTIFACT_MANIFEST_BASE_NOT_FOUND`)
- bounded commit ancestry graph reads: `GET /v1/time-aware/commits/{commitId}/ancestry` accepts optional `max_depth` (1..25, default 10), `max_nodes` (1..500, default 200), and `valid_at`/`transaction_as_of`, returning deterministic breadth-first minimum-depth ancestors, parent edges among included commits, and a `truncated` flag when matching parents fall outside the bounds; hidden focus commits return 404 `COMMIT_NOT_FOUND`; exposed read-only via MCP `registry.get_commit_ancestry`, TS/Python SDK `getCommitAncestry`/`get_commit_ancestry`, CLI `time-aware commits ancestry`, and the read-only webapp `/time-aware` ancestry panel
- bounded commit descendants graph reads: `GET /v1/time-aware/commits/{commitId}/descendants` accepts optional `max_depth` (1..25, default 10), `max_nodes` (1..500, default 200), and `valid_at`/`transaction_as_of`, returning deterministic breadth-first reverse-lineage descendants (`sg:parentCommit` edges traversed child-ward in URN order) with minimum depths, child edges among included commits, and a `truncated` flag when matching children fall outside the bounds; hidden focus commits return 404 `COMMIT_NOT_FOUND`; exposed read-only via MCP `registry.get_commit_descendants`, TS/Python SDK `getCommitDescendants`/`get_commit_descendants`, CLI `time-aware commits descendants`, and the read-only webapp `/time-aware` descendants panel
- bounded commit merge-base reads: `GET /v1/time-aware/commits/{commitId}/merge-base?other_commit_id=<id>` accepts optional `max_depth` (1..25, default 10), `max_nodes` (1..500, default 200), and `valid_at`/`transaction_as_of`, returning deterministic lowest common ancestors (`merge_bases: [{ commit, depth_from_commit, depth_from_other }]`) and a `truncated` flag when ancestor traversal hits the bounds; missing/hidden focus commits return 404 `COMMIT_NOT_FOUND` and hidden missing other commits return 404 `COMMIT_BASE_NOT_FOUND`; exposed read-only via MCP `registry.get_commit_merge_base`, TS/Python SDK `getCommitMergeBase`/`get_commit_merge_base`, CLI `time-aware commits merge-base`, and the read-only webapp `/time-aware` merge-base panel
- bounded commit range reads: `GET /v1/time-aware/commits/{commitId}/range?base_commit_id=<id>` accepts optional `max_depth` (1..25, default 10), `max_nodes` (1..500, default 200), and `valid_at`/`transaction_as_of`, returning deterministic breadth-first commits reachable from `commitId` but not from `base_commit_id` (`commits: [{ commit, depth }]`) and a `truncated` flag when either traversal hits the bounds; missing/hidden focus commits return 404 `COMMIT_NOT_FOUND` and hidden missing base commits return 404 `COMMIT_BASE_NOT_FOUND`; exposed read-only via MCP `registry.get_commit_range`, TS/Python SDK `getCommitRange`/`get_commit_range`, CLI `time-aware commits range`, and the read-only webapp `/time-aware` range panel
- bounded pointer activity timeline reads: `GET /v1/time-aware/timeline` returns newest-first immutable ref/workspace `POINTER_HISTORY` entries (`pointer_kind`, `pointer_name`, `pointer_urn`, `pointer_version`, `operation`, `author`, `recorded_at`, target/previous commit, `status`/`previous_status`, and `history_entry`) with optional exact `pointer_kind`/`pointer_name`/`author`, inclusive `recorded_at` `since`/`until`, `valid_at`/`transaction_as_of` visibility filters, and `limit` (1..200, default 50)/`offset` (≥0) pagination plus `total`/`has_more`; malformed history records and entries whose pointer or target commit is hidden are omitted; exposed read-only via MCP `registry.get_pointer_timeline`, TS/Python SDK `getPointerTimeline`/`get_pointer_timeline`, CLI `time-aware timeline get`, and the read-only webapp `/time-aware` timeline panel
- workspace expiry sweeps: `POST /v1/time-aware/workspaces/expire-due` (`time-aware:write`, audited, body `{ author, as_of?, limit? }`, limit 1..200 default 50) deterministically transitions at most `limit` active workspaces whose valid `expires_at` has elapsed (ordered by expiry then URN) to terminal `expired` with append-only `POINTER_HISTORY` snapshots; returns `{ as_of, limit, scanned_count, due_count, expired_count, skipped_count, has_more, expired, skipped }` and skips malformed/conflicting/terminal candidates with explicit codes rather than failing the whole sweep; exposed as an opt-in Helm `workspaceExpiry` CronJob and Cloudflare `WORKSPACE_EXPIRY_ENABLED`/`WORKSPACE_EXPIRY_LIMIT` scheduled lane
- read-only MCP (`registry.list_commits`/`get_commit`/`get_commit_diff`/`get_commit_ancestry`/`get_commit_descendants`/`get_commit_merge_base`/`get_pointer_timeline`/`list_refs`/`get_ref`/`list_ref_history`/`list_tags`/`get_tag`/`list_workspaces`/`get_workspace`/`list_workspace_history`/`list_artifact_manifests`/`get_artifact_manifest`/`get_artifact_manifest_diff`/`list_retention_roots`/`analyze_retention_root`/`preview_gc_plan`/`list_gc_jobs`/`get_gc_job`/`list_gc_job_executions`/`get_gc_job_reclamation_preview`/`list_gc_job_reclamations`/`list_gc_job_reclamation_approvals`), TS/Python SDK, and CLI (`registry-operator time-aware ...`) parity over these GETs, with MCP mirroring the API `TIME_AWARE_*` graph/CAS configuration and no create/execute/reclaim/draft writes on those surfaces; opt-in TS/Python SDK and CLI write commands (explicit methods/`--file <json> --api-token <token>` CLI actions for manifest/commit/retention-root/ref/tag/workspace create, ref move, workspace transition/draft/expiry sweep, and GC job create/execute/replan/reclamation-approval/reclaim) wrap the same API-only `POST` routes, while the webapp and MCP remain read-only (`POST /v1/time-aware/*` remains the authority and requires `time-aware:write`)
- commit/ref/tag/workspace detail reads with resolved graph edges and optional temporal visibility filters
- authored manifests/commits/retention roots/refs/tags/workspaces through API-only `POST /v1/time-aware/manifests`, `/commits`, `/retention-roots`, `/refs`, `/tags`, and `/workspaces` (idempotent create/replay, conflict checks, temporal validation, referenced-target existence validation, CAS blob persistence for manifest inputs)
- manifest detail reads with contained blobs and including commits, GC job detail reads with linked retention roots (durable plan-only execution evidence), version-sorted immutable GC job execution history reads (`GET /v1/time-aware/gc-jobs/{jobId}/executions`, MCP `registry.list_gc_job_executions`, SDK/Python `listGcJobExecutions`/`list_gc_job_executions`, CLI `time-aware gc-jobs executions`, webapp `/retention` panel), and read-only GC reclamation preview/history/approval-history reads (`GET /v1/time-aware/gc-jobs/{jobId}/reclamation-preview`, `/reclamations`, and `/reclamation-approvals`, MCP `registry.get_gc_job_reclamation_preview`/`list_gc_job_reclamations`/`list_gc_job_reclamation_approvals`, SDK/Python `getGcJobReclamationPreview`/`get_gc_job_reclamation_preview`, `listGcJobReclamations`/`list_gc_job_reclamations`, and `listGcJobReclamationApprovals`/`list_gc_job_reclamation_approvals`, CLI `time-aware gc-jobs reclamation-preview`/`reclamations`/`reclamation-approvals`, webapp `/retention` panels)
- commit artifact details through `COMMIT -> ARTIFACT_MANIFEST -> ARTIFACT_BLOB`
- filtered ref/tag/workspace list queries by target/base commit and first-class pointer temporal metadata
- retention-root reachability analysis across commit ancestry and commit-linked manifests/blobs
- read-only GC plan preview from a retention root
- temporal query operators (`valid_at`, `transaction_as_of`) over commit and pointer temporal metadata:
  - `transaction_time`
  - `valid_from`
  - `valid_to`
- ref pointer moves with optimistic `expected_version` and append-only `POINTER_HISTORY` snapshots (`POST /v1/time-aware/refs/{refName}/move`), plus read-only version-sorted ref history reads (`GET /v1/time-aware/refs/{refName}/history`, MCP `registry.list_ref_history`, SDK/Python `getRefHistory`/`get_ref_history`, CLI `time-aware refs history`, webapp `/time-aware` history panel)
- workspace lifecycle status (`active`/`promoted`/`abandoned`/`expired`) with optimistic versioned transitions + append-only `POINTER_HISTORY` snapshots (`POST /v1/time-aware/workspaces/{workspaceId}/transition`) and read-only version-sorted history reads (`GET /v1/time-aware/workspaces/{workspaceId}/history`, MCP `registry.list_workspace_history`, SDK/Python `getWorkspaceHistory`/`get_workspace_history`, CLI `time-aware workspaces history`, webapp `/time-aware` lifecycle history panel); `expires_at` is validated ISO-like ≤100 (`WORKSPACE_EXPIRY_INVALID`) and explicit `active`→`expired` transitions require the expiry time to have elapsed (`WORKSPACE_EXPIRY_CONFLICT`); closed workspaces (explicit `promoted`/`abandoned`/`expired`) remain listed/analyzed but do not block GC
- draft workspace creation from a ref

Current temporal query semantics:
- commit and pointer nodes carry optional temporal metadata (`transaction_time`, `valid_from`, `valid_to`); pointer creation validates ISO-like values and requires `valid_from < valid_to` when both bounds are present
- `valid_at` includes nodes where `valid_from <= valid_at` and `valid_to` is absent or `valid_at < valid_to`
- `transaction_as_of` includes nodes where `transaction_time <= transaction_as_of` or `transaction_time` is absent
- ref/tag/workspace list filters require both the pointer's own temporal metadata and its target/base commit visibility to match; detail reads require the same pointer and target/base commit visibility (returning 404 when hidden) and filter returned commit parents by the query; commit details, retention analysis, and GC plan blockers honor pointer temporal metadata
- retention-root analysis filters retained and reachable commits first, then resolves manifests and blobs from that filtered commit set
- GC plan preview uses:
  - selected-root protected sets
  - global protected sets across all retention roots in scope
  - global candidate manifests/blobs not protected by any retention root
  - blockers such as refs/tags/workspaces and overlapping retention roots (explicit `promoted`/`abandoned`/`expired` workspaces are excluded; legacy/unknown statuses and unexpired/not-yet-transitioned active workspaces still block fail-safe)
- current GC planning decision:
  - preview stays ephemeral for now
  - `GC_JOB` is now a durable management-plane seam: jobs are created and executed over HTTP (`POST /v1/time-aware/gc-jobs`, `POST /v1/time-aware/gc-jobs/:jobId/execute`), recording immutable versioned `GC_JOB_EXECUTION` `plan_only` snapshots; completed jobs can be explicitly replanned with optimistic `expected_version` (`POST /v1/time-aware/gc-jobs/:jobId/replan`) and execution history is read at `GET /v1/time-aware/gc-jobs/:jobId/executions`; governed physical blob reclamation is explicit and API-only for writes (`POST /v1/time-aware/gc-jobs/:jobId/reclaim` with preview digest/confirmation/grace checks), with optional per-job approval (`reclamation_approval_required` legacy latest-decision gate, `reclamation_approval_quorum: 1..10` distinct-approver quorum, a named `reclamation_approval_policy_id` resolved from boot-validated `GC_RECLAMATION_APPROVAL_POLICIES` with quorum snapshotted into job properties, or a registered policy-package `reclamation_approval_policy_version` rule with quorum/signature-requirement/allowed-key/policy-digest snapshot plus optional per-job `reclamation_approval_require_signatures`; API-only `POST /v1/time-aware/gc-jobs/:jobId/reclamation-approvals` decision writes accepting optional canonical-JCS signed approval evidence (trusted-key signatures or keyless/Fulcio bundles; keyless bundles stored in time-aware CAS with identity/issuer/bundle-digest metadata and re-verified anchored at the recorded approval time) and read-only `GET` history, digest/execution-version bound immutable `GC_JOB_RECLAMATION_APPROVAL` decisions, per-approver latest-decision semantics in quorum mode, signature re-verification on preview/reclaim with allowed-key/identity and distinct-signer enforcement and trusted-key revocation fail-closed behavior, approver separation from job author and every qualifying reclaiming author, stale-approval invalidation on replan/retry), a `GraphWriteGate` serializing wrapped registry/time-aware graph mutations and CAS puts with guarded deletion (in-process by default; opt-in `WRITE_GATE_LEASE_ENABLED` adds a SQL/D1 `write_gate_leases` exclusive lease with heartbeat renewal for cooperating API processes/Worker isolates, while direct out-of-band writers and non-transactional storage still need storage-level fencing), read-only preview/history/approval-history parity across MCP/SDK/CLI/webapp (`GET /v1/time-aware/gc-jobs/:jobId/reclamation-preview` including approval posture, `/reclamations`, and `/reclamation-approvals`), opt-in TS/Python SDK + CLI write commands over the API-only GC POST routes, immutable `GC_JOB_RECLAMATION` attempts, tombstoned reclaimed blob metadata, and graph metadata nodes never deleted; reference/WORM guards are re-checked before each delete, with a documented bounded point-in-time race between final scan and object-store delete unless writers are serialized

Current limitation:
- the API now defaults to a persistent local JSON graph adapter for metadata writes
- the current local persistence layer is a development seam, not the final Jena/SPARQL-backed graph system-of-record
- CAS writes are durable and graph metadata survives API process restarts when using the JSON file backend

### Planned direction
- keep graph metadata as the source of truth
- replace or complement the in-memory graph with a persistent graph adapter
- support both a local JSON-file graph seam and an optional SPARQL/Jena-backed runtime seam
- keep SQLite operational-only for gateway concerns such as audit/auth cache
- preserve CAS as the storage mechanism for agent/skill file contents
- move duplicated agent/skill semantics out of public planes and into shared logic rooted in `service/registry`
- evolve governed blob reclamation with storage-level fencing for direct out-of-band writers and non-transactional backends beyond the shared `GraphWriteGate` (which now supports an opt-in SQL/D1 exclusive lease for cooperating API processes/Worker isolates; blob bytes are reclaimable now; policy-package-backed approval rules and signed approval evidence are implemented; graph metadata nodes are never deleted); see `docs/backend-validation-pack.md` for the cross-backend persistence pack
- extend workspace lifecycle with additional state-machine transitions beyond `active`/`promoted`/`abandoned`/`expired` when the domain needs them (expiry-validated `expires_at`, explicit expiry-guarded terminal `expired` transitions/history, terminal GC exclusion, and opt-in scheduled/bounded expiry sweeps are implemented; legacy nodes default to `active`/v1 and capture a baseline on first transition)
- extend opt-in web UI write controls beyond the read-only pages when the workflow requires them (manifest-first diff views, API-only authoring/GC writes, and opt-in TS/Python SDK + CLI write commands are implemented)

### Related docs
- `docs/service-map.md`
- `docs/local-development.md`
