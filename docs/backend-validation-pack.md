# Cross-Backend Validation Packs

This document describes the reusable persistent-backend validation packs:
time-aware GC reclamation, TUF metadata/client-state persistence,
registry governance/certification persistence, transparency/witness
persistence, and trustability/advisory persistence.

## Locations

- `service/api/tests/support/time-aware-backend-pack.ts`
- `service/api/tests/support/tuf-backend-pack.ts`
- `service/api/tests/support/governance-backend-pack.ts`
- `service/api/tests/support/transparency-backend-pack.ts`
- `service/api/tests/support/trustability-backend-pack.ts`

Each pack is a test-support module (not production runtime code) that runs a
deterministic scenario against any canonical `GraphStore` + CAS `ArtifactStore`
implementation.

## Time-aware GC reclamation pack

The scenario covers:

1. time-aware commit/manifest/retention-root creation with a protected blob,
   plus a workspace with past `expires_at` explicitly transitioned to terminal
   `expired` (must not block GC and must persist its v1→v2 history)
2. an unreferenced candidate blob node
3. a GC job bound to a policy-package approval rule (`pack-quorum-policy/v1`,
   resolved through the injected policy-package resolver) snapshotting
   `reclamation_approval_required=true`, `reclamation_approval_quorum=2`,
   `reclamation_approval_policy_version`, `reclamation_approval_policy_sha256`,
   `reclamation_approval_require_signatures=true`, and sorted
   `reclamation_approval_allowed_key_refs`
4. deterministic preview candidates, protected-blob exclusion, approval-mode
   posture (including signature requirement, allowlist, and policy snapshot),
   plan digest, and expired-workspace non-blocking
5. distinct-approver signed approval quorum: each approval carries an Ed25519
   detached signature verified by the injected key resolver; first approval
   leaves the gate unsatisfied and blocks reclaim; second distinct approval
   satisfies it; preview exposes verified signature evidence; exact per-approver
   replay is idempotent
6. guarded physical deletion: candidate blob bytes are removed, protected bytes
   remain digest-verified, and the job becomes terminal `reclaimed`
7. immutable execution, reclamation, and approval history reads
8. optional reopen: a fresh core over a reopened adapter must read the same
   job status, histories, retention root, manifest, expired workspace/history,
   persisted signed approval evidence (still verifying cryptographically; the
   reclaimed plan digest naturally makes prior approvals stale), and
   byte-retention state

## TUF metadata/client-state pack

The TUF scenario covers:

1. consistent-snapshot root bootstrap with paired snapshot/timestamp and
   mirrors roles, plus targets, mirrors, snapshot, and timestamp publication
   with immutable version claims and CAS-backed metadata bytes
2. status verification of every role (`root_valid`, `targets_valid`,
   `snapshot_valid`, `timestamp_valid`, `mirrors_valid`) and consistent-snapshot
   layout reads (`1.root.json`, `1.targets.json`, `1.snapshot.json`,
   `1.timestamp.json`, `1.mirrors.json`, and unversioned `timestamp.json`)
   including a nested multi-segment target path served through the
   hash-prefixed basename layout (`nested/dir/<sha256>.skill-publication.json`)
3. owner-scoped client-state custody revision 1 with canonical CAS snapshot
   digests for the initial root/targets/snapshot/timestamp state
4. dual-threshold root rotation (old and new root signatures) to version 2 and
   reissuing targets, mirrors, snapshot, and timestamp under the new root so
   every role validates again
5. client-state update to revision 2, clear to tombstone revision 3, stale
   expected-revision conflict, and recreate at revision 4 with the updated
   canonical CAS snapshot
6. optional reopen: fresh TUF/client-state services over a reopened graph read
   the same valid status, current and historical metadata versions,
   consistent-snapshot layout documents, client-state record/state, CAS state
   bytes, and optimistic-concurrency conflict behavior
7. opt-in online timestamp renewal through a test `TufSigner` (external signer
   seam) advances timestamp version 2 → 3 with accepted details, updated
   status/posture/layout reads, and no private-key custody in graph/CAS

## Governance/certification pack

The governance scenario covers:

1. trusted Ed25519 public-key registration (`skill-publication` scope)
2. `skill_area` ontology registration across an immutable supersession lineage
   (v1 legacy JSON package and v2 successor package with canonical RDF digests),
   plus an OWL `signet-owl-profile-v2` package, a `signet-owl-profile-v3`
   package importing it by exact version + package digest (exposed reasoning
   profile, import refs, effective normalized axiom counts, canonical digest),
   a `signet-owl-profile-v4` package exercising object-property axioms and a
   simple `someValuesFrom` restriction, `signet-owl-profile-v5` SKOS package
   with aliases/hierarchy, `signet-owl-profile-v6` package importing v4/v5
   packages by IRI with `equivalentProperty`, `signet-owl-profile-v7`
   nested-expression package, and `signet-owl-profile-v8`
   property-characteristics/`owl:inverseOf` package, and
   `signet-owl-profile-v9` property-disjointness/property-chain package, and
   `signet-owl-profile-v10` cardinality/`hasSelf` package,
   `signet-owl-profile-v11` data-property/data-restriction package (exposed
   profiles/counts/imports and canonical digests, re-read after reopen),
   `signet-owl-profile-v12` named-individual/assertion/hasValue/hasKey package
   (exposed profile/individual counts and canonical digest, re-read after
   reopen), and fail-closed rejection of an unsatisfiable profile v2 ontology
3. policy-package registration binding validation, signature, trusted-publisher,
   and exact required-ontology-version gates
4. skill draft creation with capability claims and bound governance metadata,
   deterministic validation producing a SHACL validation-report artifact,
   publication freezing the publication envelope, detached signature attachment,
   and certification with ontology-pinned evidence
5. publication verification after certification (cryptographic signature
   verification, frozen envelope artifact integrity, and evidence-growth drift
   reporting) plus provenance export/replay evidence
6. ontology-current declaration of the v2 ontology with automatic planned
   ontology-impact revalidation job creation, execution to completed status
   with one passing drifted candidate, and persisted job evidence
7. internal governance Merkle log state and executable replay consistency
8. optional reopen: a fresh registry service over a reopened adapter must read
   the same trusted key/posture, ontology packages (including the profile v2
   package's reasoning profile/counts) and lineage, policy gates,
   certified skill version and governance artifacts, publication verification,
   provenance export, ontology-current declaration, completed revalidation job,
   digest-verified artifact bytes, and governance log state/replay

## Transparency/witness pack

The transparency scenario covers:

1. trusted Ed25519 checkpoint and dual-witness public-key registration
2. transparency log creation with `witness_quorum=2` and attachment of two
   independent witness identities
3. checkpoint growth from tree size 1 to 2 with a valid RFC 6962 consistency
   proof: checkpoint 1 carries two witness attestations, and checkpoint 2 is a
   signed note with a verified waxing-style cosignature plus one attestation
   (distinct-witness quorum 2 satisfied across both channels)
4. gossip event with verified provenance, trust-aware cross-log witness
   coverage totals (trusted log/witness status fields), observation
   provenance/split-view baseline (`consistent`), and verified log
   posture before revocation (`verification_status: "verified"`,
   `checkpoint_chain.status: "verified"`); the conflicting observation then
   records `split_view.status: "conflicting_roots"` with the conflicting source
   and tree size
5. conflicting same-size peer observation producing
   `same_size_different_root` disagreement evidence and
   `verification_status: "consistency_failure"`
6. API-only witness revocation recording global revocation metadata and
   immediately reducing current-checkpoint quorum, verification, and
   trust-aware coverage to unsatisfied/zero (`valid_witness_count: 1`,
   `witness_quorum_met: false`, revoked witness `missing_witness` with
   `trust_status: "revoked"` and `checkpoints_witnessed: 0`, trusted witness
   still verified), with revoked-witness gossip rejected fail-closed
7. timeline event coverage (`checkpoint`, `observation`,
   `witness_attestation`, `gossip`, `disagreement`)
8. API-only transparency-log revocation recording idempotent revocation
   metadata and forcing verification to fail closed with `log_revoked` and
   trusted-log coverage counts to zero (`log_trust_status: "revoked"`)
9. optional reopen: a fresh service over a reopened adapter must read the
   same log, checkpoint/gossip history, witness/log revocation metadata,
   current-trust verification verdict, observation provenance/split-view
   summary, disagreements, coverage totals, and timeline

## Trustability/advisory pack

The trustability scenario covers:

1. trusted publisher/advisory keys, ontology v1→v2 lineage, and a policy
   package binding validation, signature, trusted-publisher, and exact
   ontology-version gates
2. skill validation/publish/detached-signature/certification with an expired
   certification window (making the row recertification-due), plus a rejected
   unbound-claim validation recording a de facto vocabulary candidate and
   corpus analysis totals
3. bounded runtime de facto observations: idempotent replay, privacy-bucketed
   distinct-principal analysis merge, per-source counts, explicit dropped
   counts and persistence across reopen without mutating ontology packages
4. policy-package dry-run simulation of a valid and malformed publication
   target with zero lifecycle/artifact/task/governance-log side effects
5. aggregate usage signals (two loads, one artifact fetch, one verify, one
   verify failure) with counts/timestamps only and no identities
6. consumer reliability feedback: idempotent replay, three distinct adverse
   reporters triggering `review_recommended`, sub-threshold environment
   suppression (staging hidden), and persisted counts/outcomes
7. signed threat-intel advisory ingestion in `report` mode matching the
   publication artifact digest and awaiting human action
8. operator-current ontology declaration of v2, automatic planned
   ontology-impact revalidation job creation, current-target drift report,
   certified-impact assessment (`drift_detected`), corpus-wide latest
   strict-report selection over a lifecycle-published fixture (deterministic
   `selection_sha256`, drift assessment, exact linked-report candidate/skipped
   counts), and a deterministic policy-controlled `auto_recertify` job
   (verified `recertification_renewal` snapshot) drained to renew the expired
   certification through all gates with job/candidate evidence
9. recertification queue enrichment with usage loads, adverse feedback
   posture, and distinct adverse reporter count
10. fail-soft attention inbox aggregation over the persisted state (no
    unavailable categories; recertification reliability/due and advisory
    action-required items present) with category/severity filtering
11. optional reopen: a fresh service over a reopened adapter must read the
    same ontology-current/drift state, latest strict-report selection
    (`selection_sha256` and selected-item assessment), auto-recertify job
    persistence plus post-reopen drain/renewal evidence, de facto terms
    (including mixed/runtime origin) and analysis runtime summaries, usage
    signals, usage feedback summary, advisory/matches, recertification queue
    enrichment, attention items, and governance-log state/root

## Backends exercised

- **In-memory baseline** — `service/api/tests/unit/time-aware-backend-pack.test.ts`,
  `service/api/tests/unit/tuf-backend-pack.test.ts`,
  `service/api/tests/unit/governance-backend-pack.test.ts`,
  `service/api/tests/unit/transparency-backend-pack.test.ts`, and
  `service/api/tests/unit/trustability-backend-pack.test.ts`
- **JSON-file graph + reopen** — same test files; state files are reopened
  through fresh `JsonFileGraphStore` instances
- **D1 graph lane via file-backed SQLite + reopen** — same test files; the
  D1-shaped `D1ClientLike` seam runs real SQLite SQL through `D1GraphStore`
- **Serialized write-gate composition** — same test files; both packs run
  through `GraphWriteGate` (in-process baseline), plus
  `service/api/tests/unit/sql-graph-write-lease.test.ts` covers the opt-in
  SQL/SQLite-backed distributed lease across independent connections and the
  API `WRITE_GATE_LEASE_ENABLED` wiring (including fail-closed timeout while a
  lease is held externally); the Cloudflare API Worker test exercises the same
  lease path over the real D1 binding (`wrangler.api.toml` enables it)
- **Live SPARQL** — `service/api/tests/e2e/api-sparql-live.test.ts` (the
  `service/api e2e (live SPARQL against Fuseki)` CI job) runs all five packs
  directly over `SparqlGraphStore` against Fuseki and clears the dataset before
  and after each run

## Running

```bash
# always-on in-memory, JSON-file, D1/SQLite, and write-gate pack tests
cd service/api
npm test -- tests/unit/time-aware-backend-pack.test.ts tests/unit/tuf-backend-pack.test.ts tests/unit/governance-backend-pack.test.ts tests/unit/transparency-backend-pack.test.ts tests/unit/trustability-backend-pack.test.ts

# live SPARQL packs (requires a reachable Fuseki dataset)
ENABLE_LIVE_SPARQL_E2E=1 \
REGISTRY_SPARQL_QUERY_URL=http://localhost:3030/registry/sparql \
REGISTRY_SPARQL_UPDATE_URL=http://localhost:3030/registry/update \
REGISTRY_SPARQL_USERNAME=admin \
REGISTRY_SPARQL_PASSWORD=admin \
npm run test:live-sparql
```

## Boundaries

- The packs assume isolated/empty graph stores for their fixture IDs; the live
  SPARQL tests clear the shared dataset around their runs.
- The D1 tests verify `D1GraphStore` SQL semantics through a real SQLite engine
  and the shared `D1ClientLike` seam; they do not replace the Cloudflare
  workerd binding tests under `platform/cloudflare/tests/`.
- The JSON-file and D1 runs verify persistence across a reopened adapter
  instance; the in-memory checks are baselines only.
- The TUF pack uses Ed25519 role keys with explicit `require_pqc: false` to
  focus on persistence; PQC threshold enforcement and all supported key schemes
  are covered by the focused TUF suites.
- The governance pack uses the deterministic heuristic advisory validator and
  legacy JSON ontology/policy packages to keep the scenario sidecar-free; the
  sidecar-backed SHACL-AF and authored OWL paths stay covered by their focused
  suites.
- The transparency pack uses Ed25519 keys and deterministic checkpoint/gossip
  fixtures only; sidecar reconciliation, native tlog-tiles serving, and
  governance-companion comparison stay covered by their focused suites.
- The packs are conformance scenarios, not load/performance benchmarks or
  substitutes for the focused unit/API suites.
