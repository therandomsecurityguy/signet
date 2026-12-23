## `service/webapp` — Human-Facing UI Surfaces

This directory holds browser-facing human interfaces for **Signet**.

Current surface:
- `knowledge-manager/`
  - thin registry-admin and ontology-authoring launchpad
  - browses registry metadata through `service/api`
  - now exposes browser-based registry write flows over `service/api`
  - now exposes skill lifecycle actions over the management plane
  - now keeps a minimal server-side session so operators authenticate once per browser session
  - now aligns browser session acquisition to the `service/api` auth mode (`api_key`, `okta`, or `dual`)
  - now persists browser sessions server-side in SQLite so management sessions survive restart
  - integrates with VocBench / Semantic Turkey as a companion path
  - intentionally does not yet unify Okta/browser auth with the companion ontology-authoring runtime

### Current boundary
- `service/webapp` is **not** the canonical management plane
- `service/api` remains the canonical external management plane
- `service/webapp` should consume `service/api`, not `service/registry` directly
- VocBench / Semantic Turkey remain the authority for ontology authoring where used
- Okta/browser auth alignment currently applies to the registry-admin surface, not to direct ontology access inside the companion tooling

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

Current operator value:
- browse agents and skills
- inspect agent and skill details
- register agents and skills
- create skill drafts through the management-plane lifecycle API
- validate, publish, promote, deprecate, certify, revalidate, and recertify skill versions from the browser
- work the human-review and recertification queues from the browser
- inspect trust-root rotation posture read-only at `/trust-roots` (anonymous GET, expiry-window filter validated locally, no key registration/rotation/revocation controls)
- inspect trusted public-key records read-only at `/public-keys` (anonymous GET, bounded list plus exact-reference detail with linked artifact references, local query validation, no key registration/rotation/revocation controls)
- inspect registered policy and ontology packages read-only at `/packages` (anonymous GET, sorted lists plus exact-version detail with gates, shapes/ontology documents, digests, and lineage, local query validation, no package mutation or gate execution controls)
- inspect publication attestations and their recorded verification flags for exact skill/agent versions read-only at `/attestations` (anonymous GET, local entity/version validation, no attach/verify/write controls)
- inspect de facto vocabulary terms and advisory corpus analysis read-only at `/de-facto-terms` (anonymous GET, status and ontology-version filters validated locally, fail-soft sections, no candidate recording/review/promotion or ontology mutation controls)
- inspect time-aware commits, refs, tags, and workspaces read-only at `/time-aware` (anonymous GET, temporal/entity filters and exact detail lookups validated locally, fail-soft sections, no create/execute/draft controls)
- inspect artifact manifests, retention roots, root reachability analysis, GC plan previews, and GC job summaries read-only at `/retention` (anonymous GET, temporal/root filters validated locally, fail-soft sections, no create/execute/delete/draft controls)
- inspect aggregate usage signals and advisory consumer reliability feedback read-only at `/usage` (anonymous GET, exact publication/artifact target and 30/90-day window validation, fail-soft sections, no feedback recording or actor-identity controls)
- inspect per-artifact WORM immutability reports read-only at `/artifact-retention` (anonymous GET, SHA-256/artifact-URN lookup validated locally, no retention/legal-hold write controls)
- inspect content-addressed artifact bytes read-only at `/artifacts` (anonymous GET, SHA-256/artifact-URN lookup validated locally, streaming local verification of the full `Content-Digest` + requested digest with only the first 64 KiB retained, escaped capped text preview with binary/empty states, API `artifact_fetch` usage signal recorded by the fetch, no upload/delete/retention controls)
- inspect durable revalidation jobs and exact job metadata read-only at `/revalidation` (anonymous GET, exact job-id lookup validated locally, fail-soft list/detail, no create/execute/lifecycle controls)
- inspect transparency logs, verification verdicts, timelines, witness coverage, and governance-log comparison read-only at `/transparency` (anonymous GET, local query validation incl. optional advisory scoring select, no log/witness/checkpoint/reconcile controls)
- inspect threat-intel advisories, signature state, and matched publication outcomes read-only at `/advisories` (anonymous GET, local query validation, no ingest/enforce/revoke controls)
- inspect the governance event feed with exact filters, positions, digests, and lineage read-only at `/events` (anonymous GET, local query validation, no writes or SSE stream controls)
- inspect TUF repository status, digest-verified metadata/target documents, and target verdicts read-only at `/tuf` (anonymous GET, local validation, fail-closed Content-Digest checks, no TUF writes)
- inspect the governance Merkle log state, replay consistency, and per-leaf RFC 6962 inclusion proofs read-only at `/governance-log` (anonymous GET, local leaf-index validation, no append/write controls)
- inspect signed-webhook subscriptions, cursors, and delivery attempts read-only at `/webhooks` (authenticated operator session, GET-only, no signing secret or mutation/replay controls)
- inspect admin API key metadata read-only at `/api-keys` (authenticated admin-only `GET /v1/api-keys` via the operator session, GET-only exact `key_id` selection, secrets never returned or rendered, no create/rotate/revoke controls)
- authenticate once to the webapp management session instead of re-pasting a bearer token per action
- prefer Okta-style browser session acquisition in `okta` or `dual` mode, while keeping API-key mode as the local fallback
- keep ontology work as a separate companion path

### Local compose path

```bash
cd signet/infra
make up
```

This brings up the narrow beta stack including the webapp.

If you also want the optional VocBench / Semantic Turkey companion:

```bash
cd signet/infra
make up-knowledge
```

### Related docs
- `service/webapp/knowledge-manager/README.md`
- `service/webapp/knowledge-manager/VOCBENCH_SEMANTIC_TURKEY_LOCAL_DEV_GUIDE.md`
- `docs/beta-v1-readiness.md`
