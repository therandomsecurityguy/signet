# Intent-driven workflows — the "SDK v3" killer app

> **Status:** specification (roadmap worksession 42). Every mechanism this
> document names exists today unless it is explicitly marked **proposed
> next**. The `skill:stream-processor-authoring` recipe (with seed-manifest
> `connectors` support) shipped as a follow-up slice. "SDK v3" is the killer
> app's working name for the *consumer-side* runtime that executes the
> orchestrated steps — the registry's job is discovery, trust, authoring,
> and traceability, never execution.

Goal: take a human intent like **"create a new stream processor with SDK
v3"**, turn it into a concrete plan assembled from **certified skills**, and
execute that plan with strong traceability — using the registry as the
trusted discovery + governance layer it already is (roadmap killer app C).

## 1. The story, end to end

**Persona.** Priya, a platform engineer on the data team. The team's SDK v3
runtime builds stream processors: consume a source, enrich, emit. She has
read access to the registry through her harness (Claude Code / Cursor /
opencode) and an operator token for writes.

**Intent.** Priya types:

> "Create a new stream processor that consumes the orders topic, enriches
> from the revenue warehouse, and emits to the analytics sink — governed the
> usual way."

**What the harness does (all surfaces exist today):**

1. **Connect.** The harness is attached to `service/mcp`
   (`docs/mcp-onboarding.md`) with a bearer token; the agent verifies the
   endpoint (`initialize`, `registry.list_*`).
2. **Discover.** The agent searches for process and data skills
   (`registry.search` with terms like *pipeline*, *stream*, *warehouse*;
   `signet://index` for the one-read catalog). Candidates today: the demo
   pack's process skills plus any team-authored pipeline recipes.
3. **Triage trust.** For every candidate the agent reads the
   `trust_summary` (`registry.get_skill` / `registry.get_agent`), then
   `registry.verify_publication` for the digest/signature/transparency
   verdict and `registry.get_attestations` for SLSA/SBOM evidence. Revoked
   publications are denied by default on the read path; candidates that fail
   verification are dropped before anything is loaded.
4. **Load.** The agent attaches the chosen skill bodies through the
   `signet://skill/{key}` resources (the exact same execution path as tools:
   read gates, digest checks, audit) or fetches artifacts explicitly
   (`registry.get_artifact`) and re-hashes them locally (`verify mcp`).
5. **Ground the data context.** Through the MCP data tools the agent checks
   which sources are reachable (`GET /v1/data-sources`), lists and describes
   the relevant tables, and samples rows (`data.list_tables`,
   `data.describe_table`, `data.query` — read-only, audited, entitlement-
   checked; `docs/mcp-data-access.md`).
6. **Compose the plan.** The agent turns the intent into an explicit recipe
   (source → enrich → emit) by composing the loaded process skills — the
   same way the content pipeline composes four stage skills
   (`docs/process-skills.md`). Each step names its tool, its source, and its
   trust requirement.
7. **Author the artifact.** The stream processor definition (code +
   manifest + runbook) is registered as a **new skill version** — the
   workflow itself is governed: `POST /v1/skills/{key}/drafts`, then the
   full lifecycle below.
8. **Govern the release.** Policy decides what "the usual way" means
   (`docs/policy-templates/README.md`): e.g. `require_validation` +
   `require_human_review` at publish, `require_signature` /
   `require_build_provenance` / `require_sbom` / `require_pqc_signature` /
   `required_ontology_version` at certify. Before binding
   anything, the agent **dry-runs** (`POST /v1/policy-packages/{v}/simulate`)
   and reads **gate hints** (`GET .../gate-hints`) to know exactly what
   would block release and why.
9. **Hand off to execution.** The SDK v3 runtime materializes the certified
   version with `registry-operator pull` (verify-then-load: revocation,
   frozen-envelope digest, signatures, per-artifact re-hash) or through the
   SDK, pins it in `signet.lock`, and CI runs `registry-operator verify
   lock` (the fail-closed doctor) so a revocation or drift is caught within
   one cycle, not at runtime.

The trace of all of this is inspectable afterwards: per-version provenance
(`GET .../versions/{v}/provenance`), the webapp **Activity** surface
(`GET /v1/tasks`), and the trust-event feed (`GET /v1/events`; read-only MCP
`registry.list_events`, TS/Python SDK `listEvents`/`list_events`, and CLI
`registry-operator events list`; SSE at `GET /v1/events/stream` remains
API-only).

## 2. Interaction map

| Step | Surface | Exact call |
|---|---|---|
| Connect | MCP | `initialize`, `registry.list_agents`, `registry.list_skills` |
| Discover | MCP | `registry.search`; resource `signet://index` |
| Trust triage | MCP | `registry.get_skill` / `registry.get_agent` (`trust_summary`), `registry.verify_publication`, `registry.get_attestations` |
| Load | MCP | resource `signet://skill/{key}` (or `registry.get_artifact` + local re-hash) |
| Data context | MCP + HTTP | `data.list_tables` → `data.describe_table` → `data.query`; `GET /v1/data-sources` (readiness) |
| Dry-run policy | HTTP | `POST /v1/policy-packages/{v}/simulate`, `GET .../gate-hints` |
| Author | HTTP | `POST /v1/skills/{key}/drafts` (artifact = the processor definition) |
| Validate | HTTP | `POST .../versions/{v}/validate` (graph + policy + ontology layers) |
| Review | HTTP | `POST .../versions/{v}/review` (`review_role: editor`/`owner`) |
| Release | HTTP | `POST .../versions/{v}/publish`, `.../certify`; `POST /v1/attestations` for build evidence |
| Execute | CLI / SDK | `registry-operator pull <target> --out <dir>`; `registry-operator lock --skill <key>` |
| Keep honest | CLI | `registry-operator verify lock [--strict]` (doctor: missing/revoked/drift/expired fail) |
| Observe | HTTP / MCP / CLI | `GET /v1/tasks`, `GET .../provenance`, `GET /v1/events` (MCP `registry.list_events`, SDK `listEvents`/`list_events`, CLI `events list`; SSE at `/v1/events/stream` remains API-only) |

MCP stays read-only by design: every step above that writes goes through
`service/api` or the operator CLI — never through the AI-facing plane.

## 3. Required skills

| Capability the intent needs | Skill today | Status |
|---|---|---|
| Connect the harness | `skill:mcp-onboarding` | demo pack |
| Find existing pipelines/data | `skill:registry-search` | demo pack |
| Understand data sources | `skill:registry-search` + `docs/mcp-data-access.md` | demo pack + docs |
| Author the processor as a governed version | `skill:skill-authoring` | demo pack |
| Shape the governance ("the usual way") | `skill:policy-authoring` | demo pack |
| Gate the release | `skill:certification-workflow` | demo pack |
| Audit trust before execution | `skill:provenance-audit` | demo pack |
| A worked process-pipeline example | `skill:content-brief` → `skill:content-draft` → `skill:editorial-review` → `skill:content-publish` | demo pack (`docs/process-skills.md`) |
| **The SDK v3 stream-processor recipe itself** | `skill:stream-processor-authoring` | demo pack — **delivered** (declares `kafka:orders-*` + `snowflake:REVENUE`, discoverable via the connector filter) |
| **Connector onboarding for streaming sources** | Kafka/Kinesis/Pinot connectors + declared connector requirements | **delivered** (roadmap worksession 43 — see `docs/connector-expansion.md`); a consumer-onboarding recipe waits for the first real consumer |

The important property: the plan's missing pieces are **visible as missing
skills**, not as tribal knowledge — an empty search result is itself
information.

## 4. Trust and certification checkpoints

| When | Checkpoint | Mechanism (all implemented) |
|---|---|---|
| Discovery | "Can I even use this?" | `trust_summary` (lifecycle, certification, freshness, usage); revoked publications are denied by default (unverified-only is an opt-in gate) |
| Before load | "Are these the bytes that were certified?" | `verify_publication` (frozen-envelope digest, signatures, RFC 6962 transparency) + local re-hash in `pull` / `verify mcp` |
| While querying | "Am I allowed to read this?" | `AUTHZ_RULES_JSON` entitlements, read-only SQL validation, row/timeout/output limits, full audit |
| Authoring | "Is the definition structurally sound?" | deterministic `validate`: built-in graph shape + SHACL policy layers + ontology claim binding, machine-readable violation report |
| Review | "Did a human accept it?" | recorded `review_evidence` (`review_role`), `require_human_review` gate at publish/certify |
| Release | "Does policy accept the release?" | publish/certify gates (`require_validation`, `require_signature`, `require_trusted_publisher`, `require_build_provenance`, `require_sbom`, `require_pqc_signature`, `required_ontology_version`) with explicit rejection codes; gate hints mirror lifecycle gates, while simulate predicts shape-violation validation |
| Consumption | "Is it still safe, today?" | `signet.lock` doctor (`verify lock`) fails closed on missing/revoked/drift/expired pins; advisories auto-revoke on digest match (`POST /v1/advisories`) |
| Over time | "Should we recertify?" | freshness signals, revalidation queue, in-UI recertify |

## 5. Implemented now vs proposed next

**Implemented now (usable in the story above):** MCP discovery/load/trust
tools + resources (with connector-filtered search); readiness-checked data
tools; the `skill:stream-processor-authoring` recipe that encodes the
composed plan; policy templates, dry-run simulation, and gate hints; the
full authored-SHACL governance pipeline; attestations; verify-then-load CLI
+ lock doctor; Activity/provenance/events surfaces; threat-intel advisories.

**Proposed next (deliberately out of scope here):**

- The **SDK v3 runtime** itself (executing the composed recipe: connector
  lifecycle, exactly-once semantics, deployment) — a consumer, not a
  registry feature.
- **Automation of the orchestration** (an executor that drives the steps and
  records tasks automatically): today the agent/human follows the skills;
  the registry already records every lifecycle task with actors and used
  evidence, so an executor would not need new trust machinery.

## 6. Success criteria

- **Time-to-plan:** from stated intent to a loaded, verified plan in minutes,
  with zero credentials shared in chat.
- **Zero unverified loads:** no artifact enters the runtime without a passing
  digest/signature/transparency verdict and a local re-hash.
- **Every step traceable:** each lifecycle action appears in `GET /v1/tasks`
  and the version's provenance with actors and used evidence.
- **Gates are policy, not convention:** what "governed the usual way" means
  is a registered policy package; gate hints predict lifecycle-gate conditions,
  and simulate dry-runs shape-validation failures before release.
- **Revocation reaches consumers:** the lock doctor fails within one CI cycle
  of a revocation; deprecations warn without breaking builds.

## 7. Non-goals

- The registry does not become a workflow engine, scheduler, or data plane.
- `service/mcp` stays a read plane (no writes, ever — by design).
- No credentials or connection secrets in registry metadata; data access
  stays behind the approved connector path.
- No generic BI/warehouse tooling (see repository governance).

## Related

- `docs/mcp-onboarding.md` — harness connection and tool catalog
- `docs/mcp-data-access.md` — the data tools' golden path
- `docs/process-skills.md` — the worked process-pipeline example (content)
- `docs/supply-chain-model.md` — verify-then-load, `signet.lock`, advisories
- `docs/policy-templates/README.md` — the gates behind "the usual way"
- `docs/quick-value-roadmap.md` — killer apps and worksessions
