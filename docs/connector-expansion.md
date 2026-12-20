# Connector expansion — Pinot, Kafka, and Kinesis

> **Status:** specification (roadmap worksession 43), **complete.**
> **Pinot is implemented** (query engine: mock + real query
> path, controller metadata, readiness, seam-tested), and **Kafka and
> Kinesis are implemented as the stream-metadata class** (topics/streams,
> partitions/shards, config/schema detail for Kafka; capability-flag refusal
> for `data.query`). The registry metadata follow-up is delivered: the
> `connectors` frontmatter/manifest key compiles into
> `connector_requirements`, skill drafts validate them, and search filters
> skills by declared connectors. Kinesis consumer-lag metrics are delivered
> as best-effort CloudWatch `IteratorAge` detail (`KINESIS_LAG_PERIOD_SECONDS`
> bounds the read). This document defines the **contract direction**, the
> **read-only vs operational boundary**, and the **registry metadata
> fields**; everything not marked *proposed next* describes the existing
> model.

Goal (roadmap killer app D): extend the same discovery/trust surface beyond
warehouse-style systems so structured data access and streaming/process
access share **one internal mental model** — without ever turning the MCP
read plane into an operations plane.

## 1. The model today

An approved source is one implementation of the `WarehouseConnector` port
(`service/mcp/src/application/ports/warehouse-connector.ts`) with four
verbs — `executeQuery`, `listTables`, `describeTable`, `peek` (bounded
stream sampling, gated per source) — routed per `data_source`
(`snowflake` | `athena` | `motherduck` | `pinot` | `kafka` | `kinesis`).
Every call passes the same governance stack, which is the part that must
not change:

- **Authz first**: `AUTHZ_RULES_JSON` group entitlements, fail-closed, with
  per-source object patterns (`databases` / `schemas` / `tables`).
- **Read-only SQL**: single-statement `SELECT`/`WITH`, forbidden-keyword
  scan, table-reference extraction checked against the allowlists.
- **Bounded**: row/output/timeout limits, truncation reported.
- **Audited**: every call (allow, deny, failure) recorded with principal,
  tool, source, limits, latency, and safe error.
- **Readiness**: `GET /v1/data-sources` reports `mode` (`mock`/`real`) and
  missing-config **names** (never values).

## 2. Where each system fits

| System | Class | Verbs that apply | Why |
|---|---|---|---|
| **Pinot** | query engine | `data.query`, `data.list_tables`, `data.describe_table` | OLAP query API + schema/catalog metadata — the existing port fits 1:1 |
| **Kafka** | stream metadata | `data.list_tables` (= **topics**), `data.describe_table` (= topic detail: partitions, retention, key/value schema, consumer-group lag). `data.query` **refused** | Topics are the "tables" of a log; reading *messages* is an operational act (offsets, PII, cost), not a metadata read |
| **Kinesis** | stream metadata | same as Kafka (streams, shards, retention; consumer lag via CloudWatch `IteratorAge`, best-effort). `data.query` **refused** | Same boundary as Kafka, managed variant |

Pinot joins the existing family unchanged. Kafka and Kinesis introduce a
second connector **class** whose verbs are metadata-only — the contract, not
convention, enforces it.

## 3. Connector contract direction

**One port, per-source capability flags.** Extend the connector contract
with an explicit capability descriptor instead of assuming all three verbs:

```ts
type ConnectorKind = 'query_engine' | 'stream_metadata';
type ConnectorCapabilities = {
  kind: ConnectorKind;
  query: boolean;          // data.query
  list_tables: boolean;    // data.list_tables
  describe_table: boolean; // data.describe_table
  peek: boolean;           // data.peek (stream-class, gated by <SOURCE>_PEEK_ENABLED)
};
```

- The router consults capabilities **before** dispatch; a verb that a source
  does not support fails with an explicit domain error
  (`QUERY_NOT_SUPPORTED_FOR_SOURCE`) — never a silent empty result.
- `DataSourceSchema` includes `pinot | kafka | kinesis` (delivered); the
  **tool names stay unchanged** so an agent asks `data.list_tables` with
  `data_source: 'kafka'` and gets topics — one mental model, per killer
  app D.
- Config follows the established shape: `<SOURCE>_MODE` (`mock`/`real`),
  env-driven real mode, `GET /v1/data-sources` readiness row with
  `missing_config` names. Shipped keys:
  - Pinot: `PINOT_CONTROLLER_URL`, `PINOT_BROKER_URL`, optional
    `PINOT_AUTH_TOKEN`.
  - Kafka: `KAFKA_BOOTSTRAP_SERVERS`; SASL/SCRAM material stays deployment
    secrets (never registry metadata); optional `KAFKA_SCHEMA_REGISTRY_URL`
    for schema reads.
  - Kinesis: `AWS_REGION` (shared) + standard AWS credential chain; optional
    `KINESIS_STREAM_NAME_PREFIX` as a default scope.
- Mock mode for all three returns deterministic samples (topics/streams with
  representative shapes), matching the existing golden-path precedent
  (`docs/mcp-data-access.md`).

## 4. Read-only vs operational boundaries

| Class | Examples | Where it lives |
|---|---|---|
| **Allowed reads** (metadata) | topics/streams list+describe, partitions/shards, retention, schema (Schema Registry / describe), consumer-group state and lag, Pinot schemas and SQL queries | MCP `data.*` tools — audited, entitlement-checked, bounded |
| **Refused operations** | produce/publish, consume/commit offsets, consumer-group resets, topic/stream create/delete/reconfigure, ACL/IAM changes, schema-registry writes | **Never** in the MCP plane. Belongs to the SDK v3 runtime / owning tooling (`docs/intent-driven-workflows.md`), which may *consume* registry skills but writes nothing back |
| **Delivered, policy-gated** | bounded message **sampling** (`data.peek`: N messages, hard byte cap, no offset commits, redaction rules, off by default, explicit policy opt-in) | **Delivered** (slices 1–3, `docs/data-peek-design.md`): shape-only samples, real Kafka + Kinesis tail reads, own rate-limit bucket; value escalation deferred |

The line: **reads of the catalog are safe; reads of the firehose are an
operation.** The metadata class gives discovery, planning, and trust without
crossing it; sampling, if ever allowed, is a deliberate, isolated expansion.

## 5. Registry metadata fields needed

Governance extensions (the registry's own vocabulary for these systems):

1. **Authz rules**: extend `AUTHZ_RULES_JSON.allow.data_sources` with
   per-class patterns (fail-closed behavior unchanged):

   ```json
   {
     "kafka":    { "topics": ["orders-*"], "consumer_groups": ["analytics-*"] },
     "kinesis":  { "topics": ["orders-*"] },
     "pinot":    { "databases": ["*"], "tables": ["*"] }
   }
   ```

   Patterns are exact names or `*` globs. `data.list_tables` /
   `describe_table` / `data.query` object checks share one effective
   allowlist (`topics` covers Kafka topic names and Kinesis stream names and,
   when set, replaces `tables` consistently for describe/query/list;
   `consumer_groups` is a separate explicit grant
   that bounds Kafka `describe_table` consumer-group lag detail — group IDs
   are listed and filtered locally before lag reads, so only matching groups
   have offsets/lag fetched and returned, and an absent grant neither lists
   groups nor exposes detail); `data.list_tables` results are filtered to the
   same effective object allowlist (`topics` when set, otherwise `tables`)
   before limit/truncation, so disallowed names are never listed; `data.query`
   on Pinot uses the existing database/schema/table extraction. Restricted
   database/schema allowlists fail closed when a query reference omits that
   scope rather than resolving against connector defaults.

2. **Skill/agent connector declarations**: a `connectors` list in skill
   frontmatter and seed manifests, e.g.
   `connectors: ["kafka:orders-*", "snowflake:REVENUE"]`, compiled into a
   structured `connector_requirements` property by the compile path
   (`POST /v1/compile/skill`), so discovery can answer "which skills read
   from the orders stream?" — **delivered:** the compiler parses the
   `connectors` / `connector_requirements` keys (invalid entries dropped with
   warnings), skill drafts accept and validate `connector_requirements`
   (malformed entries are refused with `CONNECTOR_REQUIREMENT_INVALID` → HTTP
   400), and `GET /v1/search` / `registry.search` accept a `connector` filter
   (bare `<source>` matches the source, `<source>:<glob>` matches the full
   requirement text; evaluated against the skill's active version; agents are
   unaffected). The demo pack seeds its first example: the
   `skill:stream-processor-authoring` recipe declares `kafka:orders-*` +
   `snowflake:REVENUE` through the CLI seed manifest's `connectors` key.

3. **Readiness rows** for the three new sources in `GET /v1/data-sources`,
   including honest notes (e.g. Kafka schema reads need
   `KAFKA_SCHEMA_REGISTRY_URL`; Kinesis lag reads come from CloudWatch).

4. **Ontology/vocabulary**: capability claims for stream operations land in
   the skill-area ontology as ordinary concepts (`stream-consumption`,
   `topic-metadata`, `streaming-enrichment`), subject to the same binding +
   disjointness rules as everything else. No special-casing.

## 6. Proposed implementation slicing

1. **Pinot connector** — mock-first + real query path, golden-path tests,
   readiness row, docs. Pure win: the existing port fits 1:1. **Delivered.**
2. **Capability flags + refusal semantics** — contract, router, policy
   tests for `*_NOT_SUPPORTED_FOR_SOURCE`. **Delivered** (router consults
   per-source capabilities; stream sources refuse `data.query` with an
   explicit code; unit-tested).
3. **Kafka metadata connector** — mock + real (`AdminClient` topic/group
   reads; optional Schema Registry); topics as tables. **Delivered**
   (topics list, partitions + config + Schema Registry columns +
   consumer-group lag in `describe_table` details, contract refusal for
   queries, admin seam + fake tests).
4. **Kinesis metadata connector** — `ListStreams` / `DescribeStreamSummary`
   (+ lag via CloudWatch metrics); streams as tables. **Delivered** —
   streams + summary + bounded shard detail + best-effort consumer lag
   (`GetRecords.IteratorAgeMilliseconds` over a three-period window,
   `Maximum` statistic, clamped period; omitted when the metrics read
   fails, `datapoint_count: 0` when the window is empty).
5. **Authz + readiness extensions** for the new classes; docs + demo pack
   additions (a `skill:stream-consumer-onboarding`-style recipe lands with
   the first real consumer, not before).
6. *(Separately reviewed and delivered)* bounded `data.peek` sampling under
   an explicit policy opt-in — **delivered in slices 1–3:
   `docs/data-peek-design.md`** (shape-only samples; real Kafka/Kinesis
   tail reads; value escalation deferred).

## 7. Implemented now vs proposed next

| Piece | Status |
|---|---|
| Read-only plane, audit, limits, entitlements, readiness, golden-path pattern | **implemented** — these invariants bind any new connector |
| **Pinot connector** (mock + real query/catalog, readiness, bearer token) | **delivered** |
| **Capability flags + explicit refusal codes** (router consults before dispatch; widened `data_source` enum) | **delivered** |
| **Kafka connector** (metadata class: topics, partitions/config/schema/lag detail, contract refusal for queries) | **delivered** |
| **Kinesis connector** (metadata class: streams, summary, bounded shard detail, best-effort consumer lag, contract refusal for queries) | **delivered** |
| Kinesis consumer-lag metrics (CloudWatch `IteratorAge`) | **delivered** (best-effort describe detail; period clamped to [60, 3600]s via `KINESIS_LAG_PERIOD_SECONDS`, window = 3 periods) |
| `connectors` frontmatter/manifest key + `connector_requirements` draft field + `connector` search filter | **delivered** (compiler parses with warnings; drafts validate and refuse malformed entries; `GET /v1/search` / `registry.search` filter by active-version declarations) |
| Authz `topics` patterns (Kafka topics and Kinesis stream names) with `*` globs | **delivered** (checked on describe, query, and list; `topics` replaces `tables` consistently across all three; all six sources recognized under entitlements) |
| Authz object-scoped `data.list_tables` filtering | **delivered** (`topics` when set, otherwise `tables`, applied to listings before limit/truncation across all connectors; SQL catalog sources over-fetch up to the existing 10,000-row cap and filter locally) |
| Authz `consumer_groups` patterns | **delivered** (separate explicit Kafka grant; filters consumer-group lag detail before admin lag reads, absent grant exposes no consumer-group detail, truncation counted after filtering) |
| `data.peek` sampling | **delivered** (slices 1–3): contract + gating + shape-only samples, real Kafka/Kinesis tail reads, own rate-limit bucket; value-escalation Tier 1 (`fingerprint_v1` value classes) delivered, Tier 2 parked, raw rejected (§4.1 of `docs/data-peek-design.md`) |

## 8. Non-goals

- No produce/consume/offset administration in `service/mcp` or the registry
  planes — ever (read-plane invariant).
- No fake-SQL translation for logs: Kafka/Kinesis are not query engines and
  must not pretend to be; uniform *tool names* ≠ uniform semantics.
- No credentials or connection strings in registry metadata; connector
  config stays in deployment env/secrets (`charts/signet/SECRETS.md`).
- No new tool family in the first slice: capability flags + the existing
  `data.*` verbs keep one mental model; a distinct `stream.*` family stays
  an option only if sampling is ever approved.

## Related

- `docs/data-peek-design.md` — the bounded-sampling proposal this document
  defers to
- `docs/mcp-data-access.md` — the existing golden path this extends
- `docs/intent-driven-workflows.md` — the SDK v3 story these connectors feed
- `docs/api-reference.md` — `GET /v1/data-sources` and policy surfaces
- `service/mcp/src/application/ports/warehouse-connector.ts` — the port
- `docs/quick-value-roadmap.md` — killer app D and worksession 43
