# MCP data access — the golden path

How agents and operators run **read-only SQL against approved sources**
through `service/mcp`: connect → check readiness → discover → describe →
query → audit. This is the operator companion to `docs/mcp-onboarding.md`
(which covers connecting a harness; this document covers the data tools).

The path is credential-free locally: each source defaults to **mock mode**
with deterministic answers, so the whole flow works end to end before any
warehouse access is wired.

## Approved sources

| Source | Tools | Local/demo default | Real mode status |
|---|---|---|---|
| `snowflake` | `data.query`, `data.list_tables`, `data.describe_table` | mock | query and catalog paths live (`information_schema`; catalog needs a database) |
| `athena` | same | mock | query and catalog paths live (`information_schema`, scoped per database); AWS credentials/region from the standard AWS chain |
| `motherduck` | same | mock | query and catalog paths live (DuckDB driver); requires `MOTHERDUCK_TOKEN` |
| `pinot` | same | mock | query and catalog paths live (broker `/query/sql`, controller `/tables` + `/tables/{name}/schema`); requires `PINOT_CONTROLLER_URL` + `PINOT_BROKER_URL` |
| `kafka` | `data.list_tables` (topics), `data.describe_table` (topic detail) | mock | **metadata-only** (kafkajs admin): partitions, config, Schema Registry columns, consumer-group lag; `data.query` refused by the contract; requires `KAFKA_BOOTSTRAP_SERVERS` |
| `kinesis` | `data.list_tables` (streams), `data.describe_table` (stream detail) | mock | **metadata-only** (`@aws-sdk/client-kinesis` + CloudWatch): status, retention, shards (bounded page), best-effort consumer lag via CloudWatch `IteratorAge`; `data.query` refused by the contract; requires `AWS_REGION` + standard AWS credentials |

## 1. Check readiness

`GET /v1/data-sources` (bearer auth, like every `/v1` route) reports each
source's mode and whether it can serve right now. It reports configuration
**presence only — never values**:

```bash
curl -s localhost:3000/v1/data-sources -H "Authorization: Bearer $TOK" | jq
```

```json
{
  "data_sources": [
    { "data_source": "snowflake", "mode": "mock", "ready": true },
    { "data_source": "athena", "mode": "mock", "ready": true },
    { "data_source": "motherduck", "mode": "mock", "ready": true }
  ]
}
```

A real-mode source that is missing configuration lists the env var *names*
under `missing_config` (e.g. `ATHENA_WORKGROUP`) and stays `ready: false`.

## 2. The golden path

The same three steps per source: **list → describe → query**. The mock
answers below are exactly what the local demo returns, so you can verify
your client wiring before switching to real mode.

```bash
API=http://localhost:3000
TOK=<mcp bearer token>

# Discover tables (data.list_tables)
curl -s -X POST "$API/v1/tools/data.list_tables:execute" \
  -H "Authorization: Bearer $TOK" -H 'content-type: application/json' \
  -H 'x-agent-client: shell' \
  -d '{"data_source": "snowflake"}' | jq '.result'
# -> { "tables": [{ "database": "DB", "schema": "PUBLIC", "name": "EXAMPLE_TABLE", "type": "TABLE" }], "truncated": false }

# Describe a table (data.describe_table)
curl -s -X POST "$API/v1/tools/data.describe_table:execute" \
  -H "Authorization: Bearer $TOK" -H 'content-type: application/json' \
  -d '{"data_source": "snowflake", "database": "DB", "schema": "PUBLIC", "table": "EXAMPLE_TABLE"}' \
  | jq '.result'
# -> columns: id VARCHAR NOT NULL, created_at TIMESTAMP NULL

# Run a read-only query (data.query)
curl -s -X POST "$API/v1/tools/data.query:execute" \
  -H "Authorization: Bearer $TOK" -H 'content-type: application/json' \
  -d '{"data_source": "snowflake", "sql": "select 1 as one"}' | jq '.result'
# -> { "columns": …, "rows": [{ "one": 1 }], "row_count_returned": 1,
#      "truncated": false, "warehouse_execution_id": "snowflake-mock-query-id" }
```

Per-source mock tables: `snowflake` → `DB.PUBLIC.EXAMPLE_TABLE`,
`athena` → `db.default.ATHENA_TABLE`, `motherduck` → `md.main.MOTHERDUCK_TABLE`,
`pinot` → `pinot.default.PINOT_TABLE`, `kafka` → topic `KAFKA_TOPIC` (type
`TOPIC`) and `kinesis` → stream `KINESIS_STREAM` (type `STREAM`, describe
returns status/retention/shard detail) — `data.query` is refused for both
stream sources by design.
The `data_source` field selects the connector; the same call sequence works
against every source and over both surfaces (the REST Tool API above and the
MCP tools with identical names/arguments).

## 3. Real mode setup

Real mode is per source and environment-driven; a source in `real` mode is
still guarded by the same policy, read-only validation, limits, and audit as
mock.

**Snowflake** (`SNOWFLAKE_MODE=real`): required `SNOWFLAKE_ACCOUNT`,
`SNOWFLAKE_USERNAME`, `SNOWFLAKE_PASSWORD`; optional `SNOWFLAKE_WAREHOUSE`,
`SNOWFLAKE_DATABASE`, `SNOWFLAKE_SCHEMA`, `SNOWFLAKE_ROLE`. Queries set a
server-side `STATEMENT_TIMEOUT_IN_SECONDS` from the caller's timeout and
destroy the session on timeout, so abandoned queries stop burning credits.
Catalog metadata comes from the target database's `information_schema`
(`list_tables` binds schema/`LIKE` filters and excludes
`INFORMATION_SCHEMA`; `describe_table` maps column types and nullability) —
catalog calls need a database: the `?database` parameter, or
`SNOWFLAKE_DATABASE` as the default.

**Athena** (`ATHENA_MODE=real`): required `ATHENA_WORKGROUP`,
`ATHENA_OUTPUT_S3`; credentials and region come from the standard AWS
environment chain (`AWS_REGION`, `AWS_ACCESS_KEY_ID`/`AWS_PROFILE`, instance
role, …). Timed-out queries are actively stopped (`StopQueryExecution`).
Catalog metadata queries run scoped to the given database
(`QueryExecutionContext`; the information schema resolves per database) —
catalog calls need `?database`.

**MotherDuck** (`MOTHERDUCK_MODE=real`): required `MOTHERDUCK_TOKEN`
(the token is passed to the DuckDB driver config explicitly; never logged);
optional `MOTHERDUCK_DATABASE` (defaults to `my_db`). Queries and catalog
metadata (`data.list_tables` via `information_schema.tables`,
`data.describe_table` via `DESCRIBE`) run through the shared DuckDB instance
cache, with a bounded 30s connect sequence and statement timeouts enforced
by interrupting the running query.

**Pinot** (`PINOT_MODE=real`): required `PINOT_CONTROLLER_URL` (table
metadata: `/tables`, `/tables/{name}/schema`) and `PINOT_BROKER_URL`
(queries: `POST /query/sql`); optional `PINOT_AUTH_TOKEN` for auth-gated
deployments. Query responses are mapped from the `resultTable` envelope
(column names/types + row arrays); a non-empty `exceptions` array is a query
failure. Tables are flat (no databases/schemas), so `pattern`/`limit` apply
locally with the same LIKE semantics as the other sources.

**Kafka** (`KAFKA_MODE=real`): required `KAFKA_BOOTSTRAP_SERVERS`; optional
`KAFKA_CLIENT_ID`, `KAFKA_SSL=true`, SASL
(`KAFKA_SASL_MECHANISM`/`_USERNAME`/`_PASSWORD`), and
`KAFKA_SCHEMA_REGISTRY_URL` (topic record schemas become `describe_table`
columns). This is the **stream-metadata class**: `list_tables` returns topics
(internal `__` topics excluded), `describe_table` returns partitions +
selected topic config + consumer-group lag (capped at 10 groups, best-effort
detail; under `AUTHZ_RULES_JSON` the lag detail is additionally filtered by
the matched rule's `consumer_groups` grant, and an absent grant exposes no
consumer-group detail) — and **`data.query` is refused by the connector contract**
(`QUERY_NOT_SUPPORTED_FOR_SOURCE`), because catalog reads are safe while
firehose reads are an operation (see `docs/connector-expansion.md`).

**Kinesis** (`KINESIS_MODE=real`): required `AWS_REGION` (credentials come
from the standard AWS chain, shared with Athena); optional
`KINESIS_STREAM_NAME_PREFIX` scopes listings by default. Same
**stream-metadata class**: `list_tables` returns streams (paged, prefix +
`LIKE` + limit applied locally), `describe_table` returns status, retention,
open-shard count, creation time, and a **bounded shard page** (hash-key and
sequence ranges; `shards_truncated` when the page ends early) — and
`data.query` is refused the same way. Consumer lag is **best-effort
CloudWatch `IteratorAge`**: one `GetRecords.IteratorAgeMilliseconds` read
(`Maximum` statistic) over a window of three `KINESIS_LAG_PERIOD_SECONDS`
periods (default 300s, clamped to [60, 3600]); the `consumer_lag` detail
carries `latest_milliseconds` / `maximum_milliseconds` / `observed_at`, or
`datapoint_count: 0` when the window is empty. A failed metrics read omits
the detail — describe still answers.

**Peek (bounded message sampling)** — `data.peek` is the deliberate, bounded
exception to the metadata-only line (`docs/data-peek-design.md`; accepted
and delivered, slices 1–3). One stream source per call; **shape-only**: each
message
carries key presence/size, value byte size, best-effort encoding
(json/text/binary/empty), and — for JSON — top-level field names with type
hints. String leaves and whole text values also carry content-free
`fingerprint_v1` classes (uuid, iso8601, date, epoch ms/s, URL/email/phone
shapes, boolean-like) plus a conservative `high_entropy` warning — formats
and shapes only, never content (design §4.1). Raw content never ships in
v1. Hard caps: 5 messages default (max 25),
16 KiB default (max 64 KiB), 5 s default timeout (max 15 s). **Off by
default**: `KAFKA_PEEK_ENABLED` / `KINESIS_PEEK_ENABLED` must be `"true"`, and
when configured, entitlements need an explicit `peek` pattern for the topic/
stream (`topics` metadata grants never imply sampling). No offset commits, no
durable consumer state. Mock modes answer deterministic samples; **real
reads are live for both stream sources**:

- **Kafka**: tail-only; throwaway `signet-mcp-peek-<rand>` identity with no
  commits; pre-flight topic check → `KAFKA_TOPIC_NOT_FOUND`; caps and a
  1.5 s idle window bound the read, so quiet topics answer an honest empty
  sample.
- **Kinesis**: `GetShardIterator(LATEST)` + one bounded `GetRecords` over
  the first 5 sorted shard ids (`shards_truncated` reports a wider stream);
  the shard cap is the cost cap.

Peek carries its own smaller rate-limit bucket (`PEEK_RATE_LIMIT_REQUESTS`,
default 10 per window) on top of the general limiter. Query engines refuse
peek by contract (stream-class verb). The local demo enables both switches
in `charts/signet/values-local.yaml`, and readiness rows note when peek is
enabled.

## 4. What governs every call

- **Read-only SQL**: a single statement starting with `SELECT` or `WITH`;
  write/DDL keywords (`INSERT`, `UPDATE`, `DELETE`, `MERGE`, `CREATE`,
  `ALTER`, `DROP`, `TRUNCATE`, `GRANT`, `REVOKE`, `COPY`, `UNLOAD`, `CALL`,
  `PUT`, `GET`, `USE`, `SET`) are rejected before any connector sees the SQL.
- **Capability contract**: the router consults per-source capabilities before
  dispatch — a verb a source does not support fails with an explicit code
  (`QUERY_NOT_SUPPORTED_FOR_SOURCE` for metadata-only stream sources), never a
  silent empty result.
- **Entitlements** (`AUTHZ_RULES_JSON`, optional): per-group allowlists
  (`allow.tools`, `allow.data_sources.<source>.{databases,schemas,tables}`)
  covering every data source — warehouse engines, Pinot, and the stream
  sources (`topics` patterns cover Kafka topic names and Kinesis stream
  names; when `topics` is set it replaces `tables` for every object-name
  check — describe, query, and list — so it cannot leave query on a wildcard
  `tables` default). Patterns are exact matches or `*` globs (`orders-*`). When
  configured, every principal type is checked and unmatched requests fail
  closed (`no_matching_entitlement`, `source_not_allowed`,
  `table_not_allowed`, …). `data.query` statements have their referenced
  objects extracted — including comma-separated source lists and quoted
  identifiers — and checked against the same allowlists, denying
  `unparseable_object_refs` for anything the extractor cannot name (table
  functions, stages, unusual unquoted identifiers). When a database or schema
  allowlist is restricted, query references must carry that scope: an
  unqualified reference fails closed (`database_not_allowed` /
  `schema_not_allowed`) instead of resolving against a connector default.
  `data.list_tables`
  results are scoped to the same effective object allowlist (`topics` when
  set, otherwise `tables`) before limit/truncation, so disallowed names are
  never listed (SQL catalog sources over-fetch up to the existing 10,000-row
  cap and filter locally to preserve the caller's limit). Stream sampling is a
  separate grant: `allow.data_sources.<source>.peek` patterns gate
  `data.peek` (`peek_not_allowed` when absent or non-matching). Kafka
  consumer-group lag detail is also a separate explicit grant:
  `allow.data_sources.kafka.consumer_groups` patterns bound which groups are
  read and returned by `data.describe_table` (group IDs are listed and
  filtered locally before lag reads — non-matching groups never have
  offsets/lag fetched; an absent grant skips group reads entirely and exposes
  no detail; truncation counts visible groups only).
- **Limits**: `max_rows` defaults to 50 (hard max 500), `timeout_ms` to
  15s (hard max 60s), output to 65,536 bytes — rows are dropped and
  `truncated: true` is set when a cap is hit. Requested values are clamped,
  never trusted.
- **Audit**: every tool call (allow, deny, and connector failure) is audited
  with principal, tool, data source, limits applied, latency, rows returned,
  truncation, execution id, and safe error. Auth failures are audited too.

## 5. Demo prompts

Paste any of these into a connected harness (Claude Code, Cursor, opencode —
see `docs/mcp-onboarding.md` § 3). Each expects the same
readiness → list → describe → query sequence:

> **Snowflake:** "Check `data-sources` readiness, then use `data.list_tables`
> on snowflake, `data.describe_table` for `DB.PUBLIC.EXAMPLE_TABLE`, and run
> `select 1 as one` with `data.query`. Summarize what the governed path
> returned and the execution id."

> **Athena:** "Run the golden path against athena: list tables, describe
> `db.default.ATHENA_TABLE`, then `data.query` with `select 1 as one`. Show
> the columns and how truncation is reported."

> **MotherDuck:** "List tables on motherduck, describe
> `md.main.MOTHERDUCK_TABLE`, and query `select 1 as one`. Note the mode the
> readiness check reports."

An agent prompt that exercises governance rather than data:

> "Try `data.query` with `drop table users` against snowflake and explain,
> from the response, which layer refused it and what the audit recorded."

## 6. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `401` on any call | Missing/incorrect bearer token; create one with `npm run create-api-key` (service/mcp). |
| `ready: false` with `missing_config` | Real mode selected but env vars absent — set them or switch back to `mock`. |
| `not_read_only` / `forbidden_keyword` / `multiple_statements` | The SQL is not a single read-only statement; rewrite it. |
| `source_not_allowed` / `table_not_allowed` | `AUTHZ_RULES_JSON` is configured and the principal's group lacks this source/object; extend the rule. |
| `unparseable_object_refs` | The FROM/JOIN source could not be resolved to a plain table name (table function, stage path, unusual unquoted identifier); use a plain or quoted identifier. |
| `PEEK_NOT_ENABLED_FOR_SOURCE` | `data.peek` is off for that source (`<SOURCE>_PEEK_ENABLED` unset); enable it deliberately or stay on metadata tools. |
| `PEEK_NOT_SUPPORTED_FOR_SOURCE` / `peek_not_allowed` | Peek is a stream-class verb (engines refuse by contract), and under `AUTHZ_RULES_JSON` it needs its own `peek` pattern grant — `topics` access is not enough. |
| Catalog query needs a database (Snowflake/Athena) | Pass `?database` (Snowflake falls back to `SNOWFLAKE_DATABASE`); the information schema resolves per database. |
| `MotherDuck is not configured` | Real mode without `MOTHERDUCK_TOKEN` — set it or switch back to `mock`. |
| MotherDuck `request failed` | Token rejected or the `md:` database is unreachable; check `MOTHERDUCK_TOKEN`/`MOTHERDUCK_DATABASE` and connectivity. |

## Related

- `docs/mcp-onboarding.md` — connecting a harness (auth, configs, resources)
- `service/mcp/README.md` — operator guide and local setup
- `service/mcp/scripts/inspector-smoke.sh` — official-inspector smoke
  (`npm run smoke:inspector`): handshake, strict `tools/list` (required tools
  + schema-portability findings), a read-only query, and a write-SQL refusal
- `docs/connector-expansion.md` — how Pinot / Kafka / Kinesis join this
  model (delivered; contract + read-only vs operational boundaries)
- `service/mcp/AGENTS/` — the data-access gateway product/architecture specs
