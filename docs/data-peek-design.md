# Bounded message sampling (`data.peek`): design proposal

> **Status: accepted — delivered (slices 1–3).** The tool contract
> (`data.peek`, shape-only), both gating locks (deployment switch off by
> default, `peek` patterns), the per-call peek rate-limit bucket, mock
> samples, the golden path, and the **real Kafka and Kinesis read paths**
> are live. Value escalation (`include_values`) remains deliberately
> deferred — a future proposal, not a pending slice. This document stands
> as the contract of record for what shipped. The connector boundary stands
> as written in `docs/connector-expansion.md`: catalog reads are safe;
> firehose reads are an operation — `data.peek` is the deliberate, bounded
> exception. The value-escalation ladder (§4.1) has its Tier 1 delivered:
> content-free `fingerprint_v1` value classes; Tier 2 (field-scoped
> redacted reveal) stays parked as a separate review; raw values are
> rejected for this plane.

## 1. Context

The MCP data plane today offers three verbs — `data.query`,
`data.list_tables`, `data.describe_table` — across warehouse engines
(Snowflake, Athena, MotherDuck, Pinot) and the **stream-metadata class**
(Kafka, Kinesis). For streams, agents can learn *what exists* (topics,
streams, partitions/shards, retention, schema-registry columns, consumer
lag) but never *what a message looks like*.

That leaves a real grounding gap: an agent authoring a stream processor
wants to see one or two representative messages to derive a mapping — not to
consume a firehose. Today it cannot, by design. This document proposes the
smallest crossing of that line: **peek** — N messages, hard caps, no side
effects — or explains why the line should stay.

## 2. What a peek is (and is not)

If approved, `data.peek` reads a bounded number of **recent** messages from
one topic/stream and returns them (or their structural shape — §4):

- **Bounded**: message count, byte count, and time caps, enforced always.
- **Side-effect-free**: no offset commits, no durable consumer groups, no
  records produced, no stream topology changes. Peek reads; it never
  *consumes* in the Kafka sense.
- **Tail-only (proposed v1)**: messages available at the tail of the log;
  no historical seeks, no offset windows, no replay.
- **Per-call, not per-stream**: no subscriptions, no polling loops, no
  buffering for later calls.

The distinction that keeps the boundary crisp: `data.query` *transforms*
(and is refused for streams); `data.peek` merely *observes a sample*; the
SDK v3 runtime (a consumer, outside this plane) does the real consuming
(`docs/intent-driven-workflows.md`).

## 3. The contract

A new tool with its own schema — proposed name `data.peek` (§8 Q3), routed
by `data_source` like every other data tool.

**Input (proposed):**

```json
{
  "data_source": "kafka | kinesis",
  "database": "<as per data_source conventions>",
  "schema": "<as per data_source conventions>",
  "table": "<topic or stream name>",
  "limit": 5,
  "max_bytes": 16384,
  "timeout_ms": 5000,
  "include_values": false
}
```

**Output (proposed):**

```json
{
  "data_source": "kafka",
  "table": "orders-v1",
  "messages": [
    {
      "partition": 0,
      "offset": "4212",
      "timestamp": "2026-01-15T12:00:00.000Z",
      "key": { "present": true, "bytes": 12 },
      "value": {
        "bytes": 431,
        "shape": {
          "format": "json",
          "fields": { "order_id": "string(36)", "amount": "number", "region": "string(7)" }
        }
      }
    }
  ],
  "messages_truncated": false,
  "bytes_truncated": false,
  "scan": { "partitions": 3 },
  "redaction": { "posture": "shape-only", "values_included": false }
}
```

(Kinesis responses report `scan.shards` / `scan.shards_truncated` instead of
`partitions`; see §7.)

Sketch rules:

- `limit` default 5, hard max 25 (a sample, not a feed).
- `max_bytes` default `MAX_OUTPUT_BYTES`-adjacent 16 KiB, hard cap 64 KiB
  (never larger than what one tool result may ship today).
- `timeout_ms` default 5 s, hard cap 15 s (enforced in the policy limits).
- Idle streams produce an **honest empty result** (`messages: []` with a
  `scan` report), mirroring the consumer-lag `datapoint_count: 0`
  convention — "read, nothing recent" stays distinguishable from "could
  not read".
- Every response keeps the standard audit envelope and limits report.

## 4. Value posture — the core review question

Three postures, in increasing exposure:

- **A — shape-only by default (recommended).** Values are summarized:
  encoding, byte length, and (for JSON) top-level field names with
  type/length hints. Raw values are returned only when **both** the policy
  grants value access **and** the call sets `include_values: true`.
- **B — redacted by default.** Values ship, but fields matching a
  deployment-configured redaction list are replaced; raw still opt-in.
- **C — raw when enabled.** Peek-enabled means values flow. Simplest;
  highest exposure; hardest to argue to a security reviewer.

Recommendation: **A**. The cheapest useful signal for grounding is
structural; raw content is a deliberate, separately-granted escalation. It
also keeps the default answer to "can an agent read message bodies?" a
categorical no — the same posture as the metadata class. The escalation
path now has a delivered content-free Tier 1 (§4.1: `fingerprint_v1` value
classes); nothing there changes the shipped posture.

### 4.1 The value-escalation ladder (`include_values`) — drafted for review

> **Status: Tier 1 delivered; Tier 2 parked; Tier 3 rejected.** The review
> recommendations were adopted: `fingerprint_v1` value classes ride the
> existing `peek` switch/grant (no new lock), the vocabulary is frozen and
> versioned, and the entropy warning is conservative. Tier 2 (field-scoped
> redacted reveal) remains a separate future review; raw values stay
> rejected for this plane.

**The framing question.** This plane's consumers are agents and harnesses:
any value a peek returns enters an LLM context — i.e. it leaves the
deployment perimeter. Escalation must be designed around *that* flow, not
only around PII labels. The legitimate need is narrower than "see the
messages": it is **deriving exact mappings** when `string(36)` is not
enough — is it a UUID? what timestamp format? which field is the
correlation key?

**The ladder.**

| Tier | Adds | Gate | Status |
|---|---|---|---|
| 0 | bytes, encoding, JSON field hints (today) | `peek` switch + grant | delivered |
| 1 | `fingerprint_v1` value classes — content-free | rides `peek` (no new lock) | **delivered** |
| 2 | field-scoped redacted reveal | separate grants + per-scope policy + budgets + sensitive-result rule | **parked** (separate review) |
| 3 | raw values in this plane | — | **rejected for this plane** |

**Tier 1 — `fingerprint_v1` (delivered).** A deterministic,
fixed, versioned vocabulary computed from bytes, never caller-extensible:

- Classes: `uuid_v4` / `uuid`, `iso8601_utc`, `date`, `epoch_ms`,
  `epoch_s`, `url_shape`, `email_shape`, `phone_shape`, `boolean_like` —
  shapes and formats only, never content.
- Warning: a `high_entropy` note (length ≥ 16, unclassified, entropy above
  a conservative threshold) flags likely identifier/secret material —
  still never the bytes.
- Placement: classified JSON string leaves surface as
  `value.shape.field_fingerprints`; classified whole values (text scalars)
  get a `value.fingerprint`; responses tag the vocabulary version
  (`fingerprint_v1`) so consumers can pin expectations.
- Determinism: a pure function of bytes; an input that does not match the
  frozen set yields *nothing* (never a guess). Classifying a field as
  `email_shape` reveals schema semantics, not the instance — exactly the
  signal Tier 2 masking will want to target.

**Tier 2 — field-scoped redacted reveal (separate review, not part of the
Tier 1 ask).** If Tier 1 proves insufficient, the next rung is not
whole-value raw but:

- Caller scope: `fields: [...]` (top-level JSON fields) — never the whole
  value; headers and non-JSON blobs stay out entirely.
- Per-scope policy, fail-closed (no policy = no values): a `peek_values`
  grant plus per-field modes — `enum_set` (the observed value set under a
  small cardinality cap; this is where value sets live — they reveal
  instance content, so they need the content machinery), `mask`, `hash`
  (HMAC, deployment-held salt), `format_preserve`, `truncate(n)`, and
  `reveal` only via explicit per-field allowlisting.
- Caps tighten with exposure (limit ≤ 5, `max_bytes` ≤ 4 KiB) plus a
  per-principal byte budget per window on top of the peek rate bucket.
- Every value-bearing response is marked sensitive: the cognitive layer
  may count tokens but must never summarize or re-emit content; audit
  records the tier, grant, policy version, fields served/masked, and
  bytes.

**Tier 3 — raw values in this plane: recommended rejected.** If a team
needs message bodies, the right reader is the data platform or the SDK v3
runtime with real credentials and platform controls — not an agent-facing
tool whose output transits model providers. Revisiting would need its own
decision record (non-LLM consumers, per-scope raw allowlists, budgets), not
a config toggle.

**Review outcome (recommendations adopted, Tier 1 delivered):**

1. Tier 1 gating: fingerprints are content-free enrichment of `shape` —
   they ride the existing `peek` switch/grant with no new lock.
   **Confirmed.**
2. Vocabulary: the initial fixed set is frozen as `fingerprint_v1`; the
   entropy warning is part of it as the `high_entropy` warning class
   (spirit of the sketch — one map, warning labelled); extensions always
   ship as a new version. **Confirmed.**
3. The entropy warning: conservative and warning-only — length ≥ 24,
   whitespace-free, per-character entropy ≥ 4.0 bits. **Confirmed with
   concrete thresholds.**
4. Tier 2: parked as a separate review. **Confirmed.**
5. Tier 3: rejected for this plane. **Confirmed.**

**Tier 1 slicing (delivered with these slices):** (1) contract + shaper
(`fingerprint_v1` matcher set, fixed vectors, determinism and
no-content-assertion tests) — **delivered**; (2) mock + real parity in both
connectors — **delivered**; (3) docs close-out (`mcp-data-access`, this
section's status) — **delivered**.

## 5. Gating model

Three locks, all fail-closed (any missing lock = explicit refusal, never a
silent empty result):

1. **Deployment switch**: `<SOURCE>_PEEK_ENABLED` (default `false`). When
   off, the tool exists but refuses with the explicit code
   `PEEK_NOT_ENABLED_FOR_SOURCE`. **Delivered (slice 1).**
2. **Policy**: tool-level policy entry for `data.peek` plus per-object
   pattern entries reusing the existing fail-closed matching, e.g.
   `AUTHZ_RULES_JSON.allow.data_sources.kafka = { "topics": [...],
   "peek": ["orders-*"] }` and
   `...kinesis = { "topics": [...], "peek": ["analytics-*"] }`. Metadata
   grants never imply sampling: a missing or non-matching `peek` pattern is
   `peek_not_allowed`. **Delivered (slice 1).**
3. **Caller intent**: `include_values: true` would be required on the call
   for anything beyond shape; it is an operator-visible decision in the
   audit trail, not a silent default. **Deferred with the shape-only
   decision; nothing beyond shape exists in v1 — the escalation ladder and
   its content-free Tier 1 are drafted for review in §4.1.**

Rate limiting reuses the existing middleware; §8 records the decision to
give peek its own (smaller) bucket with the real read slices.

## 6. Invariants (binding if approved)

- **No commits, ever.** No offset commits, no consumer-group management,
  no `Ack` semantics — even when the read fails mid-way.
- **No durable state.** Kafka reads use an ephemeral consumer identity and
  are torn down per call; Kinesis reads use shard iterators only.
- **Hard caps always enforced.** Messages, bytes, and time are checked
  before and during the read; truncation is reported, never silent.
- **Redaction is not caller-disableable.** A caller can request raw values
  only to the extent the policy grants them; it can never turn redaction
  off.
- **Audit everything.** Every call (allow, deny, failure) is audited with
  redacted input previews, like every other tool; the cognitive layer's
  token-context accounting applies to peek results.
- **Fail closed.** Disabled switch, missing policy, unsupported source, or
  an unreadable stream all produce explicit domain errors; peek never
  fabricates data.

## 7. Source mechanics (sketch, not spec)

- **Kafka (delivered, slice 2)**: pre-flight topic metadata (deterministic
  `KAFKA_TOPIC_NOT_FOUND`, partition count for the scan report), then one
  throwaway consumer (`group.id = signet-mcp-peek-<rand>` — kafkajs exposes
  no manual assignment; `autoCommit: false`), subscribe with
  `fromBeginning: false` (tail-only), read until the caps trip or an idle
  window (`1.5 s`) ends the read, disconnect. No offset commits, no durable
  state. Messages are shape-mapped (`partition`, `offset`, `timestamp`, key
  presence/size, value size/encoding/JSON hints). Cap-stopped reads report
  `messages_truncated`/`bytes_truncated`; an idle topic answers the honest
  empty result.
- **Kinesis (delivered, slice 3)**: pre-flight summary + shard list
  (deterministic `KINESIS_STREAM_NOT_FOUND`), then the first 5 sorted shard
  ids with `GetShardIterator(LATEST)` + one bounded `GetRecords` each — the
  shard cap is also the cost cap, and `shards_truncated` reports a wider
  stream. The read stops at the message/byte caps (reported); records are
  shape-mapped (shard, sequence number, approximate arrival timestamp,
  value size/encoding/JSON hints). Empty shards answer the honest empty
  result. No checkpoints, no state kept.

Both sketches intentionally buy simplicity: tail-only reads avoid offset
arithmetic entirely, and "empty" is a truthful answer for a quiet stream.

## 8. Review questions and outcome

Reviewed 2026-11-30; recorded decisions:

| Question | Decision |
|---|---|
| Value posture | **A — shape-only by default.** Raw values never ship in v1. |
| Tool name | **`data.peek`** (same family, routed by `data_source`). |
| `include_values` | **Deferred.** Value-escalation ladder drafted for review in §4.1: Tier 1 = content-free value-class fingerprints (proposed next slice); Tier 2 = field-scoped redacted reveal (separate review); raw values recommended rejected for this plane. |
| Kafka read identity | A recognizable `signet-mcp-peek` label. Implementation note: kafkajs exposes no manual partition assignment, so each call uses a unique suffixed group id (`signet-mcp-peek-<rand>`) with no commits — coordination-free, visible in logs, no durable state. |
| Limits | Messages 5 default / 25 max; bytes 16 KiB default / 64 KiB max; timeout 5 s default / 15 s max. |
| Kinesis shard scope | First 5 sorted shard ids, one `GetRecords` each (cost cap); `shards_truncated` reported. |
| Rate limiting | **Delivered:** `PEEK_RATE_LIMIT_REQUESTS` (default 10 per limiter window) gives `data.peek` its own smaller bucket on top of the general per-credential limit. |

The original question list follows.

1. **Value posture**: A (shape-only default), B (redacted default), or C
   (raw when enabled)? — recommended A.
2. **Limits**: confirm defaults/caps — messages 5/25, bytes 16 KiB/64 KiB,
   timeout 5 s/15 s.
3. **Tool name/family**: `data.peek` (same family, routed by
   `data_source`) or a separate `stream.peek` family? — recommended
   `data.peek`; the risk tier is already distinguishable in the tool
   registry.
4. **Kafka read identity**: is an ephemeral consumer with a random group
   id acceptable operationally, or does the platform want a fixed,
   identifiable service identity for these reads?
5. **Kinesis shard scope**: first N sorted shard ids (N=5)? Or a
   caller-supplied shard filter?
6. **Rate limiting**: separate, smaller bucket for peek?
7. **`include_values` in v1**: ship the escalation path at the same time,
   or ship shape-only first and add value access later?

## 9. Risks & mitigations

| Risk | Mitigation |
|---|---|
| PII or secrets in sampled messages | Posture A default; separate `peek_values` grant; per-field redaction patterns; audit-visible flag |
| Accidental consumption semantics (offsets moved) | No commits, ephemeral identity, no durable state (invariants §6) |
| Cost/latency on large streams | Hard caps on messages/bytes/time; Kafka tail-only; Kinesis shard cap = GetRecords call cap |
| Peek becomes a de-facto data plane | Tool refuses anything unbounded; per-call only; no subscriptions; non-goals below |
| Callers treat samples as representative of all traffic | `scan` report + truncation flags; docs state peek is a sample, not an audit |
| Redaction bypass via exotic encodings | Shape extraction is best-effort and explicitly labeled; raw values still require the grant + flag |

## 10. Slicing plan (if approved)

1. Contract + gating + policy wiring + Kafka **mock** + golden path.
   **(delivered)**
2. Kafka real (bounded read mechanics, admin/consumer seams, tests).
   **(delivered)**
3. Kinesis real + mock (shard-capped iterator reads). **(delivered)**
4. Docs close-out: `docs/mcp-data-access.md`, `docs/connector-expansion.md`
   status flips, readiness notes, demo pack touch-ups. **(delivered with
   slice 3)**

## 11. Non-goals

- No produce/publish, no consumer-group administration, no offset resets —
  ever, in any plane.
- No continuous reads, subscriptions, polling, or durable buffers.
- No historical scans or replay windows in v1 (tail only).
- No joins/transforms/aggregations — that is `data.query`'s job on engines
  that support it.
- No schema inference guarantees: shape extraction is a hint, not a
  contract.
- No peek on query engines; this is a stream-class capability.

## Related

- `docs/connector-expansion.md` — the boundary this document proposes to
  extend (and the decision to defer peek)
- `docs/mcp-data-access.md` — the existing verbs and governance stack
- `docs/intent-driven-workflows.md` — the consumer-side runtime that does
  real consuming
- `service/mcp/src/infrastructure/connectors/` — per-source implementations
- `docs/shacl-af-in-process-design.md` — precedent for decision records in
  this repo
