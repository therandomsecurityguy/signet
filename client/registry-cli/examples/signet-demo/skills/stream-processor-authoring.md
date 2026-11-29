---
name: Stream Processor Authoring
description: Author a stream processor (consume → enrich → emit) as a governed skill version using the SDK v3 runtime conventions.
triggers: [stream processor, sdk v3, kafka pipeline]
capabilities:
  - compose a consume → enrich → emit processor recipe
  - ground connector choices with read-only data checks
  - register the processor definition as a governed version
constraints:
  - read-only data access while authoring
  - verify before load
connectors: [kafka:orders-*, snowflake:REVENUE]
tags: [platform, streaming, topic:platform]
---
# Stream Processor Authoring

Turn an intent like "create a new stream processor with SDK v3" into a
concrete, governed plan — then register the processor definition as a
skill version like any other artifact.

## When to use

- Someone wants a processor that consumes a stream, enriches it, and emits
  the result ("consume the orders topic, enrich from the revenue warehouse,
  emit to the analytics sink").
- A team-authored pipeline recipe exists and should be composed, not
  reinvented.

## Inputs → Outputs

- **In:** a stated intent naming the source, the enrichment, and the sink.
- **Out:** a processor definition (recipe + manifest + runbook) registered
  as a certified skill version, ready for `registry-operator pull`.

## Steps

1. **Discover.** Search the registry for pipeline and stream skills
   (`registry.search`, optionally filtered by connector — `connector=kafka`
   finds exactly the recipes that read the orders stream family).
2. **Ground the data context.** Before wiring anything, read the relevant
   metadata through the MCP data tools: list and describe the source's
   topics (`data.list_tables` / `data.describe_table` on `kafka`) and the
   enrichment tables (`snowflake`). This is where the declared connector
   requirements below earn their keep.
3. **Compose the recipe.** Name each step (source → enrich → emit), the
   connector it uses, and its trust requirement. Prefer certified skills for
   every step.
4. **Author the definition.** Register the processor as a new skill version
   (`POST /v1/skills/{key}/drafts`) declaring the connectors it reads from,
   so the next person finds it the same way you found this skill.
5. **Govern the release.** Validate, review, sign, and certify under the
   team's policy ("the usual way"); dry-run the policy first
   (`.../simulate`) and read gate hints so nothing surprises you.
6. **Hand off to execution.** Materialize the certified version with
   `registry-operator pull` (verify-then-load), pin it in `signet.lock`, and
   let CI run the lock doctor.

## Example

> **Prompt:** "Create a stream processor that consumes the orders topic,
> enriches from the revenue warehouse, and emits to the analytics sink —
> governed the usual way."
> **Result:** a composed plan (MCP discovery → data-context checks →
> authored version → policy gates) with every step traceable in provenance
> and the Activity surface.

## Connector requirements

This recipe's workflow reads from the declared connectors:
`kafka:orders-*` (the orders topic family it wires into processor
manifests) and `snowflake:REVENUE` (the enrichment warehouse). The
authoring path never writes to either; produce/consume stays in the SDK v3
runtime.

## Constraints

- Registry and MCP surfaces stay read-only; the processor writes nothing
  back to them.
- Never load an unverified version: digest, signature, and transparency
  verdicts must pass, and the local re-hash must match.
