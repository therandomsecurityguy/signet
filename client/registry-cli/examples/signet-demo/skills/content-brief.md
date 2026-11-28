---
name: Content Brief
description: Turn a request into a source-grounded brief with cited claims from approved data sources.
triggers: [write a brief, research this topic, gather sources]
capabilities:
  - query approved sources through the MCP data tools
  - extract cited claims and name open questions
constraints:
  - approved sources only; never invent citations
tags: [content, research, topic:content]
---
# Content Brief

Ground a content request in verifiable sources before any drafting starts.

## When to use

- A new piece of content needs a scope, a source list, and citable facts.
- An editor asks "where does this claim come from?"

## Inputs → Outputs

- **In:** a topic request; the approved source list from `GET /v1/data-sources`.
- **Out:** a brief artifact: scope, 3–5 cited claims, explicit open questions.

## Steps

1. Check source readiness through `service/mcp` (`GET /v1/data-sources`), then
   discover tables with `data.list_tables` and read them with read-only
   `data.query` (row, output, and timeout limits apply; every call is audited).
2. Extract 3–5 claims, each carrying its source reference (table + filter or
   query hash) so review can re-check it.
3. Record open questions explicitly — a brief must not smooth over gaps.
4. Materialize the brief as the artifact of a draft version of the content
   item's skill key (`POST /v1/skills/{key}/drafts`), so validation, review,
   and provenance apply from the first step.

## Example

> **Prompt:** "Brief: how many skills does the registry demo carry, and since when?"
> **Result:** a brief with the counts, the query used, and a dated citation.

## Constraints

- Data access goes through `service/mcp`; mock modes answer deterministically
  until real sources are wired (`docs/mcp-data-access.md`).
- Uncited claims are not allowed in a brief; mark them as open questions.
