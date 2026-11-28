---
name: Content Draft
description: Draft the deliverable against the brief, keeping every citation and the house voice.
triggers: [draft this, write the post, expand the brief]
capabilities:
  - turn a brief into a structured draft
  - keep citations attached to their claims
constraints:
  - every claim in the draft traces to a brief citation
tags: [content, drafting, topic:content]
---
# Content Draft

Produce the deliverable: a structured draft that stays inside the brief.

## When to use

- The brief is written and its open questions are answered or accepted.
- A revision is requested after editorial review.

## Inputs → Outputs

- **In:** the approved brief (artifact of the current draft version).
- **Out:** the draft deliverable as the artifact of the next draft version.

## Steps

1. Read the brief from the current version's artifact
   (`GET /v1/skills/{key}/versions/{version}`) — do not re-research; if a fact is
   missing, send the request back to the brief stage.
2. Draft the structure first (lede, sections, close), then the prose. Keep each
   citation attached to the sentence it supports.
3. Check the house voice: short sentences, no unexpanded acronyms, no claims
   without citations.
4. Save the draft as the artifact of the next draft version
   (`POST /v1/skills/{key}/drafts`), with a note naming the brief version it
   derives from.

## Example

> **Prompt:** "Draft the announcement from brief v1."
> **Result:** a draft whose claims each reference brief citations.

## Constraints

- The draft never widens the brief's claims; new claims go back to research.
- One draft version per review round, so the review evidence names exactly
  what was reviewed.
