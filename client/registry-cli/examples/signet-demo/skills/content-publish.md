---
name: Content Publish
description: Publish and certify the approved draft with provenance, then hand consumers verified material.
triggers: [publish this, ship the post, release the content]
capabilities:
  - publish and certify gated on recorded approvals
  - verify the publication before handing it out
constraints:
  - no publish without an approved editorial review
tags: [content, publishing, topic:content]
---
# Content Publish

Release the approved content through the same trust gates as every other
publication, then materialize it for consumers.

## When to use

- The editorial review is approved and the version is validated.
- A consumer asked for the materialized content (site build, newsletter).

## Inputs → Outputs

- **In:** a validated version with `review_status: approved`.
- **Out:** a published (and optionally certified) version, verified before use.

## Steps

1. Publish: `POST /v1/skills/{key}/versions/{version}/publish` — policy gates
   (`require_human_review`, `require_validation`) enforce the earlier stages.
2. Certify when the content is reusable knowledge:
   `POST /v1/skills/{key}/versions/{version}/certify` — binds certification to
   the active policy/ontology versions.
3. Verify before handing out: `GET /v1/skills/{key}/versions/{version}/verification`
   (digests, signatures, transparency proofs) and `registry-operator verify publication`.
4. Materialize for consumers in one command:
   `registry-operator pull --skill skill:{key} --version {version}`, or attach
   the verified body directly in a harness via the MCP resource
   `signet://skill/{key}` — both re-check the digest on load.
5. Record where the content was delivered (release notes, CMS run) in the task
   note so the provenance trail covers the distribution step too.

## Example

> **Prompt:** "Publish the approved announcement and hand me the verified body."
> **Result:** a published version, a verified artifact body, and provenance
> linking draft → review → publish → the delivery note.

## Constraints

- Publishing without an approved editorial review violates the pipeline.
- Content that fails verification is never delivered — fix and republish.
