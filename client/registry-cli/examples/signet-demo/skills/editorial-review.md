---
name: Editorial Review
description: Validate a draft, check every citation, and record the editorial decision as review evidence.
triggers: [review this draft, edit this, check the claims]
capabilities:
  - run policy validation and read the violation report
  - approve or reject with recorded review evidence
constraints:
  - reviewers never edit the artifact under review
tags: [content, editorial, topic:content]
---
# Editorial Review

Gate the draft: machine checks first, then a human editorial decision that is
recorded as first-class evidence.

## When to use

- A draft version is complete and ready for the editorial gate.
- A rejected draft was revised and resubmitted.

## Inputs → Outputs

- **In:** a draft version with its brief lineage.
- **Out:** a reviewed version (`review_status` approved/rejected) plus
  `review_evidence` in the governance artifacts.

## Steps

1. Validate the draft (shape + policy layers; the policy may already require a
   human review before publish):
   `POST /v1/skills/{key}/versions/{version}/validate`.
2. Read the violation report from the version's governance artifacts; editorial
   feedback is not a substitute for fixing validation violations.
3. Check each citation against its source; an unsupported claim is a rejection
   reason, not an edit.
4. Record the decision with the editorial role:
   `POST /v1/skills/{key}/versions/{version}/review`
   with `{decision: approve|reject, author, review_role: "editor", note}` —
   approvals satisfy `require_human_review` gates at publish/certify.
5. Rejections return to the draft stage for a new version; never edit in place.

## Example

> **Prompt:** "Editorial review of the announcement draft; the second claim
> needs its source."
> **Result:** a recorded rejection with the claim named, then a revised draft.

## Constraints

- Review is recorded as evidence (who, when, role, note) — no verbal approvals.
- The reviewer role is editor; release authority stays with `skill:content-publish`.
