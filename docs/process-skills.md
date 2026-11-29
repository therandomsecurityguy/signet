# Process skills — the content pipeline

How Signet treats **process (operational) skills** as first-class: a pipeline
of stage skills an agent composes, where every stage runs through the registry
lifecycle — so the process itself leaves evidence (drafts, validation reports,
review decisions, tasks, provenance) instead of living in a chat log.

## The pack

Seeded with the demo pack (profile `content`, included in `default`):

| Stage | Skill | Registry mechanics it drives |
|---|---|---|
| 1. Research | `skill:content-brief` | approved-source queries through the MCP data tools (`docs/mcp-data-access.md`); cited claims |
| 2. Writing | `skill:content-draft` | the deliverable as the next draft version, citations intact |
| 3. Editorial | `skill:editorial-review` | `validate` + recorded `review` evidence (`review_role: editor`) |
| 4. Release | `skill:content-publish` | policy-gated `publish` / `certify`, verification, materialization |
| driver | `opencode:content-pipeline-agent` | composes the four in order, with the stage order as a hard rule |

Discover the pack through any surface:

```bash
# management plane
curl -s "http://localhost:3100/v1/search?query=content&type=skill" | jq '[.skills[].skill_key]'
# -> ["skill:content-brief","skill:content-draft","skill:content-publish","skill:editorial-review"]

curl -s "http://localhost:3100/v1/agents/opencode%3Acontent-pipeline-agent" \
  | jq '{key: .agent.properties.agent_key, skills: [.skills[].skill_key]}'
# -> the driver links all four stage skills
```

Or through MCP: `registry.search` for "content", then attach the stage skill
bodies with the `signet://skill/{key}` resources (`docs/mcp-onboarding.md`).

## Why it works

Every stage maps to a real mechanism, not a convention: drafts version the
work, validation executes the graph/policy/ontology layers, review records
first-class evidence, publish and certify apply the same trust gates as any
release, and provenance ties the steps together. A process skill is a script
over the lifecycle — and the registry audits it.

## Operational happy path (verified)

Run the pipeline on new content. Copy-paste against the local demo
(`docs/local-demo.md` for getting a `$TOK` with write+lifecycle scope); the
pipeline item here is a fresh announcement at `skill:content-announcement`.

```bash
API=http://localhost:3100
TOK=<operator token>

# 1. BRIEF — open the content item with the brief as its artifact.
curl -s -X POST "$API/v1/skills/skill%3Acontent-announcement/drafts" \
  -H "authorization: Bearer $TOK" -H 'content-type: application/json' -d '{
    "author": "content-pipeline-agent",
    "description": "Announcement: the content pipeline is live (brief stage artifact).",
    "artifact": {"content": "# ...brief with cited claims...\n", "original_path": "content/content-announcement.md"}
  }' | jq -c '{version: .result.skill_version.properties.version}'
# -> {"version":1}

# 2. DRAFT — expand the brief into the deliverable (next draft version).
curl -s -X POST "$API/v1/skills/skill%3Acontent-announcement/drafts" \
  -H "authorization: Bearer $TOK" -H 'content-type: application/json' -d '{
    "author": "content-pipeline-agent",
    "note": "draft stage: expand brief v1",
    "artifact": {"content": "# ...deliverable...\n", "original_path": "content/content-announcement.md"}
  }' | jq -c '{version: .result.skill_version.properties.version}'
# -> {"version":2}

# 3. EDITORIAL — machine validation, then the recorded human decision.
curl -s -X POST "$API/v1/skills/skill%3Acontent-announcement/versions/2/validate" \
  -H "authorization: Bearer $TOK" -H 'content-type: application/json' \
  -d '{"author": "content-pipeline-agent"}' | jq -c '.result.skill_version.properties.lifecycle_status'
# -> "validated"

curl -s -X POST "$API/v1/skills/skill%3Acontent-announcement/versions/2/review" \
  -H "authorization: Bearer $TOK" -H 'content-type: application/json' \
  -d '{"decision": "approve", "author": "editor", "review_role": "editor", "note": "claims cite registry search and the process-skills doc; approved"}' \
  | jq -c '{review_status: .result.skill_version.properties.review_status,
             evidence: [.result.governance_artifacts[]?.role]}'
# -> {"review_status":"approved","evidence":["validation_report","validation_report","review_evidence"]}

# 4. RELEASE — policy gates apply; then verify and materialize.
for STEP in publish certify; do
  curl -s -X POST "$API/v1/skills/skill%3Acontent-announcement/versions/2/$STEP" \
    -H "authorization: Bearer $TOK" -H 'content-type: application/json' \
    -d '{"author": "content-pipeline-agent"}' \
    | jq -r --arg s "$STEP" '"\($s): \(.result.skill_version.properties.lifecycle_status)"'
done
# -> publish: published
# -> certify: certified

API_ORIGIN=$API node client/registry-cli/dist/main.js verify publication \
  --skill skill:content-announcement --version 2 | jq -r .verdict
# -> verified

API_ORIGIN=$API node client/registry-cli/dist/main.js pull \
  skill:content-announcement@2 --out /tmp/content-pull
# -> materializes skills/skill_content-announcement/v2/{content-announcement.md,manifest.json,envelope.json}
# (add --strict to require a detached signature; unsigned content is refused)
```

The provenance of the published version is the pipeline's own record:

```bash
curl -s "$API/v1/skills/skill%3Acontent-announcement/versions/2/provenance" \
  | jq -c '[.replay[] | {op: .operation, by: .actor}]'
# -> [{"op":"create_draft",...},{"op":"create_draft",...},{"op":"validate",...},
#     {"op":"review","by":"editor"},{"op":"publish",...},{"op":"certify",...}]
```

That is the "what did we ship, based on which sources, approved by whom?"
answer: two draft stages, a validation, an editorial approval by `editor`, and
the release — each step a recorded task with its evidence.

## Operating the pipeline

- **Rejections loop back a stage.** Editorial review records
  `review_status: rejected`; the writer opens a new draft version. Nothing is
  edited in place, so every review names exactly what it reviewed.
- **Gates stay policy-driven.** Bind a policy (`require_human_review`,
  `require_validation`, …) to the content key and the same enforcement applies;
  `docs/policy-templates/README.md` has ready templates.
- **Provenance on every version.** The webapp skill page's **History** tab (and
  `GET .../versions/{v}/provenance`) shows the pipeline's steps as a human
  timeline with actors and evidence links; the walkthrough above prints the
  same replay.
- **The Activity page is the cross-cutting view.** The webapp **Activity**
  surface (`/activity`) lists lifecycle tasks newest-first (operation, target,
  actor, status) and opens a per-task lineage view: actors with roles and the
  used evidence (`GET /v1/tasks` and `GET /v1/tasks/{taskUrn}`). Filter the API
  by `operation`, `skill_key`, or `agent_key` to watch one pipeline run.

## Related

- `docs/local-demo.md` — demo environments and the SHACL/data-access walkthroughs
- `docs/mcp-data-access.md` — the brief stage's data tools
- `docs/policy-templates/README.md` — gate templates for content keys
