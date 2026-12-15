# Policy templates

Ready-to-register starting points for the most common policies, authored as
W3C SHACL Turtle (the `shapes_format: "shacl-turtle"` policy package format).
Copy one, adjust the `sh:message` texts and constraints to your wording, and
register it — no policy has to start from a blank file.

| Template | Kind | Gate fields to pass at registration |
|---|---|---|
| `description-required.ttl` | validation shape | (none; `require_validation: true` optional) |
| `human-review-required.ttl` | gate policy | `require_human_review: true` |
| `sbom-required.ttl` | gate policy | `require_sbom: true` |
| `trusted-publisher.ttl` | gate policy | `require_trusted_publisher: true` |
| `pqc-required.ttl` | gate policy | `require_pqc_signature: true` |

**Recommended secure default for new deployments:** bind `pqc-required.ttl`
(or compose it with `require_signature`) so certification demands a verified
ML-DSA-65 (FIPS 204) detached signature. Keyless/Fulcio signatures do not
satisfy it until the sigstore ecosystem migrates to PQC.

To pin vocabulary semantics as well, add
`"required_ontology_version": "<registered skill-area package version>"` to a
Turtle policy registration (if using legacy JSON documents, put the same field
inside `shapes`). The gate applies at certify/recertify only and requires the
publication to have been validated against that exact package.

## Registering

The shapes document travels as a string; the lifecycle gates are top-level
fields of the same request (gates are intentionally *not* expressible inside
the Turtle — a governance gate must never depend on the shape parser reading
it):

```bash
jq -n --rawfile shapes docs/policy-templates/description-required.ttl '{
  policy_version: "policy/description-required/v1",
  author: "<you>",
  shapes_format: "shacl-turtle",
  description: "Every skill version must carry a description.",
  shapes: $shapes,
  require_validation: true
}' | curl -sS -X POST "$API/v1/policy-packages" \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  --data-binary @-
```

Then bind the package to a version (`policy_version` on the draft) and run
`validate` — violations surface in the standard validation report with the
template's `sh:message` texts.

## Try before you bind

A registered policy can be dry-run against existing versions with
`POST /v1/policy-packages/{policyVersion}/simulate` (1–25 publication URNs)
— the verdicts match what `validate` would decide, with zero lifecycle side
effects. `GET .../versions/{version}/gate-hints` additionally answers "which
gate would reject this publish/certify, and why" for a version's current
state (read-only). The webapp (`service/webapp/knowledge-manager`) exposes
both as the `/policy-playground` page and the per-version gate hints on
skill/agent detail pages.

## Conventions the registration validates

- `sh:targetClass` over `urn:sg:entity-type:SKILL_VERSION` /
  `urn:sg:entity-type:AGENT_VERSION`,
- simple property paths (`urn:sg:property:<name>` / `urn:sg:predicate:<name>`),
- `sh:pattern` values are executed by the registry's linear-time RE2 engine
  (no backtracking constructs),
- lifecycle gates live on the package, not in the shapes.

The e2e test `service/api/tests/unit/policy-templates.test.ts` registers
every file in this directory and exercises `description-required.ttl`
end to end, so these templates stay valid as the engine evolves.
