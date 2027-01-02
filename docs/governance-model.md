## Governance Model

This document defines the trust, publication, provenance, and certification model for **Signet**.

It is intentionally both:
- a description of what is implemented now
- a target architecture for the next semantic-governance layers

The core idea is that this registry should evolve toward a **semantic compiler for governed skills and agents**:
- humans and machines submit claims
- those claims are lowered into typed graph form
- the graph is validated against ontology, policy, and lineage rules
- canonical bytes are emitted deterministically
- evidence is logged immutably
- only then do we treat a skill or agent as trusted enough for discovery and use

## Why governance matters here

The registry is only strategically useful if humans and agents can answer:
- what is this thing?
- what is the enduring identity vs the immutable publication snapshot?
- who asserted it?
- what evidence supports the assertion?
- what policy validated it?
- what ontology terms define its meaning?
- what lineage explains how it was produced?
- what exact bytes were signed or certified?
- has it been revoked, superseded, or recertified?

Without those answers, a registry is only a catalog.

## Design thesis

### The registry is not only a database

The long-term goal is not just storage. It is a compiler-like governance pipeline for machine-operable trust.

Compiler analogy:
- source language: markdown, manifests, skill docs, agent docs, OpenAPI, runtime observations, human review notes
- intermediate representation: typed ontology-backed graph
- type system: registry ontology plus domain ontologies
- static analysis: SHACL, graph-shape checks, policy checks, ontology checks
- provenance/debug symbols: PROV-O activities, derivations, and agents
- deterministic build outputs: canonical RDF bytes and canonical JSON bytes
- release artifact: governed publication snapshot plus evidence bundle
- transparency/audit layer: append-only/WORM logs and Merkle commitments

This is how we get as close as possible to an NLP compiler:
- claims are normalized into typed meaning
- meaning is checked against shape and policy
- provenance is attached as first-class evidence
- the emitted canonical bytes are stable enough for signing, verification, and later replay

## Governance objectives

The governance scheme should ensure, as much as practically possible, that:
- skills and agents do what they claim to do
- claims are validated before publication and again before certification
- validation is evidence-based, not only opinion-based
- provenance and lineage are queryable, not buried in logs
- approvals and certifications are attributable to actors and policy versions
- canonical outputs are stable enough for deterministic signing
- audit logs are tamper-evident and retention-friendly
- revocation and supersession are operational states, not informal comments

## Ontology layers

We need two ontology families, not one.

### 1. Human-created normative ontologies

These are curated, governed vocabularies created deliberately by humans.

Examples:
- registry ontology describing `AGENT`, `AGENT_VERSION`, `SKILL`, `SKILL_VERSION`, publication evidence, certification state, lifecycle state, supersession, revocation
- area-of-knowledge ontologies for each skill family, such as:
  - content pipeline skills
  - data platform skills
  - motherduck/snowflake/athena skills
  - SDK-family skills

Purpose:
- define the allowed meaning space
- provide stable classes and properties
- express contract-level semantics
- keep the same skill claim interpretable across time and across implementations

### 2. On-the-fly de facto ontologies

These are emergent vocabularies inferred from real submissions, runtime observations, imported schemas, or corpus mining.

Examples:
- discovered parameter vocabularies from many `SKILLS.md` files
- recurring capability relations mined from tool manifests
- aliases and synonym clusters discovered in live content
- inferred domain concepts not yet promoted into the normative ontology

Purpose:
- speed up ingestion and normalization
- capture vocabulary actually used in the field
- detect where the normative ontology is missing useful concepts
- propose ontology promotions based on evidence rather than intuition

Important rule:
- de facto ontology terms may assist normalization and recommendation
- only normative ontology terms should define publication and certification policy

### Registry-shape ontology vs skill-area ontology

We need both:
- a **registry-shape ontology** for lifecycle, publication, evidence, provenance, revocation, supersession, certification
- a **skill-area ontology** for what a skill actually claims about a knowledge area or operational capability

That split is essential. Otherwise:
- the registry cannot reason about trust and lifecycle consistently
- domain semantics get mixed with governance semantics

```mermaid
flowchart TD
    A[Submission Claims] --> B[Normalize to Registry Shape Ontology]
    A --> C[Normalize to Skill Area Ontology]
    B --> D[Publication Graph]
    C --> D
    D --> E[Validation and Certification]

    F[Human Curated Normative Ontologies] --> B
    F --> C
    G[On-the-Fly De Facto Ontologies] --> B
    G --> C
    G --> H[Promotion Review]
    H --> F
```

## Validation and certification stack

Validation should never be a single pass. We want layered defenses.

### Required validation families

#### 1. Graph shape validation

Purpose:
- ensure the graph is structurally well-formed
- detect missing required fields, broken edges, wrong cardinalities, illegal lifecycle states

Examples:
- a `SKILL_VERSION` must point to an implementation artifact
- an `AGENT_VERSION` must point to at least one skill or explicit tool/capability set
- a publication envelope must declare the policy version that validated it

#### 2. SHACL validation

Purpose:
- treat policy as machine-readable data
- express admissibility requirements and explain failures deterministically

Examples:
- a skill in a regulated area may require explicit data-classification metadata
- an agent intended for autonomous action may require human-approval fields
- a certification-ready snapshot may require lineage completeness

Current implementation:
- policy packages are registered as versioned CAS artifacts and resolved by `policy_version`, in two authoring formats: legacy JSON shape documents (translated to SHACL before execution, byte-identical gating behavior) and authored W3C SHACL Turtle (`shapes_format: "shacl-turtle"`, with `require_*` gates as envelope metadata)
- validation executes W3C SHACL Core constraint components (Zazuko `rdf-validate-shacl`, in-process behind a swappable port) over an N-Quads dataset derived from the typed publication graph: focus properties and edges plus entity-type triples so `sh:class` can check edge targets
- SPARQL-capable hybrid execution for authored policies: node-shape `sh:sparql` constraints and SPARQL-based targets run on `shacl-engine` with its SPARQL plugin always loaded (without the plugin the engine silently ignores SPARQL features); SPARQL-target results are focus-filtered so edge targets are never validated incidentally, and registration refuses property-shape `sh:sparql`, regex-backed SPARQL `REGEX()`/`REPLACE()`, and `sh:js`/JavaScript SHACL terms with structured error `SHACL_JS_UNSUPPORTED` — features nothing executes are rejected rather than silently ignored
- SHACL-AF features (rules, SPARQL functions, custom SPARQL-based constraint components, and bounded node-expression constraints via `sh:expression` and `sh:TripleRule` expressions) execute on the optional pyshacl runtime sidecar (`service/shacl-runtime`) with prepared shapes only (targeting rewritten, `sh:pattern` stripped), and fail closed with an explicit runtime violation when it is unavailable or errors — never a silent conform; the bounded node-expression subset supports `sh:this`/constants, sg `sh:path` property paths (simple IRI, sequence list, `sh:inversePath`, `sh:alternativePath`, `sh:zeroOrMorePath`, `sh:oneOrMorePath`, `sh:zeroOrOnePath`, nested to bounded depth), `sh:union`/`sh:intersection` lists, `sh:filterShape`/`sh:nodes` filter shapes (explicitly typed `sh:NodeShape` filters with no targets/rules/patterns/`sh:deactivated` inside), `sh:nodeByExpression` constraints (value-node focus; produced shape IRIs must be well-formed and non-deactivated, max 64 expressions per shape and 1024 outputs per evaluation), calls to declared `sh:SPARQLFunction`s, custom named/list parameter node-expression functions with `sh:bodyExpression` and `shnex:arg`, the deterministic safe built-in `sparql:` list-parameter subset (arity checked; SPARQL unbound/error precedence with lazy `sparql:if`, error-skipping `sparql:coalesce`, unbound-aware `sparql:bound`/`logical-and`/`logical-or`; `sparql:regex`/`replace`, nondeterministic `now`/`rand`/`uuid`/`struuid`/`bnode`, and RDF 1.2 triple-term/base-direction functions refused), and the bounded SHACL 1.2 `shnex:` operators `exists`, `if`/`then`/`else` (lazy), `distinct`, `remove`/`nodes`, `count`, `pathValues`/`focusNode`, `var`, `concat` with constant list expressions, `filterShape`/`nodes`, `instancesOf`, `min`/`max`/`sum`, `EmptyExpression`, `orderBy`/`limit`/`offset`, `flatMap`/`findFirst`/`matchAll`, and `nodesMatching`/`conformsToShape`; unknown, refused (`sparql:regex`/`replace`, nondeterministic or RDF 1.2 term/direction functions), wrong-arity, or misplaced `sparql:` node-expression functions, undeclared/cyclic custom function forms, unsupported path predicates, and undeclared functions are refused at registration, and `sh:js`/JavaScript SHACL terms are refused with structured `SHACL_JS_UNSUPPORTED` (compatibility matrix in `docs/shacl-node-expression-compatibility.md`)
- targeting is focus-scoped: `sh:targetClass` shapes are rewritten to `sh:targetNode <focus>` for the matching entity type (other shapes go inert), so edge targets — including other versions reached via supersession edges — are never validated incidentally
- `sh:pattern` executes in the registry's linear-time RE2 layer rather than the engine's backtracking RegExp (ReDoS-safe by construction); patterns are RE2-compiled at registration and stripped before engine execution
- violations use the SHACL result vocabulary (focus node, result path, constraint component, source shape, severity) and are stored as CAS validation reports linked via `sg:validatedBy`; reports record the validator (`shacl-v1`), the engine version, and per-layer shapes fingerprints (`shapes_format`, `shapes_sha256`)

Example — an authored Turtle policy requiring a description on every
skill version (in this format, lifecycle gates such as
`require_validation` are envelope metadata):

```turtle
@prefix sh: <http://www.w3.org/ns/shacl#> .

<urn:policy:description> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:property [
        sh:path <urn:sg:property:description> ;
        sh:minCount 1 ;
        sh:message "description_required_by_policy" ;
    ] .
```

#### 3. Ontology-based validation

Purpose:
- make sure claims use known concepts and valid relationships
- prevent “looks structured but is semantically wrong” submissions

Examples:
- skill capability claims must bind to approved domain ontology terms
- skill inputs/outputs must be consistent with domain concepts
- prohibited semantic combinations should fail even when the graph shape is valid

Current implementation:
- ontology packages are registered as versioned CAS artifacts in two kinds: `registry_shape` (lifecycle/evidence vocabulary, governance evidence only) and `skill_area` (domain concepts executed against claims)
- versions declare `capability_claims` at draft time; validation requires every claim to bind to a known concept in the resolved skill-area ontology and rejects disjoint concept combinations — including transitively through the normalized subclass closure (subclass hierarchy, equivalences, union/intersection/complement consequences, and union-constraint interactions) with the disjoint ancestor pair as evidence where applicable
- unmapped claims fail normative validation and are recorded as de facto vocabulary candidates in the validation report; human-reviewed promotion appends the term to a new ontology version within the source's authoring format (legacy JSON sources produce legacy JSON versions; authored OWL sources produce new authored-OWL versions via a deterministic writer that preserves existing class IRIs and round-trip guards the promoted term), with one-way cross-format legacy JSON → authored OWL supported via `target_ontology_format`; read-only corpus analysis (`GET /v1/de-facto-terms/analysis`) classifies every claim across version snapshots as bound/unbound against its resolved ontology and merges bounded, privacy-preserving runtime observation aggregates (`POST /v1/de-facto-terms/observations`) without mutating ontologies or promoting terms automatically
- two authoring formats: legacy JSON documents (byte-frozen envelopes) and **authored OWL Turtle** (`ontology_format: "owl-turtle"` with an explicit `ontology_kind`) projected totally onto the same normalized document shape, with twelve versioned profiles (full profile definition, semantics, and refusal matrix in `docs/owl-profiles.md`): `signet-owl-profile-v1` (the historical default — `owl:Class`, `rdfs:subClassOf`, `owl:disjointWith`, `rdfs:label`, optional `urn:sg:property:concept-id`, `owl:Ontology` header; historical rejections unchanged) opt-in `signet-owl-profile-v2` (explicit named-class `owl:equivalentClass`, `owl:AllDisjointClasses` lowered to pairwise disjointness, and flat `owl:unionOf`/`owl:intersectionOf`/`owl:complementOf` class expressions over declared classes in `rdfs:subClassOf`/`owl:equivalentClass` object position), `signet-owl-profile-v3` (v2 plus exact local immutable package imports: `owl:imports` header refs bound to `ontology_version` + package `sha256`, same-kind/digest/cycle/depth/closure checks, effective additive merge with label-conflict fail-closed and canonical import-ref projection), and `signet-owl-profile-v4` (v3 plus bounded named `owl:ObjectProperty` axioms `rdfs:subPropertyOf`/`rdfs:domain`/`rdfs:range`/label and simple anonymous `owl:Restriction` `owl:someValuesFrom`/`owl:allValuesFrom` class expressions with bounded subproperty propagation, domain inference, reverse restriction-equivalence closure, and fail-closed existential/range/universal unsatisfiability), `signet-owl-profile-v5` (bounded SKOS mapping: `skos:Concept`, one `skos:prefLabel`, bounded `skos:altLabel` aliases searched like labels, and `skos:broader`/`skos:narrower` parent edges; remaining SKOS terms refused, alias drift/canonical/writer support), `signet-owl-profile-v6` (cross-package imported IRI resolution across the exact local immutable import closure with conflict-free IRI→id maps, stub entries, and unresolved/conflicting IRI refusal; plus `owl:equivalentProperty` property equivalence groups), and `signet-owl-profile-v7` (bounded recursive nested class expressions depth 4 / 4096 nodes compiled to internal synthetic nodes for bounded reasoning, public output filtered to declared concepts, recursive projection/writer/drift, and pairwise/joint claim compatibility checks), `signet-owl-profile-v8` (bounded property characteristics and `owl:inverseOf`: inverse/equivalence role groups, characteristic inheritance, inverse domain/range swap, functional witness sharing, transitive existential chains, inverse/symmetric universal propagation, reflexive universal/domain/range constraints, and empty-role/inconsistency fail-closed semantics), `signet-owl-profile-v9` (bounded `owl:propertyDisjointWith` and `owl:propertyChainAxiom`: symmetric/equivalence/inverse/asymmetric disjointness, empty-role closure, length-1 subproperty chains, and bounded 2–8 existential chain propagation with inverse mirrors), and `signet-owl-profile-v10` (bounded object cardinality restrictions — qualified/unqualified min/max/exact with values 0–100 — and `owl:hasSelf`: open-world witness/counting conflicts, hasSelf domain/range/universal/single-witness rules, recursive expression/projection/writer/drift support), and `signet-owl-profile-v11` (bounded datatype properties — `owl:DatatypeProperty` with four bounded XSD datatypes, `rdfs:subPropertyOf`/`rdfs:domain`/`rdfs:label`/property-id, `owl:FunctionalProperty` — and data restrictions: `owl:someValuesFrom`/`owl:allValuesFrom` datatype targets, typed `owl:hasValue`, unqualified/qualified data cardinality with `owl:onDataRange`; canonicalized value-space literals, effective data domains/ranges/functional inheritance, distinct-value/qualified lower bounds, reverse data equivalence matching, projection/writer/drift/imports preserving property kinds), and `signet-owl-profile-v12` (bounded named `owl:NamedIndividual` declarations/class types/assertions, `owl:sameAs`/`owl:differentFrom`/`owl:AllDifferent`, object `owl:hasValue`, `owl:oneOf`, `owl:hasKey`, and `owl:disjointUnionOf` lowered to union equivalence plus pairwise disjointness; bounded individual reasoning over sameAs groups, assertions/property closure, domain/range/universal/hasValue/oneOf/cardinality/existential/data/class-key interactions with `OWL_INDIVIDUAL_INCONSISTENT` fail-closed reporting, 512 individuals/8,192 assertions-edges-pairs/256 keys/16 key-property caps, imported individual IRI resolution, canonical projection/writer/drift). Lower-profile roots cannot import higher-profile packages (`ONTOLOGY_IMPORT_PROFILE_MISMATCH`). All profiles refuse everything outside their subset with stable codes (network imports, annotation properties, datatypes outside the bounded four-type data fragment, data-property object-only axioms, individual labels/annotations, SKOS terms outside the bounded v5 mapping, external/blank-node classes except resolved v6+ imported IRIs, nested expressions outside v7 bounds, incomplete role/individual interactions outside the documented v8/v9/v10/v11/v12 bounded rules, expression subjects, arbitrary blank-node axioms) and fail closed at registration when any declared class is unsatisfiable under the bounded normalized fixpoint (including merged imported semantics) or v12 individual reasoning is inconsistent; annotation properties, datatypes beyond the bounded data fragment, individual annotations, and unbounded SKOS semantics remain explicitly deferred, not silently accepted
- every ontology package (both formats/profiles) carries an RDFC-1.0 canonical semantic projection with a format-independent digest and CAS artifact, recorded on details and in the validation report's ontology layer (`ontology_format`, `ontology_sha256`, `ontology_canonical_rdf_sha256`; v2+ reports add `ontology_reasoning_profile`, `ontology_normalized_axiom_counts`, and `ontology_normalized_model_sha256`); package details expose `reasoning_profile`, `normalized_axiom_counts` (including v4+ `properties`/`property_restrictions` and v12+ `individuals`/`individual_assertions`/`class_keys`), and `imports` (v3+ local refs), and profile v2+ drift comparisons add equivalence/subclass-expression change categories, counts, `reasoning_profile_changed`, v5+ alias changes, v4+ property change categories, and v12+ individual/assertion/pair/class-key categories plus `objectHasValue`/`oneOf` expression shapes while legacy v1 drift shapes remain unchanged
- bound skill-area ontologies are exposed to SHACL execution: bound claims surface as `urn:sg:property:capability_claim_concepts` concept IRIs and each concept is typed as itself with `rdfs:subClassOf` edges, so policies can use `sh:class` with ontology-hierarchy semantics (literal claim values are untouched; unbound claims are excluded and already fail the binding layer)

#### 4. LLM-based validation

Purpose:
- evaluate free text, natural language claims, examples, and behavioral descriptions that are hard to formalize immediately

Use cases:
- compare title/description/examples against claimed capability
- detect overclaiming, ambiguity, or internal contradiction
- suggest missing ontology terms or policy warnings

Critical rule:
- LLM validation is advisory unless tied to a policy package
- it must emit evidence, scorecards, and prompts/results as artifacts
- it must never silently replace deterministic validation

Current implementation:
- a model-agnostic `LlmValidator` port runs as an advisory layer in draft validation; findings are Warning-severity only and never cause rejection
- the default validator is a deterministic heuristic analyzer (overclaim detection, ambiguity detection, example-capability consistency, missing-term suggestions) that runs offline; an HTTP model endpoint can be wired via `LLM_VALIDATOR_URL` with the heuristic as fallback
- every run stores an evidence artifact (prompt, scorecards, rationale, confidence, suggestions) in the CAS, linked via `sg:validatedBy`

#### 5. Human validation

Purpose:
- final review for correctness, safety, usefulness, and organizational fit

Use cases:
- release manager review
- domain expert review
- security/compliance review
- ontology curator review for newly promoted concepts

Human review is where judgment lives. The system should preserve that judgment as evidence, not reduce it to a boolean.

Current implementation:
- `POST /v1/skills/:key/versions/:v/review` and `POST /v1/agents/:key/versions/:v/review` record approve/reject decisions on validated or published versions
- each decision stores a `review_evidence` artifact (decision, reviewer, role, note) in the CAS, linked via `sg:reviewedBy`, and updates the version's review fields
- policy packages may declare `require_human_review: true`; publish and certify transitions for bound versions then require an approved review (rejected or unreviewed versions are blocked with 409)
- policy packages may also declare trust gates: `require_validation: true` blocks publish for versions that are still drafts, and `require_signature`, `require_trusted_publisher`, `require_build_provenance`, `require_sbom`, `require_pqc_signature` bind at certification against the frozen envelope and the evidence attached after publish (verified detached signatures, trusted-key owner matching the publication publisher, verified DSSE/in-toto attestations with SLSA-provenance or SPDX/CycloneDX-SBOM predicate types, and — for `require_pqc_signature` — at least one verified trusted-key signature using a post-quantum algorithm, currently ML-DSA-65; keyless/Fulcio signatures do not satisfy the PQC gate). Each failure raises a specific 409 code (for example `SKILL_VERSION_BUILD_PROVENANCE_REQUIRED`, `SKILL_VERSION_PQC_SIGNATURE_REQUIRED`); when a policy requires a trusted publisher, attaching a detached signature with a key owned by anyone other than the publication's publisher is refused (`..._SIGNATURE_PUBLISHER_MISMATCH`)
- `required_ontology_version` pins certification and recertification to the exact skill-area ontology package already used to validate the publication. It is opt-in per immutable policy, blocks arbitrary ontology or enforcing-policy rebinding, validates against the exact resolved package snapshot, and records the required package URN/package SHA-256/canonical RDF SHA-256 in new certification evidence. The exact policy shapes, artifact identity, and gated declaration are pinned through validation; the gate declaration is also mirrored outside its CAS payload, and missing/corrupt policy or canonical evidence fails closed. The ontology condition never blocks publish, and the feature does not change trust ranking, verification, or default recertification behavior
- `GET /v1/reviews/pending` serves the review queue of unreviewed validated/published versions

### Validation flow

```mermaid
flowchart LR
    A[Draft Skill or Agent] --> B[Normalize Claims]
    B --> C[Graph Shape Validation]
    C --> D[SHACL Validation]
    D --> E[Ontology Validation]
    E --> F[LLM Validation]
    F --> G[Human Review]
    G --> H[Publish]
    H --> I[Certify]

    C --> X[Validation Report Artifacts]
    D --> X
    E --> X
    F --> X
    G --> Y[Human Evidence Artifacts]
    H --> Z[Publication Envelope]
    I --> Q[Certification Evidence]
```

## PROV-O lineage

Trust requires provenance, not just state.

### Why PROV-O matters

PROV-O lets us answer:
- what generated this publication snapshot?
- what prior version did it derive from?
- which policy package was used?
- which validation report was produced?
- which human or service account approved it?
- what domain ontology version was used at decision time?

### What should be modeled

At minimum, each publication should be able to reference:
- the input artifacts it used
- the prior snapshots it derived from
- the validation activities that evaluated it
- the human and machine agents involved
- the policy packages and ontology versions in force

PROV-oriented entities:
- publication snapshot as `prov:Entity`
- source artifact as `prov:Entity`
- policy package as `prov:Entity`
- ontology package as `prov:Entity`
- validation run as `prov:Activity`
- publish/certify action as `prov:Activity`
- human reviewer, CI bot, or validation service as `prov:Agent`

```mermaid
flowchart TD
    A[Prior Snapshot] -->|prov:wasDerivedFrom| B[New Publication Snapshot]
    C[Implementation Artifact] -->|prov:used| D[Validation Activity]
    E[Policy Package] -->|prov:used| D
    F[Ontology Package] -->|prov:used| D
    D -->|prov:wasGeneratedBy| B
    G[Human Reviewer] -->|prov:wasAssociatedWith| D
    H[LLM Validator] -->|prov:wasAssociatedWith| D
    I[Certification Activity] -->|prov:wasGeneratedBy| J[Certification Evidence]
    B -->|prov:used by| I
```

## Canonicalization

Canonicalization is the boundary between “meaning” and “signable bytes”.

### Canonical RDF bytes

Why:
- the graph is the richest semantic representation
- RDF canonicalization lets us sign the semantics, not an accidental serialization order

Implemented standard:
- canonical RDF using **RDFC-1.0** (via rdf-canonize), projected from the typed publication graph at publish and re-projected at certification checkpoints
- the semantic digest (`canonical_rdf_sha256`) is recorded on the version and exposed on the envelope; verification re-projects the current graph and compares, detecting post-publication mutation
- detached signatures may sign canonical JSON (operational) or canonical RDF (semantic) bytes via `signed_payload`, enabling cross-verification of both signature classes over the same snapshot
- detached signature edges, the projection self-reference edge, and post-publication task edges are excluded from the projected graph so the semantic digest stays stable across evidence attachment

Why this matters:
- Turtle serialization order is not stable enough for signing
- graph signatures need deterministic blank-node treatment
- canonical RDF bytes are the basis for semantic verification, Merkle commitments, and long-term evidence durability

### Canonical JSON bytes

Why:
- many clients and verifiers will consume JSON publication envelopes first
- JSON is the practical interoperability layer for API, CI, and signatures in the near term

Implemented standard:
- canonical JSON using **RFC 8785 (JCS)** for all newly generated envelope and governance-event bytes
- the serializer lives in `service/registry/application/services/canonical-json.ts` and enforces UTF-16 code-unit key ordering, ECMAScript number serialization, and minimal string escaping
- each published version records `canonicalization_algorithm` (`jcs-rfc8785`); envelopes for versions published before the migration are re-derived with the legacy `json-key-sort-v1` serializer so existing signatures remain verifiable

Why both are needed:
- canonical JSON supports operational verification today
- canonical RDF supports semantic verification at the graph layer
- the long-term security model should treat them as companion projections of the same governed snapshot

```mermaid
flowchart LR
    A[Typed Publication Graph] --> B[RDFC-1.0 Canonical RDF Bytes]
    A --> C[Publication Envelope Projection]
    C --> D[RFC 8785 Canonical JSON Bytes]
    B --> E[Semantic Signature]
    D --> F[Operational Signature]
    E --> G[Verification]
    F --> G
```

## Publication envelope

The publication envelope is the practical verification object.

It should include:
- logical identity URN
- publication snapshot URN
- canonical JSON bytes
- canonical JSON digest
- links to implementation artifacts
- links to policy-package, validation-report, certification-evidence artifacts
- signer and signature references
- trusted public key references
- trusted transparency log references
- lineage and provenance references
- revocation and supersession references

Operational rule:
- clients should verify the envelope digest before trusting any linked signature
- the published envelope bytes are frozen as a CAS artifact at publish time and
  served as `canonical_json`, so signatures cover the published snapshot rather
  than the latest derived state
- verification reports `publication_envelope_artifact_sha256_matches` and
  `live_envelope_matches_frozen_artifact`; post-publish evidence changes the
  live derivation, and the drift is explicit instead of invalidating signatures
- clients can now validate artifact-backed inclusion-proof payloads against the envelope digest and signature artifact linkage
- clients verify transparency inclusion proofs cryptographically: `POST /v1/transparency-logs/reconcile` re-derives leaf hashes and validates RFC 6962 inclusion proofs against the signed checkpoint, and the SDK/CLI/Python verifiers ship `verifyRfc6962InclusionProof` for local replay

## WORM audit and transparency

Normal application logs are not enough for high-trust governance.

We want a WORM-style audit trail for governance events using a transparency-log architecture such as:
- **Trillian** for Merkle-backed append-only log semantics
- **Tessera** for operational log integration and evidence anchoring

### What should go into the WORM trail

At minimum:
- publish requests
- certify requests
- revoke requests
- supersession transitions
- validation reports and their digests
- signature records
- inclusion proofs for released publication envelopes

### Why this matters

This gives us:
- tamper-evident audit history
- replayable certification evidence
- later forensic reconstruction
- stronger non-repudiation than database state alone

### Practical architecture

Short term:
- keep application audit events in SQLite and service logs
- record digests of key governance events

Next stage:
- append governance-event digests into a Trillian/Tessera-backed log
- store inclusion proof references in the registry evidence model
- expose transparency-log references in publication envelopes and certification views

```mermaid
flowchart LR
    A[Publish or Certify Event] --> B[Canonical Event JSON]
    B --> C[Digest]
    C --> D[Trillian or Tessera Append]
    D --> E[Inclusion Proof]
    E --> F[Evidence Reference Stored in Registry]
    F --> G[Verifier Replays Proof]
```

## Consumer reliability feedback

Consumers can report bounded operational outcomes for an exact published,
certified, superseded, deprecated, revoked, or archived version through
`POST /v1/usage-feedback` (authenticated, audited, `usage-feedback:write`).
Actor attribution comes only from the authenticated principal and is stored
as an irreversible SHA-256 reference; bearer tokens, email, display name,
groups, claims, logs, and free text are never accepted. Identical replay is
idempotent; conflicting reuse of a report id returns 409. Evidence is
append-only CAS + graph data and remains valid after publication revocation.

Read summaries (`GET /v1/usage-feedback`, 30/90-day windows) return only
aggregate outcome/invocation/reporter counts and privacy-suppressed
environment buckets. The posture is advisory:

- any recent partial/failure/blocked outcome → `monitor`;
- at least three distinct authenticated reporters with failure/blocked
  outcomes in 30 days → `review_recommended`.

Feedback never changes trust scores/components/order, freshness timestamps,
lifecycle state, verification verdicts, publication/certification gates,
canonical publication/RDF signatures, or default recertification queue
membership. It appears as operator context in version/MCP details,
recertification rows, and the attention inbox so humans can decide whether
to revalidate or recertify; scheduled jobs do not silently consume this
posture.

## Runtime de facto observation feeds

Runtime consumers (search/load paths) can surface bounded vocabulary demand
through `POST /v1/de-facto-terms/observations` (authenticated, audited,
`de-facto:write`). The request allowlist is strict: 1–50 entries with
`term`, `source` (`mcp_search`/`api_search`/`mcp_load`/`custom`), optional
`ontology_version`/`ontology_kind`, and optional `observed_at`, plus an
optional batch `request_id` idempotency key. Raw prompts, descriptions, query
text, tokens, emails, display names, unknown fields, control characters, and
oversize bodies are refused. The server pseudonymizes the authenticated
principal as an irreversible SHA-256 reference and never stores the raw
principal identity, token, or submitted body; audit events record only counts
and metadata, and `observed_at` is clamped into the server-owned retention
window.

Observations aggregate into bounded per-term daily buckets (source counts,
bounded ontology-version counts, and at most 11 pseudonymous principal
references per day) stored in operator-only `DEFACTO_OBSERVATION_TERM` nodes
plus singleton bounded state (`DEFACTO_OBSERVATION_STATE` ledger/quota). New
terms become reviewable `DEFACTO_TERM` candidates with
`origin: runtime_observation`; observations never mutate ontologies, trigger
promotion, or affect gates/trust/lifecycle. Deployment limits bound retention
(default 90 days), total tracked terms (default 2,000), per-principal daily
observations (default 1,000), and request rate (default 60 per window); excess
observations are reported as explicit `dropped`/`dropped_reasons` counts.
Read analysis (`GET /v1/de-facto-terms/analysis`) merges optional
`origin`/`since`/`until`/`window_days` filtered runtime aggregates with
privacy-bucketed distinct-principal counts; MCP, webapp, and CLI surfaces stay
read-only for this feed.

## Certification process

Certification must be a process, not a single flag.

### Skill certification

A skill should move through:
1. draft creation
2. structural validation
3. policy validation via SHACL and graph checks
4. ontology validation against its skill-area ontology
5. LLM-based semantic validation of free-text claims and examples
6. human domain review
7. publication with canonical envelope and evidence
8. certification with explicit certification evidence

### Agent certification

An agent should move through:
1. draft or publication snapshot creation
2. dependency validation for linked skills and artifacts
3. graph and policy validation
4. ontology validation on declared capabilities, autonomy, interfaces, and restrictions
5. LLM-based validation of behavioral claims, instructions, and examples
6. human security/operations review
7. publication with canonical envelope and evidence
8. certification tied to specific policy and ontology versions

### Certification policy dimensions

Certification may need tiers:
- draft-valid
- published
- internally certified
- domain certified
- safety certified
- expired or recertification required

Each certification must preserve:
- certifier identity
- certifier role
- time
- policy package version
- ontology package version
- validation report references
- detached signature references
- transparency-log references

Implemented scope/environment metadata: certify and recertify accept
optional `governance.certification_scope` (what the certification covers),
`governance.certification_environment` (the environment verified),
`governance.certification_trust_tier` (an operator-declared tier label —
distinct from the computed lifecycle `tier_weight` used by trust ranking),
and `governance.certification_systems` (supported connectors/systems,
normalized: trimmed, case-insensitively deduped, sorted). The declarations
are recorded on the immutable certification-evidence artifact AND as
`certification_*` version properties, so every read surface (API version
details, MCP payloads, webapp summary chips) carries them. They are
descriptive evidence: trust scoring and publication gates never read them.
Recertification carries an unchanged declaration forward (a renewal must
not silently drop its scope); supplied fields replace, and an explicit
empty `certification_systems` list clears the systems declaration.

The staleness layer of this dimension is fully implemented: version read
surfaces carry a `freshness` signal (fresh → aging → stale with
certification-expiry tracking) derived from `certified_at` /
`revalidated_at` / `published_at` / `validated_at`; the recertification
queue surfaces due/approaching versions; recorded revalidation and
recertification operations (validation-first, non-destructive until they
pass) run on demand, from bounded jobs, and from a chart CronJob. Revalidation
jobs default to `mode: revalidate` (fresh validation evidence only);
`mode: recertify` opts into automatic certification renewal through the same
validation, human-review, and publication trust gates, records failed
validation without renewal, and records `execution_mode` plus execution
evidence. Explicit `scope: "ontology_impact"` jobs target only
lifecycle-`certified` rows with exact `drift_detected` findings from the
operator-current ontology impact query (required `ontology_kind`, optional
`base_ontology_version`, namespace/mode filtered before the limit and before
impact budget charging, ordered oldest-certified first); recertification pins
each row's existing bound ontology so exact evidence fingerprints persist,
normal semantics apply without silently rebinding ontology or clearing drift,
and selection fails closed back to `planned` when impact cannot be evaluated
or changes across selection pages.
Candidate selection is namespace-authorized and mode-eligible before
the job limit (so non-certified rows cannot starve certified candidates); API
execution derives the lifecycle actor from the authenticated principal, and a
durable revisioned claim prevents concurrent double execution (the chart
CronJob and Cloudflare scheduled runner mirror the mode via
`revalidation.mode: recertify` / `REVALIDATION_MODE`; job writes require the
`revalidation:write` scope for execution and manual job creation; an
`ontologies:write` declaration creates its planned automatic job directly).
Accepted current-head ontology declarations automatically create or confirm a
deterministic planned, non-destructive `scope: "ontology_impact"` revalidation
job for their kind (response `auto_revalidation_job`,
`origin: "ontology_current_declaration"`, `source_declaration_*` provenance,
replay-safe repair; `ontology-impact-` job IDs are reserved for these jobs;
clears and non-current replays do not create jobs; the head is rechecked before
creation under concurrent advances); job execution is explicit or via the
opt-in bounded scheduled runner drain
(`REVALIDATION_EXECUTE_PLANNED_ONTOLOGY_IMPACT=true` /
`revalidation.executePlannedOntologyImpact: true`), which only executes planned
current-head automatic `revalidate` jobs, skips stale/recertify/claim-conflict
jobs, fails closed on invalid current posture, and requires full configured
namespace span under namespace enforcement. It never executes explicit
recertify jobs.
Policy-controlled scheduled automatic recertification is separately opt-in
(`REVALIDATION_AUTO_RECERTIFY` / Helm `revalidation.autoRecertify` / Cloudflare
`REVALIDATION_AUTO_RECERTIFY`, default false, strict boolean, conflicting with
scheduled `mode=recertify`): only policy packages whose digest-verified
`recertification_renewal` metadata has `auto_renew: true` are snapshotted into
one deterministic UTC-day job (`auto-recertify-<YYYY-MM-DD>`, origin/scope
`auto_recertify`, mode `recertify`) with a bounded policy snapshot and digest.
Candidate selection excludes non-certified/unauthorized/recently renewed/
unreviewed/out-of-window/drifted versions unless the policy allows ontology
drift, caps per-policy and overall limits deterministically, preserves each
version's bound policy/ontology through all existing validation/review/trust
gates, leaves lifecycle unchanged on validation or gate failure, records
per-candidate policy/window evidence, and writes governance-event job provenance
(`job_origin`/`job_id`/`job_window_key`/`policy_snapshot_sha256`). The bounded
drain executes only current-window planned jobs with freshly re-verified policy
snapshots (stale/tampered/unreadable snapshots are skipped fail-closed), and
attention readiness surfaces misconfiguration, policy-unreadable, failure, and
budget-saturation warnings when enabled. Policy reads expose normalized
`recertification_renewal` metadata or null; unreadable envelopes fail closed.
The webapp drives the whole path from the queue page and version cards. Queue and
job records are also inspectable read-only via API
(`/v1/recertification/queue`, `/v1/revalidation-jobs`), MCP
(`registry.get_recertification_queue`, `registry.list_revalidation_jobs`,
`registry.get_revalidation_job`), TS/Python SDKs, and CLI
(`registry-operator recertification queue`, `revalidation jobs|job`); missing
jobs fail explicitly and none of these reads writes or executes jobs.

```mermaid
stateDiagram-v2
    [*] --> Draft
    Draft --> Validated: graph/SHACL/ontology checks pass
    Draft --> Rejected: deterministic checks fail
    Validated --> Published: management plane publishes
    Published --> Certified: human and policy certification complete
    Published --> Revoked: evidence of policy or trust failure
    Certified --> Superseded: newer certified publication replaces it
    Certified --> Revoked: later trust failure or incident
    Superseded --> Archived
    Revoked --> Archived
```

## Trust model for skills and agents

### Skill trust

A trusted skill is not only:
- loadable
- discoverable
- documented

It is also:
- semantically typed
- graph-valid
- policy-valid
- provenance-linked
- evidence-carrying
- revocable
- supersedable
- eventually signable and transparency-logged

### Agent trust

A trusted agent is not only:
- an artifact plus a prompt

It is:
- a governed composition of skills, policies, artifacts, and lineage
- a claim-bearing entity whose behavior claims can be inspected and challenged
- a certification target with explicit accountability

## Security posture and threat thinking

This model is trying to reduce several important failure modes:
- false capability claims
- silently changed artifacts
- unverifiable approval history
- missing lineage for sensitive operational agents
- ontology drift causing semantic ambiguity
- policy bypass through informal metadata
- “certified” state without durable evidence
- log tampering after an incident

### Defense strategy

We want multiple independent checks:
- deterministic graph checks
- SHACL and policy packages
- ontology conformance
- LLM semantic review
- human approval
- canonicalization and signatures
- WORM audit trail
- revocation and supersession workflows

No single layer is enough alone. Trust comes from composition.

## Implemented now

### Governed publication base

The project already has:
- logical `SKILL` identities
- immutable `SKILL_VERSION` publication snapshots
- logical `AGENT` identities
- immutable `AGENT_VERSION` publication snapshots
- `TASK` records for lifecycle operations
- publication envelopes with canonical JSON bytes and digests
- RFC 8785 (JCS) canonical JSON serialization with a recorded `canonicalization_algorithm` per publication and legacy fallback for pre-JCS envelopes
- publication envelope references for provenance (upstream versions and OpenLineage), revocation, and supersession
- a certification state machine for skill and agent versions: `draft`, `validated`, `rejected`, `published`, `certified`, `deprecated`, `revoked`, and terminal `archived`
- deterministic draft validation with explicit `rejected` transitions and recorded validation failures
- certification as a first-class state bound to concrete policy and ontology versions, with optional certification expiry
- supersession guards: only trusted (published or certified) snapshots are superseded, never revoked ones
- full agent-version lifecycle parity with skills (drafts, validate, publish, promote, deprecate, certify, revoke, archive) including dependency validation for linked skills
- time-aware manifest-first authoring writes (`POST /v1/time-aware/manifests`, `/commits`, `/retention-roots`, `/refs`, `/tags`, and `/workspaces`): authenticated `time-aware:write`, audited allow/deny, strict bounded bodies, 201 created vs 200 exact idempotent replay, 409 `<RESOURCE>_CREATE_CONFLICT`, edge-aware manifest/commit/retention-root replay, temporal validation on commits/pointers (`TIME_AWARE_TEMPORAL_INVALID`), referenced-target existence checks (`COMMIT_PARENT_NOT_FOUND`, `COMMIT_MANIFEST_NOT_FOUND`, `REF_TARGET_COMMIT_NOT_FOUND`, `TAG_TARGET_COMMIT_NOT_FOUND`, `WORKSPACE_BASE_COMMIT_NOT_FOUND`, `RETENTION_ROOT_COMMIT_NOT_FOUND`, `RETENTION_ROOT_BLOB_NOT_FOUND`), CAS blob persistence for manifest inputs, and v1 pointer/lifecycle history for new refs/workspaces; reads through MCP/SDK/CLI/webapp expose authored records while these create writes remain API-only
- a GC job seam with immutable versioned `GC_JOB_EXECUTION` plan-only history, explicit optimistic replanning, and governed explicit physical blob reclamation (`GET /v1/time-aware/gc-jobs/{jobId}/reclamation-preview`, `POST /v1/time-aware/gc-jobs/{jobId}/reclaim`, `GET /v1/time-aware/gc-jobs/{jobId}/reclamations`; preview digest + confirmation + grace period, global CAS reference and WORM/legal-hold guards, immutable `GC_JOB_RECLAMATION` attempt records, blob tombstone metadata, terminal `reclaimed` state; graph metadata nodes are never deleted; optional per-job approval gate (`reclamation_approval_required` latest-decision mode, `reclamation_approval_quorum: 1..10` distinct-approver quorum, boot-validated named `reclamation_approval_policy_id` snapshotting quorum, or a registered policy-package `reclamation_approval_policy_version` rule snapshotting quorum, signature requirement, allowed signer key refs, and policy digest; per-job `reclamation_approval_require_signatures`; canonical-JCS signed approval evidence (trusted-key signatures or keyless/Fulcio bundles; keyless bundles stored in time-aware CAS and re-verified anchored at the recorded approval time) verified at submission and re-verified on preview/reclaim with allowed-key/identity and distinct-signer enforcement and trusted-key revocation fail-closed behavior; API-only `GC_JOB_RECLAMATION_APPROVAL` decision writes and read-only history with digest/execution-version binding, self-approval/executor separation, stale-approval invalidation on replan/retry, and `GC_RECLAMATION_APPROVAL_REQUIRED` gating); API composition serializes wrapped registry/time-aware graph mutations and CAS puts against guarded reclamation deletion through a shared `GraphWriteGate` (in-process by default; opt-in `WRITE_GATE_LEASE_ENABLED` adds an owner-checked SQL/D1 exclusive lease for cooperating API processes/Worker isolates sharing one database, while direct out-of-band writers/non-transactional storage still require storage-level fencing); read-only preview/history/approval-history parity across MCP, TS/Python SDK, CLI, and webapp `/retention` including preview approval posture, while approval writes and reclamation execution stay API-only)
- policy packages (legacy JSON shape documents and authored W3C SHACL Turtle) registered as versioned, content-addressed artifacts (`POST /v1/policy-packages`) and resolved by `policy_version`, with optional normalized `reclamation_approval` rule metadata (quorum, signed-approval requirement, allowed signer key refs) usable by GC jobs
- multi-layer draft validation: built-in graph-shape rules (authored as W3C SHACL Turtle) plus registered policy shapes, executed as W3C SHACL Core over derived RDF with RE2-governed patterns, with machine-readable violation reports (focus node, result path, constraint component) stored in the CAS and linked via `sg:validatedBy`
- publish-time linkage of registered policy package artifacts via `sg:governedByPolicy` in place of generated placeholders
- dual ontology packages registered as versioned CAS artifacts (`POST /v1/ontology-packages`) in two architecturally separate kinds: `registry_shape` (lifecycle/evidence vocabulary) and `skill_area` (domain capability concepts); optional `supersedes_ontology_version` lineage is stored in the content-addressed package envelope with a forward-only `sg:supersedesOntologyVersion` edge, while internal `ONTOLOGY_PACKAGE_VERSION` claims make per-version allocation atomic without replacing the envelope `ARTIFACT` identity. Reads expose the predecessor and sorted immediate successors; existing package bytes, validation, certification, trust ranking, and publication signatures are not rewritten. Self-supersession, missing/cross-kind predecessors, cycles, and authored-OWL → legacy downgrades are refused. Lineage records package history only: it does not identify a current ontology, follow links during validation, or trigger recertification/drift. Separate operator-approved current declarations (`GET|POST /v1/ontology-current`) maintain immutable CAS declaration history per kind and a single compare-and-swap revision head; reads distinguish undeclared, declared, cleared, and invalid evidence. They never infer currency from package order or lineage, and a new package does not advance the head automatically
- anonymous read-only advisory ontology drift reports (`GET /v1/ontology-drift/{baseOntologyVersion}`) comparing two exact packages or a package to the operator-approved current target: deterministic added/removed concept, label, parent, and disjoint-pair evidence with exact package/semantic digests; no score, gate, write, currency inference, or recertification
- anonymous read-only advisory recertification impact (`GET /v1/recertification/ontology-impact`): assesses lifecycle-`certified` versions by default with opt-in `lifecycle=deprecated|all` for certification-bearing rows (fresh lifecycle rechecked during strict evidence loading), whose atomically recorded current certification-artifact pointer resolves to `sg:certificationEvidence` CAS bytes carrying exact ontology package/canonical-RDF fingerprints, compares the bound ontology of the requested kind (`skill_area` or `registry_shape`) to verified operator-current through the shared drift engine, treats evidence bound to the other kind as a soft `evidence_mismatch`, and returns deterministic exact-evidence rows with de-duplicated reports, post-evaluation current rechecks, and hard candidate/package/report budgets; missing/legacy evidence is counted rather than inferred from historical artifacts, and no validation, recertification, lifecycle, trust, gate, or publication state changes
- anonymous read-only advisory published validation-report impact (`GET /v1/recertification/published-ontology-impact`): for requested `ontology_kind=skill_area|registry_shape` (evidence bound to the other kind reported as a soft mismatch), an operator selects an exact lifecycle-published or lifecycle-deprecated version and validation-report artifact, and the server proves the `sg:validatedBy` link, digest-verified report/policy bytes, built-in graph-shape fingerprint, report conformance/consistency, ontology package tuple, and deterministic canonical RDF before comparing to operator-current or an optional exact `target_ontology_version` preflight target of the requested kind (explicit source, no current-declaration mutation/requirement); no latest-report inference, mutable pointer, or new allocation primitive is involved in the explicit drill-down, and no validation, certification, lifecycle, trust, gate, or publication state changes occur during evaluation
- anonymous read-only advisory corpus-wide latest strict validation-report selection (`GET /v1/recertification/published-ontology-impact/latest`): scans lifecycle-published skill/agent versions only (optional `entity_type`, `limit` 1..200 default 50, `offset` 0..100000), verifies every linked report through the shared strict helper, skips/counts non-strict/legacy/advisory/unreadable artifacts, deterministically selects one report per version by greatest verified `validated_at` then lexicographically greatest artifact URN, and compares it against verified operator-current or an optional explicit target of the requested `ontology_kind` (`skill_area` default or `registry_shape`); responses expose `status` (`complete`/`truncated`/`concurrent_modification`/`not_evaluated`), explicit `truncation {reason,budget,observed}`, per-version `aligned`/`drift_detected`/`evidence_mismatch`/`ontology_unreadable` assessments with `candidate_reports`/`skipped_reports`/`drift_ref`, global counts, and deterministic unpaginated `selection_sha256`; bounded budgets (500 versions, 2,000 candidate report links, 100 distinct ontology versions, 16 MiB verification bytes, 1 MiB drift-report bytes, 10 seconds) and optimistic scope/target rechecks (up to three attempts) fail closed with no partial latest claims and no mixed snapshot; best-effort consistency guards do not bound out-of-band writers; never uses mutable report pointers, never infers current ontology, and performs no validation, certification, recertification, lifecycle, trust, gate, or write action
- operator attention inbox (`GET /v1/attention`): read-only, fail-soft per-category aggregate that includes an `ontology` category over operator-current declarations (invalid current critical; undeclared/cleared `skill_area` current warning; `registry_shape` undeclared/cleared silent), for each declared `skill_area` and/or `registry_shape` current that kind's certified ontology impact rows (`evidence_mismatch` critical, `drift_detected`/`ontology_unreadable` warning, kind-labeled truncation info, and fail-closed `ontology_impact_not_evaluated`/per-kind `ontology_impact_unavailable` warnings; legal evidence from the other declared kind is omitted before pagination and totals rather than surfaced as a cross-kind mismatch even when aligned, and duplicate unreadable rows are emitted once), and — for each declared `skill_area` and/or `registry_shape` current — a per-kind bounded deterministic scan of strict `shacl-v1` validation reports linked to lifecycle-published versions (`evidence_mismatch` critical; `drift_detected`/`ontology_unreadable` warning; kind-labeled truncation, not-evaluated, and unavailable warnings; every strict linked report evaluated exactly, never a single inferred latest report, with per-kind 500-version/500-candidate/100-distinct-ontology/16 MiB byte/1 MiB drift-report budgets; legal evidence bound to the other declared kind hidden rather than surfaced as a cross-kind mismatch, and duplicate unreadable rows emitted once; legacy/advisory/invalid reports skipped); nothing is written, gated, or recertified
- ontology validation of version `capability_claims`: claims must bind to known skill-area concepts, disjoint concept combinations fail (normalized-closure-propagated across subclasses, equivalences, complement/union/intersection consequences and union-constraint interactions, with the disjoint ancestor pair as evidence), and unmapped claims are recorded as de facto vocabulary candidates in the validation report
- certification bound to registered ontology packages: certify with an unregistered `ontology_version` fails with `ONTOLOGY_PACKAGE_NOT_FOUND`
- read-only threat-intel advisory record inspection (`GET /v1/advisories`, `/v1/advisories/{advisoryId}`) is exposed through MCP `registry.list_advisories`/`registry.get_advisory`, TS/Python SDK `listAdvisories`/`list_advisories` and `getAdvisory`/`get_advisory`, CLI `registry-operator advisories list [--limit <n>] [--offset >=0]` / `advisories get --advisory-id <id>`, and the anonymous read-only webapp page `/advisories` (missing advisories fail with `ADVISORY_NOT_FOUND`; no ingest/enforce writes from these surfaces)
- read-only policy and ontology package inspection (`GET /v1/policy-packages`, `/v1/policy-packages/{policyVersion}`, `/v1/ontology-packages`, `/v1/ontology-packages/{ontologyVersion}`) is exposed through MCP `registry.list_policy_packages`/`registry.get_policy_package`/`registry.list_ontology_packages`/`registry.get_ontology_package`, TS/Python SDK (`listPolicyPackages`/`list_policy_packages`, `getPolicyPackage`/`get_policy_package`, `listOntologyPackages`/`list_ontology_packages`, `getOntologyPackage`/`get_ontology_package`), CLI `registry-operator policy-packages list|get --policy-version <version>` and `ontology-packages list|get --ontology-version <version>`, and the anonymous read-only webapp page `/packages` (local query validation; no package writes, gate execution, currency inference, or recertification); dry-run policy simulation (`POST /v1/policy-packages/{policyVersion}/simulate` with zero lifecycle side effects) is exposed through MCP `registry.simulate_policy_package`, TS/Python SDK (`simulatePolicyPackage`/`simulate_policy_package`), and CLI `registry-operator policy-packages simulate --policy-version <version> --publication-urn <urn> ... --api-token <token>`; missing packages fail with `POLICY_PACKAGE_NOT_FOUND`/`ONTOLOGY_PACKAGE_NOT_FOUND`, package creation remains API-only, and none of these surfaces executes gates, infers current ontology, triggers recertification, or records validation/lifecycle evidence
- read-only de facto vocabulary inspection (`GET /v1/de-facto-terms` and `GET /v1/de-facto-terms/analysis`, with typed OpenAPI outputs) is exposed through MCP `registry.list_de_facto_terms`/`registry.get_de_facto_terms_analysis`, TS/Python SDK (`listDeFactoTerms`/`list_de_facto_terms`, `getDeFactoTermsAnalysis`/`get_de_facto_terms_analysis`), CLI `registry-operator de-facto-terms list [--status candidate|promoted|rejected]` / `de-facto-terms analysis [--ontology-version <version>] [--origin ...] [--since <iso>] [--until <iso>] [--window-days 1..365]`, and the anonymous read-only webapp page `/de-facto-terms` (local `status`/`ontology_version`/`origin`/`since`/`until`/`window_days` validation with 400 and no API call on invalid input; fail-soft sections); optional filters narrow the reads, and none of these reads records candidates, reviews or promotes terms, mutates ontologies, or writes state
- bounded runtime de facto observation feed (`POST /v1/de-facto-terms/observations`, authenticated, audited, `de-facto:write`): strict allowlisted batches of 1..50 canonical term observations with bounded sources/ontology versions/observed_at clamped into the retention window, pseudonymous SHA-256 principal attribution (no tokens/emails/display names/raw prompts/descriptions), optional per-actor `request_id` idempotency (identical replay 200, changed 409), bounded per-term daily aggregate nodes and singleton state excluded from public graph subgraphs, explicit dropped counts under deployment term/principal/retention/rate caps, and additive merge into `GET /v1/de-facto-terms/analysis` (`runtime_observations`, `filters`, per-term runtime totals/sources/first-last/privacy-bucketed distinct principals) with `origin`/`since`/`until`/`window_days` filters; new observed terms become reviewable `DEFACTO_TERM` candidates with `origin: runtime_observation`, but nothing mutates ontologies, auto-promotes, changes trust ranking/gates, or exposes raw runtime content; MCP/webapp/CLI/SDK remain read-only for this feed
- read-only usage signal and reliability feedback inspection (`GET /v1/usage-signals` and `GET /v1/usage-feedback`) is exposed through MCP `registry.get_usage_signal`/`registry.get_usage_feedback`, TS/Python SDK (`getUsageSignal`/`get_usage_signal`, `getUsageFeedback`/`get_usage_feedback`), and CLI `registry-operator usage-signals get (--publication-urn <urn>|--artifact-sha256 <hex>)` / `usage-feedback get --publication-urn <urn> [--window-days 30|90]`; usage signals require exactly one target and return aggregate counts/timestamps only, feedback summaries require an exact version and fail with `USAGE_FEEDBACK_PUBLICATION_NOT_FOUND` when missing, and none of these reads writes state or affects trust ranking, freshness, gates, or recertification
- read-only publication gate hints (`GET /v1/skills/{skillKey}/versions/{version}/gate-hints` and `GET /v1/agents/{agentKey}/versions/{version}/gate-hints`) are exposed through MCP `registry.get_skill_gate_hints`/`registry.get_agent_gate_hints`, TS/Python SDK (`getSkillGateHints`/`get_skill_gate_hints`, `getAgentGateHints`/`get_agent_gate_hints`), and CLI `registry-operator gate-hints get (--skill <key>|--agent <key>) --version <n>`; the non-throwing mirror reports bound-policy gate applicability/satisfaction/reasons and `would_publish`/`would_certify`, missing versions fail with `SKILL_VERSION_NOT_FOUND`/`AGENT_VERSION_NOT_FOUND`, and none of these reads publishes, certifies, executes gates, or writes state
- read-only pending review queue inspection (`GET /v1/reviews/pending`, typed OpenAPI output) is exposed through MCP `registry.list_pending_reviews`, TS/Python SDK (`listPendingReviews`/`list_pending_reviews`), and CLI `registry-operator reviews pending`; the queue lists validated/published versions whose `review_status` is not approved, sorted by publication URN, and none of these reads decides reviews, changes lifecycle state, evaluates gates, or writes
- read-only task lineage inspection (`GET /v1/tasks`, `/v1/tasks/{taskUrn}`) is exposed through MCP `registry.list_tasks`/`registry.get_task`, TS/Python SDK `listTasks`/`list_tasks` and `getTask`/`get_task`, and CLI `registry-operator tasks list|get --task-urn <urn>` (list rows are lean, detail rows include actors/roles and used evidence; missing tasks fail with `TASK_NOT_FOUND`; no writes)
- PROV-O provenance modeling: lifecycle TASK records act as `prov:Activity`, version/artifact nodes as `prov:Entity`, and `PROV_AGENT` nodes as `prov:Agent`; `prov:wasDerivedFrom` links each snapshot to its prior snapshot, `prov:wasGeneratedBy` links snapshots to activities, `prov:used` links activities to policy/ontology packages and reports, `prov:wasAssociatedWith` links activities to authors and approvers with roles, and the canonical export additionally projects version lineage — `prov:wasRevisionOf` between versions of the same logical entity, `prov:specializationOf` from each version to its logical entity URN — qualified associations (`prov:qualifiedAssociation` to `prov:Association` nodes with `prov:agent`/`prov:hadRole`) and revocation invalidation (`prov:wasInvalidatedBy` to the completed revoke activity)
- provenance traversal and audit replay over the PROV graph at `GET /v1/skills/:key/versions/:v/provenance` and `GET /v1/agents/:key/versions/:v/provenance`, plus the read-only `registry.get_provenance` MCP tool
- bounded read-only graph subgraph projection (`GET /v1/graph/subgraph?root_urn=...&depth=1..5`, default depth 3): shared registry-core deterministic sorted node/edge projection rooted at one URN, excluding operator-only webhook configuration/delivery, usage-feedback, runtime de facto observation aggregate/state entities, and TUF client-state custody entities and relation edges; exposed read-only via MCP `registry.get_graph_subgraph` (missing or operator-only roots fail with `GRAPH_ROOT_NOT_FOUND`), TS/Python SDK `getGraphSubgraph`/`get_graph_subgraph`, and CLI `registry-operator graph subgraph --root-urn <urn> [--depth 1..5]` (no writes)
- authenticated read-only signed-webhook inspection (`GET /v1/webhook-subscriptions`, `/v1/webhook-subscriptions/{subscription_id}`, `/v1/webhook-subscriptions/{subscription_id}/deliveries`) exposed through TS/Python SDK (`listWebhookSubscriptions`/`list_webhook_subscriptions`, `getWebhookSubscription`/`get_webhook_subscription`, `listWebhookDeliveries`/`list_webhook_deliveries`), CLI `registry-operator webhooks list|get|deliveries --api-token <token>`, and the authenticated read-only webapp page `/webhooks` (GET-only; missing subscriptions fail with `WEBHOOK_SUBSCRIPTION_NOT_FOUND`; no signing secret returned, no mutations, and MCP remains without webhook tools)
- canonical provenance export: the read view projects to a deterministic PROV-O graph canonicalized with RDFC-1.0 — the canonical N-Quads are stored as a content-addressed artifact and every provenance response carries `evidence.canonical_rdf_sha256` + `canonical_rdf_artifact_urn`; `?format=jsonld` serves the same triple list as JSON-LD
- detached provenance signatures (`POST .../provenance/signatures`, trusted keys or prepared keyless bundles): attached fail-closed over the current canonical export (stale digests rejected), re-verified on every read with `valid` / `invalid` / `stale` verdicts — `stale` marks signatures made before the trail grew, with the signed export still retrievable at its digest — plus `all_provenance_signatures_verified` and `current_provenance_signed` aggregates; keyless signing uses a prepare-then-attach seam (`POST .../provenance/prepare-signature` pins the export digest; the bundle is verified over exactly the pinned bytes with live-clock certificate validity, and attach fail-closes with `*_PROVENANCE_SIGNATURE_PREPARED_STALE` if the trail grew since prepare), with read-time keyless re-verification anchored at the registry-witnessed attach time; verification is reproducible locally via `registry-operator verify provenance` and the SDK's `verifyProvenanceSignature` (keyless bundle verdicts are server-side; clients reproduce them from the served `keyless` block plus a local digest re-hash), and `registry-operator sign provenance-keyless` runs the CI flow
- validation reports as standardized RDF evidence: each `validation_report` artifact additionally carries a `sh:ValidationReport` JSON-LD representation (SHACL result vocabulary 1:1; layer metadata as `urn:sg:` literals) with its own RDFC-1.0 canonical digest and content-addressed artifact
- canonical governance event JSON (RFC 8785 JCS) and SHA-256 digests for every lifecycle operation, stored as immutable CAS artifacts (WORM-friendly evidence retention)
- read-only governance event feed inspection (`GET /v1/events`) exposed through MCP `registry.list_events`, TS/Python SDK `listEvents`/`list_events`, anonymous CLI `registry-operator events list [--event-type <type>] [--publication-urn <urn>] [--logical-key <key>] [--since <iso>] [--until <iso>] [--after-position >=0] [--limit 1..200]`, and the anonymous read-only webapp page `/events`: newest-first with exact event/publication/logical-key filters and inclusive `since`/`until` bounds, or ascending with the exclusive `after_position` cursor (`since`/`until` apply to newest-first reads only) and `limit` 1..200; the `/v1/events/stream` SSE feed remains API-only and none of these reads writes state
- an internal append-only Merkle log over governance events with RFC 6962 inclusion-proof generation, log state inspection, and verifier replay (`/v1/governance-log`, `/v1/governance-log/proofs/:i`, `/v1/governance-log/replay`), exposed read-only via typed OpenAPI/SDK reads (`getGovernanceLogProof`/`get_governance_log_proof`, `replayGovernanceLog`/`replay_governance_log`), MCP (`registry.get_governance_log`, `registry.get_governance_log_proof`, `registry.get_governance_log_replay`), CLI (`registry-operator governance-log state|proof --leaf-index <n>|replay`), and the anonymous read-only webapp page `/governance-log` (local leaf-index validation, no append/write controls); missing leaves fail with `GOVERNANCE_LOG_LEAF_NOT_FOUND` and these reads never write
- cross-log anchoring comparison against the companion transparency log (`GET /v1/governance-log/transparency-comparison`): every internal governance event (position + event artifact urn) must be anchored by a companion append-intent record with companion leaf hashes re-derived from served record bytes — read-only, `consistent`/`companion_empty`/`divergent`; exposed read-only via MCP `registry.get_governance_transparency_comparison`, TS/Python SDK `getGovernanceTransparencyComparison`/`get_governance_transparency_comparison`, CLI `registry-operator transparency comparison`, and the anonymous read-only webapp page `/transparency`
- governance-event digests staged through the Tessera sidecar for all lifecycle operations when configured
- semantic compiler ingestion: markdown skill files (frontmatter subset plus heading/bullet extraction) and JSON tool manifests are normalized into typed proposals (capability claims, interfaces, constraints) at `POST /v1/compile/skill`, with optional draft creation
- advisory LLM semantic validation with a model-agnostic port (deterministic heuristic default; generic HTTP JSON seam; OpenAI-compatible Chat Completions backend with sanitized responses and heuristic fallback on any failure), emitting scorecard/prompt/confidence evidence artifacts via `sg:validatedBy`
- human review workflow: review decisions as first-class `review_evidence` artifacts via `sg:reviewedBy`, policy-driven review gating at publish/certify, and a pending-review queue
- de facto vocabulary workflow: unmapped claims are recorded as first-class `DEFACTO_TERM` candidates at validation time, runtime vocabulary demand can be recorded through the API-only bounded privacy-preserving observation feed (`POST /v1/de-facto-terms/observations`, `de-facto:write`; pseudonymous principal references, allowlisted fields, retention/cardinality/rate caps, explicit dropped counts, idempotent `request_id`), listed via `GET /v1/de-facto-terms`, and promoted only through human review (`POST /v1/de-facto-terms/:term/review`) which appends the concept to a NEW normative ontology package version — source packages stay immutable; a read-only corpus analysis (`GET /v1/de-facto-terms/analysis[?ontology_version][&origin=...][&since=...][&until=...][&window_days=...]`) additionally classifies every capability claim across skill/agent version snapshots as bound/unbound with occurrence and drift stats and merges additive privacy-bucketed runtime observation summaries (no automatic ontology mutation or promotion); promotion defaults to the source's authoring format (legacy JSON sources produce a legacy JSON version; authored-OWL sources produce a NEW authored-OWL version with existing class IRIs preserved, the promoted term published under `urn:sg:concept:{id}` through a deterministic writer whose round-trip guard refuses terms the subset cannot represent), and a one-way cross-format conversion (legacy JSON → authored OWL via `target_ontology_format`) lets organizations graduate to authored OWL — the reverse direction is refused so class IRIs are never silently dropped
- trusted `PUBLIC_KEY` records backed by CAS-stored PEM bytes
- trusted `TRANSPARENCY_LOG` identities with explicit checkpoint-verifier key references
- trusted witness identities attached to transparency logs
- detached signature records linked to publication snapshots
- verification endpoints that recompute envelope digests, resolve trusted public keys, and verify detached signatures cryptographically
- frozen publication envelope artifacts with CAS digest verification on read (warn by default, `enforce` opt-in)
- per-artifact WORM reporting for S3 Object Lock buckets (`GET /v1/artifacts/{sha256}/retention`): mode, retention window, and legal hold as enforced by the storage layer, read-only and explicit live-drift reporting; exposed read-only via MCP `registry.get_artifact_retention` (by `sha256` or `artifact_urn`), TS/Python SDK `getArtifactRetention`/`get_artifact_retention`, and CLI `registry-operator artifact retention (--sha256 <hex>|--artifact-urn <urn>)` (no writes)
- read-only artifact bytes inspection via the anonymous webapp page `/artifacts` over `GET /v1/artifacts/{sha256}`: streams the response while hashing (only the first 64 KiB retained) and verifies locally against the required `Content-Digest` header and the requested SHA-256 before rendering metadata and an escaped, capped text preview (binary/empty states included); GET-only with local `sha256`/`artifact_urn` validation; each fetch records the API's best-effort aggregate `artifact_fetch` usage signal, the artifact itself is never modified, and no upload/delete or retention controls exist
- DSSE/in-toto attestations as first-class evidence: PAE-verified signatures against trusted `PUBLIC_KEY` roots, recorded predicate types, subject binding to publication artifacts, CAS-stored records linked `sg:attestedBy`, and aggregate verdicts in publication verification; exposed read-only via MCP `registry.get_attestations` and the anonymous read-only webapp page `/attestations` (exact skill/agent version lookup, verification flags recorded by the registry at attach time, local validation, no attach/verify/write controls)
- generated governance artifacts for policy, validation, and certification evidence
- explicit skill revocation and supersession states
- transparency-log references and inclusion-proof references attached to trust evidence records
- artifact-backed inclusion-proof payloads that are validated structurally against envelope and signature evidence
- public-key revocation and supersession states with an enforced rotation policy: registration validates algorithm-vs-material and window ordering; rotation requires new key material, refuses self-supersession and superseding revoked keys, closes the old window at the rotation instant, and records immutable `key_rotation_evidence` CAS artifacts; signature attach requires a currently-trusted in-window key while re-verification resolves keys at the recorded signing time (superseded/expired keys verify historically, revocation stops verification everywhere immediately); `GET /v1/public-keys/trust-root-posture` reports the attention list (expiring/expired/revoked/superseded-without-live-successor), exposed read-only via MCP `registry.get_trust_root_posture`, TS/Python SDK `getTrustRootPosture`/`get_trust_root_posture`, CLI `registry-operator trust-root posture [--expiring-within-days 1..365]`, and the anonymous read-only webapp page `/trust-roots`; `GET /v1/public-keys` and `GET /v1/public-keys/{keyRef}` expose paginated trusted-key summaries and exact-reference details (linked artifact references; missing keys fail with `PUBLIC_KEY_NOT_FOUND`), exposed read-only via MCP `registry.list_public_keys`/`registry.get_public_key`, TS/Python SDK `listPublicKeys`/`list_public_keys` and `getPublicKey`/`get_public_key`, CLI `registry-operator trust-root keys|key`, and the anonymous read-only webapp page `/public-keys` (local query validation, no writes, rotation, or revocation)
- opt-in Signet TUF-style root/targets metadata (`signet-root-targets-v1`): Ed25519/Ed448/ECDSA P-256 (legacy Signet-profile only; excluded from external-updater compatibility)/P-384/RSA-PSS SHA-256/Signet-native ML-DSA-44/65/87/TAP21 ml-dsa-44/65/87/1 threshold roles with PQC-required threshold enforcement by default (`TUF_REQUIRE_PQC`/`requirePqc`/`require_pqc` default true; explicit classical opt-outs false or CLI `--allow-classical`; valid ML-DSA (FIPS 204) signatures alone must meet every role threshold, including old-root rotation), optional paired snapshot/timestamp roles with root→targets→snapshot→timestamp chain enforcement for target reads/verification and offline SDK/CLI chain verification, an optional root-authorized `mirrors` role (legacy `roles.mirrors` or signed standard-compatible `signet.mirrors_role` extension, exactly one) with root-bound signed mirrors metadata (bounded mirror entries; `mirrors_valid` posture; root rotation invalidates until reissued; offline mirrors metadata verification and candidate selection, bounded single-resource mirror fetch, bounded verified root update, bounded verified metadata bundle sync, bounded verified target fetch, bounded multi-target verified fetch and atomic directory installation, bounded client refresh across root rotation (including reachable multi-root chains with per-root reissued mirrors), bounded target install inventory, bounded read-only installed-target verification, bounded explicit-target installed-target pruning, bounded read-only installed-directory reconciliation scanning (bounded recursive walk into recorded/container directories with contained nested-path checks), explicit unrecorded regular-file pruning (canonical target paths including nested targets with parent revalidation), explicit unrecorded entry pruning (regular files, symlinks, empty directories, and opt-in explicit non-empty directories/special files including non-target-grammar names), nested target installation/verification/pruning with journaled parent directories, and bounded local client state persistence included), optional consistent-snapshot repository layout (`consistent_snapshot`; version-prefixed metadata including timestamp copies and `mirrors.json`, hash-prefixed target basenames in canonical parent directories, no downgrade), canonical multi-segment target paths (`tuf-path-v2`: 1..16 safe relative segments, total at most 512 ASCII characters; shared vectors in `security/tuf-path-vectors/vectors.json`), bounded delegated targets (delegation keys/thresholds, segment-aware `*`/`?`/`**` path-glob or path-hash-prefix scopes, nesting/cycle/depth bounds, terminating delegation order, exact snapshot role-set bindings, and offline delegated verification with optional previous-delegated version progression, plus standalone offline snapshot/timestamp verification with optional binding/progression checks), out-of-band digest-pinned bootstrap, immutable version claims, dual-threshold root rotation, expiry and monotonic-version checks, automatic terminal revocation of target publications no longer selected by TUF pre-order resolution after targets/delegated updates (remaining resolvable bindings preserved; durable pending revocation intents; lifecycle revoke scope + namespace authority required before acceptance), and exact frozen-publication target binding; exposed read-only via MCP tools, TS/Python SDK reads, CLI inspection commands, and the anonymous webapp page `/tuf` (local validation, fail-closed `Content-Digest` verification on raw reads); bounded client refresh across root rotation (including reachable multi-root chains with per-root reissued mirrors) (`refreshTufClient`/`refresh_tuf_client`, `registry-operator tuf refresh`) and bounded client update orchestration (`updateTufClient`/`update_tuf_client`, `registry-operator tuf update`; refresh + verified target batch reusing refreshed metadata + install-state merge under one shared timeout) are delivered; opt-in external signer seam and bounded online timestamp renewal (`POST /v1/tuf/repositories/{id}/timestamp/renew`, strict `signet-tuf-signer-v1` bounds, untrusted signer output verified against trusted root keys/threshold/PQC, bounded expiry/fresh-skip/deterministic replay, disabled-default Helm/Cloudflare schedulers, read-only status expiry posture, loopback dev-only signer helper, no private key custody in registry) are delivered; standard external-updater compatibility is implemented with a separate Ed25519 four-role fixture using `signet.mirrors_role` extended mirrors authorization verified by the real `python-tuf 7.0.1` and `go-tuf/v2 v2.6.0` updaters, a P-384/RSA-PSS standard-canonical PEM-key fixture, and a TAP21 ML-DSA (`ml-dsa`, `ml-dsa-44/1`/`ml-dsa-65/1`/`ml-dsa-87/1`) fixture verified by `python-tuf 7.0.1` (ECDSA P-256 intentionally excluded), dual JCS/securesystemslib canonical JSON signature and key-ID verification, literal multi-segment repository-layout target URLs, and read-only `status.external_updater` compatibility posture/blockers, while a complete install/update protocol beyond bounded refresh + target-batch update orchestration, online signing of roles beyond timestamp, built-in production key custody/automatic rotation, and full external-updater feature parity beyond those fixtures (external mirrors-metadata consumption, Ed448/Signet-native ML-DSA external key formats, arbitrary profiles) remain follow-up; persisted local client state can be re-authenticated offline against a pinned root via `verifyTufClientState`/`verify_tuf_client_state` and CLI `verify tuf-client-state` and stored through authenticated owner-scoped client-state custody (`GET|PUT|DELETE /v1/tuf-client-state/{repositoryId}` plus SDK methods and CLI `tuf client-state get|put|clear` / `--remote-state` on sync/fetch/refresh; snapshot bytes live in the shared public-by-digest CAS so custody is not secret storage)
- checkpoint history with consistency-proof validation for append-only log evolution, plus read-time historical `checkpoint_chain` analysis in the verification response (body bindings, per-checkpoint signatures, adjacent same-size root checks, and CAS consistency-proof re-verification for growth links; statuses `verified`/`empty`/`missing_checkpoint_key`/`checkpoint_invalid`/`consistency_failure`, read-only and not changing `verification_status`)
- read-time observation provenance and split-view forensics in the verification response (`observation_provenance` per source with counts/tree sizes/latest root/channels/observers/relay hop bound/conflict/equivocation/regression flags, and `split_view` summary with status `no_evidence`/`consistent`/`conflicting_roots`/`source_regression`/`disagreement_detected`, conflicting/equivocating/regressing sources, witness equivocation IDs, and disagreement kinds; read-only and derived deterministically from registered checkpoints and observations)
- transparency-log revocation is API-only (`POST /v1/transparency-logs/{logId}/revoke`): idempotent `revoked_at`/`revoked_by`/`revoked_reason` metadata is exposed on log summaries/details, verification fails closed with `log_revoked` (or `log_untrusted` when the log is not currently trusted or outside its validity window), taking precedence over checkpoint/chain/witness verdicts, and re-creation plus witness/checkpoint/observation/gossip writes are rejected with `TRANSPARENCY_LOG_REVOKED`/`TRANSPARENCY_LOG_UNTRUSTED`
- witness quorum checks over checkpoint attestations and verified note cosignatures for first multi-party trust; witness independence is enforced per log — one key material per party (`TRANSPARENCY_WITNESS_DUPLICATE_KEY` on duplicate attachment), with distinct-witness quorum counting in checkpoint details and verification, counts re-evaluated against current witness/key trust (revocation/expiry/invalid key stops counting), unattached witness attestations ignored, and the same key allowed across different logs; API-only witness revocation (`POST /v1/transparency-logs/{logId}/witnesses/{witnessId}/revoke`) marks a witness identity `revoked` globally and immediately (idempotent, `TRANSPARENCY_WITNESS_REVOKED` on reattachment, `TRANSPARENCY_WITNESS_NOT_FOUND` for missing/unattached witnesses, revocation metadata exposed on witness reads) and gossip requires currently-trusted attached source/target/relay witnesses
- cross-log witness coverage reporting (`GET /v1/transparency-logs/witness/coverage`): per-witness checkpoints witnessed from cryptographic evidence per log, last-witnessed recency, and cross-log totals — read-only; advisory, deterministic trust scoring is opt-in (`?include_scoring=true`) with transparent components (breadth, participation, data-relative recency), weights, and evidence, and nothing in validation/quorum/gating reads it; exposed read-only via MCP `registry.get_witness_coverage`, TS/Python SDK `getWitnessCoverage`/`get_witness_coverage`, CLI `registry-operator transparency coverage [--include-scoring]`, and the anonymous read-only webapp page `/transparency`; individual logs are inspectable read-only through MCP `registry.list_transparency_logs` / `registry.get_transparency_log` / `registry.get_transparency_log_verification` / `registry.get_transparency_log_timeline`, CLI `registry-operator transparency logs|log|log-verification|log-timeline`, and the anonymous read-only webapp page `/transparency` (missing logs fail with `TRANSPARENCY_LOG_NOT_FOUND`)
- externally observed checkpoints and disagreement surfaces for first split-view detection
- a minimal signed-note checkpoint ingestion seam that preserves raw note bytes while normalizing the checkpoint for verification; key-identity binding is fail-closed — notes for Ed25519 trusted keys must carry the transparency-dev spec key hash (bigendian32(SHA256(origin + "\n" + 0x01||pubkey))[:4]) and reconciliation accepts a spec verifier key (`<name>+<hash8hex>+<base64>`) as the alternative to the legacy PEM

### Write authority and audit

Current authority boundary:
- `service/api` is the management plane
- `service/mcp` is read-only and agent-facing

Current write protections:
- write routes are authenticated
- write denials are audited
- successful lifecycle operations are audited
- opt-in writer-isolated namespaces (`REGISTRY_NAMESPACE_ENFORCEMENT=true`)
  cover the complete skill/agent/compile/publication-attestation write plane.
  Logical roots use an atomic graph-store allocation path. Membership is additive to
  existing write auth/scopes, lives on logical `SKILL`/`AGENT` roots outside
  signed version properties, and defaults legacy records/API keys to `global`.
  Public catalog reads remain anonymous; this is not private-read tenancy.
  See `docs/namespaces.md` for grants, header behavior, and explicit non-goals.

### Metadata and bytes are separated

Current storage model:
- metadata and relationships live in the graph backend
- artifact bytes live in the content-addressed object store

Current local default:
- metadata: persistent local `json_file` graph state (the API default);
  Fuseki-backed `sparql` is the optional inspection/live-validation backend
  and the chart-deployment default
- bytes: filesystem CAS

### Trust signals are visible

Current trust signals are visible through:
- `service/api`
- `service/mcp`
- `service/webapp/knowledge-manager`
- the graph explorer and Fuseki query pack

Examples:
- active version
- publication status
- certification fields
- governance artifacts
- linked implementation artifacts
- publication envelope digests

## Not implemented yet, but intentionally planned

These are target-state capabilities, not current claims:
- full OWL expressivity beyond the bounded class/property/vocabulary/data profiles (`docs/owl-profiles.md`: v1, v2 class expressions, v3 local immutable imports, v4 object properties/simple some-all restrictions, v5 bounded SKOS mapping, v6 imported IRI resolution/equivalentProperty, v7 bounded nested expressions, v8 bounded property characteristics/`owl:inverseOf`, v9 bounded property disjointness/chains, v10 bounded object cardinality/`owl:hasSelf`, and v11 bounded data properties/data restrictions with canonical RDFC-1.0 projection, writer/promotion support, and explicit refusal codes are implemented; property key axioms, annotation properties, datatypes outside the bounded four-type data fragment, data-property object-only axioms, object `owl:hasValue`, individuals, unbounded SKOS semantics, nested expressions beyond v7 bounds, and incomplete role interactions outside the bounded v8/v9/v10/v11 rules remain explicitly refused at registration)
- no remaining bounded SHACL 1.2 node-expression operators beyond the delivered matrix (`sh:this`/constants, sg `sh:path`, `sh:union`/`sh:intersection`, `sh:filterShape`/`sh:nodes`, `sh:SPARQLFunction` calls, `shnex:` operators, custom named/list parameter functions, constant list expressions, `sh:nodeByExpression`, and the deterministic safe built-in `sparql:` list-parameter subset are implemented per `docs/shacl-node-expression-compatibility.md`); `sparql:regex`/`replace` (RE2 owns regex), nondeterministic `sparql:now`/`rand`/`uuid`/`struuid`/`bnode`, and RDF 1.2 triple-term/base-direction functions are intentionally refused for deterministic governance, and `sh:js` is a permanent governance-policy non-feature with structured refusal `SHACL_JS_UNSUPPORTED`; AF execution intentionally stays out-of-process — the in-process engine question is settled in `docs/shacl-af-in-process-design.md`
- complete TUF repository behavior beyond the delivered Signet root/targets profile (a complete install/update protocol beyond bounded refresh + target-batch update orchestration, online signing of roles beyond timestamp, built-in production key custody/automatic rotation, and full external-updater feature parity beyond the Ed25519/P-384/RSA-PSS/TAP21 ML-DSA fixtures/conformance (python-tuf and go-tuf/v2); bounded offline re-authentication of persisted local client state and authenticated owner-scoped custody are delivered via `verifyTufClientState`/`verify_tuf_client_state`, `GET|PUT|DELETE /v1/tuf-client-state/{repositoryId}`, and SDK methods; bounded single-resource mirror fetch, bounded verified root update, bounded client refresh across root rotation (including reachable multi-root chains with per-root reissued mirrors), verified metadata bundle sync, verified target fetch, bounded multi-target verified fetch/atomic directory installation, bounded target install inventory, bounded read-only installed-target verification, bounded explicit-target installed-target pruning, bounded read-only installed-directory reconciliation scanning, explicit unrecorded regular-file pruning, explicit unrecorded entry pruning (regular files, symlinks, empty directories, and opt-in explicit non-empty directories/special files including non-target-grammar names), and bounded local client state persistence are delivered)
- richer historical consistency analysis beyond the registered checkpoint lineage (the verification response now re-verifies registered checkpoint bodies, signatures, adjacent roots, and linked consistency-proof artifacts as `checkpoint_chain`)
- scheduled gossip to a broader external monitor network beyond configured peers
- split-view forensics and checkpoint-source provenance over a broader observation network beyond the delivered per-log registered-evidence analysis
- automatic ontology-certification renewal (opt-in `mode: recertify` remains explicit) beyond the delivered advisory drift and exact-certification impact reports, exact `required_ontology_version` certification gate, immutable supersession lineage, operator-approved current declarations, automatic creation of a planned non-destructive revalidation job on accepted current-head declarations, and opt-in bounded scheduled draining of those current-head automatic `revalidate` jobs

Implemented since this list was first written (kept here as a record, not as gaps):
- richer PROV-O coverage: JSON-LD export (`?format=jsonld`) and canonical-RDF detached signatures over provenance graphs (`POST .../provenance/signatures`)
- transparency-log inclusion-proof validation against the companion log (`POST /v1/transparency-logs/reconcile`, per-intent CAS evidence) and the internal-log cross-check (`GET /v1/governance-log/transparency-comparison`)
- signed-note / checkpoint ecosystem compatibility: spec note verification, waxing-style witness cosignatures with distinct-witness quorum, current-trust re-resolution, and key-independence enforcement, immediate API-only witness revocation with revocation metadata on reads, and the C2SP tlog-tiles read API (fixture-verified against transparency-dev's layout packages)
- key-rotation policy enforcement: algorithm/window validation, rotation preconditions + evidence, two-phase signature trust (attach-now vs verify-at-signing-time; revocation immediate everywhere), and the trust-root-posture report
- external witness gossip transport and bounded witness policy: the sidecar's gossip dialer fetches configured peer logs' tlog-tiles checkpoints (plus optional bounded monitor peer-directory discovery via `TESSERA_GOSSIP_PEER_DIRECTORY_URL`, signed `signet-peer-directory-v1` directories with detached Ed25519/ECDSA P-256 verification, sequence/expiry/HTTPS/private-literal URL/redirect/bounds enforcement and local `token_ref` resolution, and opt-in API-only signed registry peer announcements with monotonic per-log sequences persisted as CAS/graph evidence and read-only listing endpoints) and submits them as peer observations (registry verifies checkpoints/cosignatures fail-closed; opt-in via `TESSERA_GOSSIP_PEERS` / chart `witnessGossip.enabled`); API-only versioned witness policies (`POST|GET /v1/transparency-logs/{logId}/witness-policy`, CAS + `TRANSPARENCY_WITNESS_POLICY` records, monotonic versions, bounded required quorum/allowed witness ids/allowed key algorithms/max checkpoint age) evaluate additively in verification (`witness_policy` block, `witness_policy_unmet` fail-closed status) without relaxing built-in trust/revocation/distinctness/quorum checks; optional disabled-default sidecar witness-agent mode submits detached witness attestations and/or signed-note witness cosignatures from operator-secret env key refs (never graph/CAS) after requiring its own attached/trusted/key-resolved witness check, verifying registry verification output and active policy exclusions, confirming witness evidence acceptance before success, with bounded logs/submissions, optional configured witness-to-witness gossip events (`source_channel: "witness_agent"`) whose target attachment/trust is enforced by the registry (direct/relayed gossip events deterministically idempotent per delivery tuple with atomic insertion), same-body checkpoint resubmission preservation of prior signed-note cosignature lines and valid detached attestations (reusing immutable evidence artifacts; exact identical replay idempotent), quorum-drift detection across tree-size growth, and fail-closed registry verification of attachment/trust/policy/signatures/cosignatures/gossip provenance

## Boundaries by service

### `service/registry`
- canonical internal governance logic
- publication semantics
- graph/CAS abstraction
- source of truth for lifecycle and evidence modeling

### `service/api`
- canonical management-plane authority
- write lifecycle operations
- certification and verification entrypoint
- home of publication envelope and later signature/verification routes

### `service/mcp`
- canonical AI-facing read plane
- never the publication authority
- should remain a thin adapter over trusted read models

### `service/webapp/knowledge-manager`
- human-facing browser surface over `service/api`
- should expose trust evidence and workflows
- should not be the source of truth

## Practical rules

When documenting or building on this repo:
- clearly separate `implemented now` from `target state`
- do not imply semantic or cryptographic guarantees we do not yet have
- keep publication authority in `service/api`
- keep `service/mcp` read-only
- model evidence as addressable artifacts, not only inline properties
- prefer deterministic validation before probabilistic validation
- treat LLM review as evidence-producing, not magical truth
- preserve lineage and auditability as first-class requirements
