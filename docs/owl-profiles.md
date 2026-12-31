# Versioned OWL ontology profiles

Signet's authored OWL support is a **bounded, totally-projected class/property
profile**, not a full OWL 2 DL implementation and not an external reasoner.
Each profile is versioned so a normative ontology is never silently narrowed:
every construct outside the selected profile is refused at registration with a
stable error code, and every accepted axiom has executed semantics in the
normalized model described below.

## Profiles

### `signet-owl-profile-v1` (default)

Historical authored-OWL subset (`ontology_format: "owl-turtle"`, no
`reasoning_profile` or explicit `"signet-owl-profile-v1"`):

- `owl:Class` declarations (named IRIs, at least one)
- `rdfs:subClassOf` between declared classes
- `owl:disjointWith` between declared classes (symmetric, normalized)
- `rdfs:label`
- optional `urn:sg:property:concept-id` override
- an `owl:Ontology` header with `rdfs:label`

Everything else is refused with the historical v1 messages and preserves the
historical canonical RDF bytes and digests.

### `signet-owl-profile-v2`

Selected explicitly with `reasoning_profile: "signet-owl-profile-v2"` on an
`owl-turtle` package (or `"reasoning_profile": "signet-owl-profile-v2"` inside
a legacy JSON document; the top-level request/CLI field is only accepted with
`ontology_format: "owl-turtle"`). Profile v2 is a superset of the v1 class
declarations and adds class-level axioms only:

- named-class equivalences (`owl:equivalentClass` between declared classes)
- `owl:AllDisjointClasses` with an `owl:members` RDF list of at least two
  declared classes (lowered to pairwise disjointness)
- flat class expressions over declared classes in the **object position** of
  `rdfs:subClassOf` and `owl:equivalentClass`: `owl:unionOf` RDF lists,
  `owl:intersectionOf` RDF lists, and `owl:complementOf` a declared class
- `rdfs:label` (at most one per concept) and the concept-id override
- legacy JSON v2 documents carry the same normalized fields:
  `equivalences: [{ class_id, expression }]` and
  `subclass_expressions: [{ class_id, expression }]` where `expression` is
  `{type: "class" | "complement", id}` or
  `{type: "union" | "intersection", members: string[]}`


### `signet-owl-profile-v3`

Profile v3 is the v2 class-expression profile plus **local immutable package
imports** (`owl:imports` on the `owl:Ontology` header only; no network
imports):

- Each import is an exact local reference bound to a registered ontology
  package version and its content-addressed package `sha256`. Authored OWL uses
  `owl:imports <urn:sg:ontology-import:<encodeURIComponent(version)>:sha256:<64-lowerhex>>`;
  legacy JSON v3 carries `imports: [{ ontology_version, sha256 }]`.
- Direct imports are bounded to 16; the transitive import closure is bounded to
  32 packages and depth 8. The referenced package must already exist, have the
  same `ontology_kind`, and match the exact package digest; self-imports and
  cycles fail closed.
- Effective semantics are the deterministic additive merge of the root and
  imported package documents: concept ids are the normative class identity
  across the closure (labels must agree when both declare a label; conflicting
  labels fail closed), and named parents, disjoint pairs, equivalences, and
  subclass expressions are unioned/deduped. Root and imported packages are
  merged without silently overriding axioms; a merged unsatisfiable class fails
  registration closed. Cross-package subclass/disjoint links are expressed by
  declaring the same concept id with additional axioms in the importing
  package (external imported IRIs are not resolveable in this bounded profile).
- The canonical RDF projection covers the effective merged axioms and adds
  `urn:sg:property:import` literals for the root's direct import refs
  (`version@sha256:<hex>`), so the canonical digest binds both exact import
  identity and effective semantics. Package details expose `imports` as sorted
  `version@sha256:<hex>` strings and `normalized_axiom_counts` over the
  effective merged document.
- The deterministic writer and de-facto promotion preserve the v3 profile and
  local `owl:imports` header refs (writer re-parses with v3 and round-trips
  imports + normalized semantics). Profile v2 still refuses `owl:imports` with
  `OWL_IMPORTS_UNSUPPORTED`.
- Import failures use stable message codes: `ONTOLOGY_IMPORT_INVALID`,
  `ONTOLOGY_IMPORT_DIGEST_MISMATCH`, `ONTOLOGY_IMPORT_KIND_MISMATCH`,
  `ONTOLOGY_IMPORT_CYCLE`, `ONTOLOGY_IMPORT_CONFLICT`,
  `ONTOLOGY_IMPORT_LIMIT_EXCEEDED`, `ONTOLOGY_IMPORT_INVALID` for unreadable
  imported envelopes, and `ONTOLOGY_PACKAGE_NOT_FOUND` (404) for missing
  imports; parser refusals are `OWL_IMPORT_REF_INVALID`,
  `OWL_EXTERNAL_IMPORT_UNSUPPORTED`, `OWL_IMPORT_SUBJECT_UNSUPPORTED`, and
  `OWL_LIMIT_EXCEEDED`.

### `signet-owl-profile-v4`

Profile v4 is the v3 class-expression/import profile plus **bounded object
property axioms and simple property restrictions**:

- Named `owl:ObjectProperty` declarations with `rdfs:subPropertyOf`
  (between declared object properties), `rdfs:domain` and `rdfs:range`
  (declared classes; multiple values carry intersection semantics),
  `rdfs:label` (at most one), and an optional
  `urn:sg:property:property-id` literal override. Property ids default to the
  property IRI's local name; colliding ids fail closed
  (`OWL_PROPERTY_ID_AMBIGUOUS`). `rdfs:subPropertyOf` cycles fail closed
  (`OWL_PROPERTY_CYCLE`). Legacy JSON v4 carries the normalized fields
  `properties: [{ id, label?, super_properties?, domain?, range? }]`.
- Anonymous `owl:Restriction` blank nodes with exactly one
  `owl:onProperty <declared object property>` and exactly one
  `owl:someValuesFrom <declared class>` or
  `owl:allValuesFrom <declared class>`, accepted only in class-expression
  object positions of `rdfs:subClassOf` and `owl:equivalentClass`. Nested
  restrictions/expressions, named restriction subjects, restriction
  positions in `owl:disjointWith`, and all other restriction predicates
  (`owl:hasValue`, `owl:hasSelf`, `owl:minCardinality`/`maxCardinality`/
  `qualifiedCardinality`, `owl:onClass`/`owl:onDataRange`, ...) are refused.
  Legacy JSON v4 expresses the same restriction as a class expression
  `{ type: "restriction", property, quantifier: "some" | "all", target }`
  in `equivalences`/`subclass_expressions`.
- Profile v4 is a superset of v3 and supports exact local immutable imports
  (`owl:imports`). A profile v4 root may import v1–v4 packages (merged by
  concept/property id with label conflicts failing closed); a profile v3 root
  importing a v4 package fails closed with
  `ONTOLOGY_IMPORT_PROFILE_MISMATCH` because property/restriction semantics
  would be silently narrowed. Select v4 for the importing ontology.
- Executed bounded semantics (normalized model):
  - **Subproperty closure**: `∃sub.T ⊑ ∃super.T` and
    `∀super.T ⊑ ∀sub.T`; domain/range axioms are inherited by subproperties.
  - **Domain inference**: a class with `∃p.T` (including inherited/propagated
    existential facts) becomes a subclass of every effective domain of `p`.
  - **Restriction inheritance**: subclasses inherit existential/universal
    restriction facts from their normalized ancestors.
  - **Reverse restriction equivalences**: if `C ≡ ∃p.D` and `X` has an
    existential fact `∃p.T` with `T ⊑ D`, then `X ⊑ C`; if `C ≡ ∀p.D` and
    `X` has a universal fact `∀p.T` with `T ⊑ D`, then `X ⊑ C`.
  - **Unsatisfiability fail-closed**: a class with existential
    `∃p.T` is unsatisfiable when its witness must satisfy incompatible
    constraints among `T`, the effective ranges of `p`, and every applicable
    universal `∀p.U` target (disjoint/union-incompatible or already
    unsatisfiable classes); registration fails closed
    (`OWL_ONTOLOGY_UNSATISFIABLE`).
  - Property characteristics (`FunctionalProperty`, `TransitiveProperty`,
    `SymmetricProperty`, `AsymmetricProperty`, `ReflexiveProperty`,
    `IrreflexiveProperty`, `InverseFunctionalProperty`), `owl:inverseOf`,
    `owl:equivalentProperty`, `owl:propertyDisjointWith`,
    `owl:propertyChainAxiom`, `owl:hasKey`, datatype/annotation properties,
    cardinalities, `owl:hasValue`/`owl:hasSelf`, datatype/qualified
    restrictions, nested class expressions, individuals, and `skos:*` remain
    explicitly refused. This is a bounded property fragment, not a
    description-logic property reasoner or full OWL 2 DL.
- The canonical RDF projection adds deterministic
  `urn:sg:property-definition:{encodeURIComponent(id)}` nodes typed
  `owl:ObjectProperty` with `rdfs:label`/`rdfs:subPropertyOf`/`rdfs:domain`/
  `rdfs:range`, and skolemizes restriction expressions as
  `urn:sg:class-expression:<sha256>` nodes typed `owl:Restriction` with
  `owl:onProperty` and `owl:someValuesFrom`/`owl:allValuesFrom`. Package
  details expose `reasoning_profile`, `normalized_axiom_counts` (including
  `properties` and `property_restrictions`), `imports`, and the canonical
  digest. Validation-report ontology layers carry the same v4 profile/counts/
  normalized-model model hash. Advisory drift adds optional
  `added_properties`/`removed_properties`/`changed_properties` categories and
  counts plus restriction expressions in equivalence/subclass-expression
  changes, and reports `reasoning_profile_changed`.
- The deterministic writer and de-facto promotion preserve the v4 profile,
  property axioms/IRIs, restriction expressions, and local imports (writer
  re-parses with v4 and checks the normalized semantic signature and property
  IRI mapping).

## Refusal matrix (profiles v1/v2/v3/v4)

Profile v2 fails closed on every construct whose semantics it does not
execute. Errors are thrown as `OwlOntologyError` with a stable `code` and a
`[CODE]` prefixed message; registration maps them to
`ONTOLOGY_PACKAGE_INVALID` (HTTP 400).

| Code | Refused construct |
| --- | --- |
| `OWL_TURTLE_SYNTAX` | Malformed Turtle |
| `OWL_PROFILE_UNKNOWN` | Unknown `reasoning_profile` value |
| `OWL_PROFILE_MISMATCH` | Envelope and legacy document profiles disagree |
| `OWL_CLASS_REQUIRED` | No `owl:Class` declarations |
| `OWL_BLANK_NODE_UNSUPPORTED` | Blank-node concepts, arbitrary blank-node axioms |
| `OWL_CONCEPT_ID_INVALID` / `OWL_CONCEPT_ID_AMBIGUOUS` / `OWL_DUPLICATE_CONCEPT` | Invalid, colliding, or duplicate concept binding ids |
| `OWL_EXTERNAL_IRI_UNSUPPORTED` | Undeclared/external class or property IRIs in axiom/restriction positions |
| `OWL_UNKNOWN_CONCEPT` | Expression/subclass/disjoint references to unknown ids |
| `OWL_SKOS_UNSUPPORTED` | Any `skos:*` predicate (semantics intentionally not projected) |
| `OWL_IMPORTS_UNSUPPORTED` | `owl:imports` in profiles v1/v2 (use profile v3/v4 for local immutable imports; network imports are never supported) |
| `OWL_IMPORT_REF_INVALID` / `OWL_EXTERNAL_IMPORT_UNSUPPORTED` / `OWL_IMPORT_SUBJECT_UNSUPPORTED` | Malformed/non-local v3 import refs, HTTP/external import IRIs, or `owl:imports` outside the `owl:Ontology` header |
| `OWL_RESTRICTION_UNSUPPORTED` | `owl:Restriction` and all restriction predicates in v2/v3; in v4 only named/malformed restriction subjects, predicates outside anonymous restrictions, and unsupported predicates (`hasValue`, `hasSelf`, cardinalities, `onClass`, `onDataRange`, ...) |
| `OWL_RESTRICTION_INVALID` | Malformed v4 restriction (missing/duplicate `owl:onProperty`, missing or both `someValuesFrom`/`allValuesFrom`, non-IRI property/target) |
| `OWL_PROPERTY_AXIOM_UNSUPPORTED` | All property declarations/axioms in v2/v3; in v4 datatype/annotation/characteristic property types, non-named class/property overlaps, and property axioms outside `rdfs:subPropertyOf`/`rdfs:domain`/`rdfs:range` (`inverseOf`, `equivalentProperty`, `propertyDisjointWith`, `propertyChainAxiom`, `hasKey`, ...) |
| `OWL_PROPERTY_ID_INVALID` / `OWL_PROPERTY_ID_AMBIGUOUS` / `OWL_PROPERTY_CYCLE` | Invalid/colliding v4 property ids or cyclic `rdfs:subPropertyOf` hierarchies |
| `ONTOLOGY_IMPORT_PROFILE_MISMATCH` | A v3 root importing a v4 package with property/restriction semantics |
| `OWL_INDIVIDUAL_AXIOM_UNSUPPORTED` | `owl:NamedIndividual`, `sameAs`, `differentFrom`, `distinctMembers` |
| `OWL_ONE_OF_UNSUPPORTED` / `OWL_DISJOINT_UNION_UNSUPPORTED` | `owl:oneOf` and `owl:disjointUnionOf` |
| `OWL_EXPRESSION_INVALID` / `OWL_EXPRESSION_ARITY_INVALID` | Malformed expressions or empty union/intersection lists |
| `OWL_EXPRESSION_FORM_UNSUPPORTED` | `owl:unionOf`/`intersectionOf`/`complementOf` used directly on a named class instead of an anonymous expression object |
| `OWL_EXPRESSION_SUBJECT_UNSUPPORTED` | Class expressions/RDF lists used as subjects of class axioms |
| `OWL_NESTED_EXPRESSION_UNSUPPORTED` | Nested class expressions inside union/intersection lists or complement operands |
| `OWL_DISJOINT_EXPRESSION_UNSUPPORTED` | Expression operands to `owl:disjointWith` |
| `OWL_ALL_DISJOINT_INVALID` / `OWL_ALL_DISJOINT_ARITY_INVALID` | Non-anonymous or malformed `owl:AllDisjointClasses`, or fewer than two members |
| `OWL_LIST_INVALID` / `OWL_LIST_CYCLE` | Malformed or cyclic RDF lists |
| `OWL_AXIOM_UNSUPPORTED` | Any other statement on concepts, headers, expressions, or lists |
| `OWL_LIMIT_EXCEEDED` | More than 4096 concepts, 1024 expressions, 512 properties, or 16 direct imports |
| `OWL_REASONING_BUDGET_EXCEEDED` | More than 512 closure rounds or 2,000,000 reasoning steps |
| `OWL_ONTOLOGY_UNSATISFIABLE` | Any declared class is unsatisfiable under normalized semantics (registration fail-closed) |

Deferred deliberately: property axioms beyond bounded v4 `owl:ObjectProperty`
`rdfs:subPropertyOf`/`rdfs:domain`/`rdfs:range`, inverse/equivalent/disjoint/
characteristic/chain/key axioms, datatype/cardinality/qualified restrictions,
`owl:hasValue`/`owl:hasSelf`, SKOS semantics, individuals, nested property
restrictions, and arbitrary blank-node axioms. A future profile version or
optional external reasoner adapter may add these; they are not accepted
today.

## Normalized model and bounded reasoning

Both legacy JSON and authored OWL project into one `OntologyDocument` and then
one deterministic `NormalizedOntology`:

- **Named equivalences** and classes equivalent to the same normalized
  expression form equivalence groups with bidirectional subclass edges;
  equivalence-group owners are canonicalized to the lexicographically smallest
  class id for deterministic projection/diff/writer output.
- **Complement equivalences** are normalized through a parity graph over
  equivalence groups: even-parity groups are equivalent, odd-parity groups are
  equivalent to each other, and the two sides are disjoint. A parity conflict
  (for example `C ≡ ¬C`, or `C ≡ A` together with `C ≡ ¬A`) marks the component
  disjoint with itself and therefore unsatisfiable.
- **Union expressions** produce a union constraint `C ⊆ A ⊔ B`: equivalence
  also derives each member `A ⊢ C`, and the fixpoint eliminates a member when
  `C` is already disjoint from every other member (`C ⊆ B`).
- **Intersection expressions** derive `C ⊆ A`, `C ⊆ B`; equivalence
  additionally derives `X ⊆ C` for any class `X` already below every member.
- **Complement subclass axioms** (`C ⊆ ¬A`) are disjointness between `C` and
  `A`; `owl:AllDisjointClasses` is lowered to pairwise disjointness.
- **Profile v4 property axioms**: named `super_properties` form a cycle-free
  closure; existential restrictions propagate to superproperties and universal
  restrictions propagate to subproperties; effective domains/ranges include
  superproperty axioms; existential facts derive effective domain
  superclasses; reverse restriction equivalences derive subclass edges;
  existential witnesses with incompatible target/range/universal constraints
  (or unsatisfiable target classes) make the owning class unsatisfiable.
- The reflexive transitive subclass closure is computed iteratively with
  visited sets (cycles converge; fixpoint rounds and reasoning steps are
  bounded). Claims bind to declared named concepts only; disjointness is
  subclass-aware and uses the normalized closure. Union-constraint
  interactions that make two individually satisfiable claims incompatible are
  reported as disjoint claim combinations.
- Any unsatisfiable declared class fails registration closed with
  `OWL_ONTOLOGY_UNSATISFIABLE`; stored packages are revalidated strictly when
  resolved for drift/impact/validation.

This is sound bounded class/property reasoning for the accepted fragment, not
a complete OWL 2 DL reasoner and not a description-logic property reasoner.

## Canonical RDF projection

The canonical RDFC-1.0 projection is derived from the normalized semantics, so
equivalent legacy JSON and authored OWL documents (and both profiles for the
same plain hierarchy) digest identically:

- v1 projection bytes are unchanged.
- v2 adds `owl:equivalentClass`, `rdfs:subClassOf`/`owl:equivalentClass` to
  class expression nodes, `owl:unionOf`/`owl:intersectionOf`/`owl:complementOf`
  expression descriptions, and canonical normalized direct subclass edges and
  disjoint pairs.
- Because the shared RDF triple model is IRI-only, anonymous class expressions
  and RDF list cells are deterministically skolemized as
  `urn:sg:class-expression:<sha256>` and `urn:sg:rdf-list:<sha256>` IRIs
  derived solely from the canonical normalized expression/list content.
  (`owl:AllDisjointClasses` is lowered to pairwise `owl:disjointWith`.)
- v4 adds `urn:sg:property-definition:{encodeURIComponent(id)}` property
  nodes (`owl:ObjectProperty`, `rdfs:label`/`subPropertyOf`/`domain`/`range`)
  and skolem restriction nodes (`owl:Restriction`, `owl:onProperty`,
  `owl:someValuesFrom`/`owl:allValuesFrom`).

## Writer, promotion, and de-facto review

The deterministic authored-OWL writer preserves profile v2/v3/v4 axioms (named
and expression equivalences, subclass expressions, v4 object-property
definitions and restrictions, normalized parents/disjoint pairs, and v3/v4
local imports) and source class/property IRIs, and re-parses its own output to
verify that the normalized semantic signature, property IRI mapping, and
imports survive; any lossy document is refused.
De-facto promotion writes into a NEW package version:

- within-format OWL sources stay their profile (v2/v3/v4) and keep class/
  property IRIs and axioms;
- legacy JSON v2/v3/v4 sources stay legacy JSON with all fields preserved;
- one-way legacy JSON → authored OWL conversion carries v2/v3/v4 fields when present;
- authored OWL → legacy JSON remains refused (never drop class IRIs).

## Read surfaces

Ontology package details (API, MCP `registry.list_ontology_packages`/
`registry.get_ontology_package`, TS/Python SDKs, CLI `ontology-packages`, and
the read-only webapp `/packages` page) expose:

- `reasoning_profile` (`signet-owl-profile-v1`, `signet-owl-profile-v2`,
  `signet-owl-profile-v3`, or `signet-owl-profile-v4`)
- `normalized_axiom_counts` (`concepts`, `subclass_relationships`,
  `disjoint_pairs`, `equivalences`, `subclass_expressions`, plus v4
  `properties`/`property_restrictions`; effective merged document for v3/v4)
- `imports` (sorted `version@sha256:<hex>` local refs for profile v3/v4; empty for v1/v2)
- canonical RDF digest/artifact URN

Profile v2/v3/v4 validation reports add ontology-layer reasoning evidence
(`ontology_reasoning_profile`, `ontology_normalized_axiom_counts`, and
`ontology_normalized_model_sha256`). Advisory drift reports for profile v2/v3/v4
comparisons add `reasoning_profile_changed` and the additional change
categories/counts (`added_equivalences`, `removed_equivalences`,
`added_subclass_expressions`, `removed_subclass_expressions`, plus v4
`added_properties`/`removed_properties`/`changed_properties`) while legacy v1
drift responses keep their exact historical shape. Current declarations,
recertification impact, and revalidation consume the canonical semantic digest
and normalized documents without changing lifecycle semantics. All read
surfaces remain read-only; package creation stays API-only.
