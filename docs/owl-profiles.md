# Versioned OWL ontology profiles

Signet's authored OWL/SKOS support is a **bounded, totally-projected
class/property/vocabulary/data/individual profile**, not a full OWL 2 DL
implementation and not an external reasoner.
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

### `signet-owl-profile-v5`

Profile v5 is the v4 class/property profile plus **bounded SKOS vocabulary
mapping** for authored Turtle packages and legacy JSON documents:

- `skos:Concept` named declarations are accepted as concept declarations
  alongside (or instead of) `owl:Class`; at least one declared concept is still
  required. A concept IRI may carry both `owl:Class` and `skos:Concept`.
- `skos:prefLabel` (one string literal per concept, lexical form) maps to the
  concept label. A concept may declare a label through exactly one of
  `rdfs:label` or `skos:prefLabel`; multiple labels fail closed
  (`OWL_SKOS_MAPPING_CONFLICT` when `skos:prefLabel` is involved or duplicated;
  duplicate `rdfs:label` remains `OWL_AXIOM_UNSUPPORTED`). String literals with
  `xsd:string` or a language
  tag are accepted; numeric/other datatype literals are refused; language tags
  are not preserved in the normalized label.
- `skos:altLabel` string literals (at most 64 per concept, each 1–1000
  characters) map to searchable concept aliases (`aliases: string[]` on
  `OntologyConcept` and legacy JSON v5 concepts). Aliases participate in
  semantic ontology search matching (reported as a label-surface match) but do
  not change claim-binding concept ids.
- `skos:broader` maps to a direct parent edge (subject narrower than object)
  and `skos:narrower` maps to the inverse parent edge (object narrower than
  subject) between declared/resolved concepts. Normalized subclass closure
  computes transitive breadth.
- All other `skos:*` terms and types — `skos:related`, `skos:definition`,
  `skos:hiddenLabel`, `skos:inScheme`/`skos:topConceptOf`, `skos:ConceptScheme`,
  `skos:broaderTransitive`/`narrowerTransitive`, mapping properties, ... — are
  refused with `OWL_SKOS_UNSUPPORTED`. SKOS statements on non-concept subjects,
  non-literal labels, malformed labels, or non-IRI broader/narrower targets
  fail closed with `OWL_SKOS_MAPPING_CONFLICT`/`OWL_AXIOM_UNSUPPORTED`.
- Imports remain exact local immutable refs; a v5 root may import v1–v5
  packages (imported aliases union; label conflicts still fail closed). A
  lower-profile root importing v5 fails closed with
  `ONTOLOGY_IMPORT_PROFILE_MISMATCH`.
- The canonical projection projects aliases as `skos:altLabel` literals and
  maps SKOS concepts to the same canonical class/disjoint/label triples as
  equivalent `owl:Class` concepts; the writer emits `skos:altLabel` for
  aliases (and canonical OWL class/label/parent triples). Drift for v5+
  adds `alias_changes` categories/counts. Semantic search matches aliases.

### `signet-owl-profile-v6`

Profile v6 is the v5 profile plus **cross-package imported IRI resolution**
and **`owl:equivalentProperty`**:

- Exact local immutable imports stay the only import mechanism (no network
  imports, no mutable references). The loader resolves the import closure in
  dependency order and builds deterministic mappings from **declared authored
  IRIs** to concept/property ids across imported packages (legacy JSON imports
  contribute no authored IRIs).
- An importing profile v6+ package may reference imported class/property IRIs
  in class-expression object position, restriction `onProperty`/targets,
  property `rdfs:subPropertyOf`/`owl:equivalentProperty` targets, `rdfs:domain`/
  `rdfs:range`, `skos:broader`/`narrower`, `owl:disjointWith`, and as subjects
  of class/property axioms (`<importedClass> rdfs:subClassOf ...`,
  `<importedProperty> rdfs:domain ...`). Imported-only subjects cannot be
  redeclared, typed, labeled, or assigned a concept/property-id override in the
  importing package; only axiom predicates are accepted. Referenced external
  ids are materialized as stub concept/property entries on the importing
  package document so standalone normalization, writer round-tripping, and
  promotion preserve semantics before the effective merge deduplicates by id.
- Imported IRI maps must be conflict-free across the closure: the same IRI
  mapping to different ids, or resolving as both a concept and a property,
  fails closed with `ONTOLOGY_IMPORT_IRI_CONFLICT` (wrapped as
  `ONTOLOGY_PACKAGE_INVALID`). Unresolved external IRIs still fail closed with
  `OWL_EXTERNAL_IRI_UNSUPPORTED`. A profile v6 root may import v1–v6 packages;
  lower-profile roots importing v6 fail closed with
  `ONTOLOGY_IMPORT_PROFILE_MISMATCH`.
- `owl:equivalentProperty` between declared (or resolved imported) object
  properties creates symmetric transitive property equivalence groups. Group
  members share `rdfs:subPropertyOf` closure for existential/universal
  restriction propagation, effective domains/ranges, and reverse restriction
  equivalences. Cycles across equivalence groups (`p ≡ q`, `q ⊑ r`, `r ⊑ p`)
  and self-equivalence fail closed with `OWL_PROPERTY_CYCLE`; `rdfs:subPropertyOf`
  cycles remain refused. Legacy JSON v6 carries
  `properties: [{ ..., equivalent_properties?: string[] }]`.
- The canonical projection emits `owl:equivalentProperty` pairs for normalized
  equivalence groups; package counts keep `properties`/`property_restrictions`,
  and drift property changes include `equivalent_properties`. `owl:equivalentProperty`
  is refused with `OWL_PROPERTY_AXIOM_UNSUPPORTED` in profiles v4/v5.

### `signet-owl-profile-v7`

Profile v7 is the v6 profile plus **bounded nested class expressions**:

- Class expressions in `rdfs:subClassOf`/`owl:equivalentClass` may nest
  `owl:unionOf`/`owl:intersectionOf` operands, `owl:complementOf` operands, and
  `owl:someValuesFrom`/`owl:allValuesFrom` restriction targets recursively up
  to **depth 4** (four nested operand levels) and a total **4096 expression
  nodes** across the effective normalized document. Violations fail closed with
  `OWL_LIMIT_EXCEEDED`. Blank-node expression graph cycles fail closed with
  `OWL_EXPRESSION_CYCLE`. Profiles v1–v6 still refuse nested expressions with
  `OWL_NESTED_EXPRESSION_UNSUPPORTED`.
- Legacy JSON v7 expresses nested forms as
  `{type:"union" | "intersection", operands: expression[]}`,
  `{type:"complement", operand: expression}`, or
  `{type:"restriction", property, quantifier, operand: expression}` in
  `equivalences`/`subclass_expressions`; flat `members`/`id`/`target` forms
  remain valid and normalize identically.
- Executed bounded semantics: each nested subexpression is compiled
  deterministically into an internal synthetic class
  (`urn:sg:internal-expression:<sha256>`) with a flat equivalence definition
  against named classes and internal nodes; the existing bounded class/property
  fixpoint then reasons over the expanded internal model. Synthetic nodes never
  appear in public `concepts`, `equivalences`, `subclass_expressions`,
  `equivalence_groups`, `direct_parents`, `ancestors`, `disjoint_pairs`,
  `unsatisfiable_classes`, canonical RDF projection, or read surfaces. Public
  real-class relationships are projected back over real declared concepts only
  (minimal real direct-parent edges and real ancestor closure). v7 nested
  documents additionally derive common superclasses of union members
  (`C ⊑ A ⊔ B` and `A ⊑ X`, `B ⊑ X` implies `C ⊑ X`) and validation checks
  pairwise and multi-claim conjunction incompatibilities against the internal
  model (including nested complement/intersection conflicts).
- Nested expressions are canonically normalized recursively (commutative
  operands deduped/sorted; single operands and all-class operands collapse to
  flat forms), projected recursively to class-expression/RDF-list skolem
  IRIs, written recursively by the deterministic writer, and diffed with
  recursive expression structures. Profile v6 roots cannot import v7 packages
  (`ONTOLOGY_IMPORT_PROFILE_MISMATCH`); v7 roots may import v1–v7 packages.

### `signet-owl-profile-v8`

Profile v8 is the v7 profile plus **bounded object-property characteristics and
`owl:inverseOf`**:

- `owl:inverseOf` on declared/resolved object properties links property
  equivalence groups to inverse role groups. Self-inverse declarations or
  `symmetric` characteristics form a self-inverse (symmetric) role group;
  conflicting inverse targets, or a symmetric property/group with a distinct
  inverse, fail closed with `OWL_PROPERTY_INVERSE_CONFLICT`. Unnamed inverses
  are represented internally by deterministic synthetic inverse roles.
  Subproperty edges are mirrored to inverses (`S ⊑ P ⇒ S⁻¹ ⊑ P⁻¹`), and cycles
  in the role superproperty graph (including through inverse edges) fail closed
  with `OWL_PROPERTY_CYCLE`.
- Seven bounded property characteristics: `functional`,
  `inverse_functional`, `transitive`, `symmetric`, `asymmetric`, `reflexive`,
  and `irreflexive`. Turtle accepts `rdf:type owl:FunctionalProperty` (and the
  matching OWL 2 characteristic classes) on declared or resolved imported
  `owl:ObjectProperty` subjects; legacy JSON v8 adds
  `properties: [{ ..., inverse_of?: string, characteristics?: string[] }]`.
  Profiles v4–v7 refuse these fields/axioms with
  `OWL_PROPERTY_AXIOM_UNSUPPORTED`; lower-profile roots cannot import v8
  packages (`ONTOLOGY_IMPORT_PROFILE_MISMATCH`). Imported property axioms
  merge with characteristics unioned and conflicting `inverse_of` values
  refused (`ONTOLOGY_IMPORT_CONFLICT`).
- Characteristic propagation: equivalence groups share characteristics; inverse
  transfer swaps `functional` ↔ `inverse_functional` and preserves the other
  characteristics; self-inverse roles are symmetric. Subproperties inherit
  `functional`, `inverse_functional`, `asymmetric`, and `irreflexive`;
  superproperties inherit `reflexive`.
- Bounded executed consequences (bounded class/property-level reasoning, not
  complete OWL 2 DL role reasoning):
  - effective domains/ranges swap across inverse pairs, include both directions
    for symmetric roles, and union over the role superproperty closure;
  - a `functional` role shares one witness across all existential restrictions
    of a class on that role (existential targets, effective range, and universal
    restrictions must be jointly compatible); a functional inverse role also
    derives `C ⊑ ∃inv(R).T` and `T ⊑ ∃R.U ⇒ C ⊑ U`;
  - `transitive` roles propagate existential facts along chains
    (`C ⊑ ∃R.T` and `T ⊑ ∃R.U ⇒ C ⊑ ∃R.U`), bounded to 4096 derived facts;
  - inverse/symmetric universal propagation derives
    `C ⊑ ∃S.T` and `T ⊑ ∀inv(S).U ⇒ C ⊑ U`;
  - `reflexive` roles derive `C ⊑ ∀R.T ⇒ C ⊑ T`, and every effective
    domain/range constraint of a reflexive role applies to every declared
    concept;
  - `symmetric` + `asymmetric` roles are empty; emptiness propagates to
    subroles and inverse roles, and existential restrictions on empty roles
    make the owner class unsatisfiable;
  - `reflexive` + `asymmetric`, `reflexive` + `irreflexive`, or a reflexive
    role forced empty makes the ontology globally inconsistent (all classes
    unsatisfiable, registration fails closed with `OWL_ONTOLOGY_UNSATISFIABLE`);
  - role reasoning is bounded by the existing concept/expression/property/
    disjoint-pair/fixpoint/step limits plus the 4096 derived property-fact cap.
- Canonical projection emits `rdf:type` characteristic class triples and
  `owl:inverseOf` pairs; the deterministic writer emits and round-trips them
  (normalized effective characteristics/inverse groups); drift property
  definitions include `inverse_of` and `characteristics` using the same v4+
  property change categories.

### `signet-owl-profile-v9`

Profile v9 is the v8 profile plus bounded **property disjointness and property
chains**:

- `owl:propertyDisjointWith` between declared/resolved object properties
  (symmetric RDF predicate; a property may list several distinct disjoint
  targets). Legacy JSON v9 adds `properties: [{ ..., disjoint_properties?: string[] }]`.
  Disjointness applies to equivalence groups, mirrors across inverse roles
  (`P ⊥ Q ⇒ P⁻¹ ⊥ Q⁻¹`), and is combined with v9's sound asymmetric rule
  (`asymmetric(P) ⇒ P ⊥ P⁻¹`). A role is empty when it is self-disjoint or is a
  subrole of two disjoint roles (including through inverse/equivalence role
  edges); existing empty-role propagation, existential unsatisfiability, and
  reflexive empty-role global-inconsistency rules then apply. Profiles
  v1–v8 refuse the predicate/field with `OWL_PROPERTY_AXIOM_UNSUPPORTED`.
- `owl:propertyChainAxiom ( P1 ... Pn )` on declared/resolved object properties
  with bounds **1–8** properties per chain and **256** unique chain axioms per
  ontology (legacy JSON v9 `property_chains?: string[][]`). Chain members are
  canonicalized to property-equivalence group roles; a one-element chain is a
  subproperty edge (with inverse mirroring and normal role-graph inheritance);
  chains of length 2–8 propagate along existential-fact paths
  (`C ⊑ ∃P1.T1`, `T1 ⊑ ∃P2.T2`, ..., `T(n-1) ⊑ ∃Pn.Tn ⇒ C ⊑ ∃S.Tn` where
  `P1∘...∘Pn ⊑ S`), and their inverse chains (`Pn⁻¹∘...∘P1⁻¹ ⊑ S⁻¹`) are
  derived internally. Derived facts feed the existing domain/range, universal,
  functional, transitive, disjoint/empty-role, and target-compatibility rules
  and are bounded by the existing 4096 derived-property-fact cap and reasoning
  step/round budgets. Malformed/empty/non-property lists fail closed with
  `OWL_PROPERTY_CHAIN_INVALID`/`OWL_EXTERNAL_IRI_UNSUPPORTED`; length/axiom/pair
  overflow fails with `OWL_LIMIT_EXCEEDED`; list cycles fail `OWL_LIST_CYCLE`.
  Profiles v1–v8 refuse chains with `OWL_PROPERTY_AXIOM_UNSUPPORTED`.
- Property-disjoint pairs are capped at 50,000 normalized role pairs. Canonical
  projection emits `owl:propertyDisjointWith` pairs and deterministic
  `owl:propertyChainAxiom` RDF lists (skolemized list IRIs); the writer emits
  and round-trips both; drift property definitions include
  `disjoint_properties` and `property_chains`. Imports merge disjoint/chain
  axioms additively (with the same caps); lower-profile roots cannot import v9
  packages (`ONTOLOGY_IMPORT_PROFILE_MISMATCH`). These are bounded
  relational/class-level rules, not a complete OWL 2 DL role-consistency
  procedure.

### `signet-owl-profile-v10`

Profile v10 is the v9 profile plus **bounded object-property cardinality
restrictions and `owl:hasSelf`**:

- Anonymous restrictions may use `owl:hasSelf true`
  (legacy JSON `{ type: "hasSelf", property }`) and unqualified/qualified object
  cardinality predicates `owl:minCardinality`, `owl:maxCardinality`,
  `owl:cardinality`, `owl:minQualifiedCardinality`,
  `owl:maxQualifiedCardinality`, `owl:qualifiedCardinality` (with required named
  `owl:onClass` on qualified forms; legacy JSON
  `{ type: "cardinality", property, kind: "min" | "max" | "exact", value, target? }`).
  Cardinality values are non-negative integers **0–100**; malformed/ambiguous
  forms fail closed with `OWL_RESTRICTION_INVALID`, oversized values with
  `OWL_LIMIT_EXCEEDED`, and profiles v4–v9 refuse these forms with
  `OWL_RESTRICTION_UNSUPPORTED`. Cardinality/hasSelf expressions participate in
  v7 nested expressions recursively. A `hasSelf`/cardinality expression counts
  as a property restriction in `property_restrictions`.
- `hasSelf` executed consequences: it propagates to super/inverse roles, constrains
  the owner class by the effective domain and range of the role, makes
  `C ⊑ ∀R.T` imply `C ⊑ T`, makes unqualified functional / max-or-exact-1 roles
  force any existential `R`-witness to equal the subject (so `C ⊑ ∃R.T ⇒ C ⊑ T`;
  qualified max/exact-1 targets similarly when both subject and witness are
  provably in the qualified class), contributes one required value slot, and
  conflicts fail-closed with empty, asymmetric/irreflexive, or disjoint self-role
  pairs (class unsatisfiable).
- Object cardinality executed consequences (bounded open-world witness model,
  not a complete OWL 2 DL tableau): constraints propagate to subclasses; exact
  constraints contribute both min and max; min/exact > 0 propagates role domains
  and requires compatible effective range/universal constraints; qualified
  min/exact > 0 contributes an existential fact in the qualified target (feeding
  target/chain/universal/functional rules); numeric lower bounds (max over
  min/exact values) are checked against unqualified upper bounds
  (maxCardinality/exact and functional max 1); existential/`hasSelf`/qualified
  witness slots with pairwise incompatible fillers form a deterministic greedy
  clique lower bound and conflict with insufficient upper bounds; qualified
  maximums are checked against qualified minimums whose targets are subclasses
  of the maximum target, disjoint qualified witness cliques, and unqualified
  minimums when all role values are forced into the maximum target by a
  subclass range/universal constraint; positive lower bounds on empty roles are
  unsatisfiable. Equivalence axioms `C ≡ restriction` execute subclass
  consequences and reverse-match applicable cardinality/hasSelf facts.
  All reasoning remains bounded by the existing 4096 derived-fact, 512-round,
  and 2,000,000-step budgets.
- Canonical projection emits `owl:hasSelf` boolean restrictions and
  cardinality predicates/integer literals/`owl:onClass`; writer round-trips
  them; drift recursive expression structures include the new forms. Legacy
  JSON vs authored Turtle documents with the same forms digest identically.
  Imports merge them additively; lower-profile roots cannot import v10 packages
  (`ONTOLOGY_IMPORT_PROFILE_MISMATCH`).

### `signet-owl-profile-v11`

Profile v11 is the v10 profile plus **bounded datatype properties, data
restrictions, `owl:hasValue`, and data cardinality**:

- Named `owl:DatatypeProperty` declarations with `rdfs:subPropertyOf` between
  declared data properties, `rdfs:domain` (declared classes), `rdfs:range`
  (one or more of the four bounded datatypes `xsd:string`, `xsd:boolean`,
  `xsd:integer`, `xsd:decimal`), `rdfs:label`, optional
  `urn:sg:property:property-id`, and `owl:FunctionalProperty` (the only
  characteristic supported on data properties). Legacy JSON v11 carries
  `kind: "data"` on property definitions; object properties remain the default
  and object/data property ids share one collision-free namespace. Data
  properties do not support `owl:equivalentProperty`, `owl:inverseOf`,
  `owl:propertyDisjointWith`, `owl:propertyChainAxiom`, or other object-only
  characteristics, and cross-kind `rdfs:subPropertyOf` or restriction
  references fail closed with `OWL_PROPERTY_KIND_MISMATCH`.
- Datatype values are limited to canonicalized literals of `xsd:string`,
  `xsd:boolean`, `xsd:integer`, and `xsd:decimal` (no language-tagged literals
  or other XSD types). Numeric values share the bounded value space
  (`xsd:integer` values belong to `xsd:decimal`; an integral decimal literal
  satisfies `xsd:integer`); malformed lexical forms fail with
  `OWL_DATA_VALUE_INVALID`, unsupported datatypes with
  `OWL_DATA_RANGE_UNSUPPORTED`, and literals longer than 1000 characters with
  `OWL_LIMIT_EXCEEDED`.
- Data property restrictions in class-expression positions
  (`rdfs:subClassOf`/`owl:equivalentClass`, including v7 nested expressions):
  `owl:someValuesFrom`/`owl:allValuesFrom` targeting a bounded datatype
  (legacy JSON `{ type: "dataRestriction", property, quantifier: "some" | "all", datatype }`),
  `owl:hasValue` typed literal (legacy JSON
  `{ type: "dataHasValue", property, value, datatype }`), and
  unqualified/qualified cardinality predicates (`owl:minCardinality` /
  `owl:maxCardinality` / `owl:cardinality` / `owl:minQualifiedCardinality` /
  `owl:maxQualifiedCardinality` / `owl:qualifiedCardinality` with required
  `owl:onDataRange` on qualified forms; legacy JSON
  `{ type: "dataCardinality", property, kind: "min" | "max" | "exact", value, datatype? }`).
  Values are 0–100. In v11, object property `owl:hasValue` (named individuals),
  `owl:onDataRange` on object restrictions, and data `owl:hasSelf`/`owl:onClass`
  remain explicitly refused (object `owl:hasValue` arrives in v12).
- Executed bounded semantics (class-level, not full OWL 2 DL data reasoning):
  data subproperty closure (cycles fail closed); min cardinality/existentials/
  hasValue propagate to superproperties, universal restrictions and max
  cardinality propagate to subproperties, exact propagates as min to
  superproperties and max to subproperties, and functional is inherited by
  subproperties; effective domains are the union along the superproperty
  closure and effective range constraints include all declared superproperty
  ranges. Positive data facts (existential, hasValue, positive min/exact)
  derive effective domain superclasses. Class-local checks compare literals,
  existential datatypes, and witness constraints against effective ranges and
  all applicable universal datatypes; numeric/qualified lower bounds account
  for distinct hasValue values (deduped by canonical numeric/string/boolean
  value), disjoint-family qualified minimum/existential requirements, functional
  max 1, qualified maximums, combined qualified maxima across disjoint
  value-space families, and constraints that force all values into a qualified
  target or datatype family.
  Equivalence axioms execute subclass consequences and reverse-match data
  `some`/`all`/`hasValue`/cardinality facts (including value-key equality for
  hasValue). Inconsistent property ranges alone do not make a class
  unsatisfiable unless it requires a value; unsatisfiable classes fail
  registration closed. All reasoning uses the existing fixpoint/step budgets
  and a per-class materialized data-fact cap (8192 facts;
  `OWL_REASONING_BUDGET_EXCEEDED`).
- Canonical projection emits `owl:DatatypeProperty` property nodes with
  datatype `rdfs:range` IRIs, typed `owl:hasValue` literal triples, and
  restriction skolems with datatype targets or `owl:onDataRange`; the writer
  round-trips data properties/restrictions/literals; drift includes property
  `kind` and data expression structures. Legacy JSON and authored Turtle
  documents with the same forms digest identically. Imports preserve property
  kinds and fail closed on kind conflicts; lower-profile roots cannot import
  v11 packages (`ONTOLOGY_IMPORT_PROFILE_MISMATCH`).

### `signet-owl-profile-v12`

Profile v12 is the v11 profile plus **bounded named individuals, property
assertions, individual-equality axioms, and the remaining bounded class
constructs**:

- Named `owl:NamedIndividual` declarations (named IRIs; optional
  `urn:sg:property:individual-id` override; default id is the IRI local name),
  individual class typing via `rdf:type <declared class>` and optional class
  types in legacy JSON `individuals: [{ id, types? }]`. Individual labels,
  annotations, and individual subjects on unsupported predicates are refused.
- Object and data property assertions on declared individuals in Turtle
  (`<subject> <declared property> <object-or-typed-literal>`) and legacy JSON
  (`object_property_assertions: [{ subject, property, object }]`,
  `data_property_assertions: [{ subject, property, value, datatype }]`), with
  bounded XSD literal value-space normalization and language-tagged literals
  refused (`OWL_DATA_VALUE_INVALID`); unpaired-surrogate literal values,
  labels, aliases, authored IRIs, and all ids are rejected rather than
  canonicalized to replacement characters (`OWL_DATA_VALUE_INVALID` in
  Turtle/data values, `OWL_TURTLE_SYNTAX` for malformed IRIs, document
  validation or `OWL_AXIOM_UNSUPPORTED` in normalized labels); control
  characters are rejected consistently in concept, property, and individual
  ids (and cache keys use unambiguous JSON-encoded signatures).
- `owl:sameAs` and `owl:differentFrom` between declared individuals (legacy
  JSON `individual_same_as` / `individual_different_from` pairs) and
  anonymous `owl:AllDifferent` blank-node axioms with an `owl:members` or
  `owl:distinctMembers` RDF list of at least two individuals (lowered to
  pairwise `owl:differentFrom`).
- Object-property `owl:hasValue` restrictions with a named individual target
  (legacy JSON `{ type: "objectHasValue", property, individual }`) and
  `owl:oneOf` class expressions enumerating declared individuals (legacy JSON
  `{ type: "oneOf", individuals }`), including inside v7 bounded nested
  expressions. `owl:oneOf` must be an anonymous class expression and requires
  at least one declared individual.
- `owl:hasKey` class axioms on declared (or resolved imported) classes with an
  RDF list of 1–16 distinct declared object/data property IRIs (legacy JSON
  `class_keys: [{ class_id, properties }]`); key axioms are limited to 256 per
  ontology.
- `owl:disjointUnionOf` RDF lists of at least two distinct declared classes on
  a named class (legacy JSON `disjoint_unions: [{ class_id, members }]`),
  lowered during parsing to a class equivalence with the union of its members
  plus pairwise disjointness.
- Exact-local immutable imports resolve imported individual IRIs across the
  import closure (conflict-free individual IRI maps alongside class/property
  maps; both IRI→id and reverse id→IRI conflicts for imported/local classes,
  properties, and individuals fail closed with `OWL_IMPORT_IRI_CONFLICT` /
  `ONTOLOGY_IMPORT_IRI_CONFLICT`); imported individual references materialize
  as stub individual entries for standalone normalization/writer round-trips
  and merge additively (types, assertions, pairs, keys). Lower-profile roots
  cannot resolve or import v12 individuals (`OWL_INDIVIDUAL_AXIOM_UNSUPPORTED`
  / `ONTOLOGY_IMPORT_PROFILE_MISMATCH`). Repeated/permuted legacy JSON and
  Turtle individual pairs, class keys, and disjoint unions are deduplicated
  before their 8,192/256 caps are applied.
- Bounds: 512 individuals, 8,192 total object + data property assertions,
  8,192 individual edges, 8,192 `sameAs` pairs and 8,192 `differentFrom` pairs,
  256 class-key axioms, 16 key properties per class, 1024 individual closure
  rounds, and 8,192 materialized data facts per individual (and the existing
  reasoning step, expression, nested-expression, and class/property limits
  apply).
- Executed bounded individual reasoning (not full OWL 2 DL; per-class/per-role
  closure constraint indexes, cached per-axiom object/data cardinality
  expansion shared across descendants, and contributing-owner-signature-shared
  universal/existential/hasValue/self-role target/datatype and inherited-fact
  caches (including data restriction propagation, deduplicated
  qualified-cardinality existential contribution seeding, copy-on-write shared
  inherited existential arrays, fact-check result reuse by inherited-fact
  array identity, and late universal indexes shared by fact-array identity)
  with indexed deduplication avoid quadratic
  rescanning/re-expansion and charge the bounded reasoning-step budget per
  logical rule application):
  `sameAs` union-find equivalence groups with transitive closure,
  `differentFrom`/equivalence conflicts, `AllDifferent` expansion, type
  closure and disjointness/unsatisfiable-type checks; object edges close over
  superproperties, inverses, symmetric/transitive properties, `hasSelf`,
  bounded property chains, reflexive roles, and class `objectHasValue`
  restrictions; edges derive domain/range and universal types; class
  `objectHasValue`/`oneOf`/existential restrictions interact with individual
  groups (including reverse equivalence inference for matching
  `objectHasValue` edges and `oneOf` member typing/membership constraints);
  reverse equivalence inference is applied to matching restriction `some`
  (object/data), data `hasValue`, `hasSelf`, minimum cardinality (`min 0`
  denotes the top class; ≥2 requires forced-distinct qualifying targets,
  never raw target counts), and sound exact/max cardinality only when a known
  upper bound (functional/max property or class cardinality constraint,
  including max/exact constraints inherited by subproperties and qualified
  maxima combined with a universal range or effective `rdfs:range` covering
  all values) meets
  the bound (exact also needs a forced-distinct lower bound; a datatype-
  qualified max is not treated as a total upper bound) — a bare `cardinality`
  equivalence does not impose a global maximum on unrelated individuals
  under open-world semantics; class-level satisfiability lowers `oneOf`
  subset subsumption/equivalence and checks enumeration compatibility under
  no-unique-name semantics (candidate choices must satisfy explicit
  `differentFrom` and known class disjointness rather than collapsing
  distinct individual ids) both before and after individual reasoning with
  final inferred individual types; class-level `objectHasValue` checks
  include qualified maximum cardinalities and declared, domain/range, and
  full individual-inferred target types (including `oneOf` member typing and
  reverse equivalences) in a post-reasoning fixpoint that uses final
  forced-merge individual groups and propagated `differentFrom`, propagates
  newly unsatisfiable classes to dependent hasValue/existential/positive-
  cardinality classes (with precomputed per-class universal indexes charged
  to the step budget), and fails individuals typed with a newly unsatisfiable
  class;
  data universal restrictions propagate to subproperty existential and
  qualified-minimum checks even without asserted data facts; functional,
  inverse-functional, cardinality, `oneOf`, and key-forced merges are batched
  per round with compatibility and explicit-difference re-checks, and fail on
  incompatible/different values;
  min/max/exact and
  qualified cardinality bounds apply conservative forced-distinct checks
  (max-1 forced merging and compatible-witness typing) without assuming unique
  names; object and data existential restrictions check empty roles,
  unsatisfiable targets, range/universal compatibility, and cardinality room;
  data assertions close over data superproperties and domains, enforce
  effective ranges/universals, functional/max cardinality, qualified
  maxima/minima, canonical numeric/string/boolean value-space equality, and
  combined disjoint-family minimum deficits; `owl:hasKey` merges instances
  whose key values match (canonical data value keys and object value groups)
  unless explicitly `differentFrom` or type-incompatible; `oneOf` equivalence
  types its members and forces incompatible instances to fail; an inconsistent
  individual ontology fails closed with `OWL_INDIVIDUAL_INCONSISTENT`.
- Canonical projection emits `urn:sg:individual:{encodeURIComponent(id)}`
  individual nodes (`owl:NamedIndividual`, class `rdf:type`), canonical
  `owl:sameAs`/`owl:differentFrom` pairs, property assertion triples, typed
  data-assertion literals, `owl:hasKey` RDF-list triples, and the existing
  `objectHasValue`/`oneOf` expression skolems; legacy JSON and authored Turtle
  documents with the same forms digest identically. The writer round-trips
  individuals, assertions, pairs, class keys, and source individual IRIs;
  drift adds v12 change categories/counts for individuals, pairs, assertions,
  and class keys alongside `objectHasValue`/`oneOf` expression structures.

## Refusal matrix (profiles v1/v2/v3/v4/v5/v6/v7/v8/v9/v10/v11/v12)

Every profile fails closed on constructs outside its executed subset.
Errors are thrown as `OwlOntologyError` with a stable `code` and a
`[CODE]` prefixed message; registration maps them to
`ONTOLOGY_PACKAGE_INVALID` (HTTP 400).

| Code | Refused construct |
| --- | --- |
| `OWL_TURTLE_SYNTAX` | Malformed Turtle or unpaired-surrogate authored IRI |
| `OWL_PROFILE_UNKNOWN` | Unknown `reasoning_profile` value |
| `OWL_PROFILE_MISMATCH` | Envelope and legacy document profiles disagree |
| `OWL_CLASS_REQUIRED` | No `owl:Class` declarations |
| `OWL_BLANK_NODE_UNSUPPORTED` | Blank-node concepts, arbitrary blank-node axioms |
| `OWL_CONCEPT_ID_INVALID` / `OWL_CONCEPT_ID_AMBIGUOUS` / `OWL_DUPLICATE_CONCEPT` | Invalid, colliding, or duplicate concept binding ids |
| `OWL_EXTERNAL_IRI_UNSUPPORTED` | Undeclared/external class or property IRIs in axiom/restriction positions |
| `OWL_UNKNOWN_CONCEPT` | Expression/subclass/disjoint references to unknown ids |
| `OWL_SKOS_UNSUPPORTED` | Any `skos:*` term in v1–v4; in v5+ any SKOS term/type outside the bounded mapping (`skos:Concept`, `skos:prefLabel`, `skos:altLabel`, `skos:broader`, `skos:narrower`) |
| `OWL_SKOS_MAPPING_CONFLICT` | Malformed/multiple SKOS labels, non-string/hidden labels, non-literal aliases, or non-IRI broader/narrower targets in v5+ |
| `OWL_IMPORTS_UNSUPPORTED` | `owl:imports` in profiles v1/v2 (use profile v3+ for local immutable imports; network imports are never supported) |
| `OWL_IMPORT_REF_INVALID` / `OWL_EXTERNAL_IMPORT_UNSUPPORTED` / `OWL_IMPORT_SUBJECT_UNSUPPORTED` | Malformed/non-local v3 import refs, HTTP/external import IRIs, or `owl:imports` outside the `owl:Ontology` header |
| `OWL_RESTRICTION_UNSUPPORTED` | `owl:Restriction` and all restriction predicates in v2/v3; in v4+ named/malformed restriction subjects and predicates outside anonymous restrictions; in v4–v9 `owl:hasSelf`, cardinality predicates, and `owl:onClass`; `owl:hasValue`/`owl:onDataRange` in v1–v10; in v11 object-property `owl:hasValue` (individuals), data-property `owl:hasSelf`, and predicate/kind combinations outside the bounded object/data fragments; object-property `owl:hasValue` without a named individual target or with non-individual qualifiers in v12 |
| `OWL_DATA_RANGE_UNSUPPORTED` | Unsupported datatype outside the four bounded XSD types (`xsd:string`/`xsd:boolean`/`xsd:integer`/`xsd:decimal`), datatype targets that are not declared datatype IRIs, or concept IRIs used as data-property ranges |
| `OWL_DATA_VALUE_INVALID` | Malformed data literal lexical forms, language-tagged literals, unpaired-surrogate literal values, or non-string literal values in `owl:hasValue`/legacy JSON data expressions |
| `OWL_PROPERTY_KIND_MISMATCH` | Cross-kind property references (object/data property subproperty, equivalent/inverse/disjoint/chain target, restriction property kind, or imported property-kind conflict) |
| `OWL_RESTRICTION_INVALID` | Malformed restriction (missing/duplicate `owl:onProperty`, missing/multiple restriction predicates, conflicting `some`/`all`/`hasValue`/cardinality/`hasSelf`, non-IRI property/target, `hasSelf` other than boolean `true`, negative/non-integer/unbounded cardinality, missing required `owl:onClass`/`owl:onDataRange` or qualifier on unqualified cardinality, wrong qualifier kind, non-named qualifier) |
| `OWL_PROPERTY_AXIOM_UNSUPPORTED` | All property declarations/axioms in v2/v3; in v4–v10 datatype/annotation property types and property characteristics before v8; in v4+ datatype/annotation properties and non-named class/property overlaps, and property axioms outside `rdfs:subPropertyOf`/`rdfs:domain`/`rdfs:range` (plus `owl:equivalentProperty` in v6+, `owl:inverseOf`/characteristics in v8+, and `owl:propertyDisjointWith`/`owl:propertyChainAxiom` in v9+): `equivalentProperty` in v4/v5, `inverseOf`/characteristics before v8, `propertyDisjointWith`/`propertyChainAxiom` before v9, `hasKey` before v12, and in v11+ data properties with object-only axioms/characteristics or non-datatype property declarations |
| `OWL_PROPERTY_ID_INVALID` / `OWL_PROPERTY_ID_AMBIGUOUS` / `OWL_PROPERTY_CYCLE` | Invalid/colliding property ids (including an IRI/id declared as both object and data property), cyclic `rdfs:subPropertyOf`/inverse role hierarchies, or self/equivalent-group cycles |
| `OWL_PROPERTY_INVERSE_CONFLICT` | Conflicting or ambiguous `owl:inverseOf` declarations (for example a symmetric property/equivalence group with a distinct inverse, multiple distinct inverse targets, or conflicting imported inverse groups) |
| `OWL_PROPERTY_CHAIN_INVALID` | Empty/malformed `owl:propertyChainAxiom` RDF lists or non-property chain members in v9+ |
| `ONTOLOGY_IMPORT_PROFILE_MISMATCH` | Any root importing a package with a higher reasoning profile (semantics would be narrowed) |
| `ONTOLOGY_IMPORT_IRI_CONFLICT` / `OWL_IMPORT_IRI_CONFLICT` | Resolved import-closure IRIs mapping to conflicting concept/property/individual ids (both IRI→id and reverse id→IRI collisions across imported/local maps) or multiple kinds (`ONTOLOGY_PACKAGE_INVALID` message) |
| `OWL_INDIVIDUAL_AXIOM_UNSUPPORTED` | `owl:NamedIndividual`, individual `sameAs`/`differentFrom`, `distinctMembers`, and individual fields before v12; in v12 malformed individual declarations/assertions, blank-node named individuals, and individual statements on unsupported predicates or object/data mismatches not covered by a more specific code |
| `OWL_UNKNOWN_INDIVIDUAL` | Legacy JSON individual references (types, pairs, assertions, `oneOf`, `objectHasValue`) to undeclared individual ids |
| `OWL_INDIVIDUAL_ID_INVALID` / `OWL_INDIVIDUAL_ID_AMBIGUOUS` | Invalid, non-string, empty, control-character, or colliding `urn:sg:property:individual-id` overrides / derived individual ids |
| `OWL_INDIVIDUAL_INCONSISTENT` | Individual reasoning contradiction (sameAs/differentFrom conflict, AllDifferent conflict, disjoint/unsatisfiable types, domain/range/universal conflicts, functional/inverse-functional merges, cardinality/qualified conflicts, existential incompatibility, data range/universal/cardinality deficits, `oneOf` membership, or `hasKey` forbidden merge) |
| `OWL_KEY_INVALID` / `OWL_ALL_DIFFERENT_INVALID` / `OWL_DISJOINT_UNION_INVALID` | Empty/malformed `owl:hasKey`, `owl:AllDifferent` (`owl:members`/`owl:distinctMembers`, fewer than two members, non-blank axiom), or `owl:disjointUnionOf` (fewer than two distinct members, self member, unknown class) |
| `OWL_ONE_OF_UNSUPPORTED` / `OWL_DISJOINT_UNION_UNSUPPORTED` | `owl:oneOf` and `owl:disjointUnionOf` before v12; malformed/empty `owl:oneOf` |
| `OWL_EXPRESSION_INVALID` / `OWL_EXPRESSION_ARITY_INVALID` | Malformed expressions or empty union/intersection lists |
| `OWL_EXPRESSION_FORM_UNSUPPORTED` | `owl:unionOf`/`intersectionOf`/`complementOf`/`oneOf` used directly on a named class instead of an anonymous expression object |
| `OWL_EXPRESSION_SUBJECT_UNSUPPORTED` | Class expressions/RDF lists used as subjects of class axioms |
| `OWL_NESTED_EXPRESSION_UNSUPPORTED` | Nested class expressions in profiles v1–v6 |
| `OWL_EXPRESSION_CYCLE` | Blank-node class-expression graph cycles in v7 |
| `OWL_ALIAS_INVALID` | Invalid concept aliases or aliases on a pre-v5 profile rejected by the normalized-model guard |
| `OWL_DISJOINT_EXPRESSION_UNSUPPORTED` | Expression operands to `owl:disjointWith` |
| `OWL_ALL_DISJOINT_INVALID` / `OWL_ALL_DISJOINT_ARITY_INVALID` | Non-anonymous or malformed `owl:AllDisjointClasses`, or fewer than two members |
| `OWL_LIST_INVALID` / `OWL_LIST_CYCLE` | Malformed or cyclic RDF lists |
| `OWL_AXIOM_UNSUPPORTED` | Any other statement on concepts, headers, expressions, or lists |
| `OWL_LIMIT_EXCEEDED` | More than 4096 concepts, 1024 expressions, 512 properties, 16 direct imports, 64 aliases per concept, nested expression depth 4, 4096 nested-expression nodes, 4096 derived property facts, property chain length 8, 256 property-chain axioms, 50,000 property-disjoint pairs, cardinality value 100, data literal length 1000 characters, 512 individuals, 8192 deduplicated individual assertions/edges/pairs, 256 deduplicated class keys or disjoint-union axioms, or 16 key properties (`OWL_REASONING_BUDGET_EXCEEDED` for derived fact/edge/round/reasoning budget overflow) |
| `OWL_REASONING_BUDGET_EXCEEDED` | More than 512 closure rounds, 1024 individual closure/outer rounds, 2,000,000 reasoning steps, 8192 materialized data facts per class/individual, or 8192 individual edges |
| `OWL_ONTOLOGY_UNSATISFIABLE` | Any declared class is unsatisfiable under normalized semantics (registration fail-closed) |

Deferred deliberately: annotation properties, datatypes outside the bounded
four-type data fragment (for example `xsd:dateTime`, derived XSD types beyond
`xsd:integer`/`xsd:decimal` compatibility, and language-tagged literals),
data-property equivalence/inverse/disjointness/chains, individual labels or
other annotations, unbounded SKOS semantics and SKOS terms outside the bounded
v5 mapping, nested expressions beyond the v7 depth/node bounds, complete OWL 2
DL individual/role reasoning beyond the documented bounded v12 rules (for
example arbitrary existential disjunctions, nominals outside `oneOf`, and full
unique-name/closed-world reasoning), network or external-URI IRI resolution
beyond exact local immutable packages, and an external reasoner adapter. A
future profile version may add these; they are not accepted today.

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
- **Profile v4+ property axioms**: named `super_properties` form a cycle-free
  closure; existential restrictions propagate to superproperties and universal
  restrictions propagate to subproperties; effective domains/ranges include
  superproperty axioms; existential facts derive effective domain
  superclasses; reverse restriction equivalences derive subclass edges;
  existential witnesses with incompatible target/range/universal constraints
  (or unsatisfiable target classes) make the owning class unsatisfiable.
- **Profile v5 aliases**: SKOS labels/aliases map into the single concept
  label and sorted/deduped aliases (bounded by 64 per concept).
- **Profile v6 equivalent properties**: symmetric transitive equivalence
  groups cooperate with superproperty closure; group-level superproperty cycles
  fail closed.
- **Profile v7 nested expressions**: nested operands compile to deterministic
  internal synthetic class nodes with flat equivalences before the bounded
  fixpoint; public model output is filtered back to declared concepts (minimal
  real direct parents, real ancestor closure, real disjoint pairs/groups) and
  v7 adds union common-superclass inference. Validation checks pairwise and
  multi-claim conjunction conflicts against the internal expanded model.
- **Profile v8 property characteristics and inverse roles**: equivalence groups
  and inverse role groups compute effective characteristics, swapped/merged
  domains/ranges, empty roles, and the bounded witness/chain/universal
  consequences above (functional witness sharing, transitive existential
  propagation, symmetric/inverse universal propagation, reflexive universal and
  domain/range constraints, empty-role unsatisfiability, and fail-closed
  global inconsistency).
- **Profile v9 property disjointness and chains**: disjoint role pairs
  (equivalence/inverse/asymmetric closure) mark roles below disjoint
  superroles empty; chain length-1 axioms join the role superproperty graph;
  length 2–8 chains (and inverse mirrors) derive existential facts over
  bounded chain paths within the existing derived-fact and reasoning budgets.
- **Profile v10 cardinality and `hasSelf`**: owner-inherited cardinality/hasSelf
  facts, qualified-min existential derivation, `hasSelf` domain/range/universal
  and single-witness consequences, functional/max-1 witness equality, and the
  bounded open-world numeric/qualified/disjoint-witness conflict checks.
- **Profile v11 bounded data properties**: data subproperty closures,
  effective data domains/range constraints/functional inheritance,
  some/hasValue/min propagation to superproperties, universal/max
  propagation to subproperties, exact min/max propagation, qualified-min
  existential derivation, domain inference from positive data facts, canonical
  value-space literal checks, distinct-value/qualified lower bounds, and
  reverse data equivalence matching within the shared fixpoint/step budgets.
- **Profile v12 bounded individuals**: `sameAs` union-find groups and
  transitive consistency, `differentFrom`/`AllDifferent`/disjoint-type checks,
  assertion edge closures (superproperties/inverses/symmetry/transitivity/
  chains/`hasSelf`/reflexive roles/`objectHasValue` class facts), domain/range
  and universal type inference, reverse `objectHasValue` equivalence and
  `oneOf` member/membership consequences, conservative functional/inverse-
  functional/cardinality forced merges, existential restriction checks,
  data restriction/range/universal/cardinality and combined disjoint-family
  deficits, and `owl:hasKey` merges, with class-key/assertion/edge/round caps
  and `OWL_INDIVIDUAL_INCONSISTENT` fail-closed reporting. Class-level
  satisfiability also checks `objectHasValue` role constraints and target
  individual declared classes.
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
- v5 adds `skos:altLabel` triples for concept aliases.
- v6 adds `owl:equivalentProperty` pairs for normalized property equivalence
  groups.
- v7 projects nested expressions recursively: nested operands/targets refer to
  their own deterministic class-expression skolem IRIs inside `owl:unionOf`/
  `intersectionOf` RDF lists, `owl:complementOf`, or restriction target
  positions, with recursively deterministic list IRIs.
- v8 projects property characteristic classes (`owl:FunctionalProperty`,
  `owl:InverseFunctionalProperty`, `owl:TransitiveProperty`,
  `owl:SymmetricProperty`, `owl:AsymmetricProperty`,
  `owl:ReflexiveProperty`, `owl:IrreflexiveProperty`) and canonical
  `owl:inverseOf` pairs.
- v9 projects canonical `owl:propertyDisjointWith` pairs and
  `owl:propertyChainAxiom` RDF lists with deterministic skolem list IRIs.
- v10 projects `owl:hasSelf` boolean restrictions and cardinality predicates
  with integer literals and optional `owl:onClass` restrictions.
- v11 projects data properties as `owl:DatatypeProperty` nodes with datatype
  `rdfs:range` IRIs, and data restrictions as skolem `owl:Restriction` nodes
  with datatype `owl:someValuesFrom`/`owl:allValuesFrom`, typed `owl:hasValue`
  literal triples, and cardinality predicates with optional `owl:onDataRange`.
- v12 projects individuals as `urn:sg:individual:{encodeURIComponent(id)}`
  nodes typed `owl:NamedIndividual` and their declared classes, canonical
  `owl:sameAs`/`owl:differentFrom` pairs, property-assertion triples
  (including typed data literals), `owl:hasKey` RDF-list triples on classes,
  and `objectHasValue`/`oneOf` expression skolems; these triples are additive
  so v1–v11 canonical digests are unchanged.

## Writer, promotion, and de-facto review

The deterministic authored-OWL writer preserves profile v2–v12 axioms (named
and expression equivalences, nested subclass expressions, object/data-property
definitions/restrictions/equivalentProperty groups, individuals/assertions/
pairs/class keys, aliases, normalized parents/disjoint pairs, and local
imports) and source class/property/individual IRIs, and re-parses its own
output to verify that the normalized semantic signature, property/individual
IRI mappings, and imports survive; any lossy document is refused. External
imported-IRI references are materialized in the importing package as stub id
entries and written as local declarations/axioms; the import refs keep the
effective merged semantics identical by concept/property/individual id.
De-facto promotion writes into a NEW package version:

- within-format OWL sources stay their profile (v2–v12) and keep class/
  property/individual IRIs and axioms;
- legacy JSON v2–v12 sources stay legacy JSON with all fields preserved;
- one-way legacy JSON → authored OWL conversion carries v2–v12 fields when present;
- authored OWL → legacy JSON remains refused (never drop class IRIs).

## Read surfaces

Ontology package details (API, MCP `registry.list_ontology_packages`/
`registry.get_ontology_package`, TS/Python SDKs, CLI `ontology-packages`, and
the read-only webapp `/packages` page) expose:

- `reasoning_profile` (`signet-owl-profile-v1` through
  `signet-owl-profile-v12`)
- `normalized_axiom_counts` (`concepts`, `subclass_relationships`,
  `disjoint_pairs`, `equivalences`, `subclass_expressions`, plus v4+
  `properties`/`property_restrictions`; `properties` counts object and data
  properties and `property_restrictions` counts object and data restriction
  expressions; v12+ `individuals`, `individual_assertions`, and `class_keys`;
  effective merged document for v3+)
- `imports` (sorted `version@sha256:<hex>` local refs for profile v3+; empty for v1/v2)
- canonical RDF digest/artifact URN

Profile v2–v12 validation reports add ontology-layer reasoning evidence
(`ontology_reasoning_profile`, `ontology_normalized_axiom_counts`, and
`ontology_normalized_model_sha256`). Advisory drift reports for profile v2–v12
comparisons add `reasoning_profile_changed` and the additional change
categories/counts (`added_equivalences`, `removed_equivalences`,
`added_subclass_expressions`, `removed_subclass_expressions`, v5+
`alias_changes`, v4+ `added_properties`/`removed_properties`/
`changed_properties`, including property `kind` and nested/data expression
structures and equivalent property lists, and v12+ `added_individuals`/
`removed_individuals`/`changed_individuals`, individual `sameAs`/
`differentFrom` pair additions/removals, object/data property assertion
additions/removals, and class-key additions/removals, plus
`objectHasValue`/`oneOf` expression shapes) while legacy v1 drift responses
keep their exact historical shape. Current declarations,
recertification impact, and revalidation consume the canonical semantic digest
and normalized documents without changing lifecycle semantics. All read
surfaces remain read-only; package creation stays API-only.
