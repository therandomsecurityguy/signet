/**
 * Authored OWL Turtle ontology packages: parsing and validation.
 *
 * Two versioned, totally-projected profiles are supported:
 *
 * `signet-owl-profile-v1` (the default, historical subset):
 * - `owl:Class` declarations (named IRIs; >=1 required)
 * - `rdfs:subClassOf` between declared classes (parents, as declared — no
 *   external classes, no blank nodes)
 * - `owl:disjointWith` between declared classes (symmetric; normalized)
 * - `rdfs:label` (string literal)
 * - optional `urn:sg:property:concept-id` override (string literal) — the
 *   claim-binding identifier; defaults to the class IRI's local name
 *   (`#` fragment, else last `/` or `:` segment)
 * - an `owl:Ontology` header node with `rdfs:label`
 *
 * `signet-owl-profile-v2` (class-level axioms only) adds:
 * - named-class equivalence (`owl:equivalentClass` between declared classes
 *   or a simple class expression)
 * - `owl:AllDisjointClasses` with `owl:members` RDF lists of declared classes
 *   (lowered to pairwise disjointness)
 * - flat class expressions over declared classes in `rdfs:subClassOf` and
 *   `owl:equivalentClass` object position: `owl:unionOf`,
 *   `owl:intersectionOf`, `owl:complementOf`
 * - `rdfs:label` (at most one per concept), `urn:sg:property:concept-id`
 *
 * `signet-owl-profile-v3` adds exact local immutable package imports
 * (`owl:imports` on the ontology header).
 *
 * `signet-owl-profile-v4` adds bounded object-property axioms and simple
 * property restrictions:
 * - named `owl:ObjectProperty` declarations with `rdfs:subPropertyOf`,
 *   `rdfs:domain`, `rdfs:range`, `rdfs:label`, and optional
 *   `urn:sg:property:property-id`
 * - anonymous `owl:Restriction` blank nodes with exactly one
 *   `owl:onProperty <declared property>` and exactly one `owl:someValuesFrom`
 *   or `owl:allValuesFrom <declared class>` in class-expression object
 *   positions
 *
 * `signet-owl-profile-v5` adds bounded SKOS mapping (`skos:Concept`,
 * `skos:prefLabel`, `skos:altLabel` aliases, `skos:broader`/`skos:narrower`);
 * `signet-owl-profile-v6` adds imported-closure IRI resolution and
 * `owl:equivalentProperty`; `signet-owl-profile-v7` adds bounded recursive
 * nested class expressions (depth 4 / 4096 nodes); `signet-owl-profile-v8`
 * adds bounded property characteristics and `owl:inverseOf`.
 *
 * Profiles refuse every construct whose semantics they do not execute, with a
 * stable error code. Nothing outside the selected profile is silently narrowed.
 */

import { Parser, Store, type Quad, type Quad_Subject, type Term } from 'n3';

import {
  classExpressionKey,
  classExpressionNestingDepth,
  classExpressionNodeCount,
  ONTOLOGY_MAX_ALIASES,
  ONTOLOGY_MAX_CLASS_KEYS,
  ONTOLOGY_MAX_CONCEPTS,
  ONTOLOGY_MAX_DISJOINT_PAIRS,
  ONTOLOGY_MAX_EXPRESSIONS,
  ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS,
  ONTOLOGY_MAX_INDIVIDUALS,
  ONTOLOGY_MAX_KEY_PROPERTIES,
  ONTOLOGY_MAX_NESTED_EXPRESSION_DEPTH,
  ONTOLOGY_MAX_NESTED_EXPRESSION_NODES,
  ONTOLOGY_MAX_OBJECT_CARDINALITY,
  ONTOLOGY_MAX_PROPERTIES,
  ONTOLOGY_MAX_PROPERTY_CHAIN_AXIOMS,
  ONTOLOGY_MAX_PROPERTY_CHAIN_LENGTH,
} from './normalized-ontology.js';
import {
  ONTOLOGY_REASONING_PROFILES,
  ontologyProfileRank,
  ontologyProfileSupportsClassExpressions,
  ontologyProfileSupportsDataProperties,
  ontologyProfileSupportsEquivalentProperty,
  ontologyProfileSupportsHasSelf,
  ontologyProfileSupportsImportedIriResolution,
  ontologyProfileSupportsImports,
  ontologyProfileSupportsIndividuals,
  ontologyProfileSupportsInverseOf,
  ontologyProfileSupportsObjectCardinality,
  ontologyProfileSupportsNestedExpressions,
  ontologyProfileSupportsObjectProperties,
  ontologyProfileSupportsPropertyChains,
  ontologyProfileSupportsPropertyCharacteristics,
  ontologyProfileSupportsPropertyDisjointWith,
  ontologyProfileSupportsSkosMapping,
  type OntologyReasoningProfile,
} from './ontology-profiles.js';
import {
  isWellFormedUnicode,
  normalizeOntologyDataLiteral,
  requireOntologyDataDatatype,
  OntologyDataError,
  type OntologyDataDatatype,
} from './ontology-data.js';
import {
  formatOntologyImportRef,
  ONTOLOGY_MAX_DIRECT_IMPORTS,
  parseOntologyImportUrn,
  type OntologyImportRef,
} from './ontology-imports.js';
import {
  parseOntologyDocument,
  type OntologyClassExpression,
  type OntologyClassKey,
  type OntologyConcept,
  type OntologyDataAssertion,
  type OntologyDocument,
  type OntologyEquivalence,
  type OntologyIndividual,
  type OntologyKind,
  type OntologyObjectAssertion,
  type OntologyPropertyCharacteristic,
  type OntologyPropertyDefinition,
  type OntologySubclassExpression,
} from './ontology-validator.js';

const OWL_NS = 'http://www.w3.org/2002/07/owl#';
const RDFS_NS = 'http://www.w3.org/2000/01/rdf-schema#';
const RDF_NS = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#';
const SKOS_NS = 'http://www.w3.org/2004/02/skos/core#';
const RDF_TYPE = `${RDF_NS}type`;
const RDF_FIRST = `${RDF_NS}first`;
const RDF_REST = `${RDF_NS}rest`;
const RDF_NIL = `${RDF_NS}nil`;
const CONCEPT_ID = 'urn:sg:property:concept-id';
const PROPERTY_ID = 'urn:sg:property:property-id';
const INDIVIDUAL_ID = 'urn:sg:property:individual-id';
const SKOS_CONCEPT = `${SKOS_NS}Concept`;
const SKOS_PREF_LABEL = `${SKOS_NS}prefLabel`;
const SKOS_ALT_LABEL = `${SKOS_NS}altLabel`;
const SKOS_BROADER = `${SKOS_NS}broader`;
const SKOS_NARROWER = `${SKOS_NS}narrower`;
const SUPPORTED_SKOS_PREDICATES = new Set([
  SKOS_PREF_LABEL,
  SKOS_ALT_LABEL,
  SKOS_BROADER,
  SKOS_NARROWER,
]);

const OWL_ONTOLOGY = `${OWL_NS}Ontology`;
const OWL_CLASS = `${OWL_NS}Class`;
const OWL_RESTRICTION = `${OWL_NS}Restriction`;
const OWL_ALL_DISJOINT_CLASSES = `${OWL_NS}AllDisjointClasses`;
const OWL_ALL_DIFFERENT = `${OWL_NS}AllDifferent`;
const OWL_NAMED_INDIVIDUAL = `${OWL_NS}NamedIndividual`;
const OWL_OBJECT_PROPERTY = `${OWL_NS}ObjectProperty`;
const OWL_DATATYPE_PROPERTY = `${OWL_NS}DatatypeProperty`;
const OWL_ON_PROPERTY = `${OWL_NS}onProperty`;
const OWL_SOME_VALUES_FROM = `${OWL_NS}someValuesFrom`;
const OWL_ALL_VALUES_FROM = `${OWL_NS}allValuesFrom`;
const OWL_HAS_VALUE = `${OWL_NS}hasValue`;
const OWL_ON_DATA_RANGE = `${OWL_NS}onDataRange`;
const RDFS_SUBPROPERTY_OF = `${RDFS_NS}subPropertyOf`;
const RDFS_DOMAIN = `${RDFS_NS}domain`;
const RDFS_RANGE = `${RDFS_NS}range`;
const RDFS_SUBCLASS_OF = `${RDFS_NS}subClassOf`;
const RDFS_LABEL = `${RDFS_NS}label`;
const OWL_EQUIVALENT_CLASS = `${OWL_NS}equivalentClass`;
const OWL_DISJOINT_WITH = `${OWL_NS}disjointWith`;
const OWL_UNION_OF = `${OWL_NS}unionOf`;
const OWL_INTERSECTION_OF = `${OWL_NS}intersectionOf`;
const OWL_COMPLEMENT_OF = `${OWL_NS}complementOf`;
const OWL_MEMBERS = `${OWL_NS}members`;

const REJECTED_PREDICATES: Array<{ predicate: string; label: string }> = [
  { predicate: `${OWL_NS}equivalentClass`, label: 'owl:equivalentClass' },
  { predicate: `${OWL_NS}unionOf`, label: 'owl:unionOf' },
  { predicate: `${OWL_NS}intersectionOf`, label: 'owl:intersectionOf' },
  { predicate: `${OWL_NS}complementOf`, label: 'owl:complementOf' },
  { predicate: `${OWL_NS}oneOf`, label: 'owl:oneOf' },
  { predicate: `${OWL_NS}imports`, label: 'owl:imports' },
];

const OWL_RESTRICTION_PREDICATES = new Set(
  [
    'onProperty',
    'someValuesFrom',
    'allValuesFrom',
    'hasValue',
    'hasSelf',
    'cardinality',
    'minCardinality',
    'maxCardinality',
    'qualifiedCardinality',
    'minQualifiedCardinality',
    'maxQualifiedCardinality',
    'onClass',
    'onDataRange',
  ].map((name) => `${OWL_NS}${name}`),
);

const OWL_PROPERTY_TYPES = new Set(
  [
    'ObjectProperty',
    'DatatypeProperty',
    'AnnotationProperty',
    'OntologyProperty',
    'FunctionalProperty',
    'InverseFunctionalProperty',
    'TransitiveProperty',
    'SymmetricProperty',
    'AsymmetricProperty',
    'ReflexiveProperty',
    'IrreflexiveProperty',
  ].map((name) => `${OWL_NS}${name}`),
);

const OWL_PROPERTY_PREDICATES = new Set(
  [
    'equivalentProperty',
    'propertyDisjointWith',
    'inverseOf',
    'propertyChainAxiom',
    'hasKey',
  ].map((name) => `${OWL_NS}${name}`),
);

const OWL_INVERSE_OF = `${OWL_NS}inverseOf`;
const OWL_PROPERTY_DISJOINT_WITH = `${OWL_NS}propertyDisjointWith`;
const OWL_PROPERTY_CHAIN_AXIOM = `${OWL_NS}propertyChainAxiom`;
const OWL_HAS_SELF = `${OWL_NS}hasSelf`;
const OWL_ON_CLASS = `${OWL_NS}onClass`;
const OWL_CARDINALITY_PREDICATE_INFO = new Map<
  string,
  { kind: 'min' | 'max' | 'exact'; qualified: boolean }
>([
  [`${OWL_NS}minCardinality`, { kind: 'min', qualified: false }],
  [`${OWL_NS}maxCardinality`, { kind: 'max', qualified: false }],
  [`${OWL_NS}cardinality`, { kind: 'exact', qualified: false }],
  [`${OWL_NS}minQualifiedCardinality`, { kind: 'min', qualified: true }],
  [`${OWL_NS}maxQualifiedCardinality`, { kind: 'max', qualified: true }],
  [`${OWL_NS}qualifiedCardinality`, { kind: 'exact', qualified: true }],
]);
const XSD_BOOLEAN = 'http://www.w3.org/2001/XMLSchema#boolean';
const XSD_INTEGER = 'http://www.w3.org/2001/XMLSchema#integer';
const XSD_NON_NEGATIVE_INTEGER = 'http://www.w3.org/2001/XMLSchema#nonNegativeInteger';
const OWL_CHARACTERISTIC_TYPE_TO_NAME = new Map<string, OntologyPropertyCharacteristic>([
  [`${OWL_NS}FunctionalProperty`, 'functional'],
  [`${OWL_NS}InverseFunctionalProperty`, 'inverse_functional'],
  [`${OWL_NS}TransitiveProperty`, 'transitive'],
  [`${OWL_NS}SymmetricProperty`, 'symmetric'],
  [`${OWL_NS}AsymmetricProperty`, 'asymmetric'],
  [`${OWL_NS}ReflexiveProperty`, 'reflexive'],
  [`${OWL_NS}IrreflexiveProperty`, 'irreflexive'],
]);

const OWL_INDIVIDUAL_PREDICATES = new Set(
  ['sameAs', 'differentFrom', 'distinctMembers'].map((name) => `${OWL_NS}${name}`),
);

const OWL_ONE_OF = `${OWL_NS}oneOf`;
const OWL_DISJOINT_UNION_OF = `${OWL_NS}disjointUnionOf`;
const OWL_IMPORTS = `${OWL_NS}imports`;
const OWL_EQUIVALENT_PROPERTY = `${OWL_NS}equivalentProperty`;
const OWL_HAS_KEY = `${OWL_NS}hasKey`;
const OWL_SAME_AS = `${OWL_NS}sameAs`;
const OWL_DIFFERENT_FROM = `${OWL_NS}differentFrom`;
const OWL_DISTINCT_MEMBERS = `${OWL_NS}distinctMembers`;

export class OwlOntologyError extends Error {
  constructor(
    message: string,
    readonly code: string = 'OWL_ONTOLOGY_INVALID',
  ) {
    super(message);
    this.name = 'OwlOntologyError';
  }
}

function v2Error(code: string, message: string): OwlOntologyError {
  return new OwlOntologyError(`[${code}] ${message}`, code);
}

const XSD_STRING = 'http://www.w3.org/2001/XMLSchema#string';
const RDF_LANG_STRING = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#langString';

function isStringLiteral(term: Term): boolean {
  if (term.termType !== 'Literal') return false;
  const datatype = term.datatype?.value;
  return datatype === undefined || datatype === XSD_STRING || datatype === RDF_LANG_STRING;
}

export type ProjectedOwlOntology = {
  concepts: OntologyConcept[];
  disjoint: Array<[string, string]>;
  /** Concept id -> declared class IRI (insertion deterministic by id). */
  iri_by_id: Record<string, string>;
  reasoning_profile?: OntologyReasoningProfile;
  equivalences?: OntologyEquivalence[];
  subclass_expressions?: OntologySubclassExpression[];
  imports?: OntologyImportRef[];
  properties?: OntologyPropertyDefinition[];
  /** Property id -> authored property IRI (insertion deterministic by id). */
  property_iri_by_id?: Record<string, string>;
  individuals?: OntologyIndividual[];
  individual_same_as?: Array<[string, string]>;
  individual_different_from?: Array<[string, string]>;
  object_property_assertions?: OntologyObjectAssertion[];
  data_property_assertions?: OntologyDataAssertion[];
  class_keys?: OntologyClassKey[];
  /** Individual id -> authored individual IRI (including referenced imported stubs). */
  individual_iri_by_id?: Record<string, string>;
  /** Individual id -> locally declared authored individual IRI. */
  local_individual_iri_by_id?: Record<string, string>;
};

export function owlReasoningProfileFromValue(value: unknown): OntologyReasoningProfile {
  if (value === undefined || value === null) return 'signet-owl-profile-v1';
  if (
    typeof value === 'string' &&
    ONTOLOGY_REASONING_PROFILES.includes(value as OntologyReasoningProfile)
  ) {
    return value as OntologyReasoningProfile;
  }
  throw v2Error(
    'OWL_PROFILE_UNKNOWN',
    `Unknown ontology reasoning_profile ${JSON.stringify(value)}; expected ${ONTOLOGY_REASONING_PROFILES.map((profile) => JSON.stringify(profile)).join(', ')}.`,
  );
}

/** Convert a projected OWL ontology into the shared document model. */
export function ontologyDocumentFromProjected(
  projected: ProjectedOwlOntology,
  kind: OntologyKind,
): OntologyDocument {
  const profile = projected.reasoning_profile;
  if (!profile || profile === 'signet-owl-profile-v1') {
    return { kind, concepts: projected.concepts, disjoint: projected.disjoint };
  }
  if (profile === 'signet-owl-profile-v2') {
    return {
      kind,
      concepts: projected.concepts,
      disjoint: projected.disjoint,
      reasoning_profile: 'signet-owl-profile-v2',
      equivalences: projected.equivalences ?? [],
      subclass_expressions: projected.subclass_expressions ?? [],
    };
  }
  if (profile === 'signet-owl-profile-v3') {
    return {
      kind,
      concepts: projected.concepts,
      disjoint: projected.disjoint,
      reasoning_profile: 'signet-owl-profile-v3',
      equivalences: projected.equivalences ?? [],
      subclass_expressions: projected.subclass_expressions ?? [],
      imports: projected.imports ?? [],
    };
  }
  const base = {
    kind,
    concepts: projected.concepts,
    disjoint: projected.disjoint,
    reasoning_profile: profile,
    equivalences: projected.equivalences ?? [],
    subclass_expressions: projected.subclass_expressions ?? [],
    imports: projected.imports ?? [],
    properties: projected.properties ?? [],
  };
  if (ontologyProfileRank(profile) < 12) return base;
  return {
    ...base,
    individuals: projected.individuals ?? [],
    individual_same_as: projected.individual_same_as ?? [],
    individual_different_from: projected.individual_different_from ?? [],
    object_property_assertions: projected.object_property_assertions ?? [],
    data_property_assertions: projected.data_property_assertions ?? [],
    class_keys: projected.class_keys ?? [],
    ...(projected.individual_iri_by_id
      ? { individual_iri_by_id: projected.individual_iri_by_id }
      : {}),
  };
}

export type ParsedOntologyEnvelopeDocument = {
  document: OntologyDocument;
  format: 'legacy-json-v1' | 'owl-turtle';
  reasoning_profile: OntologyReasoningProfile;
};

/**
 * Parse an ontology package envelope's `ontology` field (and optional
 * `ontology_kind` / `reasoning_profile`) into the shared document model.
 */
export function parseOntologyEnvelopeDocument(
  envelope: {
    ontology_format?: unknown;
    ontology?: unknown;
    ontology_kind?: unknown;
    reasoning_profile?: unknown;
  },
  options: {
    kind?: OntologyKind;
    imported_class_iris?: ReadonlyMap<string, string>;
    imported_property_iris?: ReadonlyMap<string, string>;
    imported_data_property_iris?: ReadonlySet<string>;
    imported_individual_iris?: ReadonlyMap<string, string>;
  } = {},
): ParsedOntologyEnvelopeDocument {
  if (envelope.ontology_format === 'owl-turtle') {
    if (typeof envelope.ontology !== 'string') {
      throw v2Error('OWL_TURTLE_SYNTAX', 'ontology must be a Turtle string when ontology_format is "owl-turtle".');
    }
    const envelopeKind =
      envelope.ontology_kind === 'registry_shape' || envelope.ontology_kind === 'skill_area'
        ? envelope.ontology_kind
        : options.kind;
    if (!envelopeKind) {
      throw v2Error('OWL_AXIOM_UNSUPPORTED', 'owl-turtle ontology envelope requires ontology_kind.');
    }
    const profile = owlReasoningProfileFromValue(envelope.reasoning_profile);
    const projected = parseOwlOntologyTurtle(envelope.ontology, {
      reasoning_profile: profile,
      ...(options.imported_class_iris ? { imported_class_iris: options.imported_class_iris } : {}),
      ...(options.imported_property_iris
        ? { imported_property_iris: options.imported_property_iris }
        : {}),
      ...(options.imported_data_property_iris
        ? { imported_data_property_iris: options.imported_data_property_iris }
        : {}),
      ...(options.imported_individual_iris
        ? { imported_individual_iris: options.imported_individual_iris }
        : {}),
    });
    return {
      document: ontologyDocumentFromProjected(projected, envelopeKind),
      format: 'owl-turtle',
      reasoning_profile: profile,
    };
  }
  if (envelope.ontology_format !== undefined && envelope.ontology_format !== 'legacy-json-v1') {
    throw v2Error(
      'OWL_AXIOM_UNSUPPORTED',
      `Unsupported ontology_format ${JSON.stringify(envelope.ontology_format)}.`,
    );
  }
  const document = parseOntologyDocument(envelope.ontology);
  const derivedProfile: OntologyReasoningProfile =
    document.reasoning_profile ?? 'signet-owl-profile-v1';
  if (envelope.reasoning_profile !== undefined) {
    const declaredProfile = owlReasoningProfileFromValue(envelope.reasoning_profile);
    if (declaredProfile !== derivedProfile) {
      throw v2Error(
        'OWL_PROFILE_MISMATCH',
        `Envelope reasoning_profile ${declaredProfile} disagrees with the ontology document profile ${derivedProfile}.`,
      );
    }
  }
  return { document, format: 'legacy-json-v1', reasoning_profile: derivedProfile };
}

/** Extract and validate direct local owl:imports refs from a Turtle header. */
export function parseOwlOntologyTurtleImports(
  turtle: string,
  options: { reasoning_profile?: OntologyReasoningProfile } = {},
): OntologyImportRef[] {
  const profile = options.reasoning_profile ?? 'signet-owl-profile-v1';
  if (!ontologyProfileSupportsImports(profile)) return [];
  let store: Store;
  try {
    store = new Store(new Parser({ format: 'text/turtle' }).parse(turtle));
  } catch (err) {
    const detail = `Ontology Turtle failed to parse: ${err instanceof Error ? err.message : 'unknown error'}`;
    throw v2Error('OWL_TURTLE_SYNTAX', detail);
  }
  const allQuads = store.getQuads(null, null, null, null);
  const headers = new Set(
    allQuads
      .filter(
        (quad) =>
          quad.predicate.value === RDF_TYPE &&
          quad.object.termType === 'NamedNode' &&
          quad.object.value === OWL_ONTOLOGY &&
          quad.subject.termType === 'NamedNode',
      )
      .map((quad) => (quad.subject as { value: string }).value),
  );
  const refsByKey = new Map<string, OntologyImportRef>();
  for (const quad of allQuads) {
    if (quad.predicate.value !== OWL_IMPORTS) continue;
    if (quad.subject.termType !== 'NamedNode' || !headers.has(quad.subject.value)) {
      throw v2Error(
        'OWL_IMPORT_SUBJECT_UNSUPPORTED',
        'owl:imports is only allowed on an owl:Ontology header subject.',
      );
    }
    if (quad.object.termType !== 'NamedNode') {
      throw v2Error('OWL_IMPORT_REF_INVALID', 'owl:imports requires a local urn:sg:ontology-import IRI.');
    }
    const ref = parseOntologyImportUrn(quad.object.value);
    if (!ref) {
      if (/^https?:/i.test(quad.object.value)) {
        throw v2Error(
          'OWL_EXTERNAL_IMPORT_UNSUPPORTED',
          'External or network owl:imports IRIs are not supported; use local urn:sg:ontology-import:<version>:sha256:<digest> refs.',
        );
      }
      throw v2Error(
        'OWL_IMPORT_REF_INVALID',
        `Invalid local owl:imports reference: ${quad.object.value}`,
      );
    }
    const key = formatOntologyImportRef(ref);
    if (!refsByKey.has(key) && refsByKey.size >= ONTOLOGY_MAX_DIRECT_IMPORTS) {
      throw v2Error(
        'OWL_LIMIT_EXCEEDED',
        `Ontology may declare at most ${ONTOLOGY_MAX_DIRECT_IMPORTS} direct owl:imports.`,
      );
    }
    refsByKey.set(key, ref);
  }
  return [...refsByKey.values()].sort((left, right) =>
    compareText(left.ontology_version, right.ontology_version) ||
    compareText(left.sha256, right.sha256),
  );
}

/** Claim-binding id: explicit override, else the IRI's local name. */
export function owlConceptLocalName(iri: string): string | null {
  const hashIndex = iri.lastIndexOf('#');
  if (hashIndex >= 0 && hashIndex < iri.length - 1) return iri.slice(hashIndex + 1);
  const slashIndex = iri.lastIndexOf('/');
  if (slashIndex >= 0 && slashIndex < iri.length - 1) return iri.slice(slashIndex + 1);
  const colonIndex = iri.lastIndexOf(':');
  if (colonIndex >= 0 && colonIndex < iri.length - 1) return iri.slice(colonIndex + 1);
  return null;
}

export function parseOwlOntologyTurtle(
  turtle: string,
  options: {
    reasoning_profile?: OntologyReasoningProfile;
    imported_class_iris?: ReadonlyMap<string, string>;
    imported_property_iris?: ReadonlyMap<string, string>;
    imported_data_property_iris?: ReadonlySet<string>;
    imported_individual_iris?: ReadonlyMap<string, string>;
  } = {},
): ProjectedOwlOntology {
  const profile = options.reasoning_profile ?? 'signet-owl-profile-v1';
  if (!ONTOLOGY_REASONING_PROFILES.includes(profile)) {
    throw v2Error('OWL_PROFILE_UNKNOWN', `Unknown ontology reasoning_profile: ${String(profile)}`);
  }
  let store: Store;
  try {
    store = new Store(new Parser({ format: 'text/turtle' }).parse(turtle));
  } catch (err) {
    const detail = `Ontology Turtle failed to parse: ${err instanceof Error ? err.message : 'unknown error'}`;
    throw profile === 'signet-owl-profile-v1'
      ? new OwlOntologyError(detail, 'OWL_TURTLE_SYNTAX')
      : v2Error('OWL_TURTLE_SYNTAX', detail);
  }
  for (const quad of store.getQuads(null, null, null, null)) {
    for (const term of [quad.subject, quad.predicate, quad.object]) {
      if (term.termType === 'NamedNode' && !isWellFormedUnicode(term.value)) {
        const detail = 'Ontology IRI contains an unpaired surrogate code point.';
        throw profile === 'signet-owl-profile-v1'
          ? new OwlOntologyError(detail, 'OWL_TURTLE_SYNTAX')
          : v2Error('OWL_TURTLE_SYNTAX', detail);
      }
    }
    if (quad.object.termType !== 'Literal') continue;
    if (!isWellFormedUnicode(quad.object.value)) {
      const detail = `Ontology literal on ${quad.predicate.value} contains an unpaired surrogate code point.`;
      throw profile === 'signet-owl-profile-v1'
        ? new OwlOntologyError(detail, 'OWL_DATA_VALUE_INVALID')
        : v2Error('OWL_DATA_VALUE_INVALID', detail);
    }
  }
  if (ontologyProfileSupportsClassExpressions(profile)) {
    return parseOwlOntologyTurtleV2(store, profile, options);
  }
  return parseOwlOntologyTurtleV1(store);
}

function parseOwlOntologyTurtleV1(store: Store): ProjectedOwlOntology {
  for (const quad of store.getQuads(null, null, null, null)) {
    if (quad.predicate.value.startsWith(SKOS_NS)) {
      throw new OwlOntologyError(
        `skos:* is not supported in v1 (found ${quad.predicate.value}); declare concepts as owl:Class instead.`,
      );
    }
  }
  for (const rejected of REJECTED_PREDICATES) {
    if (store.getQuads(null, rejected.predicate, null, null).length > 0) {
      throw new OwlOntologyError(
        `${rejected.label} is not supported in v1: it would change concept semantics that the registry cannot project.`,
      );
    }
  }
  for (const specialClass of [OWL_RESTRICTION, OWL_ALL_DISJOINT_CLASSES]) {
    if (store.getQuads(null, RDF_TYPE, specialClass, null).length > 0) {
      throw new OwlOntologyError(
        `${specialClass.replace(OWL_NS, 'owl:')} is not supported in v1.`,
      );
    }
  }

  const headerSubjects = new Set(
    store
      .getQuads(null, RDF_TYPE, OWL_ONTOLOGY, null)
      .filter((quad) => quad.subject.termType === 'NamedNode')
      .map((quad) => quad.subject.value),
  );

  const conceptSubjects = new Map<string, Quad_Subject>();
  for (const quad of store.getQuads(null, RDF_TYPE, OWL_CLASS, null)) {
    if (quad.subject.termType !== 'NamedNode') {
      throw new OwlOntologyError('owl:Class concepts must be named IRIs (blank-node classes are not supported).');
    }
    conceptSubjects.set(quad.subject.value, quad.subject);
  }
  if (conceptSubjects.size === 0) {
    throw new OwlOntologyError('Ontology must declare at least one owl:Class concept.');
  }

  const declaredConcept = (term: Term, context: string): string => {
    if (term.termType !== 'NamedNode') {
      throw new OwlOntologyError(`${context} must be a named owl:Class declared in this document (blank nodes and external IRIs are not supported).`);
    }
    if (!conceptSubjects.has(term.value)) {
      throw new OwlOntologyError(`${context} must be an owl:Class declared in this document: ${term.value}`);
    }
    return term.value;
  };

  for (const quad of store.getQuads(null, null, null, null)) {
    const subjectIsConcept = quad.subject.termType === 'NamedNode' && conceptSubjects.has(quad.subject.value);
    if (subjectIsConcept) {
      switch (quad.predicate.value) {
        case RDF_TYPE:
          if (quad.object.termType !== 'NamedNode' || quad.object.value !== OWL_CLASS) {
            throw new OwlOntologyError(
              `Concept ${quad.subject.value} must not declare type ${quad.object.value}; only owl:Class is supported.`,
            );
          }
          break;
        case RDFS_SUBCLASS_OF:
          declaredConcept(quad.object, `superclass referenced by ${quad.subject.value}`);
          break;
        case `${OWL_NS}disjointWith`:
          declaredConcept(quad.object, `owl:disjointWith target referenced by ${quad.subject.value}`);
          break;
        case RDFS_LABEL:
          if (quad.object.termType !== 'Literal') {
            throw new OwlOntologyError(`rdfs:label on ${quad.subject.value} must be a string literal.`);
          }
          break;
        case CONCEPT_ID:
          if (quad.object.termType !== 'Literal' || quad.object.value.trim().length === 0) {
            throw new OwlOntologyError(`${CONCEPT_ID} on ${quad.subject.value} must be a non-empty string literal.`);
          }
          break;
        default:
          throw new OwlOntologyError(
            `Statement ${quad.predicate.value} on concept ${quad.subject.value} is not supported in v1 (supported: owl:Class, rdfs:subClassOf, owl:disjointWith, rdfs:label, ${CONCEPT_ID}).`,
          );
      }
      continue;
    }
    const isHeader =
      quad.subject.termType === 'NamedNode' && headerSubjects.has(quad.subject.value);
    const allowedHeaderStatement =
      isHeader &&
      ((quad.predicate.value === RDF_TYPE && quad.object.termType === 'NamedNode' && quad.object.value === OWL_ONTOLOGY) ||
        (quad.predicate.value === RDFS_LABEL && quad.object.termType === 'Literal'));
    if (!allowedHeaderStatement) {
      throw new OwlOntologyError(
        `Statement ${quad.predicate.value} on ${quad.subject.value} is not supported in v1: only owl:Class declarations and an owl:Ontology header are allowed.`,
      );
    }
  }

  const idByIri = new Map<string, string>();
  const iriById = new Map<string, string>();
  for (const iri of [...conceptSubjects.keys()].sort()) {
    const overrideQuad = store.getQuads(iri, CONCEPT_ID, null, null)[0];
    const id =
      overrideQuad && overrideQuad.object.termType === 'Literal'
        ? overrideQuad.object.value
        : owlConceptLocalName(iri);
    if (!id || /[\x00-\x1f\x7f]/.test(id) || !isWellFormedUnicode(id)) {
      throw new OwlOntologyError(
        `Cannot derive a concept id from ${iri}; add an explicit ${CONCEPT_ID} literal.`,
      );
    }
    const existingIri = iriById.get(id);
    if (existingIri && existingIri !== iri) {
      throw new OwlOntologyError(
        `Concept id "${id}" is ambiguous: ${existingIri} and ${iri} both map to it; disambiguate with ${CONCEPT_ID}.`,
      );
    }
    idByIri.set(iri, id);
    iriById.set(id, iri);
  }

  const concepts: OntologyConcept[] = [...iriById.keys()]
    .sort()
    .map((id) => {
      const iri = iriById.get(id) as string;
      const labelQuad = store.getQuads(iri, RDFS_LABEL, null, null)[0];
      const parents = store
        .getQuads(iri, RDFS_SUBCLASS_OF, null, null)
        .map((quad) => idByIri.get(quad.object.value) as string)
        .sort();
      return {
        id,
        ...(labelQuad && labelQuad.object.termType === 'Literal' ? { label: labelQuad.object.value } : {}),
        ...(parents.length > 0 ? { parents } : {}),
      };
    });

  const disjointByKey = new Map<string, [string, string]>();
  for (const quad of store.getQuads(null, `${OWL_NS}disjointWith`, null, null)) {
    const left = idByIri.get(quad.subject.value) as string;
    const right = idByIri.get(quad.object.value) as string;
    const pair: [string, string] = left < right ? [left, right] : [right, left];
    disjointByKey.set(JSON.stringify(pair), pair);
  }
  const disjoint = [...disjointByKey.values()].sort((a, b) =>
    a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0]),
  );

  return { concepts, disjoint, iri_by_id: Object.fromEntries([...iriById.entries()].sort()) };
}

function termKey(term: { termType: string; value: string }): string {
  return `${term.termType}:${term.value}`;
}

function quadKey(quad: Quad): string {
  return `${termKey(quad.subject)}|${quad.predicate.value}|${termKey(quad.object)}|${termKey(quad.graph)}`;
}

function compareText(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

class OwlV2ParserContext {
  readonly allQuads: Quad[];
  readonly quadsBySubject = new Map<string, Quad[]>();
  readonly consumed = new Set<string>();
  readonly conceptIris: Set<string>;
  readonly idByIri: Map<string, string>;
  readonly allowRestrictions: boolean;
  readonly propertyIdByIri: Map<string, string>;
  readonly propertyKindByIri: Map<string, 'object' | 'data'>;
  readonly propertyKindById = new Map<string, 'object' | 'data'>();
  readonly allowExternalResolution: boolean;
  readonly importedClassIdByIri: ReadonlyMap<string, string>;
  readonly importedPropertyIdByIri: ReadonlyMap<string, string>;
  readonly importedDataPropertyIris: ReadonlySet<string>;
  readonly allowNestedExpressions: boolean;
  readonly allowCardinalityRestrictions: boolean;
  readonly allowHasSelf: boolean;
  readonly allowDataProperties: boolean;
  readonly allowIndividuals: boolean;
  readonly individualIdByIri: Map<string, string>;
  readonly importedIndividualIdByIri: ReadonlyMap<string, string>;
  readonly localConceptIds: Set<string>;
  readonly localPropertyIds: Set<string>;
  readonly localIndividualIds: Set<string>;
  readonly referencedExternalConceptIds = new Set<string>();
  readonly referencedExternalPropertyIds = new Set<string>();
  readonly referencedExternalPropertyKinds = new Map<string, 'object' | 'data'>();
  readonly referencedExternalIndividualIds = new Set<string>();
  private readonly expressionCache = new Map<string, OntologyClassExpression>();
  private readonly expressionListCache = new Map<string, OntologyClassExpression[]>();
  private readonly listCache = new Map<string, string[]>();
  private readonly propertyListCache = new Map<string, string[]>();
  private readonly individualListCache = new Map<string, string[]>();
  private readonly keyListCache = new Map<string, string[]>();
  private readonly expressionStack = new Set<string>();

  constructor(
    store: Store,
    conceptIris: Set<string>,
    idByIri: Map<string, string>,
    options: {
      allowRestrictions?: boolean;
      propertyIdByIri?: Map<string, string>;
      propertyKindByIri?: ReadonlyMap<string, 'object' | 'data'>;
      allowExternalResolution?: boolean;
      importedClassIdByIri?: ReadonlyMap<string, string> | undefined;
      importedPropertyIdByIri?: ReadonlyMap<string, string> | undefined;
      importedDataPropertyIris?: ReadonlySet<string> | undefined;
      allowNestedExpressions?: boolean;
      allowCardinalityRestrictions?: boolean;
      allowHasSelf?: boolean;
      allowDataProperties?: boolean;
      allowIndividuals?: boolean;
      individualIdByIri?: Map<string, string>;
      importedIndividualIdByIri?: ReadonlyMap<string, string> | undefined;
    } = {},
  ) {
    this.allQuads = store.getQuads(null, null, null, null);
    for (const quad of this.allQuads) {
      const key = termKey(quad.subject);
      const list = this.quadsBySubject.get(key) ?? [];
      list.push(quad);
      this.quadsBySubject.set(key, list);
    }
    this.conceptIris = conceptIris;
    this.idByIri = idByIri;
    this.allowRestrictions = options.allowRestrictions === true;
    this.propertyIdByIri = options.propertyIdByIri ?? new Map();
    this.propertyKindByIri = new Map(options.propertyKindByIri ?? []);
    this.allowExternalResolution = options.allowExternalResolution === true;
    this.importedClassIdByIri = options.importedClassIdByIri ?? new Map();
    this.importedPropertyIdByIri = options.importedPropertyIdByIri ?? new Map();
    this.importedDataPropertyIris = options.importedDataPropertyIris ?? new Set();
    this.allowNestedExpressions = options.allowNestedExpressions === true;
    this.allowCardinalityRestrictions = options.allowCardinalityRestrictions === true;
    this.allowHasSelf = options.allowHasSelf === true;
    this.allowDataProperties = options.allowDataProperties === true;
    this.allowIndividuals = options.allowIndividuals === true;
    this.individualIdByIri = options.individualIdByIri ?? new Map();
    this.importedIndividualIdByIri = options.importedIndividualIdByIri ?? new Map();
    this.localConceptIds = new Set(idByIri.values());
    this.localPropertyIds = new Set(this.propertyIdByIri.values());
    this.localIndividualIds = new Set(this.individualIdByIri.values());
    const recordKind = (id: string, kind: 'object' | 'data'): void => {
      const existing = this.propertyKindById.get(id);
      if (existing !== undefined && existing !== kind) {
        throw v2Error(
          'OWL_PROPERTY_KIND_MISMATCH',
          `Property id ${id} is declared as both an object and a data property across the import closure.`,
        );
      }
      this.propertyKindById.set(id, kind);
    };
    for (const [iri, id] of this.propertyIdByIri) {
      const declaredKind = this.propertyKindByIri.get(iri);
      if (declaredKind === undefined) {
        throw v2Error(
          'OWL_PROPERTY_KIND_MISMATCH',
          `Property ${iri} is missing a declared property kind.`,
        );
      }
      recordKind(id, declaredKind);
    }
    if (this.allowExternalResolution) {
      for (const [iri, id] of this.importedPropertyIdByIri) {
        recordKind(id, this.importedDataPropertyIris.has(iri) ? 'data' : 'object');
      }
    }
    if (this.allowIndividuals && this.allowExternalResolution) {
      const localIndividualIdToIri = new Map<string, string>();
      for (const [iri, id] of this.individualIdByIri) {
        localIndividualIdToIri.set(id, iri);
      }
      const importedIndividualIdToIri = new Map<string, string>();
      for (const [iri, id] of this.importedIndividualIdByIri) {
        if (this.idByIri.has(iri) || this.propertyIdByIri.has(iri)) {
          throw v2Error(
            'OWL_AXIOM_UNSUPPORTED',
            `Imported individual IRI ${iri} conflicts with a local class or property IRI.`,
          );
        }
        const existingIri = importedIndividualIdToIri.get(id);
        if (existingIri !== undefined && existingIri !== iri) {
          throw v2Error(
            'OWL_IMPORT_IRI_CONFLICT',
            `Imported individual id ${id} maps to conflicting IRIs ${existingIri} and ${iri}.`,
          );
        }
        importedIndividualIdToIri.set(id, iri);
        const localIriForId = localIndividualIdToIri.get(id);
        if (localIriForId !== undefined && localIriForId !== iri) {
          throw v2Error(
            'OWL_IMPORT_IRI_CONFLICT',
            `Individual id ${id} maps to conflicting local and imported IRIs ${localIriForId} and ${iri}.`,
          );
        }
        const localIdForIri = this.individualIdByIri.get(iri);
        if (localIdForIri !== undefined && localIdForIri !== id) {
          throw v2Error(
            'OWL_IMPORT_IRI_CONFLICT',
            `Individual IRI ${iri} maps to conflicting local and imported ids ${localIdForIri} and ${id}.`,
          );
        }
      }
    }
  }

  subjectQuads(term: { termType: string; value: string }): Quad[] {
    return this.quadsBySubject.get(termKey(term)) ?? [];
  }

  consume(quad: Quad): void {
    this.consumed.add(quadKey(quad));
  }

  declaredConceptId(term: Term, context: string): string | null {
    if (term.termType === 'BlankNode') return null;
    if (term.termType !== 'NamedNode') {
      throw v2Error('OWL_AXIOM_UNSUPPORTED', `${context} must be a named owl:Class declared in this document.`);
    }
    const localId = this.idByIri.get(term.value);
    if (localId) return localId;
    if (this.allowExternalResolution) {
      const importedId = this.importedClassIdByIri.get(term.value);
      if (importedId) {
        if (!this.localConceptIds.has(importedId)) {
          this.referencedExternalConceptIds.add(importedId);
        }
        return importedId;
      }
    }
    throw v2Error(
      'OWL_EXTERNAL_IRI_UNSUPPORTED',
      `${context} must be an owl:Class declared in this document${this.allowExternalResolution ? ' or its resolved import closure' : ''}: ${term.value}`,
    );
  }

  declaredPropertyId(
    term: Term,
    context: string,
    expectedKind?: 'object' | 'data',
  ): string | null {
    if (term.termType === 'BlankNode') return null;
    if (term.termType !== 'NamedNode') {
      throw v2Error(
        'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        `${context} must be a named owl:ObjectProperty${this.allowDataProperties ? ' or owl:DatatypeProperty' : ''}.`,
      );
    }
    let resolvedId: string | undefined;
    let resolvedKind: 'object' | 'data' | undefined;
    const localId = this.propertyIdByIri.get(term.value);
    if (localId !== undefined) {
      resolvedId = localId;
      resolvedKind = this.propertyKindByIri.get(term.value) ?? 'object';
    } else if (this.allowExternalResolution) {
      const importedId = this.importedPropertyIdByIri.get(term.value);
      if (importedId !== undefined) {
        resolvedId = importedId;
        resolvedKind = this.importedDataPropertyIris.has(term.value) ? 'data' : 'object';
        if (!this.localPropertyIds.has(importedId)) {
          this.referencedExternalPropertyIds.add(importedId);
          this.referencedExternalPropertyKinds.set(importedId, resolvedKind);
        }
      }
    }
    if (resolvedId === undefined || resolvedKind === undefined) {
      throw v2Error(
        'OWL_EXTERNAL_IRI_UNSUPPORTED',
        `${context} must be an owl:ObjectProperty${this.allowDataProperties ? ' or owl:DatatypeProperty' : ''} declared in this document${this.allowExternalResolution ? ' or its resolved import closure' : ''}: ${term.value}`,
      );
    }
    if (expectedKind !== undefined && resolvedKind !== expectedKind) {
      throw v2Error(
        'OWL_PROPERTY_KIND_MISMATCH',
        `${context} must reference an ${expectedKind === 'object' ? 'owl:ObjectProperty' : 'owl:DatatypeProperty'}: ${term.value}`,
      );
    }
    return resolvedId;
  }

  declaredIndividualId(term: Term, context: string): string | null {
    if (term.termType === 'BlankNode') return null;
    if (term.termType !== 'NamedNode') {
      throw v2Error(
        'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
        `${context} must be a named owl:NamedIndividual IRI.`,
      );
    }
    const localId = this.individualIdByIri.get(term.value);
    if (localId) return localId;
    if (this.allowIndividuals && this.allowExternalResolution) {
      const importedId = this.importedIndividualIdByIri.get(term.value);
      if (importedId) {
        if (!this.localIndividualIds.has(importedId)) {
          this.referencedExternalIndividualIds.add(importedId);
        }
        return importedId;
      }
    }
    throw v2Error(
      'OWL_EXTERNAL_IRI_UNSUPPORTED',
      `${context} must be an owl:NamedIndividual declared in this document${
        this.allowIndividuals && this.allowExternalResolution ? ' or its resolved import closure' : ''
      }: ${term.value}`,
    );
  }

  parseClassExpressionTerm(
    term: Term,
    context: string,
    depth = 0,
  ): OntologyClassExpression {
    if (term.termType === 'BlankNode') {
      if (depth > ONTOLOGY_MAX_NESTED_EXPRESSION_DEPTH) {
        throw v2Error(
          'OWL_LIMIT_EXCEEDED',
          `Nested class expression depth exceeds ${ONTOLOGY_MAX_NESTED_EXPRESSION_DEPTH}.`,
        );
      }
      return this.parseExpressionBlankNode(term, depth);
    }
    if (term.termType === 'NamedNode') {
      const id = this.declaredConceptId(term, context);
      return { type: 'class', id: id! };
    }
    throw v2Error('OWL_AXIOM_UNSUPPORTED', `${context} must be a declared class or class expression.`);
  }

  parseExpressionBlankNode(term: { termType: string; value: string }, depth = 0): OntologyClassExpression {
    if (depth > ONTOLOGY_MAX_NESTED_EXPRESSION_DEPTH) {
      throw v2Error(
        'OWL_LIMIT_EXCEEDED',
        `Nested class expression depth exceeds ${ONTOLOGY_MAX_NESTED_EXPRESSION_DEPTH}.`,
      );
    }
    const cacheKey = term.value;
    const cached = this.expressionCache.get(cacheKey);
    if (cached) return cached;
    if (this.expressionStack.has(cacheKey)) {
      throw v2Error(
        'OWL_EXPRESSION_CYCLE',
        'Class expression graph contains a cycle through blank nodes.',
      );
    }
    const quads = this.subjectQuads(term);
    if (quads.length === 0) {
      throw v2Error('OWL_EXPRESSION_INVALID', 'Anonymous class expression has no statements.');
    }
    this.expressionStack.add(cacheKey);
    try {
      const hasRestrictionIndicator = quads.some(
        (quad) =>
          (quad.predicate.value === RDF_TYPE &&
            quad.object.termType === 'NamedNode' &&
            quad.object.value === OWL_RESTRICTION) ||
          quad.predicate.value === OWL_ON_PROPERTY ||
          quad.predicate.value === OWL_SOME_VALUES_FROM ||
          quad.predicate.value === OWL_ALL_VALUES_FROM ||
          quad.predicate.value === OWL_HAS_VALUE ||
          quad.predicate.value === OWL_HAS_SELF ||
          quad.predicate.value === OWL_ON_CLASS ||
          quad.predicate.value === OWL_ON_DATA_RANGE ||
          OWL_CARDINALITY_PREDICATE_INFO.has(quad.predicate.value),
      );
      if (hasRestrictionIndicator) {
        if (!this.allowRestrictions) {
          throw v2Error(
            'OWL_RESTRICTION_UNSUPPORTED',
            'owl:Restriction axioms are not supported in signet-owl-profile-v2.',
          );
        }
        let sawRestrictionType = false;
        let onProperty: Term | null = null;
        let someValuesFrom: Term | null = null;
        let allValuesFrom: Term | null = null;
        let hasValueTerm: Term | null = null;
        let hasSelfTerm: Term | null = null;
        let onClassTerm: Term | null = null;
        let onDataRangeTerm: Term | null = null;
        let cardinalityEntry: {
          info: { kind: 'min' | 'max' | 'exact'; qualified: boolean };
          term: Term;
        } | null = null;
        for (const quad of quads) {
          const predicate = quad.predicate.value;
          if (predicate === RDF_TYPE) {
            if (quad.object.termType === 'NamedNode' && quad.object.value === OWL_RESTRICTION) {
              if (sawRestrictionType) {
                throw v2Error('OWL_EXPRESSION_INVALID', 'Duplicate owl:Restriction rdf:type.');
              }
              sawRestrictionType = true;
              this.consume(quad);
              continue;
            }
            if (quad.object.termType === 'NamedNode' && quad.object.value === OWL_CLASS) {
              this.consume(quad);
              continue;
            }
            throw v2Error(
              'OWL_EXPRESSION_INVALID',
              `Anonymous owl:Restriction must not declare type ${quad.object.value}; only owl:Restriction is supported.`,
            );
          }
          if (predicate === OWL_ON_PROPERTY) {
            if (onProperty) throw v2Error('OWL_RESTRICTION_INVALID', 'owl:Restriction has multiple owl:onProperty values.');
            onProperty = quad.object;
            this.consume(quad);
            continue;
          }
          if (predicate === OWL_SOME_VALUES_FROM) {
            if (someValuesFrom) {
              throw v2Error('OWL_RESTRICTION_INVALID', 'owl:Restriction has multiple owl:someValuesFrom values.');
            }
            someValuesFrom = quad.object;
            this.consume(quad);
            continue;
          }
          if (predicate === OWL_ALL_VALUES_FROM) {
            if (allValuesFrom) {
              throw v2Error('OWL_RESTRICTION_INVALID', 'owl:Restriction has multiple owl:allValuesFrom values.');
            }
            allValuesFrom = quad.object;
            this.consume(quad);
            continue;
          }
          if (predicate === OWL_HAS_VALUE) {
            if (!this.allowDataProperties) {
              throw v2Error(
                'OWL_RESTRICTION_UNSUPPORTED',
                'owl:hasValue is not supported in this profile; use signet-owl-profile-v11 or later for bounded data hasValue restrictions.',
              );
            }
            if (hasValueTerm) {
              throw v2Error('OWL_RESTRICTION_INVALID', 'owl:Restriction has multiple owl:hasValue values.');
            }
            hasValueTerm = quad.object;
            this.consume(quad);
            continue;
          }
          if (predicate === OWL_HAS_SELF) {
            if (!this.allowHasSelf) {
              throw v2Error(
                'OWL_RESTRICTION_UNSUPPORTED',
                'owl:hasSelf is not supported in this profile; use signet-owl-profile-v10 or later.',
              );
            }
            if (hasSelfTerm) {
              throw v2Error('OWL_RESTRICTION_INVALID', 'owl:Restriction has multiple owl:hasSelf values.');
            }
            hasSelfTerm = quad.object;
            this.consume(quad);
            continue;
          }
          if (predicate === OWL_ON_CLASS) {
            if (!this.allowCardinalityRestrictions) {
              throw v2Error(
                'OWL_RESTRICTION_UNSUPPORTED',
                'owl:onClass is not supported in this profile; use signet-owl-profile-v10 or later.',
              );
            }
            if (onClassTerm) {
              throw v2Error('OWL_RESTRICTION_INVALID', 'owl:Restriction has multiple owl:onClass values.');
            }
            onClassTerm = quad.object;
            this.consume(quad);
            continue;
          }
          if (predicate === OWL_ON_DATA_RANGE) {
            if (!this.allowDataProperties) {
              throw v2Error(
                'OWL_RESTRICTION_UNSUPPORTED',
                'owl:onDataRange is not supported in this profile; use signet-owl-profile-v11 or later.',
              );
            }
            if (onDataRangeTerm) {
              throw v2Error('OWL_RESTRICTION_INVALID', 'owl:Restriction has multiple owl:onDataRange values.');
            }
            onDataRangeTerm = quad.object;
            this.consume(quad);
            continue;
          }
          const cardinalityInfo = OWL_CARDINALITY_PREDICATE_INFO.get(predicate);
          if (cardinalityInfo) {
            if (!this.allowCardinalityRestrictions) {
              throw v2Error(
                'OWL_RESTRICTION_UNSUPPORTED',
                `${predicate.replace(OWL_NS, 'owl:')} is not supported in this profile; use signet-owl-profile-v10 or later.`,
              );
            }
            if (cardinalityEntry) {
              throw v2Error(
                'OWL_RESTRICTION_INVALID',
                'owl:Restriction must declare at most one cardinality predicate.',
              );
            }
            cardinalityEntry = { info: cardinalityInfo, term: quad.object };
            this.consume(quad);
            continue;
          }
          if (OWL_RESTRICTION_PREDICATES.has(predicate)) {
            throw v2Error(
              'OWL_RESTRICTION_UNSUPPORTED',
              `Property restriction predicate ${predicate.replace(OWL_NS, 'owl:')} is not supported; only owl:someValuesFrom, owl:allValuesFrom, owl:hasSelf, and bounded cardinality restrictions are supported.`,
            );
          }
          if (
            predicate === RDFS_SUBCLASS_OF ||
            predicate === OWL_EQUIVALENT_CLASS ||
            predicate === OWL_DISJOINT_WITH
          ) {
            throw v2Error(
              'OWL_EXPRESSION_SUBJECT_UNSUPPORTED',
              `Class expressions must appear only as the object of rdfs:subClassOf or owl:equivalentClass (found ${predicate} with a blank-node subject).`,
            );
          }
          throw v2Error(
            'OWL_AXIOM_UNSUPPORTED',
            `Statement ${predicate} on an anonymous owl:Restriction is not supported in signet-owl-profile-v4.`,
          );
        }
        if (!sawRestrictionType) {
          throw v2Error('OWL_RESTRICTION_INVALID', 'Property restriction requires rdf:type owl:Restriction.');
        }
        const valuePredicateCount = [
          someValuesFrom,
          allValuesFrom,
          hasValueTerm,
          hasSelfTerm,
          cardinalityEntry,
        ].filter((value) => value !== null).length;
        if (!onProperty || valuePredicateCount !== 1) {
          throw v2Error(
            'OWL_RESTRICTION_INVALID',
            'owl:Restriction requires exactly one owl:onProperty and exactly one of owl:someValuesFrom, owl:allValuesFrom, owl:hasValue, owl:hasSelf, or a cardinality predicate.',
          );
        }
        if (onProperty.termType !== 'NamedNode') {
          throw v2Error(
            'OWL_RESTRICTION_INVALID',
            `owl:onProperty must reference a declared owl:ObjectProperty${this.allowDataProperties ? ' or owl:DatatypeProperty' : ''} IRI.`,
          );
        }
        const propertyId = this.declaredPropertyId(onProperty, 'owl:onProperty')!;
        const propertyKind = this.propertyKindById.get(propertyId) ?? 'object';
        if (propertyKind === 'data') {
          if (!this.allowDataProperties) {
            throw v2Error(
              'OWL_RESTRICTION_UNSUPPORTED',
              'Data property restrictions require signet-owl-profile-v11 or later.',
            );
          }
          if (hasSelfTerm) {
            throw v2Error(
              'OWL_RESTRICTION_UNSUPPORTED',
              'owl:hasSelf is only supported on object properties.',
            );
          }
          if (onClassTerm) {
            throw v2Error(
              'OWL_RESTRICTION_INVALID',
              'owl:onClass is only allowed with qualified cardinality predicates on object properties; data properties use owl:onDataRange.',
            );
          }
          if (hasValueTerm) {
            if (onDataRangeTerm) {
              throw v2Error(
                'OWL_RESTRICTION_INVALID',
                'owl:onDataRange is only allowed with qualified cardinality predicates.',
              );
            }
            if (hasValueTerm.termType !== 'Literal') {
              throw v2Error(
                'OWL_RESTRICTION_INVALID',
                'owl:hasValue on a data property requires a typed literal.',
              );
            }
            const language = (hasValueTerm as { language?: string }).language;
            if (language && language.length > 0) {
              throw v2Error(
                'OWL_DATA_VALUE_INVALID',
                'Language-tagged literals are not supported for data property values.',
              );
            }
            let literal: { value: string; datatype: string };
            try {
              literal = normalizeOntologyDataLiteral(
                hasValueTerm.value,
                hasValueTerm.datatype?.value ?? XSD_STRING,
                'owl:hasValue',
              );
            } catch (err) {
              if (err instanceof OntologyDataError) {
                throw v2Error(err.code, err.message);
              }
              throw err;
            }
            const expression: OntologyClassExpression = {
              type: 'dataHasValue',
              property: propertyId,
              value: literal.value,
              datatype: literal.datatype,
            };
            this.expressionCache.set(cacheKey, expression);
            return expression;
          }
          if (cardinalityEntry) {
            const { info, term } = cardinalityEntry;
            let datatype: OntologyDataDatatype | undefined;
            if (info.qualified) {
              if (!onDataRangeTerm) {
                throw v2Error(
                  'OWL_RESTRICTION_INVALID',
                  'Qualified data cardinality restrictions require a named owl:onDataRange datatype IRI.',
                );
              }
              if (onDataRangeTerm.termType !== 'NamedNode') {
                throw v2Error(
                  'OWL_RESTRICTION_INVALID',
                  'Qualified data cardinality restrictions require a named owl:onDataRange datatype IRI.',
                );
              }
              try {
                datatype = requireOntologyDataDatatype(onDataRangeTerm.value, 'owl:onDataRange');
              } catch (err) {
                if (err instanceof OntologyDataError) {
                  throw v2Error(err.code, err.message);
                }
                throw err;
              }
            } else if (onDataRangeTerm) {
              throw v2Error(
                'OWL_RESTRICTION_INVALID',
                'owl:onDataRange is only allowed with qualified cardinality predicates.',
              );
            }
            if (
              term.termType !== 'Literal' ||
              term.datatype?.value !== XSD_INTEGER &&
                term.datatype?.value !== XSD_NON_NEGATIVE_INTEGER ||
              !/^\d+$/.test(term.value)
            ) {
              throw v2Error(
                'OWL_RESTRICTION_INVALID',
                'Cardinality restrictions require a non-negative integer literal.',
              );
            }
            const value = Number(term.value);
            if (!Number.isSafeInteger(value)) {
              throw v2Error('OWL_RESTRICTION_INVALID', 'Cardinality value is not a safe integer.');
            }
            if (value > ONTOLOGY_MAX_OBJECT_CARDINALITY) {
              throw v2Error(
                'OWL_LIMIT_EXCEEDED',
                `Cardinality restriction exceeds the limit of ${ONTOLOGY_MAX_OBJECT_CARDINALITY}.`,
              );
            }
            const expression: OntologyClassExpression = {
              type: 'dataCardinality',
              property: propertyId,
              kind: info.kind,
              value,
              ...(datatype !== undefined ? { datatype } : {}),
            };
            this.expressionCache.set(cacheKey, expression);
            return expression;
          }
          if (onDataRangeTerm) {
            throw v2Error(
              'OWL_RESTRICTION_INVALID',
              'owl:onDataRange is only allowed with qualified cardinality predicates.',
            );
          }
          const targetTerm = someValuesFrom ?? allValuesFrom;
          if (!targetTerm) {
            throw v2Error('OWL_RESTRICTION_INVALID', 'owl:Restriction requires a target datatype.');
          }
          if (targetTerm.termType !== 'NamedNode') {
            throw v2Error(
              'OWL_RESTRICTION_INVALID',
              'Data property someValuesFrom/allValuesFrom requires a supported XSD datatype IRI.',
            );
          }
          let datatype: OntologyDataDatatype;
          try {
            datatype = requireOntologyDataDatatype(
              targetTerm.value,
              someValuesFrom ? 'owl:someValuesFrom' : 'owl:allValuesFrom',
            );
          } catch (err) {
            if (err instanceof OntologyDataError) {
              throw v2Error(err.code, err.message);
            }
            throw err;
          }
          const expression: OntologyClassExpression = {
            type: 'dataRestriction',
            property: propertyId,
            quantifier: someValuesFrom ? 'some' : 'all',
            datatype,
          };
          this.expressionCache.set(cacheKey, expression);
          return expression;
        }
        if (hasValueTerm) {
          if (!this.allowIndividuals) {
            throw v2Error(
              'OWL_RESTRICTION_UNSUPPORTED',
              'owl:hasValue on object properties requires named individuals (signet-owl-profile-v12 or later).',
            );
          }
          if (onDataRangeTerm || onClassTerm) {
            throw v2Error(
              'OWL_RESTRICTION_INVALID',
              'owl:hasValue restrictions must not declare owl:onClass or owl:onDataRange.',
            );
          }
          if (hasValueTerm.termType !== 'NamedNode') {
            throw v2Error(
              'OWL_RESTRICTION_INVALID',
              'owl:hasValue on an object property requires a named individual IRI.',
            );
          }
          const individual = this.declaredIndividualId(hasValueTerm, 'owl:hasValue')!;
          const expression: OntologyClassExpression = {
            type: 'objectHasValue',
            property: propertyId,
            individual,
          };
          this.expressionCache.set(cacheKey, expression);
          return expression;
        }
        if (onDataRangeTerm) {
          throw v2Error(
            'OWL_RESTRICTION_INVALID',
            'owl:onDataRange is only allowed with qualified cardinality restrictions on data properties.',
          );
        }
        if (hasSelfTerm) {
          if (onClassTerm) {
            throw v2Error('OWL_RESTRICTION_INVALID', 'owl:onClass is not allowed on owl:hasSelf restrictions.');
          }
          if (
            hasSelfTerm.termType !== 'Literal' ||
            hasSelfTerm.datatype?.value !== XSD_BOOLEAN ||
            hasSelfTerm.value !== 'true'
          ) {
            throw v2Error('OWL_RESTRICTION_INVALID', 'owl:hasSelf requires a boolean literal true.');
          }
          const expression: OntologyClassExpression = {
            type: 'hasSelf',
            property: propertyId,
          };
          this.expressionCache.set(cacheKey, expression);
          return expression;
        }
        if (cardinalityEntry) {
          const { info, term } = cardinalityEntry;
          if (info.qualified) {
            if (!onClassTerm || onClassTerm.termType !== 'NamedNode') {
              throw v2Error(
                'OWL_RESTRICTION_INVALID',
                'Qualified cardinality restrictions require a named owl:onClass target class.',
              );
            }
          } else if (onClassTerm) {
            throw v2Error(
              'OWL_RESTRICTION_INVALID',
              'owl:onClass is only allowed with qualified cardinality predicates.',
            );
          }
          if (
            term.termType !== 'Literal' ||
            term.datatype?.value !== XSD_INTEGER &&
              term.datatype?.value !== XSD_NON_NEGATIVE_INTEGER ||
            !/^\d+$/.test(term.value)
          ) {
            throw v2Error(
              'OWL_RESTRICTION_INVALID',
              'Cardinality restrictions require a non-negative integer literal.',
            );
          }
          const value = Number(term.value);
          if (!Number.isSafeInteger(value)) {
            throw v2Error('OWL_RESTRICTION_INVALID', 'Cardinality value is not a safe integer.');
          }
          if (value > ONTOLOGY_MAX_OBJECT_CARDINALITY) {
            throw v2Error(
              'OWL_LIMIT_EXCEEDED',
              `Cardinality restriction exceeds the limit of ${ONTOLOGY_MAX_OBJECT_CARDINALITY}.`,
            );
          }
          const targetId =
            info.qualified && onClassTerm
              ? this.declaredConceptId(onClassTerm, 'owl:onClass')!
              : undefined;
          const expression: OntologyClassExpression = {
            type: 'cardinality',
            property: propertyId,
            kind: info.kind,
            value,
            ...(targetId !== undefined ? { target: targetId } : {}),
          };
          this.expressionCache.set(cacheKey, expression);
          return expression;
        }
        if (onClassTerm) {
          throw v2Error(
            'OWL_RESTRICTION_INVALID',
            'owl:onClass is only allowed with qualified cardinality predicates.',
          );
        }
        const targetTerm = someValuesFrom ?? allValuesFrom;
        if (!targetTerm) {
          throw v2Error('OWL_RESTRICTION_INVALID', 'owl:Restriction requires a target class.');
        }
        if (targetTerm.termType === 'BlankNode') {
          if (!this.allowNestedExpressions) {
            throw v2Error(
              'OWL_NESTED_EXPRESSION_UNSUPPORTED',
              'Nested class expressions inside owl:someValuesFrom/owl:allValuesFrom are not supported in signet-owl-profile-v4.',
            );
          }
          const operand = this.parseExpressionBlankNode(targetTerm, depth + 1);
          const expression: OntologyClassExpression = {
            type: 'restriction',
            property: propertyId,
            quantifier: someValuesFrom ? 'some' : 'all',
            operand,
          };
          this.expressionCache.set(cacheKey, expression);
          return expression;
        }
        if (targetTerm.termType !== 'NamedNode') {
          throw v2Error('OWL_RESTRICTION_INVALID', 'Restriction target must be a declared class IRI.');
        }
        const targetId = this.declaredConceptId(
          targetTerm,
          someValuesFrom ? 'owl:someValuesFrom' : 'owl:allValuesFrom',
        );
        const expression: OntologyClassExpression = {
          type: 'restriction',
          property: propertyId,
          quantifier: someValuesFrom ? 'some' : 'all',
          target: targetId!,
        };
        this.expressionCache.set(cacheKey, expression);
        return expression;
      }
      let expressionPredicate: string | null = null;
      let expressionObject: Term | null = null;
      for (const quad of quads) {
        const predicate = quad.predicate.value;
        if (predicate === RDF_TYPE) {
          if (quad.object.termType !== 'NamedNode' || quad.object.value !== OWL_CLASS) {
            throw v2Error(
              'OWL_EXPRESSION_INVALID',
              `Anonymous class expression must not declare type ${quad.object.value}; only owl:Class is supported.`,
            );
          }
          this.consume(quad);
          continue;
        }
        if (
          predicate === OWL_UNION_OF ||
          predicate === OWL_INTERSECTION_OF ||
          predicate === OWL_COMPLEMENT_OF ||
          (predicate === OWL_ONE_OF && this.allowIndividuals)
        ) {
          if (expressionPredicate) {
            throw v2Error(
              'OWL_EXPRESSION_INVALID',
              'Anonymous class expression must use exactly one of owl:unionOf, owl:intersectionOf, owl:complementOf, owl:oneOf.',
            );
          }
          expressionPredicate = predicate;
          expressionObject = quad.object;
          this.consume(quad);
          continue;
        }
        if (
          predicate === RDFS_SUBCLASS_OF ||
          predicate === OWL_EQUIVALENT_CLASS ||
          predicate === OWL_DISJOINT_WITH
        ) {
          throw v2Error(
            'OWL_EXPRESSION_SUBJECT_UNSUPPORTED',
            `Class expressions must appear only as the object of rdfs:subClassOf or owl:equivalentClass (found ${predicate} with a blank-node subject).`,
          );
        }
        if (OWL_RESTRICTION_PREDICATES.has(predicate)) {
          throw v2Error(
            'OWL_RESTRICTION_INVALID',
            `Property restriction predicate ${predicate.replace(OWL_NS, 'owl:')} requires owl:Restriction with owl:onProperty and owl:someValuesFrom or owl:allValuesFrom.`,
          );
        }
        throw v2Error(
          'OWL_AXIOM_UNSUPPORTED',
          `Statement ${predicate} on an anonymous class expression is not supported in signet-owl-profile-v2.`,
        );
      }
      if (!expressionPredicate || !expressionObject) {
        throw v2Error(
          'OWL_EXPRESSION_INVALID',
          'Anonymous class expression requires owl:unionOf, owl:intersectionOf, owl:complementOf, or owl:oneOf.',
        );
      }
      let expression: OntologyClassExpression;
      if (expressionPredicate === OWL_ONE_OF) {
        const individuals = this.parseRdfIndividualList(
          expressionObject,
          'owl:oneOf',
          'OWL_ONE_OF_UNSUPPORTED',
        );
        if (individuals.length === 0) {
          throw v2Error(
            'OWL_ONE_OF_UNSUPPORTED',
            'owl:oneOf requires at least one declared individual.',
          );
        }
        expression = {
          type: 'oneOf',
          individuals: [...new Set(individuals)].sort(compareText),
        };
      } else if (expressionPredicate === OWL_COMPLEMENT_OF) {
        if (expressionObject.termType === 'BlankNode') {
          if (!this.allowNestedExpressions) {
            throw v2Error(
              'OWL_NESTED_EXPRESSION_UNSUPPORTED',
              'Nested or blank-node owl:complementOf operands are not supported in signet-owl-profile-v2.',
            );
          }
          expression = {
            type: 'complement',
            operand: this.parseExpressionBlankNode(expressionObject, depth + 1),
          };
        } else {
          const id = this.declaredConceptId(expressionObject, 'owl:complementOf');
          if (id === null) {
            throw v2Error(
              'OWL_NESTED_EXPRESSION_UNSUPPORTED',
              'Nested or blank-node owl:complementOf operands are not supported in signet-owl-profile-v2.',
            );
          }
          expression = { type: 'complement', id };
        }
      } else {
        if (expressionObject.termType === 'BlankNode') {
          if (this.allowNestedExpressions) {
            const members = this.parseRdfExpressionList(expressionObject, expressionPredicate, depth);
            if (members.length === 0) {
              throw v2Error(
                'OWL_EXPRESSION_ARITY_INVALID',
                `${expressionPredicate.replace(OWL_NS, 'owl:')} requires at least one declared class member.`,
              );
            }
            const expressionType = expressionPredicate === OWL_UNION_OF ? 'union' : 'intersection';
            if (members.every((member) => member.type === 'class')) {
              const ids = [...new Set(members.map((member) => (member as { type: 'class'; id: string }).id))].sort(compareText);
              expression =
                expressionType === 'union'
                  ? { type: 'union', members: ids }
                  : { type: 'intersection', members: ids };
            } else {
              expression =
                expressionType === 'union'
                  ? { type: 'union', operands: members }
                  : { type: 'intersection', operands: members };
            }
          } else {
            const members = this.parseRdfClassList(expressionObject, expressionPredicate);
            if (members.length === 0) {
              throw v2Error(
                'OWL_EXPRESSION_ARITY_INVALID',
                `${expressionPredicate.replace(OWL_NS, 'owl:')} requires at least one declared class member.`,
              );
            }
            const ids = [...new Set(members)].sort(compareText);
            expression =
              expressionPredicate === OWL_UNION_OF
                ? { type: 'union', members: ids }
                : { type: 'intersection', members: ids };
          }
        } else if (expressionObject.termType === 'NamedNode' && expressionObject.value === RDF_NIL) {
          throw v2Error(
            'OWL_EXPRESSION_ARITY_INVALID',
            `${expressionPredicate.replace(OWL_NS, 'owl:')} requires at least one declared class member.`,
          );
        } else {
          throw v2Error(
            'OWL_EXPRESSION_INVALID',
            `${expressionPredicate.replace(OWL_NS, 'owl:')} must reference an RDF list of declared classes.`,
          );
        }
      }
      this.expressionCache.set(cacheKey, expression);
      return expression;
    } finally {
      this.expressionStack.delete(cacheKey);
    }
  }

  parseRdfExpressionList(
    head: Term,
    context: string,
    depth: number,
  ): OntologyClassExpression[] {
    if (head.termType === 'NamedNode' && head.value === RDF_NIL) return [];
    if (head.termType !== 'BlankNode') {
      throw v2Error(
        'OWL_EXPRESSION_INVALID',
        `${context.replace(OWL_NS, 'owl:')} must reference an RDF list of declared classes or class expressions.`,
      );
    }
    const cached = this.expressionListCache.get(head.value);
    if (cached) return cached;
    const members: OntologyClassExpression[] = [];
    const visited = new Set<string>();
    let current: Term = head;
    for (;;) {
      if (current.termType === 'NamedNode' && current.value === RDF_NIL) break;
      if (current.termType !== 'BlankNode') {
        throw v2Error('OWL_LIST_INVALID', 'RDF list node is malformed.');
      }
      if (visited.has(current.value)) {
        throw v2Error('OWL_LIST_CYCLE', 'RDF list contains a cycle.');
      }
      visited.add(current.value);
      const quads = this.subjectQuads(current);
      if (quads.length === 0) {
        throw v2Error('OWL_LIST_INVALID', 'RDF list node has no statements.');
      }
      let first: Term | null = null;
      let rest: Term | null = null;
      for (const quad of quads) {
        if (quad.predicate.value === RDF_FIRST) {
          if (first) throw v2Error('OWL_LIST_INVALID', 'RDF list node has multiple rdf:first values.');
          first = quad.object;
          this.consume(quad);
        } else if (quad.predicate.value === RDF_REST) {
          if (rest) throw v2Error('OWL_LIST_INVALID', 'RDF list node has multiple rdf:rest values.');
          rest = quad.object;
          this.consume(quad);
        } else if (
          quad.predicate.value === RDFS_SUBCLASS_OF ||
          quad.predicate.value === OWL_EQUIVALENT_CLASS ||
          quad.predicate.value === OWL_DISJOINT_WITH
        ) {
          throw v2Error(
            'OWL_EXPRESSION_SUBJECT_UNSUPPORTED',
            `RDF list node must not be used as an axiom subject (found ${quad.predicate.value}).`,
          );
        } else {
          throw v2Error(
            'OWL_LIST_INVALID',
            `Statement ${quad.predicate.value} on an RDF list node is not supported.`,
          );
        }
      }
      if (!first || !rest) {
        throw v2Error('OWL_LIST_INVALID', 'RDF list node requires exactly one rdf:first and one rdf:rest.');
      }
      if (members.length >= ONTOLOGY_MAX_CONCEPTS) {
        throw v2Error(
          'OWL_LIMIT_EXCEEDED',
          `RDF list exceeds the concept member limit of ${ONTOLOGY_MAX_CONCEPTS}.`,
        );
      }
      if (first.termType === 'BlankNode') {
        members.push(this.parseExpressionBlankNode(first, depth + 1));
      } else if (first.termType === 'NamedNode') {
        const id = this.declaredConceptId(first, context);
        members.push({ type: 'class', id: id! });
      } else {
        throw v2Error('OWL_AXIOM_UNSUPPORTED', 'RDF list members must be declared class IRIs or class expressions.');
      }
      current = rest;
    }
    this.expressionListCache.set(head.value, members);
    return members;
  }

  parseRdfClassList(head: Term, context: string): string[] {
    if (head.termType === 'NamedNode' && head.value === RDF_NIL) return [];
    if (head.termType !== 'BlankNode') {
      throw v2Error(
        'OWL_EXPRESSION_INVALID',
        `${context.replace(OWL_NS, 'owl:')} must reference an RDF list of declared classes.`,
      );
    }
    const cached = this.listCache.get(head.value);
    if (cached) return cached;
    const ids: string[] = [];
    const visited = new Set<string>();
    let current: Term = head;
    for (;;) {
      if (current.termType === 'NamedNode' && current.value === RDF_NIL) break;
      if (current.termType !== 'BlankNode') {
        throw v2Error('OWL_LIST_INVALID', 'RDF list node is malformed.');
      }
      if (visited.has(current.value)) {
        throw v2Error('OWL_LIST_CYCLE', 'RDF list contains a cycle.');
      }
      visited.add(current.value);
      const quads = this.subjectQuads(current);
      if (quads.length === 0) {
        throw v2Error('OWL_LIST_INVALID', 'RDF list node has no statements.');
      }
      let first: Term | null = null;
      let rest: Term | null = null;
      for (const quad of quads) {
        if (quad.predicate.value === RDF_FIRST) {
          if (first) throw v2Error('OWL_LIST_INVALID', 'RDF list node has multiple rdf:first values.');
          first = quad.object;
          this.consume(quad);
        } else if (quad.predicate.value === RDF_REST) {
          if (rest) throw v2Error('OWL_LIST_INVALID', 'RDF list node has multiple rdf:rest values.');
          rest = quad.object;
          this.consume(quad);
        } else if (
          quad.predicate.value === RDFS_SUBCLASS_OF ||
          quad.predicate.value === OWL_EQUIVALENT_CLASS ||
          quad.predicate.value === OWL_DISJOINT_WITH
        ) {
          throw v2Error(
            'OWL_EXPRESSION_SUBJECT_UNSUPPORTED',
            `RDF list node must not be used as an axiom subject (found ${quad.predicate.value}).`,
          );
        } else {
          throw v2Error(
            'OWL_LIST_INVALID',
            `Statement ${quad.predicate.value} on an RDF list node is not supported.`,
          );
        }
      }
      if (!first || !rest) {
        throw v2Error('OWL_LIST_INVALID', 'RDF list node requires exactly one rdf:first and one rdf:rest.');
      }
      if (first.termType === 'BlankNode') {
        throw v2Error(
          'OWL_NESTED_EXPRESSION_UNSUPPORTED',
          'Nested class expressions inside union/intersection lists are not supported in signet-owl-profile-v2.',
        );
      }
      if (first.termType !== 'NamedNode') {
        throw v2Error('OWL_AXIOM_UNSUPPORTED', 'RDF list members must be declared class IRIs.');
      }
      if (ids.length >= ONTOLOGY_MAX_CONCEPTS) {
        throw v2Error(
          'OWL_LIMIT_EXCEEDED',
          `RDF list exceeds the concept member limit of ${ONTOLOGY_MAX_CONCEPTS}.`,
        );
      }
      const id = this.declaredConceptId(first, context);
      ids.push(id!);
      current = rest;
    }
    this.listCache.set(head.value, ids);
    return ids;
  }

  parseRdfPropertyList(head: Term, context: string): string[] {
    if (head.termType === 'NamedNode' && head.value === RDF_NIL) return [];
    if (head.termType !== 'BlankNode') {
      throw v2Error(
        'OWL_PROPERTY_CHAIN_INVALID',
        `${context} must reference an RDF list of declared owl:ObjectProperty IRIs.`,
      );
    }
    const cached = this.propertyListCache.get(head.value);
    if (cached) return cached;
    const ids: string[] = [];
    const visited = new Set<string>();
    let current: Term = head;
    for (;;) {
      if (current.termType === 'NamedNode' && current.value === RDF_NIL) break;
      if (current.termType !== 'BlankNode') {
        throw v2Error('OWL_LIST_INVALID', 'RDF list node is malformed.');
      }
      if (visited.has(current.value)) {
        throw v2Error('OWL_LIST_CYCLE', 'RDF list contains a cycle.');
      }
      visited.add(current.value);
      const quads = this.subjectQuads(current);
      if (quads.length === 0) {
        throw v2Error('OWL_LIST_INVALID', 'RDF list node has no statements.');
      }
      let first: Term | null = null;
      let rest: Term | null = null;
      for (const quad of quads) {
        if (quad.predicate.value === RDF_FIRST) {
          if (first) throw v2Error('OWL_LIST_INVALID', 'RDF list node has multiple rdf:first values.');
          first = quad.object;
          this.consume(quad);
        } else if (quad.predicate.value === RDF_REST) {
          if (rest) throw v2Error('OWL_LIST_INVALID', 'RDF list node has multiple rdf:rest values.');
          rest = quad.object;
          this.consume(quad);
        } else if (
          quad.predicate.value === RDFS_SUBCLASS_OF ||
          quad.predicate.value === OWL_EQUIVALENT_CLASS ||
          quad.predicate.value === OWL_DISJOINT_WITH
        ) {
          throw v2Error(
            'OWL_EXPRESSION_SUBJECT_UNSUPPORTED',
            `RDF list node must not be used as an axiom subject (found ${quad.predicate.value}).`,
          );
        } else {
          throw v2Error(
            'OWL_LIST_INVALID',
            `Statement ${quad.predicate.value} on an RDF list node is not supported.`,
          );
        }
      }
      if (!first || !rest) {
        throw v2Error('OWL_LIST_INVALID', 'RDF list node requires exactly one rdf:first and one rdf:rest.');
      }
      if (first.termType !== 'NamedNode') {
        throw v2Error(
          'OWL_PROPERTY_CHAIN_INVALID',
          'Property chain list members must be declared owl:ObjectProperty IRIs.',
        );
      }
      if (ids.length >= ONTOLOGY_MAX_PROPERTY_CHAIN_LENGTH) {
        throw v2Error(
          'OWL_LIMIT_EXCEEDED',
          `Property chain exceeds the length limit of ${ONTOLOGY_MAX_PROPERTY_CHAIN_LENGTH}.`,
        );
      }
      ids.push(this.declaredPropertyId(first, context, 'object')!);
      current = rest;
    }
    this.propertyListCache.set(head.value, ids);
    return ids;
  }

  parseRdfIndividualList(
    head: Term,
    context: string,
    errorCode = 'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
  ): string[] {
    if (head.termType === 'NamedNode' && head.value === RDF_NIL) return [];
    if (head.termType !== 'BlankNode') {
      throw v2Error(
        errorCode,
        `${context.replace(OWL_NS, 'owl:')} must reference an RDF list of declared owl:NamedIndividual IRIs.`,
      );
    }
    const cached = this.individualListCache.get(head.value);
    if (cached) return cached;
    const ids: string[] = [];
    const visited = new Set<string>();
    let current: Term = head;
    for (;;) {
      if (current.termType === 'NamedNode' && current.value === RDF_NIL) break;
      if (current.termType !== 'BlankNode') {
        throw v2Error('OWL_LIST_INVALID', 'RDF list node is malformed.');
      }
      if (visited.has(current.value)) {
        throw v2Error('OWL_LIST_CYCLE', 'RDF list contains a cycle.');
      }
      visited.add(current.value);
      const quads = this.subjectQuads(current);
      if (quads.length === 0) {
        throw v2Error('OWL_LIST_INVALID', 'RDF list node has no statements.');
      }
      let first: Term | null = null;
      let rest: Term | null = null;
      for (const quad of quads) {
        if (quad.predicate.value === RDF_FIRST) {
          if (first) throw v2Error('OWL_LIST_INVALID', 'RDF list node has multiple rdf:first values.');
          first = quad.object;
          this.consume(quad);
        } else if (quad.predicate.value === RDF_REST) {
          if (rest) throw v2Error('OWL_LIST_INVALID', 'RDF list node has multiple rdf:rest values.');
          rest = quad.object;
          this.consume(quad);
        } else if (
          quad.predicate.value === RDFS_SUBCLASS_OF ||
          quad.predicate.value === OWL_EQUIVALENT_CLASS ||
          quad.predicate.value === OWL_DISJOINT_WITH
        ) {
          throw v2Error(
            'OWL_EXPRESSION_SUBJECT_UNSUPPORTED',
            `RDF list node must not be used as an axiom subject (found ${quad.predicate.value}).`,
          );
        } else {
          throw v2Error(
            'OWL_LIST_INVALID',
            `Statement ${quad.predicate.value} on an RDF list node is not supported.`,
          );
        }
      }
      if (!first || !rest) {
        throw v2Error('OWL_LIST_INVALID', 'RDF list node requires exactly one rdf:first and one rdf:rest.');
      }
      if (first.termType !== 'NamedNode') {
        throw v2Error(
          errorCode,
          `${context.replace(OWL_NS, 'owl:')} list members must be named owl:NamedIndividual IRIs.`,
        );
      }
      if (ids.length >= ONTOLOGY_MAX_INDIVIDUALS) {
        throw v2Error(
          'OWL_LIMIT_EXCEEDED',
          `Individual list exceeds the individual limit of ${ONTOLOGY_MAX_INDIVIDUALS}.`,
        );
      }
      ids.push(this.declaredIndividualId(first, context)!);
      current = rest;
    }
    this.individualListCache.set(head.value, ids);
    return ids;
  }

  parseRdfKeyPropertyList(head: Term, context: string): string[] {
    if (head.termType === 'NamedNode' && head.value === RDF_NIL) return [];
    if (head.termType !== 'BlankNode') {
      throw v2Error(
        'OWL_KEY_INVALID',
        `${context} must reference an RDF list of declared properties.`,
      );
    }
    const cached = this.keyListCache.get(head.value);
    if (cached) return cached;
    const ids: string[] = [];
    const visited = new Set<string>();
    let current: Term = head;
    for (;;) {
      if (current.termType === 'NamedNode' && current.value === RDF_NIL) break;
      if (current.termType !== 'BlankNode') {
        throw v2Error('OWL_LIST_INVALID', 'RDF list node is malformed.');
      }
      if (visited.has(current.value)) {
        throw v2Error('OWL_LIST_CYCLE', 'RDF list contains a cycle.');
      }
      visited.add(current.value);
      const quads = this.subjectQuads(current);
      if (quads.length === 0) {
        throw v2Error('OWL_LIST_INVALID', 'RDF list node has no statements.');
      }
      let first: Term | null = null;
      let rest: Term | null = null;
      for (const quad of quads) {
        if (quad.predicate.value === RDF_FIRST) {
          if (first) throw v2Error('OWL_LIST_INVALID', 'RDF list node has multiple rdf:first values.');
          first = quad.object;
          this.consume(quad);
        } else if (quad.predicate.value === RDF_REST) {
          if (rest) throw v2Error('OWL_LIST_INVALID', 'RDF list node has multiple rdf:rest values.');
          rest = quad.object;
          this.consume(quad);
        } else if (
          quad.predicate.value === RDFS_SUBCLASS_OF ||
          quad.predicate.value === OWL_EQUIVALENT_CLASS ||
          quad.predicate.value === OWL_DISJOINT_WITH
        ) {
          throw v2Error(
            'OWL_EXPRESSION_SUBJECT_UNSUPPORTED',
            `RDF list node must not be used as an axiom subject (found ${quad.predicate.value}).`,
          );
        } else {
          throw v2Error(
            'OWL_LIST_INVALID',
            `Statement ${quad.predicate.value} on an RDF list node is not supported.`,
          );
        }
      }
      if (!first || !rest) {
        throw v2Error('OWL_LIST_INVALID', 'RDF list node requires exactly one rdf:first and one rdf:rest.');
      }
      if (first.termType !== 'NamedNode') {
        throw v2Error(
          'OWL_KEY_INVALID',
          'Class key list members must be named property IRIs.',
        );
      }
      if (ids.length >= ONTOLOGY_MAX_KEY_PROPERTIES) {
        throw v2Error(
          'OWL_LIMIT_EXCEEDED',
          `Class key exceeds the property limit of ${ONTOLOGY_MAX_KEY_PROPERTIES}.`,
        );
      }
      ids.push(this.declaredPropertyId(first, context)!);
      current = rest;
    }
    this.keyListCache.set(head.value, ids);
    return ids;
  }

  assertAllConsumed(): void {
    for (const quad of this.allQuads) {
      if (this.consumed.has(quadKey(quad))) continue;
      if (quad.subject.termType === 'BlankNode') {
        throw v2Error(
          'OWL_BLANK_NODE_UNSUPPORTED',
          `Blank-node statement ${quad.predicate.value} is not part of a supported class expression, RDF list, or owl:AllDisjointClasses axiom.`,
        );
      }
      if (
        quad.predicate.value === RDFS_SUBCLASS_OF ||
        quad.predicate.value === OWL_EQUIVALENT_CLASS ||
        quad.predicate.value === OWL_DISJOINT_WITH
      ) {
        throw v2Error(
          'OWL_EXTERNAL_IRI_UNSUPPORTED',
          `Statement ${quad.predicate.value} on ${quad.subject.value} must use an owl:Class declared in this document.`,
        );
      }
      throw v2Error(
        'OWL_AXIOM_UNSUPPORTED',
        `Statement ${quad.predicate.value} on ${quad.subject.value} is not supported in signet-owl-profile-v2.`,
      );
    }
  }
}

function parseOwlOntologyTurtleV2(
  store: Store,
  profile: OntologyReasoningProfile,
  options: {
    imported_class_iris?: ReadonlyMap<string, string>;
    imported_property_iris?: ReadonlyMap<string, string>;
    imported_data_property_iris?: ReadonlySet<string>;
    imported_individual_iris?: ReadonlyMap<string, string>;
  } = {},
): ProjectedOwlOntology {
  const allQuads = store.getQuads(null, null, null, null);
  const isV4 = ontologyProfileSupportsObjectProperties(profile);
  const supportsImports = ontologyProfileSupportsImports(profile);
  const supportsSkos = ontologyProfileSupportsSkosMapping(profile);
  const supportsExternalResolution = ontologyProfileSupportsImportedIriResolution(profile);
  const supportsEquivalentProperty = ontologyProfileSupportsEquivalentProperty(profile);
  const supportsPropertyCharacteristics = ontologyProfileSupportsPropertyCharacteristics(profile);
  const supportsInverseOf = ontologyProfileSupportsInverseOf(profile);
  const supportsPropertyDisjointWith = ontologyProfileSupportsPropertyDisjointWith(profile);
  const supportsPropertyChains = ontologyProfileSupportsPropertyChains(profile);
  const supportsObjectCardinality = ontologyProfileSupportsObjectCardinality(profile);
  const supportsHasSelf = ontologyProfileSupportsHasSelf(profile);
  const supportsDataProperties = ontologyProfileSupportsDataProperties(profile);
  const supportsIndividuals = ontologyProfileSupportsIndividuals(profile);
  const isNestedExpressionsSupported = ontologyProfileSupportsNestedExpressions(profile);
  const importedClassIriMap: ReadonlyMap<string, string> = supportsExternalResolution
    ? (options.imported_class_iris ?? new Map<string, string>())
    : new Map<string, string>();
  const importedPropertyIriMap: ReadonlyMap<string, string> = supportsExternalResolution
    ? (options.imported_property_iris ?? new Map<string, string>())
    : new Map<string, string>();
  const importedDataPropertyIriSet: ReadonlySet<string> =
    supportsExternalResolution && supportsDataProperties
      ? (options.imported_data_property_iris ?? new Set<string>())
      : new Set<string>();
  const importedIndividualIriMap: ReadonlyMap<string, string> =
    supportsExternalResolution && supportsIndividuals
      ? (options.imported_individual_iris ?? new Map<string, string>())
      : new Map<string, string>();

  // Global explicit refusal matrix (stable codes, never silently dropped).
  for (const quad of allQuads) {
    const predicate = quad.predicate.value;
    if (
      quad.subject.termType === 'BlankNode' &&
      (predicate === RDFS_SUBCLASS_OF ||
        predicate === OWL_EQUIVALENT_CLASS ||
        predicate === OWL_DISJOINT_WITH)
    ) {
      throw v2Error(
        'OWL_EXPRESSION_SUBJECT_UNSUPPORTED',
        `Class expressions must appear only as the object of rdfs:subClassOf or owl:equivalentClass (found ${predicate} with a blank-node subject).`,
      );
    }
    if (predicate.startsWith(SKOS_NS)) {
      if (!supportsSkos || !SUPPORTED_SKOS_PREDICATES.has(predicate)) {
        throw v2Error(
          'OWL_SKOS_UNSUPPORTED',
          supportsSkos
            ? `Predicate ${predicate.replace(SKOS_NS, 'skos:')} is not part of the bounded v5 SKOS mapping; supported predicates are skos:prefLabel, skos:altLabel, skos:broader, and skos:narrower on declared skos:Concept concepts.`
            : `skos:* is not supported in signet-owl-profile-v2 (found ${predicate}); declare concepts as owl:Class instead.`,
        );
      }
    }
    if (predicate === OWL_IMPORTS && !supportsImports) {
      throw v2Error(
        'OWL_IMPORTS_UNSUPPORTED',
        'owl:imports is not supported in signet-owl-profile-v2; use signet-owl-profile-v3 for local immutable package imports.',
      );
    }
    if (OWL_RESTRICTION_PREDICATES.has(predicate)) {
      const v4RestrictionCore =
        predicate === OWL_ON_PROPERTY ||
        predicate === OWL_SOME_VALUES_FROM ||
        predicate === OWL_ALL_VALUES_FROM;
      const v10CardinalityCore =
        supportsObjectCardinality &&
        (predicate === OWL_ON_CLASS || OWL_CARDINALITY_PREDICATE_INFO.has(predicate));
      const v10HasSelf = supportsHasSelf && predicate === OWL_HAS_SELF;
      const v11DataPredicate =
        supportsDataProperties && (predicate === OWL_HAS_VALUE || predicate === OWL_ON_DATA_RANGE);
      if (
        !(
          isV4 &&
          (v4RestrictionCore || v10CardinalityCore || v10HasSelf || v11DataPredicate)
        )
      ) {
        throw v2Error(
          'OWL_RESTRICTION_UNSUPPORTED',
          `Property restrictions (${predicate.replace(OWL_NS, 'owl:')}) are not supported in signet-owl-profile-v2.`,
        );
      }
      if (quad.subject.termType !== 'BlankNode') {
        throw v2Error(
          'OWL_RESTRICTION_UNSUPPORTED',
          'Property restrictions must be anonymous owl:Restriction blank nodes in signet-owl-profile-v4.',
        );
      }
    }
    if (OWL_PROPERTY_PREDICATES.has(predicate)) {
      const allowed =
        (supportsEquivalentProperty && predicate === OWL_EQUIVALENT_PROPERTY) ||
        (supportsInverseOf && predicate === OWL_INVERSE_OF) ||
        (supportsPropertyDisjointWith && predicate === OWL_PROPERTY_DISJOINT_WITH) ||
        (supportsPropertyChains && predicate === OWL_PROPERTY_CHAIN_AXIOM) ||
        (supportsIndividuals && predicate === OWL_HAS_KEY);
      if (!allowed) {
        throw v2Error(
          'OWL_PROPERTY_AXIOM_UNSUPPORTED',
          `Object/datatype property axioms (${predicate.replace(OWL_NS, 'owl:')}) are not supported in signet-owl-profile-v2.`,
        );
      }
    }
    if (OWL_INDIVIDUAL_PREDICATES.has(predicate) && !supportsIndividuals) {
      throw v2Error(
        'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
        `Individual axioms (${predicate.replace(OWL_NS, 'owl:')}) are not supported in signet-owl-profile-v2.`,
      );
    }
    if (predicate === OWL_ONE_OF && !supportsIndividuals) {
      throw v2Error(
        'OWL_ONE_OF_UNSUPPORTED',
        'owl:oneOf enumerations are not supported in signet-owl-profile-v2.',
      );
    }
    if (predicate === OWL_DISJOINT_UNION_OF && !supportsIndividuals) {
      throw v2Error(
        'OWL_DISJOINT_UNION_UNSUPPORTED',
        'owl:disjointUnionOf is not supported in signet-owl-profile-v2.',
      );
    }
    if (predicate === RDF_TYPE && quad.object.termType === 'NamedNode') {
      const type = quad.object.value;
      if (type.startsWith(SKOS_NS)) {
        if (!supportsSkos || type !== SKOS_CONCEPT) {
          throw v2Error(
            'OWL_SKOS_UNSUPPORTED',
            supportsSkos
              ? `RDF type ${type.replace(SKOS_NS, 'skos:')} is not part of the bounded v5 SKOS mapping; only skos:Concept declarations are supported.`
              : `skos:* is not supported in signet-owl-profile-v2 (found ${type}); declare concepts as owl:Class instead.`,
          );
        }
        if (quad.subject.termType !== 'NamedNode') {
          throw v2Error(
            'OWL_BLANK_NODE_UNSUPPORTED',
            'skos:Concept concepts must be named IRIs in signet-owl-profile-v5.',
          );
        }
      }
      if (type === OWL_RESTRICTION || OWL_RESTRICTION_PREDICATES.has(type)) {
        if (isV4 && type === OWL_RESTRICTION) {
          if (quad.subject.termType !== 'BlankNode') {
            throw v2Error(
              'OWL_RESTRICTION_UNSUPPORTED',
              'owl:Restriction must be an anonymous blank node in signet-owl-profile-v4.',
            );
          }
        } else {
          throw v2Error(
            'OWL_RESTRICTION_UNSUPPORTED',
            'owl:Restriction axioms are not supported in signet-owl-profile-v2.',
          );
        }
      }
      if (OWL_PROPERTY_TYPES.has(type)) {
        if (
          isV4 &&
          (type === OWL_OBJECT_PROPERTY ||
            (supportsDataProperties && type === OWL_DATATYPE_PROPERTY))
        ) {
          if (quad.subject.termType !== 'NamedNode') {
            throw v2Error(
              'OWL_PROPERTY_AXIOM_UNSUPPORTED',
              `${type.replace(OWL_NS, 'owl:')} declarations must be named IRIs in signet-owl-profile-v4.`,
            );
          }
        } else if (supportsPropertyCharacteristics && OWL_CHARACTERISTIC_TYPE_TO_NAME.get(type)) {
          if (quad.subject.termType !== 'NamedNode') {
            throw v2Error(
              'OWL_PROPERTY_AXIOM_UNSUPPORTED',
              `Property characteristic ${type.replace(OWL_NS, 'owl:')} must apply to a named owl:ObjectProperty IRI.`,
            );
          }
        } else {
          throw v2Error(
            'OWL_PROPERTY_AXIOM_UNSUPPORTED',
            `Property declarations (${type.replace(OWL_NS, 'owl:')}) are not supported in signet-owl-profile-v2.`,
          );
        }
      }
      if (type === OWL_NAMED_INDIVIDUAL) {
        if (!supportsIndividuals) {
          throw v2Error(
            'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
            'Named individuals are not supported in signet-owl-profile-v2.',
          );
        }
        if (quad.subject.termType !== 'NamedNode') {
          throw v2Error(
            'OWL_BLANK_NODE_UNSUPPORTED',
            'owl:NamedIndividual declarations must be named IRIs in signet-owl-profile-v12.',
          );
        }
      }
      if (type === OWL_ALL_DIFFERENT) {
        if (!supportsIndividuals) {
          throw v2Error(
            'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
            'owl:AllDifferent is not supported in signet-owl-profile-v2.',
          );
        }
        if (quad.subject.termType !== 'BlankNode') {
          throw v2Error(
            'OWL_ALL_DIFFERENT_INVALID',
            'owl:AllDifferent must be an anonymous blank-node axiom with owl:members or owl:distinctMembers.',
          );
        }
      }
    }
  }

  const conceptSubjects = new Set<string>();
  const headerSubjects = new Set<string>();
  const propertySubjects = new Set<string>();
  const individualSubjects = new Set<string>();
  const allDisjointBlankSubjects = new Set<string>();
  const allDifferentBlankSubjects = new Set<string>();
  for (const quad of allQuads) {
    if (quad.predicate.value !== RDF_TYPE || quad.object.termType !== 'NamedNode') continue;
    if (
      (quad.object.value === OWL_CLASS ||
        (supportsSkos && quad.object.value === SKOS_CONCEPT)) &&
      quad.subject.termType === 'NamedNode'
    ) {
      conceptSubjects.add(quad.subject.value);
    } else if (quad.object.value === OWL_ONTOLOGY && quad.subject.termType === 'NamedNode') {
      headerSubjects.add(quad.subject.value);
    } else if (
      isV4 &&
      (quad.object.value === OWL_OBJECT_PROPERTY ||
        (supportsDataProperties && quad.object.value === OWL_DATATYPE_PROPERTY)) &&
      quad.subject.termType === 'NamedNode'
    ) {
      propertySubjects.add(quad.subject.value);
    } else if (
      supportsIndividuals &&
      quad.object.value === OWL_NAMED_INDIVIDUAL &&
      quad.subject.termType === 'NamedNode'
    ) {
      individualSubjects.add(quad.subject.value);
    } else if (quad.object.value === OWL_ALL_DISJOINT_CLASSES) {
      if (quad.subject.termType !== 'BlankNode') {
        throw v2Error(
          'OWL_ALL_DISJOINT_INVALID',
          'owl:AllDisjointClasses must be an anonymous blank-node axiom with owl:members.',
        );
      }
      allDisjointBlankSubjects.add(quad.subject.value);
    } else if (supportsIndividuals && quad.object.value === OWL_ALL_DIFFERENT) {
      if (quad.subject.termType !== 'BlankNode') {
        throw v2Error(
          'OWL_ALL_DIFFERENT_INVALID',
          'owl:AllDifferent must be an anonymous blank-node axiom with owl:members or owl:distinctMembers.',
        );
      }
      allDifferentBlankSubjects.add(quad.subject.value);
    }
  }
  if (supportsIndividuals) {
    for (const iri of individualSubjects) {
      if (conceptSubjects.has(iri) || propertySubjects.has(iri) || headerSubjects.has(iri)) {
        throw v2Error(
          'OWL_AXIOM_UNSUPPORTED',
          `IRI ${iri} cannot be declared as both owl:NamedIndividual and a class, property, or ontology header.`,
        );
      }
    }
  }
  const localPropertyKindByIri = new Map<string, 'object' | 'data'>();
  for (const quad of allQuads) {
    if (
      quad.predicate.value !== RDF_TYPE ||
      quad.object.termType !== 'NamedNode' ||
      quad.subject.termType !== 'NamedNode' ||
      (quad.object.value !== OWL_OBJECT_PROPERTY &&
        !(supportsDataProperties && quad.object.value === OWL_DATATYPE_PROPERTY))
    ) {
      continue;
    }
    const iri = quad.subject.value;
    if (!propertySubjects.has(iri)) continue;
    const kind = quad.object.value === OWL_DATATYPE_PROPERTY ? 'data' : 'object';
    const existing = localPropertyKindByIri.get(iri);
    if (existing !== undefined && existing !== kind) {
      throw v2Error(
        'OWL_PROPERTY_ID_AMBIGUOUS',
        `Property ${iri} cannot be declared as both owl:ObjectProperty and owl:DatatypeProperty.`,
      );
    }
    localPropertyKindByIri.set(iri, kind);
  }
  const propertyKindForIri = (iri: string): 'object' | 'data' | undefined => {
    const local = localPropertyKindByIri.get(iri);
    if (local !== undefined) return local;
    if (
      supportsExternalResolution &&
      importedPropertyIriMap.has(iri) &&
      !importedClassIriMap.has(iri)
    ) {
      return importedDataPropertyIriSet.has(iri) ? 'data' : 'object';
    }
    return undefined;
  };
  const requireObjectPropertySubject = (iri: string, label: string): void => {
    const kind = propertyKindForIri(iri);
    if (kind === undefined) {
      throw v2Error(
        'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        `${label} requires a declared or resolved owl:ObjectProperty subject IRI.`,
      );
    }
    if (kind === 'data') {
      throw v2Error(
        'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        `${label} is only supported on object properties; ${iri} is declared as an owl:DatatypeProperty.`,
      );
    }
  };
  const externalConceptSubjects = new Map<string, string>();
  const externalPropertySubjects = new Map<string, string>();
  if (supportsExternalResolution) {
    for (const quad of allQuads) {
      if (quad.subject.termType !== 'NamedNode') continue;
      const iri = quad.subject.value;
      const predicate = quad.predicate.value;
      if (conceptSubjects.has(iri) || propertySubjects.has(iri) || headerSubjects.has(iri)) continue;
      const conceptAxiom =
        predicate === RDFS_SUBCLASS_OF ||
        predicate === OWL_EQUIVALENT_CLASS ||
        predicate === OWL_DISJOINT_WITH ||
        (supportsSkos && (predicate === SKOS_BROADER || predicate === SKOS_NARROWER)) ||
        (supportsIndividuals &&
          (predicate === OWL_HAS_KEY || predicate === OWL_DISJOINT_UNION_OF));
      if (conceptAxiom) {
        const id = importedClassIriMap.get(iri);
        if (id) externalConceptSubjects.set(iri, id);
        continue;
      }
      const propertyAxiom =
        predicate === RDFS_SUBPROPERTY_OF ||
        predicate === RDFS_DOMAIN ||
        predicate === RDFS_RANGE ||
        (supportsEquivalentProperty && predicate === OWL_EQUIVALENT_PROPERTY) ||
        (supportsInverseOf && predicate === OWL_INVERSE_OF) ||
        (supportsPropertyDisjointWith && predicate === OWL_PROPERTY_DISJOINT_WITH) ||
        (supportsPropertyChains && predicate === OWL_PROPERTY_CHAIN_AXIOM) ||
        (supportsPropertyCharacteristics &&
          predicate === RDF_TYPE &&
          quad.object.termType === 'NamedNode' &&
          OWL_CHARACTERISTIC_TYPE_TO_NAME.get(quad.object.value) !== undefined);
      if (propertyAxiom) {
        const id = importedPropertyIriMap.get(iri);
        if (id) externalPropertySubjects.set(iri, id);
      }
    }
    for (const iri of externalConceptSubjects.keys()) {
      if (externalPropertySubjects.has(iri) || importedPropertyIriMap.has(iri)) {
        throw v2Error(
          'OWL_AXIOM_UNSUPPORTED',
          `Imported IRI ${iri} cannot be used as both a concept and a property subject.`,
        );
      }
    }
    for (const iri of conceptSubjects) {
      if (importedPropertyIriMap.has(iri) && !importedClassIriMap.has(iri)) {
        throw v2Error(
          'OWL_AXIOM_UNSUPPORTED',
          `Local concept IRI ${iri} conflicts with an imported property IRI.`,
        );
      }
    }
    for (const iri of propertySubjects) {
      if (importedClassIriMap.has(iri) && !importedPropertyIriMap.has(iri)) {
        throw v2Error(
          'OWL_AXIOM_UNSUPPORTED',
          `Local property IRI ${iri} conflicts with an imported concept IRI.`,
        );
      }
    }
  }
  if (supportsPropertyCharacteristics) {
    for (const quad of allQuads) {
      if (
        quad.predicate.value !== RDF_TYPE ||
        quad.object.termType !== 'NamedNode' ||
        OWL_CHARACTERISTIC_TYPE_TO_NAME.get(quad.object.value) === undefined
      ) {
        continue;
      }
      if (
        quad.subject.termType !== 'NamedNode' ||
        propertyKindForIri(quad.subject.value) === undefined
      ) {
        throw v2Error(
          'OWL_PROPERTY_AXIOM_UNSUPPORTED',
          `Property characteristic ${quad.object.value.replace(OWL_NS, 'owl:')} requires a declared or resolved owl:ObjectProperty${supportsDataProperties ? ' or owl:DatatypeProperty' : ''} IRI.`,
        );
      }
    }
  }
  if (supportsInverseOf) {
    for (const quad of allQuads) {
      if (quad.predicate.value !== OWL_INVERSE_OF) continue;
      if (quad.subject.termType !== 'NamedNode') {
        throw v2Error(
          'OWL_PROPERTY_AXIOM_UNSUPPORTED',
          'owl:inverseOf requires a declared or resolved owl:ObjectProperty subject IRI.',
        );
      }
      requireObjectPropertySubject(quad.subject.value, 'owl:inverseOf');
    }
  }
  for (const v9Predicate of [
    ...(supportsPropertyDisjointWith ? [OWL_PROPERTY_DISJOINT_WITH] : []),
    ...(supportsPropertyChains ? [OWL_PROPERTY_CHAIN_AXIOM] : []),
  ]) {
    for (const quad of allQuads) {
      if (quad.predicate.value !== v9Predicate) continue;
      if (quad.subject.termType !== 'NamedNode') {
        throw v2Error(
          'OWL_PROPERTY_AXIOM_UNSUPPORTED',
          `${v9Predicate.replace(OWL_NS, 'owl:')} requires a declared or resolved owl:ObjectProperty subject IRI.`,
        );
      }
      requireObjectPropertySubject(quad.subject.value, v9Predicate.replace(OWL_NS, 'owl:'));
    }
  }
  if (supportsImports) {
    for (const quad of allQuads) {
      if (quad.predicate.value !== OWL_IMPORTS) continue;
      if (quad.subject.termType !== 'NamedNode' || !headerSubjects.has(quad.subject.value)) {
        throw v2Error(
          'OWL_IMPORT_SUBJECT_UNSUPPORTED',
          'owl:imports is only allowed on an owl:Ontology header subject.',
        );
      }
    }
  }
  if (supportsIndividuals) {
    for (const quad of allQuads) {
      const predicate = quad.predicate.value;
      if (predicate === OWL_HAS_KEY) {
        if (quad.subject.termType !== 'NamedNode') {
          throw v2Error(
            'OWL_KEY_INVALID',
            'owl:hasKey must be declared on a named owl:Class IRI.',
          );
        }
        if (
          !conceptSubjects.has(quad.subject.value) &&
          !externalConceptSubjects.has(quad.subject.value)
        ) {
          throw v2Error(
            'OWL_EXTERNAL_IRI_UNSUPPORTED',
            `owl:hasKey subject must be a declared or resolved owl:Class: ${quad.subject.value}`,
          );
        }
      } else if (predicate === OWL_ONE_OF) {
        if (quad.subject.termType !== 'BlankNode') {
          throw v2Error(
            'OWL_EXPRESSION_FORM_UNSUPPORTED',
            'owl:oneOf must be used in an anonymous class expression as the object of rdfs:subClassOf or owl:equivalentClass.',
          );
        }
      } else if (predicate === OWL_DISJOINT_UNION_OF) {
        if (quad.subject.termType !== 'NamedNode') {
          throw v2Error(
            'OWL_DISJOINT_UNION_UNSUPPORTED',
            'owl:disjointUnionOf must be declared on a named owl:Class IRI.',
          );
        }
      } else if (predicate === OWL_SAME_AS || predicate === OWL_DIFFERENT_FROM) {
        if (quad.subject.termType !== 'NamedNode') {
          throw v2Error(
            'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
            `${predicate.replace(OWL_NS, 'owl:')} must apply to a named owl:NamedIndividual IRI.`,
          );
        }
      } else if (predicate === OWL_DISTINCT_MEMBERS) {
        if (
          quad.subject.termType !== 'BlankNode' ||
          !allDifferentBlankSubjects.has(quad.subject.value)
        ) {
          throw v2Error(
            'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
            'owl:distinctMembers is only allowed on an owl:AllDifferent blank node.',
          );
        }
      }
    }
  }
  if (supportsSkos) {
    for (const quad of allQuads) {
      if (!SUPPORTED_SKOS_PREDICATES.has(quad.predicate.value)) continue;
      if (
        quad.subject.termType !== 'NamedNode' ||
        (!conceptSubjects.has(quad.subject.value) &&
          !externalConceptSubjects.has(quad.subject.value))
      ) {
        throw v2Error(
          'OWL_AXIOM_UNSUPPORTED',
          `skos mapping predicate ${quad.predicate.value.replace(SKOS_NS, 'skos:')} is only allowed on declared or resolved imported concepts.`,
        );
      }
    }
  }
  for (const iri of conceptSubjects) {
    if (headerSubjects.has(iri)) {
      throw v2Error(
        'OWL_AXIOM_UNSUPPORTED',
        `IRI ${iri} cannot be both owl:Class and owl:Ontology in signet-owl-profile-v2.`,
      );
    }
    if (propertySubjects.has(iri)) {
      throw v2Error(
        'OWL_AXIOM_UNSUPPORTED',
        `IRI ${iri} cannot be both owl:Class and owl:ObjectProperty in signet-owl-profile-v4.`,
      );
    }
  }
  for (const iri of propertySubjects) {
    if (headerSubjects.has(iri)) {
      throw v2Error(
        'OWL_AXIOM_UNSUPPORTED',
        `IRI ${iri} cannot be both owl:ObjectProperty and owl:Ontology in signet-owl-profile-v4.`,
      );
    }
  }
  if (supportsEquivalentProperty) {
    for (const quad of allQuads) {
      if (quad.predicate.value !== OWL_EQUIVALENT_PROPERTY) continue;
      if (quad.subject.termType !== 'NamedNode') {
        throw v2Error(
          'OWL_PROPERTY_AXIOM_UNSUPPORTED',
          'owl:equivalentProperty is only allowed on declared or resolved imported owl:ObjectProperty subjects.',
        );
      }
      requireObjectPropertySubject(quad.subject.value, 'owl:equivalentProperty');
    }
  }
  if (conceptSubjects.size === 0) {
    throw v2Error('OWL_CLASS_REQUIRED', 'Ontology must declare at least one owl:Class concept.');
  }
  if (conceptSubjects.size > ONTOLOGY_MAX_CONCEPTS) {
    throw v2Error(
      'OWL_LIMIT_EXCEEDED',
      `Ontology exceeds the concept limit of ${ONTOLOGY_MAX_CONCEPTS}.`,
    );
  }

  const requireUniqueImportedIdMap = (
    map: ReadonlyMap<string, string>,
    label: string,
  ): Map<string, string> => {
    const idToIri = new Map<string, string>();
    for (const [iri, id] of map) {
      const existingIri = idToIri.get(id);
      if (existingIri !== undefined && existingIri !== iri) {
        throw v2Error(
          'OWL_IMPORT_IRI_CONFLICT',
          `ONTOLOGY_IMPORT_IRI_CONFLICT: ${label} id ${id} maps to conflicting IRIs ${existingIri} and ${iri}.`,
        );
      }
      idToIri.set(id, iri);
    }
    return idToIri;
  };

  // Concept id mapping (explicit override or IRI local name; collisions fail).
  const idByIri = new Map<string, string>();
  const iriById = new Map<string, string>();
  for (const iri of [...conceptSubjects].sort(compareText)) {
    const overrideQuads = store.getQuads(iri, CONCEPT_ID, null, null);
    if (overrideQuads.length > 1) {
      throw v2Error(
        'OWL_CONCEPT_ID_AMBIGUOUS',
        `Concept ${iri} declares multiple ${CONCEPT_ID} overrides.`,
      );
    }
    const overrideQuad = overrideQuads[0];
    if (overrideQuad && overrideQuad.object.termType !== 'Literal') {
      throw v2Error(
        'OWL_CONCEPT_ID_INVALID',
        `${CONCEPT_ID} on ${iri} must be a non-empty string literal.`,
      );
    }
    const id =
      overrideQuad && overrideQuad.object.termType === 'Literal'
        ? overrideQuad.object.value
        : owlConceptLocalName(iri);
    if (
      !id ||
      id.trim().length === 0 ||
      /[\x00-\x1f\x7f]/.test(id) ||
      !isWellFormedUnicode(id)
    ) {
      throw v2Error(
        'OWL_CONCEPT_ID_INVALID',
        `Cannot derive a concept id from ${iri}; add an explicit ${CONCEPT_ID} literal.`,
      );
    }
    const existingIri = iriById.get(id);
    if (existingIri && existingIri !== iri) {
      throw v2Error(
        'OWL_CONCEPT_ID_AMBIGUOUS',
        `Concept id "${id}" is ambiguous: ${existingIri} and ${iri} both map to it; disambiguate with ${CONCEPT_ID}.`,
      );
    }
    idByIri.set(iri, id);
    iriById.set(id, iri);
  }
  if (supportsExternalResolution) {
    const importedConceptIdToIri = requireUniqueImportedIdMap(
      importedClassIriMap,
      'Imported class',
    );
    for (const [id, iri] of importedConceptIdToIri) {
      const localIri = iriById.get(id);
      if (localIri !== undefined && localIri !== iri) {
        throw v2Error(
          'OWL_IMPORT_IRI_CONFLICT',
          `ONTOLOGY_IMPORT_IRI_CONFLICT: Concept id ${id} maps to conflicting local and imported IRIs ${localIri} and ${iri}.`,
        );
      }
      const localId = idByIri.get(iri);
      if (localId !== undefined && localId !== id) {
        throw v2Error(
          'OWL_IMPORT_IRI_CONFLICT',
          `ONTOLOGY_IMPORT_IRI_CONFLICT: Concept IRI ${iri} maps to conflicting local and imported ids ${localId} and ${id}.`,
        );
      }
    }
  }

  if (propertySubjects.size > ONTOLOGY_MAX_PROPERTIES) {
    throw v2Error(
      'OWL_LIMIT_EXCEEDED',
      `Ontology exceeds the property limit of ${ONTOLOGY_MAX_PROPERTIES}.`,
    );
  }
  const propertyIdByIri = new Map<string, string>();
  const propertyIriById = new Map<string, string>();
  for (const iri of [...propertySubjects].sort(compareText)) {
    const overrideQuads = store.getQuads(iri, PROPERTY_ID, null, null);
    if (overrideQuads.length > 1) {
      throw v2Error(
        'OWL_PROPERTY_ID_AMBIGUOUS',
        `Property ${iri} declares multiple ${PROPERTY_ID} overrides.`,
      );
    }
    const overrideQuad = overrideQuads[0];
    if (overrideQuad && overrideQuad.object.termType !== 'Literal') {
      throw v2Error(
        'OWL_PROPERTY_ID_INVALID',
        `${PROPERTY_ID} on ${iri} must be a non-empty string literal.`,
      );
    }
    const id =
      overrideQuad && overrideQuad.object.termType === 'Literal'
        ? overrideQuad.object.value
        : owlConceptLocalName(iri);
    if (!id || id.trim().length === 0 || !isWellFormedUnicode(id)) {
      throw v2Error(
        'OWL_PROPERTY_ID_INVALID',
        `Cannot derive a property id from ${iri}; add an explicit ${PROPERTY_ID} literal.`,
      );
    }
    const existingIri = propertyIriById.get(id);
    if (existingIri && existingIri !== iri) {
      throw v2Error(
        'OWL_PROPERTY_ID_AMBIGUOUS',
        `Property id "${id}" is ambiguous: ${existingIri} and ${iri} both map to it; disambiguate with ${PROPERTY_ID}.`,
      );
    }
    propertyIdByIri.set(iri, id);
    propertyIriById.set(id, iri);
  }
  if (supportsExternalResolution) {
    const importedPropertyIdToIri = requireUniqueImportedIdMap(
      importedPropertyIriMap,
      'Imported property',
    );
    for (const [id, iri] of importedPropertyIdToIri) {
      const localIri = propertyIriById.get(id);
      if (localIri !== undefined && localIri !== iri) {
        throw v2Error(
          'OWL_IMPORT_IRI_CONFLICT',
          `ONTOLOGY_IMPORT_IRI_CONFLICT: Property id ${id} maps to conflicting local and imported IRIs ${localIri} and ${iri}.`,
        );
      }
      const localId = propertyIdByIri.get(iri);
      if (localId !== undefined && localId !== id) {
        throw v2Error(
          'OWL_IMPORT_IRI_CONFLICT',
          `ONTOLOGY_IMPORT_IRI_CONFLICT: Property IRI ${iri} maps to conflicting local and imported ids ${localId} and ${id}.`,
        );
      }
    }
  }

  if (supportsIndividuals && individualSubjects.size > ONTOLOGY_MAX_INDIVIDUALS) {
    throw v2Error(
      'OWL_LIMIT_EXCEEDED',
      `Ontology exceeds the individual limit of ${ONTOLOGY_MAX_INDIVIDUALS}.`,
    );
  }
  const individualIdByIri = new Map<string, string>();
  const individualIriById = new Map<string, string>();
  if (supportsIndividuals) {
    for (const iri of [...individualSubjects].sort(compareText)) {
      const overrideQuads = store.getQuads(iri, INDIVIDUAL_ID, null, null);
      if (overrideQuads.length > 1) {
        throw v2Error(
          'OWL_INDIVIDUAL_ID_AMBIGUOUS',
          `Individual ${iri} declares multiple ${INDIVIDUAL_ID} overrides.`,
        );
      }
      const overrideQuad = overrideQuads[0];
      if (overrideQuad && !isStringLiteral(overrideQuad.object)) {
        throw v2Error(
          'OWL_INDIVIDUAL_ID_INVALID',
          `${INDIVIDUAL_ID} on ${iri} must be a non-empty string literal.`,
        );
      }
      const id =
        overrideQuad && overrideQuad.object.termType === 'Literal'
          ? overrideQuad.object.value
          : owlConceptLocalName(iri);
      if (
        !id ||
        id.trim().length === 0 ||
        /[\x00-\x1f\x7f]/.test(id) ||
        !isWellFormedUnicode(id)
      ) {
        throw v2Error(
          'OWL_INDIVIDUAL_ID_INVALID',
          `Cannot derive an individual id from ${iri}; add an explicit ${INDIVIDUAL_ID} literal.`,
        );
      }
      const existingIri = individualIriById.get(id);
      if (existingIri && existingIri !== iri) {
        throw v2Error(
          'OWL_INDIVIDUAL_ID_AMBIGUOUS',
          `Individual id "${id}" is ambiguous: ${existingIri} and ${iri} both map to it; disambiguate with ${INDIVIDUAL_ID}.`,
        );
      }
      individualIdByIri.set(iri, id);
      individualIriById.set(id, iri);
    }
    if (supportsExternalResolution) {
      for (const iri of importedIndividualIriMap.keys()) {
        if (importedClassIriMap.has(iri) || importedPropertyIriMap.has(iri)) {
          throw v2Error(
            'OWL_IMPORT_IRI_CONFLICT',
            `Imported individual IRI ${iri} conflicts with an imported class or property IRI.`,
          );
        }
      }
      for (const iri of individualSubjects) {
        if (importedClassIriMap.has(iri) || importedPropertyIriMap.has(iri)) {
          throw v2Error(
            'OWL_AXIOM_UNSUPPORTED',
            `Local individual IRI ${iri} conflicts with an imported class or property IRI.`,
          );
        }
      }
      const importedIdToIri = new Map<string, string>();
      for (const [iri, importedId] of importedIndividualIriMap) {
        const existingImportedIri = importedIdToIri.get(importedId);
        if (existingImportedIri !== undefined && existingImportedIri !== iri) {
          throw v2Error(
            'OWL_IMPORT_IRI_CONFLICT',
            `Imported individual id ${importedId} maps to conflicting IRIs ${existingImportedIri} and ${iri}.`,
          );
        }
        importedIdToIri.set(importedId, iri);
        const localId = individualIdByIri.get(iri);
        if (localId !== undefined && localId !== importedId) {
          throw v2Error(
            'OWL_IMPORT_IRI_CONFLICT',
            `Individual IRI ${iri} maps to conflicting local and imported ids ${localId} and ${importedId}.`,
          );
        }
        const localIriForId = individualIriById.get(importedId);
        if (localIriForId !== undefined && localIriForId !== iri) {
          throw v2Error(
            'OWL_IMPORT_IRI_CONFLICT',
            `Individual id ${importedId} maps to conflicting local and imported IRIs ${localIriForId} and ${iri}.`,
          );
        }
      }
      for (const iri of [...conceptSubjects, ...propertySubjects]) {
        if (importedIndividualIriMap.has(iri)) {
          throw v2Error(
            'OWL_AXIOM_UNSUPPORTED',
            `Local class/property IRI ${iri} conflicts with an imported individual IRI.`,
          );
        }
      }
    }
  }

  const ctx = new OwlV2ParserContext(store, conceptSubjects, idByIri, {
    allowRestrictions: isV4,
    propertyIdByIri,
    propertyKindByIri: localPropertyKindByIri,
    allowExternalResolution: supportsExternalResolution,
    importedClassIdByIri: supportsExternalResolution ? options.imported_class_iris : undefined,
    importedPropertyIdByIri: supportsExternalResolution ? options.imported_property_iris : undefined,
    importedDataPropertyIris: supportsExternalResolution
      ? importedDataPropertyIriSet
      : undefined,
    allowNestedExpressions: isNestedExpressionsSupported,
    allowCardinalityRestrictions: supportsObjectCardinality,
    allowHasSelf: supportsHasSelf,
    allowDataProperties: supportsDataProperties,
    allowIndividuals: supportsIndividuals,
    individualIdByIri,
    importedIndividualIdByIri: supportsExternalResolution
      ? importedIndividualIriMap
      : undefined,
  });

  // owl:AllDisjointClasses axioms (lowered to pairwise disjointness).
  const disjointPairsByKey = new Map<string, [string, string]>();
  const pushDisjointPairIds = (left: string, right: string): void => {
    const pair: [string, string] = left < right ? [left, right] : [right, left];
    const key = JSON.stringify(pair);
    if (!disjointPairsByKey.has(key) && disjointPairsByKey.size >= ONTOLOGY_MAX_DISJOINT_PAIRS) {
      throw v2Error(
        'OWL_LIMIT_EXCEEDED',
        `Ontology exceeds the disjoint-pair limit of ${ONTOLOGY_MAX_DISJOINT_PAIRS}.`,
      );
    }
    disjointPairsByKey.set(key, pair);
  };
  for (const blank of [...allDisjointBlankSubjects].sort(compareText)) {
    const quads = ctx.subjectQuads({ termType: 'BlankNode', value: blank });
    let membersTerm: Term | null = null;
    let sawType = false;
    for (const quad of quads) {
      if (quad.predicate.value === RDF_TYPE) {
        if (quad.object.termType !== 'NamedNode' || quad.object.value !== OWL_ALL_DISJOINT_CLASSES) {
          throw v2Error('OWL_ALL_DISJOINT_INVALID', 'owl:AllDisjointClasses axiom has an invalid rdf:type.');
        }
        if (sawType) throw v2Error('OWL_ALL_DISJOINT_INVALID', 'Duplicate owl:AllDisjointClasses rdf:type.');
        sawType = true;
        ctx.consume(quad);
      } else if (quad.predicate.value === OWL_MEMBERS) {
        if (membersTerm) {
          throw v2Error('OWL_ALL_DISJOINT_INVALID', 'owl:AllDisjointClasses axiom has multiple owl:members values.');
        }
        membersTerm = quad.object;
        ctx.consume(quad);
      } else {
        throw v2Error(
          'OWL_AXIOM_UNSUPPORTED',
          `Statement ${quad.predicate.value} on owl:AllDisjointClasses is not supported in signet-owl-profile-v2.`,
        );
      }
    }
    if (!sawType || !membersTerm) {
      throw v2Error(
        'OWL_ALL_DISJOINT_INVALID',
        'owl:AllDisjointClasses axiom requires rdf:type owl:AllDisjointClasses and one owl:members list.',
      );
    }
    const members = ctx.parseRdfClassList(membersTerm, OWL_MEMBERS);
    if (members.length < 2) {
      throw v2Error(
        'OWL_ALL_DISJOINT_ARITY_INVALID',
        'owl:AllDisjointClasses owl:members must list at least two declared classes.',
      );
    }
    const pairCount = (members.length * (members.length - 1)) / 2;
    if (disjointPairsByKey.size + pairCount > ONTOLOGY_MAX_DISJOINT_PAIRS) {
      throw v2Error(
        'OWL_LIMIT_EXCEEDED',
        `owl:AllDisjointClasses expansion exceeds the disjoint-pair limit of ${ONTOLOGY_MAX_DISJOINT_PAIRS}.`,
      );
    }
    for (let leftIndex = 0; leftIndex < members.length; leftIndex += 1) {
      for (let rightIndex = leftIndex + 1; rightIndex < members.length; rightIndex += 1) {
        pushDisjointPairIds(members[leftIndex]!, members[rightIndex]!);
      }
    }
  }

  const individualTypesById = new Map<string, Set<string>>();
  for (const id of individualIdByIri.values()) {
    individualTypesById.set(id, new Set());
  }
  const individualSameAsByKey = new Map<string, [string, string]>();
  const individualDifferentFromByKey = new Map<string, [string, string]>();
  const pushIndividualPair = (
    map: Map<string, [string, string]>,
    left: string,
    right: string,
    label: string,
  ): void => {
    const pair: [string, string] = left < right ? [left, right] : [right, left];
    const key = JSON.stringify(pair);
    if (!map.has(key) && map.size >= ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS) {
      throw v2Error(
        'OWL_LIMIT_EXCEEDED',
        `Ontology exceeds the individual assertion limit of ${ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS} (${label}).`,
      );
    }
    map.set(key, pair);
  };
  const objectAssertionMap = new Map<string, OntologyObjectAssertion>();
  const dataAssertionMap = new Map<string, OntologyDataAssertion>();
  const classKeyMap = new Map<string, OntologyClassKey>();
  const disjointUnionKeys = new Set<string>();
  for (const blank of [...allDifferentBlankSubjects].sort(compareText)) {
    const quads = ctx.subjectQuads({ termType: 'BlankNode', value: blank });
    let membersTerm: Term | null = null;
    let sawType = false;
    let sawList = false;
    for (const quad of quads) {
      if (quad.predicate.value === RDF_TYPE) {
        if (quad.object.termType !== 'NamedNode' || quad.object.value !== OWL_ALL_DIFFERENT) {
          throw v2Error('OWL_ALL_DIFFERENT_INVALID', 'owl:AllDifferent axiom has an invalid rdf:type.');
        }
        if (sawType) throw v2Error('OWL_ALL_DIFFERENT_INVALID', 'Duplicate owl:AllDifferent rdf:type.');
        sawType = true;
        ctx.consume(quad);
      } else if (
        quad.predicate.value === OWL_MEMBERS ||
        quad.predicate.value === OWL_DISTINCT_MEMBERS
      ) {
        if (sawList) {
          throw v2Error(
            'OWL_ALL_DIFFERENT_INVALID',
            'owl:AllDifferent axiom has multiple member list values.',
          );
        }
        sawList = true;
        membersTerm = quad.object;
        ctx.consume(quad);
      } else {
        throw v2Error(
          'OWL_AXIOM_UNSUPPORTED',
          `Statement ${quad.predicate.value} on owl:AllDifferent is not supported in signet-owl-profile-v12.`,
        );
      }
    }
    if (!sawType || !membersTerm) {
      throw v2Error(
        'OWL_ALL_DIFFERENT_INVALID',
        'owl:AllDifferent axiom requires rdf:type owl:AllDifferent and one owl:members or owl:distinctMembers list.',
      );
    }
    const members = ctx.parseRdfIndividualList(
      membersTerm,
      OWL_MEMBERS,
      'OWL_ALL_DIFFERENT_INVALID',
    );
    if (members.length < 2) {
      throw v2Error(
        'OWL_ALL_DIFFERENT_INVALID',
        'owl:AllDifferent members must list at least two declared individuals.',
      );
    }
    const newPairs = new Map<string, [string, string]>();
    for (let leftIndex = 0; leftIndex < members.length; leftIndex += 1) {
      for (let rightIndex = leftIndex + 1; rightIndex < members.length; rightIndex += 1) {
        const left = members[leftIndex]!;
        const right = members[rightIndex]!;
        const pair: [string, string] = left < right ? [left, right] : [right, left];
        const key = JSON.stringify(pair);
        if (individualDifferentFromByKey.has(key)) continue;
        newPairs.set(key, pair);
      }
    }
    if (
      individualDifferentFromByKey.size + newPairs.size >
      ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS
    ) {
      throw v2Error(
        'OWL_LIMIT_EXCEEDED',
        `owl:AllDifferent expansion exceeds the individual assertion limit of ${ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS}.`,
      );
    }
    for (const pair of newPairs.values()) {
      pushIndividualPair(
        individualDifferentFromByKey,
        pair[0],
        pair[1],
        'owl:differentFrom',
      );
    }
  }

  // owl:Ontology headers.
  const importsByKey = new Map<string, OntologyImportRef>();
  for (const iri of [...headerSubjects].sort(compareText)) {
    const quads = ctx.subjectQuads({ termType: 'NamedNode', value: iri });
    let labels = 0;
    for (const quad of quads) {
      if (quad.predicate.value === RDF_TYPE) {
        if (quad.object.termType !== 'NamedNode' || quad.object.value !== OWL_ONTOLOGY) {
          throw v2Error('OWL_AXIOM_UNSUPPORTED', `Ontology header ${iri} has an invalid rdf:type.`);
        }
        ctx.consume(quad);
      } else if (quad.predicate.value === RDFS_LABEL) {
        if (quad.object.termType !== 'Literal') {
          throw v2Error('OWL_AXIOM_UNSUPPORTED', `rdfs:label on ${iri} must be a string literal.`);
        }
        labels += 1;
        if (labels > 1) {
          throw v2Error('OWL_AXIOM_UNSUPPORTED', `Multiple rdfs:label values on ${iri} are not supported.`);
        }
        ctx.consume(quad);
      } else if (quad.predicate.value === OWL_IMPORTS && supportsImports) {
        if (quad.object.termType !== 'NamedNode') {
          throw v2Error('OWL_IMPORT_REF_INVALID', 'owl:imports requires a local urn:sg:ontology-import IRI.');
        }
        const ref = parseOntologyImportUrn(quad.object.value);
        if (!ref) {
          if (/^https?:/i.test(quad.object.value)) {
            throw v2Error(
              'OWL_EXTERNAL_IMPORT_UNSUPPORTED',
              'External or network owl:imports IRIs are not supported; use local urn:sg:ontology-import:<version>:sha256:<digest> refs.',
            );
          }
          throw v2Error(
            'OWL_IMPORT_REF_INVALID',
            `Invalid local owl:imports reference: ${quad.object.value}`,
          );
        }
        const key = formatOntologyImportRef(ref);
        if (!importsByKey.has(key) && importsByKey.size >= ONTOLOGY_MAX_DIRECT_IMPORTS) {
          throw v2Error(
            'OWL_LIMIT_EXCEEDED',
            `Ontology may declare at most ${ONTOLOGY_MAX_DIRECT_IMPORTS} direct owl:imports.`,
          );
        }
        importsByKey.set(key, ref);
        ctx.consume(quad);
      } else {
        throw v2Error(
          'OWL_AXIOM_UNSUPPORTED',
          `Statement ${quad.predicate.value} on owl:Ontology header ${iri} is not supported in signet-owl-profile-v2.`,
        );
      }
    }
  }

  // Concept statements.
  const parentsById = new Map<string, string[]>();
  const aliasesById = new Map<string, string[]>();
  for (const id of iriById.keys()) parentsById.set(id, []);
  const labelById = new Map<string, string>();
  const equivalences: OntologyEquivalence[] = [];
  const subclassExpressions: OntologySubclassExpression[] = [];
  const chargeExpressionCount = (): void => {
    if (equivalences.length + subclassExpressions.length >= ONTOLOGY_MAX_EXPRESSIONS) {
      throw v2Error(
        'OWL_LIMIT_EXCEEDED',
        `Ontology exceeds the class-expression limit of ${ONTOLOGY_MAX_EXPRESSIONS}.`,
      );
    }
  };
  const conceptSubjectEntries: Array<{ iri: string; id: string; local: boolean }> = [];
  for (const iri of [...conceptSubjects].sort(compareText)) {
    conceptSubjectEntries.push({ iri, id: idByIri.get(iri)!, local: true });
  }
  for (const [iri, id] of [...externalConceptSubjects.entries()].sort((left, right) =>
    compareText(left[0], right[0]),
  )) {
    conceptSubjectEntries.push({ iri, id, local: false });
  }
  const ensureConceptParents = (id: string): void => {
    if (!parentsById.has(id)) parentsById.set(id, []);
  };
  for (const entry of conceptSubjectEntries) ensureConceptParents(entry.id);

  for (const { iri, id, local } of conceptSubjectEntries) {
    let labelCount = 0;
    let overrideCount = 0;
    let sawPrefLabel = false;
    const quads = ctx.subjectQuads({ termType: 'NamedNode', value: iri });
    for (const quad of quads) {
      const predicate = quad.predicate.value;
      if (predicate === RDF_TYPE) {
        if (!local) {
          throw v2Error(
            'OWL_AXIOM_UNSUPPORTED',
            `Imported concept ${iri} cannot be redeclared or labeled in this package; only class axioms are allowed.`,
          );
        }
        if (
          quad.object.termType !== 'NamedNode' ||
          (quad.object.value !== OWL_CLASS &&
            !(supportsSkos && quad.object.value === SKOS_CONCEPT))
        ) {
          throw v2Error(
            'OWL_AXIOM_UNSUPPORTED',
            `Concept ${iri} must not declare type ${quad.object.value}; only owl:Class${supportsSkos ? ' or skos:Concept' : ''} is supported.`,
          );
        }
        ctx.consume(quad);
      } else if (predicate === RDFS_SUBCLASS_OF) {
        const expression = ctx.parseClassExpressionTerm(quad.object, `rdfs:subClassOf target on ${iri}`);
        ctx.consume(quad);
        if (expression.type === 'class') {
          parentsById.get(id)!.push(expression.id);
        } else {
          chargeExpressionCount();
          subclassExpressions.push({ class_id: id, expression });
        }
      } else if (predicate === OWL_EQUIVALENT_CLASS) {
        const expression = ctx.parseClassExpressionTerm(quad.object, `owl:equivalentClass target on ${iri}`);
        ctx.consume(quad);
        chargeExpressionCount();
        equivalences.push({ class_id: id, expression });
      } else if (predicate === OWL_DISJOINT_WITH) {
        if (quad.object.termType === 'BlankNode') {
          throw v2Error(
            'OWL_DISJOINT_EXPRESSION_UNSUPPORTED',
            'owl:disjointWith operands must be declared named classes; class expression operands are not supported in signet-owl-profile-v2.',
          );
        }
        const right = ctx.declaredConceptId(quad.object, `owl:disjointWith target on ${iri}`);
        ctx.consume(quad);
        pushDisjointPairIds(id, right!);
      } else if (predicate === RDFS_LABEL || predicate === SKOS_PREF_LABEL) {
        if (!local) {
          throw v2Error(
            'OWL_AXIOM_UNSUPPORTED',
            `Imported concept ${iri} cannot declare a label in this package; extend it in its own package instead.`,
          );
        }
        const validLabel =
          predicate === SKOS_PREF_LABEL
            ? isStringLiteral(quad.object)
            : quad.object.termType === 'Literal';
        if (!validLabel) {
          throw v2Error(
            predicate === SKOS_PREF_LABEL ? 'OWL_SKOS_MAPPING_CONFLICT' : 'OWL_AXIOM_UNSUPPORTED',
            `${predicate === SKOS_PREF_LABEL ? 'skos:prefLabel' : 'rdfs:label'} on ${iri} must be a string literal.`,
          );
        }
        labelCount += 1;
        if (labelCount > 1) {
          if (predicate === SKOS_PREF_LABEL || sawPrefLabel) {
            throw v2Error(
              'OWL_SKOS_MAPPING_CONFLICT',
              `Concept ${iri} declares more than one label (rdfs:label/skos:prefLabel); the bounded v5 SKOS mapping allows exactly one label per concept.`,
            );
          }
          throw v2Error('OWL_AXIOM_UNSUPPORTED', `Multiple rdfs:label values on ${iri} are not supported.`);
        }
        if (predicate === SKOS_PREF_LABEL) sawPrefLabel = true;
        labelById.set(id, quad.object.value);
        ctx.consume(quad);
      } else if (predicate === SKOS_ALT_LABEL) {
        if (!local) {
          throw v2Error(
            'OWL_AXIOM_UNSUPPORTED',
            `Imported concept ${iri} cannot declare aliases in this package.`,
          );
        }
        if (!isStringLiteral(quad.object)) {
          throw v2Error(
            'OWL_SKOS_MAPPING_CONFLICT',
            `skos:altLabel on ${iri} must be a string literal.`,
          );
        }
        if (quad.object.value.trim().length === 0 || quad.object.value.length > 1000) {
          throw v2Error(
            'OWL_SKOS_MAPPING_CONFLICT',
            `skos:altLabel on ${iri} must be a non-empty string literal of at most 1000 characters.`,
          );
        }
        const aliases = aliasesById.get(id) ?? [];
        aliases.push(quad.object.value);
        if (aliases.length > ONTOLOGY_MAX_ALIASES) {
          throw v2Error(
            'OWL_LIMIT_EXCEEDED',
            `Concept ${iri} exceeds the alias limit of ${ONTOLOGY_MAX_ALIASES}.`,
          );
        }
        aliasesById.set(id, aliases);
        ctx.consume(quad);
      } else if (predicate === SKOS_BROADER) {
        if (quad.object.termType !== 'NamedNode') {
          throw v2Error(
            'OWL_SKOS_MAPPING_CONFLICT',
            `skos:broader on ${iri} must reference a named concept IRI.`,
          );
        }
        const targetId = ctx.declaredConceptId(quad.object, `skos:broader target on ${iri}`)!;
        if (targetId !== id) parentsById.get(id)!.push(targetId);
        ctx.consume(quad);
      } else if (predicate === SKOS_NARROWER) {
        if (quad.object.termType !== 'NamedNode') {
          throw v2Error(
            'OWL_SKOS_MAPPING_CONFLICT',
            `skos:narrower on ${iri} must reference a named concept IRI.`,
          );
        }
        const targetId = ctx.declaredConceptId(quad.object, `skos:narrower target on ${iri}`)!;
        if (targetId !== id) {
          ensureConceptParents(targetId);
          parentsById.get(targetId)!.push(id);
        }
        ctx.consume(quad);
      } else if (predicate === CONCEPT_ID) {
        if (!local) {
          throw v2Error(
            'OWL_AXIOM_UNSUPPORTED',
            `Imported concept ${iri} cannot declare a concept-id override in this package.`,
          );
        }
        if (quad.object.termType !== 'Literal' || quad.object.value.trim().length === 0) {
          throw v2Error('OWL_CONCEPT_ID_INVALID', `${CONCEPT_ID} on ${iri} must be a non-empty string literal.`);
        }
        overrideCount += 1;
        if (overrideCount > 1) {
          throw v2Error('OWL_CONCEPT_ID_AMBIGUOUS', `Concept ${iri} declares multiple ${CONCEPT_ID} overrides.`);
        }
        ctx.consume(quad);
      } else if (predicate === OWL_HAS_KEY && supportsIndividuals) {
        const rawProperties = ctx.parseRdfKeyPropertyList(quad.object, `owl:hasKey on ${iri}`);
        const properties = [...new Set(rawProperties)].sort(compareText);
        if (properties.length === 0) {
          throw v2Error(
            'OWL_KEY_INVALID',
            `owl:hasKey on ${iri} requires at least one property.`,
          );
        }
        if (classKeyMap.size >= ONTOLOGY_MAX_CLASS_KEYS) {
          const key = `${id}\u0000${properties.join('\u0000')}`;
          if (!classKeyMap.has(key)) {
            throw v2Error(
              'OWL_LIMIT_EXCEEDED',
              `Ontology exceeds the class key limit of ${ONTOLOGY_MAX_CLASS_KEYS}.`,
            );
          }
        }
        classKeyMap.set(`${id}\u0000${properties.join('\u0000')}`, {
          class_id: id,
          properties,
        });
        ctx.consume(quad);
      } else if (predicate === OWL_DISJOINT_UNION_OF && supportsIndividuals) {
        const members = ctx.parseRdfClassList(quad.object, OWL_DISJOINT_UNION_OF);
        const unique = [...new Set(members)].sort(compareText);
        if (
          unique.length < 2 ||
          unique.length !== members.length ||
          unique.includes(id)
        ) {
          throw v2Error(
            'OWL_DISJOINT_UNION_INVALID',
            `owl:disjointUnionOf on ${iri} requires at least two distinct member classes and cannot include itself.`,
          );
        }
        const disjointUnionKey = `${id}\u0000${unique.join('\u0000')}`;
        if (!disjointUnionKeys.has(disjointUnionKey)) {
          disjointUnionKeys.add(disjointUnionKey);
          if (disjointUnionKeys.size > ONTOLOGY_MAX_CLASS_KEYS) {
            throw v2Error(
              'OWL_LIMIT_EXCEEDED',
              `Ontology exceeds the disjoint-union axiom limit of ${ONTOLOGY_MAX_CLASS_KEYS}.`,
            );
          }
          const pairCount = (unique.length * (unique.length - 1)) / 2;
          if (disjointPairsByKey.size + pairCount > ONTOLOGY_MAX_DISJOINT_PAIRS) {
            throw v2Error(
              'OWL_LIMIT_EXCEEDED',
              `owl:disjointUnionOf expansion exceeds the disjoint-pair limit of ${ONTOLOGY_MAX_DISJOINT_PAIRS}.`,
            );
          }
          chargeExpressionCount();
          equivalences.push({
            class_id: id,
            expression: { type: 'union', members: unique },
          });
          for (let leftIndex = 0; leftIndex < unique.length; leftIndex += 1) {
            for (let rightIndex = leftIndex + 1; rightIndex < unique.length; rightIndex += 1) {
              pushDisjointPairIds(unique[leftIndex]!, unique[rightIndex]!);
            }
          }
        }
        ctx.consume(quad);
      } else if (predicate === OWL_IMPORTS) {
        throw v2Error(
          'OWL_IMPORT_SUBJECT_UNSUPPORTED',
          'owl:imports is only allowed on an owl:Ontology header subject.',
        );
      } else if (OWL_RESTRICTION_PREDICATES.has(predicate)) {
        throw v2Error(
          'OWL_RESTRICTION_UNSUPPORTED',
          `Property restriction predicates must be used on an anonymous owl:Restriction blank node (found ${predicate} on ${iri}).`,
        );
      } else if (
        predicate === OWL_UNION_OF ||
        predicate === OWL_INTERSECTION_OF ||
        predicate === OWL_COMPLEMENT_OF ||
        (predicate === OWL_ONE_OF && supportsIndividuals)
      ) {
        throw v2Error(
          'OWL_EXPRESSION_FORM_UNSUPPORTED',
          `Use an anonymous class expression as the object of rdfs:subClassOf or owl:equivalentClass instead of ${predicate.replace(OWL_NS, 'owl:')} directly on ${iri}.`,
        );
      } else {
        throw v2Error(
          'OWL_AXIOM_UNSUPPORTED',
          `Statement ${predicate} on concept ${iri} is not supported in signet-owl-profile-v2.`,
        );
      }
    }
  }

  // Profile v4+ object properties.
  const propertyEntries = new Map<
    string,
    {
      kind: 'object' | 'data';
      label?: string;
      superProperties: Set<string>;
      equivalentProperties: Set<string>;
      domain: Set<string>;
      range: Set<string>;
      characteristics: Set<OntologyPropertyCharacteristic>;
      inverseOf?: string;
      disjointProperties: Set<string>;
      propertyChains: string[][];
    }
  >();
  if (isV4) {
    const propertySubjectEntries: Array<{
      iri: string;
      id: string;
      local: boolean;
      kind: 'object' | 'data';
    }> = [];
    for (const iri of [...propertySubjects].sort(compareText)) {
      propertySubjectEntries.push({
        iri,
        id: propertyIdByIri.get(iri)!,
        local: true,
        kind: localPropertyKindByIri.get(iri) ?? 'object',
      });
    }
    for (const [iri, id] of [...externalPropertySubjects.entries()].sort((left, right) =>
      compareText(left[0], right[0]),
    )) {
      propertySubjectEntries.push({
        iri,
        id,
        local: false,
        kind: propertyKindForIri(iri) ?? 'object',
      });
    }
    const ensurePropertyEntry = (id: string, kind: 'object' | 'data') => {
      let entry = propertyEntries.get(id);
      if (!entry) {
        entry = {
          kind,
          superProperties: new Set<string>(),
          equivalentProperties: new Set<string>(),
          domain: new Set<string>(),
          range: new Set<string>(),
          characteristics: new Set<OntologyPropertyCharacteristic>(),
          disjointProperties: new Set<string>(),
          propertyChains: [],
        };
        propertyEntries.set(id, entry);
      } else if (entry.kind !== kind) {
        throw v2Error(
          'OWL_PROPERTY_KIND_MISMATCH',
          `Property id ${id} resolves to both object and data property declarations.`,
        );
      }
      return entry;
    };
    for (const entry of propertySubjectEntries) ensurePropertyEntry(entry.id, entry.kind);
    let totalPropertyChainAxioms = 0;
    for (const { iri, id, local, kind } of propertySubjectEntries) {
      const entry = ensurePropertyEntry(id, kind);
      let labelCount = 0;
      let propertyOverrideCount = 0;
      const quads = ctx.subjectQuads({ termType: 'NamedNode', value: iri });
      for (const quad of quads) {
        const predicate = quad.predicate.value;
        if (predicate === RDF_TYPE) {
          const characteristic =
            quad.object.termType === 'NamedNode'
              ? OWL_CHARACTERISTIC_TYPE_TO_NAME.get(quad.object.value)
              : undefined;
          if (characteristic) {
            if (!supportsPropertyCharacteristics) {
              throw v2Error(
                'OWL_PROPERTY_AXIOM_UNSUPPORTED',
                `Property characteristic ${quad.object.value.replace(OWL_NS, 'owl:')} requires signet-owl-profile-v8 or later.`,
              );
            }
            if (entry.kind === 'data' && characteristic !== 'functional') {
              throw v2Error(
                'OWL_PROPERTY_AXIOM_UNSUPPORTED',
                `Data property ${iri} only supports the functional characteristic.`,
              );
            }
            entry.characteristics.add(characteristic);
            ctx.consume(quad);
            continue;
          }
          if (!local) {
            throw v2Error(
              'OWL_AXIOM_UNSUPPORTED',
              `Imported property ${iri} cannot be redeclared or labeled in this package; only property axioms are allowed.`,
            );
          }
          const expectedPropertyType =
            entry.kind === 'data' ? OWL_DATATYPE_PROPERTY : OWL_OBJECT_PROPERTY;
          if (
            quad.object.termType !== 'NamedNode' ||
            quad.object.value !== expectedPropertyType
          ) {
            throw v2Error(
              'OWL_AXIOM_UNSUPPORTED',
              `${entry.kind === 'data' ? 'Data' : 'Object'} property ${iri} must not declare type ${quad.object.value}; only ${expectedPropertyType.replace(OWL_NS, 'owl:')}${entry.kind === 'object' && supportsPropertyCharacteristics ? ' and v8 property characteristics' : entry.kind === 'data' ? ' and owl:FunctionalProperty' : ''} are supported.`,
            );
          }
          ctx.consume(quad);
        } else if (predicate === RDFS_SUBPROPERTY_OF) {
          if (quad.object.termType !== 'NamedNode') {
            throw v2Error(
              'OWL_PROPERTY_AXIOM_UNSUPPORTED',
              `rdfs:subPropertyOf target on ${iri} must be a declared ${kind === 'data' ? 'owl:DatatypeProperty' : 'owl:ObjectProperty'} IRI.`,
            );
          }
          const parentId = ctx.declaredPropertyId(
            quad.object,
            `rdfs:subPropertyOf target on ${iri}`,
            kind,
          )!;
          entry.superProperties.add(parentId);
          ctx.consume(quad);
        } else if (predicate === OWL_EQUIVALENT_PROPERTY) {
          if (!supportsEquivalentProperty) {
            throw v2Error(
              'OWL_PROPERTY_AXIOM_UNSUPPORTED',
              'owl:equivalentProperty is not supported in this profile; use signet-owl-profile-v6 or later.',
            );
          }
          if (entry.kind === 'data') {
            throw v2Error(
              'OWL_PROPERTY_AXIOM_UNSUPPORTED',
              `owl:equivalentProperty is not supported on data property ${iri}.`,
            );
          }
          if (quad.object.termType !== 'NamedNode') {
            throw v2Error(
              'OWL_PROPERTY_AXIOM_UNSUPPORTED',
              `owl:equivalentProperty target on ${iri} must be a declared owl:ObjectProperty IRI.`,
            );
          }
          const equivalentId = ctx.declaredPropertyId(
            quad.object,
            `owl:equivalentProperty target on ${iri}`,
            'object',
          )!;
          if (equivalentId === id) {
            throw v2Error(
              'OWL_PROPERTY_CYCLE',
              `Property ${id} cannot be equivalent to itself.`,
            );
          }
          entry.equivalentProperties.add(equivalentId);
          ctx.consume(quad);
        } else if (predicate === OWL_INVERSE_OF) {
          if (!supportsInverseOf) {
            throw v2Error(
              'OWL_PROPERTY_AXIOM_UNSUPPORTED',
              'owl:inverseOf is not supported in this profile; use signet-owl-profile-v8 or later.',
            );
          }
          if (entry.kind === 'data') {
            throw v2Error(
              'OWL_PROPERTY_AXIOM_UNSUPPORTED',
              `owl:inverseOf is not supported on data property ${iri}.`,
            );
          }
          if (quad.object.termType !== 'NamedNode') {
            throw v2Error(
              'OWL_PROPERTY_AXIOM_UNSUPPORTED',
              `owl:inverseOf target on ${iri} must be a declared owl:ObjectProperty IRI.`,
            );
          }
          const inverseId = ctx.declaredPropertyId(
            quad.object,
            `owl:inverseOf target on ${iri}`,
            'object',
          )!;
          if (entry.inverseOf !== undefined && entry.inverseOf !== inverseId) {
            throw v2Error(
              'OWL_PROPERTY_INVERSE_CONFLICT',
              `Property ${id} declares multiple conflicting owl:inverseOf values.`,
            );
          }
          entry.inverseOf = inverseId;
          ctx.consume(quad);
        } else if (predicate === OWL_PROPERTY_DISJOINT_WITH) {
          if (!supportsPropertyDisjointWith) {
            throw v2Error(
              'OWL_PROPERTY_AXIOM_UNSUPPORTED',
              'owl:propertyDisjointWith is not supported in this profile; use signet-owl-profile-v9 or later.',
            );
          }
          if (entry.kind === 'data') {
            throw v2Error(
              'OWL_PROPERTY_AXIOM_UNSUPPORTED',
              `owl:propertyDisjointWith is not supported on data property ${iri}.`,
            );
          }
          if (quad.object.termType !== 'NamedNode') {
            throw v2Error(
              'OWL_PROPERTY_AXIOM_UNSUPPORTED',
              `owl:propertyDisjointWith target on ${iri} must be a declared owl:ObjectProperty IRI.`,
            );
          }
          const disjointId = ctx.declaredPropertyId(
            quad.object,
            `owl:propertyDisjointWith target on ${iri}`,
            'object',
          )!;
          entry.disjointProperties.add(disjointId);
          ctx.consume(quad);
        } else if (predicate === OWL_PROPERTY_CHAIN_AXIOM) {
          if (!supportsPropertyChains) {
            throw v2Error(
              'OWL_PROPERTY_AXIOM_UNSUPPORTED',
              'owl:propertyChainAxiom is not supported in this profile; use signet-owl-profile-v9 or later.',
            );
          }
          if (entry.kind === 'data') {
            throw v2Error(
              'OWL_PROPERTY_AXIOM_UNSUPPORTED',
              `owl:propertyChainAxiom is not supported on data property ${iri}.`,
            );
          }
          if (quad.object.termType !== 'BlankNode' && !(quad.object.termType === 'NamedNode' && quad.object.value === RDF_NIL)) {
            throw v2Error(
              'OWL_PROPERTY_CHAIN_INVALID',
              `owl:propertyChainAxiom on ${iri} must reference an RDF list of declared object properties.`,
            );
          }
          totalPropertyChainAxioms += 1;
          if (totalPropertyChainAxioms > ONTOLOGY_MAX_PROPERTY_CHAIN_AXIOMS) {
            throw v2Error(
              'OWL_LIMIT_EXCEEDED',
              `Ontology exceeds the property-chain axiom limit of ${ONTOLOGY_MAX_PROPERTY_CHAIN_AXIOMS}.`,
            );
          }
          const chain = ctx.parseRdfPropertyList(quad.object, `owl:propertyChainAxiom on ${iri}`);
          if (chain.length === 0) {
            throw v2Error(
              'OWL_PROPERTY_CHAIN_INVALID',
              `owl:propertyChainAxiom on ${iri} requires at least one property in the chain.`,
            );
          }
          entry.propertyChains.push(chain);
          ctx.consume(quad);
        } else if (predicate === RDFS_DOMAIN || predicate === RDFS_RANGE) {
          if (predicate === RDFS_RANGE && entry.kind === 'data') {
            if (quad.object.termType !== 'NamedNode') {
              throw v2Error(
                'OWL_AXIOM_UNSUPPORTED',
                `rdfs:range on data property ${iri} must be a supported XSD datatype IRI.`,
              );
            }
            if (
              conceptSubjects.has(quad.object.value) ||
              externalConceptSubjects.has(quad.object.value)
            ) {
              throw v2Error(
                'OWL_DATA_RANGE_UNSUPPORTED',
                `rdfs:range on data property ${iri} cannot reference concept IRI ${quad.object.value}; use a supported XSD datatype IRI.`,
              );
            }
            let datatype: string;
            try {
              datatype = requireOntologyDataDatatype(
                quad.object.value,
                `rdfs:range target on data property ${iri}`,
              );
            } catch (err) {
              if (err instanceof OntologyDataError) {
                throw v2Error(err.code, err.message);
              }
              throw err;
            }
            entry.range.add(datatype);
            ctx.consume(quad);
            continue;
          }
          if (quad.object.termType !== 'NamedNode') {
            throw v2Error(
              'OWL_AXIOM_UNSUPPORTED',
              `${predicate === RDFS_DOMAIN ? 'rdfs:domain' : 'rdfs:range'} on property ${iri} must be a declared owl:Class IRI.`,
            );
          }
          const target = ctx.declaredConceptId(
            quad.object,
            `${predicate === RDFS_DOMAIN ? 'rdfs:domain' : 'rdfs:range'} target on property ${iri}`,
          )!;
          if (predicate === RDFS_DOMAIN) entry.domain.add(target);
          else entry.range.add(target);
          ctx.consume(quad);
        } else if (predicate === RDFS_LABEL) {
          if (!local) {
            throw v2Error(
              'OWL_AXIOM_UNSUPPORTED',
              `Imported property ${iri} cannot declare a label in this package.`,
            );
          }
          if (quad.object.termType !== 'Literal') {
            throw v2Error('OWL_AXIOM_UNSUPPORTED', `rdfs:label on ${iri} must be a string literal.`);
          }
          labelCount += 1;
          if (labelCount > 1) {
            throw v2Error(
              'OWL_AXIOM_UNSUPPORTED',
              `Multiple rdfs:label values on ${iri} are not supported.`,
            );
          }
          entry.label = quad.object.value;
          ctx.consume(quad);
        } else if (predicate === PROPERTY_ID) {
          if (!local) {
            throw v2Error(
              'OWL_AXIOM_UNSUPPORTED',
              `Imported property ${iri} cannot declare a property-id override in this package.`,
            );
          }
          if (quad.object.termType !== 'Literal' || quad.object.value.trim().length === 0) {
            throw v2Error(
              'OWL_PROPERTY_ID_INVALID',
              `${PROPERTY_ID} on ${iri} must be a non-empty string literal.`,
            );
          }
          propertyOverrideCount += 1;
          if (propertyOverrideCount > 1) {
            throw v2Error(
              'OWL_PROPERTY_ID_AMBIGUOUS',
              `Property ${iri} declares multiple ${PROPERTY_ID} overrides.`,
            );
          }
          ctx.consume(quad);
        } else if (predicate === OWL_IMPORTS) {
          throw v2Error(
            'OWL_IMPORT_SUBJECT_UNSUPPORTED',
            'owl:imports is only allowed on an owl:Ontology header subject.',
          );
        } else {
          throw v2Error(
            'OWL_AXIOM_UNSUPPORTED',
            `Statement ${predicate} on ${entry.kind === 'data' ? 'owl:DatatypeProperty' : 'owl:ObjectProperty'} ${iri} is not supported in signet-owl-profile-v4.`,
          );
        }
      }
    }
    for (const externalId of [...ctx.referencedExternalPropertyIds].sort(compareText)) {
      ensurePropertyEntry(
        externalId,
        ctx.referencedExternalPropertyKinds.get(externalId) ?? 'object',
      );
    }
    for (const propertyId of [...propertyEntries.keys()].sort(compareText)) {
      const entry = propertyEntries.get(propertyId)!;
      for (const equivalentId of [...entry.equivalentProperties]) {
        const other = propertyEntries.get(equivalentId);
        if (other && equivalentId !== propertyId) other.equivalentProperties.add(propertyId);
      }
    }
    const propertyGroupOf = new Map<string, string>();
    for (const propertyId of [...propertyEntries.keys()].sort(compareText)) {
      if (propertyGroupOf.has(propertyId)) continue;
      const queue = [propertyId];
      propertyGroupOf.set(propertyId, propertyId);
      for (let index = 0; index < queue.length; index += 1) {
        const current = queue[index]!;
        for (const equivalentId of propertyEntries.get(current)?.equivalentProperties ?? []) {
          if (propertyGroupOf.has(equivalentId)) continue;
          propertyGroupOf.set(equivalentId, propertyId);
          queue.push(equivalentId);
        }
      }
    }
    const propertySuperRoots = new Map<string, Set<string>>();
    for (const propertyId of [...propertyEntries.keys()].sort(compareText)) {
      const entry = propertyEntries.get(propertyId)!;
      const fromRoot = propertyGroupOf.get(propertyId) ?? propertyId;
      for (const superProperty of entry.superProperties) {
        if (superProperty === propertyId) {
          throw v2Error(
            'OWL_PROPERTY_CYCLE',
            `Property ${propertyId} participates in a cyclic rdfs:subPropertyOf hierarchy.`,
          );
        }
        const toRoot = propertyGroupOf.get(superProperty) ?? superProperty;
        if (fromRoot === toRoot) continue;
        const edges = propertySuperRoots.get(fromRoot) ?? new Set<string>();
        edges.add(toRoot);
        propertySuperRoots.set(fromRoot, edges);
      }
    }
    const propertyVisitState = new Map<string, 'visiting' | 'visited'>();
    const visitPropertyRoot = (rootId: string): void => {
      const state = propertyVisitState.get(rootId);
      if (state === 'visited') return;
      if (state === 'visiting') {
        throw v2Error(
          'OWL_PROPERTY_CYCLE',
          `Property ${rootId} participates in a cyclic rdfs:subPropertyOf hierarchy.`,
        );
      }
      propertyVisitState.set(rootId, 'visiting');
      for (const next of [...(propertySuperRoots.get(rootId) ?? [])].sort(compareText)) {
        visitPropertyRoot(next);
      }
      propertyVisitState.set(rootId, 'visited');
    };
    for (const rootId of [...new Set(propertyGroupOf.values())].sort(compareText)) {
      visitPropertyRoot(rootId);
    }
  }

  if (supportsIndividuals) {
    let individualAssertionCount = 0;
    for (const iri of [...individualSubjects].sort(compareText)) {
      const id = individualIdByIri.get(iri)!;
      const types = individualTypesById.get(id)!;
      let individualOverrideCount = 0;
      for (const quad of ctx.subjectQuads({ termType: 'NamedNode', value: iri })) {
        const predicate = quad.predicate.value;
        if (predicate === RDF_TYPE) {
          if (quad.object.termType !== 'NamedNode') {
            throw v2Error(
              'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
              `Individual ${iri} rdf:type must reference owl:NamedIndividual or a declared class IRI.`,
            );
          }
          if (quad.object.value === OWL_NAMED_INDIVIDUAL) {
            ctx.consume(quad);
            continue;
          }
          const typeId = ctx.declaredConceptId(quad.object, `owl:NamedIndividual type on ${iri}`);
          types.add(typeId!);
          ctx.consume(quad);
          continue;
        }
        if (predicate === OWL_SAME_AS || predicate === OWL_DIFFERENT_FROM) {
          const otherId = ctx.declaredIndividualId(quad.object, predicate);
          if (otherId === null) {
            throw v2Error(
              'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
              `${predicate.replace(OWL_NS, 'owl:')} on ${iri} requires a named individual IRI.`,
            );
          }
          pushIndividualPair(
            predicate === OWL_SAME_AS ? individualSameAsByKey : individualDifferentFromByKey,
            id,
            otherId,
            predicate.replace(OWL_NS, 'owl:'),
          );
          ctx.consume(quad);
          continue;
        }
        if (predicate === INDIVIDUAL_ID) {
          if (!isStringLiteral(quad.object) || quad.object.value.trim().length === 0) {
            throw v2Error(
              'OWL_INDIVIDUAL_ID_INVALID',
              `${INDIVIDUAL_ID} on ${iri} must be a non-empty string literal.`,
            );
          }
          individualOverrideCount += 1;
          if (individualOverrideCount > 1) {
            throw v2Error(
              'OWL_INDIVIDUAL_ID_AMBIGUOUS',
              `Individual ${iri} declares multiple ${INDIVIDUAL_ID} overrides.`,
            );
          }
          ctx.consume(quad);
          continue;
        }
        if (predicate === RDFS_LABEL) {
          throw v2Error(
            'OWL_AXIOM_UNSUPPORTED',
            `rdfs:label on owl:NamedIndividual ${iri} is not supported in signet-owl-profile-v12.`,
          );
        }
        if (predicate === OWL_DISTINCT_MEMBERS) {
          throw v2Error(
            'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
            'owl:distinctMembers is only allowed on an owl:AllDifferent blank node.',
          );
        }
        const propertyKind = propertyKindForIri(predicate);
        if (propertyKind !== undefined) {
          if (propertyKind === 'object') {
            if (quad.object.termType !== 'NamedNode') {
              throw v2Error(
                'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
                `Object property assertion ${predicate} on ${iri} requires a named individual object IRI.`,
              );
            }
            const propertyId = ctx.declaredPropertyId(
              quad.predicate,
              `Object property assertion on ${iri}`,
              'object',
            )!;
            const objectId = ctx.declaredIndividualId(quad.object, `Object property assertion on ${iri}`);
            if (objectId === null) {
              throw v2Error(
                'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
                `Object property assertion ${predicate} on ${iri} requires a named individual object IRI.`,
              );
            }
            individualAssertionCount += 1;
            if (individualAssertionCount > ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS) {
              throw v2Error(
                'OWL_LIMIT_EXCEEDED',
                `Ontology exceeds the individual assertion limit of ${ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS}.`,
              );
            }
            objectAssertionMap.set(`${id}\u0000${propertyId}\u0000${objectId}`, {
              subject: id,
              property: propertyId,
              object: objectId,
            });
          } else {
            if (quad.object.termType !== 'Literal') {
              throw v2Error(
                'OWL_DATA_VALUE_INVALID',
                `Data property assertion ${predicate} on ${iri} requires a literal value.`,
              );
            }
            const language = (quad.object as { language?: string }).language;
            if (language && language.length > 0) {
              throw v2Error(
                'OWL_DATA_VALUE_INVALID',
                'Language-tagged literals are not supported for data property assertions.',
              );
            }
            const propertyId = ctx.declaredPropertyId(
              quad.predicate,
              `Data property assertion on ${iri}`,
              'data',
            )!;
            let literal: { value: string; datatype: string };
            try {
              literal = normalizeOntologyDataLiteral(
                quad.object.value,
                quad.object.datatype?.value ?? XSD_STRING,
                'Individual data property assertion',
              );
            } catch (err) {
              if (err instanceof OntologyDataError) {
                throw v2Error(err.code, err.message);
              }
              throw err;
            }
            individualAssertionCount += 1;
            if (individualAssertionCount > ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS) {
              throw v2Error(
                'OWL_LIMIT_EXCEEDED',
                `Ontology exceeds the individual assertion limit of ${ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS}.`,
              );
            }
            dataAssertionMap.set(
              `${id}\u0000${propertyId}\u0000${literal.datatype}\u0000${literal.value}`,
              {
                subject: id,
                property: propertyId,
                value: literal.value,
                datatype: literal.datatype,
              },
            );
          }
          ctx.consume(quad);
          continue;
        }
        if (predicate === OWL_ONE_OF) {
          throw v2Error(
            'OWL_EXPRESSION_FORM_UNSUPPORTED',
            'owl:oneOf must be used in an anonymous class expression as the object of rdfs:subClassOf or owl:equivalentClass.',
          );
        }
        if (OWL_RESTRICTION_PREDICATES.has(predicate)) {
          throw v2Error(
            'OWL_RESTRICTION_UNSUPPORTED',
            `Property restriction predicate ${predicate} is only allowed on an anonymous owl:Restriction blank node.`,
          );
        }
        if (predicate === OWL_IMPORTS) {
          throw v2Error(
            'OWL_IMPORT_SUBJECT_UNSUPPORTED',
            'owl:imports is only allowed on an owl:Ontology header subject.',
          );
        }
        throw v2Error(
          'OWL_AXIOM_UNSUPPORTED',
          `Statement ${predicate} on owl:NamedIndividual ${iri} is not supported in signet-owl-profile-v12.`,
        );
      }
    }
  }

  for (const externalId of [...ctx.referencedExternalConceptIds].sort(compareText)) {
    ensureConceptParents(externalId);
  }

  ctx.assertAllConsumed();

  const concepts: OntologyConcept[] = [...parentsById.keys()]
    .sort(compareText)
    .map((id) => {
      const parents = [...new Set(parentsById.get(id) ?? [])].sort(compareText);
      const label = labelById.get(id);
      const aliases = [...new Set(aliasesById.get(id) ?? [])].sort(compareText);
      return {
        id,
        ...(label !== undefined ? { label } : {}),
        ...(aliases.length > 0 ? { aliases } : {}),
        ...(parents.length > 0 ? { parents } : {}),
      };
    });

  const dedupeEquivalences = new Map<string, OntologyEquivalence>();
  for (const entry of equivalences) {
    dedupeEquivalences.set(`${entry.class_id}\u0000${classExpressionKey(entry.expression)}`, entry);
  }
  const normalizedEquivalences = [...dedupeEquivalences.values()].sort(
    (left, right) =>
      compareText(left.class_id, right.class_id) ||
      compareText(classExpressionKey(left.expression), classExpressionKey(right.expression)),
  );
  const dedupeSubclassExpressions = new Map<string, OntologySubclassExpression>();
  for (const entry of subclassExpressions) {
    dedupeSubclassExpressions.set(`${entry.class_id}\u0000${classExpressionKey(entry.expression)}`, entry);
  }
  const normalizedSubclassExpressions = [...dedupeSubclassExpressions.values()].sort(
    (left, right) =>
      compareText(left.class_id, right.class_id) ||
      compareText(classExpressionKey(left.expression), classExpressionKey(right.expression)),
  );
  const disjoint = [...disjointPairsByKey.values()].sort((left, right) =>
    compareText(left[0], right[0]) || compareText(left[1], right[1]),
  );

  const imports = [...importsByKey.values()].sort((left, right) =>
    compareText(left.ontology_version, right.ontology_version) ||
    compareText(left.sha256, right.sha256),
  );
  const properties: OntologyPropertyDefinition[] | undefined = isV4
    ? [...propertyEntries.keys()].sort(compareText).map((id) => {
        const entry = propertyEntries.get(id)!;
        return {
          id,
          ...(entry.kind === 'data' ? { kind: 'data' as const } : {}),
          ...(entry.label !== undefined ? { label: entry.label } : {}),
          ...(entry.inverseOf !== undefined ? { inverse_of: entry.inverseOf } : {}),
          ...(entry.superProperties.size > 0
            ? { super_properties: [...entry.superProperties].sort(compareText) }
            : {}),
          ...(entry.equivalentProperties.size > 0
            ? { equivalent_properties: [...entry.equivalentProperties].sort(compareText) }
            : {}),
          ...(entry.characteristics.size > 0
            ? { characteristics: [...entry.characteristics].sort(compareText) }
            : {}),
          ...(entry.disjointProperties.size > 0
            ? { disjoint_properties: [...entry.disjointProperties].sort(compareText) }
            : {}),
          ...(entry.propertyChains.length > 0
            ? {
                property_chains: [
                  ...new Map(
                    entry.propertyChains.map((chain) => [JSON.stringify(chain), [...chain]]),
                  ).entries(),
                ]
                  .sort(([left], [right]) => compareText(left, right))
                  .map(([, chain]) => chain),
              }
            : {}),
          ...(entry.domain.size > 0 ? { domain: [...entry.domain].sort(compareText) } : {}),
          ...(entry.range.size > 0 ? { range: [...entry.range].sort(compareText) } : {}),
        };
      })
    : undefined;
  if (isNestedExpressionsSupported) {
    let totalNodes = 0;
    for (const entry of [...normalizedEquivalences, ...normalizedSubclassExpressions]) {
      if (classExpressionNestingDepth(entry.expression) > ONTOLOGY_MAX_NESTED_EXPRESSION_DEPTH) {
        throw v2Error(
          'OWL_LIMIT_EXCEEDED',
          `Nested class expression depth exceeds ${ONTOLOGY_MAX_NESTED_EXPRESSION_DEPTH}.`,
        );
      }
      totalNodes += classExpressionNodeCount(entry.expression);
      if (totalNodes > ONTOLOGY_MAX_NESTED_EXPRESSION_NODES) {
        throw v2Error(
          'OWL_LIMIT_EXCEEDED',
          `Ontology class expressions exceed the total node limit of ${ONTOLOGY_MAX_NESTED_EXPRESSION_NODES}.`,
        );
      }
    }
  }
  const sortPairs = (map: Map<string, [string, string]>): Array<[string, string]> =>
    [...map.entries()]
      .sort(([left], [right]) => compareText(left, right))
      .map(([, pair]) => pair);
  let individualOutput: Partial<ProjectedOwlOntology> = {};
  if (supportsIndividuals) {
    const individualTypes = new Map<string, string[]>();
    for (const iri of [...individualSubjects].sort(compareText)) {
      const id = individualIdByIri.get(iri)!;
      individualTypes.set(id, [...(individualTypesById.get(id) ?? new Set<string>())].sort(compareText));
    }
    for (const externalId of [...ctx.referencedExternalIndividualIds].sort(compareText)) {
      if (!individualTypes.has(externalId)) individualTypes.set(externalId, []);
    }
    const individuals: OntologyIndividual[] = [...individualTypes.entries()]
      .sort(([left], [right]) => compareText(left, right))
      .map(([id, types]) => ({
        id,
        ...(types.length > 0 ? { types } : {}),
      }));
    const importedIdToIri = new Map<string, string>();
    for (const [iri, id] of [...importedIndividualIriMap.entries()].sort(([left], [right]) =>
      compareText(left, right),
    )) {
      if (!importedIdToIri.has(id)) importedIdToIri.set(id, iri);
    }
    const individualIriRecords: Record<string, string> = Object.fromEntries(
      [...individualIriById.entries()].sort(([left], [right]) => compareText(left, right)),
    );
    for (const externalId of [...ctx.referencedExternalIndividualIds].sort(compareText)) {
      const iri = importedIdToIri.get(externalId);
      if (iri && !individualIriRecords[externalId]) individualIriRecords[externalId] = iri;
    }
    const classKeys = [...classKeyMap.entries()]
      .sort(([left], [right]) => compareText(left, right))
      .map(([, key]) => key);
    individualOutput = {
      individuals,
      individual_same_as: sortPairs(individualSameAsByKey),
      individual_different_from: sortPairs(individualDifferentFromByKey),
      object_property_assertions: [...objectAssertionMap.entries()]
        .sort(([left], [right]) => compareText(left, right))
        .map(([, assertion]) => assertion),
      data_property_assertions: [...dataAssertionMap.entries()]
        .sort(([left], [right]) => compareText(left, right))
        .map(([, assertion]) => assertion),
      class_keys: classKeys,
      individual_iri_by_id: Object.fromEntries(
        Object.entries(individualIriRecords).sort(([left], [right]) => compareText(left, right)),
      ),
      local_individual_iri_by_id: Object.fromEntries(
        [...individualIriById.entries()].sort(([left], [right]) => compareText(left, right)),
      ),
    };
  }
  return {
    concepts,
    disjoint,
    iri_by_id: Object.fromEntries([...iriById.entries()].sort()),
    reasoning_profile: profile,
    equivalences: normalizedEquivalences,
    subclass_expressions: normalizedSubclassExpressions,
    ...(supportsImports ? { imports } : {}),
    ...(properties !== undefined ? { properties } : {}),
    ...(isV4
      ? {
          property_iri_by_id: Object.fromEntries(
            [...propertyIriById.entries()].sort((left, right) => compareText(left[0], right[0])),
          ),
        }
      : {}),
    ...individualOutput,
  };
}
