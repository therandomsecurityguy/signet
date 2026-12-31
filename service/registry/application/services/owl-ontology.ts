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
 * Profiles refuse every construct whose semantics they do not execute, with a
 * stable error code. Nothing outside the selected profile is silently narrowed.
 */

import { Parser, Store, type Quad, type Quad_Subject, type Term } from 'n3';

import {
  classExpressionKey,
  ONTOLOGY_MAX_CONCEPTS,
  ONTOLOGY_MAX_DISJOINT_PAIRS,
  ONTOLOGY_MAX_EXPRESSIONS,
  ONTOLOGY_MAX_PROPERTIES,
} from './normalized-ontology.js';
import {
  formatOntologyImportRef,
  ONTOLOGY_MAX_DIRECT_IMPORTS,
  parseOntologyImportUrn,
  type OntologyImportRef,
} from './ontology-imports.js';
import {
  parseOntologyDocument,
  type OntologyClassExpression,
  type OntologyConcept,
  type OntologyDocument,
  type OntologyEquivalence,
  type OntologyKind,
  type OntologyPropertyDefinition,
  type OntologyReasoningProfile,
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

const OWL_ONTOLOGY = `${OWL_NS}Ontology`;
const OWL_CLASS = `${OWL_NS}Class`;
const OWL_RESTRICTION = `${OWL_NS}Restriction`;
const OWL_ALL_DISJOINT_CLASSES = `${OWL_NS}AllDisjointClasses`;
const OWL_NAMED_INDIVIDUAL = `${OWL_NS}NamedIndividual`;
const OWL_OBJECT_PROPERTY = `${OWL_NS}ObjectProperty`;
const OWL_ON_PROPERTY = `${OWL_NS}onProperty`;
const OWL_SOME_VALUES_FROM = `${OWL_NS}someValuesFrom`;
const OWL_ALL_VALUES_FROM = `${OWL_NS}allValuesFrom`;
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

const OWL_INDIVIDUAL_PREDICATES = new Set(
  ['sameAs', 'differentFrom', 'distinctMembers'].map((name) => `${OWL_NS}${name}`),
);

const OWL_ONE_OF = `${OWL_NS}oneOf`;
const OWL_DISJOINT_UNION_OF = `${OWL_NS}disjointUnionOf`;
const OWL_IMPORTS = `${OWL_NS}imports`;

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
};

export function owlReasoningProfileFromValue(value: unknown): OntologyReasoningProfile {
  if (value === undefined || value === null) return 'signet-owl-profile-v1';
  if (
    value === 'signet-owl-profile-v1' ||
    value === 'signet-owl-profile-v2' ||
    value === 'signet-owl-profile-v3' ||
    value === 'signet-owl-profile-v4'
  ) {
    return value;
  }
  throw v2Error(
    'OWL_PROFILE_UNKNOWN',
    `Unknown ontology reasoning_profile ${JSON.stringify(value)}; expected "signet-owl-profile-v1", "signet-owl-profile-v2", "signet-owl-profile-v3", or "signet-owl-profile-v4".`,
  );
}

/** Convert a projected OWL ontology into the shared document model. */
export function ontologyDocumentFromProjected(
  projected: ProjectedOwlOntology,
  kind: OntologyKind,
): OntologyDocument {
  if (projected.reasoning_profile === 'signet-owl-profile-v4') {
    return {
      kind,
      concepts: projected.concepts,
      disjoint: projected.disjoint,
      reasoning_profile: 'signet-owl-profile-v4',
      equivalences: projected.equivalences ?? [],
      subclass_expressions: projected.subclass_expressions ?? [],
      imports: projected.imports ?? [],
      properties: projected.properties ?? [],
    };
  }
  if (projected.reasoning_profile === 'signet-owl-profile-v3') {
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
  if (projected.reasoning_profile === 'signet-owl-profile-v2') {
    return {
      kind,
      concepts: projected.concepts,
      disjoint: projected.disjoint,
      reasoning_profile: 'signet-owl-profile-v2',
      equivalences: projected.equivalences ?? [],
      subclass_expressions: projected.subclass_expressions ?? [],
    };
  }
  return { kind, concepts: projected.concepts, disjoint: projected.disjoint };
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
  options: { kind?: OntologyKind } = {},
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
    const projected = parseOwlOntologyTurtle(envelope.ontology, { reasoning_profile: profile });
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
    document.reasoning_profile === 'signet-owl-profile-v4'
      ? 'signet-owl-profile-v4'
      : document.reasoning_profile === 'signet-owl-profile-v3'
        ? 'signet-owl-profile-v3'
        : document.reasoning_profile === 'signet-owl-profile-v2'
          ? 'signet-owl-profile-v2'
          : 'signet-owl-profile-v1';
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
  options: { reasoning_profile?: OntologyReasoningProfile } = {},
): ProjectedOwlOntology {
  const profile = options.reasoning_profile ?? 'signet-owl-profile-v1';
  if (
    profile !== 'signet-owl-profile-v1' &&
    profile !== 'signet-owl-profile-v2' &&
    profile !== 'signet-owl-profile-v3' &&
    profile !== 'signet-owl-profile-v4'
  ) {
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
  if (
    profile === 'signet-owl-profile-v2' ||
    profile === 'signet-owl-profile-v3' ||
    profile === 'signet-owl-profile-v4'
  ) {
    return parseOwlOntologyTurtleV2(store, profile);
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
    if (!id) {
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
  private readonly expressionCache = new Map<string, OntologyClassExpression>();
  private readonly listCache = new Map<string, string[]>();

  constructor(
    store: Store,
    conceptIris: Set<string>,
    idByIri: Map<string, string>,
    options: { allowRestrictions?: boolean; propertyIdByIri?: Map<string, string> } = {},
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
    const id = this.idByIri.get(term.value);
    if (!id) {
      throw v2Error(
        'OWL_EXTERNAL_IRI_UNSUPPORTED',
        `${context} must be an owl:Class declared in this document: ${term.value}`,
      );
    }
    return id;
  }

  parseClassExpressionTerm(term: Term, context: string): OntologyClassExpression {
    if (term.termType === 'BlankNode') {
      return this.parseExpressionBlankNode(term);
    }
    if (term.termType === 'NamedNode') {
      const id = this.declaredConceptId(term, context);
      return { type: 'class', id: id! };
    }
    throw v2Error('OWL_AXIOM_UNSUPPORTED', `${context} must be a declared class or class expression.`);
  }

  parseExpressionBlankNode(term: { termType: string; value: string }): OntologyClassExpression {
    const cacheKey = term.value;
    const cached = this.expressionCache.get(cacheKey);
    if (cached) return cached;
    const quads = this.subjectQuads(term);
    if (quads.length === 0) {
      throw v2Error('OWL_EXPRESSION_INVALID', 'Anonymous class expression has no statements.');
    }
    const hasRestrictionIndicator = quads.some(
      (quad) =>
        (quad.predicate.value === RDF_TYPE &&
          quad.object.termType === 'NamedNode' &&
          quad.object.value === OWL_RESTRICTION) ||
        quad.predicate.value === OWL_ON_PROPERTY ||
        quad.predicate.value === OWL_SOME_VALUES_FROM ||
        quad.predicate.value === OWL_ALL_VALUES_FROM,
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
        if (OWL_RESTRICTION_PREDICATES.has(predicate)) {
          throw v2Error(
            'OWL_RESTRICTION_UNSUPPORTED',
            `Property restriction predicate ${predicate.replace(OWL_NS, 'owl:')} is not supported; only owl:someValuesFrom and owl:allValuesFrom restrictions are supported in signet-owl-profile-v4.`,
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
      if (!onProperty || (!someValuesFrom && !allValuesFrom) || (someValuesFrom && allValuesFrom)) {
        throw v2Error(
          'OWL_RESTRICTION_INVALID',
          'owl:Restriction requires exactly one owl:onProperty and exactly one of owl:someValuesFrom or owl:allValuesFrom.',
        );
      }
      if (onProperty.termType !== 'NamedNode') {
        throw v2Error('OWL_RESTRICTION_INVALID', 'owl:onProperty must reference a declared owl:ObjectProperty IRI.');
      }
      const propertyId = this.propertyIdByIri.get(onProperty.value);
      if (!propertyId) {
        throw v2Error(
          'OWL_EXTERNAL_IRI_UNSUPPORTED',
          `owl:onProperty must reference an owl:ObjectProperty declared in this document: ${onProperty.value}`,
        );
      }
      const targetTerm = someValuesFrom ?? allValuesFrom;
      if (!targetTerm) {
        throw v2Error('OWL_RESTRICTION_INVALID', 'owl:Restriction requires a target class.');
      }
      if (targetTerm.termType === 'BlankNode') {
        throw v2Error(
          'OWL_NESTED_EXPRESSION_UNSUPPORTED',
          'Nested class expressions inside owl:someValuesFrom/owl:allValuesFrom are not supported in signet-owl-profile-v4.',
        );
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
        predicate === OWL_COMPLEMENT_OF
      ) {
        if (expressionPredicate) {
          throw v2Error(
            'OWL_EXPRESSION_INVALID',
            'Anonymous class expression must use exactly one of owl:unionOf, owl:intersectionOf, owl:complementOf.',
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
        'Anonymous class expression requires owl:unionOf, owl:intersectionOf, or owl:complementOf.',
      );
    }
    let expression: OntologyClassExpression;
    if (expressionPredicate === OWL_COMPLEMENT_OF) {
      const id = this.declaredConceptId(expressionObject, 'owl:complementOf');
      if (id === null) {
        throw v2Error(
          'OWL_NESTED_EXPRESSION_UNSUPPORTED',
          'Nested or blank-node owl:complementOf operands are not supported in signet-owl-profile-v2.',
        );
      }
      expression = { type: 'complement', id };
    } else {
      if (expressionObject.termType === 'BlankNode') {
        const members = this.parseRdfClassList(expressionObject, expressionPredicate);
        if (members.length === 0) {
          throw v2Error(
            'OWL_EXPRESSION_ARITY_INVALID',
            `${expressionPredicate.replace(OWL_NS, 'owl:')} requires at least one declared class member.`,
          );
        }
        expression = {
          type: expressionPredicate === OWL_UNION_OF ? 'union' : 'intersection',
          members: [...new Set(members)].sort(compareText),
        };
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
  profile: 'signet-owl-profile-v2' | 'signet-owl-profile-v3' | 'signet-owl-profile-v4',
): ProjectedOwlOntology {
  const allQuads = store.getQuads(null, null, null, null);
  const isV4 = profile === 'signet-owl-profile-v4';
  const supportsImports = profile === 'signet-owl-profile-v3' || isV4;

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
      throw v2Error(
        'OWL_SKOS_UNSUPPORTED',
        `skos:* is not supported in signet-owl-profile-v2 (found ${predicate}); declare concepts as owl:Class instead.`,
      );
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
      if (!(isV4 && v4RestrictionCore)) {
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
      throw v2Error(
        'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        `Object/datatype property axioms (${predicate.replace(OWL_NS, 'owl:')}) are not supported in signet-owl-profile-v2.`,
      );
    }
    if (OWL_INDIVIDUAL_PREDICATES.has(predicate)) {
      throw v2Error(
        'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
        `Individual axioms (${predicate.replace(OWL_NS, 'owl:')}) are not supported in signet-owl-profile-v2.`,
      );
    }
    if (predicate === OWL_ONE_OF) {
      throw v2Error(
        'OWL_ONE_OF_UNSUPPORTED',
        'owl:oneOf enumerations are not supported in signet-owl-profile-v2.',
      );
    }
    if (predicate === OWL_DISJOINT_UNION_OF) {
      throw v2Error(
        'OWL_DISJOINT_UNION_UNSUPPORTED',
        'owl:disjointUnionOf is not supported in signet-owl-profile-v2.',
      );
    }
    if (predicate === RDF_TYPE && quad.object.termType === 'NamedNode') {
      const type = quad.object.value;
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
        if (isV4 && type === OWL_OBJECT_PROPERTY) {
          if (quad.subject.termType !== 'NamedNode') {
            throw v2Error(
              'OWL_PROPERTY_AXIOM_UNSUPPORTED',
              'owl:ObjectProperty declarations must be named IRIs in signet-owl-profile-v4.',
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
        throw v2Error(
          'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
          'Named individuals are not supported in signet-owl-profile-v2.',
        );
      }
    }
  }

  const conceptSubjects = new Set<string>();
  const headerSubjects = new Set<string>();
  const propertySubjects = new Set<string>();
  const allDisjointBlankSubjects = new Set<string>();
  for (const quad of allQuads) {
    if (quad.predicate.value !== RDF_TYPE || quad.object.termType !== 'NamedNode') continue;
    if (quad.object.value === OWL_CLASS && quad.subject.termType === 'NamedNode') {
      conceptSubjects.add(quad.subject.value);
    } else if (quad.object.value === OWL_ONTOLOGY && quad.subject.termType === 'NamedNode') {
      headerSubjects.add(quad.subject.value);
    } else if (
      quad.object.value === OWL_OBJECT_PROPERTY &&
      isV4 &&
      quad.subject.termType === 'NamedNode'
    ) {
      propertySubjects.add(quad.subject.value);
    } else if (quad.object.value === OWL_ALL_DISJOINT_CLASSES) {
      if (quad.subject.termType !== 'BlankNode') {
        throw v2Error(
          'OWL_ALL_DISJOINT_INVALID',
          'owl:AllDisjointClasses must be an anonymous blank-node axiom with owl:members.',
        );
      }
      allDisjointBlankSubjects.add(quad.subject.value);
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
  if (conceptSubjects.size === 0) {
    throw v2Error('OWL_CLASS_REQUIRED', 'Ontology must declare at least one owl:Class concept.');
  }
  if (conceptSubjects.size > ONTOLOGY_MAX_CONCEPTS) {
    throw v2Error(
      'OWL_LIMIT_EXCEEDED',
      `Ontology exceeds the concept limit of ${ONTOLOGY_MAX_CONCEPTS}.`,
    );
  }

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
    if (!id || id.trim().length === 0) {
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
    if (!id || id.trim().length === 0) {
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

  const ctx = new OwlV2ParserContext(store, conceptSubjects, idByIri, {
    allowRestrictions: isV4,
    propertyIdByIri,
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

  for (const iri of [...conceptSubjects].sort(compareText)) {
    const id = idByIri.get(iri)!;
    parentsById.set(id, []);
    let labelCount = 0;
    let overrideCount = 0;
    const quads = ctx.subjectQuads({ termType: 'NamedNode', value: iri });
    for (const quad of quads) {
      const predicate = quad.predicate.value;
      if (predicate === RDF_TYPE) {
        if (quad.object.termType !== 'NamedNode' || quad.object.value !== OWL_CLASS) {
          throw v2Error(
            'OWL_AXIOM_UNSUPPORTED',
            `Concept ${iri} must not declare type ${quad.object.value}; only owl:Class is supported.`,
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
      } else if (predicate === RDFS_LABEL) {
        if (quad.object.termType !== 'Literal') {
          throw v2Error('OWL_AXIOM_UNSUPPORTED', `rdfs:label on ${iri} must be a string literal.`);
        }
        labelCount += 1;
        if (labelCount > 1) {
          throw v2Error('OWL_AXIOM_UNSUPPORTED', `Multiple rdfs:label values on ${iri} are not supported.`);
        }
        labelById.set(id, quad.object.value);
        ctx.consume(quad);
      } else if (predicate === CONCEPT_ID) {
        if (quad.object.termType !== 'Literal' || quad.object.value.trim().length === 0) {
          throw v2Error('OWL_CONCEPT_ID_INVALID', `${CONCEPT_ID} on ${iri} must be a non-empty string literal.`);
        }
        overrideCount += 1;
        if (overrideCount > 1) {
          throw v2Error('OWL_CONCEPT_ID_AMBIGUOUS', `Concept ${iri} declares multiple ${CONCEPT_ID} overrides.`);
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
        predicate === OWL_COMPLEMENT_OF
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

  // Profile v4 object properties.
  const propertyEntries = new Map<
    string,
    { label?: string; superProperties: Set<string>; domain: Set<string>; range: Set<string> }
  >();
  if (isV4) {
    for (const iri of [...propertySubjects].sort(compareText)) {
      const id = propertyIdByIri.get(iri)!;
      const entry: {
        label?: string;
        superProperties: Set<string>;
        domain: Set<string>;
        range: Set<string>;
      } = {
        superProperties: new Set<string>(),
        domain: new Set<string>(),
        range: new Set<string>(),
      };
      let labelCount = 0;
      let propertyOverrideCount = 0;
      const quads = ctx.subjectQuads({ termType: 'NamedNode', value: iri });
      for (const quad of quads) {
        const predicate = quad.predicate.value;
        if (predicate === RDF_TYPE) {
          if (quad.object.termType !== 'NamedNode' || quad.object.value !== OWL_OBJECT_PROPERTY) {
            throw v2Error(
              'OWL_AXIOM_UNSUPPORTED',
              `Object property ${iri} must not declare type ${quad.object.value}; only owl:ObjectProperty is supported.`,
            );
          }
          ctx.consume(quad);
        } else if (predicate === RDFS_SUBPROPERTY_OF) {
          if (quad.object.termType !== 'NamedNode') {
            throw v2Error(
              'OWL_PROPERTY_AXIOM_UNSUPPORTED',
              `rdfs:subPropertyOf target on ${iri} must be a declared owl:ObjectProperty IRI.`,
            );
          }
          const parentId = propertyIdByIri.get(quad.object.value);
          if (!parentId) {
            throw v2Error(
              'OWL_EXTERNAL_IRI_UNSUPPORTED',
              `rdfs:subPropertyOf target must be an owl:ObjectProperty declared in this document: ${quad.object.value}`,
            );
          }
          entry.superProperties.add(parentId);
          ctx.consume(quad);
        } else if (predicate === RDFS_DOMAIN || predicate === RDFS_RANGE) {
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
            `Statement ${predicate} on owl:ObjectProperty ${iri} is not supported in signet-owl-profile-v4.`,
          );
        }
      }
      propertyEntries.set(id, entry);
    }
    const propertyVisitState = new Map<string, 'visiting' | 'visited'>();
    const visitProperty = (propertyId: string): void => {
      const state = propertyVisitState.get(propertyId);
      if (state === 'visited') return;
      if (state === 'visiting') {
        throw v2Error(
          'OWL_PROPERTY_CYCLE',
          `Property ${propertyId} participates in a cyclic rdfs:subPropertyOf hierarchy.`,
        );
      }
      propertyVisitState.set(propertyId, 'visiting');
      for (const parent of propertyEntries.get(propertyId)?.superProperties ?? []) {
        visitProperty(parent);
      }
      propertyVisitState.set(propertyId, 'visited');
    };
    for (const propertyId of [...propertyEntries.keys()].sort(compareText)) {
      visitProperty(propertyId);
    }
  }

  ctx.assertAllConsumed();

  const concepts: OntologyConcept[] = [...iriById.keys()]
    .sort(compareText)
    .map((id) => {
      const parents = [...new Set(parentsById.get(id) ?? [])].sort(compareText);
      const label = labelById.get(id);
      return {
        id,
        ...(label !== undefined ? { label } : {}),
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
          ...(entry.label !== undefined ? { label: entry.label } : {}),
          ...(entry.superProperties.size > 0
            ? { super_properties: [...entry.superProperties].sort(compareText) }
            : {}),
          ...(entry.domain.size > 0 ? { domain: [...entry.domain].sort(compareText) } : {}),
          ...(entry.range.size > 0 ? { range: [...entry.range].sort(compareText) } : {}),
        };
      })
    : undefined;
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
  };
}
