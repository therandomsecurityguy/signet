import { describe, expect, it } from 'vitest';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import {
  ontologyDocumentFromProjected,
  parseOwlOntologyTurtle,
  OwlOntologyError,
} from '../../../registry/application/services/owl-ontology.js';
import {
  owlIndividualIriForIndividualId,
  serializeOwlOntologyTurtle,
} from '../../../registry/application/services/owl-ontology-writer.js';
import {
  buildOntologyTriples,
  canonicalizeOntologyDocument,
} from '../../../registry/application/services/ontology-projection.js';
import { triplesToJsonLdGraph } from '../../../registry/application/services/rdf-triples.js';
import {
  normalizeOntologyDocument,
  normalizedOntologySemanticSignature,
  OntologyNormalizationError,
} from '../../../registry/application/services/normalized-ontology.js';
import {
  diffOntologyDocuments,
  summarizeOntologyDriftChanges,
} from '../../../registry/application/services/ontology-drift.js';
import {
  mergeImportedOntologyDocuments,
  ontologyImportUrn,
  type OntologyImportRef,
} from '../../../registry/application/services/ontology-imports.js';
import {
  parseOntologyDocument,
  type OntologyDocument,
} from '../../../registry/application/services/ontology-validator.js';

const PREFIX = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ex: <urn:example:v12:> .
ex:ontology a owl:Ontology .
`;
const XSD = 'http://www.w3.org/2001/XMLSchema#';

function turtleDocument(
  body: string,
  profile:
    | 'signet-owl-profile-v12'
    | 'signet-owl-profile-v11' = 'signet-owl-profile-v12',
): OntologyDocument {
  const projected = parseOwlOntologyTurtle(PREFIX + body, {
    reasoning_profile: profile,
  });
  return ontologyDocumentFromProjected(projected, 'skill_area');
}

function unsatClasses(document: OntologyDocument): string[] {
  return normalizeOntologyDocument(document).unsatisfiable_classes;
}

function expectInconsistent(fn: () => unknown, pattern?: RegExp) {
  try {
    fn();
  } catch (err) {
    expect(err).toBeInstanceOf(OntologyNormalizationError);
    expect((err as OntologyNormalizationError).code).toBe('OWL_INDIVIDUAL_INCONSISTENT');
    if (pattern) expect((err as Error).message).toMatch(pattern);
    return;
  }
  throw new Error('Expected OWL_INDIVIDUAL_INCONSISTENT');
}

function expectOwlError(fn: () => unknown, code: string) {
  try {
    fn();
  } catch (err) {
    expect(err).toBeInstanceOf(OwlOntologyError);
    expect((err as OwlOntologyError).code).toBe(code);
    return;
  }
  throw new Error(`Expected OwlOntologyError ${code}`);
}

async function buildTestApp() {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'OWL v12' });
  return { app: buildApp(deps), token };
}

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

describe('OWL profile v12 bounded individuals and individual axioms', () => {
  it('parses, normalizes, projects, writes and round-trips individuals in both formats', async () => {
    const body = `ex:a a owl:Class . ex:b a owl:Class . ex:c a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:domain ex:a ; rdfs:range ex:b ; a owl:FunctionalProperty .
ex:inv a owl:ObjectProperty ; owl:inverseOf ex:p .
ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer ; a owl:FunctionalProperty .
ex:i a owl:NamedIndividual, ex:a ; ex:p ex:j ; ex:dp 3 ; owl:sameAs ex:k .
ex:j a owl:NamedIndividual, ex:b .
ex:k a owl:NamedIndividual .
ex:x a owl:NamedIndividual ; owl:differentFrom ex:j .
[] a owl:AllDifferent ; owl:members ( ex:i ex:j ex:x ) .
ex:c owl:hasKey ( ex:p ex:dp ) .
ex:eq a owl:Class ; owl:equivalentClass [ owl:oneOf ( ex:i ex:j ) ] .
ex:hv a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:j ] .
ex:du a owl:Class ; owl:disjointUnionOf ( ex:a ex:b ) .
ex:du2 a owl:Class ; owl:disjointUnionOf ( ex:c ex:hv ) .
`;
    const turtle = turtleDocument(body);
    const normalized = normalizeOntologyDocument(turtle);
    expect(normalized.unsatisfiable_classes).toEqual([]);
    expect(normalized.axiom_counts.individuals).toBe(4);
    expect(normalized.axiom_counts.individual_assertions).toBe(2);
    expect(normalized.axiom_counts.class_keys).toBe(1);
    expect(normalized.individual_same_as).toEqual([['i', 'k']]);
    expect(normalized.individual_different_from).toEqual([
      ['i', 'j'],
      ['i', 'x'],
      ['j', 'x'],
    ]);
    expect(normalized.object_property_assertions).toEqual([
      { subject: 'i', property: 'p', object: 'j' },
    ]);
    expect(normalized.data_property_assertions).toEqual([
      { subject: 'i', property: 'dp', value: '3', datatype: `${XSD}integer` },
    ]);
    expect(normalized.individuals?.find((individual) => individual.id === 'i')?.types).toEqual([
      'a',
    ]);
    expect(normalized.individuals?.find((individual) => individual.id === 'j')?.types).toEqual([
      'b',
    ]);
    expect(normalized.equivalences).toEqual(
      expect.arrayContaining([
        { class_id: 'du', expression: { type: 'union', members: ['a', 'b'] } },
        { class_id: 'eq', expression: { type: 'oneOf', individuals: ['i', 'j'] } },
      ]),
    );
    expect(normalized.disjoint_pairs).toEqual(
      expect.arrayContaining([
        ['a', 'b'],
        ['c', 'hv'],
      ]),
    );
    expect(normalized.subclass_expressions).toEqual(
      expect.arrayContaining([
        {
          class_id: 'hv',
          expression: { type: 'objectHasValue', property: 'p', individual: 'j' },
        },
      ]),
    );

    // Legacy JSON v12 produces identical normalized semantics and canonical RDF.
    const legacy: OntologyDocument = {
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v12',
      concepts: [
        { id: 'a' },
        { id: 'b' },
        { id: 'c' },
        { id: 'eq' },
        { id: 'hv' },
        { id: 'du' },
        { id: 'du2' },
      ],
      disjoint: [
        ['a', 'b'],
        ['c', 'hv'],
      ],
      properties: [
        {
          id: 'p',
          characteristics: ['functional'],
          domain: ['a'],
          range: ['b'],
        },
        { id: 'inv', inverse_of: 'p' },
        {
          id: 'dp',
          kind: 'data',
          characteristics: ['functional'],
          range: [`${XSD}integer`],
        },
      ],
      equivalences: [
        { class_id: 'du', expression: { type: 'union', members: ['a', 'b'] } },
        { class_id: 'eq', expression: { type: 'oneOf', individuals: ['i', 'j'] } },
        { class_id: 'du2', expression: { type: 'union', members: ['c', 'hv'] } },
      ],
      subclass_expressions: [
        {
          class_id: 'hv',
          expression: { type: 'objectHasValue', property: 'p', individual: 'j' },
        },
      ],
      individuals: [
        { id: 'i', types: ['a'] },
        { id: 'j', types: ['b'] },
        { id: 'k' },
        { id: 'x' },
      ],
      individual_same_as: [['i', 'k']],
      individual_different_from: [
        ['i', 'j'],
        ['i', 'x'],
        ['j', 'x'],
      ],
      object_property_assertions: [{ subject: 'i', property: 'p', object: 'j' }],
      data_property_assertions: [
        { subject: 'i', property: 'dp', value: '3', datatype: `${XSD}integer` },
      ],
      class_keys: [{ class_id: 'c', properties: ['dp', 'p'] }],
      imports: [],
    };
    const parsedLegacy = parseOntologyDocument(legacy);
    expect(normalizedOntologySemanticSignature(turtle)).toBe(
      normalizedOntologySemanticSignature(parsedLegacy),
    );
    const [turtleCanonical, legacyCanonical] = await Promise.all([
      canonicalizeOntologyDocument(turtle),
      canonicalizeOntologyDocument(parsedLegacy),
    ]);
    expect(turtleCanonical.sha256).toBe(legacyCanonical.sha256);
    expect(turtleCanonical.nquads).toContain('owl#NamedIndividual');
    expect(turtleCanonical.nquads).toContain('owl#sameAs');
    expect(turtleCanonical.nquads).toContain('owl#differentFrom');
    expect(turtleCanonical.nquads).toContain('owl#hasKey');
    expect(turtleCanonical.nquads).toContain('owl#oneOf');
    const jsonLd = triplesToJsonLdGraph(buildOntologyTriples(parsedLegacy), (predicate) => predicate);
    expect(JSON.stringify(jsonLd)).toContain('urn:sg:individual:i');

    const written = serializeOwlOntologyTurtle(
      turtle,
      {},
      {},
      { i: 'urn:example:v12:i', j: 'urn:example:v12:j', k: 'urn:example:v12:k', x: 'urn:example:v12:x' },
    );
    expect(written).toContain('owl:NamedIndividual');
    expect(written).toContain('owl:sameAs');
    expect(written).toContain('owl:differentFrom');
    expect(written).toContain('owl:hasKey');
    expect(written).toContain('owl:oneOf');
    const reparsed = parseOwlOntologyTurtle(written, {
      reasoning_profile: 'signet-owl-profile-v12',
    });
    expect(reparsed.individual_iri_by_id).toMatchObject({
      i: 'urn:example:v12:i',
      j: 'urn:example:v12:j',
    });
    expect(
      normalizedOntologySemanticSignature(ontologyDocumentFromProjected(reparsed, 'skill_area')),
    ).toBe(normalizedOntologySemanticSignature(turtle));

    // Default individual IRI and id overrides round-trip non-IRI-safe ids.
    const overrideDoc: OntologyDocument = {
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v12',
      concepts: [
        { id: 'c' },
        { id: 'p' },
      ],
      disjoint: [],
      properties: [{ id: 'p' }],
      equivalences: [],
      subclass_expressions: [],
      individuals: [{ id: 'an individual' }, { id: 'other' }],
      individual_same_as: [['an individual', 'other']],
      individual_different_from: [],
      object_property_assertions: [
        { subject: 'an individual', property: 'p', object: 'other' },
      ],
      data_property_assertions: [],
      class_keys: [],
      imports: [],
    };
    const writtenOverride = serializeOwlOntologyTurtle(overrideDoc);
    expect(writtenOverride).toContain('urn:sg:property:individual-id');
    expect(writtenOverride).toContain(
      owlIndividualIriForIndividualId('an individual'),
    );
    const reparsedOverride = parseOwlOntologyTurtle(writtenOverride, {
      reasoning_profile: 'signet-owl-profile-v12',
    });
    expect(reparsedOverride.individuals).toEqual([
      { id: 'an individual' },
      { id: 'other' },
    ]);

    // Pre-v12 profiles reject every v12 construct.
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:i a owl:NamedIndividual .',
          'signet-owl-profile-v11',
        ),
      'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
    );
    expectOwlError(
      () => turtleDocument(body, 'signet-owl-profile-v11'),
      'OWL_PROPERTY_AXIOM_UNSUPPORTED',
    );
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:p a owl:ObjectProperty . ex:c a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:i ] .',
          'signet-owl-profile-v11',
        ),
      'OWL_RESTRICTION_UNSUPPORTED',
    );
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:c a owl:Class ; owl:equivalentClass [ owl:oneOf ( ex:i ) ] .',
          'signet-owl-profile-v11',
        ),
      'OWL_ONE_OF_UNSUPPORTED',
    );
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:b a owl:Class . ex:c a owl:Class . ex:c owl:disjointUnionOf ( ex:a ex:b ) .',
          'signet-owl-profile-v11',
        ),
      'OWL_DISJOINT_UNION_UNSUPPORTED',
    );
  });

  it('executes sameAs/differentFrom groups, assertions, property closure and individual type checks', () => {
    // Domain/range/inverse/symmetry/transitivity/chains infer types and edges.
    const normalized = normalizeOntologyDocument(
      turtleDocument(
        `ex:a a owl:Class . ex:b a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:domain ex:a ; rdfs:range ex:b .
ex:inv a owl:ObjectProperty ; owl:inverseOf ex:p .
ex:sym a owl:ObjectProperty ; a owl:SymmetricProperty .
ex:trans a owl:ObjectProperty ; a owl:TransitiveProperty .
ex:chain1 a owl:ObjectProperty . ex:chain2 a owl:ObjectProperty . ex:chainSup a owl:ObjectProperty ; owl:propertyChainAxiom ( ex:chain1 ex:chain2 ) .
ex:i a owl:NamedIndividual ; ex:inv ex:j ; ex:sym ex:k ; ex:trans ex:t ; ex:chain1 ex:u .
ex:j a owl:NamedIndividual, ex:a .
ex:k a owl:NamedIndividual .
ex:t a owl:NamedIndividual ; ex:trans ex:w .
ex:u a owl:NamedIndividual ; ex:chain2 ex:v .
ex:v a owl:NamedIndividual .
ex:w a owl:NamedIndividual .
`,
      ),
    );
    expect(normalized.unsatisfiable_classes).toEqual([]);
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:b a owl:Class ; owl:disjointWith ex:a .
ex:i a owl:NamedIndividual, ex:a ; owl:sameAs ex:j .
ex:j a owl:NamedIndividual, ex:b .
`,
        ),
      ),
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:i a owl:NamedIndividual ; owl:sameAs ex:j ; owl:differentFrom ex:j . ex:j a owl:NamedIndividual .`,
        ),
      ),
    );
    // Range/domain type inference catches incompatible asserted classes.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:b a owl:Class ; owl:disjointWith ex:a . ex:p a owl:ObjectProperty ; rdfs:range ex:b . ex:i a owl:NamedIndividual ; ex:p ex:j . ex:j a owl:NamedIndividual, ex:a .`,
        ),
      ),
    );
    // AllDifferent conflicts with asserted sameAs.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:i a owl:NamedIndividual ; owl:sameAs ex:j . ex:j a owl:NamedIndividual . ex:k a owl:NamedIndividual . [] a owl:AllDifferent ; owl:members ( ex:i ex:j ex:k ) .`,
        ),
      ),
    );
    // Inverse property Range/Domain inference and assertion contradiction.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:b a owl:Class ; owl:disjointWith ex:a .
ex:p a owl:ObjectProperty ; rdfs:domain ex:a ; rdfs:range ex:b .
ex:inv a owl:ObjectProperty ; owl:inverseOf ex:p .
ex:j a owl:NamedIndividual, ex:b . ex:i a owl:NamedIndividual ; ex:inv ex:j .`,
        ),
      ),
    );
    // Disjoint property roles and irreflexive/asymmetric self edges.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:p a owl:ObjectProperty ; owl:propertyDisjointWith ex:q . ex:q a owl:ObjectProperty .
ex:i a owl:NamedIndividual ; ex:p ex:j ; ex:q ex:j . ex:j a owl:NamedIndividual .`,
        ),
      ),
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:p a owl:ObjectProperty ; a owl:IrreflexiveProperty . ex:i a owl:NamedIndividual ; ex:p ex:i .`,
        ),
      ),
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:p a owl:ObjectProperty ; a owl:AsymmetricProperty . ex:i a owl:NamedIndividual ; ex:p ex:i .`,
        ),
      ),
    );
    // Empty property role assertions fail closed.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:p a owl:ObjectProperty ; a owl:SymmetricProperty, owl:AsymmetricProperty .
ex:i a owl:NamedIndividual ; ex:p ex:j . ex:j a owl:NamedIndividual .`,
        ),
      ),
    );
  });

  it('executes functional merging, cardinality, oneOf and class keys', () => {
    // Compatible functional targets merge.
    const merged = normalizeOntologyDocument(
      turtleDocument(
        `ex:a a owl:Class . ex:b a owl:Class . ex:c a owl:Class .
ex:p a owl:ObjectProperty, owl:FunctionalProperty ; rdfs:range ex:b .
ex:i a owl:NamedIndividual ; ex:p ex:j, ex:k .
ex:j a owl:NamedIndividual . ex:k a owl:NamedIndividual .
ex:r a owl:ObjectProperty ; a owl:InverseFunctionalProperty .
ex:u a owl:NamedIndividual ; ex:r ex:v . ex:w a owl:NamedIndividual ; ex:r ex:v . ex:v a owl:NamedIndividual .
`,
      ),
    );
    expect(merged.unsatisfiable_classes).toEqual([]);
    // Incompatible functional targets fail.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:b a owl:Class ; owl:disjointWith ex:a .
ex:p a owl:ObjectProperty, owl:FunctionalProperty .
ex:i a owl:NamedIndividual ; ex:p ex:j, ex:k .
ex:j a owl:NamedIndividual, ex:a . ex:k a owl:NamedIndividual, ex:b .`,
        ),
      ),
    );
    // Explicit differentFrom blocks functional merging.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:p a owl:ObjectProperty, owl:FunctionalProperty .
ex:i a owl:NamedIndividual ; ex:p ex:j, ex:k .
ex:j a owl:NamedIndividual ; owl:differentFrom ex:k . ex:k a owl:NamedIndividual .`,
        ),
      ),
    );
    // Qualified/unqualified max cardinality conflicts and merge-under-max-1.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:b a owl:Class ; owl:disjointWith ex:a . ex:c a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:range ex:a .
ex:C a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 2 ] .
ex:i a owl:NamedIndividual, ex:C ; ex:p ex:j, ex:k, ex:l .
ex:j a owl:NamedIndividual, ex:a . ex:k a owl:NamedIndividual, ex:b . ex:l a owl:NamedIndividual, ex:c .`,
        ),
      ),
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:b a owl:Class ; owl:disjointWith ex:a . ex:c a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:range ex:a .
ex:C a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxQualifiedCardinality 1 ; owl:onClass ex:a ] .
ex:i a owl:NamedIndividual, ex:C ; ex:p ex:j, ex:k .
ex:j a owl:NamedIndividual, ex:a . ex:k a owl:NamedIndividual, ex:a ; owl:differentFrom ex:j .`,
        ),
      ),
    );
    // max cardinality 0 with an assertion fails.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:p a owl:ObjectProperty .
ex:C a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 0 ] .
ex:i a owl:NamedIndividual, ex:C ; ex:p ex:j . ex:j a owl:NamedIndividual .`,
        ),
      ),
    );
    // oneOf equivalence types members and rejects an instance incompatible with every member.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:b a owl:Class ; owl:disjointWith ex:a .
ex:eq a owl:Class ; owl:equivalentClass [ owl:oneOf ( ex:j ex:k ) ] .
ex:j a owl:NamedIndividual, ex:a . ex:k a owl:NamedIndividual, ex:a .
ex:i a owl:NamedIndividual, ex:eq, ex:b .`,
        ),
      ),
    );
    // oneOf subclass forcing merge when only one candidate remains.
    const forced = normalizeOntologyDocument(
      turtleDocument(
        `ex:eq a owl:Class ; rdfs:subClassOf [ owl:oneOf ( ex:j ) ] .
ex:j a owl:NamedIndividual . ex:i a owl:NamedIndividual, ex:eq .`,
      ),
    );
    expect(forced.unsatisfiable_classes).toEqual([]);
    // Class keys merge matching instances and fail on declared different.
    const keyDoc = normalizeOntologyDocument(
      turtleDocument(
        `ex:K a owl:Class ; owl:hasKey ( ex:p ex:dp ) .
ex:p a owl:ObjectProperty . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer .
ex:i a owl:NamedIndividual, ex:K ; ex:p ex:v ; ex:dp 1 .
ex:j a owl:NamedIndividual, ex:K ; ex:p ex:v ; ex:dp "1.0"^^xsd:decimal .
ex:v a owl:NamedIndividual .`,
      ),
    );
    expect(keyDoc.unsatisfiable_classes).toEqual([]);
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:K a owl:Class ; owl:hasKey ( ex:p ) .
ex:p a owl:ObjectProperty .
ex:i a owl:NamedIndividual, ex:K ; ex:p ex:v ; owl:differentFrom ex:j .
ex:j a owl:NamedIndividual, ex:K ; ex:p ex:v . ex:v a owl:NamedIndividual .`,
        ),
      ),
    );
    // Disjoint union lowers to equivalence + pairwise disjoint and can make classes unsat.
    const disjointUnion = normalizeOntologyDocument(
      turtleDocument(
        `ex:A a owl:Class . ex:B a owl:Class . ex:C a owl:Class ; owl:disjointUnionOf ( ex:A ex:B ) .`,
      ),
    );
    expect(disjointUnion.disjoint_pairs).toContainEqual(['A', 'B']);
    expect(disjointUnion.equivalences).toContainEqual({
      class_id: 'C',
      expression: { type: 'union', members: ['A', 'B'] },
    });
    expect(
      unsatClasses(
        turtleDocument(
          `ex:A a owl:Class . ex:B a owl:Class . ex:C a owl:Class ; owl:disjointUnionOf ( ex:A ex:B ) .
ex:C owl:disjointWith ex:A ; owl:disjointWith ex:B .`,
        ),
      ),
    ).toContain('C');
  });

  it('executes object/data restrictions, hasValue, existentials and bounds with individuals', () => {
    // Object hasValue adds a property edge, range/domain inference and cardinality conflict.
    const hasValueDoc = normalizeOntologyDocument(
      turtleDocument(
        `ex:a a owl:Class . ex:b a owl:Class . ex:p a owl:ObjectProperty ; rdfs:domain ex:a ; rdfs:range ex:b .
ex:V a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:j ] .
ex:i a owl:NamedIndividual, ex:V . ex:j a owl:NamedIndividual .`,
      ),
    );
    expect(hasValueDoc.unsatisfiable_classes).toEqual([]);
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:b a owl:Class ; owl:disjointWith ex:a .
ex:p a owl:ObjectProperty ; rdfs:range ex:b .
ex:V a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:j ] ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 1 ] .
ex:i a owl:NamedIndividual, ex:V ; ex:p ex:k .
ex:j a owl:NamedIndividual, ex:a . ex:k a owl:NamedIndividual . ex:j owl:differentFrom ex:k .`,
        ),
      ),
    );
    // Class-level hasValue range/universal constraint conflict with declared individual type.
    expect(
      unsatClasses(
        turtleDocument(
          `ex:a a owl:Class . ex:b a owl:Class ; owl:disjointWith ex:a . ex:p a owl:ObjectProperty ; rdfs:range ex:b .
ex:j a owl:NamedIndividual, ex:a .
ex:V a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:j ] .`,
        ),
      ),
    ).toContain('V');

    // Existential restriction success and failures.
    expect(
      unsatClasses(
        turtleDocument(
          `ex:a a owl:Class . ex:b a owl:Class . ex:p a owl:ObjectProperty ; rdfs:range ex:a .
ex:C a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:b ] .
ex:i a owl:NamedIndividual, ex:C .`,
        ),
      ),
    ).toEqual([]);
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:b a owl:Class ; owl:disjointWith ex:a .
ex:p a owl:ObjectProperty, owl:FunctionalProperty ; rdfs:range ex:a .
ex:C a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:b ] .
ex:i a owl:NamedIndividual, ex:C ; ex:p ex:j . ex:j a owl:NamedIndividual, ex:a .`,
        ),
      ),
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:p a owl:ObjectProperty ; a owl:SymmetricProperty, owl:AsymmetricProperty .
ex:C a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:C ] .
ex:i a owl:NamedIndividual, ex:C .`,
        ),
      ),
    );
    // Data restrictions, functional range and qualified minimum vs maximum.
    const dataDoc = normalizeOntologyDocument(
      turtleDocument(
        `ex:a a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:decimal ; a owl:FunctionalProperty .
ex:C a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:someValuesFrom xsd:integer ] .
ex:i a owl:NamedIndividual, ex:C ; ex:dp 2 .`,
      ),
    );
    expect(dataDoc.unsatisfiable_classes).toEqual([]);
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer .
ex:C a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:someValuesFrom xsd:string ] .
ex:i a owl:NamedIndividual, ex:C .`,
        ),
      ),
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:dp a owl:DatatypeProperty, owl:FunctionalProperty ; rdfs:range xsd:integer .
ex:C a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:someValuesFrom xsd:string ] .
ex:i a owl:NamedIndividual, ex:C ; ex:dp "x" .`,
        ),
      ),
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:dp a owl:DatatypeProperty ; rdfs:range xsd:decimal .
ex:C a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minQualifiedCardinality 2 ; owl:onDataRange xsd:integer ] ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxCardinality 2 ] .
ex:i a owl:NamedIndividual, ex:C ; ex:dp 1, "x" .`,
        ),
      ),
    );
    // Numeric value-space: integer satisfies decimal and equal values are one value.
    const numeric = normalizeOntologyDocument(
      turtleDocument(
        `ex:dp a owl:DatatypeProperty, owl:FunctionalProperty ; rdfs:range xsd:decimal .
ex:C a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue 1 ] ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 1 ] .
ex:i a owl:NamedIndividual, ex:C ; ex:dp "1.0"^^xsd:decimal .`,
      ),
    );
    expect(numeric.unsatisfiable_classes).toEqual([]);
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:dp a owl:DatatypeProperty, owl:FunctionalProperty .
ex:i a owl:NamedIndividual ; ex:dp 1, "1.5"^^xsd:decimal .`,
        ),
      ),
    );
    // Reflexive role applies self edges to individuals (domain/range conflict).
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:b a owl:Class ; owl:disjointWith ex:a .
ex:p a owl:ObjectProperty, owl:ReflexiveProperty ; rdfs:range ex:b .
ex:i a owl:NamedIndividual, ex:a .`,
        ),
      ),
    );
    // hasSelf also applies self edge.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:b a owl:Class ; owl:disjointWith ex:a .
ex:p a owl:ObjectProperty ; rdfs:range ex:b .
ex:C a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf true ] .
ex:i a owl:NamedIndividual, ex:C, ex:a .`,
        ),
      ),
    );
  });

  it('executes reverse hasValue equivalences, combined data deficits and conservative existence checks', () => {
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:V a owl:Class ; owl:disjointWith ex:a .
ex:p a owl:ObjectProperty .
ex:V owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:j ] .
ex:j a owl:NamedIndividual . ex:i a owl:NamedIndividual, ex:a ; ex:p ex:j .`,
        ),
      ),
    );
    // Combined disjoint-family data requirements exceed a functional data property.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:dp a owl:DatatypeProperty, owl:FunctionalProperty .
ex:CS a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:someValuesFrom xsd:string ] .
ex:CI a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:someValuesFrom xsd:integer ] .
ex:i a owl:NamedIndividual, ex:CS, ex:CI .`,
        ),
      ),
    );
    // Existing mergeable property values leave room for an existential witness;
    // the bounded reasoner must not reject this satisfiable constellation.
    const conservative = normalizeOntologyDocument(
      turtleDocument(
        `ex:a a owl:Class . ex:E a owl:Class . ex:D a owl:Class ; owl:disjointWith ex:E .
ex:p a owl:ObjectProperty ; rdfs:range ex:a .
ex:C a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:D ], [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 2 ] .
ex:i a owl:NamedIndividual, ex:C ; ex:p ex:j1, ex:j2 .
ex:j1 a owl:NamedIndividual, ex:E . ex:j2 a owl:NamedIndividual, ex:E .`,
      ),
    );
    expect(conservative.unsatisfiable_classes).toEqual([]);
    // Nested oneOf/objectHasValue expressions compile and round-trip.
    const nested = turtleDocument(
      `ex:a a owl:Class . ex:i a owl:NamedIndividual . ex:p a owl:ObjectProperty .
ex:N a owl:Class ; rdfs:subClassOf [ owl:unionOf ( ex:a [ owl:oneOf ( ex:i ) ] ) ] ; rdfs:subClassOf [ owl:intersectionOf ( ex:a [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:i ] ) ] .`,
    );
    const written = serializeOwlOntologyTurtle(nested);
    const reparsed = parseOwlOntologyTurtle(written, {
      reasoning_profile: 'signet-owl-profile-v12',
    });
    expect(
      normalizedOntologySemanticSignature(ontologyDocumentFromProjected(reparsed, 'skill_area')),
    ).toBe(normalizedOntologySemanticSignature(nested));
  });

  it('executes reverse equivalences, class-level oneOf, qualified hasValue and batched merges', () => {
    // Reverse dataHasValue equivalence.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:C a owl:Class ; owl:disjointWith ex:a .
ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer .
ex:C owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue 1 ] .
ex:i a owl:NamedIndividual, ex:a ; ex:dp 1 .`,
        ),
      ),
    );
    // Reverse existential equivalence.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:T a owl:Class . ex:C a owl:Class ; owl:disjointWith ex:a .
ex:p a owl:ObjectProperty ; rdfs:range ex:T .
ex:C owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:T ] .
ex:i a owl:NamedIndividual, ex:a ; ex:p ex:j . ex:j a owl:NamedIndividual, ex:T .`,
        ),
      ),
    );
    // Reverse hasSelf and min-cardinality equivalences.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:C a owl:Class ; owl:disjointWith ex:a . ex:p a owl:ObjectProperty .
ex:C owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf true ] .
ex:i a owl:NamedIndividual, ex:a ; ex:p ex:i .`,
        ),
      ),
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:C a owl:Class ; owl:disjointWith ex:a . ex:p a owl:ObjectProperty .
ex:C owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality 1 ] .
ex:i a owl:NamedIndividual, ex:a ; ex:p ex:j . ex:j a owl:NamedIndividual .`,
        ),
      ),
    );
    // Reverse data restriction and minimum data cardinality equivalences.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:C a owl:Class ; owl:disjointWith ex:a .
ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer .
ex:C owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:dp ; owl:someValuesFrom xsd:integer ] .
ex:i a owl:NamedIndividual, ex:a ; ex:dp 1 .`,
        ),
      ),
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:a a owl:Class . ex:C a owl:Class ; owl:disjointWith ex:a .
ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer .
ex:C owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 1 ] .
ex:i a owl:NamedIndividual, ex:a ; ex:dp 1 .`,
        ),
      ),
    );

    // oneOf possible-singleton merge narrows to the only compatible member.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:C a owl:Class ; owl:equivalentClass [ owl:oneOf ( ex:i ex:k ) ] .
ex:p a owl:ObjectProperty, owl:FunctionalProperty .
ex:i a owl:NamedIndividual, ex:C . ex:k a owl:NamedIndividual, ex:C .
ex:j a owl:NamedIndividual, ex:C ; owl:differentFrom ex:k .
ex:i ex:p ex:v1 . ex:j ex:p ex:v2 .
ex:v1 a owl:NamedIndividual ; owl:differentFrom ex:v2 . ex:v2 a owl:NamedIndividual .`,
        ),
      ),
    );

    // Class-level oneOf subsumption and enumeration-intersection unsatisfiability.
    expect(
      unsatClasses(
        turtleDocument(
          `ex:j a owl:NamedIndividual . ex:C a owl:Class ; owl:equivalentClass [ owl:oneOf ( ex:j ) ] .
ex:D a owl:Class ; rdfs:subClassOf [ owl:oneOf ( ex:j ) ] ; owl:disjointWith ex:C .`,
        ),
      ),
    ).toContain('D');
    expect(
      unsatClasses(
        turtleDocument(
          `ex:j a owl:NamedIndividual . ex:k a owl:NamedIndividual ; owl:differentFrom ex:j .
ex:D a owl:Class ; rdfs:subClassOf [ owl:oneOf ( ex:j ) ] ; rdfs:subClassOf [ owl:oneOf ( ex:k ) ] .`,
        ),
      ),
    ).toContain('D');

    // Class-level hasValue includes qualified maxima and inferred target types.
    expect(
      unsatClasses(
        turtleDocument(
          `ex:A a owl:Class . ex:p a owl:ObjectProperty .
ex:C a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:j ] ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:k ] ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxQualifiedCardinality 1 ; owl:onClass ex:A ] .
ex:j a owl:NamedIndividual, ex:A ; owl:differentFrom ex:k . ex:k a owl:NamedIndividual, ex:A .`,
        ),
      ),
    ).toContain('C');
    expect(
      unsatClasses(
        turtleDocument(
          `ex:A a owl:Class . ex:B a owl:Class ; owl:disjointWith ex:A .
ex:p a owl:ObjectProperty ; rdfs:range ex:A .
ex:q a owl:ObjectProperty ; rdfs:domain ex:B .
ex:j a owl:NamedIndividual ; ex:q ex:k . ex:k a owl:NamedIndividual .
ex:V a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:j ] .`,
        ),
      ),
    ).toContain('V');

    // Batched key/functional merges above the old 64-round ceiling.
    const keyLines = Array.from(
      { length: 70 },
      (_, index) => `ex:i${index} a owl:NamedIndividual, ex:K ; ex:p ex:v .`,
    ).join('\n');
    const keyNormalized = normalizeOntologyDocument(
      turtleDocument(
        `ex:K a owl:Class ; owl:hasKey ( ex:p ) . ex:p a owl:ObjectProperty . ex:v a owl:NamedIndividual .\n${keyLines}`,
      ),
    );
    expect(keyNormalized.unsatisfiable_classes).toEqual([]);
    const functionalTargets = Array.from(
      { length: 70 },
      (_, index) => `ex:t${index} a owl:NamedIndividual .`,
    ).join('\n');
    const functionalEdges = Array.from(
      { length: 70 },
      (_, index) => `ex:t${index}`,
    ).join(' , ');
    const functionalNormalized = normalizeOntologyDocument(
      turtleDocument(
        `ex:Thing a owl:Class . ex:p a owl:ObjectProperty, owl:FunctionalProperty . ex:i a owl:NamedIndividual ; ex:p ${functionalEdges} .\n${functionalTargets}`,
      ),
    );
    expect(functionalNormalized.unsatisfiable_classes).toEqual([]);
  });

  it('rejects collisions, legacy v1 v12 fields, surrogates and merge caps', () => {
    // Legacy JSON v1 (explicit or absent profile) rejects all v12 fields.
    for (const profile of [undefined, 'signet-owl-profile-v1'] as const) {
      for (const field of [
        { individuals: [] },
        { individual_same_as: [] },
        { individual_different_from: [] },
        { object_property_assertions: [] },
        { data_property_assertions: [] },
        { class_keys: [] },
        { disjoint_unions: [] },
      ]) {
        expect(() =>
          parseOntologyDocument({
            kind: 'skill_area',
            ...(profile ? { reasoning_profile: profile } : {}),
            concepts: [{ id: 'a' }],
            disjoint: [],
            ...field,
          }),
        ).toThrow(/requires reasoning_profile/);
      }
    }

    // Local/imported individual id collisions and imported id ambiguity.
    expectOwlError(
      () =>
        parseOwlOntologyTurtle(
          PREFIX +
            `ex:a a owl:Class . ex:i a owl:NamedIndividual . ex:p a owl:ObjectProperty . ex:r a owl:NamedIndividual ; ex:p ex:i, <urn:example:v12:imp:ext> .`,
          {
            reasoning_profile: 'signet-owl-profile-v12',
            imported_individual_iris: new Map([['urn:example:v12:imp:ext', 'i']]),
          },
        ),
      'OWL_IMPORT_IRI_CONFLICT',
    );
    expectOwlError(
      () =>
        parseOwlOntologyTurtle(
          PREFIX + `ex:a a owl:Class . ex:i a owl:NamedIndividual .`,
          {
            reasoning_profile: 'signet-owl-profile-v12',
            imported_individual_iris: new Map([
              ['urn:example:one:i', 'i'],
              ['urn:example:two:i', 'i'],
            ]),
          },
        ),
      'OWL_IMPORT_IRI_CONFLICT',
    );
    const firstDoc = turtleDocument(
      `ex:a a owl:Class . ex:i a owl:NamedIndividual .`,
    );
    const secondDoc = ontologyDocumentFromProjected(
      parseOwlOntologyTurtle(
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:example:other:> .
ex:ontology a owl:Ontology . ex:a a owl:Class . ex:i a owl:NamedIndividual .`,
        { reasoning_profile: 'signet-owl-profile-v12' },
      ),
      'skill_area',
    );
    expect(() =>
      mergeImportedOntologyDocuments({
        root: firstDoc,
        imported: [secondDoc],
        direct_imports: [{ ontology_version: 'other', sha256: 'b'.repeat(64) }],
      }),
    ).toThrow(/conflicting IRIs/);

    // Unpaired surrogate individual/concept/property ids fail closed.
    const surrogate = String.fromCharCode(0xd800);
    expect(() =>
      parseOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        concepts: [{ id: 'a' }],
        disjoint: [],
        individuals: [{ id: surrogate }],
      }),
    ).toThrow();
    expect(() =>
      parseOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        concepts: [{ id: surrogate }],
        disjoint: [],
      }),
    ).toThrow();
    expect(() =>
      normalizeOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        concepts: [{ id: 'a' }],
        disjoint: [],
        properties: [{ id: surrogate }],
      }),
    ).toThrow();

    // Import merge rejects same individual id mapped to different IRIs.
    expect(() =>
      mergeImportedOntologyDocuments({
        root: {
          kind: 'skill_area',
          reasoning_profile: 'signet-owl-profile-v12',
          concepts: [{ id: 'a' }],
          disjoint: [],
          individuals: [{ id: 'x' }],
          individual_iri_by_id: { x: 'urn:example:one:x' },
        },
        imported: [
          {
            kind: 'skill_area',
            reasoning_profile: 'signet-owl-profile-v12',
            concepts: [{ id: 'a' }],
            disjoint: [],
            individuals: [{ id: 'x' }],
            individual_iri_by_id: { x: 'urn:example:two:x' },
          },
        ],
        direct_imports: [{ ontology_version: 'other', sha256: 'c'.repeat(64) }],
      }),
    ).toThrow(/conflicting IRIs/);

    // Merge and normalization enforce individual pair caps.
    const pairDocs = [0, 1, 2].map((batch) => {
      const prefix = ['a', 'b', 'c'][batch]!;
      const pairs: Array<[string, string]> = [];
      outer: for (let left = 0; left < 170; left += 1) {
        for (let right = left + 1; right < 170; right += 1) {
          pairs.push([`${prefix}${left}`, `${prefix}${right}`]);
          if (pairs.length === 8192) break outer;
        }
      }
      return {
        kind: 'skill_area' as const,
        reasoning_profile: 'signet-owl-profile-v12' as const,
        concepts: [{ id: 'a' }],
        disjoint: [],
        individuals: Array.from({ length: 170 }, (_, index) => ({
          id: `${prefix}${index}`,
        })),
        individual_different_from: pairs,
      };
    });
    expect(() =>
      mergeImportedOntologyDocuments({
        root: pairDocs[0]!,
        imported: [pairDocs[1]!, pairDocs[2]!],
        direct_imports: [{ ontology_version: 'other', sha256: 'd'.repeat(64) }],
      }),
    ).toThrow(/differentFrom pair limit/);
    const overLimitPairs: Array<[string, string]> = [];
    outerPairs: for (let left = 0; left < 200; left += 1) {
      for (let right = 0; right < 200; right += 1) {
        overLimitPairs.push([`i${left}`, `j${right}`]);
        if (overLimitPairs.length === 8193) break outerPairs;
      }
    }
    expect(() =>
      normalizeOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        concepts: [{ id: 'a' }],
        disjoint: [],
        individuals: [
          ...Array.from({ length: 200 }, (_, index) => ({ id: `i${index}` })),
          ...Array.from({ length: 200 }, (_, index) => ({ id: `j${index}` })),
        ],
        individual_different_from: overLimitPairs,
      }),
    ).toThrow(/individual_different_from exceeds the limit/);

    // Parser consistency: 257 distinct disjointUnionOf axioms fail the axiom
    // cap; repeated AllDifferent is deduplicated before the pair cap.
    const disjointUnionClasses = Array.from(
      { length: 257 },
      (_, index) => `ex:C${index} a owl:Class ; owl:disjointUnionOf ( ex:A ex:B ) .`,
    ).join('\n');
    expectOwlError(
      () => turtleDocument(`ex:A a owl:Class . ex:B a owl:Class .\n${disjointUnionClasses}`),
      'OWL_LIMIT_EXCEEDED',
    );
    const allDifferentMembers = Array.from(
      { length: 128 },
      (_, index) => `ex:m${index} a owl:NamedIndividual .`,
    ).join('\n');
    const allDifferentList = Array.from(
      { length: 128 },
      (_, index) => `ex:m${index}`,
    ).join(' ');
    const repeatedAllDifferent = parseOwlOntologyTurtle(
      PREFIX +
        `ex:a a owl:Class .\n${allDifferentMembers}\n[] a owl:AllDifferent ; owl:members ( ${allDifferentList} ) .\n[] a owl:AllDifferent ; owl:members ( ${allDifferentList} ) .`,
      { reasoning_profile: 'signet-owl-profile-v12' },
    );
    expect(repeatedAllDifferent.individual_different_from?.length).toBe(
      (128 * 127) / 2,
    );
    const heavyConcepts = Array.from({ length: 64 }, (_, index) => ({
      id: `c${index}`,
      ...(index > 0 ? { parents: [`c${index - 1}`] } : {}),
    }));
    const heavyProperties = Array.from({ length: 64 }, (_, index) => ({
      id: `p${index}`,
      kind: 'data' as const,
      range: [`${XSD}integer`],
    }));
    const heavySubclassExpressions = Array.from({ length: 64 }, (_, index) => ({
      class_id: 'c63',
      expression: {
        type: 'dataCardinality' as const,
        property: `p${index}`,
        kind: 'max' as const,
        value: 1,
      },
    }));
    const modest = normalizeOntologyDocument({
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v12',
      concepts: heavyConcepts,
      disjoint: [],
      properties: heavyProperties,
      individuals: Array.from({ length: 300 }, (_, index) => ({
        id: `i${index}`,
        types: ['c63'],
      })),
      subclass_expressions: heavySubclassExpressions,
    });
    expect(modest.unsatisfiable_classes).toEqual([]);
    // Materialized transitive edges exceeding ONTOLOGY_MAX_INDIVIDUAL_EDGES
    // still fail closed with the reasoning budget error.
    const transitiveIndividuals = Array.from({ length: 150 }, (_, index) => ({
      id: `t${index}`,
    }));
    const transitiveAssertions = Array.from({ length: 149 }, (_, index) => ({
      subject: `t${index}`,
      property: 'next',
      object: `t${index + 1}`,
    }));
    expect(() =>
      normalizeOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        concepts: [{ id: 'a' }],
        disjoint: [],
        properties: [{ id: 'next', characteristics: ['transitive'] }],
        individuals: transitiveIndividuals,
        object_property_assertions: transitiveAssertions,
      }),
    ).toThrow(/OWL_REASONING_BUDGET_EXCEEDED/);
    // Cardinality expansion is cached once per original axiom rather than
    // re-expanded and re-charged per descendant class.
    const expansionTargets = Array.from({ length: 100 }, (_, index) => `T${index}`);
    const expansionConcepts = expansionTargets.map((id, index) => ({
      id,
      ...(index > 0 ? { parents: [`T${index - 1}`] } : {}),
    }));
    expansionConcepts.push({ id: 'D' });
    for (let index = 0; index < 50; index += 1) {
      expansionConcepts.push({ id: `S${index}`, parents: ['D'] });
    }
    const expansionProperties: Array<{ id: string; super_properties?: string[] }> = [
      { id: 'P0' },
    ];
    for (let index = 0; index < 300; index += 1) {
      expansionProperties.push({
        id: `Q${index}`,
        super_properties: ['P0'],
      });
    }
    const expansionExprs = expansionTargets.map((target) => ({
      class_id: 'D',
      expression: {
        type: 'cardinality' as const,
        property: 'P0',
        kind: 'exact' as const,
        value: 1,
        target,
      },
    }));
    const expansionNormalized = normalizeOntologyDocument({
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v12',
      concepts: expansionConcepts,
      disjoint: [],
      properties: expansionProperties,
      subclass_expressions: expansionExprs,
      individuals: [{ id: 'i', types: ['S0'] }],
    });
    expect(expansionNormalized.unsatisfiable_classes).toEqual([]);
    // The same inheritance cache applies to data cardinality facts.
    const dataExpansionConcepts: Array<{ id: string; parents?: string[] }> = [
      { id: 'D' },
    ];
    for (let index = 0; index < 100; index += 1) {
      dataExpansionConcepts.push({ id: `SD${index}`, parents: ['D'] });
    }
    const dataExpansionProperties: Array<{
      id: string;
      kind?: 'data';
      super_properties?: string[];
    }> = [{ id: 'DP0', kind: 'data' }];
    for (let index = 0; index < 300; index += 1) {
      dataExpansionProperties.push({
        id: `DQ${index}`,
        kind: 'data',
        super_properties: ['DP0'],
      });
    }
    const dataExpansionExprs = Array.from({ length: 20 }, (_, index) => ({
      class_id: 'D',
      expression: {
        type: 'dataCardinality' as const,
        property: 'DP0',
        kind: 'max' as const,
        value: index + 1,
      },
    }));
    const dataExpansionNormalized = normalizeOntologyDocument({
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v12',
      concepts: dataExpansionConcepts,
      disjoint: [],
      properties: dataExpansionProperties,
      subclass_expressions: dataExpansionExprs,
      individuals: [{ id: 'di', types: ['SD0'] }],
    });
    expect(dataExpansionNormalized.unsatisfiable_classes).toEqual([]);
    // Universal-target expansion is shared across individuals with the same
    // type closure rather than recomputed and re-charged per individual.
    const universalConcepts: Array<{ id: string; parents?: string[] }> = Array.from(
      { length: 100 },
      (_, index) => ({
        id: `UT${index}`,
        ...(index > 0 ? { parents: [`UT${index - 1}`] } : {}),
      }),
    );
    universalConcepts.push({ id: 'UD' });
    for (let index = 0; index < 70; index += 1) {
      universalConcepts.push({ id: `UU${index}`, parents: ['UD'] });
    }
    const universalProperties: Array<{ id: string; super_properties?: string[] }> = [
      { id: 'UP0' },
    ];
    for (let index = 0; index < 300; index += 1) {
      universalProperties.push({
        id: `UQ${index}`,
        super_properties: ['UP0'],
      });
    }
    const universalExprs = [
      ...Array.from({ length: 100 }, (_, index) => ({
        class_id: 'UD',
        expression: {
          type: 'restriction' as const,
          property: 'UP0',
          quantifier: 'all' as const,
          target: `UT${index}`,
        },
      })),
      {
        class_id: 'UD',
        expression: {
          type: 'cardinality' as const,
          property: 'UP0',
          kind: 'max' as const,
          value: 1,
        },
      },
    ];
    const universalNormalized = normalizeOntologyDocument({
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v12',
      concepts: universalConcepts,
      disjoint: [],
      properties: universalProperties,
      subclass_expressions: universalExprs,
      individuals: Array.from({ length: 70 }, (_, index) => ({
        id: `ui${index}`,
        types: [`UU${index}`],
      })),
    });
    expect(universalNormalized.unsatisfiable_classes).toEqual([]);
    // Inherited object someValuesFrom expansion is cached and deduplicated.
    const someSuperProperties = Array.from({ length: 450 }, (_, index) => `SS${index}`);
    const someProperties: Array<{
      id: string;
      super_properties?: string[];
    }> = [
      { id: 'SP0', super_properties: someSuperProperties },
      ...someSuperProperties.map((id) => ({ id })),
    ];
    const someConcepts: Array<{ id: string; parents?: string[] }> = [
      ...Array.from({ length: 20 }, (_, index) => ({ id: `ST${index}` })),
      { id: 'SD' },
      ...Array.from({ length: 80 }, (_, index) => ({
        id: `SC${index}`,
        parents: ['SD'],
      })),
    ];
    const someExprs = Array.from({ length: 20 }, (_, index) => ({
      class_id: 'SD',
      expression: {
        type: 'restriction' as const,
        property: 'SP0',
        quantifier: 'some' as const,
        target: `ST${index}`,
      },
    }));
    const someNormalized = normalizeOntologyDocument({
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v12',
      concepts: someConcepts,
      disjoint: [],
      properties: someProperties,
      subclass_expressions: someExprs,
      individuals: [{ id: 'si', types: ['SC0'] }],
    });
    expect(someNormalized.unsatisfiable_classes).toEqual([]);
    // Inherited data universal restrictions across many subproperties are
    // shared and counted without per-entry propagation charging.
    const dataSuperIds = Array.from({ length: 5 }, (_, index) => `DP${index}`);
    const dataRestrictionProperties: Array<{
      id: string;
      kind: 'data';
      super_properties?: string[];
    }> = [
      ...dataSuperIds.map((id) => ({ id, kind: 'data' as const })),
      ...Array.from({ length: 400 }, (_, index) => ({
        id: `DQ${index}`,
        kind: 'data' as const,
        super_properties: dataSuperIds,
      })),
    ];
    const dataRestrictionConcepts: Array<{ id: string; parents?: string[] }> = [
      { id: 'DRD' },
      ...Array.from({ length: 80 }, (_, index) => ({
        id: `DRS${index}`,
        parents: ['DRD'],
      })),
    ];
    const dataRestrictionDatatypes = [
      `${XSD}string`,
      `${XSD}boolean`,
      `${XSD}integer`,
      `${XSD}decimal`,
    ];
    const dataRestrictionExprs = dataSuperIds.flatMap((property) =>
      dataRestrictionDatatypes.map((datatype) => ({
        class_id: 'DRD',
        expression: {
          type: 'dataRestriction' as const,
          property,
          quantifier: 'all' as const,
          datatype,
        },
      })),
    );
    const dataRestrictionNormalized = normalizeOntologyDocument({
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v12',
      concepts: dataRestrictionConcepts,
      disjoint: [],
      properties: dataRestrictionProperties,
      subclass_expressions: dataRestrictionExprs,
      individuals: [{ id: 'dri', types: ['DRS0'] }],
    });
    expect(dataRestrictionNormalized.unsatisfiable_classes).toEqual([]);
    // Control characters in concept ids are rejected consistently with
    // property/individual ids (and cannot alias cache keys).
    expect(() =>
      parseOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        concepts: [{ id: 'a\u0000b' }],
        disjoint: [],
      }),
    ).toThrow();
    expect(() =>
      normalizeOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        concepts: [{ id: 'a\u0000b' }],
        disjoint: [],
      }),
    ).toThrow();
  });

  it('caches qualified-cardinality existential propagation across descendants', () => {
    const superProperties = Array.from({ length: 450 }, (_, index) => `QS${index}`);
    const properties: Array<{ id: string; super_properties?: string[] }> = [
      { id: 'QP0', super_properties: superProperties },
      ...superProperties.map((id) => ({ id })),
    ];
    const targets = Array.from({ length: 20 }, (_, index) => `QT${index}`);
    const concepts: Array<{ id: string; parents?: string[] }> = [
      ...targets.map((id) => ({ id })),
      { id: 'QD' },
      ...Array.from({ length: 80 }, (_, index) => ({
        id: `QC${index}`,
        parents: ['QD'],
      })),
    ];
    const exprs = targets.map((target) => ({
      class_id: 'QD',
      expression: {
        type: 'cardinality' as const,
        property: 'QP0',
        kind: 'exact' as const,
        value: 1,
        target,
      },
    }));
    const normalized = normalizeOntologyDocument({
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v12',
      concepts,
      disjoint: [],
      properties,
      subclass_expressions: exprs,
      individuals: [{ id: 'qi', types: ['QC0'] }],
    });
    expect(normalized.unsatisfiable_classes).toEqual([]);
  });

  it('handles open-world oneOf/min-cardinality/exact semantics and inferred hasValue types', () => {
    // Non-different oneOf enumerations may denote the same individual.
    const oneOfCompatible = normalizeOntologyDocument(
      turtleDocument(
        `ex:j a owl:NamedIndividual . ex:k a owl:NamedIndividual .
ex:D a owl:Class ;
  rdfs:subClassOf [ owl:oneOf ( ex:j ) ] ;
  rdfs:subClassOf [ owl:oneOf ( ex:k ) ] .`,
      ),
    );
    expect(oneOfCompatible.unsatisfiable_classes).toEqual([]);
    const oneOfEquivalenceCompatible = normalizeOntologyDocument(
      turtleDocument(
        `ex:j a owl:NamedIndividual . ex:k a owl:NamedIndividual .
ex:C a owl:Class ;
  owl:equivalentClass [ owl:oneOf ( ex:j ) ] ;
  owl:equivalentClass [ owl:oneOf ( ex:k ) ] .`,
      ),
    );
    expect(oneOfEquivalenceCompatible.unsatisfiable_classes).toEqual([]);
    expect(
      unsatClasses(
        turtleDocument(
          `ex:j a owl:NamedIndividual . ex:k a owl:NamedIndividual ; owl:differentFrom ex:j .
ex:D a owl:Class ;
  rdfs:subClassOf [ owl:oneOf ( ex:j ) ] ;
  rdfs:subClassOf [ owl:oneOf ( ex:k ) ] .`,
        ),
      ),
    ).toContain('D');

    // Min-2 cardinality reverse inference requires forced-distinct values.
    const mergeableTargets = normalizeOntologyDocument(
      turtleDocument(
        `ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality 2 ] ;
  owl:disjointWith ex:D .
ex:D a owl:Class . ex:p a owl:ObjectProperty .
ex:i a owl:NamedIndividual, ex:D ; ex:p ex:j, ex:k .
ex:j a owl:NamedIndividual . ex:k a owl:NamedIndividual .`,
      ),
    );
    expect(mergeableTargets.unsatisfiable_classes).toEqual([]);
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality 2 ] ;
  owl:disjointWith ex:D .
ex:D a owl:Class . ex:p a owl:ObjectProperty .
ex:i a owl:NamedIndividual, ex:D ; ex:p ex:j, ex:k .
ex:j a owl:NamedIndividual . ex:k a owl:NamedIndividual ; owl:differentFrom ex:j .`,
        ),
      ),
    );
    const qualifiedMergeable = normalizeOntologyDocument(
      turtleDocument(
        `ex:A a owl:Class .
ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:minQualifiedCardinality 2 ; owl:onClass ex:A ] ;
  owl:disjointWith ex:D .
ex:D a owl:Class . ex:p a owl:ObjectProperty .
ex:i a owl:NamedIndividual, ex:D ; ex:p ex:j, ex:k .
ex:j a owl:NamedIndividual, ex:A . ex:k a owl:NamedIndividual, ex:A .`,
      ),
    );
    expect(qualifiedMergeable.unsatisfiable_classes).toEqual([]);

    // Bare exact equivalence does not impose a global maximum on unrelated
    // individuals under open-world semantics.
    const bareExact = normalizeOntologyDocument(
      turtleDocument(
        `ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:cardinality 1 ] ;
  owl:disjointWith ex:D .
ex:D a owl:Class . ex:p a owl:ObjectProperty .
ex:i a owl:NamedIndividual, ex:D ; ex:p ex:j . ex:j a owl:NamedIndividual .`,
      ),
    );
    expect(bareExact.unsatisfiable_classes).toEqual([]);
    // With a known upper bound (functional/max), exact-1 reverse inference is sound.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:cardinality 1 ] ;
  owl:disjointWith ex:D .
ex:D a owl:Class . ex:p a owl:ObjectProperty, owl:FunctionalProperty .
ex:i a owl:NamedIndividual, ex:D ; ex:p ex:j . ex:j a owl:NamedIndividual .`,
        ),
      ),
    );
    const bareDataExact = normalizeOntologyDocument(
      turtleDocument(
        `ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:dp ; owl:qualifiedCardinality 1 ; owl:onDataRange xsd:integer ] ;
  owl:disjointWith ex:D .
ex:D a owl:Class . ex:dp a owl:DatatypeProperty .
ex:i a owl:NamedIndividual, ex:D ; ex:dp 1 .`,
      ),
    );
    expect(bareDataExact.unsatisfiable_classes).toEqual([]);
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:dp ; owl:qualifiedCardinality 1 ; owl:onDataRange xsd:integer ] ;
  owl:disjointWith ex:D .
ex:D a owl:Class . ex:dp a owl:DatatypeProperty, owl:FunctionalProperty .
ex:i a owl:NamedIndividual, ex:D ; ex:dp 1 .`,
        ),
      ),
    );

    // Class-level hasValue target types include individual-inferred types
    // from oneOf member typing and reverse hasValue equivalences.
    expect(
      unsatClasses(
        turtleDocument(
          `ex:B a owl:Class . ex:C1 a owl:Class ; owl:equivalentClass [ owl:oneOf ( ex:j ) ] ; owl:disjointWith ex:B .
ex:p a owl:ObjectProperty ; rdfs:range ex:B .
ex:j a owl:NamedIndividual .
ex:V a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:j ] .`,
        ),
      ),
    ).toContain('V');
    expect(
      unsatClasses(
        turtleDocument(
          `ex:B a owl:Class . ex:E a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:i ] ;
  owl:disjointWith ex:B .
ex:p a owl:ObjectProperty . ex:q a owl:ObjectProperty ; rdfs:range ex:B .
ex:j a owl:NamedIndividual ; ex:p ex:i . ex:i a owl:NamedIndividual .
ex:V a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:q ; owl:hasValue ex:j ] .`,
        ),
      ),
    ).toContain('V');
  });

  it('handles cross-property universals, late class propagation, inferred oneOf and min/max reverse semantics', () => {
    // Data universal on a superproperty constrains subproperty existential and
    // qualified-min restrictions with no asserted facts.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:P a owl:DatatypeProperty .
ex:Q a owl:DatatypeProperty ; rdfs:subPropertyOf ex:P .
ex:C1 a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:Q ; owl:someValuesFrom xsd:integer ] .
ex:C2 a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:P ; owl:allValuesFrom xsd:string ] .
ex:i a owl:NamedIndividual, ex:C1, ex:C2 .`,
        ),
      ),
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:P a owl:DatatypeProperty .
ex:Q a owl:DatatypeProperty ; rdfs:subPropertyOf ex:P .
ex:C1 a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:Q ; owl:minQualifiedCardinality 1 ; owl:onDataRange xsd:integer ] .
ex:C2 a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:P ; owl:allValuesFrom xsd:string ] .
ex:i a owl:NamedIndividual, ex:C1, ex:C2 .`,
        ),
      ),
    );

    // Unqualified data exact does not use a datatype-qualified max as a total
    // maximum; qualified exact can use a qualified max for the same datatype.
    const qualifiedMaxAccepted = normalizeOntologyDocument(
      turtleDocument(
        `ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:dp ; owl:cardinality 2 ] ; owl:disjointWith ex:D .
ex:D a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 1 ; owl:onDataRange xsd:integer ] .
ex:dp a owl:DatatypeProperty .
ex:i a owl:NamedIndividual, ex:D ; ex:dp 1, "a" .`,
      ),
    );
    expect(qualifiedMaxAccepted.unsatisfiable_classes).toEqual([]);
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:dp ; owl:qualifiedCardinality 1 ; owl:onDataRange xsd:integer ] ; owl:disjointWith ex:D .
ex:D a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 1 ; owl:onDataRange xsd:integer ] .
ex:dp a owl:DatatypeProperty .
ex:i a owl:NamedIndividual, ex:D ; ex:dp 1 .`,
        ),
      ),
    );

    // Late-unsatisfiable classes propagate to dependent hasValue classes and
    // to classes/individuals whose existential targets become unsatisfiable.
    const lateOrdering = normalizeOntologyDocument(
      turtleDocument(
        `ex:B a owl:Class . ex:C1 a owl:Class ; owl:equivalentClass [ owl:oneOf ( ex:j ) ] ; owl:disjointWith ex:B .
ex:j a owl:NamedIndividual . ex:k a owl:NamedIndividual .
ex:p a owl:ObjectProperty ; rdfs:range ex:B .
ex:C a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:j ] .
ex:q a owl:ObjectProperty ; rdfs:range ex:C .
ex:A a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:q ; owl:hasValue ex:k ] .`,
      ),
    );
    expect(lateOrdering.unsatisfiable_classes).toEqual(['A', 'C']);
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:B a owl:Class . ex:C1 a owl:Class ; owl:equivalentClass [ owl:oneOf ( ex:j ) ] ; owl:disjointWith ex:B .
ex:j a owl:NamedIndividual . ex:k a owl:NamedIndividual .
ex:p a owl:ObjectProperty ; rdfs:range ex:B .
ex:C a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:j ] .
ex:q a owl:ObjectProperty .
ex:E a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:q ; owl:someValuesFrom ex:C ] .
ex:i a owl:NamedIndividual, ex:E .`,
        ),
      ),
    );

    // oneOf compatibility CSP uses final individual-inferred types.
    expect(
      unsatClasses(
        turtleDocument(
          `ex:B a owl:Class .
ex:C1 a owl:Class ; owl:equivalentClass [ owl:oneOf ( ex:j ) ] ; owl:disjointWith ex:B .
ex:j a owl:NamedIndividual . ex:k a owl:NamedIndividual, ex:B .
ex:D a owl:Class ; rdfs:subClassOf [ owl:oneOf ( ex:j ) ] ; rdfs:subClassOf [ owl:oneOf ( ex:k ) ] .`,
        ),
      ),
    ).toContain('D');

    // minCardinality 0 equivalence denotes the top class; max-cardinality
    // reverse inference is sound when an independent upper bound is known.
    expect(
      unsatClasses(
        turtleDocument(
          `ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality 0 ] ; owl:disjointWith ex:D .
ex:D a owl:Class . ex:p a owl:ObjectProperty .`,
        ),
      ),
    ).toContain('D');
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality 0 ] ; owl:disjointWith ex:D .
ex:D a owl:Class . ex:p a owl:ObjectProperty . ex:i a owl:NamedIndividual, ex:D .`,
        ),
      ),
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 0 ] ; owl:disjointWith ex:D .
ex:D a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 0 ] .
ex:p a owl:ObjectProperty . ex:i a owl:NamedIndividual, ex:D .`,
        ),
      ),
    );
    const maxReverseAccepted = normalizeOntologyDocument(
      turtleDocument(
        `ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 0 ] ; owl:disjointWith ex:D .
ex:D a owl:Class . ex:p a owl:ObjectProperty . ex:i a owl:NamedIndividual, ex:D ; ex:p ex:j . ex:j a owl:NamedIndividual .`,
      ),
    );
    expect(maxReverseAccepted.unsatisfiable_classes).toEqual([]);

    // Superproperty max bounds apply to subproperties, and universal ranges
    // combine with qualified maxima to bound total values.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:p a owl:ObjectProperty .
ex:q a owl:ObjectProperty ; rdfs:subPropertyOf ex:p .
ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:q ; owl:maxCardinality 0 ] ; owl:disjointWith ex:D .
ex:D a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 0 ] .
ex:i a owl:NamedIndividual, ex:D .`,
        ),
      ),
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:p a owl:DatatypeProperty .
ex:q a owl:DatatypeProperty ; rdfs:subPropertyOf ex:p .
ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:q ; owl:cardinality 0 ] ; owl:disjointWith ex:D .
ex:D a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 0 ] .
ex:i a owl:NamedIndividual, ex:D .`,
        ),
      ),
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:p a owl:ObjectProperty .
ex:q a owl:ObjectProperty ; rdfs:subPropertyOf ex:p .
ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:q ; owl:maxCardinality 2 ] ; owl:disjointWith ex:D .
ex:D a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 1 ] .
ex:i a owl:NamedIndividual, ex:D .`,
        ),
      ),
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:T a owl:Class . ex:p a owl:ObjectProperty .
ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 1 ] ; owl:disjointWith ex:D .
ex:D a owl:Class ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:allValuesFrom ex:T ] ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxQualifiedCardinality 1 ; owl:onClass ex:T ] .
ex:i a owl:NamedIndividual, ex:D .`,
        ),
      ),
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:P a owl:DatatypeProperty .
ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:P ; owl:maxCardinality 1 ] ; owl:disjointWith ex:D .
ex:D a owl:Class ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:P ; owl:allValuesFrom xsd:integer ] ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:P ; owl:maxQualifiedCardinality 1 ; owl:onDataRange xsd:integer ] .
ex:i a owl:NamedIndividual, ex:D .`,
        ),
      ),
    );

    // Late enumeration/hasValue checks use final forced-merge groups and
    // propagated differentFrom relationships.
    const mergedOneOf = normalizeOntologyDocument(
      turtleDocument(
        `ex:f a owl:ObjectProperty, owl:FunctionalProperty .
ex:s a owl:NamedIndividual ; ex:f ex:j1, ex:j2 .
ex:j1 a owl:NamedIndividual ; owl:differentFrom ex:k .
ex:j2 a owl:NamedIndividual .
ex:k a owl:NamedIndividual .
ex:D a owl:Class ; rdfs:subClassOf [ owl:oneOf ( ex:j2 ) ] ; rdfs:subClassOf [ owl:oneOf ( ex:k ) ] .`,
      ),
    );
    expect(mergedOneOf.unsatisfiable_classes).toContain('D');
    const mergedHasValue = normalizeOntologyDocument(
      turtleDocument(
        `ex:f a owl:ObjectProperty, owl:FunctionalProperty .
ex:s a owl:NamedIndividual ; ex:f ex:j1, ex:j2 .
ex:j1 a owl:NamedIndividual ; owl:differentFrom ex:k .
ex:j2 a owl:NamedIndividual .
ex:k a owl:NamedIndividual .
ex:p a owl:ObjectProperty .
ex:A a owl:Class ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:j2 ] ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:k ] ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 1 ] .`,
      ),
    );
    expect(mergedHasValue.unsatisfiable_classes).toContain('A');
    const cachedReasonDocument = normalizeOntologyDocument(
      turtleDocument(
        `ex:p a owl:ObjectProperty .
ex:A a owl:Class ; rdfs:subClassOf ex:D .
ex:B a owl:Class ; rdfs:subClassOf ex:D .
ex:D a owl:Class ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minQualifiedCardinality 2 ; owl:onClass ex:A ] ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxQualifiedCardinality 1 ; owl:onClass ex:A ] .`,
      ),
    );
    expect(cachedReasonDocument.unsatisfiable_classes).toEqual(['A', 'B', 'D']);
    expect(cachedReasonDocument.unsatisfiable_reasons.B).toContain('class B');
    expect(cachedReasonDocument.unsatisfiable_reasons.B).toContain('and class A');
    expect(cachedReasonDocument.unsatisfiable_reasons.D).toContain('class D');
    expect(cachedReasonDocument.unsatisfiable_reasons.D).toContain('and class A');

    // Effective rdfs:range constraints also combine with qualified maxima and
    // propagate through subproperties/inverse roles for total upper bounds.
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:T a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:range ex:T .
ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 1 ] ; owl:disjointWith ex:D .
ex:D a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxQualifiedCardinality 1 ; owl:onClass ex:T ] .
ex:i a owl:NamedIndividual, ex:D .`,
        ),
      ),
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer .
ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxCardinality 1 ] ; owl:disjointWith ex:D .
ex:D a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 1 ; owl:onDataRange xsd:integer ] .
ex:i a owl:NamedIndividual, ex:D .`,
        ),
      ),
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          `ex:T a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:range ex:T .
ex:q a owl:ObjectProperty ; rdfs:subPropertyOf ex:p .
ex:C a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:q ; owl:maxCardinality 1 ] ; owl:disjointWith ex:D .
ex:D a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:q ; owl:maxQualifiedCardinality 1 ; owl:onClass ex:T ] .
ex:i a owl:NamedIndividual, ex:D .`,
        ),
      ),
    );
  });

  it('rejects unpaired surrogates in literals, labels, aliases, IRIs and writer input', () => {
    const surrogate = String.fromCharCode(0xd800);
    for (const value of [surrogate, String.fromCharCode(0xd801)]) {
      expect(() =>
        parseOntologyDocument({
          kind: 'skill_area',
          reasoning_profile: 'signet-owl-profile-v12',
          concepts: [{ id: 'a', label: value, aliases: [value] }],
          disjoint: [],
          properties: [{ id: 'dp', kind: 'data', range: [`${XSD}string`], label: value }],
          individuals: [{ id: 'i' }],
          data_property_assertions: [
            { subject: 'i', property: 'dp', value, datatype: `${XSD}string` },
          ],
        }),
      ).toThrow();
      expect(() =>
        normalizeOntologyDocument({
          kind: 'skill_area',
          reasoning_profile: 'signet-owl-profile-v12',
          concepts: [{ id: 'a', label: value }],
          disjoint: [],
          individuals: [{ id: 'i' }],
        }),
      ).toThrow();
    }
    // U+FFFD is valid Unicode and remains accepted.
    expect(() =>
      parseOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        concepts: [{ id: 'a', label: String.fromCharCode(0xfffd) }],
        disjoint: [],
      }),
    ).not.toThrow();
    expect(() =>
      normalizeOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        concepts: [{ id: 'a', aliases: [surrogate] }],
        disjoint: [],
      }),
    ).toThrow();
    expect(() =>
      normalizeOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        concepts: [{ id: 'a' }],
        disjoint: [],
        properties: [{ id: 'dp', kind: 'data', range: [`${XSD}string`] }],
        individuals: [{ id: 'i' }],
        data_property_assertions: [
          { subject: 'i', property: 'dp', value: surrogate, datatype: `${XSD}string` },
        ],
      }),
    ).toThrow();
    expect(() =>
      parseOwlOntologyTurtle(
        PREFIX + `ex:a a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:string .\nex:i a owl:NamedIndividual ; ex:dp "${surrogate}" .`,
        { reasoning_profile: 'signet-owl-profile-v12' },
      ),
    ).toThrow();
    expect(() =>
      parseOwlOntologyTurtle(
        PREFIX + `<urn:example:bad:${surrogate}#i> a owl:NamedIndividual .`,
        { reasoning_profile: 'signet-owl-profile-v12' },
      ),
    ).toThrow();
    expect(() =>
      serializeOwlOntologyTurtle({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        concepts: [{ id: 'a', label: surrogate }],
        disjoint: [],
      }),
    ).toThrow();
    expect(() =>
      serializeOwlOntologyTurtle(
        {
          kind: 'skill_area',
          reasoning_profile: 'signet-owl-profile-v12',
          concepts: [{ id: 'a' }],
          disjoint: [],
        },
        { a: `urn:example:bad:${surrogate}` },
      ),
    ).toThrow();
    expect(() =>
      serializeOwlOntologyTurtle({
        kind: 'skill_area',
        concepts: [{ id: `bad${surrogate}` }],
        disjoint: [],
      }),
    ).toThrow(/OWL_TURTLE_SYNTAX/);
  });

  it('rejects imported class/property ID collisions and aligns dedup caps', () => {
    const importedClassIris = new Map<string, string>([
      ['urn:example:one:C', 'C'],
      ['urn:example:two:C', 'C'],
    ]);
    expectOwlError(
      () =>
        parseOwlOntologyTurtle(
          PREFIX + `ex:a a owl:Class . ex:c a owl:Class . ex:p a owl:ObjectProperty ; rdfs:domain <urn:example:one:C>, <urn:example:two:C> .`,
          {
            reasoning_profile: 'signet-owl-profile-v12',
            imported_class_iris: importedClassIris,
          },
        ),
      'OWL_IMPORT_IRI_CONFLICT',
    );
    const importedPropertyIris = new Map<string, string>([
      ['urn:example:one:p', 'p'],
      ['urn:example:two:p', 'p'],
    ]);
    expectOwlError(
      () =>
        parseOwlOntologyTurtle(
          PREFIX + `ex:a a owl:Class . ex:dp a owl:DatatypeProperty . ex:a rdfs:subClassOf ex:b .`,
          {
            reasoning_profile: 'signet-owl-profile-v12',
            imported_property_iris: importedPropertyIris,
          },
        ),
      'OWL_IMPORT_IRI_CONFLICT',
    );
    expect(() =>
      mergeImportedOntologyDocuments({
        root: {
          kind: 'skill_area',
          reasoning_profile: 'signet-owl-profile-v12',
          concepts: [{ id: 'a' }],
          disjoint: [],
          individuals: [{ id: 'i' }],
          individual_iri_by_id: { i: 'urn:example:same:i' },
        },
        imported: [
          {
            kind: 'skill_area',
            reasoning_profile: 'signet-owl-profile-v12',
            concepts: [{ id: 'a' }],
            disjoint: [],
            individuals: [{ id: 'j' }],
            individual_iri_by_id: { j: 'urn:example:same:i' },
          },
        ],
        direct_imports: [{ ontology_version: 'other', sha256: 'e'.repeat(64) }],
      }),
    ).toThrow(/conflicting ids/);

    // Permuted/duplicate class keys, pairs, and disjoint unions deduplicate
    // before the caps in both legacy JSON and Turtle.
    const duplicateKeys = Array.from({ length: 257 }, (_, index) => ({
      class_id: 'a',
      properties: index % 2 === 0 ? ['p', 'q'] : ['q', 'p'],
    }));
    const parsedKeys = parseOntologyDocument({
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v12',
      concepts: [{ id: 'a' }],
      disjoint: [],
      properties: [{ id: 'p' }, { id: 'q' }],
      individuals: [{ id: 'i' }],
      class_keys: duplicateKeys,
    });
    expect(parsedKeys.class_keys).toEqual([
      { class_id: 'a', properties: ['p', 'q'] },
    ]);
    const duplicatePairs = Array.from({ length: 9000 }, (_, index) =>
      index % 2 === 0 ? (['i', 'j'] as [string, string]) : (['j', 'i'] as [string, string]),
    );
    const parsedPairs = parseOntologyDocument({
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v12',
      concepts: [{ id: 'a' }],
      disjoint: [],
      individuals: [{ id: 'i' }, { id: 'j' }],
      individual_same_as: duplicatePairs,
    });
    expect(parsedPairs.individual_same_as).toEqual([['i', 'j']]);
    const duplicateUnions = Array.from({ length: 257 }, () => ({
      class_id: 'a',
      members: ['b', 'c'],
    }));
    const parsedUnions = parseOntologyDocument({
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v12',
      concepts: [{ id: 'a' }, { id: 'b' }, { id: 'c' }],
      disjoint: [],
      disjoint_unions: duplicateUnions,
    });
    expect(
      parsedUnions.equivalences?.filter(
        (entry) => entry.expression.type === 'union',
      ),
    ).toEqual([
      {
        class_id: 'a',
        expression: { type: 'union', members: ['b', 'c'] },
      },
    ]);
    const turtleKeys = Array.from(
      { length: 257 },
      (_, index) =>
        `ex:a owl:hasKey ( ${index % 2 === 0 ? 'ex:p ex:q' : 'ex:q ex:p'} ) .`,
    ).join('\n');
    const parsedTurtleKeys = parseOwlOntologyTurtle(
      PREFIX +
        `ex:a a owl:Class . ex:p a owl:ObjectProperty . ex:q a owl:ObjectProperty .\n${turtleKeys}`,
      { reasoning_profile: 'signet-owl-profile-v12' },
    );
    expect(parsedTurtleKeys.class_keys).toHaveLength(1);
  });

  it('merges imported individual maps, enforces profile rank and drift categories', async () => {
    const importedTurtle = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v12:imp:> .
ex:ontology a owl:Ontology .
ex:A a owl:Class . ex:p a owl:ObjectProperty ; rdfs:domain ex:A .
ex:ext a owl:NamedIndividual, ex:A .
`;
    const importedProjected = parseOwlOntologyTurtle(importedTurtle, {
      reasoning_profile: 'signet-owl-profile-v12',
    });
    const importedDocument = ontologyDocumentFromProjected(importedProjected, 'skill_area');
    const importedRef: OntologyImportRef = {
      ontology_version: 'imported-v12',
      sha256: 'a'.repeat(64),
    };
    const importedIndividualIriMap = new Map<string, string>();
    for (const [id, iri] of Object.entries(importedProjected.local_individual_iri_by_id ?? {})) {
      importedIndividualIriMap.set(iri, id);
    }
    const importedClassIriMap = new Map<string, string>();
    for (const [id, iri] of Object.entries(importedProjected.iri_by_id)) {
      importedClassIriMap.set(iri, id);
    }
    const importedPropertyIriMap = new Map<string, string>();
    for (const [id, iri] of Object.entries(importedProjected.property_iri_by_id ?? {})) {
      importedPropertyIriMap.set(iri, id);
    }
    const rootTurtle = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v12:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(importedRef)}> .
ex:LocalA a owl:Class . ex:localP a owl:ObjectProperty .
ex:i a owl:NamedIndividual, ex:LocalA ; ex:localP <urn:example:v12:imp:ext> ; owl:sameAs <urn:example:v12:imp:ext> .
ex:C a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:localP ; owl:hasValue <urn:example:v12:imp:ext> ] .
ex:D a owl:Class ; owl:equivalentClass [ owl:oneOf ( <urn:example:v12:imp:ext> ) ] .
`;
    const rootProjected = parseOwlOntologyTurtle(rootTurtle, {
      reasoning_profile: 'signet-owl-profile-v12',
      imported_class_iris: importedClassIriMap,
      imported_property_iris: importedPropertyIriMap,
      imported_individual_iris: importedIndividualIriMap,
    });
    const rootDocument = ontologyDocumentFromProjected(rootProjected, 'skill_area');
    expect(rootProjected.local_individual_iri_by_id).toEqual({
      i: 'urn:example:v12:i',
    });
    expect(rootProjected.individuals).toEqual(
      expect.arrayContaining([
        { id: 'i', types: ['LocalA'] },
        { id: 'ext' },
      ]),
    );
    const merged = mergeImportedOntologyDocuments({
      root: rootDocument,
      imported: [importedDocument],
      direct_imports: [importedRef],
    });
    const normalized = normalizeOntologyDocument(merged);
    expect(normalized.unsatisfiable_classes).toEqual([]);
    expect(
      normalized.individuals?.find((individual) => individual.id === 'i')?.types,
    ).toEqual(['LocalA']);
    expect(normalized.individuals?.find((individual) => individual.id === 'ext')?.types).toEqual([
      'A',
    ]);
    expect(normalized.object_property_assertions).toEqual([
      { subject: 'i', property: 'localP', object: 'ext' },
    ]);
    expect(normalized.individual_same_as).toEqual([['ext', 'i']]);
    // Pre-v12 root cannot resolve imported individuals.
    expectOwlError(
      () =>
        parseOwlOntologyTurtle(rootTurtle, {
          reasoning_profile: 'signet-owl-profile-v11',
          imported_class_iris: importedClassIriMap,
          imported_property_iris: importedPropertyIriMap,
          imported_individual_iris: importedIndividualIriMap,
        }),
      'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
    );

    // Drift includes individual and axiom categories plus new expression shapes.
    const baseDoc = turtleDocument(
      `ex:a a owl:Class . ex:p a owl:ObjectProperty . ex:i a owl:NamedIndividual .`,
    );
    const targetDoc = turtleDocument(
      `ex:a a owl:Class . ex:p a owl:ObjectProperty .
ex:i a owl:NamedIndividual, ex:a ; ex:p ex:j ; owl:sameAs ex:k .
ex:j a owl:NamedIndividual . ex:k a owl:NamedIndividual .
ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer .
ex:i ex:dp 1 .
ex:K a owl:Class ; owl:hasKey ( ex:p ) .
ex:V a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:j ] .
ex:E a owl:Class ; owl:equivalentClass [ owl:oneOf ( ex:j ex:k ) ] .
`,
    );
    const changes = diffOntologyDocuments(baseDoc, targetDoc);
    expect(changes.added_individuals).toEqual([
      { id: 'j', types: [] },
      { id: 'k', types: [] },
    ]);
    expect(changes.changed_individuals).toEqual([
      { individual_id: 'i', base: { id: 'i', types: [] }, target: { id: 'i', types: ['a'] } },
    ]);
    expect(changes.added_individual_same_as).toEqual([['i', 'k']]);
    expect(changes.added_object_property_assertions).toEqual([
      { subject: 'i', property: 'p', object: 'j' },
    ]);
    expect(changes.added_data_property_assertions).toEqual([
      { subject: 'i', property: 'dp', value: '1', datatype: `${XSD}integer` },
    ]);
    expect(changes.added_class_keys).toEqual([{ class_id: 'K', properties: ['p'] }]);
    expect(changes.added_equivalences).toEqual(
      expect.arrayContaining([
        {
          class_id: 'V',
          expression: { type: 'objectHasValue', property: 'p', individual: 'j' },
        },
        {
          class_id: 'E',
          expression: { type: 'oneOf', individuals: ['j', 'k'] },
        },
      ]),
    );
    const summary = summarizeOntologyDriftChanges(changes);
    expect(summary.change_counts.added_individuals).toBe(2);
    expect(summary.change_counts.changed_individuals).toBe(1);
    expect(summary.change_counts.added_class_keys).toBe(1);
    expect(summary.changes.added_object_property_assertions).toEqual(changes.added_object_property_assertions);
  });

  it('refuses malformed, unsupported and unregistered v12 constructs fail-closed', () => {
    // Legacy JSON pre-v12 fields refused.
    const legacy = (overrides: Record<string, unknown>) => () =>
      parseOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v11',
        concepts: [{ id: 'a' }],
        disjoint: [],
        ...overrides,
      });
    expect(legacy({ individuals: [{ id: 'i' }] })).toThrow(/requires reasoning_profile/);
    expect(legacy({ class_keys: [{ class_id: 'a', properties: ['p'] }] })).toThrow(
      /requires reasoning_profile/,
    );
    expect(legacy({ disjoint_unions: [{ class_id: 'a', members: ['b'] }] })).toThrow(
      /requires reasoning_profile/,
    );
    const v12Legacy = (overrides: Record<string, unknown>) => () =>
      parseOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        concepts: [{ id: 'a' }],
        disjoint: [],
        ...overrides,
      });
    expect(v12Legacy({ individuals: [{ id: 'i', extra: 1 }] })).toThrow(/unexpected field/);
    expect(v12Legacy({ individuals: [{ id: 'i', types: ['missing'] }] })).toThrow(/unknown concept/);
    expect(v12Legacy({ individuals: [{ id: 'i' }, { id: 'i' }] })).toThrow(/Duplicate individual/);
    expect(
      v12Legacy({ individuals: [{ id: 'i' }, { id: 'j' }], individual_same_as: [['i', 'z']] }),
    ).toThrow(/unknown individual/);
    expect(
      v12Legacy({
        individuals: [{ id: 'i' }, { id: 'j' }],
        object_property_assertions: [{ subject: 'i', property: 'p', object: 'j' }],
        properties: [{ id: 'p', kind: 'data', range: [`${XSD}integer`] }],
      }),
    ).toThrow(/OWL_PROPERTY_KIND_MISMATCH/);
    expect(
      v12Legacy({
        individuals: [{ id: 'i' }],
        data_property_assertions: [
          { subject: 'i', property: 'p', value: 'x', datatype: `${XSD}integer`, language: 'en' },
        ],
        properties: [{ id: 'p', kind: 'data', range: [`${XSD}integer`] }],
      }),
    ).toThrow(/language-tagged/);
    expect(
      v12Legacy({
        individuals: [{ id: 'i' }],
        data_property_assertions: [
          { subject: 'i', property: 'p', value: 'x', datatype: `${XSD}dateTime` },
        ],
        properties: [{ id: 'p', kind: 'data' }],
      }),
    ).toThrow(/unsupported datatype/);
    expect(
      v12Legacy({
        class_keys: [{ class_id: 'a', properties: [] }],
      }),
    ).toThrow(/non-empty properties/);
    expect(
      v12Legacy({
        class_keys: [{ class_id: 'a', properties: ['p'] }],
      }),
    ).toThrow(/unknown property/);
    expect(
      v12Legacy({
        concepts: [{ id: 'a' }, { id: 'b' }],
        disjoint_unions: [{ class_id: 'a', members: ['a', 'b'] }],
      }),
    ).toThrow(/requires at least two distinct member classes/);
    expect(
      v12Legacy({
        concepts: [{ id: 'a' }, { id: 'b' }],
        disjoint_unions: [{ class_id: 'a', members: ['b'] }],
      }),
    ).toThrow(/requires at least two member classes/);

    // Turtle refusals and stable codes.
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:p a owl:ObjectProperty . ex:i a owl:NamedIndividual ; ex:p "x" .',
        ),
      'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
    );
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:dp a owl:DatatypeProperty . ex:i a owl:NamedIndividual ; ex:dp ex:j . ex:j a owl:NamedIndividual .',
        ),
      'OWL_DATA_VALUE_INVALID',
    );
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:i a owl:NamedIndividual ; <http://www.w3.org/2000/01/rdf-schema#label> "i" .',
        ),
      'OWL_AXIOM_UNSUPPORTED',
    );
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:dp a owl:DatatypeProperty . ex:i a owl:NamedIndividual ; ex:dp "1"@en .',
        ),
      'OWL_DATA_VALUE_INVALID',
    );
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:p a owl:ObjectProperty . ex:i a owl:NamedIndividual ; ex:p _:b . ex:j a owl:NamedIndividual .',
        ),
      'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
    );
    expectOwlError(
      () => turtleDocument('ex:i a owl:NamedIndividual .'),
      'OWL_CLASS_REQUIRED',
    );
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:i a owl:NamedIndividual ; owl:sameAs ex:missing .',
        ),
      'OWL_EXTERNAL_IRI_UNSUPPORTED',
    );
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:p a owl:ObjectProperty . ex:C a owl:Class ; owl:hasKey ( ex:p ) . ex:q a owl:ObjectProperty ; owl:hasKey ( ex:p ) .',
        ),
      'OWL_EXTERNAL_IRI_UNSUPPORTED',
    );
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:p a owl:ObjectProperty . ex:C a owl:Class ; owl:hasKey ( ) .',
        ),
      'OWL_KEY_INVALID',
    );
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:p a owl:ObjectProperty . ex:i a owl:NamedIndividual . ex:C a owl:Class ; owl:equivalentClass [ owl:oneOf ( ) ] .',
        ),
      'OWL_ONE_OF_UNSUPPORTED',
    );
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:i a owl:NamedIndividual . ex:C a owl:Class ; owl:equivalentClass [ owl:oneOf ( ex:i ) ; owl:unionOf ( ex:a ) ] .',
        ),
      'OWL_EXPRESSION_INVALID',
    );
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:i a owl:NamedIndividual ; a owl:Class .',
        ),
      'OWL_AXIOM_UNSUPPORTED',
    );
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:NamedIndividual .',
        ),
      'OWL_CLASS_REQUIRED',
    );
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:i a owl:NamedIndividual . [] a owl:AllDifferent ; owl:members ( ex:i ) .',
        ),
      'OWL_ALL_DIFFERENT_INVALID',
    );
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:i a owl:NamedIndividual . [] a owl:AllDifferent ; owl:distinctMembers ( ex:i ) .',
        ),
      'OWL_ALL_DIFFERENT_INVALID',
    );
    // Override errors.
    expectOwlError(
      () =>
        turtleDocument(
          'ex:a a owl:Class . ex:i a owl:NamedIndividual ; <urn:sg:property:individual-id> "x", "y" .',
        ),
      'OWL_INDIVIDUAL_ID_AMBIGUOUS',
    );
    expectOwlError(
      () =>
        turtleDocument('ex:a a owl:Class . ex:i a owl:NamedIndividual ; <urn:sg:property:individual-id> 1 .'),
      'OWL_INDIVIDUAL_ID_INVALID',
    );
    expectInconsistent(() =>
      normalizeOntologyDocument(
        turtleDocument(
          'ex:a a owl:Class . ex:i a owl:NamedIndividual, ex:a . ex:j a owl:NamedIndividual, ex:a . ex:i owl:sameAs ex:j . ex:i owl:differentFrom ex:j .',
        ),
      ),
    );
  });

  it('enforces bounded individual limits and rejects oversized documents', () => {
    const individuals = Array.from({ length: 513 }, (_, index) => ({ id: `i${index}` }));
    expect(() =>
      parseOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        concepts: [{ id: 'a' }],
        disjoint: [],
        individuals,
      }),
    ).toThrow(/at most 512 individuals/);
    const properties = Array.from({ length: 17 }, (_, index) => `p${index}`);
    expect(() =>
      parseOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        concepts: [{ id: 'a' }],
        disjoint: [],
        properties: properties.map((id) => ({ id })),
        individuals: [{ id: 'i' }],
        class_keys: [{ class_id: 'a', properties }],
      }),
    ).toThrow(/limit of 16 properties/);
    const manyKeys = Array.from({ length: 257 }, (_, index) => ({
      class_id: `a${index}`,
      properties: ['p0'],
    }));
    expect(() =>
      parseOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        concepts: Array.from({ length: 257 }, (_, index) => ({ id: `a${index}` })),
        disjoint: [],
        properties: [{ id: 'p0' }],
        individuals: [{ id: 'i' }],
        class_keys: manyKeys,
      }),
    ).toThrow(/class key axioms/);
    const manyAssertions = Array.from({ length: 8193 }, () => ({
      subject: 'i',
      property: 'p',
      object: 'j',
    }));
    expect(() =>
      parseOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        concepts: [{ id: 'a' }],
        disjoint: [],
        properties: [{ id: 'p' }],
        individuals: [{ id: 'i' }, { id: 'j' }],
        object_property_assertions: manyAssertions,
      }),
    ).toThrow(/limit of 8192 entries/);
    // AllDifferent expansion guard (130 members => 8385 pairs > 8192).
    const memberLines = Array.from(
      { length: 130 },
      (_, index) => `ex:m${index} a owl:NamedIndividual .`,
    ).join('\n');
    const list = Array.from({ length: 130 }, (_, index) => `ex:m${index}`).join(' ');
    expectOwlError(
      () =>
        turtleDocument(
          `ex:a a owl:Class .\n${memberLines}\n[] a owl:AllDifferent ; owl:members ( ${list} ) .`,
        ),
      'OWL_LIMIT_EXCEEDED',
    );
    // 513 named individuals in Turtle.
    const individualLines = Array.from(
      { length: 513 },
      (_, index) => `ex:n${index} a owl:NamedIndividual .`,
    ).join('\n');
    expectOwlError(
      () => turtleDocument(`ex:a a owl:Class .\n${individualLines}`),
      'OWL_LIMIT_EXCEEDED',
    );
    // Cumulative disjoint-union expansion cannot exceed the disjoint-pair cap.
    const unionConcepts = Array.from({ length: 800 }, (_, index) => ({ id: `c${index}` }));
    const firstMembers = unionConcepts.slice(1, 401).map((concept) => concept.id);
    const secondMembers = unionConcepts.slice(402).map((concept) => concept.id);
    expect(() =>
      parseOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        concepts: unionConcepts,
        disjoint: [],
        disjoint_unions: [
          { class_id: 'c0', members: firstMembers },
          { class_id: 'c401', members: secondMembers },
        ],
      }),
    ).toThrow(/disjoint-pair limit/);
  });

  it('persists a v12 package through the API with counts and canonical digest', async () => {
    const { app, token } = await buildTestApp();
    const ontology = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ex: <urn:example:api-v12:> .
ex:ontology a owl:Ontology .
ex:A a owl:Class . ex:B a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:domain ex:A ; rdfs:range ex:B .
ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer .
ex:i a owl:NamedIndividual, ex:A ; ex:p ex:j ; ex:dp 7 ; owl:sameAs ex:k .
ex:j a owl:NamedIndividual, ex:B . ex:k a owl:NamedIndividual .
ex:K a owl:Class ; owl:hasKey ( ex:p ) .
ex:V a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:j ] .
`;
    const created = await app.request('/v1/ontology-packages', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        ontology_version: 'api-v12-v1',
        author: 'pablo',
        ontology_format: 'owl-turtle',
        ontology_kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        ontology,
      }),
    });
    expect(created.status).toBe(201);
    const body = (await created.json()) as {
      ontology_package: {
        reasoning_profile: string;
        normalized_axiom_counts: Record<string, number>;
        canonical_rdf_sha256: string;
      };
    };
    expect(body.ontology_package.reasoning_profile).toBe('signet-owl-profile-v12');
    expect(body.ontology_package.normalized_axiom_counts).toMatchObject({
      properties: 2,
      property_restrictions: 1,
      individuals: 3,
      individual_assertions: 2,
      class_keys: 1,
    });
    expect(body.ontology_package.canonical_rdf_sha256).toMatch(/^[0-9a-f]{64}$/);

    const fetched = await app.request('/v1/ontology-packages/api-v12-v1');
    expect(fetched.status).toBe(200);
    const stored = (await fetched.json()) as {
      canonical_rdf_sha256: string;
    };
    expect(stored.canonical_rdf_sha256).toBe(
      body.ontology_package.canonical_rdf_sha256,
    );

    // Inconsistent individuals fail closed at registration with a 4xx/5xx API error.
    const inconsistent = await app.request('/v1/ontology-packages', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        ontology_version: 'api-v12-v2',
        author: 'pablo',
        ontology_format: 'owl-turtle',
        ontology_kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v12',
        ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:example:api-v12:> .
ex:ontology a owl:Ontology .
ex:A a owl:Class ; owl:disjointWith ex:B . ex:B a owl:Class .
ex:i a owl:NamedIndividual, ex:A, ex:B .
`,
      }),
    });
    expect(inconsistent.status).toBeGreaterThanOrEqual(400);
    const errorBody = (await inconsistent.json()) as { error: { message: string } };
    expect(errorBody.error.message).toContain('OWL_INDIVIDUAL_INCONSISTENT');
  });
});
