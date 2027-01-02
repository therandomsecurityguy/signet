import { describe, expect, it } from 'vitest';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import {
  ontologyDocumentFromProjected,
  parseOwlOntologyTurtle,
  OwlOntologyError,
} from '../../../registry/application/services/owl-ontology.js';
import { serializeOwlOntologyTurtle } from '../../../registry/application/services/owl-ontology-writer.js';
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
import { diffOntologyDocuments } from '../../../registry/application/services/ontology-drift.js';
import {
  mergeImportedOntologyDocuments,
  ontologyImportUrn,
  type OntologyImportRef,
} from '../../../registry/application/services/ontology-imports.js';
import {
  parseOntologyDocument,
  type OntologyDocument,
} from '../../../registry/application/services/ontology-validator.js';
import type { RegistryOntologyPackageDetails } from '../../../registry/application/ports/registry-service.js';

const PREFIX = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ex: <urn:example:v11:> .
ex:ontology a owl:Ontology .
`;
const XSD = 'http://www.w3.org/2001/XMLSchema#';

function turtleDocument(
  body: string,
  profile: 'signet-owl-profile-v11' | 'signet-owl-profile-v10' = 'signet-owl-profile-v11',
): OntologyDocument {
  const projected = parseOwlOntologyTurtle(PREFIX + body, { reasoning_profile: profile });
  return ontologyDocumentFromProjected(projected, 'skill_area');
}

function unsatClasses(document: OntologyDocument): string[] {
  return normalizeOntologyDocument(document).unsatisfiable_classes;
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
  const { token } = await deps.apiKeys.create({ owner_label: 'OWL v11 Writer' });
  return { app: buildApp(deps), token };
}

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

async function postPackage(
  app: ReturnType<typeof buildApp>,
  token: string,
  body: Record<string, unknown>,
) {
  return await app.request('/v1/ontology-packages', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({ author: 'pablo', ...body }),
  });
}

describe('OWL profile v11 bounded data properties and data restrictions', () => {
  it('parses, normalizes, projects, writes and round-trips data properties and restrictions', async () => {
    const body = `ex:a a owl:Class . ex:b a owl:Class .
ex:dp a owl:DatatypeProperty, owl:FunctionalProperty ; rdfs:label "d" ; rdfs:domain ex:a ; rdfs:range xsd:integer .
ex:dp2 a owl:DatatypeProperty ; rdfs:subPropertyOf ex:dp ; rdfs:range xsd:decimal .
ex:dp3 a owl:DatatypeProperty ; rdfs:range xsd:decimal .
ex:someC a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:someValuesFrom xsd:integer ] .
ex:allC a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:allValuesFrom xsd:decimal ] .
ex:valC a owl:Class ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue "01"^^xsd:integer ] .
ex:minC a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 1 ] .
ex:qminC a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp3 ; owl:minQualifiedCardinality 2 ; owl:onDataRange xsd:decimal ] .
`;
    const turtle = turtleDocument(body);
    const legacy: OntologyDocument = {
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v11',
      concepts: [
        { id: 'a' },
        { id: 'b' },
        { id: 'someC' },
        { id: 'allC' },
        { id: 'valC' },
        { id: 'minC' },
        { id: 'qminC' },
      ],
      disjoint: [],
      properties: [
        {
          id: 'dp',
          kind: 'data',
          label: 'd',
          domain: ['a'],
          range: [`${XSD}integer`],
          characteristics: ['functional'],
        },
        {
          id: 'dp2',
          kind: 'data',
          super_properties: ['dp'],
          range: [`${XSD}decimal`],
        },
        {
          id: 'dp3',
          kind: 'data',
          range: [`${XSD}decimal`],
        },
      ],
      equivalences: [
        {
          class_id: 'valC',
          expression: {
            type: 'dataHasValue',
            property: 'dp',
            value: '1',
            datatype: `${XSD}integer`,
          },
        },
      ],
      subclass_expressions: [
        {
          class_id: 'someC',
          expression: {
            type: 'dataRestriction',
            property: 'dp',
            quantifier: 'some',
            datatype: `${XSD}integer`,
          },
        },
        {
          class_id: 'allC',
          expression: {
            type: 'dataRestriction',
            property: 'dp',
            quantifier: 'all',
            datatype: `${XSD}decimal`,
          },
        },
        {
          class_id: 'minC',
          expression: {
            type: 'dataCardinality',
            property: 'dp',
            kind: 'min',
            value: 1,
          },
        },
        {
          class_id: 'qminC',
          expression: {
            type: 'dataCardinality',
            property: 'dp3',
            kind: 'min',
            value: 2,
            datatype: `${XSD}decimal`,
          },
        },
      ],
      imports: [],
    };
    const normalized = normalizeOntologyDocument(turtle);
    expect(normalized.unsatisfiable_classes).toEqual([]);
    expect(normalized.axiom_counts.properties).toBe(3);
    expect(normalized.axiom_counts.property_restrictions).toBe(5);
    expect(normalized.ancestors['someC']).toContain('a');
    expect(normalized.properties.find((property) => property.id === 'dp')).toMatchObject({
      kind: 'data',
      range: [`${XSD}integer`],
      characteristics: ['functional'],
    });
    expect(normalizedOntologySemanticSignature(turtle)).toBe(
      normalizedOntologySemanticSignature(legacy),
    );
    const [turtleCanonical, legacyCanonical] = await Promise.all([
      canonicalizeOntologyDocument(turtle),
      canonicalizeOntologyDocument(legacy),
    ]);
    expect(turtleCanonical.sha256).toBe(legacyCanonical.sha256);
    expect(turtleCanonical.nquads).toContain('owl#DatatypeProperty');
    expect(turtleCanonical.nquads).toContain('owl#hasValue');
    expect(turtleCanonical.nquads).toContain('"1"^^<http://www.w3.org/2001/XMLSchema#integer>');
    expect(turtleCanonical.nquads).toContain('owl#onDataRange');
    expect(legacyCanonical.nquads).toContain('owl#DatatypeProperty');
    expect(turtleCanonical.nquads).toContain(
      '<http://www.w3.org/2002/07/owl#hasValue> "1"^^<http://www.w3.org/2001/XMLSchema#integer> .',
    );
    const jsonLd = triplesToJsonLdGraph(buildOntologyTriples(legacy), (predicate) => predicate);
    const hasValueSubject = jsonLd.find((node) =>
      JSON.stringify(node).includes('http://www.w3.org/2002/07/owl#hasValue'),
    );
    expect(JSON.stringify(hasValueSubject)).toContain(
      '"@type":"http://www.w3.org/2001/XMLSchema#integer"',
    );

    const written = serializeOwlOntologyTurtle(turtle);
    expect(written).toContain('owl:DatatypeProperty');
    expect(written).toContain('owl:hasValue');
    expect(written).toContain('owl:onDataRange');
    expect(written).toContain('owl:FunctionalProperty');
    const reparsed = parseOwlOntologyTurtle(written, {
      reasoning_profile: 'signet-owl-profile-v11',
    });
    expect(
      normalizedOntologySemanticSignature(ontologyDocumentFromProjected(reparsed, 'skill_area')),
    ).toBe(normalizedOntologySemanticSignature(turtle));

    // Nested v7 expression carrying a data restriction round-trips.
    const nestedBody = `ex:a a owl:Class . ex:c a owl:Class .
ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer .
ex:c rdfs:subClassOf [ owl:unionOf ( ex:a [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue 1 ] ) ] .
`;
    const nested = turtleDocument(nestedBody);
    expect(normalizeOntologyDocument(nested).unsatisfiable_classes).toEqual([]);
    const writtenNested = serializeOwlOntologyTurtle(nested);
    const reparsedNested = parseOwlOntologyTurtle(writtenNested, {
      reasoning_profile: 'signet-owl-profile-v11',
    });
    expect(
      normalizedOntologySemanticSignature(
        ontologyDocumentFromProjected(reparsedNested, 'skill_area'),
      ),
    ).toBe(normalizedOntologySemanticSignature(nested));

    // Profile v10 rejects v11 data constructs.
    expect(() => turtleDocument(body, 'signet-owl-profile-v10')).toThrow(OwlOntologyError);
  });

  it('executes data range, hasValue, cardinality and subproperty semantics', () => {
    const base = `ex:a a owl:Class . ex:t a owl:Class .
ex:dp a owl:DatatypeProperty ; rdfs:range xsd:decimal ; rdfs:domain ex:a .
ex:sub a owl:DatatypeProperty ; rdfs:subPropertyOf ex:dp ; rdfs:range xsd:integer .
`;
    // Domain inference through direct and inherited data domains.
    const domainDoc = turtleDocument(
      base +
        `ex:c a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:sub ; owl:someValuesFrom xsd:integer ] .
`,
    );
    const domainNormalized = normalizeOntologyDocument(domainDoc);
    expect(domainNormalized.unsatisfiable_classes).toEqual([]);
    expect(domainNormalized.ancestors['c']).toContain('a');

    expect(
      unsatClasses(
        turtleDocument(
          `${base}ex:c a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:someValuesFrom xsd:string ] .
`,
        ),
      ),
    ).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(
          `${base}ex:c a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:allValuesFrom xsd:string ] ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:someValuesFrom xsd:decimal ] .
`,
        ),
      ),
    ).toContain('c');
    // Universal-only constraints are vacuously satisfiable.
    expect(
      unsatClasses(
        turtleDocument(
          `${base}ex:c a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:allValuesFrom xsd:string ] ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:allValuesFrom xsd:boolean ] .
`,
        ),
      ),
    ).toEqual([]);

    // hasValue compatibility uses bounded value-space semantics.
    expect(
      unsatClasses(
        turtleDocument(
          `${base}ex:c a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue "1.5"^^xsd:decimal ] .
`,
        ),
      ),
    ).toEqual([]);
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue "1.5"^^xsd:decimal ] .
`,
        ),
      ),
    ).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue "1.0"^^xsd:decimal ] .
`,
        ),
      ),
    ).toEqual([]);
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:string .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue 1 ] .
`,
        ),
      ),
    ).toContain('c');

    // Numeric and functional cardinality conflicts.
    const cardBase = `ex:c a owl:Class . ex:t a owl:Class .
ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer .
ex:dp2 a owl:DatatypeProperty ; rdfs:subPropertyOf ex:dp .
`;
    expect(
      unsatClasses(
        turtleDocument(
          cardBase +
            `ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 2 ] ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxCardinality 1 ] .
`,
        ),
      ),
    ).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(
          cardBase +
            `ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 2 ] ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxCardinality 2 ] .
`,
        ),
      ),
    ).toEqual([]);
    // Functional on superproperty propagates to subproperties.
    expect(
      unsatClasses(
        turtleDocument(
          cardBase.replace(
            'rdfs:range xsd:integer .',
            'rdfs:range xsd:integer ; a owl:FunctionalProperty .',
          ) +
            `ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp2 ; owl:minCardinality 2 ] .
`,
        ),
      ),
    ).toContain('c');
    // Superproperty max cardinality propagates to subproperties.
    expect(
      unsatClasses(
        turtleDocument(
          cardBase +
            `ex:top a owl:Class .
ex:top rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxCardinality 1 ] .
ex:c rdfs:subClassOf ex:top ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp2 ; owl:minCardinality 2 ] .
`,
        ),
      ),
    ).toContain('c');

    // Distinct hasValue values count; equal numeric values do not.
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty, owl:FunctionalProperty ; rdfs:range xsd:integer .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue 1 ] ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue 2 ] .
`,
        ),
      ),
    ).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty, owl:FunctionalProperty ; rdfs:range xsd:decimal .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue 1 ] ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue "1.0"^^xsd:decimal ] .
`,
        ),
      ),
    ).toEqual([]);

    // Qualified data cardinality conflicts and cross-checks.
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:string .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minQualifiedCardinality 2 ; owl:onDataRange xsd:string ] ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 1 ; owl:onDataRange xsd:string ] .
`,
        ),
      ),
    ).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:string .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 2 ] ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 1 ; owl:onDataRange xsd:string ] .
`,
        ),
      ),
    ).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:decimal .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue "1.0"^^xsd:decimal ] ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 0 ; owl:onDataRange xsd:integer ] .
`,
        ),
      ),
    ).toContain('c');
    // Incompatible declared ranges make value existence unsatisfiable, but
    // universal-only classes remain satisfiable.
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:string, xsd:integer .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 1 ] .
`,
        ),
      ),
    ).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:string, xsd:integer .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:allValuesFrom xsd:string ] .
`,
        ),
      ),
    ).toEqual([]);
  });

  it('executes reverse data equivalences and nested data expressions', () => {
    const reverseBase = `ex:c a owl:Class . ex:x a owl:Class . ex:y a owl:Class .
ex:dp a owl:DatatypeProperty ; rdfs:range xsd:decimal .
`;
    const normalized = normalizeOntologyDocument(
      turtleDocument(
        reverseBase +
          `ex:c owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:dp ; owl:someValuesFrom xsd:integer ] .
ex:x rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:someValuesFrom xsd:integer ] .
ex:y rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:someValuesFrom xsd:decimal ] .
`,
      ),
    );
    expect(normalized.unsatisfiable_classes).toEqual([]);
    expect(normalized.ancestors['x']).toContain('c');
    expect(normalized.ancestors['y'] ?? []).not.toContain('c');

    const allNormalized = normalizeOntologyDocument(
      turtleDocument(
        `ex:allClass a owl:Class . ex:x a owl:Class . ex:dp a owl:DatatypeProperty .
ex:allClass owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:dp ; owl:allValuesFrom xsd:decimal ] .
ex:x rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:allValuesFrom xsd:integer ] .
`,
      ),
    );
    expect(allNormalized.unsatisfiable_classes).toEqual([]);
    expect(allNormalized.ancestors['x']).toContain('allClass');

    const valueNormalized = normalizeOntologyDocument(
      turtleDocument(
        `ex:valueClass a owl:Class . ex:x a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:decimal .
ex:valueClass owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue 1 ] .
ex:x rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue "1.0"^^xsd:decimal ] .
`,
      ),
    );
    expect(valueNormalized.unsatisfiable_classes).toEqual([]);
    expect(valueNormalized.ancestors['x']).toContain('valueClass');

    const cardNormalized = normalizeOntologyDocument(
      turtleDocument(
        `ex:cardClass a owl:Class . ex:x a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer .
ex:cardClass owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 2 ] .
ex:x rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 2 ] .
`,
      ),
    );
    expect(cardNormalized.unsatisfiable_classes).toEqual([]);
    expect(cardNormalized.ancestors['x']).toContain('cardClass');

    const nested = turtleDocument(
      `ex:a a owl:Class . ex:c a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer .
ex:c rdfs:subClassOf [ owl:unionOf ( ex:a [ a owl:Restriction ; owl:onProperty ex:dp ; owl:someValuesFrom xsd:integer ] ) ] .
`,
    );
    expect(normalizeOntologyDocument(nested).unsatisfiable_classes).toEqual([]);
  });

  it('computes group-aware data cardinality lower bounds across disjoint datatype families', () => {
    const disjointMinima = `ex:c a owl:Class . ex:dp a owl:DatatypeProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minQualifiedCardinality 2 ; owl:onDataRange xsd:integer ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minQualifiedCardinality 2 ; owl:onDataRange xsd:string ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxCardinality 3 ] .
`;
    expect(unsatClasses(turtleDocument(disjointMinima))).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(
          `${disjointMinima.replace('owl:maxCardinality 3', 'owl:maxCardinality 4')}`,
        ),
      ),
    ).toEqual([]);
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minQualifiedCardinality 2 ; owl:onDataRange xsd:string ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue 1 ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxCardinality 2 ] .
`,
        ),
      ),
    ).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minQualifiedCardinality 2 ; owl:onDataRange xsd:string ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:someValuesFrom xsd:integer ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxCardinality 2 ] .
`,
        ),
      ),
    ).toContain('c');
    // Numeric minima overlap in the bounded value space (integer <= decimal).
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minQualifiedCardinality 2 ; owl:onDataRange xsd:integer ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minQualifiedCardinality 2 ; owl:onDataRange xsd:decimal ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxCardinality 2 ] .
`,
        ),
      ),
    ).toEqual([]);
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minQualifiedCardinality 2 ; owl:onDataRange xsd:decimal ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue "1.5"^^xsd:decimal ] .
`,
        ),
      ),
    ).toEqual([]);
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minQualifiedCardinality 2 ; owl:onDataRange xsd:integer ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue "1.5"^^xsd:decimal ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxCardinality 2 ] .
`,
        ),
      ),
    ).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minQualifiedCardinality 2 ; owl:onDataRange xsd:integer ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue "1.5"^^xsd:decimal ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxCardinality 3 ] .
`,
        ),
      ),
    ).toEqual([]);

    // Combined qualified maxima across disjoint families bound the total values.
    const familyCaps = `ex:c a owl:Class . ex:dp a owl:DatatypeProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 1 ; owl:onDataRange xsd:decimal ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 1 ; owl:onDataRange xsd:string ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 1 ; owl:onDataRange xsd:boolean ] .
`;
    expect(
      unsatClasses(
        turtleDocument(
          familyCaps +
            'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 4 ] .\n',
        ),
      ),
    ).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(
          familyCaps.replace(/owl:maxQualifiedCardinality 1/g, 'owl:maxQualifiedCardinality 2') +
            'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 4 ] .\n',
        ),
      ),
    ).toEqual([]);
    expect(
      unsatClasses(
        turtleDocument(
          familyCaps.replace(/owl:maxQualifiedCardinality 1/g, 'owl:maxQualifiedCardinality 0') +
            'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 1 ] .\n',
        ),
      ),
    ).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 1 ; owl:onDataRange xsd:decimal ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 0 ; owl:onDataRange xsd:integer ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 0 ; owl:onDataRange xsd:string ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 0 ; owl:onDataRange xsd:boolean ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 2 ] .
`,
        ),
      ),
    ).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 2 ; owl:onDataRange xsd:decimal ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 1 ; owl:onDataRange xsd:integer ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 2 ] .
`,
        ),
      ),
    ).toContain('c');
    // An uncapped family can supply the remaining required witnesses.
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 1 ; owl:onDataRange xsd:decimal ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 1 ; owl:onDataRange xsd:string ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 3 ] .
`,
        ),
      ),
    ).toEqual([]);
    // An integer cap alone does not cap the numeric family (non-integral decimals).
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 0 ; owl:onDataRange xsd:integer ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 0 ; owl:onDataRange xsd:string ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 0 ; owl:onDataRange xsd:boolean ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 1 ] .
`,
        ),
      ),
    ).toEqual([]);
    // Constraints forcing a non-numeric family leave that allowed family
    // uncapped unless a cap for it is declared.
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:string .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 0 ; owl:onDataRange xsd:decimal ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 0 ; owl:onDataRange xsd:boolean ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 1 ] .
`,
        ),
      ),
    ).toEqual([]);
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:boolean .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 0 ; owl:onDataRange xsd:decimal ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 0 ; owl:onDataRange xsd:integer ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxQualifiedCardinality 0 ; owl:onDataRange xsd:string ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 1 ] .
`,
        ),
      ),
    ).toEqual([]);
  });

  it('handles data subproperty/exact propagation, reverse max equivalences, and literal edges', () => {
    // allValuesFrom on a superproperty propagates to subproperties.
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer .
ex:dp2 a owl:DatatypeProperty ; rdfs:subPropertyOf ex:dp .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:allValuesFrom xsd:string ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp2 ; owl:someValuesFrom xsd:integer ] .
`,
        ),
      ),
    ).toContain('c');

    // Exact cardinality on a superproperty limits subproperty caps.
    expect(
      unsatClasses(
        turtleDocument(
          `ex:top a owl:Class . ex:c a owl:Class . ex:dp a owl:DatatypeProperty . ex:dp2 a owl:DatatypeProperty ; rdfs:subPropertyOf ex:dp .
ex:top rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:cardinality 1 ] .
ex:c rdfs:subClassOf ex:top ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp2 ; owl:minCardinality 2 ] .
`,
        ),
      ),
    ).toContain('c');
    // Exact cardinality on a subproperty contributes a minimum to superproperties.
    expect(
      unsatClasses(
        turtleDocument(
          `ex:subOwner a owl:Class . ex:c a owl:Class . ex:dp a owl:DatatypeProperty . ex:dp2 a owl:DatatypeProperty ; rdfs:subPropertyOf ex:dp .
ex:subOwner rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp2 ; owl:cardinality 1 ] .
ex:c rdfs:subClassOf ex:subOwner ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxCardinality 0 ] .
`,
        ),
      ),
    ).toContain('c');

    // Reverse equivalences match max/exact cardinality facts.
    const reverse = normalizeOntologyDocument(
      turtleDocument(
        `ex:c a owl:Class . ex:x a owl:Class . ex:y a owl:Class . ex:dp a owl:DatatypeProperty .
ex:c owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxCardinality 1 ] .
ex:x rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:maxCardinality 1 ] .
ex:y rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:cardinality 1 ] .
`,
      ),
    );
    expect(reverse.unsatisfiable_classes).toEqual([]);
    expect(reverse.ancestors['x']).toContain('c');
    expect(reverse.ancestors['y'] ?? []).not.toContain('c');
    const reverseExact = normalizeOntologyDocument(
      turtleDocument(
        `ex:c a owl:Class . ex:x a owl:Class . ex:dp a owl:DatatypeProperty .
ex:c owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:dp ; owl:cardinality 1 ] .
ex:x rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:cardinality 1 ] .
`,
      ),
    );
    expect(reverseExact.ancestors['x']).toContain('c');

    // String/boolean values and decimal canonicalization edge cases.
    const escaped = 'line1\n"quoted"\\';
    const values = turtleDocument(
      `ex:c a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:string .
ex:dp2 a owl:DatatypeProperty, owl:FunctionalProperty ; rdfs:range xsd:boolean .
ex:dp3 a owl:DatatypeProperty ; rdfs:range xsd:decimal .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue ${JSON.stringify(escaped)} ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp2 ; owl:hasValue true ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp2 ; owl:hasValue "1"^^xsd:boolean ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp3 ; owl:hasValue ".5"^^xsd:decimal ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp3 ; owl:hasValue "5."^^xsd:decimal ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp3 ; owl:hasValue "-0"^^xsd:decimal ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp3 ; owl:hasValue "+01.500"^^xsd:decimal ] .
`,
    );
    expect(normalizeOntologyDocument(values).unsatisfiable_classes).toEqual([]);
    const written = serializeOwlOntologyTurtle(values);
    expect(written).toContain('"line1\\n\\"quoted\\"\\\\"');
    const reparsed = parseOwlOntologyTurtle(written, {
      reasoning_profile: 'signet-owl-profile-v11',
    });
    expect(
      normalizedOntologySemanticSignature(ontologyDocumentFromProjected(reparsed, 'skill_area')),
    ).toBe(normalizedOntologySemanticSignature(values));

    // Literal length boundary.
    expect(
      unsatClasses(
        turtleDocument(
          `ex:c a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:string .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue "${'a'.repeat(1000)}" ] .
`,
        ),
      ),
    ).toEqual([]);
    let lengthError: unknown;
    try {
      turtleDocument(
        `ex:c a owl:Class . ex:dp a owl:DatatypeProperty ; rdfs:range xsd:string .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue "${'a'.repeat(1001)}" ] .
`,
      );
    } catch (err) {
      lengthError = err;
    }
    expect(lengthError).toBeInstanceOf(OwlOntologyError);
    expect((lengthError as OwlOntologyError).code).toBe('OWL_LIMIT_EXCEEDED');
  });

  it('bounds materialized data facts per class and keeps imports kind-safe', () => {
    const propertyLines: string[] = ['ex:p0 a owl:DatatypeProperty .'];
    for (let index = 1; index < 512; index += 1) {
      propertyLines.push(
        `ex:p${index} a owl:DatatypeProperty ; rdfs:subPropertyOf ex:p${index - 1} .`,
      );
    }
    const budgetBodyForOwners = (ownerCount: number): string => {
      const owners: string[] = [];
      for (let index = 0; index < ownerCount; index += 1) {
        owners.push(
          `ex:s${index} a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p511 ; owl:hasValue ${index} ] .`,
        );
      }
      return `${propertyLines.join('\n')}\n${owners.join('\n')}\nex:target a owl:Class ; rdfs:subClassOf ${Array.from({ length: ownerCount }, (_, index) => `ex:s${index}`).join(', ')} .\n`;
    };
    // 16 * 512 = 8192 materialized facts is allowed; 17 * 512 exceeds the cap.
    expect(
      normalizeOntologyDocument(turtleDocument(budgetBodyForOwners(16))).unsatisfiable_classes,
    ).toEqual([]);
    let spent: unknown;
    try {
      normalizeOntologyDocument(turtleDocument(budgetBodyForOwners(17)));
    } catch (err) {
      spent = err;
    }
    expect(spent).toBeInstanceOf(OntologyNormalizationError);
    expect((spent as OntologyNormalizationError).code).toBe('OWL_REASONING_BUDGET_EXCEEDED');
    expect((spent as OntologyNormalizationError).message).toMatch(/8192/);
    expect((spent as OntologyNormalizationError).message).toMatch(/target/);

    const ref: OntologyImportRef = {
      ontology_version: 'imported/v1',
      sha256: 'a'.repeat(64),
    };
    const root: OntologyDocument = {
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v11',
      concepts: [{ id: 'a' }],
      disjoint: [],
      properties: [{ id: 'p', kind: 'data' }],
      imports: [ref],
      equivalences: [],
      subclass_expressions: [],
    };
    const imported: OntologyDocument = {
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v11',
      concepts: [{ id: 'a' }],
      disjoint: [],
      properties: [{ id: 'p' }],
      imports: [],
      equivalences: [],
      subclass_expressions: [],
    };
    let kindError: unknown;
    try {
      mergeImportedOntologyDocuments({ root, imported: [imported], direct_imports: [ref] });
    } catch (err) {
      kindError = err;
    }
    expect(kindError).toMatchObject({ code: 'OWL_PROPERTY_KIND_MISMATCH' });

    let profileError: unknown;
    try {
      mergeImportedOntologyDocuments({
        root: { ...root, reasoning_profile: 'signet-owl-profile-v10', properties: [] },
        imported: [imported],
        direct_imports: [ref],
      });
    } catch (err) {
      profileError = err;
    }
    expect(profileError).toMatchObject({ code: 'ONTOLOGY_IMPORT_PROFILE_MISMATCH' });
  });

  it('refuses malformed, unsupported and pre-v11 data constructs fail-closed', () => {
    const expectParserCode = (
      body: string,
      code: string,
      profile: 'signet-owl-profile-v11' | 'signet-owl-profile-v10' = 'signet-owl-profile-v11',
    ) => {
      let caught: unknown;
      try {
        parseOwlOntologyTurtle(PREFIX + body, { reasoning_profile: profile });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(OwlOntologyError);
      expect((caught as OwlOntologyError).code).toBe(code);
    };
    const base = 'ex:a a owl:Class . ex:dp a owl:DatatypeProperty . ex:op a owl:ObjectProperty .\n';
    expectParserCode(
      base + 'ex:dp a owl:ObjectProperty .\n',
      'OWL_PROPERTY_ID_AMBIGUOUS',
    );
    expectParserCode(
      base + 'ex:dp rdfs:range xsd:string, xsd:dateTime .\n',
      'OWL_DATA_RANGE_UNSUPPORTED',
    );
    expectParserCode(
      base +
        'ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:someValuesFrom xsd:dateTime ] .\n',
      'OWL_DATA_RANGE_UNSUPPORTED',
    );
    expectParserCode(
      base +
        'ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue "x"@en ] .\n',
      'OWL_DATA_VALUE_INVALID',
    );
    expectParserCode(
      base +
        'ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue "abc"^^xsd:integer ] .\n',
      'OWL_DATA_VALUE_INVALID',
    );
    expectParserCode(
      base +
        `ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue "${'9'.repeat(1001)}"^^xsd:integer ] .\n`,
      'OWL_LIMIT_EXCEEDED',
    );
    expectParserCode(
      base +
        'ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality 101 ] .\n',
      'OWL_LIMIT_EXCEEDED',
    );
    expectParserCode(
      base +
        'ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minCardinality -1 ] .\n',
      'OWL_RESTRICTION_INVALID',
    );
    expectParserCode(
      base +
        'ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minQualifiedCardinality 1 ; owl:onClass ex:a ] .\n',
      'OWL_RESTRICTION_INVALID',
    );
    expectParserCode(
      base +
        'ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:minQualifiedCardinality 1 ] .\n',
      'OWL_RESTRICTION_INVALID',
    );
    expectParserCode(
      base +
        'ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:onDataRange xsd:integer ] .\n',
      'OWL_RESTRICTION_INVALID',
    );
    expectParserCode(
      base +
        'ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasSelf true ] .\n',
      'OWL_RESTRICTION_UNSUPPORTED',
    );
    expectParserCode(
      base +
        'ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:op ; owl:hasValue 1 ] .\n',
      'OWL_RESTRICTION_UNSUPPORTED',
    );
    expectParserCode(
      base +
        'ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:op ; owl:onDataRange xsd:integer ] .\n',
      'OWL_RESTRICTION_INVALID',
    );
    expectParserCode(
      base + 'ex:dp owl:inverseOf ex:op .\n',
      'OWL_PROPERTY_AXIOM_UNSUPPORTED',
    );
    expectParserCode(
      base + 'ex:dp owl:equivalentProperty ex:op .\n',
      'OWL_PROPERTY_AXIOM_UNSUPPORTED',
    );
    expectParserCode(
      base + 'ex:dp owl:propertyDisjointWith ex:op .\n',
      'OWL_PROPERTY_AXIOM_UNSUPPORTED',
    );
    expectParserCode(
      base + 'ex:dp owl:propertyChainAxiom ( ex:op ) .\n',
      'OWL_PROPERTY_AXIOM_UNSUPPORTED',
    );
    expectParserCode(
      base + 'ex:dp a owl:SymmetricProperty .\n',
      'OWL_PROPERTY_AXIOM_UNSUPPORTED',
    );
    expectParserCode(
      base + 'ex:dp rdfs:subPropertyOf ex:op .\n',
      'OWL_PROPERTY_KIND_MISMATCH',
    );
    expectParserCode(
      'ex:a a owl:Class . ex:op a owl:ObjectProperty .\nex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:op ; owl:hasValue 1 ] .\n',
      'OWL_RESTRICTION_UNSUPPORTED',
      'signet-owl-profile-v10',
    );
    expectParserCode(
      'ex:a a owl:Class . ex:dp a owl:DatatypeProperty .\n',
      'OWL_PROPERTY_AXIOM_UNSUPPORTED',
      'signet-owl-profile-v10',
    );

    // Legacy JSON profile guards and kind checks.
    const legacyBase = {
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v11',
      concepts: [{ id: 'a' }, { id: 'c' }],
      disjoint: [],
      properties: [{ id: 'dp', kind: 'data', range: [`${XSD}integer`] }],
      equivalences: [],
      subclass_expressions: [],
      imports: [],
    } as const;
    expect(() =>
      parseOntologyDocument({
        ...legacyBase,
        properties: [{ id: 'dp', kind: 'data', range: [`${XSD}dateTime`] }],
      }),
    ).toThrow(expect.objectContaining({ code: 'OWL_DATA_RANGE_UNSUPPORTED' }));
    expect(() =>
      parseOntologyDocument({
        ...legacyBase,
        properties: [{ id: 'dp', kind: 'data', inverse_of: 'op' }],
      }),
    ).toThrow(expect.objectContaining({ code: 'OWL_PROPERTY_AXIOM_UNSUPPORTED' }));
    expect(() =>
      parseOntologyDocument({
        ...legacyBase,
        properties: [{ id: 'dp', kind: 'data', range: [`${XSD}integer`] }, { id: 'op' }],
        subclass_expressions: [
          {
            class_id: 'a',
            expression: { type: 'dataRestriction', property: 'op', quantifier: 'some', datatype: `${XSD}integer` },
          },
        ],
      }),
    ).toThrow(expect.objectContaining({ code: 'OWL_PROPERTY_KIND_MISMATCH' }));
    expect(() =>
      parseOntologyDocument({
        ...legacyBase,
        properties: [{ id: 'dp', kind: 'data', range: [`${XSD}integer`] }, { id: 'op' }],
        subclass_expressions: [
          {
            class_id: 'a',
            expression: { type: 'restriction', property: 'dp', quantifier: 'some', target: 'c' },
          },
        ],
      }),
    ).toThrow(expect.objectContaining({ code: 'OWL_PROPERTY_KIND_MISMATCH' }));
    expect(() =>
      parseOntologyDocument({
        ...legacyBase,
        reasoning_profile: 'signet-owl-profile-v10',
      }),
    ).toThrow(expect.objectContaining({ code: 'OWL_PROPERTY_AXIOM_UNSUPPORTED' }));
    expect(() =>
      parseOntologyDocument({
        ...legacyBase,
        subclass_expressions: [
          {
            class_id: 'a',
            expression: {
              type: 'dataCardinality',
              property: 'dp',
              kind: 'min',
              value: 1,
              target: 'c',
            },
          },
        ],
      }),
    ).toThrow();
    expect(() =>
      parseOntologyDocument({
        ...legacyBase,
        reasoning_profile: 'signet-owl-profile-v10',
        properties: [],
        subclass_expressions: [
          {
            class_id: 'a',
            expression: {
              type: 'dataHasValue',
              property: 'dp',
              value: '1',
              datatype: `${XSD}integer`,
            },
          },
        ],
      }),
    ).toThrow(expect.objectContaining({ code: 'OWL_RESTRICTION_UNSUPPORTED' }));
    for (const expression of [
      {
        type: 'dataRestriction',
        property: 'dp',
        quantifier: 'some',
        datatype: `${XSD}integer`,
      },
      {
        type: 'dataCardinality',
        property: 'dp',
        kind: 'min',
        value: 1,
      },
    ]) {
      expect(() =>
        parseOntologyDocument({
          ...legacyBase,
          reasoning_profile: 'signet-owl-profile-v10',
          properties: [],
          subclass_expressions: [{ class_id: 'a', expression }],
        }),
      ).toThrow(expect.objectContaining({ code: 'OWL_RESTRICTION_UNSUPPORTED' }));
    }
    expect(() =>
      parseOntologyDocument({
        ...legacyBase,
        properties: [
          {
            id: 'dp',
            kind: 'data',
            equivalent_properties: [],
            disjoint_properties: [],
            property_chains: [],
          },
        ],
      }),
    ).not.toThrow();
    expect(() =>
      parseOntologyDocument({
        ...legacyBase,
        subclass_expressions: [
          {
            class_id: 'a',
            expression: {
              type: 'dataHasValue',
              property: 'dp',
              value: 'hi',
              datatype: `${XSD}string`,
              language: 'en',
            },
          },
        ],
      }),
    ).toThrow(expect.objectContaining({ code: 'OWL_DATA_VALUE_INVALID' }));
    expect(() =>
      parseOntologyDocument({
        ...legacyBase,
        subclass_expressions: [
          {
            class_id: 'a',
            expression: {
              type: 'dataHasValue',
              property: 'dp',
              value: '1',
              datatype: `${XSD}integer`,
              target: 'c',
            },
          },
        ],
      }),
    ).toThrow(expect.objectContaining({ code: 'OWL_RESTRICTION_INVALID' }));

    // Direct normalization guard rejects data properties pre-v11.
    let caughtNormalize: unknown;
    try {
      normalizeOntologyDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v10',
        concepts: [{ id: 'a' }],
        disjoint: [],
        properties: [{ id: 'dp', kind: 'data', range: [`${XSD}integer`] }],
      } as OntologyDocument);
    } catch (err) {
      caughtNormalize = err;
    }
    expect(caughtNormalize).toBeInstanceOf(OntologyNormalizationError);
    expect((caughtNormalize as OntologyNormalizationError).code).toBe(
      'OWL_PROPERTY_AXIOM_UNSUPPORTED',
    );
  });

  it('merges imported data property closures, enforces profile rank, and reports drift', async () => {
    const { app, token } = await buildTestApp();
    const baseBody = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ex: <urn:example:v11:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class .
ex:dp a owl:DatatypeProperty ; rdfs:domain ex:a ; rdfs:range xsd:integer .
`;
    const base = await postPackage(app, token, {
      ontology_version: 'v11-import-base/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v11',
      ontology: baseBody,
    });
    expect(base.status).toBe(201);
    const basePkg = ((await base.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    expect(basePkg.reasoning_profile).toBe('signet-owl-profile-v11');
    expect(basePkg.normalized_axiom_counts.properties).toBe(1);
    const ref = { ontology_version: basePkg.ontology_version, sha256: basePkg.sha256 };
    const root = await postPackage(app, token, {
      ontology_version: 'v11-import-root/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v11',
      ontology: `${PREFIX}ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(ref)}> .
ex:local a owl:Class .
ex:local rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:someValuesFrom xsd:integer ] .
`,
    });
    expect(root.status).toBe(201);
    const rootPkg = ((await root.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    expect(rootPkg.reasoning_profile).toBe('signet-owl-profile-v11');
    expect(rootPkg.imports).toEqual([`${ref.ontology_version}@sha256:${ref.sha256}`]);
    expect(rootPkg.normalized_axiom_counts.properties).toBe(1);
    expect(rootPkg.normalized_axiom_counts.property_restrictions).toBe(1);

    const mid = await postPackage(app, token, {
      ontology_version: 'v11-import-mid/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v11',
      ontology: `${PREFIX}ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(ref)}> .
ex:midClass a owl:Class .
ex:dp2 a owl:DatatypeProperty ; rdfs:subPropertyOf ex:dp .
`,
    });
    expect(mid.status).toBe(201);
    const midPkg = ((await mid.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    const midRef = { ontology_version: midPkg.ontology_version, sha256: midPkg.sha256 };
    const nestedRoot = await postPackage(app, token, {
      ontology_version: 'v11-nested-import-root/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v11',
      ontology: `${PREFIX}ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(midRef)}> .
ex:local2 a owl:Class .
ex:local2 rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp2 ; owl:someValuesFrom xsd:integer ] .
`,
    });
    expect(nestedRoot.status).toBe(201);
    const nestedPkg = (
      (await nestedRoot.json()) as { ontology_package: RegistryOntologyPackageDetails }
    ).ontology_package;
    expect(nestedPkg.imports).toEqual([
      `${midRef.ontology_version}@sha256:${midRef.sha256}`,
    ]);
    expect(nestedPkg.normalized_axiom_counts.properties).toBe(2);
    expect(nestedPkg.normalized_axiom_counts.property_restrictions).toBe(1);

    const v10Root = await postPackage(app, token, {
      ontology_version: 'v10-cannot-import-v11/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v10',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:example:v11:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(ref)}> .
ex:local a owl:Class .
`,
    });
    expect(v10Root.status).toBe(400);
    await expect(v10Root.json()).resolves.toMatchObject({
      error: {
        code: 'ONTOLOGY_PACKAGE_INVALID',
        message: expect.stringMatching(/ONTOLOGY_IMPORT_PROFILE_MISMATCH/),
      },
    });

    const drift = diffOntologyDocuments(
      turtleDocument('ex:a a owl:Class .\n'),
      turtleDocument(
        'ex:a a owl:Class .\nex:dp a owl:DatatypeProperty ; rdfs:domain ex:a ; rdfs:range xsd:integer .\nex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue 1 ] .\n',
      ),
    );
    expect(drift.added_properties).toEqual([
      expect.objectContaining({
        id: 'dp',
        kind: 'data',
        domain: ['a'],
        range: [`${XSD}integer`],
      }),
    ]);
    expect(drift.added_subclass_expressions?.map((entry) => entry.expression)).toContainEqual({
      type: 'dataHasValue',
      property: 'dp',
      value: '1',
      datatype: `${XSD}integer`,
    });
  });
});
