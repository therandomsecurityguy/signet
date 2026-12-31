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
import { canonicalizeOntologyDocument } from '../../../registry/application/services/ontology-projection.js';
import {
  normalizeOntologyDocument,
  normalizedOntologySemanticSignature,
} from '../../../registry/application/services/normalized-ontology.js';
import { diffOntologyDocuments } from '../../../registry/application/services/ontology-drift.js';
import { ontologyImportUrn } from '../../../registry/application/services/ontology-imports.js';
import {
  parseOntologyDocument,
  type OntologyDocument,
} from '../../../registry/application/services/ontology-validator.js';
import type { RegistryOntologyPackageDetails } from '../../../registry/application/ports/registry-service.js';

const PREFIX = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v10:> .
ex:ontology a owl:Ontology .
`;

function turtleDocument(
  body: string,
  profile: 'signet-owl-profile-v10' | 'signet-owl-profile-v9' = 'signet-owl-profile-v10',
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
  const { token } = await deps.apiKeys.create({ owner_label: 'OWL v10 Writer' });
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

describe('OWL profile v10 object cardinality restrictions and hasSelf', () => {
  it('parses, normalizes, projects, writes and round-trips cardinality/hasSelf expressions', async () => {
    const body = `ex:a a owl:Class . ex:b a owl:Class .
ex:p a owl:ObjectProperty .
ex:selfC a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf true ] .
ex:minC a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality 2 ] .
ex:maxQ a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxQualifiedCardinality 1 ; owl:onClass ex:a ] .
ex:exactQ a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:qualifiedCardinality 1 ; owl:onClass ex:b ] .
`;
    const turtle = turtleDocument(body);
    const legacy: OntologyDocument = {
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v10',
      concepts: [{ id: 'a' }, { id: 'b' }, { id: 'selfC' }, { id: 'minC' }, { id: 'maxQ' }, { id: 'exactQ' }],
      disjoint: [],
      properties: [{ id: 'p' }],
      equivalences: [],
      subclass_expressions: [
        { class_id: 'selfC', expression: { type: 'hasSelf', property: 'p' } },
        { class_id: 'minC', expression: { type: 'cardinality', property: 'p', kind: 'min', value: 2 } },
        {
          class_id: 'maxQ',
          expression: { type: 'cardinality', property: 'p', kind: 'max', value: 1, target: 'a' },
        },
        {
          class_id: 'exactQ',
          expression: { type: 'cardinality', property: 'p', kind: 'exact', value: 1, target: 'b' },
        },
      ],
      imports: [],
    };
    const normalized = normalizeOntologyDocument(turtle);
    expect(normalized.unsatisfiable_classes).toEqual([]);
    expect(normalized.axiom_counts.property_restrictions).toBe(4);
    expect(normalizedOntologySemanticSignature(turtle)).toBe(
      normalizedOntologySemanticSignature(legacy),
    );
    const [turtleCanonical, legacyCanonical] = await Promise.all([
      canonicalizeOntologyDocument(turtle),
      canonicalizeOntologyDocument(legacy),
    ]);
    expect(turtleCanonical.sha256).toBe(legacyCanonical.sha256);
    expect(turtleCanonical.nquads).toContain('owl#hasSelf');
    expect(turtleCanonical.nquads).toContain('owl#minCardinality');
    expect(turtleCanonical.nquads).toContain('owl#maxQualifiedCardinality');
    expect(turtleCanonical.nquads).toContain('owl#qualifiedCardinality');
    expect(turtleCanonical.nquads).toContain('owl#onClass');

    const written = serializeOwlOntologyTurtle(turtle);
    expect(written).toContain('owl:hasSelf true');
    expect(written).toContain('owl:minCardinality 2');
    expect(written).toContain('owl:maxQualifiedCardinality 1');
    expect(written).toContain('owl:onClass');
    const reparsed = parseOwlOntologyTurtle(written, {
      reasoning_profile: 'signet-owl-profile-v10',
    });
    expect(
      normalizedOntologySemanticSignature(
        ontologyDocumentFromProjected(reparsed, 'skill_area'),
      ),
    ).toBe(normalizedOntologySemanticSignature(turtle));

    // Nested v7 union operand carrying cardinality round-trips.
    const nestedBody = `ex:a a owl:Class . ex:b a owl:Class . ex:c a owl:Class .
ex:p a owl:ObjectProperty .
ex:c rdfs:subClassOf [ owl:unionOf ( ex:a [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality 1 ] ) ] .
`;
    const nested = turtleDocument(nestedBody);
    const writtenNested = serializeOwlOntologyTurtle(nested);
    const reparsedNested = parseOwlOntologyTurtle(writtenNested, {
      reasoning_profile: 'signet-owl-profile-v10',
    });
    expect(
      normalizedOntologySemanticSignature(
        ontologyDocumentFromProjected(reparsedNested, 'skill_area'),
      ),
    ).toBe(normalizedOntologySemanticSignature(nested));

    // Profile v9 rejects the v10 fields/expressions.
    const v9Legacy = {
      ...legacy,
      reasoning_profile: 'signet-owl-profile-v9',
    } as OntologyDocument;
    let caughtLegacy: unknown;
    try {
      parseOntologyDocument(v9Legacy);
    } catch (err) {
      caughtLegacy = err;
    }
    expect((caughtLegacy as { code?: string }).code).toBe('OWL_RESTRICTION_UNSUPPORTED');
    for (const [header, code] of [
      ['ex:a a owl:Class .\nex:p a owl:ObjectProperty .\nex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf true ] .\n', 'OWL_RESTRICTION_UNSUPPORTED'],
      ['ex:a a owl:Class .\nex:p a owl:ObjectProperty .\nex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality 1 ] .\n', 'OWL_RESTRICTION_UNSUPPORTED'],
    ] as const) {
      let caught: unknown;
      try {
        parseOwlOntologyTurtle(PREFIX + header, {
          reasoning_profile: 'signet-owl-profile-v9',
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(OwlOntologyError);
      expect((caught as OwlOntologyError).code).toBe(code);
    }
  });

  it('executes hasSelf conflicts, domain/range, universal and single-witness consequences', () => {
    const selfBase = `ex:c a owl:Class . ex:t a owl:Class .
ex:p a owl:ObjectProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf true ] .
`;
    expect(unsatClasses(turtleDocument(selfBase))).toEqual([]);
    expect(
      unsatClasses(
        turtleDocument(selfBase.replace('ex:p a owl:ObjectProperty .', 'ex:p a owl:ObjectProperty, owl:AsymmetricProperty .')),
      ),
    ).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(selfBase.replace('ex:p a owl:ObjectProperty .', 'ex:p a owl:ObjectProperty ; owl:propertyDisjointWith ex:p .')),
      ),
    ).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(selfBase.replace('ex:p a owl:ObjectProperty .', 'ex:p a owl:ObjectProperty ; owl:propertyDisjointWith ex:q .\nex:q a owl:ObjectProperty .')),
      ),
    ).toEqual([]);

    const inverseAsymmetric = `ex:c a owl:Class . ex:t a owl:Class .
ex:p a owl:ObjectProperty, owl:AsymmetricProperty ; owl:inverseOf ex:q .
ex:q a owl:ObjectProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf true ] .
`;
    expect(unsatClasses(turtleDocument(inverseAsymmetric))).toContain('c');

    const domainRange = `ex:c a owl:Class . ex:d a owl:Class . ex:r a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:domain ex:d ; rdfs:range ex:r .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf true ] .
[] a owl:AllDisjointClasses ; owl:members ( ex:c ex:d ) .
`;
    expect(unsatClasses(turtleDocument(domainRange))).toContain('c');
    const rangeConflict = `ex:c a owl:Class . ex:d a owl:Class . ex:r a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:domain ex:d ; rdfs:range ex:r .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf true ] .
[] a owl:AllDisjointClasses ; owl:members ( ex:c ex:r ) .
`;
    expect(unsatClasses(turtleDocument(rangeConflict))).toContain('c');

    const universal = `ex:c a owl:Class . ex:t a owl:Class .
ex:p a owl:ObjectProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf true ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:allValuesFrom ex:t ] .
[] a owl:AllDisjointClasses ; owl:members ( ex:c ex:t ) .
`;
    expect(unsatClasses(turtleDocument(universal))).toContain('c');

    const functional = `ex:c a owl:Class . ex:t a owl:Class .
ex:p a owl:ObjectProperty, owl:FunctionalProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf true ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:t ] .
`;
    expect(normalizeOntologyDocument(turtleDocument(functional)).ancestors['c']).toContain('t');
    const maxOne = functional.replace(
      'ex:p a owl:ObjectProperty, owl:FunctionalProperty .',
      'ex:p a owl:ObjectProperty .',
    ).replace(
      'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf true ] .',
      'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf true ] .\nex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 1 ] .',
    );
    expect(normalizeOntologyDocument(turtleDocument(maxOne)).ancestors['c']).toContain('t');
    const maxZero = `ex:c a owl:Class .
ex:p a owl:ObjectProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf true ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 0 ] .
`;
    expect(unsatClasses(turtleDocument(maxZero))).toContain('c');
  });

  it('executes numeric, qualified, disjoint-witness and range/universal cardinality semantics', () => {
    const maxZero = `ex:c a owl:Class . ex:t a owl:Class .
ex:p a owl:ObjectProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:t ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 0 ] .
`;
    expect(unsatClasses(turtleDocument(maxZero))).toContain('c');
    expect(
      unsatClasses(turtleDocument(maxZero.split('\n').filter((line) => !line.includes('owl:someValuesFrom')).join('\n'))),
    ).toEqual([]);

    const minMax = `ex:c a owl:Class .
ex:p a owl:ObjectProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality 2 ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 1 ] .
`;
    expect(unsatClasses(turtleDocument(minMax))).toContain('c');
    const functionalMin = `ex:c a owl:Class .
ex:p a owl:ObjectProperty, owl:FunctionalProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality 2 ] .
`;
    expect(unsatClasses(turtleDocument(functionalMin))).toContain('c');

    const disjointWitnesses = `ex:c a owl:Class . ex:t1 a owl:Class . ex:t2 a owl:Class .
ex:p a owl:ObjectProperty .
[] a owl:AllDisjointClasses ; owl:members ( ex:t1 ex:t2 ) .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:t1 ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:t2 ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 1 ] .
`;
    expect(unsatClasses(turtleDocument(disjointWitnesses))).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(disjointWitnesses.replace('owl:maxCardinality 1', 'owl:maxCardinality 2')),
      ),
    ).toEqual([]);

    const qualifiedBase = `ex:c a owl:Class . ex:t1 a owl:Class . ex:t2 a owl:Class . ex:q a owl:Class .
ex:p a owl:ObjectProperty .
[] a owl:AllDisjointClasses ; owl:members ( ex:t1 ex:t2 ) .
ex:t1 rdfs:subClassOf ex:q . ex:t2 rdfs:subClassOf ex:q .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:t1 ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:t2 ] .
`;
    expect(unsatClasses(turtleDocument(qualifiedBase))).toEqual([]);
    expect(
      unsatClasses(
        turtleDocument(
          qualifiedBase +
            'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxQualifiedCardinality 1 ; owl:onClass ex:q ] .\n',
        ),
      ),
    ).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(
          qualifiedBase +
            'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxQualifiedCardinality 2 ; owl:onClass ex:q ] .\n',
        ),
      ),
    ).toEqual([]);

    const qualifiedMinMax = `ex:c a owl:Class . ex:q a owl:Class .
ex:p a owl:ObjectProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minQualifiedCardinality 2 ; owl:onClass ex:q ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxQualifiedCardinality 1 ; owl:onClass ex:q ] .
`;
    expect(unsatClasses(turtleDocument(qualifiedMinMax))).toContain('c');
    const qualifiedMinTotalMax = `ex:c a owl:Class . ex:q a owl:Class .
ex:p a owl:ObjectProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minQualifiedCardinality 2 ; owl:onClass ex:q ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 1 ] .
`;
    expect(unsatClasses(turtleDocument(qualifiedMinTotalMax))).toContain('c');

    const rangeAllQualified = `ex:c a owl:Class . ex:q a owl:Class . ex:r a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:range ex:r .
ex:r rdfs:subClassOf ex:q .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality 2 ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxQualifiedCardinality 1 ; owl:onClass ex:q ] .
`;
    expect(unsatClasses(turtleDocument(rangeAllQualified))).toContain('c');

    const qualifiedMinRangeConflict = `ex:c a owl:Class . ex:q a owl:Class . ex:r a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:range ex:r .
[] a owl:AllDisjointClasses ; owl:members ( ex:q ex:r ) .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minQualifiedCardinality 1 ; owl:onClass ex:q ] .
`;
    expect(unsatClasses(turtleDocument(qualifiedMinRangeConflict))).toContain('c');

    const minUniversalConflict = `ex:c a owl:Class . ex:u a owl:Class . ex:r a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:range ex:r .
[] a owl:AllDisjointClasses ; owl:members ( ex:u ex:r ) .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality 1 ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:allValuesFrom ex:u ] .
`;
    expect(unsatClasses(turtleDocument(minUniversalConflict))).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(minUniversalConflict.split('\n').filter((line) => !line.includes('minCardinality')).join('\n')),
      ),
    ).toEqual([]);
  });

  it('refuses malformed, unsupported and oversized cardinality/hasSelf restrictions fail-closed', () => {
    const base = PREFIX + 'ex:c a owl:Class . ex:t a owl:Class . ex:p a owl:ObjectProperty . ex:q a owl:ObjectProperty .\n';
    const expectParserCode = (body: string, code: string, profile: 'signet-owl-profile-v10' | 'signet-owl-profile-v9' = 'signet-owl-profile-v10') => {
      let caught: unknown;
      try {
        parseOwlOntologyTurtle(base + body, { reasoning_profile: profile });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(OwlOntologyError);
      expect((caught as OwlOntologyError).code).toBe(code);
    };
    expectParserCode(
      'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf false ] .\n',
      'OWL_RESTRICTION_INVALID',
    );
    expectParserCode(
      'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf "yes" ] .\n',
      'OWL_RESTRICTION_INVALID',
    );
    expectParserCode(
      'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf true ; owl:minCardinality 1 ] .\n',
      'OWL_RESTRICTION_INVALID',
    );
    expectParserCode(
      'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality -1 ] .\n',
      'OWL_RESTRICTION_INVALID',
    );
    expectParserCode(
      'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality "two" ] .\n',
      'OWL_RESTRICTION_INVALID',
    );
    expectParserCode(
      'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality 101 ] .\n',
      'OWL_LIMIT_EXCEEDED',
    );
    expectParserCode(
      'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minQualifiedCardinality 1 ] .\n',
      'OWL_RESTRICTION_INVALID',
    );
    expectParserCode(
      'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:onClass ex:t ; owl:minCardinality 1 ] .\n',
      'OWL_RESTRICTION_INVALID',
    );
    expectParserCode(
      'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality 1 ; owl:maxCardinality 2 ] .\n',
      'OWL_RESTRICTION_INVALID',
    );
    expectParserCode(
      'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minQualifiedCardinality 1 ; owl:onClass _:x ] .\n',
      'OWL_RESTRICTION_INVALID',
    );
    expectParserCode(
      'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:missing ; owl:minCardinality 1 ] .\n',
      'OWL_EXTERNAL_IRI_UNSUPPORTED',
    );
    expectParserCode(
      'ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality 1 ] .\n',
      'OWL_RESTRICTION_UNSUPPORTED',
      'signet-owl-profile-v9',
    );

    let caughtNormalize: unknown;
    try {
      normalizeOntologyDocument(
        turtleDocument(
          'ex:c a owl:Class . ex:p a owl:ObjectProperty .\nex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 101 ] .\n',
        ),
      );
    } catch (err) {
      caughtNormalize = err;
    }
    expect(caughtNormalize).toBeInstanceOf(OwlOntologyError);
    expect((caughtNormalize as OwlOntologyError).code).toBe('OWL_LIMIT_EXCEEDED');
  });

  it('merges imported cardinality/hasSelf restrictions, enforces profile rank, and reports drift expression changes', async () => {
    const { app, token } = await buildTestApp();
    const baseBody = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:example:v10:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class .
ex:p a owl:ObjectProperty .
`;
    const base = await postPackage(app, token, {
      ontology_version: 'v10-import-base/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v10',
      ontology: baseBody,
    });
    expect(base.status).toBe(201);
    const basePkg = ((await base.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    const ref = { ontology_version: basePkg.ontology_version, sha256: basePkg.sha256 };
    const root = await postPackage(app, token, {
      ontology_version: 'v10-import-root/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v10',
      ontology: `${PREFIX}ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(ref)}> .
ex:local a owl:Class .
ex:local rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf true ] .
ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 1 ] .
`,
    });
    expect(root.status).toBe(201);
    const rootPkg = ((await root.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    expect(rootPkg.reasoning_profile).toBe('signet-owl-profile-v10');

    const v9Root = await postPackage(app, token, {
      ontology_version: 'v9-cannot-import-v10/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v9',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:example:v10:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(ref)}> .
ex:local a owl:Class .
`,
    });
    expect(v9Root.status).toBe(400);
    await expect(v9Root.json()).resolves.toMatchObject({
      error: {
        code: 'ONTOLOGY_PACKAGE_INVALID',
        message: expect.stringMatching(/ONTOLOGY_IMPORT_PROFILE_MISMATCH/),
      },
    });

    const drift = diffOntologyDocuments(
      turtleDocument('ex:a a owl:Class .\nex:p a owl:ObjectProperty .\n'),
      turtleDocument(
        'ex:a a owl:Class .\nex:p a owl:ObjectProperty .\nex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minQualifiedCardinality 2 ; owl:onClass ex:a ] .\nex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf true ] .\n',
      ),
    );
    expect(drift.added_subclass_expressions?.map((entry) => entry.expression)).toEqual(
      expect.arrayContaining([
        { type: 'cardinality', property: 'p', kind: 'min', value: 2, target: 'a' },
        { type: 'hasSelf', property: 'p' },
      ]),
    );
  });
});
