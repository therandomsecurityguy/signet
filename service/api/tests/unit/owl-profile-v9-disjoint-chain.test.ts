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
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix ex: <urn:example:v9:> .
ex:ontology a owl:Ontology .
`;

function turtleDocument(
  body: string,
  profile: 'signet-owl-profile-v9' | 'signet-owl-profile-v8' = 'signet-owl-profile-v9',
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
  const { token } = await deps.apiKeys.create({ owner_label: 'OWL v9 Writer' });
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

describe('OWL profile v9 propertyDisjointWith and propertyChainAxiom', () => {
  it('parses, normalizes, projects, writes and round-trips disjointness and chains', async () => {
    const body = `ex:a a owl:Class .
ex:p a owl:ObjectProperty ; owl:propertyDisjointWith ex:q .
ex:q a owl:ObjectProperty .
ex:g a owl:ObjectProperty ; owl:propertyChainAxiom ( ex:p ex:p ) .
`;
    const turtle = turtleDocument(body);
    const legacy: OntologyDocument = {
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v9',
      concepts: [{ id: 'a' }],
      disjoint: [],
      properties: [
        { id: 'p', disjoint_properties: ['q'] },
        { id: 'q' },
        { id: 'g', property_chains: [['p', 'p']] },
      ],
      equivalences: [],
      subclass_expressions: [],
      imports: [],
    };
    const normalized = normalizeOntologyDocument(turtle);
    expect(normalized.properties).toEqual([
      {
        id: 'g',
        super_properties: [],
        property_chains: [['p', 'p']],
        domain: [],
        range: [],
      },
      {
        id: 'p',
        super_properties: [],
        disjoint_properties: ['q'],
        domain: [],
        range: [],
      },
      {
        id: 'q',
        super_properties: [],
        disjoint_properties: ['p'],
        domain: [],
        range: [],
      },
    ]);
    expect(normalizedOntologySemanticSignature(turtle)).toBe(
      normalizedOntologySemanticSignature(legacy),
    );
    const [turtleCanonical, legacyCanonical] = await Promise.all([
      canonicalizeOntologyDocument(turtle),
      canonicalizeOntologyDocument(legacy),
    ]);
    expect(turtleCanonical.sha256).toBe(legacyCanonical.sha256);
    expect(turtleCanonical.nquads).toContain('owl#propertyDisjointWith');
    expect(turtleCanonical.nquads).toContain('owl#propertyChainAxiom');
    expect(turtleCanonical.nquads).toContain('urn:sg:rdf-list:');
    expect(turtleCanonical.nquads).toContain('rdf-syntax-ns#first');

    const written = serializeOwlOntologyTurtle(turtle);
    expect(written).toContain('owl:propertyDisjointWith');
    expect(written).toContain('owl:propertyChainAxiom');
    const reparsed = parseOwlOntologyTurtle(written, {
      reasoning_profile: 'signet-owl-profile-v9',
    });
    expect(
      normalizedOntologySemanticSignature(
        ontologyDocumentFromProjected(reparsed, 'skill_area'),
      ),
    ).toBe(normalizedOntologySemanticSignature(turtle));

    // v9 fields are rejected by profile v8.
    const v8Legacy = {
      ...legacy,
      reasoning_profile: 'signet-owl-profile-v8',
    } as OntologyDocument;
    expect(() => parseOntologyDocument(v8Legacy)).toThrow(/signet-owl-profile-v9/);
    for (const header of [
      'ex:a a owl:Class .\nex:p a owl:ObjectProperty ; owl:propertyDisjointWith ex:q .\nex:q a owl:ObjectProperty .\n',
      'ex:a a owl:Class .\nex:g a owl:ObjectProperty ; owl:propertyChainAxiom ( ex:g ) .\n',
    ]) {
      let caught: unknown;
      try {
        parseOwlOntologyTurtle(PREFIX + header, {
          reasoning_profile: 'signet-owl-profile-v8',
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(OwlOntologyError);
      expect((caught as OwlOntologyError).code).toBe('OWL_PROPERTY_AXIOM_UNSUPPORTED');
    }
  });

  it('executes propertyDisjointWith through equivalence, inverse mirroring, self-disjointness and v9 asymmetric roles', () => {
    const base = `ex:c a owl:Class . ex:t a owl:Class .
ex:p a owl:ObjectProperty . ex:q a owl:ObjectProperty .
ex:s a owl:ObjectProperty ; rdfs:subPropertyOf ex:p ; rdfs:subPropertyOf ex:q .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:s ; owl:someValuesFrom ex:t ] .
`;
    expect(unsatClasses(turtleDocument(base))).toEqual([]);
    expect(
      unsatClasses(
        turtleDocument(base.replace('ex:q a owl:ObjectProperty .', 'ex:q a owl:ObjectProperty .\nex:p owl:propertyDisjointWith ex:q .')),
      ),
    ).toContain('c');

    const selfDisjoint = `ex:c a owl:Class . ex:t a owl:Class .
ex:p a owl:ObjectProperty ; owl:propertyDisjointWith ex:p .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:t ] .
`;
    expect(unsatClasses(turtleDocument(selfDisjoint))).toContain('c');
    expect(unsatClasses(turtleDocument(selfDisjoint.split('\n').filter((line) => !line.includes('ex:c rdfs:subClassOf')).join('\n')))).toEqual([]);

    const inverseMirror = `ex:c a owl:Class . ex:t a owl:Class .
ex:p a owl:ObjectProperty ; owl:inverseOf ex:q .
ex:q a owl:ObjectProperty .
ex:r a owl:ObjectProperty ; owl:inverseOf ex:s .
ex:s a owl:ObjectProperty .
ex:p owl:propertyDisjointWith ex:r .
ex:t2 a owl:ObjectProperty ; rdfs:subPropertyOf ex:q ; rdfs:subPropertyOf ex:s .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:t2 ; owl:someValuesFrom ex:t ] .
`;
    expect(unsatClasses(turtleDocument(inverseMirror))).toContain('c');
    expect(
      unsatClasses(turtleDocument(inverseMirror.split('\n').filter((line) => !line.includes('owl:propertyDisjointWith')).join('\n'))),
    ).toEqual([]);

    const equivalenceGroup = `ex:c a owl:Class . ex:t a owl:Class .
ex:p a owl:ObjectProperty ; owl:equivalentProperty ex:r .
ex:r a owl:ObjectProperty .
ex:q a owl:ObjectProperty .
ex:p owl:propertyDisjointWith ex:q .
ex:s a owl:ObjectProperty ; rdfs:subPropertyOf ex:r ; rdfs:subPropertyOf ex:q .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:s ; owl:someValuesFrom ex:t ] .
`;
    const normalizedEquiv = normalizeOntologyDocument(turtleDocument(equivalenceGroup));
    expect(normalizedEquiv.unsatisfiable_classes).toContain('c');
    expect(normalizedEquiv.properties.find((property) => property.id === 'r')?.disjoint_properties).toEqual(['q']);

    // v9 adds the sound asymmetric => disjoint(R, R^-1) role consequence;
    // the same document under profile v8 keeps v8 behavior.
    const asymmetricBody = `ex:c a owl:Class . ex:t a owl:Class .
ex:p a owl:ObjectProperty, owl:AsymmetricProperty ; owl:inverseOf ex:q .
ex:q a owl:ObjectProperty .
ex:s a owl:ObjectProperty ; rdfs:subPropertyOf ex:p ; rdfs:subPropertyOf ex:q .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:s ; owl:someValuesFrom ex:t ] .
`;
    expect(unsatClasses(turtleDocument(asymmetricBody, 'signet-owl-profile-v9'))).toContain('c');
    expect(unsatClasses(turtleDocument(asymmetricBody, 'signet-owl-profile-v8'))).toEqual([]);
  });

  it('executes propertyChainAxiom including transitive-style chains, inverse mirrors and length-one chains', () => {
    const base = `ex:c a owl:Class . ex:t1 a owl:Class . ex:t2 a owl:Class . ex:bad a owl:Class .
ex:parentOf a owl:ObjectProperty .
ex:grandparentOf a owl:ObjectProperty .
[] a owl:AllDisjointClasses ; owl:members ( ex:t2 ex:bad ) .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:parentOf ; owl:someValuesFrom ex:t1 ] .
ex:t1 rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:parentOf ; owl:someValuesFrom ex:t2 ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:grandparentOf ; owl:allValuesFrom ex:bad ] .
`;
    expect(unsatClasses(turtleDocument(base))).toEqual([]);
    const chained = base.replace(
      'ex:grandparentOf a owl:ObjectProperty .',
      'ex:grandparentOf a owl:ObjectProperty ; owl:propertyChainAxiom ( ex:parentOf ex:parentOf ) .',
    );
    expect(unsatClasses(turtleDocument(chained))).toContain('c');
    expect(() =>
      normalizeOntologyDocument(turtleDocument(chained)),
    ).not.toThrow();
    expect(normalizeOntologyDocument(turtleDocument(chained)).unsatisfiable_classes).toContain('c');

    // Inverse mirror of the chain: parentOf^-1 = childOf, grandparentOf^-1 = grandchildOf.
    const inverseBody = `ex:c a owl:Class . ex:t1 a owl:Class . ex:t2 a owl:Class . ex:bad a owl:Class .
ex:parentOf a owl:ObjectProperty ; owl:inverseOf ex:childOf .
ex:childOf a owl:ObjectProperty .
ex:grandparentOf a owl:ObjectProperty ; owl:inverseOf ex:grandchildOf .
ex:grandchildOf a owl:ObjectProperty .
ex:grandparentOf owl:propertyChainAxiom ( ex:parentOf ex:parentOf ) .
[] a owl:AllDisjointClasses ; owl:members ( ex:t2 ex:bad ) .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:childOf ; owl:someValuesFrom ex:t1 ] .
ex:t1 rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:childOf ; owl:someValuesFrom ex:t2 ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:grandchildOf ; owl:allValuesFrom ex:bad ] .
`;
    expect(unsatClasses(turtleDocument(inverseBody))).toContain('c');
    expect(
      unsatClasses(
        turtleDocument(
          inverseBody.split('\n').filter((line) => !line.includes('owl:propertyChainAxiom')).join('\n'),
        ),
      ),
    ).toEqual([]);

    // Length-one chain behaves as a subproperty axiom.
    const lengthOneBase = `ex:c a owl:Class . ex:t a owl:Class . ex:d a owl:Class .
ex:q a owl:ObjectProperty ; rdfs:domain ex:d .
ex:r a owl:ObjectProperty .
[] a owl:AllDisjointClasses ; owl:members ( ex:c ex:d ) .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:r ; owl:someValuesFrom ex:t ] .
`;
    expect(unsatClasses(turtleDocument(lengthOneBase))).toEqual([]);
    const lengthOne = lengthOneBase.replace(
      'ex:r a owl:ObjectProperty .',
      'ex:r a owl:ObjectProperty .\nex:q owl:propertyChainAxiom ( ex:r ) .',
    );
    expect(unsatClasses(turtleDocument(lengthOne))).toContain('c');

    // Equivalence-group chain member canonicalization.
    const equivalenceChain = `ex:c a owl:Class . ex:t1 a owl:Class . ex:t2 a owl:Class . ex:bad a owl:Class .
ex:p a owl:ObjectProperty ; owl:equivalentProperty ex:p2 .
ex:p2 a owl:ObjectProperty .
ex:g a owl:ObjectProperty ; owl:propertyChainAxiom ( ex:p2 ex:p2 ) .
[] a owl:AllDisjointClasses ; owl:members ( ex:t2 ex:bad ) .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:t1 ] .
ex:t1 rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p2 ; owl:someValuesFrom ex:t2 ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:g ; owl:allValuesFrom ex:bad ] .
`;
    const normalizedEquivalenceChain = normalizeOntologyDocument(turtleDocument(equivalenceChain));
    expect(normalizedEquivalenceChain.unsatisfiable_classes).toContain('c');
    expect(normalizedEquivalenceChain.properties.find((property) => property.id === 'g')?.property_chains).toEqual([
      ['p', 'p'],
    ]);
  });

  it('refuses malformed, cyclic, oversized and invalid-subject chain/disjoint axioms fail-closed', () => {
    const prefixWithConcept = PREFIX + 'ex:c a owl:Class .\n';
    const expectParserCode = (body: string, code: string, profile: 'signet-owl-profile-v9' | 'signet-owl-profile-v8' = 'signet-owl-profile-v9') => {
      let caught: unknown;
      try {
        parseOwlOntologyTurtle(prefixWithConcept + body, { reasoning_profile: profile });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(OwlOntologyError);
      expect((caught as OwlOntologyError).code).toBe(code);
    };
    expectParserCode(
      'ex:g a owl:ObjectProperty ; owl:propertyChainAxiom ( ) .\n',
      'OWL_PROPERTY_CHAIN_INVALID',
    );
    expectParserCode(
      'ex:g a owl:ObjectProperty ; owl:propertyChainAxiom ( ex:missing ) .\n',
      'OWL_EXTERNAL_IRI_UNSUPPORTED',
    );
    expectParserCode(
      'ex:p a owl:ObjectProperty .\nex:g a owl:ObjectProperty ; owl:propertyChainAxiom ( ' +
        Array.from({ length: 9 }, () => 'ex:p').join(' ') +
        ' ) .\n',
      'OWL_LIMIT_EXCEEDED',
    );
    expectParserCode(
      'ex:p a owl:ObjectProperty .\n_:l rdf:first ex:p ; rdf:rest _:l .\nex:g a owl:ObjectProperty ; owl:propertyChainAxiom _:l .\n',
      'OWL_LIST_CYCLE',
    );
    expectParserCode(
      'ex:g owl:propertyChainAxiom ( ex:g ) .\n',
      'OWL_PROPERTY_AXIOM_UNSUPPORTED',
    );
    expectParserCode(
      'ex:g a owl:ObjectProperty ; owl:propertyDisjointWith ex:missing .\n',
      'OWL_EXTERNAL_IRI_UNSUPPORTED',
      'signet-owl-profile-v9',
    );
    expectParserCode(
      'ex:p a owl:ObjectProperty .\nex:q a owl:ObjectProperty .\nex:p owl:propertyDisjointWith ex:q .\n',
      'OWL_PROPERTY_AXIOM_UNSUPPORTED',
      'signet-owl-profile-v8',
    );
  });

  it('merges imported property axioms, enforces profile rank, and reports drift fields', async () => {
    const { app, token } = await buildTestApp();
    const baseBody = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix ex: <urn:example:v9:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class .
ex:p a owl:ObjectProperty .
ex:q a owl:ObjectProperty .
ex:g a owl:ObjectProperty .
`;
    const base = await postPackage(app, token, {
      ontology_version: 'v9-import-base/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v9',
      ontology: baseBody,
    });
    expect(base.status).toBe(201);
    const basePkg = ((await base.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    const ref = { ontology_version: basePkg.ontology_version, sha256: basePkg.sha256 };
    const root = await postPackage(app, token, {
      ontology_version: 'v9-import-root/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v9',
      ontology: `${PREFIX}ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(ref)}> .
ex:local a owl:Class .
ex:p owl:propertyDisjointWith ex:q .
ex:g owl:propertyChainAxiom ( ex:p ex:p ) .
`,
    });
    expect(root.status).toBe(201);
    const rootPkg = ((await root.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    expect(rootPkg.reasoning_profile).toBe('signet-owl-profile-v9');

    const v8Root = await postPackage(app, token, {
      ontology_version: 'v8-cannot-import-v9/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v8',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:example:v9:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(ref)}> .
ex:local a owl:Class .
`,
    });
    expect(v8Root.status).toBe(400);
    await expect(v8Root.json()).resolves.toMatchObject({
      error: {
        code: 'ONTOLOGY_PACKAGE_INVALID',
        message: expect.stringMatching(/ONTOLOGY_IMPORT_PROFILE_MISMATCH/),
      },
    });

    const drift = diffOntologyDocuments(
      turtleDocument('ex:a a owl:Class .\nex:p a owl:ObjectProperty .\nex:q a owl:ObjectProperty .\n'),
      turtleDocument(
        'ex:a a owl:Class .\nex:p a owl:ObjectProperty ; owl:propertyDisjointWith ex:q .\nex:q a owl:ObjectProperty .\nex:g a owl:ObjectProperty ; owl:propertyChainAxiom ( ex:p ex:p ) .\n',
      ),
    );
    expect(drift.changed_properties?.[0]).toMatchObject({
      property_id: 'p',
      target: { disjoint_properties: ['q'] },
    });
    expect(drift.added_properties?.[0]).toMatchObject({
      id: 'g',
      property_chains: [['p', 'p']],
    });
  });
});
