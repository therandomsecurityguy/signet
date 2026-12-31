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
  assertOntologySatisfiable,
  normalizeOntologyDocument,
  normalizedOntologySemanticSignature,
  OntologyNormalizationError,
} from '../../../registry/application/services/normalized-ontology.js';
import { diffOntologyDocuments } from '../../../registry/application/services/ontology-drift.js';
import {
  ontologyImportUrn,
} from '../../../registry/application/services/ontology-imports.js';
import {
  parseOntologyDocument,
  type OntologyDocument,
} from '../../../registry/application/services/ontology-validator.js';
import type { RegistryOntologyPackageDetails } from '../../../registry/application/ports/registry-service.js';

const PREFIX = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v8:> .
ex:ontology a owl:Ontology .
`;

function turtleDocument(body: string, profile: 'signet-owl-profile-v8' | 'signet-owl-profile-v7' = 'signet-owl-profile-v8'): OntologyDocument {
  const projected = parseOwlOntologyTurtle(PREFIX + body, { reasoning_profile: profile });
  return ontologyDocumentFromProjected(projected, 'skill_area');
}

function unsatClasses(document: OntologyDocument): string[] {
  const normalized = normalizeOntologyDocument(document);
  if (normalized.unsatisfiable_classes.length > 0) {
    return normalized.unsatisfiable_classes;
  }
  return [];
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
  const { token } = await deps.apiKeys.create({ owner_label: 'OWL v8 Writer' });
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

describe('OWL profile v8 property characteristics and owl:inverseOf', () => {
  it('parses, normalizes, projects, writes and round-trips characteristics and inverseOf', async () => {
    const body = `ex:a a owl:Class .
ex:b a owl:Class .
ex:c a owl:Class .
ex:d a owl:Class .
ex:p a owl:ObjectProperty, owl:FunctionalProperty, owl:TransitiveProperty ;
  owl:inverseOf ex:q ; rdfs:domain ex:a ; rdfs:range ex:b .
ex:q a owl:ObjectProperty, owl:InverseFunctionalProperty ;
  rdfs:domain ex:c ; rdfs:range ex:d .
`;
    const turtle = turtleDocument(body);
    const legacy: OntologyDocument = {
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v8',
      concepts: [{ id: 'a' }, { id: 'b' }, { id: 'c' }, { id: 'd' }],
      disjoint: [],
      properties: [
        {
          id: 'p',
          inverse_of: 'q',
          characteristics: ['functional', 'transitive'],
          domain: ['a'],
          range: ['b'],
        },
        {
          id: 'q',
          characteristics: ['inverse_functional'],
          domain: ['c'],
          range: ['d'],
        },
      ],
      equivalences: [],
      subclass_expressions: [],
      imports: [],
    };
    const normalized = normalizeOntologyDocument(turtle);
    expect(normalized.properties).toEqual([
      {
        id: 'p',
        super_properties: [],
        inverse_of: 'q',
        characteristics: ['functional', 'transitive'],
        domain: ['a'],
        range: ['b'],
      },
      {
        id: 'q',
        super_properties: [],
        inverse_of: 'p',
        characteristics: ['inverse_functional', 'transitive'],
        domain: ['c'],
        range: ['d'],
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
    expect(turtleCanonical.nquads).toContain('owl#FunctionalProperty');
    expect(turtleCanonical.nquads).toContain('owl#InverseFunctionalProperty');
    expect(turtleCanonical.nquads).toContain('owl#TransitiveProperty');
    expect(turtleCanonical.nquads).toContain('owl#inverseOf');

    const written = serializeOwlOntologyTurtle(turtle);
    expect(written).toContain('owl:FunctionalProperty');
    expect(written).toContain('owl:inverseOf');
    const reparsed = parseOwlOntologyTurtle(written, {
      reasoning_profile: 'signet-owl-profile-v8',
    });
    expect(
      normalizedOntologySemanticSignature(
        ontologyDocumentFromProjected(reparsed, 'skill_area'),
      ),
    ).toBe(normalizedOntologySemanticSignature(turtle));

    // Legacy JSON v8 fields are gated by profile v8.
    const v7Legacy = { ...legacy, reasoning_profile: 'signet-owl-profile-v7' } as OntologyDocument;
    expect(() => parseOntologyDocument(v7Legacy)).toThrow(/signet-owl-profile-v8/);
    let caught: unknown;
    try {
      parseOwlOntologyTurtle(PREFIX + body, {
        reasoning_profile: 'signet-owl-profile-v7',
      });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(OwlOntologyError);
    expect((caught as OwlOntologyError).code).toBe('OWL_PROPERTY_AXIOM_UNSUPPORTED');
  });

  it('handles self-inverse properties, inverse conflicts, role cycles and invalid subjects fail-closed', () => {
    const selfInverse = turtleDocument(
      'ex:c a owl:Class .\nex:p a owl:ObjectProperty ; owl:inverseOf ex:p .\n',
    );
    expect(normalizeOntologyDocument(selfInverse).properties).toEqual([
      {
        id: 'p',
        super_properties: [],
        characteristics: ['symmetric'],
        domain: [],
        range: [],
      },
    ]);

    const expectCode = (body: string, code: string) => {
      let caught: unknown;
      try {
        normalizeOntologyDocument(turtleDocument(body));
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(OntologyNormalizationError);
      expect((caught as OntologyNormalizationError).code).toBe(code);
    };
    expectCode(
      `ex:c a owl:Class .
ex:p a owl:ObjectProperty, owl:SymmetricProperty ; owl:inverseOf ex:q .
ex:q a owl:ObjectProperty .
`,
      'OWL_PROPERTY_INVERSE_CONFLICT',
    );
    expectCode(
      `ex:c a owl:Class .
ex:p a owl:ObjectProperty ; owl:inverseOf ex:q .
ex:q a owl:ObjectProperty ; owl:inverseOf ex:r .
ex:r a owl:ObjectProperty .
`,
      'OWL_PROPERTY_INVERSE_CONFLICT',
    );
    expectCode(
      `ex:c a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:subPropertyOf ex:q .
ex:q a owl:ObjectProperty ; owl:inverseOf ex:p .
`,
      'OWL_PROPERTY_CYCLE',
    );

    for (const invalid of [
      'ex:c a owl:Class .\nex:p a owl:FunctionalProperty .\n',
      'ex:c a owl:Class .\nex:p owl:inverseOf ex:q .\nex:q a owl:ObjectProperty .\n',
    ]) {
      let caught: unknown;
      try {
        parseOwlOntologyTurtle(PREFIX + invalid, {
          reasoning_profile: 'signet-owl-profile-v8',
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(OwlOntologyError);
      expect((caught as OwlOntologyError).code).toBe('OWL_PROPERTY_AXIOM_UNSUPPORTED');
    }
  });

  it('merges functional witnesses and inverse-functional witnesses via inverse roles', () => {
    const base = `ex:c a owl:Class .
ex:t1 a owl:Class .
ex:t2 a owl:Class .
ex:p a owl:ObjectProperty .
[] a owl:AllDisjointClasses ; owl:members ( ex:t1 ex:t2 ) .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:t1 ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:t2 ] .
`;
    expect(unsatClasses(turtleDocument(base))).toEqual([]);
    expect(unsatClasses(turtleDocument(base.replace('ex:p a owl:ObjectProperty .', 'ex:p a owl:ObjectProperty, owl:FunctionalProperty .')))).toContain('c');

    const inverseBase = `ex:c a owl:Class .
ex:t1 a owl:Class .
ex:t2 a owl:Class .
ex:p a owl:ObjectProperty .
ex:q a owl:ObjectProperty ; owl:inverseOf ex:p .
[] a owl:AllDisjointClasses ; owl:members ( ex:t1 ex:t2 ) .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:q ; owl:someValuesFrom ex:t1 ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:q ; owl:someValuesFrom ex:t2 ] .
`;
    expect(unsatClasses(turtleDocument(inverseBase))).toEqual([]);
    const inverseFunctional = inverseBase.replace(
      'ex:p a owl:ObjectProperty .',
      'ex:p a owl:ObjectProperty, owl:InverseFunctionalProperty .',
    );
    expect(unsatClasses(turtleDocument(inverseFunctional))).toContain('c');

    // Functional properties inherit to subproperties.
    const subBase = `ex:c a owl:Class .
ex:t1 a owl:Class .
ex:t2 a owl:Class .
ex:s a owl:ObjectProperty ; rdfs:subPropertyOf ex:p .
ex:p a owl:ObjectProperty, owl:FunctionalProperty .
[] a owl:AllDisjointClasses ; owl:members ( ex:t1 ex:t2 ) .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:s ; owl:someValuesFrom ex:t1 ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:s ; owl:someValuesFrom ex:t2 ] .
`;
    expect(unsatClasses(turtleDocument(subBase))).toContain('c');
  });

  it('propagates transitive existential facts and reports fail-closed registration errors', async () => {
    const base = `ex:c a owl:Class .
ex:t a owl:Class .
ex:u a owl:Class .
ex:bad a owl:Class .
ex:p a owl:ObjectProperty .
[] a owl:AllDisjointClasses ; owl:members ( ex:u ex:bad ) .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:t ] .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:allValuesFrom ex:bad ] .
ex:t rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:u ] .
`;
    expect(unsatClasses(turtleDocument(base))).toEqual([]);
    const transitive = base.replace(
      'ex:p a owl:ObjectProperty .',
      'ex:p a owl:ObjectProperty, owl:TransitiveProperty .',
    );
    expect(unsatClasses(turtleDocument(transitive))).toContain('c');
    expect(() => assertOntologySatisfiable(turtleDocument(transitive))).toThrow(OntologyNormalizationError);

    const { app, token } = await buildTestApp();
    const rejected = await postPackage(app, token, {
      ontology_version: 'v8-unsat/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v8',
      ontology: PREFIX + transitive,
    });
    expect(rejected.status).toBe(400);
    await expect(rejected.json()).resolves.toMatchObject({
      error: { code: 'ONTOLOGY_PACKAGE_INVALID' },
    });
  });

  it('executes symmetric, inverseOf, domain/range swap and inverse universal propagation', () => {
    const symmetricBase = `ex:c a owl:Class .
ex:t a owl:Class .
ex:u a owl:Class .
ex:d a owl:Class .
ex:r a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:domain ex:d ; rdfs:range ex:r .
[] a owl:AllDisjointClasses ; owl:members ( ex:t ex:d ) .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:t ] .
`;
    expect(unsatClasses(turtleDocument(symmetricBase))).toEqual([]);
    const symmetric = symmetricBase.replace(
      'ex:p a owl:ObjectProperty ;',
      'ex:p a owl:ObjectProperty, owl:SymmetricProperty ;',
    );
    expect(unsatClasses(turtleDocument(symmetric))).toContain('c');

    const symmetricUniversal = `ex:c a owl:Class .
ex:t a owl:Class .
ex:u a owl:Class .
ex:p a owl:ObjectProperty, owl:SymmetricProperty .
[] a owl:AllDisjointClasses ; owl:members ( ex:c ex:u ) .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:t ] .
ex:t rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:allValuesFrom ex:u ] .
`;
    expect(unsatClasses(turtleDocument(symmetricUniversal))).toContain('c');

    const inverseBase = `ex:c a owl:Class .
ex:t a owl:Class .
ex:u a owl:Class .
ex:d a owl:Class .
ex:r a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:domain ex:d ; rdfs:range ex:r .
ex:q a owl:ObjectProperty .
[] a owl:AllDisjointClasses ; owl:members ( ex:c ex:r ) .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:q ; owl:someValuesFrom ex:t ] .
`;
    expect(unsatClasses(turtleDocument(inverseBase))).toEqual([]);
    const inverseSwap = inverseBase.replace(
      'ex:q a owl:ObjectProperty .',
      'ex:q a owl:ObjectProperty ; owl:inverseOf ex:p .',
    );
    expect(unsatClasses(turtleDocument(inverseSwap))).toContain('c');

    const inverseUniversalBase = `ex:c a owl:Class .
ex:t a owl:Class .
ex:u a owl:Class .
ex:p a owl:ObjectProperty .
ex:q a owl:ObjectProperty .
[] a owl:AllDisjointClasses ; owl:members ( ex:c ex:u ) .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:t ] .
ex:t rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:q ; owl:allValuesFrom ex:u ] .
`;
    expect(unsatClasses(turtleDocument(inverseUniversalBase))).toEqual([]);
    const inverseUniversal = inverseUniversalBase.replace(
      'ex:q a owl:ObjectProperty .',
      'ex:q a owl:ObjectProperty ; owl:inverseOf ex:p .',
    );
    expect(unsatClasses(turtleDocument(inverseUniversal))).toContain('c');
  });

  it('executes reflexive domain/range, universal and upward subproperty inheritance', () => {
    const reflexiveDomain = `ex:c a owl:Class .
ex:d a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:domain ex:d .
[] a owl:AllDisjointClasses ; owl:members ( ex:c ex:d ) .
`;
    expect(unsatClasses(turtleDocument(reflexiveDomain))).toEqual([]);
    const reflexive = reflexiveDomain.replace(
      'ex:p a owl:ObjectProperty ;',
      'ex:p a owl:ObjectProperty, owl:ReflexiveProperty ;',
    );
    expect(unsatClasses(turtleDocument(reflexive))).toContain('c');

    const reflexiveUp = `ex:c a owl:Class .
ex:d a owl:Class .
ex:p a owl:ObjectProperty, owl:ReflexiveProperty .
ex:q a owl:ObjectProperty ; rdfs:range ex:d .
[] a owl:AllDisjointClasses ; owl:members ( ex:c ex:d ) .
ex:p rdfs:subPropertyOf ex:q .
`;
    // p <= q and p reflexive: q inherits reflexivity, so q's range d
    // constrains every class and c becomes disjoint-with-self.
    expect(unsatClasses(turtleDocument(reflexiveUp))).toContain('c');

    const reflexiveUniversal = `ex:c a owl:Class .
ex:t a owl:Class .
ex:p a owl:ObjectProperty, owl:ReflexiveProperty .
[] a owl:AllDisjointClasses ; owl:members ( ex:c ex:t ) .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:allValuesFrom ex:t ] .
`;
    expect(unsatClasses(turtleDocument(reflexiveUniversal))).toContain('c');
  });

  it('handles asymmetric/irreflexive empty roles, conflicts and inverse emptiness', () => {
    const emptyBase = `ex:c a owl:Class .
ex:t a owl:Class .
ex:p a owl:ObjectProperty, owl:SymmetricProperty, owl:AsymmetricProperty .
ex:s a owl:ObjectProperty ; rdfs:subPropertyOf ex:p .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:s ; owl:someValuesFrom ex:t ] .
`;
    expect(unsatClasses(turtleDocument(emptyBase))).toContain('c');

    const inverseEmpty = `ex:c a owl:Class .
ex:t a owl:Class .
ex:p a owl:ObjectProperty, owl:SymmetricProperty, owl:AsymmetricProperty .
ex:s a owl:ObjectProperty ; rdfs:subPropertyOf ex:p .
ex:q a owl:ObjectProperty ; owl:inverseOf ex:s .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:q ; owl:someValuesFrom ex:t ] .
`;
    expect(unsatClasses(turtleDocument(inverseEmpty))).toContain('c');

    const globalConflict = `ex:c a owl:Class .
ex:p a owl:ObjectProperty, owl:ReflexiveProperty, owl:IrreflexiveProperty .
`;
    expect(unsatClasses(turtleDocument(globalConflict))).toContain('c');

    const asymmetricReflexive = `ex:c a owl:Class .
ex:p a owl:ObjectProperty, owl:ReflexiveProperty, owl:AsymmetricProperty .
`;
    expect(unsatClasses(turtleDocument(asymmetricReflexive))).toContain('c');

    const validAsymmetric = `ex:c a owl:Class .
ex:t a owl:Class .
ex:p a owl:ObjectProperty, owl:AsymmetricProperty .
ex:c rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:t ] .
`;
    expect(unsatClasses(turtleDocument(validAsymmetric))).toEqual([]);
  });

  it('merges imported property axioms, enforces profile rank, and reports drift property fields', async () => {
    const { app, token } = await buildTestApp();
    const baseBody = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v8:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class .
ex:b a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:label "P" ; rdfs:domain ex:a ; rdfs:range ex:b ;
  owl:inverseOf ex:q .
ex:q a owl:ObjectProperty ; rdfs:label "Q" .
`;
    const base = await postPackage(app, token, {
      ontology_version: 'v8-import-base/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v8',
      ontology: baseBody,
    });
    expect(base.status).toBe(201);
    const basePkg = ((await base.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    const ref = { ontology_version: basePkg.ontology_version, sha256: basePkg.sha256 };
    const root = await postPackage(app, token, {
      ontology_version: 'v8-import-root/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v8',
      ontology: `${PREFIX}ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(ref)}> .
ex:local a owl:Class .
ex:p owl:inverseOf ex:q .
ex:p a owl:FunctionalProperty .
`,
    });
    expect(root.status).toBe(201);
    const rootPkg = ((await root.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    expect(rootPkg.reasoning_profile).toBe('signet-owl-profile-v8');

    const v7Root = await postPackage(app, token, {
      ontology_version: 'v7-cannot-import-v8/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v7',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:example:v8import:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(ref)}> .
ex:local a owl:Class .
`,
    });
    expect(v7Root.status).toBe(400);
    await expect(v7Root.json()).resolves.toMatchObject({
      error: {
        code: 'ONTOLOGY_PACKAGE_INVALID',
        message: expect.stringMatching(/ONTOLOGY_IMPORT_PROFILE_MISMATCH/),
      },
    });

    const conflictRoot = await postPackage(app, token, {
      ontology_version: 'v8-import-conflict/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v8',
      ontology: `${PREFIX}ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(ref)}> .
ex:local a owl:Class .
ex:r a owl:ObjectProperty .
ex:p owl:inverseOf ex:r .
`,
    });
    expect(conflictRoot.status).toBe(400);
    await expect(conflictRoot.json()).resolves.toMatchObject({
      error: { code: 'ONTOLOGY_PACKAGE_INVALID' },
    });

    const drift = diffOntologyDocuments(
      turtleDocument('ex:a a owl:Class .\nex:p a owl:ObjectProperty .\n'),
      turtleDocument(
        'ex:a a owl:Class .\nex:p a owl:ObjectProperty, owl:FunctionalProperty .\nex:q a owl:ObjectProperty ; owl:inverseOf ex:p .\n',
      ),
    );
    expect(drift.changed_properties?.[0]).toMatchObject({
      property_id: 'p',
      target: { characteristics: ['functional'], inverse_of: 'q' },
    });
    expect(drift.changed_properties?.[0]?.base.characteristics).toBeUndefined();
  });
});
