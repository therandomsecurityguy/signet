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
import { ontologyImportUrn } from '../../../registry/application/services/ontology-imports.js';
import type { OntologyDocument } from '../../../registry/application/services/ontology-validator.js';
import type { RegistryOntologyPackageDetails } from '../../../registry/application/ports/registry-service.js';

async function buildTestApp() {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'OWL v7 Writer' });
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

async function createOntology(
  app: ReturnType<typeof buildApp>,
  token: string,
  body: Record<string, unknown>,
) {
  return await postPackage(app, token, {
    ontology_format: 'owl-turtle',
    ontology_kind: 'skill_area',
    reasoning_profile: 'signet-owl-profile-v7',
    ...body,
  });
}

const NESTED_TURTLE = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v7:> .

ex:ontology a owl:Ontology .
ex:person a owl:Class ; rdfs:label "Person" .
ex:vehicle a owl:Class ; rdfs:label "Vehicle" .
ex:unrelated a owl:Class ; rdfs:label "Unrelated" .
ex:child a owl:Class ; rdfs:label "Child" ; rdfs:subClassOf ex:person .

ex:parentOf a owl:ObjectProperty ; rdfs:label "Parent of" ;
  rdfs:domain ex:person ; rdfs:range ex:person .

[] a owl:AllDisjointClasses ; owl:members ( ex:person ex:vehicle ) .

ex:guardian a owl:Class ;
  rdfs:subClassOf [ owl:unionOf ( ex:child [ a owl:Restriction ; owl:onProperty ex:parentOf ; owl:someValuesFrom ex:child ] ) ] .

ex:parentRole a owl:Class ;
  owl:equivalentClass [ owl:intersectionOf ( ex:person [ a owl:Restriction ; owl:onProperty ex:parentOf ; owl:someValuesFrom ex:person ] ) ] .

ex:testRole a owl:Class ;
  rdfs:subClassOf ex:person ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:parentOf ; owl:someValuesFrom ex:person ] .

ex:notBoth a owl:Class ;
  rdfs:subClassOf [ owl:complementOf [ owl:intersectionOf ( ex:person ex:vehicle ) ] ] .

ex:safeParent a owl:Class ;
  rdfs:subClassOf [ owl:complementOf [ owl:unionOf ( ex:vehicle ex:unrelated ) ] ] .
`;

describe('OWL profile v7 bounded nested class expressions', () => {
  it('parses nested union/intersection/complement/restriction expressions into a recursive AST', () => {
    const projected = parseOwlOntologyTurtle(NESTED_TURTLE, {
      reasoning_profile: 'signet-owl-profile-v7',
    });
    expect(projected.reasoning_profile).toBe('signet-owl-profile-v7');
    const guardianSubclass = projected.subclass_expressions?.find(
      (entry) => entry.class_id === 'guardian',
    );
    expect(guardianSubclass?.expression).toMatchObject({
      type: 'union',
      operands: [
        { type: 'class', id: 'child' },
        {
          type: 'restriction',
          property: 'parentOf',
          quantifier: 'some',
          target: 'child',
        },
      ],
    });
    const notBoth = projected.subclass_expressions?.find(
      (entry) => entry.class_id === 'notBoth',
    );
    expect(notBoth?.expression).toEqual({
      type: 'complement',
      operand: {
        type: 'intersection',
        members: ['person', 'vehicle'],
      },
    });
    const parentRole = projected.equivalences?.find((entry) => entry.class_id === 'parentRole');
    expect(parentRole?.expression).toMatchObject({
      type: 'intersection',
      operands: [
        { type: 'class', id: 'person' },
        {
          type: 'restriction',
          property: 'parentOf',
          quantifier: 'some',
          target: 'person',
        },
      ],
    });
  });

  it('executes nested expression semantics through compiled synthetic nodes and public filtering', () => {
    const document = ontologyDocumentFromProjected(
      parseOwlOntologyTurtle(NESTED_TURTLE, {
        reasoning_profile: 'signet-owl-profile-v7',
      }),
      'skill_area',
    );
    const normalized = normalizeOntologyDocument(document);
    expect(normalized.reasoning_profile).toBe('signet-owl-profile-v7');
    // Synthetic expression nodes never leak into public read surfaces.
    expect(normalized.concepts.map((concept) => concept.id)).toEqual([
      'child',
      'guardian',
      'notBoth',
      'parentRole',
      'person',
      'safeParent',
      'testRole',
      'unrelated',
      'vehicle',
    ].sort());
    expect(Object.keys(normalized.ancestors).some((id) => id.startsWith('urn:sg:internal-expression:'))).toBe(false);
    expect(normalized.axiom_counts).toMatchObject({
      properties: 1,
      property_restrictions: 3,
    });
    expect(normalized.ancestors['guardian']).toContain('person');
    expect(normalized.ancestors['testRole']).toContain('parentRole');
    expect(normalized.areDisjoint('guardian', 'vehicle')).toBe(true);
    expect(normalized.areDisjoint('safeParent', 'vehicle')).toBe(true);
    expect(normalized.areDisjoint('safeParent', 'unrelated')).toBe(true);

    const written = serializeOwlOntologyTurtle(document);
    const reparsed = parseOwlOntologyTurtle(written, {
      reasoning_profile: 'signet-owl-profile-v7',
    });
    expect(
      normalizedOntologySemanticSignature(
        ontologyDocumentFromProjected(reparsed, 'skill_area'),
      ),
    ).toBe(normalizedOntologySemanticSignature(document));
  });

  it('gives authored Turtle v7 and legacy JSON v7 the same canonical projection and writer round-trip', async () => {
    const legacyDocument: OntologyDocument = {
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v7',
      concepts: [
        { id: 'a', label: 'A' },
        { id: 'b', label: 'B' },
        { id: 'c', label: 'C' },
      ],
      disjoint: [],
      equivalences: [],
      subclass_expressions: [
        {
          class_id: 'a',
          expression: {
            type: 'union',
            operands: [
              { type: 'class', id: 'b' },
              { type: 'complement', operand: { type: 'class', id: 'c' } },
            ],
          },
        },
      ],
      imports: [],
      properties: [],
    };
    const turtle = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:ex:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class ; rdfs:label "A" .
ex:b a owl:Class ; rdfs:label "B" .
ex:c a owl:Class ; rdfs:label "C" .
ex:a rdfs:subClassOf [ owl:unionOf ( ex:b [ owl:complementOf ex:c ] ) ] .
`;
    const owlDocument = ontologyDocumentFromProjected(
      parseOwlOntologyTurtle(turtle, { reasoning_profile: 'signet-owl-profile-v7' }),
      'skill_area',
    );
    const owlCanonical = await canonicalizeOntologyDocument(owlDocument);
    const legacyCanonical = await canonicalizeOntologyDocument(legacyDocument);
    expect(owlCanonical.sha256).toBe(legacyCanonical.sha256);
    expect(owlCanonical.nquads).toContain('http://www.w3.org/2002/07/owl#unionOf');
    expect(owlCanonical.nquads).toContain('http://www.w3.org/2002/07/owl#complementOf');
    expect(owlCanonical.nquads).toContain('urn:sg:class-expression:');

    const written = serializeOwlOntologyTurtle(legacyDocument);
    expect(written).toContain('owl:unionOf');
    expect(written).toContain('owl:complementOf');
    const reparsed = parseOwlOntologyTurtle(written, {
      reasoning_profile: 'signet-owl-profile-v7',
    });
    expect(
      normalizedOntologySemanticSignature(
        ontologyDocumentFromProjected(reparsed, 'skill_area'),
      ),
    ).toBe(normalizedOntologySemanticSignature(legacyDocument));

    const { app, token } = await buildTestApp();
    const legacyResponse = await postPackage(app, token, {
      ontology_version: 'v7-parity/legacy',
      ontology: legacyDocument,
    });
    expect(legacyResponse.status).toBe(201);
    const legacyBody = (await legacyResponse.json()) as {
      ontology_package: RegistryOntologyPackageDetails;
    };
    expect(legacyBody.ontology_package).toMatchObject({
      reasoning_profile: 'signet-owl-profile-v7',
      canonical_rdf_sha256: legacyCanonical.sha256,
    });
    const owlResponse = await createOntology(app, token, {
      ontology_version: 'v7-parity/owl',
      ontology: turtle,
    });
    expect(owlResponse.status).toBe(201);
    const owlBody = (await owlResponse.json()) as {
      ontology_package: RegistryOntologyPackageDetails;
    };
    expect(owlBody.ontology_package.canonical_rdf_sha256).toBe(legacyCanonical.sha256);
  });

  it('registers v7 packages and evaluates pairwise and joint claim conflicts with nested expressions', async () => {
    const { app, token } = await buildTestApp();
    const created = await createOntology(app, token, {
      ontology_version: 'v7-base/v1',
      ontology: NESTED_TURTLE,
    });
    expect(created.status).toBe(201);
    const pkg = ((await created.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    expect(pkg).toMatchObject({
      reasoning_profile: 'signet-owl-profile-v7',
      normalized_axiom_counts: {
        concepts: 9,
        properties: 1,
        property_restrictions: 3,
      },
    });

    // Pairwise nested conflict: safeParent <= complement(vehicle or unrelated).
    for (const [skillKey, claims] of [
      ['v7-pair-conflict', ['safeParent', 'vehicle']],
      ['v7-joint-conflict', ['notBoth', 'person', 'vehicle']],
    ] as const) {
      const draft = await app.request(`/v1/skills/${skillKey}/drafts`, {
        method: 'POST',
        headers: authHeaders(token),
        body: JSON.stringify({
          author: 'pablo',
          capability_claims: claims,
          artifact: { content: '# conflict', original_path: `skills/${skillKey}.md` },
          governance: { ontology_version: 'v7-base/v1' },
        }),
      });
      expect(draft.status).toBe(200);
      const validate = await app.request(`/v1/skills/${skillKey}/versions/1/validate`, {
        method: 'POST',
        headers: authHeaders(token),
        body: JSON.stringify({ author: 'pablo' }),
      });
      await expect(validate.json()).resolves.toMatchObject({
        result: { skill_version: { properties: { lifecycle_status: 'rejected' } } },
      });
    }

    // Search expansion reaches a class derived through nested expression reasoning.
    const goodDraft = await app.request('/v1/skills/v7-search/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['testRole'],
        artifact: { content: '# nested', original_path: 'skills/v7-search.md' },
        governance: { ontology_version: 'v7-base/v1' },
      }),
    });
    expect(goodDraft.status).toBe(200);
    for (const action of ['validate', 'publish']) {
      const step = await app.request(`/v1/skills/v7-search/versions/1/${action}`, {
        method: 'POST',
        headers: authHeaders(token),
        body: JSON.stringify({ author: 'pablo' }),
      });
      expect(step.status).toBe(200);
    }
    const search = await app.request('/v1/search?query=parentRole&mode=semantic&type=skill&limit=50');
    expect(search.status).toBe(200);
    const searchBody = (await search.json()) as {
      skills: Array<{
        skill_key: string;
        match: {
          expanded_claims?: string[];
          ontology_expansion?: {
            matches: Array<{ claim_id: string; query_concept_id: string; relation: string }>;
          };
        };
      }>;
    };
    const match = searchBody.skills.find((skill) => skill.skill_key === 'v7-search')?.match;
    expect(match?.expanded_claims).toContain('testRole');
    expect(match?.ontology_expansion?.matches[0]).toMatchObject({
      claim_id: 'testRole',
      query_concept_id: 'parentRole',
      relation: 'claim_is_subclass_of_query',
    });
  });

  it('handles Object.prototype-named ids safely and enforces legacy JSON depth bounds', async () => {
    const prototypeDocument: OntologyDocument = {
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v7',
      concepts: [
        { id: '__proto__', label: 'Proto' },
        { id: 'constructor', label: 'Ctor' },
        { id: 'toString', label: 'String' },
      ],
      disjoint: [['constructor', 'toString']],
      properties: [
        {
          id: 'constructor',
          domain: ['__proto__'],
          range: ['toString'],
        },
      ],
      equivalences: [],
      subclass_expressions: [],
      imports: [],
    };
    const normalized = normalizeOntologyDocument(prototypeDocument);
    expect(Object.keys(normalized.direct_parents).sort()).toEqual([
      '__proto__',
      'constructor',
      'toString',
    ]);
    const written = serializeOwlOntologyTurtle(prototypeDocument);
    expect(written).not.toContain('native code');
    expect(written).toContain('<urn:sg:concept:__proto__>');
    expect(written).toContain('<urn:sg:concept:constructor>');
    expect(written).toContain('<urn:sg:property-definition:constructor>');
    const reparsed = parseOwlOntologyTurtle(written, {
      reasoning_profile: 'signet-owl-profile-v7',
    });
    expect(
      normalizedOntologySemanticSignature(
        ontologyDocumentFromProjected(reparsed, 'skill_area'),
      ),
    ).toBe(normalizedOntologySemanticSignature(prototypeDocument));

    const { app, token } = await buildTestApp();
    const created = await postPackage(app, token, {
      ontology_version: 'v7-prototype-ids/v1',
      ontology: prototypeDocument,
    });
    expect(created.status).toBe(201);
    await expect(created.json()).resolves.toMatchObject({
      ontology_package: {
        reasoning_profile: 'signet-owl-profile-v7',
        normalized_axiom_counts: {
          concepts: 3,
          properties: 1,
          disjoint_pairs: 1,
        },
      },
    });

    // Depth is bounded for legacy JSON v7 documents as well (5 levels allowed,
    // 6 rejected with OWL_LIMIT_EXCEEDED).
    const buildNested = (levels: number): Record<string, unknown> => {
      let expression: Record<string, unknown> = { type: 'class', id: 'a' };
      for (let index = 0; index < levels; index += 1) {
        expression = { type: 'complement', operand: expression };
      }
      return expression;
    };
    const allowed = await postPackage(app, token, {
      ontology_version: 'v7-legacy-depth5/v1',
      ontology: {
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v7',
        concepts: [{ id: 'a' }, { id: 'b' }],
        disjoint: [],
        equivalences: [],
        subclass_expressions: [{ class_id: 'b', expression: buildNested(5) }],
        imports: [],
        properties: [],
      },
    });
    expect(allowed.status).toBe(201);
    const rejected = await postPackage(app, token, {
      ontology_version: 'v7-legacy-depth6/v1',
      ontology: {
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v7',
        concepts: [{ id: 'a' }, { id: 'b' }],
        disjoint: [],
        equivalences: [],
        subclass_expressions: [{ class_id: 'b', expression: buildNested(6) }],
        imports: [],
        properties: [],
      },
    });
    expect(rejected.status).toBe(400);
    await expect(rejected.json()).resolves.toMatchObject({
      error: {
        code: 'ONTOLOGY_PACKAGE_INVALID',
        message: expect.stringMatching(/nested class expression depth/i),
      },
    });
  });

  it('combines v7 nested expressions with SKOS aliases, equivalentProperty, and imported IRI resolution', async () => {
    const { app, token } = await buildTestApp();
    const base = await createOntology(app, token, {
      ontology_version: 'v7-combo-base/v1',
      reasoning_profile: 'signet-owl-profile-v5',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix skos: <http://www.w3.org/2004/02/skos/core#> .
@prefix ex: <urn:example:v7combo:base:> .
ex:ontology a owl:Ontology .
ex:parent a owl:Class ; skos:prefLabel "Parent" ; skos:altLabel "Parental" .
ex:child a owl:Class ; rdfs:subClassOf ex:parent .
ex:vehicle a owl:Class .
[] a owl:AllDisjointClasses ; owl:members ( ex:parent ex:vehicle ) .
ex:parentOf a owl:ObjectProperty ; rdfs:domain ex:parent ; rdfs:range ex:parent .
`,
    });
    expect(base.status).toBe(201);
    const basePkg = ((await base.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    const ref = { ontology_version: basePkg.ontology_version, sha256: basePkg.sha256 };
    const created = await createOntology(app, token, {
      ontology_version: 'v7-combo-root/v1',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v7combo:root:> .
@prefix base: <urn:example:v7combo:base:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(ref)}> .
ex:careOf a owl:ObjectProperty ; owl:equivalentProperty base:parentOf .
ex:caregiver a owl:Class ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:careOf ;
    owl:someValuesFrom [ owl:intersectionOf ( base:child base:parent ) ] ] .
`,
    });
    expect(created.status).toBe(201);
    const rootPkg = ((await created.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    expect(rootPkg.reasoning_profile).toBe('signet-owl-profile-v7');
    expect(rootPkg.imports).toEqual([`${ref.ontology_version}@sha256:${ref.sha256}`]);

    // Imported SKOS alias + nested/domain/equivProperty semantics combine:
    // caregiver <= parent via careOf == parentOf domain; querying the imported
    // alias "Parental" expands to the caregiver claim.
    const draft = await app.request('/v1/skills/v7-combo-skill/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['caregiver'],
        artifact: { content: '# combo', original_path: 'skills/v7-combo.md' },
        governance: { ontology_version: 'v7-combo-root/v1' },
      }),
    });
    expect(draft.status).toBe(200);
    for (const action of ['validate', 'publish']) {
      const step = await app.request(`/v1/skills/v7-combo-skill/versions/1/${action}`, {
        method: 'POST',
        headers: authHeaders(token),
        body: JSON.stringify({ author: 'pablo' }),
      });
      expect(step.status).toBe(200);
    }
    const search = await app.request('/v1/search?query=Parental&mode=semantic&type=skill&limit=50');
    expect(search.status).toBe(200);
    const searchBody = (await search.json()) as {
      skills: Array<{ skill_key: string; match: { expanded_claims?: string[] } }>;
    };
    expect(
      searchBody.skills.find((skill) => skill.skill_key === 'v7-combo-skill')?.match
        ?.expanded_claims,
    ).toContain('caregiver');

    // Nested intersection of imported classes with disjoint parent/vehicle yields
    // an unsatisfiable restriction target and fails registration closed.
    const unsatNested = await createOntology(app, token, {
      ontology_version: 'v7-combo-unsat/v1',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v7combo:unsat:> .
@prefix base: <urn:example:v7combo:base:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(ref)}> .
ex:bad a owl:Class ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty base:parentOf ;
    owl:someValuesFrom [ owl:intersectionOf ( base:parent base:vehicle ) ] ] .
`,
    });
    expect(unsatNested.status).toBe(400);
    await expect(unsatNested.json()).resolves.toMatchObject({
      error: { code: 'ONTOLOGY_PACKAGE_INVALID' },
    });
  });

  it('refuses unbounded nesting, expression cycles, and lower-profile imports of v7', async () => {
    const prefix = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:ex:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class .
ex:b a owl:Class .
`;
    const depth5 = `ex:a rdfs:subClassOf ${'[ owl:complementOf '.repeat(5)}ex:b${' ]'.repeat(5)} .`;
    const depth6 = `ex:a rdfs:subClassOf ${'[ owl:complementOf '.repeat(6)}ex:b${' ]'.repeat(6)} .`;
    expect(() =>
      parseOwlOntologyTurtle(prefix + depth5, {
        reasoning_profile: 'signet-owl-profile-v7',
      }),
    ).not.toThrow();
    let caught: unknown;
    try {
      parseOwlOntologyTurtle(prefix + depth6, {
        reasoning_profile: 'signet-owl-profile-v7',
      });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(OwlOntologyError);
    expect((caught as OwlOntologyError).code).toBe('OWL_LIMIT_EXCEEDED');

    // Blank-node expression cycle is refused without hanging.
    const cyclic = `${prefix}ex:a rdfs:subClassOf _:x . _:x owl:complementOf _:x .`;
    caught = undefined;
    try {
      parseOwlOntologyTurtle(cyclic, { reasoning_profile: 'signet-owl-profile-v7' });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(OwlOntologyError);
    expect((caught as OwlOntologyError).code).toBe('OWL_EXPRESSION_CYCLE');

    // Profile v6 still refuses nested expressions with the stable code.
    caught = undefined;
    try {
      parseOwlOntologyTurtle(
        `${prefix}ex:a rdfs:subClassOf [ owl:unionOf ( ex:b [ owl:complementOf ex:a ] ) ] .`,
        { reasoning_profile: 'signet-owl-profile-v6' },
      );
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(OwlOntologyError);
    expect((caught as OwlOntologyError).code).toBe('OWL_NESTED_EXPRESSION_UNSUPPORTED');

    const { app, token } = await buildTestApp();
    const v7 = await createOntology(app, token, {
      ontology_version: 'v7-import-target/v1',
      ontology: prefix + `ex:a rdfs:subClassOf [ owl:complementOf ex:b ] .`,
    });
    expect(v7.status).toBe(201);
    const v7Pkg = ((await v7.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    const v6Root = await postPackage(app, token, {
      ontology_version: 'v6-root-imports-v7/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v6',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn({
        ontology_version: v7Pkg.ontology_version,
        sha256: v7Pkg.sha256,
      })}> .
ex:c a owl:Class .
`,
    });
    expect(v6Root.status).toBe(400);
    await expect(v6Root.json()).resolves.toMatchObject({
      error: {
        code: 'ONTOLOGY_PACKAGE_INVALID',
        message: expect.stringMatching(/ONTOLOGY_IMPORT_PROFILE_MISMATCH/),
      },
    });
  });
});
