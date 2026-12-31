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
  owlPropertyIriForPropertyId,
  serializeOwlOntologyTurtle,
} from '../../../registry/application/services/owl-ontology-writer.js';
import {
  canonicalizeOntologyDocument,
} from '../../../registry/application/services/ontology-projection.js';
import {
  normalizeOntologyDocument,
  normalizedOntologySemanticSignature,
} from '../../../registry/application/services/normalized-ontology.js';
import {
  ontologyImportUrn,
} from '../../../registry/application/services/ontology-imports.js';
import {
  parseOntologyDocument as parseOntologyPackageDocument,
  type OntologyDocument,
} from '../../../registry/application/services/ontology-validator.js';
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
  const { token } = await deps.apiKeys.create({ owner_label: 'OWL v4 Writer' });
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
    reasoning_profile: 'signet-owl-profile-v4',
    ...body,
  });
}

const V4_BASE_TURTLE = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v4:> .

ex:ontology a owl:Ontology .

ex:person a owl:Class ; rdfs:label "Person" .
ex:vehicle a owl:Class ; rdfs:label "Vehicle" .
ex:child a owl:Class ; rdfs:label "Child" ; rdfs:subClassOf ex:person .
ex:adult a owl:Class ; rdfs:label "Adult" .

ex:biologicalParent a owl:ObjectProperty ; rdfs:label "biological parent" ;
  rdfs:subPropertyOf ex:parentOf .
ex:parentOf a owl:ObjectProperty ; rdfs:label "parent of" ;
  rdfs:domain ex:person ; rdfs:range ex:person .

[] a owl:AllDisjointClasses ; owl:members ( ex:person ex:vehicle ) .

ex:guardian a owl:Class ; rdfs:subClassOf ex:adult ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:biologicalParent ; owl:someValuesFrom ex:child ] .

ex:parentRole a owl:Class ;
  owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:parentOf ; owl:someValuesFrom ex:person ] .

ex:safeParent a owl:Class ;
  owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:parentOf ; owl:allValuesFrom ex:person ] .

ex:strictParent a owl:Class ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:parentOf ; owl:allValuesFrom ex:child ] .
`;

describe('OWL profile v4 object properties and restrictions', () => {
  it('parses object properties and simple some/all restrictions in authored Turtle', () => {
    const projected = parseOwlOntologyTurtle(V4_BASE_TURTLE, {
      reasoning_profile: 'signet-owl-profile-v4',
    });
    expect(projected.reasoning_profile).toBe('signet-owl-profile-v4');
    expect(projected.properties).toEqual([
      {
        id: 'biologicalParent',
        label: 'biological parent',
        super_properties: ['parentOf'],
      },
      {
        id: 'parentOf',
        label: 'parent of',
        domain: ['person'],
        range: ['person'],
      },
    ]);
    expect(projected.property_iri_by_id).toMatchObject({
      biologicalParent: 'urn:example:v4:biologicalParent',
      parentOf: 'urn:example:v4:parentOf',
    });
    expect(projected.equivalences).toContainEqual({
      class_id: 'parentRole',
      expression: {
        type: 'restriction',
        property: 'parentOf',
        quantifier: 'some',
        target: 'person',
      },
    });
    expect(projected.subclass_expressions).toContainEqual({
      class_id: 'strictParent',
      expression: {
        type: 'restriction',
        property: 'parentOf',
        quantifier: 'all',
        target: 'child',
      },
    });
  });

  it('derives domain, subproperty, universal and reverse-restriction consequences in the normalized model', () => {
    const document = ontologyDocumentFromProjected(
      parseOwlOntologyTurtle(V4_BASE_TURTLE, {
        reasoning_profile: 'signet-owl-profile-v4',
      }),
      'skill_area',
    );
    const normalized = normalizeOntologyDocument(document);
    expect(normalized.reasoning_profile).toBe('signet-owl-profile-v4');
    expect(normalized.axiom_counts).toMatchObject({
      properties: 2,
      property_restrictions: 4,
    });
    // guardian <= some(biologicalParent, child) and biologicalParent <= parentOf,
    // parentOf domain person => guardian <= person.
    expect(normalized.ancestors['guardian']).toContain('person');
    expect(normalized.ancestors['guardian']).toContain('adult');
    // child <= person and parentOf range person, so parentRole's equivalence
    // owner gets the same domain consequence.
    expect(normalized.ancestors['parentRole']).toContain('person');
    // guardian <= some(parentOf, child) with child <= person matches parentRole == some(parentOf, person).
    expect(normalized.direct_parents['guardian']).toContain('parentRole');
    // strictParent <= all(parentOf, child) with child <= person matches safeParent == all(parentOf, person).
    expect(normalized.direct_parents['strictParent']).toContain('safeParent');
    expect(normalized.areDisjoint('guardian', 'vehicle')).toBe(true);
    expect(normalized.areDisjoint('parentRole', 'vehicle')).toBe(true);
    expect(normalized.areDisjoint('strictParent', 'safeParent')).toBe(false);
  });

  it('fails closed on restriction, range, and target unsoundness at registration', async () => {
    const { app, token } = await buildTestApp();
    const cases: string[] = [
      `ex:contradiction a owl:Class ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:parentOf ; owl:someValuesFrom ex:person ] ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:parentOf ; owl:allValuesFrom ex:vehicle ] .`,
      `ex:badRange a owl:Class ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:parentOf ; owl:someValuesFrom ex:vehicle ] .`,
      `ex:emptyClass a owl:Class ; rdfs:subClassOf ex:person ; rdfs:subClassOf ex:vehicle .
ex:holder a owl:Class ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:parentOf ; owl:someValuesFrom ex:emptyClass ] .`,
    ];
    let index = 0;
    for (const extra of cases) {
      index += 1;
      const response = await createOntology(app, token, {
        ontology_version: `v4-unsat/v${index}`,
        ontology: V4_BASE_TURTLE + '\n' + extra + '\n',
      });
      expect(response.status, `case ${index}`).toBe(400);
      const body = (await response.json()) as { error: { code: string; message: string } };
      expect(body.error.code, `case ${index}`).toBe('ONTOLOGY_PACKAGE_INVALID');
      expect(body.error.message, `case ${index}`).toMatch(/OWL_ONTOLOGY_UNSATISFIABLE/);
    }
  });

  it('gives authored OWL v4 and legacy JSON v4 the same canonical RDF projection', async () => {
    const legacyDocument: OntologyDocument = {
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v4',
      concepts: [
        { id: 'a', label: 'A' },
        { id: 'b', label: 'B' },
      ],
      disjoint: [],
      properties: [
        { id: 'r', label: 'R', super_properties: ['s'], domain: ['a'], range: ['b'] },
        { id: 's' },
      ],
      equivalences: [
        {
          class_id: 'a',
          expression: { type: 'restriction', property: 'r', quantifier: 'some', target: 'b' },
        },
      ],
      subclass_expressions: [
        {
          class_id: 'b',
          expression: { type: 'restriction', property: 'r', quantifier: 'all', target: 'a' },
        },
      ],
      imports: [],
    };
    const turtle = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:ex:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class ; rdfs:label "A" ; owl:equivalentClass [ a owl:Restriction ; owl:onProperty ex:r ; owl:someValuesFrom ex:b ] .
ex:b a owl:Class ; rdfs:label "B" ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:r ; owl:allValuesFrom ex:a ] .
ex:r a owl:ObjectProperty ; rdfs:label "R" ; rdfs:subPropertyOf ex:s ; rdfs:domain ex:a ; rdfs:range ex:b .
ex:s a owl:ObjectProperty .
`;
    const owlDocument = ontologyDocumentFromProjected(
      parseOwlOntologyTurtle(turtle, { reasoning_profile: 'signet-owl-profile-v4' }),
      'skill_area',
    );
    const owlCanonical = await canonicalizeOntologyDocument(owlDocument);
    const legacyCanonical = await canonicalizeOntologyDocument(legacyDocument);
    expect(owlCanonical.sha256).toBe(legacyCanonical.sha256);
    expect(owlCanonical.nquads).toContain('http://www.w3.org/2002/07/owl#ObjectProperty');
    expect(owlCanonical.nquads).toContain('urn:sg:property-definition:r');
    expect(owlCanonical.nquads).toContain('http://www.w3.org/2002/07/owl#onProperty');
    expect(owlCanonical.nquads).toContain('http://www.w3.org/2002/07/owl#someValuesFrom');
    expect(owlCanonical.nquads).toContain('http://www.w3.org/2002/07/owl#allValuesFrom');
    expect(owlCanonical.nquads).toContain('http://www.w3.org/2000/01/rdf-schema#subPropertyOf');
    expect(owlCanonical.nquads).toContain('http://www.w3.org/2000/01/rdf-schema#domain');
    expect(owlCanonical.nquads).toContain('http://www.w3.org/2000/01/rdf-schema#range');

    const { app, token } = await buildTestApp();
    const legacyResponse = await postPackage(app, token, {
      ontology_version: 'v4-parity/legacy',
      ontology: legacyDocument,
    });
    expect(legacyResponse.status).toBe(201);
    const legacyBody = (await legacyResponse.json()) as {
      ontology_package: RegistryOntologyPackageDetails;
    };
    expect(legacyBody.ontology_package).toMatchObject({
      reasoning_profile: 'signet-owl-profile-v4',
      canonical_rdf_sha256: legacyCanonical.sha256,
      normalized_axiom_counts: {
        properties: 2,
        property_restrictions: 2,
      },
    });
    const owlResponse = await createOntology(app, token, {
      ontology_version: 'v4-parity/owl',
      ontology: turtle,
    });
    expect(owlResponse.status).toBe(201);
    const owlBody = (await owlResponse.json()) as {
      ontology_package: RegistryOntologyPackageDetails;
    };
    expect(owlBody.ontology_package.canonical_rdf_sha256).toBe(legacyCanonical.sha256);
    expect(owlBody.ontology_package.normalized_axiom_counts).toMatchObject({
      properties: 2,
      property_restrictions: 2,
    });
  });

  it('writes v4 properties and restrictions deterministically and preserves authored property IRIs', () => {
    const legacyDocument: OntologyDocument = {
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v4',
      concepts: [
        { id: 'a', label: 'A' },
        { id: 'b', label: 'B' },
      ],
      disjoint: [],
      properties: [
        { id: 'relates', label: 'Relates', super_properties: ['r'], domain: ['a'], range: ['b'] },
        { id: 'r' },
      ],
      equivalences: [
        {
          class_id: 'a',
          expression: { type: 'restriction', property: 'relates', quantifier: 'some', target: 'b' },
        },
      ],
      subclass_expressions: [],
      imports: [],
    };
    const turtle = serializeOwlOntologyTurtle(
      legacyDocument,
      { a: 'urn:example:writer:A', b: 'urn:example:writer:B' },
      { relates: 'urn:example:writer:rel', r: 'urn:example:writer:r' },
    );
    expect(turtle).toContain('<urn:example:writer:rel> a owl:ObjectProperty');
    expect(turtle).toContain('<urn:example:writer:rel>');
    expect(turtle).toContain('<urn:sg:property:property-id> "relates"');
    expect(turtle).toContain('rdfs:subPropertyOf <urn:example:writer:r>');
    expect(turtle).toContain('owl:onProperty <urn:example:writer:rel>');
    expect(turtle).toContain('owl:someValuesFrom <urn:example:writer:B>');
    const reparsed = parseOwlOntologyTurtle(turtle, {
      reasoning_profile: 'signet-owl-profile-v4',
    });
    expect(reparsed.property_iri_by_id).toMatchObject({
      relates: 'urn:example:writer:rel',
      r: 'urn:example:writer:r',
    });
    expect(
      normalizedOntologySemanticSignature(
        ontologyDocumentFromProjected(reparsed, 'skill_area'),
      ),
    ).toBe(normalizedOntologySemanticSignature(legacyDocument));
    // Default property IRIs are deterministic and round-trip too.
    expect(owlPropertyIriForPropertyId('relates')).toBe(
      'urn:sg:property-definition:relates',
    );
  });

  it('refuses v4 constructs outside the bounded profile with stable codes', () => {
    const prefix = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class . ex:b a owl:Class . ex:p a owl:ObjectProperty .
`;
    const cases: Array<[string, string, RegExp]> = [
      [`ex:p owl:inverseOf ex:q .`, 'OWL_PROPERTY_AXIOM_UNSUPPORTED', /owl:inverseOf/],
      [`ex:p owl:equivalentProperty ex:q .`, 'OWL_PROPERTY_AXIOM_UNSUPPORTED', /equivalentProperty/],
      [`ex:d a owl:DatatypeProperty .`, 'OWL_PROPERTY_AXIOM_UNSUPPORTED', /DatatypeProperty/],
      [`ex:p a owl:FunctionalProperty .`, 'OWL_PROPERTY_AXIOM_UNSUPPORTED', /FunctionalProperty/],
      [
        `ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:x ] .`,
        'OWL_RESTRICTION_UNSUPPORTED',
        /hasValue/,
      ],
      [
        `ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:minCardinality 1 ] .`,
        'OWL_RESTRICTION_UNSUPPORTED',
        /minCardinality/,
      ],
      [`ex:r a owl:Restriction .`, 'OWL_RESTRICTION_UNSUPPORTED', /owl:Restriction/],
      [
        `ex:a owl:onProperty ex:p .`,
        'OWL_RESTRICTION_UNSUPPORTED',
        /owl:Restriction/,
      ],
      [
        `ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:b ; owl:allValuesFrom ex:b ] .`,
        'OWL_RESTRICTION_INVALID',
        /exactly one/,
      ],
      [
        `ex:a rdfs:subClassOf [ a owl:Restriction ; owl:someValuesFrom ex:b ] .`,
        'OWL_RESTRICTION_INVALID',
        /owl:onProperty/,
      ],
      [
        `ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ] .`,
        'OWL_RESTRICTION_INVALID',
        /someValuesFrom/,
      ],
      [
        `ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom [ owl:unionOf ( ex:a ex:b ) ] ] .`,
        'OWL_NESTED_EXPRESSION_UNSUPPORTED',
        /someValuesFrom|nested/i,
      ],
      [
        `ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:other ] .`,
        'OWL_EXTERNAL_IRI_UNSUPPORTED',
        /owl:someValuesFrom/,
      ],
      [
        `ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:other ; owl:someValuesFrom ex:b ] .`,
        'OWL_EXTERNAL_IRI_UNSUPPORTED',
        /owl:onProperty/,
      ],
      [`ex:p rdfs:subPropertyOf ex:p .`, 'OWL_PROPERTY_CYCLE', /Property p/],
      [
        `ex:q a owl:ObjectProperty ; rdfs:subPropertyOf ex:p . ex:p rdfs:subPropertyOf ex:q .`,
        'OWL_PROPERTY_CYCLE',
        /Property/,
      ],
      [
        `ex:same a owl:Class ; a owl:ObjectProperty .`,
        'OWL_AXIOM_UNSUPPORTED',
        /owl:Class and owl:ObjectProperty/,
      ],
      [
        `[ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:b ] rdfs:subClassOf ex:a .`,
        'OWL_EXPRESSION_SUBJECT_UNSUPPORTED',
        /rdfs:subClassOf/,
      ],
      [
        `ex:a owl:disjointWith [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:b ] .`,
        'OWL_DISJOINT_EXPRESSION_UNSUPPORTED',
        /owl:disjointWith/,
      ],
    ];
    for (const [snippet, code, pattern] of cases) {
      let caught: unknown;
      try {
        parseOwlOntologyTurtle(prefix + snippet, {
          reasoning_profile: 'signet-owl-profile-v4',
        });
      } catch (err) {
        caught = err;
      }
      expect(caught, code).toBeInstanceOf(OwlOntologyError);
      expect((caught as OwlOntologyError).code, code).toBe(code);
      expect((caught as OwlOntologyError).message, code).toMatch(pattern);
    }

    // Profiles v2/v3 still refuse object properties and restrictions.
    for (const profile of ['signet-owl-profile-v2', 'signet-owl-profile-v3'] as const) {
      let caught: unknown;
      try {
        parseOwlOntologyTurtle(prefix, { reasoning_profile: profile });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(OwlOntologyError);
      expect((caught as OwlOntologyError).code).toBe('OWL_PROPERTY_AXIOM_UNSUPPORTED');
    }

    // Legacy JSON v4 rejects unknown property references, cycles, and restriction use in v3.
    expect(() =>
      parseOntologyPackageDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v4',
        concepts: [{ id: 'a' }],
        disjoint: [],
        properties: [{ id: 'p', domain: ['missing'] }],
      }),
    ).toThrow(/domain references unknown concept/);
    expect(() =>
      parseOntologyPackageDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v4',
        concepts: [{ id: 'a' }, { id: 'b' }],
        disjoint: [],
        properties: [
          { id: 'p', super_properties: ['q'] },
          { id: 'q', super_properties: ['p'] },
        ],
      }),
    ).not.toThrow();
    const cyclicLegacy: OntologyDocument = {
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v4',
      concepts: [{ id: 'a' }],
      disjoint: [],
      properties: [
        { id: 'p', super_properties: ['q'] },
        { id: 'q', super_properties: ['p'] },
      ],
      equivalences: [],
      subclass_expressions: [],
      imports: [],
    };
    expect(() => normalizeOntologyDocument(cyclicLegacy)).toThrow(/OWL_PROPERTY_CYCLE/);
    expect(() =>
      parseOntologyPackageDocument({
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v3',
        concepts: [{ id: 'a' }],
        disjoint: [],
        properties: [{ id: 'p' }],
      }),
    ).toThrow(/properties require reasoning_profile "signet-owl-profile-v4"/);
  });

  it('registers v4 packages, exposes property counts/canonical triples, validates domain-derived disjointness, and expands search', async () => {
    const { app, token } = await buildTestApp();
    const created = await createOntology(app, token, {
      ontology_version: 'v4-base/v1',
      ontology: V4_BASE_TURTLE,
    });
    expect(created.status).toBe(201);
    const body = (await created.json()) as {
      ontology_package: RegistryOntologyPackageDetails;
    };
    const pkg = body.ontology_package;
    expect(pkg).toMatchObject({
      ontology_format: 'owl-turtle',
      reasoning_profile: 'signet-owl-profile-v4',
      imports: [],
      normalized_axiom_counts: {
        properties: 2,
        property_restrictions: 4,
      },
    });
    const canonical = await app.request(`/v1/artifacts/${pkg.canonical_rdf_sha256}`);
    expect(canonical.status).toBe(200);
    const nquads = await canonical.text();
    expect(nquads).toContain('urn:sg:property-definition:parentOf');
    expect(nquads).toContain('urn:sg:property-definition:biologicalParent');
    expect(nquads).toContain('http://www.w3.org/2002/07/owl#ObjectProperty');
    expect(nquads).toContain('http://www.w3.org/2002/07/owl#Restriction');
    expect(nquads).toContain('http://www.w3.org/2002/07/owl#onProperty');
    expect(nquads).toContain('http://www.w3.org/2002/07/owl#someValuesFrom');
    expect(nquads).toContain('http://www.w3.org/2002/07/owl#allValuesFrom');
    expect(nquads).toContain('http://www.w3.org/2000/01/rdf-schema#domain');
    expect(nquads).toContain('http://www.w3.org/2000/01/rdf-schema#range');

    // Domain inference makes guardian <= person, so claiming guardian + vehicle is disjoint.
    const conflictingDraft = await app.request('/v1/skills/v4-conflict/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['guardian', 'vehicle'],
        artifact: { content: '# conflict', original_path: 'skills/v4-conflict.md' },
        governance: { ontology_version: 'v4-base/v1' },
      }),
    });
    expect(conflictingDraft.status).toBe(200);
    const conflictingValidate = await app.request('/v1/skills/v4-conflict/versions/1/validate', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'pablo' }),
    });
    const conflictBody = (await conflictingValidate.json()) as {
      result: { skill_version: { properties: { lifecycle_status: string } } };
    };
    expect(conflictBody.result.skill_version.properties.lifecycle_status).toBe('rejected');

    const goodDraft = await app.request('/v1/skills/v4-good/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['guardian', 'parentRole', 'safeParent'],
        artifact: { content: '# good', original_path: 'skills/v4-good.md' },
        governance: { ontology_version: 'v4-base/v1' },
      }),
    });
    expect(goodDraft.status).toBe(200);
    const goodValidate = await app.request('/v1/skills/v4-good/versions/1/validate', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'pablo' }),
    });
    expect(goodValidate.status).toBe(200);
    await expect(goodValidate.json()).resolves.toMatchObject({
      result: { skill_version: { properties: { lifecycle_status: 'validated' } } },
    });

    const version = await app.request('/v1/skills/v4-good/versions/1');
    const versionBody = (await version.json()) as {
      governance_artifacts: Array<{ role: string; sha256?: string }>;
    };
    let ontologyLayer: Record<string, unknown> | undefined;
    for (const ref of versionBody.governance_artifacts.filter(
      (artifact) => artifact.role === 'validation_report' && artifact.sha256,
    )) {
      const payload = (await (await app.request(`/v1/artifacts/${ref.sha256}`)).json()) as {
        payload?: { validator?: string; layers?: Array<Record<string, unknown>> };
      };
      if (payload.payload?.validator !== 'shacl-v1') continue;
      ontologyLayer = payload.payload.layers?.find((layer) => layer['layer'] === 'ontology');
      break;
    }
    expect(ontologyLayer).toMatchObject({
      ontology_reasoning_profile: 'signet-owl-profile-v4',
      ontology_normalized_axiom_counts: {
        properties: 2,
        property_restrictions: 4,
      },
    });
    expect(ontologyLayer?.['ontology_normalized_model_sha256']).toMatch(/^[0-9a-f]{64}$/);

    // Search expansion uses derived equivalence/domain edges:
    // strictParent <= safeParent and guardian <= person.
    const goodParentDraft = await app.request('/v1/skills/v4-search/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['strictParent'],
        artifact: { content: '# search', original_path: 'skills/v4-search.md' },
        governance: { ontology_version: 'v4-base/v1' },
      }),
    });
    expect(goodParentDraft.status).toBe(200);
    for (const action of ['validate', 'publish']) {
      const step = await app.request(`/v1/skills/v4-search/versions/1/${action}`, {
        method: 'POST',
        headers: authHeaders(token),
        body: JSON.stringify({ author: 'pablo' }),
      });
      expect(step.status).toBe(200);
    }
    const search = await app.request('/v1/search?query=safeParent&mode=semantic&type=skill&limit=50');
    expect(search.status).toBe(200);
    const searchBody = (await search.json()) as {
      skills: Array<{
        skill_key: string;
        match: {
          expanded_claims?: string[];
          ontology_expansion?: {
            matches: Array<{
              claim_id: string;
              query_concept_id: string;
              relation: string;
              points: number;
            }>;
          };
        };
      }>;
    };
    const match = searchBody.skills.find((skill) => skill.skill_key === 'v4-search')?.match;
    expect(match?.expanded_claims).toContain('strictParent');
    expect(
      match?.ontology_expansion?.matches.find(
        (entry) => entry.claim_id === 'strictParent' && entry.query_concept_id === 'safeParent',
      ),
    ).toMatchObject({ relation: 'claim_is_subclass_of_query', points: 3 });
  });

  it('implements v4 local immutable imports with profile compatibility checks', async () => {
    const { app, token } = await buildTestApp();
    const base = await postPackage(app, token, {
      ontology_version: 'v4-import-base/v1',
      ontology: {
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v2',
        concepts: [
          { id: 'person', label: 'Person' },
          { id: 'vehicle', label: 'Vehicle' },
          { id: 'child', parents: ['person'] },
        ],
        disjoint: [['person', 'vehicle']],
        equivalences: [],
        subclass_expressions: [],
      },
    });
    expect(base.status).toBe(201);
    const basePkg = ((await base.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    const ref = { ontology_version: basePkg.ontology_version, sha256: basePkg.sha256 };

    const v4Root = await createOntology(app, token, {
      ontology_version: 'v4-import-root/v1',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v4-import:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(ref)}> .
ex:person a owl:Class .
ex:child a owl:Class .
ex:parentOf a owl:ObjectProperty ; rdfs:domain ex:person ; rdfs:range ex:person .
ex:guardian a owl:Class ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:parentOf ; owl:someValuesFrom ex:child ] .
`,
    });
    expect(v4Root.status).toBe(201);
    const rootPkg = ((await v4Root.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    expect(rootPkg.reasoning_profile).toBe('signet-owl-profile-v4');
    expect(rootPkg.imports).toEqual([`${ref.ontology_version}@sha256:${ref.sha256}`]);
    expect(rootPkg.normalized_axiom_counts).toMatchObject({
      concepts: 4,
      properties: 1,
      property_restrictions: 1,
    });
    expect(rootPkg.normalized_axiom_counts.disjoint_pairs).toBe(1);

    // Domain-derived guardian <= person conflicts with imported vehicle disjointness.
    const conflictingDraft = await app.request('/v1/skills/v4-import-conflict/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['guardian', 'vehicle'],
        artifact: { content: '# c', original_path: 'skills/v4-import-conflict.md' },
        governance: { ontology_version: 'v4-import-root/v1' },
      }),
    });
    expect(conflictingDraft.status).toBe(200);
    const validate = await app.request('/v1/skills/v4-import-conflict/versions/1/validate', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'pablo' }),
    });
    await expect(validate.json()).resolves.toMatchObject({
      result: { skill_version: { properties: { lifecycle_status: 'rejected' } } },
    });

    // A v3 root cannot import a v4 package (would silently narrow property semantics).
    const v4ImportBase = await createOntology(app, token, {
      ontology_version: 'v4-import-nested/v1',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:nested:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class . ex:b a owl:Class . ex:p a owl:ObjectProperty ; rdfs:domain ex:a .
ex:b rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:a ] .
`,
    });
    expect(v4ImportBase.status).toBe(201);
    const nestedPkg = ((await v4ImportBase.json()) as {
      ontology_package: RegistryOntologyPackageDetails;
    }).ontology_package;
    const v3Root = await postPackage(app, token, {
      ontology_version: 'v3-root-imports-v4/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v3',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v3-root:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn({
        ontology_version: nestedPkg.ontology_version,
        sha256: nestedPkg.sha256,
      })}> .
ex:local a owl:Class .
`,
    });
    expect(v3Root.status).toBe(400);
    await expect(v3Root.json()).resolves.toMatchObject({
      error: {
        code: 'ONTOLOGY_PACKAGE_INVALID',
        message: expect.stringMatching(/ONTOLOGY_IMPORT_PROFILE_MISMATCH/),
      },
    });

    // v4 importing v4 merges properties/restrictions; conflicting property labels fail closed.
    const withProps = await createOntology(app, token, {
      ontology_version: 'v4-import-props/v1',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:props:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class . ex:b a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:label "P" ; rdfs:domain ex:a ; rdfs:range ex:b .
`,
    });
    expect(withProps.status).toBe(201);
    const propsPkg = ((await withProps.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    const extending = await createOntology(app, token, {
      ontology_version: 'v4-import-props-ext/v1',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:props-ext:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn({
        ontology_version: propsPkg.ontology_version,
        sha256: propsPkg.sha256,
      })}> .
ex:a a owl:Class . ex:b a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:range ex:a .
`,
    });
    expect(extending.status).toBe(201);
    const extendingPkg = ((await extending.json()) as {
      ontology_package: RegistryOntologyPackageDetails;
    }).ontology_package;
    expect(extendingPkg.normalized_axiom_counts.properties).toBe(1);
    expect(extendingPkg.ontology).toContain('owl:imports');

    const conflict = await createOntology(app, token, {
      ontology_version: 'v4-import-props-conflict/v1',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:props-conflict:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn({
        ontology_version: propsPkg.ontology_version,
        sha256: propsPkg.sha256,
      })}> .
ex:a a owl:Class . ex:b a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:label "Different P" .
`,
    });
    expect(conflict.status).toBe(400);
    await expect(conflict.json()).resolves.toMatchObject({
      error: { code: 'ONTOLOGY_PACKAGE_INVALID' },
    });
  });

  it('reports profile v4 property drift and preserves v4 semantics through de-facto promotion', async () => {
    const { app, token } = await buildTestApp();
    const baseTurtle = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v4-drift:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class ; rdfs:label "A" .
ex:b a owl:Class ; rdfs:label "B" .
ex:p a owl:ObjectProperty ; rdfs:domain ex:a .
`;
    const base = await createOntology(app, token, {
      ontology_version: 'v4-drift/base',
      ontology: baseTurtle,
    });
    expect(base.status).toBe(201);
    const target = await createOntology(app, token, {
      ontology_version: 'v4-drift/target',
      supersedes_ontology_version: 'v4-drift/base',
      ontology: `${baseTurtle}
ex:p rdfs:range ex:b .
ex:q a owl:ObjectProperty ; rdfs:subPropertyOf ex:p .
ex:b rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:someValuesFrom ex:a ] .
`,
    });
    expect(target.status).toBe(201);
    const drift = await app.request(
      '/v1/ontology-drift/v4-drift%2Fbase?target_ontology_version=v4-drift%2Ftarget',
    );
    expect(drift.status).toBe(200);
    const report = (await drift.json()) as {
      reasoning_profile_changed?: boolean;
      semantic_digest_changed: boolean;
      drift_detected: boolean;
      changes: Record<string, unknown>;
      change_counts: Record<string, number>;
    };
    expect(report.reasoning_profile_changed).toBe(false);
    expect(report.semantic_digest_changed).toBe(true);
    expect(report.drift_detected).toBe(true);
    expect(report.changes.added_properties).toEqual([
      {
        id: 'q',
        label: null,
        super_properties: ['p'],
        domain: [],
        range: [],
      },
    ]);
    expect(report.changes.changed_properties).toEqual([
      {
        property_id: 'p',
        base: { id: 'p', label: null, super_properties: [], domain: ['a'], range: [] },
        target: { id: 'p', label: null, super_properties: [], domain: ['a'], range: ['b'] },
      },
    ]);
    expect(report.changes.added_subclass_expressions).toEqual([
      {
        class_id: 'b',
        expression: { type: 'restriction', property: 'p', quantifier: 'some', target: 'a' },
      },
    ]);
    expect(report.change_counts).toMatchObject({
      added_properties: 1,
      removed_properties: 0,
      changed_properties: 1,
      added_subclass_expressions: 1,
    });

    // De-facto promotion preserves the v4 profile, properties, restrictions, and source IRIs.
    const promoteBase = await createOntology(app, token, {
      ontology_version: 'v4-promo/v1',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v4-promo:> .
ex:ontology a owl:Ontology .
ex:person a owl:Class ; rdfs:label "Person" .
ex:child a owl:Class ; rdfs:subClassOf ex:person .
ex:parentOf a owl:ObjectProperty ; rdfs:label "Parent of" ; rdfs:domain ex:person ; rdfs:range ex:person .
ex:guardian a owl:Class ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:parentOf ; owl:someValuesFrom ex:child ] .
`,
    });
    expect(promoteBase.status).toBe(201);
    const draft = await app.request('/v1/skills/v4-promo-skill/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['mystery'],
        artifact: { content: '# x', original_path: 'skills/v4-promo.md' },
        governance: { ontology_version: 'v4-promo/v1' },
      }),
    });
    expect(draft.status).toBe(200);
    const validate = await app.request('/v1/skills/v4-promo-skill/versions/1/validate', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'pablo' }),
    });
    expect(validate.status).toBe(200);
    const promote = await app.request('/v1/de-facto-terms/mystery/review', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        action: 'promote',
        author: 'pablo',
        source_ontology_version: 'v4-promo/v1',
        target_ontology_version: 'v4-promo/v2',
      }),
    });
    expect(promote.status).toBe(200);
    const promoted = await app.request('/v1/ontology-packages/v4-promo%2Fv2');
    expect(promoted.status).toBe(200);
    const promotedPkg = (await promoted.json()) as RegistryOntologyPackageDetails;
    expect(promotedPkg.reasoning_profile).toBe('signet-owl-profile-v4');
    expect(promotedPkg.ontology).toContain('<urn:example:v4-promo:parentOf> a owl:ObjectProperty');
    expect(promotedPkg.ontology).toContain('rdfs:domain <urn:example:v4-promo:person>');
    expect(promotedPkg.ontology).toContain('owl:onProperty <urn:example:v4-promo:parentOf>');
    expect(promotedPkg.ontology).toContain('owl:someValuesFrom <urn:example:v4-promo:child>');
    expect(promotedPkg.normalized_axiom_counts).toMatchObject({
      concepts: 4,
      properties: 1,
      property_restrictions: 1,
    });
  });
});
