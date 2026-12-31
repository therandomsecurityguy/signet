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
  const { token } = await deps.apiKeys.create({ owner_label: 'OWL v6 Writer' });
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
    reasoning_profile: 'signet-owl-profile-v6',
    ...body,
  });
}

const BASE_V4_TURTLE = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v6base:> .
ex:ontology a owl:Ontology .
ex:person a owl:Class ; rdfs:label "Person" .
ex:child a owl:Class ; rdfs:label "Child" ; rdfs:subClassOf ex:person .
ex:vehicle a owl:Class ; rdfs:label "Vehicle" .
[] a owl:AllDisjointClasses ; owl:members ( ex:person ex:vehicle ) .
ex:parentOf a owl:ObjectProperty ; rdfs:label "Parent of" ;
  rdfs:domain ex:person ; rdfs:range ex:person .
`;

async function createBase(
  app: ReturnType<typeof buildApp>,
  token: string,
  version = 'v6-base/v1',
) {
  const response = await createOntology(app, token, {
    ontology_version: version,
    reasoning_profile: 'signet-owl-profile-v4',
    ontology: BASE_V4_TURTLE,
  });
  expect(response.status).toBe(201);
  const body = (await response.json()) as { ontology_package: RegistryOntologyPackageDetails };
  return body.ontology_package;
}

describe('OWL profile v6 cross-package IRI resolution and equivalentProperty', () => {
  it('resolves imported class/property IRIs in axiom object and subject positions and merges semantics', async () => {
    const { app, token } = await buildTestApp();
    const base = await createBase(app, token);
    const ref = { ontology_version: base.ontology_version, sha256: base.sha256 };
    const rootTurtle = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v6root:> .
@prefix base: <urn:example:v6base:> .

ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(ref)}> .

ex:careOf a owl:ObjectProperty ; rdfs:label "Care of" .
base:parentOf owl:equivalentProperty ex:careOf .

ex:guardian a owl:Class ;
  rdfs:subClassOf base:person ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty base:parentOf ; owl:someValuesFrom base:child ] .

ex:caregiver a owl:Class ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:careOf ; owl:someValuesFrom base:child ] .

ex:localThing a owl:Class ; rdfs:label "Local Thing" .
base:person owl:disjointWith ex:localThing .
`;
    const created = await createOntology(app, token, {
      ontology_version: 'v6-root/v1',
      ontology: rootTurtle,
    });
    expect(created.status).toBe(201);
    const pkg = ((await created.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    expect(pkg).toMatchObject({
      reasoning_profile: 'signet-owl-profile-v6',
      imports: [`${ref.ontology_version}@sha256:${ref.sha256}`],
    });
    expect(pkg.normalized_axiom_counts).toMatchObject({
      concepts: 6,
      properties: 2,
      property_restrictions: 2,
      disjoint_pairs: 2,
    });

    // carryOf ≡ parentOf: caregiver <= some(careOf, child) inherits
    // parentOf's domain (person) and range (person), so caregiver <= person.
    // Guardian is an explicit subclass of person as well.
    const draftConflict = await app.request('/v1/skills/v6-conflict/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['caregiver', 'vehicle'],
        artifact: { content: '# conflict', original_path: 'skills/v6-conflict.md' },
        governance: { ontology_version: 'v6-root/v1' },
      }),
    });
    expect(draftConflict.status).toBe(200);
    const validateConflict = await app.request('/v1/skills/v6-conflict/versions/1/validate', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'pablo' }),
    });
    await expect(validateConflict.json()).resolves.toMatchObject({
      result: { skill_version: { properties: { lifecycle_status: 'rejected' } } },
    });

    // External subject disjointness (base:person owl:disjointWith ex:localThing)
    // is merged into the root ontology.
    const draftExternalConflict = await app.request('/v1/skills/v6-ext-conflict/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['child', 'localThing'],
        artifact: { content: '# conflict', original_path: 'skills/v6-ext-conflict.md' },
        governance: { ontology_version: 'v6-root/v1' },
      }),
    });
    expect(draftExternalConflict.status).toBe(200);
    const validateExternal = await app.request(
      '/v1/skills/v6-ext-conflict/versions/1/validate',
      {
        method: 'POST',
        headers: authHeaders(token),
        body: JSON.stringify({ author: 'pablo' }),
      },
    );
    await expect(validateExternal.json()).resolves.toMatchObject({
      result: { skill_version: { properties: { lifecycle_status: 'rejected' } } },
    });

    const canonical = await app.request(`/v1/artifacts/${pkg.canonical_rdf_sha256}`);
    const nquads = await canonical.text();
    expect(nquads).toContain('http://www.w3.org/2002/07/owl#equivalentProperty');
    expect(nquads).toContain('urn:sg:property-definition:careOf');
    expect(nquads).toContain('urn:sg:property-definition:parentOf');
    expect(nquads).toContain('urn:sg:concept:guardian');

    // Promotion preserves v6 external-reference semantics (stubs + imports).
    const draft = await app.request('/v1/skills/v6-promo-skill/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['mystery'],
        artifact: { content: '# x', original_path: 'skills/v6-promo.md' },
        governance: { ontology_version: 'v6-root/v1' },
      }),
    });
    expect(draft.status).toBe(200);
    const validate = await app.request('/v1/skills/v6-promo-skill/versions/1/validate', {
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
        source_ontology_version: 'v6-root/v1',
        target_ontology_version: 'v6-root/v2',
      }),
    });
    expect(promote.status).toBe(200);
    const promoted = await app.request('/v1/ontology-packages/v6-root%2Fv2');
    expect(promoted.status).toBe(200);
    const promotedPkg = (await promoted.json()) as RegistryOntologyPackageDetails;
    expect(promotedPkg.reasoning_profile).toBe('signet-owl-profile-v6');
    expect(promotedPkg.imports).toEqual([`${ref.ontology_version}@sha256:${ref.sha256}`]);
    expect(promotedPkg.canonical_rdf_sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it('resolves transitive import closure IRIs and refuses IRI/id/profile conflicts', async () => {
    const { app, token } = await buildTestApp();
    // v4 base imported by a v5 middle package; v6 root references the v4 class IRI.
    const base = await createBase(app, token, 'v6-chain-base/v1');
    const mid = await postPackage(app, token, {
      ontology_version: 'v6-chain-mid/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v5',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix skos: <http://www.w3.org/2004/02/skos/core#> .
@prefix ex: <urn:example:v6mid:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn({ ontology_version: base.ontology_version, sha256: base.sha256 })}> .
ex:middle a skos:Concept ; skos:prefLabel "Middle" ; skos:altLabel "Mid" .
`,
    });
    expect(mid.status).toBe(201);
    const midPkg = ((await mid.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    const root = await createOntology(app, token, {
      ontology_version: 'v6-chain-root/v1',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v6chainroot:> .
@prefix base: <urn:example:v6base:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn({ ontology_version: midPkg.ontology_version, sha256: midPkg.sha256 })}> .
ex:linked a owl:Class ; rdfs:subClassOf base:person .
`,
    });
    expect(root.status).toBe(201);
    const rootPkg = ((await root.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    expect(rootPkg.imports).toEqual([
      `${midPkg.ontology_version}@sha256:${midPkg.sha256}`,
    ]);
    expect(rootPkg.normalized_axiom_counts).toMatchObject({ concepts: 5, properties: 1 });

    // Conflict: two imported packages map the same IRI to different concept ids.
    const conflictA = await createOntology(app, token, {
      ontology_version: 'v6-iri-conflict-a/v1',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v6conflict:> .
ex:ontology a owl:Ontology .
ex:shared a owl:Class .
`,
    });
    expect(conflictA.status).toBe(201);
    const conflictAPkg = ((await conflictA.json()) as {
      ontology_package: RegistryOntologyPackageDetails;
    }).ontology_package;
    const conflictB = await createOntology(app, token, {
      ontology_version: 'v6-iri-conflict-b/v1',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v6conflict:> .
ex:shared a owl:Class ; <urn:sg:property:concept-id> "otherShared" .
`,
    });
    expect(conflictB.status).toBe(201);
    const conflictBPkg = ((await conflictB.json()) as {
      ontology_package: RegistryOntologyPackageDetails;
    }).ontology_package;
    const conflictRoot = await createOntology(app, token, {
      ontology_version: 'v6-iri-conflict-root/v1',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v6confroot:> .
ex:ontology a owl:Ontology ;
  owl:imports <${ontologyImportUrn({ ontology_version: conflictAPkg.ontology_version, sha256: conflictAPkg.sha256 })}> ;
  owl:imports <${ontologyImportUrn({ ontology_version: conflictBPkg.ontology_version, sha256: conflictBPkg.sha256 })}> .
ex:local a owl:Class .
`,
    });
    expect(conflictRoot.status).toBe(400);
    await expect(conflictRoot.json()).resolves.toMatchObject({
      error: {
        code: 'ONTOLOGY_PACKAGE_INVALID',
        message: expect.stringMatching(/ONTOLOGY_IMPORT_IRI_CONFLICT/),
      },
    });

    // Conflict: same IRI is a class in one imported package and a property in another.
    const propPkg = await createOntology(app, token, {
      ontology_version: 'v6-iri-cross-conflict/v1',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v6conflict:> .
ex:ontology a owl:Ontology .
ex:holder a owl:Class .
ex:shared a owl:ObjectProperty .
`,
    });
    expect(propPkg.status).toBe(201);
    const propPkgBody = ((await propPkg.json()) as {
      ontology_package: RegistryOntologyPackageDetails;
    }).ontology_package;
    const crossRoot = await createOntology(app, token, {
      ontology_version: 'v6-iri-cross-conflict-root/v1',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v6crossroot:> .
ex:ontology a owl:Ontology ;
  owl:imports <${ontologyImportUrn({ ontology_version: conflictAPkg.ontology_version, sha256: conflictAPkg.sha256 })}> ;
  owl:imports <${ontologyImportUrn({ ontology_version: propPkgBody.ontology_version, sha256: propPkgBody.sha256 })}> .
ex:local a owl:Class .
`,
    });
    expect(crossRoot.status).toBe(400);

    // Local declaration reusing an imported IRI with a different concept id conflicts.
    const localConflict = await createOntology(app, token, {
      ontology_version: 'v6-local-iri-conflict/v1',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v6conflict:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn({ ontology_version: conflictAPkg.ontology_version, sha256: conflictAPkg.sha256 })}> .
ex:shared a owl:Class ; <urn:sg:property:concept-id> "localShared" .
`,
    });
    expect(localConflict.status).toBe(400);
    await expect(localConflict.json()).resolves.toMatchObject({
      error: {
        code: 'ONTOLOGY_PACKAGE_INVALID',
        message: expect.stringMatching(/ONTOLOGY_IMPORT_IRI_CONFLICT/),
      },
    });

    // Unresolved external IRI still fails closed.
    const unresolved = await createOntology(app, token, {
      ontology_version: 'v6-unresolved/v1',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v6unresolved:> .
ex:ontology a owl:Ontology .
ex:local a owl:Class ; rdfs:subClassOf ex:missing .
`,
    });
    expect(unresolved.status).toBe(400);

    // v5 root cannot import a v6 package.
    const v5Root = await postPackage(app, token, {
      ontology_version: 'v5-root-imports-v6/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v5',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:example:v5to6:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn({ ontology_version: conflictAPkg.ontology_version, sha256: conflictAPkg.sha256 })}> .
ex:local a owl:Class .
`,
    });
    expect(v5Root.status).toBe(400);
    await expect(v5Root.json()).resolves.toMatchObject({
      error: {
        code: 'ONTOLOGY_PACKAGE_INVALID',
        message: expect.stringMatching(/ONTOLOGY_IMPORT_PROFILE_MISMATCH/),
      },
    });
  });

  it('executes equivalentProperty closure for restrictions, domains, ranges, and cycles', async () => {
    const legacyDocument: OntologyDocument = {
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v6',
      concepts: [
        { id: 'person', label: 'Person' },
        { id: 'vehicle', label: 'Vehicle' },
        { id: 'child', parents: ['person'] },
        { id: 'caregiver' },
      ],
      disjoint: [['person', 'vehicle']],
      properties: [
        { id: 'careOf', equivalent_properties: ['parentOf'], domain: ['person'], range: ['person'] },
        { id: 'parentOf' },
      ],
      equivalences: [],
      subclass_expressions: [
        {
          class_id: 'caregiver',
          expression: {
            type: 'restriction',
            property: 'parentOf',
            quantifier: 'some',
            target: 'child',
          },
        },
      ],
      imports: [],
    };
    const normalized = normalizeOntologyDocument(legacyDocument);
    expect(normalized.properties.find((property) => property.id === 'careOf')?.equivalent_properties).toEqual([
      'parentOf',
    ]);
    expect(normalized.properties.find((property) => property.id === 'parentOf')?.equivalent_properties).toEqual([
      'careOf',
    ]);
    expect(normalized.ancestors['caregiver']).toContain('person');
    expect(normalized.areDisjoint('caregiver', 'vehicle')).toBe(true);

    const turtle = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:ex:> .
ex:ontology a owl:Ontology .
ex:person a owl:Class ; rdfs:label "Person" .
ex:vehicle a owl:Class ; rdfs:label "Vehicle" .
ex:child a owl:Class ; rdfs:subClassOf ex:person .
ex:caregiver a owl:Class ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:parentOf ; owl:someValuesFrom ex:child ] .
ex:careOf a owl:ObjectProperty ; rdfs:domain ex:person ; rdfs:range ex:person ;
  owl:equivalentProperty ex:parentOf .
ex:parentOf a owl:ObjectProperty .
[] a owl:AllDisjointClasses ; owl:members ( ex:person ex:vehicle ) .
`;
    const owlDocument = ontologyDocumentFromProjected(
      parseOwlOntologyTurtle(turtle, { reasoning_profile: 'signet-owl-profile-v6' }),
      'skill_area',
    );
    const legacyCanonical = await canonicalizeOntologyDocument(legacyDocument);
    const owlCanonical = await canonicalizeOntologyDocument(owlDocument);
    expect(owlCanonical.sha256).toBe(legacyCanonical.sha256);
    expect(owlCanonical.nquads).toContain('http://www.w3.org/2002/07/owl#equivalentProperty');

    // Writer preserves equivalentProperty and round-trips normalized semantics.
    const written = serializeOwlOntologyTurtle(legacyDocument);
    expect(written).toContain('owl:equivalentProperty');
    const reparsed = parseOwlOntologyTurtle(written, {
      reasoning_profile: 'signet-owl-profile-v6',
    });
    expect(
      normalizedOntologySemanticSignature(
        ontologyDocumentFromProjected(reparsed, 'skill_area'),
      ),
    ).toBe(normalizedOntologySemanticSignature(legacyDocument));

    // Cyclic property hierarchies remain rejected, including via equivalence groups.
    const { app, token } = await buildTestApp();
    for (const [index, ontology] of [
      `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class .
ex:p a owl:ObjectProperty ; owl:equivalentProperty ex:q .
ex:q a owl:ObjectProperty ; rdfs:subPropertyOf ex:r .
ex:r a owl:ObjectProperty ; rdfs:subPropertyOf ex:p .
`,
      `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class .
ex:p a owl:ObjectProperty ; owl:equivalentProperty ex:p .
`,
    ].entries()) {
      const external = await createOntology(app, token, {
        ontology_version: `v6-cycle-${index}/v1`,
        ontology,
      });
      expect(external.status, `cycle ${index}`).toBe(400);
    }

    // Profile v5 still refuses equivalentProperty.
    let caught: unknown;
    try {
      parseOwlOntologyTurtle(
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class .
ex:p a owl:ObjectProperty ; owl:equivalentProperty ex:q .
ex:q a owl:ObjectProperty .
`,
        { reasoning_profile: 'signet-owl-profile-v5' },
      );
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(OwlOntologyError);
    expect((caught as OwlOntologyError).code).toBe('OWL_PROPERTY_AXIOM_UNSUPPORTED');
  });

  it('keeps unknown external IRIs refused without a resolver and parses with supplied import maps', () => {
    const turtle = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v6parse:> .
ex:ontology a owl:Ontology .
ex:local a owl:Class ; rdfs:subClassOf <urn:example:imported:parent> .
`;
    let caught: unknown;
    try {
      parseOwlOntologyTurtle(turtle, { reasoning_profile: 'signet-owl-profile-v6' });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(OwlOntologyError);
    expect((caught as OwlOntologyError).code).toBe('OWL_EXTERNAL_IRI_UNSUPPORTED');

    const projected = parseOwlOntologyTurtle(turtle, {
      reasoning_profile: 'signet-owl-profile-v6',
      imported_class_iris: new Map([['urn:example:imported:parent', 'importedParent']]),
    });
    expect(projected.concepts).toEqual([
      { id: 'importedParent' },
      { id: 'local', parents: ['importedParent'] },
    ]);
    expect(projected.iri_by_id).toEqual({
      local: 'urn:example:v6parse:local',
    });
  });
});
