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
  const { token } = await deps.apiKeys.create({ owner_label: 'OWL v5 SKOS Writer' });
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
    reasoning_profile: 'signet-owl-profile-v5',
    ...body,
  });
}

const SKOS_TURTLE = `@prefix skos: <http://www.w3.org/2004/02/skos/core#> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:example:skos:> .

ex:ontology a owl:Ontology .

ex:processing a skos:Concept ; skos:prefLabel "Processing"@en .
ex:analysis a skos:Concept ; skos:prefLabel "Analysis"@en ;
  skos:altLabel "Analytics"@en ; skos:altLabel "Examination" ;
  skos:broader ex:processing .
ex:transform a skos:Concept ; skos:prefLabel "Transform"@en ;
  skos:broader ex:processing .
ex:vehicle a owl:Class ; skos:prefLabel "Vehicle" ;
  skos:altLabel "Transport" .

ex:processing skos:narrower ex:reporting .
ex:reporting a skos:Concept ; skos:prefLabel "Reporting"@en .

[] a owl:AllDisjointClasses ; owl:members ( ex:analysis ex:vehicle ) .
`;

describe('OWL profile v5 SKOS mapping', () => {
  it('maps SKOS concepts, labels, aliases, and broader/narrower hierarchy into the normalized model', () => {
    const projected = parseOwlOntologyTurtle(SKOS_TURTLE, {
      reasoning_profile: 'signet-owl-profile-v5',
    });
    expect(projected.reasoning_profile).toBe('signet-owl-profile-v5');
    expect(projected.concepts).toEqual([
      {
        id: 'analysis',
        label: 'Analysis',
        aliases: ['Analytics', 'Examination'],
        parents: ['processing'],
      },
      { id: 'processing', label: 'Processing' },
      { id: 'reporting', label: 'Reporting', parents: ['processing'] },
      { id: 'transform', label: 'Transform', parents: ['processing'] },
      { id: 'vehicle', label: 'Vehicle', aliases: ['Transport'] },
    ]);
    const document = ontologyDocumentFromProjected(projected, 'skill_area');
    const normalized = normalizeOntologyDocument(document);
    expect(normalized.reasoning_profile).toBe('signet-owl-profile-v5');
    expect(normalized.concepts.find((concept) => concept.id === 'analysis')?.aliases).toEqual([
      'Analytics',
      'Examination',
    ]);
    expect(normalized.ancestors['reporting']).toContain('processing');
    expect(normalized.areDisjoint('analysis', 'vehicle')).toBe(true);
    expect(normalized.areDisjoint('processing', 'vehicle')).toBe(false);
  });

  it('gives SKOS-mapped Turtle and legacy JSON v5 the same canonical RDF digest', async () => {
    const legacyDocument: OntologyDocument = {
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v5',
      concepts: [
        { id: 'a', label: 'A', aliases: ['Alpha', 'A-alias'] },
        { id: 'b', label: 'B' },
      ],
      disjoint: [['a', 'b']],
      equivalences: [],
      subclass_expressions: [],
      imports: [],
      properties: [],
    };
    const turtle = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix skos: <http://www.w3.org/2004/02/skos/core#> .
@prefix ex: <urn:ex:> .
ex:ontology a owl:Ontology .
ex:a a skos:Concept ; skos:prefLabel "A" ; skos:altLabel "Alpha" ; skos:altLabel "A-alias" .
ex:b a owl:Class ; rdfs:label "B" .
ex:a owl:disjointWith ex:b .
`;
    const owlDocument = ontologyDocumentFromProjected(
      parseOwlOntologyTurtle(turtle, { reasoning_profile: 'signet-owl-profile-v5' }),
      'skill_area',
    );
    const owlCanonical = await canonicalizeOntologyDocument(owlDocument);
    const legacyCanonical = await canonicalizeOntologyDocument(legacyDocument);
    expect(owlCanonical.sha256).toBe(legacyCanonical.sha256);
    expect(owlCanonical.nquads).toContain(
      'http://www.w3.org/2004/02/skos/core#altLabel',
    );
    expect(owlCanonical.nquads).toContain('"Alpha"');
    expect(owlCanonical.nquads).toContain('"A-alias"');

    const { app, token } = await buildTestApp();
    const legacyResponse = await postPackage(app, token, {
      ontology_version: 'v5-parity/legacy',
      ontology: legacyDocument,
    });
    expect(legacyResponse.status).toBe(201);
    const legacyBody = (await legacyResponse.json()) as {
      ontology_package: RegistryOntologyPackageDetails;
    };
    expect(legacyBody.ontology_package).toMatchObject({
      reasoning_profile: 'signet-owl-profile-v5',
      canonical_rdf_sha256: legacyCanonical.sha256,
    });
    const owlResponse = await createOntology(app, token, {
      ontology_version: 'v5-parity/owl',
      ontology: turtle,
    });
    expect(owlResponse.status).toBe(201);
    const owlBody = (await owlResponse.json()) as {
      ontology_package: RegistryOntologyPackageDetails;
    };
    expect(owlBody.ontology_package.canonical_rdf_sha256).toBe(legacyCanonical.sha256);
  });

  it('registers SKOS vocabularies, searches aliases, and validates mapped hierarchy disjointness', async () => {
    const { app, token } = await buildTestApp();
    const created = await createOntology(app, token, {
      ontology_version: 'v5-skos/v1',
      ontology: SKOS_TURTLE,
    });
    expect(created.status).toBe(201);
    const body = (await created.json()) as {
      ontology_package: RegistryOntologyPackageDetails;
    };
    const pkg = body.ontology_package;
    expect(pkg).toMatchObject({
      reasoning_profile: 'signet-owl-profile-v5',
      imports: [],
      normalized_axiom_counts: {
        concepts: 5,
        disjoint_pairs: 1,
      },
    });
    const canonical = await app.request(`/v1/artifacts/${pkg.canonical_rdf_sha256}`);
    expect(canonical.status).toBe(200);
    expect(await canonical.text()).toContain('http://www.w3.org/2004/02/skos/core#altLabel');

    // Alias search resolves the SKOS altLabel to the concept.
    const draft = await app.request('/v1/skills/v5-alias-search/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['analysis'],
        artifact: { content: '# skos', original_path: 'skills/v5-alias-search.md' },
        governance: { ontology_version: 'v5-skos/v1' },
      }),
    });
    expect(draft.status).toBe(200);
    for (const action of ['validate', 'publish']) {
      const step = await app.request(`/v1/skills/v5-alias-search/versions/1/${action}`, {
        method: 'POST',
        headers: authHeaders(token),
        body: JSON.stringify({ author: 'pablo' }),
      });
      expect(step.status).toBe(200);
    }
    const search = await app.request('/v1/search?query=Analytics&mode=semantic&type=skill&limit=50');
    expect(search.status).toBe(200);
    const searchBody = (await search.json()) as {
      skills: Array<{
        skill_key: string;
        match: {
          expanded_terms?: string[];
          ontology_expansion?: {
            matches: Array<{
              claim_id: string;
              query_concept_id: string;
              matched_text: string;
              matched_surface: string;
              relation: string;
            }>;
          };
        };
      }>;
    };
    const match = searchBody.skills.find((skill) => skill.skill_key === 'v5-alias-search')?.match;
    expect(match?.expanded_terms).toContain('Analytics');
    expect(match?.ontology_expansion?.matches[0]).toMatchObject({
      claim_id: 'analysis',
      query_concept_id: 'analysis',
      matched_text: 'Analytics',
      matched_surface: 'label',
      relation: 'equivalent',
    });

    // Disjointness on the mapped classes still rejects conflicting claims.
    const conflictDraft = await app.request('/v1/skills/v5-conflict/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['analysis', 'vehicle'],
        artifact: { content: '# conflict', original_path: 'skills/v5-conflict.md' },
        governance: { ontology_version: 'v5-skos/v1' },
      }),
    });
    expect(conflictDraft.status).toBe(200);
    const validate = await app.request('/v1/skills/v5-conflict/versions/1/validate', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'pablo' }),
    });
    await expect(validate.json()).resolves.toMatchObject({
      result: { skill_version: { properties: { lifecycle_status: 'rejected' } } },
    });
  });

  it('refuses unsupported SKOS terms and label conflicts with stable codes', () => {
    const prefix = `@prefix skos: <http://www.w3.org/2004/02/skos/core#> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:ex:> .
ex:ontology a owl:Ontology .
ex:a a skos:Concept ; skos:prefLabel "A" .
ex:b a skos:Concept ; skos:prefLabel "B" .
`;
    const cases: Array<[string, string, RegExp]> = [
      [`ex:a skos:related ex:b .`, 'OWL_SKOS_UNSUPPORTED', /skos:related/],
      [`ex:a skos:definition "A thing" .`, 'OWL_SKOS_UNSUPPORTED', /skos:definition/],
      [`ex:a skos:hiddenLabel "hidden" .`, 'OWL_SKOS_UNSUPPORTED', /skos:hiddenLabel/],
      [`ex:a skos:broaderTransitive ex:b .`, 'OWL_SKOS_UNSUPPORTED', /broaderTransitive/],
      [`ex:scheme a skos:ConceptScheme .`, 'OWL_SKOS_UNSUPPORTED', /ConceptScheme/],
      [`ex:a rdfs:label "A2" .`, 'OWL_SKOS_MAPPING_CONFLICT', /more than one label/],
      [`ex:a skos:prefLabel "A-en"@en .`, 'OWL_SKOS_MAPPING_CONFLICT', /more than one label/],
      [`ex:a skos:altLabel 7 .`, 'OWL_SKOS_MAPPING_CONFLICT', /skos:altLabel/],
      [`ex:a skos:broader "B" .`, 'OWL_SKOS_MAPPING_CONFLICT', /skos:broader/],
      [`ex:a skos:broader ex:unknown .`, 'OWL_EXTERNAL_IRI_UNSUPPORTED', /skos:broader/],
    ];
    for (const [snippet, code, pattern] of cases) {
      let caught: unknown;
      try {
        parseOwlOntologyTurtle(prefix + snippet, {
          reasoning_profile: 'signet-owl-profile-v5',
        });
      } catch (err) {
        caught = err;
      }
      expect(caught, code).toBeInstanceOf(OwlOntologyError);
      expect((caught as OwlOntologyError).code, code).toBe(code);
      expect((caught as OwlOntologyError).message, code).toMatch(pattern);
    }

    // Profile v4 and earlier still refuse SKOS outright.
    let caught: unknown;
    try {
      parseOwlOntologyTurtle(prefix, { reasoning_profile: 'signet-owl-profile-v4' });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(OwlOntologyError);
    expect((caught as OwlOntologyError).code).toBe('OWL_SKOS_UNSUPPORTED');
  });

  it('preserves SKOS aliases and v5 profile through writer and de-facto promotion; reports alias drift', async () => {
    const legacyDocument: OntologyDocument = {
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v5',
      concepts: [
        { id: 'a', label: 'A', aliases: ['Alpha'] },
        { id: 'b', parents: ['a'] },
      ],
      disjoint: [],
      equivalences: [],
      subclass_expressions: [],
      imports: [],
      properties: [],
    };
    const turtle = serializeOwlOntologyTurtle(legacyDocument);
    expect(turtle).toContain('@prefix skos:');
    expect(turtle).toContain('skos:altLabel "Alpha"');
    const reparsed = parseOwlOntologyTurtle(turtle, {
      reasoning_profile: 'signet-owl-profile-v5',
    });
    expect(
      normalizedOntologySemanticSignature(
        ontologyDocumentFromProjected(reparsed, 'skill_area'),
      ),
    ).toBe(normalizedOntologySemanticSignature(legacyDocument));

    const { app, token } = await buildTestApp();
    const base = await createOntology(app, token, {
      ontology_version: 'v5-drift/base',
      ontology: `@prefix skos: <http://www.w3.org/2004/02/skos/core#> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
ex:ontology a owl:Ontology .
ex:a a skos:Concept ; skos:prefLabel "A" ; skos:altLabel "Alpha" .
`,
    });
    expect(base.status).toBe(201);
    const target = await createOntology(app, token, {
      ontology_version: 'v5-drift/target',
      supersedes_ontology_version: 'v5-drift/base',
      ontology: `@prefix skos: <http://www.w3.org/2004/02/skos/core#> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
ex:ontology a owl:Ontology .
ex:a a skos:Concept ; skos:prefLabel "A" ; skos:altLabel "Alpha" ; skos:altLabel "Beta" .
`,
    });
    expect(target.status).toBe(201);
    const drift = await app.request(
      '/v1/ontology-drift/v5-drift%2Fbase?target_ontology_version=v5-drift%2Ftarget',
    );
    expect(drift.status).toBe(200);
    const report = (await drift.json()) as {
      changes: { alias_changes?: Array<Record<string, unknown>> };
      change_counts: { alias_changes?: number };
    };
    expect(report.changes.alias_changes).toEqual([
      { concept_id: 'a', base_aliases: ['Alpha'], target_aliases: ['Alpha', 'Beta'] },
    ]);
    expect(report.change_counts.alias_changes).toBe(1);

    // Promotion preserves profile v5 and aliases.
    const promo = await createOntology(app, token, {
      ontology_version: 'v5-promo/v1',
      ontology: `@prefix skos: <http://www.w3.org/2004/02/skos/core#> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:example:v5-promo:> .
ex:ontology a owl:Ontology .
ex:a a skos:Concept ; skos:prefLabel "A" ; skos:altLabel "Alpha" .
`,
    });
    expect(promo.status).toBe(201);
    const draft = await app.request('/v1/skills/v5-promo-skill/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['mystery'],
        artifact: { content: '# x', original_path: 'skills/v5-promo.md' },
        governance: { ontology_version: 'v5-promo/v1' },
      }),
    });
    expect(draft.status).toBe(200);
    const validate = await app.request('/v1/skills/v5-promo-skill/versions/1/validate', {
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
        source_ontology_version: 'v5-promo/v1',
        target_ontology_version: 'v5-promo/v2',
      }),
    });
    expect(promote.status).toBe(200);
    const promoted = await app.request('/v1/ontology-packages/v5-promo%2Fv2');
    expect(promoted.status).toBe(200);
    const promotedPkg = (await promoted.json()) as RegistryOntologyPackageDetails;
    expect(promotedPkg.reasoning_profile).toBe('signet-owl-profile-v5');
    expect(promotedPkg.ontology).toContain('skos:altLabel "Alpha"');
  });

  it('enforces import profile compatibility for v5', async () => {
    const { app, token } = await buildTestApp();
    const v5base = await createOntology(app, token, {
      ontology_version: 'v5-import/base',
      ontology: `@prefix skos: <http://www.w3.org/2004/02/skos/core#> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:example:v5imp:> .
ex:ontology a owl:Ontology .
ex:a a skos:Concept ; skos:prefLabel "A" .
`,
    });
    expect(v5base.status).toBe(201);
    const basePkg = ((await v5base.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    const ref = { ontology_version: basePkg.ontology_version, sha256: basePkg.sha256 };

    // v4 root importing v5 is rejected (would narrow SKOS aliases semantics).
    const v4Root = await postPackage(app, token, {
      ontology_version: 'v4-root-imports-v5/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v4',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v4root:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(ref)}> .
ex:local a owl:Class .
`,
    });
    expect(v4Root.status).toBe(400);
    await expect(v4Root.json()).resolves.toMatchObject({
      error: { code: 'ONTOLOGY_PACKAGE_INVALID' },
    });

    // v5 root importing v5 merges aliases and hierarchy.
    const v5Root = await createOntology(app, token, {
      ontology_version: 'v5-root-imports-v5/v1',
      ontology: `@prefix skos: <http://www.w3.org/2004/02/skos/core#> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:example:v5root:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(ref)}> .
ex:a a skos:Concept ; skos:altLabel "LocalAlias" .
ex:b a skos:Concept ; skos:prefLabel "B" ; skos:broader ex:a .
`,
    });
    expect(v5Root.status).toBe(201);
    const rootPkg = ((await v5Root.json()) as { ontology_package: RegistryOntologyPackageDetails })
      .ontology_package;
    expect(rootPkg.reasoning_profile).toBe('signet-owl-profile-v5');
    const normalized = normalizeOntologyDocument({
      kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v5',
      concepts: [
        { id: 'a', label: 'A', aliases: ['LocalAlias'] },
        { id: 'b', label: 'B', parents: ['a'] },
      ],
      disjoint: [],
      equivalences: [],
      subclass_expressions: [],
      imports: [ref],
      properties: [],
    });
    expect(normalized.concepts.find((concept) => concept.id === 'a')?.aliases).toEqual([
      'LocalAlias',
    ]);
  });
});
