import { describe, expect, it } from 'vitest';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import {
  parseOwlOntologyTurtle,
  OwlOntologyError,
  owlReasoningProfileFromValue,
  ontologyDocumentFromProjected,
} from '../../../registry/application/services/owl-ontology.js';
import { serializeOwlOntologyTurtle } from '../../../registry/application/services/owl-ontology-writer.js';
import { canonicalizeOntologyDocument } from '../../../registry/application/services/ontology-projection.js';
import {
  normalizeOntologyDocument,
  normalizedOntologySemanticSignature,
} from '../../../registry/application/services/normalized-ontology.js';
import {
  validateCapabilityClaims,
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
  const { token } = await deps.apiKeys.create({ owner_label: 'OWL Profile V2 Writer' });
  return { app: buildApp(deps), token, deps };
}

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

const OWL_V2_AREA = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:v2:> .

ex:ontology a owl:Ontology ; rdfs:label "V2 area" .

ex:analysis a owl:Class ; rdfs:label "Analysis" .
ex:transform a owl:Class .
ex:report a owl:Class ; rdfs:subClassOf ex:analysis .
ex:compatible a owl:Class ; owl:equivalentClass ex:report .
ex:union-role a owl:Class ; owl:equivalentClass [ owl:unionOf ( ex:analysis ex:transform ) ] .
ex:complement-role a owl:Class ; owl:equivalentClass [ owl:complementOf ex:analysis ] .

[] a owl:AllDisjointClasses ; owl:members ( ex:analysis ex:transform ) .
`;

async function createOntology(
  app: ReturnType<typeof buildApp>,
  token: string,
  input: Record<string, unknown>,
) {
  return await app.request('/v1/ontology-packages', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      author: 'pablo',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      ...input,
    }),
  });
}

describe('OWL profile v2 parser', () => {
  it('parses equivalences, AllDisjointClasses, and flat class expressions', () => {
    const projected = parseOwlOntologyTurtle(OWL_V2_AREA, {
      reasoning_profile: 'signet-owl-profile-v2',
    });
    expect(projected.reasoning_profile).toBe('signet-owl-profile-v2');
    expect(projected.concepts.map((concept) => concept.id)).toEqual([
      'analysis',
      'compatible',
      'complement-role',
      'ontology',
      'report',
      'transform',
      'union-role',
    ].filter((id) => id !== 'ontology'));
    expect(projected.equivalences).toEqual(
      expect.arrayContaining([
        { class_id: 'compatible', expression: { type: 'class', id: 'report' } },
        {
          class_id: 'union-role',
          expression: { type: 'union', members: ['analysis', 'transform'] },
        },
        { class_id: 'complement-role', expression: { type: 'complement', id: 'analysis' } },
      ]),
    );
    expect(projected.disjoint).toEqual([['analysis', 'transform']]);

    const document = ontologyDocumentFromProjected(projected, 'skill_area');
    const normalized = normalizeOntologyDocument(document);
    // Named equivalence is bidirectional.
    expect(normalized.ancestors['compatible']).toEqual(
      expect.arrayContaining(['analysis', 'compatible', 'report']),
    );
    // Union equivalence gives members -> union-role subclass edges.
    expect(normalized.ancestors['analysis']).toContain('union-role');
    expect(normalized.ancestors['transform']).toContain('union-role');
    // Complement equivalence makes the class disjoint with the complemented class.
    expect(normalized.areDisjoint('complement-role', 'analysis')).toBe(true);
    expect(normalized.areDisjoint('report', 'transform')).toBe(true);
    expect(normalized.areDisjoint('complement-role', 'transform')).toBe(false);
    expect(normalized.axiom_counts).toMatchObject({
      concepts: 6,
      disjoint_pairs: 2,
      equivalences: 3,
      subclass_expressions: 0,
    });
  });

  it('produces a format-independent canonical RDF digest with legacy JSON v2', async () => {
    const turtle = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:parity:> .
ex:a a owl:Class . ex:b a owl:Class . ex:c a owl:Class .
ex:a owl:equivalentClass ex:b .
ex:c rdfs:subClassOf [ owl:unionOf ( ex:a ex:b ) ] .
[] a owl:AllDisjointClasses ; owl:members ( ex:a ex:c ) .
`;
    const owlDocument = ontologyDocumentFromProjected(
      parseOwlOntologyTurtle(turtle, { reasoning_profile: 'signet-owl-profile-v2' }),
      'skill_area',
    );
    const legacyDocument: OntologyDocument = {
      kind: 'skill_area',
      concepts: [{ id: 'a' }, { id: 'b' }, { id: 'c' }],
      disjoint: [['a', 'c']],
      reasoning_profile: 'signet-owl-profile-v2',
      equivalences: [{ class_id: 'a', expression: { type: 'class', id: 'b' } }],
      subclass_expressions: [
        { class_id: 'c', expression: { type: 'union', members: ['b', 'a'] } },
      ],
    };
    const owlCanonical = await canonicalizeOntologyDocument(owlDocument);
    const legacyCanonical = await canonicalizeOntologyDocument(legacyDocument);
    expect(owlCanonical.sha256).toBe(legacyCanonical.sha256);
    expect(owlCanonical.nquads).toContain('http://www.w3.org/2002/07/owl#equivalentClass');
    expect(owlCanonical.nquads).toContain('http://www.w3.org/2002/07/owl#unionOf');
    expect(owlCanonical.nquads).toContain('urn:sg:class-expression:');
    expect(owlCanonical.nquads).toContain('urn:sg:rdf-list:');
  });

  it('refuses unsupported constructs with stable codes', () => {
    const cases: Array<[string, string, RegExp]> = [
      [
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
<urn:x> a owl:Class ; owl:imports <urn:other> .`,
        'OWL_IMPORTS_UNSUPPORTED',
        /owl:imports/,
      ],
      [
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
ex:p a owl:ObjectProperty .`,
        'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        /owl:ObjectProperty/,
      ],
      [
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
ex:p owl:inverseOf ex:q .`,
        'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        /owl:inverseOf/,
      ],
      [
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
[ a owl:Restriction ; owl:onProperty ex:p ] .`,
        'OWL_RESTRICTION_UNSUPPORTED',
        /owl:Restriction/,
      ],
      [
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class ; owl:oneOf ( ex:x ) .`,
        'OWL_ONE_OF_UNSUPPORTED',
        /owl:oneOf/,
      ],
      [
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class ; owl:disjointUnionOf ( ex:b ex:c ) .`,
        'OWL_DISJOINT_UNION_UNSUPPORTED',
        /owl:disjointUnionOf/,
      ],
      [
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class . ex:b a owl:Class . ex:a owl:sameAs ex:b .`,
        'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
        /owl:sameAs/,
      ],
      [
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix skos: <http://www.w3.org/2004/02/skos/core#> .
<urn:x> a owl:Class ; skos:prefLabel "X" .`,
        'OWL_SKOS_UNSUPPORTED',
        /skos:\*/,
      ],
      [
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
<urn:x> a owl:Class ; rdfs:subClassOf <urn:external> .`,
        'OWL_EXTERNAL_IRI_UNSUPPORTED',
        /declared in this document/,
      ],
      [
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class . ex:b a owl:Class . ex:c a owl:Class .
ex:c rdfs:subClassOf [ owl:unionOf ( [ owl:complementOf ex:a ] ex:b ) ] .`,
        'OWL_NESTED_EXPRESSION_UNSUPPORTED',
        /Nested/,
      ],
      [
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class . ex:b a owl:Class . ex:c a owl:Class .
[ owl:unionOf ( ex:a ex:b ) ] rdfs:subClassOf ex:c .`,
        'OWL_EXPRESSION_SUBJECT_UNSUPPORTED',
        /must appear only as the object/,
      ],
      [
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class . ex:b a owl:Class .
ex:a owl:disjointWith [ owl:complementOf ex:b ] .`,
        'OWL_DISJOINT_EXPRESSION_UNSUPPORTED',
        /owl:disjointWith/,
      ],
      [
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class . ex:b a owl:Class .
ex:a owl:unionOf ( ex:a ex:b ) .`,
        'OWL_EXPRESSION_FORM_UNSUPPORTED',
        /anonymous class expression/,
      ],
      [
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class .
[] a owl:AllDisjointClasses ; owl:members ( ex:a ) .`,
        'OWL_ALL_DISJOINT_ARITY_INVALID',
        /at least two/,
      ],
      [
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class ; rdfs:label "A" ; rdfs:label "B" .`,
        'OWL_AXIOM_UNSUPPORTED',
        /Multiple rdfs:label/,
      ],
      [
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class .
[ ex:predicate ex:object ] .`,
        'OWL_BLANK_NODE_UNSUPPORTED',
        /Blank-node/,
      ],
    ];
    for (const [turtle, code, pattern] of cases) {
      let caught: unknown;
      try {
        parseOwlOntologyTurtle(turtle, { reasoning_profile: 'signet-owl-profile-v2' });
      } catch (err) {
        caught = err;
      }
      expect(caught, code).toBeInstanceOf(OwlOntologyError);
      expect((caught as OwlOntologyError).code, code).toBe(code);
      expect((caught as OwlOntologyError).message, code).toMatch(pattern);
    }
    expect(() => owlReasoningProfileFromValue('rdf')).toThrow(/OWL_PROFILE_UNKNOWN/);
  });

  it('keeps profile v1 as the strict default', () => {
    expect(() =>
      parseOwlOntologyTurtle(`@prefix owl: <http://www.w3.org/2002/07/owl#> .
<urn:x> a owl:Class . <urn:y> a owl:Class . <urn:x> owl:equivalentClass <urn:y> .`),
    ).toThrow(/owl:equivalentClass/);
  });
});

describe('OWL profile v2 normalized reasoning', () => {
  const v2Document = (): OntologyDocument =>
    ontologyDocumentFromProjected(
      parseOwlOntologyTurtle(OWL_V2_AREA, { reasoning_profile: 'signet-owl-profile-v2' }),
      'skill_area',
    );

  it('propagates named equivalences and class expressions through claim validation', () => {
    const document = v2Document();
    const validate = (claims: string[]) =>
      validateCapabilityClaims({
        focus_urn: 'urn:sg:skill-version:skill:v2@v1',
        claims,
        document,
        ontology_version: 'v2-area/v1',
      });

    expect(validate(['compatible', 'report']).violations).toEqual([]);
    expect(validate(['complement-role', 'transform']).violations).toEqual([]);
    const equivalentConflict = validate(['compatible', 'transform']);
    expect(equivalentConflict.violations).toHaveLength(1);
    expect(equivalentConflict.violations[0]?.message).toContain('disjoint');
    const complementConflict = validate(['complement-role', 'report']);
    expect(complementConflict.violations).toHaveLength(1);
  });

  it('derives intersection subsumption and union elimination', () => {
    const intersectionDocument: OntologyDocument = {
      kind: 'skill_area',
      concepts: [
        { id: 'a' },
        { id: 'b' },
        { id: 'both' },
        { id: 'x', parents: ['a', 'b'] },
        { id: 'z' },
      ],
      disjoint: [['both', 'z']],
      reasoning_profile: 'signet-owl-profile-v2',
      equivalences: [
        { class_id: 'both', expression: { type: 'intersection', members: ['a', 'b'] } },
      ],
      subclass_expressions: [],
    };
    const normalized = normalizeOntologyDocument(intersectionDocument);
    expect(normalized.ancestors['x']).toContain('both');
    const intersectionResult = validateCapabilityClaims({
      focus_urn: 'urn:x',
      claims: ['x', 'z'],
      document: intersectionDocument,
      ontology_version: 'intersection/v1',
    });
    expect(intersectionResult.violations).toHaveLength(1);

    const unionDocument: OntologyDocument = {
      kind: 'skill_area',
      concepts: [
        { id: 'a' },
        { id: 'b' },
        { id: 'x' },
        { id: 'y' },
      ],
      disjoint: [
        ['x', 'a'],
        ['y', 'a'],
        ['y', 'b'],
      ],
      reasoning_profile: 'signet-owl-profile-v2',
      equivalences: [],
      subclass_expressions: [
        { class_id: 'x', expression: { type: 'union', members: ['a', 'b'] } },
      ],
    };
    const unionNormalized = normalizeOntologyDocument(unionDocument);
    expect(unionNormalized.unsatisfiable_classes).toEqual([]);
    expect(unionNormalized.ancestors['x']).toContain('b');
    expect(unionNormalized.areDisjoint('x', 'y')).toBe(true);

    const unionConflictDocument: OntologyDocument = {
      kind: 'skill_area',
      concepts: [{ id: 'a' }, { id: 'b' }, { id: 'x' }, { id: 'y' }],
      disjoint: [
        ['y', 'a'],
        ['y', 'b'],
      ],
      reasoning_profile: 'signet-owl-profile-v2',
      equivalences: [],
      subclass_expressions: [
        { class_id: 'x', expression: { type: 'union', members: ['a', 'b'] } },
      ],
    };
    const unionConflict = validateCapabilityClaims({
      focus_urn: 'urn:x',
      claims: ['x', 'y'],
      document: unionConflictDocument,
      ontology_version: 'union-conflict/v1',
    });
    expect(unionConflict.violations).toHaveLength(1);
    expect(unionConflict.violations[0]?.message).toBe(
      'capability claims combine disjoint concepts: x + y',
    );
  });

  it('detects unsatisfiable classes', () => {
    const intersectionUnsat: OntologyDocument = {
      kind: 'skill_area',
      concepts: [{ id: 'a' }, { id: 'b' }, { id: 'empty' }],
      disjoint: [['a', 'b']],
      reasoning_profile: 'signet-owl-profile-v2',
      equivalences: [
        { class_id: 'empty', expression: { type: 'intersection', members: ['a', 'b'] } },
      ],
      subclass_expressions: [],
    };
    const normalized = normalizeOntologyDocument(intersectionUnsat);
    expect(normalized.unsatisfiable_classes).toEqual(['empty']);
    expect(normalized.unsatisfiable_reasons['empty']).toContain('disjoint concepts a and b');

    const complementUnsat: OntologyDocument = {
      kind: 'skill_area',
      concepts: [{ id: 'a' }, { id: 'c', parents: ['a'] }],
      disjoint: [],
      reasoning_profile: 'signet-owl-profile-v2',
      equivalences: [],
      subclass_expressions: [
        { class_id: 'c', expression: { type: 'complement', id: 'a' } },
      ],
    };
    expect(normalizeOntologyDocument(complementUnsat).unsatisfiable_classes).toEqual(['c']);
  });
});

describe('OWL profile v2 authored-OWL writer', () => {
  it('round-trips v2 axioms deterministically with identical normalized semantics and digests', async () => {
    const document = ontologyDocumentFromProjected(
      parseOwlOntologyTurtle(OWL_V2_AREA, { reasoning_profile: 'signet-owl-profile-v2' }),
      'skill_area',
    );
    const turtle = serializeOwlOntologyTurtle(document);
    expect(serializeOwlOntologyTurtle(document)).toBe(turtle);
    const reparsed = ontologyDocumentFromProjected(
      parseOwlOntologyTurtle(turtle, { reasoning_profile: 'signet-owl-profile-v2' }),
      'skill_area',
    );
    expect(normalizedOntologySemanticSignature(reparsed)).toBe(
      normalizedOntologySemanticSignature(document),
    );
    expect((await canonicalizeOntologyDocument(reparsed)).sha256).toBe(
      (await canonicalizeOntologyDocument(document)).sha256,
    );
    expect(turtle).toContain('owl:equivalentClass');
    expect(turtle).toContain('owl:unionOf');
    expect(turtle).toContain('owl:complementOf');
    expect(turtle).not.toContain('owl:AllDisjointClasses');
  });

  it('preserves source class IRIs and produces deterministic output', () => {
    const document: OntologyDocument = {
      kind: 'skill_area',
      concepts: [{ id: 'analysis', label: 'Analysis' }, { id: 'transform' }, { id: 'union-role' }],
      disjoint: [['analysis', 'transform']],
      reasoning_profile: 'signet-owl-profile-v2',
      equivalences: [
        {
          class_id: 'union-role',
          expression: { type: 'union', members: ['analysis', 'transform'] },
        },
      ],
      subclass_expressions: [],
    };
    const turtle = serializeOwlOntologyTurtle(document, {
      analysis: 'urn:example:Analysis',
      transform: 'urn:example:Transform',
      'union-role': 'urn:example:UnionRole',
    });
    const projected = parseOwlOntologyTurtle(turtle, {
      reasoning_profile: 'signet-owl-profile-v2',
    });
    expect(projected.iri_by_id).toEqual({
      analysis: 'urn:example:Analysis',
      transform: 'urn:example:Transform',
      'union-role': 'urn:example:UnionRole',
    });
  });
});

describe('OWL profile v2 API integration', () => {
  it('registers profile v2, exposes reasoning metadata, validates claims, and reports reasoning evidence', async () => {
    const { app, token } = await buildTestApp();
    const created = await createOntology(app, token, {
      ontology_version: 'v2-area/v1',
      reasoning_profile: 'signet-owl-profile-v2',
      ontology: OWL_V2_AREA,
    });
    expect(created.status).toBe(201);
    const body = (await created.json()) as {
      ontology_package: RegistryOntologyPackageDetails;
      created: boolean;
    };
    expect(body.created).toBe(true);
    expect(body.ontology_package).toMatchObject({
      ontology_format: 'owl-turtle',
      reasoning_profile: 'signet-owl-profile-v2',
      imports: [],
      normalized_axiom_counts: {
        concepts: 6,
        disjoint_pairs: 2,
        equivalences: 3,
        subclass_expressions: 0,
      },
    });
    expect(body.ontology_package.normalized_axiom_counts.concepts).toBe(6);

    // Replay is idempotent; requesting v1 for the same v2 Turtle is rejected.
    const replay = await createOntology(app, token, {
      ontology_version: 'v2-area/v1',
      reasoning_profile: 'signet-owl-profile-v2',
      ontology: OWL_V2_AREA,
    });
    expect(replay.status).toBe(200);
    await expect(replay.json()).resolves.toMatchObject({ created: false });
    await expect(
      createOntology(app, token, {
        ontology_version: 'v2-area/v1',
        ontology: OWL_V2_AREA,
      }).then(async (res) => ({ status: res.status, body: await res.json() })),
    ).resolves.toMatchObject({
      status: 400,
      body: { error: { code: 'ONTOLOGY_PACKAGE_INVALID' } },
    });

    // Validating a draft with equivalent/derived claims enforces normalized semantics.
    const draft = await app.request('/v1/skills/v2-conflict/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['compatible', 'transform'],
        artifact: { content: '# conflict', original_path: 'skills/v2-conflict.md' },
        governance: { ontology_version: 'v2-area/v1' },
      }),
    });
    expect(draft.status).toBe(200);
    const validate = await app.request('/v1/skills/v2-conflict/versions/1/validate', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'pablo' }),
    });
    expect(validate.status).toBe(200);
    await expect(validate.json()).resolves.toMatchObject({
      result: {
        skill_version: {
          properties: {
            lifecycle_status: 'rejected',
            validation_failures: expect.arrayContaining([expect.stringContaining('disjoint')]),
          },
        },
      },
    });

    const goodDraft = await app.request('/v1/skills/v2-good/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['compatible', 'report'],
        artifact: { content: '# good', original_path: 'skills/v2-good.md' },
        governance: { ontology_version: 'v2-area/v1' },
      }),
    });
    expect(goodDraft.status).toBe(200);
    const goodValidate = await app.request('/v1/skills/v2-good/versions/1/validate', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'pablo' }),
    });
    expect(goodValidate.status).toBe(200);
    await expect(goodValidate.json()).resolves.toMatchObject({
      result: { skill_version: { properties: { lifecycle_status: 'validated' } } },
    });

    const version = await app.request('/v1/skills/v2-good/versions/1');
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
      ontology_reasoning_profile: 'signet-owl-profile-v2',
      ontology_normalized_axiom_counts: {
        concepts: 6,
        disjoint_pairs: 2,
        equivalences: 3,
        subclass_expressions: 0,
      },
    });
    expect(ontologyLayer?.['ontology_normalized_model_sha256']).toMatch(/^[0-9a-f]{64}$/);

    // Profile v2 works through search expansion too.
    for (const action of ['publish']) {
      const step = await app.request(`/v1/skills/v2-good/versions/1/${action}`, {
        method: 'POST',
        headers: authHeaders(token),
        body: JSON.stringify({ author: 'pablo' }),
      });
      expect(step.status).toBe(200);
    }
    const search = await app.request('/v1/search?query=report&mode=semantic&type=skill&limit=50');
    expect(search.status).toBe(200);
    const searchBody = (await search.json()) as {
      skills: Array<{
        skill_key: string;
        match: {
          expanded_claims?: string[];
          ontology_expansion?: {
            matches: Array<{ claim_id: string; relation: string; query_concept_id: string; points: number }>;
          };
        };
      }>;
    };
    const match = searchBody.skills.find((skill) => skill.skill_key === 'v2-good')?.match;
    expect(match?.expanded_claims).toContain('compatible');
    expect(
      match?.ontology_expansion?.matches.find(
        (entry) => entry.claim_id === 'compatible' && entry.query_concept_id === 'report',
      ),
    ).toMatchObject({ relation: 'equivalent', points: 2 });
  });

  it('fails closed at registration for unsatisfiable ontologies', async () => {
    const { app, token } = await buildTestApp();
    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [
        {
          ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class . ex:b a owl:Class . ex:empty a owl:Class ;
  owl:equivalentClass [ owl:intersectionOf ( ex:a ex:b ) ] .
[] a owl:AllDisjointClasses ; owl:members ( ex:a ex:b ) .`,
          reasoning_profile: 'signet-owl-profile-v2',
        },
        /OWL_ONTOLOGY_UNSATISFIABLE/,
      ],
      [
        {
          ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class . ex:c a owl:Class ; rdfs:subClassOf ex:a ;
  rdfs:subClassOf [ owl:complementOf ex:a ] .`,
          reasoning_profile: 'signet-owl-profile-v2',
        },
        /OWL_ONTOLOGY_UNSATISFIABLE/,
      ],
      [
        {
          ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class . ex:c a owl:Class ;
  owl:equivalentClass ex:a ; owl:equivalentClass [ owl:complementOf ex:a ] .`,
          reasoning_profile: 'signet-owl-profile-v2',
        },
        /OWL_ONTOLOGY_UNSATISFIABLE/,
      ],
      [
        {
          ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class . ex:b a owl:Class . ex:c a owl:Class ;
  rdfs:subClassOf [ owl:unionOf ( ex:a ex:b ) ] ;
  rdfs:subClassOf [ owl:complementOf ex:a ] ;
  rdfs:subClassOf [ owl:complementOf ex:b ] .`,
          reasoning_profile: 'signet-owl-profile-v2',
        },
        /OWL_ONTOLOGY_UNSATISFIABLE/,
      ],
      [
        {
          ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class .
[] a owl:AllDisjointClasses ; owl:members ( ex:a ex:a ) .`,
          reasoning_profile: 'signet-owl-profile-v2',
        },
        /OWL_ONTOLOGY_UNSATISFIABLE/,
      ],
      [
        {
          ontology: {
            kind: 'skill_area',
            concepts: [
              { id: 'a' },
              { id: 'b' },
              { id: 'c', parents: ['a', 'b'] },
            ],
            disjoint: [['a', 'b']],
          },
          ontology_format: undefined,
          ontology_kind: undefined,
        },
        /OWL_ONTOLOGY_UNSATISFIABLE/,
      ],
    ];
    let index = 0;
    for (const [input, pattern] of cases) {
      index += 1;
      const response = await app.request('/v1/ontology-packages', {
        method: 'POST',
        headers: authHeaders(token),
        body: JSON.stringify({
          ontology_version: `unsat/v${index}`,
          author: 'pablo',
          ontology_format: 'owl-turtle',
          ontology_kind: 'skill_area',
          ...input,
        }),
      });
      expect(response.status, `case ${index}`).toBe(400);
      const body = (await response.json()) as { error: { code: string; message: string } };
      expect(body.error.code, `case ${index}`).toBe('ONTOLOGY_PACKAGE_INVALID');
      expect(body.error.message, `case ${index}`).toMatch(pattern);
    }
  });

  it('rejects reasoning_profile on legacy JSON registration', async () => {
    const { app, token } = await buildTestApp();
    const response = await app.request('/v1/ontology-packages', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        ontology_version: 'legacy-profile/v1',
        author: 'pablo',
        reasoning_profile: 'signet-owl-profile-v2',
        ontology: { kind: 'skill_area', concepts: [{ id: 'a' }], disjoint: [] },
      }),
    });
    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({ error: { code: 'VALIDATION_ERROR' } });
  });

  it('diffs v2 equivalences/subclass expressions and reports profile changes', async () => {
    const { app, token } = await buildTestApp();
    const baseInput = {
      ontology_version: 'diff-v2/base',
      ontology_kind: 'skill_area',
      ontology_format: 'owl-turtle',
      reasoning_profile: 'signet-owl-profile-v2',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class . ex:b a owl:Class . ex:c a owl:Class .
`,
    };
    const base = await createOntology(app, token, baseInput);
    expect(base.status).toBe(201);
    const target = await createOntology(app, token, {
      ...baseInput,
      ontology_version: 'diff-v2/target',
      supersedes_ontology_version: 'diff-v2/base',
      ontology: `${baseInput.ontology}
ex:a owl:equivalentClass ex:b .
ex:c rdfs:subClassOf [ owl:unionOf ( ex:a ex:b ) ] .
`,
    });
    expect(target.status).toBe(201);

    const drift = await app.request(
      '/v1/ontology-drift/diff-v2%2Fbase?target_ontology_version=diff-v2%2Ftarget',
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
    expect(report.changes.added_equivalences).toEqual([
      { class_id: 'a', expression: { type: 'class', id: 'b' } },
    ]);
    expect(report.changes.added_subclass_expressions).toEqual([
      { class_id: 'c', expression: { type: 'union', members: ['a', 'b'] } },
    ]);
    expect(report.changes.removed_equivalences).toEqual([]);
    expect(report.changes.removed_subclass_expressions).toEqual([]);
    expect(report.change_counts).toMatchObject({
      added_equivalences: 1,
      removed_equivalences: 0,
      added_subclass_expressions: 1,
      removed_subclass_expressions: 0,
    });

    // Semantically identical legacy JSON v2 and OWL v2 packages do not drift.
    const legacy = await app.request('/v1/ontology-packages', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        ontology_version: 'diff-v2/legacy',
        author: 'pablo',
        ontology: {
          kind: 'skill_area',
          concepts: [{ id: 'a' }, { id: 'b' }],
          disjoint: [],
          reasoning_profile: 'signet-owl-profile-v2',
          equivalences: [{ class_id: 'a', expression: { type: 'class', id: 'b' } }],
          subclass_expressions: [],
        },
      }),
    });
    expect(legacy.status).toBe(201);
    const legacyBody = (await legacy.json()) as { ontology_package: RegistryOntologyPackageDetails };
    expect(legacyBody.ontology_package.reasoning_profile).toBe('signet-owl-profile-v2');
    const owlSame = await createOntology(app, token, {
      ontology_version: 'diff-v2/owl-same',
      reasoning_profile: 'signet-owl-profile-v2',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:ex:> .
ex:a a owl:Class . ex:b a owl:Class . ex:a owl:equivalentClass ex:b .
`,
    });
    expect(owlSame.status).toBe(201);
    const sameDrift = await app.request(
      '/v1/ontology-drift/diff-v2%2Flegacy?target_ontology_version=diff-v2%2Fowl-same',
    );
    const sameReport = (await sameDrift.json()) as {
      authoring_format_changed: boolean;
      semantic_digest_changed: boolean;
      drift_detected: boolean;
      changes: Record<string, unknown>;
    };
    expect(sameReport).toMatchObject({
      authoring_format_changed: true,
      semantic_digest_changed: false,
      drift_detected: false,
    });
    expect(sameReport.changes.added_equivalences).toEqual([]);
    expect(sameReport.changes.added_subclass_expressions).toEqual([]);
  });

  it('preserves v2 axioms and source IRIs through de-facto promotion', async () => {
    const { app, token } = await buildTestApp();
    const sourceTurtle = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:promo:> .
ex:ontology a owl:Ontology .
ex:analysis a owl:Class ; rdfs:label "Analysis" .
ex:transform a owl:Class .
ex:union-role a owl:Class ; owl:equivalentClass [ owl:unionOf ( ex:analysis ex:transform ) ] .
[] a owl:AllDisjointClasses ; owl:members ( ex:analysis ex:transform ) .
`;
    const created = await createOntology(app, token, {
      ontology_version: 'promo-v2/v1',
      reasoning_profile: 'signet-owl-profile-v2',
      ontology: sourceTurtle,
    });
    expect(created.status).toBe(201);
    const draft = await app.request('/v1/skills/promo-v2-skill/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['mystery'],
        artifact: { content: '# x', original_path: 'skills/promo-v2.md' },
        governance: { ontology_version: 'promo-v2/v1' },
      }),
    });
    expect(draft.status).toBe(200);
    const validate = await app.request('/v1/skills/promo-v2-skill/versions/1/validate', {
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
        source_ontology_version: 'promo-v2/v1',
        target_ontology_version: 'promo-v2/v2',
      }),
    });
    expect(promote.status).toBe(200);
    const promoted = await app.request('/v1/ontology-packages/promo-v2%2Fv2');
    expect(promoted.status).toBe(200);
    const promotedBody = (await promoted.json()) as RegistryOntologyPackageDetails;
    expect(promotedBody.reasoning_profile).toBe('signet-owl-profile-v2');
    expect(promotedBody.ontology).toContain('<urn:example:promo:union-role> owl:equivalentClass');
    expect(promotedBody.ontology).toContain('owl:unionOf');
    expect(promotedBody.ontology).toContain('<urn:example:promo:analysis> owl:disjointWith <urn:example:promo:transform>');
    expect(promotedBody.normalized_axiom_counts).toMatchObject({
      concepts: 4,
      equivalences: 1,
      subclass_relationships: 2,
      disjoint_pairs: 1,
    });

    const promotedDraft = await app.request('/v1/skills/promo-v2-good/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['mystery', 'union-role'],
        artifact: { content: '# ok', original_path: 'skills/promo-v2-good.md' },
        governance: { ontology_version: 'promo-v2/v2' },
      }),
    });
    expect(promotedDraft.status).toBe(200);
    const promotedValidate = await app.request('/v1/skills/promo-v2-good/versions/1/validate', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'pablo' }),
    });
    await expect(promotedValidate.json()).resolves.toMatchObject({
      result: { skill_version: { properties: { lifecycle_status: 'validated' } } },
    });
  });
});
