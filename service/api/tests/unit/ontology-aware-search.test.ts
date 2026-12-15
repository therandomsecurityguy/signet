import { describe, expect, it } from 'vitest';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { skillVersionUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';

async function buildTestApp() {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Ontology Search Writer' });
  return { app: buildApp(deps), token, deps };
}

type TestApp = Awaited<ReturnType<typeof buildTestApp>>;

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

async function registerLegacyOntology(app: TestApp['app'], token: string, version = 'skill-area/search-v1') {
  const res = await app.request('/v1/ontology-packages', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      ontology_version: version,
      author: 'seed',
      ontology: {
        kind: 'skill_area',
        concepts: [
          { id: 'data-processing', label: 'Data Processing' },
          { id: 'pii-handling', label: 'Personal Information Handling', parents: ['data-processing'] },
          { id: 'data-read', label: 'Reading Data', parents: ['data-processing'] },
        ],
        disjoint: [],
      },
    }),
  });
  expect(res.status).toBe(201);
}

async function registerOwlOntology(app: TestApp['app'], token: string) {
  const turtle = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix sg: <urn:sg:property:> .
<urn:example:SearchOntology> a owl:Ontology .
<urn:example:Processing> a owl:Class ; rdfs:label "Data Processing" ; sg:concept-id "data-processing" .
<urn:example:PII> a owl:Class ; rdfs:subClassOf <urn:example:Processing> ; rdfs:label "Personal Information Handling" ; sg:concept-id "pii-handling" .
<urn:example:Read> a owl:Class ; rdfs:subClassOf <urn:example:Processing> ; rdfs:label "Reading Data" ; sg:concept-id "data-read" .
`;
  const res = await app.request('/v1/ontology-packages', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      ontology_version: 'skill-area/search-owl',
      author: 'seed',
      ontology_kind: 'skill_area',
      ontology_format: 'owl-turtle',
      ontology: turtle,
    }),
  });
  expect(res.status).toBe(201);
}

async function seedPublishedSkill(
  app: TestApp['app'],
  token: string,
  skillKey: string,
  input: { description: string; claims?: string[]; ontology_version?: string },
) {
  const draft = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      author: 'seed',
      artifact: { content: `# ${skillKey}\n`, original_path: `skills/${skillKey.replaceAll(':', '-')}.md` },
      description: input.description,
      ...(input.claims?.length ? { capability_claims: input.claims } : {}),
      ...(input.ontology_version ? { governance: { ontology_version: input.ontology_version } } : {}),
    }),
  });
  expect(draft.status).toBe(200);
  for (const action of ['validate', 'publish']) {
    const res = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/${action}`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'seed' }),
    });
    expect(res.status, `${action} on ${skillKey}`).toBe(200);
  }
}

type SearchBody = {
  mode: string;
  skills: Array<{
    skill_key: string;
    match: {
      score: number;
      base_score?: number;
      expansion_score?: number;
      matched_claims: string[];
      matched_terms: string[];
      expanded_claims?: string[];
      expanded_terms?: string[];
      ontology_expansion?: {
        applied: boolean;
        reason?: string;
        ontology_version?: string;
        ontology_sha256?: string | null;
        canonical_rdf_sha256?: string | null;
        matches: Array<{
          claim_id: string;
          query_concept_id: string;
          matched_surface: string;
          relation: string;
          distance: number;
          path: string[];
          points: number;
        }>;
        truncated: boolean;
      };
    };
  }>;
};

async function search(app: TestApp['app'], query: string, mode: 'keyword' | 'semantic' = 'semantic') {
  const res = await app.request(`/v1/search?query=${encodeURIComponent(query)}&mode=${mode}&type=skill&limit=50`);
  expect(res.status).toBe(200);
  return (await res.json()) as SearchBody;
}

describe('ontology-aware semantic search', () => {
  it('matches subclass claims only for bound skills, exposes evidence, and leaves keyword mode unchanged', async () => {
    const { app, token } = await buildTestApp();
    await registerLegacyOntology(app, token);
    await seedPublishedSkill(app, token, 'skill:bound', {
      description: 'Handles regulated records safely.',
      claims: ['pii-handling'],
      ontology_version: 'skill-area/search-v1',
    });
    await seedPublishedSkill(app, token, 'skill:unbound', {
      description: 'Handles regulated records safely.',
      claims: ['pii-handling'],
    });

    const expanded = await search(app, 'Show data-processing workflows');
    expect(expanded.skills.map((skill) => skill.skill_key)).toEqual(['skill:bound']);
    expect(expanded.skills[0]?.match).toMatchObject({
      base_score: 0,
      expansion_score: 3,
      score: 3,
      matched_claims: [],
      expanded_claims: ['pii-handling'],
      expanded_terms: ['data-processing'],
      ontology_expansion: {
        applied: true,
        reason: 'matched',
        ontology_version: 'skill-area/search-v1',
        truncated: false,
        matches: [
          {
            claim_id: 'pii-handling',
            query_concept_id: 'data-processing',
            matched_surface: 'concept_id',
            relation: 'claim_is_subclass_of_query',
            distance: 1,
            path: ['data-processing', 'pii-handling'],
            points: 3,
          },
        ],
      },
    });

    const keyword = await search(app, 'data-processing', 'keyword');
    expect(keyword.skills).toEqual([]);
  });

  it('resolves labels without duplicate-crediting direct lexical claims', async () => {
    const { app, token } = await buildTestApp();
    await registerLegacyOntology(app, token);
    await seedPublishedSkill(app, token, 'skill:labelled', {
      description: 'Important handling steps.',
      claims: ['pii-handling'],
      ontology_version: 'skill-area/search-v1',
    });

    const label = await search(app, 'Personal Information Handling');
    const match = label.skills.find((skill) => skill.skill_key === 'skill:labelled')?.match;
    expect(match?.ontology_expansion?.matches[0]).toMatchObject({
      query_concept_id: 'pii-handling',
      matched_surface: 'label',
      matched_text: 'Personal Information Handling',
      relation: 'equivalent',
      points: 2,
    });
    expect(match?.expanded_claims).toEqual(['pii-handling']);

    const direct = await search(app, 'PII handling');
    const directMatch = direct.skills.find((skill) => skill.skill_key === 'skill:labelled')?.match;
    expect(directMatch?.matched_claims).toEqual(['pii-handling']);
    expect(directMatch?.expansion_score).toBe(0);
    expect(directMatch?.base_score).toBe(8); // 4 claim + 2 + 2 token credit
    expect(directMatch?.ontology_expansion).toMatchObject({ applied: true, reason: 'no_matches' });
  });

  it('provides legacy/OWL parity for hierarchy expansion and metadata', async () => {
    const { app, token } = await buildTestApp();
    await registerLegacyOntology(app, token, 'skill-area/parity-legacy');
    await registerOwlOntology(app, token);
    await seedPublishedSkill(app, token, 'skill:legacy', {
      description: 'Unrelated wording.',
      claims: ['data-read'],
      ontology_version: 'skill-area/parity-legacy',
    });
    await seedPublishedSkill(app, token, 'skill:owl', {
      description: 'Unrelated wording.',
      claims: ['data-read'],
      ontology_version: 'skill-area/search-owl',
    });

    const body = await search(app, 'Data Processing');
    expect(body.skills.map((skill) => skill.skill_key).sort()).toEqual(['skill:legacy', 'skill:owl']);
    for (const skill of body.skills) {
      expect(skill.match.ontology_expansion?.matches[0]).toMatchObject({
        claim_id: 'data-read',
        query_concept_id: 'data-processing',
        relation: 'claim_is_subclass_of_query',
        path: ['data-processing', 'data-read'],
        points: 3,
      });
      expect(skill.match.ontology_expansion?.ontology_sha256).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  it('falls back to the exact legacy score when a bound ontology does not resolve', async () => {
    const { app, token, deps } = await buildTestApp();
    await registerLegacyOntology(app, token);
    await seedPublishedSkill(app, token, 'skill:broken-binding', {
      description: 'Sensitive records workflow.',
      claims: ['pii-handling'],
      ontology_version: 'skill-area/search-v1',
    });
    const versionNode = await deps.graph.getNode(skillVersionUrn('skill:broken-binding', 1));
    expect(versionNode).toBeTruthy();
    await deps.graph.upsertNode({
      urn: versionNode!.urn,
      entity_type: 'SKILL_VERSION',
      properties: { ...versionNode!.properties, ontology_version: 'skill-area/missing' },
    });

    const body = await search(app, 'Sensitive data-processing');
    const match = body.skills.find((skill) => skill.skill_key === 'skill:broken-binding')?.match;
    expect(match).toMatchObject({ base_score: 2, expansion_score: 0, score: 2 });
    expect(match?.ontology_expansion).toMatchObject({
      applied: false,
      reason: 'unresolved',
      ontology_version: 'skill-area/missing',
      matches: [],
    });
  });
});
