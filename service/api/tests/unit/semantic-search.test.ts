import { describe, expect, it } from 'vitest';

import {
  ONTOLOGY_EXPANSION_MAX_SCORE,
  scoreSemanticMatch,
  tokenize,
  type OntologySearchContext,
} from '../../../registry/application/services/semantic-search.js';

describe('semantic search scorer', () => {
  it('tokenizes on non-alphanumerics and drops single characters', () => {
    expect(tokenize('PII-handling: workflows & data')).toEqual(['pii', 'handling', 'workflows', 'data']);
  });

  it('rewards full-query phrase matches', () => {
    const phrase = scoreSemanticMatch('pii handling pipelines', {
      logical_key: 'skill:x',
      description: 'Handles PII handling pipelines daily.',
      capability_claims: [],
    });
    expect(phrase.phrase_match).toBe(true);
    expect(phrase.score).toBeGreaterThanOrEqual(5);
  });

  it('matches capability claims when the query covers every claim token', () => {
    const match = scoreSemanticMatch('PII handling for exports', {
      logical_key: 'skill:x',
      capability_claims: ['pii-handling', 'public-data'],
    });
    expect(match.matched_claims).toEqual(['pii-handling']);
  });

  it('gives partial claim overlap only generic token credit', () => {
    const match = scoreSemanticMatch('handling archive', {
      logical_key: 'skill:x',
      capability_claims: ['pii-handling'],
    });
    expect(match.matched_claims).toEqual([]);
    expect(match.matched_terms).toContain('handling');
    expect(match.score).toBeGreaterThan(0);
  });

  it('applies bounded prefix matching for morphology', () => {
    const match = scoreSemanticMatch('processor', {
      logical_key: 'skill:x',
      description: 'Industrial processors guidance.',
      capability_claims: [],
    });
    expect(match.score).toBeGreaterThan(0);
  });

  it('is zero for no overlap and fully deterministic', () => {
    const doc = { logical_key: 'skill:x', description: 'Gardening tips.', capability_claims: [] };
    expect(scoreSemanticMatch('quantum telemetry', doc).score).toBe(0);
    expect(scoreSemanticMatch('garden', doc)).toEqual(scoreSemanticMatch('garden', doc));
  });

  const ontology: OntologySearchContext = {
    ontology_version: 'skill-area/v1',
    ontology_sha256: 'a'.repeat(64),
    canonical_rdf_sha256: 'b'.repeat(64),
    document: {
      kind: 'skill_area',
      concepts: [
        { id: 'data-processing', label: 'Data Processing', parents: [] },
        { id: 'pii-handling', label: 'Personal Information Handling', parents: ['data-processing'] },
        { id: 'data-read', label: 'Data Read', parents: ['data-processing'] },
      ],
      disjoint: [],
    },
  };

  it('expands a query concept to a stored subclass claim with relation/path evidence', () => {
    const match = scoreSemanticMatch(
      'Show data-processing workflows',
      { logical_key: 'skill:pii', capability_claims: ['pii-handling'] },
      ontology,
    );
    expect(match.base_score).toBe(0);
    expect(match.expansion_score).toBe(3);
    expect(match.score).toBe(3);
    expect(match.matched_claims).toEqual([]);
    expect(match.expanded_claims).toEqual(['pii-handling']);
    expect(match.ontology_expansion).toMatchObject({
      applied: true,
      ontology_version: 'skill-area/v1',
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
      truncated: false,
    });
  });

  it('resolves labels to equivalent concepts without inventing synonym support', () => {
    const match = scoreSemanticMatch(
      'PII Handling',
      { logical_key: 'skill:pii', capability_claims: ['pii-handling'] },
      ontology,
    );
    // This is a direct lexical claim match already: expansion must not add
    // duplicate credit.
    expect(match.matched_claims).toEqual(['pii-handling']);
    expect(match.expansion_score).toBe(0);

    const labelOnly = scoreSemanticMatch(
      'Personal Information Handling',
      { logical_key: 'skill:pii', capability_claims: ['pii-handling'] },
      ontology,
    );
    expect(labelOnly.ontology_expansion?.matches[0]).toMatchObject({
      query_concept_id: 'pii-handling',
      matched_surface: 'label',
      matched_text: 'Personal Information Handling',
      relation: 'equivalent',
    });
  });

  it('supports the weaker superclass relation and keeps direct matches stronger', () => {
    const ancestor = scoreSemanticMatch(
      'pii-handling',
      { logical_key: 'skill:broad', capability_claims: ['data-processing'] },
      ontology,
    );
    expect(ancestor.expansion_score).toBe(1);
    expect(ancestor.ontology_expansion?.matches[0]).toMatchObject({
      relation: 'claim_is_superclass_of_query',
      path: ['pii-handling', 'data-processing'],
      points: 1,
    });
  });

  it('fails soft for unresolved ontologies and preserves the exact legacy score', () => {
    const doc = { logical_key: 'skill:pii', capability_claims: ['pii-handling'] };
    const legacy = scoreSemanticMatch('PII handling', doc);
    const unresolved = scoreSemanticMatch('PII handling', doc, {
      ontology_version: 'skill-area/missing',
      document: null,
    });
    expect(unresolved.score).toBe(legacy.score);
    expect(unresolved.base_score).toBe(legacy.base_score);
    expect(unresolved.expansion_score).toBe(0);
    expect(unresolved.ontology_expansion).toMatchObject({ applied: false, reason: 'unresolved' });
  });

  it('keeps ambiguous label resolutions as deterministic candidates instead of picking one silently', () => {
    const ambiguous: OntologySearchContext = {
      ontology_version: 'skill-area/ambiguous',
      document: {
        kind: 'skill_area',
        concepts: [
          { id: 'base-a', label: 'Shared Label' },
          { id: 'base-b', label: 'Shared Label' },
          { id: 'claim-a', parents: ['base-a'] },
          { id: 'claim-b', parents: ['base-b'] },
        ],
        disjoint: [],
      },
    };
    const match = scoreSemanticMatch(
      'Shared Label',
      { logical_key: 'skill:ambiguous', capability_claims: ['claim-a', 'claim-b'] },
      ambiguous,
    );
    expect(match.ontology_expansion?.matches.map((entry) => [entry.claim_id, entry.query_concept_id])).toEqual([
      ['claim-a', 'base-a'],
      ['claim-b', 'base-b'],
    ]);
    expect(match.expansion_score).toBe(6);
  });

  it('does not expand through a hierarchy path beyond the depth budget', () => {
    const deep: OntologySearchContext = {
      ontology_version: 'skill-area/deep',
      document: {
        kind: 'skill_area',
        concepts: Array.from({ length: 10 }, (_, index) => ({
          id: `level-${index}`,
          ...(index > 0 ? { parents: [`level-${index - 1}`] } : {}),
        })),
        disjoint: [],
      },
    };
    const match = scoreSemanticMatch(
      'level-0',
      { logical_key: 'skill:deep', capability_claims: ['level-9'] },
      deep,
    );
    expect(match.expansion_score).toBe(0);
    expect(match.ontology_expansion).toMatchObject({ applied: true, reason: 'no_matches', matches: [] });
  });

  it('is cycle-safe, depth-bounded, deterministic, and caps expansion evidence', () => {
    const cyclic: OntologySearchContext = {
      ontology_version: 'skill-area/cycle',
      document: {
        kind: 'skill_area',
        concepts: [
          { id: 'a', parents: ['b'] },
          { id: 'b', parents: ['a'] },
          ...Array.from({ length: 6 }, (_, index) => ({
            id: `leaf-${index}`,
            parents: ['a'],
          })),
        ],
        disjoint: [],
      },
    };
    const doc = { logical_key: 'skill:many', capability_claims: Array.from({ length: 6 }, (_, index) => `leaf-${index}`) };
    const left = scoreSemanticMatch('a', doc, cyclic);
    const right = scoreSemanticMatch('a', doc, cyclic);
    expect(left).toEqual(right);
    expect(left.expansion_score).toBe(ONTOLOGY_EXPANSION_MAX_SCORE);
    expect(left.ontology_expansion?.matches).toHaveLength(2); // 2 × 3 points hits the score cap
    expect(left.ontology_expansion?.truncated).toBe(true);
  });
});
