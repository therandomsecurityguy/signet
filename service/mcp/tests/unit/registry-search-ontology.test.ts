import { describe, expect, it } from 'vitest';

import type { RegistryService } from '../../../registry/application/ports/registry-service.js';
import type { ExecutionContext } from '../../src/application/ports/warehouse-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

describe('registry.search ontology expansion projection', () => {
  it('preserves the core match evidence through the production MCP connector', async () => {
    const expansionMatch = {
      mode: 'semantic' as const,
      score: 3,
      base_score: 0,
      expansion_score: 3,
      matched_claims: [],
      matched_terms: [],
      phrase_match: false,
      expanded_claims: ['pii-handling'],
      expanded_terms: ['data-processing'],
      ontology_expansion: {
        applied: true,
        reason: 'matched' as const,
        ontology_version: 'skill-area/v1',
        ontology_sha256: 'a'.repeat(64),
        canonical_rdf_sha256: 'b'.repeat(64),
        matches: [
          {
            claim_id: 'pii-handling',
            query_concept_id: 'data-processing',
            matched_text: 'data-processing',
            matched_surface: 'concept_id' as const,
            relation: 'claim_is_subclass_of_query' as const,
            distance: 1,
            path: ['data-processing', 'pii-handling'],
            points: 3,
          },
        ],
        truncated: false,
      },
    };
    const service = {
      searchRegistry: async () => ({
        skills: [
          {
            skill_urn: 'urn:sg:skill:skill:pii',
            skill_key: 'skill:pii',
            trust: {
              score: 22,
              lifecycle_status: 'published',
              lifecycle_state: 'published',
              tier_weight: 2,
              recency_days: 1,
              recency_component: 0.994,
              usage_loads: null,
              usage_component: 0,
            },
            match: expansionMatch,
          },
        ],
        agents: [],
      }),
    } as unknown as RegistryService;
    const connector = new RegistryServiceConnector(
      service,
      new RegistryReadGate({} as RegistryService, REGISTRY_READ_GATE_OFF),
    );

    const out = await connector.search(
      { query: 'data-processing', type: 'skill', mode: 'semantic', sort: 'trust', limit: 10 },
      {} as ExecutionContext,
    );
    expect(out.skills[0]?.match).toEqual(expansionMatch);
  });
});
