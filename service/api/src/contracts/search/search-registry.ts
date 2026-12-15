import { z } from 'zod';

import { AgentSummarySchema } from '../agents/common.js';
import { SkillSummarySchema } from '../skills/common.js';
import { TrustScoreSchema } from '../trust.js';
import { NamespaceIdSchema } from '../namespace.js';

export const OntologyExpansionMatchSchema = z.object({
  claim_id: z.string(),
  query_concept_id: z.string(),
  matched_text: z.string(),
  matched_surface: z.enum(['concept_id', 'label']),
  relation: z.enum(['equivalent', 'claim_is_subclass_of_query', 'claim_is_superclass_of_query']),
  distance: z.number().int().nonnegative(),
  path: z.array(z.string()),
  points: z.number(),
});

export const SearchMatchSchema = z.object({
  mode: z.enum(['keyword', 'semantic']),
  score: z.number(),
  /** Legacy score before additive ontology expansion. */
  base_score: z.number().optional(),
  expansion_score: z.number().optional(),
  matched_claims: z.array(z.string()),
  matched_terms: z.array(z.string()),
  phrase_match: z.boolean(),
  expanded_claims: z.array(z.string()).optional(),
  expanded_terms: z.array(z.string()).optional(),
  ontology_expansion: z
    .object({
      applied: z.boolean(),
      reason: z.enum(['unresolved', 'no_matches', 'matched']).optional(),
      ontology_version: z.string().optional(),
      ontology_sha256: z.string().nullable().optional(),
      canonical_rdf_sha256: z.string().nullable().optional(),
      matches: z.array(OntologyExpansionMatchSchema),
      truncated: z.boolean(),
    })
    .optional(),
});

export const SearchRegistryInputSchema = z.object({
  query: z.string().min(1).max(200),
  type: z.enum(['skill', 'agent', 'all']).default('all'),
  /**
   * `keyword` (default) matches substrings over key/name/description/source;
   * `semantic` scores deterministic token/capability-claim coverage and
   * expands bound skill queries through ontology concept labels/subclass
   * relations with bounded additive evidence — relevance first, trust score
   * as tie-breaker. Keyword behavior is unchanged.
   */
  mode: z.enum(['keyword', 'semantic']).default('keyword'),
  /** Keyword mode only: 'default' preserves natural scan order. */
  sort: z.enum(['default', 'trust']).default('trust'),
  /**
   * Narrow skills to those whose active version declares a matching
   * connector requirement (`<source>` matches the source, `<source>:<glob>`
   * matches the full requirement text). Agents are unaffected.
   */
  connector: z.string().min(1).max(200).optional(),
  /** Public catalog filter; applied before matching and result limits. */
  namespace_id: NamespaceIdSchema.optional(),
  limit: z.coerce.number().int().positive().max(50).optional(),
});

export const SearchRegistryOutputSchema = z.object({
  query: z.string(),
  mode: z.enum(['keyword', 'semantic']),
  skills: z.array(
    SkillSummarySchema.extend({
      trust: TrustScoreSchema,
      match: SearchMatchSchema,
      active_version: z.number().optional(),
      /** Declared connector requirements of the active version. */
      connector_requirements: z.array(z.string()).optional(),
    }),
  ),
  agents: z.array(
    AgentSummarySchema.extend({
      trust: TrustScoreSchema,
      match: SearchMatchSchema,
    }),
  ),
});

export type SearchMatch = z.infer<typeof SearchMatchSchema>;
export type SearchRegistryInput = z.infer<typeof SearchRegistryInputSchema>;
export type SearchRegistryOutput = z.infer<typeof SearchRegistryOutputSchema>;
