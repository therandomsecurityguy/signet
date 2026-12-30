import { z } from 'zod';

export const DeFactoTermStatusSchema = z.enum(['candidate', 'promoted', 'rejected']);
export const DeFactoTermOriginSchema = z.enum([
  'draft_validation',
  'runtime_observation',
  'mixed',
]);

export const DeFactoTermDetailsSchema = z.object({
  urn: z.string(),
  term: z.string(),
  status: DeFactoTermStatusSchema,
  first_seen_at: z.string(),
  last_seen_at: z.string(),
  seen_count: z.number().int().nonnegative(),
  example_publication_urns: z.array(z.string()),
  origin: DeFactoTermOriginSchema.optional(),
  runtime_observation_count: z.number().int().nonnegative().optional(),
  reviewed_by: z.string().optional(),
  reviewed_at: z.string().optional(),
  promoted_into_ontology_version: z.string().optional(),
});

export const DeFactoVocabularyTotalsSchema = z.object({
  versions_analyzed: z.number().int().nonnegative(),
  versions_with_claims: z.number().int().nonnegative(),
  versions_without_ontology: z.number().int().nonnegative(),
  claims_total: z.number().int().nonnegative(),
  distinct_claims: z.number().int().nonnegative(),
  bound_claims: z.number().int().nonnegative(),
  unbound_claims: z.number().int().nonnegative(),
});

export const DeFactoObservationSourceSchema = z.enum([
  'mcp_search',
  'api_search',
  'mcp_load',
  'custom',
]);

export const DeFactoSourceCountsSchema = z.object({
  mcp_search: z.number().int().nonnegative(),
  api_search: z.number().int().nonnegative(),
  mcp_load: z.number().int().nonnegative(),
  custom: z.number().int().nonnegative(),
});

export const DeFactoPrincipalBucketSchema = z.enum([
  '0',
  '1',
  '2',
  '3-5',
  '6-10',
  '11+',
]);

export const DeFactoTermCandidateAnalysisSchema = z.object({
  term: z.string(),
  occurrences: z.number().int().nonnegative(),
  bound_in: z.array(z.string()),
  unbound_in: z.array(z.string()),
  example_version_urns: z.array(z.string()),
  origin: DeFactoTermOriginSchema.optional(),
  runtime_observations: z.number().int().nonnegative().optional(),
  runtime_sources: DeFactoSourceCountsSchema.optional(),
  runtime_first_observed_at: z.string().nullable().optional(),
  runtime_last_observed_at: z.string().nullable().optional(),
  runtime_distinct_principals: DeFactoPrincipalBucketSchema.optional(),
});

export const DeFactoOntologyAnalysisSchema = z.object({
  ontology_version: z.string(),
  versions_analyzed: z.number().int().nonnegative(),
  claims_total: z.number().int().nonnegative(),
  distinct_claims: z.number().int().nonnegative(),
  unbound_claims: z.number().int().nonnegative(),
  unbound_terms: z.array(z.string()),
});

export const DeFactoRuntimeOntologyAnalysisSchema = z.object({
  ontology_version: z.string(),
  observations: z.number().int().nonnegative(),
  bound_observations: z.number().int().nonnegative(),
  unbound_observations: z.number().int().nonnegative(),
  unclassified_observations: z.number().int().nonnegative(),
  distinct_terms: z.number().int().nonnegative(),
});

export const DeFactoRuntimeObservationSummarySchema = z.object({
  window_days: z.number().int().min(1).max(365).nullable(),
  since: z.string().nullable(),
  until: z.string().nullable(),
  total_observations: z.number().int().nonnegative(),
  distinct_terms: z.number().int().nonnegative(),
  sources: DeFactoSourceCountsSchema,
  first_observed_at: z.string().nullable(),
  last_observed_at: z.string().nullable(),
  distinct_principals: DeFactoPrincipalBucketSchema,
  ontology_versions: z.array(DeFactoRuntimeOntologyAnalysisSchema),
});

export const DeFactoVocabularyAnalysisSchema = z.object({
  totals: DeFactoVocabularyTotalsSchema,
  candidates: z.array(DeFactoTermCandidateAnalysisSchema),
  ontology_versions: z.array(DeFactoOntologyAnalysisSchema),
  runtime_observations: DeFactoRuntimeObservationSummarySchema.optional(),
  filters: z
    .object({
      origin: z.enum(['draft_validation', 'runtime_observation', 'all']),
      since: z.string().nullable(),
      until: z.string().nullable(),
      window_days: z.number().int().min(1).max(365).nullable(),
    })
    .optional(),
});

export type DeFactoTermStatus = z.infer<typeof DeFactoTermStatusSchema>;
export type DeFactoTermDetails = z.infer<typeof DeFactoTermDetailsSchema>;
export type DeFactoVocabularyAnalysis = z.infer<typeof DeFactoVocabularyAnalysisSchema>;
