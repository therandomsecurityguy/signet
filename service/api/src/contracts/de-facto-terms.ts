import { z } from 'zod';

export const DeFactoTermStatusSchema = z.enum(['candidate', 'promoted', 'rejected']);

export const DeFactoTermDetailsSchema = z.object({
  urn: z.string(),
  term: z.string(),
  status: DeFactoTermStatusSchema,
  first_seen_at: z.string(),
  last_seen_at: z.string(),
  seen_count: z.number().int().nonnegative(),
  example_publication_urns: z.array(z.string()),
  reviewed_by: z.string().optional(),
  reviewed_at: z.string().optional(),
  promoted_into_ontology_version: z.string().optional(),
});

export const ListDeFactoTermsQuerySchema = z.object({
  status: DeFactoTermStatusSchema.optional(),
});

export const ListDeFactoTermsOutputSchema = z.object({
  terms: z.array(DeFactoTermDetailsSchema),
});

export const AnalyzeDeFactoTermsQuerySchema = z.object({
  ontology_version: z.string().min(1).max(200).optional(),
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

export const DeFactoTermCandidateAnalysisSchema = z.object({
  term: z.string(),
  occurrences: z.number().int().nonnegative(),
  bound_in: z.array(z.string()),
  unbound_in: z.array(z.string()),
  example_version_urns: z.array(z.string()),
});

export const DeFactoOntologyAnalysisSchema = z.object({
  ontology_version: z.string(),
  versions_analyzed: z.number().int().nonnegative(),
  claims_total: z.number().int().nonnegative(),
  distinct_claims: z.number().int().nonnegative(),
  unbound_claims: z.number().int().nonnegative(),
  unbound_terms: z.array(z.string()),
});

export const DeFactoVocabularyAnalysisSchema = z.object({
  totals: DeFactoVocabularyTotalsSchema,
  candidates: z.array(DeFactoTermCandidateAnalysisSchema),
  ontology_versions: z.array(DeFactoOntologyAnalysisSchema),
});

export type DeFactoTermStatus = z.infer<typeof DeFactoTermStatusSchema>;
export type DeFactoTermDetails = z.infer<typeof DeFactoTermDetailsSchema>;
export type ListDeFactoTermsQuery = z.infer<typeof ListDeFactoTermsQuerySchema>;
export type ListDeFactoTermsOutput = z.infer<typeof ListDeFactoTermsOutputSchema>;
export type AnalyzeDeFactoTermsQuery = z.infer<typeof AnalyzeDeFactoTermsQuerySchema>;
export type DeFactoVocabularyAnalysis = z.infer<typeof DeFactoVocabularyAnalysisSchema>;
