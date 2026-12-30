import { z } from 'zod';

import { DeFactoVocabularyAnalysisSchema } from './de-facto-term-schemas.js';

export const RegistryGetDeFactoTermsAnalysisInputSchema = z.object({
  ontology_version: z.string().min(1).max(200).optional(),
  origin: z.enum(['draft_validation', 'runtime_observation', 'all']).optional(),
  since: z.string().min(1).max(100).optional(),
  until: z.string().min(1).max(100).optional(),
  window_days: z.number().int().min(1).max(365).optional(),
});

export const RegistryGetDeFactoTermsAnalysisOutputSchema =
  DeFactoVocabularyAnalysisSchema;

export type RegistryGetDeFactoTermsAnalysisInput = z.infer<
  typeof RegistryGetDeFactoTermsAnalysisInputSchema
>;
export type RegistryGetDeFactoTermsAnalysisOutput = z.infer<
  typeof RegistryGetDeFactoTermsAnalysisOutputSchema
>;
