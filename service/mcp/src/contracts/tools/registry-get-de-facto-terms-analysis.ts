import { z } from 'zod';

import { DeFactoVocabularyAnalysisSchema } from './de-facto-term-schemas.js';

export const RegistryGetDeFactoTermsAnalysisInputSchema = z.object({
  ontology_version: z.string().min(1).max(200).optional(),
});

export const RegistryGetDeFactoTermsAnalysisOutputSchema =
  DeFactoVocabularyAnalysisSchema;

export type RegistryGetDeFactoTermsAnalysisInput = z.infer<
  typeof RegistryGetDeFactoTermsAnalysisInputSchema
>;
export type RegistryGetDeFactoTermsAnalysisOutput = z.infer<
  typeof RegistryGetDeFactoTermsAnalysisOutputSchema
>;
