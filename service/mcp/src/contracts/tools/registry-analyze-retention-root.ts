import { z } from 'zod';

import {
  TimeAwareIdSchema,
  TimeAwareRetentionRootAnalysisSchema,
  TimeAwareTemporalQueryShape,
} from './time-aware-schemas.js';

export const RegistryAnalyzeRetentionRootInputSchema = z.object({
  root_id: TimeAwareIdSchema,
  ...TimeAwareTemporalQueryShape,
});

export const RegistryAnalyzeRetentionRootOutputSchema =
  TimeAwareRetentionRootAnalysisSchema;

export type RegistryAnalyzeRetentionRootInput = z.infer<
  typeof RegistryAnalyzeRetentionRootInputSchema
>;
export type RegistryAnalyzeRetentionRootOutput = z.infer<
  typeof RegistryAnalyzeRetentionRootOutputSchema
>;
