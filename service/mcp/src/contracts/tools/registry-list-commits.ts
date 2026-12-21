import { z } from 'zod';

import { TimeAwareSummarySchema, TimeAwareTemporalQueryShape } from './time-aware-schemas.js';

export const RegistryListCommitsInputSchema = z.object({
  ...TimeAwareTemporalQueryShape,
});

export const RegistryListCommitsOutputSchema = z.object({
  commits: z.array(TimeAwareSummarySchema),
});

export type RegistryListCommitsInput = z.infer<typeof RegistryListCommitsInputSchema>;
export type RegistryListCommitsOutput = z.infer<typeof RegistryListCommitsOutputSchema>;
