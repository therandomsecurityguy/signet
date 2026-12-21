import { z } from 'zod';

import {
  TimeAwareCommitDetailsSchema,
  TimeAwareIdSchema,
  TimeAwareTemporalQueryShape,
} from './time-aware-schemas.js';

export const RegistryGetCommitInputSchema = z.object({
  commit_id: TimeAwareIdSchema,
  ...TimeAwareTemporalQueryShape,
});

export const RegistryGetCommitOutputSchema = TimeAwareCommitDetailsSchema;

export type RegistryGetCommitInput = z.infer<typeof RegistryGetCommitInputSchema>;
export type RegistryGetCommitOutput = z.infer<typeof RegistryGetCommitOutputSchema>;
