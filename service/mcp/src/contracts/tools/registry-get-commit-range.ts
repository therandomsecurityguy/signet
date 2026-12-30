import { z } from 'zod';

import {
  TimeAwareCommitRangeSchema,
  TimeAwareIdSchema,
  TimeAwareTemporalQueryShape,
} from './time-aware-schemas.js';

export const RegistryGetCommitRangeInputSchema = z.object({
  commit_id: TimeAwareIdSchema,
  base_commit_id: TimeAwareIdSchema,
  max_depth: z.number().int().min(1).max(25).optional(),
  max_nodes: z.number().int().min(1).max(500).optional(),
  ...TimeAwareTemporalQueryShape,
});

export const RegistryGetCommitRangeOutputSchema = TimeAwareCommitRangeSchema;

export type RegistryGetCommitRangeInput = z.infer<typeof RegistryGetCommitRangeInputSchema>;
export type RegistryGetCommitRangeOutput = z.infer<typeof RegistryGetCommitRangeOutputSchema>;
