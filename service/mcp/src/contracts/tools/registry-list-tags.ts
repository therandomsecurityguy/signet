import { z } from 'zod';

import {
  TimeAwareCommitFilterShape,
  TimeAwareSummarySchema,
} from './time-aware-schemas.js';

export const RegistryListTagsInputSchema = z.object({
  ...TimeAwareCommitFilterShape,
});

export const RegistryListTagsOutputSchema = z.object({
  tags: z.array(TimeAwareSummarySchema),
});

export type RegistryListTagsInput = z.infer<typeof RegistryListTagsInputSchema>;
export type RegistryListTagsOutput = z.infer<typeof RegistryListTagsOutputSchema>;
