import { z } from 'zod';

import {
  TimeAwareCommitFilterShape,
  TimeAwareSummarySchema,
} from './time-aware-schemas.js';

export const RegistryListRefsInputSchema = z.object({
  ...TimeAwareCommitFilterShape,
});

export const RegistryListRefsOutputSchema = z.object({
  refs: z.array(TimeAwareSummarySchema),
});

export type RegistryListRefsInput = z.infer<typeof RegistryListRefsInputSchema>;
export type RegistryListRefsOutput = z.infer<typeof RegistryListRefsOutputSchema>;
