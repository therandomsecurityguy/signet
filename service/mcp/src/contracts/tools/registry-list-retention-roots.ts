import { z } from 'zod';

import { TimeAwareSummarySchema } from './time-aware-schemas.js';

export const RegistryListRetentionRootsInputSchema = z.object({});

export const RegistryListRetentionRootsOutputSchema = z.object({
  retention_roots: z.array(TimeAwareSummarySchema),
});

export type RegistryListRetentionRootsInput = z.infer<
  typeof RegistryListRetentionRootsInputSchema
>;
export type RegistryListRetentionRootsOutput = z.infer<
  typeof RegistryListRetentionRootsOutputSchema
>;
