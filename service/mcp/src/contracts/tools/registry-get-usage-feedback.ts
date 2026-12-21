import { z } from 'zod';

import { UsageFeedbackSummarySchema } from './usage-schemas.js';

export const RegistryGetUsageFeedbackInputSchema = z.object({
  publication_urn: z.string().min(1).max(500),
  window_days: z.union([z.literal(30), z.literal(90)]).optional(),
});

export const RegistryGetUsageFeedbackOutputSchema = UsageFeedbackSummarySchema;

export type RegistryGetUsageFeedbackInput = z.infer<
  typeof RegistryGetUsageFeedbackInputSchema
>;
export type RegistryGetUsageFeedbackOutput = z.infer<
  typeof RegistryGetUsageFeedbackOutputSchema
>;
