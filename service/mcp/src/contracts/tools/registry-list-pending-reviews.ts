import { z } from 'zod';

import { PendingReviewItemSchema } from './review-schemas.js';

export const RegistryListPendingReviewsInputSchema = z.object({});

export const RegistryListPendingReviewsOutputSchema = z.object({
  pending: z.array(PendingReviewItemSchema),
});

export type RegistryListPendingReviewsInput = z.infer<
  typeof RegistryListPendingReviewsInputSchema
>;
export type RegistryListPendingReviewsOutput = z.infer<
  typeof RegistryListPendingReviewsOutputSchema
>;
