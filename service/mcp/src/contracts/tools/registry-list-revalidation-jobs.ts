import { z } from 'zod';

import { RevalidationJobSummarySchema } from './revalidation-schemas.js';

export const RegistryListRevalidationJobsInputSchema = z.object({});

export const RegistryListRevalidationJobsOutputSchema = z.object({
  jobs: z.array(RevalidationJobSummarySchema),
});

export type RegistryListRevalidationJobsInput = z.infer<
  typeof RegistryListRevalidationJobsInputSchema
>;
export type RegistryListRevalidationJobsOutput = z.infer<
  typeof RegistryListRevalidationJobsOutputSchema
>;
