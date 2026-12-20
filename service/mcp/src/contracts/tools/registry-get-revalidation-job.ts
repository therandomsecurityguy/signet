import { z } from 'zod';

import { RevalidationJobIdSchema, RevalidationJobSummarySchema } from './revalidation-schemas.js';

export const RegistryGetRevalidationJobInputSchema = z.object({
  job_id: RevalidationJobIdSchema,
});

export const RegistryGetRevalidationJobOutputSchema = z.object({
  revalidation_job: RevalidationJobSummarySchema,
});

export type RegistryGetRevalidationJobInput = z.infer<typeof RegistryGetRevalidationJobInputSchema>;
export type RegistryGetRevalidationJobOutput = z.infer<
  typeof RegistryGetRevalidationJobOutputSchema
>;
