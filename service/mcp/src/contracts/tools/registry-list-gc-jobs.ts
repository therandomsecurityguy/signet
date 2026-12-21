import { z } from 'zod';

import { TimeAwareSummarySchema } from './time-aware-schemas.js';

export const RegistryListGcJobsInputSchema = z.object({});

export const RegistryListGcJobsOutputSchema = z.object({
  gc_jobs: z.array(TimeAwareSummarySchema),
});

export type RegistryListGcJobsInput = z.infer<typeof RegistryListGcJobsInputSchema>;
export type RegistryListGcJobsOutput = z.infer<typeof RegistryListGcJobsOutputSchema>;
