import { z } from 'zod';

import { AdvisoryRecordSchema } from './advisory-schemas.js';

export const RegistryGetAdvisoryInputSchema = z.object({
  advisory_id: z.string().min(1).max(200),
});

export const RegistryGetAdvisoryOutputSchema = z.object({
  advisory: AdvisoryRecordSchema,
});

export type RegistryGetAdvisoryInput = z.infer<typeof RegistryGetAdvisoryInputSchema>;
export type RegistryGetAdvisoryOutput = z.infer<typeof RegistryGetAdvisoryOutputSchema>;
