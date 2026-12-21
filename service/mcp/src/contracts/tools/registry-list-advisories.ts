import { z } from 'zod';

import { AdvisoryRecordSchema } from './advisory-schemas.js';

export const RegistryListAdvisoriesInputSchema = z.object({
  limit: z.number().int().positive().optional(),
  offset: z.number().int().nonnegative().optional(),
});

export const RegistryListAdvisoriesOutputSchema = z.object({
  advisories: z.array(AdvisoryRecordSchema),
});

export type RegistryListAdvisoriesInput = z.infer<typeof RegistryListAdvisoriesInputSchema>;
export type RegistryListAdvisoriesOutput = z.infer<typeof RegistryListAdvisoriesOutputSchema>;
