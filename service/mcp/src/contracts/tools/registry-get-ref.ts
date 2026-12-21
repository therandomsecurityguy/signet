import { z } from 'zod';

import { TimeAwareIdSchema, TimeAwareRefDetailsSchema } from './time-aware-schemas.js';

export const RegistryGetRefInputSchema = z.object({
  ref_name: TimeAwareIdSchema,
});

export const RegistryGetRefOutputSchema = TimeAwareRefDetailsSchema;

export type RegistryGetRefInput = z.infer<typeof RegistryGetRefInputSchema>;
export type RegistryGetRefOutput = z.infer<typeof RegistryGetRefOutputSchema>;
