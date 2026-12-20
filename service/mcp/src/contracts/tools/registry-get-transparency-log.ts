import { z } from 'zod';

import { TransparencyLogDetailsSchema, TransparencyLogIdSchema } from './transparency-log-schemas.js';

export const RegistryGetTransparencyLogInputSchema = z.object({
  log_id: TransparencyLogIdSchema,
});

export const RegistryGetTransparencyLogOutputSchema = TransparencyLogDetailsSchema;

export type RegistryGetTransparencyLogInput = z.infer<
  typeof RegistryGetTransparencyLogInputSchema
>;
export type RegistryGetTransparencyLogOutput = z.infer<
  typeof RegistryGetTransparencyLogOutputSchema
>;
