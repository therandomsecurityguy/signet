import { z } from 'zod';

import {
  TransparencyLogIdSchema,
  TransparencyLogVerificationSchema,
} from './transparency-log-schemas.js';

export const RegistryGetTransparencyLogVerificationInputSchema = z.object({
  log_id: TransparencyLogIdSchema,
});

export const RegistryGetTransparencyLogVerificationOutputSchema =
  TransparencyLogVerificationSchema;

export type RegistryGetTransparencyLogVerificationInput = z.infer<
  typeof RegistryGetTransparencyLogVerificationInputSchema
>;
export type RegistryGetTransparencyLogVerificationOutput = z.infer<
  typeof RegistryGetTransparencyLogVerificationOutputSchema
>;
