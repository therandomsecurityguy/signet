import { z } from 'zod';

import { TrustedPublicKeyDetailsSchema } from './public-key-schemas.js';

export const RegistryGetPublicKeyInputSchema = z.object({
  key_ref: z.string().min(1).max(500),
});

export const RegistryGetPublicKeyOutputSchema = TrustedPublicKeyDetailsSchema;

export type RegistryGetPublicKeyInput = z.infer<
  typeof RegistryGetPublicKeyInputSchema
>;
export type RegistryGetPublicKeyOutput = z.infer<
  typeof RegistryGetPublicKeyOutputSchema
>;
