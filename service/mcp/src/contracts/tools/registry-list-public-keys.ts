import { z } from 'zod';

import { TrustedPublicKeySummarySchema } from './public-key-schemas.js';

export const RegistryListPublicKeysInputSchema = z.object({
  limit: z.number().int().min(1).max(500).optional(),
  offset: z.number().int().nonnegative().optional(),
});

export const RegistryListPublicKeysOutputSchema = z.object({
  public_keys: z.array(TrustedPublicKeySummarySchema),
});

export type RegistryListPublicKeysInput = z.infer<
  typeof RegistryListPublicKeysInputSchema
>;
export type RegistryListPublicKeysOutput = z.infer<
  typeof RegistryListPublicKeysOutputSchema
>;
