import { z } from 'zod';

import {
  DeFactoTermDetailsSchema,
  DeFactoTermStatusSchema,
} from './de-facto-term-schemas.js';

export const RegistryListDeFactoTermsInputSchema = z.object({
  status: DeFactoTermStatusSchema.optional(),
});

export const RegistryListDeFactoTermsOutputSchema = z.object({
  terms: z.array(DeFactoTermDetailsSchema),
});

export type RegistryListDeFactoTermsInput = z.infer<
  typeof RegistryListDeFactoTermsInputSchema
>;
export type RegistryListDeFactoTermsOutput = z.infer<
  typeof RegistryListDeFactoTermsOutputSchema
>;
