import { z } from 'zod';

import { PolicyPackageDetailsSchema } from './policy-package-schemas.js';

export const RegistryGetPolicyPackageInputSchema = z.object({
  policy_version: z.string().min(1).max(200),
});

export const RegistryGetPolicyPackageOutputSchema = PolicyPackageDetailsSchema;

export type RegistryGetPolicyPackageInput = z.infer<
  typeof RegistryGetPolicyPackageInputSchema
>;
export type RegistryGetPolicyPackageOutput = z.infer<
  typeof RegistryGetPolicyPackageOutputSchema
>;
