import { z } from 'zod';

import { PolicyPackageDetailsSchema } from './policy-package-schemas.js';

export const RegistryListPolicyPackagesInputSchema = z.object({});

export const RegistryListPolicyPackagesOutputSchema = z.object({
  policy_packages: z.array(PolicyPackageDetailsSchema),
});

export type RegistryListPolicyPackagesInput = z.infer<
  typeof RegistryListPolicyPackagesInputSchema
>;
export type RegistryListPolicyPackagesOutput = z.infer<
  typeof RegistryListPolicyPackagesOutputSchema
>;
