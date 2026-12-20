import { z } from 'zod';

import { GovernanceLogProofSchema } from './governance-log-schemas.js';

export const RegistryGetGovernanceLogProofInputSchema = z.object({
  leaf_index: z.number().int().nonnegative(),
});

export const RegistryGetGovernanceLogProofOutputSchema = GovernanceLogProofSchema;

export type RegistryGetGovernanceLogProofInput = z.infer<
  typeof RegistryGetGovernanceLogProofInputSchema
>;
export type RegistryGetGovernanceLogProofOutput = z.infer<
  typeof RegistryGetGovernanceLogProofOutputSchema
>;
