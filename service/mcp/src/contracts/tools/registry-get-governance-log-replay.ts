import { z } from 'zod';

import { GovernanceLogReplaySchema } from './governance-log-schemas.js';

export const RegistryGetGovernanceLogReplayInputSchema = z.object({});

export const RegistryGetGovernanceLogReplayOutputSchema = GovernanceLogReplaySchema;

export type RegistryGetGovernanceLogReplayInput = z.infer<
  typeof RegistryGetGovernanceLogReplayInputSchema
>;
export type RegistryGetGovernanceLogReplayOutput = z.infer<
  typeof RegistryGetGovernanceLogReplayOutputSchema
>;
