import { z } from 'zod';

import { GovernanceLogStateSchema } from './governance-log-schemas.js';

export const RegistryGetGovernanceLogInputSchema = z.object({});

export const RegistryGetGovernanceLogOutputSchema = GovernanceLogStateSchema;

export type RegistryGetGovernanceLogInput = z.infer<typeof RegistryGetGovernanceLogInputSchema>;
export type RegistryGetGovernanceLogOutput = z.infer<typeof RegistryGetGovernanceLogOutputSchema>;
