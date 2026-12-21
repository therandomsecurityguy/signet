import { z } from 'zod';

import { AgentVersionDetailsSchema, EntityKeySchema } from './version-schemas.js';

export const RegistryGetActiveAgentVersionInputSchema = z.object({
  agent_key: EntityKeySchema,
});

export const RegistryGetActiveAgentVersionOutputSchema = AgentVersionDetailsSchema;

export type RegistryGetActiveAgentVersionInput = z.infer<
  typeof RegistryGetActiveAgentVersionInputSchema
>;
export type RegistryGetActiveAgentVersionOutput = z.infer<
  typeof RegistryGetActiveAgentVersionOutputSchema
>;
