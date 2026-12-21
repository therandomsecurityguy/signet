import { z } from 'zod';

import { AgentVersionDetailsSchema, EntityKeySchema } from './version-schemas.js';

export const RegistryListAgentVersionsInputSchema = z.object({
  agent_key: EntityKeySchema,
});

export const RegistryListAgentVersionsOutputSchema = z.object({
  versions: z.array(AgentVersionDetailsSchema),
});

export type RegistryListAgentVersionsInput = z.infer<
  typeof RegistryListAgentVersionsInputSchema
>;
export type RegistryListAgentVersionsOutput = z.infer<
  typeof RegistryListAgentVersionsOutputSchema
>;
