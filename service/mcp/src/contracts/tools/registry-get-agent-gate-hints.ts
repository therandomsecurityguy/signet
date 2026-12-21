import { z } from 'zod';

import { PublicationGateHintsSchema } from './gate-hints-schemas.js';

const EntityKeySchema = z
  .string()
  .min(1)
  .max(200)
  .regex(/^[A-Za-z0-9][A-Za-z0-9:._/-]*$/);

export const RegistryGetAgentGateHintsInputSchema = z.object({
  agent_key: EntityKeySchema,
  version: z.number().int().positive(),
});

export const RegistryGetAgentGateHintsOutputSchema = PublicationGateHintsSchema;

export type RegistryGetAgentGateHintsInput = z.infer<
  typeof RegistryGetAgentGateHintsInputSchema
>;
export type RegistryGetAgentGateHintsOutput = z.infer<
  typeof RegistryGetAgentGateHintsOutputSchema
>;
