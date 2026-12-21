import { z } from 'zod';

import { PublicationGateHintsSchema } from './gate-hints-schemas.js';

const EntityKeySchema = z
  .string()
  .min(1)
  .max(200)
  .regex(/^[A-Za-z0-9][A-Za-z0-9:._/-]*$/);

export const RegistryGetSkillGateHintsInputSchema = z.object({
  skill_key: EntityKeySchema,
  version: z.number().int().positive(),
});

export const RegistryGetSkillGateHintsOutputSchema = PublicationGateHintsSchema;

export type RegistryGetSkillGateHintsInput = z.infer<
  typeof RegistryGetSkillGateHintsInputSchema
>;
export type RegistryGetSkillGateHintsOutput = z.infer<
  typeof RegistryGetSkillGateHintsOutputSchema
>;
