import { z } from 'zod';

import { EntityKeySchema, SkillVersionDetailsSchema } from './version-schemas.js';

export const RegistryGetSkillVersionInputSchema = z.object({
  skill_key: EntityKeySchema,
  version: z.number().int().positive(),
});

export const RegistryGetSkillVersionOutputSchema = SkillVersionDetailsSchema;

export type RegistryGetSkillVersionInput = z.infer<
  typeof RegistryGetSkillVersionInputSchema
>;
export type RegistryGetSkillVersionOutput = z.infer<
  typeof RegistryGetSkillVersionOutputSchema
>;
