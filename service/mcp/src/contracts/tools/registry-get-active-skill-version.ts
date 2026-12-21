import { z } from 'zod';

import { EntityKeySchema, SkillVersionDetailsSchema } from './version-schemas.js';

export const RegistryGetActiveSkillVersionInputSchema = z.object({
  skill_key: EntityKeySchema,
});

export const RegistryGetActiveSkillVersionOutputSchema = SkillVersionDetailsSchema;

export type RegistryGetActiveSkillVersionInput = z.infer<
  typeof RegistryGetActiveSkillVersionInputSchema
>;
export type RegistryGetActiveSkillVersionOutput = z.infer<
  typeof RegistryGetActiveSkillVersionOutputSchema
>;
