import { z } from 'zod';

import { EntityKeySchema, SkillVersionDetailsSchema } from './version-schemas.js';

export const RegistryListSkillVersionsInputSchema = z.object({
  skill_key: EntityKeySchema,
});

export const RegistryListSkillVersionsOutputSchema = z.object({
  versions: z.array(SkillVersionDetailsSchema),
});

export type RegistryListSkillVersionsInput = z.infer<
  typeof RegistryListSkillVersionsInputSchema
>;
export type RegistryListSkillVersionsOutput = z.infer<
  typeof RegistryListSkillVersionsOutputSchema
>;
