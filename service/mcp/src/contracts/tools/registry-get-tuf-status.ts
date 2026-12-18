import { z } from 'zod';

import { TufRepositoryIdSchema, TufRepositoryStatusSchema } from './tuf-schemas.js';

export const RegistryGetTufStatusInputSchema = z.object({
  repository_id: TufRepositoryIdSchema,
});

export const RegistryGetTufStatusOutputSchema = TufRepositoryStatusSchema;

export type RegistryGetTufStatusInput = z.infer<typeof RegistryGetTufStatusInputSchema>;
export type RegistryGetTufStatusOutput = z.infer<typeof RegistryGetTufStatusOutputSchema>;
