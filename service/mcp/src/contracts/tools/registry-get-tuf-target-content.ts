import { z } from 'zod';

import {
  Sha256Schema,
  TufDocumentSchema,
  TufRepositoryIdSchema,
  TufTargetPathSchema,
} from './tuf-schemas.js';

export const RegistryGetTufTargetContentInputSchema = z.object({
  repository_id: TufRepositoryIdSchema,
  target_path: TufTargetPathSchema,
});

export const RegistryGetTufTargetContentOutputSchema = z.object({
  repository_id: TufRepositoryIdSchema,
  target_path: TufTargetPathSchema,
  target_sha256: Sha256Schema,
  length: z.number().int().nonnegative(),
  document: TufDocumentSchema,
});

export type RegistryGetTufTargetContentInput = z.infer<
  typeof RegistryGetTufTargetContentInputSchema
>;
export type RegistryGetTufTargetContentOutput = z.infer<
  typeof RegistryGetTufTargetContentOutputSchema
>;
