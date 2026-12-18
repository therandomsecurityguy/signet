import { z } from 'zod';

import {
  TufRepositoryIdSchema,
  TufTargetPathSchema,
  TufTargetVerificationSchema,
} from './tuf-schemas.js';

export const RegistryVerifyTufTargetInputSchema = z.object({
  repository_id: TufRepositoryIdSchema,
  target_path: TufTargetPathSchema,
});

export const RegistryVerifyTufTargetOutputSchema = TufTargetVerificationSchema;

export type RegistryVerifyTufTargetInput = z.infer<typeof RegistryVerifyTufTargetInputSchema>;
export type RegistryVerifyTufTargetOutput = z.infer<typeof RegistryVerifyTufTargetOutputSchema>;
