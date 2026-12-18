import { z } from 'zod';

import {
  TufDocumentSchema,
  TufMetadataDetailsSchema,
  TufRepositoryIdSchema,
  TufRoleSchema,
  TufVersionSchema,
} from './tuf-schemas.js';

export const RegistryGetTufMetadataInputSchema = z.object({
  repository_id: TufRepositoryIdSchema,
  role: TufRoleSchema,
  version: TufVersionSchema.optional(),
});

export const RegistryGetTufMetadataOutputSchema = z.object({
  details: TufMetadataDetailsSchema,
  document: TufDocumentSchema,
});

export type RegistryGetTufMetadataInput = z.infer<typeof RegistryGetTufMetadataInputSchema>;
export type RegistryGetTufMetadataOutput = z.infer<typeof RegistryGetTufMetadataOutputSchema>;
