import { z } from 'zod';

import {
  TufDelegatedRoleNameSchema,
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
  role_name: TufDelegatedRoleNameSchema.optional(),
}).refine(
  (input) => input.role_name === undefined || input.role === 'targets',
  { message: 'role_name requires role targets.' },
);

export const RegistryGetTufMetadataOutputSchema = z.object({
  details: TufMetadataDetailsSchema,
  document: TufDocumentSchema,
});

export type RegistryGetTufMetadataInput = z.infer<typeof RegistryGetTufMetadataInputSchema>;
export type RegistryGetTufMetadataOutput = z.infer<typeof RegistryGetTufMetadataOutputSchema>;
