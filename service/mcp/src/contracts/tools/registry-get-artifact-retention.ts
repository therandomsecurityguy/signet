import { z } from 'zod';

import { RegistryGetArtifactInputSchema } from './registry-get-artifact.js';

const SHA256_PATTERN = /^[0-9a-f]{64}$/;

export const RegistryGetArtifactRetentionInputSchema = RegistryGetArtifactInputSchema;

export const RegistryArtifactObjectLockSchema = z.object({
  mode: z.enum(['GOVERNANCE', 'COMPLIANCE']).nullable(),
  retain_until: z.string().nullable(),
  legal_hold: z.boolean().nullable(),
});

export const RegistryGetArtifactRetentionOutputSchema = z.object({
  sha256: z.string().regex(SHA256_PATTERN),
  present: z.boolean(),
  object_lock: RegistryArtifactObjectLockSchema.nullable(),
  immutability_enforced: z.boolean(),
});

export type RegistryGetArtifactRetentionInput = z.infer<
  typeof RegistryGetArtifactRetentionInputSchema
>;
export type RegistryGetArtifactRetentionOutput = z.infer<
  typeof RegistryGetArtifactRetentionOutputSchema
>;
