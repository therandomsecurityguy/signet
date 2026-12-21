import { z } from 'zod';

import { UsageSignalSchema } from './usage-schemas.js';

export const RegistryGetUsageSignalInputSchema = z
  .object({
    publication_urn: z.string().min(1).max(500).optional(),
    artifact_sha256: z
      .string()
      .regex(/^[0-9a-fA-F]{64}$/)
      .optional(),
  })
  .refine(
    (value) =>
      (value.publication_urn ? 1 : 0) + (value.artifact_sha256 ? 1 : 0) === 1,
    { message: 'Provide exactly one of publication_urn or artifact_sha256.' },
  );

export const RegistryGetUsageSignalOutputSchema = z.object({
  usage: UsageSignalSchema.nullable(),
});

export type RegistryGetUsageSignalInput = z.infer<
  typeof RegistryGetUsageSignalInputSchema
>;
export type RegistryGetUsageSignalOutput = z.infer<
  typeof RegistryGetUsageSignalOutputSchema
>;
