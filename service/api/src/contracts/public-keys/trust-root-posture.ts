import { z } from 'zod';

export const TrustRootPostureInputSchema = z.object({
  expiring_within_days: z.coerce.number().int().min(1).max(365).optional(),
});

export const TrustRootPostureOutputSchema = z.object({
  evaluated_at: z.string(),
  expiring_within_days: z.number(),
  keys: z.array(
    z.object({
      key_ref: z.string(),
      key_urn: z.string(),
      algorithm: z.string(),
      trust_status: z.string(),
      owner: z.string().optional(),
      valid_from: z.string().optional(),
      valid_to: z.string().optional(),
      days_until_expiry: z.number().nullable(),
      supersedes_key_ref: z.string().optional(),
      superseded_by_key_ref: z.string().optional(),
      superseded_at: z.string().optional(),
      revoked_at: z.string().optional(),
      rotation_evidence: z.array(
        z.object({
          artifact_urn: z.string(),
          sha256: z.string(),
          rotated_at: z.string(),
        }),
      ),
    }),
  ),
  attention: z.array(
    z.object({
      key_ref: z.string(),
      reason: z.enum(['expiring_soon', 'expired', 'superseded_without_successor', 'revoked']),
      detail: z.string(),
    }),
  ),
});

export type TrustRootPostureOutput = z.infer<typeof TrustRootPostureOutputSchema>;