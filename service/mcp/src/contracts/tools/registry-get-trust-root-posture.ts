import { z } from 'zod';

export const RegistryGetTrustRootPostureInputSchema = z.object({
  expiring_within_days: z.number().int().min(1).max(365).optional(),
});

export const RegistryGetTrustRootPostureRotationEvidenceSchema = z.object({
  artifact_urn: z.string(),
  sha256: z.string(),
  rotated_at: z.string(),
});

export const RegistryGetTrustRootPostureKeySchema = z.object({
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
  rotation_evidence: z.array(RegistryGetTrustRootPostureRotationEvidenceSchema),
});

export const RegistryGetTrustRootPostureAttentionSchema = z.object({
  key_ref: z.string(),
  reason: z.enum(['expiring_soon', 'expired', 'superseded_without_successor', 'revoked']),
  detail: z.string(),
});

export const RegistryGetTrustRootPostureOutputSchema = z.object({
  evaluated_at: z.string(),
  expiring_within_days: z.number(),
  keys: z.array(RegistryGetTrustRootPostureKeySchema),
  attention: z.array(RegistryGetTrustRootPostureAttentionSchema),
});

export type RegistryGetTrustRootPostureInput = z.infer<
  typeof RegistryGetTrustRootPostureInputSchema
>;
export type RegistryGetTrustRootPostureOutput = z.infer<
  typeof RegistryGetTrustRootPostureOutputSchema
>;
