import { z } from 'zod';

export const TransparencyWitnessPolicyInputSchema = z
  .object({
    required_quorum: z.number().int().min(1).max(1000),
    allowed_witness_ids: z.array(z.string().min(1).max(500)).max(200).optional(),
    allowed_witness_algorithms: z.array(z.string().min(1).max(100)).max(20).optional(),
    max_checkpoint_age_seconds: z.number().int().min(1).max(365 * 86_400).optional(),
  })
  .strict();

export const TransparencyWitnessPolicySchema = z.object({
  required_quorum: z.number().int().positive(),
  allowed_witness_ids: z.array(z.string()),
  allowed_witness_algorithms: z.array(z.string()),
  max_checkpoint_age_seconds: z.number().int().positive().nullable(),
});

export const TransparencyWitnessPolicyRecordSchema = z.object({
  policy_version: z.number().int().positive(),
  artifact_urn: z.string(),
  sha256: z.string(),
  log_id: z.string(),
  policy: TransparencyWitnessPolicySchema,
  created_by: z.string(),
  created_at: z.string(),
});

export const TransparencyWitnessPolicyEvaluationSchema = z.object({
  policy_version: z.number().int().positive(),
  policy_artifact_urn: z.string(),
  policy_sha256: z.string(),
  required_quorum: z.number().int().positive(),
  allowed_witness_ids: z.array(z.string()),
  allowed_witness_algorithms: z.array(z.string()),
  max_checkpoint_age_seconds: z.number().int().positive().nullable(),
  eligible_witness_ids: z.array(z.string()),
  eligible_witness_count: z.number().int().nonnegative(),
  checkpoint_age_seconds: z.number().int().nonnegative().nullable(),
  satisfied: z.boolean(),
  violations: z.array(z.string()),
});

export const CreateTransparencyWitnessPolicyInputSchema = z.object({
  expected_version: z.number().int().nonnegative().max(1_000_000),
  policy: TransparencyWitnessPolicyInputSchema,
});

export const CreateTransparencyWitnessPolicyOutputSchema = z.object({
  witness_policy: TransparencyWitnessPolicyRecordSchema,
  created: z.boolean(),
});

export const GetTransparencyWitnessPolicyOutputSchema = z.object({
  log_id: z.string(),
  current_policy: TransparencyWitnessPolicyRecordSchema.nullable(),
  history: z.array(TransparencyWitnessPolicyRecordSchema),
});
