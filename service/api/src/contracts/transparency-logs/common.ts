import { z } from 'zod';

import { TransparencyWitnessPolicyRecordSchema } from './witness-policy.js';

const TransparencyWitnessPolicyRecordRefSchema = TransparencyWitnessPolicyRecordSchema.optional();

export const TransparencyLogSummarySchema = z.object({
  log_urn: z.string(),
  log_id: z.string(),
  origin: z.string(),
  checkpoint_key_ref: z.string(),
  trust_status: z.string().optional(),
  revoked_at: z.string().optional(),
  revoked_by: z.string().optional(),
  revoked_reason: z.string().optional(),
});

export const TransparencyLogDetailsSchema = z.object({
  transparency_log: z.object({
    urn: z.string(),
    properties: z.record(z.string(), z.unknown()),
  }),
  checkpoint_key: z
    .object({
      key_urn: z.string(),
      key_ref: z.string(),
    })
    .optional(),
  current_checkpoint: z
    .object({
      checkpoint_artifact_urn: z.string(),
      sha256: z.string().optional(),
      tree_size: z.number(),
      root_hash: z.string(),
      checkpoint_body: z.string(),
      checkpoint_signature: z.string(),
      checkpoint_signature_valid: z.boolean(),
      append_only_verified: z.boolean().optional(),
      witness_quorum_satisfied: z.boolean().optional(),
      note_format: z.enum(['raw_signed_note', 'normalized_checkpoint']).optional(),
      signature_count: z.number().optional(),
      signed_note: z.string().optional(),
      signed_note_signer: z.string().optional(),
      signed_note_key_hint: z.string().optional(),
    })
    .optional(),
  checkpoints: z.array(
    z.object({
      checkpoint_artifact_urn: z.string(),
      sha256: z.string().optional(),
      tree_size: z.number(),
      root_hash: z.string(),
      checkpoint_body: z.string(),
      checkpoint_signature: z.string(),
      checkpoint_signature_valid: z.boolean(),
      append_only_verified: z.boolean().optional(),
      witness_quorum_satisfied: z.boolean().optional(),
      note_format: z.enum(['raw_signed_note', 'normalized_checkpoint']).optional(),
      signature_count: z.number().optional(),
      signed_note: z.string().optional(),
      signed_note_signer: z.string().optional(),
      signed_note_key_hint: z.string().optional(),
    }),
  ),
  witnesses: z.array(
    z.object({
      witness_urn: z.string(),
      witness_id: z.string(),
      key_ref: z.string(),
      trust_status: z.string().optional(),
      revoked_at: z.string().optional(),
      revoked_by: z.string().optional(),
      revoked_reason: z.string().optional(),
    }),
  ),
  witness_policy: TransparencyWitnessPolicyRecordRefSchema,
});
