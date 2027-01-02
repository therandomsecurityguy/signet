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

const TransparencyCheckpointNoteSignatureSchema = z.object({
  signature_index: z.number(),
  signature_role: z.enum(['checkpoint', 'cosignature']),
  signature: z.string(),
  signer: z.string().optional(),
  key_hint: z.string().optional(),
  raw_signature_line: z.string().optional(),
  verification: z
    .object({
      status: z.enum(['verified', 'unmatched', 'invalid', 'ambiguous']),
      witness_id: z.string().optional(),
    })
    .optional(),
});

const TransparencyGossipEventSchema = z.object({
  gossip_event_urn: z.string(),
  log_id: z.string(),
  from_witness_id: z.string(),
  to_witness_id: z.string(),
  checkpoint_artifact_urn: z.string(),
  occurred_at: z.string(),
  event_type: z.enum(['checkpoint_gossip']),
  note_format: z.enum(['raw_signed_note', 'normalized_checkpoint']).optional(),
  parse_strategy: z.enum(['signed_note', 'checkpoint_body_signature']).optional(),
  payload_sha256: z.string().optional(),
  source_channel: z.string().optional(),
  relayed_by_id: z.string().optional(),
  relay_hop_count: z.number().optional(),
  relayed_from_event_urn: z.string().optional(),
  source_checkpoint_occurred_at: z.string().optional(),
});

const TransparencyCheckpointHistorySchema = z.object({
  checkpoint_artifact_urn: z.string(),
  sha256: z.string().optional(),
  tree_size: z.number(),
  root_hash: z.string(),
  checkpoint_body: z.string(),
  checkpoint_signature: z.string(),
  checkpoint_signature_valid: z.boolean(),
  occurred_at: z.string().optional(),
  append_only_verified: z.boolean().optional(),
  witness_quorum_satisfied: z.boolean().optional(),
  witness_quorum_required: z.number().optional(),
  valid_witness_attestation_count: z.number().optional(),
  valid_witness_count: z.number().optional(),
  note_format: z.enum(['raw_signed_note', 'normalized_checkpoint']).optional(),
  signature_count: z.number().optional(),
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
  current_checkpoint: TransparencyCheckpointHistorySchema.extend({
    signatures: z.array(TransparencyCheckpointNoteSignatureSchema).optional(),
    signed_note: z.string().optional(),
    signed_note_signer: z.string().optional(),
    signed_note_key_hint: z.string().optional(),
  }).optional(),
  checkpoints: z.array(TransparencyCheckpointHistorySchema),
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
  gossip_events: z.array(TransparencyGossipEventSchema),
  witness_policy: TransparencyWitnessPolicyRecordRefSchema,
});
