import { z } from 'zod';

import { TransparencyWitnessPolicyEvaluationSchema } from './witness-policy.js';

export const CreateTransparencyCheckpointInputSchema = z.object({
  checkpoint_body: z.string().min(1).max(20_000).optional(),
  checkpoint_signature: z.string().min(1).max(20_000).optional(),
  signed_note: z.string().min(1).max(40_000).optional(),
  consistency_proof: z
    .object({
      previous_tree_size: z.number().int().positive(),
      previous_root_hash: z.string().min(1).max(2_000),
      proof_hashes: z.array(z.string().min(1).max(2_000)).max(10_000),
    })
    .optional(),
  witness_attestations: z
    .array(
      z.object({
        witness_id: z.string().min(1).max(500),
        signature: z.string().min(1).max(20_000),
      }),
    )
    .max(1000)
    .optional(),
  transparency_log_ref: z.string().min(1).max(1_000).optional(),
})
  .refine((value) => Boolean(value.signed_note || (value.checkpoint_body && value.checkpoint_signature)), {
    message: 'signed_note or checkpoint_body + checkpoint_signature is required',
  })
  .refine((value) => !(value.signed_note && (value.checkpoint_body || value.checkpoint_signature)), {
    message: 'signed_note cannot be combined with checkpoint_body or checkpoint_signature',
  });

export const TransparencyCheckpointChainEntrySchema = z.object({
  checkpoint_artifact_urn: z.string(),
  tree_size: z.number().int().nonnegative(),
  root_hash: z.string(),
  body_binding_verified: z.boolean(),
  checkpoint_signature_verified: z.boolean().nullable(),
});

export const TransparencyCheckpointChainLinkSchema = z.object({
  from_checkpoint_artifact_urn: z.string(),
  to_checkpoint_artifact_urn: z.string(),
  from_tree_size: z.number().int().nonnegative(),
  to_tree_size: z.number().int().nonnegative(),
  relation: z.enum(['same_tree_size', 'growth']),
  root_consistent: z.boolean(),
  consistency_proof_artifact_urn: z.string().optional(),
  consistency_proof_verified: z.boolean().nullable(),
  reason: z.string().optional(),
});

export const TransparencyCheckpointChainSchema = z.object({
  status: z.enum([
    'verified',
    'empty',
    'missing_checkpoint_key',
    'checkpoint_invalid',
    'consistency_failure',
  ]),
  verified: z.boolean(),
  total_checkpoints: z.number().int().nonnegative(),
  body_bindings_verified: z.boolean(),
  checkpoint_signatures_verified: z.boolean().nullable(),
  consistency_links_verified: z.boolean(),
  entries: z.array(TransparencyCheckpointChainEntrySchema),
  links: z.array(TransparencyCheckpointChainLinkSchema),
});

export const TransparencyObservationSourceProvenanceSchema = z.object({
  source_key: z.string(),
  observed_from_type: z.enum(['log', 'witness', 'distributor', 'peer']),
  observed_from_id: z.string(),
  observations: z.number().int().nonnegative(),
  distinct_roots: z.number().int().nonnegative(),
  tree_sizes: z.array(z.number()),
  min_tree_size: z.number(),
  max_tree_size: z.number(),
  latest_tree_size: z.number(),
  latest_root_hash: z.string(),
  latest_observed_at: z.string(),
  latest_observation_artifact_urn: z.string(),
  source_channels: z.array(z.string()),
  observer_ids: z.array(z.string()),
  observer_types: z.array(z.string()),
  max_relay_hop_count: z.number().optional(),
  conflicting_tree_sizes: z.array(z.number()),
  equivocation_detected: z.boolean(),
  regression_detected: z.boolean(),
});

export const TransparencySplitViewForensicsSchema = z.object({
  status: z.enum([
    'no_evidence',
    'consistent',
    'conflicting_roots',
    'source_regression',
    'disagreement_detected',
  ]),
  checkpoints: z.number().int().nonnegative(),
  observations: z.number().int().nonnegative(),
  evidence_sources: z.number().int().nonnegative(),
  observation_sources: z.number().int().nonnegative(),
  distinct_roots: z.number().int().nonnegative(),
  conflicting_tree_sizes: z.array(z.number()),
  conflicting_sources: z.array(z.string()),
  equivocating_sources: z.array(z.string()),
  regressing_sources: z.array(z.string()),
  witness_equivocation_ids: z.array(z.string()),
  disagreement_kinds: z.array(z.string()),
});

export const TransparencyLogVerificationSchema = z.object({
  transparency_log: z.object({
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
        occurred_at: z.string().optional(),
        append_only_verified: z.boolean().optional(),
        witness_quorum_satisfied: z.boolean().optional(),
        witness_quorum_required: z.number().optional(),
        valid_witness_attestation_count: z.number().optional(),
        valid_witness_count: z.number().optional(),
        note_format: z.enum(['raw_signed_note', 'normalized_checkpoint']).optional(),
        signature_count: z.number().optional(),
        signatures: z
          .array(
            z.object({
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
            }),
          )
          .optional(),
        signed_note: z.string().optional(),
        signed_note_signer: z.string().optional(),
        signed_note_key_hint: z.string().optional(),
      })
      .optional(),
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
  }),
  checkpoint_signature_valid: z.boolean(),
  checkpoint_consistency_verified: z.boolean(),
  trusted_checkpoint_key_resolved: z.boolean(),
  checkpoint_chain: TransparencyCheckpointChainSchema,
  witness_quorum_required: z.number(),
  witness_quorum_met: z.boolean(),
  witness_checks: z.array(
    z.object({
      witness_id: z.string(),
      trusted_witness_resolved: z.boolean(),
      trusted_key_resolved: z.boolean(),
      signature_valid: z.boolean(),
      note_cosignature_verified: z.boolean().optional(),
      verification_status: z.enum(['verified', 'missing_witness', 'missing_key', 'cryptographic_failure']),
    }),
  ),
  checkpoint_history: z.array(
    z.object({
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
      signatures: z
        .array(
          z.object({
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
          }),
        )
        .optional(),
    }),
  ),
  observations: z.array(
    z.object({
      observation_artifact_urn: z.string(),
      observed_from_type: z.enum(['log', 'witness', 'distributor', 'peer']),
      observed_from_id: z.string(),
      observed_at: z.string(),
      checkpoint_artifact_urn: z.string(),
      tree_size: z.number(),
      root_hash: z.string(),
      note_format: z.enum(['raw_signed_note', 'normalized_checkpoint']).optional(),
      parse_strategy: z.enum(['signed_note', 'checkpoint_body_signature']).optional(),
      payload_sha256: z.string().optional(),
      source_channel: z.string().optional(),
      observer_id: z.string().optional(),
      observer_type: z.string().optional(),
      relay_from_type: z.enum(['log', 'witness', 'distributor', 'peer']).optional(),
      relay_from_id: z.string().optional(),
      relay_hop_count: z.number().optional(),
      relayed_from_event_urn: z.string().optional(),
      source_checkpoint_occurred_at: z.string().optional(),
    }),
  ),
  observation_provenance: z.array(TransparencyObservationSourceProvenanceSchema),
  split_view: TransparencySplitViewForensicsSchema,
  disagreements: z.array(
    z.object({
      disagreement_id: z.string(),
      log_id: z.string(),
      kind: z.enum([
        'same_size_different_root',
        'inconsistent_chain',
        'witness_disagreement',
        'witness_equivocation',
        'checkpoint_regression',
        'quorum_drift',
      ]),
      left_checkpoint_artifact_urn: z.string(),
      right_checkpoint_artifact_urn: z.string(),
      reason: z.string(),
      occurred_at: z.string().optional(),
      tree_size: z.number().optional(),
      source_ids: z.array(z.string()).optional(),
    }),
  ),
  gossip_events: z.array(
    z.object({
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
    }),
  ),
  witness_policy: TransparencyWitnessPolicyEvaluationSchema.optional(),
  verification_status: z.enum([
    'verified',
    'log_revoked',
    'log_untrusted',
    'missing_checkpoint',
    'missing_checkpoint_key',
    'checkpoint_signature_invalid',
    'consistency_failure',
    'witness_quorum_unmet',
    'witness_policy_unmet',
  ]),
});
