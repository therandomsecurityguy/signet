import { z } from 'zod';

export const GovernanceTransparencyMissingAnchorSchema = z.object({
  leaf_index: z.number().int().min(0),
  event_artifact_urn: z.string(),
});

export const GovernanceTransparencyRecordMismatchSchema = z.object({
  companion_leaf_index: z.number().int().min(0),
  companion_leaf_hash: z.string(),
  derived_leaf_hash: z.string(),
});

export const GovernanceTransparencyComparisonOutputSchema = z.object({
  log_id: z.string(),
  internal_tree_size: z.number().int().min(0),
  companion_tree_size: z.number().int().min(0),
  /** Internal events anchored by a companion record (same index + urn). */
  internal_events_anchored: z.number().int().min(0),
  missing_anchors: z.array(GovernanceTransparencyMissingAnchorSchema),
  missing_anchor_count: z.number().int().min(0),
  /** Companion entries whose claimed leaf hash equals the re-derived one. */
  companion_records_verified: z.number().int().min(0),
  companion_record_mismatches: z.array(GovernanceTransparencyRecordMismatchSchema),
  status: z.enum(['consistent', 'companion_empty', 'divergent']),
  compared_at: z.string(),
});

export type GovernanceTransparencyComparisonOutput = z.infer<
  typeof GovernanceTransparencyComparisonOutputSchema
>;
