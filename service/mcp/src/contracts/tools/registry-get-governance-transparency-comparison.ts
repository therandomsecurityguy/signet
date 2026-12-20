import { z } from 'zod';

export const RegistryGetGovernanceTransparencyComparisonInputSchema = z.object({});

export const RegistryGovernanceTransparencyMissingAnchorSchema = z.object({
  leaf_index: z.number().int().nonnegative(),
  event_artifact_urn: z.string(),
});

export const RegistryGovernanceTransparencyRecordMismatchSchema = z.object({
  companion_leaf_index: z.number().int().nonnegative(),
  companion_leaf_hash: z.string(),
  derived_leaf_hash: z.string(),
});

export const RegistryGetGovernanceTransparencyComparisonOutputSchema = z.object({
  log_id: z.string(),
  internal_tree_size: z.number().int().nonnegative(),
  companion_tree_size: z.number().int().nonnegative(),
  /** Internal events anchored by a companion record (same index + urn). */
  internal_events_anchored: z.number().int().nonnegative(),
  missing_anchors: z.array(RegistryGovernanceTransparencyMissingAnchorSchema),
  missing_anchor_count: z.number().int().nonnegative(),
  /** Companion entries whose claimed leaf hash equals the re-derived one. */
  companion_records_verified: z.number().int().nonnegative(),
  companion_record_mismatches: z.array(RegistryGovernanceTransparencyRecordMismatchSchema),
  status: z.enum(['consistent', 'companion_empty', 'divergent']),
  compared_at: z.string(),
});

export type RegistryGetGovernanceTransparencyComparisonInput = z.infer<
  typeof RegistryGetGovernanceTransparencyComparisonInputSchema
>;
export type RegistryGetGovernanceTransparencyComparisonOutput = z.infer<
  typeof RegistryGetGovernanceTransparencyComparisonOutputSchema
>;
