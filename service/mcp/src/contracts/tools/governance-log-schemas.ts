import { z } from 'zod';

export const GovernanceLogLeafSchema = z.object({
  leaf_index: z.number().int().nonnegative(),
  leaf_hash: z.string(),
  event_artifact_urn: z.string().optional(),
});

export const GovernanceLogStateSchema = z.object({
  log_id: z.string(),
  tree_size: z.number().int().nonnegative(),
  root_hash: z.string().nullable(),
  updated_at: z.string().optional(),
  leaves: z.array(GovernanceLogLeafSchema),
});

export const GovernanceLogProofSchema = z.object({
  log_id: z.string(),
  leaf_index: z.number().int().nonnegative(),
  tree_size: z.number().int().nonnegative(),
  /** `hex:`-prefixed leaf hash used by the RFC 6962 proof format. */
  leaf_hash: z.string(),
  /** `hex:`-prefixed sibling hashes from leaf to root. */
  proof_hashes: z.array(z.string()),
  /** `hex:`-prefixed Merkle root the proof folds to. */
  root_hash: z.string(),
  event_artifact_urn: z.string().optional(),
});

export const GovernanceLogReplaySchema = z.object({
  log_id: z.string(),
  tree_size: z.number().int().nonnegative(),
  recorded_root_hash: z.string().nullable(),
  recomputed_root_hash: z.string().nullable(),
  consistent: z.boolean(),
});
