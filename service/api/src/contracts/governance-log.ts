import { z } from 'zod';

export const GovernanceLogLeafSchema = z.object({
  leaf_index: z.number().int().min(0),
  leaf_hash: z.string(),
  event_artifact_urn: z.string().optional(),
});

export const GovernanceLogStateOutputSchema = z.object({
  log_id: z.string(),
  tree_size: z.number().int().min(0),
  /** Bare 64-hex Merkle root, or null for an empty log. */
  root_hash: z.string().nullable(),
  updated_at: z.string().optional(),
  leaves: z.array(GovernanceLogLeafSchema),
});

export const GovernanceLogProofOutputSchema = z.object({
  log_id: z.string(),
  leaf_index: z.number().int().min(0),
  tree_size: z.number().int().min(0),
  /** `hex:`-prefixed leaf hash used by the RFC 6962 proof format. */
  leaf_hash: z.string(),
  /** `hex:`-prefixed sibling hashes from leaf to root. */
  proof_hashes: z.array(z.string()),
  /** `hex:`-prefixed Merkle root the proof folds to. */
  root_hash: z.string(),
  event_artifact_urn: z.string().optional(),
});

export const GovernanceLogReplayOutputSchema = z.object({
  log_id: z.string(),
  tree_size: z.number().int().min(0),
  recorded_root_hash: z.string().nullable(),
  recomputed_root_hash: z.string().nullable(),
  consistent: z.boolean(),
});

export type GovernanceLogStateOutput = z.infer<typeof GovernanceLogStateOutputSchema>;
export type GovernanceLogProofOutput = z.infer<typeof GovernanceLogProofOutputSchema>;
export type GovernanceLogReplayOutput = z.infer<typeof GovernanceLogReplayOutputSchema>;
