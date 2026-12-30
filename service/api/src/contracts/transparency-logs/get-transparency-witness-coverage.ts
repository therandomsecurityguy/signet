import { z } from 'zod';

export const GetTransparencyWitnessCoverageInputSchema = z.object({
  include_scoring: z.enum(['true', 'false']).optional(),
});

export const TransparencyWitnessLogCoverageSchema = z.object({
  log_id: z.string(),
  log_trust_status: z.string().optional(),
  /** Checkpoints on this log the witness holds currently-trusted cryptographic evidence for. */
  checkpoints_witnessed: z.number().int().min(0),
  last_witnessed_at: z.string().optional(),
});

export const TransparencyWitnessScoringSchema = z.object({
  /** Advisory deterministic score (0..100, one decimal). Never read by gates. */
  score: z.number().min(0).max(100),
  components: z.object({
    breadth: z.number().min(0).max(1),
    participation: z.number().min(0).max(1),
    recency: z.number().min(0).max(1),
  }),
  weights: z.object({
    breadth: z.number().min(0).max(1),
    participation: z.number().min(0).max(1),
    recency: z.number().min(0).max(1),
  }),
  evidence: z.object({
    logs_attached: z.number().int().min(0),
    logs_total: z.number().int().min(0),
    logs_witnessed: z.number().int().min(0),
    checkpoints_witnessed: z.number().int().min(0),
    checkpoints_available: z.number().int().min(0),
    last_witnessed_at: z.string().optional(),
    newest_checkpoint_at: z.string().optional(),
  }),
});

export const TransparencyWitnessCoverageEntrySchema = z.object({
  witness_id: z.string(),
  trust_status: z.string().optional(),
  revoked_at: z.string().optional(),
  revoked_by: z.string().optional(),
  revoked_reason: z.string().optional(),
  logs: z.array(TransparencyWitnessLogCoverageSchema),
  /** Logs where this witness holds currently-trusted evidence for at least one checkpoint. */
  logs_witnessed: z.number().int().min(0),
  checkpoints_witnessed: z.number().int().min(0),
  last_witnessed_at: z.string().optional(),
  /** Present only when requested with include_scoring=true. */
  scoring: TransparencyWitnessScoringSchema.optional(),
});

export const GetTransparencyWitnessCoverageOutputSchema = z.object({
  totals: z.object({
    logs: z.number().int().min(0),
    witnesses: z.number().int().min(0),
    cross_log_witnesses: z.number().int().min(0),
  }),
  witnesses: z.array(TransparencyWitnessCoverageEntrySchema),
});

export type GetTransparencyWitnessCoverageInput = z.infer<
  typeof GetTransparencyWitnessCoverageInputSchema
>;
export type GetTransparencyWitnessCoverageOutput = z.infer<
  typeof GetTransparencyWitnessCoverageOutputSchema
>;
