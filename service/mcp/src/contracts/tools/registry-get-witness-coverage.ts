import { z } from 'zod';

export const RegistryGetWitnessCoverageInputSchema = z.object({
  include_scoring: z.boolean().optional(),
});

export const RegistryGetWitnessLogCoverageSchema = z.object({
  log_id: z.string(),
  log_trust_status: z.string().optional(),
  checkpoints_witnessed: z.number().int().nonnegative(),
  last_witnessed_at: z.string().optional(),
});

export const RegistryGetWitnessScoringSchema = z.object({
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
    logs_attached: z.number().int().nonnegative(),
    logs_total: z.number().int().nonnegative(),
    logs_witnessed: z.number().int().nonnegative(),
    checkpoints_witnessed: z.number().int().nonnegative(),
    checkpoints_available: z.number().int().nonnegative(),
    last_witnessed_at: z.string().optional(),
    newest_checkpoint_at: z.string().optional(),
  }),
});

export const RegistryGetWitnessCoverageEntrySchema = z.object({
  witness_id: z.string(),
  trust_status: z.string().optional(),
  revoked_at: z.string().optional(),
  revoked_by: z.string().optional(),
  revoked_reason: z.string().optional(),
  logs: z.array(RegistryGetWitnessLogCoverageSchema),
  logs_witnessed: z.number().int().nonnegative(),
  checkpoints_witnessed: z.number().int().nonnegative(),
  last_witnessed_at: z.string().optional(),
  scoring: RegistryGetWitnessScoringSchema.optional(),
});

export const RegistryGetWitnessCoverageOutputSchema = z.object({
  totals: z.object({
    logs: z.number().int().nonnegative(),
    witnesses: z.number().int().nonnegative(),
    cross_log_witnesses: z.number().int().nonnegative(),
  }),
  witnesses: z.array(RegistryGetWitnessCoverageEntrySchema),
});

export type RegistryGetWitnessCoverageInput = z.infer<
  typeof RegistryGetWitnessCoverageInputSchema
>;
export type RegistryGetWitnessCoverageOutput = z.infer<
  typeof RegistryGetWitnessCoverageOutputSchema
>;
