import { z } from 'zod';

export const UsageSignalSchema = z.object({
  kind: z.enum(['version', 'artifact']),
  publication_urn: z.string().optional(),
  artifact_sha256: z.string().optional(),
  load_count: z.number().int(),
  artifact_fetch_count: z.number().int(),
  verify_count: z.number().int(),
  verify_failure_count: z.number().int(),
  last_loaded_at: z.string().nullable(),
  last_fetched_at: z.string().nullable(),
  last_verified_at: z.string().nullable(),
  last_verify_failed_at: z.string().nullable(),
  updated_at: z.string(),
});

export const UsageFeedbackEnvironmentSchema = z.enum([
  'production',
  'staging',
  'development',
  'other',
]);

export const UsageFeedbackSummarySchema = z.object({
  publication_urn: z.string(),
  evaluated_at: z.string(),
  window_days: z.union([z.literal(30), z.literal(90)]),
  advisory: z.literal(true),
  affects_trust_ranking: z.literal(false),
  report_count: z.number().int().nonnegative(),
  distinct_reporters: z.number().int().nonnegative(),
  invocations: z.number().int().nonnegative(),
  outcomes: z.object({
    success: z.number().int().nonnegative(),
    partial: z.number().int().nonnegative(),
    failure: z.number().int().nonnegative(),
    blocked: z.number().int().nonnegative(),
  }),
  adverse_report_count: z.number().int().nonnegative(),
  distinct_adverse_reporters: z.number().int().nonnegative(),
  last_reported_at: z.string().nullable(),
  last_adverse_at: z.string().nullable(),
  environments: z.array(
    z.object({
      environment: UsageFeedbackEnvironmentSchema,
      report_count: z.number().int().nonnegative(),
      distinct_reporters: z.number().int().nonnegative(),
    }),
  ),
  recertification: z.object({
    posture: z.enum(['none', 'monitor', 'review_recommended']),
    reasons: z.array(z.string()),
  }),
});

export type UsageSignal = z.infer<typeof UsageSignalSchema>;
export type UsageFeedbackSummary = z.infer<typeof UsageFeedbackSummarySchema>;
