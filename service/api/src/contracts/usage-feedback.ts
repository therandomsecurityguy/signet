import { z } from 'zod';

const FeedbackOutcomeSchema = z.enum(['success', 'partial', 'failure', 'blocked']);
const FeedbackEnvironmentSchema = z.enum(['production', 'staging', 'development', 'other']);
const FeedbackFailureCodeSchema = z.enum([
  'dependency_unavailable',
  'timeout',
  'policy_blocked',
  'invalid_artifact',
  'integration_error',
  'other',
]);

export const CreateUsageFeedbackInputSchema = z
  .object({
    /** Stable caller retry key, scoped to actor + publication. */
    report_id: z
      .string()
      .regex(/^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/),
    /** Exact immutable skill/agent version URN — never "active version". */
    publication_urn: z.string().min(1).max(500),
    outcome: FeedbackOutcomeSchema,
    occurred_at: z.string().min(1).max(100),
    environment: FeedbackEnvironmentSchema.optional(),
    /** Homogeneous invocations represented by this report; never consensus weight. */
    invocations: z.coerce.number().int().positive().max(1_000_000).optional(),
    failure_code: FeedbackFailureCodeSchema.optional(),
  })
  .strict()
  .refine((value) => !value.failure_code || value.outcome !== 'success', {
    message: 'failure_code is not valid for a success outcome.',
    path: ['failure_code'],
  });

export const UsageFeedbackRecordSchema = z.object({
  report_urn: z.string(),
  evidence_artifact_urn: z.string(),
  evidence_sha256: z.string().regex(/^[0-9a-f]{64}$/),
  report_id: z.string(),
  publication_urn: z.string(),
  outcome: FeedbackOutcomeSchema,
  environment: FeedbackEnvironmentSchema,
  invocations: z.number().int(),
  failure_code: FeedbackFailureCodeSchema.optional(),
  occurred_at: z.string(),
  received_at: z.string(),
  actor_type: z.string(),
});

export const CreateUsageFeedbackOutputSchema = z.object({
  usage_feedback: UsageFeedbackRecordSchema,
  created: z.boolean(),
});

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
  /** Buckets with fewer than three distinct reporters are suppressed. */
  environments: z.array(
    z.object({
      environment: FeedbackEnvironmentSchema,
      report_count: z.number().int().nonnegative(),
      distinct_reporters: z.number().int().nonnegative(),
    }),
  ),
  recertification: z.object({
    posture: z.enum(['none', 'monitor', 'review_recommended']),
    reasons: z.array(z.string()),
  }),
});

export const UsageFeedbackQuerySchema = z.object({
  publication_urn: z.string().min(1).max(500),
  window_days: z.coerce.number().int().refine((value) => value === 30 || value === 90, {
    message: 'window_days must be 30 or 90.',
  }).optional(),
});

export type CreateUsageFeedbackInput = z.infer<typeof CreateUsageFeedbackInputSchema>;
export type UsageFeedbackRecord = z.infer<typeof UsageFeedbackRecordSchema>;
export type UsageFeedbackSummary = z.infer<typeof UsageFeedbackSummarySchema>;
