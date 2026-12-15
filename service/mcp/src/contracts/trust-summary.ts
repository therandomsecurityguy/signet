import { z } from 'zod';

// Advisory consumer-reported reliability summary. Pseudonymous aggregate
// evidence only: no actor ids, notes, or actor list. Never a trust verdict.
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
  environments: z.array(z.object({
    environment: z.enum(['production', 'staging', 'development', 'other']),
    report_count: z.number().int().nonnegative(),
    distinct_reporters: z.number().int().nonnegative(),
  })),
  recertification: z.object({
    posture: z.enum(['none', 'monitor', 'review_recommended']),
    reasons: z.array(z.string()),
  }),
});

// MCP trust summary (build plan 2.2c). Mirror of the registry port type:
// derived state for the version a consumer is about to load.
export const TrustSummarySchema = z.object({
  publication_urn: z.string(),
  /** Newest verification moment (freshness basis); null when never verified. */
  verified_at: z.string().nullable(),
  revoked: z.boolean(),
  /** A trusted (published/certified) version newer than this one exists. */
  newer_available: z.boolean(),
  /** Certification expiry; null when the certification carries none. */
  expires_at: z.string().nullable(),
  /** Highest trusted version seen (evidence for newer_available). */
  latest_trusted_version: z.number().int().nullable(),
  /** Aggregate loads recorded for this version (build plan 3.1); null = none. */
  load_count: z.number().int().nullable(),
  last_loaded_at: z.string().nullable(),
  /** Advisory consumer feedback; absent when no reports exist. */
  usage_feedback: UsageFeedbackSummarySchema.optional(),
});

export type TrustSummary = z.infer<typeof TrustSummarySchema>;
