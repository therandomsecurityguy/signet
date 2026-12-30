import { z } from 'zod';

import { FreshnessSchema } from './freshness.js';

// Recertification queue + revalidation jobs (build plan 2.1). The queue is
// derived on read from version freshness; jobs are durable records of a
// bounded, non-destructive revalidation run.

export const RecertificationStateSchema = z.enum(['due', 'approaching']);

export const RecertificationQueueItemSchema = z.object({
  publication_urn: z.string(),
  entity_type: z.enum(['SKILL_VERSION', 'AGENT_VERSION']),
  logical_key: z.string(),
  version: z.number().int(),
  lifecycle_status: z.string(),
  freshness: FreshnessSchema,
  last_revalidated_at: z.string().nullable(),
  revalidation_status: z.string().nullable(),
  recertification_state: RecertificationStateSchema,
  /** Freshness reasons plus `revalidation_failed` when the last run failed. */
  reasons: z.array(z.string()),
  /** Aggregate loads recorded for this version (build plan 3.1); 0 = none. */
  usage_loads: z.number().int(),
  last_loaded_at: z.string().nullable(),
  /** Advisory feedback evidence only; never influences membership/order. */
  usage_feedback_posture: z.enum(['none', 'monitor', 'review_recommended']).optional(),
  distinct_adverse_reporters_30d: z.number().int().nonnegative().optional(),
  last_adverse_at: z.string().nullable().optional(),
});

export const RecertificationQueueOutputSchema = z.object({
  items: z.array(RecertificationQueueItemSchema),
  total: z.number().int(),
  due_count: z.number().int(),
  approaching_count: z.number().int(),
});

export const RevalidationJobModeSchema = z.enum(['revalidate', 'recertify']);

export const RevalidationJobScopeSchema = z.enum([
  'due',
  'approaching',
  'all',
  'ontology_impact',
]);

export const CreateRevalidationJobInputSchema = z
  .object({
    job_id: z
      .string()
      .min(1)
      .max(200)
      .refine(
        (value) =>
          !value.startsWith('ontology-impact-') && !value.startsWith('auto-recertify-'),
        {
          message:
            'job_id prefixes ontology-impact- and auto-recertify- are reserved for automatic jobs.',
        },
      ),
    author: z.string().min(1).max(200),
    /**
     * Queue states `due`/`approaching`/`all`, or `ontology_impact` to target
     * certified versions with exact ontology drift against operator-current.
     */
    scope: RevalidationJobScopeSchema.default('due'),
    entity_type: z.enum(['skill', 'agent', 'all']).default('all'),
    limit: z.coerce.number().int().positive().max(200).optional(),
    /** `revalidate` records validation only; `recertify` opts into automatic renewal through the same validation/review/trust gates. */
    mode: RevalidationJobModeSchema.default('revalidate'),
    /** Required for `scope: "ontology_impact"`; forbidden for queue scopes. */
    ontology_kind: z.enum(['skill_area', 'registry_shape']).optional(),
    /** Optional exact bound-ontology narrowing for `scope: "ontology_impact"`. */
    base_ontology_version: z.string().min(1).max(200).optional(),
  })
  .superRefine((value, ctx) => {
    if (value.scope === 'ontology_impact') {
      if (value.ontology_kind === undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['ontology_kind'],
          message: 'ontology_kind is required when scope is ontology_impact.',
        });
      }
      return;
    }
    if (value.ontology_kind !== undefined || value.base_ontology_version !== undefined) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['ontology_kind'],
        message: 'ontology_kind and base_ontology_version require scope ontology_impact.',
      });
    }
  });

export const RecertificationQueueQuerySchema = z.object({
  state: z.enum(['due', 'approaching', 'all']).default('all'),
  entity_type: z.enum(['skill', 'agent', 'all']).default('all'),
  limit: z.coerce.number().int().positive().max(200).optional(),
  offset: z.coerce.number().int().min(0).optional(),
});

export const ExecuteRevalidationJobInputSchema = z.object({
  author: z.string().min(1).max(200),
});

export const DrainPlannedOntologyImpactJobsInputSchema = z.object({
  author: z.string().min(1).max(200),
  limit: z.number().int().positive().max(100).optional(),
});

export const AutoRecertifyJobInputSchema = z.object({
  author: z.string().min(1).max(200),
  limit: z.coerce.number().int().min(1).max(200).optional(),
});

export const DrainPlannedAutoRecertifyJobsInputSchema = z.object({
  author: z.string().min(1).max(200),
  limit: z.number().int().positive().max(100).optional(),
});

export const RevalidationJobSummarySchema = z.object({
  urn: z.string(),
  properties: z.record(z.string(), z.unknown()),
});

export const CreateRevalidationJobOutputSchema = z.object({
  revalidation_job: RevalidationJobSummarySchema,
  created: z.boolean(),
});

export const ExecuteRevalidationJobOutputSchema = z.object({
  revalidation_job: RevalidationJobSummarySchema,
});

export const GetRevalidationJobOutputSchema = z.object({
  revalidation_job: RevalidationJobSummarySchema,
});

export const ListRevalidationJobsOutputSchema = z.object({
  jobs: z.array(RevalidationJobSummarySchema),
});

export const OntologyImpactJobDrainResultEntrySchema = z.object({
  job_id: z.string(),
  ontology_kind: z.string().nullable(),
  source_declaration_sha256: z.string().nullable(),
  outcome: z.enum(['completed', 'failed', 'skipped']),
  candidate_count: z.number().int().nonnegative().optional(),
  passed_count: z.number().int().nonnegative().optional(),
  failed_count: z.number().int().nonnegative().optional(),
  skipped_count: z.number().int().nonnegative().optional(),
  error_code: z.string().optional(),
  error: z.string().optional(),
});

export const OntologyImpactJobDrainResultSchema = z.object({
  max_jobs: z.number().int().positive(),
  planned_auto_count: z.number().int().nonnegative(),
  eligible_count: z.number().int().nonnegative(),
  stale_skipped_count: z.number().int().nonnegative(),
  attempted_count: z.number().int().nonnegative(),
  completed_count: z.number().int().nonnegative(),
  failed_count: z.number().int().nonnegative(),
  skipped_count: z.number().int().nonnegative(),
  deferred_count: z.number().int().nonnegative(),
  results: z.array(OntologyImpactJobDrainResultEntrySchema),
});

export const AutoRecertifyJobOutputSchema = z.object({
  revalidation_job: RevalidationJobSummarySchema,
  created: z.boolean(),
});

export const AutoRecertifyJobDrainResultEntrySchema = z.object({
  job_id: z.string(),
  window_key: z.string().nullable(),
  outcome: z.enum(['completed', 'failed', 'skipped']),
  candidate_count: z.number().int().nonnegative().optional(),
  passed_count: z.number().int().nonnegative().optional(),
  failed_count: z.number().int().nonnegative().optional(),
  skipped_count: z.number().int().nonnegative().optional(),
  error_code: z.string().optional(),
  error: z.string().optional(),
});

export const AutoRecertifyJobDrainResultSchema = z.object({
  max_jobs: z.number().int().positive(),
  planned_auto_count: z.number().int().nonnegative(),
  eligible_count: z.number().int().nonnegative(),
  stale_skipped_count: z.number().int().nonnegative(),
  attempted_count: z.number().int().nonnegative(),
  completed_count: z.number().int().nonnegative(),
  failed_count: z.number().int().nonnegative(),
  skipped_count: z.number().int().nonnegative(),
  deferred_count: z.number().int().nonnegative(),
  results: z.array(AutoRecertifyJobDrainResultEntrySchema),
});

export type RecertificationQueueItem = z.infer<typeof RecertificationQueueItemSchema>;
export type RecertificationQueueOutput = z.infer<typeof RecertificationQueueOutputSchema>;
export type CreateRevalidationJobInput = z.infer<typeof CreateRevalidationJobInputSchema>;
export type ExecuteRevalidationJobInput = z.infer<typeof ExecuteRevalidationJobInputSchema>;
export type RevalidationJobSummary = z.infer<typeof RevalidationJobSummarySchema>;
export type DrainPlannedOntologyImpactJobsInput = z.infer<
  typeof DrainPlannedOntologyImpactJobsInputSchema
>;
export type OntologyImpactJobDrainResult = z.infer<typeof OntologyImpactJobDrainResultSchema>;
export type AutoRecertifyJobInput = z.infer<typeof AutoRecertifyJobInputSchema>;
export type DrainPlannedAutoRecertifyJobsInput = z.infer<
  typeof DrainPlannedAutoRecertifyJobsInputSchema
>;
export type AutoRecertifyJobDrainResult = z.infer<typeof AutoRecertifyJobDrainResultSchema>;
