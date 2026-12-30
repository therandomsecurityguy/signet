import { z } from 'zod';

export const IsoDateTimeSchema = z
  .string()
  .min(1)
  .refine((value) => !Number.isNaN(Date.parse(value)), {
    message: 'Expected ISO-like datetime string.',
  });

export const TimeAwareIdSchema = z.string().min(1).max(500);

export const TimeAwareSummarySchema = z.object({
  urn: z.string(),
  properties: z.record(z.string(), z.unknown()),
});

export const TimeAwareTemporalQueryShape = {
  valid_at: IsoDateTimeSchema.optional(),
  transaction_as_of: IsoDateTimeSchema.optional(),
};

export const TimeAwareCommitFilterShape = {
  commit_urn: z.string().min(1).optional(),
  ...TimeAwareTemporalQueryShape,
};

export const TimeAwareBaseCommitFilterShape = {
  base_commit_urn: z.string().min(1).optional(),
  ...TimeAwareTemporalQueryShape,
};

export const TimeAwareCommitDetailsSchema = z.object({
  commit: TimeAwareSummarySchema,
  parent_commits: z.array(TimeAwareSummarySchema),
  child_commits: z.array(TimeAwareSummarySchema),
  manifests: z.array(TimeAwareSummarySchema),
  blobs: z.array(TimeAwareSummarySchema),
  refs: z.array(TimeAwareSummarySchema),
  tags: z.array(TimeAwareSummarySchema),
  workspaces: z.array(TimeAwareSummarySchema),
});

export const TimeAwareRefDetailsSchema = z.object({
  ref: TimeAwareSummarySchema,
  target_commit: TimeAwareSummarySchema.nullable(),
  target_commit_parents: z.array(TimeAwareSummarySchema),
});

export const TimeAwareRefHistorySchema = z.object({
  ref: TimeAwareSummarySchema,
  pointer_version: z.number().int().positive(),
  history: z.array(TimeAwareSummarySchema),
});

export const TimeAwareTagDetailsSchema = z.object({
  tag: TimeAwareSummarySchema,
  target_commit: TimeAwareSummarySchema.nullable(),
  target_commit_parents: z.array(TimeAwareSummarySchema),
});

export const TimeAwareWorkspaceDetailsSchema = z.object({
  workspace: TimeAwareSummarySchema,
  base_commit: TimeAwareSummarySchema.nullable(),
  base_commit_parents: z.array(TimeAwareSummarySchema),
});

export const TimeAwareWorkspaceHistorySchema = z.object({
  workspace: TimeAwareSummarySchema,
  pointer_version: z.number().int().positive(),
  history: z.array(TimeAwareSummarySchema),
});

export const TimeAwareArtifactManifestDetailsSchema = z.object({
  manifest: TimeAwareSummarySchema,
  blobs: z.array(TimeAwareSummarySchema),
  included_by_commits: z.array(TimeAwareSummarySchema),
});

export const TimeAwareManifestChangeSchema = z.object({
  manifest_id: z.string(),
  before: TimeAwareSummarySchema,
  after: TimeAwareSummarySchema,
});

export const TimeAwareBlobChangeSchema = z.object({
  original_path: z.string(),
  before: TimeAwareSummarySchema,
  after: TimeAwareSummarySchema,
});

export const TimeAwareManifestDeltaSchema = z.object({
  added: z.array(TimeAwareSummarySchema),
  removed: z.array(TimeAwareSummarySchema),
  changed: z.array(TimeAwareManifestChangeSchema),
  unchanged: z.array(TimeAwareSummarySchema),
});

export const TimeAwareBlobDeltaSchema = z.object({
  added: z.array(TimeAwareSummarySchema),
  removed: z.array(TimeAwareSummarySchema),
  changed: z.array(TimeAwareBlobChangeSchema),
  unchanged: z.array(TimeAwareSummarySchema),
});

export const TimeAwareCommitDiffSchema = z.object({
  commit: TimeAwareSummarySchema,
  base_commit: TimeAwareSummarySchema.nullable(),
  manifests: TimeAwareManifestDeltaSchema,
  blobs: TimeAwareBlobDeltaSchema,
});

export const TimeAwareCommitAncestryNodeSchema = z.object({
  commit: TimeAwareSummarySchema,
  depth: z.number().int().min(1).max(25),
});

export const TimeAwareCommitAncestryEdgeSchema = z.object({
  commit_urn: z.string(),
  parent_commit_urn: z.string(),
});

export const TimeAwareCommitAncestrySchema = z.object({
  commit: TimeAwareSummarySchema,
  max_depth: z.number().int().min(1).max(25),
  max_nodes: z.number().int().min(1).max(500),
  truncated: z.boolean(),
  ancestors: z.array(TimeAwareCommitAncestryNodeSchema),
  parent_edges: z.array(TimeAwareCommitAncestryEdgeSchema),
});

export const TimeAwareCommitDescendantNodeSchema = z.object({
  commit: TimeAwareSummarySchema,
  depth: z.number().int().min(1).max(25),
});

export const TimeAwareCommitChildEdgeSchema = z.object({
  parent_commit_urn: z.string(),
  child_commit_urn: z.string(),
});

export const TimeAwareCommitDescendantsSchema = z.object({
  commit: TimeAwareSummarySchema,
  max_depth: z.number().int().min(1).max(25),
  max_nodes: z.number().int().min(1).max(500),
  truncated: z.boolean(),
  descendants: z.array(TimeAwareCommitDescendantNodeSchema),
  child_edges: z.array(TimeAwareCommitChildEdgeSchema),
});

export const TimeAwareCommitMergeBaseEntrySchema = z.object({
  commit: TimeAwareSummarySchema,
  depth_from_commit: z.number().int().min(0).max(25),
  depth_from_other: z.number().int().min(0).max(25),
});

export const TimeAwareCommitMergeBaseSchema = z.object({
  commit: TimeAwareSummarySchema,
  other_commit: TimeAwareSummarySchema,
  max_depth: z.number().int().min(1).max(25),
  max_nodes: z.number().int().min(1).max(500),
  truncated: z.boolean(),
  merge_bases: z.array(TimeAwareCommitMergeBaseEntrySchema),
});

export const TimeAwareCommitRangeEntrySchema = z.object({
  commit: TimeAwareSummarySchema,
  depth: z.number().int().min(0).max(25),
});

export const TimeAwareCommitRangeSchema = z.object({
  commit: TimeAwareSummarySchema,
  base_commit: TimeAwareSummarySchema,
  max_depth: z.number().int().min(1).max(25),
  max_nodes: z.number().int().min(1).max(500),
  truncated: z.boolean(),
  commits: z.array(TimeAwareCommitRangeEntrySchema),
});

export const TimeAwarePointerTimelineEntrySchema = z.object({
  pointer_kind: z.enum(['ref', 'workspace']),
  pointer_name: z.string().min(1).max(500),
  pointer_urn: z.string().min(1),
  pointer_version: z.number().int().min(1),
  operation: z.string().min(1),
  author: z.string().min(1).max(200),
  recorded_at: z.string().min(1),
  target_commit_urn: z.string().nullable(),
  previous_target_urn: z.string().nullable(),
  status: z.string().nullable(),
  previous_status: z.string().nullable(),
  history_entry: TimeAwareSummarySchema,
});

export const TimeAwarePointerTimelineSchema = z.object({
  entries: z.array(TimeAwarePointerTimelineEntrySchema),
  total: z.number().int().min(0),
  limit: z.number().int().min(1).max(200),
  offset: z.number().int().min(0),
  has_more: z.boolean(),
});

export const TimeAwareArtifactManifestDiffSchema = z.object({
  manifest: TimeAwareSummarySchema,
  base_manifest: TimeAwareSummarySchema.nullable(),
  blobs: TimeAwareBlobDeltaSchema,
});

export const TimeAwareGcJobDetailsSchema = z.object({
  gc_job: TimeAwareSummarySchema,
  retention_roots: z.array(TimeAwareSummarySchema),
});

export const TimeAwareGcJobExecutionsSchema = z.object({
  gc_job: TimeAwareSummarySchema,
  execution_version: z.number().int().min(0),
  executions: z.array(TimeAwareSummarySchema),
});

export const TimeAwareGcJobReclamationsSchema = z.object({
  gc_job: TimeAwareSummarySchema,
  reclamation_version: z.number().int().min(0),
  reclamations: z.array(TimeAwareSummarySchema),
});

export const TimeAwareGcJobReclamationApprovalsSchema = z.object({
  gc_job: TimeAwareSummarySchema,
  approval_version: z.number().int().min(0),
  approvals: z.array(TimeAwareSummarySchema),
});

export const TimeAwareRetentionRootAnalysisSchema = z.object({
  retention_root: TimeAwareSummarySchema,
  direct_commits: z.array(TimeAwareSummarySchema),
  reachable_commits: z.array(TimeAwareSummarySchema),
  reachable_manifests: z.array(TimeAwareSummarySchema),
  direct_blobs: z.array(TimeAwareSummarySchema),
  reachable_blobs: z.array(TimeAwareSummarySchema),
  refs: z.array(TimeAwareSummarySchema),
  tags: z.array(TimeAwareSummarySchema),
  workspaces: z.array(TimeAwareSummarySchema),
});

export const TimeAwareGcPlanReasonSchema = z.object({
  code: z.string(),
  detail: z.string(),
  related_urns: z.array(z.string()),
});

export const TimeAwareGcPlanItemSchema = z.object({
  object: TimeAwareSummarySchema,
  reasons: z.array(TimeAwareGcPlanReasonSchema),
});

export const TimeAwareGcPlanBlockerSchema = z.object({
  blocker_kind: z.enum(['REF', 'TAG', 'WORKSPACE', 'RETENTION_ROOT']),
  blocker: TimeAwareSummarySchema,
  reasons: z.array(TimeAwareGcPlanReasonSchema),
});

export const TimeAwareGcPlanPreviewSchema = z.object({
  retention_root: TimeAwareSummarySchema,
  protected_commits: z.array(TimeAwareGcPlanItemSchema),
  protected_manifests: z.array(TimeAwareGcPlanItemSchema),
  protected_blobs: z.array(TimeAwareGcPlanItemSchema),
  candidate_manifests: z.array(TimeAwareGcPlanItemSchema),
  candidate_blobs: z.array(TimeAwareGcPlanItemSchema),
  blockers: z.array(TimeAwareGcPlanBlockerSchema),
});

export const TimeAwareGcReclamationCandidateSchema = z.object({
  urn: z.string(),
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  size_bytes: z.number().int().min(0),
});

export const TimeAwareGcReclamationGuardBlockerSchema = z.object({
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  code: z.string(),
  detail: z.string(),
});

export const TimeAwareGcReclamationApprovalKeylessSignatureSchema = z.object({
  identity: z.string().min(1).max(500),
  issuer: z.string().min(1).max(500),
  bundle_sha256: z.string().regex(/^[0-9a-f]{64}$/),
});

export const TimeAwareGcReclamationApprovalSignatureSchema = z.object({
  key_ref: z.string().min(1).max(500),
  algorithm: z.string().min(1).max(100),
  signature: z.string().min(1).max(20_000),
  payload_sha256: z.string().regex(/^[0-9a-f]{64}$/),
  keyless: TimeAwareGcReclamationApprovalKeylessSignatureSchema.optional(),
  verified: z.boolean(),
});

export const TimeAwareGcReclamationApprovalSummarySchema = z.object({
  approval_version: z.number().int().positive(),
  execution_version: z.number().int().min(0),
  plan_digest: z.string().regex(/^[0-9a-f]{64}$/),
  author: z.string().min(1).max(200),
  decision: z.enum(['approved', 'rejected']),
  note: z.string().min(1).max(1000).optional(),
  signature: TimeAwareGcReclamationApprovalSignatureSchema.optional(),
  recorded_at: z.string(),
});

export const TimeAwareGcJobReclamationPreviewSchema = z.object({
  gc_job: TimeAwareSummarySchema,
  execution_version: z.number().int().min(0),
  reclamation_version: z.number().int().min(0),
  plan_digest: z.string().regex(/^[0-9a-f]{64}$/),
  reclaimable: z.boolean(),
  approval_required: z.boolean(),
  approval_mode: z.enum(['none', 'latest', 'quorum']),
  approval_quorum: z.number().int().min(0).max(10),
  approval_approvers: z.array(z.string().min(1).max(200)),
  approval_policy_id: z.string().min(1).max(100).nullable(),
  approval_policy_version: z.string().min(1).max(200).nullable(),
  approval_policy_sha256: z.string().regex(/^[0-9a-f]{64}$/).nullable(),
  approval_require_signatures: z.boolean(),
  approval_allowed_key_refs: z.array(z.string().min(1).max(500)),
  approval_satisfied: z.boolean(),
  approval: TimeAwareGcReclamationApprovalSummarySchema.nullable(),
  candidate_blobs: z.array(TimeAwareGcReclamationCandidateSchema),
  candidate_count: z.number().int().min(0),
  candidate_bytes: z.number().int().min(0),
  blockers: z.array(TimeAwareGcPlanBlockerSchema),
  guard_blockers: z.array(TimeAwareGcReclamationGuardBlockerSchema),
  grace_period_days: z.number().int().min(0),
  grace_period_elapsed: z.boolean(),
});

export type TimeAwareSummary = z.infer<typeof TimeAwareSummarySchema>;
export type TimeAwareCommitDetails = z.infer<typeof TimeAwareCommitDetailsSchema>;
export type TimeAwareRefDetails = z.infer<typeof TimeAwareRefDetailsSchema>;
export type TimeAwareRefHistory = z.infer<typeof TimeAwareRefHistorySchema>;
export type TimeAwareTagDetails = z.infer<typeof TimeAwareTagDetailsSchema>;
export type TimeAwareWorkspaceDetails = z.infer<typeof TimeAwareWorkspaceDetailsSchema>;
export type TimeAwareWorkspaceHistory = z.infer<typeof TimeAwareWorkspaceHistorySchema>;
export type TimeAwareRetentionRootAnalysis = z.infer<typeof TimeAwareRetentionRootAnalysisSchema>;
export type TimeAwareGcPlanPreview = z.infer<typeof TimeAwareGcPlanPreviewSchema>;
