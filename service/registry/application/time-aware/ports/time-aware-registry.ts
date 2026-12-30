export type CreateResult<T> = {
  value: T;
  created: boolean;
};

export type TimeAwareSummary = {
  urn: string;
  properties: Record<string, unknown>;
};

export type TimeAwareTemporalQuery = {
  valid_at?: string | undefined;
  transaction_as_of?: string | undefined;
};

export type TimeAwareTemporalMetadataInput = {
  transaction_time?: string;
  valid_from?: string;
  valid_to?: string;
};

export const TIME_AWARE_COMMIT_ANCESTRY_DEFAULT_DEPTH = 10;
export const TIME_AWARE_COMMIT_ANCESTRY_MAX_DEPTH = 25;
export const TIME_AWARE_COMMIT_ANCESTRY_DEFAULT_NODES = 200;
export const TIME_AWARE_COMMIT_ANCESTRY_MAX_NODES = 500;

export const TIME_AWARE_COMMIT_DESCENDANTS_DEFAULT_DEPTH = 10;
export const TIME_AWARE_COMMIT_DESCENDANTS_MAX_DEPTH = 25;
export const TIME_AWARE_COMMIT_DESCENDANTS_DEFAULT_NODES = 200;
export const TIME_AWARE_COMMIT_DESCENDANTS_MAX_NODES = 500;

export type TimeAwareCommitDescendantNode = {
  commit: TimeAwareSummary;
  depth: number;
};

export type TimeAwareCommitChildEdge = {
  parent_commit_urn: string;
  child_commit_urn: string;
};

export type TimeAwareCommitDescendants = {
  commit: TimeAwareSummary;
  max_depth: number;
  max_nodes: number;
  truncated: boolean;
  descendants: TimeAwareCommitDescendantNode[];
  child_edges: TimeAwareCommitChildEdge[];
};

export const TIME_AWARE_COMMIT_MERGE_BASE_DEFAULT_DEPTH = 10;
export const TIME_AWARE_COMMIT_MERGE_BASE_MAX_DEPTH = 25;
export const TIME_AWARE_COMMIT_MERGE_BASE_DEFAULT_NODES = 200;
export const TIME_AWARE_COMMIT_MERGE_BASE_MAX_NODES = 500;

export type TimeAwareCommitMergeBaseEntry = {
  commit: TimeAwareSummary;
  depth_from_commit: number;
  depth_from_other: number;
};

export type TimeAwareCommitMergeBase = {
  commit: TimeAwareSummary;
  other_commit: TimeAwareSummary;
  max_depth: number;
  max_nodes: number;
  truncated: boolean;
  merge_bases: TimeAwareCommitMergeBaseEntry[];
};

export const TIME_AWARE_COMMIT_RANGE_DEFAULT_DEPTH = 10;
export const TIME_AWARE_COMMIT_RANGE_MAX_DEPTH = 25;
export const TIME_AWARE_COMMIT_RANGE_DEFAULT_NODES = 200;
export const TIME_AWARE_COMMIT_RANGE_MAX_NODES = 500;

export type TimeAwareCommitRangeEntry = {
  commit: TimeAwareSummary;
  depth: number;
};

export type TimeAwareCommitRange = {
  commit: TimeAwareSummary;
  base_commit: TimeAwareSummary;
  max_depth: number;
  max_nodes: number;
  truncated: boolean;
  commits: TimeAwareCommitRangeEntry[];
};

export const TIME_AWARE_POINTER_TIMELINE_DEFAULT_LIMIT = 50;
export const TIME_AWARE_POINTER_TIMELINE_MAX_LIMIT = 200;

export type TimeAwarePointerKind = 'ref' | 'workspace';

export type TimeAwarePointerTimelineEntry = {
  pointer_kind: TimeAwarePointerKind;
  pointer_name: string;
  pointer_urn: string;
  pointer_version: number;
  operation: string;
  author: string;
  recorded_at: string;
  target_commit_urn: string | null;
  previous_target_urn: string | null;
  status: string | null;
  previous_status: string | null;
  history_entry: TimeAwareSummary;
};

export type TimeAwarePointerTimelineQuery = TimeAwareTemporalQuery & {
  pointer_kind?: TimeAwarePointerKind;
  pointer_name?: string;
  author?: string;
  since?: string;
  until?: string;
  limit?: number;
  offset?: number;
};

export type TimeAwarePointerTimeline = {
  entries: TimeAwarePointerTimelineEntry[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
};

export type TimeAwareCommitAncestryNode = {
  commit: TimeAwareSummary;
  depth: number;
};

export type TimeAwareCommitAncestryEdge = {
  commit_urn: string;
  parent_commit_urn: string;
};

export type TimeAwareCommitAncestry = {
  commit: TimeAwareSummary;
  max_depth: number;
  max_nodes: number;
  truncated: boolean;
  ancestors: TimeAwareCommitAncestryNode[];
  parent_edges: TimeAwareCommitAncestryEdge[];
};

export type TimeAwareCommitDetails = {
  commit: TimeAwareSummary;
  parent_commits: TimeAwareSummary[];
  child_commits: TimeAwareSummary[];
  manifests: TimeAwareSummary[];
  blobs: TimeAwareSummary[];
  refs: TimeAwareSummary[];
  tags: TimeAwareSummary[];
  workspaces: TimeAwareSummary[];
};

export type TimeAwareRefDetails = {
  ref: TimeAwareSummary;
  target_commit: TimeAwareSummary | null;
  target_commit_parents: TimeAwareSummary[];
};

export type TimeAwareRefMoveInput = TimeAwareTemporalMetadataInput & {
  ref_name: string;
  commit_urn: string;
  author: string;
  expected_version: number;
};

export type TimeAwareRefMoveResult = {
  value: TimeAwareSummary;
  moved: boolean;
  pointer_version: number;
  history_entry: TimeAwareSummary;
};

export type TimeAwareRefHistory = {
  ref: TimeAwareSummary;
  pointer_version: number;
  history: TimeAwareSummary[];
};

export type TimeAwareTagDetails = {
  tag: TimeAwareSummary;
  target_commit: TimeAwareSummary | null;
  target_commit_parents: TimeAwareSummary[];
};

export type TimeAwareWorkspaceStatus = 'active' | 'promoted' | 'abandoned' | 'expired';

export type TimeAwareWorkspaceDetails = {
  workspace: TimeAwareSummary;
  base_commit: TimeAwareSummary | null;
  base_commit_parents: TimeAwareSummary[];
};

export type TimeAwareWorkspaceHistory = {
  workspace: TimeAwareSummary;
  pointer_version: number;
  history: TimeAwareSummary[];
};

export type TimeAwareWorkspaceTransitionInput = TimeAwareTemporalMetadataInput & {
  workspace_id: string;
  status: TimeAwareWorkspaceStatus;
  author: string;
  expected_version: number;
  promotion_path?: string;
  /**
   * Internal clock override for bounded sweeps (never exposed by the HTTP
   * contract). Evaluates `expires_at` against this instant instead of wall
   * clock time.
   */
  evaluated_at?: string;
};

export type TimeAwareWorkspaceExpiryInput = {
  author: string;
  as_of?: string;
  limit?: number;
};

export type TimeAwareWorkspaceExpiryEntry = {
  workspace: TimeAwareSummary;
  pointer_version: number;
  changed: boolean;
  history_entry: TimeAwareSummary;
};

export type TimeAwareWorkspaceExpirySkip = {
  workspace: TimeAwareSummary;
  code: string;
  message: string;
};

export type TimeAwareWorkspaceExpiryResult = {
  as_of: string;
  limit: number;
  scanned_count: number;
  due_count: number;
  expired_count: number;
  skipped_count: number;
  has_more: boolean;
  expired: TimeAwareWorkspaceExpiryEntry[];
  skipped: TimeAwareWorkspaceExpirySkip[];
};

export type TimeAwareWorkspaceTransitionResult = {
  value: TimeAwareSummary;
  changed: boolean;
  pointer_version: number;
  history_entry: TimeAwareSummary;
};

export type TimeAwareArtifactManifestDetails = {
  manifest: TimeAwareSummary;
  blobs: TimeAwareSummary[];
  included_by_commits: TimeAwareSummary[];
};

export type TimeAwareManifestChange = {
  manifest_id: string;
  before: TimeAwareSummary;
  after: TimeAwareSummary;
};

export type TimeAwareBlobChange = {
  original_path: string;
  before: TimeAwareSummary;
  after: TimeAwareSummary;
};

export type TimeAwareManifestDelta = {
  added: TimeAwareSummary[];
  removed: TimeAwareSummary[];
  changed: TimeAwareManifestChange[];
  unchanged: TimeAwareSummary[];
};

export type TimeAwareBlobDelta = {
  added: TimeAwareSummary[];
  removed: TimeAwareSummary[];
  changed: TimeAwareBlobChange[];
  unchanged: TimeAwareSummary[];
};

export type TimeAwareCommitDiff = {
  commit: TimeAwareSummary;
  base_commit: TimeAwareSummary | null;
  manifests: TimeAwareManifestDelta;
  blobs: TimeAwareBlobDelta;
};

export type TimeAwareArtifactManifestDiff = {
  manifest: TimeAwareSummary;
  base_manifest: TimeAwareSummary | null;
  blobs: TimeAwareBlobDelta;
};

export type TimeAwareGcJobDetails = {
  gc_job: TimeAwareSummary;
  retention_roots: TimeAwareSummary[];
};

export type TimeAwareGcJobExecutions = {
  gc_job: TimeAwareSummary;
  execution_version: number;
  executions: TimeAwareSummary[];
};

export type TimeAwareGcJobReplanInput = {
  job_id: string;
  author: string;
  expected_version: number;
};

export type TimeAwareGcJobReplanResult = {
  value: TimeAwareSummary;
  changed: boolean;
  execution_version: number;
  execution_entry: TimeAwareSummary;
};

export type TimeAwareGcReclamationCandidate = {
  urn: string;
  sha256: string;
  size_bytes: number;
};

export type TimeAwareGcReclamationGuardBlocker = {
  sha256: string;
  code: string;
  detail: string;
};

export type TimeAwareGcReclamationApprovalDecision = 'approved' | 'rejected';

export type TimeAwareGcReclamationApprovalKeyedSignatureInput = {
  key_ref: string;
  algorithm: string;
  signature: string;
};

export type TimeAwareGcReclamationApprovalKeylessSignatureInput = {
  keyless_bundle: unknown;
};

export type TimeAwareGcReclamationApprovalSignatureInput =
  | TimeAwareGcReclamationApprovalKeyedSignatureInput
  | TimeAwareGcReclamationApprovalKeylessSignatureInput;

export type TimeAwareGcReclamationApprovalKeylessSignatureSummary = {
  identity: string;
  issuer: string;
  bundle_sha256: string;
};

export type TimeAwareGcReclamationApprovalSignatureSummary = {
  key_ref: string;
  algorithm: string;
  signature: string;
  payload_sha256: string;
  verified: boolean;
  keyless?: TimeAwareGcReclamationApprovalKeylessSignatureSummary;
};

export type TimeAwareGcReclamationApprovalSummary = {
  approval_version: number;
  execution_version: number;
  plan_digest: string;
  author: string;
  decision: TimeAwareGcReclamationApprovalDecision;
  note?: string;
  signature?: TimeAwareGcReclamationApprovalSignatureSummary;
  recorded_at: string;
};

export type TimeAwareGcReclamationApprovalMode = 'none' | 'latest' | 'quorum';

export type TimeAwareGcJobReclamationPreview = {
  gc_job: TimeAwareSummary;
  execution_version: number;
  reclamation_version: number;
  plan_digest: string;
  reclaimable: boolean;
  approval_required: boolean;
  approval_mode: TimeAwareGcReclamationApprovalMode;
  approval_quorum: number;
  approval_approvers: string[];
  approval_policy_id: string | null;
  approval_policy_version: string | null;
  approval_policy_sha256: string | null;
  approval_require_signatures: boolean;
  approval_allowed_key_refs: string[];
  approval_satisfied: boolean;
  approval: TimeAwareGcReclamationApprovalSummary | null;
  candidate_blobs: TimeAwareGcReclamationCandidate[];
  candidate_count: number;
  candidate_bytes: number;
  blockers: TimeAwareGcPlanBlocker[];
  guard_blockers: TimeAwareGcReclamationGuardBlocker[];
  grace_period_days: number;
  grace_period_elapsed: boolean;
};

export type TimeAwareGcJobReclamationApprovalInput = {
  job_id: string;
  author: string;
  decision: TimeAwareGcReclamationApprovalDecision;
  expected_execution_version: number;
  expected_plan_digest: string;
  note?: string;
  signature?: TimeAwareGcReclamationApprovalSignatureInput;
};

export type TimeAwareGcJobReclamationApprovalResult = {
  value: TimeAwareSummary;
  changed: boolean;
  approval_version: number;
  approval_entry: TimeAwareSummary;
};

export type TimeAwareGcJobReclamationApprovals = {
  gc_job: TimeAwareSummary;
  approval_version: number;
  approvals: TimeAwareSummary[];
};

export type TimeAwareGcJobReclamationInput = {
  job_id: string;
  author: string;
  expected_execution_version: number;
  expected_plan_digest: string;
  confirm_job_id: string;
};

export type TimeAwareGcJobReclamationResult = {
  value: TimeAwareSummary;
  changed: boolean;
  reclamation_version: number;
  reclamation_entry: TimeAwareSummary;
};

export type TimeAwareGcJobReclamations = {
  gc_job: TimeAwareSummary;
  reclamation_version: number;
  reclamations: TimeAwareSummary[];
};

export type TimeAwareRetentionRootAnalysis = {
  retention_root: TimeAwareSummary;
  direct_commits: TimeAwareSummary[];
  reachable_commits: TimeAwareSummary[];
  reachable_manifests: TimeAwareSummary[];
  direct_blobs: TimeAwareSummary[];
  reachable_blobs: TimeAwareSummary[];
  refs: TimeAwareSummary[];
  tags: TimeAwareSummary[];
  workspaces: TimeAwareSummary[];
};

export type TimeAwareGcPlanReason = {
  code: string;
  detail: string;
  related_urns: string[];
};

export type TimeAwareGcPlanItem = {
  object: TimeAwareSummary;
  reasons: TimeAwareGcPlanReason[];
};

export type TimeAwareGcPlanBlocker = {
  blocker_kind: 'REF' | 'TAG' | 'WORKSPACE' | 'RETENTION_ROOT';
  blocker: TimeAwareSummary;
  reasons: TimeAwareGcPlanReason[];
};

export type TimeAwareGcPlanPreview = {
  retention_root: TimeAwareSummary;
  protected_commits: TimeAwareGcPlanItem[];
  protected_manifests: TimeAwareGcPlanItem[];
  protected_blobs: TimeAwareGcPlanItem[];
  candidate_manifests: TimeAwareGcPlanItem[];
  candidate_blobs: TimeAwareGcPlanItem[];
  blockers: TimeAwareGcPlanBlocker[];
};

export type TimeAwareArtifactBlobInput = {
  content: string;
  encoding: 'utf8' | 'base64';
  media_type?: string;
  original_path?: string;
};

export type TimeAwareCommitInput = {
  commit_id: string;
  author: string;
  message: string;
  parent_commit_urns?: string[];
  manifest_urns?: string[];
  ontology_version?: string;
  validation_rules_version?: string;
  transaction_time?: string;
  valid_from?: string;
  valid_to?: string;
};

export type TimeAwareRefInput = TimeAwareTemporalMetadataInput & {
  ref_name: string;
  commit_urn: string;
  author: string;
};

export type TimeAwareTagInput = TimeAwareTemporalMetadataInput & {
  tag_name: string;
  commit_urn: string;
  author: string;
  immutable_reason?: string;
};

export type TimeAwareWorkspaceInput = TimeAwareTemporalMetadataInput & {
  workspace_id: string;
  base_commit_urn: string;
  owner: string;
  expires_at?: string;
  promotion_path?: string;
};

export type TimeAwareManifestInput = {
  manifest_id: string;
  author: string;
  artifact_blobs: TimeAwareArtifactBlobInput[];
};

export type TimeAwareRetentionRootInput = {
  root_id: string;
  root_kind: string;
  description?: string;
  commit_urns?: string[];
  blob_urns?: string[];
};

export type TimeAwareGcJobInput = {
  job_id: string;
  author: string;
  retention_root_urns: string[];
  grace_period_days?: number;
  reclamation_approval_required?: boolean;
  reclamation_approval_quorum?: number;
  reclamation_approval_policy_id?: string;
  reclamation_approval_policy_version?: string;
  reclamation_approval_require_signatures?: boolean;
};

export type DraftWorkspaceFromRefInput = TimeAwareTemporalMetadataInput & {
  workspace_id: string;
  ref_name: string;
  owner: string;
  expires_at?: string;
  promotion_path?: string;
};

export interface TimeAwareRegistry {
  createCommit(input: TimeAwareCommitInput): Promise<CreateResult<TimeAwareSummary>>;
  getCommit(input: { commit_urn: string }): Promise<TimeAwareSummary | null>;
  getCommitDetails(input: { commit_urn: string } & TimeAwareTemporalQuery): Promise<TimeAwareCommitDetails | null>;
  getCommitDiff(
    input: { commit_urn: string; base_commit_urn?: string } & TimeAwareTemporalQuery,
  ): Promise<TimeAwareCommitDiff | null>;
  getCommitAncestry(
    input: {
      commit_urn: string;
      max_depth?: number;
      max_nodes?: number;
    } & TimeAwareTemporalQuery,
  ): Promise<TimeAwareCommitAncestry | null>;
  getCommitDescendants(
    input: {
      commit_urn: string;
      max_depth?: number;
      max_nodes?: number;
    } & TimeAwareTemporalQuery,
  ): Promise<TimeAwareCommitDescendants | null>;
  getCommitMergeBase(
    input: {
      commit_urn: string;
      other_commit_urn: string;
      max_depth?: number;
      max_nodes?: number;
    } & TimeAwareTemporalQuery,
  ): Promise<TimeAwareCommitMergeBase | null>;
  getCommitRange(
    input: {
      commit_urn: string;
      base_commit_urn: string;
      max_depth?: number;
      max_nodes?: number;
    } & TimeAwareTemporalQuery,
  ): Promise<TimeAwareCommitRange | null>;
  getPointerTimeline(input?: TimeAwarePointerTimelineQuery): Promise<TimeAwarePointerTimeline>;
  listCommits(input?: TimeAwareTemporalQuery): Promise<{ commits: TimeAwareSummary[] }>;

  createRef(input: TimeAwareRefInput): Promise<CreateResult<TimeAwareSummary>>;
  moveRef(input: TimeAwareRefMoveInput): Promise<TimeAwareRefMoveResult>;
  getRef(input: { ref_urn: string }): Promise<TimeAwareSummary | null>;
  getRefDetails(input: { ref_urn: string } & TimeAwareTemporalQuery): Promise<TimeAwareRefDetails | null>;
  getRefHistory(input: { ref_urn: string } & TimeAwareTemporalQuery): Promise<TimeAwareRefHistory | null>;
  listRefs(input?: { commit_urn?: string | undefined } & TimeAwareTemporalQuery): Promise<{ refs: TimeAwareSummary[] }>;

  createTag(input: TimeAwareTagInput): Promise<CreateResult<TimeAwareSummary>>;
  getTag(input: { tag_urn: string }): Promise<TimeAwareSummary | null>;
  getTagDetails(input: { tag_urn: string } & TimeAwareTemporalQuery): Promise<TimeAwareTagDetails | null>;
  listTags(input?: { commit_urn?: string | undefined } & TimeAwareTemporalQuery): Promise<{ tags: TimeAwareSummary[] }>;

  createWorkspace(input: TimeAwareWorkspaceInput): Promise<CreateResult<TimeAwareSummary>>;
  getWorkspace(input: { workspace_urn: string }): Promise<TimeAwareSummary | null>;
  getWorkspaceDetails(input: { workspace_urn: string } & TimeAwareTemporalQuery): Promise<TimeAwareWorkspaceDetails | null>;
  getWorkspaceHistory(input: { workspace_urn: string } & TimeAwareTemporalQuery): Promise<TimeAwareWorkspaceHistory | null>;
  listWorkspaces(
    input?: { base_commit_urn?: string | undefined } & TimeAwareTemporalQuery,
  ): Promise<{ workspaces: TimeAwareSummary[] }>;
  createDraftWorkspaceFromRef(input: DraftWorkspaceFromRefInput): Promise<CreateResult<TimeAwareSummary>>;
  transitionWorkspace(input: TimeAwareWorkspaceTransitionInput): Promise<TimeAwareWorkspaceTransitionResult>;
  expireDueWorkspaces(input: TimeAwareWorkspaceExpiryInput): Promise<TimeAwareWorkspaceExpiryResult>;

  createArtifactManifest(input: TimeAwareManifestInput): Promise<CreateResult<TimeAwareSummary>>;
  getArtifactManifest(input: { manifest_urn: string }): Promise<TimeAwareSummary | null>;
  getArtifactManifestDetails(input: { manifest_urn: string }): Promise<TimeAwareArtifactManifestDetails | null>;
  getArtifactManifestDiff(input: {
    manifest_urn: string;
    base_manifest_urn?: string;
  }): Promise<TimeAwareArtifactManifestDiff | null>;
  listArtifactManifests(): Promise<{ manifests: TimeAwareSummary[] }>;

  createRetentionRoot(input: TimeAwareRetentionRootInput): Promise<CreateResult<TimeAwareSummary>>;
  getRetentionRoot(input: { retention_root_urn: string }): Promise<TimeAwareSummary | null>;
  analyzeRetentionRoot(input: { retention_root_urn: string } & TimeAwareTemporalQuery): Promise<TimeAwareRetentionRootAnalysis | null>;
  previewGcPlan(input: { retention_root_urn: string } & TimeAwareTemporalQuery): Promise<TimeAwareGcPlanPreview | null>;
  listRetentionRoots(): Promise<{ retention_roots: TimeAwareSummary[] }>;

  createGcJob(input: TimeAwareGcJobInput): Promise<CreateResult<TimeAwareSummary>>;
  getGcJob(input: { gc_job_urn: string }): Promise<TimeAwareSummary | null>;
  getGcJobDetails(input: { gc_job_urn: string }): Promise<TimeAwareGcJobDetails | null>;
  getGcJobExecutions(input: { gc_job_urn: string }): Promise<TimeAwareGcJobExecutions | null>;
  getGcJobReclamationPreview(input: { gc_job_urn: string }): Promise<TimeAwareGcJobReclamationPreview | null>;
  getGcJobReclamations(input: { gc_job_urn: string }): Promise<TimeAwareGcJobReclamations | null>;
  getGcJobReclamationApprovals(input: { gc_job_urn: string }): Promise<TimeAwareGcJobReclamationApprovals | null>;
  submitGcJobReclamationApproval(
    input: TimeAwareGcJobReclamationApprovalInput,
  ): Promise<TimeAwareGcJobReclamationApprovalResult>;
  listGcJobs(): Promise<{ gc_jobs: TimeAwareSummary[] }>;
  executeGcJob(input: { job_id: string; author: string }): Promise<TimeAwareSummary>;
  replanGcJob(input: TimeAwareGcJobReplanInput): Promise<TimeAwareGcJobReplanResult>;
  reclaimGcJob(input: TimeAwareGcJobReclamationInput): Promise<TimeAwareGcJobReclamationResult>;
}
