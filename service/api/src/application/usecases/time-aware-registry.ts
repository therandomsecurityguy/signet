import type { TimeAwareRegistry } from '../../../../registry/application/time-aware/ports/time-aware-registry.js';
import type {
  CreateDraftWorkspaceFromRefInput,
  CreateWorkspaceInput,
  ExpireDueWorkspacesInput,
  TransitionWorkspaceInput,
} from '../../contracts/time-aware/workspaces.js';
import type { CreateCommitInput } from '../../contracts/time-aware/commits.js';
import type { CreateArtifactManifestInput } from '../../contracts/time-aware/manifests.js';
import type { CreateRefInput, MoveRefInput } from '../../contracts/time-aware/refs.js';
import type { CreateRetentionRootInput } from '../../contracts/time-aware/retention-roots.js';
import type { CreateTagInput } from '../../contracts/time-aware/tags.js';
import type {
  ReclaimGcJobInput,
  SubmitGcJobReclamationApprovalInput,
} from '../../contracts/time-aware/gc-jobs.js';

export class TimeAwareRegistryUseCase {
  constructor(private readonly registry: TimeAwareRegistry) {}

  async getCommitDetails(input: { commit_urn: string; valid_at?: string | undefined; transaction_as_of?: string | undefined }) {
    return await this.registry.getCommitDetails(input);
  }

  async getCommitDiff(input: {
    commit_urn: string;
    base_commit_urn?: string | undefined;
    valid_at?: string | undefined;
    transaction_as_of?: string | undefined;
  }) {
    return await this.registry.getCommitDiff({
      commit_urn: input.commit_urn,
      ...(input.base_commit_urn !== undefined
        ? { base_commit_urn: input.base_commit_urn }
        : {}),
      ...(input.valid_at !== undefined ? { valid_at: input.valid_at } : {}),
      ...(input.transaction_as_of !== undefined
        ? { transaction_as_of: input.transaction_as_of }
        : {}),
    });
  }

  async getCommitAncestry(input: {
    commit_urn: string;
    max_depth?: number | undefined;
    max_nodes?: number | undefined;
    valid_at?: string | undefined;
    transaction_as_of?: string | undefined;
  }) {
    return await this.registry.getCommitAncestry({
      commit_urn: input.commit_urn,
      ...(input.max_depth !== undefined ? { max_depth: input.max_depth } : {}),
      ...(input.max_nodes !== undefined ? { max_nodes: input.max_nodes } : {}),
      ...(input.valid_at !== undefined ? { valid_at: input.valid_at } : {}),
      ...(input.transaction_as_of !== undefined
        ? { transaction_as_of: input.transaction_as_of }
        : {}),
    });
  }

  async getCommitDescendants(input: {
    commit_urn: string;
    max_depth?: number | undefined;
    max_nodes?: number | undefined;
    valid_at?: string | undefined;
    transaction_as_of?: string | undefined;
  }) {
    return await this.registry.getCommitDescendants({
      commit_urn: input.commit_urn,
      ...(input.max_depth !== undefined ? { max_depth: input.max_depth } : {}),
      ...(input.max_nodes !== undefined ? { max_nodes: input.max_nodes } : {}),
      ...(input.valid_at !== undefined ? { valid_at: input.valid_at } : {}),
      ...(input.transaction_as_of !== undefined
        ? { transaction_as_of: input.transaction_as_of }
        : {}),
    });
  }

  async getCommitMergeBase(input: {
    commit_urn: string;
    other_commit_urn: string;
    max_depth?: number | undefined;
    max_nodes?: number | undefined;
    valid_at?: string | undefined;
    transaction_as_of?: string | undefined;
  }) {
    return await this.registry.getCommitMergeBase({
      commit_urn: input.commit_urn,
      other_commit_urn: input.other_commit_urn,
      ...(input.max_depth !== undefined ? { max_depth: input.max_depth } : {}),
      ...(input.max_nodes !== undefined ? { max_nodes: input.max_nodes } : {}),
      ...(input.valid_at !== undefined ? { valid_at: input.valid_at } : {}),
      ...(input.transaction_as_of !== undefined
        ? { transaction_as_of: input.transaction_as_of }
        : {}),
    });
  }

  async getCommitRange(input: {
    commit_urn: string;
    base_commit_urn: string;
    max_depth?: number | undefined;
    max_nodes?: number | undefined;
    valid_at?: string | undefined;
    transaction_as_of?: string | undefined;
  }) {
    return await this.registry.getCommitRange({
      commit_urn: input.commit_urn,
      base_commit_urn: input.base_commit_urn,
      ...(input.max_depth !== undefined ? { max_depth: input.max_depth } : {}),
      ...(input.max_nodes !== undefined ? { max_nodes: input.max_nodes } : {}),
      ...(input.valid_at !== undefined ? { valid_at: input.valid_at } : {}),
      ...(input.transaction_as_of !== undefined
        ? { transaction_as_of: input.transaction_as_of }
        : {}),
    });
  }

  async getPointerTimeline(input?: {
    pointer_kind?: 'ref' | 'workspace' | undefined;
    pointer_name?: string | undefined;
    author?: string | undefined;
    since?: string | undefined;
    until?: string | undefined;
    limit?: number | undefined;
    offset?: number | undefined;
    valid_at?: string | undefined;
    transaction_as_of?: string | undefined;
  }) {
    if (!input) return await this.registry.getPointerTimeline();
    return await this.registry.getPointerTimeline({
      ...(input.pointer_kind !== undefined ? { pointer_kind: input.pointer_kind } : {}),
      ...(input.pointer_name !== undefined ? { pointer_name: input.pointer_name } : {}),
      ...(input.author !== undefined ? { author: input.author } : {}),
      ...(input.since !== undefined ? { since: input.since } : {}),
      ...(input.until !== undefined ? { until: input.until } : {}),
      ...(input.limit !== undefined ? { limit: input.limit } : {}),
      ...(input.offset !== undefined ? { offset: input.offset } : {}),
      ...(input.valid_at !== undefined ? { valid_at: input.valid_at } : {}),
      ...(input.transaction_as_of !== undefined
        ? { transaction_as_of: input.transaction_as_of }
        : {}),
    });
  }

  async createCommit(input: CreateCommitInput) {
    return await this.registry.createCommit({
      commit_id: input.commit_id,
      author: input.author,
      message: input.message,
      ...(input.parent_commit_urns !== undefined
        ? { parent_commit_urns: input.parent_commit_urns }
        : {}),
      ...(input.manifest_urns !== undefined ? { manifest_urns: input.manifest_urns } : {}),
      ...(input.ontology_version !== undefined
        ? { ontology_version: input.ontology_version }
        : {}),
      ...(input.validation_rules_version !== undefined
        ? { validation_rules_version: input.validation_rules_version }
        : {}),
      ...(input.transaction_time !== undefined
        ? { transaction_time: input.transaction_time }
        : {}),
      ...(input.valid_from !== undefined ? { valid_from: input.valid_from } : {}),
      ...(input.valid_to !== undefined ? { valid_to: input.valid_to } : {}),
    });
  }

  async listCommits(input?: { valid_at?: string | undefined; transaction_as_of?: string | undefined }) {
    return await this.registry.listCommits(input);
  }

  async getRefDetails(
    input: { ref_urn: string; valid_at?: string | undefined; transaction_as_of?: string | undefined },
  ) {
    return await this.registry.getRefDetails(input);
  }

  async getRefHistory(
    input: { ref_urn: string; valid_at?: string | undefined; transaction_as_of?: string | undefined },
  ) {
    return await this.registry.getRefHistory(input);
  }

  async listRefs(input?: { commit_urn?: string | undefined; valid_at?: string | undefined; transaction_as_of?: string | undefined }) {
    return await this.registry.listRefs(input);
  }

  async createRef(input: CreateRefInput) {
    return await this.registry.createRef({
      ref_name: input.ref_name,
      commit_urn: input.commit_urn,
      author: input.author,
      ...(input.transaction_time !== undefined
        ? { transaction_time: input.transaction_time }
        : {}),
      ...(input.valid_from !== undefined ? { valid_from: input.valid_from } : {}),
      ...(input.valid_to !== undefined ? { valid_to: input.valid_to } : {}),
    });
  }

  async moveRef(input: { ref_name: string } & MoveRefInput) {
    return await this.registry.moveRef({
      ref_name: input.ref_name,
      commit_urn: input.commit_urn,
      author: input.author,
      expected_version: input.expected_version,
      ...(input.transaction_time !== undefined ? { transaction_time: input.transaction_time } : {}),
      ...(input.valid_from !== undefined ? { valid_from: input.valid_from } : {}),
      ...(input.valid_to !== undefined ? { valid_to: input.valid_to } : {}),
    });
  }

  async getTagDetails(
    input: { tag_urn: string; valid_at?: string | undefined; transaction_as_of?: string | undefined },
  ) {
    return await this.registry.getTagDetails(input);
  }

  async createTag(input: CreateTagInput) {
    return await this.registry.createTag({
      tag_name: input.tag_name,
      commit_urn: input.commit_urn,
      author: input.author,
      ...(input.immutable_reason !== undefined
        ? { immutable_reason: input.immutable_reason }
        : {}),
      ...(input.transaction_time !== undefined
        ? { transaction_time: input.transaction_time }
        : {}),
      ...(input.valid_from !== undefined ? { valid_from: input.valid_from } : {}),
      ...(input.valid_to !== undefined ? { valid_to: input.valid_to } : {}),
    });
  }

  async listTags(input?: { commit_urn?: string | undefined; valid_at?: string | undefined; transaction_as_of?: string | undefined }) {
    return await this.registry.listTags(input);
  }

  async getWorkspaceDetails(
    input: { workspace_urn: string; valid_at?: string | undefined; transaction_as_of?: string | undefined },
  ) {
    return await this.registry.getWorkspaceDetails(input);
  }

  async getWorkspaceHistory(
    input: { workspace_urn: string; valid_at?: string | undefined; transaction_as_of?: string | undefined },
  ) {
    return await this.registry.getWorkspaceHistory(input);
  }

  async listWorkspaces(
    input?: { base_commit_urn?: string | undefined; valid_at?: string | undefined; transaction_as_of?: string | undefined },
  ) {
    return await this.registry.listWorkspaces(input);
  }

  async createWorkspace(input: CreateWorkspaceInput) {
    return await this.registry.createWorkspace({
      workspace_id: input.workspace_id,
      base_commit_urn: input.base_commit_urn,
      owner: input.owner,
      ...(input.expires_at !== undefined ? { expires_at: input.expires_at } : {}),
      ...(input.promotion_path !== undefined
        ? { promotion_path: input.promotion_path }
        : {}),
      ...(input.transaction_time !== undefined
        ? { transaction_time: input.transaction_time }
        : {}),
      ...(input.valid_from !== undefined ? { valid_from: input.valid_from } : {}),
      ...(input.valid_to !== undefined ? { valid_to: input.valid_to } : {}),
    });
  }

  async transitionWorkspace(input: { workspace_id: string } & TransitionWorkspaceInput) {
    return await this.registry.transitionWorkspace({
      workspace_id: input.workspace_id,
      status: input.status,
      author: input.author,
      expected_version: input.expected_version,
      ...(input.promotion_path !== undefined ? { promotion_path: input.promotion_path } : {}),
      ...(input.transaction_time !== undefined ? { transaction_time: input.transaction_time } : {}),
      ...(input.valid_from !== undefined ? { valid_from: input.valid_from } : {}),
      ...(input.valid_to !== undefined ? { valid_to: input.valid_to } : {}),
    });
  }

  async expireDueWorkspaces(input: ExpireDueWorkspacesInput) {
    return await this.registry.expireDueWorkspaces({
      author: input.author,
      ...(input.as_of !== undefined ? { as_of: input.as_of } : {}),
      ...(input.limit !== undefined ? { limit: input.limit } : {}),
    });
  }

  async createArtifactManifest(input: CreateArtifactManifestInput) {
    return await this.registry.createArtifactManifest({
      manifest_id: input.manifest_id,
      author: input.author,
      artifact_blobs: input.artifact_blobs.map((blob) => ({
        content: blob.content,
        encoding: blob.encoding,
        ...(blob.media_type !== undefined ? { media_type: blob.media_type } : {}),
        ...(blob.original_path !== undefined
          ? { original_path: blob.original_path }
          : {}),
      })),
    });
  }

  async listArtifactManifests() {
    return await this.registry.listArtifactManifests();
  }

  async getArtifactManifestDetails(input: { manifest_urn: string }) {
    return await this.registry.getArtifactManifestDetails(input);
  }

  async getArtifactManifestDiff(input: {
    manifest_urn: string;
    base_manifest_urn?: string | undefined;
  }) {
    return await this.registry.getArtifactManifestDiff({
      manifest_urn: input.manifest_urn,
      ...(input.base_manifest_urn !== undefined
        ? { base_manifest_urn: input.base_manifest_urn }
        : {}),
    });
  }

  async createRetentionRoot(input: CreateRetentionRootInput) {
    return await this.registry.createRetentionRoot({
      root_id: input.root_id,
      root_kind: input.root_kind,
      ...(input.description !== undefined ? { description: input.description } : {}),
      ...(input.commit_urns !== undefined ? { commit_urns: input.commit_urns } : {}),
      ...(input.blob_urns !== undefined ? { blob_urns: input.blob_urns } : {}),
    });
  }

  async listRetentionRoots() {
    return await this.registry.listRetentionRoots();
  }

  async analyzeRetentionRoot(
    input: { retention_root_urn: string; valid_at?: string | undefined; transaction_as_of?: string | undefined },
  ) {
    return await this.registry.analyzeRetentionRoot(input);
  }

  async previewGcPlan(
    input: { retention_root_urn: string; valid_at?: string | undefined; transaction_as_of?: string | undefined },
  ) {
    return await this.registry.previewGcPlan(input);
  }

  async listGcJobs() {
    return await this.registry.listGcJobs();
  }

  async getGcJobDetails(input: { gc_job_urn: string }) {
    return await this.registry.getGcJobDetails(input);
  }

  async getGcJobExecutions(input: { gc_job_urn: string }) {
    return await this.registry.getGcJobExecutions(input);
  }

  async getGcJobReclamationPreview(input: { gc_job_urn: string }) {
    return await this.registry.getGcJobReclamationPreview(input);
  }

  async getGcJobReclamations(input: { gc_job_urn: string }) {
    return await this.registry.getGcJobReclamations(input);
  }

  async getGcJobReclamationApprovals(input: { gc_job_urn: string }) {
    return await this.registry.getGcJobReclamationApprovals(input);
  }

  async submitGcJobReclamationApproval(
    input: { job_id: string } & SubmitGcJobReclamationApprovalInput,
  ) {
    return await this.registry.submitGcJobReclamationApproval({
      job_id: input.job_id,
      author: input.author,
      decision: input.decision,
      expected_execution_version: input.expected_execution_version,
      expected_plan_digest: input.expected_plan_digest,
      ...(input.note !== undefined ? { note: input.note } : {}),
      ...(input.signature !== undefined ? { signature: input.signature } : {}),
    });
  }

  async reclaimGcJob(input: { job_id: string } & ReclaimGcJobInput) {
    return await this.registry.reclaimGcJob({
      job_id: input.job_id,
      author: input.author,
      expected_execution_version: input.expected_execution_version,
      expected_plan_digest: input.expected_plan_digest,
      confirm_job_id: input.confirm_job_id,
    });
  }

  async createGcJob(input: {
    job_id: string;
    author: string;
    retention_root_urns: string[];
    grace_period_days?: number;
    reclamation_approval_required?: boolean;
    reclamation_approval_quorum?: number;
    reclamation_approval_policy_id?: string;
    reclamation_approval_policy_version?: string;
    reclamation_approval_require_signatures?: boolean;
  }) {
    return await this.registry.createGcJob({
      job_id: input.job_id,
      author: input.author,
      retention_root_urns: input.retention_root_urns,
      ...(typeof input.grace_period_days === 'number' ? { grace_period_days: input.grace_period_days } : {}),
      ...(typeof input.reclamation_approval_required === 'boolean'
        ? { reclamation_approval_required: input.reclamation_approval_required }
        : {}),
      ...(typeof input.reclamation_approval_quorum === 'number'
        ? { reclamation_approval_quorum: input.reclamation_approval_quorum }
        : {}),
      ...(typeof input.reclamation_approval_policy_id === 'string'
        ? { reclamation_approval_policy_id: input.reclamation_approval_policy_id }
        : {}),
      ...(typeof input.reclamation_approval_policy_version === 'string'
        ? { reclamation_approval_policy_version: input.reclamation_approval_policy_version }
        : {}),
      ...(typeof input.reclamation_approval_require_signatures === 'boolean'
        ? {
            reclamation_approval_require_signatures:
              input.reclamation_approval_require_signatures,
          }
        : {}),
    });
  }

  async executeGcJob(input: { job_id: string; author: string }) {
    return await this.registry.executeGcJob(input);
  }

  async replanGcJob(input: { job_id: string; author: string; expected_version: number }) {
    return await this.registry.replanGcJob(input);
  }

  async createDraftWorkspaceFromRef(input: { ref_name: string; workspace_id: string } & CreateDraftWorkspaceFromRefInput) {
    return await this.registry.createDraftWorkspaceFromRef({
      ref_name: input.ref_name,
      workspace_id: input.workspace_id,
      owner: input.owner,
      ...(input.expires_at ? { expires_at: input.expires_at } : {}),
      ...(input.promotion_path ? { promotion_path: input.promotion_path } : {}),
      ...(input.transaction_time !== undefined ? { transaction_time: input.transaction_time } : {}),
      ...(input.valid_from !== undefined ? { valid_from: input.valid_from } : {}),
      ...(input.valid_to !== undefined ? { valid_to: input.valid_to } : {}),
    });
  }
}
