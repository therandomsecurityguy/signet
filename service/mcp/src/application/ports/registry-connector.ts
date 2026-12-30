import type { ExecutionContext } from './warehouse-connector.js';
import type {
  RegistryGetAgentInput,
  RegistryGetAgentOutput,
} from '../../contracts/tools/registry-get-agent.js';
import type {
  RegistryGetAgentGateHintsInput,
  RegistryGetAgentGateHintsOutput,
} from '../../contracts/tools/registry-get-agent-gate-hints.js';
import type {
  RegistryListAgentVersionsInput,
  RegistryListAgentVersionsOutput,
} from '../../contracts/tools/registry-list-agent-versions.js';
import type {
  RegistryGetActiveAgentVersionInput,
  RegistryGetActiveAgentVersionOutput,
} from '../../contracts/tools/registry-get-active-agent-version.js';
import type {
  RegistryListSkillVersionsInput,
  RegistryListSkillVersionsOutput,
} from '../../contracts/tools/registry-list-skill-versions.js';
import type {
  RegistryGetSkillVersionInput,
  RegistryGetSkillVersionOutput,
} from '../../contracts/tools/registry-get-skill-version.js';
import type {
  RegistryGetActiveSkillVersionInput,
  RegistryGetActiveSkillVersionOutput,
} from '../../contracts/tools/registry-get-active-skill-version.js';
import type {
  RegistryGetSkillGateHintsInput,
  RegistryGetSkillGateHintsOutput,
} from '../../contracts/tools/registry-get-skill-gate-hints.js';
import type {
  RegistryGetArtifactInput,
  RegistryGetArtifactOutput,
} from '../../contracts/tools/registry-get-artifact.js';
import type {
  RegistryGetArtifactRetentionInput,
  RegistryGetArtifactRetentionOutput,
} from '../../contracts/tools/registry-get-artifact-retention.js';
import type {
  RegistryGetProvenanceInput,
  RegistryGetProvenanceOutput,
} from '../../contracts/tools/registry-get-provenance.js';
import type {
  RegistryGetGraphSubgraphInput,
  RegistryGetGraphSubgraphOutput,
} from '../../contracts/tools/registry-get-graph-subgraph.js';
import type {
  RegistryListCommitsInput,
  RegistryListCommitsOutput,
} from '../../contracts/tools/registry-list-commits.js';
import type {
  RegistryGetCommitInput,
  RegistryGetCommitOutput,
} from '../../contracts/tools/registry-get-commit.js';
import type {
  RegistryGetCommitDiffInput,
  RegistryGetCommitDiffOutput,
} from '../../contracts/tools/registry-get-commit-diff.js';
import type {
  RegistryGetCommitAncestryInput,
  RegistryGetCommitAncestryOutput,
} from '../../contracts/tools/registry-get-commit-ancestry.js';
import type {
  RegistryGetCommitDescendantsInput,
  RegistryGetCommitDescendantsOutput,
} from '../../contracts/tools/registry-get-commit-descendants.js';
import type {
  RegistryGetCommitMergeBaseInput,
  RegistryGetCommitMergeBaseOutput,
} from '../../contracts/tools/registry-get-commit-merge-base.js';
import type {
  RegistryGetCommitRangeInput,
  RegistryGetCommitRangeOutput,
} from '../../contracts/tools/registry-get-commit-range.js';
import type {
  RegistryGetPointerTimelineInput,
  RegistryGetPointerTimelineOutput,
} from '../../contracts/tools/registry-get-pointer-timeline.js';
import type {
  RegistryListRefsInput,
  RegistryListRefsOutput,
} from '../../contracts/tools/registry-list-refs.js';
import type {
  RegistryGetRefInput,
  RegistryGetRefOutput,
} from '../../contracts/tools/registry-get-ref.js';
import type {
  RegistryListRefHistoryInput,
  RegistryListRefHistoryOutput,
} from '../../contracts/tools/registry-list-ref-history.js';
import type {
  RegistryListTagsInput,
  RegistryListTagsOutput,
} from '../../contracts/tools/registry-list-tags.js';
import type {
  RegistryGetTagInput,
  RegistryGetTagOutput,
} from '../../contracts/tools/registry-get-tag.js';
import type {
  RegistryListWorkspacesInput,
  RegistryListWorkspacesOutput,
} from '../../contracts/tools/registry-list-workspaces.js';
import type {
  RegistryGetWorkspaceInput,
  RegistryGetWorkspaceOutput,
} from '../../contracts/tools/registry-get-workspace.js';
import type {
  RegistryListWorkspaceHistoryInput,
  RegistryListWorkspaceHistoryOutput,
} from '../../contracts/tools/registry-list-workspace-history.js';
import type {
  RegistryListArtifactManifestsInput,
  RegistryListArtifactManifestsOutput,
} from '../../contracts/tools/registry-list-artifact-manifests.js';
import type {
  RegistryGetArtifactManifestInput,
  RegistryGetArtifactManifestOutput,
} from '../../contracts/tools/registry-get-artifact-manifest.js';
import type {
  RegistryGetArtifactManifestDiffInput,
  RegistryGetArtifactManifestDiffOutput,
} from '../../contracts/tools/registry-get-artifact-manifest-diff.js';
import type {
  RegistryListRetentionRootsInput,
  RegistryListRetentionRootsOutput,
} from '../../contracts/tools/registry-list-retention-roots.js';
import type {
  RegistryAnalyzeRetentionRootInput,
  RegistryAnalyzeRetentionRootOutput,
} from '../../contracts/tools/registry-analyze-retention-root.js';
import type {
  RegistryPreviewGcPlanInput,
  RegistryPreviewGcPlanOutput,
} from '../../contracts/tools/registry-preview-gc-plan.js';
import type {
  RegistryListGcJobsInput,
  RegistryListGcJobsOutput,
} from '../../contracts/tools/registry-list-gc-jobs.js';
import type {
  RegistryGetGcJobInput,
  RegistryGetGcJobOutput,
} from '../../contracts/tools/registry-get-gc-job.js';
import type {
  RegistryListGcJobExecutionsInput,
  RegistryListGcJobExecutionsOutput,
} from '../../contracts/tools/registry-list-gc-job-executions.js';
import type {
  RegistryGetGcJobReclamationPreviewInput,
  RegistryGetGcJobReclamationPreviewOutput,
} from '../../contracts/tools/registry-get-gc-job-reclamation-preview.js';
import type {
  RegistryListGcJobReclamationsInput,
  RegistryListGcJobReclamationsOutput,
} from '../../contracts/tools/registry-list-gc-job-reclamations.js';
import type {
  RegistryListGcJobReclamationApprovalsInput,
  RegistryListGcJobReclamationApprovalsOutput,
} from '../../contracts/tools/registry-list-gc-job-reclamation-approvals.js';
import type {
  RegistryGetSkillInput,
  RegistryGetSkillOutput,
} from '../../contracts/tools/registry-get-skill.js';
import type {
  RegistryListAgentsInput,
  RegistryListAgentsOutput,
} from '../../contracts/tools/registry-list-agents.js';
import type {
  RegistryListSkillsInput,
  RegistryListSkillsOutput,
} from '../../contracts/tools/registry-list-skills.js';
import type {
  RegistrySearchInput,
  RegistrySearchOutput,
} from '../../contracts/tools/registry-search.js';
import type {
  RegistryVerifyPublicationInput,
  RegistryVerifyPublicationOutput,
} from '../../contracts/tools/registry-verify-publication.js';
import type {
  RegistryGetAttestationsInput,
  RegistryGetAttestationsOutput,
} from '../../contracts/tools/registry-get-attestations.js';
import type {
  RegistryGetOntologyCurrentInput,
  RegistryGetOntologyCurrentOutput,
} from '../../contracts/tools/registry-get-ontology-current.js';
import type {
  RegistryGetOntologyDriftInput,
  RegistryGetOntologyDriftOutput,
} from '../../contracts/tools/registry-get-ontology-drift.js';
import type {
  RegistryGetOntologyImpactInput,
  RegistryGetOntologyImpactOutput,
} from '../../contracts/tools/registry-get-ontology-impact.js';
import type {
  RegistryGetPublishedOntologyImpactInput,
  RegistryGetPublishedOntologyImpactOutput,
} from '../../contracts/tools/registry-get-published-ontology-impact.js';
import type {
  RegistryGetLatestPublishedOntologyImpactInput,
  RegistryGetLatestPublishedOntologyImpactOutput,
} from '../../contracts/tools/registry-get-latest-published-ontology-impact.js';
import type {
  RegistryListPendingReviewsInput,
  RegistryListPendingReviewsOutput,
} from '../../contracts/tools/registry-list-pending-reviews.js';
import type {
  RegistryListTasksInput,
  RegistryListTasksOutput,
} from '../../contracts/tools/registry-list-tasks.js';
import type {
  RegistryGetTaskInput,
  RegistryGetTaskOutput,
} from '../../contracts/tools/registry-get-task.js';
import type {
  RegistryListAdvisoriesInput,
  RegistryListAdvisoriesOutput,
} from '../../contracts/tools/registry-list-advisories.js';
import type {
  RegistryGetAdvisoryInput,
  RegistryGetAdvisoryOutput,
} from '../../contracts/tools/registry-get-advisory.js';
import type {
  RegistryListPolicyPackagesInput,
  RegistryListPolicyPackagesOutput,
} from '../../contracts/tools/registry-list-policy-packages.js';
import type {
  RegistryGetPolicyPackageInput,
  RegistryGetPolicyPackageOutput,
} from '../../contracts/tools/registry-get-policy-package.js';
import type {
  RegistrySimulatePolicyPackageInput,
  RegistrySimulatePolicyPackageOutput,
} from '../../contracts/tools/registry-simulate-policy-package.js';
import type {
  RegistryListOntologyPackagesInput,
  RegistryListOntologyPackagesOutput,
} from '../../contracts/tools/registry-list-ontology-packages.js';
import type {
  RegistryGetOntologyPackageInput,
  RegistryGetOntologyPackageOutput,
} from '../../contracts/tools/registry-get-ontology-package.js';
import type {
  RegistryListDeFactoTermsInput,
  RegistryListDeFactoTermsOutput,
} from '../../contracts/tools/registry-list-de-facto-terms.js';
import type {
  RegistryGetDeFactoTermsAnalysisInput,
  RegistryGetDeFactoTermsAnalysisOutput,
} from '../../contracts/tools/registry-get-de-facto-terms-analysis.js';
import type {
  RegistryGetUsageSignalInput,
  RegistryGetUsageSignalOutput,
} from '../../contracts/tools/registry-get-usage-signal.js';
import type {
  RegistryGetUsageFeedbackInput,
  RegistryGetUsageFeedbackOutput,
} from '../../contracts/tools/registry-get-usage-feedback.js';
import type {
  RegistryGetAttentionInput,
  RegistryGetAttentionOutput,
} from '../../contracts/tools/registry-get-attention.js';
import type {
  RegistryListPublicKeysInput,
  RegistryListPublicKeysOutput,
} from '../../contracts/tools/registry-list-public-keys.js';
import type {
  RegistryGetPublicKeyInput,
  RegistryGetPublicKeyOutput,
} from '../../contracts/tools/registry-get-public-key.js';
import type {
  RegistryGetTrustRootPostureInput,
  RegistryGetTrustRootPostureOutput,
} from '../../contracts/tools/registry-get-trust-root-posture.js';
import type {
  RegistryGetWitnessCoverageInput,
  RegistryGetWitnessCoverageOutput,
} from '../../contracts/tools/registry-get-witness-coverage.js';
import type {
  RegistryGetGovernanceTransparencyComparisonInput,
  RegistryGetGovernanceTransparencyComparisonOutput,
} from '../../contracts/tools/registry-get-governance-transparency-comparison.js';
import type {
  RegistryGetGovernanceLogInput,
  RegistryGetGovernanceLogOutput,
} from '../../contracts/tools/registry-get-governance-log.js';
import type {
  RegistryGetGovernanceLogProofInput,
  RegistryGetGovernanceLogProofOutput,
} from '../../contracts/tools/registry-get-governance-log-proof.js';
import type {
  RegistryGetGovernanceLogReplayInput,
  RegistryGetGovernanceLogReplayOutput,
} from '../../contracts/tools/registry-get-governance-log-replay.js';
import type {
  RegistryListEventsInput,
  RegistryListEventsOutput,
} from '../../contracts/tools/registry-list-events.js';
import type {
  RegistryListTransparencyLogsInput,
  RegistryListTransparencyLogsOutput,
} from '../../contracts/tools/registry-list-transparency-logs.js';
import type {
  RegistryGetTransparencyLogInput,
  RegistryGetTransparencyLogOutput,
} from '../../contracts/tools/registry-get-transparency-log.js';
import type {
  RegistryGetTransparencyLogVerificationInput,
  RegistryGetTransparencyLogVerificationOutput,
} from '../../contracts/tools/registry-get-transparency-log-verification.js';
import type {
  RegistryGetTransparencyLogTimelineInput,
  RegistryGetTransparencyLogTimelineOutput,
} from '../../contracts/tools/registry-get-transparency-log-timeline.js';
import type {
  RegistryGetRecertificationQueueInput,
  RegistryGetRecertificationQueueOutput,
} from '../../contracts/tools/registry-get-recertification-queue.js';
import type {
  RegistryListRevalidationJobsInput,
  RegistryListRevalidationJobsOutput,
} from '../../contracts/tools/registry-list-revalidation-jobs.js';
import type {
  RegistryGetRevalidationJobInput,
  RegistryGetRevalidationJobOutput,
} from '../../contracts/tools/registry-get-revalidation-job.js';
import type {
  RegistryGetTufStatusInput,
  RegistryGetTufStatusOutput,
} from '../../contracts/tools/registry-get-tuf-status.js';
import type {
  RegistryGetTufMetadataInput,
  RegistryGetTufMetadataOutput,
} from '../../contracts/tools/registry-get-tuf-metadata.js';
import type {
  RegistryGetTufTargetContentInput,
  RegistryGetTufTargetContentOutput,
} from '../../contracts/tools/registry-get-tuf-target-content.js';
import type {
  RegistryVerifyTufTargetInput,
  RegistryVerifyTufTargetOutput,
} from '../../contracts/tools/registry-verify-tuf-target.js';

export interface RegistryConnector {
  listAgents(input: RegistryListAgentsInput, ctx: ExecutionContext): Promise<RegistryListAgentsOutput>;
  getAgent(input: RegistryGetAgentInput, ctx: ExecutionContext): Promise<RegistryGetAgentOutput>;
  getAgentGateHints(
    input: RegistryGetAgentGateHintsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetAgentGateHintsOutput>;
  listAgentVersions(
    input: RegistryListAgentVersionsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListAgentVersionsOutput>;
  getActiveAgentVersion(
    input: RegistryGetActiveAgentVersionInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetActiveAgentVersionOutput>;
  listSkills(input: RegistryListSkillsInput, ctx: ExecutionContext): Promise<RegistryListSkillsOutput>;
  getSkill(input: RegistryGetSkillInput, ctx: ExecutionContext): Promise<RegistryGetSkillOutput>;
  getSkillGateHints(
    input: RegistryGetSkillGateHintsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetSkillGateHintsOutput>;
  listSkillVersions(
    input: RegistryListSkillVersionsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListSkillVersionsOutput>;
  getSkillVersion(
    input: RegistryGetSkillVersionInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetSkillVersionOutput>;
  getActiveSkillVersion(
    input: RegistryGetActiveSkillVersionInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetActiveSkillVersionOutput>;
  getArtifact(
    input: RegistryGetArtifactInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetArtifactOutput>;
  getArtifactRetention(
    input: RegistryGetArtifactRetentionInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetArtifactRetentionOutput>;
  getProvenance(
    input: RegistryGetProvenanceInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetProvenanceOutput>;
  getGraphSubgraph(
    input: RegistryGetGraphSubgraphInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetGraphSubgraphOutput>;
  listCommits(
    input: RegistryListCommitsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListCommitsOutput>;
  getCommit(input: RegistryGetCommitInput, ctx: ExecutionContext): Promise<RegistryGetCommitOutput>;
  getCommitDiff(
    input: RegistryGetCommitDiffInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetCommitDiffOutput>;
  getCommitAncestry(
    input: RegistryGetCommitAncestryInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetCommitAncestryOutput>;
  getCommitDescendants(
    input: RegistryGetCommitDescendantsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetCommitDescendantsOutput>;
  getCommitMergeBase(
    input: RegistryGetCommitMergeBaseInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetCommitMergeBaseOutput>;
  getCommitRange(
    input: RegistryGetCommitRangeInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetCommitRangeOutput>;
  getPointerTimeline(
    input: RegistryGetPointerTimelineInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetPointerTimelineOutput>;
  listRefs(input: RegistryListRefsInput, ctx: ExecutionContext): Promise<RegistryListRefsOutput>;
  getRef(input: RegistryGetRefInput, ctx: ExecutionContext): Promise<RegistryGetRefOutput>;
  listRefHistory(
    input: RegistryListRefHistoryInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListRefHistoryOutput>;
  listTags(input: RegistryListTagsInput, ctx: ExecutionContext): Promise<RegistryListTagsOutput>;
  getTag(input: RegistryGetTagInput, ctx: ExecutionContext): Promise<RegistryGetTagOutput>;
  listWorkspaces(
    input: RegistryListWorkspacesInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListWorkspacesOutput>;
  getWorkspace(
    input: RegistryGetWorkspaceInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetWorkspaceOutput>;
  listWorkspaceHistory(
    input: RegistryListWorkspaceHistoryInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListWorkspaceHistoryOutput>;
  listArtifactManifests(
    input: RegistryListArtifactManifestsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListArtifactManifestsOutput>;
  getArtifactManifest(
    input: RegistryGetArtifactManifestInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetArtifactManifestOutput>;
  getArtifactManifestDiff(
    input: RegistryGetArtifactManifestDiffInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetArtifactManifestDiffOutput>;
  listRetentionRoots(
    input: RegistryListRetentionRootsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListRetentionRootsOutput>;
  analyzeRetentionRoot(
    input: RegistryAnalyzeRetentionRootInput,
    ctx: ExecutionContext,
  ): Promise<RegistryAnalyzeRetentionRootOutput>;
  previewGcPlan(
    input: RegistryPreviewGcPlanInput,
    ctx: ExecutionContext,
  ): Promise<RegistryPreviewGcPlanOutput>;
  listGcJobs(
    input: RegistryListGcJobsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListGcJobsOutput>;
  getGcJob(
    input: RegistryGetGcJobInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetGcJobOutput>;
  listGcJobExecutions(
    input: RegistryListGcJobExecutionsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListGcJobExecutionsOutput>;
  getGcJobReclamationPreview(
    input: RegistryGetGcJobReclamationPreviewInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetGcJobReclamationPreviewOutput>;
  listGcJobReclamations(
    input: RegistryListGcJobReclamationsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListGcJobReclamationsOutput>;
  listGcJobReclamationApprovals(
    input: RegistryListGcJobReclamationApprovalsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListGcJobReclamationApprovalsOutput>;
  listTasks(
    input: RegistryListTasksInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListTasksOutput>;
  getTask(input: RegistryGetTaskInput, ctx: ExecutionContext): Promise<RegistryGetTaskOutput>;
  verifyPublication(
    input: RegistryVerifyPublicationInput,
    ctx: ExecutionContext,
  ): Promise<RegistryVerifyPublicationOutput>;
  getAttestations(
    input: RegistryGetAttestationsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetAttestationsOutput>;
  listAdvisories(
    input: RegistryListAdvisoriesInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListAdvisoriesOutput>;
  getAdvisory(
    input: RegistryGetAdvisoryInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetAdvisoryOutput>;
  listPolicyPackages(
    input: RegistryListPolicyPackagesInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListPolicyPackagesOutput>;
  getPolicyPackage(
    input: RegistryGetPolicyPackageInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetPolicyPackageOutput>;
  simulatePolicyPackage(
    input: RegistrySimulatePolicyPackageInput,
    ctx: ExecutionContext,
  ): Promise<RegistrySimulatePolicyPackageOutput>;
  listOntologyPackages(
    input: RegistryListOntologyPackagesInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListOntologyPackagesOutput>;
  getOntologyPackage(
    input: RegistryGetOntologyPackageInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetOntologyPackageOutput>;
  listDeFactoTerms(
    input: RegistryListDeFactoTermsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListDeFactoTermsOutput>;
  getDeFactoTermsAnalysis(
    input: RegistryGetDeFactoTermsAnalysisInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetDeFactoTermsAnalysisOutput>;
  getUsageSignal(
    input: RegistryGetUsageSignalInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetUsageSignalOutput>;
  getUsageFeedback(
    input: RegistryGetUsageFeedbackInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetUsageFeedbackOutput>;
  getOntologyCurrent(
    input: RegistryGetOntologyCurrentInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetOntologyCurrentOutput>;
  getOntologyDrift(
    input: RegistryGetOntologyDriftInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetOntologyDriftOutput>;
  getOntologyImpact(
    input: RegistryGetOntologyImpactInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetOntologyImpactOutput>;
  getPublishedOntologyImpact(
    input: RegistryGetPublishedOntologyImpactInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetPublishedOntologyImpactOutput>;
  getLatestPublishedOntologyImpact(
    input: RegistryGetLatestPublishedOntologyImpactInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetLatestPublishedOntologyImpactOutput>;
  listPendingReviews(
    input: RegistryListPendingReviewsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListPendingReviewsOutput>;
  getAttention(
    input: RegistryGetAttentionInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetAttentionOutput>;
  listPublicKeys(
    input: RegistryListPublicKeysInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListPublicKeysOutput>;
  getPublicKey(
    input: RegistryGetPublicKeyInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetPublicKeyOutput>;
  getTrustRootPosture(
    input: RegistryGetTrustRootPostureInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetTrustRootPostureOutput>;
  getWitnessCoverage(
    input: RegistryGetWitnessCoverageInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetWitnessCoverageOutput>;
  getGovernanceTransparencyComparison(
    input: RegistryGetGovernanceTransparencyComparisonInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetGovernanceTransparencyComparisonOutput>;
  getGovernanceLog(
    input: RegistryGetGovernanceLogInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetGovernanceLogOutput>;
  getGovernanceLogProof(
    input: RegistryGetGovernanceLogProofInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetGovernanceLogProofOutput>;
  getGovernanceLogReplay(
    input: RegistryGetGovernanceLogReplayInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetGovernanceLogReplayOutput>;
  listEvents(
    input: RegistryListEventsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListEventsOutput>;
  listTransparencyLogs(
    input: RegistryListTransparencyLogsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListTransparencyLogsOutput>;
  getTransparencyLog(
    input: RegistryGetTransparencyLogInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetTransparencyLogOutput>;
  getTransparencyLogVerification(
    input: RegistryGetTransparencyLogVerificationInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetTransparencyLogVerificationOutput>;
  getTransparencyLogTimeline(
    input: RegistryGetTransparencyLogTimelineInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetTransparencyLogTimelineOutput>;
  getRecertificationQueue(
    input: RegistryGetRecertificationQueueInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetRecertificationQueueOutput>;
  listRevalidationJobs(
    input: RegistryListRevalidationJobsInput,
    ctx: ExecutionContext,
  ): Promise<RegistryListRevalidationJobsOutput>;
  getRevalidationJob(
    input: RegistryGetRevalidationJobInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetRevalidationJobOutput>;
  getTufStatus(
    input: RegistryGetTufStatusInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetTufStatusOutput>;
  getTufMetadata(
    input: RegistryGetTufMetadataInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetTufMetadataOutput>;
  getTufTargetContent(
    input: RegistryGetTufTargetContentInput,
    ctx: ExecutionContext,
  ): Promise<RegistryGetTufTargetContentOutput>;
  verifyTufTarget(
    input: RegistryVerifyTufTargetInput,
    ctx: ExecutionContext,
  ): Promise<RegistryVerifyTufTargetOutput>;
  search(input: RegistrySearchInput, ctx: ExecutionContext): Promise<RegistrySearchOutput>;
}

