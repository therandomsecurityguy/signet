import type { ArtifactStore } from '../../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import { TimeAwareRegistryError } from '../../../../registry/application/time-aware/errors/time-aware-registry-error.js';
import { CasIntegrityError } from '../../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { GraphStore } from '../../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import { DefaultRegistryService } from '../../../../registry/application/services/default-registry-service.js';
import { TufMetadataService } from '../../../../registry/application/services/tuf-metadata-service.js';
import { DefaultTimeAwareRegistry } from '../../../../registry/application/time-aware/services/default-time-aware-registry.js';
import type { TimeAwareRegistry } from '../../../../registry/application/time-aware/ports/time-aware-registry.js';
import {
  artifactManifestUrn,
  commitUrn,
  gcJobUrn,
  refUrn,
  retentionRootUrn,
  tagUrn,
  workspaceUrn,
} from '../../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
import { AttentionInboxService } from '../../../../registry/application/services/attention-inbox.js';
import { computeFreshness, freshnessInputFromProperties } from '../../../../registry/application/services/freshness.js';
import { effectiveNamespaceId } from '../../../../registry/domain/signet/db/graph/freeform/registry/namespaces.js';
import {
  agentVersionUrn,
  skillVersionUrn,
} from '../../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';
import type { RegistryConnector } from '../../application/ports/registry-connector.js';
import type { ExecutionContext } from '../../application/ports/warehouse-connector.js';
import type {
  RegistryVerifyPublicationInput,
  RegistryVerifyPublicationOutput,
} from '../../contracts/tools/registry-verify-publication.js';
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
  RegistryGetAttestationsInput,
  RegistryGetAttestationsOutput,
} from '../../contracts/tools/registry-get-attestations.js';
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
import {
  mapOntologyGovernanceError,
  ontologyPackageNotFoundError,
} from './ontology-governance-error-mapping.js';
import { mapTufReadError } from './tuf-metadata-error-mapping.js';
import {
  mapTransparencyReadError,
  transparencyLogNotFoundError,
} from './transparency-error-mapping.js';
import { revalidationJobNotFoundError } from './revalidation-error-mapping.js';
import { governanceLogLeafNotFoundError } from './governance-log-error-mapping.js';
import { taskNotFoundError } from './task-error-mapping.js';
import { advisoryNotFoundError } from './advisory-error-mapping.js';
import {
  mapPolicyPackageError,
  policyPackageNotFoundError,
} from './policy-error-mapping.js';
import { usageFeedbackPublicationNotFoundError } from './usage-error-mapping.js';
import {
  agentVersionNotFoundError,
  skillVersionNotFoundError,
} from './gate-hints-error-mapping.js';
import { publicKeyNotFoundError } from './public-key-error-mapping.js';
import { graphRootNotFoundError } from './graph-subgraph-error-mapping.js';
import { artifactNotFoundError, resolveArtifactSha256 } from './artifact-retention.js';
import {
  agentActiveVersionNotFoundError,
  skillActiveVersionNotFoundError,
} from './version-error-mapping.js';
import {
  artifactManifestNotFoundError,
  commitNotFoundError,
  gcJobNotFoundError,
  refNotFoundError,
  retentionRootNotFoundError,
  tagNotFoundError,
  workspaceNotFoundError,
} from './time-aware-error-mapping.js';
import { temporalQuery } from './time-aware-reads.js';
import { parseTufDocumentObject } from './tuf-metadata-read.js';
import { toVerifyPublicationOutput } from './publication-verification-output.js';
import type { RegistryReadGate } from './read-gate.js';
import { artifactUrn } from '../../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
import type {
  RegistryGetAgentInput,
  RegistryGetAgentOutput,
} from '../../contracts/tools/registry-get-agent.js';
import type {
  RegistryGetArtifactInput,
  RegistryGetArtifactOutput,
} from '../../contracts/tools/registry-get-artifact.js';
import type {
  RegistryGetArtifactRetentionInput,
  RegistryGetArtifactRetentionOutput,
} from '../../contracts/tools/registry-get-artifact-retention.js';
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
  RegistrySearchInput,
  RegistrySearchOutput,
} from '../../contracts/tools/registry-search.js';

export class InMemoryRegistryConnector implements RegistryConnector {
  // Verification semantics live in the registry core. Rather than duplicating
  // them (and drifting), this double runs the real service over its own
  // graph/CAS, which is exactly what production wiring uses.
  private readonly verifier: DefaultRegistryService;
  private readonly tuf: TufMetadataService;
  private readonly timeAware: TimeAwareRegistry;

  constructor(
    private readonly deps: {
      graph: GraphStore;
      cas: ArtifactStore;
    },
    private readonly readGate: RegistryReadGate,
  ) {
    this.verifier = new DefaultRegistryService({ graph: deps.graph, cas: deps.cas });
    this.timeAware = new DefaultTimeAwareRegistry({
      graph: deps.graph,
      cas: deps.cas,
      additional_reclamation_graphs: [],
    });
    this.tuf = new TufMetadataService({
      graph: deps.graph,
      cas: deps.cas,
      registry: this.verifier,
      config: { enabled: false, bootstrap_root_sha256: {} },
    });
  }

  async listPendingReviews(
    _input: RegistryListPendingReviewsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListPendingReviewsOutput> {
    return await this.verifier.listPendingReviews();
  }

  async getAttention(
    input: RegistryGetAttentionInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetAttentionOutput> {
    return new AttentionInboxService(this.verifier).execute({
      ...(input.category !== undefined ? { category: input.category } : {}),
      ...(input.severity !== undefined ? { severity: input.severity } : {}),
      ...(input.expiring_within_days !== undefined
        ? { expiring_within_days: input.expiring_within_days }
        : {}),
    });
  }

  async listPublicKeys(
    input: RegistryListPublicKeysInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListPublicKeysOutput> {
    return await this.verifier.listTrustedPublicKeys({
      ...(input.limit !== undefined ? { limit: input.limit } : {}),
      ...(input.offset !== undefined ? { offset: input.offset } : {}),
    });
  }

  async getPublicKey(
    input: RegistryGetPublicKeyInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetPublicKeyOutput> {
    const got = await this.verifier.getTrustedPublicKey({ key_ref: input.key_ref });
    if (!got) throw publicKeyNotFoundError();
    return got;
  }

  async getTrustRootPosture(
    input: RegistryGetTrustRootPostureInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetTrustRootPostureOutput> {
    return await this.verifier.getTrustRootPosture(
      input.expiring_within_days !== undefined
        ? { expiring_within_days: input.expiring_within_days }
        : undefined,
    );
  }

  async getWitnessCoverage(
    input: RegistryGetWitnessCoverageInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetWitnessCoverageOutput> {
    return await this.verifier.getTransparencyWitnessCoverage(
      input.include_scoring !== undefined
        ? { include_scoring: input.include_scoring }
        : undefined,
    );
  }

  async getGovernanceTransparencyComparison(
    _input: RegistryGetGovernanceTransparencyComparisonInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetGovernanceTransparencyComparisonOutput> {
    try {
      return await this.verifier.compareGovernanceTransparencyLog();
    } catch (err) {
      throw mapTransparencyReadError(err) ?? err;
    }
  }

  async getGovernanceLog(
    _input: RegistryGetGovernanceLogInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetGovernanceLogOutput> {
    return await this.verifier.getGovernanceLogState();
  }

  async listEvents(
    input: RegistryListEventsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListEventsOutput> {
    return await this.verifier.getGovernanceEvents({
      ...(input.event_type !== undefined ? { event_type: input.event_type } : {}),
      ...(input.publication_urn !== undefined ? { publication_urn: input.publication_urn } : {}),
      ...(input.logical_key !== undefined ? { logical_key: input.logical_key } : {}),
      ...(input.since !== undefined ? { since: input.since } : {}),
      ...(input.until !== undefined ? { until: input.until } : {}),
      ...(input.after_position !== undefined ? { after_position: input.after_position } : {}),
      ...(input.limit !== undefined ? { limit: input.limit } : {}),
    });
  }

  async getGovernanceLogProof(
    input: RegistryGetGovernanceLogProofInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetGovernanceLogProofOutput> {
    const got = await this.verifier.getGovernanceLogProof({ leaf_index: input.leaf_index });
    if (!got) throw governanceLogLeafNotFoundError();
    return got;
  }

  async getGovernanceLogReplay(
    _input: RegistryGetGovernanceLogReplayInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetGovernanceLogReplayOutput> {
    return await this.verifier.replayGovernanceLog();
  }

  async listTransparencyLogs(
    input: RegistryListTransparencyLogsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListTransparencyLogsOutput> {
    return await this.verifier.listTransparencyLogs({
      ...(typeof input.limit === 'number' ? { limit: input.limit } : {}),
      ...(typeof input.offset === 'number' ? { offset: input.offset } : {}),
    });
  }

  async getTransparencyLog(
    input: RegistryGetTransparencyLogInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetTransparencyLogOutput> {
    const got = await this.verifier.getTransparencyLog({ log_id: input.log_id });
    if (!got) throw transparencyLogNotFoundError();
    return got;
  }

  async getTransparencyLogVerification(
    input: RegistryGetTransparencyLogVerificationInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetTransparencyLogVerificationOutput> {
    const got = await this.verifier.getTransparencyLogVerification({ log_id: input.log_id });
    if (!got) throw transparencyLogNotFoundError();
    return got;
  }

  async getTransparencyLogTimeline(
    input: RegistryGetTransparencyLogTimelineInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetTransparencyLogTimelineOutput> {
    const got = await this.verifier.getTransparencyLogTimeline({ log_id: input.log_id });
    if (!got) throw transparencyLogNotFoundError();
    return got;
  }

  async getRecertificationQueue(
    input: RegistryGetRecertificationQueueInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetRecertificationQueueOutput> {
    return await this.verifier.getRecertificationQueue({
      ...(input.state !== undefined ? { state: input.state } : {}),
      ...(input.entity_type !== undefined ? { entity_type: input.entity_type } : {}),
      ...(input.limit !== undefined ? { limit: input.limit } : {}),
      ...(input.offset !== undefined ? { offset: input.offset } : {}),
    });
  }

  async listRevalidationJobs(
    _input: RegistryListRevalidationJobsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListRevalidationJobsOutput> {
    return await this.verifier.listRevalidationJobs();
  }

  async getRevalidationJob(
    input: RegistryGetRevalidationJobInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetRevalidationJobOutput> {
    const got = await this.verifier.getRevalidationJob({ job_id: input.job_id });
    if (!got) throw revalidationJobNotFoundError();
    return { revalidation_job: got };
  }

  async getTufStatus(
    input: RegistryGetTufStatusInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetTufStatusOutput> {
    try {
      return await this.tuf.getStatus(input.repository_id);
    } catch (err) {
      throw mapTufReadError(err) ?? err;
    }
  }

  async getTufMetadata(
    input: RegistryGetTufMetadataInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetTufMetadataOutput> {
    try {
      const metadata = await this.tuf.getMetadata({
        repository_id: input.repository_id,
        role: input.role,
        ...(input.version !== undefined ? { version: input.version } : {}),
        ...(input.role_name !== undefined ? { role_name: input.role_name } : {}),
      });
      return {
        details: metadata.details,
        document: parseTufDocumentObject(metadata.text),
      };
    } catch (err) {
      throw mapTufReadError(err) ?? err;
    }
  }

  async getTufTargetContent(
    input: RegistryGetTufTargetContentInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetTufTargetContentOutput> {
    try {
      const target = await this.tuf.getTargetBytes({
        repository_id: input.repository_id,
        target_path: input.target_path,
      });
      return {
        repository_id: input.repository_id,
        target_path: input.target_path,
        target_sha256: target.target_sha256,
        length: target.length,
        document: parseTufDocumentObject(
          target.text,
          'TUF target content document is invalid.',
        ),
      };
    } catch (err) {
      throw (
        mapTufReadError(err, {
          documentSafeMessage: 'TUF target content document is invalid.',
        }) ?? err
      );
    }
  }

  async verifyTufTarget(
    input: RegistryVerifyTufTargetInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryVerifyTufTargetOutput> {
    try {
      return await this.tuf.verifyTarget({
        repository_id: input.repository_id,
        target_path: input.target_path,
      });
    } catch (err) {
      throw mapTufReadError(err) ?? err;
    }
  }

  async verifyPublication(
    input: RegistryVerifyPublicationInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryVerifyPublicationOutput> {
    const got = await this.verifier.getPublicationVerification({ publication_urn: input.version_urn });
    if (!got) {
      throw new DomainError({
        code: ErrorCode.RegistryEntityNotFound,
        httpStatus: 404,
        safeMessage: 'Registry entity not found.',
      });
    }
    // Aggregate verify-encounter signal (build plan 3.1). Best-effort.
    try {
      await this.verifier.recordUsageSignal({
        publication_urn: input.version_urn,
        signal: got.verification_status === 'verified' ? 'verify' : 'verify_failure',
      });
    } catch {
      // Ignored by design.
    }
    return toVerifyPublicationOutput(got);
  }

  async getGraphSubgraph(
    input: RegistryGetGraphSubgraphInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetGraphSubgraphOutput> {
    const got = await this.verifier.getGraphSubgraph({
      root_urn: input.root_urn,
      depth: input.depth,
    });
    if (!got) throw graphRootNotFoundError();
    return got;
  }

  async listCommits(
    input: RegistryListCommitsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListCommitsOutput> {
    return await this.timeAware.listCommits(temporalQuery(input));
  }

  async getCommit(
    input: RegistryGetCommitInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetCommitOutput> {
    const got = await this.timeAware.getCommitDetails({
      commit_urn: commitUrn(input.commit_id),
      ...temporalQuery(input),
    });
    if (!got) throw commitNotFoundError();
    return got;
  }

  async getCommitDiff(
    input: RegistryGetCommitDiffInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetCommitDiffOutput> {
    try {
      const got = await this.timeAware.getCommitDiff({
        commit_urn: commitUrn(input.commit_id),
        ...(input.base_commit_id !== undefined
          ? { base_commit_urn: commitUrn(input.base_commit_id) }
          : {}),
        ...temporalQuery(input),
      });
      if (!got) throw commitNotFoundError();
      return got;
    } catch (err) {
      if (err instanceof TimeAwareRegistryError) {
        if (err.code === 'COMMIT_DIFF_BASE_REQUIRED') {
          throw new DomainError({
            code: ErrorCode.ValidationError,
            httpStatus: 400,
            safeMessage: err.message,
          });
        }
        if (err.code === 'COMMIT_NOT_FOUND' || err.code === 'COMMIT_BASE_NOT_FOUND') {
          throw commitNotFoundError();
        }
      }
      throw err;
    }
  }

  async getCommitAncestry(
    input: RegistryGetCommitAncestryInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetCommitAncestryOutput> {
    try {
      const got = await this.timeAware.getCommitAncestry({
        commit_urn: commitUrn(input.commit_id),
        ...(input.max_depth !== undefined ? { max_depth: input.max_depth } : {}),
        ...(input.max_nodes !== undefined ? { max_nodes: input.max_nodes } : {}),
        ...temporalQuery(input),
      });
      if (!got) throw commitNotFoundError();
      return got;
    } catch (err) {
      if (err instanceof TimeAwareRegistryError) {
        if (err.code === 'TIME_AWARE_QUERY_INVALID') {
          throw new DomainError({
            code: ErrorCode.ValidationError,
            httpStatus: 400,
            safeMessage: err.message,
          });
        }
        if (err.code === 'COMMIT_NOT_FOUND') {
          throw commitNotFoundError();
        }
      }
      throw err;
    }
  }

  async getCommitDescendants(
    input: RegistryGetCommitDescendantsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetCommitDescendantsOutput> {
    try {
      const got = await this.timeAware.getCommitDescendants({
        commit_urn: commitUrn(input.commit_id),
        ...(input.max_depth !== undefined ? { max_depth: input.max_depth } : {}),
        ...(input.max_nodes !== undefined ? { max_nodes: input.max_nodes } : {}),
        ...temporalQuery(input),
      });
      if (!got) throw commitNotFoundError();
      return got;
    } catch (err) {
      if (err instanceof TimeAwareRegistryError) {
        if (err.code === 'TIME_AWARE_QUERY_INVALID') {
          throw new DomainError({
            code: ErrorCode.ValidationError,
            httpStatus: 400,
            safeMessage: err.message,
          });
        }
        if (err.code === 'COMMIT_NOT_FOUND') {
          throw commitNotFoundError();
        }
      }
      throw err;
    }
  }

  async getCommitMergeBase(
    input: RegistryGetCommitMergeBaseInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetCommitMergeBaseOutput> {
    try {
      const got = await this.timeAware.getCommitMergeBase({
        commit_urn: commitUrn(input.commit_id),
        other_commit_urn: commitUrn(input.other_commit_id),
        ...(input.max_depth !== undefined ? { max_depth: input.max_depth } : {}),
        ...(input.max_nodes !== undefined ? { max_nodes: input.max_nodes } : {}),
        ...temporalQuery(input),
      });
      if (!got) throw commitNotFoundError();
      return got;
    } catch (err) {
      if (err instanceof TimeAwareRegistryError) {
        if (err.code === 'TIME_AWARE_QUERY_INVALID') {
          throw new DomainError({
            code: ErrorCode.ValidationError,
            httpStatus: 400,
            safeMessage: err.message,
          });
        }
        if (err.code === 'COMMIT_NOT_FOUND' || err.code === 'COMMIT_BASE_NOT_FOUND') {
          throw commitNotFoundError();
        }
      }
      throw err;
    }
  }

  async getCommitRange(
    input: RegistryGetCommitRangeInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetCommitRangeOutput> {
    try {
      const got = await this.timeAware.getCommitRange({
        commit_urn: commitUrn(input.commit_id),
        base_commit_urn: commitUrn(input.base_commit_id),
        ...(input.max_depth !== undefined ? { max_depth: input.max_depth } : {}),
        ...(input.max_nodes !== undefined ? { max_nodes: input.max_nodes } : {}),
        ...temporalQuery(input),
      });
      if (!got) throw commitNotFoundError();
      return got;
    } catch (err) {
      if (err instanceof TimeAwareRegistryError) {
        if (err.code === 'TIME_AWARE_QUERY_INVALID') {
          throw new DomainError({
            code: ErrorCode.ValidationError,
            httpStatus: 400,
            safeMessage: err.message,
          });
        }
        if (err.code === 'COMMIT_NOT_FOUND' || err.code === 'COMMIT_BASE_NOT_FOUND') {
          throw commitNotFoundError();
        }
      }
      throw err;
    }
  }

  async getPointerTimeline(
    input: RegistryGetPointerTimelineInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetPointerTimelineOutput> {
    try {
      return await this.timeAware.getPointerTimeline({
        ...(input.pointer_kind !== undefined ? { pointer_kind: input.pointer_kind } : {}),
        ...(input.pointer_name !== undefined ? { pointer_name: input.pointer_name } : {}),
        ...(input.author !== undefined ? { author: input.author } : {}),
        ...(input.since !== undefined ? { since: input.since } : {}),
        ...(input.until !== undefined ? { until: input.until } : {}),
        ...(input.limit !== undefined ? { limit: input.limit } : {}),
        ...(input.offset !== undefined ? { offset: input.offset } : {}),
        ...temporalQuery(input),
      });
    } catch (err) {
      if (err instanceof TimeAwareRegistryError && err.code === 'TIME_AWARE_QUERY_INVALID') {
        throw new DomainError({
          code: ErrorCode.ValidationError,
          httpStatus: 400,
          safeMessage: err.message,
        });
      }
      throw err;
    }
  }

  async listRefs(
    input: RegistryListRefsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListRefsOutput> {
    const filter = {
      ...(input.commit_urn ? { commit_urn: input.commit_urn } : {}),
      ...temporalQuery(input),
    };
    return await this.timeAware.listRefs(
      Object.keys(filter).length > 0 ? filter : undefined,
    );
  }

  async getRef(
    input: RegistryGetRefInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetRefOutput> {
    const got = await this.timeAware.getRefDetails({
      ref_urn: refUrn(input.ref_name),
      ...temporalQuery(input),
    });
    if (!got) throw refNotFoundError();
    return got;
  }

  async listRefHistory(
    input: RegistryListRefHistoryInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListRefHistoryOutput> {
    const got = await this.timeAware.getRefHistory({
      ref_urn: refUrn(input.ref_name),
      ...temporalQuery(input),
    });
    if (!got) throw refNotFoundError();
    return got;
  }

  async listTags(
    input: RegistryListTagsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListTagsOutput> {
    const filter = {
      ...(input.commit_urn ? { commit_urn: input.commit_urn } : {}),
      ...temporalQuery(input),
    };
    return await this.timeAware.listTags(
      Object.keys(filter).length > 0 ? filter : undefined,
    );
  }

  async getTag(
    input: RegistryGetTagInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetTagOutput> {
    const got = await this.timeAware.getTagDetails({
      tag_urn: tagUrn(input.tag_name),
      ...temporalQuery(input),
    });
    if (!got) throw tagNotFoundError();
    return got;
  }

  async listWorkspaces(
    input: RegistryListWorkspacesInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListWorkspacesOutput> {
    const filter = {
      ...(input.base_commit_urn ? { base_commit_urn: input.base_commit_urn } : {}),
      ...temporalQuery(input),
    };
    return await this.timeAware.listWorkspaces(
      Object.keys(filter).length > 0 ? filter : undefined,
    );
  }

  async getWorkspace(
    input: RegistryGetWorkspaceInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetWorkspaceOutput> {
    const got = await this.timeAware.getWorkspaceDetails({
      workspace_urn: workspaceUrn(input.workspace_id),
      ...temporalQuery(input),
    });
    if (!got) throw workspaceNotFoundError();
    return got;
  }

  async listWorkspaceHistory(
    input: RegistryListWorkspaceHistoryInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListWorkspaceHistoryOutput> {
    const got = await this.timeAware.getWorkspaceHistory({
      workspace_urn: workspaceUrn(input.workspace_id),
      ...temporalQuery(input),
    });
    if (!got) throw workspaceNotFoundError();
    return got;
  }

  async listArtifactManifests(
    _input: RegistryListArtifactManifestsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListArtifactManifestsOutput> {
    return await this.timeAware.listArtifactManifests();
  }

  async getArtifactManifest(
    input: RegistryGetArtifactManifestInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetArtifactManifestOutput> {
    const got = await this.timeAware.getArtifactManifestDetails({
      manifest_urn: artifactManifestUrn(input.manifest_id),
    });
    if (!got) throw artifactManifestNotFoundError();
    return got;
  }

  async getArtifactManifestDiff(
    input: RegistryGetArtifactManifestDiffInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetArtifactManifestDiffOutput> {
    try {
      const got = await this.timeAware.getArtifactManifestDiff({
        manifest_urn: artifactManifestUrn(input.manifest_id),
        ...(input.base_manifest_id !== undefined
          ? { base_manifest_urn: artifactManifestUrn(input.base_manifest_id) }
          : {}),
      });
      if (!got) throw artifactManifestNotFoundError();
      return got;
    } catch (err) {
      if (
        err instanceof TimeAwareRegistryError &&
        (err.code === 'ARTIFACT_MANIFEST_NOT_FOUND' ||
          err.code === 'ARTIFACT_MANIFEST_BASE_NOT_FOUND')
      ) {
        throw artifactManifestNotFoundError();
      }
      throw err;
    }
  }

  async listRetentionRoots(
    _input: RegistryListRetentionRootsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListRetentionRootsOutput> {
    return await this.timeAware.listRetentionRoots();
  }

  async analyzeRetentionRoot(
    input: RegistryAnalyzeRetentionRootInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryAnalyzeRetentionRootOutput> {
    const got = await this.timeAware.analyzeRetentionRoot({
      retention_root_urn: retentionRootUrn(input.root_id),
      ...temporalQuery(input),
    });
    if (!got) throw retentionRootNotFoundError();
    return got;
  }

  async previewGcPlan(
    input: RegistryPreviewGcPlanInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryPreviewGcPlanOutput> {
    const got = await this.timeAware.previewGcPlan({
      retention_root_urn: retentionRootUrn(input.root_id),
      ...temporalQuery(input),
    });
    if (!got) throw retentionRootNotFoundError();
    return got;
  }

  async listGcJobs(
    _input: RegistryListGcJobsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListGcJobsOutput> {
    return await this.timeAware.listGcJobs();
  }

  async getGcJob(
    input: RegistryGetGcJobInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetGcJobOutput> {
    const got = await this.timeAware.getGcJobDetails({
      gc_job_urn: gcJobUrn(input.job_id),
    });
    if (!got) throw gcJobNotFoundError();
    return got;
  }

  async listGcJobExecutions(
    input: RegistryListGcJobExecutionsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListGcJobExecutionsOutput> {
    try {
      const got = await this.timeAware.getGcJobExecutions({
        gc_job_urn: gcJobUrn(input.job_id),
      });
      if (!got) throw gcJobNotFoundError();
      return got;
    } catch (err) {
      if (err instanceof TimeAwareRegistryError && err.code === 'GC_JOB_EXECUTION_CONFLICT') {
        throw new DomainError({
          code: ErrorCode.GcJobExecutionConflict,
          httpStatus: 409,
          safeMessage: err.message,
        });
      }
      throw err;
    }
  }

  async getGcJobReclamationPreview(
    input: RegistryGetGcJobReclamationPreviewInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetGcJobReclamationPreviewOutput> {
    try {
      const got = await this.timeAware.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn(input.job_id),
      });
      if (!got) throw gcJobNotFoundError();
      return got;
    } catch (err) {
      if (err instanceof TimeAwareRegistryError && err.code === 'GC_JOB_RECLAMATION_CONFLICT') {
        throw new DomainError({
          code: ErrorCode.GcJobReclamationConflict,
          httpStatus: 409,
          safeMessage: err.message,
        });
      }
      throw err;
    }
  }

  async listGcJobReclamations(
    input: RegistryListGcJobReclamationsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListGcJobReclamationsOutput> {
    try {
      const got = await this.timeAware.getGcJobReclamations({
        gc_job_urn: gcJobUrn(input.job_id),
      });
      if (!got) throw gcJobNotFoundError();
      return got;
    } catch (err) {
      if (err instanceof TimeAwareRegistryError && err.code === 'GC_JOB_RECLAMATION_CONFLICT') {
        throw new DomainError({
          code: ErrorCode.GcJobReclamationConflict,
          httpStatus: 409,
          safeMessage: err.message,
        });
      }
      throw err;
    }
  }

  async listGcJobReclamationApprovals(
    input: RegistryListGcJobReclamationApprovalsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListGcJobReclamationApprovalsOutput> {
    try {
      const got = await this.timeAware.getGcJobReclamationApprovals({
        gc_job_urn: gcJobUrn(input.job_id),
      });
      if (!got) throw gcJobNotFoundError();
      return got;
    } catch (err) {
      if (err instanceof TimeAwareRegistryError && err.code === 'GC_JOB_RECLAMATION_CONFLICT') {
        throw new DomainError({
          code: ErrorCode.GcJobReclamationConflict,
          httpStatus: 409,
          safeMessage: err.message,
        });
      }
      throw err;
    }
  }

  async listTasks(
    input: RegistryListTasksInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListTasksOutput> {
    return await this.verifier.listTasks({
      ...(typeof input.limit === 'number' ? { limit: input.limit } : {}),
      ...(typeof input.offset === 'number' ? { offset: input.offset } : {}),
      ...(input.operation !== undefined ? { operation: input.operation } : {}),
      ...(input.skill_key !== undefined ? { skill_key: input.skill_key } : {}),
      ...(input.agent_key !== undefined ? { agent_key: input.agent_key } : {}),
    });
  }

  async getTask(
    input: RegistryGetTaskInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetTaskOutput> {
    const got = await this.verifier.getTask({ task_urn: input.task_urn });
    if (!got) throw taskNotFoundError();
    return got;
  }

  async getAttestations(
    input: RegistryGetAttestationsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetAttestationsOutput> {
    const got = await this.verifier.listAttestations({ publication_urn: input.version_urn });
    if (!got) {
      throw new DomainError({
        code: ErrorCode.RegistryEntityNotFound,
        httpStatus: 404,
        safeMessage: 'Registry entity not found.',
      });
    }
    return { attestations: got.attestations };
  }

  async listAdvisories(
    input: RegistryListAdvisoriesInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListAdvisoriesOutput> {
    return await this.verifier.listAdvisories({
      ...(typeof input.limit === 'number' ? { limit: input.limit } : {}),
      ...(typeof input.offset === 'number' ? { offset: input.offset } : {}),
    });
  }

  async getAdvisory(
    input: RegistryGetAdvisoryInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetAdvisoryOutput> {
    const got = await this.verifier.getAdvisory({ advisory_id: input.advisory_id });
    if (!got) throw advisoryNotFoundError();
    return got;
  }

  async listPolicyPackages(
    _input: RegistryListPolicyPackagesInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListPolicyPackagesOutput> {
    return await this.verifier.listPolicyPackages();
  }

  async getPolicyPackage(
    input: RegistryGetPolicyPackageInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetPolicyPackageOutput> {
    const got = await this.verifier.getPolicyPackage({ policy_version: input.policy_version });
    if (!got) throw policyPackageNotFoundError();
    return got;
  }

  async simulatePolicyPackage(
    input: RegistrySimulatePolicyPackageInput,
    _ctx: ExecutionContext,
  ): Promise<RegistrySimulatePolicyPackageOutput> {
    try {
      return await this.verifier.simulatePolicyPackage({
        policy_version: input.policy_version,
        publication_urns: input.publication_urns,
      });
    } catch (err) {
      throw mapPolicyPackageError(err) ?? err;
    }
  }

  async listOntologyPackages(
    _input: RegistryListOntologyPackagesInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListOntologyPackagesOutput> {
    try {
      return await this.verifier.listOntologyPackages();
    } catch (err) {
      throw mapOntologyGovernanceError(err) ?? err;
    }
  }

  async getOntologyPackage(
    input: RegistryGetOntologyPackageInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetOntologyPackageOutput> {
    let got: RegistryGetOntologyPackageOutput | null;
    try {
      got = await this.verifier.getOntologyPackage({ ontology_version: input.ontology_version });
    } catch (err) {
      throw mapOntologyGovernanceError(err) ?? err;
    }
    if (!got) throw ontologyPackageNotFoundError();
    return got;
  }

  async listDeFactoTerms(
    input: RegistryListDeFactoTermsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListDeFactoTermsOutput> {
    return await this.verifier.listDeFactoTerms(
      input.status !== undefined ? { status: input.status } : undefined,
    );
  }

  async getDeFactoTermsAnalysis(
    input: RegistryGetDeFactoTermsAnalysisInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetDeFactoTermsAnalysisOutput> {
    const filters = {
      ...(input.ontology_version !== undefined ? { ontology_version: input.ontology_version } : {}),
      ...(input.origin !== undefined ? { origin: input.origin } : {}),
      ...(input.since !== undefined ? { since: input.since } : {}),
      ...(input.until !== undefined ? { until: input.until } : {}),
      ...(input.window_days !== undefined ? { window_days: input.window_days } : {}),
    };
    return await this.verifier.analyzeDeFactoVocabulary(
      Object.keys(filters).length > 0 ? filters : undefined,
    );
  }

  async getUsageSignal(
    input: RegistryGetUsageSignalInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetUsageSignalOutput> {
    const usage = await this.verifier.getUsageSignal({
      ...(input.publication_urn !== undefined
        ? { publication_urn: input.publication_urn }
        : {}),
      ...(input.artifact_sha256 !== undefined
        ? { artifact_sha256: input.artifact_sha256 }
        : {}),
    });
    return { usage };
  }

  async getUsageFeedback(
    input: RegistryGetUsageFeedbackInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetUsageFeedbackOutput> {
    const summary = await this.verifier.getUsageFeedbackSummary({
      publication_urn: input.publication_urn,
      ...(input.window_days !== undefined ? { window_days: input.window_days } : {}),
    });
    if (!summary) throw usageFeedbackPublicationNotFoundError();
    return summary;
  }

  async getOntologyCurrent(
    _input: RegistryGetOntologyCurrentInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetOntologyCurrentOutput> {
    try {
      return await this.verifier.listOntologyCurrentDeclarations();
    } catch (err) {
      throw mapOntologyGovernanceError(err) ?? err;
    }
  }

  async getOntologyDrift(
    input: RegistryGetOntologyDriftInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetOntologyDriftOutput> {
    try {
      return await this.verifier.getOntologyDrift({
        base_ontology_version: input.base_ontology_version,
        ...(input.target_ontology_version !== undefined
          ? { target_ontology_version: input.target_ontology_version }
          : {}),
      });
    } catch (err) {
      throw mapOntologyGovernanceError(err) ?? err;
    }
  }

  async getOntologyImpact(
    input: RegistryGetOntologyImpactInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetOntologyImpactOutput> {
    try {
      return await this.verifier.getOntologyRecertificationImpact({
        ontology_kind: input.ontology_kind ?? 'skill_area',
        ...(input.lifecycle !== undefined ? { lifecycle: input.lifecycle } : {}),
        ...(input.entity_type !== undefined ? { entity_type: input.entity_type } : {}),
        ...(input.base_ontology_version !== undefined
          ? { base_ontology_version: input.base_ontology_version }
          : {}),
        ...(input.limit !== undefined ? { limit: input.limit } : {}),
        ...(input.offset !== undefined ? { offset: input.offset } : {}),
      });
    } catch (err) {
      throw mapOntologyGovernanceError(err) ?? err;
    }
  }

  async getPublishedOntologyImpact(
    input: RegistryGetPublishedOntologyImpactInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetPublishedOntologyImpactOutput> {
    try {
      return await this.verifier.getPublishedOntologyImpact({
        ...(input.ontology_kind !== undefined ? { ontology_kind: input.ontology_kind } : {}),
        publication_urn: input.publication_urn,
        validation_report_artifact_urn: input.validation_report_artifact_urn,
        ...(input.target_ontology_version !== undefined
          ? { target_ontology_version: input.target_ontology_version }
          : {}),
      });
    } catch (err) {
      throw mapOntologyGovernanceError(err) ?? err;
    }
  }

  async getLatestPublishedOntologyImpact(
    input: RegistryGetLatestPublishedOntologyImpactInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetLatestPublishedOntologyImpactOutput> {
    try {
      const filters = {
        ...(input.ontology_kind !== undefined ? { ontology_kind: input.ontology_kind } : {}),
        ...(input.target_ontology_version !== undefined
          ? { target_ontology_version: input.target_ontology_version }
          : {}),
        ...(input.entity_type !== undefined ? { entity_type: input.entity_type } : {}),
        ...(input.limit !== undefined ? { limit: input.limit } : {}),
        ...(input.offset !== undefined ? { offset: input.offset } : {}),
      };
      return await this.verifier.getLatestPublishedOntologyImpact(
        Object.keys(filters).length > 0 ? filters : undefined,
      );
    } catch (err) {
      throw mapOntologyGovernanceError(err) ?? err;
    }
  }

  private async activeVersionProperties(
    properties: Record<string, unknown>,
  ): Promise<Record<string, unknown> | undefined> {
    const urn = activeVersionUrn(properties);
    if (!urn) return undefined;
    const node = await this.deps.graph.getNode(urn);
    return node?.properties;
  }

  async listAgents(input: RegistryListAgentsInput, _ctx: ExecutionContext): Promise<RegistryListAgentsOutput> {
    const allNodes = await this.deps.graph.listNodesByType('AGENT');
    const filtered = allNodes.filter((n) =>
      (!input.namespace_id || effectiveNamespaceId(n.properties) === input.namespace_id) &&
      (!input.harness_name || n.properties['harness_name'] === input.harness_name),
    );
    const offset = input.offset ?? 0;
    const paged = filtered.slice(offset, input.limit === undefined ? undefined : offset + input.limit);

    return {
      agents: paged.map((n) => ({
        agent_urn: n.urn,
        agent_key: String(n.properties['agent_key'] ?? n.urn),
        namespace_id: effectiveNamespaceId(n.properties),
        ...(typeof n.properties['harness_name'] === 'string'
          ? { harness_name: n.properties['harness_name'] as string }
          : {}),
        ...(typeof n.properties['source_path'] === 'string'
          ? { source_path: n.properties['source_path'] as string }
          : {}),
        ...(Array.isArray(n.properties['tags'])
          ? { tags: (n.properties['tags'] as unknown[]).filter((tag): tag is string => typeof tag === 'string') }
          : {}),
      })),
    };
  }

  async getAgent(input: RegistryGetAgentInput, _ctx: ExecutionContext): Promise<RegistryGetAgentOutput> {
    const node = await this.deps.graph.getNode(input.agent_urn);
    if (!node) {
      return { agent: { urn: input.agent_urn, properties: {} }, skills: [], artifacts: [], harnesses: [] };
    }

    const skillsEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:usesSkill');
    const artifactEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:definedBy');
    const harnessEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:runsOn');

    const activeVersionProps = await this.activeVersionProperties(node.properties);
    await this.readGate.assertPublicationReadable({
      publication_urn: activeVersionUrn(node.properties),
      properties: activeVersionProps,
    });
    const freshness = computeFreshness(freshnessInputFromProperties(activeVersionProps ?? {}));
    const trustSummary =
      typeof node.properties['active_version_urn'] === 'string'
        ? await this.verifier.getTrustSummary({
            publication_urn: String(node.properties['active_version_urn']),
          })
        : null;
    if (typeof node.properties['active_version_urn'] === 'string') {
      // Aggregate load signal (build plan 3.1). Best-effort.
      try {
        await this.verifier.recordUsageSignal({
          publication_urn: String(node.properties['active_version_urn']),
          signal: 'load',
        });
      } catch {
        // Ignored by design.
      }
    }

    return {
      agent: { urn: node.urn, properties: node.properties },
      ...(typeof node.properties['active_version_urn'] === 'string'
        ? {
            active_version: {
              agent_version: {
                urn: String(node.properties['active_version_urn']),
                properties: {},
              },
              skills: [],
              artifacts: [],
              harnesses: [],
              governance_artifacts: [],
              ...(freshness ? { freshness } : {}),
            },
          }
        : {}),
      ...(trustSummary ? { trust_summary: trustSummary } : {}),
      skills: skillsEdges.map((e) => ({ skill_urn: e.to_urn })),
      artifacts: artifactEdges.map((e) => ({
        artifact_urn: e.to_urn,
        sha256: parseArtifactSha256(e.to_urn),
      })),
      harnesses: harnessEdges.map((e) => ({
        harness_urn: e.to_urn,
        harness_name: parseHarnessName(e.to_urn),
      })),
    };
  }

  async listAgentVersions(
    input: RegistryListAgentVersionsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListAgentVersionsOutput> {
    const result = await this.verifier.listAgentVersions({ agent_key: input.agent_key });
    const versions: RegistryListAgentVersionsOutput['versions'] = [];
    for (const version of result.versions) {
      if (
        this.readGate.enabled &&
        !(await this.versionReadable(
          version.agent_version.urn,
          version.agent_version.properties,
        ))
      ) {
        continue;
      }
      versions.push(version);
    }
    return { versions };
  }

  async getActiveAgentVersion(
    input: RegistryGetActiveAgentVersionInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetActiveAgentVersionOutput> {
    const got = await this.verifier.getActiveAgentVersion({ agent_key: input.agent_key });
    if (!got) throw agentActiveVersionNotFoundError();
    await this.readGate.assertPublicationReadable({
      publication_urn: got.agent_version.urn,
      properties: got.agent_version.properties,
    });
    return got;
  }

  async listSkills(input: RegistryListSkillsInput, _ctx: ExecutionContext): Promise<RegistryListSkillsOutput> {
    const allNodes = await this.deps.graph.listNodesByType('SKILL');
    const filtered = allNodes.filter((n) =>
      !input.namespace_id || effectiveNamespaceId(n.properties) === input.namespace_id,
    );
    const offset = input.offset ?? 0;
    const paged = filtered.slice(offset, input.limit === undefined ? undefined : offset + input.limit);
    return {
      skills: paged.map((n) => ({
        skill_urn: n.urn,
        skill_key: String(n.properties['skill_key'] ?? n.urn),
        namespace_id: effectiveNamespaceId(n.properties),
        ...(typeof n.properties['source_path'] === 'string'
          ? { source_path: n.properties['source_path'] as string }
          : {}),
        ...(Array.isArray(n.properties['tags'])
          ? { tags: (n.properties['tags'] as unknown[]).filter((tag): tag is string => typeof tag === 'string') }
          : {}),
      })),
    };
  }

  async getAgentGateHints(
    input: RegistryGetAgentGateHintsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetAgentGateHintsOutput> {
    const got = await this.verifier.getPublicationGateHints({
      publication_urn: agentVersionUrn(input.agent_key, input.version),
    });
    if (!got) throw agentVersionNotFoundError();
    return got;
  }

  async getSkill(input: RegistryGetSkillInput, _ctx: ExecutionContext): Promise<RegistryGetSkillOutput> {
    const node = await this.deps.graph.getNode(input.skill_urn);
    if (!node) {
      return { skill: { urn: input.skill_urn, properties: {} }, artifacts: [] };
    }
    const artifactEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:implementedBy');
    const activeVersionProps = await this.activeVersionProperties(node.properties);
    await this.readGate.assertPublicationReadable({
      publication_urn: activeVersionUrn(node.properties),
      properties: activeVersionProps,
    });
    const freshness = computeFreshness(freshnessInputFromProperties(activeVersionProps ?? {}));
    const trustSummary =
      typeof node.properties['active_version_urn'] === 'string'
        ? await this.verifier.getTrustSummary({
            publication_urn: String(node.properties['active_version_urn']),
          })
        : null;
    if (typeof node.properties['active_version_urn'] === 'string') {
      // Aggregate load signal (build plan 3.1). Best-effort.
      try {
        await this.verifier.recordUsageSignal({
          publication_urn: String(node.properties['active_version_urn']),
          signal: 'load',
        });
      } catch {
        // Ignored by design.
      }
    }
    return {
      skill: { urn: node.urn, properties: node.properties },
      ...(typeof node.properties['active_version_urn'] === 'string'
        ? {
            active_version: {
              skill_version: {
                urn: String(node.properties['active_version_urn']),
                properties: {},
              },
              artifacts: [],
              upstream_versions: [],
              governance_artifacts: [],
              ...(freshness ? { freshness } : {}),
            },
          }
        : {}),
      ...(trustSummary ? { trust_summary: trustSummary } : {}),
      artifacts: artifactEdges.map((e) => ({
        artifact_urn: e.to_urn,
        sha256: parseArtifactSha256(e.to_urn),
      })),
    };
  }

  async listSkillVersions(
    input: RegistryListSkillVersionsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryListSkillVersionsOutput> {
    const result = await this.verifier.listSkillVersions({ skill_key: input.skill_key });
    const versions: RegistryListSkillVersionsOutput['versions'] = [];
    for (const version of result.versions) {
      if (
        this.readGate.enabled &&
        !(await this.versionReadable(
          version.skill_version.urn,
          version.skill_version.properties,
        ))
      ) {
        continue;
      }
      versions.push(version);
    }
    return { versions };
  }

  async getSkillVersion(
    input: RegistryGetSkillVersionInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetSkillVersionOutput> {
    const got = await this.verifier.getSkillVersion({
      skill_key: input.skill_key,
      version: input.version,
    });
    if (!got) throw skillVersionNotFoundError();
    await this.readGate.assertPublicationReadable({
      publication_urn: got.skill_version.urn,
      properties: got.skill_version.properties,
    });
    return got;
  }

  async getActiveSkillVersion(
    input: RegistryGetActiveSkillVersionInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetActiveSkillVersionOutput> {
    const got = await this.verifier.getActiveSkillVersion({ skill_key: input.skill_key });
    if (!got) throw skillActiveVersionNotFoundError();
    await this.readGate.assertPublicationReadable({
      publication_urn: got.skill_version.urn,
      properties: got.skill_version.properties,
    });
    return got;
  }

  async getProvenance(
    input: RegistryGetProvenanceInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetProvenanceOutput> {
    const start = await this.deps.graph.getNode(input.version_urn);
    if (!start || (start.entity_type !== 'SKILL_VERSION' && start.entity_type !== 'AGENT_VERSION')) {
      throw new DomainError({
        code: ErrorCode.RegistryEntityNotFound,
        httpStatus: 404,
        safeMessage: 'Registry entity not found.',
      });
    }

    const chainUrns: string[] = [];
    const derivedFromByUrn = new Map<string, string[]>();
    const visited = new Set<string>();
    let current: string | null = start.urn;
    while (current && !visited.has(current) && chainUrns.length < 50) {
      visited.add(current);
      chainUrns.push(current);
      const targets: string[] = (await this.deps.graph.listEdgesFrom(current, 'prov:wasDerivedFrom')).map((e) => e.to_urn);
      derivedFromByUrn.set(current, targets);
      current = targets[0] ?? null;
    }

    const derivation_chain: RegistryGetProvenanceOutput['derivation_chain'] = [];
    const replay: RegistryGetProvenanceOutput['replay'] = [];
    for (const versionUrn of chainUrns) {
      const targeting = await this.deps.graph.listEdgesTo(versionUrn, 'sg:targets');
      const activities: RegistryGetProvenanceOutput['derivation_chain'][number]['activities'] = [];
      for (const edge of targeting) {
        const taskNode = await this.deps.graph.getNode(edge.from_urn);
        if (!taskNode || taskNode.entity_type !== 'TASK') continue;
        const used = (await this.deps.graph.listEdgesFrom(taskNode.urn, 'prov:used')).map((e) => ({ urn: e.to_urn }));
        const associated_agents = (await this.deps.graph.listEdgesFrom(taskNode.urn, 'prov:wasAssociatedWith')).map(
          (e) => ({
            urn: e.to_urn,
            ...(typeof e.properties['role'] === 'string' ? { role: e.properties['role'] } : {}),
          }),
        );
        const operation = String(taskNode.properties['operation'] ?? 'unknown');
        const status = String(taskNode.properties['status'] ?? 'completed');
        const occurredAt = typeof taskNode.properties['occurred_at'] === 'string' ? taskNode.properties['occurred_at'] : undefined;
        const actor = typeof taskNode.properties['author'] === 'string' ? taskNode.properties['author'] : undefined;
        activities.push({
          task_urn: taskNode.urn,
          operation,
          status,
          ...(occurredAt ? { occurred_at: occurredAt } : {}),
          ...(actor ? { actor } : {}),
          used,
          associated_agents,
        });
        replay.push({
          ...(occurredAt ? { occurred_at: occurredAt } : {}),
          operation,
          ...(actor ? { actor } : {}),
          version_urn: versionUrn,
          status,
        });
      }
      activities.sort((a, b) => (a.occurred_at ?? '').localeCompare(b.occurred_at ?? ''));
      derivation_chain.push({
        version_urn: versionUrn,
        was_derived_from: derivedFromByUrn.get(versionUrn) ?? [],
        activities,
      });
    }
    replay.sort((a, b) => (a.occurred_at ?? '').localeCompare(b.occurred_at ?? ''));

    return {
      entity: { urn: start.urn, entity_type: start.entity_type },
      derivation_chain,
      replay,
    };
  }

  async getSkillGateHints(
    input: RegistryGetSkillGateHintsInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetSkillGateHintsOutput> {
    const got = await this.verifier.getPublicationGateHints({
      publication_urn: skillVersionUrn(input.skill_key, input.version),
    });
    if (!got) throw skillVersionNotFoundError();
    return got;
  }

  async getArtifact(
    input: RegistryGetArtifactInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetArtifactOutput> {
    const sha256 = input.sha256 ?? parseArtifactSha256(input.artifact_urn ?? '');
    if (!sha256) {
      return { sha256: '', size_bytes: 0, content: '', content_truncated: false, digest_verified: false };
    }

    let got;
    try {
      got = await this.deps.cas.getBySha256(sha256);
    } catch (err) {
      if (err instanceof CasIntegrityError) {
        throw new DomainError({
          code: ErrorCode.RegistryArtifactDigestMismatch,
          httpStatus: 409,
          safeMessage: 'Artifact failed its digest verification.',
        });
      }
      throw err;
    }
    if (!got) {
      return { sha256, size_bytes: 0, content: '', content_truncated: false, digest_verified: false };
    }

    await this.readGate.assertArtifactReadable({ artifact_urn: artifactUrn(sha256) });

    // Aggregate artifact-fetch signal (build plan 3.1). Best-effort.
    try {
      await this.verifier.recordUsageSignal({ artifact_sha256: sha256, signal: 'artifact_fetch' });
    } catch {
      // Ignored by design.
    }

    const content = decodeUtf8(got.bytes);
    return {
      sha256,
      size_bytes: got.record.size_bytes,
      content,
      content_truncated: false,
      digest_verified: got.digest_verified,
    };
  }

  async getArtifactRetention(
    input: RegistryGetArtifactRetentionInput,
    _ctx: ExecutionContext,
  ): Promise<RegistryGetArtifactRetentionOutput> {
    const sha256 = resolveArtifactSha256(input);
    const got = await this.verifier.getArtifactRetention({ sha256 });
    if (!got) throw artifactNotFoundError();
    return got;
  }

  private async versionReadable(
    publicationUrnValue: string,
    properties: Record<string, unknown>,
  ): Promise<boolean> {
    try {
      await this.readGate.assertPublicationReadable({
        publication_urn: publicationUrnValue,
        properties,
      });
      return true;
    } catch (err) {
      if (err instanceof DomainError) return false;
      throw err;
    }
  }

  async search(input: RegistrySearchInput, _ctx: ExecutionContext): Promise<RegistrySearchOutput> {
    // The verifier is a real DefaultRegistryService over this connector's
    // graph/CAS, so search semantics (keyword/semantic modes, trust
    // ranking, match components) live in exactly one place.
    const result = await this.verifier.searchRegistry({
      query: input.query,
      type: input.type,
      mode: input.mode,
      ...(input.sort ? { sort: input.sort } : {}),
      ...(input.connector ? { connector: input.connector } : {}),
      ...(input.namespace_id ? { namespace_id: input.namespace_id } : {}),
      ...(input.limit !== undefined ? { limit: input.limit } : {}),
    });
    return {
      query: input.query,
      skills: result.skills.map((skill) => ({
        skill_urn: skill.skill_urn,
        skill_key: skill.skill_key,
        namespace_id: skill.namespace_id,
        ...(skill.display_name ? { display_name: skill.display_name } : {}),
        ...(skill.description ? { description: skill.description } : {}),
        ...(skill.source_path ? { source_path: skill.source_path } : {}),
        ...(skill.active_version ? { active_version: skill.active_version } : {}),
        ...(skill.tags?.length ? { tags: skill.tags } : {}),
        ...(skill.freshness ? { freshness: skill.freshness } : {}),
        trust: skill.trust,
        match: skill.match,
      })),
      agents: result.agents.map((agent) => ({
        agent_urn: agent.agent_urn,
        agent_key: agent.agent_key,
        namespace_id: agent.namespace_id,
        ...(agent.harness_name ? { harness_name: agent.harness_name } : {}),
        ...(agent.display_name ? { display_name: agent.display_name } : {}),
        ...(agent.description ? { description: agent.description } : {}),
        ...(agent.source_path ? { source_path: agent.source_path } : {}),
        ...(agent.tags?.length ? { tags: agent.tags } : {}),
        ...(agent.freshness ? { freshness: agent.freshness } : {}),
        trust: agent.trust,
        match: agent.match,
      })),
    };
  }
}

const ARTIFACT_SHA256_PATTERN = /^[0-9a-f]{64}$/;

function parseArtifactSha256(artifactUrn: string): string | undefined {
  const prefix = 'urn:sg:artifact:sha256:';
  if (!artifactUrn.startsWith(prefix)) return undefined;
  const sha256 = artifactUrn.slice(prefix.length);
  return ARTIFACT_SHA256_PATTERN.test(sha256) ? sha256 : undefined;
}

function parseHarnessName(harnessUrn: string): string | undefined {
  const prefix = 'urn:sg:harness:';
  if (!harnessUrn.startsWith(prefix)) return undefined;
  const encoded = harnessUrn.slice(prefix.length);
  try {
    // harnessUrn percent-encodes display names; decode back for display.
    return decodeURIComponent(encoded);
  } catch {
    return encoded;
  }
}

function decodeUtf8(bytes: Uint8Array): string {
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
}


function activeVersionUrn(properties: Record<string, unknown>): string | undefined {
  const value = properties['active_version_urn'];
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}
