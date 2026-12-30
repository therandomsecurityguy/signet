import { createHash, randomUUID } from 'node:crypto';

import { ErrorCode } from '../../domain/errors/error-codes.js';
import { DomainError } from '../../domain/errors/domain-error.js';
import type { PolicyDecision } from '../../domain/policy/policy-decision.js';
import type { Principal } from '../../domain/principal/principal.js';
import type { ToolRegistry } from '../../domain/tools/tool-registry.js';
import { ToolName } from '../../domain/tools/tool-names.js';
import type { AuditPublisher } from '../ports/audit-publisher.js';
import type { CognitiveService } from '../ports/cognitive-service.js';
import type { PolicyService } from '../ports/policy-service.js';
import type { ExecutionContext, WarehouseConnector } from '../ports/warehouse-connector.js';
import type { RegistryConnector } from '../ports/registry-connector.js';
import type { DataDescribeTableInput } from '../../contracts/tools/data-describe-table.js';
import type { DataListTablesInput } from '../../contracts/tools/data-list-tables.js';
import type { DataPeekInput, DataPeekOutput } from '../../contracts/tools/data-peek.js';
import type { DataQueryInput } from '../../contracts/tools/data-query.js';
import type { DataQueryOutput } from '../../contracts/tools/data-query.js';
import type { RegistryGetAgentInput } from '../../contracts/tools/registry-get-agent.js';
import type { RegistryListAgentVersionsInput } from '../../contracts/tools/registry-list-agent-versions.js';
import type { RegistryGetActiveAgentVersionInput } from '../../contracts/tools/registry-get-active-agent-version.js';
import type { RegistryListSkillVersionsInput } from '../../contracts/tools/registry-list-skill-versions.js';
import type { RegistryGetSkillVersionInput } from '../../contracts/tools/registry-get-skill-version.js';
import type { RegistryGetActiveSkillVersionInput } from '../../contracts/tools/registry-get-active-skill-version.js';
import type { RegistryGetArtifactInput, RegistryGetArtifactOutput } from '../../contracts/tools/registry-get-artifact.js';
import type { RegistryGetArtifactRetentionInput } from '../../contracts/tools/registry-get-artifact-retention.js';
import type { RegistryGetProvenanceInput } from '../../contracts/tools/registry-get-provenance.js';
import type { RegistryGetGraphSubgraphInput } from '../../contracts/tools/registry-get-graph-subgraph.js';
import type { RegistryListCommitsInput } from '../../contracts/tools/registry-list-commits.js';
import type { RegistryGetCommitInput } from '../../contracts/tools/registry-get-commit.js';
import type { RegistryGetCommitDiffInput } from '../../contracts/tools/registry-get-commit-diff.js';
import type { RegistryGetCommitAncestryInput } from '../../contracts/tools/registry-get-commit-ancestry.js';
import type { RegistryGetCommitDescendantsInput } from '../../contracts/tools/registry-get-commit-descendants.js';
import type { RegistryGetCommitMergeBaseInput } from '../../contracts/tools/registry-get-commit-merge-base.js';
import type { RegistryGetCommitRangeInput } from '../../contracts/tools/registry-get-commit-range.js';
import type { RegistryGetPointerTimelineInput } from '../../contracts/tools/registry-get-pointer-timeline.js';
import type { RegistryListRefsInput } from '../../contracts/tools/registry-list-refs.js';
import type { RegistryGetRefInput } from '../../contracts/tools/registry-get-ref.js';
import type { RegistryListRefHistoryInput } from '../../contracts/tools/registry-list-ref-history.js';
import type { RegistryListTagsInput } from '../../contracts/tools/registry-list-tags.js';
import type { RegistryGetTagInput } from '../../contracts/tools/registry-get-tag.js';
import type { RegistryListWorkspacesInput } from '../../contracts/tools/registry-list-workspaces.js';
import type { RegistryGetWorkspaceInput } from '../../contracts/tools/registry-get-workspace.js';
import type { RegistryListWorkspaceHistoryInput } from '../../contracts/tools/registry-list-workspace-history.js';
import type { RegistryListArtifactManifestsInput } from '../../contracts/tools/registry-list-artifact-manifests.js';
import type { RegistryGetArtifactManifestInput } from '../../contracts/tools/registry-get-artifact-manifest.js';
import type { RegistryGetArtifactManifestDiffInput } from '../../contracts/tools/registry-get-artifact-manifest-diff.js';
import type { RegistryListRetentionRootsInput } from '../../contracts/tools/registry-list-retention-roots.js';
import type { RegistryAnalyzeRetentionRootInput } from '../../contracts/tools/registry-analyze-retention-root.js';
import type { RegistryPreviewGcPlanInput } from '../../contracts/tools/registry-preview-gc-plan.js';
import type { RegistryListGcJobsInput } from '../../contracts/tools/registry-list-gc-jobs.js';
import type { RegistryGetGcJobInput } from '../../contracts/tools/registry-get-gc-job.js';
import type { RegistryListGcJobExecutionsInput } from '../../contracts/tools/registry-list-gc-job-executions.js';
import type { RegistryGetGcJobReclamationPreviewInput } from '../../contracts/tools/registry-get-gc-job-reclamation-preview.js';
import type { RegistryListGcJobReclamationsInput } from '../../contracts/tools/registry-list-gc-job-reclamations.js';
import type { RegistryListGcJobReclamationApprovalsInput } from '../../contracts/tools/registry-list-gc-job-reclamation-approvals.js';
import type { RegistryVerifyPublicationInput } from '../../contracts/tools/registry-verify-publication.js';
import type { RegistryGetAttestationsInput } from '../../contracts/tools/registry-get-attestations.js';
import type { RegistryGetOntologyCurrentInput } from '../../contracts/tools/registry-get-ontology-current.js';
import type { RegistryGetAttentionInput } from '../../contracts/tools/registry-get-attention.js';
import type { RegistryListPublicKeysInput } from '../../contracts/tools/registry-list-public-keys.js';
import type { RegistryGetPublicKeyInput } from '../../contracts/tools/registry-get-public-key.js';
import type { RegistryListTasksInput } from '../../contracts/tools/registry-list-tasks.js';
import type { RegistryGetTaskInput } from '../../contracts/tools/registry-get-task.js';
import type { RegistryListAdvisoriesInput } from '../../contracts/tools/registry-list-advisories.js';
import type { RegistryGetAdvisoryInput } from '../../contracts/tools/registry-get-advisory.js';
import type { RegistryListPolicyPackagesInput } from '../../contracts/tools/registry-list-policy-packages.js';
import type { RegistryGetPolicyPackageInput } from '../../contracts/tools/registry-get-policy-package.js';
import type { RegistrySimulatePolicyPackageInput } from '../../contracts/tools/registry-simulate-policy-package.js';
import type { RegistryListOntologyPackagesInput } from '../../contracts/tools/registry-list-ontology-packages.js';
import type { RegistryGetOntologyPackageInput } from '../../contracts/tools/registry-get-ontology-package.js';
import type { RegistryListDeFactoTermsInput } from '../../contracts/tools/registry-list-de-facto-terms.js';
import type { RegistryGetDeFactoTermsAnalysisInput } from '../../contracts/tools/registry-get-de-facto-terms-analysis.js';
import type { RegistryGetUsageSignalInput } from '../../contracts/tools/registry-get-usage-signal.js';
import type { RegistryGetUsageFeedbackInput } from '../../contracts/tools/registry-get-usage-feedback.js';
import type { RegistryGetTrustRootPostureInput } from '../../contracts/tools/registry-get-trust-root-posture.js';
import type { RegistryGetWitnessCoverageInput } from '../../contracts/tools/registry-get-witness-coverage.js';
import type { RegistryGetGovernanceTransparencyComparisonInput } from '../../contracts/tools/registry-get-governance-transparency-comparison.js';
import type { RegistryGetGovernanceLogInput } from '../../contracts/tools/registry-get-governance-log.js';
import type { RegistryGetGovernanceLogProofInput } from '../../contracts/tools/registry-get-governance-log-proof.js';
import type { RegistryGetGovernanceLogReplayInput } from '../../contracts/tools/registry-get-governance-log-replay.js';
import type { RegistryListEventsInput } from '../../contracts/tools/registry-list-events.js';
import type { RegistryListTransparencyLogsInput } from '../../contracts/tools/registry-list-transparency-logs.js';
import type { RegistryGetTransparencyLogInput } from '../../contracts/tools/registry-get-transparency-log.js';
import type { RegistryGetTransparencyLogVerificationInput } from '../../contracts/tools/registry-get-transparency-log-verification.js';
import type { RegistryGetTransparencyLogTimelineInput } from '../../contracts/tools/registry-get-transparency-log-timeline.js';
import type { RegistryGetRecertificationQueueInput } from '../../contracts/tools/registry-get-recertification-queue.js';
import type { RegistryListRevalidationJobsInput } from '../../contracts/tools/registry-list-revalidation-jobs.js';
import type { RegistryGetRevalidationJobInput } from '../../contracts/tools/registry-get-revalidation-job.js';
import type { RegistryGetTufStatusInput } from '../../contracts/tools/registry-get-tuf-status.js';
import type { RegistryGetTufMetadataInput } from '../../contracts/tools/registry-get-tuf-metadata.js';
import type { RegistryGetTufTargetContentInput } from '../../contracts/tools/registry-get-tuf-target-content.js';
import type { RegistryVerifyTufTargetInput } from '../../contracts/tools/registry-verify-tuf-target.js';
import type { RegistryGetOntologyDriftInput } from '../../contracts/tools/registry-get-ontology-drift.js';
import type { RegistryGetOntologyImpactInput } from '../../contracts/tools/registry-get-ontology-impact.js';
import type { RegistryGetPublishedOntologyImpactInput } from '../../contracts/tools/registry-get-published-ontology-impact.js';
import type { RegistryGetLatestPublishedOntologyImpactInput } from '../../contracts/tools/registry-get-latest-published-ontology-impact.js';
import type { RegistryListPendingReviewsInput } from '../../contracts/tools/registry-list-pending-reviews.js';
import type { RegistryGetSkillInput } from '../../contracts/tools/registry-get-skill.js';
import type { RegistryGetAgentGateHintsInput } from '../../contracts/tools/registry-get-agent-gate-hints.js';
import type { RegistryGetSkillGateHintsInput } from '../../contracts/tools/registry-get-skill-gate-hints.js';
import type { RegistryListAgentsInput } from '../../contracts/tools/registry-list-agents.js';
import type { RegistryListSkillsInput } from '../../contracts/tools/registry-list-skills.js';
import type { RegistrySearchInput } from '../../contracts/tools/registry-search.js';

export type ExecuteToolRequest = {
  tool_name: string;
  principal: Principal;
  raw_input: unknown;
  ctx: ExecutionContext;
};

export type ExecuteToolResponse = {
  audit_id: string;
  decision: PolicyDecision;
  result: unknown | null;
  error: { code: string; message: string } | null;
};

export class ExecuteToolUseCase {
  constructor(
    private readonly deps: {
      registry: ToolRegistry;
      policy: PolicyService;
      warehouse: WarehouseConnector;
      registryConnector: RegistryConnector;
      audit: AuditPublisher;
      cognitive: CognitiveService;
    },
  ) {}

  async execute(req: ExecuteToolRequest): Promise<ExecuteToolResponse> {
    const audit_id = randomUUID();
    const occurred_at = new Date();
    const tool = this.deps.registry.get(req.tool_name);

    if (!tool) {
      throw new DomainError({
        code: ErrorCode.ToolNotFound,
        httpStatus: 404,
        safeMessage: 'Tool not found.',
      });
    }

    let parsedInput: unknown;
    try {
      parsedInput = tool.inputSchema.parse(req.raw_input);
    } catch {
      throw new DomainError({
        code: ErrorCode.ValidationError,
        httpStatus: 400,
        safeMessage: 'Invalid tool input.',
      });
    }

    const decision = await this.deps.policy.evaluate({
      principal: req.principal,
      tool_name: tool.name,
      parsed_input: parsedInput,
    });

    if (decision.effect === 'deny') {
      const data_source = extractDataSource(parsedInput);
      const input = buildInputAudit(parsedInput, tool.name);
      const errorCode = mapPolicyDenyToErrorCode(tool.name, decision.reason);
      await this.deps.audit.publishToolExecution({
        audit_id,
        request_id: req.ctx.request_id,
        client_name: req.ctx.client_name,
        principal: req.principal,
        tool_name: tool.name,
        tool_version: tool.version,
        ...(data_source ? { data_source } : {}),
        input_sha256: input.sha256,
        input_preview_redacted: input.preview_redacted,
        decision,
        error_code: errorCode,
        occurred_at,
      });

      return {
        audit_id,
        decision,
        result: null,
        error: {
          code: errorCode,
          message: safeErrorMessage(errorCode),
        },
      };
    }

    const data_source = extractDataSource(parsedInput);
    const input = buildInputAudit(parsedInput, tool.name);
    const executionCtx: ExecutionContext = {
      ...req.ctx,
      ...(decision.constraints?.table_patterns !== undefined
        ? { table_patterns: decision.constraints.table_patterns }
        : {}),
      ...(decision.constraints?.consumer_groups !== undefined
        ? { consumer_group_patterns: decision.constraints.consumer_groups }
        : {}),
    };

    try {
      const rawResult = await withTimeout(
        executeToolByName(tool.name, parsedInput, executionCtx, {
          warehouse: this.deps.warehouse,
          registry: this.deps.registryConnector,
        }),
        decision.limits_applied.timeout_ms,
      );

      const shapedResult = shapeResult(tool.name, rawResult, decision.limits_applied);

      const cognitiveResult = await this.deps.cognitive.shape({
        principal: req.principal,
        tool_name: tool.name,
        input_sha256: input.sha256,
        result: shapedResult,
      });

      await this.deps.audit.publishToolExecution({
        audit_id,
        request_id: req.ctx.request_id,
        client_name: req.ctx.client_name,
        principal: req.principal,
        tool_name: tool.name,
        tool_version: tool.version,
        ...(data_source ? { data_source } : {}),
        input_sha256: input.sha256,
        input_preview_redacted: input.preview_redacted,
        decision,
        occurred_at,
      });

      return {
        audit_id,
        decision,
        result: cognitiveResult.result,
        error: null,
      };
    } catch (err) {
      const errorCode = err instanceof DomainError ? err.code : ErrorCode.InternalError;

      await this.deps.audit.publishToolExecution({
        audit_id,
        request_id: req.ctx.request_id,
        client_name: req.ctx.client_name,
        principal: req.principal,
        tool_name: tool.name,
        tool_version: tool.version,
        ...(data_source ? { data_source } : {}),
        input_sha256: input.sha256,
        input_preview_redacted: input.preview_redacted,
        decision,
        error_code: errorCode,
        occurred_at,
      });

      if (err instanceof DomainError) {
        return {
          audit_id,
          decision,
          result: null,
          error: { code: err.code, message: err.safeMessage },
        };
      }

      return {
        audit_id,
        decision,
        result: null,
        error: { code: ErrorCode.InternalError, message: safeErrorMessage(ErrorCode.InternalError) },
      };
    }
  }
}

function extractDataSource(parsedInput: unknown): string | undefined {
  if (!parsedInput || typeof parsedInput !== 'object') return undefined;
  const value = (parsedInput as Record<string, unknown>)['data_source'];
  return typeof value === 'string' ? value : undefined;
}

async function executeToolByName(
  toolName: string,
  parsedInput: unknown,
  ctx: ExecutionContext,
  connectors: {
    warehouse: WarehouseConnector;
    registry: RegistryConnector;
  },
): Promise<unknown> {
  // Intentionally explicit dispatch. Tool contracts are small and stable.
  switch (toolName) {
    case ToolName.DataQuery:
      return await connectors.warehouse.executeQuery(parsedInput as DataQueryInput, ctx);
    case ToolName.DataListTables:
      return await connectors.warehouse.listTables(parsedInput as DataListTablesInput, ctx);
    case ToolName.DataDescribeTable:
      return await connectors.warehouse.describeTable(parsedInput as DataDescribeTableInput, ctx);
    case ToolName.DataPeek:
      return await connectors.warehouse.peek(parsedInput as DataPeekInput, ctx);

    case ToolName.RegistryListAgents:
      return await connectors.registry.listAgents(parsedInput as RegistryListAgentsInput, ctx);
    case ToolName.RegistryGetAgent:
      return await connectors.registry.getAgent(parsedInput as RegistryGetAgentInput, ctx);
    case ToolName.RegistryGetAgentGateHints:
      return await connectors.registry.getAgentGateHints(
        parsedInput as RegistryGetAgentGateHintsInput,
        ctx,
      );
    case ToolName.RegistryListAgentVersions:
      return await connectors.registry.listAgentVersions(
        parsedInput as RegistryListAgentVersionsInput,
        ctx,
      );
    case ToolName.RegistryGetActiveAgentVersion:
      return await connectors.registry.getActiveAgentVersion(
        parsedInput as RegistryGetActiveAgentVersionInput,
        ctx,
      );
    case ToolName.RegistryListSkills:
      return await connectors.registry.listSkills(parsedInput as RegistryListSkillsInput, ctx);
    case ToolName.RegistryGetSkill:
      return await connectors.registry.getSkill(parsedInput as RegistryGetSkillInput, ctx);
    case ToolName.RegistryGetSkillGateHints:
      return await connectors.registry.getSkillGateHints(
        parsedInput as RegistryGetSkillGateHintsInput,
        ctx,
      );
    case ToolName.RegistryListSkillVersions:
      return await connectors.registry.listSkillVersions(
        parsedInput as RegistryListSkillVersionsInput,
        ctx,
      );
    case ToolName.RegistryGetSkillVersion:
      return await connectors.registry.getSkillVersion(
        parsedInput as RegistryGetSkillVersionInput,
        ctx,
      );
    case ToolName.RegistryGetActiveSkillVersion:
      return await connectors.registry.getActiveSkillVersion(
        parsedInput as RegistryGetActiveSkillVersionInput,
        ctx,
      );
    case ToolName.RegistryGetArtifact:
      return await connectors.registry.getArtifact(parsedInput as RegistryGetArtifactInput, ctx);
    case ToolName.RegistryGetArtifactRetention:
      return await connectors.registry.getArtifactRetention(
        parsedInput as RegistryGetArtifactRetentionInput,
        ctx,
      );
    case ToolName.RegistryGetProvenance:
      return await connectors.registry.getProvenance(parsedInput as RegistryGetProvenanceInput, ctx);
    case ToolName.RegistryGetGraphSubgraph:
      return await connectors.registry.getGraphSubgraph(
        parsedInput as RegistryGetGraphSubgraphInput,
        ctx,
      );
    case ToolName.RegistryListCommits:
      return await connectors.registry.listCommits(
        parsedInput as RegistryListCommitsInput,
        ctx,
      );
    case ToolName.RegistryGetCommit:
      return await connectors.registry.getCommit(parsedInput as RegistryGetCommitInput, ctx);
    case ToolName.RegistryGetCommitDiff:
      return await connectors.registry.getCommitDiff(
        parsedInput as RegistryGetCommitDiffInput,
        ctx,
      );
    case ToolName.RegistryGetCommitAncestry:
      return await connectors.registry.getCommitAncestry(
        parsedInput as RegistryGetCommitAncestryInput,
        ctx,
      );
    case ToolName.RegistryGetCommitDescendants:
      return await connectors.registry.getCommitDescendants(
        parsedInput as RegistryGetCommitDescendantsInput,
        ctx,
      );
    case ToolName.RegistryGetCommitMergeBase:
      return await connectors.registry.getCommitMergeBase(
        parsedInput as RegistryGetCommitMergeBaseInput,
        ctx,
      );
    case ToolName.RegistryGetCommitRange:
      return await connectors.registry.getCommitRange(
        parsedInput as RegistryGetCommitRangeInput,
        ctx,
      );
    case ToolName.RegistryGetPointerTimeline:
      return await connectors.registry.getPointerTimeline(
        parsedInput as RegistryGetPointerTimelineInput,
        ctx,
      );
    case ToolName.RegistryListRefs:
      return await connectors.registry.listRefs(parsedInput as RegistryListRefsInput, ctx);
    case ToolName.RegistryGetRef:
      return await connectors.registry.getRef(parsedInput as RegistryGetRefInput, ctx);
    case ToolName.RegistryListRefHistory:
      return await connectors.registry.listRefHistory(
        parsedInput as RegistryListRefHistoryInput,
        ctx,
      );
    case ToolName.RegistryListTags:
      return await connectors.registry.listTags(parsedInput as RegistryListTagsInput, ctx);
    case ToolName.RegistryGetTag:
      return await connectors.registry.getTag(parsedInput as RegistryGetTagInput, ctx);
    case ToolName.RegistryListWorkspaces:
      return await connectors.registry.listWorkspaces(
        parsedInput as RegistryListWorkspacesInput,
        ctx,
      );
    case ToolName.RegistryGetWorkspace:
      return await connectors.registry.getWorkspace(
        parsedInput as RegistryGetWorkspaceInput,
        ctx,
      );
    case ToolName.RegistryListWorkspaceHistory:
      return await connectors.registry.listWorkspaceHistory(
        parsedInput as RegistryListWorkspaceHistoryInput,
        ctx,
      );
    case ToolName.RegistryListArtifactManifests:
      return await connectors.registry.listArtifactManifests(
        parsedInput as RegistryListArtifactManifestsInput,
        ctx,
      );
    case ToolName.RegistryGetArtifactManifest:
      return await connectors.registry.getArtifactManifest(
        parsedInput as RegistryGetArtifactManifestInput,
        ctx,
      );
    case ToolName.RegistryGetArtifactManifestDiff:
      return await connectors.registry.getArtifactManifestDiff(
        parsedInput as RegistryGetArtifactManifestDiffInput,
        ctx,
      );
    case ToolName.RegistryListRetentionRoots:
      return await connectors.registry.listRetentionRoots(
        parsedInput as RegistryListRetentionRootsInput,
        ctx,
      );
    case ToolName.RegistryAnalyzeRetentionRoot:
      return await connectors.registry.analyzeRetentionRoot(
        parsedInput as RegistryAnalyzeRetentionRootInput,
        ctx,
      );
    case ToolName.RegistryPreviewGcPlan:
      return await connectors.registry.previewGcPlan(
        parsedInput as RegistryPreviewGcPlanInput,
        ctx,
      );
    case ToolName.RegistryListGcJobs:
      return await connectors.registry.listGcJobs(
        parsedInput as RegistryListGcJobsInput,
        ctx,
      );
    case ToolName.RegistryGetGcJob:
      return await connectors.registry.getGcJob(
        parsedInput as RegistryGetGcJobInput,
        ctx,
      );
    case ToolName.RegistryListGcJobExecutions:
      return await connectors.registry.listGcJobExecutions(
        parsedInput as RegistryListGcJobExecutionsInput,
        ctx,
      );
    case ToolName.RegistryGetGcJobReclamationPreview:
      return await connectors.registry.getGcJobReclamationPreview(
        parsedInput as RegistryGetGcJobReclamationPreviewInput,
        ctx,
      );
    case ToolName.RegistryListGcJobReclamations:
      return await connectors.registry.listGcJobReclamations(
        parsedInput as RegistryListGcJobReclamationsInput,
        ctx,
      );
    case ToolName.RegistryListGcJobReclamationApprovals:
      return await connectors.registry.listGcJobReclamationApprovals(
        parsedInput as RegistryListGcJobReclamationApprovalsInput,
        ctx,
      );
    case ToolName.RegistryListTasks:
      return await connectors.registry.listTasks(parsedInput as RegistryListTasksInput, ctx);
    case ToolName.RegistryGetTask:
      return await connectors.registry.getTask(parsedInput as RegistryGetTaskInput, ctx);
    case ToolName.RegistryVerifyPublication:
      return await connectors.registry.verifyPublication(parsedInput as RegistryVerifyPublicationInput, ctx);
    case ToolName.RegistryGetAttestations:
      return await connectors.registry.getAttestations(parsedInput as RegistryGetAttestationsInput, ctx);
    case ToolName.RegistryListAdvisories:
      return await connectors.registry.listAdvisories(
        parsedInput as RegistryListAdvisoriesInput,
        ctx,
      );
    case ToolName.RegistryGetAdvisory:
      return await connectors.registry.getAdvisory(
        parsedInput as RegistryGetAdvisoryInput,
        ctx,
      );
    case ToolName.RegistryListPolicyPackages:
      return await connectors.registry.listPolicyPackages(
        parsedInput as RegistryListPolicyPackagesInput,
        ctx,
      );
    case ToolName.RegistryGetPolicyPackage:
      return await connectors.registry.getPolicyPackage(
        parsedInput as RegistryGetPolicyPackageInput,
        ctx,
      );
    case ToolName.RegistrySimulatePolicyPackage:
      return await connectors.registry.simulatePolicyPackage(
        parsedInput as RegistrySimulatePolicyPackageInput,
        ctx,
      );
    case ToolName.RegistryListOntologyPackages:
      return await connectors.registry.listOntologyPackages(
        parsedInput as RegistryListOntologyPackagesInput,
        ctx,
      );
    case ToolName.RegistryGetOntologyPackage:
      return await connectors.registry.getOntologyPackage(
        parsedInput as RegistryGetOntologyPackageInput,
        ctx,
      );
    case ToolName.RegistryListDeFactoTerms:
      return await connectors.registry.listDeFactoTerms(
        parsedInput as RegistryListDeFactoTermsInput,
        ctx,
      );
    case ToolName.RegistryGetDeFactoTermsAnalysis:
      return await connectors.registry.getDeFactoTermsAnalysis(
        parsedInput as RegistryGetDeFactoTermsAnalysisInput,
        ctx,
      );
    case ToolName.RegistryGetUsageSignal:
      return await connectors.registry.getUsageSignal(
        parsedInput as RegistryGetUsageSignalInput,
        ctx,
      );
    case ToolName.RegistryGetUsageFeedback:
      return await connectors.registry.getUsageFeedback(
        parsedInput as RegistryGetUsageFeedbackInput,
        ctx,
      );
    case ToolName.RegistryGetOntologyCurrent:
      return await connectors.registry.getOntologyCurrent(
        parsedInput as RegistryGetOntologyCurrentInput,
        ctx,
      );
    case ToolName.RegistryGetOntologyDrift:
      return await connectors.registry.getOntologyDrift(
        parsedInput as RegistryGetOntologyDriftInput,
        ctx,
      );
    case ToolName.RegistryGetOntologyImpact:
      return await connectors.registry.getOntologyImpact(
        parsedInput as RegistryGetOntologyImpactInput,
        ctx,
      );
    case ToolName.RegistryGetPublishedOntologyImpact:
      return await connectors.registry.getPublishedOntologyImpact(
        parsedInput as RegistryGetPublishedOntologyImpactInput,
        ctx,
      );
    case ToolName.RegistryGetLatestPublishedOntologyImpact:
      return await connectors.registry.getLatestPublishedOntologyImpact(
        parsedInput as RegistryGetLatestPublishedOntologyImpactInput,
        ctx,
      );
    case ToolName.RegistryListPendingReviews:
      return await connectors.registry.listPendingReviews(
        parsedInput as RegistryListPendingReviewsInput,
        ctx,
      );
    case ToolName.RegistryGetAttention:
      return await connectors.registry.getAttention(
        parsedInput as RegistryGetAttentionInput,
        ctx,
      );
    case ToolName.RegistryListPublicKeys:
      return await connectors.registry.listPublicKeys(
        parsedInput as RegistryListPublicKeysInput,
        ctx,
      );
    case ToolName.RegistryGetPublicKey:
      return await connectors.registry.getPublicKey(
        parsedInput as RegistryGetPublicKeyInput,
        ctx,
      );
    case ToolName.RegistryGetTrustRootPosture:
      return await connectors.registry.getTrustRootPosture(
        parsedInput as RegistryGetTrustRootPostureInput,
        ctx,
      );
    case ToolName.RegistryGetWitnessCoverage:
      return await connectors.registry.getWitnessCoverage(
        parsedInput as RegistryGetWitnessCoverageInput,
        ctx,
      );
    case ToolName.RegistryGetGovernanceTransparencyComparison:
      return await connectors.registry.getGovernanceTransparencyComparison(
        parsedInput as RegistryGetGovernanceTransparencyComparisonInput,
        ctx,
      );
    case ToolName.RegistryGetGovernanceLog:
      return await connectors.registry.getGovernanceLog(
        parsedInput as RegistryGetGovernanceLogInput,
        ctx,
      );
    case ToolName.RegistryGetGovernanceLogProof:
      return await connectors.registry.getGovernanceLogProof(
        parsedInput as RegistryGetGovernanceLogProofInput,
        ctx,
      );
    case ToolName.RegistryGetGovernanceLogReplay:
      return await connectors.registry.getGovernanceLogReplay(
        parsedInput as RegistryGetGovernanceLogReplayInput,
        ctx,
      );
    case ToolName.RegistryListEvents:
      return await connectors.registry.listEvents(
        parsedInput as RegistryListEventsInput,
        ctx,
      );
    case ToolName.RegistryListTransparencyLogs:
      return await connectors.registry.listTransparencyLogs(
        parsedInput as RegistryListTransparencyLogsInput,
        ctx,
      );
    case ToolName.RegistryGetTransparencyLog:
      return await connectors.registry.getTransparencyLog(
        parsedInput as RegistryGetTransparencyLogInput,
        ctx,
      );
    case ToolName.RegistryGetTransparencyLogVerification:
      return await connectors.registry.getTransparencyLogVerification(
        parsedInput as RegistryGetTransparencyLogVerificationInput,
        ctx,
      );
    case ToolName.RegistryGetTransparencyLogTimeline:
      return await connectors.registry.getTransparencyLogTimeline(
        parsedInput as RegistryGetTransparencyLogTimelineInput,
        ctx,
      );
    case ToolName.RegistryGetRecertificationQueue:
      return await connectors.registry.getRecertificationQueue(
        parsedInput as RegistryGetRecertificationQueueInput,
        ctx,
      );
    case ToolName.RegistryListRevalidationJobs:
      return await connectors.registry.listRevalidationJobs(
        parsedInput as RegistryListRevalidationJobsInput,
        ctx,
      );
    case ToolName.RegistryGetRevalidationJob:
      return await connectors.registry.getRevalidationJob(
        parsedInput as RegistryGetRevalidationJobInput,
        ctx,
      );
    case ToolName.RegistryGetTufStatus:
      return await connectors.registry.getTufStatus(
        parsedInput as RegistryGetTufStatusInput,
        ctx,
      );
    case ToolName.RegistryGetTufMetadata:
      return await connectors.registry.getTufMetadata(
        parsedInput as RegistryGetTufMetadataInput,
        ctx,
      );
    case ToolName.RegistryGetTufTargetContent:
      return await connectors.registry.getTufTargetContent(
        parsedInput as RegistryGetTufTargetContentInput,
        ctx,
      );
    case ToolName.RegistryVerifyTufTarget:
      return await connectors.registry.verifyTufTarget(
        parsedInput as RegistryVerifyTufTargetInput,
        ctx,
      );
    case ToolName.RegistrySearch:
      return await connectors.registry.search(parsedInput as RegistrySearchInput, ctx);
    default:
      // This should be unreachable if registry is the source of truth.
      throw new DomainError({
        code: ErrorCode.ToolNotFound,
        httpStatus: 404,
        safeMessage: 'Tool not found.',
      });
  }
}

function buildInputAudit(
  parsedInput: unknown,
  toolName: string,
): { sha256: string; preview_redacted: Record<string, unknown> } {
  const json = safeStableStringify(parsedInput);
  const sha256 = createHash('sha256').update(json, 'utf8').digest('hex');
  const preview_redacted = redactPreview(parsedInput, toolName);
  return { sha256, preview_redacted };
}

function safeStableStringify(value: unknown): string {
  try {
    return JSON.stringify(value);
  } catch {
    return '"[unstringifiable]"';
  }
}

function redactPreview(value: unknown, toolName: string): Record<string, unknown> {
  if (!value || typeof value !== 'object') {
    return { value: '[non_object]' };
  }

  const obj = { ...(value as Record<string, unknown>) };

  if (toolName === ToolName.DataQuery && typeof obj['sql'] === 'string') {
    const sql = obj['sql'] as string;
    obj['sql_sha256'] = createHash('sha256').update(sql, 'utf8').digest('hex');
    obj['sql_length'] = sql.length;
    obj['sql'] = '[REDACTED]';
  }

  // Defensive removal if callers ever add secret-like fields.
  for (const key of ['token', 'access_token', 'refresh_token', 'password', 'connection_string']) {
    if (key in obj) {
      obj[key] = '[REDACTED]';
    }
  }

  return obj;
}

function mapPolicyDenyToErrorCode(toolName: string, reason: string) {
  const sqlReasons = new Set([
    'empty_sql',
    'multiple_statements',
    'not_select_or_with',
    'has_comments',
    'forbidden_keyword',
    'not_read_only',
  ]);

  if (toolName === ToolName.DataQuery && sqlReasons.has(reason)) return ErrorCode.SqlNotReadOnly;
  return ErrorCode.AuthForbidden;
}

function safeErrorMessage(code: string): string {
  switch (code) {
    case ErrorCode.SqlNotReadOnly:
      return 'Only single-statement read-only queries are allowed.';
    case ErrorCode.ConnectorTimeout:
      return 'The request timed out.';
    case ErrorCode.ResultTooLarge:
      return 'Result too large.';
    case ErrorCode.AuthUnauthenticated:
      return 'Unauthorized.';
    case ErrorCode.AuthForbidden:
      return 'Access denied.';
    case ErrorCode.RegistryEntityNotFound:
      return 'Registry entity not found.';
    case ErrorCode.RegistryArtifactNotFound:
      return 'Registry artifact not found.';
    case ErrorCode.ValidationError:
      return 'Invalid tool input.';
    case ErrorCode.ToolNotFound:
      return 'Tool not found.';
    default:
      return 'Internal error.';
  }
}

async function withTimeout<T>(p: Promise<T>, timeoutMs: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      reject(
        new DomainError({
          code: ErrorCode.ConnectorTimeout,
          httpStatus: 504,
          safeMessage: safeErrorMessage(ErrorCode.ConnectorTimeout),
        }),
      );
    }, timeoutMs);
  });

  try {
    return await Promise.race([p, timeout]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function shapeResult(
  toolName: string,
  rawResult: unknown,
  limits: { max_rows: number; max_output_bytes: number },
): unknown {
  if (toolName === ToolName.DataQuery) {
    return truncateQueryOutput(rawResult as DataQueryOutput, limits.max_rows, limits.max_output_bytes);
  }
  if (toolName === ToolName.RegistryGetArtifact) {
    return truncateArtifactOutput(rawResult as RegistryGetArtifactOutput, limits.max_output_bytes);
  }
  if (toolName === ToolName.DataPeek) {
    return truncatePeekOutput(rawResult as DataPeekOutput, limits.max_output_bytes);
  }
  return rawResult;
}

// data.peek output is already bounded by the connector (messages/bytes); this
// is the last-resort result-size guard: drop messages from the end and report
// the truncation rather than shipping an oversized result.
function truncatePeekOutput(input: DataPeekOutput, maxBytes: number): DataPeekOutput {
  const messages = [...input.messages];
  let truncated = input.messages_truncated;
  while (
    messages.length > 0 &&
    Buffer.byteLength(JSON.stringify({ ...input, messages }), 'utf8') > maxBytes
  ) {
    messages.pop();
    truncated = true;
  }
  const result: DataPeekOutput = { ...input, messages, messages_truncated: truncated };
  if (Buffer.byteLength(JSON.stringify(result), 'utf8') > maxBytes) {
    throw new DomainError({
      code: ErrorCode.ResultTooLarge,
      httpStatus: 413,
      safeMessage: safeErrorMessage(ErrorCode.ResultTooLarge),
    });
  }
  return result;
}

function truncateArtifactOutput(
  input: RegistryGetArtifactOutput,
  maxBytes: number,
): RegistryGetArtifactOutput {
  const bytes = Buffer.from(input.content, 'utf8');
  if (bytes.length <= maxBytes) return input;

  const truncated = bytes.subarray(0, maxBytes);
  return {
    ...input,
    content: truncated.toString('utf8'),
    content_truncated: true,
  };
}

function truncateQueryOutput(
  input: DataQueryOutput,
  maxRows: number,
  maxBytes: number,
): DataQueryOutput {
  const rows = input.rows.slice(0, Math.max(0, maxRows));
  let truncated = input.truncated || rows.length < input.rows.length;

  while (Buffer.byteLength(JSON.stringify({ ...input, rows, row_count_returned: rows.length, truncated }), 'utf8') > maxBytes && rows.length > 0) {
    rows.pop();
    truncated = true;
  }

  const result: DataQueryOutput = {
    ...input,
    rows,
    row_count_returned: rows.length,
    truncated,
  };

  if (Buffer.byteLength(JSON.stringify(result), 'utf8') > maxBytes) {
    throw new DomainError({
      code: ErrorCode.ResultTooLarge,
      httpStatus: 413,
      safeMessage: safeErrorMessage(ErrorCode.ResultTooLarge),
    });
  }

  return result;
}

