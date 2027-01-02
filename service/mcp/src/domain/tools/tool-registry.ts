import {
  DataDescribeTableInputSchema,
  DataDescribeTableOutputSchema,
} from '../../contracts/tools/data-describe-table.js';
import {
  DataPeekInputSchema,
  DataPeekOutputSchema,
} from '../../contracts/tools/data-peek.js';
import {
  DataListTablesInputSchema,
  DataListTablesOutputSchema,
} from '../../contracts/tools/data-list-tables.js';
import {
  DataQueryInputSchema,
  DataQueryOutputSchema,
} from '../../contracts/tools/data-query.js';
import {
  RegistryGetAgentInputSchema,
  RegistryGetAgentOutputSchema,
} from '../../contracts/tools/registry-get-agent.js';
import {
  RegistryGetArtifactInputSchema,
  RegistryGetArtifactOutputSchema,
} from '../../contracts/tools/registry-get-artifact.js';
import {
  RegistryGetArtifactRetentionInputSchema,
  RegistryGetArtifactRetentionOutputSchema,
} from '../../contracts/tools/registry-get-artifact-retention.js';
import {
  RegistryGetProvenanceInputSchema,
  RegistryGetProvenanceOutputSchema,
} from '../../contracts/tools/registry-get-provenance.js';
import {
  RegistryGetGraphSubgraphInputSchema,
  RegistryGetGraphSubgraphOutputSchema,
} from '../../contracts/tools/registry-get-graph-subgraph.js';
import {
  RegistryListCommitsInputSchema,
  RegistryListCommitsOutputSchema,
} from '../../contracts/tools/registry-list-commits.js';
import {
  RegistryGetCommitInputSchema,
  RegistryGetCommitOutputSchema,
} from '../../contracts/tools/registry-get-commit.js';
import {
  RegistryGetCommitDiffInputSchema,
  RegistryGetCommitDiffOutputSchema,
} from '../../contracts/tools/registry-get-commit-diff.js';
import {
  RegistryGetCommitAncestryInputSchema,
  RegistryGetCommitAncestryOutputSchema,
} from '../../contracts/tools/registry-get-commit-ancestry.js';
import {
  RegistryGetCommitDescendantsInputSchema,
  RegistryGetCommitDescendantsOutputSchema,
} from '../../contracts/tools/registry-get-commit-descendants.js';
import {
  RegistryGetCommitMergeBaseInputSchema,
  RegistryGetCommitMergeBaseOutputSchema,
} from '../../contracts/tools/registry-get-commit-merge-base.js';
import {
  RegistryGetCommitRangeInputSchema,
  RegistryGetCommitRangeOutputSchema,
} from '../../contracts/tools/registry-get-commit-range.js';
import {
  RegistryGetPointerTimelineInputSchema,
  RegistryGetPointerTimelineOutputSchema,
} from '../../contracts/tools/registry-get-pointer-timeline.js';
import {
  RegistryListRefsInputSchema,
  RegistryListRefsOutputSchema,
} from '../../contracts/tools/registry-list-refs.js';
import {
  RegistryGetRefInputSchema,
  RegistryGetRefOutputSchema,
} from '../../contracts/tools/registry-get-ref.js';
import {
  RegistryListRefHistoryInputSchema,
  RegistryListRefHistoryOutputSchema,
} from '../../contracts/tools/registry-list-ref-history.js';
import {
  RegistryListTagsInputSchema,
  RegistryListTagsOutputSchema,
} from '../../contracts/tools/registry-list-tags.js';
import {
  RegistryGetTagInputSchema,
  RegistryGetTagOutputSchema,
} from '../../contracts/tools/registry-get-tag.js';
import {
  RegistryListWorkspacesInputSchema,
  RegistryListWorkspacesOutputSchema,
} from '../../contracts/tools/registry-list-workspaces.js';
import {
  RegistryGetWorkspaceInputSchema,
  RegistryGetWorkspaceOutputSchema,
} from '../../contracts/tools/registry-get-workspace.js';
import {
  RegistryListWorkspaceHistoryInputSchema,
  RegistryListWorkspaceHistoryOutputSchema,
} from '../../contracts/tools/registry-list-workspace-history.js';
import {
  RegistryListArtifactManifestsInputSchema,
  RegistryListArtifactManifestsOutputSchema,
} from '../../contracts/tools/registry-list-artifact-manifests.js';
import {
  RegistryGetArtifactManifestInputSchema,
  RegistryGetArtifactManifestOutputSchema,
} from '../../contracts/tools/registry-get-artifact-manifest.js';
import {
  RegistryGetArtifactManifestDiffInputSchema,
  RegistryGetArtifactManifestDiffOutputSchema,
} from '../../contracts/tools/registry-get-artifact-manifest-diff.js';
import {
  RegistryListRetentionRootsInputSchema,
  RegistryListRetentionRootsOutputSchema,
} from '../../contracts/tools/registry-list-retention-roots.js';
import {
  RegistryAnalyzeRetentionRootInputSchema,
  RegistryAnalyzeRetentionRootOutputSchema,
} from '../../contracts/tools/registry-analyze-retention-root.js';
import {
  RegistryPreviewGcPlanInputSchema,
  RegistryPreviewGcPlanOutputSchema,
} from '../../contracts/tools/registry-preview-gc-plan.js';
import {
  RegistryListGcJobsInputSchema,
  RegistryListGcJobsOutputSchema,
} from '../../contracts/tools/registry-list-gc-jobs.js';
import {
  RegistryGetGcJobInputSchema,
  RegistryGetGcJobOutputSchema,
} from '../../contracts/tools/registry-get-gc-job.js';
import {
  RegistryListGcJobExecutionsInputSchema,
  RegistryListGcJobExecutionsOutputSchema,
} from '../../contracts/tools/registry-list-gc-job-executions.js';
import {
  RegistryGetGcJobReclamationPreviewInputSchema,
  RegistryGetGcJobReclamationPreviewOutputSchema,
} from '../../contracts/tools/registry-get-gc-job-reclamation-preview.js';
import {
  RegistryListGcJobReclamationsInputSchema,
  RegistryListGcJobReclamationsOutputSchema,
} from '../../contracts/tools/registry-list-gc-job-reclamations.js';
import {
  RegistryListGcJobReclamationApprovalsInputSchema,
  RegistryListGcJobReclamationApprovalsOutputSchema,
} from '../../contracts/tools/registry-list-gc-job-reclamation-approvals.js';
import {
  RegistryVerifyPublicationInputSchema,
  RegistryVerifyPublicationOutputSchema,
} from '../../contracts/tools/registry-verify-publication.js';
import {
  RegistryGetAttestationsInputSchema,
  RegistryGetAttestationsOutputSchema,
} from '../../contracts/tools/registry-get-attestations.js';
import {
  RegistryListTasksInputSchema,
  RegistryListTasksOutputSchema,
} from '../../contracts/tools/registry-list-tasks.js';
import {
  RegistryGetTaskInputSchema,
  RegistryGetTaskOutputSchema,
} from '../../contracts/tools/registry-get-task.js';
import {
  RegistryListAdvisoriesInputSchema,
  RegistryListAdvisoriesOutputSchema,
} from '../../contracts/tools/registry-list-advisories.js';
import {
  RegistryGetAdvisoryInputSchema,
  RegistryGetAdvisoryOutputSchema,
} from '../../contracts/tools/registry-get-advisory.js';
import {
  RegistryListPolicyPackagesInputSchema,
  RegistryListPolicyPackagesOutputSchema,
} from '../../contracts/tools/registry-list-policy-packages.js';
import {
  RegistryGetPolicyPackageInputSchema,
  RegistryGetPolicyPackageOutputSchema,
} from '../../contracts/tools/registry-get-policy-package.js';
import {
  RegistrySimulatePolicyPackageInputSchema,
  RegistrySimulatePolicyPackageOutputSchema,
} from '../../contracts/tools/registry-simulate-policy-package.js';
import {
  RegistryListOntologyPackagesInputSchema,
  RegistryListOntologyPackagesOutputSchema,
} from '../../contracts/tools/registry-list-ontology-packages.js';
import {
  RegistryGetOntologyPackageInputSchema,
  RegistryGetOntologyPackageOutputSchema,
} from '../../contracts/tools/registry-get-ontology-package.js';
import {
  RegistryListDeFactoTermsInputSchema,
  RegistryListDeFactoTermsOutputSchema,
} from '../../contracts/tools/registry-list-de-facto-terms.js';
import {
  RegistryGetDeFactoTermsAnalysisInputSchema,
  RegistryGetDeFactoTermsAnalysisOutputSchema,
} from '../../contracts/tools/registry-get-de-facto-terms-analysis.js';
import {
  RegistryGetUsageSignalInputSchema,
  RegistryGetUsageSignalOutputSchema,
} from '../../contracts/tools/registry-get-usage-signal.js';
import {
  RegistryGetUsageFeedbackInputSchema,
  RegistryGetUsageFeedbackOutputSchema,
} from '../../contracts/tools/registry-get-usage-feedback.js';
import {
  RegistryGetOntologyCurrentInputSchema,
  RegistryGetOntologyCurrentOutputSchema,
} from '../../contracts/tools/registry-get-ontology-current.js';
import {
  RegistryGetOntologyDriftInputSchema,
  RegistryGetOntologyDriftOutputSchema,
} from '../../contracts/tools/registry-get-ontology-drift.js';
import {
  RegistryGetOntologyImpactInputSchema,
  RegistryGetOntologyImpactOutputSchema,
} from '../../contracts/tools/registry-get-ontology-impact.js';
import {
  RegistryGetPublishedOntologyImpactInputSchema,
  RegistryGetPublishedOntologyImpactOutputSchema,
} from '../../contracts/tools/registry-get-published-ontology-impact.js';
import {
  RegistryGetLatestPublishedOntologyImpactInputSchema,
  RegistryGetLatestPublishedOntologyImpactOutputSchema,
} from '../../contracts/tools/registry-get-latest-published-ontology-impact.js';
import {
  RegistryListPendingReviewsInputSchema,
  RegistryListPendingReviewsOutputSchema,
} from '../../contracts/tools/registry-list-pending-reviews.js';
import {
  RegistryGetAttentionInputSchema,
  RegistryGetAttentionOutputSchema,
} from '../../contracts/tools/registry-get-attention.js';
import {
  RegistryListPublicKeysInputSchema,
  RegistryListPublicKeysOutputSchema,
} from '../../contracts/tools/registry-list-public-keys.js';
import {
  RegistryGetPublicKeyInputSchema,
  RegistryGetPublicKeyOutputSchema,
} from '../../contracts/tools/registry-get-public-key.js';
import {
  RegistryGetTrustRootPostureInputSchema,
  RegistryGetTrustRootPostureOutputSchema,
} from '../../contracts/tools/registry-get-trust-root-posture.js';
import {
  RegistryGetWitnessCoverageInputSchema,
  RegistryGetWitnessCoverageOutputSchema,
} from '../../contracts/tools/registry-get-witness-coverage.js';
import {
  RegistryGetGovernanceTransparencyComparisonInputSchema,
  RegistryGetGovernanceTransparencyComparisonOutputSchema,
} from '../../contracts/tools/registry-get-governance-transparency-comparison.js';
import {
  RegistryGetGovernanceLogInputSchema,
  RegistryGetGovernanceLogOutputSchema,
} from '../../contracts/tools/registry-get-governance-log.js';
import {
  RegistryGetGovernanceLogProofInputSchema,
  RegistryGetGovernanceLogProofOutputSchema,
} from '../../contracts/tools/registry-get-governance-log-proof.js';
import {
  RegistryGetGovernanceLogReplayInputSchema,
  RegistryGetGovernanceLogReplayOutputSchema,
} from '../../contracts/tools/registry-get-governance-log-replay.js';
import {
  RegistryListEventsInputSchema,
  RegistryListEventsOutputSchema,
} from '../../contracts/tools/registry-list-events.js';
import {
  RegistryListTransparencyLogsInputSchema,
  RegistryListTransparencyLogsOutputSchema,
} from '../../contracts/tools/registry-list-transparency-logs.js';
import {
  RegistryGetTransparencyLogInputSchema,
  RegistryGetTransparencyLogOutputSchema,
} from '../../contracts/tools/registry-get-transparency-log.js';
import {
  RegistryGetTransparencyLogVerificationInputSchema,
  RegistryGetTransparencyLogVerificationOutputSchema,
} from '../../contracts/tools/registry-get-transparency-log-verification.js';
import {
  RegistryGetTransparencyLogTimelineInputSchema,
  RegistryGetTransparencyLogTimelineOutputSchema,
} from '../../contracts/tools/registry-get-transparency-log-timeline.js';
import {
  RegistryGetRecertificationQueueInputSchema,
  RegistryGetRecertificationQueueOutputSchema,
} from '../../contracts/tools/registry-get-recertification-queue.js';
import {
  RegistryListRevalidationJobsInputSchema,
  RegistryListRevalidationJobsOutputSchema,
} from '../../contracts/tools/registry-list-revalidation-jobs.js';
import {
  RegistryGetRevalidationJobInputSchema,
  RegistryGetRevalidationJobOutputSchema,
} from '../../contracts/tools/registry-get-revalidation-job.js';
import {
  RegistryGetTufStatusInputSchema,
  RegistryGetTufStatusOutputSchema,
} from '../../contracts/tools/registry-get-tuf-status.js';
import {
  RegistryGetTufMetadataInputSchema,
  RegistryGetTufMetadataOutputSchema,
} from '../../contracts/tools/registry-get-tuf-metadata.js';
import {
  RegistryGetTufTargetContentInputSchema,
  RegistryGetTufTargetContentOutputSchema,
} from '../../contracts/tools/registry-get-tuf-target-content.js';
import {
  RegistryVerifyTufTargetInputSchema,
  RegistryVerifyTufTargetOutputSchema,
} from '../../contracts/tools/registry-verify-tuf-target.js';
import {
  RegistryGetSkillInputSchema,
  RegistryGetSkillOutputSchema,
} from '../../contracts/tools/registry-get-skill.js';
import {
  RegistryGetAgentGateHintsInputSchema,
  RegistryGetAgentGateHintsOutputSchema,
} from '../../contracts/tools/registry-get-agent-gate-hints.js';
import {
  RegistryListAgentVersionsInputSchema,
  RegistryListAgentVersionsOutputSchema,
} from '../../contracts/tools/registry-list-agent-versions.js';
import {
  RegistryGetActiveAgentVersionInputSchema,
  RegistryGetActiveAgentVersionOutputSchema,
} from '../../contracts/tools/registry-get-active-agent-version.js';
import {
  RegistryListSkillVersionsInputSchema,
  RegistryListSkillVersionsOutputSchema,
} from '../../contracts/tools/registry-list-skill-versions.js';
import {
  RegistryGetSkillVersionInputSchema,
  RegistryGetSkillVersionOutputSchema,
} from '../../contracts/tools/registry-get-skill-version.js';
import {
  RegistryGetActiveSkillVersionInputSchema,
  RegistryGetActiveSkillVersionOutputSchema,
} from '../../contracts/tools/registry-get-active-skill-version.js';
import {
  RegistryGetSkillGateHintsInputSchema,
  RegistryGetSkillGateHintsOutputSchema,
} from '../../contracts/tools/registry-get-skill-gate-hints.js';
import {
  RegistryListAgentsInputSchema,
  RegistryListAgentsOutputSchema,
} from '../../contracts/tools/registry-list-agents.js';
import {
  RegistryListSkillsInputSchema,
  RegistryListSkillsOutputSchema,
} from '../../contracts/tools/registry-list-skills.js';
import {
  RegistrySearchInputSchema,
  RegistrySearchOutputSchema,
} from '../../contracts/tools/registry-search.js';
import type { ToolDefinition } from './tool-definition.js';
import { ToolName } from './tool-names.js';

export class ToolRegistry {
  private readonly toolsByName: Map<string, ToolDefinition>;

  private constructor(tools: ToolDefinition[]) {
    this.toolsByName = new Map(tools.map((t) => [t.name, t]));
  }

  static buildDefault(): ToolRegistry {
    return new ToolRegistry([
      {
        name: ToolName.DataQuery,
        version: '1.0.0',
        description: 'Run a read-only SQL query against an approved data source.',
        risk_tier: 'READ_ONLY',
        inputSchema: DataQueryInputSchema,
        outputSchema: DataQueryOutputSchema,
      },
      {
        name: ToolName.DataListTables,
        version: '1.0.0',
        description: 'List tables available in a data source.',
        risk_tier: 'READ_ONLY',
        inputSchema: DataListTablesInputSchema,
        outputSchema: DataListTablesOutputSchema,
      },
      {
        name: ToolName.DataDescribeTable,
        version: '1.0.0',
        description: 'Describe a table (columns and basic metadata).',
        risk_tier: 'READ_ONLY',
        inputSchema: DataDescribeTableInputSchema,
        outputSchema: DataDescribeTableOutputSchema,
      },
      {
        name: ToolName.DataPeek,
        version: '1.1.0',
        description:
          'Peek at a bounded sample of recent messages from a stream source (Kafka, Kinesis): shape-only with fingerprint_v1 value classes (byte sizes, encodings, JSON field hints, formats/shapes such as uuid/iso8601 — never content), hard caps, no offset commits, disabled by default (PEEK_NOT_ENABLED_FOR_SOURCE).',
        risk_tier: 'READ_ONLY',
        inputSchema: DataPeekInputSchema,
        outputSchema: DataPeekOutputSchema,
      },

      {
        name: ToolName.RegistryListAgents,
        version: '1.0.0',
        description: 'List agents in the registry.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListAgentsInputSchema,
        outputSchema: RegistryListAgentsOutputSchema,
      },
      {
        name: ToolName.RegistryGetAgent,
        version: '1.1.0',
        description: 'Get an agent and its linked entities (skills/artifacts/harnesses), plus trust and advisory consumer feedback summaries for the active version.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetAgentInputSchema,
        outputSchema: RegistryGetAgentOutputSchema,
      },
      {
        name: ToolName.RegistryGetAgentGateHints,
        version: '1.0.0',
        description:
          'Read-only, non-throwing mirror of policy-driven publish/certify gates for one exact agent version: publication_urn, bound policy_version (or null), gate hints (gate, operation, applicable, satisfied, reason; non-applicable gates normalized to satisfied:true), would_publish, and would_certify. Declared gate readiness only; never publishes, certifies, executes gates, or writes. Missing versions return AGENT_VERSION_NOT_FOUND.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetAgentGateHintsInputSchema,
        outputSchema: RegistryGetAgentGateHintsOutputSchema,
      },
      {
        name: ToolName.RegistryListAgentVersions,
        version: '1.0.0',
        description:
          'Read-only chronological (version ascending) list of version records for one agent_key: agent_version node, linked skills, artifacts, harnesses, governance artifacts, and optional freshness. Honors configured read gates when enabled; unknown agent keys yield an empty list; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListAgentVersionsInputSchema,
        outputSchema: RegistryListAgentVersionsOutputSchema,
      },
      {
        name: ToolName.RegistryGetActiveAgentVersion,
        version: '1.0.0',
        description:
          'Read-only currently active version record for one agent_key (agent_version node, linked skills, artifacts, harnesses, governance artifacts, and optional freshness). Missing active versions return AGENT_ACTIVE_VERSION_NOT_FOUND; honors configured read gates; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetActiveAgentVersionInputSchema,
        outputSchema: RegistryGetActiveAgentVersionOutputSchema,
      },
      {
        name: ToolName.RegistryListSkills,
        version: '1.0.0',
        description: 'List skills in the registry.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListSkillsInputSchema,
        outputSchema: RegistryListSkillsOutputSchema,
      },
      {
        name: ToolName.RegistryGetSkill,
        version: '1.1.0',
        description: 'Get a skill and its linked artifacts, plus trust and advisory consumer feedback summaries for the active version.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetSkillInputSchema,
        outputSchema: RegistryGetSkillOutputSchema,
      },
      {
        name: ToolName.RegistryGetSkillGateHints,
        version: '1.0.0',
        description:
          'Read-only, non-throwing mirror of policy-driven publish/certify gates for one exact skill version: publication_urn, bound policy_version (or null), gate hints (gate, operation, applicable, satisfied, reason; non-applicable gates normalized to satisfied:true), would_publish, and would_certify. Declared gate readiness only; never publishes, certifies, executes gates, or writes. Missing versions return SKILL_VERSION_NOT_FOUND.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetSkillGateHintsInputSchema,
        outputSchema: RegistryGetSkillGateHintsOutputSchema,
      },
      {
        name: ToolName.RegistryListSkillVersions,
        version: '1.0.0',
        description:
          'Read-only chronological (version ascending) list of version records for one skill_key: skill_version node, linked implementation artifacts, upstream versions, governance artifacts, and optional freshness. Honors configured read gates when enabled; unknown skill keys yield an empty list; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListSkillVersionsInputSchema,
        outputSchema: RegistryListSkillVersionsOutputSchema,
      },
      {
        name: ToolName.RegistryGetSkillVersion,
        version: '1.0.0',
        description:
          'Read-only exact version record for one skill_key and positive version: skill_version node, linked implementation artifacts, upstream versions, governance artifacts, and optional freshness. Missing versions return SKILL_VERSION_NOT_FOUND; honors configured read gates; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetSkillVersionInputSchema,
        outputSchema: RegistryGetSkillVersionOutputSchema,
      },
      {
        name: ToolName.RegistryGetActiveSkillVersion,
        version: '1.0.0',
        description:
          'Read-only currently active version record for one skill_key (skill_version node, linked implementation artifacts, upstream versions, governance artifacts, and optional freshness). Missing active versions return SKILL_ACTIVE_VERSION_NOT_FOUND; honors configured read gates; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetActiveSkillVersionInputSchema,
        outputSchema: RegistryGetActiveSkillVersionOutputSchema,
      },
      {
        name: ToolName.RegistryGetArtifact,
        version: '1.0.0',
        description:
          'Fetch an artifact (content-addressed file) by sha256/URN. The response re-hashes the bytes; treat digest_verified: false as untrusted.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetArtifactInputSchema,
        outputSchema: RegistryGetArtifactOutputSchema,
      },
      {
        name: ToolName.RegistryGetArtifactRetention,
        version: '1.0.0',
        description:
          'Read-only WORM immutability report for one content-addressed artifact by sha256 or artifact_urn: sha256, present, object_lock ({mode, retain_until, legal_hold} or null on backends that cannot report Object Lock), and immutability_enforced (true for COMPLIANCE or active GOVERNANCE retention). Missing artifacts return REGISTRY_ARTIFACT_NOT_FOUND; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetArtifactRetentionInputSchema,
        outputSchema: RegistryGetArtifactRetentionOutputSchema,
      },
      {
        name: ToolName.RegistryGetProvenance,
        version: '1.0.0',
        description: 'Get the PROV-O provenance chain and audit replay for a publication version.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetProvenanceInputSchema,
        outputSchema: RegistryGetProvenanceOutputSchema,
      },
      {
        name: ToolName.RegistryGetGraphSubgraph,
        version: '1.0.0',
        description:
          'Read-only bounded graph subgraph rooted at root_urn (depth 1..5, default 3): sorted nodes (id, urn, entity_type, label, properties) and outbound edges (id, from_urn, to_urn, predicate, label). Operator-only webhook configuration/delivery and usage feedback entities are excluded from the public projection. Missing or operator-only roots return GRAPH_ROOT_NOT_FOUND; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetGraphSubgraphInputSchema,
        outputSchema: RegistryGetGraphSubgraphOutputSchema,
      },
      {
        name: ToolName.RegistryListCommits,
        version: '1.0.0',
        description:
          'Read-only time-aware commit summaries with optional ISO-like valid_at and transaction_as_of temporal filters. No writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListCommitsInputSchema,
        outputSchema: RegistryListCommitsOutputSchema,
      },
      {
        name: ToolName.RegistryGetCommit,
        version: '1.0.0',
        description:
          'Read-only time-aware commit detail for commit_id (optional ISO-like valid_at and transaction_as_of temporal filters): parent/child commits, manifests, blobs, refs, tags, and workspaces. Missing commits return COMMIT_NOT_FOUND; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetCommitInputSchema,
        outputSchema: RegistryGetCommitOutputSchema,
      },
      {
        name: ToolName.RegistryGetCommitDiff,
        version: '1.0.0',
        description:
          'Read-only time-aware manifest-first commit diff for commit_id against an optional base_commit_id (defaults to the single parent, or an empty baseline for a root commit; merge commits require base_commit_id): deterministic added/removed/changed/unchanged manifests and blobs, with content changes paired by original_path. Optional ISO-like valid_at/transaction_as_of filters target and base visibility. Missing commits return COMMIT_NOT_FOUND; ambiguous merge bases return VALIDATION_ERROR; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetCommitDiffInputSchema,
        outputSchema: RegistryGetCommitDiffOutputSchema,
      },
      {
        name: ToolName.RegistryGetCommitAncestry,
        version: '1.0.0',
        description:
          'Read-only bounded time-aware commit ancestry graph for commit_id: deterministic breadth-first ancestors with minimum depths and parent edges among included commits, bounded by max_depth (1..25, default 10) and max_nodes (1..500, default 200), with truncated=true when matching parents fall outside the bounds. Optional ISO-like valid_at/transaction_as_of filters focus and ancestor visibility. Missing commits return COMMIT_NOT_FOUND; invalid bounds return VALIDATION_ERROR; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetCommitAncestryInputSchema,
        outputSchema: RegistryGetCommitAncestryOutputSchema,
      },
      {
        name: ToolName.RegistryGetCommitDescendants,
        version: '1.0.0',
        description:
          'Read-only bounded time-aware commit descendants graph for commit_id: deterministic breadth-first reverse traversal of sg:parentCommit (children in URN order) with minimum depths and child edges among included commits, bounded by max_depth (1..25, default 10) and max_nodes (1..500, default 200), with truncated=true when matching children fall outside the bounds. Optional ISO-like valid_at/transaction_as_of filters focus and descendant visibility. Missing commits return COMMIT_NOT_FOUND; invalid bounds return VALIDATION_ERROR; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetCommitDescendantsInputSchema,
        outputSchema: RegistryGetCommitDescendantsOutputSchema,
      },
      {
        name: ToolName.RegistryGetCommitMergeBase,
        version: '1.0.0',
        description:
          'Read-only bounded time-aware commit merge-base query for commit_id and other_commit_id: deterministic breadth-first ancestor traversal in URN order bounded by max_depth (1..25, default 10) and max_nodes (1..500, default 200), returning lowest common ancestors with depth_from_commit/depth_from_other and truncated=true when matching ancestors fall outside the bounds. Optional ISO-like valid_at/transaction_as_of filters commit visibility. Missing commits or hidden other commits return COMMIT_NOT_FOUND; invalid parameters return VALIDATION_ERROR; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetCommitMergeBaseInputSchema,
        outputSchema: RegistryGetCommitMergeBaseOutputSchema,
      },
      {
        name: ToolName.RegistryGetCommitRange,
        version: '1.0.0',
        description:
          'Read-only bounded time-aware commit range (base_commit_id..commit_id): deterministic breadth-first ancestry difference returning commits reachable from commit_id in URN order and excluding base_commit_id and its reachable ancestors, with depth from commit_id, bounded by max_depth (1..25, default 10) and max_nodes (1..500, default 200), with truncated=true when either traversal hits the bounds. Optional ISO-like valid_at/transaction_as_of filters commit/base visibility and ancestor traversal. Missing commits or hidden base commits return COMMIT_NOT_FOUND; invalid parameters return VALIDATION_ERROR; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetCommitRangeInputSchema,
        outputSchema: RegistryGetCommitRangeOutputSchema,
      },
      {
        name: ToolName.RegistryGetPointerTimeline,
        version: '1.0.0',
        description:
          'Read-only bounded pointer activity timeline across ref and workspace immutable history records: newest-first entries with pointer kind/name/version, operation, author, recorded_at, target/previous target commits, lifecycle status transitions, and the underlying history entry. Optional filters pointer_kind (ref|workspace), exact pointer_name/author, inclusive recorded_at since/until, ISO-like valid_at/transaction_as_of (pointer and target commit visibility), limit (1..200, default 50), and offset (>=0, default 0); returns total/limit/offset/has_more. Invalid queries return VALIDATION_ERROR; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetPointerTimelineInputSchema,
        outputSchema: RegistryGetPointerTimelineOutputSchema,
      },
      {
        name: ToolName.RegistryListRefs,
        version: '1.0.0',
        description:
          'Read-only time-aware ref summaries, optionally filtered by commit_urn and ISO-like valid_at/transaction_as_of (pointer metadata and target commit visibility). No writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListRefsInputSchema,
        outputSchema: RegistryListRefsOutputSchema,
      },
      {
        name: ToolName.RegistryGetRef,
        version: '1.0.0',
        description:
          'Read-only time-aware ref detail for ref_name with resolved target commit and target commit parents (optional ISO-like valid_at/transaction_as_of filters pointer and target visibility). Missing refs return REF_NOT_FOUND; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetRefInputSchema,
        outputSchema: RegistryGetRefOutputSchema,
      },
      {
        name: ToolName.RegistryListRefHistory,
        version: '1.0.0',
        description:
          'Read-only time-aware ref pointer history for ref_name: current ref summary and pointer_version plus version-sorted append-only pointer snapshots (optional ISO-like valid_at/transaction_as_of filters history metadata and target commit visibility). Missing refs return REF_NOT_FOUND; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListRefHistoryInputSchema,
        outputSchema: RegistryListRefHistoryOutputSchema,
      },
      {
        name: ToolName.RegistryListTags,
        version: '1.0.0',
        description:
          'Read-only time-aware tag summaries, optionally filtered by commit_urn and ISO-like valid_at/transaction_as_of (pointer metadata and target commit visibility). No writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListTagsInputSchema,
        outputSchema: RegistryListTagsOutputSchema,
      },
      {
        name: ToolName.RegistryGetTag,
        version: '1.0.0',
        description:
          'Read-only time-aware tag detail for tag_name with resolved target commit and target commit parents (optional ISO-like valid_at/transaction_as_of filters pointer and target visibility). Missing tags return TAG_NOT_FOUND; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetTagInputSchema,
        outputSchema: RegistryGetTagOutputSchema,
      },
      {
        name: ToolName.RegistryListWorkspaces,
        version: '1.0.0',
        description:
          'Read-only time-aware workspace summaries, optionally filtered by base_commit_urn and ISO-like valid_at/transaction_as_of (pointer metadata and base commit visibility). No writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListWorkspacesInputSchema,
        outputSchema: RegistryListWorkspacesOutputSchema,
      },
      {
        name: ToolName.RegistryGetWorkspace,
        version: '1.0.0',
        description:
          'Read-only time-aware workspace detail for workspace_id with resolved base commit and base commit parents (optional ISO-like valid_at/transaction_as_of filters pointer and base commit visibility). Missing workspaces return WORKSPACE_NOT_FOUND; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetWorkspaceInputSchema,
        outputSchema: RegistryGetWorkspaceOutputSchema,
      },
      {
        name: ToolName.RegistryListWorkspaceHistory,
        version: '1.0.0',
        description:
          'Read-only time-aware workspace lifecycle history for workspace_id: current workspace summary and pointer_version plus version-sorted append-only WORKSPACE lifecycle snapshots (optional ISO-like valid_at/transaction_as_of filters history metadata and base commit visibility). Missing workspaces return WORKSPACE_NOT_FOUND; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListWorkspaceHistoryInputSchema,
        outputSchema: RegistryListWorkspaceHistoryOutputSchema,
      },
      {
        name: ToolName.RegistryListArtifactManifests,
        version: '1.0.0',
        description: 'Read-only list of time-aware artifact manifest summaries. No writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListArtifactManifestsInputSchema,
        outputSchema: RegistryListArtifactManifestsOutputSchema,
      },
      {
        name: ToolName.RegistryGetArtifactManifest,
        version: '1.0.0',
        description:
          'Read-only time-aware artifact manifest detail for manifest_id: manifest summary, contained blobs (sorted by URN), and commits including the manifest (sorted by URN). Missing manifests return ARTIFACT_MANIFEST_NOT_FOUND; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetArtifactManifestInputSchema,
        outputSchema: RegistryGetArtifactManifestOutputSchema,
      },
      {
        name: ToolName.RegistryGetArtifactManifestDiff,
        version: '1.0.0',
        description:
          'Read-only time-aware artifact manifest diff for manifest_id against an optional base_manifest_id (defaults to an empty baseline): deterministic added/removed/changed/unchanged blobs, with content changes paired by original_path. Missing manifests return ARTIFACT_MANIFEST_NOT_FOUND; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetArtifactManifestDiffInputSchema,
        outputSchema: RegistryGetArtifactManifestDiffOutputSchema,
      },
      {
        name: ToolName.RegistryListRetentionRoots,
        version: '1.0.0',
        description: 'Read-only list of time-aware retention root summaries. No writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListRetentionRootsInputSchema,
        outputSchema: RegistryListRetentionRootsOutputSchema,
      },
      {
        name: ToolName.RegistryAnalyzeRetentionRoot,
        version: '1.0.0',
        description:
          'Read-only time-aware retention-root reachability analysis for root_id with optional ISO-like valid_at/transaction_as_of filters: direct and reachable commits, reachable manifests and blobs, direct blobs, and pointing refs/tags/workspaces. Missing roots return RETENTION_ROOT_NOT_FOUND; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryAnalyzeRetentionRootInputSchema,
        outputSchema: RegistryAnalyzeRetentionRootOutputSchema,
      },
      {
        name: ToolName.RegistryPreviewGcPlan,
        version: '1.0.0',
        description:
          'Read-only time-aware GC plan preview for root_id with optional ISO-like valid_at/transaction_as_of filters: protected and candidate commits, manifests, and blobs with reasons plus blockers. Missing roots return RETENTION_ROOT_NOT_FOUND; preview only, no job execution, no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryPreviewGcPlanInputSchema,
        outputSchema: RegistryPreviewGcPlanOutputSchema,
      },
      {
        name: ToolName.RegistryListGcJobs,
        version: '1.0.0',
        description:
          'Read-only list of durable time-aware GC job summaries (including plan-only execution state). No writes, job creation, or execution.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListGcJobsInputSchema,
        outputSchema: RegistryListGcJobsOutputSchema,
      },
      {
        name: ToolName.RegistryGetGcJob,
        version: '1.0.0',
        description:
          'Read-only time-aware GC job detail for job_id: durable GC job summary (status, grace period, plan-only execution evidence) plus linked retention-root summaries. Missing jobs return GC_JOB_NOT_FOUND; no writes, job creation, or execution.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetGcJobInputSchema,
        outputSchema: RegistryGetGcJobOutputSchema,
      },
      {
        name: ToolName.RegistryListGcJobExecutions,
        version: '1.0.0',
        description:
          'Read-only time-aware GC job execution history for job_id: current GC job summary plus execution_version and version-ascending immutable plan-only execution snapshots (author, counts, per-root summaries). Missing jobs return GC_JOB_NOT_FOUND; corrupted job or execution state fails closed with GC_JOB_EXECUTION_CONFLICT; no writes, job creation, execution, replanning, or physical deletion.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListGcJobExecutionsInputSchema,
        outputSchema: RegistryListGcJobExecutionsOutputSchema,
      },
      {
        name: ToolName.RegistryGetGcJobReclamationPreview,
        version: '1.0.0',
        description:
          'Read-only time-aware GC job reclamation preview for job_id: deterministic candidate blobs (excluding tombstoned reclaimed blobs), candidate byte totals, plan blockers, CAS reference/WORM guard blockers across composed graphs, grace-period state, reclaimable flag, optional approval posture (approval_required, approval_mode none/latest/quorum, approval_quorum, qualifying approval_approvers, approval_policy_id, approval_policy_version, approval_policy_sha256, approval_require_signatures, approval_allowed_key_refs, approval_satisfied, and latest recorded approval decision summary including optional trusted-key or keyless signature evidence verification), and SHA-256 plan digest. Missing jobs return GC_JOB_NOT_FOUND; corrupted state fails closed with GC_JOB_RECLAMATION_CONFLICT; no writes, approval recording, reclamation execution, or deletion.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetGcJobReclamationPreviewInputSchema,
        outputSchema: RegistryGetGcJobReclamationPreviewOutputSchema,
      },
      {
        name: ToolName.RegistryListGcJobReclamations,
        version: '1.0.0',
        description:
          'Read-only time-aware GC job reclamation attempt history for job_id: current GC job summary plus reclamation_version and version-ascending immutable GC_JOB_RECLAMATION attempt records (plan digest, source execution version, author, candidate/result outcomes, counts, bytes, status). Missing jobs return GC_JOB_NOT_FOUND; corrupted history fails closed with GC_JOB_RECLAMATION_CONFLICT; no writes, reclamation execution, or deletion.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListGcJobReclamationsInputSchema,
        outputSchema: RegistryListGcJobReclamationsOutputSchema,
      },
      {
        name: ToolName.RegistryListGcJobReclamationApprovals,
        version: '1.0.0',
        description:
          'Read-only time-aware GC job reclamation approval decision history for job_id: current GC job summary plus approval_version and version-ascending immutable GC_JOB_RECLAMATION_APPROVAL records (approval_version, execution_version, plan_digest, approver author, approved/rejected decision, optional note, optional signature evidence {key_ref, algorithm, signature, payload_sha256, optional keyless {identity, issuer, bundle_sha256}}, recorded_at). Missing jobs return GC_JOB_NOT_FOUND; corrupted approval state fails closed with GC_JOB_RECLAMATION_CONFLICT; no writes, approval recording, reclamation execution, or deletion.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListGcJobReclamationApprovalsInputSchema,
        outputSchema: RegistryListGcJobReclamationApprovalsOutputSchema,
      },
      {
        name: ToolName.RegistryListTasks,
        version: '1.0.0',
        description:
          'Read-only lifecycle task list, newest first (task URN, operation, status, author, occurred_at, optional version/skill_key/agent_key/note/review/policy/target fields). Optional limit (1..200), offset, and exact operation/skill_key/agent_key filters. List rows carry empty lineage arrays; use registry.get_task for actors and used evidence. No writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListTasksInputSchema,
        outputSchema: RegistryListTasksOutputSchema,
      },
      {
        name: ToolName.RegistryGetTask,
        version: '1.0.0',
        description:
          'Read-only lifecycle task detail by exact task_urn: task record plus actors (prov:wasAssociatedWith with roles) and used evidence (prov:used with entity types). Missing tasks return TASK_NOT_FOUND; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetTaskInputSchema,
        outputSchema: RegistryGetTaskOutputSchema,
      },
      {
        name: ToolName.RegistryVerifyPublication,
        version: '1.0.0',
        description:
          'Verify a published version before use: envelope digests, frozen-envelope artifact, detached signatures, and transparency proofs. Treat verification_status other than verified as untrusted.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryVerifyPublicationInputSchema,
        outputSchema: RegistryVerifyPublicationOutputSchema,
      },
      {
        name: ToolName.RegistryGetAttestations,
        version: '1.0.0',
        description:
          'List DSSE/in-toto attestations attached to a published version (build provenance, SBOMs, scan results) with their verification status.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetAttestationsInputSchema,
        outputSchema: RegistryGetAttestationsOutputSchema,
      },
      {
        name: ToolName.RegistryListAdvisories,
        version: '1.0.0',
        description:
          'Read-only list of recorded threat-intel advisories, newest ingest first: advisory URN/digest/id, source, severity, summary, references, signer/key/signature verification state, mode (report/enforce), ingested_at, and matched publications with outcomes. Optional positive limit and non-negative offset. No writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListAdvisoriesInputSchema,
        outputSchema: RegistryListAdvisoriesOutputSchema,
      },
      {
        name: ToolName.RegistryGetAdvisory,
        version: '1.0.0',
        description:
          'Read-only inspection of one recorded threat-intel advisory by exact advisory_id, including signature verification state and its matched publications/outcomes. Missing advisories return ADVISORY_NOT_FOUND; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetAdvisoryInputSchema,
        outputSchema: RegistryGetAdvisoryOutputSchema,
      },
      {
        name: ToolName.RegistryListPolicyPackages,
        version: '1.0.0',
        description:
          'Read-only list of registered policy packages sorted by policy_version: artifact URN/digest, policy_version, created_by/created_at, optional description, shapes_format (legacy-json-v1 or shacl-turtle), shapes document, and normalized gates (null when the policy envelope is unreadable; declared configuration for audit/readiness only, never gate execution), and optional reclamation_approval rule (quorum, require_signed_approvals, allowed_approver_key_refs; null when absent/unreadable). No writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListPolicyPackagesInputSchema,
        outputSchema: RegistryListPolicyPackagesOutputSchema,
      },
      {
        name: ToolName.RegistryGetPolicyPackage,
        version: '1.0.0',
        description:
          'Read-only inspection of one registered policy package by exact policy_version, including shapes_format, shapes document, normalized gates (null when the envelope is unreadable), and optional reclamation_approval rule (quorum, require_signed_approvals, allowed_approver_key_refs; null when absent/unreadable). Missing policy packages return POLICY_PACKAGE_NOT_FOUND; no writes and no gate execution.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetPolicyPackageInputSchema,
        outputSchema: RegistryGetPolicyPackageOutputSchema,
      },
      {
        name: ToolName.RegistrySimulatePolicyPackage,
        version: '1.0.0',
        description:
          'Read-only dry-run policy simulation for one exact policy_version against 1..25 publication URNs: per-target verdicts (found, conforms, failures, SHACL violations, policy resolution/format/digest/engine) with zero lifecycle side effects — no reports, artifacts, tasks, events, or node writes. Missing policies return POLICY_PACKAGE_NOT_FOUND; malformed or missing targets are reported per target (INVALID_PUBLICATION_URN/PUBLICATION_NOT_FOUND). No writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistrySimulatePolicyPackageInputSchema,
        outputSchema: RegistrySimulatePolicyPackageOutputSchema,
      },
      {
        name: ToolName.RegistryListOntologyPackages,
        version: '1.0.0',
        description:
          'Read-only list of registered ontology packages sorted by ontology_version: artifact URN/digest, ontology_version, supersession lineage (supersedes/superseded_by), ontology_kind (registry_shape or skill_area), ontology_format (legacy-json-v1 or owl-turtle), reasoning_profile (signet-owl-profile-v1 through -v12), normalized axiom counts (including profile v4+ property/restriction counts and profile v12+ individual/assertion/class-key counts), imports (exact local version@sha256 refs in profile v3+; empty in v1/v2), canonical RDF digest/artifact URN, created_by/created_at, optional description, and ontology document. No writes, gates, currency inference, or recertification.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListOntologyPackagesInputSchema,
        outputSchema: RegistryListOntologyPackagesOutputSchema,
      },
      {
        name: ToolName.RegistryGetOntologyPackage,
        version: '1.0.0',
        description:
          'Read-only inspection of one registered ontology package by exact ontology_version, including lineage, kind/format, reasoning_profile, normalized axiom counts, imports, canonical RDF digest/artifact URN, and ontology document. Missing ontology packages return ONTOLOGY_PACKAGE_NOT_FOUND; no writes, gates, currency inference, or recertification.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetOntologyPackageInputSchema,
        outputSchema: RegistryGetOntologyPackageOutputSchema,
      },
      {
        name: ToolName.RegistryListDeFactoTerms,
        version: '1.0.0',
        description:
          'Read-only list of de facto vocabulary terms sorted by term: URN, term, status (candidate/promoted/rejected), first/last seen timestamps, seen_count, example publication URNs, optional origin/runtime_observation_count, and optional reviewer/reviewed_at/promoted_into_ontology_version. Optional exact status filter. No writes, candidate recording, or promotion.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListDeFactoTermsInputSchema,
        outputSchema: RegistryListDeFactoTermsOutputSchema,
      },
      {
        name: ToolName.RegistryGetDeFactoTermsAnalysis,
        version: '1.0.0',
        description:
          'Read-only advisory analysis over skill/agent version snapshots and bounded runtime de facto observation aggregates: totals (versions analyzed/with claims/without ontology, claims/distinct/bound/unbound), per-term occurrences plus runtime totals/sources/bucketed distinct principals with bound_in/unbound_in/example_version_urns, per-ontology validation statistics, and a privacy-bucketed runtime_observations summary. Optional exact ontology_version filter, origin (all/draft_validation/runtime_observation), since/until timestamps, and window_days 1..365. No writes, candidate recording, promotion, or ontology mutation.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetDeFactoTermsAnalysisInputSchema,
        outputSchema: RegistryGetDeFactoTermsAnalysisOutputSchema,
      },
      {
        name: ToolName.RegistryGetUsageSignal,
        version: '1.0.0',
        description:
          'Read-only aggregate deployment-local usage counts for exactly one target (publication_urn or artifact_sha256): kind, load/artifact-fetch/verify/verify-failure counts, last-* timestamps, and updated_at; returns usage: null when none recorded. Counts and timestamps only (no identities); no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetUsageSignalInputSchema,
        outputSchema: RegistryGetUsageSignalOutputSchema,
      },
      {
        name: ToolName.RegistryGetUsageFeedback,
        version: '1.0.0',
        description:
          'Read-only advisory consumer reliability feedback summary for one exact publication_urn over 30 (default) or 90 days: report/distinct-reporter/invocation counts, outcome counts, privacy-suppressed environment buckets (minimum three distinct reporters), last-reported timestamps, and advisory recertification posture/reasons (advisory true, affects_trust_ranking false). Missing exact versions return USAGE_FEEDBACK_PUBLICATION_NOT_FOUND; no writes, no actor identities, and never read by trust ranking or gates.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetUsageFeedbackInputSchema,
        outputSchema: RegistryGetUsageFeedbackOutputSchema,
      },
      {
        name: ToolName.RegistryGetOntologyCurrent,
        version: '1.0.0',
        description:
          'Read-only advisory ontology governance: list operator-approved current ontology declarations and immutable history for both ontology kinds (registry_shape, skill_area). Current state fails closed and never falls back to the latest package; no writes, gates, or automatic recertification, certification, or validation.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetOntologyCurrentInputSchema,
        outputSchema: RegistryGetOntologyCurrentOutputSchema,
      },
      {
        name: ToolName.RegistryGetOntologyDrift,
        version: '1.0.0',
        description:
          'Read-only advisory ontology governance: compare an exact base ontology package against an explicit target ontology package or the verified operator-current package by default. Undeclared, cleared, or invalid current postures never fall back to latest; no writes, gates, or automatic recertification, certification, or validation.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetOntologyDriftInputSchema,
        outputSchema: RegistryGetOntologyDriftOutputSchema,
      },
      {
        name: ToolName.RegistryGetOntologyImpact,
        version: '1.0.0',
        description:
          'Read-only advisory ontology governance: bounded inspection queue of lifecycle-certified (or explicitly requested deprecated/all) skill/agent versions whose exact certification evidence is compared against the verified operator-current ontology for the requested kind (skill_area default, or registry_shape); current state fails closed. No writes, gates, or automatic recertification, certification, or validation.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetOntologyImpactInputSchema,
        outputSchema: RegistryGetOntologyImpactOutputSchema,
      },
      {
        name: ToolName.RegistryGetPublishedOntologyImpact,
        version: '1.0.0',
        description:
          'Read-only advisory ontology governance: compare one operator-selected validation report artifact from a lifecycle-published or lifecycle-deprecated version against the verified operator-current ontology for the requested kind (skill_area default or registry_shape) or an optional exact target ontology version. Never infers the latest report; no writes, gates, or automatic recertification, certification, or validation.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetPublishedOntologyImpactInputSchema,
        outputSchema: RegistryGetPublishedOntologyImpactOutputSchema,
      },
      {
        name: ToolName.RegistryGetLatestPublishedOntologyImpact,
        version: '1.0.0',
        description:
          'Read-only advisory ontology governance: corpus-wide deterministic selection of the latest strict validation report per lifecycle-published skill/agent version (verified validated_at desc, then artifact URN tie-break) evaluated against the verified operator-current ontology for the requested kind (skill_area default or registry_shape) or an optional exact target ontology version. Returns aligned/drift/mismatch/unreadable assessments with explicit truncation and concurrent_modification fail-closed status (no partial latest claims), selection_sha256, and no writes, gates, or automatic recertification, certification, or validation.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetLatestPublishedOntologyImpactInputSchema,
        outputSchema: RegistryGetLatestPublishedOntologyImpactOutputSchema,
      },
      {
        name: ToolName.RegistryListPendingReviews,
        version: '1.0.0',
        description:
          'Read-only pending human-review queue sorted by publication_urn: with publication_urn, entity_type (SKILL_VERSION/AGENT_VERSION), logical_key, lifecycle_status, review_status, and optional policy_version. Lists validated/published versions whose review_status is not approved; reading never decides reviews, changes lifecycle state, evaluates gates, or writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListPendingReviewsInputSchema,
        outputSchema: RegistryListPendingReviewsOutputSchema,
      },
      {
        name: ToolName.RegistryGetAttention,
        version: '1.0.0',
        description:
          'Read-only fail-soft operator/AI attention inbox aggregating existing registry attention surfaces: trust-root posture, recertification queue and reliability feedback, ontology governance (operator-current declarations, certified impact, and published validation-report impact for each declared ontology kind), pending human reviews, threat-intel advisories, and transparency verification/disagreements. Supports optional category, severity, and trust-root expiring-window filters; failing categories degrade to unavailable. No writes, gates, or automatic recertification/certification/validation.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetAttentionInputSchema,
        outputSchema: RegistryGetAttentionOutputSchema,
      },
      {
        name: ToolName.RegistryListPublicKeys,
        version: '1.0.0',
        description:
          'Read-only list of trusted public keys with optional pagination (limit 1..500, offset >=0): key URN, key_ref, algorithm, and optional trust_status/owner. No writes or key mutations.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListPublicKeysInputSchema,
        outputSchema: RegistryListPublicKeysOutputSchema,
      },
      {
        name: ToolName.RegistryGetPublicKey,
        version: '1.0.0',
        description:
          'Read-only inspection of one trusted public key by exact key_ref: public key graph node (URN and properties) and linked artifact references (artifact URN and optional sha256). Missing keys return PUBLIC_KEY_NOT_FOUND; no writes or key mutations.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetPublicKeyInputSchema,
        outputSchema: RegistryGetPublicKeyOutputSchema,
      },
      {
        name: ToolName.RegistryGetTrustRootPosture,
        version: '1.0.0',
        description:
          'Read-only trust-root rotation posture: trusted public-key windows, supersession chain links and rotation evidence, and the expiring/expired/revoked/superseded-without-successor attention list. Optional expiring_within_days (1..365) sets the expiry warning window. Derived from existing public-key records; no writes, gates, or secrets.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetTrustRootPostureInputSchema,
        outputSchema: RegistryGetTrustRootPostureOutputSchema,
      },
      {
        name: ToolName.RegistryGetWitnessCoverage,
        version: '1.0.0',
        description:
          'Read-only cross-log witness coverage derived only from cryptographic evidence: every attached witness with per-log and total checkpoints witnessed, last-witnessed recency, and cross-log witness totals. Optional include_scoring (boolean) adds advisory deterministic trust scoring (breadth, participation, data-relative recency components, weights, and evidence); nothing in validation, quorum, or gating reads it. No writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetWitnessCoverageInputSchema,
        outputSchema: RegistryGetWitnessCoverageOutputSchema,
      },
      {
        name: ToolName.RegistryGetGovernanceTransparencyComparison,
        version: '1.0.0',
        description:
          'Read-only cross-log anchoring comparison of the internal governance Merkle log against the companion transparency log: every internal event (position + event artifact urn) must be anchored by a companion record carrying the same position and urn, and companion leaf hashes are re-derived from the record bytes served (mismatches reported rather than trusted). Returns verdicts consistent, companion_empty, or divergent; fails with error code TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED when the companion log is not configured (matching the API 409 response). No writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetGovernanceTransparencyComparisonInputSchema,
        outputSchema: RegistryGetGovernanceTransparencyComparisonOutputSchema,
      },
      {
        name: ToolName.RegistryGetGovernanceLog,
        version: '1.0.0',
        description:
          'Read-only internal governance Merkle log state: log_id, tree_size, current root hash (or null), optional updated_at, and leaves with leaf index, RFC 6962 leaf hash, and event artifact URN. No writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetGovernanceLogInputSchema,
        outputSchema: RegistryGetGovernanceLogOutputSchema,
      },
      {
        name: ToolName.RegistryGetGovernanceLogProof,
        version: '1.0.0',
        description:
          'Read-only RFC 6962 inclusion proof for one internal governance log leaf by leaf_index: leaf hash, proof hashes, root hash, tree size, and optional event artifact URN. Missing leaves return GOVERNANCE_LOG_LEAF_NOT_FOUND; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetGovernanceLogProofInputSchema,
        outputSchema: RegistryGetGovernanceLogProofOutputSchema,
      },
      {
        name: ToolName.RegistryGetGovernanceLogReplay,
        version: '1.0.0',
        description:
          'Read-only governance log replay check: recomputes the Merkle root from recorded leaf hashes and reports recorded_root_hash, recomputed_root_hash, tree_size, and consistent. No writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetGovernanceLogReplayInputSchema,
        outputSchema: RegistryGetGovernanceLogReplayOutputSchema,
      },
      {
        name: ToolName.RegistryListEvents,
        version: '1.0.0',
        description:
          'Read-only governance lifecycle event feed from the internal Merkle log, newest first (ascending with after_position): position, event artifact URN/digest, event_type, occurred_at, actor, logical/publication/task URNs, optional policy_version/ontology_version/envelope_sha256, and latest_position. Optional exact event_type/publication_urn/logical_key filters, inclusive since/until timestamps on newest-first reads (not applied with after_position), exclusive after_position ascending catch-up cursor, and limit 1..200. No writes and no SSE stream.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListEventsInputSchema,
        outputSchema: RegistryListEventsOutputSchema,
      },
      {
        name: ToolName.RegistryListTransparencyLogs,
        version: '1.0.0',
        description:
          'Read-only list of registered transparency logs (log URN, log_id, origin, checkpoint_key_ref, optional trust_status) with optional limit (1..500) and offset pagination. No writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListTransparencyLogsInputSchema,
        outputSchema: RegistryListTransparencyLogsOutputSchema,
      },
      {
        name: ToolName.RegistryGetTransparencyLog,
        version: '1.0.0',
        description:
          'Read-only transparency log inspection: log node properties, optional checkpoint key, current checkpoint, checkpoint history with signature/quorum details, attached witnesses, and gossip events. Missing logs return TRANSPARENCY_LOG_NOT_FOUND; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetTransparencyLogInputSchema,
        outputSchema: RegistryGetTransparencyLogOutputSchema,
      },
      {
        name: ToolName.RegistryGetTransparencyLogVerification,
        version: '1.0.0',
        description:
          'Read-only verification verdict for one transparency log: current checkpoint signature and consistency checks, trusted checkpoint key resolution, distinct-witness quorum and per-witness checks, checkpoint history, observations, per-source observation provenance, split-view forensics summary, deduped disagreements, gossip events, and verification_status. Missing logs return TRANSPARENCY_LOG_NOT_FOUND; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetTransparencyLogVerificationInputSchema,
        outputSchema: RegistryGetTransparencyLogVerificationOutputSchema,
      },
      {
        name: ToolName.RegistryGetTransparencyLogTimeline,
        version: '1.0.0',
        description:
          'Read-only chronological timeline for one transparency log: checkpoint, observation, witness_attestation, gossip, and disagreement events sorted by occurred_at with related URNs. Missing logs return TRANSPARENCY_LOG_NOT_FOUND; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetTransparencyLogTimelineInputSchema,
        outputSchema: RegistryGetTransparencyLogTimelineOutputSchema,
      },
      {
        name: ToolName.RegistryGetRecertificationQueue,
        version: '1.0.0',
        description:
          'Read-only recertification queue derived on read from version freshness: lifecycle live skill/agent versions whose verification is due or approaching, ordered worst-first with freshness evidence, reasons, revalidation status, and aggregate usage/reliability context. Optional state (due/approaching/all), entity_type (skill/agent/all), limit (1..200), and offset pagination. No writes and no automatic recertification.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetRecertificationQueueInputSchema,
        outputSchema: RegistryGetRecertificationQueueOutputSchema,
      },
      {
        name: ToolName.RegistryListRevalidationJobs,
        version: '1.0.0',
        description:
          'Read-only list of durable scheduled revalidation/recertification jobs (URN plus recorded properties such as mode, execution_mode, status, scope, entity_type, limit, timestamps, and execution counts). No writes or job execution.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryListRevalidationJobsInputSchema,
        outputSchema: RegistryListRevalidationJobsOutputSchema,
      },
      {
        name: ToolName.RegistryGetRevalidationJob,
        version: '1.0.0',
        description:
          'Read-only inspection of one durable scheduled revalidation/recertification job by exact job_id (URN plus recorded properties; mode, execution_mode, status, scope, counts, timestamps, result digests). Missing jobs return REVALIDATION_JOB_NOT_FOUND; no writes or job execution.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetRevalidationJobInputSchema,
        outputSchema: RegistryGetRevalidationJobOutputSchema,
      },
      {
        name: ToolName.RegistryGetTufStatus,
        version: '1.0.0',
        description:
          'Read-only TUF metadata posture inspection: current root, targets, and optional snapshot/timestamp/mirrors details/validity for a repository. When snapshot/timestamp roles are configured, snapshot_valid requires root->targets->snapshot; timestamp_valid and target reads/verification require the full root->targets->snapshot->timestamp chain; mirrors_valid requires a root-bound mirrors document signed by the root-configured mirrors role. Disabled or unbootstrapped repositories fail explicitly with TUF_* errors; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetTufStatusInputSchema,
        outputSchema: RegistryGetTufStatusOutputSchema,
      },
      {
        name: ToolName.RegistryGetTufMetadata,
        version: '1.0.0',
        description:
          'Read-only digest-verified TUF metadata inspection: returns the immutable metadata details and the exact CAS JSON document for root, targets, snapshot, timestamp, or mirrors, optionally at an explicit version; delegated targets metadata is addressed with role targets plus role_name (for example skill-targets and not a top-level role name, including mirrors). Disabled or unbootstrapped repositories fail explicitly with TUF_* errors; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetTufMetadataInputSchema,
        outputSchema: RegistryGetTufMetadataOutputSchema,
      },
      {
        name: ToolName.RegistryGetTufTargetContent,
        version: '1.0.0',
        description:
          'Read-only digest-verified TUF target content for one canonical relative target path (1-16 safe segments, each up to 200 ASCII letters/digits/dots/underscores/dashes, total at most 512) in a bootstrapped repository: repository_id, target_path, signed target_sha256, byte length, and parsed JSON document. Requires the same enabled TUF configuration and full snapshot/timestamp chain when configured; disabled or unbootstrapped repositories fail explicitly, missing targets return TUF_TARGET_NOT_FOUND, invalid documents return TUF_DOCUMENT_INVALID; no writes or key custody.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryGetTufTargetContentInputSchema,
        outputSchema: RegistryGetTufTargetContentOutputSchema,
      },
      {
        name: ToolName.RegistryVerifyTufTarget,
        version: '1.0.0',
        description:
          'Read-only opt-in TUF target verification verdict for one canonical relative target path (1-16 safe segments, each up to 200 ASCII letters/digits/dots/underscores/dashes, total at most 512) (signed metadata, publication binding, and artifact digests). Returns valid/reason unchanged, including TUF_* failure reasons; disabled or unbootstrapped repositories fail explicitly; no writes.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistryVerifyTufTargetInputSchema,
        outputSchema: RegistryVerifyTufTargetOutputSchema,
      },
      {
        name: ToolName.RegistrySearch,
        version: '1.4.0',
        description:
          'Search the registry for skills and agents. Keyword mode (default) matches substrings over key/name/description. Semantic mode scores deterministic token/capability-claim coverage and can expand bound skill queries through ontology concept labels/subclass relations, returning bounded additive relation/path evidence; it is relevance-first with trust score as tie-breaker. Keyword mode honors deterministic trust ordering when sort=trust. Skills can be narrowed by declared connector requirements (`connector`: `<source>` matches the source, `<source>:<glob>` matches the requirement text); agents are unaffected.',
        risk_tier: 'READ_ONLY',
        inputSchema: RegistrySearchInputSchema,
        outputSchema: RegistrySearchOutputSchema,
      },
    ]);
  }

  list(): ToolDefinition[] {
    return [...this.toolsByName.values()];
  }

  get(name: string): ToolDefinition | undefined {
    return this.toolsByName.get(name);
  }
}

