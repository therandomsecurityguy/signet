import { createHash } from 'node:crypto';

import {
  SHA256_PATTERN,
  sha256Hex,
  type ArtifactStore,
} from '../../../domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { GraphNode, GraphStore } from '../../../domain/signet/db/graph/freeform/registry/graph-store.js';
import {
  artifactBlobUrn,
  artifactManifestUrn,
  commitUrn,
  gcJobExecutionUrn,
  gcJobReclamationApprovalUrn,
  gcJobReclamationUrn,
  gcJobUrn,
  pointerHistoryUrn,
  refUrn,
  retentionRootUrn,
  tagUrn,
  workspaceUrn,
} from '../../../domain/signet/db/graph/freeform/registry/urn.js';
import {
  assessCasReclamationSafety,
  deleteCasObjectIfSafe,
  type CasReclamationBlocker,
} from '../../services/cas-reclamation-safety.js';
import type { GraphWriteGate } from '../../services/graph-write-gate.js';
import { canonicalJsonString } from '../../services/canonical-json.js';
import { parseGcReclamationApprovalRule } from '../../services/gc-reclamation-approval-rule.js';
import {
  verifyKeylessBundle,
  type KeylessTrustPolicy,
} from '../../services/keyless-verification.js';
import { verifyDetachedSignatureBytes } from '../../services/signature-verification.js';
import { TimeAwareRegistryError } from '../errors/time-aware-registry-error.js';
import {
  GC_RECLAMATION_APPROVAL_POLICY_ID_PATTERN,
  MAX_GC_RECLAMATION_APPROVAL_QUORUM,
  gcReclamationApprovalSignaturePayload,
  type GcReclamationApprovalKeyResolver,
  type GcReclamationApprovalPolicies,
  type GcReclamationApprovalPolicyPackageResolver,
} from '../gc-reclamation-approval-policy.js';
import {
  TIME_AWARE_COMMIT_ANCESTRY_DEFAULT_DEPTH,
  TIME_AWARE_COMMIT_ANCESTRY_DEFAULT_NODES,
  TIME_AWARE_COMMIT_ANCESTRY_MAX_DEPTH,
  TIME_AWARE_COMMIT_ANCESTRY_MAX_NODES,
  TIME_AWARE_COMMIT_DESCENDANTS_DEFAULT_DEPTH,
  TIME_AWARE_COMMIT_DESCENDANTS_DEFAULT_NODES,
  TIME_AWARE_COMMIT_DESCENDANTS_MAX_DEPTH,
  TIME_AWARE_COMMIT_DESCENDANTS_MAX_NODES,
  TIME_AWARE_COMMIT_MERGE_BASE_DEFAULT_DEPTH,
  TIME_AWARE_COMMIT_MERGE_BASE_DEFAULT_NODES,
  TIME_AWARE_COMMIT_MERGE_BASE_MAX_DEPTH,
  TIME_AWARE_COMMIT_MERGE_BASE_MAX_NODES,
  TIME_AWARE_COMMIT_RANGE_DEFAULT_DEPTH,
  TIME_AWARE_COMMIT_RANGE_DEFAULT_NODES,
  TIME_AWARE_COMMIT_RANGE_MAX_DEPTH,
  TIME_AWARE_COMMIT_RANGE_MAX_NODES,
  TIME_AWARE_POINTER_TIMELINE_DEFAULT_LIMIT,
  TIME_AWARE_POINTER_TIMELINE_MAX_LIMIT,
  type TimeAwareCommitAncestry,
  type TimeAwareCommitAncestryEdge,
  type TimeAwareCommitChildEdge,
  type TimeAwareCommitDescendants,
  type TimeAwareCommitMergeBase,
  type TimeAwareCommitMergeBaseEntry,
  type TimeAwareCommitRange,
  type TimeAwareCommitRangeEntry,
  type TimeAwarePointerKind,
  type TimeAwarePointerTimeline,
  type TimeAwarePointerTimelineEntry,
  type TimeAwarePointerTimelineQuery,
} from '../ports/time-aware-registry.js';
import type {
  CreateResult,
  DraftWorkspaceFromRefInput,
  TimeAwareCommitDetails,
  TimeAwareArtifactBlobInput,
  TimeAwareArtifactManifestDetails,
  TimeAwareArtifactManifestDiff,
  TimeAwareBlobDelta,
  TimeAwareCommitDiff,
  TimeAwareGcJobDetails,
  TimeAwareGcJobExecutions,
  TimeAwareGcJobReclamationApprovalInput,
  TimeAwareGcJobReclamationApprovalResult,
  TimeAwareGcJobReclamationApprovals,
  TimeAwareGcJobReclamationInput,
  TimeAwareGcJobReclamationPreview,
  TimeAwareGcJobReclamationResult,
  TimeAwareGcJobReclamations,
  TimeAwareGcJobReplanInput,
  TimeAwareGcJobReplanResult,
  TimeAwareGcReclamationApprovalDecision,
  TimeAwareGcReclamationApprovalKeylessSignatureInput,
  TimeAwareGcReclamationApprovalMode,
  TimeAwareGcReclamationApprovalSummary,
  TimeAwareGcReclamationCandidate,
  TimeAwareGcReclamationGuardBlocker,
  TimeAwareCommitInput,
  TimeAwareGcPlanBlocker,
  TimeAwareGcPlanItem,
  TimeAwareGcPlanPreview,
  TimeAwareGcPlanReason,
  TimeAwareGcJobInput,
  TimeAwareManifestInput,
  TimeAwareRefDetails,
  TimeAwareRefHistory,
  TimeAwareRefInput,
  TimeAwareRefMoveInput,
  TimeAwareRefMoveResult,
  TimeAwareRegistry,
  TimeAwareRetentionRootAnalysis,
  TimeAwareRetentionRootInput,
  TimeAwareSummary,
  TimeAwareTagDetails,
  TimeAwareTagInput,
  TimeAwareTemporalQuery,
  TimeAwareWorkspaceDetails,
  TimeAwareWorkspaceExpiryInput,
  TimeAwareWorkspaceExpiryResult,
  TimeAwareWorkspaceHistory,
  TimeAwareWorkspaceInput,
  TimeAwareWorkspaceStatus,
  TimeAwareWorkspaceTransitionInput,
  TimeAwareWorkspaceTransitionResult,
} from '../ports/time-aware-registry.js';

export class DefaultTimeAwareRegistry implements TimeAwareRegistry {
  constructor(
    private readonly deps: {
      graph: GraphStore;
      cas: ArtifactStore;
      additional_reclamation_graphs?: readonly GraphStore[];
      reclamation_approval_policies?: GcReclamationApprovalPolicies;
      reclamation_approval_policy_resolver?: GcReclamationApprovalPolicyPackageResolver;
      reclamation_approval_key_resolver?: GcReclamationApprovalKeyResolver;
      keyless?: KeylessTrustPolicy;
      reclamation_write_gate?: GraphWriteGate;
    },
  ) {}

  private async findGcJobNodeByUrn(urn: string): Promise<GraphNode | null> {
    const prefix = 'urn:sg:gc-job:';
    if (!urn.startsWith(prefix)) return await this.deps.graph.getNode(urn);
    const segment = urn.slice(prefix.length);
    if (hasLoneSurrogate(segment)) return null;
    let decoded: string | null = null;
    try {
      decoded = decodeURIComponent(segment);
    } catch {
      decoded = null;
    }
    let expectedId = segment;
    if (decoded !== null && !hasLoneSurrogate(decoded)) {
      try {
        if (gcJobUrn(decoded) === urn) expectedId = decoded;
      } catch {
        // Keep the raw segment as the expected id on encoding failure.
      }
    }
    if (hasLoneSurrogate(expectedId)) return null;
    const direct = await this.deps.graph.getNode(urn);
    if (
      direct &&
      direct.entity_type === 'GC_JOB' &&
      direct.properties['job_id'] === expectedId
    ) {
      return direct;
    }
    const legacyUrn = `${prefix}${expectedId}`;
    if (legacyUrn === urn) return null;
    try {
      const legacy = await this.deps.graph.getNode(legacyUrn);
      return legacy &&
        legacy.entity_type === 'GC_JOB' &&
        legacy.properties['job_id'] === expectedId
        ? legacy
        : null;
    } catch {
      return null;
    }
  }

  private async findGcJobNodeById(jobId: string): Promise<GraphNode | null> {
    if (hasLoneSurrogate(jobId)) return null;
    let canonicalUrn: string | null = null;
    try {
      canonicalUrn = gcJobUrn(jobId);
    } catch {
      canonicalUrn = null;
    }
    if (canonicalUrn !== null) {
      const direct = await this.deps.graph.getNode(canonicalUrn);
      if (
        direct &&
        direct.entity_type === 'GC_JOB' &&
        direct.properties['job_id'] === jobId
      ) {
        return direct;
      }
    }
    const legacyUrn = `urn:sg:gc-job:${jobId}`;
    if (legacyUrn === canonicalUrn) return null;
    try {
      const legacy = await this.deps.graph.getNode(legacyUrn);
      return legacy &&
        legacy.entity_type === 'GC_JOB' &&
        legacy.properties['job_id'] === jobId
        ? legacy
        : null;
    } catch {
      return null;
    }
  }

  async createCommit(input: TimeAwareCommitInput): Promise<CreateResult<TimeAwareSummary>> {
    const urn = commitUrn(input.commit_id);
    const temporal = validatedTemporalProperties(input);
    const existing = await this.deps.graph.getNode(urn);
    const expected_parent_urns = input.parent_commit_urns ?? [];
    const expected_manifest_urns = input.manifest_urns ?? [];
    const props = {
      commit_id: input.commit_id,
      author: input.author,
      message: input.message,
      ...(input.ontology_version ? { ontology_version: input.ontology_version } : {}),
      ...(input.validation_rules_version ? { validation_rules_version: input.validation_rules_version } : {}),
      ...temporal,
    };

    if (existing) {
      if (
        existing.entity_type === 'COMMIT' &&
        sameProperties(existing.properties, props) &&
        (await this.matchesOutgoingTargets(urn, 'sg:parentCommit', expected_parent_urns)) &&
        (await this.matchesOutgoingTargets(urn, 'sg:includesManifest', expected_manifest_urns))
      ) {
        return { value: toSummary(existing), created: false };
      }
      throw new TimeAwareRegistryError('COMMIT_CREATE_CONFLICT', 'Commit already exists with different state.');
    }

    for (const parent of expected_parent_urns) {
      await this.requireExistingNode(
        parent,
        'COMMIT',
        'COMMIT_PARENT_NOT_FOUND',
        'Parent commit',
      );
    }
    for (const manifest of expected_manifest_urns) {
      await this.requireExistingNode(
        manifest,
        'ARTIFACT_MANIFEST',
        'COMMIT_MANIFEST_NOT_FOUND',
        'Artifact manifest',
      );
    }

    await this.deps.graph.upsertNode({
      urn,
      entity_type: 'COMMIT',
      properties: props,
    });
    for (const parent of expected_parent_urns) {
      await this.deps.graph.upsertEdge({
        from_urn: urn,
        to_urn: parent,
        predicate: 'sg:parentCommit',
        properties: {},
      });
    }
    for (const manifest_urn of expected_manifest_urns) {
      await this.deps.graph.upsertEdge({
        from_urn: urn,
        to_urn: manifest_urn,
        predicate: 'sg:includesManifest',
        properties: {},
      });
    }
    return { value: requiredSummary(await this.deps.graph.getNode(urn), 'COMMIT_CREATE_FAILED'), created: true };
  }

  async getCommit(input: { commit_urn: string }): Promise<TimeAwareSummary | null> {
    return mapNode(await this.deps.graph.getNode(input.commit_urn));
  }

  async getCommitDetails(input: { commit_urn: string } & TimeAwareTemporalQuery): Promise<TimeAwareCommitDetails | null> {
    const commit = await this.deps.graph.getNode(input.commit_urn);
    if (!commit || !matchesTemporalQuery(commit, input)) return null;

    const manifests = await this.resolveCommitManifests([input.commit_urn]);
    const blobs = await this.resolveManifestBlobs(manifests.map((manifest) => manifest.urn));

    return {
      commit: toSummary(commit),
      parent_commits: await this.resolveTargets(input.commit_urn, 'sg:parentCommit', input),
      child_commits: await this.resolveSources(input.commit_urn, 'sg:parentCommit', 'COMMIT', input),
      manifests,
      blobs,
      refs: await this.resolveSources(input.commit_urn, 'sg:pointsToCommit', 'REF', input),
      tags: await this.resolveSources(input.commit_urn, 'sg:pointsToCommit', 'TAG', input),
      workspaces: await this.resolveSources(input.commit_urn, 'sg:basedOnCommit', 'WORKSPACE', input),
    };
  }

  async getCommitDiff(
    input: { commit_urn: string; base_commit_urn?: string } & TimeAwareTemporalQuery,
  ): Promise<TimeAwareCommitDiff | null> {
    const commit = await this.deps.graph.getNode(input.commit_urn);
    if (
      !commit ||
      commit.entity_type !== 'COMMIT' ||
      !matchesTemporalQuery(commit, input)
    ) {
      return null;
    }
    let baseNode: GraphNode | null = null;
    if (input.base_commit_urn !== undefined) {
      const candidate = await this.deps.graph.getNode(input.base_commit_urn);
      if (
        !candidate ||
        candidate.entity_type !== 'COMMIT' ||
        !matchesTemporalQuery(candidate, input)
      ) {
        throw new TimeAwareRegistryError(
          'COMMIT_BASE_NOT_FOUND',
          `Base commit not found: ${input.base_commit_urn}`,
        );
      }
      baseNode = candidate;
    } else {
      const parentEdges = await this.deps.graph.listEdgesFrom(commit.urn, 'sg:parentCommit');
      const parents: TimeAwareSummary[] = [];
      for (const edge of parentEdges) {
        const parent = await this.deps.graph.getNode(edge.to_urn);
        if (
          parent &&
          parent.entity_type === 'COMMIT' &&
          matchesTemporalQuery(parent, input)
        ) {
          parents.push(toSummary(parent));
        }
      }
      parents.sort((left, right) => left.urn.localeCompare(right.urn));
      if (parents.length > 1) {
        throw new TimeAwareRegistryError(
          'COMMIT_DIFF_BASE_REQUIRED',
          'Commit has multiple parents; specify base_commit_id.',
        );
      }
      if (parents.length === 1) {
        baseNode = await this.deps.graph.getNode(parents[0]!.urn);
      }
    }
    const targetManifests = await this.resolveCommitManifests([commit.urn]);
    const baseManifests = baseNode
      ? await this.resolveCommitManifests([baseNode.urn])
      : [];
    const targetBlobs = await this.resolveManifestBlobs(
      targetManifests.map((manifest) => manifest.urn),
    );
    const baseBlobs = await this.resolveManifestBlobs(
      baseManifests.map((manifest) => manifest.urn),
    );
    return {
      commit: toSummary(commit),
      base_commit: baseNode ? toSummary(baseNode) : null,
      manifests: summarizeManifestDelta(baseManifests, targetManifests),
      blobs: summarizeBlobDelta(baseBlobs, targetBlobs),
    };
  }

  async getCommitAncestry(
    input: {
      commit_urn: string;
      max_depth?: number;
      max_nodes?: number;
    } & TimeAwareTemporalQuery,
  ): Promise<TimeAwareCommitAncestry | null> {
    const maxDepth = input.max_depth ?? TIME_AWARE_COMMIT_ANCESTRY_DEFAULT_DEPTH;
    const maxNodes = input.max_nodes ?? TIME_AWARE_COMMIT_ANCESTRY_DEFAULT_NODES;
    if (
      !Number.isSafeInteger(maxDepth) ||
      maxDepth < 1 ||
      maxDepth > TIME_AWARE_COMMIT_ANCESTRY_MAX_DEPTH
    ) {
      throw new TimeAwareRegistryError(
        'TIME_AWARE_QUERY_INVALID',
        `max_depth must be an integer between 1 and ${TIME_AWARE_COMMIT_ANCESTRY_MAX_DEPTH}.`,
      );
    }
    if (
      !Number.isSafeInteger(maxNodes) ||
      maxNodes < 1 ||
      maxNodes > TIME_AWARE_COMMIT_ANCESTRY_MAX_NODES
    ) {
      throw new TimeAwareRegistryError(
        'TIME_AWARE_QUERY_INVALID',
        `max_nodes must be an integer between 1 and ${TIME_AWARE_COMMIT_ANCESTRY_MAX_NODES}.`,
      );
    }
    const commit = await this.deps.graph.getNode(input.commit_urn);
    if (!commit || commit.entity_type !== 'COMMIT' || !matchesTemporalQuery(commit, input)) {
      return null;
    }
    const focus = toSummary(commit);
    const visited = new Map<string, { commit: TimeAwareSummary; depth: number }>([
      [focus.urn, { commit: focus, depth: 0 }],
    ]);
    const queue: Array<{ commit: TimeAwareSummary; depth: number }> = [
      { commit: focus, depth: 0 },
    ];
    const edges = new Map<string, TimeAwareCommitAncestryEdge>();
    const addEdge = (commitUrn: string, parentUrn: string) => {
      edges.set(`${commitUrn}\0${parentUrn}`, {
        commit_urn: commitUrn,
        parent_commit_urn: parentUrn,
      });
    };
    let truncated = false;
    for (let cursor = 0; cursor < queue.length; cursor += 1) {
      const current = queue[cursor]!;
      const parentEdges = await this.deps.graph.listEdgesFrom(
        current.commit.urn,
        'sg:parentCommit',
      );
      const parentUrns = [...new Set(parentEdges.map((edge) => edge.to_urn))].sort();
      for (const parentUrn of parentUrns) {
        const parent = await this.deps.graph.getNode(parentUrn);
        if (
          !parent ||
          parent.entity_type !== 'COMMIT' ||
          !matchesTemporalQuery(parent, input)
        ) {
          continue;
        }
        if (current.depth >= maxDepth) {
          if (visited.has(parentUrn)) {
            addEdge(current.commit.urn, parentUrn);
          } else {
            truncated = true;
          }
          continue;
        }
        if (visited.has(parentUrn)) {
          addEdge(current.commit.urn, parentUrn);
          continue;
        }
        if (visited.size - 1 >= maxNodes) {
          truncated = true;
          continue;
        }
        const entry = { commit: toSummary(parent), depth: current.depth + 1 };
        visited.set(parentUrn, entry);
        queue.push(entry);
        addEdge(current.commit.urn, parentUrn);
      }
    }
    const ancestors = queue
      .filter((entry) => entry.depth > 0)
      .map((entry) => ({ commit: entry.commit, depth: entry.depth }))
      .sort(
        (left, right) =>
          left.depth - right.depth || left.commit.urn.localeCompare(right.commit.urn),
      );
    return {
      commit: focus,
      max_depth: maxDepth,
      max_nodes: maxNodes,
      truncated,
      ancestors,
      parent_edges: [...edges.values()].sort(
        (left, right) =>
          left.commit_urn.localeCompare(right.commit_urn) ||
          left.parent_commit_urn.localeCompare(right.parent_commit_urn),
      ),
    };
  }

  async getCommitDescendants(
    input: {
      commit_urn: string;
      max_depth?: number;
      max_nodes?: number;
    } & TimeAwareTemporalQuery,
  ): Promise<TimeAwareCommitDescendants | null> {
    const maxDepth = input.max_depth ?? TIME_AWARE_COMMIT_DESCENDANTS_DEFAULT_DEPTH;
    const maxNodes = input.max_nodes ?? TIME_AWARE_COMMIT_DESCENDANTS_DEFAULT_NODES;
    if (
      !Number.isSafeInteger(maxDepth) ||
      maxDepth < 1 ||
      maxDepth > TIME_AWARE_COMMIT_DESCENDANTS_MAX_DEPTH
    ) {
      throw new TimeAwareRegistryError(
        'TIME_AWARE_QUERY_INVALID',
        `max_depth must be an integer between 1 and ${TIME_AWARE_COMMIT_DESCENDANTS_MAX_DEPTH}.`,
      );
    }
    if (
      !Number.isSafeInteger(maxNodes) ||
      maxNodes < 1 ||
      maxNodes > TIME_AWARE_COMMIT_DESCENDANTS_MAX_NODES
    ) {
      throw new TimeAwareRegistryError(
        'TIME_AWARE_QUERY_INVALID',
        `max_nodes must be an integer between 1 and ${TIME_AWARE_COMMIT_DESCENDANTS_MAX_NODES}.`,
      );
    }
    const commit = await this.deps.graph.getNode(input.commit_urn);
    if (!commit || commit.entity_type !== 'COMMIT' || !matchesTemporalQuery(commit, input)) {
      return null;
    }
    const focus = toSummary(commit);
    const visited = new Map<string, { commit: TimeAwareSummary; depth: number }>([
      [focus.urn, { commit: focus, depth: 0 }],
    ]);
    const queue: Array<{ commit: TimeAwareSummary; depth: number }> = [
      { commit: focus, depth: 0 },
    ];
    const edges = new Map<string, TimeAwareCommitChildEdge>();
    const addEdge = (parentUrn: string, childUrn: string) => {
      edges.set(`${parentUrn}\0${childUrn}`, {
        parent_commit_urn: parentUrn,
        child_commit_urn: childUrn,
      });
    };
    let truncated = false;
    for (let cursor = 0; cursor < queue.length; cursor += 1) {
      const current = queue[cursor]!;
      const reverseEdges = await this.deps.graph.listEdgesTo(
        current.commit.urn,
        'sg:parentCommit',
      );
      const childUrns = [...new Set(reverseEdges.map((edge) => edge.from_urn))].sort();
      for (const childUrn of childUrns) {
        const child = await this.deps.graph.getNode(childUrn);
        if (
          !child ||
          child.entity_type !== 'COMMIT' ||
          !matchesTemporalQuery(child, input)
        ) {
          continue;
        }
        if (current.depth >= maxDepth) {
          if (visited.has(childUrn)) {
            addEdge(current.commit.urn, childUrn);
          } else {
            truncated = true;
          }
          continue;
        }
        if (visited.has(childUrn)) {
          addEdge(current.commit.urn, childUrn);
          continue;
        }
        if (visited.size - 1 >= maxNodes) {
          truncated = true;
          continue;
        }
        const entry = { commit: toSummary(child), depth: current.depth + 1 };
        visited.set(childUrn, entry);
        queue.push(entry);
        addEdge(current.commit.urn, childUrn);
      }
    }
    const descendants = queue
      .filter((entry) => entry.depth > 0)
      .map((entry) => ({ commit: entry.commit, depth: entry.depth }))
      .sort(
        (left, right) =>
          left.depth - right.depth || left.commit.urn.localeCompare(right.commit.urn),
      );
    return {
      commit: focus,
      max_depth: maxDepth,
      max_nodes: maxNodes,
      truncated,
      descendants,
      child_edges: [...edges.values()].sort(
        (left, right) =>
          left.parent_commit_urn.localeCompare(right.parent_commit_urn) ||
          left.child_commit_urn.localeCompare(right.child_commit_urn),
      ),
    };
  }

  async getCommitMergeBase(
    input: {
      commit_urn: string;
      other_commit_urn: string;
      max_depth?: number;
      max_nodes?: number;
    } & TimeAwareTemporalQuery,
  ): Promise<TimeAwareCommitMergeBase | null> {
    const maxDepth = input.max_depth ?? TIME_AWARE_COMMIT_MERGE_BASE_DEFAULT_DEPTH;
    const maxNodes = input.max_nodes ?? TIME_AWARE_COMMIT_MERGE_BASE_DEFAULT_NODES;
    if (
      !Number.isSafeInteger(maxDepth) ||
      maxDepth < 1 ||
      maxDepth > TIME_AWARE_COMMIT_MERGE_BASE_MAX_DEPTH
    ) {
      throw new TimeAwareRegistryError(
        'TIME_AWARE_QUERY_INVALID',
        `max_depth must be an integer between 1 and ${TIME_AWARE_COMMIT_MERGE_BASE_MAX_DEPTH}.`,
      );
    }
    if (
      !Number.isSafeInteger(maxNodes) ||
      maxNodes < 1 ||
      maxNodes > TIME_AWARE_COMMIT_MERGE_BASE_MAX_NODES
    ) {
      throw new TimeAwareRegistryError(
        'TIME_AWARE_QUERY_INVALID',
        `max_nodes must be an integer between 1 and ${TIME_AWARE_COMMIT_MERGE_BASE_MAX_NODES}.`,
      );
    }
    const commit = await this.deps.graph.getNode(input.commit_urn);
    if (!commit || commit.entity_type !== 'COMMIT' || !matchesTemporalQuery(commit, input)) {
      return null;
    }
    const otherCommit = await this.deps.graph.getNode(input.other_commit_urn);
    if (
      !otherCommit ||
      otherCommit.entity_type !== 'COMMIT' ||
      !matchesTemporalQuery(otherCommit, input)
    ) {
      throw new TimeAwareRegistryError(
        'COMMIT_BASE_NOT_FOUND',
        `Other commit not found: ${input.other_commit_urn}`,
      );
    }
    const focus = toSummary(commit);
    const other = toSummary(otherCommit);
    if (focus.urn === other.urn) {
      return {
        commit: focus,
        other_commit: other,
        max_depth: maxDepth,
        max_nodes: maxNodes,
        truncated: false,
        merge_bases: [
          {
            commit: focus,
            depth_from_commit: 0,
            depth_from_other: 0,
          },
        ],
      };
    }
    const collectAncestors = async (start: TimeAwareSummary) => {
      const visited = new Map<string, { commit: TimeAwareSummary; depth: number }>([
        [start.urn, { commit: start, depth: 0 }],
      ]);
      const queue: Array<{ commit: TimeAwareSummary; depth: number }> = [
        { commit: start, depth: 0 },
      ];
      const parents = new Map<string, Set<string>>();
      const addParentEdge = (childUrn: string, parentUrn: string) => {
        let values = parents.get(childUrn);
        if (!values) {
          values = new Set();
          parents.set(childUrn, values);
        }
        values.add(parentUrn);
      };
      let truncated = false;
      for (let cursor = 0; cursor < queue.length; cursor += 1) {
        const current = queue[cursor]!;
        const parentEdges = await this.deps.graph.listEdgesFrom(
          current.commit.urn,
          'sg:parentCommit',
        );
        const parentUrns = [...new Set(parentEdges.map((edge) => edge.to_urn))].sort();
        for (const parentUrn of parentUrns) {
          const parent = await this.deps.graph.getNode(parentUrn);
          if (
            !parent ||
            parent.entity_type !== 'COMMIT' ||
            !matchesTemporalQuery(parent, input)
          ) {
            continue;
          }
          if (current.depth >= maxDepth) {
            if (visited.has(parentUrn)) {
              addParentEdge(current.commit.urn, parentUrn);
            } else {
              truncated = true;
            }
            continue;
          }
          if (visited.has(parentUrn)) {
            addParentEdge(current.commit.urn, parentUrn);
            continue;
          }
          if (visited.size - 1 >= maxNodes) {
            truncated = true;
            continue;
          }
          const entry = { commit: toSummary(parent), depth: current.depth + 1 };
          visited.set(parentUrn, entry);
          queue.push(entry);
          addParentEdge(current.commit.urn, parentUrn);
        }
      }
      return { visited, parents, truncated };
    };
    const left = await collectAncestors(focus);
    const right = await collectAncestors(other);
    const common = new Set<string>();
    for (const urn of left.visited.keys()) {
      if (right.visited.has(urn)) common.add(urn);
    }
    const combinedParents = new Map<string, Set<string>>();
    for (const source of [left.parents, right.parents]) {
      for (const [child, parentSet] of source) {
        let existing = combinedParents.get(child);
        if (!existing) {
          existing = new Set();
          combinedParents.set(child, existing);
        }
        for (const parent of parentSet) existing.add(parent);
      }
    }
    const nonLowest = new Set<string>();
    for (const startUrn of common) {
      const seen = new Set<string>([startUrn]);
      const stack = [...(combinedParents.get(startUrn) ?? [])];
      while (stack.length > 0) {
        const next = stack.pop()!;
        if (seen.has(next)) continue;
        seen.add(next);
        if (common.has(next)) nonLowest.add(next);
        for (const parent of combinedParents.get(next) ?? []) {
          if (!seen.has(parent)) stack.push(parent);
        }
      }
    }
    const mergeBases: TimeAwareCommitMergeBaseEntry[] = [];
    for (const urn of common) {
      if (nonLowest.has(urn)) continue;
      const fromLeft = left.visited.get(urn);
      const fromRight = right.visited.get(urn);
      if (!fromLeft || !fromRight) continue;
      mergeBases.push({
        commit: fromLeft.commit,
        depth_from_commit: fromLeft.depth,
        depth_from_other: fromRight.depth,
      });
    }
    mergeBases.sort(
      (a, b) =>
        a.depth_from_commit - b.depth_from_commit ||
        a.depth_from_other - b.depth_from_other ||
        a.commit.urn.localeCompare(b.commit.urn),
    );
    return {
      commit: focus,
      other_commit: other,
      max_depth: maxDepth,
      max_nodes: maxNodes,
      truncated: left.truncated || right.truncated,
      merge_bases: mergeBases,
    };
  }

  async getCommitRange(
    input: {
      commit_urn: string;
      base_commit_urn: string;
      max_depth?: number;
      max_nodes?: number;
    } & TimeAwareTemporalQuery,
  ): Promise<TimeAwareCommitRange | null> {
    const maxDepth = input.max_depth ?? TIME_AWARE_COMMIT_RANGE_DEFAULT_DEPTH;
    const maxNodes = input.max_nodes ?? TIME_AWARE_COMMIT_RANGE_DEFAULT_NODES;
    if (
      !Number.isSafeInteger(maxDepth) ||
      maxDepth < 1 ||
      maxDepth > TIME_AWARE_COMMIT_RANGE_MAX_DEPTH
    ) {
      throw new TimeAwareRegistryError(
        'TIME_AWARE_QUERY_INVALID',
        `max_depth must be an integer between 1 and ${TIME_AWARE_COMMIT_RANGE_MAX_DEPTH}.`,
      );
    }
    if (
      !Number.isSafeInteger(maxNodes) ||
      maxNodes < 1 ||
      maxNodes > TIME_AWARE_COMMIT_RANGE_MAX_NODES
    ) {
      throw new TimeAwareRegistryError(
        'TIME_AWARE_QUERY_INVALID',
        `max_nodes must be an integer between 1 and ${TIME_AWARE_COMMIT_RANGE_MAX_NODES}.`,
      );
    }
    const commit = await this.deps.graph.getNode(input.commit_urn);
    if (!commit || commit.entity_type !== 'COMMIT' || !matchesTemporalQuery(commit, input)) {
      return null;
    }
    const baseCommit = await this.deps.graph.getNode(input.base_commit_urn);
    if (
      !baseCommit ||
      baseCommit.entity_type !== 'COMMIT' ||
      !matchesTemporalQuery(baseCommit, input)
    ) {
      throw new TimeAwareRegistryError(
        'COMMIT_BASE_NOT_FOUND',
        `Base commit not found: ${input.base_commit_urn}`,
      );
    }
    const focus = toSummary(commit);
    const base = toSummary(baseCommit);
    const collectAncestors = async (start: TimeAwareSummary) => {
      const visited = new Map<string, { commit: TimeAwareSummary; depth: number }>([
        [start.urn, { commit: start, depth: 0 }],
      ]);
      const queue: Array<{ commit: TimeAwareSummary; depth: number }> = [
        { commit: start, depth: 0 },
      ];
      let truncated = false;
      for (let cursor = 0; cursor < queue.length; cursor += 1) {
        const current = queue[cursor]!;
        const parentEdges = await this.deps.graph.listEdgesFrom(
          current.commit.urn,
          'sg:parentCommit',
        );
        const parentUrns = [...new Set(parentEdges.map((edge) => edge.to_urn))].sort();
        for (const parentUrn of parentUrns) {
          const parent = await this.deps.graph.getNode(parentUrn);
          if (
            !parent ||
            parent.entity_type !== 'COMMIT' ||
            !matchesTemporalQuery(parent, input)
          ) {
            continue;
          }
          if (current.depth >= maxDepth) {
            if (!visited.has(parentUrn)) truncated = true;
            continue;
          }
          if (visited.has(parentUrn)) continue;
          if (visited.size - 1 >= maxNodes) {
            truncated = true;
            continue;
          }
          const entry = { commit: toSummary(parent), depth: current.depth + 1 };
          visited.set(parentUrn, entry);
          queue.push(entry);
        }
      }
      return { visited, truncated };
    };
    const focusClosure = await collectAncestors(focus);
    const baseClosure = await collectAncestors(base);
    const commits: TimeAwareCommitRangeEntry[] = [...focusClosure.visited.entries()]
      .filter(([urn]) => !baseClosure.visited.has(urn))
      .map(([, entry]) => ({ commit: entry.commit, depth: entry.depth }))
      .sort(
        (left, right) =>
          left.depth - right.depth || left.commit.urn.localeCompare(right.commit.urn),
      );
    return {
      commit: focus,
      base_commit: base,
      max_depth: maxDepth,
      max_nodes: maxNodes,
      truncated: focusClosure.truncated || baseClosure.truncated,
      commits,
    };
  }

  async getPointerTimeline(
    input?: TimeAwarePointerTimelineQuery,
  ): Promise<TimeAwarePointerTimeline> {
    const query = input ?? {};
    const limit = query.limit ?? TIME_AWARE_POINTER_TIMELINE_DEFAULT_LIMIT;
    const offset = query.offset ?? 0;
    if (
      !Number.isSafeInteger(limit) ||
      limit < 1 ||
      limit > TIME_AWARE_POINTER_TIMELINE_MAX_LIMIT
    ) {
      throw new TimeAwareRegistryError(
        'TIME_AWARE_QUERY_INVALID',
        `limit must be an integer between 1 and ${TIME_AWARE_POINTER_TIMELINE_MAX_LIMIT}.`,
      );
    }
    if (!Number.isSafeInteger(offset) || offset < 0) {
      throw new TimeAwareRegistryError(
        'TIME_AWARE_QUERY_INVALID',
        'offset must be a non-negative integer.',
      );
    }
    if (
      query.pointer_kind !== undefined &&
      query.pointer_kind !== 'ref' &&
      query.pointer_kind !== 'workspace'
    ) {
      throw new TimeAwareRegistryError(
        'TIME_AWARE_QUERY_INVALID',
        'pointer_kind must be "ref" or "workspace".',
      );
    }
    const pointerNameFilter = validatedTimelineTextFilter(query.pointer_name, 'pointer_name', 500);
    const authorFilter = validatedTimelineTextFilter(query.author, 'author', 200);
    const since = validatedTimelineInstantFilter(query.since, 'since');
    const until = validatedTimelineInstantFilter(query.until, 'until');
    if (since !== null && until !== null && since > until) {
      throw new TimeAwareRegistryError(
        'TIME_AWARE_QUERY_INVALID',
        'since must not be after until.',
      );
    }

    const nodes = await this.deps.graph.listNodesByType('POINTER_HISTORY');
    const entries: TimeAwarePointerTimelineEntry[] = [];
    for (const node of nodes) {
      if (!matchesTemporalQuery(node, query)) continue;
      const properties = node.properties;
      const rawKind = properties['pointer_kind'];
      const kind: TimeAwarePointerKind | null =
        rawKind === 'REF' ? 'ref' : rawKind === 'WORKSPACE' ? 'workspace' : null;
      if (!kind) continue;
      if (query.pointer_kind !== undefined && kind !== query.pointer_kind) continue;
      const pointerName = properties['pointer_name'];
      if (typeof pointerName !== 'string' || pointerName.length === 0) continue;
      if (pointerNameFilter !== undefined && pointerName !== pointerNameFilter) continue;
      const pointerUrn = properties['pointer_urn'];
      if (typeof pointerUrn !== 'string' || pointerUrn.length === 0) continue;
      const operation = properties['operation'];
      if (typeof operation !== 'string' || operation.length === 0) continue;
      const author = properties['author'];
      if (typeof author !== 'string' || author.length === 0) continue;
      if (authorFilter !== undefined && author !== authorFilter) continue;
      const recordedAt = properties['recorded_at'];
      const recordedAtInstant = typeof recordedAt === 'string' ? parseInstant(recordedAt) : null;
      if (typeof recordedAt !== 'string' || recordedAtInstant === null) continue;
      if (since !== null && recordedAtInstant < since) continue;
      if (until !== null && recordedAtInstant > until) continue;
      const targetCommitUrn = properties['target_commit_urn'];
      if (typeof targetCommitUrn !== 'string' || targetCommitUrn.length === 0) continue;
      const pointer = await this.deps.graph.getNode(pointerUrn);
      const pointerEntityType = kind === 'ref' ? 'REF' : 'WORKSPACE';
      if (
        !pointer ||
        pointer.entity_type !== pointerEntityType ||
        !matchesTemporalQuery(pointer, query)
      ) {
        continue;
      }
      const targetCommit = await this.deps.graph.getNode(targetCommitUrn);
      if (
        !targetCommit ||
        targetCommit.entity_type !== 'COMMIT' ||
        !matchesTemporalQuery(targetCommit, query)
      ) {
        continue;
      }
      const previousTargetUrn = properties['previous_target_urn'];
      entries.push({
        pointer_kind: kind,
        pointer_name: pointerName,
        pointer_urn: pointerUrn,
        pointer_version: pointerVersionOf(properties),
        operation,
        author,
        recorded_at: recordedAt,
        target_commit_urn: targetCommitUrn,
        previous_target_urn:
          typeof previousTargetUrn === 'string' && previousTargetUrn.length > 0
            ? previousTargetUrn
            : null,
        status: typeof properties['status'] === 'string' ? properties['status'] : null,
        previous_status:
          typeof properties['previous_status'] === 'string'
            ? properties['previous_status']
            : null,
        history_entry: toSummary(node),
      });
    }
    entries.sort(
      (left, right) =>
        parseInstant(right.recorded_at)! - parseInstant(left.recorded_at)! ||
        left.history_entry.urn.localeCompare(right.history_entry.urn),
    );
    const total = entries.length;
    const page = entries.slice(offset, offset + limit);
    return {
      entries: page,
      total,
      limit,
      offset,
      has_more: offset + page.length < total,
    };
  }

  async listCommits(input?: TimeAwareTemporalQuery): Promise<{ commits: TimeAwareSummary[] }> {
    return { commits: await listType(this.deps.graph, 'COMMIT', input) };
  }

  async createRef(input: TimeAwareRefInput): Promise<CreateResult<TimeAwareSummary>> {
    const urn = refUrn(input.ref_name);
    const temporal = validatedTemporalProperties(input);
    const existing = await this.deps.graph.getNode(urn);
    if (existing) {
      const existingTargets = await this.deps.graph.listEdgesFrom(urn, 'sg:pointsToCommit');
      if (
        existing.entity_type === 'REF' &&
        existing.properties['ref_name'] === input.ref_name &&
        existing.properties['author'] === input.author &&
        existingTargets.length === 1 &&
        existingTargets[0]?.to_urn === input.commit_urn &&
        temporalPropertiesMatch(existing.properties, temporal)
      ) {
        await this.ensureRefHistoryNode({
          refUrn: urn,
          refName: input.ref_name,
          pointerVersion: 1,
          operation: 'create',
          previousTargetUrn: null,
          targetCommitUrn: input.commit_urn,
          author: input.author,
          recordedAt:
            typeof existing.properties['updated_at'] === 'string'
              ? existing.properties['updated_at']
              : nowIso(),
          temporal,
          conflictCode: 'REF_CREATE_CONFLICT',
        });
        return { value: toSummary(existing), created: false };
      }
      throw new TimeAwareRegistryError('REF_CREATE_CONFLICT', 'REF already exists with different state.');
    }

    await this.requireExistingNode(
      input.commit_urn,
      'COMMIT',
      'REF_TARGET_COMMIT_NOT_FOUND',
      'Target commit',
    );
    const recordedAt = nowIso();
    const properties = {
      ref_name: input.ref_name,
      author: input.author,
      updated_at: recordedAt,
      pointer_version: 1,
      ...temporal,
    };
    await this.deps.graph.upsertNode({ urn, entity_type: 'REF', properties });
    await this.deps.graph.upsertEdge({
      from_urn: urn,
      to_urn: input.commit_urn,
      predicate: 'sg:pointsToCommit',
      properties: {},
    });
    await this.ensureRefHistoryNode({
      refUrn: urn,
      refName: input.ref_name,
      pointerVersion: 1,
      operation: 'create',
      previousTargetUrn: null,
      targetCommitUrn: input.commit_urn,
      author: input.author,
      recordedAt,
      temporal,
      conflictCode: 'REF_CREATE_CONFLICT',
    });
    return {
      value: requiredSummary(await this.deps.graph.getNode(urn), 'REF_CREATE_FAILED'),
      created: true,
    };
  }

  async moveRef(input: TimeAwareRefMoveInput): Promise<TimeAwareRefMoveResult> {
    if (!Number.isSafeInteger(input.expected_version) || input.expected_version < 1) {
      throw new TimeAwareRegistryError('REF_MOVE_CONFLICT', 'expected_version must be a positive integer.');
    }
    const urn = refUrn(input.ref_name);
    const temporal = validatedTemporalProperties(input);
    const ref = await this.deps.graph.getNode(urn);
    if (!ref || ref.entity_type !== 'REF') {
      throw new TimeAwareRegistryError('REF_NOT_FOUND', `Ref not found: ${input.ref_name}`);
    }
    const targetCommit = await this.deps.graph.getNode(input.commit_urn);
    if (!targetCommit || targetCommit.entity_type !== 'COMMIT') {
      throw new TimeAwareRegistryError(
        'REF_TARGET_COMMIT_NOT_FOUND',
        `Target commit not found: ${input.commit_urn}`,
      );
    }
    const currentVersion = pointerVersionOf(ref.properties);
    const desiredVersion = input.expected_version + 1;
    const historyUrn = pointerHistoryUrn('ref', input.ref_name, desiredVersion);
    const existingHistory = await this.deps.graph.getNode(historyUrn);

    if (currentVersion === desiredVersion) {
      if (
        !existingHistory ||
        !isMatchingRefHistory(existingHistory, {
          refUrn: urn,
          refName: input.ref_name,
          pointerVersion: desiredVersion,
          targetCommitUrn: input.commit_urn,
          author: input.author,
          temporal,
          requireMoveOperation: true,
        })
      ) {
        throw new TimeAwareRegistryError(
          'REF_MOVE_CONFLICT',
          'REF already advanced with different state.',
        );
      }
      // Never rewrite ref node properties here: a concurrent newer move may
      // already have advanced the pointer past desiredVersion.
      const settled = await this.reconcileRefPointers(urn, input.ref_name);
      if (!settled || pointerVersionOf(settled.properties) !== desiredVersion) {
        throw new TimeAwareRegistryError(
          'REF_MOVE_CONFLICT',
          'REF advanced concurrently with different state.',
        );
      }
      return {
        value: toSummary(settled),
        moved: false,
        pointer_version: desiredVersion,
        history_entry: toSummary(existingHistory),
      };
    }

    if (currentVersion !== input.expected_version) {
      throw new TimeAwareRegistryError(
        'REF_MOVE_CONFLICT',
        `REF version conflict: expected ${input.expected_version}, found ${currentVersion}.`,
      );
    }

    const currentHistory = await this.pointerHistoryForVersion(
      urn,
      input.ref_name,
      currentVersion,
    );
    if (currentHistory) {
      // Re-link the current immutable snapshot if an earlier crash landed
      // between snapshot allocation and edge linking.
      await this.deps.graph.upsertEdge({
        from_urn: urn,
        to_urn: currentHistory.urn,
        predicate: 'sg:hasPointerHistory',
        properties: {},
      });
    }
    const edgeTarget = await this.currentRefTarget(urn);
    // Version-1 edge state is authoritative for legacy refs so a corrupted
    // pre-existing baseline snapshot is rejected by ensureRefHistoryNode.
    const currentTarget =
      currentVersion === 1
        ? edgeTarget ?? currentHistory?.targetUrn ?? null
        : currentHistory?.targetUrn ?? edgeTarget;

    if (currentVersion === 1 && currentTarget !== null) {
      const recordedAt =
        typeof ref.properties['updated_at'] === 'string' ? ref.properties['updated_at'] : nowIso();
      await this.ensureRefHistoryNode({
        refUrn: urn,
        refName: input.ref_name,
        pointerVersion: 1,
        operation: 'baseline',
        previousTargetUrn: null,
        targetCommitUrn: currentTarget,
        author: typeof ref.properties['author'] === 'string' ? ref.properties['author'] : 'unknown',
        recordedAt,
        temporal: existingTemporalProperties(ref.properties),
        conflictCode: 'REF_MOVE_CONFLICT',
      });
    }

    let historyEntry: GraphNode | null = existingHistory;
    if (historyEntry !== null) {
      if (
        !isMatchingRefHistory(historyEntry, {
          refUrn: urn,
          refName: input.ref_name,
          pointerVersion: desiredVersion,
          targetCommitUrn: input.commit_urn,
          author: input.author,
          temporal,
          requireMoveOperation: true,
          previousTargetUrn: currentTarget,
        })
      ) {
        throw new TimeAwareRegistryError(
          'REF_MOVE_CONFLICT',
          'REF move history conflicts with an existing transition.',
        );
      }
    } else {
      const recordedAt = nowIso();
      const properties = {
        pointer_kind: 'REF',
        pointer_urn: urn,
        pointer_name: input.ref_name,
        pointer_version: desiredVersion,
        operation: 'move',
        previous_target_urn: currentTarget,
        target_commit_urn: input.commit_urn,
        author: input.author,
        recorded_at: recordedAt,
        ...temporal,
      };
      const allocation = await this.deps.graph.insertNodeIfAbsent({
        urn: historyUrn,
        entity_type: 'POINTER_HISTORY',
        properties,
      });
      if (!allocation.created) {
        if (
          !isMatchingRefHistory(allocation.node, {
            refUrn: urn,
            refName: input.ref_name,
            pointerVersion: desiredVersion,
            targetCommitUrn: input.commit_urn,
            author: input.author,
            temporal,
            requireMoveOperation: true,
            previousTargetUrn: currentTarget,
          })
        ) {
          throw new TimeAwareRegistryError(
            'REF_MOVE_CONFLICT',
            'REF move history conflicts with an existing transition.',
          );
        }
      }
      historyEntry = allocation.node;
    }
    if (historyEntry === null) {
      throw new TimeAwareRegistryError('REF_MOVE_FAILED', 'REF move history could not be materialized.');
    }

    const nextProperties = refMoveProperties(ref, input.ref_name, historyEntry, desiredVersion);
    const cas = await this.deps.graph.replaceNodeIfUnchanged(
      { urn, entity_type: 'REF', properties: nextProperties },
      { entity_type: 'REF', properties: ref.properties },
    );
    if (!cas.updated) {
      const current = cas.node ?? (await this.deps.graph.getNode(urn));
      if (
        current &&
        current.entity_type === 'REF' &&
        pointerVersionOf(current.properties) === desiredVersion &&
        isMatchingRefHistory(historyEntry, {
          refUrn: urn,
          refName: input.ref_name,
          pointerVersion: desiredVersion,
          targetCommitUrn: input.commit_urn,
          author: input.author,
          temporal,
          requireMoveOperation: true,
        })
      ) {
        const settled = await this.reconcileRefPointers(urn, input.ref_name);
        if (settled && pointerVersionOf(settled.properties) === desiredVersion) {
          return {
            value: toSummary(settled),
            moved: false,
            pointer_version: desiredVersion,
            history_entry: toSummary(historyEntry),
          };
        }
      }
      throw new TimeAwareRegistryError(
        'REF_MOVE_CONFLICT',
        'REF changed concurrently while applying the move.',
      );
    }

    const settled = await this.reconcileRefPointers(urn, input.ref_name);
    if (!settled || pointerVersionOf(settled.properties) !== desiredVersion) {
      throw new TimeAwareRegistryError(
        'REF_MOVE_CONFLICT',
        'REF advanced concurrently with different state.',
      );
    }
    return {
      value: toSummary(settled),
      moved: true,
      pointer_version: desiredVersion,
      history_entry: toSummary(historyEntry),
    };
  }

  async getRef(input: { ref_urn: string }): Promise<TimeAwareSummary | null> {
    return mapNode(await this.deps.graph.getNode(input.ref_urn));
  }

  async getRefDetails(input: { ref_urn: string } & TimeAwareTemporalQuery): Promise<TimeAwareRefDetails | null> {
    const ref = await this.deps.graph.getNode(input.ref_urn);
    if (!ref || !matchesTemporalQuery(ref, input)) return null;

    const detailTarget = await this.resolveDetailTarget(input.ref_urn, 'sg:pointsToCommit', input);
    if (!detailTarget) return null;

    return {
      ref: toSummary(ref),
      target_commit: detailTarget.target,
      target_commit_parents: detailTarget.parents,
    };
  }

  async getRefHistory(
    input: { ref_urn: string } & TimeAwareTemporalQuery,
  ): Promise<TimeAwareRefHistory | null> {
    const ref = await this.deps.graph.getNode(input.ref_urn);
    if (!ref || ref.entity_type !== 'REF') return null;
    const edges = await this.deps.graph.listEdgesFrom(ref.urn, 'sg:hasPointerHistory');
    const history: TimeAwareSummary[] = [];
    for (const edge of edges) {
      const node = await this.deps.graph.getNode(edge.to_urn);
      if (
        !node ||
        node.entity_type !== 'POINTER_HISTORY' ||
        node.properties['pointer_kind'] !== 'REF' ||
        node.properties['pointer_urn'] !== ref.urn ||
        !matchesTemporalProperties(node.properties, input)
      ) {
        continue;
      }
      const targetUrn = node.properties['target_commit_urn'];
      if (typeof targetUrn !== 'string') continue;
      const target = await this.deps.graph.getNode(targetUrn);
      if (!target || !matchesTemporalQuery(target, input)) continue;
      history.push(toSummary(node));
    }
    history.sort((left, right) => {
      const leftVersion = pointerVersionOf(left.properties);
      const rightVersion = pointerVersionOf(right.properties);
      return leftVersion - rightVersion || left.urn.localeCompare(right.urn);
    });
    return {
      ref: toSummary(ref),
      pointer_version: pointerVersionOf(ref.properties),
      history,
    };
  }

  async listRefs(input?: { commit_urn?: string } & TimeAwareTemporalQuery): Promise<{ refs: TimeAwareSummary[] }> {
    return { refs: await this.listPointersToCommit('REF', 'sg:pointsToCommit', input?.commit_urn, input) };
  }

  async createTag(input: TimeAwareTagInput): Promise<CreateResult<TimeAwareSummary>> {
    const urn = tagUrn(input.tag_name);
    const temporal = validatedTemporalProperties(input);
    return await this.upsertPointingNode({
      urn,
      entity_type: 'TAG',
      properties: {
        tag_name: input.tag_name,
        author: input.author,
        ...(input.immutable_reason ? { immutable_reason: input.immutable_reason } : {}),
        ...temporal,
      },
      target_urn: input.commit_urn,
      predicate: 'sg:pointsToCommit',
      conflictCode: 'TAG_CREATE_CONFLICT',
      createdCode: 'TAG_CREATE_FAILED',
      validateTarget: async (targetUrn) => {
        await this.requireExistingNode(
          targetUrn,
          'COMMIT',
          'TAG_TARGET_COMMIT_NOT_FOUND',
          'Target commit',
        );
      },
    });
  }

  async getTag(input: { tag_urn: string }): Promise<TimeAwareSummary | null> {
    return mapNode(await this.deps.graph.getNode(input.tag_urn));
  }

  async getTagDetails(input: { tag_urn: string } & TimeAwareTemporalQuery): Promise<TimeAwareTagDetails | null> {
    const tag = await this.deps.graph.getNode(input.tag_urn);
    if (!tag || !matchesTemporalQuery(tag, input)) return null;

    const detailTarget = await this.resolveDetailTarget(input.tag_urn, 'sg:pointsToCommit', input);
    if (!detailTarget) return null;

    return {
      tag: toSummary(tag),
      target_commit: detailTarget.target,
      target_commit_parents: detailTarget.parents,
    };
  }

  async listTags(input?: { commit_urn?: string } & TimeAwareTemporalQuery): Promise<{ tags: TimeAwareSummary[] }> {
    return { tags: await this.listPointersToCommit('TAG', 'sg:pointsToCommit', input?.commit_urn, input) };
  }

  async createWorkspace(input: TimeAwareWorkspaceInput): Promise<CreateResult<TimeAwareSummary>> {
    const urn = workspaceUrn(input.workspace_id);
    const temporal = validatedTemporalProperties(input);
    const expiresAt = validatedWorkspaceExpiry(input.expires_at);
    const existing = await this.deps.graph.getNode(urn);
    if (existing) {
      const existingEdges = await this.deps.graph.listEdgesFrom(urn, 'sg:basedOnCommit');
      const matches =
        existing.entity_type === 'WORKSPACE' &&
        existing.properties['workspace_id'] === input.workspace_id &&
        existing.properties['owner'] === input.owner &&
        optionalPropertyMatches(existing.properties, 'expires_at', expiresAt) &&
        optionalPropertyMatches(existing.properties, 'promotion_path', input.promotion_path) &&
        temporalPropertiesMatch(existing.properties, temporal) &&
        workspaceStatusOf(existing.properties) === 'active' &&
        pointerVersionOf(existing.properties) === 1 &&
        existingEdges.length === 1 &&
        existingEdges[0]?.to_urn === input.base_commit_urn;
      if (matches) {
        const recordedAt =
          typeof existing.properties['updated_at'] === 'string'
            ? existing.properties['updated_at']
            : nowIso();
        await this.ensureWorkspaceHistoryNode({
          workspaceUrn: urn,
          workspaceId: input.workspace_id,
          pointerVersion: 1,
          operation:
            existing.properties['pointer_version'] === undefined ? 'baseline' : 'create',
          previousTargetUrn: null,
          targetCommitUrn: input.base_commit_urn,
          previousStatus: null,
          status: 'active',
          promotionPath: input.promotion_path,
          author: input.owner,
          recordedAt,
          temporal: existingTemporalProperties(existing.properties),
          conflictCode: 'WORKSPACE_CREATE_CONFLICT',
        });
        return { value: toSummary(existing), created: false };
      }
      throw new TimeAwareRegistryError(
        'WORKSPACE_CREATE_CONFLICT',
        'WORKSPACE already exists with different state.',
      );
    }

    await this.requireExistingNode(
      input.base_commit_urn,
      'COMMIT',
      'WORKSPACE_BASE_COMMIT_NOT_FOUND',
      'Base commit',
    );
    const recordedAt = nowIso();
    const properties = {
      workspace_id: input.workspace_id,
      owner: input.owner,
      ...(expiresAt ? { expires_at: expiresAt } : {}),
      ...(input.promotion_path ? { promotion_path: input.promotion_path } : {}),
      status: 'active',
      pointer_version: 1,
      updated_at: recordedAt,
      ...temporal,
    };
    await this.deps.graph.upsertNode({ urn, entity_type: 'WORKSPACE', properties });
    await this.deps.graph.upsertEdge({
      from_urn: urn,
      to_urn: input.base_commit_urn,
      predicate: 'sg:basedOnCommit',
      properties: {},
    });
    await this.ensureWorkspaceHistoryNode({
      workspaceUrn: urn,
      workspaceId: input.workspace_id,
      pointerVersion: 1,
      operation: 'create',
      previousTargetUrn: null,
      targetCommitUrn: input.base_commit_urn,
      previousStatus: null,
      status: 'active',
      promotionPath: input.promotion_path,
      author: input.owner,
      recordedAt,
      temporal,
      conflictCode: 'WORKSPACE_CREATE_CONFLICT',
    });
    return {
      value: requiredSummary(await this.deps.graph.getNode(urn), 'WORKSPACE_CREATE_FAILED'),
      created: true,
    };
  }

  async createDraftWorkspaceFromRef(input: DraftWorkspaceFromRefInput): Promise<CreateResult<TimeAwareSummary>> {
    const temporal = validatedTemporalProperties(input);
    const expiresAt = validatedWorkspaceExpiry(input.expires_at);
    const ref = await this.deps.graph.getNode(refUrn(input.ref_name));
    if (!ref) {
      throw new TimeAwareRegistryError('REF_NOT_FOUND', `Ref not found: ${input.ref_name}`);
    }
    const edges = await this.deps.graph.listEdgesFrom(ref.urn, 'sg:pointsToCommit');
    const commit = edges[0]?.to_urn;
    if (!commit) {
      throw new TimeAwareRegistryError('REF_TARGET_NOT_FOUND', `Ref has no target commit: ${input.ref_name}`);
    }
    await this.requireExistingNode(
      commit,
      'COMMIT',
      'REF_TARGET_COMMIT_NOT_FOUND',
      'Ref target commit',
    );
    return await this.createWorkspace({
      workspace_id: input.workspace_id,
      base_commit_urn: commit,
      owner: input.owner,
      ...(expiresAt ? { expires_at: expiresAt } : {}),
      ...(input.promotion_path ? { promotion_path: input.promotion_path } : {}),
      ...temporal,
    });
  }

  async getWorkspace(input: { workspace_urn: string }): Promise<TimeAwareSummary | null> {
    return mapNode(await this.deps.graph.getNode(input.workspace_urn));
  }

  async getWorkspaceDetails(input: { workspace_urn: string } & TimeAwareTemporalQuery): Promise<TimeAwareWorkspaceDetails | null> {
    const workspace = await this.deps.graph.getNode(input.workspace_urn);
    if (!workspace || !matchesTemporalQuery(workspace, input)) return null;

    const detailTarget = await this.resolveDetailTarget(
      input.workspace_urn,
      'sg:basedOnCommit',
      input,
    );
    if (!detailTarget) return null;

    return {
      workspace: toSummary(workspace),
      base_commit: detailTarget.target,
      base_commit_parents: detailTarget.parents,
    };
  }

  async getWorkspaceHistory(
    input: { workspace_urn: string } & TimeAwareTemporalQuery,
  ): Promise<TimeAwareWorkspaceHistory | null> {
    const workspace = await this.deps.graph.getNode(input.workspace_urn);
    if (!workspace || workspace.entity_type !== 'WORKSPACE') return null;
    const edges = await this.deps.graph.listEdgesFrom(workspace.urn, 'sg:hasPointerHistory');
    const history: TimeAwareSummary[] = [];
    for (const edge of edges) {
      const node = await this.deps.graph.getNode(edge.to_urn);
      if (
        !node ||
        node.entity_type !== 'POINTER_HISTORY' ||
        node.properties['pointer_kind'] !== 'WORKSPACE' ||
        node.properties['pointer_urn'] !== workspace.urn ||
        !matchesTemporalProperties(node.properties, input)
      ) {
        continue;
      }
      const targetUrn = node.properties['target_commit_urn'];
      if (typeof targetUrn !== 'string') continue;
      const target = await this.deps.graph.getNode(targetUrn);
      if (!target || !matchesTemporalQuery(target, input)) continue;
      history.push(toSummary(node));
    }
    history.sort((left, right) => {
      const leftVersion = pointerVersionOf(left.properties);
      const rightVersion = pointerVersionOf(right.properties);
      return leftVersion - rightVersion || left.urn.localeCompare(right.urn);
    });
    return {
      workspace: toSummary(workspace),
      pointer_version: pointerVersionOf(workspace.properties),
      history,
    };
  }

  async listWorkspaces(input?: { base_commit_urn?: string } & TimeAwareTemporalQuery): Promise<{ workspaces: TimeAwareSummary[] }> {
    return {
      workspaces: await this.listPointersToCommit('WORKSPACE', 'sg:basedOnCommit', input?.base_commit_urn, input),
    };
  }

  async transitionWorkspace(
    input: TimeAwareWorkspaceTransitionInput,
  ): Promise<TimeAwareWorkspaceTransitionResult> {
    if (!Number.isSafeInteger(input.expected_version) || input.expected_version < 1) {
      throw new TimeAwareRegistryError(
        'WORKSPACE_LIFECYCLE_CONFLICT',
        'expected_version must be a positive integer.',
      );
    }
    if (
      input.status !== 'active' &&
      input.status !== 'promoted' &&
      input.status !== 'abandoned' &&
      input.status !== 'expired'
    ) {
      throw new TimeAwareRegistryError(
        'WORKSPACE_LIFECYCLE_CONFLICT',
        `Unsupported workspace lifecycle status: ${String(input.status)}.`,
      );
    }
    const temporal = validatedTemporalProperties(input);
    const evaluatedAt = validatedEvaluatedAt(input.evaluated_at);
    const urn = workspaceUrn(input.workspace_id);
    const workspace = await this.deps.graph.getNode(urn);
    if (!workspace || workspace.entity_type !== 'WORKSPACE') {
      throw new TimeAwareRegistryError(
        'WORKSPACE_NOT_FOUND',
        `Workspace not found: ${input.workspace_id}`,
      );
    }
    const baseEdges = await this.deps.graph.listEdgesFrom(urn, 'sg:basedOnCommit');
    const baseCommitUrn = baseEdges.length === 1 ? baseEdges[0]?.to_urn : undefined;
    if (!baseCommitUrn) {
      throw new TimeAwareRegistryError(
        'WORKSPACE_LIFECYCLE_CONFLICT',
        'Workspace must have exactly one base commit before transitioning lifecycle.',
      );
    }
    const currentVersion = pointerVersionOf(workspace.properties);
    const rawCurrentStatus = workspaceStatusOf(workspace.properties);
    if (
      rawCurrentStatus !== 'active' &&
      rawCurrentStatus !== 'promoted' &&
      rawCurrentStatus !== 'abandoned' &&
      rawCurrentStatus !== 'expired'
    ) {
      throw new TimeAwareRegistryError(
        'WORKSPACE_LIFECYCLE_CONFLICT',
        `Workspace has an invalid lifecycle status: ${String(rawCurrentStatus)}.`,
      );
    }
    const currentStatus: TimeAwareWorkspaceStatus =
      rawCurrentStatus === 'promoted' ||
      rawCurrentStatus === 'abandoned' ||
      rawCurrentStatus === 'expired'
        ? rawCurrentStatus
        : 'active';
    const desiredVersion = input.expected_version + 1;
    const historyUrn = pointerHistoryUrn('workspace', input.workspace_id, desiredVersion);
    const existingHistory = await this.deps.graph.getNode(historyUrn);
    const existingPromotionPath =
      typeof workspace.properties['promotion_path'] === 'string'
        ? workspace.properties['promotion_path']
        : undefined;
    const resultPromotionPath = input.promotion_path ?? existingPromotionPath;
    const previousStatusForVersion = async (version: number): Promise<TimeAwareWorkspaceStatus> => {
      if (version <= 1) return 'active';
      const prior = await this.deps.graph.getNode(
        pointerHistoryUrn('workspace', input.workspace_id, version),
      );
      const priorStatus = prior?.properties['status'];
      return priorStatus === 'promoted' ||
        priorStatus === 'abandoned' ||
        priorStatus === 'expired' ||
        priorStatus === 'active'
        ? priorStatus
        : 'active';
    };

    if (currentVersion === desiredVersion) {
      const expectedPreviousStatus = await previousStatusForVersion(input.expected_version);
      if (
        !existingHistory ||
        !isMatchingWorkspaceHistory(existingHistory, {
          workspaceUrn: urn,
          workspaceId: input.workspace_id,
          pointerVersion: desiredVersion,
          operation: 'transition',
          previousTargetUrn: baseCommitUrn,
          targetCommitUrn: baseCommitUrn,
          previousStatus: expectedPreviousStatus,
          status: input.status,
          promotionPath: resultPromotionPath,
          author: input.author,
          temporal,
        })
      ) {
        throw new TimeAwareRegistryError(
          'WORKSPACE_LIFECYCLE_CONFLICT',
          'WORKSPACE already advanced with different state.',
        );
      }
      await this.validateWorkspaceHistoryChainForReplay({
        workspaceUrn: urn,
        workspaceId: input.workspace_id,
        baseCommitUrn,
        currentVersion: desiredVersion,
        currentStatus: input.status,
        owner:
          typeof workspace.properties['owner'] === 'string'
            ? workspace.properties['owner']
            : undefined,
      });
      const settled = await this.reconcileWorkspaceHistory(urn, input.workspace_id);
      if (
        !settled ||
        pointerVersionOf(settled.properties) !== desiredVersion ||
        workspaceStatusOf(settled.properties) !== input.status
      ) {
        throw new TimeAwareRegistryError(
          'WORKSPACE_LIFECYCLE_CONFLICT',
          'WORKSPACE advanced concurrently with different state.',
        );
      }
      return {
        value: toSummary(settled),
        changed: false,
        pointer_version: desiredVersion,
        history_entry: toSummary(existingHistory),
      };
    }

    if (currentVersion !== input.expected_version) {
      throw new TimeAwareRegistryError(
        'WORKSPACE_LIFECYCLE_CONFLICT',
        `WORKSPACE version conflict: expected ${input.expected_version}, found ${currentVersion}.`,
      );
    }
    if (currentStatus !== 'active') {
      throw new TimeAwareRegistryError(
        'WORKSPACE_LIFECYCLE_CONFLICT',
        `WORKSPACE lifecycle is terminal (${currentStatus}).`,
      );
    }
    if (input.status === currentStatus) {
      throw new TimeAwareRegistryError(
        'WORKSPACE_LIFECYCLE_CONFLICT',
        `WORKSPACE is already ${currentStatus}.`,
      );
    }
    if (input.status === 'expired') {
      assertWorkspaceExpiryElapsed(workspace, evaluatedAt);
    }

    await this.ensureCurrentWorkspaceHistory({
      workspace,
      workspaceUrn: urn,
      workspaceId: input.workspace_id,
      baseCommitUrn,
      currentVersion,
      currentStatus,
    });

    let historyEntry: GraphNode | null = existingHistory;
    const expectedTransition = {
      workspaceUrn: urn,
      workspaceId: input.workspace_id,
      pointerVersion: desiredVersion,
      operation: 'transition' as const,
      previousTargetUrn: baseCommitUrn,
      targetCommitUrn: baseCommitUrn,
      previousStatus: currentStatus,
      status: input.status,
      promotionPath: resultPromotionPath,
      author: input.author,
      temporal,
    };
    if (historyEntry !== null) {
      if (!isMatchingWorkspaceHistory(historyEntry, expectedTransition)) {
        throw new TimeAwareRegistryError(
          'WORKSPACE_LIFECYCLE_CONFLICT',
          'WORKSPACE lifecycle history conflicts with an existing transition.',
        );
      }
    } else {
      const recordedAt = nowIso();
      const properties = {
        pointer_kind: 'WORKSPACE',
        pointer_urn: urn,
        pointer_name: input.workspace_id,
        pointer_version: desiredVersion,
        operation: 'transition',
        previous_target_urn: baseCommitUrn,
        target_commit_urn: baseCommitUrn,
        previous_status: currentStatus,
        status: input.status,
        promotion_path: resultPromotionPath ?? null,
        author: input.author,
        recorded_at: recordedAt,
        ...temporal,
      };
      const allocation = await this.deps.graph.insertNodeIfAbsent({
        urn: historyUrn,
        entity_type: 'POINTER_HISTORY',
        properties,
      });
      if (
        !allocation.created &&
        !isMatchingWorkspaceHistory(allocation.node, expectedTransition)
      ) {
        throw new TimeAwareRegistryError(
          'WORKSPACE_LIFECYCLE_CONFLICT',
          'WORKSPACE lifecycle history conflicts with an existing transition.',
        );
      }
      historyEntry = allocation.node;
    }
    if (historyEntry === null) {
      throw new TimeAwareRegistryError(
        'WORKSPACE_LIFECYCLE_FAILED',
        'WORKSPACE lifecycle history could not be materialized.',
      );
    }

    const nextProperties = workspaceTransitionProperties(
      workspace,
      input.promotion_path,
      historyEntry,
      desiredVersion,
      input.status,
    );
    const cas = await this.deps.graph.replaceNodeIfUnchanged(
      { urn, entity_type: 'WORKSPACE', properties: nextProperties },
      { entity_type: 'WORKSPACE', properties: workspace.properties },
    );
    if (!cas.updated) {
      const current = cas.node ?? (await this.deps.graph.getNode(urn));
      if (
        current &&
        current.entity_type === 'WORKSPACE' &&
        pointerVersionOf(current.properties) === desiredVersion &&
        workspaceStatusOf(current.properties) === input.status &&
        isMatchingWorkspaceHistory(historyEntry, expectedTransition)
      ) {
        const settled = await this.reconcileWorkspaceHistory(urn, input.workspace_id);
        if (
          settled &&
          pointerVersionOf(settled.properties) === desiredVersion &&
          workspaceStatusOf(settled.properties) === input.status
        ) {
          return {
            value: toSummary(settled),
            changed: false,
            pointer_version: desiredVersion,
            history_entry: toSummary(historyEntry),
          };
        }
      }
      throw new TimeAwareRegistryError(
        'WORKSPACE_LIFECYCLE_CONFLICT',
        'WORKSPACE changed concurrently while applying the lifecycle transition.',
      );
    }

    const settled = await this.reconcileWorkspaceHistory(urn, input.workspace_id);
    if (
      !settled ||
      pointerVersionOf(settled.properties) !== desiredVersion ||
      workspaceStatusOf(settled.properties) !== input.status
    ) {
      throw new TimeAwareRegistryError(
        'WORKSPACE_LIFECYCLE_CONFLICT',
        'WORKSPACE advanced concurrently with different state.',
      );
    }
    return {
      value: toSummary(settled),
      changed: true,
      pointer_version: desiredVersion,
      history_entry: toSummary(historyEntry),
    };
  }

  async expireDueWorkspaces(
    input: TimeAwareWorkspaceExpiryInput,
  ): Promise<TimeAwareWorkspaceExpiryResult> {
    if (typeof input.author !== 'string' || input.author.length === 0 || input.author.length > 200) {
      throw new TimeAwareRegistryError(
        'TIME_AWARE_TEMPORAL_INVALID',
        'author must be 1-200 characters.',
      );
    }
    const asOf = input.as_of ?? nowIso();
    if (typeof asOf !== 'string' || asOf.length === 0 || asOf.length > 100 || parseInstant(asOf) === null) {
      throw new TimeAwareRegistryError(
        'TIME_AWARE_TEMPORAL_INVALID',
        'as_of must be an ISO-like datetime of at most 100 characters.',
      );
    }
    const limit = input.limit ?? 50;
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 200) {
      throw new TimeAwareRegistryError(
        'TIME_AWARE_TEMPORAL_INVALID',
        'limit must be an integer from 1 to 200.',
      );
    }
    const asOfMs = parseInstant(asOf)!;
    const workspaces = await this.deps.graph.listNodesByType('WORKSPACE');
    const due: Array<{ node: GraphNode; expiresMs: number }> = [];
    for (const workspace of workspaces) {
      if (workspace.entity_type !== 'WORKSPACE') continue;
      if (workspaceStatusOf(workspace.properties) !== 'active') continue;
      const expiresMs = parseInstantProperty(workspace.properties['expires_at']);
      if (expiresMs === null || expiresMs > asOfMs) continue;
      due.push({ node: workspace, expiresMs });
    }
    due.sort(
      (left, right) =>
        left.expiresMs - right.expiresMs || left.node.urn.localeCompare(right.node.urn),
    );
    const selected = due.slice(0, limit);
    const expired: TimeAwareWorkspaceExpiryResult['expired'] = [];
    const skipped: TimeAwareWorkspaceExpiryResult['skipped'] = [];
    for (const { node } of selected) {
      const workspaceId = node.properties['workspace_id'];
      if (typeof workspaceId !== 'string' || workspaceId.length === 0) {
        skipped.push({
          workspace: toSummary(node),
          code: 'WORKSPACE_LIFECYCLE_CONFLICT',
          message: 'Workspace is missing its workspace_id.',
        });
        continue;
      }
      try {
        const transitioned = await this.transitionWorkspace({
          workspace_id: workspaceId,
          status: 'expired',
          author: input.author,
          expected_version: pointerVersionOf(node.properties),
          evaluated_at: asOf,
        });
        expired.push({
          workspace: transitioned.value,
          pointer_version: transitioned.pointer_version,
          changed: transitioned.changed,
          history_entry: transitioned.history_entry,
        });
      } catch (err) {
        if (
          err instanceof TimeAwareRegistryError &&
          (err.code === 'WORKSPACE_LIFECYCLE_CONFLICT' ||
            err.code === 'WORKSPACE_EXPIRY_CONFLICT' ||
            err.code === 'WORKSPACE_NOT_FOUND')
        ) {
          skipped.push({
            workspace: toSummary(node),
            code: err.code,
            message: err.message,
          });
          continue;
        }
        throw err;
      }
    }
    return {
      as_of: asOf,
      limit,
      scanned_count: workspaces.length,
      due_count: due.length,
      expired_count: expired.length,
      skipped_count: skipped.length,
      has_more: due.length > selected.length,
      expired,
      skipped,
    };
  }

  async createArtifactManifest(input: TimeAwareManifestInput): Promise<CreateResult<TimeAwareSummary>> {
    const urn = artifactManifestUrn(input.manifest_id);
    const preparedBlobs = input.artifact_blobs.map((blob) => {
      const bytes = decodeArtifactInput(blob.content, blob.encoding);
      return {
        blob,
        bytes,
        sha256: sha256Hex(bytes),
      };
    });
    const expected_blob_urns = preparedBlobs.map((item) => artifactBlobUrn(item.sha256));
    const existing = await this.deps.graph.getNode(urn);
    if (existing) {
      if (
        existing.entity_type === 'ARTIFACT_MANIFEST' &&
        existing.properties['manifest_id'] === input.manifest_id &&
        existing.properties['author'] === input.author &&
        (await this.matchesOutgoingTargets(urn, 'sg:containsBlob', expected_blob_urns))
      ) {
        return { value: toSummary(existing), created: false };
      }
      throw new TimeAwareRegistryError(
        'MANIFEST_CREATE_CONFLICT',
        'Artifact manifest already exists with different state.',
      );
    }

    const blobRecords = [];
    for (const item of preparedBlobs) {
      blobRecords.push(
        await this.deps.cas.put({
          bytes: item.bytes,
          ...(item.blob.media_type ? { media_type: item.blob.media_type } : {}),
          ...(item.blob.original_path ? { original_path: item.blob.original_path } : {}),
        }),
      );
    }

    await this.deps.graph.upsertNode({
      urn,
      entity_type: 'ARTIFACT_MANIFEST',
      properties: {
        manifest_id: input.manifest_id,
        author: input.author,
        created_at: nowIso(),
      },
    });

    for (const blobRecord of blobRecords) {
      const blobUrn = artifactBlobUrn(blobRecord.sha256);
      await this.deps.graph.upsertNode({
        urn: blobUrn,
        entity_type: 'ARTIFACT_BLOB',
        properties: {
          sha256: blobRecord.sha256,
          size_bytes: blobRecord.size_bytes,
          ...(blobRecord.media_type ? { media_type: blobRecord.media_type } : {}),
          ...(blobRecord.original_path ? { original_path: blobRecord.original_path } : {}),
        },
      });
      await this.deps.graph.upsertEdge({
        from_urn: urn,
        to_urn: blobUrn,
        predicate: 'sg:containsBlob',
        properties: {},
      });
    }

    return { value: requiredSummary(await this.deps.graph.getNode(urn), 'MANIFEST_CREATE_FAILED'), created: true };
  }

  async getArtifactManifest(input: { manifest_urn: string }): Promise<TimeAwareSummary | null> {
    return mapNode(await this.deps.graph.getNode(input.manifest_urn));
  }

  async getArtifactManifestDetails(
    input: { manifest_urn: string },
  ): Promise<TimeAwareArtifactManifestDetails | null> {
    const manifest = await this.deps.graph.getNode(input.manifest_urn);
    if (!manifest || manifest.entity_type !== 'ARTIFACT_MANIFEST') return null;
    const blobs = await this.resolveTypedTargets(
      manifest.urn,
      'sg:containsBlob',
      'ARTIFACT_BLOB',
    );
    const included_by_commits = await this.resolveSources(
      manifest.urn,
      'sg:includesManifest',
      'COMMIT',
    );
    return {
      manifest: toSummary(manifest),
      blobs,
      included_by_commits,
    };
  }

  async getArtifactManifestDiff(input: {
    manifest_urn: string;
    base_manifest_urn?: string;
  }): Promise<TimeAwareArtifactManifestDiff | null> {
    const manifest = await this.deps.graph.getNode(input.manifest_urn);
    if (!manifest || manifest.entity_type !== 'ARTIFACT_MANIFEST') return null;
    let baseNode: GraphNode | null = null;
    if (input.base_manifest_urn !== undefined) {
      const candidate = await this.deps.graph.getNode(input.base_manifest_urn);
      if (!candidate || candidate.entity_type !== 'ARTIFACT_MANIFEST') {
        throw new TimeAwareRegistryError(
          'ARTIFACT_MANIFEST_BASE_NOT_FOUND',
          `Base artifact manifest not found: ${input.base_manifest_urn}`,
        );
      }
      baseNode = candidate;
    }
    const targetBlobs = await this.resolveTypedTargets(
      manifest.urn,
      'sg:containsBlob',
      'ARTIFACT_BLOB',
    );
    const baseBlobs = baseNode
      ? await this.resolveTypedTargets(baseNode.urn, 'sg:containsBlob', 'ARTIFACT_BLOB')
      : [];
    return {
      manifest: toSummary(manifest),
      base_manifest: baseNode ? toSummary(baseNode) : null,
      blobs: summarizeBlobDelta(baseBlobs, targetBlobs),
    };
  }

  async listArtifactManifests(): Promise<{ manifests: TimeAwareSummary[] }> {
    return { manifests: await listType(this.deps.graph, 'ARTIFACT_MANIFEST') };
  }

  async createRetentionRoot(input: TimeAwareRetentionRootInput): Promise<CreateResult<TimeAwareSummary>> {
    const urn = retentionRootUrn(input.root_id);
    const existing = await this.deps.graph.getNode(urn);
    const commit_urns = input.commit_urns ?? [];
    const blob_urns = input.blob_urns ?? [];
    const props = {
      root_id: input.root_id,
      root_kind: input.root_kind,
      ...(input.description ? { description: input.description } : {}),
    };
    if (existing) {
      if (
        existing.entity_type === 'RETENTION_ROOT' &&
        sameProperties(existing.properties, props) &&
        (await this.matchesOutgoingTargets(urn, 'sg:keepsCommit', commit_urns)) &&
        (await this.matchesOutgoingTargets(urn, 'sg:keepsBlob', blob_urns))
      ) {
        return { value: toSummary(existing), created: false };
      }
      throw new TimeAwareRegistryError('RETENTION_ROOT_CREATE_CONFLICT', 'Retention root already exists with different state.');
    }

    for (const commit of commit_urns) {
      await this.requireExistingNode(
        commit,
        'COMMIT',
        'RETENTION_ROOT_COMMIT_NOT_FOUND',
        'Retained commit',
      );
    }
    for (const blob of blob_urns) {
      await this.requireExistingNode(
        blob,
        'ARTIFACT_BLOB',
        'RETENTION_ROOT_BLOB_NOT_FOUND',
        'Retained artifact blob',
      );
    }

    await this.deps.graph.upsertNode({
      urn,
      entity_type: 'RETENTION_ROOT',
      properties: props,
    });
    for (const commit of commit_urns) {
      await this.deps.graph.upsertEdge({
        from_urn: urn,
        to_urn: commit,
        predicate: 'sg:keepsCommit',
        properties: {},
      });
    }
    for (const blob of blob_urns) {
      await this.deps.graph.upsertEdge({
        from_urn: urn,
        to_urn: blob,
        predicate: 'sg:keepsBlob',
        properties: {},
      });
    }
    return { value: requiredSummary(await this.deps.graph.getNode(urn), 'RETENTION_ROOT_CREATE_FAILED'), created: true };
  }

  async getRetentionRoot(input: { retention_root_urn: string }): Promise<TimeAwareSummary | null> {
    return mapNode(await this.deps.graph.getNode(input.retention_root_urn));
  }

  async analyzeRetentionRoot(input: { retention_root_urn: string } & TimeAwareTemporalQuery): Promise<TimeAwareRetentionRootAnalysis | null> {
    const retention_root = await this.deps.graph.getNode(input.retention_root_urn);
    if (!retention_root) return null;

    const direct_commits = await this.resolveTargets(input.retention_root_urn, 'sg:keepsCommit', input);
    const direct_blobs = await this.resolveTargets(input.retention_root_urn, 'sg:keepsBlob');
    const reachable_commits = await this.collectReachableCommits(direct_commits.map((commit) => commit.urn), input);
    const reachable_manifests = await this.resolveCommitManifests(reachable_commits.map((commit) => commit.urn));
    const manifest_blobs = await this.resolveManifestBlobs(reachable_manifests.map((manifest) => manifest.urn));
    const commit_urns = reachable_commits.map((commit) => commit.urn);
    const reachable_blobs = dedupeSummaries([...direct_blobs, ...manifest_blobs]);

    return {
      retention_root: toSummary(retention_root),
      direct_commits,
      reachable_commits,
      reachable_manifests,
      direct_blobs,
      reachable_blobs,
      refs: await this.resolvePointerSet(commit_urns, 'REF', 'sg:pointsToCommit', input),
      tags: await this.resolvePointerSet(commit_urns, 'TAG', 'sg:pointsToCommit', input),
      workspaces: await this.resolvePointerSet(commit_urns, 'WORKSPACE', 'sg:basedOnCommit', input),
    };
  }

  async previewGcPlan(input: { retention_root_urn: string } & TimeAwareTemporalQuery): Promise<TimeAwareGcPlanPreview | null> {
    const selected = await this.analyzeRetentionRoot(input);
    if (!selected) return null;

    const all_roots = await listType(this.deps.graph, 'RETENTION_ROOT');
    const global_analyses = compact(
      await Promise.all(
        all_roots.map((root) =>
          this.analyzeRetentionRoot({
            retention_root_urn: root.urn,
            ...(input.valid_at ? { valid_at: input.valid_at } : {}),
            ...(input.transaction_as_of ? { transaction_as_of: input.transaction_as_of } : {}),
          }),
        ),
      ),
    );

    const global_protected_manifests = dedupeSummaries(global_analyses.flatMap((analysis) => analysis.reachable_manifests));
    const global_protected_blobs = dedupeSummaries(global_analyses.flatMap((analysis) => analysis.reachable_blobs));
    const all_manifests = await listType(this.deps.graph, 'ARTIFACT_MANIFEST');
    const all_blobs = await listType(this.deps.graph, 'ARTIFACT_BLOB');

    const commit_ancestor_origins = await this.collectProtectedCommitOrigins(selected.direct_commits.map((commit) => commit.urn), input);
    const manifest_commit_origins = await this.collectManifestCommitOrigins(selected.reachable_commits.map((commit) => commit.urn));
    const blob_manifest_origins = await this.collectBlobManifestOrigins(selected.reachable_manifests.map((manifest) => manifest.urn));
    const other_root_blockers = this.buildOtherRootBlockers(selected, global_analyses);

    return {
      retention_root: selected.retention_root,
      protected_commits: selected.reachable_commits.map((commit) =>
        toPlanItem(commit, this.commitProtectionReasons(commit, selected.direct_commits, commit_ancestor_origins, selected.retention_root.urn)),
      ),
      protected_manifests: selected.reachable_manifests.map((manifest) =>
        toPlanItem(manifest, this.manifestProtectionReasons(manifest, manifest_commit_origins)),
      ),
      protected_blobs: selected.reachable_blobs.map((blob) =>
        toPlanItem(blob, this.blobProtectionReasons(blob, selected.direct_blobs, blob_manifest_origins, selected.retention_root.urn)),
      ),
      candidate_manifests: all_manifests
        .filter((manifest) => !global_protected_manifests.some((protected_manifest) => protected_manifest.urn === manifest.urn))
        .map((manifest) => toPlanItem(manifest, [globalCandidateReason('manifest', manifest.urn)])),
      candidate_blobs: all_blobs
        .filter((blob) => !global_protected_blobs.some((protected_blob) => protected_blob.urn === blob.urn))
        .map((blob) => toPlanItem(blob, [globalCandidateReason('blob', blob.urn)])),
      blockers: dedupeBlockers([
        ...this.pointerBlockers('REF', selected.refs),
        ...this.pointerBlockers('TAG', selected.tags),
        ...this.pointerBlockers(
          'WORKSPACE',
          selected.workspaces.filter((workspace) => workspaceBlocksGc(workspace.properties)),
        ),
        ...other_root_blockers,
      ]),
    };
  }

  async listRetentionRoots(): Promise<{ retention_roots: TimeAwareSummary[] }> {
    return { retention_roots: await listType(this.deps.graph, 'RETENTION_ROOT') };
  }

  async createGcJob(input: TimeAwareGcJobInput): Promise<CreateResult<TimeAwareSummary>> {
    if (hasLoneSurrogate(input.job_id)) {
      throw new TimeAwareRegistryError(
        'GC_JOB_CREATE_CONFLICT',
        'GC job id must be well-formed Unicode.',
      );
    }
    if (
      input.grace_period_days !== undefined &&
      !isNonNegativeSafeInteger(input.grace_period_days)
    ) {
      throw new TimeAwareRegistryError(
        'GC_JOB_CREATE_CONFLICT',
        'grace_period_days must be a non-negative integer.',
      );
    }
    if (
      input.reclamation_approval_required !== undefined &&
      typeof input.reclamation_approval_required !== 'boolean'
    ) {
      throw new TimeAwareRegistryError(
        'GC_JOB_CREATE_CONFLICT',
        'reclamation_approval_required must be a boolean.',
      );
    }
    if (
      input.reclamation_approval_require_signatures !== undefined &&
      typeof input.reclamation_approval_require_signatures !== 'boolean'
    ) {
      throw new TimeAwareRegistryError(
        'GC_JOB_CREATE_CONFLICT',
        'reclamation_approval_require_signatures must be a boolean.',
      );
    }
    let approvalRequired = input.reclamation_approval_required;
    let approvalQuorum = input.reclamation_approval_quorum;
    let approvalRequireSignatures = input.reclamation_approval_require_signatures;
    let approvalAllowedKeyRefs: string[] | undefined;
    let approvalPolicySha256: string | undefined;
    const approvalPolicyId = input.reclamation_approval_policy_id;
    const approvalPolicyVersion = input.reclamation_approval_policy_version;
    if (approvalPolicyVersion !== undefined) {
      if (
        typeof approvalPolicyVersion !== 'string' ||
        approvalPolicyVersion.length === 0 ||
        approvalPolicyVersion.length > 200 ||
        hasLoneSurrogate(approvalPolicyVersion)
      ) {
        throw new TimeAwareRegistryError(
          'GC_JOB_CREATE_CONFLICT',
          'reclamation_approval_policy_version must be 1-200 well-formed characters.',
        );
      }
      if (approvalPolicyId !== undefined) {
        throw new TimeAwareRegistryError(
          'GC_JOB_CREATE_CONFLICT',
          'reclamation_approval_policy_version cannot be combined with reclamation_approval_policy_id.',
        );
      }
      if (approvalQuorum !== undefined) {
        throw new TimeAwareRegistryError(
          'GC_JOB_CREATE_CONFLICT',
          'reclamation_approval_policy_version cannot be combined with reclamation_approval_quorum.',
        );
      }
      if (approvalRequired === false) {
        throw new TimeAwareRegistryError(
          'GC_JOB_CREATE_CONFLICT',
          'reclamation_approval_policy_version cannot be combined with reclamation_approval_required=false.',
        );
      }
      const resolver = this.deps.reclamation_approval_policy_resolver;
      if (!resolver) {
        throw new TimeAwareRegistryError(
          'GC_JOB_CREATE_CONFLICT',
          'Policy-package reclamation approval rules are not configured.',
        );
      }
      const resolved = await resolver(approvalPolicyVersion);
      if (
        !resolved ||
        resolved.policy_version !== approvalPolicyVersion ||
        typeof resolved.policy_sha256 !== 'string' ||
        !SHA256_PATTERN.test(resolved.policy_sha256) ||
        typeof resolved.require_signed_approvals !== 'boolean'
      ) {
        throw new TimeAwareRegistryError(
          'GC_JOB_CREATE_CONFLICT',
          `Unknown or invalid reclamation approval policy package: ${approvalPolicyVersion}.`,
        );
      }
      let normalizedRule;
      try {
        normalizedRule = parseGcReclamationApprovalRule({
          quorum: resolved.quorum,
          require_signed_approvals: resolved.require_signed_approvals,
          ...(resolved.allowed_approver_key_refs !== undefined
            ? { allowed_approver_key_refs: resolved.allowed_approver_key_refs }
            : {}),
        });
      } catch {
        throw new TimeAwareRegistryError(
          'GC_JOB_CREATE_CONFLICT',
          `Invalid reclamation approval rule in policy package: ${approvalPolicyVersion}.`,
        );
      }
      if (input.reclamation_approval_require_signatures === false && normalizedRule.require_signed_approvals) {
        throw new TimeAwareRegistryError(
          'GC_JOB_CREATE_CONFLICT',
          'reclamation_approval_require_signatures=false conflicts with the policy package signature requirement.',
        );
      }
      approvalRequired = true;
      approvalQuorum = normalizedRule.quorum;
      approvalRequireSignatures =
        normalizedRule.require_signed_approvals ||
        input.reclamation_approval_require_signatures === true;
      approvalAllowedKeyRefs = normalizedRule.allowed_approver_key_refs;
      approvalPolicySha256 = resolved.policy_sha256;
    }
    if (approvalPolicyId !== undefined) {
      if (
        typeof approvalPolicyId !== 'string' ||
        !GC_RECLAMATION_APPROVAL_POLICY_ID_PATTERN.test(approvalPolicyId)
      ) {
        throw new TimeAwareRegistryError(
          'GC_JOB_CREATE_CONFLICT',
          'reclamation_approval_policy_id must be a valid policy id.',
        );
      }
      if (approvalQuorum !== undefined) {
        throw new TimeAwareRegistryError(
          'GC_JOB_CREATE_CONFLICT',
          'reclamation_approval_policy_id cannot be combined with reclamation_approval_quorum.',
        );
      }
      if (approvalRequired === false) {
        throw new TimeAwareRegistryError(
          'GC_JOB_CREATE_CONFLICT',
          'reclamation_approval_policy_id cannot be combined with reclamation_approval_required=false.',
        );
      }
      const policy = this.deps.reclamation_approval_policies?.[approvalPolicyId];
      if (!policy) {
        throw new TimeAwareRegistryError(
          'GC_JOB_CREATE_CONFLICT',
          `Unknown reclamation approval policy: ${approvalPolicyId}.`,
        );
      }
      approvalRequired = true;
      approvalQuorum = policy.quorum;
    }
    if (approvalQuorum !== undefined) {
      if (
        typeof approvalQuorum !== 'number' ||
        !Number.isSafeInteger(approvalQuorum) ||
        approvalQuorum < 1 ||
        approvalQuorum > MAX_GC_RECLAMATION_APPROVAL_QUORUM
      ) {
        throw new TimeAwareRegistryError(
          'GC_JOB_CREATE_CONFLICT',
          `reclamation_approval_quorum must be an integer from 1 to ${MAX_GC_RECLAMATION_APPROVAL_QUORUM}.`,
        );
      }
      if (approvalRequired !== true) {
        throw new TimeAwareRegistryError(
          'GC_JOB_CREATE_CONFLICT',
          'reclamation_approval_quorum requires reclamation_approval_required=true or a reclamation_approval_policy_id.',
        );
      }
    }
    if (approvalRequireSignatures === true && approvalRequired !== true) {
      throw new TimeAwareRegistryError(
        'GC_JOB_CREATE_CONFLICT',
        'reclamation_approval_require_signatures requires reclamation_approval_required=true or a reclamation approval policy.',
      );
    }
    const canonicalUrn = gcJobUrn(input.job_id);
    const existing = await this.findGcJobNodeById(input.job_id);
    const props = {
      job_id: input.job_id,
      author: input.author,
      status: 'planned',
      created_at: nowIso(),
      ...(input.grace_period_days !== undefined
        ? { grace_period_days: input.grace_period_days }
        : {}),
      ...(approvalRequired !== undefined
        ? { reclamation_approval_required: approvalRequired }
        : {}),
      ...(approvalQuorum !== undefined
        ? { reclamation_approval_quorum: approvalQuorum }
        : {}),
      ...(approvalPolicyId !== undefined
        ? { reclamation_approval_policy_id: approvalPolicyId }
        : {}),
      ...(approvalPolicyVersion !== undefined
        ? { reclamation_approval_policy_version: approvalPolicyVersion }
        : {}),
      ...(approvalPolicySha256 !== undefined
        ? { reclamation_approval_policy_sha256: approvalPolicySha256 }
        : {}),
      ...(approvalRequireSignatures === true
        ? { reclamation_approval_require_signatures: true }
        : {}),
      ...(approvalAllowedKeyRefs !== undefined
        ? { reclamation_approval_allowed_key_refs: approvalAllowedKeyRefs }
        : {}),
    };
    if (existing) {
      // Idempotency compares the caller-derived fields only; created_at is
      // stamped on first creation and must not participate.
      const { created_at: _existingCreatedAt, ...existingComparable } = existing.properties;
      const { created_at: _propsCreatedAt, ...propsComparable } = props;
      if (sameProperties(existingComparable, propsComparable)) {
        return { value: toSummary(stripGcJobInternalProperties(existing)), created: false };
      }
      throw new TimeAwareRegistryError('GC_JOB_CREATE_CONFLICT', 'GC job already exists with different state.');
    }

    let urn: string = canonicalUrn;
    const occupied = await this.deps.graph.getNode(urn);
    if (occupied) {
      const legacyUrn = `urn:sg:gc-job:${input.job_id}`;
      if (legacyUrn === urn || (await this.deps.graph.getNode(legacyUrn))) {
        throw new TimeAwareRegistryError(
          'GC_JOB_CREATE_CONFLICT',
          'GC job URN collides with an existing node.',
        );
      }
      urn = legacyUrn;
    }
    await this.deps.graph.upsertNode({
      urn,
      entity_type: 'GC_JOB',
      properties: props,
    });
    for (const rootUrn of input.retention_root_urns) {
      await this.deps.graph.upsertEdge({
        from_urn: urn,
        to_urn: rootUrn,
        predicate: 'sg:analyzesRetentionRoot',
        properties: {},
      });
    }
    return { value: requiredSummary(await this.deps.graph.getNode(urn), 'GC_JOB_CREATE_FAILED'), created: true };
  }

  async getGcJob(input: { gc_job_urn: string }): Promise<TimeAwareSummary | null> {
    const node = await this.findGcJobNodeByUrn(input.gc_job_urn);
    return node ? toSummary(stripGcJobInternalProperties(node)) : null;
  }

  async getGcJobDetails(input: { gc_job_urn: string }): Promise<TimeAwareGcJobDetails | null> {
    const gc_job = await this.findGcJobNodeByUrn(input.gc_job_urn);
    if (!gc_job || gc_job.entity_type !== 'GC_JOB') return null;
    const retention_roots = await this.resolveTypedTargets(
      gc_job.urn,
      'sg:analyzesRetentionRoot',
      'RETENTION_ROOT',
    );
    return {
      gc_job: toSummary(stripGcJobInternalProperties(gc_job)),
      retention_roots,
    };
  }

  async getGcJobExecutions(input: { gc_job_urn: string }): Promise<TimeAwareGcJobExecutions | null> {
    const gc_job = await this.findGcJobNodeByUrn(input.gc_job_urn);
    if (!gc_job || gc_job.entity_type !== 'GC_JOB') return null;
    const conflictCode = 'GC_JOB_EXECUTION_CONFLICT';
    const jobId = requireGcJobIdentity(gc_job, undefined, conflictCode);
    const rawVersion = gc_job.properties['execution_version'];
    if (rawVersion === undefined) {
      if (gc_job.properties['status'] === 'planned') {
        assertPlannedGcJobHasNoExecutionEvidence(gc_job.properties, conflictCode);
      } else if (isGcJobExecutionBearingStatus(gc_job.properties['status'])) {
        validateLegacyGcJobExecutionEvidence(gc_job.properties, conflictCode);
      } else {
        throw new TimeAwareRegistryError(
          conflictCode,
          `GC job has invalid status ${String(gc_job.properties['status'])}.`,
        );
      }
      return {
        gc_job: toSummary(stripGcJobInternalProperties(gc_job)),
        execution_version: 0,
        executions: [],
      };
    }
    if (!isValidGcJobExecutionVersion(rawVersion)) {
      throw new TimeAwareRegistryError(conflictCode, 'GC job execution version state is invalid.');
    }
    if (!isGcJobExecutionBearingStatus(gc_job.properties['status'])) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job execution history requires a completed job.',
      );
    }
    const committedVersion = rawVersion;
    const executions: TimeAwareSummary[] = [];
    let latestSnapshot: GcJobExecutionSnapshot | null = null;
    const pending = hasGcPendingExecutionSnapshot(gc_job.properties);
    for (let version = 1; version <= committedVersion; version += 1) {
      const urn = gcJobExecutionUrn(jobId, version);
      if (version === committedVersion && pending) {
        // A pending snapshot is authoritative for the committed latest version
        // until materialization finishes; ignore any stale uncommitted orphan.
        const snapshot = parseGcJobExecutionSnapshotProperties(
          gc_job.properties['pending_execution_snapshot'],
          { jobId, jobUrn: gc_job.urn, version },
        );
        if (!snapshot) {
          throw new TimeAwareRegistryError(
            conflictCode,
            `GC job execution version ${version} is invalid.`,
          );
        }
        latestSnapshot = snapshot;
        executions.push(
          toSummary({
            urn,
            entity_type: 'GC_JOB_EXECUTION',
            properties: snapshot,
          }),
        );
        continue;
      }
      const node = await this.deps.graph.getNode(urn);
      const snapshot = node
        ? parseGcJobExecutionSnapshot(node, { jobId, jobUrn: gc_job.urn, version })
        : null;
      if (!node || !snapshot) {
        throw new TimeAwareRegistryError(
          conflictCode,
          `GC job execution version ${version} is missing or invalid.`,
        );
      }
      latestSnapshot = snapshot;
      executions.push(toSummary(node));
    }
    if (
      !latestSnapshot ||
      !gcJobLatestStateMatchesSnapshot(gc_job.properties, latestSnapshot, committedVersion)
    ) {
      throw new TimeAwareRegistryError(
        conflictCode,
        `GC job latest execution state for version ${committedVersion} is inconsistent.`,
      );
    }
    return {
      gc_job: toSummary(stripGcJobInternalProperties(gc_job)),
      execution_version: committedVersion,
      executions,
    };
  }

  async getGcJobReclamationPreview(input: {
    gc_job_urn: string;
  }): Promise<TimeAwareGcJobReclamationPreview | null> {
    const gc_job = await this.findGcJobNodeByUrn(input.gc_job_urn);
    if (!gc_job || gc_job.entity_type !== 'GC_JOB') return null;
    return await this.computeGcJobReclamationPreview(gc_job, 'GC_JOB_RECLAMATION_CONFLICT');
  }

  async getGcJobReclamations(input: {
    gc_job_urn: string;
  }): Promise<TimeAwareGcJobReclamations | null> {
    const gc_job = await this.findGcJobNodeByUrn(input.gc_job_urn);
    if (!gc_job || gc_job.entity_type !== 'GC_JOB') return null;
    const conflictCode = 'GC_JOB_RECLAMATION_CONFLICT';
    const reclamationVersion = readGcJobReclamationVersion(gc_job.properties);
    if (reclamationVersion === null) {
      throw new TimeAwareRegistryError(conflictCode, 'GC job reclamation state is invalid.');
    }
    const validated = await this.validateGcJobReclamationChain(
      gc_job,
      reclamationVersion,
      conflictCode,
    );
    return {
      gc_job: toSummary(stripGcJobInternalProperties(gc_job)),
      reclamation_version: reclamationVersion,
      reclamations: validated ? validated.nodes.map((node) => toSummary(node)) : [],
    };
  }

  async getGcJobReclamationApprovals(input: {
    gc_job_urn: string;
  }): Promise<TimeAwareGcJobReclamationApprovals | null> {
    const gc_job = await this.findGcJobNodeByUrn(input.gc_job_urn);
    if (!gc_job || gc_job.entity_type !== 'GC_JOB') return null;
    const conflictCode = 'GC_JOB_RECLAMATION_CONFLICT';
    const approvalVersion = readGcJobReclamationApprovalVersion(gc_job.properties);
    if (approvalVersion === null) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation approval state is invalid.',
      );
    }
    const validated = await this.validateGcJobReclamationApprovalChain(
      gc_job,
      approvalVersion,
      conflictCode,
    );
    return {
      gc_job: toSummary(stripGcJobInternalProperties(gc_job)),
      approval_version: approvalVersion,
      approvals: validated ? validated.nodes.map((node) => toSummary(node)) : [],
    };
  }

  async submitGcJobReclamationApproval(
    input: TimeAwareGcJobReclamationApprovalInput,
  ): Promise<TimeAwareGcJobReclamationApprovalResult> {
    const conflictCode = 'GC_JOB_RECLAMATION_CONFLICT';
    if (
      typeof input.author !== 'string' ||
      input.author.length === 0 ||
      input.author.length > 200 ||
      hasLoneSurrogate(input.author)
    ) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'author must be between 1 and 200 well-formed characters.',
      );
    }
    if (input.decision !== 'approved' && input.decision !== 'rejected') {
      throw new TimeAwareRegistryError(
        conflictCode,
        "decision must be 'approved' or 'rejected'.",
      );
    }
    if (
      !Number.isSafeInteger(input.expected_execution_version) ||
      input.expected_execution_version < 0 ||
      input.expected_execution_version > MAX_GC_JOB_EXECUTION_VERSION
    ) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'expected_execution_version must be a non-negative integer below the execution version limit.',
      );
    }
    if (!SHA256_PATTERN.test(input.expected_plan_digest)) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'expected_plan_digest must be a lowercase SHA-256 digest.',
      );
    }
    if (
      input.note !== undefined &&
      (typeof input.note !== 'string' ||
        input.note.length === 0 ||
        input.note.length > 1000 ||
        hasLoneSurrogate(input.note))
    ) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'note must be between 1 and 1000 well-formed characters.',
      );
    }
    if (
      input.signature !== undefined &&
      !isValidGcApprovalSignatureInput(input.signature)
    ) {
      throw new TimeAwareRegistryError(
        'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID',
        'Approval signature must provide key_ref, algorithm, and signature, or a bounded keyless_bundle.',
      );
    }
    const initial = await this.findGcJobNodeById(input.job_id);
    if (!initial || initial.entity_type !== 'GC_JOB') {
      throw new TimeAwareRegistryError('GC_JOB_NOT_FOUND', `GC job not found: ${input.job_id}`);
    }
    const jobId = requireGcJobIdentity(initial, input.job_id, conflictCode);

    if (hasGcPendingReclamationApproval(initial.properties)) {
      const pending = parseGcPendingReclamationApproval(initial, conflictCode);
      if (!gcPendingReclamationApprovalMatchesInput(pending, input)) {
        throw new TimeAwareRegistryError(
          conflictCode,
          'GC job pending reclamation approval does not match this request.',
        );
      }
      return await this.executePendingGcJobReclamationApproval({
        jobUrn: initial.urn,
        jobId,
        pendingProperties: initial.properties,
        pending,
        conflictCode,
      });
    }

    if (initial.properties['status'] === 'reclaimed') {
      throw new TimeAwareRegistryError(
        'GC_JOB_RECLAIMED_CONFLICT',
        'GC job has already been reclaimed.',
      );
    }
    if (initial.properties['status'] === 'reclaiming') {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation is in progress.',
      );
    }
    if (initial.properties['status'] !== 'completed') {
      throw new TimeAwareRegistryError(
        conflictCode,
        `GC job must be completed before approval (status ${String(initial.properties['status'])}).`,
      );
    }
    const approvalConfig = readGcReclamationApprovalConfig(initial.properties, conflictCode);
    if (approvalConfig.mode === 'none') {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job does not require reclamation approval.',
      );
    }
    const jobAuthor = initial.properties['author'];
    if (
      typeof jobAuthor !== 'string' ||
      jobAuthor.length === 0 ||
      jobAuthor.length > 200 ||
      hasLoneSurrogate(jobAuthor)
    ) {
      throw new TimeAwareRegistryError(conflictCode, 'GC job author is invalid.');
    }
    if (input.author === jobAuthor) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'Approver must differ from the GC job author.',
      );
    }

    const preview = await this.computeGcJobReclamationPreview(initial, conflictCode);
    if (preview.execution_version !== input.expected_execution_version) {
      throw new TimeAwareRegistryError(
        conflictCode,
        `GC job execution version conflict: expected ${input.expected_execution_version}, found ${preview.execution_version}.`,
      );
    }
    if (preview.plan_digest !== input.expected_plan_digest) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation plan digest is stale; preview again before recording approval.',
      );
    }
    if (!preview.reclaimable) {
      throw new TimeAwareRegistryError(
        'GC_RECLAMATION_BLOCKED',
        `GC job reclamation approval requires an eligible plan: ${describeGcReclamationBlockReason(preview)}.`,
      );
    }

    const currentVersion = readGcJobReclamationApprovalVersion(initial.properties);
    if (currentVersion === null) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation approval state is invalid.',
      );
    }
    const validated = await this.validateGcJobReclamationApprovalChain(
      initial,
      currentVersion,
      conflictCode,
    );
    const priorRecord =
      approvalConfig.mode === 'quorum'
        ? [...(validated?.records ?? [])]
            .reverse()
            .find(
              (record) =>
                record.author === input.author &&
                record.execution_version === input.expected_execution_version &&
                record.plan_digest === input.expected_plan_digest,
            )
        : validated?.latestRecord;
    const priorNode = priorRecord
      ? (validated?.nodes.find(
          (node) => node.properties['approval_version'] === priorRecord.approval_version,
        ) ?? null)
      : null;
    if (
      priorRecord &&
      priorNode &&
      gcApprovalRecordMatchesDecision(priorRecord, input)
    ) {
      return {
        value: toSummary(stripGcJobInternalProperties(initial)),
        changed: false,
        approval_version: priorRecord.approval_version,
        approval_entry: toSummary(priorNode),
      };
    }
    if (currentVersion >= MAX_GC_JOB_RECLAMATION_APPROVAL_VERSION) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation approval version limit reached.',
      );
    }
    const approvalSignature = await this.prepareGcReclamationApprovalSignature(
      input,
      approvalConfig,
      validated?.records ?? [],
    );
    const recordedAt = nowIso();
    const pending: GcPendingReclamationApproval = {
      approval_version: currentVersion + 1,
      execution_version: input.expected_execution_version,
      plan_digest: input.expected_plan_digest,
      author: input.author,
      decision: input.decision,
      ...(input.note !== undefined ? { note: input.note } : {}),
      ...(approvalSignature ? { signature: approvalSignature } : {}),
      recorded_at: recordedAt,
    };
    const pendingProperties = {
      ...initial.properties,
      [GC_JOB_PENDING_RECLAMATION_APPROVAL_KEY]: pending,
    };
    const cas = await this.deps.graph.replaceNodeIfUnchanged(
      { urn: initial.urn, entity_type: 'GC_JOB', properties: pendingProperties },
      { entity_type: 'GC_JOB', properties: initial.properties },
    );
    if (!cas.updated) {
      const current = cas.node ?? (await this.deps.graph.getNode(initial.urn));
      if (
        current &&
        current.entity_type === 'GC_JOB' &&
        hasGcPendingReclamationApproval(current.properties)
      ) {
        const other = parseGcPendingReclamationApproval(current, conflictCode);
        if (gcPendingReclamationApprovalMatchesInput(other, input)) {
          return await this.executePendingGcJobReclamationApproval({
            jobUrn: initial.urn,
            jobId,
            pendingProperties: current.properties,
            pending: other,
            conflictCode,
          });
        }
      }
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job changed concurrently while claiming reclamation approval.',
      );
    }
    return await this.executePendingGcJobReclamationApproval({
      jobUrn: initial.urn,
      jobId,
      pendingProperties,
      pending,
      conflictCode,
    });
  }

  private async prepareGcReclamationApprovalSignature(
    input: TimeAwareGcJobReclamationApprovalInput,
    config: GcReclamationApprovalConfig,
    records: GcReclamationApprovalRecordSnapshot[],
  ): Promise<GcReclamationApprovalSignatureSnapshot | undefined> {
    if (!input.signature) {
      if (config.requireSignatures) {
        throw new TimeAwareRegistryError(
          'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_REQUIRED',
          'GC job reclamation approval requires signed approval evidence.',
        );
      }
      return undefined;
    }
    const signature = input.signature;
    const payload = gcReclamationApprovalSignaturePayload({
      job_id: input.job_id,
      author: input.author,
      decision: input.decision,
      expected_execution_version: input.expected_execution_version,
      expected_plan_digest: input.expected_plan_digest,
      ...(input.note !== undefined ? { note: input.note } : {}),
    });
    const payloadSha = sha256Hex(Buffer.from(payload, 'utf8'));
    let snapshot: GcReclamationApprovalSignatureSnapshot;
    if (isGcApprovalKeylessSignatureInput(signature)) {
      const bundleBytes = serializeGcApprovalKeylessBundle(signature.keyless_bundle);
      if (!bundleBytes) {
        throw new TimeAwareRegistryError(
          'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID',
          'Keyless approval signature bundle must be a bounded JSON object.',
        );
      }
      const bundle = JSON.parse(bundleBytes.toString('utf8')) as Record<string, unknown>;
      const outcome = verifyKeylessBundle({
        bundle,
        signed_bytes: Buffer.from(payload, 'utf8'),
        policy: this.deps.keyless ?? null,
        at: new Date(),
        require_valid_at: new Date(),
      });
      if (
        !outcome.verified ||
        !outcome.identity ||
        !outcome.issuer ||
        !isValidGcApprovalKeylessIdentity(outcome.identity) ||
        !isValidGcApprovalKeylessIssuer(outcome.issuer)
      ) {
        throw new TimeAwareRegistryError(
          'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID',
          `Keyless approval signature rejected: ${outcome.error ?? 'verification failed'}.`,
        );
      }
      if (
        config.allowedKeyRefs.length > 0 &&
        !config.allowedKeyRefs.includes(outcome.identity)
      ) {
        throw new TimeAwareRegistryError(
          'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID',
          'Approval signature key is not allowed by the reclamation approval policy.',
        );
      }
      const messageSignature =
        (bundle['messageSignature'] as Record<string, unknown> | undefined) ?? {};
      const signatureValue =
        typeof messageSignature['signature'] === 'string'
          ? `base64:${messageSignature['signature']}`
          : 'keyless';
      const algorithm = outcome.algorithm ?? 'keyless';
      if (
        !isValidGcApprovalKeylessAlgorithm(algorithm) ||
        !isValidGcApprovalKeylessSignatureValue(signatureValue)
      ) {
        throw new TimeAwareRegistryError(
          'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID',
          'Keyless approval signature metadata is out of bounds.',
        );
      }
      const bundleSha = sha256Hex(bundleBytes);
      let stored;
      try {
        stored = await this.deps.cas.put({
          bytes: bundleBytes,
          media_type: 'application/json',
          original_path: 'generated/gc-reclamation-approval/keyless-bundle.json',
        });
      } catch {
        throw new TimeAwareRegistryError(
          'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID',
          'Keyless approval signature bundle could not be stored.',
        );
      }
      if (stored.sha256 !== bundleSha) {
        throw new TimeAwareRegistryError(
          'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID',
          'Keyless approval signature bundle digest mismatch.',
        );
      }
      snapshot = {
        key_ref: outcome.identity,
        algorithm,
        signature: signatureValue,
        payload_sha256: payloadSha,
        keyless: {
          identity: outcome.identity,
          issuer: outcome.issuer,
          bundle_sha256: bundleSha,
        },
      };
    } else {
      if (
        config.allowedKeyRefs.length > 0 &&
        !config.allowedKeyRefs.includes(signature.key_ref)
      ) {
        throw new TimeAwareRegistryError(
          'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID',
          'Approval signature key is not allowed by the reclamation approval policy.',
        );
      }
      const resolver = this.deps.reclamation_approval_key_resolver;
      if (!resolver) {
        throw new TimeAwareRegistryError(
          'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID',
          'Trusted public-key resolution is unavailable for reclamation approval signatures.',
        );
      }
      let material;
      try {
        material = await resolver({
          key_ref: signature.key_ref,
          at: nowIso(),
          require_current: true,
        });
      } catch {
        material = null;
      }
      if (!material || material.algorithm !== signature.algorithm) {
        throw new TimeAwareRegistryError(
          'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID',
          'Approval signature key does not resolve to a currently trusted public key.',
        );
      }
      if (
        !verifyDetachedSignatureBytes({
          algorithm: signature.algorithm,
          public_key_pem: material.public_key_pem,
          message: payload,
          signature: signature.signature,
        })
      ) {
        throw new TimeAwareRegistryError(
          'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID',
          'Approval signature failed cryptographic verification over the canonical approval payload.',
        );
      }
      snapshot = {
        key_ref: signature.key_ref,
        algorithm: signature.algorithm,
        signature: signature.signature,
        payload_sha256: payloadSha,
      };
    }
    for (const record of records) {
      if (
        record.execution_version === input.expected_execution_version &&
        record.plan_digest === input.expected_plan_digest &&
        record.author !== input.author &&
        record.signature?.key_ref === snapshot.key_ref
      ) {
        throw new TimeAwareRegistryError(
          'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_CONFLICT',
          'Approval signature key is already bound to another approver for this reclamation plan.',
        );
      }
    }
    return snapshot;
  }

  async reclaimGcJob(input: TimeAwareGcJobReclamationInput): Promise<TimeAwareGcJobReclamationResult> {
    const conflictCode = 'GC_JOB_RECLAMATION_CONFLICT';
    if (
      typeof input.author !== 'string' ||
      input.author.length === 0 ||
      input.author.length > 200
    ) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'author must be between 1 and 200 characters.',
      );
    }
    if (
      !Number.isSafeInteger(input.expected_execution_version) ||
      input.expected_execution_version < 0 ||
      input.expected_execution_version > MAX_GC_JOB_EXECUTION_VERSION
    ) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'expected_execution_version must be a non-negative integer below the execution version limit.',
      );
    }
    if (!SHA256_PATTERN.test(input.expected_plan_digest)) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'expected_plan_digest must be a lowercase SHA-256 digest.',
      );
    }
    if (input.confirm_job_id !== input.job_id) {
      throw new TimeAwareRegistryError(
        'GC_RECLAMATION_CONFIRMATION_REQUIRED',
        'confirm_job_id must exactly match the GC job id.',
      );
    }
    const initial = await this.findGcJobNodeById(input.job_id);
    if (!initial || initial.entity_type !== 'GC_JOB') {
      throw new TimeAwareRegistryError('GC_JOB_NOT_FOUND', `GC job not found: ${input.job_id}`);
    }
    requireGcJobIdentity(initial, input.job_id, conflictCode);
    if (this.deps.additional_reclamation_graphs === undefined) {
      throw new TimeAwareRegistryError(
        'GC_RECLAMATION_BLOCKED',
        'GC job reclamation requires explicit graph composition configuration.',
      );
    }

    if (
      initial.properties['status'] === 'reclaiming' &&
      hasGcPendingReclamation(initial.properties)
    ) {
      const pending = parseGcPendingReclamation(initial, conflictCode);
      if (
        !pending ||
        pending.source_execution_version !== input.expected_execution_version
      ) {
        throw new TimeAwareRegistryError(
          conflictCode,
          'GC job pending reclamation does not match this request.',
        );
      }
      if (pending.plan_digest !== input.expected_plan_digest) {
        const freshPreview = await this.computeGcJobReclamationPreview(initial, conflictCode);
        if (freshPreview.plan_digest !== input.expected_plan_digest) {
          throw new TimeAwareRegistryError(
            conflictCode,
            'GC job pending reclamation does not match this request.',
          );
        }
      }
      return await this.executePendingGcJobReclamation({
        jobUrn: initial.urn,
        jobId: input.job_id,
        pendingProperties: initial.properties,
        pending,
        conflictCode,
      });
    }
    if (initial.properties['status'] === 'reclaimed') {
      const latest = await this.findLatestGcReclamationRecord(initial, input.job_id, conflictCode);
      if (
        latest &&
        latest.record.plan_digest === input.expected_plan_digest &&
        latest.record.source_execution_version === input.expected_execution_version &&
        latest.record.author === input.author &&
        latest.record.status === 'succeeded'
      ) {
        return {
          value: toSummary(stripGcJobInternalProperties(initial)),
          changed: false,
          reclamation_version: latest.record.reclamation_version,
          reclamation_entry: toSummary(latest.node),
        };
      }
      throw new TimeAwareRegistryError(
        'GC_JOB_RECLAIMED_CONFLICT',
        'GC job has already been reclaimed.',
      );
    }
    if (initial.properties['status'] !== 'completed') {
      throw new TimeAwareRegistryError(
        conflictCode,
        `GC job must be completed before reclaiming (status ${String(initial.properties['status'])}).`,
      );
    }
    const executionVersion = readGcJobCommittedExecutionVersion(initial.properties);
    if (executionVersion === null) {
      throw new TimeAwareRegistryError(conflictCode, 'GC job execution version state is invalid.');
    }
    if (executionVersion !== input.expected_execution_version) {
      throw new TimeAwareRegistryError(
        conflictCode,
        `GC job execution version conflict: expected ${input.expected_execution_version}, found ${executionVersion}.`,
      );
    }
    if (executionVersion > 0) {
      await this.validateGcJobExecutionChain(initial, executionVersion, conflictCode);
    } else {
      validateLegacyGcJobExecutionEvidence(initial.properties, conflictCode);
    }

    const preview = await this.computeGcJobReclamationPreview(initial, conflictCode);
    if (!preview.reclaimable) {
      const detail = !preview.grace_period_elapsed
        ? `grace period of ${preview.grace_period_days} day(s) has not elapsed`
        : preview.blockers.length > 0
          ? `GC plan has ${preview.blockers.length} blocker(s)`
          : `reclamation safety guard blocked ${preview.guard_blockers.length} candidate(s)`;
      throw new TimeAwareRegistryError(
        'GC_RECLAMATION_BLOCKED',
        `GC job cannot be reclaimed: ${detail}.`,
      );
    }
    if (preview.plan_digest !== input.expected_plan_digest) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation plan digest is stale; preview again before reclaiming.',
      );
    }
    if (preview.approval_required) {
      if (!preview.approval_satisfied) {
        let detail: string;
        if (preview.approval_mode === 'quorum') {
          detail = `reclamation approval quorum not met (${preview.approval_approvers.length}/${preview.approval_quorum} distinct approvers)`;
        } else {
          detail = !preview.approval
            ? 'reclamation approval is required but no approval decision has been recorded'
            : preview.approval.decision !== 'approved'
              ? 'reclamation approval was rejected'
              : preview.approval.execution_version !== preview.execution_version ||
                  preview.approval.plan_digest !== preview.plan_digest
                ? 'reclamation approval is stale; preview and approve again'
                : preview.approval_require_signatures &&
                    preview.approval.signature?.verified !== true
                  ? 'reclamation approval requires verified signature evidence'
                  : 'reclamation approver must differ from the GC job author';
        }
        throw new TimeAwareRegistryError(
          'GC_RECLAMATION_APPROVAL_REQUIRED',
          `GC job cannot be reclaimed: ${detail}.`,
        );
      }
      if (preview.approval_approvers.includes(input.author)) {
        throw new TimeAwareRegistryError(
          'GC_RECLAMATION_APPROVAL_REQUIRED',
          'GC job cannot be reclaimed: reclamation author must differ from the approver.',
        );
      }
    }
    const currentReclamationVersion = readGcJobReclamationVersion(initial.properties);
    if (currentReclamationVersion === null) {
      throw new TimeAwareRegistryError(conflictCode, 'GC job reclamation state is invalid.');
    }
    await this.validateGcJobReclamationChain(initial, currentReclamationVersion, conflictCode);
    if (currentReclamationVersion >= MAX_GC_JOB_RECLAMATION_VERSION) {
      throw new TimeAwareRegistryError(conflictCode, 'GC job reclamation version limit reached.');
    }
    const recordedAt = nowIso();
    const pending: GcPendingReclamation = {
      reclamation_version: currentReclamationVersion + 1,
      source_execution_version: executionVersion,
      plan_digest: preview.plan_digest,
      author: input.author,
      recorded_at: recordedAt,
      candidates: preview.candidate_blobs,
    };
    const pendingProperties = {
      ...initial.properties,
      status: 'reclaiming',
      pending_reclamation: pending,
    };
    const cas = await this.deps.graph.replaceNodeIfUnchanged(
      { urn: initial.urn, entity_type: 'GC_JOB', properties: pendingProperties },
      { entity_type: 'GC_JOB', properties: initial.properties },
    );
    if (!cas.updated) {
      const current = cas.node ?? (await this.deps.graph.getNode(initial.urn));
      if (current && current.entity_type === 'GC_JOB' && current.properties['status'] === 'reclaimed') {
        const latest = await this.findLatestGcReclamationRecord(current, input.job_id, conflictCode);
        if (
          latest &&
          latest.record.plan_digest === input.expected_plan_digest &&
          latest.record.source_execution_version === input.expected_execution_version &&
          latest.record.author === input.author &&
          latest.record.status === 'succeeded'
        ) {
          return {
            value: toSummary(stripGcJobInternalProperties(current)),
            changed: false,
            reclamation_version: latest.record.reclamation_version,
            reclamation_entry: toSummary(latest.node),
          };
        }
      }
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job changed concurrently while claiming reclamation.',
      );
    }
    return await this.executePendingGcJobReclamation({
      jobUrn: initial.urn,
      jobId: input.job_id,
      pendingProperties,
      pending,
      conflictCode,
    });
  }

  async executeGcJob(input: { job_id: string; author: string }): Promise<TimeAwareSummary> {
    const existing = await this.findGcJobNodeById(input.job_id);
    if (!existing || existing.entity_type !== 'GC_JOB') {
      throw new TimeAwareRegistryError('GC_JOB_NOT_FOUND', `GC job not found: ${input.job_id}`);
    }
    const conflictCode = 'GC_JOB_EXECUTE_CONFLICT';
    if (
      typeof input.author !== 'string' ||
      input.author.length === 0 ||
      input.author.length > 200
    ) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'author must be between 1 and 200 characters.',
      );
    }
    requireGcJobIdentity(existing, input.job_id, conflictCode);
    const urn = existing.urn;
    const status = existing.properties['status'];
    if (status === 'reclaimed') {
      throw new TimeAwareRegistryError(
        'GC_JOB_RECLAIMED_CONFLICT',
        'GC job has already been reclaimed.',
      );
    }
    if (status === 'reclaiming') {
      throw new TimeAwareRegistryError(
        'GC_JOB_RECLAMATION_CONFLICT',
        'GC job reclamation is in progress.',
      );
    }
    if (status === 'completed') {
      const settled = await this.settlePendingGcJobExecution(existing, conflictCode);
      const validated = await this.validateCompletedGcJobForExecution(settled, conflictCode);
      return toSummary(stripGcJobInternalProperties(validated));
    }
    if (status !== 'planned') {
      throw new TimeAwareRegistryError(
        conflictCode,
        `GC job cannot execute from status ${String(status)}.`,
      );
    }
    assertPlannedGcJobHasNoExecutionEvidence(existing.properties, conflictCode);

    // Non-destructive execution seam: each execution durably records an
    // immutable plan-only snapshot computed from the linked retention roots.
    // Artifact bytes are not deleted; physical reclamation remains follow-up.
    const rootEdges = await this.deps.graph.listEdgesFrom(urn, 'sg:analyzesRetentionRoot');
    const summary = await this.collectGcJobPlanSummary(rootEdges);
    const executionUrn = gcJobExecutionUrn(input.job_id, 1);
    const recordedAt = nowIso();
    const executionSnapshot: GcJobExecutionSnapshot = {
      job_id: input.job_id,
      job_urn: urn,
      execution_version: 1,
      operation: 'execute',
      execution_mode: 'plan_only',
      author: input.author,
      recorded_at: recordedAt,
      analyzed_root_count: summary.analyzedRootCount,
      candidate_blob_count: summary.candidateBlobCount,
      protected_blob_count: summary.protectedBlobCount,
      blocker_count: summary.blockerCount,
      root_summaries: summary.rootSummaries,
    };
    const pendingProperties = {
      ...existing.properties,
      status: 'completed',
      executed_at: recordedAt,
      executed_by: input.author,
      execution_mode: 'plan_only',
      analyzed_root_count: summary.analyzedRootCount,
      candidate_blob_count: summary.candidateBlobCount,
      protected_blob_count: summary.protectedBlobCount,
      blocker_count: summary.blockerCount,
      execution_version: 1,
      execution_count: 1,
      latest_execution_urn: executionUrn,
      pending_execution_snapshot: executionSnapshot,
    };
    const cas = await this.deps.graph.replaceNodeIfUnchanged(
      { urn, entity_type: 'GC_JOB', properties: pendingProperties },
      { entity_type: 'GC_JOB', properties: existing.properties },
    );
    if (!cas.updated) {
      const current = cas.node ?? (await this.deps.graph.getNode(urn));
      if (
        current &&
        current.entity_type === 'GC_JOB' &&
        current.properties['status'] === 'completed'
      ) {
        requireGcJobIdentity(current, input.job_id, conflictCode);
        const settled = await this.settlePendingGcJobExecution(current, conflictCode);
        const validated = await this.validateCompletedGcJobForExecution(settled, conflictCode);
        return toSummary(stripGcJobInternalProperties(validated));
      }
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job changed concurrently while recording plan execution.',
      );
    }
    const cleanedProperties = await this.finalizeCommittedGcJobExecution(
      urn,
      pendingProperties,
      executionUrn,
      executionSnapshot,
    );
    return toSummary({ urn, entity_type: 'GC_JOB', properties: cleanedProperties });
  }

  async replanGcJob(input: TimeAwareGcJobReplanInput): Promise<TimeAwareGcJobReplanResult> {
    const conflictCode = 'GC_JOB_REPLAN_CONFLICT';
    if (
      typeof input.author !== 'string' ||
      input.author.length === 0 ||
      input.author.length > 200
    ) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'author must be between 1 and 200 characters.',
      );
    }
    if (
      !Number.isSafeInteger(input.expected_version) ||
      input.expected_version < 0 ||
      input.expected_version >= MAX_GC_JOB_EXECUTION_VERSION
    ) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'expected_version must be a non-negative integer below the execution version limit.',
      );
    }
    const initial = await this.findGcJobNodeById(input.job_id);
    if (!initial || initial.entity_type !== 'GC_JOB') {
      throw new TimeAwareRegistryError('GC_JOB_NOT_FOUND', `GC job not found: ${input.job_id}`);
    }
    requireGcJobIdentity(initial, input.job_id, conflictCode);
    const urn = initial.urn;
    if (hasGcPendingReclamationApproval(initial.properties)) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation approval is pending.',
      );
    }
    if (initial.properties['status'] === 'reclaimed') {
      throw new TimeAwareRegistryError(
        'GC_JOB_RECLAIMED_CONFLICT',
        'GC job has already been reclaimed.',
      );
    }
    if (initial.properties['status'] === 'reclaiming') {
      throw new TimeAwareRegistryError(
        'GC_JOB_RECLAMATION_CONFLICT',
        'GC job reclamation is in progress.',
      );
    }
    if (initial.properties['status'] !== 'completed') {
      throw new TimeAwareRegistryError(
        conflictCode,
        `GC job must be completed before replanning (status ${String(initial.properties['status'])}).`,
      );
    }
    const existing = await this.settlePendingGcJobExecution(initial, conflictCode);
    requireGcJobIdentity(existing, input.job_id, conflictCode);
    if (existing.properties['status'] !== 'completed') {
      throw new TimeAwareRegistryError(
        conflictCode,
        `GC job must be completed before replanning (status ${String(existing.properties['status'])}).`,
      );
    }
    const currentVersion = readGcJobCommittedExecutionVersion(existing.properties);
    if (currentVersion === null) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job execution version state is invalid.',
      );
    }
    if (currentVersion === 0) {
      validateLegacyGcJobExecutionEvidence(existing.properties, conflictCode);
    }
    const desiredVersion = input.expected_version + 1;
    const executionUrn = gcJobExecutionUrn(input.job_id, desiredVersion);

    if (currentVersion === desiredVersion) {
      const validated = await this.validateGcJobExecutionChain(
        existing,
        currentVersion,
        conflictCode,
      );
      if (validated.snapshot.operation !== 'replan' || validated.snapshot.author !== input.author) {
        throw new TimeAwareRegistryError(
          conflictCode,
          'GC job already replanned with different state.',
        );
      }
      return {
        value: toSummary(stripGcJobInternalProperties(existing)),
        changed: false,
        execution_version: desiredVersion,
        execution_entry: toSummary(validated.node),
      };
    }
    if (currentVersion !== input.expected_version) {
      throw new TimeAwareRegistryError(
        conflictCode,
        `GC job execution version conflict: expected ${input.expected_version}, found ${currentVersion}.`,
      );
    }
    if (currentVersion > 0) {
      await this.validateGcJobExecutionChain(existing, currentVersion, conflictCode);
    }

    const rootEdges = await this.deps.graph.listEdgesFrom(urn, 'sg:analyzesRetentionRoot');
    const summary = await this.collectGcJobPlanSummary(rootEdges);
    const recordedAt = nowIso();
    const executionSnapshot: GcJobExecutionSnapshot = {
      job_id: input.job_id,
      job_urn: urn,
      execution_version: desiredVersion,
      operation: 'replan',
      execution_mode: 'plan_only',
      author: input.author,
      recorded_at: recordedAt,
      analyzed_root_count: summary.analyzedRootCount,
      candidate_blob_count: summary.candidateBlobCount,
      protected_blob_count: summary.protectedBlobCount,
      blocker_count: summary.blockerCount,
      root_summaries: summary.rootSummaries,
    };
    const pendingProperties = {
      ...existing.properties,
      status: 'completed',
      executed_at: recordedAt,
      executed_by: input.author,
      execution_mode: 'plan_only',
      analyzed_root_count: summary.analyzedRootCount,
      candidate_blob_count: summary.candidateBlobCount,
      protected_blob_count: summary.protectedBlobCount,
      blocker_count: summary.blockerCount,
      execution_version: desiredVersion,
      execution_count: desiredVersion,
      latest_execution_urn: executionUrn,
      pending_execution_snapshot: executionSnapshot,
    };
    const cas = await this.deps.graph.replaceNodeIfUnchanged(
      { urn, entity_type: 'GC_JOB', properties: pendingProperties },
      { entity_type: 'GC_JOB', properties: existing.properties },
    );
    if (!cas.updated) {
      const current = cas.node ?? (await this.deps.graph.getNode(urn));
      if (
        current &&
        current.entity_type === 'GC_JOB' &&
        current.properties['status'] === 'completed'
      ) {
        requireGcJobIdentity(current, input.job_id, conflictCode);
        const settled = await this.settlePendingGcJobExecution(current, conflictCode);
        requireGcJobIdentity(settled, input.job_id, conflictCode);
        if (
          settled.properties['status'] === 'completed' &&
          readGcJobCommittedExecutionVersion(settled.properties) === desiredVersion
        ) {
          const validated = await this.validateGcJobExecutionChain(
            settled,
            desiredVersion,
            conflictCode,
          );
          if (
            validated.snapshot.operation === 'replan' &&
            validated.snapshot.author === input.author
          ) {
            return {
              value: toSummary(stripGcJobInternalProperties(settled)),
              changed: false,
              execution_version: desiredVersion,
              execution_entry: toSummary(validated.node),
            };
          }
        }
      }
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job changed concurrently while recording replan execution.',
      );
    }
    const cleanedProperties = await this.finalizeCommittedGcJobExecution(
      urn,
      pendingProperties,
      executionUrn,
      executionSnapshot,
    );
    return {
      value: toSummary({ urn, entity_type: 'GC_JOB', properties: cleanedProperties }),
      changed: true,
      execution_version: desiredVersion,
      execution_entry: toSummary({
        urn: executionUrn,
        entity_type: 'GC_JOB_EXECUTION',
        properties: executionSnapshot,
      }),
    };
  }

  async listGcJobs(): Promise<{ gc_jobs: TimeAwareSummary[] }> {
    const jobs = await listType(this.deps.graph, 'GC_JOB');
    return { gc_jobs: jobs.map(stripGcJobInternalSummary) };
  }

  private async collectGcJobPlanSummary(
    rootEdges: Array<{ to_urn: string }>,
  ): Promise<{
    analyzedRootCount: number;
    candidateBlobCount: number;
    protectedBlobCount: number;
    blockerCount: number;
    rootSummaries: Array<{
      retention_root_urn: string;
      candidate_blob_count: number;
      protected_blob_count: number;
      blocker_count: number;
    }>;
  }> {
    const rootSummaries: Array<{
      retention_root_urn: string;
      candidate_blob_count: number;
      protected_blob_count: number;
      blocker_count: number;
    }> = [];
    let candidateBlobCount = 0;
    let protectedBlobCount = 0;
    let blockerCount = 0;
    for (const edge of rootEdges) {
      const plan = await this.previewGcPlan({ retention_root_urn: edge.to_urn });
      if (!plan) continue;
      const summary = {
        retention_root_urn: plan.retention_root.urn,
        candidate_blob_count: plan.candidate_blobs.length,
        protected_blob_count: plan.protected_blobs.length,
        blocker_count: plan.blockers.length,
      };
      rootSummaries.push(summary);
      candidateBlobCount += summary.candidate_blob_count;
      protectedBlobCount += summary.protected_blob_count;
      blockerCount += summary.blocker_count;
    }
    rootSummaries.sort((left, right) =>
      left.retention_root_urn < right.retention_root_urn
        ? -1
        : left.retention_root_urn > right.retention_root_urn
          ? 1
          : 0,
    );
    return {
      analyzedRootCount: rootSummaries.length,
      candidateBlobCount,
      protectedBlobCount,
      blockerCount,
      rootSummaries,
    };
  }

  private async materializeGcJobExecution(
    executionUrn: string,
    snapshot: GcJobExecutionSnapshot,
    jobUrn: string,
  ): Promise<void> {
    // The job CAS has already committed this execution version. Any existing
    // node at this canonical version URN is an uncommitted orphan from an
    // earlier failed attempt (or legacy pre-CAS allocation) and can be
    // replaced in place before the edge is linked.
    await this.deps.graph.upsertNode({
      urn: executionUrn,
      entity_type: 'GC_JOB_EXECUTION',
      properties: snapshot,
    });
    await this.ensureGcExecutionEdge(jobUrn, executionUrn);
  }

  private async finalizeCommittedGcJobExecution(
    jobUrn: string,
    pendingProperties: Record<string, unknown>,
    executionUrn: string,
    snapshot: GcJobExecutionSnapshot,
  ): Promise<Record<string, unknown>> {
    await this.materializeGcJobExecution(executionUrn, snapshot, jobUrn);
    const clearedProperties = omitPendingGcExecutionSnapshot(pendingProperties);
    await this.deps.graph.replaceNodeIfUnchanged(
      { urn: jobUrn, entity_type: 'GC_JOB', properties: clearedProperties },
      { entity_type: 'GC_JOB', properties: pendingProperties },
    );
    return clearedProperties;
  }

  private async settlePendingGcJobExecution(
    job: GraphNode,
    conflictCode: string,
  ): Promise<GraphNode> {
    let current = job;
    for (let attempt = 0; attempt < 8; attempt += 1) {
      if (!hasGcPendingExecutionSnapshot(current.properties)) return current;
      if (current.entity_type !== 'GC_JOB') {
        throw new TimeAwareRegistryError(conflictCode, 'GC job execution state is invalid.');
      }
      const jobId = requireGcJobIdentity(current, undefined, conflictCode);
      if (current.properties['status'] !== 'completed') {
        throw new TimeAwareRegistryError(
          conflictCode,
          'GC job pending execution state requires completed status.',
        );
      }
      const version = readGcJobCommittedExecutionVersion(current.properties);
      if (version === null || version < 1) {
        throw new TimeAwareRegistryError(
          conflictCode,
          'GC job pending execution version is invalid.',
        );
      }
      const snapshot = parseGcJobExecutionSnapshotProperties(
        current.properties['pending_execution_snapshot'],
        { jobId, jobUrn: current.urn, version },
      );
      if (!snapshot) {
        throw new TimeAwareRegistryError(
          conflictCode,
          `GC job pending execution version ${version} is invalid.`,
        );
      }
      if (!gcJobLatestStateMatchesSnapshot(current.properties, snapshot, version)) {
        throw new TimeAwareRegistryError(
          conflictCode,
          `GC job pending execution state for version ${version} is inconsistent.`,
        );
      }
      await this.materializeGcJobExecution(
        gcJobExecutionUrn(jobId, version),
        snapshot,
        current.urn,
      );
      const clearedProperties = omitPendingGcExecutionSnapshot(current.properties);
      const cas = await this.deps.graph.replaceNodeIfUnchanged(
        { urn: current.urn, entity_type: 'GC_JOB', properties: clearedProperties },
        { entity_type: 'GC_JOB', properties: current.properties },
      );
      if (cas.updated) {
        return { urn: current.urn, entity_type: 'GC_JOB', properties: clearedProperties };
      }
      const next = cas.node ?? (await this.deps.graph.getNode(current.urn));
      if (!next || next.entity_type !== 'GC_JOB') {
        throw new TimeAwareRegistryError(
          conflictCode,
          'GC job disappeared while settling execution materialization.',
        );
      }
      current = next;
    }
    throw new TimeAwareRegistryError(
      conflictCode,
      'GC job execution materialization did not settle.',
    );
  }

  private async validateCompletedGcJobForExecution(
    job: GraphNode,
    conflictCode: string,
  ): Promise<GraphNode> {
    requireGcJobIdentity(job, undefined, conflictCode);
    if (job.properties['status'] !== 'completed') {
      throw new TimeAwareRegistryError(conflictCode, 'GC job is not completed.');
    }
    const version = readGcJobCommittedExecutionVersion(job.properties);
    if (version === null) {
      throw new TimeAwareRegistryError(conflictCode, 'GC job execution version state is invalid.');
    }
    if (version === 0) {
      validateLegacyGcJobExecutionEvidence(job.properties, conflictCode);
      return job;
    }
    if (hasGcPendingExecutionSnapshot(job.properties)) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job execution materialization is still pending.',
      );
    }
    await this.validateGcJobExecutionChain(job, version, conflictCode);
    return job;
  }

  private async validateGcJobExecutionChain(
    job: GraphNode,
    throughVersion: number,
    conflictCode: string,
  ): Promise<{ node: GraphNode; snapshot: GcJobExecutionSnapshot }> {
    if (job.entity_type !== 'GC_JOB') {
      throw new TimeAwareRegistryError(conflictCode, 'GC job execution state is invalid.');
    }
    if (hasGcPendingExecutionSnapshot(job.properties)) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job execution materialization is still pending.',
      );
    }
    const jobId = requireGcJobIdentity(job, undefined, conflictCode);
    if (job.properties['status'] !== 'completed') {
      throw new TimeAwareRegistryError(conflictCode, 'GC job execution chain requires completed status.');
    }
    if (readGcJobCommittedExecutionVersion(job.properties) !== throughVersion) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job execution version state is invalid.',
      );
    }
    let latestNode: GraphNode | null = null;
    let latestSnapshot: GcJobExecutionSnapshot | null = null;
    for (let version = 1; version <= throughVersion; version += 1) {
      const urn = gcJobExecutionUrn(jobId, version);
      const node = await this.deps.graph.getNode(urn);
      const snapshot = node
        ? parseGcJobExecutionSnapshot(node, { jobId, jobUrn: job.urn, version })
        : null;
      if (!node || !snapshot) {
        throw new TimeAwareRegistryError(
          conflictCode,
          `GC job execution version ${version} is missing or invalid.`,
        );
      }
      latestNode = node;
      latestSnapshot = snapshot;
    }
    if (!latestNode || !latestSnapshot) {
      throw new TimeAwareRegistryError(conflictCode, 'GC job execution chain is missing.');
    }
    if (!gcJobLatestStateMatchesSnapshot(job.properties, latestSnapshot, throughVersion)) {
      throw new TimeAwareRegistryError(
        conflictCode,
        `GC job latest execution state for version ${throughVersion} is inconsistent.`,
      );
    }
    for (let version = 1; version <= throughVersion; version += 1) {
      await this.ensureGcExecutionEdge(job.urn, gcJobExecutionUrn(jobId, version));
    }
    return { node: latestNode, snapshot: latestSnapshot };
  }

  private async ensureGcExecutionEdge(jobUrn: string, executionUrn: string): Promise<void> {
    await this.deps.graph.upsertEdge({
      from_urn: jobUrn,
      to_urn: executionUrn,
      predicate: 'sg:hasGcExecution',
      properties: {},
    });
  }

  private reclamationGraphSources(): GraphStore | readonly GraphStore[] {
    const additional = this.deps.additional_reclamation_graphs ?? [];
    if (additional.length === 0) return this.deps.graph;
    return [this.deps.graph, ...additional];
  }

  private async computeGcJobReclamationPreview(
    job: GraphNode,
    conflictCode: string,
  ): Promise<TimeAwareGcJobReclamationPreview> {
    const jobId = requireGcJobIdentity(job, undefined, conflictCode);
    const executionVersion = readGcJobCommittedExecutionVersion(job.properties);
    if (executionVersion === null) {
      throw new TimeAwareRegistryError(conflictCode, 'GC job execution version state is invalid.');
    }
    const reclamationVersion = readGcJobReclamationVersion(job.properties);
    if (reclamationVersion === null) {
      throw new TimeAwareRegistryError(conflictCode, 'GC job reclamation state is invalid.');
    }
    if (job.properties['status'] === 'completed') {
      if (executionVersion > 0) {
        await this.validateGcJobExecutionChain(job, executionVersion, conflictCode);
      } else {
        validateLegacyGcJobExecutionEvidence(job.properties, conflictCode);
      }
    } else if (job.properties['status'] === 'planned') {
      if (job.properties['execution_version'] !== undefined) {
        throw new TimeAwareRegistryError(conflictCode, 'GC job planned state carries invalid execution state.');
      }
      assertPlannedGcJobHasNoExecutionEvidence(job.properties, conflictCode);
    } else if (
      job.properties['status'] !== 'reclaimed' &&
      job.properties['status'] !== 'reclaiming'
    ) {
      throw new TimeAwareRegistryError(
        conflictCode,
        `GC job has invalid status ${String(job.properties['status'])}.`,
      );
    }
    await this.validateGcJobReclamationChain(job, reclamationVersion, conflictCode);
    if (hasGcPendingReclamationApproval(job.properties)) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation approval is pending.',
      );
    }
    const approvalVersion = readGcJobReclamationApprovalVersion(job.properties);
    if (approvalVersion === null) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation approval state is invalid.',
      );
    }
    const approvalChain = await this.validateGcJobReclamationApprovalChain(
      job,
      approvalVersion,
      conflictCode,
    );
    const approvalConfig = readGcReclamationApprovalConfig(job.properties, conflictCode);
    if (approvalVersion > 0 && !approvalConfig.required) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation approval state is inconsistent with an unguarded job.',
      );
    }
    const graphCompositionConfigured = this.deps.additional_reclamation_graphs !== undefined;
    const rootEdges = await this.deps.graph.listEdgesFrom(job.urn, 'sg:analyzesRetentionRoot');
    const rootUrns = [...new Set(rootEdges.map((edge) => edge.to_urn))].sort();
    if (rootUrns.length === 0) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job has no linked retention roots to assess for reclamation.',
      );
    }
    const blockerMap = new Map<string, TimeAwareGcPlanBlocker>();
    const candidateMap = new Map<string, TimeAwareGcReclamationCandidate>();
    for (const rootUrn of rootUrns) {
      const plan = await this.previewGcPlan({ retention_root_urn: rootUrn });
      if (!plan) {
        throw new TimeAwareRegistryError(
          conflictCode,
          `GC job linked retention root is missing: ${rootUrn}`,
        );
      }
      for (const blocker of plan.blockers) {
        const key = `${blocker.blocker_kind}:${blocker.blocker.urn}`;
        if (!blockerMap.has(key)) blockerMap.set(key, blocker);
      }
      for (const item of plan.candidate_blobs) {
        const node = await this.deps.graph.getNode(item.object.urn);
        if (!node || node.entity_type !== 'ARTIFACT_BLOB') {
          throw new TimeAwareRegistryError(
            conflictCode,
            `GC candidate blob node is missing or invalid: ${item.object.urn}`,
          );
        }
        if (node.properties['reclaimed_at'] !== undefined) continue;
        const sha256 = node.properties['sha256'];
        if (typeof sha256 !== 'string' || !SHA256_PATTERN.test(sha256)) {
          throw new TimeAwareRegistryError(
            conflictCode,
            `GC candidate blob digest is invalid: ${node.urn}`,
          );
        }
        const sizeBytes = node.properties['size_bytes'];
        if (!isNonNegativeSafeInteger(sizeBytes)) {
          throw new TimeAwareRegistryError(
            conflictCode,
            `GC candidate blob size is invalid: ${node.urn}`,
          );
        }
        if (!candidateMap.has(node.urn)) {
          candidateMap.set(node.urn, {
            urn: node.urn,
            sha256,
            size_bytes: sizeBytes,
          });
        }
      }
    }
    const candidateBlobs = [...candidateMap.values()].sort((left, right) =>
      left.sha256.localeCompare(right.sha256) || left.urn.localeCompare(right.urn),
    );
    const blockers = [...blockerMap.values()].sort((left, right) =>
      `${left.blocker_kind}:${left.blocker.urn}`.localeCompare(
        `${right.blocker_kind}:${right.blocker.urn}`,
      ),
    );
    const guardBlockers: TimeAwareGcReclamationGuardBlocker[] = [];
    for (const candidate of candidateBlobs) {
      if (!graphCompositionConfigured) {
        guardBlockers.push({
          sha256: candidate.sha256,
          code: 'GRAPH_COMPOSITION_UNCONFIGURED',
          detail: 'Reclamation graph composition is not explicitly configured.',
        });
        continue;
      }
      const assessment = await assessCasReclamationSafety({
        graph: this.reclamationGraphSources(),
        cas: this.deps.cas,
        sha256: candidate.sha256,
      });
      for (const blocker of assessment.blockers) {
        guardBlockers.push({
          sha256: candidate.sha256,
          code: blocker.code,
          detail: describeCasReclamationBlocker(blocker),
        });
      }
    }
    guardBlockers.sort((left, right) =>
      `${left.sha256}:${left.code}:${left.detail}`.localeCompare(
        `${right.sha256}:${right.code}:${right.detail}`,
      ),
    );
    const rawGracePeriodDays = job.properties['grace_period_days'];
    if (rawGracePeriodDays !== undefined && !isNonNegativeSafeInteger(rawGracePeriodDays)) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job grace_period_days is invalid.',
      );
    }
    const gracePeriodDays = rawGracePeriodDays ?? 0;
    let gracePeriodElapsed = true;
    if (gracePeriodDays > 0) {
      const executedAt = job.properties['executed_at'];
      const executedAtMs =
        typeof executedAt === 'string' && isIsoTimestampString(executedAt)
          ? Date.parse(executedAt)
          : Number.NaN;
      gracePeriodElapsed =
        Number.isFinite(executedAtMs) &&
        Date.now() - executedAtMs >= gracePeriodDays * 86_400_000;
    }
    const planDigest = sha256Hex(
      Buffer.from(
        canonicalJsonString({
          job_id: jobId,
          job_urn: job.urn,
          execution_version: executionVersion,
          reclamation_version: reclamationVersion,
          retention_root_urns: rootUrns,
          candidate_blobs: candidateBlobs.map((candidate) => ({
            urn: candidate.urn,
            sha256: candidate.sha256,
            size_bytes: candidate.size_bytes,
          })),
          blockers: blockers.map((blocker) => ({
            blocker_kind: blocker.blocker_kind,
            blocker_urn: blocker.blocker.urn,
            reasons: blocker.reasons
              .map((reason) => ({
                code: reason.code,
                detail: reason.detail,
                related_urns: [...reason.related_urns].sort(),
              }))
              .sort((left, right) =>
                `${left.code}:${left.detail}:${left.related_urns.join(',')}`.localeCompare(
                  `${right.code}:${right.detail}:${right.related_urns.join(',')}`,
                ),
              ),
          })),
          guard_blockers: guardBlockers.map((blocker) => ({
            sha256: blocker.sha256,
            code: blocker.code,
            detail: blocker.detail,
          })),
        }),
        'utf8',
      ),
    );
    const candidateBytes = candidateBlobs.reduce(
      (total, candidate) => total + candidate.size_bytes,
      0,
    );
    const latestApprovalRecord = approvalChain?.latestRecord ?? null;
    const latestSignatureVerified = latestApprovalRecord?.signature
      ? await this.verifyGcReclamationApprovalRecordSignature(
          latestApprovalRecord,
          approvalConfig,
        )
      : false;
    const approval = latestApprovalRecord
      ? approvalSummaryFromRecord(latestApprovalRecord, latestSignatureVerified)
      : null;
    const jobAuthor = job.properties['author'];
    const jobAuthorValid =
      typeof jobAuthor === 'string' &&
      jobAuthor.length > 0 &&
      jobAuthor.length <= 200 &&
      !hasLoneSurrogate(jobAuthor);
    let approvalApprovers: string[] = [];
    if (approvalConfig.mode === 'latest') {
      if (
        approval !== null &&
        approval.decision === 'approved' &&
        approval.execution_version === executionVersion &&
        approval.plan_digest === planDigest &&
        jobAuthorValid &&
        approval.author !== jobAuthor &&
        (!approvalConfig.requireSignatures || latestSignatureVerified)
      ) {
        approvalApprovers = [approval.author];
      }
    } else if (approvalConfig.mode === 'quorum') {
      const perAuthor = new Map<string, GcReclamationApprovalRecordSnapshot>();
      for (const record of approvalChain?.records ?? []) {
        if (
          record.execution_version !== executionVersion ||
          record.plan_digest !== planDigest
        ) {
          continue;
        }
        perAuthor.set(record.author, record);
      }
      const candidates: Array<{ author: string; keyRef: string | null }> = [];
      for (const record of perAuthor.values()) {
        if (
          record.decision !== 'approved' ||
          !jobAuthorValid ||
          record.author === jobAuthor
        ) {
          continue;
        }
        if (approvalConfig.requireSignatures) {
          if (!record.signature) continue;
          if (!(await this.verifyGcReclamationApprovalRecordSignature(record, approvalConfig))) {
            continue;
          }
          candidates.push({ author: record.author, keyRef: record.signature.key_ref });
        } else {
          candidates.push({ author: record.author, keyRef: null });
        }
      }
      const keyCounts = new Map<string, number>();
      for (const candidate of candidates) {
        if (candidate.keyRef === null) continue;
        keyCounts.set(candidate.keyRef, (keyCounts.get(candidate.keyRef) ?? 0) + 1);
      }
      approvalApprovers = candidates
        .filter(
          (candidate) =>
            candidate.keyRef === null || keyCounts.get(candidate.keyRef) === 1,
        )
        .map((candidate) => candidate.author)
        .sort();
    }
    const approvalSatisfied =
      approvalConfig.mode === 'none' ||
      approvalApprovers.length >= approvalConfig.quorum;
    return {
      gc_job: toSummary(stripGcJobInternalProperties(job)),
      execution_version: executionVersion,
      reclamation_version: reclamationVersion,
      plan_digest: planDigest,
      reclaimable:
        graphCompositionConfigured &&
        job.properties['status'] === 'completed' &&
        blockers.length === 0 &&
        guardBlockers.length === 0 &&
        gracePeriodElapsed,
      approval_required: approvalConfig.required,
      approval_mode: approvalConfig.mode,
      approval_quorum: approvalConfig.quorum,
      approval_approvers: approvalApprovers,
      approval_policy_id: approvalConfig.policyId,
      approval_policy_version: approvalConfig.policyVersion,
      approval_policy_sha256: approvalConfig.policySha256,
      approval_require_signatures: approvalConfig.requireSignatures,
      approval_allowed_key_refs: approvalConfig.allowedKeyRefs,
      approval_satisfied: approvalSatisfied,
      approval,
      candidate_blobs: candidateBlobs,
      candidate_count: candidateBlobs.length,
      candidate_bytes: candidateBytes,
      blockers,
      guard_blockers: guardBlockers,
      grace_period_days: gracePeriodDays,
      grace_period_elapsed: gracePeriodElapsed,
    };
  }

  private async verifyGcReclamationApprovalRecordSignature(
    record: GcReclamationApprovalRecordSnapshot,
    config: GcReclamationApprovalConfig,
  ): Promise<boolean> {
    const signature = record.signature;
    if (!signature) return false;
    if (
      config.allowedKeyRefs.length > 0 &&
      !config.allowedKeyRefs.includes(signature.key_ref)
    ) {
      return false;
    }
    const payload = gcReclamationApprovalSignaturePayload({
      job_id: record.job_id,
      author: record.author,
      decision: record.decision,
      expected_execution_version: record.execution_version,
      expected_plan_digest: record.plan_digest,
      ...(record.note !== undefined ? { note: record.note } : {}),
    });
    const payloadSha = sha256Hex(Buffer.from(payload, 'utf8'));
    if (payloadSha !== signature.payload_sha256) return false;
    if (signature.keyless) {
      if (!this.deps.keyless) return false;
      const bundle = await this.readGcApprovalKeylessBundle(signature.keyless.bundle_sha256);
      if (!bundle) return false;
      const recordedAtMs = Date.parse(record.recorded_at);
      const validityAnchor = Number.isNaN(recordedAtMs)
        ? new Date()
        : new Date(recordedAtMs);
      const outcome = verifyKeylessBundle({
        bundle,
        signed_bytes: Buffer.from(payload, 'utf8'),
        policy: this.deps.keyless,
        at: validityAnchor,
      });
      return (
        outcome.verified &&
        outcome.identity === signature.keyless.identity &&
        outcome.issuer === signature.keyless.issuer &&
        signature.key_ref === signature.keyless.identity &&
        (outcome.algorithm ?? 'keyless') === signature.algorithm
      );
    }
    const resolver = this.deps.reclamation_approval_key_resolver;
    if (!resolver) return false;
    let material;
    try {
      material = await resolver({
        key_ref: signature.key_ref,
        at: record.recorded_at,
        require_current: false,
      });
    } catch {
      material = null;
    }
    if (!material || material.algorithm !== signature.algorithm) return false;
    return verifyDetachedSignatureBytes({
      algorithm: signature.algorithm,
      public_key_pem: material.public_key_pem,
      message: payload,
      signature: signature.signature,
    });
  }

  private async readGcApprovalKeylessBundle(bundleSha256: string): Promise<unknown | null> {
    if (!SHA256_PATTERN.test(bundleSha256)) return null;
    let artifact;
    try {
      artifact = await this.deps.cas.getBySha256(bundleSha256);
    } catch {
      return null;
    }
    if (
      !artifact ||
      !artifact.digest_verified ||
      artifact.computed_sha256 !== bundleSha256 ||
      artifact.bytes.length > MAX_GC_APPROVAL_KEYLESS_BUNDLE_BYTES
    ) {
      return null;
    }
    const bytes = Buffer.from(artifact.bytes);
    if (sha256Hex(bytes) !== bundleSha256) return null;
    try {
      const parsed = JSON.parse(bytes.toString('utf8')) as unknown;
      return isPlainRecord(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  private async validateGcJobReclamationChain(
    job: GraphNode,
    throughVersion: number,
    conflictCode: string,
  ): Promise<{ nodes: GraphNode[]; latestNode: GraphNode; latestRecord: GcReclamationRecordSnapshot } | null> {
    const jobId = requireGcJobIdentity(job, undefined, conflictCode);
    if (readGcJobReclamationVersion(job.properties) !== throughVersion) {
      throw new TimeAwareRegistryError(conflictCode, 'GC job reclamation state is invalid.');
    }
    const latestUrn = job.properties['latest_reclamation_urn'];
    const lastStatus = job.properties['last_reclamation_status'];
    const status = job.properties['status'];
    if (throughVersion === 0) {
      if (
        latestUrn !== undefined ||
        lastStatus !== undefined ||
        status === 'reclaimed'
      ) {
        throw new TimeAwareRegistryError(
          conflictCode,
          'GC job latest reclamation state is inconsistent.',
        );
      }
      return null;
    }
    const nodes: GraphNode[] = [];
    let latestNode: GraphNode | null = null;
    let latestRecord: GcReclamationRecordSnapshot | null = null;
    for (let version = 1; version <= throughVersion; version += 1) {
      const urn = gcJobReclamationUrn(jobId, version);
      const node = await this.deps.graph.getNode(urn);
      const record = node
        ? parseGcJobReclamationRecord(node, { jobId, jobUrn: job.urn, version })
        : null;
      if (!node || !record) {
        throw new TimeAwareRegistryError(
          conflictCode,
          `GC job reclamation version ${version} is missing or invalid.`,
        );
      }
      nodes.push(node);
      latestNode = node;
      latestRecord = record;
    }
    if (!latestNode || !latestRecord) {
      throw new TimeAwareRegistryError(conflictCode, 'GC job reclamation chain is missing.');
    }
    if (latestUrn !== gcJobReclamationUrn(jobId, throughVersion)) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job latest reclamation pointer is inconsistent.',
      );
    }
    if (lastStatus !== latestRecord.status) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job latest reclamation status is inconsistent.',
      );
    }
    if (status === 'reclaimed' && latestRecord.status !== 'succeeded') {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclaimed status requires a succeeded latest reclamation.',
      );
    }
    if (status === 'completed' && latestRecord.status === 'succeeded') {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job completed status conflicts with a succeeded reclamation.',
      );
    }
    if (
      status !== 'completed' &&
      status !== 'reclaimed' &&
      status !== 'reclaiming'
    ) {
      throw new TimeAwareRegistryError(
        conflictCode,
        `GC job status ${String(status)} cannot carry reclamation history.`,
      );
    }
    return { nodes, latestNode, latestRecord };
  }

  private async validateGcJobReclamationApprovalChain(
    job: GraphNode,
    throughVersion: number,
    conflictCode: string,
  ): Promise<{
    nodes: GraphNode[];
    records: GcReclamationApprovalRecordSnapshot[];
    latestNode: GraphNode;
    latestRecord: GcReclamationApprovalRecordSnapshot;
  } | null> {
    const jobId = requireGcJobIdentity(job, undefined, conflictCode);
    if (readGcJobReclamationApprovalVersion(job.properties) !== throughVersion) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation approval state is invalid.',
      );
    }
    const latestUrn = job.properties['latest_reclamation_approval_urn'];
    if (throughVersion === 0) {
      if (latestUrn !== undefined) {
        throw new TimeAwareRegistryError(
          conflictCode,
          'GC job latest reclamation approval pointer is inconsistent.',
        );
      }
      return null;
    }
    const nodes: GraphNode[] = [];
    const records: GcReclamationApprovalRecordSnapshot[] = [];
    let latestNode: GraphNode | null = null;
    let latestRecord: GcReclamationApprovalRecordSnapshot | null = null;
    for (let version = 1; version <= throughVersion; version += 1) {
      const urn = gcJobReclamationApprovalUrn(jobId, version);
      const node = await this.deps.graph.getNode(urn);
      const record = node
        ? parseGcJobReclamationApprovalRecord(node, { jobId, jobUrn: job.urn, version })
        : null;
      if (!node || !record) {
        throw new TimeAwareRegistryError(
          conflictCode,
          `GC job reclamation approval version ${version} is missing or invalid.`,
        );
      }
      nodes.push(node);
      records.push(record);
      latestNode = node;
      latestRecord = record;
    }
    if (!latestNode || !latestRecord) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation approval chain is missing.',
      );
    }
    if (latestUrn !== gcJobReclamationApprovalUrn(jobId, throughVersion)) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job latest reclamation approval pointer is inconsistent.',
      );
    }
    return { nodes, records, latestNode, latestRecord };
  }

  private async executePendingGcJobReclamationApproval(input: {
    jobUrn: string;
    jobId: string;
    pendingProperties: Record<string, unknown>;
    pending: GcPendingReclamationApproval;
    conflictCode: string;
  }): Promise<TimeAwareGcJobReclamationApprovalResult> {
    const { jobUrn, jobId, pendingProperties, pending, conflictCode } = input;
    const recordUrn = gcJobReclamationApprovalUrn(jobId, pending.approval_version);
    const recordProperties: GcReclamationApprovalRecordSnapshot = {
      job_id: jobId,
      job_urn: jobUrn,
      ...pending,
    };
    let recordNode = await this.deps.graph.getNode(recordUrn);
    let record = recordNode
      ? parseGcJobReclamationApprovalRecord(recordNode, {
          jobId,
          jobUrn,
          version: pending.approval_version,
        })
      : null;
    if (recordNode) {
      if (!record || !gcApprovalRecordMatchesPending(record, pending)) {
        throw new TimeAwareRegistryError(
          conflictCode,
          `GC job reclamation approval version ${pending.approval_version} conflicts with the pending claim.`,
        );
      }
    } else {
      const allocation = await this.deps.graph.insertNodeIfAbsent({
        urn: recordUrn,
        entity_type: 'GC_JOB_RECLAMATION_APPROVAL',
        properties: recordProperties,
      });
      if (allocation.created) {
        recordNode = allocation.node;
        record = recordProperties;
      } else {
        recordNode = allocation.node ?? (await this.deps.graph.getNode(recordUrn));
        record = recordNode
          ? parseGcJobReclamationApprovalRecord(recordNode, {
              jobId,
              jobUrn,
              version: pending.approval_version,
            })
          : null;
        if (!record || !recordNode || !gcApprovalRecordMatchesPending(record, pending)) {
          throw new TimeAwareRegistryError(
            conflictCode,
            `GC job reclamation approval version ${pending.approval_version} conflicts with an existing record.`,
          );
        }
      }
    }
    if (!record || !recordNode) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation approval record is missing.',
      );
    }
    const finalProperties = {
      ...omitGcJobInternalProperties(pendingProperties),
      reclamation_approval_version: pending.approval_version,
      latest_reclamation_approval_urn: recordUrn,
    };
    const cas = await this.deps.graph.replaceNodeIfUnchanged(
      { urn: jobUrn, entity_type: 'GC_JOB', properties: finalProperties },
      { entity_type: 'GC_JOB', properties: pendingProperties },
    );
    if (cas.updated) {
      return {
        value: toSummary({ urn: jobUrn, entity_type: 'GC_JOB', properties: finalProperties }),
        changed: true,
        approval_version: pending.approval_version,
        approval_entry: toSummary({
          urn: recordUrn,
          entity_type: 'GC_JOB_RECLAMATION_APPROVAL',
          properties: record,
        }),
      };
    }
    const current = cas.node ?? (await this.deps.graph.getNode(jobUrn));
    if (
      current &&
      current.entity_type === 'GC_JOB' &&
      !hasGcPendingReclamationApproval(current.properties) &&
      readGcJobReclamationApprovalVersion(current.properties) === pending.approval_version &&
      current.properties['latest_reclamation_approval_urn'] === recordUrn
    ) {
      return {
        value: toSummary(stripGcJobInternalProperties(current)),
        changed: false,
        approval_version: pending.approval_version,
        approval_entry: toSummary({
          urn: recordUrn,
          entity_type: 'GC_JOB_RECLAMATION_APPROVAL',
          properties: record,
        }),
      };
    }
    throw new TimeAwareRegistryError(
      conflictCode,
      'GC job changed concurrently while finalizing reclamation approval.',
    );
  }

  private async findLatestGcReclamationRecord(
    job: GraphNode,
    jobId: string,
    conflictCode: string,
  ): Promise<{ node: GraphNode; record: GcReclamationRecordSnapshot } | null> {
    const version = readGcJobReclamationVersion(job.properties);
    if (version === null) {
      throw new TimeAwareRegistryError(conflictCode, 'GC job reclamation state is invalid.');
    }
    if (version === 0) return null;
    const urn = gcJobReclamationUrn(jobId, version);
    const node = await this.deps.graph.getNode(urn);
    const record = node
      ? parseGcJobReclamationRecord(node, { jobId, jobUrn: job.urn, version })
      : null;
    if (!node || !record) {
      throw new TimeAwareRegistryError(
        conflictCode,
        `GC job reclamation version ${version} is missing or invalid.`,
      );
    }
    return { node, record };
  }

  private async markGcBlobReclaimed(
    blobUrn: string,
    sha256: string,
    reclamationUrn: string,
    author: string,
    recordedAt: string,
  ): Promise<boolean> {
    const node = await this.deps.graph.getNode(blobUrn);
    if (!node || node.entity_type !== 'ARTIFACT_BLOB' || node.properties['sha256'] !== sha256) {
      return false;
    }
    if (node.properties['reclaimed_at'] !== undefined) return true;
    const updatedProperties = {
      ...node.properties,
      reclaimed_at: recordedAt,
      reclaimed_by: author,
      reclamation_urn: reclamationUrn,
    };
    const cas = await this.deps.graph.replaceNodeIfUnchanged(
      { urn: blobUrn, entity_type: 'ARTIFACT_BLOB', properties: updatedProperties },
      { entity_type: 'ARTIFACT_BLOB', properties: node.properties },
    );
    if (cas.updated) return true;
    const current = await this.deps.graph.getNode(blobUrn);
    if (
      !current ||
      current.entity_type !== 'ARTIFACT_BLOB' ||
      current.properties['sha256'] !== sha256
    ) {
      return false;
    }
    if (current.properties['reclaimed_at'] !== undefined) return true;
    const retry = await this.deps.graph.replaceNodeIfUnchanged(
      {
        urn: blobUrn,
        entity_type: 'ARTIFACT_BLOB',
        properties: {
          ...current.properties,
          reclaimed_at: recordedAt,
          reclaimed_by: author,
          reclamation_urn: reclamationUrn,
        },
      },
      { entity_type: 'ARTIFACT_BLOB', properties: current.properties },
    );
    return retry.updated;
  }

  private async executePendingGcJobReclamation(input: {
    jobUrn: string;
    jobId: string;
    pendingProperties: Record<string, unknown>;
    pending: GcPendingReclamation;
    conflictCode: string;
  }): Promise<TimeAwareGcJobReclamationResult> {
    const { jobUrn, jobId, pendingProperties, pending, conflictCode } = input;
    const recordUrn = gcJobReclamationUrn(jobId, pending.reclamation_version);
    let recordNode = await this.deps.graph.getNode(recordUrn);
    let record: GcReclamationRecordSnapshot | null = null;
    if (recordNode) {
      record = parseGcJobReclamationRecord(recordNode, {
        jobId,
        jobUrn,
        version: pending.reclamation_version,
      });
      if (
        !record ||
        record.plan_digest !== pending.plan_digest ||
        record.source_execution_version !== pending.source_execution_version ||
        record.author !== pending.author ||
        record.recorded_at !== pending.recorded_at ||
        canonicalJsonString(record.candidates) !== canonicalJsonString(pending.candidates)
      ) {
        throw new TimeAwareRegistryError(
          conflictCode,
          `GC job reclamation version ${pending.reclamation_version} conflicts with the pending claim.`,
        );
      }
    } else {
      const results: GcReclamationResultEntry[] = [];
      for (const candidate of pending.candidates) {
        let outcome: GcReclamationOutcome;
        let detail: string | undefined;
        try {
          const attempt = await deleteCasObjectIfSafe({
            graph: this.reclamationGraphSources(),
            cas: this.deps.cas,
            sha256: candidate.sha256,
            ...(this.deps.reclamation_write_gate
              ? { write_gate: this.deps.reclamation_write_gate }
              : {}),
          });
          if (attempt.deleted) {
            outcome = 'deleted';
          } else if (attempt.status === 'not_found') {
            outcome = 'not_found';
          } else if (attempt.status === 'locked') {
            outcome = 'locked';
            detail =
              attempt.blockers
                .map((blocker) => describeCasReclamationBlocker(blocker))
                .join('; ') || 'Object deletion is locked.';
          } else if (attempt.status === 'unsupported') {
            outcome = 'unsupported';
            detail =
              attempt.blockers
                .map((blocker) => describeCasReclamationBlocker(blocker))
                .join('; ') || 'CAS store does not support deletion.';
          } else {
            outcome = 'failed';
            detail =
              attempt.blockers
                .map((blocker) => describeCasReclamationBlocker(blocker))
                .join('; ') || 'CAS deletion was blocked.';
          }
        } catch (err) {
          outcome = 'failed';
          detail = err instanceof Error ? err.message : String(err);
        }
        if (outcome === 'deleted' || outcome === 'not_found') {
          const tombstoned = await this.markGcBlobReclaimed(
            candidate.urn,
            candidate.sha256,
            recordUrn,
            pending.author,
            pending.recorded_at,
          );
          if (!tombstoned) {
            outcome = 'failed';
            detail = 'Failed to persist reclaimed blob tombstone metadata.';
          }
        }
        const result: GcReclamationResultEntry = {
          urn: candidate.urn,
          sha256: candidate.sha256,
          size_bytes: candidate.size_bytes,
          outcome,
          ...(detail ? { detail } : {}),
        };
        results.push(result);
      }
      const deletedCount = results.filter((entry) => entry.outcome === 'deleted').length;
      const notFoundCount = results.filter((entry) => entry.outcome === 'not_found').length;
      const failedCount = results.length - deletedCount - notFoundCount;
      const reclaimedBytes = results
        .filter((entry) => entry.outcome === 'deleted')
        .reduce((total, entry) => total + entry.size_bytes, 0);
      const status: GcReclamationRecordSnapshot['status'] =
        failedCount === 0
          ? 'succeeded'
          : deletedCount + notFoundCount > 0
            ? 'partial'
            : 'failed';
      const recordProperties: GcReclamationRecordSnapshot = {
        job_id: jobId,
        job_urn: jobUrn,
        reclamation_version: pending.reclamation_version,
        source_execution_version: pending.source_execution_version,
        plan_digest: pending.plan_digest,
        author: pending.author,
        recorded_at: pending.recorded_at,
        status,
        candidate_count: pending.candidates.length,
        deleted_count: deletedCount,
        not_found_count: notFoundCount,
        failed_count: failedCount,
        reclaimed_bytes: reclaimedBytes,
        candidates: pending.candidates,
        results,
      };
      const allocation = await this.deps.graph.insertNodeIfAbsent({
        urn: recordUrn,
        entity_type: 'GC_JOB_RECLAMATION',
        properties: recordProperties,
      });
      if (allocation.created) {
        recordNode = allocation.node;
        record = recordProperties;
      } else {
        recordNode = allocation.node ?? (await this.deps.graph.getNode(recordUrn));
        record = recordNode
          ? parseGcJobReclamationRecord(recordNode, {
              jobId,
              jobUrn,
              version: pending.reclamation_version,
            })
          : null;
        if (
          !record ||
          !recordNode ||
          record.plan_digest !== pending.plan_digest ||
          record.source_execution_version !== pending.source_execution_version
        ) {
          throw new TimeAwareRegistryError(
            conflictCode,
            `GC job reclamation version ${pending.reclamation_version} conflicts with an existing record.`,
          );
        }
      }
    }
    if (!record || !recordNode) {
      throw new TimeAwareRegistryError(conflictCode, 'GC job reclamation record is missing.');
    }

    const clearedProperties = omitGcJobInternalProperties(pendingProperties);
    const succeeded = record.status === 'succeeded';
    const finalProperties = {
      ...clearedProperties,
      status: succeeded ? 'reclaimed' : 'completed',
      reclamation_version: record.reclamation_version,
      latest_reclamation_urn: recordUrn,
      last_reclamation_status: record.status,
      ...(succeeded
        ? { reclaimed_at: record.recorded_at, reclaimed_by: record.author }
        : {}),
    };
    const cas = await this.deps.graph.replaceNodeIfUnchanged(
      { urn: jobUrn, entity_type: 'GC_JOB', properties: finalProperties },
      { entity_type: 'GC_JOB', properties: pendingProperties },
    );
    if (cas.updated) {
      return {
        value: toSummary({ urn: jobUrn, entity_type: 'GC_JOB', properties: finalProperties }),
        changed: true,
        reclamation_version: record.reclamation_version,
        reclamation_entry: toSummary({
          urn: recordUrn,
          entity_type: 'GC_JOB_RECLAMATION',
          properties: record,
        }),
      };
    }
    const current = cas.node ?? (await this.deps.graph.getNode(jobUrn));
    if (
      current &&
      current.entity_type === 'GC_JOB' &&
      !hasGcPendingReclamation(current.properties) &&
      readGcJobReclamationVersion(current.properties) === record.reclamation_version &&
      current.properties['latest_reclamation_urn'] === recordUrn
    ) {
      return {
        value: toSummary(stripGcJobInternalProperties(current)),
        changed: false,
        reclamation_version: record.reclamation_version,
        reclamation_entry: toSummary({
          urn: recordUrn,
          entity_type: 'GC_JOB_RECLAMATION',
          properties: record,
        }),
      };
    }
    throw new TimeAwareRegistryError(
      conflictCode,
      'GC job changed concurrently while finalizing reclamation.',
    );
  }

  private async ensureWorkspaceHistoryNode(input: {
    workspaceUrn: string;
    workspaceId: string;
    pointerVersion: number;
    operation: 'create' | 'baseline' | 'transition';
    previousTargetUrn: string | null;
    targetCommitUrn: string;
    previousStatus: TimeAwareWorkspaceStatus | null;
    status: TimeAwareWorkspaceStatus;
    promotionPath?: string | undefined;
    author: string;
    recordedAt: string;
    temporal: Record<string, string>;
    conflictCode: string;
  }): Promise<TimeAwareSummary> {
    const urn = pointerHistoryUrn('workspace', input.workspaceId, input.pointerVersion);
    const properties = {
      pointer_kind: 'WORKSPACE',
      pointer_urn: input.workspaceUrn,
      pointer_name: input.workspaceId,
      pointer_version: input.pointerVersion,
      operation: input.operation,
      previous_target_urn: input.previousTargetUrn,
      target_commit_urn: input.targetCommitUrn,
      previous_status: input.previousStatus,
      status: input.status,
      promotion_path: input.promotionPath ?? null,
      author: input.author,
      recorded_at: input.recordedAt,
      ...input.temporal,
    };
    const expected = {
      workspaceUrn: input.workspaceUrn,
      workspaceId: input.workspaceId,
      pointerVersion: input.pointerVersion,
      operation: input.operation,
      previousTargetUrn: input.previousTargetUrn,
      targetCommitUrn: input.targetCommitUrn,
      previousStatus: input.previousStatus,
      status: input.status,
      promotionPath: input.promotionPath,
      author: input.author,
      temporal: input.temporal,
    };
    const existing = await this.deps.graph.getNode(urn);
    if (existing) {
      if (!isMatchingWorkspaceHistory(existing, expected)) {
        throw new TimeAwareRegistryError(
          input.conflictCode,
          `WORKSPACE history version ${input.pointerVersion} already exists with different state.`,
        );
      }
      await this.deps.graph.upsertEdge({
        from_urn: input.workspaceUrn,
        to_urn: urn,
        predicate: 'sg:hasPointerHistory',
        properties: {},
      });
      return toSummary(existing);
    }
    const allocation = await this.deps.graph.insertNodeIfAbsent({
      urn,
      entity_type: 'POINTER_HISTORY',
      properties,
    });
    if (!allocation.created && !isMatchingWorkspaceHistory(allocation.node, expected)) {
      throw new TimeAwareRegistryError(
        input.conflictCode,
        `WORKSPACE history version ${input.pointerVersion} already exists with different state.`,
      );
    }
    await this.deps.graph.upsertEdge({
      from_urn: input.workspaceUrn,
      to_urn: urn,
      predicate: 'sg:hasPointerHistory',
      properties: {},
    });
    if (!allocation.node) {
      throw new TimeAwareRegistryError(
        input.conflictCode,
        'WORKSPACE history allocation did not produce a node.',
      );
    }
    return toSummary(allocation.node);
  }

  private async ensureCurrentWorkspaceHistory(input: {
    workspace: GraphNode;
    workspaceUrn: string;
    workspaceId: string;
    baseCommitUrn: string;
    currentVersion: number;
    currentStatus: TimeAwareWorkspaceStatus;
  }): Promise<void> {
    const currentHistoryUrn = pointerHistoryUrn(
      'workspace',
      input.workspaceId,
      input.currentVersion,
    );
    const currentHistory = await this.deps.graph.getNode(currentHistoryUrn);
    if (input.currentVersion === 1) {
      const temporal = existingTemporalProperties(input.workspace.properties);
      const promotionPath =
        typeof input.workspace.properties['promotion_path'] === 'string'
          ? input.workspace.properties['promotion_path']
          : undefined;
      const author =
        typeof input.workspace.properties['owner'] === 'string'
          ? input.workspace.properties['owner']
          : 'unknown';
      const recordedAt =
        typeof input.workspace.properties['updated_at'] === 'string'
          ? input.workspace.properties['updated_at']
          : nowIso();
      if (currentHistory) {
        const matchingCreate = isMatchingWorkspaceHistory(currentHistory, {
          workspaceUrn: input.workspaceUrn,
          workspaceId: input.workspaceId,
          pointerVersion: 1,
          operation: 'create',
          previousTargetUrn: null,
          targetCommitUrn: input.baseCommitUrn,
          previousStatus: null,
          status: 'active',
          promotionPath,
          author,
          temporal,
        });
        const matchingBaseline = isMatchingWorkspaceHistory(currentHistory, {
          workspaceUrn: input.workspaceUrn,
          workspaceId: input.workspaceId,
          pointerVersion: 1,
          operation: 'baseline',
          previousTargetUrn: null,
          targetCommitUrn: input.baseCommitUrn,
          previousStatus: null,
          status: 'active',
          promotionPath,
          author,
          temporal,
        });
        if (!matchingCreate && !matchingBaseline) {
          throw new TimeAwareRegistryError(
            'WORKSPACE_LIFECYCLE_CONFLICT',
            'WORKSPACE history version 1 already exists with different state.',
          );
        }
        await this.deps.graph.upsertEdge({
          from_urn: input.workspaceUrn,
          to_urn: currentHistoryUrn,
          predicate: 'sg:hasPointerHistory',
          properties: {},
        });
        return;
      }
      await this.ensureWorkspaceHistoryNode({
        workspaceUrn: input.workspaceUrn,
        workspaceId: input.workspaceId,
        pointerVersion: 1,
        operation: 'baseline',
        previousTargetUrn: null,
        targetCommitUrn: input.baseCommitUrn,
        previousStatus: null,
        status: 'active',
        promotionPath,
        author,
        recordedAt,
        temporal,
        conflictCode: 'WORKSPACE_LIFECYCLE_CONFLICT',
      });
      return;
    }
    if (
      !currentHistory ||
      !isWorkspaceHistorySnapshotForWorkspace(currentHistory, {
        workspaceUrn: input.workspaceUrn,
        workspaceId: input.workspaceId,
        pointerVersion: input.currentVersion,
        targetCommitUrn: input.baseCommitUrn,
        status: input.currentStatus,
      })
    ) {
      throw new TimeAwareRegistryError(
        'WORKSPACE_LIFECYCLE_CONFLICT',
        `WORKSPACE history version ${input.currentVersion} is missing or invalid.`,
      );
    }
    await this.deps.graph.upsertEdge({
      from_urn: input.workspaceUrn,
      to_urn: currentHistoryUrn,
      predicate: 'sg:hasPointerHistory',
      properties: {},
    });
  }

  private async validateWorkspaceHistoryChainForReplay(input: {
    workspaceUrn: string;
    workspaceId: string;
    baseCommitUrn: string;
    currentVersion: number;
    currentStatus: TimeAwareWorkspaceStatus;
    owner: string | undefined;
  }): Promise<void> {
    const baselineUrn = pointerHistoryUrn('workspace', input.workspaceId, 1);
    const baseline = await this.deps.graph.getNode(baselineUrn);
    const baselineValid =
      baseline !== null &&
      baseline.entity_type === 'POINTER_HISTORY' &&
      baseline.properties['pointer_kind'] === 'WORKSPACE' &&
      baseline.properties['pointer_urn'] === input.workspaceUrn &&
      baseline.properties['pointer_name'] === input.workspaceId &&
      baseline.properties['pointer_version'] === 1 &&
      baseline.properties['target_commit_urn'] === input.baseCommitUrn &&
      baseline.properties['status'] === 'active' &&
      baseline.properties['previous_status'] === null &&
      (baseline.properties['operation'] === 'create' ||
        baseline.properties['operation'] === 'baseline') &&
      (input.owner === undefined ||
        baseline.properties['author'] === input.owner);
    if (!baselineValid) {
      throw new TimeAwareRegistryError(
        'WORKSPACE_LIFECYCLE_CONFLICT',
        'WORKSPACE history version 1 is missing or invalid.',
      );
    }
    await this.deps.graph.upsertEdge({
      from_urn: input.workspaceUrn,
      to_urn: baselineUrn,
      predicate: 'sg:hasPointerHistory',
      properties: {},
    });
    for (let version = 2; version <= input.currentVersion; version += 1) {
      const urn = pointerHistoryUrn('workspace', input.workspaceId, version);
      const node = await this.deps.graph.getNode(urn);
      const status = node?.properties['status'];
      const valid =
        node !== null &&
        node.entity_type === 'POINTER_HISTORY' &&
        node.properties['pointer_kind'] === 'WORKSPACE' &&
        node.properties['pointer_urn'] === input.workspaceUrn &&
        node.properties['pointer_name'] === input.workspaceId &&
        node.properties['pointer_version'] === version &&
        node.properties['target_commit_urn'] === input.baseCommitUrn &&
        node.properties['operation'] === 'transition' &&
        (status === 'active' ||
          status === 'promoted' ||
          status === 'abandoned' ||
          status === 'expired') &&
        (version !== input.currentVersion || status === input.currentStatus);
      if (!valid) {
        throw new TimeAwareRegistryError(
          'WORKSPACE_LIFECYCLE_CONFLICT',
          `WORKSPACE history version ${version} is missing or invalid.`,
        );
      }
      await this.deps.graph.upsertEdge({
        from_urn: input.workspaceUrn,
        to_urn: urn,
        predicate: 'sg:hasPointerHistory',
        properties: {},
      });
    }
  }

  private async reconcileWorkspaceHistory(
    workspaceUrn: string,
    workspaceId: string,
  ): Promise<GraphNode | null> {
    for (let attempt = 0; attempt < 16; attempt += 1) {
      const current = await this.deps.graph.getNode(workspaceUrn);
      if (!current || current.entity_type !== 'WORKSPACE') return null;
      const version = pointerVersionOf(current.properties);
      const history = await this.deps.graph.getNode(
        pointerHistoryUrn('workspace', workspaceId, version),
      );
      if (history && history.entity_type === 'POINTER_HISTORY') {
        const target = history.properties['target_commit_urn'];
        if (typeof target === 'string') {
          await this.deps.graph.upsertEdge({
            from_urn: workspaceUrn,
            to_urn: target,
            predicate: 'sg:basedOnCommit',
            properties: {},
          });
          const baseEdges = await this.deps.graph.listEdgesFrom(workspaceUrn, 'sg:basedOnCommit');
          for (const edge of baseEdges) {
            if (edge.to_urn !== target) {
              await this.deps.graph.deleteEdge(workspaceUrn, 'sg:basedOnCommit', edge.to_urn);
            }
          }
        }
        await this.deps.graph.upsertEdge({
          from_urn: workspaceUrn,
          to_urn: history.urn,
          predicate: 'sg:hasPointerHistory',
          properties: {},
        });
      }
      const after = await this.deps.graph.getNode(workspaceUrn);
      if (!after || after.entity_type !== 'WORKSPACE') return null;
      if (pointerVersionOf(after.properties) !== version) continue;
      return after;
    }
    throw new TimeAwareRegistryError(
      'WORKSPACE_LIFECYCLE_CONFLICT',
      'WORKSPACE changed concurrently while materializing lifecycle state.',
    );
  }

  private async currentRefTarget(refUrn: string): Promise<string | null> {
    const edges = await this.deps.graph.listEdgesFrom(refUrn, 'sg:pointsToCommit');
    const targets = [...new Set(edges.map((edge) => edge.to_urn))].sort();
    return targets[0] ?? null;
  }

  private async pointerHistoryForVersion(
    refUrn: string,
    refName: string,
    version: number,
  ): Promise<{ urn: string; targetUrn: string } | null> {
    const urn = pointerHistoryUrn('ref', refName, version);
    const node = await this.deps.graph.getNode(urn);
    if (!node || node.entity_type !== 'POINTER_HISTORY') return null;
    const properties = node.properties;
    if (
      properties['pointer_kind'] !== 'REF' ||
      properties['pointer_urn'] !== refUrn ||
      properties['pointer_name'] !== refName ||
      properties['pointer_version'] !== version ||
      typeof properties['target_commit_urn'] !== 'string'
    ) {
      return null;
    }
    return { urn, targetUrn: properties['target_commit_urn'] };
  }

  private async reconcileRefPointers(refUrn: string, refName: string): Promise<GraphNode | null> {
    for (let attempt = 0; attempt < 16; attempt += 1) {
      const current = await this.deps.graph.getNode(refUrn);
      if (!current || current.entity_type !== 'REF') return null;
      const version = pointerVersionOf(current.properties);
      const history = await this.pointerHistoryForVersion(refUrn, refName, version);
      if (history) {
        await this.deps.graph.upsertEdge({
          from_urn: refUrn,
          to_urn: history.targetUrn,
          predicate: 'sg:pointsToCommit',
          properties: {},
        });
        const edges = await this.deps.graph.listEdgesFrom(refUrn, 'sg:pointsToCommit');
        for (const edge of edges) {
          if (edge.to_urn !== history.targetUrn) {
            await this.deps.graph.deleteEdge(refUrn, 'sg:pointsToCommit', edge.to_urn);
          }
        }
        await this.deps.graph.upsertEdge({
          from_urn: refUrn,
          to_urn: history.urn,
          predicate: 'sg:hasPointerHistory',
          properties: {},
        });
      }
      const after = await this.deps.graph.getNode(refUrn);
      if (!after || after.entity_type !== 'REF') return null;
      if (pointerVersionOf(after.properties) !== version) continue;
      return after;
    }
    throw new TimeAwareRegistryError(
      'REF_MOVE_CONFLICT',
      'REF changed concurrently while materializing pointer state.',
    );
  }

  private async ensureRefHistoryNode(input: {
    refUrn: string;
    refName: string;
    pointerVersion: number;
    operation: 'create' | 'baseline' | 'move';
    previousTargetUrn: string | null;
    targetCommitUrn: string;
    author: string;
    recordedAt: string;
    temporal: Record<string, string>;
    conflictCode: string;
  }): Promise<TimeAwareSummary> {
    const urn = pointerHistoryUrn('ref', input.refName, input.pointerVersion);
    const properties = {
      pointer_kind: 'REF',
      pointer_urn: input.refUrn,
      pointer_name: input.refName,
      pointer_version: input.pointerVersion,
      operation: input.operation,
      previous_target_urn: input.previousTargetUrn,
      target_commit_urn: input.targetCommitUrn,
      author: input.author,
      recorded_at: input.recordedAt,
      ...input.temporal,
    };
    const recordedAtExpectation =
      input.operation === 'baseline' ? { recordedAt: input.recordedAt } : {};
    const existing = await this.deps.graph.getNode(urn);
    if (existing) {
      if (
        !isMatchingRefHistory(existing, {
          refUrn: input.refUrn,
          refName: input.refName,
          pointerVersion: input.pointerVersion,
          targetCommitUrn: input.targetCommitUrn,
          author: input.author,
          temporal: input.temporal,
          requireMoveOperation: false,
          ...recordedAtExpectation,
        })
      ) {
        throw new TimeAwareRegistryError(
          input.conflictCode,
          `REF history version ${input.pointerVersion} already exists with different state.`,
        );
      }
      await this.deps.graph.upsertEdge({
        from_urn: input.refUrn,
        to_urn: urn,
        predicate: 'sg:hasPointerHistory',
        properties: {},
      });
      return toSummary(existing);
    }
    const allocation = await this.deps.graph.insertNodeIfAbsent({
      urn,
      entity_type: 'POINTER_HISTORY',
      properties,
    });
    if (!allocation.created) {
      if (
        !isMatchingRefHistory(allocation.node, {
          refUrn: input.refUrn,
          refName: input.refName,
          pointerVersion: input.pointerVersion,
          targetCommitUrn: input.targetCommitUrn,
          author: input.author,
          temporal: input.temporal,
          requireMoveOperation: false,
          ...recordedAtExpectation,
        })
      ) {
        throw new TimeAwareRegistryError(
          input.conflictCode,
          `REF history version ${input.pointerVersion} already exists with different state.`,
        );
      }
    }
    await this.deps.graph.upsertEdge({
      from_urn: input.refUrn,
      to_urn: urn,
      predicate: 'sg:hasPointerHistory',
      properties: {},
    });
    if (!allocation.node) {
      throw new TimeAwareRegistryError(input.conflictCode, 'REF history allocation did not produce a node.');
    }
    return toSummary(allocation.node);
  }

  private async upsertPointingNode(input: {
    urn: string;
    entity_type: GraphNode['entity_type'];
    properties: Record<string, unknown>;
    target_urn: string;
    predicate: string;
    conflictCode: string;
    createdCode: string;
    validateTarget?: (targetUrn: string) => Promise<void>;
  }): Promise<CreateResult<TimeAwareSummary>> {
    const existing = await this.deps.graph.getNode(input.urn);
    if (existing) {
      if (
        existing.entity_type === input.entity_type &&
        sameProperties(existing.properties, input.properties)
      ) {
        const existingEdges = await this.deps.graph.listEdgesFrom(input.urn, input.predicate);
        if (existingEdges.length === 1 && existingEdges[0]?.to_urn === input.target_urn) {
          return { value: toSummary(existing), created: false };
        }
      }
      throw new TimeAwareRegistryError(input.conflictCode, `${input.entity_type} already exists with different state.`);
    }

    if (input.validateTarget) {
      await input.validateTarget(input.target_urn);
    }

    await this.deps.graph.upsertNode({
      urn: input.urn,
      entity_type: input.entity_type,
      properties: input.properties,
    });
    await this.deps.graph.upsertEdge({
      from_urn: input.urn,
      to_urn: input.target_urn,
      predicate: input.predicate,
      properties: {},
    });

    return { value: requiredSummary(await this.deps.graph.getNode(input.urn), input.createdCode), created: true };
  }

  private async requireExistingNode(
    urn: string,
    entity_type: GraphNode['entity_type'],
    code: string,
    label: string,
  ): Promise<void> {
    const node = await this.deps.graph.getNode(urn);
    if (!node || node.entity_type !== entity_type) {
      throw new TimeAwareRegistryError(code, `${label} not found: ${urn}`);
    }
  }

  private async matchesOutgoingTargets(from_urn: string, predicate: string, expected_urns: string[]): Promise<boolean> {
    const edges = await this.deps.graph.listEdgesFrom(from_urn, predicate);
    return sameValues(
      edges.map((edge) => edge.to_urn),
      expected_urns,
    );
  }

  private async resolveSingleTarget(from_urn: string, predicate: string): Promise<TimeAwareSummary | null> {
    const targets = await this.resolveTargets(from_urn, predicate);
    return targets[0] ?? null;
  }

  private async resolveDetailTarget(
    from_urn: string,
    predicate: string,
    temporal: TimeAwareTemporalQuery,
  ): Promise<{ target: TimeAwareSummary | null; parents: TimeAwareSummary[] } | null> {
    const target = await this.resolveSingleTarget(from_urn, predicate);
    const temporalRequested =
      temporal.valid_at !== undefined || temporal.transaction_as_of !== undefined;
    if (temporalRequested) {
      if (!target || !matchesTemporalProperties(target.properties, temporal)) return null;
    }
    const parents = target
      ? await this.resolveTargets(target.urn, 'sg:parentCommit', temporal)
      : [];
    return { target, parents };
  }

  private async resolveTargets(
    from_urn: string,
    predicate: string,
    temporal?: TimeAwareTemporalQuery,
  ): Promise<TimeAwareSummary[]> {
    const edges = await this.deps.graph.listEdgesFrom(from_urn, predicate);
    return await this.resolveSummaries(edges.map((edge) => edge.to_urn), temporal);
  }

  private async resolveTypedTargets(
    from_urn: string,
    predicate: string,
    entity_type: GraphNode['entity_type'],
  ): Promise<TimeAwareSummary[]> {
    const edges = await this.deps.graph.listEdgesFrom(from_urn, predicate);
    const target_urns: string[] = [];
    for (const edge of edges) {
      const node = await this.deps.graph.getNode(edge.to_urn);
      if (node?.entity_type === entity_type) target_urns.push(node.urn);
    }
    return await this.resolveSummaries(target_urns);
  }

  private async resolveSources(
    to_urn: string,
    predicate: string,
    entity_type: GraphNode['entity_type'],
    temporal?: TimeAwareTemporalQuery,
  ): Promise<TimeAwareSummary[]> {
    const edges = await this.deps.graph.listEdgesTo(to_urn, predicate);
    const source_urns: string[] = [];
    for (const edge of edges) {
      const node = await this.deps.graph.getNode(edge.from_urn);
      if (node?.entity_type === entity_type && (!temporal || matchesTemporalQuery(node, temporal))) {
        source_urns.push(node.urn);
      }
    }
    return await this.resolveSummaries(source_urns);
  }

  private async listPointersToCommit(
    entity_type: GraphNode['entity_type'],
    predicate: string,
    commit_urn?: string,
    temporal?: TimeAwareTemporalQuery,
  ): Promise<TimeAwareSummary[]> {
    if (commit_urn) {
      const commit = await this.deps.graph.getNode(commit_urn);
      if (!commit || (temporal && !matchesTemporalQuery(commit, temporal))) {
        return [];
      }

      return await this.resolveSources(commit_urn, predicate, entity_type, temporal);
    }

    const pointers = await listType(this.deps.graph, entity_type);
    if (!temporal) return pointers;

    const filtered: TimeAwareSummary[] = [];
    for (const pointer of pointers) {
      if (!matchesTemporalProperties(pointer.properties, temporal)) continue;
      const target = await this.resolveSingleTarget(pointer.urn, predicate);
      if (!target) continue;
      const targetNode = await this.deps.graph.getNode(target.urn);
      if (targetNode && matchesTemporalQuery(targetNode, temporal)) {
        filtered.push(pointer);
      }
    }

    return filtered.sort((left, right) => left.urn.localeCompare(right.urn));
  }

  private async resolveCommitManifests(commit_urns: string[]): Promise<TimeAwareSummary[]> {
    const manifest_urns = new Set<string>();
    for (const commit_urn of commit_urns) {
      const edges = await this.deps.graph.listEdgesFrom(commit_urn, 'sg:includesManifest');
      for (const edge of edges) {
        manifest_urns.add(edge.to_urn);
      }
    }

    return await this.resolveSummaries([...manifest_urns]);
  }

  private async resolveManifestBlobs(manifest_urns: string[]): Promise<TimeAwareSummary[]> {
    const blob_urns = new Set<string>();
    for (const manifest_urn of manifest_urns) {
      const edges = await this.deps.graph.listEdgesFrom(manifest_urn, 'sg:containsBlob');
      for (const edge of edges) {
        blob_urns.add(edge.to_urn);
      }
    }

    return await this.resolveSummaries([...blob_urns]);
  }

  private async collectReachableCommits(
    seed_commit_urns: string[],
    temporal?: TimeAwareTemporalQuery,
  ): Promise<TimeAwareSummary[]> {
    const pending = [...seed_commit_urns];
    const seen = new Set<string>();

    while (pending.length > 0) {
      const commit_urn = pending.shift();
      if (!commit_urn || seen.has(commit_urn)) continue;
      const commit = await this.deps.graph.getNode(commit_urn);
      if (!commit || (temporal && !matchesTemporalQuery(commit, temporal))) continue;
      seen.add(commit_urn);

      const parent_edges = await this.deps.graph.listEdgesFrom(commit_urn, 'sg:parentCommit');
      for (const edge of parent_edges) {
        if (!seen.has(edge.to_urn)) {
          pending.push(edge.to_urn);
        }
      }
    }

    return await this.resolveSummaries([...seen]);
  }

  private async resolvePointerSet(
    commit_urns: string[],
    entity_type: GraphNode['entity_type'],
    predicate: string,
    temporal?: TimeAwareTemporalQuery,
  ): Promise<TimeAwareSummary[]> {
    const collected = new Set<string>();
    for (const commit_urn of commit_urns) {
      const edges = await this.deps.graph.listEdgesTo(commit_urn, predicate);
      for (const edge of edges) {
        const node = await this.deps.graph.getNode(edge.from_urn);
        if (
          node?.entity_type === entity_type &&
          (!temporal || matchesTemporalQuery(node, temporal))
        ) {
          collected.add(node.urn);
        }
      }
    }

    return await this.resolveSummaries([...collected]);
  }

  private async collectProtectedCommitOrigins(
    direct_commit_urns: string[],
    temporal?: TimeAwareTemporalQuery,
  ): Promise<Map<string, Set<string>>> {
    const origins = new Map<string, Set<string>>();
    for (const direct_commit_urn of direct_commit_urns) {
      const pending = [direct_commit_urn];
      const seen = new Set<string>();
      while (pending.length > 0) {
        const commit_urn = pending.shift();
        if (!commit_urn || seen.has(commit_urn)) continue;
        seen.add(commit_urn);

        const commit = await this.deps.graph.getNode(commit_urn);
        if (!commit || (temporal && !matchesTemporalQuery(commit, temporal))) continue;

        addOrigin(origins, commit_urn, direct_commit_urn);

        const parent_edges = await this.deps.graph.listEdgesFrom(commit_urn, 'sg:parentCommit');
        for (const edge of parent_edges) {
          pending.push(edge.to_urn);
        }
      }
    }

    return origins;
  }

  private async collectManifestCommitOrigins(commit_urns: string[]): Promise<Map<string, Set<string>>> {
    const origins = new Map<string, Set<string>>();
    for (const commit_urn of commit_urns) {
      const manifest_edges = await this.deps.graph.listEdgesFrom(commit_urn, 'sg:includesManifest');
      for (const edge of manifest_edges) {
        addOrigin(origins, edge.to_urn, commit_urn);
      }
    }
    return origins;
  }

  private async collectBlobManifestOrigins(manifest_urns: string[]): Promise<Map<string, Set<string>>> {
    const origins = new Map<string, Set<string>>();
    for (const manifest_urn of manifest_urns) {
      const blob_edges = await this.deps.graph.listEdgesFrom(manifest_urn, 'sg:containsBlob');
      for (const edge of blob_edges) {
        addOrigin(origins, edge.to_urn, manifest_urn);
      }
    }
    return origins;
  }

  private commitProtectionReasons(
    commit: TimeAwareSummary,
    direct_commits: TimeAwareSummary[],
    origins: Map<string, Set<string>>,
    retention_root_urn: string,
  ): TimeAwareGcPlanReason[] {
    if (direct_commits.some((direct) => direct.urn === commit.urn)) {
      return [
        {
          code: 'DIRECT_RETENTION_ROOT_COMMIT',
          detail: 'Commit is directly kept by the selected retention root.',
          related_urns: [retention_root_urn],
        },
      ];
    }

    return [
      {
        code: 'ANCESTOR_OF_RETAINED_COMMIT',
        detail: 'Commit stays protected because it is an ancestor of a directly retained commit.',
        related_urns: [...(origins.get(commit.urn) ?? [])].sort(),
      },
    ];
  }

  private manifestProtectionReasons(
    manifest: TimeAwareSummary,
    origins: Map<string, Set<string>>,
  ): TimeAwareGcPlanReason[] {
    return [
      {
        code: 'INCLUDED_BY_PROTECTED_COMMIT',
        detail: 'Manifest is included by at least one protected commit.',
        related_urns: [...(origins.get(manifest.urn) ?? [])].sort(),
      },
    ];
  }

  private blobProtectionReasons(
    blob: TimeAwareSummary,
    direct_blobs: TimeAwareSummary[],
    origins: Map<string, Set<string>>,
    retention_root_urn: string,
  ): TimeAwareGcPlanReason[] {
    const reasons: TimeAwareGcPlanReason[] = [];
    if (direct_blobs.some((direct) => direct.urn === blob.urn)) {
      reasons.push({
        code: 'DIRECT_RETENTION_ROOT_BLOB',
        detail: 'Blob is directly kept by the selected retention root.',
        related_urns: [retention_root_urn],
      });
    }
    if (origins.has(blob.urn)) {
      reasons.push({
        code: 'CONTAINED_BY_PROTECTED_MANIFEST',
        detail: 'Blob stays protected because it is contained by a protected manifest.',
        related_urns: [...(origins.get(blob.urn) ?? [])].sort(),
      });
    }
    return reasons.length > 0 ? reasons : [globalCandidateReason('blob', blob.urn)];
  }

  private pointerBlockers(
    blocker_kind: 'REF' | 'TAG' | 'WORKSPACE',
    pointers: TimeAwareSummary[],
  ): TimeAwareGcPlanBlocker[] {
    return pointers.map((pointer) => ({
      blocker_kind,
      blocker: pointer,
      reasons: [
        {
          code: `${blocker_kind}_POINTS_TO_PROTECTED_COMMIT`,
          detail: `${blocker_kind} still points at a protected commit in the selected retention scope.`,
          related_urns: [pointer.urn],
        },
      ],
    }));
  }

  private buildOtherRootBlockers(
    selected: TimeAwareRetentionRootAnalysis,
    all_analyses: TimeAwareRetentionRootAnalysis[],
  ): TimeAwareGcPlanBlocker[] {
    const selected_urn = selected.retention_root.urn;
    const selected_commit_urns = new Set(selected.reachable_commits.map((commit) => commit.urn));
    const selected_manifest_urns = new Set(selected.reachable_manifests.map((manifest) => manifest.urn));
    const selected_blob_urns = new Set(selected.reachable_blobs.map((blob) => blob.urn));

    const blockers: TimeAwareGcPlanBlocker[] = [];
    for (const analysis of all_analyses) {
      if (analysis.retention_root.urn === selected_urn) continue;
      const related_urns = [
        ...analysis.reachable_commits.filter((commit) => selected_commit_urns.has(commit.urn)).map((commit) => commit.urn),
        ...analysis.reachable_manifests
          .filter((manifest) => selected_manifest_urns.has(manifest.urn))
          .map((manifest) => manifest.urn),
        ...analysis.reachable_blobs.filter((blob) => selected_blob_urns.has(blob.urn)).map((blob) => blob.urn),
      ];
      if (related_urns.length === 0) continue;

      blockers.push({
        blocker_kind: 'RETENTION_ROOT',
        blocker: analysis.retention_root,
        reasons: [
          {
            code: 'ALSO_PROTECTED_BY_OTHER_RETENTION_ROOT',
            detail: 'Another retention root also protects part of this selected root closure.',
            related_urns: [...new Set(related_urns)].sort(),
          },
        ],
      });
    }

    return blockers;
  }

  private async resolveSummaries(urns: string[], temporal?: TimeAwareTemporalQuery): Promise<TimeAwareSummary[]> {
    const collected = new Map<string, TimeAwareSummary>();
    for (const urn of urns) {
      const node = await this.deps.graph.getNode(urn);
      if (node && (!temporal || matchesTemporalQuery(node, temporal))) {
        collected.set(node.urn, toSummary(node));
      }
    }
    return [...collected.values()].sort((a, b) => a.urn.localeCompare(b.urn));
  }
}

type GcJobRootSummary = {
  retention_root_urn: string;
  candidate_blob_count: number;
  protected_blob_count: number;
  blocker_count: number;
};

type GcJobExecutionOperation = 'execute' | 'replan';

type GcJobExecutionSnapshot = {
  job_id: string;
  job_urn: string;
  execution_version: number;
  operation: GcJobExecutionOperation;
  execution_mode: 'plan_only';
  author: string;
  recorded_at: string;
  analyzed_root_count: number;
  candidate_blob_count: number;
  protected_blob_count: number;
  blocker_count: number;
  root_summaries: GcJobRootSummary[];
};

const GC_JOB_PENDING_EXECUTION_SNAPSHOT_KEY = 'pending_execution_snapshot';
const MAX_GC_JOB_EXECUTION_VERSION = 10_000;
const RETENTION_ROOT_URN_PREFIX = 'urn:sg:retention-root:';

const GC_JOB_EXECUTION_PROPERTY_KEYS = [
  'analyzed_root_count',
  'author',
  'blocker_count',
  'candidate_blob_count',
  'execution_mode',
  'execution_version',
  'job_id',
  'job_urn',
  'operation',
  'protected_blob_count',
  'recorded_at',
  'root_summaries',
].join(',');

const GC_JOB_ROOT_SUMMARY_KEYS = [
  'blocker_count',
  'candidate_blob_count',
  'protected_blob_count',
  'retention_root_urn',
].join(',');

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isNonNegativeSafeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isPositiveSafeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function isValidGcJobExecutionVersion(value: unknown): value is number {
  return isPositiveSafeInteger(value) && value <= MAX_GC_JOB_EXECUTION_VERSION;
}

function isIsoTimestampString(value: unknown): value is string {
  if (typeof value !== 'string' || value.length < 1 || value.length > 100) return false;
  const match =
    /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:Z|[+-](\d{2}):?(\d{2}))$/.exec(
      value,
    );
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  if (month < 1 || month > 12) return false;
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const daysInMonth = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][
    month - 1
  ]!;
  if (day < 1 || day > daysInMonth) return false;
  if (hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59) {
    return false;
  }
  if (match[7] !== undefined) {
    const offsetHours = Number(match[7]);
    const offsetMinutes = Number(match[8]);
    if (offsetHours < 0 || offsetHours > 23 || offsetMinutes < 0 || offsetMinutes > 59) {
      return false;
    }
  }
  return !Number.isNaN(Date.parse(value));
}

function readGcJobCommittedExecutionVersion(properties: Record<string, unknown>): number | null {
  const raw = properties['execution_version'];
  if (raw === undefined) return 0;
  return isValidGcJobExecutionVersion(raw) ? raw : null;
}

function hasGcPendingExecutionSnapshot(properties: Record<string, unknown>): boolean {
  return Object.prototype.hasOwnProperty.call(
    properties,
    GC_JOB_PENDING_EXECUTION_SNAPSHOT_KEY,
  );
}

function omitPendingGcExecutionSnapshot(
  properties: Record<string, unknown>,
): Record<string, unknown> {
  const { [GC_JOB_PENDING_EXECUTION_SNAPSHOT_KEY]: _pending, ...rest } = properties;
  return rest;
}

function stripGcJobInternalProperties(node: GraphNode): GraphNode {
  if (
    node.entity_type !== 'GC_JOB' ||
    (!hasGcPendingExecutionSnapshot(node.properties) &&
      !hasGcPendingReclamation(node.properties) &&
      !hasGcPendingReclamationApproval(node.properties))
  ) {
    return node;
  }
  return {
    urn: node.urn,
    entity_type: node.entity_type,
    properties: omitGcJobInternalProperties(node.properties),
  };
}

function stripGcJobInternalSummary(summary: TimeAwareSummary): TimeAwareSummary {
  if (
    !hasGcPendingExecutionSnapshot(summary.properties) &&
    !hasGcPendingReclamation(summary.properties) &&
    !hasGcPendingReclamationApproval(summary.properties)
  ) {
    return summary;
  }
  return {
    urn: summary.urn,
    properties: omitGcJobInternalProperties(summary.properties),
  };
}

function omitGcJobInternalProperties(
  properties: Record<string, unknown>,
): Record<string, unknown> {
  const withoutExecution = omitPendingGcExecutionSnapshot(properties);
  const {
    [GC_JOB_PENDING_RECLAMATION_KEY]: _reclamation,
    [GC_JOB_PENDING_RECLAMATION_APPROVAL_KEY]: _approval,
    ...rest
  } = withoutExecution;
  return rest;
}

function describeGcReclamationBlockReason(
  preview: TimeAwareGcJobReclamationPreview,
): string {
  if (!preview.grace_period_elapsed) {
    return `grace period of ${preview.grace_period_days} day(s) has not elapsed`;
  }
  if (preview.blockers.length > 0) {
    return `GC plan has ${preview.blockers.length} blocker(s)`;
  }
  if (preview.guard_blockers.length > 0) {
    return `reclamation safety guard blocked ${preview.guard_blockers.length} candidate(s)`;
  }
  return 'GC plan is not eligible for reclamation';
}

function isGcJobExecutionBearingStatus(value: unknown): boolean {
  return value === 'completed' || value === 'reclaimed' || value === 'reclaiming';
}

type GcReclamationOutcome = 'deleted' | 'not_found' | 'failed' | 'locked' | 'unsupported';

type GcReclamationResultEntry = {
  urn: string;
  sha256: string;
  size_bytes: number;
  outcome: GcReclamationOutcome;
  detail?: string;
};

type GcPendingReclamation = {
  reclamation_version: number;
  source_execution_version: number;
  plan_digest: string;
  author: string;
  recorded_at: string;
  candidates: TimeAwareGcReclamationCandidate[];
};

type GcReclamationRecordSnapshot = {
  job_id: string;
  job_urn: string;
  reclamation_version: number;
  source_execution_version: number;
  plan_digest: string;
  author: string;
  recorded_at: string;
  status: 'succeeded' | 'partial' | 'failed';
  candidate_count: number;
  deleted_count: number;
  not_found_count: number;
  failed_count: number;
  reclaimed_bytes: number;
  candidates: TimeAwareGcReclamationCandidate[];
  results: GcReclamationResultEntry[];
};

type GcReclamationApprovalKeylessSnapshot = {
  identity: string;
  issuer: string;
  bundle_sha256: string;
};

type GcReclamationApprovalSignatureSnapshot = {
  key_ref: string;
  algorithm: string;
  signature: string;
  payload_sha256: string;
  keyless?: GcReclamationApprovalKeylessSnapshot;
};

type GcPendingReclamationApproval = {
  approval_version: number;
  execution_version: number;
  plan_digest: string;
  author: string;
  decision: TimeAwareGcReclamationApprovalDecision;
  note?: string;
  signature?: GcReclamationApprovalSignatureSnapshot;
  recorded_at: string;
};

type GcReclamationApprovalRecordSnapshot = Omit<
  TimeAwareGcReclamationApprovalSummary,
  'signature'
> & {
  job_id: string;
  job_urn: string;
  signature?: GcReclamationApprovalSignatureSnapshot;
};

const GC_JOB_PENDING_RECLAMATION_KEY = 'pending_reclamation';
const GC_JOB_PENDING_RECLAMATION_APPROVAL_KEY = 'pending_reclamation_approval';
const MAX_GC_JOB_RECLAMATION_VERSION = 10_000;
const MAX_GC_JOB_RECLAMATION_APPROVAL_VERSION = 10_000;
const MAX_GC_APPROVAL_KEYLESS_BUNDLE_BYTES = 65_536;
const GC_PENDING_APPROVAL_MANDATORY_KEYS = [
  'approval_version',
  'author',
  'decision',
  'execution_version',
  'plan_digest',
  'recorded_at',
] as const;
const GC_RECORD_APPROVAL_MANDATORY_KEYS = [
  ...GC_PENDING_APPROVAL_MANDATORY_KEYS,
  'job_id',
  'job_urn',
] as const;
const GC_APPROVAL_OPTIONAL_KEYS = new Set(['note', 'signature']);

function gcApprovalPropertyKeysValid(
  properties: Record<string, unknown>,
  mandatory: readonly string[],
): boolean {
  for (const key of mandatory) {
    if (!Object.prototype.hasOwnProperty.call(properties, key)) return false;
  }
  for (const key of Object.keys(properties)) {
    if (!mandatory.includes(key) && !GC_APPROVAL_OPTIONAL_KEYS.has(key)) {
      return false;
    }
  }
  return true;
}
const GC_JOB_RECLAMATION_RECORD_KEYS = [
  'author',
  'candidate_count',
  'candidates',
  'deleted_count',
  'failed_count',
  'job_id',
  'job_urn',
  'not_found_count',
  'plan_digest',
  'reclaimed_bytes',
  'reclamation_version',
  'recorded_at',
  'results',
  'source_execution_version',
  'status',
].join(',');
const GC_PENDING_RECLAMATION_KEYS = [
  'author',
  'candidates',
  'plan_digest',
  'reclamation_version',
  'recorded_at',
  'source_execution_version',
].join(',');
const GC_RECLAMATION_CANDIDATE_KEYS = ['sha256', 'size_bytes', 'urn'].join(',');
const GC_RECLAMATION_RESULT_KEYS = ['outcome', 'sha256', 'size_bytes', 'urn'].join(',');

function hasGcPendingReclamation(properties: Record<string, unknown>): boolean {
  return Object.prototype.hasOwnProperty.call(properties, GC_JOB_PENDING_RECLAMATION_KEY);
}

function readGcJobReclamationVersion(properties: Record<string, unknown>): number | null {
  const raw = properties['reclamation_version'];
  if (raw === undefined) return 0;
  return Number.isSafeInteger(raw) && (raw as number) >= 0 && (raw as number) <= MAX_GC_JOB_RECLAMATION_VERSION
    ? (raw as number)
    : null;
}

function describeCasReclamationBlocker(blocker: CasReclamationBlocker): string {
  switch (blocker.code) {
    case 'INVALID_DIGEST':
      return blocker.detail;
    case 'REFERENCED':
      return `Referenced by ${blocker.references.length} graph record(s).`;
    case 'WORM_LEGAL_HOLD':
      return 'Active legal hold blocks deletion.';
    case 'WORM_RETENTION_ACTIVE':
      return 'Active object-lock retention blocks deletion.';
    case 'WORM_RETENTION_UNVERIFIABLE':
      return blocker.detail;
    case 'DELETE_UNSUPPORTED':
      return 'Artifact store does not support guarded deletion.';
  }
}

function parseGcReclamationCandidates(value: unknown): TimeAwareGcReclamationCandidate[] | null {
  if (!Array.isArray(value)) return null;
  const candidates: TimeAwareGcReclamationCandidate[] = [];
  const seen = new Set<string>();
  for (const raw of value) {
    if (!isPlainRecord(raw)) return null;
    if (Object.keys(raw).sort().join(',') !== GC_RECLAMATION_CANDIDATE_KEYS) return null;
    const urn = raw['urn'];
    const sha256 = raw['sha256'];
    const sizeBytes = raw['size_bytes'];
    if (
      typeof urn !== 'string' ||
      urn.length === 0 ||
      typeof sha256 !== 'string' ||
      !SHA256_PATTERN.test(sha256) ||
      !isNonNegativeSafeInteger(sizeBytes)
    ) {
      return null;
    }
    const key = `${urn}:${sha256}`;
    if (seen.has(key)) return null;
    seen.add(key);
    candidates.push({ urn, sha256, size_bytes: sizeBytes });
  }
  return candidates;
}

function parseGcReclamationResults(
  value: unknown,
  candidates: TimeAwareGcReclamationCandidate[],
): GcReclamationResultEntry[] | null {
  if (!Array.isArray(value) || value.length !== candidates.length) return null;
  const results: GcReclamationResultEntry[] = [];
  for (let index = 0; index < value.length; index += 1) {
    const raw = value[index];
    if (!isPlainRecord(raw)) return null;
    const keys = Object.keys(raw).sort();
    const baseKeys = GC_RECLAMATION_RESULT_KEYS.split(',');
    if (
      keys.join(',') !== GC_RECLAMATION_RESULT_KEYS &&
      keys.join(',') !== [...baseKeys, 'detail'].sort().join(',')
    ) {
      return null;
    }
    const candidate = candidates[index]!;
    const outcome = raw['outcome'];
    if (
      raw['urn'] !== candidate.urn ||
      raw['sha256'] !== candidate.sha256 ||
      raw['size_bytes'] !== candidate.size_bytes ||
      (outcome !== 'deleted' &&
        outcome !== 'not_found' &&
        outcome !== 'failed' &&
        outcome !== 'locked' &&
        outcome !== 'unsupported')
    ) {
      return null;
    }
    const detail = raw['detail'];
    if (detail !== undefined && typeof detail !== 'string') return null;
    results.push({
      urn: candidate.urn,
      sha256: candidate.sha256,
      size_bytes: candidate.size_bytes,
      outcome,
      ...(detail !== undefined ? { detail } : {}),
    });
  }
  return results;
}

function parseGcPendingReclamation(
  job: GraphNode,
  conflictCode: string,
): GcPendingReclamation {
  requireGcJobIdentity(job, undefined, conflictCode);
  if (job.properties['status'] !== 'reclaiming') {
    throw new TimeAwareRegistryError(conflictCode, 'GC job pending reclamation requires reclaiming status.');
  }
  const raw = job.properties[GC_JOB_PENDING_RECLAMATION_KEY];
  if (!isPlainRecord(raw)) {
    throw new TimeAwareRegistryError(conflictCode, 'GC job pending reclamation state is invalid.');
  }
  if (Object.keys(raw).sort().join(',') !== GC_PENDING_RECLAMATION_KEYS) {
    throw new TimeAwareRegistryError(conflictCode, 'GC job pending reclamation state is invalid.');
  }
  const reclamationVersion = raw['reclamation_version'];
  const sourceVersion = raw['source_execution_version'];
  const planDigest = raw['plan_digest'];
  const author = raw['author'];
  const recordedAt = raw['recorded_at'];
  const candidates = parseGcReclamationCandidates(raw['candidates']);
  if (
    typeof reclamationVersion !== 'number' ||
    !Number.isSafeInteger(reclamationVersion) ||
    reclamationVersion < 1 ||
    reclamationVersion > MAX_GC_JOB_RECLAMATION_VERSION ||
    !isNonNegativeSafeInteger(sourceVersion) ||
    sourceVersion > MAX_GC_JOB_EXECUTION_VERSION ||
    typeof planDigest !== 'string' ||
    !SHA256_PATTERN.test(planDigest) ||
    typeof author !== 'string' ||
    author.length === 0 ||
    author.length > 200 ||
    !isIsoTimestampString(recordedAt) ||
    !candidates
  ) {
    throw new TimeAwareRegistryError(conflictCode, 'GC job pending reclamation state is invalid.');
  }
  const currentReclamationVersion = readGcJobReclamationVersion(job.properties);
  const currentExecutionVersion = readGcJobCommittedExecutionVersion(job.properties);
  if (
    currentReclamationVersion === null ||
    currentExecutionVersion === null ||
    reclamationVersion !== currentReclamationVersion + 1 ||
    sourceVersion !== currentExecutionVersion
  ) {
    throw new TimeAwareRegistryError(
      conflictCode,
      'GC job pending reclamation does not match current job versions.',
    );
  }
  return {
    reclamation_version: reclamationVersion,
    source_execution_version: sourceVersion,
    plan_digest: planDigest,
    author,
    recorded_at: recordedAt,
    candidates,
  };
}

function parseGcJobReclamationRecord(
  node: GraphNode,
  expected: { jobId: string; jobUrn: string; version: number },
): GcReclamationRecordSnapshot | null {
  if (node.entity_type !== 'GC_JOB_RECLAMATION') return null;
  if (node.urn !== gcJobReclamationUrn(expected.jobId, expected.version)) return null;
  const properties = node.properties;
  if (Object.keys(properties).sort().join(',') !== GC_JOB_RECLAMATION_RECORD_KEYS) return null;
  if (properties['job_id'] !== expected.jobId) return null;
  if (properties['job_urn'] !== expected.jobUrn) return null;
  if (properties['reclamation_version'] !== expected.version) return null;
  const sourceVersion = properties['source_execution_version'];
  const planDigest = properties['plan_digest'];
  const author = properties['author'];
  const recordedAt = properties['recorded_at'];
  const status = properties['status'];
  if (
    !isNonNegativeSafeInteger(sourceVersion) ||
    sourceVersion > MAX_GC_JOB_EXECUTION_VERSION ||
    typeof planDigest !== 'string' ||
    !SHA256_PATTERN.test(planDigest) ||
    typeof author !== 'string' ||
    author.length === 0 ||
    author.length > 200 ||
    !isIsoTimestampString(recordedAt) ||
    (status !== 'succeeded' && status !== 'partial' && status !== 'failed')
  ) {
    return null;
  }
  const candidates = parseGcReclamationCandidates(properties['candidates']);
  if (!candidates) return null;
  const results = parseGcReclamationResults(properties['results'], candidates);
  if (!results) return null;
  const deletedCount = results.filter((entry) => entry.outcome === 'deleted').length;
  const notFoundCount = results.filter((entry) => entry.outcome === 'not_found').length;
  const failedCount = results.length - deletedCount - notFoundCount;
  const reclaimedBytes = results
    .filter((entry) => entry.outcome === 'deleted')
    .reduce((total, entry) => total + entry.size_bytes, 0);
  const expectedStatus =
    failedCount === 0
      ? 'succeeded'
      : deletedCount + notFoundCount > 0
        ? 'partial'
        : 'failed';
  if (
    properties['candidate_count'] !== candidates.length ||
    properties['deleted_count'] !== deletedCount ||
    properties['not_found_count'] !== notFoundCount ||
    properties['failed_count'] !== failedCount ||
    properties['reclaimed_bytes'] !== reclaimedBytes ||
    status !== expectedStatus
  ) {
    return null;
  }
  return {
    job_id: expected.jobId,
    job_urn: expected.jobUrn,
    reclamation_version: expected.version,
    source_execution_version: sourceVersion,
    plan_digest: planDigest,
    author,
    recorded_at: recordedAt,
    status,
    candidate_count: candidates.length,
    deleted_count: deletedCount,
    not_found_count: notFoundCount,
    failed_count: failedCount,
    reclaimed_bytes: reclaimedBytes,
    candidates,
    results,
  };
}

type GcReclamationApprovalConfig = {
  required: boolean;
  mode: TimeAwareGcReclamationApprovalMode;
  quorum: number;
  policyId: string | null;
  policyVersion: string | null;
  policySha256: string | null;
  requireSignatures: boolean;
  allowedKeyRefs: string[];
};

function readGcReclamationApprovalConfig(
  properties: Record<string, unknown>,
  conflictCode: string,
): GcReclamationApprovalConfig {
  const required = readGcJobReclamationApprovalRequired(properties);
  if (required === null) {
    throw new TimeAwareRegistryError(
      conflictCode,
      'GC job reclamation approval requirement is invalid.',
    );
  }
  const rawQuorum = properties['reclamation_approval_quorum'];
  let quorum: number | null = null;
  if (rawQuorum !== undefined) {
    if (
      typeof rawQuorum !== 'number' ||
      !Number.isSafeInteger(rawQuorum) ||
      rawQuorum < 1 ||
      rawQuorum > MAX_GC_RECLAMATION_APPROVAL_QUORUM
    ) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation approval quorum is invalid.',
      );
    }
    quorum = rawQuorum;
  }
  const rawPolicyId = properties['reclamation_approval_policy_id'];
  let policyId: string | null = null;
  if (rawPolicyId !== undefined) {
    if (
      typeof rawPolicyId !== 'string' ||
      !GC_RECLAMATION_APPROVAL_POLICY_ID_PATTERN.test(rawPolicyId)
    ) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation approval policy id is invalid.',
      );
    }
    policyId = rawPolicyId;
  }
  const rawPolicyVersion = properties['reclamation_approval_policy_version'];
  let policyVersion: string | null = null;
  if (rawPolicyVersion !== undefined) {
    if (
      typeof rawPolicyVersion !== 'string' ||
      rawPolicyVersion.length === 0 ||
      rawPolicyVersion.length > 200 ||
      hasLoneSurrogate(rawPolicyVersion)
    ) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation approval policy version is invalid.',
      );
    }
    policyVersion = rawPolicyVersion;
  }
  const rawPolicySha = properties['reclamation_approval_policy_sha256'];
  let policySha256: string | null = null;
  if (rawPolicySha !== undefined) {
    if (typeof rawPolicySha !== 'string' || !SHA256_PATTERN.test(rawPolicySha)) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation approval policy sha256 is invalid.',
      );
    }
    policySha256 = rawPolicySha;
  }
  const rawRequireSignatures = properties['reclamation_approval_require_signatures'];
  if (rawRequireSignatures !== undefined && typeof rawRequireSignatures !== 'boolean') {
    throw new TimeAwareRegistryError(
      conflictCode,
      'GC job reclamation approval signature requirement is invalid.',
    );
  }
  const requireSignatures = rawRequireSignatures === true;
  const rawAllowed = properties['reclamation_approval_allowed_key_refs'];
  let allowedKeyRefs: string[] = [];
  if (rawAllowed !== undefined) {
    if (!Array.isArray(rawAllowed) || rawAllowed.length === 0 || rawAllowed.length > 64) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation approval allowed key refs are invalid.',
      );
    }
    const seen = new Set<string>();
    for (const item of rawAllowed) {
      if (
        typeof item !== 'string' ||
        item.length === 0 ||
        item.length > 500 ||
        hasLoneSurrogate(item) ||
        seen.has(item)
      ) {
        throw new TimeAwareRegistryError(
          conflictCode,
          'GC job reclamation approval allowed key refs are invalid.',
        );
      }
      seen.add(item);
    }
    allowedKeyRefs = [...seen].sort();
  }
  if (!required) {
    if (
      quorum !== null ||
      policyId !== null ||
      policyVersion !== null ||
      policySha256 !== null ||
      requireSignatures ||
      rawAllowed !== undefined
    ) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation approval configuration is inconsistent.',
      );
    }
    return {
      required: false,
      mode: 'none',
      quorum: 0,
      policyId: null,
      policyVersion: null,
      policySha256: null,
      requireSignatures: false,
      allowedKeyRefs: [],
    };
  }
  if (policyId !== null && policyVersion !== null) {
    throw new TimeAwareRegistryError(
      conflictCode,
      'GC job reclamation approval cannot bind both a deployment policy id and a policy package version.',
    );
  }
  if (policyVersion !== null) {
    if (policySha256 === null || quorum === null) {
      throw new TimeAwareRegistryError(
        conflictCode,
        'GC job reclamation approval policy package is missing its snapshot.',
      );
    }
  } else if (policySha256 !== null) {
    throw new TimeAwareRegistryError(
      conflictCode,
      'GC job reclamation approval policy sha256 is inconsistent.',
    );
  }
  if (allowedKeyRefs.length > 0 && !requireSignatures) {
    throw new TimeAwareRegistryError(
      conflictCode,
      'GC job reclamation approval allowed key refs require signature enforcement.',
    );
  }
  if (quorum !== null) {
    return {
      required: true,
      mode: 'quorum',
      quorum,
      policyId,
      policyVersion,
      policySha256,
      requireSignatures,
      allowedKeyRefs,
    };
  }
  if (policyId !== null || policyVersion !== null) {
    throw new TimeAwareRegistryError(
      conflictCode,
      'GC job reclamation approval policy is missing its quorum snapshot.',
    );
  }
  return {
    required: true,
    mode: 'latest',
    quorum: 1,
    policyId: null,
    policyVersion: null,
    policySha256: null,
    requireSignatures,
    allowedKeyRefs: [],
  };
}

function hasGcPendingReclamationApproval(properties: Record<string, unknown>): boolean {
  return Object.prototype.hasOwnProperty.call(
    properties,
    GC_JOB_PENDING_RECLAMATION_APPROVAL_KEY,
  );
}

function readGcJobReclamationApprovalVersion(
  properties: Record<string, unknown>,
): number | null {
  const raw = properties['reclamation_approval_version'];
  if (raw === undefined) return 0;
  return Number.isSafeInteger(raw) &&
    (raw as number) >= 0 &&
    (raw as number) <= MAX_GC_JOB_RECLAMATION_APPROVAL_VERSION
    ? (raw as number)
    : null;
}

function readGcJobReclamationApprovalRequired(
  properties: Record<string, unknown>,
): boolean | null {
  const raw = properties['reclamation_approval_required'];
  if (raw === undefined) return false;
  return typeof raw === 'boolean' ? raw : null;
}

function parseGcReclamationApprovalSignatureSnapshot(
  raw: unknown,
): GcReclamationApprovalSignatureSnapshot | null {
  if (!isPlainRecord(raw)) return null;
  const keys = Object.keys(raw).sort().join(',');
  if (
    keys !== 'algorithm,key_ref,payload_sha256,signature' &&
    keys !== 'algorithm,key_ref,keyless,payload_sha256,signature'
  ) {
    return null;
  }
  const key_ref = raw['key_ref'];
  const algorithm = raw['algorithm'];
  const signature = raw['signature'];
  const payload_sha256 = raw['payload_sha256'];
  if (
    typeof key_ref !== 'string' ||
    key_ref.length === 0 ||
    key_ref.length > 500 ||
    hasLoneSurrogate(key_ref) ||
    typeof algorithm !== 'string' ||
    algorithm.length === 0 ||
    algorithm.length > 100 ||
    hasLoneSurrogate(algorithm) ||
    typeof signature !== 'string' ||
    signature.length === 0 ||
    signature.length > 20_000 ||
    hasLoneSurrogate(signature) ||
    typeof payload_sha256 !== 'string' ||
    !SHA256_PATTERN.test(payload_sha256)
  ) {
    return null;
  }
  if (keys === 'algorithm,key_ref,payload_sha256,signature') {
    return { key_ref, algorithm, signature, payload_sha256 };
  }
  const rawKeyless = raw['keyless'];
  if (
    !isPlainRecord(rawKeyless) ||
    Object.keys(rawKeyless).sort().join(',') !==
      'bundle_sha256,identity,issuer'
  ) {
    return null;
  }
  const identity = rawKeyless['identity'];
  const issuer = rawKeyless['issuer'];
  const bundle_sha256 = rawKeyless['bundle_sha256'];
  if (
    !isValidGcApprovalKeylessIdentity(identity) ||
    !isValidGcApprovalKeylessIssuer(issuer) ||
    typeof bundle_sha256 !== 'string' ||
    !SHA256_PATTERN.test(bundle_sha256) ||
    identity !== key_ref
  ) {
    return null;
  }
  return {
    key_ref,
    algorithm,
    signature,
    payload_sha256,
    keyless: { identity, issuer, bundle_sha256 },
  };
}

function parseGcReclamationApprovalFields(
  raw: Record<string, unknown>,
): GcPendingReclamationApproval | null {
  const approvalVersion = raw['approval_version'];
  const executionVersion = raw['execution_version'];
  const planDigest = raw['plan_digest'];
  const author = raw['author'];
  const decision = raw['decision'];
  const recordedAt = raw['recorded_at'];
  const note = raw['note'];
  const rawSignature = raw['signature'];
  let signature: GcReclamationApprovalSignatureSnapshot | undefined;
  if (rawSignature !== undefined) {
    const parsedSignature = parseGcReclamationApprovalSignatureSnapshot(rawSignature);
    if (!parsedSignature) return null;
    signature = parsedSignature;
  }
  if (
    typeof approvalVersion !== 'number' ||
    !Number.isSafeInteger(approvalVersion) ||
    approvalVersion < 1 ||
    approvalVersion > MAX_GC_JOB_RECLAMATION_APPROVAL_VERSION ||
    !isNonNegativeSafeInteger(executionVersion) ||
    executionVersion > MAX_GC_JOB_EXECUTION_VERSION ||
    typeof planDigest !== 'string' ||
    !SHA256_PATTERN.test(planDigest) ||
    typeof author !== 'string' ||
    author.length === 0 ||
    author.length > 200 ||
    hasLoneSurrogate(author) ||
    (decision !== 'approved' && decision !== 'rejected') ||
    (note !== undefined &&
      (typeof note !== 'string' ||
        note.length === 0 ||
        note.length > 1000 ||
        hasLoneSurrogate(note))) ||
    !isIsoTimestampString(recordedAt)
  ) {
    return null;
  }
  return {
    approval_version: approvalVersion,
    execution_version: executionVersion,
    plan_digest: planDigest,
    author,
    decision,
    ...(note !== undefined ? { note } : {}),
    ...(signature !== undefined ? { signature } : {}),
    recorded_at: recordedAt,
  };
}

function parseGcPendingReclamationApproval(
  job: GraphNode,
  conflictCode: string,
): GcPendingReclamationApproval {
  requireGcJobIdentity(job, undefined, conflictCode);
  if (job.properties['status'] !== 'completed') {
    throw new TimeAwareRegistryError(
      conflictCode,
      'GC job pending reclamation approval requires completed status.',
    );
  }
  const raw = job.properties[GC_JOB_PENDING_RECLAMATION_APPROVAL_KEY];
  if (!isPlainRecord(raw)) {
    throw new TimeAwareRegistryError(
      conflictCode,
      'GC job pending reclamation approval state is invalid.',
    );
  }
  if (!gcApprovalPropertyKeysValid(raw, GC_PENDING_APPROVAL_MANDATORY_KEYS)) {
    throw new TimeAwareRegistryError(
      conflictCode,
      'GC job pending reclamation approval state is invalid.',
    );
  }
  const parsed = parseGcReclamationApprovalFields(raw);
  if (!parsed) {
    throw new TimeAwareRegistryError(
      conflictCode,
      'GC job pending reclamation approval state is invalid.',
    );
  }
  const currentVersion = readGcJobReclamationApprovalVersion(job.properties);
  const currentExecutionVersion = readGcJobCommittedExecutionVersion(job.properties);
  if (
    currentVersion === null ||
    currentExecutionVersion === null ||
    parsed.approval_version !== currentVersion + 1 ||
    parsed.execution_version !== currentExecutionVersion
  ) {
    throw new TimeAwareRegistryError(
      conflictCode,
      'GC job pending reclamation approval does not match current job versions.',
    );
  }
  return parsed;
}

function parseGcJobReclamationApprovalRecord(
  node: GraphNode,
  expected: { jobId: string; jobUrn: string; version: number },
): GcReclamationApprovalRecordSnapshot | null {
  if (node.entity_type !== 'GC_JOB_RECLAMATION_APPROVAL') return null;
  if (node.urn !== gcJobReclamationApprovalUrn(expected.jobId, expected.version)) return null;
  const properties = node.properties;
  if (!gcApprovalPropertyKeysValid(properties, GC_RECORD_APPROVAL_MANDATORY_KEYS)) {
    return null;
  }
  if (
    properties['job_id'] !== expected.jobId ||
    properties['job_urn'] !== expected.jobUrn ||
    properties['approval_version'] !== expected.version
  ) {
    return null;
  }
  const parsed = parseGcReclamationApprovalFields(properties);
  if (!parsed || parsed.approval_version !== expected.version) return null;
  return { job_id: expected.jobId, job_urn: expected.jobUrn, ...parsed };
}

function approvalSummaryFromRecord(
  record: GcReclamationApprovalRecordSnapshot,
  signatureVerified = false,
): TimeAwareGcReclamationApprovalSummary {
  return {
    approval_version: record.approval_version,
    execution_version: record.execution_version,
    plan_digest: record.plan_digest,
    author: record.author,
    decision: record.decision,
    ...(record.note !== undefined ? { note: record.note } : {}),
    ...(record.signature
      ? {
          signature: {
            key_ref: record.signature.key_ref,
            algorithm: record.signature.algorithm,
            signature: record.signature.signature,
            payload_sha256: record.signature.payload_sha256,
            ...(record.signature.keyless
              ? { keyless: { ...record.signature.keyless } }
              : {}),
            verified: signatureVerified,
          },
        }
      : {}),
    recorded_at: record.recorded_at,
  };
}

function gcApprovalSignatureInputMatchesSnapshot(
  snapshot: GcReclamationApprovalSignatureSnapshot | undefined,
  input: TimeAwareGcJobReclamationApprovalInput['signature'],
): boolean {
  if (!snapshot && !input) return true;
  if (!snapshot || !input) return false;
  if (isGcApprovalKeylessSignatureInput(input)) {
    if (!snapshot.keyless) return false;
    const bundleBytes = serializeGcApprovalKeylessBundle(input.keyless_bundle);
    return (
      bundleBytes !== null &&
      sha256Hex(bundleBytes) === snapshot.keyless.bundle_sha256
    );
  }
  if (snapshot.keyless) return false;
  return (
    snapshot.key_ref === input.key_ref &&
    snapshot.algorithm === input.algorithm &&
    snapshot.signature === input.signature
  );
}

function gcApprovalSignatureSnapshotsEqual(
  left: GcReclamationApprovalSignatureSnapshot | undefined,
  right: GcReclamationApprovalSignatureSnapshot | undefined,
): boolean {
  if (!left && !right) return true;
  if (!left || !right) return false;
  if (
    left.key_ref !== right.key_ref ||
    left.algorithm !== right.algorithm ||
    left.signature !== right.signature ||
    left.payload_sha256 !== right.payload_sha256 ||
    Boolean(left.keyless) !== Boolean(right.keyless)
  ) {
    return false;
  }
  if (left.keyless && right.keyless) {
    return (
      left.keyless.identity === right.keyless.identity &&
      left.keyless.issuer === right.keyless.issuer &&
      left.keyless.bundle_sha256 === right.keyless.bundle_sha256
    );
  }
  return true;
}

function gcPendingReclamationApprovalMatchesInput(
  pending: GcPendingReclamationApproval,
  input: TimeAwareGcJobReclamationApprovalInput,
): boolean {
  return (
    pending.approval_version > 0 &&
    pending.execution_version === input.expected_execution_version &&
    pending.plan_digest === input.expected_plan_digest &&
    pending.author === input.author &&
    pending.decision === input.decision &&
    pending.note === input.note &&
    gcApprovalSignatureInputMatchesSnapshot(pending.signature, input.signature)
  );
}

function gcApprovalRecordMatchesDecision(
  record: GcReclamationApprovalRecordSnapshot,
  input: TimeAwareGcJobReclamationApprovalInput,
): boolean {
  return (
    record.execution_version === input.expected_execution_version &&
    record.plan_digest === input.expected_plan_digest &&
    record.author === input.author &&
    record.decision === input.decision &&
    record.note === input.note &&
    gcApprovalSignatureInputMatchesSnapshot(record.signature, input.signature)
  );
}

function gcApprovalRecordMatchesPending(
  record: GcReclamationApprovalRecordSnapshot,
  pending: GcPendingReclamationApproval,
): boolean {
  return (
    record.approval_version === pending.approval_version &&
    record.execution_version === pending.execution_version &&
    record.plan_digest === pending.plan_digest &&
    record.author === pending.author &&
    record.decision === pending.decision &&
    record.note === pending.note &&
    gcApprovalSignatureSnapshotsEqual(record.signature, pending.signature) &&
    record.recorded_at === pending.recorded_at
  );
}

function isValidGcApprovalSignatureInput(
  signature: TimeAwareGcJobReclamationApprovalInput['signature'],
): boolean {
  if (!isPlainRecord(signature)) return false;
  const record = signature as Record<string, unknown>;
  const keys = Object.keys(record).sort().join(',');
  if (keys === 'keyless_bundle') {
    return serializeGcApprovalKeylessBundle(record['keyless_bundle']) !== null;
  }
  if (keys !== 'algorithm,key_ref,signature') return false;
  const keyRef = record['key_ref'];
  const algorithm = record['algorithm'];
  const value = record['signature'];
  return (
    isValidGcApprovalKeylessIdentity(keyRef) &&
    isValidGcApprovalKeylessAlgorithm(algorithm) &&
    isValidGcApprovalKeylessSignatureValue(value)
  );
}

function isGcApprovalKeylessSignatureInput(
  signature: TimeAwareGcJobReclamationApprovalInput['signature'],
): signature is TimeAwareGcReclamationApprovalKeylessSignatureInput {
  return (
    isPlainRecord(signature) &&
    Object.keys(signature).length === 1 &&
    Object.prototype.hasOwnProperty.call(signature, 'keyless_bundle')
  );
}

function serializeGcApprovalKeylessBundle(bundle: unknown): Buffer | null {
  if (!isPlainRecord(bundle)) return null;
  try {
    const bytes = Buffer.from(canonicalJsonString(bundle), 'utf8');
    if (bytes.length === 0 || bytes.length > MAX_GC_APPROVAL_KEYLESS_BUNDLE_BYTES) {
      return null;
    }
    return bytes;
  } catch {
    return null;
  }
}

function isValidGcApprovalKeylessIdentity(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= 500 &&
    !hasLoneSurrogate(value)
  );
}

function isValidGcApprovalKeylessIssuer(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= 500 &&
    !hasLoneSurrogate(value)
  );
}

function isValidGcApprovalKeylessAlgorithm(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= 100 &&
    !hasLoneSurrogate(value)
  );
}

function isValidGcApprovalKeylessSignatureValue(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= 20_000 &&
    !hasLoneSurrogate(value)
  );
}

function hasLoneSurrogate(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
      index += 1;
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) return true;
  }
  return false;
}

function isGcJobUrnForId(urn: string, jobId: string): boolean {
  if (hasLoneSurrogate(jobId)) return false;
  try {
    if (urn === gcJobUrn(jobId)) return true;
  } catch {
    // Fall through to the legacy raw URN form.
  }
  return urn === `urn:sg:gc-job:${jobId}`;
}

function requireGcJobIdentity(
  job: GraphNode,
  expectedJobId: string | undefined,
  conflictCode: string,
): string {
  const jobId = job.properties['job_id'];
  if (
    typeof jobId !== 'string' ||
    jobId.length === 0 ||
    !isGcJobUrnForId(job.urn, jobId) ||
    (expectedJobId !== undefined && jobId !== expectedJobId)
  ) {
    throw new TimeAwareRegistryError(conflictCode, 'GC job identity is invalid.');
  }
  return jobId;
}

function assertNoGcJobExecutionPointersOrPending(
  properties: Record<string, unknown>,
  conflictCode: string,
): void {
  if (
    properties['latest_execution_urn'] !== undefined ||
    properties['execution_count'] !== undefined ||
    hasGcPendingExecutionSnapshot(properties)
  ) {
    throw new TimeAwareRegistryError(
      conflictCode,
      'GC job latest execution state is inconsistent.',
    );
  }
}

function assertPlannedGcJobHasNoExecutionEvidence(
  properties: Record<string, unknown>,
  conflictCode: string,
): void {
  const evidenceKeys = [
    'executed_by',
    'executed_at',
    'execution_mode',
    'analyzed_root_count',
    'candidate_blob_count',
    'protected_blob_count',
    'blocker_count',
  ];
  if (
    properties['execution_version'] !== undefined ||
    properties['latest_execution_urn'] !== undefined ||
    properties['execution_count'] !== undefined ||
    hasGcPendingExecutionSnapshot(properties) ||
    evidenceKeys.some((key) => properties[key] !== undefined)
  ) {
    throw new TimeAwareRegistryError(
      conflictCode,
      'GC job planned state carries invalid execution evidence.',
    );
  }
}

function validateLegacyGcJobExecutionEvidence(
  properties: Record<string, unknown>,
  conflictCode: string,
): void {
  assertNoGcJobExecutionPointersOrPending(properties, conflictCode);
  const executedBy = properties['executed_by'];
  if (
    executedBy !== undefined &&
    (typeof executedBy !== 'string' || executedBy.length === 0 || executedBy.length > 200)
  ) {
    throw new TimeAwareRegistryError(conflictCode, 'GC job legacy executed_by is invalid.');
  }
  const executedAt = properties['executed_at'];
  if (executedAt !== undefined && !isIsoTimestampString(executedAt)) {
    throw new TimeAwareRegistryError(conflictCode, 'GC job legacy executed_at is invalid.');
  }
  const executionMode = properties['execution_mode'];
  if (executionMode !== undefined && executionMode !== 'plan_only') {
    throw new TimeAwareRegistryError(conflictCode, 'GC job legacy execution_mode is invalid.');
  }
  for (const key of [
    'analyzed_root_count',
    'candidate_blob_count',
    'protected_blob_count',
    'blocker_count',
  ]) {
    const value = properties[key];
    if (value !== undefined && !isNonNegativeSafeInteger(value)) {
      throw new TimeAwareRegistryError(
        conflictCode,
        `GC job legacy ${key} is invalid.`,
      );
    }
  }
}

function parseGcJobRootSummary(value: unknown): GcJobRootSummary | null {
  if (!isPlainRecord(value)) return null;
  if (Object.keys(value).sort().join(',') !== GC_JOB_ROOT_SUMMARY_KEYS) return null;
  const retentionRootUrn = value['retention_root_urn'];
  if (
    typeof retentionRootUrn !== 'string' ||
    !retentionRootUrn.startsWith(RETENTION_ROOT_URN_PREFIX) ||
    retentionRootUrn.length <= RETENTION_ROOT_URN_PREFIX.length ||
    retentionRootUrn.length > 1024
  ) {
    return null;
  }
  const candidateBlobCount = value['candidate_blob_count'];
  const protectedBlobCount = value['protected_blob_count'];
  const blockerCount = value['blocker_count'];
  if (
    !isNonNegativeSafeInteger(candidateBlobCount) ||
    !isNonNegativeSafeInteger(protectedBlobCount) ||
    !isNonNegativeSafeInteger(blockerCount)
  ) {
    return null;
  }
  return {
    retention_root_urn: retentionRootUrn,
    candidate_blob_count: candidateBlobCount,
    protected_blob_count: protectedBlobCount,
    blocker_count: blockerCount,
  };
}

function parseGcJobExecutionSnapshotProperties(
  properties: unknown,
  expected: { jobId: string; jobUrn: string; version: number },
): GcJobExecutionSnapshot | null {
  if (!isPlainRecord(properties)) return null;
  if (Object.keys(properties).sort().join(',') !== GC_JOB_EXECUTION_PROPERTY_KEYS) return null;
  if (properties['job_id'] !== expected.jobId) return null;
  if (properties['job_urn'] !== expected.jobUrn) return null;
  if (properties['execution_version'] !== expected.version) return null;
  const operation = properties['operation'];
  if (expected.version === 1) {
    if (operation !== 'execute' && operation !== 'replan') return null;
  } else if (operation !== 'replan') {
    return null;
  }
  if (properties['execution_mode'] !== 'plan_only') return null;
  const author = properties['author'];
  if (typeof author !== 'string' || author.length === 0 || author.length > 200) return null;
  const recordedAt = properties['recorded_at'];
  if (!isIsoTimestampString(recordedAt)) return null;
  const analyzedRootCount = properties['analyzed_root_count'];
  const candidateBlobCount = properties['candidate_blob_count'];
  const protectedBlobCount = properties['protected_blob_count'];
  const blockerCount = properties['blocker_count'];
  if (
    !isNonNegativeSafeInteger(analyzedRootCount) ||
    !isNonNegativeSafeInteger(candidateBlobCount) ||
    !isNonNegativeSafeInteger(protectedBlobCount) ||
    !isNonNegativeSafeInteger(blockerCount)
  ) {
    return null;
  }
  const rawSummaries = properties['root_summaries'];
  if (!Array.isArray(rawSummaries)) return null;
  const rootSummaries: GcJobRootSummary[] = [];
  for (const rawSummary of rawSummaries) {
    const parsed = parseGcJobRootSummary(rawSummary);
    if (!parsed) return null;
    rootSummaries.push(parsed);
  }
  const seenRootUrns = new Set<string>();
  let sortedByCodeUnit = true;
  let sortedByLocale = true;
  for (let index = 0; index < rootSummaries.length; index += 1) {
    const current = rootSummaries[index]!;
    if (seenRootUrns.has(current.retention_root_urn)) return null;
    seenRootUrns.add(current.retention_root_urn);
    if (index === 0) continue;
    const previous = rootSummaries[index - 1]!;
    if (previous.retention_root_urn >= current.retention_root_urn) {
      sortedByCodeUnit = false;
    }
    if (previous.retention_root_urn.localeCompare(current.retention_root_urn) > 0) {
      sortedByLocale = false;
    }
  }
  if (!sortedByCodeUnit && !sortedByLocale) return null;
  if (analyzedRootCount !== rootSummaries.length) return null;
  let candidateSum = 0;
  let protectedSum = 0;
  let blockerSum = 0;
  for (const summary of rootSummaries) {
    candidateSum += summary.candidate_blob_count;
    protectedSum += summary.protected_blob_count;
    blockerSum += summary.blocker_count;
  }
  if (
    candidateSum !== candidateBlobCount ||
    protectedSum !== protectedBlobCount ||
    blockerSum !== blockerCount
  ) {
    return null;
  }
  return {
    job_id: expected.jobId,
    job_urn: expected.jobUrn,
    execution_version: expected.version,
    operation,
    execution_mode: 'plan_only',
    author,
    recorded_at: recordedAt,
    analyzed_root_count: analyzedRootCount,
    candidate_blob_count: candidateBlobCount,
    protected_blob_count: protectedBlobCount,
    blocker_count: blockerCount,
    root_summaries: rootSummaries,
  };
}

function parseGcJobExecutionSnapshot(
  node: GraphNode,
  expected: { jobId: string; jobUrn: string; version: number },
): GcJobExecutionSnapshot | null {
  if (node.entity_type !== 'GC_JOB_EXECUTION') return null;
  if (node.urn !== gcJobExecutionUrn(expected.jobId, expected.version)) return null;
  return parseGcJobExecutionSnapshotProperties(node.properties, expected);
}

function gcJobLatestStateMatchesSnapshot(
  properties: Record<string, unknown>,
  snapshot: GcJobExecutionSnapshot,
  version: number,
): boolean {
  return (
    isGcJobExecutionBearingStatus(properties['status']) &&
    properties['execution_version'] === version &&
    properties['execution_count'] === version &&
    properties['latest_execution_urn'] ===
      gcJobExecutionUrn(snapshot.job_id, snapshot.execution_version) &&
    properties['executed_by'] === snapshot.author &&
    properties['executed_at'] === snapshot.recorded_at &&
    properties['execution_mode'] === snapshot.execution_mode &&
    properties['analyzed_root_count'] === snapshot.analyzed_root_count &&
    properties['candidate_blob_count'] === snapshot.candidate_blob_count &&
    properties['protected_blob_count'] === snapshot.protected_blob_count &&
    properties['blocker_count'] === snapshot.blocker_count
  );
}

function workspaceStatusOf(properties: Record<string, unknown>): unknown {
  const value = properties['status'];
  return value === undefined ? 'active' : value;
}

// Fail safe for malformed records: only explicit terminal lifecycle states
// stop blocking GC; legacy workspaces (no status) and unknown values still block.
function workspaceBlocksGc(properties: Record<string, unknown>): boolean {
  const status = workspaceStatusOf(properties);
  return status !== 'promoted' && status !== 'abandoned' && status !== 'expired';
}

function optionalPropertyMatches(
  properties: Record<string, unknown>,
  key: string,
  expected: string | undefined,
): boolean {
  const current = properties[key];
  if (expected === undefined) return current === undefined;
  return current === expected;
}

function isWorkspaceHistorySnapshotForWorkspace(
  node: GraphNode,
  expected: {
    workspaceUrn: string;
    workspaceId: string;
    pointerVersion: number;
    targetCommitUrn: string;
    status: TimeAwareWorkspaceStatus;
  },
): boolean {
  if (node.entity_type !== 'POINTER_HISTORY') return false;
  const properties = node.properties;
  return (
    properties['pointer_kind'] === 'WORKSPACE' &&
    properties['pointer_urn'] === expected.workspaceUrn &&
    properties['pointer_name'] === expected.workspaceId &&
    properties['pointer_version'] === expected.pointerVersion &&
    properties['target_commit_urn'] === expected.targetCommitUrn &&
    properties['status'] === expected.status
  );
}

function isMatchingWorkspaceHistory(
  node: GraphNode,
  expected: {
    workspaceUrn: string;
    workspaceId: string;
    pointerVersion: number;
    operation: 'create' | 'baseline' | 'transition';
    previousTargetUrn: string | null;
    targetCommitUrn: string;
    previousStatus: TimeAwareWorkspaceStatus | null;
    status: TimeAwareWorkspaceStatus;
    promotionPath?: string | undefined;
    author: string;
    temporal: Record<string, string>;
  },
): boolean {
  if (!isWorkspaceHistorySnapshotForWorkspace(node, expected)) return false;
  const properties = node.properties;
  if (
    properties['operation'] !== expected.operation ||
    properties['previous_target_urn'] !== expected.previousTargetUrn ||
    properties['previous_status'] !== expected.previousStatus ||
    properties['promotion_path'] !== (expected.promotionPath ?? null) ||
    properties['author'] !== expected.author ||
    !temporalPropertiesMatch(properties, expected.temporal)
  ) {
    return false;
  }
  return true;
}

function workspaceTransitionProperties(
  workspace: GraphNode,
  promotionPath: string | undefined,
  historyEntry: GraphNode,
  pointerVersion: number,
  status: TimeAwareWorkspaceStatus,
): Record<string, unknown> {
  const recordedAt =
    typeof historyEntry.properties['recorded_at'] === 'string'
      ? historyEntry.properties['recorded_at']
      : nowIso();
  const nextProperties: Record<string, unknown> = {
    ...workspace.properties,
    status,
    pointer_version: pointerVersion,
    updated_at: recordedAt,
  };
  if (promotionPath !== undefined) {
    nextProperties['promotion_path'] = promotionPath;
  }
  for (const key of ['transaction_time', 'valid_from', 'valid_to'] as const) {
    const value = historyEntry.properties[key];
    if (typeof value === 'string') nextProperties[key] = value;
    else delete nextProperties[key];
  }
  return nextProperties;
}

function pointerVersionOf(properties: Record<string, unknown>): number {
  const value = properties['pointer_version'];
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1 ? value : 1;
}

function existingTemporalProperties(properties: Record<string, unknown>): Record<string, string> {
  const temporal: Record<string, string> = {};
  for (const key of ['transaction_time', 'valid_from', 'valid_to'] as const) {
    const value = properties[key];
    if (typeof value === 'string') temporal[key] = value;
  }
  return temporal;
}

function temporalPropertiesMatch(
  existing: Record<string, unknown>,
  expected: Record<string, string>,
): boolean {
  for (const key of ['transaction_time', 'valid_from', 'valid_to'] as const) {
    if (existing[key] !== expected[key]) return false;
  }
  return true;
}

function isMatchingRefHistory(
  node: GraphNode,
  expected: {
    refUrn: string;
    refName: string;
    pointerVersion: number;
    targetCommitUrn: string;
    author: string;
    temporal: Record<string, string>;
    requireMoveOperation: boolean;
    previousTargetUrn?: string | null;
    recordedAt?: string;
  },
): boolean {
  if (node.entity_type !== 'POINTER_HISTORY') return false;
  const properties = node.properties;
  if (
    properties['pointer_kind'] !== 'REF' ||
    properties['pointer_urn'] !== expected.refUrn ||
    properties['pointer_name'] !== expected.refName ||
    properties['pointer_version'] !== expected.pointerVersion ||
    properties['target_commit_urn'] !== expected.targetCommitUrn ||
    properties['author'] !== expected.author ||
    !temporalPropertiesMatch(properties, expected.temporal)
  ) {
    return false;
  }
  if (
    expected.recordedAt !== undefined &&
    properties['recorded_at'] !== expected.recordedAt
  ) {
    return false;
  }
  const operation = properties['operation'];
  if (expected.requireMoveOperation) {
    if (operation !== 'move') return false;
  } else if (operation !== 'create' && operation !== 'baseline') {
    return false;
  }
  if (
    expected.previousTargetUrn !== undefined &&
    properties['previous_target_urn'] !== expected.previousTargetUrn
  ) {
    return false;
  }
  return true;
}

function refMoveProperties(
  ref: GraphNode,
  refName: string,
  historyEntry: GraphNode,
  pointerVersion: number,
): Record<string, unknown> {
  const recordedAt =
    typeof historyEntry.properties['recorded_at'] === 'string'
      ? historyEntry.properties['recorded_at']
      : nowIso();
  const nextProperties: Record<string, unknown> = {
    ...ref.properties,
    ref_name: refName,
    author:
      typeof historyEntry.properties['author'] === 'string'
        ? historyEntry.properties['author']
        : ref.properties['author'],
    updated_at: recordedAt,
    pointer_version: pointerVersion,
  };
  for (const key of ['transaction_time', 'valid_from', 'valid_to'] as const) {
    const value = historyEntry.properties[key];
    if (typeof value === 'string') nextProperties[key] = value;
    else delete nextProperties[key];
  }
  return nextProperties;
}

function decodeArtifactInput(content: string, encoding: 'utf8' | 'base64'): Uint8Array {
  return encoding === 'base64' ? Buffer.from(content, 'base64') : Buffer.from(content, 'utf8');
}

function listType(graph: GraphStore, entity_type: GraphNode['entity_type'], temporal?: TimeAwareTemporalQuery) {
  return graph
    .listNodesByType(entity_type)
    .then((nodes) => nodes.filter((node) => !temporal || matchesTemporalQuery(node, temporal)).map(toSummary));
}

function toSummary(node: GraphNode): TimeAwareSummary {
  return {
    urn: node.urn,
    properties: node.properties,
  };
}

function mapNode(node: GraphNode | null): TimeAwareSummary | null {
  return node ? toSummary(node) : null;
}

function requiredSummary(node: GraphNode | null, code: string): TimeAwareSummary {
  if (!node) throw new TimeAwareRegistryError(code, `Failed to create ${code}.`);
  return toSummary(node);
}

function sameProperties(a: Record<string, unknown>, b: Record<string, unknown>) {
  return JSON.stringify(a) === JSON.stringify(b);
}

function validatedWorkspaceExpiry(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 100 ||
    parseInstant(value) === null
  ) {
    throw new TimeAwareRegistryError(
      'WORKSPACE_EXPIRY_INVALID',
      'expires_at must be an ISO-like datetime of at most 100 characters.',
    );
  }
  return value;
}

function assertWorkspaceExpiryElapsed(workspace: GraphNode, evaluatedAtIso?: string): void {
  const expiresAt = workspace.properties['expires_at'];
  if (
    typeof expiresAt !== 'string' ||
    expiresAt.length === 0 ||
    expiresAt.length > 100 ||
    parseInstant(expiresAt) === null
  ) {
    throw new TimeAwareRegistryError(
      'WORKSPACE_EXPIRY_CONFLICT',
      'Workspace cannot expire without a valid expires_at.',
    );
  }
  const now = parseInstant(evaluatedAtIso ?? nowIso());
  if (now === null || now < parseInstant(expiresAt)!) {
    throw new TimeAwareRegistryError(
      'WORKSPACE_EXPIRY_CONFLICT',
      'Workspace has not reached expires_at yet.',
    );
  }
}

function validatedEvaluatedAt(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 100 ||
    parseInstant(value) === null
  ) {
    throw new TimeAwareRegistryError(
      'TIME_AWARE_TEMPORAL_INVALID',
      'evaluated_at must be an ISO-like datetime of at most 100 characters.',
    );
  }
  return value;
}

function validatedTemporalProperties(input: {
  transaction_time?: string;
  valid_from?: string;
  valid_to?: string;
}): Record<string, string> {
  const temporal: Record<string, string> = {};
  for (const key of ['transaction_time', 'valid_from', 'valid_to'] as const) {
    const value = input[key];
    if (value === undefined) continue;
    if (
      typeof value !== 'string' ||
      value.length === 0 ||
      value.length > 100 ||
      parseInstant(value) === null
    ) {
      throw new TimeAwareRegistryError(
        'TIME_AWARE_TEMPORAL_INVALID',
        `${key} must be an ISO-like datetime of at most 100 characters.`,
      );
    }
    temporal[key] = value;
  }
  if (temporal['valid_from'] !== undefined && temporal['valid_to'] !== undefined) {
    const from = parseInstant(temporal['valid_from'])!;
    const to = parseInstant(temporal['valid_to'])!;
    if (from >= to) {
      throw new TimeAwareRegistryError(
        'TIME_AWARE_TEMPORAL_INVALID',
        'valid_from must be before valid_to.',
      );
    }
  }
  return temporal;
}

function matchesTemporalProperties(
  properties: Record<string, unknown>,
  temporal?: TimeAwareTemporalQuery,
) {
  if (!temporal) return true;

  const valid_at = parseInstant(temporal.valid_at);
  if (valid_at !== null) {
    const valid_from = parseInstantProperty(properties['valid_from']);
    const valid_to = parseInstantProperty(properties['valid_to']);
    if (valid_from !== null && valid_at < valid_from) return false;
    if (valid_to !== null && valid_at >= valid_to) return false;
  }

  const transaction_as_of = parseInstant(temporal.transaction_as_of);
  if (transaction_as_of !== null) {
    const transaction_time = parseInstantProperty(properties['transaction_time']);
    if (transaction_time !== null && transaction_time > transaction_as_of) return false;
  }

  return true;
}

function matchesTemporalQuery(node: GraphNode, temporal?: TimeAwareTemporalQuery) {
  return matchesTemporalProperties(node.properties, temporal);
}

function sameValues(a: string[], b: string[]) {
  return JSON.stringify([...new Set(a)].sort()) === JSON.stringify([...new Set(b)].sort());
}

function summarizeManifestDelta(
  baseItems: TimeAwareSummary[],
  targetItems: TimeAwareSummary[],
): TimeAwareCommitDiff['manifests'] {
  const baseByUrn = new Map(baseItems.map((item) => [item.urn, item]));
  const targetByUrn = new Map(targetItems.map((item) => [item.urn, item]));
  const unchanged: TimeAwareSummary[] = [];
  const removed: TimeAwareSummary[] = [];
  const added: TimeAwareSummary[] = [];
  for (const item of baseItems) {
    if (targetByUrn.has(item.urn)) unchanged.push(item);
    else removed.push(item);
  }
  for (const item of targetItems) {
    if (!baseByUrn.has(item.urn)) added.push(item);
  }
  const removedById = new Map<string, TimeAwareSummary[]>();
  const addedById = new Map<string, TimeAwareSummary[]>();
  const unpairedRemoved: TimeAwareSummary[] = [];
  const unpairedAdded: TimeAwareSummary[] = [];
  for (const item of removed) {
    const id = item.properties['manifest_id'];
    if (typeof id === 'string' && id.length > 0) {
      pushMapArray(removedById, id, item);
    } else {
      unpairedRemoved.push(item);
    }
  }
  for (const item of added) {
    const id = item.properties['manifest_id'];
    if (typeof id === 'string' && id.length > 0) {
      pushMapArray(addedById, id, item);
    } else {
      unpairedAdded.push(item);
    }
  }
  const changed: TimeAwareCommitDiff['manifests']['changed'] = [];
  const sortedIds = [...new Set([...removedById.keys(), ...addedById.keys()])].sort();
  for (const id of sortedIds) {
    const beforeItems = [...(removedById.get(id) ?? [])].sort((a, b) =>
      a.urn.localeCompare(b.urn),
    );
    const afterItems = [...(addedById.get(id) ?? [])].sort((a, b) =>
      a.urn.localeCompare(b.urn),
    );
    const paired = Math.min(beforeItems.length, afterItems.length);
    for (let index = 0; index < paired; index += 1) {
      changed.push({
        manifest_id: id,
        before: beforeItems[index]!,
        after: afterItems[index]!,
      });
    }
    unpairedRemoved.push(...beforeItems.slice(paired));
    unpairedAdded.push(...afterItems.slice(paired));
  }
  return {
    added: unpairedAdded.sort((a, b) => a.urn.localeCompare(b.urn)),
    removed: unpairedRemoved.sort((a, b) => a.urn.localeCompare(b.urn)),
    changed: changed.sort(
      (left, right) =>
        left.manifest_id.localeCompare(right.manifest_id) ||
        left.before.urn.localeCompare(right.before.urn) ||
        left.after.urn.localeCompare(right.after.urn),
    ),
    unchanged: unchanged.sort((a, b) => a.urn.localeCompare(b.urn)),
  };
}

function summarizeBlobDelta(
  baseItems: TimeAwareSummary[],
  targetItems: TimeAwareSummary[],
): TimeAwareBlobDelta {
  const baseByUrn = new Map(baseItems.map((item) => [item.urn, item]));
  const targetByUrn = new Map(targetItems.map((item) => [item.urn, item]));
  const unchanged: TimeAwareSummary[] = [];
  const removed: TimeAwareSummary[] = [];
  const added: TimeAwareSummary[] = [];
  for (const item of baseItems) {
    if (targetByUrn.has(item.urn)) unchanged.push(item);
    else removed.push(item);
  }
  for (const item of targetItems) {
    if (!baseByUrn.has(item.urn)) added.push(item);
  }
  const removedByPath = new Map<string, TimeAwareSummary[]>();
  const addedByPath = new Map<string, TimeAwareSummary[]>();
  const unpairedRemoved: TimeAwareSummary[] = [];
  const unpairedAdded: TimeAwareSummary[] = [];
  for (const item of removed) {
    const path = item.properties['original_path'];
    if (typeof path === 'string' && path.length > 0) {
      pushMapArray(removedByPath, path, item);
    } else {
      unpairedRemoved.push(item);
    }
  }
  for (const item of added) {
    const path = item.properties['original_path'];
    if (typeof path === 'string' && path.length > 0) {
      pushMapArray(addedByPath, path, item);
    } else {
      unpairedAdded.push(item);
    }
  }
  const changed: TimeAwareBlobDelta['changed'] = [];
  const sortedPaths = [...new Set([...removedByPath.keys(), ...addedByPath.keys()])].sort();
  for (const path of sortedPaths) {
    const beforeItems = [...(removedByPath.get(path) ?? [])].sort((a, b) =>
      a.urn.localeCompare(b.urn),
    );
    const afterItems = [...(addedByPath.get(path) ?? [])].sort((a, b) =>
      a.urn.localeCompare(b.urn),
    );
    const paired = Math.min(beforeItems.length, afterItems.length);
    for (let index = 0; index < paired; index += 1) {
      changed.push({
        original_path: path,
        before: beforeItems[index]!,
        after: afterItems[index]!,
      });
    }
    unpairedRemoved.push(...beforeItems.slice(paired));
    unpairedAdded.push(...afterItems.slice(paired));
  }
  return {
    added: unpairedAdded.sort((a, b) => a.urn.localeCompare(b.urn)),
    removed: unpairedRemoved.sort((a, b) => a.urn.localeCompare(b.urn)),
    changed: changed.sort(
      (left, right) =>
        left.original_path.localeCompare(right.original_path) ||
        left.before.urn.localeCompare(right.before.urn) ||
        left.after.urn.localeCompare(right.after.urn),
    ),
    unchanged: unchanged.sort((a, b) => a.urn.localeCompare(b.urn)),
  };
}

function pushMapArray<T>(map: Map<string, T[]>, key: string, value: T): void {
  const existing = map.get(key);
  if (existing) existing.push(value);
  else map.set(key, [value]);
}

function dedupeSummaries(items: TimeAwareSummary[]) {
  const byUrn = new Map<string, TimeAwareSummary>();
  for (const item of items) {
    byUrn.set(item.urn, item);
  }
  return [...byUrn.values()].sort((left, right) => left.urn.localeCompare(right.urn));
}

function toPlanItem(object: TimeAwareSummary, reasons: TimeAwareGcPlanReason[]): TimeAwareGcPlanItem {
  return {
    object,
    reasons,
  };
}

function globalCandidateReason(kind: 'blob' | 'manifest', urn: string): TimeAwareGcPlanReason {
  const label = kind === 'blob' ? 'Blob' : 'Manifest';
  return {
    code: `UNPROTECTED_${kind.toUpperCase()}`,
    detail: `${label} is not protected by any retention root under the current query scope.`,
    related_urns: [urn],
  };
}

function addOrigin(map: Map<string, Set<string>>, key: string, origin: string) {
  const existing = map.get(key);
  if (existing) {
    existing.add(origin);
  } else {
    map.set(key, new Set([origin]));
  }
}

function compact<T>(items: Array<T | null>): T[] {
  return items.filter((item): item is T => item !== null);
}

function dedupeBlockers(items: TimeAwareGcPlanBlocker[]) {
  const byKey = new Map<string, TimeAwareGcPlanBlocker>();
  for (const item of items) {
    byKey.set(`${item.blocker_kind}:${item.blocker.urn}`, item);
  }
  return [...byKey.values()].sort((left, right) =>
    `${left.blocker_kind}:${left.blocker.urn}`.localeCompare(`${right.blocker_kind}:${right.blocker.urn}`),
  );
}

function nowIso() {
  return new Date().toISOString();
}

function validatedTimelineTextFilter(
  value: string | undefined,
  label: string,
  maxLength: number,
): string | undefined {
  if (value === undefined) return undefined;
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > maxLength ||
    hasLoneSurrogate(value)
  ) {
    throw new TimeAwareRegistryError(
      'TIME_AWARE_QUERY_INVALID',
      `${label} must be a non-empty well-formed string of at most ${maxLength} characters.`,
    );
  }
  return value;
}

function validatedTimelineInstantFilter(
  value: string | undefined,
  label: string,
): number | null {
  if (value === undefined) return null;
  const parsed = parseInstant(value);
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 100 ||
    parsed === null
  ) {
    throw new TimeAwareRegistryError(
      'TIME_AWARE_QUERY_INVALID',
      `${label} must be an ISO-like datetime of at most 100 characters.`,
    );
  }
  return parsed;
}

function parseInstant(value?: string) {
  if (!value) return null;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? null : parsed;
}

function parseInstantProperty(value: unknown) {
  return typeof value === 'string' ? parseInstant(value) : null;
}
