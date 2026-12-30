import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import type { ArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import {
  artifactBlobUrn,
  artifactManifestUrn,
  commitUrn,
  gcJobUrn,
  pointerHistoryUrn,
  refUrn,
  retentionRootUrn,
  tagUrn,
  workspaceUrn,
} from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
import type { RegistryService } from '../../../registry/application/ports/registry-service.js';
import { TimeAwareRegistryError } from '../../../registry/application/time-aware/errors/time-aware-registry-error.js';
import type { TimeAwareRegistry } from '../../../registry/application/time-aware/ports/time-aware-registry.js';
import type { AuditPublisher } from '../../src/application/ports/audit-publisher.js';
import type { CognitiveService } from '../../src/application/ports/cognitive-service.js';
import type { PolicyService } from '../../src/application/ports/policy-service.js';
import type { RegistryConnector } from '../../src/application/ports/registry-connector.js';
import type {
  ExecutionContext,
  WarehouseConnector,
} from '../../src/application/ports/warehouse-connector.js';
import { ExecuteToolUseCase } from '../../src/application/usecases/execute-tool.js';
import {
  RegistryListCommitsInputSchema,
  RegistryListCommitsOutputSchema,
} from '../../src/contracts/tools/registry-list-commits.js';
import {
  RegistryGetCommitInputSchema,
  RegistryGetCommitOutputSchema,
} from '../../src/contracts/tools/registry-get-commit.js';
import {
  RegistryGetCommitDiffInputSchema,
  RegistryGetCommitDiffOutputSchema,
} from '../../src/contracts/tools/registry-get-commit-diff.js';
import {
  RegistryGetCommitAncestryInputSchema,
  RegistryGetCommitAncestryOutputSchema,
} from '../../src/contracts/tools/registry-get-commit-ancestry.js';
import {
  RegistryGetCommitDescendantsInputSchema,
  RegistryGetCommitDescendantsOutputSchema,
} from '../../src/contracts/tools/registry-get-commit-descendants.js';
import {
  RegistryGetCommitMergeBaseInputSchema,
  RegistryGetCommitMergeBaseOutputSchema,
} from '../../src/contracts/tools/registry-get-commit-merge-base.js';
import { RegistryGetCommitRangeOutputSchema } from '../../src/contracts/tools/registry-get-commit-range.js';
import {
  RegistryGetPointerTimelineInputSchema,
  RegistryGetPointerTimelineOutputSchema,
} from '../../src/contracts/tools/registry-get-pointer-timeline.js';
import {
  RegistryListRefsInputSchema,
  RegistryListRefsOutputSchema,
} from '../../src/contracts/tools/registry-list-refs.js';
import {
  RegistryGetRefInputSchema,
  RegistryGetRefOutputSchema,
} from '../../src/contracts/tools/registry-get-ref.js';
import {
  RegistryListRefHistoryInputSchema,
  RegistryListRefHistoryOutputSchema,
} from '../../src/contracts/tools/registry-list-ref-history.js';
import {
  RegistryListTagsInputSchema,
  RegistryListTagsOutputSchema,
} from '../../src/contracts/tools/registry-list-tags.js';
import {
  RegistryGetTagInputSchema,
  RegistryGetTagOutputSchema,
} from '../../src/contracts/tools/registry-get-tag.js';
import {
  RegistryListWorkspacesInputSchema,
  RegistryListWorkspacesOutputSchema,
} from '../../src/contracts/tools/registry-list-workspaces.js';
import {
  RegistryGetWorkspaceInputSchema,
  RegistryGetWorkspaceOutputSchema,
} from '../../src/contracts/tools/registry-get-workspace.js';
import {
  RegistryListWorkspaceHistoryInputSchema,
  RegistryListWorkspaceHistoryOutputSchema,
} from '../../src/contracts/tools/registry-list-workspace-history.js';
import {
  RegistryListArtifactManifestsInputSchema,
  RegistryListArtifactManifestsOutputSchema,
} from '../../src/contracts/tools/registry-list-artifact-manifests.js';
import {
  RegistryGetArtifactManifestInputSchema,
  RegistryGetArtifactManifestOutputSchema,
} from '../../src/contracts/tools/registry-get-artifact-manifest.js';
import {
  RegistryGetArtifactManifestDiffInputSchema,
  RegistryGetArtifactManifestDiffOutputSchema,
} from '../../src/contracts/tools/registry-get-artifact-manifest-diff.js';
import {
  RegistryListRetentionRootsInputSchema,
  RegistryListRetentionRootsOutputSchema,
} from '../../src/contracts/tools/registry-list-retention-roots.js';
import {
  RegistryAnalyzeRetentionRootInputSchema,
  RegistryAnalyzeRetentionRootOutputSchema,
} from '../../src/contracts/tools/registry-analyze-retention-root.js';
import {
  RegistryPreviewGcPlanInputSchema,
  RegistryPreviewGcPlanOutputSchema,
} from '../../src/contracts/tools/registry-preview-gc-plan.js';
import {
  RegistryListGcJobsInputSchema,
  RegistryListGcJobsOutputSchema,
} from '../../src/contracts/tools/registry-list-gc-jobs.js';
import {
  RegistryGetGcJobInputSchema,
  RegistryGetGcJobOutputSchema,
} from '../../src/contracts/tools/registry-get-gc-job.js';
import {
  RegistryListGcJobExecutionsInputSchema,
  RegistryListGcJobExecutionsOutputSchema,
} from '../../src/contracts/tools/registry-list-gc-job-executions.js';
import {
  RegistryGetGcJobReclamationPreviewInputSchema,
  RegistryGetGcJobReclamationPreviewOutputSchema,
} from '../../src/contracts/tools/registry-get-gc-job-reclamation-preview.js';
import {
  RegistryListGcJobReclamationsInputSchema,
  RegistryListGcJobReclamationsOutputSchema,
} from '../../src/contracts/tools/registry-list-gc-job-reclamations.js';
import {
  RegistryListGcJobReclamationApprovalsInputSchema,
  RegistryListGcJobReclamationApprovalsOutputSchema,
} from '../../src/contracts/tools/registry-list-gc-job-reclamation-approvals.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { buildTimeAwareReadCore } from '../../src/infrastructure/registry/time-aware-core.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import {
  REGISTRY_READ_GATE_OFF,
  RegistryReadGate,
} from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-time-aware-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const C0 = commitUrn('c0');
const C1 = commitUrn('c1');
const M1 = artifactManifestUrn('manifest-1');
const M2 = artifactManifestUrn('manifest-2');
const M3 = artifactManifestUrn('manifest-3');
const B1_SHA = 'a'.repeat(64);
const B2_SHA = 'b'.repeat(64);
const B1 = artifactBlobUrn(B1_SHA);
const B2 = artifactBlobUrn(B2_SHA);
const REF_MAIN = refUrn('main');
const TAG_RELEASE = tagUrn('release-1');
const WORKSPACE = workspaceUrn('team-alpha');
const ROOT_1 = retentionRootUrn('root-1');
const ROOT_2 = retentionRootUrn('root-2');
const JOB = gcJobUrn('job-1');

const summary = (urn: string, properties: Record<string, unknown> = {}) => ({
  urn,
  properties,
});

const commitDetails = {
  commit: summary(C1, { commit_id: 'c1' }),
  parent_commits: [summary(C0, { commit_id: 'c0' })],
  child_commits: [],
  manifests: [summary(M2)],
  blobs: [summary(B2)],
  refs: [summary(REF_MAIN)],
  tags: [summary(TAG_RELEASE)],
  workspaces: [summary(WORKSPACE)],
};

const commitDiff = {
  commit: summary(C1, { commit_id: 'c1' }),
  base_commit: summary(C0, { commit_id: 'c0' }),
  manifests: {
    added: [summary(M2)],
    removed: [summary(M1)],
    changed: [],
    unchanged: [],
  },
  blobs: {
    added: [summary(B2)],
    removed: [summary(B1)],
    changed: [],
    unchanged: [],
  },
};

const commitAncestry = {
  commit: summary(C1, { commit_id: 'c1' }),
  max_depth: 10,
  max_nodes: 200,
  truncated: false,
  ancestors: [{ commit: summary(C0, { commit_id: 'c0' }), depth: 1 }],
  parent_edges: [{ commit_urn: C1, parent_commit_urn: C0 }],
};

const commitDescendants = {
  commit: summary(C0, { commit_id: 'c0' }),
  max_depth: 10,
  max_nodes: 200,
  truncated: false,
  descendants: [{ commit: summary(C1, { commit_id: 'c1' }), depth: 1 }],
  child_edges: [{ parent_commit_urn: C0, child_commit_urn: C1 }],
};

const commitMergeBase = {
  commit: summary(C1, { commit_id: 'c1' }),
  other_commit: summary(C0, { commit_id: 'c0' }),
  max_depth: 10,
  max_nodes: 200,
  truncated: false,
  merge_bases: [
    {
      commit: summary(C0, { commit_id: 'c0' }),
      depth_from_commit: 1,
      depth_from_other: 0,
    },
  ],
};

const commitRange = {
  commit: summary(C1, { commit_id: 'c1' }),
  base_commit: summary(C0, { commit_id: 'c0' }),
  max_depth: 10,
  max_nodes: 200,
  truncated: false,
  commits: [{ commit: summary(C1, { commit_id: 'c1' }), depth: 0 }],
};

const pointerTimeline = {
  entries: [
    {
      pointer_kind: 'ref' as const,
      pointer_name: 'main',
      pointer_urn: REF_MAIN,
      pointer_version: 2,
      operation: 'move',
      author: 'alice',
      recorded_at: '2026-03-05T00:00:00.000Z',
      target_commit_urn: C1,
      previous_target_urn: C0,
      status: null,
      previous_status: null,
      history_entry: summary('urn:sg:pointer-history:ref:main:v2', {
        pointer_kind: 'REF',
        pointer_name: 'main',
        pointer_version: 2,
        operation: 'move',
        target_commit_urn: C1,
      }),
    },
    {
      pointer_kind: 'workspace' as const,
      pointer_name: 'team-alpha',
      pointer_urn: WORKSPACE,
      pointer_version: 2,
      operation: 'transition',
      author: 'alpha',
      recorded_at: '2026-03-04T00:00:00.000Z',
      target_commit_urn: C1,
      previous_target_urn: C1,
      status: 'promoted',
      previous_status: 'active',
      history_entry: summary('urn:sg:pointer-history:workspace:team-alpha:v2', {
        pointer_kind: 'WORKSPACE',
        pointer_name: 'team-alpha',
        pointer_version: 2,
        operation: 'transition',
        target_commit_urn: C1,
      }),
    },
  ],
  total: 2,
  limit: 50,
  offset: 0,
  has_more: false,
};

const manifestDiff = {
  manifest: summary(M2),
  base_manifest: summary(M1),
  blobs: {
    added: [summary(B2)],
    removed: [summary(B1)],
    changed: [],
    unchanged: [],
  },
};

const refDetails = {
  ref: summary(REF_MAIN),
  target_commit: summary(C1),
  target_commit_parents: [summary(C0)],
};

const refHistory = {
  ref: summary(REF_MAIN, { ref_name: 'main', pointer_version: 2 }),
  pointer_version: 2,
  history: [
    summary('urn:sg:pointer-history:ref:main:v1', {
      pointer_kind: 'REF',
      pointer_name: 'main',
      pointer_version: 1,
      operation: 'create',
      previous_target_urn: null,
      target_commit_urn: C1,
    }),
    summary('urn:sg:pointer-history:ref:main:v2', {
      pointer_kind: 'REF',
      pointer_name: 'main',
      pointer_version: 2,
      operation: 'move',
      previous_target_urn: C1,
      target_commit_urn: C0,
    }),
  ],
};

const tagDetails = {
  tag: summary(TAG_RELEASE),
  target_commit: summary(C1),
  target_commit_parents: [summary(C0)],
};

const workspaceDetails = {
  workspace: summary(WORKSPACE),
  base_commit: summary(C1),
  base_commit_parents: [summary(C0)],
};

const workspaceHistory = {
  workspace: summary(WORKSPACE, { workspace_id: 'team-alpha', status: 'promoted', pointer_version: 2 }),
  pointer_version: 2,
  history: [
    summary('urn:sg:pointer-history:workspace:team-alpha:v1', {
      pointer_kind: 'WORKSPACE',
      pointer_name: 'team-alpha',
      pointer_version: 1,
      operation: 'create',
      status: 'active',
      previous_status: null,
      target_commit_urn: C1,
    }),
    summary('urn:sg:pointer-history:workspace:team-alpha:v2', {
      pointer_kind: 'WORKSPACE',
      pointer_name: 'team-alpha',
      pointer_version: 2,
      operation: 'transition',
      status: 'promoted',
      previous_status: 'active',
      target_commit_urn: C1,
    }),
  ],
};

const analysis = {
  retention_root: summary(ROOT_1),
  direct_commits: [summary(C1)],
  reachable_commits: [summary(C0), summary(C1)],
  reachable_manifests: [summary(M1), summary(M2)],
  direct_blobs: [],
  reachable_blobs: [summary(B1), summary(B2)],
  refs: [summary(REF_MAIN)],
  tags: [summary(TAG_RELEASE)],
  workspaces: [summary(WORKSPACE)],
};

const gcPlan = {
  retention_root: summary(ROOT_1),
  protected_commits: [{ object: summary(C1), reasons: [] }],
  protected_manifests: [{ object: summary(M2), reasons: [] }],
  protected_blobs: [{ object: summary(B2), reasons: [] }],
  candidate_manifests: [{ object: summary(M3), reasons: [] }],
  candidate_blobs: [],
  blockers: [
    {
      blocker_kind: 'RETENTION_ROOT' as const,
      blocker: summary(ROOT_2),
      reasons: [{ code: 'overlap', detail: 'overlap', related_urns: [ROOT_2] }],
    },
  ],
};

const gcJobExecutions = {
  gc_job: summary(JOB, { job_id: 'job-1', status: 'completed', execution_version: 1 }),
  execution_version: 1,
  executions: [
    summary('urn:sg:gc-job-execution:job-1:v1', {
      job_id: 'job-1',
      job_urn: JOB,
      execution_version: 1,
      operation: 'execute',
      execution_mode: 'plan_only',
      author: 'alice',
      analyzed_root_count: 1,
      candidate_blob_count: 0,
      protected_blob_count: 1,
      blocker_count: 1,
    }),
  ],
};

const gcJobReclamationPreview = {
  gc_job: summary(JOB, {
    job_id: 'job-1',
    status: 'completed',
    execution_version: 1,
    reclamation_version: 0,
  }),
  execution_version: 1,
  reclamation_version: 0,
  plan_digest: 'a'.repeat(64),
  reclaimable: true,
  approval_required: true,
  approval_mode: 'quorum' as const,
  approval_quorum: 2,
  approval_approvers: ['bob', 'carol'],
  approval_policy_id: 'release-quorum',
  approval_policy_version: null,
  approval_policy_sha256: null,
  approval_require_signatures: false,
  approval_allowed_key_refs: [],
  approval_satisfied: true,
  approval: {
    approval_version: 1,
    execution_version: 1,
    plan_digest: 'a'.repeat(64),
    author: 'bob',
    decision: 'approved' as const,
    note: 'ticket-123',
    recorded_at: '2026-03-09T00:00:00Z',
  },
  candidate_blobs: [
    {
      urn: `urn:sg:artifact-blob:sha256:${'b'.repeat(64)}`,
      sha256: 'b'.repeat(64),
      size_bytes: 12,
    },
  ],
  candidate_count: 1,
  candidate_bytes: 12,
  blockers: gcPlan.blockers,
  guard_blockers: [
    {
      sha256: 'c'.repeat(64),
      code: 'REFERENCED',
      detail: 'Referenced by 1 graph record(s).',
    },
  ],
  grace_period_days: 0,
  grace_period_elapsed: true,
};

const gcJobReclamations = {
  gc_job: summary(JOB, {
    job_id: 'job-1',
    status: 'reclaimed',
    execution_version: 1,
    reclamation_version: 1,
  }),
  reclamation_version: 1,
  reclamations: [
    summary('urn:sg:gc-job-reclamation:job-1:v1', {
      job_id: 'job-1',
      job_urn: JOB,
      reclamation_version: 1,
      source_execution_version: 1,
      plan_digest: 'a'.repeat(64),
      author: 'bob',
      recorded_at: '2026-03-10T00:00:00Z',
      status: 'succeeded',
      candidate_count: 1,
      deleted_count: 1,
      not_found_count: 0,
      failed_count: 0,
      reclaimed_bytes: 12,
    }),
  ],
};

const gcJobReclamationApprovals = {
  gc_job: summary(JOB, {
    job_id: 'job-1',
    status: 'reclaimed',
    execution_version: 1,
    reclamation_version: 1,
    reclamation_approval_version: 1,
  }),
  approval_version: 1,
  approvals: [
    summary('urn:sg:gc-job-reclamation-approval:job-1:v1', {
      job_id: 'job-1',
      job_urn: JOB,
      approval_version: 1,
      execution_version: 1,
      plan_digest: 'a'.repeat(64),
      author: 'bob',
      decision: 'approved',
      note: 'ticket-123',
      recorded_at: '2026-03-09T00:00:00Z',
    }),
  ],
};

async function seedTimeAwareGraph() {
  const graph = new InMemoryGraphStore();
  await graph.upsertNode({
    urn: C0,
    entity_type: 'COMMIT',
    properties: {
      commit_id: 'c0',
      author: 'alice',
      message: 'parent commit',
      transaction_time: '2026-03-01T00:00:00Z',
      valid_from: '2026-03-01T00:00:00Z',
      valid_to: '2026-03-05T00:00:00Z',
    },
  });
  await graph.upsertNode({
    urn: C1,
    entity_type: 'COMMIT',
    properties: {
      commit_id: 'c1',
      author: 'alice',
      message: 'child commit',
      transaction_time: '2026-03-05T00:00:00Z',
      valid_from: '2026-03-05T00:00:00Z',
    },
  });
  await graph.upsertEdge({
    from_urn: C1,
    to_urn: C0,
    predicate: 'sg:parentCommit',
    properties: {},
  });
  for (const manifest of [M1, M2, M3]) {
    await graph.upsertNode({
      urn: manifest,
      entity_type: 'ARTIFACT_MANIFEST',
      properties: { manifest_id: manifest.split(':').pop(), author: 'alice' },
    });
  }
  for (const [blob, sha256] of [
    [B1, B1_SHA],
    [B2, B2_SHA],
  ] as const) {
    await graph.upsertNode({
      urn: blob,
      entity_type: 'ARTIFACT_BLOB',
      properties: { sha256, size_bytes: 5 },
    });
  }
  for (const [from, to, predicate] of [
    [C0, M1, 'sg:includesManifest'],
    [C1, M2, 'sg:includesManifest'],
    [M1, B1, 'sg:containsBlob'],
    [M2, B2, 'sg:containsBlob'],
  ] as const) {
    await graph.upsertEdge({ from_urn: from, to_urn: to, predicate, properties: {} });
  }
  await graph.upsertNode({
    urn: REF_MAIN,
    entity_type: 'REF',
    properties: { ref_name: 'main', author: 'alice' },
  });
  await graph.upsertEdge({
    from_urn: REF_MAIN,
    to_urn: C1,
    predicate: 'sg:pointsToCommit',
    properties: {},
  });
  await graph.upsertNode({
    urn: TAG_RELEASE,
    entity_type: 'TAG',
    properties: { tag_name: 'release-1', author: 'alice' },
  });
  await graph.upsertEdge({
    from_urn: TAG_RELEASE,
    to_urn: C1,
    predicate: 'sg:pointsToCommit',
    properties: {},
  });
  await graph.upsertNode({
    urn: WORKSPACE,
    entity_type: 'WORKSPACE',
    properties: { workspace_id: 'team-alpha', owner: 'alpha' },
  });
  await graph.upsertEdge({
    from_urn: WORKSPACE,
    to_urn: C1,
    predicate: 'sg:basedOnCommit',
    properties: {},
  });
  await graph.upsertNode({
    urn: ROOT_1,
    entity_type: 'RETENTION_ROOT',
    properties: { root_id: 'root-1', root_kind: 'release' },
  });
  await graph.upsertEdge({
    from_urn: ROOT_1,
    to_urn: C1,
    predicate: 'sg:keepsCommit',
    properties: {},
  });
  await graph.upsertNode({
    urn: ROOT_2,
    entity_type: 'RETENTION_ROOT',
    properties: { root_id: 'root-2', root_kind: 'secondary' },
  });
  await graph.upsertEdge({
    from_urn: ROOT_2,
    to_urn: C0,
    predicate: 'sg:keepsCommit',
    properties: {},
  });
  await graph.upsertNode({
    urn: JOB,
    entity_type: 'GC_JOB',
    properties: { job_id: 'job-1', author: 'alice', status: 'planned' },
  });
  await graph.upsertEdge({
    from_urn: JOB,
    to_urn: ROOT_1,
    predicate: 'sg:analyzesRetentionRoot',
    properties: {},
  });
  return graph;
}

describe('time-aware tool schemas', () => {
  it('validates temporal filters and identifiers', () => {
    for (const payload of [
      {},
      { valid_at: '2026-03-03T00:00:00Z' },
      { transaction_as_of: '2026-03-10T00:00:00.000Z' },
      { valid_at: '2026-03-03T00:00:00Z', transaction_as_of: '2026-03-10T00:00:00Z' },
    ]) {
      for (const schema of [
        RegistryListCommitsInputSchema,
        RegistryListRefsInputSchema,
        RegistryListTagsInputSchema,
        RegistryListWorkspacesInputSchema,
      ]) {
        expect(schema.safeParse(payload).success, JSON.stringify(payload)).toBe(true);
      }
    }
    for (const payload of [
      { commit_id: 'c1' },
      { commit_id: 'x'.repeat(500), valid_at: '2026-03-03T00:00:00Z' },
    ]) {
      expect(RegistryGetCommitInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      { commit_id: 'c1' },
      { commit_id: 'c1', base_commit_id: 'c0' },
      { commit_id: 'c1', base_commit_id: 'c0', valid_at: '2026-03-03T00:00:00Z' },
    ]) {
      expect(RegistryGetCommitDiffInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      {},
      { commit_id: '' },
      { commit_id: 'c1', base_commit_id: '' },
      { commit_id: 'c1', valid_at: 'not-a-date' },
    ]) {
      expect(RegistryGetCommitDiffInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      { commit_id: 'c1' },
      { commit_id: 'c1', max_depth: 1, max_nodes: 1 },
      {
        commit_id: 'c1',
        max_depth: 25,
        max_nodes: 500,
        valid_at: '2026-03-03T00:00:00Z',
        transaction_as_of: '2026-03-10T00:00:00Z',
      },
    ]) {
      expect(RegistryGetCommitAncestryInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      {},
      { commit_id: '' },
      { commit_id: 'c1', max_depth: 0 },
      { commit_id: 'c1', max_depth: 26 },
      { commit_id: 'c1', max_nodes: 0 },
      { commit_id: 'c1', max_nodes: 501 },
      { commit_id: 'c1', valid_at: 'not-a-date' },
    ]) {
      expect(RegistryGetCommitAncestryInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      { commit_id: 'c0' },
      { commit_id: 'c0', max_depth: 1, max_nodes: 1 },
      {
        commit_id: 'c0',
        max_depth: 25,
        max_nodes: 500,
        valid_at: '2026-03-03T00:00:00Z',
        transaction_as_of: '2026-03-10T00:00:00Z',
      },
    ]) {
      expect(RegistryGetCommitDescendantsInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      {},
      { commit_id: '' },
      { commit_id: 'c0', max_depth: 0 },
      { commit_id: 'c0', max_depth: 26 },
      { commit_id: 'c0', max_nodes: 0 },
      { commit_id: 'c0', max_nodes: 501 },
      { commit_id: 'c0', valid_at: 'not-a-date' },
    ]) {
      expect(RegistryGetCommitDescendantsInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      { commit_id: 'c1', other_commit_id: 'c0' },
      { commit_id: 'c1', other_commit_id: 'c0', max_depth: 1, max_nodes: 1 },
      {
        commit_id: 'c1',
        other_commit_id: 'c0',
        max_depth: 25,
        max_nodes: 500,
        valid_at: '2026-03-03T00:00:00Z',
        transaction_as_of: '2026-03-10T00:00:00Z',
      },
    ]) {
      expect(RegistryGetCommitMergeBaseInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      {},
      { commit_id: 'c1' },
      { commit_id: '', other_commit_id: 'c0' },
      { commit_id: 'c1', other_commit_id: '' },
      { commit_id: 'c1', other_commit_id: 'x'.repeat(501) },
      { commit_id: 'c1', other_commit_id: 'c0', max_depth: 0 },
      { commit_id: 'c1', other_commit_id: 'c0', max_depth: 26 },
      { commit_id: 'c1', other_commit_id: 'c0', max_nodes: 0 },
      { commit_id: 'c1', other_commit_id: 'c0', max_nodes: 501 },
      { commit_id: 'c1', other_commit_id: 'c0', valid_at: 'not-a-date' },
    ]) {
      expect(RegistryGetCommitMergeBaseInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      {},
      { pointer_kind: 'ref' },
      { pointer_kind: 'workspace', pointer_name: 'team-alpha', author: 'alpha' },
      {
        pointer_kind: 'ref',
        pointer_name: 'main',
        author: 'alice',
        since: '2026-03-01T00:00:00Z',
        until: '2026-03-10T00:00:00Z',
        limit: 200,
        offset: 0,
        valid_at: '2026-03-03T00:00:00Z',
        transaction_as_of: '2026-03-10T00:00:00Z',
      },
      { pointer_name: 'x'.repeat(500), author: 'x'.repeat(200) },
    ]) {
      expect(RegistryGetPointerTimelineInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      null,
      [],
      { pointer_kind: 'tag' },
      { pointer_name: '' },
      { pointer_name: 'x'.repeat(501) },
      { author: '' },
      { author: 'x'.repeat(201) },
      { since: 'not-a-date' },
      { until: 123 },
      { limit: 0 },
      { limit: 201 },
      { offset: -1 },
      { offset: 1.5 },
      { valid_at: 'not-a-date' },
    ]) {
      expect(RegistryGetPointerTimelineInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      { ref_name: 'main' },
      { tag_name: 'release-1' },
      { workspace_id: 'team-alpha' },
      { workspace_id: 'team-alpha', valid_at: '2026-03-03T00:00:00Z' },
      { root_id: 'root-1' },
      { root_id: 'root-1', transaction_as_of: '2026-03-10T00:00:00Z' },
    ]) {
      const schema = 'ref_name' in payload
        ? RegistryGetRefInputSchema
        : 'tag_name' in payload
          ? RegistryGetTagInputSchema
          : 'workspace_id' in payload
            ? RegistryGetWorkspaceInputSchema
            : payload.transaction_as_of !== undefined
              ? RegistryAnalyzeRetentionRootInputSchema
              : RegistryPreviewGcPlanInputSchema;
      expect(schema.safeParse(payload).success, JSON.stringify(payload)).toBe(true);
    }
    for (const payload of [
      null,
      [],
      { valid_at: '' },
      { valid_at: 'not-a-date' },
      { transaction_as_of: 123 },
    ]) {
      expect(RegistryListCommitsInputSchema.safeParse(payload).success).toBe(false);
      expect(RegistryListRefsInputSchema.safeParse(payload).success).toBe(false);
      expect(RegistryListTagsInputSchema.safeParse(payload).success).toBe(false);
      expect(RegistryListWorkspacesInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      {},
      { commit_id: '' },
      { commit_id: 'x'.repeat(501) },
      { commit_id: 'c1', valid_at: 'not-a-date' },
    ]) {
      expect(RegistryGetCommitInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      {},
      { ref_name: '' },
      { ref_name: 'x'.repeat(501) },
    ]) {
      expect(RegistryGetRefInputSchema.safeParse(payload).success).toBe(false);
      expect(RegistryListRefHistoryInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      { ref_name: 'main' },
      { ref_name: 'main', valid_at: '2026-03-03T00:00:00Z' },
      { ref_name: 'main', transaction_as_of: '2026-03-10T00:00:00Z' },
    ]) {
      expect(RegistryListRefHistoryInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      { ref_name: 'main', valid_at: 'not-a-date' },
      { ref_name: 'main', transaction_as_of: 123 },
    ]) {
      expect(RegistryListRefHistoryInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [{}, { tag_name: '' }, { tag_name: 'x'.repeat(501) }]) {
      expect(RegistryGetTagInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      {},
      { workspace_id: '' },
      { workspace_id: 'x'.repeat(501) },
    ]) {
      expect(RegistryGetWorkspaceInputSchema.safeParse(payload).success).toBe(false);
      expect(RegistryListWorkspaceHistoryInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      { workspace_id: 'team-alpha' },
      { workspace_id: 'team-alpha', valid_at: '2026-03-03T00:00:00Z' },
      { workspace_id: 'team-alpha', transaction_as_of: '2026-03-10T00:00:00Z' },
    ]) {
      expect(RegistryListWorkspaceHistoryInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      { workspace_id: 'team-alpha', valid_at: 'not-a-date' },
      { workspace_id: 'team-alpha', transaction_as_of: 123 },
    ]) {
      expect(RegistryListWorkspaceHistoryInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      {},
      { root_id: '' },
      { root_id: 'x'.repeat(501) },
      { root_id: 'root-1', valid_at: 'not-a-date' },
    ]) {
      expect(RegistryAnalyzeRetentionRootInputSchema.safeParse(payload).success).toBe(false);
      expect(RegistryPreviewGcPlanInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const schema of [
      RegistryListArtifactManifestsInputSchema,
      RegistryListRetentionRootsInputSchema,
      RegistryListGcJobsInputSchema,
    ]) {
      expect(schema.safeParse({}).success).toBe(true);
      expect(schema.safeParse(null).success).toBe(false);
      expect(schema.safeParse([]).success).toBe(false);
    }
    for (const payload of [{ manifest_id: 'manifest-1' }, { manifest_id: 'x'.repeat(500) }]) {
      expect(RegistryGetArtifactManifestInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [{}, { manifest_id: '' }, { manifest_id: 'x'.repeat(501) }]) {
      expect(RegistryGetArtifactManifestInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      { manifest_id: 'manifest-1' },
      { manifest_id: 'manifest-1', base_manifest_id: 'manifest-0' },
    ]) {
      expect(RegistryGetArtifactManifestDiffInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      {},
      { manifest_id: '' },
      { manifest_id: 'manifest-1', base_manifest_id: '' },
    ]) {
      expect(RegistryGetArtifactManifestDiffInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [{ job_id: 'job-1' }, { job_id: 'x'.repeat(500) }]) {
      expect(RegistryGetGcJobInputSchema.safeParse(payload).success).toBe(true);
      expect(RegistryListGcJobExecutionsInputSchema.safeParse(payload).success).toBe(true);
      expect(RegistryGetGcJobReclamationPreviewInputSchema.safeParse(payload).success).toBe(true);
      expect(RegistryListGcJobReclamationsInputSchema.safeParse(payload).success).toBe(true);
      expect(RegistryListGcJobReclamationApprovalsInputSchema.safeParse(payload).success).toBe(
        true,
      );
    }
    for (const payload of [{}, { job_id: '' }, { job_id: 'x'.repeat(501) }]) {
      expect(RegistryGetGcJobInputSchema.safeParse(payload).success).toBe(false);
      expect(RegistryListGcJobExecutionsInputSchema.safeParse(payload).success).toBe(false);
      expect(RegistryGetGcJobReclamationPreviewInputSchema.safeParse(payload).success).toBe(false);
      expect(RegistryListGcJobReclamationsInputSchema.safeParse(payload).success).toBe(false);
      expect(RegistryListGcJobReclamationApprovalsInputSchema.safeParse(payload).success).toBe(
        false,
      );
    }
  });

  it('parses every time-aware output contract and rejects malformed shapes', () => {
    expect(RegistryListCommitsOutputSchema.safeParse({ commits: [summary(C0)] }).success).toBe(true);
    expect(RegistryGetCommitOutputSchema.safeParse(commitDetails).success).toBe(true);
    expect(RegistryGetCommitDiffOutputSchema.safeParse(commitDiff).success).toBe(true);
    expect(RegistryGetCommitAncestryOutputSchema.safeParse(commitAncestry).success).toBe(true);
    expect(RegistryGetCommitDescendantsOutputSchema.safeParse(commitDescendants).success).toBe(true);
    expect(RegistryGetCommitMergeBaseOutputSchema.safeParse(commitMergeBase).success).toBe(true);
    expect(RegistryGetCommitRangeOutputSchema.safeParse(commitRange).success).toBe(true);
    expect(RegistryGetPointerTimelineOutputSchema.safeParse(pointerTimeline).success).toBe(true);
    expect(RegistryGetArtifactManifestDiffOutputSchema.safeParse(manifestDiff).success).toBe(true);
    expect(RegistryListRefsOutputSchema.safeParse({ refs: [summary(REF_MAIN)] }).success).toBe(true);
    expect(RegistryGetRefOutputSchema.safeParse(refDetails).success).toBe(true);
    expect(RegistryListRefHistoryOutputSchema.safeParse(refHistory).success).toBe(true);
    expect(RegistryListTagsOutputSchema.safeParse({ tags: [summary(TAG_RELEASE)] }).success).toBe(true);
    expect(RegistryGetTagOutputSchema.safeParse(tagDetails).success).toBe(true);
    expect(
      RegistryListWorkspacesOutputSchema.safeParse({ workspaces: [summary(WORKSPACE)] }).success,
    ).toBe(true);
    expect(RegistryGetWorkspaceOutputSchema.safeParse(workspaceDetails).success).toBe(true);
    expect(RegistryListWorkspaceHistoryOutputSchema.safeParse(workspaceHistory).success).toBe(true);
    expect(
      RegistryListArtifactManifestsOutputSchema.safeParse({ manifests: [summary(M1)] }).success,
    ).toBe(true);
    expect(
      RegistryListRetentionRootsOutputSchema.safeParse({ retention_roots: [summary(ROOT_1)] })
        .success,
    ).toBe(true);
    expect(RegistryAnalyzeRetentionRootOutputSchema.safeParse(analysis).success).toBe(true);
    expect(RegistryPreviewGcPlanOutputSchema.safeParse(gcPlan).success).toBe(true);
    expect(RegistryListGcJobsOutputSchema.safeParse({ gc_jobs: [summary(JOB)] }).success).toBe(
      true,
    );
    expect(
      RegistryGetArtifactManifestOutputSchema.safeParse({
        manifest: summary(M1),
        blobs: [summary(B1)],
        included_by_commits: [summary(C0)],
      }).success,
    ).toBe(true);
    expect(
      RegistryGetGcJobOutputSchema.safeParse({
        gc_job: summary(JOB),
        retention_roots: [summary(ROOT_1)],
      }).success,
    ).toBe(true);
    expect(RegistryListGcJobExecutionsOutputSchema.safeParse(gcJobExecutions).success).toBe(true);
    expect(
      RegistryGetGcJobReclamationPreviewOutputSchema.safeParse(gcJobReclamationPreview).success,
    ).toBe(true);
    expect(RegistryListGcJobReclamationsOutputSchema.safeParse(gcJobReclamations).success).toBe(
      true,
    );
    expect(
      RegistryListGcJobReclamationApprovalsOutputSchema.safeParse(gcJobReclamationApprovals)
        .success,
    ).toBe(true);

    for (const payload of [
      null,
      {},
      { commits: null },
      { commits: [{ urn: 1, properties: {} }] },
    ]) {
      expect(RegistryListCommitsOutputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      null,
      {},
      { ...commitDetails, refs: [{ urn: 1 }] },
      { ...commitDetails, commit: null },
    ]) {
      expect(RegistryGetCommitOutputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      { ...commitDiff, manifests: { added: [], removed: [], changed: [] } },
      { ...commitDiff, blobs: { added: [], removed: [], changed: [{ original_path: 1 }], unchanged: [] } },
    ]) {
      expect(RegistryGetCommitDiffOutputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      { ...commitAncestry, max_depth: 0 },
      { ...commitAncestry, max_nodes: 501 },
      { ...commitAncestry, ancestors: [{ commit: summary(C0), depth: 0 }] },
      { ...commitAncestry, parent_edges: [{ commit_urn: 1, parent_commit_urn: C0 }] },
    ]) {
      expect(RegistryGetCommitAncestryOutputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      { ...commitDescendants, max_depth: 0 },
      { ...commitDescendants, max_nodes: 501 },
      { ...commitDescendants, descendants: [{ commit: summary(C1), depth: 0 }] },
      { ...commitDescendants, child_edges: [{ parent_commit_urn: C0, child_commit_urn: 1 }] },
    ]) {
      expect(RegistryGetCommitDescendantsOutputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      null,
      {},
      { ...commitMergeBase, max_depth: 0 },
      { ...commitMergeBase, max_nodes: 501 },
      {
        ...commitMergeBase,
        merge_bases: [{ commit: summary(C0), depth_from_commit: -1, depth_from_other: 0 }],
      },
      {
        ...commitMergeBase,
        merge_bases: [{ commit: summary(C0), depth_from_commit: 0, depth_from_other: 26 }],
      },
    ]) {
      expect(RegistryGetCommitMergeBaseOutputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      null,
      {},
      { ...commitRange, max_depth: 0 },
      { ...commitRange, max_nodes: 501 },
      { ...commitRange, commits: [{ commit: summary(C1), depth: -1 }] },
      { ...commitRange, commits: [{ commit: summary(C1), depth: 26 }] },
    ]) {
      expect(RegistryGetCommitRangeOutputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      null,
      {},
      { ...pointerTimeline, total: -1 },
      { ...pointerTimeline, limit: 0 },
      { ...pointerTimeline, limit: 201 },
      { ...pointerTimeline, offset: -1 },
      { ...pointerTimeline, has_more: 'no' },
      { ...pointerTimeline, entries: [{ ...pointerTimeline.entries[0], pointer_kind: 'tag' }] },
      {
        ...pointerTimeline,
        entries: [{ ...pointerTimeline.entries[0], pointer_version: 0 }],
      },
      {
        ...pointerTimeline,
        entries: [{ ...pointerTimeline.entries[0], status: 1 }],
      },
      {
        ...pointerTimeline,
        entries: [{ ...pointerTimeline.entries[0], history_entry: { urn: 1, properties: {} } }],
      },
    ]) {
      expect(RegistryGetPointerTimelineOutputSchema.safeParse(payload).success).toBe(false);
    }
    expect(
      RegistryGetArtifactManifestDiffOutputSchema.safeParse({
        ...manifestDiff,
        base_manifest: undefined,
      }).success,
    ).toBe(false);
    for (const payload of [
      { ...refDetails, target_commit: undefined },
      { ...refDetails, target_commit_parents: [{ urn: 1 }] },
    ]) {
      expect(RegistryGetRefOutputSchema.safeParse(payload).success).toBe(false);
    }
    expect(RegistryGetTagOutputSchema.safeParse({ ...tagDetails, tag: null }).success).toBe(false);
    expect(
      RegistryGetWorkspaceOutputSchema.safeParse({ ...workspaceDetails, workspace: {} }).success,
    ).toBe(false);
    expect(
      RegistryListWorkspaceHistoryOutputSchema.safeParse({
        ...workspaceHistory,
        pointer_version: 0,
      }).success,
    ).toBe(false);
    expect(
      RegistryListWorkspaceHistoryOutputSchema.safeParse({
        ...workspaceHistory,
        history: [{ urn: 1, properties: {} }],
      }).success,
    ).toBe(false);
    expect(
      RegistryAnalyzeRetentionRootOutputSchema.safeParse({ ...analysis, refs: [{ urn: 1 }] }).success,
    ).toBe(false);
    expect(
      RegistryPreviewGcPlanOutputSchema.safeParse({
        ...gcPlan,
        blockers: [{ ...gcPlan.blockers[0], blocker_kind: 'OTHER' }],
      }).success,
    ).toBe(false);
    expect(
      RegistryListGcJobsOutputSchema.safeParse({ gc_jobs: [{ urn: 1, properties: {} }] }).success,
    ).toBe(false);
    expect(
      RegistryGetArtifactManifestOutputSchema.safeParse({
        manifest: summary(M1),
        blobs: [],
      }).success,
    ).toBe(false);
    expect(
      RegistryGetGcJobOutputSchema.safeParse({ gc_job: summary(JOB) }).success,
    ).toBe(false);
    expect(
      RegistryListGcJobExecutionsOutputSchema.safeParse({ ...gcJobExecutions, execution_version: -1 })
        .success,
    ).toBe(false);
    expect(
      RegistryListGcJobExecutionsOutputSchema.safeParse({
        ...gcJobExecutions,
        executions: [{ urn: 1, properties: {} }],
      }).success,
    ).toBe(false);
    for (const payload of [
      { ...gcJobReclamationPreview, plan_digest: 'not-a-digest' },
      { ...gcJobReclamationPreview, grace_period_days: -1 },
      { ...gcJobReclamationPreview, candidate_blobs: [{ urn: 'x', sha256: 'bad', size_bytes: 1 }] },
      { ...gcJobReclamationPreview, approval: { ...gcJobReclamationPreview.approval, decision: 'maybe' } },
      { ...gcJobReclamationPreview, approval_satisfied: 'yes' },
      { ...gcJobReclamationPreview, approval_mode: 'sometimes' },
      { ...gcJobReclamationPreview, approval_quorum: 11 },
      { ...gcJobReclamationPreview, approval_approvers: [1] },
      { ...gcJobReclamationPreview, approval_policy_id: '' },
      { ...gcJobReclamationPreview, approval_policy_version: '' },
      { ...gcJobReclamationPreview, approval_policy_sha256: 'bad' },
      { ...gcJobReclamationPreview, approval_require_signatures: 'yes' },
      { ...gcJobReclamationPreview, approval_allowed_key_refs: [1] },
      {
        ...gcJobReclamationPreview,
        approval: {
          ...gcJobReclamationPreview.approval,
          signature: {
            key_ref: '',
            algorithm: 'ed25519',
            signature: 'base64:AAAA',
            payload_sha256: 'a'.repeat(64),
            verified: true,
          },
        },
      },
      { ...gcJobReclamationPreview, guard_blockers: [{ sha256: 'bad', code: 'X', detail: 'd' }] },
      {
        ...gcJobReclamationPreview,
        blockers: [{ ...gcPlan.blockers[0], blocker_kind: 'OTHER' }],
      },
    ]) {
      expect(RegistryGetGcJobReclamationPreviewOutputSchema.safeParse(payload).success).toBe(false);
    }
    expect(
      RegistryListGcJobReclamationsOutputSchema.safeParse({
        ...gcJobReclamations,
        reclamation_version: -1,
      }).success,
    ).toBe(false);
    expect(
      RegistryListGcJobReclamationsOutputSchema.safeParse({
        ...gcJobReclamations,
        reclamations: [{ urn: 1, properties: {} }],
      }).success,
    ).toBe(false);
    expect(
      RegistryListGcJobReclamationApprovalsOutputSchema.safeParse({
        ...gcJobReclamationApprovals,
        approval_version: -1,
      }).success,
    ).toBe(false);
    expect(
      RegistryListGcJobReclamationApprovalsOutputSchema.safeParse({
        ...gcJobReclamationApprovals,
        approvals: [{ urn: 1, properties: {} }],
      }).success,
    ).toBe(false);
  });

  it('emits JSON Schema for every input and output contract', () => {
    for (const schema of [
      RegistryListCommitsInputSchema,
      RegistryListCommitsOutputSchema,
      RegistryGetCommitInputSchema,
      RegistryGetCommitOutputSchema,
      RegistryGetCommitDiffInputSchema,
      RegistryGetCommitDiffOutputSchema,
      RegistryGetCommitAncestryInputSchema,
      RegistryGetCommitAncestryOutputSchema,
      RegistryGetCommitDescendantsInputSchema,
      RegistryGetCommitDescendantsOutputSchema,
      RegistryGetCommitMergeBaseInputSchema,
      RegistryGetCommitMergeBaseOutputSchema,
      RegistryGetPointerTimelineInputSchema,
      RegistryGetPointerTimelineOutputSchema,
      RegistryListRefsInputSchema,
      RegistryListRefsOutputSchema,
      RegistryGetRefInputSchema,
      RegistryGetRefOutputSchema,
      RegistryListRefHistoryInputSchema,
      RegistryListRefHistoryOutputSchema,
      RegistryListTagsInputSchema,
      RegistryListTagsOutputSchema,
      RegistryGetTagInputSchema,
      RegistryGetTagOutputSchema,
      RegistryListWorkspacesInputSchema,
      RegistryListWorkspacesOutputSchema,
      RegistryGetWorkspaceInputSchema,
      RegistryGetWorkspaceOutputSchema,
      RegistryListWorkspaceHistoryInputSchema,
      RegistryListWorkspaceHistoryOutputSchema,
      RegistryListArtifactManifestsInputSchema,
      RegistryListArtifactManifestsOutputSchema,
      RegistryGetArtifactManifestInputSchema,
      RegistryGetArtifactManifestOutputSchema,
      RegistryGetArtifactManifestDiffInputSchema,
      RegistryGetArtifactManifestDiffOutputSchema,
      RegistryListRetentionRootsInputSchema,
      RegistryListRetentionRootsOutputSchema,
      RegistryAnalyzeRetentionRootInputSchema,
      RegistryAnalyzeRetentionRootOutputSchema,
      RegistryPreviewGcPlanInputSchema,
      RegistryPreviewGcPlanOutputSchema,
      RegistryListGcJobsInputSchema,
      RegistryListGcJobsOutputSchema,
      RegistryGetGcJobInputSchema,
      RegistryGetGcJobOutputSchema,
      RegistryListGcJobExecutionsInputSchema,
      RegistryListGcJobExecutionsOutputSchema,
      RegistryGetGcJobReclamationPreviewInputSchema,
      RegistryGetGcJobReclamationPreviewOutputSchema,
      RegistryListGcJobReclamationsInputSchema,
      RegistryListGcJobReclamationsOutputSchema,
      RegistryListGcJobReclamationApprovalsInputSchema,
      RegistryListGcJobReclamationApprovalsOutputSchema,
    ]) {
      expect(z.toJSONSchema(schema)).toBeTypeOf('object');
    }
  });
});

describe('time-aware read core factory', () => {
  it('supports memory stores and fails closed on missing sparql/state configuration', () => {
    const base = {
      TIME_AWARE_GRAPH_BACKEND: 'memory' as const,
      TIME_AWARE_GRAPH_STATE_FILE: '../../data/registry/graph/time-aware-state.json',
      TIME_AWARE_OBJECTS_DIR: '../../data/registry/objects',
    };
    expect(buildTimeAwareReadCore(base).service).toBeDefined();
    expect(() =>
      buildTimeAwareReadCore({ ...base, TIME_AWARE_GRAPH_BACKEND: 'sparql' }),
    ).toThrow(/sparql_query_url is required when backend=sparql/);
    expect(() =>
      buildTimeAwareReadCore({
        ...base,
        TIME_AWARE_GRAPH_BACKEND: 'json_file',
        TIME_AWARE_GRAPH_STATE_FILE: '',
      }),
    ).toThrow(/state_file is required when backend=json_file/);
    expect(() =>
      buildTimeAwareReadCore({
        ...base,
        TIME_AWARE_GRAPH_BACKEND: 'sparql',
        TIME_AWARE_SPARQL_QUERY_URL: 'http://127.0.0.1:3030/ds/sparql',
      }).service,
    ).not.toThrow();
  });
});

describe('time-aware tool registry metadata', () => {
  it('registers twenty-eight READ_ONLY version 1.0.0 tools beside graph subgraph', () => {
    const registry = ToolRegistry.buildDefault();
    const names = registry.list().map((entry) => entry.name);
    const graphSubgraph = names.indexOf('registry.get_graph_subgraph');
    const expected = [
      'registry.list_commits',
      'registry.get_commit',
      'registry.get_commit_diff',
      'registry.get_commit_ancestry',
      'registry.get_commit_descendants',
      'registry.get_commit_merge_base',
      'registry.get_commit_range',
      'registry.get_pointer_timeline',
      'registry.list_refs',
      'registry.get_ref',
      'registry.list_ref_history',
      'registry.list_tags',
      'registry.get_tag',
      'registry.list_workspaces',
      'registry.get_workspace',
      'registry.list_workspace_history',
      'registry.list_artifact_manifests',
      'registry.get_artifact_manifest',
      'registry.get_artifact_manifest_diff',
      'registry.list_retention_roots',
      'registry.analyze_retention_root',
      'registry.preview_gc_plan',
      'registry.list_gc_jobs',
      'registry.get_gc_job',
      'registry.list_gc_job_executions',
      'registry.get_gc_job_reclamation_preview',
      'registry.list_gc_job_reclamations',
      'registry.list_gc_job_reclamation_approvals',
    ] as const;
    expected.forEach((name, index) => {
      expect(names.indexOf(name)).toBe(graphSubgraph + 1 + index);
      const tool = registry.get(name);
      expect(tool, name).toBeDefined();
      expect(tool?.version, name).toBe('1.0.0');
      expect(tool?.risk_tier, name).toBe('READ_ONLY');
      const description = tool?.description.toLowerCase() ?? '';
      expect(description, name).toContain('read-only');
      expect(description, name).toContain('no writes');
    });
    expect(names.indexOf('registry.list_tasks')).toBe(graphSubgraph + 29);
    expect(registry.get('registry.get_commit_diff')?.description).toContain('COMMIT_NOT_FOUND');
    expect(registry.get('registry.get_commit_ancestry')?.description).toContain(
      'COMMIT_NOT_FOUND',
    );
    expect(registry.get('registry.get_commit_descendants')?.description).toContain(
      'COMMIT_NOT_FOUND',
    );
    expect(registry.get('registry.get_commit_merge_base')?.description).toContain(
      'COMMIT_NOT_FOUND',
    );
    expect(registry.get('registry.get_commit_range')?.description).toContain(
      'COMMIT_NOT_FOUND',
    );
    expect(registry.get('registry.get_pointer_timeline')?.description).toContain(
      'VALIDATION_ERROR',
    );
    expect(registry.get('registry.get_artifact_manifest_diff')?.description).toContain(
      'ARTIFACT_MANIFEST_NOT_FOUND',
    );
    expect(registry.get('registry.get_commit')?.description).toContain('COMMIT_NOT_FOUND');
    expect(registry.get('registry.get_ref')?.description).toContain('REF_NOT_FOUND');
    expect(registry.get('registry.list_ref_history')?.description).toContain('REF_NOT_FOUND');
    expect(registry.get('registry.get_tag')?.description).toContain('TAG_NOT_FOUND');
    expect(registry.get('registry.get_workspace')?.description).toContain(
      'WORKSPACE_NOT_FOUND',
    );
    expect(registry.get('registry.list_workspace_history')?.description).toContain(
      'WORKSPACE_NOT_FOUND',
    );
    expect(registry.get('registry.analyze_retention_root')?.description).toContain(
      'RETENTION_ROOT_NOT_FOUND',
    );
    expect(registry.get('registry.preview_gc_plan')?.description).toContain(
      'RETENTION_ROOT_NOT_FOUND',
    );
    expect(registry.get('registry.get_artifact_manifest')?.description).toContain(
      'ARTIFACT_MANIFEST_NOT_FOUND',
    );
    expect(registry.get('registry.get_gc_job')?.description).toContain('GC_JOB_NOT_FOUND');
    expect(registry.get('registry.list_gc_job_executions')?.description).toContain(
      'GC_JOB_NOT_FOUND',
    );
    expect(registry.get('registry.get_gc_job_reclamation_preview')?.description).toContain(
      'GC_JOB_RECLAMATION_CONFLICT',
    );
    expect(registry.get('registry.list_gc_job_reclamations')?.description).toContain(
      'GC_JOB_RECLAMATION_CONFLICT',
    );
    expect(registry.get('registry.list_gc_job_reclamation_approvals')?.description).toContain(
      'GC_JOB_RECLAMATION_CONFLICT',
    );
  });
});

function makeServiceConnector(timeAware: Partial<TimeAwareRegistry>) {
  const service = {} as unknown as RegistryService;
  return new RegistryServiceConnector(
    service,
    new RegistryReadGate(service, REGISTRY_READ_GATE_OFF),
    undefined,
    timeAware as unknown as TimeAwareRegistry,
  );
}

describe('RegistryServiceConnector time-aware reads', () => {
  it('forwards list/detail reads with URN resolution and temporal filters', async () => {
    const timeAware = {
      listCommits: vi.fn(async () => ({ commits: [summary(C0)] })),
      getCommitDetails: vi.fn(async () => commitDetails),
      getCommitAncestry: vi.fn(async () => commitAncestry),
      getPointerTimeline: vi.fn(async () => pointerTimeline),
      getCommitDescendants: vi.fn(async () => commitDescendants),
      getCommitMergeBase: vi.fn(async () => commitMergeBase),
      getCommitRange: vi.fn(async () => commitRange),
      listRefs: vi.fn(async () => ({ refs: [summary(REF_MAIN)] })),
      getRefDetails: vi.fn(async () => refDetails),
      getRefHistory: vi.fn(async () => refHistory),
      listTags: vi.fn(async () => ({ tags: [summary(TAG_RELEASE)] })),
      getTagDetails: vi.fn(async () => tagDetails),
      listWorkspaces: vi.fn(async () => ({ workspaces: [summary(WORKSPACE)] })),
      getWorkspaceDetails: vi.fn(async () => workspaceDetails),
      getWorkspaceHistory: vi.fn(async () => workspaceHistory),
      listArtifactManifests: vi.fn(async () => ({ manifests: [summary(M1)] })),
      getArtifactManifestDetails: vi.fn(async () => ({
        manifest: summary(M1),
        blobs: [summary(B1)],
        included_by_commits: [summary(C0)],
      })),
      listRetentionRoots: vi.fn(async () => ({ retention_roots: [summary(ROOT_1)] })),
      analyzeRetentionRoot: vi.fn(async () => analysis),
      previewGcPlan: vi.fn(async () => gcPlan),
      listGcJobs: vi.fn(async () => ({ gc_jobs: [summary(JOB)] })),
      getGcJobDetails: vi.fn(async () => ({
        gc_job: summary(JOB),
        retention_roots: [summary(ROOT_1)],
      })),
      getGcJobExecutions: vi.fn(async () => gcJobExecutions),
      getGcJobReclamationPreview: vi.fn(async () => gcJobReclamationPreview),
      getGcJobReclamations: vi.fn(async () => gcJobReclamations),
      getGcJobReclamationApprovals: vi.fn(async () => gcJobReclamationApprovals),
    };
    const connector = makeServiceConnector(timeAware);

    await expect(connector.listCommits({}, ctx)).resolves.toEqual({ commits: [summary(C0)] });
    expect(timeAware.listCommits).toHaveBeenLastCalledWith(undefined);
    await connector.listCommits(
      { valid_at: '2026-03-03T00:00:00Z', transaction_as_of: '2026-03-10T00:00:00Z' },
      ctx,
    );
    expect(timeAware.listCommits).toHaveBeenLastCalledWith({
      valid_at: '2026-03-03T00:00:00Z',
      transaction_as_of: '2026-03-10T00:00:00Z',
    });

    await expect(
      connector.getCommit(
        { commit_id: 'c1', transaction_as_of: '2026-03-10T00:00:00Z' },
        ctx,
      ),
    ).resolves.toEqual(commitDetails);
    expect(timeAware.getCommitDetails).toHaveBeenCalledWith({
      commit_urn: C1,
      transaction_as_of: '2026-03-10T00:00:00Z',
    });
    await expect(
      connector.getCommitAncestry(
        {
          commit_id: 'c1',
          max_depth: 3,
          max_nodes: 50,
          transaction_as_of: '2026-03-10T00:00:00Z',
        },
        ctx,
      ),
    ).resolves.toEqual(commitAncestry);
    expect(timeAware.getCommitAncestry).toHaveBeenCalledWith({
      commit_urn: C1,
      max_depth: 3,
      max_nodes: 50,
      transaction_as_of: '2026-03-10T00:00:00Z',
    });
    await expect(
      connector.getCommitDescendants(
        {
          commit_id: 'c0',
          max_depth: 4,
          max_nodes: 60,
          transaction_as_of: '2026-03-10T00:00:00Z',
        },
        ctx,
      ),
    ).resolves.toEqual(commitDescendants);
    expect(timeAware.getCommitDescendants).toHaveBeenCalledWith({
      commit_urn: C0,
      max_depth: 4,
      max_nodes: 60,
      transaction_as_of: '2026-03-10T00:00:00Z',
    });
    await expect(
      connector.getCommitMergeBase(
        {
          commit_id: 'c1',
          other_commit_id: 'c0',
          max_depth: 5,
          max_nodes: 70,
          transaction_as_of: '2026-03-10T00:00:00Z',
        },
        ctx,
      ),
    ).resolves.toEqual(commitMergeBase);
    expect(timeAware.getCommitMergeBase).toHaveBeenCalledWith({
      commit_urn: C1,
      other_commit_urn: C0,
      max_depth: 5,
      max_nodes: 70,
      transaction_as_of: '2026-03-10T00:00:00Z',
    });
    await expect(
      connector.getCommitRange(
        {
          commit_id: 'c1',
          base_commit_id: 'c0',
          max_depth: 5,
          max_nodes: 70,
          transaction_as_of: '2026-03-10T00:00:00Z',
        },
        ctx,
      ),
    ).resolves.toEqual(commitRange);
    expect(timeAware.getCommitRange).toHaveBeenCalledWith({
      commit_urn: C1,
      base_commit_urn: C0,
      max_depth: 5,
      max_nodes: 70,
      transaction_as_of: '2026-03-10T00:00:00Z',
    });
    await expect(
      connector.getPointerTimeline(
        {
          pointer_kind: 'ref',
          pointer_name: 'main',
          author: 'alice',
          since: '2026-03-01T00:00:00Z',
          until: '2026-03-10T00:00:00Z',
          limit: 10,
          offset: 2,
          transaction_as_of: '2026-03-10T00:00:00Z',
        },
        ctx,
      ),
    ).resolves.toEqual(pointerTimeline);
    expect(timeAware.getPointerTimeline).toHaveBeenCalledWith({
      pointer_kind: 'ref',
      pointer_name: 'main',
      author: 'alice',
      since: '2026-03-01T00:00:00Z',
      until: '2026-03-10T00:00:00Z',
      limit: 10,
      offset: 2,
      transaction_as_of: '2026-03-10T00:00:00Z',
    });

    await expect(connector.listRefs({}, ctx)).resolves.toEqual({ refs: [summary(REF_MAIN)] });
    expect(timeAware.listRefs).toHaveBeenLastCalledWith(undefined);
    await connector.listRefs({ commit_urn: C1, valid_at: '2026-03-10T00:00:00Z' }, ctx);
    expect(timeAware.listRefs).toHaveBeenLastCalledWith({
      commit_urn: C1,
      valid_at: '2026-03-10T00:00:00Z',
    });
    await expect(connector.getRef({ ref_name: 'main' }, ctx)).resolves.toEqual(refDetails);
    expect(timeAware.getRefDetails).toHaveBeenCalledWith({ ref_urn: REF_MAIN });
    await expect(
      connector.listRefHistory({ ref_name: 'main' }, ctx),
    ).resolves.toEqual(refHistory);
    expect(timeAware.getRefHistory).toHaveBeenCalledWith({ ref_urn: REF_MAIN });
    await connector.listRefHistory(
      { ref_name: 'main', transaction_as_of: '2026-03-10T00:00:00Z' },
      ctx,
    );
    expect(timeAware.getRefHistory).toHaveBeenLastCalledWith({
      ref_urn: REF_MAIN,
      transaction_as_of: '2026-03-10T00:00:00Z',
    });

    await expect(connector.listTags({}, ctx)).resolves.toEqual({ tags: [summary(TAG_RELEASE)] });
    expect(timeAware.listTags).toHaveBeenLastCalledWith(undefined);
    await connector.listTags({ commit_urn: C1, transaction_as_of: '2026-03-10T00:00:00Z' }, ctx);
    expect(timeAware.listTags).toHaveBeenLastCalledWith({
      commit_urn: C1,
      transaction_as_of: '2026-03-10T00:00:00Z',
    });
    await expect(connector.getTag({ tag_name: 'release-1' }, ctx)).resolves.toEqual(tagDetails);
    expect(timeAware.getTagDetails).toHaveBeenCalledWith({ tag_urn: TAG_RELEASE });

    await expect(connector.listWorkspaces({}, ctx)).resolves.toEqual({
      workspaces: [summary(WORKSPACE)],
    });
    expect(timeAware.listWorkspaces).toHaveBeenLastCalledWith(undefined);
    await connector.listWorkspaces({ base_commit_urn: C1, valid_at: '2026-03-10T00:00:00Z' }, ctx);
    expect(timeAware.listWorkspaces).toHaveBeenLastCalledWith({
      base_commit_urn: C1,
      valid_at: '2026-03-10T00:00:00Z',
    });
    await expect(
      connector.getWorkspace({ workspace_id: 'team-alpha' }, ctx),
    ).resolves.toEqual(workspaceDetails);
    expect(timeAware.getWorkspaceDetails).toHaveBeenCalledWith({ workspace_urn: WORKSPACE });
    await expect(
      connector.listWorkspaceHistory({ workspace_id: 'team-alpha' }, ctx),
    ).resolves.toEqual(workspaceHistory);
    expect(timeAware.getWorkspaceHistory).toHaveBeenCalledWith({ workspace_urn: WORKSPACE });
    await connector.listWorkspaceHistory(
      { workspace_id: 'team-alpha', transaction_as_of: '2026-03-10T00:00:00Z' },
      ctx,
    );
    expect(timeAware.getWorkspaceHistory).toHaveBeenLastCalledWith({
      workspace_urn: WORKSPACE,
      transaction_as_of: '2026-03-10T00:00:00Z',
    });

    await expect(connector.listArtifactManifests({}, ctx)).resolves.toEqual({
      manifests: [summary(M1)],
    });
    await expect(
      connector.getArtifactManifest({ manifest_id: 'manifest-1' }, ctx),
    ).resolves.toEqual({
      manifest: summary(M1),
      blobs: [summary(B1)],
      included_by_commits: [summary(C0)],
    });
    expect(timeAware.getArtifactManifestDetails).toHaveBeenCalledWith({
      manifest_urn: M1,
    });
    await expect(connector.listRetentionRoots({}, ctx)).resolves.toEqual({
      retention_roots: [summary(ROOT_1)],
    });
    await expect(
      connector.analyzeRetentionRoot(
        { root_id: 'root-1', valid_at: '2026-03-10T00:00:00Z' },
        ctx,
      ),
    ).resolves.toEqual(analysis);
    expect(timeAware.analyzeRetentionRoot).toHaveBeenCalledWith({
      retention_root_urn: ROOT_1,
      valid_at: '2026-03-10T00:00:00Z',
    });
    await expect(
      connector.previewGcPlan(
        { root_id: 'root-1', transaction_as_of: '2026-03-10T00:00:00Z' },
        ctx,
      ),
    ).resolves.toEqual(gcPlan);
    expect(timeAware.previewGcPlan).toHaveBeenCalledWith({
      retention_root_urn: ROOT_1,
      transaction_as_of: '2026-03-10T00:00:00Z',
    });
    await expect(connector.listGcJobs({}, ctx)).resolves.toEqual({ gc_jobs: [summary(JOB)] });
    await expect(connector.getGcJob({ job_id: 'job-1' }, ctx)).resolves.toEqual({
      gc_job: summary(JOB),
      retention_roots: [summary(ROOT_1)],
    });
    expect(timeAware.getGcJobDetails).toHaveBeenCalledWith({ gc_job_urn: JOB });
    await expect(
      connector.listGcJobExecutions({ job_id: 'job-1' }, ctx),
    ).resolves.toEqual(gcJobExecutions);
    expect(timeAware.getGcJobExecutions).toHaveBeenCalledWith({ gc_job_urn: JOB });
    await expect(
      connector.getGcJobReclamationPreview({ job_id: 'job-1' }, ctx),
    ).resolves.toEqual(gcJobReclamationPreview);
    expect(timeAware.getGcJobReclamationPreview).toHaveBeenCalledWith({ gc_job_urn: JOB });
    await expect(
      connector.listGcJobReclamations({ job_id: 'job-1' }, ctx),
    ).resolves.toEqual(gcJobReclamations);
    expect(timeAware.getGcJobReclamations).toHaveBeenCalledWith({ gc_job_urn: JOB });
    await expect(
      connector.listGcJobReclamationApprovals({ job_id: 'job-1' }, ctx),
    ).resolves.toEqual(gcJobReclamationApprovals);
    expect(timeAware.getGcJobReclamationApprovals).toHaveBeenCalledWith({ gc_job_urn: JOB });
  });

  it('maps missing time-aware entities to explicit 404 errors', async () => {
    const connector = makeServiceConnector({
      getCommitDetails: vi.fn(async () => null),
      getCommitAncestry: vi.fn(async () => null),
      getPointerTimeline: vi.fn(),
      getCommitDescendants: vi.fn(async () => null),
      getCommitMergeBase: vi.fn(async () => null),
      getCommitRange: vi.fn(async () => null),
      getRefDetails: vi.fn(async () => null),
      getRefHistory: vi.fn(async () => null),
      getTagDetails: vi.fn(async () => null),
      getWorkspaceDetails: vi.fn(async () => null),
      getWorkspaceHistory: vi.fn(async () => null),
      getArtifactManifestDetails: vi.fn(async () => null),
      analyzeRetentionRoot: vi.fn(async () => null),
      previewGcPlan: vi.fn(async () => null),
      getGcJobDetails: vi.fn(async () => null),
      getGcJobExecutions: vi.fn(async () => null),
      getGcJobReclamationPreview: vi.fn(async () => null),
      getGcJobReclamations: vi.fn(async () => null),
      getGcJobReclamationApprovals: vi.fn(async () => null),
    });

    for (const [call, code, message] of [
      [
        () => connector.getCommit({ commit_id: 'missing' }, ctx),
        ErrorCode.CommitNotFound,
        'Commit not found.',
      ],
      [
        () => connector.getCommitAncestry({ commit_id: 'missing' }, ctx),
        ErrorCode.CommitNotFound,
        'Commit not found.',
      ],
      [
        () => connector.getCommitDescendants({ commit_id: 'missing' }, ctx),
        ErrorCode.CommitNotFound,
        'Commit not found.',
      ],
      [
        () => connector.getCommitMergeBase({ commit_id: 'missing', other_commit_id: 'c0' }, ctx),
        ErrorCode.CommitNotFound,
        'Commit not found.',
      ],
      [
        () => connector.getCommitMergeBase({ commit_id: 'c1', other_commit_id: 'missing' }, ctx),
        ErrorCode.CommitNotFound,
        'Commit not found.',
      ],
      [
        () => connector.getCommitRange({ commit_id: 'missing', base_commit_id: 'c0' }, ctx),
        ErrorCode.CommitNotFound,
        'Commit not found.',
      ],
      [
        () => connector.getCommitRange({ commit_id: 'c1', base_commit_id: 'missing' }, ctx),
        ErrorCode.CommitNotFound,
        'Commit not found.',
      ],
      [
        () => connector.getRef({ ref_name: 'missing' }, ctx),
        ErrorCode.RefNotFound,
        'Ref not found.',
      ],
      [
        () => connector.listRefHistory({ ref_name: 'missing' }, ctx),
        ErrorCode.RefNotFound,
        'Ref not found.',
      ],
      [
        () => connector.getTag({ tag_name: 'missing' }, ctx),
        ErrorCode.TagNotFound,
        'Tag not found.',
      ],
      [
        () => connector.getWorkspace({ workspace_id: 'missing' }, ctx),
        ErrorCode.WorkspaceNotFound,
        'Workspace not found.',
      ],
      [
        () => connector.listWorkspaceHistory({ workspace_id: 'missing' }, ctx),
        ErrorCode.WorkspaceNotFound,
        'Workspace not found.',
      ],
      [
        () => connector.analyzeRetentionRoot({ root_id: 'missing' }, ctx),
        ErrorCode.RetentionRootNotFound,
        'Retention root not found.',
      ],
      [
        () => connector.previewGcPlan({ root_id: 'missing' }, ctx),
        ErrorCode.RetentionRootNotFound,
        'Retention root not found.',
      ],
      [
        () => connector.getArtifactManifest({ manifest_id: 'missing' }, ctx),
        ErrorCode.ArtifactManifestNotFound,
        'Artifact manifest not found.',
      ],
      [
        () => connector.getGcJob({ job_id: 'missing' }, ctx),
        ErrorCode.GcJobNotFound,
        'GC job not found.',
      ],
      [
        () => connector.listGcJobExecutions({ job_id: 'missing' }, ctx),
        ErrorCode.GcJobNotFound,
        'GC job not found.',
      ],
      [
        () => connector.getGcJobReclamationPreview({ job_id: 'missing' }, ctx),
        ErrorCode.GcJobNotFound,
        'GC job not found.',
      ],
      [
        () => connector.listGcJobReclamations({ job_id: 'missing' }, ctx),
        ErrorCode.GcJobNotFound,
        'GC job not found.',
      ],
      [
        () => connector.listGcJobReclamationApprovals({ job_id: 'missing' }, ctx),
        ErrorCode.GcJobNotFound,
        'GC job not found.',
      ],
    ] as const) {
      await expect(call()).rejects.toMatchObject({ code, httpStatus: 404, safeMessage: message });
    }
  });

  it('fails explicitly when no time-aware registry is configured', async () => {
    const service = {} as unknown as RegistryService;
    const connector = new RegistryServiceConnector(
      service,
      new RegistryReadGate(service, REGISTRY_READ_GATE_OFF),
    );
    await expect(connector.listCommits({}, ctx)).rejects.toMatchObject({
      code: ErrorCode.InternalError,
      httpStatus: 500,
    });
  });

  it('maps GC execution history corruption to GC_JOB_EXECUTION_CONFLICT', async () => {
    const connector = makeServiceConnector({
      getGcJobExecutions: vi.fn(async () => {
        throw new TimeAwareRegistryError(
          'GC_JOB_EXECUTION_CONFLICT',
          'GC job execution state is inconsistent.',
        );
      }),
    });
    await expect(
      connector.listGcJobExecutions({ job_id: 'job-1' }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.GcJobExecutionConflict,
      httpStatus: 409,
      safeMessage: 'GC job execution state is inconsistent.',
    });
  });

  it('maps GC reclamation state corruption to GC_JOB_RECLAMATION_CONFLICT', async () => {
    const conflict = async () => {
      throw new TimeAwareRegistryError(
        'GC_JOB_RECLAMATION_CONFLICT',
        'GC job reclamation state is inconsistent.',
      );
    };
    const connector = makeServiceConnector({
      getGcJobReclamationPreview: vi.fn(conflict),
      getGcJobReclamations: vi.fn(conflict),
      getGcJobReclamationApprovals: vi.fn(conflict),
    });
    for (const call of [
      () => connector.getGcJobReclamationPreview({ job_id: 'job-1' }, ctx),
      () => connector.listGcJobReclamations({ job_id: 'job-1' }, ctx),
      () => connector.listGcJobReclamationApprovals({ job_id: 'job-1' }, ctx),
    ]) {
      await expect(call()).rejects.toMatchObject({
        code: ErrorCode.GcJobReclamationConflict,
        httpStatus: 409,
        safeMessage: 'GC job reclamation state is inconsistent.',
      });
    }
  });

  it('maps invalid commit ancestry bounds to validation errors', async () => {
    const connector = makeServiceConnector({
      getCommitAncestry: vi.fn(async () => {
        throw new TimeAwareRegistryError(
          'TIME_AWARE_QUERY_INVALID',
          'max_depth must be an integer between 1 and 25.',
        );
      }),
    });
    await expect(
      connector.getCommitAncestry({ commit_id: 'c1', max_depth: 26 }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.ValidationError,
      httpStatus: 400,
      safeMessage: 'max_depth must be an integer between 1 and 25.',
    });
  });

  it('maps invalid commit merge-base bounds to validation errors', async () => {
    const connector = makeServiceConnector({
      getCommitMergeBase: vi.fn(async () => {
        throw new TimeAwareRegistryError(
          'TIME_AWARE_QUERY_INVALID',
          'max_depth must be an integer between 1 and 25.',
        );
      }),
    });
    await expect(
      connector.getCommitMergeBase(
        { commit_id: 'c1', other_commit_id: 'c0', max_depth: 26 },
        ctx,
      ),
    ).rejects.toMatchObject({
      code: ErrorCode.ValidationError,
      httpStatus: 400,
      safeMessage: 'max_depth must be an integer between 1 and 25.',
    });
  });

  it('maps invalid commit range bounds to validation errors', async () => {
    const connector = makeServiceConnector({
      getCommitRange: vi.fn(async () => {
        throw new TimeAwareRegistryError(
          'TIME_AWARE_QUERY_INVALID',
          'max_nodes must be an integer between 1 and 500.',
        );
      }),
    });
    await expect(
      connector.getCommitRange({ commit_id: 'c1', base_commit_id: 'c0', max_nodes: 501 }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.ValidationError,
      httpStatus: 400,
      safeMessage: 'max_nodes must be an integer between 1 and 500.',
    });
  });

  it('maps invalid commit descendants bounds to validation errors', async () => {
    const connector = makeServiceConnector({
      getCommitDescendants: vi.fn(async () => {
        throw new TimeAwareRegistryError(
          'TIME_AWARE_QUERY_INVALID',
          'max_nodes must be an integer between 1 and 500.',
        );
      }),
    });
    await expect(
      connector.getCommitDescendants({ commit_id: 'c0', max_nodes: 501 }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.ValidationError,
      httpStatus: 400,
      safeMessage: 'max_nodes must be an integer between 1 and 500.',
    });
  });

  it('maps invalid pointer timeline queries to validation errors', async () => {
    const connector = makeServiceConnector({
      getPointerTimeline: vi.fn(async () => {
        throw new TimeAwareRegistryError(
          'TIME_AWARE_QUERY_INVALID',
          'since must not be after until.',
        );
      }),
    });
    await expect(
      connector.getPointerTimeline(
        { since: '2026-03-05T00:00:00Z', until: '2026-03-01T00:00:00Z' },
        ctx,
      ),
    ).rejects.toMatchObject({
      code: ErrorCode.ValidationError,
      httpStatus: 400,
      safeMessage: 'since must not be after until.',
    });
  });
});

describe('InMemoryRegistryConnector time-aware reads', () => {
  it('serves navigation, temporal filters, retention analysis, GC preview, and GC jobs', async () => {
    const graph = await seedTimeAwareGraph();
    const connector = new InMemoryRegistryConnector(
      { graph, cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );

    const commits = RegistryListCommitsOutputSchema.parse(await connector.listCommits({}, ctx));
    expect(commits.commits.map((item) => item.urn)).toEqual([C0, C1]);
    const temporalCommits = await connector.listCommits(
      { valid_at: '2026-03-03T00:00:00Z', transaction_as_of: '2026-03-10T00:00:00Z' },
      ctx,
    );
    expect(temporalCommits.commits.map((item) => item.urn)).toEqual([C0]);

    const details = RegistryGetCommitOutputSchema.parse(
      await connector.getCommit({ commit_id: 'c1' }, ctx),
    );
    expect(details).toMatchObject({
      commit: { urn: C1 },
      parent_commits: [{ urn: C0 }],
      manifests: [{ urn: M2 }],
      blobs: [{ urn: B2 }],
      refs: [{ urn: REF_MAIN }],
      tags: [{ urn: TAG_RELEASE }],
      workspaces: [{ urn: WORKSPACE }],
    });
    await expect(
      connector.getCommit(
        { commit_id: 'c1', transaction_as_of: '2026-03-04T00:00:00Z' },
        ctx,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.CommitNotFound });
    const ancestry = RegistryGetCommitAncestryOutputSchema.parse(
      await connector.getCommitAncestry({ commit_id: 'c1' }, ctx),
    );
    expect(ancestry).toMatchObject({
      commit: { urn: C1 },
      max_depth: 10,
      max_nodes: 200,
      truncated: false,
      ancestors: [{ commit: { urn: C0 }, depth: 1 }],
      parent_edges: [{ commit_urn: C1, parent_commit_urn: C0 }],
    });
    await expect(
      connector.getCommitAncestry({ commit_id: 'c1', max_depth: 1 }, ctx),
    ).resolves.toMatchObject({ truncated: false });
    const descendants = RegistryGetCommitDescendantsOutputSchema.parse(
      await connector.getCommitDescendants({ commit_id: 'c0' }, ctx),
    );
    expect(descendants).toMatchObject({
      commit: { urn: C0 },
      max_depth: 10,
      max_nodes: 200,
      truncated: false,
      descendants: [{ commit: { urn: C1 }, depth: 1 }],
      child_edges: [{ parent_commit_urn: C0, child_commit_urn: C1 }],
    });
    await expect(
      connector.getCommitDescendants({ commit_id: 'c1' }, ctx),
    ).resolves.toMatchObject({ truncated: false, descendants: [], child_edges: [] });
    await expect(
      connector.getCommitDescendants({ commit_id: 'c0', max_nodes: 1 }, ctx),
    ).resolves.toMatchObject({ truncated: false });
    await expect(
      connector.getCommitDescendants({ commit_id: 'c0', transaction_as_of: '2026-03-04T00:00:00Z' }, ctx),
    ).resolves.toMatchObject({ truncated: false, descendants: [], child_edges: [] });
    await expect(
      connector.getCommitDescendants({ commit_id: 'missing' }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.CommitNotFound, httpStatus: 404 });
    await expect(
      connector.getCommitDescendants({ commit_id: 'c0', max_depth: 0 }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.ValidationError, httpStatus: 400 });
    const mergeBase = RegistryGetCommitMergeBaseOutputSchema.parse(
      await connector.getCommitMergeBase({ commit_id: 'c1', other_commit_id: 'c0' }, ctx),
    );
    expect(mergeBase).toMatchObject({
      commit: { urn: C1 },
      other_commit: { urn: C0 },
      max_depth: 10,
      max_nodes: 200,
      truncated: false,
      merge_bases: [
        { commit: { urn: C0 }, depth_from_commit: 1, depth_from_other: 0 },
      ],
    });
    await expect(
      connector.getCommitMergeBase({ commit_id: 'c0', other_commit_id: 'c0' }, ctx),
    ).resolves.toMatchObject({
      truncated: false,
      merge_bases: [
        { commit: { urn: C0 }, depth_from_commit: 0, depth_from_other: 0 },
      ],
    });
    await expect(
      connector.getCommitMergeBase({ commit_id: 'c1', other_commit_id: 'missing' }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.CommitNotFound, httpStatus: 404 });
    await expect(
      connector.getCommitMergeBase(
        { commit_id: 'c1', other_commit_id: 'c0', transaction_as_of: '2026-03-04T00:00:00Z' },
        ctx,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.CommitNotFound, httpStatus: 404 });
    await expect(
      connector.getCommitMergeBase(
        { commit_id: 'c1', other_commit_id: 'c0', max_depth: 0 },
        ctx,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.ValidationError, httpStatus: 400 });
    const range = RegistryGetCommitRangeOutputSchema.parse(
      await connector.getCommitRange({ commit_id: 'c1', base_commit_id: 'c0' }, ctx),
    );
    expect(range).toMatchObject({
      commit: { urn: C1 },
      base_commit: { urn: C0 },
      max_depth: 10,
      max_nodes: 200,
      truncated: false,
      commits: [{ commit: { urn: C1 }, depth: 0 }],
    });
    await expect(
      connector.getCommitRange({ commit_id: 'c1', base_commit_id: 'c1' }, ctx),
    ).resolves.toMatchObject({ truncated: false, commits: [] });
    await expect(
      connector.getCommitRange({ commit_id: 'c1', base_commit_id: 'missing' }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.CommitNotFound, httpStatus: 404 });
    await expect(
      connector.getCommitRange({ commit_id: 'c1', base_commit_id: 'c0', max_depth: 0 }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.ValidationError, httpStatus: 400 });

    expect((await connector.listRefs({}, ctx)).refs.map((item) => item.urn)).toEqual([REF_MAIN]);
    expect((await connector.listRefs({ commit_urn: C1 }, ctx)).refs.map((item) => item.urn)).toEqual([
      REF_MAIN,
    ]);
    expect(
      (
        await connector.listRefs(
          { valid_at: '2026-03-03T00:00:00Z', transaction_as_of: '2026-03-10T00:00:00Z' },
          ctx,
        )
      ).refs,
    ).toEqual([]);
    expect(await connector.getRef({ ref_name: 'main' }, ctx)).toMatchObject({
      ref: { urn: REF_MAIN },
      target_commit: { urn: C1 },
      target_commit_parents: [{ urn: C0 }],
    });
    expect(await connector.listRefHistory({ ref_name: 'main' }, ctx)).toMatchObject({
      ref: { urn: REF_MAIN },
      pointer_version: 1,
      history: [],
    });
    expect((await connector.listTags({}, ctx)).tags.map((item) => item.urn)).toEqual([TAG_RELEASE]);
    expect((await connector.listTags({ commit_urn: C1 }, ctx)).tags.map((item) => item.urn)).toEqual([
      TAG_RELEASE,
    ]);
    expect(await connector.getTag({ tag_name: 'release-1' }, ctx)).toMatchObject({
      tag: { urn: TAG_RELEASE },
      target_commit: { urn: C1 },
      target_commit_parents: [{ urn: C0 }],
    });
    expect((await connector.listWorkspaces({}, ctx)).workspaces.map((item) => item.urn)).toEqual([
      WORKSPACE,
    ]);
    expect(
      (await connector.listWorkspaces({ base_commit_urn: C1 }, ctx)).workspaces.map(
        (item) => item.urn,
      ),
    ).toEqual([WORKSPACE]);
    expect(await connector.getWorkspace({ workspace_id: 'team-alpha' }, ctx)).toMatchObject({
      workspace: { urn: WORKSPACE },
      base_commit: { urn: C1 },
      base_commit_parents: [{ urn: C0 }],
    });
    expect(await connector.listWorkspaceHistory({ workspace_id: 'team-alpha' }, ctx)).toMatchObject({
      workspace: { urn: WORKSPACE },
      pointer_version: 1,
      history: [],
    });
    expect((await connector.listArtifactManifests({}, ctx)).manifests.map((item) => item.urn)).toEqual([
      M1,
      M2,
      M3,
    ]);
    expect(
      await connector.getArtifactManifest({ manifest_id: 'manifest-1' }, ctx),
    ).toMatchObject({
      manifest: { urn: M1 },
      blobs: [{ urn: B1 }],
      included_by_commits: [{ urn: C0 }],
    });
    await expect(
      connector.getArtifactManifest({ manifest_id: 'missing' }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.ArtifactManifestNotFound });
    expect((await connector.listRetentionRoots({}, ctx)).retention_roots.map((item) => item.urn)).toEqual([
      ROOT_1,
      ROOT_2,
    ]);
    expect((await connector.listGcJobs({}, ctx)).gc_jobs.map((item) => item.urn)).toEqual([JOB]);
    expect(await connector.getGcJob({ job_id: 'job-1' }, ctx)).toMatchObject({
      gc_job: { urn: JOB },
      retention_roots: [{ urn: ROOT_1 }],
    });
    await expect(
      connector.getGcJob({ job_id: 'missing' }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.GcJobNotFound });
    await expect(
      connector.listGcJobExecutions({ job_id: 'job-1' }, ctx),
    ).resolves.toMatchObject({
      gc_job: { urn: JOB },
      execution_version: 0,
      executions: [],
    });
    const reclaimPreview = RegistryGetGcJobReclamationPreviewOutputSchema.parse(
      await connector.getGcJobReclamationPreview({ job_id: 'job-1' }, ctx),
    );
    expect(reclaimPreview).toMatchObject({
      gc_job: { urn: JOB },
      execution_version: 0,
      reclamation_version: 0,
      reclaimable: false,
      candidate_count: 0,
      candidate_bytes: 0,
    });
    expect(reclaimPreview.plan_digest).toMatch(/^[0-9a-f]{64}$/);
    await expect(
      connector.listGcJobReclamations({ job_id: 'job-1' }, ctx),
    ).resolves.toMatchObject({
      gc_job: { urn: JOB },
      reclamation_version: 0,
      reclamations: [],
    });
    await expect(
      connector.listGcJobReclamationApprovals({ job_id: 'job-1' }, ctx),
    ).resolves.toMatchObject({
      gc_job: { urn: JOB },
      approval_version: 0,
      approvals: [],
    });

    const analyzed = RegistryAnalyzeRetentionRootOutputSchema.parse(
      await connector.analyzeRetentionRoot({ root_id: 'root-1' }, ctx),
    );
    expect(analyzed).toMatchObject({
      retention_root: { urn: ROOT_1 },
      direct_commits: [{ urn: C1 }],
      reachable_commits: [{ urn: C0 }, { urn: C1 }],
      reachable_manifests: [{ urn: M1 }, { urn: M2 }],
      reachable_blobs: [{ urn: B1 }, { urn: B2 }],
      refs: [{ urn: REF_MAIN }],
      tags: [{ urn: TAG_RELEASE }],
      workspaces: [{ urn: WORKSPACE }],
    });
    const temporalAnalysis = await connector.analyzeRetentionRoot(
      {
        root_id: 'root-1',
        valid_at: '2026-03-03T00:00:00Z',
        transaction_as_of: '2026-03-03T00:00:00Z',
      },
      ctx,
    );
    expect(temporalAnalysis).toMatchObject({
      direct_commits: [],
      reachable_commits: [],
      reachable_manifests: [],
      reachable_blobs: [],
    });

    const preview = RegistryPreviewGcPlanOutputSchema.parse(
      await connector.previewGcPlan({ root_id: 'root-1' }, ctx),
    );
    expect(preview.retention_root.urn).toBe(ROOT_1);
    expect(preview.protected_manifests.map((item) => item.object.urn)).toEqual([M1, M2]);
    expect(preview.candidate_manifests.map((item) => item.object.urn)).toEqual([M3]);
    expect(preview.blockers.some((blocker) => blocker.blocker.urn === ROOT_2)).toBe(true);

    for (const [call, code] of [
      [() => connector.getCommit({ commit_id: 'missing' }, ctx), ErrorCode.CommitNotFound],
      [() => connector.getRef({ ref_name: 'missing' }, ctx), ErrorCode.RefNotFound],
      [() => connector.listRefHistory({ ref_name: 'missing' }, ctx), ErrorCode.RefNotFound],
      [() => connector.getTag({ tag_name: 'missing' }, ctx), ErrorCode.TagNotFound],
      [
        () => connector.getWorkspace({ workspace_id: 'missing' }, ctx),
        ErrorCode.WorkspaceNotFound,
      ],
      [
        () => connector.listWorkspaceHistory({ workspace_id: 'missing' }, ctx),
        ErrorCode.WorkspaceNotFound,
      ],
      [
        () => connector.analyzeRetentionRoot({ root_id: 'missing' }, ctx),
        ErrorCode.RetentionRootNotFound,
      ],
      [
        () => connector.previewGcPlan({ root_id: 'missing' }, ctx),
        ErrorCode.RetentionRootNotFound,
      ],
      [
        () => connector.listGcJobExecutions({ job_id: 'missing' }, ctx),
        ErrorCode.GcJobNotFound,
      ],
      [
        () => connector.getGcJobReclamationPreview({ job_id: 'missing' }, ctx),
        ErrorCode.GcJobNotFound,
      ],
      [
        () => connector.listGcJobReclamations({ job_id: 'missing' }, ctx),
        ErrorCode.GcJobNotFound,
      ],
      [
        () => connector.listGcJobReclamationApprovals({ job_id: 'missing' }, ctx),
        ErrorCode.GcJobNotFound,
      ],
    ] as const) {
      await expect(call()).rejects.toMatchObject({ code, httpStatus: 404 });
    }
  });

  it('serves a bounded pointer activity timeline across ref and workspace history', async () => {
    const graph = await seedTimeAwareGraph();
    await graph.upsertNode({
      urn: pointerHistoryUrn('ref', 'main', 1),
      entity_type: 'POINTER_HISTORY',
      properties: {
        pointer_kind: 'REF',
        pointer_urn: REF_MAIN,
        pointer_name: 'main',
        pointer_version: 1,
        operation: 'create',
        previous_target_urn: null,
        target_commit_urn: C1,
        author: 'alice',
        recorded_at: '2026-03-05T00:00:00.000Z',
        transaction_time: '2026-03-05T00:00:00Z',
      },
    });
    await graph.upsertNode({
      urn: pointerHistoryUrn('workspace', 'team-alpha', 1),
      entity_type: 'POINTER_HISTORY',
      properties: {
        pointer_kind: 'WORKSPACE',
        pointer_urn: WORKSPACE,
        pointer_name: 'team-alpha',
        pointer_version: 1,
        operation: 'create',
        previous_target_urn: null,
        target_commit_urn: C1,
        previous_status: null,
        status: 'active',
        author: 'alpha',
        recorded_at: '2026-03-04T00:00:00.000Z',
        transaction_time: '2026-03-04T00:00:00Z',
      },
    });
    const connector = new InMemoryRegistryConnector(
      { graph, cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );

    const timeline = RegistryGetPointerTimelineOutputSchema.parse(
      await connector.getPointerTimeline({}, ctx),
    );
    expect(timeline).toMatchObject({
      total: 2,
      limit: 50,
      offset: 0,
      has_more: false,
      entries: [
        {
          pointer_kind: 'ref',
          pointer_name: 'main',
          pointer_urn: REF_MAIN,
          pointer_version: 1,
          operation: 'create',
          author: 'alice',
          target_commit_urn: C1,
          previous_target_urn: null,
          status: null,
          previous_status: null,
        },
        {
          pointer_kind: 'workspace',
          pointer_name: 'team-alpha',
          pointer_urn: WORKSPACE,
          pointer_version: 1,
          operation: 'create',
          author: 'alpha',
          target_commit_urn: C1,
          status: 'active',
          previous_status: null,
        },
      ],
    });

    const filtered = RegistryGetPointerTimelineOutputSchema.parse(
      await connector.getPointerTimeline(
        {
          pointer_kind: 'workspace',
          pointer_name: 'team-alpha',
          author: 'alpha',
          since: '2026-03-04T00:00:00.000Z',
          until: '2026-03-04T00:00:00.000Z',
          limit: 1,
          offset: 0,
          transaction_as_of: '2026-03-10T00:00:00Z',
        },
        ctx,
      ),
    );
    expect(filtered).toMatchObject({
      total: 1,
      limit: 1,
      offset: 0,
      has_more: false,
      entries: [{ pointer_kind: 'workspace', pointer_name: 'team-alpha' }],
    });
    const empty = await connector.getPointerTimeline(
      { since: '2026-03-06T00:00:00Z' },
      ctx,
    );
    expect(empty).toMatchObject({ total: 0, entries: [], has_more: false });
    await expect(
      connector.getPointerTimeline(
        { since: '2026-03-05T00:00:00Z', until: '2026-03-01T00:00:00Z' },
        ctx,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.ValidationError, httpStatus: 400 });
  });
});

function makeExecuteUseCase(overrides: { connector?: Partial<RegistryConnector> } = {}) {
  const connector = {
    listAgents: vi.fn(),
    getAgent: vi.fn(),
    getAgentGateHints: vi.fn(),
    listAgentVersions: vi.fn(),
    getActiveAgentVersion: vi.fn(),
    listSkills: vi.fn(),
    getSkill: vi.fn(),
    getSkillGateHints: vi.fn(),
    listSkillVersions: vi.fn(),
    getSkillVersion: vi.fn(),
    getActiveSkillVersion: vi.fn(),
    getArtifact: vi.fn(),
    getArtifactRetention: vi.fn(),
    getProvenance: vi.fn(),
    getGraphSubgraph: vi.fn(),
    listCommits: vi.fn(),
    getCommit: vi.fn(),
    getCommitDiff: vi.fn(),
    getCommitAncestry: vi.fn(),
    getPointerTimeline: vi.fn(),
    getCommitDescendants: vi.fn(),
    getCommitMergeBase: vi.fn(),
    getCommitRange: vi.fn(),
    listRefs: vi.fn(),
    getRef: vi.fn(),
    listRefHistory: vi.fn(),
    listTags: vi.fn(),
    getTag: vi.fn(),
    listWorkspaces: vi.fn(),
    getWorkspace: vi.fn(),
    listWorkspaceHistory: vi.fn(),
    listArtifactManifests: vi.fn(),
    getArtifactManifest: vi.fn(),
    getArtifactManifestDiff: vi.fn(),
    listRetentionRoots: vi.fn(),
    analyzeRetentionRoot: vi.fn(),
    previewGcPlan: vi.fn(),
    listGcJobs: vi.fn(),
    getGcJob: vi.fn(),
    listGcJobExecutions: vi.fn(),
    getGcJobReclamationPreview: vi.fn(),
    listGcJobReclamations: vi.fn(),
    listGcJobReclamationApprovals: vi.fn(),
    listTasks: vi.fn(),
    getTask: vi.fn(),
    verifyPublication: vi.fn(),
    getAttestations: vi.fn(),
    listAdvisories: vi.fn(),
    getAdvisory: vi.fn(),
    listPolicyPackages: vi.fn(),
    getPolicyPackage: vi.fn(),
    simulatePolicyPackage: vi.fn(),
    listOntologyPackages: vi.fn(),
    getOntologyPackage: vi.fn(),
    listDeFactoTerms: vi.fn(),
    getDeFactoTermsAnalysis: vi.fn(),
    getUsageSignal: vi.fn(),
    getUsageFeedback: vi.fn(),
    getOntologyCurrent: vi.fn(),
    getOntologyDrift: vi.fn(),
    getOntologyImpact: vi.fn(),
    getPublishedOntologyImpact: vi.fn(),
    getLatestPublishedOntologyImpact: vi.fn(),
    listPendingReviews: vi.fn(),
    getAttention: vi.fn(),
    listPublicKeys: vi.fn(),
    getPublicKey: vi.fn(),
    getTrustRootPosture: vi.fn(),
    getWitnessCoverage: vi.fn(),
    getGovernanceTransparencyComparison: vi.fn(),
    getGovernanceLog: vi.fn(),
    getGovernanceLogProof: vi.fn(),
    getGovernanceLogReplay: vi.fn(),
    listEvents: vi.fn(),
    listTransparencyLogs: vi.fn(),
    getTransparencyLog: vi.fn(),
    getTransparencyLogVerification: vi.fn(),
    getTransparencyLogTimeline: vi.fn(),
    getRecertificationQueue: vi.fn(),
    listRevalidationJobs: vi.fn(),
    getRevalidationJob: vi.fn(),
    getTufStatus: vi.fn(),
    getTufMetadata: vi.fn(),
    getTufTargetContent: vi.fn(),
    verifyTufTarget: vi.fn(),
    search: vi.fn(),
    ...overrides.connector,
  } satisfies RegistryConnector;
  const audit = {
    publishToolExecution: vi.fn(),
    publishAuthEvent: vi.fn(),
  } satisfies AuditPublisher;
  const policy = {
    evaluate: vi.fn(async () => ({
      effect: 'allow' as const,
      reason: 'ok',
      limits_applied: { max_rows: 50, timeout_ms: 15_000, max_output_bytes: 65_536 },
    })),
  } satisfies PolicyService;
  const cognitive = {
    shape: vi.fn(async ({ result }: { result: unknown }) => ({
      result,
      summarized: false,
      estimated_tokens: 0,
    })),
  } satisfies CognitiveService;
  const useCase = new ExecuteToolUseCase({
    registry: ToolRegistry.buildDefault(),
    policy,
    warehouse: {} as unknown as WarehouseConnector,
    registryConnector: connector,
    audit,
    cognitive,
  });
  return { useCase, connector, policy, audit };
}

describe('ExecuteToolUseCase time-aware dispatch', () => {
  const cases = [
    {
      tool_name: 'registry.list_commits',
      connector_key: 'listCommits' as const,
      raw_input: { valid_at: '2026-03-03T00:00:00Z' },
      result: { commits: [summary(C0)] },
    },
    {
      tool_name: 'registry.get_commit',
      connector_key: 'getCommit' as const,
      raw_input: { commit_id: 'c1' },
      result: commitDetails,
    },
    {
      tool_name: 'registry.get_commit_diff',
      connector_key: 'getCommitDiff' as const,
      raw_input: { commit_id: 'c1', base_commit_id: 'c0' },
      result: commitDiff,
    },
    {
      tool_name: 'registry.get_commit_ancestry',
      connector_key: 'getCommitAncestry' as const,
      raw_input: { commit_id: 'c1', max_depth: 3, max_nodes: 50 },
      result: commitAncestry,
    },
    {
      tool_name: 'registry.get_commit_descendants',
      connector_key: 'getCommitDescendants' as const,
      raw_input: { commit_id: 'c0', max_depth: 3, max_nodes: 50 },
      result: commitDescendants,
    },
    {
      tool_name: 'registry.get_commit_merge_base',
      connector_key: 'getCommitMergeBase' as const,
      raw_input: {
        commit_id: 'c1',
        other_commit_id: 'c0',
        max_depth: 3,
        max_nodes: 50,
      },
      result: commitMergeBase,
    },
    {
      tool_name: 'registry.get_commit_range',
      connector_key: 'getCommitRange' as const,
      raw_input: {
        commit_id: 'c1',
        base_commit_id: 'c0',
        max_depth: 3,
        max_nodes: 50,
      },
      result: commitRange,
    },
    {
      tool_name: 'registry.get_pointer_timeline',
      connector_key: 'getPointerTimeline' as const,
      raw_input: {
        pointer_kind: 'ref',
        pointer_name: 'main',
        author: 'alice',
        since: '2026-03-01T00:00:00Z',
        until: '2026-03-10T00:00:00Z',
        limit: 10,
        offset: 0,
      },
      result: pointerTimeline,
    },
    {
      tool_name: 'registry.list_refs',
      connector_key: 'listRefs' as const,
      raw_input: { commit_urn: C1 },
      result: { refs: [summary(REF_MAIN)] },
    },
    {
      tool_name: 'registry.get_ref',
      connector_key: 'getRef' as const,
      raw_input: { ref_name: 'main' },
      result: refDetails,
    },
    {
      tool_name: 'registry.list_ref_history',
      connector_key: 'listRefHistory' as const,
      raw_input: { ref_name: 'main' },
      result: refHistory,
    },
    {
      tool_name: 'registry.list_tags',
      connector_key: 'listTags' as const,
      raw_input: { commit_urn: C1 },
      result: { tags: [summary(TAG_RELEASE)] },
    },
    {
      tool_name: 'registry.get_tag',
      connector_key: 'getTag' as const,
      raw_input: { tag_name: 'release-1' },
      result: tagDetails,
    },
    {
      tool_name: 'registry.list_workspaces',
      connector_key: 'listWorkspaces' as const,
      raw_input: { base_commit_urn: C1 },
      result: { workspaces: [summary(WORKSPACE)] },
    },
    {
      tool_name: 'registry.get_workspace',
      connector_key: 'getWorkspace' as const,
      raw_input: { workspace_id: 'team-alpha' },
      result: workspaceDetails,
    },
    {
      tool_name: 'registry.list_workspace_history',
      connector_key: 'listWorkspaceHistory' as const,
      raw_input: { workspace_id: 'team-alpha' },
      result: workspaceHistory,
    },
    {
      tool_name: 'registry.list_artifact_manifests',
      connector_key: 'listArtifactManifests' as const,
      raw_input: {},
      result: { manifests: [summary(M1)] },
    },
    {
      tool_name: 'registry.get_artifact_manifest',
      connector_key: 'getArtifactManifest' as const,
      raw_input: { manifest_id: 'manifest-1' },
      result: {
        manifest: summary(M1),
        blobs: [summary(B1)],
        included_by_commits: [summary(C0)],
      },
    },
    {
      tool_name: 'registry.get_artifact_manifest_diff',
      connector_key: 'getArtifactManifestDiff' as const,
      raw_input: { manifest_id: 'manifest-2', base_manifest_id: 'manifest-1' },
      result: manifestDiff,
    },
    {
      tool_name: 'registry.list_retention_roots',
      connector_key: 'listRetentionRoots' as const,
      raw_input: {},
      result: { retention_roots: [summary(ROOT_1)] },
    },
    {
      tool_name: 'registry.analyze_retention_root',
      connector_key: 'analyzeRetentionRoot' as const,
      raw_input: { root_id: 'root-1' },
      result: analysis,
    },
    {
      tool_name: 'registry.preview_gc_plan',
      connector_key: 'previewGcPlan' as const,
      raw_input: { root_id: 'root-1' },
      result: gcPlan,
    },
    {
      tool_name: 'registry.list_gc_jobs',
      connector_key: 'listGcJobs' as const,
      raw_input: {},
      result: { gc_jobs: [summary(JOB)] },
    },
    {
      tool_name: 'registry.get_gc_job',
      connector_key: 'getGcJob' as const,
      raw_input: { job_id: 'job-1' },
      result: { gc_job: summary(JOB), retention_roots: [summary(ROOT_1)] },
    },
    {
      tool_name: 'registry.list_gc_job_executions',
      connector_key: 'listGcJobExecutions' as const,
      raw_input: { job_id: 'job-1' },
      result: gcJobExecutions,
    },
    {
      tool_name: 'registry.get_gc_job_reclamation_preview',
      connector_key: 'getGcJobReclamationPreview' as const,
      raw_input: { job_id: 'job-1' },
      result: gcJobReclamationPreview,
    },
    {
      tool_name: 'registry.list_gc_job_reclamations',
      connector_key: 'listGcJobReclamations' as const,
      raw_input: { job_id: 'job-1' },
      result: gcJobReclamations,
    },
    {
      tool_name: 'registry.list_gc_job_reclamation_approvals',
      connector_key: 'listGcJobReclamationApprovals' as const,
      raw_input: { job_id: 'job-1' },
      result: gcJobReclamationApprovals,
    },
  ];

  for (const testCase of cases) {
    it(`dispatches ${testCase.tool_name} and audits`, async () => {
      const handler = vi.fn(async () => testCase.result);
      const { useCase, policy, audit } = makeExecuteUseCase({
        connector: { [testCase.connector_key]: handler },
      });
      const res = await useCase.execute({
        tool_name: testCase.tool_name,
        principal: anonymousPrincipal,
        raw_input: testCase.raw_input,
        ctx,
      });
      expect(res.error).toBeNull();
      expect(res.result).toEqual(testCase.result);
      expect(policy.evaluate).toHaveBeenCalledTimes(1);
      expect(handler).toHaveBeenCalledWith(testCase.raw_input, ctx);
      expect(audit.publishToolExecution).toHaveBeenCalledWith(
        expect.objectContaining({ tool_name: testCase.tool_name, tool_version: '1.0.0' }),
      );
    });
  }

  it('rejects invalid time-aware inputs before policy, connector, or audit', async () => {
    for (const [tool_name, raw_input] of [
      ['registry.list_commits', { valid_at: 'not-a-date' }],
      ['registry.get_commit', {}],
      ['registry.get_commit', { commit_id: '' }],
      ['registry.get_commit', { commit_id: 'c1', valid_at: 'not-a-date' }],
      ['registry.get_commit_diff', {}],
      ['registry.get_commit_diff', { commit_id: 'c1', base_commit_id: '' }],
      ['registry.get_commit_ancestry', {}],
      ['registry.get_commit_ancestry', { commit_id: 'c1', max_depth: 0 }],
      ['registry.get_commit_ancestry', { commit_id: 'c1', max_nodes: 501 }],
      ['registry.get_commit_descendants', {}],
      ['registry.get_commit_descendants', { commit_id: 'c0', max_depth: 0 }],
      ['registry.get_commit_descendants', { commit_id: 'c0', max_nodes: 501 }],
      ['registry.get_commit_merge_base', {}],
      ['registry.get_commit_merge_base', { commit_id: 'c1' }],
      ['registry.get_commit_merge_base', { commit_id: 'c1', other_commit_id: '' }],
      ['registry.get_commit_merge_base', { commit_id: 'c1', other_commit_id: 'c0', max_depth: 0 }],
      ['registry.get_commit_merge_base', { commit_id: 'c1', other_commit_id: 'c0', max_nodes: 501 }],
      ['registry.get_commit_range', {}],
      ['registry.get_commit_range', { commit_id: 'c1' }],
      ['registry.get_commit_range', { commit_id: 'c1', base_commit_id: '' }],
      ['registry.get_commit_range', { commit_id: 'c1', base_commit_id: 'c0', max_depth: 0 }],
      ['registry.get_commit_range', { commit_id: 'c1', base_commit_id: 'c0', max_nodes: 501 }],
      ['registry.get_pointer_timeline', null],
      ['registry.get_pointer_timeline', { pointer_kind: 'tag' }],
      ['registry.get_pointer_timeline', { pointer_name: '' }],
      ['registry.get_pointer_timeline', { author: 'x'.repeat(201) }],
      ['registry.get_pointer_timeline', { since: 'not-a-date' }],
      ['registry.get_pointer_timeline', { limit: 0 }],
      ['registry.get_pointer_timeline', { offset: -1 }],
      ['registry.list_refs', { commit_urn: '' }],
      ['registry.get_ref', { ref_name: '' }],
      ['registry.list_ref_history', {}],
      ['registry.list_ref_history', { ref_name: '' }],
      ['registry.list_tags', { valid_at: 'not-a-date' }],
      ['registry.get_tag', {}],
      ['registry.list_workspaces', { base_commit_urn: '' }],
      ['registry.get_workspace', {}],
      ['registry.list_workspace_history', {}],
      ['registry.list_workspace_history', { workspace_id: '' }],
      ['registry.list_workspace_history', { workspace_id: 'team-alpha', valid_at: 'not-a-date' }],
      ['registry.list_artifact_manifests', null],
      ['registry.get_artifact_manifest', {}],
      ['registry.get_artifact_manifest', { manifest_id: '' }],
      ['registry.get_artifact_manifest_diff', {}],
      ['registry.get_artifact_manifest_diff', { manifest_id: 'manifest-1', base_manifest_id: '' }],
      ['registry.list_retention_roots', []],
      ['registry.analyze_retention_root', {}],
      ['registry.analyze_retention_root', { root_id: 'root-1', valid_at: 'not-a-date' }],
      ['registry.preview_gc_plan', {}],
      ['registry.preview_gc_plan', { root_id: 'root-1', transaction_as_of: 5 }],
      ['registry.list_gc_jobs', null],
      ['registry.get_gc_job', {}],
      ['registry.get_gc_job', { job_id: '' }],
      ['registry.list_gc_job_executions', {}],
      ['registry.list_gc_job_executions', { job_id: '' }],
      ['registry.list_gc_job_executions', { job_id: 'x'.repeat(501) }],
      ['registry.get_gc_job_reclamation_preview', {}],
      ['registry.get_gc_job_reclamation_preview', { job_id: '' }],
      ['registry.get_gc_job_reclamation_preview', { job_id: 'x'.repeat(501) }],
      ['registry.list_gc_job_reclamations', {}],
      ['registry.list_gc_job_reclamations', { job_id: '' }],
      ['registry.list_gc_job_reclamations', { job_id: 'x'.repeat(501) }],
      ['registry.list_gc_job_reclamation_approvals', {}],
      ['registry.list_gc_job_reclamation_approvals', { job_id: '' }],
      ['registry.list_gc_job_reclamation_approvals', { job_id: 'x'.repeat(501) }],
    ] as const) {
      const { useCase, policy, connector, audit } = makeExecuteUseCase();
      await expect(
        useCase.execute({
          tool_name,
          principal: anonymousPrincipal,
          raw_input,
          ctx,
        }),
      ).rejects.toMatchObject({ code: ErrorCode.ValidationError });
      expect(policy.evaluate).not.toHaveBeenCalled();
      expect(audit.publishToolExecution).not.toHaveBeenCalled();
      for (const handler of Object.values(connector)) {
        expect(handler).not.toHaveBeenCalled();
      }
    }
  });
});
