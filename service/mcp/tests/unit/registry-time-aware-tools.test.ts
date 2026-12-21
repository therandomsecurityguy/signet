import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import type { ArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import {
  artifactBlobUrn,
  artifactManifestUrn,
  commitUrn,
  gcJobUrn,
  refUrn,
  retentionRootUrn,
  tagUrn,
  workspaceUrn,
} from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
import type { RegistryService } from '../../../registry/application/ports/registry-service.js';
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
  RegistryListRefsInputSchema,
  RegistryListRefsOutputSchema,
} from '../../src/contracts/tools/registry-list-refs.js';
import {
  RegistryGetRefInputSchema,
  RegistryGetRefOutputSchema,
} from '../../src/contracts/tools/registry-get-ref.js';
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
  RegistryListArtifactManifestsInputSchema,
  RegistryListArtifactManifestsOutputSchema,
} from '../../src/contracts/tools/registry-list-artifact-manifests.js';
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

const refDetails = {
  ref: summary(REF_MAIN),
  target_commit: summary(C1),
  target_commit_parents: [summary(C0)],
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
      { ref_name: 'main' },
      { tag_name: 'release-1' },
      { workspace_id: 'team-alpha' },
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
  });

  it('parses every time-aware output contract and rejects malformed shapes', () => {
    expect(RegistryListCommitsOutputSchema.safeParse({ commits: [summary(C0)] }).success).toBe(true);
    expect(RegistryGetCommitOutputSchema.safeParse(commitDetails).success).toBe(true);
    expect(RegistryListRefsOutputSchema.safeParse({ refs: [summary(REF_MAIN)] }).success).toBe(true);
    expect(RegistryGetRefOutputSchema.safeParse(refDetails).success).toBe(true);
    expect(RegistryListTagsOutputSchema.safeParse({ tags: [summary(TAG_RELEASE)] }).success).toBe(true);
    expect(RegistryGetTagOutputSchema.safeParse(tagDetails).success).toBe(true);
    expect(
      RegistryListWorkspacesOutputSchema.safeParse({ workspaces: [summary(WORKSPACE)] }).success,
    ).toBe(true);
    expect(RegistryGetWorkspaceOutputSchema.safeParse(workspaceDetails).success).toBe(true);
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
  });

  it('emits JSON Schema for every input and output contract', () => {
    for (const schema of [
      RegistryListCommitsInputSchema,
      RegistryListCommitsOutputSchema,
      RegistryGetCommitInputSchema,
      RegistryGetCommitOutputSchema,
      RegistryListRefsInputSchema,
      RegistryListRefsOutputSchema,
      RegistryGetRefInputSchema,
      RegistryGetRefOutputSchema,
      RegistryListTagsInputSchema,
      RegistryListTagsOutputSchema,
      RegistryGetTagInputSchema,
      RegistryGetTagOutputSchema,
      RegistryListWorkspacesInputSchema,
      RegistryListWorkspacesOutputSchema,
      RegistryGetWorkspaceInputSchema,
      RegistryGetWorkspaceOutputSchema,
      RegistryListArtifactManifestsInputSchema,
      RegistryListArtifactManifestsOutputSchema,
      RegistryListRetentionRootsInputSchema,
      RegistryListRetentionRootsOutputSchema,
      RegistryAnalyzeRetentionRootInputSchema,
      RegistryAnalyzeRetentionRootOutputSchema,
      RegistryPreviewGcPlanInputSchema,
      RegistryPreviewGcPlanOutputSchema,
      RegistryListGcJobsInputSchema,
      RegistryListGcJobsOutputSchema,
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
  it('registers thirteen READ_ONLY version 1.0.0 tools beside graph subgraph', () => {
    const registry = ToolRegistry.buildDefault();
    const names = registry.list().map((entry) => entry.name);
    const graphSubgraph = names.indexOf('registry.get_graph_subgraph');
    const expected = [
      'registry.list_commits',
      'registry.get_commit',
      'registry.list_refs',
      'registry.get_ref',
      'registry.list_tags',
      'registry.get_tag',
      'registry.list_workspaces',
      'registry.get_workspace',
      'registry.list_artifact_manifests',
      'registry.list_retention_roots',
      'registry.analyze_retention_root',
      'registry.preview_gc_plan',
      'registry.list_gc_jobs',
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
    expect(names.indexOf('registry.list_tasks')).toBe(graphSubgraph + 14);
    expect(registry.get('registry.get_commit')?.description).toContain('COMMIT_NOT_FOUND');
    expect(registry.get('registry.get_ref')?.description).toContain('REF_NOT_FOUND');
    expect(registry.get('registry.get_tag')?.description).toContain('TAG_NOT_FOUND');
    expect(registry.get('registry.get_workspace')?.description).toContain(
      'WORKSPACE_NOT_FOUND',
    );
    expect(registry.get('registry.analyze_retention_root')?.description).toContain(
      'RETENTION_ROOT_NOT_FOUND',
    );
    expect(registry.get('registry.preview_gc_plan')?.description).toContain(
      'RETENTION_ROOT_NOT_FOUND',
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
      listRefs: vi.fn(async () => ({ refs: [summary(REF_MAIN)] })),
      getRefDetails: vi.fn(async () => refDetails),
      listTags: vi.fn(async () => ({ tags: [summary(TAG_RELEASE)] })),
      getTagDetails: vi.fn(async () => tagDetails),
      listWorkspaces: vi.fn(async () => ({ workspaces: [summary(WORKSPACE)] })),
      getWorkspaceDetails: vi.fn(async () => workspaceDetails),
      listArtifactManifests: vi.fn(async () => ({ manifests: [summary(M1)] })),
      listRetentionRoots: vi.fn(async () => ({ retention_roots: [summary(ROOT_1)] })),
      analyzeRetentionRoot: vi.fn(async () => analysis),
      previewGcPlan: vi.fn(async () => gcPlan),
      listGcJobs: vi.fn(async () => ({ gc_jobs: [summary(JOB)] })),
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

    await expect(connector.listRefs({}, ctx)).resolves.toEqual({ refs: [summary(REF_MAIN)] });
    expect(timeAware.listRefs).toHaveBeenLastCalledWith(undefined);
    await connector.listRefs({ commit_urn: C1, valid_at: '2026-03-10T00:00:00Z' }, ctx);
    expect(timeAware.listRefs).toHaveBeenLastCalledWith({
      commit_urn: C1,
      valid_at: '2026-03-10T00:00:00Z',
    });
    await expect(connector.getRef({ ref_name: 'main' }, ctx)).resolves.toEqual(refDetails);
    expect(timeAware.getRefDetails).toHaveBeenCalledWith({ ref_urn: REF_MAIN });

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

    await expect(connector.listArtifactManifests({}, ctx)).resolves.toEqual({
      manifests: [summary(M1)],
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
  });

  it('maps missing time-aware entities to explicit 404 errors', async () => {
    const connector = makeServiceConnector({
      getCommitDetails: vi.fn(async () => null),
      getRefDetails: vi.fn(async () => null),
      getTagDetails: vi.fn(async () => null),
      getWorkspaceDetails: vi.fn(async () => null),
      analyzeRetentionRoot: vi.fn(async () => null),
      previewGcPlan: vi.fn(async () => null),
    });

    for (const [call, code, message] of [
      [
        () => connector.getCommit({ commit_id: 'missing' }, ctx),
        ErrorCode.CommitNotFound,
        'Commit not found.',
      ],
      [
        () => connector.getRef({ ref_name: 'missing' }, ctx),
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
        () => connector.analyzeRetentionRoot({ root_id: 'missing' }, ctx),
        ErrorCode.RetentionRootNotFound,
        'Retention root not found.',
      ],
      [
        () => connector.previewGcPlan({ root_id: 'missing' }, ctx),
        ErrorCode.RetentionRootNotFound,
        'Retention root not found.',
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
    expect((await connector.listArtifactManifests({}, ctx)).manifests.map((item) => item.urn)).toEqual([
      M1,
      M2,
      M3,
    ]);
    expect((await connector.listRetentionRoots({}, ctx)).retention_roots.map((item) => item.urn)).toEqual([
      ROOT_1,
      ROOT_2,
    ]);
    expect((await connector.listGcJobs({}, ctx)).gc_jobs.map((item) => item.urn)).toEqual([JOB]);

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
      [() => connector.getTag({ tag_name: 'missing' }, ctx), ErrorCode.TagNotFound],
      [
        () => connector.getWorkspace({ workspace_id: 'missing' }, ctx),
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
    ] as const) {
      await expect(call()).rejects.toMatchObject({ code, httpStatus: 404 });
    }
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
    listRefs: vi.fn(),
    getRef: vi.fn(),
    listTags: vi.fn(),
    getTag: vi.fn(),
    listWorkspaces: vi.fn(),
    getWorkspace: vi.fn(),
    listArtifactManifests: vi.fn(),
    listRetentionRoots: vi.fn(),
    analyzeRetentionRoot: vi.fn(),
    previewGcPlan: vi.fn(),
    listGcJobs: vi.fn(),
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
      tool_name: 'registry.list_artifact_manifests',
      connector_key: 'listArtifactManifests' as const,
      raw_input: {},
      result: { manifests: [summary(M1)] },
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
      ['registry.list_refs', { commit_urn: '' }],
      ['registry.get_ref', { ref_name: '' }],
      ['registry.list_tags', { valid_at: 'not-a-date' }],
      ['registry.get_tag', {}],
      ['registry.list_workspaces', { base_commit_urn: '' }],
      ['registry.get_workspace', {}],
      ['registry.list_artifact_manifests', null],
      ['registry.list_retention_roots', []],
      ['registry.analyze_retention_root', {}],
      ['registry.analyze_retention_root', { root_id: 'root-1', valid_at: 'not-a-date' }],
      ['registry.preview_gc_plan', {}],
      ['registry.preview_gc_plan', { root_id: 'root-1', transaction_as_of: 5 }],
      ['registry.list_gc_jobs', null],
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
