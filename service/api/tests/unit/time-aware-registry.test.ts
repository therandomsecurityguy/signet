import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import { readGraphSubgraph } from '../../../../service/registry/application/services/graph-subgraph.js';
import { GraphWriteGate } from '../../../../service/registry/application/services/graph-write-gate.js';
import { buildTimeAwareCore } from '../../../../service/registry/application/time-aware/build-time-aware-core.js';
import { FsCasArtifactStore } from '../../../../service/registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import { InMemoryGraphStore } from '../../../../service/registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import { JsonFileGraphStore } from '../../../../service/registry/domain/signet/db/graph/freeform/registry/json-file-graph-store.js';
import type { ArtifactStore } from '../../../../service/registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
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
  workspaceUrn,
} from '../../../../service/registry/domain/signet/db/graph/freeform/registry/urn.js';

function cloneProperties(properties: Record<string, unknown>): Record<string, unknown> {
  return JSON.parse(JSON.stringify(properties)) as Record<string, unknown>;
}

function gcExecutionSnapshot(input: {
  jobId: string;
  version: number;
  operation: 'execute' | 'replan';
  author: string;
  rootUrn: string;
  recordedAt?: string;
}): Record<string, unknown> {
  return {
    job_id: input.jobId,
    job_urn: gcJobUrn(input.jobId),
    execution_version: input.version,
    operation: input.operation,
    execution_mode: 'plan_only',
    author: input.author,
    recorded_at: input.recordedAt ?? '2026-12-01T00:00:00.000Z',
    analyzed_root_count: 1,
    candidate_blob_count: 0,
    protected_blob_count: 0,
    blocker_count: 0,
    root_summaries: [
      {
        retention_root_urn: input.rootUrn,
        candidate_blob_count: 0,
        protected_blob_count: 0,
        blocker_count: 0,
      },
    ],
  };
}

describe('time-aware registry core', () => {
  it('creates commit lineage and resolves navigation details', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-core-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;

      const manifest = await core.createArtifactManifest({
        manifest_id: 'manifest-1',
        author: 'pablo',
        artifact_blobs: [{ content: 'hello', encoding: 'utf8', original_path: 'skills/example.md' }],
      });

      const parent = await core.createCommit({
        commit_id: 'c0',
        author: 'pablo',
        message: 'ancestor semantic state',
        transaction_time: '2026-03-01T00:00:00Z',
        valid_from: '2026-03-01T00:00:00Z',
        valid_to: '2026-03-05T00:00:00Z',
      });
      const commit = await core.createCommit({
        commit_id: 'c1',
        author: 'pablo',
        message: 'initial semantic state',
        parent_commit_urns: [parent.value.urn],
        manifest_urns: [manifest.value.urn],
        ontology_version: 'v1',
        validation_rules_version: 'vr1',
        transaction_time: '2026-03-05T00:00:00Z',
        valid_from: '2026-03-05T00:00:00Z',
      });
      expect(commit.created).toBe(true);

      const ref = await core.createRef({
        ref_name: 'main',
        commit_urn: commit.value.urn,
        author: 'pablo',
      });
      expect(ref.created).toBe(true);

      const tag = await core.createTag({
        tag_name: 'release-1',
        commit_urn: commit.value.urn,
        author: 'pablo',
      });
      expect(tag.created).toBe(true);

      const workspace = await core.createDraftWorkspaceFromRef({
        workspace_id: 'team-alpha',
        ref_name: 'main',
        owner: 'alpha',
      });
      expect(workspace.created).toBe(true);

      await expect(core.listCommits()).resolves.toMatchObject({
        commits: [{ urn: 'urn:sg:commit:c0' }, { urn: 'urn:sg:commit:c1' }],
      });
      await expect(core.listRefs()).resolves.toMatchObject({
        refs: [{ urn: 'urn:sg:ref:main' }],
      });
      await expect(core.listRefs({ commit_urn: commit.value.urn })).resolves.toMatchObject({
        refs: [{ urn: 'urn:sg:ref:main' }],
      });
      await expect(core.listTags()).resolves.toMatchObject({
        tags: [{ urn: 'urn:sg:tag:release-1' }],
      });
      await expect(core.listTags({ commit_urn: commit.value.urn })).resolves.toMatchObject({
        tags: [{ urn: 'urn:sg:tag:release-1' }],
      });
      await expect(core.listWorkspaces()).resolves.toMatchObject({
        workspaces: [{ urn: 'urn:sg:workspace:team-alpha' }],
      });
      await expect(core.listWorkspaces({ base_commit_urn: commit.value.urn })).resolves.toMatchObject({
        workspaces: [{ urn: 'urn:sg:workspace:team-alpha' }],
      });
      await expect(
        core.listCommits({
          valid_at: '2026-03-03T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toMatchObject({
        commits: [{ urn: 'urn:sg:commit:c0' }],
      });
      await expect(
        core.listCommits({
          valid_at: '2026-03-06T00:00:00Z',
          transaction_as_of: '2026-03-04T00:00:00Z',
        }),
      ).resolves.toEqual({ commits: [] });
      await expect(
        core.listRefs({
          valid_at: '2026-03-03T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toEqual({ refs: [] });
      await expect(
        core.getCommitDetails({
          commit_urn: commit.value.urn,
          transaction_as_of: '2026-03-04T00:00:00Z',
        }),
      ).resolves.toBeNull();

      await expect(core.getCommitDetails({ commit_urn: commit.value.urn })).resolves.toMatchObject({
        commit: { urn: 'urn:sg:commit:c1' },
        parent_commits: [{ urn: 'urn:sg:commit:c0' }],
        child_commits: [],
        manifests: [{ urn: 'urn:sg:artifact-manifest:manifest-1' }],
        blobs: [{ urn: 'urn:sg:artifact-blob:sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824' }],
        refs: [{ urn: 'urn:sg:ref:main' }],
        tags: [{ urn: 'urn:sg:tag:release-1' }],
        workspaces: [{ urn: 'urn:sg:workspace:team-alpha' }],
      });
      await expect(core.getCommitDetails({ commit_urn: parent.value.urn })).resolves.toMatchObject({
        commit: { urn: 'urn:sg:commit:c0' },
        child_commits: [{ urn: 'urn:sg:commit:c1' }],
      });
      await expect(core.getRefDetails({ ref_urn: ref.value.urn })).resolves.toMatchObject({
        ref: { urn: 'urn:sg:ref:main' },
        target_commit: { urn: 'urn:sg:commit:c1' },
        target_commit_parents: [{ urn: 'urn:sg:commit:c0' }],
      });
      await expect(core.getTagDetails({ tag_urn: tag.value.urn })).resolves.toMatchObject({
        tag: { urn: 'urn:sg:tag:release-1' },
        target_commit: { urn: 'urn:sg:commit:c1' },
      });
      await expect(core.getWorkspaceDetails({ workspace_urn: workspace.value.urn })).resolves.toMatchObject({
        workspace: { urn: 'urn:sg:workspace:team-alpha' },
        base_commit: { urn: 'urn:sg:commit:c1' },
      });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('stores and filters first-class temporal metadata on refs, tags, and workspaces', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-pointer-temporal-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;

      const c0 = await core.createCommit({
        commit_id: 'c0',
        author: 'pablo',
        message: 'base state',
        transaction_time: '2026-03-01T00:00:00Z',
        valid_from: '2026-03-01T00:00:00Z',
        valid_to: '2026-04-01T00:00:00Z',
      });
      const c1 = await core.createCommit({
        commit_id: 'c1',
        author: 'pablo',
        message: 'next state',
        parent_commit_urns: [c0.value.urn],
        transaction_time: '2026-03-05T00:00:00Z',
        valid_from: '2026-03-05T00:00:00Z',
      });
      const main = await core.createRef({
        ref_name: 'main',
        commit_urn: c0.value.urn,
        author: 'pablo',
        transaction_time: '2026-03-02T00:00:00Z',
        valid_from: '2026-03-02T00:00:00Z',
        valid_to: '2026-03-04T00:00:00Z',
      });
      const longLived = await core.createRef({
        ref_name: 'long',
        commit_urn: c0.value.urn,
        author: 'pablo',
        transaction_time: '2026-03-01T00:00:00Z',
        valid_from: '2026-03-01T00:00:00Z',
      });
      const release = await core.createTag({
        tag_name: 'release-1',
        commit_urn: c1.value.urn,
        author: 'pablo',
        transaction_time: '2026-03-06T00:00:00Z',
        valid_from: '2026-03-06T00:00:00Z',
        valid_to: '2026-03-08T00:00:00Z',
      });
      const workspace = await core.createDraftWorkspaceFromRef({
        workspace_id: 'team-alpha',
        ref_name: 'main',
        owner: 'alpha',
        transaction_time: '2026-03-02T00:00:00Z',
        valid_from: '2026-03-02T00:00:00Z',
        valid_to: '2026-03-04T00:00:00Z',
      });
      const hiddenTargetTag = await core.createTag({
        tag_name: 'future-target',
        commit_urn: c1.value.urn,
        author: 'pablo',
        transaction_time: '2026-03-01T00:00:00Z',
        valid_from: '2026-03-01T00:00:00Z',
        valid_to: '2026-03-04T00:00:00Z',
      });
      const hiddenBaseWorkspace = await core.createWorkspace({
        workspace_id: 'future-base',
        base_commit_urn: c1.value.urn,
        owner: 'alpha',
        transaction_time: '2026-03-01T00:00:00Z',
        valid_from: '2026-03-01T00:00:00Z',
        valid_to: '2026-03-04T00:00:00Z',
      });

      expect(main.value.properties).toMatchObject({
        ref_name: 'main',
        transaction_time: '2026-03-02T00:00:00Z',
        valid_from: '2026-03-02T00:00:00Z',
        valid_to: '2026-03-04T00:00:00Z',
      });
      expect(release.value.properties).toMatchObject({
        tag_name: 'release-1',
        transaction_time: '2026-03-06T00:00:00Z',
        valid_from: '2026-03-06T00:00:00Z',
        valid_to: '2026-03-08T00:00:00Z',
      });
      expect(workspace.value.properties).toMatchObject({
        workspace_id: 'team-alpha',
        transaction_time: '2026-03-02T00:00:00Z',
        valid_from: '2026-03-02T00:00:00Z',
        valid_to: '2026-03-04T00:00:00Z',
      });

      const refsAt = async (query: Record<string, string>) =>
        (await core.listRefs(query)).refs.map((entry) => entry.urn);
      await expect(
        refsAt({
          valid_at: '2026-03-03T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toEqual([longLived.value.urn, main.value.urn]);
      await expect(
        refsAt({
          valid_at: '2026-03-02T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toEqual([longLived.value.urn, main.value.urn]);
      await expect(
        refsAt({
          valid_at: '2026-04-05T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toEqual([]);
      await expect(
        refsAt({
          valid_at: '2026-03-01T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toEqual([longLived.value.urn]);
      await expect(
        refsAt({
          valid_at: '2026-03-04T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toEqual([longLived.value.urn]);
      await expect(
        refsAt({
          valid_at: '2026-03-03T00:00:00Z',
          transaction_as_of: '2026-03-01T00:00:00Z',
        }),
      ).resolves.toEqual([longLived.value.urn]);
      await expect(
        refsAt({
          commit_urn: c0.value.urn,
          valid_at: '2026-03-03T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toEqual([longLived.value.urn, main.value.urn]);
      await expect(
        refsAt({
          commit_urn: c0.value.urn,
          valid_at: '2026-03-01T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toEqual([longLived.value.urn]);

      const tagsAt = async (query: Record<string, string>) =>
        (await core.listTags(query)).tags.map((entry) => entry.urn);
      await expect(
        tagsAt({
          valid_at: '2026-03-07T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toEqual([release.value.urn]);
      await expect(
        tagsAt({
          valid_at: '2026-03-03T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toEqual([]);
      await expect(
        tagsAt({
          valid_at: '2026-03-05T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toEqual([]);
      await expect(
        tagsAt({
          valid_at: '2026-03-07T00:00:00Z',
          transaction_as_of: '2026-03-05T00:00:00Z',
        }),
      ).resolves.toEqual([]);

      const workspacesAt = async (query: Record<string, string>) =>
        (await core.listWorkspaces(query)).workspaces.map((entry) => entry.urn);
      await expect(
        workspacesAt({
          valid_at: '2026-03-03T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toEqual([workspace.value.urn]);
      await expect(
        workspacesAt({
          valid_at: '2026-03-04T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toEqual([]);
      await expect(
        workspacesAt({
          valid_at: '2026-03-03T00:00:00Z',
          transaction_as_of: '2026-03-01T00:00:00Z',
        }),
      ).resolves.toEqual([]);

      await expect(
        core.getRefDetails({
          ref_urn: main.value.urn,
          valid_at: '2026-03-03T00:00:00Z',
        }),
      ).resolves.toMatchObject({ ref: { urn: main.value.urn } });
      await expect(
        core.getRefDetails({
          ref_urn: main.value.urn,
          valid_at: '2026-03-04T00:00:00Z',
        }),
      ).resolves.toBeNull();
      await expect(
        core.getTagDetails({
          tag_urn: release.value.urn,
          valid_at: '2026-03-05T00:00:00Z',
        }),
      ).resolves.toBeNull();
      await expect(
        core.getWorkspaceDetails({
          workspace_urn: workspace.value.urn,
          transaction_as_of: '2026-03-01T00:00:00Z',
        }),
      ).resolves.toBeNull();
      await expect(
        core.getRefDetails({
          ref_urn: longLived.value.urn,
          valid_at: '2026-04-05T00:00:00Z',
        }),
      ).resolves.toBeNull();
      await expect(
        core.getTagDetails({
          tag_urn: hiddenTargetTag.value.urn,
          valid_at: '2026-03-03T00:00:00Z',
        }),
      ).resolves.toBeNull();
      await expect(
        core.getWorkspaceDetails({
          workspace_urn: hiddenBaseWorkspace.value.urn,
          valid_at: '2026-03-03T00:00:00Z',
        }),
      ).resolves.toBeNull();
      await expect(
        core.getCommitDetails({
          commit_urn: c0.value.urn,
          valid_at: '2026-03-03T00:00:00Z',
        }),
      ).resolves.toMatchObject({
        refs: [{ urn: longLived.value.urn }, { urn: main.value.urn }],
        tags: [],
        workspaces: [{ urn: workspace.value.urn }],
      });
      await expect(
        core.getCommitDetails({
          commit_urn: c0.value.urn,
          valid_at: '2026-03-04T00:00:00Z',
        }),
      ).resolves.toMatchObject({
        refs: [{ urn: longLived.value.urn }],
        workspaces: [],
      });

      const root = await core.createRetentionRoot({
        root_id: 'root-1',
        root_kind: 'release',
        commit_urns: [c0.value.urn],
      });
      await expect(
        core.analyzeRetentionRoot({
          retention_root_urn: root.value.urn,
          valid_at: '2026-03-03T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toMatchObject({
        refs: [{ urn: longLived.value.urn }, { urn: main.value.urn }],
        workspaces: [{ urn: workspace.value.urn }],
      });
      await expect(
        core.analyzeRetentionRoot({
          retention_root_urn: root.value.urn,
          valid_at: '2026-03-04T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toMatchObject({
        refs: [{ urn: longLived.value.urn }],
        workspaces: [],
      });
      const earlyPlan = await core.previewGcPlan({
        retention_root_urn: root.value.urn,
        valid_at: '2026-03-03T00:00:00Z',
        transaction_as_of: '2026-03-10T00:00:00Z',
      });
      await expect(earlyPlan).not.toBeNull();
      expect(
        earlyPlan!.blockers
          .filter((blocker) => blocker.blocker_kind === 'REF')
          .map((blocker) => blocker.blocker.urn),
      ).toEqual([longLived.value.urn, main.value.urn]);
      expect(
        earlyPlan!.blockers.some(
          (blocker) =>
            blocker.blocker_kind === 'WORKSPACE' &&
            blocker.blocker.urn === workspace.value.urn,
        ),
      ).toBe(true);
      const latePlan = await core.previewGcPlan({
        retention_root_urn: root.value.urn,
        valid_at: '2026-03-04T00:00:00Z',
        transaction_as_of: '2026-03-10T00:00:00Z',
      });
      expect(latePlan).not.toBeNull();
      expect(
        latePlan!.blockers
          .filter((blocker) => blocker.blocker_kind === 'REF')
          .map((blocker) => blocker.blocker.urn),
      ).toEqual([longLived.value.urn]);
      expect(
        latePlan!.blockers.filter((blocker) => blocker.blocker_kind === 'WORKSPACE'),
      ).toEqual([]);

      await expect(
        core.createTag({
          tag_name: 'release-1',
          commit_urn: c1.value.urn,
          author: 'pablo',
          transaction_time: '2026-03-06T00:00:00Z',
          valid_from: '2026-03-06T00:00:00Z',
          valid_to: '2026-03-08T00:00:00Z',
        }),
      ).resolves.toMatchObject({ created: false });
      await expect(
        core.createWorkspace({
          workspace_id: 'team-alpha',
          base_commit_urn: c0.value.urn,
          owner: 'alpha',
          transaction_time: '2026-03-02T00:00:00Z',
          valid_from: '2026-03-02T00:00:00Z',
          valid_to: '2026-03-04T00:00:00Z',
        }),
      ).resolves.toMatchObject({ created: false });
      await expect(
        core.createTag({
          tag_name: 'release-1',
          commit_urn: c1.value.urn,
          author: 'pablo',
          valid_from: '2026-03-07T00:00:00Z',
        }),
      ).rejects.toMatchObject({ code: 'TAG_CREATE_CONFLICT' });

      await expect(
        core.createRef({
          ref_name: 'bad-ref',
          commit_urn: c0.value.urn,
          author: 'pablo',
          transaction_time: 'not-a-date',
        }),
      ).rejects.toMatchObject({ code: 'TIME_AWARE_TEMPORAL_INVALID' });
      await expect(
        core.createTag({
          tag_name: 'bad-tag',
          commit_urn: c1.value.urn,
          author: 'pablo',
          valid_from: '2026-03-04T00:00:00Z',
          valid_to: '2026-03-04T00:00:00Z',
        }),
      ).rejects.toMatchObject({ code: 'TIME_AWARE_TEMPORAL_INVALID' });
      await expect(
        core.createWorkspace({
          workspace_id: 'bad-workspace',
          base_commit_urn: c0.value.urn,
          owner: 'alpha',
          valid_to: '',
        }),
      ).rejects.toMatchObject({ code: 'TIME_AWARE_TEMPORAL_INVALID' });
      await expect(
        core.createDraftWorkspaceFromRef({
          workspace_id: 'bad-draft',
          ref_name: 'main',
          owner: 'alpha',
          valid_from: '2026-03-05T00:00:00Z',
          valid_to: '2026-03-04T00:00:00Z',
        }),
      ).rejects.toMatchObject({ code: 'TIME_AWARE_TEMPORAL_INVALID' });
      await expect(
        core.createTag({
          tag_name: 'overlong-tag',
          commit_urn: c1.value.urn,
          author: 'pablo',
          valid_from: '2026-03-01T00:00:00Z'.padEnd(101, ' '),
        }),
      ).rejects.toMatchObject({ code: 'TIME_AWARE_TEMPORAL_INVALID' });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('moves ref pointers with optimistic versions and append-only history', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-ref-history-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const c0 = await core.createCommit({
        commit_id: 'c0',
        author: 'alice',
        message: 'base',
      });
      const c1 = await core.createCommit({
        commit_id: 'c1',
        author: 'alice',
        message: 'next',
        parent_commit_urns: [c0.value.urn],
      });
      const c2 = await core.createCommit({
        commit_id: 'c2',
        author: 'alice',
        message: 'later',
        parent_commit_urns: [c1.value.urn],
      });

      const created = await core.createRef({
        ref_name: 'main',
        commit_urn: c0.value.urn,
        author: 'alice',
        transaction_time: '2026-03-01T00:00:00Z',
        valid_from: '2026-03-01T00:00:00Z',
      });
      expect(created.created).toBe(true);
      expect(created.value.properties).toMatchObject({ pointer_version: 1 });
      await expect(core.getRefHistory({ ref_urn: created.value.urn })).resolves.toMatchObject({
        pointer_version: 1,
        history: [
          {
            properties: {
              pointer_kind: 'REF',
              pointer_name: 'main',
              pointer_version: 1,
              operation: 'create',
              previous_target_urn: null,
              target_commit_urn: c0.value.urn,
            },
          },
        ],
      });

      const moved = await core.moveRef({
        ref_name: 'main',
        commit_urn: c1.value.urn,
        author: 'bob',
        expected_version: 1,
        transaction_time: '2026-03-05T00:00:00Z',
        valid_from: '2026-03-05T00:00:00Z',
      });
      expect(moved.moved).toBe(true);
      expect(moved.pointer_version).toBe(2);
      expect(moved.history_entry.properties).toMatchObject({
        pointer_version: 2,
        operation: 'move',
        previous_target_urn: c0.value.urn,
        target_commit_urn: c1.value.urn,
        author: 'bob',
        transaction_time: '2026-03-05T00:00:00Z',
        valid_from: '2026-03-05T00:00:00Z',
      });
      expect(moved.value.properties).toMatchObject({
        pointer_version: 2,
        author: 'bob',
        valid_from: '2026-03-05T00:00:00Z',
      });
      await expect(core.getRefDetails({ ref_urn: created.value.urn })).resolves.toMatchObject({
        target_commit: { urn: c1.value.urn },
      });
      await expect(core.listRefs({ commit_urn: c0.value.urn })).resolves.toEqual({ refs: [] });
      await expect(core.listRefs({ commit_urn: c1.value.urn })).resolves.toMatchObject({
        refs: [{ urn: created.value.urn }],
      });

      const history = await core.getRefHistory({ ref_urn: created.value.urn });
      expect(history?.history.map((entry) => entry.properties['pointer_version'])).toEqual([1, 2]);
      expect(history?.history.map((entry) => entry.properties['target_commit_urn'])).toEqual([
        c0.value.urn,
        c1.value.urn,
      ]);
      await expect(
        core.getRefHistory({
          ref_urn: created.value.urn,
          valid_at: '2026-03-03T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toMatchObject({
        pointer_version: 2,
        history: [{ properties: { pointer_version: 1, target_commit_urn: c0.value.urn } }],
      });

      const replay = await core.moveRef({
        ref_name: 'main',
        commit_urn: c1.value.urn,
        author: 'bob',
        expected_version: 1,
        transaction_time: '2026-03-05T00:00:00Z',
        valid_from: '2026-03-05T00:00:00Z',
      });
      expect(replay.moved).toBe(false);
      expect(replay.pointer_version).toBe(2);
      expect(replay.history_entry.urn).toBe(moved.history_entry.urn);

      await expect(
        core.moveRef({
          ref_name: 'main',
          commit_urn: c2.value.urn,
          author: 'carol',
          expected_version: 1,
        }),
      ).rejects.toMatchObject({ code: 'REF_MOVE_CONFLICT' });

      const movedAgain = await core.moveRef({
        ref_name: 'main',
        commit_urn: c2.value.urn,
        author: 'carol',
        expected_version: 2,
        transaction_time: '2026-03-08T00:00:00Z',
        valid_from: '2026-03-08T00:00:00Z',
      });
      expect(movedAgain.moved).toBe(true);
      expect(movedAgain.pointer_version).toBe(3);
      await expect(core.getRefHistory({ ref_urn: created.value.urn })).resolves.toMatchObject({
        pointer_version: 3,
        history: [
          { properties: { pointer_version: 1 } },
          { properties: { pointer_version: 2, target_commit_urn: c1.value.urn } },
          { properties: { pointer_version: 3, target_commit_urn: c2.value.urn } },
        ],
      });

      // Legacy ref nodes predating pointer_version/history are treated as v1;
      // the first move records a baseline v1 snapshot plus the v2 move.
      const legacyUrn = refUrn('legacy');
      await graph.upsertNode({
        urn: legacyUrn,
        entity_type: 'REF',
        properties: { ref_name: 'legacy', author: 'alice', updated_at: '2026-02-01T00:00:00Z' },
      });
      await graph.upsertEdge({
        from_urn: legacyUrn,
        to_urn: c0.value.urn,
        predicate: 'sg:pointsToCommit',
        properties: {},
      });
      await expect(core.getRefHistory({ ref_urn: legacyUrn })).resolves.toMatchObject({
        pointer_version: 1,
        history: [],
      });
      const legacyMove = await core.moveRef({
        ref_name: 'legacy',
        commit_urn: c1.value.urn,
        author: 'bob',
        expected_version: 1,
      });
      expect(legacyMove.moved).toBe(true);
      expect(legacyMove.pointer_version).toBe(2);
      await expect(core.getRefHistory({ ref_urn: legacyUrn })).resolves.toMatchObject({
        pointer_version: 2,
        history: [
          {
            properties: {
              pointer_version: 1,
              operation: 'baseline',
              target_commit_urn: c0.value.urn,
              recorded_at: '2026-02-01T00:00:00Z',
            },
          },
          { properties: { pointer_version: 2, operation: 'move', target_commit_urn: c1.value.urn } },
        ],
      });

      await expect(
        core.moveRef({
          ref_name: 'missing',
          commit_urn: c1.value.urn,
          author: 'bob',
          expected_version: 1,
        }),
      ).rejects.toMatchObject({ code: 'REF_NOT_FOUND' });
      await expect(
        core.moveRef({
          ref_name: 'main',
          commit_urn: 'urn:sg:commit:missing',
          author: 'bob',
          expected_version: 3,
        }),
      ).rejects.toMatchObject({ code: 'REF_TARGET_COMMIT_NOT_FOUND' });
      await expect(
        core.moveRef({
          ref_name: 'main',
          commit_urn: c0.value.urn,
          author: 'bob',
          expected_version: 3,
          valid_from: 'not-a-date',
        }),
      ).rejects.toMatchObject({ code: 'TIME_AWARE_TEMPORAL_INVALID' });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('repairs unlinked legacy baselines and rejects corrupted baseline snapshots', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-ref-baseline-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const c0 = await core.createCommit({ commit_id: 'c0', author: 'alice', message: 'base' });
      const c1 = await core.createCommit({
        commit_id: 'c1',
        author: 'alice',
        message: 'next',
        parent_commit_urns: [c0.value.urn],
      });

      const legacyUrn = refUrn('legacy-unlinked');
      const baselineUrn = pointerHistoryUrn('ref', 'legacy-unlinked', 1);
      await graph.upsertNode({
        urn: legacyUrn,
        entity_type: 'REF',
        properties: {
          ref_name: 'legacy-unlinked',
          author: 'alice',
          updated_at: '2026-02-01T00:00:00Z',
        },
      });
      await graph.upsertEdge({
        from_urn: legacyUrn,
        to_urn: c0.value.urn,
        predicate: 'sg:pointsToCommit',
        properties: {},
      });
      // Simulate a crash after snapshot allocation but before edge linking.
      await graph.upsertNode({
        urn: baselineUrn,
        entity_type: 'POINTER_HISTORY',
        properties: {
          pointer_kind: 'REF',
          pointer_urn: legacyUrn,
          pointer_name: 'legacy-unlinked',
          pointer_version: 1,
          operation: 'baseline',
          previous_target_urn: null,
          target_commit_urn: c0.value.urn,
          author: 'alice',
          recorded_at: '2026-02-01T00:00:00Z',
        },
      });
      await expect(graph.listEdgesFrom(legacyUrn, 'sg:hasPointerHistory')).resolves.toEqual([]);

      const moved = await core.moveRef({
        ref_name: 'legacy-unlinked',
        commit_urn: c1.value.urn,
        author: 'bob',
        expected_version: 1,
      });
      expect(moved.moved).toBe(true);
      const history = await core.getRefHistory({ ref_urn: legacyUrn });
      expect(history?.history.map((entry) => entry.properties['pointer_version'])).toEqual([1, 2]);
      expect(history?.history[0]?.properties).toMatchObject({
        operation: 'baseline',
        target_commit_urn: c0.value.urn,
      });
      expect(
        (await graph.listEdgesFrom(legacyUrn, 'sg:hasPointerHistory')).map((edge) => edge.to_urn),
      ).toEqual(
        expect.arrayContaining([baselineUrn, pointerHistoryUrn('ref', 'legacy-unlinked', 2)]),
      );

      const corruptedUrn = refUrn('legacy-corrupt');
      const corruptedBaselineUrn = pointerHistoryUrn('ref', 'legacy-corrupt', 1);
      await graph.upsertNode({
        urn: corruptedUrn,
        entity_type: 'REF',
        properties: {
          ref_name: 'legacy-corrupt',
          author: 'alice',
          updated_at: '2026-02-02T00:00:00Z',
        },
      });
      await graph.upsertEdge({
        from_urn: corruptedUrn,
        to_urn: c0.value.urn,
        predicate: 'sg:pointsToCommit',
        properties: {},
      });
      await graph.upsertNode({
        urn: corruptedBaselineUrn,
        entity_type: 'POINTER_HISTORY',
        properties: {
          pointer_kind: 'REF',
          pointer_urn: corruptedUrn,
          pointer_name: 'legacy-corrupt',
          pointer_version: 1,
          operation: 'baseline',
          previous_target_urn: null,
          target_commit_urn: c1.value.urn,
          author: 'alice',
          recorded_at: '2026-02-02T00:00:00Z',
        },
      });
      await expect(
        core.moveRef({
          ref_name: 'legacy-corrupt',
          commit_urn: c1.value.urn,
          author: 'bob',
          expected_version: 1,
        }),
      ).rejects.toMatchObject({ code: 'REF_MOVE_CONFLICT' });
      await expect(core.getRefDetails({ ref_urn: corruptedUrn })).resolves.toMatchObject({
        ref: { properties: { ref_name: 'legacy-corrupt' } },
        target_commit: { urn: c0.value.urn },
      });
      await expect(
        core.getRefHistory({ ref_urn: corruptedUrn }),
      ).resolves.toMatchObject({ pointer_version: 1 });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('serializes concurrent identical and conflicting ref moves', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-ref-concurrent-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const c0 = await core.createCommit({ commit_id: 'c0', author: 'alice', message: 'base' });
      const c1 = await core.createCommit({
        commit_id: 'c1',
        author: 'alice',
        message: 'next',
        parent_commit_urns: [c0.value.urn],
      });
      const c2 = await core.createCommit({
        commit_id: 'c2',
        author: 'alice',
        message: 'later',
        parent_commit_urns: [c1.value.urn],
      });
      await core.createRef({ ref_name: 'main', commit_urn: c0.value.urn, author: 'alice' });

      const payload = {
        ref_name: 'main',
        commit_urn: c1.value.urn,
        author: 'bob',
        expected_version: 1,
        transaction_time: '2026-03-05T00:00:00Z',
        valid_from: '2026-03-05T00:00:00Z',
      };
      const identical = await Promise.all([
        core.moveRef(payload),
        core.moveRef(payload),
      ]);
      expect(identical.map((result) => result.moved).sort()).toEqual([false, true]);
      expect(identical.every((result) => result.pointer_version === 2)).toBe(true);
      await expect(core.getRefDetails({ ref_urn: refUrn('main') })).resolves.toMatchObject({
        ref: { properties: { pointer_version: 2 } },
        target_commit: { urn: c1.value.urn },
      });
      await expect(core.getRefHistory({ ref_urn: refUrn('main') })).resolves.toMatchObject({
        pointer_version: 2,
        history: [
          { properties: { pointer_version: 1, target_commit_urn: c0.value.urn } },
          { properties: { pointer_version: 2, target_commit_urn: c1.value.urn } },
        ],
      });

      await expect(
        core.moveRef({
          ref_name: 'main',
          commit_urn: c0.value.urn,
          author: 'carol',
          expected_version: 2,
        }),
      ).resolves.toMatchObject({ moved: true, pointer_version: 3 });

      const conflicting = await Promise.allSettled([
        core.moveRef({
          ref_name: 'main',
          commit_urn: c1.value.urn,
          author: 'dave',
          expected_version: 3,
        }),
        core.moveRef({
          ref_name: 'main',
          commit_urn: c2.value.urn,
          author: 'erin',
          expected_version: 3,
        }),
      ]);
      const fulfilled = conflicting.filter(
        (result): result is PromiseFulfilledResult<Awaited<ReturnType<typeof core.moveRef>>> =>
          result.status === 'fulfilled',
      );
      const rejected = conflicting.filter(
        (result): result is PromiseRejectedResult => result.status === 'rejected',
      );
      expect(fulfilled).toHaveLength(1);
      expect(rejected).toHaveLength(1);
      expect(rejected[0]?.reason).toMatchObject({ code: 'REF_MOVE_CONFLICT' });
      const winnerTarget = fulfilled[0]!.value.history_entry.properties['target_commit_urn'];
      await expect(core.getRefDetails({ ref_urn: refUrn('main') })).resolves.toMatchObject({
        ref: { properties: { pointer_version: 4 } },
        target_commit: { urn: winnerTarget },
      });
      const finalHistory = await core.getRefHistory({ ref_urn: refUrn('main') });
      expect(finalHistory?.history.map((entry) => entry.properties['pointer_version'])).toEqual([
        1, 2, 3, 4,
      ]);
      expect(finalHistory?.history[3]?.properties['target_commit_urn']).toBe(winnerTarget);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('converges pointer edges when a newer move finishes before an earlier move reconciles', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-ref-races-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const c0 = await core.createCommit({ commit_id: 'c0', author: 'alice', message: 'base' });
      const c1 = await core.createCommit({
        commit_id: 'c1',
        author: 'alice',
        message: 'next',
        parent_commit_urns: [c0.value.urn],
      });
      const c2 = await core.createCommit({
        commit_id: 'c2',
        author: 'alice',
        message: 'later',
        parent_commit_urns: [c1.value.urn],
      });
      await core.createRef({ ref_name: 'main', commit_urn: c0.value.urn, author: 'alice' });

      const originalCas = graph.replaceNodeIfUnchanged.bind(graph);
      let releaseFirst!: () => void;
      const releasePromise = new Promise<void>((resolve) => {
        releaseFirst = resolve;
      });
      let signalPaused!: () => void;
      const paused = new Promise<void>((resolve) => {
        signalPaused = resolve;
      });
      let pausedOnce = false;
      graph.replaceNodeIfUnchanged = async (node, expected) => {
        const result = await originalCas(node, expected);
        if (!pausedOnce && node.properties['pointer_version'] === 2) {
          pausedOnce = true;
          signalPaused();
          await releasePromise;
        }
        return result;
      };

      const first = core.moveRef({
        ref_name: 'main',
        commit_urn: c1.value.urn,
        author: 'bob',
        expected_version: 1,
      });
      await paused;
      // First move's CAS applied (ref v2, history v2 target c1) but its edge
      // reconciliation has not run yet; old edge still points at c0.
      const second = await core.moveRef({
        ref_name: 'main',
        commit_urn: c2.value.urn,
        author: 'carol',
        expected_version: 2,
      });
      expect(second.moved).toBe(true);
      expect(second.pointer_version).toBe(3);
      expect(second.history_entry.properties['previous_target_urn']).toBe(c1.value.urn);

      releaseFirst();
      await expect(first).rejects.toMatchObject({ code: 'REF_MOVE_CONFLICT' });

      await expect(core.getRefDetails({ ref_urn: refUrn('main') })).resolves.toMatchObject({
        ref: { properties: { pointer_version: 3 } },
        target_commit: { urn: c2.value.urn },
      });
      await expect(core.listRefs({ commit_urn: c0.value.urn })).resolves.toEqual({ refs: [] });
      await expect(core.listRefs({ commit_urn: c1.value.urn })).resolves.toEqual({ refs: [] });
      await expect(core.listRefs({ commit_urn: c2.value.urn })).resolves.toMatchObject({
        refs: [{ urn: refUrn('main') }],
      });
      await expect(core.getRefHistory({ ref_urn: refUrn('main') })).resolves.toMatchObject({
        pointer_version: 3,
        history: [
          { properties: { pointer_version: 1, target_commit_urn: c0.value.urn } },
          { properties: { pointer_version: 2, target_commit_urn: c1.value.urn } },
          { properties: { pointer_version: 3, target_commit_urn: c2.value.urn } },
        ],
      });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('does not let a stale replay roll back a newer ref move', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-ref-replay-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const c0 = await core.createCommit({ commit_id: 'c0', author: 'alice', message: 'base' });
      const c1 = await core.createCommit({
        commit_id: 'c1',
        author: 'alice',
        message: 'next',
        parent_commit_urns: [c0.value.urn],
      });
      const c2 = await core.createCommit({
        commit_id: 'c2',
        author: 'alice',
        message: 'later',
        parent_commit_urns: [c1.value.urn],
      });
      await core.createRef({ ref_name: 'main', commit_urn: c0.value.urn, author: 'alice' });
      const v2Payload = {
        ref_name: 'main',
        commit_urn: c1.value.urn,
        author: 'bob',
        expected_version: 1,
        transaction_time: '2026-03-05T00:00:00Z',
        valid_from: '2026-03-05T00:00:00Z',
      };
      await core.moveRef(v2Payload);

      const mainUrn = refUrn('main');
      const originalGetNode = graph.getNode.bind(graph);
      let hookActive = false;
      let releaseReplay!: () => void;
      const releasePromise = new Promise<void>((resolve) => {
        releaseReplay = resolve;
      });
      let signalCaptured!: () => void;
      const captured = new Promise<void>((resolve) => {
        signalCaptured = resolve;
      });
      graph.getNode = async (urn) => {
        const node = await originalGetNode(urn);
        if (hookActive && urn === mainUrn) {
          hookActive = false;
          signalCaptured();
          await releasePromise;
          return node;
        }
        return node;
      };

      hookActive = true;
      const staleReplay = core.moveRef(v2Payload);
      await captured;
      const next = await core.moveRef({
        ref_name: 'main',
        commit_urn: c2.value.urn,
        author: 'carol',
        expected_version: 2,
      });
      expect(next.moved).toBe(true);
      expect(next.pointer_version).toBe(3);
      releaseReplay();
      await expect(staleReplay).rejects.toMatchObject({ code: 'REF_MOVE_CONFLICT' });

      const ref = await core.getRefDetails({ ref_urn: mainUrn });
      expect(ref).toMatchObject({
        ref: { properties: { pointer_version: 3 } },
        target_commit: { urn: c2.value.urn },
      });
      await expect(core.getRefHistory({ ref_urn: mainUrn })).resolves.toMatchObject({
        pointer_version: 3,
        history: [
          { properties: { target_commit_urn: c0.value.urn } },
          { properties: { target_commit_urn: c1.value.urn } },
          { properties: { target_commit_urn: c2.value.urn } },
        ],
      });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('moves refs with JsonFileGraphStore and persists edge replacement/history', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-ref-json-'));
    try {
      const stateFile = path.join(tmp, 'time-aware.json');
      const graph = new JsonFileGraphStore({ state_file: stateFile });
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const c0 = await core.createCommit({ commit_id: 'c0', author: 'alice', message: 'base' });
      const c1 = await core.createCommit({
        commit_id: 'c1',
        author: 'alice',
        message: 'next',
        parent_commit_urns: [c0.value.urn],
      });
      await core.createRef({ ref_name: 'main', commit_urn: c0.value.urn, author: 'alice' });
      await core.moveRef({
        ref_name: 'main',
        commit_urn: c1.value.urn,
        author: 'bob',
        expected_version: 1,
      });

      const reopenedGraph = new JsonFileGraphStore({ state_file: stateFile });
      const reopened = buildTimeAwareCore({ graph: reopenedGraph, cas }).service;
      await expect(reopened.getRefDetails({ ref_urn: refUrn('main') })).resolves.toMatchObject({
        ref: { properties: { pointer_version: 2 } },
        target_commit: { urn: c1.value.urn },
      });
      await expect(reopened.getRefHistory({ ref_urn: refUrn('main') })).resolves.toMatchObject({
        pointer_version: 2,
        history: [
          { properties: { pointer_version: 1, target_commit_urn: c0.value.urn } },
          { properties: { pointer_version: 2, target_commit_urn: c1.value.urn } },
        ],
      });
      await expect(reopened.listRefs({ commit_urn: c0.value.urn })).resolves.toEqual({ refs: [] });
      await expect(reopened.listRefs({ commit_urn: c1.value.urn })).resolves.toMatchObject({
        refs: [{ urn: refUrn('main') }],
      });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('creates retention roots and explains retained lineage', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-storage-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;

      const manifestParent = await core.createArtifactManifest({
        manifest_id: 'manifest-1',
        author: 'pablo',
        artifact_blobs: [
          {
            content: 'hello',
            encoding: 'utf8',
            original_path: 'skills/example.md',
          },
        ],
      });
      expect(manifestParent.created).toBe(true);
      const manifestCommit = await core.createArtifactManifest({
        manifest_id: 'manifest-2',
        author: 'pablo',
        artifact_blobs: [
          {
            content: 'world',
            encoding: 'utf8',
            original_path: 'skills/example-2.md',
          },
        ],
      });
      expect(manifestCommit.created).toBe(true);
      const manifestOrphan = await core.createArtifactManifest({
        manifest_id: 'manifest-3',
        author: 'pablo',
        artifact_blobs: [
          {
            content: 'orphan',
            encoding: 'utf8',
            original_path: 'skills/orphan.md',
          },
        ],
      });
      expect(manifestOrphan.created).toBe(true);

      const parent = await core.createCommit({
        commit_id: 'c1',
        author: 'pablo',
        message: 'root parent',
        manifest_urns: [manifestParent.value.urn],
        transaction_time: '2026-03-01T00:00:00Z',
        valid_from: '2026-03-01T00:00:00Z',
      });
      const commit = await core.createCommit({
        commit_id: 'c2',
        author: 'pablo',
        message: 'state for retention',
        parent_commit_urns: [parent.value.urn],
        manifest_urns: [manifestCommit.value.urn],
        transaction_time: '2026-03-12T00:00:00Z',
        valid_from: '2026-03-12T00:00:00Z',
      });
      await core.createRef({
        ref_name: 'main',
        commit_urn: commit.value.urn,
        author: 'pablo',
      });
      await core.createTag({
        tag_name: 'release-2',
        commit_urn: parent.value.urn,
        author: 'pablo',
      });
      await core.createWorkspace({
        workspace_id: 'ops',
        base_commit_urn: commit.value.urn,
        owner: 'ops',
      });

      const root = await core.createRetentionRoot({
        root_id: 'root-1',
        root_kind: 'main',
        commit_urns: [commit.value.urn],
      });
      expect(root.created).toBe(true);
      await core.createRetentionRoot({
        root_id: 'root-2',
        root_kind: 'secondary',
        commit_urns: [parent.value.urn],
      });

      const gc = await core.createGcJob({
        job_id: 'gc-1',
        author: 'pablo',
        retention_root_urns: [root.value.urn],
        grace_period_days: 7,
      });
      expect(gc.created).toBe(true);

      await expect(core.listArtifactManifests()).resolves.toMatchObject({
        manifests: [
          { urn: 'urn:sg:artifact-manifest:manifest-1' },
          { urn: 'urn:sg:artifact-manifest:manifest-2' },
          { urn: 'urn:sg:artifact-manifest:manifest-3' },
        ],
      });
      await expect(core.listRetentionRoots()).resolves.toMatchObject({
        retention_roots: [{ urn: 'urn:sg:retention-root:root-1' }, { urn: 'urn:sg:retention-root:root-2' }],
      });
      await expect(core.listGcJobs()).resolves.toMatchObject({
        gc_jobs: [{ urn: 'urn:sg:gc-job:gc-1' }],
      });
      await expect(
        core.getArtifactManifestDetails({ manifest_urn: manifestCommit.value.urn }),
      ).resolves.toMatchObject({
        manifest: { urn: 'urn:sg:artifact-manifest:manifest-2' },
        blobs: [
          {
            urn: 'urn:sg:artifact-blob:sha256:486ea46224d1bb4fb680f34f7c9ad96a8f24ec88be73ea8e5a6c65260e9cb8a7',
          },
        ],
        included_by_commits: [{ urn: 'urn:sg:commit:c2' }],
      });
      await expect(
        core.getArtifactManifestDetails({ manifest_urn: manifestOrphan.value.urn }),
      ).resolves.toMatchObject({
        manifest: { urn: 'urn:sg:artifact-manifest:manifest-3' },
        blobs: [
          {
            urn: 'urn:sg:artifact-blob:sha256:88f6811ab5d8fc6d3177f9b7609ae0fcebfda187e5046b62d38bb539e88b74d7',
          },
        ],
        included_by_commits: [],
      });
      await expect(
        core.getArtifactManifestDetails({ manifest_urn: 'urn:sg:artifact-manifest:missing' }),
      ).resolves.toBeNull();
      await graph.upsertNode({
        urn: 'urn:sg:artifact-manifest:wrong-type',
        entity_type: 'GC_JOB',
        properties: {},
      });
      await graph.upsertNode({
        urn: 'urn:sg:gc-job:wrong-type',
        entity_type: 'TAG',
        properties: {},
      });
      await expect(
        core.getArtifactManifestDetails({ manifest_urn: 'urn:sg:artifact-manifest:wrong-type' }),
      ).resolves.toBeNull();
      await expect(
        core.getGcJobDetails({ gc_job_urn: 'urn:sg:gc-job:wrong-type' }),
      ).resolves.toBeNull();
      await expect(core.getGcJobDetails({ gc_job_urn: gc.value.urn })).resolves.toMatchObject({
        gc_job: { urn: 'urn:sg:gc-job:gc-1' },
        retention_roots: [{ urn: 'urn:sg:retention-root:root-1' }],
      });
      await expect(
        core.getGcJobDetails({ gc_job_urn: 'urn:sg:gc-job:missing' }),
      ).resolves.toBeNull();
      await expect(core.analyzeRetentionRoot({ retention_root_urn: root.value.urn })).resolves.toMatchObject({
        retention_root: { urn: 'urn:sg:retention-root:root-1' },
        direct_commits: [{ urn: 'urn:sg:commit:c2' }],
        reachable_commits: [{ urn: 'urn:sg:commit:c1' }, { urn: 'urn:sg:commit:c2' }],
        reachable_manifests: [
          { urn: 'urn:sg:artifact-manifest:manifest-1' },
          { urn: 'urn:sg:artifact-manifest:manifest-2' },
        ],
        direct_blobs: [],
        reachable_blobs: [
          { urn: 'urn:sg:artifact-blob:sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824' },
          { urn: 'urn:sg:artifact-blob:sha256:486ea46224d1bb4fb680f34f7c9ad96a8f24ec88be73ea8e5a6c65260e9cb8a7' },
        ],
        refs: [{ urn: 'urn:sg:ref:main' }],
        tags: [{ urn: 'urn:sg:tag:release-2' }],
        workspaces: [{ urn: 'urn:sg:workspace:ops' }],
      });
      await expect(
        core.analyzeRetentionRoot({
          retention_root_urn: root.value.urn,
          valid_at: '2026-03-10T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toMatchObject({
        retention_root: { urn: 'urn:sg:retention-root:root-1' },
        direct_commits: [],
        reachable_commits: [],
        reachable_manifests: [],
        direct_blobs: [],
        reachable_blobs: [],
        refs: [],
        workspaces: [],
      });
      await expect(core.previewGcPlan({ retention_root_urn: root.value.urn })).resolves.toMatchObject({
        retention_root: { urn: 'urn:sg:retention-root:root-1' },
        protected_commits: [
          {
            object: { urn: 'urn:sg:commit:c1' },
            reasons: [{ code: 'ANCESTOR_OF_RETAINED_COMMIT' }],
          },
          {
            object: { urn: 'urn:sg:commit:c2' },
            reasons: [{ code: 'DIRECT_RETENTION_ROOT_COMMIT' }],
          },
        ],
        protected_manifests: [
          {
            object: { urn: 'urn:sg:artifact-manifest:manifest-1' },
            reasons: [{ code: 'INCLUDED_BY_PROTECTED_COMMIT' }],
          },
          {
            object: { urn: 'urn:sg:artifact-manifest:manifest-2' },
            reasons: [{ code: 'INCLUDED_BY_PROTECTED_COMMIT' }],
          },
        ],
        protected_blobs: [
          {
            object: { urn: 'urn:sg:artifact-blob:sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824' },
          },
          {
            object: { urn: 'urn:sg:artifact-blob:sha256:486ea46224d1bb4fb680f34f7c9ad96a8f24ec88be73ea8e5a6c65260e9cb8a7' },
          },
        ],
        candidate_manifests: [
          {
            object: { urn: 'urn:sg:artifact-manifest:manifest-3' },
            reasons: [{ code: 'UNPROTECTED_MANIFEST' }],
          },
        ],
        candidate_blobs: [
          {
            object: { urn: 'urn:sg:artifact-blob:sha256:88f6811ab5d8fc6d3177f9b7609ae0fcebfda187e5046b62d38bb539e88b74d7' },
            reasons: [{ code: 'UNPROTECTED_BLOB' }],
          },
        ],
        blockers: [
          { blocker_kind: 'REF', blocker: { urn: 'urn:sg:ref:main' } },
          { blocker_kind: 'RETENTION_ROOT', blocker: { urn: 'urn:sg:retention-root:root-2' } },
          { blocker_kind: 'TAG', blocker: { urn: 'urn:sg:tag:release-2' } },
          { blocker_kind: 'WORKSPACE', blocker: { urn: 'urn:sg:workspace:ops' } },
        ],
      });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });
  it('transitions workspace lifecycle with optimistic versions, history, and GC blocker exclusion', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-workspace-lifecycle-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const c0 = await core.createCommit({ commit_id: 'c0', author: 'alice', message: 'base' });
      const created = await core.createWorkspace({
        workspace_id: 'team-alpha',
        base_commit_urn: c0.value.urn,
        owner: 'alice',
        promotion_path: 'main>approved',
        transaction_time: '2026-03-01T00:00:00Z',
        valid_from: '2026-03-01T00:00:00Z',
      });
      expect(created.created).toBe(true);
      expect(created.value.properties).toMatchObject({
        status: 'active',
        pointer_version: 1,
        owner: 'alice',
        promotion_path: 'main>approved',
      });
      await expect(core.getWorkspaceHistory({ workspace_urn: created.value.urn })).resolves.toMatchObject({
        pointer_version: 1,
        history: [
          {
            urn: 'urn:sg:pointer-history:workspace:team-alpha:v1',
            properties: {
              pointer_kind: 'WORKSPACE',
              pointer_name: 'team-alpha',
              pointer_version: 1,
              operation: 'create',
              previous_target_urn: null,
              target_commit_urn: c0.value.urn,
              previous_status: null,
              status: 'active',
              promotion_path: 'main>approved',
              author: 'alice',
            },
          },
        ],
      });
      await expect(
        core.createWorkspace({
          workspace_id: 'team-alpha',
          base_commit_urn: c0.value.urn,
          owner: 'alice',
          promotion_path: 'main>approved',
          transaction_time: '2026-03-01T00:00:00Z',
          valid_from: '2026-03-01T00:00:00Z',
        }),
      ).resolves.toMatchObject({ created: false });

      const root = await core.createRetentionRoot({
        root_id: 'root-1',
        root_kind: 'release',
        commit_urns: [c0.value.urn],
      });
      const activePlan = await core.previewGcPlan({ retention_root_urn: root.value.urn });
      expect(
        activePlan?.blockers
          .filter((blocker) => blocker.blocker_kind === 'WORKSPACE')
          .map((blocker) => blocker.blocker.urn),
      ).toEqual([created.value.urn]);

      const promoted = await core.transitionWorkspace({
        workspace_id: 'team-alpha',
        status: 'promoted',
        author: 'bob',
        expected_version: 1,
        promotion_path: 'main>published',
        transaction_time: '2026-03-05T00:00:00Z',
        valid_from: '2026-03-05T00:00:00Z',
      });
      expect(promoted.changed).toBe(true);
      expect(promoted.pointer_version).toBe(2);
      expect(promoted.value.properties).toMatchObject({
        status: 'promoted',
        pointer_version: 2,
        promotion_path: 'main>published',
        transaction_time: '2026-03-05T00:00:00Z',
        valid_from: '2026-03-05T00:00:00Z',
      });
      expect(promoted.value.properties['valid_to']).toBeUndefined();
      expect(promoted.history_entry.properties).toMatchObject({
        pointer_kind: 'WORKSPACE',
        pointer_name: 'team-alpha',
        pointer_version: 2,
        operation: 'transition',
        previous_target_urn: c0.value.urn,
        target_commit_urn: c0.value.urn,
        previous_status: 'active',
        status: 'promoted',
        promotion_path: 'main>published',
        author: 'bob',
        transaction_time: '2026-03-05T00:00:00Z',
        valid_from: '2026-03-05T00:00:00Z',
      });
      await expect(core.getWorkspaceHistory({ workspace_urn: created.value.urn })).resolves.toMatchObject({
        pointer_version: 2,
        history: [
          { properties: { pointer_version: 1, status: 'active' } },
          { properties: { pointer_version: 2, status: 'promoted' } },
        ],
      });
      await expect(
        core.getWorkspaceHistory({
          workspace_urn: created.value.urn,
          valid_at: '2026-03-03T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).resolves.toMatchObject({
        pointer_version: 2,
        history: [{ properties: { pointer_version: 1, status: 'active' } }],
      });

      const replay = await core.transitionWorkspace({
        workspace_id: 'team-alpha',
        status: 'promoted',
        author: 'bob',
        expected_version: 1,
        promotion_path: 'main>published',
        transaction_time: '2026-03-05T00:00:00Z',
        valid_from: '2026-03-05T00:00:00Z',
      });
      expect(replay.changed).toBe(false);
      expect(replay.pointer_version).toBe(2);
      expect(replay.history_entry.urn).toBe(promoted.history_entry.urn);

      await expect(
        core.transitionWorkspace({
          workspace_id: 'team-alpha',
          status: 'abandoned',
          author: 'carol',
          expected_version: 2,
        }),
      ).rejects.toMatchObject({ code: 'WORKSPACE_LIFECYCLE_CONFLICT' });
      await expect(
        core.transitionWorkspace({
          workspace_id: 'team-alpha',
          status: 'promoted',
          author: 'bob',
          expected_version: 2,
        }),
      ).rejects.toMatchObject({ code: 'WORKSPACE_LIFECYCLE_CONFLICT' });
      await expect(
        core.transitionWorkspace({
          workspace_id: 'missing',
          status: 'abandoned',
          author: 'bob',
          expected_version: 1,
        }),
      ).rejects.toMatchObject({ code: 'WORKSPACE_NOT_FOUND' });
      await expect(
        core.transitionWorkspace({
          workspace_id: 'team-alpha',
          status: 'abandoned',
          author: 'bob',
          expected_version: 1,
          valid_from: 'not-a-date',
        }),
      ).rejects.toMatchObject({ code: 'TIME_AWARE_TEMPORAL_INVALID' });

      const closedPlan = await core.previewGcPlan({ retention_root_urn: root.value.urn });
      expect(
        closedPlan?.blockers.filter((blocker) => blocker.blocker_kind === 'WORKSPACE'),
      ).toEqual([]);
      await expect(core.listWorkspaces()).resolves.toMatchObject({
        workspaces: [
          {
            urn: created.value.urn,
            properties: { status: 'promoted', pointer_version: 2 },
          },
        ],
      });

      // Legacy workspaces without status/version capture a baseline on first transition.
      const legacyUrn = workspaceUrn('legacy-ws');
      await graph.upsertNode({
        urn: legacyUrn,
        entity_type: 'WORKSPACE',
        properties: {
          workspace_id: 'legacy-ws',
          owner: 'alice',
          updated_at: '2026-02-01T00:00:00Z',
        },
      });
      await graph.upsertEdge({
        from_urn: legacyUrn,
        to_urn: c0.value.urn,
        predicate: 'sg:basedOnCommit',
        properties: {},
      });
      await expect(core.getWorkspaceHistory({ workspace_urn: legacyUrn })).resolves.toMatchObject({
        pointer_version: 1,
        history: [],
      });
      const legacyAbandon = await core.transitionWorkspace({
        workspace_id: 'legacy-ws',
        status: 'abandoned',
        author: 'bob',
        expected_version: 1,
      });
      expect(legacyAbandon.changed).toBe(true);
      await expect(core.getWorkspaceHistory({ workspace_urn: legacyUrn })).resolves.toMatchObject({
        pointer_version: 2,
        history: [
          {
            urn: pointerHistoryUrn('workspace', 'legacy-ws', 1),
            properties: {
              operation: 'baseline',
              previous_status: null,
              status: 'active',
              target_commit_urn: c0.value.urn,
              author: 'alice',
            },
          },
          {
            urn: pointerHistoryUrn('workspace', 'legacy-ws', 2),
            properties: {
              operation: 'transition',
              previous_status: 'active',
              status: 'abandoned',
            },
          },
        ],
      });

      // Concurrent identical transitions converge on one applied transition.
      const race = await core.createWorkspace({
        workspace_id: 'race-ws',
        base_commit_urn: c0.value.urn,
        owner: 'alice',
      });
      const racePayload = {
        workspace_id: 'race-ws',
        status: 'promoted' as const,
        author: 'bob',
        expected_version: 1,
      };
      const raceResults = await Promise.all([
        core.transitionWorkspace(racePayload),
        core.transitionWorkspace(racePayload),
      ]);
      expect(raceResults.map((result) => result.changed).sort()).toEqual([false, true]);
      expect(race.value.properties['status']).toBe('active');
      const raceHistory = await core.getWorkspaceHistory({ workspace_urn: race.value.urn });
      expect(raceHistory?.history.map((entry) => entry.properties['pointer_version'])).toEqual([1, 2]);

      // Concurrent conflicting transitions leave one terminal winner and reject the loser.
      const conflictWs = await core.createWorkspace({
        workspace_id: 'conflict-ws',
        base_commit_urn: c0.value.urn,
        owner: 'alice',
      });
      const settled = await Promise.allSettled([
        core.transitionWorkspace({
          workspace_id: conflictWs.value.properties['workspace_id'] as string,
          status: 'promoted',
          author: 'bob',
          expected_version: 1,
        }),
        core.transitionWorkspace({
          workspace_id: conflictWs.value.properties['workspace_id'] as string,
          status: 'abandoned',
          author: 'carol',
          expected_version: 1,
        }),
      ]);
      const fulfilled = settled.filter((entry) => entry.status === 'fulfilled');
      const rejected = settled.filter((entry) => entry.status === 'rejected');
      expect(fulfilled).toHaveLength(1);
      expect(rejected).toHaveLength(1);
      expect((rejected[0] as PromiseRejectedResult).reason).toMatchObject({
        code: 'WORKSPACE_LIFECYCLE_CONFLICT',
      });
      const conflictHistory = await core.getWorkspaceHistory({
        workspace_urn: conflictWs.value.urn,
      });
      expect(conflictHistory?.history.map((entry) => entry.properties['pointer_version'])).toEqual([1, 2]);
      expect(conflictHistory?.workspace.properties['status']).toBe(
        (
          fulfilled[0] as PromiseFulfilledResult<{
            value: { properties: Record<string, unknown> };
          }>
        ).value.value.properties['status'],
      );
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('repairs workspace baselines, rejects corrupted history on replay, and fails safe for malformed GC statuses', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-workspace-baseline-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const c0 = await core.createCommit({ commit_id: 'c0', author: 'alice', message: 'base' });
      const root = await core.createRetentionRoot({
        root_id: 'root-1',
        root_kind: 'release',
        commit_urns: [c0.value.urn],
      });

      const legacyUrn = workspaceUrn('legacy-repair');
      const legacyBaselineUrn = pointerHistoryUrn('workspace', 'legacy-repair', 1);
      await graph.upsertNode({
        urn: legacyUrn,
        entity_type: 'WORKSPACE',
        properties: {
          workspace_id: 'legacy-repair',
          owner: 'alice',
          updated_at: '2026-02-01T00:00:00Z',
        },
      });
      await graph.upsertEdge({
        from_urn: legacyUrn,
        to_urn: c0.value.urn,
        predicate: 'sg:basedOnCommit',
        properties: {},
      });
      await graph.upsertNode({
        urn: legacyBaselineUrn,
        entity_type: 'POINTER_HISTORY',
        properties: {
          pointer_kind: 'WORKSPACE',
          pointer_urn: legacyUrn,
          pointer_name: 'legacy-repair',
          pointer_version: 1,
          operation: 'baseline',
          previous_target_urn: null,
          target_commit_urn: c0.value.urn,
          previous_status: null,
          status: 'active',
          promotion_path: null,
          author: 'alice',
          recorded_at: '2026-02-01T00:00:00Z',
        },
      });
      await expect(core.getWorkspaceHistory({ workspace_urn: legacyUrn })).resolves.toMatchObject({
        pointer_version: 1,
        history: [],
      });
      const legacyPayload = {
        workspace_id: 'legacy-repair',
        status: 'abandoned' as const,
        author: 'bob',
        expected_version: 1,
      };
      const repaired = await core.transitionWorkspace(legacyPayload);
      expect(repaired.changed).toBe(true);
      expect(repaired.pointer_version).toBe(2);
      await expect(core.getWorkspaceHistory({ workspace_urn: legacyUrn })).resolves.toMatchObject({
        history: [
          { urn: legacyBaselineUrn, properties: { operation: 'baseline' } },
          { properties: { pointer_version: 2, operation: 'transition' } },
        ],
      });
      expect(
        (await graph.listEdgesFrom(legacyUrn, 'sg:hasPointerHistory')).map((edge) => edge.to_urn),
      ).toEqual(
        expect.arrayContaining([
          legacyBaselineUrn,
          pointerHistoryUrn('workspace', 'legacy-repair', 2),
        ]),
      );
      const legacyReplay = await core.transitionWorkspace(legacyPayload);
      expect(legacyReplay.changed).toBe(false);
      expect(legacyReplay.pointer_version).toBe(2);

      // Corrupted baseline blocks the first transition.
      const corruptUrn = workspaceUrn('legacy-corrupt');
      const corruptBaselineUrn = pointerHistoryUrn('workspace', 'legacy-corrupt', 1);
      await graph.upsertNode({
        urn: corruptUrn,
        entity_type: 'WORKSPACE',
        properties: { workspace_id: 'legacy-corrupt', owner: 'alice' },
      });
      await graph.upsertEdge({
        from_urn: corruptUrn,
        to_urn: c0.value.urn,
        predicate: 'sg:basedOnCommit',
        properties: {},
      });
      await graph.upsertNode({
        urn: corruptBaselineUrn,
        entity_type: 'POINTER_HISTORY',
        properties: {
          pointer_kind: 'WORKSPACE',
          pointer_urn: corruptUrn,
          pointer_name: 'legacy-corrupt',
          pointer_version: 1,
          operation: 'baseline',
          previous_target_urn: null,
          target_commit_urn: c0.value.urn,
          previous_status: null,
          status: 'promoted',
          promotion_path: null,
          author: 'alice',
          recorded_at: '2026-02-01T00:00:00Z',
        },
      });
      await expect(
        core.transitionWorkspace({
          workspace_id: 'legacy-corrupt',
          status: 'abandoned',
          author: 'bob',
          expected_version: 1,
        }),
      ).rejects.toMatchObject({ code: 'WORKSPACE_LIFECYCLE_CONFLICT' });

      // Replay validates the whole baseline chain, not only the current snapshot.
      const replayWs = await core.createWorkspace({
        workspace_id: 'replay-corrupt',
        base_commit_urn: c0.value.urn,
        owner: 'alice',
      });
      const replayPayload = {
        workspace_id: 'replay-corrupt',
        status: 'promoted' as const,
        author: 'bob',
        expected_version: 1,
      };
      const replayFirst = await core.transitionWorkspace(replayPayload);
      expect(replayFirst.changed).toBe(true);
      await graph.upsertNode({
        urn: pointerHistoryUrn('workspace', 'replay-corrupt', 1),
        entity_type: 'POINTER_HISTORY',
        properties: {
          pointer_kind: 'WORKSPACE',
          pointer_urn: replayWs.value.urn,
          pointer_name: 'replay-corrupt',
          pointer_version: 1,
          operation: 'create',
          previous_target_urn: null,
          target_commit_urn: c0.value.urn,
          previous_status: null,
          status: 'active',
          promotion_path: null,
          author: 'mallory',
          recorded_at: '2026-02-01T00:00:00Z',
        },
      });
      await expect(core.transitionWorkspace(replayPayload)).rejects.toMatchObject({
        code: 'WORKSPACE_LIFECYCLE_CONFLICT',
      });

      // Fail-safe GC: legacy/unknown/malformed statuses still block; explicit terminal states do not.
      const malformedUrn = workspaceUrn('malformed-ws');
      await graph.upsertNode({
        urn: malformedUrn,
        entity_type: 'WORKSPACE',
        properties: { workspace_id: 'malformed-ws', owner: 'alice', status: 'archived' },
      });
      await graph.upsertEdge({
        from_urn: malformedUrn,
        to_urn: c0.value.urn,
        predicate: 'sg:basedOnCommit',
        properties: {},
      });
      const nullStatusUrn = workspaceUrn('null-status-ws');
      await graph.upsertNode({
        urn: nullStatusUrn,
        entity_type: 'WORKSPACE',
        properties: { workspace_id: 'null-status-ws', owner: 'alice', status: null },
      });
      await graph.upsertEdge({
        from_urn: nullStatusUrn,
        to_urn: c0.value.urn,
        predicate: 'sg:basedOnCommit',
        properties: {},
      });
      const activeWs = await core.createWorkspace({
        workspace_id: 'active-ws',
        base_commit_urn: c0.value.urn,
        owner: 'alice',
      });
      const plan = await core.previewGcPlan({ retention_root_urn: root.value.urn });
      const workspaceBlockers = plan!.blockers
        .filter((blocker) => blocker.blocker_kind === 'WORKSPACE')
        .map((blocker) => blocker.blocker.urn);
      expect(workspaceBlockers).toEqual(
        [activeWs.value.urn, corruptUrn, malformedUrn, nullStatusUrn].sort(),
      );
      expect(workspaceBlockers).not.toContain(legacyUrn);

      // History snapshots honor base-commit temporal visibility while returning the current summary.
      const oldCommit = await core.createCommit({
        commit_id: 'c-old',
        author: 'alice',
        message: 'old base',
        transaction_time: '2026-03-01T00:00:00Z',
        valid_from: '2026-03-01T00:00:00Z',
        valid_to: '2026-03-05T00:00:00Z',
      });
      const temporalWs = await core.createWorkspace({
        workspace_id: 'temporal-ws',
        base_commit_urn: oldCommit.value.urn,
        owner: 'alice',
      });
      await expect(
        core.getWorkspaceHistory({
          workspace_urn: temporalWs.value.urn,
          valid_at: '2026-03-06T00:00:00Z',
        }),
      ).resolves.toMatchObject({
        workspace: { urn: temporalWs.value.urn },
        pointer_version: 1,
        history: [],
      });
      await expect(
        core.getWorkspaceHistory({
          workspace_urn: temporalWs.value.urn,
          valid_at: '2026-03-03T00:00:00Z',
        }),
      ).resolves.toMatchObject({
        pointer_version: 1,
        history: [{ urn: pointerHistoryUrn('workspace', 'temporal-ws', 1) }],
      });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('serializes GC execution replans, supports legacy jobs, and rejects corrupted execution chains', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-executions-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const commit = await core.createCommit({ commit_id: 'c0', author: 'alice', message: 'base' });
      const root = await core.createRetentionRoot({
        root_id: 'root-1',
        root_kind: 'release',
        commit_urns: [commit.value.urn],
      });

      // Legacy completed job without execution_version defaults to version 0.
      const legacyUrn = gcJobUrn('legacy-gc');
      await graph.upsertNode({
        urn: legacyUrn,
        entity_type: 'GC_JOB',
        properties: {
          job_id: 'legacy-gc',
          author: 'alice',
          status: 'completed',
          executed_by: 'alice',
          executed_at: '2026-02-01T00:00:00Z',
          execution_mode: 'plan_only',
          analyzed_root_count: 0,
          candidate_blob_count: 0,
          protected_blob_count: 0,
          blocker_count: 0,
          created_at: '2026-02-01T00:00:00Z',
        },
      });
      await graph.upsertEdge({
        from_urn: legacyUrn,
        to_urn: root.value.urn,
        predicate: 'sg:analyzesRetentionRoot',
        properties: {},
      });
      await expect(core.getGcJobExecutions({ gc_job_urn: legacyUrn })).resolves.toMatchObject({
        execution_version: 0,
        executions: [],
      });
      const legacyPayload = {
        job_id: 'legacy-gc',
        author: 'bob',
        expected_version: 0,
      };
      const legacyReplan = await core.replanGcJob(legacyPayload);
      expect(legacyReplan.changed).toBe(true);
      expect(legacyReplan.execution_version).toBe(1);
      expect(legacyReplan.execution_entry.properties).toMatchObject({
        operation: 'replan',
        execution_version: 1,
        analyzed_root_count: 1,
      });
      const legacyReplay = await core.replanGcJob(legacyPayload);
      expect(legacyReplay.changed).toBe(false);
      expect(legacyReplay.execution_entry.urn).toBe(gcJobExecutionUrn('legacy-gc', 1));

      // Concurrent identical replans converge on a single execution version.
      const job = await core.createGcJob({
        job_id: 'race-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: 'race-gc', author: 'alice' });
      const racePayload = { job_id: 'race-gc', author: 'bob', expected_version: 1 };
      const raceResults = await Promise.all([
        core.replanGcJob(racePayload),
        core.replanGcJob(racePayload),
      ]);
      expect(raceResults.map((result) => result.changed).sort()).toEqual([false, true]);
      const raceHistory = await core.getGcJobExecutions({ gc_job_urn: job.value.urn });
      expect(raceHistory?.executions.map((entry) => entry.properties['execution_version'])).toEqual([
        1, 2,
      ]);

      // Concurrent conflicting replans leave one winner and reject the other.
      const conflictJob = await core.createGcJob({
        job_id: 'conflict-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: 'conflict-gc', author: 'alice' });
      const conflictSettled = await Promise.allSettled([
        core.replanGcJob({ job_id: 'conflict-gc', author: 'bob', expected_version: 1 }),
        core.replanGcJob({ job_id: 'conflict-gc', author: 'carol', expected_version: 1 }),
      ]);
      expect(conflictSettled.filter((entry) => entry.status === 'fulfilled')).toHaveLength(1);
      const denied = conflictSettled.filter((entry) => entry.status === 'rejected');
      expect(denied).toHaveLength(1);
      expect((denied[0] as PromiseRejectedResult).reason).toMatchObject({
        code: 'GC_JOB_REPLAN_CONFLICT',
      });
      const conflictHistory = await core.getGcJobExecutions({
        gc_job_urn: conflictJob.value.urn,
      });
      expect(conflictHistory?.execution_version).toBe(2);
      expect(conflictHistory?.executions).toHaveLength(2);

      // Replay validates the full execution chain.
      await graph.upsertNode({
        urn: gcJobExecutionUrn('conflict-gc', 1),
        entity_type: 'GC_JOB_EXECUTION',
        properties: {
          job_id: 'conflict-gc',
          job_urn: conflictJob.value.urn,
          execution_version: 1,
          operation: 'tampered',
          execution_mode: 'plan_only',
          author: 'mallory',
        },
      });
      const winnerAuthor = conflictHistory?.executions[1]?.properties['author'];
      await expect(
        core.replanGcJob({
          job_id: 'conflict-gc',
          author: String(winnerAuthor),
          expected_version: 1,
        }),
      ).rejects.toMatchObject({ code: 'GC_JOB_REPLAN_CONFLICT' });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('hides uncommitted GC execution orphans and recovers them for another author', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-orphans-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-orphan',
        root_kind: 'release',
      });

      // Simulate a crash after pre-CAS node/edge allocation on a planned job.
      const plannedUrn = gcJobUrn('orphan-exec');
      await graph.upsertNode({
        urn: plannedUrn,
        entity_type: 'GC_JOB',
        properties: {
          job_id: 'orphan-exec',
          author: 'alice',
          status: 'planned',
          created_at: '2026-02-01T00:00:00Z',
        },
      });
      await graph.upsertEdge({
        from_urn: plannedUrn,
        to_urn: root.value.urn,
        predicate: 'sg:analyzesRetentionRoot',
        properties: {},
      });
      const orphanV1Urn = gcJobExecutionUrn('orphan-exec', 1);
      await graph.upsertNode({
        urn: orphanV1Urn,
        entity_type: 'GC_JOB_EXECUTION',
        properties: gcExecutionSnapshot({
          jobId: 'orphan-exec',
          version: 1,
          operation: 'execute',
          author: 'alice',
          rootUrn: root.value.urn,
        }),
      });
      await graph.upsertEdge({
        from_urn: plannedUrn,
        to_urn: orphanV1Urn,
        predicate: 'sg:hasGcExecution',
        properties: {},
      });
      await expect(core.getGcJobExecutions({ gc_job_urn: plannedUrn })).resolves.toMatchObject({
        execution_version: 0,
        executions: [],
      });
      const executed = await core.executeGcJob({ job_id: 'orphan-exec', author: 'bob' });
      expect(executed.properties).toMatchObject({
        status: 'completed',
        executed_by: 'bob',
        execution_version: 1,
        execution_count: 1,
      });
      await expect(core.getGcJobExecutions({ gc_job_urn: plannedUrn })).resolves.toMatchObject({
        execution_version: 1,
        executions: [
          {
            urn: orphanV1Urn,
            properties: {
              job_id: 'orphan-exec',
              execution_version: 1,
              operation: 'execute',
              author: 'bob',
              recorded_at: executed.properties['executed_at'],
            },
          },
        ],
      });

      // Simulate a crash after pre-CAS allocation on a replan (including a
      // malformed orphan snapshot that must not be visible or block recovery).
      await core.createGcJob({
        job_id: 'orphan-replan',
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: 'orphan-replan', author: 'alice' });
      const orphanReplanUrn = gcJobUrn('orphan-replan');
      const orphanV2Urn = gcJobExecutionUrn('orphan-replan', 2);
      await graph.upsertNode({
        urn: orphanV2Urn,
        entity_type: 'GC_JOB_EXECUTION',
        properties: {
          ...gcExecutionSnapshot({
            jobId: 'orphan-replan',
            version: 2,
            operation: 'replan',
            author: 'alice',
            rootUrn: root.value.urn,
          }),
          root_summaries: 'nope',
        },
      });
      await graph.upsertEdge({
        from_urn: orphanReplanUrn,
        to_urn: orphanV2Urn,
        predicate: 'sg:hasGcExecution',
        properties: {},
      });
      await expect(
        core.getGcJobExecutions({ gc_job_urn: orphanReplanUrn }),
      ).resolves.toMatchObject({
        execution_version: 1,
        executions: [{ urn: gcJobExecutionUrn('orphan-replan', 1) }],
      });
      const replanned = await core.replanGcJob({
        job_id: 'orphan-replan',
        author: 'bob',
        expected_version: 1,
      });
      expect(replanned.changed).toBe(true);
      expect(replanned.execution_version).toBe(2);
      expect(replanned.execution_entry.properties).toMatchObject({
        operation: 'replan',
        author: 'bob',
        execution_version: 2,
      });
      const recoveredHistory = await core.getGcJobExecutions({
        gc_job_urn: orphanReplanUrn,
      });
      expect(recoveredHistory?.execution_version).toBe(2);
      expect(
        recoveredHistory?.executions.map((entry) => [
          entry.properties['execution_version'],
          entry.properties['author'],
        ]),
      ).toEqual([
        [1, 'alice'],
        [2, 'bob'],
      ]);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('rejects malformed GC execution snapshots and inconsistent job latest state', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-corrupt-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-corrupt',
        root_kind: 'release',
      });
      const jobId = 'corrupt-node-gc';
      const uploadAndExecute = async (id: string) => {
        await core.createGcJob({
          job_id: id,
          author: 'alice',
          retention_root_urns: [root.value.urn],
        });
        await core.executeGcJob({ job_id: id, author: 'alice' });
        const jobUrn = gcJobUrn(id);
        const executionUrn = gcJobExecutionUrn(id, 1);
        const job = await graph.getNode(jobUrn);
        const execution = await graph.getNode(executionUrn);
        if (!job || !execution) throw new Error('expected seeded GC execution');
        return { jobUrn, executionUrn, job, execution };
      };
      const { jobUrn, executionUrn, job, execution } = await uploadAndExecute(jobId);

      const nodeMutations: Array<[string, Record<string, unknown>]> = [
        ['author non-string', { author: 123 }],
        ['recorded_at null', { recorded_at: null }],
        ['recorded_at invalid', { recorded_at: 'not-a-date' }],
        ['analyzed count garbage', { analyzed_root_count: 'garbage' }],
        ['candidate count mismatch', { candidate_blob_count: 3 }],
        ['blocker count mismatch', { blocker_count: 1 }],
        ['root summaries string', { root_summaries: 'nope' }],
        [
          'root summary counts mismatch',
          {
            root_summaries: [
              {
                retention_root_urn: root.value.urn,
                candidate_blob_count: 1,
                protected_blob_count: 0,
                blocker_count: 0,
              },
            ],
          },
        ],
        ['invalid operation', { operation: 'delete' }],
        ['invalid execution mode', { execution_mode: 'purge' }],
        ['unexpected property', { unexpected: true }],
      ];
      for (const [label, override] of nodeMutations) {
        await graph.upsertNode({
          urn: executionUrn,
          entity_type: 'GC_JOB_EXECUTION',
          properties: { ...cloneProperties(execution.properties), ...override },
        });
        await expect(
          core.replanGcJob({ job_id: jobId, author: 'bob', expected_version: 1 }),
          label,
        ).rejects.toMatchObject({ code: 'GC_JOB_REPLAN_CONFLICT' });
        await graph.upsertNode(execution);
      }

      const jobMutations: Array<[string, Record<string, unknown>]> = [
        ['latest pointer wrong', { latest_execution_urn: gcJobExecutionUrn(jobId, 2) }],
        ['execution count wrong', { execution_count: 2 }],
        ['executed_by wrong', { executed_by: 'mallory' }],
        ['executed_at wrong', { executed_at: '2000-01-01T00:00:00.000Z' }],
        ['job analyzed count wrong', { analyzed_root_count: 2 }],
        ['job candidate count wrong', { candidate_blob_count: 1 }],
        ['job execution version string', { execution_version: '1' }],
        ['job execution version zero', { execution_version: 0 }],
      ];
      for (const [label, override] of jobMutations) {
        await graph.upsertNode({
          urn: jobUrn,
          entity_type: 'GC_JOB',
          properties: { ...cloneProperties(job.properties), ...override },
        });
        await expect(
          core.replanGcJob({ job_id: jobId, author: 'bob', expected_version: 1 }),
          label,
        ).rejects.toMatchObject({ code: 'GC_JOB_REPLAN_CONFLICT' });
        await graph.upsertNode(job);
      }

      // Version 2+ executions must be replans; tampering the operation breaks
      // both replay and new-replan chain validation.
      const v2JobId = 'corrupt-v2-gc';
      await uploadAndExecute(v2JobId);
      await core.replanGcJob({ job_id: v2JobId, author: 'bob', expected_version: 1 });
      const v2Urn = gcJobExecutionUrn(v2JobId, 2);
      const originalV2 = await graph.getNode(v2Urn);
      if (!originalV2) throw new Error('expected v2 execution');
      await graph.upsertNode({
        urn: v2Urn,
        entity_type: 'GC_JOB_EXECUTION',
        properties: { ...cloneProperties(originalV2.properties), operation: 'execute' },
      });
      await expect(
        core.replanGcJob({ job_id: v2JobId, author: 'carol', expected_version: 2 }),
      ).rejects.toMatchObject({ code: 'GC_JOB_REPLAN_CONFLICT' });
      await expect(
        core.replanGcJob({ job_id: v2JobId, author: 'bob', expected_version: 1 }),
      ).rejects.toMatchObject({ code: 'GC_JOB_REPLAN_CONFLICT' });
      await graph.upsertNode(originalV2);

      // Legacy version-0 jobs must not carry a latest execution pointer/count.
      const corruptedLegacyUrn = gcJobUrn('corrupt-legacy-gc');
      await graph.upsertNode({
        urn: corruptedLegacyUrn,
        entity_type: 'GC_JOB',
        properties: {
          job_id: 'corrupt-legacy-gc',
          author: 'alice',
          status: 'completed',
          execution_mode: 'plan_only',
          latest_execution_urn: gcJobExecutionUrn('corrupt-legacy-gc', 1),
        },
      });
      await expect(
        core.replanGcJob({ job_id: 'corrupt-legacy-gc', author: 'bob', expected_version: 0 }),
      ).rejects.toMatchObject({ code: 'GC_JOB_REPLAN_CONFLICT' });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('ignores cross-job GC execution edges and reconciles missing latest edges', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-edges-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-edges',
        root_kind: 'release',
      });
      await core.createGcJob({ job_id: 'edges-a', author: 'alice', retention_root_urns: [root.value.urn] });
      await core.createGcJob({ job_id: 'edges-b', author: 'alice', retention_root_urns: [root.value.urn] });
      await core.executeGcJob({ job_id: 'edges-a', author: 'alice' });
      await core.executeGcJob({ job_id: 'edges-b', author: 'alice' });

      const jobAUrn = gcJobUrn('edges-a');
      const execAUrn = gcJobExecutionUrn('edges-a', 1);
      const execBUrn = gcJobExecutionUrn('edges-b', 1);
      await graph.upsertEdge({
        from_urn: jobAUrn,
        to_urn: execBUrn,
        predicate: 'sg:hasGcExecution',
        properties: {},
      });
      const crossHistory = await core.getGcJobExecutions({ gc_job_urn: jobAUrn });
      expect(crossHistory?.executions.map((entry) => entry.urn)).toEqual([execAUrn]);
      expect(crossHistory?.executions[0]?.properties['job_id']).toBe('edges-a');

      // Missing latest edges are reconciled from latest_execution_urn on read.
      await core.createGcJob({ job_id: 'edges-c', author: 'alice', retention_root_urns: [root.value.urn] });
      await core.executeGcJob({ job_id: 'edges-c', author: 'alice' });
      const jobCUrn = gcJobUrn('edges-c');
      const execCUrn = gcJobExecutionUrn('edges-c', 1);
      await graph.deleteEdge(jobCUrn, 'sg:hasGcExecution', execCUrn);
      await expect(core.getGcJobExecutions({ gc_job_urn: jobCUrn })).resolves.toMatchObject({
        execution_version: 1,
        executions: [{ urn: execCUrn }],
      });
      const replannedC = await core.replanGcJob({
        job_id: 'edges-c',
        author: 'bob',
        expected_version: 1,
      });
      expect(replannedC.changed).toBe(true);
      const reparsedEdges = (await graph.listEdgesFrom(jobCUrn, 'sg:hasGcExecution'))
        .map((edge) => edge.to_urn)
        .sort();
      expect(reparsedEdges).toEqual(
        [execCUrn, gcJobExecutionUrn('edges-c', 2)].sort(),
      );
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('returns the committed CAS transition snapshot even if the job advances immediately', async () => {
    class RacingGraphStore extends InMemoryGraphStore {
      raceNextJobCas = false;

      override async replaceNodeIfUnchanged(
        node: Parameters<InMemoryGraphStore['replaceNodeIfUnchanged']>[0],
        expected: Parameters<InMemoryGraphStore['replaceNodeIfUnchanged']>[1],
      ) {
        const result = await super.replaceNodeIfUnchanged(node, expected);
        if (result.updated && this.raceNextJobCas && node.entity_type === 'GC_JOB') {
          this.raceNextJobCas = false;
          await this.upsertNode({
            urn: node.urn,
            entity_type: 'GC_JOB',
            properties: {
              ...node.properties,
              execution_version: 99,
              latest_execution_urn: `${node.urn}:advancing`,
              executed_by: 'concurrent',
            },
          });
        }
        return result;
      }
    }
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-race-'));
    try {
      const graph = new RacingGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-race',
        root_kind: 'release',
      });
      await core.createGcJob({ job_id: 'racing-gc', author: 'alice', retention_root_urns: [root.value.urn] });
      await core.executeGcJob({ job_id: 'racing-gc', author: 'alice' });
      graph.raceNextJobCas = true;
      const replanned = await core.replanGcJob({
        job_id: 'racing-gc',
        author: 'bob',
        expected_version: 1,
      });
      expect(replanned.changed).toBe(true);
      expect(replanned.execution_version).toBe(2);
      expect(replanned.value.properties).toMatchObject({
        execution_version: 2,
        executed_by: 'bob',
        latest_execution_urn: gcJobExecutionUrn('racing-gc', 2),
      });
      expect(replanned.execution_entry.properties).toMatchObject({
        execution_version: 2,
        author: 'bob',
      });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('converges concurrent GC replans across JsonFileGraphStore', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-json-'));
    try {
      const stateFile = path.join(tmp, 'time-aware.json');
      const graph = new JsonFileGraphStore({ state_file: stateFile });
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-json',
        root_kind: 'release',
      });
      await core.createGcJob({ job_id: 'json-gc', author: 'alice', retention_root_urns: [root.value.urn] });
      await core.executeGcJob({ job_id: 'json-gc', author: 'alice' });
      const payload = { job_id: 'json-gc', author: 'bob', expected_version: 1 };
      const results = await Promise.all([
        core.replanGcJob(payload),
        core.replanGcJob(payload),
      ]);
      expect(results.map((result) => result.changed).sort()).toEqual([false, true]);
      const reopened = buildTimeAwareCore({
        graph: new JsonFileGraphStore({ state_file: stateFile }),
        cas,
      }).service;
      const history = await reopened.getGcJobExecutions({ gc_job_urn: gcJobUrn('json-gc') });
      expect(history?.execution_version).toBe(2);
      expect(history?.executions.map((entry) => entry.properties['execution_version'])).toEqual([
        1, 2,
      ]);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });


  it('recovers committed GC execution materialization failures without wedging history or replans', async () => {
    class FailingExecutionGraphStore extends InMemoryGraphStore {
      failNextExecutionUpsert = false;

      override async upsertNode(
        node: Parameters<InMemoryGraphStore['upsertNode']>[0],
      ): Promise<void> {
        if (this.failNextExecutionUpsert && node.entity_type === 'GC_JOB_EXECUTION') {
          this.failNextExecutionUpsert = false;
          throw new Error('simulated post-CAS crash');
        }
        await super.upsertNode(node);
      }
    }
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-materialize-'));
    try {
      const graph = new FailingExecutionGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-materialize',
        root_kind: 'release',
      });
      const jobId = 'materialize-exec';
      const materializeJobUrn = gcJobUrn(jobId);
      const staleOrphanUrn = gcJobExecutionUrn(jobId, 1);
      await core.createGcJob({
        job_id: jobId,
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await graph.upsertNode({
        urn: staleOrphanUrn,
        entity_type: 'GC_JOB_EXECUTION',
        properties: gcExecutionSnapshot({
          jobId,
          version: 1,
          operation: 'execute',
          author: 'mallory',
          rootUrn: root.value.urn,
        }),
      });
      await graph.upsertEdge({
        from_urn: materializeJobUrn,
        to_urn: staleOrphanUrn,
        predicate: 'sg:hasGcExecution',
        properties: {},
      });
      graph.failNextExecutionUpsert = true;
      await expect(core.executeGcJob({ job_id: jobId, author: 'alice' })).rejects.toThrow(
        'simulated post-CAS crash',
      );
      const jobUrn = gcJobUrn(jobId);
      const executionUrn = gcJobExecutionUrn(jobId, 1);
      const pendingJob = await graph.getNode(jobUrn);
      expect(pendingJob?.properties).toMatchObject({
        status: 'completed',
        execution_version: 1,
        execution_count: 1,
        executed_by: 'alice',
      });
      expect(typeof pendingJob?.properties['pending_execution_snapshot']).toBe('object');
      expect((await graph.getNode(executionUrn))?.properties).toMatchObject({
        author: 'mallory',
      });

      // History synthesizes the committed pending snapshot without leaking the
      // internal pending marker and never needs the materialized node.
      const pendingHistory = await core.getGcJobExecutions({ gc_job_urn: jobUrn });
      expect(pendingHistory?.execution_version).toBe(1);
      expect(pendingHistory?.executions).toHaveLength(1);
      expect(pendingHistory?.executions[0]?.urn).toBe(executionUrn);
      expect(pendingHistory?.executions[0]?.properties).toMatchObject({
        author: 'alice',
        operation: 'execute',
        execution_version: 1,
      });
      expect(pendingHistory?.gc_job.properties['pending_execution_snapshot']).toBeUndefined();
      const subgraphDuringPending = await readGraphSubgraph(graph, {
        root_urn: jobUrn,
        depth: 1,
      });
      expect(
        subgraphDuringPending?.nodes.find((node) => node.urn === jobUrn)?.properties[
          'pending_execution_snapshot'
        ],
      ).toBeUndefined();
      expect(
        subgraphDuringPending?.nodes.some((node) => node.urn === staleOrphanUrn),
      ).toBe(false);
      expect(
        subgraphDuringPending?.edges.some((edge) => edge.predicate === 'sg:hasGcExecution'),
      ).toBe(false);

      // Re-execution settles the pending materialization and heals the node.
      const resettled = await core.executeGcJob({ job_id: jobId, author: 'bob' });
      expect(resettled.properties).toMatchObject({
        status: 'completed',
        execution_version: 1,
        executed_by: 'alice',
      });
      expect(resettled.properties['pending_execution_snapshot']).toBeUndefined();
      expect((await graph.getNode(jobUrn))?.properties['pending_execution_snapshot']).toBeUndefined();
      expect((await graph.getNode(executionUrn))?.properties).toMatchObject({
        author: 'alice',
        operation: 'execute',
        execution_version: 1,
      });
      const replannedAfterHeal = await core.replanGcJob({
        job_id: jobId,
        author: 'carol',
        expected_version: 1,
      });
      expect(replannedAfterHeal.changed).toBe(true);

      // A failed replan node write is likewise recoverable by replay.
      await core.createGcJob({
        job_id: 'materialize-replan',
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: 'materialize-replan', author: 'alice' });
      graph.failNextExecutionUpsert = true;
      await expect(
        core.replanGcJob({ job_id: 'materialize-replan', author: 'bob', expected_version: 1 }),
      ).rejects.toThrow('simulated post-CAS crash');
      const replanJobUrn = gcJobUrn('materialize-replan');
      const replanV2Urn = gcJobExecutionUrn('materialize-replan', 2);
      expect((await graph.getNode(replanJobUrn))?.properties).toMatchObject({
        execution_version: 2,
        execution_count: 2,
        executed_by: 'bob',
      });
      expect(await graph.getNode(replanV2Urn)).toBeNull();
      const pendingReplanHistory = await core.getGcJobExecutions({
        gc_job_urn: replanJobUrn,
      });
      expect(pendingReplanHistory?.execution_version).toBe(2);
      expect(
        pendingReplanHistory?.executions.map((entry) => [
          entry.properties['execution_version'],
          entry.properties['author'],
        ]),
      ).toEqual([
        [1, 'alice'],
        [2, 'bob'],
      ]);
      expect(pendingReplanHistory?.gc_job.properties['pending_execution_snapshot']).toBeUndefined();
      const replay = await core.replanGcJob({
        job_id: 'materialize-replan',
        author: 'bob',
        expected_version: 1,
      });
      expect(replay.changed).toBe(false);
      expect(replay.execution_version).toBe(2);
      expect((await graph.getNode(replanV2Urn))?.properties).toMatchObject({
        author: 'bob',
        operation: 'replan',
        execution_version: 2,
      });
      expect((await graph.getNode(replanJobUrn))?.properties['pending_execution_snapshot']).toBeUndefined();
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('never exposes stale pre-CAS orphans while execution materialization is pending', async () => {
    class GatedGraphStore extends InMemoryGraphStore {
      private gate: Promise<void> | null = null;
      private releaseGate: (() => void) | null = null;
      private started: Promise<void> | null = null;
      private markStarted: (() => void) | null = null;

      armExecutionUpsertGate(): void {
        this.gate = new Promise((resolve) => {
          this.releaseGate = resolve;
        });
        this.started = new Promise((resolve) => {
          this.markStarted = resolve;
        });
      }

      async waitForExecutionUpsertStart(): Promise<void> {
        if (!this.started) throw new Error('gate not armed');
        await this.started;
      }

      releaseExecutionUpsert(): void {
        this.releaseGate?.();
        this.gate = null;
        this.releaseGate = null;
      }

      override async upsertNode(
        node: Parameters<InMemoryGraphStore['upsertNode']>[0],
      ): Promise<void> {
        if (node.entity_type === 'GC_JOB_EXECUTION' && this.gate) {
          const gate = this.gate;
          this.gate = null;
          this.markStarted?.();
          await gate;
        }
        await super.upsertNode(node);
      }
    }
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-window-'));
    try {
      const graph = new GatedGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-window',
        root_kind: 'release',
      });
      const jobId = 'window-exec';
      const jobUrn = gcJobUrn(jobId);
      await graph.upsertNode({
        urn: jobUrn,
        entity_type: 'GC_JOB',
        properties: {
          job_id: jobId,
          author: 'alice',
          status: 'planned',
          created_at: '2026-02-01T00:00:00Z',
        },
      });
      await graph.upsertEdge({
        from_urn: jobUrn,
        to_urn: root.value.urn,
        predicate: 'sg:analyzesRetentionRoot',
        properties: {},
      });
      const orphanV1Urn = gcJobExecutionUrn(jobId, 1);
      await graph.upsertNode({
        urn: orphanV1Urn,
        entity_type: 'GC_JOB_EXECUTION',
        properties: gcExecutionSnapshot({
          jobId,
          version: 1,
          operation: 'execute',
          author: 'alice',
          rootUrn: root.value.urn,
        }),
      });
      await graph.upsertEdge({
        from_urn: jobUrn,
        to_urn: orphanV1Urn,
        predicate: 'sg:hasGcExecution',
        properties: {},
      });

      graph.armExecutionUpsertGate();
      const executing = core.executeGcJob({ job_id: jobId, author: 'bob' });
      await graph.waitForExecutionUpsertStart();
      const duringExecute = await core.getGcJobExecutions({ gc_job_urn: jobUrn });
      expect(duringExecute?.execution_version).toBe(1);
      expect(duringExecute?.gc_job.properties).toMatchObject({ executed_by: 'bob' });
      expect(duringExecute?.executions).toHaveLength(1);
      expect(duringExecute?.executions[0]?.properties).toMatchObject({
        author: 'bob',
        recorded_at: duringExecute?.gc_job.properties['executed_at'],
      });
      graph.releaseExecutionUpsert();
      const executed = await executing;
      expect(executed.properties).toMatchObject({ executed_by: 'bob', execution_version: 1 });
      expect((await graph.getNode(orphanV1Urn))?.properties).toMatchObject({ author: 'bob' });

      // Replan window with a stale valid-shaped v2 orphan.
      const replanJobId = 'window-replan';
      const replanJobUrn = gcJobUrn(replanJobId);
      await core.createGcJob({
        job_id: replanJobId,
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: replanJobId, author: 'alice' });
      const orphanV2Urn = gcJobExecutionUrn(replanJobId, 2);
      await graph.upsertNode({
        urn: orphanV2Urn,
        entity_type: 'GC_JOB_EXECUTION',
        properties: gcExecutionSnapshot({
          jobId: replanJobId,
          version: 2,
          operation: 'replan',
          author: 'mallory',
          rootUrn: root.value.urn,
        }),
      });
      await graph.upsertEdge({
        from_urn: replanJobUrn,
        to_urn: orphanV2Urn,
        predicate: 'sg:hasGcExecution',
        properties: {},
      });
      graph.armExecutionUpsertGate();
      const replanning = core.replanGcJob({
        job_id: replanJobId,
        author: 'bob',
        expected_version: 1,
      });
      await graph.waitForExecutionUpsertStart();
      const duringReplan = await core.getGcJobExecutions({ gc_job_urn: replanJobUrn });
      expect(duringReplan?.execution_version).toBe(2);
      expect(duringReplan?.executions).toHaveLength(2);
      expect(duringReplan?.executions[1]?.properties).toMatchObject({
        author: 'bob',
        operation: 'replan',
        execution_version: 2,
      });
      graph.releaseExecutionUpsert();
      const replanned = await replanning;
      expect(replanned.changed).toBe(true);
      expect((await graph.getNode(orphanV2Urn))?.properties).toMatchObject({
        author: 'bob',
        operation: 'replan',
        execution_version: 2,
      });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('fails closed on corrupted GC execution history state and ignores missing edges', async () => {
    class HidingGraphStore extends InMemoryGraphStore {
      hiddenUrns = new Set<string>();

      override async getNode(urn: string) {
        if (this.hiddenUrns.has(urn)) return null;
        return await super.getNode(urn);
      }
    }
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-history-corrupt-'));
    try {
      const graph = new HidingGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-history-corrupt',
        root_kind: 'release',
      });
      const jobId = 'history-corrupt-gc';
      const jobUrn = gcJobUrn(jobId);
      const v1Urn = gcJobExecutionUrn(jobId, 1);
      const v2Urn = gcJobExecutionUrn(jobId, 2);
      await core.createGcJob({
        job_id: jobId,
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: jobId, author: 'alice' });
      await core.replanGcJob({ job_id: jobId, author: 'bob', expected_version: 1 });

      // Missing edges do not truncate canonical history.
      await graph.deleteEdge(jobUrn, 'sg:hasGcExecution', v1Urn);
      await graph.deleteEdge(jobUrn, 'sg:hasGcExecution', v2Urn);
      const canonicalHistory = await core.getGcJobExecutions({ gc_job_urn: jobUrn });
      expect(canonicalHistory?.execution_version).toBe(2);
      expect(
        canonicalHistory?.executions.map((entry) => entry.properties['execution_version']),
      ).toEqual([1, 2]);

      const job = await graph.getNode(jobUrn);
      const v1 = await graph.getNode(v1Urn);
      const v2 = await graph.getNode(v2Urn);
      if (!job || !v1 || !v2) throw new Error('expected seeded GC execution state');

      const jobMutations: Array<[string, Record<string, unknown>]> = [
        ['execution version string', { execution_version: '2' }],
        ['execution version null', { execution_version: null }],
        ['execution version zero', { execution_version: 0 }],
        ['execution version negative', { execution_version: -1 }],
        ['execution version huge', { execution_version: 1_000_000_000 }],
        ['execution version max safe', { execution_version: Number.MAX_SAFE_INTEGER }],
        ['latest pointer wrong', { latest_execution_urn: gcJobExecutionUrn(jobId, 9) }],
        ['execution count wrong', { execution_count: 7 }],
        ['executed_by wrong', { executed_by: 'mallory' }],
        ['executed_at wrong', { executed_at: '2000-01-01T00:00:00.000Z' }],
        ['analyzed count wrong', { analyzed_root_count: 5 }],
        ['candidate count wrong', { candidate_blob_count: 4 }],
      ];
      for (const [label, override] of jobMutations) {
        await graph.upsertNode({
          urn: jobUrn,
          entity_type: 'GC_JOB',
          properties: { ...cloneProperties(job.properties), ...override },
        });
        await expect(core.getGcJobExecutions({ gc_job_urn: jobUrn }), label).rejects.toMatchObject({
          code: 'GC_JOB_EXECUTION_CONFLICT',
        });
        await expect(
          core.executeGcJob({ job_id: jobId, author: 'alice' }),
          label,
        ).rejects.toMatchObject({ code: 'GC_JOB_EXECUTE_CONFLICT' });
        await expect(
          core.replanGcJob({ job_id: jobId, author: 'bob', expected_version: 2 }),
          label,
        ).rejects.toMatchObject({ code: 'GC_JOB_REPLAN_CONFLICT' });
        await graph.upsertNode(job);
      }

      const nodeMutations: Array<[string, Record<string, unknown>]> = [
        ['author wrong type', { author: 123 }],
        ['recorded_at non-ISO', { recorded_at: '1' }],
        ['root summaries malformed', { root_summaries: 'nope' }],
        [
          'retention root urn garbage',
          {
            root_summaries: [
              {
                retention_root_urn: 'garbage',
                candidate_blob_count: 0,
                protected_blob_count: 0,
                blocker_count: 0,
              },
            ],
          },
        ],
        ['counts malformed', { candidate_blob_count: 9 }],
      ];
      for (const [label, override] of nodeMutations) {
        await graph.upsertNode({
          urn: v2Urn,
          entity_type: 'GC_JOB_EXECUTION',
          properties: { ...cloneProperties(v2.properties), ...override },
        });
        await expect(core.getGcJobExecutions({ gc_job_urn: jobUrn }), label).rejects.toMatchObject({
          code: 'GC_JOB_EXECUTION_CONFLICT',
        });
        await expect(
          core.executeGcJob({ job_id: jobId, author: 'alice' }),
          label,
        ).rejects.toMatchObject({ code: 'GC_JOB_EXECUTE_CONFLICT' });
        await expect(
          core.replanGcJob({ job_id: jobId, author: 'bob', expected_version: 2 }),
          label,
        ).rejects.toMatchObject({ code: 'GC_JOB_REPLAN_CONFLICT' });
        await graph.upsertNode(v2);
      }

      for (const badTimestamp of ['2026-02-31T00:00:00Z', '2026-01-01T24:00:00Z']) {
        await graph.upsertNode({
          urn: v2Urn,
          entity_type: 'GC_JOB_EXECUTION',
          properties: { ...cloneProperties(v2.properties), recorded_at: badTimestamp },
        });
        await graph.upsertNode({
          urn: jobUrn,
          entity_type: 'GC_JOB',
          properties: { ...cloneProperties(job.properties), executed_at: badTimestamp },
        });
        await expect(
          core.getGcJobExecutions({ gc_job_urn: jobUrn }),
          badTimestamp,
        ).rejects.toMatchObject({ code: 'GC_JOB_EXECUTION_CONFLICT' });
        await expect(
          core.replanGcJob({ job_id: jobId, author: 'bob', expected_version: 2 }),
          badTimestamp,
        ).rejects.toMatchObject({ code: 'GC_JOB_REPLAN_CONFLICT' });
        await graph.upsertNode(v2);
        await graph.upsertNode(job);
      }

      // Missing latest or older nodes fail closed rather than returning
      // partial history or accepting a replan.
      graph.hiddenUrns.add(v2Urn);
      await expect(core.getGcJobExecutions({ gc_job_urn: jobUrn })).rejects.toMatchObject({
        code: 'GC_JOB_EXECUTION_CONFLICT',
      });
      await expect(
        core.replanGcJob({ job_id: jobId, author: 'bob', expected_version: 2 }),
      ).rejects.toMatchObject({ code: 'GC_JOB_REPLAN_CONFLICT' });
      graph.hiddenUrns.delete(v2Urn);
      graph.hiddenUrns.add(v1Urn);
      await expect(core.getGcJobExecutions({ gc_job_urn: jobUrn })).rejects.toMatchObject({
        code: 'GC_JOB_EXECUTION_CONFLICT',
      });
      graph.hiddenUrns.delete(v1Urn);

      // Corrupted job_id/URN identity is rejected everywhere.
      await graph.upsertNode({
        urn: jobUrn,
        entity_type: 'GC_JOB',
        properties: { ...cloneProperties(job.properties), job_id: 'different-job-id' },
      });
      await expect(core.getGcJobExecutions({ gc_job_urn: jobUrn })).resolves.toBeNull();
      await expect(
        core.executeGcJob({ job_id: jobId, author: 'alice' }),
      ).rejects.toMatchObject({ code: 'GC_JOB_NOT_FOUND' });
      await expect(
        core.replanGcJob({ job_id: jobId, author: 'bob', expected_version: 2 }),
      ).rejects.toMatchObject({ code: 'GC_JOB_NOT_FOUND' });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('rejects corrupt GC job identity and supports long retention-root URNs', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-identity-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const longRootId = 'r'.repeat(480);
      const root = await core.createRetentionRoot({
        root_id: longRootId,
        root_kind: 'release',
      });
      expect(root.value.urn.length).toBeGreaterThan(500);
      await core.createGcJob({
        job_id: 'long-root-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: 'long-root-gc', author: 'alice' });
      const longHistory = await core.getGcJobExecutions({
        gc_job_urn: gcJobUrn('long-root-gc'),
      });
      expect(longHistory?.execution_version).toBe(1);
      expect(longHistory?.executions[0]?.properties).toMatchObject({
        root_summaries: [{ retention_root_urn: root.value.urn }],
      });
      const longReplan = await core.replanGcJob({
        job_id: 'long-root-gc',
        author: 'bob',
        expected_version: 1,
      });
      expect(longReplan.changed).toBe(true);

      const badExecUrn = gcJobUrn('bad-exec-id');
      await graph.upsertNode({
        urn: badExecUrn,
        entity_type: 'GC_JOB',
        properties: {
          job_id: 'different-id',
          author: 'alice',
          status: 'planned',
          created_at: '2026-02-01T00:00:00Z',
        },
      });
      await expect(
        core.executeGcJob({ job_id: 'bad-exec-id', author: 'alice' }),
      ).rejects.toMatchObject({ code: 'GC_JOB_NOT_FOUND' });
      expect(await graph.getNode(gcJobExecutionUrn('bad-exec-id', 1))).toBeNull();

      const missingIdUrn = gcJobUrn('missing-id-job');
      await graph.upsertNode({
        urn: missingIdUrn,
        entity_type: 'GC_JOB',
        properties: { status: 'planned', author: 'alice' },
      });
      await expect(
        core.executeGcJob({ job_id: 'missing-id-job', author: 'alice' }),
      ).rejects.toMatchObject({ code: 'GC_JOB_NOT_FOUND' });
      expect(await graph.getNode(gcJobExecutionUrn('missing-id-job', 1))).toBeNull();

      const badReplanUrn = gcJobUrn('bad-replan-id');
      await graph.upsertNode({
        urn: badReplanUrn,
        entity_type: 'GC_JOB',
        properties: {
          job_id: 'other-id',
          status: 'completed',
          execution_mode: 'plan_only',
        },
      });
      await expect(
        core.replanGcJob({ job_id: 'bad-replan-id', author: 'bob', expected_version: 0 }),
      ).rejects.toMatchObject({ code: 'GC_JOB_NOT_FOUND' });
      expect(await graph.getNode(gcJobExecutionUrn('bad-replan-id', 1))).toBeNull();
      await expect(core.getGcJobExecutions({ gc_job_urn: badReplanUrn })).resolves.toBeNull();
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('converges slow concurrent replans and stale orphans without fixed timeout retries', async () => {
    class DelayedExecutionUpsertGraphStore extends InMemoryGraphStore {
      executionUpsertDelayMs = 0;

      override async upsertNode(
        node: Parameters<InMemoryGraphStore['upsertNode']>[0],
      ): Promise<void> {
        if (this.executionUpsertDelayMs > 0 && node.entity_type === 'GC_JOB_EXECUTION') {
          await new Promise((resolve) => setTimeout(resolve, this.executionUpsertDelayMs));
        }
        await super.upsertNode(node);
      }
    }
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-slow-race-'));
    try {
      const graph = new DelayedExecutionUpsertGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-slow-race',
        root_kind: 'release',
      });
      const jobId = 'slow-race-gc';
      const jobUrn = gcJobUrn(jobId);
      await core.createGcJob({
        job_id: jobId,
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: jobId, author: 'alice' });
      const staleV2Urn = gcJobExecutionUrn(jobId, 2);
      await graph.upsertNode({
        urn: staleV2Urn,
        entity_type: 'GC_JOB_EXECUTION',
        properties: gcExecutionSnapshot({
          jobId,
          version: 2,
          operation: 'replan',
          author: 'mallory',
          rootUrn: root.value.urn,
        }),
      });
      await graph.upsertEdge({
        from_urn: jobUrn,
        to_urn: staleV2Urn,
        predicate: 'sg:hasGcExecution',
        properties: {},
      });

      graph.executionUpsertDelayMs = 40;
      const payload = { job_id: jobId, author: 'bob', expected_version: 1 };
      const results = await Promise.all([core.replanGcJob(payload), core.replanGcJob(payload)]);
      expect(results.map((result) => result.changed).sort()).toEqual([false, true]);
      expect(results.map((result) => result.execution_version)).toEqual([2, 2]);
      graph.executionUpsertDelayMs = 0;
      const history = await core.getGcJobExecutions({ gc_job_urn: jobUrn });
      expect(
        history?.executions.map((entry) => [
          entry.properties['execution_version'],
          entry.properties['author'],
        ]),
      ).toEqual([
        [1, 'alice'],
        [2, 'bob'],
      ]);
      expect((await graph.getNode(jobUrn))?.properties['pending_execution_snapshot']).toBeUndefined();
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });


  it('rejects malformed planned/legacy GC execution evidence', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-legacy-evidence-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;

      const plannedId = 'planned-evidence-gc';
      const plannedUrn = gcJobUrn(plannedId);
      await graph.upsertNode({
        urn: plannedUrn,
        entity_type: 'GC_JOB',
        properties: {
          job_id: plannedId,
          author: 'alice',
          status: 'planned',
          executed_by: 'x',
          analyzed_root_count: 7,
        },
      });
      await expect(core.getGcJobExecutions({ gc_job_urn: plannedUrn })).rejects.toMatchObject({
        code: 'GC_JOB_EXECUTION_CONFLICT',
      });
      await expect(
        core.executeGcJob({ job_id: plannedId, author: 'alice' }),
      ).rejects.toMatchObject({ code: 'GC_JOB_EXECUTE_CONFLICT' });
      expect(await graph.getNode(gcJobExecutionUrn(plannedId, 1))).toBeNull();

      const versionedPlannedId = 'planned-version-gc';
      const versionedPlannedUrn = gcJobUrn(versionedPlannedId);
      await graph.upsertNode({
        urn: versionedPlannedUrn,
        entity_type: 'GC_JOB',
        properties: {
          job_id: versionedPlannedId,
          author: 'alice',
          status: 'planned',
          execution_version: 5,
        },
      });
      await expect(
        core.getGcJobExecutions({ gc_job_urn: versionedPlannedUrn }),
      ).rejects.toMatchObject({ code: 'GC_JOB_EXECUTION_CONFLICT' });
      await expect(
        core.executeGcJob({ job_id: versionedPlannedId, author: 'alice' }),
      ).rejects.toMatchObject({ code: 'GC_JOB_EXECUTE_CONFLICT' });
      expect(await graph.getNode(gcJobExecutionUrn(versionedPlannedId, 1))).toBeNull();

      const badLegacyId = 'bad-legacy-evidence-gc';
      const badLegacyUrn = gcJobUrn(badLegacyId);
      await graph.upsertNode({
        urn: badLegacyUrn,
        entity_type: 'GC_JOB',
        properties: {
          job_id: badLegacyId,
          status: 'completed',
          executed_by: 123,
        },
      });
      await expect(core.getGcJobExecutions({ gc_job_urn: badLegacyUrn })).rejects.toMatchObject({
        code: 'GC_JOB_EXECUTION_CONFLICT',
      });
      await expect(
        core.executeGcJob({ job_id: badLegacyId, author: 'alice' }),
      ).rejects.toMatchObject({ code: 'GC_JOB_EXECUTE_CONFLICT' });
      await expect(
        core.replanGcJob({ job_id: badLegacyId, author: 'alice', expected_version: 0 }),
      ).rejects.toMatchObject({ code: 'GC_JOB_REPLAN_CONFLICT' });

      const badLegacyDateId = 'bad-legacy-date-gc';
      const badLegacyDateUrn = gcJobUrn(badLegacyDateId);
      await graph.upsertNode({
        urn: badLegacyDateUrn,
        entity_type: 'GC_JOB',
        properties: {
          job_id: badLegacyDateId,
          status: 'completed',
          executed_by: 'alice',
          executed_at: '2026-02-31T00:00:00Z',
        },
      });
      await expect(
        core.getGcJobExecutions({ gc_job_urn: badLegacyDateUrn }),
      ).rejects.toMatchObject({ code: 'GC_JOB_EXECUTION_CONFLICT' });
      await expect(
        core.replanGcJob({ job_id: badLegacyDateId, author: 'alice', expected_version: 0 }),
      ).rejects.toMatchObject({ code: 'GC_JOB_REPLAN_CONFLICT' });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('supports legacy raw GC job URNs for pre-existing special-character job ids', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-legacy-urn-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-legacy-urn',
        root_kind: 'release',
      });
      const jobId = 'job/1';
      const legacyUrn = `urn:sg:gc-job:${jobId}`;
      await graph.upsertNode({
        urn: legacyUrn,
        entity_type: 'GC_JOB',
        properties: {
          job_id: jobId,
          author: 'alice',
          status: 'planned',
          created_at: '2026-02-01T00:00:00Z',
        },
      });
      await graph.upsertEdge({
        from_urn: legacyUrn,
        to_urn: root.value.urn,
        predicate: 'sg:analyzesRetentionRoot',
        properties: {},
      });
      await expect(
        core.getGcJobDetails({ gc_job_urn: gcJobUrn(jobId) }),
      ).resolves.toMatchObject({
        gc_job: { urn: legacyUrn, properties: { job_id: jobId } },
      });
      const recreated = await core.createGcJob({
        job_id: jobId,
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      expect(recreated.created).toBe(false);
      expect(recreated.value.urn).toBe(legacyUrn);
      expect(await graph.getNode(gcJobUrn(jobId))).toBeNull();

      const executed = await core.executeGcJob({ job_id: jobId, author: 'alice' });
      expect(executed.urn).toBe(legacyUrn);
      const history = await core.getGcJobExecutions({ gc_job_urn: gcJobUrn(jobId) });
      expect(history?.execution_version).toBe(1);
      expect(history?.gc_job.urn).toBe(legacyUrn);
      expect(history?.executions[0]?.urn).toBe(gcJobExecutionUrn(jobId, 1));
      expect(history?.executions[0]?.properties['job_urn']).toBe(legacyUrn);
      const replanned = await core.replanGcJob({
        job_id: jobId,
        author: 'bob',
        expected_version: 1,
      });
      expect(replanned.changed).toBe(true);
      expect(replanned.value.urn).toBe(legacyUrn);
      const history2 = await core.getGcJobExecutions({ gc_job_urn: gcJobUrn(jobId) });
      expect(
        history2?.executions.map((entry) => entry.properties['execution_version']),
      ).toEqual([1, 2]);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('sorts GC execution root summaries deterministically for collation-equal root ids', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-sort-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const rootA = await core.createRetentionRoot({
        root_id: 'caf\u00e9',
        root_kind: 'release',
      });
      const rootB = await core.createRetentionRoot({
        root_id: 'cafe\u0301',
        root_kind: 'release',
      });
      expect(rootA.value.urn).not.toBe(rootB.value.urn);
      await core.createGcJob({
        job_id: 'unicode-root-gc',
        author: 'alice',
        retention_root_urns: [rootA.value.urn, rootB.value.urn],
      });
      await core.executeGcJob({ job_id: 'unicode-root-gc', author: 'alice' });
      const history = await core.getGcJobExecutions({
        gc_job_urn: gcJobUrn('unicode-root-gc'),
      });
      expect(history?.execution_version).toBe(1);
      expect(history?.executions[0]?.properties['root_summaries']).toHaveLength(2);
      const replanned = await core.replanGcJob({
        job_id: 'unicode-root-gc',
        author: 'bob',
        expected_version: 1,
      });
      expect(replanned.changed).toBe(true);
      expect(replanned.execution_version).toBe(2);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });


  it('does not confuse percent-looking GC job ids with legacy raw URNs', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-percent-id-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-percent',
        root_kind: 'release',
      });
      const legacyId = 'a%20b';
      const legacyUrn = `urn:sg:gc-job:${legacyId}`;
      await graph.upsertNode({
        urn: legacyUrn,
        entity_type: 'GC_JOB',
        properties: {
          job_id: legacyId,
          author: 'alice',
          status: 'planned',
          created_at: '2026-02-01T00:00:00Z',
        },
      });
      await graph.upsertEdge({
        from_urn: legacyUrn,
        to_urn: root.value.urn,
        predicate: 'sg:analyzesRetentionRoot',
        properties: {},
      });

      // The canonical URN for "a b" collides textually with the legacy raw
      // URN for "a%20b"; identity checks must not resolve the wrong job.
      await expect(
        core.getGcJobDetails({ gc_job_urn: gcJobUrn('a b') }),
      ).resolves.toBeNull();
      await expect(
        core.getGcJobExecutions({ gc_job_urn: gcJobUrn('a b') }),
      ).resolves.toBeNull();
      await expect(
        core.executeGcJob({ job_id: 'a b', author: 'alice' }),
      ).rejects.toMatchObject({ code: 'GC_JOB_NOT_FOUND' });
      const created = await core.createGcJob({
        job_id: 'a b',
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      expect(created.created).toBe(true);
      expect(created.value.urn).toBe('urn:sg:gc-job:a b');
      await expect(
        core.getGcJobDetails({ gc_job_urn: gcJobUrn('a b') }),
      ).resolves.toMatchObject({ gc_job: { properties: { job_id: 'a b' } } });
      await expect(
        core.getGcJobDetails({ gc_job_urn: gcJobUrn(legacyId) }),
      ).resolves.toMatchObject({
        gc_job: { urn: legacyUrn, properties: { job_id: legacyId } },
      });
      const executed = await core.executeGcJob({ job_id: 'a b', author: 'alice' });
      expect(executed.urn).toBe('urn:sg:gc-job:a b');
      const history = await core.getGcJobExecutions({ gc_job_urn: gcJobUrn('a b') });
      expect(history?.execution_version).toBe(1);
      expect(history?.gc_job.urn).toBe('urn:sg:gc-job:a b');
      await expect(
        core.executeGcJob({ job_id: legacyId, author: 'alice' }),
      ).resolves.toMatchObject({
        urn: legacyUrn,
        properties: { job_id: legacyId, executed_by: 'alice' },
      });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('rejects lone-surrogate GC job ids cleanly instead of throwing URIError', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-surrogate-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-surrogate',
        root_kind: 'release',
      });
      await expect(
        core.createGcJob({
          job_id: 'bad\ud800id',
          author: 'alice',
          retention_root_urns: [root.value.urn],
        }),
      ).rejects.toMatchObject({ code: 'GC_JOB_CREATE_CONFLICT' });
      await expect(
        core.executeGcJob({ job_id: 'bad\ud800id', author: 'alice' }),
      ).rejects.toMatchObject({ code: 'GC_JOB_NOT_FOUND' });
      await expect(
        core.replanGcJob({ job_id: 'bad\ud800id', author: 'alice', expected_version: 0 }),
      ).rejects.toMatchObject({ code: 'GC_JOB_NOT_FOUND' });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('accepts legacy localeCompare-sorted execution root summaries', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-legacy-order-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const rootA = await core.createRetentionRoot({
        root_id: 'root-a',
        root_kind: 'release',
      });
      const rootB = await core.createRetentionRoot({
        root_id: 'root-B',
        root_kind: 'release',
      });
      const jobId = 'legacy-order-gc';
      const jobUrn = gcJobUrn(jobId);
      const executionUrn = gcJobExecutionUrn(jobId, 1);
      const recordedAt = '2026-12-01T00:00:00.000Z';
      const legacySummaries = [
        {
          retention_root_urn: rootA.value.urn,
          candidate_blob_count: 0,
          protected_blob_count: 0,
          blocker_count: 0,
        },
        {
          retention_root_urn: rootB.value.urn,
          candidate_blob_count: 0,
          protected_blob_count: 0,
          blocker_count: 0,
        },
      ];
      // a0ad169 sorted with localeCompare (root-a before root-B), which is
      // not UTF-16 code-unit order.
      expect(legacySummaries[0]!.retention_root_urn.localeCompare(legacySummaries[1]!.retention_root_urn)).toBeLessThan(0);
      expect(legacySummaries[0]!.retention_root_urn < legacySummaries[1]!.retention_root_urn).toBe(false);
      await graph.upsertNode({
        urn: jobUrn,
        entity_type: 'GC_JOB',
        properties: {
          job_id: jobId,
          author: 'alice',
          status: 'completed',
          executed_by: 'alice',
          executed_at: recordedAt,
          execution_mode: 'plan_only',
          analyzed_root_count: 2,
          candidate_blob_count: 0,
          protected_blob_count: 0,
          blocker_count: 0,
          execution_version: 1,
          execution_count: 1,
          latest_execution_urn: executionUrn,
        },
      });
      await graph.upsertNode({
        urn: executionUrn,
        entity_type: 'GC_JOB_EXECUTION',
        properties: {
          job_id: jobId,
          job_urn: jobUrn,
          execution_version: 1,
          operation: 'execute',
          execution_mode: 'plan_only',
          author: 'alice',
          recorded_at: recordedAt,
          analyzed_root_count: 2,
          candidate_blob_count: 0,
          protected_blob_count: 0,
          blocker_count: 0,
          root_summaries: legacySummaries,
        },
      });
      const history = await core.getGcJobExecutions({ gc_job_urn: jobUrn });
      expect(history?.execution_version).toBe(1);
      expect(history?.executions).toHaveLength(1);
      const replanned = await core.replanGcJob({
        job_id: jobId,
        author: 'bob',
        expected_version: 1,
      });
      expect(replanned.changed).toBe(true);
      expect(replanned.execution_version).toBe(2);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });


  it('previews, executes, replays, and records guarded physical GC reclamation', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-reclaim-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas, additional_reclamation_graphs: [] }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-reclaim',
        root_kind: 'release',
      });
      const bytes = Buffer.from('orphan blob eligible for reclamation', 'utf8');
      const blob = await cas.put({ bytes, media_type: 'text/plain' });
      const blobUrn = artifactBlobUrn(blob.sha256);
      await graph.upsertNode({
        urn: blobUrn,
        entity_type: 'ARTIFACT_BLOB',
        properties: { sha256: blob.sha256, size_bytes: blob.size_bytes },
      });
      await core.createGcJob({
        job_id: 'reclaim-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: 'reclaim-gc', author: 'alice' });

      const preview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('reclaim-gc'),
      });
      expect(preview).toMatchObject({
        execution_version: 1,
        reclamation_version: 0,
        reclaimable: true,
        candidate_count: 1,
        candidate_bytes: blob.size_bytes,
        blockers: [],
        guard_blockers: [],
        grace_period_days: 0,
        grace_period_elapsed: true,
      });
      expect(preview?.candidate_blobs).toEqual([
        { urn: blobUrn, sha256: blob.sha256, size_bytes: blob.size_bytes },
      ]);
      expect(preview?.plan_digest).toMatch(/^[0-9a-f]{64}$/);

      const payload = {
        job_id: 'reclaim-gc',
        author: 'bob',
        expected_execution_version: 1,
        expected_plan_digest: preview!.plan_digest,
        confirm_job_id: 'reclaim-gc',
      };
      const reclaimed = await core.reclaimGcJob(payload);
      expect(reclaimed).toMatchObject({
        changed: true,
        reclamation_version: 1,
        value: {
          properties: {
            status: 'reclaimed',
            reclamation_version: 1,
            latest_reclamation_urn: gcJobReclamationUrn('reclaim-gc', 1),
            reclaimed_by: 'bob',
            last_reclamation_status: 'succeeded',
          },
        },
        reclamation_entry: {
          urn: gcJobReclamationUrn('reclaim-gc', 1),
          properties: {
            job_id: 'reclaim-gc',
            source_execution_version: 1,
            plan_digest: preview!.plan_digest,
            author: 'bob',
            status: 'succeeded',
            candidate_count: 1,
            deleted_count: 1,
            not_found_count: 0,
            failed_count: 0,
            reclaimed_bytes: blob.size_bytes,
          },
        },
      });
      expect(await cas.getBySha256(blob.sha256)).toBeNull();
      expect((await graph.getNode(blobUrn))?.properties).toMatchObject({
        sha256: blob.sha256,
        reclaimed_by: 'bob',
        reclamation_urn: gcJobReclamationUrn('reclaim-gc', 1),
      });

      const replay = await core.reclaimGcJob(payload);
      expect(replay.changed).toBe(false);
      expect(replay.reclamation_version).toBe(1);
      expect(replay.reclamation_entry.urn).toBe(gcJobReclamationUrn('reclaim-gc', 1));
      await expect(
        core.getGcJobReclamations({ gc_job_urn: gcJobUrn('reclaim-gc') }),
      ).resolves.toMatchObject({
        reclamation_version: 1,
        reclamations: [{ urn: gcJobReclamationUrn('reclaim-gc', 1) }],
      });
      await expect(
        core.getGcJobExecutions({ gc_job_urn: gcJobUrn('reclaim-gc') }),
      ).resolves.toMatchObject({ execution_version: 1 });
      await expect(
        core.executeGcJob({ job_id: 'reclaim-gc', author: 'alice' }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAIMED_CONFLICT' });
      await expect(
        core.replanGcJob({ job_id: 'reclaim-gc', author: 'bob', expected_version: 1 }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAIMED_CONFLICT' });
      const after = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('reclaim-gc'),
      });
      expect(after).toMatchObject({ reclaimable: false, candidate_count: 0 });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('blocks reclamation on grace periods, plan blockers, guard references, and WORM locks', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-reclaim-blocked-'));
    try {
      const graph = new InMemoryGraphStore();
      const baseCas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({
        graph,
        cas: baseCas,
        additional_reclamation_graphs: [],
      }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-reclaim-blocked',
        root_kind: 'release',
      });
      const blob = await baseCas.put({ bytes: Buffer.from('grace blob', 'utf8') });
      const blobUrn = artifactBlobUrn(blob.sha256);
      await graph.upsertNode({
        urn: blobUrn,
        entity_type: 'ARTIFACT_BLOB',
        properties: { sha256: blob.sha256, size_bytes: blob.size_bytes },
      });
      await core.createGcJob({
        job_id: 'grace-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
        grace_period_days: 1,
      });
      await core.executeGcJob({ job_id: 'grace-gc', author: 'alice' });
      const gracePreview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('grace-gc'),
      });
      expect(gracePreview).toMatchObject({
        grace_period_days: 1,
        grace_period_elapsed: false,
        reclaimable: false,
      });
      await expect(
        core.reclaimGcJob({
          job_id: 'grace-gc',
          author: 'bob',
          expected_execution_version: 1,
          expected_plan_digest: gracePreview!.plan_digest,
          confirm_job_id: 'grace-gc',
        }),
      ).rejects.toMatchObject({ code: 'GC_RECLAMATION_BLOCKED' });
      expect((await baseCas.getBySha256(blob.sha256))?.digest_verified).toBe(true);

      // Age the completed timestamp to prove grace elapses.
      const oldTimestamp = '2020-01-01T00:00:00.000Z';
      const job = await graph.getNode(gcJobUrn('grace-gc'));
      const execution = await graph.getNode(gcJobExecutionUrn('grace-gc', 1));
      if (!job || !execution) throw new Error('expected grace job state');
      await graph.upsertNode({
        ...job,
        properties: { ...job.properties, executed_at: oldTimestamp },
      });
      await graph.upsertNode({
        ...execution,
        properties: { ...execution.properties, recorded_at: oldTimestamp },
      });
      const agedPreview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('grace-gc'),
      });
      expect(agedPreview).toMatchObject({ reclaimable: true, grace_period_elapsed: true });
      const agedReclaim = await core.reclaimGcJob({
        job_id: 'grace-gc',
        author: 'bob',
        expected_execution_version: 1,
        expected_plan_digest: agedPreview!.plan_digest,
        confirm_job_id: 'grace-gc',
      });
      expect(agedReclaim.value.properties['status']).toBe('reclaimed');
      expect(await baseCas.getBySha256(blob.sha256)).toBeNull();

      // Plan blocker: a REF points at a protected commit.
      const commit = await core.createCommit({
        commit_id: 'c-blocked',
        author: 'alice',
        message: 'protected commit',
      });
      const blockerRoot = await core.createRetentionRoot({
        root_id: 'root-blocker',
        root_kind: 'release',
        commit_urns: [commit.value.urn],
      });
      await core.createRef({
        ref_name: 'main',
        commit_urn: commit.value.urn,
        author: 'alice',
      });
      const blockerBlob = await baseCas.put({ bytes: Buffer.from('blocker blob', 'utf8') });
      await graph.upsertNode({
        urn: artifactBlobUrn(blockerBlob.sha256),
        entity_type: 'ARTIFACT_BLOB',
        properties: { sha256: blockerBlob.sha256, size_bytes: blockerBlob.size_bytes },
      });
      await core.createGcJob({
        job_id: 'blocked-plan-gc',
        author: 'alice',
        retention_root_urns: [blockerRoot.value.urn],
      });
      await core.executeGcJob({ job_id: 'blocked-plan-gc', author: 'alice' });
      const blockedPreview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('blocked-plan-gc'),
      });
      expect(blockedPreview?.blockers.length).toBeGreaterThan(0);
      expect(blockedPreview?.reclaimable).toBe(false);
      await expect(
        core.reclaimGcJob({
          job_id: 'blocked-plan-gc',
          author: 'bob',
          expected_execution_version: 1,
          expected_plan_digest: blockedPreview!.plan_digest,
          confirm_job_id: 'blocked-plan-gc',
        }),
      ).rejects.toMatchObject({ code: 'GC_RECLAMATION_BLOCKED' });
      expect((await baseCas.getBySha256(blockerBlob.sha256))?.digest_verified).toBe(true);

      // Guard reference: a manifest contains the candidate blob.
      const guardRoot = await core.createRetentionRoot({
        root_id: 'root-guard-ref',
        root_kind: 'release',
      });
      const manifest = await core.createArtifactManifest({
        manifest_id: 'manifest-guard-ref',
        author: 'alice',
        artifact_blobs: [{ content: 'manifest-referenced blob', encoding: 'utf8' }],
      });
      const manifestDetails = await core.getArtifactManifestDetails({
        manifest_urn: manifest.value.urn,
      });
      const manifestSha = String(manifestDetails?.blobs[0]?.properties['sha256']);
      await core.createGcJob({
        job_id: 'guard-ref-gc',
        author: 'alice',
        retention_root_urns: [guardRoot.value.urn],
      });
      await core.executeGcJob({ job_id: 'guard-ref-gc', author: 'alice' });
      const guardPreview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('guard-ref-gc'),
      });
      expect(guardPreview?.guard_blockers).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ sha256: manifestSha, code: 'REFERENCED' }),
        ]),
      );
      await expect(
        core.reclaimGcJob({
          job_id: 'guard-ref-gc',
          author: 'bob',
          expected_execution_version: 1,
          expected_plan_digest: guardPreview!.plan_digest,
          confirm_job_id: 'guard-ref-gc',
        }),
      ).rejects.toMatchObject({ code: 'GC_RECLAMATION_BLOCKED' });
      expect((await baseCas.getBySha256(manifestSha))?.digest_verified).toBe(true);

      // WORM lock refusal on the time-aware CAS.
      const wormGraph = new InMemoryGraphStore();
      const fsCas = new FsCasArtifactStore(path.join(tmp, 'worm-objects'));
      let deleteCalls = 0;
      const wormCas: ArtifactStore = {
        put: fsCas.put.bind(fsCas),
        getBySha256: fsCas.getBySha256.bind(fsCas),
        getRetention: async () => ({ mode: 'COMPLIANCE' }),
        deleteBySha256: async (sha256) => {
          deleteCalls += 1;
          return await fsCas.deleteBySha256!(sha256);
        },
      };
      const wormCore = buildTimeAwareCore({
        graph: wormGraph,
        cas: wormCas,
        additional_reclamation_graphs: [],
      }).service;
      const wormRoot = await wormCore.createRetentionRoot({
        root_id: 'root-worm',
        root_kind: 'release',
      });
      const wormBlob = await wormCas.put({ bytes: Buffer.from('worm blob', 'utf8') });
      await wormGraph.upsertNode({
        urn: artifactBlobUrn(wormBlob.sha256),
        entity_type: 'ARTIFACT_BLOB',
        properties: { sha256: wormBlob.sha256, size_bytes: wormBlob.size_bytes },
      });
      await wormCore.createGcJob({
        job_id: 'worm-gc',
        author: 'alice',
        retention_root_urns: [wormRoot.value.urn],
      });
      await wormCore.executeGcJob({ job_id: 'worm-gc', author: 'alice' });
      const wormPreview = await wormCore.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('worm-gc'),
      });
      expect(wormPreview?.guard_blockers).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ sha256: wormBlob.sha256, code: 'WORM_RETENTION_ACTIVE' }),
        ]),
      );
      await expect(
        wormCore.reclaimGcJob({
          job_id: 'worm-gc',
          author: 'bob',
          expected_execution_version: 1,
          expected_plan_digest: wormPreview!.plan_digest,
          confirm_job_id: 'worm-gc',
        }),
      ).rejects.toMatchObject({ code: 'GC_RECLAMATION_BLOCKED' });
      expect(deleteCalls).toBe(0);
      expect((await wormCas.getBySha256(wormBlob.sha256))?.digest_verified).toBe(true);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('rejects stale reclamation plans, records partial failures for retry, handles missing objects, and serializes concurrent replan/reclaim', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-reclaim-retry-'));
    try {
      const graph = new InMemoryGraphStore();
      const baseCas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      let failingSha: string | null = null;
      const cas: ArtifactStore = {
        put: baseCas.put.bind(baseCas),
        getBySha256: baseCas.getBySha256.bind(baseCas),
        deleteBySha256: async (sha256) => {
          if (sha256 === failingSha) {
            return {
              status: 'locked',
              sha256,
              reason: 'legal_hold',
              retention: { mode: null, legal_hold: true },
            };
          }
          return await baseCas.deleteBySha256!(sha256);
        },
      };
      const core = buildTimeAwareCore({ graph, cas, additional_reclamation_graphs: [] }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-retry',
        root_kind: 'release',
      });
      const blobA = await cas.put({ bytes: Buffer.from('retry blob A', 'utf8') });
      const blobB = await cas.put({ bytes: Buffer.from('retry blob B', 'utf8') });
      for (const blob of [blobA, blobB]) {
        await graph.upsertNode({
          urn: artifactBlobUrn(blob.sha256),
          entity_type: 'ARTIFACT_BLOB',
          properties: { sha256: blob.sha256, size_bytes: blob.size_bytes },
        });
      }
      await core.createGcJob({
        job_id: 'retry-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: 'retry-gc', author: 'alice' });
      const initialPreview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('retry-gc'),
      });
      expect(initialPreview).toMatchObject({ reclaimable: true, candidate_count: 2 });
      const lateBlob = await cas.put({ bytes: Buffer.from('late candidate', 'utf8') });
      await graph.upsertNode({
        urn: artifactBlobUrn(lateBlob.sha256),
        entity_type: 'ARTIFACT_BLOB',
        properties: { sha256: lateBlob.sha256, size_bytes: lateBlob.size_bytes },
      });
      await expect(
        core.reclaimGcJob({
          job_id: 'retry-gc',
          author: 'bob',
          expected_execution_version: 1,
          expected_plan_digest: initialPreview!.plan_digest,
          confirm_job_id: 'retry-gc',
        }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });
      expect((await cas.getBySha256(blobA.sha256))?.digest_verified).toBe(true);
      expect((await cas.getBySha256(blobB.sha256))?.digest_verified).toBe(true);
      expect((await cas.getBySha256(lateBlob.sha256))?.digest_verified).toBe(true);

      const freshPreview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('retry-gc'),
      });
      expect(freshPreview?.candidate_count).toBe(3);
      expect(freshPreview?.plan_digest).not.toBe(initialPreview!.plan_digest);
      failingSha = blobB.sha256;
      const partial = await core.reclaimGcJob({
        job_id: 'retry-gc',
        author: 'bob',
        expected_execution_version: 1,
        expected_plan_digest: freshPreview!.plan_digest,
        confirm_job_id: 'retry-gc',
      });
      expect(partial).toMatchObject({
        changed: true,
        reclamation_version: 1,
        value: {
          properties: {
            status: 'completed',
            reclamation_version: 1,
            latest_reclamation_urn: gcJobReclamationUrn('retry-gc', 1),
            last_reclamation_status: 'partial',
          },
        },
        reclamation_entry: {
          properties: {
            status: 'partial',
            candidate_count: 3,
            deleted_count: 2,
            not_found_count: 0,
            failed_count: 1,
          },
        },
      });
      expect(await cas.getBySha256(blobA.sha256)).toBeNull();
      expect(await cas.getBySha256(lateBlob.sha256)).toBeNull();
      expect((await cas.getBySha256(blobB.sha256))?.digest_verified).toBe(true);

      const recordV1 = await graph.getNode(gcJobReclamationUrn('retry-gc', 1));
      if (!recordV1) throw new Error('expected partial reclamation record');
      await graph.upsertNode({
        ...recordV1,
        properties: { ...recordV1.properties, deleted_count: 999 },
      });
      await expect(
        core.getGcJobReclamations({ gc_job_urn: gcJobUrn('retry-gc') }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });
      await expect(
        core.getGcJobReclamationPreview({ gc_job_urn: gcJobUrn('retry-gc') }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });
      await expect(
        core.reclaimGcJob({
          job_id: 'retry-gc',
          author: 'bob',
          expected_execution_version: 1,
          expected_plan_digest: freshPreview!.plan_digest,
          confirm_job_id: 'retry-gc',
        }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });
      await graph.upsertNode(recordV1);

      const retryPreview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('retry-gc'),
      });
      expect(retryPreview).toMatchObject({
        reclamation_version: 1,
        reclaimable: true,
        candidate_count: 1,
      });
      expect(retryPreview?.candidate_blobs[0]?.sha256).toBe(blobB.sha256);
      failingSha = null;
      const retried = await core.reclaimGcJob({
        job_id: 'retry-gc',
        author: 'bob',
        expected_execution_version: 1,
        expected_plan_digest: retryPreview!.plan_digest,
        confirm_job_id: 'retry-gc',
      });
      expect(retried).toMatchObject({
        changed: true,
        reclamation_version: 2,
        value: {
          properties: {
            status: 'reclaimed',
            reclamation_version: 2,
            latest_reclamation_urn: gcJobReclamationUrn('retry-gc', 2),
            last_reclamation_status: 'succeeded',
          },
        },
        reclamation_entry: {
          properties: {
            status: 'succeeded',
            candidate_count: 1,
            deleted_count: 1,
            failed_count: 0,
          },
        },
      });
      expect(await cas.getBySha256(blobB.sha256)).toBeNull();
      const history = await core.getGcJobReclamations({ gc_job_urn: gcJobUrn('retry-gc') });
      expect(history?.reclamations.map((entry) => entry.properties['reclamation_version'])).toEqual([
        1, 2,
      ]);

      // Missing object before reclaim: accounted as not_found and still terminal.
      await core.createGcJob({
        job_id: 'missing-object-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: 'missing-object-gc', author: 'alice' });
      const missingBlob = await cas.put({ bytes: Buffer.from('missing blob', 'utf8') });
      await graph.upsertNode({
        urn: artifactBlobUrn(missingBlob.sha256),
        entity_type: 'ARTIFACT_BLOB',
        properties: { sha256: missingBlob.sha256, size_bytes: missingBlob.size_bytes },
      });
      await core.replanGcJob({
        job_id: 'missing-object-gc',
        author: 'alice',
        expected_version: 1,
      });
      await baseCas.deleteBySha256!(missingBlob.sha256);
      const missingPreview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('missing-object-gc'),
      });
      const missingReclaim = await core.reclaimGcJob({
        job_id: 'missing-object-gc',
        author: 'bob',
        expected_execution_version: 2,
        expected_plan_digest: missingPreview!.plan_digest,
        confirm_job_id: 'missing-object-gc',
      });
      expect(missingReclaim).toMatchObject({
        value: { properties: { status: 'reclaimed' } },
        reclamation_entry: {
          properties: {
            status: 'succeeded',
            deleted_count: 0,
            not_found_count: 1,
            failed_count: 0,
          },
        },
      });

      // Concurrent replan vs reclaim: exactly one transition wins.
      const raceBlob = await cas.put({ bytes: Buffer.from('race blob', 'utf8') });
      await graph.upsertNode({
        urn: artifactBlobUrn(raceBlob.sha256),
        entity_type: 'ARTIFACT_BLOB',
        properties: { sha256: raceBlob.sha256, size_bytes: raceBlob.size_bytes },
      });
      await core.createGcJob({
        job_id: 'race-reclaim-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: 'race-reclaim-gc', author: 'alice' });
      const racePreview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('race-reclaim-gc'),
      });
      const raceSettled = await Promise.allSettled([
        core.replanGcJob({
          job_id: 'race-reclaim-gc',
          author: 'carol',
          expected_version: 1,
        }),
        core.reclaimGcJob({
          job_id: 'race-reclaim-gc',
          author: 'bob',
          expected_execution_version: 1,
          expected_plan_digest: racePreview!.plan_digest,
          confirm_job_id: 'race-reclaim-gc',
        }),
      ]);
      expect(raceSettled.filter((entry) => entry.status === 'fulfilled')).toHaveLength(1);
      expect(raceSettled.filter((entry) => entry.status === 'rejected')).toHaveLength(1);

      // Confirmation mismatch rejects before touching state.
      await expect(
        core.reclaimGcJob({
          job_id: 'race-reclaim-gc',
          author: 'bob',
          expected_execution_version: 1,
          expected_plan_digest: racePreview!.plan_digest,
          confirm_job_id: 'wrong-job-id',
        }),
      ).rejects.toMatchObject({ code: 'GC_RECLAMATION_CONFIRMATION_REQUIRED' });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });


  it('recovers pending GC reclamation claims after record and finalization crashes', async () => {
    class CrashingReclamationGraphStore extends InMemoryGraphStore {
      failNextRecordInsert = false;
      failNextFinalizeCas = false;

      override async insertNodeIfAbsent(
        node: Parameters<InMemoryGraphStore['insertNodeIfAbsent']>[0],
      ) {
        if (this.failNextRecordInsert && node.entity_type === 'GC_JOB_RECLAMATION') {
          this.failNextRecordInsert = false;
          throw new Error('simulated crash before reclamation record');
        }
        return await super.insertNodeIfAbsent(node);
      }

      override async replaceNodeIfUnchanged(
        node: Parameters<InMemoryGraphStore['replaceNodeIfUnchanged']>[0],
        expected: Parameters<InMemoryGraphStore['replaceNodeIfUnchanged']>[1],
      ) {
        if (
          this.failNextFinalizeCas &&
          node.entity_type === 'GC_JOB' &&
          node.properties['status'] === 'reclaimed' &&
          expected.properties['status'] === 'reclaiming'
        ) {
          this.failNextFinalizeCas = false;
          throw new Error('simulated crash before reclamation job finalize');
        }
        return await super.replaceNodeIfUnchanged(node, expected);
      }
    }
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-reclaim-crash-'));
    try {
      const graph = new CrashingReclamationGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas, additional_reclamation_graphs: [] }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-reclaim-crash',
        root_kind: 'release',
      });
      const addOrphanBlob = async (content: string) => {
        const blob = await cas.put({ bytes: Buffer.from(content, 'utf8') });
        await graph.upsertNode({
          urn: artifactBlobUrn(blob.sha256),
          entity_type: 'ARTIFACT_BLOB',
          properties: { sha256: blob.sha256, size_bytes: blob.size_bytes },
        });
        return blob;
      };

      // Crash after deletion/tombstoning but before record allocation.
      const blobA = await addOrphanBlob('crash before record');
      await core.createGcJob({
        job_id: 'crash-record-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: 'crash-record-gc', author: 'alice' });
      const previewA = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('crash-record-gc'),
      });
      const payloadA = {
        job_id: 'crash-record-gc',
        author: 'bob',
        expected_execution_version: 1,
        expected_plan_digest: previewA!.plan_digest,
        confirm_job_id: 'crash-record-gc',
      };
      graph.failNextRecordInsert = true;
      await expect(core.reclaimGcJob(payloadA)).rejects.toThrow(
        'simulated crash before reclamation record',
      );
      const pendingCrashJob = await graph.getNode(gcJobUrn('crash-record-gc'));
      expect(pendingCrashJob?.properties).toMatchObject({ status: 'reclaiming' });
      expect(await cas.getBySha256(blobA.sha256)).toBeNull();
      if (!pendingCrashJob) throw new Error('expected pending reclamation job');
      const pendingSnapshot = pendingCrashJob.properties['pending_reclamation'] as Record<
        string,
        unknown
      >;
      await graph.upsertNode({
        ...pendingCrashJob,
        properties: {
          ...pendingCrashJob.properties,
          pending_reclamation: {
            ...pendingSnapshot,
            reclamation_version: 7,
          },
        },
      });
      await expect(core.reclaimGcJob(payloadA)).rejects.toMatchObject({
        code: 'GC_JOB_RECLAMATION_CONFLICT',
      });
      await graph.upsertNode(pendingCrashJob);
      await expect(
        core.getGcJobExecutions({ gc_job_urn: gcJobUrn('crash-record-gc') }),
      ).resolves.toMatchObject({ execution_version: 1 });
      const pendingPreview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('crash-record-gc'),
      });
      expect(pendingPreview?.plan_digest).not.toBe(previewA!.plan_digest);
      expect(pendingPreview).toMatchObject({ reclaimable: false, candidate_count: 0 });
      await expect(
        core.reclaimGcJob({
          job_id: 'crash-record-gc',
          author: 'carol',
          expected_execution_version: 1,
          expected_plan_digest: '0'.repeat(64),
          confirm_job_id: 'crash-record-gc',
        }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });
      const recoveredA = await core.reclaimGcJob({
        job_id: 'crash-record-gc',
        author: 'carol',
        expected_execution_version: 1,
        expected_plan_digest: pendingPreview!.plan_digest,
        confirm_job_id: 'crash-record-gc',
      });
      expect(recoveredA).toMatchObject({
        changed: true,
        reclamation_version: 1,
        value: { properties: { status: 'reclaimed', reclaimed_by: 'bob' } },
        reclamation_entry: {
          properties: {
            status: 'succeeded',
            author: 'bob',
            candidate_count: 1,
            deleted_count: 0,
            not_found_count: 1,
            failed_count: 0,
          },
        },
      });
      const recoveredReplay = await core.reclaimGcJob(payloadA);
      expect(recoveredReplay).toMatchObject({ changed: false, reclamation_version: 1 });

      // Crash after the immutable record exists but before job finalization.
      const blobB = await addOrphanBlob('crash before finalize');
      await core.createGcJob({
        job_id: 'crash-finalize-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: 'crash-finalize-gc', author: 'alice' });
      const previewB = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('crash-finalize-gc'),
      });
      const payloadB = {
        job_id: 'crash-finalize-gc',
        author: 'bob',
        expected_execution_version: 1,
        expected_plan_digest: previewB!.plan_digest,
        confirm_job_id: 'crash-finalize-gc',
      };
      graph.failNextFinalizeCas = true;
      await expect(core.reclaimGcJob(payloadB)).rejects.toThrow(
        'simulated crash before reclamation job finalize',
      );
      expect((await graph.getNode(gcJobUrn('crash-finalize-gc')))?.properties).toMatchObject({
        status: 'reclaiming',
      });
      expect(await cas.getBySha256(blobB.sha256)).toBeNull();
      const recoveredB = await core.reclaimGcJob(payloadB);
      expect(recoveredB).toMatchObject({
        changed: true,
        reclamation_version: 1,
        value: { properties: { status: 'reclaimed' } },
        reclamation_entry: {
          properties: {
            status: 'succeeded',
            deleted_count: 1,
            failed_count: 0,
          },
        },
      });
      const historyB = await core.getGcJobReclamations({ gc_job_urn: gcJobUrn('crash-finalize-gc') });
      expect(historyB?.reclamations).toHaveLength(1);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('composes additional reclamation graphs when guarding candidate blobs', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-reclaim-graphs-'));
    try {
      const timeAwareGraph = new InMemoryGraphStore();
      const registryGraph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({
        graph: timeAwareGraph,
        cas,
        additional_reclamation_graphs: [registryGraph],
      }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-composed-reclaim',
        root_kind: 'release',
      });
      const blob = await cas.put({ bytes: Buffer.from('cross-graph referenced', 'utf8') });
      await timeAwareGraph.upsertNode({
        urn: artifactBlobUrn(blob.sha256),
        entity_type: 'ARTIFACT_BLOB',
        properties: { sha256: blob.sha256, size_bytes: blob.size_bytes },
      });
      await registryGraph.upsertNode({
        urn: `urn:sg:artifact:sha256:${blob.sha256}`,
        entity_type: 'ARTIFACT',
        properties: { sha256: blob.sha256 },
      });
      await core.createGcJob({
        job_id: 'composed-reclaim-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: 'composed-reclaim-gc', author: 'alice' });
      const preview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('composed-reclaim-gc'),
      });
      expect(preview?.guard_blockers).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ sha256: blob.sha256, code: 'REFERENCED' }),
        ]),
      );
      await expect(
        core.reclaimGcJob({
          job_id: 'composed-reclaim-gc',
          author: 'bob',
          expected_execution_version: 1,
          expected_plan_digest: preview!.plan_digest,
          confirm_job_id: 'composed-reclaim-gc',
        }),
      ).rejects.toMatchObject({ code: 'GC_RECLAMATION_BLOCKED' });
      expect((await cas.getBySha256(blob.sha256))?.digest_verified).toBe(true);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });


  it('fails closed on malformed core grace values, corrupted preview/execution state, and unconfigured graph composition', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-reclaim-state-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas, additional_reclamation_graphs: [] }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-reclaim-state',
        root_kind: 'release',
      });
      const blob = await cas.put({ bytes: Buffer.from('state validation blob', 'utf8') });
      await graph.upsertNode({
        urn: artifactBlobUrn(blob.sha256),
        entity_type: 'ARTIFACT_BLOB',
        properties: { sha256: blob.sha256, size_bytes: blob.size_bytes },
      });
      await expect(
        core.createGcJob({
          job_id: 'bad-grace-create',
          author: 'alice',
          retention_root_urns: [root.value.urn],
          grace_period_days: -1,
        }),
      ).rejects.toMatchObject({ code: 'GC_JOB_CREATE_CONFLICT' });

      await core.createGcJob({
        job_id: 'bad-grace-job',
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: 'bad-grace-job', author: 'alice' });
      const graceJob = await graph.getNode(gcJobUrn('bad-grace-job'));
      if (!graceJob) throw new Error('expected grace job');
      await graph.upsertNode({
        ...graceJob,
        properties: { ...graceJob.properties, grace_period_days: 'invalid' },
      });
      await expect(
        core.getGcJobReclamationPreview({ gc_job_urn: gcJobUrn('bad-grace-job') }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });
      await graph.upsertNode(graceJob);

      // Reclaimed status without a committed reclamation record is corrupt.
      const reclaimBasePreview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('bad-grace-job'),
      });
      expect(reclaimBasePreview?.reclaimable).toBe(true);
      await graph.upsertNode({
        ...graceJob,
        properties: {
          ...graceJob.properties,
          status: 'reclaimed',
          reclamation_version: 0,
        },
      });
      await expect(
        core.getGcJobReclamations({ gc_job_urn: gcJobUrn('bad-grace-job') }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });
      await graph.upsertNode(graceJob);

      // Corrupt execution chain fails preview closed.
      const execution = await graph.getNode(gcJobExecutionUrn('bad-grace-job', 1));
      if (!execution) throw new Error('expected execution');
      await graph.upsertNode({
        ...execution,
        properties: { ...execution.properties, author: 123 },
      });
      await expect(
        core.getGcJobReclamationPreview({ gc_job_urn: gcJobUrn('bad-grace-job') }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });
      await graph.upsertNode(execution);

      // Malformed candidate blob metadata fails preview closed.
      const blobNode = await graph.getNode(artifactBlobUrn(blob.sha256));
      if (!blobNode) throw new Error('expected candidate blob node');
      await graph.upsertNode({
        ...blobNode,
        properties: { ...blobNode.properties, sha256: 'not-a-digest' },
      });
      await expect(
        core.getGcJobReclamationPreview({ gc_job_urn: gcJobUrn('bad-grace-job') }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });
      await graph.upsertNode(blobNode);

      // Unconfigured composition blocks candidate reclamation.
      const unconfiguredGraph = new InMemoryGraphStore();
      const unconfiguredCas = new FsCasArtifactStore(path.join(tmp, 'unconfigured-objects'));
      const unconfiguredCore = buildTimeAwareCore({
        graph: unconfiguredGraph,
        cas: unconfiguredCas,
      }).service;
      const unconfiguredRoot = await unconfiguredCore.createRetentionRoot({
        root_id: 'root-unconfigured',
        root_kind: 'release',
      });
      const unconfiguredBlob = await unconfiguredCas.put({
        bytes: Buffer.from('unconfigured composition', 'utf8'),
      });
      await unconfiguredGraph.upsertNode({
        urn: artifactBlobUrn(unconfiguredBlob.sha256),
        entity_type: 'ARTIFACT_BLOB',
        properties: {
          sha256: unconfiguredBlob.sha256,
          size_bytes: unconfiguredBlob.size_bytes,
        },
      });
      await unconfiguredCore.createGcJob({
        job_id: 'unconfigured-gc',
        author: 'alice',
        retention_root_urns: [unconfiguredRoot.value.urn],
      });
      await unconfiguredCore.executeGcJob({
        job_id: 'unconfigured-gc',
        author: 'alice',
      });
      const unconfiguredPreview = await unconfiguredCore.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('unconfigured-gc'),
      });
      expect(unconfiguredPreview?.reclaimable).toBe(false);
      expect(unconfiguredPreview?.guard_blockers).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            sha256: unconfiguredBlob.sha256,
            code: 'GRAPH_COMPOSITION_UNCONFIGURED',
          }),
        ]),
      );
      await expect(
        unconfiguredCore.reclaimGcJob({
          job_id: 'unconfigured-gc',
          author: 'bob',
          expected_execution_version: 1,
          expected_plan_digest: unconfiguredPreview!.plan_digest,
          confirm_job_id: 'unconfigured-gc',
        }),
      ).rejects.toMatchObject({ code: 'GC_RECLAMATION_BLOCKED' });
      expect((await unconfiguredCas.getBySha256(unconfiguredBlob.sha256))?.digest_verified).toBe(
        true,
      );
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });


  it('enforces an optional two-person reclamation approval gate with immutable decisions', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-approval-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas, additional_reclamation_graphs: [] }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-approval',
        root_kind: 'release',
      });
      const blob = await cas.put({ bytes: Buffer.from('approval gated blob', 'utf8') });
      await graph.upsertNode({
        urn: artifactBlobUrn(blob.sha256),
        entity_type: 'ARTIFACT_BLOB',
        properties: { sha256: blob.sha256, size_bytes: blob.size_bytes },
      });
      await expect(
        core.createGcJob({
          job_id: 'bad-approval-flag',
          author: 'alice',
          retention_root_urns: [root.value.urn],
          reclamation_approval_required: 'yes' as unknown as boolean,
        }),
      ).rejects.toMatchObject({ code: 'GC_JOB_CREATE_CONFLICT' });
      await core.createGcJob({
        job_id: 'approval-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
        reclamation_approval_required: true,
      });
      await core.executeGcJob({ job_id: 'approval-gc', author: 'alice' });
      const jobUrn = gcJobUrn('approval-gc');
      const before = await core.getGcJobReclamationPreview({ gc_job_urn: jobUrn });
      expect(before).toMatchObject({
        execution_version: 1,
        reclaimable: true,
        approval_required: true,
        approval_satisfied: false,
        approval: null,
      });
      const planDigest = before!.plan_digest;
      await expect(
        core.reclaimGcJob({
          job_id: 'approval-gc',
          author: 'bob',
          expected_execution_version: 1,
          expected_plan_digest: planDigest,
          confirm_job_id: 'approval-gc',
        }),
      ).rejects.toMatchObject({ code: 'GC_RECLAMATION_APPROVAL_REQUIRED' });
      expect((await cas.getBySha256(blob.sha256))?.digest_verified).toBe(true);

      await expect(
        core.submitGcJobReclamationApproval({
          job_id: 'approval-gc',
          author: 'alice',
          decision: 'approved',
          expected_execution_version: 1,
          expected_plan_digest: planDigest,
        }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });
      await expect(
        core.submitGcJobReclamationApproval({
          job_id: 'approval-gc',
          author: 'bob',
          decision: 'approved',
          expected_execution_version: 2,
          expected_plan_digest: planDigest,
        }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });
      await expect(
        core.submitGcJobReclamationApproval({
          job_id: 'approval-gc',
          author: 'bob',
          decision: 'approved',
          expected_execution_version: 1,
          expected_plan_digest: '0'.repeat(64),
        }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });

      const approval = await core.submitGcJobReclamationApproval({
        job_id: 'approval-gc',
        author: 'bob',
        decision: 'approved',
        expected_execution_version: 1,
        expected_plan_digest: planDigest,
        note: 'change ticket 123',
      });
      expect(approval).toMatchObject({
        changed: true,
        approval_version: 1,
        approval_entry: {
          urn: gcJobReclamationApprovalUrn('approval-gc', 1),
          properties: {
            job_id: 'approval-gc',
            job_urn: jobUrn,
            approval_version: 1,
            execution_version: 1,
            plan_digest: planDigest,
            author: 'bob',
            decision: 'approved',
            note: 'change ticket 123',
          },
        },
        value: {
          properties: {
            status: 'completed',
            reclamation_approval_version: 1,
            latest_reclamation_approval_urn: gcJobReclamationApprovalUrn('approval-gc', 1),
          },
        },
      });
      const replay = await core.submitGcJobReclamationApproval({
        job_id: 'approval-gc',
        author: 'bob',
        decision: 'approved',
        expected_execution_version: 1,
        expected_plan_digest: planDigest,
        note: 'change ticket 123',
      });
      expect(replay.changed).toBe(false);
      expect(replay.approval_version).toBe(1);
      expect(replay.approval_entry.urn).toBe(gcJobReclamationApprovalUrn('approval-gc', 1));
      const approvedPreview = await core.getGcJobReclamationPreview({ gc_job_urn: jobUrn });
      expect(approvedPreview).toMatchObject({
        approval_required: true,
        approval_satisfied: true,
        approval: {
          approval_version: 1,
          execution_version: 1,
          plan_digest: planDigest,
          author: 'bob',
          decision: 'approved',
          note: 'change ticket 123',
        },
      });

      const rejected = await core.submitGcJobReclamationApproval({
        job_id: 'approval-gc',
        author: 'carol',
        decision: 'rejected',
        expected_execution_version: 1,
        expected_plan_digest: planDigest,
        note: 'hold for review',
      });
      expect(rejected).toMatchObject({ changed: true, approval_version: 2 });
      const rejectedPreview = await core.getGcJobReclamationPreview({ gc_job_urn: jobUrn });
      expect(rejectedPreview).toMatchObject({
        approval_required: true,
        approval_satisfied: false,
        approval: {
          approval_version: 2,
          author: 'carol',
          decision: 'rejected',
          note: 'hold for review',
        },
      });
      await expect(
        core.reclaimGcJob({
          job_id: 'approval-gc',
          author: 'alice',
          expected_execution_version: 1,
          expected_plan_digest: planDigest,
          confirm_job_id: 'approval-gc',
        }),
      ).rejects.toMatchObject({ code: 'GC_RECLAMATION_APPROVAL_REQUIRED' });

      const reapproved = await core.submitGcJobReclamationApproval({
        job_id: 'approval-gc',
        author: 'bob',
        decision: 'approved',
        expected_execution_version: 1,
        expected_plan_digest: planDigest,
      });
      expect(reapproved).toMatchObject({ changed: true, approval_version: 3 });
      await expect(
        core.reclaimGcJob({
          job_id: 'approval-gc',
          author: 'bob',
          expected_execution_version: 1,
          expected_plan_digest: planDigest,
          confirm_job_id: 'approval-gc',
        }),
      ).rejects.toMatchObject({ code: 'GC_RECLAMATION_APPROVAL_REQUIRED' });
      const reclaimed = await core.reclaimGcJob({
        job_id: 'approval-gc',
        author: 'alice',
        expected_execution_version: 1,
        expected_plan_digest: planDigest,
        confirm_job_id: 'approval-gc',
      });
      expect(reclaimed).toMatchObject({
        changed: true,
        value: { properties: { status: 'reclaimed' } },
      });
      expect(await cas.getBySha256(blob.sha256)).toBeNull();
      const history = await core.getGcJobReclamationApprovals({ gc_job_urn: jobUrn });
      expect(history?.approval_version).toBe(3);
      expect(history?.approvals.map((entry) => entry.urn)).toEqual([
        gcJobReclamationApprovalUrn('approval-gc', 1),
        gcJobReclamationApprovalUrn('approval-gc', 2),
        gcJobReclamationApprovalUrn('approval-gc', 3),
      ]);
      await expect(
        core.submitGcJobReclamationApproval({
          job_id: 'approval-gc',
          author: 'bob',
          decision: 'approved',
          expected_execution_version: 1,
          expected_plan_digest: planDigest,
        }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAIMED_CONFLICT' });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('keeps approval optional by default, blocks ineligible plan approvals, and invalidates stale approvals after replan', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-approval-stale-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas, additional_reclamation_graphs: [] }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-approval-edge',
        root_kind: 'release',
      });
      const blob = await cas.put({ bytes: Buffer.from('stale approval blob', 'utf8') });
      await graph.upsertNode({
        urn: artifactBlobUrn(blob.sha256),
        entity_type: 'ARTIFACT_BLOB',
        properties: { sha256: blob.sha256, size_bytes: blob.size_bytes },
      });
      await core.createGcJob({
        job_id: 'no-approval-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: 'no-approval-gc', author: 'alice' });
      const optionalPreview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('no-approval-gc'),
      });
      expect(optionalPreview).toMatchObject({
        approval_required: false,
        approval_satisfied: true,
        approval: null,
      });
      await expect(
        core.submitGcJobReclamationApproval({
          job_id: 'no-approval-gc',
          author: 'bob',
          decision: 'approved',
          expected_execution_version: 1,
          expected_plan_digest: optionalPreview!.plan_digest,
        }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });

      await core.createGcJob({
        job_id: 'grace-approval-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
        grace_period_days: 2,
        reclamation_approval_required: true,
      });
      await core.executeGcJob({ job_id: 'grace-approval-gc', author: 'alice' });
      const gracePreview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('grace-approval-gc'),
      });
      expect(gracePreview).toMatchObject({
        reclaimable: false,
        approval_required: true,
      });
      await expect(
        core.submitGcJobReclamationApproval({
          job_id: 'grace-approval-gc',
          author: 'bob',
          decision: 'approved',
          expected_execution_version: 1,
          expected_plan_digest: gracePreview!.plan_digest,
        }),
      ).rejects.toMatchObject({ code: 'GC_RECLAMATION_BLOCKED' });

      await core.createGcJob({
        job_id: 'stale-approval-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
        reclamation_approval_required: true,
      });
      await core.executeGcJob({ job_id: 'stale-approval-gc', author: 'alice' });
      const firstPreview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('stale-approval-gc'),
      });
      await core.submitGcJobReclamationApproval({
        job_id: 'stale-approval-gc',
        author: 'bob',
        decision: 'approved',
        expected_execution_version: 1,
        expected_plan_digest: firstPreview!.plan_digest,
      });
      const replanned = await core.replanGcJob({
        job_id: 'stale-approval-gc',
        author: 'alice',
        expected_version: 1,
      });
      expect(replanned.execution_version).toBe(2);
      const stalePreview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('stale-approval-gc'),
      });
      expect(stalePreview?.plan_digest).not.toBe(firstPreview!.plan_digest);
      expect(stalePreview).toMatchObject({
        execution_version: 2,
        approval_required: true,
        approval_satisfied: false,
        approval: { approval_version: 1, execution_version: 1, decision: 'approved' },
      });
      await expect(
        core.reclaimGcJob({
          job_id: 'stale-approval-gc',
          author: 'alice',
          expected_execution_version: 2,
          expected_plan_digest: stalePreview!.plan_digest,
          confirm_job_id: 'stale-approval-gc',
        }),
      ).rejects.toMatchObject({ code: 'GC_RECLAMATION_APPROVAL_REQUIRED' });
      await core.submitGcJobReclamationApproval({
        job_id: 'stale-approval-gc',
        author: 'carol',
        decision: 'approved',
        expected_execution_version: 2,
        expected_plan_digest: stalePreview!.plan_digest,
      });
      const freshPreview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('stale-approval-gc'),
      });
      expect(freshPreview?.approval_satisfied).toBe(true);
      await expect(
        core.reclaimGcJob({
          job_id: 'stale-approval-gc',
          author: 'carol',
          expected_execution_version: 2,
          expected_plan_digest: freshPreview!.plan_digest,
          confirm_job_id: 'stale-approval-gc',
        }),
      ).rejects.toMatchObject({ code: 'GC_RECLAMATION_APPROVAL_REQUIRED' });
      const reclaimed = await core.reclaimGcJob({
        job_id: 'stale-approval-gc',
        author: 'alice',
        expected_execution_version: 2,
        expected_plan_digest: freshPreview!.plan_digest,
        confirm_job_id: 'stale-approval-gc',
      });
      expect(reclaimed.value.properties['status']).toBe('reclaimed');
      await expect(
        core.getGcJobReclamationApprovals({ gc_job_urn: gcJobUrn('stale-approval-gc') }),
      ).resolves.toMatchObject({
        approval_version: 2,
        approvals: [
          { urn: gcJobReclamationApprovalUrn('stale-approval-gc', 1) },
          { urn: gcJobReclamationApprovalUrn('stale-approval-gc', 2) },
        ],
      });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('recovers crashed approval claims, strips pending state from reads, and fails closed on corrupted approvals', async () => {
    class CrashingApprovalGraphStore extends InMemoryGraphStore {
      failNextApprovalInsert = false;
      failNextApprovalFinalize = false;

      override async insertNodeIfAbsent(
        node: Parameters<InMemoryGraphStore['insertNodeIfAbsent']>[0],
      ) {
        if (
          this.failNextApprovalInsert &&
          node.entity_type === 'GC_JOB_RECLAMATION_APPROVAL'
        ) {
          this.failNextApprovalInsert = false;
          throw new Error('simulated crash before approval record');
        }
        return await super.insertNodeIfAbsent(node);
      }

      override async replaceNodeIfUnchanged(
        node: Parameters<InMemoryGraphStore['replaceNodeIfUnchanged']>[0],
        expected: Parameters<InMemoryGraphStore['replaceNodeIfUnchanged']>[1],
      ) {
        if (
          this.failNextApprovalFinalize &&
          node.entity_type === 'GC_JOB' &&
          node.properties['reclamation_approval_version'] !== undefined &&
          expected.properties['pending_reclamation_approval'] !== undefined &&
          node.properties['pending_reclamation_approval'] === undefined
        ) {
          this.failNextApprovalFinalize = false;
          throw new Error('simulated crash before approval finalize');
        }
        return await super.replaceNodeIfUnchanged(node, expected);
      }
    }
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-approval-crash-'));
    try {
      const graph = new CrashingApprovalGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas, additional_reclamation_graphs: [] }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-approval-crash',
        root_kind: 'release',
      });
      const addBlob = async (content: string) => {
        const blob = await cas.put({ bytes: Buffer.from(content, 'utf8') });
        await graph.upsertNode({
          urn: artifactBlobUrn(blob.sha256),
          entity_type: 'ARTIFACT_BLOB',
          properties: { sha256: blob.sha256, size_bytes: blob.size_bytes },
        });
        return blob;
      };
      const blobA = await addBlob('approval crash A');
      await core.createGcJob({
        job_id: 'approval-crash-a',
        author: 'alice',
        retention_root_urns: [root.value.urn],
        reclamation_approval_required: true,
      });
      await core.executeGcJob({ job_id: 'approval-crash-a', author: 'alice' });
      const previewA = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('approval-crash-a'),
      });
      const payloadA = {
        job_id: 'approval-crash-a',
        author: 'bob',
        decision: 'approved' as const,
        expected_execution_version: 1,
        expected_plan_digest: previewA!.plan_digest,
      };
      graph.failNextApprovalInsert = true;
      await expect(core.submitGcJobReclamationApproval(payloadA)).rejects.toThrow(
        'simulated crash before approval record',
      );
      const pendingJobA = await graph.getNode(gcJobUrn('approval-crash-a'));
      expect(pendingJobA?.properties['pending_reclamation_approval']).toBeDefined();
      const jobReadA = await core.getGcJob({ gc_job_urn: gcJobUrn('approval-crash-a') });
      expect(jobReadA?.properties['pending_reclamation_approval']).toBeUndefined();
      const jobsList = await core.listGcJobs();
      expect(
        jobsList.gc_jobs.find((entry) => entry.urn === gcJobUrn('approval-crash-a'))?.properties[
          'pending_reclamation_approval'
        ],
      ).toBeUndefined();
      await expect(
        core.getGcJobReclamationPreview({ gc_job_urn: gcJobUrn('approval-crash-a') }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });
      await expect(
        core.submitGcJobReclamationApproval({ ...payloadA, author: 'carol' }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });
      if (!pendingJobA) throw new Error('expected pending approval job');
      const pendingSnapshotA = pendingJobA.properties['pending_reclamation_approval'] as Record<
        string,
        unknown
      >;
      await graph.upsertNode({
        ...pendingJobA,
        properties: {
          ...pendingJobA.properties,
          pending_reclamation_approval: { ...pendingSnapshotA, approval_version: 7 },
        },
      });
      await expect(core.submitGcJobReclamationApproval(payloadA)).rejects.toMatchObject({
        code: 'GC_JOB_RECLAMATION_CONFLICT',
      });
      await graph.upsertNode(pendingJobA);
      const recoveredA = await core.submitGcJobReclamationApproval(payloadA);
      expect(recoveredA).toMatchObject({
        changed: true,
        approval_version: 1,
        approval_entry: { urn: gcJobReclamationApprovalUrn('approval-crash-a', 1) },
      });
      expect((await graph.getNode(gcJobUrn('approval-crash-a')))?.properties).toMatchObject({
        reclamation_approval_version: 1,
      });
      expect(
        (await graph.getNode(gcJobUrn('approval-crash-a')))?.properties[
          'pending_reclamation_approval'
        ],
      ).toBeUndefined();

      const blobB = await addBlob('approval crash B');
      await core.createGcJob({
        job_id: 'approval-crash-b',
        author: 'alice',
        retention_root_urns: [root.value.urn],
        reclamation_approval_required: true,
      });
      await core.executeGcJob({ job_id: 'approval-crash-b', author: 'alice' });
      const previewB = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('approval-crash-b'),
      });
      const payloadB = {
        job_id: 'approval-crash-b',
        author: 'carol',
        decision: 'rejected' as const,
        expected_execution_version: 1,
        expected_plan_digest: previewB!.plan_digest,
        note: 'not yet',
      };
      graph.failNextApprovalFinalize = true;
      await expect(core.submitGcJobReclamationApproval(payloadB)).rejects.toThrow(
        'simulated crash before approval finalize',
      );
      expect(
        (await graph.getNode(gcJobUrn('approval-crash-b')))?.properties[
          'pending_reclamation_approval'
        ],
      ).toBeDefined();
      const recoveredB = await core.submitGcJobReclamationApproval(payloadB);
      expect(recoveredB).toMatchObject({
        changed: true,
        approval_version: 1,
        approval_entry: { urn: gcJobReclamationApprovalUrn('approval-crash-b', 1) },
      });
      await expect(
        core.getGcJobReclamationApprovals({ gc_job_urn: gcJobUrn('approval-crash-b') }),
      ).resolves.toMatchObject({
        approval_version: 1,
        approvals: [{ urn: gcJobReclamationApprovalUrn('approval-crash-b', 1) }],
      });

      // Corrupt the approval record and pointer state; reads and writes fail closed.
      const recordB = await graph.getNode(gcJobReclamationApprovalUrn('approval-crash-b', 1));
      if (!recordB) throw new Error('expected approval record');
      await graph.upsertNode({
        ...recordB,
        properties: { ...recordB.properties, note: 42 },
      });
      await expect(
        core.getGcJobReclamationApprovals({ gc_job_urn: gcJobUrn('approval-crash-b') }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });
      await expect(
        core.getGcJobReclamationPreview({ gc_job_urn: gcJobUrn('approval-crash-b') }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });
      await graph.upsertNode(recordB);
      const jobB = await graph.getNode(gcJobUrn('approval-crash-b'));
      if (!jobB) throw new Error('expected approval job');
      await graph.upsertNode({
        ...jobB,
        properties: { ...jobB.properties, latest_reclamation_approval_urn: 'urn:wrong' },
      });
      await expect(
        core.getGcJobReclamationApprovals({ gc_job_urn: gcJobUrn('approval-crash-b') }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });
      await graph.upsertNode(jobB);

      // Concurrent approval submissions: exactly one claims the pending slot.
      const blobC = await addBlob('approval race C');
      await core.createGcJob({
        job_id: 'approval-race',
        author: 'alice',
        retention_root_urns: [root.value.urn],
        reclamation_approval_required: true,
      });
      await core.executeGcJob({ job_id: 'approval-race', author: 'alice' });
      const racePreview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('approval-race'),
      });
      const settled = await Promise.allSettled([
        core.submitGcJobReclamationApproval({
          job_id: 'approval-race',
          author: 'bob',
          decision: 'approved',
          expected_execution_version: 1,
          expected_plan_digest: racePreview!.plan_digest,
        }),
        core.submitGcJobReclamationApproval({
          job_id: 'approval-race',
          author: 'carol',
          decision: 'approved',
          expected_execution_version: 1,
          expected_plan_digest: racePreview!.plan_digest,
        }),
      ]);
      expect(settled.filter((entry) => entry.status === 'fulfilled')).toHaveLength(1);
      expect(settled.filter((entry) => entry.status === 'rejected')).toHaveLength(1);
      expect((await cas.getBySha256(blobA.sha256))?.digest_verified).toBe(true);
      expect((await cas.getBySha256(blobB.sha256))?.digest_verified).toBe(true);
      expect((await cas.getBySha256(blobC.sha256))?.digest_verified).toBe(true);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });


  it('serializes guarded reclamation deletion against concurrent core writes when a shared write gate is configured', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-gate-'));
    try {
      const graph = new InMemoryGraphStore();
      const fsCas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      let releaseDelete!: () => void;
      let markDeleteStarted!: () => void;
      const deleteStarted = new Promise<void>((resolve) => {
        markDeleteStarted = resolve;
      });
      const deleteGate = new Promise<void>((resolve) => {
        releaseDelete = resolve;
      });
      const delayedCas: ArtifactStore = {
        put: (input) => fsCas.put(input),
        getBySha256: (target) => fsCas.getBySha256(target),
        deleteBySha256: async (target) => {
          markDeleteStarted();
          await deleteGate;
          return await fsCas.deleteBySha256!(target);
        },
      };
      const gate = new GraphWriteGate();
      const core = buildTimeAwareCore({
        graph,
        cas: delayedCas,
        additional_reclamation_graphs: [],
        reclamation_write_gate: gate,
      }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-gate-reclaim',
        root_kind: 'release',
      });
      const blob = await fsCas.put({ bytes: Buffer.from('gate reclaim blob', 'utf8') });
      await graph.upsertNode({
        urn: artifactBlobUrn(blob.sha256),
        entity_type: 'ARTIFACT_BLOB',
        properties: { sha256: blob.sha256, size_bytes: blob.size_bytes },
      });
      await core.createGcJob({
        job_id: 'gate-reclaim-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
      });
      await core.executeGcJob({ job_id: 'gate-reclaim-gc', author: 'alice' });
      const preview = await core.getGcJobReclamationPreview({
        gc_job_urn: gcJobUrn('gate-reclaim-gc'),
      });
      const reclaim = core.reclaimGcJob({
        job_id: 'gate-reclaim-gc',
        author: 'bob',
        expected_execution_version: 1,
        expected_plan_digest: preview!.plan_digest,
        confirm_job_id: 'gate-reclaim-gc',
      });
      await deleteStarted;
      let manifestDone = false;
      const manifest = core
        .createArtifactManifest({
          manifest_id: 'manifest-during-gate',
          author: 'carol',
          artifact_blobs: [{ content: 'new content during reclamation', encoding: 'utf8' }],
        })
        .then((result) => {
          manifestDone = true;
          return result;
        });
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(manifestDone).toBe(false);
      await expect(graph.getNode('urn:sg:artifact-manifest:manifest-during-gate')).resolves.toBeNull();
      releaseDelete();
      await expect(reclaim).resolves.toMatchObject({
        value: { properties: { status: 'reclaimed' } },
      });
      await expect(manifest).resolves.toMatchObject({ created: true });
      expect(manifestDone).toBe(true);
      await expect(fsCas.getBySha256(blob.sha256)).resolves.toBeNull();
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });


  it('requires multiple distinct approvers for quorum jobs and resolves named approval policies', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-gc-quorum-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({
        graph,
        cas,
        additional_reclamation_graphs: [],
        reclamation_approval_policies: {
          'release-quorum': { quorum: 2, description: 'Two approvers for release reclamation' },
        },
      }).service;
      const root = await core.createRetentionRoot({
        root_id: 'root-quorum',
        root_kind: 'release',
      });
      const blob = await cas.put({ bytes: Buffer.from('quorum gated blob', 'utf8') });
      await graph.upsertNode({
        urn: artifactBlobUrn(blob.sha256),
        entity_type: 'ARTIFACT_BLOB',
        properties: { sha256: blob.sha256, size_bytes: blob.size_bytes },
      });
      await expect(
        core.createGcJob({
          job_id: 'unknown-policy-gc',
          author: 'alice',
          retention_root_urns: [root.value.urn],
          reclamation_approval_policy_id: 'missing-policy',
        }),
      ).rejects.toMatchObject({ code: 'GC_JOB_CREATE_CONFLICT' });
      await expect(
        core.createGcJob({
          job_id: 'combined-policy-gc',
          author: 'alice',
          retention_root_urns: [root.value.urn],
          reclamation_approval_policy_id: 'release-quorum',
          reclamation_approval_quorum: 2,
        }),
      ).rejects.toMatchObject({ code: 'GC_JOB_CREATE_CONFLICT' });
      await expect(
        core.createGcJob({
          job_id: 'quorum-without-required',
          author: 'alice',
          retention_root_urns: [root.value.urn],
          reclamation_approval_quorum: 2,
        }),
      ).rejects.toMatchObject({ code: 'GC_JOB_CREATE_CONFLICT' });
      await expect(
        core.createGcJob({
          job_id: 'bad-quorum-gc',
          author: 'alice',
          retention_root_urns: [root.value.urn],
          reclamation_approval_required: true,
          reclamation_approval_quorum: 11,
        }),
      ).rejects.toMatchObject({ code: 'GC_JOB_CREATE_CONFLICT' });
      await expect(
        core.createGcJob({
          job_id: 'bad-policy-gc',
          author: 'alice',
          retention_root_urns: [root.value.urn],
          reclamation_approval_policy_id: 'release-quorum',
          reclamation_approval_required: false,
        }),
      ).rejects.toMatchObject({ code: 'GC_JOB_CREATE_CONFLICT' });

      const created = await core.createGcJob({
        job_id: 'quorum-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
        reclamation_approval_policy_id: 'release-quorum',
      });
      expect(created.value.properties).toMatchObject({
        reclamation_approval_required: true,
        reclamation_approval_quorum: 2,
        reclamation_approval_policy_id: 'release-quorum',
      });
      const replay = await core.createGcJob({
        job_id: 'quorum-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
        reclamation_approval_policy_id: 'release-quorum',
      });
      expect(replay.created).toBe(false);
      await core.executeGcJob({ job_id: 'quorum-gc', author: 'alice' });
      const jobUrn = gcJobUrn('quorum-gc');
      const before = await core.getGcJobReclamationPreview({ gc_job_urn: jobUrn });
      expect(before).toMatchObject({
        approval_required: true,
        approval_mode: 'quorum',
        approval_quorum: 2,
        approval_approvers: [],
        approval_policy_id: 'release-quorum',
        approval_satisfied: false,
        approval: null,
      });
      const planDigest = before!.plan_digest;
      const approvalBase = {
        job_id: 'quorum-gc',
        decision: 'approved' as const,
        expected_execution_version: 1,
        expected_plan_digest: planDigest,
      };
      const bobApproval = await core.submitGcJobReclamationApproval({
        ...approvalBase,
        author: 'bob',
      });
      expect(bobApproval).toMatchObject({ changed: true, approval_version: 1 });
      const oneApproval = await core.getGcJobReclamationPreview({ gc_job_urn: jobUrn });
      expect(oneApproval).toMatchObject({
        approval_approvers: ['bob'],
        approval_satisfied: false,
      });
      await expect(
        core.reclaimGcJob({
          job_id: 'quorum-gc',
          author: 'dave',
          expected_execution_version: 1,
          expected_plan_digest: planDigest,
          confirm_job_id: 'quorum-gc',
        }),
      ).rejects.toMatchObject({ code: 'GC_RECLAMATION_APPROVAL_REQUIRED' });
      const carolApproval = await core.submitGcJobReclamationApproval({
        ...approvalBase,
        author: 'carol',
        note: 'second approval',
      });
      expect(carolApproval).toMatchObject({ changed: true, approval_version: 2 });
      const bobReplay = await core.submitGcJobReclamationApproval({
        ...approvalBase,
        author: 'bob',
      });
      expect(bobReplay).toMatchObject({
        changed: false,
        approval_version: 1,
        approval_entry: { urn: gcJobReclamationApprovalUrn('quorum-gc', 1) },
      });
      const satisfied = await core.getGcJobReclamationPreview({ gc_job_urn: jobUrn });
      expect(satisfied).toMatchObject({
        approval_mode: 'quorum',
        approval_quorum: 2,
        approval_approvers: ['bob', 'carol'],
        approval_satisfied: true,
        approval: {
          approval_version: 2,
          author: 'carol',
          decision: 'approved',
          note: 'second approval',
        },
      });
      const carolRejection = await core.submitGcJobReclamationApproval({
        ...approvalBase,
        author: 'carol',
        decision: 'rejected',
        note: 'revoked',
      });
      expect(carolRejection).toMatchObject({ changed: true, approval_version: 3 });
      const twoPersonAfterRejection = await core.getGcJobReclamationPreview({
        gc_job_urn: jobUrn,
      });
      expect(twoPersonAfterRejection).toMatchObject({
        approval_approvers: ['bob'],
        approval_satisfied: false,
        approval: { approval_version: 3, author: 'carol', decision: 'rejected' },
      });
      const carolReapproval = await core.submitGcJobReclamationApproval({
        ...approvalBase,
        author: 'carol',
      });
      expect(carolReapproval).toMatchObject({ changed: true, approval_version: 4 });
      const finalPreview = await core.getGcJobReclamationPreview({ gc_job_urn: jobUrn });
      expect(finalPreview).toMatchObject({
        approval_approvers: ['bob', 'carol'],
        approval_satisfied: true,
      });
      await expect(
        core.reclaimGcJob({
          job_id: 'quorum-gc',
          author: 'carol',
          expected_execution_version: 1,
          expected_plan_digest: planDigest,
          confirm_job_id: 'quorum-gc',
        }),
      ).rejects.toMatchObject({ code: 'GC_RECLAMATION_APPROVAL_REQUIRED' });
      await expect(
        core.reclaimGcJob({
          job_id: 'quorum-gc',
          author: 'bob',
          expected_execution_version: 1,
          expected_plan_digest: planDigest,
          confirm_job_id: 'quorum-gc',
        }),
      ).rejects.toMatchObject({ code: 'GC_RECLAMATION_APPROVAL_REQUIRED' });
      const reclaimed = await core.reclaimGcJob({
        job_id: 'quorum-gc',
        author: 'dave',
        expected_execution_version: 1,
        expected_plan_digest: planDigest,
        confirm_job_id: 'quorum-gc',
      });
      expect(reclaimed).toMatchObject({
        changed: true,
        value: { properties: { status: 'reclaimed' } },
      });
      await expect(cas.getBySha256(blob.sha256)).resolves.toBeNull();

      // Inline quorum snapshot + corrupted approval config fail closed.
      await core.createGcJob({
        job_id: 'inline-quorum-gc',
        author: 'alice',
        retention_root_urns: [root.value.urn],
        reclamation_approval_required: true,
        reclamation_approval_quorum: 3,
      });
      const inlineJob = await graph.getNode(gcJobUrn('inline-quorum-gc'));
      if (!inlineJob) throw new Error('expected inline quorum job');
      await expect(
        core.getGcJobReclamationPreview({ gc_job_urn: gcJobUrn('inline-quorum-gc') }),
      ).resolves.toMatchObject({
        approval_mode: 'quorum',
        approval_quorum: 3,
        approval_policy_id: null,
      });
      await graph.upsertNode({
        ...inlineJob,
        properties: { ...inlineJob.properties, reclamation_approval_quorum: 0 },
      });
      await expect(
        core.getGcJobReclamationPreview({ gc_job_urn: gcJobUrn('inline-quorum-gc') }),
      ).rejects.toMatchObject({ code: 'GC_JOB_RECLAMATION_CONFLICT' });
      await graph.upsertNode(inlineJob);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });


  it('hardens authoring creates with validation, referential integrity, and edge-aware idempotency', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-authoring-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;

      const manifest = await core.createArtifactManifest({
        manifest_id: 'manifest-1',
        author: 'alice',
        artifact_blobs: [{ content: 'hello authoring', encoding: 'utf8' }],
      });
      expect(manifest.created).toBe(true);
      expect(manifest.value.properties).toMatchObject({
        manifest_id: 'manifest-1',
        author: 'alice',
      });
      const manifestDetails = await core.getArtifactManifestDetails({
        manifest_urn: manifest.value.urn,
      });
      expect(manifestDetails?.blobs).toHaveLength(1);
      const blobUrn = manifestDetails!.blobs[0]!.urn;

      await expect(
        core.createArtifactManifest({
          manifest_id: 'manifest-1',
          author: 'alice',
          artifact_blobs: [{ content: 'hello authoring', encoding: 'utf8' }],
        }),
      ).resolves.toMatchObject({ created: false, value: { urn: manifest.value.urn } });
      await expect(
        core.createArtifactManifest({
          manifest_id: 'manifest-1',
          author: 'bob',
          artifact_blobs: [{ content: 'hello authoring', encoding: 'utf8' }],
        }),
      ).rejects.toMatchObject({ code: 'MANIFEST_CREATE_CONFLICT' });
      await expect(
        core.createArtifactManifest({
          manifest_id: 'manifest-1',
          author: 'alice',
          artifact_blobs: [{ content: 'different bytes', encoding: 'utf8' }],
        }),
      ).rejects.toMatchObject({ code: 'MANIFEST_CREATE_CONFLICT' });

      const binaryContent = Buffer.from([0, 1, 2, 255]);
      const binaryManifest = await core.createArtifactManifest({
        manifest_id: 'manifest-binary',
        author: 'alice',
        artifact_blobs: [
          {
            content: binaryContent.toString('base64'),
            encoding: 'base64',
            media_type: 'application/octet-stream',
            original_path: 'blob.bin',
          },
        ],
      });
      const binaryDetails = await core.getArtifactManifestDetails({
        manifest_urn: binaryManifest.value.urn,
      });
      expect(binaryDetails?.blobs[0]?.properties).toMatchObject({
        size_bytes: 4,
        media_type: 'application/octet-stream',
        original_path: 'blob.bin',
      });

      await expect(
        core.createCommit({
          commit_id: 'bad-temporal',
          author: 'alice',
          message: 'bad',
          transaction_time: 'not-a-date',
        }),
      ).rejects.toMatchObject({ code: 'TIME_AWARE_TEMPORAL_INVALID' });
      await expect(
        core.createCommit({
          commit_id: 'missing-parent',
          author: 'alice',
          message: 'bad',
          parent_commit_urns: ['urn:sg:commit:missing'],
        }),
      ).rejects.toMatchObject({ code: 'COMMIT_PARENT_NOT_FOUND' });
      await expect(
        core.createCommit({
          commit_id: 'missing-manifest',
          author: 'alice',
          message: 'bad',
          manifest_urns: ['urn:sg:artifact-manifest:missing'],
        }),
      ).rejects.toMatchObject({ code: 'COMMIT_MANIFEST_NOT_FOUND' });

      const c0 = await core.createCommit({
        commit_id: 'c0',
        author: 'alice',
        message: 'base',
        manifest_urns: [manifest.value.urn],
        transaction_time: '2026-03-01T00:00:00Z',
        valid_from: '2026-03-01T00:00:00Z',
      });
      expect(c0.created).toBe(true);
      await expect(
        core.createCommit({
          commit_id: 'c0',
          author: 'alice',
          message: 'base',
          manifest_urns: [manifest.value.urn],
          transaction_time: '2026-03-01T00:00:00Z',
          valid_from: '2026-03-01T00:00:00Z',
        }),
      ).resolves.toMatchObject({ created: false });
      await expect(
        core.createCommit({
          commit_id: 'c0',
          author: 'alice',
          message: 'changed',
          manifest_urns: [manifest.value.urn],
          transaction_time: '2026-03-01T00:00:00Z',
          valid_from: '2026-03-01T00:00:00Z',
        }),
      ).rejects.toMatchObject({ code: 'COMMIT_CREATE_CONFLICT' });

      const c1 = await core.createCommit({
        commit_id: 'c1',
        author: 'alice',
        message: 'next',
        parent_commit_urns: [c0.value.urn],
        manifest_urns: [manifest.value.urn],
      });

      await expect(
        core.createRef({
          ref_name: 'missing-target',
          commit_urn: 'urn:sg:commit:missing',
          author: 'alice',
        }),
      ).rejects.toMatchObject({ code: 'REF_TARGET_COMMIT_NOT_FOUND' });
      const ref = await core.createRef({
        ref_name: 'main',
        commit_urn: c1.value.urn,
        author: 'alice',
      });
      expect(ref.created).toBe(true);
      await expect(
        core.createRef({ ref_name: 'main', commit_urn: c1.value.urn, author: 'alice' }),
      ).resolves.toMatchObject({ created: false });
      await expect(
        core.createRef({ ref_name: 'main', commit_urn: c0.value.urn, author: 'alice' }),
      ).rejects.toMatchObject({ code: 'REF_CREATE_CONFLICT' });

      await expect(
        core.createTag({
          tag_name: 'missing-target',
          commit_urn: 'urn:sg:commit:missing',
          author: 'alice',
        }),
      ).rejects.toMatchObject({ code: 'TAG_TARGET_COMMIT_NOT_FOUND' });
      await expect(
        core.createTag({
          tag_name: 'release-1',
          commit_urn: c1.value.urn,
          author: 'alice',
          immutable_reason: 'release',
        }),
      ).resolves.toMatchObject({ created: true });
      await expect(
        core.createTag({
          tag_name: 'release-1',
          commit_urn: c1.value.urn,
          author: 'alice',
          immutable_reason: 'release',
        }),
      ).resolves.toMatchObject({ created: false });
      await expect(
        core.createTag({
          tag_name: 'release-1',
          commit_urn: c1.value.urn,
          author: 'alice',
          immutable_reason: 'different',
        }),
      ).rejects.toMatchObject({ code: 'TAG_CREATE_CONFLICT' });

      await expect(
        core.createWorkspace({
          workspace_id: 'missing-base',
          base_commit_urn: 'urn:sg:commit:missing',
          owner: 'alice',
        }),
      ).rejects.toMatchObject({ code: 'WORKSPACE_BASE_COMMIT_NOT_FOUND' });
      await expect(
        core.createWorkspace({
          workspace_id: 'w1',
          base_commit_urn: c1.value.urn,
          owner: 'alice',
        }),
      ).resolves.toMatchObject({ created: true });
      await expect(
        core.createWorkspace({
          workspace_id: 'w1',
          base_commit_urn: c1.value.urn,
          owner: 'alice',
        }),
      ).resolves.toMatchObject({ created: false });
      await expect(
        core.createWorkspace({
          workspace_id: 'w1',
          base_commit_urn: c1.value.urn,
          owner: 'bob',
        }),
      ).rejects.toMatchObject({ code: 'WORKSPACE_CREATE_CONFLICT' });

      await expect(
        core.createRetentionRoot({
          root_id: 'root-missing-commit',
          root_kind: 'release',
          commit_urns: ['urn:sg:commit:missing'],
        }),
      ).rejects.toMatchObject({ code: 'RETENTION_ROOT_COMMIT_NOT_FOUND' });
      await expect(
        core.createRetentionRoot({
          root_id: 'root-missing-blob',
          root_kind: 'release',
          blob_urns: [artifactBlobUrn('f'.repeat(64))],
        }),
      ).rejects.toMatchObject({ code: 'RETENTION_ROOT_BLOB_NOT_FOUND' });
      await expect(
        core.createRetentionRoot({
          root_id: 'root-1',
          root_kind: 'release',
          commit_urns: [c0.value.urn, c1.value.urn],
          blob_urns: [blobUrn],
        }),
      ).resolves.toMatchObject({ created: true });
      await expect(
        core.createRetentionRoot({
          root_id: 'root-1',
          root_kind: 'release',
          commit_urns: [c1.value.urn, c0.value.urn],
          blob_urns: [blobUrn],
        }),
      ).resolves.toMatchObject({ created: false });
      await expect(
        core.createRetentionRoot({
          root_id: 'root-1',
          root_kind: 'release',
          commit_urns: [c0.value.urn],
          blob_urns: [blobUrn],
        }),
      ).rejects.toMatchObject({ code: 'RETENTION_ROOT_CREATE_CONFLICT' });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('expires workspaces only after expires_at and excludes explicit expired workspaces from GC blockers', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-workspace-expiry-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const c0 = await core.createCommit({ commit_id: 'c0', author: 'alice', message: 'base' });
      const ref = await core.createRef({
        ref_name: 'main',
        commit_urn: c0.value.urn,
        author: 'alice',
      });
      expect(ref.created).toBe(true);
      const root = await core.createRetentionRoot({
        root_id: 'root-expiry',
        root_kind: 'release',
        commit_urns: [c0.value.urn],
      });

      await expect(
        core.createWorkspace({
          workspace_id: 'bad-expiry',
          base_commit_urn: c0.value.urn,
          owner: 'alice',
          expires_at: 'not-a-date',
        }),
      ).rejects.toMatchObject({ code: 'WORKSPACE_EXPIRY_INVALID' });
      await expect(
        core.createDraftWorkspaceFromRef({
          workspace_id: 'bad-draft-expiry',
          ref_name: 'main',
          owner: 'alice',
          expires_at: 'not-a-date',
        }),
      ).rejects.toMatchObject({ code: 'WORKSPACE_EXPIRY_INVALID' });

      const future = await core.createWorkspace({
        workspace_id: 'future-expiry',
        base_commit_urn: c0.value.urn,
        owner: 'alice',
        expires_at: '2999-01-01T00:00:00Z',
      });
      const past = await core.createWorkspace({
        workspace_id: 'past-expiry',
        base_commit_urn: c0.value.urn,
        owner: 'alice',
        expires_at: '2000-01-01T00:00:00Z',
      });
      const noExpiry = await core.createWorkspace({
        workspace_id: 'no-expiry',
        base_commit_urn: c0.value.urn,
        owner: 'alice',
      });
      await expect(
        core.createWorkspace({
          workspace_id: 'past-expiry',
          base_commit_urn: c0.value.urn,
          owner: 'alice',
          expires_at: '2000-01-01T00:00:00Z',
        }),
      ).resolves.toMatchObject({ created: false });

      const activePlan = await core.previewGcPlan({
        retention_root_urn: root.value.urn,
      });
      expect(
        activePlan?.blockers
          .filter((blocker) => blocker.blocker_kind === 'WORKSPACE')
          .map((blocker) => blocker.blocker.urn),
      ).toEqual(
        expect.arrayContaining([future.value.urn, past.value.urn, noExpiry.value.urn]),
      );

      await expect(
        core.transitionWorkspace({
          workspace_id: 'future-expiry',
          status: 'expired',
          author: 'bob',
          expected_version: 1,
        }),
      ).rejects.toMatchObject({ code: 'WORKSPACE_EXPIRY_CONFLICT' });
      await expect(
        core.transitionWorkspace({
          workspace_id: 'no-expiry',
          status: 'expired',
          author: 'bob',
          expected_version: 1,
        }),
      ).rejects.toMatchObject({ code: 'WORKSPACE_EXPIRY_CONFLICT' });

      const malformedUrn = workspaceUrn('malformed-expiry');
      await graph.upsertNode({
        urn: malformedUrn,
        entity_type: 'WORKSPACE',
        properties: {
          workspace_id: 'malformed-expiry',
          owner: 'alice',
          status: 'active',
          pointer_version: 1,
          expires_at: 'not-a-date',
        },
      });
      await graph.upsertEdge({
        from_urn: malformedUrn,
        to_urn: c0.value.urn,
        predicate: 'sg:basedOnCommit',
        properties: {},
      });
      await expect(
        core.transitionWorkspace({
          workspace_id: 'malformed-expiry',
          status: 'expired',
          author: 'bob',
          expected_version: 1,
        }),
      ).rejects.toMatchObject({ code: 'WORKSPACE_EXPIRY_CONFLICT' });

      const expirePayload = {
        workspace_id: 'past-expiry',
        status: 'expired' as const,
        author: 'bob',
        expected_version: 1,
        transaction_time: '2026-03-10T00:00:00Z',
        valid_from: '2026-03-10T00:00:00Z',
      };
      const expired = await core.transitionWorkspace(expirePayload);
      expect(expired.changed).toBe(true);
      expect(expired.pointer_version).toBe(2);
      expect(expired.value.properties).toMatchObject({
        status: 'expired',
        pointer_version: 2,
        expires_at: '2000-01-01T00:00:00Z',
        transaction_time: '2026-03-10T00:00:00Z',
      });
      expect(expired.history_entry.properties).toMatchObject({
        pointer_kind: 'WORKSPACE',
        pointer_name: 'past-expiry',
        pointer_version: 2,
        operation: 'transition',
        previous_status: 'active',
        status: 'expired',
        author: 'bob',
        transaction_time: '2026-03-10T00:00:00Z',
      });
      await expect(core.getWorkspaceHistory({ workspace_urn: past.value.urn })).resolves.toMatchObject({
        pointer_version: 2,
        history: [
          { properties: { pointer_version: 1, status: 'active' } },
          { properties: { pointer_version: 2, status: 'expired' } },
        ],
      });
      const replay = await core.transitionWorkspace(expirePayload);
      expect(replay.changed).toBe(false);
      expect(replay.pointer_version).toBe(2);
      expect(replay.history_entry.urn).toBe(expired.history_entry.urn);
      await expect(
        core.transitionWorkspace({
          workspace_id: 'past-expiry',
          status: 'abandoned',
          author: 'carol',
          expected_version: 2,
        }),
      ).rejects.toMatchObject({ code: 'WORKSPACE_LIFECYCLE_CONFLICT' });

      const expiredPlan = await core.previewGcPlan({
        retention_root_urn: root.value.urn,
      });
      expect(
        expiredPlan?.blockers
          .filter((blocker) => blocker.blocker_kind === 'WORKSPACE')
          .map((blocker) => blocker.blocker.urn),
      ).toEqual(expect.arrayContaining([future.value.urn, noExpiry.value.urn]));
      expect(
        expiredPlan?.blockers.some(
          (blocker) =>
            blocker.blocker_kind === 'WORKSPACE' && blocker.blocker.urn === past.value.urn,
        ),
      ).toBe(false);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('computes manifest-first commit and manifest blob diffs', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-diff-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;

      const baseManifest = await core.createArtifactManifest({
        manifest_id: 'm-base',
        author: 'alice',
        artifact_blobs: [
          { content: 'same', encoding: 'utf8', original_path: 'same.txt' },
          { content: 'v1', encoding: 'utf8', original_path: 'file.txt' },
          { content: 'gone', encoding: 'utf8', original_path: 'gone.txt' },
          { content: 'untracked-base', encoding: 'utf8' },
        ],
      });
      const targetManifest = await core.createArtifactManifest({
        manifest_id: 'm-target',
        author: 'alice',
        artifact_blobs: [
          { content: 'same', encoding: 'utf8', original_path: 'same.txt' },
          { content: 'v2', encoding: 'utf8', original_path: 'file.txt' },
          { content: 'new', encoding: 'utf8', original_path: 'new.txt' },
          { content: 'untracked-target', encoding: 'utf8' },
        ],
      });
      const c0 = await core.createCommit({
        commit_id: 'c0',
        author: 'alice',
        message: 'base',
        manifest_urns: [baseManifest.value.urn],
        transaction_time: '2026-03-01T00:00:00Z',
        valid_from: '2026-03-01T00:00:00Z',
      });
      const c1 = await core.createCommit({
        commit_id: 'c1',
        author: 'alice',
        message: 'target',
        parent_commit_urns: [c0.value.urn],
        manifest_urns: [targetManifest.value.urn],
        transaction_time: '2026-03-05T00:00:00Z',
        valid_from: '2026-03-05T00:00:00Z',
      });
      const merge = await core.createCommit({
        commit_id: 'merge',
        author: 'alice',
        message: 'merge',
        parent_commit_urns: [c0.value.urn, c1.value.urn],
        manifest_urns: [baseManifest.value.urn],
      });

      const sha = (content: string) => createHash('sha256').update(content).digest('hex');
      const blob = (content: string) => `urn:sg:artifact-blob:sha256:${sha(content)}`;

      const diff = await core.getCommitDiff({ commit_urn: c1.value.urn });
      expect(diff).not.toBeNull();
      expect(diff!.commit.urn).toBe(c1.value.urn);
      expect(diff!.base_commit?.urn).toBe(c0.value.urn);
      expect(diff!.manifests.added.map((item) => item.urn)).toEqual([
        artifactManifestUrn('m-target'),
      ]);
      expect(diff!.manifests.removed.map((item) => item.urn)).toEqual([
        artifactManifestUrn('m-base'),
      ]);
      expect(diff!.manifests.changed).toEqual([]);
      expect(diff!.manifests.unchanged).toEqual([]);
      expect(diff!.blobs.added.map((item) => item.urn).sort()).toEqual(
        [blob('new'), blob('untracked-target')].sort(),
      );
      expect(diff!.blobs.removed.map((item) => item.urn).sort()).toEqual(
        [blob('gone'), blob('untracked-base')].sort(),
      );
      expect(diff!.blobs.unchanged.map((item) => item.urn)).toEqual([blob('same')]);
      expect(diff!.blobs.changed).toHaveLength(1);
      expect(diff!.blobs.changed[0]).toMatchObject({
        original_path: 'file.txt',
        before: { urn: blob('v1') },
        after: { urn: blob('v2') },
      });

      const rootDiff = await core.getCommitDiff({ commit_urn: c0.value.urn });
      expect(rootDiff).toMatchObject({
        base_commit: null,
        manifests: {
          added: [{ urn: artifactManifestUrn('m-base') }],
          removed: [],
          changed: [],
          unchanged: [],
        },
      });
      expect(rootDiff!.blobs.added).toHaveLength(4);
      expect(rootDiff!.blobs.changed).toEqual([]);

      await expect(
        core.getCommitDiff({
          commit_urn: c1.value.urn,
          base_commit_urn: baseManifest.value.urn,
        }),
      ).rejects.toMatchObject({ code: 'COMMIT_BASE_NOT_FOUND' });
      await expect(
        core.getCommitDiff({
          commit_urn: c1.value.urn,
          base_commit_urn: commitUrn('missing'),
        }),
      ).rejects.toMatchObject({ code: 'COMMIT_BASE_NOT_FOUND' });
      await expect(
        core.getCommitDiff({ commit_urn: commitUrn('missing') }),
      ).resolves.toBeNull();
      await expect(
        core.getCommitDiff({
          commit_urn: c1.value.urn,
          transaction_as_of: '2026-03-04T00:00:00Z',
        }),
      ).resolves.toBeNull();

      await expect(
        core.getCommitDiff({ commit_urn: merge.value.urn }),
      ).rejects.toMatchObject({ code: 'COMMIT_DIFF_BASE_REQUIRED' });
      const mergeDiff = await core.getCommitDiff({
        commit_urn: merge.value.urn,
        base_commit_urn: c0.value.urn,
      });
      expect(mergeDiff).toMatchObject({
        base_commit: { urn: c0.value.urn },
        manifests: { added: [], removed: [], changed: [], unchanged: [{ urn: artifactManifestUrn('m-base') }] },
      });
      expect(mergeDiff!.blobs.added).toEqual([]);
      expect(mergeDiff!.blobs.removed).toEqual([]);
      expect(mergeDiff!.blobs.changed).toEqual([]);

      const manifestDiff = await core.getArtifactManifestDiff({
        manifest_urn: targetManifest.value.urn,
        base_manifest_urn: baseManifest.value.urn,
      });
      expect(manifestDiff).not.toBeNull();
      expect(manifestDiff!.manifest.urn).toBe(artifactManifestUrn('m-target'));
      expect(manifestDiff!.base_manifest?.urn).toBe(artifactManifestUrn('m-base'));
      expect(manifestDiff!.blobs.added.map((item) => item.urn).sort()).toEqual(
        [blob('new'), blob('untracked-target')].sort(),
      );
      expect(manifestDiff!.blobs.removed.map((item) => item.urn).sort()).toEqual(
        [blob('gone'), blob('untracked-base')].sort(),
      );
      expect(manifestDiff!.blobs.unchanged.map((item) => item.urn)).toEqual([blob('same')]);
      expect(manifestDiff!.blobs.changed).toMatchObject([
        { original_path: 'file.txt', before: { urn: blob('v1') }, after: { urn: blob('v2') } },
      ]);

      const manifestBaseline = await core.getArtifactManifestDiff({
        manifest_urn: targetManifest.value.urn,
      });
      expect(manifestBaseline!.base_manifest).toBeNull();
      expect(manifestBaseline!.blobs.added).toHaveLength(4);
      expect(manifestBaseline!.blobs.removed).toEqual([]);

      const manifestSelf = await core.getArtifactManifestDiff({
        manifest_urn: targetManifest.value.urn,
        base_manifest_urn: targetManifest.value.urn,
      });
      expect(manifestSelf!.blobs.added).toEqual([]);
      expect(manifestSelf!.blobs.removed).toEqual([]);
      expect(manifestSelf!.blobs.changed).toEqual([]);
      expect(manifestSelf!.blobs.unchanged).toHaveLength(4);

      await expect(
        core.getArtifactManifestDiff({
          manifest_urn: artifactManifestUrn('missing'),
        }),
      ).resolves.toBeNull();
      await expect(
        core.getArtifactManifestDiff({
          manifest_urn: targetManifest.value.urn,
          base_manifest_urn: commitUrn('c0'),
        }),
      ).rejects.toMatchObject({ code: 'ARTIFACT_MANIFEST_BASE_NOT_FOUND' });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('traverses bounded deterministic commit ancestry with filters and truncation', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-ancestry-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;

      const c0 = await core.createCommit({
        commit_id: 'anc-c0',
        author: 'alice',
        message: 'root',
        transaction_time: '2026-03-01T00:00:00Z',
        valid_from: '2026-03-01T00:00:00Z',
      });
      const c1 = await core.createCommit({
        commit_id: 'anc-c1',
        author: 'alice',
        message: 'left',
        parent_commit_urns: [c0.value.urn],
        transaction_time: '2026-03-02T00:00:00Z',
      });
      const c2 = await core.createCommit({
        commit_id: 'anc-c2',
        author: 'alice',
        message: 'right',
        parent_commit_urns: [c0.value.urn],
        transaction_time: '2026-03-14T00:00:00Z',
      });
      const merge = await core.createCommit({
        commit_id: 'anc-merge',
        author: 'alice',
        message: 'merge',
        parent_commit_urns: [c1.value.urn, c2.value.urn],
        transaction_time: '2026-03-11T00:00:00Z',
      });
      const head = await core.createCommit({
        commit_id: 'anc-head',
        author: 'alice',
        message: 'head',
        parent_commit_urns: [merge.value.urn],
        transaction_time: '2026-03-12T00:00:00Z',
      });

      const full = await core.getCommitAncestry({ commit_urn: head.value.urn });
      expect(full).not.toBeNull();
      expect(full!.commit.urn).toBe(head.value.urn);
      expect(full!.max_depth).toBe(10);
      expect(full!.max_nodes).toBe(200);
      expect(full!.truncated).toBe(false);
      expect(full!.ancestors.map((entry) => [entry.commit.urn, entry.depth])).toEqual([
        [merge.value.urn, 1],
        [c1.value.urn, 2],
        [c2.value.urn, 2],
        [c0.value.urn, 3],
      ]);
      expect(full!.parent_edges).toEqual([
        { commit_urn: c1.value.urn, parent_commit_urn: c0.value.urn },
        { commit_urn: c2.value.urn, parent_commit_urn: c0.value.urn },
        { commit_urn: head.value.urn, parent_commit_urn: merge.value.urn },
        { commit_urn: merge.value.urn, parent_commit_urn: c1.value.urn },
        { commit_urn: merge.value.urn, parent_commit_urn: c2.value.urn },
      ]);

      const depthLimited = await core.getCommitAncestry({
        commit_urn: head.value.urn,
        max_depth: 2,
      });
      expect(depthLimited!.max_depth).toBe(2);
      expect(depthLimited!.truncated).toBe(true);
      expect(depthLimited!.ancestors.map((entry) => [entry.commit.urn, entry.depth])).toEqual([
        [merge.value.urn, 1],
        [c1.value.urn, 2],
        [c2.value.urn, 2],
      ]);
      expect(depthLimited!.parent_edges).toEqual([
        { commit_urn: head.value.urn, parent_commit_urn: merge.value.urn },
        { commit_urn: merge.value.urn, parent_commit_urn: c1.value.urn },
        { commit_urn: merge.value.urn, parent_commit_urn: c2.value.urn },
      ]);

      const nodeLimited = await core.getCommitAncestry({
        commit_urn: head.value.urn,
        max_depth: 5,
        max_nodes: 3,
      });
      expect(nodeLimited!.max_nodes).toBe(3);
      expect(nodeLimited!.truncated).toBe(true);
      expect(nodeLimited!.ancestors.map((entry) => entry.commit.urn)).toEqual([
        merge.value.urn,
        c1.value.urn,
        c2.value.urn,
      ]);

      const filtered = await core.getCommitAncestry({
        commit_urn: head.value.urn,
        transaction_as_of: '2026-03-12T00:00:00Z',
      });
      expect(filtered!.ancestors.map((entry) => [entry.commit.urn, entry.depth])).toEqual([
        [merge.value.urn, 1],
        [c1.value.urn, 2],
        [c0.value.urn, 3],
      ]);
      expect(filtered!.parent_edges).toEqual([
        { commit_urn: c1.value.urn, parent_commit_urn: c0.value.urn },
        { commit_urn: head.value.urn, parent_commit_urn: merge.value.urn },
        { commit_urn: merge.value.urn, parent_commit_urn: c1.value.urn },
      ]);

      await expect(
        core.getCommitAncestry({ commit_urn: commitUrn('missing') }),
      ).resolves.toBeNull();
      await expect(
        core.getCommitAncestry({
          commit_urn: head.value.urn,
          max_depth: 0,
        }),
      ).rejects.toMatchObject({ code: 'TIME_AWARE_QUERY_INVALID' });
      await expect(
        core.getCommitAncestry({
          commit_urn: head.value.urn,
          max_nodes: 501,
        }),
      ).rejects.toMatchObject({ code: 'TIME_AWARE_QUERY_INVALID' });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('traverses bounded deterministic commit descendants with filters and truncation', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-descendants-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;

      const c0 = await core.createCommit({
        commit_id: 'desc-c0',
        author: 'alice',
        message: 'root',
        transaction_time: '2026-03-01T00:00:00Z',
      });
      const c1 = await core.createCommit({
        commit_id: 'desc-c1',
        author: 'alice',
        message: 'left',
        parent_commit_urns: [c0.value.urn],
        transaction_time: '2026-03-02T00:00:00Z',
      });
      const c2 = await core.createCommit({
        commit_id: 'desc-c2',
        author: 'alice',
        message: 'right',
        parent_commit_urns: [c0.value.urn],
        transaction_time: '2026-03-14T00:00:00Z',
      });
      const merge = await core.createCommit({
        commit_id: 'desc-merge',
        author: 'alice',
        message: 'merge',
        parent_commit_urns: [c1.value.urn, c2.value.urn],
        transaction_time: '2026-03-10T00:00:00Z',
      });
      const head = await core.createCommit({
        commit_id: 'desc-head',
        author: 'alice',
        message: 'head',
        parent_commit_urns: [merge.value.urn],
        transaction_time: '2026-03-12T00:00:00Z',
      });

      const full = await core.getCommitDescendants({ commit_urn: c0.value.urn });
      expect(full).not.toBeNull();
      expect(full!.commit.urn).toBe(c0.value.urn);
      expect(full!.max_depth).toBe(10);
      expect(full!.max_nodes).toBe(200);
      expect(full!.truncated).toBe(false);
      expect(full!.descendants.map((entry) => [entry.commit.urn, entry.depth])).toEqual([
        [c1.value.urn, 1],
        [c2.value.urn, 1],
        [merge.value.urn, 2],
        [head.value.urn, 3],
      ]);
      expect(full!.child_edges).toEqual([
        { parent_commit_urn: c0.value.urn, child_commit_urn: c1.value.urn },
        { parent_commit_urn: c0.value.urn, child_commit_urn: c2.value.urn },
        { parent_commit_urn: c1.value.urn, child_commit_urn: merge.value.urn },
        { parent_commit_urn: c2.value.urn, child_commit_urn: merge.value.urn },
        { parent_commit_urn: merge.value.urn, child_commit_urn: head.value.urn },
      ]);

      const depthLimited = await core.getCommitDescendants({
        commit_urn: c0.value.urn,
        max_depth: 2,
      });
      expect(depthLimited!.max_depth).toBe(2);
      expect(depthLimited!.truncated).toBe(true);
      expect(depthLimited!.descendants.map((entry) => [entry.commit.urn, entry.depth])).toEqual([
        [c1.value.urn, 1],
        [c2.value.urn, 1],
        [merge.value.urn, 2],
      ]);
      expect(depthLimited!.child_edges).toEqual([
        { parent_commit_urn: c0.value.urn, child_commit_urn: c1.value.urn },
        { parent_commit_urn: c0.value.urn, child_commit_urn: c2.value.urn },
        { parent_commit_urn: c1.value.urn, child_commit_urn: merge.value.urn },
        { parent_commit_urn: c2.value.urn, child_commit_urn: merge.value.urn },
      ]);

      const nodeLimited = await core.getCommitDescendants({
        commit_urn: c0.value.urn,
        max_depth: 5,
        max_nodes: 3,
      });
      expect(nodeLimited!.max_nodes).toBe(3);
      expect(nodeLimited!.truncated).toBe(true);
      expect(nodeLimited!.descendants.map((entry) => entry.commit.urn)).toEqual([
        c1.value.urn,
        c2.value.urn,
        merge.value.urn,
      ]);

      const filtered = await core.getCommitDescendants({
        commit_urn: c0.value.urn,
        transaction_as_of: '2026-03-12T00:00:00Z',
      });
      expect(filtered!.descendants.map((entry) => [entry.commit.urn, entry.depth])).toEqual([
        [c1.value.urn, 1],
        [merge.value.urn, 2],
        [head.value.urn, 3],
      ]);
      expect(filtered!.child_edges).toEqual([
        { parent_commit_urn: c0.value.urn, child_commit_urn: c1.value.urn },
        { parent_commit_urn: c1.value.urn, child_commit_urn: merge.value.urn },
        { parent_commit_urn: merge.value.urn, child_commit_urn: head.value.urn },
      ]);

      expect(await core.getCommitDescendants({ commit_urn: head.value.urn })).toMatchObject({
        truncated: false,
        descendants: [],
        child_edges: [],
      });
      await expect(
        core.getCommitDescendants({ commit_urn: commitUrn('missing') }),
      ).resolves.toBeNull();
      await expect(
        core.getCommitDescendants({
          commit_urn: head.value.urn,
          transaction_as_of: '2026-03-11T00:00:00Z',
        }),
      ).resolves.toBeNull();
      await expect(
        core.getCommitDescendants({ commit_urn: c0.value.urn, max_depth: 0 }),
      ).rejects.toMatchObject({ code: 'TIME_AWARE_QUERY_INVALID' });
      await expect(
        core.getCommitDescendants({ commit_urn: c0.value.urn, max_nodes: 501 }),
      ).rejects.toMatchObject({ code: 'TIME_AWARE_QUERY_INVALID' });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('finds bounded deterministic lowest common ancestor merge bases', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-merge-base-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;

      const c0 = await core.createCommit({
        commit_id: 'mb-c0',
        author: 'alice',
        message: 'root',
        transaction_time: '2026-03-01T00:00:00Z',
      });
      const a1 = await core.createCommit({
        commit_id: 'mb-a1',
        author: 'alice',
        message: 'a1',
        parent_commit_urns: [c0.value.urn],
        transaction_time: '2026-03-02T00:00:00Z',
      });
      const b1 = await core.createCommit({
        commit_id: 'mb-b1',
        author: 'alice',
        message: 'b1',
        parent_commit_urns: [c0.value.urn],
        transaction_time: '2026-03-03T00:00:00Z',
      });
      const a2 = await core.createCommit({
        commit_id: 'mb-a2',
        author: 'alice',
        message: 'a2',
        parent_commit_urns: [a1.value.urn],
        transaction_time: '2026-03-04T00:00:00Z',
      });
      const b2 = await core.createCommit({
        commit_id: 'mb-b2',
        author: 'alice',
        message: 'b2',
        parent_commit_urns: [b1.value.urn],
        transaction_time: '2026-03-05T00:00:00Z',
      });
      await core.createCommit({
        commit_id: 'mb-m1',
        author: 'alice',
        message: 'm1',
        parent_commit_urns: [a1.value.urn, b1.value.urn],
        transaction_time: '2026-03-06T00:00:00Z',
      });
      await core.createCommit({
        commit_id: 'mb-m2',
        author: 'alice',
        message: 'm2',
        parent_commit_urns: [a1.value.urn, b1.value.urn],
        transaction_time: '2026-03-07T00:00:00Z',
      });
      const hidden = await core.createCommit({
        commit_id: 'mb-hidden',
        author: 'alice',
        message: 'hidden',
        transaction_time: '2026-03-14T00:00:00Z',
      });
      const unrelated = await core.createCommit({
        commit_id: 'mb-unrelated',
        author: 'alice',
        message: 'unrelated root',
        transaction_time: '2026-03-01T00:00:00Z',
      });

      const rootBase = await core.getCommitMergeBase({
        commit_urn: a2.value.urn,
        other_commit_urn: b2.value.urn,
      });
      expect(rootBase).not.toBeNull();
      expect(rootBase!.max_depth).toBe(10);
      expect(rootBase!.max_nodes).toBe(200);
      expect(rootBase!.truncated).toBe(false);
      expect(rootBase!.merge_bases).toEqual([
        {
          commit: expect.objectContaining({ urn: c0.value.urn }),
          depth_from_commit: 2,
          depth_from_other: 2,
        },
      ]);

      const ancestorBase = await core.getCommitMergeBase({
        commit_urn: a2.value.urn,
        other_commit_urn: a1.value.urn,
      });
      expect(ancestorBase!.merge_bases).toEqual([
        {
          commit: expect.objectContaining({ urn: a1.value.urn }),
          depth_from_commit: 1,
          depth_from_other: 0,
        },
      ]);

      const selfBase = await core.getCommitMergeBase({
        commit_urn: a2.value.urn,
        other_commit_urn: a2.value.urn,
      });
      expect(selfBase!.merge_bases).toEqual([
        {
          commit: expect.objectContaining({ urn: a2.value.urn }),
          depth_from_commit: 0,
          depth_from_other: 0,
        },
      ]);

      const twoBases = await core.getCommitMergeBase({
        commit_urn: commitUrn('mb-m1'),
        other_commit_urn: commitUrn('mb-m2'),
      });
      expect(twoBases!.merge_bases.map((entry) => entry.commit.urn)).toEqual([
        a1.value.urn,
        b1.value.urn,
      ]);
      expect(
        twoBases!.merge_bases.map((entry) => [
          entry.depth_from_commit,
          entry.depth_from_other,
        ]),
      ).toEqual([
        [1, 1],
        [1, 1],
      ]);

      const bounded = await core.getCommitMergeBase({
        commit_urn: commitUrn('mb-m1'),
        other_commit_urn: commitUrn('mb-m2'),
        max_depth: 1,
      });
      expect(bounded!.truncated).toBe(true);
      expect(bounded!.merge_bases.map((entry) => entry.commit.urn)).toEqual([
        a1.value.urn,
        b1.value.urn,
      ]);

      const noCommon = await core.getCommitMergeBase({
        commit_urn: a2.value.urn,
        other_commit_urn: unrelated.value.urn,
      });
      expect(noCommon!.merge_bases).toEqual([]);
      expect(noCommon!.truncated).toBe(false);

      await expect(
        core.getCommitMergeBase({
          commit_urn: commitUrn('missing'),
          other_commit_urn: a1.value.urn,
        }),
      ).resolves.toBeNull();
      await expect(
        core.getCommitMergeBase({
          commit_urn: a2.value.urn,
          other_commit_urn: hidden.value.urn,
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).rejects.toMatchObject({ code: 'COMMIT_BASE_NOT_FOUND' });
      await expect(
        core.getCommitMergeBase({
          commit_urn: a2.value.urn,
          other_commit_urn: b2.value.urn,
          transaction_as_of: '2026-03-03T00:00:00Z',
        }),
      ).resolves.toBeNull();
      for (const invalid of [
        { commit_urn: a2.value.urn, other_commit_urn: b2.value.urn, max_depth: 0 },
        { commit_urn: a2.value.urn, other_commit_urn: b2.value.urn, max_depth: 26 },
        { commit_urn: a2.value.urn, other_commit_urn: b2.value.urn, max_nodes: 0 },
        { commit_urn: a2.value.urn, other_commit_urn: b2.value.urn, max_nodes: 501 },
      ]) {
        await expect(core.getCommitMergeBase(invalid)).rejects.toMatchObject({
          code: 'TIME_AWARE_QUERY_INVALID',
        });
      }
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('serves bounded deterministic commit range reads with temporal filters and truncation', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-commit-range-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;

      const c0 = await core.createCommit({
        commit_id: 'cr-c0',
        author: 'alice',
        message: 'root',
        transaction_time: '2026-03-01T00:00:00Z',
      });
      const a1 = await core.createCommit({
        commit_id: 'cr-a1',
        author: 'alice',
        message: 'a1',
        parent_commit_urns: [c0.value.urn],
        transaction_time: '2026-03-02T00:00:00Z',
      });
      const a2 = await core.createCommit({
        commit_id: 'cr-a2',
        author: 'alice',
        message: 'a2',
        parent_commit_urns: [a1.value.urn],
        transaction_time: '2026-03-03T00:00:00Z',
      });
      const b1 = await core.createCommit({
        commit_id: 'cr-b1',
        author: 'alice',
        message: 'b1',
        parent_commit_urns: [c0.value.urn],
        transaction_time: '2026-03-04T00:00:00Z',
      });
      const b2 = await core.createCommit({
        commit_id: 'cr-b2',
        author: 'alice',
        message: 'b2',
        parent_commit_urns: [b1.value.urn],
        transaction_time: '2026-03-05T00:00:00Z',
      });
      const merge = await core.createCommit({
        commit_id: 'cr-merge',
        author: 'alice',
        message: 'merge',
        parent_commit_urns: [a1.value.urn, b1.value.urn],
        transaction_time: '2026-03-06T00:00:00Z',
      });
      const hidden = await core.createCommit({
        commit_id: 'cr-hidden',
        author: 'alice',
        message: 'hidden',
        parent_commit_urns: [c0.value.urn],
        transaction_time: '2026-03-14T00:00:00Z',
      });
      const unrelated = await core.createCommit({
        commit_id: 'cr-unrelated',
        author: 'alice',
        message: 'unrelated',
        transaction_time: '2026-03-01T00:00:00Z',
      });

      const crossBranch = await core.getCommitRange({
        commit_urn: a2.value.urn,
        base_commit_urn: b2.value.urn,
      });
      expect(crossBranch).not.toBeNull();
      expect(crossBranch!.max_depth).toBe(10);
      expect(crossBranch!.max_nodes).toBe(200);
      expect(crossBranch!.truncated).toBe(false);
      expect(crossBranch!.commits).toEqual([
        { commit: expect.objectContaining({ urn: a2.value.urn }), depth: 0 },
        { commit: expect.objectContaining({ urn: a1.value.urn }), depth: 1 },
      ]);

      const mergeRange = await core.getCommitRange({
        commit_urn: merge.value.urn,
        base_commit_urn: b1.value.urn,
      });
      expect(mergeRange!.commits).toEqual([
        { commit: expect.objectContaining({ urn: merge.value.urn }), depth: 0 },
        { commit: expect.objectContaining({ urn: a1.value.urn }), depth: 1 },
      ]);

      const ancestorBase = await core.getCommitRange({
        commit_urn: a2.value.urn,
        base_commit_urn: c0.value.urn,
      });
      expect(ancestorBase!.commits.map((entry) => entry.commit.urn)).toEqual([
        a2.value.urn,
        a1.value.urn,
      ]);

      const ancestorFocus = await core.getCommitRange({
        commit_urn: a1.value.urn,
        base_commit_urn: a2.value.urn,
      });
      expect(ancestorFocus!.commits).toEqual([]);
      expect(ancestorFocus!.truncated).toBe(false);

      const selfRange = await core.getCommitRange({
        commit_urn: a2.value.urn,
        base_commit_urn: a2.value.urn,
      });
      expect(selfRange!.commits).toEqual([]);

      const unrelatedRange = await core.getCommitRange({
        commit_urn: a2.value.urn,
        base_commit_urn: unrelated.value.urn,
      });
      expect(unrelatedRange!.commits.map((entry) => [entry.commit.urn, entry.depth])).toEqual([
        [a2.value.urn, 0],
        [a1.value.urn, 1],
        [c0.value.urn, 2],
      ]);

      const depthBound = await core.getCommitRange({
        commit_urn: a2.value.urn,
        base_commit_urn: unrelated.value.urn,
        max_depth: 1,
      });
      expect(depthBound!.truncated).toBe(true);
      expect(depthBound!.commits.map((entry) => entry.commit.urn)).toEqual([
        a2.value.urn,
        a1.value.urn,
      ]);

      const nodeBound = await core.getCommitRange({
        commit_urn: a2.value.urn,
        base_commit_urn: unrelated.value.urn,
        max_nodes: 1,
      });
      expect(nodeBound!.truncated).toBe(true);
      expect(nodeBound!.commits.map((entry) => entry.commit.urn)).toEqual([
        a2.value.urn,
        a1.value.urn,
      ]);

      const baseBound = await core.getCommitRange({
        commit_urn: a2.value.urn,
        base_commit_urn: b2.value.urn,
        max_depth: 1,
      });
      expect(baseBound!.truncated).toBe(true);

      await expect(
        core.getCommitRange({
          commit_urn: commitUrn('missing'),
          base_commit_urn: a1.value.urn,
        }),
      ).resolves.toBeNull();
      await expect(
        core.getCommitRange({
          commit_urn: a2.value.urn,
          base_commit_urn: hidden.value.urn,
          transaction_as_of: '2026-03-10T00:00:00Z',
        }),
      ).rejects.toMatchObject({ code: 'COMMIT_BASE_NOT_FOUND' });
      await expect(
        core.getCommitRange({
          commit_urn: a2.value.urn,
          base_commit_urn: b2.value.urn,
          transaction_as_of: '2026-03-02T00:00:00Z',
        }),
      ).resolves.toBeNull();
      for (const invalid of [
        { commit_urn: a2.value.urn, base_commit_urn: b2.value.urn, max_depth: 0 },
        { commit_urn: a2.value.urn, base_commit_urn: b2.value.urn, max_depth: 26 },
        { commit_urn: a2.value.urn, base_commit_urn: b2.value.urn, max_nodes: 0 },
        { commit_urn: a2.value.urn, base_commit_urn: b2.value.urn, max_nodes: 501 },
      ]) {
        await expect(core.getCommitRange(invalid)).rejects.toMatchObject({
          code: 'TIME_AWARE_QUERY_INVALID',
        });
      }
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('serves a bounded pointer activity timeline with deterministic ordering and filters', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-pointer-timeline-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;

      const c0 = await core.createCommit({
        commit_id: 'timeline-c0',
        author: 'alice',
        message: 'root',
        transaction_time: '2026-03-01T00:00:00Z',
      });
      const c1 = await core.createCommit({
        commit_id: 'timeline-c1',
        author: 'alice',
        message: 'next',
        parent_commit_urns: [c0.value.urn],
        transaction_time: '2026-03-02T00:00:00Z',
      });
      const hidden = await core.createCommit({
        commit_id: 'timeline-c2',
        author: 'alice',
        message: 'hidden by transaction_as_of',
        transaction_time: '2026-03-10T00:00:00Z',
      });

      const refMainUrn = refUrn('main');
      const workspaceUrnValue = workspaceUrn('ws-1');
      await graph.upsertNode({
        urn: refMainUrn,
        entity_type: 'REF',
        properties: {
          ref_name: 'main',
          author: 'alice',
          updated_at: '2026-03-09T00:00:00.000Z',
          pointer_version: 3,
          transaction_time: '2026-03-01T00:00:00Z',
          valid_from: '2026-03-01T00:00:00Z',
        },
      });
      await graph.upsertNode({
        urn: workspaceUrnValue,
        entity_type: 'WORKSPACE',
        properties: {
          workspace_id: 'ws-1',
          owner: 'bob',
          status: 'promoted',
          pointer_version: 2,
          updated_at: '2026-03-05T00:00:00.000Z',
          transaction_time: '2026-03-01T00:00:00Z',
          valid_from: '2026-03-01T00:00:00Z',
        },
      });

      const history = async (input: {
        urn: string;
        properties: Record<string, unknown>;
      }) => {
        await graph.upsertNode({
          urn: input.urn,
          entity_type: 'POINTER_HISTORY',
          properties: input.properties,
        });
      };
      await history({
        urn: pointerHistoryUrn('ref', 'main', 1),
        properties: {
          pointer_kind: 'REF',
          pointer_urn: refMainUrn,
          pointer_name: 'main',
          pointer_version: 1,
          operation: 'create',
          previous_target_urn: null,
          target_commit_urn: c0.value.urn,
          author: 'alice',
          recorded_at: '2026-03-01T00:00:00.000Z',
          transaction_time: '2026-03-01T00:00:00Z',
        },
      });
      await history({
        urn: pointerHistoryUrn('ref', 'main', 2),
        properties: {
          pointer_kind: 'REF',
          pointer_urn: refMainUrn,
          pointer_name: 'main',
          pointer_version: 2,
          operation: 'move',
          previous_target_urn: c0.value.urn,
          target_commit_urn: c1.value.urn,
          author: 'alice',
          recorded_at: '2026-03-05T00:00:00.000Z',
          transaction_time: '2026-03-05T00:00:00Z',
        },
      });
      await history({
        urn: pointerHistoryUrn('ref', 'main', 3),
        properties: {
          pointer_kind: 'REF',
          pointer_urn: refMainUrn,
          pointer_name: 'main',
          pointer_version: 3,
          operation: 'move',
          previous_target_urn: c1.value.urn,
          target_commit_urn: hidden.value.urn,
          author: 'alice',
          recorded_at: '2026-03-09T00:00:00.000Z',
          transaction_time: '2026-03-04T00:00:00Z',
        },
      });
      await history({
        urn: pointerHistoryUrn('workspace', 'ws-1', 1),
        properties: {
          pointer_kind: 'WORKSPACE',
          pointer_urn: workspaceUrnValue,
          pointer_name: 'ws-1',
          pointer_version: 1,
          operation: 'create',
          previous_target_urn: null,
          target_commit_urn: c0.value.urn,
          previous_status: null,
          status: 'active',
          author: 'bob',
          recorded_at: '2026-03-03T00:00:00.000Z',
          transaction_time: '2026-03-03T00:00:00Z',
        },
      });
      await history({
        urn: pointerHistoryUrn('workspace', 'ws-1', 2),
        properties: {
          pointer_kind: 'WORKSPACE',
          pointer_urn: workspaceUrnValue,
          pointer_name: 'ws-1',
          pointer_version: 2,
          operation: 'transition',
          previous_target_urn: c0.value.urn,
          target_commit_urn: c1.value.urn,
          previous_status: 'active',
          status: 'promoted',
          author: 'bob',
          recorded_at: '2026-03-05T00:00:00.000Z',
          transaction_time: '2026-03-05T00:00:00Z',
          valid_from: '2026-03-04T00:00:00Z',
        },
      });
      await history({
        urn: 'urn:sg:pointer-history:ref:malformed:v1',
        properties: {
          pointer_kind: 'REF',
          pointer_urn: refMainUrn,
          pointer_name: 'main',
          pointer_version: 1,
          operation: 'create',
          target_commit_urn: c0.value.urn,
          author: 'alice',
        },
      });
      await history({
        urn: 'urn:sg:pointer-history:tag:ignored:v1',
        properties: {
          pointer_kind: 'TAG',
          pointer_urn: 'urn:sg:tag:ignored',
          pointer_name: 'ignored',
          pointer_version: 1,
          operation: 'create',
          target_commit_urn: c0.value.urn,
          author: 'alice',
          recorded_at: '2026-03-06T00:00:00.000Z',
        },
      });

      const full = await core.getPointerTimeline();
      expect(full.total).toBe(5);
      expect(full.limit).toBe(50);
      expect(full.offset).toBe(0);
      expect(full.has_more).toBe(false);
      expect(
        full.entries.map((entry) => [entry.history_entry.urn, entry.pointer_kind]),
      ).toEqual([
        [pointerHistoryUrn('ref', 'main', 3), 'ref'],
        [pointerHistoryUrn('ref', 'main', 2), 'ref'],
        [pointerHistoryUrn('workspace', 'ws-1', 2), 'workspace'],
        [pointerHistoryUrn('workspace', 'ws-1', 1), 'workspace'],
        [pointerHistoryUrn('ref', 'main', 1), 'ref'],
      ]);
      expect(full.entries[2]).toMatchObject({
        pointer_kind: 'workspace',
        pointer_name: 'ws-1',
        pointer_urn: workspaceUrnValue,
        pointer_version: 2,
        operation: 'transition',
        author: 'bob',
        recorded_at: '2026-03-05T00:00:00.000Z',
        target_commit_urn: c1.value.urn,
        previous_target_urn: c0.value.urn,
        status: 'promoted',
        previous_status: 'active',
      });
      expect(full.entries[4]).toMatchObject({
        pointer_kind: 'ref',
        pointer_name: 'main',
        pointer_version: 1,
        operation: 'create',
        target_commit_urn: c0.value.urn,
        previous_target_urn: null,
        status: null,
        previous_status: null,
      });

      const workspaceOnly = await core.getPointerTimeline({ pointer_kind: 'workspace' });
      expect(workspaceOnly.total).toBe(2);
      expect(
        workspaceOnly.entries.map((entry) => entry.pointer_kind),
      ).toEqual(['workspace', 'workspace']);

      const byName = await core.getPointerTimeline({ pointer_name: 'main' });
      expect(byName.total).toBe(3);
      expect(new Set(byName.entries.map((entry) => entry.pointer_name))).toEqual(
        new Set(['main']),
      );

      const byAuthor = await core.getPointerTimeline({ author: 'bob' });
      expect(byAuthor.total).toBe(2);
      expect(byAuthor.entries.map((entry) => entry.pointer_name)).toEqual(['ws-1', 'ws-1']);

      const boundedRange = await core.getPointerTimeline({
        since: '2026-03-03T00:00:00.000Z',
        until: '2026-03-05T00:00:00.000Z',
      });
      expect(
        boundedRange.entries.map((entry) => entry.history_entry.urn),
      ).toEqual([
        pointerHistoryUrn('ref', 'main', 2),
        pointerHistoryUrn('workspace', 'ws-1', 2),
        pointerHistoryUrn('workspace', 'ws-1', 1),
      ]);

      const paged = await core.getPointerTimeline({ limit: 2, offset: 1 });
      expect(paged.total).toBe(5);
      expect(paged.has_more).toBe(true);
      expect(paged.entries.map((entry) => entry.history_entry.urn)).toEqual([
        pointerHistoryUrn('ref', 'main', 2),
        pointerHistoryUrn('workspace', 'ws-1', 2),
      ]);
      const tail = await core.getPointerTimeline({ limit: 2, offset: 4 });
      expect(tail.total).toBe(5);
      expect(tail.has_more).toBe(false);
      expect(tail.entries.map((entry) => entry.history_entry.urn)).toEqual([
        pointerHistoryUrn('ref', 'main', 1),
      ]);
      const beyond = await core.getPointerTimeline({ limit: 2, offset: 9 });
      expect(beyond.entries).toEqual([]);
      expect(beyond.has_more).toBe(false);

      const transactionFiltered = await core.getPointerTimeline({
        transaction_as_of: '2026-03-05T00:00:00Z',
      });
      expect(
        transactionFiltered.entries.map((entry) => entry.history_entry.urn),
      ).toEqual([
        pointerHistoryUrn('ref', 'main', 2),
        pointerHistoryUrn('workspace', 'ws-1', 2),
        pointerHistoryUrn('workspace', 'ws-1', 1),
        pointerHistoryUrn('ref', 'main', 1),
      ]);
      const validAt = await core.getPointerTimeline({
        valid_at: '2026-03-03T00:00:00Z',
      });
      expect(validAt.entries.map((entry) => entry.history_entry.urn)).not.toContain(
        pointerHistoryUrn('workspace', 'ws-1', 2),
      );

      for (const invalid of [
        { limit: 0 },
        { limit: 201 },
        { offset: -1 },
        { pointer_kind: 'tag' as never },
        { since: 'nope' },
        { since: '2026-03-05T00:00:00Z', until: '2026-03-01T00:00:00Z' },
        { pointer_name: '' },
        { pointer_name: 'x'.repeat(501) },
        { author: 'x'.repeat(201) },
      ]) {
        await expect(core.getPointerTimeline(invalid)).rejects.toMatchObject({
          code: 'TIME_AWARE_QUERY_INVALID',
        });
      }
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('sweeps due active workspaces in deterministic bounded order with append-only history', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'time-aware-workspace-sweep-'));
    try {
      const graph = new InMemoryGraphStore();
      const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
      const core = buildTimeAwareCore({ graph, cas }).service;
      const c0 = await core.createCommit({ commit_id: 'c0', author: 'alice', message: 'base' });

      const early = await core.createWorkspace({
        workspace_id: 'due-early',
        base_commit_urn: c0.value.urn,
        owner: 'alice',
        expires_at: '2000-01-01T00:00:00Z',
      });
      const late = await core.createWorkspace({
        workspace_id: 'due-late',
        base_commit_urn: c0.value.urn,
        owner: 'alice',
        expires_at: '2000-02-01T00:00:00Z',
      });
      const future = await core.createWorkspace({
        workspace_id: 'future',
        base_commit_urn: c0.value.urn,
        owner: 'alice',
        expires_at: '2999-01-01T00:00:00Z',
      });
      const noExpiry = await core.createWorkspace({
        workspace_id: 'no-expiry',
        base_commit_urn: c0.value.urn,
        owner: 'alice',
      });
      const promoted = await core.createWorkspace({
        workspace_id: 'promoted-due',
        base_commit_urn: c0.value.urn,
        owner: 'alice',
        expires_at: '2000-01-01T00:00:00Z',
      });
      await core.transitionWorkspace({
        workspace_id: 'promoted-due',
        status: 'promoted',
        author: 'bob',
        expected_version: 1,
      });
      const malformedUrn = workspaceUrn('malformed-expiry');
      await graph.upsertNode({
        urn: malformedUrn,
        entity_type: 'WORKSPACE',
        properties: {
          workspace_id: 'malformed-expiry',
          owner: 'alice',
          status: 'active',
          pointer_version: 1,
          expires_at: 'not-a-date',
        },
      });
      await graph.upsertEdge({
        from_urn: malformedUrn,
        to_urn: c0.value.urn,
        predicate: 'sg:basedOnCommit',
        properties: {},
      });

      await expect(
        core.expireDueWorkspaces({ author: 'sweeper', as_of: 'not-a-date' }),
      ).rejects.toMatchObject({ code: 'TIME_AWARE_TEMPORAL_INVALID' });
      await expect(
        core.expireDueWorkspaces({ author: 'sweeper', limit: 0 }),
      ).rejects.toMatchObject({ code: 'TIME_AWARE_TEMPORAL_INVALID' });
      await expect(
        core.expireDueWorkspaces({ author: 'sweeper', limit: 201 }),
      ).rejects.toMatchObject({ code: 'TIME_AWARE_TEMPORAL_INVALID' });
      await expect(
        core.expireDueWorkspaces({ author: '' }),
      ).rejects.toMatchObject({ code: 'TIME_AWARE_TEMPORAL_INVALID' });

      const first = await core.expireDueWorkspaces({
        author: 'sweeper',
        as_of: '2026-01-01T00:00:00Z',
        limit: 1,
      });
      expect(first).toMatchObject({
        as_of: '2026-01-01T00:00:00Z',
        limit: 1,
        due_count: 2,
        expired_count: 1,
        skipped_count: 0,
        has_more: true,
      });
      expect(first.expired.map((entry) => entry.workspace.urn)).toEqual([early.value.urn]);
      expect(first.expired[0]).toMatchObject({
        pointer_version: 2,
        changed: true,
        workspace: {
          properties: { status: 'expired', pointer_version: 2 },
        },
        history_entry: {
          urn: 'urn:sg:pointer-history:workspace:due-early:v2',
          properties: {
            operation: 'transition',
            previous_status: 'active',
            status: 'expired',
            author: 'sweeper',
          },
        },
      });

      const second = await core.expireDueWorkspaces({
        author: 'sweeper',
        as_of: '2026-01-01T00:00:00Z',
        limit: 1,
      });
      expect(second).toMatchObject({
        due_count: 1,
        expired_count: 1,
        skipped_count: 0,
        has_more: false,
      });
      expect(second.expired.map((entry) => entry.workspace.urn)).toEqual([late.value.urn]);

      const replay = await core.expireDueWorkspaces({
        author: 'sweeper',
        as_of: '2026-01-01T00:00:00Z',
      });
      expect(replay).toMatchObject({
        due_count: 0,
        expired_count: 0,
        skipped_count: 0,
        has_more: false,
        expired: [],
        skipped: [],
      });

      await expect(core.getWorkspace({ workspace_urn: early.value.urn })).resolves.toMatchObject({
        properties: { status: 'expired', pointer_version: 2 },
      });
      await expect(core.getWorkspace({ workspace_urn: late.value.urn })).resolves.toMatchObject({
        properties: { status: 'expired', pointer_version: 2 },
      });
      await expect(core.getWorkspaceHistory({ workspace_urn: late.value.urn })).resolves.toMatchObject({
        pointer_version: 2,
        history: [
          { properties: { pointer_version: 1, status: 'active' } },
          { properties: { pointer_version: 2, status: 'expired' } },
        ],
      });
      await expect(core.getWorkspace({ workspace_urn: future.value.urn })).resolves.toMatchObject({
        properties: { status: 'active' },
      });
      await expect(core.getWorkspace({ workspace_urn: noExpiry.value.urn })).resolves.toMatchObject({
        properties: { status: 'active' },
      });
      await expect(core.getWorkspace({ workspace_urn: promoted.value.urn })).resolves.toMatchObject({
        properties: { status: 'promoted', pointer_version: 2 },
      });
      await expect(core.getWorkspace({ workspace_urn: malformedUrn })).resolves.toMatchObject({
        properties: { status: 'active', expires_at: 'not-a-date' },
      });

      const futureSweep = await core.expireDueWorkspaces({
        author: 'sweeper',
        as_of: '3000-01-01T00:00:00Z',
      });
      expect(futureSweep.expired.map((entry) => entry.workspace.urn)).toEqual([future.value.urn]);
      expect(futureSweep.due_count).toBe(1);
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

});
