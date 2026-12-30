import { describe, expect, it } from 'vitest';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';

async function buildTestApp() {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
    TIME_AWARE_GRAPH_BACKEND: 'memory',
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Time Writer' });
  return { app: buildApp(deps), deps, token };
}

describe('time-aware routes', () => {
  it('serves navigation details, filtered lists, and draft workspace creation', async () => {
    const { app, deps, token } = await buildTestApp();

    const commits = await app.request('/v1/time-aware/commits');
    expect(commits.status).toBe(200);
    await expect(commits.json()).resolves.toEqual({ commits: [] });

    const refs = await app.request('/v1/time-aware/refs');
    expect(refs.status).toBe(200);
    await expect(refs.json()).resolves.toEqual({ refs: [] });

    const manifest = await deps.timeAwareCore.createArtifactManifest({
      manifest_id: 'manifest-1',
      author: 'pablo',
      artifact_blobs: [{ content: 'hello', encoding: 'utf8' }],
    });
    await deps.timeAwareCore.createArtifactManifest({
      manifest_id: 'manifest-2',
      author: 'pablo',
      artifact_blobs: [{ content: 'orphan', encoding: 'utf8' }],
    });
    const parent = await deps.timeAwareCore.createCommit({
      commit_id: 'c0',
      author: 'pablo',
      message: 'parent commit',
      transaction_time: '2026-03-01T00:00:00Z',
      valid_from: '2026-03-01T00:00:00Z',
      valid_to: '2026-03-05T00:00:00Z',
    });
    const commit = await deps.timeAwareCore.createCommit({
      commit_id: 'c1',
      author: 'pablo',
      message: 'seed commit',
      parent_commit_urns: [parent.value.urn],
      manifest_urns: [manifest.value.urn],
      transaction_time: '2026-03-05T00:00:00Z',
      valid_from: '2026-03-05T00:00:00Z',
    });
    await deps.timeAwareCore.createRef({
      ref_name: 'main',
      commit_urn: commit.value.urn,
      author: 'pablo',
    });
    await deps.timeAwareCore.createTag({
      tag_name: 'release-1',
      commit_urn: commit.value.urn,
      author: 'pablo',
    });

    const draftWorkspace = await app.request('/v1/time-aware/refs/main/workspaces/team-alpha/draft', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        owner: 'alpha',
        promotion_path: 'main>approved',
      }),
    });

    expect(draftWorkspace.status).toBe(201);
    await expect(draftWorkspace.json()).resolves.toMatchObject({
      created: true,
      workspace: {
        urn: 'urn:sg:workspace:team-alpha',
        properties: {
          workspace_id: 'team-alpha',
          owner: 'alpha',
          promotion_path: 'main>approved',
        },
      },
    });

    const workspaces = await app.request('/v1/time-aware/workspaces');
    expect(workspaces.status).toBe(200);
    await expect(workspaces.json()).resolves.toMatchObject({
      workspaces: [
        {
          urn: 'urn:sg:workspace:team-alpha',
        },
      ],
    });

    const commitDetails = await app.request('/v1/time-aware/commits/c1');
    expect(commitDetails.status).toBe(200);
    await expect(commitDetails.json()).resolves.toMatchObject({
      commit: { urn: 'urn:sg:commit:c1' },
      parent_commits: [{ urn: 'urn:sg:commit:c0' }],
      manifests: [{ urn: 'urn:sg:artifact-manifest:manifest-1' }],
      blobs: [{ urn: 'urn:sg:artifact-blob:sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824' }],
      refs: [{ urn: 'urn:sg:ref:main' }],
      tags: [{ urn: 'urn:sg:tag:release-1' }],
      workspaces: [{ urn: 'urn:sg:workspace:team-alpha' }],
    });

    const refDetails = await app.request('/v1/time-aware/refs/main');
    expect(refDetails.status).toBe(200);
    await expect(refDetails.json()).resolves.toMatchObject({
      ref: { urn: 'urn:sg:ref:main' },
      target_commit: { urn: 'urn:sg:commit:c1' },
      target_commit_parents: [{ urn: 'urn:sg:commit:c0' }],
    });

    const tagDetails = await app.request('/v1/time-aware/tags/release-1');
    expect(tagDetails.status).toBe(200);
    await expect(tagDetails.json()).resolves.toMatchObject({
      tag: { urn: 'urn:sg:tag:release-1' },
      target_commit: { urn: 'urn:sg:commit:c1' },
    });

    const workspaceDetails = await app.request('/v1/time-aware/workspaces/team-alpha');
    expect(workspaceDetails.status).toBe(200);
    await expect(workspaceDetails.json()).resolves.toMatchObject({
      workspace: { urn: 'urn:sg:workspace:team-alpha' },
      base_commit: { urn: 'urn:sg:commit:c1' },
    });

    const filteredRefs = await app.request('/v1/time-aware/refs?commit_urn=urn:sg:commit:c1');
    expect(filteredRefs.status).toBe(200);
    await expect(filteredRefs.json()).resolves.toMatchObject({
      refs: [{ urn: 'urn:sg:ref:main' }],
    });

    const filteredTags = await app.request('/v1/time-aware/tags?commit_urn=urn:sg:commit:c1');
    expect(filteredTags.status).toBe(200);
    await expect(filteredTags.json()).resolves.toMatchObject({
      tags: [{ urn: 'urn:sg:tag:release-1' }],
    });

    const filteredWorkspaces = await app.request('/v1/time-aware/workspaces?base_commit_urn=urn:sg:commit:c1');
    expect(filteredWorkspaces.status).toBe(200);
    await expect(filteredWorkspaces.json()).resolves.toMatchObject({
      workspaces: [{ urn: 'urn:sg:workspace:team-alpha' }],
    });

    const temporalCommits = await app.request(
      '/v1/time-aware/commits?valid_at=2026-03-03T00:00:00Z&transaction_as_of=2026-03-10T00:00:00Z',
    );
    expect(temporalCommits.status).toBe(200);
    await expect(temporalCommits.json()).resolves.toMatchObject({
      commits: [{ urn: 'urn:sg:commit:c0' }],
    });

    const temporalRefs = await app.request(
      '/v1/time-aware/refs?valid_at=2026-03-03T00:00:00Z&transaction_as_of=2026-03-10T00:00:00Z',
    );
    expect(temporalRefs.status).toBe(200);
    await expect(temporalRefs.json()).resolves.toEqual({ refs: [] });

    const temporalCommitDetails = await app.request(
      '/v1/time-aware/commits/c1?transaction_as_of=2026-03-04T00:00:00Z',
    );
    expect(temporalCommitDetails.status).toBe(404);

    const invalidTemporalRefs = await app.request('/v1/time-aware/refs?valid_at=not-a-date');
    expect(invalidTemporalRefs.status).toBe(400);
  });

  it('moves refs with optimistic history and serves read-only pointer history', async () => {
    const { app, deps, token } = await buildTestApp();
    const headers = {
      'content-type': 'application/json',
      Authorization: `Bearer ${token}`,
    };
    const c0 = await deps.timeAwareCore.createCommit({
      commit_id: 'c0',
      author: 'pablo',
      message: 'base',
    });
    const c1 = await deps.timeAwareCore.createCommit({
      commit_id: 'c1',
      author: 'pablo',
      message: 'next',
      parent_commit_urns: [c0.value.urn],
    });
    await deps.timeAwareCore.createRef({
      ref_name: 'main',
      commit_urn: c0.value.urn,
      author: 'pablo',
      transaction_time: '2026-03-01T00:00:00Z',
      valid_from: '2026-03-01T00:00:00Z',
    });

    const initialHistory = await app.request('/v1/time-aware/refs/main/history');
    expect(initialHistory.status).toBe(200);
    await expect(initialHistory.json()).resolves.toMatchObject({
      ref: { urn: 'urn:sg:ref:main' },
      pointer_version: 1,
      history: [
        {
          urn: 'urn:sg:pointer-history:ref:main:v1',
          properties: {
            pointer_version: 1,
            operation: 'create',
            previous_target_urn: null,
            target_commit_urn: c0.value.urn,
          },
        },
      ],
    });

    const missingTokenMove = await app.request('/v1/time-aware/refs/main/move', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        commit_urn: c1.value.urn,
        author: 'bob',
        expected_version: 1,
      }),
    });
    expect(missingTokenMove.status).toBe(401);

    const { token: readOnlyToken } = await deps.apiKeys.create({
      owner_label: 'read only',
      scopes: ['read'],
    });
    const scopedMove = await app.request('/v1/time-aware/refs/main/move', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        Authorization: `Bearer ${readOnlyToken}`,
      },
      body: JSON.stringify({
        commit_urn: c1.value.urn,
        author: 'bob',
        expected_version: 1,
      }),
    });
    expect(scopedMove.status).toBe(403);
    await expect(scopedMove.json()).resolves.toMatchObject({
      error: { code: 'INSUFFICIENT_SCOPE' },
    });

    for (const invalid of [
      {},
      { commit_urn: c1.value.urn, author: 'bob' },
      { commit_urn: c1.value.urn, author: 'bob', expected_version: 0 },
      { commit_urn: '', author: 'bob', expected_version: 1 },
    ]) {
      const bad = await app.request('/v1/time-aware/refs/main/move', {
        method: 'POST',
        headers,
        body: JSON.stringify(invalid),
      });
      expect(bad.status).toBe(400);
      await expect(bad.json()).resolves.toMatchObject({
        error: { code: 'VALIDATION_ERROR' },
      });
    }
    const invalidTemporal = await app.request('/v1/time-aware/refs/main/move', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        commit_urn: c1.value.urn,
        author: 'bob',
        expected_version: 1,
        valid_from: '',
      }),
    });
    expect(invalidTemporal.status).toBe(400);
    await expect(invalidTemporal.json()).resolves.toMatchObject({
      error: { code: 'TIME_AWARE_TEMPORAL_INVALID' },
    });

    const move = await app.request('/v1/time-aware/refs/main/move', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        commit_urn: c1.value.urn,
        author: 'bob',
        expected_version: 1,
        transaction_time: '2026-03-05T00:00:00Z',
        valid_from: '2026-03-05T00:00:00Z',
      }),
    });
    expect(move.status, await move.clone().text()).toBe(200);
    await expect(move.json()).resolves.toMatchObject({
      ref: {
        urn: 'urn:sg:ref:main',
        properties: { pointer_version: 2, author: 'bob' },
      },
      pointer_version: 2,
      moved: true,
      history_entry: {
        urn: 'urn:sg:pointer-history:ref:main:v2',
        properties: {
          pointer_version: 2,
          operation: 'move',
          previous_target_urn: c0.value.urn,
          target_commit_urn: c1.value.urn,
          author: 'bob',
        },
      },
    });
    const refAfter = await app.request('/v1/time-aware/refs/main');
    expect(refAfter.status).toBe(200);
    await expect(refAfter.json()).resolves.toMatchObject({
      target_commit: { urn: c1.value.urn },
    });

    const replay = await app.request('/v1/time-aware/refs/main/move', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        commit_urn: c1.value.urn,
        author: 'bob',
        expected_version: 1,
        transaction_time: '2026-03-05T00:00:00Z',
        valid_from: '2026-03-05T00:00:00Z',
      }),
    });
    expect(replay.status).toBe(200);
    await expect(replay.json()).resolves.toMatchObject({ pointer_version: 2, moved: false });

    const conflict = await app.request('/v1/time-aware/refs/main/move', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        commit_urn: c0.value.urn,
        author: 'carol',
        expected_version: 1,
      }),
    });
    expect(conflict.status).toBe(409);
    await expect(conflict.json()).resolves.toMatchObject({
      error: { code: 'REF_MOVE_CONFLICT' },
    });

    const missingCommit = await app.request('/v1/time-aware/refs/main/move', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        commit_urn: 'urn:sg:commit:missing',
        author: 'bob',
        expected_version: 2,
      }),
    });
    expect(missingCommit.status).toBe(404);
    await expect(missingCommit.json()).resolves.toMatchObject({
      error: { code: 'REF_TARGET_COMMIT_NOT_FOUND' },
    });

    const history = await app.request(
      '/v1/time-aware/refs/main/history?valid_at=2026-03-03T00:00:00Z&transaction_as_of=2026-03-10T00:00:00Z',
    );
    expect(history.status).toBe(200);
    await expect(history.json()).resolves.toMatchObject({
      ref: { urn: 'urn:sg:ref:main' },
      pointer_version: 2,
      history: [
        {
          urn: 'urn:sg:pointer-history:ref:main:v1',
          properties: { pointer_version: 1, target_commit_urn: c0.value.urn },
        },
      ],
    });
    const missingHistory = await app.request('/v1/time-aware/refs/missing/history');
    expect(missingHistory.status).toBe(404);
    await expect(missingHistory.json()).resolves.toMatchObject({
      error: { code: 'REF_NOT_FOUND' },
    });
  });

  it('moves and reads history for ref names containing slashes', async () => {
    const { app, deps, token } = await buildTestApp();
    const headers = { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
    const c0 = await deps.timeAwareCore.createCommit({
      commit_id: 'c0',
      author: 'pablo',
      message: 'base',
    });
    const c1 = await deps.timeAwareCore.createCommit({
      commit_id: 'c1',
      author: 'pablo',
      message: 'next',
      parent_commit_urns: [c0.value.urn],
    });
    await deps.timeAwareCore.createRef({
      ref_name: 'refs/heads/main',
      commit_urn: c0.value.urn,
      author: 'pablo',
    });

    const move = await app.request('/v1/time-aware/refs/refs%2Fheads%2Fmain/move', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        commit_urn: c1.value.urn,
        author: 'bob',
        expected_version: 1,
      }),
    });
    expect(move.status).toBe(200);
    await expect(move.json()).resolves.toMatchObject({
      pointer_version: 2,
      moved: true,
      history_entry: { urn: 'urn:sg:pointer-history:ref:refs%2Fheads%2Fmain:v2' },
    });

    const history = await app.request('/v1/time-aware/refs/refs%2Fheads%2Fmain/history');
    expect(history.status).toBe(200);
    await expect(history.json()).resolves.toMatchObject({
      pointer_version: 2,
      history: [
        {
          urn: 'urn:sg:pointer-history:ref:refs%2Fheads%2Fmain:v1',
          properties: { pointer_name: 'refs/heads/main', target_commit_urn: c0.value.urn },
        },
        {
          urn: 'urn:sg:pointer-history:ref:refs%2Fheads%2Fmain:v2',
          properties: { pointer_name: 'refs/heads/main', target_commit_urn: c1.value.urn },
        },
      ],
    });
  });

  it('filters pointer lists/details by first-class pointer temporal metadata', async () => {
    const { app, deps, token } = await buildTestApp();
    const base = await deps.timeAwareCore.createCommit({
      commit_id: 'c0',
      author: 'pablo',
      message: 'base commit',
      transaction_time: '2026-03-01T00:00:00Z',
      valid_from: '2026-03-01T00:00:00Z',
      valid_to: '2026-04-01T00:00:00Z',
    });
    const next = await deps.timeAwareCore.createCommit({
      commit_id: 'c1',
      author: 'pablo',
      message: 'next commit',
      parent_commit_urns: [base.value.urn],
      transaction_time: '2026-03-05T00:00:00Z',
      valid_from: '2026-03-05T00:00:00Z',
    });
    await deps.timeAwareCore.createRef({
      ref_name: 'main',
      commit_urn: base.value.urn,
      author: 'pablo',
      transaction_time: '2026-03-02T00:00:00Z',
      valid_from: '2026-03-02T00:00:00Z',
      valid_to: '2026-03-04T00:00:00Z',
    });
    await deps.timeAwareCore.createTag({
      tag_name: 'release-1',
      commit_urn: next.value.urn,
      author: 'pablo',
      transaction_time: '2026-03-06T00:00:00Z',
      valid_from: '2026-03-06T00:00:00Z',
      valid_to: '2026-03-08T00:00:00Z',
    });
    await deps.timeAwareCore.createRef({
      ref_name: 'future',
      commit_urn: next.value.urn,
      author: 'pablo',
      transaction_time: '2026-03-01T00:00:00Z',
      valid_from: '2026-03-01T00:00:00Z',
      valid_to: '2026-03-04T00:00:00Z',
    });
    await deps.timeAwareCore.createWorkspace({
      workspace_id: 'team-future',
      base_commit_urn: next.value.urn,
      owner: 'future',
      transaction_time: '2026-03-01T00:00:00Z',
      valid_from: '2026-03-01T00:00:00Z',
      valid_to: '2026-03-04T00:00:00Z',
    });

    const draft = await app.request('/v1/time-aware/refs/main/workspaces/team-alpha/draft', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        owner: 'alpha',
        promotion_path: 'main>approved',
        transaction_time: '2026-03-02T00:00:00Z',
        valid_from: '2026-03-02T00:00:00Z',
        valid_to: '2026-03-04T00:00:00Z',
      }),
    });
    expect(draft.status).toBe(201);
    await expect(draft.json()).resolves.toMatchObject({
      created: true,
      workspace: {
        urn: 'urn:sg:workspace:team-alpha',
        properties: {
          workspace_id: 'team-alpha',
          owner: 'alpha',
          transaction_time: '2026-03-02T00:00:00Z',
          valid_from: '2026-03-02T00:00:00Z',
          valid_to: '2026-03-04T00:00:00Z',
        },
      },
    });
    const draftReplay = await app.request('/v1/time-aware/refs/main/workspaces/team-alpha/draft', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        owner: 'alpha',
        promotion_path: 'main>approved',
        transaction_time: '2026-03-02T00:00:00Z',
        valid_from: '2026-03-02T00:00:00Z',
        valid_to: '2026-03-04T00:00:00Z',
      }),
    });
    expect(draftReplay.status).toBe(200);
    await expect(draftReplay.json()).resolves.toMatchObject({
      created: false,
      workspace: {
        urn: 'urn:sg:workspace:team-alpha',
        properties: { valid_from: '2026-03-02T00:00:00Z' },
      },
    });

    const refsVisible = await app.request(
      '/v1/time-aware/refs?valid_at=2026-03-03T00:00:00Z&transaction_as_of=2026-03-10T00:00:00Z',
    );
    await expect(refsVisible.json()).resolves.toMatchObject({
      refs: [{ urn: 'urn:sg:ref:main' }],
    });
    const refsHiddenByPointerWindow = await app.request(
      '/v1/time-aware/refs?valid_at=2026-03-04T00:00:00Z&transaction_as_of=2026-03-10T00:00:00Z',
    );
    await expect(refsHiddenByPointerWindow.json()).resolves.toEqual({ refs: [] });
    const refsHiddenByPointerTransaction = await app.request(
      '/v1/time-aware/refs?valid_at=2026-03-03T00:00:00Z&transaction_as_of=2026-03-01T00:00:00Z',
    );
    await expect(refsHiddenByPointerTransaction.json()).resolves.toEqual({ refs: [] });

    const tagsVisible = await app.request(
      '/v1/time-aware/tags?valid_at=2026-03-07T00:00:00Z&transaction_as_of=2026-03-10T00:00:00Z',
    );
    await expect(tagsVisible.json()).resolves.toMatchObject({
      tags: [{ urn: 'urn:sg:tag:release-1' }],
    });
    const tagsHiddenByPointerWindow = await app.request(
      '/v1/time-aware/tags?valid_at=2026-03-05T00:00:00Z&transaction_as_of=2026-03-10T00:00:00Z',
    );
    await expect(tagsHiddenByPointerWindow.json()).resolves.toEqual({ tags: [] });

    const workspacesVisible = await app.request(
      '/v1/time-aware/workspaces?valid_at=2026-03-03T00:00:00Z&transaction_as_of=2026-03-10T00:00:00Z',
    );
    await expect(workspacesVisible.json()).resolves.toMatchObject({
      workspaces: [{ urn: 'urn:sg:workspace:team-alpha' }],
    });
    const workspacesHiddenByPointerTransaction = await app.request(
      '/v1/time-aware/workspaces?valid_at=2026-03-03T00:00:00Z&transaction_as_of=2026-03-01T00:00:00Z',
    );
    await expect(workspacesHiddenByPointerTransaction.json()).resolves.toEqual({ workspaces: [] });

    const refVisible = await app.request(
      '/v1/time-aware/refs/main?valid_at=2026-03-03T00:00:00Z',
    );
    expect(refVisible.status).toBe(200);
    await expect(refVisible.json()).resolves.toMatchObject({
      ref: {
        urn: 'urn:sg:ref:main',
        properties: { transaction_time: '2026-03-02T00:00:00Z' },
      },
    });
    const refHidden = await app.request(
      '/v1/time-aware/refs/main?valid_at=2026-03-04T00:00:00Z',
    );
    expect(refHidden.status).toBe(404);
    await expect(refHidden.json()).resolves.toMatchObject({
      error: { code: 'REF_NOT_FOUND' },
    });
    const refInvalid = await app.request('/v1/time-aware/refs/main?valid_at=not-a-date');
    expect(refInvalid.status).toBe(400);
    const refHiddenTarget = await app.request(
      '/v1/time-aware/refs/future?valid_at=2026-03-03T00:00:00Z',
    );
    expect(refHiddenTarget.status).toBe(404);
    await expect(refHiddenTarget.json()).resolves.toMatchObject({
      error: { code: 'REF_NOT_FOUND' },
    });
    const workspaceHiddenBase = await app.request(
      '/v1/time-aware/workspaces/team-future?valid_at=2026-03-03T00:00:00Z',
    );
    expect(workspaceHiddenBase.status).toBe(404);
    await expect(workspaceHiddenBase.json()).resolves.toMatchObject({
      error: { code: 'WORKSPACE_NOT_FOUND' },
    });

    const tagVisible = await app.request(
      '/v1/time-aware/tags/release-1?valid_at=2026-03-07T00:00:00Z',
    );
    expect(tagVisible.status).toBe(200);
    const tagHidden = await app.request(
      '/v1/time-aware/tags/release-1?valid_at=2026-03-05T00:00:00Z',
    );
    expect(tagHidden.status).toBe(404);
    await expect(tagHidden.json()).resolves.toMatchObject({
      error: { code: 'TAG_NOT_FOUND' },
    });

    const workspaceVisible = await app.request(
      '/v1/time-aware/workspaces/team-alpha?transaction_as_of=2026-03-10T00:00:00Z',
    );
    expect(workspaceVisible.status).toBe(200);
    await expect(workspaceVisible.json()).resolves.toMatchObject({
      workspace: {
        urn: 'urn:sg:workspace:team-alpha',
        properties: { valid_to: '2026-03-04T00:00:00Z' },
      },
    });
    const workspaceHidden = await app.request(
      '/v1/time-aware/workspaces/team-alpha?transaction_as_of=2026-03-01T00:00:00Z',
    );
    expect(workspaceHidden.status).toBe(404);
    await expect(workspaceHidden.json()).resolves.toMatchObject({
      error: { code: 'WORKSPACE_NOT_FOUND' },
    });

    const emptyWindowDraft = await app.request(
      '/v1/time-aware/refs/main/workspaces/team-beta/draft',
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          owner: 'beta',
          valid_from: '2026-03-03T00:00:00Z',
          valid_to: '2026-03-03T00:00:00Z',
        }),
      },
    );
    expect(emptyWindowDraft.status).toBe(400);
    await expect(emptyWindowDraft.json()).resolves.toMatchObject({
      error: { code: 'TIME_AWARE_TEMPORAL_INVALID' },
    });
    const invalidDateDraft = await app.request(
      '/v1/time-aware/refs/main/workspaces/team-gamma/draft',
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          owner: 'gamma',
          transaction_time: 'not-a-date',
        }),
      },
    );
    expect(invalidDateDraft.status).toBe(400);
    await expect(invalidDateDraft.json()).resolves.toMatchObject({
      error: { code: 'TIME_AWARE_TEMPORAL_INVALID' },
    });
    const overlongDateDraft = await app.request(
      '/v1/time-aware/refs/main/workspaces/team-delta/draft',
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          owner: 'delta',
          valid_from: '2026-03-01T00:00:00Z'.padEnd(101, ' '),
        }),
      },
    );
    expect(overlongDateDraft.status).toBe(400);
    await expect(overlongDateDraft.json()).resolves.toMatchObject({
      error: { code: 'TIME_AWARE_TEMPORAL_INVALID' },
    });
    for (const [workspaceId, body] of [
      ['team-epsilon', { owner: 'epsilon', valid_from: '' }],
      [
        'team-zeta',
        {
          owner: 'zeta',
          valid_from: '',
          valid_to: '2026-03-04T00:00:00Z',
        },
      ],
    ] as const) {
      const emptyTemporalDraft = await app.request(
        `/v1/time-aware/refs/main/workspaces/${workspaceId}/draft`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify(body),
        },
      );
      expect(emptyTemporalDraft.status).toBe(400);
      await expect(emptyTemporalDraft.json()).resolves.toMatchObject({
        error: { code: 'TIME_AWARE_TEMPORAL_INVALID' },
      });
    }
  });

  it('explains retention-root lineage analysis', async () => {
    const { app, deps, token } = await buildTestApp();

    const manifestParent = await deps.timeAwareCore.createArtifactManifest({
      manifest_id: 'manifest-1',
      author: 'pablo',
      artifact_blobs: [{ content: 'hello', encoding: 'utf8' }],
    });
    const manifestCommit = await deps.timeAwareCore.createArtifactManifest({
      manifest_id: 'manifest-2',
      author: 'pablo',
      artifact_blobs: [{ content: 'world', encoding: 'utf8' }],
    });
    await deps.timeAwareCore.createArtifactManifest({
      manifest_id: 'manifest-3',
      author: 'pablo',
      artifact_blobs: [{ content: 'orphan', encoding: 'utf8' }],
    });

    const parent = await deps.timeAwareCore.createCommit({
      commit_id: 'c10',
      author: 'pablo',
      message: 'older commit',
      manifest_urns: [manifestParent.value.urn],
      transaction_time: '2026-03-01T00:00:00Z',
      valid_from: '2026-03-01T00:00:00Z',
    });
    const commit = await deps.timeAwareCore.createCommit({
      commit_id: 'c11',
      author: 'pablo',
      message: 'current commit',
      parent_commit_urns: [parent.value.urn],
      manifest_urns: [manifestCommit.value.urn],
      transaction_time: '2026-03-12T00:00:00Z',
      valid_from: '2026-03-12T00:00:00Z',
    });
    await deps.timeAwareCore.createRef({
      ref_name: 'stable',
      commit_urn: commit.value.urn,
      author: 'pablo',
    });
    await deps.timeAwareCore.createTag({
      tag_name: 'release-11',
      commit_urn: parent.value.urn,
      author: 'pablo',
    });
    await deps.timeAwareCore.createWorkspace({
      workspace_id: 'ops',
      base_commit_urn: commit.value.urn,
      owner: 'ops',
    });
    await deps.timeAwareCore.createRetentionRoot({
      root_id: 'root-1',
      root_kind: 'release',
      commit_urns: [commit.value.urn],
    });
    await deps.timeAwareCore.createRetentionRoot({
      root_id: 'root-2',
      root_kind: 'secondary',
      commit_urns: [parent.value.urn],
    });

    const analysis = await app.request('/v1/time-aware/retention-roots/root-1/analysis');
    expect(analysis.status).toBe(200);
    await expect(analysis.json()).resolves.toMatchObject({
      retention_root: { urn: 'urn:sg:retention-root:root-1' },
      direct_commits: [{ urn: 'urn:sg:commit:c11' }],
      reachable_commits: [{ urn: 'urn:sg:commit:c10' }, { urn: 'urn:sg:commit:c11' }],
      reachable_manifests: [
        { urn: 'urn:sg:artifact-manifest:manifest-1' },
        { urn: 'urn:sg:artifact-manifest:manifest-2' },
      ],
      direct_blobs: [],
      reachable_blobs: [
        { urn: 'urn:sg:artifact-blob:sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824' },
        { urn: 'urn:sg:artifact-blob:sha256:486ea46224d1bb4fb680f34f7c9ad96a8f24ec88be73ea8e5a6c65260e9cb8a7' },
      ],
      refs: [{ urn: 'urn:sg:ref:stable' }],
      tags: [{ urn: 'urn:sg:tag:release-11' }],
      workspaces: [{ urn: 'urn:sg:workspace:ops' }],
    });

    const temporalAnalysis = await app.request(
      '/v1/time-aware/retention-roots/root-1/analysis?valid_at=2026-03-10T00:00:00Z&transaction_as_of=2026-03-10T00:00:00Z',
    );
    expect(temporalAnalysis.status).toBe(200);
    await expect(temporalAnalysis.json()).resolves.toMatchObject({
      retention_root: { urn: 'urn:sg:retention-root:root-1' },
      direct_commits: [],
      reachable_commits: [],
      reachable_manifests: [],
      direct_blobs: [],
      reachable_blobs: [],
      refs: [],
      workspaces: [],
    });

    const manifestDetails = await app.request('/v1/time-aware/manifests/manifest-2');
    expect(manifestDetails.status).toBe(200);
    await expect(manifestDetails.json()).resolves.toMatchObject({
      manifest: { urn: 'urn:sg:artifact-manifest:manifest-2' },
      blobs: [
        {
          urn: 'urn:sg:artifact-blob:sha256:486ea46224d1bb4fb680f34f7c9ad96a8f24ec88be73ea8e5a6c65260e9cb8a7',
        },
      ],
      included_by_commits: [{ urn: 'urn:sg:commit:c11' }],
    });
    const orphanManifestDetails = await app.request('/v1/time-aware/manifests/manifest-3');
    expect(orphanManifestDetails.status).toBe(200);
    await expect(orphanManifestDetails.json()).resolves.toMatchObject({
      manifest: { urn: 'urn:sg:artifact-manifest:manifest-3' },
      included_by_commits: [],
    });
    const missingManifest = await app.request('/v1/time-aware/manifests/missing');
    expect(missingManifest.status).toBe(404);
    await expect(missingManifest.json()).resolves.toMatchObject({
      error: { code: 'ARTIFACT_MANIFEST_NOT_FOUND' },
    });

    const createGcJob = await app.request('/v1/time-aware/gc-jobs', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        job_id: 'job-retention',
        author: 'pablo',
        retention_root_ids: ['root-1'],
        grace_period_days: 3,
      }),
    });
    expect(createGcJob.status).toBe(201);
    const plannedGcJob = await app.request('/v1/time-aware/gc-jobs/job-retention');
    expect(plannedGcJob.status).toBe(200);
    await expect(plannedGcJob.json()).resolves.toMatchObject({
      gc_job: {
        urn: 'urn:sg:gc-job:job-retention',
        properties: { status: 'planned', grace_period_days: 3 },
      },
      retention_roots: [{ urn: 'urn:sg:retention-root:root-1' }],
    });
    const executeGcJob = await app.request('/v1/time-aware/gc-jobs/job-retention/execute', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ author: 'pablo' }),
    });
    expect(executeGcJob.status).toBe(200);
    const executedGcJob = await app.request('/v1/time-aware/gc-jobs/job-retention');
    expect(executedGcJob.status).toBe(200);
    await expect(executedGcJob.json()).resolves.toMatchObject({
      gc_job: {
        urn: 'urn:sg:gc-job:job-retention',
        properties: {
          status: 'completed',
          execution_mode: 'plan_only',
          analyzed_root_count: 1,
        },
      },
      retention_roots: [{ urn: 'urn:sg:retention-root:root-1' }],
    });
    const missingGcJob = await app.request('/v1/time-aware/gc-jobs/missing');
    expect(missingGcJob.status).toBe(404);
    await expect(missingGcJob.json()).resolves.toMatchObject({
      error: { code: 'GC_JOB_NOT_FOUND' },
    });

    const gcPlan = await app.request('/v1/time-aware/retention-roots/root-1/gc-plan');
    expect(gcPlan.status).toBe(200);
    await expect(gcPlan.json()).resolves.toMatchObject({
      retention_root: { urn: 'urn:sg:retention-root:root-1' },
      candidate_manifests: [
        {
          object: { urn: 'urn:sg:artifact-manifest:manifest-3' },
        },
      ],
      blockers: [
        { blocker_kind: 'REF', blocker: { urn: 'urn:sg:ref:stable' } },
        { blocker_kind: 'RETENTION_ROOT', blocker: { urn: 'urn:sg:retention-root:root-2' } },
        { blocker_kind: 'TAG', blocker: { urn: 'urn:sg:tag:release-11' } },
        { blocker_kind: 'WORKSPACE', blocker: { urn: 'urn:sg:workspace:ops' } },
      ],
    });
  });
  it('transitions workspace lifecycle and serves read-only workspace history', async () => {
    const { app, deps, token } = await buildTestApp();
    const headers = {
      'content-type': 'application/json',
      Authorization: `Bearer ${token}`,
    };
    const c0 = await deps.timeAwareCore.createCommit({
      commit_id: 'c0',
      author: 'pablo',
      message: 'base',
    });
    await deps.timeAwareCore.createWorkspace({
      workspace_id: 'team-alpha',
      base_commit_urn: c0.value.urn,
      owner: 'pablo',
      promotion_path: 'main>approved',
    });

    const initialHistory = await app.request('/v1/time-aware/workspaces/team-alpha/history');
    expect(initialHistory.status).toBe(200);
    await expect(initialHistory.json()).resolves.toMatchObject({
      workspace: {
        urn: 'urn:sg:workspace:team-alpha',
        properties: { status: 'active', pointer_version: 1 },
      },
      pointer_version: 1,
      history: [
        {
          urn: 'urn:sg:pointer-history:workspace:team-alpha:v1',
          properties: {
            pointer_kind: 'WORKSPACE',
            pointer_version: 1,
            operation: 'create',
            status: 'active',
          },
        },
      ],
    });

    const sameStateTransition = await app.request(
      '/v1/time-aware/workspaces/team-alpha/transition',
      {
        method: 'POST',
        headers,
        body: JSON.stringify({
          status: 'active',
          author: 'bob',
          expected_version: 1,
        }),
      },
    );
    expect(sameStateTransition.status).toBe(409);
    await expect(sameStateTransition.json()).resolves.toMatchObject({
      error: { code: 'WORKSPACE_LIFECYCLE_CONFLICT' },
    });

    const missingToken = await app.request('/v1/time-aware/workspaces/team-alpha/transition', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        status: 'promoted',
        author: 'bob',
        expected_version: 1,
      }),
    });
    expect(missingToken.status).toBe(401);

    const { token: readOnlyToken } = await deps.apiKeys.create({
      owner_label: 'read only',
      scopes: ['read'],
    });
    const readOnly = await app.request('/v1/time-aware/workspaces/team-alpha/transition', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        Authorization: `Bearer ${readOnlyToken}`,
      },
      body: JSON.stringify({
        status: 'promoted',
        author: 'bob',
        expected_version: 1,
      }),
    });
    expect(readOnly.status).toBe(403);

    const invalidPayload = await app.request('/v1/time-aware/workspaces/team-alpha/transition', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        status: 'deleted',
        author: 'bob',
        expected_version: 1,
      }),
    });
    expect(invalidPayload.status).toBe(400);

    const transition = await app.request('/v1/time-aware/workspaces/team-alpha/transition', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        status: 'promoted',
        author: 'bob',
        expected_version: 1,
        promotion_path: 'main>published',
        transaction_time: '2026-03-05T00:00:00Z',
        valid_from: '2026-03-05T00:00:00Z',
      }),
    });
    expect(transition.status).toBe(200);
    await expect(transition.json()).resolves.toMatchObject({
      workspace: {
        urn: 'urn:sg:workspace:team-alpha',
        properties: {
          status: 'promoted',
          pointer_version: 2,
          promotion_path: 'main>published',
        },
      },
      pointer_version: 2,
      changed: true,
      history_entry: {
        urn: 'urn:sg:pointer-history:workspace:team-alpha:v2',
        properties: {
          operation: 'transition',
          previous_status: 'active',
          status: 'promoted',
          author: 'bob',
        },
      },
    });

    const replay = await app.request('/v1/time-aware/workspaces/team-alpha/transition', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        status: 'promoted',
        author: 'bob',
        expected_version: 1,
        promotion_path: 'main>published',
        transaction_time: '2026-03-05T00:00:00Z',
        valid_from: '2026-03-05T00:00:00Z',
      }),
    });
    expect(replay.status).toBe(200);
    await expect(replay.json()).resolves.toMatchObject({
      changed: false,
      pointer_version: 2,
      history_entry: { urn: 'urn:sg:pointer-history:workspace:team-alpha:v2' },
    });

    const stale = await app.request('/v1/time-aware/workspaces/team-alpha/transition', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        status: 'abandoned',
        author: 'carol',
        expected_version: 1,
      }),
    });
    expect(stale.status).toBe(409);
    await expect(stale.json()).resolves.toMatchObject({
      error: { code: 'WORKSPACE_LIFECYCLE_CONFLICT' },
    });

    const terminal = await app.request('/v1/time-aware/workspaces/team-alpha/transition', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        status: 'abandoned',
        author: 'carol',
        expected_version: 2,
      }),
    });
    expect(terminal.status).toBe(409);

    const history = await app.request('/v1/time-aware/workspaces/team-alpha/history');
    expect(history.status).toBe(200);
    await expect(history.json()).resolves.toMatchObject({
      pointer_version: 2,
      history: [
        { properties: { pointer_version: 1, status: 'active' } },
        { properties: { pointer_version: 2, status: 'promoted' } },
      ],
    });
    const earlyHistory = await app.request(
      '/v1/time-aware/workspaces/team-alpha/history?valid_at=2026-03-03T00:00:00Z&transaction_as_of=2026-03-10T00:00:00Z',
    );
    expect(earlyHistory.status).toBe(200);
    await expect(earlyHistory.json()).resolves.toMatchObject({
      pointer_version: 2,
      history: [{ properties: { pointer_version: 1 } }],
    });

    const sameState = await app.request('/v1/time-aware/workspaces/missing/transition', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        status: 'active',
        author: 'bob',
        expected_version: 1,
      }),
    });
    expect(sameState.status).toBe(404);

    const invalidTemporalTransition = await app.request(
      '/v1/time-aware/workspaces/team-alpha/transition',
      {
        method: 'POST',
        headers,
        body: JSON.stringify({
          status: 'abandoned',
          author: 'bob',
          expected_version: 2,
          valid_from: 'not-a-date',
        }),
      },
    );
    expect(invalidTemporalTransition.status).toBe(400);
    await expect(invalidTemporalTransition.json()).resolves.toMatchObject({
      error: { code: 'TIME_AWARE_TEMPORAL_INVALID' },
    });

    const encodedWorkspace = await deps.timeAwareCore.createWorkspace({
      workspace_id: 'team/alpha',
      base_commit_urn: c0.value.urn,
      owner: 'pablo',
    });
    const encoded = await app.request('/v1/time-aware/workspaces/team%2Falpha/history');
    expect(encoded.status).toBe(200);
    await expect(encoded.json()).resolves.toMatchObject({
      workspace: { urn: encodedWorkspace.value.urn },
      pointer_version: 1,
    });

    const missing = await app.request('/v1/time-aware/workspaces/missing/history');
    expect(missing.status).toBe(404);
    await expect(missing.json()).resolves.toMatchObject({
      error: { code: 'WORKSPACE_NOT_FOUND' },
    });
    const missingTransition = await app.request(
      '/v1/time-aware/workspaces/missing/transition',
      {
        method: 'POST',
        headers,
        body: JSON.stringify({
          status: 'abandoned',
          author: 'bob',
          expected_version: 1,
        }),
      },
    );
    expect(missingTransition.status).toBe(404);
    await expect(missingTransition.json()).resolves.toMatchObject({
      error: { code: 'WORKSPACE_NOT_FOUND' },
    });
  });

  it('expires workspaces only after expires_at with replay, history, and audit', async () => {
    const { app, deps, token } = await buildTestApp();
    const headers = {
      'content-type': 'application/json',
      Authorization: `Bearer ${token}`,
    };
    const c0 = await deps.timeAwareCore.createCommit({
      commit_id: 'c0-expiry',
      author: 'pablo',
      message: 'base',
    });
    await deps.timeAwareCore.createRef({
      ref_name: 'main-expiry',
      commit_urn: c0.value.urn,
      author: 'pablo',
    });

    const invalidCreate = await app.request('/v1/time-aware/workspaces', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        workspace_id: 'bad-expiry-http',
        base_commit_urn: c0.value.urn,
        owner: 'alpha',
        expires_at: 'not-a-date',
      }),
    });
    expect(invalidCreate.status).toBe(400);
    await expect(invalidCreate.json()).resolves.toMatchObject({
      error: { code: 'WORKSPACE_EXPIRY_INVALID' },
    });
    const invalidDraft = await app.request(
      '/v1/time-aware/refs/main-expiry/workspaces/bad-draft-expiry/draft',
      {
        method: 'POST',
        headers,
        body: JSON.stringify({ owner: 'alpha', expires_at: 'not-a-date' }),
      },
    );
    expect(invalidDraft.status).toBe(400);
    await expect(invalidDraft.json()).resolves.toMatchObject({
      error: { code: 'WORKSPACE_EXPIRY_INVALID' },
    });

    const futureCreate = await app.request('/v1/time-aware/workspaces', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        workspace_id: 'future-expiry-http',
        base_commit_urn: c0.value.urn,
        owner: 'alpha',
        expires_at: '2999-01-01T00:00:00Z',
      }),
    });
    expect(futureCreate.status).toBe(201);
    const futureExpire = await app.request(
      '/v1/time-aware/workspaces/future-expiry-http/transition',
      {
        method: 'POST',
        headers,
        body: JSON.stringify({
          status: 'expired',
          author: 'bob',
          expected_version: 1,
        }),
      },
    );
    expect(futureExpire.status).toBe(409);
    await expect(futureExpire.json()).resolves.toMatchObject({
      error: { code: 'WORKSPACE_EXPIRY_CONFLICT' },
    });

    const pastCreate = await app.request('/v1/time-aware/workspaces', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        workspace_id: 'past-expiry-http',
        base_commit_urn: c0.value.urn,
        owner: 'alpha',
        expires_at: '2000-01-01T00:00:00Z',
      }),
    });
    expect(pastCreate.status).toBe(201);
    const expirePayload = {
      status: 'expired',
      author: 'bob',
      expected_version: 1,
      transaction_time: '2026-03-10T00:00:00Z',
      valid_from: '2026-03-10T00:00:00Z',
    };
    const expired = await app.request(
      '/v1/time-aware/workspaces/past-expiry-http/transition',
      {
        method: 'POST',
        headers,
        body: JSON.stringify(expirePayload),
      },
    );
    expect(expired.status, await expired.clone().text()).toBe(200);
    await expect(expired.json()).resolves.toMatchObject({
      workspace: {
        urn: 'urn:sg:workspace:past-expiry-http',
        properties: {
          status: 'expired',
          pointer_version: 2,
          expires_at: '2000-01-01T00:00:00Z',
          transaction_time: '2026-03-10T00:00:00Z',
        },
      },
      pointer_version: 2,
      changed: true,
      history_entry: {
        urn: 'urn:sg:pointer-history:workspace:past-expiry-http:v2',
        properties: {
          operation: 'transition',
          previous_status: 'active',
          status: 'expired',
          author: 'bob',
          transaction_time: '2026-03-10T00:00:00Z',
        },
      },
    });
    const replay = await app.request(
      '/v1/time-aware/workspaces/past-expiry-http/transition',
      {
        method: 'POST',
        headers,
        body: JSON.stringify(expirePayload),
      },
    );
    expect(replay.status).toBe(200);
    await expect(replay.json()).resolves.toMatchObject({
      pointer_version: 2,
      changed: false,
      history_entry: {
        urn: 'urn:sg:pointer-history:workspace:past-expiry-http:v2',
      },
    });
    const terminal = await app.request(
      '/v1/time-aware/workspaces/past-expiry-http/transition',
      {
        method: 'POST',
        headers,
        body: JSON.stringify({
          status: 'abandoned',
          author: 'carol',
          expected_version: 2,
        }),
      },
    );
    expect(terminal.status).toBe(409);
    await expect(terminal.json()).resolves.toMatchObject({
      error: { code: 'WORKSPACE_LIFECYCLE_CONFLICT' },
    });
    const history = await app.request(
      '/v1/time-aware/workspaces/past-expiry-http/history',
    );
    expect(history.status).toBe(200);
    await expect(history.json()).resolves.toMatchObject({
      workspace: { properties: { status: 'expired', pointer_version: 2 } },
      pointer_version: 2,
      history: [
        { properties: { pointer_version: 1, status: 'active' } },
        { properties: { pointer_version: 2, status: 'expired' } },
      ],
    });

    const db = await deps.db.getDb();
    const auditRows = await db.all<
      Array<{ path: string; policy_effect: string; policy_reason: string; error_code: string | null }>
    >(
      `SELECT path, policy_effect, policy_reason, error_code
       FROM audit_events
       WHERE event_type = 'api_write' AND method = 'POST'
         AND (path LIKE '/v1/time-aware/workspaces%'
           OR path LIKE '/v1/time-aware/refs/%/workspaces/%/draft')`,
    );
    expect(auditRows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          path: '/v1/time-aware/workspaces',
          policy_effect: 'deny',
          policy_reason: 'WORKSPACE_EXPIRY_INVALID',
          error_code: 'WORKSPACE_EXPIRY_INVALID',
        }),
        expect.objectContaining({
          path: '/v1/time-aware/refs/main-expiry/workspaces/bad-draft-expiry/draft',
          policy_effect: 'deny',
          policy_reason: 'WORKSPACE_EXPIRY_INVALID',
          error_code: 'WORKSPACE_EXPIRY_INVALID',
        }),
        expect.objectContaining({
          path: '/v1/time-aware/workspaces/future-expiry-http/transition',
          policy_effect: 'deny',
          policy_reason: 'WORKSPACE_EXPIRY_CONFLICT',
          error_code: 'WORKSPACE_EXPIRY_CONFLICT',
        }),
        expect.objectContaining({
          path: '/v1/time-aware/workspaces/past-expiry-http/transition',
          policy_effect: 'allow',
          policy_reason: 'transitioned',
        }),
        expect.objectContaining({
          path: '/v1/time-aware/workspaces/past-expiry-http/transition',
          policy_effect: 'allow',
          policy_reason: 'idempotent',
        }),
      ]),
    );
  });

  it('serves read-only manifest-first commit and manifest diff views', async () => {
    const { app, deps } = await buildTestApp();
    const baseManifest = await deps.timeAwareCore.createArtifactManifest({
      manifest_id: 'diff-base',
      author: 'pablo',
      artifact_blobs: [
        { content: 'same', encoding: 'utf8', original_path: 'same.txt' },
        { content: 'v1', encoding: 'utf8', original_path: 'file.txt' },
      ],
    });
    const targetManifest = await deps.timeAwareCore.createArtifactManifest({
      manifest_id: 'diff-target',
      author: 'pablo',
      artifact_blobs: [
        { content: 'same', encoding: 'utf8', original_path: 'same.txt' },
        { content: 'v2', encoding: 'utf8', original_path: 'file.txt' },
        { content: 'new', encoding: 'utf8', original_path: 'new.txt' },
      ],
    });
    const c0 = await deps.timeAwareCore.createCommit({
      commit_id: 'diff-c0',
      author: 'pablo',
      message: 'base',
      manifest_urns: [baseManifest.value.urn],
    });
    const c1 = await deps.timeAwareCore.createCommit({
      commit_id: 'diff-c1',
      author: 'pablo',
      message: 'target',
      parent_commit_urns: [c0.value.urn],
      manifest_urns: [targetManifest.value.urn],
    });
    await deps.timeAwareCore.createCommit({
      commit_id: 'diff-merge',
      author: 'pablo',
      message: 'merge',
      parent_commit_urns: [c0.value.urn, c1.value.urn],
      manifest_urns: [baseManifest.value.urn],
    });

    const commitDiff = await app.request('/v1/time-aware/commits/diff-c1/diff');
    expect(commitDiff.status, await commitDiff.clone().text()).toBe(200);
    const commitDiffBody = (await commitDiff.json()) as {
      commit: { urn: string };
      base_commit: { urn: string } | null;
      manifests: { added: Array<{ urn: string }>; removed: Array<{ urn: string }> };
      blobs: {
        added: Array<{ urn: string }>;
        removed: Array<{ urn: string }>;
        changed: Array<{ original_path: string; before: { urn: string }; after: { urn: string } }>;
        unchanged: Array<{ urn: string }>;
      };
    };
    expect(commitDiffBody.commit.urn).toBe('urn:sg:commit:diff-c1');
    expect(commitDiffBody.base_commit?.urn).toBe('urn:sg:commit:diff-c0');
    expect(commitDiffBody.manifests.added.map((item) => item.urn)).toEqual([
      'urn:sg:artifact-manifest:diff-target',
    ]);
    expect(commitDiffBody.manifests.removed.map((item) => item.urn)).toEqual([
      'urn:sg:artifact-manifest:diff-base',
    ]);
    expect(commitDiffBody.blobs.added).toHaveLength(1);
    expect(commitDiffBody.blobs.removed).toEqual([]);
    expect(commitDiffBody.blobs.unchanged).toHaveLength(1);
    expect(commitDiffBody.blobs.changed).toMatchObject([
      { original_path: 'file.txt' },
    ]);

    const explicitBase = await app.request(
      '/v1/time-aware/commits/diff-c1/diff?base_commit_id=diff-c0',
    );
    expect(explicitBase.status).toBe(200);
    await expect(explicitBase.json()).resolves.toMatchObject({
      base_commit: { urn: 'urn:sg:commit:diff-c0' },
    });

    const ambiguousMerge = await app.request('/v1/time-aware/commits/diff-merge/diff');
    expect(ambiguousMerge.status).toBe(400);
    await expect(ambiguousMerge.json()).resolves.toMatchObject({
      error: { code: 'COMMIT_DIFF_BASE_REQUIRED' },
    });
    const mergeWithBase = await app.request(
      '/v1/time-aware/commits/diff-merge/diff?base_commit_id=diff-c0',
    );
    expect(mergeWithBase.status).toBe(200);
    await expect(mergeWithBase.json()).resolves.toMatchObject({
      manifests: {
        added: [],
        removed: [],
        changed: [],
        unchanged: [{ urn: 'urn:sg:artifact-manifest:diff-base' }],
      },
    });

    const missingCommit = await app.request('/v1/time-aware/commits/missing/diff');
    expect(missingCommit.status).toBe(404);
    await expect(missingCommit.json()).resolves.toMatchObject({
      error: { code: 'COMMIT_NOT_FOUND' },
    });
    const missingBase = await app.request(
      '/v1/time-aware/commits/diff-c1/diff?base_commit_id=missing',
    );
    expect(missingBase.status).toBe(404);
    await expect(missingBase.json()).resolves.toMatchObject({
      error: { code: 'COMMIT_BASE_NOT_FOUND' },
    });
    const invalidQuery = await app.request(
      '/v1/time-aware/commits/diff-c1/diff?base_commit_id=',
    );
    expect(invalidQuery.status).toBe(400);
    await expect(invalidQuery.json()).resolves.toMatchObject({
      error: { code: 'VALIDATION_ERROR' },
    });

    const manifestDiff = await app.request(
      '/v1/time-aware/manifests/diff-target/diff?base_manifest_id=diff-base',
    );
    expect(manifestDiff.status, await manifestDiff.clone().text()).toBe(200);
    await expect(manifestDiff.json()).resolves.toMatchObject({
      manifest: { urn: 'urn:sg:artifact-manifest:diff-target' },
      base_manifest: { urn: 'urn:sg:artifact-manifest:diff-base' },
      blobs: {
        changed: [{ original_path: 'file.txt' }],
      },
    });
    const manifestMissing = await app.request('/v1/time-aware/manifests/missing/diff');
    expect(manifestMissing.status).toBe(404);
    await expect(manifestMissing.json()).resolves.toMatchObject({
      error: { code: 'ARTIFACT_MANIFEST_NOT_FOUND' },
    });
    const manifestMissingBase = await app.request(
      '/v1/time-aware/manifests/diff-target/diff?base_manifest_id=missing',
    );
    expect(manifestMissingBase.status).toBe(404);
    await expect(manifestMissingBase.json()).resolves.toMatchObject({
      error: { code: 'ARTIFACT_MANIFEST_BASE_NOT_FOUND' },
    });
  });

  it('serves read-only bounded commit ancestry graphs with filters and validation', async () => {
    const { app, deps } = await buildTestApp();
    const c0 = await deps.timeAwareCore.createCommit({
      commit_id: 'anc-c0',
      author: 'pablo',
      message: 'root',
      transaction_time: '2026-03-01T00:00:00Z',
    });
    const c1 = await deps.timeAwareCore.createCommit({
      commit_id: 'anc-c1',
      author: 'pablo',
      message: 'left',
      parent_commit_urns: [c0.value.urn],
      transaction_time: '2026-03-02T00:00:00Z',
    });
    const c2 = await deps.timeAwareCore.createCommit({
      commit_id: 'anc-c2',
      author: 'pablo',
      message: 'right',
      parent_commit_urns: [c0.value.urn],
      transaction_time: '2026-03-14T00:00:00Z',
    });
    await deps.timeAwareCore.createCommit({
      commit_id: 'anc-merge',
      author: 'pablo',
      message: 'merge',
      parent_commit_urns: [c1.value.urn, c2.value.urn],
      transaction_time: '2026-03-10T00:00:00Z',
    });

    const ancestry = await app.request('/v1/time-aware/commits/anc-merge/ancestry');
    expect(ancestry.status, await ancestry.clone().text()).toBe(200);
    await expect(ancestry.json()).resolves.toMatchObject({
      commit: { urn: 'urn:sg:commit:anc-merge' },
      max_depth: 10,
      max_nodes: 200,
      truncated: false,
      ancestors: [
        { commit: { urn: 'urn:sg:commit:anc-c1' }, depth: 1 },
        { commit: { urn: 'urn:sg:commit:anc-c2' }, depth: 1 },
        { commit: { urn: 'urn:sg:commit:anc-c0' }, depth: 2 },
      ],
    });

    const limited = await app.request(
      '/v1/time-aware/commits/anc-merge/ancestry?max_depth=1&max_nodes=1',
    );
    expect(limited.status).toBe(200);
    await expect(limited.json()).resolves.toMatchObject({
      max_depth: 1,
      max_nodes: 1,
      truncated: true,
      ancestors: [{ commit: { urn: 'urn:sg:commit:anc-c1' }, depth: 1 }],
    });

    const filtered = await app.request(
      '/v1/time-aware/commits/anc-merge/ancestry?transaction_as_of=2026-03-10T00:00:00Z',
    );
    expect(filtered.status).toBe(200);
    await expect(filtered.json()).resolves.toMatchObject({
      ancestors: [
        { commit: { urn: 'urn:sg:commit:anc-c1' }, depth: 1 },
        { commit: { urn: 'urn:sg:commit:anc-c0' }, depth: 2 },
      ],
    });

    const missing = await app.request('/v1/time-aware/commits/missing/ancestry');
    expect(missing.status).toBe(404);
    await expect(missing.json()).resolves.toMatchObject({
      error: { code: 'COMMIT_NOT_FOUND' },
    });
    for (const query of ['max_depth=0', 'max_depth=26', 'max_nodes=0', 'max_nodes=501', 'valid_at=nope']) {
      const invalid = await app.request(`/v1/time-aware/commits/anc-merge/ancestry?${query}`);
      expect(invalid.status, query).toBe(400);
      await expect(invalid.json()).resolves.toMatchObject({
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('serves read-only bounded commit descendants graphs with filters and validation', async () => {
    const { app, deps } = await buildTestApp();
    const c0 = await deps.timeAwareCore.createCommit({
      commit_id: 'desc-c0',
      author: 'pablo',
      message: 'root',
      transaction_time: '2026-03-01T00:00:00Z',
    });
    const c1 = await deps.timeAwareCore.createCommit({
      commit_id: 'desc-c1',
      author: 'pablo',
      message: 'left',
      parent_commit_urns: [c0.value.urn],
      transaction_time: '2026-03-02T00:00:00Z',
    });
    const c2 = await deps.timeAwareCore.createCommit({
      commit_id: 'desc-c2',
      author: 'pablo',
      message: 'right',
      parent_commit_urns: [c0.value.urn],
      transaction_time: '2026-03-14T00:00:00Z',
    });
    await deps.timeAwareCore.createCommit({
      commit_id: 'desc-merge',
      author: 'pablo',
      message: 'merge',
      parent_commit_urns: [c1.value.urn, c2.value.urn],
      transaction_time: '2026-03-10T00:00:00Z',
    });

    const descendants = await app.request('/v1/time-aware/commits/desc-c0/descendants');
    expect(descendants.status, await descendants.clone().text()).toBe(200);
    await expect(descendants.json()).resolves.toMatchObject({
      commit: { urn: 'urn:sg:commit:desc-c0' },
      max_depth: 10,
      max_nodes: 200,
      truncated: false,
      descendants: [
        { commit: { urn: 'urn:sg:commit:desc-c1' }, depth: 1 },
        { commit: { urn: 'urn:sg:commit:desc-c2' }, depth: 1 },
        { commit: { urn: 'urn:sg:commit:desc-merge' }, depth: 2 },
      ],
      child_edges: [
        {
          parent_commit_urn: 'urn:sg:commit:desc-c0',
          child_commit_urn: 'urn:sg:commit:desc-c1',
        },
        {
          parent_commit_urn: 'urn:sg:commit:desc-c0',
          child_commit_urn: 'urn:sg:commit:desc-c2',
        },
        {
          parent_commit_urn: 'urn:sg:commit:desc-c1',
          child_commit_urn: 'urn:sg:commit:desc-merge',
        },
        {
          parent_commit_urn: 'urn:sg:commit:desc-c2',
          child_commit_urn: 'urn:sg:commit:desc-merge',
        },
      ],
    });

    const limited = await app.request(
      '/v1/time-aware/commits/desc-c0/descendants?max_depth=1&max_nodes=1',
    );
    expect(limited.status).toBe(200);
    await expect(limited.json()).resolves.toMatchObject({
      max_depth: 1,
      max_nodes: 1,
      truncated: true,
      descendants: [{ commit: { urn: 'urn:sg:commit:desc-c1' }, depth: 1 }],
    });

    const filtered = await app.request(
      '/v1/time-aware/commits/desc-c0/descendants?transaction_as_of=2026-03-10T00:00:00Z',
    );
    expect(filtered.status).toBe(200);
    await expect(filtered.json()).resolves.toMatchObject({
      descendants: [
        { commit: { urn: 'urn:sg:commit:desc-c1' }, depth: 1 },
        { commit: { urn: 'urn:sg:commit:desc-merge' }, depth: 2 },
      ],
    });

    const missing = await app.request('/v1/time-aware/commits/missing/descendants');
    expect(missing.status).toBe(404);
    await expect(missing.json()).resolves.toMatchObject({
      error: { code: 'COMMIT_NOT_FOUND' },
    });
    for (const query of ['max_depth=0', 'max_depth=26', 'max_nodes=0', 'max_nodes=501', 'valid_at=nope']) {
      const invalid = await app.request(
        `/v1/time-aware/commits/desc-c0/descendants?${query}`,
      );
      expect(invalid.status, query).toBe(400);
      await expect(invalid.json()).resolves.toMatchObject({
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('serves bounded commit merge-base reads with validation and not-found handling', async () => {
    const { app, deps } = await buildTestApp();
    const c0 = await deps.timeAwareCore.createCommit({
      commit_id: 'mb-c0',
      author: 'pablo',
      message: 'root',
      transaction_time: '2026-03-01T00:00:00Z',
    });
    const a1 = await deps.timeAwareCore.createCommit({
      commit_id: 'mb-a1',
      author: 'pablo',
      message: 'a1',
      parent_commit_urns: [c0.value.urn],
      transaction_time: '2026-03-02T00:00:00Z',
    });
    await deps.timeAwareCore.createCommit({
      commit_id: 'mb-a2',
      author: 'pablo',
      message: 'a2',
      parent_commit_urns: [a1.value.urn],
      transaction_time: '2026-03-03T00:00:00Z',
    });
    const b1 = await deps.timeAwareCore.createCommit({
      commit_id: 'mb-b1',
      author: 'pablo',
      message: 'b1',
      parent_commit_urns: [c0.value.urn],
      transaction_time: '2026-03-04T00:00:00Z',
    });
    await deps.timeAwareCore.createCommit({
      commit_id: 'mb-b2',
      author: 'pablo',
      message: 'b2',
      parent_commit_urns: [b1.value.urn],
      transaction_time: '2026-03-05T00:00:00Z',
    });

    const base = await app.request(
      '/v1/time-aware/commits/mb-a2/merge-base?other_commit_id=mb-b2',
    );
    expect(base.status, await base.clone().text()).toBe(200);
    await expect(base.json()).resolves.toMatchObject({
      commit: { urn: 'urn:sg:commit:mb-a2' },
      other_commit: { urn: 'urn:sg:commit:mb-b2' },
      max_depth: 10,
      max_nodes: 200,
      truncated: false,
      merge_bases: [
        {
          commit: { urn: 'urn:sg:commit:mb-c0' },
          depth_from_commit: 2,
          depth_from_other: 2,
        },
      ],
    });

    const ancestor = await app.request(
      '/v1/time-aware/commits/mb-a2/merge-base?other_commit_id=mb-a1&max_depth=1&max_nodes=5',
    );
    expect(ancestor.status).toBe(200);
    await expect(ancestor.json()).resolves.toMatchObject({
      max_depth: 1,
      max_nodes: 5,
      merge_bases: [
        {
          commit: { urn: 'urn:sg:commit:mb-a1' },
          depth_from_commit: 1,
          depth_from_other: 0,
        },
      ],
    });

    const self = await app.request(
      '/v1/time-aware/commits/mb-a2/merge-base?other_commit_id=mb-a2',
    );
    expect(self.status).toBe(200);
    await expect(self.json()).resolves.toMatchObject({
      merge_bases: [
        {
          commit: { urn: 'urn:sg:commit:mb-a2' },
          depth_from_commit: 0,
          depth_from_other: 0,
        },
      ],
    });

    const temporal = await app.request(
      '/v1/time-aware/commits/mb-a2/merge-base?other_commit_id=mb-b2&transaction_as_of=2026-03-04T00:00:00Z',
    );
    expect(temporal.status).toBe(404);
    await expect(temporal.json()).resolves.toMatchObject({
      error: { code: 'COMMIT_BASE_NOT_FOUND' },
    });

    const missingFocus = await app.request(
      '/v1/time-aware/commits/missing/merge-base?other_commit_id=mb-a1',
    );
    expect(missingFocus.status).toBe(404);
    await expect(missingFocus.json()).resolves.toMatchObject({
      error: { code: 'COMMIT_NOT_FOUND' },
    });

    const missingOther = await app.request(
      '/v1/time-aware/commits/mb-a2/merge-base?other_commit_id=missing',
    );
    expect(missingOther.status).toBe(404);
    await expect(missingOther.json()).resolves.toMatchObject({
      error: { code: 'COMMIT_BASE_NOT_FOUND' },
    });

    for (const query of [
      '',
      'other_commit_id=',
      'other_commit_id=mb-b2&max_depth=0',
      'other_commit_id=mb-b2&max_depth=26',
      'other_commit_id=mb-b2&max_nodes=0',
      'other_commit_id=mb-b2&max_nodes=501',
      'other_commit_id=mb-b2&valid_at=nope',
      'other_commit_id=mb-b2&other_commit_id=mb-b1',
    ]) {
      const invalid = await app.request(
        `/v1/time-aware/commits/mb-a2/merge-base${query ? `?${query}` : ''}`,
      );
      expect(invalid.status, query).toBe(400);
      await expect(invalid.json()).resolves.toMatchObject({
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('serves bounded commit range reads with validation and not-found handling', async () => {
    const { app, deps } = await buildTestApp();
    const c0 = await deps.timeAwareCore.createCommit({
      commit_id: 'cr-c0',
      author: 'pablo',
      message: 'c0',
      transaction_time: '2026-03-01T00:00:00Z',
    });
    const a1 = await deps.timeAwareCore.createCommit({
      commit_id: 'cr-a1',
      author: 'pablo',
      message: 'a1',
      parent_commit_urns: [c0.value.urn],
      transaction_time: '2026-03-02T00:00:00Z',
    });
    await deps.timeAwareCore.createCommit({
      commit_id: 'cr-a2',
      author: 'pablo',
      message: 'a2',
      parent_commit_urns: [a1.value.urn],
      transaction_time: '2026-03-03T00:00:00Z',
    });
    const b1 = await deps.timeAwareCore.createCommit({
      commit_id: 'cr-b1',
      author: 'pablo',
      message: 'b1',
      parent_commit_urns: [c0.value.urn],
      transaction_time: '2026-03-04T00:00:00Z',
    });
    await deps.timeAwareCore.createCommit({
      commit_id: 'cr-b2',
      author: 'pablo',
      message: 'b2',
      parent_commit_urns: [b1.value.urn],
      transaction_time: '2026-03-05T00:00:00Z',
    });

    const crossBranch = await app.request(
      '/v1/time-aware/commits/cr-a2/range?base_commit_id=cr-b2',
    );
    expect(crossBranch.status, await crossBranch.clone().text()).toBe(200);
    await expect(crossBranch.json()).resolves.toMatchObject({
      commit: { urn: 'urn:sg:commit:cr-a2' },
      base_commit: { urn: 'urn:sg:commit:cr-b2' },
      max_depth: 10,
      max_nodes: 200,
      truncated: false,
      commits: [
        { commit: { urn: 'urn:sg:commit:cr-a2' }, depth: 0 },
        { commit: { urn: 'urn:sg:commit:cr-a1' }, depth: 1 },
      ],
    });

    const bounded = await app.request(
      '/v1/time-aware/commits/cr-b2/range?base_commit_id=cr-c0&max_depth=1&max_nodes=5',
    );
    expect(bounded.status).toBe(200);
    await expect(bounded.json()).resolves.toMatchObject({
      max_depth: 1,
      max_nodes: 5,
      truncated: true,
      commits: [
        { commit: { urn: 'urn:sg:commit:cr-b2' }, depth: 0 },
        { commit: { urn: 'urn:sg:commit:cr-b1' }, depth: 1 },
      ],
    });

    const self = await app.request(
      '/v1/time-aware/commits/cr-a2/range?base_commit_id=cr-a2',
    );
    expect(self.status).toBe(200);
    await expect(self.json()).resolves.toMatchObject({ truncated: false, commits: [] });

    const temporal = await app.request(
      '/v1/time-aware/commits/cr-a2/range?base_commit_id=cr-b2&transaction_as_of=2026-03-04T00:00:00Z',
    );
    expect(temporal.status).toBe(404);
    await expect(temporal.json()).resolves.toMatchObject({
      error: { code: 'COMMIT_BASE_NOT_FOUND' },
    });

    const missingFocus = await app.request(
      '/v1/time-aware/commits/missing/range?base_commit_id=cr-a1',
    );
    expect(missingFocus.status).toBe(404);
    await expect(missingFocus.json()).resolves.toMatchObject({
      error: { code: 'COMMIT_NOT_FOUND' },
    });

    const missingBase = await app.request(
      '/v1/time-aware/commits/cr-a2/range?base_commit_id=missing',
    );
    expect(missingBase.status).toBe(404);
    await expect(missingBase.json()).resolves.toMatchObject({
      error: { code: 'COMMIT_BASE_NOT_FOUND' },
    });

    for (const query of [
      '',
      'base_commit_id=',
      'base_commit_id=cr-b2&max_depth=0',
      'base_commit_id=cr-b2&max_depth=26',
      'base_commit_id=cr-b2&max_nodes=0',
      'base_commit_id=cr-b2&max_nodes=501',
      'base_commit_id=cr-b2&valid_at=nope',
      'base_commit_id=cr-b2&base_commit_id=cr-b1',
    ]) {
      const invalid = await app.request(
        `/v1/time-aware/commits/cr-a2/range${query ? `?${query}` : ''}`,
      );
      expect(invalid.status, query).toBe(400);
      await expect(invalid.json()).resolves.toMatchObject({
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('serves a read-only bounded pointer activity timeline with filters and validation', async () => {
    const { app, deps } = await buildTestApp();
    const c0 = await deps.timeAwareCore.createCommit({
      commit_id: 'tl-c0',
      author: 'pablo',
      message: 'root',
      transaction_time: '2026-03-01T00:00:00Z',
    });
    const c1 = await deps.timeAwareCore.createCommit({
      commit_id: 'tl-c1',
      author: 'pablo',
      message: 'next',
      parent_commit_urns: [c0.value.urn],
      transaction_time: '2026-03-02T00:00:00Z',
    });
    await deps.timeAwareCore.createRef({
      ref_name: 'main',
      commit_urn: c0.value.urn,
      author: 'pablo',
    });
    await deps.timeAwareCore.moveRef({
      ref_name: 'main',
      commit_urn: c1.value.urn,
      author: 'pablo',
      expected_version: 1,
      transaction_time: '2026-03-05T00:00:00Z',
    });
    await deps.timeAwareCore.createWorkspace({
      workspace_id: 'ws-timeline',
      base_commit_urn: c0.value.urn,
      owner: 'alice',
    });
    await deps.timeAwareCore.transitionWorkspace({
      workspace_id: 'ws-timeline',
      status: 'promoted',
      author: 'alice',
      expected_version: 1,
      transaction_time: '2026-03-04T00:00:00Z',
    });

    const timeline = await app.request('/v1/time-aware/timeline');
    expect(timeline.status, await timeline.clone().text()).toBe(200);
    const body = (await timeline.json()) as {
      entries: Array<{
        recorded_at: string;
        history_entry: { urn: string };
        [key: string]: unknown;
      }>;
      total: number;
      limit: number;
      offset: number;
      has_more: boolean;
    };
    expect(body.total).toBe(4);
    expect(body.limit).toBe(50);
    expect(body.offset).toBe(0);
    expect(body.has_more).toBe(false);
    expect(body.entries).toHaveLength(4);
    expect(body.entries).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          pointer_kind: 'ref',
          pointer_name: 'main',
          pointer_version: 2,
          operation: 'move',
          author: 'pablo',
          target_commit_urn: c1.value.urn,
          previous_target_urn: c0.value.urn,
          status: null,
          previous_status: null,
        }),
        expect.objectContaining({
          pointer_kind: 'workspace',
          pointer_name: 'ws-timeline',
          pointer_version: 2,
          operation: 'transition',
          author: 'alice',
          target_commit_urn: c0.value.urn,
          status: 'promoted',
          previous_status: 'active',
        }),
        expect.objectContaining({
          pointer_kind: 'ref',
          pointer_name: 'main',
          pointer_version: 1,
          operation: 'create',
        }),
        expect.objectContaining({
          pointer_kind: 'workspace',
          pointer_name: 'ws-timeline',
          pointer_version: 1,
          operation: 'create',
          status: 'active',
          previous_status: null,
        }),
      ]),
    );

    const filtered = await app.request(
      '/v1/time-aware/timeline?pointer_kind=ref&pointer_name=main&author=pablo&limit=1&offset=0',
    );
    expect(filtered.status).toBe(200);
    const firstPageBody = (await filtered.json()) as {
      entries: Array<{ history_entry: { urn: string } }>;
      total: number;
      limit: number;
      offset: number;
      has_more: boolean;
    };
    expect(firstPageBody).toMatchObject({
      total: 2,
      limit: 1,
      offset: 0,
      has_more: true,
      entries: [{ pointer_kind: 'ref', pointer_name: 'main', author: 'pablo' }],
    });
    expect(firstPageBody.entries).toHaveLength(1);
    const secondPage = await app.request(
      '/v1/time-aware/timeline?pointer_kind=ref&pointer_name=main&author=pablo&limit=1&offset=1',
    );
    expect(secondPage.status).toBe(200);
    const secondBody = (await secondPage.json()) as {
      entries: Array<{ history_entry: { urn: string } }>;
      total: number;
      has_more: boolean;
    };
    expect(secondBody.total).toBe(2);
    expect(secondBody.has_more).toBe(false);
    expect(secondBody.entries).toHaveLength(1);
    expect(secondBody.entries[0]?.history_entry.urn).not.toBe(
      firstPageBody.entries[0]?.history_entry.urn,
    );

    const recordedAt = body.entries.find(
      (entry) => entry.pointer_kind === 'ref' && entry.pointer_version === 2,
    )!.recorded_at;
    const inclusive = await app.request(
      `/v1/time-aware/timeline?since=${encodeURIComponent(recordedAt)}&until=${encodeURIComponent(recordedAt)}`,
    );
    expect(inclusive.status).toBe(200);
    const inclusiveBody = (await inclusive.json()) as {
      entries: Array<{ recorded_at: string }>;
    };
    expect(inclusiveBody.entries.length).toBeGreaterThanOrEqual(1);
    expect(inclusiveBody.entries.every((entry) => entry.recorded_at === recordedAt)).toBe(true);

    const temporal = await app.request(
      '/v1/time-aware/timeline?transaction_as_of=2026-03-05T00:00:00Z',
    );
    expect(temporal.status).toBe(200);
    const temporalBody = (await temporal.json()) as {
      entries: Array<{ pointer_kind: string; pointer_version: number }>;
    };
    expect(temporalBody.entries).toHaveLength(4);

    for (const query of [
      'pointer_kind=tag',
      'limit=0',
      'limit=201',
      'offset=-1',
      'since=nope',
      'since=2026-03-05T00:00:00Z&until=2026-03-01T00:00:00Z',
      'author=',
    ]) {
      const invalid = await app.request(`/v1/time-aware/timeline?${query}`);
      expect(invalid.status, query).toBe(400);
      await expect(invalid.json()).resolves.toMatchObject({
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('sweeps due workspaces over HTTP with auth, validation, and audit logging', async () => {
    const { app, deps, token } = await buildTestApp();
    const headers = { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
    const commit = await deps.timeAwareCore.createCommit({
      commit_id: 'sweep-c0',
      author: 'pablo',
      message: 'base',
    });
    await deps.timeAwareCore.createWorkspace({
      workspace_id: 'sweep-past',
      base_commit_urn: commit.value.urn,
      owner: 'alpha',
      expires_at: '2000-01-01T00:00:00Z',
    });
    await deps.timeAwareCore.createWorkspace({
      workspace_id: 'sweep-future',
      base_commit_urn: commit.value.urn,
      owner: 'alpha',
      expires_at: '2999-01-01T00:00:00Z',
    });

    const missingToken = await app.request('/v1/time-aware/workspaces/expire-due', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ author: 'sweeper' }),
    });
    expect(missingToken.status).toBe(401);

    const { token: readOnlyToken } = await deps.apiKeys.create({
      owner_label: 'read only sweep',
      scopes: ['read'],
    });
    const readOnly = await app.request('/v1/time-aware/workspaces/expire-due', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${readOnlyToken}` },
      body: JSON.stringify({ author: 'sweeper' }),
    });
    expect(readOnly.status).toBe(403);

    for (const invalid of [
      {},
      { author: '' },
      { author: 'sweeper', limit: 0 },
      { author: 'sweeper', limit: 201 },
      { author: 'sweeper', unknown: true },
    ]) {
      const bad = await app.request('/v1/time-aware/workspaces/expire-due', {
        method: 'POST',
        headers,
        body: JSON.stringify(invalid),
      });
      expect(bad.status).toBe(400);
      await expect(bad.json()).resolves.toMatchObject({
        error: { code: 'VALIDATION_ERROR' },
      });
    }

    const invalidAsOf = await app.request('/v1/time-aware/workspaces/expire-due', {
      method: 'POST',
      headers,
      body: JSON.stringify({ author: 'sweeper', as_of: 'not-a-date' }),
    });
    expect(invalidAsOf.status).toBe(400);
    await expect(invalidAsOf.json()).resolves.toMatchObject({
      error: { code: 'TIME_AWARE_TEMPORAL_INVALID' },
    });

    const sweep = await app.request('/v1/time-aware/workspaces/expire-due', {
      method: 'POST',
      headers,
      body: JSON.stringify({ author: 'sweeper', limit: 1 }),
    });
    expect(sweep.status, await sweep.clone().text()).toBe(200);
    await expect(sweep.json()).resolves.toMatchObject({
      limit: 1,
      due_count: 1,
      expired_count: 1,
      skipped_count: 0,
      has_more: false,
      expired: [
        {
          workspace: {
            urn: 'urn:sg:workspace:sweep-past',
            properties: { status: 'expired', pointer_version: 2 },
          },
          pointer_version: 2,
          changed: true,
          history_entry: {
            urn: 'urn:sg:pointer-history:workspace:sweep-past:v2',
            properties: { status: 'expired', author: 'sweeper' },
          },
        },
      ],
    });

    const future = await app.request('/v1/time-aware/workspaces/sweep-future');
    expect(future.status).toBe(200);
    await expect(future.json()).resolves.toMatchObject({
      workspace: { properties: { status: 'active' } },
    });

    const db = await deps.db.getDb();
    const auditRows = await db.all<
      Array<{ path: string; policy_effect: string; policy_reason: string }>
    >(
      `SELECT path, policy_effect, policy_reason
       FROM audit_events
       WHERE event_type = 'api_write' AND method = 'POST'
         AND path = '/v1/time-aware/workspaces/expire-due'`,
    );
    expect(auditRows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ policy_effect: 'deny', policy_reason: 'validation_error' }),
        expect.objectContaining({ policy_effect: 'deny', policy_reason: 'TIME_AWARE_TEMPORAL_INVALID' }),
        expect.objectContaining({ policy_effect: 'allow', policy_reason: 'expired' }),
      ]),
    );
  });

});
