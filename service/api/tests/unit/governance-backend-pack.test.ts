import { afterEach, describe, expect, it } from 'vitest';
import { mkdtemp, rm } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { open, type Database } from 'sqlite';
import sqlite3 from 'sqlite3';

import { FsCasArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { D1ClientLike } from '../../../registry/domain/signet/db/graph/freeform/registry/d1-client.js';
import { D1GraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/d1-graph-store.js';
import { buildRegistryCore } from '../../../registry/application/build-registry-core.js';
import { computeMerkleRoot } from '../../../registry/application/services/merkle-log.js';
import { GraphWriteGate } from '../../../registry/application/services/graph-write-gate.js';
import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import { JsonFileGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/json-file-graph-store.js';
import { runGovernanceBackendPack } from '../support/governance-backend-pack.js';

type SqliteDb = Database<sqlite3.Database, sqlite3.Statement>;

const tempDirs: string[] = [];
const openDatabases: SqliteDb[] = [];

async function makeTempDir(label: string) {
  const dir = await mkdtemp(path.join(os.tmpdir(), `signet-${label}-`));
  tempDirs.push(dir);
  return dir;
}

async function openSqliteD1Client(filename: string): Promise<{
  client: D1ClientLike;
  close: () => Promise<void>;
}> {
  const db = (await open({
    filename,
    driver: sqlite3.Database,
  })) as SqliteDb;
  openDatabases.push(db);
  return {
    client: {
      query: async (sql, params) =>
        (await db.all(sql, ...((params ?? []) as unknown[]))) as Array<
          Record<string, unknown>
        >,
      execute: async (sql, params) => {
        await db.run(sql, ...((params ?? []) as unknown[]));
      },
    },
    close: async () => {
      await db.close();
    },
  };
}

afterEach(async () => {
  for (const db of openDatabases.splice(0)) {
    await db.close().catch(() => undefined);
  }
  for (const dir of tempDirs.splice(0)) {
    await rm(dir, { recursive: true, force: true });
  }
});

describe('governance/certification backend validation pack', () => {
  it('passes against the in-memory graph baseline', async () => {
    const tmp = await makeTempDir('governance-pack-memory');
    const graph = new InMemoryGraphStore();
    const summary = await runGovernanceBackendPack({
      label: 'memory',
      graph,
      cas: new FsCasArtifactStore(path.join(tmp, 'objects')),
    });
    expect(summary.skill_version_urn).toBe('urn:sg:skill-version:skill:pack-memory@v1');
    expect(summary.governance_log_tree_size).toBeGreaterThan(0);
    expect((await graph.getNode(summary.skill_version_urn))?.properties['lifecycle_status']).toBe(
      'certified',
    );
  });

  it('passes against the persistent JSON-file graph across a reopen', async () => {
    const tmp = await makeTempDir('governance-pack-json');
    const stateFile = path.join(tmp, 'governance-state.json');
    const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
    let graph = new JsonFileGraphStore({ state_file: stateFile });
    const summary = await runGovernanceBackendPack({
      label: 'json-file',
      graph,
      cas,
      reopen: async () => {
        graph = new JsonFileGraphStore({ state_file: stateFile });
        return graph;
      },
    });
    expect(summary.skill_version_urn).toBe(
      'urn:sg:skill-version:skill:pack-json-file@v1',
    );
    expect(
      (await graph.getNode(summary.skill_version_urn))?.properties['lifecycle_status'],
    ).toBe('certified');
  });

  it('passes against the D1 graph lane via a file-backed SQLite engine across a reopen', async () => {
    const tmp = await makeTempDir('governance-pack-d1');
    const dbFile = path.join(tmp, 'graph.sqlite');
    const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
    let connection = await openSqliteD1Client(dbFile);
    let graph = new D1GraphStore(connection.client);
    try {
      const summary = await runGovernanceBackendPack({
        label: 'd1-sqlite',
        graph,
        cas,
        reopen: async () => {
          await connection.close();
          connection = await openSqliteD1Client(dbFile);
          graph = new D1GraphStore(connection.client);
          return graph;
        },
      });
      expect(summary.skill_version_urn).toBe(
        'urn:sg:skill-version:skill:pack-d1-sqlite@v1',
      );
      expect(
        (await graph.getNode(summary.skill_version_urn))?.properties['lifecycle_status'],
      ).toBe('certified');
    } finally {
      await connection.close().catch(() => undefined);
    }
  });

  it.each(['json_file', 'd1'] as const)('preserves concurrent governance appends on %s', async (backend) => {
    const tmp = await makeTempDir('concurrent-log');
    const { graph, service } = buildRegistryCore({
      graph_backend: backend,
      objects_dir: path.join(tmp, 'objects'),
      graph_state_file: path.join(tmp, 'graph.json'),
      ...(backend === 'd1' ? { d1_client: (await openSqliteD1Client(path.join(tmp, 'graph.sqlite'))).client } : {}),
    });
    const writers = 8;
    let waiting = 0;
    let release!: () => void;
    const barrier = new Promise<void>((resolve) => { release = resolve; });
    const read = graph.getNode.bind(graph);
    graph.getNode = async (urn) => {
      const node = await read(urn);
      if (urn === 'urn:sg:governance-log:registry' && !node) {
        if (++waiting === writers) release();
        await barrier;
      }
      return node;
    };

    const results = await Promise.all(Array.from({ length: writers }, (_, i) => service.createSkillDraft({
      skill_key: 'skill:log-' + i, author: 'writer', artifact: { content: 'draft-' + i, encoding: 'utf8' },
    })));
    const state = await service.getGovernanceLogState();
    expect(state.tree_size).toBe(writers);
    expect((await service.replayGovernanceLog()).consistent).toBe(true);
    const positions = new Set<number>();
    for (const { task } of results) {
      const stored = await graph.getNode(task.task.urn);
      const index = stored?.properties['log_leaf_index'] as number;
      positions.add(index);
      expect(stored?.properties).toMatchObject({
        status: 'completed',
        governance_event_artifact_urn: state.leaves[index]!.event_artifact_urn,
        log_tree_size: index + 1,
        log_root_hash: computeMerkleRoot(state.leaves.slice(0, index + 1).map((leaf) => leaf.leaf_hash)),
      });
    }
    expect(positions.size).toBe(writers);
  });

  it('does not overwrite a conflicting or inconsistent log', async () => {
    const { graph, service } = buildRegistryCore({
      graph_backend: 'memory', objects_dir: await makeTempDir('contended-log'),
    });
    const draft = (key: string) => service.createSkillDraft({
      skill_key: 'skill:' + key, author: 'writer', artifact: { content: key, encoding: 'utf8' },
    });
    await draft('first');
    const log = (await graph.listNodesByType('GOVERNANCE_LOG'))[0]!;
    let attempts = 0;
    const replace = graph.replaceNodeIfUnchanged.bind(graph);
    graph.replaceNodeIfUnchanged = async (node, expected) => {
      if (node.urn !== log.urn) return replace(node, expected);
      attempts++;
      return { updated: false, node: log };
    };
    await expect(draft('contended')).rejects.toMatchObject({ code: 'GOVERNANCE_LOG_APPEND_CONFLICT' });
    graph.replaceNodeIfUnchanged = replace;
    expect(attempts).toBeGreaterThan(1);
    expect(await graph.getNode(log.urn)).toEqual(log);
    const contended = (await graph.listNodesByType('TASK')).find((task) => task.properties['skill_key'] === 'skill:contended');
    expect(contended?.properties['status']).toBe('pending');

    await graph.upsertNode({ ...log, properties: { ...log.properties, root_hash: '0'.repeat(64) } });
    await expect(draft('inconsistent')).rejects.toMatchObject({ code: 'GOVERNANCE_LOG_INVALID' });
  });

  it('passes through the serialized write-gate composition path', async () => {
    const tmp = await makeTempDir('governance-pack-gate');
    const summary = await runGovernanceBackendPack({
      label: 'gated',
      graph: new InMemoryGraphStore(),
      cas: new FsCasArtifactStore(path.join(tmp, 'objects')),
      write_gate: new GraphWriteGate(),
    });
    expect(summary.skill_version_urn).toBe('urn:sg:skill-version:skill:pack-gated@v1');
  });
});
