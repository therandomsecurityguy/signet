import { afterEach, describe, expect, it } from 'vitest';
import { mkdtemp, rm } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { open, type Database } from 'sqlite';
import sqlite3 from 'sqlite3';

import { FsCasArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { D1ClientLike } from '../../../registry/domain/signet/db/graph/freeform/registry/d1-client.js';
import { D1GraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/d1-graph-store.js';
import { GraphWriteGate } from '../../../registry/application/services/graph-write-gate.js';
import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import { JsonFileGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/json-file-graph-store.js';
import { runTrustabilityBackendPack } from '../support/trustability-backend-pack.js';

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

describe('trustability/advisory backend validation pack', () => {
  it('passes against the in-memory graph baseline', async () => {
    const tmp = await makeTempDir('trustability-pack-memory');
    const graph = new InMemoryGraphStore();
    const summary = await runTrustabilityBackendPack({
      label: 'memory',
      graph,
      cas: new FsCasArtifactStore(path.join(tmp, 'objects')),
    });
    expect(summary.skill_version_urn).toBe(
      'urn:sg:skill-version:skill:pack-trust-memory@v1',
    );
    expect(summary.feedback_posture).toBe('review_recommended');
    expect(summary.feedback_report_count).toBe(4);
    expect(summary.feedback_distinct_reporters).toBe(4);
    expect(summary.recertification_state).toBe('due');
    expect(summary.af_policy_version).toBe('pack-trust-af-policy-memory/v1');
    expect(summary.governance_log_tree_size).toBeGreaterThan(0);
  });

  it('passes against the persistent JSON-file graph across a reopen', async () => {
    const tmp = await makeTempDir('trustability-pack-json');
    const stateFile = path.join(tmp, 'trustability-state.json');
    const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
    let graph = new JsonFileGraphStore({ state_file: stateFile });
    const summary = await runTrustabilityBackendPack({
      label: 'json-file',
      graph,
      cas,
      reopen: async () => {
        graph = new JsonFileGraphStore({ state_file: stateFile });
        return graph;
      },
    });
    expect(summary.skill_version_urn).toBe(
      'urn:sg:skill-version:skill:pack-trust-json-file@v1',
    );
    expect(summary.advisory_urn).toMatch(/^urn:sg:artifact:sha256:[0-9a-f]{64}$/);
  });

  it('passes against the D1 graph lane via a file-backed SQLite engine across a reopen', async () => {
    const tmp = await makeTempDir('trustability-pack-d1');
    const dbFile = path.join(tmp, 'graph.sqlite');
    const cas = new FsCasArtifactStore(path.join(tmp, 'objects'));
    let connection = await openSqliteD1Client(dbFile);
    let graph = new D1GraphStore(connection.client);
    try {
      const summary = await runTrustabilityBackendPack({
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
        'urn:sg:skill-version:skill:pack-trust-d1-sqlite@v1',
      );
      expect(summary.attention_item_count).toBeGreaterThan(0);
    } finally {
      await connection.close().catch(() => undefined);
    }
  });

  it('passes through the serialized write-gate composition path', async () => {
    const tmp = await makeTempDir('trustability-pack-gate');
    const summary = await runTrustabilityBackendPack({
      label: 'gated',
      graph: new InMemoryGraphStore(),
      cas: new FsCasArtifactStore(path.join(tmp, 'objects')),
      write_gate: new GraphWriteGate(),
    });
    expect(summary.skill_version_urn).toBe(
      'urn:sg:skill-version:skill:pack-trust-gated@v1',
    );
    expect(summary.de_facto_term).toBe('unmapped_gated');
  });
});
