import { describe, expect, it, afterEach } from 'vitest';
import { open, type Database } from 'sqlite';
import sqlite3 from 'sqlite3';

import type { D1ClientLike } from '../../../registry/domain/signet/db/graph/freeform/registry/d1-client.js';
import { D1GraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/d1-graph-store.js';
import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import { agentUrn, skillUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';

type SqliteDb = Database<sqlite3.Database, sqlite3.Statement>;
type SqliteD1Client = D1ClientLike & { calls: () => number };

// D1 is SQLite, so the parity fake runs the store's SQL against a real
// SQLite engine — the strongest deterministic check available without a
// Cloudflare account. The service-level client (Workers binding or REST)
// is covered separately. Multiple clients may share one database promise
// to exercise cross-instance CAS behavior.
function createSqliteD1Client(dbPromise: Promise<SqliteDb>): SqliteD1Client {
  let calls = 0;
  return {
    async query(sql, params) {
      calls += 1;
      const db = await dbPromise;
      return (await db.all(sql, ...((params ?? []) as unknown[]))) as Array<Record<string, unknown>>;
    },
    async execute(sql, params) {
      calls += 1;
      const db = await dbPromise;
      await db.run(sql, ...((params ?? []) as unknown[]));
    },
    calls: () => calls,
  };
}

const REVISION_URN = skillUrn('skill:revision-cas');

function revisionedNode(revision: number | string, current: string) {
  return {
    urn: REVISION_URN,
    entity_type: 'SKILL' as const,
    properties: { revision, current },
  };
}

describe('D1GraphStore (parity via a real SQLite engine)', () => {
  const databases: Array<Promise<SqliteDb>> = [];
  afterEach(async () => {
    for (const dbPromise of databases.splice(0)) {
      const db = await dbPromise;
      await db.close();
    }
  });
  const openDatabase = () => {
    const dbPromise = open({ filename: ':memory:', driver: sqlite3.Database });
    databases.push(dbPromise);
    return dbPromise;
  };
  const client = () => createSqliteD1Client(openDatabase());

  it('bootstraps the schema lazily, once, and idempotently', async () => {
    const d1 = client();
    const store = new D1GraphStore(d1);
    expect(d1.calls()).toBe(0); // construction performs no I/O

    await store.getNode('urn:sg:missing');
    const afterFirst = d1.calls();
    expect(afterFirst).toBeGreaterThan(0);

    await store.getNode('urn:sg:missing');
    await store.getNode('urn:sg:missing');
    expect(d1.calls()).toBe(afterFirst + 2); // schema not re-run

    // A second store over the same database bootstraps without errors.
    const second = new D1GraphStore(d1);
    await expect(second.getNode('urn:sg:missing')).resolves.toBeNull();
  });

  it('round-trips nodes with JSON properties and replaces on upsert', async () => {
    const store = new D1GraphStore(client());
    const urn = agentUrn('cursor:example-agent');

    await store.upsertNode({
      urn,
      entity_type: 'AGENT',
      properties: { display_name: 'Example Agent', tags: ['a', 'b'], nested: { n: 1 } },
    });
    const got = await store.getNode(urn);
    expect(got).toEqual({
      urn,
      entity_type: 'AGENT',
      properties: { display_name: 'Example Agent', tags: ['a', 'b'], nested: { n: 1 } },
    });

    await store.upsertNode({ urn, entity_type: 'AGENT', properties: { display_name: 'Renamed' } });
    const replaced = await store.listNodesByType('AGENT');
    expect(replaced).toHaveLength(1);
    expect(replaced[0]?.properties['display_name']).toBe('Renamed');

    await expect(store.getNode('urn:sg:absent')).resolves.toBeNull();
  });

  it('atomically allocates one row when two store instances race on the same URN', async () => {
    const d1 = client();
    const redStore = new D1GraphStore(d1);
    const blueStore = new D1GraphStore(d1);
    const urn = skillUrn('skill:allocation-race');
    const [red, blue] = await Promise.all([
      redStore.insertNodeIfAbsent({ urn, entity_type: 'SKILL', properties: { namespace_id: 'team-red' } }),
      blueStore.insertNodeIfAbsent({ urn, entity_type: 'SKILL', properties: { namespace_id: 'team-blue' } }),
    ]);
    expect([red.created, blue.created].sort()).toEqual([false, true]);
    expect((await redStore.getNode(urn))?.properties['namespace_id']).toBe(red.node.properties['namespace_id']);
    expect(await redStore.listNodesByType('SKILL')).toHaveLength(1);
  });

  it('updates a node only when the expected revision matches', async () => {
    const store = new D1GraphStore(client());
    await store.upsertNode(revisionedNode(1, 'original'));
    const replacement = revisionedNode(2, 'replacement');

    await expect(store.updateNodeIfRevision(replacement, 1)).resolves.toEqual({
      updated: true,
      node: replacement,
    });
    await expect(store.getNode(REVISION_URN)).resolves.toEqual(replacement);
  });

  it('returns the current winner unchanged for a stale expected revision', async () => {
    const store = new D1GraphStore(client());
    await store.upsertNode(revisionedNode(1, 'original'));
    const winner = revisionedNode(2, 'winner');
    await store.updateNodeIfRevision(winner, 1);

    await expect(store.updateNodeIfRevision(revisionedNode(2, 'stale'), 1)).resolves.toEqual({
      updated: false,
      node: winner,
    });
    await expect(store.getNode(REVISION_URN)).resolves.toEqual(winner);
  });

  it('does not coerce a nonnumeric current revision to the expected revision', async () => {
    const store = new D1GraphStore(client());
    const current = revisionedNode('1', 'legacy-string');
    await store.upsertNode(current);

    await expect(store.updateNodeIfRevision(revisionedNode(2, 'replacement'), 1)).resolves.toEqual({
      updated: false,
      node: current,
    });
    await expect(store.getNode(REVISION_URN)).resolves.toEqual(current);
  });

  it.each([1, 3, '2'])('rejects replacement revision %j instead of exactly 2', async (wrongRevision) => {
    const store = new D1GraphStore(client());
    const current = revisionedNode(1, 'original');
    await store.upsertNode(current);

    await expect(store.updateNodeIfRevision(revisionedNode(wrongRevision, 'invalid'), 1)).rejects.toThrow(
      'Graph node revision must advance exactly from 1 to 2.',
    );
    await expect(store.getNode(REVISION_URN)).resolves.toEqual(current);
  });

  it('returns no node when the revision CAS target is missing', async () => {
    const store = new D1GraphStore(client());

    await expect(store.updateNodeIfRevision(revisionedNode(2, 'missing'), 1)).resolves.toEqual({
      updated: false,
      node: null,
    });
    await expect(store.getNode(REVISION_URN)).resolves.toBeNull();
  });

  it('allows exactly one of two store instances to win a revision-2 CAS over one SQLite database', async () => {
    const dbPromise = openDatabase();
    const redStore = new D1GraphStore(createSqliteD1Client(dbPromise));
    const blueStore = new D1GraphStore(createSqliteD1Client(dbPromise));
    await redStore.upsertNode(revisionedNode(1, 'original'));
    const red = revisionedNode(2, 'red');
    const blue = revisionedNode(2, 'blue');

    const [redResult, blueResult] = await Promise.all([
      redStore.updateNodeIfRevision(red, 1),
      blueStore.updateNodeIfRevision(blue, 1),
    ]);
    const durable = await redStore.getNode(REVISION_URN);

    expect([redResult.updated, blueResult.updated].filter(Boolean)).toHaveLength(1);
    expect(redResult.node).toEqual(durable);
    expect(blueResult.node).toEqual(durable);
    expect(durable).toMatchObject({ properties: { revision: 2 } });
    await expect(blueStore.getNode(REVISION_URN)).resolves.toEqual(durable);
  });

  it('lists nodes by type with deterministic ordering, offset, and limit', async () => {
    const store = new D1GraphStore(client());
    for (const key of ['skill:zebra', 'skill:alpha', 'skill:midway']) {
      await store.upsertNode({ urn: skillUrn(key), entity_type: 'SKILL', properties: { key } });
    }
    await store.upsertNode({ urn: agentUrn('cursor:other'), entity_type: 'AGENT', properties: {} });

    const all = await store.listNodesByType('SKILL');
    expect(all.map((node) => node.urn)).toEqual([skillUrn('skill:alpha'), skillUrn('skill:midway'), skillUrn('skill:zebra')]);
    expect(all.every((node) => node.entity_type === 'SKILL')).toBe(true);

    const windowed = await store.listNodesByType('SKILL', { offset: 1, limit: 1 });
    expect(windowed.map((node) => node.urn)).toEqual([skillUrn('skill:midway')]);
  });

  it('upserts edges idempotently and traverses from/to with predicate filters', async () => {
    const store = new D1GraphStore(client());
    const agent = agentUrn('cursor:example-agent');
    const skill = skillUrn('skill:example-skill');
    const other = skillUrn('skill:other');

    await store.upsertEdge({ from_urn: agent, to_urn: skill, predicate: 'sg:usesSkill', properties: { rank: 1 } });
    await store.upsertEdge({ from_urn: agent, to_urn: skill, predicate: 'sg:usesSkill', properties: { rank: 2 } });
    await store.upsertEdge({ from_urn: agent, to_urn: other, predicate: 'sg:owns', properties: {} });

    const fromAll = await store.listEdgesFrom(agent);
    expect(fromAll).toHaveLength(2); // idempotent upsert: same triple, one row
    const usesSkill = await store.listEdgesFrom(agent, 'sg:usesSkill');
    expect(usesSkill).toEqual([
      { from_urn: agent, to_urn: skill, predicate: 'sg:usesSkill', properties: { rank: 2 } },
    ]);

    const toSkill = await store.listEdgesTo(skill);
    expect(toSkill.map((edge) => edge.predicate)).toEqual(['sg:usesSkill']);
    const toOther = await store.listEdgesTo(other, 'sg:usesSkill');
    expect(toOther).toEqual([]);
  });

  it('matches InMemoryGraphStore results for the shared port semantics', async () => {
    const operations = async (store: InMemoryGraphStore | D1GraphStore) => {
      await store.upsertNode({ urn: skillUrn('skill:a'), entity_type: 'SKILL', properties: { v: 1 } });
      await store.upsertNode({ urn: agentUrn('cursor:a'), entity_type: 'AGENT', properties: {} });
      await store.upsertEdge({
        from_urn: agentUrn('cursor:a'),
        to_urn: skillUrn('skill:a'),
        predicate: 'sg:usesSkill',
        properties: { note: 'x' },
      });
      return {
        node: await store.getNode(skillUrn('skill:a')),
        edgesFrom: await store.listEdgesFrom(agentUrn('cursor:a'), 'sg:usesSkill'),
        edgesTo: await store.listEdgesTo(skillUrn('skill:a')),
      };
    };

    const memory = await operations(new InMemoryGraphStore());
    const d1 = await operations(new D1GraphStore(client()));
    expect(d1).toEqual(memory);
  });

  it('retries schema bootstrap after a failed attempt (no cached rejection)', async () => {
    let failNext = 1;
    const flaky: D1ClientLike = {
      query: async () => [],
      execute: async () => {
        if (failNext > 0) {
          failNext -= 1;
          throw new Error('schema bootstrap unavailable');
        }
      },
    };
    const store = new D1GraphStore(flaky);
    await expect(store.getNode('urn:sg:x')).rejects.toThrow('schema bootstrap unavailable');
    await expect(store.getNode('urn:sg:x')).resolves.toBeNull();
  });
});
