import { describe, expect, it, afterEach } from 'vitest';
import { open, type Database } from 'sqlite';
import sqlite3 from 'sqlite3';

import type { D1ClientLike } from '../../../registry/domain/signet/db/graph/freeform/registry/d1-client.js';
import { D1GraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/d1-graph-store.js';
import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import { agentUrn, skillUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';

type SqliteDb = Database<sqlite3.Database, sqlite3.Statement>;

// D1 is SQLite, so the parity fake runs the store's SQL against a real
// SQLite engine — the strongest deterministic check available without a
// Cloudflare account. The service-level client (Workers binding or REST)
// is covered separately.
function createSqliteD1Client(): D1ClientLike & {
  calls: () => number;
  close: () => Promise<void>;
} {
  const dbPromise = open({ filename: ':memory:', driver: sqlite3.Database });
  let calls = 0;
  return {
    async query(sql, params) {
      calls += 1;
      const db = (await dbPromise) as SqliteDb;
      return (await db.all(sql, ...((params ?? []) as unknown[]))) as Array<Record<string, unknown>>;
    },
    async execute(sql, params) {
      calls += 1;
      const db = (await dbPromise) as SqliteDb;
      await db.run(sql, ...((params ?? []) as unknown[]));
    },
    calls: () => calls,
    async close() {
      const db = await dbPromise;
      await db.close();
    },
  };
}

describe('D1GraphStore (parity via a real SQLite engine)', () => {
  const clients: Array<{ close: () => Promise<void> }> = [];
  afterEach(async () => {
    for (const client of clients.splice(0)) {
      await client.close();
    }
  });
  const client = () => {
    const created = createSqliteD1Client();
    clients.push(created);
    return created;
  };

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
