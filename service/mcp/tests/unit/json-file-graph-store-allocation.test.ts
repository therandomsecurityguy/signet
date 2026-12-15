import { afterEach, describe, expect, it } from 'vitest';
import { mkdtemp, rm } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import { JsonFileGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/json-file-graph-store.js';
import { skillUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';

const tempDirs: string[] = [];

afterEach(async () => {
  for (const dir of tempDirs.splice(0)) await rm(dir, { recursive: true, force: true });
});

describe('JsonFileGraphStore atomic node allocation', () => {
  it('serializes competing inserts and preserves the first node properties', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-json-allocation-'));
    tempDirs.push(dir);
    const stateFile = path.join(dir, 'graph.json');
    const store = new JsonFileGraphStore({ state_file: stateFile });
    const urn = skillUrn('skill:allocation-race');

    const [red, blue] = await Promise.all([
      store.insertNodeIfAbsent({ urn, entity_type: 'SKILL', properties: { namespace_id: 'team-red' } }),
      store.insertNodeIfAbsent({ urn, entity_type: 'SKILL', properties: { namespace_id: 'team-blue' } }),
    ]);

    expect([red.created, blue.created].sort()).toEqual([false, true]);
    expect((await store.getNode(urn))?.properties['namespace_id']).toBe(red.node.properties['namespace_id']);
    const reopened = new JsonFileGraphStore({ state_file: stateFile });
    expect(await reopened.listNodesByType('SKILL')).toHaveLength(1);
  });
});
