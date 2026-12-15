import { afterEach, describe, expect, it, vi } from 'vitest';

import type { GraphNode } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import { SparqlGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/sparql-graph-store.js';

const REVISION_URN = 'urn:sg:test:revisioned-node';

function revisionedNode(revision: number, current: string): GraphNode {
  return {
    urn: REVISION_URN,
    entity_type: 'TASK',
    properties: { revision, current },
  };
}

function nodeSelectResponse(node: GraphNode) {
  return Response.json({
    results: {
      bindings: [{
        entity_type: { value: node.entity_type },
        properties: { value: JSON.stringify(node.properties) },
      }],
    },
  });
}

describe('SparqlGraphStore', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('uses derived update endpoint for node upserts', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(null, { status: 204 }),
    );

    const store = new SparqlGraphStore({
      query_url: 'http://localhost:3030/registry/sparql',
      username: 'admin',
      password: 'admin',
    });

    await store.upsertNode({
      urn: 'urn:sg:agent:cursor:test',
      entity_type: 'AGENT',
      properties: { agent_key: 'cursor:test' },
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0]?.[0]).toBe('http://localhost:3030/registry/update');
    expect(fetchMock.mock.calls[0]?.[1]).toMatchObject({
      method: 'POST',
      headers: {
        'content-type': 'application/sparql-update',
        authorization: expect.stringMatching(/^Basic /),
      },
    });
  });

  it('replaces a matching revision with a conditional UPDATE guarded by the current literal', async () => {
    const current = revisionedNode(1, 'current');
    const replacement = revisionedNode(2, 'replacement');
    const fetchMock = vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(nodeSelectResponse(current))
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(nodeSelectResponse(replacement));
    const store = new SparqlGraphStore({ query_url: 'http://localhost:3030/registry/sparql' });

    await expect(store.updateNodeIfRevision(replacement, 1)).resolves.toEqual({
      updated: true,
      node: replacement,
    });

    expect(fetchMock).toHaveBeenCalledTimes(3);
    const update = String(fetchMock.mock.calls[1]?.[1]?.body ?? '');
    expect(update).toContain('DELETE {');
    expect(update).toContain('?old_entity_type');
    expect(update).toContain('?old_properties');
    expect(update).toContain('INSERT {');
    expect(update).toContain('WHERE {');
    expect(fetchMock.mock.calls[1]?.[0]).toBe('http://localhost:3030/registry/update');
    expect(fetchMock.mock.calls[1]?.[1]).toMatchObject({
      method: 'POST',
      headers: { 'content-type': 'application/sparql-update' },
    });

    const insert = update.slice(update.indexOf('INSERT'), update.indexOf('WHERE'));
    const where = update.slice(update.indexOf('WHERE'));
    expect(insert).toContain(JSON.stringify(replacement.entity_type));
    expect(insert).toContain(JSON.stringify(JSON.stringify(replacement.properties)));
    expect(where).toContain(`<${REVISION_URN}>`);
    expect(where).toContain(JSON.stringify(current.entity_type));
    expect(where).toContain(JSON.stringify(JSON.stringify(current.properties)));
    expect(where).not.toContain(JSON.stringify(JSON.stringify(replacement.properties)));
  });

  it('does not issue an update when the expected revision is already stale', async () => {
    const current = revisionedNode(2, 'winner');
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(nodeSelectResponse(current));
    const store = new SparqlGraphStore({ query_url: 'http://localhost:3030/registry/sparql' });

    await expect(store.updateNodeIfRevision(revisionedNode(2, 'stale'), 1)).resolves.toEqual({
      updated: false,
      node: current,
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(String(fetchMock.mock.calls[0]?.[1]?.body ?? '')).toContain('SELECT ?entity_type ?properties');
  });

  it('returns the durable winner when the conditional update no longer matches the pre-read node', async () => {
    const current = revisionedNode(1, 'current');
    const winner = revisionedNode(2, 'concurrent-winner');
    const fetchMock = vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(nodeSelectResponse(current))
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(nodeSelectResponse(winner));
    const store = new SparqlGraphStore({ query_url: 'http://localhost:3030/registry/sparql' });

    await expect(store.updateNodeIfRevision(revisionedNode(2, 'loser'), 1)).resolves.toEqual({
      updated: false,
      node: winner,
    });

    const update = String(fetchMock.mock.calls[1]?.[1]?.body ?? '');
    const where = update.slice(update.indexOf('WHERE'));
    expect(where).toContain(JSON.stringify(JSON.stringify(current.properties)));
    expect(where).not.toContain(JSON.stringify(JSON.stringify(winner.properties)));
  });

  it('rejects a replacement without the exact next revision', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch');
    const store = new SparqlGraphStore({ query_url: 'http://localhost:3030/registry/sparql' });

    await expect(store.updateNodeIfRevision(revisionedNode(3, 'invalid'), 1)).rejects.toThrow(
      'Graph node revision must advance exactly from 1 to 2.',
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('conditionally allocates a node with an ASK ownership marker and cleans it up', async () => {
    const bodies: string[] = [];
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
      const body = String(init?.body ?? '');
      bodies.push(body);
      if (body.trimStart().startsWith('ASK')) return Response.json({ boolean: true });
      if (body.includes('SELECT ?entity_type')) {
        return Response.json({
          results: {
            bindings: [{
              entity_type: { value: 'AGENT' },
              properties: { value: '{"namespace_id":"team-red"}' },
            }],
          },
        });
      }
      return new Response(null, { status: 204 });
    });
    const store = new SparqlGraphStore({ query_url: 'http://localhost:3030/registry/sparql' });
    const result = await store.insertNodeIfAbsent({
      urn: 'urn:sg:agent:cursor:race',
      entity_type: 'AGENT',
      properties: { namespace_id: 'team-red' },
    });

    expect(result).toMatchObject({ created: true, node: { properties: { namespace_id: 'team-red' } } });
    expect(fetchMock).toHaveBeenCalledTimes(4);
    expect(bodies[0]).toContain('FILTER NOT EXISTS');
    expect(bodies[1]).toContain('ASK');
    expect(bodies[2]).toContain('DELETE DATA');
    expect(bodies[3]).toContain('SELECT ?entity_type');
  });

  it('parses node results from SPARQL JSON responses', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(
        JSON.stringify({
          results: {
            bindings: [
              {
                entity_type: { value: 'AGENT' },
                properties: { value: '{"agent_key":"cursor:test","display_name":"Test"}' },
              },
            ],
          },
        }),
        {
          status: 200,
          headers: { 'content-type': 'application/sparql-results+json' },
        },
      ),
    );

    const store = new SparqlGraphStore({
      query_url: 'http://localhost:3030/registry/sparql',
    });

    const got = await store.getNode('urn:sg:agent:cursor:test');
    expect(got).toEqual({
      urn: 'urn:sg:agent:cursor:test',
      entity_type: 'AGENT',
      properties: {
        agent_key: 'cursor:test',
        display_name: 'Test',
      },
    });
  });

  it('parses edge traversal results from SPARQL JSON responses', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(
        JSON.stringify({
          results: {
            bindings: [
              {
                to_urn: { value: 'urn:sg:skill:skill:test' },
                predicate: { value: 'sg:usesSkill' },
                properties: { value: '{}' },
              },
            ],
          },
        }),
        {
          status: 200,
          headers: { 'content-type': 'application/sparql-results+json' },
        },
      ),
    );

    const store = new SparqlGraphStore({
      query_url: 'http://localhost:3030/registry/sparql',
    });

    const edges = await store.listEdgesFrom('urn:sg:agent:cursor:test', 'sg:usesSkill');
    expect(edges).toEqual([
      {
        from_urn: 'urn:sg:agent:cursor:test',
        to_urn: 'urn:sg:skill:skill:test',
        predicate: 'sg:usesSkill',
        properties: {},
      },
    ]);
  });
});
