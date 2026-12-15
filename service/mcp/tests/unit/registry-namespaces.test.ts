import { describe, expect, it } from 'vitest';

import type { ArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import type { RegistryService } from '../../../registry/application/ports/registry-service.js';
import { DefaultRegistryService } from '../../../registry/application/services/default-registry-service.js';
import type { ExecutionContext } from '../../src/application/ports/warehouse-connector.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = {} as ExecutionContext;

function seed(graph: InMemoryGraphStore, entity_type: 'SKILL' | 'AGENT', key: string, namespace_id?: string) {
  const plural = entity_type === 'SKILL' ? 'skill' : 'agent';
  const root = `urn:sg:${plural}:${key}`;
  return graph.upsertNode({
    urn: root,
    entity_type,
    properties: {
      [`${plural}_key`]: key,
      description: 'namespace discovery probe',
      ...(namespace_id ? { namespace_id } : {}),
    },
  });
}

function buildConnectors(graph: InMemoryGraphStore) {
  const cas = {} as unknown as ArtifactStore;
  const service = new DefaultRegistryService({ graph, cas });
  const gate = new RegistryReadGate(service, REGISTRY_READ_GATE_OFF);
  return [
    new InMemoryRegistryConnector({ graph, cas }, gate),
    new RegistryServiceConnector(service, gate),
  ] as const;
}

describe('registry public namespace discovery', () => {
  it('filters legacy-global and named roots before pagination and search limits', async () => {
    const graph = new InMemoryGraphStore();
    // Deliberately insert global first so backend paging before namespace
    // filtering would return the wrong record.
    await seed(graph, 'SKILL', 'skill:global-probe');
    await seed(graph, 'SKILL', 'skill:platform-probe', 'platform');
    await seed(graph, 'AGENT', 'agent:global-probe');
    await seed(graph, 'AGENT', 'agent:platform-probe', 'platform');

    const [inMemory, core] = buildConnectors(graph);
    const inMemorySkills = await inMemory.listSkills({ limit: 1, namespace_id: 'platform' }, ctx);
    const coreSkills = await core.listSkills({ limit: 1, namespace_id: 'platform' }, ctx);
    expect(inMemorySkills.skills.map((skill) => [skill.skill_key, skill.namespace_id])).toEqual([
      ['skill:platform-probe', 'platform'],
    ]);
    expect(coreSkills.skills.map((skill) => [skill.skill_key, skill.namespace_id])).toEqual([
      ['skill:platform-probe', 'platform'],
    ]);

    const legacy = await inMemory.listSkills({ namespace_id: 'global' }, ctx);
    expect(legacy.skills).toEqual([
      expect.objectContaining({ skill_key: 'skill:global-probe', namespace_id: 'global' }),
    ]);

    const agents = await inMemory.listAgents({ limit: 1, namespace_id: 'platform' }, ctx);
    expect(agents.agents.map((agent) => [agent.agent_key, agent.namespace_id])).toEqual([
      ['agent:platform-probe', 'platform'],
    ]);
  });

  it('applies namespace filtering to MCP search results', async () => {
    const graph = new InMemoryGraphStore();
    await seed(graph, 'SKILL', 'skill:global-probe');
    await seed(graph, 'SKILL', 'skill:platform-probe', 'platform');

    const out = await new InMemoryRegistryConnector(
      { graph, cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    ).search({ query: 'namespace discovery probe', type: 'skill', mode: 'keyword', sort: 'default', namespace_id: 'platform', limit: 1 }, ctx);

    expect(out.skills.map((skill) => [skill.skill_key, skill.namespace_id])).toEqual([
      ['skill:platform-probe', 'platform'],
    ]);
  });
});
