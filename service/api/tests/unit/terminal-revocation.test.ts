import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it, vi } from 'vitest';
import { agentUrn, agentVersionUrn, skillUrn, skillVersionUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
import { DefaultRegistryService } from '../../../registry/application/services/default-registry-service.js';
import { buildRegistryCore } from '../../../registry/application/build-registry-core.js';

it.each(['memory', 'json_file'] as const)('keeps revocation terminal across stale version writes on %s', async (graph_backend) => {
  const dir = await mkdtemp(join(tmpdir(), 'registry-revoke-'));
  try {
    const { service, graph } = buildRegistryCore({
      graph_backend,
      graph_state_file: join(dir, 'graph.json'),
      artifact_backend: 'fs',
      objects_dir: join(dir, 'objects'),
    });
    const artifact = { content: '# sample', original_path: 'sample.md', encoding: 'utf8' as const };
    const skill = { skill_key: 'skill:sample', author: 'writer', version: 1 };
    await service.createSkillDraft({ ...skill, artifact });
    await service.validateSkillVersion(skill);
    const published = await service.publishSkillVersion(skill);
    await service.revokeSkillVersion(skill);
    const readSkill = vi.spyOn(service, 'getSkillVersion');
    readSkill.mockResolvedValueOnce(published.result);
    await expect(service.revalidateSkillVersion(skill)).rejects.toMatchObject({ code: 'SKILL_VERSION_WRITE_CONFLICT' });
    readSkill.mockResolvedValueOnce(published.result);
    await expect(service.promoteSkillVersion(skill)).rejects.toMatchObject({ code: 'SKILL_VERSION_WRITE_CONFLICT' });
    readSkill.mockResolvedValueOnce(published.result);
    await expect(service.reviewSkillVersion({ ...skill, decision: 'approve' })).rejects.toMatchObject({
      code: 'SKILL_VERSION_WRITE_CONFLICT',
    });
    expect(await graph.listEdgesFrom(published.result.skill_version.urn, 'sg:reviewedBy')).toEqual([]);
    expect((await service.getSkillVersion(skill))?.skill_version.properties).toMatchObject({
      lifecycle_status: 'revoked', revoked: true, active: false,
    });
    expect(await service.getActiveSkillVersion(skill)).toBeNull();
    const skillRoot = (await graph.getNode(skillUrn(skill.skill_key)))!;
    await graph.upsertNode({
      ...skillRoot,
      properties: { ...skillRoot.properties, active_version_urn: published.result.skill_version.urn },
    });
    expect(await service.getActiveSkillVersion(skill)).toBeNull();
    const skillDetails = await service.getSkillByKey(skill);
    expect(skillDetails?.active_version).toBeUndefined();
    expect(skillDetails?.skill.properties['active_version_urn']).toBeUndefined();
    await service.revokeSkillVersion(skill);
    expect((await graph.getNode(skillRoot.urn))?.properties['active_version_urn']).toBeUndefined();

    const agent = { agent_key: 'agent:sample', author: 'writer', version: 1 };
    await service.createAgentDraft({ ...agent, artifact });
    await service.validateAgentVersion(agent);
    const publishedAgent = await service.publishAgentVersion(agent);
    await service.revokeAgentVersion(agent);
    const readAgent = vi.spyOn(service, 'getAgentVersion').mockResolvedValueOnce(publishedAgent.result);
    await expect(service.revalidateAgentVersion(agent)).rejects.toMatchObject({ code: 'AGENT_VERSION_WRITE_CONFLICT' });
    readAgent.mockResolvedValueOnce(publishedAgent.result);
    await expect(service.reviewAgentVersion({ ...agent, decision: 'reject' })).rejects.toMatchObject({
      code: 'AGENT_VERSION_WRITE_CONFLICT',
    });
    expect(await graph.listEdgesFrom(publishedAgent.result.agent_version.urn, 'sg:reviewedBy')).toEqual([]);
    expect((await service.getAgentVersion(agent))?.agent_version.properties).toMatchObject({
      lifecycle_status: 'revoked', revoked: true, active: false,
    });
    expect(await service.getActiveAgentVersion(agent)).toBeNull();
    const agentRoot = (await graph.getNode(agentUrn(agent.agent_key)))!;
    await graph.upsertNode({
      ...agentRoot,
      properties: { ...agentRoot.properties, active_version_urn: publishedAgent.result.agent_version.urn },
    });
    expect(await service.getActiveAgentVersion(agent)).toBeNull();
    const agentDetails = await service.getAgentByKey(agent);
    expect(agentDetails?.active_version).toBeUndefined();
    expect(agentDetails?.agent.properties['active_version_urn']).toBeUndefined();
    await service.revokeAgentVersion(agent);
    expect((await graph.getNode(agentRoot.urn))?.properties['active_version_urn']).toBeUndefined();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

it.each([
  ['skill', 'target'], ['agent', 'target'], ['skill', 'previous'], ['agent', 'previous'],
  ['skill', 'selection'], ['agent', 'selection'],
] as const)('keeps the active %s intact if the %s changes during promotion', async (kind, conflict) => {
  const dir = await mkdtemp(join(tmpdir(), 'registry-promote-'));
  try {
    const { service, graph } = buildRegistryCore({ graph_backend: 'memory', objects_dir: dir });
    const input = { skill_key: 'skill:demo', agent_key: 'agent:demo', author: 'writer', version: 2 };
    const root = kind === 'skill' ? skillUrn(input.skill_key) : agentUrn(input.agent_key);
    const urn = (version: number) => kind === 'skill'
      ? skillVersionUrn(input.skill_key, version) : agentVersionUrn(input.agent_key, version);
    const previous = urn(1);
    const next = urn(2);
    const entity_type = kind === 'skill' ? 'SKILL_VERSION' : 'AGENT_VERSION';
    const properties = { lifecycle_status: 'published', active: true, version: 1 };
    await graph.upsertNode({
      urn: root, entity_type: kind === 'skill' ? 'SKILL' : 'AGENT', properties: { active_version_urn: previous },
    });
    await graph.upsertNode({ urn: previous, entity_type, properties });
    await graph.upsertNode({ urn: next, entity_type, properties: { ...properties, active: false, version: 2 } });
    const replace = graph.replaceNodeIfUnchanged.bind(graph);
    graph.replaceNodeIfUnchanged = async (node, expected) => {
      if (conflict === 'target' && node.urn === next && node.properties['active']) {
        await graph.upsertNode({
          ...node, properties: { lifecycle_status: 'revoked', active: false, revoked: true, version: 2 },
        });
      }
      if (conflict === 'previous' && node.urn === previous) {
        await graph.upsertNode({ ...node, properties: { ...properties, reviewed_by: 'other' } });
      }
      return replace(node, expected);
    };
    if (conflict === 'selection') {
      if (kind === 'skill') vi.spyOn(service, 'getActiveSkillVersion').mockResolvedValueOnce(null);
      else vi.spyOn(service, 'getActiveAgentVersion').mockResolvedValueOnce(null);
    }
    const promote = kind === 'skill' ? service.promoteSkillVersion(input) : service.promoteAgentVersion(input);
    await expect(promote).rejects.toMatchObject({ code: `${entity_type}_WRITE_CONFLICT` });
    expect((await graph.getNode(root))?.properties['active_version_urn']).toBe(previous);
    expect((await graph.getNode(previous))?.properties).toEqual(
      conflict === 'previous' ? { ...properties, reviewed_by: 'other' } : properties,
    );
    expect(await graph.listEdgesFrom(next, 'sg:supersedesVersion')).toEqual([]);
    expect((await graph.getNode(next))?.properties).toMatchObject({
      active: false, lifecycle_status: conflict === 'target' ? 'revoked' : 'published',
    });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

it.each([
  ['skill', false], ['agent', false], ['skill', true], ['agent', true],
] as const)('preserves a concurrent first %s publication (prepared=%s)', async (kind, prepared) => {
  const dir = await mkdtemp(join(tmpdir(), 'registry-publish-'));
  try {
    const { service, graph } = buildRegistryCore({ graph_backend: 'memory', objects_dir: dir });
    const input = { skill_key: 'skill:demo', agent_key: 'agent:demo', author: 'writer' };
    const root = kind === 'skill' ? skillUrn(input.skill_key) : agentUrn(input.agent_key);
    const urn = (v: number) => kind === 'skill' ? skillVersionUrn(input.skill_key, v) : agentVersionUrn(input.agent_key, v);
    const publish = (version: number, prepared_publication_urn?: string) => {
      const args = { ...input, version, ...(prepared_publication_urn ? { prepared_publication_urn } : {}) };
      return kind === 'skill' ? service.publishSkillVersion(args) : service.publishAgentVersion(args);
    };
    for (const version of [1, 2]) {
      const artifact = { content: '# sample v' + version, original_path: 'demo.md', encoding: 'utf8' as const };
      if (kind === 'skill') {
        await service.createSkillDraft({ ...input, artifact });
        await service.validateSkillVersion({ ...input, version });
      } else {
        await service.createAgentDraft({ ...input, artifact });
        await service.validateAgentVersion({ ...input, version });
      }
    }
    const candidate = prepared && (kind === 'skill'
      ? await service.prepareSkillPublication({ ...input, version: 2 })
      : await service.prepareAgentPublication({ ...input, version: 2 }));
    const read = graph.getNode.bind(graph);
    graph.getNode = async (key) => {
      const result = await read(key);
      if (key === root) {
        graph.getNode = read;
        await publish(1);
      }
      return result;
    };
    const suffix = prepared ? 'VERSION_PUBLISH_PREPARED_STALE' : 'WRITE_CONFLICT';
    await expect(publish(2, candidate ? candidate.prepared_publication_urn : undefined))
      .rejects.toMatchObject({ code: `${kind.toUpperCase()}_${suffix}` });
    expect((await graph.getNode(urn(2)))?.properties).toMatchObject({ active: false, lifecycle_status: 'validated' });
    const selected = (await graph.getNode(root))!;
    expect(selected.properties['active_version_urn']).toBe(urn(1));
    expect((await graph.getNode(urn(1)))?.properties['active']).toBe(true);
    if (candidate) {
      if (kind === 'skill') await service.revokeSkillVersion({ ...input, version: 1 });
      else await service.revokeAgentVersion({ ...input, version: 1 });
      await graph.upsertNode(selected);
      await publish(2, candidate.prepared_publication_urn);
      const envelope = kind === 'skill'
        ? await service.getSkillPublicationEnvelope({ ...input, version: 2 })
        : await service.getAgentPublicationEnvelope({ ...input, version: 2 });
      expect(envelope?.canonical_json).toBe(candidate.canonical_json);
      expect((await graph.getNode(root))?.properties['active_version_urn']).toBe(urn(2));
    } else {
      await publish(2);
      expect((await graph.getNode(root))?.properties['active_version_urn']).toBe(urn(1));
      expect((await graph.getNode(urn(2)))?.properties['active']).toBe(false);
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

it('clears a direct agent claim when another version wins during the initial append', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'registry-create-'));
  try {
    const core = buildRegistryCore({ graph_backend: 'memory', objects_dir: dir });
    const agent_key = 'agent:direct';
    const first = agentVersionUrn(agent_key, 1);
    const writer = new DefaultRegistryService({
      graph: core.graph,
      cas: core.cas,
      appendIntentPublisher: {
        async publishAppendIntent({ source_urn, source_type, digest }) {
          if (source_urn === first) {
            const envelope = await core.service.getAgentPublicationEnvelope({ agent_key, version: 1 });
            expect(digest).toBe(envelope?.canonical_json_sha256);
            expect(JSON.parse(envelope!.canonical_json).properties.active).toBe(true);
            const artifact = { content: '# v2', original_path: 'agent.md', encoding: 'utf8' as const };
            await core.service.createAgentDraft({ agent_key, author: 'other', artifact });
            await core.service.publishAgentVersion({ agent_key, author: 'other', version: 2 });
          }
          return { log_id: 'test', source_type, request_id: '1', request_record_sha256: digest, s3_uri: 's3://test/1' };
        },
      },
    });
    await expect(writer.createAgent({ agent_key })).rejects.toMatchObject({ code: 'AGENT_VERSION_WRITE_CONFLICT' });
    expect((await core.graph.getNode(first))?.properties['active']).toBe(false);
    expect((await core.service.getActiveAgentVersion({ agent_key }))?.agent_version.urn).toBe(agentVersionUrn(agent_key, 2));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
