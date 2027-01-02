import { afterEach, describe, expect, it, vi } from 'vitest';
import { createHash } from 'node:crypto';

import { buildRegistryCore } from '../../../registry/application/build-registry-core.js';
import { canonicalJsonString } from '../../../registry/application/services/canonical-json.js';
import type {
  ArtifactRecord,
  ArtifactStore,
  GetArtifactResult,
  PutArtifactInput,
} from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import { agentUrn, agentVersionUrn, skillUrn, skillVersionUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';

class MemoryArtifactStore implements ArtifactStore {
  private readonly objects = new Map<string, { record: ArtifactRecord; bytes: Uint8Array }>();

  async put(input: PutArtifactInput): Promise<ArtifactRecord> {
    const bytes = new Uint8Array(input.bytes);
    const sha256 = createHash('sha256').update(bytes).digest('hex');
    const record: ArtifactRecord = {
      sha256,
      size_bytes: bytes.byteLength,
      ...(input.media_type ? { media_type: input.media_type } : {}),
      ...(input.original_path ? { original_path: input.original_path } : {}),
    };
    this.objects.set(sha256, { record, bytes });
    return { ...record };
  }

  async getBySha256(sha256: string): Promise<GetArtifactResult | null> {
    const object = this.objects.get(sha256);
    if (!object) return null;
    const computed_sha256 = createHash('sha256').update(object.bytes).digest('hex');
    return {
      record: { ...object.record },
      bytes: new Uint8Array(object.bytes),
      computed_sha256,
      digest_verified: computed_sha256 === sha256,
    };
  }
}

function buildCore() {
  return buildRegistryCore({
    graph_backend: 'memory',
    artifact_backend: 'fs',
    objects_dir: 'unused-by-memory-artifact-store',
    artifact_store: new MemoryArtifactStore(),
  });
}

function freezeClock() {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(new Date('2026-12-15T12:00:00.000Z'));
}

afterEach(() => {
  vi.useRealTimers();
});

async function publishedSkill(namespaceId?: string) {
  const core = buildCore();
  const namespace = namespaceId ? { namespace_id: namespaceId } : {};
  await core.service.createSkill({
    skill_key: 'skill:stable-publication',
    display_name: 'Stable publication',
    description: 'The namespace must not change signed publication bytes.',
    ...namespace,
  });
  await core.service.createSkillDraft({
    skill_key: 'skill:stable-publication',
    display_name: 'Stable publication',
    description: 'The namespace must not change signed publication bytes.',
    artifact: { content: '# Stable publication\n', encoding: 'utf8', original_path: 'skills/stable-publication.md' },
    author: 'namespace-tester',
    ...namespace,
  });
  await core.service.publishSkillVersion({
    skill_key: 'skill:stable-publication',
    version: 1,
    author: 'namespace-tester',
  });
  return core;
}

async function directAgent(namespaceId?: string) {
  const core = buildCore();
  await core.service.createAgent({
    agent_key: 'agent:stable-publication',
    display_name: 'Stable agent',
    description: 'The namespace must not change signed agent bytes.',
    source_path: 'agents/stable-publication.md',
    artifact: { content: '# Stable agent\n', encoding: 'utf8', original_path: 'agents/stable-publication.md' },
    governance: { publisher: 'namespace-tester', policy_version: 'registry-policy/v1' },
    ...(namespaceId ? { namespace_id: namespaceId } : {}),
  });
  return core;
}

function expectCanonicalDigest(envelope: { canonical_json: string; canonical_json_sha256: string }) {
  expect(canonicalJsonString(JSON.parse(envelope.canonical_json))).toBe(envelope.canonical_json);
  expect(createHash('sha256').update(envelope.canonical_json, 'utf8').digest('hex')).toBe(envelope.canonical_json_sha256);
}

describe('root-only namespace metadata and canonical publication stability', () => {
  it('keeps namespace_id off SKILL_VERSION properties and preserves frozen JSON/RDF bytes versus an unnamed entity', async () => {
    freezeClock();
    const baseline = await publishedSkill();
    const namespaced = await publishedSkill('team-red');

    expect((await baseline.graph.getNode(skillUrn('skill:stable-publication')))?.properties['namespace_id']).toBe('global');
    expect((await namespaced.graph.getNode(skillUrn('skill:stable-publication')))?.properties['namespace_id']).toBe('team-red');
    for (const core of [baseline, namespaced]) {
      const versions = await core.graph.listNodesByType('SKILL_VERSION');
      expect(versions).toHaveLength(1);
      expect(versions[0]?.properties).not.toHaveProperty('namespace_id');
    }

    const baselineEnvelope = await baseline.service.getSkillPublicationEnvelope({ skill_key: 'skill:stable-publication', version: 1 });
    const namespacedEnvelope = await namespaced.service.getSkillPublicationEnvelope({ skill_key: 'skill:stable-publication', version: 1 });
    expect(baselineEnvelope).not.toBeNull();
    expect(namespacedEnvelope).not.toBeNull();
    expect(namespacedEnvelope?.canonical_json).toBe(baselineEnvelope?.canonical_json);
    expect(namespacedEnvelope?.canonical_json_sha256).toBe(baselineEnvelope?.canonical_json_sha256);
    expect(namespacedEnvelope?.canonical_rdf_sha256).toBe(baselineEnvelope?.canonical_rdf_sha256);
    expect(namespacedEnvelope?.canonical_rdf_sha256).toMatch(/^[0-9a-f]{64}$/);
    expectCanonicalDigest(namespacedEnvelope!);

    const canonicalPayload = JSON.parse(namespacedEnvelope!.canonical_json) as { properties: Record<string, unknown> };
    expect(canonicalPayload.properties).not.toHaveProperty('namespace_id');
    expect(namespacedEnvelope!.canonical_json).not.toContain('namespace_id');
    expect(namespacedEnvelope!.canonical_json).not.toContain('team-red');

    const baselineRdf = await baseline.service.getArtifact({ sha256: baselineEnvelope!.canonical_rdf_sha256! });
    const namespacedRdf = await namespaced.service.getArtifact({ sha256: namespacedEnvelope!.canonical_rdf_sha256! });
    expect(baselineRdf?.content).toBe(namespacedRdf?.content);
    expect(namespacedRdf?.content).not.toContain('namespace_id');
    expect(namespacedRdf?.content).not.toContain('team-red');
  });

  it('atomically allocates one namespace when skills or agents are first created concurrently', async () => {
    for (const kind of ['skill', 'agent'] as const) {
      const core = buildCore();
      const key = `${kind}:concurrent-create`;
      const create = (namespace_id: string) => kind === 'skill'
        ? core.service.createSkill({ skill_key: key, namespace_id })
        : core.service.createAgent({ agent_key: key, namespace_id });
      const results = await Promise.allSettled([create('team-red'), create('team-blue')]);
      expect(results.map((result) => result.status).sort()).toEqual(['fulfilled', 'rejected']);
      const root = await core.graph.getNode(kind === 'skill' ? skillUrn(key) : agentUrn(key));
      expect(['team-red', 'team-blue']).toContain(root?.properties['namespace_id']);
    }
  });

  it.each(['skill', 'agent'] as const)('claims distinct version numbers for concurrent %s drafts', async (kind) => {
    const { service, graph } = buildCore();
    const key = `${kind}:draft-claim`;
    const draft = async (content: string) => {
      const input = { author: 'writer', artifact: { content, encoding: 'utf8' as const } };
      return kind === 'skill'
        ? (await service.createSkillDraft({ ...input, skill_key: key })).result.skill_version
        : (await service.createAgentDraft({ ...input, agent_key: key })).result.agent_version;
    };
    const inputs = ['first', 'second', 'third'];
    const versions = await Promise.all(inputs.map(draft));
    expect(versions.map((v) => v.properties['version']).sort()).toEqual([1, 2, 3]);
    for (const [index, version] of versions.entries()) {
      const stored = await graph.getNode(version.urn);
      expect(stored?.properties['artifact_sha256']).toBe(createHash('sha256').update(inputs[index]!).digest('hex'));
    }
    expect((await draft('first')).urn).toBe(versions[0]?.urn);
  });

  it.each(['skill', 'agent'] as const)('respects explicit %s draft bindings when reusing bytes', async (kind) => {
    const { service } = buildCore();
    const draft = async (governance: { policy_version?: string; ontology_version?: string } = {}) => {
      const input = { author: 'writer', governance, artifact: { content: '# same', encoding: 'utf8' as const } };
      return kind === 'skill'
        ? (await service.createSkillDraft({ ...input, skill_key: 'skill:bindings' })).result.skill_version
        : (await service.createAgentDraft({ ...input, agent_key: 'agent:bindings' })).result.agent_version;
    };
    const first = await draft({ policy_version: 'policy/v1', ontology_version: 'ontology/v1' });
    expect((await draft()).urn).toBe(first.urn);
    for (const binding of [{ policy_version: 'policy/v2' }, { ontology_version: 'ontology/v2' }]) {
      const next = await draft(binding);
      expect(next.urn).not.toBe(first.urn);
      expect(next.properties).toMatchObject(binding);
      expect((await draft(binding)).urn).toBe(next.urn);
    }
  });

  it.each(['skill', 'agent'] as const)('resumes an interrupted %s draft without exposing partial state', async (kind) => {
    const { service, graph } = buildCore();
    const create = (content = '# retry') => {
      const input = { author: 'writer', artifact: { content, encoding: 'utf8' as const } };
      return kind === 'skill'
        ? service.createSkillDraft({ ...input, skill_key: 'skill:retry' })
        : service.createAgentDraft({ ...input, agent_key: 'agent:retry' });
    };
    const read = () => kind === 'skill'
      ? service.getSkillVersion({ skill_key: 'skill:retry', version: 1 })
      : service.getAgentVersion({ agent_key: 'agent:retry', version: 1 });
    const upsert = graph.upsertEdge.bind(graph);
    const writes = vi.spyOn(graph, 'upsertEdge').mockImplementation(async (edge) => {
      if (edge.predicate === 'sg:hasVersion') throw new Error('link interrupted');
      await upsert(edge);
    });
    await expect(create()).rejects.toThrow('link interrupted');
    writes.mockRestore();
    expect(await read()).toBeNull();
    const urn = kind === 'skill' ? skillVersionUrn('skill:retry', 1) : agentVersionUrn('agent:retry', 1);
    expect(await service.getPublicationGateHints({ publication_urn: urn })).toBeNull();
    await create('# another writer');
    expect((await create()).task.task.properties['status']).toBe('completed');
    expect((await read())?.artifacts).toHaveLength(1);
    expect((await create()).task.task.properties['status']).toBe('noop');
  });

  it('does not allocate another version for an identical concurrent draft', async () => {
    const { service, graph } = buildCore();
    const create = () => service.createSkillDraft({
      skill_key: 'skill:simultaneous', author: 'writer', artifact: { content: '# same', encoding: 'utf8' },
    });
    const results = await Promise.allSettled([create(), create()]);
    for (const result of results) {
      if (result.status === 'rejected') expect(result.reason).toMatchObject({ code: 'SKILL_VERSION_CREATE_CONFLICT' });
    }
    expect(results.filter((result) => result.status === 'fulfilled' &&
      result.value.task.task.properties['status'] === 'completed')).toHaveLength(1);
    expect((await create()).task.task.properties['status']).toBe('noop');
    expect(await graph.listNodesByType('SKILL_VERSION')).toHaveLength(1);
  });

  it('keeps the winning root namespace when first drafts race across namespaces', async () => {
    const core = buildCore();
    const skillKey = 'skill:concurrent-draft';
    const agentKey = 'agent:concurrent-draft';
    const skillDraft = (namespace_id: string) => core.service.createSkillDraft({
      skill_key: skillKey,
      namespace_id,
      author: 'namespace-tester',
      artifact: { content: `# ${namespace_id}`, encoding: 'utf8' },
    });
    const agentDraft = (namespace_id: string) => core.service.createAgentDraft({
      agent_key: agentKey,
      namespace_id,
      author: 'namespace-tester',
      artifact: { content: `# ${namespace_id}`, encoding: 'utf8' },
    });
    const skillResults = await Promise.allSettled([skillDraft('team-red'), skillDraft('team-blue')]);
    const agentResults = await Promise.allSettled([agentDraft('team-red'), agentDraft('team-blue')]);
    for (const [results, urn, versionType] of [
      [skillResults, skillUrn(skillKey), 'SKILL_VERSION'],
      [agentResults, agentUrn(agentKey), 'AGENT_VERSION'],
    ] as const) {
      expect(results.map((result) => result.status).sort()).toEqual(['fulfilled', 'rejected']);
      const rejected = results.find((result) => result.status === 'rejected');
      expect(rejected?.status === 'rejected' ? rejected.reason : undefined).toMatchObject({
        code: versionType === 'SKILL_VERSION' ? 'SKILL_CREATE_CONFLICT' : 'AGENT_CREATE_CONFLICT',
      });
      const root = await core.graph.getNode(urn);
      expect(['team-red', 'team-blue']).toContain(root?.properties['namespace_id']);
      expect(await core.graph.listNodesByType(versionType)).toHaveLength(1);
    }
  });

  it('stamps direct-created AGENT roots without changing AGENT_VERSION properties or canonical JSON versus an unnamed entity', async () => {
    freezeClock();
    const baseline = await directAgent();
    const namespaced = await directAgent('team-red');

    expect((await baseline.graph.getNode(agentUrn('agent:stable-publication')))?.properties['namespace_id']).toBe('global');
    expect((await namespaced.graph.getNode(agentUrn('agent:stable-publication')))?.properties['namespace_id']).toBe('team-red');
    for (const core of [baseline, namespaced]) {
      const versions = await core.graph.listNodesByType('AGENT_VERSION');
      expect(versions).toHaveLength(1);
      expect(versions[0]?.properties).not.toHaveProperty('namespace_id');
    }

    const baselineEnvelope = await baseline.service.getAgentPublicationEnvelope({ agent_key: 'agent:stable-publication', version: 1 });
    const namespacedEnvelope = await namespaced.service.getAgentPublicationEnvelope({ agent_key: 'agent:stable-publication', version: 1 });
    expect(baselineEnvelope).not.toBeNull();
    expect(namespacedEnvelope).not.toBeNull();
    expect(namespacedEnvelope?.canonical_json).toBe(baselineEnvelope?.canonical_json);
    expect(namespacedEnvelope?.canonical_json_sha256).toBe(baselineEnvelope?.canonical_json_sha256);
    expectCanonicalDigest(namespacedEnvelope!);
    expect(namespacedEnvelope!.canonical_json).not.toContain('namespace_id');
    expect(namespacedEnvelope!.canonical_json).not.toContain('team-red');
    const canonicalPayload = JSON.parse(namespacedEnvelope!.canonical_json) as { entity_type: string; properties: Record<string, unknown> };
    expect(canonicalPayload.entity_type).toBe('AGENT_VERSION');
    expect(canonicalPayload.properties).not.toHaveProperty('namespace_id');
  });
});
