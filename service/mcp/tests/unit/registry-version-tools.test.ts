import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import type { ArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import {
  agentUrn,
  agentVersionUrn,
  artifactUrn,
  skillUrn,
  skillVersionUrn,
} from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
import type { RegistryService } from '../../../registry/application/ports/registry-service.js';
import type { AuditPublisher } from '../../src/application/ports/audit-publisher.js';
import type { CognitiveService } from '../../src/application/ports/cognitive-service.js';
import type { PolicyService } from '../../src/application/ports/policy-service.js';
import type { RegistryConnector } from '../../src/application/ports/registry-connector.js';
import type {
  ExecutionContext,
  WarehouseConnector,
} from '../../src/application/ports/warehouse-connector.js';
import { ExecuteToolUseCase } from '../../src/application/usecases/execute-tool.js';
import {
  RegistryListSkillVersionsInputSchema,
  RegistryListSkillVersionsOutputSchema,
} from '../../src/contracts/tools/registry-list-skill-versions.js';
import {
  RegistryGetSkillVersionInputSchema,
  RegistryGetSkillVersionOutputSchema,
} from '../../src/contracts/tools/registry-get-skill-version.js';
import {
  RegistryGetActiveSkillVersionInputSchema,
  RegistryGetActiveSkillVersionOutputSchema,
} from '../../src/contracts/tools/registry-get-active-skill-version.js';
import {
  RegistryListAgentVersionsInputSchema,
  RegistryListAgentVersionsOutputSchema,
} from '../../src/contracts/tools/registry-list-agent-versions.js';
import {
  RegistryGetActiveAgentVersionInputSchema,
  RegistryGetActiveAgentVersionOutputSchema,
} from '../../src/contracts/tools/registry-get-active-agent-version.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import {
  REGISTRY_READ_GATE_OFF,
  RegistryReadGate,
  type RegistryReadGateConfig,
} from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-version-tools-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const SKILL_KEY = 'skill:demo';
const AGENT_KEY = 'agent:demo';
const SKILL_V1 = skillVersionUrn(SKILL_KEY, 1);
const SKILL_V2 = skillVersionUrn(SKILL_KEY, 2);
const AGENT_V1 = agentVersionUrn(AGENT_KEY, 1);
const ARTIFACT_SHA = 'a'.repeat(64);

const fresh = {
  freshness: 'fresh' as const,
  last_verified_at: '2026-12-20T00:00:00.000Z',
  verification_basis: 'published_at' as const,
  age_days: 1,
  certification_expires_at: null,
  certification_expired: false,
  expires_in_days: null,
  reasons: [],
};

const skillVersionDetails = {
  skill_version: {
    urn: SKILL_V1,
    properties: { skill_key: SKILL_KEY, version: 1, lifecycle_status: 'published' },
  },
  artifacts: [{ artifact_urn: artifactUrn(ARTIFACT_SHA), sha256: ARTIFACT_SHA }],
  upstream_versions: [{ skill_version_urn: skillVersionUrn('skill:upstream', 2) }],
  governance_artifacts: [
    {
      role: 'validation_report' as const,
      artifact_urn: artifactUrn('b'.repeat(64)),
      sha256: 'b'.repeat(64),
    },
  ],
  freshness: fresh,
};

const agentVersionDetails = {
  agent_version: {
    urn: AGENT_V1,
    properties: { agent_key: AGENT_KEY, version: 1, lifecycle_status: 'published' },
  },
  skills: [{ skill_urn: skillUrn(SKILL_KEY), skill_key: SKILL_KEY }],
  artifacts: [{ artifact_urn: artifactUrn(ARTIFACT_SHA), sha256: ARTIFACT_SHA }],
  harnesses: [{ harness_urn: 'urn:sg:harness:cursor', harness_name: 'cursor' }],
  governance_artifacts: [],
  freshness: fresh,
};

describe('skill and agent version tool schemas', () => {
  it('validates entity keys and positive versions', () => {
    for (const payload of [
      { skill_key: SKILL_KEY },
      { skill_key: 'skill/demo_v1.2-rc' },
      { skill_key: 'x'.repeat(200) },
    ]) {
      expect(RegistryListSkillVersionsInputSchema.safeParse(payload).success).toBe(true);
      expect(RegistryGetActiveSkillVersionInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      { agent_key: AGENT_KEY },
      { agent_key: 'agent/demo_v1.2-rc' },
      { agent_key: 'x'.repeat(200) },
    ]) {
      expect(RegistryListAgentVersionsInputSchema.safeParse(payload).success).toBe(true);
      expect(RegistryGetActiveAgentVersionInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      { skill_key: SKILL_KEY, version: 1 },
      { skill_key: SKILL_KEY, version: 42 },
      { skill_key: 'x'.repeat(200), version: 2_147_483_647 },
    ]) {
      expect(
        RegistryGetSkillVersionInputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(true);
    }

    for (const payload of [
      {},
      { skill_key: '' },
      { skill_key: 'x'.repeat(201) },
      { skill_key: '-bad' },
      { skill_key: 'bad key' },
      null,
      [],
    ]) {
      expect(RegistryListSkillVersionsInputSchema.safeParse(payload).success).toBe(false);
      expect(RegistryGetActiveSkillVersionInputSchema.safeParse(payload).success).toBe(false);
      expect(RegistryListAgentVersionsInputSchema.safeParse(payload).success).toBe(false);
      expect(RegistryGetActiveAgentVersionInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      {},
      { skill_key: SKILL_KEY },
      { skill_key: SKILL_KEY, version: 0 },
      { skill_key: SKILL_KEY, version: -1 },
      { skill_key: SKILL_KEY, version: 1.5 },
      { skill_key: SKILL_KEY, version: '1' },
      { skill_key: '', version: 1 },
      { skill_key: 'bad key', version: 1 },
      null,
    ]) {
      expect(RegistryGetSkillVersionInputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('parses version details outputs and rejects malformed outputs', () => {
    expect(
      RegistryListSkillVersionsOutputSchema.safeParse({ versions: [skillVersionDetails] }).success,
    ).toBe(true);
    expect(
      RegistryGetSkillVersionOutputSchema.safeParse(skillVersionDetails).success,
    ).toBe(true);
    expect(
      RegistryGetActiveSkillVersionOutputSchema.safeParse(skillVersionDetails).success,
    ).toBe(true);
    expect(
      RegistryListAgentVersionsOutputSchema.safeParse({ versions: [agentVersionDetails] }).success,
    ).toBe(true);
    expect(
      RegistryGetActiveAgentVersionOutputSchema.safeParse(agentVersionDetails).success,
    ).toBe(true);
    expect(RegistryListSkillVersionsOutputSchema.safeParse({ versions: [] }).success).toBe(true);
    expect(RegistryListAgentVersionsOutputSchema.safeParse({ versions: [] }).success).toBe(true);

    for (const payload of [
      null,
      {},
      { versions: null },
      { versions: [{}] },
      { versions: [{ ...skillVersionDetails, governance_artifacts: [{ role: 'other', artifact_urn: 'x' }] }] },
      { versions: [{ ...skillVersionDetails, freshness: { ...fresh, freshness: 'bogus' } }] },
      { versions: [{ ...agentVersionDetails, harnesses: [{ harness_urn: 1 }] }] },
    ]) {
      expect(RegistryListSkillVersionsOutputSchema.safeParse(payload).success).toBe(false);
      expect(RegistryListAgentVersionsOutputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      null,
      {},
      { ...skillVersionDetails, artifacts: [{ artifact_urn: 1 }] },
      { ...skillVersionDetails, upstream_versions: [{ skill_version_urn: 1 }] },
      { ...skillVersionDetails, governance_artifacts: [{ role: 'other', artifact_urn: 'x' }] },
      { ...skillVersionDetails, freshness: { ...fresh, age_days: -1 } },
    ]) {
      expect(RegistryGetSkillVersionOutputSchema.safeParse(payload).success).toBe(false);
      expect(RegistryGetActiveSkillVersionOutputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      null,
      {},
      { ...agentVersionDetails, skills: [{ skill_urn: 1 }] },
      { ...agentVersionDetails, artifacts: [{ artifact_urn: 1 }] },
      { ...agentVersionDetails, harnesses: [{ harness_urn: 1 }] },
      { ...agentVersionDetails, governance_artifacts: [{ role: 'other', artifact_urn: 'x' }] },
    ]) {
      expect(RegistryGetActiveAgentVersionOutputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('emits JSON Schema for every input and output contract', () => {
    for (const schema of [
      RegistryListSkillVersionsInputSchema,
      RegistryListSkillVersionsOutputSchema,
      RegistryGetSkillVersionInputSchema,
      RegistryGetSkillVersionOutputSchema,
      RegistryGetActiveSkillVersionInputSchema,
      RegistryGetActiveSkillVersionOutputSchema,
      RegistryListAgentVersionsInputSchema,
      RegistryListAgentVersionsOutputSchema,
      RegistryGetActiveAgentVersionInputSchema,
      RegistryGetActiveAgentVersionOutputSchema,
    ]) {
      expect(z.toJSONSchema(schema)).toBeTypeOf('object');
    }
  });
});

describe('skill and agent version tool registry metadata', () => {
  it('registers five READ_ONLY version 1.0.0 tools beside agent and skill reads', () => {
    const registry = ToolRegistry.buildDefault();
    const names = registry.list().map((entry) => entry.name);
    const agentGate = names.indexOf('registry.get_agent_gate_hints');
    expect(names.indexOf('registry.list_agent_versions')).toBe(agentGate + 1);
    expect(names.indexOf('registry.get_active_agent_version')).toBe(agentGate + 2);
    expect(names.indexOf('registry.list_skills')).toBe(agentGate + 3);
    const skillGate = names.indexOf('registry.get_skill_gate_hints');
    expect(names.indexOf('registry.list_skill_versions')).toBe(skillGate + 1);
    expect(names.indexOf('registry.get_skill_version')).toBe(skillGate + 2);
    expect(names.indexOf('registry.get_active_skill_version')).toBe(skillGate + 3);
    expect(names.indexOf('registry.get_artifact')).toBe(skillGate + 4);

    for (const name of [
      'registry.list_skill_versions',
      'registry.get_skill_version',
      'registry.get_active_skill_version',
      'registry.list_agent_versions',
      'registry.get_active_agent_version',
    ]) {
      const tool = registry.get(name);
      expect(tool, name).toBeDefined();
      expect(tool?.version, name).toBe('1.0.0');
      expect(tool?.risk_tier, name).toBe('READ_ONLY');
      const description = tool?.description.toLowerCase() ?? '';
      expect(description, name).toContain('read-only');
      expect(description, name).toContain('no writes');
    }
    expect(registry.get('registry.get_skill_version')?.description).toContain(
      'SKILL_VERSION_NOT_FOUND',
    );
    expect(registry.get('registry.get_active_skill_version')?.description).toContain(
      'SKILL_ACTIVE_VERSION_NOT_FOUND',
    );
    expect(registry.get('registry.get_active_agent_version')?.description).toContain(
      'AGENT_ACTIVE_VERSION_NOT_FOUND',
    );
  });
});

function makeConnector(
  overrides: Record<string, unknown>,
  gateConfig: RegistryReadGateConfig = REGISTRY_READ_GATE_OFF,
) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, gateConfig));
}

describe('RegistryServiceConnector version reads', () => {
  it('forwards list/get/active reads and maps missing versions', async () => {
    const listSkillVersions = vi.fn(async () => ({ versions: [skillVersionDetails] }));
    const getSkillVersion = vi.fn(async () => skillVersionDetails);
    const getActiveSkillVersion = vi.fn(async () => skillVersionDetails);
    const listAgentVersions = vi.fn(async () => ({ versions: [agentVersionDetails] }));
    const getActiveAgentVersion = vi.fn(async () => agentVersionDetails);
    const connector = makeConnector({
      listSkillVersions,
      getSkillVersion,
      getActiveSkillVersion,
      listAgentVersions,
      getActiveAgentVersion,
    });

    await expect(connector.listSkillVersions({ skill_key: SKILL_KEY }, ctx)).resolves.toEqual({
      versions: [skillVersionDetails],
    });
    expect(listSkillVersions).toHaveBeenCalledWith({ skill_key: SKILL_KEY });
    await expect(
      connector.getSkillVersion({ skill_key: SKILL_KEY, version: 1 }, ctx),
    ).resolves.toEqual(skillVersionDetails);
    expect(getSkillVersion).toHaveBeenCalledWith({ skill_key: SKILL_KEY, version: 1 });
    await expect(
      connector.getActiveSkillVersion({ skill_key: SKILL_KEY }, ctx),
    ).resolves.toEqual(skillVersionDetails);
    expect(getActiveSkillVersion).toHaveBeenCalledWith({ skill_key: SKILL_KEY });
    await expect(connector.listAgentVersions({ agent_key: AGENT_KEY }, ctx)).resolves.toEqual({
      versions: [agentVersionDetails],
    });
    expect(listAgentVersions).toHaveBeenCalledWith({ agent_key: AGENT_KEY });
    await expect(
      connector.getActiveAgentVersion({ agent_key: AGENT_KEY }, ctx),
    ).resolves.toEqual(agentVersionDetails);
    expect(getActiveAgentVersion).toHaveBeenCalledWith({ agent_key: AGENT_KEY });

    const missing = makeConnector({
      listSkillVersions: vi.fn(async () => ({ versions: [] })),
      listAgentVersions: vi.fn(async () => ({ versions: [] })),
      getSkillVersion: vi.fn(async () => null),
      getActiveSkillVersion: vi.fn(async () => null),
      getActiveAgentVersion: vi.fn(async () => null),
    });
    await expect(missing.listSkillVersions({ skill_key: 'skill:missing' }, ctx)).resolves.toEqual({
      versions: [],
    });
    await expect(missing.listAgentVersions({ agent_key: 'agent:missing' }, ctx)).resolves.toEqual({
      versions: [],
    });
    await expect(
      missing.getSkillVersion({ skill_key: 'skill:missing', version: 1 }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.SkillVersionNotFound,
      httpStatus: 404,
      safeMessage: 'Skill version not found.',
    });
    await expect(
      missing.getActiveSkillVersion({ skill_key: 'skill:missing' }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.SkillActiveVersionNotFound,
      httpStatus: 404,
      safeMessage: 'Active skill version not found.',
    });
    await expect(
      missing.getActiveAgentVersion({ agent_key: 'agent:missing' }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.AgentActiveVersionNotFound,
      httpStatus: 404,
      safeMessage: 'Active agent version not found.',
    });
  });

  it('enforces configured read gates on version lists and exact reads', async () => {
    const revokedSkill = {
      ...skillVersionDetails,
      skill_version: {
        ...skillVersionDetails.skill_version,
        properties: { ...skillVersionDetails.skill_version.properties, lifecycle_status: 'revoked' },
      },
    };
    const revokedAgent = {
      ...agentVersionDetails,
      agent_version: {
        ...agentVersionDetails.agent_version,
        properties: { ...agentVersionDetails.agent_version.properties, revoked: true },
      },
    };
    const connector = makeConnector(
      {
        listSkillVersions: vi.fn(async () => ({ versions: [revokedSkill, skillVersionDetails] })),
        listAgentVersions: vi.fn(async () => ({ versions: [revokedAgent, agentVersionDetails] })),
        getSkillVersion: vi.fn(async () => revokedSkill),
        getActiveSkillVersion: vi.fn(async () => revokedSkill),
        getActiveAgentVersion: vi.fn(async () => revokedAgent),
      },
      { deny_revoked: true, require_verified: false },
    );

    await expect(connector.listSkillVersions({ skill_key: SKILL_KEY }, ctx)).resolves.toEqual({
      versions: [skillVersionDetails],
    });
    await expect(connector.listAgentVersions({ agent_key: AGENT_KEY }, ctx)).resolves.toEqual({
      versions: [agentVersionDetails],
    });
    for (const call of [
      () => connector.getSkillVersion({ skill_key: SKILL_KEY, version: 1 }, ctx),
      () => connector.getActiveSkillVersion({ skill_key: SKILL_KEY }, ctx),
      () => connector.getActiveAgentVersion({ agent_key: AGENT_KEY }, ctx),
    ]) {
      await expect(call()).rejects.toMatchObject({
        code: ErrorCode.RegistryReadDeniedRevoked,
        httpStatus: 403,
      });
    }
  });
});

describe('InMemoryRegistryConnector version reads', () => {
  it('lists sorted versions, reads active/exact versions, and maps missing versions', async () => {
    const graph = new InMemoryGraphStore();
    const connector = new InMemoryRegistryConnector(
      { graph, cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    const skill = skillUrn(SKILL_KEY);
    const agent = agentUrn(AGENT_KEY);
    const artifact = artifactUrn(ARTIFACT_SHA);

    await expect(connector.listSkillVersions({ skill_key: SKILL_KEY }, ctx)).resolves.toEqual({
      versions: [],
    });
    await expect(connector.listAgentVersions({ agent_key: AGENT_KEY }, ctx)).resolves.toEqual({
      versions: [],
    });
    await expect(
      connector.getSkillVersion({ skill_key: SKILL_KEY, version: 1 }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.SkillVersionNotFound });
    await expect(
      connector.getActiveSkillVersion({ skill_key: SKILL_KEY }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.SkillActiveVersionNotFound });
    await expect(
      connector.getActiveAgentVersion({ agent_key: AGENT_KEY }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.AgentActiveVersionNotFound });

    await graph.upsertNode({
      urn: skill,
      entity_type: 'SKILL',
      properties: { skill_key: SKILL_KEY, active_version_urn: SKILL_V2 },
    });
    await graph.upsertNode({
      urn: SKILL_V1,
      entity_type: 'SKILL_VERSION',
      properties: { skill_key: SKILL_KEY, version: 1, lifecycle_status: 'published' },
    });
    await graph.upsertNode({
      urn: SKILL_V2,
      entity_type: 'SKILL_VERSION',
      properties: { skill_key: SKILL_KEY, version: 2, lifecycle_status: 'published' },
    });
    await graph.upsertEdge({
      from_urn: skill,
      to_urn: SKILL_V1,
      predicate: 'sg:hasVersion',
      properties: {},
    });
    await graph.upsertEdge({
      from_urn: skill,
      to_urn: SKILL_V2,
      predicate: 'sg:hasVersion',
      properties: {},
    });
    await graph.upsertEdge({
      from_urn: SKILL_V1,
      to_urn: artifact,
      predicate: 'sg:implementedBy',
      properties: {},
    });
    await graph.upsertNode({
      urn: agent,
      entity_type: 'AGENT',
      properties: { agent_key: AGENT_KEY, active_version_urn: AGENT_V1 },
    });
    await graph.upsertNode({
      urn: AGENT_V1,
      entity_type: 'AGENT_VERSION',
      properties: { agent_key: AGENT_KEY, version: 1, lifecycle_status: 'published' },
    });
    await graph.upsertEdge({
      from_urn: agent,
      to_urn: AGENT_V1,
      predicate: 'sg:hasVersion',
      properties: {},
    });
    await graph.upsertEdge({
      from_urn: AGENT_V1,
      to_urn: artifact,
      predicate: 'sg:definedBy',
      properties: {},
    });

    const listed = RegistryListSkillVersionsOutputSchema.parse(
      await connector.listSkillVersions({ skill_key: SKILL_KEY }, ctx),
    );
    expect(listed.versions.map((version) => version.skill_version.urn)).toEqual([
      SKILL_V1,
      SKILL_V2,
    ]);
    expect(listed.versions[0]).toMatchObject({
      artifacts: [{ artifact_urn: artifact, sha256: ARTIFACT_SHA }],
      governance_artifacts: [],
    });
    expect(
      RegistryGetSkillVersionOutputSchema.parse(
        await connector.getSkillVersion({ skill_key: SKILL_KEY, version: 1 }, ctx),
      ),
    ).toEqual(listed.versions[0]);
    const activeSkill = RegistryGetActiveSkillVersionOutputSchema.parse(
      await connector.getActiveSkillVersion({ skill_key: SKILL_KEY }, ctx),
    );
    expect(activeSkill.skill_version.urn).toBe(SKILL_V2);

    const agents = RegistryListAgentVersionsOutputSchema.parse(
      await connector.listAgentVersions({ agent_key: AGENT_KEY }, ctx),
    );
    expect(agents.versions.map((version) => version.agent_version.urn)).toEqual([AGENT_V1]);
    expect(agents.versions[0]?.artifacts).toEqual([
      { artifact_urn: artifact, sha256: ARTIFACT_SHA },
    ]);
    const activeAgent = RegistryGetActiveAgentVersionOutputSchema.parse(
      await connector.getActiveAgentVersion({ agent_key: AGENT_KEY }, ctx),
    );
    expect(activeAgent.agent_version.urn).toBe(AGENT_V1);
  });

  it('enforces configured read gates on in-memory version lists and exact reads', async () => {
    const graph = new InMemoryGraphStore();
    const connector = new InMemoryRegistryConnector(
      { graph, cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, {
        deny_revoked: true,
        require_verified: false,
      }),
    );
    const skill = skillUrn(SKILL_KEY);
    const agent = agentUrn(AGENT_KEY);
    await graph.upsertNode({
      urn: skill,
      entity_type: 'SKILL',
      properties: { skill_key: SKILL_KEY, active_version_urn: SKILL_V2 },
    });
    await graph.upsertNode({
      urn: SKILL_V1,
      entity_type: 'SKILL_VERSION',
      properties: { skill_key: SKILL_KEY, version: 1, lifecycle_status: 'revoked' },
    });
    await graph.upsertNode({
      urn: SKILL_V2,
      entity_type: 'SKILL_VERSION',
      properties: { skill_key: SKILL_KEY, version: 2, lifecycle_status: 'published' },
    });
    for (const urn of [SKILL_V1, SKILL_V2]) {
      await graph.upsertEdge({
        from_urn: skill,
        to_urn: urn,
        predicate: 'sg:hasVersion',
        properties: {},
      });
    }
    await graph.upsertNode({
      urn: agent,
      entity_type: 'AGENT',
      properties: { agent_key: AGENT_KEY, active_version_urn: AGENT_V1 },
    });
    await graph.upsertNode({
      urn: AGENT_V1,
      entity_type: 'AGENT_VERSION',
      properties: { agent_key: AGENT_KEY, version: 1, lifecycle_status: 'revoked' },
    });
    await graph.upsertEdge({
      from_urn: agent,
      to_urn: AGENT_V1,
      predicate: 'sg:hasVersion',
      properties: {},
    });

    expect((await connector.listAgents({}, ctx)).agents).toEqual([]);
    const matches = await connector.search({ query: 'demo', type: 'all', mode: 'keyword', sort: 'trust' }, ctx);
    expect(matches.agents).toEqual([]);
    expect(matches.skills.map((match) => match.skill_urn)).toEqual([skill]);

    const listed = await connector.listSkillVersions({ skill_key: SKILL_KEY }, ctx);
    expect(listed.versions.map((version) => version.skill_version.urn)).toEqual([SKILL_V2]);
    await expect(connector.listAgentVersions({ agent_key: AGENT_KEY }, ctx)).resolves.toEqual({
      versions: [],
    });
    await expect(
      connector.getSkillVersion({ skill_key: SKILL_KEY, version: 1 }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.RegistryReadDeniedRevoked });
    await expect(
      connector.getActiveAgentVersion({ agent_key: AGENT_KEY }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.RegistryReadDeniedRevoked });
  });
});

function makeExecuteUseCase(overrides: { connector?: Partial<RegistryConnector> } = {}) {
  const connector = {
    listAgents: vi.fn(),
    getAgent: vi.fn(),
    getAgentGateHints: vi.fn(),
    listAgentVersions: vi.fn(),
    getActiveAgentVersion: vi.fn(),
    listSkills: vi.fn(),
    getSkill: vi.fn(),
    getSkillGateHints: vi.fn(),
    listSkillVersions: vi.fn(),
    getSkillVersion: vi.fn(),
    getActiveSkillVersion: vi.fn(),
    listCommits: vi.fn(),
    getCommit: vi.fn(),
    getCommitDiff: vi.fn(),
    getCommitAncestry: vi.fn(),
    getPointerTimeline: vi.fn(),
    getCommitDescendants: vi.fn(),
    getCommitMergeBase: vi.fn(),
    getCommitRange: vi.fn(),
    listRefs: vi.fn(),
    getRef: vi.fn(),
    listRefHistory: vi.fn(),
    listTags: vi.fn(),
    getTag: vi.fn(),
    listWorkspaces: vi.fn(),
    getWorkspace: vi.fn(),
    listWorkspaceHistory: vi.fn(),
    listArtifactManifests: vi.fn(),
    getArtifactManifest: vi.fn(),
    getArtifactManifestDiff: vi.fn(),
    listRetentionRoots: vi.fn(),
    analyzeRetentionRoot: vi.fn(),
    previewGcPlan: vi.fn(),
    listGcJobs: vi.fn(),
    getGcJob: vi.fn(),
    listGcJobExecutions: vi.fn(),
    getGcJobReclamationPreview: vi.fn(),
    listGcJobReclamations: vi.fn(),
    listGcJobReclamationApprovals: vi.fn(),
    getArtifact: vi.fn(),
    getArtifactRetention: vi.fn(),
    getProvenance: vi.fn(),
    getGraphSubgraph: vi.fn(),
    listTasks: vi.fn(),
    getTask: vi.fn(),
    verifyPublication: vi.fn(),
    getAttestations: vi.fn(),
    listAdvisories: vi.fn(),
    getAdvisory: vi.fn(),
    listPolicyPackages: vi.fn(),
    getPolicyPackage: vi.fn(),
    simulatePolicyPackage: vi.fn(),
    listOntologyPackages: vi.fn(),
    getOntologyPackage: vi.fn(),
    listDeFactoTerms: vi.fn(),
    getDeFactoTermsAnalysis: vi.fn(),
    getUsageSignal: vi.fn(),
    getUsageFeedback: vi.fn(),
    getOntologyCurrent: vi.fn(),
    getOntologyDrift: vi.fn(),
    getOntologyImpact: vi.fn(),
    getPublishedOntologyImpact: vi.fn(),
    getLatestPublishedOntologyImpact: vi.fn(),
    listPendingReviews: vi.fn(),
    getAttention: vi.fn(),
    listPublicKeys: vi.fn(),
    getPublicKey: vi.fn(),
    getTrustRootPosture: vi.fn(),
    getWitnessCoverage: vi.fn(),
    getGovernanceTransparencyComparison: vi.fn(),
    getGovernanceLog: vi.fn(),
    getGovernanceLogProof: vi.fn(),
    getGovernanceLogReplay: vi.fn(),
    listEvents: vi.fn(),
    listTransparencyLogs: vi.fn(),
    getTransparencyLog: vi.fn(),
    getTransparencyLogVerification: vi.fn(),
    getTransparencyLogTimeline: vi.fn(),
    getRecertificationQueue: vi.fn(),
    listRevalidationJobs: vi.fn(),
    getRevalidationJob: vi.fn(),
    getTufStatus: vi.fn(),
    getTufMetadata: vi.fn(),
    getTufTargetContent: vi.fn(),
    verifyTufTarget: vi.fn(),
    search: vi.fn(),
    ...overrides.connector,
  } satisfies RegistryConnector;
  const audit = {
    publishToolExecution: vi.fn(),
    publishAuthEvent: vi.fn(),
  } satisfies AuditPublisher;
  const policy = {
    evaluate: vi.fn(async () => ({
      effect: 'allow' as const,
      reason: 'ok',
      limits_applied: { max_rows: 50, timeout_ms: 15_000, max_output_bytes: 65_536 },
    })),
  } satisfies PolicyService;
  const cognitive = {
    shape: vi.fn(async ({ result }: { result: unknown }) => ({
      result,
      summarized: false,
      estimated_tokens: 0,
    })),
  } satisfies CognitiveService;
  const useCase = new ExecuteToolUseCase({
    registry: ToolRegistry.buildDefault(),
    policy,
    warehouse: {} as unknown as WarehouseConnector,
    registryConnector: connector,
    audit,
    cognitive,
  });
  return { useCase, connector, policy, audit };
}

describe('ExecuteToolUseCase version dispatch', () => {
  const cases = [
    {
      tool_name: 'registry.list_skill_versions',
      connector_key: 'listSkillVersions' as const,
      raw_input: { skill_key: SKILL_KEY },
      result: { versions: [skillVersionDetails] },
    },
    {
      tool_name: 'registry.get_skill_version',
      connector_key: 'getSkillVersion' as const,
      raw_input: { skill_key: SKILL_KEY, version: 1 },
      result: skillVersionDetails,
    },
    {
      tool_name: 'registry.get_active_skill_version',
      connector_key: 'getActiveSkillVersion' as const,
      raw_input: { skill_key: SKILL_KEY },
      result: skillVersionDetails,
    },
    {
      tool_name: 'registry.list_agent_versions',
      connector_key: 'listAgentVersions' as const,
      raw_input: { agent_key: AGENT_KEY },
      result: { versions: [agentVersionDetails] },
    },
    {
      tool_name: 'registry.get_active_agent_version',
      connector_key: 'getActiveAgentVersion' as const,
      raw_input: { agent_key: AGENT_KEY },
      result: agentVersionDetails,
    },
  ];

  for (const testCase of cases) {
    it(`dispatches ${testCase.tool_name} and audits`, async () => {
      const handler = vi.fn(async () => testCase.result);
      const { useCase, policy, audit } = makeExecuteUseCase({
        connector: { [testCase.connector_key]: handler },
      });
      const res = await useCase.execute({
        tool_name: testCase.tool_name,
        principal: anonymousPrincipal,
        raw_input: testCase.raw_input,
        ctx,
      });
      expect(res.error).toBeNull();
      expect(res.result).toEqual(testCase.result);
      expect(policy.evaluate).toHaveBeenCalledTimes(1);
      expect(handler).toHaveBeenCalledWith(testCase.raw_input, ctx);
      expect(audit.publishToolExecution).toHaveBeenCalledWith(
        expect.objectContaining({ tool_name: testCase.tool_name, tool_version: '1.0.0' }),
      );
    });
  }

  it('rejects invalid version inputs before policy, connector, or audit', async () => {
    for (const [tool_name, raw_input] of [
      ['registry.list_skill_versions', {}],
      ['registry.list_skill_versions', { skill_key: 'bad key' }],
      ['registry.get_skill_version', { skill_key: SKILL_KEY }],
      ['registry.get_skill_version', { skill_key: SKILL_KEY, version: 0 }],
      ['registry.get_skill_version', { skill_key: SKILL_KEY, version: 1.5 }],
      ['registry.get_skill_version', { skill_key: SKILL_KEY, version: '1' }],
      ['registry.get_active_skill_version', { skill_key: '' }],
      ['registry.list_agent_versions', { agent_key: 'bad key' }],
      ['registry.get_active_agent_version', {}],
    ] as const) {
      const { useCase, policy, connector, audit } = makeExecuteUseCase();
      await expect(
        useCase.execute({
          tool_name,
          principal: anonymousPrincipal,
          raw_input,
          ctx,
        }),
      ).rejects.toMatchObject({ code: ErrorCode.ValidationError });
      expect(policy.evaluate).not.toHaveBeenCalled();
      expect(audit.publishToolExecution).not.toHaveBeenCalled();
      expect(connector.listSkillVersions).not.toHaveBeenCalled();
      expect(connector.getSkillVersion).not.toHaveBeenCalled();
      expect(connector.getActiveSkillVersion).not.toHaveBeenCalled();
      expect(connector.listAgentVersions).not.toHaveBeenCalled();
      expect(connector.getActiveAgentVersion).not.toHaveBeenCalled();
    }
  });
});
