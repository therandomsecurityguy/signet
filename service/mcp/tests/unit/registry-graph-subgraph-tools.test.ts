import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import type { ArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import {
  agentUrn,
  artifactUrn,
  harnessUrn,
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
  RegistryGetGraphSubgraphInputSchema,
  RegistryGetGraphSubgraphOutputSchema,
} from '../../src/contracts/tools/registry-get-graph-subgraph.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-graph-subgraph-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const ROOT = agentUrn('cursor:graph-tool');

const subgraphOutput = {
  root_urn: ROOT,
  depth: 3,
  nodes: [
    {
      id: ROOT,
      urn: ROOT,
      entity_type: 'AGENT',
      label: 'Graph Tool Agent',
      properties: { agent_key: 'cursor:graph-tool', display_name: 'Graph Tool Agent' },
    },
    {
      id: skillUrn('skill:graph-tool'),
      urn: skillUrn('skill:graph-tool'),
      entity_type: 'SKILL',
      label: 'Graph Tool Skill',
      properties: { skill_key: 'skill:graph-tool', display_name: 'Graph Tool Skill' },
    },
  ],
  edges: [
    {
      id: `${ROOT}|sg:usesSkill|${skillUrn('skill:graph-tool')}`,
      from_urn: ROOT,
      to_urn: skillUrn('skill:graph-tool'),
      predicate: 'sg:usesSkill',
      label: 'sg:usesSkill',
    },
  ],
};

describe('registry.get_graph_subgraph input/output schemas', () => {
  it('defaults depth to 3 and accepts bounded depths', () => {
    expect(RegistryGetGraphSubgraphInputSchema.parse({ root_urn: ROOT })).toEqual({
      root_urn: ROOT,
      depth: 3,
    });
    for (const depth of [1, 2, 3, 4, 5]) {
      expect(
        RegistryGetGraphSubgraphInputSchema.safeParse({ root_urn: ROOT, depth }).success,
      ).toBe(true);
    }
  });

  it('rejects invalid inputs', () => {
    for (const payload of [
      {},
      { root_urn: '' },
      { root_urn: 1 },
      { root_urn: ROOT, depth: 0 },
      { root_urn: ROOT, depth: 6 },
      { root_urn: ROOT, depth: 1.5 },
      { root_urn: ROOT, depth: '3' },
      { root_urn: ROOT, depth: null },
      { root_urn: ROOT, depth: Number.NaN },
      null,
      'x',
      [],
    ]) {
      expect(
        RegistryGetGraphSubgraphInputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(false);
    }
  });

  it('parses a valid subgraph and rejects malformed outputs', () => {
    expect(
      RegistryGetGraphSubgraphOutputSchema.safeParse(subgraphOutput).success,
    ).toBe(true);
    expect(
      RegistryGetGraphSubgraphOutputSchema.safeParse({
        root_urn: ROOT,
        depth: 1,
        nodes: [],
        edges: [],
      }).success,
    ).toBe(true);

    for (const payload of [
      null,
      {},
      { root_urn: ROOT, depth: 0, nodes: [], edges: [] },
      { root_urn: ROOT, depth: 6, nodes: [], edges: [] },
      { ...subgraphOutput, nodes: [{ id: ROOT, urn: ROOT, entity_type: 'AGENT', label: 1, properties: {} }] },
      { ...subgraphOutput, nodes: [{ id: ROOT, urn: ROOT, entity_type: 'AGENT', label: 'x', properties: null }] },
      { ...subgraphOutput, edges: [{ id: 'e', from_urn: ROOT, to_urn: skillUrn('s'), predicate: 'p' }] },
      { ...subgraphOutput, edges: [{ id: 'e', from_urn: ROOT, to_urn: skillUrn('s'), predicate: 'p', label: 1 }] },
    ]) {
      expect(
        RegistryGetGraphSubgraphOutputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(false);
    }
  });

  it('emits JSON Schema for both contracts', () => {
    for (const [input, output] of [
      [RegistryGetGraphSubgraphInputSchema, RegistryGetGraphSubgraphOutputSchema],
    ] as const) {
      expect(z.toJSONSchema(input)).toBeTypeOf('object');
      expect(z.toJSONSchema(output)).toBeTypeOf('object');
    }
  });
});

describe('graph subgraph tool registry metadata', () => {
  it('registers READ_ONLY version 1.0.0 between provenance and task lineage', () => {
    const registry = ToolRegistry.buildDefault();
    const tool = registry.get('registry.get_graph_subgraph');
    expect(tool).toBeDefined();
    expect(tool?.version).toBe('1.0.0');
    expect(tool?.risk_tier).toBe('READ_ONLY');
    const description = tool?.description.toLowerCase() ?? '';
    expect(description).toContain('read-only');
    expect(description).toContain('graph subgraph');
    expect(description).toContain('graph_root_not_found');
    expect(description).toContain('no writes');

    const names = registry.list().map((entry) => entry.name);
    const index = names.indexOf('registry.get_graph_subgraph');
    expect(index).toBe(names.indexOf('registry.get_provenance') + 1);
    expect(names.indexOf('registry.list_tasks')).toBe(index + 29);
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector graph subgraph reads', () => {
  it('forwards root_urn/depth and maps missing roots', async () => {
    const getGraphSubgraph = vi.fn(async () => subgraphOutput);
    const connector = makeConnector({ getGraphSubgraph });

    await expect(
      connector.getGraphSubgraph({ root_urn: ROOT, depth: 3 }, ctx),
    ).resolves.toEqual(subgraphOutput);
    expect(getGraphSubgraph).toHaveBeenLastCalledWith({ root_urn: ROOT, depth: 3 });

    const missing = makeConnector({ getGraphSubgraph: vi.fn(async () => null) });
    await expect(
      missing.getGraphSubgraph({ root_urn: 'urn:sg:missing', depth: 3 }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.GraphRootNotFound,
      httpStatus: 404,
      safeMessage: 'Graph root not found.',
    });
  });
});

describe('InMemoryRegistryConnector graph subgraph reads', () => {
  it('builds a sorted bounded subgraph and hides operator-only entities', async () => {
    const graph = new InMemoryGraphStore();
    const connector = new InMemoryRegistryConnector(
      { graph, cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    const agent = agentUrn('cursor:graph-tool');
    const skill = skillUrn('skill:graph-tool');
    const version = skillVersionUrn('skill:graph-tool', 1);
    const harness = harnessUrn('cursor');
    const artifact = artifactUrn('a'.repeat(64));
    const operatorOnly = 'urn:sg:webhook-subscription:test';

    await expect(
      connector.getGraphSubgraph({ root_urn: agent, depth: 3 }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.GraphRootNotFound });

    await graph.upsertNode({
      urn: agent,
      entity_type: 'AGENT',
      properties: { agent_key: 'cursor:graph-tool', display_name: 'Graph Tool Agent' },
    });
    await graph.upsertNode({
      urn: skill,
      entity_type: 'SKILL',
      properties: { skill_key: 'skill:graph-tool', display_name: 'Graph Tool Skill' },
    });
    await graph.upsertNode({
      urn: version,
      entity_type: 'SKILL_VERSION',
      properties: { skill_key: 'skill:graph-tool', version: 1 },
    });
    await graph.upsertNode({
      urn: harness,
      entity_type: 'HARNESS',
      properties: { harness_name: 'cursor' },
    });
    await graph.upsertNode({
      urn: artifact,
      entity_type: 'ARTIFACT',
      properties: { sha256: 'a'.repeat(64) },
    });
    await graph.upsertNode({
      urn: operatorOnly,
      entity_type: 'WEBHOOK_SUBSCRIPTION',
      properties: {},
    });
    await graph.upsertEdge({
      from_urn: agent,
      to_urn: skill,
      predicate: 'sg:usesSkill',
      properties: {},
    });
    await graph.upsertEdge({
      from_urn: agent,
      to_urn: harness,
      predicate: 'sg:runsOn',
      properties: {},
    });
    await graph.upsertEdge({
      from_urn: skill,
      to_urn: version,
      predicate: 'sg:hasVersion',
      properties: {},
    });
    await graph.upsertEdge({
      from_urn: version,
      to_urn: artifact,
      predicate: 'sg:implementedBy',
      properties: {},
    });
    await graph.upsertEdge({
      from_urn: agent,
      to_urn: operatorOnly,
      predicate: 'sg:hasWebhookSubscription',
      properties: {},
    });
    await graph.upsertEdge({
      from_urn: skill,
      to_urn: artifact,
      predicate: 'sg:relatedArtifact',
      properties: {},
    });

    const depthOne = RegistryGetGraphSubgraphOutputSchema.parse(
      await connector.getGraphSubgraph({ root_urn: agent, depth: 1 }, ctx),
    );
    expect(depthOne.root_urn).toBe(agent);
    expect(depthOne.depth).toBe(1);
    expect(depthOne.nodes.map((node) => node.urn)).toEqual([agent, skill, harness].sort());
    expect(depthOne.edges.map((edge) => edge.predicate)).toEqual(['sg:runsOn', 'sg:usesSkill']);
    expect(depthOne.nodes.some((node) => node.urn === operatorOnly)).toBe(false);

    const full = RegistryGetGraphSubgraphOutputSchema.parse(
      await connector.getGraphSubgraph({ root_urn: agent, depth: 3 }, ctx),
    );
    expect(full.nodes).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ urn: skill, label: 'Graph Tool Skill' }),
        expect.objectContaining({ urn: version, label: 'skill:graph-tool@v1' }),
        expect.objectContaining({ urn: artifact, label: `artifact:${'a'.repeat(12)}` }),
        expect.objectContaining({ urn: harness, label: 'cursor' }),
      ]),
    );
    expect(full.nodes.map((node) => node.urn)).toEqual(
      [...full.nodes.map((node) => node.urn)].sort(),
    );
    expect(full.edges.map((edge) => edge.id)).toEqual(
      [...full.edges.map((edge) => edge.id)].sort(),
    );
    expect(full.nodes.some((node) => node.urn === operatorOnly)).toBe(false);
    expect(full.edges.some((edge) => edge.to_urn === operatorOnly)).toBe(false);
  });
});

function makeExecuteUseCase(overrides: { connector?: Partial<RegistryConnector> } = {}) {
  const connector = {
    listAgents: vi.fn(),
    getAgent: vi.fn(),
    getAgentGateHints: vi.fn(),
    listSkills: vi.fn(),
    getSkill: vi.fn(),
    getSkillGateHints: vi.fn(),
    listAgentVersions: vi.fn(),
    getActiveAgentVersion: vi.fn(),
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
    getAttestations: vi.fn(),
    listTasks: vi.fn(),
    getTask: vi.fn(),
    verifyPublication: vi.fn(),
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

describe('ExecuteToolUseCase graph subgraph dispatch', () => {
  it('dispatches registry.get_graph_subgraph with parsed defaults and audits', async () => {
    const handler = vi.fn(async () => subgraphOutput);
    const { useCase, policy, audit } = makeExecuteUseCase({
      connector: { getGraphSubgraph: handler },
    });

    const res = await useCase.execute({
      tool_name: 'registry.get_graph_subgraph',
      principal: anonymousPrincipal,
      raw_input: { root_urn: ROOT },
      ctx,
    });

    expect(res.error).toBeNull();
    expect(res.result).toEqual(subgraphOutput);
    expect(policy.evaluate).toHaveBeenCalledTimes(1);
    expect(handler).toHaveBeenCalledWith({ root_urn: ROOT, depth: 3 }, ctx);
    expect(audit.publishToolExecution).toHaveBeenCalledWith(
      expect.objectContaining({
        tool_name: 'registry.get_graph_subgraph',
        tool_version: '1.0.0',
      }),
    );
  });

  it('rejects invalid graph inputs before policy, connector, or audit', async () => {
    for (const raw_input of [
      {},
      { root_urn: '' },
      { root_urn: ROOT, depth: 0 },
      { root_urn: ROOT, depth: 6 },
      { root_urn: ROOT, depth: '3' },
    ]) {
      const { useCase, policy, connector, audit } = makeExecuteUseCase();
      await expect(
        useCase.execute({
          tool_name: 'registry.get_graph_subgraph',
          principal: anonymousPrincipal,
          raw_input,
          ctx,
        }),
      ).rejects.toMatchObject({ code: ErrorCode.ValidationError });
      expect(policy.evaluate).not.toHaveBeenCalled();
      expect(audit.publishToolExecution).not.toHaveBeenCalled();
      expect(connector.getGraphSubgraph).not.toHaveBeenCalled();
    }
  });
});
