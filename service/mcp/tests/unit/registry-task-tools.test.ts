import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import type { ArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import { taskUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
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
  RegistryListTasksInputSchema,
  RegistryListTasksOutputSchema,
} from '../../src/contracts/tools/registry-list-tasks.js';
import {
  RegistryGetTaskInputSchema,
  RegistryGetTaskOutputSchema,
} from '../../src/contracts/tools/registry-get-task.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-task-tools-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const taskRecord = {
  urn: 'urn:sg:task:task-1',
  operation: 'publish',
  status: 'completed',
  author: 'pablo',
  occurred_at: '2026-12-20T00:00:00.000Z',
  version: 1,
  skill_key: 'skill:demo',
  note: 'published',
  policy_version: 'policy/v1',
  target_urn: 'urn:sg:skill-version:skill:demo@v1',
  agents: [{ urn: 'urn:sg:agent:pablo', agent_name: 'pablo', role: 'author' }],
  used: [
    {
      urn: `urn:sg:artifact:sha256:${'a'.repeat(64)}`,
      entity_type: 'ARTIFACT',
    },
  ],
};

const listOutput = { tasks: [{ ...taskRecord, agents: [], used: [] }], total: 1 };

describe('task tool schemas', () => {
  it('validates list filters and task urns', () => {
    for (const payload of [
      {},
      { limit: 1, offset: 0 },
      { limit: 200, offset: 10, operation: 'publish', skill_key: 'skill:demo' },
      { agent_key: 'agent:demo' },
    ]) {
      expect(RegistryListTasksInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      { limit: 0 },
      { limit: 201 },
      { limit: 1.5 },
      { offset: -1 },
      { offset: '0' },
      { operation: '' },
      { operation: 'x'.repeat(101) },
      { skill_key: '' },
      { skill_key: 'x'.repeat(301) },
      { agent_key: '' },
      { agent_key: 'x'.repeat(301) },
      null,
      [],
    ]) {
      expect(RegistryListTasksInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const task_urn of ['urn:sg:task:task-1', 'x'.repeat(300)]) {
      expect(RegistryGetTaskInputSchema.safeParse({ task_urn }).success).toBe(true);
    }
    for (const payload of [{}, { task_urn: '' }, { task_urn: 'x'.repeat(301) }, { task_urn: 1 }, null]) {
      expect(RegistryGetTaskInputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('parses list/detail outputs and rejects malformed outputs', () => {
    expect(RegistryListTasksOutputSchema.safeParse(listOutput).success).toBe(true);
    expect(RegistryListTasksOutputSchema.safeParse({ tasks: [], total: 0 }).success).toBe(true);
    expect(RegistryGetTaskOutputSchema.safeParse(taskRecord).success).toBe(true);
    expect(
      RegistryListTasksOutputSchema.safeParse({ ...listOutput, total: -1 }).success,
    ).toBe(false);
    expect(
      RegistryGetTaskOutputSchema.safeParse({ ...taskRecord, agents: undefined }).success,
    ).toBe(false);
    expect(
      RegistryGetTaskOutputSchema.safeParse({ ...taskRecord, version: 1.5 }).success,
    ).toBe(false);
    expect(
      RegistryGetTaskOutputSchema.safeParse({
        ...taskRecord,
        used: [{ urn: 1 }],
      }).success,
    ).toBe(false);
  });

  it('emits JSON Schema for both tool contracts', () => {
    for (const [input, output] of [
      [RegistryListTasksInputSchema, RegistryListTasksOutputSchema],
      [RegistryGetTaskInputSchema, RegistryGetTaskOutputSchema],
    ] as const) {
      expect(z.toJSONSchema(input)).toBeTypeOf('object');
      expect(z.toJSONSchema(output)).toBeTypeOf('object');
    }
  });
});

describe('task tool registry metadata', () => {
  it('registers two READ_ONLY version 1.0.0 tools after graph subgraph and before verification', () => {
    const registry = ToolRegistry.buildDefault();
    const names = registry.list().map((entry) => entry.name);
    const provenance = names.indexOf('registry.get_provenance');
    const graphSubgraph = names.indexOf('registry.get_graph_subgraph');
    const listTasks = names.indexOf('registry.list_tasks');
    const getTask = names.indexOf('registry.get_task');
    const verify = names.indexOf('registry.verify_publication');
    expect(graphSubgraph).toBe(provenance + 1);
    expect(listTasks).toBe(graphSubgraph + 29);
    expect(getTask).toBe(listTasks + 1);
    expect(verify).toBe(getTask + 1);
    for (const name of ['registry.list_tasks', 'registry.get_task'] as const) {
      const tool = registry.get(name);
      expect(tool?.version, name).toBe('1.0.0');
      expect(tool?.risk_tier, name).toBe('READ_ONLY');
      const description = tool?.description.toLowerCase() ?? '';
      expect(description).toContain('read-only');
      expect(description).toContain('no writes');
    }
    expect(registry.get('registry.get_task')?.description).toContain('TASK_NOT_FOUND');
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector task reads', () => {
  it('forwards task filters only when supplied', async () => {
    const listTasks = vi.fn(async () => listOutput);
    const connector = makeConnector({ listTasks });

    await expect(
      connector.listTasks(
        { limit: 10, offset: 2, operation: 'publish', skill_key: 'skill:demo', agent_key: 'agent:demo' },
        ctx,
      ),
    ).resolves.toEqual(listOutput);
    expect(listTasks).toHaveBeenLastCalledWith({
      limit: 10,
      offset: 2,
      operation: 'publish',
      skill_key: 'skill:demo',
      agent_key: 'agent:demo',
    });
    await connector.listTasks({}, ctx);
    expect(listTasks).toHaveBeenLastCalledWith({});
  });

  it('returns task detail and maps missing tasks to TASK_NOT_FOUND', async () => {
    const getTask = vi.fn(async () => taskRecord);
    const connector = makeConnector({ getTask });
    await expect(connector.getTask({ task_urn: taskRecord.urn }, ctx)).resolves.toBe(taskRecord);
    expect(getTask).toHaveBeenCalledWith({ task_urn: taskRecord.urn });

    const missingConnector = makeConnector({ getTask: vi.fn(async () => null) });
    await expect(
      missingConnector.getTask({ task_urn: 'urn:sg:task:missing' }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.TaskNotFound,
      httpStatus: 404,
      safeMessage: 'Task not found.',
    });
  });
});

describe('InMemoryRegistryConnector task reads', () => {
  it('lists empty on a fresh graph and reads a seeded task', async () => {
    const graph = new InMemoryGraphStore();
    const connector = new InMemoryRegistryConnector(
      { graph, cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    await expect(connector.listTasks({}, ctx)).resolves.toEqual({ tasks: [], total: 0 });
    await expect(
      connector.getTask({ task_urn: 'urn:sg:task:missing' }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.TaskNotFound });

    await graph.upsertNode({
      urn: taskUrn('seed-task'),
      entity_type: 'TASK',
      properties: {
        operation: 'publish',
        status: 'completed',
        author: 'pablo',
        occurred_at: '2026-12-20T00:00:00.000Z',
        skill_key: 'skill:demo',
        version: 1,
      },
    });
    const listed = RegistryListTasksOutputSchema.parse(await connector.listTasks({}, ctx));
    expect(listed.total).toBe(1);
    expect(listed.tasks[0]?.urn).toBe(taskUrn('seed-task'));
    expect(listed.tasks[0]?.agents).toEqual([]);
    expect(listed.tasks[0]?.used).toEqual([]);
    const got = RegistryGetTaskOutputSchema.parse(
      await connector.getTask({ task_urn: taskUrn('seed-task') }, ctx),
    );
    expect(got).toMatchObject({
      urn: taskUrn('seed-task'),
      operation: 'publish',
      status: 'completed',
      author: 'pablo',
      skill_key: 'skill:demo',
      version: 1,
    });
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

describe('ExecuteToolUseCase task dispatch', () => {
  const cases = [
    {
      tool_name: 'registry.list_tasks',
      connector_key: 'listTasks' as const,
      raw_input: { operation: 'publish', limit: 10 },
      result: listOutput,
    },
    {
      tool_name: 'registry.get_task',
      connector_key: 'getTask' as const,
      raw_input: { task_urn: taskRecord.urn },
      result: taskRecord,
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

  it('rejects invalid task inputs before policy/connector/audit', async () => {
    for (const [tool_name, raw_input] of [
      ['registry.list_tasks', { limit: 201 }],
      ['registry.get_task', { task_urn: '' }],
    ] as const) {
      const { useCase, policy, connector, audit } = makeExecuteUseCase();
      await expect(
        useCase.execute({ tool_name, principal: anonymousPrincipal, raw_input, ctx }),
      ).rejects.toMatchObject({ code: ErrorCode.ValidationError });
      expect(policy.evaluate).not.toHaveBeenCalled();
      expect(audit.publishToolExecution).not.toHaveBeenCalled();
      expect(connector.listTasks).not.toHaveBeenCalled();
      expect(connector.getTask).not.toHaveBeenCalled();
    }
  });
});
