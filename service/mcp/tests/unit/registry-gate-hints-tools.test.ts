import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import type { ArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import {
  agentVersionUrn,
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
  RegistryGetSkillGateHintsInputSchema,
  RegistryGetSkillGateHintsOutputSchema,
} from '../../src/contracts/tools/registry-get-skill-gate-hints.js';
import {
  RegistryGetAgentGateHintsInputSchema,
  RegistryGetAgentGateHintsOutputSchema,
} from '../../src/contracts/tools/registry-get-agent-gate-hints.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-gate-hints-tools-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const skillHints = {
  publication_urn: 'urn:sg:skill-version:skill:demo@v1',
  policy_version: 'policy/v1',
  gates: [
    {
      gate: 'require_human_review',
      operation: 'publish',
      applicable: true,
      satisfied: false,
      reason: 'review_status is pending; policy policy/v1 requires an approved review',
    },
    {
      gate: 'require_sbom',
      operation: 'certify',
      applicable: false,
      satisfied: true,
      reason: 'policy does not configure this gate',
    },
  ],
  would_publish: false,
  would_certify: false,
};

const permissiveAgentHints = {
  publication_urn: 'urn:sg:agent-version:agent:plain@v1',
  policy_version: null,
  gates: [],
  would_publish: true,
  would_certify: true,
};

describe('gate hints tool schemas', () => {
  it('validates skill and agent keys and positive versions', () => {
    for (const payload of [
      { skill_key: 'skill:demo', version: 1 },
      { agent_key: 'agent:demo', version: 42 },
      { agent_key: 'a', version: 2147483647 },
      { skill_key: 'skill/demo_v1.2-rc', version: 2 },
      { skill_key: 'x'.repeat(200), version: 1 },
    ]) {
      const schema = 'skill_key' in payload
        ? RegistryGetSkillGateHintsInputSchema
        : RegistryGetAgentGateHintsInputSchema;
      expect(schema.safeParse(payload).success, JSON.stringify(payload)).toBe(true);
    }
    for (const payload of [
      {},
      { skill_key: 'skill:demo' },
      { skill_key: 'skill:demo', version: 0 },
      { skill_key: 'skill:demo', version: -1 },
      { skill_key: 'skill:demo', version: 1.5 },
      { skill_key: 'skill:demo', version: '1' },
      { skill_key: '', version: 1 },
      { skill_key: 'x'.repeat(201), version: 1 },
      { skill_key: '-bad', version: 1 },
      { skill_key: 'bad key', version: 1 },
      null,
      [],
    ]) {
      expect(
        RegistryGetSkillGateHintsInputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(false);
    }
    for (const payload of [
      {},
      { agent_key: 'agent:demo' },
      { agent_key: 'agent:demo', version: 0 },
      { agent_key: 'agent:demo', version: 1.5 },
      { agent_key: '', version: 1 },
      { agent_key: 'x'.repeat(201), version: 1 },
      { agent_key: 'bad key', version: 1 },
      null,
      [],
    ]) {
      expect(
        RegistryGetAgentGateHintsInputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(false);
    }
  });

  it('parses gate hints outputs and rejects malformed outputs', () => {
    for (const output of [skillHints, permissiveAgentHints]) {
      expect(RegistryGetSkillGateHintsOutputSchema.safeParse(output).success).toBe(true);
      expect(RegistryGetAgentGateHintsOutputSchema.safeParse(output).success).toBe(true);
    }

    for (const payload of [
      null,
      {},
      { ...skillHints, policy_version: undefined },
      { ...skillHints, would_publish: 'false' },
      { ...skillHints, publication_urn: 1 },
      { ...skillHints, gates: [{ ...skillHints.gates[0], gate: 'unknown_gate' }] },
      { ...skillHints, gates: [{ ...skillHints.gates[0], operation: 'promote' }] },
      { ...skillHints, gates: [{ ...skillHints.gates[0], applicable: 'true' }] },
      { ...skillHints, gates: [{ ...skillHints.gates[0], reason: 1 }] },
    ]) {
      expect(RegistryGetSkillGateHintsOutputSchema.safeParse(payload).success).toBe(false);
      expect(RegistryGetAgentGateHintsOutputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('emits JSON Schema for both tool contracts', () => {
    for (const [input, output] of [
      [RegistryGetSkillGateHintsInputSchema, RegistryGetSkillGateHintsOutputSchema],
      [RegistryGetAgentGateHintsInputSchema, RegistryGetAgentGateHintsOutputSchema],
    ] as const) {
      expect(z.toJSONSchema(input)).toBeTypeOf('object');
      expect(z.toJSONSchema(output)).toBeTypeOf('object');
    }
  });
});

describe('gate hints tool registry metadata', () => {
  it('registers two READ_ONLY version 1.0.0 tools beside get_agent and get_skill', () => {
    const registry = ToolRegistry.buildDefault();
    const names = registry.list().map((entry) => entry.name);
    expect(names.indexOf('registry.get_agent_gate_hints')).toBe(
      names.indexOf('registry.get_agent') + 1,
    );
    expect(names.indexOf('registry.list_skills')).toBe(
      names.indexOf('registry.get_agent_gate_hints') + 3,
    );
    expect(names.indexOf('registry.get_skill_gate_hints')).toBe(
      names.indexOf('registry.get_skill') + 1,
    );
    expect(names.indexOf('registry.get_artifact')).toBe(
      names.indexOf('registry.get_skill_gate_hints') + 4,
    );
    for (const name of [
      'registry.get_agent_gate_hints',
      'registry.get_skill_gate_hints',
    ] as const) {
      const tool = registry.get(name);
      expect(tool?.version, name).toBe('1.0.0');
      expect(tool?.risk_tier, name).toBe('READ_ONLY');
      const description = tool?.description.toLowerCase() ?? '';
      expect(description).toContain('read-only');
      expect(description).toContain('never publishes');
      expect(description).toContain('writes');
    }
    expect(registry.get('registry.get_agent_gate_hints')?.description).toContain(
      'AGENT_VERSION_NOT_FOUND',
    );
    expect(registry.get('registry.get_skill_gate_hints')?.description).toContain(
      'SKILL_VERSION_NOT_FOUND',
    );
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector gate hint reads', () => {
  it('resolves version URNs, returns hints unchanged, and maps missing versions', async () => {
    const getPublicationGateHints = vi.fn(async () => skillHints);
    const connector = makeConnector({ getPublicationGateHints });

    await expect(
      connector.getSkillGateHints({ skill_key: 'skill:demo', version: 1 }, ctx),
    ).resolves.toEqual(skillHints);
    expect(getPublicationGateHints).toHaveBeenLastCalledWith({
      publication_urn: skillVersionUrn('skill:demo', 1),
    });
    await expect(
      connector.getAgentGateHints({ agent_key: 'agent:plain', version: 2 }, ctx),
    ).resolves.toEqual(skillHints);
    expect(getPublicationGateHints).toHaveBeenLastCalledWith({
      publication_urn: agentVersionUrn('agent:plain', 2),
    });

    const missingSkill = makeConnector({
      getPublicationGateHints: vi.fn(async () => null),
    });
    await expect(
      missingSkill.getSkillGateHints({ skill_key: 'skill:missing', version: 1 }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.SkillVersionNotFound,
      httpStatus: 404,
      safeMessage: 'Skill version not found.',
    });
    await expect(
      missingSkill.getAgentGateHints({ agent_key: 'agent:missing', version: 1 }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.AgentVersionNotFound,
      httpStatus: 404,
      safeMessage: 'Agent version not found.',
    });
  });
});

describe('InMemoryRegistryConnector gate hint reads', () => {
  it('maps missing versions and returns permissive hints for unbound versions', async () => {
    const graph = new InMemoryGraphStore();
    const connector = new InMemoryRegistryConnector(
      { graph, cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    await expect(
      connector.getSkillGateHints({ skill_key: 'skill:missing', version: 1 }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.SkillVersionNotFound });
    await expect(
      connector.getAgentGateHints({ agent_key: 'agent:missing', version: 1 }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.AgentVersionNotFound });

    await graph.upsertNode({
      urn: skillVersionUrn('skill:demo', 1),
      entity_type: 'SKILL_VERSION',
      properties: {
        skill_key: 'skill:demo',
        version: 1,
        lifecycle_status: 'draft',
      },
    });
    await graph.upsertNode({
      urn: agentVersionUrn('agent:plain', 1),
      entity_type: 'AGENT_VERSION',
      properties: {
        agent_key: 'agent:plain',
        version: 1,
        lifecycle_status: 'draft',
      },
    });

    expect(
      RegistryGetSkillGateHintsOutputSchema.parse(
        await connector.getSkillGateHints({ skill_key: 'skill:demo', version: 1 }, ctx),
      ),
    ).toEqual({
      publication_urn: skillVersionUrn('skill:demo', 1),
      policy_version: null,
      gates: [],
      would_publish: true,
      would_certify: true,
    });
    expect(
      RegistryGetAgentGateHintsOutputSchema.parse(
        await connector.getAgentGateHints({ agent_key: 'agent:plain', version: 1 }, ctx),
      ),
    ).toEqual({
      publication_urn: agentVersionUrn('agent:plain', 1),
      policy_version: null,
      gates: [],
      would_publish: true,
      would_certify: true,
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

describe('ExecuteToolUseCase gate hints dispatch', () => {
  const cases = [
    {
      tool_name: 'registry.get_skill_gate_hints',
      connector_key: 'getSkillGateHints' as const,
      raw_input: { skill_key: 'skill:demo', version: 1 },
      result: skillHints,
    },
    {
      tool_name: 'registry.get_agent_gate_hints',
      connector_key: 'getAgentGateHints' as const,
      raw_input: { agent_key: 'agent:plain', version: 1 },
      result: permissiveAgentHints,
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

  it('rejects invalid gate-hint inputs before policy, connector, or audit', async () => {
    for (const [tool_name, raw_input] of [
      ['registry.get_skill_gate_hints', {}],
      ['registry.get_skill_gate_hints', { skill_key: 'skill:demo', version: 0 }],
      ['registry.get_skill_gate_hints', { skill_key: 'bad key', version: 1 }],
      ['registry.get_skill_gate_hints', { skill_key: 'skill:demo', version: '1' }],
      ['registry.get_agent_gate_hints', {}],
      ['registry.get_agent_gate_hints', { agent_key: 'agent:demo', version: -1 }],
      ['registry.get_agent_gate_hints', { agent_key: '', version: 1 }],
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
      expect(connector.getSkillGateHints).not.toHaveBeenCalled();
      expect(connector.getAgentGateHints).not.toHaveBeenCalled();
    }
  });
});
