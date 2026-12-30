import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { computeMerkleRoot } from '../../../registry/application/services/merkle-log.js';
import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import type { ArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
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
  RegistryGetGovernanceLogInputSchema,
  RegistryGetGovernanceLogOutputSchema,
} from '../../src/contracts/tools/registry-get-governance-log.js';
import {
  RegistryGetGovernanceLogProofInputSchema,
  RegistryGetGovernanceLogProofOutputSchema,
} from '../../src/contracts/tools/registry-get-governance-log-proof.js';
import {
  RegistryGetGovernanceLogReplayInputSchema,
  RegistryGetGovernanceLogReplayOutputSchema,
} from '../../src/contracts/tools/registry-get-governance-log-replay.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-governance-log-tools-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const leafHash = 'a'.repeat(64);
const rootHash = computeMerkleRoot([leafHash]);
const stateOutput = {
  log_id: 'registry-governance',
  tree_size: 1,
  root_hash: rootHash,
  updated_at: '2026-12-20T00:00:00.000Z',
  leaves: [
    {
      leaf_index: 0,
      leaf_hash: leafHash,
      event_artifact_urn: `urn:sg:artifact:sha256:${'b'.repeat(64)}`,
    },
  ],
};

const proofOutput = {
  log_id: 'registry-governance',
  leaf_index: 0,
  tree_size: 1,
  leaf_hash: `hex:${leafHash}`,
  proof_hashes: [],
  root_hash: `hex:${rootHash}`,
  event_artifact_urn: `urn:sg:artifact:sha256:${'b'.repeat(64)}`,
};

const replayOutput = {
  log_id: 'registry-governance',
  tree_size: 1,
  recorded_root_hash: rootHash,
  recomputed_root_hash: rootHash,
  consistent: true,
};

describe('governance log tool schemas', () => {
  it('validates inputs', () => {
    expect(RegistryGetGovernanceLogInputSchema.safeParse({}).success).toBe(true);
    expect(RegistryGetGovernanceLogReplayInputSchema.safeParse({}).success).toBe(true);
    for (const payload of [null, 'x', [], 1]) {
      expect(RegistryGetGovernanceLogInputSchema.safeParse(payload).success).toBe(false);
      expect(RegistryGetGovernanceLogReplayInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const leaf_index of [0, 1, 100]) {
      expect(RegistryGetGovernanceLogProofInputSchema.safeParse({ leaf_index }).success).toBe(true);
    }
    for (const payload of [
      {},
      { leaf_index: -1 },
      { leaf_index: 1.5 },
      { leaf_index: '0' },
      { leaf_index: null },
      null,
      [],
    ]) {
      expect(RegistryGetGovernanceLogProofInputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('parses outputs and rejects malformed outputs', () => {
    expect(RegistryGetGovernanceLogOutputSchema.safeParse(stateOutput).success).toBe(true);
    expect(
      RegistryGetGovernanceLogOutputSchema.safeParse({
        log_id: 'registry-governance',
        tree_size: 0,
        root_hash: null,
        leaves: [],
      }).success,
    ).toBe(true);
    expect(RegistryGetGovernanceLogProofOutputSchema.safeParse(proofOutput).success).toBe(true);
    expect(RegistryGetGovernanceLogReplayOutputSchema.safeParse(replayOutput).success).toBe(true);

    expect(
      RegistryGetGovernanceLogOutputSchema.safeParse({ ...stateOutput, tree_size: -1 }).success,
    ).toBe(false);
    expect(
      RegistryGetGovernanceLogOutputSchema.safeParse({
        ...stateOutput,
        leaves: [{ leaf_index: -1, leaf_hash: leafHash }],
      }).success,
    ).toBe(false);
    expect(
      RegistryGetGovernanceLogProofOutputSchema.safeParse({
        ...proofOutput,
        proof_hashes: [1],
      }).success,
    ).toBe(false);
    expect(
      RegistryGetGovernanceLogReplayOutputSchema.safeParse({ ...replayOutput, consistent: 'true' })
        .success,
    ).toBe(false);
  });

  it('emits JSON Schema for each tool contract', () => {
    const schemas = [
      [RegistryGetGovernanceLogInputSchema, RegistryGetGovernanceLogOutputSchema],
      [RegistryGetGovernanceLogProofInputSchema, RegistryGetGovernanceLogProofOutputSchema],
      [RegistryGetGovernanceLogReplayInputSchema, RegistryGetGovernanceLogReplayOutputSchema],
    ] as const;
    for (const [input, output] of schemas) {
      expect(z.toJSONSchema(input)).toBeTypeOf('object');
      expect(z.toJSONSchema(output)).toBeTypeOf('object');
    }
  });
});

describe('governance log tool registry metadata', () => {
  it('registers three READ_ONLY version 1.0.0 tools between governance comparison and transparency logs', () => {
    const registry = ToolRegistry.buildDefault();
    const expected = [
      'registry.get_governance_log',
      'registry.get_governance_log_proof',
      'registry.get_governance_log_replay',
    ] as const;
    for (const name of expected) {
      const tool = registry.get(name);
      expect(tool, name).toBeDefined();
      expect(tool?.version, name).toBe('1.0.0');
      expect(tool?.risk_tier, name).toBe('READ_ONLY');
      const description = tool?.description.toLowerCase() ?? '';
      expect(description).toContain('read-only');
      expect(description).toContain('no writes');
    }
    expect(registry.get('registry.get_governance_log_proof')?.description).toContain(
      'GOVERNANCE_LOG_LEAF_NOT_FOUND',
    );
    const names = registry.list().map((entry) => entry.name);
    const start = names.indexOf('registry.get_governance_log');
    expect(start).toBe(names.indexOf('registry.get_governance_transparency_comparison') + 1);
    expect(expected.map((name) => names.indexOf(name))).toEqual([start, start + 1, start + 2]);
    expect(names.indexOf('registry.list_events')).toBe(start + 3);
    expect(names.indexOf('registry.list_transparency_logs')).toBe(start + 4);
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector governance log reads', () => {
  it('returns state, proof, and replay unchanged', async () => {
    const getGovernanceLogState = vi.fn(async () => stateOutput);
    const getGovernanceLogProof = vi.fn(async () => proofOutput);
    const replayGovernanceLog = vi.fn(async () => replayOutput);
    const connector = makeConnector({
      getGovernanceLogState,
      getGovernanceLogProof,
      replayGovernanceLog,
    });

    await expect(connector.getGovernanceLog({}, ctx)).resolves.toBe(stateOutput);
    await expect(connector.getGovernanceLogProof({ leaf_index: 0 }, ctx)).resolves.toBe(
      proofOutput,
    );
    expect(getGovernanceLogProof).toHaveBeenCalledWith({ leaf_index: 0 });
    await expect(connector.getGovernanceLogReplay({}, ctx)).resolves.toBe(replayOutput);
  });

  it('maps a missing leaf to GOVERNANCE_LOG_LEAF_NOT_FOUND', async () => {
    const connector = makeConnector({ getGovernanceLogProof: vi.fn(async () => null) });
    await expect(
      connector.getGovernanceLogProof({ leaf_index: 99 }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.GovernanceLogLeafNotFound,
      httpStatus: 404,
      safeMessage: 'Governance log leaf not found.',
    });
  });
});

describe('InMemoryRegistryConnector governance log reads', () => {
  it('handles an empty log and round-trips a seeded leaf through all output schemas', async () => {
    const graph = new InMemoryGraphStore();
    const connector = new InMemoryRegistryConnector(
      { graph, cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );

    expect(RegistryGetGovernanceLogOutputSchema.parse(await connector.getGovernanceLog({}, ctx))).toEqual({
      log_id: 'registry-governance',
      tree_size: 0,
      root_hash: null,
      leaves: [],
    });
    expect(
      RegistryGetGovernanceLogReplayOutputSchema.parse(
        await connector.getGovernanceLogReplay({}, ctx),
      ),
    ).toEqual({
      log_id: 'registry-governance',
      tree_size: 0,
      recorded_root_hash: null,
      recomputed_root_hash: null,
      consistent: true,
    });
    await expect(
      connector.getGovernanceLogProof({ leaf_index: 0 }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.GovernanceLogLeafNotFound });

    await graph.upsertNode({
      urn: 'urn:sg:governance-log:registry',
      entity_type: 'GOVERNANCE_LOG',
      properties: {
        leaf_hashes: [leafHash],
        event_artifact_urns: [`urn:sg:artifact:sha256:${'b'.repeat(64)}`],
        root_hash: rootHash,
        updated_at: '2026-12-20T00:00:00.000Z',
      },
    });

    expect(RegistryGetGovernanceLogOutputSchema.parse(await connector.getGovernanceLog({}, ctx))).toEqual(
      stateOutput,
    );
    expect(
      RegistryGetGovernanceLogProofOutputSchema.parse(
        await connector.getGovernanceLogProof({ leaf_index: 0 }, ctx),
      ),
    ).toEqual(proofOutput);
    expect(
      RegistryGetGovernanceLogReplayOutputSchema.parse(
        await connector.getGovernanceLogReplay({}, ctx),
      ),
    ).toEqual(replayOutput);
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

describe('ExecuteToolUseCase governance log dispatch', () => {
  const cases: Array<{
    tool_name: string;
    connector_key: keyof RegistryConnector;
    raw_input: Record<string, unknown>;
    result: unknown;
  }> = [
    {
      tool_name: 'registry.get_governance_log',
      connector_key: 'getGovernanceLog',
      raw_input: {},
      result: stateOutput,
    },
    {
      tool_name: 'registry.get_governance_log_proof',
      connector_key: 'getGovernanceLogProof',
      raw_input: { leaf_index: 0 },
      result: proofOutput,
    },
    {
      tool_name: 'registry.get_governance_log_replay',
      connector_key: 'getGovernanceLogReplay',
      raw_input: {},
      result: replayOutput,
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

  it('rejects invalid governance log inputs before policy/connector/audit', async () => {
    for (const [tool_name, raw_input] of [
      ['registry.get_governance_log', null],
      ['registry.get_governance_log_proof', { leaf_index: -1 }],
      ['registry.get_governance_log_replay', []],
    ] as const) {
      const { useCase, policy, connector, audit } = makeExecuteUseCase();
      await expect(
        useCase.execute({ tool_name, principal: anonymousPrincipal, raw_input, ctx }),
      ).rejects.toMatchObject({ code: ErrorCode.ValidationError });
      expect(policy.evaluate).not.toHaveBeenCalled();
      expect(audit.publishToolExecution).not.toHaveBeenCalled();
      expect(connector.getGovernanceLog).not.toHaveBeenCalled();
      expect(connector.getGovernanceLogProof).not.toHaveBeenCalled();
      expect(connector.getGovernanceLogReplay).not.toHaveBeenCalled();
    }
  });
});
