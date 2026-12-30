import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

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
  RegistryGetWitnessCoverageInputSchema,
  RegistryGetWitnessCoverageOutputSchema,
} from '../../src/contracts/tools/registry-get-witness-coverage.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-witness-coverage-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const coverageOutput = {
  totals: { logs: 2, witnesses: 2, cross_log_witnesses: 1 },
  witnesses: [
    {
      witness_id: 'coverage-alpha',
      logs: [
        {
          log_id: 'sg-coverage-a',
          checkpoints_witnessed: 1,
          last_witnessed_at: '2026-12-19T00:00:00.000Z',
        },
        {
          log_id: 'sg-coverage-b',
          checkpoints_witnessed: 1,
          last_witnessed_at: '2026-12-19T00:00:00.000Z',
        },
      ],
      logs_witnessed: 2,
      checkpoints_witnessed: 2,
      last_witnessed_at: '2026-12-19T00:00:00.000Z',
      scoring: {
        score: 100,
        components: { breadth: 1, participation: 1, recency: 1 },
        weights: { breadth: 0.4, participation: 0.4, recency: 0.2 },
        evidence: {
          logs_attached: 2,
          logs_total: 2,
          logs_witnessed: 2,
          checkpoints_witnessed: 2,
          checkpoints_available: 2,
          last_witnessed_at: '2026-12-19T00:00:00.000Z',
          newest_checkpoint_at: '2026-12-19T00:00:00.000Z',
        },
      },
    },
    {
      witness_id: 'coverage-beta',
      logs: [{ log_id: 'sg-coverage-a', checkpoints_witnessed: 0 }],
      logs_witnessed: 0,
      checkpoints_witnessed: 0,
    },
  ],
};

describe('registry.get_witness_coverage input/output schemas', () => {
  it('accepts empty input and boolean scoring flags', () => {
    for (const payload of [{}, { include_scoring: true }, { include_scoring: false }]) {
      expect(
        RegistryGetWitnessCoverageInputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(true);
    }
  });

  it('rejects non-boolean scoring flags and non-object inputs', () => {
    for (const payload of [
      { include_scoring: 'true' },
      { include_scoring: 1 },
      { include_scoring: null },
      { include_scoring: [] },
      { include_scoring: {} },
    ]) {
      expect(
        RegistryGetWitnessCoverageInputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(false);
    }
    for (const payload of [null, 'x', [], 1]) {
      expect(RegistryGetWitnessCoverageInputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('parses scored and unscored coverage and rejects malformed outputs', () => {
    expect(RegistryGetWitnessCoverageOutputSchema.safeParse(coverageOutput).success).toBe(true);
    const unscored = {
      ...coverageOutput,
      witnesses: coverageOutput.witnesses.map(({ scoring: _scoring, ...witness }) => witness),
    };
    expect(RegistryGetWitnessCoverageOutputSchema.safeParse(unscored).success).toBe(true);

    expect(
      RegistryGetWitnessCoverageOutputSchema.safeParse({
        ...coverageOutput,
        totals: { logs: -1, witnesses: 0, cross_log_witnesses: 0 },
      }).success,
    ).toBe(false);
    expect(
      RegistryGetWitnessCoverageOutputSchema.safeParse({
        ...coverageOutput,
        witnesses: [
          {
            ...coverageOutput.witnesses[0],
            scoring: { ...coverageOutput.witnesses[0]!.scoring, score: '100' },
          },
        ],
      }).success,
    ).toBe(false);
    expect(
      RegistryGetWitnessCoverageOutputSchema.safeParse({
        ...coverageOutput,
        witnesses: [
          {
            ...coverageOutput.witnesses[0],
            scoring: { ...coverageOutput.witnesses[0]!.scoring, score: 101 },
          },
        ],
      }).success,
    ).toBe(false);
    expect(
      RegistryGetWitnessCoverageOutputSchema.safeParse({
        ...coverageOutput,
        witnesses: [
          {
            ...coverageOutput.witnesses[0],
            scoring: {
              ...coverageOutput.witnesses[0]!.scoring,
              components: { breadth: 1.5, participation: 1, recency: 1 },
            },
          },
        ],
      }).success,
    ).toBe(false);
    expect(
      RegistryGetWitnessCoverageOutputSchema.safeParse({
        ...coverageOutput,
        witnesses: undefined,
      }).success,
    ).toBe(false);
  });

  it('emits JSON Schema for the scoring flag and coverage fields', () => {
    const inputJson = z.toJSONSchema(RegistryGetWitnessCoverageInputSchema);
    expect(inputJson.properties?.include_scoring).toMatchObject({ type: 'boolean' });
    const outputJson = z.toJSONSchema(RegistryGetWitnessCoverageOutputSchema);
    expect(outputJson.type).toBe('object');
    expect(outputJson.properties?.totals).toBeDefined();
    expect(outputJson.properties?.witnesses).toBeDefined();
  });
});

describe('registry.get_witness_coverage tool registry metadata', () => {
  it('registers READ_ONLY version 1.0.0 between trust-root posture and the TUF tools', () => {
    const registry = ToolRegistry.buildDefault();
    const tool = registry.get('registry.get_witness_coverage');
    expect(tool).toBeDefined();
    expect(tool?.version).toBe('1.0.0');
    expect(tool?.risk_tier).toBe('READ_ONLY');
    const description = tool?.description.toLowerCase() ?? '';
    expect(description).toContain('read-only');
    expect(description).toContain('cross-log witness coverage');
    expect(description).toContain('advisory');
    expect(description).toContain('no writes');

    const names = registry.list().map((entry) => entry.name);
    const index = names.indexOf('registry.get_witness_coverage');
    expect(index).toBe(names.indexOf('registry.get_trust_root_posture') + 1);
    expect(index).toBeLessThan(names.indexOf('registry.get_tuf_status'));
    expect(index).toBeLessThan(names.indexOf('registry.search'));
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector witness coverage', () => {
  it('forwards the scoring flag only when supplied and returns coverage unchanged', async () => {
    const getTransparencyWitnessCoverage = vi.fn(async () => coverageOutput);
    const connector = makeConnector({ getTransparencyWitnessCoverage });

    const out = await connector.getWitnessCoverage({ include_scoring: true }, ctx);
    expect(out).toBe(coverageOutput);
    expect(getTransparencyWitnessCoverage).toHaveBeenCalledTimes(1);
    expect(getTransparencyWitnessCoverage).toHaveBeenCalledWith({ include_scoring: true });

    await connector.getWitnessCoverage({ include_scoring: false }, ctx);
    expect(getTransparencyWitnessCoverage).toHaveBeenLastCalledWith({ include_scoring: false });

    await connector.getWitnessCoverage({}, ctx);
    expect(getTransparencyWitnessCoverage).toHaveBeenLastCalledWith(undefined);
  });
});

describe('InMemoryRegistryConnector witness coverage', () => {
  it('returns empty unscored coverage on a fresh in-memory registry', async () => {
    const connector = new InMemoryRegistryConnector(
      { graph: new InMemoryGraphStore(), cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    await expect(connector.getWitnessCoverage({}, ctx)).resolves.toEqual({
      totals: { logs: 0, witnesses: 0, cross_log_witnesses: 0 },
      witnesses: [],
    });
    await expect(
      connector.getWitnessCoverage({ include_scoring: true }, ctx),
    ).resolves.toEqual({
      totals: { logs: 0, witnesses: 0, cross_log_witnesses: 0 },
      witnesses: [],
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

describe('ExecuteToolUseCase witness coverage dispatch', () => {
  it('dispatches registry.get_witness_coverage and audits', async () => {
    const handler = vi.fn(async () => coverageOutput);
    const { useCase, policy, audit } = makeExecuteUseCase({
      connector: { getWitnessCoverage: handler },
    });
    const raw_input = { include_scoring: true };

    const res = await useCase.execute({
      tool_name: 'registry.get_witness_coverage',
      principal: anonymousPrincipal,
      raw_input,
      ctx,
    });

    expect(res.error).toBeNull();
    expect(res.result).toEqual(coverageOutput);
    expect(policy.evaluate).toHaveBeenCalledTimes(1);
    expect(handler).toHaveBeenCalledWith(raw_input, ctx);
    expect(audit.publishToolExecution).toHaveBeenCalledWith(
      expect.objectContaining({
        tool_name: 'registry.get_witness_coverage',
        tool_version: '1.0.0',
      }),
    );
  });

  it('rejects non-boolean scoring flags before policy/connector/audit', async () => {
    for (const raw_input of [
      { include_scoring: 'true' },
      { include_scoring: 1 },
      { include_scoring: null },
    ]) {
      const { useCase, policy, connector, audit } = makeExecuteUseCase();
      await expect(
        useCase.execute({
          tool_name: 'registry.get_witness_coverage',
          principal: anonymousPrincipal,
          raw_input,
          ctx,
        }),
      ).rejects.toMatchObject({ code: ErrorCode.ValidationError });
      expect(policy.evaluate).not.toHaveBeenCalled();
      expect(audit.publishToolExecution).not.toHaveBeenCalled();
      expect(connector.getWitnessCoverage).not.toHaveBeenCalled();
    }
  });
});
