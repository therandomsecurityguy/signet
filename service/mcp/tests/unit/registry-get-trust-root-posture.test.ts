import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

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
  RegistryGetTrustRootPostureInputSchema,
  RegistryGetTrustRootPostureOutputSchema,
} from '../../src/contracts/tools/registry-get-trust-root-posture.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-trust-root-posture-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const postureOutput = {
  evaluated_at: '2026-12-20T00:00:00.000Z',
  expiring_within_days: 30,
  keys: [
    {
      key_ref: 'kms://signet/release-key',
      key_urn: 'urn:sg:public-key:kms%3A%2F%2Fsignet%2Frelease-key',
      algorithm: 'ed25519',
      trust_status: 'trusted',
      owner: 'release-team',
      valid_from: '2026-01-01T00:00:00.000Z',
      valid_to: '2027-01-01T00:00:00.000Z',
      days_until_expiry: 12,
      rotation_evidence: [
        {
          artifact_urn: `urn:sg:artifact:sha256:${'a'.repeat(64)}`,
          sha256: 'a'.repeat(64),
          rotated_at: '2026-06-01T00:00:00.000Z',
        },
      ],
    },
    {
      key_ref: 'kms://signet/revoked-key',
      key_urn: 'urn:sg:public-key:kms%3A%2F%2Fsignet%2Frevoked-key',
      algorithm: 'ml-dsa-65',
      trust_status: 'revoked',
      days_until_expiry: null,
      revoked_at: '2026-11-01T00:00:00.000Z',
      rotation_evidence: [],
    },
  ],
  attention: [
    {
      key_ref: 'kms://signet/release-key',
      reason: 'expiring_soon' as const,
      detail: 'expires in 12 day(s), within the 30-day warning window',
    },
    {
      key_ref: 'kms://signet/revoked-key',
      reason: 'revoked' as const,
      detail: 'revoked at 2026-11-01T00:00:00.000Z',
    },
  ],
};

describe('registry.get_trust_root_posture input/output schemas', () => {
  it('accepts an empty input and bounded expiry windows', () => {
    for (const payload of [
      {},
      { expiring_within_days: 1 },
      { expiring_within_days: 30 },
      { expiring_within_days: 365 },
    ]) {
      expect(
        RegistryGetTrustRootPostureInputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(true);
    }
  });

  it('rejects invalid expiry windows and non-object inputs', () => {
    for (const payload of [
      { expiring_within_days: 0 },
      { expiring_within_days: 366 },
      { expiring_within_days: 1.5 },
      { expiring_within_days: '30' },
      { expiring_within_days: null },
      { expiring_within_days: Number.NaN },
      { expiring_within_days: true },
    ]) {
      expect(
        RegistryGetTrustRootPostureInputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(false);
    }
    for (const payload of [null, 'x', [], 1]) {
      expect(RegistryGetTrustRootPostureInputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('parses a valid posture and rejects malformed outputs', () => {
    expect(RegistryGetTrustRootPostureOutputSchema.safeParse(postureOutput).success).toBe(true);
    expect(
      RegistryGetTrustRootPostureOutputSchema.safeParse({
        ...postureOutput,
        attention: [
          { key_ref: 'k', reason: 'unexpected_reason', detail: 'bad' },
        ],
      }).success,
    ).toBe(false);
    expect(
      RegistryGetTrustRootPostureOutputSchema.safeParse({
        ...postureOutput,
        keys: [{ ...postureOutput.keys[0], days_until_expiry: '12' }],
      }).success,
    ).toBe(false);
    expect(
      RegistryGetTrustRootPostureOutputSchema.safeParse({
        ...postureOutput,
        evaluated_at: undefined,
      }).success,
    ).toBe(false);
  });

  it('emits JSON Schema with the expiry bounds', () => {
    const inputJson = z.toJSONSchema(RegistryGetTrustRootPostureInputSchema);
    expect(inputJson.properties?.expiring_within_days).toMatchObject({
      type: 'integer',
      minimum: 1,
      maximum: 365,
    });
    const outputJson = z.toJSONSchema(RegistryGetTrustRootPostureOutputSchema);
    expect(outputJson.type).toBe('object');
    expect(outputJson.properties?.keys).toBeDefined();
    expect(outputJson.properties?.attention).toBeDefined();
  });
});

describe('registry.get_trust_root_posture tool registry metadata', () => {
  it('registers READ_ONLY version 1.0.0 between attention and the TUF tools', () => {
    const registry = ToolRegistry.buildDefault();
    const tool = registry.get('registry.get_trust_root_posture');
    expect(tool).toBeDefined();
    expect(tool?.version).toBe('1.0.0');
    expect(tool?.risk_tier).toBe('READ_ONLY');
    const description = tool?.description.toLowerCase() ?? '';
    expect(description).toContain('read-only');
    expect(description).toContain('trust-root');
    expect(description).toContain('no writes');

    const names = registry.list().map((entry) => entry.name);
    const index = names.indexOf('registry.get_trust_root_posture');
    expect(index).toBe(names.indexOf('registry.get_attention') + 3);
    expect(index).toBeLessThan(names.indexOf('registry.get_tuf_status'));
    expect(index).toBeLessThan(names.indexOf('registry.search'));
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector trust-root posture', () => {
  it('forwards the expiry window when supplied and returns the posture unchanged', async () => {
    const getTrustRootPosture = vi.fn(async () => postureOutput);
    const connector = makeConnector({ getTrustRootPosture });

    const out = await connector.getTrustRootPosture({ expiring_within_days: 30 }, ctx);
    expect(out).toBe(postureOutput);
    expect(getTrustRootPosture).toHaveBeenCalledTimes(1);
    expect(getTrustRootPosture).toHaveBeenCalledWith({ expiring_within_days: 30 });

    await connector.getTrustRootPosture({}, ctx);
    expect(getTrustRootPosture).toHaveBeenLastCalledWith(undefined);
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

describe('ExecuteToolUseCase trust-root posture dispatch', () => {
  it('dispatches registry.get_trust_root_posture and audits', async () => {
    const handler = vi.fn(async () => postureOutput);
    const { useCase, policy, audit } = makeExecuteUseCase({
      connector: { getTrustRootPosture: handler },
    });
    const raw_input = { expiring_within_days: 30 };

    const res = await useCase.execute({
      tool_name: 'registry.get_trust_root_posture',
      principal: anonymousPrincipal,
      raw_input,
      ctx,
    });

    expect(res.error).toBeNull();
    expect(res.result).toEqual(postureOutput);
    expect(policy.evaluate).toHaveBeenCalledTimes(1);
    expect(handler).toHaveBeenCalledWith(raw_input, ctx);
    expect(audit.publishToolExecution).toHaveBeenCalledWith(
      expect.objectContaining({
        tool_name: 'registry.get_trust_root_posture',
        tool_version: '1.0.0',
      }),
    );
  });

  it('rejects invalid expiry windows before policy/connector/audit', async () => {
    for (const raw_input of [
      { expiring_within_days: 0 },
      { expiring_within_days: 366 },
      { expiring_within_days: 1.5 },
      { expiring_within_days: '30' },
    ]) {
      const { useCase, policy, connector, audit } = makeExecuteUseCase();
      await expect(
        useCase.execute({
          tool_name: 'registry.get_trust_root_posture',
          principal: anonymousPrincipal,
          raw_input,
          ctx,
        }),
      ).rejects.toMatchObject({ code: ErrorCode.ValidationError });
      expect(policy.evaluate).not.toHaveBeenCalled();
      expect(audit.publishToolExecution).not.toHaveBeenCalled();
      expect(connector.getTrustRootPosture).not.toHaveBeenCalled();
    }
  });
});
