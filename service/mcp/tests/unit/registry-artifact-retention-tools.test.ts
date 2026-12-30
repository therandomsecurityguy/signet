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
  RegistryGetArtifactRetentionInputSchema,
  RegistryGetArtifactRetentionOutputSchema,
} from '../../src/contracts/tools/registry-get-artifact-retention.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-artifact-retention-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const SHA = 'a'.repeat(64);
const URN = `urn:sg:artifact:sha256:${SHA}`;

const fsRetention = {
  sha256: SHA,
  present: true,
  object_lock: null,
  immutability_enforced: false,
};

const lockedRetention = {
  sha256: SHA,
  present: true,
  object_lock: {
    mode: 'COMPLIANCE' as const,
    retain_until: '2030-01-01T00:00:00.000Z',
    legal_hold: true,
  },
  immutability_enforced: true,
};

describe('registry.get_artifact_retention input/output schemas', () => {
  it('accepts the artifact target shapes used by get_artifact', () => {
    for (const payload of [
      { sha256: SHA },
      { artifact_urn: URN },
      { sha256: SHA, artifact_urn: URN },
    ]) {
      expect(
        RegistryGetArtifactRetentionInputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(true);
    }
    for (const payload of [
      {},
      { sha256: 'bad' },
      { sha256: 'A'.repeat(64) },
      { artifact_urn: `urn:sg:artifact:sha256:${'A'.repeat(64)}` },
      { artifact_urn: 'urn:sg:artifact:sha256:short' },
      { sha256: 1 },
      null,
      'x',
    ]) {
      expect(
        RegistryGetArtifactRetentionInputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(false);
    }
  });

  it('parses file-system and Object-Lock retention reports and rejects malformed outputs', () => {
    expect(RegistryGetArtifactRetentionOutputSchema.safeParse(fsRetention).success).toBe(true);
    expect(RegistryGetArtifactRetentionOutputSchema.safeParse(lockedRetention).success).toBe(true);
    expect(
      RegistryGetArtifactRetentionOutputSchema.safeParse({
        ...lockedRetention,
        object_lock: {
          mode: 'GOVERNANCE',
          retain_until: null,
          legal_hold: null,
        },
        immutability_enforced: false,
      }).success,
    ).toBe(true);

    for (const payload of [
      null,
      {},
      { ...fsRetention, sha256: 'short' },
      { ...fsRetention, present: 'yes' },
      { ...fsRetention, immutability_enforced: 'no' },
      { ...fsRetention, object_lock: { mode: 'OTHER', retain_until: null, legal_hold: null } },
      { ...fsRetention, object_lock: { mode: 'COMPLIANCE', retain_until: 1, legal_hold: null } },
      { ...fsRetention, object_lock: { mode: 'COMPLIANCE', retain_until: null, legal_hold: 'yes' } },
      { ...fsRetention, object_lock: {} },
    ]) {
      expect(
        RegistryGetArtifactRetentionOutputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(false);
    }
  });

  it('emits JSON Schema for both contracts', () => {
    expect(z.toJSONSchema(RegistryGetArtifactRetentionInputSchema)).toBeTypeOf('object');
    expect(z.toJSONSchema(RegistryGetArtifactRetentionOutputSchema)).toBeTypeOf('object');
  });
});

describe('artifact retention tool registry metadata', () => {
  it('registers READ_ONLY version 1.0.0 between artifact fetch and provenance', () => {
    const registry = ToolRegistry.buildDefault();
    const tool = registry.get('registry.get_artifact_retention');
    expect(tool).toBeDefined();
    expect(tool?.version).toBe('1.0.0');
    expect(tool?.risk_tier).toBe('READ_ONLY');
    const description = tool?.description.toLowerCase() ?? '';
    expect(description).toContain('read-only');
    expect(description).toContain('worm');
    expect(description).toContain('registry_artifact_not_found');
    expect(description).toContain('no writes');

    const names = registry.list().map((entry) => entry.name);
    const index = names.indexOf('registry.get_artifact_retention');
    expect(index).toBe(names.indexOf('registry.get_artifact') + 1);
    expect(names.indexOf('registry.get_provenance')).toBe(index + 1);
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector artifact retention reads', () => {
  it('resolves sha256 or artifact_urn and maps missing artifacts', async () => {
    const getArtifactRetention = vi
      .fn()
      .mockResolvedValueOnce(fsRetention)
      .mockResolvedValueOnce(lockedRetention)
      .mockResolvedValueOnce(null);
    const connector = makeConnector({ getArtifactRetention });

    await expect(
      connector.getArtifactRetention({ sha256: SHA }, ctx),
    ).resolves.toEqual(fsRetention);
    expect(getArtifactRetention).toHaveBeenLastCalledWith({ sha256: SHA });

    await expect(
      connector.getArtifactRetention({ artifact_urn: URN }, ctx),
    ).resolves.toEqual(lockedRetention);
    expect(getArtifactRetention).toHaveBeenLastCalledWith({ sha256: SHA });

    await expect(
      connector.getArtifactRetention({ sha256: 'b'.repeat(64) }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.RegistryArtifactNotFound,
      httpStatus: 404,
      safeMessage: 'Registry artifact not found.',
    });
  });
});

describe('InMemoryRegistryConnector artifact retention reads', () => {
  it('reports fs-like retention, Object-Lock retention, and missing artifacts', async () => {
    const graph = new InMemoryGraphStore();
    const fsCas: ArtifactStore = {
      put: vi.fn(),
      getBySha256: vi.fn(async (sha256) =>
        sha256 === SHA
          ? {
              record: { sha256, size_bytes: 3, original_path: 'x' },
              bytes: new TextEncoder().encode('abc'),
              computed_sha256: sha256,
              digest_verified: true,
            }
          : null,
      ),
    };
    const fsConnector = new InMemoryRegistryConnector(
      { graph, cas: fsCas },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    await expect(
      fsConnector.getArtifactRetention({ sha256: SHA }, ctx),
    ).resolves.toEqual(fsRetention);
    await expect(
      fsConnector.getArtifactRetention({ artifact_urn: URN }, ctx),
    ).resolves.toEqual(fsRetention);
    await expect(
      fsConnector.getArtifactRetention({ sha256: 'b'.repeat(64) }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.RegistryArtifactNotFound });

    const lockedCas: ArtifactStore = {
      ...fsCas,
      getRetention: vi.fn(async () => ({
        mode: 'COMPLIANCE' as const,
        retain_until: '2030-01-01T00:00:00.000Z',
        legal_hold: true,
      })),
    };
    const lockedConnector = new InMemoryRegistryConnector(
      { graph, cas: lockedCas },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    await expect(
      lockedConnector.getArtifactRetention({ artifact_urn: URN }, ctx),
    ).resolves.toEqual(lockedRetention);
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

describe('ExecuteToolUseCase artifact retention dispatch', () => {
  it('dispatches registry.get_artifact_retention and audits', async () => {
    const handler = vi.fn(async () => lockedRetention);
    const { useCase, policy, audit } = makeExecuteUseCase({
      connector: { getArtifactRetention: handler },
    });

    const res = await useCase.execute({
      tool_name: 'registry.get_artifact_retention',
      principal: anonymousPrincipal,
      raw_input: { artifact_urn: URN },
      ctx,
    });

    expect(res.error).toBeNull();
    expect(res.result).toEqual(lockedRetention);
    expect(policy.evaluate).toHaveBeenCalledTimes(1);
    expect(handler).toHaveBeenCalledWith({ artifact_urn: URN }, ctx);
    expect(audit.publishToolExecution).toHaveBeenCalledWith(
      expect.objectContaining({
        tool_name: 'registry.get_artifact_retention',
        tool_version: '1.0.0',
      }),
    );
  });

  it('rejects invalid artifact targets before policy, connector, or audit', async () => {
    for (const raw_input of [
      {},
      { sha256: 'short' },
      { sha256: 'A'.repeat(64) },
      { artifact_urn: 'urn:sg:artifact:sha256:short' },
    ]) {
      const { useCase, policy, connector, audit } = makeExecuteUseCase();
      await expect(
        useCase.execute({
          tool_name: 'registry.get_artifact_retention',
          principal: anonymousPrincipal,
          raw_input,
          ctx,
        }),
      ).rejects.toMatchObject({ code: ErrorCode.ValidationError });
      expect(policy.evaluate).not.toHaveBeenCalled();
      expect(audit.publishToolExecution).not.toHaveBeenCalled();
      expect(connector.getArtifactRetention).not.toHaveBeenCalled();
    }
  });
});
