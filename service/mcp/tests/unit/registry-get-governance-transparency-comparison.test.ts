import { createServer } from 'node:http';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { RegistryCoreError } from '../../../registry/application/errors/registry-core-error.js';
import { buildAppDependencies } from '../../src/app/dependencies.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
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
  RegistryGetGovernanceTransparencyComparisonInputSchema,
  RegistryGetGovernanceTransparencyComparisonOutputSchema,
} from '../../src/contracts/tools/registry-get-governance-transparency-comparison.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-governance-transparency-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const comparisonOutput = {
  log_id: 'signet-governance',
  internal_tree_size: 2,
  companion_tree_size: 3,
  internal_events_anchored: 2,
  missing_anchors: [],
  missing_anchor_count: 0,
  companion_records_verified: 3,
  companion_record_mismatches: [],
  status: 'consistent' as const,
  compared_at: '2026-12-20T00:00:00.000Z',
};

const divergentOutput = {
  ...comparisonOutput,
  internal_events_anchored: 1,
  missing_anchors: [
    {
      leaf_index: 1,
      event_artifact_urn: `urn:sg:artifact:sha256:${'b'.repeat(64)}`,
    },
  ],
  missing_anchor_count: 1,
  companion_records_verified: 2,
  companion_record_mismatches: [
    {
      companion_leaf_index: 0,
      companion_leaf_hash: 'f'.repeat(64),
      derived_leaf_hash: 'a'.repeat(64),
    },
  ],
  status: 'divergent' as const,
};

describe('registry.get_governance_transparency_comparison input/output schemas', () => {
  it('accepts an empty input object and rejects non-objects', () => {
    expect(RegistryGetGovernanceTransparencyComparisonInputSchema.safeParse({}).success).toBe(true);
    for (const payload of [null, 'x', [], 1]) {
      expect(RegistryGetGovernanceTransparencyComparisonInputSchema.safeParse(payload).success).toBe(
        false,
      );
    }
  });

  it('parses consistent, companion_empty, and divergent verdicts', () => {
    for (const payload of [
      comparisonOutput,
      { ...comparisonOutput, companion_tree_size: 0, status: 'companion_empty' },
      divergentOutput,
    ]) {
      expect(RegistryGetGovernanceTransparencyComparisonOutputSchema.safeParse(payload).success).toBe(
        true,
      );
    }
  });

  it('rejects malformed outputs', () => {
    for (const payload of [
      { ...comparisonOutput, status: 'bogus' },
      { ...comparisonOutput, internal_tree_size: -1 },
      { ...comparisonOutput, missing_anchors: [{ leaf_index: '0', event_artifact_urn: 'urn' }] },
      {
        ...comparisonOutput,
        companion_record_mismatches: [
          { companion_leaf_index: 0, companion_leaf_hash: 'f' },
        ],
      },
      { ...comparisonOutput, compared_at: undefined },
    ]) {
      expect(RegistryGetGovernanceTransparencyComparisonOutputSchema.safeParse(payload).success).toBe(
        false,
      );
    }
  });

  it('emits JSON Schema for the comparison fields', () => {
    const inputJson = z.toJSONSchema(RegistryGetGovernanceTransparencyComparisonInputSchema);
    expect(inputJson).toBeTypeOf('object');
    const outputJson = z.toJSONSchema(RegistryGetGovernanceTransparencyComparisonOutputSchema);
    expect(outputJson.type).toBe('object');
    expect(outputJson.properties?.status).toBeDefined();
    expect(outputJson.properties?.missing_anchors).toBeDefined();
    expect(outputJson.properties?.companion_record_mismatches).toBeDefined();
  });
});

describe('registry.get_governance_transparency_comparison tool registry metadata', () => {
  it('registers READ_ONLY version 1.0.0 between witness coverage and the TUF tools', () => {
    const registry = ToolRegistry.buildDefault();
    const tool = registry.get('registry.get_governance_transparency_comparison');
    expect(tool).toBeDefined();
    expect(tool?.version).toBe('1.0.0');
    expect(tool?.risk_tier).toBe('READ_ONLY');
    const description = tool?.description.toLowerCase() ?? '';
    expect(description).toContain('read-only');
    expect(description).toContain('companion transparency log');
    expect(description).toContain('companion_empty');
    expect(description).toContain('no writes');

    const names = registry.list().map((entry) => entry.name);
    const index = names.indexOf('registry.get_governance_transparency_comparison');
    expect(index).toBe(names.indexOf('registry.get_witness_coverage') + 1);
    expect(index).toBeLessThan(names.indexOf('registry.get_tuf_status'));
    expect(index).toBeLessThan(names.indexOf('registry.search'));
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector governance transparency comparison', () => {
  it('returns the comparison unchanged', async () => {
    const compareGovernanceTransparencyLog = vi.fn(async () => comparisonOutput);
    const connector = makeConnector({ compareGovernanceTransparencyLog });

    const out = await connector.getGovernanceTransparencyComparison({}, ctx);
    expect(out).toBe(comparisonOutput);
    expect(compareGovernanceTransparencyLog).toHaveBeenCalledTimes(1);
  });

  it('maps a missing companion configuration to an explicit read error', async () => {
    const compareGovernanceTransparencyLog = vi.fn(async () => {
      throw new RegistryCoreError(
        'TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED',
        'comparison requires a companion log',
      );
    });
    const connector = makeConnector({ compareGovernanceTransparencyLog });

    await expect(connector.getGovernanceTransparencyComparison({}, ctx)).rejects.toMatchObject({
      code: ErrorCode.TransparencyReconciliationNotConfigured,
      httpStatus: 409,
      safeMessage: 'Governance transparency comparison is not configured.',
    });
  });

  it('rethrows unexpected errors and unrelated registry errors unchanged', async () => {
    const boom = new Error('unexpected');
    const compareGovernanceTransparencyLog = vi.fn(async () => {
      throw boom;
    });
    const connector = makeConnector({ compareGovernanceTransparencyLog });

    await expect(connector.getGovernanceTransparencyComparison({}, ctx)).rejects.toBe(boom);

    const otherCode = new RegistryCoreError('SOMETHING_ELSE', 'boom');
    const otherConnector = makeConnector({
      compareGovernanceTransparencyLog: vi.fn(async () => {
        throw otherCode;
      }),
    });
    await expect(otherConnector.getGovernanceTransparencyComparison({}, ctx)).rejects.toBe(
      otherCode,
    );
  });
});

describe('InMemoryRegistryConnector governance transparency comparison', () => {
  it('maps the fresh-registry missing companion to the explicit read error', async () => {
    const connector = new InMemoryRegistryConnector(
      { graph: new InMemoryGraphStore(), cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    await expect(
      connector.getGovernanceTransparencyComparison({}, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.TransparencyReconciliationNotConfigured,
      httpStatus: 409,
    });
  });
});

describe('governance transparency companion configuration', () => {
  const baseEnv = {
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
  };

  it('accepts companion env fields and rejects conflicting checkpoint trust keys', () => {
    const env = loadEnv({
      ...baseEnv,
      TESSERA_SIDECAR_URL: 'http://127.0.0.1:3400',
      TESSERA_SIDECAR_AUTH_TOKEN: 'sidecar-token',
      TRANSPARENCY_APPEND_LOG_ID: 'signet-governance',
      TESSERA_LOG_NOTE_VERIFIER: 'signet-tessera.local+98864f5a+AAAA',
    });
    expect(env.TESSERA_SIDECAR_URL).toBe('http://127.0.0.1:3400');
    expect(env.TESSERA_SIDECAR_AUTH_TOKEN).toBe('sidecar-token');
    expect(env.TRANSPARENCY_APPEND_LOG_ID).toBe('signet-governance');
    expect(env.TESSERA_LOG_NOTE_VERIFIER).toBe('signet-tessera.local+98864f5a+AAAA');
    expect(env.TESSERA_LOG_PUBLIC_KEY).toBeUndefined();

    expect(() =>
      loadEnv({
        ...baseEnv,
        TESSERA_LOG_PUBLIC_KEY: '-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----',
        TESSERA_LOG_NOTE_VERIFIER: 'signet-tessera.local+98864f5a+AAAA',
      }),
    ).toThrow(
      'TESSERA_LOG_PUBLIC_KEY and TESSERA_LOG_NOTE_VERIFIER are mutually exclusive; configure the spec note verifier key or the legacy PEM, not both.',
    );
  });

  it('wires the companion configuration into the registry core', async () => {
    const requests: Array<{ url: string; authorization?: string }> = [];
    const server = createServer((request, response) => {
      requests.push({
        url: request.url ?? '',
        ...(request.headers.authorization ? { authorization: request.headers.authorization } : {}),
      });
      response.setHeader('content-type', 'application/json');
      if (request.url === '/v1/logs/signet-governance') {
        response.end(JSON.stringify({ log_id: 'signet-governance', tree_size: 0 }));
        return;
      }
      response.statusCode = 404;
      response.end(JSON.stringify({ error: { code: 'NOT_FOUND' } }));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const address = server.address();
    if (!address || typeof address === 'string') {
      server.close();
      throw new Error('expected an ephemeral TCP port');
    }
    try {
      const env = loadEnv({
        ...baseEnv,
        TESSERA_SIDECAR_URL: `http://127.0.0.1:${address.port}`,
        TESSERA_SIDECAR_AUTH_TOKEN: 'sidecar-token',
        TRANSPARENCY_APPEND_LOG_ID: 'signet-governance',
        TESSERA_LOG_NOTE_VERIFIER: 'signet-tessera.local+98864f5a+AAAA',
      });
      const deps = buildAppDependencies(env);
      await deps.ready();
      await expect(
        deps.registryConnector.getGovernanceTransparencyComparison({}, ctx),
      ).resolves.toMatchObject({
        log_id: 'signet-governance',
        internal_tree_size: 0,
        companion_tree_size: 0,
        internal_events_anchored: 0,
        missing_anchors: [],
        missing_anchor_count: 0,
        companion_records_verified: 0,
        companion_record_mismatches: [],
        status: 'consistent',
      });
      expect(requests).toEqual([
        {
          url: '/v1/logs/signet-governance',
          authorization: 'Bearer sidecar-token',
        },
      ]);
    } finally {
      await new Promise<void>((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
      });
    }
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

describe('ExecuteToolUseCase governance transparency comparison dispatch', () => {
  it('dispatches registry.get_governance_transparency_comparison and audits', async () => {
    const handler = vi.fn(async () => comparisonOutput);
    const { useCase, policy, audit } = makeExecuteUseCase({
      connector: { getGovernanceTransparencyComparison: handler },
    });

    const res = await useCase.execute({
      tool_name: 'registry.get_governance_transparency_comparison',
      principal: anonymousPrincipal,
      raw_input: {},
      ctx,
    });

    expect(res.error).toBeNull();
    expect(res.result).toEqual(comparisonOutput);
    expect(policy.evaluate).toHaveBeenCalledTimes(1);
    expect(handler).toHaveBeenCalledWith({}, ctx);
    expect(audit.publishToolExecution).toHaveBeenCalledWith(
      expect.objectContaining({
        tool_name: 'registry.get_governance_transparency_comparison',
        tool_version: '1.0.0',
      }),
    );
  });

  it('rejects non-object inputs before policy/connector/audit', async () => {
    for (const raw_input of [null, 'x', [], 1]) {
      const { useCase, policy, connector, audit } = makeExecuteUseCase();
      await expect(
        useCase.execute({
          tool_name: 'registry.get_governance_transparency_comparison',
          principal: anonymousPrincipal,
          raw_input,
          ctx,
        }),
      ).rejects.toMatchObject({ code: ErrorCode.ValidationError });
      expect(policy.evaluate).not.toHaveBeenCalled();
      expect(audit.publishToolExecution).not.toHaveBeenCalled();
      expect(connector.getGovernanceTransparencyComparison).not.toHaveBeenCalled();
    }
  });
});
