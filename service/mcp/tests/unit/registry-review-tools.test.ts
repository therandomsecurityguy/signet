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
  RegistryListPendingReviewsInputSchema,
  RegistryListPendingReviewsOutputSchema,
} from '../../src/contracts/tools/registry-list-pending-reviews.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-review-tools-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const pendingItem = {
  publication_urn: 'urn:sg:skill-version:skill:demo@v1',
  entity_type: 'SKILL_VERSION' as const,
  logical_key: 'skill:demo',
  lifecycle_status: 'published',
  review_status: 'pending',
  policy_version: 'policy/v1',
};

const listOutput = { pending: [pendingItem] };

describe('pending review tool schemas', () => {
  it('validates empty input and parses pending review outputs', () => {
    expect(RegistryListPendingReviewsInputSchema.safeParse({}).success).toBe(true);
    for (const payload of [null, [], 'x', 1]) {
      expect(RegistryListPendingReviewsInputSchema.safeParse(payload).success).toBe(false);
    }

    expect(RegistryListPendingReviewsOutputSchema.safeParse({ pending: [] }).success).toBe(
      true,
    );
    expect(RegistryListPendingReviewsOutputSchema.safeParse(listOutput).success).toBe(true);
    expect(
      RegistryListPendingReviewsOutputSchema.safeParse({
        pending: [
          {
            publication_urn: 'urn:sg:agent-version:agent:demo@v2',
            entity_type: 'AGENT_VERSION',
            logical_key: 'agent:demo',
            lifecycle_status: 'validated',
            review_status: 'pending',
          },
        ],
      }).success,
    ).toBe(true);

    for (const payload of [
      null,
      {},
      { pending: null },
      { pending: [{}] },
      { pending: [{ ...pendingItem, entity_type: 'SKILL' }] },
      { pending: [{ ...pendingItem, publication_urn: 1 }] },
      { pending: [{ ...pendingItem, lifecycle_status: undefined }] },
      { pending: [{ ...pendingItem, policy_version: 1 }] },
    ]) {
      expect(RegistryListPendingReviewsOutputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('emits JSON Schema for the tool contract', () => {
    expect(z.toJSONSchema(RegistryListPendingReviewsInputSchema)).toBeTypeOf('object');
    expect(z.toJSONSchema(RegistryListPendingReviewsOutputSchema)).toBeTypeOf('object');
  });
});

describe('pending review tool registry metadata', () => {
  it('registers one READ_ONLY version 1.0.0 tool between published ontology impact and attention', () => {
    const registry = ToolRegistry.buildDefault();
    const names = registry.list().map((entry) => entry.name);
    const latestPublishedImpact = names.indexOf(
      'registry.get_latest_published_ontology_impact',
    );
    expect(latestPublishedImpact).toBe(
      names.indexOf('registry.get_published_ontology_impact') + 1,
    );
    expect(names.indexOf('registry.list_pending_reviews')).toBe(latestPublishedImpact + 1);
    expect(names.indexOf('registry.get_attention')).toBe(latestPublishedImpact + 2);
    const tool = registry.get('registry.list_pending_reviews');
    expect(tool?.version).toBe('1.0.0');
    expect(tool?.risk_tier).toBe('READ_ONLY');
    const description = tool?.description.toLowerCase() ?? '';
    expect(description).toContain('read-only');
    expect(description).toContain('never decides reviews');
    expect(description).toContain('writes');
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector pending review reads', () => {
  it('returns the pending queue unchanged', async () => {
    const listPendingReviews = vi.fn(async () => listOutput);
    const connector = makeConnector({ listPendingReviews });
    await expect(connector.listPendingReviews({}, ctx)).resolves.toEqual(listOutput);
    expect(listPendingReviews).toHaveBeenCalledWith();
  });
});

describe('InMemoryRegistryConnector pending review reads', () => {
  it('handles an empty graph and lists pending versions sorted by publication urn', async () => {
    const graph = new InMemoryGraphStore();
    const connector = new InMemoryRegistryConnector(
      { graph, cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    await expect(connector.listPendingReviews({}, ctx)).resolves.toEqual({ pending: [] });

    await graph.upsertNode({
      urn: 'urn:sg:skill-version:skill:alpha@v1',
      entity_type: 'SKILL_VERSION',
      properties: {
        skill_key: 'skill:alpha',
        lifecycle_status: 'validated',
      },
    });
    await graph.upsertNode({
      urn: 'urn:sg:skill-version:skill:approved@v1',
      entity_type: 'SKILL_VERSION',
      properties: {
        skill_key: 'skill:approved',
        lifecycle_status: 'published',
        review_status: 'approved',
      },
    });
    await graph.upsertNode({
      urn: 'urn:sg:skill-version:skill:draft@v1',
      entity_type: 'SKILL_VERSION',
      properties: {
        skill_key: 'skill:draft',
        lifecycle_status: 'draft',
      },
    });
    await graph.upsertNode({
      urn: 'urn:sg:agent-version:agent:zeta@v1',
      entity_type: 'AGENT_VERSION',
      properties: {
        agent_key: 'agent:zeta',
        lifecycle_status: 'published',
        review_status: 'pending',
        policy_version: 'policy/v1',
      },
    });

    const listed = RegistryListPendingReviewsOutputSchema.parse(
      await connector.listPendingReviews({}, ctx),
    );
    expect(listed.pending).toEqual([
      {
        publication_urn: 'urn:sg:agent-version:agent:zeta@v1',
        entity_type: 'AGENT_VERSION',
        logical_key: 'agent:zeta',
        lifecycle_status: 'published',
        review_status: 'pending',
        policy_version: 'policy/v1',
      },
      {
        publication_urn: 'urn:sg:skill-version:skill:alpha@v1',
        entity_type: 'SKILL_VERSION',
        logical_key: 'skill:alpha',
        lifecycle_status: 'validated',
        review_status: 'pending',
      },
    ]);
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

describe('ExecuteToolUseCase pending review dispatch', () => {
  it('dispatches registry.list_pending_reviews and audits', async () => {
    const handler = vi.fn(async () => listOutput);
    const { useCase, policy, audit } = makeExecuteUseCase({
      connector: { listPendingReviews: handler },
    });
    const res = await useCase.execute({
      tool_name: 'registry.list_pending_reviews',
      principal: anonymousPrincipal,
      raw_input: {},
      ctx,
    });
    expect(res.error).toBeNull();
    expect(res.result).toEqual(listOutput);
    expect(policy.evaluate).toHaveBeenCalledTimes(1);
    expect(handler).toHaveBeenCalledWith({}, ctx);
    expect(audit.publishToolExecution).toHaveBeenCalledWith(
      expect.objectContaining({
        tool_name: 'registry.list_pending_reviews',
        tool_version: '1.0.0',
      }),
    );
  });

  it('rejects non-object input before policy, connector, or audit', async () => {
    for (const raw_input of [null, [], 'x'] as const) {
      const { useCase, policy, connector, audit } = makeExecuteUseCase();
      await expect(
        useCase.execute({
          tool_name: 'registry.list_pending_reviews',
          principal: anonymousPrincipal,
          raw_input,
          ctx,
        }),
      ).rejects.toMatchObject({ code: ErrorCode.ValidationError });
      expect(policy.evaluate).not.toHaveBeenCalled();
      expect(audit.publishToolExecution).not.toHaveBeenCalled();
      expect(connector.listPendingReviews).not.toHaveBeenCalled();
    }
  });
});
