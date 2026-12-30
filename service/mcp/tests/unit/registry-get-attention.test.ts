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
  RegistryGetAttentionInputSchema,
  RegistryGetAttentionOutputSchema,
} from '../../src/contracts/tools/registry-get-attention.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-attention-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const attentionOutput = {
  evaluated_at: '2026-12-18T00:00:00.000Z',
  items: [
    {
      item_id: 'transparency:disagreement:d-1',
      category: 'transparency' as const,
      severity: 'critical' as const,
      reason: 'disagreement_conflicting_checkpoint',
      subject: 'log-1',
      title: 'Witness disagreement on log-1: conflicting checkpoint',
      detail: 'two witnesses reported different roots',
      href: '/v1/transparency-logs/log-1/timeline',
      occurred_at: '2026-12-17T00:00:00.000Z',
    },
    {
      item_id: 'ontology:current_undeclared:skill_area',
      category: 'ontology' as const,
      severity: 'warning' as const,
      reason: 'ontology_current_undeclared',
      subject: 'skill_area',
      title: 'Operator-current skill-area ontology undeclared',
      detail: 'Operator-current skill_area ontology is undeclared; reads fail closed.',
      href: '/v1/ontology-current',
    },
  ],
  categories: [
    {
      category: 'ontology' as const,
      status: 'ok' as const,
      critical: 0,
      warning: 1,
      info: 0,
      total: 1,
    },
    {
      category: 'transparency' as const,
      status: 'unavailable' as const,
      critical: 0,
      warning: 0,
      info: 0,
      total: 0,
      error: 'transparency store offline',
    },
  ],
  totals: {
    critical: 1,
    warning: 1,
    info: 0,
    total: 2,
    unavailable_categories: 1,
  },
};

describe('registry.get_attention input/output schemas', () => {
  it('accepts valid filters including bounds and all categories/severities', () => {
    expect(RegistryGetAttentionInputSchema.safeParse({}).success).toBe(true);
    for (const category of [
      'trust_roots',
      'recertification',
      'ontology',
      'reviews',
      'advisories',
      'transparency',
    ]) {
      expect(RegistryGetAttentionInputSchema.safeParse({ category }).success, category).toBe(true);
    }
    for (const severity of ['critical', 'warning', 'info']) {
      expect(RegistryGetAttentionInputSchema.safeParse({ severity }).success, severity).toBe(true);
    }
    expect(
      RegistryGetAttentionInputSchema.safeParse({
        category: 'ontology',
        severity: 'warning',
        expiring_within_days: 1,
      }).success,
    ).toBe(true);
    expect(
      RegistryGetAttentionInputSchema.safeParse({
        category: 'trust_roots',
        severity: 'critical',
        expiring_within_days: 365,
      }).success,
    ).toBe(true);
  });

  it('rejects invalid categories, severities, and expiry windows', () => {
    const invalid = [
      { category: 'bogus' },
      { category: 1 },
      { category: null },
      { severity: 'urgent' },
      { severity: true },
      { severity: null },
      { expiring_within_days: 0 },
      { expiring_within_days: 366 },
      { expiring_within_days: 1.5 },
      { expiring_within_days: '7' },
      { expiring_within_days: null },
      { expiring_within_days: Number.NaN },
    ];
    for (const payload of invalid) {
      expect(
        RegistryGetAttentionInputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(false);
    }
    for (const payload of [null, 'x', [], 1]) {
      expect(RegistryGetAttentionInputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('parses a fixture matching the attention inbox output shape', () => {
    expect(RegistryGetAttentionOutputSchema.safeParse(attentionOutput).success).toBe(true);
    const withoutOccurredAt = {
      ...attentionOutput,
      items: attentionOutput.items.map(({ occurred_at: _occurredAt, ...item }) => item),
    };
    expect(RegistryGetAttentionOutputSchema.safeParse(withoutOccurredAt).success).toBe(true);
  });

  it('rejects negative/non-integer counts and unknown enum values in output', () => {
    expect(
      RegistryGetAttentionOutputSchema.safeParse({
        ...attentionOutput,
        totals: { ...attentionOutput.totals, total: -1 },
      }).success,
    ).toBe(false);
    expect(
      RegistryGetAttentionOutputSchema.safeParse({
        ...attentionOutput,
        categories: [{ ...attentionOutput.categories[0], warning: 1.5 }],
      }).success,
    ).toBe(false);
    expect(
      RegistryGetAttentionOutputSchema.safeParse({
        ...attentionOutput,
        items: [{ ...attentionOutput.items[0], severity: 'urgent' }],
      }).success,
    ).toBe(false);
  });

  it('emits JSON Schema for input and output (MCP Inspector portability surface)', () => {
    const inputJson = z.toJSONSchema(RegistryGetAttentionInputSchema);
    expect(inputJson).toBeTypeOf('object');
    expect(inputJson.type).toBe('object');
    expect(inputJson.properties?.category).toBeDefined();
    expect(inputJson.properties?.severity).toBeDefined();
    expect(inputJson.properties?.expiring_within_days).toMatchObject({
      type: 'integer',
      minimum: 1,
      maximum: 365,
    });
    const outputJson = z.toJSONSchema(RegistryGetAttentionOutputSchema);
    expect(outputJson).toBeTypeOf('object');
    expect(outputJson.type).toBe('object');
    expect(outputJson.properties?.evaluated_at).toBeDefined();
    expect(outputJson.properties?.items).toBeDefined();
    expect(outputJson.properties?.categories).toBeDefined();
    expect(outputJson.properties?.totals).toBeDefined();
  });
});

describe('registry.get_attention tool registry metadata', () => {
  it('registers READ_ONLY version 1.0.0 with fail-soft advisory description', () => {
    const registry = ToolRegistry.buildDefault();
    const tool = registry.get('registry.get_attention');
    expect(tool).toBeDefined();
    expect(tool?.version).toBe('1.0.0');
    expect(tool?.risk_tier).toBe('READ_ONLY');
    const description = tool?.description.toLowerCase() ?? '';
    expect(description).toContain('read-only');
    expect(description).toContain('fail-soft');
    expect(description).toContain('no writes');
    for (const surface of [
      'trust-root',
      'recertification',
      'ontology',
      'reviews',
      'advisories',
      'transparency',
    ]) {
      expect(description).toContain(surface);
    }
  });

  it('is ordered after ontology tools and before the TUF tools and registry.search', () => {
    const names = ToolRegistry.buildDefault().list().map((tool) => tool.name);
    const index = names.indexOf('registry.get_attention');
    expect(index).toBeGreaterThan(names.indexOf('registry.get_published_ontology_impact'));
    expect(index).toBeLessThan(names.indexOf('registry.get_tuf_status'));
    expect(index).toBeLessThan(names.indexOf('registry.search'));
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector attention inbox', () => {
  it('runs the shared aggregation with category/severity filters', async () => {
    const listOntologyCurrentDeclarations = vi.fn(async () => ({
      ontology_current: [
        {
          ontology_kind: 'registry_shape',
          status: 'undeclared',
          current_declaration: null,
          current_ontology: null,
          history: [],
        },
        {
          ontology_kind: 'skill_area',
          status: 'undeclared',
          current_declaration: null,
          current_ontology: null,
          history: [],
        },
      ],
    }));
    const getOntologyRecertificationImpact = vi.fn();
    const connector = makeConnector({
      listOntologyCurrentDeclarations,
      getOntologyRecertificationImpact,
    });

    const out = await connector.getAttention({ category: 'ontology', severity: 'warning' }, ctx);

    expect(listOntologyCurrentDeclarations).toHaveBeenCalledTimes(1);
    expect(getOntologyRecertificationImpact).not.toHaveBeenCalled();
    expect(out.categories).toEqual([
      { category: 'ontology', status: 'ok', critical: 0, warning: 1, info: 0, total: 1 },
    ]);
    expect(out.items).toHaveLength(1);
    expect(out.items[0]).toMatchObject({
      item_id: 'ontology:current_undeclared:skill_area',
      category: 'ontology',
      severity: 'warning',
    });
    expect(out.totals).toMatchObject({ total: 1, warning: 1, unavailable_categories: 0 });
    expect(typeof out.evaluated_at).toBe('string');
  });

  it('forwards the trust-root expiring window filter', async () => {
    const getTrustRootPosture = vi.fn(async () => ({ attention: [] }));
    const connector = makeConnector({ getTrustRootPosture });

    const out = await connector.getAttention(
      { category: 'trust_roots', expiring_within_days: 7 },
      ctx,
    );
    expect(getTrustRootPosture).toHaveBeenCalledWith({ expiring_within_days: 7 });
    expect(out.categories).toEqual([
      { category: 'trust_roots', status: 'ok', critical: 0, warning: 0, info: 0, total: 0 },
    ]);

    await connector.getAttention({ category: 'trust_roots' }, ctx);
    expect(getTrustRootPosture).toHaveBeenLastCalledWith(undefined);
  });

  it('degrades a failing category to unavailable instead of failing the whole call', async () => {
    const connector = makeConnector({
      getTrustRootPosture: vi.fn(async () => ({ attention: [] })),
      getRecertificationQueue: vi.fn(async () => ({ items: [] })),
      listUsageFeedbackAttention: vi.fn(async () => []),
      listOntologyCurrentDeclarations: vi.fn(async () => ({
        ontology_current: [
          {
            ontology_kind: 'registry_shape',
            status: 'undeclared',
            current_declaration: null,
            current_ontology: null,
            history: [],
          },
          {
            ontology_kind: 'skill_area',
            status: 'undeclared',
            current_declaration: null,
            current_ontology: null,
            history: [],
          },
        ],
      })),
      listPendingReviews: vi.fn(async () => {
        throw new Error('review store offline');
      }),
      listAdvisories: vi.fn(async () => ({ advisories: [] })),
      listTransparencyLogs: vi.fn(async () => ({ transparency_logs: [] })),
    });

    const out = await connector.getAttention({}, ctx);

    expect(out.categories.find((entry) => entry.category === 'reviews')).toMatchObject({
      category: 'reviews',
      status: 'unavailable',
      total: 0,
      error: 'review store offline',
    });
    expect(out.totals.unavailable_categories).toBe(1);
    expect(out.categories.filter((entry) => entry.status === 'ok')).toHaveLength(5);
    expect(out.categories.find((entry) => entry.category === 'ontology')).toMatchObject({
      status: 'ok',
    });
  });
});

function makeExecuteUseCase(overrides: {
  policy?: PolicyService;
  connector?: Partial<RegistryConnector>;
  audit?: AuditPublisher;
}) {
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
  const audit =
    overrides.audit ??
    ({
      publishToolExecution: vi.fn(),
      publishAuthEvent: vi.fn(),
    } satisfies AuditPublisher);
  const policy =
    overrides.policy ??
    ({
      evaluate: vi.fn(async () => ({
        effect: 'allow' as const,
        reason: 'ok',
        limits_applied: { max_rows: 50, timeout_ms: 15_000, max_output_bytes: 65_536 },
      })),
    } satisfies PolicyService);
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
  return { useCase, connector, audit, policy };
}

describe('ExecuteToolUseCase attention dispatch', () => {
  it('dispatches registry.get_attention to the connector and audits', async () => {
    const handler = vi.fn(async () => attentionOutput);
    const { useCase, audit } = makeExecuteUseCase({
      connector: { getAttention: handler },
    });
    const raw_input = { category: 'ontology', severity: 'warning', expiring_within_days: 7 };

    const res = await useCase.execute({
      tool_name: 'registry.get_attention',
      principal: anonymousPrincipal,
      raw_input,
      ctx,
    });

    expect(res.error).toBeNull();
    expect(res.result).toEqual(attentionOutput);
    expect(handler).toHaveBeenCalledTimes(1);
    expect(handler).toHaveBeenCalledWith(raw_input, ctx);
    expect(audit.publishToolExecution).toHaveBeenCalledTimes(1);
    expect(audit.publishToolExecution).toHaveBeenCalledWith(
      expect.objectContaining({ tool_name: 'registry.get_attention', tool_version: '1.0.0' }),
    );
  });

  it('rejects invalid filters with VALIDATION_ERROR before policy/connector/audit', async () => {
    for (const raw_input of [
      { category: 'bogus' },
      { severity: 'urgent' },
      { expiring_within_days: 0 },
      { expiring_within_days: 366 },
      { expiring_within_days: 1.5 },
      { expiring_within_days: '7' },
    ]) {
      const { useCase, connector, policy, audit } = makeExecuteUseCase({});
      await expect(
        useCase.execute({
          tool_name: 'registry.get_attention',
          principal: anonymousPrincipal,
          raw_input,
          ctx,
        }),
      ).rejects.toMatchObject({ code: ErrorCode.ValidationError });
      expect(policy.evaluate).not.toHaveBeenCalled();
      expect(audit.publishToolExecution).not.toHaveBeenCalled();
      expect(connector.getAttention).not.toHaveBeenCalled();
    }
  });

  it('maps unexpected connector errors to a safe internal error and audits failure', async () => {
    const { useCase, audit } = makeExecuteUseCase({
      connector: {
        getAttention: vi.fn(async () => {
          throw new Error('unexpected aggregation failure');
        }),
      },
    });

    const res = await useCase.execute({
      tool_name: 'registry.get_attention',
      principal: anonymousPrincipal,
      raw_input: {},
      ctx,
    });

    expect(res.result).toBeNull();
    expect(res.error).toEqual({
      code: ErrorCode.InternalError,
      message: 'Internal error.',
    });
    expect(audit.publishToolExecution).toHaveBeenCalledWith(
      expect.objectContaining({
        tool_name: 'registry.get_attention',
        error_code: ErrorCode.InternalError,
      }),
    );
  });
});
