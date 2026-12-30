import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { DefaultRegistryService } from '../../../registry/application/services/default-registry-service.js';
import {
  sha256Hex,
  type ArtifactRecord,
  type ArtifactStore,
  type GetArtifactResult,
} from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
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
  RegistryGetUsageSignalInputSchema,
  RegistryGetUsageSignalOutputSchema,
} from '../../src/contracts/tools/registry-get-usage-signal.js';
import {
  RegistryGetUsageFeedbackInputSchema,
  RegistryGetUsageFeedbackOutputSchema,
} from '../../src/contracts/tools/registry-get-usage-feedback.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-usage-tools-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const PUBLICATION_URN = 'urn:sg:skill-version:skill:demo@v1';
const ARTIFACT_SHA = 'a'.repeat(64);

const usageSignal = {
  kind: 'version' as const,
  publication_urn: PUBLICATION_URN,
  load_count: 2,
  artifact_fetch_count: 1,
  verify_count: 1,
  verify_failure_count: 0,
  last_loaded_at: '2026-12-20T00:00:00.000Z',
  last_fetched_at: null,
  last_verified_at: '2026-12-20T00:00:00.000Z',
  last_verify_failed_at: null,
  updated_at: '2026-12-20T00:00:00.000Z',
};

const usageFeedbackSummary = {
  publication_urn: PUBLICATION_URN,
  evaluated_at: '2026-12-20T00:00:00.000Z',
  window_days: 30 as const,
  advisory: true as const,
  affects_trust_ranking: false as const,
  report_count: 3,
  distinct_reporters: 3,
  invocations: 5,
  outcomes: { success: 0, partial: 0, failure: 3, blocked: 0 },
  adverse_report_count: 3,
  distinct_adverse_reporters: 3,
  last_reported_at: '2026-12-20T00:00:00.000Z',
  last_adverse_at: '2026-12-20T00:00:00.000Z',
  environments: [
    { environment: 'production' as const, report_count: 3, distinct_reporters: 3 },
  ],
  recertification: {
    posture: 'review_recommended' as const,
    reasons: ['three distinct reporters reported adverse outcomes in the last 30 days'],
  },
};

describe('usage tool schemas', () => {
  it('validates exactly one usage target and feedback inputs', () => {
    for (const payload of [
      { publication_urn: PUBLICATION_URN },
      { artifact_sha256: ARTIFACT_SHA },
      { artifact_sha256: 'A'.repeat(64) },
    ]) {
      expect(RegistryGetUsageSignalInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      {},
      { publication_urn: PUBLICATION_URN, artifact_sha256: ARTIFACT_SHA },
      { publication_urn: '' },
      { publication_urn: 'x'.repeat(501) },
      { artifact_sha256: 'abc' },
      { artifact_sha256: 'g'.repeat(64) },
      { publication_urn: 1 },
      null,
      [],
    ]) {
      expect(RegistryGetUsageSignalInputSchema.safeParse(payload).success).toBe(false);
    }

    for (const payload of [
      { publication_urn: PUBLICATION_URN },
      { publication_urn: PUBLICATION_URN, window_days: 30 },
      { publication_urn: PUBLICATION_URN, window_days: 90 },
    ]) {
      expect(RegistryGetUsageFeedbackInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      {},
      { publication_urn: '' },
      { publication_urn: 'x'.repeat(501) },
      { publication_urn: PUBLICATION_URN, window_days: 60 },
      { publication_urn: PUBLICATION_URN, window_days: 0 },
      { publication_urn: PUBLICATION_URN, window_days: '30' },
      { publication_urn: PUBLICATION_URN, window_days: true },
      null,
      [],
    ]) {
      expect(RegistryGetUsageFeedbackInputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('parses usage signal outputs and rejects malformed outputs', () => {
    expect(RegistryGetUsageSignalOutputSchema.safeParse({ usage: null }).success).toBe(true);
    expect(RegistryGetUsageSignalOutputSchema.safeParse({ usage: usageSignal }).success).toBe(true);
    expect(
      RegistryGetUsageSignalOutputSchema.safeParse({
        usage: {
          kind: 'artifact',
          artifact_sha256: ARTIFACT_SHA,
          load_count: 0,
          artifact_fetch_count: 1,
          verify_count: 0,
          verify_failure_count: 0,
          last_loaded_at: null,
          last_fetched_at: null,
          last_verified_at: null,
          last_verify_failed_at: null,
          updated_at: '2026-12-20T00:00:00.000Z',
        },
      }).success,
    ).toBe(true);

    for (const payload of [
      null,
      {},
      { usage: { ...usageSignal, kind: 'unknown' } },
      { usage: { ...usageSignal, load_count: 1.5 } },
      { usage: { ...usageSignal, verify_count: '1' } },
      { usage: { ...usageSignal, updated_at: undefined } },
      { usage: { ...usageSignal, last_fetched_at: undefined } },
    ]) {
      expect(RegistryGetUsageSignalOutputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('parses usage feedback summary outputs and rejects malformed outputs', () => {
    expect(
      RegistryGetUsageFeedbackOutputSchema.safeParse(usageFeedbackSummary).success,
    ).toBe(true);
    expect(
      RegistryGetUsageFeedbackOutputSchema.safeParse({
        ...usageFeedbackSummary,
        window_days: 90,
        outcomes: { success: 1, partial: 1, failure: 0, blocked: 0 },
        environments: [],
        recertification: { posture: 'none', reasons: [] },
      }).success,
    ).toBe(true);

    for (const payload of [
      null,
      {},
      { ...usageFeedbackSummary, window_days: 60 },
      { ...usageFeedbackSummary, advisory: false },
      { ...usageFeedbackSummary, affects_trust_ranking: true },
      { ...usageFeedbackSummary, report_count: -1 },
      { ...usageFeedbackSummary, outcomes: { ...usageFeedbackSummary.outcomes, failure: 1.5 } },
      {
        ...usageFeedbackSummary,
        environments: [{ environment: 'staging', report_count: 3, distinct_reporters: 1.5 }],
      },
      { ...usageFeedbackSummary, recertification: { posture: 'urgent', reasons: [] } },
      { ...usageFeedbackSummary, recertification: { posture: 'none' } },
    ]) {
      expect(RegistryGetUsageFeedbackOutputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('emits JSON Schema for both tool contracts', () => {
    for (const [input, output] of [
      [RegistryGetUsageSignalInputSchema, RegistryGetUsageSignalOutputSchema],
      [RegistryGetUsageFeedbackInputSchema, RegistryGetUsageFeedbackOutputSchema],
    ] as const) {
      expect(z.toJSONSchema(input)).toBeTypeOf('object');
      expect(z.toJSONSchema(output)).toBeTypeOf('object');
    }
  });
});

describe('usage tool registry metadata', () => {
  it('registers two READ_ONLY version 1.0.0 tools between de facto vocabulary and ontology current', () => {
    const registry = ToolRegistry.buildDefault();
    const names = registry.list().map((entry) => entry.name);
    const deFactoAnalysis = names.indexOf('registry.get_de_facto_terms_analysis');
    expect(names.indexOf('registry.get_usage_signal')).toBe(deFactoAnalysis + 1);
    expect(names.indexOf('registry.get_usage_feedback')).toBe(deFactoAnalysis + 2);
    expect(names.indexOf('registry.get_ontology_current')).toBe(deFactoAnalysis + 3);
    for (const name of [
      'registry.get_usage_signal',
      'registry.get_usage_feedback',
    ] as const) {
      const tool = registry.get(name);
      expect(tool?.version, name).toBe('1.0.0');
      expect(tool?.risk_tier, name).toBe('READ_ONLY');
      const description = tool?.description.toLowerCase() ?? '';
      expect(description).toContain('read-only');
      expect(description).toContain('no writes');
    }
    expect(registry.get('registry.get_usage_signal')?.description).toContain(
      'no identities',
    );
    expect(registry.get('registry.get_usage_feedback')?.description).toContain(
      'USAGE_FEEDBACK_PUBLICATION_NOT_FOUND',
    );
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector usage reads', () => {
  it('forwards exactly one usage target and wraps the result', async () => {
    const getUsageSignal = vi.fn(async () => usageSignal);
    const connector = makeConnector({ getUsageSignal });

    await expect(
      connector.getUsageSignal({ publication_urn: PUBLICATION_URN }, ctx),
    ).resolves.toEqual({ usage: usageSignal });
    expect(getUsageSignal).toHaveBeenLastCalledWith({
      publication_urn: PUBLICATION_URN,
    });
    await expect(
      connector.getUsageSignal({ artifact_sha256: ARTIFACT_SHA }, ctx),
    ).resolves.toEqual({ usage: usageSignal });
    expect(getUsageSignal).toHaveBeenLastCalledWith({ artifact_sha256: ARTIFACT_SHA });

    const empty = makeConnector({ getUsageSignal: vi.fn(async () => null) });
    await expect(
      empty.getUsageSignal({ publication_urn: PUBLICATION_URN }, ctx),
    ).resolves.toEqual({ usage: null });
  });

  it('forwards optional feedback window, returns summaries, and maps missing versions', async () => {
    const getUsageFeedbackSummary = vi.fn(async () => usageFeedbackSummary);
    const connector = makeConnector({ getUsageFeedbackSummary });

    await expect(
      connector.getUsageFeedback({ publication_urn: PUBLICATION_URN }, ctx),
    ).resolves.toEqual(usageFeedbackSummary);
    expect(getUsageFeedbackSummary).toHaveBeenLastCalledWith({
      publication_urn: PUBLICATION_URN,
    });
    await expect(
      connector.getUsageFeedback(
        { publication_urn: PUBLICATION_URN, window_days: 90 },
        ctx,
      ),
    ).resolves.toEqual(usageFeedbackSummary);
    expect(getUsageFeedbackSummary).toHaveBeenLastCalledWith({
      publication_urn: PUBLICATION_URN,
      window_days: 90,
    });

    const missing = makeConnector({
      getUsageFeedbackSummary: vi.fn(async () => null),
    });
    await expect(
      missing.getUsageFeedback({ publication_urn: 'urn:missing' }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.UsageFeedbackPublicationNotFound,
      httpStatus: 404,
      safeMessage: 'Exact publication version not found.',
    });
  });
});

function memoryCas() {
  const objects = new Map<string, Uint8Array>();
  const cas: ArtifactStore = {
    async put(input): Promise<ArtifactRecord> {
      const sha256 = sha256Hex(input.bytes);
      objects.set(sha256, input.bytes);
      return {
        sha256,
        size_bytes: input.bytes.byteLength,
        ...(input.media_type ? { media_type: input.media_type } : {}),
        ...(input.original_path ? { original_path: input.original_path } : {}),
      };
    },
    async getBySha256(sha256): Promise<GetArtifactResult | null> {
      const bytes = objects.get(sha256);
      if (!bytes) return null;
      return {
        record: { sha256, size_bytes: bytes.byteLength },
        bytes,
        computed_sha256: sha256,
        digest_verified: true,
      };
    },
  };
  return cas;
}

describe('InMemoryRegistryConnector usage reads', () => {
  it('returns null usage and maps missing feedback on a fresh graph', async () => {
    const graph = new InMemoryGraphStore();
    const connector = new InMemoryRegistryConnector(
      { graph, cas: memoryCas() },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    await expect(
      connector.getUsageSignal({ artifact_sha256: ARTIFACT_SHA }, ctx),
    ).resolves.toEqual({ usage: null });
    await expect(
      connector.getUsageFeedback({ publication_urn: PUBLICATION_URN }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.UsageFeedbackPublicationNotFound });
  });

  it('round-trips recorded usage signals and feedback summaries through the output schemas', async () => {
    const graph = new InMemoryGraphStore();
    const cas = memoryCas();
    const service = new DefaultRegistryService({ graph, cas });
    const connector = new InMemoryRegistryConnector(
      { graph, cas },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );

    await graph.upsertNode({
      urn: PUBLICATION_URN,
      entity_type: 'SKILL_VERSION',
      properties: {
        skill_key: 'skill:demo',
        version: 1,
        lifecycle_status: 'published',
        publication_status: 'published',
      },
    });
    await service.recordUsageSignal({
      signal: 'load',
      publication_urn: PUBLICATION_URN,
    });
    await service.recordUsageSignal({
      signal: 'verify',
      publication_urn: PUBLICATION_URN,
    });
    const usage = RegistryGetUsageSignalOutputSchema.parse(
      await connector.getUsageSignal({ publication_urn: PUBLICATION_URN }, ctx),
    );
    expect(usage).toMatchObject({
      usage: {
        kind: 'version',
        publication_urn: PUBLICATION_URN,
        load_count: 1,
        artifact_fetch_count: 0,
        verify_count: 1,
        verify_failure_count: 0,
      },
    });
    expect(usage.usage?.last_loaded_at).toEqual(expect.any(String));
    expect(usage.usage?.last_fetched_at).toBeNull();

    const now = new Date().toISOString();
    for (const index of [1, 2, 3]) {
      await service.recordUsageFeedback({
        actor_type: 'api_key',
        actor_ref: `${index}`.repeat(64),
        report_id: `report-${index}`,
        publication_urn: PUBLICATION_URN,
        outcome: 'failure',
        occurred_at: now,
        environment: 'production',
        failure_code: 'timeout',
      });
    }
    const summary = RegistryGetUsageFeedbackOutputSchema.parse(
      await connector.getUsageFeedback({ publication_urn: PUBLICATION_URN }, ctx),
    );
    expect(summary).toMatchObject({
      publication_urn: PUBLICATION_URN,
      window_days: 30,
      advisory: true,
      affects_trust_ranking: false,
      report_count: 3,
      distinct_reporters: 3,
      invocations: 3,
      outcomes: { success: 0, partial: 0, failure: 3, blocked: 0 },
      adverse_report_count: 3,
      distinct_adverse_reporters: 3,
      environments: [
        { environment: 'production', report_count: 3, distinct_reporters: 3 },
      ],
      recertification: { posture: 'review_recommended' },
    });
    const ninety = RegistryGetUsageFeedbackOutputSchema.parse(
      await connector.getUsageFeedback(
        { publication_urn: PUBLICATION_URN, window_days: 90 },
        ctx,
      ),
    );
    expect(ninety.window_days).toBe(90);
    expect(ninety.report_count).toBe(3);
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

describe('ExecuteToolUseCase usage dispatch', () => {
  const cases = [
    {
      tool_name: 'registry.get_usage_signal',
      connector_key: 'getUsageSignal' as const,
      raw_input: { publication_urn: PUBLICATION_URN },
      result: { usage: usageSignal },
    },
    {
      tool_name: 'registry.get_usage_feedback',
      connector_key: 'getUsageFeedback' as const,
      raw_input: { publication_urn: PUBLICATION_URN, window_days: 90 },
      result: usageFeedbackSummary,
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

  it('rejects invalid usage inputs before policy, connector, or audit', async () => {
    for (const [tool_name, raw_input] of [
      ['registry.get_usage_signal', {}],
      [
        'registry.get_usage_signal',
        { publication_urn: PUBLICATION_URN, artifact_sha256: ARTIFACT_SHA },
      ],
      ['registry.get_usage_signal', { artifact_sha256: 'short' }],
      ['registry.get_usage_feedback', {}],
      ['registry.get_usage_feedback', { publication_urn: PUBLICATION_URN, window_days: 60 }],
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
      expect(connector.getUsageSignal).not.toHaveBeenCalled();
      expect(connector.getUsageFeedback).not.toHaveBeenCalled();
    }
  });
});
