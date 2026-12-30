import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import type { ArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import { revalidationJobUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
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
  RegistryGetRecertificationQueueInputSchema,
  RegistryGetRecertificationQueueOutputSchema,
} from '../../src/contracts/tools/registry-get-recertification-queue.js';
import {
  RegistryListRevalidationJobsInputSchema,
  RegistryListRevalidationJobsOutputSchema,
} from '../../src/contracts/tools/registry-list-revalidation-jobs.js';
import {
  RegistryGetRevalidationJobInputSchema,
  RegistryGetRevalidationJobOutputSchema,
} from '../../src/contracts/tools/registry-get-revalidation-job.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-revalidation-tools-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const queueOutput = {
  items: [
    {
      publication_urn: 'urn:sg:skill-version:skill:aged@v1',
      entity_type: 'SKILL_VERSION' as const,
      logical_key: 'skill:aged',
      version: 1,
      lifecycle_status: 'published',
      freshness: {
        freshness: 'stale' as const,
        last_verified_at: '2025-01-01T00:00:00.000Z',
        verification_basis: 'published_at' as const,
        age_days: 300,
        certification_expires_at: null,
        certification_expired: false,
        expires_in_days: null,
        reasons: ['aged'],
      },
      last_revalidated_at: null,
      revalidation_status: null,
      recertification_state: 'due' as const,
      reasons: ['aged'],
      usage_loads: 3,
      last_loaded_at: '2026-12-01T00:00:00.000Z',
      usage_feedback_posture: 'review_recommended' as const,
      distinct_adverse_reporters_30d: 3,
      last_adverse_at: '2026-12-10T00:00:00.000Z',
    },
  ],
  total: 1,
  due_count: 1,
  approaching_count: 0,
};

const jobSummary = {
  urn: revalidationJobUrn('job-1'),
  properties: {
    job_id: 'job-1',
    author: 'operator',
    status: 'completed',
    scope: 'due',
    entity_type: 'all',
    limit: 25,
    candidate_count: 1,
    passed_count: 1,
    failed_count: 0,
    skipped_count: 0,
    results_sha256: 'a'.repeat(64),
    created_at: '2026-12-19T00:00:00.000Z',
    executed_at: '2026-12-19T00:01:00.000Z',
  },
};

describe('revalidation tool schemas', () => {
  it('validates recertification queue query inputs', () => {
    for (const payload of [
      {},
      { state: 'due' },
      { state: 'approaching', entity_type: 'agent', limit: 200, offset: 0 },
      { state: 'all', entity_type: 'skill', limit: 1, offset: 10 },
    ]) {
      expect(RegistryGetRecertificationQueueInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      { state: 'bogus' },
      { entity_type: 'bogus' },
      { limit: 0 },
      { limit: 201 },
      { limit: 1.5 },
      { limit: '10' },
      { offset: -1 },
      { offset: 1.5 },
      { offset: '0' },
      null,
      [],
    ]) {
      expect(RegistryGetRecertificationQueueInputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('validates revalidation job inputs', () => {
    expect(RegistryListRevalidationJobsInputSchema.safeParse({}).success).toBe(true);
    for (const payload of [null, 'x', [], 1]) {
      expect(RegistryListRevalidationJobsInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const job_id of ['job-1', 'x'.repeat(200)]) {
      expect(RegistryGetRevalidationJobInputSchema.safeParse({ job_id }).success).toBe(true);
    }
    for (const payload of [
      {},
      { job_id: '' },
      { job_id: 'x'.repeat(201) },
      { job_id: 1 },
      null,
      [],
    ]) {
      expect(RegistryGetRevalidationJobInputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('parses queue/list/get outputs and rejects malformed outputs', () => {
    expect(RegistryGetRecertificationQueueOutputSchema.safeParse(queueOutput).success).toBe(true);
    expect(
      RegistryGetRecertificationQueueOutputSchema.safeParse({
        ...queueOutput,
        items: [
          {
            ...queueOutput.items[0],
            usage_feedback_posture: undefined,
            distinct_adverse_reporters_30d: undefined,
            last_adverse_at: undefined,
          },
        ],
      }).success,
    ).toBe(true);
    expect(RegistryListRevalidationJobsOutputSchema.safeParse({ jobs: [jobSummary] }).success).toBe(
      true,
    );
    expect(
      RegistryGetRevalidationJobOutputSchema.safeParse({ revalidation_job: jobSummary }).success,
    ).toBe(true);

    expect(
      RegistryGetRecertificationQueueOutputSchema.safeParse({ ...queueOutput, total: -1 }).success,
    ).toBe(false);
    expect(
      RegistryGetRecertificationQueueOutputSchema.safeParse({
        ...queueOutput,
        items: [{ ...queueOutput.items[0], usage_feedback_posture: 'bogus' }],
      }).success,
    ).toBe(false);
    expect(
      RegistryGetRecertificationQueueOutputSchema.safeParse({
        ...queueOutput,
        items: [{ ...queueOutput.items[0], freshness: { freshness: 'fresh' } }],
      }).success,
    ).toBe(false);
    expect(RegistryListRevalidationJobsOutputSchema.safeParse({ jobs: [{}] }).success).toBe(false);
    expect(
      RegistryGetRevalidationJobOutputSchema.safeParse({ revalidation_job: { urn: 'u' } }).success,
    ).toBe(false);
  });

  it('emits JSON Schema for each tool contract', () => {
    const schemas = [
      [RegistryGetRecertificationQueueInputSchema, RegistryGetRecertificationQueueOutputSchema],
      [RegistryListRevalidationJobsInputSchema, RegistryListRevalidationJobsOutputSchema],
      [RegistryGetRevalidationJobInputSchema, RegistryGetRevalidationJobOutputSchema],
    ] as const;
    for (const [input, output] of schemas) {
      expect(z.toJSONSchema(input)).toBeTypeOf('object');
      expect(z.toJSONSchema(output)).toBeTypeOf('object');
    }
  });
});

describe('revalidation tool registry metadata', () => {
  it('registers three READ_ONLY version 1.0.0 tools between transparency logs and TUF tools', () => {
    const registry = ToolRegistry.buildDefault();
    const expected = [
      'registry.get_recertification_queue',
      'registry.list_revalidation_jobs',
      'registry.get_revalidation_job',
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
    expect(registry.get('registry.get_revalidation_job')?.description).toContain(
      'REVALIDATION_JOB_NOT_FOUND',
    );
    const names = registry.list().map((entry) => entry.name);
    const start = names.indexOf('registry.get_recertification_queue');
    expect(start).toBe(names.indexOf('registry.get_transparency_log_timeline') + 1);
    expect(expected.map((name) => names.indexOf(name))).toEqual([start, start + 1, start + 2]);
    expect(names.indexOf('registry.get_tuf_status')).toBe(start + 3);
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector revalidation reads', () => {
  it('forwards recertification queue filters only when supplied', async () => {
    const getRecertificationQueue = vi.fn(async () => queueOutput);
    const connector = makeConnector({ getRecertificationQueue });

    await expect(
      connector.getRecertificationQueue(
        { state: 'due', entity_type: 'agent', limit: 10, offset: 2 },
        ctx,
      ),
    ).resolves.toEqual(queueOutput);
    expect(getRecertificationQueue).toHaveBeenLastCalledWith({
      state: 'due',
      entity_type: 'agent',
      limit: 10,
      offset: 2,
    });

    await connector.getRecertificationQueue({}, ctx);
    expect(getRecertificationQueue).toHaveBeenLastCalledWith({});
  });

  it('lists revalidation jobs and wraps one job unchanged', async () => {
    const listRevalidationJobs = vi.fn(async () => ({ jobs: [jobSummary] }));
    const getRevalidationJob = vi.fn(async () => jobSummary);
    const connector = makeConnector({ listRevalidationJobs, getRevalidationJob });

    await expect(connector.listRevalidationJobs({}, ctx)).resolves.toEqual({
      jobs: [jobSummary],
    });
    await expect(
      connector.getRevalidationJob({ job_id: 'job-1' }, ctx),
    ).resolves.toEqual({ revalidation_job: jobSummary });
  });

  it('maps a missing revalidation job to REVALIDATION_JOB_NOT_FOUND', async () => {
    const connector = makeConnector({ getRevalidationJob: vi.fn(async () => null) });
    await expect(
      connector.getRevalidationJob({ job_id: 'missing' }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.RevalidationJobNotFound,
      httpStatus: 404,
      safeMessage: 'Revalidation job not found.',
    });
  });
});

describe('InMemoryRegistryConnector revalidation reads', () => {
  it('returns empty fresh collections and round-trips a seeded job', async () => {
    const graph = new InMemoryGraphStore();
    const connector = new InMemoryRegistryConnector(
      { graph, cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );

    expect(RegistryGetRecertificationQueueOutputSchema.parse(
      await connector.getRecertificationQueue({}, ctx),
    )).toEqual({ items: [], total: 0, due_count: 0, approaching_count: 0 });
    await expect(connector.listRevalidationJobs({}, ctx)).resolves.toEqual({ jobs: [] });
    await expect(
      connector.getRevalidationJob({ job_id: 'missing' }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.RevalidationJobNotFound });

    await graph.upsertNode({
      urn: revalidationJobUrn('job-1'),
      entity_type: 'REVALIDATION_JOB',
      properties: jobSummary.properties,
    });
    const listed = RegistryListRevalidationJobsOutputSchema.parse(
      await connector.listRevalidationJobs({}, ctx),
    );
    expect(listed).toEqual({ jobs: [jobSummary] });
    const got = RegistryGetRevalidationJobOutputSchema.parse(
      await connector.getRevalidationJob({ job_id: 'job-1' }, ctx),
    );
    expect(got).toEqual({ revalidation_job: jobSummary });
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

describe('ExecuteToolUseCase revalidation dispatch', () => {
  const cases: Array<{
    tool_name: string;
    connector_key: keyof RegistryConnector;
    raw_input: Record<string, unknown>;
    result: unknown;
  }> = [
    {
      tool_name: 'registry.get_recertification_queue',
      connector_key: 'getRecertificationQueue',
      raw_input: { state: 'due', limit: 10 },
      result: queueOutput,
    },
    {
      tool_name: 'registry.list_revalidation_jobs',
      connector_key: 'listRevalidationJobs',
      raw_input: {},
      result: { jobs: [jobSummary] },
    },
    {
      tool_name: 'registry.get_revalidation_job',
      connector_key: 'getRevalidationJob',
      raw_input: { job_id: 'job-1' },
      result: { revalidation_job: jobSummary },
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

  it('rejects invalid revalidation inputs before policy/connector/audit', async () => {
    for (const [tool_name, raw_input] of [
      ['registry.get_recertification_queue', { limit: 201 }],
      ['registry.list_revalidation_jobs', null],
      ['registry.get_revalidation_job', { job_id: '' }],
    ] as const) {
      const { useCase, policy, connector, audit } = makeExecuteUseCase();
      await expect(
        useCase.execute({ tool_name, principal: anonymousPrincipal, raw_input, ctx }),
      ).rejects.toMatchObject({ code: ErrorCode.ValidationError });
      expect(policy.evaluate).not.toHaveBeenCalled();
      expect(audit.publishToolExecution).not.toHaveBeenCalled();
      expect(connector.getRecertificationQueue).not.toHaveBeenCalled();
      expect(connector.listRevalidationJobs).not.toHaveBeenCalled();
      expect(connector.getRevalidationJob).not.toHaveBeenCalled();
    }
  });
});
