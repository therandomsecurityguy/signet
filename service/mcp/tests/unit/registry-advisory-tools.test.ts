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
  RegistryListAdvisoriesInputSchema,
  RegistryListAdvisoriesOutputSchema,
} from '../../src/contracts/tools/registry-list-advisories.js';
import {
  RegistryGetAdvisoryInputSchema,
  RegistryGetAdvisoryOutputSchema,
} from '../../src/contracts/tools/registry-get-advisory.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-advisory-tools-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const advisoryUrnValue = `urn:sg:artifact:sha256:${'c'.repeat(64)}`;
const advisoryRecord = {
  advisory_urn: advisoryUrnValue,
  advisory_sha256: 'c'.repeat(64),
  advisory_id: 'GHSA-test-0001',
  source: 'ghsa',
  severity: 'high' as const,
  summary: 'fixture advisory',
  published_at: '2026-12-19T00:00:00.000Z',
  references: ['https://example.test/advisories/GHSA-test-0001'],
  signer: 'security-team',
  key_ref: 'adv://keys/team-1',
  algorithm: 'ed25519',
  signature: 'base64:sig',
  signature_valid: true,
  mode: 'report' as const,
  ingested_at: '2026-12-20T00:00:00.000Z',
  matches: [
    {
      publication_urn: 'urn:sg:skill-version:skill:adv@v1',
      entity_type: 'SKILL_VERSION' as const,
      logical_key: 'skill:adv',
      version: 1,
      matched_by: 'identifier' as const,
      status: 'published',
      outcome: 'reported' as const,
    },
  ],
};

describe('advisory tool schemas', () => {
  it('validates list pagination and advisory ids', () => {
    for (const payload of [{}, { limit: 1 }, { limit: 100, offset: 0 }, { offset: 5 }]) {
      expect(RegistryListAdvisoriesInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      { limit: 0 },
      { limit: -1 },
      { limit: 1.5 },
      { limit: '10' },
      { offset: -1 },
      { offset: 1.5 },
      { offset: '0' },
      null,
      [],
    ]) {
      expect(RegistryListAdvisoriesInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const advisory_id of ['GHSA-test-0001', 'x'.repeat(200)]) {
      expect(RegistryGetAdvisoryInputSchema.safeParse({ advisory_id }).success).toBe(true);
    }
    for (const payload of [
      {},
      { advisory_id: '' },
      { advisory_id: 'x'.repeat(201) },
      { advisory_id: 1 },
      null,
    ]) {
      expect(RegistryGetAdvisoryInputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('parses outputs and rejects malformed outputs', () => {
    expect(RegistryListAdvisoriesOutputSchema.safeParse({ advisories: [] }).success).toBe(true);
    expect(
      RegistryListAdvisoriesOutputSchema.safeParse({ advisories: [advisoryRecord] }).success,
    ).toBe(true);
    expect(
      RegistryGetAdvisoryOutputSchema.safeParse({ advisory: advisoryRecord }).success,
    ).toBe(true);

    expect(
      RegistryGetAdvisoryOutputSchema.safeParse({
        advisory: { ...advisoryRecord, severity: 'bogus' },
      }).success,
    ).toBe(false);
    expect(
      RegistryGetAdvisoryOutputSchema.safeParse({
        advisory: { ...advisoryRecord, matches: [{ ...advisoryRecord.matches[0], outcome: 'bogus' }] },
      }).success,
    ).toBe(false);
    expect(
      RegistryListAdvisoriesOutputSchema.safeParse({ advisories: [{ advisory_id: 'only' }] }).success,
    ).toBe(false);
  });

  it('emits JSON Schema for both tool contracts', () => {
    for (const [input, output] of [
      [RegistryListAdvisoriesInputSchema, RegistryListAdvisoriesOutputSchema],
      [RegistryGetAdvisoryInputSchema, RegistryGetAdvisoryOutputSchema],
    ] as const) {
      expect(z.toJSONSchema(input)).toBeTypeOf('object');
      expect(z.toJSONSchema(output)).toBeTypeOf('object');
    }
  });
});

describe('advisory tool registry metadata', () => {
  it('registers two READ_ONLY version 1.0.0 tools after attestations and before governance package reads', () => {
    const registry = ToolRegistry.buildDefault();
    const names = registry.list().map((entry) => entry.name);
    const attestations = names.indexOf('registry.get_attestations');
    const listAdvisories = names.indexOf('registry.list_advisories');
    const getAdvisory = names.indexOf('registry.get_advisory');
    const listPolicyPackages = names.indexOf('registry.list_policy_packages');
    expect(listAdvisories).toBe(attestations + 1);
    expect(getAdvisory).toBe(listAdvisories + 1);
    expect(listPolicyPackages).toBe(getAdvisory + 1);
    for (const name of ['registry.list_advisories', 'registry.get_advisory'] as const) {
      const tool = registry.get(name);
      expect(tool?.version, name).toBe('1.0.0');
      expect(tool?.risk_tier, name).toBe('READ_ONLY');
      const description = tool?.description.toLowerCase() ?? '';
      expect(description).toContain('read-only');
      expect(description).toContain('no writes');
    }
    expect(registry.get('registry.get_advisory')?.description).toContain('ADVISORY_NOT_FOUND');
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector advisory reads', () => {
  it('forwards pagination only when supplied and returns advisories unchanged', async () => {
    const listAdvisories = vi.fn(async () => ({ advisories: [advisoryRecord] }));
    const connector = makeConnector({ listAdvisories });

    await expect(connector.listAdvisories({ limit: 10, offset: 2 }, ctx)).resolves.toEqual({
      advisories: [advisoryRecord],
    });
    expect(listAdvisories).toHaveBeenLastCalledWith({ limit: 10, offset: 2 });
    await connector.listAdvisories({}, ctx);
    expect(listAdvisories).toHaveBeenLastCalledWith({});
  });

  it('returns one advisory and maps missing advisories to ADVISORY_NOT_FOUND', async () => {
    const getAdvisory = vi.fn(async () => ({ advisory: advisoryRecord }));
    const connector = makeConnector({ getAdvisory });
    await expect(
      connector.getAdvisory({ advisory_id: advisoryRecord.advisory_id }, ctx),
    ).resolves.toEqual({ advisory: advisoryRecord });
    expect(getAdvisory).toHaveBeenCalledWith({ advisory_id: advisoryRecord.advisory_id });

    const missingConnector = makeConnector({ getAdvisory: vi.fn(async () => null) });
    await expect(
      missingConnector.getAdvisory({ advisory_id: 'missing' }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.AdvisoryNotFound,
      httpStatus: 404,
      safeMessage: 'Advisory not found.',
    });
  });
});

describe('InMemoryRegistryConnector advisory reads', () => {
  it('lists empty on a fresh graph and round-trips a seeded advisory', async () => {
    const graph = new InMemoryGraphStore();
    const connector = new InMemoryRegistryConnector(
      { graph, cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    await expect(connector.listAdvisories({}, ctx)).resolves.toEqual({ advisories: [] });
    await expect(
      connector.getAdvisory({ advisory_id: 'missing' }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.AdvisoryNotFound });

    await graph.upsertNode({
      urn: advisoryUrnValue,
      entity_type: 'ARTIFACT',
      properties: {
        governance_role: 'advisory',
        sha256: 'c'.repeat(64),
        advisory_id: advisoryRecord.advisory_id,
        advisory_source: advisoryRecord.source,
        advisory_severity: advisoryRecord.severity,
        advisory_summary: advisoryRecord.summary,
        advisory_published_at: advisoryRecord.published_at,
        advisory_references: advisoryRecord.references,
        signer: advisoryRecord.signer,
        key_ref: advisoryRecord.key_ref,
        algorithm: advisoryRecord.algorithm,
        signature: advisoryRecord.signature,
        signature_valid: true,
        ingest_mode: advisoryRecord.mode,
        ingested_at: advisoryRecord.ingested_at,
        advisory_matches: advisoryRecord.matches,
      },
    });
    const listed = RegistryListAdvisoriesOutputSchema.parse(
      await connector.listAdvisories({}, ctx),
    );
    expect(listed).toEqual({ advisories: [advisoryRecord] });
    const got = RegistryGetAdvisoryOutputSchema.parse(
      await connector.getAdvisory({ advisory_id: advisoryRecord.advisory_id }, ctx),
    );
    expect(got).toEqual({ advisory: advisoryRecord });
  });

  it('lists advisories newest-ingest-first with limit and offset slicing', async () => {
    const graph = new InMemoryGraphStore();
    const connector = new InMemoryRegistryConnector(
      { graph, cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    const seed = async (advisoryId: string, digest: string, ingestedAt: string) => {
      await graph.upsertNode({
        urn: `urn:sg:artifact:sha256:${digest.repeat(64)}`,
        entity_type: 'ARTIFACT',
        properties: {
          governance_role: 'advisory',
          sha256: digest.repeat(64),
          advisory_id: advisoryId,
          advisory_source: 'ghsa',
          advisory_severity: 'high',
          advisory_summary: `fixture ${advisoryId}`,
          advisory_references: [],
          signer: 'security-team',
          key_ref: 'adv://keys/team-1',
          algorithm: 'ed25519',
          signature: 'base64:sig',
          signature_valid: true,
          ingest_mode: 'report',
          ingested_at: ingestedAt,
          advisory_matches: [],
        },
      });
    };
    await seed('GHSA-older', 'c', '2026-12-19T00:00:00.000Z');
    await seed('GHSA-newer', 'd', '2026-12-21T00:00:00.000Z');
    await seed('GHSA-middle', 'e', '2026-12-20T00:00:00.000Z');

    const ids = async (input: { limit?: number; offset?: number }) => {
      const listed = RegistryListAdvisoriesOutputSchema.parse(
        await connector.listAdvisories(input, ctx),
      );
      return listed.advisories.map((advisory) => advisory.advisory_id);
    };
    await expect(ids({})).resolves.toEqual(['GHSA-newer', 'GHSA-middle', 'GHSA-older']);
    await expect(ids({ limit: 2 })).resolves.toEqual(['GHSA-newer', 'GHSA-middle']);
    await expect(ids({ limit: 2, offset: 1 })).resolves.toEqual([
      'GHSA-middle',
      'GHSA-older',
    ]);
    await expect(ids({ offset: 2 })).resolves.toEqual(['GHSA-older']);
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

describe('ExecuteToolUseCase advisory dispatch', () => {
  const cases = [
    {
      tool_name: 'registry.list_advisories',
      connector_key: 'listAdvisories' as const,
      raw_input: { limit: 10 },
      result: { advisories: [advisoryRecord] },
    },
    {
      tool_name: 'registry.get_advisory',
      connector_key: 'getAdvisory' as const,
      raw_input: { advisory_id: advisoryRecord.advisory_id },
      result: { advisory: advisoryRecord },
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

  it('rejects invalid advisory inputs before policy/connector/audit', async () => {
    for (const [tool_name, raw_input] of [
      ['registry.list_advisories', { limit: 0 }],
      ['registry.get_advisory', { advisory_id: '' }],
    ] as const) {
      const { useCase, policy, connector, audit } = makeExecuteUseCase();
      await expect(
        useCase.execute({ tool_name, principal: anonymousPrincipal, raw_input, ctx }),
      ).rejects.toMatchObject({ code: ErrorCode.ValidationError });
      expect(policy.evaluate).not.toHaveBeenCalled();
      expect(audit.publishToolExecution).not.toHaveBeenCalled();
      expect(connector.listAdvisories).not.toHaveBeenCalled();
      expect(connector.getAdvisory).not.toHaveBeenCalled();
    }
  });
});
