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
import { deFactoTermUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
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
  RegistryListDeFactoTermsInputSchema,
  RegistryListDeFactoTermsOutputSchema,
} from '../../src/contracts/tools/registry-list-de-facto-terms.js';
import {
  RegistryGetDeFactoTermsAnalysisInputSchema,
  RegistryGetDeFactoTermsAnalysisOutputSchema,
} from '../../src/contracts/tools/registry-get-de-facto-terms-analysis.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-de-facto-tools-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const termDetails = {
  urn: deFactoTermUrn('teleportation'),
  term: 'teleportation',
  status: 'candidate' as const,
  first_seen_at: '2026-12-19T00:00:00.000Z',
  last_seen_at: '2026-12-20T00:00:00.000Z',
  seen_count: 2,
  example_publication_urns: ['urn:sg:skill-version:skill:demo@v1'],
};

const analysisOutput = {
  totals: {
    versions_analyzed: 2,
    versions_with_claims: 2,
    versions_without_ontology: 0,
    claims_total: 3,
    distinct_claims: 2,
    bound_claims: 1,
    unbound_claims: 2,
  },
  candidates: [
    {
      term: 'teleportation',
      occurrences: 2,
      bound_in: [],
      unbound_in: ['skill-area/v1'],
      example_version_urns: ['urn:sg:skill-version:skill:demo@v1'],
    },
    {
      term: 'data-processing',
      occurrences: 1,
      bound_in: ['skill-area/v1'],
      unbound_in: [],
      example_version_urns: ['urn:sg:skill-version:skill:demo@v1'],
    },
  ],
  ontology_versions: [
    {
      ontology_version: 'skill-area/v1',
      versions_analyzed: 2,
      claims_total: 3,
      distinct_claims: 2,
      unbound_claims: 2,
      unbound_terms: ['teleportation'],
    },
  ],
};

describe('de facto vocabulary tool schemas', () => {
  it('validates list and analysis inputs', () => {
    for (const payload of [
      {},
      { status: 'candidate' },
      { status: 'promoted' },
      { status: 'rejected' },
    ]) {
      expect(RegistryListDeFactoTermsInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      { status: 'unknown' },
      { status: '' },
      { status: 1 },
      null,
      [],
    ]) {
      expect(RegistryListDeFactoTermsInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      {},
      { ontology_version: 'skill-area/v1' },
      { ontology_version: 'x'.repeat(200) },
      {
        origin: 'runtime_observation',
        since: '2026-01-01T00:00:00.000Z',
        until: '2026-12-31T00:00:00.000Z',
        window_days: 30,
      },
    ]) {
      expect(RegistryGetDeFactoTermsAnalysisInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      { ontology_version: '' },
      { ontology_version: 'x'.repeat(201) },
      { ontology_version: 1 },
      { origin: 'bogus' },
      { since: '' },
      { until: 'x'.repeat(101) },
      { window_days: 0 },
      { window_days: 366 },
      { window_days: 1.5 },
      null,
      [],
    ]) {
      expect(RegistryGetDeFactoTermsAnalysisInputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('parses term list outputs and rejects malformed outputs', () => {
    expect(
      RegistryListDeFactoTermsOutputSchema.safeParse({ terms: [] }).success,
    ).toBe(true);
    expect(
      RegistryListDeFactoTermsOutputSchema.safeParse({
        terms: [
          {
            ...termDetails,
            status: 'promoted',
            reviewed_by: 'dana',
            reviewed_at: '2026-12-20T00:00:00.000Z',
            promoted_into_ontology_version: 'skill-area/v2',
          },
        ],
      }).success,
    ).toBe(true);

    for (const payload of [
      null,
      {},
      { terms: null },
      { terms: [{}] },
      { terms: [{ ...termDetails, status: 'bogus' }] },
      { terms: [{ ...termDetails, seen_count: -1 }] },
      { terms: [{ ...termDetails, seen_count: 1.5 }] },
      { terms: [{ ...termDetails, example_publication_urns: 'x' }] },
    ]) {
      expect(RegistryListDeFactoTermsOutputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('parses analysis outputs and rejects malformed outputs', () => {
    expect(RegistryGetDeFactoTermsAnalysisOutputSchema.safeParse(analysisOutput).success).toBe(
      true,
    );
    expect(
      RegistryGetDeFactoTermsAnalysisOutputSchema.safeParse({
        totals: {
          versions_analyzed: 0,
          versions_with_claims: 0,
          versions_without_ontology: 0,
          claims_total: 0,
          distinct_claims: 0,
          bound_claims: 0,
          unbound_claims: 0,
        },
        candidates: [],
        ontology_versions: [],
      }).success,
    ).toBe(true);

    for (const payload of [
      null,
      {},
      { ...analysisOutput, totals: { ...analysisOutput.totals, claims_total: -1 } },
      { ...analysisOutput, candidates: [{ ...analysisOutput.candidates[0], occurrences: 1.5 }] },
      { ...analysisOutput, candidates: [{ ...analysisOutput.candidates[0], bound_in: [1] }] },
      {
        ...analysisOutput,
        ontology_versions: [
          { ...analysisOutput.ontology_versions[0], unbound_claims: '1' },
        ],
      },
    ]) {
      expect(RegistryGetDeFactoTermsAnalysisOutputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('emits JSON Schema for both tool contracts', () => {
    for (const [input, output] of [
      [RegistryListDeFactoTermsInputSchema, RegistryListDeFactoTermsOutputSchema],
      [
        RegistryGetDeFactoTermsAnalysisInputSchema,
        RegistryGetDeFactoTermsAnalysisOutputSchema,
      ],
    ] as const) {
      expect(z.toJSONSchema(input)).toBeTypeOf('object');
      expect(z.toJSONSchema(output)).toBeTypeOf('object');
    }
  });
});

describe('de facto vocabulary tool registry metadata', () => {
  it('registers two READ_ONLY version 1.0.0 tools between ontology package and current reads', () => {
    const registry = ToolRegistry.buildDefault();
    const names = registry.list().map((entry) => entry.name);
    const getOntologyPackage = names.indexOf('registry.get_ontology_package');
    expect(names.indexOf('registry.list_de_facto_terms')).toBe(getOntologyPackage + 1);
    expect(names.indexOf('registry.get_de_facto_terms_analysis')).toBe(
      getOntologyPackage + 2,
    );
    expect(names.indexOf('registry.get_ontology_current')).toBe(getOntologyPackage + 5);
    for (const name of [
      'registry.list_de_facto_terms',
      'registry.get_de_facto_terms_analysis',
    ] as const) {
      const tool = registry.get(name);
      expect(tool?.version, name).toBe('1.0.0');
      expect(tool?.risk_tier, name).toBe('READ_ONLY');
      const description = tool?.description.toLowerCase() ?? '';
      expect(description).toContain('read-only');
      expect(description).toContain('no writes');
    }
    expect(
      registry.get('registry.get_de_facto_terms_analysis')?.description,
    ).toContain('advisory');
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector de facto vocabulary reads', () => {
  it('forwards optional status and ontology_version filters only when supplied', async () => {
    const listDeFactoTerms = vi.fn(async () => ({ terms: [termDetails] }));
    const analyzeDeFactoVocabulary = vi.fn(async () => analysisOutput);
    const connector = makeConnector({ listDeFactoTerms, analyzeDeFactoVocabulary });

    await expect(connector.listDeFactoTerms({ status: 'promoted' }, ctx)).resolves.toEqual({
      terms: [termDetails],
    });
    expect(listDeFactoTerms).toHaveBeenLastCalledWith({ status: 'promoted' });
    await connector.listDeFactoTerms({}, ctx);
    expect(listDeFactoTerms).toHaveBeenLastCalledWith(undefined);

    await expect(
      connector.getDeFactoTermsAnalysis({ ontology_version: 'skill-area/v1' }, ctx),
    ).resolves.toEqual(analysisOutput);
    expect(analyzeDeFactoVocabulary).toHaveBeenLastCalledWith({
      ontology_version: 'skill-area/v1',
    });
    await connector.getDeFactoTermsAnalysis(
      {
        origin: 'runtime_observation',
        since: '2026-01-01T00:00:00.000Z',
        until: '2026-12-31T00:00:00.000Z',
        window_days: 30,
      },
      ctx,
    );
    expect(analyzeDeFactoVocabulary).toHaveBeenLastCalledWith({
      origin: 'runtime_observation',
      since: '2026-01-01T00:00:00.000Z',
      until: '2026-12-31T00:00:00.000Z',
      window_days: 30,
    });
    await connector.getDeFactoTermsAnalysis({}, ctx);
    expect(analyzeDeFactoVocabulary).toHaveBeenLastCalledWith(undefined);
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

describe('InMemoryRegistryConnector de facto vocabulary reads', () => {
  it('returns an empty vocabulary and zeroed analysis on a fresh graph', async () => {
    const graph = new InMemoryGraphStore();
    const connector = new InMemoryRegistryConnector(
      { graph, cas: memoryCas() },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    await expect(connector.listDeFactoTerms({}, ctx)).resolves.toEqual({ terms: [] });
    await expect(connector.getDeFactoTermsAnalysis({}, ctx)).resolves.toEqual({
      totals: {
        versions_analyzed: 0,
        versions_with_claims: 0,
        versions_without_ontology: 0,
        claims_total: 0,
        distinct_claims: 0,
        bound_claims: 0,
        unbound_claims: 0,
      },
      candidates: [],
      ontology_versions: [],
      filters: {
        origin: 'all',
        since: null,
        until: null,
        window_days: null,
      },
      runtime_observations: {
        window_days: null,
        since: null,
        until: null,
        total_observations: 0,
        distinct_terms: 0,
        sources: { mcp_search: 0, api_search: 0, mcp_load: 0, custom: 0 },
        first_observed_at: null,
        last_observed_at: null,
        distinct_principals: '0',
        ontology_versions: [],
      },
    });
  });

  it('round-trips seeded terms and corpus analysis through the output schemas', async () => {
    const graph = new InMemoryGraphStore();
    const cas = memoryCas();
    const service = new DefaultRegistryService({ graph, cas });
    const connector = new InMemoryRegistryConnector(
      { graph, cas },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );

    await service.createOntologyPackage({
      ontology_version: 'skill-area/v1',
      author: 'alice',
      ontology: {
        kind: 'skill_area',
        concepts: [{ id: 'data-processing' }, { id: 'reporting', parents: ['data-processing'] }],
        disjoint: [],
      },
    });
    await graph.upsertNode({
      urn: 'urn:sg:skill-version:skill:demo@v1',
      entity_type: 'SKILL_VERSION',
      properties: {
        ontology_version: 'skill-area/v1',
        capability_claims: ['data-processing', 'teleportation'],
      },
    });
    await graph.upsertNode({
      urn: 'urn:sg:skill-version:skill:demo@v2',
      entity_type: 'SKILL_VERSION',
      properties: {
        ontology_version: 'skill-area/v1',
        capability_claims: ['teleportation'],
      },
    });
    await graph.upsertNode({
      urn: deFactoTermUrn('teleportation'),
      entity_type: 'DEFACTO_TERM',
      properties: {
        term: 'teleportation',
        status: 'candidate',
        first_seen_at: '2026-12-19T00:00:00.000Z',
        last_seen_at: '2026-12-20T00:00:00.000Z',
        seen_count: 2,
        example_publication_urns: [
          'urn:sg:skill-version:skill:demo@v1',
          'urn:sg:skill-version:skill:demo@v2',
        ],
      },
    });
    await graph.upsertNode({
      urn: deFactoTermUrn('data-processing'),
      entity_type: 'DEFACTO_TERM',
      properties: {
        term: 'data-processing',
        status: 'promoted',
        first_seen_at: '2026-12-18T00:00:00.000Z',
        last_seen_at: '2026-12-18T00:00:00.000Z',
        seen_count: 1,
        example_publication_urns: ['urn:sg:skill-version:skill:demo@v1'],
        reviewed_by: 'dana',
        reviewed_at: '2026-12-19T00:00:00.000Z',
        promoted_into_ontology_version: 'skill-area/v2',
      },
    });

    const listed = RegistryListDeFactoTermsOutputSchema.parse(
      await connector.listDeFactoTerms({}, ctx),
    );
    expect(listed.terms.map((term) => term.term)).toEqual([
      'data-processing',
      'teleportation',
    ]);
    expect(listed.terms[0]).toMatchObject({
      status: 'promoted',
      reviewed_by: 'dana',
      promoted_into_ontology_version: 'skill-area/v2',
    });
    await expect(
      connector.listDeFactoTerms({ status: 'candidate' }, ctx),
    ).resolves.toMatchObject({ terms: [{ term: 'teleportation' }] });

    const analysis = RegistryGetDeFactoTermsAnalysisOutputSchema.parse(
      await connector.getDeFactoTermsAnalysis({}, ctx),
    );
    expect(analysis.totals).toMatchObject({
      versions_analyzed: 2,
      versions_with_claims: 2,
      versions_without_ontology: 0,
      claims_total: 3,
      distinct_claims: 2,
      bound_claims: 1,
      unbound_claims: 2,
    });
    expect(analysis.candidates.map((candidate) => candidate.term)).toEqual([
      'teleportation',
      'data-processing',
    ]);
    expect(analysis.ontology_versions).toEqual([
      {
        ontology_version: 'skill-area/v1',
        versions_analyzed: 2,
        claims_total: 3,
        distinct_claims: 2,
        unbound_claims: 2,
        unbound_terms: ['teleportation'],
      },
    ]);
    await expect(
      connector.getDeFactoTermsAnalysis({ ontology_version: 'unknown/v1' }, ctx),
    ).resolves.toMatchObject({ candidates: [], ontology_versions: [] });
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

describe('ExecuteToolUseCase de facto vocabulary dispatch', () => {
  const cases = [
    {
      tool_name: 'registry.list_de_facto_terms',
      connector_key: 'listDeFactoTerms' as const,
      raw_input: { status: 'candidate' },
      result: { terms: [termDetails] },
    },
    {
      tool_name: 'registry.get_de_facto_terms_analysis',
      connector_key: 'getDeFactoTermsAnalysis' as const,
      raw_input: { ontology_version: 'skill-area/v1' },
      result: analysisOutput,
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

  it('rejects invalid vocabulary inputs before policy, connector, or audit', async () => {
    for (const [tool_name, raw_input] of [
      ['registry.list_de_facto_terms', { status: 'bogus' }],
      ['registry.list_de_facto_terms', { status: '' }],
      ['registry.get_de_facto_terms_analysis', { ontology_version: '' }],
      ['registry.get_de_facto_terms_analysis', { ontology_version: 'x'.repeat(201) }],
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
      expect(connector.listDeFactoTerms).not.toHaveBeenCalled();
      expect(connector.getDeFactoTermsAnalysis).not.toHaveBeenCalled();
    }
  });
});
