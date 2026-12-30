import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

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
  RegistryListEventsInputSchema,
  RegistryListEventsOutputSchema,
} from '../../src/contracts/tools/registry-list-events.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-events-tools-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const eventRecord = {
  position: 1,
  event_artifact_urn: `urn:sg:artifact:sha256:${'b'.repeat(64)}`,
  event_sha256: 'b'.repeat(64),
  event_type: 'publish',
  occurred_at: '2026-12-20T00:00:00.000Z',
  actor: 'alice',
  logical_urn: 'urn:sg:skill:skill:demo',
  entity_type: 'SKILL_VERSION',
  publication_urn: 'urn:sg:skill-version:skill:demo@v1',
  task_urn: 'urn:sg:task:task-1',
  policy_version: 'policy/v1',
  ontology_version: 'ontology/v1',
  envelope_sha256: 'a'.repeat(64),
};

const listOutput = { events: [eventRecord], latest_position: 1 };

describe('governance event tool schemas', () => {
  it('validates event feed filters and rejects malformed inputs', () => {
    for (const payload of [
      {},
      { event_type: 'publish' },
      { publication_urn: 'urn:sg:skill-version:skill:demo@v1' },
      { logical_key: 'skill:demo' },
      { since: '2026-01-01T00:00:00.000Z', until: '2026-12-31T00:00:00.000Z' },
      { after_position: 0 },
      { limit: 1 },
      { limit: 200, after_position: 10, event_type: 'revoke' },
    ]) {
      expect(RegistryListEventsInputSchema.safeParse(payload).success, JSON.stringify(payload)).toBe(
        true,
      );
    }
    for (const payload of [
      { event_type: '' },
      { event_type: 'x'.repeat(101) },
      { publication_urn: '' },
      { publication_urn: 'x'.repeat(501) },
      { logical_key: '' },
      { logical_key: 'x'.repeat(501) },
      { since: '' },
      { since: 'x'.repeat(101) },
      { until: '' },
      { until: 'x'.repeat(101) },
      { after_position: -1 },
      { after_position: 1.5 },
      { after_position: '1' },
      { limit: 0 },
      { limit: 201 },
      { limit: 1.5 },
      { limit: '10' },
      null,
      [],
    ]) {
      expect(RegistryListEventsInputSchema.safeParse(payload).success, JSON.stringify(payload)).toBe(
        false,
      );
    }
  });

  it('parses event feed outputs and rejects malformed outputs', () => {
    expect(RegistryListEventsOutputSchema.safeParse({ events: [], latest_position: null }).success).toBe(
      true,
    );
    expect(RegistryListEventsOutputSchema.safeParse(listOutput).success).toBe(true);
    expect(
      RegistryListEventsOutputSchema.safeParse({
        events: [
          {
            position: 0,
            event_artifact_urn: eventRecord.event_artifact_urn,
            event_sha256: eventRecord.event_sha256,
            event_type: 'validate',
            occurred_at: eventRecord.occurred_at,
            actor: 'alice',
            logical_urn: eventRecord.logical_urn,
            entity_type: eventRecord.entity_type,
            publication_urn: eventRecord.publication_urn,
            task_urn: eventRecord.task_urn,
          },
        ],
        latest_position: 0,
      }).success,
    ).toBe(true);

    for (const payload of [
      { events: [], latest_position: 0.5 },
      { events: [{ ...eventRecord, position: -1 }], latest_position: 1 },
      { events: [{ ...eventRecord, position: 1.5 }], latest_position: 1 },
      { events: [{ ...eventRecord, event_type: 1 }], latest_position: 1 },
      { events: [{ ...eventRecord, task_urn: undefined }], latest_position: 1 },
      { events: [{}], latest_position: 1 },
      { events: [] },
      { latest_position: null },
    ]) {
      expect(RegistryListEventsOutputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('emits JSON Schema for the tool contract', () => {
    expect(z.toJSONSchema(RegistryListEventsInputSchema)).toBeTypeOf('object');
    expect(z.toJSONSchema(RegistryListEventsOutputSchema)).toBeTypeOf('object');
  });
});

describe('governance event tool registry metadata', () => {
  it('registers one READ_ONLY version 1.0.0 tool after governance log replay and before transparency logs', () => {
    const registry = ToolRegistry.buildDefault();
    const names = registry.list().map((entry) => entry.name);
    const replay = names.indexOf('registry.get_governance_log_replay');
    const listEvents = names.indexOf('registry.list_events');
    const listLogs = names.indexOf('registry.list_transparency_logs');
    expect(listEvents).toBe(replay + 1);
    expect(listLogs).toBe(listEvents + 1);
    const tool = registry.get('registry.list_events');
    expect(tool?.version).toBe('1.0.0');
    expect(tool?.risk_tier).toBe('READ_ONLY');
    const description = tool?.description.toLowerCase() ?? '';
    expect(description).toContain('read-only');
    expect(description).toContain('no writes');
    expect(description).toContain('no sse stream');
    expect(description).toContain('limit 1..200');
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector governance event reads', () => {
  it('forwards supplied filters only and returns the event page unchanged', async () => {
    const getGovernanceEvents = vi.fn(async () => listOutput);
    const connector = makeConnector({ getGovernanceEvents });

    await expect(
      connector.listEvents(
        {
          event_type: 'publish',
          publication_urn: 'urn:sg:skill-version:skill:demo@v1',
          logical_key: 'skill:demo',
          since: '2026-01-01T00:00:00.000Z',
          until: '2026-12-31T00:00:00.000Z',
          after_position: 3,
          limit: 25,
        },
        ctx,
      ),
    ).resolves.toEqual(listOutput);
    expect(getGovernanceEvents).toHaveBeenLastCalledWith({
      event_type: 'publish',
      publication_urn: 'urn:sg:skill-version:skill:demo@v1',
      logical_key: 'skill:demo',
      since: '2026-01-01T00:00:00.000Z',
      until: '2026-12-31T00:00:00.000Z',
      after_position: 3,
      limit: 25,
    });
    await connector.listEvents({ after_position: 0 }, ctx);
    expect(getGovernanceEvents).toHaveBeenLastCalledWith({ after_position: 0 });
    await connector.listEvents({}, ctx);
    expect(getGovernanceEvents).toHaveBeenLastCalledWith({});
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
  return { cas, objects };
}

describe('InMemoryRegistryConnector governance event reads', () => {
  it('handles an empty log and round-trips seeded events with filters and ordering', async () => {
    const graph = new InMemoryGraphStore();
    const { cas, objects } = memoryCas();
    const connector = new InMemoryRegistryConnector(
      { graph, cas },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    await expect(connector.listEvents({}, ctx)).resolves.toEqual({
      events: [],
      latest_position: null,
    });

    const seed = async (document: Record<string, unknown>) => {
      const bytes = new TextEncoder().encode(JSON.stringify(document));
      const sha256 = sha256Hex(bytes);
      objects.set(sha256, bytes);
      return `urn:sg:artifact:sha256:${sha256}`;
    };
    const olderUrn = await seed({
      event_type: 'validate',
      occurred_at: '2026-12-19T00:00:00.000Z',
      actor: 'alice',
      logical_urn: 'urn:sg:skill:skill:demo',
      entity_type: 'SKILL_VERSION',
      publication_urn: 'urn:sg:skill-version:skill:demo@v1',
      task_urn: 'urn:sg:task:task-1',
    });
    const newerUrn = await seed({
      event_type: 'publish',
      occurred_at: '2026-12-20T00:00:00.000Z',
      actor: 'bob',
      logical_urn: 'urn:sg:skill:skill:demo',
      entity_type: 'SKILL_VERSION',
      publication_urn: 'urn:sg:skill-version:skill:demo@v1',
      task_urn: 'urn:sg:task:task-2',
      policy_version: 'policy/v1',
      envelope_sha256: 'c'.repeat(64),
    });
    await graph.upsertNode({
      urn: 'urn:sg:governance-log:registry',
      entity_type: 'GOVERNANCE_LOG',
      properties: { event_artifact_urns: [olderUrn, newerUrn] },
    });

    const all = RegistryListEventsOutputSchema.parse(await connector.listEvents({}, ctx));
    expect(all.latest_position).toBe(1);
    expect(all.events.map((event) => [event.position, event.event_type, event.actor])).toEqual([
      [1, 'publish', 'bob'],
      [0, 'validate', 'alice'],
    ]);
    expect(all.events[0]).toMatchObject({
      event_artifact_urn: newerUrn,
      policy_version: 'policy/v1',
      envelope_sha256: 'c'.repeat(64),
    });
    expect(all.events[0]).not.toHaveProperty('ontology_version');

    await expect(connector.listEvents({ event_type: 'validate' }, ctx)).resolves.toMatchObject({
      latest_position: 1,
      events: [{ position: 0, event_type: 'validate' }],
    });
    await expect(connector.listEvents({ logical_key: 'skill:demo' }, ctx)).resolves.toMatchObject({
      events: [{ position: 1 }, { position: 0 }],
    });
    await expect(connector.listEvents({ limit: 1 }, ctx)).resolves.toMatchObject({
      events: [{ position: 1 }],
    });
    await expect(
      connector.listEvents({ after_position: 0, limit: 10 }, ctx),
    ).resolves.toMatchObject({
      events: [{ position: 1, event_type: 'publish' }],
    });
    await expect(
      connector.listEvents({ since: '2026-12-20T00:00:00.000Z' }, ctx),
    ).resolves.toMatchObject({
      events: [{ position: 1, event_type: 'publish' }],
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

describe('ExecuteToolUseCase governance event dispatch', () => {
  it('dispatches registry.list_events and audits', async () => {
    const handler = vi.fn(async () => listOutput);
    const { useCase, policy, audit } = makeExecuteUseCase({
      connector: { listEvents: handler },
    });
    const raw_input = { event_type: 'publish', limit: 10 };
    const res = await useCase.execute({
      tool_name: 'registry.list_events',
      principal: anonymousPrincipal,
      raw_input,
      ctx,
    });
    expect(res.error).toBeNull();
    expect(res.result).toEqual(listOutput);
    expect(policy.evaluate).toHaveBeenCalledTimes(1);
    expect(handler).toHaveBeenCalledWith(raw_input, ctx);
    expect(audit.publishToolExecution).toHaveBeenCalledWith(
      expect.objectContaining({ tool_name: 'registry.list_events', tool_version: '1.0.0' }),
    );
  });

  it('rejects invalid event filters before policy, connector, or audit', async () => {
    for (const raw_input of [
      { limit: 0 },
      { limit: 201 },
      { after_position: -1 },
      { after_position: '0' },
      { event_type: '' },
      { publication_urn: 'x'.repeat(501) },
    ]) {
      const { useCase, policy, connector, audit } = makeExecuteUseCase();
      await expect(
        useCase.execute({
          tool_name: 'registry.list_events',
          principal: anonymousPrincipal,
          raw_input,
          ctx,
        }),
      ).rejects.toMatchObject({ code: ErrorCode.ValidationError });
      expect(policy.evaluate).not.toHaveBeenCalled();
      expect(audit.publishToolExecution).not.toHaveBeenCalled();
      expect(connector.listEvents).not.toHaveBeenCalled();
    }
  });
});
