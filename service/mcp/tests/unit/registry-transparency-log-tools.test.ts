import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import type { ArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import { transparencyLogUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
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
  RegistryListTransparencyLogsInputSchema,
  RegistryListTransparencyLogsOutputSchema,
} from '../../src/contracts/tools/registry-list-transparency-logs.js';
import {
  RegistryGetTransparencyLogInputSchema,
  RegistryGetTransparencyLogOutputSchema,
} from '../../src/contracts/tools/registry-get-transparency-log.js';
import {
  RegistryGetTransparencyLogVerificationInputSchema,
  RegistryGetTransparencyLogVerificationOutputSchema,
} from '../../src/contracts/tools/registry-get-transparency-log-verification.js';
import {
  RegistryGetTransparencyLogTimelineInputSchema,
  RegistryGetTransparencyLogTimelineOutputSchema,
} from '../../src/contracts/tools/registry-get-transparency-log-timeline.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-transparency-log-tools-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const checkpointDetails = {
  checkpoint_artifact_urn: `urn:sg:artifact:sha256:${'a'.repeat(64)}`,
  sha256: 'a'.repeat(64),
  tree_size: 2,
  root_hash: 'base64:root',
  checkpoint_body: 'signet-governance\n2\nbase64:root\n',
  checkpoint_signature: 'base64:sig',
  checkpoint_signature_valid: true,
  occurred_at: '2026-12-19T00:00:00.000Z',
  append_only_verified: true,
  witness_quorum_satisfied: true,
  valid_witness_attestation_count: 1,
  valid_witness_count: 1,
  witness_quorum_required: 1,
  note_format: 'normalized_checkpoint' as const,
  signature_count: 1,
  signatures: [
    {
      signature_index: 0,
      signature_role: 'checkpoint' as const,
      signature: 'base64:sig',
      signer: 'signet-governance',
      key_hint: 'deadbeef',
      raw_signature_line: '— signet-governance deadbeef base64:sig',
    },
  ],
  signed_note: 'signet-governance\n2\nbase64:root\n\n— signet-governance deadbeef base64:sig\n',
  signed_note_signer: 'signet-governance',
  signed_note_key_hint: 'deadbeef',
};

const gossipEvent = {
  gossip_event_urn: 'urn:sg:transparency-gossip-event:gossip-1',
  log_id: 'sg-main-log',
  from_witness_id: 'witness-alpha',
  to_witness_id: 'witness-beta',
  checkpoint_artifact_urn: checkpointDetails.checkpoint_artifact_urn,
  occurred_at: '2026-12-19T00:00:00.000Z',
  event_type: 'checkpoint_gossip' as const,
  note_format: 'raw_signed_note' as const,
  parse_strategy: 'signed_note' as const,
  payload_sha256: 'b'.repeat(64),
  source_channel: 'witness_rpc',
  relay_hop_count: 1,
  source_checkpoint_occurred_at: '2026-12-19T00:00:00.000Z',
};

const logDetails = {
  transparency_log: {
    urn: 'urn:sg:transparency-log:sg-main-log',
    properties: {
      log_id: 'sg-main-log',
      origin: 'sg-main-log',
      checkpoint_key_ref: 'kms://registry/checkpoint',
      trust_status: 'trusted',
      witness_quorum: 1,
    },
  },
  checkpoint_key: {
    key_urn: 'urn:sg:public-key:kms%3A%2F%2Fregistry%2Fcheckpoint',
    key_ref: 'kms://registry/checkpoint',
  },
  current_checkpoint: checkpointDetails,
  checkpoints: [checkpointDetails],
  witnesses: [
    {
      witness_urn: 'urn:sg:transparency-witness:witness-alpha',
      witness_id: 'witness-alpha',
      key_ref: 'kms://registry/witness-alpha',
      trust_status: 'trusted',
    },
  ],
  gossip_events: [gossipEvent],
};

const verification = {
  transparency_log: logDetails,
  checkpoint_signature_valid: true,
  checkpoint_consistency_verified: true,
  trusted_checkpoint_key_resolved: true,
  witness_quorum_required: 1,
  witness_quorum_met: true,
  witness_checks: [
    {
      witness_id: 'witness-alpha',
      trusted_witness_resolved: true,
      trusted_key_resolved: true,
      signature_valid: true,
      note_cosignature_verified: true,
      verification_status: 'verified' as const,
    },
  ],
  verification_status: 'verified' as const,
  checkpoint_chain: {
    status: 'verified' as const,
    verified: true,
    total_checkpoints: 1,
    body_bindings_verified: true,
    checkpoint_signatures_verified: true,
    consistency_links_verified: true,
    entries: [
      {
        checkpoint_artifact_urn: checkpointDetails.checkpoint_artifact_urn,
        tree_size: 2,
        root_hash: 'base64:root',
        body_binding_verified: true,
        checkpoint_signature_verified: true,
      },
    ],
    links: [],
  },
  checkpoint_history: [checkpointDetails],
  observations: [
    {
      observation_artifact_urn: `urn:sg:artifact:sha256:${'c'.repeat(64)}`,
      observed_from_type: 'witness' as const,
      observed_from_id: 'witness-alpha',
      observed_at: '2026-12-19T00:00:00.000Z',
      checkpoint_artifact_urn: checkpointDetails.checkpoint_artifact_urn,
      tree_size: 2,
      root_hash: 'base64:root',
      note_format: 'raw_signed_note' as const,
      parse_strategy: 'signed_note' as const,
      payload_sha256: 'b'.repeat(64),
      source_channel: 'witness_rpc',
      observer_id: 'collector-1',
      observer_type: 'system',
      relay_from_type: 'distributor' as const,
      relay_from_id: 'mirror-a',
      relay_hop_count: 2,
      source_checkpoint_occurred_at: '2026-12-19T00:00:00.000Z',
    },
  ],
  observation_provenance: [
    {
      source_key: 'witness:witness-alpha',
      observed_from_type: 'witness' as const,
      observed_from_id: 'witness-alpha',
      observations: 1,
      distinct_roots: 1,
      tree_sizes: [2],
      min_tree_size: 2,
      max_tree_size: 2,
      latest_tree_size: 2,
      latest_root_hash: 'base64:root',
      latest_observed_at: '2026-12-19T00:00:00.000Z',
      latest_observation_artifact_urn: `urn:sg:artifact:sha256:${'c'.repeat(64)}`,
      source_channels: ['witness_rpc'],
      observer_ids: ['collector-1'],
      observer_types: ['system'],
      max_relay_hop_count: 2,
      conflicting_tree_sizes: [],
      equivocation_detected: false,
      regression_detected: false,
    },
  ],
  split_view: {
    status: 'consistent' as const,
    checkpoints: 1,
    observations: 1,
    evidence_sources: 2,
    observation_sources: 1,
    distinct_roots: 1,
    conflicting_tree_sizes: [],
    conflicting_sources: [],
    equivocating_sources: [],
    regressing_sources: [],
    witness_equivocation_ids: [],
    disagreement_kinds: [],
  },
  disagreements: [
    {
      disagreement_id: 'disagreement-1',
      log_id: 'sg-main-log',
      kind: 'same_size_different_root' as const,
      left_checkpoint_artifact_urn: checkpointDetails.checkpoint_artifact_urn,
      right_checkpoint_artifact_urn: `urn:sg:artifact:sha256:${'d'.repeat(64)}`,
      reason: 'same size different root',
      occurred_at: '2026-12-19T00:00:00.000Z',
      tree_size: 2,
      source_ids: ['witness-alpha'],
    },
  ],
  gossip_events: [gossipEvent],
};

const timeline = {
  events: [
    {
      event_id: checkpointDetails.checkpoint_artifact_urn,
      kind: 'checkpoint' as const,
      occurred_at: '2026-12-19T00:00:00.000Z',
      summary: 'Checkpoint tree size 2 with root base64:root.',
      related_urns: [checkpointDetails.checkpoint_artifact_urn],
    },
    {
      event_id: gossipEvent.gossip_event_urn,
      kind: 'gossip' as const,
      occurred_at: '2026-12-19T00:00:01.000Z',
      summary: 'Witness witness-alpha gossiped checkpoint to witness-beta.',
      related_urns: [gossipEvent.gossip_event_urn, checkpointDetails.checkpoint_artifact_urn],
    },
  ],
};

describe('transparency log tool schemas', () => {
  it('validates list pagination and log ids', () => {
    for (const payload of [{}, { limit: 1, offset: 0 }, { limit: 500, offset: 10 }]) {
      expect(RegistryListTransparencyLogsInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      { limit: 0 },
      { limit: 501 },
      { limit: 1.5 },
      { limit: '10' },
      { offset: -1 },
      { offset: 1.5 },
      { offset: '0' },
    ]) {
      expect(RegistryListTransparencyLogsInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const schema of [
      RegistryGetTransparencyLogInputSchema,
      RegistryGetTransparencyLogVerificationInputSchema,
      RegistryGetTransparencyLogTimelineInputSchema,
    ]) {
      expect(schema.safeParse({ log_id: 'sg-main-log' }).success).toBe(true);
      expect(schema.safeParse({ log_id: 'x'.repeat(500) }).success).toBe(true);
      for (const payload of [
        {},
        { log_id: '' },
        { log_id: 'x'.repeat(501) },
        { log_id: 1 },
        null,
        [],
      ]) {
        expect(schema.safeParse(payload).success).toBe(false);
      }
    }
  });

  it('parses full transparency log, verification, timeline, and list outputs', () => {
    expect(RegistryListTransparencyLogsOutputSchema.safeParse({ transparency_logs: [] }).success).toBe(true);
    expect(RegistryListTransparencyLogsOutputSchema.safeParse({ transparency_logs: [{ log_urn: 'u', log_id: 'sg-main-log', origin: 'sg-main-log', checkpoint_key_ref: 'k', trust_status: 'trusted' }] }).success).toBe(true);
    expect(RegistryGetTransparencyLogOutputSchema.safeParse(logDetails).success).toBe(true);
    expect(RegistryGetTransparencyLogVerificationOutputSchema.safeParse(verification).success).toBe(true);
    expect(RegistryGetTransparencyLogTimelineOutputSchema.safeParse(timeline).success).toBe(true);
  });

  it('rejects malformed transparency outputs', () => {
    expect(
      RegistryGetTransparencyLogOutputSchema.safeParse({
        ...logDetails,
        checkpoints: [{ ...checkpointDetails, tree_size: -1 }],
      }).success,
    ).toBe(false);
    expect(
      RegistryGetTransparencyLogOutputSchema.safeParse({ ...logDetails, gossip_events: undefined }).success,
    ).toBe(false);
    expect(
      RegistryGetTransparencyLogVerificationOutputSchema.safeParse({
        ...verification,
        verification_status: 'bogus',
      }).success,
    ).toBe(false);
    expect(
      RegistryGetTransparencyLogVerificationOutputSchema.safeParse({
        ...verification,
        witness_checks: [{ ...verification.witness_checks[0], verification_status: 'bogus' }],
      }).success,
    ).toBe(false);
    expect(
      RegistryGetTransparencyLogTimelineOutputSchema.safeParse({
        events: [{ ...timeline.events[0], kind: 'bogus' }],
      }).success,
    ).toBe(false);
    expect(
      RegistryListTransparencyLogsOutputSchema.safeParse({ transparency_logs: [{ log_id: 'missing-required' }] }).success,
    ).toBe(false);
  });

  it('emits JSON Schema for each tool contract', () => {
    const schemas = [
      [RegistryListTransparencyLogsInputSchema, RegistryListTransparencyLogsOutputSchema],
      [RegistryGetTransparencyLogInputSchema, RegistryGetTransparencyLogOutputSchema],
      [RegistryGetTransparencyLogVerificationInputSchema, RegistryGetTransparencyLogVerificationOutputSchema],
      [RegistryGetTransparencyLogTimelineInputSchema, RegistryGetTransparencyLogTimelineOutputSchema],
    ] as const;
    for (const [input, output] of schemas) {
      expect(z.toJSONSchema(input)).toBeTypeOf('object');
      expect(z.toJSONSchema(output)).toBeTypeOf('object');
    }
  });
});

describe('transparency log tool registry metadata', () => {
  it('registers four READ_ONLY version 1.0.0 tools between governance comparison and TUF tools', () => {
    const registry = ToolRegistry.buildDefault();
    const expected = [
      'registry.list_transparency_logs',
      'registry.get_transparency_log',
      'registry.get_transparency_log_verification',
      'registry.get_transparency_log_timeline',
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
    expect(registry.get('registry.get_transparency_log')?.description).toContain(
      'TRANSPARENCY_LOG_NOT_FOUND',
    );
    const names = registry.list().map((entry) => entry.name);
    const start = names.indexOf('registry.list_transparency_logs');
    expect(start).toBe(names.indexOf('registry.get_governance_transparency_comparison') + 5);
    expect(expected.map((name) => names.indexOf(name))).toEqual([
      start,
      start + 1,
      start + 2,
      start + 3,
    ]);
    expect(names.indexOf('registry.get_recertification_queue')).toBe(start + 4);
    expect(names.indexOf('registry.get_tuf_status')).toBe(start + 7);
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector transparency log reads', () => {
  it('lists logs with optional pagination', async () => {
    const listTransparencyLogs = vi.fn(async () => ({ transparency_logs: [] }));
    const connector = makeConnector({ listTransparencyLogs });

    await expect(connector.listTransparencyLogs({ limit: 10, offset: 5 }, ctx)).resolves.toEqual({
      transparency_logs: [],
    });
    expect(listTransparencyLogs).toHaveBeenLastCalledWith({ limit: 10, offset: 5 });
    await connector.listTransparencyLogs({}, ctx);
    expect(listTransparencyLogs).toHaveBeenLastCalledWith({});
  });

  it('returns log details, verification, and timeline unchanged', async () => {
    const connector = makeConnector({
      getTransparencyLog: vi.fn(async () => logDetails),
      getTransparencyLogVerification: vi.fn(async () => verification),
      getTransparencyLogTimeline: vi.fn(async () => timeline),
    });

    await expect(connector.getTransparencyLog({ log_id: 'sg-main-log' }, ctx)).resolves.toBe(
      logDetails,
    );
    await expect(
      connector.getTransparencyLogVerification({ log_id: 'sg-main-log' }, ctx),
    ).resolves.toBe(verification);
    await expect(
      connector.getTransparencyLogTimeline({ log_id: 'sg-main-log' }, ctx),
    ).resolves.toBe(timeline);
  });

  it('maps missing logs to TRANSPARENCY_LOG_NOT_FOUND', async () => {
    const connector = makeConnector({
      getTransparencyLog: vi.fn(async () => null),
      getTransparencyLogVerification: vi.fn(async () => null),
      getTransparencyLogTimeline: vi.fn(async () => null),
    });
    for (const call of [
      () => connector.getTransparencyLog({ log_id: 'missing' }, ctx),
      () => connector.getTransparencyLogVerification({ log_id: 'missing' }, ctx),
      () => connector.getTransparencyLogTimeline({ log_id: 'missing' }, ctx),
    ]) {
      await expect(call()).rejects.toMatchObject({
        code: ErrorCode.TransparencyLogNotFound,
        httpStatus: 404,
        safeMessage: 'Transparency log not found.',
      });
    }
  });
});

describe('InMemoryRegistryConnector transparency log reads', () => {
  it('returns an empty list and not-found errors on a fresh graph', async () => {
    const connector = new InMemoryRegistryConnector(
      { graph: new InMemoryGraphStore(), cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    await expect(connector.listTransparencyLogs({}, ctx)).resolves.toEqual({
      transparency_logs: [],
    });
    await expect(
      connector.getTransparencyLog({ log_id: 'missing' }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.TransparencyLogNotFound });
    await expect(
      connector.getTransparencyLogVerification({ log_id: 'missing' }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.TransparencyLogNotFound });
    await expect(
      connector.getTransparencyLogTimeline({ log_id: 'missing' }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.TransparencyLogNotFound });
  });

  it('round-trips a seeded log through all four output schemas', async () => {
    const graph = new InMemoryGraphStore();
    await graph.upsertNode({
      urn: transparencyLogUrn('sg-seeded-log'),
      entity_type: 'TRANSPARENCY_LOG',
      properties: {
        log_id: 'sg-seeded-log',
        origin: 'sg-seeded-log',
        checkpoint_key_ref: 'kms://registry/checkpoint',
        trust_status: 'trusted',
        witness_quorum: 1,
      },
    });
    const connector = new InMemoryRegistryConnector(
      { graph, cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );

    const listed = await connector.listTransparencyLogs({ limit: 10, offset: 0 }, ctx);
    expect(RegistryListTransparencyLogsOutputSchema.parse(listed)).toEqual({
      transparency_logs: [
        {
          log_urn: transparencyLogUrn('sg-seeded-log'),
          log_id: 'sg-seeded-log',
          origin: 'sg-seeded-log',
          checkpoint_key_ref: 'kms://registry/checkpoint',
          trust_status: 'trusted',
        },
      ],
    });

    const details = await connector.getTransparencyLog({ log_id: 'sg-seeded-log' }, ctx);
    const parsedDetails = RegistryGetTransparencyLogOutputSchema.parse(details);
    expect(parsedDetails.transparency_log.urn).toBe(transparencyLogUrn('sg-seeded-log'));
    expect(parsedDetails.checkpoints).toEqual([]);
    expect(parsedDetails.witnesses).toEqual([]);
    expect(parsedDetails.gossip_events).toEqual([]);

    const verification = await connector.getTransparencyLogVerification(
      { log_id: 'sg-seeded-log' },
      ctx,
    );
    const parsedVerification =
      RegistryGetTransparencyLogVerificationOutputSchema.parse(verification);
    expect(parsedVerification.verification_status).toBe('missing_checkpoint');
    expect(parsedVerification.witness_quorum_required).toBe(1);
    expect(parsedVerification.transparency_log.transparency_log.urn).toBe(
      transparencyLogUrn('sg-seeded-log'),
    );

    const timeline = await connector.getTransparencyLogTimeline(
      { log_id: 'sg-seeded-log' },
      ctx,
    );
    expect(RegistryGetTransparencyLogTimelineOutputSchema.parse(timeline)).toEqual({ events: [] });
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

describe('ExecuteToolUseCase transparency log dispatch', () => {
  const cases: Array<{
    tool_name: string;
    connector_key: keyof RegistryConnector;
    raw_input: Record<string, unknown>;
    result: unknown;
  }> = [
    {
      tool_name: 'registry.list_transparency_logs',
      connector_key: 'listTransparencyLogs',
      raw_input: { limit: 10, offset: 0 },
      result: { transparency_logs: [] },
    },
    {
      tool_name: 'registry.get_transparency_log',
      connector_key: 'getTransparencyLog',
      raw_input: { log_id: 'sg-main-log' },
      result: logDetails,
    },
    {
      tool_name: 'registry.get_transparency_log_verification',
      connector_key: 'getTransparencyLogVerification',
      raw_input: { log_id: 'sg-main-log' },
      result: verification,
    },
    {
      tool_name: 'registry.get_transparency_log_timeline',
      connector_key: 'getTransparencyLogTimeline',
      raw_input: { log_id: 'sg-main-log' },
      result: timeline,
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

  it('rejects invalid transparency log inputs before policy/connector/audit', async () => {
    for (const [tool_name, raw_input] of [
      ['registry.list_transparency_logs', { limit: 0 }],
      ['registry.get_transparency_log', { log_id: '' }],
      ['registry.get_transparency_log_verification', { log_id: '' }],
      ['registry.get_transparency_log_timeline', { log_id: '' }],
    ] as const) {
      const { useCase, policy, connector, audit } = makeExecuteUseCase();
      await expect(
        useCase.execute({ tool_name, principal: anonymousPrincipal, raw_input, ctx }),
      ).rejects.toMatchObject({ code: ErrorCode.ValidationError });
      expect(policy.evaluate).not.toHaveBeenCalled();
      expect(audit.publishToolExecution).not.toHaveBeenCalled();
      expect(connector.listTransparencyLogs).not.toHaveBeenCalled();
      expect(connector.getTransparencyLog).not.toHaveBeenCalled();
      expect(connector.getTransparencyLogVerification).not.toHaveBeenCalled();
      expect(connector.getTransparencyLogTimeline).not.toHaveBeenCalled();
    }
  });
});
