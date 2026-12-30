import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import type { ArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import { publicKeyUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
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
  RegistryListPublicKeysInputSchema,
  RegistryListPublicKeysOutputSchema,
} from '../../src/contracts/tools/registry-list-public-keys.js';
import {
  RegistryGetPublicKeyInputSchema,
  RegistryGetPublicKeyOutputSchema,
} from '../../src/contracts/tools/registry-get-public-key.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-public-key-tools-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const KEY_REF = 'kms://keys/team-1';
const KEY_URN = publicKeyUrn(KEY_REF);

const keySummary = {
  key_urn: KEY_URN,
  key_ref: KEY_REF,
  algorithm: 'ed25519',
  trust_status: 'active',
  owner: 'security-team',
};

const keyDetails = {
  public_key: {
    urn: KEY_URN,
    properties: {
      key_ref: KEY_REF,
      algorithm: 'ed25519',
      owner: 'security-team',
      public_key_pem: '-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----',
    },
  },
  artifacts: [
    {
      artifact_urn: `urn:sg:artifact:sha256:${'a'.repeat(64)}`,
      sha256: 'a'.repeat(64),
    },
  ],
};

describe('public key tool schemas', () => {
  it('validates list pagination and key reference inputs', () => {
    for (const payload of [
      {},
      { limit: 1 },
      { limit: 500, offset: 0 },
      { offset: 25 },
    ]) {
      expect(RegistryListPublicKeysInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      { limit: 0 },
      { limit: 501 },
      { limit: 1.5 },
      { limit: '10' },
      { offset: -1 },
      { offset: 1.5 },
      { offset: '0' },
      null,
      [],
    ]) {
      expect(RegistryListPublicKeysInputSchema.safeParse(payload).success).toBe(false);
    }

    for (const key_ref of [KEY_REF, 'x'.repeat(500)]) {
      expect(RegistryGetPublicKeyInputSchema.safeParse({ key_ref }).success).toBe(true);
    }
    for (const payload of [
      {},
      { key_ref: '' },
      { key_ref: 'x'.repeat(501) },
      { key_ref: 1 },
      null,
    ]) {
      expect(RegistryGetPublicKeyInputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('parses public key outputs and rejects malformed outputs', () => {
    expect(
      RegistryListPublicKeysOutputSchema.safeParse({ public_keys: [] }).success,
    ).toBe(true);
    expect(
      RegistryListPublicKeysOutputSchema.safeParse({
        public_keys: [keySummary, { key_urn: KEY_URN, key_ref: KEY_REF, algorithm: 'ml-dsa-65' }],
      }).success,
    ).toBe(true);
    expect(RegistryGetPublicKeyOutputSchema.safeParse(keyDetails).success).toBe(true);
    expect(
      RegistryGetPublicKeyOutputSchema.safeParse({
        public_key: { urn: KEY_URN, properties: {} },
        artifacts: [{ artifact_urn: `urn:sg:artifact:sha256:${'b'.repeat(64)}` }],
      }).success,
    ).toBe(true);

    for (const payload of [
      null,
      {},
      { public_keys: null },
      { public_keys: [{}] },
      { public_keys: [{ ...keySummary, owner: 1 }] },
      { public_keys: [{ ...keySummary, key_ref: undefined }] },
    ]) {
      expect(RegistryListPublicKeysOutputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [
      null,
      {},
      { ...keyDetails, public_key: {} },
      { ...keyDetails, public_key: { urn: 1, properties: {} } },
      { ...keyDetails, artifacts: [{ artifact_urn: 1 }] },
      { ...keyDetails, artifacts: undefined },
      { ...keyDetails, artifacts: [{ artifact_urn: 'urn', sha256: 1 }] },
    ]) {
      expect(RegistryGetPublicKeyOutputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('emits JSON Schema for both tool contracts', () => {
    for (const [input, output] of [
      [RegistryListPublicKeysInputSchema, RegistryListPublicKeysOutputSchema],
      [RegistryGetPublicKeyInputSchema, RegistryGetPublicKeyOutputSchema],
    ] as const) {
      expect(z.toJSONSchema(input)).toBeTypeOf('object');
      expect(z.toJSONSchema(output)).toBeTypeOf('object');
    }
  });
});

describe('public key tool registry metadata', () => {
  it('registers two READ_ONLY version 1.0.0 tools between attention and trust-root posture', () => {
    const registry = ToolRegistry.buildDefault();
    const names = registry.list().map((entry) => entry.name);
    const attention = names.indexOf('registry.get_attention');
    expect(names.indexOf('registry.list_public_keys')).toBe(attention + 1);
    expect(names.indexOf('registry.get_public_key')).toBe(attention + 2);
    expect(names.indexOf('registry.get_trust_root_posture')).toBe(attention + 3);
    for (const name of ['registry.list_public_keys', 'registry.get_public_key'] as const) {
      const tool = registry.get(name);
      expect(tool?.version, name).toBe('1.0.0');
      expect(tool?.risk_tier, name).toBe('READ_ONLY');
      const description = tool?.description.toLowerCase() ?? '';
      expect(description).toContain('read-only');
      expect(description).toContain('no writes');
    }
    expect(registry.get('registry.get_public_key')?.description).toContain(
      'PUBLIC_KEY_NOT_FOUND',
    );
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector public key reads', () => {
  it('forwards pagination only when supplied and maps missing keys', async () => {
    const listTrustedPublicKeys = vi.fn(async () => ({ public_keys: [keySummary] }));
    const getTrustedPublicKey = vi.fn(async () => keyDetails);
    const connector = makeConnector({ listTrustedPublicKeys, getTrustedPublicKey });

    await expect(connector.listPublicKeys({}, ctx)).resolves.toEqual({
      public_keys: [keySummary],
    });
    expect(listTrustedPublicKeys).toHaveBeenLastCalledWith({});
    await expect(
      connector.listPublicKeys({ limit: 10, offset: 2 }, ctx),
    ).resolves.toEqual({ public_keys: [keySummary] });
    expect(listTrustedPublicKeys).toHaveBeenLastCalledWith({ limit: 10, offset: 2 });

    await expect(connector.getPublicKey({ key_ref: KEY_REF }, ctx)).resolves.toEqual(
      keyDetails,
    );
    expect(getTrustedPublicKey).toHaveBeenCalledWith({ key_ref: KEY_REF });

    const missing = makeConnector({ getTrustedPublicKey: vi.fn(async () => null) });
    await expect(
      missing.getPublicKey({ key_ref: 'missing' }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.PublicKeyNotFound,
      httpStatus: 404,
      safeMessage: 'Trusted public key not found.',
    });
  });
});

describe('InMemoryRegistryConnector public key reads', () => {
  it('handles an empty graph and round-trips a seeded trusted key', async () => {
    const graph = new InMemoryGraphStore();
    const connector = new InMemoryRegistryConnector(
      { graph, cas: {} as unknown as ArtifactStore },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    await expect(connector.listPublicKeys({}, ctx)).resolves.toEqual({ public_keys: [] });
    await expect(
      connector.getPublicKey({ key_ref: KEY_REF }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.PublicKeyNotFound });

    const otherKeyRef = 'kms://keys/team-2';
    await graph.upsertNode({
      urn: KEY_URN,
      entity_type: 'PUBLIC_KEY',
      properties: {
        key_ref: KEY_REF,
        algorithm: 'ed25519',
        trust_status: 'active',
        owner: 'security-team',
        public_key_pem: keyDetails.public_key.properties.public_key_pem,
      },
    });
    await graph.upsertNode({
      urn: publicKeyUrn(otherKeyRef),
      entity_type: 'PUBLIC_KEY',
      properties: {
        key_ref: otherKeyRef,
        algorithm: 'ml-dsa-65',
      },
    });
    await graph.upsertEdge({
      from_urn: KEY_URN,
      to_urn: `urn:sg:artifact:sha256:${'a'.repeat(64)}`,
      predicate: 'sg:definedBy',
      properties: {},
    });

    const listed = RegistryListPublicKeysOutputSchema.parse(
      await connector.listPublicKeys({}, ctx),
    );
    expect(
      listed.public_keys.map((key) => [key.key_ref, key.algorithm, key.owner]),
    ).toEqual([
      [KEY_REF, 'ed25519', 'security-team'],
      [otherKeyRef, 'ml-dsa-65', undefined],
    ]);
    const paged = RegistryListPublicKeysOutputSchema.parse(
      await connector.listPublicKeys({ limit: 1, offset: 1 }, ctx),
    );
    expect(paged.public_keys.map((key) => key.key_ref)).toEqual([otherKeyRef]);

    const got = RegistryGetPublicKeyOutputSchema.parse(
      await connector.getPublicKey({ key_ref: KEY_REF }, ctx),
    );
    expect(got).toMatchObject(keyDetails);
    expect(got.public_key.properties['trust_status']).toBe('active');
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

describe('ExecuteToolUseCase public key dispatch', () => {
  const cases = [
    {
      tool_name: 'registry.list_public_keys',
      connector_key: 'listPublicKeys' as const,
      raw_input: { limit: 10 },
      result: { public_keys: [keySummary] },
    },
    {
      tool_name: 'registry.get_public_key',
      connector_key: 'getPublicKey' as const,
      raw_input: { key_ref: KEY_REF },
      result: keyDetails,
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

  it('rejects invalid public key inputs before policy, connector, or audit', async () => {
    for (const [tool_name, raw_input] of [
      ['registry.list_public_keys', { limit: 0 }],
      ['registry.list_public_keys', { limit: 501 }],
      ['registry.list_public_keys', { offset: -1 }],
      ['registry.get_public_key', {}],
      ['registry.get_public_key', { key_ref: '' }],
      ['registry.get_public_key', { key_ref: 'x'.repeat(501) }],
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
      expect(connector.listPublicKeys).not.toHaveBeenCalled();
      expect(connector.getPublicKey).not.toHaveBeenCalled();
    }
  });
});
