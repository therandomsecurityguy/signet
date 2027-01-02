import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { RegistryCoreError } from '../../../registry/application/errors/registry-core-error.js';
import { DefaultRegistryService } from '../../../registry/application/services/default-registry-service.js';
import {
  sha256Hex,
  type ArtifactRecord,
  type ArtifactStore,
  type GetArtifactResult,
} from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import { skillVersionUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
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
  RegistryListPolicyPackagesInputSchema,
  RegistryListPolicyPackagesOutputSchema,
} from '../../src/contracts/tools/registry-list-policy-packages.js';
import {
  RegistryGetPolicyPackageInputSchema,
  RegistryGetPolicyPackageOutputSchema,
} from '../../src/contracts/tools/registry-get-policy-package.js';
import {
  RegistrySimulatePolicyPackageInputSchema,
  RegistrySimulatePolicyPackageOutputSchema,
} from '../../src/contracts/tools/registry-simulate-policy-package.js';
import {
  RegistryListOntologyPackagesInputSchema,
  RegistryListOntologyPackagesOutputSchema,
} from '../../src/contracts/tools/registry-list-ontology-packages.js';
import {
  RegistryGetOntologyPackageInputSchema,
  RegistryGetOntologyPackageOutputSchema,
} from '../../src/contracts/tools/registry-get-ontology-package.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-package-tools-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const policyPackage = {
  artifact_urn: `urn:sg:artifact:sha256:${'a'.repeat(64)}`,
  sha256: 'a'.repeat(64),
  policy_version: 'policy/v1',
  created_by: 'alice',
  created_at: '2026-12-20T00:00:00.000Z',
  description: 'example policy',
  shapes_format: 'shacl-turtle' as const,
  shapes: '@prefix sh: <http://www.w3.org/ns/shacl#> .',
  gates: {
    require_human_review: true,
    require_validation: false,
    require_signature: false,
    require_trusted_publisher: false,
    require_build_provenance: false,
    require_sbom: false,
    require_pqc_signature: false,
    required_ontology_version: null,
  },
  reclamation_approval: null,
  recertification_renewal: null,
};

const simulation = {
  policy_version: 'policy/v1',
  policy_package_sha256: 'a'.repeat(64),
  conforms: false,
  targets: [
    {
      publication_urn: 'urn:sg:skill-version:skill:demo@v1',
      entity_type: 'SKILL_VERSION' as const,
      logical_key: 'skill:demo',
      version: 1,
      found: true,
      conforms: false,
      failures: ['description_required'],
      violations: [
        {
          focusNode: 'urn:sg:skill-version:skill:demo@v1',
          resultPath: 'urn:sg:property:description',
          sourceConstraintComponent: 'sh:MinCountConstraintComponent',
          sourceShape: 'urn:policy:sim-description',
          message: 'description_required',
          severity: 'Violation' as const,
        },
      ],
      policy: {
        resolved: true,
        shapes_format: 'shacl-turtle',
        shapes_sha256: 'a'.repeat(64),
        engine: 'rdf-validate-shacl',
      },
    },
    {
      publication_urn: 'not-a-urn',
      found: false,
      conforms: false,
      failures: ['INVALID_PUBLICATION_URN'],
      violations: [],
    },
  ],
};

const ontologyPackage = {
  artifact_urn: `urn:sg:artifact:sha256:${'b'.repeat(64)}`,
  sha256: 'b'.repeat(64),
  ontology_version: 'skill-area/v1',
  superseded_by_ontology_versions: [],
  ontology_kind: 'skill_area' as const,
  ontology_format: 'legacy-json-v1' as const,
  reasoning_profile: 'signet-owl-profile-v1' as const,
  normalized_axiom_counts: {
    concepts: 1,
    subclass_relationships: 0,
    disjoint_pairs: 0,
    equivalences: 0,
    subclass_expressions: 0,
  },
  imports: [],
  canonical_rdf_sha256: 'c'.repeat(64),
  canonical_rdf_artifact_urn: `urn:sg:artifact:sha256:${'c'.repeat(64)}`,
  created_by: 'alice',
  created_at: '2026-12-20T00:00:00.000Z',
  description: 'example ontology',
  ontology: { kind: 'skill_area', concepts: [{ id: 'data-processing' }], disjoint: [] },
};

describe('governance package tool schemas', () => {
  it('validates policy package list/get inputs', () => {
    expect(RegistryListPolicyPackagesInputSchema.safeParse({}).success).toBe(true);
    for (const payload of [null, [], 'x', 1]) {
      expect(RegistryListPolicyPackagesInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const policy_version of ['policy/v1', 'x'.repeat(200)]) {
      expect(
        RegistryGetPolicyPackageInputSchema.safeParse({ policy_version }).success,
      ).toBe(true);
    }
    for (const payload of [
      {},
      { policy_version: '' },
      { policy_version: 'x'.repeat(201) },
      { policy_version: 1 },
      null,
    ]) {
      expect(RegistryGetPolicyPackageInputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('validates policy simulation inputs and outputs', () => {
    for (const payload of [
      { policy_version: 'policy/v1', publication_urns: ['urn:sg:skill-version:skill:x@v1'] },
      {
        policy_version: 'x'.repeat(200),
        publication_urns: Array.from({ length: 25 }, (_v, index) => `urn:${index}`),
      },
      { policy_version: 'policy/v1', publication_urns: ['x'.repeat(500)] },
    ]) {
      expect(RegistrySimulatePolicyPackageInputSchema.safeParse(payload).success).toBe(true);
    }
    for (const payload of [
      null,
      {},
      { policy_version: '', publication_urns: ['urn:1'] },
      { policy_version: 'x'.repeat(201), publication_urns: ['urn:1'] },
      { policy_version: 'policy/v1', publication_urns: [] },
      { policy_version: 'policy/v1', publication_urns: [''] },
      { policy_version: 'policy/v1', publication_urns: ['x'.repeat(501)] },
      { policy_version: 'policy/v1', publication_urns: [1] },
      {
        policy_version: 'policy/v1',
        publication_urns: Array.from({ length: 26 }, (_v, index) => `urn:${index}`),
      },
    ]) {
      expect(
        RegistrySimulatePolicyPackageInputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(false);
    }
    expect(RegistrySimulatePolicyPackageOutputSchema.safeParse(simulation).success).toBe(true);
    expect(
      RegistrySimulatePolicyPackageOutputSchema.safeParse({
        ...simulation,
        policy_package_sha256: null,
        conforms: true,
        targets: [],
      }).success,
    ).toBe(true);
    for (const payload of [
      null,
      {},
      { ...simulation, policy_version: 1 },
      { ...simulation, policy_package_sha256: undefined },
      { ...simulation, conforms: 'false' },
      { ...simulation, targets: [{ ...simulation.targets[0]!, entity_type: 'OTHER' }] },
      {
        ...simulation,
        targets: [
          {
            ...simulation.targets[0]!,
            violations: [{ ...simulation.targets[0]!.violations[0]!, severity: 'Fatal' }],
          },
        ],
      },
      {
        ...simulation,
        targets: [{ ...simulation.targets[0]!, policy: { resolved: 'yes' } }],
      },
    ]) {
      expect(RegistrySimulatePolicyPackageOutputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('validates ontology package list/get inputs', () => {
    expect(RegistryListOntologyPackagesInputSchema.safeParse({}).success).toBe(true);
    for (const payload of [null, [], 'x', 1]) {
      expect(RegistryListOntologyPackagesInputSchema.safeParse(payload).success).toBe(false);
    }
    for (const ontology_version of ['skill-area/v1', 'x'.repeat(200)]) {
      expect(
        RegistryGetOntologyPackageInputSchema.safeParse({ ontology_version }).success,
      ).toBe(true);
    }
    for (const payload of [
      {},
      { ontology_version: '' },
      { ontology_version: 'x'.repeat(201) },
      { ontology_version: 1 },
      null,
    ]) {
      expect(RegistryGetOntologyPackageInputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('parses policy package outputs and rejects malformed outputs', () => {
    expect(
      RegistryListPolicyPackagesOutputSchema.safeParse({ policy_packages: [] }).success,
    ).toBe(true);
    expect(
      RegistryListPolicyPackagesOutputSchema.safeParse({
        policy_packages: [
          policyPackage,
          { ...policyPackage, gates: null },
          {
            ...policyPackage,
            reclamation_approval: {
              quorum: 2,
              require_signed_approvals: true,
              allowed_approver_key_refs: ['kms://gc/bob'],
            },
          },
          {
            ...policyPackage,
            recertification_renewal: {
              auto_renew: true,
              max_certifications_per_run: 10,
              minimum_days_since_certified: 30,
              require_review: true,
              allowed_entities: ['skill'],
              expiry_window_days: 14,
              allow_ontology_drift: false,
            },
          },
        ],
      }).success,
    ).toBe(true);
    expect(
      RegistryGetPolicyPackageOutputSchema.safeParse({
        ...policyPackage,
        description: undefined,
        shapes: null,
        gates: null,
      }).success,
    ).toBe(true);

    for (const payload of [
      null,
      {},
      { ...policyPackage, shapes_format: 'unknown' },
      { ...policyPackage, gates: { ...policyPackage.gates, require_sbom: 'false' } },
      { ...policyPackage, gates: { ...policyPackage.gates, required_ontology_version: undefined } },
      { ...policyPackage, sha256: undefined },
      { ...policyPackage, policy_version: 1 },
      { ...policyPackage, reclamation_approval: { quorum: 0, require_signed_approvals: true } },
      { ...policyPackage, reclamation_approval: { quorum: 1, require_signed_approvals: 'yes' } },
      {
        ...policyPackage,
        recertification_renewal: {
          ...{
            auto_renew: true,
            minimum_days_since_certified: 0,
            require_review: false,
            allowed_entities: ['skill'],
            allow_ontology_drift: false,
          },
          auto_renew: 'yes',
        },
      },
      {
        ...policyPackage,
        recertification_renewal: {
          auto_renew: true,
          minimum_days_since_certified: 0,
          require_review: false,
          allowed_entities: ['workspace'],
          allow_ontology_drift: false,
        },
      },
    ]) {
      expect(RegistryGetPolicyPackageOutputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [{}, { policy_packages: [{}] }, { policy_packages: null }]) {
      expect(RegistryListPolicyPackagesOutputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('parses ontology package outputs and rejects malformed outputs', () => {
    expect(
      RegistryListOntologyPackagesOutputSchema.safeParse({ ontology_packages: [] }).success,
    ).toBe(true);
    expect(
      RegistryListOntologyPackagesOutputSchema.safeParse({
        ontology_packages: [
          ontologyPackage,
          {
            ...ontologyPackage,
            ontology_version: 'skill-area/v2',
            supersedes_ontology_version: 'skill-area/v1',
            ontology_format: 'owl-turtle',
            ontology: null,
          },
          {
            ...ontologyPackage,
            ontology_version: 'skill-area/v3',
            ontology_format: 'owl-turtle',
            reasoning_profile: 'signet-owl-profile-v3',
            imports: [`skill-area/v1@sha256:${'b'.repeat(64)}`],
          },
          {
            ...ontologyPackage,
            ontology_version: 'skill-area/v4',
            ontology_format: 'owl-turtle',
            reasoning_profile: 'signet-owl-profile-v4',
            normalized_axiom_counts: {
              ...ontologyPackage.normalized_axiom_counts,
              properties: 1,
              property_restrictions: 1,
            },
            imports: [],
          },
          {
            ...ontologyPackage,
            ontology_version: 'skill-area/v5',
            ontology_format: 'owl-turtle',
            reasoning_profile: 'signet-owl-profile-v5',
            imports: [],
          },
          {
            ...ontologyPackage,
            ontology_version: 'skill-area/v6',
            ontology_format: 'owl-turtle',
            reasoning_profile: 'signet-owl-profile-v6',
            imports: [`skill-area/v1@sha256:${'b'.repeat(64)}`],
            normalized_axiom_counts: {
              ...ontologyPackage.normalized_axiom_counts,
              properties: 1,
            },
          },
          {
            ...ontologyPackage,
            ontology_version: 'skill-area/v7',
            ontology_format: 'owl-turtle',
            reasoning_profile: 'signet-owl-profile-v7',
            imports: [],
            normalized_axiom_counts: {
              ...ontologyPackage.normalized_axiom_counts,
              properties: 1,
              property_restrictions: 1,
            },
          },
          {
            ...ontologyPackage,
            ontology_version: 'skill-area/v8',
            ontology_format: 'owl-turtle',
            reasoning_profile: 'signet-owl-profile-v8',
            imports: [],
            normalized_axiom_counts: {
              ...ontologyPackage.normalized_axiom_counts,
              properties: 2,
              property_restrictions: 0,
            },
          },
          {
            ...ontologyPackage,
            ontology_version: 'skill-area/v9',
            ontology_format: 'owl-turtle',
            reasoning_profile: 'signet-owl-profile-v9',
            imports: [],
            normalized_axiom_counts: {
              ...ontologyPackage.normalized_axiom_counts,
              properties: 3,
              property_restrictions: 0,
            },
          },
          {
            ...ontologyPackage,
            ontology_version: 'skill-area/v10',
            ontology_format: 'owl-turtle',
            reasoning_profile: 'signet-owl-profile-v10',
            imports: [],
            normalized_axiom_counts: {
              ...ontologyPackage.normalized_axiom_counts,
              properties: 1,
              property_restrictions: 2,
            },
          },
          {
            ...ontologyPackage,
            ontology_version: 'skill-area/v11',
            ontology_format: 'owl-turtle',
            reasoning_profile: 'signet-owl-profile-v11',
            imports: [],
            normalized_axiom_counts: {
              ...ontologyPackage.normalized_axiom_counts,
              properties: 1,
              property_restrictions: 1,
            },
          },
          {
            ...ontologyPackage,
            ontology_version: 'skill-area/v12',
            ontology_format: 'owl-turtle',
            reasoning_profile: 'signet-owl-profile-v12',
            imports: [],
            normalized_axiom_counts: {
              ...ontologyPackage.normalized_axiom_counts,
              properties: 2,
              property_restrictions: 1,
              individuals: 3,
              individual_assertions: 2,
              class_keys: 1,
            },
          },
        ],
      }).success,
    ).toBe(true);
    expect(
      RegistryGetOntologyPackageOutputSchema.safeParse({
        ...ontologyPackage,
        description: undefined,
        ontology: null,
      }).success,
    ).toBe(true);

    for (const payload of [
      null,
      {},
      { ...ontologyPackage, ontology_kind: 'unknown' },
      { ...ontologyPackage, ontology_format: 'rdf' },
      { ...ontologyPackage, reasoning_profile: 'unsupported' },
      { ...ontologyPackage, normalized_axiom_counts: undefined },
      { ...ontologyPackage, imports: undefined },
      { ...ontologyPackage, superseded_by_ontology_versions: undefined },
      { ...ontologyPackage, canonical_rdf_artifact_urn: 1 },
      { ...ontologyPackage, ontology_version: 1 },
    ]) {
      expect(RegistryGetOntologyPackageOutputSchema.safeParse(payload).success).toBe(false);
    }
    for (const payload of [{}, { ontology_packages: [{}] }, { ontology_packages: null }]) {
      expect(RegistryListOntologyPackagesOutputSchema.safeParse(payload).success).toBe(false);
    }
  });

  it('emits JSON Schema for every package tool contract', () => {
    for (const [input, output] of [
      [RegistryListPolicyPackagesInputSchema, RegistryListPolicyPackagesOutputSchema],
      [RegistryGetPolicyPackageInputSchema, RegistryGetPolicyPackageOutputSchema],
      [RegistrySimulatePolicyPackageInputSchema, RegistrySimulatePolicyPackageOutputSchema],
      [RegistryListOntologyPackagesInputSchema, RegistryListOntologyPackagesOutputSchema],
      [RegistryGetOntologyPackageInputSchema, RegistryGetOntologyPackageOutputSchema],
    ] as const) {
      expect(z.toJSONSchema(input)).toBeTypeOf('object');
      expect(z.toJSONSchema(output)).toBeTypeOf('object');
    }
  });
});

describe('governance package tool registry metadata', () => {
  it('registers five READ_ONLY version 1.0.0 tools between advisories and ontology current', () => {
    const registry = ToolRegistry.buildDefault();
    const names = registry.list().map((entry) => entry.name);
    const getAdvisory = names.indexOf('registry.get_advisory');
    const expected = [
      'registry.list_policy_packages',
      'registry.get_policy_package',
      'registry.simulate_policy_package',
      'registry.list_ontology_packages',
      'registry.get_ontology_package',
    ] as const;
    expect(expected.map((name) => names.indexOf(name))).toEqual([
      getAdvisory + 1,
      getAdvisory + 2,
      getAdvisory + 3,
      getAdvisory + 4,
      getAdvisory + 5,
    ]);
    expect(names.indexOf('registry.get_ontology_current')).toBe(getAdvisory + 10);
    for (const name of expected) {
      const tool = registry.get(name);
      expect(tool?.version, name).toBe('1.0.0');
      expect(tool?.risk_tier, name).toBe('READ_ONLY');
      const description = tool?.description.toLowerCase() ?? '';
      expect(description).toContain('read-only');
      expect(description).toContain('no writes');
    }
    expect(registry.get('registry.get_policy_package')?.description).toContain(
      'POLICY_PACKAGE_NOT_FOUND',
    );
    expect(registry.get('registry.simulate_policy_package')?.description).toContain(
      'zero lifecycle side effects',
    );
    expect(registry.get('registry.get_ontology_package')?.description).toContain(
      'ONTOLOGY_PACKAGE_NOT_FOUND',
    );
  });
});

function makeConnector(overrides: Record<string, unknown>) {
  const service = overrides as unknown as RegistryService;
  return new RegistryServiceConnector(service, new RegistryReadGate(service, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector governance package reads', () => {
  it('lists and gets policy packages and maps missing packages', async () => {
    const listPolicyPackages = vi.fn(async () => ({ policy_packages: [policyPackage] }));
    const getPolicyPackage = vi.fn(async () => policyPackage);
    const connector = makeConnector({ listPolicyPackages, getPolicyPackage });

    await expect(connector.listPolicyPackages({}, ctx)).resolves.toEqual({
      policy_packages: [policyPackage],
    });
    expect(listPolicyPackages).toHaveBeenCalledWith();
    await expect(
      connector.getPolicyPackage({ policy_version: 'policy/v1' }, ctx),
    ).resolves.toEqual(policyPackage);
    expect(getPolicyPackage).toHaveBeenCalledWith({ policy_version: 'policy/v1' });

    const missing = makeConnector({ getPolicyPackage: vi.fn(async () => null) });
    await expect(
      missing.getPolicyPackage({ policy_version: 'missing' }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.PolicyPackageNotFound,
      httpStatus: 404,
      safeMessage: 'Policy package not found.',
    });
  });

  it('forwards policy simulation and maps missing/invalid policy errors', async () => {
    const simulatePolicyPackage = vi.fn(async () => simulation);
    const connector = makeConnector({ simulatePolicyPackage });
    const input = {
      policy_version: 'policy/v1',
      publication_urns: ['urn:sg:skill-version:skill:demo@v1', 'not-a-urn'],
    };
    await expect(connector.simulatePolicyPackage(input, ctx)).resolves.toEqual(simulation);
    expect(simulatePolicyPackage).toHaveBeenCalledWith({
      policy_version: 'policy/v1',
      publication_urns: input.publication_urns,
    });

    for (const [code, mappedCode, mappedStatus, message] of [
      [
        'POLICY_PACKAGE_NOT_FOUND',
        ErrorCode.PolicyPackageNotFound,
        404,
        'Policy package not found.',
      ],
      [
        'POLICY_PACKAGE_INVALID',
        ErrorCode.PolicyPackageInvalid,
        400,
        'Policy package is invalid.',
      ],
    ] as const) {
      const failing = makeConnector({
        simulatePolicyPackage: vi.fn(async () => {
          throw new RegistryCoreError(code, 'simulation failed');
        }),
      });
      await expect(failing.simulatePolicyPackage(input, ctx)).rejects.toMatchObject({
        code: mappedCode,
        httpStatus: mappedStatus,
        safeMessage: message,
      });
    }
  });

  it('lists and gets ontology packages and maps missing/invalid packages', async () => {
    const listOntologyPackages = vi.fn(async () => ({ ontology_packages: [ontologyPackage] }));
    const getOntologyPackage = vi.fn(async () => ontologyPackage);
    const connector = makeConnector({ listOntologyPackages, getOntologyPackage });

    await expect(connector.listOntologyPackages({}, ctx)).resolves.toEqual({
      ontology_packages: [ontologyPackage],
    });
    expect(listOntologyPackages).toHaveBeenCalledWith();
    await expect(
      connector.getOntologyPackage({ ontology_version: 'skill-area/v1' }, ctx),
    ).resolves.toEqual(ontologyPackage);
    expect(getOntologyPackage).toHaveBeenCalledWith({ ontology_version: 'skill-area/v1' });

    const missing = makeConnector({ getOntologyPackage: vi.fn(async () => null) });
    await expect(
      missing.getOntologyPackage({ ontology_version: 'missing' }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.OntologyPackageNotFound,
      httpStatus: 404,
      safeMessage: 'Ontology package not found.',
    });

    const invalid = makeConnector({
      getOntologyPackage: vi.fn(async () => {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', 'bad package');
      }),
    });
    await expect(
      invalid.getOntologyPackage({ ontology_version: 'bad' }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.OntologyPackageInvalid,
      httpStatus: 400,
      safeMessage: 'Ontology package is invalid.',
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

describe('InMemoryRegistryConnector governance package reads', () => {
  it('lists empty packages and maps missing package reads', async () => {
    const graph = new InMemoryGraphStore();
    const connector = new InMemoryRegistryConnector(
      { graph, cas: memoryCas() },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    await expect(connector.listPolicyPackages({}, ctx)).resolves.toEqual({ policy_packages: [] });
    await expect(connector.listOntologyPackages({}, ctx)).resolves.toEqual({
      ontology_packages: [],
    });
    await expect(
      connector.getPolicyPackage({ policy_version: 'missing' }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.PolicyPackageNotFound });
    await expect(
      connector.getOntologyPackage({ ontology_version: 'missing' }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.OntologyPackageNotFound });
  });

  it('round-trips seeded policy and ontology packages through the output schemas', async () => {
    const graph = new InMemoryGraphStore();
    const cas = memoryCas();
    const service = new DefaultRegistryService({ graph, cas });
    const connector = new InMemoryRegistryConnector(
      { graph, cas },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );

    const legacyShape = (id: string) => ({
      shapes: [{ id, target: { entity_type: 'SKILL_VERSION' } }],
      require_human_review: true,
    });
    await service.createPolicyPackage({
      policy_version: 'policy/v2',
      author: 'bob',
      shapes: legacyShape('policy/v2'),
    });
    await service.createPolicyPackage({
      policy_version: 'policy/v1',
      author: 'alice',
      shapes: legacyShape('policy/v1'),
      description: 'first policy',
    });

    const area = (extraParent = false) => ({
      kind: 'skill_area' as const,
      concepts: [
        { id: 'data-processing', label: 'Data Processing' },
        ...(extraParent
          ? [{ id: 'pii-handling', parents: ['data-processing'] }]
          : []),
      ],
      disjoint: [],
    });
    await service.createOntologyPackage({
      ontology_version: 'skill-area/v1',
      author: 'alice',
      ontology: area(),
    });
    await service.createOntologyPackage({
      ontology_version: 'skill-area/v2',
      supersedes_ontology_version: 'skill-area/v1',
      author: 'bob',
      ontology: area(true),
      description: 'successor',
    });

    const policies = RegistryListPolicyPackagesOutputSchema.parse(
      await connector.listPolicyPackages({}, ctx),
    );
    expect(policies.policy_packages.map((pkg) => pkg.policy_version)).toEqual([
      'policy/v1',
      'policy/v2',
    ]);
    expect(policies.policy_packages[0]).toMatchObject({
      created_by: 'alice',
      description: 'first policy',
      shapes_format: 'legacy-json-v1',
      gates: {
        require_human_review: true,
        require_validation: false,
        required_ontology_version: null,
      },
    });
    expect(
      RegistryGetPolicyPackageOutputSchema.parse(
        await connector.getPolicyPackage({ policy_version: 'policy/v2' }, ctx),
      ),
    ).toMatchObject({ policy_version: 'policy/v2', created_by: 'bob' });

    const ontologies = RegistryListOntologyPackagesOutputSchema.parse(
      await connector.listOntologyPackages({}, ctx),
    );
    expect(ontologies.ontology_packages.map((pkg) => pkg.ontology_version)).toEqual([
      'skill-area/v1',
      'skill-area/v2',
    ]);
    expect(ontologies.ontology_packages[0]).toMatchObject({
      ontology_kind: 'skill_area',
      ontology_format: 'legacy-json-v1',
      superseded_by_ontology_versions: ['skill-area/v2'],
    });
    expect(ontologies.ontology_packages[0]).not.toHaveProperty(
      'supersedes_ontology_version',
    );
    expect(ontologies.ontology_packages[1]).toMatchObject({
      supersedes_ontology_version: 'skill-area/v1',
      superseded_by_ontology_versions: [],
      description: 'successor',
    });
    expect(
      RegistryGetOntologyPackageOutputSchema.parse(
        await connector.getOntologyPackage({ ontology_version: 'skill-area/v2' }, ctx),
      ),
    ).toMatchObject({
      supersedes_ontology_version: 'skill-area/v1',
      ontology: { concepts: [{ id: 'data-processing' }, { id: 'pii-handling' }] },
    });
  });

  it('simulates a registered policy against found and missing targets without side effects', async () => {
    const graph = new InMemoryGraphStore();
    const cas = memoryCas();
    const service = new DefaultRegistryService({ graph, cas });
    const connector = new InMemoryRegistryConnector(
      { graph, cas },
      new RegistryReadGate({} as unknown as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    await service.createPolicyPackage({
      policy_version: 'policy/sim/v1',
      author: 'alice',
      shapes: {
        shapes: [{ id: 'policy/sim/v1', target: { entity_type: 'SKILL_VERSION' } }],
      },
    });
    const versionUrnValue = skillVersionUrn('skill:sim', 1);
    await graph.upsertNode({
      urn: versionUrnValue,
      entity_type: 'SKILL_VERSION',
      properties: { skill_key: 'skill:sim', version: 1, lifecycle_status: 'draft' },
    });
    const beforeNode = await graph.getNode(versionUrnValue);
    const beforeTasks = (await graph.listNodesByType('TASK')).length;
    const beforeArtifacts = (await graph.listNodesByType('ARTIFACT')).length;

    const result = RegistrySimulatePolicyPackageOutputSchema.parse(
      await connector.simulatePolicyPackage(
        {
          policy_version: 'policy/sim/v1',
          publication_urns: [
            versionUrnValue,
            'not-a-urn',
            'urn:sg:skill-version:skill:missing@v1',
          ],
        },
        ctx,
      ),
    );
    expect(result.policy_version).toBe('policy/sim/v1');
    expect(result.policy_package_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(result.conforms).toBe(false);
    expect(result.targets).toHaveLength(3);
    expect(result.targets[0]).toMatchObject({
      publication_urn: versionUrnValue,
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:sim',
      version: 1,
      found: true,
      conforms: true,
      failures: [],
      violations: [],
      policy: { resolved: true, shapes_format: 'legacy-json-v1' },
    });
    expect(result.targets[1]).toMatchObject({
      publication_urn: 'not-a-urn',
      found: false,
      conforms: false,
      failures: ['INVALID_PUBLICATION_URN'],
      violations: [],
    });
    expect(result.targets[2]).toMatchObject({
      publication_urn: 'urn:sg:skill-version:skill:missing@v1',
      found: false,
      conforms: false,
      failures: ['PUBLICATION_NOT_FOUND'],
      violations: [],
    });
    expect((await graph.getNode(versionUrnValue))?.properties).toEqual(beforeNode?.properties);
    expect((await graph.listNodesByType('TASK')).length).toBe(beforeTasks);
    expect((await graph.listNodesByType('ARTIFACT')).length).toBe(beforeArtifacts);
    await expect(
      connector.simulatePolicyPackage(
        { policy_version: 'policy/missing', publication_urns: [versionUrnValue] },
        ctx,
      ),
    ).rejects.toMatchObject({
      code: ErrorCode.PolicyPackageNotFound,
      httpStatus: 404,
      safeMessage: 'Policy package not found.',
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

describe('ExecuteToolUseCase governance package dispatch', () => {
  const cases = [
    {
      tool_name: 'registry.list_policy_packages',
      connector_key: 'listPolicyPackages' as const,
      raw_input: {},
      result: { policy_packages: [policyPackage] },
    },
    {
      tool_name: 'registry.get_policy_package',
      connector_key: 'getPolicyPackage' as const,
      raw_input: { policy_version: 'policy/v1' },
      result: policyPackage,
    },
    {
      tool_name: 'registry.simulate_policy_package',
      connector_key: 'simulatePolicyPackage' as const,
      raw_input: { policy_version: 'policy/v1', publication_urns: ['urn:sg:skill-version:skill:demo@v1'] },
      result: simulation,
    },
    {
      tool_name: 'registry.list_ontology_packages',
      connector_key: 'listOntologyPackages' as const,
      raw_input: {},
      result: { ontology_packages: [ontologyPackage] },
    },
    {
      tool_name: 'registry.get_ontology_package',
      connector_key: 'getOntologyPackage' as const,
      raw_input: { ontology_version: 'skill-area/v1' },
      result: ontologyPackage,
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

  it('rejects invalid package lookup inputs before policy, connector, or audit', async () => {
    for (const [tool_name, raw_input] of [
      ['registry.get_policy_package', {}],
      ['registry.get_policy_package', { policy_version: '' }],
      ['registry.simulate_policy_package', {}],
      ['registry.simulate_policy_package', { policy_version: 'policy/v1', publication_urns: [] }],
      ['registry.simulate_policy_package', { policy_version: 'policy/v1', publication_urns: [''] }],
      [
        'registry.simulate_policy_package',
        {
          policy_version: 'policy/v1',
          publication_urns: Array.from({ length: 26 }, (_v, index) => `urn:${index}`),
        },
      ],
      ['registry.get_ontology_package', {}],
      ['registry.get_ontology_package', { ontology_version: 'x'.repeat(201) }],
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
      expect(connector.getPolicyPackage).not.toHaveBeenCalled();
      expect(connector.simulatePolicyPackage).not.toHaveBeenCalled();
      expect(connector.getOntologyPackage).not.toHaveBeenCalled();
    }
  });
});
