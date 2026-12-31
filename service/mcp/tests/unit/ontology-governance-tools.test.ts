import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import type { RegistryService } from '../../../registry/application/ports/registry-service.js';
import { RegistryCoreError } from '../../../registry/application/errors/registry-core-error.js';
import { CasIntegrityError } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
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
  RegistryGetOntologyCurrentInputSchema,
  RegistryGetOntologyCurrentOutputSchema,
} from '../../src/contracts/tools/registry-get-ontology-current.js';
import {
  RegistryGetOntologyDriftInputSchema,
  RegistryGetOntologyDriftOutputSchema,
} from '../../src/contracts/tools/registry-get-ontology-drift.js';
import {
  RegistryGetOntologyImpactInputSchema,
  RegistryGetOntologyImpactOutputSchema,
} from '../../src/contracts/tools/registry-get-ontology-impact.js';
import {
  RegistryGetPublishedOntologyImpactInputSchema,
  RegistryGetPublishedOntologyImpactOutputSchema,
} from '../../src/contracts/tools/registry-get-published-ontology-impact.js';
import {
  RegistryGetLatestPublishedOntologyImpactInputSchema,
  RegistryGetLatestPublishedOntologyImpactOutputSchema,
} from '../../src/contracts/tools/registry-get-latest-published-ontology-impact.js';
import { DomainError } from '../../src/domain/errors/domain-error.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const SHA_A = 'a'.repeat(64);
const SHA_B = 'b'.repeat(64);
const PUBLICATION_URN = 'urn:sg:skill-version:skill:ontology@v3';
const REPORT_URN = `urn:sg:artifact:sha256:${SHA_A}`;

const packageRef = {
  artifact_urn: `urn:sg:artifact:sha256:${SHA_A}`,
  sha256: SHA_A,
  ontology_version: 'skill-area/v1',
  ontology_kind: 'skill_area' as const,
  ontology_format: 'owl-turtle' as const,
  canonical_rdf_sha256: SHA_B,
};

const driftReport = {
  advisory: true as const,
  read_only: true as const,
  ontology_kind: 'skill_area' as const,
  status: 'compared' as const,
  base_ontology: packageRef,
  target_ontology: packageRef,
  target_source: 'explicit' as const,
  current_declaration_sha256: null,
  authoring_format_changed: false,
  semantic_digest_changed: false,
  drift_detected: false,
  changes: {
    added_concepts: [],
    removed_concepts: [],
    label_changes: [],
    added_parent_relationships: [],
    removed_parent_relationships: [],
    added_disjoint_pairs: [] as [string, string][],
    removed_disjoint_pairs: [] as [string, string][],
  },
  changes_truncated: false,
  change_counts: {
    added_concepts: 0,
    removed_concepts: 0,
    label_changes: 0,
    added_parent_relationships: 0,
    removed_parent_relationships: 0,
    added_disjoint_pairs: 0,
    removed_disjoint_pairs: 0,
  },
  changes_sha256: null,
};

const currentOutput = {
  ontology_current: [
    {
      ontology_kind: 'registry_shape' as const,
      status: 'undeclared' as const,
      current_declaration: null,
      current_ontology: null,
      history: [],
    },
    {
      ontology_kind: 'skill_area' as const,
      status: 'undeclared' as const,
      current_declaration: null,
      current_ontology: null,
      history: [],
    },
  ],
};

const impactOutput = {
  advisory: true as const,
  read_only: true as const,
  automatic_recertification: false as const,
  evaluated: false,
  ontology_kind: 'skill_area' as const,
  lifecycle: 'certified' as const,
  base_ontology_version: null,
  current: {
    ontology_kind: 'skill_area' as const,
    status: 'undeclared' as const,
    declaration_sha256: null,
    ontology_package: null,
  },
  counts: {
    scanned_count: 0,
    skipped_count: 0,
    unbound_count: 0,
    evidence_invalid_count: 0,
    evidence_mismatch_count: 0,
    aligned_count: 0,
    impacted_count: 0,
    unreadable_count: 0,
  },
  items: [],
  drift_reports: [],
  total: 0,
  limit: 25,
  offset: 0,
};

const publishedImpactOutput = {
  advisory: true as const,
  read_only: true as const,
  automatic_recertification: false as const,
  automatic_certification: false as const,
  assessment_scope: 'published_validation_report' as const,
  evidence_kind: 'validation_report' as const,
  evaluated: false,
  ontology_kind: 'skill_area' as const,
  target_source: 'current' as const,
  target_ontology: null,
  current: {
    ontology_kind: 'skill_area' as const,
    status: 'undeclared' as const,
    declaration_sha256: null,
    ontology_package: null,
  },
  item: null,
  drift_reports: [],
};

const latestPublishedImpactOutput = {
  advisory: true as const,
  read_only: true as const,
  automatic_recertification: false as const,
  automatic_certification: false as const,
  assessment_scope: 'published_validation_report' as const,
  evidence_kind: 'validation_report' as const,
  evaluated: false,
  selection: 'latest_strict_report_per_published_version' as const,
  ontology_kind: 'skill_area' as const,
  target_source: 'current' as const,
  target_ontology: null,
  current: {
    ontology_kind: 'skill_area' as const,
    status: 'undeclared' as const,
    declaration_sha256: null,
    ontology_package: null,
  },
  status: 'not_evaluated' as const,
  truncated: false,
  truncation: null,
  items: [],
  total: 0,
  limit: 50,
  offset: 0,
  scanned_versions: 0,
  versions_with_selected_report: 0,
  versions_without_strict_report: 0,
  candidate_reports: 0,
  verified_reports: 0,
  skipped_reports: 0,
  aligned_versions: 0,
  drift_detected_versions: 0,
  evidence_mismatch_versions: 0,
  ontology_unreadable_versions: 0,
  selection_sha256: SHA_A,
};

describe('ontology governance input/output schemas', () => {
  it('validates registry.get_ontology_current inputs and outputs', () => {
    expect(RegistryGetOntologyCurrentInputSchema.safeParse({}).success).toBe(true);
    for (const payload of [null, 'x', [], 1]) {
      expect(RegistryGetOntologyCurrentInputSchema.safeParse(payload).success).toBe(false);
    }
    expect(RegistryGetOntologyCurrentOutputSchema.safeParse(currentOutput).success).toBe(true);
  });

  it('validates registry.get_ontology_drift inputs and outputs', () => {
    expect(
      RegistryGetOntologyDriftInputSchema.safeParse({ base_ontology_version: 'skill-area/v1' }).success,
    ).toBe(true);
    expect(
      RegistryGetOntologyDriftInputSchema.safeParse({
        base_ontology_version: 'skill-area/v1',
        target_ontology_version: 'skill-area/v2',
      }).success,
    ).toBe(true);
    const invalid = [
      {},
      { base_ontology_version: '' },
      { base_ontology_version: 'x'.repeat(201) },
      { base_ontology_version: 1 },
      { base_ontology_version: 'skill-area/v1', target_ontology_version: '' },
      { base_ontology_version: 'skill-area/v1', target_ontology_version: 'x'.repeat(201) },
    ];
    for (const payload of invalid) {
      expect(RegistryGetOntologyDriftInputSchema.safeParse(payload).success, JSON.stringify(payload)).toBe(
        false,
      );
    }
    expect(RegistryGetOntologyDriftOutputSchema.safeParse(driftReport).success).toBe(true);
    expect(
      RegistryGetOntologyDriftOutputSchema.safeParse({
        ...driftReport,
        reasoning_profile_changed: true,
        changes: {
          ...driftReport.changes,
          alias_changes: [
            { concept_id: 'a', base_aliases: [], target_aliases: ['Alpha'] },
          ],
          added_subclass_expressions: [
            {
              class_id: 'guardian',
              expression: {
                type: 'union',
                operands: [
                  { type: 'class', id: 'person' },
                  {
                    type: 'restriction',
                    property: 'parentOf',
                    quantifier: 'some',
                    target: 'person',
                  },
                  { type: 'hasSelf', property: 'parentOf' },
                  {
                    type: 'cardinality',
                    property: 'parentOf',
                    kind: 'min',
                    value: 2,
                    target: 'person',
                  },
                ],
              },
            },
          ],
          added_properties: [
            { id: 'p', label: null, super_properties: [], domain: ['a'], range: [] },
          ],
          removed_properties: [],
          changed_properties: [
            {
              property_id: 'p',
              base: { id: 'p', label: null, super_properties: [], domain: ['a'], range: [] },
              target: {
                id: 'p',
                label: null,
                super_properties: [],
                equivalent_properties: ['q'],
                inverse_of: 'q',
                characteristics: ['functional', 'symmetric'],
                disjoint_properties: ['q'],
                property_chains: [['p', 'p']],
                domain: ['a'],
                range: ['b'],
              },
            },
          ],
        },
        change_counts: {
          ...driftReport.change_counts,
          alias_changes: 1,
          added_properties: 1,
          removed_properties: 0,
          changed_properties: 1,
          added_subclass_expressions: 1,
        },
      }).success,
    ).toBe(true);
    expect(
      RegistryGetOntologyDriftOutputSchema.safeParse({
        ...driftReport,
        changes: {
          ...driftReport.changes,
          changed_properties: [
            {
              property_id: 'p',
              base: { id: 'p', label: null, super_properties: [], domain: ['a'], range: [] },
              target: {
                id: 'p',
                label: null,
                super_properties: [],
                characteristics: ['not-a-characteristic'],
                domain: ['a'],
                range: ['b'],
              },
            },
          ],
        },
      }).success,
    ).toBe(false);
  });

  it('validates registry.get_ontology_impact inputs and outputs', () => {
    expect(RegistryGetOntologyImpactInputSchema.safeParse({}).success).toBe(true);
    expect(
      RegistryGetOntologyImpactInputSchema.safeParse({
        ontology_kind: 'registry_shape',
        lifecycle: 'all',
        entity_type: 'agent',
        base_ontology_version: 'skill-area/v1',
        limit: 200,
        offset: 0,
      }).success,
    ).toBe(true);
    const invalid = [
      { ontology_kind: 'domain' },
      { lifecycle: 'published' },
      { entity_type: 'skill_version' },
      { base_ontology_version: '' },
      { base_ontology_version: 'x'.repeat(201) },
      { limit: 0 },
      { limit: 201 },
      { limit: 1.5 },
      { offset: -1 },
      { offset: 1.5 },
    ];
    for (const payload of invalid) {
      expect(RegistryGetOntologyImpactInputSchema.safeParse(payload).success, JSON.stringify(payload)).toBe(
        false,
      );
    }
    expect(RegistryGetOntologyImpactOutputSchema.safeParse(impactOutput).success).toBe(true);
    expect(
      RegistryGetOntologyImpactOutputSchema.safeParse({
        ...impactOutput,
        ontology_kind: 'registry_shape',
        current: { ...impactOutput.current, ontology_kind: 'registry_shape' },
      }).success,
    ).toBe(true);
  });

  it('validates registry.get_published_ontology_impact inputs and outputs', () => {
    expect(
      RegistryGetPublishedOntologyImpactInputSchema.safeParse({
        publication_urn: PUBLICATION_URN,
        validation_report_artifact_urn: REPORT_URN,
      }).success,
    ).toBe(true);
    expect(
      RegistryGetPublishedOntologyImpactInputSchema.safeParse({
        ontology_kind: 'registry_shape',
        publication_urn: 'urn:sg:agent-version:agent:review@v1',
        validation_report_artifact_urn: REPORT_URN,
        target_ontology_version: 'shape/v2',
      }).success,
    ).toBe(true);
    const invalid = [
      { publication_urn: PUBLICATION_URN },
      { validation_report_artifact_urn: REPORT_URN },
      { publication_urn: 'not-a-publication-urn', validation_report_artifact_urn: REPORT_URN },
      { publication_urn: 'urn:sg:skill:skill:ontology@v1', validation_report_artifact_urn: REPORT_URN },
      { publication_urn: 'urn:sg:skill-version:skill:ontology@v0', validation_report_artifact_urn: REPORT_URN },
      { publication_urn: `urn:sg:skill-version:skill:${'x'.repeat(513)}@v1`, validation_report_artifact_urn: REPORT_URN },
      { publication_urn: PUBLICATION_URN, validation_report_artifact_urn: 'urn:sg:artifact:sha256:bad' },
      {
        publication_urn: PUBLICATION_URN,
        validation_report_artifact_urn: `urn:sg:artifact:sha256:${SHA_A.toUpperCase()}`,
      },
      {
        publication_urn: PUBLICATION_URN,
        validation_report_artifact_urn: REPORT_URN,
        target_ontology_version: '',
      },
      {
        publication_urn: PUBLICATION_URN,
        validation_report_artifact_urn: REPORT_URN,
        target_ontology_version: 'x'.repeat(201),
      },
      {
        ontology_kind: 'domain',
        publication_urn: PUBLICATION_URN,
        validation_report_artifact_urn: REPORT_URN,
      },
    ];
    for (const payload of invalid) {
      expect(
        RegistryGetPublishedOntologyImpactInputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(false);
    }
    expect(RegistryGetPublishedOntologyImpactOutputSchema.safeParse(publishedImpactOutput).success).toBe(
      true,
    );
    expect(
      RegistryGetPublishedOntologyImpactOutputSchema.safeParse({
        ...publishedImpactOutput,
        ontology_kind: 'registry_shape',
        current: { ...publishedImpactOutput.current, ontology_kind: 'registry_shape' },
      }).success,
    ).toBe(true);
    expect(
      RegistryGetPublishedOntologyImpactOutputSchema.safeParse({
        ...publishedImpactOutput,
        evaluated: true,
        item: {
          publication_urn: PUBLICATION_URN,
          entity_type: 'SKILL_VERSION',
          logical_key: 'skill:ontology',
          version: 3,
          lifecycle_status: 'deprecated',
          published_at: null,
          version_ontology_version: null,
          version_policy_version: null,
          validation_policy_version: 'policy/v1',
          validation_policy_package_artifact_urn: `urn:sg:artifact:sha256:${SHA_A}`,
          validation_policy_package_sha256: SHA_A,
          bound_ontology_version: 'skill-area/v1',
          validated_at: '2026-01-01T00:00:00.000Z',
          validation_evidence_artifact_urn: `urn:sg:artifact:sha256:${SHA_B}`,
          validation_evidence_sha256: SHA_B,
          binding_source: 'exact_validation_report_snapshot',
          assessment: 'drift_detected',
          reasons: ['operator_current_ontology_differs'],
          drift_ref: { bound_ontology_version: 'skill-area/v1', changes_sha256: SHA_A },
        },
      }).success,
    ).toBe(true);
  });

  it('validates registry.get_latest_published_ontology_impact inputs and outputs', () => {
    expect(RegistryGetLatestPublishedOntologyImpactInputSchema.safeParse({}).success).toBe(true);
    expect(
      RegistryGetLatestPublishedOntologyImpactInputSchema.safeParse({
        ontology_kind: 'registry_shape',
        target_ontology_version: 'shape/v2',
        entity_type: 'agent',
        limit: 200,
        offset: 0,
      }).success,
    ).toBe(true);
    const invalid = [
      { ontology_kind: 'domain' },
      { entity_type: 'workspace' },
      { target_ontology_version: '' },
      { target_ontology_version: 'x'.repeat(201) },
      { limit: 0 },
      { limit: 201 },
      { limit: 1.5 },
      { offset: -1 },
      { offset: 100_001 },
    ];
    for (const payload of invalid) {
      expect(
        RegistryGetLatestPublishedOntologyImpactInputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(false);
    }
    expect(
      RegistryGetLatestPublishedOntologyImpactOutputSchema.safeParse(latestPublishedImpactOutput)
        .success,
    ).toBe(true);
    expect(
      RegistryGetLatestPublishedOntologyImpactOutputSchema.safeParse({
        ...latestPublishedImpactOutput,
        evaluated: true,
        status: 'complete',
        total: 1,
        versions_with_selected_report: 1,
        candidate_reports: 1,
        verified_reports: 1,
        aligned_versions: 1,
        items: [
          {
            publication_urn: PUBLICATION_URN,
            entity_type: 'SKILL_VERSION',
            logical_key: 'skill:ontology',
            version: 3,
            lifecycle_status: 'published',
            published_at: null,
            version_ontology_version: null,
            version_policy_version: null,
            validation_policy_version: 'policy/v1',
            validation_policy_package_artifact_urn: `urn:sg:artifact:sha256:${SHA_A}`,
            validation_policy_package_sha256: SHA_A,
            bound_ontology_version: 'skill-area/v1',
            validated_at: '2026-01-01T00:00:00.000Z',
            validation_evidence_artifact_urn: `urn:sg:artifact:sha256:${SHA_B}`,
            validation_evidence_sha256: SHA_B,
            binding_source: 'exact_validation_report_snapshot',
            assessment: 'aligned',
            reasons: ['operator_current_ontology_aligned'],
            drift_ref: null,
            selection_basis: 'latest_strict_report_by_validated_at_then_artifact_urn',
            candidate_reports: 1,
            skipped_reports: 0,
          },
        ],
      }).success,
    ).toBe(true);
    for (const bad of [
      { ...latestPublishedImpactOutput, status: 'bogus' },
      { ...latestPublishedImpactOutput, selection_sha256: 'not-a-digest' },
      { ...latestPublishedImpactOutput, truncation: { reason: 'x', budget: -1, observed: 0 } },
    ]) {
      expect(
        RegistryGetLatestPublishedOntologyImpactOutputSchema.safeParse(bad).success,
      ).toBe(false);
    }
  });

  it('emits JSON Schema for every input and output schema (MCP Inspector portability surface)', () => {
    const schemas = [
      RegistryGetOntologyCurrentInputSchema,
      RegistryGetOntologyCurrentOutputSchema,
      RegistryGetOntologyDriftInputSchema,
      RegistryGetOntologyDriftOutputSchema,
      RegistryGetOntologyImpactInputSchema,
      RegistryGetOntologyImpactOutputSchema,
      RegistryGetPublishedOntologyImpactInputSchema,
      RegistryGetPublishedOntologyImpactOutputSchema,
      RegistryGetLatestPublishedOntologyImpactInputSchema,
      RegistryGetLatestPublishedOntologyImpactOutputSchema,
    ];
    for (const schema of schemas) {
      const json = z.toJSONSchema(schema);
      expect(json).toBeTypeOf('object');
      expect(json.type ?? json.anyOf).toBeDefined();
    }
  });
});

describe('ontology governance tool registry metadata', () => {
  it('registers all five tools as READ_ONLY version 1.0.0 with advisory descriptions', () => {
    const registry = ToolRegistry.buildDefault();
    const expected = [
      'registry.get_ontology_current',
      'registry.get_ontology_drift',
      'registry.get_ontology_impact',
      'registry.get_published_ontology_impact',
      'registry.get_latest_published_ontology_impact',
    ];
    for (const name of expected) {
      const tool = registry.get(name);
      expect(tool, name).toBeDefined();
      expect(tool?.version).toBe('1.0.0');
      expect(tool?.risk_tier).toBe('READ_ONLY');
      expect(tool?.description.toLowerCase()).toContain('read-only');
      expect(tool?.description.toLowerCase()).toContain('advisory');
    }
    expect(registry.get('registry.get_ontology_current')?.description.toLowerCase()).toContain('fails closed');
    expect(registry.get('registry.get_ontology_drift')?.description.toLowerCase()).toContain(
      'never fall back',
    );
    expect(registry.get('registry.get_published_ontology_impact')?.description.toLowerCase()).toContain(
      'never infers',
    );
    expect(registry.get('registry.get_published_ontology_impact')?.description.toLowerCase()).toContain(
      'registry_shape',
    );
    expect(
      registry.get('registry.get_latest_published_ontology_impact')?.description.toLowerCase(),
    ).toContain('truncation');
    expect(
      registry.get('registry.get_latest_published_ontology_impact')?.description.toLowerCase(),
    ).toContain('concurrent_modification');
  });
});

function makeConnector(service: Partial<RegistryService>) {
  const stub = service as RegistryService;
  return new RegistryServiceConnector(stub, new RegistryReadGate(stub, REGISTRY_READ_GATE_OFF));
}

describe('RegistryServiceConnector ontology governance reads', () => {
  it('forwards get_ontology_current and returns the output unchanged', async () => {
    const listOntologyCurrentDeclarations = vi.fn(async () => currentOutput);
    const connector = makeConnector({ listOntologyCurrentDeclarations });

    const out = await connector.getOntologyCurrent({}, ctx);

    expect(listOntologyCurrentDeclarations).toHaveBeenCalledTimes(1);
    expect(listOntologyCurrentDeclarations).toHaveBeenCalledWith();
    expect(out).toBe(currentOutput);
  });

  it('forwards get_ontology_drift with optional-field omission', async () => {
    const getOntologyDrift = vi.fn(async () => driftReport);
    const connector = makeConnector({ getOntologyDrift });

    const out = await connector.getOntologyDrift({ base_ontology_version: 'skill-area/v1' }, ctx);
    expect(out).toBe(driftReport);
    expect(getOntologyDrift).toHaveBeenLastCalledWith({ base_ontology_version: 'skill-area/v1' });

    await connector.getOntologyDrift(
      { base_ontology_version: 'skill-area/v1', target_ontology_version: 'skill-area/v2' },
      ctx,
    );
    expect(getOntologyDrift).toHaveBeenLastCalledWith({
      base_ontology_version: 'skill-area/v1',
      target_ontology_version: 'skill-area/v2',
    });
  });

  it('forwards get_ontology_impact with default skill_area or explicit registry_shape and omits unspecified optionals', async () => {
    const getOntologyRecertificationImpact = vi.fn(async () => impactOutput);
    const connector = makeConnector({ getOntologyRecertificationImpact });

    const out = await connector.getOntologyImpact({}, ctx);
    expect(out).toBe(impactOutput);
    expect(getOntologyRecertificationImpact).toHaveBeenLastCalledWith({ ontology_kind: 'skill_area' });

    await connector.getOntologyImpact(
      {
        ontology_kind: 'registry_shape',
        lifecycle: 'deprecated',
        entity_type: 'skill',
        base_ontology_version: 'skill-area/v1',
        limit: 10,
        offset: 5,
      },
      ctx,
    );
    expect(getOntologyRecertificationImpact).toHaveBeenLastCalledWith({
      ontology_kind: 'registry_shape',
      lifecycle: 'deprecated',
      entity_type: 'skill',
      base_ontology_version: 'skill-area/v1',
      limit: 10,
      offset: 5,
    });
  });

  it('forwards get_published_ontology_impact with optional-field omission', async () => {
    const getPublishedOntologyImpact = vi.fn(async () => publishedImpactOutput);
    const connector = makeConnector({ getPublishedOntologyImpact });

    const out = await connector.getPublishedOntologyImpact(
      { publication_urn: PUBLICATION_URN, validation_report_artifact_urn: REPORT_URN },
      ctx,
    );
    expect(out).toBe(publishedImpactOutput);
    expect(getPublishedOntologyImpact).toHaveBeenLastCalledWith({
      publication_urn: PUBLICATION_URN,
      validation_report_artifact_urn: REPORT_URN,
    });

    await connector.getPublishedOntologyImpact(
      {
        ontology_kind: 'registry_shape',
        publication_urn: PUBLICATION_URN,
        validation_report_artifact_urn: REPORT_URN,
        target_ontology_version: 'shape/v2',
      },
      ctx,
    );
    expect(getPublishedOntologyImpact).toHaveBeenLastCalledWith({
      ontology_kind: 'registry_shape',
      publication_urn: PUBLICATION_URN,
      validation_report_artifact_urn: REPORT_URN,
      target_ontology_version: 'shape/v2',
    });
  });

  it('forwards get_latest_published_ontology_impact with optional-field omission', async () => {
    const getLatestPublishedOntologyImpact = vi.fn(async () => latestPublishedImpactOutput);
    const connector = makeConnector({ getLatestPublishedOntologyImpact });

    const out = await connector.getLatestPublishedOntologyImpact({}, ctx);
    expect(out).toBe(latestPublishedImpactOutput);
    expect(getLatestPublishedOntologyImpact).toHaveBeenLastCalledWith(undefined);

    await connector.getLatestPublishedOntologyImpact(
      {
        ontology_kind: 'registry_shape',
        target_ontology_version: 'shape/v2',
        entity_type: 'agent',
        limit: 10,
        offset: 5,
      },
      ctx,
    );
    expect(getLatestPublishedOntologyImpact).toHaveBeenLastCalledWith({
      ontology_kind: 'registry_shape',
      target_ontology_version: 'shape/v2',
      entity_type: 'agent',
      limit: 10,
      offset: 5,
    });
  });

  const errorCases: Array<{
    label: string;
    error: Error;
    code: string;
    status: number;
    safeMessage: string;
  }> = [
    {
      label: 'ONTOLOGY_PACKAGE_NOT_FOUND',
      error: new RegistryCoreError('ONTOLOGY_PACKAGE_NOT_FOUND', 'raw detail skill-area/v9'),
      code: 'ONTOLOGY_PACKAGE_NOT_FOUND',
      status: 404,
      safeMessage: 'Ontology package not found.',
    },
    {
      label: 'ONTOLOGY_PACKAGE_INVALID',
      error: new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', 'raw detail'),
      code: 'ONTOLOGY_PACKAGE_INVALID',
      status: 400,
      safeMessage: 'Ontology package is invalid.',
    },
    {
      label: 'ONTOLOGY_DRIFT_INVALID',
      error: new RegistryCoreError('ONTOLOGY_DRIFT_INVALID', 'raw detail'),
      code: 'ONTOLOGY_DRIFT_INVALID',
      status: 400,
      safeMessage: 'Ontology drift request is invalid.',
    },
    {
      label: 'ONTOLOGY_CURRENT_INVALID',
      error: new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'raw detail'),
      code: 'ONTOLOGY_CURRENT_INVALID',
      status: 400,
      safeMessage: 'Ontology current declaration is invalid.',
    },
    {
      label: 'ONTOLOGY_CURRENT_CONFLICT',
      error: new RegistryCoreError('ONTOLOGY_CURRENT_CONFLICT', 'raw detail'),
      code: 'ONTOLOGY_CURRENT_CONFLICT',
      status: 409,
      safeMessage: 'Ontology current declaration conflict.',
    },
    {
      label: 'PUBLISHED_VALIDATION_EVIDENCE_NOT_FOUND',
      error: new RegistryCoreError('PUBLISHED_VALIDATION_EVIDENCE_NOT_FOUND', 'raw detail'),
      code: 'PUBLISHED_VALIDATION_EVIDENCE_NOT_FOUND',
      status: 404,
      safeMessage: 'Published validation evidence not found.',
    },
    {
      label: 'PUBLISHED_VALIDATION_EVIDENCE_INVALID',
      error: new RegistryCoreError('PUBLISHED_VALIDATION_EVIDENCE_INVALID', 'raw detail'),
      code: 'PUBLISHED_VALIDATION_EVIDENCE_INVALID',
      status: 422,
      safeMessage: 'Published validation evidence is invalid.',
    },
    {
      label: 'ONTOLOGY_RECERTIFICATION_IMPACT_TOO_LARGE',
      error: new RegistryCoreError('ONTOLOGY_RECERTIFICATION_IMPACT_TOO_LARGE', 'raw detail'),
      code: 'ONTOLOGY_RECERTIFICATION_IMPACT_TOO_LARGE',
      status: 413,
      safeMessage: 'Ontology recertification impact scope is too large.',
    },
    {
      label: 'PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE',
      error: new RegistryCoreError('PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE', 'raw detail'),
      code: 'PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE',
      status: 413,
      safeMessage: 'Published ontology impact scope is too large.',
    },
    {
      label: 'CasIntegrityError',
      error: new CasIntegrityError(SHA_A, SHA_B),
      code: 'ONTOLOGY_PACKAGE_INVALID',
      status: 400,
      safeMessage: 'Ontology package CAS integrity check failed.',
    },
  ];

  it('maps expected governance failures to explicit safe DomainErrors', async () => {
    for (const testCase of errorCases) {
      const connector = makeConnector({
        getOntologyDrift: vi.fn(async () => {
          throw testCase.error;
        }),
      });
      await expect(
        connector.getOntologyDrift({ base_ontology_version: 'skill-area/v1' }, ctx),
        testCase.label,
      ).rejects.toMatchObject({
        code: testCase.code,
        httpStatus: testCase.status,
        safeMessage: testCase.safeMessage,
      });
    }
  });

  it('wraps errors across all five connector methods', async () => {
    const error = new RegistryCoreError('ONTOLOGY_PACKAGE_NOT_FOUND', 'missing');
    const cases = [
      () =>
        makeConnector({
          listOntologyCurrentDeclarations: vi.fn(async () => {
            throw error;
          }),
        }).getOntologyCurrent({}, ctx),
      () =>
        makeConnector({
          getOntologyDrift: vi.fn(async () => {
            throw error;
          }),
        }).getOntologyDrift({ base_ontology_version: 'skill-area/v1' }, ctx),
      () =>
        makeConnector({
          getOntologyRecertificationImpact: vi.fn(async () => {
            throw error;
          }),
        }).getOntologyImpact({}, ctx),
      () =>
        makeConnector({
          getPublishedOntologyImpact: vi.fn(async () => {
            throw error;
          }),
        }).getPublishedOntologyImpact(
          { publication_urn: PUBLICATION_URN, validation_report_artifact_urn: REPORT_URN },
          ctx,
        ),
      () =>
        makeConnector({
          getLatestPublishedOntologyImpact: vi.fn(async () => {
            throw error;
          }),
        }).getLatestPublishedOntologyImpact({}, ctx),
    ];
    for (const invoke of cases) {
      await expect(invoke()).rejects.toBeInstanceOf(DomainError);
    }
  });

  it('rethrows unmapped RegistryCoreError codes and unknown errors unchanged', async () => {
    for (const error of [
      new RegistryCoreError('SOMETHING_ELSE', 'boom'),
      new Error('unexpected'),
    ]) {
      const connector = makeConnector({
        getOntologyDrift: vi.fn(async () => {
          throw error;
        }),
      });
      await expect(
        connector.getOntologyDrift({ base_ontology_version: 'skill-area/v1' }, ctx),
      ).rejects.toBe(error);
    }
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

describe('ExecuteToolUseCase ontology governance dispatch', () => {
  it.each([
    {
      tool_name: 'registry.get_ontology_current',
      raw_input: {},
      method: 'getOntologyCurrent' as const,
      result: currentOutput,
    },
    {
      tool_name: 'registry.get_ontology_drift',
      raw_input: { base_ontology_version: 'skill-area/v1', target_ontology_version: 'skill-area/v2' },
      method: 'getOntologyDrift' as const,
      result: driftReport,
    },
    {
      tool_name: 'registry.get_ontology_impact',
      raw_input: { lifecycle: 'certified', limit: 5 },
      method: 'getOntologyImpact' as const,
      result: impactOutput,
    },
    {
      tool_name: 'registry.get_published_ontology_impact',
      raw_input: {
        publication_urn: PUBLICATION_URN,
        validation_report_artifact_urn: REPORT_URN,
      },
      method: 'getPublishedOntologyImpact' as const,
      result: publishedImpactOutput,
    },
    {
      tool_name: 'registry.get_latest_published_ontology_impact',
      raw_input: { ontology_kind: 'skill_area', limit: 5 },
      method: 'getLatestPublishedOntologyImpact' as const,
      result: latestPublishedImpactOutput,
    },
  ])('dispatches $tool_name and audits', async ({ tool_name, raw_input, method, result }) => {
    const handler = vi.fn(async () => result);
    const { useCase, audit } = makeExecuteUseCase({
      connector: { [method]: handler } as Partial<RegistryConnector>,
    });

    const res = await useCase.execute({
      tool_name,
      principal: anonymousPrincipal,
      raw_input,
      ctx,
    });

    expect(res.error).toBeNull();
    expect(res.result).toEqual(result);
    expect(handler).toHaveBeenCalledTimes(1);
    expect(handler).toHaveBeenCalledWith(raw_input, ctx);
    expect(audit.publishToolExecution).toHaveBeenCalledTimes(1);
    expect(audit.publishToolExecution).toHaveBeenCalledWith(
      expect.objectContaining({ tool_name, tool_version: '1.0.0' }),
    );
  });

  it('fails VALIDATION_ERROR before policy/connector for invalid drift and published-impact inputs', async () => {
    for (const request of [
      { tool_name: 'registry.get_ontology_drift', raw_input: { base_ontology_version: '' } },
      {
        tool_name: 'registry.get_published_ontology_impact',
        raw_input: {
          publication_urn: 'bad',
          validation_report_artifact_urn: REPORT_URN,
        },
      },
      {
        tool_name: 'registry.get_latest_published_ontology_impact',
        raw_input: { ontology_kind: 'domain' },
      },
    ]) {
      const { useCase, connector, policy, audit } = makeExecuteUseCase({});
      await expect(
        useCase.execute({
          tool_name: request.tool_name,
          principal: anonymousPrincipal,
          raw_input: request.raw_input,
          ctx,
        }),
      ).rejects.toMatchObject({ code: ErrorCode.ValidationError });
      expect(policy.evaluate).not.toHaveBeenCalled();
      expect(audit.publishToolExecution).not.toHaveBeenCalled();
      expect(connector.getOntologyDrift).not.toHaveBeenCalled();
      expect(connector.getPublishedOntologyImpact).not.toHaveBeenCalled();
      expect(connector.getLatestPublishedOntologyImpact).not.toHaveBeenCalled();
    }
  });
});
