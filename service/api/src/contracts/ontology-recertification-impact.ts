import { z } from 'zod';

import { OntologyDriftPackageSchema, OntologyDriftReportSchema } from './ontology-drift.js';

export const OntologyImpactLifecycleScopeSchema = z.enum(['certified', 'deprecated', 'all']);

export const OntologyImpactKindSchema = z.enum(['registry_shape', 'skill_area']);

export const OntologyRecertificationImpactQuerySchema = z.object({
  ontology_kind: OntologyImpactKindSchema,
  lifecycle: OntologyImpactLifecycleScopeSchema.default('certified'),
  entity_type: z.enum(['skill', 'agent', 'all']).default('all'),
  base_ontology_version: z.string().min(1).max(200).optional(),
  limit: z.coerce.number().int().positive().max(200).optional(),
  offset: z.coerce.number().int().min(0).optional(),
});

const OntologyRecertificationImpactCurrentBaseSchema = z.object({
  status: z.enum(['undeclared', 'declared', 'cleared', 'invalid']),
  declaration_sha256: z.string().nullable(),
  ontology_package: OntologyDriftPackageSchema.nullable(),
  reason: z.string().optional(),
});

export const OntologyRecertificationImpactCurrentSchema =
  OntologyRecertificationImpactCurrentBaseSchema.extend({
    ontology_kind: OntologyImpactKindSchema,
  });

export const SkillAreaOntologyImpactCurrentSchema =
  OntologyRecertificationImpactCurrentBaseSchema.extend({
    ontology_kind: z.literal('skill_area'),
  });

export const OntologyRecertificationImpactCountsSchema = z.object({
  scanned_count: z.number().int().nonnegative(),
  skipped_count: z.number().int().nonnegative(),
  unbound_count: z.number().int().nonnegative(),
  evidence_invalid_count: z.number().int().nonnegative(),
  evidence_mismatch_count: z.number().int().nonnegative(),
  aligned_count: z.number().int().nonnegative(),
  impacted_count: z.number().int().nonnegative(),
  unreadable_count: z.number().int().nonnegative(),
});

export const OntologyRecertificationImpactDriftRefSchema = z.object({
  bound_ontology_version: z.string(),
  changes_sha256: z.string().nullable(),
});

export const OntologyRecertificationImpactDriftReportSchema = z.object({
  bound_ontology_version: z.string(),
  report: OntologyDriftReportSchema,
});

export const OntologyRecertificationImpactItemSchema = z.object({
  publication_urn: z.string(),
  entity_type: z.enum(['SKILL_VERSION', 'AGENT_VERSION']),
  logical_key: z.string(),
  version: z.number().int(),
  lifecycle_status: z.enum(['certified', 'deprecated']),
  certified_at: z.string().nullable(),
  certification_expires_at: z.string().nullable(),
  version_ontology_version: z.string().nullable(),
  certification_ontology_version: z.string().nullable(),
  bound_ontology_version: z.string(),
  certification_policy_version: z.string().nullable(),
  certification_evidence_artifact_urn: z.string(),
  certification_evidence_sha256: z.string(),
  binding_source: z.literal('exact_certification_snapshot'),
  assessment: z.enum(['drift_detected', 'ontology_unreadable', 'evidence_mismatch']),
  reasons: z.array(z.string()),
  drift_ref: OntologyRecertificationImpactDriftRefSchema.nullable(),
  reason: z.string().optional(),
});

export const OntologyRecertificationImpactOutputSchema = z.object({
  advisory: z.literal(true),
  read_only: z.literal(true),
  automatic_recertification: z.literal(false),
  evaluated: z.boolean(),
  ontology_kind: OntologyImpactKindSchema,
  lifecycle: OntologyImpactLifecycleScopeSchema,
  base_ontology_version: z.string().nullable(),
  current: OntologyRecertificationImpactCurrentSchema,
  counts: OntologyRecertificationImpactCountsSchema,
  items: z.array(OntologyRecertificationImpactItemSchema),
  drift_reports: z.array(OntologyRecertificationImpactDriftReportSchema),
  total: z.number().int(),
  limit: z.number().int(),
  offset: z.number().int(),
});
