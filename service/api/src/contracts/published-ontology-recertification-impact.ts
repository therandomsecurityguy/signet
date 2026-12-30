import { z } from 'zod';

import { OntologyDriftPackageSchema } from './ontology-drift.js';
import {
  OntologyImpactKindSchema,
  OntologyRecertificationImpactCurrentSchema,
  OntologyRecertificationImpactDriftRefSchema,
  OntologyRecertificationImpactDriftReportSchema,
} from './ontology-recertification-impact.js';

export const PublishedOntologyImpactQuerySchema = z.object({
  ontology_kind: OntologyImpactKindSchema,
  publication_urn: z.string()
    .min(1)
    .max(512)
    .regex(/^urn:sg:(?:skill|agent)-version:\S+@v[1-9][0-9]*$/),
  validation_report_artifact_urn: z.string()
    .regex(/^urn:sg:artifact:sha256:[0-9a-f]{64}$/),
  target_ontology_version: z.string().min(1).max(200).optional(),
}).strict();

export const PublishedOntologyImpactItemSchema = z.object({
  publication_urn: z.string(),
  entity_type: z.enum(['SKILL_VERSION', 'AGENT_VERSION']),
  logical_key: z.string(),
  version: z.number().int(),
  lifecycle_status: z.enum(['published', 'deprecated']),
  published_at: z.string().nullable(),
  version_ontology_version: z.string().nullable(),
  version_policy_version: z.string().nullable(),
  validation_policy_version: z.string(),
  validation_policy_package_artifact_urn: z.string(),
  validation_policy_package_sha256: z.string(),
  bound_ontology_version: z.string(),
  validated_at: z.string(),
  validation_evidence_artifact_urn: z.string(),
  validation_evidence_sha256: z.string(),
  binding_source: z.literal('exact_validation_report_snapshot'),
  assessment: z.enum(['drift_detected', 'ontology_unreadable', 'evidence_mismatch']),
  reasons: z.array(z.string()),
  drift_ref: OntologyRecertificationImpactDriftRefSchema.nullable(),
  reason: z.string().optional(),
});

export const PublishedOntologyImpactOutputSchema = z.object({
  advisory: z.literal(true),
  read_only: z.literal(true),
  automatic_recertification: z.literal(false),
  automatic_certification: z.literal(false),
  assessment_scope: z.literal('published_validation_report'),
  evidence_kind: z.literal('validation_report'),
  evaluated: z.boolean(),
  ontology_kind: OntologyImpactKindSchema,
  target_source: z.enum(['current', 'explicit']),
  target_ontology: OntologyDriftPackageSchema.nullable(),
  current: OntologyRecertificationImpactCurrentSchema,
  item: PublishedOntologyImpactItemSchema.nullable(),
  drift_reports: z.array(OntologyRecertificationImpactDriftReportSchema),
});

export const LatestPublishedOntologyImpactQuerySchema = z
  .object({
    ontology_kind: OntologyImpactKindSchema.optional(),
    target_ontology_version: z.string().min(1).max(200).optional(),
    entity_type: z.enum(['skill', 'agent', 'all']).optional(),
    limit: z.coerce.number().int().min(1).max(200).optional(),
    offset: z.coerce.number().int().min(0).max(100_000).optional(),
  })
  .strict();

export const LatestPublishedOntologyImpactItemSchema =
  PublishedOntologyImpactItemSchema.extend({
    assessment: z.enum([
      'aligned',
      'drift_detected',
      'ontology_unreadable',
      'evidence_mismatch',
    ]),
    selection_basis: z.literal(
      'latest_strict_report_by_validated_at_then_artifact_urn',
    ),
    candidate_reports: z.number().int().nonnegative(),
    skipped_reports: z.number().int().nonnegative(),
  });

export const LatestPublishedOntologyImpactTruncationSchema = z.object({
  reason: z.string(),
  budget: z.number().int().nonnegative().nullable(),
  observed: z.number().int().nonnegative().nullable(),
});

export const LatestPublishedOntologyImpactOutputSchema = z.object({
  advisory: z.literal(true),
  read_only: z.literal(true),
  automatic_recertification: z.literal(false),
  automatic_certification: z.literal(false),
  assessment_scope: z.literal('published_validation_report'),
  evidence_kind: z.literal('validation_report'),
  evaluated: z.boolean(),
  selection: z.literal('latest_strict_report_per_published_version'),
  ontology_kind: OntologyImpactKindSchema,
  target_source: z.enum(['current', 'explicit']),
  target_ontology: OntologyDriftPackageSchema.nullable(),
  current: OntologyRecertificationImpactCurrentSchema,
  status: z.enum(['complete', 'truncated', 'concurrent_modification', 'not_evaluated']),
  truncated: z.boolean(),
  truncation: LatestPublishedOntologyImpactTruncationSchema.nullable(),
  items: z.array(LatestPublishedOntologyImpactItemSchema),
  total: z.number().int().nonnegative(),
  limit: z.number().int().min(1).max(200),
  offset: z.number().int().nonnegative(),
  scanned_versions: z.number().int().nonnegative(),
  versions_with_selected_report: z.number().int().nonnegative(),
  versions_without_strict_report: z.number().int().nonnegative(),
  candidate_reports: z.number().int().nonnegative(),
  verified_reports: z.number().int().nonnegative(),
  skipped_reports: z.number().int().nonnegative(),
  aligned_versions: z.number().int().nonnegative(),
  drift_detected_versions: z.number().int().nonnegative(),
  evidence_mismatch_versions: z.number().int().nonnegative(),
  ontology_unreadable_versions: z.number().int().nonnegative(),
  selection_sha256: z.string().regex(/^[0-9a-f]{64}$/),
  reason: z.string().optional(),
});
