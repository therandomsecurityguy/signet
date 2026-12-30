import { z } from 'zod';

import {
  OntologyDriftPackageSchema,
  OntologyImpactKindSchema,
  OntologyRecertificationImpactCurrentSchema,
  PublishedOntologyImpactItemSchema,
} from './ontology-schemas.js';

export const RegistryGetLatestPublishedOntologyImpactInputSchema = z.object({
  ontology_kind: OntologyImpactKindSchema.optional(),
  target_ontology_version: z.string().min(1).max(200).optional(),
  entity_type: z.enum(['skill', 'agent', 'all']).optional(),
  limit: z.number().int().min(1).max(200).optional(),
  offset: z.number().int().min(0).max(100_000).optional(),
});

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

export const RegistryGetLatestPublishedOntologyImpactOutputSchema = z.object({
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
  truncation: z
    .object({
      reason: z.string(),
      budget: z.number().int().nonnegative().nullable(),
      observed: z.number().int().nonnegative().nullable(),
    })
    .nullable(),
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

export type RegistryGetLatestPublishedOntologyImpactInput = z.infer<
  typeof RegistryGetLatestPublishedOntologyImpactInputSchema
>;
export type RegistryGetLatestPublishedOntologyImpactOutput = z.infer<
  typeof RegistryGetLatestPublishedOntologyImpactOutputSchema
>;
