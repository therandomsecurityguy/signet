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
