import { z } from 'zod';

import {
  OntologyDriftPackageSchema,
  OntologyImpactKindSchema,
  OntologyRecertificationImpactCurrentSchema,
  OntologyRecertificationImpactDriftReportSchema,
  PublishedOntologyImpactItemSchema,
} from './ontology-schemas.js';

const PublicationUrnSchema = z
  .string()
  .min(1)
  .max(512)
  .regex(/^urn:sg:(?:skill|agent)-version:\S+@v[1-9][0-9]*$/);
const ValidationReportArtifactUrnSchema = z
  .string()
  .regex(/^urn:sg:artifact:sha256:[0-9a-f]{64}$/);

export const RegistryGetPublishedOntologyImpactInputSchema = z.object({
  ontology_kind: OntologyImpactKindSchema.optional(),
  publication_urn: PublicationUrnSchema,
  validation_report_artifact_urn: ValidationReportArtifactUrnSchema,
  target_ontology_version: z.string().min(1).max(200).optional(),
});

export const RegistryGetPublishedOntologyImpactOutputSchema = z.object({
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

export type RegistryGetPublishedOntologyImpactInput = z.infer<
  typeof RegistryGetPublishedOntologyImpactInputSchema
>;
export type RegistryGetPublishedOntologyImpactOutput = z.infer<
  typeof RegistryGetPublishedOntologyImpactOutputSchema
>;
