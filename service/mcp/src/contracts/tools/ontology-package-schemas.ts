import { z } from 'zod';

export const OntologyPackageFormatSchema = z.enum(['legacy-json-v1', 'owl-turtle']);

export const OntologyPackageDetailsSchema = z.object({
  artifact_urn: z.string(),
  sha256: z.string(),
  ontology_version: z.string(),
  supersedes_ontology_version: z.string().optional(),
  superseded_by_ontology_versions: z.array(z.string()),
  ontology_kind: z.enum(['registry_shape', 'skill_area']),
  ontology_format: OntologyPackageFormatSchema,
  canonical_rdf_sha256: z.string(),
  canonical_rdf_artifact_urn: z.string(),
  created_by: z.string(),
  created_at: z.string(),
  description: z.string().optional(),
  ontology: z.unknown(),
});

export type OntologyPackageDetails = z.infer<typeof OntologyPackageDetailsSchema>;
