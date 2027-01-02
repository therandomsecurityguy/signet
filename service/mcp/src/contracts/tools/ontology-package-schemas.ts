import { z } from 'zod';

export const OntologyPackageFormatSchema = z.enum(['legacy-json-v1', 'owl-turtle']);
export const OntologyReasoningProfileSchema = z.enum([
  'signet-owl-profile-v1',
  'signet-owl-profile-v2',
  'signet-owl-profile-v3',
  'signet-owl-profile-v4',
  'signet-owl-profile-v5',
  'signet-owl-profile-v6',
  'signet-owl-profile-v7',
  'signet-owl-profile-v8',
  'signet-owl-profile-v9',
  'signet-owl-profile-v10',
  'signet-owl-profile-v11',
  'signet-owl-profile-v12',
]);

export const OntologyNormalizedAxiomCountsSchema = z.object({
  concepts: z.number().int().nonnegative(),
  subclass_relationships: z.number().int().nonnegative(),
  disjoint_pairs: z.number().int().nonnegative(),
  equivalences: z.number().int().nonnegative(),
  subclass_expressions: z.number().int().nonnegative(),
  properties: z.number().int().nonnegative().optional(),
  property_restrictions: z.number().int().nonnegative().optional(),
  individuals: z.number().int().nonnegative().optional(),
  individual_assertions: z.number().int().nonnegative().optional(),
  class_keys: z.number().int().nonnegative().optional(),
});

export const OntologyPackageDetailsSchema = z.object({
  artifact_urn: z.string(),
  sha256: z.string(),
  ontology_version: z.string(),
  supersedes_ontology_version: z.string().optional(),
  superseded_by_ontology_versions: z.array(z.string()),
  ontology_kind: z.enum(['registry_shape', 'skill_area']),
  ontology_format: OntologyPackageFormatSchema,
  reasoning_profile: OntologyReasoningProfileSchema,
  normalized_axiom_counts: OntologyNormalizedAxiomCountsSchema,
  imports: z.array(z.string()),
  canonical_rdf_sha256: z.string(),
  canonical_rdf_artifact_urn: z.string(),
  created_by: z.string(),
  created_at: z.string(),
  description: z.string().optional(),
  ontology: z.unknown(),
});

export type OntologyPackageDetails = z.infer<typeof OntologyPackageDetailsSchema>;
