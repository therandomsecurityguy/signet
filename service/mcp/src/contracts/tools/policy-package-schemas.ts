import { z } from 'zod';

export const PolicyShapesFormatSchema = z.enum(['legacy-json-v1', 'shacl-turtle']);

export const PolicyPackageGatesSchema = z.object({
  require_human_review: z.boolean(),
  require_validation: z.boolean(),
  require_signature: z.boolean(),
  require_trusted_publisher: z.boolean(),
  require_build_provenance: z.boolean(),
  require_sbom: z.boolean(),
  require_pqc_signature: z.boolean(),
  required_ontology_version: z.string().nullable(),
});

export const PolicyPackageDetailsSchema = z.object({
  artifact_urn: z.string(),
  sha256: z.string(),
  policy_version: z.string(),
  created_by: z.string(),
  created_at: z.string(),
  description: z.string().optional(),
  shapes_format: PolicyShapesFormatSchema,
  shapes: z.unknown(),
  gates: PolicyPackageGatesSchema.nullable(),
});

export type PolicyPackageDetails = z.infer<typeof PolicyPackageDetailsSchema>;
