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

export const PolicyReclamationApprovalRuleSchema = z.object({
  quorum: z.number().int().min(1).max(10),
  require_signed_approvals: z.boolean(),
  allowed_approver_key_refs: z.array(z.string().min(1).max(500)).optional(),
});

export const PolicyRecertificationRenewalRuleSchema = z.object({
  auto_renew: z.boolean(),
  max_certifications_per_run: z.number().int().min(1).max(200).optional(),
  minimum_days_since_certified: z.number().int().min(0).max(3650),
  require_review: z.boolean(),
  allowed_entities: z.array(z.enum(['skill', 'agent'])).min(1).max(2),
  expiry_window_days: z.number().int().min(1).max(3650).optional(),
  allow_ontology_drift: z.boolean(),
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
  reclamation_approval: PolicyReclamationApprovalRuleSchema.nullable(),
  recertification_renewal: PolicyRecertificationRenewalRuleSchema.nullable(),
});

export type PolicyPackageDetails = z.infer<typeof PolicyPackageDetailsSchema>;
