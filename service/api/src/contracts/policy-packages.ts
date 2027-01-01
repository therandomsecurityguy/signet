import { z } from 'zod';

export const PolicyShapesFormatSchema = z.enum(['legacy-json-v1', 'shacl-turtle']);

export const ReclamationApprovalRuleInputSchema = z
  .object({
    quorum: z.number().int().min(1).max(10),
    require_signed_approvals: z.boolean().optional(),
    allowed_approver_key_refs: z.array(z.string().min(1).max(500)).min(1).max(64).optional(),
  })
  .strict()
  .superRefine((value, ctx) => {
    if (value.allowed_approver_key_refs) {
      if (new Set(value.allowed_approver_key_refs).size !== value.allowed_approver_key_refs.length) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['allowed_approver_key_refs'],
          message: 'allowed_approver_key_refs must not contain duplicates.',
        });
      }
      if (value.require_signed_approvals !== true) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['allowed_approver_key_refs'],
          message: 'allowed_approver_key_refs requires require_signed_approvals=true.',
        });
      }
    }
  });

export const ReclamationApprovalRuleDetailsSchema = z.object({
  quorum: z.number().int().min(1).max(10),
  require_signed_approvals: z.boolean(),
  allowed_approver_key_refs: z.array(z.string().min(1).max(500)).optional(),
});

export const RecertificationRenewalRuleInputSchema = z
  .object({
    auto_renew: z.boolean().optional(),
    max_certifications_per_run: z.number().int().min(1).max(200).optional(),
    minimum_days_since_certified: z.number().int().min(0).max(3650).optional(),
    require_review: z.boolean().optional(),
    allowed_entities: z.array(z.enum(['skill', 'agent'])).min(1).max(2).optional(),
    expiry_window_days: z.number().int().min(1).max(3650).optional(),
    allow_ontology_drift: z.boolean().optional(),
  })
  .strict()
  .superRefine((value, ctx) => {
    if (value.allowed_entities && new Set(value.allowed_entities).size !== value.allowed_entities.length) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['allowed_entities'],
        message: 'allowed_entities must not contain duplicates.',
      });
    }
  });

export const RecertificationRenewalRuleDetailsSchema = z.object({
  auto_renew: z.boolean(),
  max_certifications_per_run: z.number().int().min(1).max(200).optional(),
  minimum_days_since_certified: z.number().int().min(0).max(3650),
  require_review: z.boolean(),
  allowed_entities: z.array(z.enum(['skill', 'agent'])).min(1).max(2),
  expiry_window_days: z.number().int().min(1).max(3650).optional(),
  allow_ontology_drift: z.boolean(),
});

const CreateGateFieldsSchema = {
  require_human_review: z.boolean().optional(),
  require_validation: z.boolean().optional(),
  require_signature: z.boolean().optional(),
  require_trusted_publisher: z.boolean().optional(),
  require_build_provenance: z.boolean().optional(),
  require_sbom: z.boolean().optional(),
  require_pqc_signature: z.boolean().optional(),
  required_ontology_version: z.string().min(1).max(200).optional(),
};

export const CreatePolicyPackageInputSchema = z
  .object({
    policy_version: z.string().min(1).max(200),
    author: z.string().min(1).max(200),
    shapes: z.unknown(),
    /**
     * Omit for the legacy JSON shape document format (gates live inside the
     * document). Set to "shacl-turtle" to register authored W3C SHACL
     * Turtle; lifecycle gates are then top-level fields.
     */
    shapes_format: z.literal('shacl-turtle').optional(),
    description: z.string().min(1).max(2_000).optional(),
    reclamation_approval: ReclamationApprovalRuleInputSchema.optional(),
    recertification_renewal: RecertificationRenewalRuleInputSchema.optional(),
    ...CreateGateFieldsSchema,
  })
  .superRefine((value, ctx) => {
    if (value.shapes_format === 'shacl-turtle' && typeof value.shapes !== 'string') {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['shapes'],
        message: 'shapes must be a Turtle string when shapes_format is "shacl-turtle".',
      });
    }
    const gateProvided = Object.keys(CreateGateFieldsSchema).some(
      (field) => (value as Record<string, unknown>)[field] !== undefined,
    );
    if (gateProvided && value.shapes_format !== 'shacl-turtle') {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['shapes_format'],
        message:
          'Policy lifecycle gates belong inside the shapes document for legacy JSON policies; top-level gates require shapes_format "shacl-turtle".',
      });
    }
  });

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
  reclamation_approval: ReclamationApprovalRuleDetailsSchema.nullable(),
  recertification_renewal: RecertificationRenewalRuleDetailsSchema.nullable(),
});

export const ListPolicyPackagesOutputSchema = z.object({
  policy_packages: z.array(PolicyPackageDetailsSchema),
});

// Policy simulation (build plan 3.3b): dry-run a registered policy package
// against selected versions. Zero lifecycle side effects.
export const SimulatePolicyPackageInputSchema = z.object({
  publication_urns: z.array(z.string().min(1).max(500)).min(1).max(25),
});

export const PolicySimulationViolationSchema = z.object({
  focusNode: z.string(),
  resultPath: z.string().optional(),
  sourceConstraintComponent: z.string(),
  sourceShape: z.string(),
  sourceConstraint: z.string().optional(),
  message: z.string(),
  severity: z.enum(['Violation', 'Warning', 'Info']),
});

export const PolicySimulationOutputSchema = z.object({
  policy_version: z.string(),
  policy_package_sha256: z.string().nullable(),
  /** True only when every target was found and conforms. */
  conforms: z.boolean(),
  targets: z.array(
    z.object({
      publication_urn: z.string(),
      entity_type: z.enum(['SKILL_VERSION', 'AGENT_VERSION']).optional(),
      logical_key: z.string().optional(),
      version: z.number().int().optional(),
      found: z.boolean(),
      conforms: z.boolean(),
      failures: z.array(z.string()),
      violations: z.array(PolicySimulationViolationSchema),
      policy: z
        .object({
          resolved: z.boolean(),
          shapes_format: z.string().optional(),
          shapes_sha256: z.string().optional(),
          engine: z.string().optional(),
        })
        .optional(),
    }),
  ),
});

export type CreatePolicyPackageInput = z.infer<typeof CreatePolicyPackageInputSchema>;
export type SimulatePolicyPackageInput = z.infer<typeof SimulatePolicyPackageInputSchema>;
export type PolicySimulationOutput = z.infer<typeof PolicySimulationOutputSchema>;
