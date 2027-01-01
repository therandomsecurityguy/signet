import { z } from 'zod';

export const RegistrySimulatePolicyPackageInputSchema = z.object({
  policy_version: z.string().min(1).max(200),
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

export const RegistrySimulatePolicyPackageOutputSchema = z.object({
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

export type RegistrySimulatePolicyPackageInput = z.infer<
  typeof RegistrySimulatePolicyPackageInputSchema
>;
export type RegistrySimulatePolicyPackageOutput = z.infer<
  typeof RegistrySimulatePolicyPackageOutputSchema
>;
