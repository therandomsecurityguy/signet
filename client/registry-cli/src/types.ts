import { z } from 'zod';

export const OpenLineageSchema = z
  .object({
    job_namespace: z.string().min(1).optional(),
    job_name: z.string().min(1).optional(),
    run_id: z.string().min(1).optional(),
    event_time: z.string().min(1).optional(),
  })
  .optional();

export const GovernanceSeedSchema = z.object({
  publisher: z.string().min(1).max(200).optional(),
  policy_version: z.string().min(1).max(200).optional(),
  ontology_version: z.string().min(1).max(200).optional(),
  validation_report: z.string().min(1).max(2_000).optional(),
  signature_ref: z.string().min(1).max(1_000).optional(),
  approver: z.string().min(1).max(200).optional(),
  approver_role: z.string().min(1).max(200).optional(),
  certification_expires_at: z.string().min(1).max(100).optional(),
  certification_scope: z.string().min(1).max(2_000).optional(),
  certification_environment: z.string().min(1).max(500).optional(),
  certification_trust_tier: z.string().min(1).max(100).optional(),
  certification_systems: z.array(z.string().min(1).max(300)).max(50).optional(),
});

export const AgentGovernanceSeedSchema = z.object({
  publisher: z.string().min(1).max(200).optional(),
  policy_version: z.string().min(1).max(200).optional(),
  validation_report: z.string().min(1).max(2_000).optional(),
  signature_ref: z.string().min(1).max(1_000).optional(),
  approver: z.string().min(1).max(200).optional(),
  approver_role: z.string().min(1).max(200).optional(),
});

export const OntologyPackageSeedSpecSchema = z
  .object({
    item_id: z.string().min(1).optional(),
    ontology_version: z.string().min(1).max(200),
    ontology_path: z.string().min(1),
    ontology_format: z.literal('owl-turtle').optional(),
    ontology_kind: z.enum(['registry_shape', 'skill_area']).optional(),
    reasoning_profile: z.enum(['signet-owl-profile-v1', 'signet-owl-profile-v2', 'signet-owl-profile-v3', 'signet-owl-profile-v4', 'signet-owl-profile-v5', 'signet-owl-profile-v6', 'signet-owl-profile-v7', 'signet-owl-profile-v8', 'signet-owl-profile-v9', 'signet-owl-profile-v10', 'signet-owl-profile-v11', 'signet-owl-profile-v12']).optional(),
    supersedes_ontology_version: z.string().min(1).max(200).optional(),
    author: z.string().min(1).max(200).optional(),
    description: z.string().min(1).max(2_000).optional(),
  })
  .superRefine((value, ctx) => {
    if (value.ontology_format === 'owl-turtle') {
      if (value.ontology_kind === undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['ontology_kind'],
          message: 'ontology_kind is required when ontology_format is "owl-turtle".',
        });
      }
    } else {
      if (value.ontology_kind !== undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['ontology_kind'],
          message: 'ontology_kind is only accepted with ontology_format "owl-turtle".',
        });
      }
      if (value.reasoning_profile !== undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['reasoning_profile'],
          message: 'reasoning_profile is only accepted with ontology_format "owl-turtle".',
        });
      }
    }
  });

const PolicyPackageGateFields = {
  require_human_review: z.boolean().optional(),
  require_validation: z.boolean().optional(),
  require_signature: z.boolean().optional(),
  require_trusted_publisher: z.boolean().optional(),
  require_build_provenance: z.boolean().optional(),
  require_sbom: z.boolean().optional(),
  require_pqc_signature: z.boolean().optional(),
  required_ontology_version: z.string().min(1).max(200).optional(),
};

export const PolicyPackageSeedSpecSchema = z
  .object({
    item_id: z.string().min(1).optional(),
    policy_version: z.string().min(1).max(200),
    shapes_path: z.string().min(1),
    shapes_format: z.literal('shacl-turtle').optional(),
    author: z.string().min(1).max(200).optional(),
    description: z.string().min(1).max(2_000).optional(),
    ...PolicyPackageGateFields,
  })
  .superRefine((value, ctx) => {
    const gateProvided = Object.keys(PolicyPackageGateFields).some(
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

export const SkillSeedSpecSchema = z.object({
  item_id: z.string().min(1).optional(),
  depends_on: z.array(z.string().min(1)).optional(),
  tags: z.array(z.string().min(1)).optional(),
  capability_claims: z.array(z.string().min(1).max(200)).max(200).optional(),
  /**
   * Approved connectors the skill's workflow reads from, as
   * `<source>[:<pattern>]` entries (e.g. `kafka:orders-*`). Seeded into the
   * draft's `connector_requirements`, where the registry core validates them
   * (`CONNECTOR_REQUIREMENT_INVALID` refuses malformed entries) and
   * connector-filtered discovery (`registry.search` / `GET /v1/search`)
   * can find the skill by what it reads.
   */
  connectors: z.array(z.string().min(1).max(300)).max(50).optional(),
  skill_key: z.string().min(1),
  author: z.string().min(1).optional(),
  artifact_path: z.string().min(1),
  artifact_media_type: z.string().min(1).default('text/markdown'),
  display_name: z.string().min(1).optional(),
  description: z.string().min(1).optional(),
  source_path: z.string().min(1).optional(),
  commit_sha: z.string().min(1).optional(),
  git_tag: z.string().min(1).optional(),
  artifact_signature: z.string().min(1).optional(),
  publish_note: z.string().min(1).optional(),
  validate_note: z.string().min(1).optional(),
  certify: z.boolean().default(false),
  certify_note: z.string().min(1).optional(),
  lineage: z
    .object({
      upstream_skill_version_urns: z.array(z.string().min(1)).optional(),
      openlineage: OpenLineageSchema,
    })
    .optional(),
  governance: GovernanceSeedSchema.optional(),
});

export const SkillSeedRefSchema = z
  .object({
    skill_key: z.string().min(1).optional(),
    skill_urn: z.string().min(1).optional(),
    skill_item_id: z.string().min(1).optional(),
  })
  .refine((value) => Boolean(value.skill_key || value.skill_urn || value.skill_item_id), {
    message: 'skill_key, skill_urn, or skill_item_id is required',
  });

export const AgentSeedSpecSchema = z.object({
  item_id: z.string().min(1).optional(),
  depends_on: z.array(z.string().min(1)).optional(),
  tags: z.array(z.string().min(1)).optional(),
  agent_key: z.string().min(1),
  harness_name: z.string().min(1).optional(),
  display_name: z.string().min(1).optional(),
  description: z.string().min(1).optional(),
  source_path: z.string().min(1).optional(),
  artifact_path: z.string().min(1).optional(),
  artifact_media_type: z.string().min(1).default('text/markdown'),
  skill_refs: z.array(z.union([z.string().min(1), SkillSeedRefSchema])).default([]),
  governance: AgentGovernanceSeedSchema.optional(),
});

export const BootstrapPackMetadataSchema = z.object({
  pack_id: z.string().min(1),
  version: z.string().min(1),
  description: z.string().min(1).optional(),
  owner: z.string().min(1).optional(),
  tags: z.array(z.string().min(1)).default([]),
});

export const SkillSeedDefaultsSchema = z.object({
  author: z.string().min(1).optional(),
  artifact_media_type: z.string().min(1).optional(),
  display_name: z.string().min(1).optional(),
  description: z.string().min(1).optional(),
  source_path: z.string().min(1).optional(),
  commit_sha: z.string().min(1).optional(),
  git_tag: z.string().min(1).optional(),
  artifact_signature: z.string().min(1).optional(),
  capability_claims: z.array(z.string().min(1).max(200)).max(200).optional(),
  publish_note: z.string().min(1).optional(),
  validate_note: z.string().min(1).optional(),
  certify: z.boolean().optional(),
  certify_note: z.string().min(1).optional(),
}).optional();

export const AgentSeedDefaultsSchema = z.object({
  harness_name: z.string().min(1).optional(),
  display_name: z.string().min(1).optional(),
  description: z.string().min(1).optional(),
  source_path: z.string().min(1).optional(),
  artifact_media_type: z.string().min(1).optional(),
}).optional();

export const BootstrapProfileSchema = z.object({
  description: z.string().min(1).optional(),
  skill_item_ids: z.array(z.string().min(1)).optional(),
  agent_item_ids: z.array(z.string().min(1)).optional(),
});

export const BootstrapManifestSchema = z.object({
  pack: BootstrapPackMetadataSchema.optional(),
  defaults: z
    .object({
      skill: SkillSeedDefaultsSchema,
      agent: AgentSeedDefaultsSchema,
    })
    .optional(),
  profiles: z.record(z.string(), BootstrapProfileSchema).optional(),
  // When enabled, published skills are signed with an ephemeral demo key
  // (persisted under data/registry-operator/, never committed), registered
  // as a trusted key owned by `owner`, and the detached signature is attached
  // to the frozen envelope after publish. `algorithm` selects the signing
  // algorithm: ml-dsa-65 (FIPS 204, PQC — the default) or ed25519.
  signing: z
    .object({
      enabled: z.boolean().default(false),
      owner: z.string().min(1).default('registry-operator'),
      algorithm: z.enum(['ml-dsa-65', 'ed25519']).default('ml-dsa-65'),
    })
    .optional(),
  ontology_packages: z.array(OntologyPackageSeedSpecSchema).default([]),
  policy_packages: z.array(PolicyPackageSeedSpecSchema).default([]),
  skills: z.array(SkillSeedSpecSchema).default([]),
  agents: z.array(AgentSeedSpecSchema).default([]),
});

export type SkillSeedSpec = z.infer<typeof SkillSeedSpecSchema>;
export type AgentSeedSpec = z.infer<typeof AgentSeedSpecSchema>;
export type GovernanceSeedSpec = z.infer<typeof GovernanceSeedSchema>;
export type AgentGovernanceSeedSpec = z.infer<typeof AgentGovernanceSeedSchema>;
export type OntologyPackageSeedSpec = z.infer<typeof OntologyPackageSeedSpecSchema>;
export type PolicyPackageSeedSpec = z.infer<typeof PolicyPackageSeedSpecSchema>;
export type BootstrapManifest = z.infer<typeof BootstrapManifestSchema>;
/** Input shape accepted programmatically (lists optional, pre-default). */
export type BootstrapManifestInput = z.input<typeof BootstrapManifestSchema>;
export type SkillSeedRef = z.infer<typeof SkillSeedRefSchema>;
export type BootstrapProfile = z.infer<typeof BootstrapProfileSchema>;

export type OntologyPackageSeedPlan = {
  itemId: string;
  ontology_version: string;
  ontology_path: string;
  ontology_format?: 'owl-turtle';
  ontology_kind?: 'registry_shape' | 'skill_area';
  reasoning_profile?: 'signet-owl-profile-v1' | 'signet-owl-profile-v2' | 'signet-owl-profile-v3' | 'signet-owl-profile-v4' | 'signet-owl-profile-v5' | 'signet-owl-profile-v6' | 'signet-owl-profile-v7' | 'signet-owl-profile-v8' | 'signet-owl-profile-v9' | 'signet-owl-profile-v10' | 'signet-owl-profile-v11' | 'signet-owl-profile-v12';
  supersedes_ontology_version?: string;
  author: string;
  description?: string;
};

export type PolicyPackageSeedPlan = {
  itemId: string;
  policy_version: string;
  shapes_path: string;
  shapes_format?: 'shacl-turtle';
  author: string;
  description?: string;
  require_human_review?: boolean;
  require_validation?: boolean;
  require_signature?: boolean;
  require_trusted_publisher?: boolean;
  require_build_provenance?: boolean;
  require_sbom?: boolean;
  require_pqc_signature?: boolean;
  required_ontology_version?: string;
};

export type SkillSeedPlan = {
  itemId: string;
  dependsOn: string[];
  tags: string[];
  draft: {
    skill_key: string;
    author: string;
    artifact_path: string;
    artifact_media_type: string;
    display_name?: string;
    description?: string;
    source_path?: string;
    commit_sha?: string;
    git_tag?: string;
    artifact_signature?: string;
    capability_claims?: string[];
    connector_requirements?: string[];
    lineage?: {
      upstream_skill_version_urns?: string[];
      openlineage?: z.infer<NonNullable<typeof OpenLineageSchema>>;
    };
    governance?: GovernanceSeedSpec;
  };
  validateNote?: string;
  publishNote?: string;
  certify: boolean;
  certifyNote?: string;
};

export type AgentCreatePlan = {
  itemId: string;
  dependsOn: string[];
  tags: string[];
  agent_key: string;
  harness_name?: string;
  display_name?: string;
  description?: string;
  source_path?: string;
  artifact_path?: string;
  artifact_media_type?: string;
  skill_refs: Array<{ skill_key?: string; skill_urn?: string; skill_item_id?: string }>;
  governance?: AgentGovernanceSeedSpec;
};
