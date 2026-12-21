import { z } from 'zod';

import { FreshnessSchema } from '../freshness.js';

export const EntityKeySchema = z
  .string()
  .min(1)
  .max(200)
  .regex(/^[A-Za-z0-9][A-Za-z0-9:._/-]*$/);

export const ArtifactReferenceSchema = z.object({
  artifact_urn: z.string(),
  sha256: z.string().optional(),
});

export const GovernanceArtifactReferenceSchema = z.object({
  role: z.enum([
    'policy_package',
    'validation_report',
    'certification_evidence',
    'review_evidence',
  ]),
  artifact_urn: z.string(),
  sha256: z.string().optional(),
});

export const SkillVersionDetailsSchema = z.object({
  skill_version: z.object({
    urn: z.string(),
    properties: z.record(z.string(), z.unknown()),
  }),
  artifacts: z.array(ArtifactReferenceSchema),
  upstream_versions: z.array(
    z.object({
      skill_version_urn: z.string(),
    }),
  ),
  governance_artifacts: z.array(GovernanceArtifactReferenceSchema),
  freshness: FreshnessSchema.optional(),
});

export const AgentVersionDetailsSchema = z.object({
  agent_version: z.object({
    urn: z.string(),
    properties: z.record(z.string(), z.unknown()),
  }),
  skills: z.array(
    z.object({
      skill_urn: z.string(),
      skill_key: z.string().optional(),
    }),
  ),
  artifacts: z.array(ArtifactReferenceSchema),
  harnesses: z.array(
    z.object({
      harness_urn: z.string(),
      harness_name: z.string().optional(),
    }),
  ),
  governance_artifacts: z.array(GovernanceArtifactReferenceSchema),
  freshness: FreshnessSchema.optional(),
});

export type SkillVersionDetails = z.infer<typeof SkillVersionDetailsSchema>;
export type AgentVersionDetails = z.infer<typeof AgentVersionDetailsSchema>;
