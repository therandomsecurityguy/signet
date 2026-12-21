import { z } from 'zod';

import { TrustSummarySchema } from '../trust-summary.js';
import { ArtifactReferenceSchema, SkillVersionDetailsSchema } from './version-schemas.js';

export const RegistryGetSkillInputSchema = z.object({
  skill_urn: z.string().min(1),
});

export const RegistryGetSkillOutputSchema = z.object({
  skill: z.object({
    urn: z.string(),
    properties: z.record(z.string(), z.unknown()),
  }),
  active_version: SkillVersionDetailsSchema.optional(),
  /** Consumer-facing trust summary for the active version (build plan 2.2c). */
  trust_summary: TrustSummarySchema.optional(),
  artifacts: z.array(ArtifactReferenceSchema),
});

export type RegistryGetSkillInput = z.infer<typeof RegistryGetSkillInputSchema>;
export type RegistryGetSkillOutput = z.infer<typeof RegistryGetSkillOutputSchema>;
