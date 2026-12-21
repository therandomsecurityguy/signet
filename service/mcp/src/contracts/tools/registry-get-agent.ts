import { z } from 'zod';

import { TrustSummarySchema } from '../trust-summary.js';
import { AgentVersionDetailsSchema, ArtifactReferenceSchema } from './version-schemas.js';

export const RegistryGetAgentInputSchema = z.object({
  agent_urn: z.string().min(1),
});

export const RegistryGetAgentOutputSchema = z.object({
  agent: z.object({
    urn: z.string(),
    properties: z.record(z.string(), z.unknown()),
  }),
  active_version: AgentVersionDetailsSchema.optional(),
  /** Consumer-facing trust summary for the active version (build plan 2.2c). */
  trust_summary: TrustSummarySchema.optional(),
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
});

export type RegistryGetAgentInput = z.infer<typeof RegistryGetAgentInputSchema>;
export type RegistryGetAgentOutput = z.infer<typeof RegistryGetAgentOutputSchema>;
