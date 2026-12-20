import { z } from 'zod';

import { FreshnessSchema } from '../freshness.js';

export const RegistryGetRecertificationQueueInputSchema = z.object({
  state: z.enum(['due', 'approaching', 'all']).optional(),
  entity_type: z.enum(['skill', 'agent', 'all']).optional(),
  limit: z.number().int().min(1).max(200).optional(),
  offset: z.number().int().nonnegative().optional(),
});

export const RegistryRecertificationQueueItemSchema = z.object({
  publication_urn: z.string(),
  entity_type: z.enum(['SKILL_VERSION', 'AGENT_VERSION']),
  logical_key: z.string(),
  version: z.number().int(),
  lifecycle_status: z.string(),
  freshness: FreshnessSchema,
  last_revalidated_at: z.string().nullable(),
  revalidation_status: z.string().nullable(),
  recertification_state: z.enum(['due', 'approaching']),
  reasons: z.array(z.string()),
  usage_loads: z.number().int().nonnegative(),
  last_loaded_at: z.string().nullable(),
  usage_feedback_posture: z.enum(['none', 'monitor', 'review_recommended']).optional(),
  distinct_adverse_reporters_30d: z.number().int().nonnegative().optional(),
  last_adverse_at: z.string().nullable().optional(),
});

export const RegistryGetRecertificationQueueOutputSchema = z.object({
  items: z.array(RegistryRecertificationQueueItemSchema),
  total: z.number().int().nonnegative(),
  due_count: z.number().int().nonnegative(),
  approaching_count: z.number().int().nonnegative(),
});

export type RegistryGetRecertificationQueueInput = z.infer<
  typeof RegistryGetRecertificationQueueInputSchema
>;
export type RegistryGetRecertificationQueueOutput = z.infer<
  typeof RegistryGetRecertificationQueueOutputSchema
>;
