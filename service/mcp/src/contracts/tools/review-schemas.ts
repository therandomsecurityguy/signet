import { z } from 'zod';

export const PendingReviewItemSchema = z.object({
  publication_urn: z.string(),
  entity_type: z.enum(['SKILL_VERSION', 'AGENT_VERSION']),
  logical_key: z.string(),
  lifecycle_status: z.string(),
  review_status: z.string(),
  policy_version: z.string().optional(),
});

export type PendingReviewItem = z.infer<typeof PendingReviewItemSchema>;
