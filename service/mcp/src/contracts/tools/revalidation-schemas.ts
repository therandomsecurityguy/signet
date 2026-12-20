import { z } from 'zod';

export const RevalidationJobIdSchema = z.string().min(1).max(200);

export const RevalidationJobSummarySchema = z.object({
  urn: z.string(),
  properties: z.record(z.string(), z.unknown()),
});
