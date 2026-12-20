import { z } from 'zod';

import { TransparencyLogSummarySchema } from './transparency-log-schemas.js';

export const RegistryListTransparencyLogsInputSchema = z.object({
  limit: z.number().int().min(1).max(500).optional(),
  offset: z.number().int().nonnegative().optional(),
});

export const RegistryListTransparencyLogsOutputSchema = z.object({
  transparency_logs: z.array(TransparencyLogSummarySchema),
});

export type RegistryListTransparencyLogsInput = z.infer<
  typeof RegistryListTransparencyLogsInputSchema
>;
export type RegistryListTransparencyLogsOutput = z.infer<
  typeof RegistryListTransparencyLogsOutputSchema
>;
