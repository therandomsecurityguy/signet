import { z } from 'zod';

import {
  TransparencyLogIdSchema,
  TransparencyLogTimelineOutputSchema,
} from './transparency-log-schemas.js';

export const RegistryGetTransparencyLogTimelineInputSchema = z.object({
  log_id: TransparencyLogIdSchema,
});

export const RegistryGetTransparencyLogTimelineOutputSchema = TransparencyLogTimelineOutputSchema;

export type RegistryGetTransparencyLogTimelineInput = z.infer<
  typeof RegistryGetTransparencyLogTimelineInputSchema
>;
export type RegistryGetTransparencyLogTimelineOutput = z.infer<
  typeof RegistryGetTransparencyLogTimelineOutputSchema
>;
