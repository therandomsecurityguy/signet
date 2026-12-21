import { z } from 'zod';

import {
  TimeAwareGcPlanPreviewSchema,
  TimeAwareIdSchema,
  TimeAwareTemporalQueryShape,
} from './time-aware-schemas.js';

export const RegistryPreviewGcPlanInputSchema = z.object({
  root_id: TimeAwareIdSchema,
  ...TimeAwareTemporalQueryShape,
});

export const RegistryPreviewGcPlanOutputSchema = TimeAwareGcPlanPreviewSchema;

export type RegistryPreviewGcPlanInput = z.infer<typeof RegistryPreviewGcPlanInputSchema>;
export type RegistryPreviewGcPlanOutput = z.infer<typeof RegistryPreviewGcPlanOutputSchema>;
