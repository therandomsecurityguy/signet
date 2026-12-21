import { z } from 'zod';

import {
  TimeAwareIdSchema,
  TimeAwareWorkspaceDetailsSchema,
} from './time-aware-schemas.js';

export const RegistryGetWorkspaceInputSchema = z.object({
  workspace_id: TimeAwareIdSchema,
});

export const RegistryGetWorkspaceOutputSchema = TimeAwareWorkspaceDetailsSchema;

export type RegistryGetWorkspaceInput = z.infer<typeof RegistryGetWorkspaceInputSchema>;
export type RegistryGetWorkspaceOutput = z.infer<typeof RegistryGetWorkspaceOutputSchema>;
