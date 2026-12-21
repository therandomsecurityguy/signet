import { z } from 'zod';

import {
  TimeAwareBaseCommitFilterShape,
  TimeAwareSummarySchema,
} from './time-aware-schemas.js';

export const RegistryListWorkspacesInputSchema = z.object({
  ...TimeAwareBaseCommitFilterShape,
});

export const RegistryListWorkspacesOutputSchema = z.object({
  workspaces: z.array(TimeAwareSummarySchema),
});

export type RegistryListWorkspacesInput = z.infer<typeof RegistryListWorkspacesInputSchema>;
export type RegistryListWorkspacesOutput = z.infer<typeof RegistryListWorkspacesOutputSchema>;
