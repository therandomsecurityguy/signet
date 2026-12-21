import { z } from 'zod';

import { TimeAwareIdSchema, TimeAwareTagDetailsSchema } from './time-aware-schemas.js';

export const RegistryGetTagInputSchema = z.object({
  tag_name: TimeAwareIdSchema,
});

export const RegistryGetTagOutputSchema = TimeAwareTagDetailsSchema;

export type RegistryGetTagInput = z.infer<typeof RegistryGetTagInputSchema>;
export type RegistryGetTagOutput = z.infer<typeof RegistryGetTagOutputSchema>;
