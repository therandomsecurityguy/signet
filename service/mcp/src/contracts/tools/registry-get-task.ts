import { z } from 'zod';

import { TaskRecordSchema } from './task-schemas.js';

export const RegistryGetTaskInputSchema = z.object({
  task_urn: z.string().min(1).max(300),
});

export const RegistryGetTaskOutputSchema = TaskRecordSchema;

export type RegistryGetTaskInput = z.infer<typeof RegistryGetTaskInputSchema>;
export type RegistryGetTaskOutput = z.infer<typeof RegistryGetTaskOutputSchema>;
