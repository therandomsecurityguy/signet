import { z } from 'zod';

import { TaskRecordSchema } from './task-schemas.js';

export const RegistryListTasksInputSchema = z.object({
  limit: z.number().int().min(1).max(200).optional(),
  offset: z.number().int().nonnegative().optional(),
  operation: z.string().min(1).max(100).optional(),
  skill_key: z.string().min(1).max(300).optional(),
  agent_key: z.string().min(1).max(300).optional(),
});

export const RegistryListTasksOutputSchema = z.object({
  tasks: z.array(TaskRecordSchema),
  total: z.number().int().nonnegative(),
});

export type RegistryListTasksInput = z.infer<typeof RegistryListTasksInputSchema>;
export type RegistryListTasksOutput = z.infer<typeof RegistryListTasksOutputSchema>;
