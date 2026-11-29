import { z } from 'zod';

// Process/task lineage (roadmap worksession 41): lifecycle tasks as a
// cross-cutting activity surface — every operation is a prov:Activity with a
// target, actors, and used evidence.
export const TaskAgentSchema = z.object({
  urn: z.string(),
  agent_name: z.string().optional(),
  role: z.string().optional(),
});

export const TaskUsedEntitySchema = z.object({
  urn: z.string(),
  entity_type: z.string().optional(),
});

export const TaskRecordSchema = z.object({
  urn: z.string(),
  operation: z.string(),
  status: z.string(),
  author: z.string(),
  occurred_at: z.string().optional(),
  version: z.number().int().optional(),
  skill_key: z.string().optional(),
  agent_key: z.string().optional(),
  note: z.string().optional(),
  /** Review decisions carry the recorded role (review tasks). */
  approved_by: z.string().optional(),
  approved_role: z.string().optional(),
  /** The policy version the operation ran against, when recorded. */
  policy_version: z.string().optional(),
  /** The version the task acted on (sg:targets). */
  target_urn: z.string().optional(),
  /** Populated on task detail; empty on list rows. */
  agents: z.array(TaskAgentSchema),
  /** Populated on task detail; empty on list rows. */
  used: z.array(TaskUsedEntitySchema),
});

export const ListTasksOutputSchema = z.object({
  tasks: z.array(TaskRecordSchema),
  total: z.number().int(),
});

export type TaskRecord = z.infer<typeof TaskRecordSchema>;
export type ListTasksOutput = z.infer<typeof ListTasksOutputSchema>;
