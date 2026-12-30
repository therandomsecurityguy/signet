import { z } from 'zod';

export const GovernanceEventSchema = z.object({
  position: z.number().int().nonnegative(),
  event_artifact_urn: z.string(),
  event_sha256: z.string(),
  event_type: z.string(),
  occurred_at: z.string(),
  actor: z.string(),
  logical_urn: z.string(),
  entity_type: z.string(),
  publication_urn: z.string(),
  task_urn: z.string(),
  policy_version: z.string().optional(),
  ontology_version: z.string().optional(),
  envelope_sha256: z.string().optional(),
  job_origin: z.string().optional(),
  job_id: z.string().optional(),
  job_window_key: z.string().optional(),
  policy_snapshot_sha256: z.string().optional(),
});

export const RegistryListEventsInputSchema = z.object({
  event_type: z.string().min(1).max(100).optional(),
  publication_urn: z.string().min(1).max(500).optional(),
  logical_key: z.string().min(1).max(500).optional(),
  since: z.string().min(1).max(100).optional(),
  until: z.string().min(1).max(100).optional(),
  after_position: z.number().int().nonnegative().optional(),
  limit: z.number().int().min(1).max(200).optional(),
});

export const RegistryListEventsOutputSchema = z.object({
  events: z.array(GovernanceEventSchema),
  latest_position: z.number().int().nullable(),
});

export type GovernanceEvent = z.infer<typeof GovernanceEventSchema>;
export type RegistryListEventsInput = z.infer<typeof RegistryListEventsInputSchema>;
export type RegistryListEventsOutput = z.infer<typeof RegistryListEventsOutputSchema>;
