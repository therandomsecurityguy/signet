import { z } from 'zod';

export const AdvisorySeveritySchema = z.enum(['low', 'moderate', 'high', 'critical']);

export const AdvisoryMatchSchema = z.object({
  publication_urn: z.string(),
  entity_type: z.enum(['SKILL_VERSION', 'AGENT_VERSION']),
  logical_key: z.string(),
  version: z.number().int(),
  matched_by: z.enum(['artifact_sha256', 'identifier']),
  status: z.string(),
  outcome: z.enum(['revoked', 'already_revoked', 'not_revocable', 'reported']),
});

export const AdvisoryRecordSchema = z.object({
  advisory_urn: z.string(),
  advisory_sha256: z.string(),
  advisory_id: z.string(),
  source: z.string(),
  severity: AdvisorySeveritySchema,
  summary: z.string(),
  published_at: z.string().optional(),
  references: z.array(z.string()),
  signer: z.string(),
  key_ref: z.string(),
  algorithm: z.string(),
  signature: z.string(),
  signature_valid: z.boolean(),
  mode: z.enum(['report', 'enforce']),
  ingested_at: z.string(),
  matches: z.array(AdvisoryMatchSchema),
});

export type AdvisoryRecord = z.infer<typeof AdvisoryRecordSchema>;
