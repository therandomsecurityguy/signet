import { z } from 'zod';

export const GossipPeerAnnouncementRecordSchema = z.object({
  announcement_urn: z.string(),
  announcement_artifact_urn: z.string(),
  announcement_sha256: z.string(),
  log_id: z.string(),
  tiles_base_url: z.string(),
  witness_ids: z.array(z.string()),
  valid_from: z.string(),
  valid_until: z.string(),
  sequence: z.number().int().positive(),
  signer_key_ref: z.string(),
  signature_algorithm: z.string(),
  signature_message_sha256: z.string(),
  recorded_by: z.string(),
  recorded_at: z.string(),
  status: z.enum(['active', 'pending', 'expired', 'superseded']),
});

export const CreateGossipPeerAnnouncementInputSchema = z.object({
  tiles_base_url: z.string().min(1).max(2048),
  witness_ids: z.array(z.string().min(1).max(500)).max(64).optional(),
  valid_from: z.string().min(1).max(100),
  valid_until: z.string().min(1).max(100),
  sequence: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  signature: z.object({
    key_ref: z.string().min(1).max(500),
    algorithm: z.string().min(1).max(100),
    signature: z.string().min(1).max(20_000),
  }),
});

export const CreateGossipPeerAnnouncementOutputSchema = z.object({
  announcement: GossipPeerAnnouncementRecordSchema,
  created: z.boolean(),
});

export const ListGossipPeerAnnouncementsQuerySchema = z.object({
  log_id: z.string().min(1).max(500).optional(),
  active_only: z.enum(['true', 'false']).optional(),
});

export const ListGossipPeerAnnouncementsOutputSchema = z.object({
  announcements: z.array(GossipPeerAnnouncementRecordSchema),
});

export type CreateGossipPeerAnnouncementInput = z.infer<
  typeof CreateGossipPeerAnnouncementInputSchema
>;
