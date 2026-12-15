import { z } from 'zod';

import { GovernanceEventSchema } from '../events.js';

const SubscriptionIdSchema = z
  .string()
  .regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/)
  .describe('Operator-assigned stable id (letters, digits, dot, underscore, dash; starting alphanumeric).');

const FilterValuesSchema = z.array(z.string().trim().min(1).max(500)).max(100);

export const CreateWebhookSubscriptionInputSchema = z.object({
  subscription_id: SubscriptionIdSchema,
  endpoint_url: z.string().url().max(2_000),
  event_types: z.array(z.string().trim().min(1).max(100)).min(1).max(100),
  publication_urns: FilterValuesSchema.optional(),
  logical_keys: FilterValuesSchema.optional(),
  enabled: z.boolean().optional(),
});

export const UpdateWebhookSubscriptionInputSchema = z
  .object({
    endpoint_url: z.string().url().max(2_000).optional(),
    event_types: z.array(z.string().trim().min(1).max(100)).max(100).optional(),
    publication_urns: FilterValuesSchema.optional(),
    logical_keys: FilterValuesSchema.optional(),
    enabled: z.boolean().optional(),
  })
  .refine(
    (value) => Object.values(value).some((entry) => entry !== undefined),
    { message: 'Provide at least one webhook subscription field to update.' },
  );

export const WebhookSubscriptionSchema = z.object({
  subscription_id: SubscriptionIdSchema,
  subscription_urn: z.string(),
  endpoint_url: z.string(),
  event_types: z.array(z.string()),
  publication_urns: z.array(z.string()),
  logical_keys: z.array(z.string()),
  enabled: z.boolean(),
  /** Resume cursor: events newer than this canonical position are eligible. */
  cursor_position: z.number().int(),
  created_at: z.string(),
  updated_at: z.string(),
  created_by: z.string(),
});

export const ListWebhookSubscriptionsOutputSchema = z.object({
  subscriptions: z.array(WebhookSubscriptionSchema),
});

export const WebhookDeliverySchema = z.object({
  delivery_id: z.string(),
  delivery_urn: z.string(),
  subscription_id: SubscriptionIdSchema,
  subscription_urn: z.string(),
  generation: z.number().int().nonnegative(),
  replay_of_delivery_urn: z.string().optional(),
  event: GovernanceEventSchema,
  status: z.enum(['pending', 'retrying', 'succeeded', 'dead']),
  attempt_count: z.number().int().nonnegative(),
  max_attempts: z.number().int().positive(),
  next_attempt_at: z.string(),
  created_at: z.string(),
  last_attempt_at: z.string().optional(),
  delivered_at: z.string().optional(),
  last_http_status: z.number().int().optional(),
  last_error_code: z.string().optional(),
});

export const ListWebhookDeliveriesOutputSchema = z.object({
  deliveries: z.array(WebhookDeliverySchema),
});

export const DrainWebhookDeliveriesInputSchema = z.object({
  limit: z.coerce.number().int().positive().max(1_000).optional(),
});

export const DrainWebhookDeliveriesOutputSchema = z.object({
  status: z.enum(['ok', 'disabled']),
  subscriptions_scanned: z.number().int().nonnegative(),
  events_enqueued: z.number().int().nonnegative(),
  deliveries_attempted: z.number().int().nonnegative(),
  succeeded: z.number().int().nonnegative(),
  retrying: z.number().int().nonnegative(),
  dead: z.number().int().nonnegative(),
  skipped: z.number().int().nonnegative(),
});

export const ReplayWebhookDeliveryInputSchema = z.object({});

export const WebhookLimitQuerySchema = z.object({
  limit: z.coerce.number().int().positive().max(200).optional(),
  offset: z.coerce.number().int().min(0).optional(),
});

export type WebhookSubscription = z.infer<typeof WebhookSubscriptionSchema>;
export type WebhookDelivery = z.infer<typeof WebhookDeliverySchema>;
export type CreateWebhookSubscriptionInput = z.infer<typeof CreateWebhookSubscriptionInputSchema>;
export type UpdateWebhookSubscriptionInput = z.infer<typeof UpdateWebhookSubscriptionInputSchema>;
export type DrainWebhookDeliveriesOutput = z.infer<typeof DrainWebhookDeliveriesOutputSchema>;
