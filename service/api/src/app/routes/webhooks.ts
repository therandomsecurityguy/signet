import type { Context } from 'hono';
import type { OpenAPIHono } from '@hono/zod-openapi';
import { createRoute } from '@hono/zod-openapi';
import { z, type ZodType } from 'zod';

import type { RegistryService } from '../../../../registry/application/ports/registry-service.js';
import { RegistryCoreError } from '../../../../registry/application/errors/registry-core-error.js';
import type { AuditPublisher } from '../../application/ports/audit-publisher.js';
import { ApiError } from '../../domain/errors/api-error.js';
import { ErrorResponseSchema } from '../../contracts/error.js';
import {
  CreateWebhookSubscriptionInputSchema,
  DrainWebhookDeliveriesInputSchema,
  DrainWebhookDeliveriesOutputSchema,
  ListWebhookDeliveriesOutputSchema,
  ListWebhookSubscriptionsOutputSchema,
  ReplayWebhookDeliveryInputSchema,
  UpdateWebhookSubscriptionInputSchema,
  WebhookDeliverySchema,
  WebhookLimitQuerySchema,
  WebhookSubscriptionSchema,
} from '../../contracts/webhooks/contracts.js';
import type { AppEnv } from '../server.js';
import { auditApiWrite } from './audit.js';

const subscriptionParams = z.object({ subscription_id: z.string().min(1).max(64) });
const deliveryParams = z.object({ delivery_id: z.string().min(1).max(200) });

const createSubscriptionRoute = createRoute({
  method: 'post',
  path: '/v1/webhook-subscriptions',
  request: { body: { content: { 'application/json': { schema: CreateWebhookSubscriptionInputSchema } } } },
  responses: {
    201: { content: { 'application/json': { schema: WebhookSubscriptionSchema } }, description: 'Webhook subscription created' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid subscription or blocked endpoint' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Not found' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Subscription already exists' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

const listSubscriptionsRoute = createRoute({
  method: 'get',
  path: '/v1/webhook-subscriptions',
  request: { query: WebhookLimitQuerySchema },
  responses: {
    200: { content: { 'application/json': { schema: ListWebhookSubscriptionsOutputSchema } }, description: 'List webhook subscriptions' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid pagination' },
  },
});

const getSubscriptionRoute = createRoute({
  method: 'get',
  path: '/v1/webhook-subscriptions/{subscription_id}',
  request: { params: subscriptionParams },
  responses: {
    200: { content: { 'application/json': { schema: WebhookSubscriptionSchema } }, description: 'Get webhook subscription' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid subscription id' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Subscription not found' },
  },
});

const updateSubscriptionRoute = createRoute({
  method: 'patch',
  path: '/v1/webhook-subscriptions/{subscription_id}',
  request: {
    params: subscriptionParams,
    body: { content: { 'application/json': { schema: UpdateWebhookSubscriptionInputSchema } } },
  },
  responses: {
    200: { content: { 'application/json': { schema: WebhookSubscriptionSchema } }, description: 'Webhook subscription updated' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid update or blocked endpoint' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Subscription not found' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Conflict' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

const disableSubscriptionRoute = createRoute({
  method: 'delete',
  path: '/v1/webhook-subscriptions/{subscription_id}',
  request: { params: subscriptionParams },
  responses: {
    200: { content: { 'application/json': { schema: WebhookSubscriptionSchema } }, description: 'Subscription disabled (record retained for audit)' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid subscription id' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Subscription not found' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Conflict' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

const listDeliveriesRoute = createRoute({
  method: 'get',
  path: '/v1/webhook-subscriptions/{subscription_id}/deliveries',
  request: { params: subscriptionParams, query: WebhookLimitQuerySchema },
  responses: {
    200: { content: { 'application/json': { schema: ListWebhookDeliveriesOutputSchema } }, description: 'List durable delivery attempts for a subscription' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid query' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Subscription not found' },
  },
});

const drainDeliveriesRoute = createRoute({
  method: 'post',
  path: '/v1/webhook-deliveries/drain',
  request: { body: { content: { 'application/json': { schema: DrainWebhookDeliveriesInputSchema } } } },
  responses: {
    200: { content: { 'application/json': { schema: DrainWebhookDeliveriesOutputSchema } }, description: 'Bounded drain of due deliveries (also invoked by cron)' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid drain input' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Not found' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Conflict' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

const replayDeliveryRoute = createRoute({
  method: 'post',
  path: '/v1/webhook-deliveries/{delivery_id}/replay',
  request: {
    params: deliveryParams,
    body: { content: { 'application/json': { schema: ReplayWebhookDeliveryInputSchema } } },
  },
  responses: {
    201: { content: { 'application/json': { schema: WebhookDeliverySchema } }, description: 'Fresh replay delivery generation created (idempotent per original/generation)' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid delivery id' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Delivery not found' },
    409: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Conflict' },
    500: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Internal error' },
  },
});

// Management-plane webhook configuration + durable delivery history. Signed
// payload verification happens in the receiver; this API never exposes the
// deployment signing secret. At-least-once delivery: receivers deduplicate by
// delivery_id, and attempts preserve a stable delivery id across retries.
export function registerWebhookRoutes(
  app: OpenAPIHono<AppEnv>,
  deps: { registry: RegistryService; audit: AuditPublisher },
) {
  app.openapi(createSubscriptionRoute, (c) =>
    write(c, deps, 'POST', CreateWebhookSubscriptionInputSchema, async (input, author) => {
      const subscription = await deps.registry.createWebhookSubscription({
        subscription_id: input.subscription_id,
        endpoint_url: input.endpoint_url,
        event_types: input.event_types,
        author,
        ...(input.publication_urns !== undefined ? { publication_urns: input.publication_urns } : {}),
        ...(input.logical_keys !== undefined ? { logical_keys: input.logical_keys } : {}),
        ...(input.enabled !== undefined ? { enabled: input.enabled } : {}),
      });
      return { status: 201 as const, body: subscription };
    }),
  );

  app.openapi(listSubscriptionsRoute, async (c) => {
    const parsed = WebhookLimitQuerySchema.safeParse(c.req.query());
    if (!parsed.success) return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid webhook list query.' } }, 400);
    return c.json(
      await deps.registry.listWebhookSubscriptions({
        ...(parsed.data.limit !== undefined ? { limit: parsed.data.limit } : {}),
        ...(parsed.data.offset !== undefined ? { offset: parsed.data.offset } : {}),
      }),
      200,
    );
  });

  app.openapi(getSubscriptionRoute, async (c) => {
    const parsed = subscriptionParams.safeParse(c.req.param());
    if (!parsed.success) return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid subscription id.' } }, 400);
    const subscription = await deps.registry.getWebhookSubscription(parsed.data);
    if (!subscription) return c.json({ error: { code: 'WEBHOOK_SUBSCRIPTION_NOT_FOUND', message: 'Webhook subscription not found.' } }, 404);
    return c.json(subscription, 200);
  });

  app.openapi(updateSubscriptionRoute, (c) =>
    write(c, deps, 'PATCH', UpdateWebhookSubscriptionInputSchema, async (input, author) => {
      const subscription = await deps.registry.updateWebhookSubscription({
        ...requireSubscriptionParams(c),
        author,
        ...(input.endpoint_url !== undefined ? { endpoint_url: input.endpoint_url } : {}),
        ...(input.event_types !== undefined ? { event_types: input.event_types } : {}),
        ...(input.publication_urns !== undefined ? { publication_urns: input.publication_urns } : {}),
        ...(input.logical_keys !== undefined ? { logical_keys: input.logical_keys } : {}),
        ...(input.enabled !== undefined ? { enabled: input.enabled } : {}),
      });
      return { status: 200 as const, body: subscription };
    }),
  );

  app.openapi(disableSubscriptionRoute, (c) =>
    write(c, deps, 'DELETE', z.object({}), async (_input, author) => {
      const subscription = await deps.registry.updateWebhookSubscription({
        ...requireSubscriptionParams(c),
        author,
        enabled: false,
      });
      return { status: 200 as const, body: subscription };
    }),
  );

  app.openapi(listDeliveriesRoute, async (c) => {
    const params = subscriptionParams.safeParse(c.req.param());
    const query = WebhookLimitQuerySchema.safeParse(c.req.query());
    if (!params.success || !query.success) {
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid webhook delivery query.' } }, 400);
    }
    try {
      return c.json(
        await deps.registry.listWebhookDeliveries({
          subscription_id: params.data.subscription_id,
          ...(query.data.limit !== undefined ? { limit: query.data.limit } : {}),
          ...(query.data.offset !== undefined ? { offset: query.data.offset } : {}),
        }),
        200,
      );
    } catch (err) {
      if (err instanceof RegistryCoreError && err.code.endsWith('_NOT_FOUND')) {
        return c.json({ error: { code: err.code, message: err.message } }, 404);
      }
      throw err;
    }
  });

  app.openapi(drainDeliveriesRoute, (c) =>
    write(c, deps, 'POST', DrainWebhookDeliveriesInputSchema, async (input) => {
      const result = await deps.registry.drainWebhookDeliveries(
        input.limit !== undefined ? { limit: input.limit } : undefined,
      );
      return { status: 200 as const, body: result };
    }),
  );

  app.openapi(replayDeliveryRoute, (c) =>
    write(c, deps, 'POST', ReplayWebhookDeliveryInputSchema, async (_input, author) => {
      const params = deliveryParams.safeParse(c.req.param());
      if (!params.success) throw new ApiError('VALIDATION_ERROR', 400, 'Invalid delivery id.');
      const delivery = await deps.registry.replayWebhookDelivery({
        delivery_urn: params.data.delivery_id,
        author,
      });
      return { status: 201 as const, body: delivery };
    }),
  );
}

async function write<TInput, TStatus extends 200 | 201, TBody>(
  c: Context<AppEnv>,
  deps: { audit: AuditPublisher },
  method: 'POST' | 'PATCH' | 'DELETE',
  schema: ZodType<TInput>,
  action: (input: TInput, author: string) => Promise<{ status: TStatus; body: TBody }>,
) {
  const principal = c.get('principal');
  const raw: unknown = method === 'DELETE' ? {} : await c.req.json().catch(() => undefined);
  const author = principal?.id ?? 'operator';
  const parsed = method === 'DELETE' ? schema.safeParse({}) : schema.safeParse(raw);
  if (!parsed.success) {
    await audit(c, deps.audit, method, 'deny', 'validation_error', 'VALIDATION_ERROR', raw);
    return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid webhook request payload.' } }, 400);
  }
  try {
    const result = await action(parsed.data, author);
    await audit(c, deps.audit, method, 'allow', 'completed', undefined, parsed.data);
    return c.json(result.body, result.status);
  } catch (err) {
    const mapped = toWebhookApiError(err);
    await audit(c, deps.audit, method, 'deny', mapped.code, mapped.code, parsed.data);
    return c.json({ error: { code: mapped.code, message: mapped.message } }, mapped.httpStatus as 400 | 404 | 409 | 500);
  }
}

async function audit(
  c: Context<AppEnv>,
  publisher: AuditPublisher,
  method: 'POST' | 'PATCH' | 'DELETE',
  policy_effect: 'allow' | 'deny',
  policy_reason: string,
  error_code: string | undefined,
  raw_input: unknown,
) {
  const principal = c.get('principal');
  if (!principal) return;
  await auditApiWrite({
    audit: publisher,
    request_id: c.get('requestId'),
    client_name: c.req.header('X-Agent-Client') ?? 'unknown',
    principal,
    path: c.req.path,
    method,
    raw_input,
    policy_effect,
    policy_reason,
    ...(error_code ? { error_code } : {}),
  });
}

function requireSubscriptionParams(c: Context<AppEnv>) {
  const parsed = subscriptionParams.safeParse(c.req.param());
  if (!parsed.success) throw new ApiError('VALIDATION_ERROR', 400, 'Invalid subscription id.');
  return parsed.data;
}

function toWebhookApiError(err: unknown): ApiError {
  if (err instanceof ApiError) return err;
  if (err instanceof RegistryCoreError) {
    if (err.code.startsWith('WEBHOOK_ENDPOINT_') || err.code === 'WEBHOOK_SUBSCRIPTION_INVALID' || err.code === 'WEBHOOK_CONFIG_INVALID') {
      return new ApiError(err.code, 400, err.message);
    }
    if (err.code.endsWith('_NOT_FOUND')) return new ApiError(err.code, 404, err.message);
    if (err.code === 'WEBHOOK_SUBSCRIPTION_EXISTS' || err.code === 'WEBHOOK_DELIVERY_DISABLED') {
      return new ApiError(err.code, 409, err.message);
    }
    return new ApiError(err.code, 500, err.message);
  }
  return new ApiError('INTERNAL_ERROR', 500, 'Internal error.');
}
