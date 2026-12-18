import type { OpenAPIHono } from '@hono/zod-openapi';
import { createRoute } from '@hono/zod-openapi';

import type { AttentionUseCase } from '../../application/usecases/attention.js';
import { AttentionInputSchema, AttentionOutputSchema } from '../../contracts/attention.js';
import { ErrorResponseSchema } from '../../contracts/error.js';
import type { AppEnv } from '../server.js';

const getAttentionRoute = createRoute({
  method: 'get',
  path: '/v1/attention',
  request: { query: AttentionInputSchema },
  responses: {
    200: {
      content: { 'application/json': { schema: AttentionOutputSchema } },
      description:
        'Operator attention inbox: read-only aggregate of trust-root posture, recertification queue, ontology governance, pending reviews, advisories, and transparency verification; fail-soft per category',
    },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid attention query parameters' },
  },
});

// Read-only aggregate inbox. No writes, no new trust machinery: every item
// derives from an existing canonical surface and links back to it.
export function registerAttentionRoutes(app: OpenAPIHono<AppEnv>, deps: { attention: AttentionUseCase }) {
  app.openapi(getAttentionRoute, async (c) => {
    const parsed = AttentionInputSchema.safeParse(c.req.query());
    if (!parsed.success) {
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid attention query parameters.' } }, 400);
    }
    const attention = await deps.attention.execute({
      ...(parsed.data.category ? { category: parsed.data.category } : {}),
      ...(parsed.data.severity ? { severity: parsed.data.severity } : {}),
      ...(parsed.data.expiring_within_days ? { expiring_within_days: parsed.data.expiring_within_days } : {}),
    });
    return c.json(attention, 200);
  });
}