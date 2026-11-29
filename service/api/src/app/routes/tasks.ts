import type { OpenAPIHono } from '@hono/zod-openapi';
import { createRoute } from '@hono/zod-openapi';
import { z } from 'zod';

import type { TaskUseCase } from '../../application/usecases/tasks.js';
import { ErrorResponseSchema } from '../../contracts/error.js';
import { ListTasksOutputSchema, TaskRecordSchema } from '../../contracts/tasks.js';
import type { AppEnv } from '../server.js';

const listTasksRoute = createRoute({
  method: 'get',
  path: '/v1/tasks',
  request: {
    query: z.object({
      limit: z.coerce.number().int().min(1).max(200).optional(),
      offset: z.coerce.number().int().min(0).optional(),
      operation: z.string().min(1).max(100).optional(),
      skill_key: z.string().min(1).max(300).optional(),
      agent_key: z.string().min(1).max(300).optional(),
    }),
  },
  responses: {
    200: { content: { 'application/json': { schema: ListTasksOutputSchema } }, description: 'Lifecycle tasks, newest first' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid task listing request' },
  },
});

const getTaskRoute = createRoute({
  method: 'get',
  path: '/v1/tasks/{taskUrn}',
  request: { params: z.object({ taskUrn: z.string().min(1).max(300) }) },
  responses: {
    200: { content: { 'application/json': { schema: TaskRecordSchema } }, description: 'Task detail with actors and used evidence' },
    400: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Invalid task request' },
    404: { content: { 'application/json': { schema: ErrorResponseSchema } }, description: 'Task not found' },
  },
});

export function registerTaskRoutes(
  app: OpenAPIHono<AppEnv>,
  deps: {
    tasks: TaskUseCase;
  },
) {
  app.openapi(listTasksRoute, async (c) => {
    const query = c.req.valid('query');
    return c.json(
      await deps.tasks.list({
        ...(query.limit !== undefined ? { limit: query.limit } : {}),
        ...(query.offset !== undefined ? { offset: query.offset } : {}),
        ...(query.operation !== undefined ? { operation: query.operation } : {}),
        ...(query.skill_key !== undefined ? { skill_key: query.skill_key } : {}),
        ...(query.agent_key !== undefined ? { agent_key: query.agent_key } : {}),
      }),
      200,
    );
  });

  app.openapi(getTaskRoute, async (c) => {
    const taskUrn = c.req.param('taskUrn');
    if (!taskUrn) {
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'Invalid task request.' } }, 400);
    }
    const task = await deps.tasks.get({ task_urn: taskUrn });
    if (!task) {
      return c.json({ error: { code: 'TASK_NOT_FOUND', message: 'Task not found.' } }, 404);
    }
    return c.json(task, 200);
  });
}
