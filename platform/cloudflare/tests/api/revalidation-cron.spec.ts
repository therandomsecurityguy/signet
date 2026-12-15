import { env } from 'cloudflare:workers';
import { expect, it } from 'vitest';

import { D1GraphStore } from '../../../../service/registry/domain/signet/db/graph/freeform/registry/d1-graph-store.js';
import { runScheduledRevalidation, runScheduledWebhookDelivery } from '../../api/index.js';
import { createD1BindingClient } from '../../adapters/d1-binding.js';

// The cron close-out drives the same create → execute flow the k8s CronJob
// runs over HTTP, but in-process: the scheduled handler calls the api's
// RevalidationUseCase directly over the D1-backed graph. This test invokes
// the handler's runner against the real bindings (migrations run on first
// use) and checks the recorded evidence.
it('runs the scheduled revalidation in-process over D1', async () => {
  const result = await runScheduledRevalidation(env as never);

  expect(result.job_id).toMatch(/^revalidate-cron-/);
  expect(result.created).toBe(true);
  // Empty recertification queue on a fresh instance: the run completes
  // without candidates — the point is that the recorded run exists.
  expect(result.status).toBe('completed');

  const graph = new D1GraphStore(createD1BindingClient(env.DB));
  const jobs = await graph.listNodesByType('REVALIDATION_JOB');
  const job = jobs.find((node) => node.properties['job_id'] === result.job_id);
  expect(job).toBeDefined();
  expect(job?.properties).toMatchObject({
    author: 'revalidation-cron',
    scope: 'due',
    entity_type: 'all',
    limit: 25,
    status: 'completed',
  });
});

it('runs the scheduled webhook drain in-process over D1 (disabled by default)', async () => {
  const result = await runScheduledWebhookDelivery(env as never);
  expect(result).toMatchObject({
    status: 'disabled',
    subscriptions_scanned: 0,
    deliveries_attempted: 0,
  });
});
