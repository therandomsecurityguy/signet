import { afterEach, describe, expect, it } from 'vitest';
import { mkdtemp, rm } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { createServer } from 'node:net';
import type { ServerType } from '@hono/node-server';
import { serve } from '@hono/node-server';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';

const servers: ServerType[] = [];

afterEach(async () => {
  for (const server of servers.splice(0)) {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
});

describe('usage feedback blackbox e2e', () => {
  it('records and reads advisory feedback over real HTTP with durable evidence', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'usage-feedback-blackbox-'));
    try {
      const port = await getFreePort();
      const env = loadEnv({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        HOST: '127.0.0.1',
        PORT: String(port),
        DATABASE_URL: path.join(tmp, 'api.db'),
        REGISTRY_GRAPH_BACKEND: 'json_file',
        REGISTRY_GRAPH_STATE_FILE: path.join(tmp, 'graph', 'state.json'),
        REGISTRY_OBJECTS_DIR: path.join(tmp, 'objects'),
      });
      const deps = buildAppDependencies(env);
      await deps.ready();
      const { token } = await deps.apiKeys.create({ owner_label: 'Feedback Consumer' });
      const started = await new Promise<{ server: ServerType; port: number }>((resolve) => {
        const server = serve({ fetch: buildApp(deps).fetch, hostname: env.HOST, port: env.PORT }, (info) =>
          resolve({ server, port: info.port }),
        );
      });
      servers.push(started.server);
      const baseUrl = `http://127.0.0.1:${started.port}`;
      const headers = { 'content-type': 'application/json', Authorization: `Bearer ${token}` };

      for (const [action, expected] of [['draft', 200], ['validate', 200], ['publish', 200]] as const) {
        const target = action === 'draft' ? '/v1/skills/skill%3Afeedback-bb/drafts' : `/v1/skills/skill%3Afeedback-bb/versions/1/${action}`;
        const body = action === 'draft'
          ? { author: 'consumer', artifact: { content: '# feedback blackbox', original_path: 'skills/feedback-bb.md' } }
          : { author: 'consumer' };
        const response = await fetch(`${baseUrl}${target}`, { method: 'POST', headers, body: JSON.stringify(body) });
        expect(response.status).toBe(expected);
      }

      const payload = {
        report_id: 'blackbox-report-1',
        publication_urn: 'urn:sg:skill-version:skill:feedback-bb@v1',
        outcome: 'partial',
        occurred_at: new Date().toISOString(),
        environment: 'production',
        invocations: 3,
        failure_code: 'dependency_unavailable',
      };
      const recorded = await fetch(`${baseUrl}/v1/usage-feedback`, {
        method: 'POST', headers, body: JSON.stringify(payload),
      });
      expect(recorded.status).toBe(201);
      const record = (await recorded.json()) as {
        usage_feedback: { report_urn: string; evidence_sha256: string };
        created: boolean;
      };
      expect(record.created).toBe(true);

      const replay = await fetch(`${baseUrl}/v1/usage-feedback`, {
        method: 'POST', headers, body: JSON.stringify(payload),
      });
      expect(replay.status).toBe(200);
      expect((await replay.json() as { usage_feedback: { report_urn: string } }).usage_feedback.report_urn).toBe(record.usage_feedback.report_urn);

      const summary = await fetch(
        `${baseUrl}/v1/usage-feedback?publication_urn=${encodeURIComponent(payload.publication_urn)}&window_days=30`,
      );
      expect(summary.status).toBe(200);
      await expect(summary.json()).resolves.toMatchObject({
        advisory: true,
        affects_trust_ranking: false,
        report_count: 1,
        invocations: 3,
        outcomes: { partial: 1 },
        recertification: { posture: 'monitor' },
      });

      const evidence = await fetch(`${baseUrl}/v1/artifacts/${record.usage_feedback.evidence_sha256}`);
      expect(evidence.status).toBe(200);
      await expect(evidence.json()).resolves.toMatchObject({
        schema: 'usage-feedback-report/v1',
        report_id: payload.report_id,
        actor_ref: expect.stringMatching(/^[0-9a-f]{64}$/),
      });
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });
});

async function getFreePort(): Promise<number> {
  return await new Promise<number>((resolve, reject) => {
    const server = createServer();
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') {
        server.close();
        reject(new Error('Failed to reserve free port.'));
        return;
      }
      server.close((err) => (err ? reject(err) : resolve(address.port)));
    });
    server.on('error', reject);
  });
}
