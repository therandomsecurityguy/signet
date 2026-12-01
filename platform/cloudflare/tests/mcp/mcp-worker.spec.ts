import { env, exports } from 'cloudflare:workers';
import { expect, it } from 'vitest';

import { SqliteApiKeyStore } from '../../../../service/mcp/src/infrastructure/auth/sqlite-api-key-store.js';
import { openD1Db } from '../../../../service/mcp/src/infrastructure/persistence/d1-db.js';
import { D1GraphStore } from '../../../../service/registry/domain/signet/db/graph/freeform/registry/d1-graph-store.js';
import { createD1BindingClient } from '../../adapters/d1-binding.js';
import { R2CasArtifactStore } from '../../adapters/r2-artifacts.js';

// End-to-end through the real Worker entry (mcp/index.ts) inside workerd:
// `exports.default` is the service binding to the deployment under test, so
// every request travels the full production path — loadEnv(vars), the D1
// binding client, `buildAppDependencies` with the override, migrations, auth
// middleware, policy, registry core, and the D1 graph store.
//
// One test on purpose: the Worker memoizes its composition (and with it the
// applied migrations) per isolate, while test storage is restored per test.
const worker = (path: string, init?: RequestInit) =>
  exports.default.fetch(`http://poc.local${path}`, init);

it('serves the registry read plane on Workers backed by D1', async () => {
  // 1. Boot: /healthz is open; the first request composes the app and applies
  //    migrations through the D1 batch path.
  const health = await worker('/healthz');
  expect(health.status).toBe(200);

  // 2. Rate limiting runs through the Durable Object limiter injected at
  //    composition: the headers come from the middleware, and the shared
  //    anonymous bucket decreases between requests — proving the counter
  //    lives in DO storage across requests, not per-request memory.
  const health2 = await worker('/healthz');
  expect(Number(health.headers.get('x-ratelimit-limit'))).toBe(100);
  const remaining1 = Number(health.headers.get('x-ratelimit-remaining'));
  const remaining2 = Number(health2.headers.get('x-ratelimit-remaining'));
  expect(remaining1).toBeGreaterThan(0);
  expect(remaining2).toBe(remaining1 - 1);

  // 3. SQL stores on D1: mint an API key through the same binding the worker
  //    reads from (api_key auth mode).
  const db = openD1Db(createD1BindingClient(env.DB));
  const store = new SqliteApiKeyStore({ getDb: async () => db }, { pepper: env.API_KEY_PEPPER });
  const { token } = await store.create({ owner_label: 'cf-poc-e2e' });

  // 4. Authenticated tool listing: D1-backed key resolution + policy.
  const toolsRes = await worker('/v1/tools', {
    headers: { authorization: `Bearer ${token}` },
  });
  expect(toolsRes.status).toBe(200);
  const tools = (await toolsRes.json()) as { tools: Array<{ name: string }> };
  expect(tools.tools.map((tool) => tool.name)).toContain('registry.list_skills');

  // Unauthenticated calls stay refused.
  await expect(worker('/v1/tools')).resolves.toMatchObject({ status: 401 });

  // 5. Graph on D1: seed a skill through the same binding.
  const graph = new D1GraphStore(createD1BindingClient(env.DB));
  await graph.upsertNode({
    urn: 'urn:sg:skill:cf-poc',
    entity_type: 'SKILL',
    properties: {
      skill_key: 'cf-poc',
      display_name: 'Cloudflare POC',
      description: 'Registry read plane on Workers + D1',
      tags: ['cloudflare'],
    },
  });

  // 6. The read plane returns it over the real HTTP surface.
  const listRes = await worker('/v1/tools/registry.list_skills:execute', {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({}),
  });
  expect(listRes.status).toBe(200);
  const body = (await listRes.json()) as {
    result: { skills: Array<{ skill_key: string; tags?: string[] }> } | null;
    error: unknown;
  };
  expect(body.error).toBeNull();
  const seeded = body.result?.skills.find((skill) => skill.skill_key === 'cf-poc');
  // `tags` comes from the node properties, so this proves the JSON property
  // round-trip through D1, not just row presence.
  expect(seeded).toMatchObject({ skill_key: 'cf-poc', tags: ['cloudflare'] });

  // 7. Artifact CAS on R2: the entry injects the R2-backed store; the read
  //    plane fetches the bytes and re-verifies the content address (the
  //    response's digest_verified comes from the store's re-hash, not a
  //    stored flag).
  const cas = new R2CasArtifactStore(env.BUCKET);
  const artifact = await cas.put({
    bytes: new TextEncoder().encode('{"envelope":"cf-poc"}'),
    media_type: 'application/json',
  });
  const artifactRes = await worker('/v1/tools/registry.get_artifact:execute', {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ sha256: artifact.sha256 }),
  });
  expect(artifactRes.status).toBe(200);
  const artifactBody = (await artifactRes.json()) as {
    result: { sha256: string; content: string; digest_verified: boolean } | null;
    error: unknown;
  };
  expect(artifactBody.error).toBeNull();
  expect(artifactBody.result).toMatchObject({
    sha256: artifact.sha256,
    content: '{"envelope":"cf-poc"}',
    digest_verified: true,
  });

  // Unknown addresses surface the tool contract's error envelope (result
  // null + code), not an internal error — same shape the k8s mcp returns.
  const missing = await worker('/v1/tools/registry.get_artifact:execute', {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ sha256: '0'.repeat(64) }),
  });
  expect(missing.status).toBe(200);
  const missingBody = (await missing.json()) as {
    result: unknown;
    error: { code: string } | null;
  };
  expect(missingBody.result).toBeNull();
  expect(missingBody.error?.code).toBe('REGISTRY_ARTIFACT_NOT_FOUND');
});
