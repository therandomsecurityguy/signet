import { env, exports } from 'cloudflare:workers';
import { expect, it } from 'vitest';

import { SqliteApiKeyStore } from '../../../../service/api/src/infrastructure/auth/sqlite-api-key-store.js';
import { openD1Db } from '../../../../service/api/src/infrastructure/persistence/d1-db.js';
import { sha256Hex } from '../../../../service/registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import { createD1BindingClient } from '../../adapters/d1-binding.js';
import { R2CasArtifactStore } from '../../adapters/r2-artifacts.js';

// End-to-end through the real api Worker entry (api/index.ts) inside
// workerd: `exports.default` is the service binding to the deployment under
// test, so every request travels the production path — loadEnv(vars), the
// D1/R2 binding adapters, the same composition root as the Node service,
// migrations, auth/scope middleware, the OpenAPI routes, and the registry
// core.
//
// One test on purpose: the Worker memoizes its composition (and with it the
// applied migrations) per isolate, while test storage is restored per test.
const api = (path: string, init?: RequestInit) =>
  exports.default.fetch(`http://api-poc.local${path}`, init);

it('serves the management plane on Workers backed by D1 and R2', async () => {
  // 1. Boot: /healthz is open; the first request composes the app and applies
  //    migrations through the D1 batch path.
  const health = await api('/healthz');
  expect(health.status).toBe(200);
  // Rate limiting runs through the Durable Object limiter on this Worker too.
  expect(Number(health.headers.get('x-ratelimit-limit'))).toBe(100);
  expect(Number(health.headers.get('x-ratelimit-remaining'))).toBeGreaterThan(0);

  // 2. Public reads are open (writeAuth protects writes only) and read D1.
  const empty = await api('/v1/skills');
  expect(empty.status).toBe(200);

  // 3. Writes require a D1-backed API key.
  const db = openD1Db(createD1BindingClient(env.DB));
  const store = new SqliteApiKeyStore({ getDb: async () => db }, { pepper: env.API_KEY_PEPPER });
  const { token } = await store.create({ owner_label: 'cf-api-e2e' });

  const denied = await api('/v1/skills', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ skill_key: 'cf-poc-api' }),
  });
  expect(denied.status).toBe(401);

  const created = await api('/v1/skills', {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({
      skill_key: 'cf-poc-api',
      display_name: 'CF API POC',
      description: 'Management plane on Workers + D1',
    }),
  });
  expect([200, 201]).toContain(created.status);

  // 4. The write landed on D1: the public read sees it.
  const listed = await api('/v1/skills');
  expect(listed.status).toBe(200);
  const listedBody = (await listed.json()) as { skills: Array<{ skill_key: string; display_name?: string }> };
  const seeded = listedBody.skills.find((skill) => skill.skill_key === 'cf-poc-api');
  expect(seeded?.display_name).toBe('CF API POC');

  // 5. Artifact bytes over R2: content-addressed fetch with the fail-closed
  //    HTTP contract (Content-Digest + verified marker).
  const cas = new R2CasArtifactStore(env.BUCKET);
  const artifact = await cas.put({
    bytes: new TextEncoder().encode('{"api":"artifact"}'),
    media_type: 'application/json',
  });
  const fetched = await api(`/v1/artifacts/${artifact.sha256}`);
  expect(fetched.status).toBe(200);
  expect(fetched.headers.get('x-artifact-digest-verified')).toBe('true');
  expect(fetched.headers.get('content-digest')).toBeTruthy();
  expect(await fetched.text()).toBe('{"api":"artifact"}');

  // Unknown addresses: clean 404.
  const missing = await api(`/v1/artifacts/${'0'.repeat(64)}`);
  expect(missing.status).toBe(404);

  // Tampered object stored under a valid address: never transported, even
  // with the integrity mode on `warn` — the download surface is fail-closed.
  const tamperedSha = sha256Hex(new TextEncoder().encode('honest'));
  await env.BUCKET.put(
    `${tamperedSha.slice(0, 2)}/${tamperedSha}`,
    new TextEncoder().encode('tampered'),
  );
  const tampered = await api(`/v1/artifacts/${tamperedSha}`);
  expect(tampered.status).toBe(409);
  const tamperedBody = (await tampered.json()) as { error: { code: string } };
  expect(tamperedBody.error.code).toBe('ARTIFACT_DIGEST_MISMATCH');
});
