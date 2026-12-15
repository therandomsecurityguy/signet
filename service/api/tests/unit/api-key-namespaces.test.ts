import { afterEach, describe, expect, it } from 'vitest';
import { scryptSync } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { SqliteApiKeyStore } from '../../src/infrastructure/auth/sqlite-api-key-store.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { openSqliteDb } from '../../src/infrastructure/persistence/db.js';
import { createDbProvider, type DbProvider } from '../../src/infrastructure/persistence/db-provider.js';
import { migration_0001_init } from '../../src/infrastructure/persistence/migrations/0001_init.js';
import { migration_0002_api_key_metadata } from '../../src/infrastructure/persistence/migrations/0002_api_key_metadata.js';

const tempDirs: string[] = [];
const providers: DbProvider[] = [];

afterEach(async () => {
  for (const provider of providers.splice(0)) await provider.close();
  for (const dir of tempDirs.splice(0)) await rm(dir, { recursive: true, force: true });
});

async function tempDatabasePath() {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-key-namespace-'));
  tempDirs.push(dir);
  return path.join(dir, 'api.db');
}

async function buildDeps(overrides: NodeJS.ProcessEnv = {}) {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
    ...overrides,
  });
  const deps = buildAppDependencies(env);
  providers.push(deps.db);
  await deps.ready();
  return deps;
}

describe('API-key namespace persistence', () => {
  it('migrates a pre-namespace key row to global and resolves that namespace', async () => {
    const file = await tempDatabasePath();
    const databaseUrl = `file:${file}`;
    const keyId = 'legacy-key';
    const secret = 'not-a-real-key';
    const legacyHash = scryptSync(secret, 'signet-dev-pepper', 32).toString('hex');
    const legacyDb = await openSqliteDb(databaseUrl);
    try {
      for (const migration of [migration_0001_init, migration_0002_api_key_metadata]) {
        for (const sql of migration.up) await legacyDb.exec(sql);
        await legacyDb.run('INSERT INTO schema_migrations (id, applied_at) VALUES (?, ?)', migration.id, '2026-01-01T00:00:00.000Z');
      }
      await legacyDb.run(
        `INSERT INTO api_keys (key_id, key_hash, owner_label, scopes, created_at, expires_at, last_used_at, created_by, revoked_at)
         VALUES (?, ?, ?, ?, ?, NULL, NULL, NULL, NULL)`,
        keyId,
        legacyHash,
        'legacy-global-writer',
        JSON.stringify(['read', 'write']),
        '2026-01-01T00:00:00.000Z',
      );
      const legacyColumns = await legacyDb.all<Array<{ name: string }>>('PRAGMA table_info(api_keys)');
      expect(legacyColumns.map((column) => column.name)).not.toContain('namespace_id');
    } finally {
      await legacyDb.close();
    }

    const provider = createDbProvider(databaseUrl);
    providers.push(provider);
    await provider.ready();
    const store = new SqliteApiKeyStore(provider);
    const db = await provider.getDb();

    const row = await db.get<{ namespace_id: string }>('SELECT namespace_id FROM api_keys WHERE key_id = ?', keyId);
    expect(row).toEqual({ namespace_id: 'global' });
    await expect(store.resolve(`agk_${keyId}_${secret}`)).resolves.toMatchObject({
      type: 'api_key',
      id: keyId,
      namespace_id: 'global',
    });
    await expect(store.get(keyId)).resolves.toMatchObject({ key_id: keyId, namespace_id: 'global', revoked_at: null });
  });

  it('defaults minted keys to global and persists an explicitly assigned namespace on the row, principal, and metadata', async () => {
    const deps = await buildDeps();
    const global = await deps.apiKeyManagement.create({ owner_label: 'default-global' });
    const assigned = await deps.apiKeyManagement.create({ owner_label: 'red-writer', namespace_id: 'team-red' });
    expect(global.metadata.namespace_id).toBe('global');
    expect(assigned.metadata.namespace_id).toBe('team-red');
    await expect(deps.apiKeys.resolve(global.token)).resolves.toMatchObject({ namespace_id: 'global' });
    await expect(deps.apiKeys.resolve(assigned.token)).resolves.toMatchObject({ namespace_id: 'team-red' });

    const db = await deps.db.getDb();
    const rows = await db.all<Array<{ key_id: string; namespace_id: string }>>(
      'SELECT key_id, namespace_id FROM api_keys ORDER BY owner_label',
    );
    expect(rows).toEqual([
      { key_id: global.metadata.key_id, namespace_id: 'global' },
      { key_id: assigned.metadata.key_id, namespace_id: 'team-red' },
    ]);
  });

  it('preserves namespace when rotating a key while invalidating only the old secret', async () => {
    const deps = await buildDeps();
    const created = await deps.apiKeyManagement.create({ owner_label: 'rotating-writer', namespace_id: 'team-blue' });
    const rotated = await deps.apiKeys.rotate({ key_id: created.metadata.key_id });
    expect(rotated).not.toBeNull();
    expect(rotated?.metadata).toMatchObject({ key_id: created.metadata.key_id, namespace_id: 'team-blue' });
    expect(rotated?.token).not.toBe(created.token);
    await expect(deps.apiKeys.resolve(created.token)).resolves.toBeNull();
    await expect(deps.apiKeys.resolve(rotated!.token)).resolves.toMatchObject({
      id: created.metadata.key_id,
      namespace_id: 'team-blue',
    });

    const row = await (await deps.db.getDb()).get<{ key_id: string; namespace_id: string }>(
      'SELECT key_id, namespace_id FROM api_keys WHERE key_id = ?',
      created.metadata.key_id,
    );
    expect(row).toEqual({ key_id: created.metadata.key_id, namespace_id: 'team-blue' });
    expect(await deps.apiKeys.list()).toEqual([
      expect.objectContaining({ key_id: created.metadata.key_id, namespace_id: 'team-blue' }),
    ]);
  });

  it('mints, lists, and rotates namespaced keys through the human-admin HTTP endpoint', async () => {
    const deps = await buildDeps({
      AUTH_MODE: 'dual',
      OKTA_MODE: 'mock',
      OKTA_ADMIN_GROUPS: 'app_signet_admin',
    });
    const app = buildApp(deps);
    const headers = { Authorization: 'Bearer admin-okta-token', 'content-type': 'application/json' };

    const invalid = await app.request('/v1/api-keys', {
      method: 'POST',
      headers,
      body: JSON.stringify({ owner_label: 'bad-namespace', namespace_id: 'INVALID' }),
    });
    expect(invalid.status).toBe(400);

    const created = await app.request('/v1/api-keys', {
      method: 'POST',
      headers,
      body: JSON.stringify({ owner_label: 'http-red-writer', namespace_id: 'team-red', scopes: ['read', 'skills:write'] }),
    });
    expect(created.status).toBe(201);
    const createdBody = (await created.json()) as {
      token: string;
      api_key: { key_id: string; namespace_id: string };
    };
    expect(createdBody.api_key.namespace_id).toBe('team-red');

    const list = await app.request('/v1/api-keys', { headers });
    expect(list.status).toBe(200);
    await expect(list.json()).resolves.toMatchObject({
      api_keys: [expect.objectContaining({ key_id: createdBody.api_key.key_id, namespace_id: 'team-red' })],
    });

    const rotated = await app.request(`/v1/api-keys/${createdBody.api_key.key_id}/rotate`, { method: 'POST', headers });
    expect(rotated.status).toBe(200);
    const rotatedBody = (await rotated.json()) as { token: string; api_key: { namespace_id: string } };
    expect(rotatedBody.api_key.namespace_id).toBe('team-red');
    await expect(deps.apiKeys.resolve(createdBody.token)).resolves.toBeNull();
    await expect(deps.apiKeys.resolve(rotatedBody.token)).resolves.toMatchObject({ namespace_id: 'team-red' });

    const defaultKey = await app.request('/v1/api-keys', {
      method: 'POST',
      headers,
      body: JSON.stringify({ owner_label: 'http-default-global' }),
    });
    expect(defaultKey.status).toBe(201);
    await expect(defaultKey.json()).resolves.toMatchObject({ api_key: { namespace_id: 'global' } });
  });
});
