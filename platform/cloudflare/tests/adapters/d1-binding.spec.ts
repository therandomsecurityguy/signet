import { env } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';

import { SqliteApiKeyStore } from '../../../../service/mcp/src/infrastructure/auth/sqlite-api-key-store.js';
import { openD1Db } from '../../../../service/mcp/src/infrastructure/persistence/d1-db.js';
import { runMigrations } from '../../../../service/mcp/src/infrastructure/persistence/migrator.js';
import { createD1BindingClient } from '../../adapters/d1-binding.js';

// The adapter under test wraps the real D1 binding inside workerd (miniflare
// D1 for tests, D1 itself in production) — no mocks: SQL runs on the actual
// SQLite engine the binding provides.
describe('createD1BindingClient (workerd D1 binding)', () => {
  it('round-trips queries and writes', async () => {
    const d1 = createD1BindingClient(env.DB);
    await d1.execute('CREATE TABLE t (id TEXT PRIMARY KEY, n INTEGER)');
    await d1.execute('INSERT INTO t (id, n) VALUES (?, ?)', ['a', 1]);
    await expect(d1.query('SELECT id, n FROM t')).resolves.toEqual([{ id: 'a', n: 1 }]);
  });

  it('batch is all-or-nothing: a failing statement rolls back the batch', async () => {
    const d1 = createD1BindingClient(env.DB);
    await d1.execute('CREATE TABLE b (id TEXT PRIMARY KEY)');
    if (!d1.batch) throw new Error('expected the binding client to support batch');
    await expect(
      d1.batch([
        { sql: 'INSERT INTO b (id) VALUES (?)', params: ['one'] },
        { sql: 'INSERT INTO missing_table VALUES (1)' },
      ]),
    ).rejects.toThrow();
    await expect(d1.query('SELECT id FROM b')).resolves.toEqual([]);
  });

  it('runs the migrator (batch path) and the API-key store unchanged', async () => {
    const db = openD1Db(createD1BindingClient(env.DB));
    await runMigrations(db);
    await runMigrations(db); // idempotent over the binding
    const applied = await db.all<Array<{ id: string }>>('SELECT id FROM schema_migrations');
    expect(applied.length).toBeGreaterThanOrEqual(2);

    const store = new SqliteApiKeyStore({ getDb: async () => db }, { pepper: 'binding-test-pepper' });
    const { token, principal } = await store.create({ owner_label: 'cf-binding' });
    expect(principal).toMatchObject({ type: 'api_key' });
    await expect(store.resolve(token)).resolves.toMatchObject({ type: 'api_key' });
    await expect(store.resolve('agk_deadbeef_not-a-real-secret')).resolves.toBeNull();
  });
});
