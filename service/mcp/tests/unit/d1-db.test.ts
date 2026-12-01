import { afterEach, describe, expect, it } from 'vitest';
import { open, type Database } from 'sqlite';
import sqlite3 from 'sqlite3';

import type {
  D1BatchStatement,
  D1ClientLike,
} from '../../../registry/domain/signet/db/graph/freeform/registry/d1-client.js';
import { SqliteApiKeyStore } from '../../src/infrastructure/auth/sqlite-api-key-store.js';
import { createDbProvider, parseD1Url } from '../../src/infrastructure/persistence/db-provider.js';
import { openD1Db } from '../../src/infrastructure/persistence/d1-db.js';

type SqliteDb = Database<sqlite3.Database, sqlite3.Statement>;

// --- recording fake: seam-mapping unit tests -----------------------------

class RecordingD1 {
  statements: Array<{ sql: string; params?: ReadonlyArray<unknown> }> = [];
  batches: Array<ReadonlyArray<D1BatchStatement>> = [];
  rows: Array<Record<string, unknown>> = [];

  async query(sql: string, params?: ReadonlyArray<unknown>): Promise<Array<Record<string, unknown>>> {
    this.statements.push(params && params.length > 0 ? { sql, params } : { sql });
    return this.rows;
  }

  async execute(sql: string, params?: ReadonlyArray<unknown>): Promise<void> {
    this.statements.push(params && params.length > 0 ? { sql, params } : { sql });
  }

  async batch(statements: ReadonlyArray<D1BatchStatement>): Promise<void> {
    this.batches.push(statements);
  }
}

// --- SQLite-backed fake: provider/migrator/store parity ------------------

function createSqliteD1Client(): D1ClientLike & { sqls: string[]; close(): Promise<void> } {
  const dbPromise = open({ filename: ':memory:', driver: sqlite3.Database });
  const sqls: string[] = [];
  return {
    sqls,
    async query(sql, params) {
      sqls.push(sql);
      const db = (await dbPromise) as SqliteDb;
      return (await db.all(sql, ...((params ?? []) as unknown[]))) as Array<Record<string, unknown>>;
    },
    async execute(sql, params) {
      sqls.push(sql);
      const db = (await dbPromise) as SqliteDb;
      await db.run(sql, ...((params ?? []) as unknown[]));
    },
    async batch(statements) {
      const db = (await dbPromise) as SqliteDb;
      sqls.push(...statements.map((statement) => statement.sql));
      await db.exec('BEGIN');
      try {
        for (const statement of statements) {
          await db.run(statement.sql, ...((statement.params ?? []) as unknown[]));
        }
        await db.exec('COMMIT');
      } catch (err) {
        await db.exec('ROLLBACK');
        throw err;
      }
    },
    async close() {
      const db = await dbPromise;
      await db.close();
    },
  };
}

describe('openD1Db (seam mapping)', () => {
  it('maps exec/run/get/all onto the D1 client', async () => {
    const d1 = new RecordingD1();
    d1.rows = [{ id: 'a' }, { id: 'b' }];
    const db = openD1Db(d1);

    await db.exec('CREATE TABLE t (id TEXT)');
    await db.run('INSERT INTO t (id) VALUES (?)', 'a');
    await expect(db.get<{ id: string }>('SELECT * FROM t WHERE id = ?', 'a')).resolves.toEqual({
      id: 'a',
    });
    await expect(db.all<Array<{ id: string }>>('SELECT * FROM t')).resolves.toEqual([
      { id: 'a' },
      { id: 'b' },
    ]);
    await db.close();

    expect(d1.statements).toEqual([
      { sql: 'CREATE TABLE t (id TEXT)' },
      { sql: 'INSERT INTO t (id) VALUES (?)', params: ['a'] },
      { sql: 'SELECT * FROM t WHERE id = ?', params: ['a'] },
      { sql: 'SELECT * FROM t' },
    ]);
  });

  it('get resolves undefined when no row matches', async () => {
    const d1 = new RecordingD1();
    await expect(openD1Db(d1).get('SELECT 1')).resolves.toBeUndefined();
  });

  it('maps batch statements and fails closed without client batch support', async () => {
    const d1 = new RecordingD1();
    await openD1Db(d1).batch([{ sql: 'A' }, { sql: 'B', params: ['x'] }]);
    expect(d1.batches).toEqual([[{ sql: 'A' }, { sql: 'B', params: ['x'] }]]);

    const unsupported = openD1Db({ query: async () => [], execute: async () => undefined });
    await expect(unsupported.batch([{ sql: 'A' }])).rejects.toThrow(
      'does not support batch statements',
    );
  });
});

describe('parseD1Url', () => {
  it('accepts d1://account/database and rejects other shapes', () => {
    expect(parseD1Url('d1://acct/db')).toEqual({ account_id: 'acct', database_id: 'db' });
    expect(parseD1Url('d1://acct')).toBeNull();
    expect(parseD1Url('d1://acct/db/extra')).toBeNull();
    expect(parseD1Url('file:./state.db')).toBeNull();
    expect(parseD1Url('postgresql://u:p@h/db')).toBeNull();
  });
});

describe('createDbProvider (d1:// lane)', () => {
  const clients: Array<{ close(): Promise<void> }> = [];
  afterEach(async () => {
    for (const client of clients.splice(0)) {
      await client.close();
    }
  });

  it('runs migrations through atomic batches and serves the SQL stores unchanged', async () => {
    const d1 = createSqliteD1Client();
    clients.push(d1);
    const provider = createDbProvider('d1://acct/db', { d1_client: d1 });
    await provider.ready();

    // The migrator used batch exclusively; it never issued BEGIN/COMMIT.
    expect(d1.sqls.some((sql) => /^\s*BEGIN/i.test(sql))).toBe(false);
    expect(d1.sqls.some((sql) => /^\s*COMMIT/i.test(sql))).toBe(false);

    const db = await provider.getDb();
    const applied = await db.all<Array<{ id: string }>>('SELECT id FROM schema_migrations');
    expect(applied.length).toBeGreaterThanOrEqual(1);

    // Idempotent: a second provider over the same database adds nothing.
    const provider2 = createDbProvider('d1://acct/db', { d1_client: d1 });
    await provider2.ready();
    const appliedAgain = await db.all<Array<{ id: string }>>('SELECT id FROM schema_migrations');
    expect(appliedAgain.length).toBe(applied.length);

    // The API-key store runs unchanged over the D1 lane.
    const store = new SqliteApiKeyStore(provider, { pepper: 'd1-test-pepper' });
    const { token, principal } = await store.create({ owner_label: 'd1-roundtrip' });
    expect(principal).toMatchObject({ type: 'api_key' });
    await expect(store.resolve(token)).resolves.toMatchObject({ type: 'api_key' });
    await expect(store.resolve('agk_deadbeef_not-a-real-secret')).resolves.toBeNull();
  });

  it('fails closed without a token when no client is injected', async () => {
    const provider = createDbProvider('d1://acct/db');
    await expect(provider.ready()).rejects.toThrow('D1_API_TOKEN');
  });

  it('rejects malformed d1 urls instead of treating them as sqlite files', () => {
    expect(() => createDbProvider('d1://acct')).toThrow(
      'must match d1://<account_id>/<database_id>',
    );
  });
});
