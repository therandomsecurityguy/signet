import { afterEach, describe, expect, it } from 'vitest';
import { mkdtemp, rm } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import { openSqliteDb, type SqliteDb } from '../../src/infrastructure/persistence/db.js';
import { runMigrations } from '../../src/infrastructure/persistence/migrator.js';

const tempDirs: string[] = [];
const databases: SqliteDb[] = [];

afterEach(async () => {
  for (const db of databases.splice(0)) await db.close();
  for (const dir of tempDirs.splice(0)) await rm(dir, { recursive: true, force: true });
});

describe('concurrent schema migrations', () => {
  it('lets two cold-start connections apply the shared DDL migrations exactly once', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-migration-race-'));
    tempDirs.push(dir);
    const url = `file:${path.join(dir, 'shared.db')}`;
    const first = await openSqliteDb(url);
    const second = await openSqliteDb(url);
    databases.push(first, second);

    await Promise.all([runMigrations(first), runMigrations(second)]);

    const columns = await first.all<Array<{ name: string }>>('PRAGMA table_info(api_keys)');
    expect(columns.filter((column) => column.name === 'namespace_id')).toHaveLength(1);
    const applied = await first.all<Array<{ id: string }>>('SELECT id FROM schema_migrations');
    expect(applied.filter((row) => row.id === '0003_api_key_namespace')).toHaveLength(1);
  });
});
