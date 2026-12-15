import type { Db, DbBatchStatement } from './db.js';
import { migrations } from './migrations/index.js';

const MAX_MIGRATION_ATTEMPTS = 5;

export async function runMigrations(db: Db): Promise<void> {
  await db.exec(
    `
    CREATE TABLE IF NOT EXISTS schema_migrations (
      id TEXT PRIMARY KEY,
      applied_at TEXT NOT NULL
    );
    `.trim(),
  );

  const appliedRows = await db.all<{ id: string }[]>('SELECT id FROM schema_migrations');
  const applied = new Set(appliedRows.map((r) => r.id));

  migrationsLoop: for (const migration of migrations) {
    if (applied.has(migration.id)) continue;

    for (let attempt = 0; attempt < MAX_MIGRATION_ATTEMPTS; attempt += 1) {
      const statements: DbBatchStatement[] = [
        ...migration.up.map((sql) => ({ sql })),
        {
          sql: 'INSERT INTO schema_migrations (id, applied_at) VALUES (?, ?)',
          params: [migration.id, new Date().toISOString()],
        },
      ];

      try {
        // The D1 lane has no interactive transactions: apply each migration as
        // one atomic batch (all-or-nothing), including the bookkeeping insert.
        if (db.batch) {
          await db.batch(statements);
        } else {
          await db.exec('BEGIN');
          try {
            for (const statement of statements) {
              if (statement.params) {
                await db.run(statement.sql, ...statement.params);
              } else {
                await db.exec(statement.sql);
              }
            }
            await db.exec('COMMIT');
          } catch (err) {
            await db.exec('ROLLBACK').catch(() => undefined);
            throw err;
          }
        }
        continue migrationsLoop;
      } catch (err) {
        // API and MCP can cold-start against one SQLite/D1 database. If the
        // other process committed this exact migration first, the race is
        // complete. Transient writer-lock conflicts get a bounded retry.
        if (await migrationApplied(db, migration.id)) continue migrationsLoop;
        if (attempt === MAX_MIGRATION_ATTEMPTS - 1) throw err;
        await new Promise((resolve) => setTimeout(resolve, 10 * (attempt + 1)));
      }
    }
  }
}

async function migrationApplied(db: Db, migrationId: string): Promise<boolean> {
  const rows = await db.all<{ id: string }[]>('SELECT id FROM schema_migrations WHERE id = ?', migrationId);
  return rows.some((row) => row.id === migrationId);
}
