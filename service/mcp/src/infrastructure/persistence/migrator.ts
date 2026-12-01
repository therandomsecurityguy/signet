import type { Db, DbBatchStatement } from './db.js';
import { migrations } from './migrations/index.js';

export async function runMigrations(db: Db): Promise<void> {
  await db.exec(
    `
CREATE TABLE IF NOT EXISTS schema_migrations (
  id TEXT PRIMARY KEY,
  applied_at TEXT NOT NULL
);
`.trim(),
  );

  const appliedRows = await db.all<{ id: string }[]>(
    'SELECT id FROM schema_migrations',
  );
  const applied = new Set(appliedRows.map((r) => r.id));

  for (const migration of migrations) {
    if (applied.has(migration.id)) continue;

    const statements: DbBatchStatement[] = [
      ...migration.up.map((sql) => ({ sql })),
      {
        sql: 'INSERT INTO schema_migrations (id, applied_at) VALUES (?, ?)',
        params: [migration.id, new Date().toISOString()],
      },
    ];

    // The D1 lane has no interactive transactions: apply each migration as
    // one atomic batch (all-or-nothing), including the bookkeeping insert.
    if (db.batch) {
      await db.batch(statements);
      continue;
    }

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
      await db.exec('ROLLBACK');
      throw err;
    }
  }
}
