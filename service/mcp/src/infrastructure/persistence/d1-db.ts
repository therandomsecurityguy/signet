import type { D1ClientLike } from '../../../../registry/domain/signet/db/graph/freeform/registry/d1-client.js';
import type { Db, DbBatchStatement } from './db.js';

// D1 (SQLite) `Db` provider: the SQL stores (API keys, audit) run
// unchanged over D1 through the D1ClientLike seam. Statements are single
// round trips; atomic batches use D1's batch (all-or-nothing). D1 has no
// interactive transactions — the migrator uses `batch` when present and
// never issues BEGIN/COMMIT itself.
export type DbWithBatch = Db & {
  batch(statements: ReadonlyArray<DbBatchStatement>): Promise<void>;
};

export function openD1Db(client: D1ClientLike): DbWithBatch {
  return {
    async exec(sql) {
      await client.execute(sql);
    },
    async run(sql, ...params) {
      await client.execute(sql, params);
      return undefined;
    },
    async get<T = unknown>(sql: string, ...params: unknown[]): Promise<T | undefined> {
      const rows = await client.query(sql, params);
      return rows[0] as unknown as T | undefined;
    },
    async all<T = unknown>(sql: string, ...params: unknown[]): Promise<T> {
      return (await client.query(sql, params)) as unknown as T;
    },
    async batch(statements) {
      if (!client.batch) {
        throw new Error('D1 client does not support batch statements');
      }
      await client.batch(
        statements.map((statement) =>
          statement.params && statement.params.length > 0
            ? { sql: statement.sql, params: statement.params }
            : { sql: statement.sql },
        ),
      );
    },
    async close() {
      // Stateless HTTP seam; nothing to close.
    },
  };
}
