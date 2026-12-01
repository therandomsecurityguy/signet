import type {
  D1BatchStatement,
  D1ClientLike,
} from '../../../service/registry/domain/signet/db/graph/freeform/registry/d1-client.js';

// Workers DB binding → `D1ClientLike`: the production shape of D1 access on
// Cloudflare (request-scoped binding, no API token, no REST proxy). The same
// client backs the registry graph store AND the SQL `Db` provider, so the
// service's graph and its SQL stores (API keys, audit) run on one D1 database.
//
// D1 has no interactive transactions; `batch` is the transactional primitive
// (statements apply in order, all-or-nothing) and is used by the migrator.
export function createD1BindingClient(db: D1Database): D1ClientLike {
  const prepare = (sql: string, params?: ReadonlyArray<unknown>): D1PreparedStatement =>
    params && params.length > 0 ? db.prepare(sql).bind(...params) : db.prepare(sql);

  return {
    async query(sql, params) {
      const result = await prepare(sql, params).all();
      return result.results;
    },
    async execute(sql, params) {
      await prepare(sql, params).run();
    },
    async batch(statements: ReadonlyArray<D1BatchStatement>) {
      await db.batch(statements.map((statement) => prepare(statement.sql, statement.params)));
    },
  };
}
