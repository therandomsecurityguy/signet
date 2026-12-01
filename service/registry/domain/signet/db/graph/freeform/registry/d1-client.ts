// Minimal D1 seam shared by the D1-backed storage adapters (the graph
// store and the SQL `Db` provider). Two implementations exist:
//
// - the Cloudflare Workers D1 binding, wrapped in the Cloudflare-native
//   target (platform/cloudflare) — bindings are request-scoped objects;
// - `createD1RestClient` (d1-rest-client.ts) for services running outside
//   Workers (self-hosted runs, local development) via the Cloudflare REST
//   API.
//
// SQL in, rows out: the seam keeps the adapters runtime-agnostic and lets
// tests run against a real SQLite engine.
export type D1BatchStatement = {
  sql: string;
  params?: ReadonlyArray<unknown>;
};

export type D1ClientLike = {
  /** Runs a query and returns its rows. */
  query(sql: string, params?: ReadonlyArray<unknown>): Promise<Array<Record<string, unknown>>>;
  /** Runs a statement (DDL/write) without returning rows. */
  execute(sql: string, params?: ReadonlyArray<unknown>): Promise<void>;
  /**
   * Optional atomic batch: statements run sequentially in one transaction,
   * all-or-nothing (D1 batch semantics). Callers that need atomicity must
   * fail closed when the client leaves it unset.
   */
  batch?(statements: ReadonlyArray<D1BatchStatement>): Promise<void>;
};

