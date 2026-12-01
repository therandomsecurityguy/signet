import type { D1BatchStatement, D1ClientLike } from './d1-client.js';

// Cloudflare REST API lane for D1 (docs: "Query D1 Database"):
//
//   POST /accounts/{account_id}/d1/database/{database_id}/query
//   body:    { "sql": "...", "params": [...] }
//            { "batch": [{ "sql": "...", "params": [...] }, ...] }
//   returns: { "result": [{ "results": [...], "success": true }], "success": true }
//
// Used by services running outside Workers (self-hosted, local
// development). The Cloudflare-native target uses the Workers D1 binding
// behind the same `D1ClientLike` seam instead.
export type D1RestClientConfig = {
  account_id: string;
  database_id: string;
  /** Token with D1 Read/D1 Write permissions (secret; never committed). */
  api_token: string;
  /** Test seam. */
  fetch_fn?: typeof fetch;
  /** Defaults to the public Cloudflare API. */
  base_url?: string;
};

export function createD1RestClient(cfg: D1RestClientConfig): D1ClientLike {
  const fetchFn = cfg.fetch_fn ?? fetch;
  const baseUrl = (cfg.base_url ?? 'https://api.cloudflare.com/client/v4').replace(/\/+$/, '');
  const endpoint = `${baseUrl}/accounts/${encodeURIComponent(cfg.account_id)}/d1/database/${encodeURIComponent(cfg.database_id)}/query`;

  const post = async (
    payload: unknown,
  ): Promise<Array<{ success?: boolean; results?: Array<Record<string, unknown>> }>> => {
    const response = await fetchFn(endpoint, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${cfg.api_token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify(payload),
    });
    if (!response.ok) {
      throw new Error(`D1 query failed with HTTP ${response.status}`);
    }
    const body = (await response.json()) as {
      success?: boolean;
      errors?: Array<{ message?: string }>;
      result?: Array<{ success?: boolean; results?: Array<Record<string, unknown>> }>;
    };
    const firstError = body.errors?.[0]?.message;
    const statements = body.result ?? [];
    const statementFailed = statements.some((statement) => statement.success === false);
    if (!body.success || firstError || statementFailed) {
      throw new Error(`D1 query failed${firstError ? `: ${firstError}` : ''}`);
    }
    return statements;
  };

  const toBody = (statement: D1BatchStatement): unknown =>
    statement.params && statement.params.length > 0
      ? { sql: statement.sql, params: statement.params }
      : { sql: statement.sql };

  return {
    query: async (sql, params) => {
      const statements = await post(params && params.length > 0 ? { sql, params } : { sql });
      return statements[0]?.results ?? [];
    },
    execute: async (sql, params) => {
      await post(params && params.length > 0 ? { sql, params } : { sql });
    },
    batch: async (statements) => {
      await post({ batch: statements.map(toBody) });
    },
  };
}
