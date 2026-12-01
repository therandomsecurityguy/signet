import type { D1ClientLike } from './d1-client.js';

// Cloudflare REST API lane for D1 (docs: "Query D1 Database"):
//
//   POST /accounts/{account_id}/d1/database/{database_id}/query
//   body:    { "sql": "...", "params": [...] }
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

  const send = async (
    sql: string,
    params: ReadonlyArray<unknown> | undefined,
  ): Promise<Array<Record<string, unknown>>> => {
    const response = await fetchFn(endpoint, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${cfg.api_token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify(params && params.length > 0 ? { sql, params } : { sql }),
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
    const statement = body.result?.[0];
    if (!body.success || firstError || (statement && statement.success === false)) {
      throw new Error(`D1 query failed${firstError ? `: ${firstError}` : ''}`);
    }
    return statement?.results ?? [];
  };

  return {
    query: (sql, params) => send(sql, params),
    execute: async (sql, params) => {
      await send(sql, params);
    },
  };
}
