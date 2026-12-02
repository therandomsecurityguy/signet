// Sessions-only Cloudflare D1 lane (REST API) for the webapp.
//
// Deliberately self-contained: the webapp compiles with `rootDir: "."` and
// "does not import the registry core directly" (Dockerfile note), so this
// mirrors the thin D1 REST client the services use (registry
// d1-rest-client.ts) for the single `webapp_sessions` table instead of
// pulling cross-package code into the emit graph. The Cloudflare-native port
// of the webapp will use the D1 binding behind this same client surface.
//
// REST shape (docs: "Query D1 Database"):
//   POST /accounts/{account_id}/d1/database/{database_id}/query
//   body:    { "sql": "...", "params": [...] }
//   returns: { "result": [{ "results": [...], "success": true }], "success": true }
export type D1SessionsClient = {
  query(sql: string, params?: ReadonlyArray<unknown>): Promise<Array<Record<string, unknown>>>;
  execute(sql: string, params?: ReadonlyArray<unknown>): Promise<void>;
};

export type D1SessionsClientConfig = {
  account_id: string;
  database_id: string;
  /** Token with D1 Read/D1 Write on the session database (secret). */
  api_token: string;
  /** Test seam. */
  fetch_fn?: typeof fetch;
  /** Defaults to the public Cloudflare API. */
  base_url?: string;
};

/** `d1://<account_id>/<database_id>` — the D1 session lane. */
export function parseD1Url(
  databaseUrl: string,
): { account_id: string; database_id: string } | null {
  const match = /^d1:\/\/([^/\s]+)\/([^/\s]+)$/.exec(databaseUrl.trim());
  if (!match) return null;
  return { account_id: match[1] as string, database_id: match[2] as string };
}

export function createD1SessionsClient(cfg: D1SessionsClientConfig): D1SessionsClient {
  const fetchFn = cfg.fetch_fn ?? ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));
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

  const toBody = (sql: string, params?: ReadonlyArray<unknown>): unknown =>
    params && params.length > 0 ? { sql, params } : { sql };

  return {
    query: async (sql, params) => {
      const statements = await post(toBody(sql, params));
      return statements[0]?.results ?? [];
    },
    execute: async (sql, params) => {
      await post(toBody(sql, params));
    },
  };
}
