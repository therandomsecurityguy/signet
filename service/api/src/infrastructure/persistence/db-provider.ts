import type { D1ClientLike } from '../../../../registry/domain/signet/db/graph/freeform/registry/d1-client.js';
import { createD1RestClient } from '../../../../registry/domain/signet/db/graph/freeform/registry/d1-rest-client.js';
import type { Db } from './db.js';
import { openSqliteDb } from './db.js';
import { openD1Db } from './d1-db.js';
import { openPgDb } from './pg-db.js';
import { runMigrations } from './migrator.js';

export type DbProvider = {
  ready(): Promise<void>;
  getDb(): Promise<Db>;
  close(): Promise<void>;
};

export type DbProviderOptions = {
  sslRootCertPath?: string | undefined;
  /**
   * Injected D1 client (tests; the Cloudflare-native target passes its
   * Workers binding wrapper here).
   */
  d1_client?: D1ClientLike;
  /**
   * Cloudflare API token for the D1 REST lane (secret). Required for a
   * `d1://` database URL unless a client is injected.
   */
  d1_api_token?: string;
  /** Self-host/test override for the Cloudflare API base URL. */
  d1_base_url?: string;
  /** Test seam for the REST lane. */
  d1_fetch_fn?: typeof fetch;
};

/** `d1://<account_id>/<database_id>` — the Cloudflare D1 lane. */
export function parseD1Url(
  databaseUrl: string,
): { account_id: string; database_id: string } | null {
  const match = /^d1:\/\/([^/\s]+)\/([^/\s]+)$/.exec(databaseUrl.trim());
  if (!match) return null;
  return { account_id: match[1] as string, database_id: match[2] as string };
}

export function createDbProvider(databaseUrl: string, options: DbProviderOptions = {}): DbProvider {
  const usePostgres = /^postgres(ql)?:\/\//i.test(databaseUrl);
  const d1Target = parseD1Url(databaseUrl);
  if (!d1Target && /^d1:/i.test(databaseUrl.trim())) {
    throw new Error('databaseUrl must match d1://<account_id>/<database_id>');
  }
  let dbPromise: Promise<Db> | undefined;
  let readyPromise: Promise<void> | undefined;

  const getDb = async () => {
    if (!dbPromise) {
      dbPromise = (async () => {
        if (d1Target) {
          const client =
            options.d1_client ??
            createD1RestClient({
              account_id: d1Target.account_id,
              database_id: d1Target.database_id,
              api_token: requireD1Token(options),
              ...(options.d1_base_url ? { base_url: options.d1_base_url } : {}),
              ...(options.d1_fetch_fn ? { fetch_fn: options.d1_fetch_fn } : {}),
            });
          return openD1Db(client);
        }
        return usePostgres ? await openPgDb(databaseUrl, options) : await openSqliteDb(databaseUrl);
      })();
    }
    return await dbPromise;
  };

  const ready = async () => {
    if (!readyPromise) {
      readyPromise = (async () => {
        const db = await getDb();
        await runMigrations(db);
      })().catch((err: unknown) => {
        readyPromise = undefined;
        throw err;
      });
    }
    await readyPromise;
  };

  const close = async () => {
    if (!dbPromise) return;
    const db = await dbPromise;
    await db.close();
  };

  return { ready, getDb, close };
}

function requireD1Token(options: DbProviderOptions): string {
  if (!options.d1_api_token) {
    throw new Error('D1_API_TOKEN (d1_api_token) is required for the d1:// database url');
  }
  return options.d1_api_token;
}
