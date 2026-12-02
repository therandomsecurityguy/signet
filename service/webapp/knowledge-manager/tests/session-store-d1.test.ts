import { mkdtemp, rm } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { open } from 'sqlite';
import sqlite3 from 'sqlite3';
import { describe, expect, it } from 'vitest';

import { createD1SessionsClient, parseD1Url } from '../src/server/persistence/d1.js';
import { D1OperatorSessionStore } from '../src/server/session-store.js';

// A fake `fetch` that speaks the D1 REST protocol over a REAL SQLite engine:
// the store's static create (DDL + column upgrades), the REST client's
// request/response mapping, and the SQL semantics (D1 is SQLite) all run
// end to end — only Cloudflare itself is replaced.
function sqliteBackedFetch(filename: string): typeof fetch {
  const dbPromise = open({ filename, driver: sqlite3.Database });
  return (async (_url: string, init: RequestInit) => {
    const body = JSON.parse(String(init.body)) as { sql: string; params?: unknown[] };
    const db = await dbPromise;
    try {
      if (/^\s*SELECT/i.test(body.sql)) {
        const rows = await db.all(body.sql, ...(body.params ?? []));
        return new Response(
          JSON.stringify({ success: true, result: [{ success: true, results: rows }] }),
          { status: 200 },
        );
      }
      await db.run(body.sql, ...(body.params ?? []));
      return new Response(
        JSON.stringify({ success: true, result: [{ success: true, results: [] }] }),
        { status: 200 },
      );
    } catch (err) {
      // Mirror D1: statement errors surface as an error envelope the client
      // turns into a thrown Error (the store's upgrade loop relies on it).
      return new Response(
        JSON.stringify({
          success: false,
          errors: [{ message: err instanceof Error ? err.message : String(err) }],
          result: [],
        }),
        { status: 200 },
      );
    }
  }) as unknown as typeof fetch;
}

describe('parseD1Url', () => {
  it('accepts d1://account/database and rejects other shapes', () => {
    expect(parseD1Url('d1://acct/db')).toEqual({ account_id: 'acct', database_id: 'db' });
    expect(parseD1Url('d1://acct')).toBeNull();
    expect(parseD1Url('d1://acct/db/extra')).toBeNull();
    expect(parseD1Url('file:./var/knowledge-manager.db')).toBeNull();
  });
});

describe('createD1SessionsClient (REST mapping)', () => {
  it('posts {sql, params} and extracts results from the Cloudflare envelope', async () => {
    const calls: Array<{ url: string; body: unknown; auth: string | undefined }> = [];
    const client = createD1SessionsClient({
      account_id: 'acct',
      database_id: 'db',
      api_token: 'token-1',
      fetch_fn: (async (url: string, init: RequestInit) => {
        calls.push({
          url,
          body: JSON.parse(String(init.body)),
          auth: (init.headers as Record<string, string>)['authorization'],
        });
        return new Response(
          JSON.stringify({ success: true, result: [{ success: true, results: [{ id: 'a' }] }] }),
          { status: 200 },
        );
      }) as unknown as typeof fetch,
    });

    await expect(client.query('SELECT 1 WHERE x = ?', ['a'])).resolves.toEqual([{ id: 'a' }]);
    expect(calls[0]).toMatchObject({
      url: 'https://api.cloudflare.com/client/v4/accounts/acct/d1/database/db/query',
      body: { sql: 'SELECT 1 WHERE x = ?', params: ['a'] },
      auth: 'Bearer token-1',
    });
    expect(await client.query('SELECT 1')).toBeDefined();
  });

  it('fails closed on HTTP errors, envelopes, and statement failures', async () => {
    const failing = (payload: unknown, status = 200) =>
      createD1SessionsClient({
        account_id: 'a',
        database_id: 'd',
        api_token: 't',
        fetch_fn: (async () =>
          new Response(JSON.stringify(payload), { status })) as unknown as typeof fetch,
      });

    await expect(failing({}, 500).execute('SELECT 1')).rejects.toThrow('HTTP 500');
    await expect(
      failing({ success: false, errors: [{ message: 'no such table' }], result: [] }).query('SELECT 1'),
    ).rejects.toThrow('no such table');
    await expect(
      failing({ success: true, result: [{ success: false, results: [] }] }).query('SELECT 1'),
    ).rejects.toThrow('D1 query failed');
  });
});

describe('D1OperatorSessionStore', () => {
  it('persists sessions across store recreation (schema + REST + SQL)', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'knowledge-manager-d1-'));
    try {
      const filename = path.join(tmp, 'sessions.db');
      const fetchFn = sqliteBackedFetch(filename);

      const store = await D1OperatorSessionStore.create({
        databaseUrl: 'd1://acct/db',
        apiToken: 'token',
        ttlMinutes: 60,
        fetchFn,
      });
      const created = await store.create({
        apiToken: 'agk_d1_token',
        principalType: 'okta_user',
        principalId: 'user-1',
        principalEmail: 'operator@example.com',
        groups: ['ops'],
        authMethod: 'okta_access_token',
      });

      const reopened = await D1OperatorSessionStore.create({
        databaseUrl: 'd1://acct/db',
        apiToken: 'token',
        ttlMinutes: 60,
        fetchFn,
      });
      const loaded = await reopened.get(created.id);
      expect(loaded).toMatchObject({
        id: created.id,
        apiToken: 'agk_d1_token',
        principalEmail: 'operator@example.com',
        groups: ['ops'],
        authMethod: 'okta_access_token',
      });
      expect(loaded?.csrfToken).toBeTruthy();

      await reopened.delete(created.id);
      await expect(reopened.get(created.id)).resolves.toBeNull();
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('rejects and cleans expired sessions, and sweeps on create', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'knowledge-manager-d1-expiry-'));
    try {
      const filename = path.join(tmp, 'sessions.db');
      const fetchFn = sqliteBackedFetch(filename);
      const store = await D1OperatorSessionStore.create({
        databaseUrl: 'd1://acct/db',
        apiToken: 'token',
        ttlMinutes: 60,
        fetchFn,
      });

      // An expired row, written directly (as if the session aged out).
      const db = await open({ filename, driver: sqlite3.Database });
      await db.run(
        `INSERT INTO webapp_sessions (
           id, api_token, principal_type, principal_id, groups, scopes, csrf_token, auth_method, created_at, expires_at
         ) VALUES ('old', 't', 'api_key', 'k', '[]', '[]', '', 'api_key', '2000-01-01T00:00:00.000Z', '2000-01-01T00:00:00.000Z')`,
      );
      await expect(store.get('old')).resolves.toBeNull();
      const row = await db.get<{ count: number }>(
        `SELECT COUNT(*) AS count FROM webapp_sessions WHERE id = 'old'`,
      );
      expect(row?.count).toBe(0);

      // The next create() sweeps any other stale rows before inserting.
      await db.run(
        `INSERT INTO webapp_sessions (
           id, api_token, principal_type, principal_id, groups, scopes, csrf_token, auth_method, created_at, expires_at
         ) VALUES ('stale', 't', 'api_key', 'k', '[]', '[]', '', 'api_key', '2000-01-01T00:00:00.000Z', '2000-01-01T00:00:00.000Z')`,
      );
      await store.create({
        apiToken: 'agk_x',
        principalType: 'api_key',
        principalId: 'k',
        groups: [],
        authMethod: 'api_key',
      });
      const stale = await db.get<{ count: number }>(
        `SELECT COUNT(*) AS count FROM webapp_sessions WHERE id = 'stale'`,
      );
      expect(stale?.count).toBe(0);
      await db.close();
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('rejects malformed D1 URLs at create time', async () => {
    await expect(
      D1OperatorSessionStore.create({
        databaseUrl: 'd1://acct',
        apiToken: 'token',
        ttlMinutes: 60,
      }),
    ).rejects.toThrow('must match d1://<account_id>/<database_id>');
  });
});
