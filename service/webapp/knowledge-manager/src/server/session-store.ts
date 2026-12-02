import { randomUUID } from 'node:crypto';

import type { D1SessionsClient } from './persistence/d1.js';
import { createD1SessionsClient, parseD1Url } from './persistence/d1.js';
import type { SqliteDb } from './persistence/db.js';
import { openSqliteDb } from './persistence/db.js';

// Shared by the SQLite and D1 lanes — one schema, one SQL surface.
const SESSION_TABLE_DDL = `
CREATE TABLE IF NOT EXISTS webapp_sessions (
  id TEXT PRIMARY KEY,
  api_token TEXT NOT NULL,
  principal_type TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  principal_email TEXT,
  principal_display_name TEXT,
  groups TEXT NOT NULL DEFAULT '[]',
  scopes TEXT NOT NULL DEFAULT '[]',
  csrf_token TEXT NOT NULL DEFAULT '',
  auth_method TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
`.trim();

// Sessions created before the CSRF/scope columns existed are upgraded in
// place; duplicate-column errors mean the schema is already current.
const SESSION_UPGRADE_COLUMNS = ['scopes', 'csrf_token'] as const;

const SESSION_INSERT_SQL = `
INSERT INTO webapp_sessions (
  id, api_token, principal_type, principal_id, principal_email, principal_display_name, groups, scopes, csrf_token, auth_method, created_at, expires_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`.trim();

const SESSION_SELECT_SQL = `
SELECT
  id,
  api_token,
  principal_type,
  principal_id,
  principal_email,
  principal_display_name,
  groups,
  scopes,
  csrf_token,
  auth_method,
  created_at,
  expires_at
FROM webapp_sessions
WHERE id = ?
`.trim();

type SessionRow = {
  id: string;
  api_token: string;
  principal_type: 'api_key' | 'okta_user' | 'access_user';
  principal_id: string;
  principal_email: string | null;
  principal_display_name: string | null;
  groups: string | null;
  scopes: string | null;
  csrf_token: string | null;
  auth_method: 'api_key' | 'okta_access_token' | 'cloudflare_access_jwt';
  created_at: string;
  expires_at: string;
};

function sessionFromRow(row: SessionRow): OperatorSession {
  return {
    id: row.id,
    apiToken: row.api_token,
    principalType: row.principal_type,
    principalId: row.principal_id,
    ...(row.principal_email ? { principalEmail: row.principal_email } : {}),
    ...(row.principal_display_name ? { principalDisplayName: row.principal_display_name } : {}),
    groups: parseGroups(row.groups),
    scopes: parseGroups(row.scopes),
    csrfToken: row.csrf_token ?? '',
    authMethod: row.auth_method,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
  };
}

export type OperatorSession = {
  id: string;
  apiToken: string;
  principalType: 'api_key' | 'okta_user' | 'access_user';
  principalId: string;
  principalEmail?: string;
  principalDisplayName?: string;
  groups: string[];
  scopes: string[];
  // Per-session CSRF token, rendered as a hidden form field and verified on
  // every state-changing request.
  csrfToken: string;
  authMethod: 'api_key' | 'okta_access_token' | 'cloudflare_access_jwt';
  createdAt: string;
  expiresAt: string;
};

export interface OperatorSessionStore {
  create(input: {
    apiToken: string;
    principalType: 'api_key' | 'okta_user' | 'access_user';
    principalId: string;
    principalEmail?: string;
    principalDisplayName?: string;
    groups: string[];
    scopes?: string[];
    authMethod: 'api_key' | 'okta_access_token' | 'cloudflare_access_jwt';
  }): Promise<OperatorSession>;
  get(sessionId: string): Promise<OperatorSession | null>;
  delete(sessionId: string): Promise<void>;
}

export class InMemoryOperatorSessionStore implements OperatorSessionStore {
  private readonly sessions = new Map<string, OperatorSession>();

  constructor(private readonly cfg: { ttlMinutes: number }) {}

  create(input: {
    apiToken: string;
    principalType: 'api_key' | 'okta_user' | 'access_user';
    principalId: string;
    principalEmail?: string;
    principalDisplayName?: string;
    groups: string[];
    scopes?: string[];
    authMethod: 'api_key' | 'okta_access_token' | 'cloudflare_access_jwt';
  }): Promise<OperatorSession> {
    this.pruneExpired();

    const now = new Date();
    const expiresAt = new Date(now.getTime() + this.cfg.ttlMinutes * 60_000);
    const session: OperatorSession = {
      id: randomUUID(),
      apiToken: input.apiToken,
      principalType: input.principalType,
      principalId: input.principalId,
      ...(input.principalEmail ? { principalEmail: input.principalEmail } : {}),
      ...(input.principalDisplayName ? { principalDisplayName: input.principalDisplayName } : {}),
      groups: input.groups,
      scopes: input.scopes ?? [],
      csrfToken: randomUUID(),
      authMethod: input.authMethod,
      createdAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
    };

    this.sessions.set(session.id, session);
    return Promise.resolve(session);
  }

  get(sessionId: string): Promise<OperatorSession | null> {
    const session = this.sessions.get(sessionId);
    if (!session) {
      return Promise.resolve(null);
    }

    if (Date.parse(session.expiresAt) <= Date.now()) {
      this.sessions.delete(sessionId);
      return Promise.resolve(null);
    }

    return Promise.resolve(session);
  }

  delete(sessionId: string): Promise<void> {
    this.sessions.delete(sessionId);
    return Promise.resolve();
  }

  private pruneExpired() {
    for (const [sessionId, session] of this.sessions.entries()) {
      if (Date.parse(session.expiresAt) <= Date.now()) {
        this.sessions.delete(sessionId);
      }
    }
  }
}

export class SqliteOperatorSessionStore implements OperatorSessionStore {
  constructor(
    private readonly db: SqliteDb,
    private readonly cfg: { ttlMinutes: number },
  ) {}

  static async create(input: {
    databaseUrl: string;
    ttlMinutes: number;
  }): Promise<SqliteOperatorSessionStore> {
    const db = await openSqliteDb(input.databaseUrl);
    await db.exec(SESSION_TABLE_DDL);
    for (const column of SESSION_UPGRADE_COLUMNS) {
      try {
        await db.exec(`ALTER TABLE webapp_sessions ADD COLUMN ${column} TEXT NOT NULL DEFAULT ''`);
      } catch {
        // Column already exists.
      }
    }
    return new SqliteOperatorSessionStore(db, { ttlMinutes: input.ttlMinutes });
  }

  async create(input: {
    apiToken: string;
    principalType: 'api_key' | 'okta_user' | 'access_user';
    principalId: string;
    principalEmail?: string;
    principalDisplayName?: string;
    groups: string[];
    scopes?: string[];
    authMethod: 'api_key' | 'okta_access_token' | 'cloudflare_access_jwt';
  }): Promise<OperatorSession> {
    await this.deleteExpired();

    const now = new Date();
    const expiresAt = new Date(now.getTime() + this.cfg.ttlMinutes * 60_000);
    const session: OperatorSession = {
      id: randomUUID(),
      apiToken: input.apiToken,
      principalType: input.principalType,
      principalId: input.principalId,
      ...(input.principalEmail ? { principalEmail: input.principalEmail } : {}),
      ...(input.principalDisplayName ? { principalDisplayName: input.principalDisplayName } : {}),
      groups: input.groups,
      scopes: input.scopes ?? [],
      csrfToken: randomUUID(),
      authMethod: input.authMethod,
      createdAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
    };

    await this.db.run(
      SESSION_INSERT_SQL,
      session.id,
      session.apiToken,
      session.principalType,
      session.principalId,
      session.principalEmail ?? null,
      session.principalDisplayName ?? null,
      JSON.stringify(session.groups),
      JSON.stringify(session.scopes),
      session.csrfToken,
      session.authMethod,
      session.createdAt,
      session.expiresAt,
    );

    return session;
  }

  async get(sessionId: string): Promise<OperatorSession | null> {
    const row = await this.db.get<SessionRow>(SESSION_SELECT_SQL, sessionId);

    if (!row) {
      return null;
    }

    if (Date.parse(row.expires_at) <= Date.now()) {
      await this.delete(sessionId);
      return null;
    }

    return sessionFromRow(row);
  }

  async delete(sessionId: string): Promise<void> {
    await this.db.run('DELETE FROM webapp_sessions WHERE id = ?', sessionId);
  }

  private async deleteExpired() {
    await this.db.run('DELETE FROM webapp_sessions WHERE expires_at <= ?', new Date().toISOString());
  }
}

// Cloudflare D1 lane (container deployments): the same schema and queries
// over the REST client (`d1://<account>/<database>` + D1_API_TOKEN). Sessions
// then survive container restarts and instance replacement — the container
// disk is ephemeral.
export class D1OperatorSessionStore implements OperatorSessionStore {
  constructor(
    private readonly client: D1SessionsClient,
    private readonly cfg: { ttlMinutes: number },
  ) {}

  static async create(input: {
    databaseUrl: string;
    apiToken: string;
    ttlMinutes: number;
    fetchFn?: typeof fetch;
    baseUrl?: string;
  }): Promise<D1OperatorSessionStore> {
    const target = parseD1Url(input.databaseUrl);
    if (!target) {
      throw new Error('databaseUrl must match d1://<account_id>/<database_id> for the D1 session lane');
    }
    const client = createD1SessionsClient({
      account_id: target.account_id,
      database_id: target.database_id,
      api_token: input.apiToken,
      ...(input.fetchFn ? { fetch_fn: input.fetchFn } : {}),
      ...(input.baseUrl ? { base_url: input.baseUrl } : {}),
    });
    await client.execute(SESSION_TABLE_DDL);
    for (const column of SESSION_UPGRADE_COLUMNS) {
      try {
        await client.execute(`ALTER TABLE webapp_sessions ADD COLUMN ${column} TEXT NOT NULL DEFAULT ''`);
      } catch {
        // Column already exists (D1 reports the duplicate; same as SQLite).
      }
    }
    return new D1OperatorSessionStore(client, { ttlMinutes: input.ttlMinutes });
  }

  async create(input: {
    apiToken: string;
    principalType: 'api_key' | 'okta_user' | 'access_user';
    principalId: string;
    principalEmail?: string;
    principalDisplayName?: string;
    groups: string[];
    scopes?: string[];
    authMethod: 'api_key' | 'okta_access_token' | 'cloudflare_access_jwt';
  }): Promise<OperatorSession> {
    await this.deleteExpired();

    const now = new Date();
    const expiresAt = new Date(now.getTime() + this.cfg.ttlMinutes * 60_000);
    const session: OperatorSession = {
      id: randomUUID(),
      apiToken: input.apiToken,
      principalType: input.principalType,
      principalId: input.principalId,
      ...(input.principalEmail ? { principalEmail: input.principalEmail } : {}),
      ...(input.principalDisplayName ? { principalDisplayName: input.principalDisplayName } : {}),
      groups: input.groups,
      scopes: input.scopes ?? [],
      csrfToken: randomUUID(),
      authMethod: input.authMethod,
      createdAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
    };

    await this.client.execute(SESSION_INSERT_SQL, [
      session.id,
      session.apiToken,
      session.principalType,
      session.principalId,
      session.principalEmail ?? null,
      session.principalDisplayName ?? null,
      JSON.stringify(session.groups),
      JSON.stringify(session.scopes),
      session.csrfToken,
      session.authMethod,
      session.createdAt,
      session.expiresAt,
    ]);

    return session;
  }

  async get(sessionId: string): Promise<OperatorSession | null> {
    const rows = await this.client.query(SESSION_SELECT_SQL, [sessionId]);
    const row = rows[0] as SessionRow | undefined;
    if (!row) {
      return null;
    }
    if (Date.parse(row.expires_at) <= Date.now()) {
      await this.delete(sessionId);
      return null;
    }
    return sessionFromRow(row);
  }

  async delete(sessionId: string): Promise<void> {
    await this.client.execute('DELETE FROM webapp_sessions WHERE id = ?', [sessionId]);
  }

  private async deleteExpired(): Promise<void> {
    await this.client.execute('DELETE FROM webapp_sessions WHERE expires_at <= ?', [
      new Date().toISOString(),
    ]);
  }
}

function parseGroups(raw: string | null): string[] {
  if (!raw) {
    return [];
  }
  try {
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? parsed.filter((entry): entry is string => typeof entry === 'string') : [];
  } catch {
    return [];
  }
}
