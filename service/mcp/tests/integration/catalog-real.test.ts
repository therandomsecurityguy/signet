import { describe, expect, it } from 'vitest';
import {
  GetQueryExecutionCommand,
  GetQueryResultsCommand,
  StartQueryExecutionCommand,
  StopQueryExecutionCommand,
} from '@aws-sdk/client-athena';

import {
  SnowflakeConnector,
  type SnowflakeConnectionLike,
} from '../../src/infrastructure/connectors/snowflake/snowflake-connector.js';
import {
  AthenaConnector,
  type AthenaClientLike,
} from '../../src/infrastructure/connectors/athena/athena-connector.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';

// Real-mode catalog parity (roadmap worksession 39): the Snowflake and Athena
// connectors were query-only in real mode; these suites exercise the new
// information_schema paths deterministically through injected driver seams —
// SQL construction, binds/literal escaping, execution context, row mapping,
// truncation, and error behavior — without warehouse credentials.
const ctx = { request_id: 'test', client_name: 'test' };

// --- Snowflake fake connection ----------------------------------------------

type SnowflakeScript = {
  executed: Array<{ sqlText: string; binds?: readonly unknown[] }>;
  destroyCount: number;
  onExecute: (sqlText: string, binds?: readonly unknown[]) => {
    rows?: Record<string, unknown>[];
    queryId?: string;
    stall?: boolean;
  };
};

function fakeSnowflakeConnection(): SnowflakeConnectionLike & SnowflakeScript {
  const connection = {
    executed: [] as Array<{ sqlText: string; binds?: readonly unknown[] }>,
    destroyCount: 0,
    onExecute: (
      _sqlText: string,
      _binds?: readonly unknown[],
    ): { rows?: Record<string, unknown>[]; queryId?: string; stall?: boolean } => ({ rows: [] }),
    connect: (cb: (err: undefined) => void) => cb(undefined),
    execute: (options: {
      sqlText: string;
      binds?: readonly unknown[];
      complete: (
        err: undefined,
        stmt: { getQueryId?: () => string } | undefined,
        rows?: Record<string, unknown>[],
      ) => void;
    }) => {
      connection.executed.push({
        sqlText: options.sqlText,
        ...(options.binds !== undefined ? { binds: options.binds } : {}),
      });
      const outcome = connection.onExecute(options.sqlText, options.binds);
      if (outcome.stall) return;
      options.complete(undefined, { getQueryId: () => outcome.queryId ?? 'fake-qid' }, outcome.rows ?? []);
    },
    destroy: (cb: (err: undefined) => void) => {
      connection.destroyCount += 1;
      cb(undefined);
    },
  };
  return connection as unknown as SnowflakeConnectionLike & SnowflakeScript;
}

function snowflakeEnv(overrides: Record<string, string> = {}) {
  return loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    SNOWFLAKE_MODE: 'real',
    SNOWFLAKE_ACCOUNT: 'acct',
    SNOWFLAKE_USERNAME: 'user',
    SNOWFLAKE_PASSWORD: 'pass',
    ...overrides,
  });
}

describe('Snowflake real-mode catalog', () => {
  it('lists tables with bound filters, qualified information_schema, and truncation', async () => {
    const connection = fakeSnowflakeConnection();
    connection.onExecute = (sqlText) =>
      sqlText.includes('information_schema.tables')
        ? {
            rows: [
              { database: 'DEMO_DB', schema: 'PUBLIC', name: 'EXAMPLE_TABLE', type: 'BASE TABLE' },
              { database: 'DEMO_DB', schema: 'PUBLIC', name: 'EXAMPLE_VIEW', type: 'VIEW' },
            ],
          }
        : { rows: [] };
    const connector = new SnowflakeConnector(snowflakeEnv(), () => connection);

    const listed = await connector.listTables(
      { database: 'demo_db', schema: 'public', pattern: 'EX%', limit: 5 },
      ctx,
    );
    expect(listed.tables).toEqual([
      { database: 'DEMO_DB', schema: 'PUBLIC', name: 'EXAMPLE_TABLE', type: 'BASE TABLE' },
      { database: 'DEMO_DB', schema: 'PUBLIC', name: 'EXAMPLE_VIEW', type: 'VIEW' },
    ]);
    expect(listed.truncated).toBe(false);

    const executed = connection.executed.find((entry) => entry.sqlText.includes('information_schema.tables'));
    expect(executed?.sqlText).toContain('FROM demo_db.information_schema.tables');
    expect(executed?.sqlText).toContain("UPPER(table_schema) <> 'INFORMATION_SCHEMA'");
    expect(executed?.sqlText).toContain('UPPER(table_name) LIKE UPPER(?)');
    expect(executed?.binds).toEqual(['public', 'EX%', 5]);

    const limited = await connector.listTables({ database: 'demo_db', limit: 2 }, ctx);
    expect(limited.truncated).toBe(true);
  });

  it('defaults to SNOWFLAKE_DATABASE and requires a database for catalog queries', async () => {
    const connection = fakeSnowflakeConnection();
    connection.onExecute = () => ({ rows: [] });
    const envConnector = new SnowflakeConnector(
      snowflakeEnv({ SNOWFLAKE_DATABASE: 'ENV_DB' }),
      () => connection,
    );
    await envConnector.listTables({}, ctx);
    const executed = connection.executed.find((entry) => entry.sqlText.includes('information_schema.tables'));
    expect(executed?.sqlText).toContain('FROM ENV_DB.information_schema.tables');
    // No filters requested: only the information_schema exclusion is bound-free.
    expect(executed?.binds).toEqual([1000]);

    const bare = new SnowflakeConnector(snowflakeEnv(), () => fakeSnowflakeConnection());
    await expect(bare.listTables({}, ctx)).rejects.toMatchObject({
      code: 'VALIDATION_ERROR',
      safeMessage: expect.stringContaining('SNOWFLAKE_DATABASE'),
    });
  });

  it('rejects unsafe database identifiers before interpolation', async () => {
    const connector = new SnowflakeConnector(snowflakeEnv(), () => fakeSnowflakeConnection());
    await expect(connector.listTables({ database: 'bad-name' }, ctx)).rejects.toMatchObject({
      code: 'VALIDATION_ERROR',
    });
  });

  it('describes a table from information_schema.columns with nullable flags', async () => {
    const connection = fakeSnowflakeConnection();
    connection.onExecute = (sqlText) =>
      sqlText.includes('information_schema.columns')
        ? {
            rows: [
              { column_name: 'ID', data_type: 'NUMBER', is_nullable: 'NO' },
              { column_name: 'CREATED_AT', data_type: 'TIMESTAMP_NTZ', is_nullable: 'YES' },
            ],
          }
        : { rows: [] };
    const connector = new SnowflakeConnector(snowflakeEnv(), () => connection);

    const described = await connector.describeTable(
      { database: 'demo_db', schema: 'public', table: 'example_table' },
      ctx,
    );
    expect(described.columns).toEqual([
      { name: 'ID', type: 'NUMBER', nullable: false },
      { name: 'CREATED_AT', type: 'TIMESTAMP_NTZ', nullable: true },
    ]);

    const executed = connection.executed.find((entry) => entry.sqlText.includes('information_schema.columns'));
    expect(executed?.sqlText).toContain('FROM demo_db.information_schema.columns');
    expect(executed?.binds).toEqual(['public', 'example_table']);
  });

  it('keeps the real query path working and enforces statement timeouts', async () => {
    const connection = fakeSnowflakeConnection();
    connection.onExecute = (sqlText) =>
      /^select/i.test(sqlText)
        ? { rows: [{ ONE: 1 }], queryId: 'snowflake-real-qid' }
        : { rows: [] };
    const connector = new SnowflakeConnector(snowflakeEnv(), () => connection);

    const queried = await connector.executeQuery({ sql: 'select 1 as one' }, ctx);
    expect(queried).toMatchObject({ row_count_returned: 1, warehouse_execution_id: 'snowflake-real-qid' });
    expect(queried.rows).toEqual([{ ONE: 1 }]);
    const selectStatement = connection.executed.find((entry) => /^select/i.test(entry.sqlText));
    expect(selectStatement?.binds).toBeUndefined();

    const stalled = fakeSnowflakeConnection();
    stalled.onExecute = (sqlText) =>
      /^select/i.test(sqlText) ? { stall: true } : { rows: [] };
    const stallingConnector = new SnowflakeConnector(snowflakeEnv(), () => stalled);
    await expect(
      stallingConnector.executeQuery({ sql: 'select 1', timeout_ms: 5 }, ctx),
    ).rejects.toMatchObject({ code: 'CONNECTOR_TIMEOUT' });
    expect(stalled.destroyCount).toBeGreaterThan(0);
  });
});

// --- Athena fake client ------------------------------------------------------

type AthenaScript = {
  starts: Array<{ queryString: string; database?: string }>;
  results: Map<string, { header: string[]; rows: string[][] }>;
  stopped: string[];
};

function fakeAthenaClient(
  resolver: (sql: string) => { header: string[]; rows: string[][] },
): AthenaClientLike & AthenaScript {
  const script = { starts: [], results: new Map(), stopped: [] as string[] } as AthenaScript;
  const send = async (command: unknown): Promise<unknown> => {
    if (command instanceof StartQueryExecutionCommand) {
      const id = `fake-${script.starts.length + 1}`;
      const database = command.input.QueryExecutionContext?.Database;
      script.starts.push({
        queryString: command.input.QueryString ?? '',
        ...(database ? { database } : {}),
      });
      script.results.set(id, resolver(command.input.QueryString ?? ''));
      return { QueryExecutionId: id };
    }
    if (command instanceof GetQueryExecutionCommand) {
      return { QueryExecution: { Status: { State: 'SUCCEEDED' } } };
    }
    if (command instanceof GetQueryResultsCommand) {
      const result = script.results.get(command.input.QueryExecutionId ?? '');
      const header = result?.header ?? [];
      const rows = result?.rows ?? [];
      return {
        ResultSet: {
          Rows: [
            { Data: header.map((value) => ({ VarCharValue: value })) },
            ...rows.map((row) => ({ Data: row.map((value) => ({ VarCharValue: value })) })),
          ],
        },
      };
    }
    if (command instanceof StopQueryExecutionCommand) {
      script.stopped.push(command.input.QueryExecutionId ?? '');
      return {};
    }
    throw new Error('unexpected command');
  };
  return Object.assign({ send }, script) as unknown as AthenaClientLike & AthenaScript;
}

function athenaEnv(overrides: Record<string, string> = {}) {
  return loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    ATHENA_MODE: 'real',
    ATHENA_WORKGROUP: 'wg',
    ATHENA_OUTPUT_S3: 's3://bucket/out',
    ...overrides,
  });
}

describe('Athena real-mode catalog', () => {
  it('lists tables scoped to the database, escaping filter literals', async () => {
    const client = fakeAthenaClient((sql) =>
      sql.includes('information_schema.tables')
        ? {
            header: ['database', 'schema', 'name', 'type'],
            rows: [['demo_db', 'public', 'orders', 'BASE TABLE']],
          }
        : { header: [], rows: [] },
    );
    const connector = new AthenaConnector(athenaEnv(), client as AthenaClientLike);

    const listed = await connector.listTables(
      { database: 'demo_db', schema: 'public', pattern: "O'Brien%", limit: 3 },
      ctx,
    );
    expect(listed.tables).toEqual([
      { database: 'demo_db', schema: 'public', name: 'orders', type: 'BASE TABLE' },
    ]);
    expect(listed.truncated).toBe(false);

    expect(client.starts).toHaveLength(1);
    const start = client.starts[0];
    expect(start?.database).toBe('demo_db');
    expect(start?.queryString).toContain('FROM information_schema.tables');
    expect(start?.queryString).toContain("lower(table_schema) <> 'information_schema'");
    expect(start?.queryString).toContain("lower(table_schema) = lower('public')");
    expect(start?.queryString).toContain("lower(table_name) LIKE lower('O''Brien%')");
    expect(start?.queryString).toContain('LIMIT 3');
  });

  it('describes a table scoped to the database with nullable flags', async () => {
    const client = fakeAthenaClient((sql) =>
      sql.includes('information_schema.columns')
        ? {
            header: ['column_name', 'data_type', 'is_nullable'],
            rows: [
              ['id', 'integer', 'YES'],
              ['created_at', 'timestamp', 'NO'],
            ],
          }
        : { header: [], rows: [] },
    );
    const connector = new AthenaConnector(athenaEnv(), client as AthenaClientLike);

    const described = await connector.describeTable(
      { database: 'demo_db', schema: 'public', table: 'orders' },
      ctx,
    );
    expect(described).toEqual({
      database: 'demo_db',
      schema: 'public',
      table: 'orders',
      columns: [
        { name: 'id', type: 'integer', nullable: true },
        { name: 'created_at', type: 'timestamp', nullable: false },
      ],
    });

    const start = client.starts[0];
    expect(start?.database).toBe('demo_db');
    expect(start?.queryString).toContain('FROM information_schema.columns');
    expect(start?.queryString).toContain("lower(table_name) = lower('orders')");
  });

  it('requires a database for catalog queries', async () => {
    const connector = new AthenaConnector(athenaEnv(), fakeAthenaClient(() => ({ header: [], rows: [] })));
    await expect(connector.listTables({}, ctx)).rejects.toMatchObject({
      code: 'VALIDATION_ERROR',
      safeMessage: expect.stringContaining('database'),
    });
  });

  it('keeps the real query path working through the same execution pipeline', async () => {
    const client = fakeAthenaClient(() => ({ header: ['one'], rows: [['1']] }));
    const connector = new AthenaConnector(athenaEnv(), client as AthenaClientLike);

    const queried = await connector.executeQuery({ sql: 'select 1 as one' }, ctx);
    expect(queried).toMatchObject({
      row_count_returned: 1,
      truncated: false,
      warehouse_execution_id: 'fake-1',
      rows: [{ one: '1' }],
    });
    // The query path carries no execution context; catalog queries do.
    expect(client.starts[0]?.database).toBeUndefined();
    expect(client.starts[0]?.queryString).toBe('select 1 as one');
  });
});
