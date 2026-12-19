import snowflake from 'snowflake-sdk';

import type { Env } from '../../config/env.js';
import type { DataDescribeTableOutput } from '../../../contracts/tools/data-describe-table.js';
import type { DataPeekInput, DataPeekOutput } from '../../../contracts/tools/data-peek.js';
import type { DataListTablesOutput } from '../../../contracts/tools/data-list-tables.js';
import type { DataQueryOutput } from '../../../contracts/tools/data-query.js';
import type {
  ConnectorCapabilities,
  ExecutionContext,
} from '../../../application/ports/warehouse-connector.js';
import { DomainError } from '../../../domain/errors/domain-error.js';
import { ErrorCode } from '../../../domain/errors/error-codes.js';
import { matchesPattern } from '../../../domain/policy/pattern-match.js';

// Test seam: production creates real connections through the driver; tests
// inject a fake connection to exercise SQL construction, binds, row mapping,
// and timeout behavior deterministically.
export type SnowflakeConnectionLike = Pick<snowflake.Connection, 'connect' | 'execute' | 'destroy'>;
export type SnowflakeConnectionFactory = () => SnowflakeConnectionLike;

type Bind = string | number | boolean | null;

const IDENTIFIER_PATTERN = /^[A-Za-z_][A-Za-z0-9_$]*$/;
const LIST_TABLES_DEFAULT_LIMIT = 1000;
const LIST_TABLES_MAX_LIMIT = 10_000;

export class SnowflakeConnector {
  readonly capabilities: ConnectorCapabilities = {
    kind: 'query_engine',
    query: true,
    list_tables: true,
    describe_table: true,
    peek: false,
  };

  private readonly createConnection: SnowflakeConnectionFactory;

  constructor(
    private readonly env: Env,
    createConnection?: SnowflakeConnectionFactory,
  ) {
    this.createConnection = createConnection ?? (() => this.buildConnection());
  }

  // data.peek is a stream-source capability (docs/data-peek-design.md): the
  // router refuses before dispatch; this guard keeps the contract true even
  // if a future call path bypasses the router.
  async peek(
    _input: Omit<DataPeekInput, 'data_source'>,
    _ctx: ExecutionContext,
  ): Promise<DataPeekOutput> {
    throw new DomainError({
      code: ErrorCode.PeekNotSupportedForSource,
      httpStatus: 400,
      safeMessage: 'data.peek is not supported for snowflake; it is a stream-source capability.',
    });
  }

  async executeQuery(
    input: { sql: string; max_rows?: number; timeout_ms?: number },
    _ctx: ExecutionContext,
  ): Promise<DataQueryOutput> {
    if (this.env.SNOWFLAKE_MODE === 'mock') {
      return {
        columns: [{ name: 'one', type: 'NUMBER' }],
        rows: [{ one: 1 }],
        row_count_returned: 1,
        truncated: false,
        warehouse_execution_id: 'snowflake-mock-query-id',
        stats: { mocked: true },
      };
    }

    const connection = this.createConnection();
    await new Promise<void>((resolve, reject) => {
      connection.connect((err) => (err ? reject(err) : resolve()));
    });

    const timeoutMs = Math.min(
      Math.max(input.timeout_ms ?? this.env.TOOL_TIMEOUT_MS_DEFAULT, 1),
      this.env.TOOL_TIMEOUT_MS_HARD_MAX,
    );

    try {
      // Enforce the caller's timeout server-side as well as client-side:
      // STATEMENT_TIMEOUT_IN_SECONDS makes Snowflake abort the query itself,
      // and the client-side timer destroys the session (cancelling the
      // statement) if the server has not answered in time.
      await this.runStatement(
        connection,
        `ALTER SESSION SET STATEMENT_TIMEOUT_IN_SECONDS = ${Math.max(1, Math.ceil(timeoutMs / 1000))}`,
        timeoutMs,
      );

      const { rows, queryId } = await this.runStatement(connection, input.sql, timeoutMs);

      const columns =
        rows.length > 0
          ? Object.keys(rows[0] ?? {}).map((name) => ({ name }))
          : [];

      return {
        columns,
        rows,
        row_count_returned: rows.length,
        truncated: false,
        warehouse_execution_id: queryId,
      };
    } catch (err) {
      if (err instanceof DomainError) {
        throw err;
      }
      throw new DomainError({
        code: ErrorCode.InternalError,
        httpStatus: 502,
        safeMessage: 'Snowflake query failed.',
      });
    } finally {
      connection.destroy((_) => undefined);
    }
  }

  async listTables(
    input: { database?: string; schema?: string; pattern?: string; limit?: number },
    ctx: ExecutionContext,
  ): Promise<DataListTablesOutput> {
    const tablePatterns = ctx?.table_patterns;
    if (tablePatterns !== undefined && tablePatterns.length === 0) {
      return { tables: [], truncated: false };
    }
    if (this.env.SNOWFLAKE_MODE === 'mock') {
      const mockTables = [{ database: 'DB', schema: 'PUBLIC', name: 'EXAMPLE_TABLE', type: 'TABLE' }];
      return {
        tables:
          tablePatterns === undefined
            ? mockTables
            : mockTables.filter((table) => matchesPattern(tablePatterns, table.name)),
        truncated: false,
      };
    }

    const database = this.resolveCatalogDatabase(input.database);
    const target = `${database}.information_schema.tables`;
    const clauses: string[] = ["UPPER(table_schema) <> 'INFORMATION_SCHEMA'"];
    const binds: Bind[] = [];
    if (input.schema) {
      clauses.push('UPPER(table_schema) = UPPER(?)');
      binds.push(input.schema);
    }
    if (input.pattern) {
      clauses.push('UPPER(table_name) LIKE UPPER(?)');
      binds.push(input.pattern);
    }
    const limit = Math.min(
      Math.max(input.limit ?? LIST_TABLES_DEFAULT_LIMIT, 1),
      LIST_TABLES_MAX_LIMIT,
    );
    const restrictedTablePatterns =
      tablePatterns !== undefined && !tablePatterns.includes('*');
    // Entitlement filtering is local (case-sensitive glob semantics match
    // describe/query checks); over-fetch up to the existing row cap so a
    // restricted caller's requested limit is filled from allowed rows.
    const fetchLimit = restrictedTablePatterns ? LIST_TABLES_MAX_LIMIT : limit;
    const sql = [
      'SELECT table_catalog AS "database", table_schema AS "schema", table_name AS "name", table_type AS "type"',
      `FROM ${target}`,
      `WHERE ${clauses.join(' AND ')}`,
      'ORDER BY table_schema, table_name',
      'LIMIT ?',
    ].join('\n');

    const rows = await this.withConnection(async (connection) => {
      const timeoutMs = this.env.TOOL_TIMEOUT_MS_HARD_MAX;
      const result = await this.runStatement(connection, sql, timeoutMs, [...binds, fetchLimit]);
      return result.rows;
    });
    const matchedRows = restrictedTablePatterns
      ? rows.filter((row) =>
          matchesPattern(tablePatterns, row['name'] != null ? String(row['name']) : undefined),
        )
      : rows;

    return {
      tables: matchedRows.slice(0, limit).map((row) => ({
        ...(row['database'] != null ? { database: String(row['database']) } : {}),
        ...(row['schema'] != null ? { schema: String(row['schema']) } : {}),
        name: String(row['name']),
        ...(row['type'] != null ? { type: String(row['type']) } : {}),
      })),
      truncated: restrictedTablePatterns
        ? matchedRows.length > limit || rows.length >= fetchLimit
        : rows.length >= limit,
    };
  }

  async describeTable(
    input: { database: string; schema: string; table: string },
    _ctx: ExecutionContext,
  ): Promise<DataDescribeTableOutput> {
    if (this.env.SNOWFLAKE_MODE === 'mock') {
      return {
        database: input.database,
        schema: input.schema,
        table: input.table,
        columns: [
          { name: 'id', type: 'VARCHAR', nullable: false },
          { name: 'created_at', type: 'TIMESTAMP', nullable: true },
        ],
      };
    }

    const database = this.resolveCatalogDatabase(input.database);
    const target = `${database}.information_schema.columns`;
    const sql = [
      'SELECT column_name, data_type, is_nullable',
      `FROM ${target}`,
      'WHERE UPPER(table_schema) = UPPER(?) AND UPPER(table_name) = UPPER(?)',
      'ORDER BY ordinal_position',
    ].join('\n');

    const rows = await this.withConnection(async (connection) => {
      const timeoutMs = this.env.TOOL_TIMEOUT_MS_HARD_MAX;
      const result = await this.runStatement(connection, sql, timeoutMs, [
        input.schema,
        input.table,
      ]);
      return result.rows;
    });

    return {
      database,
      schema: input.schema,
      table: input.table,
      columns: rows.map((row) => ({
        name: String(row['column_name']),
        type: String(row['data_type']),
        nullable: String(row['is_nullable']).toUpperCase() === 'YES',
      })),
    };
  }

  // Catalog queries run against a concrete database: the caller's choice wins,
  // then the deployment default. Identifier validation is required because the
  // database qualifies the information_schema relation (binds cannot parameterize
  // it), and unquoted interpolation preserves Snowflake's case-insensitive
  // identifier semantics for the common alphanumeric/underscore case.
  private resolveCatalogDatabase(requested: string | undefined): string {
    const database = requested ?? this.env.SNOWFLAKE_DATABASE;
    if (!database || database.trim().length === 0) {
      throw new DomainError({
        code: ErrorCode.ValidationError,
        httpStatus: 400,
        safeMessage:
          'Snowflake catalog queries need a database: pass ?database or set SNOWFLAKE_DATABASE.',
      });
    }
    if (!IDENTIFIER_PATTERN.test(database)) {
      throw new DomainError({
        code: ErrorCode.ValidationError,
        httpStatus: 400,
        safeMessage: 'Invalid database identifier for Snowflake catalog query.',
      });
    }
    return database;
  }

  private async withConnection<T>(
    run: (connection: SnowflakeConnectionLike) => Promise<T>,
  ): Promise<T> {
    const connection = this.createConnection();
    await new Promise<void>((resolve, reject) => {
      connection.connect((err) => (err ? reject(err) : resolve()));
    });
    try {
      return await run(connection);
    } catch (err) {
      if (err instanceof DomainError) {
        throw err;
      }
      throw new DomainError({
        code: ErrorCode.InternalError,
        httpStatus: 502,
        safeMessage: 'Snowflake query failed.',
      });
    } finally {
      connection.destroy((_) => undefined);
    }
  }

  private runStatement(
    connection: SnowflakeConnectionLike,
    sqlText: string,
    timeoutMs: number,
    binds?: Bind[],
  ): Promise<{ rows: Record<string, unknown>[]; queryId?: string }> {
    return new Promise((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        // Destroy the session so Snowflake cancels the running statement
        // instead of letting it burn warehouse credits after we gave up.
        connection.destroy(() => undefined);
        reject(
          new DomainError({
            code: ErrorCode.ConnectorTimeout,
            httpStatus: 504,
            safeMessage: 'Snowflake query timed out.',
          }),
        );
      }, timeoutMs);

      connection.execute({
        sqlText,
        ...(binds ? { binds } : {}),
        complete(err, stmt, rows) {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (err) return reject(err);
          resolve({
            rows: (rows ?? []) as Record<string, unknown>[],
            queryId: stmt?.getQueryId?.(),
          });
        },
      });
    });
  }

  private buildConnection(): SnowflakeConnectionLike {
    if (
      !this.env.SNOWFLAKE_ACCOUNT ||
      !this.env.SNOWFLAKE_USERNAME ||
      !this.env.SNOWFLAKE_PASSWORD
    ) {
      throw new DomainError({
        code: ErrorCode.InternalError,
        httpStatus: 500,
        safeMessage: 'Snowflake is not configured.',
      });
    }

    const options: snowflake.ConnectionOptions = {
      account: this.env.SNOWFLAKE_ACCOUNT,
      username: this.env.SNOWFLAKE_USERNAME,
      password: this.env.SNOWFLAKE_PASSWORD,
    };

    if (this.env.SNOWFLAKE_WAREHOUSE) options.warehouse = this.env.SNOWFLAKE_WAREHOUSE;
    if (this.env.SNOWFLAKE_DATABASE) options.database = this.env.SNOWFLAKE_DATABASE;
    if (this.env.SNOWFLAKE_SCHEMA) options.schema = this.env.SNOWFLAKE_SCHEMA;
    if (this.env.SNOWFLAKE_ROLE) options.role = this.env.SNOWFLAKE_ROLE;

    return snowflake.createConnection(options);
  }
}
