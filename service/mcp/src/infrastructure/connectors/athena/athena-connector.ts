import {
  AthenaClient,
  type AthenaClientConfig,
  GetQueryExecutionCommand,
  GetQueryResultsCommand,
  StartQueryExecutionCommand,
  StopQueryExecutionCommand,
} from '@aws-sdk/client-athena';

import type { Env } from '../../config/env.js';
import type { ConnectorCapabilities, ExecutionContext } from '../../../application/ports/warehouse-connector.js';
import type { DataQueryOutput } from '../../../contracts/tools/data-query.js';
import type { DataListTablesOutput } from '../../../contracts/tools/data-list-tables.js';
import type { DataDescribeTableOutput } from '../../../contracts/tools/data-describe-table.js';
import type { DataPeekInput, DataPeekOutput } from '../../../contracts/tools/data-peek.js';
import { DomainError } from '../../../domain/errors/domain-error.js';
import { ErrorCode } from '../../../domain/errors/error-codes.js';

// Test seam: production sends through a real Athena client; tests inject a
// fake client to exercise SQL construction, literal escaping, execution
// context, row parsing, and status handling deterministically.
export type AthenaClientLike = Pick<AthenaClient, 'send'>;

const LIST_TABLES_DEFAULT_LIMIT = 1000;
const LIST_TABLES_MAX_LIMIT = 10_000;

type CatalogQueryResult = {
  columns: Array<{ name: string }>;
  rows: Array<Record<string, unknown>>;
  queryExecutionId: string;
};

export class AthenaConnector {
  readonly capabilities: ConnectorCapabilities = {
    kind: 'query_engine',
    query: true,
    list_tables: true,
    describe_table: true,
    peek: false,
  };

  private readonly client: AthenaClientLike;

  constructor(
    private readonly env: Env,
    client?: AthenaClientLike,
  ) {
    const cfg: AthenaClientConfig = {};
    if (env.AWS_REGION) cfg.region = env.AWS_REGION;
    this.client = client ?? new AthenaClient(cfg);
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
      safeMessage: 'data.peek is not supported for athena; it is a stream-source capability.',
    });
  }

  async executeQuery(
    input: { sql: string; max_rows?: number; timeout_ms?: number },
    _ctx: ExecutionContext,
  ): Promise<DataQueryOutput> {
    if (this.env.ATHENA_MODE === 'mock') {
      return {
        columns: [{ name: 'one', type: 'NUMBER' }],
        rows: [{ one: 1 }],
        row_count_returned: 1,
        truncated: false,
        warehouse_execution_id: 'athena-mock-exec',
        stats: { mocked: true },
      };
    }

    const result = await this.runQuery(input.sql, {
      ...(input.timeout_ms !== undefined ? { timeoutMs: input.timeout_ms } : {}),
    });
    return {
      columns: result.columns,
      rows: result.rows,
      row_count_returned: result.rows.length,
      truncated: false,
      warehouse_execution_id: result.queryExecutionId,
    };
  }

  async listTables(
    input: { database?: string; schema?: string; pattern?: string; limit?: number },
    _ctx: ExecutionContext,
  ): Promise<DataListTablesOutput> {
    if (this.env.ATHENA_MODE === 'mock') {
      return {
        tables: [{ database: 'db', schema: 'default', name: 'ATHENA_TABLE', type: 'TABLE' }],
        truncated: false,
      };
    }

    const database = this.requireCatalogDatabase(input.database);
    const clauses: string[] = ["lower(table_schema) <> 'information_schema'"];
    if (input.schema) {
      clauses.push(`lower(table_schema) = lower(${sqlLiteral(input.schema)})`);
    }
    if (input.pattern) {
      clauses.push(`lower(table_name) LIKE lower(${sqlLiteral(input.pattern)})`);
    }
    const limit = Math.min(
      Math.max(input.limit ?? LIST_TABLES_DEFAULT_LIMIT, 1),
      LIST_TABLES_MAX_LIMIT,
    );
    const sql = [
      'SELECT table_catalog AS "database", table_schema AS "schema", table_name AS "name", table_type AS "type"',
      'FROM information_schema.tables',
      `WHERE ${clauses.join(' AND ')}`,
      'ORDER BY table_schema, table_name',
      `LIMIT ${limit}`,
    ].join('\n');

    const result = await this.runQuery(sql, { database });
    return {
      tables: result.rows.map((row) => ({
        ...(row['database'] != null ? { database: String(row['database']) } : {}),
        ...(row['schema'] != null ? { schema: String(row['schema']) } : {}),
        name: String(row['name']),
        ...(row['type'] != null ? { type: String(row['type']) } : {}),
      })),
      truncated: result.rows.length >= limit,
    };
  }

  async describeTable(
    input: { database: string; schema: string; table: string },
    _ctx: ExecutionContext,
  ): Promise<DataDescribeTableOutput> {
    if (this.env.ATHENA_MODE === 'mock') {
      return {
        database: input.database,
        schema: input.schema,
        table: input.table,
        columns: [{ name: 'id', type: 'varchar', nullable: true }],
      };
    }

    const database = this.requireCatalogDatabase(input.database);
    const sql = [
      'SELECT column_name, data_type, is_nullable',
      'FROM information_schema.columns',
      `WHERE lower(table_schema) = lower(${sqlLiteral(input.schema)})`,
      `AND lower(table_name) = lower(${sqlLiteral(input.table)})`,
      'ORDER BY ordinal_position',
    ].join('\n');

    const result = await this.runQuery(sql, { database });
    return {
      database,
      schema: input.schema,
      table: input.table,
      columns: result.rows.map((row) => ({
        name: String(row['column_name']),
        type: String(row['data_type']),
        nullable: String(row['is_nullable']).toUpperCase() === 'YES',
      })),
    };
  }

  private requireCatalogDatabase(requested: string | undefined): string {
    if (!requested || requested.trim().length === 0) {
      throw new DomainError({
        code: ErrorCode.ValidationError,
        httpStatus: 400,
        safeMessage:
          'Athena catalog queries need a database: pass ?database (the information schema resolves per database).',
      });
    }
    return requested;
  }

  private async runQuery(
    sql: string,
    opts: { database?: string; timeoutMs?: number },
  ): Promise<CatalogQueryResult> {
    const timeoutMs = Math.min(
      Math.max(opts.timeoutMs ?? this.env.TOOL_TIMEOUT_MS_DEFAULT, 1),
      this.env.TOOL_TIMEOUT_MS_HARD_MAX,
    );

    const started = await this.client.send(
      new StartQueryExecutionCommand({
        QueryString: sql,
        WorkGroup: this.env.ATHENA_WORKGROUP,
        ResultConfiguration: {
          OutputLocation: this.env.ATHENA_OUTPUT_S3,
        },
        ...(opts.database ? { QueryExecutionContext: { Database: opts.database } } : {}),
      }),
    );

    const queryExecutionId = started.QueryExecutionId;
    if (!queryExecutionId) {
      throw new DomainError({
        code: ErrorCode.InternalError,
        httpStatus: 502,
        safeMessage: 'Athena query did not return an execution id.',
      });
    }

    const startedAt = Date.now();
    while (true) {
      const status = await this.client.send(
        new GetQueryExecutionCommand({ QueryExecutionId: queryExecutionId }),
      );
      const state = status.QueryExecution?.Status?.State;
      if (state === 'SUCCEEDED') break;
      if (state === 'FAILED' || state === 'CANCELLED') {
        throw new DomainError({
          code: ErrorCode.InternalError,
          httpStatus: 502,
          safeMessage: `Athena query ${state?.toLowerCase() ?? 'failed'}.`,
        });
      }

      if (Date.now() - startedAt > timeoutMs) {
        await this.client.send(
          new StopQueryExecutionCommand({ QueryExecutionId: queryExecutionId }),
        );
        throw new DomainError({
          code: ErrorCode.ConnectorTimeout,
          httpStatus: 504,
          safeMessage: 'The request timed out.',
        });
      }

      await sleep(750);
    }

    const results = await this.client.send(
      new GetQueryResultsCommand({ QueryExecutionId: queryExecutionId }),
    );

    // Minimal v1 parsing: return raw rows as objects where possible.
    const rows = results.ResultSet?.Rows ?? [];
    const header = rows[0]?.Data?.map((d) => d.VarCharValue ?? '') ?? [];
    const dataRows = rows.slice(1);
    const outRows: Record<string, unknown>[] = dataRows.map((r) => {
      const cells = r.Data ?? [];
      const obj: Record<string, unknown> = {};
      header.forEach((h, i) => {
        obj[h || `col_${i}`] = cells[i]?.VarCharValue ?? null;
      });
      return obj;
    });

    return {
      columns: header.map((name) => ({ name })),
      rows: outRows,
      queryExecutionId,
    };
  }
}

// Athena's StartQueryExecution API has no parameter binding, so catalog
// filter values are embedded as escaped literals (doubled single quotes).
function sqlLiteral(value: string): string {
  return `'${value.replaceAll("'", "''")}'`;
}

async function sleep(ms: number) {
  await new Promise((r) => setTimeout(r, ms));
}
