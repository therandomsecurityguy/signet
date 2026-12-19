import type { Env } from '../../config/env.js';
import type {
  ConnectorCapabilities,
  ExecutionContext,
} from '../../../application/ports/warehouse-connector.js';
import type { DataQueryOutput } from '../../../contracts/tools/data-query.js';
import type { DataListTablesOutput } from '../../../contracts/tools/data-list-tables.js';
import type { DataDescribeTableOutput } from '../../../contracts/tools/data-describe-table.js';
import type { DataPeekInput, DataPeekOutput } from '../../../contracts/tools/data-peek.js';
import { DomainError } from '../../../domain/errors/domain-error.js';
import { ErrorCode } from '../../../domain/errors/error-codes.js';
import { matchesPattern } from '../../../domain/policy/pattern-match.js';

// Test seam: production talks HTTP to the configured endpoints; tests inject a
// fake fetch so SQL construction, response mapping, timeouts, and error
// handling run deterministically without a Pinot cluster.
export type FetchLike = typeof fetch;

const LIST_TABLES_DEFAULT_LIMIT = 1000;
const LIST_TABLES_MAX_LIMIT = 10_000;

type PinotQueryResponse = {
  requestId?: unknown;
  exceptions?: unknown;
  resultTable?: {
    dataSchema?: {
      columnNames?: unknown;
      columnDataTypes?: unknown;
    };
    rows?: unknown;
  };
};

type PinotSchemaField = { name?: unknown; dataType?: unknown; fieldType?: unknown };

export class PinotConnector {
  readonly capabilities: ConnectorCapabilities = {
    kind: 'query_engine',
    query: true,
    list_tables: true,
    describe_table: true,
    peek: false,
  };

  constructor(
    private readonly env: Env,
    private readonly fetchFn: FetchLike = fetch,
  ) {}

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
      safeMessage: 'data.peek is not supported for pinot; it is a stream-source capability.',
    });
  }

  async executeQuery(
    input: { sql: string; max_rows?: number; timeout_ms?: number },
    _ctx: ExecutionContext,
  ): Promise<DataQueryOutput> {
    if (this.env.PINOT_MODE === 'mock') {
      return {
        columns: [{ name: 'one', type: 'LONG' }],
        rows: [{ one: 1 }],
        row_count_returned: 1,
        truncated: false,
        warehouse_execution_id: 'pinot-mock-exec',
        stats: { mocked: true },
      };
    }

    this.assertConfigured();
    const timeoutMs = this.clampTimeout(input.timeout_ms);
    const response = await this.request(
      `${trimTrailingSlash(this.env.PINOT_BROKER_URL)}/query/sql`,
      { method: 'POST', body: JSON.stringify({ sql: input.sql }) },
      timeoutMs,
      'Pinot query timed out.',
    );
    const body = (await response.json()) as PinotQueryResponse;

    if (Array.isArray(body.exceptions) && body.exceptions.length > 0) {
      throw new DomainError({
        code: ErrorCode.InternalError,
        httpStatus: 502,
        safeMessage: 'Pinot query failed.',
      });
    }

    const columnNames = asStringArray(body.resultTable?.dataSchema?.columnNames);
    const columnTypes = asStringArray(body.resultTable?.dataSchema?.columnDataTypes);
    const rawRows = Array.isArray(body.resultTable?.rows) ? body.resultTable.rows : [];
    const rows = rawRows.map((row) => {
      const values = Array.isArray(row) ? row : [];
      const object: Record<string, unknown> = {};
      columnNames.forEach((name, index) => {
        object[name || `col_${index}`] = values[index] ?? null;
      });
      return object;
    });

    return {
      columns: columnNames.map((name, index) => ({ name, type: columnTypes[index] })),
      rows,
      row_count_returned: rows.length,
      truncated: false,
      ...(typeof body.requestId === 'string' ? { warehouse_execution_id: body.requestId } : {}),
    };
  }

  async listTables(
    input: { database?: string; schema?: string; pattern?: string; limit?: number },
    ctx: ExecutionContext,
  ): Promise<DataListTablesOutput> {
    const tablePatterns = ctx?.table_patterns;
    if (tablePatterns !== undefined && tablePatterns.length === 0) {
      return { tables: [], truncated: false };
    }
    if (this.env.PINOT_MODE === 'mock') {
      const mockTables = [{ database: 'pinot', schema: 'default', name: 'PINOT_TABLE', type: 'TABLE' }];
      return {
        tables:
          tablePatterns === undefined
            ? mockTables
            : mockTables.filter((table) => matchesPattern(tablePatterns, table.name)),
        truncated: false,
      };
    }

    this.assertConfigured();
    const timeoutMs = this.clampTimeout(undefined);
    const response = await this.request(
      `${trimTrailingSlash(this.env.PINOT_CONTROLLER_URL)}/tables`,
      { method: 'GET' },
      timeoutMs,
      'Pinot request timed out.',
    );
    const payload = (await response.json()) as unknown;
    if (!Array.isArray(payload)) {
      throw new DomainError({
        code: ErrorCode.InternalError,
        httpStatus: 502,
        safeMessage: 'Pinot table listing returned an unexpected payload.',
      });
    }

    // Pinot tables are flat (no databases/schemas); entitlement and caller
    // patterns plus limit apply locally, matching the LIKE semantics of the
    // other sources.
    let names = payload.filter((name): name is string => typeof name === 'string');
    if (tablePatterns !== undefined) {
      names = names.filter((name) => matchesPattern(tablePatterns, name));
    }
    if (input.pattern) {
      names = names.filter((name) => likeMatches(input.pattern ?? '', name));
    }
    names.sort((left, right) => left.localeCompare(right));
    const limit = Math.min(
      Math.max(input.limit ?? LIST_TABLES_DEFAULT_LIMIT, 1),
      LIST_TABLES_MAX_LIMIT,
    );
    const truncated = names.length > limit;

    return {
      tables: names.slice(0, limit).map((name) => ({ name, type: 'TABLE' })),
      truncated,
    };
  }

  async describeTable(
    input: { database: string; schema: string; table: string },
    _ctx: ExecutionContext,
  ): Promise<DataDescribeTableOutput> {
    if (this.env.PINOT_MODE === 'mock') {
      return {
        database: input.database,
        schema: input.schema,
        table: input.table,
        columns: [{ name: 'id', type: 'LONG', nullable: false }],
      };
    }

    this.assertConfigured();
    const timeoutMs = this.clampTimeout(undefined);
    const response = await this.request(
      `${trimTrailingSlash(this.env.PINOT_CONTROLLER_URL)}/tables/${encodeURIComponent(input.table)}/schema`,
      { method: 'GET' },
      timeoutMs,
      'Pinot request timed out.',
    );
    const schema = (await response.json()) as {
      fieldSpecs?: PinotSchemaField[];
      dimensionFieldSpecs?: PinotSchemaField[];
      metricFieldSpecs?: PinotSchemaField[];
      dateTimeFieldSpecs?: PinotSchemaField[];
    };

    const fields: PinotSchemaField[] = Array.isArray(schema.fieldSpecs)
      ? schema.fieldSpecs
      : [
          ...(Array.isArray(schema.dimensionFieldSpecs) ? schema.dimensionFieldSpecs : []),
          ...(Array.isArray(schema.metricFieldSpecs) ? schema.metricFieldSpecs : []),
          ...(Array.isArray(schema.dateTimeFieldSpecs) ? schema.dateTimeFieldSpecs : []),
        ];

    return {
      database: input.database,
      schema: input.schema,
      table: input.table,
      columns: fields
        .filter((field) => typeof field?.name === 'string')
        .map((field) => ({
          name: String(field.name),
          ...(typeof field.dataType === 'string' ? { type: field.dataType } : {}),
        })),
    };
  }

  private clampTimeout(requested: number | undefined): number {
    return Math.min(
      Math.max(requested ?? this.env.TOOL_TIMEOUT_MS_DEFAULT, 1),
      this.env.TOOL_TIMEOUT_MS_HARD_MAX,
    );
  }

  private assertConfigured() {
    if (!this.env.PINOT_CONTROLLER_URL || !this.env.PINOT_BROKER_URL) {
      throw new DomainError({
        code: ErrorCode.InternalError,
        httpStatus: 500,
        safeMessage: 'Pinot is not configured.',
      });
    }
  }

  private async request(
    url: string,
    init: { method: string; body?: string },
    timeoutMs: number,
    timeoutMessage: string,
  ): Promise<Response> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const headers: Record<string, string> = {
        accept: 'application/json',
        ...(init.body ? { 'content-type': 'application/json' } : {}),
        ...(this.env.PINOT_AUTH_TOKEN
          ? { authorization: `Bearer ${this.env.PINOT_AUTH_TOKEN}` }
          : {}),
      };
      const response = await this.fetchFn(url, {
        method: init.method,
        headers,
        ...(init.body ? { body: init.body } : {}),
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new DomainError({
          code: ErrorCode.InternalError,
          httpStatus: 502,
          safeMessage: 'Pinot request failed.',
        });
      }
      return response;
    } catch (err) {
      if (err instanceof DomainError) {
        throw err;
      }
      if (controller.signal.aborted) {
        throw new DomainError({
          code: ErrorCode.ConnectorTimeout,
          httpStatus: 504,
          safeMessage: timeoutMessage,
        });
      }
      throw new DomainError({
        code: ErrorCode.InternalError,
        httpStatus: 502,
        safeMessage: 'Pinot request failed.',
      });
    } finally {
      clearTimeout(timer);
    }
  }
}

function trimTrailingSlash(value: string | undefined): string {
  return (value ?? '').replace(/\/+$/, '');
}

function asStringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === 'string') : [];
}

// SQL-LIKE matching (% = any run, _ = one char), matching the caller-facing
// filter semantics of the other connectors.
function likeMatches(pattern: string, value: string): boolean {
  const escaped = pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const regex = new RegExp(`^${escaped.replaceAll('%', '.*').replaceAll('_', '.')}$`, 'i');
  return regex.test(value);
}
