import type {
  DataDescribeTableOutput,
} from '../../../contracts/tools/data-describe-table.js';
import type {
  DataListTablesOutput,
} from '../../../contracts/tools/data-list-tables.js';
import type { DataPeekInput, DataPeekOutput } from '../../../contracts/tools/data-peek.js';
import { FINGERPRINT_VERSION } from '../../../contracts/tools/data-peek.js';
import type { DataQueryOutput } from '../../../contracts/tools/data-query.js';
import { shapeOfValue } from '../../../domain/data/peek-shaping.js';
import { matchesPattern } from '../../../domain/policy/pattern-match.js';
import type { ExecutionContext } from '../../../application/ports/warehouse-connector.js';

export class MockConnector {
  constructor(private readonly sourceLabel: string) {}

  async executeQuery(
    _input: { sql: string; max_rows?: number; timeout_ms?: number },
    _ctx: ExecutionContext,
  ): Promise<DataQueryOutput> {
    return {
      columns: [{ name: 'source', type: 'TEXT' }, { name: 'one', type: 'NUMBER' }],
      rows: [{ source: this.sourceLabel, one: 1 }],
      row_count_returned: 1,
      truncated: false,
      warehouse_execution_id: `${this.sourceLabel}-mock-exec`,
      stats: { mocked: true },
    };
  }

  async listTables(
    _input: { database?: string; schema?: string; pattern?: string; limit?: number },
    ctx: ExecutionContext,
  ): Promise<DataListTablesOutput> {
    const mockTables = [
      { database: 'db', schema: 'public', name: `${this.sourceLabel}_table`, type: 'TABLE' },
    ];
    const tablePatterns = ctx?.table_patterns;
    if (tablePatterns !== undefined && tablePatterns.length === 0) {
      return { tables: [], truncated: false };
    }
    return {
      tables:
        tablePatterns === undefined
          ? mockTables
          : mockTables.filter((table) => matchesPattern(tablePatterns, table.name)),
      truncated: false,
    };
  }

  async describeTable(
    input: { database: string; schema: string; table: string },
    _ctx: ExecutionContext,
  ): Promise<DataDescribeTableOutput> {
    return {
      database: input.database,
      schema: input.schema,
      table: input.table,
      columns: [{ name: 'id', type: 'VARCHAR', nullable: false }],
    };
  }

  async peek(
    input: DataPeekInput,
    _ctx: ExecutionContext,
  ): Promise<DataPeekOutput> {
    return {
      data_source: input.data_source,
      table: input.table,
      messages: [
        {
          key: { present: true, bytes: 3 },
          value: shapeOfValue(Buffer.from('{"demo":true}')),
        },
      ],
      messages_truncated: false,
      bytes_truncated: false,
      fingerprint_version: FINGERPRINT_VERSION,
      scan: {},
      redaction: { posture: 'shape-only', values_included: false },
    };
  }
}

