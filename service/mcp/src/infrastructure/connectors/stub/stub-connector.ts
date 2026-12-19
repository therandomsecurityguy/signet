import type {
  ExecutionContext,
  WarehouseConnector,
} from '../../../application/ports/warehouse-connector.js';
import type {
  DataDescribeTableInput,
  DataDescribeTableOutput,
} from '../../../contracts/tools/data-describe-table.js';
import type {
  DataListTablesInput,
  DataListTablesOutput,
} from '../../../contracts/tools/data-list-tables.js';
import type { DataPeekInput, DataPeekOutput } from '../../../contracts/tools/data-peek.js';
import { FINGERPRINT_VERSION } from '../../../contracts/tools/data-peek.js';
import type {
  DataQueryInput,
  DataQueryOutput,
} from '../../../contracts/tools/data-query.js';
import { matchesPattern } from '../../../domain/policy/pattern-match.js';

export class StubWarehouseConnector implements WarehouseConnector {
  async executeQuery(_input: DataQueryInput): Promise<DataQueryOutput> {
    return {
      columns: [{ name: 'one', type: 'NUMBER' }],
      rows: [{ one: 1 }],
      row_count_returned: 1,
      truncated: false,
      warehouse_execution_id: 'stub-query-1',
      stats: { stub: true },
    };
  }

  async listTables(
    _input: DataListTablesInput,
    _ctx?: ExecutionContext,
  ): Promise<DataListTablesOutput> {
    const stubTables = [
      { database: 'db', schema: 'public', name: 'example_table', type: 'TABLE' },
    ];
    const tablePatterns = _ctx?.table_patterns;
    if (tablePatterns !== undefined && tablePatterns.length === 0) {
      return { tables: [], truncated: false };
    }
    return {
      tables:
        tablePatterns === undefined
          ? stubTables
          : stubTables.filter((table) => matchesPattern(tablePatterns, table.name)),
      truncated: false,
    };
  }

  async describeTable(
    input: DataDescribeTableInput,
  ): Promise<DataDescribeTableOutput> {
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

  async peek(input: DataPeekInput): Promise<DataPeekOutput> {
    return {
      data_source: input.data_source,
      table: input.table,
      messages: [],
      messages_truncated: false,
      bytes_truncated: false,
      fingerprint_version: FINGERPRINT_VERSION,
      scan: {},
      redaction: { posture: 'shape-only', values_included: false },
    };
  }
}

