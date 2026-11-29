import type { DataDescribeTableInput, DataDescribeTableOutput } from '../../contracts/tools/data-describe-table.js';
import type { DataListTablesInput, DataListTablesOutput } from '../../contracts/tools/data-list-tables.js';
import type { DataQueryInput, DataQueryOutput } from '../../contracts/tools/data-query.js';

export type ExecutionContext = {
  request_id: string;
  client_name: string;
};

// Connector capability contract (roadmap worksession 43): the router consults
// these flags BEFORE dispatch, so a verb a source does not support fails with
// an explicit domain error — never a silent empty result.
// - `query_engine`: SQL-style sources (snowflake, athena, motherduck, pinot)
//   support all three verbs.
// - `stream_metadata`: log/metadata sources (kafka, kinesis) answer
//   `list_tables`/`describe_table` (topics/streams) but refuse `query` by
//   contract: catalog reads are safe, firehose reads are not.
export type ConnectorKind = 'query_engine' | 'stream_metadata';

export type ConnectorCapabilities = {
  kind: ConnectorKind;
  /** data.query is available for this source. */
  query: boolean;
  /** data.list_tables is available for this source. */
  list_tables: boolean;
  /** data.describe_table is available for this source. */
  describe_table: boolean;
};

export interface WarehouseConnector {
  executeQuery(input: DataQueryInput, ctx: ExecutionContext): Promise<DataQueryOutput>;
  listTables(
    input: DataListTablesInput,
    ctx: ExecutionContext,
  ): Promise<DataListTablesOutput>;
  describeTable(
    input: DataDescribeTableInput,
    ctx: ExecutionContext,
  ): Promise<DataDescribeTableOutput>;
}

