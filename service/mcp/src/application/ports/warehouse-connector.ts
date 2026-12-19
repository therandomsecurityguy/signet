import type { DataDescribeTableInput, DataDescribeTableOutput } from '../../contracts/tools/data-describe-table.js';
import type { DataListTablesInput, DataListTablesOutput } from '../../contracts/tools/data-list-tables.js';
import type { DataPeekInput, DataPeekOutput } from '../../contracts/tools/data-peek.js';
import type { DataQueryInput, DataQueryOutput } from '../../contracts/tools/data-query.js';

export type ExecutionContext = {
  request_id: string;
  client_name: string;
  /**
   * Entitlement-derived object patterns for `data.list_tables` (absent =>
   * unrestricted). Present patterns filter listed objects by name before the
   * caller limit/truncation are applied; an empty list returns none.
   */
  table_patterns?: string[];
  /**
   * Entitlement-derived Kafka consumer-group patterns (absent => unrestricted).
   * Present patterns constrain which consumer groups `data.describe_table`
   * may fetch lag for and expose (filtered locally after listing); an empty
   * list skips group reads and exposes none.
   */
  consumer_group_patterns?: string[];
};

// Connector capability contract (roadmap worksession 43): the router consults
// these flags BEFORE dispatch, so a verb a source does not support fails with
// an explicit domain error — never a silent empty result.
// - `query_engine`: SQL-style sources (snowflake, athena, motherduck, pinot)
//   support the three query verbs.
// - `stream_metadata`: log/metadata sources (kafka, kinesis) answer
//   `list_tables`/`describe_table` (topics/streams) but refuse `query` by
//   contract: catalog reads are safe, firehose reads are not. Bounded
//   sampling (`peek`) is a stream-class verb behind an explicit deployment
//   switch (docs/data-peek-design.md).
export type ConnectorKind = 'query_engine' | 'stream_metadata';

export type ConnectorCapabilities = {
  kind: ConnectorKind;
  /** data.query is available for this source. */
  query: boolean;
  /** data.list_tables is available for this source. */
  list_tables: boolean;
  /** data.describe_table is available for this source. */
  describe_table: boolean;
  /** data.peek is a stream-class verb (still gated by <SOURCE>_PEEK_ENABLED). */
  peek: boolean;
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
  peek(input: DataPeekInput, ctx: ExecutionContext): Promise<DataPeekOutput>;
}
