import type {
  ConnectorCapabilities,
  WarehouseConnector,
} from '../../../application/ports/warehouse-connector.js';
import type { DataSource } from '../../../contracts/tools/common.js';
import type {
  DataDescribeTableInput,
  DataDescribeTableOutput,
} from '../../../contracts/tools/data-describe-table.js';
import type {
  DataListTablesInput,
  DataListTablesOutput,
} from '../../../contracts/tools/data-list-tables.js';
import type {
  DataQueryInput,
  DataQueryOutput,
} from '../../../contracts/tools/data-query.js';
import type {
  DataPeekInput,
  DataPeekOutput,
} from '../../../contracts/tools/data-peek.js';
import type { ExecutionContext } from '../../../application/ports/warehouse-connector.js';
import { DomainError } from '../../../domain/errors/domain-error.js';
import { ErrorCode } from '../../../domain/errors/error-codes.js';

export type PerSourceConnector = {
  capabilities: ConnectorCapabilities;
  executeQuery(input: Omit<DataQueryInput, 'data_source'>, ctx: ExecutionContext): Promise<DataQueryOutput>;
  listTables(
    input: Omit<DataListTablesInput, 'data_source'>,
    ctx: ExecutionContext,
  ): Promise<DataListTablesOutput>;
  describeTable(
    input: Omit<DataDescribeTableInput, 'data_source'>,
    ctx: ExecutionContext,
  ): Promise<DataDescribeTableOutput>;
  peek(input: Omit<DataPeekInput, 'data_source'>, ctx: ExecutionContext): Promise<DataPeekOutput>;
};

// Per-source capability enforcement (roadmap worksession 43): a verb a source
// does not support is refused with an explicit code BEFORE dispatch — never a
// silent empty result, and never a connector-specific surprise.
export class WarehouseRouterConnector implements WarehouseConnector {
  constructor(private readonly connectors: Record<DataSource, PerSourceConnector>) {}

  async executeQuery(input: DataQueryInput, ctx: ExecutionContext): Promise<DataQueryOutput> {
    const { data_source, ...rest } = input;
    const target = this.connectors[data_source];
    if (!target.capabilities.query) {
      throw new DomainError({
        code: ErrorCode.QueryNotSupportedForSource,
        httpStatus: 400,
        safeMessage: `data.query is not supported for ${data_source}; this source is metadata-only.`,
      });
    }
    return await target.executeQuery(rest, ctx);
  }

  async listTables(input: DataListTablesInput, ctx: ExecutionContext): Promise<DataListTablesOutput> {
    const { data_source, ...rest } = input;
    const target = this.connectors[data_source];
    if (!target.capabilities.list_tables) {
      throw new DomainError({
        code: ErrorCode.ListTablesNotSupportedForSource,
        httpStatus: 400,
        safeMessage: `data.list_tables is not supported for ${data_source}.`,
      });
    }
    return await target.listTables(rest, ctx);
  }

  async describeTable(
    input: DataDescribeTableInput,
    ctx: ExecutionContext,
  ): Promise<DataDescribeTableOutput> {
    const { data_source, ...rest } = input;
    const target = this.connectors[data_source];
    if (!target.capabilities.describe_table) {
      throw new DomainError({
        code: ErrorCode.DescribeTableNotSupportedForSource,
        httpStatus: 400,
        safeMessage: `data.describe_table is not supported for ${data_source}.`,
      });
    }
    return await target.describeTable(rest, ctx);
  }

  async peek(input: DataPeekInput, ctx: ExecutionContext): Promise<DataPeekOutput> {
    const { data_source, ...rest } = input;
    const target = this.connectors[data_source];
    if (!target.capabilities.peek) {
      throw new DomainError({
        code: ErrorCode.PeekNotSupportedForSource,
        httpStatus: 400,
        safeMessage: `data.peek is not supported for ${data_source}; it is a stream-source capability.`,
      });
    }
    return await target.peek(rest, ctx);
  }
}
