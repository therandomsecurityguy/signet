import { describe, expect, it } from 'vitest';

import {
  WarehouseRouterConnector,
  type PerSourceConnector,
} from '../../src/infrastructure/connectors/router/warehouse-router.js';
import type { ConnectorCapabilities } from '../../src/application/ports/warehouse-connector.js';

// Capability enforcement (roadmap worksession 43): a verb a source does not
// support is refused with an explicit code BEFORE dispatch — never a silent
// empty result and never a connector-specific surprise.
const ctx = { request_id: 'test', client_name: 'test' };

function fakeConnector(capabilities: ConnectorCapabilities): PerSourceConnector {
  return {
    capabilities,
    executeQuery: async () => {
      if (!capabilities.query) throw new Error('query must not dispatch for this source');
      return { columns: [], rows: [{ one: 1 }], row_count_returned: 1, truncated: false };
    },
    listTables: async () => {
      if (!capabilities.list_tables) throw new Error('list_tables must not dispatch');
      return { tables: [{ name: 'x', type: 'TABLE' }], truncated: false };
    },
    describeTable: async () => {
      if (!capabilities.describe_table) throw new Error('describe_table must not dispatch');
      return { database: 'db', schema: 's', table: 'x', columns: [] };
    },
    peek: async (input) => {
      if (!capabilities.peek) throw new Error('peek must not dispatch for this source');
      return {
        data_source: 'kafka',
        table: input.table,
        messages: [],
        messages_truncated: false,
        bytes_truncated: false,
        fingerprint_version: 'fingerprint_v1',
        scan: {},
        redaction: { posture: 'shape-only', values_included: false },
      };
    },
  };
}

const engine = fakeConnector({ kind: 'query_engine', query: true, list_tables: true, describe_table: true, peek: false });
const stream = fakeConnector({ kind: 'stream_metadata', query: false, list_tables: true, describe_table: true, peek: true });
const metadataOnly = fakeConnector({ kind: 'stream_metadata', query: false, list_tables: false, describe_table: true, peek: false });

function router(
  overrides: Partial<
    Record<'snowflake' | 'athena' | 'motherduck' | 'pinot' | 'kafka' | 'kinesis', PerSourceConnector>
  > = {},
) {
  return new WarehouseRouterConnector({
    snowflake: engine,
    athena: engine,
    motherduck: engine,
    pinot: engine,
    kafka: stream,
    kinesis: stream,
    ...overrides,
  });
}

describe('warehouse router capability enforcement', () => {
  it('refuses data.query for stream-metadata sources before dispatch', async () => {
    await expect(router().executeQuery({ data_source: 'kafka', sql: 'select 1' }, ctx)).rejects.toMatchObject({
      code: 'QUERY_NOT_SUPPORTED_FOR_SOURCE',
      httpStatus: 400,
      safeMessage: 'data.query is not supported for kafka; this source is metadata-only.',
    });
  });

  it('dispatches the supported verbs for stream sources and all verbs for engines', async () => {
    await expect(router().listTables({ data_source: 'kafka' }, ctx)).resolves.toMatchObject({
      tables: [{ name: 'x', type: 'TABLE' }],
    });
    await expect(
      router().describeTable({ data_source: 'kafka', database: 'kafka', schema: 'default', table: 'x' }, ctx),
    ).resolves.toMatchObject({ table: 'x' });

    await expect(router().executeQuery({ data_source: 'snowflake', sql: 'select 1' }, ctx)).resolves.toMatchObject({
      row_count_returned: 1,
    });
  });

  it('refuses list_tables/describe_table when a source lacks the capability', async () => {
    const guarded = router({ pinot: metadataOnly });
    await expect(guarded.listTables({ data_source: 'pinot' }, ctx)).rejects.toMatchObject({
      code: 'LIST_TABLES_NOT_SUPPORTED_FOR_SOURCE',
      httpStatus: 400,
    });
    await expect(
      guarded.describeTable({ data_source: 'pinot', database: 'db', schema: 's', table: 'x' }, ctx),
    ).resolves.toMatchObject({ table: 'x' });
  });

  it('refuses data.peek for query engines before dispatch and dispatches it for streams', async () => {
    await expect(
      router().peek({ data_source: 'snowflake', table: 'orders' }, ctx),
    ).rejects.toMatchObject({
      code: 'PEEK_NOT_SUPPORTED_FOR_SOURCE',
      httpStatus: 400,
      safeMessage: 'data.peek is not supported for snowflake; it is a stream-source capability.',
    });

    await expect(
      router().peek({ data_source: 'kafka', table: 'orders-v1' }, ctx),
    ).resolves.toMatchObject({
      table: 'orders-v1',
      redaction: { posture: 'shape-only', values_included: false },
    });
  });
});
