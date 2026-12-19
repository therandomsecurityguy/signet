import { describe, expect, it } from 'vitest';

import { matchesPattern } from '../../src/domain/policy/pattern-match.js';
import { MockConnector } from '../../src/infrastructure/connectors/mock/mock-connector.js';
import { StubWarehouseConnector } from '../../src/infrastructure/connectors/stub/stub-connector.js';

const ctx = { request_id: 'test', client_name: 'test' };

describe('entitlement pattern matching and mock listing filters', () => {
  it('matches exact names, * globs, wildcard, and empty lists case-sensitively', () => {
    expect(matchesPattern(['orders-*'], 'orders-v1')).toBe(true);
    expect(matchesPattern(['orders-*'], 'users')).toBe(false);
    expect(matchesPattern(['orders_*'], 'orders-v1')).toBe(false);
    expect(matchesPattern(['*'], 'anything')).toBe(true);
    expect(matchesPattern(['exact'], 'exact')).toBe(true);
    expect(matchesPattern(['exact'], 'exact_extra')).toBe(false);
    expect(matchesPattern([], 'anything')).toBe(false);
    expect(matchesPattern(['orders-*'], undefined)).toBe(false);
  });

  it('filters stub and generic mock connector listings by table_patterns', async () => {
    const stub = new StubWarehouseConnector();
    expect(
      await stub.listTables({ data_source: 'snowflake' }, { ...ctx, table_patterns: [] }),
    ).toEqual({ tables: [], truncated: false });
    expect(
      (
        await stub.listTables(
          { data_source: 'snowflake' },
          { ...ctx, table_patterns: ['example_*'] },
        )
      ).tables,
    ).toEqual([{ database: 'db', schema: 'public', name: 'example_table', type: 'TABLE' }]);
    expect(
      (
        await stub.listTables(
          { data_source: 'snowflake' },
          { ...ctx, table_patterns: ['other-*'] },
        )
      ).tables,
    ).toEqual([]);

    const mock = new MockConnector('snowflake');
    expect(
      (
        await mock.listTables({}, { ...ctx, table_patterns: ['*'] })
      ).tables,
    ).toEqual([{ database: 'db', schema: 'public', name: 'snowflake_table', type: 'TABLE' }]);
    expect(await mock.listTables({}, { ...ctx, table_patterns: [] })).toEqual({
      tables: [],
      truncated: false,
    });
    expect((await mock.listTables({}, { ...ctx, table_patterns: ['orders-*'] })).tables).toEqual([]);
  });
});
