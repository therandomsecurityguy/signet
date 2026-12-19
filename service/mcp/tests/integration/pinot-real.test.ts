import { describe, expect, it } from 'vitest';

import {
  PinotConnector,
  type FetchLike,
} from '../../src/infrastructure/connectors/pinot/pinot-connector.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';

// Exercises the Pinot real path through an injected fetch: SQL request
// construction, the resultTable envelope mapping, controller metadata
// (table list + schema, including the legacy field-spec layout), timeout
// aborts, and fail-closed behavior — all deterministic, no cluster needed.
const ctx = { request_id: 'test', client_name: 'test' };

function pinotEnv(overrides: Record<string, string> = {}) {
  return loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    PINOT_MODE: 'real',
    PINOT_CONTROLLER_URL: 'http://pinot-controller:9000',
    PINOT_BROKER_URL: 'http://pinot-broker:8099',
    ...overrides,
  });
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function fakeFetch(routes: Record<string, (init?: RequestInit) => Response | Promise<Response>>): {
  fetchFn: FetchLike;
  calls: Array<{ url: string; method: string; body?: string; authorization?: string }>;
} {
  const calls: Array<{ url: string; method: string; body?: string; authorization?: string }> = [];
  const fetchFn: FetchLike = async (input, init) => {
    const url = String(input);
    const headers = new Headers(init?.headers);
    calls.push({
      url,
      method: init?.method ?? 'GET',
      ...(typeof init?.body === 'string' ? { body: init.body } : {}),
      ...(headers.get('authorization') ? { authorization: headers.get('authorization') ?? '' } : {}),
    });
    const handler = routes[url];
    if (!handler) {
      return jsonResponse({ error: 'no route' }, 404);
    }
    return await handler(init);
  };
  return { fetchFn, calls };
}

describe('Pinot connector (real path via injected fetch)', () => {
  it('posts the SQL to the broker and maps the resultTable envelope', async () => {
    const { fetchFn, calls } = fakeFetch({
      'http://pinot-broker:8099/query/sql': () =>
        jsonResponse({
          requestId: 'pinot-req-1',
          resultTable: {
            dataSchema: { columnNames: ['one', 'label'], columnDataTypes: ['LONG', 'STRING'] },
            rows: [[1, 'x']],
          },
        }),
    });
    const connector = new PinotConnector(pinotEnv(), fetchFn);

    const result = await connector.executeQuery({ sql: 'select 1 as one, label from orders' }, ctx);
    expect(result.columns).toEqual([
      { name: 'one', type: 'LONG' },
      { name: 'label', type: 'STRING' },
    ]);
    expect(result.rows).toEqual([{ one: 1, label: 'x' }]);
    expect(result.row_count_returned).toBe(1);
    expect(result.truncated).toBe(false);
    expect(result.warehouse_execution_id).toBe('pinot-req-1');

    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('http://pinot-broker:8099/query/sql');
    expect(calls[0]?.method).toBe('POST');
    expect(JSON.parse(calls[0]?.body ?? '{}')).toEqual({ sql: 'select 1 as one, label from orders' });
  });

  it('sends the bearer token when configured and treats exceptions as failures', async () => {
    const failing = fakeFetch({
      'http://pinot-broker:8099/query/sql': () =>
        jsonResponse({ exceptions: [{ message: 'bad sql' }] }),
    });
    const failingConnector = new PinotConnector(
      pinotEnv({ PINOT_AUTH_TOKEN: 'pinot-secret' }),
      failing.fetchFn,
    );
    await expect(failingConnector.executeQuery({ sql: 'select nope' }, ctx)).rejects.toMatchObject({
      code: 'INTERNAL_ERROR',
      httpStatus: 502,
      safeMessage: 'Pinot query failed.',
    });
    expect(failing.calls[0]?.authorization).toBe('Bearer pinot-secret');

    const httpError = fakeFetch({
      'http://pinot-broker:8099/query/sql': () => jsonResponse({ error: 'boom' }, 500),
    });
    const httpErrorConnector = new PinotConnector(pinotEnv(), httpError.fetchFn);
    await expect(httpErrorConnector.executeQuery({ sql: 'select 1' }, ctx)).rejects.toMatchObject({
      code: 'INTERNAL_ERROR',
      safeMessage: 'Pinot request failed.',
    });
  });

  it('lists tables from the controller, applying LIKE pattern and limit locally', async () => {
    const { fetchFn, calls } = fakeFetch({
      'http://pinot-controller:9000/tables': () =>
        jsonResponse(['users', 'orders_2025', 'orders_2024']),
    });
    const connector = new PinotConnector(pinotEnv(), fetchFn);

    const all = await connector.listTables({}, ctx);
    expect(all.tables.map((table) => table.name)).toEqual(['orders_2024', 'orders_2025', 'users']);
    expect(all.tables[0]).toMatchObject({ name: 'orders_2024', type: 'TABLE' });
    expect(all.truncated).toBe(false);

    const filtered = await connector.listTables({ pattern: 'orders%', limit: 1 }, ctx);
    expect(filtered.tables.map((table) => table.name)).toEqual(['orders_2024']);
    expect(filtered.truncated).toBe(true);

    // Entitlement patterns filter before limit/truncation.
    const scoped = await connector.listTables({ limit: 1 }, { ...ctx, table_patterns: ['users'] });
    expect(scoped.tables.map((table) => table.name)).toEqual(['users']);
    expect(scoped.truncated).toBe(false);

    expect(calls[0]?.url).toBe('http://pinot-controller:9000/tables');

    const { fetchFn: emptyFetch, calls: emptyCalls } = fakeFetch({
      'http://pinot-controller:9000/tables': () => jsonResponse(['orders_2024']),
    });
    const empty = await new PinotConnector(pinotEnv(), emptyFetch).listTables(
      {},
      { ...ctx, table_patterns: [] },
    );
    expect(empty).toEqual({ tables: [], truncated: false });
    expect(emptyCalls).toHaveLength(0);

    const mockConnector = new PinotConnector(
      loadEnv({ NODE_ENV: 'test', LOG_LEVEL: 'silent', DATABASE_URL: ':memory:' }),
    );
    expect(
      (await mockConnector.listTables({}, { ...ctx, table_patterns: ['orders-*'] })).tables,
    ).toEqual([]);
    expect(
      (await mockConnector.listTables({}, { ...ctx, table_patterns: ['PINOT_*'] })).tables,
    ).toEqual([{ database: 'pinot', schema: 'default', name: 'PINOT_TABLE', type: 'TABLE' }]);
  });

  it('describes a table from fieldSpecs (and the legacy field-spec layout)', async () => {
    const modern = fakeFetch({
      'http://pinot-controller:9000/tables/orders_2024/schema': () =>
        jsonResponse({
          schemaName: 'orders_2024',
          fieldSpecs: [
            { name: 'id', dataType: 'LONG' },
            { name: 'label', dataType: 'STRING' },
          ],
        }),
    });
    const modernConnector = new PinotConnector(pinotEnv(), modern.fetchFn);
    const described = await modernConnector.describeTable(
      { database: 'pinot', schema: 'default', table: 'orders_2024' },
      ctx,
    );
    expect(described).toMatchObject({ database: 'pinot', schema: 'default', table: 'orders_2024' });
    expect(described.columns).toEqual([
      { name: 'id', type: 'LONG' },
      { name: 'label', type: 'STRING' },
    ]);

    const legacy = fakeFetch({
      'http://pinot-controller:9000/tables/legacy/schema': () =>
        jsonResponse({
          dimensionFieldSpecs: [{ name: 'dim', dataType: 'STRING' }],
          metricFieldSpecs: [{ name: 'metric' }],
        }),
    });
    const legacyConnector = new PinotConnector(pinotEnv(), legacy.fetchFn);
    const legacyDescribed = await legacyConnector.describeTable(
      { database: 'pinot', schema: 'default', table: 'legacy' },
      ctx,
    );
    expect(legacyDescribed.columns).toEqual([{ name: 'dim', type: 'STRING' }, { name: 'metric' }]);
  });

  it('aborts on timeout, fails closed without config, and rejects unexpected payloads', async () => {
    const hanging: FetchLike = (_input, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
      });
    const hangingConnector = new PinotConnector(pinotEnv(), hanging);
    await expect(
      hangingConnector.executeQuery({ sql: 'select 1', timeout_ms: 5 }, ctx),
    ).rejects.toMatchObject({ code: 'CONNECTOR_TIMEOUT', safeMessage: 'Pinot query timed out.' });

    const unconfigured = new PinotConnector(pinotEnv({ PINOT_BROKER_URL: '' }), fakeFetch({}).fetchFn);
    await expect(unconfigured.executeQuery({ sql: 'select 1' }, ctx)).rejects.toMatchObject({
      code: 'INTERNAL_ERROR',
      safeMessage: 'Pinot is not configured.',
    });

    const oddPayload = fakeFetch({
      'http://pinot-controller:9000/tables': () => jsonResponse({ not: 'an array' }),
    });
    const oddConnector = new PinotConnector(pinotEnv(), oddPayload.fetchFn);
    await expect(oddConnector.listTables({}, ctx)).rejects.toMatchObject({
      code: 'INTERNAL_ERROR',
      safeMessage: 'Pinot table listing returned an unexpected payload.',
    });
  });
});
