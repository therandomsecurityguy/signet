import { describe, expect, it } from 'vitest';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';

// Roadmap worksession 39: the data-access golden path. Every approved source
// must serve its supported verbs through the real tool execution path
// (auth + policy + audit) with deterministic mock data, so an operator or
// agent can follow the same path against any source without warehouse
// credentials. Kafka (worksession 43's stream-metadata class) answers
// list/describe but REFUSES query by contract — asserted here too.
const QUERY_ENGINES = [
  { data_source: 'snowflake', table: 'EXAMPLE_TABLE', execId: 'snowflake-mock-query-id' },
  { data_source: 'athena', table: 'ATHENA_TABLE', execId: 'athena-mock-exec' },
  { data_source: 'motherduck', table: 'MOTHERDUCK_TABLE', execId: 'motherduck-mock-exec' },
  { data_source: 'pinot', table: 'PINOT_TABLE', execId: 'pinot-mock-exec' },
] as const;

describe('data-access golden path (mock sources)', () => {
  it('serves list_tables, describe_table, and query for every approved source', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Golden Path' });
    const app = buildApp(deps);

    const call = async (tool: string, body: Record<string, unknown>) => {
      const res = await app.request(`/v1/tools/${tool}:execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'golden-path',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(body),
      });
      expect(res.status).toBe(200);
      const parsed = (await res.json()) as { error: unknown; result: Record<string, unknown>; audit_id?: string };
      expect(parsed.error).toBeNull();
      expect(typeof parsed.audit_id).toBe('string');
      return parsed.result;
    };

    for (const source of QUERY_ENGINES) {
      const tables = await call('data.list_tables', { data_source: source.data_source });
      const tableRows = tables['tables'] as Array<{ name: string; type?: string }>;
      expect(tableRows[0]?.name).toBe(source.table);
      expect(tables['truncated']).toBe(false);

      const described = await call('data.describe_table', {
        data_source: source.data_source,
        database: 'demo_db',
        schema: 'demo_schema',
        table: source.table,
      });
      expect(described).toMatchObject({ database: 'demo_db', schema: 'demo_schema', table: source.table });
      const columnRows = described['columns'] as Array<{ name: string }>;
      expect(columnRows[0]?.name).toBe('id');

      const queried = await call('data.query', { data_source: source.data_source, sql: 'select 1 as one' });
      expect(queried).toMatchObject({
        row_count_returned: 1,
        truncated: false,
        warehouse_execution_id: source.execId,
      });
      expect((queried['rows'] as Array<{ one: number }>)[0]?.one).toBe(1);
    }

    // Stream-metadata sources (kafka): list/describe answer, query is refused
    // by the connector contract with an explicit code.
    const kafkaTopics = await call('data.list_tables', { data_source: 'kafka' });
    expect((kafkaTopics['tables'] as Array<{ name: string; type?: string }>)[0]).toMatchObject({
      name: 'KAFKA_TOPIC',
      type: 'TOPIC',
    });
    const kafkaTopic = await call('data.describe_table', {
      data_source: 'kafka',
      database: 'kafka',
      schema: 'default',
      table: 'KAFKA_TOPIC',
    });
    expect((kafkaTopic['columns'] as Array<{ name: string }>)[0]?.name).toBe('key');
    expect(kafkaTopic['details']).toMatchObject({
      partitions: [expect.objectContaining({ partition: 0 })],
    });

    const refused = await app.request('/v1/tools/data.query:execute', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-agent-client': 'golden-path',
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ data_source: 'kafka', sql: 'select 1 as one' }),
    });
    // Denials/failures are audited envelopes (HTTP 200 with result null and
    // an explicit error code), mirroring the policy-denial convention.
    expect(refused.status).toBe(200);
    await expect(refused.json()).resolves.toMatchObject({
      result: null,
      error: { code: 'QUERY_NOT_SUPPORTED_FOR_SOURCE' },
    });

    // Kinesis joins the stream-metadata class with the same contract.
    const kinesisStreams = await call('data.list_tables', { data_source: 'kinesis' });
    expect((kinesisStreams['tables'] as Array<{ name: string; type?: string }>)[0]).toMatchObject({
      name: 'KINESIS_STREAM',
      type: 'STREAM',
    });
    const kinesisStream = await call('data.describe_table', {
      data_source: 'kinesis',
      database: 'kinesis',
      schema: 'default',
      table: 'KINESIS_STREAM',
    });
    expect(kinesisStream['details']).toMatchObject({
      status: 'ACTIVE',
      consumer_lag: expect.objectContaining({
        metric: 'GetRecords.IteratorAgeMilliseconds',
        statistic: 'Maximum',
        latest_milliseconds: 0,
      }),
      shards: [expect.objectContaining({ shard_id: 'shardId-000000000000' })],
    });
    const kinesisRefused = await app.request('/v1/tools/data.query:execute', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-agent-client': 'golden-path',
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ data_source: 'kinesis', sql: 'select 1 as one' }),
    });
    expect(kinesisRefused.status).toBe(200);
    await expect(kinesisRefused.json()).resolves.toMatchObject({
      result: null,
      error: { code: 'QUERY_NOT_SUPPORTED_FOR_SOURCE' },
    });

    // Every call is audited as a tool event (12 engine calls + kafka
    // list/describe + refused query + kinesis list/describe + refused query).
    const db = await deps.db.getDb();
    const row = await db.get<{ c: number }>(
      `SELECT COUNT(*) as c FROM audit_events WHERE event_type = 'tool'`,
    );
    expect(row?.c ?? 0).toBe(QUERY_ENGINES.length * 3 + 6);
  });

  it('reports every source ready before the first query', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Golden Path' });
    const app = buildApp(deps);

    const res = await app.request('/v1/data-sources', {
      headers: { authorization: `Bearer ${token}`, 'x-agent-client': 'golden-path' },
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { data_sources: Array<{ data_source: string; mode: string; ready: boolean }> };
    expect(body.data_sources).toEqual([
      { data_source: 'snowflake', mode: 'mock', ready: true },
      { data_source: 'athena', mode: 'mock', ready: true },
      { data_source: 'motherduck', mode: 'mock', ready: true },
      { data_source: 'pinot', mode: 'mock', ready: true },
      { data_source: 'kafka', mode: 'mock', ready: true },
      { data_source: 'kinesis', mode: 'mock', ready: true },
    ]);
  });

  it('gates data.peek off by default and serves shape-only samples when enabled', async () => {
    const buildHarness = async (overrides: Record<string, string> = {}) => {
      const env = loadEnv({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        DATABASE_URL: ':memory:',
        ...overrides,
      });
      const deps = buildAppDependencies(env);
      await deps.ready();
      const { token } = await deps.apiKeys.create({ owner_label: 'Peek Path' });
      const app = buildApp(deps);
      const execute = async (body: Record<string, unknown>) => {
        const res = await app.request('/v1/tools/data.peek:execute', {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-agent-client': 'golden-path',
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify(body),
        });
        expect(res.status).toBe(200);
        return (await res.json()) as {
          error: { code: string } | null;
          result: Record<string, unknown> | null;
          audit_id?: string;
        };
      };
      return { execute };
    };

    // Off by default: the tool exists and refuses explicitly per stream source.
    const { execute: off } = await buildHarness();
    const refusal = await off({ data_source: 'kafka', table: 'orders-v1' });
    expect(refusal.error).toMatchObject({ code: 'PEEK_NOT_ENABLED_FOR_SOURCE' });
    expect(refusal.result).toBeNull();

    // Enabled: bounded, shape-only samples for both stream sources.
    const { execute: on } = await buildHarness({
      KAFKA_PEEK_ENABLED: 'true',
      KINESIS_PEEK_ENABLED: 'true',
    });

    const kafka = await on({ data_source: 'kafka', table: 'orders-v1', limit: 1 });
    expect(kafka.error).toBeNull();
    expect(kafka.result).toMatchObject({
      data_source: 'kafka',
      table: 'orders-v1',
      messages_truncated: false,
      bytes_truncated: false,
      scan: { partitions: 3 },
      redaction: { posture: 'shape-only', values_included: false },
    });
    const messages = kafka.result?.['messages'] as Array<{
      partition: number;
      offset: string;
      key: { present: boolean; bytes: number };
      value: {
        bytes: number;
        encoding: string;
        shape?: {
          fields?: Record<string, string>;
          field_fingerprints?: Record<string, string>;
        };
      };
    }>;
    expect(messages).toHaveLength(1);
    expect(messages[0]).toMatchObject({ partition: 0, offset: '0', key: { present: true, bytes: 12 } });
    expect(messages[0]?.value.encoding).toBe('json');
    expect(messages[0]?.value.shape?.fields).toMatchObject({
      order_id: expect.stringMatching(/^string\(\d+\)$/),
      amount: 'number',
      region: expect.stringMatching(/^string\(\d+\)$/),
    });
    // Tier 1 (design §4.1): content-free fingerprints — formats only.
    expect(messages[0]?.value.shape?.field_fingerprints).toMatchObject({
      order_id: 'uuid_v4',
      created_at: 'iso8601_utc',
    });
    expect(kafka.result?.['fingerprint_version']).toBe('fingerprint_v1');
    // Shape only: the raw content never appears anywhere in the result.
    expect(JSON.stringify(kafka.result)).not.toContain('demoland');
    expect(JSON.stringify(kafka.result)).not.toContain('f47ac10b');

    const kinesis = await on({ data_source: 'kinesis', table: 'analytics-orders' });
    expect(kinesis.error).toBeNull();
    expect(kinesis.result).toMatchObject({
      data_source: 'kinesis',
      table: 'analytics-orders',
      scan: { shards: 1, shards_truncated: false },
      redaction: { posture: 'shape-only', values_included: false },
    });
    const kinesisMessages = kinesis.result?.['messages'] as Array<{
      value: { shape?: { field_fingerprints?: Record<string, string> } };
    }>;
    expect(kinesisMessages[0]?.value.shape?.field_fingerprints).toMatchObject({
      event_id: 'uuid_v4',
    });
    expect(JSON.stringify(kinesis.result)).not.toContain('f47ac10b');

    // Query engines refuse peek by contract, even with the stream switches on.
    const engine = await on({ data_source: 'snowflake', table: 'EXAMPLE_TABLE' });
    expect(engine.error).toMatchObject({ code: 'PEEK_NOT_SUPPORTED_FOR_SOURCE' });
    expect(engine.result).toBeNull();
  });
});
