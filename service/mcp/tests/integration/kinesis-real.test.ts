import { describe, expect, it } from 'vitest';
import { GetMetricStatisticsCommand } from '@aws-sdk/client-cloudwatch';
import {
  DescribeStreamSummaryCommand,
  GetRecordsCommand,
  GetShardIteratorCommand,
  ListShardsCommand,
  ListStreamsCommand,
} from '@aws-sdk/client-kinesis';

import {
  KinesisConnector,
  type CloudWatchClientLike,
  type KinesisClientLike,
} from '../../src/infrastructure/connectors/kinesis/kinesis-connector.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';

// Exercises the Kinesis stream-metadata real path through injected clients:
// stream listing (pagination, prefix, pattern, limit), summary/shard mapping,
// best-effort CloudWatch consumer-lag reads, not-found handling,
// refusal-by-contract for queries, and fail-closed behavior — all
// deterministic, no AWS needed.
const ctx = { request_id: 'test', client_name: 'test' };

function kinesisEnv(overrides: Record<string, string> = {}) {
  return loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    KINESIS_MODE: 'real',
    AWS_REGION: 'us-west-2',
    ...overrides,
  });
}

type Script = {
  pages?: Array<{ StreamNames: string[]; HasMoreStreams: boolean }>;
  summary?: Record<string, unknown>;
  shards?: { Shards: Array<Record<string, unknown>>; NextToken?: string };
  records?: Record<
    string,
    Array<{ SequenceNumber?: string; Data?: Uint8Array; ApproximateArrivalTimestamp?: Date }>
  >;
  notFound?: boolean;
};

function fakeClient(script: Script): {
  client: KinesisClientLike;
  commands: string[];
  raw: unknown[];
} {
  const commands: string[] = [];
  const raw: unknown[] = [];
  const iteratorShard = new Map<string, string>();
  let pageIndex = 0;
  const client = {
    send: async (command: unknown) => {
      raw.push(command);
      if (command instanceof ListStreamsCommand) {
        commands.push('ListStreams');
        const page = script.pages?.[pageIndex] ?? { StreamNames: [], HasMoreStreams: false };
        pageIndex += 1;
        return page;
      }
      if (command instanceof DescribeStreamSummaryCommand) {
        commands.push('DescribeStreamSummary');
        if (script.notFound) {
          const err = new Error('missing');
          (err as { name?: string }).name = 'ResourceNotFoundException';
          throw err;
        }
        return { StreamDescriptionSummary: script.summary ?? {} };
      }
      if (command instanceof ListShardsCommand) {
        commands.push('ListShards');
        if (script.notFound) {
          const err = new Error('missing');
          (err as { name?: string }).name = 'ResourceNotFoundException';
          throw err;
        }
        return script.shards ?? { Shards: [] };
      }
      if (command instanceof GetShardIteratorCommand) {
        commands.push('GetShardIterator');
        const shardId = command.input.ShardId ?? '';
        const iterator = `it:${shardId}`;
        iteratorShard.set(iterator, shardId);
        return { ShardIterator: iterator };
      }
      if (command instanceof GetRecordsCommand) {
        commands.push('GetRecords');
        const shardId = iteratorShard.get(command.input.ShardIterator ?? '') ?? '';
        return {
          Records: script.records?.[shardId] ?? [],
          MillisBehindLatest: 0,
        };
      }
      throw new Error('unexpected command');
    },
  };
  return { client: client as unknown as KinesisClientLike, commands, raw };
}

function fakeCloudWatch(script: {
  datapoints?: Array<{ Timestamp: Date; Maximum: number }>;
  fail?: boolean;
}): { client: CloudWatchClientLike; commands: GetMetricStatisticsCommand[] } {
  const commands: GetMetricStatisticsCommand[] = [];
  const client = {
    send: async (command: unknown) => {
      if (command instanceof GetMetricStatisticsCommand) {
        commands.push(command);
        if (script.fail) throw new Error('metrics unavailable');
        return { Datapoints: script.datapoints ?? [] };
      }
      throw new Error('unexpected command');
    },
  };
  return { client: client as unknown as CloudWatchClientLike, commands };
}

describe('Kinesis connector (stream metadata, real path via injected client)', () => {
  it('refuses data.query by contract, in every mode', async () => {
    const mockConnector = new KinesisConnector(
      loadEnv({ NODE_ENV: 'test', LOG_LEVEL: 'silent', DATABASE_URL: ':memory:' }),
    );
    await expect(mockConnector.executeQuery({ sql: 'select 1' }, ctx)).rejects.toMatchObject({
      code: 'QUERY_NOT_SUPPORTED_FOR_SOURCE',
      httpStatus: 400,
    });

    const { client } = fakeClient({});
    const realConnector = new KinesisConnector(kinesisEnv(), client);
    await expect(realConnector.executeQuery({ sql: 'select 1' }, ctx)).rejects.toMatchObject({
      code: 'QUERY_NOT_SUPPORTED_FOR_SOURCE',
    });
  });

  it('lists streams across pages, applying prefix, pattern, and limit', async () => {
    const { client, commands } = fakeClient({
      pages: [
        { StreamNames: ['analytics-orders', 'audit-log'], HasMoreStreams: true },
        { StreamNames: ['analytics-users', 'orders-legacy'], HasMoreStreams: false },
      ],
    });
    const connector = new KinesisConnector(
      kinesisEnv({ KINESIS_STREAM_NAME_PREFIX: 'analytics-' }),
      client,
    );

    const listed = await connector.listTables({}, ctx);
    expect(listed.tables.map((table) => table.name)).toEqual(['analytics-orders', 'analytics-users']);
    expect(listed.tables[0]).toMatchObject({ name: 'analytics-orders', type: 'STREAM' });
    expect(listed.truncated).toBe(false);
    expect(commands.filter((command) => command === 'ListStreams')).toHaveLength(2);

    // A fresh fake (per-call pagination state) exercises pattern + limit.
    const { client: filterClient } = fakeClient({
      pages: [{ StreamNames: ['analytics-orders', 'analytics-users', 'audit-log'], HasMoreStreams: false }],
    });
    const filterConnector = new KinesisConnector(
      kinesisEnv({ KINESIS_STREAM_NAME_PREFIX: 'analytics-' }),
      filterClient,
    );
    const filtered = await filterConnector.listTables({ pattern: 'analytics-%', limit: 1 }, ctx);
    expect(filtered.tables.map((table) => table.name)).toEqual(['analytics-orders']);
    expect(filtered.truncated).toBe(true);

    // Entitlement patterns filter before limit/truncation.
    const { client: scopedClient } = fakeClient({
      pages: [{ StreamNames: ['analytics-orders', 'analytics-users', 'audit-log'], HasMoreStreams: false }],
    });
    const scopedConnector = new KinesisConnector(
      kinesisEnv({ KINESIS_STREAM_NAME_PREFIX: 'analytics-' }),
      scopedClient,
    );
    const scoped = await scopedConnector.listTables(
      { limit: 1 },
      { ...ctx, table_patterns: ['analytics-users'] },
    );
    expect(scoped.tables.map((table) => table.name)).toEqual(['analytics-users']);
    expect(scoped.truncated).toBe(false);

    const { client: emptyClient, commands: emptyCommands } = fakeClient({
      pages: [{ StreamNames: ['analytics-orders'], HasMoreStreams: false }],
    });
    const empty = await new KinesisConnector(kinesisEnv(), emptyClient).listTables(
      {},
      { ...ctx, table_patterns: [] },
    );
    expect(empty).toEqual({ tables: [], truncated: false });
    expect(emptyCommands).toHaveLength(0);

    const mockConnector = new KinesisConnector(
      loadEnv({ NODE_ENV: 'test', LOG_LEVEL: 'silent', DATABASE_URL: ':memory:' }),
    );
    expect(
      (
        await mockConnector.listTables(
          {},
          { ...ctx, table_patterns: ['analytics-*'] },
        )
      ).tables,
    ).toEqual([]);
    expect(
      (
        await mockConnector.listTables(
          {},
          { ...ctx, table_patterns: ['KINESIS_*'] },
        )
      ).tables,
    ).toEqual([{ name: 'KINESIS_STREAM', type: 'STREAM' }]);
  });

  it('describes a stream: summary fields and bounded shard detail', async () => {
    const { client } = fakeClient({
      summary: {
        StreamStatus: 'ACTIVE',
        RetentionPeriodHours: 24,
        OpenShardCount: 2,
        StreamCreationTimestamp: new Date('2026-01-15T12:00:00.000Z'),
        StreamARN: 'arn:aws:kinesis:us-west-2:123456789012:stream/orders',
      },
      shards: {
        Shards: [
          {
            ShardId: 'shardId-000000000000',
            HashKeyRange: { StartingHashKey: '0', EndingHashKey: '170141183460469231731687303715884105727' },
            SequenceNumberRange: { StartingSequenceNumber: '100', EndingSequenceNumber: '200' },
          },
          {
            ShardId: 'shardId-000000000001',
            HashKeyRange: { StartingHashKey: '170141183460469231731687303715884105728', EndingHashKey: '340282366920938463463374607431768211455' },
            SequenceNumberRange: { StartingSequenceNumber: '300' },
          },
        ],
      },
    });
    const connector = new KinesisConnector(kinesisEnv(), client, fakeCloudWatch({}).client);

    const described = await connector.describeTable(
      { database: 'kinesis', schema: 'default', table: 'orders' },
      ctx,
    );
    expect(described).toMatchObject({ database: 'kinesis', schema: 'default', table: 'orders' });
    expect(described.columns).toEqual([]);
    expect(described.details).toMatchObject({
      status: 'ACTIVE',
      retention_hours: 24,
      open_shard_count: 2,
      created_at: '2026-01-15T12:00:00.000Z',
      stream_arn: 'arn:aws:kinesis:us-west-2:123456789012:stream/orders',
      shards: [
        {
          shard_id: 'shardId-000000000000',
          hash_key_start: '0',
          hash_key_end: '170141183460469231731687303715884105727',
          starting_sequence_number: '100',
          ending_sequence_number: '200',
        },
        {
          shard_id: 'shardId-000000000001',
          hash_key_start: '170141183460469231731687303715884105728',
          hash_key_end: '340282366920938463463374607431768211455',
          starting_sequence_number: '300',
        },
      ],
    });
    expect(described.details?.['shards_truncated']).toBeUndefined();
  });

  it('surfaces a truncated shard page and maps missing streams to not-found', async () => {
    const truncated = fakeClient({
      summary: { StreamStatus: 'UPDATING', OpenShardCount: 1 },
      shards: { Shards: [{ ShardId: 'shardId-000000000000' }], NextToken: 'more' },
    });
    const truncatedConnector = new KinesisConnector(
      kinesisEnv(),
      truncated.client,
      fakeCloudWatch({}).client,
    );
    const described = await truncatedConnector.describeTable(
      { database: 'kinesis', schema: 'default', table: 'orders' },
      ctx,
    );
    expect(described.details?.['shards_truncated']).toBe(true);

    const missing = fakeClient({ notFound: true });
    const missingConnector = new KinesisConnector(
      kinesisEnv(),
      missing.client,
      fakeCloudWatch({}).client,
    );
    await expect(
      missingConnector.describeTable({ database: 'kinesis', schema: 'default', table: 'missing' }, ctx),
    ).rejects.toMatchObject({ code: 'KINESIS_STREAM_NOT_FOUND', httpStatus: 404 });
  });

  it('reads consumer lag from CloudWatch IteratorAge as best-effort detail', async () => {
    const { client } = fakeClient({
      summary: { StreamStatus: 'ACTIVE' },
      shards: { Shards: [] },
    });
    const cloudWatch = fakeCloudWatch({
      datapoints: [
        { Timestamp: new Date('2026-01-15T12:00:00.000Z'), Maximum: 45000 },
        { Timestamp: new Date('2026-01-15T12:05:00.000Z'), Maximum: 12000 },
      ],
    });
    const connector = new KinesisConnector(kinesisEnv(), client, cloudWatch.client);

    const described = await connector.describeTable(
      { database: 'kinesis', schema: 'default', table: 'orders' },
      ctx,
    );
    expect(described.details?.['consumer_lag']).toEqual({
      source: 'cloudwatch',
      metric: 'GetRecords.IteratorAgeMilliseconds',
      statistic: 'Maximum',
      period_seconds: 300,
      window_seconds: 900,
      datapoint_count: 2,
      latest_milliseconds: 12000,
      maximum_milliseconds: 45000,
      observed_at: '2026-01-15T12:05:00.000Z',
    });

    // The read is one bounded GetMetricStatistics over a three-period window.
    expect(cloudWatch.commands).toHaveLength(1);
    const input = cloudWatch.commands[0]?.input;
    expect(input).toMatchObject({
      Namespace: 'AWS/Kinesis',
      MetricName: 'GetRecords.IteratorAgeMilliseconds',
      Dimensions: [{ Name: 'StreamName', Value: 'orders' }],
      Period: 300,
      Statistics: ['Maximum'],
    });
    const windowMs =
      (input?.EndTime as Date).getTime() - (input?.StartTime as Date).getTime();
    expect(windowMs).toBe(900 * 1000);
  });

  it('clamps the lag period and reports an empty window honestly', async () => {
    const low = fakeCloudWatch({ datapoints: [] });
    const lowConnector = new KinesisConnector(
      kinesisEnv({ KINESIS_LAG_PERIOD_SECONDS: '10' }),
      fakeClient({ summary: {}, shards: { Shards: [] } }).client,
      low.client,
    );
    const lowDescribed = await lowConnector.describeTable(
      { database: 'kinesis', schema: 'default', table: 'orders' },
      ctx,
    );
    expect(lowDescribed.details?.['consumer_lag']).toEqual({
      source: 'cloudwatch',
      metric: 'GetRecords.IteratorAgeMilliseconds',
      statistic: 'Maximum',
      period_seconds: 60,
      window_seconds: 180,
      datapoint_count: 0,
    });
    expect(low.commands[0]?.input.Period).toBe(60);

    const high = fakeCloudWatch({ datapoints: [] });
    const highConnector = new KinesisConnector(
      kinesisEnv({ KINESIS_LAG_PERIOD_SECONDS: '999999' }),
      fakeClient({ summary: {}, shards: { Shards: [] } }).client,
      high.client,
    );
    await highConnector.describeTable(
      { database: 'kinesis', schema: 'default', table: 'orders' },
      ctx,
    );
    expect(high.commands[0]?.input.Period).toBe(3600);
  });

  it('degrades when CloudWatch is unavailable: lag is omitted, describe still answers', async () => {
    const { client } = fakeClient({
      summary: { StreamStatus: 'ACTIVE' },
      shards: { Shards: [] },
    });
    const connector = new KinesisConnector(
      kinesisEnv(),
      client,
      fakeCloudWatch({ fail: true }).client,
    );

    const described = await connector.describeTable(
      { database: 'kinesis', schema: 'default', table: 'orders' },
      ctx,
    );
    expect(described.details?.['consumer_lag']).toBeUndefined();
    expect(described.details?.['status']).toBe('ACTIVE');
  });

  it('answers the mock shape with placeholder lag data and never calls CloudWatch', async () => {
    const cloudWatch = fakeCloudWatch({ fail: true });
    const connector = new KinesisConnector(
      loadEnv({ NODE_ENV: 'test', LOG_LEVEL: 'silent', DATABASE_URL: ':memory:' }),
      undefined,
      cloudWatch.client,
    );

    const described = await connector.describeTable(
      { database: 'kinesis', schema: 'default', table: 'KINESIS_STREAM' },
      ctx,
    );
    expect(described.details?.['consumer_lag']).toMatchObject({
      source: 'cloudwatch',
      metric: 'GetRecords.IteratorAgeMilliseconds',
      period_seconds: 300,
      window_seconds: 900,
      datapoint_count: 1,
      latest_milliseconds: 0,
      maximum_milliseconds: 0,
    });
    expect(cloudWatch.commands).toHaveLength(0);
  });

  it('fails closed without a region', async () => {
    const { client } = fakeClient({});
    const unconfigured = new KinesisConnector(kinesisEnv({ AWS_REGION: '' }), client);
    await expect(unconfigured.listTables({}, ctx)).rejects.toMatchObject({
      code: 'INTERNAL_ERROR',
      safeMessage: 'Kinesis is not configured.',
    });
  });

  it('refuses peek when the switch is off, before any AWS call', async () => {
    const { client, commands } = fakeClient({});
    const connector = new KinesisConnector(kinesisEnv(), client, fakeCloudWatch({}).client);
    await expect(connector.peek({ table: 'orders' }, ctx)).rejects.toMatchObject({
      code: 'PEEK_NOT_ENABLED_FOR_SOURCE',
      httpStatus: 400,
    });
    expect(commands).toHaveLength(0);
  });

  it('reads a bounded, shape-only sample from the first sorted shard ids', async () => {
    const shardIds = Array.from({ length: 7 }, (_, index) => `shardId-00000000000${index}`);
    const records: Record<string, Array<{ SequenceNumber: string; Data: Uint8Array; ApproximateArrivalTimestamp: Date }>> = {};
    for (const shardId of shardIds) {
      records[shardId] = [
        {
          SequenceNumber: `seq:${shardId}`,
          Data: Buffer.from(
            `{"shard":"${shardId}","event_id":"f47ac10b-58cc-4372-a567-0e02b2c3d479","n":1}`,
          ),
          ApproximateArrivalTimestamp: new Date('2026-01-15T12:00:00.000Z'),
        },
      ];
    }
    const { client, commands, raw } = fakeClient({
      summary: { StreamStatus: 'ACTIVE' },
      shards: { Shards: [...shardIds].reverse().map((shardId) => ({ ShardId: shardId })) },
      records,
    });
    const connector = new KinesisConnector(
      kinesisEnv({ KINESIS_PEEK_ENABLED: 'true' }),
      client,
      fakeCloudWatch({}).client,
    );

    const peeked = await connector.peek({ table: 'orders', limit: 3 }, ctx);
    expect(peeked).toMatchObject({
      data_source: 'kinesis',
      table: 'orders',
      messages_truncated: true,
      bytes_truncated: false,
      fingerprint_version: 'fingerprint_v1',
      scan: { shards: 3, shards_truncated: true },
      redaction: { posture: 'shape-only', values_included: false },
    });
    // Sorted shard order, only the first three (the message cap stopped it).
    expect(peeked.messages.map((message) => message.shard)).toEqual(shardIds.slice(0, 3));
    expect(peeked.messages[0]).toMatchObject({
      shard: 'shardId-000000000000',
      sequence_number: 'seq:shardId-000000000000',
      timestamp: '2026-01-15T12:00:00.000Z',
      key: { present: false, bytes: 0 },
      value: {
        encoding: 'json',
        shape: {
          format: 'json',
          fields: {
            shard: expect.stringMatching(/^string\(/),
            event_id: 'string(36)',
            n: 'number',
          },
          field_fingerprints: { event_id: 'uuid_v4' },
        },
      },
    });
    // Shape only: the raw value content never crosses.
    expect(JSON.stringify(peeked)).not.toContain('"n":1');
    expect(JSON.stringify(peeked)).not.toContain('f47ac10b');

    // One GetRecords per attempted shard, bounded by the remaining budget.
    expect(commands.filter((name) => name === 'GetShardIterator')).toHaveLength(3);
    expect(commands.filter((name) => name === 'GetRecords')).toHaveLength(3);
    const getRecords = raw.filter((command) => command instanceof GetRecordsCommand) as GetRecordsCommand[];
    expect(getRecords[0]?.input).toMatchObject({ Limit: 3, ShardIterator: 'it:shardId-000000000000' });
    const iterators = raw.filter((command) => command instanceof GetShardIteratorCommand) as GetShardIteratorCommand[];
    expect(iterators[0]?.input).toMatchObject({
      ShardIteratorType: 'LATEST',
      ShardId: 'shardId-000000000000',
    });
  });

  it('stops at the byte cap and reports it', async () => {
    const data = Buffer.from('x'.repeat(30));
    const { client } = fakeClient({
      summary: { StreamStatus: 'ACTIVE' },
      shards: { Shards: [{ ShardId: 'shardId-000000000000' }, { ShardId: 'shardId-000000000001' }] },
      records: {
        'shardId-000000000000': [{ SequenceNumber: 'seq:0', Data: data }],
        'shardId-000000000001': [{ SequenceNumber: 'seq:1', Data: data }],
      },
    });
    const connector = new KinesisConnector(
      kinesisEnv({ KINESIS_PEEK_ENABLED: 'true' }),
      client,
      fakeCloudWatch({}).client,
    );

    const peeked = await connector.peek({ table: 'orders', limit: 5, max_bytes: 20 }, ctx);
    expect(peeked.messages).toHaveLength(1);
    expect(peeked.messages_truncated).toBe(false);
    expect(peeked.bytes_truncated).toBe(true);
    expect(peeked.scan).toMatchObject({ shards: 1 });
  });

  it('answers an honest empty sample for a stream with no recent records', async () => {
    const { client } = fakeClient({
      summary: { StreamStatus: 'ACTIVE' },
      shards: { Shards: [{ ShardId: 'shardId-000000000000' }, { ShardId: 'shardId-000000000001' }] },
    });
    const connector = new KinesisConnector(
      kinesisEnv({ KINESIS_PEEK_ENABLED: 'true' }),
      client,
      fakeCloudWatch({}).client,
    );

    const peeked = await connector.peek({ table: 'orders' }, ctx);
    expect(peeked).toMatchObject({
      messages: [],
      messages_truncated: false,
      bytes_truncated: false,
      scan: { shards: 2, shards_truncated: false },
    });
  });

  it('maps a missing stream to not-found before any shard read', async () => {
    const { client, commands } = fakeClient({ notFound: true });
    const connector = new KinesisConnector(
      kinesisEnv({ KINESIS_PEEK_ENABLED: 'true' }),
      client,
      fakeCloudWatch({}).client,
    );
    await expect(connector.peek({ table: 'missing' }, ctx)).rejects.toMatchObject({
      code: 'KINESIS_STREAM_NOT_FOUND',
      httpStatus: 404,
    });
    expect(commands).toEqual(['DescribeStreamSummary']);
  });
});
