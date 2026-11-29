import { describe, expect, it } from 'vitest';
import {
  DescribeStreamSummaryCommand,
  ListShardsCommand,
  ListStreamsCommand,
} from '@aws-sdk/client-kinesis';

import {
  KinesisConnector,
  type KinesisClientLike,
} from '../../src/infrastructure/connectors/kinesis/kinesis-connector.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';

// Exercises the Kinesis stream-metadata real path through an injected client:
// stream listing (pagination, prefix, pattern, limit), summary/shard mapping,
// not-found handling, refusal-by-contract for queries, and fail-closed
// behavior — all deterministic, no AWS needed.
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
  notFound?: boolean;
};

function fakeClient(script: Script): { client: KinesisClientLike; commands: string[] } {
  const commands: string[] = [];
  let pageIndex = 0;
  const client = {
    send: async (command: unknown) => {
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
      throw new Error('unexpected command');
    },
  };
  return { client: client as unknown as KinesisClientLike, commands };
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
    const connector = new KinesisConnector(kinesisEnv(), client);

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
    const truncatedConnector = new KinesisConnector(kinesisEnv(), truncated.client);
    const described = await truncatedConnector.describeTable(
      { database: 'kinesis', schema: 'default', table: 'orders' },
      ctx,
    );
    expect(described.details?.['shards_truncated']).toBe(true);

    const missing = fakeClient({ notFound: true });
    const missingConnector = new KinesisConnector(kinesisEnv(), missing.client);
    await expect(
      missingConnector.describeTable({ database: 'kinesis', schema: 'default', table: 'missing' }, ctx),
    ).rejects.toMatchObject({ code: 'KINESIS_STREAM_NOT_FOUND', httpStatus: 404 });
  });

  it('fails closed without a region', async () => {
    const { client } = fakeClient({});
    const unconfigured = new KinesisConnector(kinesisEnv({ AWS_REGION: '' }), client);
    await expect(unconfigured.listTables({}, ctx)).rejects.toMatchObject({
      code: 'INTERNAL_ERROR',
      safeMessage: 'Kinesis is not configured.',
    });
  });
});
