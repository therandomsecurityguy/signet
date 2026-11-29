import { describe, expect, it } from 'vitest';

import {
  KafkaConnector,
  type FetchLike,
  type KafkaAdminLike,
} from '../../src/infrastructure/connectors/kafka/kafka-connector.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';

// Exercises the Kafka stream-metadata real path through an injected admin:
// topic listing, topic metadata, configs, Schema Registry columns,
// consumer-group lag, refusal-by-contract for queries, and fail-closed
// behavior — all deterministic, no broker needed.
const ctx = { request_id: 'test', client_name: 'test' };

function kafkaEnv(overrides: Record<string, string> = {}) {
  return loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    KAFKA_MODE: 'real',
    KAFKA_BOOTSTRAP_SERVERS: 'broker-1:9092,broker-2:9092',
    ...overrides,
  });
}

type AdminSpec = {
  topics?: string[];
  topicMetadata?: Array<{
    name: string;
    partitions: Array<{ partitionId: number; leader: number; replicas: number[]; isr: number[] }>;
  }>;
  configEntries?: Array<{ configName: string; configValue: string }>;
  groups?: string[];
  topicOffsets?: Array<{ partition: number; offset: string; high: string; low: string }>;
  committed?: Record<string, Array<{ topic: string; partitions: Array<{ partition: number; offset: string }> }>>;
  failOffsets?: boolean;
};

function fakeAdmin(spec: AdminSpec): { admin: KafkaAdminLike; events: string[] } {
  const events: string[] = [];
  const admin = {
    connect: async () => {
      events.push('connect');
    },
    disconnect: async () => {
      events.push('disconnect');
    },
    listTopics: async () => spec.topics ?? [],
    fetchTopicMetadata: async () => ({ topics: spec.topicMetadata ?? [] }),
    describeConfigs: async () => ({
      resources: [{ resourceName: spec.topicMetadata?.[0]?.name ?? '', configEntries: spec.configEntries ?? [] }],
    }),
    listGroups: async () => ({ groups: (spec.groups ?? []).map((groupId) => ({ groupId })) }),
    fetchTopicOffsets: async () => {
      if (spec.failOffsets) throw new Error('offsets unavailable');
      return spec.topicOffsets ?? [];
    },
    fetchOffsets: async ({ groupId }: { groupId: string }) => spec.committed?.[groupId] ?? [],
  };
  return { admin: admin as unknown as KafkaAdminLike, events };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

describe('Kafka connector (stream metadata, real path via injected admin)', () => {
  it('refuses data.query by contract, in every mode', async () => {
    const mockConnector = new KafkaConnector(
      loadEnv({ NODE_ENV: 'test', LOG_LEVEL: 'silent', DATABASE_URL: ':memory:' }),
    );
    await expect(mockConnector.executeQuery({ sql: 'select 1' }, ctx)).rejects.toMatchObject({
      code: 'QUERY_NOT_SUPPORTED_FOR_SOURCE',
      httpStatus: 400,
    });

    const { admin } = fakeAdmin({});
    const realConnector = new KafkaConnector(kafkaEnv(), async () => admin);
    await expect(realConnector.executeQuery({ sql: 'select 1' }, ctx)).rejects.toMatchObject({
      code: 'QUERY_NOT_SUPPORTED_FOR_SOURCE',
    });
  });

  it('lists topics (internal excluded), applying pattern and limit locally', async () => {
    const { admin, events } = fakeAdmin({
      topics: ['__consumer_offsets', 'users', 'orders_2025', 'orders_2024'],
    });
    const connector = new KafkaConnector(kafkaEnv(), async () => admin);

    const all = await connector.listTables({}, ctx);
    expect(all.tables.map((table) => table.name)).toEqual(['orders_2024', 'orders_2025', 'users']);
    expect(all.tables[0]).toMatchObject({ name: 'orders_2024', type: 'TOPIC' });
    expect(all.truncated).toBe(false);

    const filtered = await connector.listTables({ pattern: 'orders%', limit: 1 }, ctx);
    expect(filtered.tables.map((table) => table.name)).toEqual(['orders_2024']);
    expect(filtered.truncated).toBe(true);

    // The seam factory returns an already-connected admin (production's
    // factory owns connecting); each call disconnects when done.
    expect(events).toEqual(['disconnect', 'disconnect']);
  });

  it('describes a topic: partitions, config, schema-registry columns, and consumer-group lag', async () => {
    const { admin } = fakeAdmin({
      topicMetadata: [
        {
          name: 'orders',
          partitions: [
            { partitionId: 0, leader: 1, replicas: [1, 2], isr: [1, 2] },
            { partitionId: 1, leader: 2, replicas: [2, 1], isr: [2] },
          ],
        },
      ],
      configEntries: [
        { configName: 'retention.ms', configValue: '604800000' },
        { configName: 'cleanup.policy', configValue: 'delete' },
        { configName: 'unrelated.config', configValue: 'x' },
      ],
      groups: ['analytics', '__internal'],
      topicOffsets: [
        { partition: 0, offset: '100', high: '100', low: '0' },
        { partition: 1, offset: '50', high: '50', low: '0' },
      ],
      committed: {
        analytics: [{ topic: 'orders', partitions: [{ partition: 0, offset: '90' }, { partition: 1, offset: '-1' }] }],
      },
    });
    const registryFetch: FetchLike = async () =>
      jsonResponse({
        schema: JSON.stringify({
          type: 'record',
          fields: [
            { name: 'id', type: 'long' },
            { name: 'meta', type: { type: 'record' } },
          ],
        }),
      });
    const connector = new KafkaConnector(
      kafkaEnv({ KAFKA_SCHEMA_REGISTRY_URL: 'http://schema-registry:8081' }),
      async () => admin,
      registryFetch,
    );

    const described = await connector.describeTable({ database: 'kafka', schema: 'default', table: 'orders' }, ctx);
    expect(described).toMatchObject({ database: 'kafka', schema: 'default', table: 'orders' });
    expect(described.columns).toEqual([
      { name: 'id', type: 'long' },
      { name: 'meta', type: 'record' },
    ]);
    expect(described.details).toMatchObject({
      partitions: [
        { partition: 0, leader: 1, replicas: [1, 2], isr: [1, 2] },
        { partition: 1, leader: 2, replicas: [2, 1], isr: [2] },
      ],
      config: { 'retention.ms': '604800000', 'cleanup.policy': 'delete' },
      schema_registry: { subject: 'orders-value' },
    });
    // Lag: partition 0 100-90=10; partition 1 uncommitted -> 50-0=50.
    expect(described.details?.['consumer_groups']).toEqual([{ group_id: 'analytics', total_lag: 60 }]);
  });

  it('answers topic metadata even when lag/config/schema reads fail (best-effort detail)', async () => {
    const { admin } = fakeAdmin({
      topicMetadata: [{ name: 'orders', partitions: [{ partitionId: 0, leader: 1, replicas: [1], isr: [1] }] }],
      failOffsets: true,
    });
    const connector = new KafkaConnector(kafkaEnv(), async () => admin);
    const described = await connector.describeTable({ database: 'kafka', schema: 'default', table: 'orders' }, ctx);
    expect(described.details?.['partitions']).toHaveLength(1);
    expect(described.details?.['consumer_groups']).toBeUndefined();
    expect(described.columns).toEqual([]);
  });

  it('reports a missing topic and fails closed without configuration', async () => {
    const { admin } = fakeAdmin({ topicMetadata: [] });
    const connector = new KafkaConnector(kafkaEnv(), async () => admin);
    await expect(
      connector.describeTable({ database: 'kafka', schema: 'default', table: 'missing' }, ctx),
    ).rejects.toMatchObject({ code: 'KAFKA_TOPIC_NOT_FOUND', httpStatus: 404 });

    const unconfigured = new KafkaConnector(kafkaEnv({ KAFKA_BOOTSTRAP_SERVERS: '' }), async () => admin);
    await expect(unconfigured.listTables({}, ctx)).rejects.toMatchObject({
      code: 'INTERNAL_ERROR',
      safeMessage: 'Kafka is not configured.',
    });
  });
});
