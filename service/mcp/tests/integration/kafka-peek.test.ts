import { describe, expect, it } from 'vitest';
import type { KafkaMessage } from 'kafkajs';

import {
  KafkaConnector,
  type KafkaAdminFactory,
  type KafkaConsumerFactory,
  type KafkaConsumerLike,
} from '../../src/infrastructure/connectors/kafka/kafka-connector.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';

// data.peek real path (docs/data-peek-design.md, slice 2) through injected
// admin/consumer seams: bounded tail reads, shape-only mapping, cap/idle
// behavior, deterministic not-found, and the no-commit identity.
const ctx = { request_id: 'test', client_name: 'test' };

function kafkaEnv(overrides: Record<string, string> = {}) {
  return loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    KAFKA_MODE: 'real',
    KAFKA_BOOTSTRAP_SERVERS: 'broker:9092',
    KAFKA_PEEK_ENABLED: 'true',
    ...overrides,
  });
}

type Script = {
  topics?: Array<{ name: string; partitions: number }>;
  emit?: Array<{ partition: number; message: Partial<KafkaMessage> }>;
  failRun?: boolean;
  failConnect?: boolean;
};

function fakeAdmin(script: Script): KafkaAdminFactory {
  return async () =>
    ({
      connect: async () => undefined,
      disconnect: async () => undefined,
      listTopics: async () => [],
      fetchTopicMetadata: async ({ topics }: { topics: string[] }) => ({
        topics: (script.topics ?? [])
          .filter((topic) => topics.includes(topic.name))
          .map((topic) => ({
            name: topic.name,
            partitions: Array.from({ length: topic.partitions }, (_, index) => ({
              partitionId: index,
              leader: 1,
              replicas: [1],
              isr: [1],
            })),
          })),
      }),
      describeConfigs: async () => ({ resources: [] }),
      listGroups: async () => ({ groups: [] }),
      fetchTopicOffsets: async () => [],
      fetchOffsets: async () => [],
    }) as unknown as Awaited<ReturnType<KafkaAdminFactory>>;
}

function fullMessage(partial: Partial<KafkaMessage>): KafkaMessage {
  return {
    key: null,
    value: null,
    timestamp: '1700000000000',
    offset: '0',
    headers: {},
    ...partial,
  } as KafkaMessage;
}

function fakeConsumer(
  script: Script,
  log: { groups: string[]; runConfigs: Array<Record<string, unknown>>; subscribed: Array<Record<string, unknown>> },
): KafkaConsumerFactory {
  return (groupId: string) => {
    log.groups.push(groupId);
    return {
      connect: async () => {
        if (script.failConnect) throw new Error('connect failed');
      },
      subscribe: async (args: Record<string, unknown>) => {
        log.subscribed.push(args);
      },
      run: async (config: { autoCommit?: boolean; eachMessage?: (payload: { partition: number; message: KafkaMessage }) => Promise<void> }) => {
        log.runConfigs.push({ autoCommit: config.autoCommit });
        if (script.failRun) throw new Error('run failed');
        for (const entry of script.emit ?? []) {
          await config.eachMessage?.({ partition: entry.partition, message: fullMessage(entry.message) });
        }
      },
      stop: async () => undefined,
      disconnect: async () => undefined,
    } as unknown as KafkaConsumerLike;
  };
}

function buildConnector(script: Script, env: Record<string, string> = {}, idleMs = 10) {
  const log = {
    groups: [] as string[],
    runConfigs: [] as Array<Record<string, unknown>>,
    subscribed: [] as Array<Record<string, unknown>>,
  };
  const connector = new KafkaConnector(
    kafkaEnv(env),
    fakeAdmin(script),
    fetch,
    fakeConsumer(script, log),
    { idleMs },
  );
  return { connector, log };
}

describe('Kafka peek (real path via injected seams)', () => {
  it('refuses when the switch is off before touching any client', async () => {
    const mustNotRun = async () => {
      throw new Error('client must not be created');
    };
    const connector = new KafkaConnector(
      kafkaEnv({ KAFKA_PEEK_ENABLED: '' }),
      mustNotRun as unknown as KafkaAdminFactory,
      fetch,
      mustNotRun as unknown as KafkaConsumerFactory,
      { idleMs: 5 },
    );
    await expect(connector.peek({ table: 'orders-v1' }, ctx)).rejects.toMatchObject({
      code: 'PEEK_NOT_ENABLED_FOR_SOURCE',
      httpStatus: 400,
    });
  });

  it('collects a bounded shape-only sample with a throwaway, commitless identity', async () => {
    const { connector, log } = buildConnector({
      topics: [{ name: 'orders-v1', partitions: 3 }],
      emit: [
        {
          partition: 0,
          message: {
            offset: '41',
            key: Buffer.from('k-000000001'),
            value: Buffer.from('{"order_id":"f47ac10b-58cc-4372-a567-0e02b2c3d479","amount":12.5}'),
          },
        },
        { partition: 1, message: { offset: '7', value: Buffer.from('plain note') } },
        // A third message must not surface: the limit stopped the read.
        { partition: 2, message: { offset: '9', value: Buffer.from([0x01, 0xff]) } },
      ],
    });

    const peeked = await connector.peek({ table: 'orders-v1', limit: 2 }, ctx);
    expect(peeked).toMatchObject({
      data_source: 'kafka',
      table: 'orders-v1',
      messages_truncated: true,
      bytes_truncated: false,
      fingerprint_version: 'fingerprint_v1',
      scan: { partitions: 3 },
      redaction: { posture: 'shape-only', values_included: false },
    });
    expect(peeked.messages).toHaveLength(2);
    expect(peeked.messages[0]).toMatchObject({
      partition: 0,
      offset: '41',
      timestamp: new Date(1_700_000_000_000).toISOString(),
      key: { present: true, bytes: 11 },
      value: {
        encoding: 'json',
        shape: {
          format: 'json',
          fields: { order_id: 'string(36)', amount: 'number' },
          field_fingerprints: { order_id: 'uuid_v4' },
        },
      },
    });
    expect(peeked.messages[1]).toMatchObject({
      partition: 1,
      offset: '7',
      key: { present: false, bytes: 0 },
      value: { encoding: 'text' },
    });
    // Shape only: raw content never appears in the response.
    expect(JSON.stringify(peeked)).not.toContain('plain note');
    expect(JSON.stringify(peeked)).not.toContain('f47ac10b');

    // Invariants: throwaway recognizable identity, tail-only, no commits.
    expect(log.groups).toHaveLength(1);
    expect(log.groups[0]).toMatch(/^signet-mcp-peek-[0-9a-f]+$/);
    expect(log.subscribed).toEqual([{ topic: 'orders-v1', fromBeginning: false }]);
    expect(log.runConfigs).toEqual([{ autoCommit: false }]);
  });

  it('answers an honest empty sample for a quiet topic (idle window)', async () => {
    const { connector } = buildConnector({ topics: [{ name: 'orders-v1', partitions: 1 }], emit: [] });
    const peeked = await connector.peek({ table: 'orders-v1' }, ctx);
    expect(peeked).toMatchObject({
      messages: [],
      messages_truncated: false,
      bytes_truncated: false,
      scan: { partitions: 1 },
    });
  });

  it('stops at the byte cap and reports it', async () => {
    const bigValue = Buffer.from('x'.repeat(30));
    const { connector } = buildConnector({
      topics: [{ name: 'orders-v1', partitions: 1 }],
      emit: [
        { partition: 0, message: { offset: '1', value: bigValue } },
        { partition: 0, message: { offset: '2', value: bigValue } },
      ],
    });
    const peeked = await connector.peek({ table: 'orders-v1', limit: 5, max_bytes: 20 }, ctx);
    expect(peeked.messages).toHaveLength(1);
    expect(peeked.messages_truncated).toBe(false);
    expect(peeked.bytes_truncated).toBe(true);
  });

  it('maps an unknown topic to not-found before any consumer work', async () => {
    const { connector, log } = buildConnector({ topics: [] });
    await expect(connector.peek({ table: 'missing' }, ctx)).rejects.toMatchObject({
      code: 'KAFKA_TOPIC_NOT_FOUND',
      httpStatus: 404,
    });
    expect(log.groups).toHaveLength(0);
  });

  it('fails closed with an explicit error when the consumer cannot run', async () => {
    const { connector } = buildConnector({
      topics: [{ name: 'orders-v1', partitions: 1 }],
      failRun: true,
    });
    await expect(connector.peek({ table: 'orders-v1' }, ctx)).rejects.toMatchObject({
      code: 'INTERNAL_ERROR',
      httpStatus: 502,
      safeMessage: 'Kafka peek failed.',
    });
  });
});
