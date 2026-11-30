// kafkajs is CommonJS and its named exports are not statically detectable by
// Node's ESM loader (works under newer Node, fails on the CI Node 22 runtime
// in the production boot smoke), so import the module object and destructure.
import kafkajs from 'kafkajs';
import type { Admin, SASLOptions } from 'kafkajs';

const { ConfigResourceTypes, Kafka } = kafkajs;

import type { Env } from '../../config/env.js';
import type {
  ConnectorCapabilities,
  ExecutionContext,
} from '../../../application/ports/warehouse-connector.js';
import type { DataQueryOutput } from '../../../contracts/tools/data-query.js';
import type { DataListTablesOutput } from '../../../contracts/tools/data-list-tables.js';
import type { DataDescribeTableOutput } from '../../../contracts/tools/data-describe-table.js';
import type { DataPeekInput, DataPeekOutput } from '../../../contracts/tools/data-peek.js';
import { shapeOfValue } from '../../../domain/data/peek-shaping.js';
import { DomainError } from '../../../domain/errors/domain-error.js';
import { ErrorCode } from '../../../domain/errors/error-codes.js';

// Test seam: production builds and connects a kafkajs admin client; tests
// inject a fake so topic listing, metadata mapping, configs, schema-registry
// columns, consumer-group lag, and failure behavior run deterministically
// without a broker.
export type KafkaAdminLike = Pick<
  Admin,
  | 'connect'
  | 'disconnect'
  | 'listTopics'
  | 'fetchTopicMetadata'
  | 'describeConfigs'
  | 'listGroups'
  | 'fetchTopicOffsets'
  | 'fetchOffsets'
>;
export type KafkaAdminFactory = () => Promise<KafkaAdminLike>;
export type FetchLike = typeof fetch;

const LIST_TABLES_DEFAULT_LIMIT = 1000;
const LIST_TABLES_MAX_LIMIT = 10_000;
const CONSUMER_GROUP_LAG_MAX = 10;
const CONFIG_KEYS = ['retention.ms', 'cleanup.policy', 'segment.bytes', 'min.insync.replicas'];

// Stream-metadata connector (roadmap worksession 43): Kafka answers
// list_tables (topics) and describe_table (partitions, config, schema,
// consumer-group lag) but REFUSES data.query by contract — catalog reads are
// safe, firehose reads are an operation (belongs to the SDK v3 runtime).
export class KafkaConnector {
  readonly capabilities: ConnectorCapabilities = {
    kind: 'stream_metadata',
    query: false,
    list_tables: true,
    describe_table: true,
    peek: true,
  };

  private readonly createAdmin: KafkaAdminFactory;
  private readonly fetchFn: FetchLike;

  constructor(
    private readonly env: Env,
    createAdmin?: KafkaAdminFactory,
    fetchFn: FetchLike = fetch,
  ) {
    this.fetchFn = fetchFn;
    this.createAdmin =
      createAdmin ??
      (async () => {
        const sasl = buildSaslOptions(env);
        const kafka = new Kafka({
          clientId: env.KAFKA_CLIENT_ID ?? 'signet-mcp',
          brokers: (env.KAFKA_BOOTSTRAP_SERVERS ?? '')
            .split(',')
            .map((broker) => broker.trim())
            .filter(Boolean),
          ...(env.KAFKA_SSL ? { ssl: true } : {}),
          ...(sasl ? { sasl } : {}),
        });
        const admin = kafka.admin();
        await admin.connect();
        return admin;
      });
  }

  async executeQuery(
    _input: { sql: string; max_rows?: number; timeout_ms?: number },
    _ctx: ExecutionContext,
  ): Promise<DataQueryOutput> {
    // The router refuses before dispatch; this guard keeps the contract true
    // even if a future call path bypasses the router.
    throw new DomainError({
      code: ErrorCode.QueryNotSupportedForSource,
      httpStatus: 400,
      safeMessage: 'data.query is not supported for kafka; this source is metadata-only.',
    });
  }

  async listTables(
    input: { database?: string; schema?: string; pattern?: string; limit?: number },
    _ctx: ExecutionContext,
  ): Promise<DataListTablesOutput> {
    if (this.env.KAFKA_MODE === 'mock') {
      return {
        tables: [{ name: 'KAFKA_TOPIC', type: 'TOPIC' }],
        truncated: false,
      };
    }

    this.assertConfigured();
    const admin = await this.createAdmin();
    try {
      let topics = (await admin.listTopics()).filter((name) => !name.startsWith('__'));
      if (input.pattern) {
        topics = topics.filter((name) => likeMatches(input.pattern ?? '', name));
      }
      topics.sort((left, right) => left.localeCompare(right));
      const limit = Math.min(
        Math.max(input.limit ?? LIST_TABLES_DEFAULT_LIMIT, 1),
        LIST_TABLES_MAX_LIMIT,
      );
      return {
        tables: topics.slice(0, limit).map((name) => ({ name, type: 'TOPIC' })),
        truncated: topics.length > limit,
      };
    } finally {
      await admin.disconnect();
    }
  }

  async describeTable(
    input: { database: string; schema: string; table: string },
    _ctx: ExecutionContext,
  ): Promise<DataDescribeTableOutput> {
    if (this.env.KAFKA_MODE === 'mock') {
      return {
        database: input.database,
        schema: input.schema,
        table: input.table,
        columns: [
          { name: 'key', type: 'STRING', nullable: true },
          { name: 'value', type: 'JSON' },
        ],
        details: {
          partitions: [{ partition: 0, leader: 1, replicas: [1], isr: [1] }],
          config: { 'retention.ms': '604800000', 'cleanup.policy': 'delete' },
          consumer_groups: [{ group_id: 'KAFKA_CONSUMER_GROUP', total_lag: 0 }],
        },
      };
    }

    this.assertConfigured();
    const admin = await this.createAdmin();
    try {
      const metadata = await admin.fetchTopicMetadata({ topics: [input.table] });
      const topic = metadata.topics.find((candidate) => candidate.name === input.table);
      if (!topic) {
        throw new DomainError({
          code: ErrorCode.KafkaTopicNotFound,
          httpStatus: 404,
          safeMessage: 'Kafka topic not found.',
        });
      }
      const partitions = topic.partitions.map((partition) => ({
        partition: partition.partitionId,
        leader: partition.leader,
        replicas: partition.replicas,
        isr: partition.isr,
      }));

      // Topic config + consumer-group lag are best-effort detail: a metadata
      // read that cannot fetch them still answers with what it has.
      let config: Record<string, string> | undefined;
      try {
        const described = await admin.describeConfigs({
          resources: [{ type: ConfigResourceTypes.TOPIC, name: input.table }],
          includeSynonyms: false,
        });
        const entries = described.resources[0]?.configEntries ?? [];
        const selected = entries.filter((entry) => CONFIG_KEYS.includes(entry.configName));
        if (selected.length > 0) {
          config = Object.fromEntries(selected.map((entry) => [entry.configName, entry.configValue]));
        }
      } catch {
        // Ignored: configs are optional detail.
      }

      let consumerGroups: Array<{ group_id: string; total_lag: number }> | undefined;
      let consumerGroupsTruncated = false;
      try {
        const groupIds = (await admin.listGroups()).groups
          .map((group) => group.groupId)
          .filter((groupId) => !groupId.startsWith('__'));
        consumerGroupsTruncated = groupIds.length > CONSUMER_GROUP_LAG_MAX;
        const selectedGroups = groupIds.slice(0, CONSUMER_GROUP_LAG_MAX);
        const offsets = await admin.fetchTopicOffsets(input.table);
        const highByPartition = new Map(offsets.map((entry) => [entry.partition, Number(entry.high)]));
        const lowByPartition = new Map(offsets.map((entry) => [entry.partition, Number(entry.low)]));
        consumerGroups = [];
        for (const groupId of selectedGroups) {
          const committed = await admin.fetchOffsets({ groupId, topics: [input.table] });
          const partitionsForTopic = committed.find((entry) => entry.topic === input.table)?.partitions ?? [];
          let totalLag = 0;
          for (const partition of partitionsForTopic) {
            const high = highByPartition.get(partition.partition) ?? 0;
            const committedOffset = Number(partition.offset);
            const start =
              Number.isFinite(committedOffset) && committedOffset >= 0
                ? committedOffset
                : (lowByPartition.get(partition.partition) ?? 0);
            totalLag += Math.max(0, high - start);
          }
          consumerGroups.push({ group_id: groupId, total_lag: totalLag });
        }
        consumerGroups.sort((left, right) => right.total_lag - left.total_lag);
      } catch {
        // Ignored: lag is optional detail.
      }

      const schemaRegistry = await this.readValueSchema(input.table);

      return {
        database: input.database,
        schema: input.schema,
        table: input.table,
        columns: schemaRegistry?.columns ?? [],
        details: {
          partitions,
          ...(config ? { config } : {}),
          ...(consumerGroups
            ? {
                consumer_groups: consumerGroups,
                ...(consumerGroupsTruncated ? { consumer_groups_truncated: true } : {}),
              }
            : {}),
          ...(schemaRegistry ? { schema_registry: { subject: schemaRegistry.subject } } : {}),
        },
      };
    } finally {
      await admin.disconnect();
    }
  }

  // Bounded message sampling (docs/data-peek-design.md): shape-only, capped,
  // no offset commits. Mock mode returns a deterministic sample; the real
  // read path lands in a follow-up slice and refuses explicitly until then
  // (never a silent empty result).
  async peek(
    input: Omit<DataPeekInput, 'data_source'>,
    _ctx: ExecutionContext,
  ): Promise<DataPeekOutput> {
    this.assertPeekEnabled();
    if (this.env.KAFKA_MODE === 'mock') {
      return {
        data_source: 'kafka',
        table: input.table,
        messages: [
          {
            partition: 0,
            offset: '0',
            timestamp: '1970-01-01T00:00:00.000Z',
            key: { present: true, bytes: 12 },
            value: shapeOfValue(
              Buffer.from(
                '{"order_id":"00000000-0000-0000-0000-000000000000","amount":0,"region":"demoland"}',
              ),
            ),
          },
        ],
        messages_truncated: false,
        bytes_truncated: false,
        scan: { partitions: 3 },
        redaction: { posture: 'shape-only', values_included: false },
      };
    }
    throw new DomainError({
      code: ErrorCode.PeekNotSupportedForSource,
      httpStatus: 501,
      safeMessage: 'Kafka peek is not implemented in real mode yet.',
    });
  }

  private assertPeekEnabled() {
    if (!this.env.KAFKA_PEEK_ENABLED) {
      throw new DomainError({
        code: ErrorCode.PeekNotEnabledForSource,
        httpStatus: 400,
        safeMessage:
          'data.peek is not enabled for kafka; set KAFKA_PEEK_ENABLED=true to allow bounded sampling.',
      });
    }
  }

  // Optional Schema Registry read: the topic's value record schema becomes
  // `columns` when the registry resolves it (best-effort).
  private async readValueSchema(
    topic: string,
  ): Promise<{ subject: string; columns: Array<{ name: string; type: string }> } | null> {
    if (!this.env.KAFKA_SCHEMA_REGISTRY_URL) return null;
    const subject = `${topic}-value`;
    try {
      const response = await this.fetchFn(
        `${trimTrailingSlash(this.env.KAFKA_SCHEMA_REGISTRY_URL)}/subjects/${encodeURIComponent(subject)}/versions/latest`,
        { headers: { accept: 'application/json' } },
      );
      if (!response.ok) return null;
      const body = (await response.json()) as { schema?: unknown };
      const columns = avroColumns(body.schema);
      return columns.length > 0 ? { subject, columns } : null;
    } catch {
      return null;
    }
  }

  private assertConfigured() {
    if (!this.env.KAFKA_BOOTSTRAP_SERVERS) {
      throw new DomainError({
        code: ErrorCode.InternalError,
        httpStatus: 500,
        safeMessage: 'Kafka is not configured.',
      });
    }
  }
}

function trimTrailingSlash(value: string): string {
  return value.replace(/\/+$/, '');
}

function buildSaslOptions(env: Env): SASLOptions | undefined {
  if (!env.KAFKA_SASL_USERNAME || !env.KAFKA_SASL_PASSWORD) return undefined;
  const credentials = { username: env.KAFKA_SASL_USERNAME, password: env.KAFKA_SASL_PASSWORD };
  switch (env.KAFKA_SASL_MECHANISM ?? 'scram-sha-256') {
    case 'plain':
      return { mechanism: 'plain', ...credentials };
    case 'scram-sha-512':
      return { mechanism: 'scram-sha-512', ...credentials };
    default:
      return { mechanism: 'scram-sha-256', ...credentials };
  }
}

// Avro record schema -> column list (primitives and named/union types only;
// nested records surface as their type name).
function avroColumns(schemaText: unknown): Array<{ name: string; type: string }> {
  if (typeof schemaText !== 'string') return [];
  try {
    const schema = JSON.parse(schemaText) as {
      type?: unknown;
      fields?: Array<{ name?: unknown; type?: unknown }>;
    };
    if (schema?.type !== 'record' || !Array.isArray(schema.fields)) return [];
    return schema.fields
      .filter((field): field is { name: string; type?: unknown } => typeof field?.name === 'string')
      .map((field) => ({ name: field.name, type: avroTypeName(field.type) }));
  } catch {
    return [];
  }
}

function avroTypeName(type: unknown): string {
  if (typeof type === 'string') return type;
  if (Array.isArray(type)) return 'union';
  if (type && typeof type === 'object' && typeof (type as { type?: unknown }).type === 'string') {
    return String((type as { type: string }).type);
  }
  return 'unknown';
}

function likeMatches(pattern: string, value: string): boolean {
  const escaped = pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const regex = new RegExp(`^${escaped.replaceAll('%', '.*').replaceAll('_', '.')}$`, 'i');
  return regex.test(value);
}
