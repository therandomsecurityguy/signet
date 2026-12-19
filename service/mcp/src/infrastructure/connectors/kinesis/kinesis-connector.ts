import {
  CloudWatchClient,
  GetMetricStatisticsCommand,
  type CloudWatchClientConfig,
} from '@aws-sdk/client-cloudwatch';
import {
  DescribeStreamSummaryCommand,
  GetRecordsCommand,
  GetShardIteratorCommand,
  KinesisClient,
  type KinesisClientConfig,
  ListShardsCommand,
  ListStreamsCommand,
} from '@aws-sdk/client-kinesis';

import type { Env } from '../../config/env.js';
import type {
  ConnectorCapabilities,
  ExecutionContext,
} from '../../../application/ports/warehouse-connector.js';
import type { DataQueryOutput } from '../../../contracts/tools/data-query.js';
import type { DataListTablesOutput } from '../../../contracts/tools/data-list-tables.js';
import type { DataDescribeTableOutput } from '../../../contracts/tools/data-describe-table.js';
import type { DataPeekInput, DataPeekMessage, DataPeekOutput } from '../../../contracts/tools/data-peek.js';
import {
  FINGERPRINT_VERSION,
  PEEK_LIMIT_DEFAULT,
  PEEK_LIMIT_MAX,
  PEEK_MAX_BYTES_DEFAULT,
  PEEK_MAX_BYTES_HARD,
} from '../../../contracts/tools/data-peek.js';
import { shapeOfValue } from '../../../domain/data/peek-shaping.js';
import { DomainError } from '../../../domain/errors/domain-error.js';
import { ErrorCode } from '../../../domain/errors/error-codes.js';
import { matchesPattern } from '../../../domain/policy/pattern-match.js';

// Test seam: production sends through a real Kinesis client; tests inject a
// fake to exercise pagination, prefix/pattern/limit handling, summary/shard
// mapping, and failure behavior deterministically. The CloudWatch client is
// a second seam for the best-effort consumer-lag read.
export type KinesisClientLike = Pick<KinesisClient, 'send'>;
export type CloudWatchClientLike = Pick<CloudWatchClient, 'send'>;

const LIST_TABLES_DEFAULT_LIMIT = 1000;
const LIST_TABLES_MAX_LIMIT = 10_000;
const LIST_STREAMS_HARD_SCAN = 2000;
const LIST_STREAMS_PAGE_SIZE = 100;
const LIST_SHARDS_MAX = 100;

// data.peek (docs/data-peek-design.md): the shard cap is also the GetRecords
// cost cap — one call per shard, first N sorted shard ids, LATEST iterators
// (tail-only, nothing consumed, no state kept).
const KINESIS_PEEK_SHARD_MAX = 5;
const KINESIS_GET_RECORDS_MAX = 10_000;

// Consumer lag comes from the AWS/Kinesis CloudWatch metric; the window is
// three periods, and the period is clamped so a describe never issues an
// unbounded metrics read.
const LAG_METRIC_NAMESPACE = 'AWS/Kinesis';
const LAG_METRIC_NAME = 'GetRecords.IteratorAgeMilliseconds';
const LAG_PERIOD_DEFAULT_SECONDS = 300;
const LAG_PERIOD_MIN_SECONDS = 60;
const LAG_PERIOD_MAX_SECONDS = 3600;
const LAG_LOOKBACK_PERIODS = 3;

// Stream-metadata connector (roadmap worksession 43): Kinesis answers
// list_tables (streams) and describe_table (status, retention, shards,
// best-effort consumer lag via CloudWatch IteratorAge) but REFUSES
// data.query by contract.
export class KinesisConnector {
  readonly capabilities: ConnectorCapabilities = {
    kind: 'stream_metadata',
    query: false,
    list_tables: true,
    describe_table: true,
    peek: true,
  };

  private readonly client: KinesisClientLike;
  private readonly cloudWatch: CloudWatchClientLike;

  constructor(
    private readonly env: Env,
    client?: KinesisClientLike,
    cloudWatchClient?: CloudWatchClientLike,
  ) {
    const cfg: KinesisClientConfig = {};
    if (env.AWS_REGION) cfg.region = env.AWS_REGION;
    this.client = client ?? new KinesisClient(cfg);
    const cloudWatchCfg: CloudWatchClientConfig = {};
    if (env.AWS_REGION) cloudWatchCfg.region = env.AWS_REGION;
    this.cloudWatch = cloudWatchClient ?? new CloudWatchClient(cloudWatchCfg);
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
      safeMessage: 'data.query is not supported for kinesis; this source is metadata-only.',
    });
  }

  async listTables(
    input: { database?: string; schema?: string; pattern?: string; limit?: number },
    ctx: ExecutionContext,
  ): Promise<DataListTablesOutput> {
    const tablePatterns = ctx?.table_patterns;
    if (tablePatterns !== undefined && tablePatterns.length === 0) {
      return { tables: [], truncated: false };
    }
    if (this.env.KINESIS_MODE === 'mock') {
      const mockTables = [{ name: 'KINESIS_STREAM', type: 'STREAM' }];
      return {
        tables:
          tablePatterns === undefined
            ? mockTables
            : mockTables.filter((table) => matchesPattern(tablePatterns, table.name)),
        truncated: false,
      };
    }

    this.assertConfigured();
    const names: string[] = [];
    let exclusiveStart: string | undefined;
    let scannedToLimit = false;
    do {
      const response = await this.client.send(
        new ListStreamsCommand({
          Limit: LIST_STREAMS_PAGE_SIZE,
          ...(exclusiveStart ? { ExclusiveStartStreamName: exclusiveStart } : {}),
        }),
      );
      names.push(...(response.StreamNames ?? []));
      if (names.length >= LIST_STREAMS_HARD_SCAN) {
        scannedToLimit = true;
        break;
      }
      exclusiveStart = response.HasMoreStreams ? names[names.length - 1] : undefined;
      if (!response.HasMoreStreams) break;
    } while (exclusiveStart);

    const prefix = this.env.KINESIS_STREAM_NAME_PREFIX;
    let selected = names;
    if (prefix) {
      selected = selected.filter((name) => name.startsWith(prefix));
    }
    if (tablePatterns !== undefined) {
      selected = selected.filter((name) => matchesPattern(tablePatterns, name));
    }
    if (input.pattern) {
      selected = selected.filter((name) => likeMatches(input.pattern ?? '', name));
    }
    selected.sort((left, right) => left.localeCompare(right));

    const limit = Math.min(
      Math.max(input.limit ?? LIST_TABLES_DEFAULT_LIMIT, 1),
      LIST_TABLES_MAX_LIMIT,
    );
    return {
      tables: selected.slice(0, limit).map((name) => ({ name, type: 'STREAM' })),
      truncated: scannedToLimit || selected.length > limit,
    };
  }

  async describeTable(
    input: { database: string; schema: string; table: string },
    _ctx: ExecutionContext,
  ): Promise<DataDescribeTableOutput> {
    if (this.env.KINESIS_MODE === 'mock') {
      return {
        database: input.database,
        schema: input.schema,
        table: input.table,
        columns: [],
        details: {
          status: 'ACTIVE',
          retention_hours: 24,
          open_shard_count: 1,
          shards: [
            {
              shard_id: 'shardId-000000000000',
              hash_key_start: '0',
              hash_key_end: '340282366920938463463374607431768211455',
              starting_sequence_number: '49638316702496925881356933104288574681218661213508138114',
            },
          ],
          consumer_lag: {
            source: 'cloudwatch',
            metric: LAG_METRIC_NAME,
            statistic: 'Maximum',
            period_seconds: LAG_PERIOD_DEFAULT_SECONDS,
            window_seconds: LAG_PERIOD_DEFAULT_SECONDS * LAG_LOOKBACK_PERIODS,
            datapoint_count: 1,
            latest_milliseconds: 0,
            maximum_milliseconds: 0,
            observed_at: '1970-01-01T00:00:00.000Z',
          },
        },
      };
    }

    this.assertConfigured();
    let summary;
    try {
      summary = await this.client.send(new DescribeStreamSummaryCommand({ StreamName: input.table }));
    } catch (err) {
      throw this.mapError(err);
    }
    const description = summary.StreamDescriptionSummary;
    if (!description) {
      throw new DomainError({
        code: ErrorCode.KinesisStreamNotFound,
        httpStatus: 404,
        safeMessage: 'Kinesis stream not found.',
      });
    }

    // Shards are bounded detail: the first page is reported, and the cap is
    // surfaced rather than silently trimmed.
    let shardPage;
    try {
      shardPage = await this.client.send(
        new ListShardsCommand({ StreamName: input.table, MaxResults: LIST_SHARDS_MAX }),
      );
    } catch (err) {
      throw this.mapError(err);
    }
    const shards = (shardPage.Shards ?? []).slice(0, LIST_SHARDS_MAX).map((shard) => ({
      shard_id: shard.ShardId,
      ...(shard.HashKeyRange?.StartingHashKey
        ? { hash_key_start: shard.HashKeyRange.StartingHashKey }
        : {}),
      ...(shard.HashKeyRange?.EndingHashKey ? { hash_key_end: shard.HashKeyRange.EndingHashKey } : {}),
      ...(shard.SequenceNumberRange?.StartingSequenceNumber
        ? { starting_sequence_number: shard.SequenceNumberRange.StartingSequenceNumber }
        : {}),
      ...(shard.SequenceNumberRange?.EndingSequenceNumber
        ? { ending_sequence_number: shard.SequenceNumberRange.EndingSequenceNumber }
        : {}),
    }));

    // Consumer lag is best-effort detail (mirroring Kafka's optional
    // consumer-group lag): a metrics read that fails still answers with
    // everything else the describe call knows.
    const consumerLag = await this.readConsumerLag(input.table);

    return {
      database: input.database,
      schema: input.schema,
      table: input.table,
      columns: [],
      details: {
        ...(description.StreamStatus ? { status: description.StreamStatus } : {}),
        ...(typeof description.RetentionPeriodHours === 'number'
          ? { retention_hours: description.RetentionPeriodHours }
          : {}),
        ...(typeof description.OpenShardCount === 'number'
          ? { open_shard_count: description.OpenShardCount }
          : {}),
        ...(description.StreamCreationTimestamp
          ? { created_at: description.StreamCreationTimestamp.toISOString() }
          : {}),
        ...(description.StreamARN ? { stream_arn: description.StreamARN } : {}),
        shards,
        ...(shardPage.NextToken ? { shards_truncated: true } : {}),
        ...(consumerLag ? { consumer_lag: consumerLag } : {}),
      },
    };
  }

  // Best-effort CloudWatch read of the consumer lag (IteratorAge) for the
  // stream: one GetMetricStatistics call over a bounded window, Maximum
  // statistic. Returns undefined when the read fails (detail is omitted);
  // returns datapoint_count 0 when the window is simply empty, so "could
  // not read" and "read, nothing recent" stay distinguishable.
  private async readConsumerLag(streamName: string): Promise<Record<string, unknown> | undefined> {
    const periodSeconds = clamp(
      this.env.KINESIS_LAG_PERIOD_SECONDS ?? LAG_PERIOD_DEFAULT_SECONDS,
      LAG_PERIOD_MIN_SECONDS,
      LAG_PERIOD_MAX_SECONDS,
    );
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - periodSeconds * LAG_LOOKBACK_PERIODS * 1000);
    try {
      const response = await this.cloudWatch.send(
        new GetMetricStatisticsCommand({
          Namespace: LAG_METRIC_NAMESPACE,
          MetricName: LAG_METRIC_NAME,
          Dimensions: [{ Name: 'StreamName', Value: streamName }],
          StartTime: startTime,
          EndTime: endTime,
          Period: periodSeconds,
          Statistics: ['Maximum'],
        }),
      );
      const datapoints = (response.Datapoints ?? [])
        .filter(
          (datapoint): datapoint is { Timestamp: Date; Maximum: number } =>
            datapoint.Timestamp instanceof Date && typeof datapoint.Maximum === 'number',
        )
        .sort((left, right) => left.Timestamp.getTime() - right.Timestamp.getTime());
      const latest = datapoints.at(-1);
      const maximum = datapoints.reduce((max, datapoint) => Math.max(max, datapoint.Maximum), 0);
      return {
        source: 'cloudwatch',
        metric: LAG_METRIC_NAME,
        statistic: 'Maximum',
        period_seconds: periodSeconds,
        window_seconds: periodSeconds * LAG_LOOKBACK_PERIODS,
        datapoint_count: datapoints.length,
        ...(latest
          ? {
              latest_milliseconds: latest.Maximum,
              maximum_milliseconds: maximum,
              observed_at: latest.Timestamp.toISOString(),
            }
          : {}),
      };
    } catch {
      // Ignored: lag is optional detail.
      return undefined;
    }
  }

  // Bounded message sampling (docs/data-peek-design.md): shape-only, capped,
  // no shard-iterator state kept. Mock mode returns a deterministic sample;
  // the real read path lands in a follow-up slice and refuses explicitly
  // until then (never a silent empty result).
  async peek(
    input: Omit<DataPeekInput, 'data_source'>,
    _ctx: ExecutionContext,
  ): Promise<DataPeekOutput> {
    this.assertPeekEnabled();
    if (this.env.KINESIS_MODE === 'mock') {
      return {
        data_source: 'kinesis',
        table: input.table,
        messages: [
          {
            shard: 'shardId-000000000000',
            sequence_number: '49638316702496925881356933104288574681218661213508138114',
            timestamp: '1970-01-01T00:00:00.000Z',
            key: { present: false, bytes: 0 },
            value: shapeOfValue(Buffer.from('{"event":"demo","event_id":"f47ac10b-58cc-4372-a567-0e02b2c3d479","payload_bytes":0}')),
          },
        ],
        messages_truncated: false,
        bytes_truncated: false,
        fingerprint_version: FINGERPRINT_VERSION,
        scan: { shards: 1, shards_truncated: false },
        redaction: { posture: 'shape-only', values_included: false },
      };
    }
    this.assertConfigured();

    const limit = clamp(input.limit ?? PEEK_LIMIT_DEFAULT, 1, PEEK_LIMIT_MAX);
    const maxBytes = clamp(input.max_bytes ?? PEEK_MAX_BYTES_DEFAULT, 1, PEEK_MAX_BYTES_HARD);

    // Pre-flight existence check (deterministic KINESIS_STREAM_NOT_FOUND) and
    // the sorted shard scope for the read.
    let shardPage;
    try {
      const summary = await this.client.send(
        new DescribeStreamSummaryCommand({ StreamName: input.table }),
      );
      if (!summary.StreamDescriptionSummary) {
        throw new DomainError({
          code: ErrorCode.KinesisStreamNotFound,
          httpStatus: 404,
          safeMessage: 'Kinesis stream not found.',
        });
      }
      shardPage = await this.client.send(
        new ListShardsCommand({ StreamName: input.table, MaxResults: LIST_SHARDS_MAX }),
      );
    } catch (err) {
      throw this.mapError(err);
    }
    const allShardIds = (shardPage.Shards ?? [])
      .map((shard) => shard.ShardId)
      .filter((shardId): shardId is string => typeof shardId === 'string')
      .sort((left, right) => left.localeCompare(right));
    const shardIds = allShardIds.slice(0, KINESIS_PEEK_SHARD_MAX);

    const messages: DataPeekMessage[] = [];
    let bytesRead = 0;
    let messagesTruncated = false;
    let bytesTruncated = false;
    let shardsRead = 0;
    try {
      for (const shardId of shardIds) {
        if (messages.length >= limit || bytesRead >= maxBytes) break;
        shardsRead += 1;
        const remainder = limit - messages.length;
        const iterator = await this.client.send(
          new GetShardIteratorCommand({
            StreamName: input.table,
            ShardId: shardId,
            ShardIteratorType: 'LATEST',
          }),
        );
        if (!iterator.ShardIterator) continue;
        const recordsResponse = await this.client.send(
          new GetRecordsCommand({
            ShardIterator: iterator.ShardIterator,
            Limit: Math.min(remainder, KINESIS_GET_RECORDS_MAX),
          }),
        );
        for (const record of recordsResponse.Records ?? []) {
          if (messages.length >= limit) break;
          const data = record.Data ?? new Uint8Array(0);
          messages.push({
            shard: shardId,
            ...(record.SequenceNumber ? { sequence_number: record.SequenceNumber } : {}),
            ...(record.ApproximateArrivalTimestamp
              ? { timestamp: record.ApproximateArrivalTimestamp.toISOString() }
              : {}),
            key: { present: false, bytes: 0 },
            value: shapeOfValue(data),
          });
          bytesRead += data.length;
          if (bytesRead >= maxBytes) {
            bytesTruncated = true;
            break;
          }
        }
        // Reaching the message cap means the cap stopped the read; whether
        // more records existed is not knowable (mirrors Kafka's semantics).
        if (messages.length >= limit) messagesTruncated = true;
      }
    } catch (err) {
      throw this.mapError(err);
    }

    return {
      data_source: 'kinesis',
      table: input.table,
      messages,
      messages_truncated: messagesTruncated,
      bytes_truncated: bytesTruncated,
      fingerprint_version: FINGERPRINT_VERSION,
      scan: {
        shards: shardsRead,
        shards_truncated: allShardIds.length > shardIds.length,
      },
      redaction: { posture: 'shape-only', values_included: false },
    };
  }

  private assertPeekEnabled() {
    if (!this.env.KINESIS_PEEK_ENABLED) {
      throw new DomainError({
        code: ErrorCode.PeekNotEnabledForSource,
        httpStatus: 400,
        safeMessage:
          'data.peek is not enabled for kinesis; set KINESIS_PEEK_ENABLED=true to allow bounded sampling.',
      });
    }
  }

  private mapError(err: unknown): DomainError {
    if (err instanceof DomainError) return err;
    if (err && typeof err === 'object' && (err as { name?: unknown }).name === 'ResourceNotFoundException') {
      return new DomainError({
        code: ErrorCode.KinesisStreamNotFound,
        httpStatus: 404,
        safeMessage: 'Kinesis stream not found.',
      });
    }
    return new DomainError({
      code: ErrorCode.InternalError,
      httpStatus: 502,
      safeMessage: 'Kinesis request failed.',
    });
  }

  private assertConfigured() {
    if (!this.env.AWS_REGION) {
      throw new DomainError({
        code: ErrorCode.InternalError,
        httpStatus: 500,
        safeMessage: 'Kinesis is not configured.',
      });
    }
  }
}

function likeMatches(pattern: string, value: string): boolean {
  const escaped = pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const regex = new RegExp(`^${escaped.replaceAll('%', '.*').replaceAll('_', '.')}$`, 'i');
  return regex.test(value);
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(Math.max(value, min), max);
}
