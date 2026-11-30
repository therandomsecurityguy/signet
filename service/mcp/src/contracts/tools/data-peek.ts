import { z } from 'zod';

import { DataSourceSchema } from './common.js';

// Bounded message sampling (`data.peek`) — accepted design:
// docs/data-peek-design.md. Shape-only posture: raw values never ship; a
// message carries its value's byte size, best-effort encoding, and (for
// JSON) top-level field names with type hints.
export const DataPeekInputSchema = z.object({
  data_source: DataSourceSchema,
  database: z.string().min(1).optional(),
  schema: z.string().min(1).optional(),
  table: z.string().min(1).max(300),
  /** Messages to sample; a sample, not a feed. Default 5, hard max 25. */
  limit: z.number().int().positive().max(25).optional(),
  /** Value bytes to read; default 16 KiB, hard cap 64 KiB. */
  max_bytes: z.number().int().positive().max(65_536).optional(),
  /** Default 5 s, hard cap 15 s (enforced in the policy limits). */
  timeout_ms: z.number().int().positive().max(60_000).optional(),
});

// Value fingerprints (design §4.1, Tier 1): content-free, deterministic
// classes computed from bytes. The vocabulary is frozen per version;
// extensions always ship as a new version.
export const FINGERPRINT_VERSION = 'fingerprint_v1' as const;

export const DataPeekValueSchema = z.object({
  /** Byte length of the value as read. */
  bytes: z.number().int().nonnegative(),
  encoding: z.enum(['json', 'text', 'binary', 'empty']),
  /** Best-effort structure for JSON values; never the raw content. */
  shape: z
    .object({
      format: z.string(),
      fields: z.record(z.string(), z.string()).optional(),
      /**
       * fingerprint_v1 classes for top-level JSON string leaves — formats and
       * shapes only (uuid_v4, iso8601_utc, …, or the conservative
       * `high_entropy` warning class). Never content.
       */
      field_fingerprints: z.record(z.string(), z.string()).optional(),
    })
    .optional(),
  /** fingerprint_v1 class for a whole non-JSON text value. */
  fingerprint: z.string().optional(),
});

export const DataPeekMessageSchema = z.object({
  /** Kafka partition. */
  partition: z.number().int().optional(),
  /** Kafka offset. */
  offset: z.string().optional(),
  /** Kinesis shard id. */
  shard: z.string().optional(),
  /** Kinesis sequence number. */
  sequence_number: z.string().optional(),
  timestamp: z.string().optional(),
  key: z.object({
    present: z.boolean(),
    bytes: z.number().int().nonnegative(),
  }),
  value: DataPeekValueSchema,
});

export const DataPeekOutputSchema = z.object({
  data_source: DataSourceSchema,
  table: z.string(),
  messages: z.array(DataPeekMessageSchema),
  messages_truncated: z.boolean(),
  bytes_truncated: z.boolean(),
  /** Vocabulary version for every fingerprint in this response. */
  fingerprint_version: z.literal(FINGERPRINT_VERSION),
  scan: z.object({
    /** Kafka partitions read for the sample. */
    partitions: z.number().int().nonnegative().optional(),
    /** Kinesis shards read for the sample. */
    shards: z.number().int().nonnegative().optional(),
    shards_truncated: z.boolean().optional(),
  }),
  redaction: z.object({
    posture: z.literal('shape-only'),
    values_included: z.literal(false),
  }),
});

export type DataPeekInput = z.infer<typeof DataPeekInputSchema>;
export type DataPeekMessage = z.infer<typeof DataPeekMessageSchema>;
export type DataPeekValue = z.infer<typeof DataPeekValueSchema>;
export type DataPeekOutput = z.infer<typeof DataPeekOutputSchema>;

export const PEEK_LIMIT_DEFAULT = 5;
export const PEEK_LIMIT_MAX = 25;
export const PEEK_MAX_BYTES_DEFAULT = 16_384;
export const PEEK_MAX_BYTES_HARD = 65_536;
export const PEEK_TIMEOUT_DEFAULT_MS = 5_000;
export const PEEK_TIMEOUT_HARD_MS = 15_000;
