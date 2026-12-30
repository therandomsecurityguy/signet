import { createHash } from 'node:crypto';

import type {
  RegistryDeFactoObservationInput,
  RegistryDeFactoObservationOrigin,
  RegistryDeFactoObservationReceipt,
  RegistryDeFactoObservationSource,
  RegistryDeFactoPrincipalBucket,
  RegistryDeFactoSourceCounts,
} from '../ports/registry-service.js';
import { RegistryCoreError } from '../errors/registry-core-error.js';
import { canonicalJsonString } from './canonical-json.js';
import { normalizeClaimTerm } from './semantic-compiler.js';

export const DE_FACTO_OBSERVATION_SOURCES = [
  'mcp_search',
  'api_search',
  'mcp_load',
  'custom',
] as const satisfies readonly RegistryDeFactoObservationSource[];

export const DE_FACTO_OBSERVATION_ONTOLOGY_KINDS = [
  'skill_area',
  'registry_shape',
] as const;

export const DE_FACTO_OBSERVATION_MAX_BATCH = 50;
export const DE_FACTO_OBSERVATION_MAX_TERM_LENGTH = 200;
export const DE_FACTO_OBSERVATION_MAX_PRINCIPAL_REFS = 11;
export const DE_FACTO_OBSERVATION_MAX_ONTOLOGY_VERSIONS = 16;
export const DE_FACTO_OBSERVATION_MAX_LEDGER_ENTRIES = 256;
export const DE_FACTO_OBSERVATION_MAX_DAILY_PRINCIPALS = 1_000;
export const DE_FACTO_OBSERVATION_LEDGER_TTL_DAYS = 7;
export const DE_FACTO_OBSERVATION_SCHEMA = 'defacto-observation-state/v1';
export const DE_FACTO_OBSERVATION_TERM_SCHEMA = 'defacto-observation-term/v1';

export type DeFactoObservationLimits = {
  retention_days: number;
  max_terms: number;
  principal_daily_limit: number;
};

export const DEFAULT_DE_FACTO_OBSERVATION_LIMITS: DeFactoObservationLimits = {
  retention_days: 90,
  max_terms: 2_000,
  principal_daily_limit: 1_000,
};

const DAY_MS = 24 * 60 * 60 * 1000;
const REQUEST_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;
const ACTOR_REF_PATTERN = /^[0-9a-f]{64}$/;
const CONTROL_CHARS_PATTERN = /[\u0000-\u001f\u007f-\u009f]/;
const OBSERVATION_TERM_PATTERN = /^[A-Za-z0-9][A-Za-z0-9 _-]*$/;
const OBSERVATION_KEYS = new Set([
  'term',
  'source',
  'ontology_version',
  'ontology_kind',
  'observed_at',
]);

export type NormalizedDeFactoObservation = {
  term: string;
  raw_term: string;
  source: RegistryDeFactoObservationSource;
  ontology_version?: string;
  ontology_kind?: 'skill_area' | 'registry_shape';
  observed_at_ms: number;
  observed_at: string;
  /** Submitted timestamp (trimmed) or null when omitted; input to the replay digest. */
  observed_at_input: string | null;
};

export type NormalizedDeFactoObservationBatch = {
  request_id?: string;
  observations: NormalizedDeFactoObservation[];
  digest: string;
};

export type DeFactoObservationBucket = {
  count: number;
  sources: RegistryDeFactoSourceCounts;
  first_observed_at: string;
  last_observed_at: string;
  principal_refs: string[];
  principal_overflow: boolean;
  ontology_versions: Record<string, number>;
  ontology_versions_overflow: number;
};

export type DeFactoObservationBuckets = Record<string, DeFactoObservationBucket>;

export type DeFactoObservationLedgerEntry = {
  key: string;
  digest: string;
  accepted: number;
  dropped: number;
  dropped_term_limit: number;
  dropped_principal_daily_limit: number;
  terms_recorded: number;
  received_at: string;
  created_at: string;
};

export type DeFactoObservationState = {
  schema: typeof DE_FACTO_OBSERVATION_SCHEMA;
  total_batches: number;
  total_accepted: number;
  total_dropped: number;
  /** Conservative count of tracked observation term nodes for the deployment cap. */
  tracked_terms: number;
  daily_date: string;
  daily_principal_counts: Record<string, number>;
  request_ledger: DeFactoObservationLedgerEntry[];
  updated_at: string;
};

export function emptyDeFactoSourceCounts(): RegistryDeFactoSourceCounts {
  return { mcp_search: 0, api_search: 0, mcp_load: 0, custom: 0 };
}

export function deFactoObservationDay(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

function utcDayStartMs(ms: number): number {
  const date = new Date(ms);
  return Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate());
}

export function deFactoObservationRetentionMinDayMs(nowMs: number, retentionDays: number): number {
  const days = Math.max(1, Math.trunc(retentionDays));
  return utcDayStartMs(nowMs) - (days - 1) * DAY_MS;
}

function invalidObservation(message: string): never {
  throw new RegistryCoreError('DEFACTO_OBSERVATION_INVALID', message);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function readLimit(value: unknown, fallback: number, min: number, max: number): number {
  return typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max
    ? value
    : fallback;
}

export function resolveDeFactoObservationLimits(
  input?: Partial<DeFactoObservationLimits>,
): DeFactoObservationLimits {
  return {
    retention_days: readLimit(input?.retention_days, DEFAULT_DE_FACTO_OBSERVATION_LIMITS.retention_days, 1, 365),
    max_terms: readLimit(input?.max_terms, DEFAULT_DE_FACTO_OBSERVATION_LIMITS.max_terms, 1, 10_000),
    principal_daily_limit: readLimit(
      input?.principal_daily_limit,
      DEFAULT_DE_FACTO_OBSERVATION_LIMITS.principal_daily_limit,
      1,
      100_000,
    ),
  };
}

export function normalizeDeFactoObservationTerm(raw: unknown): string {
  if (typeof raw !== 'string') invalidObservation('Observation term must be a string.');
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > DE_FACTO_OBSERVATION_MAX_TERM_LENGTH) {
    invalidObservation(`Observation term must be 1-${DE_FACTO_OBSERVATION_MAX_TERM_LENGTH} characters.`);
  }
  if (CONTROL_CHARS_PATTERN.test(trimmed) || !OBSERVATION_TERM_PATTERN.test(trimmed)) {
    invalidObservation('Observation term contains unsupported characters.');
  }
  const normalized = normalizeClaimTerm(trimmed);
  if (normalized.length === 0 || normalized.length > DE_FACTO_OBSERVATION_MAX_TERM_LENGTH) {
    invalidObservation('Observation term is empty after normalization.');
  }
  return normalized;
}

function normalizeOntologyVersion(raw: unknown): string | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'string') invalidObservation('ontology_version must be a string.');
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 200 || CONTROL_CHARS_PATTERN.test(trimmed)) {
    invalidObservation('ontology_version must be 1-200 printable characters.');
  }
  return trimmed;
}

export function normalizeDeFactoObservationBatch(
  input: {
    actor_type: string;
    actor_ref: string;
    request_id?: string;
    observations: RegistryDeFactoObservationInput[];
  },
  nowMs: number,
  limitsInput?: Partial<DeFactoObservationLimits>,
): NormalizedDeFactoObservationBatch {
  const limits = resolveDeFactoObservationLimits(limitsInput);
  if (!isPlainObject(input)) invalidObservation('Observation batch must be an object.');
  if (
    typeof input.actor_type !== 'string' ||
    input.actor_type.trim().length === 0 ||
    input.actor_type.length > 100 ||
    CONTROL_CHARS_PATTERN.test(input.actor_type)
  ) {
    invalidObservation('actor_type must be a non-empty bounded string.');
  }
  if (typeof input.actor_ref !== 'string' || !ACTOR_REF_PATTERN.test(input.actor_ref)) {
    invalidObservation('actor_ref must be a pseudonymous SHA-256 reference.');
  }
  let requestId: string | undefined;
  if (input.request_id !== undefined) {
    if (typeof input.request_id !== 'string' || !REQUEST_ID_PATTERN.test(input.request_id)) {
      invalidObservation(
        'request_id must be 1-128 characters: letters, digits, dot, underscore, colon, or dash (starting alphanumeric).',
      );
    }
    requestId = input.request_id;
  }
  if (!Array.isArray(input.observations)) {
    invalidObservation('observations must be an array.');
  }
  if (input.observations.length < 1 || input.observations.length > DE_FACTO_OBSERVATION_MAX_BATCH) {
    invalidObservation(`observations must contain 1-${DE_FACTO_OBSERVATION_MAX_BATCH} entries.`);
  }

  const minDayStart = deFactoObservationRetentionMinDayMs(nowMs, limits.retention_days);
  const maxAllowedFutureMs = nowMs + 5 * 60 * 1000;
  const observations: NormalizedDeFactoObservation[] = [];
  for (const [index, entry] of input.observations.entries()) {
    if (!isPlainObject(entry)) {
      invalidObservation(`observations[${index}] must be an object.`);
    }
    for (const key of Object.keys(entry)) {
      if (!OBSERVATION_KEYS.has(key)) {
        invalidObservation(`observations[${index}] contains unsupported field: ${key}`);
      }
    }
    const rawTerm = entry['term'];
    const term = normalizeDeFactoObservationTerm(rawTerm);
    const source = entry['source'];
    if (
      typeof source !== 'string' ||
      !(DE_FACTO_OBSERVATION_SOURCES as readonly string[]).includes(source)
    ) {
      invalidObservation(`observations[${index}].source is not supported.`);
    }
    const ontologyVersion = normalizeOntologyVersion(entry['ontology_version']);
    let ontologyKind: 'skill_area' | 'registry_shape' | undefined;
    if (entry['ontology_kind'] !== undefined) {
      if (
        entry['ontology_kind'] !== 'skill_area' &&
        entry['ontology_kind'] !== 'registry_shape'
      ) {
        invalidObservation(`observations[${index}].ontology_kind is not supported.`);
      }
      ontologyKind = entry['ontology_kind'];
    }
    let observedMs = nowMs;
    let observedAtInput: string | null = null;
    if (entry['observed_at'] !== undefined) {
      if (typeof entry['observed_at'] !== 'string') {
        invalidObservation(`observations[${index}].observed_at must be a string.`);
      }
      const trimmed = entry['observed_at'].trim();
      if (trimmed.length === 0 || trimmed.length > 100 || CONTROL_CHARS_PATTERN.test(trimmed)) {
        invalidObservation(`observations[${index}].observed_at must be 1-100 printable characters.`);
      }
      const parsed = Date.parse(trimmed);
      if (!Number.isFinite(parsed)) {
        invalidObservation(`observations[${index}].observed_at must be a valid timestamp.`);
      }
      if (parsed > maxAllowedFutureMs) {
        invalidObservation(`observations[${index}].observed_at may not be more than five minutes in the future.`);
      }
      observedMs = parsed;
      observedAtInput = trimmed;
    }
    // Clamp both ends into the server-owned retention window so client clocks
    // cannot create future buckets or resurrect expired history.
    observedMs = Math.max(minDayStart, Math.min(nowMs, observedMs));
    observations.push({
      term,
      raw_term: (rawTerm as string).trim(),
      source: source as RegistryDeFactoObservationSource,
      ...(ontologyVersion ? { ontology_version: ontologyVersion } : {}),
      ...(ontologyKind ? { ontology_kind: ontologyKind } : {}),
      observed_at_ms: observedMs,
      observed_at: new Date(observedMs).toISOString(),
      observed_at_input: observedAtInput,
    });
  }

  // Replay digest is order-insensitive and never includes server-generated
  // timestamps, so identical retries with the same request_id are idempotent.
  const digestPayload = observations
    .map((entry) =>
      canonicalJsonString({
        term: entry.term,
        source: entry.source,
        ontology_version: entry.ontology_version ?? null,
        ontology_kind: entry.ontology_kind ?? null,
        observed_at: entry.observed_at_input,
      }),
    )
    .sort();
  const digest = createHash('sha256').update(digestPayload.join('\n'), 'utf8').digest('hex');

  return {
    ...(requestId ? { request_id: requestId } : {}),
    observations,
    digest,
  };
}

export function deFactoObservationRequestKey(actorRef: string, requestId: string): string {
  return createHash('sha256')
    .update(`defacto-observation:${actorRef}:${requestId}`, 'utf8')
    .digest('hex');
}

function nonNegativeInt(value: unknown): number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 ? value : 0;
}

function sanitizeSourceCounts(raw: unknown): RegistryDeFactoSourceCounts {
  const counts = emptyDeFactoSourceCounts();
  if (!isPlainObject(raw)) return counts;
  for (const source of DE_FACTO_OBSERVATION_SOURCES) {
    counts[source] = nonNegativeInt(raw[source]);
  }
  return counts;
}

function sanitizeBucket(raw: unknown): DeFactoObservationBucket | null {
  if (!isPlainObject(raw)) return null;
  const count = nonNegativeInt(raw['count']);
  const first = typeof raw['first_observed_at'] === 'string' ? raw['first_observed_at'] : '';
  const last = typeof raw['last_observed_at'] === 'string' ? raw['last_observed_at'] : '';
  if (count === 0 || !first || !last) return null;
  const principalRefs = Array.isArray(raw['principal_refs'])
    ? raw['principal_refs']
        .filter((value): value is string => typeof value === 'string' && ACTOR_REF_PATTERN.test(value))
        .slice(0, DE_FACTO_OBSERVATION_MAX_PRINCIPAL_REFS)
    : [];
  const ontologyVersions: Record<string, number> = {};
  if (isPlainObject(raw['ontology_versions'])) {
    for (const [version, value] of Object.entries(raw['ontology_versions'])) {
      if (Object.keys(ontologyVersions).length >= DE_FACTO_OBSERVATION_MAX_ONTOLOGY_VERSIONS) break;
      if (version.length === 0 || version.length > 200) continue;
      const versionCount = nonNegativeInt(value);
      if (versionCount > 0) ontologyVersions[version] = versionCount;
    }
  }
  return {
    count,
    sources: sanitizeSourceCounts(raw['sources']),
    first_observed_at: first,
    last_observed_at: last,
    principal_refs: [...new Set(principalRefs)],
    principal_overflow: raw['principal_overflow'] === true,
    ontology_versions: ontologyVersions,
    ontology_versions_overflow: nonNegativeInt(raw['ontology_versions_overflow']),
  };
}

export function parseDeFactoObservationBuckets(raw: unknown): DeFactoObservationBuckets {
  if (!isPlainObject(raw)) return {};
  const buckets: DeFactoObservationBuckets = {};
  for (const key of Object.keys(raw).sort()) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(key)) continue;
    const bucket = sanitizeBucket(raw[key]);
    if (bucket) buckets[key] = bucket;
  }
  return buckets;
}

export function mergeDeFactoObservationBuckets(input: {
  existing: unknown;
  observations: NormalizedDeFactoObservation[];
  actorRef: string;
  nowMs: number;
  retentionDays: number;
}): DeFactoObservationBuckets {
  const existing = parseDeFactoObservationBuckets(input.existing);
  const minDay = deFactoObservationDay(
    deFactoObservationRetentionMinDayMs(input.nowMs, input.retentionDays),
  );
  const maxDay = deFactoObservationDay(input.nowMs);
  const buckets: DeFactoObservationBuckets = {};
  for (const key of Object.keys(existing).sort()) {
    if (key < minDay || key > maxDay) continue;
    buckets[key] = existing[key] as DeFactoObservationBucket;
  }
  for (const observation of input.observations) {
    const day = deFactoObservationDay(observation.observed_at_ms);
    const bucket = buckets[day] ?? {
      count: 0,
      sources: emptyDeFactoSourceCounts(),
      first_observed_at: observation.observed_at,
      last_observed_at: observation.observed_at,
      principal_refs: [],
      principal_overflow: false,
      ontology_versions: {},
      ontology_versions_overflow: 0,
    };
    bucket.count += 1;
    bucket.sources[observation.source] += 1;
    if (observation.observed_at < bucket.first_observed_at) {
      bucket.first_observed_at = observation.observed_at;
    }
    if (observation.observed_at > bucket.last_observed_at) {
      bucket.last_observed_at = observation.observed_at;
    }
    if (!bucket.principal_refs.includes(input.actorRef)) {
      if (bucket.principal_refs.length < DE_FACTO_OBSERVATION_MAX_PRINCIPAL_REFS) {
        bucket.principal_refs.push(input.actorRef);
      } else {
        bucket.principal_overflow = true;
      }
    }
    if (observation.ontology_version) {
      const version = observation.ontology_version;
      if (Object.prototype.hasOwnProperty.call(bucket.ontology_versions, version)) {
        bucket.ontology_versions[version] = (bucket.ontology_versions[version] ?? 0) + 1;
      } else if (
        Object.keys(bucket.ontology_versions).length < DE_FACTO_OBSERVATION_MAX_ONTOLOGY_VERSIONS
      ) {
        bucket.ontology_versions[version] = 1;
      } else {
        bucket.ontology_versions_overflow += 1;
      }
    }
    buckets[day] = bucket;
  }
  // Keep deterministic insertion order for canonical graph storage.
  const ordered: DeFactoObservationBuckets = {};
  for (const key of Object.keys(buckets).sort()) {
    ordered[key] = buckets[key] as DeFactoObservationBucket;
  }
  return ordered;
}

export function totalObservedFromBuckets(raw: unknown): number {
  const buckets = parseDeFactoObservationBuckets(raw);
  return Object.values(buckets).reduce((sum, bucket) => sum + bucket.count, 0);
}

export function emptyDeFactoObservationState(nowIsoValue: string): DeFactoObservationState {
  return {
    schema: DE_FACTO_OBSERVATION_SCHEMA,
    total_batches: 0,
    total_accepted: 0,
    total_dropped: 0,
    tracked_terms: 0,
    daily_date: nowIsoValue.slice(0, 10),
    daily_principal_counts: {},
    request_ledger: [],
    updated_at: nowIsoValue,
  };
}

export function parseDeFactoObservationState(
  raw: unknown,
  nowIsoValue: string,
): DeFactoObservationState {
  if (!isPlainObject(raw) || raw['schema'] !== DE_FACTO_OBSERVATION_SCHEMA) {
    return emptyDeFactoObservationState(nowIsoValue);
  }
  const dailyCounts: Record<string, number> = {};
  if (isPlainObject(raw['daily_principal_counts'])) {
    for (const [actorRef, value] of Object.entries(raw['daily_principal_counts'])) {
      if (Object.keys(dailyCounts).length >= DE_FACTO_OBSERVATION_MAX_DAILY_PRINCIPALS) break;
      if (!ACTOR_REF_PATTERN.test(actorRef)) continue;
      const count = nonNegativeInt(value);
      if (count > 0) dailyCounts[actorRef] = count;
    }
  }
  const ledger: DeFactoObservationLedgerEntry[] = [];
  if (Array.isArray(raw['request_ledger'])) {
    for (const entry of raw['request_ledger']) {
      if (!isPlainObject(entry)) continue;
      const key = entry['key'];
      const digest = entry['digest'];
      const receivedAt = entry['received_at'];
      const createdAt = entry['created_at'];
      if (
        typeof key !== 'string' ||
        !ACTOR_REF_PATTERN.test(key) ||
        typeof digest !== 'string' ||
        !ACTOR_REF_PATTERN.test(digest) ||
        typeof receivedAt !== 'string' ||
        typeof createdAt !== 'string'
      ) {
        continue;
      }
      ledger.push({
        key,
        digest,
        accepted: nonNegativeInt(entry['accepted']),
        dropped: nonNegativeInt(entry['dropped']),
        dropped_term_limit: nonNegativeInt(entry['dropped_term_limit']),
        dropped_principal_daily_limit: nonNegativeInt(entry['dropped_principal_daily_limit']),
        terms_recorded: nonNegativeInt(entry['terms_recorded']),
        received_at: receivedAt,
        created_at: createdAt,
      });
    }
  }
  return {
    schema: DE_FACTO_OBSERVATION_SCHEMA,
    total_batches: nonNegativeInt(raw['total_batches']),
    total_accepted: nonNegativeInt(raw['total_accepted']),
    total_dropped: nonNegativeInt(raw['total_dropped']),
    tracked_terms: nonNegativeInt(raw['tracked_terms']),
    daily_date: typeof raw['daily_date'] === 'string' ? raw['daily_date'] : nowIsoValue.slice(0, 10),
    daily_principal_counts: dailyCounts,
    request_ledger: ledger.slice(-DE_FACTO_OBSERVATION_MAX_LEDGER_ENTRIES),
    updated_at: typeof raw['updated_at'] === 'string' ? raw['updated_at'] : nowIsoValue,
  };
}

export function pruneDeFactoObservationState(
  state: DeFactoObservationState,
  nowMs: number,
  today: string,
): DeFactoObservationState {
  const cutoff = nowMs - DE_FACTO_OBSERVATION_LEDGER_TTL_DAYS * DAY_MS;
  const ledger = state.request_ledger
    .filter((entry) => {
      const created = Date.parse(entry.created_at);
      return Number.isFinite(created) && created >= cutoff;
    })
    .slice(-DE_FACTO_OBSERVATION_MAX_LEDGER_ENTRIES);
  return {
    ...state,
    daily_date: today,
    daily_principal_counts:
      state.daily_date === today ? state.daily_principal_counts : {},
    request_ledger: ledger,
  };
}

export function deFactoPrincipalBucket(
  refs: Set<string>,
  overflow: boolean,
): RegistryDeFactoPrincipalBucket {
  if (overflow || refs.size >= 11) return '11+';
  if (refs.size === 0) return '0';
  if (refs.size === 1) return '1';
  if (refs.size === 2) return '2';
  if (refs.size <= 5) return '3-5';
  return '6-10';
}

export type DeFactoRuntimeBucketAggregate = {
  count: number;
  sources: RegistryDeFactoSourceCounts;
  first_observed_at: string | null;
  last_observed_at: string | null;
  principal_refs: Set<string>;
  principal_overflow: boolean;
  ontology_versions: Record<string, number>;
  ontology_versions_overflow: number;
};

export function aggregateDeFactoObservationBuckets(
  rawBuckets: unknown,
  window: { minDay: string; maxDay: string; ontologyVersion?: string },
): DeFactoRuntimeBucketAggregate {
  const buckets = parseDeFactoObservationBuckets(rawBuckets);
  const aggregate: DeFactoRuntimeBucketAggregate = {
    count: 0,
    sources: emptyDeFactoSourceCounts(),
    first_observed_at: null,
    last_observed_at: null,
    principal_refs: new Set<string>(),
    principal_overflow: false,
    ontology_versions: {},
    ontology_versions_overflow: 0,
  };
  for (const day of Object.keys(buckets).sort()) {
    if (day < window.minDay || day > window.maxDay) continue;
    const bucket = buckets[day] as DeFactoObservationBucket;
    const versionCount = window.ontologyVersion
      ? bucket.ontology_versions[window.ontologyVersion] ?? 0
      : undefined;
    if (window.ontologyVersion && versionCount === 0) continue;
    aggregate.count += versionCount ?? bucket.count;
    for (const source of DE_FACTO_OBSERVATION_SOURCES) {
      aggregate.sources[source] += bucket.sources[source];
    }
    if (aggregate.first_observed_at === null || bucket.first_observed_at < aggregate.first_observed_at) {
      aggregate.first_observed_at = bucket.first_observed_at;
    }
    if (aggregate.last_observed_at === null || bucket.last_observed_at > aggregate.last_observed_at) {
      aggregate.last_observed_at = bucket.last_observed_at;
    }
    for (const ref of bucket.principal_refs) aggregate.principal_refs.add(ref);
    if (bucket.principal_overflow) aggregate.principal_overflow = true;
    for (const [version, count] of Object.entries(bucket.ontology_versions)) {
      aggregate.ontology_versions[version] = (aggregate.ontology_versions[version] ?? 0) + count;
    }
    aggregate.ontology_versions_overflow += bucket.ontology_versions_overflow;
  }
  return aggregate;
}

export function parseDeFactoAnalysisFilters(
  input: {
    origin?: string;
    since?: string;
    until?: string;
    window_days?: number;
  } | undefined,
  nowMs: number,
  limitsInput?: Partial<DeFactoObservationLimits>,
): {
  origin: RegistryDeFactoObservationOrigin;
  since: string | null;
  until: string | null;
  window_days: number | null;
  minDay: string;
  maxDay: string;
} {
  const limits = resolveDeFactoObservationLimits(limitsInput);
  const origin = input?.origin ?? 'all';
  if (origin !== 'all' && origin !== 'draft_validation' && origin !== 'runtime_observation') {
    throw new RegistryCoreError('DEFACTO_ANALYSIS_INVALID', 'origin must be all, draft_validation, or runtime_observation.');
  }
  let sinceMs: number | null = null;
  let untilMs: number | null = null;
  if (input?.since !== undefined) {
    if (typeof input.since !== 'string' || input.since.trim().length === 0 || input.since.length > 100) {
      throw new RegistryCoreError('DEFACTO_ANALYSIS_INVALID', 'since must be 1-100 characters.');
    }
    const parsed = Date.parse(input.since);
    if (!Number.isFinite(parsed)) {
      throw new RegistryCoreError('DEFACTO_ANALYSIS_INVALID', 'since must be a valid timestamp.');
    }
    sinceMs = parsed;
  }
  if (input?.until !== undefined) {
    if (typeof input.until !== 'string' || input.until.trim().length === 0 || input.until.length > 100) {
      throw new RegistryCoreError('DEFACTO_ANALYSIS_INVALID', 'until must be 1-100 characters.');
    }
    const parsed = Date.parse(input.until);
    if (!Number.isFinite(parsed)) {
      throw new RegistryCoreError('DEFACTO_ANALYSIS_INVALID', 'until must be a valid timestamp.');
    }
    untilMs = parsed;
  }
  if (sinceMs !== null && untilMs !== null && sinceMs > untilMs) {
    throw new RegistryCoreError('DEFACTO_ANALYSIS_INVALID', 'since must not be later than until.');
  }
  let windowDays: number | null = null;
  if (input?.window_days !== undefined) {
    if (
      typeof input.window_days !== 'number' ||
      !Number.isInteger(input.window_days) ||
      input.window_days < 1 ||
      input.window_days > 365
    ) {
      throw new RegistryCoreError('DEFACTO_ANALYSIS_INVALID', 'window_days must be an integer between 1 and 365.');
    }
    windowDays = input.window_days;
  }
  const maxDay = deFactoObservationDay(untilMs ?? nowMs);
  const minDayMs =
    sinceMs ??
    (windowDays !== null
      ? utcDayStartMs(nowMs) - (windowDays - 1) * DAY_MS
      : deFactoObservationRetentionMinDayMs(nowMs, limits.retention_days));
  const minDay = deFactoObservationDay(minDayMs);
  return {
    origin,
    since: input?.since ?? null,
    until: input?.until ?? null,
    window_days: windowDays,
    minDay: minDay > maxDay ? maxDay : minDay,
    maxDay,
  };
}

export function makeDeFactoObservationReceipt(input: {
  accepted: number;
  dropped: number;
  dropped_term_limit: number;
  dropped_principal_daily_limit: number;
  terms_recorded: number;
  received_at: string;
  request_id?: string;
  created: boolean;
}): RegistryDeFactoObservationReceipt {
  return {
    accepted: input.accepted,
    dropped: input.dropped,
    terms_recorded: input.terms_recorded,
    dropped_reasons: {
      term_limit: input.dropped_term_limit,
      principal_daily_limit: input.dropped_principal_daily_limit,
    },
    received_at: input.received_at,
    ...(input.request_id ? { request_id: input.request_id } : {}),
    created: input.created,
    advisory: true,
    affects_ontology: false,
  };
}
