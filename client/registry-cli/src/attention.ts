import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type AttentionCategory =
  | 'trust_roots'
  | 'recertification'
  | 'ontology'
  | 'reviews'
  | 'advisories'
  | 'transparency';

export type AttentionSeverity = 'critical' | 'warning' | 'info';

export type AttentionCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunAttentionOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

export const ATTENTION_CATEGORIES = [
  'trust_roots',
  'recertification',
  'ontology',
  'reviews',
  'advisories',
  'transparency',
] as const;

export const ATTENTION_SEVERITIES = ['critical', 'warning', 'info'] as const;

export const ATTENTION_USAGE =
  'registry-operator attention [--category trust_roots|recertification|ontology|reviews|advisories|transparency] [--severity critical|warning|info] [--expiring-within-days 1..365]';

function readOptionalStringArg(
  args: AttentionCliArgs,
  key: string,
  usage: string,
): string | undefined {
  const raw = args[key];
  if (raw === undefined) return undefined;
  if (typeof raw !== 'string' || raw.length === 0) {
    throw new Error(`Usage: ${usage} (--${key} requires a non-empty value)`);
  }
  return raw;
}

function readOptionalEnumArg<T extends string>(
  args: AttentionCliArgs,
  key: string,
  allowed: readonly T[],
  usage: string,
): T | undefined {
  const value = readOptionalStringArg(args, key, usage);
  if (value === undefined) return undefined;
  if (!(allowed as readonly string[]).includes(value)) {
    throw new Error(`Usage: ${usage} (--${key} must be one of: ${allowed.join(', ')})`);
  }
  return value as T;
}

function readOptionalIntegerArg(
  args: AttentionCliArgs,
  key: string,
  usage: string,
  range: { min: number; max?: number },
): number | undefined {
  const value = readOptionalStringArg(args, key, usage);
  if (value === undefined) return undefined;
  if (!/^\d+$/.test(value)) {
    throw new Error(`Usage: ${usage} (--${key} must be an integer)`);
  }
  const parsed = Number(value);
  if (
    !Number.isSafeInteger(parsed) ||
    parsed < range.min ||
    (range.max !== undefined && parsed > range.max)
  ) {
    const bounds =
      range.max !== undefined
        ? `between ${range.min} and ${range.max}`
        : `>= ${range.min}`;
    throw new Error(`Usage: ${usage} (--${key} must be ${bounds})`);
  }
  return parsed;
}

export async function runAttentionCommand(
  env: Env,
  args: AttentionCliArgs,
  options: RunAttentionOptions = {},
): Promise<Record<string, unknown>> {
  const category = readOptionalEnumArg(args, 'category', ATTENTION_CATEGORIES, ATTENTION_USAGE);
  const severity = readOptionalEnumArg(args, 'severity', ATTENTION_SEVERITIES, ATTENTION_USAGE);
  const expiringWithinDays = readOptionalIntegerArg(
    args,
    'expiring-within-days',
    ATTENTION_USAGE,
    { min: 1, max: 365 },
  );

  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });

  const result = await api.getAttention({
    ...(category ? { category } : {}),
    ...(severity ? { severity } : {}),
    ...(expiringWithinDays !== undefined ? { expiringWithinDays } : {}),
  });

  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
