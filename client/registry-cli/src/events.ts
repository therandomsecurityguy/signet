import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type EventsAction = 'list';

export type EventsCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunEventsOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

export const EVENTS_USAGE = {
  list: 'registry-operator events list [--event-type <type>] [--publication-urn <urn>] [--logical-key <key>] [--since <iso>] [--until <iso>] [--after-position >=0] [--limit 1..200]',
} as const;

function readOptionalStringArg(
  args: EventsCliArgs,
  key: string,
  usage: string,
  maxLength?: number,
): string | undefined {
  const raw = args[key];
  if (raw === undefined) return undefined;
  if (typeof raw !== 'string' || raw.length === 0) {
    throw new Error(`Usage: ${usage} (--${key} requires a non-empty value)`);
  }
  if (maxLength !== undefined && raw.length > maxLength) {
    throw new Error(`Usage: ${usage} (--${key} must be 1-${maxLength} characters)`);
  }
  return raw;
}

function readOptionalIntegerArg(
  args: EventsCliArgs,
  key: string,
  usage: string,
  range: { min: number; max?: number },
): number | undefined {
  const value = readOptionalStringArg(args, key, usage);
  if (value === undefined) return undefined;
  if (!/^-?\d+$/.test(value)) {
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

export async function runEventsCommand(
  env: Env,
  action: EventsAction,
  args: EventsCliArgs,
  options: RunEventsOptions = {},
): Promise<Record<string, unknown>> {
  void action;
  const usage = EVENTS_USAGE.list;
  const eventType = readOptionalStringArg(args, 'event-type', usage, 100);
  const publicationUrn = readOptionalStringArg(args, 'publication-urn', usage, 500);
  const logicalKey = readOptionalStringArg(args, 'logical-key', usage, 500);
  const since = readOptionalStringArg(args, 'since', usage, 100);
  const until = readOptionalStringArg(args, 'until', usage, 100);
  const afterPosition = readOptionalIntegerArg(args, 'after-position', usage, { min: 0 });
  const limit = readOptionalIntegerArg(args, 'limit', usage, { min: 1, max: 200 });

  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });
  const result = await api.listEvents({
    ...(eventType !== undefined ? { eventType } : {}),
    ...(publicationUrn !== undefined ? { publicationUrn } : {}),
    ...(logicalKey !== undefined ? { logicalKey } : {}),
    ...(since !== undefined ? { since } : {}),
    ...(until !== undefined ? { until } : {}),
    ...(afterPosition !== undefined ? { afterPosition } : {}),
    ...(limit !== undefined ? { limit } : {}),
  });

  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
