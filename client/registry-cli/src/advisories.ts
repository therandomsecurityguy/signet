import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type AdvisoriesAction = 'list' | 'get';

export type AdvisoriesCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunAdvisoriesOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

export const ADVISORIES_USAGE = {
  list: 'registry-operator advisories list [--limit <n>] [--offset >=0]',
  get: 'registry-operator advisories get --advisory-id <id>',
} as const;

function readOptionalStringArg(
  args: AdvisoriesCliArgs,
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
  args: AdvisoriesCliArgs,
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

export async function runAdvisoriesCommand(
  env: Env,
  action: AdvisoriesAction,
  args: AdvisoriesCliArgs,
  options: RunAdvisoriesOptions = {},
): Promise<Record<string, unknown>> {
  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });

  let result: Record<string, unknown>;
  if (action === 'list') {
    const usage = ADVISORIES_USAGE.list;
    const limit = readOptionalIntegerArg(args, 'limit', usage, { min: 1 });
    const offset = readOptionalIntegerArg(args, 'offset', usage, { min: 0 });
    result = await api.listAdvisories({
      ...(limit !== undefined ? { limit } : {}),
      ...(offset !== undefined ? { offset } : {}),
    });
  } else {
    const usage = ADVISORIES_USAGE.get;
    const advisoryId = readOptionalStringArg(args, 'advisory-id', usage, 200);
    if (advisoryId === undefined) {
      throw new Error(`Usage: ${usage} (missing required --advisory-id)`);
    }
    result = await api.getAdvisory(advisoryId);
  }

  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
