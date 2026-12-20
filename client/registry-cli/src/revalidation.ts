import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type RevalidationAction = 'jobs' | 'job';

export type RevalidationCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunRevalidationOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

export const RECERTIFICATION_USAGE =
  'registry-operator recertification queue [--state due|approaching|all] [--entity-type skill|agent|all] [--limit 1..200] [--offset >=0]';

export const REVALIDATION_USAGE = {
  jobs: 'registry-operator revalidation jobs',
  job: 'registry-operator revalidation job --job-id <id>',
} as const;

const RECERTIFICATION_STATES = ['due', 'approaching', 'all'] as const;
const RECERTIFICATION_ENTITY_TYPES = ['skill', 'agent', 'all'] as const;

function readOptionalStringArg(
  args: RevalidationCliArgs,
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
  args: RevalidationCliArgs,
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
  args: RevalidationCliArgs,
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

function requireJobId(args: RevalidationCliArgs, usage: string): string {
  const jobId = readOptionalStringArg(args, 'job-id', usage);
  if (jobId === undefined) {
    throw new Error(`Usage: ${usage} (missing required --job-id)`);
  }
  if (jobId.length > 200) {
    throw new Error(`Usage: ${usage} (--job-id must be 1-200 characters)`);
  }
  return jobId;
}

export async function runRecertificationCommand(
  env: Env,
  args: RevalidationCliArgs,
  options: RunRevalidationOptions = {},
): Promise<Record<string, unknown>> {
  const usage = RECERTIFICATION_USAGE;
  const state = readOptionalEnumArg(args, 'state', RECERTIFICATION_STATES, usage);
  const entityType = readOptionalEnumArg(
    args,
    'entity-type',
    RECERTIFICATION_ENTITY_TYPES,
    usage,
  );
  const limit = readOptionalIntegerArg(args, 'limit', usage, { min: 1, max: 200 });
  const offset = readOptionalIntegerArg(args, 'offset', usage, { min: 0 });

  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });
  const result = await api.getRecertificationQueue({
    ...(state !== undefined ? { state } : {}),
    ...(entityType !== undefined ? { entityType } : {}),
    ...(limit !== undefined ? { limit } : {}),
    ...(offset !== undefined ? { offset } : {}),
  });
  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}

export async function runRevalidationCommand(
  env: Env,
  action: RevalidationAction,
  args: RevalidationCliArgs,
  options: RunRevalidationOptions = {},
): Promise<Record<string, unknown>> {
  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });

  let result: Record<string, unknown>;
  if (action === 'jobs') {
    void args;
    result = await api.listRevalidationJobs();
  } else {
    const jobId = requireJobId(args, REVALIDATION_USAGE.job);
    result = await api.getRevalidationJob(jobId);
  }

  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
