import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type TrustRootCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunTrustRootOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

export const TRUST_ROOT_USAGE =
  'registry-operator trust-root posture [--expiring-within-days 1..365]';

function readOptionalStringArg(
  args: TrustRootCliArgs,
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

function readOptionalIntegerArg(
  args: TrustRootCliArgs,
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

export async function runTrustRootCommand(
  env: Env,
  args: TrustRootCliArgs,
  options: RunTrustRootOptions = {},
): Promise<Record<string, unknown>> {
  const expiringWithinDays = readOptionalIntegerArg(
    args,
    'expiring-within-days',
    TRUST_ROOT_USAGE,
    { min: 1, max: 365 },
  );

  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });

  const result = await api.getTrustRootPosture(
    expiringWithinDays !== undefined ? { expiringWithinDays } : undefined,
  );

  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
