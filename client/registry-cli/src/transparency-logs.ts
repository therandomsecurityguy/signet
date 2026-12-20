import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type TransparencyLogsAction = 'logs' | 'log' | 'log-verification' | 'log-timeline';

export type TransparencyLogsCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunTransparencyLogsOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

export const TRANSPARENCY_LOGS_USAGE = {
  logs: 'registry-operator transparency logs [--limit 1..500] [--offset >=0]',
  log: 'registry-operator transparency log --log-id <id>',
  'log-verification': 'registry-operator transparency log-verification --log-id <id>',
  'log-timeline': 'registry-operator transparency log-timeline --log-id <id>',
} as const;

function readOptionalStringArg(
  args: TransparencyLogsCliArgs,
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

function requireLogId(args: TransparencyLogsCliArgs, usage: string): string {
  const logId = readOptionalStringArg(args, 'log-id', usage);
  if (logId === undefined) {
    throw new Error(`Usage: ${usage} (missing required --log-id)`);
  }
  if (logId.length > 500) {
    throw new Error(`Usage: ${usage} (--log-id must be 1-500 characters)`);
  }
  return logId;
}

function readOptionalIntegerArg(
  args: TransparencyLogsCliArgs,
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

export async function runTransparencyLogsCommand(
  env: Env,
  action: TransparencyLogsAction,
  args: TransparencyLogsCliArgs,
  options: RunTransparencyLogsOptions = {},
): Promise<Record<string, unknown>> {
  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });
  const log = options.log ?? console.log;

  if (action === 'logs') {
    const usage = TRANSPARENCY_LOGS_USAGE.logs;
    const limit = readOptionalIntegerArg(args, 'limit', usage, { min: 1, max: 500 });
    const offset = readOptionalIntegerArg(args, 'offset', usage, { min: 0 });
    const result = await api.listTransparencyLogs({
      ...(limit !== undefined ? { limit } : {}),
      ...(offset !== undefined ? { offset } : {}),
    });
    log(JSON.stringify(result, null, 2));
    return result;
  }

  const usage = TRANSPARENCY_LOGS_USAGE[action];
  const logId = requireLogId(args, usage);
  const result =
    action === 'log'
      ? await api.getTransparencyLog(logId)
      : action === 'log-verification'
        ? await api.getTransparencyLogVerification(logId)
        : await api.getTransparencyLogTimeline(logId);
  log(JSON.stringify(result, null, 2));
  return result;
}
