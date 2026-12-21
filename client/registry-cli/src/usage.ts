import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type UsageSignalsAction = 'get';
export type UsageFeedbackAction = 'get';

export type UsageCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunUsageOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

const WINDOWS = [30, 90] as const;

export const USAGE_SIGNALS_USAGE = {
  get: 'registry-operator usage-signals get (--publication-urn <urn> | --artifact-sha256 <hex>)',
} as const;

export const USAGE_FEEDBACK_USAGE = {
  get: 'registry-operator usage-feedback get --publication-urn <urn> [--window-days 30|90]',
} as const;

function readOptionalStringArg(
  args: UsageCliArgs,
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

export async function runUsageSignalsCommand(
  env: Env,
  action: UsageSignalsAction,
  args: UsageCliArgs,
  options: RunUsageOptions = {},
): Promise<Record<string, unknown>> {
  void action;
  const usage = USAGE_SIGNALS_USAGE.get;
  const publicationUrn = readOptionalStringArg(args, 'publication-urn', usage, 500);
  const artifactSha256 = readOptionalStringArg(args, 'artifact-sha256', usage, 64);
  if (
    (publicationUrn ? 1 : 0) + (artifactSha256 ? 1 : 0) !== 1
  ) {
    throw new Error(
      `Usage: ${usage} (provide exactly one of --publication-urn or --artifact-sha256)`,
    );
  }
  if (artifactSha256 !== undefined && !/^[0-9a-fA-F]{64}$/.test(artifactSha256)) {
    throw new Error(`Usage: ${usage} (--artifact-sha256 must be 64 hex characters)`);
  }

  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });
  const result = await api.getUsageSignal({
    ...(publicationUrn !== undefined ? { publicationUrn } : {}),
    ...(artifactSha256 !== undefined ? { artifactSha256 } : {}),
  });
  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}

export async function runUsageFeedbackCommand(
  env: Env,
  action: UsageFeedbackAction,
  args: UsageCliArgs,
  options: RunUsageOptions = {},
): Promise<Record<string, unknown>> {
  void action;
  const usage = USAGE_FEEDBACK_USAGE.get;
  const publicationUrn = readOptionalStringArg(args, 'publication-urn', usage, 500);
  if (publicationUrn === undefined) {
    throw new Error(`Usage: ${usage} (missing required --publication-urn)`);
  }
  const rawWindow = readOptionalStringArg(args, 'window-days', usage);
  let windowDays: 30 | 90 | undefined;
  if (rawWindow !== undefined) {
    const parsed = Number(rawWindow);
    if (
      !/^\d+$/.test(rawWindow) ||
      !(WINDOWS as readonly number[]).includes(parsed)
    ) {
      throw new Error(`Usage: ${usage} (--window-days must be 30 or 90)`);
    }
    windowDays = parsed as 30 | 90;
  }

  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });
  const result = await api.getUsageFeedback({
    publicationUrn,
    ...(windowDays !== undefined ? { windowDays } : {}),
  });
  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
