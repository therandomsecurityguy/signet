import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type DeFactoTermsAction = 'list' | 'analysis';

export type DeFactoTermsCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunDeFactoTermsOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

const STATUSES = ['candidate', 'promoted', 'rejected'] as const;
const ORIGINS = ['draft_validation', 'runtime_observation', 'all'] as const;

export const DE_FACTO_TERMS_USAGE = {
  list: 'registry-operator de-facto-terms list [--status candidate|promoted|rejected]',
  analysis:
    'registry-operator de-facto-terms analysis [--ontology-version <version>] [--origin draft_validation|runtime_observation|all] [--since <iso>] [--until <iso>] [--window-days 1..365]',
} as const;

function readOptionalStringArg(
  args: DeFactoTermsCliArgs,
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

export async function runDeFactoTermsCommand(
  env: Env,
  action: DeFactoTermsAction,
  args: DeFactoTermsCliArgs,
  options: RunDeFactoTermsOptions = {},
): Promise<Record<string, unknown>> {
  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });

  let result: Record<string, unknown>;
  if (action === 'list') {
    const usage = DE_FACTO_TERMS_USAGE.list;
    const status = readOptionalStringArg(args, 'status', usage);
    if (
      status !== undefined &&
      !(STATUSES as readonly string[]).includes(status)
    ) {
      throw new Error(
        `Usage: ${usage} (--status must be one of: ${STATUSES.join(', ')})`,
      );
    }
    result = await api.listDeFactoTerms({
      ...(status !== undefined
        ? { status: status as (typeof STATUSES)[number] }
        : {}),
    });
  } else {
    const usage = DE_FACTO_TERMS_USAGE.analysis;
    const ontologyVersion = readOptionalStringArg(
      args,
      'ontology-version',
      usage,
      200,
    );
    const origin = readOptionalStringArg(args, 'origin', usage);
    if (
      origin !== undefined &&
      !(ORIGINS as readonly string[]).includes(origin)
    ) {
      throw new Error(
        `Usage: ${usage} (--origin must be one of: ${ORIGINS.join(', ')})`,
      );
    }
    const since = readOptionalStringArg(args, 'since', usage, 100);
    if (since !== undefined && !Number.isFinite(Date.parse(since))) {
      throw new Error(`Usage: ${usage} (--since must be a valid timestamp)`);
    }
    const until = readOptionalStringArg(args, 'until', usage, 100);
    if (until !== undefined && !Number.isFinite(Date.parse(until))) {
      throw new Error(`Usage: ${usage} (--until must be a valid timestamp)`);
    }
    if (
      since !== undefined &&
      until !== undefined &&
      Date.parse(since) > Date.parse(until)
    ) {
      throw new Error(`Usage: ${usage} (--since must not be later than --until)`);
    }
    let windowDays: number | undefined;
    if (args['window-days'] !== undefined) {
      const raw = args['window-days'];
      if (typeof raw !== 'string' || !/^\d+$/.test(raw)) {
        throw new Error(`Usage: ${usage} (--window-days must be an integer between 1 and 365)`);
      }
      const parsed = Number(raw);
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 365) {
        throw new Error(`Usage: ${usage} (--window-days must be an integer between 1 and 365)`);
      }
      windowDays = parsed;
    }
    result = await api.getDeFactoTermsAnalysis({
      ...(ontologyVersion !== undefined ? { ontologyVersion } : {}),
      ...(origin !== undefined
        ? { origin: origin as (typeof ORIGINS)[number] }
        : {}),
      ...(since !== undefined ? { since } : {}),
      ...(until !== undefined ? { until } : {}),
      ...(windowDays !== undefined ? { windowDays } : {}),
    });
  }

  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
