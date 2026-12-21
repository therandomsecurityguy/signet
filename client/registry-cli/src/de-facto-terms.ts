import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type DeFactoTermsAction = 'list' | 'analysis';

export type DeFactoTermsCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunDeFactoTermsOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

const STATUSES = ['candidate', 'promoted', 'rejected'] as const;

export const DE_FACTO_TERMS_USAGE = {
  list: 'registry-operator de-facto-terms list [--status candidate|promoted|rejected]',
  analysis:
    'registry-operator de-facto-terms analysis [--ontology-version <version>]',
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
    result = await api.getDeFactoTermsAnalysis({
      ...(ontologyVersion !== undefined ? { ontologyVersion } : {}),
    });
  }

  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
