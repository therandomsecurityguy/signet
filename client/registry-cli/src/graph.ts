import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type GraphAction = 'subgraph';

export type GraphCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunGraphOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

export const GRAPH_USAGE = {
  subgraph: 'registry-operator graph subgraph --root-urn <urn> [--depth 1..5]',
} as const;

function readOptionalStringArg(
  args: GraphCliArgs,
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
  args: GraphCliArgs,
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

export async function runGraphCommand(
  env: Env,
  action: GraphAction,
  args: GraphCliArgs,
  options: RunGraphOptions = {},
): Promise<Record<string, unknown>> {
  const usage = GRAPH_USAGE[action];
  const rootUrn = readOptionalStringArg(args, 'root-urn', usage);
  if (rootUrn === undefined) {
    throw new Error(`Usage: ${usage} (missing required --root-urn)`);
  }
  const depth = readOptionalIntegerArg(args, 'depth', usage, { min: 1, max: 5 });

  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });
  const result = await api.getGraphSubgraph(rootUrn, depth);

  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
