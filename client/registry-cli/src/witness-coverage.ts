import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type WitnessCoverageCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunWitnessCoverageOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

export const WITNESS_COVERAGE_USAGE =
  'registry-operator transparency coverage [--include-scoring]';

function readIncludeScoring(args: WitnessCoverageCliArgs): boolean | undefined {
  if (Object.keys(args).some((key) => key.startsWith('include-scoring='))) {
    throw new Error(
      `Usage: ${WITNESS_COVERAGE_USAGE} (--include-scoring is a boolean flag and takes no value)`,
    );
  }
  const raw = args['include-scoring'];
  if (raw === undefined) return undefined;
  if (raw === true) return true;
  throw new Error(
    `Usage: ${WITNESS_COVERAGE_USAGE} (--include-scoring is a boolean flag and takes no value)`,
  );
}

export async function runWitnessCoverageCommand(
  env: Env,
  args: WitnessCoverageCliArgs,
  options: RunWitnessCoverageOptions = {},
): Promise<Record<string, unknown>> {
  const includeScoring = readIncludeScoring(args);

  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });

  const result = await api.getWitnessCoverage(
    includeScoring !== undefined ? { includeScoring } : undefined,
  );

  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
