import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type GovernanceTransparencyCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunGovernanceTransparencyOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

export const GOVERNANCE_TRANSPARENCY_USAGE =
  'registry-operator transparency comparison';

export async function runGovernanceTransparencyCommand(
  env: Env,
  args: GovernanceTransparencyCliArgs = {},
  options: RunGovernanceTransparencyOptions = {},
): Promise<Record<string, unknown>> {
  void args;
  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });

  const result = await api.getGovernanceTransparencyComparison();

  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
