import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';
import {
  readOptionalIntegerArg,
  type TrustRootCliArgs,
} from './trust-root-args.js';

export type { TrustRootCliArgs } from './trust-root-args.js';

export type RunTrustRootOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

export const TRUST_ROOT_USAGE =
  'registry-operator trust-root posture [--expiring-within-days 1..365]';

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
