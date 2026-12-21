import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';
import {
  readOptionalIntegerArg,
  readOptionalStringArg,
  type TrustRootCliArgs,
} from './trust-root-args.js';

export type TrustRootKeysAction = 'keys' | 'key';

export type TrustRootKeysCliArgs = TrustRootCliArgs;

export type RunTrustRootKeysOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

export const TRUST_ROOT_KEYS_USAGE = {
  keys: 'registry-operator trust-root keys [--limit 1..500] [--offset >=0]',
  key: 'registry-operator trust-root key --key-ref <ref>',
} as const;

export async function runTrustRootKeysCommand(
  env: Env,
  action: TrustRootKeysAction,
  args: TrustRootKeysCliArgs,
  options: RunTrustRootKeysOptions = {},
): Promise<Record<string, unknown>> {
  let performRequest: (api: HttpRegistryOperatorApiClient) => Promise<Record<string, unknown>>;
  if (action === 'keys') {
    const usage = TRUST_ROOT_KEYS_USAGE.keys;
    const limit = readOptionalIntegerArg(args, 'limit', usage, { min: 1, max: 500 });
    const offset = readOptionalIntegerArg(args, 'offset', usage, { min: 0 });
    performRequest = async (api) =>
      await api.listPublicKeys({
        ...(limit !== undefined ? { limit } : {}),
        ...(offset !== undefined ? { offset } : {}),
      });
  } else {
    const usage = TRUST_ROOT_KEYS_USAGE.key;
    const keyRef = readOptionalStringArg(args, 'key-ref', usage, 500);
    if (keyRef === undefined) {
      throw new Error(`Usage: ${usage} (missing required --key-ref)`);
    }
    performRequest = async (api) => await api.getPublicKey(keyRef);
  }

  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });
  const result = await performRequest(api);

  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
