import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type PackagesAction = 'list' | 'get';

export type PackagesCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunPackagesOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

export const POLICY_PACKAGES_USAGE = {
  list: 'registry-operator policy-packages list',
  get: 'registry-operator policy-packages get --policy-version <version>',
} as const;

export const ONTOLOGY_PACKAGES_USAGE = {
  list: 'registry-operator ontology-packages list',
  get: 'registry-operator ontology-packages get --ontology-version <version>',
} as const;

function requireVersionArg(args: PackagesCliArgs, key: string, usage: string): string {
  const raw = args[key];
  if (raw === undefined) {
    throw new Error(`Usage: ${usage} (missing required --${key})`);
  }
  if (typeof raw !== 'string' || raw.length === 0) {
    throw new Error(`Usage: ${usage} (--${key} requires a non-empty value)`);
  }
  if (raw.length > 200) {
    throw new Error(`Usage: ${usage} (--${key} must be 1-200 characters)`);
  }
  return raw;
}

async function runPackageRead(
  env: Env,
  execute: (api: HttpRegistryOperatorApiClient) => Promise<Record<string, unknown>>,
  options: RunPackagesOptions,
): Promise<Record<string, unknown>> {
  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });
  const result = await execute(api);
  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}

export async function runPolicyPackagesCommand(
  env: Env,
  action: PackagesAction,
  args: PackagesCliArgs,
  options: RunPackagesOptions = {},
): Promise<Record<string, unknown>> {
  if (action === 'list') {
    void args;
    return await runPackageRead(env, (api) => api.listPolicyPackages(), options);
  }
  const version = requireVersionArg(args, 'policy-version', POLICY_PACKAGES_USAGE.get);
  return await runPackageRead(env, (api) => api.getPolicyPackage(version), options);
}

export async function runOntologyPackagesCommand(
  env: Env,
  action: PackagesAction,
  args: PackagesCliArgs,
  options: RunPackagesOptions = {},
): Promise<Record<string, unknown>> {
  if (action === 'list') {
    void args;
    return await runPackageRead(env, (api) => api.listOntologyPackages(), options);
  }
  const version = requireVersionArg(args, 'ontology-version', ONTOLOGY_PACKAGES_USAGE.get);
  return await runPackageRead(env, (api) => api.getOntologyPackage(version), options);
}
