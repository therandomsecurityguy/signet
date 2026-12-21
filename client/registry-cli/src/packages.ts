import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type PolicyPackagesAction = 'list' | 'get' | 'simulate';
export type OntologyPackagesAction = 'list' | 'get';

export type PackagesCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunPackagesOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

export const POLICY_PACKAGES_USAGE = {
  list: 'registry-operator policy-packages list',
  get: 'registry-operator policy-packages get --policy-version <version>',
  simulate:
    'registry-operator policy-packages simulate --policy-version <version> --publication-urn <urn> [--publication-urn <urn> ...] --api-token <token>',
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

function requirePublicationUrns(args: PackagesCliArgs, usage: string): string[] {
  const raw = args['publication-urn'];
  if (raw === undefined) {
    throw new Error(`Usage: ${usage} (missing required --publication-urn)`);
  }
  const values = Array.isArray(raw) ? raw : [raw];
  if (values.length === 0) {
    throw new Error(`Usage: ${usage} (missing required --publication-urn)`);
  }
  if (values.length > 25) {
    throw new Error(`Usage: ${usage} (--publication-urn may be provided at most 25 times)`);
  }
  const urns: string[] = [];
  for (const value of values) {
    if (typeof value !== 'string' || value.length === 0) {
      throw new Error(`Usage: ${usage} (--publication-urn requires a non-empty value)`);
    }
    if (value.length > 500) {
      throw new Error(`Usage: ${usage} (--publication-urn must be 1-500 characters)`);
    }
    urns.push(value);
  }
  return urns;
}

function requireApiTokenArg(args: PackagesCliArgs, usage: string): string {
  const raw = args['api-token'];
  if (raw === undefined) {
    throw new Error(`Usage: ${usage} (missing required --api-token)`);
  }
  if (typeof raw !== 'string' || raw.length === 0) {
    throw new Error(`Usage: ${usage} (--api-token requires a non-empty value)`);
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
  action: PolicyPackagesAction,
  args: PackagesCliArgs,
  options: RunPackagesOptions = {},
): Promise<Record<string, unknown>> {
  if (action === 'list') {
    void args;
    return await runPackageRead(env, (api) => api.listPolicyPackages(), options);
  }
  if (action === 'get') {
    const version = requireVersionArg(args, 'policy-version', POLICY_PACKAGES_USAGE.get);
    return await runPackageRead(env, (api) => api.getPolicyPackage(version), options);
  }
  const usage = POLICY_PACKAGES_USAGE.simulate;
  const version = requireVersionArg(args, 'policy-version', usage);
  const publicationUrns = requirePublicationUrns(args, usage);
  const apiToken = requireApiTokenArg(args, usage);
  return await runPackageRead(
    env,
    (api) => api.simulatePolicyPackage(version, publicationUrns, apiToken),
    options,
  );
}

export async function runOntologyPackagesCommand(
  env: Env,
  action: OntologyPackagesAction,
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
