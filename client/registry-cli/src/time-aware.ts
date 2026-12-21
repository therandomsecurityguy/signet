import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type TimeAwareAction =
  | 'commits-list'
  | 'commits-get'
  | 'refs-list'
  | 'refs-get'
  | 'tags-list'
  | 'tags-get'
  | 'workspaces-list'
  | 'workspaces-get'
  | 'manifests-list'
  | 'retention-roots-list'
  | 'retention-roots-analysis'
  | 'retention-roots-gc-plan'
  | 'gc-jobs-list';

export type TimeAwareCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunTimeAwareOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

const RESOURCE_ACTIONS: Record<string, readonly string[]> = {
  commits: ['list', 'get'],
  refs: ['list', 'get'],
  tags: ['list', 'get'],
  workspaces: ['list', 'get'],
  manifests: ['list'],
  'retention-roots': ['list', 'analysis', 'gc-plan'],
  'gc-jobs': ['list'],
};

export const TIME_AWARE_USAGE: Record<TimeAwareAction, string> = {
  'commits-list':
    'registry-operator time-aware commits list [--valid-at <iso>] [--transaction-as-of <iso>]',
  'commits-get':
    'registry-operator time-aware commits get --commit-id <id> [--valid-at <iso>] [--transaction-as-of <iso>]',
  'refs-list':
    'registry-operator time-aware refs list [--commit-urn <urn>] [--valid-at <iso>] [--transaction-as-of <iso>]',
  'refs-get': 'registry-operator time-aware refs get --ref-name <name>',
  'tags-list':
    'registry-operator time-aware tags list [--commit-urn <urn>] [--valid-at <iso>] [--transaction-as-of <iso>]',
  'tags-get': 'registry-operator time-aware tags get --tag-name <name>',
  'workspaces-list':
    'registry-operator time-aware workspaces list [--base-commit-urn <urn>] [--valid-at <iso>] [--transaction-as-of <iso>]',
  'workspaces-get': 'registry-operator time-aware workspaces get --workspace-id <id>',
  'manifests-list': 'registry-operator time-aware manifests list',
  'retention-roots-list': 'registry-operator time-aware retention-roots list',
  'retention-roots-analysis':
    'registry-operator time-aware retention-roots analysis --root-id <id> [--valid-at <iso>] [--transaction-as-of <iso>]',
  'retention-roots-gc-plan':
    'registry-operator time-aware retention-roots gc-plan --root-id <id> [--valid-at <iso>] [--transaction-as-of <iso>]',
  'gc-jobs-list': 'registry-operator time-aware gc-jobs list',
};

export function resolveTimeAwareAction(
  resource: string,
  action: string,
): TimeAwareAction | null {
  const actions = RESOURCE_ACTIONS[resource];
  if (!actions || !actions.includes(action)) return null;
  return `${resource}-${action}` as TimeAwareAction;
}

function readOptionalStringArg(
  args: TimeAwareCliArgs,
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

function requireStringArg(
  args: TimeAwareCliArgs,
  key: string,
  usage: string,
  maxLength = 500,
): string {
  const value = readOptionalStringArg(args, key, usage, maxLength);
  if (value === undefined) {
    throw new Error(`Usage: ${usage} (missing required --${key})`);
  }
  return value;
}

function readIsoArg(
  args: TimeAwareCliArgs,
  key: 'valid-at' | 'transaction-as-of',
  usage: string,
): string | undefined {
  const value = readOptionalStringArg(args, key, usage, 100);
  if (value !== undefined && Number.isNaN(Date.parse(value))) {
    throw new Error(`Usage: ${usage} (--${key} must be an ISO-like datetime)`);
  }
  return value;
}

function readTemporalOptions(
  args: TimeAwareCliArgs,
  usage: string,
): { validAt?: string; transactionAsOf?: string } {
  const validAt = readIsoArg(args, 'valid-at', usage);
  const transactionAsOf = readIsoArg(args, 'transaction-as-of', usage);
  return {
    ...(validAt !== undefined ? { validAt } : {}),
    ...(transactionAsOf !== undefined ? { transactionAsOf } : {}),
  };
}

function readCommitFilter(
  args: TimeAwareCliArgs,
  usage: string,
  key: 'commit-urn' | 'base-commit-urn',
): {
  commitUrn?: string;
  baseCommitUrn?: string;
  validAt?: string;
  transactionAsOf?: string;
} {
  const urn = readOptionalStringArg(args, key, usage, 500);
  const temporal = readTemporalOptions(args, usage);
  return {
    ...(key === 'commit-urn' && urn !== undefined ? { commitUrn: urn } : {}),
    ...(key === 'base-commit-urn' && urn !== undefined ? { baseCommitUrn: urn } : {}),
    ...temporal,
  };
}

export async function runTimeAwareCommand(
  env: Env,
  action: TimeAwareAction,
  args: TimeAwareCliArgs,
  options: RunTimeAwareOptions = {},
): Promise<Record<string, unknown>> {
  const usage = TIME_AWARE_USAGE[action];
  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });

  let result: Record<string, unknown>;
  switch (action) {
    case 'commits-list':
      result = await api.listCommits(readTemporalOptions(args, usage));
      break;
    case 'commits-get': {
      const commitId = requireStringArg(args, 'commit-id', usage);
      result = await api.getCommit(commitId, readTemporalOptions(args, usage));
      break;
    }
    case 'refs-list':
      result = await api.listRefs(readCommitFilter(args, usage, 'commit-urn'));
      break;
    case 'refs-get':
      result = await api.getRef(requireStringArg(args, 'ref-name', usage));
      break;
    case 'tags-list':
      result = await api.listTags(readCommitFilter(args, usage, 'commit-urn'));
      break;
    case 'tags-get':
      result = await api.getTag(requireStringArg(args, 'tag-name', usage));
      break;
    case 'workspaces-list':
      result = await api.listWorkspaces(
        readCommitFilter(args, usage, 'base-commit-urn'),
      );
      break;
    case 'workspaces-get':
      result = await api.getWorkspace(requireStringArg(args, 'workspace-id', usage));
      break;
    case 'manifests-list':
      result = await api.listArtifactManifests();
      break;
    case 'retention-roots-list':
      result = await api.listRetentionRoots();
      break;
    case 'retention-roots-analysis': {
      const rootId = requireStringArg(args, 'root-id', usage);
      result = await api.analyzeRetentionRoot(rootId, readTemporalOptions(args, usage));
      break;
    }
    case 'retention-roots-gc-plan': {
      const rootId = requireStringArg(args, 'root-id', usage);
      result = await api.previewGcPlan(rootId, readTemporalOptions(args, usage));
      break;
    }
    case 'gc-jobs-list':
      result = await api.listGcJobs();
      break;
  }

  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
