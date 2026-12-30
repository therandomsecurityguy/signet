import { readFile } from 'node:fs/promises';

import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type TimeAwareAction =
  | 'commits-list'
  | 'commits-get'
  | 'commits-diff'
  | 'commits-ancestry'
  | 'commits-descendants'
  | 'commits-merge-base'
  | 'commits-range'
  | 'commits-create'
  | 'timeline-get'
  | 'refs-list'
  | 'refs-get'
  | 'refs-history'
  | 'refs-create'
  | 'refs-move'
  | 'tags-list'
  | 'tags-get'
  | 'tags-create'
  | 'workspaces-list'
  | 'workspaces-get'
  | 'workspaces-history'
  | 'workspaces-create'
  | 'workspaces-draft'
  | 'workspaces-transition'
  | 'workspaces-expire-due'
  | 'manifests-list'
  | 'manifests-get'
  | 'manifests-diff'
  | 'manifests-create'
  | 'retention-roots-list'
  | 'retention-roots-analysis'
  | 'retention-roots-gc-plan'
  | 'retention-roots-create'
  | 'gc-jobs-list'
  | 'gc-jobs-get'
  | 'gc-jobs-executions'
  | 'gc-jobs-reclamation-preview'
  | 'gc-jobs-reclamations'
  | 'gc-jobs-reclamation-approvals'
  | 'gc-jobs-create'
  | 'gc-jobs-execute'
  | 'gc-jobs-replan'
  | 'gc-jobs-reclamation-approval'
  | 'gc-jobs-reclaim';

export type TimeAwareCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunTimeAwareOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

const RESOURCE_ACTIONS: Record<string, readonly string[]> = {
  commits: ['list', 'get', 'diff', 'ancestry', 'descendants', 'merge-base', 'range', 'create'],
  timeline: ['get'],
  refs: ['list', 'get', 'history', 'create', 'move'],
  tags: ['list', 'get', 'create'],
  workspaces: ['list', 'get', 'history', 'create', 'draft', 'transition', 'expire-due'],
  manifests: ['list', 'get', 'diff', 'create'],
  'retention-roots': ['list', 'analysis', 'gc-plan', 'create'],
  'gc-jobs': [
    'list',
    'get',
    'executions',
    'reclamation-preview',
    'reclamations',
    'reclamation-approvals',
    'create',
    'execute',
    'replan',
    'reclamation-approval',
    'reclaim',
  ],
};

export const TIME_AWARE_USAGE: Record<TimeAwareAction, string> = {
  'commits-list':
    'registry-operator time-aware commits list [--valid-at <iso>] [--transaction-as-of <iso>]',
  'commits-get':
    'registry-operator time-aware commits get --commit-id <id> [--valid-at <iso>] [--transaction-as-of <iso>]',
  'commits-diff':
    'registry-operator time-aware commits diff --commit-id <id> [--base-commit-id <id>] [--valid-at <iso>] [--transaction-as-of <iso>]',
  'commits-ancestry':
    'registry-operator time-aware commits ancestry --commit-id <id> [--max-depth <1..25>] [--max-nodes <1..500>] [--valid-at <iso>] [--transaction-as-of <iso>]',
  'commits-descendants':
    'registry-operator time-aware commits descendants --commit-id <id> [--max-depth <1..25>] [--max-nodes <1..500>] [--valid-at <iso>] [--transaction-as-of <iso>]',
  'commits-merge-base':
    'registry-operator time-aware commits merge-base --commit-id <id> --other-commit-id <id> [--max-depth <1..25>] [--max-nodes <1..500>] [--valid-at <iso>] [--transaction-as-of <iso>]',
  'commits-range':
    'registry-operator time-aware commits range --commit-id <id> --base-commit-id <id> [--max-depth <1..25>] [--max-nodes <1..500>] [--valid-at <iso>] [--transaction-as-of <iso>]',
  'commits-create':
    'registry-operator time-aware commits create --file <json> --api-token <token>',
  'timeline-get':
    'registry-operator time-aware timeline get [--pointer-kind ref|workspace] [--pointer-name <name>] [--author <name>] [--since <iso>] [--until <iso>] [--valid-at <iso>] [--transaction-as-of <iso>] [--limit 1..200] [--offset >=0]',
  'refs-create':
    'registry-operator time-aware refs create --file <json> --api-token <token>',
  'refs-move':
    'registry-operator time-aware refs move --ref-name <name> --file <json> --api-token <token>',
  'tags-create':
    'registry-operator time-aware tags create --file <json> --api-token <token>',
  'workspaces-create':
    'registry-operator time-aware workspaces create --file <json> --api-token <token>',
  'workspaces-draft':
    'registry-operator time-aware workspaces draft --ref-name <name> --workspace-id <id> --file <json> --api-token <token>',
  'workspaces-transition':
    'registry-operator time-aware workspaces transition --workspace-id <id> --file <json> --api-token <token>',
  'workspaces-expire-due':
    'registry-operator time-aware workspaces expire-due --file <json> --api-token <token>',
  'manifests-create':
    'registry-operator time-aware manifests create --file <json> --api-token <token>',
  'retention-roots-create':
    'registry-operator time-aware retention-roots create --file <json> --api-token <token>',
  'gc-jobs-create':
    'registry-operator time-aware gc-jobs create --file <json> --api-token <token>',
  'gc-jobs-execute':
    'registry-operator time-aware gc-jobs execute --job-id <id> --file <json> --api-token <token>',
  'gc-jobs-replan':
    'registry-operator time-aware gc-jobs replan --job-id <id> --file <json> --api-token <token>',
  'gc-jobs-reclamation-approval':
    'registry-operator time-aware gc-jobs reclamation-approval --job-id <id> --file <json> --api-token <token>',
  'gc-jobs-reclaim':
    'registry-operator time-aware gc-jobs reclaim --job-id <id> --file <json> --api-token <token>',
  'refs-list':
    'registry-operator time-aware refs list [--commit-urn <urn>] [--valid-at <iso>] [--transaction-as-of <iso>]',
  'refs-get':
    'registry-operator time-aware refs get --ref-name <name> [--valid-at <iso>] [--transaction-as-of <iso>]',
  'refs-history':
    'registry-operator time-aware refs history --ref-name <name> [--valid-at <iso>] [--transaction-as-of <iso>]',
  'tags-list':
    'registry-operator time-aware tags list [--commit-urn <urn>] [--valid-at <iso>] [--transaction-as-of <iso>]',
  'tags-get':
    'registry-operator time-aware tags get --tag-name <name> [--valid-at <iso>] [--transaction-as-of <iso>]',
  'workspaces-list':
    'registry-operator time-aware workspaces list [--base-commit-urn <urn>] [--valid-at <iso>] [--transaction-as-of <iso>]',
  'workspaces-get':
    'registry-operator time-aware workspaces get --workspace-id <id> [--valid-at <iso>] [--transaction-as-of <iso>]',
  'workspaces-history':
    'registry-operator time-aware workspaces history --workspace-id <id> [--valid-at <iso>] [--transaction-as-of <iso>]',
  'manifests-list': 'registry-operator time-aware manifests list',
  'manifests-get': 'registry-operator time-aware manifests get --manifest-id <id>',
  'manifests-diff':
    'registry-operator time-aware manifests diff --manifest-id <id> [--base-manifest-id <id>]',
  'retention-roots-list': 'registry-operator time-aware retention-roots list',
  'retention-roots-analysis':
    'registry-operator time-aware retention-roots analysis --root-id <id> [--valid-at <iso>] [--transaction-as-of <iso>]',
  'retention-roots-gc-plan':
    'registry-operator time-aware retention-roots gc-plan --root-id <id> [--valid-at <iso>] [--transaction-as-of <iso>]',
  'gc-jobs-list': 'registry-operator time-aware gc-jobs list',
  'gc-jobs-get': 'registry-operator time-aware gc-jobs get --job-id <id>',
  'gc-jobs-executions':
    'registry-operator time-aware gc-jobs executions --job-id <id>',
  'gc-jobs-reclamation-preview':
    'registry-operator time-aware gc-jobs reclamation-preview --job-id <id>',
  'gc-jobs-reclamations':
    'registry-operator time-aware gc-jobs reclamations --job-id <id>',
  'gc-jobs-reclamation-approvals':
    'registry-operator time-aware gc-jobs reclamation-approvals --job-id <id>',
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

function readOptionalIntegerArg(
  args: TimeAwareCliArgs,
  key: string,
  usage: string,
  min: number,
  max: number,
): number | undefined {
  const raw = readOptionalStringArg(args, key, usage);
  if (raw === undefined) return undefined;
  if (!/^[0-9]+$/.test(raw)) {
    throw new Error(`Usage: ${usage} (--${key} must be an integer between ${min} and ${max})`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`Usage: ${usage} (--${key} must be an integer between ${min} and ${max})`);
  }
  return value;
}

function readOptionalOffsetArg(
  args: TimeAwareCliArgs,
  usage: string,
): number | undefined {
  const raw = readOptionalStringArg(args, 'offset', usage);
  if (raw === undefined) return undefined;
  if (!/^[0-9]+$/.test(raw)) {
    throw new Error(`Usage: ${usage} (--offset must be a non-negative integer)`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`Usage: ${usage} (--offset must be a non-negative integer)`);
  }
  return value;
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

async function readJsonFileArg(args: TimeAwareCliArgs, usage: string): Promise<Record<string, unknown>> {
  const file = requireStringArg(args, 'file', usage, 4096);
  let text: string;
  try {
    text = await readFile(file, 'utf8');
  } catch {
    throw new Error(`Usage: ${usage} (--file could not be read)`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch {
    throw new Error(`Usage: ${usage} (--file must contain valid JSON)`);
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(`Usage: ${usage} (--file must contain a JSON object)`);
  }
  return parsed as Record<string, unknown>;
}

function requireApiTokenArg(args: TimeAwareCliArgs, usage: string): string {
  return requireStringArg(args, 'api-token', usage, 1000);
}

function readIsoArg(
  args: TimeAwareCliArgs,
  key: 'valid-at' | 'transaction-as-of' | 'since' | 'until',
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
    case 'commits-diff': {
      const commitId = requireStringArg(args, 'commit-id', usage);
      const baseCommitId = readOptionalStringArg(args, 'base-commit-id', usage, 500);
      result = await api.getCommitDiff(commitId, {
        ...(baseCommitId !== undefined ? { baseCommitId } : {}),
        ...readTemporalOptions(args, usage),
      });
      break;
    }
    case 'commits-ancestry': {
      const commitId = requireStringArg(args, 'commit-id', usage);
      const maxDepth = readOptionalIntegerArg(args, 'max-depth', usage, 1, 25);
      const maxNodes = readOptionalIntegerArg(args, 'max-nodes', usage, 1, 500);
      result = await api.getCommitAncestry(commitId, {
        ...(maxDepth !== undefined ? { maxDepth } : {}),
        ...(maxNodes !== undefined ? { maxNodes } : {}),
        ...readTemporalOptions(args, usage),
      });
      break;
    }
    case 'commits-descendants': {
      const commitId = requireStringArg(args, 'commit-id', usage);
      const maxDepth = readOptionalIntegerArg(args, 'max-depth', usage, 1, 25);
      const maxNodes = readOptionalIntegerArg(args, 'max-nodes', usage, 1, 500);
      result = await api.getCommitDescendants(commitId, {
        ...(maxDepth !== undefined ? { maxDepth } : {}),
        ...(maxNodes !== undefined ? { maxNodes } : {}),
        ...readTemporalOptions(args, usage),
      });
      break;
    }
    case 'commits-merge-base': {
      const commitId = requireStringArg(args, 'commit-id', usage);
      const otherCommitId = requireStringArg(args, 'other-commit-id', usage);
      const maxDepth = readOptionalIntegerArg(args, 'max-depth', usage, 1, 25);
      const maxNodes = readOptionalIntegerArg(args, 'max-nodes', usage, 1, 500);
      result = await api.getCommitMergeBase(commitId, otherCommitId, {
        ...(maxDepth !== undefined ? { maxDepth } : {}),
        ...(maxNodes !== undefined ? { maxNodes } : {}),
        ...readTemporalOptions(args, usage),
      });
      break;
    }
    case 'commits-range': {
      const commitId = requireStringArg(args, 'commit-id', usage);
      const baseCommitId = requireStringArg(args, 'base-commit-id', usage);
      const maxDepth = readOptionalIntegerArg(args, 'max-depth', usage, 1, 25);
      const maxNodes = readOptionalIntegerArg(args, 'max-nodes', usage, 1, 500);
      result = await api.getCommitRange(commitId, baseCommitId, {
        ...(maxDepth !== undefined ? { maxDepth } : {}),
        ...(maxNodes !== undefined ? { maxNodes } : {}),
        ...readTemporalOptions(args, usage),
      });
      break;
    }
    case 'commits-create': {
      const body = await readJsonFileArg(args, usage);
      const apiToken = requireApiTokenArg(args, usage);
      result = await api.createCommit(body, apiToken);
      break;
    }
    case 'timeline-get': {
      const pointerKind = readOptionalStringArg(args, 'pointer-kind', usage, 20);
      if (pointerKind !== undefined && pointerKind !== 'ref' && pointerKind !== 'workspace') {
        throw new Error(`Usage: ${usage} (--pointer-kind must be ref or workspace)`);
      }
      const pointerName = readOptionalStringArg(args, 'pointer-name', usage, 500);
      const author = readOptionalStringArg(args, 'author', usage, 200);
      const since = readIsoArg(args, 'since', usage);
      const until = readIsoArg(args, 'until', usage);
      if (since !== undefined && until !== undefined && Date.parse(since) > Date.parse(until)) {
        throw new Error(`Usage: ${usage} (--since must not be after --until)`);
      }
      const limit = readOptionalIntegerArg(args, 'limit', usage, 1, 200);
      const offset = readOptionalOffsetArg(args, usage);
      result = await api.getPointerTimeline({
        ...(pointerKind !== undefined
          ? { pointerKind: pointerKind as 'ref' | 'workspace' }
          : {}),
        ...(pointerName !== undefined ? { pointerName } : {}),
        ...(author !== undefined ? { author } : {}),
        ...(since !== undefined ? { since } : {}),
        ...(until !== undefined ? { until } : {}),
        ...(limit !== undefined ? { limit } : {}),
        ...(offset !== undefined ? { offset } : {}),
        ...readTemporalOptions(args, usage),
      });
      break;
    }
    case 'refs-create': {
      const body = await readJsonFileArg(args, usage);
      const apiToken = requireApiTokenArg(args, usage);
      result = await api.createRef(body, apiToken);
      break;
    }
    case 'refs-move': {
      const refName = requireStringArg(args, 'ref-name', usage);
      const body = await readJsonFileArg(args, usage);
      const apiToken = requireApiTokenArg(args, usage);
      result = await api.moveRef(refName, body, apiToken);
      break;
    }
    case 'tags-create': {
      const body = await readJsonFileArg(args, usage);
      const apiToken = requireApiTokenArg(args, usage);
      result = await api.createTag(body, apiToken);
      break;
    }
    case 'workspaces-create': {
      const body = await readJsonFileArg(args, usage);
      const apiToken = requireApiTokenArg(args, usage);
      result = await api.createWorkspace(body, apiToken);
      break;
    }
    case 'workspaces-draft': {
      const refName = requireStringArg(args, 'ref-name', usage);
      const workspaceId = requireStringArg(args, 'workspace-id', usage);
      const body = await readJsonFileArg(args, usage);
      const apiToken = requireApiTokenArg(args, usage);
      result = await api.createDraftWorkspaceFromRef(refName, workspaceId, body, apiToken);
      break;
    }
    case 'workspaces-transition': {
      const workspaceId = requireStringArg(args, 'workspace-id', usage);
      const body = await readJsonFileArg(args, usage);
      const apiToken = requireApiTokenArg(args, usage);
      result = await api.transitionWorkspace(workspaceId, body, apiToken);
      break;
    }
    case 'workspaces-expire-due': {
      const body = await readJsonFileArg(args, usage);
      const apiToken = requireApiTokenArg(args, usage);
      result = await api.expireDueWorkspaces(body, apiToken);
      break;
    }
    case 'manifests-create': {
      const body = await readJsonFileArg(args, usage);
      const apiToken = requireApiTokenArg(args, usage);
      result = await api.createArtifactManifest(body, apiToken);
      break;
    }
    case 'retention-roots-create': {
      const body = await readJsonFileArg(args, usage);
      const apiToken = requireApiTokenArg(args, usage);
      result = await api.createRetentionRoot(body, apiToken);
      break;
    }
    case 'gc-jobs-create': {
      const body = await readJsonFileArg(args, usage);
      const apiToken = requireApiTokenArg(args, usage);
      result = await api.createGcJob(body, apiToken);
      break;
    }
    case 'gc-jobs-execute': {
      const jobId = requireStringArg(args, 'job-id', usage);
      const body = await readJsonFileArg(args, usage);
      const apiToken = requireApiTokenArg(args, usage);
      result = await api.executeGcJob(jobId, body, apiToken);
      break;
    }
    case 'gc-jobs-replan': {
      const jobId = requireStringArg(args, 'job-id', usage);
      const body = await readJsonFileArg(args, usage);
      const apiToken = requireApiTokenArg(args, usage);
      result = await api.replanGcJob(jobId, body, apiToken);
      break;
    }
    case 'gc-jobs-reclamation-approval': {
      const jobId = requireStringArg(args, 'job-id', usage);
      const body = await readJsonFileArg(args, usage);
      const apiToken = requireApiTokenArg(args, usage);
      result = await api.submitGcJobReclamationApproval(jobId, body, apiToken);
      break;
    }
    case 'gc-jobs-reclaim': {
      const jobId = requireStringArg(args, 'job-id', usage);
      const body = await readJsonFileArg(args, usage);
      const apiToken = requireApiTokenArg(args, usage);
      result = await api.reclaimGcJob(jobId, body, apiToken);
      break;
    }
    case 'refs-list':
      result = await api.listRefs(readCommitFilter(args, usage, 'commit-urn'));
      break;
    case 'refs-get': {
      const refName = requireStringArg(args, 'ref-name', usage);
      result = await api.getRef(refName, readTemporalOptions(args, usage));
      break;
    }
    case 'refs-history': {
      const refName = requireStringArg(args, 'ref-name', usage);
      result = await api.getRefHistory(refName, readTemporalOptions(args, usage));
      break;
    }
    case 'tags-list':
      result = await api.listTags(readCommitFilter(args, usage, 'commit-urn'));
      break;
    case 'tags-get': {
      const tagName = requireStringArg(args, 'tag-name', usage);
      result = await api.getTag(tagName, readTemporalOptions(args, usage));
      break;
    }
    case 'workspaces-list':
      result = await api.listWorkspaces(
        readCommitFilter(args, usage, 'base-commit-urn'),
      );
      break;
    case 'workspaces-get': {
      const workspaceId = requireStringArg(args, 'workspace-id', usage);
      result = await api.getWorkspace(workspaceId, readTemporalOptions(args, usage));
      break;
    }
    case 'workspaces-history': {
      const workspaceId = requireStringArg(args, 'workspace-id', usage);
      result = await api.getWorkspaceHistory(workspaceId, readTemporalOptions(args, usage));
      break;
    }
    case 'manifests-list':
      result = await api.listArtifactManifests();
      break;
    case 'manifests-get': {
      const manifestId = requireStringArg(args, 'manifest-id', usage);
      result = await api.getArtifactManifest(manifestId);
      break;
    }
    case 'manifests-diff': {
      const manifestId = requireStringArg(args, 'manifest-id', usage);
      const baseManifestId = readOptionalStringArg(args, 'base-manifest-id', usage, 500);
      result = await api.getArtifactManifestDiff(manifestId, {
        ...(baseManifestId !== undefined ? { baseManifestId } : {}),
      });
      break;
    }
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
    case 'gc-jobs-get': {
      const jobId = requireStringArg(args, 'job-id', usage);
      result = await api.getGcJob(jobId);
      break;
    }
    case 'gc-jobs-executions': {
      const jobId = requireStringArg(args, 'job-id', usage);
      result = await api.listGcJobExecutions(jobId);
      break;
    }
    case 'gc-jobs-reclamation-preview': {
      const jobId = requireStringArg(args, 'job-id', usage);
      result = await api.getGcJobReclamationPreview(jobId);
      break;
    }
    case 'gc-jobs-reclamations': {
      const jobId = requireStringArg(args, 'job-id', usage);
      result = await api.listGcJobReclamations(jobId);
      break;
    }
    case 'gc-jobs-reclamation-approvals': {
      const jobId = requireStringArg(args, 'job-id', usage);
      result = await api.listGcJobReclamationApprovals(jobId);
      break;
    }
  }

  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
