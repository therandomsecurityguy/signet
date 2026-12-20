import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type TasksAction = 'list' | 'get';

export type TasksCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunTasksOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

export const TASKS_USAGE = {
  list: 'registry-operator tasks list [--operation <name>] [--skill-key <key>] [--agent-key <key>] [--limit 1..200] [--offset >=0]',
  get: 'registry-operator tasks get --task-urn <urn>',
} as const;

function readOptionalStringArg(
  args: TasksCliArgs,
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
  args: TasksCliArgs,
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

export async function runTasksCommand(
  env: Env,
  action: TasksAction,
  args: TasksCliArgs,
  options: RunTasksOptions = {},
): Promise<Record<string, unknown>> {
  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });

  let result: Record<string, unknown>;
  if (action === 'list') {
    const usage = TASKS_USAGE.list;
    const limit = readOptionalIntegerArg(args, 'limit', usage, { min: 1, max: 200 });
    const offset = readOptionalIntegerArg(args, 'offset', usage, { min: 0 });
    const operation = readOptionalStringArg(args, 'operation', usage, 100);
    const skillKey = readOptionalStringArg(args, 'skill-key', usage, 300);
    const agentKey = readOptionalStringArg(args, 'agent-key', usage, 300);
    result = await api.listTasks({
      ...(limit !== undefined ? { limit } : {}),
      ...(offset !== undefined ? { offset } : {}),
      ...(operation !== undefined ? { operation } : {}),
      ...(skillKey !== undefined ? { skillKey } : {}),
      ...(agentKey !== undefined ? { agentKey } : {}),
    });
  } else {
    const usage = TASKS_USAGE.get;
    const taskUrn = readOptionalStringArg(args, 'task-urn', usage, 300);
    if (taskUrn === undefined) {
      throw new Error(`Usage: ${usage} (missing required --task-urn)`);
    }
    result = await api.getTask(taskUrn);
  }

  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
