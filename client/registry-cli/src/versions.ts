import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type VersionKind = 'skill' | 'agent';
export type VersionAction = 'list' | 'get' | 'active';

export type VersionCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunVersionOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

const ENTITY_KEY_PATTERN = /^[A-Za-z0-9][A-Za-z0-9:._/-]*$/;

export const VERSION_USAGE = {
  skill: {
    list: 'registry-operator skill-versions list --skill-key <key>',
    get: 'registry-operator skill-versions get --skill-key <key> --version <n>',
    active: 'registry-operator skill-versions active --skill-key <key>',
  },
  agent: {
    list: 'registry-operator agent-versions list --agent-key <key>',
    active: 'registry-operator agent-versions active --agent-key <key>',
  },
} as const;

function readOptionalStringArg(
  args: VersionCliArgs,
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

function requireEntityKey(args: VersionCliArgs, key: 'skill-key' | 'agent-key', usage: string): string {
  const value = readOptionalStringArg(args, key, usage);
  if (value === undefined) {
    throw new Error(`Usage: ${usage} (missing required --${key})`);
  }
  if (value.length > 200) {
    throw new Error(`Usage: ${usage} (--${key} must be 1-200 characters)`);
  }
  if (!ENTITY_KEY_PATTERN.test(value)) {
    throw new Error(
      `Usage: ${usage} (--${key} may only contain letters, digits, and :._/- and must start alphanumeric)`,
    );
  }
  return value;
}

function requireVersionArg(args: VersionCliArgs, usage: string): number {
  const raw = readOptionalStringArg(args, 'version', usage);
  if (raw === undefined) {
    throw new Error(`Usage: ${usage} (missing required --version)`);
  }
  if (!/^-?\d+$/.test(raw)) {
    throw new Error(`Usage: ${usage} (--version must be an integer)`);
  }
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed)) {
    throw new Error(`Usage: ${usage} (--version must be a safe integer)`);
  }
  if (parsed < 1) {
    throw new Error(`Usage: ${usage} (--version must be >= 1)`);
  }
  return parsed;
}

export async function runVersionCommand(
  env: Env,
  kind: VersionKind,
  action: VersionAction,
  args: VersionCliArgs,
  options: RunVersionOptions = {},
): Promise<Record<string, unknown>> {
  let performRequest: (api: HttpRegistryOperatorApiClient) => Promise<Record<string, unknown>>;

  if (kind === 'skill') {
    if (action !== 'list' && action !== 'get' && action !== 'active') {
      throw new Error(`Unknown command: skill-versions ${String(action)}`);
    }
    const usage = VERSION_USAGE.skill[action];
    const skillKey = requireEntityKey(args, 'skill-key', usage);
    const version = action === 'get' ? requireVersionArg(args, usage) : undefined;
    performRequest = async (api) => {
      if (action === 'list') return await api.listSkillVersions(skillKey);
      if (action === 'get') return await api.getSkillVersion(skillKey, version!);
      return await api.getActiveSkillVersion(skillKey);
    };
  } else {
    if (action !== 'list' && action !== 'active') {
      throw new Error(`Unknown command: agent-versions ${String(action)}`);
    }
    const usage = VERSION_USAGE.agent[action];
    const agentKey = requireEntityKey(args, 'agent-key', usage);
    performRequest = async (api) => {
      if (action === 'list') return await api.getAgentVersions(agentKey);
      return await api.getActiveAgentVersion(agentKey);
    };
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
