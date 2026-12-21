import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type GateHintsAction = 'get';

export type GateHintsCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunGateHintsOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

const ENTITY_KEY_PATTERN = /^[A-Za-z0-9][A-Za-z0-9:._/-]*$/;

export const GATE_HINTS_USAGE = {
  get: 'registry-operator gate-hints get (--skill <key> | --agent <key>) --version <n>',
} as const;

function readOptionalStringArg(
  args: GateHintsCliArgs,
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

function requireVersionArg(args: GateHintsCliArgs, usage: string): number {
  const raw = readOptionalStringArg(args, 'version', usage);
  if (raw === undefined) {
    throw new Error(`Usage: ${usage} (missing required --version)`);
  }
  if (!/^\d+$/.test(raw)) {
    throw new Error(`Usage: ${usage} (--version must be an integer)`);
  }
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new Error(`Usage: ${usage} (--version must be >= 1)`);
  }
  return parsed;
}

function readEntityKeyArg(
  args: GateHintsCliArgs,
  key: 'skill' | 'agent',
  usage: string,
): string | undefined {
  const value = readOptionalStringArg(args, key, usage);
  if (value === undefined) return undefined;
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

export async function runGateHintsCommand(
  env: Env,
  action: GateHintsAction,
  args: GateHintsCliArgs,
  options: RunGateHintsOptions = {},
): Promise<Record<string, unknown>> {
  void action;
  const usage = GATE_HINTS_USAGE.get;
  const skillKey = readEntityKeyArg(args, 'skill', usage);
  const agentKey = readEntityKeyArg(args, 'agent', usage);
  if ((skillKey ? 1 : 0) + (agentKey ? 1 : 0) !== 1) {
    throw new Error(
      `Usage: ${usage} (provide exactly one of --skill or --agent)`,
    );
  }
  const version = requireVersionArg(args, usage);

  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });
  const result =
    skillKey !== undefined
      ? await api.getSkillGateHints(skillKey, version)
      : await api.getAgentGateHints(agentKey!, version);
  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
