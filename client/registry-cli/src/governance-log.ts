import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type GovernanceLogAction = 'state' | 'proof' | 'replay';

export type GovernanceLogCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunGovernanceLogOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

export const GOVERNANCE_LOG_USAGE = {
  state: 'registry-operator governance-log state',
  proof: 'registry-operator governance-log proof --leaf-index <n>',
  replay: 'registry-operator governance-log replay',
} as const;

function requireLeafIndex(args: GovernanceLogCliArgs, usage: string): number {
  const raw = args['leaf-index'];
  if (raw === undefined) {
    throw new Error(`Usage: ${usage} (missing required --leaf-index)`);
  }
  if (typeof raw !== 'string' || raw.length === 0) {
    throw new Error(`Usage: ${usage} (--leaf-index requires a non-empty value)`);
  }
  if (!/^-?\d+$/.test(raw)) {
    throw new Error(`Usage: ${usage} (--leaf-index must be an integer)`);
  }
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new Error(`Usage: ${usage} (--leaf-index must be >= 0)`);
  }
  return parsed;
}

export async function runGovernanceLogCommand(
  env: Env,
  action: GovernanceLogAction,
  args: GovernanceLogCliArgs,
  options: RunGovernanceLogOptions = {},
): Promise<Record<string, unknown>> {
  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });

  let result: Record<string, unknown>;
  if (action === 'state') {
    void args;
    result = await api.getGovernanceLog();
  } else if (action === 'proof') {
    const leafIndex = requireLeafIndex(args, GOVERNANCE_LOG_USAGE.proof);
    result = await api.getGovernanceLogProof(leafIndex);
  } else {
    void args;
    result = await api.replayGovernanceLog();
  }

  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
