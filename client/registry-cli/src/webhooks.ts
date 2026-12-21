import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type WebhooksAction = 'list' | 'get' | 'deliveries';

export type WebhooksCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunWebhooksOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

export const WEBHOOKS_USAGE = {
  list: 'registry-operator webhooks list [--limit 1..200] [--offset >=0] --api-token <token>',
  get: 'registry-operator webhooks get --subscription-id <id> --api-token <token>',
  deliveries:
    'registry-operator webhooks deliveries --subscription-id <id> [--limit 1..200] [--offset >=0] --api-token <token>',
} as const;

function readOptionalStringArg(
  args: WebhooksCliArgs,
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
  args: WebhooksCliArgs,
  key: string,
  usage: string,
  maxLength?: number,
): string {
  const value = readOptionalStringArg(args, key, usage, maxLength);
  if (value === undefined) {
    throw new Error(`Usage: ${usage} (missing required --${key})`);
  }
  return value;
}

function readOptionalIntegerArg(
  args: WebhooksCliArgs,
  key: 'limit' | 'offset',
  usage: string,
  range: { min: number; max?: number },
): number | undefined {
  const value = readOptionalStringArg(args, key, usage);
  if (value === undefined) return undefined;
  if (!/^-?\d+$/.test(value)) {
    throw new Error(`Usage: ${usage} (--${key} must be an integer)`);
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) {
    throw new Error(`Usage: ${usage} (--${key} must be a safe integer)`);
  }
  if (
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

export async function runWebhooksCommand(
  env: Env,
  action: WebhooksAction,
  args: WebhooksCliArgs,
  options: RunWebhooksOptions = {},
): Promise<Record<string, unknown>> {
  const usage = WEBHOOKS_USAGE[action];
  const apiToken = requireStringArg(args, 'api-token', usage);

  let performRequest: (api: HttpRegistryOperatorApiClient) => Promise<Record<string, unknown>>;
  if (action === 'list') {
    const limit = readOptionalIntegerArg(args, 'limit', usage, { min: 1, max: 200 });
    const offset = readOptionalIntegerArg(args, 'offset', usage, { min: 0 });
    performRequest = async (api) =>
      await api.listWebhookSubscriptions(
        {
          ...(limit !== undefined ? { limit } : {}),
          ...(offset !== undefined ? { offset } : {}),
        },
        apiToken,
      );
  } else if (action === 'get') {
    const subscriptionId = requireStringArg(args, 'subscription-id', usage, 64);
    performRequest = async (api) =>
      await api.getWebhookSubscription(subscriptionId, apiToken);
  } else {
    const subscriptionId = requireStringArg(args, 'subscription-id', usage, 64);
    const limit = readOptionalIntegerArg(args, 'limit', usage, { min: 1, max: 200 });
    const offset = readOptionalIntegerArg(args, 'offset', usage, { min: 0 });
    performRequest = async (api) =>
      await api.listWebhookDeliveries(
        subscriptionId,
        {
          ...(limit !== undefined ? { limit } : {}),
          ...(offset !== undefined ? { offset } : {}),
        },
        apiToken,
      );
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
