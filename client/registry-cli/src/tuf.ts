import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';
import { sha256Hex } from './clients/verify.js';

export type TufAction = 'status' | 'metadata' | 'target-content' | 'verify-target';

export type TufCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunTufOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

const REPOSITORY_ID_PATTERN = /^[a-z][a-z0-9-]{2,62}$/;
const TARGET_PATH_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;
const WINDOWS_RESERVED_TARGET_NAMES = new Set([
  'CON',
  'PRN',
  'AUX',
  'NUL',
  ...Array.from({ length: 10 }, (_, index) => `COM${index + 1}`),
  ...Array.from({ length: 10 }, (_, index) => `LPT${index + 1}`),
]);
const TUF_ROLES = ['root', 'targets', 'snapshot', 'timestamp', 'mirrors'] as const;
const TUF_DELEGATED_ROLE_NAME_PATTERN = /^[a-z][a-z0-9_-]{0,63}$/;

const USAGE = {
  status: 'registry-operator tuf status --repository-id <id>',
  metadata:
    'registry-operator tuf metadata --repository-id <id> --role root|targets|snapshot|timestamp|mirrors [--version <n>] [--role-name <delegated-role>]',
  'target-content':
    'registry-operator tuf target-content --repository-id <id> --target-path <path>',
  'verify-target':
    'registry-operator tuf verify-target --repository-id <id> --target-path <path>',
} as const;

function readOptionalStringArg(
  args: TufCliArgs,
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

function requireStringArg(args: TufCliArgs, key: string, usage: string): string {
  const value = readOptionalStringArg(args, key, usage);
  if (value === undefined) {
    throw new Error(`Usage: ${usage} (missing required --${key})`);
  }
  return value;
}

function requireRepositoryId(args: TufCliArgs, usage: string): string {
  const repositoryId = requireStringArg(args, 'repository-id', usage);
  if (!REPOSITORY_ID_PATTERN.test(repositoryId)) {
    throw new Error(
      `Usage: ${usage} (--repository-id must be 3-63 lowercase letters, digits, or dashes and start with a letter)`,
    );
  }
  return repositoryId;
}

function requireRole(args: TufCliArgs, usage: string): (typeof TUF_ROLES)[number] {
  const role = requireStringArg(args, 'role', usage);
  if (!(TUF_ROLES as readonly string[]).includes(role)) {
    throw new Error(
      `Usage: ${usage} (--role must be one of: ${TUF_ROLES.join(', ')})`,
    );
  }
  return role as (typeof TUF_ROLES)[number];
}

function readOptionalIntegerArg(
  args: TufCliArgs,
  key: string,
  usage: string,
  range: { min: number; max?: number },
): number | undefined {
  const value = readOptionalStringArg(args, key, usage);
  if (value === undefined) return undefined;
  if (!/^\d+$/.test(value)) {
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

function requireTargetPath(args: TufCliArgs, usage: string): string {
  const targetPath = requireStringArg(args, 'target-path', usage);
  const stem = targetPath.split('.')[0]!.toUpperCase();
  if (
    !TARGET_PATH_PATTERN.test(targetPath) ||
    targetPath.includes('..') ||
    targetPath.endsWith('.') ||
    WINDOWS_RESERVED_TARGET_NAMES.has(stem)
  ) {
    throw new Error(
      `Usage: ${usage} (--target-path must be one safe single-segment relative path)`,
    );
  }
  return targetPath;
}

// RFC 9530 Content-Digest structured field: sha-256=:BASE64:
function contentDigestMatches(header: string, sha256HexValue: string): boolean {
  const match = /sha-256=:([^:]+):/.exec(header);
  if (!match) return false;
  return match[1] === Buffer.from(sha256HexValue, 'hex').toString('base64');
}

function parseVerifiedJsonObject(
  raw: { bytes: Uint8Array; text: string; contentDigest?: string },
  label: string,
): Record<string, unknown> {
  const sha256 = sha256Hex(raw.bytes);
  if (!raw.contentDigest || !contentDigestMatches(raw.contentDigest, sha256)) {
    throw new Error(`${label} response failed Content-Digest verification.`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw.text);
  } catch {
    throw new Error(`${label} response was not a valid JSON object.`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${label} response was not a valid JSON object.`);
  }
  return parsed as Record<string, unknown>;
}

export async function runTufCommand(
  env: Env,
  action: TufAction,
  args: TufCliArgs,
  options: RunTufOptions = {},
): Promise<Record<string, unknown>> {
  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });
  const log = options.log ?? console.log;

  if (action === 'status') {
    const usage = USAGE.status;
    const repositoryId = requireRepositoryId(args, usage);
    const result = await api.getTufStatus(repositoryId);
    log(JSON.stringify(result, null, 2));
    return result;
  }

  if (action === 'metadata') {
    const usage = USAGE.metadata;
    const repositoryId = requireRepositoryId(args, usage);
    const role = requireRole(args, usage);
    const version = readOptionalIntegerArg(args, 'version', usage, {
      min: 1,
      max: 2_147_483_647,
    });
    const roleName = readOptionalStringArg(args, 'role-name', usage);
    if (roleName !== undefined) {
      if (role !== 'targets') {
        throw new Error(`Usage: ${usage} (--role-name requires --role targets)`);
      }
      if (
        !TUF_DELEGATED_ROLE_NAME_PATTERN.test(roleName) ||
        (TUF_ROLES as readonly string[]).includes(roleName)
      ) {
        throw new Error(
          `Usage: ${usage} (--role-name must be a safe delegated role name and not a top-level role)`,
        );
      }
    }
    const raw = await api.getTufMetadata({
      repositoryId,
      role,
      ...(version !== undefined ? { version } : {}),
      ...(roleName !== undefined ? { roleName } : {}),
    });
    const result = parseVerifiedJsonObject(raw, 'TUF metadata');
    log(JSON.stringify(result, null, 2));
    return result;
  }

  if (action === 'target-content') {
    const usage = USAGE['target-content'];
    const repositoryId = requireRepositoryId(args, usage);
    const targetPath = requireTargetPath(args, usage);
    const raw = await api.getTufTargetContent({ repositoryId, targetPath });
    const result = parseVerifiedJsonObject(raw, 'TUF target content');
    log(JSON.stringify(result, null, 2));
    return result;
  }

  if (action === 'verify-target') {
    const usage = USAGE['verify-target'];
    const repositoryId = requireRepositoryId(args, usage);
    const targetPath = requireTargetPath(args, usage);
    const result = await api.verifyTufTarget({ repositoryId, targetPath });
    log(JSON.stringify(result, null, 2));
    if (result['valid'] !== true) {
      const reason = typeof result['reason'] === 'string' ? result['reason'] : 'unknown';
      throw new Error(`TUF target verification failed: ${reason}`);
    }
    return result;
  }

  throw new Error(`Unknown tuf action: ${String(action)}`);
}
