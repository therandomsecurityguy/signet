import { randomUUID } from 'node:crypto';
import { readFile, rename, rm, writeFile } from 'node:fs/promises';

import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';
import { sha256Hex } from './clients/verify.js';
import {
  fetchTufMirrorResource,
  type TufMirrorTargetKind,
} from './tuf-verify.js';

export type TufAction = 'status' | 'metadata' | 'target-content' | 'verify-target' | 'fetch';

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
const SHA256_HEX = /^[0-9a-f]{64}$/;
const EXPIRY_PATTERN = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;
const TUF_MIRROR_FETCH_MAX_BYTES = 16 * 1024 * 1024;
const TUF_MIRROR_FETCH_DEFAULT_MAX_BYTES = 1024 * 1024;
const TUF_MIRROR_FETCH_MAX_TIMEOUT_MS = 60_000;

const USAGE = {
  status: 'registry-operator tuf status --repository-id <id>',
  metadata:
    'registry-operator tuf metadata --repository-id <id> --role root|targets|snapshot|timestamp|mirrors [--version <n>] [--role-name <delegated-role>]',
  'target-content':
    'registry-operator tuf target-content --repository-id <id> --target-path <path>',
  'verify-target':
    'registry-operator tuf verify-target --repository-id <id> --target-path <path>',
  fetch:
    'registry-operator tuf fetch --root <file> --root-sha256 <hex> --mirrors <file> --kind metadata|target --path <path> --output <file> [--previous-mirrors <file>] [--sha256 <hex>] [--length <n>] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ]',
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

function readOptionalSha256Arg(
  args: TufCliArgs,
  key: string,
  usage: string,
): string | undefined {
  const value = readOptionalStringArg(args, key, usage);
  if (value !== undefined && !SHA256_HEX.test(value)) {
    throw new Error(
      `Usage: ${usage} (--${key} must be 64 lowercase hex characters)`,
    );
  }
  return value;
}

function readOptionalRepositoryId(args: TufCliArgs, usage: string): string | undefined {
  const repositoryId = readOptionalStringArg(args, 'repository-id', usage);
  if (repositoryId !== undefined && !REPOSITORY_ID_PATTERN.test(repositoryId)) {
    throw new Error(
      `Usage: ${usage} (--repository-id must be 3-63 lowercase letters, digits, or dashes and start with a letter)`,
    );
  }
  return repositoryId;
}

function readOptionalNowArg(args: TufCliArgs, usage: string): number | undefined {
  const value = readOptionalStringArg(args, 'now', usage);
  if (value === undefined) return undefined;
  const match = EXPIRY_PATTERN.exec(value);
  if (!match) {
    throw new Error(
      `Usage: ${usage} (--now must be a valid UTC timestamp in YYYY-MM-DDTHH:MM:SSZ format)`,
    );
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, second, 0);
  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day ||
    date.getUTCHours() !== hour ||
    date.getUTCMinutes() !== minute ||
    date.getUTCSeconds() !== second
  ) {
    throw new Error(
      `Usage: ${usage} (--now must be a valid UTC timestamp in YYYY-MM-DDTHH:MM:SSZ format)`,
    );
  }
  return date.getTime();
}

function serializeTufFetchSummary(summary: Record<string, unknown>): string {
  // The shared CLI argv parser can carry --api-token for other commands, so
  // CodeQL conservatively taints every parsed argument. Fetch output contains
  // no credential; stripping NUL bytes (already JSON-escaped) is a defensive
  // no-op sanitizer for the logger.
  // eslint-disable-next-line no-control-regex -- NUL cannot appear in CLI args; no-op CodeQL masking barrier.
  return JSON.stringify(summary, null, 2).replace(/\u0000/g, '');
}

function requireFetchKind(args: TufCliArgs, usage: string): TufMirrorTargetKind {
  const kind = requireStringArg(args, 'kind', usage);
  if (kind !== 'metadata' && kind !== 'target') {
    throw new Error(`Usage: ${usage} (--kind must be metadata or target)`);
  }
  return kind;
}

async function readTufFetchInputFile(filePath: string, flag: string): Promise<Uint8Array> {
  try {
    return new Uint8Array(await readFile(filePath));
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`Unable to read --${flag} file ${filePath}: ${detail}`, { cause: error });
  }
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
  const log = options.log ?? console.log;

  if (action === 'fetch') {
    const usage = USAGE.fetch;
    const rootPath = requireStringArg(args, 'root', usage);
    const expectedRootSha256 = readOptionalSha256Arg(args, 'root-sha256', usage);
    if (expectedRootSha256 === undefined) {
      throw new Error(`Usage: ${usage} (missing required --root-sha256)`);
    }
    const mirrorsPath = requireStringArg(args, 'mirrors', usage);
    const kind = requireFetchKind(args, usage);
    const path = requireStringArg(args, 'path', usage);
    const outputPath = requireStringArg(args, 'output', usage);
    const previousMirrorsPath = readOptionalStringArg(args, 'previous-mirrors', usage);
    const expectedSha256 = readOptionalSha256Arg(args, 'sha256', usage);
    const expectedLength = readOptionalIntegerArg(args, 'length', usage, {
      min: 0,
      max: TUF_MIRROR_FETCH_MAX_BYTES,
    });
    const maxBytes = readOptionalIntegerArg(args, 'max-bytes', usage, {
      min: 1,
      max: TUF_MIRROR_FETCH_MAX_BYTES,
    });
    const timeoutMs = readOptionalIntegerArg(args, 'timeout-ms', usage, {
      min: 1,
      max: TUF_MIRROR_FETCH_MAX_TIMEOUT_MS,
    });
    const effectiveMaxBytes = maxBytes ?? TUF_MIRROR_FETCH_DEFAULT_MAX_BYTES;
    if (expectedLength !== undefined && expectedLength > effectiveMaxBytes) {
      throw new Error(
        `Usage: ${usage} (--length must be between 0 and ${effectiveMaxBytes})`,
      );
    }
    const repositoryId = readOptionalRepositoryId(args, usage);
    const now = readOptionalNowArg(args, usage);
    const root = await readTufFetchInputFile(rootPath, 'root');
    const mirrors = await readTufFetchInputFile(mirrorsPath, 'mirrors');
    const previousMirrors =
      previousMirrorsPath !== undefined
        ? await readTufFetchInputFile(previousMirrorsPath, 'previous-mirrors')
        : undefined;

    const result = await fetchTufMirrorResource({
      root,
      mirrors,
      expected_root_sha256: expectedRootSha256,
      kind,
      path,
      ...(previousMirrors !== undefined ? { previous_mirrors: previousMirrors } : {}),
      ...(repositoryId !== undefined ? { repository_id: repositoryId } : {}),
      ...(now !== undefined ? { now } : {}),
      ...(expectedSha256 !== undefined ? { expected_sha256: expectedSha256 } : {}),
      ...(expectedLength !== undefined ? { expected_length: expectedLength } : {}),
      ...(maxBytes !== undefined ? { max_bytes: maxBytes } : {}),
      ...(timeoutMs !== undefined ? { timeout_ms: timeoutMs } : {}),
      ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
    });
    const summary: Record<string, unknown> = { ...result, output: outputPath };
    delete summary['bytes'];
    if (!result.fetched) {
      log(serializeTufFetchSummary(summary));
      throw new Error(`TUF mirror fetch failed: ${result.reason}`);
    }
    const tempOutputPath = `${outputPath}.${randomUUID()}.tmp`;
    try {
      await writeFile(tempOutputPath, result.bytes, { flag: 'wx' });
      await rename(tempOutputPath, outputPath);
    } catch (error) {
      await rm(tempOutputPath, { force: true }).catch(() => {
        // Best-effort temp cleanup; the write failure is authoritative.
      });
      const detail = error instanceof Error ? error.message : String(error);
      throw new Error(`Unable to write --output file ${outputPath}: ${detail}`, { cause: error });
    }
    log(serializeTufFetchSummary(summary));
    return summary;
  }

  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });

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
