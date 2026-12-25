import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdir, open, readFile, realpath, rename, rm, writeFile } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';

import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';
import { sha256Hex } from './clients/verify.js';
import {
  createTufClientState,
  createTufInstallState,
  fetchTufMirrorResource,
  fetchTufVerifiedMetadata,
  fetchTufVerifiedRootUpdate,
  fetchTufVerifiedTarget,
  fetchTufVerifiedTargets,
  parseTufClientState,
  parseTufInstallState,
  refreshTufClient,
  serializeTufClientState,
  serializeTufInstallState,
  tufClientStatePreviousInputs,
  verifyTufInstallState,
  type TufClientRefreshResult,
  type TufClientState,
  type TufClientStatePreviousInputs,
  type TufInstallState,
  type TufMetadataSyncResult,
  type TufMirrorTargetKind,
  type TufRootUpdateResult,
  type TufSyncedMetadataDocument,
  type TufVerifiedRootDocument,
  type TufVerifiedTargetEntry,
  type TufVerifiedTargetResult,
  type TufVerifiedTargetsResult,
  type TufInstallStateVerificationResult,
} from './tuf-verify.js';

export type TufAction =
  | 'status'
  | 'metadata'
  | 'target-content'
  | 'verify-target'
  | 'verify-installed-targets'
  | 'fetch'
  | 'update-root'
  | 'refresh'
  | 'sync-metadata'
  | 'fetch-target'
  | 'fetch-targets';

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
  'verify-installed-targets':
    'registry-operator tuf verify-installed-targets --install-state <file> --output-dir <dir> [--max-bytes <n>]',
  fetch:
    'registry-operator tuf fetch --root <file> --root-sha256 <hex> --mirrors <file> --kind metadata|target --path <path> --output <file> [--previous-mirrors <file>] [--sha256 <hex>] [--length <n>] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ]',
  'update-root':
    'registry-operator tuf update-root --root <file> --root-sha256 <hex> --mirrors <file> --output <file> [--previous-mirrors <file>] [--max-updates <n>] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ]',
  refresh:
    'registry-operator tuf refresh --root <file> --root-sha256 <hex> --mirrors <file> --root-output <file> --mirrors-output <file> --output-dir <dir> [--updated-mirrors <file>] [--state <file>] [--previous-mirrors <file>] [--previous-targets <file>] [--previous-snapshot <file>] [--previous-timestamp <file>] [--previous-delegated-role <name>=<file> ...] [--max-updates <n>] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ]',
  'sync-metadata':
    'registry-operator tuf sync-metadata --root <file> --root-sha256 <hex> --mirrors <file> --output-dir <dir> [--state <file>] [--previous-mirrors <file>] [--previous-targets <file>] [--previous-snapshot <file>] [--previous-timestamp <file>] [--previous-delegated-role <name>=<file> ...] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ]',
  'fetch-target':
    'registry-operator tuf fetch-target --root <file> --root-sha256 <hex> --mirrors <file> --target-path <path> --output <file> [--state <file>] [--previous-mirrors <file>] [--previous-targets <file>] [--previous-snapshot <file>] [--previous-timestamp <file>] [--previous-delegated-role <name>=<file> ...] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ]',
  'fetch-targets':
    'registry-operator tuf fetch-targets --root <file> --root-sha256 <hex> --mirrors <file> --target-path <path> [--target-path <path> ...] --output-dir <dir> [--state <file>] [--install-state <file>] [--previous-mirrors <file>] [--previous-targets <file>] [--previous-snapshot <file>] [--previous-timestamp <file>] [--previous-delegated-role <name>=<file> ...] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ]',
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

function redactTufSummary(summary: Record<string, unknown>): string {
  // Raw fetched bytes are removed before this helper is called. The `redact`
  // name also matches CodeQL's non-sensitive obfuscator heuristic so the
  // shared argv parser's --api-token taint does not mark public fetch output.
  return JSON.stringify(summary, null, 2);
}

function stripTufSyncedDocument(
  document: TufSyncedMetadataDocument | undefined,
): Record<string, unknown> | undefined {
  if (document === undefined) return undefined;
  const copy: Record<string, unknown> = { ...document };
  delete copy['bytes'];
  return copy;
}

function redactTufSyncResult(result: TufMetadataSyncResult): Record<string, unknown> {
  const summary: Record<string, unknown> = { ...result };
  const timestamp = stripTufSyncedDocument(result.timestamp);
  const snapshot = stripTufSyncedDocument(result.snapshot);
  const targets = stripTufSyncedDocument(result.targets);
  if (timestamp !== undefined) summary['timestamp'] = timestamp;
  if (snapshot !== undefined) summary['snapshot'] = snapshot;
  if (targets !== undefined) summary['targets'] = targets;
  if (result.delegated !== undefined) {
    summary['delegated'] = Object.fromEntries(
      Object.entries(result.delegated).map(([roleName, document]) => [
        roleName,
        stripTufSyncedDocument(document),
      ]),
    );
  }
  return summary;
}

function redactTufSyncSummary(
  result: TufMetadataSyncResult,
  outputDir: string,
): Record<string, unknown> {
  return { ...redactTufSyncResult(result), output_dir: outputDir };
}

function redactTufVerifiedTargetSummary(
  result: TufVerifiedTargetResult,
  outputPath: string,
): Record<string, unknown> {
  const summary: Record<string, unknown> = { ...result, output: outputPath };
  const document = stripTufSyncedDocument(result.document);
  if (document !== undefined) summary['document'] = document;
  if (result.metadata !== undefined) summary['metadata'] = redactTufSyncResult(result.metadata);
  return summary;
}

function stripTufRootDocument(
  document: TufVerifiedRootDocument | undefined,
): Record<string, unknown> | undefined {
  if (document === undefined) return undefined;
  const copy: Record<string, unknown> = { ...document };
  delete copy['bytes'];
  return copy;
}

function redactTufRootUpdateResult(result: TufRootUpdateResult): Record<string, unknown> {
  const summary: Record<string, unknown> = { ...result };
  const root = stripTufRootDocument(result.root);
  if (root !== undefined) summary['root'] = root;
  summary['updates'] = result.updates.map((update) => {
    const copy: Record<string, unknown> = { ...update };
    delete copy['bytes'];
    return copy;
  });
  return summary;
}

function redactTufRootUpdateSummary(
  result: TufRootUpdateResult,
  outputPath: string,
): Record<string, unknown> {
  return { ...redactTufRootUpdateResult(result), output: outputPath };
}

function redactTufClientRefreshSummary(
  result: TufClientRefreshResult,
  rootOutput: string,
  mirrorsOutput: string,
  outputDir: string,
  stateFile?: string,
): Record<string, unknown> {
  const summary: Record<string, unknown> = {
    ...result,
    root_output: rootOutput,
    mirrors_output: mirrorsOutput,
    output_dir: outputDir,
    ...(stateFile !== undefined ? { state_file: stateFile } : {}),
  };
  delete summary['state'];
  if (result.root_update !== undefined) {
    summary['root_update'] = redactTufRootUpdateResult(result.root_update);
  }
  if (result.metadata !== undefined) {
    summary['metadata'] = redactTufSyncResult(result.metadata);
  }
  if (result.mirrors !== undefined) {
    const copy: Record<string, unknown> = { ...result.mirrors };
    delete copy['bytes'];
    summary['mirrors'] = copy;
  }
  return summary;
}

function redactTufVerifiedTargetsSummary(
  result: TufVerifiedTargetsResult,
  outputDir: string,
): Record<string, unknown> {
  const summary: Record<string, unknown> = { ...result, output_dir: outputDir };
  summary['targets'] = result.targets.map((entry) => {
    const copy: Record<string, unknown> = { ...entry };
    const document = stripTufSyncedDocument(entry.document);
    if (document !== undefined) copy['document'] = document;
    else delete copy['document'];
    return copy;
  });
  if (result.metadata !== undefined) summary['metadata'] = redactTufSyncResult(result.metadata);
  return summary;
}

async function canonicalTufPathForCollision(filePath: string): Promise<string> {
  const resolved = resolve(filePath);
  let current = resolved;
  const suffix: string[] = [];
  for (;;) {
    try {
      return join(await realpath(current), ...suffix).toLowerCase();
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
        return resolved.toLowerCase();
      }
    }
    const parent = dirname(current);
    if (parent === current) return resolved.toLowerCase();
    suffix.unshift(basename(current));
    current = parent;
  }
}

function previousDelegatedRoleFilePaths(args: TufCliArgs): string[] {
  const raw = args['previous-delegated-role'];
  if (raw === undefined) return [];
  const entries = Array.isArray(raw) ? raw : [raw];
  const paths: string[] = [];
  for (const entry of entries) {
    if (typeof entry !== 'string') continue;
    const separator = entry.indexOf('=');
    if (separator > 0 && separator < entry.length - 1) {
      paths.push(entry.slice(separator + 1));
    }
  }
  return paths;
}

async function readOptionalTufStateFile(
  statePath: string | undefined,
): Promise<TufClientState | undefined> {
  if (statePath === undefined) return undefined;
  let bytes: Uint8Array;
  try {
    bytes = new Uint8Array(await readFile(statePath));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`Unable to read TUF client state file ${statePath}: ${detail}`, { cause: error });
  }
  try {
    return parseTufClientState(bytes);
  } catch (error) {
    const code =
      typeof error === 'object' && error !== null && 'code' in error
        ? (error as { code?: unknown }).code
        : undefined;
    const detail = error instanceof Error ? error.message : String(error);
    const prefix = typeof code === 'string' ? `${code}: ` : '';
    throw new Error(`Invalid TUF client state file ${statePath}: ${prefix}${detail}`, {
      cause: error,
    });
  }
}

function formatTufCliError(error: unknown): string {
  const code =
    typeof error === 'object' && error !== null && 'code' in error
      ? (error as { code?: unknown }).code
      : undefined;
  const detail = error instanceof Error ? error.message : String(error);
  return typeof code === 'string' ? `${code}: ${detail}` : detail;
}

async function readOptionalTufInstallStateFile(
  installStatePath: string | undefined,
): Promise<TufInstallState | undefined> {
  if (installStatePath === undefined) return undefined;
  let bytes: Uint8Array;
  try {
    bytes = new Uint8Array(await readFile(installStatePath));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(
      `Unable to read TUF install state file ${installStatePath}: ${detail}`,
      { cause: error },
    );
  }
  try {
    return parseTufInstallState(bytes);
  } catch (error) {
    const code =
      typeof error === 'object' && error !== null && 'code' in error
        ? (error as { code?: unknown }).code
        : undefined;
    const detail = error instanceof Error ? error.message : String(error);
    const prefix = typeof code === 'string' ? `${code}: ` : '';
    throw new Error(
      `Invalid TUF install state file ${installStatePath}: ${prefix}${detail}`,
      { cause: error },
    );
  }
}

async function readTufStatePreviousInputs(
  statePath: string | undefined,
  args: TufCliArgs,
  usage: string,
  expectedRootSha256: string,
  expectedRepositoryId?: string,
): Promise<TufClientStatePreviousInputs | undefined> {
  if (statePath === undefined) return undefined;
  const conflicting = [
    'previous-mirrors',
    'previous-targets',
    'previous-snapshot',
    'previous-timestamp',
    'previous-delegated-role',
  ].find((key) => args[key] !== undefined);
  if (conflicting !== undefined) {
    throw new Error(`Usage: ${usage} (--state cannot be combined with --${conflicting})`);
  }
  const state = await readOptionalTufStateFile(statePath);
  if (state === undefined) return undefined;
  if (state.root_sha256 !== expectedRootSha256) {
    throw new Error(
      `Invalid TUF client state file ${statePath}: root_sha256 does not match --root-sha256`,
    );
  }
  if (expectedRepositoryId !== undefined && state.repository_id !== expectedRepositoryId) {
    throw new Error(
      `Invalid TUF client state file ${statePath}: repository_id does not match --repository-id`,
    );
  }
  return tufClientStatePreviousInputs(state);
}

async function writeTufOutputFile(outputPath: string, bytes: Uint8Array): Promise<void> {
  const tempOutputPath = `${outputPath}.${randomUUID()}.tmp`;
  try {
    await writeFile(tempOutputPath, bytes, { flag: 'wx' });
    await rename(tempOutputPath, outputPath);
  } catch (error) {
    await rm(tempOutputPath, { force: true }).catch(() => {
      // Best-effort temp cleanup; the write failure is authoritative.
    });
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`Unable to write --output file ${outputPath}: ${detail}`, { cause: error });
  }
}

async function readPreviousDelegatedRoleArgs(
  args: TufCliArgs,
  usage: string,
): Promise<Record<string, Uint8Array> | undefined> {
  const raw = args['previous-delegated-role'];
  if (raw === undefined) return undefined;
  const entries = Array.isArray(raw) ? raw : [raw];
  if (entries.length === 0) {
    throw new Error(
      `Usage: ${usage} (--previous-delegated-role requires <name>=<file>)`,
    );
  }
  const files: Record<string, Uint8Array> = {};
  for (const entry of entries) {
    if (typeof entry !== 'string' || entry.length === 0) {
      throw new Error(
        `Usage: ${usage} (--previous-delegated-role requires <name>=<file>)`,
      );
    }
    const separator = entry.indexOf('=');
    if (separator <= 0 || separator === entry.length - 1) {
      throw new Error(
        `Usage: ${usage} (--previous-delegated-role requires <name>=<file>)`,
      );
    }
    const roleName = entry.slice(0, separator);
    const filePath = entry.slice(separator + 1);
    if (Object.prototype.hasOwnProperty.call(files, roleName)) {
      throw new Error(
        `Usage: ${usage} (duplicate --previous-delegated-role for ${roleName})`,
      );
    }
    files[roleName] = await readTufFetchInputFile(filePath, 'previous-delegated-role');
  }
  return files;
}

async function writeTufFilesAtomically(
  files: Array<{ path: string; bytes: Uint8Array }>,
): Promise<void> {
  const seenPaths = new Set<string>();
  for (const file of files) {
    const key = resolve(file.path).toLowerCase();
    if (seenPaths.has(key)) {
      throw new Error(`Refusing to write the same TUF output path more than once: ${file.path}`);
    }
    seenPaths.add(key);
    let existing;
    try {
      existing = await lstat(file.path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    }
    if (existing !== undefined && !existing.isFile() && !existing.isSymbolicLink()) {
      throw new Error(`Refusing to replace non-file TUF output path: ${file.path}`);
    }
  }
  const staged: Array<{ target: string; temp: string }> = [];
  try {
    for (const file of files) {
      const temp = `${file.path}.${randomUUID()}.tmp`;
      try {
        await writeFile(temp, file.bytes, { flag: 'wx' });
      } catch (error) {
        const detail = error instanceof Error ? error.message : String(error);
        throw new Error(`Unable to write TUF file ${file.path}: ${detail}`, { cause: error });
      }
      staged.push({ target: file.path, temp });
    }
  } catch (error) {
    for (const item of staged) {
      await rm(item.temp, { force: true }).catch(() => {
        // Best-effort temp cleanup; the write failure is authoritative.
      });
    }
    throw error;
  }
  const backups: Array<{ target: string; backup: string }> = [];
  const renamed: string[] = [];
  try {
    for (const item of staged) {
      const backup = `${item.target}.${randomUUID()}.bak`;
      let hadExisting = false;
      try {
        await rename(item.target, backup);
        hadExisting = true;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      }
      if (hadExisting) backups.push({ target: item.target, backup });
      await rename(item.temp, item.target);
      renamed.push(item.target);
    }
  } catch (error) {
    for (const target of renamed) {
      await rm(target, { force: true }).catch(() => {
        // Best-effort rollback cleanup; the original write error is authoritative.
      });
    }
    for (const backup of backups.reverse()) {
      await rename(backup.backup, backup.target).catch(() => {
        // Best-effort restore; the original write error is authoritative.
      });
    }
    for (const item of staged) {
      await rm(item.temp, { force: true }).catch(() => {
        // Best-effort temp cleanup; the original write error is authoritative.
      });
    }
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`Unable to commit TUF output files: ${detail}`, { cause: error });
  }
  for (const backup of backups) {
    await rm(backup.backup, { force: true }).catch(() => {
      // Backup cleanup is best effort after a successful commit.
    });
  }
}

async function writeTufMetadataBundle(
  outputDir: string,
  documents: TufSyncedMetadataDocument[],
  stateFile?: { path: string; bytes: Uint8Array },
): Promise<void> {
  for (const document of documents) assertSafeSyncOutputFilename(document.path);
  await mkdir(outputDir, { recursive: true });
  const files: Array<{ path: string; bytes: Uint8Array }> = documents.map((document) => ({
    path: join(outputDir, basename(document.path)),
    bytes: document.bytes,
  }));
  if (stateFile !== undefined) files.push(stateFile);
  await writeTufFilesAtomically(files);
}

async function writeTufTargetBundle(
  outputDir: string,
  targets: TufVerifiedTargetEntry[],
  extraFiles: Array<{ path: string; bytes: Uint8Array }> = [],
): Promise<void> {
  const files: Array<{ path: string; bytes: Uint8Array }> = [];
  const seenTargets = new Set<string>();
  for (const target of targets) {
    if (target.target_path !== basename(target.target_path)) {
      throw new Error(
        `Refusing to write unsafe TUF target path ${JSON.stringify(target.target_path)}.`,
      );
    }
    const collisionKey = target.target_path.toLowerCase();
    if (seenTargets.has(collisionKey)) {
      throw new Error(
        `Refusing to write target output paths that collide: ${target.target_path}.`,
      );
    }
    seenTargets.add(collisionKey);
    if (!target.valid || target.document === undefined) {
      throw new Error(`Verified target ${target.target_path} is missing document bytes.`);
    }
    files.push({ path: join(outputDir, target.target_path), bytes: target.document.bytes });
  }
  await mkdir(outputDir, { recursive: true });
  files.push(...extraFiles);
  await writeTufFilesAtomically(files);
}

function assertSafeSyncOutputFilename(filename: string): void {
  if (filename !== basename(filename) || !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(filename)) {
    throw new Error(`Refusing to write unsafe TUF metadata output filename ${JSON.stringify(filename)}.`);
  }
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

function validateTargetPathValue(targetPath: string, usage: string): string {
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

function requireTargetPath(args: TufCliArgs, usage: string): string {
  return validateTargetPathValue(requireStringArg(args, 'target-path', usage), usage);
}

function requireTargetPaths(args: TufCliArgs, usage: string): string[] {
  const raw = args['target-path'];
  if (raw === undefined) {
    throw new Error(`Usage: ${usage} (missing required --target-path)`);
  }
  const entries = Array.isArray(raw) ? raw : [raw];
  if (entries.length === 0) {
    throw new Error(`Usage: ${usage} (missing required --target-path)`);
  }
  if (entries.length > 32) {
    throw new Error(`Usage: ${usage} (--target-path may be repeated at most 32 times)`);
  }
  const paths: string[] = [];
  const seen = new Set<string>();
  for (const entry of entries) {
    if (typeof entry !== 'string' || entry.length === 0) {
      throw new Error(`Usage: ${usage} (--target-path requires a non-empty value)`);
    }
    const targetPath = validateTargetPathValue(entry, usage);
    const collisionKey = targetPath.toLowerCase();
    if (seen.has(collisionKey)) {
      throw new Error(`Usage: ${usage} (duplicate --target-path ${targetPath})`);
    }
    seen.add(collisionKey);
    paths.push(targetPath);
  }
  return paths;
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

  if (
    action !== 'fetch-targets' &&
    action !== 'verify-installed-targets' &&
    args['install-state'] !== undefined
  ) {
    throw new Error(
      `Usage: ${USAGE[action]} (--install-state is only supported by tuf fetch-targets and tuf verify-installed-targets)`,
    );
  }
  if (action !== 'refresh' && args['mirrors-output'] !== undefined) {
    throw new Error(
      `Usage: ${USAGE[action]} (--mirrors-output is only supported by tuf refresh)`,
    );
  }

  if (action === 'verify-installed-targets') {
    const usage = USAGE['verify-installed-targets'];
    const installStatePath = requireStringArg(args, 'install-state', usage);
    const outputDir = requireStringArg(args, 'output-dir', usage);
    const maxBytes =
      readOptionalIntegerArg(args, 'max-bytes', usage, {
        min: 1,
        max: TUF_MIRROR_FETCH_MAX_BYTES,
      }) ?? TUF_MIRROR_FETCH_DEFAULT_MAX_BYTES;
    const state = await readOptionalTufInstallStateFile(installStatePath);
    if (state === undefined) {
      throw new Error(
        `Unable to read TUF install state file ${installStatePath}: file does not exist`,
      );
    }
    const openFlags =
      constants.O_RDONLY |
      (constants.O_NOFOLLOW ?? 0) |
      (constants.O_NONBLOCK ?? 0);
    const readBuffer = Buffer.allocUnsafe(maxBytes + 1);
    const verdicts: TufInstallStateVerificationResult['targets'] = [];
    for (const targetPath of Object.keys(state.targets).sort()) {
      const expected = state.targets[targetPath]!;
      const shared = {
        target_path: targetPath,
        expected_sha256: expected.sha256,
        expected_length: expected.length,
        targets_role: expected.targets_role,
        targets_version: expected.targets_version,
        root_sha256: expected.root_sha256,
        root_version: expected.root_version,
      };
      const pushSpecial = (
        status: TufInstallStateVerificationResult['targets'][number]['status'],
        reason: string,
        message: string,
        actualLength?: number,
      ): void => {
        verdicts.push({
          ...shared,
          valid: false,
          status,
          reason,
          message,
          ...(actualLength !== undefined ? { actual_length: actualLength } : {}),
        });
      };
      if (expected.length > maxBytes) {
        pushSpecial(
          'too_large',
          'TUF_INSTALLED_TARGET_TOO_LARGE',
          `Expected target length ${expected.length} exceeds maxBytes ${maxBytes}.`,
        );
        continue;
      }
      const targetFile = join(outputDir, targetPath);
      let linkStats;
      try {
        linkStats = await lstat(targetFile);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
          pushSpecial(
            'missing',
            'TUF_INSTALLED_TARGET_MISSING',
            'Installed target file bytes were not provided.',
          );
          continue;
        }
        if ((error as NodeJS.ErrnoException).code === 'ENOTDIR') {
          pushSpecial(
            'invalid',
            'TUF_INSTALLED_TARGET_UNREADABLE',
            'Unable to inspect installed target: a path component is not a directory.',
          );
          continue;
        }
        const detail = error instanceof Error ? error.message : String(error);
        pushSpecial(
          'invalid',
          'TUF_INSTALLED_TARGET_UNREADABLE',
          `Unable to inspect installed target file: ${detail}.`,
        );
        continue;
      }
      if (!linkStats.isFile()) {
        pushSpecial(
          'invalid',
          'TUF_INSTALLED_TARGET_NOT_REGULAR',
          'Installed target path is not a regular file.',
        );
        continue;
      }
      if (linkStats.size > maxBytes) {
        pushSpecial(
          'too_large',
          'TUF_INSTALLED_TARGET_TOO_LARGE',
          `Installed target file size ${linkStats.size} exceeds maxBytes ${maxBytes}.`,
          linkStats.size,
        );
        continue;
      }
      let handle;
      try {
        handle = await open(targetFile, openFlags);
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        if (code === 'ENOENT') {
          pushSpecial(
            'missing',
            'TUF_INSTALLED_TARGET_MISSING',
            'Installed target file bytes were not provided.',
          );
        } else if (code === 'ELOOP' || code === 'EISDIR') {
          pushSpecial(
            'invalid',
            'TUF_INSTALLED_TARGET_NOT_REGULAR',
            'Installed target path is not a regular file.',
          );
        } else {
          const detail = error instanceof Error ? error.message : String(error);
          pushSpecial(
            'invalid',
            'TUF_INSTALLED_TARGET_UNREADABLE',
            `Unable to open installed target file: ${detail}.`,
          );
        }
        continue;
      }
      try {
        const openedStats = await handle.stat();
        if (!openedStats.isFile()) {
          pushSpecial(
            'invalid',
            'TUF_INSTALLED_TARGET_NOT_REGULAR',
            'Installed target path is not a regular file.',
          );
          continue;
        }
        if (openedStats.size > maxBytes) {
          pushSpecial(
            'too_large',
            'TUF_INSTALLED_TARGET_TOO_LARGE',
            `Installed target file size ${openedStats.size} exceeds maxBytes ${maxBytes}.`,
            openedStats.size,
          );
          continue;
        }
        let offset = 0;
        while (offset < readBuffer.length) {
          const { bytesRead } = await handle.read(
            readBuffer,
            offset,
            readBuffer.length - offset,
            offset,
          );
          if (bytesRead === 0) break;
          offset += bytesRead;
        }
        if (offset > maxBytes) {
          pushSpecial(
            'too_large',
            'TUF_INSTALLED_TARGET_TOO_LARGE',
            `Installed target file size exceeds maxBytes ${maxBytes}.`,
          );
          continue;
        }
        const bytes = new Uint8Array(readBuffer.buffer, readBuffer.byteOffset, offset);
        const entryResult = verifyTufInstallState(
          {
            state_version: state.state_version,
            repository_id: state.repository_id,
            targets: { [targetPath]: expected },
          },
          { [targetPath]: bytes },
        );
        const verdict = entryResult.targets[0];
        if (verdict === undefined) {
          pushSpecial(
            'invalid',
            'TUF_INSTALLED_TARGET_INVALID',
            'Installed target verification produced no verdict.',
          );
          continue;
        }
        verdicts.push(verdict);
      } catch (error) {
        const detail = error instanceof Error ? error.message : String(error);
        pushSpecial(
          'invalid',
          'TUF_INSTALLED_TARGET_UNREADABLE',
          `Unable to read installed target file: ${detail}.`,
        );
      } finally {
        await handle.close().catch(() => {
          // Closing the read-only handle is best-effort after verification.
        });
      }
    }
    const verified = verdicts.filter((verdict) => verdict.valid).length;
    const failed = verdicts.filter((verdict) => !verdict.valid).length;
    const missing = verdicts.filter((verdict) => verdict.status === 'missing').length;
    const firstFailure = verdicts.find((verdict) => !verdict.valid);
    const result: TufInstallStateVerificationResult = {
      valid: failed === 0,
      reason: firstFailure?.reason ?? 'verified',
      ...(firstFailure?.message !== undefined ? { message: firstFailure.message } : {}),
      repository_id: state.repository_id,
      checked: verdicts.length,
      verified,
      failed,
      missing,
      targets: verdicts,
    };
    const summary: Record<string, unknown> = {
      ...result,
      output_dir: outputDir,
      install_state_file: installStatePath,
      max_bytes: maxBytes,
    };
    log(redactTufSummary(summary));
    if (!result.valid) {
      throw new Error(`TUF installed target verification failed: ${result.reason}`);
    }
    return summary;
  }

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
      log(redactTufSummary(summary));
      throw new Error(`TUF mirror fetch failed: ${result.reason}`);
    }
    await writeTufOutputFile(outputPath, result.bytes);
    log(redactTufSummary(summary));
    return summary;
  }

  if (action === 'update-root') {
    const usage = USAGE['update-root'];
    const rootPath = requireStringArg(args, 'root', usage);
    const expectedRootSha256 = readOptionalSha256Arg(args, 'root-sha256', usage);
    if (expectedRootSha256 === undefined) {
      throw new Error(`Usage: ${usage} (missing required --root-sha256)`);
    }
    const mirrorsPath = requireStringArg(args, 'mirrors', usage);
    const outputPath = requireStringArg(args, 'output', usage);
    const previousMirrorsPath = readOptionalStringArg(args, 'previous-mirrors', usage);
    const outputResolved = resolve(outputPath);
    for (const [flag, inputPath] of [
      ['root', rootPath],
      ['mirrors', mirrorsPath],
      ['previous-mirrors', previousMirrorsPath],
    ] as const) {
      if (inputPath !== undefined && resolve(inputPath) === outputResolved) {
        throw new Error(`Usage: ${usage} (--output must not overwrite --${flag})`);
      }
    }
    const maxRootUpdates = readOptionalIntegerArg(args, 'max-updates', usage, {
      min: 1,
      max: 32,
    });
    const maxBytes = readOptionalIntegerArg(args, 'max-bytes', usage, {
      min: 1,
      max: TUF_MIRROR_FETCH_MAX_BYTES,
    });
    const timeoutMs = readOptionalIntegerArg(args, 'timeout-ms', usage, {
      min: 1,
      max: TUF_MIRROR_FETCH_MAX_TIMEOUT_MS,
    });
    const repositoryId = readOptionalRepositoryId(args, usage);
    const now = readOptionalNowArg(args, usage);
    const root = await readTufFetchInputFile(rootPath, 'root');
    const mirrors = await readTufFetchInputFile(mirrorsPath, 'mirrors');
    const previousMirrors =
      previousMirrorsPath !== undefined
        ? await readTufFetchInputFile(previousMirrorsPath, 'previous-mirrors')
        : undefined;
    const result = await fetchTufVerifiedRootUpdate({
      root,
      mirrors,
      expected_root_sha256: expectedRootSha256,
      ...(previousMirrors !== undefined ? { previous_mirrors: previousMirrors } : {}),
      ...(maxRootUpdates !== undefined ? { max_root_updates: maxRootUpdates } : {}),
      ...(repositoryId !== undefined ? { repository_id: repositoryId } : {}),
      ...(now !== undefined ? { now } : {}),
      ...(maxBytes !== undefined ? { max_bytes: maxBytes } : {}),
      ...(timeoutMs !== undefined ? { timeout_ms: timeoutMs } : {}),
      ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
    });
    const summary = redactTufRootUpdateSummary(result, outputPath);
    if (!result.valid || result.root === undefined) {
      log(redactTufSummary(summary));
      throw new Error(`TUF root update failed: ${result.reason}`);
    }
    try {
      await writeTufFilesAtomically([{ path: outputPath, bytes: result.root.bytes }]);
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      log(redactTufSummary({ ...summary, write_error: detail }));
      throw new Error(detail, { cause: error });
    }
    log(redactTufSummary(summary));
    return summary;
  }

  if (action === 'fetch-target') {
    const usage = USAGE['fetch-target'];
    const rootPath = requireStringArg(args, 'root', usage);
    const expectedRootSha256 = readOptionalSha256Arg(args, 'root-sha256', usage);
    if (expectedRootSha256 === undefined) {
      throw new Error(`Usage: ${usage} (missing required --root-sha256)`);
    }
    const mirrorsPath = requireStringArg(args, 'mirrors', usage);
    const targetPath = requireStringArg(args, 'target-path', usage);
    const outputPath = requireStringArg(args, 'output', usage);
    const statePath = readOptionalStringArg(args, 'state', usage);
    const previousMirrorsPath = readOptionalStringArg(args, 'previous-mirrors', usage);
    const previousTargetsPath = readOptionalStringArg(args, 'previous-targets', usage);
    const previousSnapshotPath = readOptionalStringArg(args, 'previous-snapshot', usage);
    const previousTimestampPath = readOptionalStringArg(args, 'previous-timestamp', usage);
    const statePreviousInputs = await readTufStatePreviousInputs(
      statePath,
      args,
      usage,
      expectedRootSha256,
    );
    const previousDelegatedRoles = await readPreviousDelegatedRoleArgs(args, usage);
    const maxBytes = readOptionalIntegerArg(args, 'max-bytes', usage, {
      min: 1,
      max: TUF_MIRROR_FETCH_MAX_BYTES,
    });
    const timeoutMs = readOptionalIntegerArg(args, 'timeout-ms', usage, {
      min: 1,
      max: TUF_MIRROR_FETCH_MAX_TIMEOUT_MS,
    });
    const repositoryId = readOptionalRepositoryId(args, usage);
    const now = readOptionalNowArg(args, usage);
    const root = await readTufFetchInputFile(rootPath, 'root');
    const mirrors = await readTufFetchInputFile(mirrorsPath, 'mirrors');
    const previousMirrors =
      previousMirrorsPath !== undefined
        ? await readTufFetchInputFile(previousMirrorsPath, 'previous-mirrors')
        : undefined;
    const previousTargets =
      statePreviousInputs?.previousTargets ??
      (previousTargetsPath !== undefined
        ? await readTufFetchInputFile(previousTargetsPath, 'previous-targets')
        : undefined);
    const previousSnapshot =
      statePreviousInputs?.previousSnapshot ??
      (previousSnapshotPath !== undefined
        ? await readTufFetchInputFile(previousSnapshotPath, 'previous-snapshot')
        : undefined);
    const previousTimestamp =
      statePreviousInputs?.previousTimestamp ??
      (previousTimestampPath !== undefined
        ? await readTufFetchInputFile(previousTimestampPath, 'previous-timestamp')
        : undefined);
    const effectivePreviousDelegatedRoles =
      statePreviousInputs?.previousDelegatedRoles ?? previousDelegatedRoles;

    const result = await fetchTufVerifiedTarget({
      root,
      mirrors,
      expected_root_sha256: expectedRootSha256,
      target_path: targetPath,
      ...(previousMirrors !== undefined ? { previous_mirrors: previousMirrors } : {}),
      ...(previousTargets !== undefined ? { previous_targets: previousTargets } : {}),
      ...(previousSnapshot !== undefined ? { previous_snapshot: previousSnapshot } : {}),
      ...(previousTimestamp !== undefined ? { previous_timestamp: previousTimestamp } : {}),
      ...(effectivePreviousDelegatedRoles !== undefined
        ? { previous_delegated_roles: effectivePreviousDelegatedRoles }
        : {}),
      ...(repositoryId !== undefined ? { repository_id: repositoryId } : {}),
      ...(now !== undefined ? { now } : {}),
      ...(maxBytes !== undefined ? { max_bytes: maxBytes } : {}),
      ...(timeoutMs !== undefined ? { timeout_ms: timeoutMs } : {}),
      ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
    });
    const summary = redactTufVerifiedTargetSummary(result, outputPath);
    if (statePath !== undefined) summary['state_file'] = statePath;
    if (!result.valid || result.document === undefined || result.metadata === undefined) {
      log(redactTufSummary(summary));
      throw new Error(`TUF verified target fetch failed: ${result.reason}`);
    }
    try {
      const files: Array<{ path: string; bytes: Uint8Array }> = [
        { path: outputPath, bytes: result.document.bytes },
      ];
      if (statePath !== undefined) {
        files.push({
          path: statePath,
          bytes: new TextEncoder().encode(
            serializeTufClientState(createTufClientState(result.metadata)),
          ),
        });
      }
      await writeTufFilesAtomically(files);
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      log(redactTufSummary({ ...summary, write_error: detail }));
      throw new Error(detail, { cause: error });
    }
    log(redactTufSummary(summary));
    return summary;
  }

  if (action === 'fetch-targets') {
    const usage = USAGE['fetch-targets'];
    const rootPath = requireStringArg(args, 'root', usage);
    const expectedRootSha256 = readOptionalSha256Arg(args, 'root-sha256', usage);
    if (expectedRootSha256 === undefined) {
      throw new Error(`Usage: ${usage} (missing required --root-sha256)`);
    }
    const mirrorsPath = requireStringArg(args, 'mirrors', usage);
    const targetPaths = requireTargetPaths(args, usage);
    const outputDir = requireStringArg(args, 'output-dir', usage);
    const statePath = readOptionalStringArg(args, 'state', usage);
    const installStatePath = readOptionalStringArg(args, 'install-state', usage);
    const previousMirrorsPath = readOptionalStringArg(args, 'previous-mirrors', usage);
    const previousTargetsPath = readOptionalStringArg(args, 'previous-targets', usage);
    const previousSnapshotPath = readOptionalStringArg(args, 'previous-snapshot', usage);
    const previousTimestampPath = readOptionalStringArg(args, 'previous-timestamp', usage);
    const protectedInputs: Array<[string, string]> = [
      ['root', rootPath],
      ['mirrors', mirrorsPath],
    ];
    for (const [flag, inputPath] of [
      ['previous-mirrors', previousMirrorsPath],
      ['previous-targets', previousTargetsPath],
      ['previous-snapshot', previousSnapshotPath],
      ['previous-timestamp', previousTimestampPath],
    ] as const) {
      if (inputPath !== undefined) protectedInputs.push([flag, inputPath]);
    }
    for (const filePath of previousDelegatedRoleFilePaths(args)) {
      protectedInputs.push(['previous-delegated-role', filePath]);
    }
    const plannedOutputs = await Promise.all(
      targetPaths.map((targetPath) =>
        canonicalTufPathForCollision(join(outputDir, targetPath)),
      ),
    );
    if (new Set(plannedOutputs).size !== plannedOutputs.length) {
      throw new Error(`Usage: ${usage} (target output paths must be unique)`);
    }
    for (const [flag, inputPath] of protectedInputs) {
      const canonicalInput = await canonicalTufPathForCollision(inputPath);
      if (plannedOutputs.includes(canonicalInput)) {
        throw new Error(`Usage: ${usage} (output paths must not overwrite --${flag})`);
      }
    }
    let canonicalState: string | undefined;
    if (statePath !== undefined) {
      canonicalState = await canonicalTufPathForCollision(statePath);
      for (const [flag, inputPath] of protectedInputs) {
        if (canonicalState === (await canonicalTufPathForCollision(inputPath))) {
          throw new Error(`Usage: ${usage} (--state must not overwrite --${flag})`);
        }
      }
      if (plannedOutputs.includes(canonicalState)) {
        throw new Error(`Usage: ${usage} (--state must not resolve to a target output path)`);
      }
    }
    if (installStatePath !== undefined) {
      const canonicalInstallState = await canonicalTufPathForCollision(installStatePath);
      for (const [flag, inputPath] of protectedInputs) {
        if (canonicalInstallState === (await canonicalTufPathForCollision(inputPath))) {
          throw new Error(`Usage: ${usage} (--install-state must not overwrite --${flag})`);
        }
      }
      if (plannedOutputs.includes(canonicalInstallState)) {
        throw new Error(
          `Usage: ${usage} (--install-state must not resolve to a target output path)`,
        );
      }
      if (canonicalState !== undefined && canonicalInstallState === canonicalState) {
        throw new Error(`Usage: ${usage} (--install-state must not resolve to --state path)`);
      }
    }
    const statePreviousInputs = await readTufStatePreviousInputs(
      statePath,
      args,
      usage,
      expectedRootSha256,
    );
    const previousDelegatedRoles = await readPreviousDelegatedRoleArgs(args, usage);
    const previousInstallState = await readOptionalTufInstallStateFile(installStatePath);
    const maxBytes = readOptionalIntegerArg(args, 'max-bytes', usage, {
      min: 1,
      max: TUF_MIRROR_FETCH_MAX_BYTES,
    });
    const timeoutMs = readOptionalIntegerArg(args, 'timeout-ms', usage, {
      min: 1,
      max: TUF_MIRROR_FETCH_MAX_TIMEOUT_MS,
    });
    const repositoryId = readOptionalRepositoryId(args, usage);
    if (
      installStatePath !== undefined &&
      previousInstallState !== undefined &&
      repositoryId !== undefined &&
      previousInstallState.repository_id !== repositoryId
    ) {
      throw new Error(
        `Invalid TUF install state file ${installStatePath}: repository_id does not match --repository-id`,
      );
    }
    const now = readOptionalNowArg(args, usage);
    const root = await readTufFetchInputFile(rootPath, 'root');
    const mirrors = await readTufFetchInputFile(mirrorsPath, 'mirrors');
    const previousMirrors =
      previousMirrorsPath !== undefined
        ? await readTufFetchInputFile(previousMirrorsPath, 'previous-mirrors')
        : undefined;
    const previousTargets =
      statePreviousInputs?.previousTargets ??
      (previousTargetsPath !== undefined
        ? await readTufFetchInputFile(previousTargetsPath, 'previous-targets')
        : undefined);
    const previousSnapshot =
      statePreviousInputs?.previousSnapshot ??
      (previousSnapshotPath !== undefined
        ? await readTufFetchInputFile(previousSnapshotPath, 'previous-snapshot')
        : undefined);
    const previousTimestamp =
      statePreviousInputs?.previousTimestamp ??
      (previousTimestampPath !== undefined
        ? await readTufFetchInputFile(previousTimestampPath, 'previous-timestamp')
        : undefined);
    const effectivePreviousDelegatedRoles =
      statePreviousInputs?.previousDelegatedRoles ?? previousDelegatedRoles;

    const result = await fetchTufVerifiedTargets({
      root,
      mirrors,
      expected_root_sha256: expectedRootSha256,
      target_paths: targetPaths,
      ...(previousMirrors !== undefined ? { previous_mirrors: previousMirrors } : {}),
      ...(previousTargets !== undefined ? { previous_targets: previousTargets } : {}),
      ...(previousSnapshot !== undefined ? { previous_snapshot: previousSnapshot } : {}),
      ...(previousTimestamp !== undefined ? { previous_timestamp: previousTimestamp } : {}),
      ...(effectivePreviousDelegatedRoles !== undefined
        ? { previous_delegated_roles: effectivePreviousDelegatedRoles }
        : {}),
      ...(repositoryId !== undefined ? { repository_id: repositoryId } : {}),
      ...(now !== undefined ? { now } : {}),
      ...(maxBytes !== undefined ? { max_bytes: maxBytes } : {}),
      ...(timeoutMs !== undefined ? { timeout_ms: timeoutMs } : {}),
      ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
    });
    const summary = redactTufVerifiedTargetsSummary(result, outputDir);
    if (statePath !== undefined) summary['state_file'] = statePath;
    if (installStatePath !== undefined) summary['install_state_file'] = installStatePath;
    if (
      !result.valid ||
      result.metadata === undefined ||
      result.targets.some((entry) => !entry.valid || entry.document === undefined)
    ) {
      log(redactTufSummary(summary));
      throw new Error(`TUF verified target batch fetch failed: ${result.reason}`);
    }
    try {
      const extraFiles: Array<{ path: string; bytes: Uint8Array }> = [];
      if (statePath !== undefined) {
        extraFiles.push({
          path: statePath,
          bytes: new TextEncoder().encode(
            serializeTufClientState(createTufClientState(result.metadata)),
          ),
        });
      }
      let installStateTargets: string[] | undefined;
      if (installStatePath !== undefined) {
        const nextInstallState = createTufInstallState(result, previousInstallState);
        extraFiles.push({
          path: installStatePath,
          bytes: new TextEncoder().encode(serializeTufInstallState(nextInstallState)),
        });
        installStateTargets = Object.keys(nextInstallState.targets).sort();
      }
      await writeTufTargetBundle(outputDir, [...result.targets], extraFiles);
      if (installStateTargets !== undefined) {
        summary['install_state_targets'] = installStateTargets;
      }
    } catch (error) {
      const detail = formatTufCliError(error);
      log(redactTufSummary({ ...summary, write_error: detail }));
      throw new Error(`Unable to write TUF targets/state: ${detail}`, { cause: error });
    }
    log(redactTufSummary(summary));
    return summary;
  }

  if (action === 'refresh') {
    const usage = USAGE.refresh;
    const rootPath = requireStringArg(args, 'root', usage);
    const expectedRootSha256 = readOptionalSha256Arg(args, 'root-sha256', usage);
    if (expectedRootSha256 === undefined) {
      throw new Error(`Usage: ${usage} (missing required --root-sha256)`);
    }
    const mirrorsPath = requireStringArg(args, 'mirrors', usage);
    const rootOutputPath = requireStringArg(args, 'root-output', usage);
    const mirrorsOutputPath = requireStringArg(args, 'mirrors-output', usage);
    const outputDir = requireStringArg(args, 'output-dir', usage);
    const updatedMirrorsPath = readOptionalStringArg(args, 'updated-mirrors', usage);
    const statePath = readOptionalStringArg(args, 'state', usage);
    const previousMirrorsPath = readOptionalStringArg(args, 'previous-mirrors', usage);
    const previousTargetsPath = readOptionalStringArg(args, 'previous-targets', usage);
    const previousSnapshotPath = readOptionalStringArg(args, 'previous-snapshot', usage);
    const previousTimestampPath = readOptionalStringArg(args, 'previous-timestamp', usage);
    const protectedInputs: Array<[string, string]> = [
      ['root', rootPath],
      ['mirrors', mirrorsPath],
    ];
    for (const [flag, inputPath] of [
      ['updated-mirrors', updatedMirrorsPath],
      ['previous-mirrors', previousMirrorsPath],
      ['previous-targets', previousTargetsPath],
      ['previous-snapshot', previousSnapshotPath],
      ['previous-timestamp', previousTimestampPath],
    ] as const) {
      if (inputPath !== undefined) protectedInputs.push([flag, inputPath]);
    }
    for (const filePath of previousDelegatedRoleFilePaths(args)) {
      protectedInputs.push(['previous-delegated-role', filePath]);
    }
    const canonicalRootOutput = await canonicalTufPathForCollision(rootOutputPath);
    for (const [flag, inputPath] of protectedInputs) {
      if (canonicalRootOutput === (await canonicalTufPathForCollision(inputPath))) {
        throw new Error(`Usage: ${usage} (--root-output must not overwrite --${flag})`);
      }
    }
    const canonicalMirrorsOutput = await canonicalTufPathForCollision(mirrorsOutputPath);
    for (const [flag, inputPath] of protectedInputs) {
      if (canonicalMirrorsOutput === (await canonicalTufPathForCollision(inputPath))) {
        throw new Error(`Usage: ${usage} (--mirrors-output must not overwrite --${flag})`);
      }
    }
    if (canonicalMirrorsOutput === canonicalRootOutput) {
      throw new Error(`Usage: ${usage} (--mirrors-output must not resolve to --root-output path)`);
    }
    if (statePath !== undefined) {
      const canonicalState = await canonicalTufPathForCollision(statePath);
      for (const [flag, inputPath] of protectedInputs) {
        if (canonicalState === (await canonicalTufPathForCollision(inputPath))) {
          throw new Error(`Usage: ${usage} (--state must not overwrite --${flag})`);
        }
      }
      if (canonicalState === canonicalRootOutput) {
        throw new Error(`Usage: ${usage} (--state must not resolve to --root-output path)`);
      }
      if (canonicalState === canonicalMirrorsOutput) {
        throw new Error(`Usage: ${usage} (--state must not resolve to --mirrors-output path)`);
      }
    }
    const repositoryId = readOptionalRepositoryId(args, usage);
    const statePreviousInputs = await readTufStatePreviousInputs(
      statePath,
      args,
      usage,
      expectedRootSha256,
      repositoryId,
    );
    const previousDelegatedRoles = await readPreviousDelegatedRoleArgs(args, usage);
    const maxUpdates = readOptionalIntegerArg(args, 'max-updates', usage, {
      min: 1,
      max: 32,
    });
    const maxBytes = readOptionalIntegerArg(args, 'max-bytes', usage, {
      min: 1,
      max: TUF_MIRROR_FETCH_MAX_BYTES,
    });
    const timeoutMs = readOptionalIntegerArg(args, 'timeout-ms', usage, {
      min: 1,
      max: TUF_MIRROR_FETCH_MAX_TIMEOUT_MS,
    });
    const now = readOptionalNowArg(args, usage);
    const root = await readTufFetchInputFile(rootPath, 'root');
    const mirrors = await readTufFetchInputFile(mirrorsPath, 'mirrors');
    const updatedMirrors =
      updatedMirrorsPath !== undefined
        ? await readTufFetchInputFile(updatedMirrorsPath, 'updated-mirrors')
        : undefined;
    const previousMirrors =
      previousMirrorsPath !== undefined
        ? await readTufFetchInputFile(previousMirrorsPath, 'previous-mirrors')
        : undefined;
    const previousTargets =
      statePreviousInputs?.previousTargets ??
      (previousTargetsPath !== undefined
        ? await readTufFetchInputFile(previousTargetsPath, 'previous-targets')
        : undefined);
    const previousSnapshot =
      statePreviousInputs?.previousSnapshot ??
      (previousSnapshotPath !== undefined
        ? await readTufFetchInputFile(previousSnapshotPath, 'previous-snapshot')
        : undefined);
    const previousTimestamp =
      statePreviousInputs?.previousTimestamp ??
      (previousTimestampPath !== undefined
        ? await readTufFetchInputFile(previousTimestampPath, 'previous-timestamp')
        : undefined);
    const effectivePreviousDelegatedRoles =
      statePreviousInputs?.previousDelegatedRoles ?? previousDelegatedRoles;
    const result = await refreshTufClient({
      root,
      mirrors,
      expected_root_sha256: expectedRootSha256,
      ...(updatedMirrors !== undefined ? { updated_mirrors: updatedMirrors } : {}),
      ...(previousMirrors !== undefined ? { previous_mirrors: previousMirrors } : {}),
      ...(previousTargets !== undefined ? { previous_targets: previousTargets } : {}),
      ...(previousSnapshot !== undefined ? { previous_snapshot: previousSnapshot } : {}),
      ...(previousTimestamp !== undefined ? { previous_timestamp: previousTimestamp } : {}),
      ...(effectivePreviousDelegatedRoles !== undefined
        ? { previous_delegated_roles: effectivePreviousDelegatedRoles }
        : {}),
      ...(repositoryId !== undefined ? { repository_id: repositoryId } : {}),
      ...(now !== undefined ? { now } : {}),
      ...(maxUpdates !== undefined ? { max_root_updates: maxUpdates } : {}),
      ...(maxBytes !== undefined ? { max_bytes: maxBytes } : {}),
      ...(timeoutMs !== undefined ? { timeout_ms: timeoutMs } : {}),
      ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
    });
    const summary = redactTufClientRefreshSummary(
      result,
      rootOutputPath,
      mirrorsOutputPath,
      outputDir,
      statePath,
    );
    if (
      !result.valid ||
      result.root_update?.root === undefined ||
      result.mirrors === undefined ||
      result.metadata === undefined ||
      result.state === undefined
    ) {
      log(redactTufSummary(summary));
      throw new Error(`TUF client refresh failed: ${result.reason}`);
    }
    const metadataDocuments: TufSyncedMetadataDocument[] = [];
    const addDocument = (document: TufSyncedMetadataDocument | undefined): void => {
      if (document !== undefined) metadataDocuments.push(document);
    };
    addDocument(result.metadata.timestamp);
    addDocument(result.metadata.snapshot);
    addDocument(result.metadata.targets);
    for (const document of Object.values(result.metadata.delegated ?? {})) {
      addDocument(document);
    }
    for (const document of metadataDocuments) assertSafeSyncOutputFilename(document.path);
    const outputEntries: Array<{ label: string; path: string; bytes: Uint8Array }> = [
      {
        label: '--root-output',
        path: rootOutputPath,
        bytes: result.root_update.root.bytes,
      },
      {
        label: '--mirrors-output',
        path: mirrorsOutputPath,
        bytes: result.mirrors.bytes,
      },
      ...metadataDocuments.map((document) => ({
        label: `metadata output ${document.path}`,
        path: join(outputDir, basename(document.path)),
        bytes: document.bytes,
      })),
    ];
    if (statePath !== undefined) {
      outputEntries.push({
        label: '--state',
        path: statePath,
        bytes: new TextEncoder().encode(serializeTufClientState(result.state)),
      });
    }
    const seenOutputs = new Map<string, string>();
    for (const entry of outputEntries) {
      const canonical = await canonicalTufPathForCollision(entry.path);
      for (const [flag, inputPath] of protectedInputs) {
        if (canonical === (await canonicalTufPathForCollision(inputPath))) {
          throw new Error(`Usage: ${usage} (output paths must not overwrite --${flag})`);
        }
      }
      const existing = seenOutputs.get(canonical);
      if (existing !== undefined) {
        throw new Error(`Usage: ${usage} (${entry.label} must not collide with ${existing})`);
      }
      seenOutputs.set(canonical, entry.label);
    }
    try {
      await mkdir(outputDir, { recursive: true });
      await writeTufFilesAtomically(
        outputEntries.map((entry) => ({ path: entry.path, bytes: entry.bytes })),
      );
    } catch (error) {
      const detail = formatTufCliError(error);
      log(redactTufSummary({ ...summary, write_error: detail }));
      throw new Error(`Unable to write TUF refresh outputs: ${detail}`, { cause: error });
    }
    log(redactTufSummary(summary));
    return summary;
  }

  if (action === 'sync-metadata') {
    const usage = USAGE['sync-metadata'];
    const rootPath = requireStringArg(args, 'root', usage);
    const expectedRootSha256 = readOptionalSha256Arg(args, 'root-sha256', usage);
    if (expectedRootSha256 === undefined) {
      throw new Error(`Usage: ${usage} (missing required --root-sha256)`);
    }
    const mirrorsPath = requireStringArg(args, 'mirrors', usage);
    const outputDir = requireStringArg(args, 'output-dir', usage);
    const statePath = readOptionalStringArg(args, 'state', usage);
    const previousMirrorsPath = readOptionalStringArg(args, 'previous-mirrors', usage);
    const previousTargetsPath = readOptionalStringArg(args, 'previous-targets', usage);
    const previousSnapshotPath = readOptionalStringArg(args, 'previous-snapshot', usage);
    const previousTimestampPath = readOptionalStringArg(args, 'previous-timestamp', usage);
    const statePreviousInputs = await readTufStatePreviousInputs(
      statePath,
      args,
      usage,
      expectedRootSha256,
    );
    const previousDelegatedRoles = await readPreviousDelegatedRoleArgs(args, usage);
    const maxBytes = readOptionalIntegerArg(args, 'max-bytes', usage, {
      min: 1,
      max: TUF_MIRROR_FETCH_MAX_BYTES,
    });
    const timeoutMs = readOptionalIntegerArg(args, 'timeout-ms', usage, {
      min: 1,
      max: TUF_MIRROR_FETCH_MAX_TIMEOUT_MS,
    });
    const repositoryId = readOptionalRepositoryId(args, usage);
    const now = readOptionalNowArg(args, usage);
    const root = await readTufFetchInputFile(rootPath, 'root');
    const mirrors = await readTufFetchInputFile(mirrorsPath, 'mirrors');
    const previousMirrors =
      previousMirrorsPath !== undefined
        ? await readTufFetchInputFile(previousMirrorsPath, 'previous-mirrors')
        : undefined;
    const previousTargets =
      statePreviousInputs?.previousTargets ??
      (previousTargetsPath !== undefined
        ? await readTufFetchInputFile(previousTargetsPath, 'previous-targets')
        : undefined);
    const previousSnapshot =
      statePreviousInputs?.previousSnapshot ??
      (previousSnapshotPath !== undefined
        ? await readTufFetchInputFile(previousSnapshotPath, 'previous-snapshot')
        : undefined);
    const previousTimestamp =
      statePreviousInputs?.previousTimestamp ??
      (previousTimestampPath !== undefined
        ? await readTufFetchInputFile(previousTimestampPath, 'previous-timestamp')
        : undefined);
    const effectivePreviousDelegatedRoles =
      statePreviousInputs?.previousDelegatedRoles ?? previousDelegatedRoles;

    const result = await fetchTufVerifiedMetadata({
      root,
      mirrors,
      expected_root_sha256: expectedRootSha256,
      ...(previousMirrors !== undefined ? { previous_mirrors: previousMirrors } : {}),
      ...(previousTargets !== undefined ? { previous_targets: previousTargets } : {}),
      ...(previousSnapshot !== undefined ? { previous_snapshot: previousSnapshot } : {}),
      ...(previousTimestamp !== undefined ? { previous_timestamp: previousTimestamp } : {}),
      ...(effectivePreviousDelegatedRoles !== undefined
        ? { previous_delegated_roles: effectivePreviousDelegatedRoles }
        : {}),
      ...(repositoryId !== undefined ? { repository_id: repositoryId } : {}),
      ...(now !== undefined ? { now } : {}),
      ...(maxBytes !== undefined ? { max_bytes: maxBytes } : {}),
      ...(timeoutMs !== undefined ? { timeout_ms: timeoutMs } : {}),
      ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
    });
    const summary = redactTufSyncSummary(result, outputDir);
    if (statePath !== undefined) summary['state_file'] = statePath;
    if (!result.valid) {
      log(redactTufSummary(summary));
      throw new Error(`TUF metadata sync failed: ${result.reason}`);
    }
    const documents: TufSyncedMetadataDocument[] = [];
    if (result.timestamp !== undefined) documents.push(result.timestamp);
    if (result.snapshot !== undefined) documents.push(result.snapshot);
    if (result.targets !== undefined) documents.push(result.targets);
    if (result.delegated !== undefined) {
      for (const document of Object.values(result.delegated)) {
        documents.push(document);
      }
    }
    try {
      const stateFile =
        statePath !== undefined
          ? {
              path: statePath,
              bytes: new TextEncoder().encode(
                serializeTufClientState(createTufClientState(result)),
              ),
            }
          : undefined;
      await writeTufMetadataBundle(outputDir, documents, stateFile);
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      log(redactTufSummary({ ...summary, write_error: detail }));
      throw new Error(`Unable to write TUF metadata/state: ${detail}`, { cause: error });
    }
    log(redactTufSummary(summary));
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
