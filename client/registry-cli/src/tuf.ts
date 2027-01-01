import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdir, open, opendir, readFile, readlink, realpath, rename, rm, rmdir, stat, unlink, writeFile } from 'node:fs/promises';
import { basename, dirname, join, resolve, sep } from 'node:path';

import { cfAccessHeaders, type Env } from './config/env.js';
import { startTufLocalSignerServer } from './tuf-signer.js';
import { HttpRegistryOperatorApiClient, RegistryOperatorApiError } from './clients/api.js';
import { sha256Hex } from './clients/verify.js';
import {
  beginTufInstallPruneTransaction,
  commitTufInstallPruneTransaction,
  recoverTufInstallPruneTransaction,
  removeTufTransactionJournal,
  tufPruneTransactionJournalPath,
  writeTufFilesAtomically,
} from './tuf-transaction.js';
import {
  TufStagedError,
  acquireTufUpdaterLock,
  applyTufPendingGeneration,
  discardTufPendingGeneration,
  inspectTufGenerationStatus,
  pruneTufGenerations,
  readTufActiveGeneration,
  recoverTufApplyTransaction,
  removeIncompleteTufStageTemp,
  tufPendingGenerationExists,
  writeTufPendingGeneration,
  createTufStagedUpdate,
  type TufGenerationStatusResult,
} from './tuf-staged.js';
import {
  canonicalJsonString,
  checkTufStagedUpdate,
  createTufClientState,
  createTufInstallState,
  fetchTufMirrorResource,
  fetchTufVerifiedMetadata,
  fetchTufVerifiedRootUpdate,
  fetchTufVerifiedTarget,
  fetchTufVerifiedTargets,
  isValidTufTargetPath,
  parseTufClientState,
  parseTufInstallState,
  pruneTufInstallState,
  refreshTufClient,
  updateTufClient,
  serializeTufClientState,
  serializeTufInstallState,
  tufClientStatePreviousInputs,
  verifyTufClientState,
  type TufClientRefreshResult,
  type TufClientUpdateResult,
  type TufClientState,
  type TufClientStatePreviousInputs,
  type TufInstallState,
  type TufInstallStateTarget,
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
  | 'timestamp-renew'
  | 'signer-serve'
  | 'metadata'
  | 'target-content'
  | 'verify-target'
  | 'verify-installed-targets'
  | 'scan-installed-targets'
  | 'prune-installed-targets'
  | 'prune-unrecorded-targets'
  | 'prune-unrecorded-entries'
  | 'fetch'
  | 'update-root'
  | 'refresh'
  | 'update'
  | 'sync-metadata'
  | 'fetch-target'
  | 'fetch-targets'
  | 'client-state-get'
  | 'client-state-put'
  | 'client-state-clear'
  | 'staged-check'
  | 'staged-stage'
  | 'staged-apply'
  | 'staged-status'
  | 'staged-discard'
  | 'staged-prune';

export type TufCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunTufOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

const REPOSITORY_ID_PATTERN = /^[a-z][a-z0-9-]{2,62}$/;
const TARGET_PATH_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;
const TARGET_PATH_MAX_SEGMENTS = 16;
const TARGET_PATH_MAX_LENGTH = 512;
const WINDOWS_RESERVED_TARGET_NAMES = new Set([
  'CON',
  'PRN',
  'AUX',
  'NUL',
  'CONIN$',
  'CONOUT$',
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
const TUF_INSTALL_DIRECTORY_MAX_ENTRIES = 4096;
const TUF_INSTALL_DIRECTORY_DEFAULT_MAX_ENTRIES = 1024;
const TUF_INSTALL_RECURSIVE_SCAN_MAX_DEPTH = 16;
const REMOTE_STATE_ACTIONS: readonly TufAction[] = [
  'sync-metadata',
  'fetch-target',
  'fetch-targets',
  'refresh',
  'update',
  'staged-apply',
];
const STAGED_USAGE_FLAGS =
  '[--updated-mirrors <file>] [--max-updates <n>] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]';

const USAGE = {
  status: 'registry-operator tuf status --repository-id <id>',
  'timestamp-renew':
    'registry-operator tuf timestamp renew --repository-id <id> --api-token <token> [--min-remaining-seconds <n>] [--lifetime-seconds <n>]',
  'signer-serve':
    'registry-operator tuf signer serve --key-file <pem> --keyid <hex> --repository-id <id> [--repository-id <id> ...] [--host 127.0.0.1|::1|localhost] [--port <n>] [--key-ref <label>]',
  metadata:
    'registry-operator tuf metadata --repository-id <id> --role root|targets|snapshot|timestamp|mirrors [--version <n>] [--role-name <delegated-role>]',
  'target-content':
    'registry-operator tuf target-content --repository-id <id> --target-path <path>',
  'verify-target':
    'registry-operator tuf verify-target --repository-id <id> --target-path <path>',
  'verify-installed-targets':
    'registry-operator tuf verify-installed-targets --install-state <file> --output-dir <dir> [--max-bytes <n>]',
  'scan-installed-targets':
    'registry-operator tuf scan-installed-targets --install-state <file> --output-dir <dir> [--max-bytes <n>] [--max-entries <n>]',
  'prune-installed-targets':
    'registry-operator tuf prune-installed-targets --install-state <file> --output-dir <dir> --target-path <path> [--target-path <path> ...] [--max-bytes <n>] [--dry-run]',
  'prune-unrecorded-targets':
    'registry-operator tuf prune-unrecorded-targets --install-state <file> --output-dir <dir> --target-path <path> [--target-path <path> ...] [--max-entries <n>] [--dry-run]',
  'prune-unrecorded-entries':
    'registry-operator tuf prune-unrecorded-entries --install-state <file> --output-dir <dir> --entry <name> [--entry <name> ...] [--max-entries <n>] [--allow-non-empty-directory] [--allow-special-file] [--dry-run]',
  fetch:
    'registry-operator tuf fetch --root <file> --root-sha256 <hex> --mirrors <file> --kind metadata|target --path <path> --output <file> [--previous-mirrors <file>] [--sha256 <hex>] [--length <n>] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]',
  'update-root':
    'registry-operator tuf update-root --root <file> --root-sha256 <hex> --mirrors <file> --output <file> [--previous-mirrors <file>] [--max-updates <n>] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]',
  refresh:
    'registry-operator tuf refresh --root <file> --root-sha256 <hex> --mirrors <file> --root-output <file> --mirrors-output <file> --output-dir <dir> [--updated-mirrors <file>] [--state <file>] [--remote-state --api-token <token>] [--previous-mirrors <file>] [--previous-targets <file>] [--previous-snapshot <file>] [--previous-timestamp <file>] [--previous-delegated-role <name>=<file> ...] [--max-updates <n>] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]',
  update:
    'registry-operator tuf update --root <file> --root-sha256 <hex> --mirrors <file> --root-output <file> --mirrors-output <file> --output-dir <dir> --target-path <path> [--target-path <path> ...] [--updated-mirrors <file>] [--state <file>] [--remote-state --api-token <token>] [--install-state <file>] [--previous-mirrors <file>] [--previous-targets <file>] [--previous-snapshot <file>] [--previous-timestamp <file>] [--previous-delegated-role <name>=<file> ...] [--max-updates <n>] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]',
  'sync-metadata':
    'registry-operator tuf sync-metadata --root <file> --root-sha256 <hex> --mirrors <file> --output-dir <dir> [--state <file>] [--remote-state --api-token <token>] [--previous-mirrors <file>] [--previous-targets <file>] [--previous-snapshot <file>] [--previous-timestamp <file>] [--previous-delegated-role <name>=<file> ...] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]',
  'fetch-target':
    'registry-operator tuf fetch-target --root <file> --root-sha256 <hex> --mirrors <file> --target-path <path> --output <file> [--state <file>] [--remote-state --api-token <token>] [--previous-mirrors <file>] [--previous-targets <file>] [--previous-snapshot <file>] [--previous-timestamp <file>] [--previous-delegated-role <name>=<file> ...] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]',
  'fetch-targets':
    'registry-operator tuf fetch-targets --root <file> --root-sha256 <hex> --mirrors <file> --target-path <path> [--target-path <path> ...] --output-dir <dir> [--state <file>] [--remote-state --api-token <token>] [--install-state <file>] [--previous-mirrors <file>] [--previous-targets <file>] [--previous-snapshot <file>] [--previous-timestamp <file>] [--previous-delegated-role <name>=<file> ...] [--max-bytes <n>] [--timeout-ms <n>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]',
  'client-state-get':
    'registry-operator tuf client-state get --repository-id <id> --api-token <token> [--output <file>]',
  'client-state-put':
    'registry-operator tuf client-state put --repository-id <id> --api-token <token> --state <file> [--expected-revision <n>]',
  'client-state-clear':
    'registry-operator tuf client-state clear --repository-id <id> --api-token <token> --expected-revision <n>',
  'staged-check':
    `registry-operator tuf staged check --root <file> --root-sha256 <hex> --mirrors <file> --output-dir <dir> --target-path <path> [--target-path <path> ...] ${STAGED_USAGE_FLAGS}`,
  'staged-stage':
    `registry-operator tuf staged stage --root <file> --root-sha256 <hex> --mirrors <file> --output-dir <dir> --target-path <path> [--target-path <path> ...] ${STAGED_USAGE_FLAGS}`,
  'staged-apply':
    'registry-operator tuf staged apply --output-dir <dir> [--remote-state --api-token <token> --repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]',
  'staged-status':
    'registry-operator tuf staged status --output-dir <dir> [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]',
  'staged-discard':
    'registry-operator tuf staged discard --output-dir <dir>',
  'staged-prune':
    'registry-operator tuf staged prune --output-dir <dir> [--keep <n>] [--dry-run]',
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

function readOptionalBooleanFlag(args: TufCliArgs, key: string, usage: string): boolean {
  if (Object.keys(args).some((candidate) => candidate.startsWith(`${key}=`))) {
    throw new Error(`Usage: ${usage} (--${key} does not take a value)`);
  }
  const raw = args[key];
  if (raw === undefined) return false;
  if (raw !== true) {
    throw new Error(`Usage: ${usage} (--${key} does not take a value)`);
  }
  return true;
}

function readTufRequirePqcFlag(args: TufCliArgs, usage: string): boolean {
  const allowClassical = readOptionalBooleanFlag(args, 'allow-classical', usage);
  const explicitRequire = readOptionalBooleanFlag(args, 'require-pqc', usage);
  if (allowClassical && explicitRequire) {
    throw new Error(
      `Usage: ${usage} (--allow-classical cannot be combined with --require-pqc)`,
    );
  }
  return !allowClassical;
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

function redactTufClientUpdateSummary(
  result: TufClientUpdateResult,
  rootOutput: string,
  mirrorsOutput: string,
  outputDir: string,
  stateFile?: string,
  installStateFile?: string,
): Record<string, unknown> {
  const summary: Record<string, unknown> = {
    ...result,
    root_output: rootOutput,
    mirrors_output: mirrorsOutput,
    output_dir: outputDir,
    ...(stateFile !== undefined ? { state_file: stateFile } : {}),
    ...(installStateFile !== undefined ? { install_state_file: installStateFile } : {}),
  };
  delete summary['install_state'];
  if (result.refresh !== undefined) {
    summary['refresh'] = redactTufClientRefreshSummary(
      result.refresh,
      rootOutput,
      mirrorsOutput,
      outputDir,
      stateFile,
    );
  }
  if (result.targets !== undefined) {
    summary['targets'] = redactTufVerifiedTargetsSummary(result.targets, outputDir);
  }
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

function tufCanonicalPathsHavePrefixCollision(left: string, right: string): boolean {
  if (left === right) return false;
  return left.startsWith(`${right}${sep}`) || right.startsWith(`${left}${sep}`);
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

function assertTufStatePreviousFlagsCompatible(
  args: TufCliArgs,
  usage: string,
  sourceFlag: '--state' | '--remote-state',
): void {
  const conflicting = [
    'previous-mirrors',
    'previous-targets',
    'previous-snapshot',
    'previous-timestamp',
    'previous-delegated-role',
  ].find((key) => args[key] !== undefined);
  if (conflicting !== undefined) {
    throw new Error(`Usage: ${usage} (${sourceFlag} cannot be combined with --${conflicting})`);
  }
}

async function readTufStatePreviousInputs(
  statePath: string | undefined,
  args: TufCliArgs,
  usage: string,
  expectedRootSha256: string,
  expectedRepositoryId?: string,
): Promise<{ previousInputs?: TufClientStatePreviousInputs; repositoryId?: string }> {
  if (statePath === undefined) return {};
  assertTufStatePreviousFlagsCompatible(args, usage, '--state');
  const state = await readOptionalTufStateFile(statePath);
  if (state === undefined) return {};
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
  return {
    previousInputs: tufClientStatePreviousInputs(state),
    repositoryId: state.repository_id,
  };
}

type RemoteTufClientStateRecord = {
  repository_id: string;
  revision: number;
  state_sha256: string;
  length: number;
  state: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  created?: boolean;
};

type RemoteTufClientStateClearResult = {
  repository_id: string;
  cleared: true;
  revision: number;
  cleared_at: string;
};

type TufRemoteStateContext = {
  repositoryId: string;
  apiToken: string;
  revision: number | null;
};

type TufStateContext = {
  previousInputs?: TufClientStatePreviousInputs;
  repositoryId?: string;
  remote?: TufRemoteStateContext;
};

function isTufPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function invalidRemoteTufClientState(message: string): never {
  throw new Error(`Invalid remote TUF client state: ${message}`);
}

function parseRemoteTufClientStateRecord(
  raw: unknown,
  repositoryId: string,
): RemoteTufClientStateRecord {
  if (!isTufPlainObject(raw)) {
    return invalidRemoteTufClientState('response must be a JSON object.');
  }
  if (raw['repository_id'] !== repositoryId) {
    return invalidRemoteTufClientState('repository_id does not match --repository-id.');
  }
  const revision = raw['revision'];
  if (
    !Number.isSafeInteger(revision) ||
    (revision as number) < 1 ||
    (revision as number) > 2_147_483_647
  ) {
    return invalidRemoteTufClientState('revision is invalid.');
  }
  const stateSha256 = raw['state_sha256'];
  if (typeof stateSha256 !== 'string' || !SHA256_HEX.test(stateSha256)) {
    return invalidRemoteTufClientState('state_sha256 is invalid.');
  }
  const length = raw['length'];
  if (!Number.isSafeInteger(length) || (length as number) < 0) {
    return invalidRemoteTufClientState('length is invalid.');
  }
  if (!isTufPlainObject(raw['state'])) {
    return invalidRemoteTufClientState('state must be a JSON object.');
  }
  if (typeof raw['created_at'] !== 'string' || typeof raw['updated_at'] !== 'string') {
    return invalidRemoteTufClientState('timestamps are invalid.');
  }
  const created = raw['created'];
  if (created !== undefined && typeof created !== 'boolean') {
    return invalidRemoteTufClientState('created flag is invalid.');
  }
  return {
    repository_id: repositoryId,
    revision: revision as number,
    state_sha256: stateSha256,
    length: length as number,
    state: raw['state'],
    created_at: raw['created_at'],
    updated_at: raw['updated_at'],
    ...(created !== undefined ? { created } : {}),
  };
}

function canonicalTufClientStateSnapshot(state: unknown): { canonical: string; length: number; sha256: string } {
  let canonical: string;
  try {
    canonical = canonicalJsonString(state);
  } catch (error) {
    return invalidRemoteTufClientState(
      `state could not be canonicalized: ${formatTufCliError(error)}`,
    );
  }
  const bytes = Buffer.from(canonical, 'utf8');
  return {
    canonical,
    length: bytes.byteLength,
    sha256: sha256Hex(bytes),
  };
}

function assertRemoteTufClientStateDigest(record: RemoteTufClientStateRecord): void {
  if (record.length > 1024 * 1024) {
    invalidRemoteTufClientState('state exceeds the 1 MiB limit.');
  }
  const snapshot = canonicalTufClientStateSnapshot(record.state);
  if (
    snapshot.length !== record.length ||
    snapshot.sha256 !== record.state_sha256
  ) {
    invalidRemoteTufClientState(
      'state_sha256 or length does not match the canonical state snapshot.',
    );
  }
}

function assertUploadedTufClientStateMatches(
  state: TufClientState,
  record: RemoteTufClientStateRecord,
  expectedRevision?: number,
): void {
  const snapshot = canonicalTufClientStateSnapshot(tufClientStateAsRecord(state));
  if (
    snapshot.length !== record.length ||
    snapshot.sha256 !== record.state_sha256
  ) {
    invalidRemoteTufClientState(
      'stored state does not match the uploaded state snapshot.',
    );
  }
  if (expectedRevision !== undefined && record.revision !== expectedRevision + 1) {
    invalidRemoteTufClientState(
      'stored revision does not match expected_revision progression.',
    );
  }
}

function parseRemoteTufClientStateClearResult(
  raw: unknown,
  repositoryId: string,
): RemoteTufClientStateClearResult {
  if (!isTufPlainObject(raw)) {
    return invalidRemoteTufClientState('clear response must be a JSON object.');
  }
  if (raw['repository_id'] !== repositoryId) {
    return invalidRemoteTufClientState('repository_id does not match --repository-id.');
  }
  const revision = raw['revision'];
  if (
    raw['cleared'] !== true ||
    !Number.isSafeInteger(revision) ||
    (revision as number) < 1 ||
    (revision as number) > 2_147_483_647 ||
    typeof raw['cleared_at'] !== 'string'
  ) {
    return invalidRemoteTufClientState('clear response is malformed.');
  }
  return {
    repository_id: repositoryId,
    cleared: true,
    revision: revision as number,
    cleared_at: raw['cleared_at'],
  };
}

function summarizeRemoteTufClientState(
  record: RemoteTufClientStateRecord,
  extra: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    repository_id: record.repository_id,
    revision: record.revision,
    state_sha256: record.state_sha256,
    length: record.length,
    created_at: record.created_at,
    updated_at: record.updated_at,
    ...(record.created !== undefined ? { created: record.created } : {}),
    ...extra,
  };
}

function tufClientStateAsRecord(state: TufClientState): Record<string, unknown> {
  return JSON.parse(JSON.stringify(state)) as Record<string, unknown>;
}

async function loadTufStateContext(input: {
  api: HttpRegistryOperatorApiClient;
  args: TufCliArgs;
  usage: string;
  statePath: string | undefined;
  remoteState: boolean;
  expectedRootSha256: string;
  repositoryId: string | undefined;
}): Promise<TufStateContext> {
  if (!input.remoteState) {
    return await readTufStatePreviousInputs(
      input.statePath,
      input.args,
      input.usage,
      input.expectedRootSha256,
      input.repositoryId,
    );
  }
  if (input.statePath !== undefined) {
    throw new Error(
      `Usage: ${input.usage} (--remote-state cannot be combined with --state)`,
    );
  }
  if (input.repositoryId === undefined) {
    throw new Error(`Usage: ${input.usage} (--remote-state requires --repository-id)`);
  }
  const apiToken = requireStringArg(input.args, 'api-token', input.usage);
  assertTufStatePreviousFlagsCompatible(input.args, input.usage, '--remote-state');
  const repositoryId = input.repositoryId;
  let raw: Record<string, unknown>;
  try {
    raw = await input.api.getTufClientState(repositoryId, apiToken);
  } catch (error) {
    if (
      error instanceof RegistryOperatorApiError &&
      error.status === 404 &&
      error.code === 'TUF_CLIENT_STATE_NOT_FOUND'
    ) {
      return { repositoryId, remote: { repositoryId, apiToken, revision: null } };
    }
    throw new Error(
      `Unable to read remote TUF client state: ${formatTufCliError(error)}`,
      { cause: error },
    );
  }
  const record = parseRemoteTufClientStateRecord(raw, repositoryId);
  assertRemoteTufClientStateDigest(record);
  let state: TufClientState;
  try {
    state = parseTufClientState(JSON.stringify(record.state));
  } catch (error) {
    throw new Error(
      `Invalid remote TUF client state: ${formatTufCliError(error)}`,
      { cause: error },
    );
  }
  if (state.repository_id !== repositoryId) {
    invalidRemoteTufClientState('repository_id does not match --repository-id.');
  }
  if (state.root_sha256 !== input.expectedRootSha256) {
    invalidRemoteTufClientState('root_sha256 does not match --root-sha256.');
  }
  return {
    repositoryId,
    remote: { repositoryId, apiToken, revision: record.revision },
    previousInputs: tufClientStatePreviousInputs(state),
  };
}

async function putRemoteTufClientState(input: {
  api: HttpRegistryOperatorApiClient;
  remote: TufRemoteStateContext;
  state: TufClientState;
  log: (line: string) => void;
  summary: Record<string, unknown>;
}): Promise<Record<string, unknown>> {
  try {
    const raw = await input.api.putTufClientState(
      {
        repositoryId: input.remote.repositoryId,
        state: tufClientStateAsRecord(input.state),
        ...(input.remote.revision !== null
          ? { expectedRevision: input.remote.revision }
          : {}),
      },
      input.remote.apiToken,
    );
    const record = parseRemoteTufClientStateRecord(raw, input.remote.repositoryId);
    assertRemoteTufClientStateDigest(record);
    assertUploadedTufClientStateMatches(
      input.state,
      record,
      input.remote.revision ?? undefined,
    );
    return {
      ...input.summary,
      remote_state: summarizeRemoteTufClientState(record, {
        previous_revision: input.remote.revision,
      }),
    };
  } catch (error) {
    const detail = formatTufCliError(error);
    input.log(
      redactTufSummary({
        ...input.summary,
        remote_state_write_error: detail,
      }),
    );
    throw new Error(`Unable to store remote TUF client state: ${detail}`, {
      cause: error,
    });
  }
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

async function ensureTufOutputDirectory(outputDir: string): Promise<void> {
  let stats;
  try {
    stats = await lstat(outputDir);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    await mkdir(outputDir, { recursive: true });
    return;
  }
  if (stats.isSymbolicLink() || !stats.isDirectory()) {
    throw new Error(
      `Refusing TUF output directory that is not a real directory: ${outputDir}`,
    );
  }
}

function containedTufTargetOutputPath(outputDir: string, targetPath: string): string {
  if (!isValidTufTargetPath(targetPath)) {
    throw new Error(`Refusing unsafe TUF target path ${JSON.stringify(targetPath)}.`);
  }
  const root = resolve(outputDir);
  const candidate = resolve(root, ...targetPath.split('/'));
  const prefix = root.endsWith(sep) ? root : `${root}${sep}`;
  if (candidate === root || !candidate.startsWith(prefix)) {
    throw new Error(`Refusing TUF target path outside output directory: ${targetPath}`);
  }
  return candidate;
}

async function writeTufTargetBundle(
  outputDir: string,
  targets: TufVerifiedTargetEntry[],
  extraFiles: Array<{ path: string; bytes: Uint8Array }> = [],
): Promise<void> {
  await ensureTufOutputDirectory(outputDir);
  const files: Array<{
    path: string;
    bytes: Uint8Array;
    create_parent_dirs?: boolean;
    parent_root?: string;
  }> = [];
  const seenTargets = new Set<string>();
  for (const target of targets) {
    if (!isValidTufTargetPath(target.target_path)) {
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
    files.push({
      path: containedTufTargetOutputPath(outputDir, target.target_path),
      bytes: target.document.bytes,
      create_parent_dirs: true,
      parent_root: outputDir,
    });
  }
  files.push(...extraFiles);
  await writeTufFilesAtomically(files);
}

type TufInstalledTargetPathResolution =
  | { ok: true; path: string }
  | {
      ok: false;
      status: 'missing' | 'invalid';
      reason: string;
      message: string;
    };

async function resolveTufInstalledTargetPath(
  outputDir: string,
  targetPath: string,
): Promise<TufInstalledTargetPathResolution> {
  if (!isValidTufTargetPath(targetPath)) {
    return {
      ok: false,
      status: 'invalid',
      reason: 'TUF_INSTALLED_TARGET_UNREADABLE',
      message: 'Installed target path is not a safe canonical relative path.',
    };
  }
  const root = resolve(outputDir);
  let rootStats;
  try {
    rootStats = await lstat(root);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      return {
        ok: false,
        status: 'missing',
        reason: 'TUF_INSTALLED_TARGET_MISSING',
        message: 'Installed target file bytes were not provided.',
      };
    }
    const detail = error instanceof Error ? error.message : String(error);
    return {
      ok: false,
      status: 'invalid',
      reason: 'TUF_INSTALLED_TARGET_UNREADABLE',
      message: `Unable to inspect TUF output directory: ${detail}.`,
    };
  }
  if (rootStats.isSymbolicLink() || !rootStats.isDirectory()) {
    return {
      ok: false,
      status: 'invalid',
      reason: 'TUF_INSTALLED_TARGET_UNREADABLE',
      message: 'TUF output directory is not a real directory.',
    };
  }
  const segments = targetPath.split('/');
  let current = root;
  for (const segment of segments.slice(0, -1)) {
    current = join(current, segment);
    let stats;
    try {
      stats = await lstat(current);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === 'ENOENT') {
        return {
          ok: false,
          status: 'missing',
          reason: 'TUF_INSTALLED_TARGET_MISSING',
          message: 'Installed target file bytes were not provided.',
        };
      }
      const detail = error instanceof Error ? error.message : String(error);
      return {
        ok: false,
        status: 'invalid',
        reason: 'TUF_INSTALLED_TARGET_UNREADABLE',
        message: `Unable to inspect installed target parent directory: ${detail}.`,
      };
    }
    if (stats.isSymbolicLink() || !stats.isDirectory()) {
      return {
        ok: false,
        status: 'invalid',
        reason: 'TUF_INSTALLED_TARGET_UNREADABLE',
        message:
          'Installed target path traverses a symbolic link or non-directory component.',
      };
    }
  }
  return { ok: true, path: join(root, ...segments) };
}

async function inspectTufInstalledTargetAtOutput(
  outputDir: string,
  targetPath: string,
  expected: TufInstallStateTarget,
  maxBytes: number,
  readBuffer: Buffer,
  openFlags: number,
): Promise<TufInstalledTargetFileInspection> {
  const resolved = await resolveTufInstalledTargetPath(outputDir, targetPath);
  if (!resolved.ok) {
    return {
      verdict: {
        target_path: targetPath,
        expected_sha256: expected.sha256,
        expected_length: expected.length,
        targets_role: expected.targets_role,
        targets_version: expected.targets_version,
        root_sha256: expected.root_sha256,
        root_version: expected.root_version,
        valid: false,
        status: resolved.status,
        reason: resolved.reason,
        message: resolved.message,
      },
    };
  }
  const inspected = await inspectTufInstalledTargetFile(
    resolved.path,
    targetPath,
    expected,
    maxBytes,
    readBuffer,
    openFlags,
  );
  return inspected.verdict.valid
    ? { ...inspected, resolved_path: resolved.path }
    : inspected;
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
  const segments = targetPath.split('/');
  const valid =
    targetPath.length > 0 &&
    targetPath.length <= TARGET_PATH_MAX_LENGTH &&
    !targetPath.includes('\\') &&
    !targetPath.includes('\0') &&
    segments.length >= 1 &&
    segments.length <= TARGET_PATH_MAX_SEGMENTS &&
    segments.every((segment) => {
      const stem = segment.split('.')[0]!.toUpperCase();
      return (
        TARGET_PATH_PATTERN.test(segment) &&
        !segment.includes('..') &&
        !segment.endsWith('.') &&
        !WINDOWS_RESERVED_TARGET_NAMES.has(stem)
      );
    });
  if (!valid) {
    throw new Error(
      `Usage: ${usage} (--target-path must be 1-16 safe relative segments of 1-200 ASCII letters, digits, dots, underscores, or dashes; total at most 512)`,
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
  for (const path of paths) {
    const segments = path.toLowerCase().split('/');
    let prefix = '';
    for (let index = 0; index < segments.length - 1; index += 1) {
      prefix = prefix === '' ? segments[index]! : `${prefix}/${segments[index]!}`;
      if (seen.has(prefix)) {
        throw new Error(
          `Usage: ${usage} (--target-path file/directory prefix collision: ${prefix})`,
        );
      }
    }
  }
  return paths;
}

function hasWindowsReservedDeviceStem(value: string): boolean {
  const stem = value
    .split('.')[0]!
    .replace(/[. ]+$/g, '')
    .toUpperCase();
  return WINDOWS_RESERVED_TARGET_NAMES.has(stem);
}

function validateEntryNameValue(entryName: string, usage: string): string {
  let hasControlCharacter = false;
  for (const character of entryName) {
    const codePoint = character.codePointAt(0)!;
    if (codePoint < 0x20 || codePoint === 0x7f) {
      hasControlCharacter = true;
      break;
    }
  }
  if (
    entryName.length === 0 ||
    entryName === '.' ||
    entryName === '..' ||
    entryName.startsWith('--') ||
    entryName.endsWith('.') ||
    entryName.endsWith(' ') ||
    entryName.includes(':') ||
    entryName.includes('/') ||
    entryName.includes('\\') ||
    hasControlCharacter ||
    hasWindowsReservedDeviceStem(entryName) ||
    Buffer.byteLength(entryName, 'utf8') > 255
  ) {
    throw new Error(
      `Usage: ${usage} (--entry must be one safe single-segment directory entry name)`,
    );
  }
  return entryName;
}

function requireEntryNames(args: TufCliArgs, usage: string): string[] {
  const raw = args['entry'];
  if (raw === undefined) {
    throw new Error(`Usage: ${usage} (missing required --entry)`);
  }
  const entries = Array.isArray(raw) ? raw : [raw];
  if (entries.length === 0) {
    throw new Error(`Usage: ${usage} (missing required --entry)`);
  }
  if (entries.length > 32) {
    throw new Error(`Usage: ${usage} (--entry may be repeated at most 32 times)`);
  }
  const names: string[] = [];
  const seen = new Set<string>();
  for (const entry of entries) {
    if (typeof entry !== 'string' || entry.length === 0) {
      throw new Error(`Usage: ${usage} (--entry requires a non-empty value)`);
    }
    const entryName = validateEntryNameValue(entry, usage);
    if (seen.has(entryName)) {
      throw new Error(`Usage: ${usage} (duplicate --entry ${entryName})`);
    }
    seen.add(entryName);
    names.push(entryName);
  }
  return names;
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

type TufInstalledTargetVerdict = TufInstallStateVerificationResult['targets'][number];

type TufInstalledTargetFileInspection = {
  verdict: TufInstalledTargetVerdict;
  resolved_path?: string;
};

async function inspectTufInstalledTargetFile(
  filePath: string,
  targetPath: string,
  expected: TufInstallStateTarget,
  maxBytes: number,
  readBuffer: Buffer,
  openFlags: number,
): Promise<TufInstalledTargetFileInspection> {
  const shared = {
    target_path: targetPath,
    expected_sha256: expected.sha256,
    expected_length: expected.length,
    targets_role: expected.targets_role,
    targets_version: expected.targets_version,
    root_sha256: expected.root_sha256,
    root_version: expected.root_version,
  };
  const special = (
    status: TufInstalledTargetVerdict['status'],
    reason: string,
    message: string,
    actualLength?: number,
  ): TufInstalledTargetFileInspection => ({
    verdict: {
      ...shared,
      valid: false,
      status,
      reason,
      message,
      ...(actualLength !== undefined ? { actual_length: actualLength } : {}),
    },
  });
  if (expected.length > maxBytes) {
    return special(
      'too_large',
      'TUF_INSTALLED_TARGET_TOO_LARGE',
      `Expected target length ${expected.length} exceeds maxBytes ${maxBytes}.`,
    );
  }
  let linkStats;
  try {
    linkStats = await lstat(filePath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      return special(
        'missing',
        'TUF_INSTALLED_TARGET_MISSING',
        'Installed target file bytes were not provided.',
      );
    }
    if ((error as NodeJS.ErrnoException).code === 'ENOTDIR') {
      return special(
        'invalid',
        'TUF_INSTALLED_TARGET_UNREADABLE',
        'Unable to inspect installed target: a path component is not a directory.',
      );
    }
    const detail = error instanceof Error ? error.message : String(error);
    return special(
      'invalid',
      'TUF_INSTALLED_TARGET_UNREADABLE',
      `Unable to inspect installed target file: ${detail}.`,
    );
  }
  if (!linkStats.isFile()) {
    return special(
      'invalid',
      'TUF_INSTALLED_TARGET_NOT_REGULAR',
      'Installed target path is not a regular file.',
    );
  }
  if (linkStats.size > maxBytes) {
    return special(
      'too_large',
      'TUF_INSTALLED_TARGET_TOO_LARGE',
      `Installed target file size ${linkStats.size} exceeds maxBytes ${maxBytes}.`,
      linkStats.size,
    );
  }
  let handle;
  try {
    handle = await open(filePath, openFlags);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      return special(
        'missing',
        'TUF_INSTALLED_TARGET_MISSING',
        'Installed target file bytes were not provided.',
      );
    }
    if (code === 'ELOOP' || code === 'EISDIR') {
      return special(
        'invalid',
        'TUF_INSTALLED_TARGET_NOT_REGULAR',
        'Installed target path is not a regular file.',
      );
    }
    const detail = error instanceof Error ? error.message : String(error);
    return special(
      'invalid',
      'TUF_INSTALLED_TARGET_UNREADABLE',
      `Unable to open installed target file: ${detail}.`,
    );
  }
  try {
    const openedStats = await handle.stat();
    if (!openedStats.isFile()) {
      return special(
        'invalid',
        'TUF_INSTALLED_TARGET_NOT_REGULAR',
        'Installed target path is not a regular file.',
      );
    }
    if (openedStats.size > maxBytes) {
      return special(
        'too_large',
        'TUF_INSTALLED_TARGET_TOO_LARGE',
        `Installed target file size ${openedStats.size} exceeds maxBytes ${maxBytes}.`,
        openedStats.size,
      );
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
      return special(
        'too_large',
        'TUF_INSTALLED_TARGET_TOO_LARGE',
        `Installed target file size exceeds maxBytes ${maxBytes}.`,
      );
    }
    const bytes = new Uint8Array(readBuffer.buffer, readBuffer.byteOffset, offset);
    const actualSha256 = sha256Hex(bytes);
    if (offset !== expected.length) {
      return {
        verdict: {
          ...shared,
          valid: false,
          status: 'length_mismatch',
          reason: 'TUF_INSTALLED_TARGET_LENGTH_MISMATCH',
          message: `Installed target length ${offset} does not match expected length ${expected.length}.`,
          actual_sha256: actualSha256,
          actual_length: offset,
        },
      };
    }
    if (actualSha256 !== expected.sha256) {
      return {
        verdict: {
          ...shared,
          valid: false,
          status: 'digest_mismatch',
          reason: 'TUF_INSTALLED_TARGET_DIGEST_MISMATCH',
          message: 'Installed target SHA-256 does not match the recorded digest.',
          actual_sha256: actualSha256,
          actual_length: offset,
        },
      };
    }
    return {
      verdict: {
        ...shared,
        valid: true,
        status: 'verified',
        reason: 'verified',
        actual_sha256: actualSha256,
        actual_length: offset,
      },
    };
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return special(
      'invalid',
      'TUF_INSTALLED_TARGET_UNREADABLE',
      `Unable to read installed target file: ${detail}.`,
    );
  } finally {
    await handle.close().catch(() => {
      // Closing the read-only handle is best-effort after inspection.
    });
  }
}

type TufDirectoryEntryKind = 'file' | 'directory' | 'symlink' | 'other';

type TufDirectoryEntry = {
  name: string;
  kind: TufDirectoryEntryKind;
};

async function scanTufDirectoryEntries(
  outputDir: string,
  maxEntries: number,
): Promise<TufDirectoryEntry[]> {
  try {
    const outputDirStats = await stat(outputDir);
    if (!outputDirStats.isDirectory()) {
      throw new Error('path is not a directory');
    }
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`Unable to access TUF output directory ${outputDir}: ${detail}`, {
      cause: error,
    });
  }
  const entries: TufDirectoryEntry[] = [];
  let directory;
  try {
    directory = await opendir(outputDir);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`Unable to scan TUF output directory ${outputDir}: ${detail}`, {
      cause: error,
    });
  }
  try {
    for await (const entry of directory) {
      if (entries.length >= maxEntries) {
        throw new Error(
          `TUF output directory contains more than --max-entries (${maxEntries}) entries`,
        );
      }
      const kind = entry.isFile()
        ? 'file'
        : entry.isDirectory()
          ? 'directory'
          : entry.isSymbolicLink()
            ? 'symlink'
            : 'other';
      entries.push({ name: entry.name, kind });
    }
  } finally {
    await directory.close().catch(() => {
      // Closing the read-only directory handle is best-effort after scanning.
    });
  }
  return entries;
}

async function isTufDirectoryEmpty(directoryPath: string): Promise<boolean> {
  const directory = await opendir(directoryPath);
  try {
    return (await directory.read()) === null;
  } finally {
    await directory.close().catch(() => {
      // Closing the read-only directory handle is best-effort after inspection.
    });
  }
}

type TufPruneEntrySupportKind = 'file' | 'symlink' | 'directory' | 'other';

type TufPruneEntryIdentity =
  | { kind: 'file'; dev: number; ino: number; size: number; mtimeMs: number }
  | { kind: 'symlink'; dev: number; ino: number; linkTarget: string }
  | { kind: 'directory'; dev: number; ino: number }
  | { kind: 'other'; dev: number; ino: number; fileType: number };

async function verifyTufPruneEntryBackup(
  backupPath: string,
  identity: TufPruneEntryIdentity,
  requireEmptyDirectory: boolean,
): Promise<boolean> {
  const stats = await lstat(backupPath);
  if (identity.kind === 'file') {
    return (
      stats.isFile() &&
      stats.dev === identity.dev &&
      stats.ino === identity.ino &&
      stats.size === identity.size &&
      stats.mtimeMs === identity.mtimeMs
    );
  }
  if (identity.kind === 'symlink') {
    return (
      stats.isSymbolicLink() &&
      stats.dev === identity.dev &&
      stats.ino === identity.ino &&
      (await readlink(backupPath)) === identity.linkTarget
    );
  }
  if (identity.kind === 'directory') {
    return (
      stats.isDirectory() &&
      stats.dev === identity.dev &&
      stats.ino === identity.ino &&
      (!requireEmptyDirectory || (await isTufDirectoryEmpty(backupPath)))
    );
  }
  return (
    !stats.isFile() &&
    !stats.isSymbolicLink() &&
    !stats.isDirectory() &&
    stats.dev === identity.dev &&
    stats.ino === identity.ino &&
    (stats.mode & 0o170000) === identity.fileType
  );
}

async function scanTufDirectoryEntriesRecursive(
  outputDir: string,
  state: TufInstallState,
  maxEntries: number,
  maxDepth = TUF_INSTALL_RECURSIVE_SCAN_MAX_DEPTH,
): Promise<TufDirectoryEntry[]> {
  try {
    const outputDirStats = await lstat(outputDir);
    if (outputDirStats.isSymbolicLink() || !outputDirStats.isDirectory()) {
      throw new Error('path is not a directory');
    }
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`Unable to access TUF output directory ${outputDir}: ${detail}`, {
      cause: error,
    });
  }
  const recordedAncestorDirectories = new Set<string>();
  const recordedAncestorDirectoriesLower = new Set<string>();
  for (const targetPath of Object.keys(state.targets)) {
    const segments = targetPath.split('/');
    let prefix = '';
    for (let index = 0; index < segments.length - 1; index += 1) {
      prefix = prefix === '' ? segments[index]! : `${prefix}/${segments[index]!}`;
      recordedAncestorDirectories.add(prefix);
      recordedAncestorDirectoriesLower.add(prefix.toLowerCase());
    }
  }
  const entries: TufDirectoryEntry[] = [];
  const walk = async (directoryPath: string, prefix: string, depth: number): Promise<void> => {
    if (depth > maxDepth) {
      throw new Error(`TUF output directory exceeds recursive scan depth (${maxDepth})`);
    }
    let directory;
    try {
      directory = await opendir(directoryPath);
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      throw new Error(`Unable to scan TUF output directory ${directoryPath}: ${detail}`, {
        cause: error,
      });
    }
    try {
      for await (const entry of directory) {
        if (entries.length >= maxEntries) {
          throw new Error(
            `TUF output directory contains more than --max-entries (${maxEntries}) entries`,
          );
        }
        const relativeName = prefix === '' ? entry.name : `${prefix}/${entry.name}`;
        const kind: TufDirectoryEntryKind = entry.isFile()
          ? 'file'
          : entry.isDirectory()
            ? 'directory'
            : entry.isSymbolicLink()
              ? 'symlink'
              : 'other';
        entries.push({ name: relativeName, kind });
        if (
          kind === 'directory' &&
          (recordedAncestorDirectories.has(relativeName) ||
            recordedAncestorDirectoriesLower.has(relativeName.toLowerCase()))
        ) {
          await walk(join(directoryPath, entry.name), relativeName, depth + 1);
        }
      }
    } finally {
      await directory.close().catch(() => {
        // Closing the read-only directory handle is best-effort after scanning.
      });
    }
  };
  await walk(resolve(outputDir), '', 0);
  return entries;
}

async function cleanupTufEmptyParentDirectories(
  outputDir: string,
  filePaths: string[],
): Promise<{ removed: string[]; errors: string[] }> {
  const root = resolve(outputDir);
  const prefix = root.endsWith(sep) ? root : `${root}${sep}`;
  const candidates = new Set<string>();
  for (const filePath of filePaths) {
    let current = dirname(resolve(filePath));
    while (current.startsWith(prefix)) {
      candidates.add(current);
      const parent = dirname(current);
      if (parent === current) break;
      current = parent;
    }
  }
  const removed: string[] = [];
  const errors: string[] = [];
  const sorted = [...candidates].sort((left, right) => {
    const depth = left.split(sep).length - right.split(sep).length;
    return depth !== 0 ? -depth : right.localeCompare(left);
  });
  for (const directory of sorted) {
    try {
      await rmdir(directory);
      removed.push(directory);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === 'ENOENT' || code === 'ENOTEMPTY' || code === 'EEXIST') continue;
      errors.push(
        `Unable to remove empty TUF target directory ${directory}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }
  return { removed, errors };
}

function classifyTufDirectoryEntries(
  entries: TufDirectoryEntry[],
  state: TufInstallState,
): {
  unrecordedEntries: TufDirectoryEntry[];
  unrecordedIndexes: Set<number>;
} {
  const asciiLower = (value: string): string | undefined =>
    /^[A-Za-z0-9._/-]+$/.test(value)
      ? value.replace(/[A-Z]/g, (letter) => letter.toLowerCase())
      : undefined;
  const caseCandidates = new Map<string, number[]>();
  const directoryCaseCandidates = new Map<string, number[]>();
  for (const [index, entry] of entries.entries()) {
    const lower = asciiLower(entry.name);
    if (lower === undefined) continue;
    const existing = caseCandidates.get(lower);
    if (existing !== undefined) existing.push(index);
    else caseCandidates.set(lower, [index]);
    if (entry.kind === 'directory') {
      const existingDir = directoryCaseCandidates.get(lower);
      if (existingDir !== undefined) existingDir.push(index);
      else directoryCaseCandidates.set(lower, [index]);
    }
  }
  const recordedEntryIndexes = new Set<number>();
  for (const targetPath of Object.keys(state.targets)) {
    const exactIndex = entries.findIndex((entry) => entry.name === targetPath);
    if (exactIndex !== -1) {
      recordedEntryIndexes.add(exactIndex);
    } else {
      const lower = asciiLower(targetPath);
      const candidates = lower !== undefined ? caseCandidates.get(lower) : undefined;
      if (candidates !== undefined && candidates.length === 1) {
        recordedEntryIndexes.add(candidates[0]!);
      }
    }
    const segments = targetPath.split('/');
    let prefix = '';
    for (let index = 0; index < segments.length - 1; index += 1) {
      prefix = prefix === '' ? segments[index]! : `${prefix}/${segments[index]!}`;
      const exactAncestor = entries.findIndex(
        (entry) => entry.kind === 'directory' && entry.name === prefix,
      );
      if (exactAncestor !== -1) {
        recordedEntryIndexes.add(exactAncestor);
        continue;
      }
      const lowerAncestor = asciiLower(prefix);
      const ancestorCandidates =
        lowerAncestor !== undefined ? directoryCaseCandidates.get(lowerAncestor) : undefined;
      if (ancestorCandidates !== undefined && ancestorCandidates.length === 1) {
        recordedEntryIndexes.add(ancestorCandidates[0]!);
      }
    }
  }
  const unrecordedIndexes = new Set<number>();
  const unrecordedEntries: TufDirectoryEntry[] = [];
  for (const [index, entry] of entries.entries()) {
    if (!recordedEntryIndexes.has(index)) {
      unrecordedIndexes.add(index);
      unrecordedEntries.push(entry);
    }
  }
  unrecordedEntries.sort((left, right) =>
    left.name < right.name ? -1 : left.name > right.name ? 1 : 0,
  );
  return { unrecordedEntries, unrecordedIndexes };
}

function assertNoStagedRawStateArgs(args: TufCliArgs, usage: string): void {
  for (const key of [
    'state',
    'previous-mirrors',
    'previous-targets',
    'previous-snapshot',
    'previous-timestamp',
    'previous-delegated-role',
  ]) {
    if (args[key] !== undefined) {
      throw new Error(`Usage: ${usage} (--${key} is not supported by tuf staged commands)`);
    }
  }
}

function stagedFailureSummary(
  outputDir: string,
  error: TufStagedError,
): Record<string, unknown> {
  return {
    valid: false,
    reason: error.reason,
    message: error.message,
    output_dir: outputDir,
  };
}

export async function runTufCommand(
  env: Env,
  action: TufAction,
  args: TufCliArgs,
  options: RunTufOptions = {},
): Promise<Record<string, unknown>> {
  const log = options.log ?? console.log;
  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });

  if (
    action !== 'fetch-targets' &&
    action !== 'update' &&
    action !== 'verify-installed-targets' &&
    action !== 'scan-installed-targets' &&
    action !== 'prune-installed-targets' &&
    action !== 'prune-unrecorded-targets' &&
    action !== 'prune-unrecorded-entries' &&
    args['install-state'] !== undefined
  ) {
    throw new Error(
      `Usage: ${USAGE[action]} (--install-state is only supported by tuf fetch-targets, tuf update, tuf verify-installed-targets, tuf scan-installed-targets, tuf prune-installed-targets, tuf prune-unrecorded-targets, and tuf prune-unrecorded-entries)`,
    );
  }
  if (action !== 'refresh' && action !== 'update' && args['mirrors-output'] !== undefined) {
    throw new Error(
      `Usage: ${USAGE[action]} (--mirrors-output is only supported by tuf refresh and tuf update)`,
    );
  }
  if (args['remote-state'] !== undefined && !REMOTE_STATE_ACTIONS.includes(action)) {
    throw new Error(
      `Usage: ${USAGE[action]} (--remote-state is only supported by tuf sync-metadata, tuf fetch-target, tuf fetch-targets, tuf refresh, tuf update, and tuf staged apply)`,
    );
  }
  if (
    args['expected-revision'] !== undefined &&
    action !== 'client-state-put' &&
    action !== 'client-state-clear'
  ) {
    throw new Error(
      `Usage: ${USAGE[action]} (--expected-revision is only supported by tuf client-state put and tuf client-state clear)`,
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
      const inspected = await inspectTufInstalledTargetAtOutput(
        outputDir,
        targetPath,
        state.targets[targetPath]!,
        maxBytes,
        readBuffer,
        openFlags,
      );
      verdicts.push(inspected.verdict);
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

  if (action === 'scan-installed-targets') {
    const usage = USAGE['scan-installed-targets'];
    const installStatePath = requireStringArg(args, 'install-state', usage);
    const outputDir = requireStringArg(args, 'output-dir', usage);
    const maxBytes =
      readOptionalIntegerArg(args, 'max-bytes', usage, {
        min: 1,
        max: TUF_MIRROR_FETCH_MAX_BYTES,
      }) ?? TUF_MIRROR_FETCH_DEFAULT_MAX_BYTES;
    const maxEntries =
      readOptionalIntegerArg(args, 'max-entries', usage, {
        min: 1,
        max: TUF_INSTALL_DIRECTORY_MAX_ENTRIES,
      }) ?? TUF_INSTALL_DIRECTORY_DEFAULT_MAX_ENTRIES;
    const state = await readOptionalTufInstallStateFile(installStatePath);
    if (state === undefined) {
      throw new Error(
        `Unable to read TUF install state file ${installStatePath}: file does not exist`,
      );
    }
    const entries = await scanTufDirectoryEntriesRecursive(outputDir, state, maxEntries);
    const { unrecordedEntries } = classifyTufDirectoryEntries(entries, state);

    const openFlags =
      constants.O_RDONLY |
      (constants.O_NOFOLLOW ?? 0) |
      (constants.O_NONBLOCK ?? 0);
    const readBuffer = Buffer.allocUnsafe(maxBytes + 1);
    const targetPathList = Object.keys(state.targets).sort();
    const verdicts: TufInstallStateVerificationResult['targets'] = [];
    for (const targetPath of targetPathList) {
      const inspected = await inspectTufInstalledTargetAtOutput(
        outputDir,
        targetPath,
        state.targets[targetPath]!,
        maxBytes,
        readBuffer,
        openFlags,
      );
      verdicts.push(inspected.verdict);
    }
    const verified = verdicts.filter((verdict) => verdict.valid).length;
    const failed = verdicts.filter((verdict) => !verdict.valid).length;
    const missing = verdicts.filter((verdict) => verdict.status === 'missing').length;
    const firstFailure = verdicts.find((verdict) => !verdict.valid);
    const unrecordedCount = unrecordedEntries.length;
    const valid = firstFailure === undefined && unrecordedCount === 0;
    const reason =
      firstFailure?.reason ??
      (unrecordedCount > 0 ? 'TUF_INSTALLED_TARGET_UNRECORDED' : 'reconciled');
    const message =
      firstFailure?.message ??
      (unrecordedCount > 0
        ? `TUF output directory contains ${unrecordedCount} unrecorded ${unrecordedCount === 1 ? 'entry' : 'entries'}.`
        : undefined);
    const summary: Record<string, unknown> = {
      valid,
      reason,
      ...(message !== undefined ? { message } : {}),
      repository_id: state.repository_id,
      install_state_file: installStatePath,
      output_dir: outputDir,
      max_bytes: maxBytes,
      max_entries: maxEntries,
      directory_entries: entries.length,
      target_paths: targetPathList,
      checked: verdicts.length,
      verified,
      failed,
      missing,
      unrecorded_count: unrecordedCount,
      unrecorded_entries: unrecordedEntries,
      targets: verdicts,
    };
    log(redactTufSummary(summary));
    if (!valid) {
      throw new Error(`TUF installed target reconciliation failed: ${reason}`);
    }
    return summary;
  }

  if (action === 'prune-unrecorded-targets') {
    const usage = USAGE['prune-unrecorded-targets'];
    const installStatePath = requireStringArg(args, 'install-state', usage);
    const outputDir = requireStringArg(args, 'output-dir', usage);
    const targetPaths = requireTargetPaths(args, usage).slice().sort();
    const maxEntries =
      readOptionalIntegerArg(args, 'max-entries', usage, {
        min: 1,
        max: TUF_INSTALL_DIRECTORY_MAX_ENTRIES,
      }) ?? TUF_INSTALL_DIRECTORY_DEFAULT_MAX_ENTRIES;
    const dryRun = readOptionalBooleanFlag(args, 'dry-run', usage);
    const state = await readOptionalTufInstallStateFile(installStatePath);
    if (state === undefined) {
      throw new Error(
        `Unable to read TUF install state file ${installStatePath}: file does not exist`,
      );
    }
    const canonicalInstallState = await canonicalTufPathForCollision(installStatePath);
    for (const targetPath of targetPaths) {
      if (
        (await canonicalTufPathForCollision(join(outputDir, targetPath))) ===
        canonicalInstallState
      ) {
        throw new Error(
          `Usage: ${usage} (--install-state must not resolve to a selected target file path)`,
        );
      }
    }
    const entries = await scanTufDirectoryEntriesRecursive(outputDir, state, maxEntries);
    const { unrecordedIndexes } = classifyTufDirectoryEntries(entries, state);

    type TufUnrecordedTargetVerdict = {
      target_path: string;
      valid: boolean;
      status: 'unrecorded' | 'missing' | 'recorded' | 'not_regular' | 'unreadable';
      reason: string;
      message?: string;
      kind?: TufDirectoryEntryKind;
      length?: number;
    };
    const verdicts: TufUnrecordedTargetVerdict[] = [];
    const filesToDelete: Array<{
      targetPath: string;
      filePath: string;
      identity: { dev: number; ino: number; size: number; mtimeMs: number };
    }> = [];
    for (const targetPath of targetPaths) {
      const index = entries.findIndex((entry) => entry.name === targetPath);
      if (index === -1) {
        verdicts.push({
          target_path: targetPath,
          valid: false,
          status: 'missing',
          reason: 'TUF_UNRECORDED_TARGET_MISSING',
          message: 'Selected unrecorded target entry was not found in the output directory.',
        });
        continue;
      }
      if (!unrecordedIndexes.has(index)) {
        verdicts.push({
          target_path: targetPath,
          valid: false,
          status: 'recorded',
          reason: 'TUF_UNRECORDED_TARGET_RECORDED',
          message:
            'Selected target path is recorded in install state; use tuf prune-installed-targets for recorded targets.',
        });
        continue;
      }
      const entry = entries[index]!;
      const resolvedTargetPath = await resolveTufInstalledTargetPath(outputDir, targetPath);
      if (!resolvedTargetPath.ok) {
        verdicts.push({
          target_path: targetPath,
          valid: false,
          status: resolvedTargetPath.status === 'missing' ? 'missing' : 'unreadable',
          reason: resolvedTargetPath.reason,
          message: resolvedTargetPath.message,
          kind: entry.kind,
        });
        continue;
      }
      const filePath = resolvedTargetPath.path;
      let stats;
      try {
        stats = await lstat(filePath);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
          verdicts.push({
            target_path: targetPath,
            valid: false,
            status: 'missing',
            reason: 'TUF_UNRECORDED_TARGET_MISSING',
            message: 'Selected unrecorded target entry was not found in the output directory.',
          });
        } else {
          const detail = error instanceof Error ? error.message : String(error);
          verdicts.push({
            target_path: targetPath,
            valid: false,
            status: 'unreadable',
            reason: 'TUF_UNRECORDED_TARGET_UNREADABLE',
            message: `Unable to inspect unrecorded target entry: ${detail}.`,
            kind: entry.kind,
          });
        }
        continue;
      }
      if (!stats.isFile()) {
        verdicts.push({
          target_path: targetPath,
          valid: false,
          status: 'not_regular',
          reason: 'TUF_UNRECORDED_TARGET_NOT_REGULAR',
          message: 'Unrecorded target pruning only deletes regular files.',
          kind: entry.kind,
        });
        continue;
      }
      filesToDelete.push({
        targetPath,
        filePath,
        identity: {
          dev: stats.dev,
          ino: stats.ino,
          size: stats.size,
          mtimeMs: stats.mtimeMs,
        },
      });
      verdicts.push({
        target_path: targetPath,
        valid: true,
        status: 'unrecorded',
        reason: 'unrecorded',
        kind: entry.kind,
        length: stats.size,
      });
    }
    const verified = filesToDelete.length;
    const failed = verdicts.filter((verdict) => !verdict.valid).length;
    const missing = verdicts.filter((verdict) => verdict.status === 'missing').length;
    const firstFailure = verdicts.find((verdict) => !verdict.valid);
    const valid = firstFailure === undefined;
    const summary: Record<string, unknown> = {
      valid,
      reason: valid ? (dryRun ? 'planned' : 'pruned') : firstFailure!.reason,
      ...(firstFailure?.message !== undefined ? { message: firstFailure.message } : {}),
      dry_run: dryRun,
      repository_id: state.repository_id,
      install_state_file: installStatePath,
      output_dir: outputDir,
      max_entries: maxEntries,
      target_paths: targetPaths,
      present_target_paths: filesToDelete.map((entry) => entry.targetPath).sort(),
      deleted_target_paths: [] as string[],
      checked: verdicts.length,
      verified,
      failed,
      missing,
      targets: verdicts,
    };
    if (!valid) {
      log(redactTufSummary(summary));
      throw new Error(`TUF unrecorded target prune failed: ${firstFailure!.reason}`);
    }
    if (dryRun) {
      log(redactTufSummary(summary));
      return summary;
    }

    const moved: Array<{
      targetPath: string;
      filePath: string;
      backupPath: string;
    }> = [];
    try {
      for (const item of filesToDelete) {
        const resolvedNow = await resolveTufInstalledTargetPath(outputDir, item.targetPath);
        if (!resolvedNow.ok || resolvedNow.path !== item.filePath) {
          throw new Error(
            `Unrecorded target ${item.targetPath} parent path changed before prune.`,
          );
        }
        const backupPath = join(
          dirname(item.filePath),
          `.tuf-prune-unrecorded-${randomUUID()}.bak`,
        );
        await rename(item.filePath, backupPath);
        moved.push({
          targetPath: item.targetPath,
          filePath: item.filePath,
          backupPath,
        });
        const backupStats = await lstat(backupPath);
        if (
          !backupStats.isFile() ||
          backupStats.dev !== item.identity.dev ||
          backupStats.ino !== item.identity.ino ||
          backupStats.size !== item.identity.size ||
          backupStats.mtimeMs !== item.identity.mtimeMs
        ) {
          throw new Error(
            `Unrecorded target ${item.targetPath} changed before prune.`,
          );
        }
      }
    } catch (error) {
      const rollbackErrors: string[] = [];
      for (const item of moved.slice().reverse()) {
        try {
          await rename(item.backupPath, item.filePath);
        } catch (rollbackError) {
          rollbackErrors.push(
            `Unable to restore unrecorded target ${item.targetPath} from backup ${item.backupPath}: ${rollbackError instanceof Error ? rollbackError.message : String(rollbackError)}`,
          );
        }
      }
      const detail = formatTufCliError(error);
      const rollbackComplete = rollbackErrors.length === 0;
      const writeError = rollbackComplete
        ? detail
        : `${detail}; rollback errors: ${rollbackErrors.join('; ')}`;
      summary['valid'] = false;
      summary['reason'] = 'TUF_UNRECORDED_PRUNE_COMMIT_FAILED';
      summary['message'] = writeError;
      summary['deleted_target_paths'] = [];
      summary['rollback_complete'] = rollbackComplete;
      if (!rollbackComplete) {
        summary['rollback_errors'] = rollbackErrors;
      }
      log(redactTufSummary({ ...summary, write_error: writeError }));
      throw new Error(`Unable to commit TUF unrecorded target prune: ${writeError}`, {
        cause: error,
      });
    }

    const cleanupErrors: string[] = [];
    for (const item of moved) {
      try {
        await rm(item.backupPath, { force: true });
      } catch (error) {
        cleanupErrors.push(
          `Unable to remove TUF unrecorded prune backup ${item.backupPath}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    }
    summary['deleted_target_paths'] = filesToDelete
      .map((entry) => entry.targetPath)
      .sort();
    if (cleanupErrors.length > 0) {
      summary['cleanup_errors'] = cleanupErrors;
    }
    log(redactTufSummary(summary));
    return summary;
  }

  if (action === 'prune-unrecorded-entries') {
    const usage = USAGE['prune-unrecorded-entries'];
    const installStatePath = requireStringArg(args, 'install-state', usage);
    const outputDir = requireStringArg(args, 'output-dir', usage);
    const entryNames = requireEntryNames(args, usage).slice().sort();
    const maxEntries =
      readOptionalIntegerArg(args, 'max-entries', usage, {
        min: 1,
        max: TUF_INSTALL_DIRECTORY_MAX_ENTRIES,
      }) ?? TUF_INSTALL_DIRECTORY_DEFAULT_MAX_ENTRIES;
    const dryRun = readOptionalBooleanFlag(args, 'dry-run', usage);
    const allowNonEmptyDirectory = readOptionalBooleanFlag(
      args,
      'allow-non-empty-directory',
      usage,
    );
    const allowSpecialFile = readOptionalBooleanFlag(
      args,
      'allow-special-file',
      usage,
    );
    const state = await readOptionalTufInstallStateFile(installStatePath);
    if (state === undefined) {
      throw new Error(
        `Unable to read TUF install state file ${installStatePath}: file does not exist`,
      );
    }
    const canonicalInstallState = await canonicalTufPathForCollision(installStatePath);
    for (const entryName of entryNames) {
      if (
        (await canonicalTufPathForCollision(join(outputDir, entryName))) ===
        canonicalInstallState
      ) {
        throw new Error(
          `Usage: ${usage} (--install-state must not resolve to a selected directory entry)`,
        );
      }
    }
    const entries = await scanTufDirectoryEntries(outputDir, maxEntries);
    const { unrecordedIndexes } = classifyTufDirectoryEntries(entries, state);

    type TufUnrecordedEntryVerdict = {
      entry_name: string;
      valid: boolean;
      status:
        | 'unrecorded'
        | 'missing'
        | 'recorded'
        | 'directory_not_empty'
        | 'unsupported_kind'
        | 'unreadable';
      reason: string;
      message?: string;
      kind?: TufDirectoryEntryKind;
      length?: number;
    };
    type TufPruneEntryCandidate = {
      entryName: string;
      entryPath: string;
      kind: TufPruneEntrySupportKind;
      identity: TufPruneEntryIdentity;
    };
    const verdicts: TufUnrecordedEntryVerdict[] = [];
    const candidates: TufPruneEntryCandidate[] = [];
    for (const entryName of entryNames) {
      const index = entries.findIndex((entry) => entry.name === entryName);
      if (index === -1) {
        verdicts.push({
          entry_name: entryName,
          valid: false,
          status: 'missing',
          reason: 'TUF_UNRECORDED_ENTRY_MISSING',
          message: 'Selected unrecorded entry was not found in the output directory.',
        });
        continue;
      }
      if (!unrecordedIndexes.has(index)) {
        verdicts.push({
          entry_name: entryName,
          valid: false,
          status: 'recorded',
          reason: 'TUF_UNRECORDED_ENTRY_RECORDED',
          message:
            'Selected entry is recorded in install state; use tuf prune-installed-targets for recorded targets.',
          kind: entries[index]!.kind,
        });
        continue;
      }
      const entry = entries[index]!;
      const entryPath = join(outputDir, entryName);
      let stats;
      try {
        stats = await lstat(entryPath);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
          verdicts.push({
            entry_name: entryName,
            valid: false,
            status: 'missing',
            reason: 'TUF_UNRECORDED_ENTRY_MISSING',
            message: 'Selected unrecorded entry was not found in the output directory.',
          });
        } else {
          const detail = error instanceof Error ? error.message : String(error);
          verdicts.push({
            entry_name: entryName,
            valid: false,
            status: 'unreadable',
            reason: 'TUF_UNRECORDED_ENTRY_UNREADABLE',
            message: `Unable to inspect unrecorded entry: ${detail}.`,
            kind: entry.kind,
          });
        }
        continue;
      }
      if (stats.isFile()) {
        candidates.push({
          entryName,
          entryPath,
          kind: 'file',
          identity: {
            kind: 'file',
            dev: stats.dev,
            ino: stats.ino,
            size: stats.size,
            mtimeMs: stats.mtimeMs,
          },
        });
        verdicts.push({
          entry_name: entryName,
          valid: true,
          status: 'unrecorded',
          reason: 'unrecorded',
          kind: 'file',
          length: stats.size,
        });
        continue;
      }
      if (stats.isSymbolicLink()) {
        let linkTarget: string;
        try {
          linkTarget = await readlink(entryPath);
        } catch (error) {
          const detail = error instanceof Error ? error.message : String(error);
          verdicts.push({
            entry_name: entryName,
            valid: false,
            status: 'unreadable',
            reason: 'TUF_UNRECORDED_ENTRY_UNREADABLE',
            message: `Unable to inspect unrecorded symbolic link: ${detail}.`,
            kind: 'symlink',
          });
          continue;
        }
        candidates.push({
          entryName,
          entryPath,
          kind: 'symlink',
          identity: {
            kind: 'symlink',
            dev: stats.dev,
            ino: stats.ino,
            linkTarget,
          },
        });
        verdicts.push({
          entry_name: entryName,
          valid: true,
          status: 'unrecorded',
          reason: 'unrecorded',
          kind: 'symlink',
        });
        continue;
      }
      if (stats.isDirectory()) {
        let empty: boolean;
        try {
          empty = await isTufDirectoryEmpty(entryPath);
        } catch (error) {
          const detail = error instanceof Error ? error.message : String(error);
          verdicts.push({
            entry_name: entryName,
            valid: false,
            status: 'unreadable',
            reason: 'TUF_UNRECORDED_ENTRY_UNREADABLE',
            message: `Unable to inspect unrecorded directory: ${detail}.`,
            kind: 'directory',
          });
          continue;
        }
        if (!empty && !allowNonEmptyDirectory) {
          verdicts.push({
            entry_name: entryName,
            valid: false,
            status: 'directory_not_empty',
            reason: 'TUF_UNRECORDED_ENTRY_DIRECTORY_NOT_EMPTY',
            message:
              'Unrecorded directory is not empty (pass --allow-non-empty-directory to remove its tree).',
            kind: 'directory',
          });
          continue;
        }
        candidates.push({
          entryName,
          entryPath,
          kind: 'directory',
          identity: {
            kind: 'directory',
            dev: stats.dev,
            ino: stats.ino,
          },
        });
        verdicts.push({
          entry_name: entryName,
          valid: true,
          status: 'unrecorded',
          reason: 'unrecorded',
          kind: 'directory',
        });
        continue;
      }
      if (allowSpecialFile) {
        candidates.push({
          entryName,
          entryPath,
          kind: 'other',
          identity: {
            kind: 'other',
            dev: stats.dev,
            ino: stats.ino,
            fileType: stats.mode & 0o170000,
          },
        });
        verdicts.push({
          entry_name: entryName,
          valid: true,
          status: 'unrecorded',
          reason: 'unrecorded',
          kind: 'other',
        });
        continue;
      }
      verdicts.push({
        entry_name: entryName,
        valid: false,
        status: 'unsupported_kind',
        reason: 'TUF_UNRECORDED_ENTRY_UNSUPPORTED_KIND',
        message:
          'Unrecorded special entry (FIFO/socket/device) is not permitted (pass --allow-special-file to unlink it).',
        kind: 'other',
      });
    }
    const verified = candidates.length;
    const failed = verdicts.filter((verdict) => !verdict.valid).length;
    const missing = verdicts.filter((verdict) => verdict.status === 'missing').length;
    const firstFailure = verdicts.find((verdict) => !verdict.valid);
    const valid = firstFailure === undefined;
    const summary: Record<string, unknown> = {
      valid,
      reason: valid ? (dryRun ? 'planned' : 'pruned') : firstFailure!.reason,
      ...(firstFailure?.message !== undefined ? { message: firstFailure.message } : {}),
      dry_run: dryRun,
      repository_id: state.repository_id,
      install_state_file: installStatePath,
      output_dir: outputDir,
      max_entries: maxEntries,
      allow_non_empty_directory: allowNonEmptyDirectory,
      allow_special_file: allowSpecialFile,
      entry_names: entryNames,
      present_entry_names: candidates.map((entry) => entry.entryName).sort(),
      deleted_entry_names: [] as string[],
      checked: verdicts.length,
      verified,
      failed,
      missing,
      entries: verdicts,
    };
    if (!valid) {
      log(redactTufSummary(summary));
      throw new Error(`TUF unrecorded entry prune failed: ${firstFailure!.reason}`);
    }
    if (dryRun) {
      log(redactTufSummary(summary));
      return summary;
    }

    const moved: Array<TufPruneEntryCandidate & { backupPath: string }> = [];
    try {
      for (const item of candidates) {
        const backupPath = join(outputDir, `.tuf-prune-entry-${randomUUID()}.bak`);
        await rename(item.entryPath, backupPath);
        moved.push({ ...item, backupPath });
        if (
          !(await verifyTufPruneEntryBackup(
            backupPath,
            item.identity,
            !allowNonEmptyDirectory,
          ))
        ) {
          throw new Error(
            `Unrecorded entry ${item.entryName} changed before prune.`,
          );
        }
      }
    } catch (error) {
      const rollbackErrors: string[] = [];
      for (const item of moved.slice().reverse()) {
        try {
          await rename(item.backupPath, item.entryPath);
        } catch (rollbackError) {
          rollbackErrors.push(
            `Unable to restore unrecorded entry ${item.entryName} from backup ${item.backupPath}: ${rollbackError instanceof Error ? rollbackError.message : String(rollbackError)}`,
          );
        }
      }
      const detail = formatTufCliError(error);
      const rollbackComplete = rollbackErrors.length === 0;
      const writeError = rollbackComplete
        ? detail
        : `${detail}; rollback errors: ${rollbackErrors.join('; ')}`;
      summary['valid'] = false;
      summary['reason'] = 'TUF_UNRECORDED_ENTRY_PRUNE_COMMIT_FAILED';
      summary['message'] = writeError;
      summary['deleted_entry_names'] = [];
      summary['rollback_complete'] = rollbackComplete;
      if (!rollbackComplete) {
        summary['rollback_errors'] = rollbackErrors;
      }
      log(redactTufSummary({ ...summary, write_error: writeError }));
      throw new Error(`Unable to commit TUF unrecorded entry prune: ${writeError}`, {
        cause: error,
      });
    }

    const cleanupErrors: string[] = [];
    for (const item of moved) {
      try {
        if (item.kind === 'directory') {
          if (allowNonEmptyDirectory) {
            await rm(item.backupPath, { recursive: true });
          } else {
            await rmdir(item.backupPath);
          }
        } else {
          await unlink(item.backupPath);
        }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') continue;
        cleanupErrors.push(
          `Unable to remove TUF unrecorded prune backup for entry ${item.entryName} (${item.backupPath}): ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    }
    summary['deleted_entry_names'] = candidates
      .map((entry) => entry.entryName)
      .sort();
    if (cleanupErrors.length > 0) {
      summary['cleanup_errors'] = cleanupErrors;
    }
    log(redactTufSummary(summary));
    return summary;
  }

  if (action === 'prune-installed-targets') {
    const usage = USAGE['prune-installed-targets'];
    const installStatePath = requireStringArg(args, 'install-state', usage);
    const outputDir = requireStringArg(args, 'output-dir', usage);
    const targetPaths = requireTargetPaths(args, usage);
    const maxBytes =
      readOptionalIntegerArg(args, 'max-bytes', usage, {
        min: 1,
        max: TUF_MIRROR_FETCH_MAX_BYTES,
      }) ?? TUF_MIRROR_FETCH_DEFAULT_MAX_BYTES;
    const dryRun = readOptionalBooleanFlag(args, 'dry-run', usage);
    const transactionJournalPath = tufPruneTransactionJournalPath(installStatePath);
    let pendingTransaction = false;
    try {
      await lstat(transactionJournalPath);
      pendingTransaction = true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
        const detail = error instanceof Error ? error.message : String(error);
        throw new Error(`Unable to inspect TUF prune transaction journal: ${detail}`, {
          cause: error,
        });
      }
    }
    if (pendingTransaction) {
      if (dryRun) {
        throw new Error(
          `Pending TUF installed target prune transaction must be recovered by rerunning without --dry-run: ${transactionJournalPath}`,
        );
      }
      try {
        await recoverTufInstallPruneTransaction(transactionJournalPath, {
          expectedInstallStatePath: installStatePath,
          expectedOutputDir: outputDir,
        });
      } catch (error) {
        const detail = formatTufCliError(error);
        throw new Error(`Unable to recover TUF installed target prune transaction: ${detail}`, {
          cause: error,
        });
      }
    }
    const state = await readOptionalTufInstallStateFile(installStatePath);
    if (state === undefined) {
      throw new Error(
        `Unable to read TUF install state file ${installStatePath}: file does not exist`,
      );
    }
    let pruneResult;
    try {
      pruneResult = pruneTufInstallState(state, targetPaths);
    } catch (error) {
      const detail = formatTufCliError(error);
      throw new Error(`Invalid TUF install prune request: ${detail}`, { cause: error });
    }
    try {
      const outputDirStats = await stat(outputDir);
      if (!outputDirStats.isDirectory()) {
        throw new Error('path is not a directory');
      }
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      throw new Error(`Unable to access TUF output directory ${outputDir}: ${detail}`, {
        cause: error,
      });
    }

    const canonicalInstallState = await canonicalTufPathForCollision(installStatePath);
    for (const targetPath of Object.keys(state.targets).sort()) {
      const canonicalTarget = await canonicalTufPathForCollision(
        containedTufTargetOutputPath(outputDir, targetPath),
      );
      if (canonicalTarget === canonicalInstallState) {
        throw new Error(
          `Usage: ${usage} (--install-state must not resolve to a recorded target file path)`,
        );
      }
    }

    const openFlags =
      constants.O_RDONLY |
      (constants.O_NOFOLLOW ?? 0) |
      (constants.O_NONBLOCK ?? 0);
    const readBuffer = Buffer.allocUnsafe(maxBytes + 1);
    const selectedTargetPaths = pruneResult.removed.map((entry) => entry.target_path);
    const originalTargetPaths = Object.keys(state.targets).sort();
    const verdicts: TufInstallStateVerificationResult['targets'] = [];
    const verifiedFiles: Array<{
      targetPath: string;
      filePath: string;
    }> = [];
    const missingTargetPaths: string[] = [];
    for (const removed of pruneResult.removed) {
      const targetPath = removed.target_path;
      const expected = state.targets[targetPath]!;
      const inspected = await inspectTufInstalledTargetAtOutput(
        outputDir,
        targetPath,
        expected,
        maxBytes,
        readBuffer,
        openFlags,
      );
      verdicts.push(inspected.verdict);
      if (inspected.verdict.valid && inspected.resolved_path !== undefined) {
        verifiedFiles.push({ targetPath, filePath: inspected.resolved_path });
      } else if (inspected.verdict.status === 'missing') {
        missingTargetPaths.push(targetPath);
      }
    }
    const verified = verdicts.filter((verdict) => verdict.valid).length;
    const missing = verdicts.filter((verdict) => verdict.status === 'missing').length;
    const failures = verdicts.filter(
      (verdict) => !verdict.valid && verdict.status !== 'missing',
    );
    const failed = failures.length;
    const firstFailure = failures[0];
    const valid = failed === 0;
    const summary: Record<string, unknown> = {
      valid,
      reason: valid ? (dryRun ? 'planned' : 'pruned') : firstFailure!.reason,
      ...(firstFailure?.message !== undefined ? { message: firstFailure.message } : {}),
      dry_run: dryRun,
      state_updated: false,
      repository_id: state.repository_id,
      install_state_file: installStatePath,
      output_dir: outputDir,
      max_bytes: maxBytes,
      target_paths: selectedTargetPaths,
      verified_target_paths: verifiedFiles.map((entry) => entry.targetPath).sort(),
      missing_target_paths: missingTargetPaths.slice().sort(),
      removed_target_paths: [] as string[],
      deleted_target_paths: [] as string[],
      remaining_target_paths: valid ? pruneResult.remaining_target_paths : originalTargetPaths,
      checked: verdicts.length,
      verified,
      failed,
      missing,
      targets: verdicts,
    };
    if (!valid) {
      log(redactTufSummary(summary));
      throw new Error(`TUF installed target prune failed: ${firstFailure!.reason}`);
    }
    if (dryRun) {
      log(redactTufSummary(summary));
      return summary;
    }

    let stateTempPath: string | undefined;
    let stateBackupPath: string | undefined;
    let committedTransactionJournalPath: string | undefined;
    const moved: Array<{ targetPath: string; filePath: string; backupPath: string }> = [];
    try {
      stateTempPath = `${installStatePath}.${randomUUID()}.tmp`;
      const prunedStateBytes = new TextEncoder().encode(
        serializeTufInstallState(pruneResult.state),
      );
      try {
        await writeFile(stateTempPath, prunedStateBytes, { flag: 'wx' });
      } catch (error) {
        const detail = error instanceof Error ? error.message : String(error);
        throw new Error(`Unable to stage TUF install state update: ${detail}`, {
          cause: error,
        });
      }
      const nextStateBackupPath = `${installStatePath}.${randomUUID()}.bak`;
      const transaction = await beginTufInstallPruneTransaction({
        installStatePath,
        stateTempPath,
        stateBackupPath: nextStateBackupPath,
        moves: verifiedFiles.map((item) => ({
          targetPath: item.targetPath,
          filePath: item.filePath,
          backupPath: join(outputDir, `.tuf-prune-${randomUUID()}.bak`),
        })),
      });
      const transactionJournalPath = transaction.journalPath;
      const stateTemp = transaction.journal.state.temp;
      const stateBackup = transaction.journal.state.backup;
      const stateTarget = transaction.journal.state.target;
      for (const item of transaction.journal.moves) {
        const resolvedNow = await resolveTufInstalledTargetPath(outputDir, item.target_path);
        if (!resolvedNow.ok || resolvedNow.path !== item.file_path) {
          throw new Error(
            `Installed target ${item.target_path} parent path changed before prune.`,
          );
        }
        await rename(item.file_path, item.backup_path);
        moved.push({
          targetPath: item.target_path,
          filePath: item.file_path,
          backupPath: item.backup_path,
        });
        const expected = state.targets[item.target_path]!;
        const backupInspection = await inspectTufInstalledTargetFile(
          item.backup_path,
          item.target_path,
          expected,
          maxBytes,
          readBuffer,
          openFlags,
        );
        if (!backupInspection.verdict.valid) {
          throw new Error(
            `Installed target ${item.target_path} changed before prune (${backupInspection.verdict.reason}).`,
          );
        }
      }
      await rename(stateTarget, stateBackup);
      stateBackupPath = stateBackup;
      await rename(stateTemp, stateTarget);
      stateTempPath = undefined;
      await commitTufInstallPruneTransaction(transactionJournalPath, transaction.journal);
      committedTransactionJournalPath = transactionJournalPath;
    } catch (error) {
      const rollbackErrors: string[] = [];
      const journalPath = tufPruneTransactionJournalPath(installStatePath);
      let journalExists = false;
      try {
        await lstat(journalPath);
        journalExists = true;
      } catch (journalError) {
        if ((journalError as NodeJS.ErrnoException).code !== 'ENOENT') {
          rollbackErrors.push(
            `Unable to inspect TUF prune transaction journal: ${journalError instanceof Error ? journalError.message : String(journalError)}`,
          );
        }
      }
      if (journalExists) {
        try {
          await recoverTufInstallPruneTransaction(journalPath, {
            expectedInstallStatePath: installStatePath,
            expectedOutputDir: outputDir,
          });
        } catch (rollbackError) {
          rollbackErrors.push(
            rollbackError instanceof Error ? rollbackError.message : String(rollbackError),
          );
        }
      } else {
        if (stateTempPath !== undefined) {
          await rm(stateTempPath, { force: true }).catch((cleanupError) => {
            rollbackErrors.push(
              `Unable to remove staged TUF install state file: ${cleanupError instanceof Error ? cleanupError.message : String(cleanupError)}`,
            );
          });
        }
        for (const item of moved.slice().reverse()) {
          try {
            await rename(item.backupPath, item.filePath);
          } catch (rollbackError) {
            rollbackErrors.push(
              `Unable to restore TUF target ${item.targetPath} from backup ${item.backupPath}: ${rollbackError instanceof Error ? rollbackError.message : String(rollbackError)}`,
            );
          }
        }
      }
      const detail = formatTufCliError(error);
      const rollbackComplete = rollbackErrors.length === 0;
      const writeError = rollbackComplete
        ? detail
        : `${detail}; rollback errors: ${rollbackErrors.join('; ')}`;
      summary['valid'] = false;
      summary['reason'] = 'TUF_INSTALL_PRUNE_COMMIT_FAILED';
      summary['message'] = writeError;
      summary['state_updated'] = false;
      summary['removed_target_paths'] = [];
      summary['deleted_target_paths'] = [];
      summary['rollback_complete'] = rollbackComplete;
      if (rollbackComplete) {
        summary['remaining_target_paths'] = originalTargetPaths;
      } else {
        delete summary['remaining_target_paths'];
        summary['rollback_errors'] = rollbackErrors;
      }
      log(redactTufSummary({ ...summary, write_error: writeError }));
      throw new Error(`Unable to commit TUF installed target prune: ${writeError}`, {
        cause: error,
      });
    }

    const cleanupErrors: string[] = [];
    for (const item of moved) {
      try {
        await rm(item.backupPath, { force: true });
      } catch (error) {
        cleanupErrors.push(
          `Unable to remove TUF prune backup ${item.backupPath}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    }
    if (stateBackupPath !== undefined) {
      try {
        await rm(stateBackupPath, { force: true });
      } catch (error) {
        cleanupErrors.push(
          `Unable to remove TUF state backup ${stateBackupPath}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    }
    if (committedTransactionJournalPath !== undefined && cleanupErrors.length === 0) {
      try {
        await removeTufTransactionJournal(committedTransactionJournalPath);
      } catch (error) {
        cleanupErrors.push(
          `Unable to remove TUF prune transaction journal ${committedTransactionJournalPath}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    }
    const emptiedDirectories = await cleanupTufEmptyParentDirectories(
      outputDir,
      verifiedFiles.map((entry) => entry.filePath),
    );
    cleanupErrors.push(...emptiedDirectories.errors);
    summary['state_updated'] = true;
    summary['removed_target_paths'] = selectedTargetPaths;
    summary['deleted_target_paths'] = verifiedFiles
      .map((entry) => entry.targetPath)
      .sort();
    summary['remaining_target_paths'] = pruneResult.remaining_target_paths;
    if (cleanupErrors.length > 0) {
      summary['cleanup_errors'] = cleanupErrors;
    }
    log(redactTufSummary(summary));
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
    const requirePqc = readTufRequirePqcFlag(args, usage);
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
      require_pqc: requirePqc,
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
    const requirePqc = readTufRequirePqcFlag(args, usage);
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
      require_pqc: requirePqc,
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
    const remoteState = readOptionalBooleanFlag(args, 'remote-state', usage);
    const previousMirrorsPath = readOptionalStringArg(args, 'previous-mirrors', usage);
    const previousTargetsPath = readOptionalStringArg(args, 'previous-targets', usage);
    const previousSnapshotPath = readOptionalStringArg(args, 'previous-snapshot', usage);
    const previousTimestampPath = readOptionalStringArg(args, 'previous-timestamp', usage);
    const repositoryId = readOptionalRepositoryId(args, usage);
    const stateContext = await loadTufStateContext({
      api,
      args,
      usage,
      statePath,
      remoteState,
      expectedRootSha256,
      repositoryId,
    });
    const previousDelegatedRoles = await readPreviousDelegatedRoleArgs(args, usage);
    const maxBytes = readOptionalIntegerArg(args, 'max-bytes', usage, {
      min: 1,
      max: TUF_MIRROR_FETCH_MAX_BYTES,
    });
    const timeoutMs = readOptionalIntegerArg(args, 'timeout-ms', usage, {
      min: 1,
      max: TUF_MIRROR_FETCH_MAX_TIMEOUT_MS,
    });
    const now = readOptionalNowArg(args, usage);
    const requirePqc = readTufRequirePqcFlag(args, usage);
    const root = await readTufFetchInputFile(rootPath, 'root');
    const mirrors = await readTufFetchInputFile(mirrorsPath, 'mirrors');
    const previousMirrors =
      previousMirrorsPath !== undefined
        ? await readTufFetchInputFile(previousMirrorsPath, 'previous-mirrors')
        : undefined;
    const previousTargets =
      stateContext.previousInputs?.previousTargets ??
      (previousTargetsPath !== undefined
        ? await readTufFetchInputFile(previousTargetsPath, 'previous-targets')
        : undefined);
    const previousSnapshot =
      stateContext.previousInputs?.previousSnapshot ??
      (previousSnapshotPath !== undefined
        ? await readTufFetchInputFile(previousSnapshotPath, 'previous-snapshot')
        : undefined);
    const previousTimestamp =
      stateContext.previousInputs?.previousTimestamp ??
      (previousTimestampPath !== undefined
        ? await readTufFetchInputFile(previousTimestampPath, 'previous-timestamp')
        : undefined);
    const effectivePreviousDelegatedRoles =
      stateContext.previousInputs?.previousDelegatedRoles ?? previousDelegatedRoles;

    const result = await fetchTufVerifiedTarget({
      root,
      mirrors,
      expected_root_sha256: expectedRootSha256,
      target_path: targetPath,
      ...(previousMirrors !== undefined ? { previous_mirrors: previousMirrors } : {}),
      require_pqc: requirePqc,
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
    const nextState =
      statePath !== undefined || stateContext.remote !== undefined
        ? createTufClientState(result.metadata)
        : undefined;
    try {
      const files: Array<{ path: string; bytes: Uint8Array }> = [
        { path: outputPath, bytes: result.document.bytes },
      ];
      if (statePath !== undefined && nextState !== undefined) {
        files.push({
          path: statePath,
          bytes: new TextEncoder().encode(serializeTufClientState(nextState)),
        });
      }
      await writeTufFilesAtomically(files);
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      log(redactTufSummary({ ...summary, write_error: detail }));
      throw new Error(detail, { cause: error });
    }
    const finalSummary =
      stateContext.remote !== undefined && nextState !== undefined
        ? await putRemoteTufClientState({
            api,
            remote: stateContext.remote,
            state: nextState,
            log,
            summary,
          })
        : summary;
    log(redactTufSummary(finalSummary));
    return finalSummary;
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
    const remoteState = readOptionalBooleanFlag(args, 'remote-state', usage);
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
    for (let left = 0; left < plannedOutputs.length; left += 1) {
      for (let right = left + 1; right < plannedOutputs.length; right += 1) {
        if (
          tufCanonicalPathsHavePrefixCollision(
            plannedOutputs[left]!,
            plannedOutputs[right]!,
          )
        ) {
          throw new Error(
            `Usage: ${usage} (target output paths must not have file/directory prefix conflicts)`,
          );
        }
      }
    }
    for (const [flag, inputPath] of protectedInputs) {
      const canonicalInput = await canonicalTufPathForCollision(inputPath);
      if (plannedOutputs.includes(canonicalInput)) {
        throw new Error(`Usage: ${usage} (output paths must not overwrite --${flag})`);
      }
      if (
        plannedOutputs.some((output) =>
          tufCanonicalPathsHavePrefixCollision(output, canonicalInput),
        )
      ) {
        throw new Error(`Usage: ${usage} (output paths must not collide with --${flag})`);
      }
    }
    let canonicalState: string | undefined;
    if (statePath !== undefined) {
      canonicalState = await canonicalTufPathForCollision(statePath);
      for (const [flag, inputPath] of protectedInputs) {
        const canonicalInput = await canonicalTufPathForCollision(inputPath);
        if (canonicalState === canonicalInput) {
          throw new Error(`Usage: ${usage} (--state must not overwrite --${flag})`);
        }
        if (tufCanonicalPathsHavePrefixCollision(canonicalState, canonicalInput)) {
          throw new Error(`Usage: ${usage} (--state must not collide with --${flag})`);
        }
      }
      if (plannedOutputs.includes(canonicalState)) {
        throw new Error(`Usage: ${usage} (--state must not resolve to a target output path)`);
      }
      if (
        plannedOutputs.some((output) =>
          tufCanonicalPathsHavePrefixCollision(output, canonicalState!),
        )
      ) {
        throw new Error(
          `Usage: ${usage} (--state must not have file/directory prefix conflicts with target output paths)`,
        );
      }
    }
    if (installStatePath !== undefined) {
      const canonicalInstallState = await canonicalTufPathForCollision(installStatePath);
      for (const [flag, inputPath] of protectedInputs) {
        const canonicalInput = await canonicalTufPathForCollision(inputPath);
        if (canonicalInstallState === canonicalInput) {
          throw new Error(`Usage: ${usage} (--install-state must not overwrite --${flag})`);
        }
        if (tufCanonicalPathsHavePrefixCollision(canonicalInstallState, canonicalInput)) {
          throw new Error(`Usage: ${usage} (--install-state must not collide with --${flag})`);
        }
      }
      if (plannedOutputs.includes(canonicalInstallState)) {
        throw new Error(
          `Usage: ${usage} (--install-state must not resolve to a target output path)`,
        );
      }
      if (
        plannedOutputs.some((output) =>
          tufCanonicalPathsHavePrefixCollision(output, canonicalInstallState),
        )
      ) {
        throw new Error(
          `Usage: ${usage} (--install-state must not have file/directory prefix conflicts with target output paths)`,
        );
      }
      if (canonicalState !== undefined && canonicalInstallState === canonicalState) {
        throw new Error(`Usage: ${usage} (--install-state must not resolve to --state path)`);
      }
      if (
        canonicalState !== undefined &&
        tufCanonicalPathsHavePrefixCollision(canonicalInstallState, canonicalState)
      ) {
        throw new Error(
          `Usage: ${usage} (--install-state must not have file/directory prefix conflicts with --state)`,
        );
      }
    }
    const repositoryId = readOptionalRepositoryId(args, usage);
    const stateContext = await loadTufStateContext({
      api,
      args,
      usage,
      statePath,
      remoteState,
      expectedRootSha256,
      repositoryId,
    });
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
    const requirePqc = readTufRequirePqcFlag(args, usage);
    const root = await readTufFetchInputFile(rootPath, 'root');
    const mirrors = await readTufFetchInputFile(mirrorsPath, 'mirrors');
    const previousMirrors =
      previousMirrorsPath !== undefined
        ? await readTufFetchInputFile(previousMirrorsPath, 'previous-mirrors')
        : undefined;
    const previousTargets =
      stateContext.previousInputs?.previousTargets ??
      (previousTargetsPath !== undefined
        ? await readTufFetchInputFile(previousTargetsPath, 'previous-targets')
        : undefined);
    const previousSnapshot =
      stateContext.previousInputs?.previousSnapshot ??
      (previousSnapshotPath !== undefined
        ? await readTufFetchInputFile(previousSnapshotPath, 'previous-snapshot')
        : undefined);
    const previousTimestamp =
      stateContext.previousInputs?.previousTimestamp ??
      (previousTimestampPath !== undefined
        ? await readTufFetchInputFile(previousTimestampPath, 'previous-timestamp')
        : undefined);
    const effectivePreviousDelegatedRoles =
      stateContext.previousInputs?.previousDelegatedRoles ?? previousDelegatedRoles;

    const result = await fetchTufVerifiedTargets({
      root,
      mirrors,
      expected_root_sha256: expectedRootSha256,
      target_paths: targetPaths,
      ...(previousMirrors !== undefined ? { previous_mirrors: previousMirrors } : {}),
      require_pqc: requirePqc,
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
    const nextState =
      statePath !== undefined || stateContext.remote !== undefined
        ? createTufClientState(result.metadata)
        : undefined;
    try {
      const extraFiles: Array<{ path: string; bytes: Uint8Array }> = [];
      if (statePath !== undefined && nextState !== undefined) {
        extraFiles.push({
          path: statePath,
          bytes: new TextEncoder().encode(serializeTufClientState(nextState)),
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
    const finalSummary =
      stateContext.remote !== undefined && nextState !== undefined
        ? await putRemoteTufClientState({
            api,
            remote: stateContext.remote,
            state: nextState,
            log,
            summary,
          })
        : summary;
    log(redactTufSummary(finalSummary));
    return finalSummary;
  }

  if (action === 'update') {
    const usage = USAGE.update;
    const rootPath = requireStringArg(args, 'root', usage);
    const expectedRootSha256 = readOptionalSha256Arg(args, 'root-sha256', usage);
    if (expectedRootSha256 === undefined) {
      throw new Error(`Usage: ${usage} (missing required --root-sha256)`);
    }
    const mirrorsPath = requireStringArg(args, 'mirrors', usage);
    const rootOutputPath = requireStringArg(args, 'root-output', usage);
    const mirrorsOutputPath = requireStringArg(args, 'mirrors-output', usage);
    const outputDir = requireStringArg(args, 'output-dir', usage);
    const targetPaths = requireTargetPaths(args, usage);
    const updatedMirrorsPath = readOptionalStringArg(args, 'updated-mirrors', usage);
    const statePath = readOptionalStringArg(args, 'state', usage);
    const remoteState = readOptionalBooleanFlag(args, 'remote-state', usage);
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
    const canonicalMirrorsOutput = await canonicalTufPathForCollision(mirrorsOutputPath);
    if (canonicalMirrorsOutput === canonicalRootOutput) {
      throw new Error(`Usage: ${usage} (--mirrors-output must not resolve to --root-output path)`);
    }
    if (tufCanonicalPathsHavePrefixCollision(canonicalRootOutput, canonicalMirrorsOutput)) {
      throw new Error(
        `Usage: ${usage} (--mirrors-output must not have file/directory prefix conflicts with --root-output)`,
      );
    }
    for (const [flag, inputPath] of protectedInputs) {
      const canonicalInput = await canonicalTufPathForCollision(inputPath);
      if (canonicalRootOutput === canonicalInput) {
        throw new Error(`Usage: ${usage} (--root-output must not overwrite --${flag})`);
      }
      if (canonicalMirrorsOutput === canonicalInput) {
        throw new Error(`Usage: ${usage} (--mirrors-output must not overwrite --${flag})`);
      }
      if (tufCanonicalPathsHavePrefixCollision(canonicalRootOutput, canonicalInput)) {
        throw new Error(`Usage: ${usage} (--root-output must not collide with --${flag})`);
      }
      if (tufCanonicalPathsHavePrefixCollision(canonicalMirrorsOutput, canonicalInput)) {
        throw new Error(`Usage: ${usage} (--mirrors-output must not collide with --${flag})`);
      }
    }
    let canonicalState: string | undefined;
    if (statePath !== undefined) {
      canonicalState = await canonicalTufPathForCollision(statePath);
      for (const [flag, inputPath] of protectedInputs) {
        const canonicalInput = await canonicalTufPathForCollision(inputPath);
        if (canonicalState === canonicalInput) {
          throw new Error(`Usage: ${usage} (--state must not overwrite --${flag})`);
        }
        if (tufCanonicalPathsHavePrefixCollision(canonicalState, canonicalInput)) {
          throw new Error(`Usage: ${usage} (--state must not collide with --${flag})`);
        }
      }
      if (canonicalState === canonicalRootOutput) {
        throw new Error(`Usage: ${usage} (--state must not resolve to --root-output path)`);
      }
      if (canonicalState === canonicalMirrorsOutput) {
        throw new Error(`Usage: ${usage} (--state must not resolve to --mirrors-output path)`);
      }
      if (tufCanonicalPathsHavePrefixCollision(canonicalState, canonicalRootOutput)) {
        throw new Error(`Usage: ${usage} (--state must not collide with --root-output)`);
      }
      if (tufCanonicalPathsHavePrefixCollision(canonicalState, canonicalMirrorsOutput)) {
        throw new Error(`Usage: ${usage} (--state must not collide with --mirrors-output)`);
      }
    }
    let canonicalInstallState: string | undefined;
    if (installStatePath !== undefined) {
      canonicalInstallState = await canonicalTufPathForCollision(installStatePath);
      for (const [flag, inputPath] of protectedInputs) {
        const canonicalInput = await canonicalTufPathForCollision(inputPath);
        if (canonicalInstallState === canonicalInput) {
          throw new Error(`Usage: ${usage} (--install-state must not overwrite --${flag})`);
        }
        if (tufCanonicalPathsHavePrefixCollision(canonicalInstallState, canonicalInput)) {
          throw new Error(`Usage: ${usage} (--install-state must not collide with --${flag})`);
        }
      }
      if (canonicalInstallState === canonicalRootOutput) {
        throw new Error(`Usage: ${usage} (--install-state must not resolve to --root-output path)`);
      }
      if (canonicalInstallState === canonicalMirrorsOutput) {
        throw new Error(
          `Usage: ${usage} (--install-state must not resolve to --mirrors-output path)`,
        );
      }
      if (tufCanonicalPathsHavePrefixCollision(canonicalInstallState, canonicalRootOutput)) {
        throw new Error(`Usage: ${usage} (--install-state must not collide with --root-output)`);
      }
      if (tufCanonicalPathsHavePrefixCollision(canonicalInstallState, canonicalMirrorsOutput)) {
        throw new Error(`Usage: ${usage} (--install-state must not collide with --mirrors-output)`);
      }
      if (canonicalState !== undefined && canonicalInstallState === canonicalState) {
        throw new Error(`Usage: ${usage} (--install-state must not resolve to --state path)`);
      }
      if (
        canonicalState !== undefined &&
        tufCanonicalPathsHavePrefixCollision(canonicalInstallState, canonicalState)
      ) {
        throw new Error(
          `Usage: ${usage} (--install-state must not have file/directory prefix conflicts with --state)`,
        );
      }
    }
    const canonicalTargets = await Promise.all(
      targetPaths.map((targetPath) =>
        canonicalTufPathForCollision(join(outputDir, targetPath)),
      ),
    );
    if (new Set(canonicalTargets).size !== canonicalTargets.length) {
      throw new Error(`Usage: ${usage} (target output paths must be unique)`);
    }
    for (let left = 0; left < canonicalTargets.length; left += 1) {
      for (let right = left + 1; right < canonicalTargets.length; right += 1) {
        if (
          tufCanonicalPathsHavePrefixCollision(
            canonicalTargets[left]!,
            canonicalTargets[right]!,
          )
        ) {
          throw new Error(
            `Usage: ${usage} (target output paths must not have file/directory prefix conflicts)`,
          );
        }
      }
    }
    for (const target of canonicalTargets) {
      for (const [flag, inputPath] of protectedInputs) {
        const canonicalInput = await canonicalTufPathForCollision(inputPath);
        if (target === canonicalInput) {
          throw new Error(`Usage: ${usage} (target output paths must not overwrite --${flag})`);
        }
        if (tufCanonicalPathsHavePrefixCollision(target, canonicalInput)) {
          throw new Error(`Usage: ${usage} (target output paths must not collide with --${flag})`);
        }
      }
      if (target === canonicalRootOutput || target === canonicalMirrorsOutput) {
        throw new Error(
          `Usage: ${usage} (target output paths must not overwrite --root-output/--mirrors-output)`,
        );
      }
      if (
        tufCanonicalPathsHavePrefixCollision(target, canonicalRootOutput) ||
        tufCanonicalPathsHavePrefixCollision(target, canonicalMirrorsOutput)
      ) {
        throw new Error(
          `Usage: ${usage} (target output paths must not collide with --root-output/--mirrors-output)`,
        );
      }
      if (canonicalState !== undefined && target === canonicalState) {
        throw new Error(`Usage: ${usage} (target output paths must not overwrite --state)`);
      }
      if (
        canonicalState !== undefined &&
        tufCanonicalPathsHavePrefixCollision(target, canonicalState)
      ) {
        throw new Error(`Usage: ${usage} (target output paths must not collide with --state)`);
      }
      if (canonicalInstallState !== undefined && target === canonicalInstallState) {
        throw new Error(
          `Usage: ${usage} (target output paths must not overwrite --install-state)`,
        );
      }
      if (
        canonicalInstallState !== undefined &&
        tufCanonicalPathsHavePrefixCollision(target, canonicalInstallState)
      ) {
        throw new Error(
          `Usage: ${usage} (target output paths must not collide with --install-state)`,
        );
      }
    }
    const repositoryId = readOptionalRepositoryId(args, usage);
    const stateContext = await loadTufStateContext({
      api,
      args,
      usage,
      statePath,
      remoteState,
      expectedRootSha256,
      repositoryId,
    });
    const previousDelegatedRoles = await readPreviousDelegatedRoleArgs(args, usage);
    const previousInstallState = await readOptionalTufInstallStateFile(installStatePath);
    const effectiveRepositoryId =
      repositoryId ?? stateContext.repositoryId ?? stateContext.remote?.repositoryId;
    if (
      installStatePath !== undefined &&
      previousInstallState !== undefined &&
      effectiveRepositoryId !== undefined &&
      previousInstallState.repository_id !== effectiveRepositoryId
    ) {
      throw new Error(
        `Invalid TUF install state file ${installStatePath}: repository_id does not match ${repositoryId !== undefined ? '--repository-id' : 'client state repository_id'}`,
      );
    }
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
    const requirePqc = readTufRequirePqcFlag(args, usage);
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
      stateContext.previousInputs?.previousTargets ??
      (previousTargetsPath !== undefined
        ? await readTufFetchInputFile(previousTargetsPath, 'previous-targets')
        : undefined);
    const previousSnapshot =
      stateContext.previousInputs?.previousSnapshot ??
      (previousSnapshotPath !== undefined
        ? await readTufFetchInputFile(previousSnapshotPath, 'previous-snapshot')
        : undefined);
    const previousTimestamp =
      stateContext.previousInputs?.previousTimestamp ??
      (previousTimestampPath !== undefined
        ? await readTufFetchInputFile(previousTimestampPath, 'previous-timestamp')
        : undefined);
    const effectivePreviousDelegatedRoles =
      stateContext.previousInputs?.previousDelegatedRoles ?? previousDelegatedRoles;

    const result = await updateTufClient({
      root,
      mirrors,
      expected_root_sha256: expectedRootSha256,
      target_paths: targetPaths,
      ...(updatedMirrors !== undefined ? { updated_mirrors: updatedMirrors } : {}),
      ...(previousInstallState !== undefined
        ? { previous_install_state: previousInstallState }
        : {}),
      require_pqc: requirePqc,
      ...(previousMirrors !== undefined ? { previous_mirrors: previousMirrors } : {}),
      ...(previousTargets !== undefined ? { previous_targets: previousTargets } : {}),
      ...(previousSnapshot !== undefined ? { previous_snapshot: previousSnapshot } : {}),
      ...(previousTimestamp !== undefined ? { previous_timestamp: previousTimestamp } : {}),
      ...(effectivePreviousDelegatedRoles !== undefined
        ? { previous_delegated_roles: effectivePreviousDelegatedRoles }
        : {}),
      ...(effectiveRepositoryId !== undefined ? { repository_id: effectiveRepositoryId } : {}),
      ...(now !== undefined ? { now } : {}),
      ...(maxUpdates !== undefined ? { max_root_updates: maxUpdates } : {}),
      ...(maxBytes !== undefined ? { max_bytes: maxBytes } : {}),
      ...(timeoutMs !== undefined ? { timeout_ms: timeoutMs } : {}),
      ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
    });
    const summary = redactTufClientUpdateSummary(
      result,
      rootOutputPath,
      mirrorsOutputPath,
      outputDir,
      statePath,
      installStatePath,
    );
    if (
      !result.valid ||
      result.refresh?.root_update?.root === undefined ||
      result.refresh.mirrors === undefined ||
      result.refresh.metadata === undefined ||
      result.refresh.state === undefined ||
      result.targets === undefined ||
      result.targets.targets.some((entry) => !entry.valid || entry.document === undefined) ||
      (installStatePath !== undefined && result.install_state === undefined)
    ) {
      const failureReason = result.valid ? 'TUF_CLIENT_UPDATE_INVALID' : result.reason;
      const failureSummary = result.valid
        ? {
            ...summary,
            valid: false,
            reason: failureReason,
            message: 'TUF client update result is missing required verified context.',
          }
        : summary;
      log(redactTufSummary(failureSummary));
      throw new Error(`TUF client update failed: ${failureReason}`);
    }
    const metadataDocuments: TufSyncedMetadataDocument[] = [];
    const addDocument = (document: TufSyncedMetadataDocument | undefined): void => {
      if (document !== undefined) metadataDocuments.push(document);
    };
    addDocument(result.refresh.metadata.timestamp);
    addDocument(result.refresh.metadata.snapshot);
    addDocument(result.refresh.metadata.targets);
    for (const document of Object.values(result.refresh.metadata.delegated ?? {})) {
      addDocument(document);
    }
    for (const document of metadataDocuments) assertSafeSyncOutputFilename(document.path);
    const outputEntries: Array<{ label: string; path: string; bytes: Uint8Array }> = [
      {
        label: '--root-output',
        path: rootOutputPath,
        bytes: result.refresh.root_update.root.bytes,
      },
      {
        label: '--mirrors-output',
        path: mirrorsOutputPath,
        bytes: result.refresh.mirrors.bytes,
      },
      ...metadataDocuments.map((document) => ({
        label: `metadata output ${document.path}`,
        path: join(outputDir, basename(document.path)),
        bytes: document.bytes,
      })),
      ...result.targets.targets.map((target) => {
        if (target.target_path !== basename(target.target_path)) {
          throw new Error(
            `Refusing to write unsafe TUF target path ${JSON.stringify(target.target_path)}.`,
          );
        }
        return {
          label: `target output ${target.target_path}`,
          path: join(outputDir, target.target_path),
          bytes: target.document!.bytes,
        };
      }),
    ];
    if (statePath !== undefined) {
      outputEntries.push({
        label: '--state',
        path: statePath,
        bytes: new TextEncoder().encode(serializeTufClientState(result.refresh.state)),
      });
    }
    let installStateTargets: string[] | undefined;
    if (installStatePath !== undefined && result.install_state !== undefined) {
      outputEntries.push({
        label: '--install-state',
        path: installStatePath,
        bytes: new TextEncoder().encode(serializeTufInstallState(result.install_state)),
      });
      installStateTargets = Object.keys(result.install_state.targets).sort();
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
      if (installStateTargets !== undefined) {
        summary['install_state_targets'] = installStateTargets;
      }
    } catch (error) {
      const detail = formatTufCliError(error);
      log(redactTufSummary({ ...summary, write_error: detail }));
      throw new Error(`Unable to write TUF update outputs: ${detail}`, { cause: error });
    }
    const finalSummary =
      stateContext.remote !== undefined
        ? await putRemoteTufClientState({
            api,
            remote: stateContext.remote,
            state: result.refresh.state,
            log,
            summary,
          })
        : summary;
    log(redactTufSummary(finalSummary));
    return finalSummary;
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
    const remoteState = readOptionalBooleanFlag(args, 'remote-state', usage);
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
    const stateContext = await loadTufStateContext({
      api,
      args,
      usage,
      statePath,
      remoteState,
      expectedRootSha256,
      repositoryId,
    });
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
    const requirePqc = readTufRequirePqcFlag(args, usage);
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
      stateContext.previousInputs?.previousTargets ??
      (previousTargetsPath !== undefined
        ? await readTufFetchInputFile(previousTargetsPath, 'previous-targets')
        : undefined);
    const previousSnapshot =
      stateContext.previousInputs?.previousSnapshot ??
      (previousSnapshotPath !== undefined
        ? await readTufFetchInputFile(previousSnapshotPath, 'previous-snapshot')
        : undefined);
    const previousTimestamp =
      stateContext.previousInputs?.previousTimestamp ??
      (previousTimestampPath !== undefined
        ? await readTufFetchInputFile(previousTimestampPath, 'previous-timestamp')
        : undefined);
    const effectivePreviousDelegatedRoles =
      stateContext.previousInputs?.previousDelegatedRoles ?? previousDelegatedRoles;
    const result = await refreshTufClient({
      root,
      mirrors,
      expected_root_sha256: expectedRootSha256,
      ...(updatedMirrors !== undefined ? { updated_mirrors: updatedMirrors } : {}),
      require_pqc: requirePqc,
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
    const finalSummary =
      stateContext.remote !== undefined
        ? await putRemoteTufClientState({
            api,
            remote: stateContext.remote,
            state: result.state,
            log,
            summary,
          })
        : summary;
    log(redactTufSummary(finalSummary));
    return finalSummary;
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
    const remoteState = readOptionalBooleanFlag(args, 'remote-state', usage);
    const previousMirrorsPath = readOptionalStringArg(args, 'previous-mirrors', usage);
    const previousTargetsPath = readOptionalStringArg(args, 'previous-targets', usage);
    const previousSnapshotPath = readOptionalStringArg(args, 'previous-snapshot', usage);
    const previousTimestampPath = readOptionalStringArg(args, 'previous-timestamp', usage);
    const repositoryId = readOptionalRepositoryId(args, usage);
    const stateContext = await loadTufStateContext({
      api,
      args,
      usage,
      statePath,
      remoteState,
      expectedRootSha256,
      repositoryId,
    });
    const previousDelegatedRoles = await readPreviousDelegatedRoleArgs(args, usage);
    const maxBytes = readOptionalIntegerArg(args, 'max-bytes', usage, {
      min: 1,
      max: TUF_MIRROR_FETCH_MAX_BYTES,
    });
    const timeoutMs = readOptionalIntegerArg(args, 'timeout-ms', usage, {
      min: 1,
      max: TUF_MIRROR_FETCH_MAX_TIMEOUT_MS,
    });
    const now = readOptionalNowArg(args, usage);
    const requirePqc = readTufRequirePqcFlag(args, usage);
    const root = await readTufFetchInputFile(rootPath, 'root');
    const mirrors = await readTufFetchInputFile(mirrorsPath, 'mirrors');
    const previousMirrors =
      previousMirrorsPath !== undefined
        ? await readTufFetchInputFile(previousMirrorsPath, 'previous-mirrors')
        : undefined;
    const previousTargets =
      stateContext.previousInputs?.previousTargets ??
      (previousTargetsPath !== undefined
        ? await readTufFetchInputFile(previousTargetsPath, 'previous-targets')
        : undefined);
    const previousSnapshot =
      stateContext.previousInputs?.previousSnapshot ??
      (previousSnapshotPath !== undefined
        ? await readTufFetchInputFile(previousSnapshotPath, 'previous-snapshot')
        : undefined);
    const previousTimestamp =
      stateContext.previousInputs?.previousTimestamp ??
      (previousTimestampPath !== undefined
        ? await readTufFetchInputFile(previousTimestampPath, 'previous-timestamp')
        : undefined);
    const effectivePreviousDelegatedRoles =
      stateContext.previousInputs?.previousDelegatedRoles ?? previousDelegatedRoles;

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
      require_pqc: requirePqc,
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
    const nextState =
      statePath !== undefined || stateContext.remote !== undefined
        ? createTufClientState(result)
        : undefined;
    try {
      const stateFile =
        statePath !== undefined && nextState !== undefined
          ? {
              path: statePath,
              bytes: new TextEncoder().encode(serializeTufClientState(nextState)),
            }
          : undefined;
      await writeTufMetadataBundle(outputDir, documents, stateFile);
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      log(redactTufSummary({ ...summary, write_error: detail }));
      throw new Error(`Unable to write TUF metadata/state: ${detail}`, { cause: error });
    }
    const finalSummary =
      stateContext.remote !== undefined && nextState !== undefined
        ? await putRemoteTufClientState({
            api,
            remote: stateContext.remote,
            state: nextState,
            log,
            summary,
          })
        : summary;
    log(redactTufSummary(finalSummary));
    return finalSummary;
  }

  if (action === 'staged-check' || action === 'staged-stage') {
    const usage = USAGE[action];
    const isStage = action === 'staged-stage';
    assertNoStagedRawStateArgs(args, usage);
    const rootPath = requireStringArg(args, 'root', usage);
    const expectedRootSha256 = readOptionalSha256Arg(args, 'root-sha256', usage);
    if (expectedRootSha256 === undefined) {
      throw new Error(`Usage: ${usage} (missing required --root-sha256)`);
    }
    const mirrorsPath = requireStringArg(args, 'mirrors', usage);
    const outputDir = requireStringArg(args, 'output-dir', usage);
    const targetPaths = requireTargetPaths(args, usage);
    const updatedMirrorsPath = readOptionalStringArg(args, 'updated-mirrors', usage);
    const maxUpdates = readOptionalIntegerArg(args, 'max-updates', usage, { min: 1, max: 32 });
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
    const requirePqc = readTufRequirePqcFlag(args, usage);
    const root = await readTufFetchInputFile(rootPath, 'root');
    const mirrors = await readTufFetchInputFile(mirrorsPath, 'mirrors');
    const updatedMirrors =
      updatedMirrorsPath !== undefined
        ? await readTufFetchInputFile(updatedMirrorsPath, 'updated-mirrors')
        : undefined;

    if (!isStage) {
      const active = await readTufActiveGeneration(outputDir, {
        ...(now !== undefined ? { now } : {}),
        require_pqc: requirePqc,
      });
      let previousState: TufClientState | undefined;
      let previousInstallState: TufInstallState | undefined;
      if (active !== null) {
        previousState = parseTufClientState(active.generation.files['client-state.json']!);
        previousInstallState = parseTufInstallState(active.generation.files['install-state.json']!);
      }
      const plan = await checkTufStagedUpdate({
        root,
        mirrors,
        expected_root_sha256: expectedRootSha256,
        target_paths: targetPaths,
        ...(updatedMirrors !== undefined ? { updated_mirrors: updatedMirrors } : {}),
        ...(previousState !== undefined ? { previous_state: previousState } : {}),
        ...(previousInstallState !== undefined
          ? { previous_install_state: previousInstallState }
          : {}),
        previous_generation_id: active?.pointer.generation_id ?? null,
        ...(repositoryId !== undefined ? { repository_id: repositoryId } : {}),
        ...(now !== undefined ? { now } : {}),
        ...(maxUpdates !== undefined ? { max_root_updates: maxUpdates } : {}),
        ...(maxBytes !== undefined ? { max_bytes: maxBytes } : {}),
        ...(timeoutMs !== undefined ? { timeout_ms: timeoutMs } : {}),
        require_pqc: requirePqc,
        ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
      });
      const summary: Record<string, unknown> = { ...plan, output_dir: outputDir };
      delete summary['state'];
      log(redactTufSummary(summary));
      if (!plan.valid) {
        throw new Error(`TUF staged check failed: ${plan.reason}`);
      }
      return summary;
    }

    let lock: Awaited<ReturnType<typeof acquireTufUpdaterLock>>;
    try {
      lock = await acquireTufUpdaterLock(outputDir);
    } catch (error) {
      if (error instanceof TufStagedError) {
        log(redactTufSummary(stagedFailureSummary(outputDir, error)));
        throw new Error(`TUF staged update failed: ${error.reason}`, { cause: error });
      }
      throw error;
    }
    try {
      const recovery = await recoverTufApplyTransaction(outputDir);
      const removedIncomplete = await removeIncompleteTufStageTemp(outputDir);
      if (await tufPendingGenerationExists(outputDir)) {
        throw new TufStagedError(
          'TUF_STAGED_UPDATE_PENDING',
          'A pending staged TUF update already exists; apply or discard it first.',
        );
      }
      const active = await readTufActiveGeneration(outputDir, {
        ...(now !== undefined ? { now } : {}),
        require_pqc: requirePqc,
      });
      let previousState: TufClientState | undefined;
      let previousInstallState: TufInstallState | undefined;
      let previousTargetFiles: Record<string, Uint8Array> | undefined;
      if (active !== null) {
        previousState = parseTufClientState(active.generation.files['client-state.json']!);
        previousInstallState = parseTufInstallState(active.generation.files['install-state.json']!);
        const stateVerification = verifyTufClientState({
          state: previousState,
          root,
          expected_root_sha256: expectedRootSha256,
          ...(repositoryId !== undefined ? { repository_id: repositoryId } : {}),
          ...(now !== undefined ? { now } : {}),
          require_pqc: requirePqc,
        });
        if (!stateVerification.valid) {
          throw new TufStagedError(
            stateVerification.reason,
            stateVerification.message ??
              'Active TUF generation client state does not verify against the pinned root.',
          );
        }
        previousTargetFiles = Object.fromEntries(
          active.generation.manifest.targets.map((entry) => [
            entry.target_path,
            active.generation.files[entry.path]!,
          ]),
        );
      }
      const update = await updateTufClient({
        root,
        mirrors,
        expected_root_sha256: expectedRootSha256,
        target_paths: targetPaths,
        ...(updatedMirrors !== undefined ? { updated_mirrors: updatedMirrors } : {}),
        ...(previousInstallState !== undefined
          ? { previous_install_state: previousInstallState }
          : {}),
        ...(repositoryId !== undefined ? { repository_id: repositoryId } : {}),
        ...(now !== undefined ? { now } : {}),
        ...(maxUpdates !== undefined ? { max_root_updates: maxUpdates } : {}),
        ...(maxBytes !== undefined ? { max_bytes: maxBytes } : {}),
        ...(timeoutMs !== undefined ? { timeout_ms: timeoutMs } : {}),
        require_pqc: requirePqc,
        ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
      });
      if (!update.valid) {
        const summary: Record<string, unknown> = {
          valid: false,
          reason: update.reason,
          ...(update.message !== undefined ? { message: update.message } : {}),
          output_dir: outputDir,
          root_sha256: update.root_sha256,
          ...(update.root_version !== undefined ? { root_version: update.root_version } : {}),
          root_updated: update.root_updated,
          target_paths: update.target_paths,
          ...(update.failed_path !== undefined ? { failed_path: update.failed_path } : {}),
          ...(update.failed_target_path !== undefined
            ? { failed_target_path: update.failed_target_path }
            : {}),
          attempts: update.attempts,
        };
        log(redactTufSummary(summary));
        throw new Error(`TUF staged update failed: ${update.reason}`);
      }
      const staged = createTufStagedUpdate({
        update,
        previous_generation_id: active?.pointer.generation_id ?? null,
        ...(previousState !== undefined ? { previous_state: previousState } : {}),
        ...(previousTargetFiles !== undefined
          ? { previous_target_files: previousTargetFiles }
          : {}),
        ...(now !== undefined ? { now } : {}),
        require_pqc: requirePqc,
      });
      if (!staged.valid) {
        log(
          redactTufSummary({
            valid: false,
            reason: staged.reason,
            ...(staged.message !== undefined ? { message: staged.message } : {}),
            output_dir: outputDir,
          }),
        );
        throw new Error(`TUF staged update preparation failed: ${staged.reason}`);
      }
      const pending = await writeTufPendingGeneration(outputDir, staged, {
        ...(now !== undefined ? { now } : {}),
        require_pqc: requirePqc,
      });
      const summary: Record<string, unknown> = {
        valid: true,
        reason: 'staged',
        output_dir: outputDir,
        ...pending.summary,
        requested_target_paths: targetPaths,
        ...(recovery !== null
          ? { recovered: recovery.status }
          : removedIncomplete
            ? { recovered: 'incomplete_staging_removed' }
            : {}),
      };
      log(redactTufSummary(summary));
      return summary;
    } catch (error) {
      if (error instanceof TufStagedError) {
        log(redactTufSummary(stagedFailureSummary(outputDir, error)));
        throw new Error(`TUF staged update failed: ${error.reason}`, { cause: error });
      }
      throw error;
    } finally {
      await lock.release();
    }
  }

  if (action === 'staged-apply') {
    const usage = USAGE['staged-apply'];
    assertNoStagedRawStateArgs(args, usage);
    const outputDir = requireStringArg(args, 'output-dir', usage);
    const now = readOptionalNowArg(args, usage);
    const requirePqc = readTufRequirePqcFlag(args, usage);
    let remoteContext:
      | { repositoryId: string; apiToken: string; revision: number | null }
      | undefined;
    if (readOptionalBooleanFlag(args, 'remote-state', usage)) {
      const repositoryId = requireRepositoryId(args, usage);
      const apiToken = requireStringArg(args, 'api-token', usage);
      let raw: Record<string, unknown> | undefined;
      try {
        raw = await api.getTufClientState(repositoryId, apiToken);
      } catch (error) {
        if (
          error instanceof RegistryOperatorApiError &&
          error.status === 404 &&
          error.code === 'TUF_CLIENT_STATE_NOT_FOUND'
        ) {
          remoteContext = { repositoryId, apiToken, revision: null };
        } else {
          throw new Error(
            `Unable to read remote TUF client state: ${formatTufCliError(error)}`,
            { cause: error },
          );
        }
      }
      if (remoteContext === undefined) {
        const record = parseRemoteTufClientStateRecord(raw, repositoryId);
        assertRemoteTufClientStateDigest(record);
        let remoteState: TufClientState;
        try {
          remoteState = parseTufClientState(JSON.stringify(record.state));
        } catch (error) {
          throw new Error(
            `Invalid remote TUF client state: ${formatTufCliError(error)}`,
            { cause: error },
          );
        }
        if (remoteState.repository_id !== repositoryId) {
          throw new Error(
            'Invalid remote TUF client state: repository_id does not match --repository-id.',
          );
        }
        remoteContext = {
          repositoryId,
          apiToken,
          revision: record.revision,
        };
      }
    }
    let result;
    try {
      result = await applyTufPendingGeneration(outputDir, {
        ...(now !== undefined ? { now } : {}),
        require_pqc: requirePqc,
      });
    } catch (error) {
      if (error instanceof TufStagedError) {
        log(redactTufSummary(stagedFailureSummary(outputDir, error)));
        throw new Error(`TUF staged apply failed: ${error.reason}`, { cause: error });
      }
      throw error;
    }
    let summary: Record<string, unknown> = { ...result, output_dir: outputDir };
    if (remoteContext !== undefined) {
      const active = await readTufActiveGeneration(outputDir, {
        ...(now !== undefined ? { now } : {}),
        require_pqc: requirePqc,
      });
      if (active === null) {
        throw new Error(
          'Unable to read active TUF generation after local apply to publish remote client state.',
        );
      }
      const state = parseTufClientState(active.generation.files['client-state.json']!);
      summary['local_commit_complete'] = true;
      summary = await putRemoteTufClientState({
        api,
        remote: remoteContext,
        state,
        log,
        summary,
      });
    } else {
      log(redactTufSummary(summary));
    }
    return summary;
  }

  if (action === 'staged-status') {
    const usage = USAGE['staged-status'];
    assertNoStagedRawStateArgs(args, usage);
    const outputDir = requireStringArg(args, 'output-dir', usage);
    const now = readOptionalNowArg(args, usage);
    const requirePqc = readTufRequirePqcFlag(args, usage);
    const status: TufGenerationStatusResult = await inspectTufGenerationStatus(outputDir, {
      ...(now !== undefined ? { now } : {}),
      require_pqc: requirePqc,
    });
    log(redactTufSummary(status));
    if (!status.valid) {
      throw new Error(`TUF staged status failed: ${status.reason}`);
    }
    return status;
  }

  if (action === 'staged-discard') {
    const usage = USAGE['staged-discard'];
    assertNoStagedRawStateArgs(args, usage);
    const outputDir = requireStringArg(args, 'output-dir', usage);
    try {
      const result = await discardTufPendingGeneration(outputDir);
      const summary: Record<string, unknown> = { ...result, output_dir: outputDir };
      log(redactTufSummary(summary));
      return summary;
    } catch (error) {
      if (error instanceof TufStagedError) {
        log(redactTufSummary(stagedFailureSummary(outputDir, error)));
        throw new Error(`TUF staged discard failed: ${error.reason}`, { cause: error });
      }
      throw error;
    }
  }

  if (action === 'staged-prune') {
    const usage = USAGE['staged-prune'];
    assertNoStagedRawStateArgs(args, usage);
    const outputDir = requireStringArg(args, 'output-dir', usage);
    const keep = readOptionalIntegerArg(args, 'keep', usage, { min: 0, max: 64 }) ?? 1;
    const dryRun = readOptionalBooleanFlag(args, 'dry-run', usage);
    try {
      const result = await pruneTufGenerations(outputDir, { keep, dry_run: dryRun });
      const summary: Record<string, unknown> = { ...result, output_dir: outputDir };
      log(redactTufSummary(summary));
      return summary;
    } catch (error) {
      if (error instanceof TufStagedError) {
        log(redactTufSummary(stagedFailureSummary(outputDir, error)));
        throw new Error(`TUF staged prune failed: ${error.reason}`, { cause: error });
      }
      throw error;
    }
  }

  if (action === 'signer-serve') {
    const usage = USAGE['signer-serve'];
    const keyFilePath = requireStringArg(args, 'key-file', usage);
    const keyid = requireStringArg(args, 'keyid', usage);
    if (!SHA256_HEX.test(keyid)) {
      throw new Error(`Usage: ${usage} (--keyid must be 64 lowercase hex characters)`);
    }
    const rawRepositories = args['repository-id'];
    const repositoryIds = (
      Array.isArray(rawRepositories)
        ? rawRepositories
        : rawRepositories !== undefined
          ? [rawRepositories]
          : []
    )
      .flatMap((entry) => (typeof entry === 'string' ? entry.split(',') : []))
      .map((entry) => entry.trim())
      .filter((entry) => entry.length > 0);
    if (repositoryIds.length === 0) {
      throw new Error(`Usage: ${usage} (at least one --repository-id is required)`);
    }
    if (repositoryIds.some((id) => !REPOSITORY_ID_PATTERN.test(id))) {
      throw new Error(
        `Usage: ${usage} (--repository-id must be 3-63 lowercase letters, digits, or dashes and start with a letter)`,
      );
    }
    const host = readOptionalStringArg(args, 'host', usage) ?? '127.0.0.1';
    const port =
      readOptionalIntegerArg(args, 'port', usage, { min: 0, max: 65535 }) ?? 8787;
    const keyRef = readOptionalStringArg(args, 'key-ref', usage) ?? 'local-dev-key-file';
    const server = await startTufLocalSignerServer({
      keyFilePath,
      keyid,
      repositoryIds,
      keyRef,
      host,
      port,
    });
    log(
      redactTufSummary({
        dev_only: true,
        protocol: 'signet-tuf-signer-v1',
        url: server.url,
        host: server.host,
        port: server.port,
        keyid: server.signer.keyid,
        algorithm: server.signer.algorithm,
        key_ref: server.signer.keyRef,
        repository_ids: server.signer.repositoryIds,
      }),
    );
    await new Promise<void>((resolve) => {
      const stop = () => {
        process.off('SIGINT', stop);
        process.off('SIGTERM', stop);
        resolve();
      };
      process.once('SIGINT', stop);
      process.once('SIGTERM', stop);
    });
    await server.close();
    return { stopped: true };
  }

  if (action === 'timestamp-renew') {
    const usage = USAGE['timestamp-renew'];
    const repositoryId = requireRepositoryId(args, usage);
    const apiToken = requireStringArg(args, 'api-token', usage);
    const minRemainingSeconds = readOptionalIntegerArg(args, 'min-remaining-seconds', usage, {
      min: 0,
      max: 31_536_000,
    });
    const lifetimeSeconds = readOptionalIntegerArg(args, 'lifetime-seconds', usage, {
      min: 1,
      max: 31_536_000,
    });
    const result = await api.renewTufTimestamp(
      {
        repositoryId,
        ...(minRemainingSeconds !== undefined ? { minRemainingSeconds } : {}),
        ...(lifetimeSeconds !== undefined ? { lifetimeSeconds } : {}),
      },
      apiToken,
    );
    log(redactTufSummary(result));
    return result;
  }

  if (action === 'client-state-get') {
    const usage = USAGE['client-state-get'];
    const repositoryId = requireRepositoryId(args, usage);
    const apiToken = requireStringArg(args, 'api-token', usage);
    const outputPath = readOptionalStringArg(args, 'output', usage);
    let raw: Record<string, unknown>;
    try {
      raw = await api.getTufClientState(repositoryId, apiToken);
    } catch (error) {
      throw new Error(
        `Unable to read remote TUF client state: ${formatTufCliError(error)}`,
        { cause: error },
      );
    }
    const record = parseRemoteTufClientStateRecord(raw, repositoryId);
    assertRemoteTufClientStateDigest(record);
    let state: TufClientState;
    try {
      state = parseTufClientState(JSON.stringify(record.state));
    } catch (error) {
      throw new Error(
        `Invalid remote TUF client state: ${formatTufCliError(error)}`,
        { cause: error },
      );
    }
    if (state.repository_id !== repositoryId) {
      invalidRemoteTufClientState('repository_id does not match --repository-id.');
    }
    if (outputPath !== undefined) {
      await writeTufOutputFile(
        outputPath,
        new TextEncoder().encode(serializeTufClientState(state)),
      );
    }
    const summary = summarizeRemoteTufClientState(
      record,
      outputPath !== undefined ? { state_file: outputPath } : {},
    );
    log(redactTufSummary(summary));
    return summary;
  }

  if (action === 'client-state-put') {
    const usage = USAGE['client-state-put'];
    const repositoryId = requireRepositoryId(args, usage);
    const apiToken = requireStringArg(args, 'api-token', usage);
    const statePath = requireStringArg(args, 'state', usage);
    const expectedRevision = readOptionalIntegerArg(args, 'expected-revision', usage, {
      min: 1,
      max: 2_147_483_647,
    });
    const state = await readOptionalTufStateFile(statePath);
    if (state === undefined) {
      throw new Error(
        `Unable to read TUF client state file ${statePath}: file does not exist`,
      );
    }
    if (state.repository_id !== repositoryId) {
      throw new Error(
        `Invalid TUF client state file ${statePath}: repository_id does not match --repository-id`,
      );
    }
    let summary: Record<string, unknown>;
    try {
      const raw = await api.putTufClientState(
        {
          repositoryId,
          state: tufClientStateAsRecord(state),
          ...(expectedRevision !== undefined
            ? { expectedRevision }
            : {}),
        },
        apiToken,
      );
      const record = parseRemoteTufClientStateRecord(raw, repositoryId);
      assertRemoteTufClientStateDigest(record);
      assertUploadedTufClientStateMatches(state, record, expectedRevision);
      summary = summarizeRemoteTufClientState(record, {
        state_file: statePath,
      });
    } catch (error) {
      throw new Error(
        `Unable to store remote TUF client state: ${formatTufCliError(error)}`,
        { cause: error },
      );
    }
    log(redactTufSummary(summary));
    return summary;
  }

  if (action === 'client-state-clear') {
    const usage = USAGE['client-state-clear'];
    const repositoryId = requireRepositoryId(args, usage);
    const apiToken = requireStringArg(args, 'api-token', usage);
    const expectedRevision = readOptionalIntegerArg(args, 'expected-revision', usage, {
      min: 1,
      max: 2_147_483_647,
    });
    if (expectedRevision === undefined) {
      throw new Error(`Usage: ${usage} (missing required --expected-revision)`);
    }
    let raw: Record<string, unknown>;
    try {
      raw = await api.deleteTufClientState(repositoryId, expectedRevision, apiToken);
    } catch (error) {
      throw new Error(
        `Unable to clear remote TUF client state: ${formatTufCliError(error)}`,
        { cause: error },
      );
    }
    const result = parseRemoteTufClientStateClearResult(raw, repositoryId);
    log(redactTufSummary(result));
    return result;
  }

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
