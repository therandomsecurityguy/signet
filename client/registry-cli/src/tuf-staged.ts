import {
  TufVerificationError,
  isValidTufTargetPath,
  parseTufClientState,
  parseTufInstallState,
  serializeTufClientState,
  serializeTufInstallState,
  verifyTufClientState,
  verifyTufInstallState,
  verifyTufMirrorsMetadata,
  verifyTufRootMetadata,
  verifyTufStagedTargetBindings,
  validateTufStagedUpdateHighWater,
  type TufClientState,
  type TufClientUpdateResult,
  type TufInstallState,
  type TufStagedUpdateVersions,
} from './tuf-verify.js';
import { sha256Hex } from './clients/verify.js';
import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdir, open, opendir, rename, rm, rmdir, unlink } from 'node:fs/promises';
import { hostname } from 'node:os';
import { dirname, join, resolve, sep } from 'node:path';

import { canonicalJsonString } from './tuf-verify.js';

export const TUF_STAGED_GENERATION_FORMAT = 'signet-tuf-generation-v1' as const;
export const TUF_STAGED_GENERATION_MAX_MANIFEST_BYTES = 1024 * 1024;
export const TUF_STAGED_GENERATION_MAX_FILES = 512;
export const TUF_STAGED_GENERATION_MAX_FILE_BYTES = 16 * 1024 * 1024;
export const TUF_STAGED_GENERATION_MAX_TOTAL_BYTES = 256 * 1024 * 1024;

const SHA256_HEX = /^[0-9a-f]{64}$/;
const ROLE_NAME_PATTERN = /^[a-z][a-z0-9_-]{0,63}$/;
const METADATA_FILENAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;
const TOP_LEVEL_ROLES = ['root', 'targets', 'snapshot', 'timestamp', 'mirrors'] as const;

export type TufGenerationManifestMetadataEntry = {
  role: 'targets' | 'snapshot' | 'timestamp';
  role_name: string | null;
  version: number;
  sha256: string;
  length: number;
  path: string;
};

export type TufGenerationManifestTargetEntry = {
  target_path: string;
  sha256: string;
  length: number;
  targets_role: string;
  targets_version: number;
  path: string;
};

export type TufGenerationManifestFileKind =
  | 'root'
  | 'mirrors'
  | 'metadata'
  | 'target'
  | 'client_state'
  | 'install_state';

export type TufGenerationManifestFileEntry = {
  path: string;
  sha256: string;
  length: number;
  kind: TufGenerationManifestFileKind;
};

export type TufGenerationManifest = {
  format: typeof TUF_STAGED_GENERATION_FORMAT;
  repository_id: string;
  root_sha256: string;
  root_version: number;
  consistent_snapshot: boolean;
  require_pqc: boolean;
  previous_generation_id: string | null;
  previous_root_sha256: string;
  root_updated: boolean;
  versions: TufStagedUpdateVersions;
  metadata: TufGenerationManifestMetadataEntry[];
  targets: TufGenerationManifestTargetEntry[];
  client_state_sha256: string;
  install_state_sha256: string;
  files: TufGenerationManifestFileEntry[];
};

export type TufCreateStagedUpdateInput = {
  update: TufClientUpdateResult;
  previous_generation_id?: string | null;
  previous_state?: TufClientState;
  previous_target_files?: Record<string, Uint8Array | string>;
  now?: Date | number | string;
  require_pqc?: boolean;
};

export type TufStagedUpdateResult = {
  valid: boolean;
  reason: string;
  message?: string;
  generation_id?: string;
  manifest_sha256?: string;
  repository_id?: string;
  root_sha256?: string;
  root_version?: number;
  consistent_snapshot?: boolean;
  require_pqc?: boolean;
  previous_generation_id?: string | null;
  previous_root_sha256?: string;
  root_updated?: boolean;
  versions?: TufStagedUpdateVersions;
  target_paths?: string[];
  file_count?: number;
  total_bytes?: number;
  manifest?: TufGenerationManifest;
  manifest_bytes?: Uint8Array;
  files?: Record<string, Uint8Array>;
  client_state?: TufClientState;
  install_state?: TufInstallState;
};

export type TufStagedUpdateVerificationInput = {
  manifest: TufGenerationManifest | Uint8Array | string;
  files: Record<string, Uint8Array | string>;
  generation_id?: string;
  now?: Date | number | string;
  require_pqc?: boolean;
};

export type TufStagedUpdateVerification = {
  valid: boolean;
  reason: string;
  message?: string;
  generation_id?: string;
  manifest_sha256?: string;
  repository_id?: string;
  root_sha256?: string;
  root_version?: number;
  consistent_snapshot?: boolean;
  require_pqc?: boolean;
  previous_generation_id?: string | null;
  previous_root_sha256?: string;
  root_updated?: boolean;
  versions?: TufStagedUpdateVersions;
  target_paths: string[];
  files_verified: number;
  total_bytes: number;
};

function invalidTufStagedUpdate(message: string): never {
  throw new TufVerificationError('TUF_STAGED_UPDATE_INVALID', message);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value) as object | null;
  return prototype === Object.prototype || prototype === null;
}

function canonicalStagedJson(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) invalidTufStagedUpdate('Manifest numbers must be finite.');
    return JSON.stringify(value);
  }
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStagedJson(item)).join(',')}]`;
  }
  if (isPlainRecord(value)) {
    const entries = Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalStagedJson(value[key])}`);
    return `{${entries.join(',')}}`;
  }
  invalidTufStagedUpdate(`Manifest contains an unsupported value type: ${typeof value}.`);
}

function stagedBytes(value: unknown, label: string): Uint8Array {
  if (value instanceof Uint8Array) return value;
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8');
    if (bytes.toString('utf8') !== value) {
      invalidTufStagedUpdate(`${label} must be valid UTF-8.`);
    }
    return new Uint8Array(bytes);
  }
  invalidTufStagedUpdate(`${label} must be bytes or UTF-8 text.`);
}

function strictUtf8(bytes: Uint8Array, label: string): string {
  const buffer = Buffer.from(bytes);
  const text = buffer.toString('utf8');
  if (!Buffer.from(text, 'utf8').equals(buffer)) {
    invalidTufStagedUpdate(`${label} must be valid UTF-8.`);
  }
  return text;
}

function isRepositoryId(value: unknown): value is string {
  return typeof value === 'string' && /^[a-z][a-z0-9-]{2,62}$/.test(value);
}

function isDelegatedRoleName(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    ROLE_NAME_PATTERN.test(value) &&
    !(TOP_LEVEL_ROLES as readonly string[]).includes(value)
  );
}

function isTargetsRoleName(value: unknown): value is string {
  return value === 'targets' || isDelegatedRoleName(value);
}

function isPositiveSafeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;
}

function isNonNegativeSafeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isSha256Hex(value: unknown): value is string {
  return typeof value === 'string' && SHA256_HEX.test(value);
}

function isGenerationId(value: unknown): value is string {
  return typeof value === 'string' && SHA256_HEX.test(value);
}

function isSafeMetadataFilename(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    METADATA_FILENAME_PATTERN.test(value) &&
    !value.includes('..') &&
    !value.endsWith('.')
  );
}

function normalizeVersions(value: unknown): TufStagedUpdateVersions {
  if (!isPlainRecord(value)) {
    invalidTufStagedUpdate('Manifest versions must be an object.');
  }
  const allowed = new Set(['root', 'targets', 'snapshot', 'timestamp', 'delegated']);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      invalidTufStagedUpdate(`Manifest versions contains an unsupported field: ${key}.`);
    }
  }
  if (!isPositiveSafeInteger(value['root'])) {
    invalidTufStagedUpdate('Manifest versions.root must be a positive integer.');
  }
  if (!isPositiveSafeInteger(value['targets'])) {
    invalidTufStagedUpdate('Manifest versions.targets must be a positive integer.');
  }
  const snapshot = value['snapshot'];
  if (snapshot !== null && !isPositiveSafeInteger(snapshot)) {
    invalidTufStagedUpdate('Manifest versions.snapshot must be null or a positive integer.');
  }
  const timestamp = value['timestamp'];
  if (timestamp !== null && !isPositiveSafeInteger(timestamp)) {
    invalidTufStagedUpdate('Manifest versions.timestamp must be null or a positive integer.');
  }
  if (!isPlainRecord(value['delegated'])) {
    invalidTufStagedUpdate('Manifest versions.delegated must be an object.');
  }
  const delegated: Record<string, number> = {};
  for (const roleName of Object.keys(value['delegated']).sort()) {
    const version = value['delegated'][roleName];
    if (!isDelegatedRoleName(roleName) || !isPositiveSafeInteger(version)) {
      invalidTufStagedUpdate('Manifest versions.delegated must map delegated role names to positive integers.');
    }
    delegated[roleName] = version;
  }
  return {
    root: value['root'],
    targets: value['targets'],
    snapshot: snapshot as number | null,
    timestamp: timestamp as number | null,
    delegated,
  };
}

function normalizeManifest(raw: unknown): TufGenerationManifest {
  if (!isPlainRecord(raw)) {
    invalidTufStagedUpdate('TUF generation manifest must be a JSON object.');
  }
  const allowed = new Set([
    'format',
    'repository_id',
    'root_sha256',
    'root_version',
    'consistent_snapshot',
    'require_pqc',
    'previous_generation_id',
    'previous_root_sha256',
    'root_updated',
    'versions',
    'metadata',
    'targets',
    'client_state_sha256',
    'install_state_sha256',
    'files',
  ]);
  for (const key of Object.keys(raw)) {
    if (!allowed.has(key)) {
      invalidTufStagedUpdate(`Manifest contains an unsupported field: ${key}.`);
    }
  }
  if (raw['format'] !== TUF_STAGED_GENERATION_FORMAT) {
    invalidTufStagedUpdate(`Manifest format must be ${TUF_STAGED_GENERATION_FORMAT}.`);
  }
  if (!isRepositoryId(raw['repository_id'])) {
    invalidTufStagedUpdate('Manifest repository_id is invalid.');
  }
  if (!isSha256Hex(raw['root_sha256'])) {
    invalidTufStagedUpdate('Manifest root_sha256 is invalid.');
  }
  if (!isPositiveSafeInteger(raw['root_version'])) {
    invalidTufStagedUpdate('Manifest root_version must be a positive integer.');
  }
  if (typeof raw['consistent_snapshot'] !== 'boolean') {
    invalidTufStagedUpdate('Manifest consistent_snapshot must be a boolean.');
  }
  if (typeof raw['require_pqc'] !== 'boolean') {
    invalidTufStagedUpdate('Manifest require_pqc must be a boolean.');
  }
  const previousGenerationId = raw['previous_generation_id'];
  if (previousGenerationId !== null && !isGenerationId(previousGenerationId)) {
    invalidTufStagedUpdate('Manifest previous_generation_id must be null or a SHA-256 hex digest.');
  }
  if (!isSha256Hex(raw['previous_root_sha256'])) {
    invalidTufStagedUpdate('Manifest previous_root_sha256 is invalid.');
  }
  if (typeof raw['root_updated'] !== 'boolean') {
    invalidTufStagedUpdate('Manifest root_updated must be a boolean.');
  }
  if (!raw['root_updated'] && raw['previous_root_sha256'] !== raw['root_sha256']) {
    invalidTufStagedUpdate(
      'Manifest previous_root_sha256 must equal root_sha256 when root_updated is false.',
    );
  }
  if (raw['root_updated'] && raw['previous_root_sha256'] === raw['root_sha256']) {
    invalidTufStagedUpdate(
      'Manifest previous_root_sha256 must differ from root_sha256 when root_updated is true.',
    );
  }
  if (!isSha256Hex(raw['client_state_sha256'])) {
    invalidTufStagedUpdate('Manifest client_state_sha256 is invalid.');
  }
  if (!isSha256Hex(raw['install_state_sha256'])) {
    invalidTufStagedUpdate('Manifest install_state_sha256 is invalid.');
  }
  const versions = normalizeVersions(raw['versions']);
  if (versions.root !== raw['root_version']) {
    invalidTufStagedUpdate('Manifest versions.root must match root_version.');
  }
  if (raw['consistent_snapshot'] && (versions.snapshot === null || versions.timestamp === null)) {
    invalidTufStagedUpdate(
      'Consistent-snapshot manifests must include snapshot and timestamp versions.',
    );
  }

  if (
    !Array.isArray(raw['metadata']) ||
    raw['metadata'].length > 129
  ) {
    invalidTufStagedUpdate('Manifest metadata must be an array with at most 129 entries.');
  }
  const metadata: TufGenerationManifestMetadataEntry[] = [];
  const metadataKeys = new Set<string>();
  const metadataPaths = new Set<string>();
  for (const item of raw['metadata']) {
    if (!isPlainRecord(item)) {
      invalidTufStagedUpdate('Manifest metadata entries must be objects.');
    }
    const entryAllowed = new Set(['role', 'role_name', 'version', 'sha256', 'length', 'path']);
    for (const key of Object.keys(item)) {
      if (!entryAllowed.has(key)) {
        invalidTufStagedUpdate(`Manifest metadata entry contains an unsupported field: ${key}.`);
      }
    }
    const role = item['role'];
    const roleName = item['role_name'];
    if (role !== 'targets' && role !== 'snapshot' && role !== 'timestamp') {
      invalidTufStagedUpdate('Manifest metadata role must be targets, snapshot, or timestamp.');
    }
    if (roleName !== null && !isDelegatedRoleName(roleName)) {
      invalidTufStagedUpdate('Manifest metadata role_name must be null or a delegated role name.');
    }
    if (role !== 'targets' && roleName !== null) {
      invalidTufStagedUpdate('Manifest metadata role_name is only valid for targets metadata.');
    }
    if (!isPositiveSafeInteger(item['version'])) {
      invalidTufStagedUpdate('Manifest metadata version must be a positive integer.');
    }
    if (!isSha256Hex(item['sha256'])) {
      invalidTufStagedUpdate('Manifest metadata sha256 is invalid.');
    }
    if (!isNonNegativeSafeInteger(item['length'])) {
      invalidTufStagedUpdate('Manifest metadata length must be a non-negative integer.');
    }
    const pathValue = item['path'];
    if (
      typeof pathValue !== 'string' ||
      !pathValue.startsWith('metadata/') ||
      !isSafeMetadataFilename(pathValue.slice('metadata/'.length))
    ) {
      invalidTufStagedUpdate('Manifest metadata path must be metadata/<safe filename>.');
    }
    const key = `${role}:${roleName ?? ''}`;
    if (metadataKeys.has(key)) {
      invalidTufStagedUpdate(`Manifest contains duplicate metadata role entry: ${key}.`);
    }
    if (metadataPaths.has(pathValue)) {
      invalidTufStagedUpdate(`Manifest contains duplicate metadata path: ${pathValue}.`);
    }
    metadataKeys.add(key);
    metadataPaths.add(pathValue);
    metadata.push({
      role,
      role_name: roleName as string | null,
      version: item['version'],
      sha256: item['sha256'],
      length: item['length'],
      path: pathValue,
    });
  }
  for (let index = 1; index < metadata.length; index += 1) {
    if (metadata[index - 1]!.path >= metadata[index]!.path) {
      invalidTufStagedUpdate('Manifest metadata entries must be sorted by path.');
    }
  }

  if (!Array.isArray(raw['targets']) || raw['targets'].length > 256) {
    invalidTufStagedUpdate('Manifest targets must be an array with at most 256 entries.');
  }
  const targets: TufGenerationManifestTargetEntry[] = [];
  const targetPaths = new Set<string>();
  for (const item of raw['targets']) {
    if (!isPlainRecord(item)) {
      invalidTufStagedUpdate('Manifest target entries must be objects.');
    }
    const entryAllowed = new Set([
      'target_path',
      'sha256',
      'length',
      'targets_role',
      'targets_version',
      'path',
    ]);
    for (const key of Object.keys(item)) {
      if (!entryAllowed.has(key)) {
        invalidTufStagedUpdate(`Manifest target entry contains an unsupported field: ${key}.`);
      }
    }
    if (!isValidTufTargetPath(item['target_path'])) {
      invalidTufStagedUpdate('Manifest target_path is invalid.');
    }
    if (!isSha256Hex(item['sha256'])) {
      invalidTufStagedUpdate('Manifest target sha256 is invalid.');
    }
    if (!isNonNegativeSafeInteger(item['length'])) {
      invalidTufStagedUpdate('Manifest target length must be a non-negative integer.');
    }
    if (!isTargetsRoleName(item['targets_role'])) {
      invalidTufStagedUpdate('Manifest target targets_role is invalid.');
    }
    if (!isPositiveSafeInteger(item['targets_version'])) {
      invalidTufStagedUpdate('Manifest target targets_version must be a positive integer.');
    }
    if (item['path'] !== `targets/${item['target_path']}`) {
      invalidTufStagedUpdate('Manifest target path must be targets/<target_path>.');
    }
    if (targetPaths.has(item['target_path'])) {
      invalidTufStagedUpdate(`Manifest contains duplicate target path: ${item['target_path']}.`);
    }
    targetPaths.add(item['target_path']);
    targets.push({
      target_path: item['target_path'],
      sha256: item['sha256'],
      length: item['length'],
      targets_role: item['targets_role'],
      targets_version: item['targets_version'],
      path: item['path'],
    });
  }
  for (let index = 1; index < targets.length; index += 1) {
    if (targets[index - 1]!.target_path >= targets[index]!.target_path) {
      invalidTufStagedUpdate('Manifest targets must be sorted by target_path.');
    }
  }

  if (!Array.isArray(raw['files']) || raw['files'].length > TUF_STAGED_GENERATION_MAX_FILES) {
    invalidTufStagedUpdate(
      `Manifest files must be an array with at most ${TUF_STAGED_GENERATION_MAX_FILES} entries.`,
    );
  }
  const files: TufGenerationManifestFileEntry[] = [];
  const expectedKinds = new Map<string, TufGenerationManifestFileEntry['kind']>();
  expectedKinds.set('root.json', 'root');
  expectedKinds.set('mirrors.json', 'mirrors');
  expectedKinds.set('client-state.json', 'client_state');
  expectedKinds.set('install-state.json', 'install_state');
  for (const entry of metadata) expectedKinds.set(entry.path, 'metadata');
  for (const entry of targets) expectedKinds.set(entry.path, 'target');
  const filePaths = new Set<string>();
  let totalBytes = 0;
  for (const item of raw['files']) {
    if (!isPlainRecord(item)) {
      invalidTufStagedUpdate('Manifest file entries must be objects.');
    }
    const entryAllowed = new Set(['path', 'sha256', 'length', 'kind']);
    for (const key of Object.keys(item)) {
      if (!entryAllowed.has(key)) {
        invalidTufStagedUpdate(`Manifest file entry contains an unsupported field: ${key}.`);
      }
    }
    const pathValue = item['path'];
    const kind = item['kind'];
    if (typeof pathValue !== 'string' || pathValue.length === 0 || pathValue.length > 600) {
      invalidTufStagedUpdate('Manifest file path is invalid.');
    }
    if (
      kind !== 'root' &&
      kind !== 'mirrors' &&
      kind !== 'metadata' &&
      kind !== 'target' &&
      kind !== 'client_state' &&
      kind !== 'install_state'
    ) {
      invalidTufStagedUpdate('Manifest file kind is invalid.');
    }
    if (!isSha256Hex(item['sha256'])) {
      invalidTufStagedUpdate('Manifest file sha256 is invalid.');
    }
    if (
      !isNonNegativeSafeInteger(item['length']) ||
      item['length'] > TUF_STAGED_GENERATION_MAX_FILE_BYTES
    ) {
      invalidTufStagedUpdate(
        `Manifest file length must be between 0 and ${TUF_STAGED_GENERATION_MAX_FILE_BYTES}.`,
      );
    }
    const expectedKind = expectedKinds.get(pathValue);
    if (expectedKind === undefined || expectedKind !== kind) {
      invalidTufStagedUpdate(`Manifest file entry path/kind mismatch: ${pathValue}.`);
    }
    if (filePaths.has(pathValue)) {
      invalidTufStagedUpdate(`Manifest contains duplicate file path: ${pathValue}.`);
    }
    filePaths.add(pathValue);
    totalBytes += item['length'];
    if (totalBytes > TUF_STAGED_GENERATION_MAX_TOTAL_BYTES) {
      invalidTufStagedUpdate(
        `Manifest total file bytes exceed ${TUF_STAGED_GENERATION_MAX_TOTAL_BYTES}.`,
      );
    }
    files.push({
      path: pathValue,
      sha256: item['sha256'],
      length: item['length'],
      kind,
    });
  }
  for (let index = 1; index < files.length; index += 1) {
    if (files[index - 1]!.path >= files[index]!.path) {
      invalidTufStagedUpdate('Manifest files must be sorted by path.');
    }
  }
  for (const expectedPath of expectedKinds.keys()) {
    if (!filePaths.has(expectedPath)) {
      invalidTufStagedUpdate(`Manifest files is missing required path: ${expectedPath}.`);
    }
  }
  const byPath = new Map(files.map((entry) => [entry.path, entry]));
  if (byPath.get('root.json')!.sha256 !== raw['root_sha256']) {
    invalidTufStagedUpdate('Manifest root.json file digest must equal root_sha256.');
  }
  if (byPath.get('client-state.json')!.sha256 !== raw['client_state_sha256']) {
    invalidTufStagedUpdate(
      'Manifest client-state.json file digest must equal client_state_sha256.',
    );
  }
  if (byPath.get('install-state.json')!.sha256 !== raw['install_state_sha256']) {
    invalidTufStagedUpdate(
      'Manifest install-state.json file digest must equal install_state_sha256.',
    );
  }
  for (const entry of metadata) {
    const file = byPath.get(entry.path)!;
    if (file.sha256 !== entry.sha256 || file.length !== entry.length) {
      invalidTufStagedUpdate(`Manifest metadata file entry does not match ${entry.path}.`);
    }
  }
  for (const entry of targets) {
    const file = byPath.get(entry.path)!;
    if (file.sha256 !== entry.sha256 || file.length !== entry.length) {
      invalidTufStagedUpdate(`Manifest target file entry does not match ${entry.path}.`);
    }
  }
  const normalized = {
    format: TUF_STAGED_GENERATION_FORMAT,
    repository_id: raw['repository_id'],
    root_sha256: raw['root_sha256'],
    root_version: raw['root_version'],
    consistent_snapshot: raw['consistent_snapshot'],
    require_pqc: raw['require_pqc'],
    previous_generation_id: previousGenerationId as string | null,
    previous_root_sha256: raw['previous_root_sha256'],
    root_updated: raw['root_updated'],
    versions,
    metadata,
    targets,
    client_state_sha256: raw['client_state_sha256'],
    install_state_sha256: raw['install_state_sha256'],
    files,
  } satisfies TufGenerationManifest;
  const canonicalBytes = Buffer.byteLength(canonicalStagedJson(normalized), 'utf8');
  if (canonicalBytes > TUF_STAGED_GENERATION_MAX_MANIFEST_BYTES) {
    invalidTufStagedUpdate(
      `Manifest exceeds ${TUF_STAGED_GENERATION_MAX_MANIFEST_BYTES} bytes.`,
    );
  }
  return normalized;
}

export function parseTufGenerationManifest(
  document: Uint8Array | string | TufGenerationManifest,
): TufGenerationManifest {
  if (document instanceof Uint8Array || typeof document === 'string') {
    const bytes = stagedBytes(document, 'TUF generation manifest');
    if (bytes.byteLength > TUF_STAGED_GENERATION_MAX_MANIFEST_BYTES) {
      invalidTufStagedUpdate(
        `Manifest exceeds ${TUF_STAGED_GENERATION_MAX_MANIFEST_BYTES} bytes.`,
      );
    }
    const text = strictUtf8(bytes, 'TUF generation manifest');
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      invalidTufStagedUpdate('TUF generation manifest must be valid JSON.');
    }
    const normalized = normalizeManifest(parsed);
    if (text !== canonicalStagedJson(normalized)) {
      invalidTufStagedUpdate('TUF generation manifest must be canonical JSON.');
    }
    return normalized;
  }
  return normalizeManifest(document);
}

function getStagedFileBytes(
  files: Record<string, Uint8Array | string>,
  entry: TufGenerationManifestFileEntry,
): Uint8Array {
  if (!Object.prototype.hasOwnProperty.call(files, entry.path)) {
    throw new TufVerificationError(
      'TUF_GENERATION_CORRUPT',
      `Generation file is missing: ${entry.path}.`,
    );
  }
  let bytes: Uint8Array;
  try {
    bytes = stagedBytes(files[entry.path], `Generation file ${entry.path}`);
  } catch (error) {
    if (error instanceof TufVerificationError) {
      throw new TufVerificationError('TUF_GENERATION_CORRUPT', error.message);
    }
    throw error;
  }
  if (bytes.byteLength !== entry.length) {
    throw new TufVerificationError(
      'TUF_GENERATION_CORRUPT',
      `Generation file length mismatch: ${entry.path}.`,
    );
  }
  if (sha256Hex(bytes) !== entry.sha256) {
    throw new TufVerificationError(
      'TUF_GENERATION_CORRUPT',
      `Generation file digest mismatch: ${entry.path}.`,
    );
  }
  return bytes;
}

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  return Buffer.from(left).equals(Buffer.from(right));
}

function failureVerification(
  reason: string,
  message?: string,
): TufStagedUpdateVerification {
  return {
    valid: false,
    reason,
    ...(message !== undefined ? { message } : {}),
    target_paths: [],
    files_verified: 0,
    total_bytes: 0,
  };
}

export function verifyTufStagedUpdate(
  input: TufStagedUpdateVerificationInput,
): TufStagedUpdateVerification {
  try {
    if (typeof input !== 'object' || input === null) {
      invalidTufStagedUpdate('TUF staged update verification input must be an object.');
    }
    const manifest = parseTufGenerationManifest(input.manifest);
    const canonicalBytes = new Uint8Array(
      Buffer.from(canonicalStagedJson(manifest), 'utf8'),
    );
    const generationId = sha256Hex(canonicalBytes);
    if (input.generation_id !== undefined) {
      if (!isGenerationId(input.generation_id) || input.generation_id !== generationId) {
        return failureVerification(
          'TUF_STAGED_UPDATE_ID_MISMATCH',
          'Generation directory id does not match the manifest digest.',
        );
      }
    }
    if (input.require_pqc !== undefined) {
      if (typeof input.require_pqc !== 'boolean') {
        invalidTufStagedUpdate('requirePqc must be a boolean when provided.');
      }
      if (input.require_pqc !== manifest.require_pqc) {
        return failureVerification(
          'TUF_STAGED_UPDATE_PQC_MISMATCH',
          `Manifest requires require_pqc=${manifest.require_pqc}, not ${input.require_pqc}.`,
        );
      }
    }
    if (!isPlainRecord(input.files)) {
      return failureVerification(
        'TUF_GENERATION_CORRUPT',
        'Generation files must be an object mapping relative paths to bytes or UTF-8 text.',
      );
    }
    const bytesByPath = new Map<string, Uint8Array>();
    let totalBytes = 0;
    for (const entry of manifest.files) {
      const bytes = getStagedFileBytes(input.files, entry);
      totalBytes += bytes.byteLength;
      bytesByPath.set(entry.path, bytes);
    }
    const rootBytes = bytesByPath.get('root.json')!;
    const mirrorsBytes = bytesByPath.get('mirrors.json')!;
    const clientStateBytes = bytesByPath.get('client-state.json')!;
    const installStateBytes = bytesByPath.get('install-state.json')!;

    const rootVerification = verifyTufRootMetadata({
      root: rootBytes,
      expected_sha256: manifest.root_sha256,
      repository_id: manifest.repository_id,
      ...(input.now !== undefined ? { now: input.now } : {}),
      require_pqc: manifest.require_pqc,
    });
    if (!rootVerification.valid) {
      return failureVerification(rootVerification.reason, rootVerification.message);
    }
    if (
      rootVerification.version !== manifest.root_version ||
      rootVerification.repository_id !== manifest.repository_id ||
      rootVerification.consistent_snapshot !== manifest.consistent_snapshot
    ) {
      return failureVerification(
        'TUF_GENERATION_CORRUPT',
        'Manifest root context does not match root metadata.',
      );
    }
    const mirrorsVerification = verifyTufMirrorsMetadata({
      root: rootBytes,
      mirrors: mirrorsBytes,
      expected_root_sha256: manifest.root_sha256,
      repository_id: manifest.repository_id,
      ...(input.now !== undefined ? { now: input.now } : {}),
      require_pqc: manifest.require_pqc,
    });
    if (!mirrorsVerification.valid) {
      return failureVerification(mirrorsVerification.reason, mirrorsVerification.message);
    }

    let clientState: TufClientState;
    try {
      clientState = parseTufClientState(clientStateBytes);
    } catch (error) {
      if (error instanceof TufVerificationError) {
        return failureVerification(error.code, error.message);
      }
      throw error;
    }
    if (
      clientState.repository_id !== manifest.repository_id ||
      clientState.root_sha256 !== manifest.root_sha256 ||
      clientState.root_version !== manifest.root_version ||
      clientState.consistent_snapshot !== manifest.consistent_snapshot
    ) {
      return failureVerification(
        'TUF_GENERATION_CORRUPT',
        'Client state root context does not match the manifest.',
      );
    }
    const stateVerification = verifyTufClientState({
      state: clientState,
      root: rootBytes,
      expected_root_sha256: manifest.root_sha256,
      repository_id: manifest.repository_id,
      ...(input.now !== undefined ? { now: input.now } : {}),
      require_pqc: manifest.require_pqc,
    });
    if (!stateVerification.valid) {
      return failureVerification(stateVerification.reason, stateVerification.message);
    }

    const stateVersions: TufStagedUpdateVersions = {
      root: clientState.root_version,
      targets: clientState.targets.version,
      snapshot: clientState.snapshot?.version ?? null,
      timestamp: clientState.timestamp?.version ?? null,
      delegated: Object.fromEntries(
        Object.keys(clientState.delegated ?? {})
          .sort()
          .map((roleName) => [roleName, clientState.delegated![roleName]!.version]),
      ),
    };
    if (canonicalStagedJson(stateVersions) !== canonicalStagedJson(manifest.versions)) {
      return failureVerification(
        'TUF_GENERATION_CORRUPT',
        'Manifest versions do not match client state metadata versions.',
      );
    }
    const stateEntries = new Map<
      string,
      { version: number; sha256: string; length: number; text: string }
    >();
    if (clientState.timestamp !== undefined) {
      stateEntries.set('timestamp:', clientState.timestamp);
    }
    if (clientState.snapshot !== undefined) {
      stateEntries.set('snapshot:', clientState.snapshot);
    }
    stateEntries.set('targets:', clientState.targets);
    for (const [roleName, entry] of Object.entries(clientState.delegated ?? {})) {
      stateEntries.set(`targets:${roleName}`, entry);
    }
    const seenMetadataKeys = new Set<string>();
    for (const entry of manifest.metadata) {
      const key = `${entry.role}:${entry.role_name ?? ''}`;
      const stateEntry = stateEntries.get(key);
      if (stateEntry === undefined) {
        return failureVerification(
          'TUF_GENERATION_CORRUPT',
          `Manifest metadata entry is missing from client state: ${key}.`,
        );
      }
      const textBytes = new Uint8Array(Buffer.from(stateEntry.text, 'utf8'));
      if (
        stateEntry.version !== entry.version ||
        stateEntry.sha256 !== entry.sha256 ||
        stateEntry.length !== entry.length ||
        sha256Hex(textBytes) !== entry.sha256 ||
        textBytes.byteLength !== entry.length
      ) {
        return failureVerification(
          'TUF_GENERATION_CORRUPT',
          `Manifest metadata entry does not match client state: ${key}.`,
        );
      }
      const metadataBytes = bytesByPath.get(entry.path)!;
      if (!bytesEqual(metadataBytes, textBytes)) {
        return failureVerification(
          'TUF_GENERATION_CORRUPT',
          `Metadata file bytes do not match client state text: ${entry.path}.`,
        );
      }
      seenMetadataKeys.add(key);
    }
    if (seenMetadataKeys.size !== stateEntries.size) {
      return failureVerification(
        'TUF_GENERATION_CORRUPT',
        'Manifest metadata entries do not cover every client state metadata role.',
      );
    }

    let installState: TufInstallState;
    try {
      installState = parseTufInstallState(installStateBytes);
    } catch (error) {
      if (error instanceof TufVerificationError) {
        return failureVerification(error.code, error.message);
      }
      throw error;
    }
    if (installState.repository_id !== manifest.repository_id) {
      return failureVerification(
        'TUF_GENERATION_CORRUPT',
        'Install state repository_id does not match the manifest.',
      );
    }
    const targetBindings = verifyTufStagedTargetBindings({
      repository_id: manifest.repository_id,
      targets: clientState.targets.text,
      delegated: Object.fromEntries(
        Object.entries(clientState.delegated ?? {}).map(([roleName, entry]) => [
          roleName,
          entry.text,
        ]),
      ),
      install_state: installState,
      allow_missing: manifest.previous_generation_id !== null,
    });
    if (!targetBindings.valid) {
      return failureVerification(targetBindings.reason, targetBindings.message);
    }
    const installTargetPaths = Object.keys(installState.targets).sort();
    if (
      installTargetPaths.length !== manifest.targets.length ||
      installTargetPaths.some((path, index) => path !== manifest.targets[index]!.target_path)
    ) {
      return failureVerification(
        'TUF_GENERATION_CORRUPT',
        'Manifest targets do not match install state targets.',
      );
    }
    const targetFileMap: Record<string, Uint8Array> = {};
    for (const entry of manifest.targets) {
      const stateTarget = installState.targets[entry.target_path]!;
      if (
        stateTarget.sha256 !== entry.sha256 ||
        stateTarget.length !== entry.length ||
        stateTarget.targets_role !== entry.targets_role ||
        stateTarget.targets_version !== entry.targets_version
      ) {
        return failureVerification(
          'TUF_GENERATION_CORRUPT',
          `Manifest target entry does not match install state: ${entry.target_path}.`,
        );
      }
      targetFileMap[entry.target_path] = bytesByPath.get(entry.path)!;
    }
    const installVerification = verifyTufInstallState(installState, targetFileMap);
    if (!installVerification.valid) {
      return failureVerification(installVerification.reason, installVerification.message);
    }
    return {
      valid: true,
      reason: 'verified',
      generation_id: generationId,
      manifest_sha256: generationId,
      repository_id: manifest.repository_id,
      root_sha256: manifest.root_sha256,
      root_version: manifest.root_version,
      consistent_snapshot: manifest.consistent_snapshot,
      require_pqc: manifest.require_pqc,
      previous_generation_id: manifest.previous_generation_id,
      previous_root_sha256: manifest.previous_root_sha256,
      root_updated: manifest.root_updated,
      versions: manifest.versions,
      target_paths: manifest.targets.map((entry) => entry.target_path),
      files_verified: manifest.files.length,
      total_bytes: totalBytes,
    };
  } catch (error) {
    if (error instanceof TufVerificationError) {
      return failureVerification(error.code, error.message);
    }
    throw error;
  }
}

function invalidStagedCreate(message: string): TufStagedUpdateResult {
  return { valid: false, reason: 'TUF_STAGED_UPDATE_INVALID', message };
}

export function createTufStagedUpdate(
  input: TufCreateStagedUpdateInput,
): TufStagedUpdateResult {
  try {
    if (typeof input !== 'object' || input === null) {
      return invalidStagedCreate('TUF staged update creation input must be an object.');
    }
    const requirePqc = input.require_pqc ?? true;
    if (typeof requirePqc !== 'boolean') {
      return invalidStagedCreate('requirePqc must be a boolean.');
    }
    const previousGenerationId = input.previous_generation_id ?? null;
    if (previousGenerationId !== null && !isGenerationId(previousGenerationId)) {
      return invalidStagedCreate(
        'previousGenerationId must be null or 64 lowercase hex characters.',
      );
    }
    const update = input.update;
    if (
      typeof update !== 'object' ||
      update === null ||
      !update.valid ||
      update.reason !== 'updated' ||
      update.refresh === undefined ||
      update.targets === undefined ||
      update.install_state === undefined ||
      update.refresh.root_update?.root?.bytes === undefined ||
      update.refresh.mirrors?.bytes === undefined ||
      update.refresh.metadata === undefined ||
      update.refresh.state === undefined
    ) {
      return invalidStagedCreate(
        'TUF staged update creation requires a successful verified client update result.',
      );
    }
    const rootBytes = update.refresh.root_update.root.bytes;
    const mirrorsBytes = update.refresh.mirrors.bytes;
    const metadata = update.refresh.metadata;
    const state = update.refresh.state;
    if (input.previous_state !== undefined) {
      const highWater = validateTufStagedUpdateHighWater(input.previous_state, state);
      if (!highWater.valid) {
        return {
          valid: false,
          reason: highWater.reason,
          ...(highWater.message !== undefined ? { message: highWater.message } : {}),
        };
      }
    }
    if (
      update.targets.valid !== true ||
      !Array.isArray(update.targets.targets) ||
      update.refresh.metadata.valid !== true
    ) {
      return invalidStagedCreate('Verified update refresh/target results are invalid.');
    }
    let installStateBytes: Uint8Array;
    let clientStateBytes: Uint8Array;
    try {
      clientStateBytes = new Uint8Array(
        Buffer.from(serializeTufClientState(state), 'utf8'),
      );
      installStateBytes = new Uint8Array(
        Buffer.from(serializeTufInstallState(update.install_state), 'utf8'),
      );
    } catch (error) {
      if (error instanceof TufVerificationError) {
        return { valid: false, reason: error.code, message: error.message };
      }
      throw error;
    }
    const installState = parseTufInstallState(installStateBytes);
    const previousTargetFiles = new Map<string, Uint8Array>();
    if (input.previous_target_files !== undefined) {
      if (!isPlainRecord(input.previous_target_files)) {
        return invalidStagedCreate('previousTargetFiles must be an object.');
      }
      for (const [targetPath, value] of Object.entries(input.previous_target_files)) {
        if (!isValidTufTargetPath(targetPath)) {
          return invalidStagedCreate(
            `previousTargetFiles contains an invalid target path: ${targetPath}.`,
          );
        }
        previousTargetFiles.set(
          targetPath,
          stagedBytes(value, `previousTargetFiles[${targetPath}]`),
        );
      }
    }
    const fetchedTargets = new Map<string, Uint8Array>();
    for (const entry of update.targets.targets) {
      if (
        !entry.valid ||
        entry.document === undefined ||
        !isValidTufTargetPath(entry.target_path)
      ) {
        return invalidStagedCreate(
          `Verified target result is incomplete for ${String(entry.target_path)}.`,
        );
      }
      fetchedTargets.set(entry.target_path, entry.document.bytes);
    }
    const targetBytes = new Map<string, Uint8Array>();
    for (const targetPath of Object.keys(installState.targets).sort()) {
      const expected = installState.targets[targetPath]!;
      const bytes = fetchedTargets.get(targetPath) ?? previousTargetFiles.get(targetPath);
      if (bytes === undefined) {
        return invalidStagedCreate(
          `Staged update is missing preserved target bytes for ${targetPath}.`,
        );
      }
      if (bytes.byteLength !== expected.length || sha256Hex(bytes) !== expected.sha256) {
        return invalidStagedCreate(
          `Staged update target bytes do not match install state for ${targetPath}.`,
        );
      }
      targetBytes.set(targetPath, bytes);
    }
    for (const targetPath of fetchedTargets.keys()) {
      if (!Object.prototype.hasOwnProperty.call(installState.targets, targetPath)) {
        return invalidStagedCreate(
          `Fetched target ${targetPath} is not present in the merged install state.`,
        );
      }
    }
    const files = new Map<string, Uint8Array>();
    files.set('root.json', rootBytes);
    files.set('mirrors.json', mirrorsBytes);
    files.set('client-state.json', clientStateBytes);
    files.set('install-state.json', installStateBytes);
    for (const [targetPath, bytes] of targetBytes) {
      files.set(`targets/${targetPath}`, bytes);
    }
    const metadataEntries: Array<{
      representative: TufGenerationManifestMetadataEntry;
      bytes: Uint8Array;
    }> = [];
    const addMetadataDoc = (
      role: 'targets' | 'snapshot' | 'timestamp',
      roleName: string | null,
      document:
        | {
            path: string;
            sha256: string;
            length: number;
            bytes: Uint8Array;
          }
        | undefined,
      stateEntry: { version: number; sha256: string; length: number } | undefined,
    ): boolean => {
      if (document === undefined || stateEntry === undefined) {
        return document === undefined && stateEntry === undefined;
      }
      if (!isSafeMetadataFilename(document.path)) {
        return false;
      }
      metadataEntries.push({
        representative: {
          role,
          role_name: roleName,
          version: stateEntry.version,
          sha256: document.sha256,
          length: document.length,
          path: `metadata/${document.path}`,
        },
        bytes: document.bytes,
      });
      return true;
    };
    if (
      !addMetadataDoc('timestamp', null, metadata.timestamp, state.timestamp) ||
      !addMetadataDoc('snapshot', null, metadata.snapshot, state.snapshot) ||
      !addMetadataDoc('targets', null, metadata.targets, state.targets)
    ) {
      return invalidStagedCreate('Update metadata documents do not match client state roles.');
    }
    const metadataDelegated = metadata.delegated ?? {};
    const stateDelegated = state.delegated ?? {};
    const delegatedNames = [
      ...new Set([...Object.keys(metadataDelegated), ...Object.keys(stateDelegated)]),
    ].sort();
    for (const roleName of delegatedNames) {
      if (
        !addMetadataDoc(
          'targets',
          roleName,
          metadataDelegated[roleName],
          stateDelegated[roleName],
        )
      ) {
        return invalidStagedCreate(
          `Delegated metadata document/state mismatch for role ${roleName}.`,
        );
      }
    }
    metadataEntries.sort((left, right) =>
      left.representative.path < right.representative.path
        ? -1
        : left.representative.path > right.representative.path
          ? 1
          : 0,
    );
    for (const entry of metadataEntries) {
      if (files.has(entry.representative.path)) {
        return invalidStagedCreate(
          `Staged update contains duplicate metadata filename: ${entry.representative.path}.`,
        );
      }
      files.set(entry.representative.path, entry.bytes);
    }
    const manifestMetadata = metadataEntries.map((entry) => entry.representative);
    const manifestTargets: TufGenerationManifestTargetEntry[] = Object.keys(
      installState.targets,
    )
      .sort()
      .map((targetPath) => {
        const entry = installState.targets[targetPath]!;
        return {
          target_path: targetPath,
          sha256: entry.sha256,
          length: entry.length,
          targets_role: entry.targets_role,
          targets_version: entry.targets_version,
          path: `targets/${targetPath}`,
        };
      });
    const fileEntries: TufGenerationManifestFileEntry[] = [...files.keys()]
      .sort()
      .map((pathValue) => {
        const kind: TufGenerationManifestFileKind =
          pathValue === 'root.json'
            ? 'root'
            : pathValue === 'mirrors.json'
              ? 'mirrors'
              : pathValue === 'client-state.json'
                ? 'client_state'
                : pathValue === 'install-state.json'
                  ? 'install_state'
                  : pathValue.startsWith('metadata/')
                    ? 'metadata'
                    : 'target';
        const bytes = files.get(pathValue)!;
        return {
          path: pathValue,
          sha256: sha256Hex(bytes),
          length: bytes.byteLength,
          kind,
        };
      });
    const versions: TufStagedUpdateVersions = {
      root: state.root_version,
      targets: state.targets.version,
      snapshot: state.snapshot?.version ?? null,
      timestamp: state.timestamp?.version ?? null,
      delegated: Object.fromEntries(
        Object.keys(state.delegated ?? {})
          .sort()
          .map((roleName) => [roleName, state.delegated![roleName]!.version]),
      ),
    };
    const previousRootSha256 = update.previous_root_sha256;
    if (!isSha256Hex(previousRootSha256)) {
      return invalidStagedCreate('Update previous_root_sha256 is invalid.');
    }
    const manifest: TufGenerationManifest = {
      format: TUF_STAGED_GENERATION_FORMAT,
      repository_id: installState.repository_id,
      root_sha256: update.root_sha256,
      root_version: update.root_version ?? state.root_version,
      consistent_snapshot: state.consistent_snapshot,
      require_pqc: requirePqc,
      previous_generation_id: previousGenerationId,
      previous_root_sha256: previousRootSha256,
      root_updated: update.root_updated,
      versions,
      metadata: manifestMetadata,
      targets: manifestTargets,
      client_state_sha256: sha256Hex(clientStateBytes),
      install_state_sha256: sha256Hex(installStateBytes),
      files: fileEntries,
    };
    const manifestBytes = new Uint8Array(Buffer.from(canonicalStagedJson(manifest), 'utf8'));
    const generationId = sha256Hex(manifestBytes);
    const filesRecord: Record<string, Uint8Array> = {};
    for (const pathValue of [...files.keys()].sort()) {
      filesRecord[pathValue] = files.get(pathValue)!;
    }
    const verification = verifyTufStagedUpdate({
      manifest: manifestBytes,
      files: filesRecord,
      generation_id: generationId,
      ...(input.now !== undefined ? { now: input.now } : {}),
      require_pqc: requirePqc,
    });
    if (!verification.valid) {
      return {
        valid: false,
        reason: verification.reason,
        ...(verification.message !== undefined ? { message: verification.message } : {}),
      };
    }
    return {
      valid: true,
      reason: 'staged',
      generation_id: generationId,
      manifest_sha256: generationId,
      repository_id: manifest.repository_id,
      root_sha256: manifest.root_sha256,
      root_version: manifest.root_version,
      consistent_snapshot: manifest.consistent_snapshot,
      require_pqc: manifest.require_pqc,
      previous_generation_id: manifest.previous_generation_id,
      previous_root_sha256: manifest.previous_root_sha256,
      root_updated: manifest.root_updated,
      versions: manifest.versions,
      target_paths: manifest.targets.map((entry) => entry.target_path),
      file_count: manifest.files.length,
      total_bytes: verification.total_bytes,
      manifest,
      manifest_bytes: manifestBytes,
      files: filesRecord,
      client_state: state,
      install_state: installState,
    };
  } catch (error) {
    if (error instanceof TufVerificationError) {
      return {
        valid: false,
        reason: error.code,
        ...(error.message !== undefined ? { message: error.message } : {}),
      };
    }
    throw error;
  }
}

export const TUF_GENERATIONS_DIRNAME = '.tuf-generations';
const TUF_ACTIVE_POINTER_FILENAME = 'active.json';
const TUF_PENDING_DIRNAME = 'pending';
const TUF_STAGE_TEMP_DIRNAME = '.stage-incomplete';
const TUF_APPLY_JOURNAL_FILENAME = 'apply-transaction.json';
const TUF_UPDATER_LOCK_FILENAME = 'updater.lock';
const TUF_GENERATION_MANIFEST_FILENAME = 'generation.json';
const TUF_ACTIVE_POINTER_FORMAT = 'signet-tuf-active-generation-v1';
const TUF_APPLY_JOURNAL_KIND = 'tuf_apply_transaction';
const TUF_UPDATER_DEFAULT_STALE_MS = 5 * 60 * 1000;
const TUF_GENERATION_MAX_WALK_ENTRIES = 2048;
const TUF_GENERATION_MAX_WALK_DEPTH = 20;

export class TufStagedError extends Error {
  constructor(
    readonly reason: string,
    message: string,
  ) {
    super(message);
    this.name = 'TufStagedError';
  }
}

export type TufActivePointer = {
  format: typeof TUF_ACTIVE_POINTER_FORMAT;
  generation_id: string;
  manifest_sha256: string;
};

export type TufGenerationSummary = {
  generation_id: string;
  manifest_sha256: string;
  repository_id: string;
  root_sha256: string;
  root_version: number;
  consistent_snapshot: boolean;
  require_pqc: boolean;
  previous_generation_id: string | null;
  previous_root_sha256: string;
  root_updated: boolean;
  versions: TufStagedUpdateVersions;
  target_paths: string[];
  file_count: number;
  total_bytes: number;
};

export type TufLoadedGeneration = {
  manifest: TufGenerationManifest;
  manifest_bytes: Uint8Array;
  files: Record<string, Uint8Array>;
  verification: TufStagedUpdateVerification;
  summary: TufGenerationSummary;
};

export type TufUpdaterLockInfo = {
  version: 1;
  pid: number;
  hostname: string;
  started_at: string;
  token: string;
};

export type TufApplyTransactionJournal = {
  version: 1;
  kind: typeof TUF_APPLY_JOURNAL_KIND;
  status: 'prepared' | 'committed';
  generation_id: string;
  manifest_sha256: string;
  previous_active: TufActivePointer | null;
};

export type TufApplyRecoveryResult = {
  status: 'rolled_back' | 'rolled_forward';
  generation_id: string;
};

export type TufApplyPendingResult = {
  valid: true;
  reason: 'applied' | 'already_applied';
  changed: boolean;
  generation_id: string;
  manifest_sha256: string;
  repository_id: string;
  root_sha256: string;
  root_version: number;
  consistent_snapshot: boolean;
  require_pqc: boolean;
  previous_generation_id: string | null;
  previous_root_sha256: string;
  root_updated: boolean;
  versions: TufStagedUpdateVersions;
  target_paths: string[];
  file_count: number;
  total_bytes: number;
  recovered?: 'rolled_back' | 'rolled_forward' | 'incomplete_staging_removed';
};

export type TufGenerationStatusResult = {
  output_dir: string;
  valid: boolean;
  reason: string;
  message?: string;
  has_active: boolean;
  active?: TufGenerationSummary;
  pending?: TufGenerationSummary & { matches_active: boolean };
  pending_matches_active: boolean;
  apply_transaction: {
    status: 'prepared' | 'committed';
    generation_id: string;
    manifest_sha256: string;
  } | null;
  recovery_needed: boolean;
  incomplete_staging: boolean;
  locked: boolean;
  lock?: {
    pid: number;
    hostname: string;
    started_at: string;
  };
  lock_invalid?: boolean;
};

function stagedErrorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function errnoCode(error: unknown): string | undefined {
  return typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    typeof (error as { code?: unknown }).code === 'string'
    ? (error as { code: string }).code
    : undefined;
}

function isValidSha256(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
}

function generationsRoot(outputDir: string): string {
  return join(resolve(outputDir), TUF_GENERATIONS_DIRNAME);
}

function activePointerPath(outputDir: string): string {
  return join(generationsRoot(outputDir), TUF_ACTIVE_POINTER_FILENAME);
}

function pendingGenerationPath(outputDir: string): string {
  return join(generationsRoot(outputDir), TUF_PENDING_DIRNAME);
}

function stageTempPath(outputDir: string): string {
  return join(generationsRoot(outputDir), TUF_STAGE_TEMP_DIRNAME);
}

function applyJournalPath(outputDir: string): string {
  return join(generationsRoot(outputDir), TUF_APPLY_JOURNAL_FILENAME);
}

function lockFilePath(outputDir: string): string {
  return join(generationsRoot(outputDir), TUF_UPDATER_LOCK_FILENAME);
}

function generationPath(outputDir: string, generationId: string): string {
  if (!isValidSha256(generationId)) {
    throw new TufStagedError('TUF_GENERATION_CORRUPT', 'Generation id is invalid.');
  }
  return join(generationsRoot(outputDir), generationId);
}

async function lstatOptional(filePath: string) {
  try {
    return await lstat(filePath);
  } catch (error) {
    if (errnoCode(error) === 'ENOENT') return undefined;
    throw error;
  }
}

async function fsyncDirectoryBestEffort(directory: string): Promise<void> {
  try {
    const handle = await open(directory, constants.O_RDONLY);
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
  } catch {
    // Directory fsync is platform-dependent; atomic rename is the ordering point.
  }
}

async function readRegularFileBounded(
  filePath: string,
  maxBytes: number,
  label: string,
  corruptReason = 'TUF_GENERATION_CORRUPT',
): Promise<Uint8Array> {
  const flags =
    constants.O_RDONLY |
    (constants.O_NOFOLLOW ?? 0) |
    (constants.O_NONBLOCK ?? 0);
  let handle;
  try {
    handle = await open(filePath, flags);
  } catch (error) {
    throw new TufStagedError(
      corruptReason,
      `Unable to read ${label}: ${stagedErrorMessage(error)}`,
    );
  }
  try {
    const stats = await handle.stat();
    if (!stats.isFile()) {
      throw new TufStagedError(corruptReason, `${label} must be a regular file.`);
    }
    if (stats.size > maxBytes) {
      throw new TufStagedError(
        corruptReason,
        `${label} exceeds the ${maxBytes} byte limit.`,
      );
    }
    const chunks: Buffer[] = [];
    let total = 0;
    for (;;) {
      const remaining = maxBytes + 1 - total;
      if (remaining <= 0) {
        throw new TufStagedError(
          corruptReason,
          `${label} exceeds the ${maxBytes} byte limit.`,
        );
      }
      const buffer = Buffer.allocUnsafe(Math.min(65536, remaining));
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        throw new TufStagedError(
          corruptReason,
          `${label} exceeds the ${maxBytes} byte limit.`,
        );
      }
      chunks.push(buffer.subarray(0, bytesRead));
    }
    return new Uint8Array(Buffer.concat(chunks, total));
  } catch (error) {
    if (error instanceof TufStagedError) throw error;
    throw new TufStagedError(
      corruptReason,
      `Unable to read ${label}: ${stagedErrorMessage(error)}`,
    );
  } finally {
    await handle.close().catch(() => undefined);
  }
}

async function readOptionalRegularFileBounded(
  filePath: string,
  maxBytes: number,
  label: string,
  corruptReason = 'TUF_GENERATION_CORRUPT',
): Promise<Uint8Array | undefined> {
  const stats = await lstatOptional(filePath);
  if (stats === undefined) return undefined;
  if (stats.isSymbolicLink() || !stats.isFile()) {
    throw new TufStagedError(corruptReason, `${label} must be a regular file.`);
  }
  return await readRegularFileBounded(filePath, maxBytes, label, corruptReason);
}

async function writeFileDurable(
  filePath: string,
  bytes: Uint8Array,
  corruptReason = 'TUF_GENERATION_CORRUPT',
): Promise<void> {
  const directory = dirname(filePath);
  const tempPath = `${filePath}.${randomUUID()}.tmp`;
  let handle;
  try {
    handle = await open(tempPath, 'wx', 0o600);
    await handle.writeFile(bytes);
    await handle.sync();
  } catch (error) {
    if (handle !== undefined) await handle.close().catch(() => undefined);
    await rm(tempPath, { force: true }).catch(() => undefined);
    throw new TufStagedError(
      corruptReason,
      `Unable to write ${filePath}: ${stagedErrorMessage(error)}`,
    );
  }
  await handle.close().catch(() => undefined);
  try {
    await rename(tempPath, filePath);
  } catch (error) {
    await rm(tempPath, { force: true }).catch(() => undefined);
    throw new TufStagedError(
      corruptReason,
      `Unable to commit ${filePath}: ${stagedErrorMessage(error)}`,
    );
  }
  await fsyncDirectoryBestEffort(directory);
}

async function ensureRealDirectory(
  directoryPath: string,
  create: boolean,
  label: string,
): Promise<boolean> {
  const stats = await lstatOptional(directoryPath);
  if (stats !== undefined) {
    if (stats.isSymbolicLink() || !stats.isDirectory()) {
      throw new TufStagedError(
        'TUF_GENERATION_CORRUPT',
        `${label} must be a real directory: ${directoryPath}`,
      );
    }
    return true;
  }
  if (!create) return false;
  try {
    await mkdir(directoryPath, { recursive: true, mode: 0o700 });
  } catch (error) {
    throw new TufStagedError(
      'TUF_GENERATION_CORRUPT',
      `Unable to create ${label}: ${stagedErrorMessage(error)}`,
    );
  }
  return true;
}

async function ensureGenerationsDirectory(
  outputDir: string,
  create: boolean,
): Promise<boolean> {
  const outputExists = await ensureRealDirectory(resolve(outputDir), create, 'TUF output directory');
  if (!outputExists) return false;
  return await ensureRealDirectory(generationsRoot(outputDir), create, 'TUF generations directory');
}

function strictGenerationUtf8(bytes: Uint8Array, label: string, reason = 'TUF_GENERATION_CORRUPT'): string {
  const buffer = Buffer.from(bytes);
  const text = buffer.toString('utf8');
  if (!Buffer.from(text, 'utf8').equals(buffer)) {
    throw new TufStagedError(reason, `${label} must be valid UTF-8.`);
  }
  return text;
}

function validateActivePointer(value: unknown): TufActivePointer {
  if (!isPlainRecord(value)) {
    throw new TufStagedError('TUF_GENERATION_CORRUPT', 'Active generation pointer must be an object.');
  }
  const allowed = new Set(['format', 'generation_id', 'manifest_sha256']);
  if (Object.keys(value).some((key) => !allowed.has(key))) {
    throw new TufStagedError(
      'TUF_GENERATION_CORRUPT',
      'Active generation pointer contains an unsupported field.',
    );
  }
  if (value['format'] !== TUF_ACTIVE_POINTER_FORMAT) {
    throw new TufStagedError(
      'TUF_GENERATION_CORRUPT',
      'Active generation pointer format is invalid.',
    );
  }
  if (
    !isValidSha256(value['generation_id']) ||
    !isValidSha256(value['manifest_sha256']) ||
    value['generation_id'] !== value['manifest_sha256']
  ) {
    throw new TufStagedError(
      'TUF_GENERATION_CORRUPT',
      'Active generation pointer digests are invalid.',
    );
  }
  return {
    format: TUF_ACTIVE_POINTER_FORMAT,
    generation_id: value['generation_id'],
    manifest_sha256: value['manifest_sha256'],
  };
}

export async function readTufActivePointer(
  outputDir: string,
): Promise<TufActivePointer | null> {
  const bytes = await readOptionalRegularFileBounded(
    activePointerPath(outputDir),
    16 * 1024,
    'active generation pointer',
  );
  if (bytes === undefined) return null;
  const text = strictGenerationUtf8(bytes, 'Active generation pointer');
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new TufStagedError('TUF_GENERATION_CORRUPT', 'Active generation pointer must be valid JSON.');
  }
  const pointer = validateActivePointer(parsed);
  if (text !== canonicalJsonString(pointer)) {
    throw new TufStagedError(
      'TUF_GENERATION_CORRUPT',
      'Active generation pointer must be canonical JSON.',
    );
  }
  return pointer;
}

async function writeActivePointer(outputDir: string, pointer: TufActivePointer): Promise<void> {
  const validated = validateActivePointer(pointer);
  await writeFileDurable(
    activePointerPath(outputDir),
    Buffer.from(canonicalJsonString(validated), 'utf8'),
  );
}

function summaryFromGeneration(
  manifest: TufGenerationManifest,
  verification: TufStagedUpdateVerification,
): TufGenerationSummary {
  return {
    generation_id: verification.generation_id!,
    manifest_sha256: verification.manifest_sha256!,
    repository_id: manifest.repository_id,
    root_sha256: manifest.root_sha256,
    root_version: manifest.root_version,
    consistent_snapshot: manifest.consistent_snapshot,
    require_pqc: manifest.require_pqc,
    previous_generation_id: manifest.previous_generation_id,
    previous_root_sha256: manifest.previous_root_sha256,
    root_updated: manifest.root_updated,
    versions: manifest.versions,
    target_paths: verification.target_paths,
    file_count: manifest.files.length,
    total_bytes: verification.total_bytes,
  };
}

export async function readTufGenerationDirectory(
  directoryPath: string,
  options: {
    generationId?: string;
    now?: Date | number | string;
    require_pqc?: boolean;
    label?: string;
  } = {},
): Promise<TufLoadedGeneration> {
  const label = options.label ?? 'TUF generation directory';
  const rootStats = await lstatOptional(directoryPath);
  if (rootStats === undefined) {
    throw new TufStagedError('TUF_GENERATION_CORRUPT', `${label} does not exist.`);
  }
  if (rootStats.isSymbolicLink() || !rootStats.isDirectory()) {
    throw new TufStagedError('TUF_GENERATION_CORRUPT', `${label} must be a real directory.`);
  }
  const manifestBytes = await readRegularFileBounded(
    join(directoryPath, TUF_GENERATION_MANIFEST_FILENAME),
    TUF_STAGED_GENERATION_MAX_MANIFEST_BYTES,
    `${label} manifest`,
  );
  let manifest: TufGenerationManifest;
  try {
    manifest = parseTufGenerationManifest(manifestBytes);
  } catch (error) {
    if (error instanceof TufVerificationError) {
      throw new TufStagedError(error.code, error.message);
    }
    throw error;
  }
  const expectedFiles = new Set(manifest.files.map((entry) => entry.path));
  const expectedPrefixes = new Set<string>();
  for (const pathValue of expectedFiles) {
    const segments = pathValue.split('/');
    let prefix = '';
    for (let index = 0; index < segments.length - 1; index += 1) {
      prefix = prefix === '' ? segments[index]! : `${prefix}/${segments[index]!}`;
      expectedPrefixes.add(prefix);
    }
  }
  const fileMap = new Map(manifest.files.map((entry) => [entry.path, entry]));
  const files: Record<string, Uint8Array> = {};
  let entryCount = 0;
  const walk = async (directory: string, relativePrefix: string, depth: number): Promise<void> => {
    if (depth > TUF_GENERATION_MAX_WALK_DEPTH) {
      throw new TufStagedError(
        'TUF_GENERATION_CORRUPT',
        `${label} exceeds the recursive directory depth limit.`,
      );
    }
    let handle;
    try {
      handle = await opendir(directory);
    } catch (error) {
      throw new TufStagedError(
        'TUF_GENERATION_CORRUPT',
        `Unable to scan ${label}: ${stagedErrorMessage(error)}`,
      );
    }
    try {
      for await (const entry of handle) {
        entryCount += 1;
        if (entryCount > TUF_GENERATION_MAX_WALK_ENTRIES) {
          throw new TufStagedError(
            'TUF_GENERATION_CORRUPT',
            `${label} exceeds the entry limit of ${TUF_GENERATION_MAX_WALK_ENTRIES}.`,
          );
        }
        const relativeName =
          relativePrefix === '' ? entry.name : `${relativePrefix}/${entry.name}`;
        if (entry.isSymbolicLink()) {
          throw new TufStagedError(
            'TUF_GENERATION_CORRUPT',
            `${label} contains a symbolic link: ${relativeName}.`,
          );
        }
        if (entry.isDirectory()) {
          if (!expectedPrefixes.has(relativeName)) {
            throw new TufStagedError(
              'TUF_GENERATION_CORRUPT',
              `${label} contains an unexpected directory: ${relativeName}.`,
            );
          }
          await walk(join(directory, entry.name), relativeName, depth + 1);
          continue;
        }
        if (!entry.isFile()) {
          throw new TufStagedError(
            'TUF_GENERATION_CORRUPT',
            `${label} contains a non-regular entry: ${relativeName}.`,
          );
        }
        if (relativeName === TUF_GENERATION_MANIFEST_FILENAME) continue;
        const manifestFile = fileMap.get(relativeName);
        if (manifestFile === undefined) {
          throw new TufStagedError(
            'TUF_GENERATION_CORRUPT',
            `${label} contains an unexpected file: ${relativeName}.`,
          );
        }
        if (Object.prototype.hasOwnProperty.call(files, relativeName)) {
          throw new TufStagedError(
            'TUF_GENERATION_CORRUPT',
            `${label} contains a duplicate file path: ${relativeName}.`,
          );
        }
        files[relativeName] = await readRegularFileBounded(
          join(directory, entry.name),
          Math.min(TUF_STAGED_GENERATION_MAX_FILE_BYTES, manifestFile.length),
          `${label} file ${relativeName}`,
        );
      }
    } finally {
      await handle.close().catch(() => undefined);
    }
  };
  await walk(directoryPath, '', 0);
  for (const expectedPath of expectedFiles) {
    if (!Object.prototype.hasOwnProperty.call(files, expectedPath)) {
      throw new TufStagedError(
        'TUF_GENERATION_CORRUPT',
        `${label} is missing required file: ${expectedPath}.`,
      );
    }
  }
  const verification = verifyTufStagedUpdate({
    manifest: manifestBytes,
    files,
    ...(options.generationId !== undefined ? { generation_id: options.generationId } : {}),
    ...(options.now !== undefined ? { now: options.now } : {}),
    ...(options.require_pqc !== undefined ? { require_pqc: options.require_pqc } : {}),
  });
  if (!verification.valid) {
    throw new TufStagedError(
      verification.reason,
      verification.message ?? `TUF generation verification failed: ${verification.reason}.`,
    );
  }
  return {
    manifest,
    manifest_bytes: manifestBytes,
    files,
    verification,
    summary: summaryFromGeneration(manifest, verification),
  };
}

export async function readTufActiveGeneration(
  outputDir: string,
  options: {
    pointer?: TufActivePointer | null;
    now?: Date | number | string;
    require_pqc?: boolean;
  } = {},
): Promise<{ pointer: TufActivePointer; generation: TufLoadedGeneration } | null> {
  const pointer =
    options.pointer !== undefined ? options.pointer : await readTufActivePointer(outputDir);
  if (pointer === null) return null;
  const directory = generationPath(outputDir, pointer.generation_id);
  let generation: TufLoadedGeneration;
  try {
    generation = await readTufGenerationDirectory(directory, {
      generationId: pointer.generation_id,
      ...(options.now !== undefined ? { now: options.now } : {}),
      ...(options.require_pqc !== undefined ? { require_pqc: options.require_pqc } : {}),
      label: `TUF generation ${pointer.generation_id}`,
    });
  } catch (error) {
    if (error instanceof TufStagedError && error.reason === 'TUF_STAGED_UPDATE_ID_MISMATCH') {
      throw new TufStagedError(
        'TUF_GENERATION_CORRUPT',
        `Active generation pointer does not match generation ${pointer.generation_id}.`,
      );
    }
    throw error;
  }
  if (generation.verification.manifest_sha256 !== pointer.manifest_sha256) {
    throw new TufStagedError(
      'TUF_GENERATION_CORRUPT',
      'Active generation pointer manifest digest does not match generation manifest.',
    );
  }
  return { pointer, generation };
}

export async function tufPendingGenerationExists(outputDir: string): Promise<boolean> {
  return (await lstatOptional(pendingGenerationPath(outputDir))) !== undefined;
}

export async function readTufPendingGeneration(
  outputDir: string,
  options: {
    now?: Date | number | string;
    require_pqc?: boolean;
  } = {},
): Promise<TufLoadedGeneration | null> {
  const directory = pendingGenerationPath(outputDir);
  const stats = await lstatOptional(directory);
  if (stats === undefined) return null;
  if (stats.isSymbolicLink() || !stats.isDirectory()) {
    throw new TufStagedError('TUF_GENERATION_CORRUPT', 'Pending TUF generation must be a real directory.');
  }
  return await readTufGenerationDirectory(directory, {
    ...(options.now !== undefined ? { now: options.now } : {}),
    ...(options.require_pqc !== undefined ? { require_pqc: options.require_pqc } : {}),
    label: 'Pending TUF generation',
  });
}

async function removeStagedTreeInGenerations(outputDir: string, targetPath: string): Promise<void> {
  const root = generationsRoot(outputDir);
  const rootStats = await lstatOptional(root);
  if (rootStats === undefined || rootStats.isSymbolicLink() || !rootStats.isDirectory()) {
    throw new TufStagedError(
      'TUF_GENERATION_CORRUPT',
      'TUF generations directory must be a real directory before removal.',
    );
  }
  const resolvedTarget = resolve(targetPath);
  if (resolvedTarget === root || !resolvedTarget.startsWith(`${root}${sep}`)) {
    throw new TufStagedError(
      'TUF_GENERATION_CORRUPT',
      'Refusing to remove a path outside the TUF generations directory.',
    );
  }
  const stats = await lstatOptional(resolvedTarget);
  if (stats === undefined) return;
  if (stats.isSymbolicLink()) {
    throw new TufStagedError('TUF_GENERATION_CORRUPT', 'Refusing to remove a symbolic link.');
  }
  let count = 0;
  const walkRemove = async (current: string, depth: number): Promise<void> => {
    if (depth > TUF_GENERATION_MAX_WALK_DEPTH) {
      throw new TufStagedError('TUF_GENERATION_CORRUPT', 'Staged tree exceeds depth limit.');
    }
    const currentStats = await lstatOptional(current);
    if (currentStats === undefined) return;
    if (!currentStats.isDirectory() || currentStats.isSymbolicLink()) {
      await unlink(current);
      return;
    }
    const handle = await opendir(current);
    try {
      for await (const entry of handle) {
        count += 1;
        if (count > TUF_GENERATION_MAX_WALK_ENTRIES * 2) {
          throw new TufStagedError('TUF_GENERATION_CORRUPT', 'Staged tree exceeds entry limit.');
        }
        await walkRemove(join(current, entry.name), depth + 1);
      }
    } finally {
      await handle.close().catch(() => undefined);
    }
    await rmdir(current);
  };
  await walkRemove(resolvedTarget, 0);
}

function parseUpdaterLockInfo(value: unknown): TufUpdaterLockInfo {
  if (!isPlainRecord(value)) {
    throw new TufStagedError('TUF_GENERATION_CORRUPT', 'TUF updater lock must be an object.');
  }
  const allowed = new Set(['version', 'pid', 'hostname', 'started_at', 'token']);
  if (Object.keys(value).some((key) => !allowed.has(key))) {
    throw new TufStagedError('TUF_GENERATION_CORRUPT', 'TUF updater lock contains an unsupported field.');
  }
  if (
    value['version'] !== 1 ||
    !Number.isSafeInteger(value['pid']) ||
    (value['pid'] as number) < 1 ||
    typeof value['hostname'] !== 'string' ||
    value['hostname'].length === 0 ||
    typeof value['started_at'] !== 'string' ||
    typeof value['token'] !== 'string' ||
    !/^[0-9a-f]{32}$/.test(value['token'])
  ) {
    throw new TufStagedError('TUF_GENERATION_CORRUPT', 'TUF updater lock fields are invalid.');
  }
  return value as unknown as TufUpdaterLockInfo;
}

export async function readTufUpdaterLockInfo(
  outputDir: string,
): Promise<{ info?: TufUpdaterLockInfo; invalid?: boolean }> {
  const path = lockFilePath(outputDir);
  const stats = await lstatOptional(path);
  if (stats === undefined) return {};
  try {
    const bytes = await readOptionalRegularFileBounded(path, 16 * 1024, 'TUF updater lock');
    if (bytes === undefined) return {};
    const text = strictGenerationUtf8(bytes, 'TUF updater lock');
    const info = parseUpdaterLockInfo(JSON.parse(text));
    return { info };
  } catch {
    return { invalid: true };
  }
}

export async function acquireTufUpdaterLock(
  outputDir: string,
  options: { now?: Date | number | string; staleAfterMs?: number } = {},
): Promise<{ release: () => Promise<void> }> {
  const exists = await ensureGenerationsDirectory(outputDir, true);
  if (!exists) {
    throw new TufStagedError('TUF_GENERATION_CORRUPT', 'Unable to create generations directory.');
  }
  const path = lockFilePath(outputDir);
  const staleAfterMs = options.staleAfterMs ?? TUF_UPDATER_DEFAULT_STALE_MS;
  const nowMs = options.now !== undefined ? new Date(options.now).getTime() : Date.now();
  const token = randomUUID().replace(/-/g, '');
  const info: TufUpdaterLockInfo = {
    version: 1,
    pid: process.pid,
    hostname: hostname(),
    started_at: new Date(Number.isFinite(nowMs) ? nowMs : Date.now()).toISOString(),
    token,
  };
  let acquired = false;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    let handle;
    try {
      handle = await open(path, 'wx', 0o600);
    } catch (error) {
      if (errnoCode(error) !== 'EEXIST') {
        throw new TufStagedError(
          'TUF_GENERATION_CORRUPT',
          `Unable to acquire TUF updater lock: ${stagedErrorMessage(error)}`,
        );
      }
      const existingStats = await lstatOptional(path);
      if (existingStats === undefined) continue;
      let stale = false;
      try {
        const existing = await readTufUpdaterLockInfo(outputDir);
        if (existing.info !== undefined) {
          const lockInfo = existing.info;
          if (lockInfo.hostname === hostname()) {
            if (lockInfo.pid !== process.pid) {
              let alive = true;
              try {
                process.kill(lockInfo.pid, 0);
              } catch (probeError) {
                if (errnoCode(probeError) === 'ESRCH') alive = false;
              }
              if (!alive) stale = true;
            }
          } else {
            const age = nowMs - Date.parse(lockInfo.started_at);
            if (Number.isFinite(age) && age > staleAfterMs) stale = true;
          }
        } else if (existingStats.isFile() && !existingStats.isSymbolicLink()) {
          if (nowMs - existingStats.mtimeMs > staleAfterMs) stale = true;
        }
      } catch {
        if (!existingStats.isSymbolicLink() && nowMs - existingStats.mtimeMs > staleAfterMs) {
          stale = true;
        }
      }
      if (!stale) {
        throw new TufStagedError(
          'TUF_UPDATER_LOCKED',
          `TUF updater is locked: ${path}`,
        );
      }
      await unlink(path).catch(() => undefined);
      continue;
    }
    try {
      await handle.writeFile(Buffer.from(canonicalJsonString(info), 'utf8'));
      await handle.sync();
    } finally {
      await handle.close();
    }
    await fsyncDirectoryBestEffort(generationsRoot(outputDir));
    acquired = true;
    break;
  }
  if (!acquired) {
    throw new TufStagedError('TUF_UPDATER_LOCKED', `TUF updater is locked: ${path}`);
  }
  let released = false;
  return {
    release: async () => {
      if (released) return;
      released = true;
      const current = await readTufUpdaterLockInfo(outputDir).catch(() => undefined);
      if (current?.info?.token === token) {
        await unlink(path).catch(() => undefined);
        await fsyncDirectoryBestEffort(generationsRoot(outputDir));
      }
    },
  };
}

export async function removeIncompleteTufStageTemp(outputDir: string): Promise<boolean> {
  const tempPath = stageTempPath(outputDir);
  const stats = await lstatOptional(tempPath);
  if (stats === undefined) return false;
  if (stats.isSymbolicLink() || !stats.isDirectory()) {
    throw new TufStagedError('TUF_GENERATION_CORRUPT', 'Incomplete TUF staging path is invalid.');
  }
  await removeStagedTreeInGenerations(outputDir, tempPath);
  await fsyncDirectoryBestEffort(generationsRoot(outputDir));
  return true;
}

export async function writeTufPendingGeneration(
  outputDir: string,
  staged: TufStagedUpdateResult,
  options: { now?: Date | number | string; require_pqc: boolean },
): Promise<TufLoadedGeneration> {
  if (
    staged.valid !== true ||
    staged.reason !== 'staged' ||
    !(staged.manifest_bytes instanceof Uint8Array) ||
    staged.files === undefined ||
    !isValidSha256(staged.generation_id)
  ) {
    throw new TufStagedError(
      'TUF_STAGED_UPDATE_INVALID',
      'TUF staged update result is incomplete.',
    );
  }
  let manifest: TufGenerationManifest;
  try {
    manifest = parseTufGenerationManifest(staged.manifest_bytes);
  } catch (error) {
    if (error instanceof TufVerificationError) {
      throw new TufStagedError(error.code, error.message);
    }
    throw error;
  }
  const pendingPath = pendingGenerationPath(outputDir);
  const pendingStats = await lstatOptional(pendingPath);
  if (pendingStats !== undefined) {
    throw new TufStagedError(
      'TUF_STAGED_UPDATE_PENDING',
      'A pending staged TUF update already exists; apply or discard it first.',
    );
  }
  const tempPath = stageTempPath(outputDir);
  const tempStats = await lstatOptional(tempPath);
  if (tempStats !== undefined) {
    await removeIncompleteTufStageTemp(outputDir);
  }
  await ensureGenerationsDirectory(outputDir, true);
  await mkdir(tempPath, { mode: 0o700 });
  try {
    await writeFileDurable(
      join(tempPath, TUF_GENERATION_MANIFEST_FILENAME),
      staged.manifest_bytes,
    );
    for (const entry of manifest.files) {
      const bytes = staged.files[entry.path];
      if (!(bytes instanceof Uint8Array)) {
        throw new TufStagedError(
          'TUF_STAGED_UPDATE_INVALID',
          `Staged generation is missing file bytes: ${entry.path}.`,
        );
      }
      const segments = entry.path.split('/');
      if (segments.some((segment) => segment === '' || segment === '.' || segment === '..')) {
        throw new TufStagedError('TUF_STAGED_UPDATE_INVALID', 'Staged generation file path is unsafe.');
      }
      const targetPath = resolve(tempPath, ...segments);
      if (!targetPath.startsWith(`${resolve(tempPath)}${sep}`)) {
        throw new TufStagedError('TUF_STAGED_UPDATE_INVALID', 'Staged generation file path escapes staging root.');
      }
      const parent = dirname(targetPath);
      await mkdir(parent, { recursive: true, mode: 0o700 });
      await writeFileDurable(targetPath, bytes);
    }
    const verified = await readTufGenerationDirectory(tempPath, {
      generationId: staged.generation_id,
      ...(options.now !== undefined ? { now: options.now } : {}),
      require_pqc: options.require_pqc,
      label: 'Staged TUF generation',
    });
    await rename(tempPath, pendingPath);
    await fsyncDirectoryBestEffort(generationsRoot(outputDir));
    return verified;
  } catch (error) {
    await removeStagedTreeInGenerations(outputDir, tempPath).catch(() => undefined);
    throw error;
  }
}

export async function readTufApplyTransactionJournal(
  outputDir: string,
): Promise<TufApplyTransactionJournal | null> {
  const bytes = await readOptionalRegularFileBounded(
    applyJournalPath(outputDir),
    64 * 1024,
    'TUF apply transaction journal',
    'TUF_APPLY_TRANSACTION_INVALID',
  );
  if (bytes === undefined) return null;
  const text = strictGenerationUtf8(bytes, 'TUF apply transaction journal', 'TUF_APPLY_TRANSACTION_INVALID');
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new TufStagedError(
      'TUF_APPLY_TRANSACTION_INVALID',
      'TUF apply transaction journal must be valid JSON.',
    );
  }
  if (!isPlainRecord(parsed)) {
    throw new TufStagedError(
      'TUF_APPLY_TRANSACTION_INVALID',
      'TUF apply transaction journal must be an object.',
    );
  }
  const allowed = new Set([
    'version',
    'kind',
    'status',
    'generation_id',
    'manifest_sha256',
    'previous_active',
  ]);
  if (Object.keys(parsed).some((key) => !allowed.has(key))) {
    throw new TufStagedError(
      'TUF_APPLY_TRANSACTION_INVALID',
      'TUF apply transaction journal contains an unsupported field.',
    );
  }
  if (
    parsed['version'] !== 1 ||
    parsed['kind'] !== TUF_APPLY_JOURNAL_KIND ||
    (parsed['status'] !== 'prepared' && parsed['status'] !== 'committed') ||
    !isValidSha256(parsed['generation_id']) ||
    !isValidSha256(parsed['manifest_sha256']) ||
    parsed['generation_id'] !== parsed['manifest_sha256']
  ) {
    throw new TufStagedError(
      'TUF_APPLY_TRANSACTION_INVALID',
      'TUF apply transaction journal fields are invalid.',
    );
  }
  let previousActive: TufActivePointer | null = null;
  if (parsed['previous_active'] !== null) {
    try {
      previousActive = validateActivePointer(parsed['previous_active']);
    } catch (error) {
      throw new TufStagedError(
        'TUF_APPLY_TRANSACTION_INVALID',
        `TUF apply transaction journal previous_active is invalid: ${stagedErrorMessage(error)}`,
      );
    }
  }
  return {
    version: 1,
    kind: TUF_APPLY_JOURNAL_KIND,
    status: parsed['status'],
    generation_id: parsed['generation_id'],
    manifest_sha256: parsed['manifest_sha256'],
    previous_active: previousActive,
  };
}

async function writeTufApplyTransactionJournal(
  outputDir: string,
  journal: TufApplyTransactionJournal,
): Promise<void> {
  await ensureGenerationsDirectory(outputDir, true);
  await writeFileDurable(
    applyJournalPath(outputDir),
    Buffer.from(canonicalJsonString(journal), 'utf8'),
    'TUF_APPLY_TRANSACTION_INVALID',
  );
}

async function removeApplyJournal(outputDir: string): Promise<void> {
  try {
    await unlink(applyJournalPath(outputDir));
  } catch (error) {
    if (errnoCode(error) !== 'ENOENT') {
      throw new TufStagedError(
        'TUF_APPLY_TRANSACTION_INVALID',
        `Unable to remove TUF apply transaction journal: ${stagedErrorMessage(error)}`,
      );
    }
  }
  await fsyncDirectoryBestEffort(generationsRoot(outputDir));
}

function activePointerMatches(
  pointer: TufActivePointer | null,
  expected: TufActivePointer | null,
): boolean {
  if (pointer === null || expected === null) return pointer === expected;
  return (
    pointer.generation_id === expected.generation_id &&
    pointer.manifest_sha256 === expected.manifest_sha256
  );
}

export async function recoverTufApplyTransaction(
  outputDir: string,
): Promise<TufApplyRecoveryResult | null> {
  const journal = await readTufApplyTransactionJournal(outputDir);
  if (journal === null) return null;
  const currentPointer = await readTufActivePointer(outputDir);
  if (journal.status === 'committed') {
    if (
      currentPointer === null ||
      currentPointer.generation_id !== journal.generation_id ||
      currentPointer.manifest_sha256 !== journal.manifest_sha256
    ) {
      throw new TufStagedError(
        'TUF_GENERATION_CORRUPT',
        'Committed TUF apply transaction does not match the active generation pointer.',
      );
    }
    const genStats = await lstatOptional(generationPath(outputDir, journal.generation_id));
    if (genStats === undefined || genStats.isSymbolicLink() || !genStats.isDirectory()) {
      throw new TufStagedError(
        'TUF_GENERATION_CORRUPT',
        'Committed TUF apply transaction generation directory is missing.',
      );
    }
    await removeApplyJournal(outputDir);
    return { status: 'rolled_forward', generation_id: journal.generation_id };
  }
  const plannedPointer: TufActivePointer = {
    format: TUF_ACTIVE_POINTER_FORMAT,
    generation_id: journal.generation_id,
    manifest_sha256: journal.manifest_sha256,
  };
  if (activePointerMatches(currentPointer, plannedPointer)) {
    if (journal.previous_active === null) {
      try {
        await unlink(activePointerPath(outputDir));
      } catch (error) {
        if (errnoCode(error) !== 'ENOENT') {
          throw new TufStagedError(
            'TUF_GENERATION_CORRUPT',
            `Unable to restore previous active pointer: ${stagedErrorMessage(error)}`,
          );
        }
      }
      await fsyncDirectoryBestEffort(generationsRoot(outputDir));
    } else {
      await writeActivePointer(outputDir, journal.previous_active);
    }
  } else if (
    !activePointerMatches(currentPointer, journal.previous_active) &&
    currentPointer !== null
  ) {
    throw new TufStagedError(
      'TUF_GENERATION_CORRUPT',
      'TUF apply transaction rollback found an unexpected active generation pointer.',
    );
  }
  const genPath = generationPath(outputDir, journal.generation_id);
  const pendingPath = pendingGenerationPath(outputDir);
  const genStats = await lstatOptional(genPath);
  const pendingStats = await lstatOptional(pendingPath);
  if (genStats !== undefined && pendingStats !== undefined) {
    throw new TufStagedError(
      'TUF_GENERATION_CORRUPT',
      'TUF apply transaction rollback found both generation and pending directories.',
    );
  }
  if (genStats !== undefined) {
    if (genStats.isSymbolicLink() || !genStats.isDirectory()) {
      throw new TufStagedError('TUF_GENERATION_CORRUPT', 'Transaction generation path is not a directory.');
    }
    if (pendingStats !== undefined) {
      throw new TufStagedError('TUF_GENERATION_CORRUPT', 'Pending generation already exists.');
    }
    await rename(genPath, pendingPath);
    await fsyncDirectoryBestEffort(generationsRoot(outputDir));
  } else if (pendingStats === undefined) {
    throw new TufStagedError(
      'TUF_GENERATION_CORRUPT',
      'Prepared TUF apply transaction has neither generation nor pending directory.',
    );
  } else if (pendingStats.isSymbolicLink() || !pendingStats.isDirectory()) {
    throw new TufStagedError('TUF_GENERATION_CORRUPT', 'Pending generation path is not a directory.');
  }
  await removeApplyJournal(outputDir);
  return { status: 'rolled_back', generation_id: journal.generation_id };
}

function compareVersions(
  next: TufStagedUpdateVersions,
  active: TufStagedUpdateVersions,
): string | null {
  if (next.root < active.root) return 'root version regression';
  if (next.targets < active.targets) return 'targets version regression';
  if (active.snapshot !== null) {
    if (next.snapshot === null || next.snapshot < active.snapshot) return 'snapshot version regression';
  }
  if (active.timestamp !== null) {
    if (next.timestamp === null || next.timestamp < active.timestamp) return 'timestamp version regression';
  }
  for (const [roleName, version] of Object.entries(active.delegated)) {
    const nextVersion = next.delegated[roleName];
    if (nextVersion !== undefined && nextVersion < version) {
      return `delegated role ${roleName} version regression`;
    }
  }
  return null;
}

export async function applyTufPendingGeneration(
  outputDir: string,
  options: { now?: Date | number | string; require_pqc: boolean; staleAfterMs?: number },
): Promise<TufApplyPendingResult> {
  if (typeof options.require_pqc !== 'boolean') {
    throw new TufStagedError('TUF_STAGED_UPDATE_INVALID', 'require_pqc must be a boolean.');
  }
  const lock = await acquireTufUpdaterLock(outputDir, {
    ...(options.now !== undefined ? { now: options.now } : {}),
    ...(options.staleAfterMs !== undefined ? { staleAfterMs: options.staleAfterMs } : {}),
  });
  try {
    const recovery = await recoverTufApplyTransaction(outputDir);
    const removedIncomplete = await removeIncompleteTufStageTemp(outputDir);
    const recovered =
      recovery !== null
        ? recovery.status
        : removedIncomplete
          ? 'incomplete_staging_removed'
          : undefined;
    const pending = await readTufPendingGeneration(outputDir, {
      ...(options.now !== undefined ? { now: options.now } : {}),
      require_pqc: options.require_pqc,
    });
    if (pending === null) {
      if (recovery?.status === 'rolled_forward') {
        const active = await readTufActiveGeneration(outputDir, {
          ...(options.now !== undefined ? { now: options.now } : {}),
          require_pqc: options.require_pqc,
        });
        if (active === null) {
          throw new TufStagedError(
            'TUF_GENERATION_CORRUPT',
            'Committed TUF apply recovery is missing the active generation.',
          );
        }
        const summary = active.generation.summary;
        return {
          valid: true,
          reason: 'already_applied',
          changed: false,
          generation_id: summary.generation_id,
          manifest_sha256: summary.manifest_sha256,
          repository_id: summary.repository_id,
          root_sha256: summary.root_sha256,
          root_version: summary.root_version,
          consistent_snapshot: summary.consistent_snapshot,
          require_pqc: summary.require_pqc,
          previous_generation_id: summary.previous_generation_id,
          previous_root_sha256: summary.previous_root_sha256,
          root_updated: summary.root_updated,
          versions: summary.versions,
          target_paths: summary.target_paths,
          file_count: summary.file_count,
          total_bytes: summary.total_bytes,
          recovered: 'rolled_forward',
        };
      }
      throw new TufStagedError(
        'TUF_STAGED_UPDATE_NONE',
        removedIncomplete
          ? 'Cleaned incomplete TUF staging artifacts; no pending staged update exists.'
          : 'No pending staged TUF update exists.',
      );
    }
    const pointer = await readTufActivePointer(outputDir);
    const active =
      pointer !== null
        ? await readTufActiveGeneration(outputDir, {
            pointer,
            ...(options.now !== undefined ? { now: options.now } : {}),
            require_pqc: options.require_pqc,
          })
        : null;
    const pendingSummary = pending.summary;
    if (active !== null && pendingSummary.generation_id === active.pointer.generation_id) {
      if (pendingSummary.manifest_sha256 !== active.pointer.manifest_sha256) {
        throw new TufStagedError(
          'TUF_GENERATION_CONFLICT',
          'Pending generation id matches active generation with a different manifest digest.',
        );
      }
      await removeStagedTreeInGenerations(outputDir, pendingGenerationPath(outputDir));
      await fsyncDirectoryBestEffort(generationsRoot(outputDir));
      const summary = active.generation.summary;
      return {
        valid: true,
        reason: 'already_applied',
        changed: false,
        generation_id: summary.generation_id,
        manifest_sha256: summary.manifest_sha256,
        repository_id: summary.repository_id,
        root_sha256: summary.root_sha256,
        root_version: summary.root_version,
        consistent_snapshot: summary.consistent_snapshot,
        require_pqc: summary.require_pqc,
        previous_generation_id: summary.previous_generation_id,
        previous_root_sha256: summary.previous_root_sha256,
        root_updated: summary.root_updated,
        versions: summary.versions,
        target_paths: summary.target_paths,
        file_count: summary.file_count,
        total_bytes: summary.total_bytes,
        ...(recovered !== undefined ? { recovered } : {}),
      };
    }
    if (active === null) {
      if (pending.manifest.previous_generation_id !== null) {
        throw new TufStagedError(
          'TUF_STAGED_UPDATE_STALE',
          'Pending staged update expects a previous generation, but no active generation exists.',
        );
      }
    } else {
      if (pending.manifest.require_pqc !== active.generation.manifest.require_pqc) {
        throw new TufStagedError(
          'TUF_STAGED_UPDATE_PQC_MISMATCH',
          'Pending staged update require_pqc policy differs from the active generation.',
        );
      }
      if (pending.manifest.previous_generation_id !== active.pointer.generation_id) {
        throw new TufStagedError(
          'TUF_STAGED_UPDATE_STALE',
          'Pending staged update was prepared against a different active generation.',
        );
      }
      if (pending.manifest.previous_root_sha256 !== active.generation.manifest.root_sha256) {
        throw new TufStagedError(
          'TUF_STAGED_UPDATE_STALE',
          'Pending staged update previous root does not match the active generation root.',
        );
      }
      if (
        pending.manifest.versions.root === active.generation.manifest.versions.root &&
        pending.manifest.root_sha256 !== active.generation.manifest.root_sha256
      ) {
        throw new TufStagedError(
          'TUF_STAGED_UPDATE_STALE',
          'Pending staged update changes root bytes without advancing the root version.',
        );
      }
      if (pending.manifest.root_updated) {
        const rotation = verifyTufRootMetadata({
          root: pending.files['root.json']!,
          expected_sha256: pending.manifest.root_sha256,
          previous_root: active.generation.files['root.json']!,
          repository_id: pending.manifest.repository_id,
          ...(options.now !== undefined ? { now: options.now } : {}),
          require_pqc: options.require_pqc,
        });
        if (!rotation.valid) {
          throw new TufStagedError(
            rotation.reason,
            rotation.message ??
              'Pending TUF root does not rotate from the active generation root.',
          );
        }
      }
      const activeState = parseTufClientState(
        active.generation.files['client-state.json']!,
      );
      const pendingState = parseTufClientState(pending.files['client-state.json']!);
      const activeTargets = new Map(
        active.generation.manifest.targets.map((entry) => [entry.target_path, entry]),
      );
      const pendingInstallState = parseTufInstallState(
        pending.files['install-state.json']!,
      );
      const nonPreservedTargets: Record<string, (typeof pendingInstallState.targets)[string]> = {};
      for (const [targetPath, entry] of Object.entries(pendingInstallState.targets)) {
        const activeEntry = activeTargets.get(targetPath);
        const preserved =
          activeEntry !== undefined &&
          activeEntry.sha256 === entry.sha256 &&
          activeEntry.length === entry.length &&
          activeEntry.targets_role === entry.targets_role &&
          activeEntry.targets_version === entry.targets_version;
        if (!preserved) nonPreservedTargets[targetPath] = entry;
      }
      if (Object.keys(nonPreservedTargets).length > 0) {
        const pendingInstallVerification = verifyTufStagedTargetBindings({
          repository_id: pending.manifest.repository_id,
          targets: pendingState.targets.text,
          delegated: Object.fromEntries(
            Object.entries(pendingState.delegated ?? {}).map(([roleName, entry]) => [
              roleName,
              entry.text,
            ]),
          ),
          install_state: {
            state_version: pendingInstallState.state_version,
            repository_id: pendingInstallState.repository_id,
            targets: nonPreservedTargets,
          },
        });
        if (!pendingInstallVerification.valid) {
          throw new TufStagedError(
            pendingInstallVerification.reason,
            pendingInstallVerification.message ??
              'Pending TUF generation targets are not bound to verified metadata or the active generation.',
          );
        }
      }
      const highWater = validateTufStagedUpdateHighWater(activeState, pendingState);
      if (!highWater.valid) {
        throw new TufStagedError(
          highWater.reason,
          highWater.message ?? 'Pending TUF generation regresses the active client state.',
        );
      }
      const regression = compareVersions(
        pending.manifest.versions,
        active.generation.manifest.versions,
      );
      if (regression !== null) {
        throw new TufStagedError(
          'TUF_STAGED_UPDATE_STALE',
          `Pending staged update has a high-water regression: ${regression}.`,
        );
      }
    }
    const pendingDirectory = pendingGenerationPath(outputDir);
    const targetGenerationPath = generationPath(outputDir, pendingSummary.generation_id);
    const existingTarget = await lstatOptional(targetGenerationPath);
    if (existingTarget !== undefined) {
      throw new TufStagedError(
        'TUF_GENERATION_CONFLICT',
        `Generation directory already exists: ${pendingSummary.generation_id}.`,
      );
    }
    const journal: TufApplyTransactionJournal = {
      version: 1,
      kind: TUF_APPLY_JOURNAL_KIND,
      status: 'prepared',
      generation_id: pendingSummary.generation_id,
      manifest_sha256: pendingSummary.manifest_sha256,
      previous_active: pointer,
    };
    await writeTufApplyTransactionJournal(outputDir, journal);
    try {
      await rename(pendingDirectory, targetGenerationPath);
      await fsyncDirectoryBestEffort(generationsRoot(outputDir));
      await writeActivePointer(outputDir, {
        format: TUF_ACTIVE_POINTER_FORMAT,
        generation_id: pendingSummary.generation_id,
        manifest_sha256: pendingSummary.manifest_sha256,
      });
      await writeTufApplyTransactionJournal(outputDir, { ...journal, status: 'committed' });
      await removeApplyJournal(outputDir);
    } catch (error) {
      let rollbackDetail: string | undefined;
      try {
        await recoverTufApplyTransaction(outputDir);
      } catch (recoveryError) {
        rollbackDetail = stagedErrorMessage(recoveryError);
      }
      const detail =
        rollbackDetail === undefined
          ? stagedErrorMessage(error)
          : `${stagedErrorMessage(error)}; rollback failed: ${rollbackDetail}`;
      throw new TufStagedError('TUF_STAGED_UPDATE_APPLY_FAILED', detail);
    }
    return {
      valid: true,
      reason: 'applied',
      changed: true,
      generation_id: pendingSummary.generation_id,
      manifest_sha256: pendingSummary.manifest_sha256,
      repository_id: pendingSummary.repository_id,
      root_sha256: pendingSummary.root_sha256,
      root_version: pendingSummary.root_version,
      consistent_snapshot: pendingSummary.consistent_snapshot,
      require_pqc: pendingSummary.require_pqc,
      previous_generation_id: pendingSummary.previous_generation_id,
      previous_root_sha256: pendingSummary.previous_root_sha256,
      root_updated: pendingSummary.root_updated,
      versions: pendingSummary.versions,
      target_paths: pendingSummary.target_paths,
      file_count: pendingSummary.file_count,
      total_bytes: pendingSummary.total_bytes,
      ...(recovered !== undefined ? { recovered } : {}),
    };
  } finally {
    await lock.release();
  }
}

export async function discardTufPendingGeneration(
  outputDir: string,
  options: { now?: Date | number | string; staleAfterMs?: number } = {},
): Promise<{
  valid: true;
  reason: 'discarded' | 'none';
  discarded: boolean;
  generation_id?: string;
  recovered?: 'rolled_back' | 'rolled_forward' | 'incomplete_staging_removed';
}> {
  const lock = await acquireTufUpdaterLock(outputDir, options);
  try {
    const recovery = await recoverTufApplyTransaction(outputDir);
    const removedIncomplete = await removeIncompleteTufStageTemp(outputDir);
    const pending = await readTufPendingGeneration(outputDir);
    if (pending === null) {
      return {
        valid: true,
        reason: 'none',
        discarded: false,
        ...(recovery !== null
          ? { recovered: recovery.status }
          : removedIncomplete
            ? { recovered: 'incomplete_staging_removed' }
            : {}),
      };
    }
    await removeStagedTreeInGenerations(outputDir, pendingGenerationPath(outputDir));
    await fsyncDirectoryBestEffort(generationsRoot(outputDir));
    return {
      valid: true,
      reason: 'discarded',
      discarded: true,
      generation_id: pending.summary.generation_id,
      ...(recovery !== null
        ? { recovered: recovery.status }
        : removedIncomplete
          ? { recovered: 'incomplete_staging_removed' }
          : {}),
    };
  } finally {
    await lock.release();
  }
}

export type TufGenerationPruneResult = {
  valid: true;
  reason: 'planned' | 'pruned' | 'none';
  changed: boolean;
  dry_run: boolean;
  keep: number;
  output_dir: string;
  active_generation_id: string | null;
  kept_generation_ids: string[];
  pruned_generation_ids: string[];
  recovered?: 'rolled_back' | 'rolled_forward' | 'incomplete_staging_removed';
};

const TUF_GENERATION_PRUNE_MAX_KEEP = 64;

async function listTufGenerationIds(outputDir: string): Promise<string[]> {
  const root = generationsRoot(outputDir);
  let handle;
  try {
    handle = await opendir(root);
  } catch (error) {
    throw new TufStagedError(
      'TUF_GENERATION_CORRUPT',
      `Unable to scan TUF generations directory: ${stagedErrorMessage(error)}`,
    );
  }
  const ids: string[] = [];
  let entryCount = 0;
  try {
    for await (const entry of handle) {
      entryCount += 1;
      if (entryCount > TUF_GENERATION_MAX_WALK_ENTRIES) {
        throw new TufStagedError(
          'TUF_GENERATION_CORRUPT',
          `TUF generations directory exceeds the entry limit of ${TUF_GENERATION_MAX_WALK_ENTRIES}.`,
        );
      }
      if (!isValidSha256(entry.name)) continue;
      const stats = await lstatOptional(join(root, entry.name));
      if (stats === undefined) continue;
      if (stats.isSymbolicLink() || !stats.isDirectory()) {
        throw new TufStagedError(
          'TUF_GENERATION_CORRUPT',
          `TUF generation entry ${entry.name} must be a real directory.`,
        );
      }
      ids.push(entry.name);
    }
  } finally {
    await handle.close().catch(() => undefined);
  }
  return ids.sort();
}

async function readPruneGenerationManifest(
  outputDir: string,
  generationId: string,
): Promise<TufGenerationManifest> {
  const directory = generationPath(outputDir, generationId);
  const stats = await lstatOptional(directory);
  if (stats === undefined) {
    throw new TufStagedError(
      'TUF_GENERATION_CORRUPT',
      `TUF generation ${generationId} is missing.`,
    );
  }
  if (stats.isSymbolicLink() || !stats.isDirectory()) {
    throw new TufStagedError(
      'TUF_GENERATION_CORRUPT',
      `TUF generation ${generationId} must be a real directory.`,
    );
  }
  const manifestBytes = await readRegularFileBounded(
    join(directory, TUF_GENERATION_MANIFEST_FILENAME),
    TUF_STAGED_GENERATION_MAX_MANIFEST_BYTES,
    `TUF generation ${generationId} manifest`,
  );
  if (sha256Hex(manifestBytes) !== generationId) {
    throw new TufStagedError(
      'TUF_GENERATION_CORRUPT',
      `TUF generation ${generationId} manifest digest does not match its directory id.`,
    );
  }
  try {
    return parseTufGenerationManifest(manifestBytes);
  } catch (error) {
    if (error instanceof TufVerificationError) {
      throw new TufStagedError(error.code, error.message);
    }
    throw error;
  }
}

async function planTufGenerationPrune(
  outputDir: string,
  keep: number,
): Promise<{
  active_generation_id: string | null;
  kept_generation_ids: string[];
  pruned_generation_ids: string[];
}> {
  const ids = await listTufGenerationIds(outputDir);
  const pointer = await readTufActivePointer(outputDir);
  if (pointer === null) {
    if (ids.length > 0) {
      throw new TufStagedError(
        'TUF_GENERATION_CORRUPT',
        'TUF generation directories exist without an active generation pointer.',
      );
    }
    return {
      active_generation_id: null,
      kept_generation_ids: [],
      pruned_generation_ids: [],
    };
  }
  const activeId = pointer.generation_id;
  if (!ids.includes(activeId)) {
    throw new TufStagedError(
      'TUF_GENERATION_CORRUPT',
      `Active TUF generation directory is missing: ${activeId}.`,
    );
  }
  const kept = new Set<string>([activeId]);
  const seen = new Set<string>([activeId]);
  const activeManifest = await readPruneGenerationManifest(outputDir, activeId);
  let cursor = activeManifest.previous_generation_id;
  let archivedKept = 0;
  while (cursor !== null && archivedKept < keep) {
    if (!isValidSha256(cursor)) {
      throw new TufStagedError(
        'TUF_GENERATION_CORRUPT',
        'TUF generation previous_generation_id is invalid.',
      );
    }
    if (seen.has(cursor)) {
      throw new TufStagedError(
        'TUF_GENERATION_CORRUPT',
        'TUF generation lineage contains a cycle.',
      );
    }
    if (!ids.includes(cursor)) break;
    const manifest = await readPruneGenerationManifest(outputDir, cursor);
    kept.add(cursor);
    seen.add(cursor);
    archivedKept += 1;
    cursor = manifest.previous_generation_id;
  }
  const keptGenerationIds = [...kept].sort();
  const prunedGenerationIds = ids.filter((id) => !kept.has(id)).sort();
  return {
    active_generation_id: activeId,
    kept_generation_ids: keptGenerationIds,
    pruned_generation_ids: prunedGenerationIds,
  };
}

export async function pruneTufGenerations(
  outputDir: string,
  options: {
    keep?: number;
    dry_run?: boolean;
    now?: Date | number | string;
    staleAfterMs?: number;
  } = {},
): Promise<TufGenerationPruneResult> {
  const keep = options.keep ?? 1;
  if (!Number.isSafeInteger(keep) || keep < 0 || keep > TUF_GENERATION_PRUNE_MAX_KEEP) {
    throw new TufStagedError(
      'TUF_STAGED_UPDATE_INVALID',
      `TUF generation prune keep must be an integer between 0 and ${TUF_GENERATION_PRUNE_MAX_KEEP}.`,
    );
  }
  const dryRun = options.dry_run === true;
  const resolvedOutput = resolve(outputDir);
  const base = {
    valid: true as const,
    dry_run: dryRun,
    keep,
    output_dir: resolvedOutput,
  };
  const emptyResult = {
    ...base,
    reason: 'none' as const,
    changed: false,
    active_generation_id: null,
    kept_generation_ids: [],
    pruned_generation_ids: [],
  };
  const outputExists = await ensureRealDirectory(
    resolvedOutput,
    false,
    'TUF output directory',
  );
  if (!outputExists) return emptyResult;
  const gensExists = await ensureRealDirectory(
    generationsRoot(resolvedOutput),
    false,
    'TUF generations directory',
  );
  if (!gensExists) return emptyResult;
  if (dryRun) {
    const lockState = await readTufUpdaterLockInfo(resolvedOutput);
    if (lockState.info !== undefined || lockState.invalid) {
      throw new TufStagedError(
        'TUF_UPDATER_LOCKED',
        `TUF updater is locked: ${lockFilePath(resolvedOutput)}`,
      );
    }
    if ((await lstatOptional(stageTempPath(resolvedOutput))) !== undefined) {
      throw new TufStagedError(
        'TUF_STAGED_UPDATE_RECOVERY_REQUIRED',
        'Incomplete TUF staging requires recovery before pruning.',
      );
    }
    if ((await readTufApplyTransactionJournal(resolvedOutput)) !== null) {
      throw new TufStagedError(
        'TUF_STAGED_UPDATE_RECOVERY_REQUIRED',
        'Pending TUF apply transaction requires recovery before pruning.',
      );
    }
    const plan = await planTufGenerationPrune(resolvedOutput, keep);
    return {
      ...base,
      ...plan,
      reason: plan.pruned_generation_ids.length > 0 ? 'planned' : 'none',
      changed: false,
    };
  }
  const lock = await acquireTufUpdaterLock(resolvedOutput, {
    ...(options.now !== undefined ? { now: options.now } : {}),
    ...(options.staleAfterMs !== undefined ? { staleAfterMs: options.staleAfterMs } : {}),
  });
  try {
    const recovery = await recoverTufApplyTransaction(resolvedOutput);
    const removedIncomplete = await removeIncompleteTufStageTemp(resolvedOutput);
    const recovered =
      recovery !== null
        ? recovery.status
        : removedIncomplete
          ? ('incomplete_staging_removed' as const)
          : undefined;
    const plan = await planTufGenerationPrune(resolvedOutput, keep);
    if (plan.pruned_generation_ids.length > 0) {
      for (const generationId of plan.pruned_generation_ids) {
        await removeStagedTreeInGenerations(
          resolvedOutput,
          generationPath(resolvedOutput, generationId),
        );
      }
      await fsyncDirectoryBestEffort(generationsRoot(resolvedOutput));
    }
    return {
      ...base,
      ...plan,
      reason: plan.pruned_generation_ids.length > 0 ? 'pruned' : 'none',
      changed: plan.pruned_generation_ids.length > 0,
      ...(recovered !== undefined ? { recovered } : {}),
    };
  } finally {
    await lock.release();
  }
}

export async function inspectTufGenerationStatus(
  outputDir: string,
  options: { now?: Date | number | string; require_pqc?: boolean } = {},
): Promise<TufGenerationStatusResult> {
  const resolvedOutput = resolve(outputDir);
  const base: TufGenerationStatusResult = {
    output_dir: resolvedOutput,
    valid: true,
    reason: 'empty',
    has_active: false,
    pending_matches_active: false,
    apply_transaction: null,
    recovery_needed: false,
    incomplete_staging: false,
    locked: false,
  };
  const outputExists = await ensureRealDirectory(resolvedOutput, false, 'TUF output directory');
  if (!outputExists) return base;
  const gensExists = await ensureRealDirectory(
    generationsRoot(resolvedOutput),
    false,
    'TUF generations directory',
  );
  if (!gensExists) return base;
  const lockState = await readTufUpdaterLockInfo(outputDir);
  if (lockState.info !== undefined) {
    base.locked = true;
    base.lock = {
      pid: lockState.info.pid,
      hostname: lockState.info.hostname,
      started_at: lockState.info.started_at,
    };
  } else if (lockState.invalid) {
    base.locked = true;
    base.lock_invalid = true;
  }
  const tempStats = await lstatOptional(stageTempPath(outputDir));
  if (tempStats !== undefined) {
    base.incomplete_staging = true;
    base.recovery_needed = true;
  }
  let journal: TufApplyTransactionJournal | null;
  try {
    journal = await readTufApplyTransactionJournal(outputDir);
  } catch (error) {
    if (error instanceof TufStagedError) {
      return {
        ...base,
        valid: false,
        reason: error.reason,
        message: error.message,
        recovery_needed: true,
      };
    }
    throw error;
  }
  if (journal !== null) {
    base.apply_transaction = {
      status: journal.status,
      generation_id: journal.generation_id,
      manifest_sha256: journal.manifest_sha256,
    };
    base.recovery_needed = true;
  }
  let active: { pointer: TufActivePointer; generation: TufLoadedGeneration } | null;
  try {
    active = await readTufActiveGeneration(outputDir, {
      ...(options.now !== undefined ? { now: options.now } : {}),
      ...(options.require_pqc !== undefined ? { require_pqc: options.require_pqc } : {}),
    });
  } catch (error) {
    if (error instanceof TufStagedError) {
      return {
        ...base,
        valid: false,
        reason: error.reason,
        message: error.message,
        recovery_needed: base.recovery_needed,
      };
    }
    throw error;
  }
  let pending: TufLoadedGeneration | null;
  try {
    pending = await readTufPendingGeneration(outputDir, {
      ...(options.now !== undefined ? { now: options.now } : {}),
      ...(options.require_pqc !== undefined ? { require_pqc: options.require_pqc } : {}),
    });
  } catch (error) {
    if (error instanceof TufStagedError) {
      return {
        ...base,
        valid: false,
        reason: error.reason,
        message: error.message,
        ...(active !== null
          ? {
              has_active: true,
              active: active.generation.summary,
            }
          : {}),
        recovery_needed: base.recovery_needed,
      };
    }
    throw error;
  }
  if (active !== null) {
    base.has_active = true;
    base.active = active.generation.summary;
  }
  const matchesActive =
    pending !== null &&
    active !== null &&
    pending.summary.generation_id === active.pointer.generation_id &&
    pending.summary.manifest_sha256 === active.pointer.manifest_sha256;
  base.pending_matches_active = matchesActive;
  if (pending !== null) {
    base.pending = { ...pending.summary, matches_active: matchesActive };
  }
  base.reason =
    base.recovery_needed || base.incomplete_staging
      ? 'recovery_needed'
      : active !== null || pending !== null
        ? 'ready'
        : 'empty';
  return base;
}
