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
import { sha256Hex } from './verify.js';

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
  previousGenerationId?: string | null;
  previousState?: TufClientState;
  previousTargetFiles?: Record<string, Uint8Array | string>;
  now?: Date | number | string;
  requirePqc?: boolean;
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
  generationId?: string;
  now?: Date | number | string;
  requirePqc?: boolean;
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
    if (input.generationId !== undefined) {
      if (!isGenerationId(input.generationId) || input.generationId !== generationId) {
        return failureVerification(
          'TUF_STAGED_UPDATE_ID_MISMATCH',
          'Generation directory id does not match the manifest digest.',
        );
      }
    }
    if (input.requirePqc !== undefined) {
      if (typeof input.requirePqc !== 'boolean') {
        invalidTufStagedUpdate('requirePqc must be a boolean when provided.');
      }
      if (input.requirePqc !== manifest.require_pqc) {
        return failureVerification(
          'TUF_STAGED_UPDATE_PQC_MISMATCH',
          `Manifest requires require_pqc=${manifest.require_pqc}, not ${input.requirePqc}.`,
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
      expectedSha256: manifest.root_sha256,
      repositoryId: manifest.repository_id,
      ...(input.now !== undefined ? { now: input.now } : {}),
      requirePqc: manifest.require_pqc,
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
      expectedRootSha256: manifest.root_sha256,
      repositoryId: manifest.repository_id,
      ...(input.now !== undefined ? { now: input.now } : {}),
      requirePqc: manifest.require_pqc,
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
      expectedRootSha256: manifest.root_sha256,
      repositoryId: manifest.repository_id,
      ...(input.now !== undefined ? { now: input.now } : {}),
      requirePqc: manifest.require_pqc,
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
      repositoryId: manifest.repository_id,
      targets: clientState.targets.text,
      delegated: Object.fromEntries(
        Object.entries(clientState.delegated ?? {}).map(([roleName, entry]) => [
          roleName,
          entry.text,
        ]),
      ),
      installState,
      allowMissing: manifest.previous_generation_id !== null,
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
    const requirePqc = input.requirePqc ?? true;
    if (typeof requirePqc !== 'boolean') {
      return invalidStagedCreate('requirePqc must be a boolean.');
    }
    const previousGenerationId = input.previousGenerationId ?? null;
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
    if (input.previousState !== undefined) {
      const highWater = validateTufStagedUpdateHighWater(input.previousState, state);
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
    if (input.previousTargetFiles !== undefined) {
      if (!isPlainRecord(input.previousTargetFiles)) {
        return invalidStagedCreate('previousTargetFiles must be an object.');
      }
      for (const [targetPath, value] of Object.entries(input.previousTargetFiles)) {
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
      generationId,
      ...(input.now !== undefined ? { now: input.now } : {}),
      requirePqc,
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
