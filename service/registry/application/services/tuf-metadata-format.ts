import { createHash } from 'node:crypto';

import { RegistryCoreError } from '../errors/registry-core-error.js';
import {
  TUF_PROFILE,
  TUF_ROLES,
  TUF_SPEC_VERSION,
  type ParsedTufMetadata,
  type TufDelegationRole,
  type TufDelegations,
  type TufEnvelope,
  type TufExternalUpdaterBlocker,
  type TufExternalUpdaterCompatibility,
  type TufKey,
  type TufMetaFileEntry,
  type TufMirrorEntry,
  type TufMirrorsSigned,
  type TufRole,
  type TufRoleDefinition,
  type TufRootSigned,
  type TufSignature,
  type TufSignetTarget,
  type TufSnapshotSigned,
  type TufTarget,
  type TufTargetsSigned,
  type TufTimestampSigned,
} from '../ports/tuf-metadata.js';
import { canonicalJsonString } from './canonical-json.js';
import {
  decodeTufSignatureForKey,
  markTufStandardCanonicalNumbersIncompatible,
  parseTufKeyMaterial,
  type TufParsedKeyMaterial,
} from './tuf-metadata-verifier.js';

/** Bounds for the intentionally narrow Signet root/targets TUF profile. */
export const TUF_METADATA_LIMITS = {
  max_document_bytes: 1024 * 1024,
  max_depth: 32,
  max_nodes: 8192,
  max_object_fields: 8192,
  max_array_items: 2048,
  max_json_string_characters: 16384,
  max_keys: 64,
  max_targets: 256,
  max_signatures: 64,
  max_target_hashes: 16,
  max_target_artifact_digests: 64,
  max_delegated_roles: 64,
  max_delegation_depth: 8,
  max_delegation_path_patterns: 64,
  max_delegation_path_hash_prefixes: 64,
  max_snapshot_meta_entries: 65,
  max_mirrors: 64,
  max_mirror_path_patterns: 64,
} as const;

export const TUF_METADATA_ERROR_CODES = {
  DOCUMENT_INVALID: 'TUF_DOCUMENT_INVALID',
  DOCUMENT_TOO_LARGE: 'TUF_DOCUMENT_TOO_LARGE',
  DOCUMENT_ENCODING_INVALID: 'TUF_DOCUMENT_ENCODING_INVALID',
  DOCUMENT_JSON_INVALID: 'TUF_DOCUMENT_JSON_INVALID',
  DOCUMENT_DUPLICATE_KEY: 'TUF_DOCUMENT_DUPLICATE_KEY',
  DOCUMENT_DEPTH_EXCEEDED: 'TUF_DOCUMENT_DEPTH_EXCEEDED',
  DOCUMENT_LIMIT_EXCEEDED: 'TUF_DOCUMENT_LIMIT_EXCEEDED',
  ENVELOPE_INVALID: 'TUF_ENVELOPE_INVALID',
  ROLE_INVALID: 'TUF_ROLE_INVALID',
  ROLE_MISMATCH: 'TUF_ROLE_MISMATCH',
  ROLE_UNSUPPORTED: 'TUF_ROLE_UNSUPPORTED',
  UNSUPPORTED_FIELD: 'TUF_UNSUPPORTED_FIELD',
  PROFILE_INVALID: 'TUF_PROFILE_INVALID',
  REPOSITORY_INVALID: 'TUF_REPOSITORY_INVALID',
  REPOSITORY_MISMATCH: 'TUF_REPOSITORY_MISMATCH',
  SPEC_VERSION_INVALID: 'TUF_SPEC_VERSION_INVALID',
  SIGNED_INVALID: 'TUF_SIGNED_INVALID',
  VERSION_INVALID: 'TUF_VERSION_INVALID',
  EXPIRES_INVALID: 'TUF_EXPIRES_INVALID',
  KEYS_INVALID: 'TUF_KEYS_INVALID',
  KEY_INVALID: 'TUF_KEY_INVALID',
  KEY_ALGORITHM_INVALID: 'TUF_KEY_ALGORITHM_INVALID',
  KEY_PUBLIC_INVALID: 'TUF_KEY_PUBLIC_INVALID',
  KEY_ID_INVALID: 'TUF_KEY_ID_INVALID',
  KEY_ID_MISMATCH: 'TUF_KEY_ID_MISMATCH',
  ROLE_DEFINITION_INVALID: 'TUF_ROLE_DEFINITION_INVALID',
  ROLE_KEYS_INVALID: 'TUF_ROLE_KEYS_INVALID',
  ROLE_KEY_DUPLICATE: 'TUF_ROLE_KEY_DUPLICATE',
  ROLE_KEY_UNDEFINED: 'TUF_ROLE_KEY_UNDEFINED',
  ROLE_KEY_REUSE: 'TUF_ROLE_KEY_REUSE',
  THRESHOLD_INVALID: 'TUF_THRESHOLD_INVALID',
  SIGNATURE_INVALID: 'TUF_SIGNATURE_INVALID',
  SIGNATURE_DUPLICATE: 'TUF_SIGNATURE_DUPLICATE',
  SIGNATURE_COUNT_EXCEEDED: 'TUF_SIGNATURE_COUNT_EXCEEDED',
  TARGETS_COUNT_EXCEEDED: 'TUF_TARGETS_COUNT_EXCEEDED',
  TARGET_PATH_INVALID: 'TUF_TARGET_PATH_INVALID',
  TARGET_INVALID: 'TUF_TARGET_INVALID',
  TARGET_METADATA_INVALID: 'TUF_TARGET_METADATA_INVALID',
  HASH_INVALID: 'TUF_HASH_INVALID',
  SNAPSHOT_META_INVALID: 'TUF_SNAPSHOT_META_INVALID',
  TIMESTAMP_META_INVALID: 'TUF_TIMESTAMP_META_INVALID',
  SNAPSHOT_ROOT_MISMATCH: 'TUF_SNAPSHOT_ROOT_MISMATCH',
  TIMESTAMP_ROOT_MISMATCH: 'TUF_TIMESTAMP_ROOT_MISMATCH',
  SNAPSHOT_TARGETS_MISMATCH: 'TUF_SNAPSHOT_TARGETS_MISMATCH',
  TIMESTAMP_SNAPSHOT_MISMATCH: 'TUF_TIMESTAMP_SNAPSHOT_MISMATCH',
  SNAPSHOT_EXPIRY_INVALID: 'TUF_SNAPSHOT_EXPIRY_INVALID',
  TIMESTAMP_EXPIRY_INVALID: 'TUF_TIMESTAMP_EXPIRY_INVALID',
  SNAPSHOT_ROLE_NOT_CONFIGURED: 'TUF_SNAPSHOT_ROLE_NOT_CONFIGURED',
  TIMESTAMP_ROLE_NOT_CONFIGURED: 'TUF_TIMESTAMP_ROLE_NOT_CONFIGURED',
  SNAPSHOT_METADATA_NOT_FOUND: 'TUF_SNAPSHOT_METADATA_NOT_FOUND',
  TIMESTAMP_METADATA_NOT_FOUND: 'TUF_TIMESTAMP_METADATA_NOT_FOUND',
  CONSISTENT_SNAPSHOT_INVALID: 'TUF_CONSISTENT_SNAPSHOT_INVALID',
  CONSISTENT_SNAPSHOT_DOWNGRADE: 'TUF_CONSISTENT_SNAPSHOT_DOWNGRADE',
  DELEGATIONS_INVALID: 'TUF_DELEGATIONS_INVALID',
  DELEGATION_ROLE_INVALID: 'TUF_DELEGATION_ROLE_INVALID',
  DELEGATION_ROLE_DUPLICATE: 'TUF_DELEGATION_ROLE_DUPLICATE',
  DELEGATION_ROLE_RESERVED: 'TUF_DELEGATION_ROLE_RESERVED',
  DELEGATION_SCOPE_INVALID: 'TUF_DELEGATION_SCOPE_INVALID',
  DELEGATION_PATH_INVALID: 'TUF_DELEGATION_PATH_INVALID',
  DELEGATION_TERMINATING_INVALID: 'TUF_DELEGATION_TERMINATING_INVALID',
  DELEGATED_METADATA_NOT_FOUND: 'TUF_DELEGATED_METADATA_NOT_FOUND',
  DELEGATED_ROLE_MISMATCH: 'TUF_DELEGATED_ROLE_MISMATCH',
  DELEGATED_ROLE_NOT_AUTHORIZED: 'TUF_DELEGATED_ROLE_NOT_AUTHORIZED',
  DELEGATED_ROOT_MISMATCH: 'TUF_DELEGATED_ROOT_MISMATCH',
  DELEGATED_EXPIRY_INVALID: 'TUF_DELEGATED_EXPIRY_INVALID',
  DELEGATION_ROLE_AMBIGUOUS: 'TUF_DELEGATION_ROLE_AMBIGUOUS',
  DELEGATION_DEPTH_EXCEEDED: 'TUF_DELEGATION_DEPTH_EXCEEDED',
  DELEGATION_ROLE_LIMIT: 'TUF_DELEGATION_ROLE_LIMIT',
  DELEGATION_CYCLE: 'TUF_DELEGATION_CYCLE',
  SNAPSHOT_ROLE_SET_MISMATCH: 'TUF_SNAPSHOT_ROLE_SET_MISMATCH',
  SNAPSHOT_DELEGATED_MISMATCH: 'TUF_SNAPSHOT_DELEGATED_MISMATCH',
  TARGETS_ROLE_MISMATCH: 'TUF_TARGETS_ROLE_MISMATCH',
  MIRRORS_METADATA_INVALID: 'TUF_MIRRORS_METADATA_INVALID',
  MIRROR_INVALID: 'TUF_MIRROR_INVALID',
  MIRRORS_COUNT_EXCEEDED: 'TUF_MIRRORS_COUNT_EXCEEDED',
  MIRRORS_ROOT_MISMATCH: 'TUF_MIRRORS_ROOT_MISMATCH',
  MIRRORS_EXPIRY_INVALID: 'TUF_MIRRORS_EXPIRY_INVALID',
  MIRRORS_ROLE_NOT_CONFIGURED: 'TUF_MIRRORS_ROLE_NOT_CONFIGURED',
  LAYOUT_PATH_INVALID: 'TUF_LAYOUT_PATH_INVALID',
} as const;

const SHA256_HEX = /^[0-9a-f]{64}$/;
const CANONICAL_HEX_SIGNATURE = /^(?:[0-9a-f]{2}){1,4627}$/;
const CANONICAL_HEX_DIGEST = /^(?:[0-9a-f]{2}){32,128}$/;
const REPOSITORY_ID_PATTERN = /^[a-z][a-z0-9-]{2,62}$/;
export const TUF_TARGET_PATH_MAX_SEGMENTS = 16;
export const TUF_TARGET_PATH_MAX_LENGTH = 512;
export const TUF_MIRROR_CONTENT_PATTERN_MAX_LENGTH = 600;
export const TUF_MIRROR_CONTENT_PATTERN_MAX_SEGMENTS = 16;
const TUF_TARGET_PATH_SEGMENT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;
export const TUF_DELEGATED_ROLE_NAME_PATTERN = /^[a-z][a-z0-9_-]{0,63}$/;
const TUF_DELEGATION_PATH_SEGMENT_PATTERN = /^[A-Za-z0-9*?][A-Za-z0-9._*?-]{0,199}$/;
const TUF_DELEGATION_PATH_HASH_PREFIX = /^[0-9a-f]{1,64}$/;
const PUBLICATION_URN_PATTERN = /^urn:sg:(skill|agent)-version:(.+)@v([1-9][0-9]*)$/;
const EXPIRY_PATTERN = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;
// Names that have path-resolution ambiguity on common consumer filesystems.
const WINDOWS_RESERVED_TARGET_NAMES = new Set([
  'CON', 'PRN', 'AUX', 'NUL',
  ...Array.from({ length: 10 }, (_, index) => `COM${index + 1}`),
  ...Array.from({ length: 10 }, (_, index) => `LPT${index + 1}`),
]);

/**
 * Parse and validate the bounded Signet TUF profile without discarding
 * extension fields. The returned signed object is exactly the parsed JSON
 * object (apart from its validated view), so canonicalization signs every
 * original field, including unknown ones.
 */
export function parseTufMetadataDocument(
  document: string,
  expectedRepositoryId: string,
  expectedRole: 'root',
): Extract<ParsedTufMetadata, { role: 'root' }>;
export function parseTufMetadataDocument(
  document: string,
  expectedRepositoryId: string,
  expectedRole: 'targets',
): Extract<ParsedTufMetadata, { role: 'targets' }>;
export function parseTufMetadataDocument(
  document: string,
  expectedRepositoryId: string,
  expectedRole: 'snapshot',
): Extract<ParsedTufMetadata, { role: 'snapshot' }>;
export function parseTufMetadataDocument(
  document: string,
  expectedRepositoryId: string,
  expectedRole: 'timestamp',
): Extract<ParsedTufMetadata, { role: 'timestamp' }>;
export function parseTufMetadataDocument(
  document: string,
  expectedRepositoryId: string,
  expectedRole: 'mirrors',
): Extract<ParsedTufMetadata, { role: 'mirrors' }>;
export function parseTufMetadataDocument(
  document: string,
  expectedRepositoryId: string,
  expectedRole: TufRole,
): ParsedTufMetadata;
export function parseTufMetadataDocument(
  document: string,
  expectedRepositoryId: string,
  expectedRole: TufRole,
): ParsedTufMetadata {
  const decoded = decodeDocument(document);
  return parseDecodedTufMetadata(decoded, expectedRepositoryId, expectedRole);
}

/** Parse raw wire bytes so digest pinning and UTF-8 validation share the same input. */
export function parseTufMetadataBytes(
  document: Uint8Array,
  expectedRepositoryId: string,
  expectedRole: 'root',
): Extract<ParsedTufMetadata, { role: 'root' }>;
export function parseTufMetadataBytes(
  document: Uint8Array,
  expectedRepositoryId: string,
  expectedRole: 'targets',
): Extract<ParsedTufMetadata, { role: 'targets' }>;
export function parseTufMetadataBytes(
  document: Uint8Array,
  expectedRepositoryId: string,
  expectedRole: 'snapshot',
): Extract<ParsedTufMetadata, { role: 'snapshot' }>;
export function parseTufMetadataBytes(
  document: Uint8Array,
  expectedRepositoryId: string,
  expectedRole: 'timestamp',
): Extract<ParsedTufMetadata, { role: 'timestamp' }>;
export function parseTufMetadataBytes(
  document: Uint8Array,
  expectedRepositoryId: string,
  expectedRole: 'mirrors',
): Extract<ParsedTufMetadata, { role: 'mirrors' }>;
export function parseTufMetadataBytes(
  document: Uint8Array,
  expectedRepositoryId: string,
  expectedRole: TufRole,
): ParsedTufMetadata;
export function parseTufMetadataBytes(
  document: Uint8Array,
  expectedRepositoryId: string,
  expectedRole: TufRole,
): ParsedTufMetadata {
  return parseDecodedTufMetadata(decodeTufMetadataBytes(document), expectedRepositoryId, expectedRole);
}

function parseDecodedTufMetadata(
  document: string,
  expectedRepositoryId: string,
  expectedRole: TufRole,
): ParsedTufMetadata {
  assertRole(expectedRole);
  assertRepositoryId(expectedRepositoryId);
  const parser = new StrictJsonParser(document);
  const parsed = parser.parse();
  const envelope = requireRecord(parsed, TUF_METADATA_ERROR_CODES.ENVELOPE_INVALID, 'TUF metadata must be a JSON object.');
  if (!Object.prototype.hasOwnProperty.call(envelope, 'signed') || !Array.isArray(envelope['signatures'])) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.ENVELOPE_INVALID, 'TUF envelope must contain signed data and a signatures array.');
  }
  const rawSignatures = envelope['signatures'];
  if (rawSignatures.length > TUF_METADATA_LIMITS.max_signatures) {
    throw new RegistryCoreError(
      TUF_METADATA_ERROR_CODES.SIGNATURE_COUNT_EXCEEDED,
      `At most ${TUF_METADATA_LIMITS.max_signatures} TUF signatures are allowed.`,
    );
  }

  const signed = requireRecord(
    envelope['signed'],
    TUF_METADATA_ERROR_CODES.SIGNED_INVALID,
    'TUF signed data must be a JSON object.',
  );
  let parsedMetadata: ParsedTufMetadata;
  let knownKeys: Record<string, TufKey> | undefined;
  if (expectedRole === 'root') {
    const root = parseRootSigned(signed, expectedRepositoryId);
    knownKeys = root.keys;
    parsedMetadata = { role: 'root', envelope: envelope as unknown as TufEnvelope<TufRootSigned>, signed: root.signed };
  } else if (expectedRole === 'targets') {
    parsedMetadata = { role: 'targets', envelope: envelope as unknown as TufEnvelope<TufTargetsSigned>, signed: parseTargetsSigned(signed, expectedRepositoryId) };
  } else if (expectedRole === 'snapshot') {
    parsedMetadata = {
      role: 'snapshot',
      envelope: envelope as unknown as TufEnvelope<TufSnapshotSigned>,
      signed: parseSnapshotSigned(signed, expectedRepositoryId),
    };
  } else if (expectedRole === 'timestamp') {
    parsedMetadata = {
      role: 'timestamp',
      envelope: envelope as unknown as TufEnvelope<TufTimestampSigned>,
      signed: parseTimestampSigned(signed, expectedRepositoryId),
    };
  } else {
    parsedMetadata = {
      role: 'mirrors',
      envelope: envelope as unknown as TufEnvelope<TufMirrorsSigned>,
      signed: parseMirrorsSigned(signed, expectedRepositoryId),
    };
  }

  const signatures = parseSignatures(rawSignatures, knownKeys);
  const typedEnvelope = parsedMetadata.envelope as TufEnvelope<
    TufRootSigned | TufTargetsSigned | TufSnapshotSigned | TufTimestampSigned | TufMirrorsSigned
  >;
  typedEnvelope.signatures = signatures;
  // Keep envelope.signed and the discriminator's signed view on the same object.
  typedEnvelope.signed = parsedMetadata.signed;
  if (!parser.standardCanonicalNumbersCompatible()) {
    markTufStandardCanonicalNumbersIncompatible(parsedMetadata.signed);
  }
  return parsedMetadata;
}

/** Exact JCS bytes authenticated by a root or targets signature. */
export function canonicalTufSignedBytes(signed: unknown): Buffer {
  return Buffer.from(canonicalJsonString(signed), 'utf8');
}

/** SHA-256 over the same canonical JCS signed bytes used for verification. */
export function tufSignedSha256(signed: unknown): string {
  return createHash('sha256').update(canonicalTufSignedBytes(signed)).digest('hex');
}

/**
 * Strict profile expiry grammar: UTC RFC 3339 seconds with a `Z` suffix.
 * Fractions and timezone offsets are intentionally outside the v1 profile.
 */
export function parseTufExpiry(expires: string): Date {
  if (typeof expires !== 'string') throw invalidExpiry();
  const match = EXPIRY_PATTERN.exec(expires);
  if (!match) throw invalidExpiry();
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
    throw invalidExpiry();
  }
  return date;
}

/** TUF metadata is expired at (not after) its expiry instant. */
export function isTufMetadataExpired(expires: string, now: Date | number = Date.now()): boolean {
  const expiry = parseTufExpiry(expires);
  const nowMs = now instanceof Date ? now.getTime() : now;
  if (!Number.isFinite(nowMs)) throw invalidExpiry('The current time is invalid.');
  return nowMs >= expiry.getTime();
}

function parseBaseSigned(value: Record<string, unknown>, role: TufRole): void {
  if (value['_type'] !== role) {
    throw new RegistryCoreError(
      TUF_METADATA_ERROR_CODES.ROLE_MISMATCH,
      `Expected TUF ${role} metadata, received ${String(value['_type'])}.`,
    );
  }
  if (value['spec_version'] !== TUF_SPEC_VERSION) {
    throw new RegistryCoreError(
      TUF_METADATA_ERROR_CODES.SPEC_VERSION_INVALID,
      `This profile only accepts TUF spec_version ${TUF_SPEC_VERSION}.`,
    );
  }
  if (!isPositiveSafeInteger(value['version'])) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.VERSION_INVALID, 'TUF metadata version must be a positive safe integer.');
  }
  if (typeof value['expires'] !== 'string') throw invalidExpiry();
  parseTufExpiry(value['expires']);
}

function parseRootSigned(
  value: Record<string, unknown>,
  expectedRepositoryId: string,
): { signed: TufRootSigned; keys: Record<string, TufKey> } {
  parseBaseSigned(value, 'root');
  if (Object.prototype.hasOwnProperty.call(value, 'consistent_snapshot') && typeof value['consistent_snapshot'] !== 'boolean') {
    throw new RegistryCoreError(
      TUF_METADATA_ERROR_CODES.CONSISTENT_SNAPSHOT_INVALID,
      'TUF root consistent_snapshot must be a boolean when present.',
    );
  }
  const { keys, materials } = parseKeys(value['keys'], TUF_METADATA_ERROR_CODES.KEYS_INVALID, 'TUF root must contain a keys object.');
  const roles = requireRecord(value['roles'], TUF_METADATA_ERROR_CODES.ROLE_DEFINITION_INVALID, 'TUF root must contain a roles object.');
  for (const roleName of Object.keys(roles)) {
    if (!(TUF_ROLES as readonly string[]).includes(roleName)) {
      throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.ROLE_UNSUPPORTED, `TUF role ${JSON.stringify(roleName)} is outside the Signet v1 profile.`);
    }
  }
  if (!Object.prototype.hasOwnProperty.call(roles, 'root') || !Object.prototype.hasOwnProperty.call(roles, 'targets')) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.ROLE_DEFINITION_INVALID, 'TUF root roles must contain root and targets.');
  }
  const hasSnapshot = Object.prototype.hasOwnProperty.call(roles, 'snapshot');
  const hasTimestamp = Object.prototype.hasOwnProperty.call(roles, 'timestamp');
  if (hasSnapshot !== hasTimestamp) {
    throw new RegistryCoreError(
      TUF_METADATA_ERROR_CODES.ROLE_DEFINITION_INVALID,
      'TUF root roles must declare both snapshot and timestamp or neither.',
    );
  }

  const signet = parseSignetBinding(value['signet'], expectedRepositoryId, 'root');
  const hasLegacyMirrorsRole = Object.prototype.hasOwnProperty.call(roles, 'mirrors');
  const hasExtensionMirrorsRole = Object.prototype.hasOwnProperty.call(signet, 'mirrors_role');
  if (hasLegacyMirrorsRole && hasExtensionMirrorsRole) {
    throw new RegistryCoreError(
      TUF_METADATA_ERROR_CODES.ROLE_DEFINITION_INVALID,
      'TUF root must declare the mirrors role in exactly one of roles.mirrors or signet.mirrors_role.',
    );
  }

  const usedMaterialIds = new Set<string>();
  const recordRoleMaterials = (roleName: string, parsedRole: { materialIds: Set<string> }): void => {
    for (const materialId of parsedRole.materialIds) {
      if (usedMaterialIds.has(materialId)) {
        throw new RegistryCoreError(
          TUF_METADATA_ERROR_CODES.ROLE_KEY_REUSE,
          'TUF root roles must use distinct public key material.',
        );
      }
      usedMaterialIds.add(materialId);
    }
  };
  for (const roleName of TUF_ROLES) {
    if (!Object.prototype.hasOwnProperty.call(roles, roleName)) continue;
    const parsedRole = parseRoleDefinition(roles[roleName], keys, materials, roleName);
    recordRoleMaterials(roleName, parsedRole);
  }
  if (hasExtensionMirrorsRole) {
    const parsedRole = parseRoleDefinition(signet['mirrors_role'], keys, materials, 'mirrors');
    recordRoleMaterials('mirrors', parsedRole);
  }

  return {
    signed: { ...value, keys, roles: roles as unknown as TufRootSigned['roles'], signet } as TufRootSigned,
    keys,
  };
}

/** Resolve the root's mirrors role from either the legacy top-level role or the signet extension. */
export function tufRootMirrorsRoleDefinition(root: TufRootSigned): TufRoleDefinition | undefined {
  return root.roles.mirrors ?? root.signet.mirrors_role;
}

function parseTargetsSigned(value: Record<string, unknown>, expectedRepositoryId: string): TufTargetsSigned {
  parseBaseSigned(value, 'targets');
  const signet = parseRootBoundSignet(
    value['signet'],
    expectedRepositoryId,
    'targets',
    TUF_METADATA_ERROR_CODES.TARGET_METADATA_INVALID,
    'Targets',
  );
  if (Object.prototype.hasOwnProperty.call(signet, 'role_name')) {
    if (!isValidTufDelegatedRoleName(signet['role_name'])) {
      throw new RegistryCoreError(
        TUF_METADATA_ERROR_CODES.TARGET_METADATA_INVALID,
        'Targets Signet role_name must be a valid delegated role name.',
      );
    }
  }
  const rawTargets = requireRecord(value['targets'], TUF_METADATA_ERROR_CODES.TARGETS_COUNT_EXCEEDED, 'TUF targets must be an object.');
  if (Object.keys(rawTargets).length > TUF_METADATA_LIMITS.max_targets) {
    throw new RegistryCoreError(
      TUF_METADATA_ERROR_CODES.TARGETS_COUNT_EXCEEDED,
      `At most ${TUF_METADATA_LIMITS.max_targets} TUF targets are allowed.`,
    );
  }
  const targets: Record<string, TufTarget> = {};
  for (const [path, rawTarget] of Object.entries(rawTargets)) {
    assertTargetPath(path);
    defineOwn(targets, path, parseTarget(rawTarget, expectedRepositoryId));
  }
  const delegations = Object.prototype.hasOwnProperty.call(value, 'delegations')
    ? parseDelegations(value['delegations'])
    : undefined;
  return {
    ...value,
    targets,
    ...(delegations !== undefined ? { delegations } : {}),
    signet,
  } as TufTargetsSigned;
}

function parseDelegations(value: unknown): TufDelegations {
  const delegations = requireRecord(
    value,
    TUF_METADATA_ERROR_CODES.DELEGATIONS_INVALID,
    'TUF targets delegations must be an object.',
  );
  const { keys, materials } = parseKeys(
    delegations['keys'],
    TUF_METADATA_ERROR_CODES.DELEGATIONS_INVALID,
    'TUF targets delegations must contain a keys object.',
  );
  const rawRoles = delegations['roles'];
  if (
    !Array.isArray(rawRoles) ||
    rawRoles.length === 0 ||
    rawRoles.length > TUF_METADATA_LIMITS.max_delegated_roles
  ) {
    throw new RegistryCoreError(
      TUF_METADATA_ERROR_CODES.DELEGATIONS_INVALID,
      `TUF targets delegations must contain between 1 and ${TUF_METADATA_LIMITS.max_delegated_roles} roles.`,
    );
  }
  const roles: TufDelegationRole[] = [];
  const names = new Set<string>();
  for (const rawRole of rawRoles) {
    const role = requireRecord(
      rawRole,
      TUF_METADATA_ERROR_CODES.DELEGATION_ROLE_INVALID,
      'TUF delegation role must be an object.',
    );
    const name = parseDelegatedRoleName(role['name'], TUF_METADATA_ERROR_CODES.DELEGATION_ROLE_INVALID);
    if (names.has(name)) {
      throw new RegistryCoreError(
        TUF_METADATA_ERROR_CODES.DELEGATION_ROLE_DUPLICATE,
        `Duplicate TUF delegation role name: ${name}.`,
      );
    }
    parseRoleDefinition(role, keys, materials, `delegation ${name}`);
    if (typeof role['terminating'] !== 'boolean') {
      throw new RegistryCoreError(
        TUF_METADATA_ERROR_CODES.DELEGATION_TERMINATING_INVALID,
        `TUF delegation role ${name} must declare a boolean terminating flag.`,
      );
    }
    const hasPaths = Object.prototype.hasOwnProperty.call(role, 'paths');
    const hasPrefixes = Object.prototype.hasOwnProperty.call(role, 'path_hash_prefixes');
    if (hasPaths === hasPrefixes) {
      throw new RegistryCoreError(
        TUF_METADATA_ERROR_CODES.DELEGATION_SCOPE_INVALID,
        `TUF delegation role ${name} must declare exactly one of paths or path_hash_prefixes.`,
      );
    }
    if (hasPaths) {
      const paths = role['paths'];
      if (
        !Array.isArray(paths) ||
        paths.length === 0 ||
        paths.length > TUF_METADATA_LIMITS.max_delegation_path_patterns
      ) {
        throw new RegistryCoreError(
          TUF_METADATA_ERROR_CODES.DELEGATION_SCOPE_INVALID,
          `TUF delegation role ${name} paths must contain 1-${TUF_METADATA_LIMITS.max_delegation_path_patterns} patterns.`,
        );
      }
      const seen = new Set<string>();
      for (const pattern of paths) {
        assertDelegationPathPattern(pattern, name);
        if (seen.has(pattern as string)) {
          throw new RegistryCoreError(
            TUF_METADATA_ERROR_CODES.DELEGATION_PATH_INVALID,
            `Duplicate TUF delegation path pattern for role ${name}.`,
          );
        }
        seen.add(pattern as string);
      }
    } else {
      const prefixes = role['path_hash_prefixes'];
      if (
        !Array.isArray(prefixes) ||
        prefixes.length === 0 ||
        prefixes.length > TUF_METADATA_LIMITS.max_delegation_path_hash_prefixes
      ) {
        throw new RegistryCoreError(
          TUF_METADATA_ERROR_CODES.DELEGATION_SCOPE_INVALID,
          `TUF delegation role ${name} path_hash_prefixes must contain 1-${TUF_METADATA_LIMITS.max_delegation_path_hash_prefixes} prefixes.`,
        );
      }
      const seen = new Set<string>();
      for (const prefix of prefixes) {
        if (typeof prefix !== 'string' || !TUF_DELEGATION_PATH_HASH_PREFIX.test(prefix) || seen.has(prefix)) {
          throw new RegistryCoreError(
            TUF_METADATA_ERROR_CODES.DELEGATION_SCOPE_INVALID,
            `TUF delegation role ${name} path_hash_prefixes must be distinct lowercase hex prefixes (1-64 characters).`,
          );
        }
        seen.add(prefix);
      }
    }
    names.add(name);
    roles.push(role as unknown as TufDelegationRole);
  }
  return { ...delegations, keys, roles } as TufDelegations;
}

function parseSnapshotSigned(value: Record<string, unknown>, expectedRepositoryId: string): TufSnapshotSigned {
  parseBaseSigned(value, 'snapshot');
  const signet = parseRootBoundSignet(
    value['signet'],
    expectedRepositoryId,
    'snapshot',
    TUF_METADATA_ERROR_CODES.SNAPSHOT_META_INVALID,
    'Snapshot',
  );
  const meta = parseSnapshotMetaEntries(value['meta']);
  return {
    ...value,
    meta,
    signet,
  } as TufSnapshotSigned;
}

function parseTimestampSigned(value: Record<string, unknown>, expectedRepositoryId: string): TufTimestampSigned {
  parseBaseSigned(value, 'timestamp');
  const signet = parseRootBoundSignet(
    value['signet'],
    expectedRepositoryId,
    'timestamp',
    TUF_METADATA_ERROR_CODES.TIMESTAMP_META_INVALID,
    'Timestamp',
  );
  const entry = parseSingleMetaEntry(
    value['meta'],
    'snapshot.json',
    TUF_METADATA_ERROR_CODES.TIMESTAMP_META_INVALID,
    'TUF timestamp',
  );
  return {
    ...value,
    meta: { 'snapshot.json': entry },
    signet,
  } as TufTimestampSigned;
}

function parseMirrorsSigned(
  value: Record<string, unknown>,
  expectedRepositoryId: string,
): TufMirrorsSigned {
  parseBaseSigned(value, 'mirrors');
  const signet = parseRootBoundSignet(
    value['signet'],
    expectedRepositoryId,
    'mirrors',
    TUF_METADATA_ERROR_CODES.MIRRORS_METADATA_INVALID,
    'Mirrors',
  );
  const rawMirrors = value['mirrors'];
  if (!Array.isArray(rawMirrors) || rawMirrors.length === 0) {
    throw new RegistryCoreError(
      TUF_METADATA_ERROR_CODES.MIRRORS_METADATA_INVALID,
      'TUF mirrors metadata must contain a nonempty mirrors array.',
    );
  }
  if (rawMirrors.length > TUF_METADATA_LIMITS.max_mirrors) {
    throw new RegistryCoreError(
      TUF_METADATA_ERROR_CODES.MIRRORS_COUNT_EXCEEDED,
      `At most ${TUF_METADATA_LIMITS.max_mirrors} mirrors are allowed.`,
    );
  }
  const mirrors = rawMirrors.map((rawMirror, index) => parseMirrorEntry(rawMirror, index));
  return {
    ...value,
    mirrors,
    signet,
  } as TufMirrorsSigned;
}

function parseMirrorEntry(value: unknown, index: number): TufMirrorEntry {
  const code = TUF_METADATA_ERROR_CODES.MIRROR_INVALID;
  const label = `TUF mirror ${index}`;
  const mirror = requireRecord(value, code, `${label} must be an object.`);
  const urlbase = mirror['urlbase'];
  if (
    typeof urlbase !== 'string' ||
    urlbase.length === 0 ||
    urlbase.length > 2000 ||
    urlbase.trim() !== urlbase ||
    /\s/.test(urlbase) ||
    urlbase.includes('?') ||
    urlbase.includes('#') ||
    urlbase.includes('\\')
  ) {
    throw new RegistryCoreError(
      code,
      `${label} urlbase must be a bounded absolute URL string without whitespace, query, fragment, or backslash.`,
    );
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(urlbase);
  } catch {
    throw new RegistryCoreError(code, `${label} urlbase must be a valid URL.`);
  }
  const schemePrefix = `${parsedUrl.protocol}//`;
  const authority = urlbase.slice(schemePrefix.length).split('/')[0] ?? '';
  if (
    !urlbase.toLowerCase().startsWith(schemePrefix) ||
    authority.length === 0 ||
    (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') ||
    parsedUrl.username !== '' ||
    parsedUrl.password !== '' ||
    authority.includes('@')
  ) {
    throw new RegistryCoreError(
      code,
      `${label} urlbase must be an http(s) URL without credentials, query, or fragment.`,
    );
  }
  const metapath = parseMirrorPathPrefix(mirror['metapath'], `${label} metapath`);
  const targetspath = parseMirrorPathPrefix(mirror['targetspath'], `${label} targetspath`);
  const metacontent = parseMirrorContentPatterns(mirror['metacontent'], `${label} metacontent`);
  const targetscontent = parseMirrorContentPatterns(
    mirror['targetscontent'],
    `${label} targetscontent`,
  );
  if (metacontent.length === 0 && targetscontent.length === 0) {
    throw new RegistryCoreError(
      code,
      `${label} must declare at least one metacontent or targetscontent pattern.`,
    );
  }
  const custom = Object.prototype.hasOwnProperty.call(mirror, 'custom')
    ? requireRecord(mirror['custom'], code, `${label} custom must be an object when present.`)
    : undefined;
  return {
    ...mirror,
    urlbase,
    metapath,
    targetspath,
    metacontent,
    targetscontent,
    ...(custom !== undefined ? { custom } : {}),
  } as TufMirrorEntry;
}

function parseMirrorPathPrefix(value: unknown, label: string): string {
  const code = TUF_METADATA_ERROR_CODES.MIRROR_INVALID;
  if (typeof value !== 'string' || value.length > 200 || value.includes('\\')) {
    throw new RegistryCoreError(
      code,
      `${label} must be a bounded relative path prefix (at most 200 characters).`,
    );
  }
  if (value === '') return value;
  if (value.startsWith('/')) {
    throw new RegistryCoreError(code, `${label} must be relative.`);
  }
  const segments = value.split('/');
  for (let index = 0; index < segments.length; index += 1) {
    const segment = segments[index]!;
    if (segment === '') {
      if (index !== segments.length - 1) {
        throw new RegistryCoreError(code, `${label} must not contain empty path segments.`);
      }
      continue;
    }
    if (
      segment === '.' ||
      segment === '..' ||
      !/^[A-Za-z0-9._-]+$/.test(segment)
    ) {
      throw new RegistryCoreError(
        code,
        `${label} segments must be safe relative path segments.`,
      );
    }
  }
  return value;
}

function parseMirrorContentPatterns(value: unknown, label: string): string[] {
  const code = TUF_METADATA_ERROR_CODES.MIRROR_INVALID;
  if (
    !Array.isArray(value) ||
    value.length > TUF_METADATA_LIMITS.max_mirror_path_patterns
  ) {
    throw new RegistryCoreError(
      code,
      `${label} must be an array of at most ${TUF_METADATA_LIMITS.max_mirror_path_patterns} patterns.`,
    );
  }
  const patterns: string[] = [];
  const seen = new Set<string>();
  for (const pattern of value) {
    if (
      typeof pattern !== 'string' ||
      pattern.length === 0 ||
      pattern.length > TUF_MIRROR_CONTENT_PATTERN_MAX_LENGTH ||
      pattern.startsWith('/') ||
      pattern.endsWith('/') ||
      pattern.includes('\\')
    ) {
      throw new RegistryCoreError(
        code,
        `${label} patterns must be bounded relative path patterns.`,
      );
    }
    const segments = pattern.split('/');
    if (
      segments.length > TUF_MIRROR_CONTENT_PATTERN_MAX_SEGMENTS ||
      segments.some(
        (segment) =>
          segment.length === 0 ||
          segment === '.' ||
          segment === '..' ||
          !/^[A-Za-z0-9*?._-]+$/.test(segment),
      )
    ) {
      throw new RegistryCoreError(
        code,
        `${label} patterns must contain safe relative path segments with optional * or ? globs.`,
      );
    }
    if (seen.has(pattern)) {
      throw new RegistryCoreError(code, `${label} patterns must be unique.`);
    }
    seen.add(pattern);
    patterns.push(pattern);
  }
  return patterns;
}

function parseRootBoundSignet(
  value: unknown,
  expectedRepositoryId: string,
  role: 'targets' | 'snapshot' | 'timestamp' | 'mirrors',
  invalidCode: string,
  label: string,
): { profile: typeof TUF_PROFILE; repository_id: string; root_version: number; root_sha256: string; [key: string]: unknown } {
  const signet = parseSignetBinding(value, expectedRepositoryId, role);
  if (!isPositiveSafeInteger(signet['root_version']) || !isCanonicalSha256(signet['root_sha256'])) {
    throw new RegistryCoreError(
      invalidCode,
      `${label} Signet metadata must bind a positive root_version and canonical root_sha256.`,
    );
  }
  return signet as {
    profile: typeof TUF_PROFILE;
    repository_id: string;
    root_version: number;
    root_sha256: string;
    [key: string]: unknown;
  };
}

function parseSingleMetaEntry(
  value: unknown,
  expectedKey: 'targets.json' | 'snapshot.json',
  code: string,
  label: string,
): TufMetaFileEntry {
  const meta = requireRecord(value, code, `${label} must contain a meta object.`);
  const keys = Object.keys(meta);
  if (keys.length !== 1 || keys[0] !== expectedKey) {
    throw new RegistryCoreError(code, `${label} meta must contain only ${expectedKey} in the Signet v1 profile.`);
  }
  return parseMetaEntry(meta[expectedKey], expectedKey, code, label);
}

function parseSnapshotMetaEntries(value: unknown): TufSnapshotSigned['meta'] {
  const code = TUF_METADATA_ERROR_CODES.SNAPSHOT_META_INVALID;
  const label = 'TUF snapshot';
  const meta = requireRecord(value, code, `${label} must contain a meta object.`);
  const entries = Object.entries(meta);
  if (entries.length === 0 || entries.length > TUF_METADATA_LIMITS.max_snapshot_meta_entries) {
    throw new RegistryCoreError(
      code,
      `${label} meta must contain between 1 and ${TUF_METADATA_LIMITS.max_snapshot_meta_entries} entries.`,
    );
  }
  if (!Object.prototype.hasOwnProperty.call(meta, 'targets.json')) {
    throw new RegistryCoreError(code, `${label} meta must contain targets.json.`);
  }
  const parsed: Record<string, TufMetaFileEntry> = {};
  for (const [filename, rawEntry] of entries) {
    if (filename !== 'targets.json') {
      if (!filename.endsWith('.json')) {
        throw new RegistryCoreError(code, `${label} meta keys must be targets.json or <delegated-role>.json.`);
      }
      const roleName = filename.slice(0, -'.json'.length);
      if (!isValidTufDelegatedRoleName(roleName)) {
        throw new RegistryCoreError(code, `${label} meta key ${JSON.stringify(filename)} is not a valid delegated targets metadata filename.`);
      }
    }
    defineOwn(parsed, filename, parseMetaEntry(rawEntry, filename, code, label));
  }
  return parsed as TufSnapshotSigned['meta'];
}

function parseMetaEntry(value: unknown, key: string, code: string, label: string): TufMetaFileEntry {
  const entry = requireRecord(value, code, `${label} meta ${key} entry must be an object.`);
  if (!isPositiveSafeInteger(entry['version'])) {
    throw new RegistryCoreError(code, `${label} meta ${key} version must be a positive safe integer.`);
  }
  if (!Number.isSafeInteger(entry['length']) || (entry['length'] as number) < 0) {
    throw new RegistryCoreError(code, `${label} meta ${key} length must be a nonnegative safe integer.`);
  }
  const hashes = parseHashes(entry['hashes'], TUF_METADATA_ERROR_CODES.HASH_INVALID, `${label} meta ${key}`);
  return { ...entry, hashes } as TufMetaFileEntry;
}

function parseSignetBinding(
  value: unknown,
  expectedRepositoryId: string,
  role: TufRole,
): TufRootSigned['signet'] {
  const signet = requireRecord(value, TUF_METADATA_ERROR_CODES.PROFILE_INVALID, 'TUF signed data must contain a Signet binding.');
  assertProfile(signet['profile']);
  assertRepositoryMatch(signet['repository_id'], expectedRepositoryId);
  return signet as TufRootSigned['signet'];
}

function parseKeys(value: unknown, code: string, message: string): {
  keys: Record<string, TufKey>;
  materials: Map<string, TufParsedKeyMaterial>;
} {
  const rawKeys = requireRecord(value, code, message);
  const entries = Object.entries(rawKeys);
  if (entries.length === 0 || entries.length > TUF_METADATA_LIMITS.max_keys) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.KEYS_INVALID, `A TUF root must contain between 1 and ${TUF_METADATA_LIMITS.max_keys} keys.`);
  }
  const keys: Record<string, TufKey> = {};
  const materials = new Map<string, TufParsedKeyMaterial>();
  for (const [declaredKeyId, rawKey] of entries) {
    if (!SHA256_HEX.test(declaredKeyId)) {
      throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.KEY_ID_INVALID, 'TUF key map IDs must be canonical lowercase SHA-256 hex strings.');
    }
    const material = parseTufKeyMaterial(rawKey);
    if (material.keyid !== declaredKeyId && material.standard_keyid !== declaredKeyId) {
      throw new RegistryCoreError(
        TUF_METADATA_ERROR_CODES.KEY_ID_MISMATCH,
        `TUF key ID does not match its complete canonical key object: ${declaredKeyId}.`,
      );
    }
    defineOwn(keys, declaredKeyId, rawKey as TufKey);
    materials.set(declaredKeyId, material);
  }
  return { keys, materials };
}

function parseRoleDefinition(
  value: unknown,
  keys: Record<string, TufKey>,
  materials: Map<string, TufParsedKeyMaterial>,
  role: string,
): { definition: TufRoleDefinition; materialIds: Set<string> } {
  const definition = requireRecord(value, TUF_METADATA_ERROR_CODES.ROLE_DEFINITION_INVALID, `TUF ${role} role definition must be an object.`);
  if (!Array.isArray(definition['keyids']) || definition['keyids'].length === 0 || definition['keyids'].length > TUF_METADATA_LIMITS.max_keys) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.ROLE_KEYS_INVALID, `TUF ${role} role must authorize between 1 and ${TUF_METADATA_LIMITS.max_keys} keys.`);
  }
  const threshold = definition['threshold'];
  if (!Number.isSafeInteger(threshold) || (threshold as number) < 1 || (threshold as number) > definition['keyids'].length) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.THRESHOLD_INVALID, 'TUF role threshold must be a positive integer no greater than its key count.');
  }
  const seen = new Set<string>();
  const materialIds = new Set<string>();
  for (const keyid of definition['keyids']) {
    if (typeof keyid !== 'string' || !SHA256_HEX.test(keyid)) {
      throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.KEY_ID_INVALID, 'TUF role key IDs must be canonical lowercase SHA-256 hex strings.');
    }
    if (seen.has(keyid)) {
      throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.ROLE_KEY_DUPLICATE, `Duplicate key ID in TUF ${role} role: ${keyid}.`);
    }
    if (!Object.prototype.hasOwnProperty.call(keys, keyid) || !materials.has(keyid)) {
      throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.ROLE_KEY_UNDEFINED, `TUF ${role} role references an undefined key ID: ${keyid}.`);
    }
    const materialId = materials.get(keyid)!.material_id;
    if (materialIds.has(materialId)) {
      throw new RegistryCoreError(
        TUF_METADATA_ERROR_CODES.ROLE_KEY_REUSE,
        `TUF ${role} role must not assign multiple key IDs to the same public key material.`,
      );
    }
    seen.add(keyid);
    materialIds.add(materialId);
  }
  return { definition: definition as unknown as TufRoleDefinition, materialIds };
}

function parseSignatures(value: unknown[], knownKeys: Record<string, TufKey> | undefined): TufSignature[] {
  const signatures: TufSignature[] = [];
  const seen = new Set<string>();
  for (const rawSignature of value) {
    const signature = requireRecord(rawSignature, TUF_METADATA_ERROR_CODES.SIGNATURE_INVALID, 'TUF signature must be an object.');
    const keyid = signature['keyid'];
    const sig = signature['sig'];
    if (typeof keyid !== 'string' || !SHA256_HEX.test(keyid)) {
      throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.KEY_ID_INVALID, 'TUF signature key IDs must be canonical lowercase SHA-256 hex strings.');
    }
    if (typeof sig !== 'string' || !CANONICAL_HEX_SIGNATURE.test(sig)) {
      throw new RegistryCoreError(
        TUF_METADATA_ERROR_CODES.SIGNATURE_INVALID,
        'TUF signatures must be nonempty even-length lowercase hex of at most 3309 bytes.',
      );
    }
    if (seen.has(keyid)) {
      throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.SIGNATURE_DUPLICATE, `Duplicate TUF signature key ID: ${keyid}.`);
    }
    if (knownKeys && Object.prototype.hasOwnProperty.call(knownKeys, keyid)) {
      decodeTufSignatureForKey(knownKeys[keyid]!, sig);
    }
    seen.add(keyid);
    signatures.push(signature as unknown as TufSignature);
  }
  return signatures;
}

function parseTarget(value: unknown, expectedRepositoryId: string): TufTarget {
  const target = requireRecord(value, TUF_METADATA_ERROR_CODES.TARGET_INVALID, 'TUF target must be an object.');
  if (!Number.isSafeInteger(target['length']) || (target['length'] as number) < 0) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.TARGET_INVALID, 'TUF target length must be a nonnegative safe integer.');
  }
  const hashes = parseHashes(target['hashes'], TUF_METADATA_ERROR_CODES.HASH_INVALID, 'TUF target');
  const custom = requireRecord(target['custom'], TUF_METADATA_ERROR_CODES.TARGET_METADATA_INVALID, 'TUF target must contain a custom object.');
  const rawSignet = requireRecord(custom['signet'], TUF_METADATA_ERROR_CODES.TARGET_METADATA_INVALID, 'TUF target custom data must contain a Signet binding.');
  assertProfile(rawSignet['profile']);
  assertRepositoryMatch(rawSignet['repository_id'], expectedRepositoryId);

  const entityType = rawSignet['entity_type'];
  if (entityType !== 'SKILL_VERSION' && entityType !== 'AGENT_VERSION') {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.TARGET_METADATA_INVALID, 'Target Signet entity_type must be SKILL_VERSION or AGENT_VERSION.');
  }
  const publicationVersion = rawSignet['publication_version'];
  if (!isPositiveSafeInteger(publicationVersion)) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.TARGET_METADATA_INVALID, 'Target publication_version must be a positive safe integer.');
  }
  if (!isCanonicalSha256(rawSignet['publication_envelope_sha256'])) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.TARGET_METADATA_INVALID, 'Target publication_envelope_sha256 must be canonical lowercase SHA-256 hex.');
  }
  const publicationUrn = rawSignet['publication_urn'];
  const urnMatch = typeof publicationUrn === 'string' && publicationUrn.length <= 512
    ? PUBLICATION_URN_PATTERN.exec(publicationUrn)
    : null;
  if (!urnMatch) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.TARGET_METADATA_INVALID, 'Target publication_urn must be a bounded urn:sg:(skill|agent)-version:...@vN URN.');
  }
  if (
    Number(urnMatch[3]) !== publicationVersion ||
    (entityType === 'SKILL_VERSION' && urnMatch[1] !== 'skill') ||
    (entityType === 'AGENT_VERSION' && urnMatch[1] !== 'agent')
  ) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.TARGET_METADATA_INVALID, 'Target publication URN does not match entity_type and publication_version.');
  }

  if (!Array.isArray(rawSignet['artifact_sha256']) || rawSignet['artifact_sha256'].length > TUF_METADATA_LIMITS.max_target_artifact_digests) {
    throw new RegistryCoreError(
      TUF_METADATA_ERROR_CODES.TARGET_METADATA_INVALID,
      `Target artifact_sha256 must be an array of at most ${TUF_METADATA_LIMITS.max_target_artifact_digests} digests.`,
    );
  }
  const artifactDigests = new Set<string>();
  for (const digest of rawSignet['artifact_sha256']) {
    if (!isCanonicalSha256(digest) || artifactDigests.has(digest)) {
      throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.TARGET_METADATA_INVALID, 'Target artifact_sha256 entries must be distinct canonical SHA-256 digests.');
    }
    artifactDigests.add(digest);
  }

  const signet = rawSignet as unknown as TufSignetTarget;
  return { ...target, hashes, custom: { ...custom, signet } } as TufTarget;
}

function parseHashes(value: unknown, code: string, subject: string): { sha256: string; [key: string]: string } {
  const hashes = requireRecord(value, code, `${subject} must contain a hashes object.`);
  if (!isCanonicalSha256(hashes['sha256'])) {
    throw new RegistryCoreError(code, `${subject} hashes.sha256 must be canonical lowercase SHA-256 hex.`);
  }
  if (Object.keys(hashes).length > TUF_METADATA_LIMITS.max_target_hashes) {
    throw new RegistryCoreError(code, `At most ${TUF_METADATA_LIMITS.max_target_hashes} hashes are allowed.`);
  }
  for (const [algorithm, digest] of Object.entries(hashes)) {
    if (!/^[a-z][a-z0-9_-]{0,63}$/.test(algorithm) || typeof digest !== 'string' || !CANONICAL_HEX_DIGEST.test(digest)) {
      throw new RegistryCoreError(code, 'Hash algorithms must be bounded lowercase names with canonical lowercase hex digests.');
    }
  }
  return hashes as { sha256: string; [key: string]: string };
}

function assertTargetPath(path: string): void {
  assertTufTargetPath(path);
}

/** Validate one canonical Signet target path (bounded relative path, 1..16 safe segments). */
export function isValidTufTargetPath(path: unknown): path is string {
  if (
    typeof path !== 'string' ||
    path.length === 0 ||
    path.length > TUF_TARGET_PATH_MAX_LENGTH ||
    path.includes('\\') ||
    path.includes('\0')
  ) {
    return false;
  }
  const segments = path.split('/');
  if (segments.length < 1 || segments.length > TUF_TARGET_PATH_MAX_SEGMENTS) {
    return false;
  }
  for (const segment of segments) {
    if (
      !TUF_TARGET_PATH_SEGMENT_PATTERN.test(segment) ||
      segment.includes('..') ||
      segment.endsWith('.')
    ) {
      return false;
    }
    const stem = segment.split('.')[0]!.toUpperCase();
    if (WINDOWS_RESERVED_TARGET_NAMES.has(stem)) return false;
  }
  return true;
}

export function assertTufTargetPath(path: string): void {
  if (!isValidTufTargetPath(path)) {
    throw new RegistryCoreError(
      TUF_METADATA_ERROR_CODES.TARGET_PATH_INVALID,
      'Target paths must be 1-16 unambiguous relative segments of 1-200 ASCII letters, digits, dots, underscores, or dashes (total length at most 512, no "..", no trailing ".", no Windows reserved device stem).',
    );
  }
}

/** Real TUF consistent-snapshot target filename: hash-prefixed basename, retaining parent path segments. */
export function tufConsistentTargetFilename(sha256: string, targetPath: string): string {
  const slash = targetPath.lastIndexOf('/');
  if (slash === -1) return `${sha256}.${targetPath}`;
  return `${targetPath.slice(0, slash + 1)}${sha256}.${targetPath.slice(slash + 1)}`;
}

/**
 * Key type/scheme pairs verifiable by the external python-tuf 7.0.1 +
 * securesystemslib 1.6.0 updater when signed metadata uses standard
 * securesystemslib canonical JSON. ECDSA P-256 is intentionally excluded
 * (legacy Signet-profile only, no longer safe), as are Ed448 (unsupported by
 * securesystemslib) and Signet-native ML-DSA keytypes/schemes. TAP21
 * `ml-dsa` keys (`ml-dsa-44/1`, `ml-dsa-65/1`, `ml-dsa-87/1`) with SPKI PEM
 * material are supported. PEM-key repositories additionally require standard
 * canonicalization matching (`canonicalization_incompatible` reports JCS-only
 * signatures).
 */
const TUF_EXTERNAL_UPDATER_KEY_PAIRS = new Set([
  'ed25519/ed25519',
  'ecdsa/ecdsa-sha2-nistp384',
  'rsa/rsassa-pss-sha256',
  'ml-dsa/ml-dsa-44/1',
  'ml-dsa/ml-dsa-65/1',
  'ml-dsa/ml-dsa-87/1',
]);

/**
 * Assess whether a standard TUF 1.0 updater can parse/refresh this repository.
 * This is deliberately conservative: the standard top-level role set must be
 * exactly root/targets/snapshot/timestamp (extra `mirrors` roles are rejected
 * by python-tuf), all root/delegation keys must be standard key types, and the
 * Signet validity flags must all pass (including the deployment PQC policy).
 */
export function assessTufExternalUpdaterCompatibility(input: {
  repository_id: string;
  consistent_snapshot: boolean;
  root: TufRootSigned | null;
  keys: readonly TufKey[];
  root_valid: boolean;
  targets_valid: boolean;
  snapshot_valid: boolean;
  timestamp_valid: boolean;
  canonicalization_compatible: boolean;
}): TufExternalUpdaterCompatibility {
  const blockers: TufExternalUpdaterBlocker[] = [];
  if (!input.root_valid) blockers.push('root_invalid');
  if (input.root) {
    if (!input.root.roles.snapshot || !input.root.roles.timestamp) {
      blockers.push('missing_snapshot_timestamp_roles');
    }
    if (input.root.roles.mirrors) blockers.push('mirrors_role_present');
  }
  const unsupportedKeyAlgorithm = input.keys.some(
    (key) => !TUF_EXTERNAL_UPDATER_KEY_PAIRS.has(`${key.keytype}/${key.scheme}`),
  );
  if (unsupportedKeyAlgorithm) {
    blockers.push('unsupported_key_algorithm');
  }
  if (!unsupportedKeyAlgorithm && !input.canonicalization_compatible) {
    blockers.push('canonicalization_incompatible');
  }
  if (input.root_valid) {
    if (!input.targets_valid) blockers.push('targets_invalid');
    if (input.root?.roles.snapshot && input.root.roles.timestamp) {
      if (!input.snapshot_valid) blockers.push('snapshot_invalid');
      if (!input.timestamp_valid) blockers.push('timestamp_invalid');
    }
  }
  const repositoryId = input.repository_id;
  return {
    compatible: blockers.length === 0,
    blockers,
    metadata_base_path: `/v1/tuf/repositories/${repositoryId}/repository/metadata/`,
    target_base_path: `/v1/tuf/repositories/${repositoryId}/repository/targets/`,
    target_filename_style: input.consistent_snapshot
      ? 'hash_prefixed_basename'
      : 'logical_path',
  };
}

export function isValidTufDelegatedRoleName(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    TUF_DELEGATED_ROLE_NAME_PATTERN.test(value) &&
    !(TUF_ROLES as readonly string[]).includes(value)
  );
}

function parseDelegatedRoleName(value: unknown, code: string): string {
  if (typeof value !== 'string' || !TUF_DELEGATED_ROLE_NAME_PATTERN.test(value)) {
    throw new RegistryCoreError(
      code,
      'TUF delegated role names must be 1-64 lowercase letters, digits, underscores, or dashes and start with a letter.',
    );
  }
  if ((TUF_ROLES as readonly string[]).includes(value)) {
    throw new RegistryCoreError(
      TUF_METADATA_ERROR_CODES.DELEGATION_ROLE_RESERVED,
      `TUF delegated role name ${JSON.stringify(value)} is reserved for a top-level role.`,
    );
  }
  return value;
}

export function isValidTufDelegationPathPattern(pattern: unknown): pattern is string {
  if (
    typeof pattern !== 'string' ||
    pattern.length === 0 ||
    pattern.length > TUF_TARGET_PATH_MAX_LENGTH ||
    pattern.includes('\\') ||
    pattern.includes('\0') ||
    pattern.startsWith('/') ||
    pattern.endsWith('/')
  ) {
    return false;
  }
  const segments = pattern.split('/');
  if (segments.length < 1 || segments.length > TUF_TARGET_PATH_MAX_SEGMENTS) return false;
  for (const segment of segments) {
    if (segment === '**') continue;
    if (
      !TUF_DELEGATION_PATH_SEGMENT_PATTERN.test(segment) ||
      segment.includes('..') ||
      segment.startsWith('.') ||
      segment.endsWith('.') ||
      segment.includes('**')
    ) {
      return false;
    }
  }
  return true;
}

function assertDelegationPathPattern(pattern: unknown, roleName: string): void {
  if (!isValidTufDelegationPathPattern(pattern)) {
    throw new RegistryCoreError(
      TUF_METADATA_ERROR_CODES.DELEGATION_PATH_INVALID,
      `TUF delegation role ${roleName} paths must be 1-16 bounded relative path segments (total length at most 512) using ASCII letters, digits, dots, underscores, dashes, * and ?; ** is allowed only as a whole segment and matches zero or more whole segments.`,
    );
  }
}

function tufSegmentPatternMatches(pattern: string, value: string): boolean {
  let patternIndex = 0;
  let valueIndex = 0;
  let starIndex = -1;
  let starValueIndex = 0;
  while (valueIndex < value.length) {
    if (
      patternIndex < pattern.length &&
      (pattern[patternIndex] === '?' || pattern[patternIndex] === value[valueIndex])
    ) {
      patternIndex += 1;
      valueIndex += 1;
    } else if (patternIndex < pattern.length && pattern[patternIndex] === '*') {
      starIndex = patternIndex;
      patternIndex += 1;
      starValueIndex = valueIndex;
    } else if (starIndex !== -1) {
      patternIndex = starIndex + 1;
      valueIndex = starValueIndex + 1;
      starValueIndex += 1;
    } else {
      return false;
    }
  }
  while (patternIndex < pattern.length && pattern[patternIndex] === '*') patternIndex += 1;
  return patternIndex === pattern.length;
}

/**
 * Match one bounded delegation path pattern segment-aware: `*`/`?` stay within
 * one segment, and a whole `**` segment matches zero or more whole segments.
 */
export function tufDelegationPathMatches(pattern: string, targetPath: string): boolean {
  const patternSegments = pattern.split('/');
  const targetSegments = targetPath.split('/');
  const matches: boolean[][] = Array.from({ length: patternSegments.length + 1 }, () =>
    Array.from({ length: targetSegments.length + 1 }, () => false),
  );
  matches[patternSegments.length]![targetSegments.length] = true;
  for (let patternIndex = patternSegments.length - 1; patternIndex >= 0; patternIndex -= 1) {
    for (let targetIndex = targetSegments.length; targetIndex >= 0; targetIndex -= 1) {
      const patternSegment = patternSegments[patternIndex]!;
      if (patternSegment === '**') {
        matches[patternIndex]![targetIndex] =
          matches[patternIndex + 1]![targetIndex] === true ||
          (targetIndex < targetSegments.length &&
            matches[patternIndex]![targetIndex + 1] === true);
      } else if (targetIndex < targetSegments.length) {
        matches[patternIndex]![targetIndex] =
          tufSegmentPatternMatches(patternSegment, targetSegments[targetIndex]!) &&
          matches[patternIndex + 1]![targetIndex + 1] === true;
      }
    }
  }
  return matches[0]![0] === true;
}

export function tufDelegationMatchesPath(role: TufDelegationRole, targetPath: string): boolean {
  if (role.paths !== undefined) {
    return role.paths.some((pattern) => tufDelegationPathMatches(pattern, targetPath));
  }
  if (role.path_hash_prefixes !== undefined) {
    const digest = createHash('sha256').update(targetPath, 'utf8').digest('hex');
    return role.path_hash_prefixes.some((prefix) => digest.startsWith(prefix));
  }
  return false;
}

function assertProfile(value: unknown): void {
  if (value !== TUF_PROFILE) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.PROFILE_INVALID, `Signet TUF metadata must use profile ${TUF_PROFILE}.`);
  }
}

function assertRepositoryId(value: unknown): asserts value is string {
  if (typeof value !== 'string' || !REPOSITORY_ID_PATTERN.test(value)) {
    throw new RegistryCoreError(
      TUF_METADATA_ERROR_CODES.REPOSITORY_INVALID,
      'TUF repository ID must be 3-63 lowercase letters, digits, or dashes and start with a letter.',
    );
  }
}

function assertRepositoryMatch(value: unknown, expectedRepositoryId: string): void {
  assertRepositoryId(value);
  if (value !== expectedRepositoryId) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.REPOSITORY_MISMATCH, 'TUF metadata belongs to a different Signet repository.');
  }
}

function isCanonicalSha256(value: unknown): value is string {
  return typeof value === 'string' && SHA256_HEX.test(value);
}

function isPositiveSafeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function requireRecord(value: unknown, code: string, message: string): Record<string, unknown> {
  if (!isRecord(value)) throw new RegistryCoreError(code, message);
  return value;
}

function defineOwn<T>(record: Record<string, T>, key: string, value: T): void {
  Object.defineProperty(record, key, {
    value,
    enumerable: true,
    configurable: true,
    writable: true,
  });
}

function assertValidUnicode(value: string): void {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.DOCUMENT_ENCODING_INVALID, 'TUF JSON contains an unpaired Unicode surrogate.');
      }
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.DOCUMENT_ENCODING_INVALID, 'TUF JSON contains an unpaired Unicode surrogate.');
    }
  }
}

function invalidExpiry(message = 'TUF expiry must be a valid UTC timestamp in YYYY-MM-DDTHH:MM:SSZ format.'): RegistryCoreError {
  return new RegistryCoreError(TUF_METADATA_ERROR_CODES.EXPIRES_INVALID, message);
}

function assertRole(role: unknown): asserts role is TufRole {
  if (!(TUF_ROLES as readonly unknown[]).includes(role)) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.ROLE_INVALID, 'TUF role must be root, targets, snapshot, timestamp, or mirrors.');
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function decodeDocument(document: string): string {
  if (typeof document !== 'string' || document.length === 0) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.DOCUMENT_INVALID, 'TUF metadata document must be a nonempty JSON string.');
  }
  const decoded = decodeTufMetadataBytes(Buffer.from(document, 'utf8'));
  // A JS string can contain unpaired surrogates, which Buffer would silently
  // replace with U+FFFD. The round trip rejects that lossy encoding.
  if (decoded !== document) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.DOCUMENT_ENCODING_INVALID, 'TUF metadata contains lossy UTF-8 text encoding.');
  }
  return decoded;
}

/** Fatal UTF-8 decode that preserves a BOM so the strict JSON parser can reject it. */
export function decodeTufMetadataBytes(document: Uint8Array): string {
  if (!(document instanceof Uint8Array) || document.byteLength === 0) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.DOCUMENT_INVALID, 'TUF metadata bytes must be nonempty.');
  }
  if (document.byteLength > TUF_METADATA_LIMITS.max_document_bytes) {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.DOCUMENT_TOO_LARGE, `TUF metadata must not exceed ${TUF_METADATA_LIMITS.max_document_bytes} UTF-8 bytes.`);
  }
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(document);
  } catch {
    throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.DOCUMENT_ENCODING_INVALID, 'TUF metadata is not valid UTF-8.');
  }
}

class StrictJsonParser {
  private offset = 0;
  private nodes = 0;
  private arrayItems = 0;
  private objectFields = 0;
  private standardNumbersCompatible = true;

  constructor(private readonly text: string) {}

  standardCanonicalNumbersCompatible(): boolean {
    return this.standardNumbersCompatible;
  }

  parse(): unknown {
    this.skipWhitespace();
    const value = this.parseValue(0);
    this.skipWhitespace();
    if (this.offset !== this.text.length) this.failJson();
    return value;
  }

  private parseValue(depth: number): unknown {
    this.nodes += 1;
    if (this.nodes > TUF_METADATA_LIMITS.max_nodes) {
      throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.DOCUMENT_LIMIT_EXCEEDED, 'TUF metadata exceeds the JSON value count limit.');
    }
    if (depth > TUF_METADATA_LIMITS.max_depth) {
      throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.DOCUMENT_DEPTH_EXCEEDED, 'TUF metadata exceeds the JSON nesting depth limit.');
    }
    this.skipWhitespace();
    const character = this.text[this.offset];
    if (character === '{') return this.parseObject(depth);
    if (character === '[') return this.parseArray(depth);
    if (character === '"') return this.parseString();
    if (character === 't' && this.text.startsWith('true', this.offset)) {
      this.offset += 4;
      return true;
    }
    if (character === 'f' && this.text.startsWith('false', this.offset)) {
      this.offset += 5;
      return false;
    }
    if (character === 'n' && this.text.startsWith('null', this.offset)) {
      this.offset += 4;
      return null;
    }
    if (character === '-' || (character !== undefined && character >= '0' && character <= '9')) {
      return this.parseNumber();
    }
    this.failJson();
  }

  private parseObject(depth: number): Record<string, unknown> {
    this.offset += 1;
    this.skipWhitespace();
    const result: Record<string, unknown> = {};
    if (this.text[this.offset] === '}') {
      this.offset += 1;
      return result;
    }
    while (true) {
      if (this.text[this.offset] !== '"') this.failJson();
      const key = this.parseString();
      this.objectFields += 1;
      if (this.objectFields > TUF_METADATA_LIMITS.max_object_fields) {
        throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.DOCUMENT_LIMIT_EXCEEDED, 'TUF metadata exceeds the JSON object field count limit.');
      }
      if (Object.prototype.hasOwnProperty.call(result, key)) {
        throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.DOCUMENT_DUPLICATE_KEY, `Duplicate JSON key: ${JSON.stringify(key)}.`);
      }
      this.skipWhitespace();
      if (this.text[this.offset] !== ':') this.failJson();
      this.offset += 1;
      const value = this.parseValue(depth + 1);
      defineOwn(result, key, value);
      this.skipWhitespace();
      const next = this.text[this.offset];
      if (next === '}') {
        this.offset += 1;
        return result;
      }
      if (next !== ',') this.failJson();
      this.offset += 1;
      this.skipWhitespace();
    }
  }

  private parseArray(depth: number): unknown[] {
    this.offset += 1;
    this.skipWhitespace();
    const result: unknown[] = [];
    let count = 0;
    if (this.text[this.offset] === ']') {
      this.offset += 1;
      return result;
    }
    while (true) {
      count += 1;
      this.arrayItems += 1;
      if (count > TUF_METADATA_LIMITS.max_array_items || this.arrayItems > TUF_METADATA_LIMITS.max_array_items) {
        throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.DOCUMENT_LIMIT_EXCEEDED, 'TUF metadata exceeds the JSON array item limit.');
      }
      result.push(this.parseValue(depth + 1));
      this.skipWhitespace();
      const next = this.text[this.offset];
      if (next === ']') {
        this.offset += 1;
        return result;
      }
      if (next !== ',') this.failJson();
      this.offset += 1;
      this.skipWhitespace();
    }
  }

  private parseString(): string {
    const start = this.offset;
    this.offset += 1;
    while (this.offset < this.text.length) {
      const code = this.text.charCodeAt(this.offset);
      if (code === 0x22) {
        this.offset += 1;
        const decoded = JSON.parse(this.text.slice(start, this.offset)) as string;
        if (decoded.length > TUF_METADATA_LIMITS.max_json_string_characters) {
          throw new RegistryCoreError(TUF_METADATA_ERROR_CODES.DOCUMENT_LIMIT_EXCEEDED, 'TUF metadata contains an excessively long JSON string.');
        }
        assertValidUnicode(decoded);
        return decoded;
      }
      if (code < 0x20) this.failJson();
      if (code === 0x5c) {
        this.offset += 1;
        const escape = this.text[this.offset];
        if (escape === 'u') {
          if (!/^[0-9a-fA-F]{4}$/.test(this.text.slice(this.offset + 1, this.offset + 5))) this.failJson();
          this.offset += 5;
        } else if (escape !== undefined && '"\\/bfnrt'.includes(escape)) {
          this.offset += 1;
        } else {
          this.failJson();
        }
        continue;
      }
      this.offset += 1;
    }
    this.failJson();
  }

  private parseNumber(): number {
    const start = this.offset;
    const match = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(this.text.slice(start));
    if (!match) this.failJson();
    this.offset += match[0].length;
    const token = match[0];
    const value = Number(token);
    if (!Number.isFinite(value)) this.failJson();
    if (!/^-?(?:0|[1-9][0-9]*)$/.test(token) || !Number.isSafeInteger(value)) {
      this.standardNumbersCompatible = false;
    }
    return value;
  }

  private skipWhitespace(): void {
    while (this.offset < this.text.length) {
      const code = this.text.charCodeAt(this.offset);
      if (code !== 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) return;
      this.offset += 1;
    }
  }

  private failJson(): never {
    throw new RegistryCoreError(
      TUF_METADATA_ERROR_CODES.DOCUMENT_JSON_INVALID,
      `TUF metadata is not valid JSON near character ${this.offset}.`,
    );
  }
}

