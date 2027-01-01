import {
  constants as cryptoConstants,
  createHash,
  createPublicKey,
  verify as verifySignature,
  type KeyObject,
} from 'node:crypto';
import { readFile } from 'node:fs/promises';

import { sha256Hex } from './clients/verify.js';

const TUF_PROFILE = 'signet-root-targets-v1' as const;
const TUF_SPEC_VERSION = '1.0.37' as const;
const TUF_METADATA_LIMITS = {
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

const SHA256_HEX = /^[0-9a-f]{64}$/;
const CANONICAL_HEX_SIGNATURE = /^(?:[0-9a-f]{2}){1,4627}$/;
const CANONICAL_HEX_DIGEST = /^(?:[0-9a-f]{2}){32,128}$/;
const REPOSITORY_ID_PATTERN = /^[a-z][a-z0-9-]{2,62}$/;
const TUF_TARGET_PATH_MAX_SEGMENTS = 16;
const TUF_TARGET_PATH_MAX_LENGTH = 512;
const TUF_TARGET_PATH_SEGMENT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;
const TUF_DELEGATED_ROLE_NAME_PATTERN = /^[a-z][a-z0-9_-]{0,63}$/;
const TUF_DELEGATION_PATH_SEGMENT_PATTERN = /^[A-Za-z0-9*?][A-Za-z0-9._*?-]{0,199}$/;
const TUF_MIRROR_SELECTION_MAX_PATH_LENGTH = 600;
const TUF_MIRROR_CONTENT_PATTERN_MAX_LENGTH = 600;
const TUF_MIRROR_CONTENT_PATTERN_MAX_SEGMENTS = 16;
const TUF_DELEGATION_PATH_HASH_PREFIX = /^[0-9a-f]{1,64}$/;
const TUF_TOP_LEVEL_ROLES = ['root', 'targets', 'snapshot', 'timestamp', 'mirrors'] as const;
const PUBLICATION_URN_PATTERN = /^urn:sg:(skill|agent)-version:(.+)@v([1-9][0-9]*)$/;
const EXPIRY_PATTERN = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;
const CANONICAL_HEX = /^[0-9a-f]+$/;
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ED448_SPKI_PREFIX = Buffer.from('3043300506032b6571033a00', 'hex');
const ED448_PUBLIC_BYTES = 57;
const ED448_PUBLIC_HEX_LENGTH = ED448_PUBLIC_BYTES * 2;
const ED448_SIGNATURE_BYTES = 114;
const P256_CURVE_NAME = 'prime256v1';
const P384_CURVE_NAME = 'secp384r1';
const P256_SIGNATURE_MAX_BYTES = 72;
const P384_SIGNATURE_MAX_BYTES = 104;
const MLDSA44_SIGNATURE_BYTES = 2420;
const MLDSA65_SIGNATURE_BYTES = 3309;
const MLDSA87_SIGNATURE_BYTES = 4627;
const MAX_SIGNATURE_BYTES = MLDSA87_SIGNATURE_BYTES;
const MIN_RSA_MODULUS_BITS = 2048;
const MAX_RSA_MODULUS_BITS = 8192;
const P256_SIGNATURE_MAX_INTEGER_BYTES = 33;
const P384_SIGNATURE_MAX_INTEGER_BYTES = 49;
const WINDOWS_RESERVED_TARGET_NAMES = new Set([
  'CON',
  'PRN',
  'AUX',
  'NUL',
  ...Array.from({ length: 10 }, (_, index) => `COM${index + 1}`),
  ...Array.from({ length: 10 }, (_, index) => `LPT${index + 1}`),
]);

export type TufRole = 'root' | 'targets' | 'snapshot' | 'timestamp' | 'mirrors';

export type TufSignatureVerdict = {
  keyid: string;
  status: 'valid' | 'invalid' | 'unknown';
  reason?: string;
};

export type TufThresholdVerdict = {
  role: TufRole;
  threshold: number;
  valid_key_ids: string[];
  signatures: TufSignatureVerdict[];
  verified: boolean;
};

export type TufRootChecks = {
  sha256_matches: boolean | null;
  root_threshold_verified: boolean;
  old_root_threshold_verified: boolean | null;
  version_progression_verified: boolean | null;
  expiry_progression_verified: boolean | null;
  consistent_snapshot_preserved: boolean | null;
  not_expired: boolean;
};

export type TufTargetsChecks = {
  root_sha256_matches: boolean;
  root_threshold_verified: boolean;
  root_not_expired: boolean;
  targets_threshold_verified: boolean;
  root_binding_verified: boolean;
  targets_expiry_within_root: boolean;
  not_expired: boolean;
  version_progression_verified: boolean | null;
  snapshot_threshold_verified: boolean | null;
  snapshot_root_binding_verified: boolean | null;
  snapshot_targets_binding_verified: boolean | null;
  snapshot_not_expired: boolean | null;
  snapshot_expiry_within_root: boolean | null;
  snapshot_version_progression_verified: boolean | null;
  timestamp_threshold_verified: boolean | null;
  timestamp_root_binding_verified: boolean | null;
  timestamp_snapshot_binding_verified: boolean | null;
  timestamp_not_expired: boolean | null;
  timestamp_expiry_within_root: boolean | null;
  timestamp_expiry_within_snapshot: boolean | null;
  timestamp_version_progression_verified: boolean | null;
  delegated_roles_verified: boolean | null;
  delegated_version_progression_verified: boolean | null;
};

export type TufDelegatedRoleSummary = {
  role_name: string;
  document_sha256: string;
  version: number;
  expires: string;
  threshold: number;
  valid_signature_count: number;
  signature_checks: TufSignatureVerdict[];
  targets_count: number;
};

export type TufRootVerification = {
  valid: boolean;
  role: 'root';
  reason: string;
  consistent_snapshot: boolean;
  message?: string;
  repository_id?: string;
  version?: number;
  document_sha256: string;
  signed_sha256?: string;
  expires?: string;
  threshold?: number;
  valid_signature_count?: number;
  signature_checks?: TufSignatureVerdict[];
  checks: TufRootChecks;
};

export type TufMirrorsChecks = {
  root_sha256_matches: boolean;
  root_threshold_verified: boolean;
  root_not_expired: boolean;
  mirrors_role_configured: boolean;
  mirrors_threshold_verified: boolean;
  root_binding_verified: boolean;
  mirrors_expiry_within_root: boolean;
  not_expired: boolean;
  version_progression_verified: boolean | null;
};

export type TufMirrorsVerification = {
  valid: boolean;
  role: 'mirrors';
  reason: string;
  message?: string;
  repository_id?: string;
  version?: number;
  root_version?: number;
  root_sha256: string;
  document_sha256: string;
  signed_sha256?: string;
  expires?: string;
  threshold?: number;
  valid_signature_count?: number;
  signature_checks?: TufSignatureVerdict[];
  mirror_count?: number;
  checks: TufMirrorsChecks;
};

export type TufTargetsVerification = {
  valid: boolean;
  role: 'targets';
  reason: string;
  message?: string;
  repository_id?: string;
  version?: number;
  root_version?: number;
  root_sha256: string;
  document_sha256: string;
  signed_sha256?: string;
  expires?: string;
  threshold?: number;
  valid_signature_count?: number;
  signature_checks?: TufSignatureVerdict[];
  snapshot_document_sha256?: string;
  snapshot_version?: number;
  snapshot_signed_sha256?: string;
  snapshot_expires?: string;
  snapshot_threshold?: number;
  snapshot_valid_signature_count?: number;
  snapshot_signature_checks?: TufSignatureVerdict[];
  timestamp_document_sha256?: string;
  timestamp_version?: number;
  timestamp_signed_sha256?: string;
  timestamp_expires?: string;
  timestamp_threshold?: number;
  timestamp_valid_signature_count?: number;
  timestamp_signature_checks?: TufSignatureVerdict[];
  delegated_roles?: TufDelegatedRoleSummary[];
  checks: TufTargetsChecks;
};

export type TufMirrorTargetKind = 'metadata' | 'target';

export type TufMirrorCandidate = {
  mirror_index: number;
  urlbase: string;
  path_prefix: string;
  url: string;
  matched_pattern: string;
  custom?: Record<string, unknown>;
};

export type TufMirrorSelectionResult = TufMirrorsVerification & {
  kind: TufMirrorTargetKind;
  path: string;
  candidates: TufMirrorCandidate[];
};

export class TufVerificationError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'TufVerificationError';
  }
}

export type TufKey = {
  keytype:
    | 'ed25519'
    | 'ed448'
    | 'ecdsa'
    | 'rsa'
    | 'ml-dsa-44'
    | 'ml-dsa-65'
    | 'ml-dsa-87'
    | 'ml-dsa';
  scheme:
    | 'ed25519'
    | 'ed448'
    | 'ecdsa-sha2-nistp256'
    | 'ecdsa-sha2-nistp384'
    | 'rsassa-pss-sha256'
    | 'ml-dsa-44'
    | 'ml-dsa-65'
    | 'ml-dsa-87'
    | 'ml-dsa-44/1'
    | 'ml-dsa-65/1'
    | 'ml-dsa-87/1';
  keyval: { public: string; [key: string]: unknown };
  [key: string]: unknown;
};

type TufRoleDefinition = {
  keyids: string[];
  threshold: number;
  [key: string]: unknown;
};

type TufSignature = {
  keyid: string;
  sig: string;
  [key: string]: unknown;
};

type TufRootSigned = {
  _type: 'root';
  spec_version: typeof TUF_SPEC_VERSION;
  consistent_snapshot?: boolean;
  version: number;
  expires: string;
  keys: Record<string, TufKey>;
  roles: {
    root: TufRoleDefinition;
    targets: TufRoleDefinition;
    snapshot?: TufRoleDefinition;
    timestamp?: TufRoleDefinition;
    mirrors?: TufRoleDefinition;
    [key: string]: unknown;
  };
  signet: {
    profile: typeof TUF_PROFILE;
    repository_id: string;
    mirrors_role?: TufRoleDefinition;
    [key: string]: unknown;
  };
  [key: string]: unknown;
};

type TufSignetTarget = {
  profile: typeof TUF_PROFILE;
  repository_id: string;
  publication_urn: string;
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  publication_version: number;
  publication_envelope_sha256: string;
  artifact_sha256: string[];
  [key: string]: unknown;
};

type TufTarget = {
  length: number;
  hashes: { sha256: string; [key: string]: string };
  custom: { signet: TufSignetTarget; [key: string]: unknown };
  [key: string]: unknown;
};

type TufDelegationRole = {
  name: string;
  keyids: string[];
  threshold: number;
  terminating: boolean;
  paths?: string[];
  path_hash_prefixes?: string[];
  [key: string]: unknown;
};

type TufDelegations = {
  keys: Record<string, TufKey>;
  roles: TufDelegationRole[];
  [key: string]: unknown;
};

type TufTargetsSigned = {
  _type: 'targets';
  spec_version: typeof TUF_SPEC_VERSION;
  version: number;
  expires: string;
  targets: Record<string, TufTarget>;
  delegations?: TufDelegations;
  signet: {
    profile: typeof TUF_PROFILE;
    repository_id: string;
    root_version: number;
    root_sha256: string;
    role_name?: string;
    [key: string]: unknown;
  };
  [key: string]: unknown;
};

type TufMetaFileEntry = {
  version: number;
  length: number;
  hashes: { sha256: string; [key: string]: string };
  [key: string]: unknown;
};

type TufRootBoundSignet = {
  profile: typeof TUF_PROFILE;
  repository_id: string;
  root_version: number;
  root_sha256: string;
  [key: string]: unknown;
};

type TufSnapshotSigned = {
  _type: 'snapshot';
  spec_version: typeof TUF_SPEC_VERSION;
  version: number;
  expires: string;
  meta: { 'targets.json': TufMetaFileEntry; [key: string]: TufMetaFileEntry };
  signet: TufRootBoundSignet;
  [key: string]: unknown;
};

type TufTimestampSigned = {
  _type: 'timestamp';
  spec_version: typeof TUF_SPEC_VERSION;
  version: number;
  expires: string;
  meta: { 'snapshot.json': TufMetaFileEntry; [key: string]: unknown };
  signet: TufRootBoundSignet;
  [key: string]: unknown;
};

type TufEnvelope<S> = {
  signed: S;
  signatures: TufSignature[];
  [key: string]: unknown;
};

type ParsedRoot = {
  role: 'root';
  envelope: TufEnvelope<TufRootSigned>;
  signed: TufRootSigned;
};

type ParsedTargets = {
  role: 'targets';
  envelope: TufEnvelope<TufTargetsSigned>;
  signed: TufTargetsSigned;
};

type ParsedSnapshot = {
  role: 'snapshot';
  envelope: TufEnvelope<TufSnapshotSigned>;
  signed: TufSnapshotSigned;
};

type ParsedTimestamp = {
  role: 'timestamp';
  envelope: TufEnvelope<TufTimestampSigned>;
  signed: TufTimestampSigned;
};

type TufMirrorEntry = {
  urlbase: string;
  metapath: string;
  targetspath: string;
  metacontent: string[];
  targetscontent: string[];
  custom?: Record<string, unknown>;
  [key: string]: unknown;
};

type TufMirrorsSigned = {
  _type: 'mirrors';
  spec_version: typeof TUF_SPEC_VERSION;
  version: number;
  expires: string;
  mirrors: TufMirrorEntry[];
  signet: TufRootBoundSignet;
  [key: string]: unknown;
};

type ParsedMirrors = {
  role: 'mirrors';
  envelope: TufEnvelope<TufMirrorsSigned>;
  signed: TufMirrorsSigned;
};

type ParsedTufMetadata =
  | ParsedRoot
  | ParsedTargets
  | ParsedSnapshot
  | ParsedTimestamp
  | ParsedMirrors;

type TufParsedKeyAlgorithm =
  | 'ed25519'
  | 'ed448'
  | 'ecdsa'
  | 'rsa'
  | 'ml-dsa-44'
  | 'ml-dsa-65'
  | 'ml-dsa-87';

type TufSignaturePayloadMode = 'raw' | 'tap21';

type TufParsedKeyMaterial = {
  keyid: string;
  standard_keyid: string;
  material_id: string;
  public_key: KeyObject;
  algorithm: TufParsedKeyAlgorithm;
  payload_mode: TufSignaturePayloadMode;
};

const MLDSA_KEY_TYPES = ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'] as const;
const MLDSA_SIGNATURE_BY_KEYTYPE: Record<(typeof MLDSA_KEY_TYPES)[number], number> = {
  'ml-dsa-44': MLDSA44_SIGNATURE_BYTES,
  'ml-dsa-65': MLDSA65_SIGNATURE_BYTES,
  'ml-dsa-87': MLDSA87_SIGNATURE_BYTES,
};
const TAP21_MLDSA_SCHEMES: Record<string, (typeof MLDSA_KEY_TYPES)[number]> = {
  'ml-dsa-44/1': 'ml-dsa-44',
  'ml-dsa-65/1': 'ml-dsa-65',
  'ml-dsa-87/1': 'ml-dsa-87',
};

function lookupTap21MlDsaScheme(scheme: unknown): (typeof MLDSA_KEY_TYPES)[number] | undefined {
  return typeof scheme === 'string' &&
    Object.prototype.hasOwnProperty.call(TAP21_MLDSA_SCHEMES, scheme)
    ? TAP21_MLDSA_SCHEMES[scheme]
    : undefined;
}

function tap21MlDsaPayload(signedBytes: Buffer): Buffer {
  return Buffer.concat([
    Buffer.from('tuf', 'ascii'),
    Buffer.from([1]),
    createHash('sha512').update(signedBytes).digest(),
  ]);
}

function fail(code: string, message: string): never {
  throw new TufVerificationError(code, message);
}

function isTufPqcAlgorithm(algorithm: TufParsedKeyAlgorithm): boolean {
  return algorithm === 'ml-dsa-44' || algorithm === 'ml-dsa-65' || algorithm === 'ml-dsa-87';
}

function parseCanonicalSpkiPem(publicValue: unknown, label: string): { pem: string; der: Buffer } {
  if (typeof publicValue !== 'string') {
    fail('TUF_KEY_PUBLIC_INVALID', `${label} public keys must be SPKI PEM strings.`);
  }
  const pem = publicValue.replace(/\r\n/g, '\n');
  if (!/^-----BEGIN PUBLIC KEY-----\n(?:[A-Za-z0-9+/=]{1,64}\n)+-----END PUBLIC KEY-----\n?$/.test(pem)) {
    fail(
      'TUF_KEY_PUBLIC_INVALID',
      `${label} public keys must contain exactly one SPKI PUBLIC KEY PEM block.`,
    );
  }
  const derBase64 = pem
    .replace('-----BEGIN PUBLIC KEY-----\n', '')
    .replace(/\n?-----END PUBLIC KEY-----\n?$/, '')
    .replace(/\n/g, '');
  const der = Buffer.from(derBase64, 'base64');
  if (der.toString('base64') !== derBase64) {
    fail('TUF_KEY_PUBLIC_INVALID', `${label} public key PEM does not contain canonical base64.`);
  }
  return { pem, der };
}

/** Canonical JSON (RFC 8785 JCS) over the signed member, matching the registry core. */
export function canonicalJsonString(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) fail('TUF_SIGNED_INVALID', 'JCS cannot serialize non-finite numbers.');
    return JSON.stringify(value);
  }
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonString(item)).join(',')}]`;
  }
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const entries = Object.keys(record)
      .filter((key) => record[key] !== undefined)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJsonString(record[key])}`);
    return `{${entries.join(',')}}`;
  }
  fail('TUF_SIGNED_INVALID', `JCS cannot serialize values of type ${typeof value}.`);
}

function computeTufKeyId(key: TufKey): string {
  return createHash('sha256').update(canonicalJsonString(key), 'utf8').digest('hex');
}

function compareUnicodeCodePoints(left: string, right: string): number {
  const leftPoints = Array.from(left);
  const rightPoints = Array.from(right);
  const length = Math.min(leftPoints.length, rightPoints.length);
  for (let index = 0; index < length; index += 1) {
    const leftCode = leftPoints[index]!.codePointAt(0)!;
    const rightCode = rightPoints[index]!.codePointAt(0)!;
    if (leftCode !== rightCode) return leftCode - rightCode;
  }
  return leftPoints.length - rightPoints.length;
}

/** securesystemslib canonical JSON (`encode_canonical`) used by python-tuf. */
export function standardCanonicalJsonString(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      fail('TUF_SIGNED_INVALID', 'Standard canonical JSON only supports safe integer numbers.');
    }
    return String(value);
  }
  if (typeof value === 'string') {
    for (let index = 0; index < value.length; index += 1) {
      const code = value.charCodeAt(index);
      if (code >= 0xd800 && code <= 0xdbff) {
        const next = value.charCodeAt(index + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          index += 1;
          continue;
        }
        fail(
          'TUF_SIGNED_INVALID',
          'Standard canonical JSON cannot serialize unpaired surrogate code units.',
        );
      }
      if (code >= 0xdc00 && code <= 0xdfff) {
        fail(
          'TUF_SIGNED_INVALID',
          'Standard canonical JSON cannot serialize unpaired surrogate code units.',
        );
      }
    }
    return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => standardCanonicalJsonString(item)).join(',')}]`;
  }
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const entries = Object.keys(record)
      .filter((key) => record[key] !== undefined)
      .sort(compareUnicodeCodePoints)
      .map((key) => `${standardCanonicalJsonString(key)}:${standardCanonicalJsonString(record[key])}`);
    return `{${entries.join(',')}}`;
  }
  fail('TUF_SIGNED_INVALID', `Standard canonical JSON cannot serialize values of type ${typeof value}.`);
}

const standardCanonicalNumbersIncompatible = new WeakSet<object>();

export function computeStandardTufKeyId(key: TufKey): string {
  return createHash('sha256')
    .update(
      standardCanonicalJsonString({
        keytype: key.keytype,
        scheme: key.scheme,
        keyval: key.keyval,
      }),
      'utf8',
    )
    .digest('hex');
}

function parseTufKeyMaterial(key: unknown): TufParsedKeyMaterial {
  if (!isRecord(key) || !isRecord(key['keyval'])) {
    fail('TUF_KEY_INVALID', 'TUF key must contain a keyval object.');
  }
  const keytype = key['keytype'];
  const scheme = key['scheme'];
  const publicValue = key['keyval']['public'];
  let publicKey: KeyObject;
  let algorithm: TufParsedKeyMaterial['algorithm'];
  let payloadMode: TufSignaturePayloadMode = 'raw';

  if (keytype === 'ed25519') {
    if (scheme !== 'ed25519') {
      fail('TUF_KEY_ALGORITHM_INVALID', 'An Ed25519 TUF key must use the ed25519 scheme.');
    }
    if (typeof publicValue !== 'string' || !SHA256_HEX.test(publicValue) || publicValue.length !== 64) {
      fail('TUF_KEY_PUBLIC_INVALID', 'Ed25519 public keys must be 32 bytes encoded as lowercase hex.');
    }
    try {
      publicKey = createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicValue, 'hex')]),
        format: 'der',
        type: 'spki',
      });
      if (publicKey.asymmetricKeyType !== 'ed25519') {
        throw new Error('not an Ed25519 key');
      }
    } catch {
      fail('TUF_KEY_PUBLIC_INVALID', 'Ed25519 public key material is invalid.');
    }
    algorithm = 'ed25519';
  } else if (keytype === 'ed448') {
    if (scheme !== 'ed448') {
      fail('TUF_KEY_ALGORITHM_INVALID', 'An Ed448 TUF key must use the ed448 scheme.');
    }
    if (typeof publicValue !== 'string' || !CANONICAL_HEX.test(publicValue) || publicValue.length !== ED448_PUBLIC_HEX_LENGTH) {
      fail('TUF_KEY_PUBLIC_INVALID', 'Ed448 public keys must be 57 bytes encoded as lowercase hex.');
    }
    try {
      publicKey = createPublicKey({
        key: Buffer.concat([ED448_SPKI_PREFIX, Buffer.from(publicValue, 'hex')]),
        format: 'der',
        type: 'spki',
      });
      if (publicKey.asymmetricKeyType !== 'ed448') {
        throw new Error('not an Ed448 key');
      }
    } catch {
      fail('TUF_KEY_PUBLIC_INVALID', 'Ed448 public key material is invalid.');
    }
    algorithm = 'ed448';
  } else if (
    keytype === 'ecdsa' ||
    keytype === 'rsa' ||
    keytype === 'ml-dsa' ||
    (MLDSA_KEY_TYPES as readonly string[]).includes(keytype as string)
  ) {
    if (keytype === 'ecdsa') {
      const expectedCurve =
        scheme === 'ecdsa-sha2-nistp256'
          ? P256_CURVE_NAME
          : scheme === 'ecdsa-sha2-nistp384'
            ? P384_CURVE_NAME
            : undefined;
      if (expectedCurve === undefined) {
        fail(
          'TUF_KEY_ALGORITHM_INVALID',
          'An ECDSA TUF key must use the ecdsa-sha2-nistp256 or ecdsa-sha2-nistp384 scheme.',
        );
      }
      const { pem, der } = parseCanonicalSpkiPem(publicValue, 'ECDSA');
      try {
        publicKey = createPublicKey({ key: pem, format: 'pem' });
        const exportedDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }));
        if (
          publicKey.asymmetricKeyType !== 'ec' ||
          publicKey.asymmetricKeyDetails?.namedCurve !== expectedCurve ||
          !exportedDer.equals(der)
        ) {
          throw new Error('curve or encoding does not match the declared scheme');
        }
      } catch {
        fail(
          'TUF_KEY_PUBLIC_INVALID',
          'ECDSA public key material must be a valid canonical P-256 or P-384 SPKI key matching the declared scheme.',
        );
      }
      algorithm = 'ecdsa';
    } else if (keytype === 'rsa') {
      if (scheme !== 'rsassa-pss-sha256') {
        fail('TUF_KEY_ALGORITHM_INVALID', 'An RSA TUF key must use the rsassa-pss-sha256 scheme.');
      }
      const { pem, der } = parseCanonicalSpkiPem(publicValue, 'RSA');
      try {
        publicKey = createPublicKey({ key: pem, format: 'pem' });
        const exportedDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }));
        const modulusLength = publicKey.asymmetricKeyDetails?.modulusLength;
        if (
          publicKey.asymmetricKeyType !== 'rsa' ||
          !exportedDer.equals(der) ||
          typeof modulusLength !== 'number' ||
          modulusLength < MIN_RSA_MODULUS_BITS ||
          modulusLength > MAX_RSA_MODULUS_BITS
        ) {
          throw new Error('not a canonical RSA key in the supported modulus range');
        }
      } catch {
        fail(
          'TUF_KEY_PUBLIC_INVALID',
          'RSA public key material must be a valid canonical 2048-8192 bit RSASSA-PSS SPKI key.',
        );
      }
      algorithm = 'rsa';
    } else {
      let mldsaType: (typeof MLDSA_KEY_TYPES)[number];
      if (keytype === 'ml-dsa') {
        const mapped = lookupTap21MlDsaScheme(scheme);
        if (mapped === undefined) {
          fail(
            'TUF_KEY_ALGORITHM_INVALID',
            'A TAP21 ml-dsa TUF key must use the ml-dsa-44/1, ml-dsa-65/1, or ml-dsa-87/1 scheme.',
          );
        }
        mldsaType = mapped;
        payloadMode = 'tap21';
      } else {
        mldsaType = keytype as (typeof MLDSA_KEY_TYPES)[number];
        if (scheme !== mldsaType) {
          fail(
            'TUF_KEY_ALGORITHM_INVALID',
            `An ${mldsaType.toUpperCase()} TUF key must use the ${mldsaType} scheme.`,
          );
        }
      }
      const label = mldsaType.toUpperCase();
      const { pem, der } = parseCanonicalSpkiPem(publicValue, label);
      try {
        publicKey = createPublicKey({ key: pem, format: 'pem' });
        const exportedDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }));
        if (publicKey.asymmetricKeyType !== mldsaType || !exportedDer.equals(der)) {
          throw new Error(`not a canonical ${mldsaType} public key`);
        }
      } catch {
        fail(
          'TUF_KEY_PUBLIC_INVALID',
          `${label} public key material must be a valid canonical ${label} SPKI key.`,
        );
      }
      algorithm = mldsaType;
    }
  } else {
    fail(
      'TUF_KEY_ALGORITHM_INVALID',
      'Only Ed25519, Ed448, ECDSA P-256/P-384, RSA-PSS SHA-256, ML-DSA-44/65/87, and TAP21 ml-dsa-44/65/87/1 TUF keys are supported.',
    );
  }

  const materialDer = Buffer.from(
    publicKey!.export({ format: 'der', type: 'spki' }),
  );
  return {
    keyid: computeTufKeyId(key as unknown as TufKey),
    standard_keyid: computeStandardTufKeyId(key as unknown as TufKey),
    material_id: createHash('sha256').update(materialDer).digest('hex'),
    public_key: publicKey!,
    algorithm: algorithm!,
    payload_mode: payloadMode,
  };
}

function decodeTufSignatureForKey(key: TufKey, signature: unknown): Buffer {
  const bytes = decodeCanonicalHexSignature(signature);
  if (key.keytype === 'ed25519') {
    if (key.scheme !== 'ed25519') {
      fail('TUF_KEY_ALGORITHM_INVALID', 'Ed25519 key scheme mismatch.');
    }
    if (bytes.length !== 64) {
      fail('TUF_SIGNATURE_INVALID', 'Ed25519 signatures must be exactly 64 bytes.');
    }
    return bytes;
  }
  if (key.keytype === 'ed448') {
    if (key.scheme !== 'ed448') {
      fail('TUF_KEY_ALGORITHM_INVALID', 'Ed448 key scheme mismatch.');
    }
    if (bytes.length !== ED448_SIGNATURE_BYTES) {
      fail('TUF_SIGNATURE_INVALID', 'Ed448 signatures must be exactly 114 bytes.');
    }
    return bytes;
  }
  if (key.keytype === 'ecdsa') {
    if (key.scheme === 'ecdsa-sha2-nistp256') {
      assertStrictEcdsaDer(bytes, P256_SIGNATURE_MAX_INTEGER_BYTES, P256_SIGNATURE_MAX_BYTES);
      return bytes;
    }
    if (key.scheme === 'ecdsa-sha2-nistp384') {
      assertStrictEcdsaDer(bytes, P384_SIGNATURE_MAX_INTEGER_BYTES, P384_SIGNATURE_MAX_BYTES);
      return bytes;
    }
    fail('TUF_KEY_ALGORITHM_INVALID', 'ECDSA key scheme mismatch.');
  }
  if (key.keytype === 'rsa') {
    if (key.scheme !== 'rsassa-pss-sha256') {
      fail('TUF_KEY_ALGORITHM_INVALID', 'RSA key scheme mismatch.');
    }
    const material = parseTufKeyMaterial(key);
    const modulusLength = material.public_key.asymmetricKeyDetails?.modulusLength;
    const signatureBytes = typeof modulusLength === 'number' ? Math.ceil(modulusLength / 8) : 0;
    if (signatureBytes === 0 || bytes.length !== signatureBytes) {
      fail(
        'TUF_SIGNATURE_INVALID',
        `RSA-PSS signatures must be exactly ${signatureBytes || 'the key modulus'} bytes.`,
      );
    }
    return bytes;
  }
  if (key.keytype === 'ml-dsa') {
    const mldsaType = lookupTap21MlDsaScheme(key.scheme);
    if (mldsaType === undefined) {
      fail('TUF_KEY_ALGORITHM_INVALID', 'TAP21 ml-dsa key scheme mismatch.');
    }
    const expectedBytes = MLDSA_SIGNATURE_BY_KEYTYPE[mldsaType];
    if (bytes.length !== expectedBytes) {
      fail(
        'TUF_SIGNATURE_INVALID',
        `${mldsaType.toUpperCase()} signatures must be exactly ${expectedBytes} bytes.`,
      );
    }
    return bytes;
  }
  if ((MLDSA_KEY_TYPES as readonly string[]).includes(key.keytype as string)) {
    const mldsaType = key.keytype as (typeof MLDSA_KEY_TYPES)[number];
    if (key.scheme !== mldsaType) {
      fail('TUF_KEY_ALGORITHM_INVALID', `${mldsaType} key scheme mismatch.`);
    }
    const expectedBytes = MLDSA_SIGNATURE_BY_KEYTYPE[mldsaType];
    if (bytes.length !== expectedBytes) {
      fail(
        'TUF_SIGNATURE_INVALID',
        `${mldsaType.toUpperCase()} signatures must be exactly ${expectedBytes} bytes.`,
      );
    }
    return bytes;
  }
  fail('TUF_KEY_ALGORITHM_INVALID', 'Signature key algorithm is unsupported.');
}

function verifyTufThreshold(
  envelope: TufEnvelope<
    TufRootSigned | TufTargetsSigned | TufSnapshotSigned | TufTimestampSigned | TufMirrorsSigned
  >,
  signed:
    | TufRootSigned
    | TufTargetsSigned
    | TufSnapshotSigned
    | TufTimestampSigned
    | TufMirrorsSigned,
  roleDefinition: TufRoleDefinition,
  role: TufRole,
  keys?: Record<string, TufKey>,
  options?: { require_pqc?: boolean },
): TufThresholdVerdict {
  if (options?.require_pqc !== undefined && typeof options.require_pqc !== 'boolean') {
    fail('TUF_OPTION_INVALID', 'require_pqc must be a boolean.');
  }
  const requirePqc = options?.require_pqc !== false;
  if (
    role !== 'root' &&
    role !== 'targets' &&
    role !== 'snapshot' &&
    role !== 'timestamp' &&
    role !== 'mirrors'
  ) {
    fail('TUF_ROLE_INVALID', 'TUF role must be root, targets, snapshot, timestamp, or mirrors.');
  }
  if (!isRecord(envelope) || !Array.isArray(envelope.signatures) || !isRecord(signed)) {
    fail('TUF_ENVELOPE_INVALID', 'TUF envelope must contain signed data and a signatures array.');
  }
  if (envelope.signed !== signed) {
    fail('TUF_ENVELOPE_MISMATCH', 'The envelope and signed argument refer to different metadata objects.');
  }
  if (signed._type !== role) {
    fail('TUF_ROLE_MISMATCH', `Expected ${role} metadata, received ${String(signed._type)}.`);
  }
  const requestedKeys =
    role === 'root' ? keys ?? (signed as TufRootSigned).keys : keys;
  if (!isRecord(requestedKeys)) {
    fail(
      'TUF_KEYS_REQUIRED',
      role === 'root'
        ? 'Root threshold verification requires its root key map.'
        : `${role} threshold verification requires the explicitly supplied trusted root key map.`,
    );
  }
  const trustedKeys = requestedKeys;
  if (envelope.signatures.length > TUF_METADATA_LIMITS.max_signatures) {
    fail(
      'TUF_SIGNATURE_COUNT_EXCEEDED',
      `At most ${TUF_METADATA_LIMITS.max_signatures} signatures are allowed.`,
    );
  }

  const roleAuthorization = parseRoleAuthorization(roleDefinition, trustedKeys);
  const jcsBytes = Buffer.from(canonicalJsonString(signed), 'utf8');
  let standardBytes: Buffer | null = null;
  if (!standardCanonicalNumbersIncompatible.has(signed)) {
    try {
      const candidate = Buffer.from(standardCanonicalJsonString(signed), 'utf8');
      if (!candidate.equals(jcsBytes)) standardBytes = candidate;
    } catch {
      standardBytes = null;
    }
  }
  const signedCandidates = standardBytes === null ? [jcsBytes] : [jcsBytes, standardBytes];
  const materialByKeyId = new Map<string, TufParsedKeyMaterial>();
  const materialIdByKeyId = new Map<string, string>();
  for (const keyid of roleAuthorization.keyids) {
    const material = parseTufKeyMaterial(trustedKeys[keyid]);
    if (material.keyid !== keyid && material.standard_keyid !== keyid) {
      fail(
        'TUF_KEY_ID_MISMATCH',
        `TUF key ID does not match its complete canonical key object: ${keyid}.`,
      );
    }
    if (materialIdByKeyId.has(material.material_id)) {
      fail(
        'TUF_ROLE_KEY_REUSE',
        'A TUF role cannot count multiple key IDs with identical public material toward its threshold.',
      );
    }
    materialIdByKeyId.set(material.material_id, keyid);
    materialByKeyId.set(keyid, material);
  }

  const signatures: TufSignatureVerdict[] = [];
  const validKeyIds: string[] = [];
  const pqcValidKeyIds: string[] = [];
  const seenSignatureIds = new Set<string>();

  for (const signature of envelope.signatures) {
    const parsedSignature = validateSignatureEnvelope(signature);
    if (seenSignatureIds.has(parsedSignature.keyid)) {
      fail('TUF_SIGNATURE_DUPLICATE', `Duplicate TUF signature key ID: ${parsedSignature.keyid}.`);
    }
    seenSignatureIds.add(parsedSignature.keyid);

    decodeCanonicalHexSignature(parsedSignature.sig);
    const material = materialByKeyId.get(parsedSignature.keyid);
    if (!material) {
      signatures.push({
        keyid: parsedSignature.keyid,
        status: 'unknown',
        reason: roleAuthorization.keyIdSet.has(parsedSignature.keyid)
          ? 'authorized_key_material_unavailable'
          : 'keyid_not_authorized',
      });
      continue;
    }

    try {
      const key = trustedKeys[parsedSignature.keyid]!;
      const signatureBytes = decodeTufSignatureForKey(key, parsedSignature.sig);
      const verifyBytes = (signedBytes: Buffer): boolean =>
        isTufPqcAlgorithm(material.algorithm)
          ? verifySignature(
              null,
              material.payload_mode === 'tap21'
                ? tap21MlDsaPayload(signedBytes)
                : signedBytes,
              material.public_key,
              signatureBytes,
            )
          : material.algorithm === 'ed25519' || material.algorithm === 'ed448'
            ? verifySignature(null, signedBytes, material.public_key, signatureBytes)
            : material.algorithm === 'rsa'
            ? verifySignature(
                'sha256',
                signedBytes,
                {
                  key: material.public_key,
                  padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
                  saltLength: cryptoConstants.RSA_PSS_SALTLEN_DIGEST,
                },
                signatureBytes,
              )
            : verifySignature(
                material.public_key.asymmetricKeyDetails?.namedCurve === P384_CURVE_NAME
                  ? 'sha384'
                  : 'sha256',
                signedBytes,
                material.public_key,
                signatureBytes,
              );
      const valid = signedCandidates.some((candidate) => verifyBytes(candidate));
      if (valid) {
        validKeyIds.push(parsedSignature.keyid);
        if (isTufPqcAlgorithm(material.algorithm)) {
          pqcValidKeyIds.push(parsedSignature.keyid);
        }
        signatures.push({ keyid: parsedSignature.keyid, status: 'valid' });
      } else {
        signatures.push({
          keyid: parsedSignature.keyid,
          status: 'invalid',
          reason: 'signature_verification_failed',
        });
      }
    } catch (error) {
      signatures.push({
        keyid: parsedSignature.keyid,
        status: 'invalid',
        reason: error instanceof TufVerificationError ? error.code : 'signature_verification_failed',
      });
    }
  }

  const hasInvalidSignature = signatures.some((signature) => signature.status === 'invalid');
  if (
    requirePqc &&
    !hasInvalidSignature &&
    pqcValidKeyIds.length < roleAuthorization.threshold
  ) {
    fail(
      'TUF_PQC_THRESHOLD_NOT_MET',
      `TUF ${role} signature threshold requires ${roleAuthorization.threshold} valid ML-DSA (FIPS 204) signature(s); found ${pqcValidKeyIds.length}.`,
    );
  }
  const thresholdKeyCount = requirePqc ? pqcValidKeyIds.length : validKeyIds.length;
  return {
    role,
    threshold: roleAuthorization.threshold,
    valid_key_ids: validKeyIds,
    signatures,
    verified: !hasInvalidSignature && thresholdKeyCount >= roleAuthorization.threshold,
  };
}

function parseRoleAuthorization(
  roleDefinition: TufRoleDefinition,
  keys: Record<string, TufKey>,
): { keyids: string[]; keyIdSet: Set<string>; threshold: number } {
  if (!isRecord(roleDefinition) || !Array.isArray(roleDefinition.keyids)) {
    fail('TUF_ROLE_DEFINITION_INVALID', 'TUF role definition must contain a keyids array.');
  }
  if (
    roleDefinition.keyids.length === 0 ||
    roleDefinition.keyids.length > TUF_METADATA_LIMITS.max_keys
  ) {
    fail(
      'TUF_ROLE_KEYS_INVALID',
      `A TUF role must authorize between 1 and ${TUF_METADATA_LIMITS.max_keys} keys.`,
    );
  }
  const threshold = roleDefinition.threshold;
  if (
    !Number.isSafeInteger(threshold) ||
    threshold < 1 ||
    threshold > roleDefinition.keyids.length
  ) {
    fail(
      'TUF_THRESHOLD_INVALID',
      'TUF role threshold must be a positive integer no greater than its key count.',
    );
  }

  const keyidSet = new Set<string>();
  const keyids: string[] = [];
  for (const keyid of roleDefinition.keyids) {
    if (typeof keyid !== 'string' || !SHA256_HEX.test(keyid)) {
      fail('TUF_KEY_ID_INVALID', 'TUF role key IDs must be canonical lowercase SHA-256 hex strings.');
    }
    if (keyidSet.has(keyid)) {
      fail('TUF_ROLE_KEY_DUPLICATE', `Duplicate key ID in TUF role definition: ${keyid}.`);
    }
    if (!Object.prototype.hasOwnProperty.call(keys, keyid)) {
      fail('TUF_ROLE_KEY_UNDEFINED', `TUF role references an undefined key ID: ${keyid}.`);
    }
    keyidSet.add(keyid);
    keyids.push(keyid);
  }
  return { keyids, keyIdSet: keyidSet, threshold };
}

function validateSignatureEnvelope(value: unknown): TufSignature {
  if (!isRecord(value) || typeof value['keyid'] !== 'string' || typeof value['sig'] !== 'string') {
    fail('TUF_SIGNATURE_INVALID', 'TUF signature must contain keyid and sig strings.');
  }
  if (!SHA256_HEX.test(value['keyid'])) {
    fail('TUF_KEY_ID_INVALID', 'TUF signature key IDs must be canonical lowercase SHA-256 hex strings.');
  }
  return value as unknown as TufSignature;
}

function decodeCanonicalHexSignature(value: unknown): Buffer {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > MAX_SIGNATURE_BYTES * 2 ||
    value.length % 2 !== 0 ||
    !CANONICAL_HEX.test(value)
  ) {
    fail(
      'TUF_SIGNATURE_INVALID',
      `TUF signatures must be nonempty lowercase hex of at most ${MAX_SIGNATURE_BYTES} bytes.`,
    );
  }
  return Buffer.from(value, 'hex');
}

function assertStrictEcdsaDer(
  signature: Buffer,
  maxIntegerBytes: number,
  maxSignatureBytes: number,
): void {
  const invalid = (): never => {
    fail('TUF_SIGNATURE_INVALID', 'ECDSA signature must be canonical DER-encoded (r, s).');
  };
  if (signature.length < 8 || signature.length > maxSignatureBytes) invalid();
  if (signature[0] !== 0x30 || signature[1] !== signature.length - 2) invalid();

  let offset = 2;
  for (let index = 0; index < 2; index += 1) {
    if (signature[offset] !== 0x02) invalid();
    const length = signature[offset + 1]!;
    if (length < 1 || length > maxIntegerBytes || offset + 2 + length > signature.length) invalid();
    const first = signature[offset + 2]!;
    const second = signature[offset + 3];
    if (
      (first & 0x80) !== 0 ||
      (first === 0 && (length === 1 || second === undefined || (second & 0x80) === 0))
    ) {
      invalid();
    }
    offset += 2 + length;
  }
  if (offset !== signature.length) invalid();
}

function canonicalSignedSha256(signed: unknown): string {
  return createHash('sha256').update(Buffer.from(canonicalJsonString(signed), 'utf8')).digest('hex');
}

function parseTufExpiry(expires: string): Date {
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

function isTufMetadataExpired(expires: string, now: Date | number = Date.now()): boolean {
  const expiry = parseTufExpiry(expires);
  const nowMs = now instanceof Date ? now.getTime() : now;
  if (!Number.isFinite(nowMs)) throw invalidExpiry('The current time is invalid.');
  return nowMs >= expiry.getTime();
}

function invalidExpiry(
  message = 'TUF expiry must be a valid UTC timestamp in YYYY-MM-DDTHH:MM:SSZ format.',
): TufVerificationError {
  return new TufVerificationError('TUF_EXPIRES_INVALID', message);
}

function expiryMs(value: string): number {
  return parseTufExpiry(value).getTime();
}

function decodeTufMetadataBytes(document: Uint8Array): string {
  if (!(document instanceof Uint8Array) || document.byteLength === 0) {
    fail('TUF_DOCUMENT_INVALID', 'TUF metadata bytes must be nonempty.');
  }
  if (document.byteLength > TUF_METADATA_LIMITS.max_document_bytes) {
    fail(
      'TUF_DOCUMENT_TOO_LARGE',
      `TUF metadata must not exceed ${TUF_METADATA_LIMITS.max_document_bytes} UTF-8 bytes.`,
    );
  }
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(document);
  } catch {
    fail('TUF_DOCUMENT_ENCODING_INVALID', 'TUF metadata is not valid UTF-8.');
  }
}

function parseTufMetadataBytes(
  document: Uint8Array,
  expectedRepositoryId: string,
  expectedRole: TufRole,
): ParsedTufMetadata {
  const decoded = decodeTufMetadataBytes(document);
  return parseDecodedTufMetadata(decoded, expectedRepositoryId, expectedRole);
}

function parseDecodedTufMetadata(
  document: string,
  expectedRepositoryId: string,
  expectedRole: TufRole,
): ParsedTufMetadata {
  assertRole(expectedRole);
  assertRepositoryId(expectedRepositoryId);
  const parsedDocument = parseStrictJsonDocument(document);
  return parseParsedTufMetadata(
    parsedDocument.value,
    expectedRepositoryId,
    expectedRole,
    parsedDocument.standardCanonicalNumbersCompatible,
  );
}

function parseParsedTufMetadata(
  parsed: unknown,
  expectedRepositoryId: string,
  expectedRole: TufRole,
  standardCanonicalNumbersCompatible = true,
): ParsedTufMetadata {
  assertRole(expectedRole);
  assertRepositoryId(expectedRepositoryId);
  const envelope = requireRecord(
    parsed,
    'TUF_ENVELOPE_INVALID',
    'TUF metadata must be a JSON object.',
  );
  if (
    !Object.prototype.hasOwnProperty.call(envelope, 'signed') ||
    !Array.isArray(envelope['signatures'])
  ) {
    fail(
      'TUF_ENVELOPE_INVALID',
      'TUF envelope must contain signed data and a signatures array.',
    );
  }
  const rawSignatures = envelope['signatures'];
  if (rawSignatures.length > TUF_METADATA_LIMITS.max_signatures) {
    fail(
      'TUF_SIGNATURE_COUNT_EXCEEDED',
      `At most ${TUF_METADATA_LIMITS.max_signatures} TUF signatures are allowed.`,
    );
  }

  const signed = requireRecord(
    envelope['signed'],
    'TUF_SIGNED_INVALID',
    'TUF signed data must be a JSON object.',
  );
  let parsedMetadata: ParsedTufMetadata;
  let knownKeys: Record<string, TufKey> | undefined;
  if (expectedRole === 'root') {
    const root = parseRootSigned(signed, expectedRepositoryId);
    knownKeys = root.keys;
    parsedMetadata = {
      role: 'root',
      envelope: envelope as unknown as TufEnvelope<TufRootSigned>,
      signed: root.signed,
    };
  } else if (expectedRole === 'targets') {
    parsedMetadata = {
      role: 'targets',
      envelope: envelope as unknown as TufEnvelope<TufTargetsSigned>,
      signed: parseTargetsSigned(signed, expectedRepositoryId),
    };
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
  typedEnvelope.signed = parsedMetadata.signed;
  if (!standardCanonicalNumbersCompatible) {
    standardCanonicalNumbersIncompatible.add(parsedMetadata.signed);
  }
  return parsedMetadata;
}

function parseRootMetadataBytes(
  document: Uint8Array,
  expectedRepositoryId?: string,
): ParsedRoot {
  const decoded = decodeTufMetadataBytes(document);
  const parsedDocument = parseStrictJsonDocument(decoded);
  const parsed = parsedDocument.value;
  let repositoryId = expectedRepositoryId;
  if (repositoryId === undefined) {
    const envelope = requireRecord(parsed, 'TUF_ENVELOPE_INVALID', 'TUF metadata must be a JSON object.');
    const signed = requireRecord(
      envelope['signed'],
      'TUF_SIGNED_INVALID',
      'TUF signed data must be a JSON object.',
    );
    const signet = requireRecord(
      signed['signet'],
      'TUF_PROFILE_INVALID',
      'TUF signed data must contain a Signet binding.',
    );
    if (typeof signet['repository_id'] !== 'string') {
      fail('TUF_REPOSITORY_INVALID', 'TUF repository ID is invalid.');
    }
    repositoryId = signet['repository_id'];
    assertRepositoryId(repositoryId);
  }
  return parseParsedTufMetadata(
    parsed,
    repositoryId,
    'root',
    parsedDocument.standardCanonicalNumbersCompatible,
  ) as ParsedRoot;
}

function parseBaseSigned(value: Record<string, unknown>, role: TufRole): void {
  if (value['_type'] !== role) {
    fail(
      'TUF_ROLE_MISMATCH',
      `Expected TUF ${role} metadata, received ${String(value['_type'])}.`,
    );
  }
  if (value['spec_version'] !== TUF_SPEC_VERSION) {
    fail(
      'TUF_SPEC_VERSION_INVALID',
      `This profile only accepts TUF spec_version ${TUF_SPEC_VERSION}.`,
    );
  }
  if (!isPositiveSafeInteger(value['version'])) {
    fail('TUF_VERSION_INVALID', 'TUF metadata version must be a positive safe integer.');
  }
  if (typeof value['expires'] !== 'string') throw invalidExpiry();
  parseTufExpiry(value['expires']);
}

function parseRootSigned(
  value: Record<string, unknown>,
  expectedRepositoryId: string,
): { signed: TufRootSigned; keys: Record<string, TufKey> } {
  parseBaseSigned(value, 'root');
  if (
    Object.prototype.hasOwnProperty.call(value, 'consistent_snapshot') &&
    typeof value['consistent_snapshot'] !== 'boolean'
  ) {
    fail(
      'TUF_CONSISTENT_SNAPSHOT_INVALID',
      'TUF root consistent_snapshot must be a boolean when present.',
    );
  }
  const { keys, materials } = parseKeys(
    value['keys'],
    'TUF_KEYS_INVALID',
    'TUF root must contain a keys object.',
  );
  const roles = requireRecord(
    value['roles'],
    'TUF_ROLE_DEFINITION_INVALID',
    'TUF root must contain a roles object.',
  );
  const roleNames = ['root', 'targets', 'snapshot', 'timestamp', 'mirrors'] as const;
  for (const roleName of Object.keys(roles)) {
    if (!(roleNames as readonly string[]).includes(roleName)) {
      fail(
        'TUF_ROLE_UNSUPPORTED',
        `TUF role ${JSON.stringify(roleName)} is outside the Signet v1 profile.`,
      );
    }
  }
  if (
    !Object.prototype.hasOwnProperty.call(roles, 'root') ||
    !Object.prototype.hasOwnProperty.call(roles, 'targets')
  ) {
    fail(
      'TUF_ROLE_DEFINITION_INVALID',
      'TUF root roles must contain root and targets.',
    );
  }
  const hasSnapshot = Object.prototype.hasOwnProperty.call(roles, 'snapshot');
  const hasTimestamp = Object.prototype.hasOwnProperty.call(roles, 'timestamp');
  if (hasSnapshot !== hasTimestamp) {
    fail(
      'TUF_ROLE_DEFINITION_INVALID',
      'TUF root roles must declare both snapshot and timestamp or neither.',
    );
  }

  const signet = parseSignetBinding(value['signet'], expectedRepositoryId);
  const hasLegacyMirrorsRole = Object.prototype.hasOwnProperty.call(roles, 'mirrors');
  const hasExtensionMirrorsRole = Object.prototype.hasOwnProperty.call(signet, 'mirrors_role');
  if (hasLegacyMirrorsRole && hasExtensionMirrorsRole) {
    fail(
      'TUF_ROLE_DEFINITION_INVALID',
      'TUF root must declare the mirrors role in exactly one of roles.mirrors or signet.mirrors_role.',
    );
  }

  const usedMaterialIds = new Set<string>();
  const recordRoleMaterials = (parsedRole: { materialIds: Set<string> }): void => {
    for (const materialId of parsedRole.materialIds) {
      if (usedMaterialIds.has(materialId)) {
        fail(
          'TUF_ROLE_KEY_REUSE',
          'TUF root roles must use distinct public key material.',
        );
      }
      usedMaterialIds.add(materialId);
    }
  };
  for (const roleName of roleNames) {
    if (!Object.prototype.hasOwnProperty.call(roles, roleName)) continue;
    recordRoleMaterials(parseRoleDefinition(roles[roleName], keys, materials, roleName));
  }
  if (hasExtensionMirrorsRole) {
    recordRoleMaterials(parseRoleDefinition(signet['mirrors_role'], keys, materials, 'mirrors'));
  }

  return {
    signed: {
      ...value,
      keys,
      roles: roles as unknown as TufRootSigned['roles'],
      signet,
    } as TufRootSigned,
    keys,
  };
}

function rootMirrorsRole(signed: TufRootSigned): TufRoleDefinition | undefined {
  return signed.roles.mirrors ?? signed.signet.mirrors_role;
}

function parseTargetsSigned(
  value: Record<string, unknown>,
  expectedRepositoryId: string,
): TufTargetsSigned {
  parseBaseSigned(value, 'targets');
  const signet = parseRootBoundSignet(
    value['signet'],
    expectedRepositoryId,
    'TUF_TARGET_METADATA_INVALID',
    'Targets',
  );
  if (Object.prototype.hasOwnProperty.call(signet, 'role_name')) {
    if (!isValidTufDelegatedRoleName(signet['role_name'])) {
      fail(
        'TUF_TARGET_METADATA_INVALID',
        'Targets Signet role_name must be a valid delegated role name.',
      );
    }
  }
  const rawTargets = requireRecord(
    value['targets'],
    'TUF_TARGETS_COUNT_EXCEEDED',
    'TUF targets must be an object.',
  );
  if (Object.keys(rawTargets).length > TUF_METADATA_LIMITS.max_targets) {
    fail(
      'TUF_TARGETS_COUNT_EXCEEDED',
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
    'TUF_DELEGATIONS_INVALID',
    'TUF targets delegations must be an object.',
  );
  const { keys, materials } = parseKeys(
    delegations['keys'],
    'TUF_DELEGATIONS_INVALID',
    'TUF targets delegations must contain a keys object.',
  );
  const rawRoles = delegations['roles'];
  if (
    !Array.isArray(rawRoles) ||
    rawRoles.length === 0 ||
    rawRoles.length > TUF_METADATA_LIMITS.max_delegated_roles
  ) {
    fail(
      'TUF_DELEGATIONS_INVALID',
      `TUF targets delegations must contain between 1 and ${TUF_METADATA_LIMITS.max_delegated_roles} roles.`,
    );
  }
  const roles: TufDelegationRole[] = [];
  const names = new Set<string>();
  for (const rawRole of rawRoles) {
    const role = requireRecord(
      rawRole,
      'TUF_DELEGATION_ROLE_INVALID',
      'TUF delegation role must be an object.',
    );
    const name = parseDelegatedRoleName(role['name'], 'TUF_DELEGATION_ROLE_INVALID');
    if (names.has(name)) {
      fail('TUF_DELEGATION_ROLE_DUPLICATE', `Duplicate TUF delegation role name: ${name}.`);
    }
    parseRoleDefinition(role, keys, materials, `delegation ${name}`);
    if (typeof role['terminating'] !== 'boolean') {
      fail(
        'TUF_DELEGATION_TERMINATING_INVALID',
        `TUF delegation role ${name} must declare a boolean terminating flag.`,
      );
    }
    const hasPaths = Object.prototype.hasOwnProperty.call(role, 'paths');
    const hasPrefixes = Object.prototype.hasOwnProperty.call(role, 'path_hash_prefixes');
    if (hasPaths === hasPrefixes) {
      fail(
        'TUF_DELEGATION_SCOPE_INVALID',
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
        fail(
          'TUF_DELEGATION_SCOPE_INVALID',
          `TUF delegation role ${name} paths must contain 1-${TUF_METADATA_LIMITS.max_delegation_path_patterns} patterns.`,
        );
      }
      const seen = new Set<string>();
      for (const pattern of paths) {
        assertDelegationPathPattern(pattern, name);
        if (seen.has(pattern as string)) {
          fail('TUF_DELEGATION_PATH_INVALID', `Duplicate TUF delegation path pattern for role ${name}.`);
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
        fail(
          'TUF_DELEGATION_SCOPE_INVALID',
          `TUF delegation role ${name} path_hash_prefixes must contain 1-${TUF_METADATA_LIMITS.max_delegation_path_hash_prefixes} prefixes.`,
        );
      }
      const seen = new Set<string>();
      for (const prefix of prefixes) {
        if (typeof prefix !== 'string' || !TUF_DELEGATION_PATH_HASH_PREFIX.test(prefix) || seen.has(prefix)) {
          fail(
            'TUF_DELEGATION_SCOPE_INVALID',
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

function parseSnapshotSigned(
  value: Record<string, unknown>,
  expectedRepositoryId: string,
): TufSnapshotSigned {
  parseBaseSigned(value, 'snapshot');
  const signet = parseRootBoundSignet(
    value['signet'],
    expectedRepositoryId,
    'TUF_SNAPSHOT_META_INVALID',
    'Snapshot',
  );
  const meta = parseSnapshotMetaEntries(value['meta']);
  return { ...value, meta, signet } as TufSnapshotSigned;
}

function parseTimestampSigned(
  value: Record<string, unknown>,
  expectedRepositoryId: string,
): TufTimestampSigned {
  parseBaseSigned(value, 'timestamp');
  const signet = parseRootBoundSignet(
    value['signet'],
    expectedRepositoryId,
    'TUF_TIMESTAMP_META_INVALID',
    'Timestamp',
  );
  const entry = parseSingleMetaEntry(
    value['meta'],
    'snapshot.json',
    'TUF_TIMESTAMP_META_INVALID',
    'TUF timestamp',
  );
  return { ...value, meta: { 'snapshot.json': entry }, signet } as TufTimestampSigned;
}

function parseMirrorsSigned(
  value: Record<string, unknown>,
  expectedRepositoryId: string,
): TufMirrorsSigned {
  parseBaseSigned(value, 'mirrors');
  const signet = parseRootBoundSignet(
    value['signet'],
    expectedRepositoryId,
    'TUF_MIRRORS_METADATA_INVALID',
    'Mirrors',
  );
  const rawMirrors = value['mirrors'];
  if (!Array.isArray(rawMirrors) || rawMirrors.length === 0) {
    fail(
      'TUF_MIRRORS_METADATA_INVALID',
      'TUF mirrors metadata must contain a nonempty mirrors array.',
    );
  }
  if (rawMirrors.length > TUF_METADATA_LIMITS.max_mirrors) {
    fail(
      'TUF_MIRRORS_COUNT_EXCEEDED',
      `At most ${TUF_METADATA_LIMITS.max_mirrors} mirrors are allowed.`,
    );
  }
  const mirrors = rawMirrors.map((rawMirror, index) => parseMirrorEntry(rawMirror, index));
  return { ...value, mirrors, signet } as TufMirrorsSigned;
}

function parseMirrorEntry(value: unknown, index: number): TufMirrorEntry {
  const code = 'TUF_MIRROR_INVALID';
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
    fail(
      code,
      `${label} urlbase must be a bounded absolute URL string without whitespace, query, fragment, or backslash.`,
    );
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(urlbase);
  } catch {
    fail(code, `${label} urlbase must be a valid URL.`);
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
    fail(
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
    fail(code, `${label} must declare at least one metacontent or targetscontent pattern.`);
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
  const code = 'TUF_MIRROR_INVALID';
  if (typeof value !== 'string' || value.length > 200 || value.includes('\\')) {
    fail(code, `${label} must be a bounded relative path prefix (at most 200 characters).`);
  }
  if (value === '') return value;
  if (value.startsWith('/')) {
    fail(code, `${label} must be relative.`);
  }
  const segments = value.split('/');
  for (let index = 0; index < segments.length; index += 1) {
    const segment = segments[index]!;
    if (segment === '') {
      if (index !== segments.length - 1) {
        fail(code, `${label} must not contain empty path segments.`);
      }
      continue;
    }
    if (segment === '.' || segment === '..' || !/^[A-Za-z0-9._-]+$/.test(segment)) {
      fail(code, `${label} segments must be safe relative path segments.`);
    }
  }
  return value;
}

function parseMirrorContentPatterns(value: unknown, label: string): string[] {
  const code = 'TUF_MIRROR_INVALID';
  if (!Array.isArray(value) || value.length > TUF_METADATA_LIMITS.max_mirror_path_patterns) {
    fail(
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
      fail(code, `${label} patterns must be bounded relative path patterns.`);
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
      fail(
        code,
        `${label} patterns must contain safe relative path segments with optional * or ? globs.`,
      );
    }
    if (seen.has(pattern)) {
      fail(code, `${label} patterns must be unique.`);
    }
    seen.add(pattern);
    patterns.push(pattern);
  }
  return patterns;
}

function parseRootBoundSignet(
  value: unknown,
  expectedRepositoryId: string,
  invalidCode: string,
  label: string,
): TufRootBoundSignet {
  const signet = parseSignetBinding(value, expectedRepositoryId);
  if (!isPositiveSafeInteger(signet['root_version']) || !isCanonicalSha256(signet['root_sha256'])) {
    fail(
      invalidCode,
      `${label} Signet metadata must bind a positive root_version and canonical root_sha256.`,
    );
  }
  return signet as TufRootBoundSignet;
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
    fail(code, `${label} meta must contain only ${expectedKey} in the Signet v1 profile.`);
  }
  return parseMetaEntry(meta[expectedKey], expectedKey, code, label);
}

function parseSnapshotMetaEntries(value: unknown): TufSnapshotSigned['meta'] {
  const code = 'TUF_SNAPSHOT_META_INVALID';
  const label = 'TUF snapshot';
  const meta = requireRecord(value, code, `${label} must contain a meta object.`);
  const entries = Object.entries(meta);
  if (entries.length === 0 || entries.length > TUF_METADATA_LIMITS.max_snapshot_meta_entries) {
    fail(
      code,
      `${label} meta must contain between 1 and ${TUF_METADATA_LIMITS.max_snapshot_meta_entries} entries.`,
    );
  }
  if (!Object.prototype.hasOwnProperty.call(meta, 'targets.json')) {
    fail(code, `${label} meta must contain targets.json.`);
  }
  const parsed: Record<string, TufMetaFileEntry> = {};
  for (const [filename, rawEntry] of entries) {
    if (filename !== 'targets.json') {
      if (!filename.endsWith('.json')) {
        fail(code, `${label} meta keys must be targets.json or <delegated-role>.json.`);
      }
      const roleName = filename.slice(0, -'.json'.length);
      if (!isValidTufDelegatedRoleName(roleName)) {
        fail(
          code,
          `${label} meta key ${JSON.stringify(filename)} is not a valid delegated targets metadata filename.`,
        );
      }
    }
    defineOwn(parsed, filename, parseMetaEntry(rawEntry, filename, code, label));
  }
  return parsed as TufSnapshotSigned['meta'];
}

function parseMetaEntry(
  value: unknown,
  key: string,
  code: string,
  label: string,
): TufMetaFileEntry {
  const entry = requireRecord(value, code, `${label} meta ${key} entry must be an object.`);
  if (!isPositiveSafeInteger(entry['version'])) {
    fail(code, `${label} meta ${key} version must be a positive safe integer.`);
  }
  if (!Number.isSafeInteger(entry['length']) || (entry['length'] as number) < 0) {
    fail(code, `${label} meta ${key} length must be a nonnegative safe integer.`);
  }
  const hashes = parseHashes(entry['hashes'], 'TUF_HASH_INVALID', `${label} meta ${key}`);
  return { ...entry, hashes } as TufMetaFileEntry;
}

function parseSignetBinding(
  value: unknown,
  expectedRepositoryId: string,
): TufRootSigned['signet'] {
  const signet = requireRecord(
    value,
    'TUF_PROFILE_INVALID',
    'TUF signed data must contain a Signet binding.',
  );
  assertProfile(signet['profile']);
  assertRepositoryMatch(signet['repository_id'], expectedRepositoryId);
  return signet as TufRootSigned['signet'];
}

function parseKeys(
  value: unknown,
  code: string,
  message: string,
): {
  keys: Record<string, TufKey>;
  materials: Map<string, TufParsedKeyMaterial>;
} {
  const rawKeys = requireRecord(value, code, message);
  const entries = Object.entries(rawKeys);
  if (entries.length === 0 || entries.length > TUF_METADATA_LIMITS.max_keys) {
    fail(
      'TUF_KEYS_INVALID',
      `A TUF root must contain between 1 and ${TUF_METADATA_LIMITS.max_keys} keys.`,
    );
  }
  const keys: Record<string, TufKey> = {};
  const materials = new Map<string, TufParsedKeyMaterial>();
  for (const [declaredKeyId, rawKey] of entries) {
    if (!SHA256_HEX.test(declaredKeyId)) {
      fail(
        'TUF_KEY_ID_INVALID',
        'TUF key map IDs must be canonical lowercase SHA-256 hex strings.',
      );
    }
    const material = parseTufKeyMaterial(rawKey);
    if (material.keyid !== declaredKeyId && material.standard_keyid !== declaredKeyId) {
      fail(
        'TUF_KEY_ID_MISMATCH',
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
  const definition = requireRecord(
    value,
    'TUF_ROLE_DEFINITION_INVALID',
    `TUF ${role} role definition must be an object.`,
  );
  if (
    !Array.isArray(definition['keyids']) ||
    definition['keyids'].length === 0 ||
    definition['keyids'].length > TUF_METADATA_LIMITS.max_keys
  ) {
    fail(
      'TUF_ROLE_KEYS_INVALID',
      `TUF ${role} role must authorize between 1 and ${TUF_METADATA_LIMITS.max_keys} keys.`,
    );
  }
  const threshold = definition['threshold'];
  if (
    !Number.isSafeInteger(threshold) ||
    (threshold as number) < 1 ||
    (threshold as number) > definition['keyids'].length
  ) {
    fail(
      'TUF_THRESHOLD_INVALID',
      'TUF role threshold must be a positive integer no greater than its key count.',
    );
  }
  const seen = new Set<string>();
  const materialIds = new Set<string>();
  for (const keyid of definition['keyids']) {
    if (typeof keyid !== 'string' || !SHA256_HEX.test(keyid)) {
      fail(
        'TUF_KEY_ID_INVALID',
        'TUF role key IDs must be canonical lowercase SHA-256 hex strings.',
      );
    }
    if (seen.has(keyid)) {
      fail('TUF_ROLE_KEY_DUPLICATE', `Duplicate key ID in TUF ${role} role: ${keyid}.`);
    }
    if (!Object.prototype.hasOwnProperty.call(keys, keyid) || !materials.has(keyid)) {
      fail('TUF_ROLE_KEY_UNDEFINED', `TUF ${role} role references an undefined key ID: ${keyid}.`);
    }
    const materialId = materials.get(keyid)!.material_id;
    if (materialIds.has(materialId)) {
      fail(
        'TUF_ROLE_KEY_REUSE',
        `TUF ${role} role must not assign multiple key IDs to the same public key material.`,
      );
    }
    seen.add(keyid);
    materialIds.add(materialId);
  }
  return { definition: definition as unknown as TufRoleDefinition, materialIds };
}

function parseSignatures(
  value: unknown[],
  knownKeys: Record<string, TufKey> | undefined,
): TufSignature[] {
  const signatures: TufSignature[] = [];
  const seen = new Set<string>();
  for (const rawSignature of value) {
    const signature = requireRecord(
      rawSignature,
      'TUF_SIGNATURE_INVALID',
      'TUF signature must be an object.',
    );
    const keyid = signature['keyid'];
    const sig = signature['sig'];
    if (typeof keyid !== 'string' || !SHA256_HEX.test(keyid)) {
      fail(
        'TUF_KEY_ID_INVALID',
        'TUF signature key IDs must be canonical lowercase SHA-256 hex strings.',
      );
    }
    if (typeof sig !== 'string' || !CANONICAL_HEX_SIGNATURE.test(sig)) {
      fail(
        'TUF_SIGNATURE_INVALID',
        `TUF signatures must be nonempty even-length lowercase hex of at most ${MAX_SIGNATURE_BYTES} bytes.`,
      );
    }
    if (seen.has(keyid)) {
      fail('TUF_SIGNATURE_DUPLICATE', `Duplicate TUF signature key ID: ${keyid}.`);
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
  const target = requireRecord(value, 'TUF_TARGET_INVALID', 'TUF target must be an object.');
  if (!Number.isSafeInteger(target['length']) || (target['length'] as number) < 0) {
    fail('TUF_TARGET_INVALID', 'TUF target length must be a nonnegative safe integer.');
  }
  const hashes = parseHashes(target['hashes'], 'TUF_HASH_INVALID', 'TUF target');
  const custom = requireRecord(
    target['custom'],
    'TUF_TARGET_METADATA_INVALID',
    'TUF target must contain a custom object.',
  );
  const rawSignet = requireRecord(
    custom['signet'],
    'TUF_TARGET_METADATA_INVALID',
    'TUF target custom data must contain a Signet binding.',
  );
  assertProfile(rawSignet['profile']);
  assertRepositoryMatch(rawSignet['repository_id'], expectedRepositoryId);

  const entityType = rawSignet['entity_type'];
  if (entityType !== 'SKILL_VERSION' && entityType !== 'AGENT_VERSION') {
    fail(
      'TUF_TARGET_METADATA_INVALID',
      'Target Signet entity_type must be SKILL_VERSION or AGENT_VERSION.',
    );
  }
  const publicationVersion = rawSignet['publication_version'];
  if (!isPositiveSafeInteger(publicationVersion)) {
    fail(
      'TUF_TARGET_METADATA_INVALID',
      'Target publication_version must be a positive safe integer.',
    );
  }
  if (!isCanonicalSha256(rawSignet['publication_envelope_sha256'])) {
    fail(
      'TUF_TARGET_METADATA_INVALID',
      'Target publication_envelope_sha256 must be canonical lowercase SHA-256 hex.',
    );
  }
  const publicationUrn = rawSignet['publication_urn'];
  const urnMatch =
    typeof publicationUrn === 'string' && publicationUrn.length <= 512
      ? PUBLICATION_URN_PATTERN.exec(publicationUrn)
      : null;
  if (!urnMatch) {
    fail(
      'TUF_TARGET_METADATA_INVALID',
      'Target publication_urn must be a bounded urn:sg:(skill|agent)-version:...@vN URN.',
    );
  }
  if (
    Number(urnMatch[3]) !== publicationVersion ||
    (entityType === 'SKILL_VERSION' && urnMatch[1] !== 'skill') ||
    (entityType === 'AGENT_VERSION' && urnMatch[1] !== 'agent')
  ) {
    fail(
      'TUF_TARGET_METADATA_INVALID',
      'Target publication URN does not match entity_type and publication_version.',
    );
  }

  if (
    !Array.isArray(rawSignet['artifact_sha256']) ||
    rawSignet['artifact_sha256'].length > TUF_METADATA_LIMITS.max_target_artifact_digests
  ) {
    fail(
      'TUF_TARGET_METADATA_INVALID',
      `Target artifact_sha256 must be an array of at most ${TUF_METADATA_LIMITS.max_target_artifact_digests} digests.`,
    );
  }
  const artifactDigests = new Set<string>();
  for (const digest of rawSignet['artifact_sha256']) {
    if (!isCanonicalSha256(digest) || artifactDigests.has(digest)) {
      fail(
        'TUF_TARGET_METADATA_INVALID',
        'Target artifact_sha256 entries must be distinct canonical SHA-256 digests.',
      );
    }
    artifactDigests.add(digest);
  }

  const signet = rawSignet as unknown as TufSignetTarget;
  return { ...target, hashes, custom: { ...custom, signet } } as TufTarget;
}

function parseHashes(
  value: unknown,
  code: string,
  subject: string,
): { sha256: string; [key: string]: string } {
  const hashes = requireRecord(value, code, `${subject} must contain a hashes object.`);
  if (!isCanonicalSha256(hashes['sha256'])) {
    fail(code, `${subject} hashes.sha256 must be canonical lowercase SHA-256 hex.`);
  }
  if (Object.keys(hashes).length > TUF_METADATA_LIMITS.max_target_hashes) {
    fail(code, `At most ${TUF_METADATA_LIMITS.max_target_hashes} hashes are allowed.`);
  }
  for (const [algorithm, digest] of Object.entries(hashes)) {
    if (
      !/^[a-z][a-z0-9_-]{0,63}$/.test(algorithm) ||
      typeof digest !== 'string' ||
      !CANONICAL_HEX_DIGEST.test(digest)
    ) {
      fail(code, 'Hash algorithms must be bounded lowercase names with canonical lowercase hex digests.');
    }
  }
  return hashes as { sha256: string; [key: string]: string };
}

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
  if (segments.length < 1 || segments.length > TUF_TARGET_PATH_MAX_SEGMENTS) return false;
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

function assertTargetPath(path: string): void {
  if (!isValidTufTargetPath(path)) {
    fail(
      'TUF_TARGET_PATH_INVALID',
      'Target paths must be 1-16 unambiguous relative segments of 1-200 ASCII letters, digits, dots, underscores, or dashes (total length at most 512, no "..", no trailing ".", no Windows reserved device stem).',
    );
  }
}

export function tufConsistentTargetFilename(sha256: string, targetPath: string): string {
  const slash = targetPath.lastIndexOf('/');
  if (slash === -1) return `${sha256}.${targetPath}`;
  return `${targetPath.slice(0, slash + 1)}${sha256}.${targetPath.slice(slash + 1)}`;
}

function isValidTufDelegatedRoleName(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    TUF_DELEGATED_ROLE_NAME_PATTERN.test(value) &&
    !(TUF_TOP_LEVEL_ROLES as readonly string[]).includes(value)
  );
}

function parseDelegatedRoleName(value: unknown, code: string): string {
  if (typeof value !== 'string' || !TUF_DELEGATED_ROLE_NAME_PATTERN.test(value)) {
    fail(
      code,
      'TUF delegated role names must be 1-64 lowercase letters, digits, underscores, or dashes and start with a letter.',
    );
  }
  if ((TUF_TOP_LEVEL_ROLES as readonly string[]).includes(value)) {
    fail(
      'TUF_DELEGATION_ROLE_RESERVED',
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
    fail(
      'TUF_DELEGATION_PATH_INVALID',
      `TUF delegation role ${roleName} paths must be 1-16 bounded relative path segments (total length at most 512) using ASCII letters, digits, dots, underscores, dashes, * and ?; ** is allowed only as a whole segment and matches zero or more whole segments.`,
    );
  }
}

function assertProfile(value: unknown): void {
  if (value !== TUF_PROFILE) {
    fail('TUF_PROFILE_INVALID', `Signet TUF metadata must use profile ${TUF_PROFILE}.`);
  }
}

function assertRepositoryId(value: unknown): asserts value is string {
  if (typeof value !== 'string' || !REPOSITORY_ID_PATTERN.test(value)) {
    fail(
      'TUF_REPOSITORY_INVALID',
      'TUF repository ID must be 3-63 lowercase letters, digits, or dashes and start with a letter.',
    );
  }
}

function assertRepositoryMatch(value: unknown, expectedRepositoryId: string): void {
  assertRepositoryId(value);
  if (value !== expectedRepositoryId) {
    fail('TUF_REPOSITORY_MISMATCH', 'TUF metadata belongs to a different Signet repository.');
  }
}

function assertRole(role: unknown): asserts role is TufRole {
  if (
    role !== 'root' &&
    role !== 'targets' &&
    role !== 'snapshot' &&
    role !== 'timestamp' &&
    role !== 'mirrors'
  ) {
    fail('TUF_ROLE_INVALID', 'TUF role must be root, targets, snapshot, timestamp, or mirrors.');
  }
}

function isCanonicalSha256(value: unknown): value is string {
  return typeof value === 'string' && SHA256_HEX.test(value);
}

function isPositiveSafeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function requireRecord(
  value: unknown,
  code: string,
  message: string,
): Record<string, unknown> {
  if (!isRecord(value)) fail(code, message);
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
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
        fail('TUF_DOCUMENT_ENCODING_INVALID', 'TUF JSON contains an unpaired Unicode surrogate.');
      }
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      fail('TUF_DOCUMENT_ENCODING_INVALID', 'TUF JSON contains an unpaired Unicode surrogate.');
    }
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
      fail('TUF_DOCUMENT_LIMIT_EXCEEDED', 'TUF metadata exceeds the JSON value count limit.');
    }
    if (depth > TUF_METADATA_LIMITS.max_depth) {
      fail('TUF_DOCUMENT_DEPTH_EXCEEDED', 'TUF metadata exceeds the JSON nesting depth limit.');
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
        fail(
          'TUF_DOCUMENT_LIMIT_EXCEEDED',
          'TUF metadata exceeds the JSON object field count limit.',
        );
      }
      if (Object.prototype.hasOwnProperty.call(result, key)) {
        fail('TUF_DOCUMENT_DUPLICATE_KEY', `Duplicate JSON key: ${JSON.stringify(key)}.`);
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
      if (
        count > TUF_METADATA_LIMITS.max_array_items ||
        this.arrayItems > TUF_METADATA_LIMITS.max_array_items
      ) {
        fail(
          'TUF_DOCUMENT_LIMIT_EXCEEDED',
          'TUF metadata exceeds the JSON array item limit.',
        );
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
          fail(
            'TUF_DOCUMENT_LIMIT_EXCEEDED',
            'TUF metadata contains an excessively long JSON string.',
          );
        }
        assertValidUnicode(decoded);
        return decoded;
      }
      if (code < 0x20) this.failJson();
      if (code === 0x5c) {
        this.offset += 1;
        const escape = this.text[this.offset];
        if (escape === 'u') {
          if (!/^[0-9a-fA-F]{4}$/.test(this.text.slice(this.offset + 1, this.offset + 5))) {
            this.failJson();
          }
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
    const match = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(
      this.text.slice(start),
    );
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
    fail(
      'TUF_DOCUMENT_JSON_INVALID',
      `TUF metadata is not valid JSON near character ${this.offset}.`,
    );
  }
}

function parseStrictJsonDocument(document: string): {
  value: unknown;
  standardCanonicalNumbersCompatible: boolean;
} {
  const parser = new StrictJsonParser(document);
  const value = parser.parse();
  return {
    value,
    standardCanonicalNumbersCompatible: parser.standardCanonicalNumbersCompatible(),
  };
}

function parseStrictJson(document: string): unknown {
  return parseStrictJsonDocument(document).value;
}

function resolveNowMs(now: Date | number | string | undefined): number {
  const value =
    now === undefined
      ? Date.now()
      : now instanceof Date
        ? now.getTime()
        : typeof now === 'string'
          ? parseTufExpiry(now).getTime()
          : now;
  if (!Number.isFinite(value)) {
    fail('TUF_EXPIRES_INVALID', 'The current time is invalid.');
  }
  return value;
}

function verifyPreviousDelegatedRoles(input: {
  previous: Record<string, Uint8Array> | undefined;
  repositoryId: string;
  active: Map<string, { version: number; sha256: string }>;
}): boolean | null {
  const previous = input.previous;
  if (previous === undefined || Object.keys(previous).length === 0) return null;
  for (const roleName of Object.keys(previous)) {
    if (!isValidTufDelegatedRoleName(roleName)) {
      fail(
        'TUF_DELEGATION_ROLE_INVALID',
        'Previous delegated targets role name must be a valid delegated role name and not a top-level role.',
      );
    }
    const previousBytes = previous[roleName]!;
    const parsed = parseTufMetadataBytes(
      previousBytes,
      input.repositoryId,
      'targets',
    ) as ParsedTargets;
    if (parsed.signed.signet.role_name !== roleName) {
      fail(
        'TUF_DELEGATED_ROLE_MISMATCH',
        `Previous delegated targets metadata role_name must match delegated role ${roleName}.`,
      );
    }
    const current = input.active.get(roleName);
    if (!current) continue;
    const unchangedReplay =
      current.version === parsed.signed.version &&
      current.sha256 === sha256Hex(previousBytes);
    if (!unchangedReplay && current.version !== parsed.signed.version + 1) {
      fail(
        'TUF_VERSION_ROLLBACK',
        `TUF delegated targets versions for role ${roleName} must advance by exactly one or replay identical bytes.`,
      );
    }
  }
  return true;
}

function verifyDelegatedTargetsGraph(input: {
  root: ParsedRoot;
  rootSha: string;
  topTargets: ParsedTargets;
  snapshot: ParsedSnapshot;
  delegatedRoles?: Record<string, Uint8Array>;
  nowMs: number;
  require_pqc?: boolean;
}): { summaries: TufDelegatedRoleSummary[]; verified: boolean | null } {
  const delegations = input.topTargets.signed.delegations;
  const provided = input.delegatedRoles;
  if (delegations === undefined && (provided === undefined || Object.keys(provided).length === 0)) {
    const keys = Object.keys(input.snapshot.signed.meta).sort();
    if (keys.length !== 1 || keys[0] !== 'targets.json') {
      fail(
        'TUF_SNAPSHOT_ROLE_SET_MISMATCH',
        'Snapshot metadata meta entries must bind targets.json and exactly the active delegated targets roles.',
      );
    }
    return { summaries: [], verified: null };
  }
  if (delegations === undefined) {
    fail('TUF_DELEGATED_ROLE_UNEXPECTED', 'Delegated targets metadata was provided without active delegations.');
  }
  const repositoryId = input.root.signed.signet.repository_id;
  const verifiedDetails: Array<{
    roleName: string;
    roleSha: string;
    roleLength: number;
    roleVersion: number;
    summary: TufDelegatedRoleSummary;
  }> = [];
  const seen = new Set<string>();
  const active = new Set<string>();
  const walk = (current: TufDelegations | undefined, parentExpires: string, depth: number): void => {
    if (!current) return;
    if (depth >= TUF_METADATA_LIMITS.max_delegation_depth) {
      fail(
        'TUF_DELEGATION_DEPTH_EXCEEDED',
        `TUF delegation depth exceeds the limit of ${TUF_METADATA_LIMITS.max_delegation_depth}.`,
      );
    }
    for (const roleDef of current.roles) {
      const roleName = roleDef.name;
      if (active.has(roleName)) {
        fail('TUF_DELEGATION_CYCLE', `TUF delegation cycle detected at role ${roleName}.`);
      }
      if (seen.has(roleName)) {
        fail('TUF_DELEGATION_ROLE_AMBIGUOUS', `TUF delegated role ${roleName} is declared more than once.`);
      }
      if (verifiedDetails.length >= TUF_METADATA_LIMITS.max_delegated_roles) {
        fail(
          'TUF_DELEGATION_ROLE_LIMIT',
          `At most ${TUF_METADATA_LIMITS.max_delegated_roles} delegated roles are allowed.`,
        );
      }
      if (provided === undefined || !Object.prototype.hasOwnProperty.call(provided, roleName)) {
        fail(
          'TUF_DELEGATED_METADATA_REQUIRED',
          `Delegated targets metadata is required for role ${roleName}.`,
        );
      }
      const roleBytes = provided[roleName]!;
      const roleSha = sha256Hex(roleBytes);
      const roleParsed = parseTufMetadataBytes(roleBytes, repositoryId, 'targets') as ParsedTargets;
      if (roleParsed.signed.signet.role_name !== roleName) {
        fail(
          'TUF_DELEGATED_ROLE_MISMATCH',
          'Delegated targets metadata role_name must match the delegated role.',
        );
      }
      if (
        roleParsed.signed.signet.root_version !== input.root.signed.version ||
        roleParsed.signed.signet.root_sha256 !== input.rootSha
      ) {
        fail(
          'TUF_DELEGATED_ROOT_MISMATCH',
          'Delegated targets metadata is bound to a different root version or digest.',
        );
      }
      const roleVerdict = verifyTufThreshold(
        roleParsed.envelope,
        roleParsed.signed,
        roleDef,
        'targets',
        current.keys,
        { require_pqc: input.require_pqc },
      );
      if (!roleVerdict.verified) {
        fail(
          'TUF_THRESHOLD_NOT_MET',
          `TUF delegated targets signature threshold was not met for role ${roleName}.`,
        );
      }
      if (isTufMetadataExpired(roleParsed.signed.expires, input.nowMs)) {
        fail('TUF_METADATA_EXPIRED', `Delegated targets metadata for role ${roleName} is expired.`);
      }
      if (
        expiryMs(roleParsed.signed.expires) > expiryMs(input.root.signed.expires) ||
        expiryMs(roleParsed.signed.expires) > expiryMs(parentExpires)
      ) {
        fail(
          'TUF_DELEGATED_EXPIRY_INVALID',
          'Delegated targets metadata cannot outlive its signing root or delegating targets metadata.',
        );
      }
      const summary: TufDelegatedRoleSummary = {
        role_name: roleName,
        document_sha256: roleSha,
        version: roleParsed.signed.version,
        expires: roleParsed.signed.expires,
        threshold: roleVerdict.threshold,
        valid_signature_count: roleVerdict.valid_key_ids.length,
        signature_checks: roleVerdict.signatures,
        targets_count: Object.keys(roleParsed.signed.targets).length,
      };
      verifiedDetails.push({
        roleName,
        roleSha,
        roleLength: roleBytes.byteLength,
        roleVersion: roleParsed.signed.version,
        summary,
      });
      seen.add(roleName);
      active.add(roleName);
      walk(roleParsed.signed.delegations, roleParsed.signed.expires, depth + 1);
      active.delete(roleName);
    }
  };
  walk(delegations, input.topTargets.signed.expires, 0);

  const expectedKeys = ['targets.json', ...verifiedDetails.map((entry) => `${entry.roleName}.json`)].sort();
  const actualKeys = Object.keys(input.snapshot.signed.meta).sort();
  if (
    expectedKeys.length !== actualKeys.length ||
    expectedKeys.some((key, index) => key !== actualKeys[index])
  ) {
    fail(
      'TUF_SNAPSHOT_ROLE_SET_MISMATCH',
      'Snapshot metadata meta entries must bind targets.json and exactly the active delegated targets roles.',
    );
  }
  for (const entry of verifiedDetails) {
    const meta = input.snapshot.signed.meta[`${entry.roleName}.json`];
    if (
      !meta ||
      meta.version !== entry.roleVersion ||
      meta.length !== entry.roleLength ||
      meta.hashes.sha256 !== entry.roleSha
    ) {
      fail(
        'TUF_SNAPSHOT_DELEGATED_MISMATCH',
        `Snapshot metadata is not bound to the current delegated targets metadata for role ${entry.roleName}.`,
      );
    }
  }
  if (provided !== undefined) {
    for (const roleName of Object.keys(provided)) {
      if (!seen.has(roleName)) {
        fail(
          'TUF_DELEGATED_ROLE_UNEXPECTED',
          `Delegated targets metadata for role ${roleName} is not referenced by the active delegation graph.`,
        );
      }
    }
  }
  return {
    summaries: verifiedDetails.map((entry) => entry.summary).sort((left, right) =>
      left.role_name.localeCompare(right.role_name),
    ),
    verified: verifiedDetails.length > 0,
  };
}

export function verifyTufRootMetadata(input: {
  root: Uint8Array;
  expected_sha256?: string;
  previous_root?: Uint8Array;
  repository_id?: string;
  now?: Date | number | string;
  /** Require every role threshold to be met by valid ML-DSA-44/65/87 signatures alone (default true; false explicitly allows classical signatures). */
  require_pqc?: boolean;
}): TufRootVerification {
  const documentSha = sha256Hex(input.root);
  const result: TufRootVerification = {
    valid: false,
    role: 'root',
    reason: 'TUF_VERIFICATION_FAILED',
    consistent_snapshot: false,
    document_sha256: documentSha,
    checks: {
      sha256_matches: input.expected_sha256 !== undefined ? false : null,
      root_threshold_verified: false,
      old_root_threshold_verified: null,
      version_progression_verified: null,
      expiry_progression_verified: null,
      consistent_snapshot_preserved: null,
      not_expired: false,
    },
  };
  try {
    if (input.expected_sha256 !== undefined) {
      if (!SHA256_HEX.test(input.expected_sha256)) {
        fail(
          'TUF_ROOT_SHA256_INVALID',
          'Expected root SHA-256 must be 64 lowercase hex characters.',
        );
      }
      result.checks.sha256_matches = documentSha === input.expected_sha256;
      if (!result.checks.sha256_matches) {
        fail(
          'TUF_ROOT_SHA256_MISMATCH',
          'Root document does not match the expected SHA-256.',
        );
      }
    }

    const nowMs = resolveNowMs(input.now);
    const parsed = parseRootMetadataBytes(input.root, input.repository_id);
    result.repository_id = parsed.signed.signet.repository_id;
    result.version = parsed.signed.version;
    result.consistent_snapshot = parsed.signed.consistent_snapshot === true;
    result.signed_sha256 = canonicalSignedSha256(parsed.signed);
    result.expires = parsed.signed.expires;

    const rootVerdict = verifyTufThreshold(
      parsed.envelope,
      parsed.signed,
      parsed.signed.roles.root,
      'root',
      undefined,
      { require_pqc: input.require_pqc },
    );
    result.threshold = rootVerdict.threshold;
    result.valid_signature_count = rootVerdict.valid_key_ids.length;
    result.signature_checks = rootVerdict.signatures;
    result.checks.root_threshold_verified = rootVerdict.verified;
    if (!rootVerdict.verified) {
      fail('TUF_THRESHOLD_NOT_MET', 'TUF root signature threshold was not met.');
    }

    result.checks.not_expired = !isTufMetadataExpired(parsed.signed.expires, nowMs);
    if (!result.checks.not_expired) {
      fail('TUF_METADATA_EXPIRED', 'TUF root metadata is expired.');
    }

    if (input.previous_root !== undefined) {
      const previous = parseRootMetadataBytes(
        input.previous_root,
        parsed.signed.signet.repository_id,
      );
      const previousVerdict = verifyTufThreshold(
        previous.envelope,
        previous.signed,
        previous.signed.roles.root,
        'root',
        undefined,
        { require_pqc: input.require_pqc },
      );
      if (!previousVerdict.verified) {
        fail(
          'TUF_THRESHOLD_NOT_MET',
          'Previous TUF root signature threshold was not met.',
        );
      }
      const oldThresholdVerdict = verifyTufThreshold(
        parsed.envelope,
        parsed.signed,
        previous.signed.roles.root,
        'root',
        previous.signed.keys,
        { require_pqc: input.require_pqc },
      );
      result.checks.old_root_threshold_verified = oldThresholdVerdict.verified;
      if (!oldThresholdVerdict.verified) {
        fail('TUF_THRESHOLD_NOT_MET', 'TUF old-root signature threshold was not met.');
      }
      result.checks.version_progression_verified =
        parsed.signed.version === previous.signed.version + 1;
      if (!result.checks.version_progression_verified) {
        fail('TUF_VERSION_ROLLBACK', 'TUF root versions must advance by exactly one.');
      }
      result.checks.expiry_progression_verified =
        expiryMs(parsed.signed.expires) > expiryMs(previous.signed.expires);
      if (!result.checks.expiry_progression_verified) {
        fail(
          'TUF_ROOT_EXPIRY_REGRESSION',
          'A new root must not shorten the root validity window.',
        );
      }
      result.checks.consistent_snapshot_preserved =
        previous.signed.consistent_snapshot !== true || parsed.signed.consistent_snapshot === true;
      if (!result.checks.consistent_snapshot_preserved) {
        fail(
          'TUF_CONSISTENT_SNAPSHOT_DOWNGRADE',
          'A repository with consistent_snapshot enabled cannot rotate back to unversioned snapshots.',
        );
      }
    }

    result.valid = true;
    result.reason = 'verified';
    return result;
  } catch (error) {
    if (error instanceof TufVerificationError) {
      result.reason = error.code;
      result.message = error.message;
      return result;
    }
    throw error;
  }
}

export function verifyTufTargetsMetadata(input: {
  root: Uint8Array;
  targets: Uint8Array;
  snapshot?: Uint8Array;
  timestamp?: Uint8Array;
  expected_root_sha256: string;
  previous_targets?: Uint8Array;
  previous_snapshot?: Uint8Array;
  previous_timestamp?: Uint8Array;
  delegated_roles?: Record<string, Uint8Array>;
  previous_delegated_roles?: Record<string, Uint8Array>;
  repository_id?: string;
  now?: Date | number | string;
  /** Require every role threshold to be met by valid ML-DSA-44/65/87 signatures alone (default true; false explicitly allows classical signatures). */
  require_pqc?: boolean;
}): TufTargetsVerification {
  const rootSha = sha256Hex(input.root);
  const documentSha = sha256Hex(input.targets);
  const result: TufTargetsVerification = {
    valid: false,
    role: 'targets',
    reason: 'TUF_VERIFICATION_FAILED',
    root_sha256: rootSha,
    document_sha256: documentSha,
    checks: {
      root_sha256_matches: false,
      root_threshold_verified: false,
      root_not_expired: false,
      targets_threshold_verified: false,
      root_binding_verified: false,
      targets_expiry_within_root: false,
      not_expired: false,
      version_progression_verified: null,
      snapshot_threshold_verified: null,
      snapshot_root_binding_verified: null,
      snapshot_targets_binding_verified: null,
      snapshot_not_expired: null,
      snapshot_expiry_within_root: null,
      snapshot_version_progression_verified: null,
      timestamp_threshold_verified: null,
      timestamp_root_binding_verified: null,
      timestamp_snapshot_binding_verified: null,
      timestamp_not_expired: null,
      timestamp_expiry_within_root: null,
      timestamp_expiry_within_snapshot: null,
      timestamp_version_progression_verified: null,
      delegated_roles_verified: null,
      delegated_version_progression_verified: null,
    },
  };
  try {
    if (!SHA256_HEX.test(input.expected_root_sha256)) {
      fail(
        'TUF_ROOT_SHA256_INVALID',
        'Expected root SHA-256 must be 64 lowercase hex characters.',
      );
    }
    result.checks.root_sha256_matches = rootSha === input.expected_root_sha256;
    if (!result.checks.root_sha256_matches) {
      fail(
        'TUF_ROOT_SHA256_MISMATCH',
        'Root document does not match the expected SHA-256.',
      );
    }

    const nowMs = resolveNowMs(input.now);
    const root = parseRootMetadataBytes(input.root, input.repository_id);
    result.repository_id = root.signed.signet.repository_id;
    result.root_version = root.signed.version;

    const rootVerdict = verifyTufThreshold(
      root.envelope,
      root.signed,
      root.signed.roles.root,
      'root',
      undefined,
      { require_pqc: input.require_pqc },
    );
    result.checks.root_threshold_verified = rootVerdict.verified;
    if (!rootVerdict.verified) {
      fail('TUF_THRESHOLD_NOT_MET', 'TUF root signature threshold was not met.');
    }
    result.checks.root_not_expired = !isTufMetadataExpired(root.signed.expires, nowMs);
    if (!result.checks.root_not_expired) {
      fail('TUF_ROOT_EXPIRED', 'The TUF root metadata is expired.');
    }

    const parsed = parseTufMetadataBytes(
      input.targets,
      root.signed.signet.repository_id,
      'targets',
    ) as ParsedTargets;
    if (parsed.signed.signet.role_name !== undefined) {
      fail(
        'TUF_TARGETS_ROLE_MISMATCH',
        'Top-level targets metadata must not declare a Signet role_name.',
      );
    }
    result.version = parsed.signed.version;
    result.signed_sha256 = canonicalSignedSha256(parsed.signed);
    result.expires = parsed.signed.expires;

    result.checks.root_binding_verified =
      parsed.signed.signet.root_version === root.signed.version &&
      parsed.signed.signet.root_sha256 === rootSha;
    if (!result.checks.root_binding_verified) {
      fail(
        'TUF_TARGETS_ROOT_MISMATCH',
        'Targets metadata is bound to a different root version or digest.',
      );
    }

    const targetsVerdict = verifyTufThreshold(
      parsed.envelope,
      parsed.signed,
      root.signed.roles.targets,
      'targets',
      root.signed.keys,
      { require_pqc: input.require_pqc },
    );
    result.threshold = targetsVerdict.threshold;
    result.valid_signature_count = targetsVerdict.valid_key_ids.length;
    result.signature_checks = targetsVerdict.signatures;
    result.checks.targets_threshold_verified = targetsVerdict.verified;
    if (!targetsVerdict.verified) {
      fail('TUF_THRESHOLD_NOT_MET', 'TUF targets signature threshold was not met.');
    }

    result.checks.not_expired = !isTufMetadataExpired(parsed.signed.expires, nowMs);
    if (!result.checks.not_expired) {
      fail('TUF_METADATA_EXPIRED', 'TUF targets metadata is expired.');
    }
    result.checks.targets_expiry_within_root =
      expiryMs(parsed.signed.expires) <= expiryMs(root.signed.expires);
    if (!result.checks.targets_expiry_within_root) {
      fail(
        'TUF_TARGETS_EXPIRY_INVALID',
        'Targets metadata cannot outlive its signing root.',
      );
    }

    if (input.previous_targets !== undefined) {
      const previous = parseTufMetadataBytes(
        input.previous_targets,
        root.signed.signet.repository_id,
        'targets',
      ) as ParsedTargets;
      result.checks.version_progression_verified =
        parsed.signed.version === previous.signed.version + 1;
      if (!result.checks.version_progression_verified) {
        fail('TUF_VERSION_ROLLBACK', 'TUF targets versions must advance by exactly one.');
      }
    }

    const snapshotRole = root.signed.roles.snapshot;
    const timestampRole = root.signed.roles.timestamp;
    const hasChainRoles = Boolean(snapshotRole && timestampRole);
    const hasChainInputs =
      input.snapshot !== undefined ||
      input.timestamp !== undefined ||
      input.previous_snapshot !== undefined ||
      input.previous_timestamp !== undefined;
    if (!hasChainRoles) {
      if (hasChainInputs) {
        fail(
          'TUF_SNAPSHOT_TIMESTAMP_UNEXPECTED',
          'Snapshot/timestamp verification inputs were provided for a root without snapshot/timestamp roles.',
        );
      }
      if (
        parsed.signed.delegations !== undefined ||
        input.delegated_roles !== undefined ||
        input.previous_delegated_roles !== undefined
      ) {
        fail(
          'TUF_SNAPSHOT_ROLE_NOT_CONFIGURED',
          'Delegated targets require a root with paired snapshot and timestamp roles.',
        );
      }
    } else {
      if (input.snapshot === undefined) {
        fail(
          'TUF_SNAPSHOT_REQUIRED',
          'Root declares snapshot/timestamp roles; snapshot metadata is required.',
        );
      }
      if (input.timestamp === undefined) {
        fail(
          'TUF_TIMESTAMP_REQUIRED',
          'Root declares snapshot/timestamp roles; timestamp metadata is required.',
        );
      }
      const snapshotBytes = input.snapshot;
      const snapshotSha = sha256Hex(snapshotBytes);
      const snapshot = parseTufMetadataBytes(
        snapshotBytes,
        root.signed.signet.repository_id,
        'snapshot',
      ) as ParsedSnapshot;
      result.snapshot_document_sha256 = snapshotSha;
      result.snapshot_version = snapshot.signed.version;
      result.snapshot_signed_sha256 = canonicalSignedSha256(snapshot.signed);
      result.snapshot_expires = snapshot.signed.expires;
      result.checks.snapshot_root_binding_verified =
        snapshot.signed.signet.root_version === root.signed.version &&
        snapshot.signed.signet.root_sha256 === rootSha;
      if (!result.checks.snapshot_root_binding_verified) {
        fail(
          'TUF_SNAPSHOT_ROOT_MISMATCH',
          'Snapshot metadata is bound to a different root version or digest.',
        );
      }
      const snapshotVerdict = verifyTufThreshold(
        snapshot.envelope,
        snapshot.signed,
        snapshotRole!,
        'snapshot',
        root.signed.keys,
        { require_pqc: input.require_pqc },
      );
      result.snapshot_threshold = snapshotVerdict.threshold;
      result.snapshot_valid_signature_count = snapshotVerdict.valid_key_ids.length;
      result.snapshot_signature_checks = snapshotVerdict.signatures;
      result.checks.snapshot_threshold_verified = snapshotVerdict.verified;
      if (!snapshotVerdict.verified) {
        fail('TUF_THRESHOLD_NOT_MET', 'TUF snapshot signature threshold was not met.');
      }
      result.checks.snapshot_not_expired = !isTufMetadataExpired(snapshot.signed.expires, nowMs);
      if (!result.checks.snapshot_not_expired) {
        fail('TUF_METADATA_EXPIRED', 'TUF snapshot metadata is expired.');
      }
      result.checks.snapshot_expiry_within_root =
        expiryMs(snapshot.signed.expires) <= expiryMs(root.signed.expires);
      if (!result.checks.snapshot_expiry_within_root) {
        fail(
          'TUF_SNAPSHOT_EXPIRY_INVALID',
          'Snapshot metadata cannot outlive its signing root.',
        );
      }
      const targetsMeta = snapshot.signed.meta['targets.json'];
      result.checks.snapshot_targets_binding_verified =
        targetsMeta.version === parsed.signed.version &&
        targetsMeta.length === input.targets.byteLength &&
        targetsMeta.hashes.sha256 === documentSha;
      if (!result.checks.snapshot_targets_binding_verified) {
        fail(
          'TUF_SNAPSHOT_TARGETS_MISMATCH',
          'Snapshot metadata is not bound to the current targets version, length, and digest.',
        );
      }
      let delegated: ReturnType<typeof verifyDelegatedTargetsGraph>;
      try {
        delegated = verifyDelegatedTargetsGraph({
          root,
          rootSha,
          topTargets: parsed,
          snapshot,
          ...(input.delegated_roles !== undefined ? { delegatedRoles: input.delegated_roles } : {}),
          nowMs,
          require_pqc: input.require_pqc,
        });
        result.checks.delegated_roles_verified = delegated.verified;
        if (delegated.summaries.length > 0) result.delegated_roles = delegated.summaries;
      } catch (error) {
        result.checks.delegated_roles_verified = false;
        throw error;
      }
      if (input.previous_delegated_roles !== undefined) {
        try {
          result.checks.delegated_version_progression_verified = verifyPreviousDelegatedRoles({
            previous: input.previous_delegated_roles,
            repositoryId: root.signed.signet.repository_id,
            active: new Map(
              delegated.summaries.map((summary) => [
                summary.role_name,
                { version: summary.version, sha256: summary.document_sha256 },
              ]),
            ),
          });
        } catch (error) {
          result.checks.delegated_version_progression_verified = false;
          throw error;
        }
      }
      if (input.previous_snapshot !== undefined) {
        const previous = parseTufMetadataBytes(
          input.previous_snapshot,
          root.signed.signet.repository_id,
          'snapshot',
        ) as ParsedSnapshot;
        result.checks.snapshot_version_progression_verified =
          snapshot.signed.version === previous.signed.version + 1;
        if (!result.checks.snapshot_version_progression_verified) {
          fail('TUF_VERSION_ROLLBACK', 'TUF snapshot versions must advance by exactly one.');
        }
      }

      const timestampBytes = input.timestamp;
      const timestampSha = sha256Hex(timestampBytes);
      const timestamp = parseTufMetadataBytes(
        timestampBytes,
        root.signed.signet.repository_id,
        'timestamp',
      ) as ParsedTimestamp;
      result.timestamp_document_sha256 = timestampSha;
      result.timestamp_version = timestamp.signed.version;
      result.timestamp_signed_sha256 = canonicalSignedSha256(timestamp.signed);
      result.timestamp_expires = timestamp.signed.expires;
      result.checks.timestamp_root_binding_verified =
        timestamp.signed.signet.root_version === root.signed.version &&
        timestamp.signed.signet.root_sha256 === rootSha;
      if (!result.checks.timestamp_root_binding_verified) {
        fail(
          'TUF_TIMESTAMP_ROOT_MISMATCH',
          'Timestamp metadata is bound to a different root version or digest.',
        );
      }
      const timestampVerdict = verifyTufThreshold(
        timestamp.envelope,
        timestamp.signed,
        timestampRole!,
        'timestamp',
        root.signed.keys,
        { require_pqc: input.require_pqc },
      );
      result.timestamp_threshold = timestampVerdict.threshold;
      result.timestamp_valid_signature_count = timestampVerdict.valid_key_ids.length;
      result.timestamp_signature_checks = timestampVerdict.signatures;
      result.checks.timestamp_threshold_verified = timestampVerdict.verified;
      if (!timestampVerdict.verified) {
        fail('TUF_THRESHOLD_NOT_MET', 'TUF timestamp signature threshold was not met.');
      }
      result.checks.timestamp_not_expired = !isTufMetadataExpired(timestamp.signed.expires, nowMs);
      if (!result.checks.timestamp_not_expired) {
        fail('TUF_METADATA_EXPIRED', 'TUF timestamp metadata is expired.');
      }
      result.checks.timestamp_expiry_within_root =
        expiryMs(timestamp.signed.expires) <= expiryMs(root.signed.expires);
      result.checks.timestamp_expiry_within_snapshot =
        expiryMs(timestamp.signed.expires) <= expiryMs(snapshot.signed.expires);
      if (
        !result.checks.timestamp_expiry_within_root ||
        !result.checks.timestamp_expiry_within_snapshot
      ) {
        fail(
          'TUF_TIMESTAMP_EXPIRY_INVALID',
          'Timestamp metadata cannot outlive its signing root or bound snapshot.',
        );
      }
      const snapshotMeta = timestamp.signed.meta['snapshot.json'];
      result.checks.timestamp_snapshot_binding_verified =
        snapshotMeta.version === snapshot.signed.version &&
        snapshotMeta.length === snapshotBytes.byteLength &&
        snapshotMeta.hashes.sha256 === snapshotSha;
      if (!result.checks.timestamp_snapshot_binding_verified) {
        fail(
          'TUF_TIMESTAMP_SNAPSHOT_MISMATCH',
          'Timestamp metadata is not bound to the current snapshot version, length, and digest.',
        );
      }
      if (input.previous_timestamp !== undefined) {
        const previous = parseTufMetadataBytes(
          input.previous_timestamp,
          root.signed.signet.repository_id,
          'timestamp',
        ) as ParsedTimestamp;
        result.checks.timestamp_version_progression_verified =
          timestamp.signed.version === previous.signed.version + 1;
        if (!result.checks.timestamp_version_progression_verified) {
          fail('TUF_VERSION_ROLLBACK', 'TUF timestamp versions must advance by exactly one.');
        }
      }
    }

    result.valid = true;
    result.reason = 'verified';
    return result;
  } catch (error) {
    if (error instanceof TufVerificationError) {
      result.reason = error.code;
      result.message = error.message;
      return result;
    }
    throw error;
  }
}

export type TufVerifyCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunTufVerifyCommandOptions = {
  log?: (line: string) => void;
};

const ROOT_USAGE =
  'registry-operator verify tuf-root --root <file> (--sha256 <hex> | --previous-root <file>) [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]';
const TARGETS_USAGE =
  'registry-operator verify tuf-targets --root <file> --root-sha256 <hex> --targets <file> [--snapshot <file> --timestamp <file>] [--previous-targets <file>] [--previous-snapshot <file>] [--previous-timestamp <file>] [--delegated-role <name>=<file> ...] [--previous-delegated-role <name>=<file> ...] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]';

function readOptionalStringArg(
  args: TufVerifyCliArgs,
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

function requireStringArg(args: TufVerifyCliArgs, key: string, usage: string): string {
  const value = readOptionalStringArg(args, key, usage);
  if (value === undefined) {
    throw new Error(`Usage: ${usage} (missing required --${key})`);
  }
  return value;
}

function readOptionalSha256Arg(
  args: TufVerifyCliArgs,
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

function requireSha256Arg(args: TufVerifyCliArgs, key: string, usage: string): string {
  const value = readOptionalSha256Arg(args, key, usage);
  if (value === undefined) {
    throw new Error(`Usage: ${usage} (missing required --${key})`);
  }
  return value;
}

function readOptionalRepositoryIdArg(
  args: TufVerifyCliArgs,
  usage: string,
): string | undefined {
  const value = readOptionalStringArg(args, 'repository-id', usage);
  if (value !== undefined && !REPOSITORY_ID_PATTERN.test(value)) {
    throw new Error(
      `Usage: ${usage} (--repository-id must be 3-63 lowercase letters, digits, or dashes and start with a letter)`,
    );
  }
  return value;
}

function readOptionalNowArg(args: TufVerifyCliArgs, usage: string): number | undefined {
  const value = readOptionalStringArg(args, 'now', usage);
  if (value === undefined) return undefined;
  try {
    return parseTufExpiry(value).getTime();
  } catch {
    throw new Error(
      `Usage: ${usage} (--now must be a valid UTC timestamp in YYYY-MM-DDTHH:MM:SSZ format)`,
    );
  }
}

function readOptionalBooleanFlag(
  args: TufVerifyCliArgs,
  key: string,
  usage: string,
): boolean {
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

function readTufRequirePqcFlag(args: TufVerifyCliArgs, usage: string): boolean {
  const allowClassical = readOptionalBooleanFlag(args, 'allow-classical', usage);
  const requirePqc = readOptionalBooleanFlag(args, 'require-pqc', usage);
  if (allowClassical && requirePqc) {
    throw new Error(
      `Usage: ${usage} (--allow-classical cannot be combined with --require-pqc)`,
    );
  }
  return !allowClassical;
}

async function readDelegatedRoleArgs(
  args: TufVerifyCliArgs,
  usage: string,
  flag = 'delegated-role',
): Promise<Record<string, Uint8Array> | undefined> {
  const raw = args[flag];
  if (raw === undefined) return undefined;
  const entries = Array.isArray(raw) ? raw : [raw];
  if (entries.length === 0) {
    throw new Error(`Usage: ${usage} (--${flag} requires <name>=<file>)`);
  }
  const delegated: Record<string, Uint8Array> = {};
  for (const entry of entries) {
    if (typeof entry !== 'string' || entry.length === 0) {
      throw new Error(`Usage: ${usage} (--${flag} requires <name>=<file>)`);
    }
    const separator = entry.indexOf('=');
    if (separator <= 0 || separator === entry.length - 1) {
      throw new Error(`Usage: ${usage} (--${flag} requires <name>=<file>)`);
    }
    const name = entry.slice(0, separator);
    const filePath = entry.slice(separator + 1);
    if (
      !/^[a-z][a-z0-9_-]{0,63}$/.test(name) ||
      ['root', 'targets', 'snapshot', 'timestamp', 'mirrors'].includes(name)
    ) {
      throw new Error(
        `Usage: ${usage} (--${flag} name must be a safe delegated role name and not a top-level role)`,
      );
    }
    if (Object.prototype.hasOwnProperty.call(delegated, name)) {
      throw new Error(`Usage: ${usage} (duplicate --${flag} for ${name})`);
    }
    delegated[name] = await readInputFile(filePath, `${flag} ${name}`);
  }
  return delegated;
}

async function readInputFile(filePath: string, flag: string): Promise<Uint8Array> {
  try {
    return new Uint8Array(await readFile(filePath));
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`Unable to read --${flag} file ${filePath}: ${detail}`, { cause: error });
  }
}

export async function runVerifyTufRootCommand(
  args: TufVerifyCliArgs,
  options: RunTufVerifyCommandOptions = {},
): Promise<TufRootVerification> {
  const rootPath = requireStringArg(args, 'root', ROOT_USAGE);
  const expectedSha256 = readOptionalSha256Arg(args, 'sha256', ROOT_USAGE);
  const previousRootPath = readOptionalStringArg(args, 'previous-root', ROOT_USAGE);
  if (expectedSha256 === undefined && previousRootPath === undefined) {
    throw new Error(
      `Usage: ${ROOT_USAGE} (provide --sha256 or --previous-root)`,
    );
  }
  const repositoryId = readOptionalRepositoryIdArg(args, ROOT_USAGE);
  const now = readOptionalNowArg(args, ROOT_USAGE);
  const requirePqc = readTufRequirePqcFlag(args, ROOT_USAGE);
  const root = await readInputFile(rootPath, 'root');
  const previousRoot =
    previousRootPath !== undefined
      ? await readInputFile(previousRootPath, 'previous-root')
      : undefined;

  const result = verifyTufRootMetadata({
    root,
    ...(expectedSha256 !== undefined ? { expected_sha256: expectedSha256 } : {}),
    ...(previousRoot !== undefined ? { previous_root: previousRoot } : {}),
    ...(repositoryId !== undefined ? { repository_id: repositoryId } : {}),
    ...(now !== undefined ? { now } : {}),
    require_pqc: requirePqc,
  });
  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  if (!result.valid) {
    throw new Error(`TUF root verification failed: ${result.reason}`);
  }
  return result;
}

export async function runVerifyTufTargetsCommand(
  args: TufVerifyCliArgs,
  options: RunTufVerifyCommandOptions = {},
): Promise<TufTargetsVerification> {
  const rootPath = requireStringArg(args, 'root', TARGETS_USAGE);
  const expectedRootSha256 = requireSha256Arg(args, 'root-sha256', TARGETS_USAGE);
  const targetsPath = requireStringArg(args, 'targets', TARGETS_USAGE);
  const snapshotPath = readOptionalStringArg(args, 'snapshot', TARGETS_USAGE);
  const timestampPath = readOptionalStringArg(args, 'timestamp', TARGETS_USAGE);
  const previousTargetsPath = readOptionalStringArg(args, 'previous-targets', TARGETS_USAGE);
  const previousSnapshotPath = readOptionalStringArg(args, 'previous-snapshot', TARGETS_USAGE);
  const previousTimestampPath = readOptionalStringArg(args, 'previous-timestamp', TARGETS_USAGE);
  const delegatedRoles = await readDelegatedRoleArgs(args, TARGETS_USAGE);
  const previousDelegatedRoles = await readDelegatedRoleArgs(
    args,
    TARGETS_USAGE,
    'previous-delegated-role',
  );
  const repositoryId = readOptionalRepositoryIdArg(args, TARGETS_USAGE);
  const now = readOptionalNowArg(args, TARGETS_USAGE);
  const requirePqc = readTufRequirePqcFlag(args, TARGETS_USAGE);
  const root = await readInputFile(rootPath, 'root');
  const targets = await readInputFile(targetsPath, 'targets');
  const snapshot =
    snapshotPath !== undefined ? await readInputFile(snapshotPath, 'snapshot') : undefined;
  const timestamp =
    timestampPath !== undefined ? await readInputFile(timestampPath, 'timestamp') : undefined;
  const previousTargets =
    previousTargetsPath !== undefined
      ? await readInputFile(previousTargetsPath, 'previous-targets')
      : undefined;
  const previousSnapshot =
    previousSnapshotPath !== undefined
      ? await readInputFile(previousSnapshotPath, 'previous-snapshot')
      : undefined;
  const previousTimestamp =
    previousTimestampPath !== undefined
      ? await readInputFile(previousTimestampPath, 'previous-timestamp')
      : undefined;

  const result = verifyTufTargetsMetadata({
    root,
    targets,
    ...(snapshot !== undefined ? { snapshot } : {}),
    ...(timestamp !== undefined ? { timestamp } : {}),
    expected_root_sha256: expectedRootSha256,
    ...(previousTargets !== undefined ? { previous_targets: previousTargets } : {}),
    ...(previousSnapshot !== undefined ? { previous_snapshot: previousSnapshot } : {}),
    ...(previousTimestamp !== undefined ? { previous_timestamp: previousTimestamp } : {}),
    ...(delegatedRoles !== undefined ? { delegated_roles: delegatedRoles } : {}),
    ...(previousDelegatedRoles !== undefined
      ? { previous_delegated_roles: previousDelegatedRoles }
      : {}),
    ...(repositoryId !== undefined ? { repository_id: repositoryId } : {}),
    ...(now !== undefined ? { now } : {}),
    require_pqc: requirePqc,
  });
  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  if (!result.valid) {
    throw new Error(`TUF targets verification failed: ${result.reason}`);
  }
  return result;
}

export function verifyTufMirrorsMetadata(input: {
  root: Uint8Array;
  mirrors: Uint8Array;
  expected_root_sha256: string;
  previous_mirrors?: Uint8Array;
  repository_id?: string;
  now?: Date | number | string;
  /** Require every role threshold to be met by valid ML-DSA-44/65/87 signatures alone (default true; false explicitly allows classical signatures). */
  require_pqc?: boolean;
}): TufMirrorsVerification {
  const rootSha = sha256Hex(input.root);
  const documentSha = sha256Hex(input.mirrors);
  const result: TufMirrorsVerification = {
    valid: false,
    role: 'mirrors',
    reason: 'TUF_VERIFICATION_FAILED',
    root_sha256: rootSha,
    document_sha256: documentSha,
    checks: {
      root_sha256_matches: false,
      root_threshold_verified: false,
      root_not_expired: false,
      mirrors_role_configured: false,
      mirrors_threshold_verified: false,
      root_binding_verified: false,
      mirrors_expiry_within_root: false,
      not_expired: false,
      version_progression_verified: null,
    },
  };
  try {
    if (!SHA256_HEX.test(input.expected_root_sha256)) {
      fail(
        'TUF_ROOT_SHA256_INVALID',
        'Expected root SHA-256 must be 64 lowercase hex characters.',
      );
    }
    result.checks.root_sha256_matches = rootSha === input.expected_root_sha256;
    if (!result.checks.root_sha256_matches) {
      fail(
        'TUF_ROOT_SHA256_MISMATCH',
        'Root document does not match the expected SHA-256.',
      );
    }

    const nowMs = resolveNowMs(input.now);
    const root = parseRootMetadataBytes(input.root, input.repository_id);
    result.repository_id = root.signed.signet.repository_id;
    result.root_version = root.signed.version;

    const rootVerdict = verifyTufThreshold(
      root.envelope,
      root.signed,
      root.signed.roles.root,
      'root',
      undefined,
      { require_pqc: input.require_pqc },
    );
    result.checks.root_threshold_verified = rootVerdict.verified;
    if (!rootVerdict.verified) {
      fail('TUF_THRESHOLD_NOT_MET', 'TUF root signature threshold was not met.');
    }
    result.checks.root_not_expired = !isTufMetadataExpired(root.signed.expires, nowMs);
    if (!result.checks.root_not_expired) {
      fail('TUF_ROOT_EXPIRED', 'The TUF root metadata is expired.');
    }

    const mirrorsRole = rootMirrorsRole(root.signed);
    result.checks.mirrors_role_configured = mirrorsRole !== undefined;
    if (!mirrorsRole) {
      fail(
        'TUF_MIRRORS_ROLE_NOT_CONFIGURED',
        'Current TUF root does not configure a mirrors role.',
      );
    }

    const parsed = parseTufMetadataBytes(
      input.mirrors,
      root.signed.signet.repository_id,
      'mirrors',
    ) as ParsedMirrors;
    result.version = parsed.signed.version;
    result.signed_sha256 = canonicalSignedSha256(parsed.signed);
    result.expires = parsed.signed.expires;
    result.mirror_count = parsed.signed.mirrors.length;

    result.checks.root_binding_verified =
      parsed.signed.signet.root_version === root.signed.version &&
      parsed.signed.signet.root_sha256 === rootSha;
    if (!result.checks.root_binding_verified) {
      fail(
        'TUF_MIRRORS_ROOT_MISMATCH',
        'Mirrors metadata is bound to a different root version or digest.',
      );
    }

    const mirrorsVerdict = verifyTufThreshold(
      parsed.envelope,
      parsed.signed,
      mirrorsRole,
      'mirrors',
      root.signed.keys,
      { require_pqc: input.require_pqc },
    );
    result.threshold = mirrorsVerdict.threshold;
    result.valid_signature_count = mirrorsVerdict.valid_key_ids.length;
    result.signature_checks = mirrorsVerdict.signatures;
    result.checks.mirrors_threshold_verified = mirrorsVerdict.verified;
    if (!mirrorsVerdict.verified) {
      fail('TUF_THRESHOLD_NOT_MET', 'TUF mirrors signature threshold was not met.');
    }

    result.checks.not_expired = !isTufMetadataExpired(parsed.signed.expires, nowMs);
    if (!result.checks.not_expired) {
      fail('TUF_METADATA_EXPIRED', 'TUF mirrors metadata is expired.');
    }
    result.checks.mirrors_expiry_within_root =
      expiryMs(parsed.signed.expires) <= expiryMs(root.signed.expires);
    if (!result.checks.mirrors_expiry_within_root) {
      fail(
        'TUF_MIRRORS_EXPIRY_INVALID',
        'Mirrors metadata cannot outlive its signing root.',
      );
    }

    if (input.previous_mirrors !== undefined) {
      const previousSha = sha256Hex(input.previous_mirrors);
      const previous = parseTufMetadataBytes(
        input.previous_mirrors,
        root.signed.signet.repository_id,
        'mirrors',
      ) as ParsedMirrors;
      const unchangedReplay =
        parsed.signed.version === previous.signed.version && documentSha === previousSha;
      result.checks.version_progression_verified =
        unchangedReplay || parsed.signed.version === previous.signed.version + 1;
      if (!result.checks.version_progression_verified) {
        if (parsed.signed.version === previous.signed.version) {
          fail(
            'TUF_VERSION_CONFLICT',
            'A different TUF mirrors metadata document already owns this version.',
          );
        }
        fail('TUF_VERSION_ROLLBACK', 'TUF mirrors versions must advance by exactly one.');
      }
    }

    result.valid = true;
    result.reason = 'verified';
    return result;
  } catch (error) {
    if (error instanceof TufVerificationError) {
      result.reason = error.code;
      result.message = error.message;
      return result;
    }
    throw error;
  }
}


const MIRRORS_USAGE =
  'registry-operator verify tuf-mirrors --root <file> --root-sha256 <hex> --mirrors <file> [--previous-mirrors <file>] [--select-kind metadata|target --select-path <path>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]';

export async function runVerifyTufMirrorsCommand(
  args: TufVerifyCliArgs,
  options: RunTufVerifyCommandOptions = {},
): Promise<TufMirrorsVerification | TufMirrorSelectionResult> {
  const rootPath = requireStringArg(args, 'root', MIRRORS_USAGE);
  const expectedRootSha256 = requireSha256Arg(args, 'root-sha256', MIRRORS_USAGE);
  const mirrorsPath = requireStringArg(args, 'mirrors', MIRRORS_USAGE);
  const previousMirrorsPath = readOptionalStringArg(args, 'previous-mirrors', MIRRORS_USAGE);
  const selectKindRaw = readOptionalStringArg(args, 'select-kind', MIRRORS_USAGE);
  const selectPath = readOptionalStringArg(args, 'select-path', MIRRORS_USAGE);
  if ((selectKindRaw === undefined) !== (selectPath === undefined)) {
    throw new Error(
      `Usage: ${MIRRORS_USAGE} (--select-kind and --select-path must be provided together)`,
    );
  }
  if (
    selectKindRaw !== undefined &&
    selectKindRaw !== 'metadata' &&
    selectKindRaw !== 'target'
  ) {
    throw new Error(`Usage: ${MIRRORS_USAGE} (--select-kind must be metadata or target)`);
  }
  const repositoryId = readOptionalRepositoryIdArg(args, MIRRORS_USAGE);
  const now = readOptionalNowArg(args, MIRRORS_USAGE);
  const requirePqc = readTufRequirePqcFlag(args, MIRRORS_USAGE);
  const root = await readInputFile(rootPath, 'root');
  const mirrors = await readInputFile(mirrorsPath, 'mirrors');
  const previousMirrors =
    previousMirrorsPath !== undefined
      ? await readInputFile(previousMirrorsPath, 'previous-mirrors')
      : undefined;
  const common = {
    root,
    mirrors,
    expected_root_sha256: expectedRootSha256,
    ...(previousMirrors !== undefined ? { previous_mirrors: previousMirrors } : {}),
    ...(repositoryId !== undefined ? { repository_id: repositoryId } : {}),
    ...(now !== undefined ? { now } : {}),
    require_pqc: requirePqc,
  };

  const result =
    selectKindRaw !== undefined
      ? selectTufMirrorCandidates({
          ...common,
          kind: selectKindRaw as TufMirrorTargetKind,
          path: selectPath!,
        })
      : verifyTufMirrorsMetadata(common);
  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  if (!result.valid) {
    throw new Error(
      `${selectKindRaw !== undefined ? 'TUF mirror selection' : 'TUF mirrors verification'} failed: ${result.reason}`,
    );
  }
  return result;
}

function validateTufMirrorSelectionPath(value: unknown): string {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > TUF_MIRROR_SELECTION_MAX_PATH_LENGTH ||
    value.startsWith('/') ||
    value.endsWith('/') ||
    value.includes('\\') ||
    /\s/.test(value)
  ) {
    fail(
      'TUF_MIRROR_SELECTION_INVALID',
      'TUF mirror selection path must be a bounded safe relative path.',
    );
  }
  const segments = value.split('/');
  if (
    segments.length === 0 ||
    segments.length > 16 ||
    segments.some(
      (segment) =>
        segment.length === 0 ||
        segment.length > 300 ||
        segment === '.' ||
        segment === '..' ||
        !/^[A-Za-z0-9._-]+$/.test(segment),
    )
  ) {
    fail(
      'TUF_MIRROR_SELECTION_INVALID',
      'TUF mirror selection path must be a bounded safe relative path.',
    );
  }
  return value;
}

function tufMirrorPatternMatches(pattern: string, path: string): boolean {
  // Linear-time-per-star wildcard matcher; unlike a regex translation, it
  // cannot backtrack exponentially on adversarial signed metadata patterns.
  // Patterns are segment-scoped: * and ? never cross '/'.
  let patternIndex = 0;
  let pathIndex = 0;
  let starIndex = -1;
  let starMatchIndex = 0;
  while (pathIndex < path.length) {
    const patternCharacter = pattern[patternIndex];
    if (
      patternCharacter !== undefined &&
      patternCharacter !== '*' &&
      (patternCharacter === '?'
        ? path[pathIndex] !== '/'
        : patternCharacter === path[pathIndex])
    ) {
      patternIndex += 1;
      pathIndex += 1;
    } else if (patternCharacter === '*') {
      starIndex = patternIndex;
      starMatchIndex = pathIndex;
      patternIndex += 1;
    } else if (starIndex !== -1) {
      if (path[starMatchIndex] === '/') return false;
      starMatchIndex += 1;
      pathIndex = starMatchIndex;
      patternIndex = starIndex + 1;
    } else {
      return false;
    }
  }
  while (pattern[patternIndex] === '*') patternIndex += 1;
  return patternIndex === pattern.length;
}

function joinTufMirrorUrl(urlbase: string, prefix: string, path: string): string {
  const base = urlbase.replace(/\/+$/, '');
  const normalizedPrefix = prefix.replace(/\/+$/, '');
  return `${base}/${normalizedPrefix ? `${normalizedPrefix}/` : ''}${path}`;
}

export function selectTufMirrorCandidates(input: {
  root: Uint8Array;
  mirrors: Uint8Array;
  expected_root_sha256: string;
  kind: TufMirrorTargetKind;
  path: string;
  previous_mirrors?: Uint8Array;
  repository_id?: string;
  now?: Date | number | string;
  /** Require every role threshold to be met by valid ML-DSA-44/65/87 signatures alone (default true; false explicitly allows classical signatures). */
  require_pqc?: boolean;
}): TufMirrorSelectionResult {
  const verification = verifyTufMirrorsMetadata({
    root: input.root,
    mirrors: input.mirrors,
    expected_root_sha256: input.expected_root_sha256,
    ...(input.previous_mirrors !== undefined ? { previous_mirrors: input.previous_mirrors } : {}),
    ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
    ...(input.now !== undefined ? { now: input.now } : {}),
    ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
  });
  const failSelection = (reason: string, message: string): TufMirrorSelectionResult => ({
    ...verification,
    valid: false,
    reason,
    message,
    kind: input.kind,
    path: input.path,
    candidates: [],
  });
  if (!verification.valid) {
    return { ...verification, kind: input.kind, path: input.path, candidates: [] };
  }
  if (input.kind !== 'metadata' && input.kind !== 'target') {
    return failSelection(
      'TUF_MIRROR_SELECTION_INVALID',
      'TUF mirror selection kind must be metadata or target.',
    );
  }
  let path: string;
  try {
    path = validateTufMirrorSelectionPath(input.path);
  } catch (error) {
    if (error instanceof TufVerificationError) {
      return failSelection(error.code, error.message);
    }
    throw error;
  }
  const repositoryId = verification.repository_id;
  if (!repositoryId) {
    return failSelection(
      'TUF_MIRRORS_METADATA_INVALID',
      'Verified mirrors metadata is missing its repository binding.',
    );
  }
  let parsed: ParsedMirrors;
  try {
    parsed = parseTufMetadataBytes(input.mirrors, repositoryId, 'mirrors') as ParsedMirrors;
  } catch (error) {
    if (error instanceof TufVerificationError) {
      return failSelection(error.code, error.message);
    }
    throw error;
  }
  const candidates: TufMirrorCandidate[] = [];
  parsed.signed.mirrors.forEach((mirror, index) => {
    const patterns = input.kind === 'target' ? mirror.targetscontent : mirror.metacontent;
    const matchedPattern = patterns.find((pattern) => tufMirrorPatternMatches(pattern, path));
    if (matchedPattern === undefined) return;
    const prefix = input.kind === 'target' ? mirror.targetspath : mirror.metapath;
    candidates.push({
      mirror_index: index,
      urlbase: mirror.urlbase,
      path_prefix: prefix,
      url: joinTufMirrorUrl(mirror.urlbase, prefix, path),
      matched_pattern: matchedPattern,
      ...(mirror.custom !== undefined ? { custom: mirror.custom } : {}),
    });
  });
  if (candidates.length === 0) {
    return failSelection(
      'TUF_MIRROR_NOT_FOUND',
      `No verified mirror advertises ${input.kind} path ${path}.`,
    );
  }
  return {
    ...verification,
    valid: true,
    reason: 'selected',
    kind: input.kind,
    path,
    candidates,
  };
}

export type TufMirrorFetchAttempt = {
  mirror_index: number;
  url: string;
  reason: string;
  http_status?: number;
  message?: string;
};

export type TufMirrorFetchResult = TufMirrorSelectionResult & {
  fetched: boolean;
  url?: string;
  sha256?: string;
  length?: number;
  attempts: TufMirrorFetchAttempt[];
  bytes: Uint8Array;
};

export type TufMirrorFetchInput = {
  root: Uint8Array;
  mirrors: Uint8Array;
  expected_root_sha256: string;
  kind: TufMirrorTargetKind;
  path: string;
  previous_mirrors?: Uint8Array;
  repository_id?: string;
  now?: Date | number | string;
  /** Require every role threshold to be met by valid ML-DSA-44/65/87 signatures alone (default true; false explicitly allows classical signatures). */
  require_pqc?: boolean;
  expected_sha256?: string;
  expected_length?: number;
  max_bytes?: number;
  timeout_ms?: number;
  fetchFn?: typeof fetch;
};

const TUF_MIRROR_FETCH_MAX_BYTES = 16 * 1024 * 1024;
const TUF_MIRROR_FETCH_DEFAULT_MAX_BYTES = 1024 * 1024;
const TUF_MIRROR_FETCH_MAX_TIMEOUT_MS = 60_000;
const TUF_MIRROR_FETCH_DEFAULT_TIMEOUT_MS = 10_000;

class TufMirrorFetchError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'TufMirrorFetchError';
  }
}

function tufMirrorFetchErrorMessage(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  return message.length > 200 ? `${message.slice(0, 200)}...` : message;
}

async function readBoundedTufMirrorBody(
  response: Response,
  maxBytes: number,
  signal: AbortSignal,
): Promise<Uint8Array> {
  if (!response.body) {
    const bytes = new Uint8Array(await response.arrayBuffer());
    if (bytes.byteLength > maxBytes) {
      throw new TufMirrorFetchError(
        'TUF_MIRROR_FETCH_TOO_LARGE',
        `Mirror response exceeds ${maxBytes} bytes.`,
      );
    }
    return bytes;
  }
  const reader = response.body.getReader();
  const abortRead = () => {
    void reader.cancel().catch(() => {
      // Aborting the reader is best-effort; the timeout outcome wins.
    });
  };
  if (signal.aborted) {
    abortRead();
  } else {
    signal.addEventListener('abort', abortRead, { once: true });
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // The size failure below is the authoritative outcome.
        }
        throw new TufMirrorFetchError(
          'TUF_MIRROR_FETCH_TOO_LARGE',
          `Mirror response exceeds ${maxBytes} bytes.`,
        );
      }
      chunks.push(value);
    }
  } finally {
    signal.removeEventListener('abort', abortRead);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

function validateTufMirrorFetchOptions(input: {
  expectedSha256?: string;
  expectedLength?: number;
  maxBytes?: number;
  timeoutMs?: number;
}): {
  ok: true;
  expectedSha256?: string;
  expectedLength?: number;
  maxBytes: number;
  timeoutMs: number;
} | { ok: false; message: string } {
  const maxBytes = input.maxBytes ?? TUF_MIRROR_FETCH_DEFAULT_MAX_BYTES;
  if (
    !Number.isSafeInteger(maxBytes) ||
    maxBytes < 1 ||
    maxBytes > TUF_MIRROR_FETCH_MAX_BYTES
  ) {
    return {
      ok: false,
      message: `TUF mirror fetch maxBytes must be an integer between 1 and ${TUF_MIRROR_FETCH_MAX_BYTES}.`,
    };
  }
  const timeoutMs = input.timeoutMs ?? TUF_MIRROR_FETCH_DEFAULT_TIMEOUT_MS;
  if (
    !Number.isSafeInteger(timeoutMs) ||
    timeoutMs < 1 ||
    timeoutMs > TUF_MIRROR_FETCH_MAX_TIMEOUT_MS
  ) {
    return {
      ok: false,
      message: `TUF mirror fetch timeoutMs must be an integer between 1 and ${TUF_MIRROR_FETCH_MAX_TIMEOUT_MS}.`,
    };
  }
  if (
    input.expectedSha256 !== undefined &&
    (typeof input.expectedSha256 !== 'string' || !SHA256_HEX.test(input.expectedSha256))
  ) {
    return {
      ok: false,
      message: 'TUF mirror fetch expectedSha256 must be 64 lowercase hex characters.',
    };
  }
  if (
    input.expectedLength !== undefined &&
    (!Number.isSafeInteger(input.expectedLength) ||
      input.expectedLength < 0 ||
      input.expectedLength > maxBytes)
  ) {
    return {
      ok: false,
      message: 'TUF mirror fetch expectedLength must be an integer between 0 and maxBytes.',
    };
  }
  return {
    ok: true,
    ...(input.expectedSha256 !== undefined ? { expectedSha256: input.expectedSha256 } : {}),
    ...(input.expectedLength !== undefined ? { expectedLength: input.expectedLength } : {}),
    maxBytes,
    timeoutMs,
  };
}

async function fetchTufMirrorCandidate(input: {
  candidate: TufMirrorCandidate;
  timeoutMs: number;
  maxBytes: number;
  expectedSha256?: string;
  expectedLength?: number;
  fetchFn: typeof fetch;
}): Promise<
  | { ok: true; bytes: Uint8Array; sha256: string; length: number; attempt: TufMirrorFetchAttempt }
  | { ok: false; attempt: TufMirrorFetchAttempt }
> {
  const controller = new AbortController();
  let timedOut = false;
  let rejectOnTimeout: (() => void) | undefined;
  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    rejectOnTimeout = () => reject(new Error('Mirror fetch timed out.'));
  });
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
    rejectOnTimeout?.();
  }, input.timeoutMs);
  const base = { mirror_index: input.candidate.mirror_index, url: input.candidate.url };
  const failed = (
    reason: string,
    message: string,
    httpStatus?: number,
  ): { ok: false; attempt: TufMirrorFetchAttempt } => ({
    ok: false,
    attempt: {
      ...base,
      reason,
      ...(httpStatus !== undefined ? { http_status: httpStatus } : {}),
      message,
    },
  });

  try {
    let response: Response;
    try {
      response = await Promise.race([
        input.fetchFn(input.candidate.url, {
          method: 'GET',
          redirect: 'manual',
          credentials: 'omit',
          signal: controller.signal,
        }),
        timeoutPromise,
      ]);
    } catch (error) {
      if (timedOut) return failed('TUF_MIRROR_FETCH_TIMEOUT', 'Mirror fetch timed out.');
      return failed('TUF_MIRROR_FETCH_NETWORK', tufMirrorFetchErrorMessage(error));
    }

    if (response.status >= 300 && response.status < 400) {
      void response.body?.cancel().catch(() => {
        // Redirect refusal is the authoritative outcome.
      });
      return failed(
        'TUF_MIRROR_FETCH_REDIRECT',
        `Mirror redirect refused (HTTP ${response.status}).`,
        response.status,
      );
    }
    if (response.status !== 200) {
      void response.body?.cancel().catch(() => {
        // HTTP status failure is the authoritative outcome.
      });
      return failed(
        'TUF_MIRROR_FETCH_HTTP_STATUS',
        `Mirror returned HTTP ${response.status}.`,
        response.status,
      );
    }
    const contentLengthHeader = response.headers.get('content-length');
    if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader)) {
      const contentLength = Number(contentLengthHeader);
      if (Number.isFinite(contentLength) && contentLength > input.maxBytes) {
        void response.body?.cancel().catch(() => {
          // The size failure below is the authoritative outcome.
        });
        return failed(
          'TUF_MIRROR_FETCH_TOO_LARGE',
          `Mirror response exceeds ${input.maxBytes} bytes.`,
        );
      }
    }

    let bytes: Uint8Array;
    try {
      bytes = await Promise.race([
        readBoundedTufMirrorBody(response, input.maxBytes, controller.signal),
        timeoutPromise,
      ]);
    } catch (error) {
      if (timedOut) return failed('TUF_MIRROR_FETCH_TIMEOUT', 'Mirror fetch timed out.');
      if (error instanceof TufMirrorFetchError) {
        return failed(error.code, error.message);
      }
      return failed('TUF_MIRROR_FETCH_NETWORK', tufMirrorFetchErrorMessage(error));
    }
    if (timedOut) return failed('TUF_MIRROR_FETCH_TIMEOUT', 'Mirror fetch timed out.');

    const length = bytes.byteLength;
    if (input.expectedLength !== undefined && length !== input.expectedLength) {
      return failed(
        'TUF_MIRROR_FETCH_LENGTH_MISMATCH',
        `Mirror response length ${length} did not match expected ${input.expectedLength}.`,
      );
    }
    const sha256 = createHash('sha256').update(bytes).digest('hex');
    if (input.expectedSha256 !== undefined && sha256 !== input.expectedSha256) {
      return failed(
        'TUF_MIRROR_FETCH_DIGEST_MISMATCH',
        'Mirror response SHA-256 did not match expected digest.',
      );
    }
    return {
      ok: true,
      bytes,
      sha256,
      length,
      attempt: { ...base, reason: 'fetched', http_status: response.status },
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchTufMirrorResource(
  input: TufMirrorFetchInput,
): Promise<TufMirrorFetchResult> {
  const selection = selectTufMirrorCandidates({
    root: input.root,
    mirrors: input.mirrors,
    expected_root_sha256: input.expected_root_sha256,
    kind: input.kind,
    path: input.path,
    ...(input.previous_mirrors !== undefined ? { previous_mirrors: input.previous_mirrors } : {}),
    ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
    ...(input.now !== undefined ? { now: input.now } : {}),
    ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
  });
  if (!selection.valid) {
    return { ...selection, fetched: false, attempts: [], bytes: new Uint8Array(0) };
  }
  const fetchOptions = validateTufMirrorFetchOptions({
    ...(input.expected_sha256 !== undefined ? { expectedSha256: input.expected_sha256 } : {}),
    ...(input.expected_length !== undefined ? { expectedLength: input.expected_length } : {}),
    ...(input.max_bytes !== undefined ? { maxBytes: input.max_bytes } : {}),
    ...(input.timeout_ms !== undefined ? { timeoutMs: input.timeout_ms } : {}),
  });
  if (!fetchOptions.ok) {
    return {
      ...selection,
      valid: false,
      reason: 'TUF_MIRROR_FETCH_INVALID',
      message: fetchOptions.message,
      fetched: false,
      attempts: [],
      bytes: new Uint8Array(0),
    };
  }
  const fetchFn = input.fetchFn ?? globalThis.fetch;
  if (typeof fetchFn !== 'function') {
    return {
      ...selection,
      valid: false,
      reason: 'TUF_MIRROR_FETCH_INVALID',
      message: 'TUF mirror fetch requires a fetch implementation.',
      fetched: false,
      attempts: [],
      bytes: new Uint8Array(0),
    };
  }

  const attempts: TufMirrorFetchAttempt[] = [];
  const deadline = performance.now() + fetchOptions.timeoutMs;
  for (let index = 0; index < selection.candidates.length; index += 1) {
    const candidate = selection.candidates[index]!;
    const remaining = deadline - performance.now();
    if (index > 0 && remaining <= 0) break;
    const outcome = await fetchTufMirrorCandidate({
      candidate,
      timeoutMs: index === 0 ? Math.max(1, remaining) : remaining,
      maxBytes: fetchOptions.maxBytes,
      ...(fetchOptions.expectedSha256 !== undefined
        ? { expectedSha256: fetchOptions.expectedSha256 }
        : {}),
      ...(fetchOptions.expectedLength !== undefined
        ? { expectedLength: fetchOptions.expectedLength }
        : {}),
      fetchFn,
    });
    attempts.push(outcome.attempt);
    if (outcome.ok) {
      return {
        ...selection,
        valid: true,
        reason: 'fetched',
        fetched: true,
        url: candidate.url,
        sha256: outcome.sha256,
        length: outcome.length,
        attempts,
        bytes: outcome.bytes,
      };
    }
  }
  return {
    ...selection,
    valid: false,
    reason: 'TUF_MIRROR_FETCH_FAILED',
    message: 'All mirror candidates failed.',
    fetched: false,
    attempts,
    bytes: new Uint8Array(0),
  };
}

export type TufSnapshotChecks = {
  root_sha256_matches: boolean;
  root_threshold_verified: boolean;
  root_not_expired: boolean;
  snapshot_role_configured: boolean;
  snapshot_threshold_verified: boolean;
  root_binding_verified: boolean;
  snapshot_expiry_within_root: boolean;
  not_expired: boolean;
  version_progression_verified: boolean | null;
  targets_binding_verified: boolean | null;
  delegated_bindings_verified: boolean | null;
};

export type TufSnapshotVerification = {
  valid: boolean;
  role: 'snapshot';
  reason: string;
  message?: string;
  repository_id?: string;
  version?: number;
  root_version?: number;
  root_sha256: string;
  document_sha256: string;
  signed_sha256?: string;
  expires?: string;
  threshold?: number;
  valid_signature_count?: number;
  signature_checks?: TufSignatureVerdict[];
  checks: TufSnapshotChecks;
};

export type TufTimestampChecks = {
  root_sha256_matches: boolean;
  root_threshold_verified: boolean;
  root_not_expired: boolean;
  timestamp_role_configured: boolean;
  timestamp_threshold_verified: boolean;
  root_binding_verified: boolean;
  timestamp_expiry_within_root: boolean;
  timestamp_expiry_within_snapshot: boolean | null;
  snapshot_binding_verified: boolean | null;
  not_expired: boolean;
  version_progression_verified: boolean | null;
};

export type TufTimestampVerification = {
  valid: boolean;
  role: 'timestamp';
  reason: string;
  message?: string;
  repository_id?: string;
  version?: number;
  root_version?: number;
  root_sha256: string;
  document_sha256: string;
  signed_sha256?: string;
  expires?: string;
  threshold?: number;
  valid_signature_count?: number;
  signature_checks?: TufSignatureVerdict[];
  checks: TufTimestampChecks;
};

export function verifyTufSnapshotMetadata(input: {
  root: Uint8Array;
  snapshot: Uint8Array;
  expected_root_sha256: string;
  targets?: Uint8Array;
  delegated_roles?: Record<string, Uint8Array>;
  previous_snapshot?: Uint8Array;
  repository_id?: string;
  now?: Date | number | string;
  /** Require every role threshold to be met by valid ML-DSA-44/65/87 signatures alone (default true; false explicitly allows classical signatures). */
  require_pqc?: boolean;
}): TufSnapshotVerification {
  const result: TufSnapshotVerification = {
    valid: false,
    role: 'snapshot',
    reason: 'TUF_VERIFICATION_FAILED',
    root_sha256: '',
    document_sha256: '',
    checks: {
      root_sha256_matches: false,
      root_threshold_verified: false,
      root_not_expired: false,
      snapshot_role_configured: false,
      snapshot_threshold_verified: false,
      root_binding_verified: false,
      snapshot_expiry_within_root: false,
      not_expired: false,
      version_progression_verified: null,
      targets_binding_verified: null,
      delegated_bindings_verified: null,
    },
  };
  try {
    const rootBytes = input.root;
    const snapshotBytes = input.snapshot;
    const rootSha = sha256Hex(rootBytes);
    const documentSha = sha256Hex(snapshotBytes);
    result.root_sha256 = rootSha;
    result.document_sha256 = documentSha;

    if (!SHA256_HEX.test(input.expected_root_sha256)) {
      fail(
        'TUF_ROOT_SHA256_INVALID',
        'Expected root SHA-256 must be 64 lowercase hex characters.',
      );
    }
    result.checks.root_sha256_matches = rootSha === input.expected_root_sha256;
    if (!result.checks.root_sha256_matches) {
      fail('TUF_ROOT_SHA256_MISMATCH', 'Root document does not match the expected SHA-256.');
    }

    const nowMs = resolveNowMs(input.now);
    const root = parseRootMetadataBytes(rootBytes, input.repository_id);
    result.repository_id = root.signed.signet.repository_id;
    result.root_version = root.signed.version;
    const rootVerdict = verifyTufThreshold(
      root.envelope,
      root.signed,
      root.signed.roles.root,
      'root',
      undefined,
      { require_pqc: input.require_pqc },
    );
    result.checks.root_threshold_verified = rootVerdict.verified;
    if (!rootVerdict.verified) {
      fail('TUF_THRESHOLD_NOT_MET', 'TUF root signature threshold was not met.');
    }
    result.checks.root_not_expired = !isTufMetadataExpired(root.signed.expires, nowMs);
    if (!result.checks.root_not_expired) {
      fail('TUF_ROOT_EXPIRED', 'The TUF root metadata is expired.');
    }

    const snapshotRole = root.signed.roles.snapshot;
    result.checks.snapshot_role_configured = Boolean(snapshotRole);
    if (!snapshotRole) {
      fail('TUF_SNAPSHOT_ROLE_NOT_CONFIGURED', 'Root does not configure a snapshot role.');
    }

    const parsed = parseTufMetadataBytes(
      snapshotBytes,
      root.signed.signet.repository_id,
      'snapshot',
    ) as ParsedSnapshot;
    result.version = parsed.signed.version;
    result.signed_sha256 = canonicalSignedSha256(parsed.signed);
    result.expires = parsed.signed.expires;
    result.checks.root_binding_verified =
      parsed.signed.signet.root_version === root.signed.version &&
      parsed.signed.signet.root_sha256 === rootSha;
    if (!result.checks.root_binding_verified) {
      fail(
        'TUF_SNAPSHOT_ROOT_MISMATCH',
        'Snapshot metadata is bound to a different root version or digest.',
      );
    }
    const verdict = verifyTufThreshold(
      parsed.envelope,
      parsed.signed,
      snapshotRole,
      'snapshot',
      root.signed.keys,
      { require_pqc: input.require_pqc },
    );
    result.threshold = verdict.threshold;
    result.valid_signature_count = verdict.valid_key_ids.length;
    result.signature_checks = verdict.signatures;
    result.checks.snapshot_threshold_verified = verdict.verified;
    if (!verdict.verified) {
      fail('TUF_THRESHOLD_NOT_MET', 'TUF snapshot signature threshold was not met.');
    }
    result.checks.not_expired = !isTufMetadataExpired(parsed.signed.expires, nowMs);
    if (!result.checks.not_expired) {
      fail('TUF_METADATA_EXPIRED', 'TUF snapshot metadata is expired.');
    }
    result.checks.snapshot_expiry_within_root =
      expiryMs(parsed.signed.expires) <= expiryMs(root.signed.expires);
    if (!result.checks.snapshot_expiry_within_root) {
      fail(
        'TUF_SNAPSHOT_EXPIRY_INVALID',
        'Snapshot metadata cannot outlive its signing root.',
      );
    }

    if (input.previous_snapshot !== undefined) {
      const previous = parseTufMetadataBytes(
        input.previous_snapshot,
        root.signed.signet.repository_id,
        'snapshot',
      ) as ParsedSnapshot;
      result.checks.version_progression_verified =
        parsed.signed.version === previous.signed.version + 1;
      if (!result.checks.version_progression_verified) {
        fail('TUF_VERSION_ROLLBACK', 'TUF snapshot versions must advance by exactly one.');
      }
    }

    if (input.targets !== undefined) {
      const targetsBytes = input.targets;
      const targets = parseTufMetadataBytes(
        targetsBytes,
        root.signed.signet.repository_id,
        'targets',
      ) as ParsedTargets;
      if (targets.signed.signet.role_name !== undefined) {
        result.checks.targets_binding_verified = false;
        fail(
          'TUF_TARGETS_ROLE_MISMATCH',
          'Supplied top-level targets metadata must not declare a Signet role_name.',
        );
      }
      const targetsMeta = parsed.signed.meta['targets.json'];
      result.checks.targets_binding_verified =
        targetsMeta.version === targets.signed.version &&
        targetsMeta.length === targetsBytes.byteLength &&
        targetsMeta.hashes.sha256 === sha256Hex(targetsBytes);
      if (!result.checks.targets_binding_verified) {
        fail(
          'TUF_SNAPSHOT_TARGETS_MISMATCH',
          'Snapshot metadata is not bound to the supplied targets version, length, and digest.',
        );
      }
    }

    if (
      input.delegated_roles !== undefined &&
      Object.keys(input.delegated_roles).length > 0
    ) {
      let verified = true;
      for (const [roleName, document] of Object.entries(input.delegated_roles)) {
        if (!isValidTufDelegatedRoleName(roleName)) {
          fail(
            'TUF_DELEGATION_ROLE_INVALID',
            'Delegated targets role name must be a valid delegated role name and not a top-level role.',
          );
        }
        const roleBytes = document;
        const role = parseTufMetadataBytes(
          roleBytes,
          root.signed.signet.repository_id,
          'targets',
        ) as ParsedTargets;
        if (role.signed.signet.role_name !== roleName) {
          result.checks.delegated_bindings_verified = false;
          fail(
            'TUF_DELEGATED_ROLE_MISMATCH',
            `Delegated targets metadata role_name must match delegated role ${roleName}.`,
          );
        }
        const meta = parsed.signed.meta[`${roleName}.json`];
        if (
          !meta ||
          meta.version !== role.signed.version ||
          meta.length !== roleBytes.byteLength ||
          meta.hashes.sha256 !== sha256Hex(roleBytes)
        ) {
          verified = false;
          break;
        }
      }
      result.checks.delegated_bindings_verified = verified;
      if (!verified) {
        fail(
          'TUF_SNAPSHOT_DELEGATED_MISMATCH',
          'Snapshot metadata is not bound to the supplied delegated targets metadata.',
        );
      }
    }

    result.valid = true;
    result.reason = 'verified';
    return result;
  } catch (error) {
    if (error instanceof TufVerificationError) {
      result.reason = error.code;
      result.message = error.message;
      return result;
    }
    throw error;
  }
}

export function verifyTufTimestampMetadata(input: {
  root: Uint8Array;
  timestamp: Uint8Array;
  expected_root_sha256: string;
  snapshot?: Uint8Array;
  previous_timestamp?: Uint8Array;
  repository_id?: string;
  now?: Date | number | string;
  /** Require every role threshold to be met by valid ML-DSA-44/65/87 signatures alone (default true; false explicitly allows classical signatures). */
  require_pqc?: boolean;
}): TufTimestampVerification {
  const result: TufTimestampVerification = {
    valid: false,
    role: 'timestamp',
    reason: 'TUF_VERIFICATION_FAILED',
    root_sha256: '',
    document_sha256: '',
    checks: {
      root_sha256_matches: false,
      root_threshold_verified: false,
      root_not_expired: false,
      timestamp_role_configured: false,
      timestamp_threshold_verified: false,
      root_binding_verified: false,
      timestamp_expiry_within_root: false,
      timestamp_expiry_within_snapshot: null,
      snapshot_binding_verified: null,
      not_expired: false,
      version_progression_verified: null,
    },
  };
  try {
    const rootBytes = input.root;
    const timestampBytes = input.timestamp;
    const rootSha = sha256Hex(rootBytes);
    const documentSha = sha256Hex(timestampBytes);
    result.root_sha256 = rootSha;
    result.document_sha256 = documentSha;

    if (!SHA256_HEX.test(input.expected_root_sha256)) {
      fail(
        'TUF_ROOT_SHA256_INVALID',
        'Expected root SHA-256 must be 64 lowercase hex characters.',
      );
    }
    result.checks.root_sha256_matches = rootSha === input.expected_root_sha256;
    if (!result.checks.root_sha256_matches) {
      fail('TUF_ROOT_SHA256_MISMATCH', 'Root document does not match the expected SHA-256.');
    }

    const nowMs = resolveNowMs(input.now);
    const root = parseRootMetadataBytes(rootBytes, input.repository_id);
    result.repository_id = root.signed.signet.repository_id;
    result.root_version = root.signed.version;
    const rootVerdict = verifyTufThreshold(
      root.envelope,
      root.signed,
      root.signed.roles.root,
      'root',
      undefined,
      { require_pqc: input.require_pqc },
    );
    result.checks.root_threshold_verified = rootVerdict.verified;
    if (!rootVerdict.verified) {
      fail('TUF_THRESHOLD_NOT_MET', 'TUF root signature threshold was not met.');
    }
    result.checks.root_not_expired = !isTufMetadataExpired(root.signed.expires, nowMs);
    if (!result.checks.root_not_expired) {
      fail('TUF_ROOT_EXPIRED', 'The TUF root metadata is expired.');
    }

    const timestampRole = root.signed.roles.timestamp;
    result.checks.timestamp_role_configured = Boolean(timestampRole);
    if (!timestampRole) {
      fail('TUF_TIMESTAMP_ROLE_NOT_CONFIGURED', 'Root does not configure a timestamp role.');
    }

    const parsed = parseTufMetadataBytes(
      timestampBytes,
      root.signed.signet.repository_id,
      'timestamp',
    ) as ParsedTimestamp;
    result.version = parsed.signed.version;
    result.signed_sha256 = canonicalSignedSha256(parsed.signed);
    result.expires = parsed.signed.expires;
    result.checks.root_binding_verified =
      parsed.signed.signet.root_version === root.signed.version &&
      parsed.signed.signet.root_sha256 === rootSha;
    if (!result.checks.root_binding_verified) {
      fail(
        'TUF_TIMESTAMP_ROOT_MISMATCH',
        'Timestamp metadata is bound to a different root version or digest.',
      );
    }
    const verdict = verifyTufThreshold(
      parsed.envelope,
      parsed.signed,
      timestampRole,
      'timestamp',
      root.signed.keys,
      { require_pqc: input.require_pqc },
    );
    result.threshold = verdict.threshold;
    result.valid_signature_count = verdict.valid_key_ids.length;
    result.signature_checks = verdict.signatures;
    result.checks.timestamp_threshold_verified = verdict.verified;
    if (!verdict.verified) {
      fail('TUF_THRESHOLD_NOT_MET', 'TUF timestamp signature threshold was not met.');
    }
    result.checks.not_expired = !isTufMetadataExpired(parsed.signed.expires, nowMs);
    if (!result.checks.not_expired) {
      fail('TUF_METADATA_EXPIRED', 'TUF timestamp metadata is expired.');
    }
    result.checks.timestamp_expiry_within_root =
      expiryMs(parsed.signed.expires) <= expiryMs(root.signed.expires);
    if (!result.checks.timestamp_expiry_within_root) {
      fail(
        'TUF_TIMESTAMP_EXPIRY_INVALID',
        'Timestamp metadata cannot outlive its signing root.',
      );
    }

    if (input.snapshot !== undefined) {
      const snapshotBytes = input.snapshot;
      const snapshot = parseTufMetadataBytes(
        snapshotBytes,
        root.signed.signet.repository_id,
        'snapshot',
      ) as ParsedSnapshot;
      result.checks.timestamp_expiry_within_snapshot =
        expiryMs(parsed.signed.expires) <= expiryMs(snapshot.signed.expires);
      if (!result.checks.timestamp_expiry_within_snapshot) {
        fail(
          'TUF_TIMESTAMP_EXPIRY_INVALID',
          'Timestamp metadata cannot outlive its bound snapshot.',
        );
      }
      const snapshotMeta = parsed.signed.meta['snapshot.json'];
      result.checks.snapshot_binding_verified =
        snapshotMeta.version === snapshot.signed.version &&
        snapshotMeta.length === snapshotBytes.byteLength &&
        snapshotMeta.hashes.sha256 === sha256Hex(snapshotBytes);
      if (!result.checks.snapshot_binding_verified) {
        fail(
          'TUF_TIMESTAMP_SNAPSHOT_MISMATCH',
          'Timestamp metadata is not bound to the supplied snapshot version, length, and digest.',
        );
      }
    }

    if (input.previous_timestamp !== undefined) {
      const previous = parseTufMetadataBytes(
        input.previous_timestamp,
        root.signed.signet.repository_id,
        'timestamp',
      ) as ParsedTimestamp;
      result.checks.version_progression_verified =
        parsed.signed.version === previous.signed.version + 1;
      if (!result.checks.version_progression_verified) {
        fail('TUF_VERSION_ROLLBACK', 'TUF timestamp versions must advance by exactly one.');
      }
    }

    result.valid = true;
    result.reason = 'verified';
    return result;
  } catch (error) {
    if (error instanceof TufVerificationError) {
      result.reason = error.code;
      result.message = error.message;
      return result;
    }
    throw error;
  }
}

const SNAPSHOT_USAGE =
  'registry-operator verify tuf-snapshot --root <file> --root-sha256 <hex> --snapshot <file> [--targets <file>] [--delegated-role <name>=<file> ...] [--previous-snapshot <file>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]';
const TIMESTAMP_USAGE =
  'registry-operator verify tuf-timestamp --root <file> --root-sha256 <hex> --timestamp <file> [--snapshot <file>] [--previous-timestamp <file>] [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]';

export async function runVerifyTufSnapshotCommand(
  args: TufVerifyCliArgs,
  options: RunTufVerifyCommandOptions = {},
): Promise<TufSnapshotVerification> {
  const rootPath = requireStringArg(args, 'root', SNAPSHOT_USAGE);
  const expectedRootSha256 = requireSha256Arg(args, 'root-sha256', SNAPSHOT_USAGE);
  const snapshotPath = requireStringArg(args, 'snapshot', SNAPSHOT_USAGE);
  const targetsPath = readOptionalStringArg(args, 'targets', SNAPSHOT_USAGE);
  const delegatedRoles = await readDelegatedRoleArgs(args, SNAPSHOT_USAGE);
  const previousSnapshotPath = readOptionalStringArg(
    args,
    'previous-snapshot',
    SNAPSHOT_USAGE,
  );
  const repositoryId = readOptionalRepositoryIdArg(args, SNAPSHOT_USAGE);
  const now = readOptionalNowArg(args, SNAPSHOT_USAGE);
  const requirePqc = readTufRequirePqcFlag(args, SNAPSHOT_USAGE);
  const root = await readInputFile(rootPath, 'root');
  const snapshot = await readInputFile(snapshotPath, 'snapshot');
  const targets =
    targetsPath !== undefined ? await readInputFile(targetsPath, 'targets') : undefined;
  const previousSnapshot =
    previousSnapshotPath !== undefined
      ? await readInputFile(previousSnapshotPath, 'previous-snapshot')
      : undefined;

  const result = verifyTufSnapshotMetadata({
    root,
    snapshot,
    expected_root_sha256: expectedRootSha256,
    ...(targets !== undefined ? { targets } : {}),
    ...(delegatedRoles !== undefined ? { delegated_roles: delegatedRoles } : {}),
    ...(previousSnapshot !== undefined ? { previous_snapshot: previousSnapshot } : {}),
    ...(repositoryId !== undefined ? { repository_id: repositoryId } : {}),
    ...(now !== undefined ? { now } : {}),
    require_pqc: requirePqc,
  });
  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  if (!result.valid) {
    throw new Error(`TUF snapshot verification failed: ${result.reason}`);
  }
  return result;
}

export async function runVerifyTufTimestampCommand(
  args: TufVerifyCliArgs,
  options: RunTufVerifyCommandOptions = {},
): Promise<TufTimestampVerification> {
  const rootPath = requireStringArg(args, 'root', TIMESTAMP_USAGE);
  const expectedRootSha256 = requireSha256Arg(args, 'root-sha256', TIMESTAMP_USAGE);
  const timestampPath = requireStringArg(args, 'timestamp', TIMESTAMP_USAGE);
  const snapshotPath = readOptionalStringArg(args, 'snapshot', TIMESTAMP_USAGE);
  const previousTimestampPath = readOptionalStringArg(
    args,
    'previous-timestamp',
    TIMESTAMP_USAGE,
  );
  const repositoryId = readOptionalRepositoryIdArg(args, TIMESTAMP_USAGE);
  const now = readOptionalNowArg(args, TIMESTAMP_USAGE);
  const requirePqc = readTufRequirePqcFlag(args, TIMESTAMP_USAGE);
  const root = await readInputFile(rootPath, 'root');
  const timestamp = await readInputFile(timestampPath, 'timestamp');
  const snapshot =
    snapshotPath !== undefined ? await readInputFile(snapshotPath, 'snapshot') : undefined;
  const previousTimestamp =
    previousTimestampPath !== undefined
      ? await readInputFile(previousTimestampPath, 'previous-timestamp')
      : undefined;

  const result = verifyTufTimestampMetadata({
    root,
    timestamp,
    expected_root_sha256: expectedRootSha256,
    ...(snapshot !== undefined ? { snapshot } : {}),
    ...(previousTimestamp !== undefined ? { previous_timestamp: previousTimestamp } : {}),
    ...(repositoryId !== undefined ? { repository_id: repositoryId } : {}),
    ...(now !== undefined ? { now } : {}),
    require_pqc: requirePqc,
  });
  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  if (!result.valid) {
    throw new Error(`TUF timestamp verification failed: ${result.reason}`);
  }
  return result;
}

const CLIENT_STATE_USAGE =
  'registry-operator verify tuf-client-state --root <file> --root-sha256 <hex> --state <file> [--repository-id <id>] [--now YYYY-MM-DDTHH:MM:SSZ] [--allow-classical]';

export async function runVerifyTufClientStateCommand(
  args: TufVerifyCliArgs,
  options: RunTufVerifyCommandOptions = {},
): Promise<TufClientStateVerification> {
  const rootPath = requireStringArg(args, 'root', CLIENT_STATE_USAGE);
  const expectedRootSha256 = requireSha256Arg(args, 'root-sha256', CLIENT_STATE_USAGE);
  const statePath = requireStringArg(args, 'state', CLIENT_STATE_USAGE);
  const repositoryId = readOptionalRepositoryIdArg(args, CLIENT_STATE_USAGE);
  const now = readOptionalNowArg(args, CLIENT_STATE_USAGE);
  const requirePqc = readTufRequirePqcFlag(args, CLIENT_STATE_USAGE);
  const root = await readInputFile(rootPath, 'root');
  const state = await readInputFile(statePath, 'state');

  const result = verifyTufClientState({
    root,
    state,
    expected_root_sha256: expectedRootSha256,
    ...(repositoryId !== undefined ? { repository_id: repositoryId } : {}),
    ...(now !== undefined ? { now } : {}),
    require_pqc: requirePqc,
  });
  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  if (!result.valid) {
    throw new Error(`TUF client state verification failed: ${result.reason}`);
  }
  return result;
}

export type TufSyncedMetadataDocument = {
  path: string;
  url: string;
  sha256: string;
  length: number;
  attempts: TufMirrorFetchAttempt[];
  bytes: Uint8Array;
};

export type TufMetadataSyncResult = {
  valid: boolean;
  reason: string;
  message?: string;
  root_sha256: string;
  root_version?: number;
  repository_id?: string;
  consistent_snapshot?: boolean;
  failed_path?: string;
  timestamp?: TufSyncedMetadataDocument;
  snapshot?: TufSyncedMetadataDocument;
  targets?: TufSyncedMetadataDocument;
  delegated?: Record<string, TufSyncedMetadataDocument>;
  verification?: TufTargetsVerification;
  attempts: TufMirrorFetchAttempt[];
};

export type TufMetadataSyncInput = {
  root: Uint8Array;
  mirrors: Uint8Array;
  expected_root_sha256: string;
  previous_mirrors?: Uint8Array;
  previous_targets?: Uint8Array;
  previous_snapshot?: Uint8Array;
  previous_timestamp?: Uint8Array;
  previous_delegated_roles?: Record<string, Uint8Array>;
  repository_id?: string;
  now?: Date | number | string;
  /** Require every role threshold to be met by valid ML-DSA-44/65/87 signatures alone (default true; false explicitly allows classical signatures). */
  require_pqc?: boolean;
  max_bytes?: number;
  timeout_ms?: number;
  fetchFn?: typeof fetch;
};

export async function fetchTufVerifiedMetadata(
  input: TufMetadataSyncInput,
): Promise<TufMetadataSyncResult> {
  const rootVerification = verifyTufRootMetadata({
    root: input.root,
    expected_sha256: input.expected_root_sha256,
    ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
    ...(input.now !== undefined ? { now: input.now } : {}),
    ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
  });
  const base: TufMetadataSyncResult = {
    valid: false,
    reason: rootVerification.reason,
    root_sha256: rootVerification.document_sha256,
    ...(rootVerification.message !== undefined ? { message: rootVerification.message } : {}),
    ...(rootVerification.version !== undefined ? { root_version: rootVerification.version } : {}),
    ...(rootVerification.repository_id !== undefined
      ? { repository_id: rootVerification.repository_id }
      : {}),
    consistent_snapshot: rootVerification.consistent_snapshot,
    attempts: [],
  };
  if (!rootVerification.valid) return base;

  const rootBytes = input.root;
  const root = parseRootMetadataBytes(rootBytes, input.repository_id);
  const fetchOptions = validateTufMirrorFetchOptions({
    ...(input.max_bytes !== undefined ? { maxBytes: input.max_bytes } : {}),
    ...(input.timeout_ms !== undefined ? { timeoutMs: input.timeout_ms } : {}),
  });
  if (!fetchOptions.ok) {
    return {
      ...base,
      reason: 'TUF_METADATA_SYNC_INVALID',
      message: fetchOptions.message,
    };
  }
  const fetchFn = input.fetchFn ?? globalThis.fetch;
  if (typeof fetchFn !== 'function') {
    return {
      ...base,
      reason: 'TUF_METADATA_SYNC_INVALID',
      message: 'TUF metadata sync requires a fetch implementation.',
    };
  }

  const attempts: TufMirrorFetchAttempt[] = [];
  const deadline = performance.now() + fetchOptions.timeoutMs;
  const fail = (
    reason: string,
    message?: string,
    failedPath?: string,
  ): TufMetadataSyncResult => ({
    ...base,
    valid: false,
    reason,
    ...(message !== undefined ? { message } : {}),
    ...(failedPath !== undefined ? { failed_path: failedPath } : {}),
    attempts,
  });

  const fetchDocument = async (
    path: string,
    expected?: { length: number; sha256: string },
  ): Promise<
    | { ok: true; document: TufSyncedMetadataDocument }
    | { ok: false; failure: TufMetadataSyncResult }
  > => {
    const remaining = deadline - performance.now();
    if (remaining <= 0) {
      return {
        ok: false,
        failure: fail(
          'TUF_METADATA_SYNC_TIMEOUT',
          `Metadata sync timed out before fetching ${path}.`,
          path,
        ),
      };
    }
    const fetchTimeoutMs = Math.min(
      fetchOptions.timeoutMs,
      Math.max(1, Math.ceil(remaining)),
    );
    const fetched = await fetchTufMirrorResource({
      root: input.root,
      mirrors: input.mirrors,
      expected_root_sha256: input.expected_root_sha256,
      kind: 'metadata',
      path,
      ...(input.previous_mirrors !== undefined ? { previous_mirrors: input.previous_mirrors } : {}),
      ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
      ...(input.now !== undefined ? { now: input.now } : {}),
      ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
      ...(expected !== undefined
        ? { expected_length: expected.length, expected_sha256: expected.sha256 }
        : {}),
      max_bytes: fetchOptions.maxBytes,
      timeout_ms: fetchTimeoutMs,
      fetchFn,
    });
    attempts.push(...fetched.attempts);
    if (
      !fetched.valid ||
      !fetched.fetched ||
      fetched.url === undefined ||
      fetched.sha256 === undefined ||
      fetched.length === undefined
    ) {
      return {
        ok: false,
        failure: fail(
          fetched.reason,
          fetched.message ?? `Failed to fetch metadata ${path}.`,
          path,
        ),
      };
    }
    return {
      ok: true,
      document: {
        path,
        url: fetched.url,
        sha256: fetched.sha256,
        length: fetched.length,
        attempts: [...fetched.attempts],
        bytes: fetched.bytes,
      },
    };
  };

  const hasChainRoles = Boolean(root.signed.roles.snapshot && root.signed.roles.timestamp);
  if (!hasChainRoles) {
    if (rootVerification.consistent_snapshot) {
      return fail(
        'TUF_METADATA_SYNC_REQUIRES_SNAPSHOT_ROLES',
        'Consistent-snapshot roots require paired snapshot and timestamp roles for metadata sync.',
      );
    }
    const targets = await fetchDocument('targets.json');
    if (!targets.ok) return targets.failure;
    if (performance.now() >= deadline) {
      return fail(
        'TUF_METADATA_SYNC_TIMEOUT',
        'Metadata sync timed out before verifying targets.json.',
        targets.document.path,
      );
    }
    const verification = verifyTufTargetsMetadata({
      root: input.root,
      targets: targets.document.bytes,
      expected_root_sha256: input.expected_root_sha256,
      ...(input.previous_targets !== undefined ? { previous_targets: input.previous_targets } : {}),
      ...(input.previous_snapshot !== undefined ? { previous_snapshot: input.previous_snapshot } : {}),
      ...(input.previous_timestamp !== undefined
        ? { previous_timestamp: input.previous_timestamp }
        : {}),
      ...(input.previous_delegated_roles !== undefined
        ? { previous_delegated_roles: input.previous_delegated_roles }
        : {}),
      ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
      ...(input.now !== undefined ? { now: input.now } : {}),
      ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
    });
    if (!verification.valid) {
      return {
        ...fail(
          verification.reason,
          verification.message ?? 'Targets metadata verification failed.',
          targets.document.path,
        ),
        verification,
      };
    }
    return {
      ...base,
      valid: true,
      reason: 'synced',
      targets: targets.document,
      verification,
      attempts,
    };
  }

  const timestamp = await fetchDocument('timestamp.json');
  if (!timestamp.ok) return timestamp.failure;
  const timestampInitial = verifyTufTimestampMetadata({
    root: input.root,
    timestamp: timestamp.document.bytes,
    expected_root_sha256: input.expected_root_sha256,
    ...(input.previous_timestamp !== undefined
      ? { previous_timestamp: input.previous_timestamp }
      : {}),
    ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
    ...(input.now !== undefined ? { now: input.now } : {}),
    ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
  });
  if (!timestampInitial.valid) {
    return fail(
      timestampInitial.reason,
      timestampInitial.message ?? 'Timestamp metadata verification failed.',
      timestamp.document.path,
    );
  }
  const repository_id = root.signed.signet.repository_id;
  const parsedTimestamp = parseTufMetadataBytes(
    timestamp.document.bytes,
    repository_id,
    'timestamp',
  ) as ParsedTimestamp;
  const snapshotMeta = parsedTimestamp.signed.meta['snapshot.json'];
  const snapshotPath = rootVerification.consistent_snapshot
    ? `${snapshotMeta.version}.snapshot.json`
    : 'snapshot.json';
  const snapshot = await fetchDocument(snapshotPath, {
    length: snapshotMeta.length,
    sha256: snapshotMeta.hashes.sha256,
  });
  if (!snapshot.ok) return snapshot.failure;
  const snapshotVerification = verifyTufSnapshotMetadata({
    root: input.root,
    snapshot: snapshot.document.bytes,
    expected_root_sha256: input.expected_root_sha256,
    ...(input.previous_snapshot !== undefined ? { previous_snapshot: input.previous_snapshot } : {}),
    ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
    ...(input.now !== undefined ? { now: input.now } : {}),
    ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
  });
  if (!snapshotVerification.valid) {
    return fail(
      snapshotVerification.reason,
      snapshotVerification.message ?? 'Snapshot metadata verification failed.',
      snapshot.document.path,
    );
  }
  const timestampBound = verifyTufTimestampMetadata({
    root: input.root,
    timestamp: timestamp.document.bytes,
    snapshot: snapshot.document.bytes,
    expected_root_sha256: input.expected_root_sha256,
    ...(input.previous_timestamp !== undefined
      ? { previous_timestamp: input.previous_timestamp }
      : {}),
    ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
    ...(input.now !== undefined ? { now: input.now } : {}),
    ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
  });
  if (!timestampBound.valid) {
    return fail(
      timestampBound.reason,
      timestampBound.message ?? 'Timestamp metadata verification failed.',
      timestamp.document.path,
    );
  }

  const parsedSnapshot = parseTufMetadataBytes(
    snapshot.document.bytes,
    repository_id,
    'snapshot',
  ) as ParsedSnapshot;
  const targetsMeta = parsedSnapshot.signed.meta['targets.json'];
  const targetsPath = rootVerification.consistent_snapshot
    ? `${targetsMeta.version}.targets.json`
    : 'targets.json';
  const targets = await fetchDocument(targetsPath, {
    length: targetsMeta.length,
    sha256: targetsMeta.hashes.sha256,
  });
  if (!targets.ok) return targets.failure;

  const delegatedEntries = Object.entries(parsedSnapshot.signed.meta)
    .filter(([name]) => name !== 'targets.json')
    .map(([name, meta]) => ({
      roleName: name.slice(0, -'.json'.length),
      version: meta.version,
      length: meta.length,
      sha256: meta.hashes.sha256,
    }))
    .sort((left, right) =>
      left.roleName < right.roleName ? -1 : left.roleName > right.roleName ? 1 : 0,
    );
  const delegated: Record<string, TufSyncedMetadataDocument> = {};
  const delegatedBytes: Record<string, Uint8Array> = {};
  for (const entry of delegatedEntries) {
    const path = rootVerification.consistent_snapshot
      ? `${entry.version}.${entry.roleName}.json`
      : `${entry.roleName}.json`;
    const fetched = await fetchDocument(path, {
      length: entry.length,
      sha256: entry.sha256,
    });
    if (!fetched.ok) return fetched.failure;
    delegated[entry.roleName] = fetched.document;
    delegatedBytes[entry.roleName] = fetched.document.bytes;
  }

  if (performance.now() >= deadline) {
    return fail(
      'TUF_METADATA_SYNC_TIMEOUT',
      'Metadata sync timed out before verifying the metadata bundle.',
      targets.document.path,
    );
  }
  const verification = verifyTufTargetsMetadata({
    root: input.root,
    targets: targets.document.bytes,
    snapshot: snapshot.document.bytes,
    timestamp: timestamp.document.bytes,
    expected_root_sha256: input.expected_root_sha256,
    ...(input.previous_targets !== undefined ? { previous_targets: input.previous_targets } : {}),
    ...(input.previous_snapshot !== undefined ? { previous_snapshot: input.previous_snapshot } : {}),
    ...(input.previous_timestamp !== undefined
      ? { previous_timestamp: input.previous_timestamp }
      : {}),
    ...(Object.keys(delegatedBytes).length > 0 ? { delegated_roles: delegatedBytes } : {}),
    ...(input.previous_delegated_roles !== undefined
      ? { previous_delegated_roles: input.previous_delegated_roles }
      : {}),
    ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
    ...(input.now !== undefined ? { now: input.now } : {}),
    ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
  });
  if (!verification.valid) {
    return {
      ...fail(
        verification.reason,
        verification.message ?? 'Metadata bundle verification failed.',
      ),
      verification,
    };
  }
  return {
    ...base,
    valid: true,
    reason: 'synced',
    timestamp: timestamp.document,
    snapshot: snapshot.document,
    targets: targets.document,
    ...(Object.keys(delegated).length > 0 ? { delegated } : {}),
    verification,
    attempts,
  };
}

export type TufVerifiedTargetDocument = {
  path: string;
  url: string;
  sha256: string;
  length: number;
  attempts: TufMirrorFetchAttempt[];
  bytes: Uint8Array;
};

export type TufVerifiedTargetResult = {
  valid: boolean;
  reason: string;
  message?: string;
  root_sha256: string;
  root_version?: number;
  repository_id?: string;
  consistent_snapshot?: boolean;
  target_path: string;
  targets_role?: string;
  targets_version?: number;
  target_sha256?: string;
  length?: number;
  failed_path?: string;
  document?: TufVerifiedTargetDocument;
  metadata?: TufMetadataSyncResult;
  attempts: TufMirrorFetchAttempt[];
};

export type TufVerifiedTargetInput = TufMetadataSyncInput & {
  target_path: string;
};

function tufSegmentPatternMatches(pattern: string, value: string): boolean {
  let patternIndex = 0;
  let valueIndex = 0;
  let starIndex = -1;
  let starValueIndex = 0;
  while (valueIndex < value.length) {
    const patternCharacter = pattern[patternIndex];
    if (
      patternIndex < pattern.length &&
      (patternCharacter === '?' || patternCharacter === value[valueIndex])
    ) {
      patternIndex += 1;
      valueIndex += 1;
    } else if (patternIndex < pattern.length && patternCharacter === '*') {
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

function tufDelegationRoleMatchesPath(role: TufDelegationRole, targetPath: string): boolean {
  if (role.paths !== undefined) {
    return role.paths.some((pattern) => tufDelegationPathMatches(pattern, targetPath));
  }
  if (role.path_hash_prefixes !== undefined) {
    const digest = sha256Hex(targetPath);
    return role.path_hash_prefixes.some((prefix) => digest.startsWith(prefix));
  }
  return false;
}

function resolveVerifiedTufTarget(input: {
  targets: ParsedTargets;
  delegated: Map<string, ParsedTargets>;
  targetPath: string;
}): { record: TufTarget; role: string; version: number } {
  if (Object.prototype.hasOwnProperty.call(input.targets.signed.targets, input.targetPath)) {
    return {
      record: input.targets.signed.targets[input.targetPath]!,
      role: 'targets',
      version: input.targets.signed.version,
    };
  }
  const visited = new Set<string>();
  const search = (
    delegations: TufDelegations | undefined,
    depth: number,
  ): { record: TufTarget; role: string; version: number } | 'terminated' | null => {
    if (!delegations) return null;
    if (depth >= TUF_METADATA_LIMITS.max_delegation_depth) {
      fail(
        'TUF_DELEGATION_DEPTH_EXCEEDED',
        `TUF delegation depth exceeds the limit of ${TUF_METADATA_LIMITS.max_delegation_depth}.`,
      );
    }
    for (const roleDef of delegations.roles) {
      if (!tufDelegationRoleMatchesPath(roleDef, input.targetPath)) continue;
      if (visited.has(roleDef.name)) continue;
      const role = input.delegated.get(roleDef.name);
      if (!role) {
        fail(
          'TUF_DELEGATED_METADATA_NOT_FOUND',
          `Delegated targets metadata was not found for role ${roleDef.name}.`,
        );
      }
      visited.add(roleDef.name);
      if (Object.prototype.hasOwnProperty.call(role.signed.targets, input.targetPath)) {
        return {
          record: role.signed.targets[input.targetPath]!,
          role: roleDef.name,
          version: role.signed.version,
        };
      }
      const nested = search(role.signed.delegations, depth + 1);
      if (nested === 'terminated') return 'terminated';
      if (nested) return nested;
      if (roleDef.terminating) return 'terminated';
    }
    return null;
  };
  const found = search(input.targets.signed.delegations, 0);
  if (!found || found === 'terminated') {
    fail(
      'TUF_TARGET_NOT_FOUND',
      'Target path is not present in current targets metadata.',
    );
  }
  return found;
}

export async function fetchTufVerifiedTarget(
  input: TufVerifiedTargetInput,
): Promise<TufVerifiedTargetResult> {
  const rawTargetPath = (input as { target_path?: unknown }).target_path;
  const targetPathForResult = typeof rawTargetPath === 'string' ? rawTargetPath : '';
  if (typeof rawTargetPath !== 'string') {
    return {
      valid: false,
      reason: 'TUF_TARGET_PATH_INVALID',
      message: 'TUF target path must be a string.',
      root_sha256: '',
      target_path: targetPathForResult,
      attempts: [],
    };
  }
  try {
    assertTargetPath(rawTargetPath);
  } catch (error) {
    if (error instanceof TufVerificationError) {
      return {
        valid: false,
        reason: error.code,
        message: error.message,
        root_sha256: '',
        target_path: targetPathForResult,
        attempts: [],
      };
    }
    throw error;
  }

  const startedAt = performance.now();
  const metadata = await fetchTufVerifiedMetadata(input);
  const metadataContext = {
    root_sha256: metadata.root_sha256,
    ...(metadata.root_version !== undefined ? { root_version: metadata.root_version } : {}),
    ...(metadata.repository_id !== undefined ? { repository_id: metadata.repository_id } : {}),
    ...(metadata.consistent_snapshot !== undefined
      ? { consistent_snapshot: metadata.consistent_snapshot }
      : {}),
  };
  if (!metadata.valid) {
    return {
      valid: false,
      reason: metadata.reason,
      ...(metadata.message !== undefined ? { message: metadata.message } : {}),
      ...(metadata.failed_path !== undefined ? { failed_path: metadata.failed_path } : {}),
      ...metadataContext,
      target_path: targetPathForResult,
      metadata,
      attempts: metadata.attempts,
    };
  }
  const repository_id = metadata.repository_id;
  if (repository_id === undefined || metadata.targets === undefined) {
    return {
      valid: false,
      reason: 'TUF_STATE_INVALID',
      message: 'Verified TUF metadata bundle is missing targets metadata.',
      ...metadataContext,
      target_path: targetPathForResult,
      metadata,
      attempts: metadata.attempts,
    };
  }
  let resolved: { record: TufTarget; role: string; version: number };
  try {
    const targets = parseTufMetadataBytes(
      metadata.targets.bytes,
      repository_id,
      'targets',
    ) as ParsedTargets;
    const delegated = new Map<string, ParsedTargets>();
    for (const [roleName, document] of Object.entries(metadata.delegated ?? {})) {
      delegated.set(
        roleName,
        parseTufMetadataBytes(document.bytes, repository_id, 'targets') as ParsedTargets,
      );
    }
    resolved = resolveVerifiedTufTarget({
      targets,
      delegated,
      targetPath: rawTargetPath,
    });
  } catch (error) {
    if (error instanceof TufVerificationError) {
      return {
        valid: false,
        reason: error.code,
        message: error.message,
        ...metadataContext,
        target_path: targetPathForResult,
        metadata,
        attempts: metadata.attempts,
      };
    }
    throw error;
  }
  const targetFilename = metadata.consistent_snapshot
    ? tufConsistentTargetFilename(resolved.record.hashes.sha256, rawTargetPath)
    : rawTargetPath;
  const targetFields = {
    targets_role: resolved.role,
    targets_version: resolved.version,
    target_sha256: resolved.record.hashes.sha256,
    length: resolved.record.length,
  };
  const totalTimeoutMs = input.timeout_ms ?? 10_000;
  const remaining = totalTimeoutMs - (performance.now() - startedAt);
  if (remaining <= 0) {
    return {
      valid: false,
      reason: 'TUF_TARGET_FETCH_TIMEOUT',
      message: 'Verified target fetch timed out before downloading target content.',
      failed_path: targetFilename,
      ...metadataContext,
      target_path: targetPathForResult,
      ...targetFields,
      metadata,
      attempts: metadata.attempts,
    };
  }
  const effectiveMaxBytes = input.max_bytes ?? 1024 * 1024;
  if (resolved.record.length > effectiveMaxBytes) {
    return {
      valid: false,
      reason: 'TUF_MIRROR_FETCH_TOO_LARGE',
      message: `Target content length ${resolved.record.length} exceeds max_bytes ${effectiveMaxBytes}.`,
      failed_path: targetFilename,
      ...metadataContext,
      target_path: targetPathForResult,
      ...targetFields,
      metadata,
      attempts: metadata.attempts,
    };
  }
  const fetched = await fetchTufMirrorResource({
    root: input.root,
    mirrors: input.mirrors,
    expected_root_sha256: input.expected_root_sha256,
    kind: 'target',
    path: targetFilename,
    ...(input.previous_mirrors !== undefined ? { previous_mirrors: input.previous_mirrors } : {}),
    ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
    ...(input.now !== undefined ? { now: input.now } : {}),
    ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
    expected_length: resolved.record.length,
    expected_sha256: resolved.record.hashes.sha256,
    max_bytes: effectiveMaxBytes,
    timeout_ms: Math.min(60_000, Math.max(1, Math.ceil(remaining))),
    ...(input.fetchFn ? { fetchFn: input.fetchFn } : {}),
  });
  const attempts = [...metadata.attempts, ...fetched.attempts];
  if (
    !fetched.valid ||
    !fetched.fetched ||
    fetched.url === undefined ||
    fetched.sha256 === undefined ||
    fetched.length === undefined
  ) {
    return {
      valid: false,
      reason: fetched.reason,
      ...(fetched.message !== undefined ? { message: fetched.message } : {}),
      failed_path: targetFilename,
      ...metadataContext,
      target_path: targetPathForResult,
      ...targetFields,
      metadata,
      attempts,
    };
  }
  return {
    valid: true,
    reason: 'fetched',
    ...metadataContext,
    target_path: targetPathForResult,
    ...targetFields,
    document: {
      path: targetFilename,
      url: fetched.url,
      sha256: fetched.sha256,
      length: fetched.length,
      attempts: [...fetched.attempts],
      bytes: fetched.bytes,
    },
    metadata,
    attempts,
  };
}

export type TufVerifiedTargetEntry = {
  target_path: string;
  valid: boolean;
  reason: string;
  message?: string;
  targets_role?: string;
  targets_version?: number;
  target_sha256?: string;
  length?: number;
  failed_path?: string;
  document?: TufVerifiedTargetDocument;
  attempts: TufMirrorFetchAttempt[];
};

export type TufVerifiedTargetsResult = {
  valid: boolean;
  reason: string;
  message?: string;
  root_sha256: string;
  root_version?: number;
  repository_id?: string;
  consistent_snapshot?: boolean;
  target_paths: string[];
  targets: TufVerifiedTargetEntry[];
  failed_path?: string;
  failed_target_path?: string;
  metadata?: TufMetadataSyncResult;
  attempts: TufMirrorFetchAttempt[];
};

export type TufVerifiedTargetsInput = TufMetadataSyncInput & {
  target_paths: string[];
};

const TUF_TARGET_BATCH_MAX_PATHS = 32;

function validateTufTargetBatchPaths(value: unknown): {
  ok: true;
  paths: string[];
} | {
  ok: false;
  reason: string;
  message: string;
} {
  if (
    !Array.isArray(value) ||
    value.length < 1 ||
    value.length > TUF_TARGET_BATCH_MAX_PATHS
  ) {
    return {
      ok: false,
      reason: 'TUF_TARGET_PATHS_INVALID',
      message: `target_paths must contain between 1 and ${TUF_TARGET_BATCH_MAX_PATHS} target paths.`,
    };
  }
  const paths: string[] = [];
  const seen = new Set<string>();
  const seenCaseInsensitive = new Set<string>();
  for (let index = 0; index < value.length; index += 1) {
    const entry = value[index];
    if (typeof entry !== 'string' || entry.length === 0) {
      return {
        ok: false,
        reason: 'TUF_TARGET_PATHS_INVALID',
        message: `target_paths[${index}] must be a non-empty string.`,
      };
    }
    if (seen.has(entry)) {
      return {
        ok: false,
        reason: 'TUF_TARGET_PATHS_INVALID',
        message: `target_paths must not contain duplicate paths.`,
      };
    }
    const collisionKey = entry.toLowerCase();
    if (seenCaseInsensitive.has(collisionKey)) {
      return {
        ok: false,
        reason: 'TUF_TARGET_PATHS_INVALID',
        message: `target_paths must not contain case-insensitive duplicate paths.`,
      };
    }
    try {
      assertTargetPath(entry);
    } catch (error) {
      if (error instanceof TufVerificationError) {
        return {
          ok: false,
          reason: error.code,
          message: `target_paths[${index}]: ${error.message}`,
        };
      }
      throw error;
    }
    seen.add(entry);
    seenCaseInsensitive.add(collisionKey);
    paths.push(entry);
  }
  const lowerPaths = new Set(paths.map((path) => path.toLowerCase()));
  for (const path of paths) {
    const segments = path.toLowerCase().split('/');
    let prefix = '';
    for (let index = 0; index < segments.length - 1; index += 1) {
      prefix = prefix === '' ? segments[index]! : `${prefix}/${segments[index]!}`;
      if (lowerPaths.has(prefix)) {
        return {
          ok: false,
          reason: 'TUF_TARGET_PATHS_INVALID',
          message: 'targetPaths must not contain file/directory prefix conflicts case-insensitively.',
        };
      }
    }
  }
  return { ok: true, paths };
}

type TufVerifiedTargetsFromMetadataInput = {
  metadata: TufMetadataSyncResult;
  target_paths: string[];
  root: Uint8Array;
  mirrors: Uint8Array;
  expected_root_sha256: string;
  previous_mirrors?: Uint8Array;
  repository_id?: string;
  now?: Date | number | string;
  require_pqc?: boolean;
  max_bytes?: number;
  deadline: number;
  fetchFn?: typeof fetch;
};

async function fetchTufVerifiedTargetsFromMetadata(
  input: TufVerifiedTargetsFromMetadataInput,
): Promise<TufVerifiedTargetsResult> {
  const metadata = input.metadata;
  const metadataContext = {
    root_sha256: metadata.root_sha256,
    ...(metadata.root_version !== undefined ? { root_version: metadata.root_version } : {}),
    ...(metadata.repository_id !== undefined ? { repository_id: metadata.repository_id } : {}),
    ...(metadata.consistent_snapshot !== undefined
      ? { consistent_snapshot: metadata.consistent_snapshot }
      : {}),
  };
  const resultBase: TufVerifiedTargetsResult = {
    valid: false,
    reason: metadata.reason,
    ...(metadata.message !== undefined ? { message: metadata.message } : {}),
    ...metadataContext,
    target_paths: input.target_paths,
    targets: [],
    metadata,
    attempts: metadata.attempts,
  };
  if (!metadata.valid) {
    return {
      ...resultBase,
      valid: false,
      reason: metadata.reason,
      ...(metadata.message !== undefined ? { message: metadata.message } : {}),
      ...(metadata.failed_path !== undefined ? { failed_path: metadata.failed_path } : {}),
    };
  }
  const repositoryId = metadata.repository_id;
  if (repositoryId === undefined || metadata.targets === undefined) {
    return {
      ...resultBase,
      valid: false,
      reason: 'TUF_STATE_INVALID',
      message: 'Verified TUF metadata bundle is missing targets metadata.',
    };
  }
  let resolvedEntries: Array<{
    target_path: string;
    targetFilename: string;
    record: TufTarget;
    role: string;
    version: number;
  }>;
  let resolvingPath: string | undefined;
  try {
    const targets = parseTufMetadataBytes(
      metadata.targets.bytes,
      repositoryId,
      'targets',
    ) as ParsedTargets;
    const delegated = new Map<string, ParsedTargets>();
    for (const [roleName, document] of Object.entries(metadata.delegated ?? {})) {
      delegated.set(
        roleName,
        parseTufMetadataBytes(document.bytes, repositoryId, 'targets') as ParsedTargets,
      );
    }
    resolvedEntries = input.target_paths.map((targetPath) => {
      resolvingPath = targetPath;
      const resolved = resolveVerifiedTufTarget({
        targets,
        delegated,
        targetPath,
      });
      return {
        target_path: targetPath,
        targetFilename: metadata.consistent_snapshot
          ? tufConsistentTargetFilename(resolved.record.hashes.sha256, targetPath)
          : targetPath,
        record: resolved.record,
        role: resolved.role,
        version: resolved.version,
      };
    });
  } catch (error) {
    if (error instanceof TufVerificationError) {
      return {
        ...resultBase,
        valid: false,
        reason: error.code,
        message: error.message,
        ...(resolvingPath !== undefined ? { failed_target_path: resolvingPath } : {}),
      };
    }
    throw error;
  }
  const effectiveMaxBytes = input.max_bytes ?? 1024 * 1024;
  const targets: TufVerifiedTargetEntry[] = [];
  const attempts: TufMirrorFetchAttempt[] = [...metadata.attempts];
  for (const resolved of resolvedEntries) {
    const targetFields = {
      targets_role: resolved.role,
      targets_version: resolved.version,
      target_sha256: resolved.record.hashes.sha256,
      length: resolved.record.length,
    };
    const remaining = input.deadline - performance.now();
    if (remaining <= 0) {
      const message = 'Verified target fetch timed out before downloading target content.';
      targets.push({
        target_path: resolved.target_path,
        valid: false,
        reason: 'TUF_TARGET_FETCH_TIMEOUT',
        message,
        failed_path: resolved.targetFilename,
        ...targetFields,
        attempts: [],
      });
      return {
        ...resultBase,
        valid: false,
        reason: 'TUF_TARGET_FETCH_TIMEOUT',
        message,
        failed_path: resolved.targetFilename,
        failed_target_path: resolved.target_path,
        targets,
        attempts,
      };
    }
    if (resolved.record.length > effectiveMaxBytes) {
      const message = `Target content length ${resolved.record.length} exceeds maxBytes ${effectiveMaxBytes}.`;
      targets.push({
        target_path: resolved.target_path,
        valid: false,
        reason: 'TUF_MIRROR_FETCH_TOO_LARGE',
        message,
        failed_path: resolved.targetFilename,
        ...targetFields,
        attempts: [],
      });
      return {
        ...resultBase,
        valid: false,
        reason: 'TUF_MIRROR_FETCH_TOO_LARGE',
        message,
        failed_path: resolved.targetFilename,
        failed_target_path: resolved.target_path,
        targets,
        attempts,
      };
    }
    const fetched = await fetchTufMirrorResource({
      root: input.root,
      mirrors: input.mirrors,
      expected_root_sha256: input.expected_root_sha256,
      kind: 'target',
      path: resolved.targetFilename,
      ...(input.previous_mirrors !== undefined ? { previous_mirrors: input.previous_mirrors } : {}),
      ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
      ...(input.now !== undefined ? { now: input.now } : {}),
      ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
      expected_length: resolved.record.length,
      expected_sha256: resolved.record.hashes.sha256,
      max_bytes: effectiveMaxBytes,
      timeout_ms: Math.min(60_000, Math.max(1, Math.ceil(remaining))),
      ...(input.fetchFn ? { fetchFn: input.fetchFn } : {}),
    });
    attempts.push(...fetched.attempts);
    const targetAttempts = [...fetched.attempts];
    if (
      !fetched.valid ||
      !fetched.fetched ||
      fetched.url === undefined ||
      fetched.sha256 === undefined ||
      fetched.length === undefined
    ) {
      targets.push({
        target_path: resolved.target_path,
        valid: false,
        reason: fetched.reason,
        ...(fetched.message !== undefined ? { message: fetched.message } : {}),
        failed_path: resolved.targetFilename,
        ...targetFields,
        attempts: targetAttempts,
      });
      return {
        ...resultBase,
        valid: false,
        reason: fetched.reason,
        ...(fetched.message !== undefined ? { message: fetched.message } : {}),
        failed_path: resolved.targetFilename,
        failed_target_path: resolved.target_path,
        targets,
        attempts,
      };
    }
    targets.push({
      target_path: resolved.target_path,
      valid: true,
      reason: 'fetched',
      ...targetFields,
      document: {
        path: resolved.targetFilename,
        url: fetched.url,
        sha256: fetched.sha256,
        length: fetched.length,
        attempts: targetAttempts,
        bytes: fetched.bytes,
      },
      attempts: targetAttempts,
    });
  }
  return {
    ...resultBase,
    valid: true,
    reason: 'fetched',
    targets,
    attempts,
  };
}

export async function fetchTufVerifiedTargets(
  input: TufVerifiedTargetsInput,
): Promise<TufVerifiedTargetsResult> {
  const validatedPaths = validateTufTargetBatchPaths(input.target_paths);
  const base: TufVerifiedTargetsResult = {
    valid: false,
    reason: validatedPaths.ok ? 'TUF_TARGET_PATHS_INVALID' : validatedPaths.reason,
    ...(!validatedPaths.ok ? { message: validatedPaths.message } : {}),
    root_sha256: '',
    target_paths: [],
    targets: [],
    attempts: [],
  };
  if (!validatedPaths.ok) return base;
  const startedAt = performance.now();
  const timeoutMs = input.timeout_ms ?? 10_000;
  const metadata = await fetchTufVerifiedMetadata(input);
  return await fetchTufVerifiedTargetsFromMetadata({
    metadata,
    target_paths: validatedPaths.paths,
    root: input.root,
    mirrors: input.mirrors,
    expected_root_sha256: input.expected_root_sha256,
    ...(input.previous_mirrors !== undefined ? { previous_mirrors: input.previous_mirrors } : {}),
    ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
    ...(input.now !== undefined ? { now: input.now } : {}),
    ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
    ...(input.max_bytes !== undefined ? { max_bytes: input.max_bytes } : {}),
    deadline: startedAt + timeoutMs,
    ...(input.fetchFn ? { fetchFn: input.fetchFn } : {}),
  });
}

export type TufClientStateEntry = {
  version: number;
  sha256: string;
  length: number;
  expires: string;
  text: string;
};

export type TufClientState = {
  state_version: 1;
  repository_id: string;
  root_sha256: string;
  root_version: number;
  consistent_snapshot: boolean;
  timestamp?: TufClientStateEntry;
  snapshot?: TufClientStateEntry;
  targets: TufClientStateEntry;
  delegated?: Record<string, TufClientStateEntry>;
};

export type TufClientStatePreviousInputs = {
  previousTargets: Uint8Array;
  previousSnapshot?: Uint8Array;
  previousTimestamp?: Uint8Array;
  previousDelegatedRoles?: Record<string, Uint8Array>;
};

function invalidTufClientState(message: string): never {
  fail('TUF_CLIENT_STATE_INVALID', message);
}

function isPlainTufRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function strictUtf8TufText(bytes: Uint8Array, label: string): string {
  const buffer = Buffer.from(bytes);
  const text = buffer.toString('utf8');
  if (!Buffer.from(text, 'utf8').equals(buffer)) {
    invalidTufClientState(`${label} must be valid UTF-8.`);
  }
  return text;
}

function validateTufClientStateEntry(
  value: unknown,
  input: {
    label: string;
    repositoryId: string;
    role: 'targets' | 'snapshot' | 'timestamp';
    roleName?: string;
    rootVersion: number;
    rootSha256: string;
  },
): TufClientStateEntry {
  if (!isPlainTufRecord(value)) {
    invalidTufClientState(`${input.label} must be an object.`);
  }
  const allowed = new Set(['version', 'sha256', 'length', 'expires', 'text']);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      invalidTufClientState(`${input.label} contains an unsupported field.`);
    }
  }
  const version = value['version'];
  const sha256 = value['sha256'];
  const length = value['length'];
  const expires = value['expires'];
  const text = value['text'];
  if (!Number.isSafeInteger(version) || (version as number) < 1) {
    invalidTufClientState(`${input.label}.version must be a positive integer.`);
  }
  if (typeof sha256 !== 'string' || !SHA256_HEX.test(sha256)) {
    invalidTufClientState(`${input.label}.sha256 must be 64 lowercase hex characters.`);
  }
  if (!Number.isSafeInteger(length) || (length as number) < 0) {
    invalidTufClientState(`${input.label}.length must be a non-negative integer.`);
  }
  if (typeof expires !== 'string' || typeof text !== 'string') {
    invalidTufClientState(`${input.label} must contain expires and text strings.`);
  }
  const bytes = new Uint8Array(Buffer.from(text, 'utf8'));
  if (
    bytes.byteLength !== length ||
    Buffer.from(text, 'utf8').toString('utf8') !== text ||
    sha256Hex(bytes) !== sha256
  ) {
    invalidTufClientState(`${input.label} text does not match its recorded length/SHA-256.`);
  }
  let parsed: ReturnType<typeof parseTufMetadataBytes>;
  try {
    parsed = parseTufMetadataBytes(bytes, input.repositoryId, input.role);
  } catch (error) {
    if (error instanceof TufVerificationError) {
      invalidTufClientState(`${input.label} metadata is invalid: ${error.code}.`);
    }
    throw error;
  }
  if (parsed.signed.version !== version || parsed.signed.expires !== expires) {
    invalidTufClientState(`${input.label} version/expires does not match its metadata.`);
  }
  const signet = isPlainTufRecord(parsed.signed.signet) ? parsed.signed.signet : undefined;
  if (
    signet === undefined ||
    signet['root_version'] !== input.rootVersion ||
    signet['root_sha256'] !== input.rootSha256
  ) {
    invalidTufClientState(`${input.label} metadata root binding does not match state root context.`);
  }
  if (input.role === 'targets') {
    const roleName = (parsed.signed as ParsedTargets['signed']).signet.role_name;
    if (input.roleName === undefined) {
      if (roleName !== undefined) {
        invalidTufClientState(`${input.label} top-level targets must not declare role_name.`);
      }
    } else if (roleName !== input.roleName) {
      invalidTufClientState(`${input.label} delegated role_name does not match its state key.`);
    }
  }
  return {
    version: version as number,
    sha256,
    length: length as number,
    expires,
    text,
  };
}

function validateTufClientStateValue(value: unknown): TufClientState {
  if (!isPlainTufRecord(value)) {
    invalidTufClientState('TUF client state must be a JSON object.');
  }
  const allowed = new Set([
    'state_version',
    'repository_id',
    'root_sha256',
    'root_version',
    'consistent_snapshot',
    'timestamp',
    'snapshot',
    'targets',
    'delegated',
  ]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      invalidTufClientState('TUF client state contains an unsupported field.');
    }
  }
  if (value['state_version'] !== 1) {
    invalidTufClientState('TUF client state.state_version must be 1.');
  }
  const repositoryId = value['repository_id'];
  if (typeof repositoryId !== 'string' || !REPOSITORY_ID_PATTERN.test(repositoryId)) {
    invalidTufClientState('TUF client state.repository_id is invalid.');
  }
  const rootSha256 = value['root_sha256'];
  if (typeof rootSha256 !== 'string' || !SHA256_HEX.test(rootSha256)) {
    invalidTufClientState('TUF client state.root_sha256 is invalid.');
  }
  const rootVersion = value['root_version'];
  if (!Number.isSafeInteger(rootVersion) || (rootVersion as number) < 1) {
    invalidTufClientState('TUF client state.root_version must be a positive integer.');
  }
  const consistentSnapshot = value['consistent_snapshot'];
  if (typeof consistentSnapshot !== 'boolean') {
    invalidTufClientState('TUF client state.consistent_snapshot must be a boolean.');
  }
  const targets = validateTufClientStateEntry(value['targets'], {
    label: 'targets',
    repositoryId,
    role: 'targets',
    rootVersion: rootVersion as number,
    rootSha256,
  });
  const hasTimestamp = value['timestamp'] !== undefined;
  const hasSnapshot = value['snapshot'] !== undefined;
  if (consistentSnapshot && (!hasTimestamp || !hasSnapshot)) {
    invalidTufClientState(
      'Consistent-snapshot TUF client state must contain timestamp and snapshot entries.',
    );
  }
  if (hasTimestamp !== hasSnapshot) {
    invalidTufClientState(
      'TUF client state timestamp and snapshot entries must be present together.',
    );
  }
  const snapshot = hasSnapshot
    ? validateTufClientStateEntry(value['snapshot'], {
        label: 'snapshot',
        repositoryId,
        role: 'snapshot',
        rootVersion: rootVersion as number,
        rootSha256,
      })
    : undefined;
  const timestamp = hasTimestamp
    ? validateTufClientStateEntry(value['timestamp'], {
        label: 'timestamp',
        repositoryId,
        role: 'timestamp',
        rootVersion: rootVersion as number,
        rootSha256,
      })
    : undefined;
  let delegated: Record<string, TufClientStateEntry> | undefined;
  if (value['delegated'] !== undefined) {
    if (!isPlainTufRecord(value['delegated'])) {
      invalidTufClientState('TUF client state.delegated must be an object.');
    }
    const entries: Record<string, TufClientStateEntry> = {};
    for (const roleName of Object.keys(value['delegated']).sort()) {
      if (!isValidTufDelegatedRoleName(roleName)) {
        invalidTufClientState('TUF client state.delegated contains an invalid role name.');
      }
      entries[roleName] = validateTufClientStateEntry(value['delegated'][roleName], {
        label: `delegated.${roleName}`,
        repositoryId,
        role: 'targets',
        roleName,
        rootVersion: rootVersion as number,
        rootSha256,
      });
    }
    if (Object.keys(entries).length > 0) delegated = entries;
  }
  if (delegated !== undefined && !hasSnapshot) {
    invalidTufClientState(
      'TUF client state delegated roles require timestamp and snapshot entries.',
    );
  }
  const targetsBytes = new Uint8Array(Buffer.from(targets.text, 'utf8'));
  const targetsParsed = parseTufMetadataBytes(
    targetsBytes,
    repositoryId,
    'targets',
  ) as ParsedTargets;
  const delegatedIntroducedNames = new Set<string>();
  const collectDelegationRoleNames = (parsedTargets: ParsedTargets): void => {
    for (const role of parsedTargets.signed.delegations?.roles ?? []) {
      delegatedIntroducedNames.add(role.name);
    }
  };
  collectDelegationRoleNames(targetsParsed);
  for (const entry of Object.values(delegated ?? {})) {
    const parsed = parseTufMetadataBytes(
      new Uint8Array(Buffer.from(entry.text, 'utf8')),
      repositoryId,
      'targets',
    ) as ParsedTargets;
    collectDelegationRoleNames(parsed);
  }
  const expectedDelegatedNames = [...delegatedIntroducedNames].sort();
  const actualDelegatedNames = Object.keys(delegated ?? {}).sort();
  if (
    expectedDelegatedNames.length !== actualDelegatedNames.length ||
    expectedDelegatedNames.some((name, index) => name !== actualDelegatedNames[index])
  ) {
    invalidTufClientState(
      'TUF client state delegated roles do not match active delegation declarations.',
    );
  }
  if (snapshot !== undefined) {
    const snapshotBytes = new Uint8Array(Buffer.from(snapshot.text, 'utf8'));
    const snapshotParsed = parseTufMetadataBytes(
      snapshotBytes,
      repositoryId,
      'snapshot',
    ) as ParsedSnapshot;
    const targetsMeta = snapshotParsed.signed.meta['targets.json'];
    if (
      targetsMeta.version !== targetsParsed.signed.version ||
      targetsMeta.length !== targets.length ||
      targetsMeta.hashes.sha256 !== targets.sha256
    ) {
      invalidTufClientState('TUF client state snapshot is not bound to targets.');
    }
    const delegatedEntries = delegated ?? {};
    const expectedMetaKeys = [
      'targets.json',
      ...Object.keys(delegatedEntries).map((roleName) => `${roleName}.json`),
    ].sort();
    const actualMetaKeys = Object.keys(snapshotParsed.signed.meta).sort();
    if (
      expectedMetaKeys.length !== actualMetaKeys.length ||
      expectedMetaKeys.some((key, index) => key !== actualMetaKeys[index])
    ) {
      invalidTufClientState(
        'TUF client state snapshot meta must match state delegated roles.',
      );
    }
    for (const [roleName, entry] of Object.entries(delegatedEntries)) {
      const meta = snapshotParsed.signed.meta[`${roleName}.json`];
      if (
        !meta ||
        meta.version !== entry.version ||
        meta.length !== entry.length ||
        meta.hashes.sha256 !== entry.sha256
      ) {
        invalidTufClientState(
          `TUF client state snapshot is not bound to delegated role ${roleName}.`,
        );
      }
    }
  }
  if (timestamp !== undefined && snapshot !== undefined) {
    const timestampBytes = new Uint8Array(Buffer.from(timestamp.text, 'utf8'));
    const timestampParsed = parseTufMetadataBytes(
      timestampBytes,
      repositoryId,
      'timestamp',
    ) as ParsedTimestamp;
    const snapshotMeta = timestampParsed.signed.meta['snapshot.json'];
    if (
      snapshotMeta.version !== snapshot.version ||
      snapshotMeta.length !== snapshot.length ||
      snapshotMeta.hashes.sha256 !== snapshot.sha256
    ) {
      invalidTufClientState('TUF client state timestamp is not bound to snapshot.');
    }
    if (timestamp.expires > snapshot.expires) {
      invalidTufClientState('TUF client state timestamp expires after snapshot.');
    }
  }
  return {
    state_version: 1,
    repository_id: repositoryId,
    root_sha256: rootSha256,
    root_version: rootVersion as number,
    consistent_snapshot: consistentSnapshot,
    ...(timestamp !== undefined ? { timestamp } : {}),
    ...(snapshot !== undefined ? { snapshot } : {}),
    targets,
    ...(delegated !== undefined ? { delegated } : {}),
  };
}

export function createTufClientState(metadata: TufMetadataSyncResult): TufClientState {
  if (
    typeof metadata !== 'object' ||
    metadata === null ||
    !metadata.valid ||
    metadata.repository_id === undefined ||
    metadata.root_version === undefined ||
    metadata.targets === undefined ||
    metadata.consistent_snapshot === undefined
  ) {
    invalidTufClientState(
      'A successful verified metadata sync result is required to create TUF client state.',
    );
  }
  if (metadata.delegated !== undefined && !isPlainTufRecord(metadata.delegated)) {
    invalidTufClientState('delegated metadata must be an object.');
  }
  const repositoryId = metadata.repository_id;
  const entryFromDocument = (
    document: TufSyncedMetadataDocument,
    role: 'targets' | 'snapshot' | 'timestamp',
  ): TufClientStateEntry => {
    if (
      typeof document !== 'object' ||
      document === null ||
      !(document.bytes instanceof Uint8Array)
    ) {
      invalidTufClientState(`${role} metadata document is invalid.`);
    }
    let parsed: ReturnType<typeof parseTufMetadataBytes>;
    let text: string;
    try {
      parsed = parseTufMetadataBytes(document.bytes, repositoryId, role);
      text = strictUtf8TufText(document.bytes, `${role} metadata`);
    } catch (error) {
      if (error instanceof TufVerificationError) {
        invalidTufClientState(`${role} metadata is invalid: ${error.code}.`);
      }
      throw error;
    }
    return {
      version: parsed.signed.version,
      sha256: document.sha256,
      length: document.length,
      expires: parsed.signed.expires,
      text,
    };
  };
  const state = {
    state_version: 1,
    repository_id: repositoryId,
    root_sha256: metadata.root_sha256,
    root_version: metadata.root_version,
    consistent_snapshot: metadata.consistent_snapshot,
    ...(metadata.timestamp !== undefined
      ? { timestamp: entryFromDocument(metadata.timestamp, 'timestamp') }
      : {}),
    ...(metadata.snapshot !== undefined
      ? { snapshot: entryFromDocument(metadata.snapshot, 'snapshot') }
      : {}),
    targets: entryFromDocument(metadata.targets, 'targets'),
    ...(metadata.delegated !== undefined && Object.keys(metadata.delegated).length > 0
      ? {
          delegated: Object.fromEntries(
            Object.keys(metadata.delegated)
              .sort()
              .map((roleName) => [
                roleName,
                entryFromDocument(metadata.delegated![roleName]!, 'targets'),
              ]),
          ),
        }
      : {}),
  };
  return validateTufClientStateValue(state);
}

export function serializeTufClientState(state: TufClientState): string {
  return `${JSON.stringify(validateTufClientStateValue(state), null, 2)}\n`;
}

export function parseTufClientState(document: Uint8Array | string): TufClientState {
  if (typeof document !== 'string' && !(document instanceof Uint8Array)) {
    invalidTufClientState('TUF client state document must be bytes or valid UTF-8 text.');
  }
  const text =
    typeof document === 'string'
      ? document
      : strictUtf8TufText(document, 'TUF client state document');
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    invalidTufClientState('TUF client state must be valid JSON.');
  }
  return validateTufClientStateValue(parsed);
}

export function tufClientStatePreviousInputs(state: TufClientState): TufClientStatePreviousInputs {
  const normalized = validateTufClientStateValue(state);
  const bytes = (text: string): Uint8Array => new Uint8Array(Buffer.from(text, 'utf8'));
  const result: TufClientStatePreviousInputs = {
    previousTargets: bytes(normalized.targets.text),
  };
  if (normalized.snapshot !== undefined) result.previousSnapshot = bytes(normalized.snapshot.text);
  if (normalized.timestamp !== undefined) result.previousTimestamp = bytes(normalized.timestamp.text);
  if (normalized.delegated !== undefined && Object.keys(normalized.delegated).length > 0) {
    result.previousDelegatedRoles = Object.fromEntries(
      Object.entries(normalized.delegated).map(([roleName, entry]) => [
        roleName,
        bytes(entry.text),
      ]),
    );
  }
  return result;
}
export type TufClientStateVerificationChecks = {
  state_valid: boolean;
  root_sha256_matches_pin: boolean;
  state_root_sha256_matches: boolean;
  state_root_version_matches: boolean;
  state_repository_id_matches: boolean;
  state_consistent_snapshot_matches: boolean;
  metadata_verified: boolean;
};

export type TufClientStateVerification = {
  valid: boolean;
  reason: string;
  message?: string;
  state_version: 1;
  repository_id: string;
  root_sha256: string;
  root_version: number;
  consistent_snapshot: boolean;
  checks: TufClientStateVerificationChecks;
  /** Full chain verdict once embedded metadata verification runs. */
  chain?: TufTargetsVerification;
};

export type TufClientStateVerificationInput = {
  state: TufClientState | Uint8Array | string;
  root: Uint8Array;
  expected_root_sha256: string;
  repository_id?: string;
  now?: Date | number | string;
  /** Require every role threshold to be met by valid ML-DSA-44/65/87 signatures alone (default true; false explicitly allows classical signatures). */
  require_pqc?: boolean;
};

export function verifyTufClientState(
  input: TufClientStateVerificationInput,
): TufClientStateVerification {
  const result: TufClientStateVerification = {
    valid: false,
    reason: 'TUF_VERIFICATION_FAILED',
    state_version: 1,
    repository_id: '',
    root_sha256: '',
    root_version: 0,
    consistent_snapshot: false,
    checks: {
      state_valid: false,
      root_sha256_matches_pin: false,
      state_root_sha256_matches: false,
      state_root_version_matches: false,
      state_repository_id_matches: false,
      state_consistent_snapshot_matches: false,
      metadata_verified: false,
    },
  };
  try {
    if (typeof input !== 'object' || input === null) {
      fail('TUF_CLIENT_STATE_INVALID', 'TUF client state verification input must be an object.');
    }
    let state: TufClientState;
    try {
      state =
        typeof input.state === 'string' || input.state instanceof Uint8Array
          ? parseTufClientState(input.state)
          : validateTufClientStateValue(input.state);
    } catch (error) {
      if (error instanceof TufVerificationError) {
        result.reason = error.code;
        result.message = error.message;
        return result;
      }
      throw error;
    }
    result.checks.state_valid = true;
    result.state_version = state.state_version;
    result.repository_id = state.repository_id;
    result.root_sha256 = state.root_sha256;
    result.root_version = state.root_version;
    result.consistent_snapshot = state.consistent_snapshot;

    if (
      typeof input.expected_root_sha256 !== 'string' ||
      !SHA256_HEX.test(input.expected_root_sha256)
    ) {
      fail(
        'TUF_ROOT_SHA256_INVALID',
        'Expected root SHA-256 must be 64 lowercase hex characters.',
      );
    }
    if (!(input.root instanceof Uint8Array)) {
      fail('TUF_DOCUMENT_INVALID', 'TUF root document must be bytes.');
    }
    const rootBytes = input.root;
    const rootSha = sha256Hex(rootBytes);
    result.checks.root_sha256_matches_pin = rootSha === input.expected_root_sha256;
    result.checks.state_root_sha256_matches = state.root_sha256 === rootSha;
    if (!result.checks.root_sha256_matches_pin) {
      fail(
        'TUF_ROOT_SHA256_MISMATCH',
        'Root document does not match the expected SHA-256.',
      );
    }
    if (!result.checks.state_root_sha256_matches) {
      fail(
        'TUF_CLIENT_STATE_INVALID',
        'TUF client state root_sha256 does not match the pinned root document.',
      );
    }

    const root = parseRootMetadataBytes(rootBytes, input.repository_id);
    result.checks.state_root_version_matches = state.root_version === root.signed.version;
    result.checks.state_repository_id_matches =
      state.repository_id === root.signed.signet.repository_id;
    result.checks.state_consistent_snapshot_matches =
      state.consistent_snapshot === (root.signed.consistent_snapshot === true);
    if (!result.checks.state_root_version_matches) {
      fail(
        'TUF_CLIENT_STATE_INVALID',
        'TUF client state root_version does not match the pinned root version.',
      );
    }
    if (!result.checks.state_repository_id_matches) {
      fail(
        'TUF_CLIENT_STATE_INVALID',
        'TUF client state repository_id does not match the pinned root repository.',
      );
    }
    if (!result.checks.state_consistent_snapshot_matches) {
      fail(
        'TUF_CLIENT_STATE_INVALID',
        'TUF client state consistent_snapshot does not match the pinned root.',
      );
    }

    const bytes = (text: string): Uint8Array => new Uint8Array(Buffer.from(text, 'utf8'));
    const delegatedRoles =
      state.delegated !== undefined
        ? Object.fromEntries(
            Object.entries(state.delegated).map(([roleName, entry]) => [
              roleName,
              bytes(entry.text),
            ]),
          )
        : undefined;
    const chain = verifyTufTargetsMetadata({
      root: rootBytes,
      targets: bytes(state.targets.text),
      ...(state.snapshot !== undefined ? { snapshot: bytes(state.snapshot.text) } : {}),
      ...(state.timestamp !== undefined ? { timestamp: bytes(state.timestamp.text) } : {}),
      ...(delegatedRoles !== undefined ? { delegated_roles: delegatedRoles } : {}),
      expected_root_sha256: input.expected_root_sha256,
      ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
      ...(input.now !== undefined ? { now: input.now } : {}),
      ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
    });
    result.chain = chain;
    result.checks.metadata_verified = chain.valid;
    if (!chain.valid) {
      result.reason = chain.reason;
      if (chain.message !== undefined) result.message = chain.message;
      return result;
    }
    result.valid = true;
    result.reason = 'verified';
    return result;
  } catch (error) {
    if (error instanceof TufVerificationError) {
      result.reason = error.code;
      result.message = error.message;
      return result;
    }
    throw error;
  }
}

export type TufInstallStateTarget = {
  sha256: string;
  length: number;
  targets_role: string;
  targets_version: number;
  root_sha256: string;
  root_version: number;
};

export type TufInstallState = {
  state_version: 1;
  repository_id: string;
  targets: Record<string, TufInstallStateTarget>;
};

const TUF_INSTALL_STATE_MAX_BYTES = 1024 * 1024;
const TUF_INSTALL_STATE_MAX_TARGETS = 256;

function invalidTufInstallState(message: string): never {
  fail('TUF_INSTALL_STATE_INVALID', message);
}

function isPlainTufInstallStateRecord(
  value: unknown,
): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value) as object | null;
  return prototype === Object.prototype || prototype === null;
}

function strictUtf8TufInstallStateText(bytes: Uint8Array): string {
  const buffer = Buffer.from(bytes);
  const text = buffer.toString('utf8');
  if (!Buffer.from(text, 'utf8').equals(buffer)) {
    invalidTufInstallState('TUF install state document must be valid UTF-8.');
  }
  return text;
}

function isValidTufInstallStateRole(value: unknown): value is string {
  return value === 'targets' || isValidTufDelegatedRoleName(value);
}

function validateTufInstallStateTarget(
  value: unknown,
  label: string,
): TufInstallStateTarget {
  if (!isPlainTufInstallStateRecord(value)) {
    invalidTufInstallState(`${label} must be an object.`);
  }
  const allowed = new Set([
    'sha256',
    'length',
    'targets_role',
    'targets_version',
    'root_sha256',
    'root_version',
  ]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      invalidTufInstallState(`${label} contains an unsupported field.`);
    }
  }
  const sha256 = value['sha256'];
  const length = value['length'];
  const targetsRole = value['targets_role'];
  const targetsVersion = value['targets_version'];
  const rootSha256 = value['root_sha256'];
  const rootVersion = value['root_version'];
  if (typeof sha256 !== 'string' || !SHA256_HEX.test(sha256)) {
    invalidTufInstallState(`${label}.sha256 must be 64 lowercase hex characters.`);
  }
  if (!Number.isSafeInteger(length) || (length as number) < 0) {
    invalidTufInstallState(`${label}.length must be a non-negative integer.`);
  }
  if (!isValidTufInstallStateRole(targetsRole)) {
    invalidTufInstallState(`${label}.targets_role is invalid.`);
  }
  if (!Number.isSafeInteger(targetsVersion) || (targetsVersion as number) < 1) {
    invalidTufInstallState(`${label}.targets_version must be a positive integer.`);
  }
  if (typeof rootSha256 !== 'string' || !SHA256_HEX.test(rootSha256)) {
    invalidTufInstallState(`${label}.root_sha256 must be 64 lowercase hex characters.`);
  }
  if (!Number.isSafeInteger(rootVersion) || (rootVersion as number) < 1) {
    invalidTufInstallState(`${label}.root_version must be a positive integer.`);
  }
  return {
    sha256,
    length: length as number,
    targets_role: targetsRole,
    targets_version: targetsVersion as number,
    root_sha256: rootSha256,
    root_version: rootVersion as number,
  };
}

function validateTufInstallStateValue(value: unknown): TufInstallState {
  if (!isPlainTufInstallStateRecord(value)) {
    invalidTufInstallState('TUF install state must be a JSON object.');
  }
  const allowed = new Set(['state_version', 'repository_id', 'targets']);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      invalidTufInstallState('TUF install state contains an unsupported field.');
    }
  }
  if (value['state_version'] !== 1) {
    invalidTufInstallState('TUF install state.state_version must be 1.');
  }
  const repositoryId = value['repository_id'];
  if (typeof repositoryId !== 'string' || !REPOSITORY_ID_PATTERN.test(repositoryId)) {
    invalidTufInstallState('TUF install state.repository_id is invalid.');
  }
  const rawTargets = value['targets'];
  if (!isPlainTufInstallStateRecord(rawTargets)) {
    invalidTufInstallState('TUF install state.targets must be an object.');
  }
  const targetPaths = Object.keys(rawTargets);
  if (targetPaths.length > TUF_INSTALL_STATE_MAX_TARGETS) {
    invalidTufInstallState(
      `TUF install state.targets must contain at most ${TUF_INSTALL_STATE_MAX_TARGETS} entries.`,
    );
  }
  const lowerTargetPaths = new Set(targetPaths.map((targetPath) => targetPath.toLowerCase()));
  for (const targetPath of targetPaths) {
    const segments = targetPath.toLowerCase().split('/');
    let prefix = '';
    for (let index = 0; index < segments.length - 1; index += 1) {
      prefix = prefix === '' ? segments[index]! : `${prefix}/${segments[index]!}`;
      if (lowerTargetPaths.has(prefix)) {
        invalidTufInstallState(
          'TUF install state target paths must not contain file/directory prefix conflicts case-insensitively.',
        );
      }
    }
  }
  const seenPaths = new Set<string>();
  const targets: Record<string, TufInstallStateTarget> = {};
  for (const targetPath of targetPaths.sort()) {
    const collisionKey = targetPath.toLowerCase();
    if (seenPaths.has(collisionKey)) {
      invalidTufInstallState(
        'TUF install state target paths must be unique case-insensitively.',
      );
    }
    seenPaths.add(collisionKey);
    try {
      assertTargetPath(targetPath);
    } catch (error) {
      if (error instanceof TufVerificationError) {
        invalidTufInstallState(
          `TUF install state target path ${JSON.stringify(targetPath)} is invalid.`,
        );
      }
      throw error;
    }
    targets[targetPath] = validateTufInstallStateTarget(
      rawTargets[targetPath],
      `TUF install state.targets.${targetPath}`,
    );
  }
  return {
    state_version: 1,
    repository_id: repositoryId,
    targets,
  };
}

export function parseTufInstallState(document: Uint8Array | string): TufInstallState {
  if (typeof document !== 'string' && !(document instanceof Uint8Array)) {
    invalidTufInstallState(
      'TUF install state document must be bytes or valid UTF-8 text.',
    );
  }
  if (
    (typeof document === 'string' && Buffer.byteLength(document, 'utf8') > TUF_INSTALL_STATE_MAX_BYTES) ||
    (document instanceof Uint8Array && document.byteLength > TUF_INSTALL_STATE_MAX_BYTES)
  ) {
    invalidTufInstallState('TUF install state document exceeds the 1 MiB size limit.');
  }
  const text =
    typeof document === 'string'
      ? document
      : strictUtf8TufInstallStateText(document);
  let parsed: unknown;
  try {
    parsed = parseStrictJson(text);
  } catch (error) {
    if (error instanceof TufVerificationError) {
      invalidTufInstallState(`TUF install state is invalid: ${error.message}`);
    }
    throw error;
  }
  return validateTufInstallStateValue(parsed);
}

export function serializeTufInstallState(state: TufInstallState): string {
  return `${JSON.stringify(validateTufInstallStateValue(state), null, 2)}\n`;
}

export function createTufInstallState(
  result: TufVerifiedTargetsResult,
  previousState?: TufInstallState,
): TufInstallState {
  if (
    typeof result !== 'object' ||
    result === null ||
    result.valid !== true
  ) {
    invalidTufInstallState(
      'A successful verified TUF target batch fetch result is required to create TUF install state.',
    );
  }
  const repositoryId = result.repository_id;
  if (typeof repositoryId !== 'string' || !REPOSITORY_ID_PATTERN.test(repositoryId)) {
    invalidTufInstallState('TUF install state.repository_id is invalid.');
  }
  const rootSha256 = result.root_sha256;
  if (typeof rootSha256 !== 'string' || !SHA256_HEX.test(rootSha256)) {
    invalidTufInstallState('TUF install state root_sha256 is invalid.');
  }
  const rootVersion = result.root_version;
  if (!Number.isSafeInteger(rootVersion) || (rootVersion as number) < 1) {
    invalidTufInstallState('TUF install state root_version must be a positive integer.');
  }
  const consistentSnapshot = result.consistent_snapshot;
  if (typeof consistentSnapshot !== 'boolean') {
    invalidTufInstallState('TUF install state consistent_snapshot must be a boolean.');
  }
  if (
    !Array.isArray(result.targets) ||
    result.targets.length < 1 ||
    result.targets.length > TUF_TARGET_BATCH_MAX_PATHS
  ) {
    invalidTufInstallState(
      `Verified TUF target batch result must contain between 1 and ${TUF_TARGET_BATCH_MAX_PATHS} target entries.`,
    );
  }
  const previous =
    previousState !== undefined
      ? validateTufInstallStateValue(previousState)
      : undefined;
  if (previous !== undefined && previous.repository_id !== repositoryId) {
    invalidTufInstallState(
      'TUF install state.repository_id does not match the verified result repository.',
    );
  }
  const merged: Record<string, TufInstallStateTarget> = {
    ...(previous?.targets ?? {}),
  };
  const pathsByLower = new Map<string, string>();
  for (const existingPath of Object.keys(merged)) {
    pathsByLower.set(existingPath.toLowerCase(), existingPath);
  }
  const seenBatchPaths = new Set<string>();
  for (let index = 0; index < result.targets.length; index += 1) {
    const entry = result.targets[index] as TufVerifiedTargetEntry | undefined;
    if (typeof entry !== 'object' || entry === null || entry.valid !== true) {
      invalidTufInstallState(
        `Verified TUF target batch result entry ${index} must be a successfully verified target.`,
      );
    }
    const targetPath = entry.target_path;
    if (typeof targetPath !== 'string') {
      invalidTufInstallState(
        `Verified TUF target batch result entry ${index} target_path must be a string.`,
      );
    }
    try {
      assertTargetPath(targetPath);
    } catch (error) {
      if (error instanceof TufVerificationError) {
        invalidTufInstallState(
          `Verified TUF target batch result entry ${index} target path is invalid.`,
        );
      }
      throw error;
    }
    const collisionKey = targetPath.toLowerCase();
    if (seenBatchPaths.has(collisionKey)) {
      invalidTufInstallState(
        'Verified TUF target batch result target paths must be unique case-insensitively.',
      );
    }
    seenBatchPaths.add(collisionKey);
    const targetSha256 = entry.target_sha256;
    if (typeof targetSha256 !== 'string' || !SHA256_HEX.test(targetSha256)) {
      invalidTufInstallState(
        `Verified TUF target batch result entry ${index} target_sha256 is invalid.`,
      );
    }
    const length = entry.length;
    if (!Number.isSafeInteger(length) || (length as number) < 0) {
      invalidTufInstallState(
        `Verified TUF target batch result entry ${index} length must be a non-negative integer.`,
      );
    }
    const targetsRole = entry.targets_role;
    if (!isValidTufInstallStateRole(targetsRole)) {
      invalidTufInstallState(
        `Verified TUF target batch result entry ${index} targets_role is invalid.`,
      );
    }
    const targetsVersion = entry.targets_version;
    if (!Number.isSafeInteger(targetsVersion) || (targetsVersion as number) < 1) {
      invalidTufInstallState(
        `Verified TUF target batch result entry ${index} targets_version must be a positive integer.`,
      );
    }
    const document = entry.document;
    if (
      typeof document !== 'object' ||
      document === null ||
      !(document.bytes instanceof Uint8Array)
    ) {
      invalidTufInstallState(
        `Verified TUF target batch result entry ${index} is missing its verified target document.`,
      );
    }
    const expectedPath = consistentSnapshot
      ? tufConsistentTargetFilename(targetSha256, targetPath)
      : targetPath;
    if (
      document.path !== expectedPath ||
      document.sha256 !== targetSha256 ||
      document.length !== length ||
      document.bytes.byteLength !== length ||
      sha256Hex(document.bytes) !== targetSha256
    ) {
      invalidTufInstallState(
        `Verified TUF target batch result entry ${index} document does not match its recorded target digest, length, and layout.`,
      );
    }
    const existingPath = pathsByLower.get(collisionKey);
    if (existingPath !== undefined && existingPath !== targetPath) {
      invalidTufInstallState(
        `Verified TUF target batch result entry ${index} conflicts case-insensitively with existing install state entry ${existingPath}.`,
      );
    }
    pathsByLower.set(collisionKey, targetPath);
    merged[targetPath] = {
      sha256: targetSha256,
      length: length as number,
      targets_role: targetsRole,
      targets_version: targetsVersion as number,
      root_sha256: rootSha256,
      root_version: rootVersion as number,
    };
  }
  if (Object.keys(merged).length > TUF_INSTALL_STATE_MAX_TARGETS) {
    invalidTufInstallState(
      `TUF install state.targets must contain at most ${TUF_INSTALL_STATE_MAX_TARGETS} entries.`,
    );
  }
  return validateTufInstallStateValue({
    state_version: 1,
    repository_id: repositoryId,
    targets: merged,
  });
}


export type TufInstalledTargetVerdict = {
  target_path: string;
  valid: boolean;
  status: 'verified' | 'missing' | 'length_mismatch' | 'digest_mismatch' | 'invalid' | 'too_large';
  reason: string;
  message?: string;
  expected_sha256: string;
  expected_length: number;
  actual_sha256?: string;
  actual_length?: number;
  targets_role: string;
  targets_version: number;
  root_sha256: string;
  root_version: number;
};

export type TufInstallStateVerificationResult = {
  valid: boolean;
  reason: string;
  message?: string;
  repository_id?: string;
  checked: number;
  verified: number;
  failed: number;
  missing: number;
  targets: TufInstalledTargetVerdict[];
};

function tufInstalledTargetStringBytes(value: string): Uint8Array | null {
  const bytes = new Uint8Array(Buffer.from(value, 'utf8'));
  if (Buffer.from(bytes).toString('utf8') !== value) return null;
  return bytes;
}

export function verifyTufInstallState(
  state: TufInstallState,
  files: Record<string, Uint8Array | string>,
): TufInstallStateVerificationResult {
  const normalized = validateTufInstallStateValue(state);
  const emptyResult = (message: string): TufInstallStateVerificationResult => ({
    valid: false,
    reason: 'TUF_INSTALLED_TARGET_INVALID',
    message,
    repository_id: normalized.repository_id,
    checked: 0,
    verified: 0,
    failed: 0,
    missing: 0,
    targets: [],
  });
  if (!isPlainTufInstallStateRecord(files)) {
    return emptyResult(
      'Installed target files must be an object mapping target paths to bytes or UTF-8 text.',
    );
  }
  const targets: TufInstalledTargetVerdict[] = [];
  for (const targetPath of Object.keys(normalized.targets).sort()) {
    const expected = normalized.targets[targetPath]!;
    const shared = {
      target_path: targetPath,
      expected_sha256: expected.sha256,
      expected_length: expected.length,
      targets_role: expected.targets_role,
      targets_version: expected.targets_version,
      root_sha256: expected.root_sha256,
      root_version: expected.root_version,
    };
    if (!Object.prototype.hasOwnProperty.call(files, targetPath)) {
      targets.push({
        ...shared,
        valid: false,
        status: 'missing',
        reason: 'TUF_INSTALLED_TARGET_MISSING',
        message: 'Installed target file bytes were not provided.',
      });
      continue;
    }
    const raw = files[targetPath];
    let bytes: Uint8Array;
    if (raw instanceof Uint8Array) {
      bytes = raw;
    } else if (typeof raw === 'string') {
      const converted = tufInstalledTargetStringBytes(raw);
      if (converted === null) {
        targets.push({
          ...shared,
          valid: false,
          status: 'invalid',
          reason: 'TUF_INSTALLED_TARGET_INVALID',
          message: 'Installed target file text must be valid UTF-8.',
        });
        continue;
      }
      bytes = converted;
    } else {
      targets.push({
        ...shared,
        valid: false,
        status: 'invalid',
        reason: 'TUF_INSTALLED_TARGET_INVALID',
        message: 'Installed target file must be bytes or UTF-8 text.',
      });
      continue;
    }
    const actualLength = bytes.byteLength;
    const actualSha256 = sha256Hex(bytes);
    if (actualLength !== expected.length) {
      targets.push({
        ...shared,
        valid: false,
        status: 'length_mismatch',
        reason: 'TUF_INSTALLED_TARGET_LENGTH_MISMATCH',
        message: `Installed target length ${actualLength} does not match expected length ${expected.length}.`,
        actual_sha256: actualSha256,
        actual_length: actualLength,
      });
    } else if (actualSha256 !== expected.sha256) {
      targets.push({
        ...shared,
        valid: false,
        status: 'digest_mismatch',
        reason: 'TUF_INSTALLED_TARGET_DIGEST_MISMATCH',
        message: 'Installed target SHA-256 does not match the recorded digest.',
        actual_sha256: actualSha256,
        actual_length: actualLength,
      });
    } else {
      targets.push({
        ...shared,
        valid: true,
        status: 'verified',
        reason: 'verified',
        actual_sha256: actualSha256,
        actual_length: actualLength,
      });
    }
  }
  const verified = targets.filter((target) => target.valid).length;
  const failed = targets.filter((target) => !target.valid).length;
  const missing = targets.filter((target) => target.status === 'missing').length;
  const firstFailure = targets.find((target) => !target.valid);
  return {
    valid: failed === 0,
    reason: firstFailure?.reason ?? 'verified',
    ...(firstFailure?.message !== undefined ? { message: firstFailure.message } : {}),
    repository_id: normalized.repository_id,
    checked: targets.length,
    verified,
    failed,
    missing,
    targets,
  };
}


export type TufInstallStateRemovedTarget = TufInstallStateTarget & {
  target_path: string;
};

export type TufInstallStatePruneResult = {
  state: TufInstallState;
  removed: TufInstallStateRemovedTarget[];
  remaining_target_paths: string[];
};

const TUF_INSTALL_PRUNE_MAX_TARGETS = 32;

function invalidTufInstallPrune(message: string): never {
  fail('TUF_INSTALL_PRUNE_INVALID', message);
}

export function pruneTufInstallState(
  state: TufInstallState,
  targetPaths: readonly string[],
): TufInstallStatePruneResult {
  const normalized = validateTufInstallStateValue(state);
  if (
    !Array.isArray(targetPaths) ||
    targetPaths.length < 1 ||
    targetPaths.length > TUF_INSTALL_PRUNE_MAX_TARGETS
  ) {
    invalidTufInstallPrune(
      `TUF install prune target paths must contain between 1 and ${TUF_INSTALL_PRUNE_MAX_TARGETS} entries.`,
    );
  }
  const selected: string[] = [];
  const seenPaths = new Set<string>();
  for (let index = 0; index < targetPaths.length; index += 1) {
    const entry = targetPaths[index];
    if (typeof entry !== 'string' || entry.length === 0) {
      invalidTufInstallPrune(`TUF install prune target path ${index} must be a non-empty string.`);
    }
    try {
      assertTargetPath(entry);
    } catch (error) {
      if (error instanceof TufVerificationError) {
        invalidTufInstallPrune(`TUF install prune target path ${JSON.stringify(entry)} is invalid.`);
      }
      throw error;
    }
    const collisionKey = entry.toLowerCase();
    if (seenPaths.has(collisionKey)) {
      invalidTufInstallPrune(
        `TUF install prune target paths must be unique case-insensitively: duplicate ${entry}.`,
      );
    }
    seenPaths.add(collisionKey);
    if (!Object.prototype.hasOwnProperty.call(normalized.targets, entry)) {
      invalidTufInstallPrune(
        `TUF install prune target path ${JSON.stringify(entry)} is not recorded in install state.`,
      );
    }
    selected.push(entry);
  }
  selected.sort();
  const selectedSet = new Set(selected);
  const removed: TufInstallStateRemovedTarget[] = selected.map((targetPath) => ({
    target_path: targetPath,
    ...normalized.targets[targetPath]!,
  }));
  const remaining: Record<string, TufInstallStateTarget> = {};
  for (const targetPath of Object.keys(normalized.targets).sort()) {
    if (!selectedSet.has(targetPath)) {
      remaining[targetPath] = normalized.targets[targetPath]!;
    }
  }
  const nextState = validateTufInstallStateValue({
    state_version: 1,
    repository_id: normalized.repository_id,
    targets: remaining,
  });
  return {
    state: nextState,
    removed,
    remaining_target_paths: Object.keys(nextState.targets).sort(),
  };
}

export type TufSyncedRootDocument = {
  path: string;
  url: string;
  version: number;
  sha256: string;
  length: number;
  consistent_snapshot: boolean;
  attempts: TufMirrorFetchAttempt[];
  bytes: Uint8Array;
};

export type TufVerifiedRootDocument = {
  version: number;
  sha256: string;
  length: number;
  bytes: Uint8Array;
};

export type TufRootUpdateResult = {
  valid: boolean;
  reason: string;
  message?: string;
  repository_id?: string;
  consistent_snapshot?: boolean;
  previous_root_sha256: string;
  previous_root_version?: number;
  root_sha256: string;
  root_version?: number;
  updated: boolean;
  root?: TufVerifiedRootDocument;
  updates: TufSyncedRootDocument[];
  failed_path?: string;
  attempts: TufMirrorFetchAttempt[];
};

export type TufRootUpdateInput = {
  root: Uint8Array;
  mirrors: Uint8Array;
  expected_root_sha256: string;
  previous_mirrors?: Uint8Array;
  repository_id?: string;
  now?: Date | number | string;
  /** Require every role threshold to be met by valid ML-DSA-44/65/87 signatures alone (default true; false explicitly allows classical signatures). */
  require_pqc?: boolean;
  max_root_updates?: number;
  max_bytes?: number;
  timeout_ms?: number;
  fetchFn?: typeof fetch;
};

const TUF_ROOT_UPDATE_DEFAULT_MAX_UPDATES = 8;
const TUF_ROOT_UPDATE_MAX_UPDATES = 32;

export async function fetchTufVerifiedRootUpdate(
  input: TufRootUpdateInput,
): Promise<TufRootUpdateResult> {
  const rootVerification = verifyTufRootMetadata({
    root: input.root,
    expected_sha256: input.expected_root_sha256,
    ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
    ...(input.now !== undefined ? { now: input.now } : {}),
    ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
  });
  const previousRootSha256 = rootVerification.document_sha256;
  const base: TufRootUpdateResult = {
    valid: false,
    reason: rootVerification.reason,
    ...(rootVerification.message !== undefined ? { message: rootVerification.message } : {}),
    ...(rootVerification.repository_id !== undefined
      ? { repository_id: rootVerification.repository_id }
      : {}),
    consistent_snapshot: rootVerification.consistent_snapshot,
    previous_root_sha256: previousRootSha256,
    ...(rootVerification.version !== undefined
      ? { previous_root_version: rootVerification.version }
      : {}),
    root_sha256: previousRootSha256,
    ...(rootVerification.version !== undefined
      ? { root_version: rootVerification.version }
      : {}),
    updated: false,
    updates: [],
    attempts: [],
  };
  if (!rootVerification.valid) return base;
  if (rootVerification.version === undefined) {
    return {
      ...base,
      reason: 'TUF_ROOT_UPDATE_INVALID',
      message: 'Pinned root verification did not report a root version.',
    };
  }
  const fetchOptions = validateTufMirrorFetchOptions({
    ...(input.max_bytes !== undefined ? { maxBytes: input.max_bytes } : {}),
    ...(input.timeout_ms !== undefined ? { timeoutMs: input.timeout_ms } : {}),
  });
  if (!fetchOptions.ok) {
    return {
      ...base,
      reason: 'TUF_ROOT_UPDATE_INVALID',
      message: fetchOptions.message,
    };
  }
  const maxRootUpdates = input.max_root_updates ?? TUF_ROOT_UPDATE_DEFAULT_MAX_UPDATES;
  if (
    !Number.isSafeInteger(maxRootUpdates) ||
    maxRootUpdates < 1 ||
    maxRootUpdates > TUF_ROOT_UPDATE_MAX_UPDATES
  ) {
    return {
      ...base,
      reason: 'TUF_ROOT_UPDATE_INVALID',
      message: `TUF root update maxRootUpdates must be an integer between 1 and ${TUF_ROOT_UPDATE_MAX_UPDATES}.`,
    };
  }
  const fetchFn = input.fetchFn ?? globalThis.fetch;
  if (typeof fetchFn !== 'function') {
    return {
      ...base,
      reason: 'TUF_ROOT_UPDATE_INVALID',
      message: 'TUF root update requires a fetch implementation.',
    };
  }

  const initialVersion = rootVerification.version;
  const initialConsistentSnapshot = rootVerification.consistent_snapshot;
  const repositoryId = rootVerification.repository_id;
  const rootBytes = input.root;
  const attempts: TufMirrorFetchAttempt[] = [];
  const updates: TufSyncedRootDocument[] = [];
  const deadline = performance.now() + fetchOptions.timeoutMs;
  let previousRootBytes = rootBytes;
  let currentVersion = initialVersion;
  let currentSha256 = previousRootSha256;
  let currentConsistentSnapshot = initialConsistentSnapshot;

  const fail = (
    reason: string,
    message?: string,
    failedPath?: string,
  ): TufRootUpdateResult => ({
    ...base,
    valid: false,
    reason,
    ...(message !== undefined ? { message } : {}),
    ...(failedPath !== undefined ? { failed_path: failedPath } : {}),
    attempts: [...attempts],
  });

  type RootFetchOutcome =
    | {
        kind: 'ok';
        url: string;
        sha256: string;
        length: number;
        bytes: Uint8Array;
        attempts: TufMirrorFetchAttempt[];
      }
    | { kind: 'timeout' }
    | {
        kind: 'failed';
        reason: string;
        message: string;
        all404: boolean;
        all400Or404: boolean;
      };

  const fetchRootDocument = async (path: string): Promise<RootFetchOutcome> => {
    const remaining = deadline - performance.now();
    if (remaining <= 0) return { kind: 'timeout' };
    const fetchTimeoutMs = Math.min(
      fetchOptions.timeoutMs,
      Math.max(1, Math.ceil(remaining)),
    );
    const fetched = await fetchTufMirrorResource({
      root: input.root,
      mirrors: input.mirrors,
      expected_root_sha256: input.expected_root_sha256,
      kind: 'metadata',
      path,
      ...(input.previous_mirrors !== undefined ? { previous_mirrors: input.previous_mirrors } : {}),
      ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
      ...(input.now !== undefined ? { now: input.now } : {}),
      ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
      max_bytes: fetchOptions.maxBytes,
      timeout_ms: fetchTimeoutMs,
      fetchFn,
    });
    attempts.push(...fetched.attempts);
    if (
      fetched.valid &&
      fetched.fetched &&
      fetched.url !== undefined &&
      fetched.sha256 !== undefined &&
      fetched.length !== undefined
    ) {
      return {
        kind: 'ok',
        url: fetched.url,
        sha256: fetched.sha256,
        length: fetched.length,
        bytes: fetched.bytes,
        attempts: [...fetched.attempts],
      };
    }
    const allCandidatesFailed =
      fetched.reason === 'TUF_MIRROR_FETCH_FAILED' &&
      fetched.candidates.length > 0 &&
      fetched.attempts.length === fetched.candidates.length;
    const all404 =
      allCandidatesFailed &&
      fetched.attempts.every(
        (attempt) =>
          attempt.reason === 'TUF_MIRROR_FETCH_HTTP_STATUS' &&
          attempt.http_status === 404,
      );
    const all400Or404 =
      allCandidatesFailed &&
      fetched.attempts.every(
        (attempt) =>
          attempt.reason === 'TUF_MIRROR_FETCH_HTTP_STATUS' &&
          (attempt.http_status === 400 || attempt.http_status === 404),
      );
    return {
      kind: 'failed',
      reason: fetched.reason,
      message: fetched.message ?? `Failed to fetch root metadata ${path}.`,
      all404,
      all400Or404,
    };
  };

  const verifyAndApply = (
    fetched: Extract<RootFetchOutcome, { kind: 'ok' }>,
    path: string,
  ): TufRootUpdateResult | null => {
    const verification = verifyTufRootMetadata({
      root: fetched.bytes,
      previous_root: previousRootBytes,
      expected_sha256: fetched.sha256,
      ...(repositoryId !== undefined ? { repository_id: repositoryId } : {}),
      ...(input.now !== undefined ? { now: input.now } : {}),
      ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
    });
    if (!verification.valid) {
      return fail(
        verification.reason,
        verification.message ?? 'Root update verification failed.',
        path,
      );
    }
    if (verification.version === undefined) {
      return fail(
        'TUF_ROOT_UPDATE_INVALID',
        'Verified root update did not report a root version.',
        path,
      );
    }
    updates.push({
      path,
      url: fetched.url,
      version: verification.version,
      sha256: fetched.sha256,
      length: fetched.length,
      consistent_snapshot: verification.consistent_snapshot,
      attempts: fetched.attempts,
      bytes: fetched.bytes,
    });
    previousRootBytes = fetched.bytes;
    currentVersion = verification.version;
    currentSha256 = fetched.sha256;
    currentConsistentSnapshot = verification.consistent_snapshot;
    return null;
  };

  for (;;) {
    if (currentConsistentSnapshot) {
      const path = `${currentVersion + 1}.root.json`;
      const fetched = await fetchRootDocument(path);
      if (fetched.kind === 'timeout') {
        return fail(
          'TUF_ROOT_UPDATE_TIMEOUT',
          `Root update timed out before fetching ${path}.`,
          path,
        );
      }
      if (fetched.kind === 'failed') {
        if (fetched.all404) break;
        return fail(fetched.reason, fetched.message, path);
      }
      if (updates.length >= maxRootUpdates) {
        return fail(
          'TUF_ROOT_UPDATE_LIMIT_EXCEEDED',
          `Root update chain exceeds maxRootUpdates (${maxRootUpdates}).`,
          path,
        );
      }
      const failure = verifyAndApply(fetched, path);
      if (failure !== null) return failure;
      continue;
    }

    const legacyPath = 'root.json';
    const legacy = await fetchRootDocument(legacyPath);
    if (legacy.kind === 'timeout') {
      return fail(
        'TUF_ROOT_UPDATE_TIMEOUT',
        `Root update timed out before fetching ${legacyPath}.`,
        legacyPath,
      );
    }
    if (legacy.kind === 'failed') {
      if (!legacy.all400Or404) {
        return fail(legacy.reason, legacy.message, legacyPath);
      }
      const fallbackPath = `${currentVersion + 1}.root.json`;
      const fallback = await fetchRootDocument(fallbackPath);
      if (fallback.kind === 'timeout') {
        return fail(
          'TUF_ROOT_UPDATE_TIMEOUT',
          `Root update timed out before fetching ${fallbackPath}.`,
          fallbackPath,
        );
      }
      if (fallback.kind === 'failed') {
        if (fallback.all404 && updates.length > 0) break;
        return fail(fallback.reason, fallback.message, fallbackPath);
      }
      if (updates.length >= maxRootUpdates) {
        return fail(
          'TUF_ROOT_UPDATE_LIMIT_EXCEEDED',
          `Root update chain exceeds maxRootUpdates (${maxRootUpdates}).`,
          fallbackPath,
        );
      }
      const failure = verifyAndApply(fallback, fallbackPath);
      if (failure !== null) return failure;
      continue;
    }
    if (legacy.sha256 === previousRootSha256) break;
    if (updates.length >= maxRootUpdates) {
      return fail(
        'TUF_ROOT_UPDATE_LIMIT_EXCEEDED',
        `Root update chain exceeds maxRootUpdates (${maxRootUpdates}).`,
        legacyPath,
      );
    }
    const failure = verifyAndApply(legacy, legacyPath);
    if (failure !== null) return failure;
    if (!currentConsistentSnapshot) break;
  }

  return {
    ...base,
    valid: true,
    reason: updates.length > 0 ? 'updated' : 'up_to_date',
    consistent_snapshot: currentConsistentSnapshot,
    root_sha256: currentSha256,
    root_version: currentVersion,
    updated: updates.length > 0,
    root: {
      version: currentVersion,
      sha256: currentSha256,
      length: previousRootBytes.byteLength,
      bytes: previousRootBytes,
    },
    updates,
    attempts: [...attempts],
  };
}

export type TufVerifiedMirrorsDocument = {
  version: number;
  sha256: string;
  length: number;
  bytes: Uint8Array;
};

export type TufClientRefreshResult = {
  valid: boolean;
  reason: string;
  message?: string;
  previous_root_sha256: string;
  previous_root_version?: number;
  root_sha256: string;
  root_version?: number;
  repository_id?: string;
  consistent_snapshot?: boolean;
  root_updated: boolean;
  root_update?: TufRootUpdateResult;
  mirrors_verification?: TufMirrorsVerification;
  mirrors?: TufVerifiedMirrorsDocument;
  metadata?: TufMetadataSyncResult;
  state?: TufClientState;
  failed_path?: string;
  attempts: TufMirrorFetchAttempt[];
};

export type TufClientRefreshInput = {
  root: Uint8Array;
  mirrors: Uint8Array;
  expected_root_sha256: string;
  updated_mirrors?: Uint8Array;
  previous_state?: TufClientState;
  previous_mirrors?: Uint8Array;
  previous_targets?: Uint8Array;
  previous_snapshot?: Uint8Array;
  previous_timestamp?: Uint8Array;
  previous_delegated_roles?: Record<string, Uint8Array>;
  repository_id?: string;
  now?: Date | number | string;
  /** Require every role threshold to be met by valid ML-DSA-44/65/87 signatures alone (default true; false explicitly allows classical signatures). */
  require_pqc?: boolean;
  max_root_updates?: number;
  max_bytes?: number;
  timeout_ms?: number;
  fetchFn?: typeof fetch;
};

export async function refreshTufClient(
  input: TufClientRefreshInput,
): Promise<TufClientRefreshResult> {
  const expectedRootSha256 =
    typeof input?.expected_root_sha256 === 'string' ? input.expected_root_sha256 : '';
  const invalidBase: TufClientRefreshResult = {
    valid: false,
    reason: 'TUF_CLIENT_REFRESH_INVALID',
    previous_root_sha256: expectedRootSha256,
    root_sha256: expectedRootSha256,
    root_updated: false,
    attempts: [],
  };
  if (typeof input !== 'object' || input === null) {
    return {
      ...invalidBase,
      message: 'TUF client refresh input must be an object.',
    };
  }
  const hasRawPrevious =
    input.previous_mirrors !== undefined ||
    input.previous_targets !== undefined ||
    input.previous_snapshot !== undefined ||
    input.previous_timestamp !== undefined ||
    input.previous_delegated_roles !== undefined;
  if (input.previous_state !== undefined && hasRawPrevious) {
    return {
      ...invalidBase,
      message: 'previousState cannot be combined with previous metadata or mirrors inputs.',
    };
  }
  let previousInputs: TufClientStatePreviousInputs | undefined;
  if (input.previous_state !== undefined) {
    try {
      previousInputs = tufClientStatePreviousInputs(input.previous_state);
    } catch (error) {
      if (error instanceof TufVerificationError) {
        return {
          ...invalidBase,
          reason: error.code,
          message: error.message,
        };
      }
      throw error;
    }
    if (input.previous_state.root_sha256 !== input.expected_root_sha256) {
      return {
        ...invalidBase,
        reason: 'TUF_CLIENT_STATE_INVALID',
        message: 'Previous TUF client state root_sha256 does not match expectedRootSha256.',
      };
    }
    if (
      input.repository_id !== undefined &&
      input.previous_state.repository_id !== input.repository_id
    ) {
      return {
        ...invalidBase,
        reason: 'TUF_CLIENT_STATE_INVALID',
        message: 'Previous TUF client state repository_id does not match repositoryId.',
      };
    }
  }

  const startedAt = performance.now();
  const rootUpdate = await fetchTufVerifiedRootUpdate({
    root: input.root,
    mirrors: input.mirrors,
    expected_root_sha256: input.expected_root_sha256,
    ...(input.previous_mirrors !== undefined
      ? { previous_mirrors: input.previous_mirrors }
      : {}),
    ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
    ...(input.now !== undefined ? { now: input.now } : {}),
    ...(input.max_root_updates !== undefined ? { max_root_updates: input.max_root_updates } : {}),
    ...(input.max_bytes !== undefined ? { max_bytes: input.max_bytes } : {}),
    ...(input.timeout_ms !== undefined ? { timeout_ms: input.timeout_ms } : {}),
    ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
    ...(input.fetchFn ? { fetchFn: input.fetchFn } : {}),
  });
  const afterRootBase = (
    attempts: TufMirrorFetchAttempt[] = [...rootUpdate.attempts],
  ): TufClientRefreshResult => ({
    ...invalidBase,
    previous_root_sha256: rootUpdate.previous_root_sha256,
    ...(rootUpdate.previous_root_version !== undefined
      ? { previous_root_version: rootUpdate.previous_root_version }
      : {}),
    root_sha256: rootUpdate.root_sha256,
    ...(rootUpdate.root_version !== undefined
      ? { root_version: rootUpdate.root_version }
      : {}),
    ...(rootUpdate.repository_id !== undefined
      ? { repository_id: rootUpdate.repository_id }
      : {}),
    ...(rootUpdate.consistent_snapshot !== undefined
      ? { consistent_snapshot: rootUpdate.consistent_snapshot }
      : {}),
    root_updated: rootUpdate.updated,
    root_update: rootUpdate,
    attempts,
  });
  if (!rootUpdate.valid) {
    return {
      ...afterRootBase(),
      valid: false,
      reason: rootUpdate.reason,
      ...(rootUpdate.message !== undefined ? { message: rootUpdate.message } : {}),
      ...(rootUpdate.failed_path !== undefined ? { failed_path: rootUpdate.failed_path } : {}),
    };
  }
  const finalRootBytes = rootUpdate.root?.bytes;
  const finalRootSha256 = rootUpdate.root_sha256;
  const finalRootVersion = rootUpdate.root_version;
  const finalConsistentSnapshot = rootUpdate.consistent_snapshot;
  if (
    finalRootBytes === undefined ||
    finalRootVersion === undefined ||
    finalConsistentSnapshot === undefined
  ) {
    return {
      ...afterRootBase(),
      reason: 'TUF_CLIENT_REFRESH_INVALID',
      message: 'Verified root update result is missing final root context.',
    };
  }

  const initialMirrorsVerification = verifyTufMirrorsMetadata({
    root: input.root,
    mirrors: input.mirrors,
    expected_root_sha256: input.expected_root_sha256,
    ...(input.previous_mirrors !== undefined
      ? { previous_mirrors: input.previous_mirrors }
      : {}),
    ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
    ...(input.now !== undefined ? { now: input.now } : {}),
    ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
  });
  if (!initialMirrorsVerification.valid || initialMirrorsVerification.version === undefined) {
    return {
      ...afterRootBase(),
      reason: initialMirrorsVerification.reason,
      ...(initialMirrorsVerification.message !== undefined
        ? { message: initialMirrorsVerification.message }
        : {}),
      mirrors_verification: initialMirrorsVerification,
    };
  }

  const resolvedTimeoutMs = input.timeout_ms ?? 10_000;
  const attempts: TufMirrorFetchAttempt[] = [...rootUpdate.attempts];
  let selectedVerification: TufMirrorsVerification | undefined;
  let selectedMirrorsBytes: Uint8Array | undefined;
  let selectedMirrorsPrevious: Uint8Array | undefined;

  if (rootUpdate.updates.length === 0) {
    const selectedInput =
      input.updated_mirrors !== undefined ? input.updated_mirrors : input.mirrors;
    const selectedPrevious =
      input.updated_mirrors !== undefined ? input.mirrors : input.previous_mirrors;
    const verification = verifyTufMirrorsMetadata({
      root: finalRootBytes,
      mirrors: selectedInput,
      expected_root_sha256: finalRootSha256,
      ...(selectedPrevious !== undefined ? { previous_mirrors: selectedPrevious } : {}),
      ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
      ...(input.now !== undefined ? { now: input.now } : {}),
      ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
    });
    if (!verification.valid || verification.version === undefined) {
      return {
        ...afterRootBase(attempts),
        reason: verification.reason,
        ...(verification.message !== undefined ? { message: verification.message } : {}),
        mirrors_verification: verification,
      };
    }
    selectedVerification = verification;
    selectedMirrorsBytes = selectedInput;
    selectedMirrorsPrevious = selectedPrevious;
  } else {
    let currentRootInput: Uint8Array = input.root;
    let currentRootSha256 = input.expected_root_sha256;
    let currentMirrorsInput: Uint8Array = input.mirrors;
    let currentMirrorsPrevious: Uint8Array | undefined = input.previous_mirrors;
    let currentMirrorsVersion = initialMirrorsVerification.version;
    for (let index = 0; index < rootUpdate.updates.length; index += 1) {
      const update = rootUpdate.updates[index]!;
      const isFinal = index === rootUpdate.updates.length - 1;
      const previousMirrorsInput = currentMirrorsInput;
      const nextMirrorsVersion = currentMirrorsVersion + 1;
      let selectedInput: Uint8Array;
      if (isFinal && input.updated_mirrors !== undefined) {
        selectedInput = input.updated_mirrors;
      } else {
        const mirrorsPath = update.consistent_snapshot
          ? `${nextMirrorsVersion}.mirrors.json`
          : 'mirrors.json';
        const remainingBeforeMirrors =
          resolvedTimeoutMs - (performance.now() - startedAt);
        if (remainingBeforeMirrors <= 0) {
          return {
            ...afterRootBase(attempts),
            reason: 'TUF_CLIENT_REFRESH_TIMEOUT',
            message:
              'TUF client refresh timed out before fetching reissued mirrors metadata.',
            ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
            failed_path: mirrorsPath,
          };
        }
        const fetchedMirrors = await fetchTufMirrorResource({
          root: currentRootInput,
          mirrors: currentMirrorsInput,
          expected_root_sha256: currentRootSha256,
          kind: 'metadata',
          path: mirrorsPath,
          ...(currentMirrorsPrevious !== undefined
            ? { previous_mirrors: currentMirrorsPrevious }
            : {}),
          ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
          ...(input.now !== undefined ? { now: input.now } : {}),
          ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
          max_bytes: input.max_bytes,
          timeout_ms: Math.min(60_000, Math.max(1, Math.ceil(remainingBeforeMirrors))),
          ...(input.fetchFn ? { fetchFn: input.fetchFn } : {}),
        });
        attempts.push(...fetchedMirrors.attempts);
        if (
          !fetchedMirrors.valid ||
          !fetchedMirrors.fetched ||
          fetchedMirrors.sha256 === undefined ||
          fetchedMirrors.length === undefined
        ) {
          return {
            ...afterRootBase(attempts),
            reason: fetchedMirrors.reason,
            ...(fetchedMirrors.message !== undefined
              ? { message: fetchedMirrors.message }
              : {}),
            failed_path: mirrorsPath,
          };
        }
        selectedInput = fetchedMirrors.bytes;
      }
      const verification = verifyTufMirrorsMetadata({
        root: update.bytes,
        mirrors: selectedInput,
        expected_root_sha256: update.sha256,
        previous_mirrors: previousMirrorsInput,
        ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
        ...(input.now !== undefined ? { now: input.now } : {}),
        ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
      });
      if (!verification.valid || verification.version === undefined) {
        return {
          ...afterRootBase(attempts),
          reason: verification.reason,
          ...(verification.message !== undefined ? { message: verification.message } : {}),
          mirrors_verification: verification,
        };
      }
      if (isFinal) {
        selectedVerification = verification;
        selectedMirrorsBytes = selectedInput;
        selectedMirrorsPrevious = previousMirrorsInput;
      }
      currentRootInput = update.bytes;
      currentRootSha256 = update.sha256;
      currentMirrorsInput = selectedInput;
      currentMirrorsPrevious = previousMirrorsInput;
      currentMirrorsVersion = verification.version;
    }
  }
  const finalMirrorsVersion = selectedVerification?.version;
  if (
    selectedVerification === undefined ||
    finalMirrorsVersion === undefined ||
    selectedMirrorsBytes === undefined
  ) {
    return {
      ...afterRootBase(attempts),
      reason: 'TUF_CLIENT_REFRESH_INVALID',
      message: 'Verified mirrors result is missing final context.',
    };
  }
  const mirrorsVerification = selectedVerification;
  const mirrorsDocument: TufVerifiedMirrorsDocument = {
    version: finalMirrorsVersion,
    sha256: mirrorsVerification.document_sha256,
    length: selectedMirrorsBytes.byteLength,
    bytes: selectedMirrorsBytes,
  };

  const remainingBeforeMetadata = resolvedTimeoutMs - (performance.now() - startedAt);
  if (remainingBeforeMetadata <= 0) {
    return {
      ...afterRootBase(attempts),
      reason: 'TUF_CLIENT_REFRESH_TIMEOUT',
      message: 'TUF client refresh timed out before metadata sync.',
      mirrors_verification: mirrorsVerification,
      mirrors: mirrorsDocument,
    };
  }
  const previousTargets = previousInputs?.previousTargets ?? input.previous_targets;
  const previousSnapshot = previousInputs?.previousSnapshot ?? input.previous_snapshot;
  const previousTimestamp = previousInputs?.previousTimestamp ?? input.previous_timestamp;
  const previousDelegatedRoles =
    previousInputs?.previousDelegatedRoles ?? input.previous_delegated_roles;
  const metadata = await fetchTufVerifiedMetadata({
    root: finalRootBytes,
    mirrors: selectedMirrorsBytes,
    expected_root_sha256: finalRootSha256,
    ...(selectedMirrorsPrevious !== undefined
      ? { previous_mirrors: selectedMirrorsPrevious }
      : {}),
    ...(previousTargets !== undefined ? { previous_targets: previousTargets } : {}),
    ...(previousSnapshot !== undefined ? { previous_snapshot: previousSnapshot } : {}),
    ...(previousTimestamp !== undefined ? { previous_timestamp: previousTimestamp } : {}),
    ...(previousDelegatedRoles !== undefined ? { previous_delegated_roles: previousDelegatedRoles } : {}),
    ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
    ...(input.now !== undefined ? { now: input.now } : {}),
    ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
    ...(input.max_bytes !== undefined ? { max_bytes: input.max_bytes } : {}),
    timeout_ms: Math.min(60_000, Math.max(1, Math.ceil(remainingBeforeMetadata))),
    ...(input.fetchFn ? { fetchFn: input.fetchFn } : {}),
  });
  attempts.push(...metadata.attempts);
  const metadataContext: TufClientRefreshResult = {
    ...afterRootBase(attempts),
    mirrors_verification: mirrorsVerification,
    mirrors: mirrorsDocument,
    metadata,
  };
  if (!metadata.valid) {
    return {
      ...metadataContext,
      reason: metadata.reason,
      ...(metadata.message !== undefined ? { message: metadata.message } : {}),
      ...(metadata.failed_path !== undefined ? { failed_path: metadata.failed_path } : {}),
    };
  }
  let state: TufClientState;
  try {
    state = createTufClientState(metadata);
  } catch (error) {
    if (error instanceof TufVerificationError) {
      return {
        ...metadataContext,
        reason: error.code,
        message: error.message,
      };
    }
    throw error;
  }
  return {
    ...metadataContext,
    valid: true,
    reason: 'refreshed',
    root_sha256: metadata.root_sha256,
    ...(metadata.root_version !== undefined ? { root_version: metadata.root_version } : {}),
    ...(metadata.repository_id !== undefined
      ? { repository_id: metadata.repository_id }
      : {}),
    ...(metadata.consistent_snapshot !== undefined
      ? { consistent_snapshot: metadata.consistent_snapshot }
      : {}),
    state,
  };
}


export type TufClientUpdateInput = TufClientRefreshInput & {
  target_paths: string[];
  previous_install_state?: TufInstallState;
};

export type TufClientUpdateResult = {
  valid: boolean;
  reason: string;
  message?: string;
  previous_root_sha256: string;
  previous_root_version?: number;
  root_sha256: string;
  root_version?: number;
  repository_id?: string;
  consistent_snapshot?: boolean;
  root_updated: boolean;
  target_paths: string[];
  refresh?: TufClientRefreshResult;
  targets?: TufVerifiedTargetsResult;
  install_state?: TufInstallState;
  failed_path?: string;
  failed_target_path?: string;
  attempts: TufMirrorFetchAttempt[];
};

export async function updateTufClient(
  input: TufClientUpdateInput,
): Promise<TufClientUpdateResult> {
  const expectedRootSha256 =
    typeof input?.expected_root_sha256 === 'string' ? input.expected_root_sha256 : '';
  const invalidBase: TufClientUpdateResult = {
    valid: false,
    reason: 'TUF_CLIENT_UPDATE_INVALID',
    previous_root_sha256: expectedRootSha256,
    root_sha256: expectedRootSha256,
    root_updated: false,
    target_paths: [],
    attempts: [],
  };
  if (typeof input !== 'object' || input === null) {
    return {
      ...invalidBase,
      message: 'TUF client update input must be an object.',
    };
  }
  const validatedPaths = validateTufTargetBatchPaths(input.target_paths);
  if (!validatedPaths.ok) {
    return {
      ...invalidBase,
      reason: validatedPaths.reason,
      message: validatedPaths.message,
    };
  }
  const targetPaths = validatedPaths.paths;
  if (
    input.timeout_ms !== undefined &&
    (!Number.isSafeInteger(input.timeout_ms) ||
      input.timeout_ms < 1 ||
      input.timeout_ms > TUF_MIRROR_FETCH_MAX_TIMEOUT_MS)
  ) {
    return {
      ...invalidBase,
      reason: 'TUF_CLIENT_UPDATE_INVALID',
      message: `TUF client update timeout_ms must be an integer between 1 and ${TUF_MIRROR_FETCH_MAX_TIMEOUT_MS}.`,
    };
  }
  const timeoutMs = input.timeout_ms ?? TUF_MIRROR_FETCH_DEFAULT_TIMEOUT_MS;
  let previousInstallState: TufInstallState | undefined;
  if (input.previous_install_state !== undefined) {
    try {
      previousInstallState = validateTufInstallStateValue(input.previous_install_state);
    } catch (error) {
      if (error instanceof TufVerificationError) {
        return {
          ...invalidBase,
          reason: error.code,
          message: error.message,
        };
      }
      throw error;
    }
    if (
      input.repository_id !== undefined &&
      previousInstallState.repository_id !== input.repository_id
    ) {
      return {
        ...invalidBase,
        reason: 'TUF_INSTALL_STATE_INVALID',
        message: 'Previous install state repository_id does not match repository_id.',
      };
    }
    if (
      input.previous_state !== undefined &&
      previousInstallState.repository_id !== input.previous_state.repository_id
    ) {
      return {
        ...invalidBase,
        reason: 'TUF_INSTALL_STATE_INVALID',
        message: 'Previous install state repository_id does not match previous_state.repository_id.',
      };
    }
    const existingByLower = new Map<string, string>();
    for (const existingPath of Object.keys(previousInstallState.targets)) {
      existingByLower.set(existingPath.toLowerCase(), existingPath);
    }
    const mergedKeys = new Set(existingByLower.keys());
    for (const targetPath of targetPaths) {
      const collisionKey = targetPath.toLowerCase();
      const existingPath = existingByLower.get(collisionKey);
      if (existingPath !== undefined && existingPath !== targetPath) {
        return {
          ...invalidBase,
          reason: 'TUF_INSTALL_STATE_INVALID',
          message: `Requested target path ${targetPath} conflicts case-insensitively with existing install state entry ${existingPath}.`,
        };
      }
      mergedKeys.add(collisionKey);
    }
    if (mergedKeys.size > TUF_INSTALL_STATE_MAX_TARGETS) {
      return {
        ...invalidBase,
        reason: 'TUF_INSTALL_STATE_INVALID',
        message: `TUF install state.targets must contain at most ${TUF_INSTALL_STATE_MAX_TARGETS} entries.`,
      };
    }
  }
  const startedAt = performance.now();
  const refresh = await refreshTufClient(input);
  const withRefresh = (
    overrides: Partial<TufClientUpdateResult>,
  ): TufClientUpdateResult => ({
    valid: false,
    reason: refresh.reason,
    ...(refresh.message !== undefined ? { message: refresh.message } : {}),
    previous_root_sha256: refresh.previous_root_sha256,
    ...(refresh.previous_root_version !== undefined
      ? { previous_root_version: refresh.previous_root_version }
      : {}),
    root_sha256: refresh.root_sha256,
    ...(refresh.root_version !== undefined ? { root_version: refresh.root_version } : {}),
    ...(refresh.repository_id !== undefined ? { repository_id: refresh.repository_id } : {}),
    ...(refresh.consistent_snapshot !== undefined
      ? { consistent_snapshot: refresh.consistent_snapshot }
      : {}),
    root_updated: refresh.root_updated,
    target_paths: targetPaths,
    refresh,
    ...(refresh.failed_path !== undefined ? { failed_path: refresh.failed_path } : {}),
    attempts: [...refresh.attempts],
    ...overrides,
  });
  if (!refresh.valid) {
    return withRefresh({});
  }
  const rootBytes = refresh.root_update?.root?.bytes;
  const mirrorsBytes = refresh.mirrors?.bytes;
  const metadata = refresh.metadata;
  if (
    rootBytes === undefined ||
    mirrorsBytes === undefined ||
    metadata === undefined ||
    refresh.state === undefined
  ) {
    return withRefresh({
      reason: 'TUF_CLIENT_UPDATE_INVALID',
      message: 'Verified client refresh result is missing final root, mirrors, metadata, or state.',
    });
  }
  if (
    previousInstallState !== undefined &&
    metadata.repository_id !== undefined &&
    previousInstallState.repository_id !== metadata.repository_id
  ) {
    return withRefresh({
      reason: 'TUF_INSTALL_STATE_INVALID',
      message: 'Previous install state repository_id does not match the refreshed repository.',
    });
  }
  const remaining = timeoutMs - (performance.now() - startedAt);
  if (remaining <= 0) {
    return withRefresh({
      reason: 'TUF_CLIENT_UPDATE_TIMEOUT',
      message: 'TUF client update timed out before fetching target content.',
    });
  }
  const targets = await fetchTufVerifiedTargetsFromMetadata({
    metadata,
    target_paths: targetPaths,
    root: rootBytes,
    mirrors: mirrorsBytes,
    expected_root_sha256: refresh.root_sha256,
    ...(metadata.repository_id !== undefined ? { repository_id: metadata.repository_id } : {}),
    ...(input.now !== undefined ? { now: input.now } : {}),
    ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
    ...(input.max_bytes !== undefined ? { max_bytes: input.max_bytes } : {}),
    deadline: startedAt + timeoutMs,
    ...(input.fetchFn ? { fetchFn: input.fetchFn } : {}),
  });
  const metadataAttempts = metadata.attempts.length;
  const targetOnlyAttempts = targets.attempts.slice(metadataAttempts);
  const combinedAttempts = [...refresh.attempts, ...targetOnlyAttempts];
  if (!targets.valid) {
    return withRefresh({
      reason: targets.reason,
      ...(targets.message !== undefined ? { message: targets.message } : {}),
      ...(targets.failed_path !== undefined ? { failed_path: targets.failed_path } : {}),
      ...(targets.failed_target_path !== undefined
        ? { failed_target_path: targets.failed_target_path }
        : {}),
      targets,
      attempts: combinedAttempts,
    });
  }
  let installState: TufInstallState;
  try {
    installState = createTufInstallState(targets, previousInstallState);
  } catch (error) {
    if (error instanceof TufVerificationError) {
      return withRefresh({
        reason: error.code,
        message: error.message,
        targets,
        attempts: combinedAttempts,
      });
    }
    throw error;
  }
  return withRefresh({
    valid: true,
    reason: 'updated',
    targets,
    install_state: installState,
    attempts: combinedAttempts,
  });
}

export type TufStagedUpdateVersions = {
  root: number;
  targets: number;
  snapshot: number | null;
  timestamp: number | null;
  delegated: Record<string, number>;
};

export type TufStagedUpdatePlanTarget = {
  target_path: string;
  action: 'install' | 'update' | 'unchanged';
  targets_role: string;
  targets_version: number;
  target_sha256: string;
  length: number;
  previous_sha256?: string;
  previous_length?: number;
};

export type TufStagedUpdatePlan = {
  valid: boolean;
  reason: string;
  message?: string;
  previous_generation_id: string | null;
  previous_root_sha256: string;
  previous_root_version?: number;
  root_sha256: string;
  root_version?: number;
  repository_id?: string;
  consistent_snapshot?: boolean;
  root_updated: boolean;
  target_paths: string[];
  targets: TufStagedUpdatePlanTarget[];
  install_target_paths: string[];
  update_target_paths: string[];
  unchanged_target_paths: string[];
  all_install_target_paths: string[];
  preserved_target_paths: string[];
  versions?: TufStagedUpdateVersions;
  previous_versions?: TufStagedUpdateVersions;
  state?: TufClientState;
  failed_path?: string;
  attempts: TufMirrorFetchAttempt[];
};

export type TufStagedUpdateCheckInput = {
  root: Uint8Array;
  mirrors: Uint8Array;
  expected_root_sha256: string;
  updated_mirrors?: Uint8Array;
  previous_state?: TufClientState;
  previous_install_state?: TufInstallState;
  previous_generation_id?: string | null;
  repository_id?: string;
  now?: Date | number | string;
  require_pqc?: boolean;
  max_root_updates?: number;
  max_bytes?: number;
  timeout_ms?: number;
  fetchFn?: typeof fetch;
  target_paths: string[];
};

export type TufStagedHighWaterVerification = {
  valid: boolean;
  reason: string;
  message?: string;
};

export type TufStagedTargetBindingInput = {
  repository_id: string;
  targets: string;
  delegated?: Record<string, string>;
  install_state: TufInstallState;
  allow_missing?: boolean;
};

/** Verify install-state target bindings against verified targets/delegated metadata and root context. */
export function verifyTufStagedTargetBindings(
  input: TufStagedTargetBindingInput,
): TufStagedHighWaterVerification {
  try {
    const targets = parseTufMetadataBytes(
      new Uint8Array(Buffer.from(input.targets, 'utf8')),
      input.repository_id,
      'targets',
    ) as ParsedTargets;
    const delegated = new Map<string, ParsedTargets>();
    for (const [roleName, text] of Object.entries(input.delegated ?? {})) {
      const parsed = parseTufMetadataBytes(
        new Uint8Array(Buffer.from(text, 'utf8')),
        input.repository_id,
        'targets',
      ) as ParsedTargets;
      if (parsed.signed.signet.role_name !== roleName) {
        return {
          valid: false,
          reason: 'TUF_DELEGATED_ROLE_MISMATCH',
          message: `Delegated targets metadata role_name must match role ${roleName}.`,
        };
      }
      delegated.set(roleName, parsed);
    }
    const state = validateTufInstallStateValue(input.install_state);
    for (const targetPath of Object.keys(state.targets).sort()) {
      const entry = state.targets[targetPath]!;
      let resolved: { record: TufTarget; role: string; version: number };
      try {
        resolved = resolveVerifiedTufTarget({ targets, delegated, targetPath });
      } catch (error) {
        if (error instanceof TufVerificationError) {
          if (input.allow_missing === true && error.code === 'TUF_TARGET_NOT_FOUND') {
            continue;
          }
          return { valid: false, reason: error.code, message: error.message };
        }
        throw error;
      }
      if (
        entry.sha256 !== resolved.record.hashes.sha256 ||
        entry.length !== resolved.record.length ||
        entry.targets_role !== resolved.role ||
        entry.targets_version > resolved.version
      ) {
        return {
          valid: false,
          reason: 'TUF_GENERATION_CORRUPT',
          message: `Install state target does not match verified targets metadata: ${targetPath}.`,
        };
      }
    }
    return { valid: true, reason: 'verified' };
  } catch (error) {
    if (error instanceof TufVerificationError) {
      return { valid: false, reason: error.code, message: error.message };
    }
    throw error;
  }
}

/** Validate that a newly verified client state does not regress a previous state. */
export function validateTufStagedUpdateHighWater(
  previousState: TufClientState,
  nextState: TufClientState,
): TufStagedHighWaterVerification {
  let previous: TufClientState;
  let next: TufClientState;
  try {
    previous = validateTufClientStateValue(previousState);
    next = validateTufClientStateValue(nextState);
  } catch (error) {
    if (error instanceof TufVerificationError) {
      return { valid: false, reason: error.code, message: error.message };
    }
    throw error;
  }
  if (previous.repository_id !== next.repository_id) {
    return {
      valid: false,
      reason: 'TUF_CLIENT_STATE_INVALID',
      message: 'TUF client state repository_id changed between generations.',
    };
  }
  if (next.root_version < previous.root_version) {
    return {
      valid: false,
      reason: 'TUF_VERSION_ROLLBACK',
      message: 'TUF root version regressed relative to the previous client state.',
    };
  }
  if (
    next.root_version === previous.root_version &&
    next.root_sha256 !== previous.root_sha256
  ) {
    return {
      valid: false,
      reason: 'TUF_VERSION_ROLLBACK',
      message: 'TUF root bytes changed without advancing the root version.',
    };
  }
  if (previous.consistent_snapshot && !next.consistent_snapshot) {
    return {
      valid: false,
      reason: 'TUF_CONSISTENT_SNAPSHOT_DOWNGRADE',
      message: 'TUF consistent_snapshot cannot be disabled after it is enabled.',
    };
  }
  const checkEntry = (
    label: string,
    previousEntry: TufClientStateEntry | undefined,
    nextEntry: TufClientStateEntry | undefined,
  ): TufStagedHighWaterVerification | null => {
    if (previousEntry === undefined) return null;
    if (nextEntry === undefined) {
      return {
        valid: false,
        reason: 'TUF_VERSION_ROLLBACK',
        message: `TUF ${label} metadata is missing relative to the previous client state.`,
      };
    }
    if (nextEntry.version === previousEntry.version) {
      if (
        nextEntry.text !== previousEntry.text ||
        nextEntry.sha256 !== previousEntry.sha256 ||
        nextEntry.length !== previousEntry.length
      ) {
        return {
          valid: false,
          reason: 'TUF_VERSION_ROLLBACK',
          message: `TUF ${label} metadata replay differs from the previous client state.`,
        };
      }
      return null;
    }
    if (nextEntry.version === previousEntry.version + 1) return null;
    return {
      valid: false,
      reason: 'TUF_VERSION_ROLLBACK',
      message: `TUF ${label} metadata versions must advance by exactly one or replay identical bytes.`,
    };
  };
  const targetsCheck = checkEntry('targets', previous.targets, next.targets);
  if (targetsCheck !== null) return targetsCheck;
  if (previous.timestamp !== undefined || previous.snapshot !== undefined) {
    const snapshotCheck = checkEntry('snapshot', previous.snapshot, next.snapshot);
    if (snapshotCheck !== null) return snapshotCheck;
    const timestampCheck = checkEntry('timestamp', previous.timestamp, next.timestamp);
    if (timestampCheck !== null) return timestampCheck;
  } else if (
    (next.timestamp !== undefined || next.snapshot !== undefined) &&
    next.root_version <= previous.root_version
  ) {
    return {
      valid: false,
      reason: 'TUF_VERSION_ROLLBACK',
      message: 'TUF snapshot/timestamp metadata cannot appear without root rotation.',
    };
  }
  for (const [roleName, previousRole] of Object.entries(previous.delegated ?? {})) {
    const nextRole = next.delegated?.[roleName];
    if (nextRole === undefined) {
      if (next.targets.version <= previous.targets.version) {
        return {
          valid: false,
          reason: 'TUF_VERSION_ROLLBACK',
          message: `Delegated role ${roleName} was removed without advancing targets metadata.`,
        };
      }
      continue;
    }
    const roleCheck = checkEntry(`delegated targets role ${roleName}`, previousRole, nextRole);
    if (roleCheck !== null) return roleCheck;
  }
  return { valid: true, reason: 'verified' };
}

function tufClientStateVersions(state: TufClientState): TufStagedUpdateVersions {
  const delegated: Record<string, number> = {};
  for (const roleName of Object.keys(state.delegated ?? {}).sort()) {
    delegated[roleName] = state.delegated![roleName]!.version;
  }
  return {
    root: state.root_version,
    targets: state.targets.version,
    snapshot: state.snapshot?.version ?? null,
    timestamp: state.timestamp?.version ?? null,
    delegated,
  };
}

/** Plan or check a staged TUF update without modifying install outputs. */
export async function checkTufStagedUpdate(
  input: TufStagedUpdateCheckInput,
): Promise<TufStagedUpdatePlan> {
  const expectedRootSha256 =
    typeof input?.expected_root_sha256 === 'string' ? input.expected_root_sha256 : '';
  const base: TufStagedUpdatePlan = {
    valid: false,
    reason: 'TUF_STAGED_UPDATE_INVALID',
    previous_generation_id: null,
    previous_root_sha256: expectedRootSha256,
    root_sha256: expectedRootSha256,
    root_updated: false,
    target_paths: [],
    targets: [],
    install_target_paths: [],
    update_target_paths: [],
    unchanged_target_paths: [],
    all_install_target_paths: [],
    preserved_target_paths: [],
    attempts: [],
  };
  if (typeof input !== 'object' || input === null) {
    return { ...base, message: 'TUF staged update check input must be an object.' };
  }
  const prevGen = input.previous_generation_id;
  if (
    prevGen !== undefined &&
    prevGen !== null &&
    (typeof prevGen !== 'string' || !SHA256_HEX.test(prevGen))
  ) {
    return {
      ...base,
      message: 'previousGenerationId must be null or 64 lowercase hex characters.',
    };
  }
  const previousGenerationId = prevGen ?? null;
  const withPrev = { ...base, previous_generation_id: previousGenerationId };
  const validatedPaths = validateTufTargetBatchPaths(input.target_paths);
  if (!validatedPaths.ok) {
    return { ...withPrev, reason: validatedPaths.reason, message: validatedPaths.message };
  }
  const targetPaths = validatedPaths.paths;
  let previousInstallState: TufInstallState | undefined;
  if (input.previous_install_state !== undefined) {
    try {
      previousInstallState = validateTufInstallStateValue(input.previous_install_state);
    } catch (error) {
      if (error instanceof TufVerificationError) {
        return { ...withPrev, reason: error.code, message: error.message };
      }
      throw error;
    }
    if (
      input.repository_id !== undefined &&
      previousInstallState.repository_id !== input.repository_id
    ) {
      return {
        ...withPrev,
        reason: 'TUF_INSTALL_STATE_INVALID',
        message: 'Previous install state repository_id does not match repositoryId.',
      };
    }
  }
  if (input.previous_state !== undefined) {
    let stateVerification;
    try {
      stateVerification = verifyTufClientState({
        state: input.previous_state,
        root: input.root,
        expected_root_sha256: input.expected_root_sha256,
        ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
        ...(input.now !== undefined ? { now: input.now } : {}),
        ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
      });
    } catch (error) {
      if (error instanceof TufVerificationError) {
        return { ...withPrev, reason: error.code, message: error.message };
      }
      throw error;
    }
    if (!stateVerification.valid) {
      return {
        ...withPrev,
        reason: stateVerification.reason,
        ...(stateVerification.message !== undefined
          ? { message: stateVerification.message }
          : {}),
      };
    }
    if (
      previousInstallState !== undefined &&
      previousInstallState.repository_id !== input.previous_state.repository_id
    ) {
      return {
        ...withPrev,
        reason: 'TUF_INSTALL_STATE_INVALID',
        message: 'Previous install state repository_id does not match previousState.repository_id.',
      };
    }
  }
  const refreshInput: TufClientRefreshInput = {
    root: input.root,
    mirrors: input.mirrors,
    expected_root_sha256: input.expected_root_sha256,
    ...(input.updated_mirrors !== undefined ? { updated_mirrors: input.updated_mirrors } : {}),
    ...(input.repository_id !== undefined ? { repository_id: input.repository_id } : {}),
    ...(input.now !== undefined ? { now: input.now } : {}),
    ...(input.require_pqc !== undefined ? { require_pqc: input.require_pqc } : {}),
    ...(input.max_root_updates !== undefined ? { max_root_updates: input.max_root_updates } : {}),
    ...(input.max_bytes !== undefined ? { max_bytes: input.max_bytes } : {}),
    ...(input.timeout_ms !== undefined ? { timeout_ms: input.timeout_ms } : {}),
    ...(input.fetchFn ? { fetchFn: input.fetchFn } : {}),
  };
  const refresh = await refreshTufClient(refreshInput);
  const failed = (reason: string, message?: string, failedPath?: string): TufStagedUpdatePlan => ({
    ...withPrev,
    reason,
    ...(message !== undefined ? { message } : {}),
    previous_root_sha256: refresh.previous_root_sha256,
    ...(refresh.previous_root_version !== undefined
      ? { previous_root_version: refresh.previous_root_version }
      : {}),
    root_sha256: refresh.root_sha256,
    ...(refresh.root_version !== undefined ? { root_version: refresh.root_version } : {}),
    ...(refresh.repository_id !== undefined ? { repository_id: refresh.repository_id } : {}),
    ...(refresh.consistent_snapshot !== undefined
      ? { consistent_snapshot: refresh.consistent_snapshot }
      : {}),
    root_updated: refresh.root_updated,
    target_paths: targetPaths,
    ...(failedPath !== undefined ? { failed_path: failedPath } : {}),
    attempts: [...refresh.attempts],
  });
  if (!refresh.valid) {
    return failed(refresh.reason, refresh.message, refresh.failed_path);
  }
  if (refresh.state === undefined || refresh.metadata === undefined) {
    return failed(
      'TUF_STAGED_UPDATE_INVALID',
      'Verified refresh result is missing state or metadata.',
    );
  }
  if (input.previous_state !== undefined) {
    const highWater = validateTufStagedUpdateHighWater(input.previous_state, refresh.state);
    if (!highWater.valid) {
      return failed(highWater.reason, highWater.message);
    }
  }
  const state = refresh.state;
  let targetsParsed: ParsedTargets;
  const delegatedParsed = new Map<string, ParsedTargets>();
  try {
    targetsParsed = parseTufMetadataBytes(
      new Uint8Array(Buffer.from(state.targets.text, 'utf8')),
      state.repository_id,
      'targets',
    ) as ParsedTargets;
    for (const [roleName, entry] of Object.entries(state.delegated ?? {})) {
      delegatedParsed.set(
        roleName,
        parseTufMetadataBytes(
          new Uint8Array(Buffer.from(entry.text, 'utf8')),
          state.repository_id,
          'targets',
        ) as ParsedTargets,
      );
    }
  } catch (error) {
    if (error instanceof TufVerificationError) {
      return failed(error.code, error.message);
    }
    throw error;
  }
  const planTargets: TufStagedUpdatePlanTarget[] = [];
  const installPaths: string[] = [];
  const updatePaths: string[] = [];
  const unchangedPaths: string[] = [];
  for (const targetPath of targetPaths) {
    let resolved;
    try {
      resolved = resolveVerifiedTufTarget({
        targets: targetsParsed,
        delegated: delegatedParsed,
        targetPath,
      });
    } catch (error) {
      if (error instanceof TufVerificationError) {
        return failed(error.code, error.message);
      }
      throw error;
    }
    const sha256 = resolved.record.hashes.sha256;
    const length = resolved.record.length;
    const previous = previousInstallState?.targets[targetPath];
    const action =
      previous === undefined
        ? 'install'
        : previous.sha256 === sha256 && previous.length === length
          ? 'unchanged'
          : 'update';
    if (action === 'install') installPaths.push(targetPath);
    else if (action === 'update') updatePaths.push(targetPath);
    else unchangedPaths.push(targetPath);
    planTargets.push({
      target_path: targetPath,
      action,
      targets_role: resolved.role,
      targets_version: resolved.version,
      target_sha256: sha256,
      length,
      ...(previous !== undefined
        ? { previous_sha256: previous.sha256, previous_length: previous.length }
        : {}),
    });
  }
  const requestedSet = new Set(targetPaths);
  const previousPaths = Object.keys(previousInstallState?.targets ?? {}).sort();
  const allInstall = [...new Set([...previousPaths, ...targetPaths])].sort();
  const preserved = previousPaths.filter((path) => !requestedSet.has(path));
  return {
    valid: true,
    reason: 'planned',
    previous_generation_id: previousGenerationId,
    previous_root_sha256: refresh.previous_root_sha256,
    ...(refresh.previous_root_version !== undefined
      ? { previous_root_version: refresh.previous_root_version }
      : {}),
    root_sha256: refresh.root_sha256,
    ...(refresh.root_version !== undefined ? { root_version: refresh.root_version } : {}),
    repository_id: state.repository_id,
    consistent_snapshot: state.consistent_snapshot,
    root_updated: refresh.root_updated,
    target_paths: targetPaths,
    targets: planTargets,
    install_target_paths: installPaths.sort(),
    update_target_paths: updatePaths.sort(),
    unchanged_target_paths: unchangedPaths.sort(),
    all_install_target_paths: allInstall,
    preserved_target_paths: preserved,
    versions: tufClientStateVersions(state),
    ...(input.previous_state !== undefined
      ? { previous_versions: tufClientStateVersions(input.previous_state) }
      : {}),
    state,
    attempts: [...refresh.attempts],
  };
}
