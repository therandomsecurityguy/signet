import {
  createHash,
  createPublicKey,
  verify as verifySignature,
  type KeyObject,
} from 'node:crypto';

import { RegistryCoreError } from '../errors/registry-core-error.js';
import type {
  TufEnvelope,
  TufKey,
  TufMirrorsSigned,
  TufRole,
  TufRoleDefinition,
  TufRootSigned,
  TufSignature,
  TufSignatureVerdict,
  TufSnapshotSigned,
  TufTargetsSigned,
  TufThresholdVerdict,
  TufTimestampSigned,
} from '../ports/tuf-metadata.js';
import { canonicalJsonString } from './canonical-json.js';

const SHA256_HEX = /^[0-9a-f]{64}$/;
const CANONICAL_HEX = /^[0-9a-f]+$/;
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const P256_CURVE_NAME = 'prime256v1';
const P384_CURVE_NAME = 'secp384r1';
const P256_SIGNATURE_MAX_BYTES = 72;
const P384_SIGNATURE_MAX_BYTES = 104;
const MLDSA65_SIGNATURE_BYTES = 3309;
const MAX_SIGNATURE_BYTES = MLDSA65_SIGNATURE_BYTES;
const P256_SIGNATURE_MAX_INTEGER_BYTES = 33;
const P384_SIGNATURE_MAX_INTEGER_BYTES = 49;
const MAX_ROLE_KEYS = 64;
const MAX_SIGNATURES = 64;

export type TufParsedKeyMaterial = {
  keyid: string;
  material_id: string;
  public_key: KeyObject;
  algorithm: 'ed25519' | 'ecdsa' | 'ml-dsa-65';
};

/**
 * TUF key identity hashes the complete canonical key object, including
 * extension fields. It is deliberately not a hash of public material alone.
 */
export function computeTufKeyId(key: TufKey): string {
  return createHash('sha256').update(canonicalJsonString(key), 'utf8').digest('hex');
}

/** Validate algorithm/scheme/material binding and derive public-material identity. */
export function parseTufKeyMaterial(key: unknown): TufParsedKeyMaterial {
  if (!isRecord(key) || !isRecord(key['keyval'])) {
    throw new RegistryCoreError('TUF_KEY_INVALID', 'TUF key must contain a keyval object.');
  }

  const keytype = key['keytype'];
  const scheme = key['scheme'];
  const publicValue = key['keyval']['public'];
  let publicKey: KeyObject;
  let algorithm: TufParsedKeyMaterial['algorithm'];

  if (keytype === 'ed25519') {
    if (scheme !== 'ed25519') {
      throw new RegistryCoreError('TUF_KEY_ALGORITHM_INVALID', 'An Ed25519 TUF key must use the ed25519 scheme.');
    }
    if (typeof publicValue !== 'string' || !SHA256_HEX.test(publicValue) || publicValue.length !== 64) {
      throw new RegistryCoreError('TUF_KEY_PUBLIC_INVALID', 'Ed25519 public keys must be 32 bytes encoded as lowercase hex.');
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
      throw new RegistryCoreError('TUF_KEY_PUBLIC_INVALID', 'Ed25519 public key material is invalid.');
    }
    algorithm = 'ed25519';
  } else if (keytype === 'ecdsa') {
    const expectedCurve =
      scheme === 'ecdsa-sha2-nistp256'
        ? P256_CURVE_NAME
        : scheme === 'ecdsa-sha2-nistp384'
          ? P384_CURVE_NAME
          : undefined;
    if (expectedCurve === undefined) {
      throw new RegistryCoreError(
        'TUF_KEY_ALGORITHM_INVALID',
        'An ECDSA TUF key must use the ecdsa-sha2-nistp256 or ecdsa-sha2-nistp384 scheme.',
      );
    }
    if (typeof publicValue !== 'string') {
      throw new RegistryCoreError('TUF_KEY_PUBLIC_INVALID', 'ECDSA public keys must be SPKI PEM strings.');
    }
    const pem = publicValue.replace(/\r\n/g, '\n');
    if (!/^-----BEGIN PUBLIC KEY-----\n(?:[A-Za-z0-9+/=]{1,64}\n)+-----END PUBLIC KEY-----\n?$/.test(pem)) {
      throw new RegistryCoreError('TUF_KEY_PUBLIC_INVALID', 'ECDSA public keys must contain exactly one SPKI PUBLIC KEY PEM block.');
    }
    const derBase64 = pem
      .replace('-----BEGIN PUBLIC KEY-----\n', '')
      .replace(/\n?-----END PUBLIC KEY-----\n?$/, '')
      .replace(/\n/g, '');
    const der = Buffer.from(derBase64, 'base64');
    if (der.toString('base64') !== derBase64) {
      throw new RegistryCoreError('TUF_KEY_PUBLIC_INVALID', 'ECDSA public key PEM does not contain canonical base64.');
    }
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
      throw new RegistryCoreError(
        'TUF_KEY_PUBLIC_INVALID',
        'ECDSA public key material must be a valid canonical P-256 or P-384 SPKI key matching the declared scheme.',
      );
    }
    algorithm = 'ecdsa';
  } else if (keytype === 'ml-dsa-65') {
    if (scheme !== 'ml-dsa-65') {
      throw new RegistryCoreError('TUF_KEY_ALGORITHM_INVALID', 'An ML-DSA-65 TUF key must use the ml-dsa-65 scheme.');
    }
    if (typeof publicValue !== 'string') {
      throw new RegistryCoreError('TUF_KEY_PUBLIC_INVALID', 'ML-DSA-65 public keys must be SPKI PEM strings.');
    }
    const pem = publicValue.replace(/\r\n/g, '\n');
    if (!/^-----BEGIN PUBLIC KEY-----\n(?:[A-Za-z0-9+/=]{1,64}\n)+-----END PUBLIC KEY-----\n?$/.test(pem)) {
      throw new RegistryCoreError('TUF_KEY_PUBLIC_INVALID', 'ML-DSA-65 public keys must contain exactly one SPKI PUBLIC KEY PEM block.');
    }
    const derBase64 = pem
      .replace('-----BEGIN PUBLIC KEY-----\n', '')
      .replace(/\n?-----END PUBLIC KEY-----\n?$/, '')
      .replace(/\n/g, '');
    const der = Buffer.from(derBase64, 'base64');
    if (der.toString('base64') !== derBase64) {
      throw new RegistryCoreError('TUF_KEY_PUBLIC_INVALID', 'ML-DSA-65 public key PEM does not contain canonical base64.');
    }
    try {
      publicKey = createPublicKey({ key: pem, format: 'pem' });
      const exportedDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }));
      if (publicKey.asymmetricKeyType !== 'ml-dsa-65' || !exportedDer.equals(der)) {
        throw new Error('not a canonical ML-DSA-65 public key');
      }
    } catch {
      throw new RegistryCoreError(
        'TUF_KEY_PUBLIC_INVALID',
        'ML-DSA-65 public key material must be a valid canonical ML-DSA-65 SPKI key.',
      );
    }
    algorithm = 'ml-dsa-65';
  } else {
    throw new RegistryCoreError('TUF_KEY_ALGORITHM_INVALID', 'Only Ed25519, ECDSA P-256/P-384, and ML-DSA-65 TUF keys are supported.');
  }

  const materialDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }));
  return {
    keyid: computeTufKeyId(key as unknown as TufKey),
    material_id: createHash('sha256').update(materialDer).digest('hex'),
    public_key: publicKey,
    algorithm,
  };
}

/**
 * Decode a canonical lowercase-hex signature and enforce the algorithm's
 * encoding. The caller must validate the key material separately.
 */
export function decodeTufSignatureForKey(key: TufKey, signature: unknown): Buffer {
  const bytes = decodeCanonicalHexSignature(signature);
  if (key.keytype === 'ed25519') {
    if (key.scheme !== 'ed25519') {
      throw new RegistryCoreError('TUF_KEY_ALGORITHM_INVALID', 'Ed25519 key scheme mismatch.');
    }
    if (bytes.length !== 64) {
      throw new RegistryCoreError('TUF_SIGNATURE_INVALID', 'Ed25519 signatures must be exactly 64 bytes.');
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
    throw new RegistryCoreError('TUF_KEY_ALGORITHM_INVALID', 'ECDSA key scheme mismatch.');
  }
  if (key.keytype === 'ml-dsa-65') {
    if (key.scheme !== 'ml-dsa-65') {
      throw new RegistryCoreError('TUF_KEY_ALGORITHM_INVALID', 'ML-DSA-65 key scheme mismatch.');
    }
    if (bytes.length !== MLDSA65_SIGNATURE_BYTES) {
      throw new RegistryCoreError('TUF_SIGNATURE_INVALID', 'ML-DSA-65 signatures must be exactly 3309 bytes.');
    }
    return bytes;
  }
  throw new RegistryCoreError('TUF_KEY_ALGORITHM_INVALID', 'Signature key algorithm is unsupported.');
}

export type TufThresholdVerificationOptions = {
  /**
   * Require the role threshold to be met by valid ML-DSA-65 signatures alone.
   * Defaults to true; set false to explicitly allow classical threshold
   * signatures for interoperability or testing.
   */
  requirePqc?: boolean;
};

/**
 * Verify a root, targets, snapshot, timestamp, or mirrors signature threshold over the
 * exact JCS canonical signed bytes. Root keys default to root.signed.keys;
 * every non-root role MUST receive the trusted root key map as the fifth
 * argument. Unknown or unauthorized key IDs never count. An invalid
 * recognized signature makes the entire verdict fail closed, even when other
 * signatures meet the threshold. With `requirePqc` (the default), classical
 * signatures are still verified and reported but only ML-DSA-65 signatures
 * count toward the threshold; insufficient PQC signatures fail with
 * TUF_PQC_THRESHOLD_NOT_MET unless an invalid signature already makes the
 * verdict fail closed. Pass `{ requirePqc: false }` to allow classical counts.
 */
export function verifyTufThreshold(
  envelope: TufEnvelope<TufRootSigned | TufTargetsSigned | TufSnapshotSigned | TufTimestampSigned | TufMirrorsSigned>,
  signed: TufRootSigned | TufTargetsSigned | TufSnapshotSigned | TufTimestampSigned | TufMirrorsSigned,
  roleDefinition: TufRoleDefinition,
  role: TufRole,
  keys?: Record<string, TufKey>,
  options?: TufThresholdVerificationOptions,
): TufThresholdVerdict {
  assertRole(role);
  if (options?.requirePqc !== undefined && typeof options.requirePqc !== 'boolean') {
    throw new RegistryCoreError('TUF_OPTION_INVALID', 'requirePqc must be a boolean.');
  }
  const requirePqc = options?.requirePqc !== false;
  if (!isRecord(envelope) || !Array.isArray(envelope.signatures) || !isRecord(signed)) {
    throw new RegistryCoreError('TUF_ENVELOPE_INVALID', 'TUF envelope must contain signed data and a signatures array.');
  }
  if (envelope.signed !== signed) {
    throw new RegistryCoreError('TUF_ENVELOPE_MISMATCH', 'The envelope and signed argument refer to different metadata objects.');
  }
  if (signed._type !== role) {
    throw new RegistryCoreError('TUF_ROLE_MISMATCH', `Expected ${role} metadata, received ${String(signed._type)}.`);
  }
  // Never learn non-root trust from the metadata document itself: its
  // unknown fields are attacker-controlled until authenticated by the trusted
  // root.
  const requestedKeys = role === 'root'
    ? keys ?? (signed as TufRootSigned).keys
    : keys;
  if (!isRecord(requestedKeys)) {
    throw new RegistryCoreError(
      'TUF_KEYS_REQUIRED',
      role === 'root'
        ? 'Root threshold verification requires its root key map.'
        : `${role} threshold verification requires the explicitly supplied trusted root key map.`,
    );
  }
  const trustedKeys = requestedKeys;
  if (envelope.signatures.length > MAX_SIGNATURES) {
    throw new RegistryCoreError('TUF_SIGNATURE_COUNT_EXCEEDED', `At most ${MAX_SIGNATURES} signatures are allowed.`);
  }

  const roleAuthorization = parseRoleAuthorization(roleDefinition, trustedKeys);
  const signedBytes = Buffer.from(canonicalJsonString(signed), 'utf8');
  const materialByKeyId = new Map<string, TufParsedKeyMaterial>();
  const materialIdByKeyId = new Map<string, string>();
  for (const keyid of roleAuthorization.keyids) {
    const material = parseTufKeyMaterial(trustedKeys[keyid]);
    if (material.keyid !== keyid) {
      throw new RegistryCoreError('TUF_KEY_ID_MISMATCH', `TUF key ID does not match its complete canonical key object: ${keyid}.`);
    }
    if (materialIdByKeyId.has(material.material_id)) {
      throw new RegistryCoreError('TUF_ROLE_KEY_REUSE', 'A TUF role cannot count multiple key IDs with identical public material toward its threshold.');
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
      throw new RegistryCoreError('TUF_SIGNATURE_DUPLICATE', `Duplicate TUF signature key ID: ${parsedSignature.keyid}.`);
    }
    seenSignatureIds.add(parsedSignature.keyid);

    // Syntax is enforced even for unknown signers, but cryptographic material
    // can only be checked for keys authorized by this role.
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
      const valid = material.algorithm === 'ed25519' || material.algorithm === 'ml-dsa-65'
        ? verifySignature(null, signedBytes, material.public_key, signatureBytes)
        : verifySignature(
            material.public_key.asymmetricKeyDetails?.namedCurve === P384_CURVE_NAME
              ? 'sha384'
              : 'sha256',
            signedBytes,
            material.public_key,
            signatureBytes,
          );
      if (valid) {
        validKeyIds.push(parsedSignature.keyid);
        if (material.algorithm === 'ml-dsa-65') {
          pqcValidKeyIds.push(parsedSignature.keyid);
        }
        signatures.push({ keyid: parsedSignature.keyid, status: 'valid' });
      } else {
        signatures.push({ keyid: parsedSignature.keyid, status: 'invalid', reason: 'signature_verification_failed' });
      }
    } catch (error) {
      signatures.push({
        keyid: parsedSignature.keyid,
        status: 'invalid',
        reason: error instanceof RegistryCoreError ? error.code : 'signature_verification_failed',
      });
    }
  }

  const hasInvalidSignature = signatures.some((signature) => signature.status === 'invalid');
  if (
    requirePqc &&
    !hasInvalidSignature &&
    pqcValidKeyIds.length < roleAuthorization.threshold
  ) {
    throw new RegistryCoreError(
      'TUF_PQC_THRESHOLD_NOT_MET',
      `TUF ${role} signature threshold requires ${roleAuthorization.threshold} valid ML-DSA-65 signature(s); found ${pqcValidKeyIds.length}.`,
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
    throw new RegistryCoreError('TUF_ROLE_DEFINITION_INVALID', 'TUF role definition must contain a keyids array.');
  }
  if (roleDefinition.keyids.length === 0 || roleDefinition.keyids.length > MAX_ROLE_KEYS) {
    throw new RegistryCoreError('TUF_ROLE_KEYS_INVALID', `A TUF role must authorize between 1 and ${MAX_ROLE_KEYS} keys.`);
  }
  const threshold = roleDefinition.threshold;
  if (!Number.isSafeInteger(threshold) || threshold < 1 || threshold > roleDefinition.keyids.length) {
    throw new RegistryCoreError('TUF_THRESHOLD_INVALID', 'TUF role threshold must be a positive integer no greater than its key count.');
  }

  const keyidSet = new Set<string>();
  const keyids: string[] = [];
  for (const keyid of roleDefinition.keyids) {
    if (typeof keyid !== 'string' || !SHA256_HEX.test(keyid)) {
      throw new RegistryCoreError('TUF_KEY_ID_INVALID', 'TUF role key IDs must be canonical lowercase SHA-256 hex strings.');
    }
    if (keyidSet.has(keyid)) {
      throw new RegistryCoreError('TUF_ROLE_KEY_DUPLICATE', `Duplicate key ID in TUF role definition: ${keyid}.`);
    }
    if (!Object.prototype.hasOwnProperty.call(keys, keyid)) {
      throw new RegistryCoreError('TUF_ROLE_KEY_UNDEFINED', `TUF role references an undefined key ID: ${keyid}.`);
    }
    keyidSet.add(keyid);
    keyids.push(keyid);
  }
  return { keyids, keyIdSet: keyidSet, threshold };
}

function validateSignatureEnvelope(value: unknown): TufSignature {
  if (!isRecord(value) || typeof value['keyid'] !== 'string' || typeof value['sig'] !== 'string') {
    throw new RegistryCoreError('TUF_SIGNATURE_INVALID', 'TUF signature must contain keyid and sig strings.');
  }
  if (!SHA256_HEX.test(value['keyid'])) {
    throw new RegistryCoreError('TUF_KEY_ID_INVALID', 'TUF signature key IDs must be canonical lowercase SHA-256 hex strings.');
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
    throw new RegistryCoreError(
      'TUF_SIGNATURE_INVALID',
      `TUF signatures must be nonempty lowercase hex of at most ${MAX_SIGNATURE_BYTES} bytes.`,
    );
  }
  return Buffer.from(value, 'hex');
}

/** Accept only DER, never BER: exact lengths, positive canonical integers. */
function assertStrictEcdsaDer(
  signature: Buffer,
  maxIntegerBytes: number,
  maxSignatureBytes: number,
): void {
  const invalid = (): never => {
    throw new RegistryCoreError('TUF_SIGNATURE_INVALID', 'ECDSA signature must be canonical DER-encoded (r, s).');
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
    // INTEGERs are positive and minimally encoded. A leading zero is valid
    // only when required to keep a high-bit-set positive integer positive.
    if (
      (first & 0x80) !== 0 ||
      (first === 0 && (length === 1 || second === undefined || (second & 0x80) === 0))
    ) invalid();
    offset += 2 + length;
  }
  if (offset !== signature.length) invalid();
}

function assertRole(role: unknown): asserts role is TufRole {
  if (
    role !== 'root' &&
    role !== 'targets' &&
    role !== 'snapshot' &&
    role !== 'timestamp' &&
    role !== 'mirrors'
  ) {
    throw new RegistryCoreError(
      'TUF_ROLE_INVALID',
      'TUF role must be root, targets, snapshot, timestamp, or mirrors.',
    );
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
