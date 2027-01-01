import {
  constants as cryptoConstants,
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
const MAX_ROLE_KEYS = 64;
const MAX_SIGNATURES = 64;

export type TufParsedKeyAlgorithm =
  | 'ed25519'
  | 'ed448'
  | 'ecdsa'
  | 'rsa'
  | 'ml-dsa-44'
  | 'ml-dsa-65'
  | 'ml-dsa-87';

export type TufSignaturePayloadMode = 'raw' | 'tap21';

export type TufParsedKeyMaterial = {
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

/** TAP21 ML-DSA payload: `tuf` + version 1 + SHA-512(canonical signed bytes). */
function tap21MlDsaPayload(signedBytes: Buffer): Buffer {
  return Buffer.concat([
    Buffer.from('tuf', 'ascii'),
    Buffer.from([1]),
    createHash('sha512').update(signedBytes).digest(),
  ]);
}

export function isTufPqcAlgorithm(algorithm: TufParsedKeyAlgorithm): boolean {
  return algorithm === 'ml-dsa-44' || algorithm === 'ml-dsa-65' || algorithm === 'ml-dsa-87';
}

function parseCanonicalSpkiPem(publicValue: unknown, label: string): { pem: string; der: Buffer } {
  if (typeof publicValue !== 'string') {
    throw new RegistryCoreError('TUF_KEY_PUBLIC_INVALID', `${label} public keys must be SPKI PEM strings.`);
  }
  const pem = publicValue.replace(/\r\n/g, '\n');
  if (!/^-----BEGIN PUBLIC KEY-----\n(?:[A-Za-z0-9+/=]{1,64}\n)+-----END PUBLIC KEY-----\n?$/.test(pem)) {
    throw new RegistryCoreError(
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
    throw new RegistryCoreError(
      'TUF_KEY_PUBLIC_INVALID',
      `${label} public key PEM does not contain canonical base64.`,
    );
  }
  return { pem, der };
}

/**
 * TUF key identity hashes the complete canonical key object, including
 * extension fields. It is deliberately not a hash of public material alone.
 */
export function computeTufKeyId(key: TufKey): string {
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

/**
 * securesystemslib canonical JSON (`encode_canonical`) used by python-tuf and
 * securesystemslib for signed metadata bytes and default key IDs. It sorts
 * object keys by Unicode code point, supports only integer numbers, and
 * escapes only backslash and quote characters (so PEM newlines remain raw).
 */
export function standardCanonicalJsonString(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      throw new RegistryCoreError(
        'TUF_SIGNED_INVALID',
        'Standard canonical JSON only supports safe integer numbers.',
      );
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
        throw new RegistryCoreError(
          'TUF_SIGNED_INVALID',
          'Standard canonical JSON cannot serialize unpaired surrogate code units.',
        );
      }
      if (code >= 0xdc00 && code <= 0xdfff) {
        throw new RegistryCoreError(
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
  throw new RegistryCoreError(
    'TUF_SIGNED_INVALID',
    `Standard canonical JSON cannot serialize values of type ${typeof value}.`,
  );
}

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

const standardCanonicalNumbersIncompatible = new WeakSet<object>();

/** Mark a parsed signed object whose source document used non-standard numeric lexemes. */
export function markTufStandardCanonicalNumbersIncompatible(signed: object): void {
  standardCanonicalNumbersIncompatible.add(signed);
}

function isTufStandardCanonicalNumbersCompatible(signed: object): boolean {
  return !standardCanonicalNumbersIncompatible.has(signed);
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
  let payloadMode: TufSignaturePayloadMode = 'raw';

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
  } else if (keytype === 'ed448') {
    if (scheme !== 'ed448') {
      throw new RegistryCoreError('TUF_KEY_ALGORITHM_INVALID', 'An Ed448 TUF key must use the ed448 scheme.');
    }
    if (typeof publicValue !== 'string' || !CANONICAL_HEX.test(publicValue) || publicValue.length !== ED448_PUBLIC_HEX_LENGTH) {
      throw new RegistryCoreError('TUF_KEY_PUBLIC_INVALID', 'Ed448 public keys must be 57 bytes encoded as lowercase hex.');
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
      throw new RegistryCoreError('TUF_KEY_PUBLIC_INVALID', 'Ed448 public key material is invalid.');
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
        throw new RegistryCoreError(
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
        throw new RegistryCoreError(
          'TUF_KEY_PUBLIC_INVALID',
          'ECDSA public key material must be a valid canonical P-256 or P-384 SPKI key matching the declared scheme.',
        );
      }
      algorithm = 'ecdsa';
    } else if (keytype === 'rsa') {
      if (scheme !== 'rsassa-pss-sha256') {
        throw new RegistryCoreError(
          'TUF_KEY_ALGORITHM_INVALID',
          'An RSA TUF key must use the rsassa-pss-sha256 scheme.',
        );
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
        throw new RegistryCoreError(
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
          throw new RegistryCoreError(
            'TUF_KEY_ALGORITHM_INVALID',
            'A TAP21 ml-dsa TUF key must use the ml-dsa-44/1, ml-dsa-65/1, or ml-dsa-87/1 scheme.',
          );
        }
        mldsaType = mapped;
        payloadMode = 'tap21';
      } else {
        mldsaType = keytype as (typeof MLDSA_KEY_TYPES)[number];
        if (scheme !== mldsaType) {
          throw new RegistryCoreError(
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
        throw new RegistryCoreError(
          'TUF_KEY_PUBLIC_INVALID',
          `${label} public key material must be a valid canonical ${label} SPKI key.`,
        );
      }
      algorithm = mldsaType;
    }
  } else {
    throw new RegistryCoreError(
      'TUF_KEY_ALGORITHM_INVALID',
      'Only Ed25519, Ed448, ECDSA P-256/P-384, RSA-PSS SHA-256, ML-DSA-44/65/87, and TAP21 ml-dsa-44/65/87/1 TUF keys are supported.',
    );
  }

  const materialDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }));
  return {
    keyid: computeTufKeyId(key as unknown as TufKey),
    standard_keyid: computeStandardTufKeyId(key as unknown as TufKey),
    material_id: createHash('sha256').update(materialDer).digest('hex'),
    public_key: publicKey,
    algorithm,
    payload_mode: payloadMode,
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
  if (key.keytype === 'ed448') {
    if (key.scheme !== 'ed448') {
      throw new RegistryCoreError('TUF_KEY_ALGORITHM_INVALID', 'Ed448 key scheme mismatch.');
    }
    if (bytes.length !== ED448_SIGNATURE_BYTES) {
      throw new RegistryCoreError('TUF_SIGNATURE_INVALID', 'Ed448 signatures must be exactly 114 bytes.');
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
  if (key.keytype === 'rsa') {
    if (key.scheme !== 'rsassa-pss-sha256') {
      throw new RegistryCoreError('TUF_KEY_ALGORITHM_INVALID', 'RSA key scheme mismatch.');
    }
    const material = parseTufKeyMaterial(key);
    const modulusLength = material.public_key.asymmetricKeyDetails?.modulusLength;
    const signatureBytes = typeof modulusLength === 'number' ? Math.ceil(modulusLength / 8) : 0;
    if (signatureBytes === 0 || bytes.length !== signatureBytes) {
      throw new RegistryCoreError(
        'TUF_SIGNATURE_INVALID',
        `RSA-PSS signatures must be exactly ${signatureBytes || 'the key modulus'} bytes.`,
      );
    }
    return bytes;
  }
  if (key.keytype === 'ml-dsa') {
    const mldsaType = lookupTap21MlDsaScheme(key.scheme);
    if (mldsaType === undefined) {
      throw new RegistryCoreError(
        'TUF_KEY_ALGORITHM_INVALID',
        'TAP21 ml-dsa key scheme mismatch.',
      );
    }
    const expectedBytes = MLDSA_SIGNATURE_BY_KEYTYPE[mldsaType];
    if (bytes.length !== expectedBytes) {
      throw new RegistryCoreError(
        'TUF_SIGNATURE_INVALID',
        `${mldsaType.toUpperCase()} signatures must be exactly ${expectedBytes} bytes.`,
      );
    }
    return bytes;
  }
  if ((MLDSA_KEY_TYPES as readonly string[]).includes(key.keytype as string)) {
    const mldsaType = key.keytype as (typeof MLDSA_KEY_TYPES)[number];
    if (key.scheme !== mldsaType) {
      throw new RegistryCoreError('TUF_KEY_ALGORITHM_INVALID', `${mldsaType} key scheme mismatch.`);
    }
    const expectedBytes = MLDSA_SIGNATURE_BY_KEYTYPE[mldsaType];
    if (bytes.length !== expectedBytes) {
      throw new RegistryCoreError(
        'TUF_SIGNATURE_INVALID',
        `${mldsaType.toUpperCase()} signatures must be exactly ${expectedBytes} bytes.`,
      );
    }
    return bytes;
  }
  throw new RegistryCoreError('TUF_KEY_ALGORITHM_INVALID', 'Signature key algorithm is unsupported.');
}

export type TufThresholdVerificationOptions = {
  /**
   * Require the role threshold to be met by valid ML-DSA-44/65/87 (FIPS 204)
   * signatures alone. Defaults to true; set false to explicitly allow classical
   * threshold signatures for interoperability or testing.
   */
  requirePqc?: boolean;
  /**
   * Signed-byte canonicalization(s) accepted for threshold signatures.
   * Defaults to both Signet JCS and securesystemslib canonical JSON; use
   * `securesystemslib` to check external standard-updater compatibility.
   */
  canonicalization?: 'both' | 'jcs' | 'securesystemslib';
};

/**
 * Verify a root, targets, snapshot, timestamp, or mirrors signature threshold over the
 * exact JCS canonical signed bytes. Root keys default to root.signed.keys;
 * every non-root role MUST receive the trusted root key map as the fifth
 * argument. Unknown or unauthorized key IDs never count. An invalid
 * recognized signature makes the entire verdict fail closed, even when other
 * signatures meet the threshold. With `requirePqc` (the default), classical
 * signatures are still verified and reported but only ML-DSA-44/65/87 signatures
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
  const canonicalization = options?.canonicalization ?? 'both';
  if (
    canonicalization !== 'both' &&
    canonicalization !== 'jcs' &&
    canonicalization !== 'securesystemslib'
  ) {
    throw new RegistryCoreError(
      'TUF_OPTION_INVALID',
      'canonicalization must be both, jcs, or securesystemslib.',
    );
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
  const standardNumbersCompatible = isTufStandardCanonicalNumbersCompatible(signed);
  if (canonicalization === 'securesystemslib' && !standardNumbersCompatible) {
    throw new RegistryCoreError(
      'TUF_SIGNED_INVALID',
      'TUF signed metadata contains numeric lexemes incompatible with standard canonical JSON.',
    );
  }
  const jcsBytes = Buffer.from(canonicalJsonString(signed), 'utf8');
  let standardBytes: Buffer | null = null;
  if (canonicalization !== 'jcs' && standardNumbersCompatible) {
    try {
      standardBytes = Buffer.from(standardCanonicalJsonString(signed), 'utf8');
    } catch (error) {
      if (canonicalization === 'securesystemslib') {
        throw error instanceof RegistryCoreError
          ? error
          : new RegistryCoreError('TUF_SIGNED_INVALID', 'Signed metadata is not standard canonical JSON serializable.');
      }
    }
  }
  const signedCandidates =
    canonicalization === 'jcs'
      ? [jcsBytes]
      : canonicalization === 'securesystemslib'
        ? [standardBytes!]
        : standardBytes !== null && !standardBytes.equals(jcsBytes)
          ? [jcsBytes, standardBytes]
          : [jcsBytes];
  const materialByKeyId = new Map<string, TufParsedKeyMaterial>();
  const materialIdByKeyId = new Map<string, string>();
  for (const keyid of roleAuthorization.keyids) {
    const material = parseTufKeyMaterial(trustedKeys[keyid]);
    if (material.keyid !== keyid && material.standard_keyid !== keyid) {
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
