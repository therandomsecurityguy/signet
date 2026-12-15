import { createHash, createPublicKey, verify as verifySignature, type KeyObject } from 'node:crypto';

export function sha256Hex(input: string | Uint8Array): string {
  return createHash('sha256').update(input).digest('hex');
}

// Strict encoding + key/algorithm binding, mirrored from
// client/registry-sdk/src/verify-strict.ts and frozen by the shared
// conformance corpus (security/verification-vectors/). Node's hex/base64
// parsers tolerate garbage and its crypto.verify accepts mismatched
// key types under an algorithm label; the Python SDK rejects both, and
// the corpus makes the strict semantics normative for every client.
const HEX_RE = /^[0-9a-fA-F]+$/;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function parseSignatureBytes(signature: string): Buffer {
  if (signature.startsWith('base64:')) {
    const payload = signature.slice('base64:'.length);
    if (payload.length === 0 || payload.length % 4 !== 0 || !BASE64_RE.test(payload)) {
      throw new Error('Signature base64 payload is not canonical padded base64.');
    }
    return Buffer.from(payload, 'base64');
  }
  if (signature.startsWith('hex:')) {
    const payload = signature.slice('hex:'.length);
    if (payload.length === 0 || payload.length % 2 !== 0 || !HEX_RE.test(payload)) {
      throw new Error('Signature hex payload is not even-length hexadecimal.');
    }
    return Buffer.from(payload, 'hex');
  }
  throw new Error('Signature must use a supported encoding prefix such as base64: or hex:.');
}

function keyMatchesAlgorithm(key: KeyObject, algorithm: string): boolean {
  switch (algorithm) {
    case 'ed25519':
      return key.asymmetricKeyType === 'ed25519';
    case 'ed448':
      return key.asymmetricKeyType === 'ed448';
    case 'rsa-sha256':
      return key.asymmetricKeyType === 'rsa';
    case 'ecdsa-p256-sha256':
    case 'ecdsa-sha256':
      return key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1';
    case 'ecdsa-p384-sha384':
    case 'ecdsa-sha384':
      return key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'secp384r1';
    case 'ml-dsa-65':
      // FIPS 204 ML-DSA-65 (PQC); Node >= 24 / OpenSSL >= 3.5. Strict
      // binding across the classical/PQC boundary (see verify-strict.ts
      // in the SDK for the full rationale).
      return key.asymmetricKeyType === 'ml-dsa-65';
    default:
      return false;
  }
}

function normalizePem(pem: string): string {
  return pem.includes('BEGIN') ? pem : Buffer.from(pem, 'base64').toString('utf8');
}

/**
 * Mirrors the registry's trusted-key resolver: a key is usable only when its
 * status is `trusted` and the current time is inside its validity window
 * (`valid_from` inclusive, `valid_to` exclusive; absent bounds are
 * unlimited). Revoked/expired/not-yet-valid keys must stay out of local
 * verification so CLI verdicts match the server's
 * `trusted_public_key_resolved` semantics.
 */
export function isTrustedKeyUsableAt(properties: Record<string, unknown>, nowIso: string): boolean {
  if (properties['trust_status'] !== 'trusted') return false;
  const validFrom = typeof properties['valid_from'] === 'string' ? properties['valid_from'] : undefined;
  const validTo = typeof properties['valid_to'] === 'string' ? properties['valid_to'] : undefined;
  if (validFrom && nowIso < validFrom) return false;
  if (validTo && nowIso >= validTo) return false;
  return true;
}

// Mirrors the algorithms accepted by the registry core so operator verification
// reproduces the server verdict locally.
export function verifyDetachedSignature(input: {  algorithm: string;
  publicKeyPem: string;
  message: string | Uint8Array;
  signature: string;
}): boolean {
  try {
    const key = createPublicKey(normalizePem(input.publicKeyPem));
    if (!keyMatchesAlgorithm(key, input.algorithm)) return false;
    const signatureBytes = parseSignatureBytes(input.signature);
    const message = typeof input.message === 'string' ? Buffer.from(input.message, 'utf8') : input.message;
    switch (input.algorithm) {
      case 'ed25519':
      case 'ed448':
      case 'ml-dsa-65':
        // Pure EdDSA / ML-DSA: no pre-hash (empty context).
        return verifySignature(null, message, key, signatureBytes);
      case 'rsa-sha256':
      case 'ecdsa-p256-sha256':
      case 'ecdsa-sha256':
        return verifySignature('sha256', message, key, signatureBytes);
      case 'ecdsa-p384-sha384':
      case 'ecdsa-sha384':
        return verifySignature('sha384', message, key, signatureBytes);
      default:
        return false;
    }
  } catch {
    return false;
  }
}

export type DetachedSignatureVerdict = {
  key_ref: string;
  algorithm: string;
  signed_payload: 'canonical_json' | 'canonical_rdf';
  digest_matches: boolean;
  signature_valid: boolean;
};

export type ProvenanceSignatureVerdict = 'valid' | 'invalid' | 'stale';

export type ProvenanceSignatureCheck = {
  key_ref: string;
  algorithm: string;
  digest_matches: boolean;
  signature_valid: boolean;
  verdict: ProvenanceSignatureVerdict;
  /** Keyless rows: the SERVER's re-verified bundle verdict (never a local check). */
  keyless?: { verified: boolean; identity?: string; issuer?: string };
};

/**
 * Mirrors the registry's verdict logic for detached provenance signatures.
 * Fetch the canonical N-Quads artifact the signature binds
 * (`provenance_sha256`, via \`GET /v1/artifacts/{sha256}\`), pass those bytes
 * here, and pass the current export digest as \`currentProvenanceSha256\` to
 * distinguish \`valid\` from \`stale\` after the provenance has grown.
 * Keyless rows delegate the bundle verdict to the server's provenance
 * response (keyless verification is server-only in the conformance corpus).
 */
export function verifyProvenanceSignature(input: {
  canonicalRdfBytes: Uint8Array | string;
  currentProvenanceSha256?: string;
  signature: {
    key_ref: string;
    algorithm: string;
    provenance_sha256: string;
    signature: string;
    keyless?: { verified: boolean; identity?: string; issuer?: string };
  };
  resolvePublicKey: (keyRef: string) => string | undefined;
}): ProvenanceSignatureCheck {
  const bytes =
    typeof input.canonicalRdfBytes === 'string'
      ? Buffer.from(input.canonicalRdfBytes, 'utf8')
      : input.canonicalRdfBytes;
  const digest_matches = sha256Hex(bytes) === input.signature.provenance_sha256;
  let signature_valid: boolean;
  if (input.signature.keyless) {
    signature_valid = digest_matches && input.signature.keyless.verified;
  } else {
    const publicKeyPem = input.resolvePublicKey(input.signature.key_ref);
    signature_valid =
      digest_matches && publicKeyPem !== undefined
        ? verifyDetachedSignature({
            algorithm: input.signature.algorithm,
            publicKeyPem,
            message: bytes,
            signature: input.signature.signature,
          })
        : false;
  }
  const verdict: ProvenanceSignatureVerdict =
    !digest_matches || !signature_valid
      ? 'invalid'
      : input.currentProvenanceSha256 !== undefined &&
          input.signature.provenance_sha256 !== input.currentProvenanceSha256
        ? 'stale'
        : 'valid';
  return {
    key_ref: input.signature.key_ref,
    algorithm: input.signature.algorithm,
    digest_matches,
    signature_valid,
    verdict,
    ...(input.signature.keyless ? { keyless: input.signature.keyless } : {}),
  };
}

export type EnvelopeVerdict = {
  canonical_json_sha256_matches: boolean;
  canonical_rdf_sha256_matches: boolean | undefined;
  signatures: DetachedSignatureVerdict[];
  all_signatures_valid: boolean;
};

export function verifyEnvelopeSignatures(input: {
  envelope: {
    canonical_json: string;
    canonical_json_sha256: string;
    canonical_rdf_sha256?: string | undefined;
    detached_signatures: Array<{
      key_ref: string;
      algorithm: string;
      signed_payload?: 'canonical_json' | 'canonical_rdf' | undefined;
      envelope_sha256: string;
      signature: string;
    }>;
  };
  canonicalRdfBytes?: Uint8Array | undefined;
  resolvePublicKey: (keyRef: string) => string | undefined;
}): EnvelopeVerdict {
  const canonical_json_sha256_matches =
    sha256Hex(Buffer.from(input.envelope.canonical_json, 'utf8')) === input.envelope.canonical_json_sha256;

  const canonical_rdf_sha256_matches =
    input.envelope.canonical_rdf_sha256 !== undefined && input.canonicalRdfBytes !== undefined
      ? sha256Hex(input.canonicalRdfBytes) === input.envelope.canonical_rdf_sha256
      : undefined;

  const signatures: DetachedSignatureVerdict[] = input.envelope.detached_signatures.map((signature) => {
    const signedPayload = signature.signed_payload ?? 'canonical_json';
    const expectedDigest =
      signedPayload === 'canonical_rdf' ? input.envelope.canonical_rdf_sha256 : input.envelope.canonical_json_sha256;
    const digest_matches = expectedDigest !== undefined && signature.envelope_sha256 === expectedDigest;
    const message =
      signedPayload === 'canonical_rdf'
        ? input.canonicalRdfBytes
        : Buffer.from(input.envelope.canonical_json, 'utf8');
    const publicKeyPem = message ? input.resolvePublicKey(signature.key_ref) : undefined;
    const signature_valid =
      digest_matches && publicKeyPem !== undefined && message !== undefined
        ? verifyDetachedSignature({
            algorithm: signature.algorithm,
            publicKeyPem,
            message,
            signature: signature.signature,
          })
        : false;
    return {
      key_ref: signature.key_ref,
      algorithm: signature.algorithm,
      signed_payload: signedPayload,
      digest_matches,
      signature_valid,
    };
  });

  return {
    canonical_json_sha256_matches,
    canonical_rdf_sha256_matches,
    signatures,
    all_signatures_valid: signatures.every((signature) => signature.signature_valid),
  };
}
