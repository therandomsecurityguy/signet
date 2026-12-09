// Shared strict-parsing and key-binding helpers for the client verifiers.
//
// The conformance corpus (security/verification-vectors/) freezes these
// semantics across the registry core, the TS SDK, the operator CLI, and the
// Python SDK:
//
// - `hex:` payloads must be even-length, lowercase-or-uppercase hex with no
//   whitespace or other characters. Node's Buffer.from(x, 'hex') silently
//   truncates at the first invalid character and tolerates trailing garbage;
//   that leniency made a mangled signature verify in TypeScript while the
//   Python SDK rejected it.
// - `base64:` payloads must be canonically padded base64 with no whitespace
//   or other characters (both Node and Python tolerate trailing garbage;
//   Node also tolerates missing padding).
// - The key type must bind to the algorithm label: an Ed448 key presented
//   under `ed25519` (or a P-384 key under `ecdsa-p256-sha256`) verifies in
//   Node's crypto.verify but is rejected by the Python SDK. Strict binding
//   is normative.
//
// This file is mirrored in client/registry-cli/src/clients/verify.ts (the
// CLI keeps its own copy, like the rest of its verify module); the corpus
// runs against both copies so they cannot drift.

import { createPublicKey, type KeyObject } from 'node:crypto';

const HEX_RE = /^[0-9a-fA-F]+$/;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

export function parseSignatureBytesStrict(signature: string): Buffer {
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

/** True when the parsed key's type (and curve) matches the algorithm label. */
export function keyMatchesAlgorithm(key: KeyObject, algorithm: string): boolean {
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
      // FIPS 204 ML-DSA-65 (PQC). Requires Node >= 24 / OpenSSL >= 3.5;
      // on older runtimes createPublicKey rejects the SPKI and verification
      // fails closed. Binding is strict across the classical/PQC boundary:
      // Node's null-digest verify would otherwise accept an ML-DSA key
      // under the ed25519 label.
      return key.asymmetricKeyType === 'ml-dsa-65';
    default:
      return false;
  }
}

export { createPublicKey };