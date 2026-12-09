# What is shared, what is implementation-specific

Honest accounting of what the corpus covers and what it does not — nothing
is disguised as shared conformance that is not.

## Shared (every listed implementation runs the same vectors)

| surface | registry core | TS SDK | operator CLI | Python SDK |
| --- | --- | --- | --- | --- |
| `detached_signature` | ✅ `verifyDetachedSignatureBytes` | ✅ `verifyDetachedSignature` | ✅ `verifyDetachedSignature` | ✅ `verify_detached_signature` |
| `envelope` | — (see below) | ✅ `verifyEnvelopeSignatures` | ✅ `verifyEnvelopeSignatures` | ✅ `verify_envelope_signatures` |
| `inclusion_proof` | ✅ `verifyRfc6962InclusionProof` | ✅ `verifyRfc6962InclusionProof` | — (see below) | ✅ `verify_rfc6962_inclusion_proof` |
| `provenance_signature` | — (see below) | ✅ `verifyProvenanceSignature` | ✅ `verifyProvenanceSignature` | ✅ `verify_provenance_signature` |

### Why some cells are empty

- **Envelope / provenance verdict logic is client-side.** The registry core
  verifies detached signatures at attach time and stores the verdict
  components; the envelope-level aggregation (`all_signatures_valid`,
  digest recompute, `valid`/`stale`/`invalid` classification) is implemented
  in the three clients. The corpus runs those kinds against the clients;
  the core's signature primitive (the part all three mirror) runs against
  the core directly.
- **The CLI has no inclusion-proof helper.** The operator consumes the
  registry's proof endpoint rather than re-folding audit paths locally.
  Inclusion-proof vectors run against the core, the TS SDK, and Python.
- **Base64-of-PEM key normalization is a client resolver concern.** The
  core stores trusted keys as PEM (`createTrustedPublicKey` normalizes
  whitespace, not encoding). The core runner applies the same documented
  normalization the clients use before calling the core verifier, so the
  corpus exercises the core's crypto over identical key material. The
  vector's notes say so explicitly.

## Deliberately NOT covered

- **Keyless (Fulcio/Rekor) bundle verification.** This lives ONLY in the
  registry core (`service/registry/application/services/keyless-verification.ts`).
  No client reimplements it — the CLI explicitly delegates keyless verdicts
  to the server, and the Python SDK has no keyless code. There is no
  cross-implementation divergence risk to freeze here, and pretending
  otherwise would overclaim. Keyless negatives (untrusted chains, forged
  SETs, tampered audit paths, forged checkpoints, unbound entries, expired
  certs, missing signed bytes) are covered by the core's own suite:
  `service/api/tests/unit/keyless-verification.test.ts`. A future client-side
  keyless verifier MUST add its vectors to this corpus before shipping.
- **The transparency-dev spec-note checkpoint format** (Ed25519 name-bound
  key hints) — already fixture-verified across Go and TypeScript by the
  Tessera sidecar tests; a different shape, a different corpus.
- **Trusted-key validity windows** (`isTrustedKeyUsableAt`) — CLI-only
  helper mirroring the server's resolver; covered by the CLI's own tests.
- **Artifact byte re-hashing** (`fetchArtifact` / `Content-Digest`) — a
  transport concern with its own tests in each client.

## Normative semantics frozen by the corpus

These were genuine divergences found while building the corpus; the strict
semantics are now normative everywhere and the implementations were fixed
in the same change:

1. **Strict signature encodings.** `hex:` must be even-length hex with no
   whitespace or other characters; `base64:` must be canonically padded
   base64 with no whitespace or other characters. (Node's hex parser
   truncates at invalid characters and tolerates trailing garbage; Python's
   `bytes.fromhex` tolerates internal whitespace; both base64 parsers
   tolerate trailing garbage; Node tolerates missing padding.)
2. **Key/algorithm binding.** The key type — and for EC, the curve — must
   match the algorithm label. An Ed448 key under `ed25519`, or a P-384 key
   under `ecdsa-p256-sha256`, fails closed. (Node's `crypto.verify` accepted
   both; the Python SDK's original isinstance check was too loose — it
   accepted either EdDSA type under either label and any EC curve under
   either ECDSA label.)
3. **Vacuous-unsigned envelopes.** `all_signatures_valid` over zero
   signatures is `true` (documented; consumers must check signature count).
4. **Provenance freshness.** A cryptographically valid signature over an
   older export is `stale`, never `invalid`; without a current export
   digest, freshness cannot be assessed and the verdict is `valid`.

## Regeneration

`gen_vectors.py` is deterministic: Ed25519/Ed448 keys from fixed seeds, EC
keys from fixed scalars (`ec.derive_private_key`), ECDSA signatures via
RFC 6979 deterministic signing, a committed RSA test key, and a committed
PSS signature constant (PSS salts are random). All private keys are
throwaway test material embedded solely for reproducibility. Runner tests
recompute every vector id from its input, so a hand-edited vector fails CI.