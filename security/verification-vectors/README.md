# Signet verification conformance vectors

One shared vector corpus for every Signet verifier implementation. The same
JSON file is executed by four independent runners:

| implementation | runner | CI job |
| --- | --- | --- |
| registry core (`service/registry`) | `service/api/tests/unit/verification-vectors.test.ts` | service/api |
| TypeScript SDK (`@signet-registry/sdk`) | `client/registry-sdk/tests/vectors.test.ts` | client/registry-sdk |
| operator CLI (`@signet-registry/operator`) | `client/registry-cli/tests/vectors.test.ts` | client/registry-cli |
| Python SDK (`signet-registry`) | `client/registry-sdk-py/tests/test_vectors.py` | client/registry-sdk-py |

A vector's `expected` block is the verdict **every** implementation must
produce — not a boolean, but the full verdict tuple (`digest_matches`,
`signature_valid`, `verdict`, `all_signatures_valid`, …). If one client
accepts what another rejects, one of the four CI jobs fails.

## Why this exists

The three client verifiers are hand-mirrored reimplementations of the
registry core's verdict logic. Before this corpus, each had its own inline
happy-path tests with a few one-line rejection assertions, and nothing
forced the implementations to agree. Two real divergences were found while
building it (both fixed in the same change that introduced the corpus):

1. **Encoding leniency.** Node's `Buffer.from(x, 'hex')` silently truncates
   at the first invalid character and tolerates trailing garbage; Python's
   `bytes.fromhex()` rejects both. A `hex:`-encoded signature with a
   garbage suffix verified in TypeScript and failed in Python.
2. **Key/algorithm binding.** Node's `crypto.verify` accepts an Ed448 key
   under the `ed25519` label and a P-384 key under `ecdsa-p256-sha256`;
   the Python SDK binds key type (and curve) to the algorithm label and
   rejected both. The corpus freezes the strict (Python) semantics as
   normative and the TypeScript copies were tightened to match.

## Layout

- `vectors.json` — the corpus. Every vector has a stable `name`, a `kind`
  (which verification surface it exercises), an `input` payload, and an
  `expected` verdict. Vector ids are `sha256(JCS({name, kind, input}))`,
  so the set is content-addressed: changing an input changes the id.
- `gen_vectors.py` — deterministic generator (fixed test keys embedded as
  PEM constants; ECDSA signatures use RFC 6979 deterministic signing so
  regeneration is byte-stable). Run
  `python3 security/verification-vectors/gen_vectors.py` to regenerate;
  runners assert the corpus ids match their inputs, so a hand-edited
  vector fails CI.
- `mutation_check.py` — mutation harness (see `MUTATION_HARNESS.md`).
- `MAPPING.md` — what is shared, what is implementation-specific, and
  what this corpus deliberately does **not** cover.

## Kinds

| kind | surface | implementations |
| --- | --- | --- |
| `detached_signature` | `verifyDetachedSignature` / `verify_detached_signature` | core, SDK, CLI, Python |
| `envelope` | `verifyEnvelopeSignatures` / `verify_envelope_signatures` | core-equivalent via SDK/CLI/Python |
| `inclusion_proof` | `verifyRfc6962InclusionProof` / `verify_rfc6962_inclusion_proof` | SDK, CLI-equivalent via core, Python |
| `provenance_signature` | `verifyProvenanceSignature` / `verify_provenance_signature` | SDK, CLI, Python |

Algorithms covered: Ed25519, Ed448, RSA (PKCS#1 v1.5-SHA256), ECDSA
P-256/P-384, and **ML-DSA-65 (FIPS 204, PQC)** — including hybrid
(classical + PQC) envelopes and cross-boundary key-binding negatives.
ML-DSA requires Node >= 24 / OpenSSL >= 3.5 (TS) and `cryptography >= 50`
(Python); see `MAPPING.md`.

Keys are generated once by `gen_vectors.py` with fixed seeds where the
algorithm allows it (Ed25519/Ed448 from fixed 32/57-byte seeds; RSA and EC
keys embedded as fixed PEM test material). All private keys in the
generator are throwaway test material, clearly labeled, and exist only to
make the corpus reproducible — they are never used by any service.

## Running

The runners are ordinary tests in each package's existing suite — no new
CI job, no new dependency. To run one implementation locally:

```bash
cd client/registry-sdk && npx vitest run tests/vectors.test.ts
cd client/registry-cli && npx vitest run tests/vectors.test.ts
cd service/api && npx vitest run tests/unit/verification-vectors.test.ts
cd client/registry-sdk-py && .venv/bin/python -m pytest tests/test_vectors.py -q
```

Mutation harness (proves the corpus catches disabled checks):

```bash
python3 security/verification-vectors/mutation_check.py
```