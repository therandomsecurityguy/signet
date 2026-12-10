# Signet PQC-native publication signatures — design & implementation plan

Status: **implemented** (PR #455, merged 2026-12-09). Greenfield context at
decision time: no production deployments, no old clients. Written
2026-12-09; this file is the versioned decision record (originally drafted
outside the repo). Runtime posture and honest boundaries live in
`docs/supply-chain-model.md` (§ Post-quantum posture); the conformance
corpus that freezes the semantics lives in `security/verification-vectors/`.

## Decision

Make **ML-DSA-65** (FIPS 204, CNSA 2.0-aligned) a first-class detached-signature
algorithm across the registry core and all three client verifiers, and make a
verified PQC signature the **default certification requirement** for new
deployments. Classical algorithms stay supported — not for legacy clients
(none exist), but because spec-pinned external surfaces require them.

### Why this shape

| Alternative | Rejected because |
| --- | --- |
| Composite/hybrid signature wire format | Exists to bridge classical-only verifiers during a transition; there are none. Composite formats are IETF draft territory — owning a non-standard format forever is a liability. |
| WASM ML-DSA in SDK/CLI | Only needed to protect Node 20/22 consumers; none exist. Native crypto = zero new dependencies, one code path per implementation. |
| Replace SHA-256 | PQC-acceptable (Grover is quadratic); swapping breaks content addressing, RFC 6962, and every digest-pinned artifact for no security gain. |
| Force PQC on transparency notes / Rekor / Fulcio | The C2SP / sigstore specs pin Ed25519/ECDSA there. The log's pre-Q-day anchoring + witness quorum is the forgery defense until upstream migrates. |
| Drop classical algorithms | Tessera signed notes (Ed25519), Rekor SETs (ECDSA), Fulcio leaf certs (ECDSA P-256), and cosign releases all require them. |

"Hybrid" remains available as a **policy choice, not a wire format**: a
publisher may attach two detached signatures (e.g. Ed25519 + ML-DSA-65) to the
same envelope; the existing multi-signature machinery handles it unchanged.

## Runtime floor

- **Node ≥ 24** (OpenSSL 3.5+ ships ML-DSA natively). Service images are
  already Node 26 / OpenSSL 4.1. SDK + CLI `engines` bump to `>=24`; CI
  `setup-node` bumps to 24.
- **Python**: `cryptography>=50` (already the pinned floor) exposes
  `mldsa.MLDSA65PrivateKey/PublicKey`. No dependency change.
- Cross-runtime interop is fixture-verified: Node verifies Python-produced
  ML-DSA-65 signatures over identical bytes and vice versa (SPKI/PKCS8 PEM,
  raw signature bytes, no pre-hash — `sign(null, …)` / `key.verify(sig, data)`).

## Algorithm label & binding

- Label: `ml-dsa-65`. (ML-DSA-44/87 can follow the same pattern later; the
  corpus makes adding them safe.)
- Key binding (corpus-normative, same rule as every other algorithm): an
  ML-DSA-65 key verifies **only** under `ml-dsa-65`; an ML-DSA key under
  `ed25519` (or any classical key under `ml-dsa-65`) fails closed.
- Encoding strictness unchanged: `base64:` canonical padded / `hex:`
  even-length, no whitespace or garbage (the existing corpus vectors apply
  to ML-DSA signatures identically).
- No context string in v1 (both runtimes default to empty context; Python
  `context=None` ≡ Node's no-context signing). A context-string variant can
  be added later as a new label if a use case demands domain separation.

## Certification gate

New policy gate `require_pqc_signature` (certification-time, alongside
`require_signature` / `require_trusted_publisher` / …):

- Requires **at least one verified detached signature whose algorithm is
  `ml-dsa-65`** (verified = digest match + crypto + trusted key, same
  semantics as `require_signature`).
- Explicit rejection code: `PQC_SIGNATURE_REQUIRED`.
- **Recommended default via the `pqc-required.ttl` policy template.**
  Gates apply only from a registered, bound policy package — an unbound
  deployment has no gates (permissive), so "secure by default" means
  registering and binding the template, not a built-in always-on gate.
  (The original plan said "enabled in the default policy package"; no
  such default package exists in code — corrected to match the shipped
  opt-in posture.)
- `require_signature` semantics are unchanged (any verified trusted-key
  signature satisfies it). The two gates compose: with both on, a
  publication needs a verified signature AND at least one of them PQC.
- Keyless signatures do **not** satisfy `require_pqc_signature` (Fulcio
  certs are ECDSA P-256 until upstream migrates). This is documented, not
  silently waived.

## Implementation order (corpus-first)

Each step ships with its tests and updates the docs in the same change.

1. **Corpus vectors** (`security/verification-vectors/`): ML-DSA-65
   positives (base64 + hex + base64-of-PEM key), key-binding negatives
   (ML-DSA key under `ed25519`, Ed25519 key under `ml-dsa-65`, unknown
   `ml-dsa-44` label fails closed until implemented), encoding-strictness
   vectors over ML-DSA signatures, envelope + provenance surfaces, and a
   mutation-harness entry for the PQC gate check. Generator uses a
   **seed-derived fixed key** (`from_seed_bytes`) and **committed signature
   constants** (ML-DSA signing is hedged/randomized in both runtimes — the
   RSA-PSS pattern), preserving byte-stable regeneration.
2. **Verifiers** (all four): registry core `verifyDetachedSignatureBytes` +
   `keyMatchesAlgorithm`, TS SDK `verify-strict.ts` + `verify.ts`, CLI
   `clients/verify.ts`, Python `verify.py`. All 54 existing vectors must
   stay green; new vectors go green in the same step.
3. **Gate**: `require_pqc_signature` in the policy package schema + the
   certification gate evaluation + `PQC_SIGNATURE_REQUIRED` rejection code +
   the `pqc-required.ttl` template (recommended default; registration-tested).
   Tests: gate on/off, PQC-only, classical-only, hybrid (both), keyless-only
   (must fail the PQC gate).
4. **Operator CLI**: ML-DSA-65 key generation + detached signing
   (`sign` path), `verify publication` surfaces the PQC component. Tests
   over the sign→publish→certify→verify round trip with the gate on.
5. **Docs**: `docs/supply-chain-model.md` PQC posture section (what is
   PQC-native, what stays classical and why, transport PQC at the TLS
   terminator, hashes PQC-acceptable), `AGENTS.md` implemented-now entry,
   SDK/CLI READMEs, `MAPPING.md` coverage update.

## Honest boundaries (what this does NOT do)

- **No payload encryption changes.** Signet stores plaintext CAS bytes;
  there is no application-layer encryption to make PQC. ML-KEM matters only
  if encrypted artifact transport is added later; today transport PQC
  (X25519MLKEM768) is a TLS-terminator concern.
- **No SHA-256 replacement** (see above).
- **Transparency/Rekor/Fulcio stay classical** until their ecosystems
  migrate; the pre-Q-day witnessed anchoring is the forgery defense.
- **ML-DSA is young in OpenSSL.** The corpus + mutation harness across four
  implementations is the mitigation for implementation surprises.

## Size impact

ML-DSA-65: public key ~1.9 KB, signature ~3.3 KB (vs 32/64 bytes Ed25519).
Envelopes and CAS artifacts grow accordingly; API payload limits already
accommodate multi-KB signatures (existing RSA-4096 signatures are ~512 B,
Fulcio bundles are multi-KB). Fixture and test payloads grow — expected.