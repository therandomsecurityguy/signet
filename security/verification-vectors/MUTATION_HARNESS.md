# Mutation harness

Discipline after [acs687-vectors](https://github.com/arian-gogani/acs687-vectors):
disable each verification check independently and prove that **exactly the
intended vector class** catches the mutation.

```bash
python3 security/verification-vectors/mutation_check.py
```

The harness runs a self-contained **reference verifier** (not the production
code) against every vector twice: once with all checks enabled (baseline —
must agree with the corpus on all vectors), then once per mutation with
exactly one check disabled. For each mutation it asserts the set of vectors
whose observed verdict flips equals the declared target set:

- a mutation **no vector catches** → the corpus has a blind spot;
- a mutation **more vectors catch than declared** → the vectors are not
  discriminating (or the mutation model is wrong).

The production implementations are exercised by the four CI runners
(`service/api`, `client/registry-sdk`, `client/registry-cli`,
`client/registry-sdk-py`); this harness proves the *corpus* would catch a
regression in any of them.

## Mutations and their catching vectors

| mutation (disabled check) | caught by exactly |
| --- | --- |
| `skip_hex_strict` (Node-style hex truncation/garbage tolerance) | `detached-hex-garbage-suffix`, `detached-hex-trailing-nibble`, `detached-mldsa65-hex-garbage-suffix`, `envelope-hex-garbage-suffix`, `provenance-hex-garbage-suffix` |
| `skip_hex_whitespace_strict` (Python-style internal-whitespace tolerance) | `detached-hex-internal-whitespace` |
| `skip_base64_strict` (garbage suffix / missing padding tolerance) | `detached-base64-garbage-suffix`, `detached-base64-unpadded`, `detached-mldsa65-base64-garbage-suffix` |
| `skip_key_binding` (key type/curve not bound to algorithm label) | `detached-ed448-key-under-ed25519-label`, `detached-p384-key-under-p256-label`, `detached-mldsa65-key-under-ed25519-label`, `detached-ed25519-key-under-mldsa65-label` |
| `skip_envelope_recompute` (declared digest trusted, not recomputed) | `envelope-tampered-canonical-json` |
| `skip_signature_digest_gate` (signature's bound digest not checked) | `envelope-wrong-envelope-digest` |
| `skip_provenance_digest_gate` (provenance digest not checked) | `provenance-tampered-bytes` |
| `skip_crypto` (signature crypto never runs) | `detached-tampered-message`, `detached-wrong-key`, `detached-rsa-pss-under-pkcs1-label`, `detached-mldsa65-tampered-message`, `detached-mldsa65-wrong-key`, `envelope-tampered-canonical-json`, `envelope-mixed-valid-and-invalid`, `envelope-rdf-tampered-bytes`, `envelope-hybrid-pqc-component-invalid`, `provenance-mldsa65-wrong-key` |
| `skip_key_resolution` (resolver never returns None) | `envelope-unresolvable-key`, `provenance-unresolvable-key`, `envelope-hybrid-classical-and-pqc` |
| `skip_proof_bounds` (index/size bounds not checked) | `inclusion-index-out-of-range`, `inclusion-negative-index`, `inclusion-zero-tree-size` |
| `skip_proof_fold` (audit-path fold never runs) | `inclusion-swapped-proof-order`, `inclusion-tampered-proof-node`, `inclusion-wrong-root`, `inclusion-single-leaf-wrong-root`, `inclusion-truncated-proof`, `inclusion-extended-proof` |
| `any_instead_of_every` (aggregation bug) | `envelope-mixed-valid-and-invalid`, `envelope-hybrid-pqc-component-invalid`, `envelope-unsigned-vacuous` |
| `skip_stale_classification` (freshness never assessed) | `provenance-stale-grown-trail`, `provenance-mldsa65-stale` |

## Design notes

- **Bounds vectors use `root == leaf_hash` with an empty proof.** Without
  the bounds check the fold would trivially land on the root, so these
  vectors discriminate the bounds check *itself* — not just the fold.
  Wrong-root rejection is covered by separate vectors.
- **`detached-hex-odd-length` and `detached-hex-internal-garbage-truncation`
  are fail-closed-in-both-parsers vectors.** They are in the corpus (every
  implementation must reject them) but no single-check mutation flips them:
  both lenient parsers already reject those payloads. They guard against a
  future parser that is lenient in *both* dimensions at once.
- **`envelope-unsigned-vacuous` freezes documented semantics**: `all([])` is
  vacuously true. The `any_instead_of_every` mutation flips it (`any([])` is
  false), which is exactly why the vector exists — a silent aggregation
  change cannot land unnoticed.
- **`skip_crypto` does not flip digest-gated vectors** (`provenance-tampered-bytes`,
  `envelope-wrong-envelope-digest`): their digest gate fails before crypto
  runs. Each gate has its own mutation, so every check is independently
  proven necessary.