#!/usr/bin/env python3
"""Mutation harness for the Signet verification conformance corpus.

Discipline (after github.com/arian-gogani/acs687-vectors): disable each
verification check independently in a REFERENCE verifier and prove that
exactly the intended vector class catches the mutation. A mutation that no
vector catches means the corpus has a blind spot; a mutation that every
vector catches means the vectors are not discriminating.

The reference verifier below is a self-contained Python implementation of
the corpus semantics (strict encodings, key/algorithm binding, digest
gates, RFC 6962 fold). It is NOT the production code — the production
implementations are exercised by the four CI runners. This harness proves
the CORPUS is discriminating: each mutation flips exactly its target
vectors from expected-reject to observed-accept (or vice versa), and no
others.

Run:  python3 security/verification-vectors/mutation_check.py
Deps: cryptography.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, padding, rsa

CORPUS = json.loads(
    (Path(__file__).resolve().parent / "vectors.json").read_text(encoding="utf-8")
)
VECTORS = CORPUS["vectors"]

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

# Fixed fallback key for the skip_key_resolution mutation (a resolver that
# never returns None). Test-only Ed25519 key from the corpus seed.
FALLBACK_PEM = serialization.load_pem_public_key(
    ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    .public_key()
    .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
).public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("utf-8")


class ReferenceVerifier:
    """Reference implementation with individually disableable checks.

    Each mutation flag defaults to False (check enabled). Setting a flag
    disables exactly one check, mirroring a plausible implementation bug.
    """

    def __init__(self, **mutations: bool):
        # Encoding strictness
        self.skip_hex_strict = mutations.get("skip_hex_strict", False)
        self.skip_hex_whitespace_strict = mutations.get("skip_hex_whitespace_strict", False)
        self.skip_base64_strict = mutations.get("skip_base64_strict", False)
        # Key/algorithm binding
        self.skip_key_binding = mutations.get("skip_key_binding", False)
        # Digest gates
        self.skip_envelope_recompute = mutations.get("skip_envelope_recompute", False)
        self.skip_signature_digest_gate = mutations.get("skip_signature_digest_gate", False)
        self.skip_provenance_digest_gate = mutations.get("skip_provenance_digest_gate", False)
        # Crypto
        self.skip_crypto = mutations.get("skip_crypto", False)
        # Key resolution
        self.skip_key_resolution = mutations.get("skip_key_resolution", False)
        # Inclusion proof
        self.skip_proof_bounds = mutations.get("skip_proof_bounds", False)
        self.skip_proof_fold = mutations.get("skip_proof_fold", False)
        # Aggregation
        self.any_instead_of_every = mutations.get("any_instead_of_every", False)
        # Freshness
        self.skip_stale_classification = mutations.get("skip_stale_classification", False)

    # -- encoding ----------------------------------------------------------
    def parse_signature(self, signature: str) -> bytes:
        if signature.startswith("base64:"):
            payload = signature[7:]
            if not self.skip_base64_strict:
                if not payload or len(payload) % 4 != 0 or not B64_RE.match(payload):
                    raise ValueError("bad base64")
            return base64.b64decode(payload + "=" * (-len(payload) % 4))
        if signature.startswith("hex:"):
            payload = signature[4:]
            if self.skip_hex_whitespace_strict:
                # Python-style leniency: bytes.fromhex skips internal
                # whitespace but still rejects other garbage / odd length.
                return bytes.fromhex(payload)
            if not self.skip_hex_strict:
                if not payload or len(payload) % 2 != 0 or not HEX_RE.match(payload):
                    raise ValueError("bad hex")
                return bytes.fromhex(payload)
            # Lenient Node-style: truncate at the first non-hex character
            # (whitespace included), then drop an odd trailing nibble —
            # exactly Buffer.from(x, 'hex') semantics.
            cleaned = ""
            for ch in payload:
                if ch in "0123456789abcdefABCDEF":
                    cleaned += ch
                else:
                    break
            if len(cleaned) % 2:
                cleaned = cleaned[:-1]
            return bytes.fromhex(cleaned)
        raise ValueError("missing prefix")

    # -- detached signature --------------------------------------------------
    def detached(self, inp: dict) -> bool:
        try:
            pem = inp["public_key_pem"]
            if "BEGIN" not in pem:
                pem = base64.b64decode(pem).decode("utf-8")
            key = serialization.load_pem_public_key(pem.encode("utf-8"))
            sig = self.parse_signature(inp["signature"])
            data = inp["message"].encode("utf-8") if isinstance(inp["message"], str) else inp["message"]
            alg = inp["algorithm"]
            if alg not in (
                "ed25519", "ed448", "rsa-sha256",
                "ecdsa-p256-sha256", "ecdsa-sha256",
                "ecdsa-p384-sha384", "ecdsa-sha384",
                "ml-dsa-65",
            ):
                return False  # algorithm allowlist — independent of key binding
            if not self.skip_key_binding:
                ok = {
                    "ed25519": isinstance(key, ed25519.Ed25519PublicKey),
                    "ed448": isinstance(key, ed448.Ed448PublicKey),
                    "rsa-sha256": isinstance(key, rsa.RSAPublicKey),
                    "ecdsa-p256-sha256": isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1),
                    "ecdsa-sha256": isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1),
                    "ecdsa-p384-sha384": isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP384R1),
                    "ecdsa-sha384": isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP384R1),
                    "ml-dsa-65": isinstance(key, mldsa.MLDSA65PublicKey),
                }.get(alg, False)
                if not ok:
                    return False
            if self.skip_crypto:
                return True
            if alg == "ml-dsa-65":
                # Node-style leniency model (mirror of the ed25519 branch):
                # with binding disabled, a no-pre-hash classical key under
                # the ml-dsa-65 label verifies.
                if self.skip_key_binding:
                    if isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
                        key.verify(sig, data)
                        return True
                if not isinstance(key, mldsa.MLDSA65PublicKey):
                    return False
                key.verify(sig, data)
                return True
            if alg in ("ed25519", "ed448"):
                # Node-style leniency model: crypto.verify(null, ...) accepts
                # ANY no-pre-hash key (Ed25519/Ed448/ML-DSA) under either
                # label. With key binding disabled, an ML-DSA key under the
                # ed25519 label verifies — exactly the divergence the corpus
                # freezes. (Real Python isinstance would reject; this branch
                # models the lenient runtime the binding check protects against.)
                if self.skip_key_binding:
                    if isinstance(key, mldsa.MLDSA65PublicKey):
                        key.verify(sig, data)
                        return True
                if not isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
                    return False
                key.verify(sig, data)
                return True
            if alg == "rsa-sha256":
                if not isinstance(key, rsa.RSAPublicKey):
                    return False
                key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
                return True
            if alg in ("ecdsa-p256-sha256", "ecdsa-sha256"):
                if not isinstance(key, ec.EllipticCurvePublicKey):
                    return False
                key.verify(sig, data, ec.ECDSA(hashes.SHA256()))
                return True
            if alg in ("ecdsa-p384-sha384", "ecdsa-sha384"):
                if not isinstance(key, ec.EllipticCurvePublicKey):
                    return False
                key.verify(sig, data, ec.ECDSA(hashes.SHA384()))
                return True
            return False
        except Exception:
            return False

    # -- envelope -------------------------------------------------------------
    def envelope(self, inp: dict) -> dict:
        env = inp["envelope"]
        keys = inp.get("trusted_keys") or {}
        rdf_hex = inp.get("canonical_rdf_bytes_hex")
        rdf_bytes = bytes.fromhex(rdf_hex) if rdf_hex is not None else None
        canonical = env["canonical_json"]
        declared = env["canonical_json_sha256"]
        recomputed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        json_matches = True if self.skip_envelope_recompute else recomputed == declared
        rdf_declared = env.get("canonical_rdf_sha256")
        rdf_matches = None
        if rdf_declared is not None and rdf_bytes is not None:
            rdf_matches = hashlib.sha256(rdf_bytes).hexdigest() == rdf_declared
        checks = []
        for sig in env.get("detached_signatures") or []:
            payload_kind = sig.get("signed_payload") or "canonical_json"
            expected = rdf_declared if payload_kind == "canonical_rdf" else declared
            digest_matches = True if self.skip_signature_digest_gate else (
                expected is not None and sig.get("envelope_sha256") == expected
            )
            message = rdf_bytes if payload_kind == "canonical_rdf" else canonical.encode("utf-8")
            if self.skip_key_resolution:
                # Mutation: key resolution always "succeeds" — resolve every
                # key_ref to the first trusted key, or to a fixed fallback
                # key when the trust set is empty (models a resolver that
                # never returns None).
                pem = next(iter(keys.values()), None) or FALLBACK_PEM
            else:
                pem = keys.get(sig.get("key_ref"))
            valid = bool(
                digest_matches
                and pem is not None
                and message is not None
                and self.detached({
                    "algorithm": sig.get("algorithm") or "",
                    "public_key_pem": pem,
                    "message": message,
                    "signature": sig.get("signature") or "",
                })
            )
            checks.append({"digest_matches": bool(digest_matches), "signature_valid": valid})
        # any([]) is False while all([]) is True: the vacuous-unsigned
        # envelope vector discriminates this mutation too.
        agg = any if self.any_instead_of_every else all
        return {
            "canonical_json_sha256_matches": json_matches,
            "canonical_rdf_sha256_matches": rdf_matches,
            "all_signatures_valid": agg(c["signature_valid"] for c in checks),
            "signatures": checks,
        }

    # -- inclusion proof --------------------------------------------------------
    def inclusion(self, inp: dict) -> bool:
        leaf = bytes.fromhex(inp["leaf_hash_hex"])
        index = inp["leaf_index"]
        size = inp["tree_size"]
        hashes_ = [bytes.fromhex(h) for h in inp["proof_hashes_hex"]]
        root = bytes.fromhex(inp["root_hash_hex"])
        if not self.skip_proof_bounds:
            if index < 0 or size <= 0 or index >= size:
                return False
        if self.skip_proof_fold:
            return True
        fn, sn = index, size - 1
        acc = leaf
        for h in hashes_:
            if (fn & 1) == 1 or fn == sn:
                acc = hashlib.sha256(b"\x01" + h + acc).digest()
                while (fn & 1) == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                acc = hashlib.sha256(b"\x01" + acc + h).digest()
            fn >>= 1
            sn >>= 1
        return acc == root

    # -- provenance ---------------------------------------------------------------
    def provenance(self, inp: dict) -> dict:
        data = bytes.fromhex(inp["canonical_rdf_bytes_hex"])
        sig = inp["signature"]
        keys = inp.get("trusted_keys") or {}
        digest_matches = True if self.skip_provenance_digest_gate else (
            hashlib.sha256(data).hexdigest() == sig.get("provenance_sha256")
        )
        if self.skip_key_resolution:
            pem = next(iter(keys.values()), None) or FALLBACK_PEM
        else:
            pem = keys.get(sig.get("key_ref"))
        valid = bool(digest_matches and pem is not None and self.detached({
            "algorithm": sig.get("algorithm") or "",
            "public_key_pem": pem,
            "message": data,
            "signature": sig.get("signature") or "",
        }))
        if not digest_matches or not valid:
            verdict = "invalid"
        elif (
            not self.skip_stale_classification
            and inp.get("current_provenance_sha256") is not None
            and sig.get("provenance_sha256") != inp["current_provenance_sha256"]
        ):
            verdict = "stale"
        else:
            verdict = "valid"
        return {"digest_matches": bool(digest_matches), "signature_valid": valid, "verdict": verdict}

    def run(self, vector: dict) -> dict:
        kind, inp = vector["kind"], vector["input"]
        if kind == "detached_signature":
            return {"valid": self.detached(inp)}
        if kind == "envelope":
            observed = self.envelope(inp)
            if "canonical_rdf_sha256_matches" not in vector["expected"]:
                observed.pop("canonical_rdf_sha256_matches")
            return observed
        if kind == "inclusion_proof":
            return {"valid": self.inclusion(inp)}
        if kind == "provenance_signature":
            return self.provenance(inp)
        raise ValueError(kind)


# Each mutation lists the vector names that MUST flip (expected != observed)
# when the check is disabled. The harness asserts the flip set is EXACTLY
# this list — no blind spots, no over-broad vectors.
MUTATIONS: dict[str, list[str]] = {
    "skip_hex_strict": [
        "detached-hex-garbage-suffix",
        "detached-hex-trailing-nibble",
        "detached-mldsa65-hex-garbage-suffix",
        "envelope-hex-garbage-suffix",
        "provenance-hex-garbage-suffix",
    ],
    # Python-style leniency: bytes.fromhex skips internal whitespace. The
    # internal-whitespace vector is the only one that discriminates it
    # (Node-style truncation already rejects that payload).
    "skip_hex_whitespace_strict": [
        "detached-hex-internal-whitespace",
    ],
    "skip_base64_strict": [
        "detached-base64-garbage-suffix",
        "detached-base64-unpadded",
        "detached-mldsa65-base64-garbage-suffix",
    ],
    "skip_key_binding": [
        "detached-ed448-key-under-ed25519-label",
        "detached-p384-key-under-p256-label",
        "detached-mldsa65-key-under-ed25519-label",
        "detached-ed25519-key-under-mldsa65-label",
    ],
    "skip_envelope_recompute": [
        "envelope-tampered-canonical-json",
    ],
    "skip_signature_digest_gate": [
        "envelope-wrong-envelope-digest",
    ],
    "skip_provenance_digest_gate": [
        "provenance-tampered-bytes",
    ],
    # skip_crypto returns True before any crypto runs; vectors whose digest
    # gate already fails (provenance-tampered-bytes, envelope-wrong-digest)
    # stay rejected and are caught by their own gate mutations instead.
    "skip_crypto": [
        "detached-tampered-message",
        "detached-wrong-key",
        "detached-rsa-pss-under-pkcs1-label",
        "detached-mldsa65-tampered-message",
        "detached-mldsa65-wrong-key",
        "envelope-tampered-canonical-json",
        "envelope-mixed-valid-and-invalid",
        "envelope-rdf-tampered-bytes",
        "envelope-hybrid-pqc-component-invalid",
        "provenance-mldsa65-wrong-key",
    ],
    "skip_key_resolution": [
        "envelope-unresolvable-key",
        "provenance-unresolvable-key",
        # The hybrid envelope has two distinct key_refs; a resolver that
        # always returns the FIRST trusted key mis-resolves the PQC
        # component (Ed25519 key under ml-dsa-65 -> binding fails).
        "envelope-hybrid-classical-and-pqc",
    ],
    "skip_proof_bounds": [
        "inclusion-index-out-of-range",
        "inclusion-negative-index",
        "inclusion-zero-tree-size",
    ],
    "skip_proof_fold": [
        "inclusion-swapped-proof-order",
        "inclusion-tampered-proof-node",
        "inclusion-wrong-root",
        "inclusion-single-leaf-wrong-root",
        "inclusion-truncated-proof",
        "inclusion-extended-proof",
    ],
    "any_instead_of_every": [
        "envelope-mixed-valid-and-invalid",
        "envelope-hybrid-pqc-component-invalid",
        "envelope-unsigned-vacuous",
    ],
    "skip_stale_classification": [
        "provenance-stale-grown-trail",
        "provenance-mldsa65-stale",
    ],
}


def main() -> int:
    baseline = ReferenceVerifier()
    baseline_failures = []
    for vector in VECTORS:
        observed = baseline.run(vector)
        if observed != vector["expected"]:
            baseline_failures.append((vector["name"], observed, vector["expected"]))
    if baseline_failures:
        print("BASELINE BROKEN: reference verifier disagrees with the corpus:")
        for name, observed, expected in baseline_failures:
            print(f"  {name}: observed={observed} expected={expected}")
        return 1
    print(f"baseline: reference verifier agrees with all {len(VECTORS)} vectors")

    failures = 0
    for mutation, expected_flips in MUTATIONS.items():
        mutated = ReferenceVerifier(**{mutation: True})
        flipped = set()
        for vector in VECTORS:
            observed = mutated.run(vector)
            if observed != vector["expected"]:
                flipped.add(vector["name"])
        expected_set = set(expected_flips)
        missing = expected_set - flipped
        extra = flipped - expected_set
        if missing or extra:
            failures += 1
            print(f"FAIL {mutation}:")
            if missing:
                print(f"  blind spot (mutation not caught): {sorted(missing)}")
            if extra:
                print(f"  unexpected flips: {sorted(extra)}")
        else:
            print(f"ok   {mutation}: exactly {len(flipped)} vectors catch it")

    if failures:
        print(f"\n{failures} mutation(s) failed — the corpus has blind spots or non-discriminating vectors")
        return 1
    print(f"\nall {len(MUTATIONS)} mutations caught by exactly their intended vector classes")
    return 0


if __name__ == "__main__":
    sys.exit(main())