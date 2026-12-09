#!/usr/bin/env python3
"""Deterministic generator for the Signet verification conformance corpus.

Regenerates security/verification-vectors/vectors.json byte-stably:
Ed25519 keys come from fixed seeds, ECDSA signatures use RFC 6979
deterministic signing, and every other key is fixed PEM test material
generated once by this script (see _fixed_pem_keys). All private keys are
throwaway test material — they exist only to make the corpus reproducible
and are never used by any service.

Run:  python3 security/verification-vectors/gen_vectors.py
Deps: cryptography (the Python SDK's own dependency).
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

OUT = Path(__file__).resolve().parent / "vectors.json"

# ---------------------------------------------------------------------------
# Fixed test keys. Ed25519 is seeded; EC keys are fixed PEM constants so the
# corpus never depends on a random keygen. THESE ARE TEST-ONLY KEYS.
# ---------------------------------------------------------------------------

ED25519_SEED = bytes(range(32))  # 000102...1f — test vector seed, not a secret
ED25519_OTHER_SEED = bytes(range(32, 64))

# EC test keys are derived deterministically from fixed integer scalars
# (ec.derive_private_key), so no PEM constants are needed for them.


def _ed25519(seed: bytes) -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.from_private_bytes(seed)


def _pem_pub(key) -> str:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


def _b64(sig: bytes) -> str:
    return "base64:" + base64.b64encode(sig).decode("ascii")


def _hex(sig: bytes) -> str:
    return "hex:" + sig.hex()


def _sha256(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _jcs(value) -> str:
    """RFC 8785 JCS for the corpus id computation (ASCII-safe payloads)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def vector(name: str, kind: str, input_: dict, expected: dict, notes: str = "") -> dict:
    vid = _sha256(_jcs({"name": name, "kind": kind, "input": input_}))[:16]
    v = {"id": vid, "name": name, "kind": kind, "input": input_, "expected": expected}
    if notes:
        v["notes"] = notes
    return v


def build_vectors() -> list[dict]:
    vectors: list[dict] = []
    add = vectors.append

    ed = _ed25519(ED25519_SEED)
    ed_other = _ed25519(ED25519_OTHER_SEED)
    ed_pem = _pem_pub(ed)
    ed_other_pem = _pem_pub(ed_other)
    ed_b64_pem = base64.b64encode(ed_pem.encode()).decode("ascii")

    msg = '{"canonical":true}'
    msg_bytes = msg.encode("utf-8")
    ed_sig = ed.sign(msg_bytes)

    # -- detached_signature: positives ------------------------------------
    add(vector(
        "detached-ed25519-base64-valid", "detached_signature",
        {"algorithm": "ed25519", "public_key_pem": ed_pem, "message": msg, "signature": _b64(ed_sig)},
        {"valid": True},
        "Positive control: canonical bytes, base64 encoding.",
    ))
    add(vector(
        "detached-ed25519-hex-valid", "detached_signature",
        {"algorithm": "ed25519", "public_key_pem": ed_pem, "message": msg, "signature": _hex(ed_sig)},
        {"valid": True},
        "Positive control: hex encoding.",
    ))
    add(vector(
        "detached-ed25519-base64-of-pem-key", "detached_signature",
        {"algorithm": "ed25519", "public_key_pem": ed_b64_pem, "message": msg, "signature": _b64(ed_sig)},
        {"valid": True},
        "Base64-of-PEM public keys are normalized by every client. The registry core stores PEM only (createTrustedPublicKey normalizes whitespace, not encoding), so the core runner applies the same documented normalization before calling its verifier — see MAPPING.md.",
    ))

    # -- detached_signature: encoding strictness --------------------------
    add(vector(
        "detached-hex-garbage-suffix", "detached_signature",
        {"algorithm": "ed25519", "public_key_pem": ed_pem, "message": msg,
         "signature": _hex(ed_sig) + "zz"},
        {"valid": False},
        "Node Buffer.from(hex) tolerates trailing garbage; bytes.fromhex rejects. Strict parsing is normative.",
    ))
    add(vector(
        "detached-hex-internal-garbage-truncation", "detached_signature",
        {"algorithm": "ed25519", "public_key_pem": ed_pem, "message": msg,
         "signature": "hex:" + ed_sig.hex()[:64] + "zz" + ed_sig.hex()[64:]},
        {"valid": False},
        "Node hex parsing silently truncates at the first invalid char; the truncated prefix must not verify.",
    ))
    add(vector(
        "detached-hex-internal-whitespace", "detached_signature",
        {"algorithm": "ed25519", "public_key_pem": ed_pem, "message": msg,
         "signature": "hex:" + ed_sig.hex()[:64] + " " + ed_sig.hex()[64:]},
        {"valid": False},
        "Python bytes.fromhex tolerates internal whitespace (Node truncates); strict parsing rejects it everywhere.",
    ))
    # A valid even-length hex signature plus one extra nibble: Node drops
    # the odd trailing nibble and recovers the full valid signature, while
    # strict parsing rejects the malformed encoding. This is the vector
    # that discriminates hex strictness for fixed-length Ed25519 signatures.
    add(vector(
        "detached-hex-trailing-nibble", "detached_signature",
        {"algorithm": "ed25519", "public_key_pem": ed_pem, "message": msg,
         "signature": "hex:" + ed_sig.hex() + "0"},
        {"valid": False},
        "Node drops the odd trailing nibble and would verify the recovered signature; strict parsing rejects the malformed encoding.",
    ))
    add(vector(
        "detached-hex-odd-length", "detached_signature",
        {"algorithm": "ed25519", "public_key_pem": ed_pem, "message": msg,
         "signature": "hex:" + ed_sig.hex()[:-1]},
        {"valid": False},
        "Odd-length hex is invalid in both parsers; must fail closed.",
    ))
    add(vector(
        "detached-base64-garbage-suffix", "detached_signature",
        {"algorithm": "ed25519", "public_key_pem": ed_pem, "message": msg,
         "signature": _b64(ed_sig) + "!!!"},
        {"valid": False},
        "Both Node and Python base64 parsers tolerate trailing garbage; strict parsing is normative.",
    ))
    add(vector(
        "detached-base64-unpadded", "detached_signature",
        {"algorithm": "ed25519", "public_key_pem": ed_pem, "message": msg,
         "signature": "base64:" + base64.b64encode(ed_sig).decode("ascii").rstrip("=")},
        {"valid": False},
        "Node tolerates missing padding, Python rejects it. Canonical base64 must be padded.",
    ))
    add(vector(
        "detached-no-prefix", "detached_signature",
        {"algorithm": "ed25519", "public_key_pem": ed_pem, "message": msg,
         "signature": base64.b64encode(ed_sig).decode("ascii")},
        {"valid": False},
        "Encoding prefix is mandatory.",
    ))
    add(vector(
        "detached-unknown-prefix", "detached_signature",
        {"algorithm": "ed25519", "public_key_pem": ed_pem, "message": msg,
         "signature": "url:" + base64.b64encode(ed_sig).decode("ascii")},
        {"valid": False},
    ))

    # -- detached_signature: crypto / binding negatives --------------------
    add(vector(
        "detached-tampered-message", "detached_signature",
        {"algorithm": "ed25519", "public_key_pem": ed_pem, "message": '{"canonical":false}',
         "signature": _b64(ed_sig)},
        {"valid": False},
    ))
    add(vector(
        "detached-wrong-key", "detached_signature",
        {"algorithm": "ed25519", "public_key_pem": ed_other_pem, "message": msg,
         "signature": _b64(ed_sig)},
        {"valid": False},
    ))
    add(vector(
        "detached-unknown-algorithm", "detached_signature",
        {"algorithm": "ed25519-ph", "public_key_pem": ed_pem, "message": msg, "signature": _b64(ed_sig)},
        {"valid": False},
        "Algorithm allowlist: unknown labels fail closed.",
    ))
    add(vector(
        "detached-unparseable-key", "detached_signature",
        {"algorithm": "ed25519", "public_key_pem": "not a pem", "message": msg, "signature": _b64(ed_sig)},
        {"valid": False},
    ))

    # Key-type / algorithm binding: Node crypto.verify accepts an Ed448 key
    # under the ed25519 label and a P-384 key under ecdsa-p256-sha256. The
    # Python SDK binds key type to the label. Strict binding is normative.
    ed448_seed = bytes(range(57))
    from cryptography.hazmat.primitives.asymmetric import ed448
    ed448_key = ed448.Ed448PrivateKey.from_private_bytes(ed448_seed)
    ed448_sig = ed448_key.sign(msg_bytes)
    add(vector(
        "detached-ed448-key-under-ed25519-label", "detached_signature",
        {"algorithm": "ed25519", "public_key_pem": _pem_pub(ed448_key), "message": msg,
         "signature": _b64(ed448_sig)},
        {"valid": False},
        "Ed448 key + Ed448 signature presented under the ed25519 label: Node accepts, Python rejects. Key type must bind to the algorithm label.",
    ))
    add(vector(
        "detached-ed448-valid", "detached_signature",
        {"algorithm": "ed448", "public_key_pem": _pem_pub(ed448_key), "message": msg,
         "signature": _b64(ed448_sig)},
        {"valid": True},
        "Positive control for the ed448 label.",
    ))

    p384_key = ec.derive_private_key(
        int.from_bytes(bytes(range(1, 49)), "big"), ec.SECP384R1()
    )
    p384_sig = p384_key.sign(msg_bytes, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    add(vector(
        "detached-p384-key-under-p256-label", "detached_signature",
        {"algorithm": "ecdsa-p256-sha256", "public_key_pem": _pem_pub(p384_key), "message": msg,
         "signature": _b64(p384_sig)},
        {"valid": False},
        "P-384 key under ecdsa-p256-sha256: Node accepts, Python rejects. Curve must bind to the algorithm label.",
    ))

    p256_key = ec.derive_private_key(
        int.from_bytes(bytes(range(1, 33)), "big"), ec.SECP256R1()
    )
    p256_sig_256 = p256_key.sign(msg_bytes, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    add(vector(
        "detached-ecdsa-p256-sha256-valid", "detached_signature",
        {"algorithm": "ecdsa-p256-sha256", "public_key_pem": _pem_pub(p256_key), "message": msg,
         "signature": _b64(p256_sig_256)},
        {"valid": True},
    ))
    add(vector(
        "detached-ecdsa-sha256-alias-valid", "detached_signature",
        {"algorithm": "ecdsa-sha256", "public_key_pem": _pem_pub(p256_key), "message": msg,
         "signature": _b64(p256_sig_256)},
        {"valid": True},
        "ecdsa-sha256 is an accepted alias of ecdsa-p256-sha256.",
    ))
    p384_sig_384 = p384_key.sign(msg_bytes, ec.ECDSA(hashes.SHA384(), deterministic_signing=True))
    add(vector(
        "detached-ecdsa-p384-sha384-valid", "detached_signature",
        {"algorithm": "ecdsa-p384-sha384", "public_key_pem": _pem_pub(p384_key), "message": msg,
         "signature": _b64(p384_sig_384)},
        {"valid": True},
    ))

    # Fixed RSA test key (FIXED_RSA_KEY_PEM below): cryptography cannot
    # derive RSA keys deterministically, so the PEM is a committed constant.
    rsa_key = serialization.load_pem_private_key(FIXED_RSA_KEY_PEM.encode(), password=None)
    rsa_sig = rsa_key.sign(msg_bytes, padding.PKCS1v15(), hashes.SHA256())
    add(vector(
        "detached-rsa-sha256-valid", "detached_signature",
        {"algorithm": "rsa-sha256", "public_key_pem": _pem_pub(rsa_key), "message": msg,
         "signature": _b64(rsa_sig)},
        {"valid": True},
    ))
    # PSS signatures carry a random salt, so this negative is built from a
    # committed constant signature (generated once over the same message
    # with the fixed RSA key) to keep regeneration byte-stable.
    add(vector(
        "detached-rsa-pss-under-pkcs1-label", "detached_signature",
        {"algorithm": "rsa-sha256", "public_key_pem": _pem_pub(rsa_key), "message": msg,
         "signature": FIXED_RSA_PSS_SIGNATURE},
        {"valid": False},
        "rsa-sha256 means PKCS#1 v1.5; a PSS signature must not verify under it.",
    ))
    add(vector(
        "detached-ed25519-sig-under-rsa-label", "detached_signature",
        {"algorithm": "rsa-sha256", "public_key_pem": ed_pem, "message": msg,
         "signature": _b64(ed_sig)},
        {"valid": False},
        "Ed25519 key under rsa-sha256: key type binding fails closed.",
    ))

    # -- detached_signature: ML-DSA-65 (FIPS 204, PQC) ----------------------
    # Key material: seed-derived public keys + committed signature constants
    # (ML-DSA signing is hedged/randomized; see the constants block below).
    mldsa_sig_msg = base64.b64decode(MLDSA65_SIG_MSG_B64)
    add(vector(
        "detached-mldsa65-base64-valid", "detached_signature",
        {"algorithm": "ml-dsa-65", "public_key_pem": MLDSA65_PUB_PEM, "message": msg,
         "signature": "base64:" + MLDSA65_SIG_MSG_B64},
        {"valid": True},
        "Positive control: ML-DSA-65 over canonical bytes, base64 encoding. No pre-hash (pure ML-DSA, empty context).",
    ))
    add(vector(
        "detached-mldsa65-hex-valid", "detached_signature",
        {"algorithm": "ml-dsa-65", "public_key_pem": MLDSA65_PUB_PEM, "message": msg,
         "signature": _hex(mldsa_sig_msg)},
        {"valid": True},
    ))
    add(vector(
        "detached-mldsa65-base64-of-pem-key", "detached_signature",
        {"algorithm": "ml-dsa-65",
         "public_key_pem": base64.b64encode(MLDSA65_PUB_PEM.encode()).decode(),
         "message": msg, "signature": "base64:" + MLDSA65_SIG_MSG_B64},
        {"valid": True},
        "Base64-of-PEM normalization applies to ML-DSA keys identically.",
    ))
    add(vector(
        "detached-mldsa65-tampered-message", "detached_signature",
        {"algorithm": "ml-dsa-65", "public_key_pem": MLDSA65_PUB_PEM,
         "message": '{"canonical":false}', "signature": "base64:" + MLDSA65_SIG_MSG_B64},
        {"valid": False},
    ))
    add(vector(
        "detached-mldsa65-wrong-key", "detached_signature",
        {"algorithm": "ml-dsa-65", "public_key_pem": MLDSA65_PUB2_PEM, "message": msg,
         "signature": "base64:" + MLDSA65_SIG_MSG_B64},
        {"valid": False},
    ))
    add(vector(
        "detached-mldsa65-hex-garbage-suffix", "detached_signature",
        {"algorithm": "ml-dsa-65", "public_key_pem": MLDSA65_PUB_PEM, "message": msg,
         "signature": _hex(mldsa_sig_msg) + "zz"},
        {"valid": False},
        "Encoding strictness applies to ML-DSA signatures identically.",
    ))
    # The 3309-byte ML-DSA-65 signature base64-encodes to a multiple of 4
    # with no padding, so an "unpadded" variant is identical to the valid
    # one — the classical unpadded vector already discriminates that check.
    # Garbage-suffix leniency applies to ML-DSA base64 identically:
    add(vector(
        "detached-mldsa65-base64-garbage-suffix", "detached_signature",
        {"algorithm": "ml-dsa-65", "public_key_pem": MLDSA65_PUB_PEM, "message": msg,
         "signature": "base64:" + MLDSA65_SIG_MSG_B64 + "!!!"},
        {"valid": False},
    ))
    # Key/algorithm binding across the classical/PQC boundary. Node's
    # crypto.verify(null, ...) accepts an ML-DSA key under the ed25519 label
    # (both are 'no pre-hash' EdDSA-style calls); strict binding rejects it.
    add(vector(
        "detached-mldsa65-key-under-ed25519-label", "detached_signature",
        {"algorithm": "ed25519", "public_key_pem": MLDSA65_PUB_PEM, "message": msg,
         "signature": "base64:" + MLDSA65_SIG_MSG_B64},
        {"valid": False},
        "ML-DSA-65 key under the ed25519 label: Node accepts (null-digest verify), strict binding rejects. Key type must bind to the algorithm label across the classical/PQC boundary.",
    ))
    add(vector(
        "detached-ed25519-key-under-mldsa65-label", "detached_signature",
        {"algorithm": "ml-dsa-65", "public_key_pem": ed_pem, "message": msg,
         "signature": _b64(ed_sig)},
        {"valid": False},
        "Ed25519 key under the ml-dsa-65 label fails closed.",
    ))
    add(vector(
        "detached-mldsa44-label-not-implemented", "detached_signature",
        {"algorithm": "ml-dsa-44", "public_key_pem": MLDSA65_PUB_PEM, "message": msg,
         "signature": "base64:" + MLDSA65_SIG_MSG_B64},
        {"valid": False},
        "Only ml-dsa-65 is implemented; sibling ML-DSA parameter sets fail closed until explicitly added (algorithm allowlist).",
    ))

    # -- envelope ----------------------------------------------------------
    canonical = '{"a":1}'
    digest = _sha256(canonical)
    env_sig = ed.sign(canonical.encode("utf-8"))

    def envelope(sigs: list[dict], canonical_json: str = canonical,
                 declared_digest: str | None = None, rdf_digest: str | None = None) -> dict:
        env: dict = {
            "canonical_json": canonical_json,
            "canonical_json_sha256": declared_digest if declared_digest is not None else _sha256(canonical_json),
            "detached_signatures": sigs,
        }
        if rdf_digest is not None:
            env["canonical_rdf_sha256"] = rdf_digest
        return env

    def sig_entry(**overrides) -> dict:
        base = {
            "key_ref": "demo://keys/ed25519",
            "algorithm": "ed25519",
            "envelope_sha256": digest,
            "signature": _b64(env_sig),
        }
        base.update(overrides)
        return base

    add(vector(
        "envelope-valid", "envelope",
        {"envelope": envelope([sig_entry()]), "trusted_keys": {"demo://keys/ed25519": ed_pem}},
        {"canonical_json_sha256_matches": True, "all_signatures_valid": True,
         "signatures": [{"digest_matches": True, "signature_valid": True}]},
    ))
    add(vector(
        "envelope-tampered-canonical-json", "envelope",
        {"envelope": envelope([sig_entry()], canonical_json='{"a":2}', declared_digest=digest),
         "trusted_keys": {"demo://keys/ed25519": ed_pem}},
        {"canonical_json_sha256_matches": False, "all_signatures_valid": False,
         "signatures": [{"digest_matches": True, "signature_valid": False}]},
        "Declared digests still agree with each other; the recompute mismatch surfaces on the envelope digest and the crypto fails over the served bytes.",
    ))
    add(vector(
        "envelope-unresolvable-key", "envelope",
        {"envelope": envelope([sig_entry()]), "trusted_keys": {}},
        {"canonical_json_sha256_matches": True, "all_signatures_valid": False,
         "signatures": [{"digest_matches": True, "signature_valid": False}]},
    ))
    add(vector(
        "envelope-wrong-envelope-digest", "envelope",
        {"envelope": envelope([sig_entry(envelope_sha256=_sha256("other"))]),
         "trusted_keys": {"demo://keys/ed25519": ed_pem}},
        {"canonical_json_sha256_matches": True, "all_signatures_valid": False,
         "signatures": [{"digest_matches": False, "signature_valid": False}]},
        "Signature binds a different digest than the envelope declares: digest gate fails before crypto.",
    ))
    add(vector(
        "envelope-unsigned-vacuous", "envelope",
        {"envelope": envelope([]), "trusted_keys": {"demo://keys/ed25519": ed_pem}},
        {"canonical_json_sha256_matches": True, "all_signatures_valid": True, "signatures": []},
        "DOCUMENTED SEMANTICS: all([]) is vacuously true. Consumers must check signature count separately; the corpus freezes this so no implementation silently changes it.",
    ))
    add(vector(
        "envelope-hex-garbage-suffix", "envelope",
        {"envelope": envelope([sig_entry(signature=_hex(env_sig) + "zz")]),
         "trusted_keys": {"demo://keys/ed25519": ed_pem}},
        {"canonical_json_sha256_matches": True, "all_signatures_valid": False,
         "signatures": [{"digest_matches": True, "signature_valid": False}]},
        "Encoding strictness must hold through the envelope surface too.",
    ))
    add(vector(
        "envelope-mixed-valid-and-invalid", "envelope",
        {"envelope": envelope([sig_entry(), sig_entry(key_ref="demo://keys/other", signature=_b64(ed_other.sign(canonical.encode())))]),
         "trusted_keys": {"demo://keys/ed25519": ed_pem, "demo://keys/other": ed_pem}},
        {"canonical_json_sha256_matches": True, "all_signatures_valid": False,
         "signatures": [{"digest_matches": True, "signature_valid": True},
                        {"digest_matches": True, "signature_valid": False}]},
        "One valid + one invalid signature: all_signatures_valid must be false (no any-instead-of-every bug).",
    ))

    rdf_bytes = b"<urn:s> <urn:p> <urn:o> .\n"
    rdf_digest = _sha256(rdf_bytes)
    rdf_sig = ed.sign(rdf_bytes)
    rdf_envelope = {
        "canonical_json": canonical,
        "canonical_json_sha256": digest,
        "canonical_rdf_sha256": rdf_digest,
        "detached_signatures": [{
            "key_ref": "demo://keys/ed25519",
            "algorithm": "ed25519",
            "signed_payload": "canonical_rdf",
            "envelope_sha256": rdf_digest,
            "signature": _b64(rdf_sig),
        }],
    }
    add(vector(
        "envelope-rdf-with-bytes-valid", "envelope",
        {"envelope": rdf_envelope, "trusted_keys": {"demo://keys/ed25519": ed_pem},
         "canonical_rdf_bytes_hex": rdf_bytes.hex()},
        {"canonical_json_sha256_matches": True, "canonical_rdf_sha256_matches": True,
         "all_signatures_valid": True,
         "signatures": [{"digest_matches": True, "signature_valid": True}]},
    ))
    add(vector(
        "envelope-rdf-without-bytes", "envelope",
        {"envelope": rdf_envelope, "trusted_keys": {"demo://keys/ed25519": ed_pem}},
        {"canonical_json_sha256_matches": True, "canonical_rdf_sha256_matches": None,
         "all_signatures_valid": False,
         "signatures": [{"digest_matches": True, "signature_valid": False}]},
        "Without the N-Quads bytes the RDF digest check is None and the signature cannot be verified — never a claimed verification.",
    ))
    add(vector(
        "envelope-rdf-tampered-bytes", "envelope",
        {"envelope": rdf_envelope, "trusted_keys": {"demo://keys/ed25519": ed_pem},
         "canonical_rdf_bytes_hex": b"tampered".hex()},
        {"canonical_json_sha256_matches": True, "canonical_rdf_sha256_matches": False,
         "all_signatures_valid": False,
         "signatures": [{"digest_matches": True, "signature_valid": False}]},
    ))

    # -- envelope: ML-DSA-65 + hybrid (classical + PQC) ----------------------
    mldsa_env_sig_b64 = "base64:" + MLDSA65_SIG_CANONICAL_B64
    add(vector(
        "envelope-mldsa65-valid", "envelope",
        {"envelope": envelope([sig_entry(key_ref="demo://keys/mldsa65", algorithm="ml-dsa-65",
                                         signature=mldsa_env_sig_b64)]),
         "trusted_keys": {"demo://keys/mldsa65": MLDSA65_PUB_PEM}},
        {"canonical_json_sha256_matches": True, "all_signatures_valid": True,
         "signatures": [{"digest_matches": True, "signature_valid": True}]},
        "PQC-only envelope: a single verified ML-DSA-65 signature.",
    ))
    add(vector(
        "envelope-hybrid-classical-and-pqc", "envelope",
        {"envelope": envelope([sig_entry(),
                               sig_entry(key_ref="demo://keys/mldsa65", algorithm="ml-dsa-65",
                                         signature=mldsa_env_sig_b64)]),
         "trusted_keys": {"demo://keys/ed25519": ed_pem, "demo://keys/mldsa65": MLDSA65_PUB_PEM}},
        {"canonical_json_sha256_matches": True, "all_signatures_valid": True,
         "signatures": [{"digest_matches": True, "signature_valid": True},
                        {"digest_matches": True, "signature_valid": True}]},
        "Hybrid as a policy choice, not a wire format: two independent detached signatures (Ed25519 + ML-DSA-65) over the same canonical bytes.",
    ))
    add(vector(
        "envelope-hybrid-pqc-component-invalid", "envelope",
        {"envelope": envelope([sig_entry(),
                               sig_entry(key_ref="demo://keys/mldsa65", algorithm="ml-dsa-65",
                                         signature=mldsa_env_sig_b64)]),
         "trusted_keys": {"demo://keys/ed25519": ed_pem, "demo://keys/mldsa65": MLDSA65_PUB2_PEM}},
        {"canonical_json_sha256_matches": True, "all_signatures_valid": False,
         "signatures": [{"digest_matches": True, "signature_valid": True},
                        {"digest_matches": True, "signature_valid": False}]},
        "Hybrid with a wrong PQC key: the classical component still verifies, but all_signatures_valid is false — a PQC failure is never masked by a classical success.",
    ))

    # -- inclusion_proof ----------------------------------------------------
    def leaf_hash(payload: bytes) -> bytes:
        return hashlib.sha256(b"\x00" + payload).digest()

    def node_hash(left: bytes, right: bytes) -> bytes:
        return hashlib.sha256(b"\x01" + left + right).digest()

    leaves = [leaf_hash(f"leaf-{i}".encode()) for i in range(3)]
    root3 = node_hash(node_hash(leaves[0], leaves[1]), leaves[2])

    def proof_input(leaf: bytes, index: int, size: int, hashes_: list[bytes], root: bytes) -> dict:
        return {
            "leaf_hash_hex": leaf.hex(), "leaf_index": index, "tree_size": size,
            "proof_hashes_hex": [h.hex() for h in hashes_], "root_hash_hex": root.hex(),
        }

    add(vector(
        "inclusion-3leaf-inner-valid", "inclusion_proof",
        proof_input(leaves[1], 1, 3, [leaves[0], leaves[2]], root3),
        {"valid": True},
        "Leaf 1 of a 3-leaf tree: proof is [leaf-0, leaf-2] (inner sibling path).",
    ))
    add(vector(
        "inclusion-3leaf-border-valid", "inclusion_proof",
        proof_input(leaves[2], 2, 3, [node_hash(leaves[0], leaves[1])], root3),
        {"valid": True},
        "Leaf 2 is the odd right leaf: proof is the left subtree root (border path).",
    ))
    add(vector(
        "inclusion-swapped-proof-order", "inclusion_proof",
        proof_input(leaves[1], 1, 3, [leaves[2], leaves[0]], root3),
        {"valid": False},
    ))
    add(vector(
        "inclusion-tampered-proof-node", "inclusion_proof",
        proof_input(leaves[1], 1, 3, [hashlib.sha256(b"not a tree node").digest(), leaves[2]], root3),
        {"valid": False},
    ))
    add(vector(
        "inclusion-wrong-root", "inclusion_proof",
        proof_input(leaves[1], 1, 3, [leaves[0], leaves[2]], hashlib.sha256(b"other tree").digest()),
        {"valid": False},
    ))
    # Bounds negatives use root == leaf hash with an empty proof: without
    # the index/size bounds check the fold would trivially "verify", so
    # these vectors discriminate the bounds check itself (the mutation
    # harness proves it). Wrong-root rejection is covered separately.
    add(vector(
        "inclusion-index-out-of-range", "inclusion_proof",
        proof_input(leaves[0], 3, 3, [], leaves[0]),
        {"valid": False},
        "Index == tree_size: only the bounds check rejects this (the fold would land on the root).",
    ))
    add(vector(
        "inclusion-negative-index", "inclusion_proof",
        proof_input(leaves[0], -1, 3, [], leaves[0]),
        {"valid": False},
    ))
    add(vector(
        "inclusion-zero-tree-size", "inclusion_proof",
        proof_input(leaves[0], 0, 0, [], leaves[0]),
        {"valid": False},
    ))
    add(vector(
        "inclusion-single-leaf-valid", "inclusion_proof",
        proof_input(leaves[0], 0, 1, [], leaves[0]),
        {"valid": True},
        "A 1-leaf tree's root IS the leaf hash; empty proof.",
    ))
    add(vector(
        "inclusion-single-leaf-wrong-root", "inclusion_proof",
        proof_input(leaves[0], 0, 1, [], root3),
        {"valid": False},
    ))
    # 4-leaf tree, leaf 2: exercises both inner and border chaining.
    leaves4 = [leaf_hash(f"leaf-{i}".encode()) for i in range(4)]
    root4 = node_hash(node_hash(leaves4[0], leaves4[1]), node_hash(leaves4[2], leaves4[3]))
    add(vector(
        "inclusion-4leaf-inner-and-border-valid", "inclusion_proof",
        proof_input(leaves4[2], 2, 4, [leaves4[3], node_hash(leaves4[0], leaves4[1])], root4),
        {"valid": True},
    ))
    add(vector(
        "inclusion-truncated-proof", "inclusion_proof",
        proof_input(leaves[1], 1, 3, [leaves[0]], root3),
        {"valid": False},
        "Missing sibling: the fold must not accidentally land on the root.",
    ))
    add(vector(
        "inclusion-extended-proof", "inclusion_proof",
        proof_input(leaves[1], 1, 3, [leaves[0], leaves[2], leaves[0]], root3),
        {"valid": False},
        "Extra sibling: the fold must not accidentally land on the root.",
    ))

    # -- provenance_signature -----------------------------------------------
    export_bytes = b"<urn:a> <urn:b> <urn:c> .\n"
    export_digest = _sha256(export_bytes)
    prov_sig = ed.sign(export_bytes)

    def prov_input(sig_overrides: dict | None = None, current: str | None = None,
                   rdf_hex: str | None = None, keys: dict | None = None) -> dict:
        sig = {
            "key_ref": "demo://keys/provenance",
            "algorithm": "ed25519",
            "provenance_sha256": export_digest,
            "signature": _b64(prov_sig),
        }
        if sig_overrides:
            sig.update(sig_overrides)
        inp: dict = {
            "canonical_rdf_bytes_hex": rdf_hex if rdf_hex is not None else export_bytes.hex(),
            "signature": sig,
            "trusted_keys": keys if keys is not None else {"demo://keys/provenance": ed_pem},
        }
        if current is not None:
            inp["current_provenance_sha256"] = current
        return inp

    add(vector(
        "provenance-valid", "provenance_signature",
        prov_input(current=export_digest),
        {"digest_matches": True, "signature_valid": True, "verdict": "valid"},
    ))
    add(vector(
        "provenance-stale-grown-trail", "provenance_signature",
        prov_input(current=_sha256(export_bytes + b"<urn:d> <urn:e> <urn:f> .\n")),
        {"digest_matches": True, "signature_valid": True, "verdict": "stale"},
        "Cryptographically valid but the export grew since signing: stale, never invalid.",
    ))
    add(vector(
        "provenance-tampered-bytes", "provenance_signature",
        prov_input(rdf_hex=(export_bytes + b"#tampered").hex()),
        {"digest_matches": False, "signature_valid": False, "verdict": "invalid"},
    ))
    add(vector(
        "provenance-unresolvable-key", "provenance_signature",
        prov_input(keys={}),
        {"digest_matches": True, "signature_valid": False, "verdict": "invalid"},
    ))
    add(vector(
        "provenance-no-current-digest", "provenance_signature",
        prov_input(),
        {"digest_matches": True, "signature_valid": True, "verdict": "valid"},
        "Without a current export digest, freshness cannot be assessed: valid (documented semantics).",
    ))
    add(vector(
        "provenance-hex-garbage-suffix", "provenance_signature",
        prov_input(sig_overrides={"signature": _hex(prov_sig) + "zz"}),
        {"digest_matches": True, "signature_valid": False, "verdict": "invalid"},
        "Encoding strictness must hold through the provenance surface too.",
    ))

    # -- provenance_signature: ML-DSA-65 -------------------------------------
    add(vector(
        "provenance-mldsa65-valid", "provenance_signature",
        prov_input(sig_overrides={"algorithm": "ml-dsa-65",
                                  "signature": "base64:" + MLDSA65_SIG_EXPORT_B64},
                   current=export_digest,
                   keys={"demo://keys/provenance": MLDSA65_PUB_PEM}),
        {"digest_matches": True, "signature_valid": True, "verdict": "valid"},
        "PQC provenance signature over the canonical N-Quads export.",
    ))
    add(vector(
        "provenance-mldsa65-stale", "provenance_signature",
        prov_input(sig_overrides={"algorithm": "ml-dsa-65",
                                  "signature": "base64:" + MLDSA65_SIG_EXPORT_B64},
                   current=_sha256(export_bytes + b"<urn:d> <urn:e> <urn:f> .\n"),
                   keys={"demo://keys/provenance": MLDSA65_PUB_PEM}),
        {"digest_matches": True, "signature_valid": True, "verdict": "stale"},
        "Freshness classification is algorithm-independent.",
    ))
    add(vector(
        "provenance-mldsa65-wrong-key", "provenance_signature",
        prov_input(sig_overrides={"algorithm": "ml-dsa-65",
                                  "signature": "base64:" + MLDSA65_SIG_EXPORT_B64},
                   keys={"demo://keys/provenance": MLDSA65_PUB2_PEM}),
        {"digest_matches": True, "signature_valid": False, "verdict": "invalid"},
    ))

    return vectors


# Committed PSS signature over '{"canonical":true}' with FIXED_RSA_KEY_PEM
# (PSS salts are random; the constant keeps regeneration byte-stable).
FIXED_RSA_PSS_SIGNATURE = (
    "base64:oxw+Jh6CVWC3bKrXz04LcHS5zIb3RZ9j24lZlTNFa8MXoYBmTaD1lakh+rxqeK+78"
    "29vi35wB/UyEHXad77YSzOy/MbQkiAHfOz+OqzA5l8OM+e6G+2ZeKcbVAs0rbK5QC3f8I4f"
    "yzKwph9EgoanzvLxl5Wg/kd9QGkXYUMc+VuiZxShkU+/X/oWyngivkapcisXLsVSSVgue4p"
    "yM5J3Nnc16n8D110oHjV/cxD8dwvDpkUvjFjic/TzYOYUFJOjmfoARiJpt0KL5OgTQTrwFs"
    "1WdgFqMYw2kMb3kjE2e0bmF/1QL4Y+KRoAXUtIjXniwbHfNSmEQWQGXGGO0QYWUA=="
)


# ---------------------------------------------------------------------------
# ML-DSA-65 (FIPS 204) test material. The public keys are derived from fixed
# 32-byte seeds (mldsa.MLDSA65PrivateKey.from_seed_bytes); ML-DSA signing is
# hedged/randomized in both runtimes, so the signatures below are committed
# constants generated once with the seed-derived key (the RSA-PSS pattern).
# Cross-runtime interop is fixture-verified: Node (OpenSSL >= 3.5) verifies
# these Python-produced signatures over identical bytes. TEST-ONLY material.
# ---------------------------------------------------------------------------

MLDSA65_PUB_PEM = """\
-----BEGIN PUBLIC KEY-----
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
HgLy6ERP
-----END PUBLIC KEY-----
"""

MLDSA65_PUB2_PEM = """\
-----BEGIN PUBLIC KEY-----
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
I2Lhqw8b
-----END PUBLIC KEY-----
"""

MLDSA65_SIG_MSG_B64 = (
    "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"
    "HCIq"
)

MLDSA65_SIG_CANONICAL_B64 = (
    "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"
    "Fx8j"
)

MLDSA65_SIG_EXPORT_B64 = (
    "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"
    "Fxsf"
)

# Fixed RSA-2048 test key (generated once; test-only, never used by a service).
FIXED_RSA_KEY_PEM = """
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDi50ROAU48UADM
RPNfGCBTJsthpTSeD+BUT9WpCn851J2B0hftUucsWRdYlcrmVjZPdyZ4Oq+mPcfw
TuSm3oYVK/rW2EfOpFZ+0sgWmHLNo0s0dTyRvSk1gz8CItzvAvaCArNIhgnGytmW
kX0lcSb/D/m8xkMN2iCBaeyKyarThfUe+qdNiIljgBcw8g8CJHpB1x8FSWBB+Tx8
+qiyCx4sTn0Vx70VfB3coHEShCro7/XWeUo9oWHxhD1ZkigLiJUCyYqjO1VQAE9+
roU1adGRhVrnDmX1WrtKUCV4gLFNJlmG6v1h4/Xy069FwIemo43O0Rw/xqHEgc/T
DxsKWQnXAgMBAAECggEASof6qMDHCQqiaHaRln/fRlDs52MTuIOwhSFAJml7Ruyu
3BC9qUfdBXUyNPfnEOfqqQmTSlTEk4+hmC7h7moTkurCV0XtuFPE0Z28+acTtrZX
oqCLx7dhzOESlkoLVjsb67KlX0If/ftto4agm+biD1AZEUfyiJ9IpBm+CAycHyQ3
7qqXxetQWD44VoMcy8RwI0Mr8v13oOIsABQuZFKuYt3bwbufEwQX+2ABZUfGFZPg
vQXQvpwHSTOGpmrwCgZ+N5oh2/IqRZtof12stlb/hL0SJgB3BOxD9kQ1rWhWGK29
0HvrI5FfPVIqqybENLe12uWiHPxc8dQa+ql/3bfl+QKBgQD3nf7UKmz9+suvPVSY
VnBSeLqgnryujxxv1tfOPGARikt5/AfSaBjZ+3JAbWLny2MPhcN9tsWTNbUncw+E
4APDmwP038Jax/5uRoiEK4b9iIIXVyK2lse5+ITZ1E46iXYexFa6569wRPupgQXW
dDLr5W0IiyFNcrbqgvAsUss2GwKBgQDqlcC6XCQLUziRO2n0mNQKAvBJ3A/SAVQd
GHzk8ULj8ZQZeXDA8McoiMNj6412qcsvud1qAhAZHZl0Rr7ghX/kTPmSUF6EKRzW
eLtqLQ3kGr+otAF1iKgjgLfUMLyz8uPMqS5QTVGKgsoxNNGIVIkTYNpCjY0O/JLW
xZKlzebm9QKBgBZk1JINkDPcBaXAjzEDyD69KmuyT3AeAz1eGcBOF4YekrrifzaZ
MX4tTmTjP6mk7D2QJGDvMakhl1ONBV9H/y8mitIPln0tTyZb/KavZRLy0IkZ2UrY
EhIQlrs4hyamHeekbA+VOnmV04i94XBGrABHjHfUVVuyvzYwR1ZK2pP3AoGBAJmX
346lkbwQizMcMa3C+uJrNiVF/t3DnO1IAU5tYRyaKhvb1aWegOfbVANyUTdmyPDA
w2YLX7ryFG17fLLI9gnnFGlmUdw6hvUuK5fDVBsMIH03DtWD2oMUXkiCeKth1yFD
jF1ron4MUJKTQLYAk5eqjH2S7M7pNMOGrRP+kraZAoGAW7y4LZRw0zYHjvJlauho
24EcTXeaitPgS5TEC0OZObVcvMWQ/vF1+rGr36I+XdFIKmRiWXIRht+CPaZKSrPf
3PxbGt8fALgbIdq6QhftyjGhFls3v21rmhjrCdCTz8wq2XX8wAMOwuNFuiFJ6Wsz
L7npmfzFCRPFs6B1E6RBrXM=
-----END PRIVATE KEY-----
"""


def main() -> None:
    vectors = build_vectors()
    corpus = {
        "$comment": (
            "Signet verification conformance corpus. Generated by gen_vectors.py; "
            "do not hand-edit (runner tests recompute every vector id from its input). "
            "Every implementation (registry core, TS SDK, operator CLI, Python SDK) "
            "must produce the `expected` verdict for every vector."
        ),
        "version": 1,
        "vectors": vectors,
    }
    OUT.write_text(json.dumps(corpus, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    kinds: dict[str, int] = {}
    for v in vectors:
        kinds[v["kind"]] = kinds.get(v["kind"], 0) + 1
    print(f"wrote {OUT} ({len(vectors)} vectors: {kinds})")


if __name__ == "__main__":
    sys.exit(main())