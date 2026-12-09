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