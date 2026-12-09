"""Conformance runner: the Python SDK must produce the corpus verdicts.

The corpus (security/verification-vectors/vectors.json) is shared with the
registry core, the TypeScript SDK, and the operator CLI. If one client
accepts what another rejects, one of the CI jobs fails.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from signet_registry import (
    verify_detached_signature,
    verify_envelope_signatures,
    verify_provenance_signature,
    verify_rfc6962_inclusion_proof,
)

CORPUS_PATH = (
    Path(__file__).resolve().parents[3]
    / "security"
    / "verification-vectors"
    / "vectors.json"
)
CORPUS = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
VECTORS = CORPUS["vectors"]


def _jcs(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _vector_id(vector: dict) -> str:
    payload = {"name": vector["name"], "kind": vector["kind"], "input": vector["input"]}
    return hashlib.sha256(_jcs(payload).encode("utf-8")).hexdigest()[:16]


def test_corpus_ids_match_inputs():
    for vector in VECTORS:
        assert _vector_id(vector) == vector["id"], vector["name"]


def _run(vector: dict) -> dict:
    kind = vector["kind"]
    inp = vector["input"]
    if kind == "detached_signature":
        return {
            "valid": verify_detached_signature(
                algorithm=inp["algorithm"],
                public_key_pem=inp["public_key_pem"],
                message=inp["message"],
                signature=inp["signature"],
            )
        }
    if kind == "envelope":
        keys = inp.get("trusted_keys") or {}
        rdf_hex = inp.get("canonical_rdf_bytes_hex")
        result = verify_envelope_signatures(
            envelope=inp["envelope"],
            resolve_public_key=lambda ref: keys.get(ref),
            canonical_rdf_bytes=bytes.fromhex(rdf_hex) if rdf_hex is not None else None,
        )
        observed = {
            "canonical_json_sha256_matches": result.canonical_json_sha256_matches,
            "all_signatures_valid": result.all_signatures_valid,
            "signatures": [
                {"digest_matches": s.digest_matches, "signature_valid": s.signature_valid}
                for s in result.signatures
            ],
        }
        if "canonical_rdf_sha256_matches" in vector["expected"]:
            observed["canonical_rdf_sha256_matches"] = result.canonical_rdf_sha256_matches
        return observed
    if kind == "inclusion_proof":
        return {
            "valid": verify_rfc6962_inclusion_proof(
                leaf_hash=bytes.fromhex(inp["leaf_hash_hex"]),
                leaf_index=inp["leaf_index"],
                tree_size=inp["tree_size"],
                proof_hashes=[bytes.fromhex(h) for h in inp["proof_hashes_hex"]],
                root_hash=bytes.fromhex(inp["root_hash_hex"]),
            )
        }
    if kind == "provenance_signature":
        keys = inp.get("trusted_keys") or {}
        result = verify_provenance_signature(
            canonical_rdf_bytes=bytes.fromhex(inp["canonical_rdf_bytes_hex"]),
            signature=inp["signature"],
            resolve_public_key=lambda ref: keys.get(ref),
            current_provenance_sha256=inp.get("current_provenance_sha256"),
        )
        return {
            "digest_matches": result.digest_matches,
            "signature_valid": result.signature_valid,
            "verdict": result.verdict,
        }
    raise ValueError(f"unknown vector kind: {kind}")


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_vector(vector: dict):
    observed = _run(vector)
    assert observed == vector["expected"], vector.get("notes", vector["name"])