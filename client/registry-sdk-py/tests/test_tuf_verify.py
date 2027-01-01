from __future__ import annotations

import contextlib
import hashlib
import json
from pathlib import Path
import socket
import threading
import time
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Iterator

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, mldsa, padding, rsa

import signet_registry.tuf_verify as tuf_verify_module
from signet_registry import (
    TufClientState,
    TufClientStateEntry,
    TufClientRefreshResult,
    TufClientUpdateResult,
    TufClientStateError,
    TufClientStateVerification,
    TufClientStateVerificationChecks,
    TufStagedUpdateError,
    TufStagedUpdatePlan,
    TufStagedUpdatePlanTarget,
    TufStagedUpdateResult,
    TufStagedUpdateVerification,
    TufStagedUpdateVersions,
    check_tuf_staged_update,
    create_tuf_staged_update,
    parse_tuf_generation_manifest,
    verify_tuf_staged_update,
    validate_tuf_staged_update_high_water,
    TufInstallPruneError,
    TufInstallState,
    TufInstallStateError,
    TufInstallStatePruneResult,
    TufInstallStateRemovedTarget,
    TufInstallStateTarget,
    TufInstallStateVerificationResult,
    TufInstalledTargetVerdict,
    TufMetadataSyncResult,
    TufRootUpdateResult,
    TufSyncedRootDocument,
    TufVerifiedMirrorsDocument,
    TufVerifiedRootDocument,
    TufMirrorCandidate,
    TufMirrorFetchAttempt,
    TufMirrorFetchResult,
    TufMirrorsChecks,
    TufSnapshotChecks,
    TufSnapshotVerification,
    TufSyncedMetadataDocument,
    TufTimestampChecks,
    TufTimestampVerification,
    TufVerifiedTargetEntry,
    TufVerifiedTargetResult,
    TufVerifiedTargetsResult,
    create_tuf_client_state,
    create_tuf_install_state,
    fetch_tuf_mirror_resource,
    fetch_tuf_verified_metadata,
    fetch_tuf_verified_root_update,
    fetch_tuf_verified_target,
    fetch_tuf_verified_targets,
    parse_tuf_client_state,
    parse_tuf_install_state,
    prune_tuf_install_state,
    refresh_tuf_client,
    update_tuf_client,
    select_tuf_mirror_candidates,
    serialize_tuf_client_state,
    serialize_tuf_install_state,
    verify_tuf_client_state,
    verify_tuf_install_state,
    tuf_client_state_previous_inputs,
    verify_tuf_mirrors_metadata,
    verify_tuf_root_metadata,
    verify_tuf_snapshot_metadata,
    verify_tuf_targets_metadata,
    verify_tuf_timestamp_metadata,
)
from signet_registry.tuf_verify import _canonical_json

from signet_registry import (
    fetch_tuf_mirror_resource as _raw_fetch_tuf_mirror_resource,
    fetch_tuf_verified_metadata as _raw_fetch_tuf_verified_metadata,
    fetch_tuf_verified_root_update as _raw_fetch_tuf_verified_root_update,
    fetch_tuf_verified_target as _raw_fetch_tuf_verified_target,
    fetch_tuf_verified_targets as _raw_fetch_tuf_verified_targets,
    refresh_tuf_client as _raw_refresh_tuf_client,
    update_tuf_client as _raw_update_tuf_client,
    select_tuf_mirror_candidates as _raw_select_tuf_mirror_candidates,
    verify_tuf_mirrors_metadata as _raw_verify_tuf_mirrors_metadata,
    verify_tuf_root_metadata as _raw_verify_tuf_root_metadata,
    verify_tuf_snapshot_metadata as _raw_verify_tuf_snapshot_metadata,
    verify_tuf_client_state as _raw_verify_tuf_client_state,
    verify_tuf_targets_metadata as _raw_verify_tuf_targets_metadata,
    verify_tuf_timestamp_metadata as _raw_verify_tuf_timestamp_metadata,
)


def _with_classical_opt_out(fn):
    def wrapper(*args, **kwargs):
        kwargs.setdefault("require_pqc", False)
        return fn(*args, **kwargs)

    return wrapper


fetch_tuf_mirror_resource = _with_classical_opt_out(_raw_fetch_tuf_mirror_resource)
fetch_tuf_verified_metadata = _with_classical_opt_out(_raw_fetch_tuf_verified_metadata)
fetch_tuf_verified_root_update = _with_classical_opt_out(_raw_fetch_tuf_verified_root_update)
fetch_tuf_verified_target = _with_classical_opt_out(_raw_fetch_tuf_verified_target)
fetch_tuf_verified_targets = _with_classical_opt_out(_raw_fetch_tuf_verified_targets)
refresh_tuf_client = _with_classical_opt_out(_raw_refresh_tuf_client)
update_tuf_client = _with_classical_opt_out(_raw_update_tuf_client)
select_tuf_mirror_candidates = _with_classical_opt_out(_raw_select_tuf_mirror_candidates)
verify_tuf_mirrors_metadata = _with_classical_opt_out(_raw_verify_tuf_mirrors_metadata)
verify_tuf_root_metadata = _with_classical_opt_out(_raw_verify_tuf_root_metadata)
verify_tuf_snapshot_metadata = _with_classical_opt_out(_raw_verify_tuf_snapshot_metadata)
verify_tuf_client_state = _with_classical_opt_out(_raw_verify_tuf_client_state)
verify_tuf_targets_metadata = _with_classical_opt_out(_raw_verify_tuf_targets_metadata)
verify_tuf_timestamp_metadata = _with_classical_opt_out(_raw_verify_tuf_timestamp_metadata)

REPOSITORY_ID = "signet-local-test"
ROOT_EXPIRES = "2035-01-02T03:04:05Z"
TARGETS_EXPIRES = "2035-01-01T00:00:00Z"
SNAPSHOT_EXPIRES = "2034-06-01T00:00:00Z"
TIMESTAMP_EXPIRES = "2034-01-01T00:00:00Z"
MIRRORS_EXPIRES = "2034-02-01T00:00:00Z"
ROTATED_ROOT_EXPIRES = "2036-01-02T03:04:05Z"
NOW = "2030-01-01T00:00:00Z"
SHA256_DIGEST = "ab" * 32


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(value: str | bytes) -> str:
    data = value.encode("utf-8") if isinstance(value, str) else value
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class GeneratedKey:
    key: dict[str, Any]
    private_key: Any


def generate_key(algorithm: str) -> GeneratedKey:
    if algorithm == "ed25519":
        private_key = ed25519.Ed25519PrivateKey.generate()
        public_hex = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()
        return GeneratedKey(
            key={
                "keytype": "ed25519",
                "scheme": "ed25519",
                "keyval": {"public": public_hex},
            },
            private_key=private_key,
        )
    if algorithm == "ed448":
        private_key = ed448.Ed448PrivateKey.generate()
        public_hex = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()
        return GeneratedKey(
            key={
                "keytype": "ed448",
                "scheme": "ed448",
                "keyval": {"public": public_hex},
            },
            private_key=private_key,
        )
    if algorithm in ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87"):
        classes = {
            "ml-dsa-44": mldsa.MLDSA44PrivateKey,
            "ml-dsa-65": mldsa.MLDSA65PrivateKey,
            "ml-dsa-87": mldsa.MLDSA87PrivateKey,
        }
        private_key = classes[algorithm].generate()
        public_pem = private_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("utf-8")
        return GeneratedKey(
            key={
                "keytype": algorithm,
                "scheme": algorithm,
                "keyval": {"public": public_pem},
            },
            private_key=private_key,
        )
    if algorithm == "rsa":
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_pem = private_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("utf-8")
        return GeneratedKey(
            key={
                "keytype": "rsa",
                "scheme": "rsassa-pss-sha256",
                "keyval": {"public": public_pem},
            },
            private_key=private_key,
        )
    if algorithm == "ecdsa-p384":
        private_key = ec.generate_private_key(ec.SECP384R1())
        scheme = "ecdsa-sha2-nistp384"
    else:
        private_key = ec.generate_private_key(ec.SECP256R1())
        scheme = "ecdsa-sha2-nistp256"
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")
    return GeneratedKey(
        key={
            "keytype": "ecdsa",
            "scheme": scheme,
            "keyval": {"public": public_pem},
        },
        private_key=private_key,
    )


def key_id(key: dict[str, Any]) -> str:
    return sha256_hex(canonical_json(key))


def signature_for(entry: GeneratedKey, signed: Any) -> dict[str, str]:
    data = canonical_json(signed).encode("utf-8")
    if entry.key["keytype"] in (
        "ed25519",
        "ed448",
        "ml-dsa-44",
        "ml-dsa-65",
        "ml-dsa-87",
    ):
        sig = entry.private_key.sign(data).hex()
    elif entry.key["keytype"] == "rsa":
        sig = entry.private_key.sign(
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.DIGEST_LENGTH,
            ),
            hashes.SHA256(),
        ).hex()
    else:
        hash_algorithm = (
            hashes.SHA384()
            if entry.key["scheme"] == "ecdsa-sha2-nistp384"
            else hashes.SHA256()
        )
        sig = entry.private_key.sign(data, ec.ECDSA(hash_algorithm)).hex()
    return {"keyid": key_id(entry.key), "sig": sig}


def serialize(envelope: dict[str, Any]) -> dict[str, Any]:
    text = json.dumps(envelope, indent=2)
    return {
        "envelope": envelope,
        "signed": envelope["signed"],
        "text": text,
        "document_sha256": sha256_hex(text),
    }


def make_target(repository_id: str = REPOSITORY_ID) -> dict[str, Any]:
    return {
        "length": 321,
        "hashes": {"sha256": SHA256_DIGEST},
        "custom": {
            "signet": {
                "profile": "signet-root-targets-v1",
                "repository_id": repository_id,
                "publication_urn": "urn:sg:skill-version:skill:fixture@v1",
                "entity_type": "SKILL_VERSION",
                "publication_version": 1,
                "publication_envelope_sha256": SHA256_DIGEST,
                "artifact_sha256": [SHA256_DIGEST],
            }
        },
    }


def create_root_document(
    *,
    repository_id: str = REPOSITORY_ID,
    version: int = 1,
    expires: str = ROOT_EXPIRES,
    root_keys: list[GeneratedKey],
    targets_keys: list[GeneratedKey] | None = None,
    snapshot_keys: list[GeneratedKey] | None = None,
    timestamp_keys: list[GeneratedKey] | None = None,
    mirrors_keys: list[GeneratedKey] | None = None,
    mirrors_threshold: int | None = None,
    mirrors_role_encoding: str | None = None,
    root_threshold: int | None = None,
    targets_threshold: int | None = None,
    consistent_snapshot: bool | None = None,
    signers: list[GeneratedKey] | None = None,
) -> dict[str, Any]:
    targets_keys = targets_keys if targets_keys is not None else [generate_key("ecdsa")]
    snapshot_keys = snapshot_keys or []
    timestamp_keys = timestamp_keys or []
    mirrors_keys = mirrors_keys or []
    signed = {
        "_type": "root",
        "spec_version": "1.0.37",
        **({"consistent_snapshot": consistent_snapshot} if consistent_snapshot is not None else {}),
        "version": version,
        "expires": expires,
        "keys": {
            **{key_id(entry.key): entry.key for entry in root_keys},
            **{key_id(entry.key): entry.key for entry in targets_keys},
            **{key_id(entry.key): entry.key for entry in snapshot_keys},
            **{key_id(entry.key): entry.key for entry in timestamp_keys},
            **{key_id(entry.key): entry.key for entry in mirrors_keys},
        },
        "roles": {
            "root": {
                "keyids": [key_id(entry.key) for entry in root_keys],
                "threshold": root_threshold if root_threshold is not None else 1,
            },
            "targets": {
                "keyids": [key_id(entry.key) for entry in targets_keys],
                "threshold": targets_threshold if targets_threshold is not None else 1,
            },
            **(
                {
                    "snapshot": {
                        "keyids": [key_id(entry.key) for entry in snapshot_keys],
                        "threshold": 1,
                    }
                }
                if snapshot_keys
                else {}
            ),
            **(
                {
                    "timestamp": {
                        "keyids": [key_id(entry.key) for entry in timestamp_keys],
                        "threshold": 1,
                    }
                }
                if timestamp_keys
                else {}
            ),
            **(
                {
                    "mirrors": {
                        "keyids": [key_id(entry.key) for entry in mirrors_keys],
                        "threshold": mirrors_threshold if mirrors_threshold is not None else 1,
                    }
                }
                if mirrors_keys and mirrors_role_encoding != "signet_extension"
                else {}
            ),
        },
        "signet": {
            "profile": "signet-root-targets-v1",
            "repository_id": repository_id,
            **(
                {
                    "mirrors_role": {
                        "keyids": [key_id(entry.key) for entry in mirrors_keys],
                        "threshold": mirrors_threshold if mirrors_threshold is not None else 1,
                    }
                }
                if mirrors_keys and mirrors_role_encoding == "signet_extension"
                else {}
            ),
        },
    }
    return serialize(
        {
            "signed": signed,
            "signatures": [
                signature_for(entry, signed) for entry in (signers or root_keys)
            ],
        }
    )


def create_targets_document(
    *,
    root: dict[str, Any],
    version: int = 1,
    expires: str = TARGETS_EXPIRES,
    targets_keys: list[GeneratedKey],
    targets_threshold: int | None = None,
    signers: list[GeneratedKey] | None = None,
    root_version: int | None = None,
    root_sha256: str | None = None,
    targets: dict[str, Any] | None = None,
    delegations: dict[str, Any] | None = None,
    role_name: str | None = None,
) -> dict[str, Any]:
    signed = {
        "_type": "targets",
        "spec_version": "1.0.37",
        "version": version,
        "expires": expires,
        "targets": targets
        if targets is not None
        else {"skill-publication.json": make_target()},
        **({"delegations": delegations} if delegations is not None else {}),
        "signet": {
            "profile": "signet-root-targets-v1",
            "repository_id": root["signed"]["signet"]["repository_id"],
            "root_version": root_version
            if root_version is not None
            else root["signed"]["version"],
            "root_sha256": root_sha256
            if root_sha256 is not None
            else root["document_sha256"],
            **({"role_name": role_name} if role_name is not None else {}),
        },
    }
    return serialize(
        {
            "signed": signed,
            "signatures": [
                signature_for(entry, signed)
                for entry in (signers or targets_keys)
            ],
        }
    )


def create_snapshot_document(
    *,
    root: dict[str, Any],
    targets: dict[str, Any],
    version: int = 1,
    expires: str = SNAPSHOT_EXPIRES,
    snapshot_keys: list[GeneratedKey],
    signers: list[GeneratedKey] | None = None,
    root_version: int | None = None,
    root_sha256: str | None = None,
    targets_meta: dict[str, Any] | None = None,
    delegated: dict[str, dict[str, Any]] | None = None,
    delegated_meta: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    targets_meta = targets_meta or {}
    delegated_meta = delegated_meta or {}
    meta: dict[str, Any] = {
        "targets.json": {
            "version": targets_meta.get("version", targets["signed"]["version"]),
            "length": targets_meta.get("length", len(targets["text"].encode("utf-8"))),
            "hashes": {
                "sha256": targets_meta.get("sha256", targets["document_sha256"])
            },
        }
    }
    for name, document in (delegated or {}).items():
        override = delegated_meta.get(name, {})
        meta[f"{name}.json"] = {
            "version": override.get("version", document["signed"]["version"]),
            "length": override.get("length", len(document["text"].encode("utf-8"))),
            "hashes": {
                "sha256": override.get("sha256", document["document_sha256"])
            },
        }
    signed = {
        "_type": "snapshot",
        "spec_version": "1.0.37",
        "version": version,
        "expires": expires,
        "meta": meta,
        "signet": {
            "profile": "signet-root-targets-v1",
            "repository_id": root["signed"]["signet"]["repository_id"],
            "root_version": root_version
            if root_version is not None
            else root["signed"]["version"],
            "root_sha256": root_sha256
            if root_sha256 is not None
            else root["document_sha256"],
        },
    }
    return serialize(
        {
            "signed": signed,
            "signatures": [
                signature_for(entry, signed) for entry in (signers or snapshot_keys)
            ],
        }
    )


def create_timestamp_document(
    *,
    root: dict[str, Any],
    snapshot: dict[str, Any],
    version: int = 1,
    expires: str = TIMESTAMP_EXPIRES,
    timestamp_keys: list[GeneratedKey],
    signers: list[GeneratedKey] | None = None,
    root_version: int | None = None,
    root_sha256: str | None = None,
    snapshot_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    snapshot_meta = snapshot_meta or {}
    signed = {
        "_type": "timestamp",
        "spec_version": "1.0.37",
        "version": version,
        "expires": expires,
        "meta": {
            "snapshot.json": {
                "version": snapshot_meta.get("version", snapshot["signed"]["version"]),
                "length": snapshot_meta.get("length", len(snapshot["text"].encode("utf-8"))),
                "hashes": {
                    "sha256": snapshot_meta.get("sha256", snapshot["document_sha256"])
                },
            }
        },
        "signet": {
            "profile": "signet-root-targets-v1",
            "repository_id": root["signed"]["signet"]["repository_id"],
            "root_version": root_version
            if root_version is not None
            else root["signed"]["version"],
            "root_sha256": root_sha256
            if root_sha256 is not None
            else root["document_sha256"],
        },
    }
    return serialize(
        {
            "signed": signed,
            "signatures": [
                signature_for(entry, signed) for entry in (signers or timestamp_keys)
            ],
        }
    )


def make_mirror_entry(**overrides: Any) -> dict[str, Any]:
    entry = {
        "urlbase": "https://mirror.example.test/signet",
        "metapath": "metadata/",
        "targetspath": "targets/",
        "metacontent": ["*.json"],
        "targetscontent": ["*"],
        "custom": {"region": "us-east"},
    }
    entry.update(overrides)
    return entry


def create_mirrors_document(
    *,
    root: dict[str, Any],
    mirrors_keys: list[GeneratedKey],
    version: int = 1,
    expires: str = MIRRORS_EXPIRES,
    mirrors: list[dict[str, Any]] | None = None,
    signers: list[GeneratedKey] | None = None,
    root_version: int | None = None,
    root_sha256: str | None = None,
) -> dict[str, Any]:
    signed = {
        "_type": "mirrors",
        "spec_version": "1.0.37",
        "version": version,
        "expires": expires,
        "mirrors": mirrors if mirrors is not None else [make_mirror_entry()],
        "signet": {
            "profile": "signet-root-targets-v1",
            "repository_id": root["signed"]["signet"]["repository_id"],
            "root_version": root_version
            if root_version is not None
            else root["signed"]["version"],
            "root_sha256": root_sha256
            if root_sha256 is not None
            else root["document_sha256"],
        },
    }
    return serialize(
        {
            "signed": signed,
            "signatures": [
                signature_for(entry, signed) for entry in (signers or mirrors_keys)
            ],
        }
    )


def create_repository(algorithm: str = "ed25519") -> dict[str, Any]:
    root_key = generate_key(algorithm)
    targets_key = generate_key("ecdsa" if algorithm == "ed25519" else "ed25519")
    root = create_root_document(root_keys=[root_key], targets_keys=[targets_key])
    targets = create_targets_document(root=root, targets_keys=[targets_key])
    return {
        "root_key": root_key,
        "targets_key": targets_key,
        "root": root,
        "targets": targets,
    }


def test_jcs_canonicalization_matches_js_number_and_utf16_order():
    assert _canonical_json(
        {"b": 1, "a": 1.0, "n": 1e20, "u": "\x0b\u2028/é"}
    ) == '{"a":1,"b":1,"n":100000000000000000000,"u":"\\u000b\u2028/é"}'
    assert _canonical_json({"\ue000": 1, "\U00010000": 2}) == '{"\U00010000":2,"\ue000":1}'


class TestVerifyTufRootMetadata:
    @pytest.mark.parametrize("algorithm", ["ed25519", "ecdsa", "ecdsa-p384", "ml-dsa-65"])
    def test_verifies_pinned_root_and_reports_checks(self, algorithm):
        root_key = generate_key(algorithm)
        targets_key = generate_key("ecdsa" if algorithm == "ed25519" else "ed25519")
        root = create_root_document(
            root_keys=[root_key],
            targets_keys=[targets_key],
        )

        result = verify_tuf_root_metadata(
            root=root["text"].encode("utf-8"),
            expected_sha256=root["document_sha256"],
            now=NOW,
        )

        assert result.valid is True
        assert result.role == "root"
        assert result.reason == "verified"
        assert result.repository_id == REPOSITORY_ID
        assert result.version == 1
        assert result.document_sha256 == root["document_sha256"]
        assert result.signed_sha256 == sha256_hex(canonical_json(root["signed"]))
        assert result.expires == ROOT_EXPIRES
        assert result.threshold == 1
        assert result.valid_signature_count == 1
        assert result.checks.sha256_matches is True
        assert result.checks.root_threshold_verified is True
        assert result.checks.old_root_threshold_verified is None
        assert result.checks.version_progression_verified is None
        assert result.checks.expiry_progression_verified is None
        assert result.checks.not_expired is True

    def test_requires_anchor(self):
        repository = create_repository()
        result = verify_tuf_root_metadata(
            root=repository["root"]["text"],
            now=datetime(2030, 1, 1, tzinfo=timezone.utc),
        )
        assert result.valid is False
        assert result.reason == "TUF_ROOT_ANCHOR_REQUIRED"
        assert result.document_sha256 == repository["root"]["document_sha256"]
        assert result.checks.sha256_matches is None
        assert result.checks.root_threshold_verified is False

    def test_rejects_pin_mismatch_invalid_pin_expiry_and_threshold(self):
        repository = create_repository()
        root = repository["root"]

        mismatch = verify_tuf_root_metadata(
            root=root["text"],
            expected_sha256="cd" * 32,
            now=NOW,
        )
        assert mismatch.valid is False
        assert mismatch.reason == "TUF_ROOT_SHA256_MISMATCH"
        assert mismatch.checks.sha256_matches is False

        invalid_pin = verify_tuf_root_metadata(
            root=root["text"],
            expected_sha256="not-a-sha",
            now=NOW,
        )
        assert invalid_pin.valid is False
        assert invalid_pin.reason == "TUF_ROOT_SHA256_INVALID"

        expired = verify_tuf_root_metadata(
            root=root["text"],
            expected_sha256=root["document_sha256"],
            now=ROOT_EXPIRES,
        )
        assert expired.valid is False
        assert expired.reason == "TUF_METADATA_EXPIRED"
        assert expired.checks.not_expired is False

        second_key = generate_key("ed25519")
        below_threshold = create_root_document(
            root_keys=[repository["root_key"], second_key],
            targets_keys=[repository["targets_key"]],
            root_threshold=2,
            signers=[repository["root_key"]],
        )
        result = verify_tuf_root_metadata(
            root=below_threshold["text"],
            expected_sha256=below_threshold["document_sha256"],
            now=NOW,
        )
        assert result.valid is False
        assert result.reason == "TUF_THRESHOLD_NOT_MET"
        assert result.threshold == 2
        assert result.valid_signature_count == 1

    def test_enforces_dual_threshold_rotation_version_and_expiry_progression(self):
        repository = create_repository()
        new_root_key = generate_key("ed25519")
        rotated = create_root_document(
            version=2,
            expires=ROTATED_ROOT_EXPIRES,
            root_keys=[new_root_key],
            targets_keys=[repository["targets_key"]],
            signers=[repository["root_key"], new_root_key],
        )
        result = verify_tuf_root_metadata(
            root=rotated["text"],
            expected_sha256=rotated["document_sha256"],
            previous_root=repository["root"]["text"],
            now=NOW,
        )
        assert result.valid is True
        assert result.version == 2
        assert result.checks.sha256_matches is True
        assert result.checks.root_threshold_verified is True
        assert result.checks.old_root_threshold_verified is True
        assert result.checks.version_progression_verified is True
        assert result.checks.expiry_progression_verified is True
        assert result.checks.not_expired is True

        unilateral = create_root_document(
            version=2,
            expires=ROTATED_ROOT_EXPIRES,
            root_keys=[new_root_key],
            targets_keys=[repository["targets_key"]],
            signers=[new_root_key],
        )
        unilateral_result = verify_tuf_root_metadata(
            root=unilateral["text"],
            previous_root=repository["root"]["text"],
            now=NOW,
        )
        assert unilateral_result.valid is False
        assert unilateral_result.reason == "TUF_THRESHOLD_NOT_MET"
        assert unilateral_result.checks.old_root_threshold_verified is False

        skipped = create_root_document(
            version=3,
            expires=ROTATED_ROOT_EXPIRES,
            root_keys=[new_root_key],
            targets_keys=[repository["targets_key"]],
            signers=[repository["root_key"], new_root_key],
        )
        skipped_result = verify_tuf_root_metadata(
            root=skipped["text"],
            previous_root=repository["root"]["text"],
            now=NOW,
        )
        assert skipped_result.valid is False
        assert skipped_result.reason == "TUF_VERSION_ROLLBACK"
        assert skipped_result.checks.version_progression_verified is False

        expiry_regression = create_root_document(
            version=2,
            expires=ROOT_EXPIRES,
            root_keys=[new_root_key],
            targets_keys=[repository["targets_key"]],
            signers=[repository["root_key"], new_root_key],
        )
        expiry_result = verify_tuf_root_metadata(
            root=expiry_regression["text"],
            previous_root=repository["root"]["text"],
            now=NOW,
        )
        assert expiry_result.valid is False
        assert expiry_result.reason == "TUF_ROOT_EXPIRY_REGRESSION"
        assert expiry_result.checks.expiry_progression_verified is False

    def test_rejects_malformed_duplicate_bom_repository_and_unsupported_documents(self):
        repository = create_repository()
        document = repository["root"]["text"]

        duplicate_text = document.replace('"version": 1', '"version": 1, "version": 2')
        duplicate = verify_tuf_root_metadata(
            root=duplicate_text,
            expected_sha256=sha256_hex(duplicate_text),
            now=NOW,
        )
        assert duplicate.valid is False
        assert duplicate.reason == "TUF_DOCUMENT_DUPLICATE_KEY"

        bom_bytes = b"\xef\xbb\xbf" + document.encode("utf-8")
        bom = verify_tuf_root_metadata(
            root=bom_bytes,
            expected_sha256=sha256_hex(bom_bytes),
            now=NOW,
        )
        assert bom.valid is False
        assert bom.reason == "TUF_DOCUMENT_JSON_INVALID"

        wrong_repo = verify_tuf_root_metadata(
            root=document,
            expected_sha256=repository["root"]["document_sha256"],
            repository_id="different-repository",
            now=NOW,
        )
        assert wrong_repo.valid is False
        assert wrong_repo.reason == "TUF_REPOSITORY_MISMATCH"

        unknown_role = json.loads(document)
        unknown_role["signed"]["roles"]["mirror"] = {"keyids": [], "threshold": 1}
        unknown_role_text = json.dumps(unknown_role)
        unknown_role_result = verify_tuf_root_metadata(
            root=unknown_role_text,
            expected_sha256=sha256_hex(unknown_role_text),
            now=NOW,
        )
        assert unknown_role_result.valid is False
        assert unknown_role_result.reason == "TUF_ROLE_UNSUPPORTED"

        root_key = generate_key("ed25519")
        targets_key = generate_key("ecdsa")
        optional_role_root = create_root_document(
            root_keys=[root_key],
            targets_keys=[targets_key],
            snapshot_keys=[generate_key("ed25519")],
            timestamp_keys=[generate_key("ecdsa")],
        )
        optional_root_result = verify_tuf_root_metadata(
            root=optional_role_root["text"],
            expected_sha256=optional_role_root["document_sha256"],
            now=NOW,
        )
        assert optional_root_result.valid is True
        mirrors_root = create_root_document(
            root_keys=[root_key],
            targets_keys=[targets_key],
            mirrors_keys=[generate_key("ed25519")],
        )
        mirrors_root_result = verify_tuf_root_metadata(
            root=mirrors_root["text"],
            expected_sha256=mirrors_root["document_sha256"],
            now=NOW,
        )
        assert mirrors_root_result.valid is True
        reused_mirrors_root = create_root_document(
            root_keys=[root_key],
            targets_keys=[targets_key],
            mirrors_keys=[root_key],
        )
        reused_mirrors_result = verify_tuf_root_metadata(
            root=reused_mirrors_root["text"],
            expected_sha256=reused_mirrors_root["document_sha256"],
            now=NOW,
        )
        assert reused_mirrors_result.valid is False
        assert reused_mirrors_result.reason == "TUF_ROLE_KEY_REUSE"
        unpaired_root = json.loads(optional_role_root["text"])
        del unpaired_root["signed"]["roles"]["timestamp"]
        unpaired_text = json.dumps(unpaired_root)
        unpaired_result = verify_tuf_root_metadata(
            root=unpaired_text,
            expected_sha256=sha256_hex(unpaired_text),
            now=NOW,
        )
        assert unpaired_result.valid is False
        assert unpaired_result.reason == "TUF_ROLE_DEFINITION_INVALID"

        shared_role_key = generate_key("ed25519")
        reused_role_root = create_root_document(
            root_keys=[generate_key("ed25519")],
            targets_keys=[generate_key("ecdsa")],
            snapshot_keys=[shared_role_key],
            timestamp_keys=[shared_role_key],
        )
        reused_result = verify_tuf_root_metadata(
            root=reused_role_root["text"],
            expected_sha256=reused_role_root["document_sha256"],
            now=NOW,
        )
        assert reused_result.valid is False
        assert reused_result.reason == "TUF_ROLE_KEY_REUSE"

        lossy = verify_tuf_root_metadata(
            root="\ud800",
            expected_sha256="a" * 64,
            now=NOW,
        )
        assert lossy.valid is False
        assert lossy.reason == "TUF_DOCUMENT_ENCODING_INVALID"
        assert lossy.document_sha256 == ""


class TestVerifyTufTargetsMetadata:
    @pytest.mark.parametrize("algorithm", ["ed25519", "ecdsa", "ecdsa-p384", "ml-dsa-65"])
    def test_verifies_targets_against_pinned_root(self, algorithm):
        repository = create_repository(algorithm)
        result = verify_tuf_targets_metadata(
            root=repository["root"]["text"].encode("utf-8"),
            targets=repository["targets"]["text"].encode("utf-8"),
            expected_root_sha256=repository["root"]["document_sha256"],
            now=NOW,
        )
        assert result.valid is True
        assert result.role == "targets"
        assert result.reason == "verified"
        assert result.repository_id == REPOSITORY_ID
        assert result.version == 1
        assert result.root_version == 1
        assert result.root_sha256 == repository["root"]["document_sha256"]
        assert result.document_sha256 == repository["targets"]["document_sha256"]
        assert result.signed_sha256 == sha256_hex(
            canonical_json(repository["targets"]["signed"])
        )
        assert result.expires == TARGETS_EXPIRES
        assert result.threshold == 1
        assert result.valid_signature_count == 1
        assert result.checks.root_sha256_matches is True
        assert result.checks.root_threshold_verified is True
        assert result.checks.root_not_expired is True
        assert result.checks.targets_threshold_verified is True
        assert result.checks.root_binding_verified is True
        assert result.checks.targets_expiry_within_root is True
        assert result.checks.not_expired is True
        assert result.checks.version_progression_verified is None

    def test_verifies_targets_version_progression(self):
        repository = create_repository()
        targets_v2 = create_targets_document(
            root=repository["root"],
            targets_keys=[repository["targets_key"]],
            version=2,
        )
        result = verify_tuf_targets_metadata(
            root=repository["root"]["text"],
            targets=targets_v2["text"],
            expected_root_sha256=repository["root"]["document_sha256"],
            previous_targets=repository["targets"]["text"],
            now=NOW,
        )
        assert result.valid is True
        assert result.version == 2
        assert result.checks.version_progression_verified is True

        unicode_targets = create_targets_document(
            root=repository["root"],
            targets_keys=[repository["targets_key"]],
            targets={
                "skill-publication.json": {
                    **make_target(),
                    "extension": "café",
                }
            },
        )
        unicode_result = verify_tuf_targets_metadata(
            root=repository["root"]["text"],
            targets=unicode_targets["text"],
            expected_root_sha256=repository["root"]["document_sha256"],
            now=NOW,
        )
        assert unicode_result.valid is True

        invalid_path_targets = create_targets_document(
            root=repository["root"],
            targets_keys=[repository["targets_key"]],
            targets={"../escape": make_target()},
        )
        invalid_path = verify_tuf_targets_metadata(
            root=repository["root"]["text"],
            targets=invalid_path_targets["text"],
            expected_root_sha256=repository["root"]["document_sha256"],
            now=NOW,
        )
        assert invalid_path.valid is False
        assert invalid_path.reason == "TUF_TARGET_PATH_INVALID"

        skipped = create_targets_document(
            root=repository["root"],
            targets_keys=[repository["targets_key"]],
            version=3,
        )
        skipped_result = verify_tuf_targets_metadata(
            root=repository["root"]["text"],
            targets=skipped["text"],
            expected_root_sha256=repository["root"]["document_sha256"],
            previous_targets=repository["targets"]["text"],
            now=NOW,
        )
        assert skipped_result.valid is False
        assert skipped_result.reason == "TUF_VERSION_ROLLBACK"
        assert skipped_result.checks.version_progression_verified is False

    def test_verifies_snapshot_timestamp_chain_and_fails_closed_on_errors(self):
        root_key = generate_key("ed25519")
        targets_key = generate_key("ecdsa")
        snapshot_key = generate_key("ed25519")
        timestamp_key = generate_key("ecdsa")
        root = create_root_document(
            root_keys=[root_key],
            targets_keys=[targets_key],
            snapshot_keys=[snapshot_key],
            timestamp_keys=[timestamp_key],
        )
        targets = create_targets_document(root=root, targets_keys=[targets_key])
        snapshot = create_snapshot_document(
            root=root, targets=targets, snapshot_keys=[snapshot_key]
        )
        timestamp = create_timestamp_document(
            root=root, snapshot=snapshot, timestamp_keys=[timestamp_key]
        )

        def verify_chain(**overrides: Any) -> Any:
            kwargs: dict[str, Any] = {
                "root": root["text"],
                "targets": targets["text"],
                "snapshot": snapshot["text"],
                "timestamp": timestamp["text"],
                "expected_root_sha256": root["document_sha256"],
                "now": NOW,
            }
            kwargs.update(overrides)
            return verify_tuf_targets_metadata(**kwargs)

        verified = verify_chain()
        assert verified.valid is True
        assert verified.reason == "verified"
        assert verified.snapshot_document_sha256 == snapshot["document_sha256"]
        assert verified.snapshot_version == 1
        assert verified.snapshot_expires == SNAPSHOT_EXPIRES
        assert verified.snapshot_threshold == 1
        assert verified.snapshot_valid_signature_count == 1
        assert verified.timestamp_document_sha256 == timestamp["document_sha256"]
        assert verified.timestamp_version == 1
        assert verified.timestamp_expires == TIMESTAMP_EXPIRES
        assert verified.timestamp_threshold == 1
        assert verified.timestamp_valid_signature_count == 1
        assert verified.checks.snapshot_threshold_verified is True
        assert verified.checks.snapshot_root_binding_verified is True
        assert verified.checks.snapshot_targets_binding_verified is True
        assert verified.checks.snapshot_not_expired is True
        assert verified.checks.snapshot_expiry_within_root is True
        assert verified.checks.snapshot_version_progression_verified is None
        assert verified.checks.timestamp_threshold_verified is True
        assert verified.checks.timestamp_root_binding_verified is True
        assert verified.checks.timestamp_snapshot_binding_verified is True
        assert verified.checks.timestamp_not_expired is True
        assert verified.checks.timestamp_expiry_within_root is True
        assert verified.checks.timestamp_expiry_within_snapshot is True
        assert verified.checks.timestamp_version_progression_verified is None

        snapshot_v2 = create_snapshot_document(
            root=root, targets=targets, version=2, snapshot_keys=[snapshot_key]
        )
        timestamp_v2 = create_timestamp_document(
            root=root,
            snapshot=snapshot_v2,
            version=2,
            timestamp_keys=[timestamp_key],
        )
        progressed = verify_chain(
            snapshot=snapshot_v2["text"],
            previous_snapshot=snapshot["text"],
            timestamp=timestamp_v2["text"],
            previous_timestamp=timestamp["text"],
        )
        assert progressed.valid is True
        assert progressed.checks.snapshot_version_progression_verified is True
        assert progressed.checks.timestamp_version_progression_verified is True

        missing_snapshot = verify_chain(snapshot=None)
        assert missing_snapshot.valid is False
        assert missing_snapshot.reason == "TUF_SNAPSHOT_REQUIRED"
        missing_timestamp = verify_chain(timestamp=None)
        assert missing_timestamp.valid is False
        assert missing_timestamp.reason == "TUF_TIMESTAMP_REQUIRED"

        malformed_snapshot = json.loads(snapshot["text"])
        malformed_snapshot["signed"]["meta"]["root.json"] = snapshot["signed"][
            "meta"
        ]["targets.json"]
        malformed_snapshot_result = verify_chain(
            snapshot=json.dumps(malformed_snapshot)
        )
        assert malformed_snapshot_result.valid is False
        assert malformed_snapshot_result.reason == "TUF_SNAPSHOT_META_INVALID"

        malformed_timestamp = json.loads(timestamp["text"])
        malformed_timestamp["signed"]["meta"]["extra.json"] = timestamp["signed"][
            "meta"
        ]["snapshot.json"]
        malformed_timestamp_result = verify_chain(
            timestamp=json.dumps(malformed_timestamp)
        )
        assert malformed_timestamp_result.valid is False
        assert malformed_timestamp_result.reason == "TUF_TIMESTAMP_META_INVALID"

        legacy = create_repository()
        unexpected = verify_tuf_targets_metadata(
            root=legacy["root"]["text"],
            targets=legacy["targets"]["text"],
            snapshot=snapshot["text"],
            timestamp=timestamp["text"],
            expected_root_sha256=legacy["root"]["document_sha256"],
            now=NOW,
        )
        assert unexpected.valid is False
        assert unexpected.reason == "TUF_SNAPSHOT_TIMESTAMP_UNEXPECTED"
        for extra in (
            {"previous_snapshot": snapshot["text"]},
            {"previous_timestamp": timestamp["text"]},
        ):
            unexpected_extra = verify_tuf_targets_metadata(
                root=legacy["root"]["text"],
                targets=legacy["targets"]["text"],
                expected_root_sha256=legacy["root"]["document_sha256"],
                now=NOW,
                **extra,
            )
            assert unexpected_extra.valid is False
            assert unexpected_extra.reason == "TUF_SNAPSHOT_TIMESTAMP_UNEXPECTED"

        wrong_snapshot_signer = create_snapshot_document(
            root=root,
            targets=targets,
            snapshot_keys=[snapshot_key],
            signers=[timestamp_key],
        )
        result = verify_chain(snapshot=wrong_snapshot_signer["text"])
        assert result.valid is False
        assert result.reason == "TUF_THRESHOLD_NOT_MET"
        assert result.checks.snapshot_threshold_verified is False

        wrong_snapshot_root = create_snapshot_document(
            root=root,
            targets=targets,
            snapshot_keys=[snapshot_key],
            root_version=2,
        )
        result = verify_chain(snapshot=wrong_snapshot_root["text"])
        assert result.valid is False
        assert result.reason == "TUF_SNAPSHOT_ROOT_MISMATCH"
        assert result.checks.snapshot_root_binding_verified is False

        wrong_snapshot_targets = create_snapshot_document(
            root=root,
            targets=targets,
            snapshot_keys=[snapshot_key],
            targets_meta={"sha256": "00" * 32},
        )
        result = verify_chain(snapshot=wrong_snapshot_targets["text"])
        assert result.valid is False
        assert result.reason == "TUF_SNAPSHOT_TARGETS_MISMATCH"
        assert result.checks.snapshot_targets_binding_verified is False
        for targets_meta in ({"version": 2}, {"length": 1}):
            wrong_meta = create_snapshot_document(
                root=root,
                targets=targets,
                snapshot_keys=[snapshot_key],
                targets_meta=targets_meta,
            )
            wrong_meta_result = verify_chain(snapshot=wrong_meta["text"])
            assert wrong_meta_result.valid is False
            assert wrong_meta_result.reason == "TUF_SNAPSHOT_TARGETS_MISMATCH"

        outliving_snapshot = create_snapshot_document(
            root=root,
            targets=targets,
            expires=ROTATED_ROOT_EXPIRES,
            snapshot_keys=[snapshot_key],
        )
        result = verify_chain(snapshot=outliving_snapshot["text"])
        assert result.valid is False
        assert result.reason == "TUF_SNAPSHOT_EXPIRY_INVALID"
        assert result.checks.snapshot_expiry_within_root is False

        regressed_snapshot = create_snapshot_document(
            root=root,
            targets=targets,
            version=3,
            snapshot_keys=[snapshot_key],
        )
        result = verify_chain(
            snapshot=regressed_snapshot["text"],
            previous_snapshot=snapshot["text"],
        )
        assert result.valid is False
        assert result.reason == "TUF_VERSION_ROLLBACK"
        assert result.checks.snapshot_version_progression_verified is False

        wrong_timestamp_signer = create_timestamp_document(
            root=root,
            snapshot=snapshot,
            timestamp_keys=[timestamp_key],
            signers=[snapshot_key],
        )
        result = verify_chain(timestamp=wrong_timestamp_signer["text"])
        assert result.valid is False
        assert result.reason == "TUF_THRESHOLD_NOT_MET"
        assert result.checks.timestamp_threshold_verified is False

        wrong_timestamp_root = create_timestamp_document(
            root=root,
            snapshot=snapshot,
            timestamp_keys=[timestamp_key],
            root_version=2,
        )
        result = verify_chain(timestamp=wrong_timestamp_root["text"])
        assert result.valid is False
        assert result.reason == "TUF_TIMESTAMP_ROOT_MISMATCH"
        assert result.checks.timestamp_root_binding_verified is False

        wrong_timestamp_snapshot = create_timestamp_document(
            root=root,
            snapshot=snapshot,
            timestamp_keys=[timestamp_key],
            snapshot_meta={"sha256": "00" * 32},
        )
        result = verify_chain(timestamp=wrong_timestamp_snapshot["text"])
        assert result.valid is False
        assert result.reason == "TUF_TIMESTAMP_SNAPSHOT_MISMATCH"
        assert result.checks.timestamp_snapshot_binding_verified is False
        for snapshot_meta in ({"version": 2}, {"length": 1}):
            wrong_meta = create_timestamp_document(
                root=root,
                snapshot=snapshot,
                timestamp_keys=[timestamp_key],
                snapshot_meta=snapshot_meta,
            )
            wrong_meta_result = verify_chain(timestamp=wrong_meta["text"])
            assert wrong_meta_result.valid is False
            assert wrong_meta_result.reason == "TUF_TIMESTAMP_SNAPSHOT_MISMATCH"

        outliving_timestamp = create_timestamp_document(
            root=root,
            snapshot=snapshot,
            expires="2034-06-01T00:00:01Z",
            timestamp_keys=[timestamp_key],
        )
        result = verify_chain(timestamp=outliving_timestamp["text"])
        assert result.valid is False
        assert result.reason == "TUF_TIMESTAMP_EXPIRY_INVALID"
        assert result.checks.timestamp_expiry_within_snapshot is False

        expired = verify_chain(now=TIMESTAMP_EXPIRES)
        assert expired.valid is False
        assert expired.reason == "TUF_METADATA_EXPIRED"
        assert expired.checks.timestamp_not_expired is False

        regressed_timestamp = create_timestamp_document(
            root=root,
            snapshot=snapshot,
            version=3,
            timestamp_keys=[timestamp_key],
        )
        result = verify_chain(
            timestamp=regressed_timestamp["text"],
            previous_timestamp=timestamp["text"],
        )
        assert result.valid is False
        assert result.reason == "TUF_VERSION_ROLLBACK"
        assert result.checks.timestamp_version_progression_verified is False

    def test_fails_closed_on_pin_signature_binding_and_expiry_errors(self):
        repository = create_repository()
        root_text = repository["root"]["text"]
        targets_text = repository["targets"]["text"]
        root_sha = repository["root"]["document_sha256"]

        pin_mismatch = verify_tuf_targets_metadata(
            root=root_text,
            targets=targets_text,
            expected_root_sha256="cd" * 32,
            now=NOW,
        )
        assert pin_mismatch.valid is False
        assert pin_mismatch.reason == "TUF_ROOT_SHA256_MISMATCH"
        assert pin_mismatch.checks.root_sha256_matches is False

        invalid_pin = verify_tuf_targets_metadata(
            root=root_text,
            targets=targets_text,
            expected_root_sha256="bad",
            now=NOW,
        )
        assert invalid_pin.valid is False
        assert invalid_pin.reason == "TUF_ROOT_SHA256_INVALID"

        wrong_signer = generate_key("ed25519")
        bad_signature = create_targets_document(
            root=repository["root"],
            targets_keys=[repository["targets_key"]],
            signers=[wrong_signer],
        )
        bad_signature_result = verify_tuf_targets_metadata(
            root=root_text,
            targets=bad_signature["text"],
            expected_root_sha256=root_sha,
            now=NOW,
        )
        assert bad_signature_result.valid is False
        assert bad_signature_result.reason == "TUF_THRESHOLD_NOT_MET"

        wrong_binding = create_targets_document(
            root=repository["root"],
            targets_keys=[repository["targets_key"]],
            root_version=2,
        )
        wrong_binding_result = verify_tuf_targets_metadata(
            root=root_text,
            targets=wrong_binding["text"],
            expected_root_sha256=root_sha,
            now=NOW,
        )
        assert wrong_binding_result.valid is False
        assert wrong_binding_result.reason == "TUF_TARGETS_ROOT_MISMATCH"
        assert wrong_binding_result.checks.root_binding_verified is False

        expired = verify_tuf_targets_metadata(
            root=root_text,
            targets=targets_text,
            expected_root_sha256=root_sha,
            now=TARGETS_EXPIRES,
        )
        assert expired.valid is False
        assert expired.reason == "TUF_METADATA_EXPIRED"
        assert expired.checks.not_expired is False

        root_expired = verify_tuf_targets_metadata(
            root=root_text,
            targets=targets_text,
            expected_root_sha256=root_sha,
            now=ROOT_EXPIRES,
        )
        assert root_expired.valid is False
        assert root_expired.reason == "TUF_ROOT_EXPIRED"
        assert root_expired.checks.root_not_expired is False

        outlives_root = create_targets_document(
            root=repository["root"],
            targets_keys=[repository["targets_key"]],
            expires=ROTATED_ROOT_EXPIRES,
        )
        outlives_result = verify_tuf_targets_metadata(
            root=root_text,
            targets=outlives_root["text"],
            expected_root_sha256=root_sha,
            now=NOW,
        )
        assert outlives_result.valid is False
        assert outlives_result.reason == "TUF_TARGETS_EXPIRY_INVALID"
        assert outlives_result.checks.targets_expiry_within_root is False

    def test_rejects_invalid_recognized_signature_encoding(self):
        repository = create_repository()
        document = json.loads(repository["root"]["text"])
        document["signatures"][0]["sig"] = "00" * 64
        text = json.dumps(document, indent=2)
        result = verify_tuf_root_metadata(
            root=text,
            expected_sha256=sha256_hex(text),
            now=NOW,
        )
        assert result.valid is False
        assert result.reason == "TUF_THRESHOLD_NOT_MET"
        assert result.valid_signature_count == 0
        assert result.signature_checks[0].status == "invalid"

        ecdsa_root = create_root_document(
            root_keys=[generate_key("ecdsa")],
            targets_keys=[generate_key("ed25519")],
        )
        ecdsa_document = json.loads(ecdsa_root["text"])
        ecdsa_document["signatures"][0]["sig"] = "3006020101020101aa"
        ecdsa_text = json.dumps(ecdsa_document, indent=2)
        ecdsa_result = verify_tuf_root_metadata(
            root=ecdsa_text,
            expected_sha256=sha256_hex(ecdsa_text),
            now=NOW,
        )
        assert ecdsa_result.valid is False
        assert ecdsa_result.reason == "TUF_SIGNATURE_INVALID"

        truncated_integer = json.loads(ecdsa_root["text"])
        truncated_integer["signatures"][0]["sig"] = "3006020401020000"
        truncated_text = json.dumps(truncated_integer, indent=2)
        truncated_result = verify_tuf_root_metadata(
            root=truncated_text,
            expected_sha256=sha256_hex(truncated_text),
            now=NOW,
        )
        assert truncated_result.valid is False
        assert truncated_result.reason == "TUF_SIGNATURE_INVALID"

    def test_supports_ecdsa_p384_keys_and_rejects_mismatches_and_wrong_digest(self):
        p384 = generate_key("ecdsa-p384")
        targets_key = generate_key("ecdsa-p384")
        root = create_root_document(root_keys=[p384], targets_keys=[targets_key])
        targets = create_targets_document(root=root, targets_keys=[targets_key])
        root_result = verify_tuf_root_metadata(
            root=root["text"],
            expected_sha256=root["document_sha256"],
            now=NOW,
        )
        assert root_result.valid is True
        assert root_result.reason == "verified"
        targets_result = verify_tuf_targets_metadata(
            root=root["text"],
            targets=targets["text"],
            expected_root_sha256=root["document_sha256"],
            now=NOW,
        )
        assert targets_result.valid is True
        assert targets_result.reason == "verified"

        p256 = generate_key("ecdsa")
        mismatched_curve = GeneratedKey(
            key={**p256.key, "scheme": "ecdsa-sha2-nistp384"},
            private_key=p256.private_key,
        )
        mismatched_curve_root = create_root_document(
            root_keys=[mismatched_curve],
            targets_keys=[generate_key("ed25519")],
        )
        mismatched_curve_result = verify_tuf_root_metadata(
            root=mismatched_curve_root["text"],
            expected_sha256=mismatched_curve_root["document_sha256"],
            now=NOW,
        )
        assert mismatched_curve_result.valid is False
        assert mismatched_curve_result.reason == "TUF_KEY_PUBLIC_INVALID"

        mismatched_scheme = GeneratedKey(
            key={**p384.key, "scheme": "ecdsa-sha2-nistp256"},
            private_key=p384.private_key,
        )
        mismatched_scheme_root = create_root_document(
            root_keys=[mismatched_scheme],
            targets_keys=[generate_key("ed25519")],
        )
        mismatched_scheme_result = verify_tuf_root_metadata(
            root=mismatched_scheme_root["text"],
            expected_sha256=mismatched_scheme_root["document_sha256"],
            now=NOW,
        )
        assert mismatched_scheme_result.valid is False
        assert mismatched_scheme_result.reason == "TUF_KEY_PUBLIC_INVALID"

        wrong_sig = p384.private_key.sign(
            canonical_json(root["signed"]).encode("utf-8"),
            ec.ECDSA(hashes.SHA256()),
        ).hex()
        wrong_digest = serialize(
            {
                "signed": root["signed"],
                "signatures": [{"keyid": key_id(p384.key), "sig": wrong_sig}],
            }
        )
        wrong_digest_result = verify_tuf_root_metadata(
            root=wrong_digest["text"],
            expected_sha256=wrong_digest["document_sha256"],
            now=NOW,
        )
        assert wrong_digest_result.valid is False
        assert wrong_digest_result.reason == "TUF_THRESHOLD_NOT_MET"
        assert wrong_digest_result.signature_checks[0].status == "invalid"

        oversized_der = "30370232" + "01" + ("00" * 49) + "020101"
        invalid_der = serialize(
            {
                "signed": root["signed"],
                "signatures": [{"keyid": key_id(p384.key), "sig": oversized_der}],
            }
        )
        invalid_der_result = verify_tuf_root_metadata(
            root=invalid_der["text"],
            expected_sha256=invalid_der["document_sha256"],
            now=NOW,
        )
        assert invalid_der_result.valid is False
        assert invalid_der_result.reason == "TUF_SIGNATURE_INVALID"

        overlong = serialize(
            {
                "signed": root["signed"],
                "signatures": [{"keyid": key_id(p384.key), "sig": "00" * 105}],
            }
        )
        overlong_result = verify_tuf_root_metadata(
            root=overlong["text"],
            expected_sha256=overlong["document_sha256"],
            now=NOW,
        )
        assert overlong_result.valid is False
        assert overlong_result.reason == "TUF_SIGNATURE_INVALID"

    def test_supports_ml_dsa_65_keys_and_rejects_mismatches_and_malformed_signatures(self):
        mldsa_key = generate_key("ml-dsa-65")
        targets_key = generate_key("ml-dsa-65")
        root = create_root_document(root_keys=[mldsa_key], targets_keys=[targets_key])
        targets = create_targets_document(root=root, targets_keys=[targets_key])
        root_result = verify_tuf_root_metadata(
            root=root["text"],
            expected_sha256=root["document_sha256"],
            now=NOW,
        )
        assert root_result.valid is True
        assert root_result.reason == "verified"
        targets_result = verify_tuf_targets_metadata(
            root=root["text"],
            targets=targets["text"],
            expected_root_sha256=root["document_sha256"],
            now=NOW,
        )
        assert targets_result.valid is True
        assert targets_result.reason == "verified"

        mismatched_scheme = GeneratedKey(
            key={**mldsa_key.key, "scheme": "ed25519"},
            private_key=mldsa_key.private_key,
        )
        mismatched_root = create_root_document(
            root_keys=[mismatched_scheme],
            targets_keys=[generate_key("ed25519")],
        )
        mismatched_result = verify_tuf_root_metadata(
            root=mismatched_root["text"],
            expected_sha256=mismatched_root["document_sha256"],
            now=NOW,
        )
        assert mismatched_result.valid is False
        assert mismatched_result.reason == "TUF_KEY_ALGORITHM_INVALID"

        tampered_bytes = bytearray.fromhex(
            root["envelope"]["signatures"][0]["sig"]
        )
        tampered_bytes[-1] ^= 0xFF
        tampered = serialize(
            {
                "signed": root["signed"],
                "signatures": [
                    {"keyid": key_id(mldsa_key.key), "sig": tampered_bytes.hex()}
                ],
            }
        )
        tampered_result = verify_tuf_root_metadata(
            root=tampered["text"],
            expected_sha256=tampered["document_sha256"],
            now=NOW,
        )
        assert tampered_result.valid is False
        assert tampered_result.reason == "TUF_THRESHOLD_NOT_MET"
        assert tampered_result.signature_checks[0].status == "invalid"

        for length in (3308, 3310):
            wrong_length = serialize(
                {
                    "signed": root["signed"],
                    "signatures": [
                        {"keyid": key_id(mldsa_key.key), "sig": "00" * length}
                    ],
                }
            )
            wrong_length_result = verify_tuf_root_metadata(
                root=wrong_length["text"],
                expected_sha256=wrong_length["document_sha256"],
                now=NOW,
            )
            assert wrong_length_result.valid is False
            assert wrong_length_result.reason == "TUF_SIGNATURE_INVALID"

    def test_supports_ed448_rsa_pss_and_ml_dsa_44_87_keys(self):
        for algorithm, signature_bytes in (
            ("ed448", 114),
            ("rsa", 256),
            ("ml-dsa-44", 2420),
            ("ml-dsa-87", 4627),
        ):
            root_key = generate_key(algorithm)
            targets_key = generate_key(algorithm)
            root = create_root_document(root_keys=[root_key], targets_keys=[targets_key])
            targets = create_targets_document(root=root, targets_keys=[targets_key])
            root_result = verify_tuf_root_metadata(
                root=root["text"],
                expected_sha256=root["document_sha256"],
                now=NOW,
            )
            assert root_result.valid is True, algorithm
            assert root_result.reason == "verified"
            targets_result = verify_tuf_targets_metadata(
                root=root["text"],
                targets=targets["text"],
                expected_root_sha256=root["document_sha256"],
                now=NOW,
            )
            assert targets_result.valid is True, algorithm
            assert targets_result.reason == "verified"

            raw_default = _raw_verify_tuf_root_metadata(
                root=root["text"],
                expected_sha256=root["document_sha256"],
                now=NOW,
            )
            if algorithm.startswith("ml-dsa"):
                assert raw_default.valid is True
            else:
                assert raw_default.valid is False
                assert raw_default.reason == "TUF_PQC_THRESHOLD_NOT_MET"

            wrong_length = serialize(
                {
                    "signed": root["signed"],
                    "signatures": [
                        {
                            "keyid": key_id(root_key.key),
                            "sig": "00"
                            * (signature_bytes - 1 if algorithm == "rsa" else signature_bytes + 1),
                        }
                    ],
                }
            )
            wrong_length_result = verify_tuf_root_metadata(
                root=wrong_length["text"],
                expected_sha256=wrong_length["document_sha256"],
                now=NOW,
            )
            assert wrong_length_result.valid is False, algorithm
            assert wrong_length_result.reason == "TUF_SIGNATURE_INVALID"

    def test_rejects_non_ascii_digits_and_invalid_now(self):
        root_key = generate_key("ed25519")
        targets_key = generate_key("ecdsa")
        unicode_expiry = create_root_document(
            expires="٢٠٣٥-٠١-٠٢T٠٣:٠٤:٠٥Z",
            root_keys=[root_key],
            targets_keys=[targets_key],
        )
        unicode_result = verify_tuf_root_metadata(
            root=unicode_expiry["text"],
            expected_sha256=unicode_expiry["document_sha256"],
            now=NOW,
        )
        assert unicode_result.valid is False
        assert unicode_result.reason == "TUF_EXPIRES_INVALID"

        repository = create_repository()
        unicode_now = verify_tuf_root_metadata(
            root=repository["root"]["text"],
            expected_sha256=repository["root"]["document_sha256"],
            now="٢٠٣٠-٠١-٠١T٠٠:٠٠:٠٠Z",
        )
        assert unicode_now.valid is False
        assert unicode_now.reason == "TUF_EXPIRES_INVALID"

        overflowing_now = verify_tuf_root_metadata(
            root=repository["root"]["text"],
            expected_sha256=repository["root"]["document_sha256"],
            now=datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=1))),
        )
        assert overflowing_now.valid is False
        assert overflowing_now.reason == "TUF_EXPIRES_INVALID"

        huge_integer_now = verify_tuf_root_metadata(
            root=repository["root"]["text"],
            expected_sha256=repository["root"]["document_sha256"],
            now=10**400,
        )
        assert huge_integer_now.valid is False
        assert huge_integer_now.reason == "TUF_EXPIRES_INVALID"

    def test_rejects_malformed_keys_limits_and_key_reuse(self):
        repository = create_repository()
        document = json.loads(repository["root"]["text"])
        key_ids = list(document["signed"]["keys"].keys())
        document["signed"]["keys"]["00" * 32] = document["signed"]["keys"].pop(
            key_ids[0]
        )
        mismatch_text = json.dumps(document, indent=2)
        mismatch = verify_tuf_root_metadata(
            root=mismatch_text,
            expected_sha256=sha256_hex(mismatch_text),
            now=NOW,
        )
        assert mismatch.valid is False
        assert mismatch.reason == "TUF_KEY_ID_MISMATCH"

        p384_private = ec.generate_private_key(ec.SECP384R1())
        p384_key = {
            "keytype": "ecdsa",
            "scheme": "ecdsa-sha2-nistp256",
            "keyval": {
                "public": p384_private.public_key()
                .public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                .decode("utf-8")
            },
        }
        p384_root = create_root_document(
            root_keys=[GeneratedKey(key=p384_key, private_key=p384_private)],
            targets_keys=[generate_key("ed25519")],
        )
        p384_result = verify_tuf_root_metadata(
            root=p384_root["text"],
            expected_sha256=p384_root["document_sha256"],
            now=NOW,
        )
        assert p384_result.valid is False
        assert p384_result.reason == "TUF_KEY_PUBLIC_INVALID"

        malformed_key_private = generate_key("ecdsa")
        malformed_key = dict(malformed_key_private.key)
        malformed_key["keyval"] = {
            "public": "-----BEGIN PUBLIC KEY-----\nnot-base64!\n-----END PUBLIC KEY-----\n"
        }
        malformed_root = create_root_document(
            root_keys=[
                GeneratedKey(key=malformed_key, private_key=malformed_key_private.private_key)
            ],
            targets_keys=[generate_key("ed25519")],
        )
        malformed_result = verify_tuf_root_metadata(
            root=malformed_root["text"],
            expected_sha256=malformed_root["document_sha256"],
            now=NOW,
        )
        assert malformed_result.valid is False
        assert malformed_result.reason == "TUF_KEY_PUBLIC_INVALID"

        shared_key = generate_key("ed25519")
        reuse_root = create_root_document(
            root_keys=[shared_key],
            targets_keys=[shared_key],
        )
        reuse_result = verify_tuf_root_metadata(
            root=reuse_root["text"],
            expected_sha256=reuse_root["document_sha256"],
            now=NOW,
        )
        assert reuse_result.valid is False
        assert reuse_result.reason == "TUF_ROLE_KEY_REUSE"

        escaped_duplicate = repository["root"]["text"].replace(
            '"version": 1,',
            '"version": 1, "ver\\u0073ion": 2,',
        )
        escaped = verify_tuf_root_metadata(
            root=escaped_duplicate,
            expected_sha256=sha256_hex(escaped_duplicate),
            now=NOW,
        )
        assert escaped.valid is False
        assert escaped.reason == "TUF_DOCUMENT_DUPLICATE_KEY"

        deep = json.loads(repository["root"]["text"])
        deep["signed"]["deep"] = []
        cursor = deep["signed"]["deep"]
        for _ in range(33):
            child: list[Any] = []
            cursor.append(child)
            cursor = child
        deep_text = json.dumps(deep)
        deep_result = verify_tuf_root_metadata(
            root=deep_text,
            expected_sha256=sha256_hex(deep_text),
            now=NOW,
        )
        assert deep_result.valid is False
        assert deep_result.reason == "TUF_DOCUMENT_DEPTH_EXCEEDED"

        huge = json.loads(repository["root"]["text"])
        huge["signed"]["huge"] = "a" * 16385
        huge_text = json.dumps(huge)
        huge_result = verify_tuf_root_metadata(
            root=huge_text,
            expected_sha256=sha256_hex(huge_text),
            now=NOW,
        )
        assert huge_result.valid is False
        assert huge_result.reason == "TUF_DOCUMENT_LIMIT_EXCEEDED"


class TestVerifyTufConsistentSnapshotsAndDelegation:
    def _delegated_repository(self):
        root_key = generate_key("ed25519")
        targets_key = generate_key("ecdsa")
        snapshot_key = generate_key("ed25519")
        timestamp_key = generate_key("ecdsa")
        delegated_key = generate_key("ed25519")
        delegated_key_id = key_id(delegated_key.key)
        root = create_root_document(
            root_keys=[root_key],
            targets_keys=[targets_key],
            snapshot_keys=[snapshot_key],
            timestamp_keys=[timestamp_key],
            consistent_snapshot=True,
        )
        delegations = {
            "keys": {delegated_key_id: delegated_key.key},
            "roles": [
                {
                    "name": "skill-targets",
                    "keyids": [delegated_key_id],
                    "threshold": 1,
                    "terminating": False,
                    "paths": ["skill-*.json"],
                }
            ],
        }
        targets = create_targets_document(
            root=root,
            targets_keys=[targets_key],
            targets={},
            delegations=delegations,
        )
        delegated = create_targets_document(
            root=root,
            targets_keys=[delegated_key],
            targets={"skill-publication.json": make_target()},
            role_name="skill-targets",
        )
        snapshot = create_snapshot_document(
            root=root,
            targets=targets,
            snapshot_keys=[snapshot_key],
            delegated={"skill-targets": delegated},
        )
        timestamp = create_timestamp_document(
            root=root, snapshot=snapshot, timestamp_keys=[timestamp_key]
        )
        return {
            "root_key": root_key,
            "targets_key": targets_key,
            "snapshot_key": snapshot_key,
            "timestamp_key": timestamp_key,
            "delegated_key": delegated_key,
            "root": root,
            "targets": targets,
            "delegated": delegated,
            "snapshot": snapshot,
            "timestamp": timestamp,
        }

    def test_root_consistent_snapshot_and_downgrade(self):
        root_key = generate_key("ed25519")
        consistent_root = create_root_document(
            root_keys=[root_key],
            targets_keys=[generate_key("ecdsa")],
            consistent_snapshot=True,
        )
        result = verify_tuf_root_metadata(
            root=consistent_root["text"],
            expected_sha256=consistent_root["document_sha256"],
            now=NOW,
        )
        assert result.valid is True
        assert result.consistent_snapshot is True
        assert result.checks.consistent_snapshot_preserved is None

        previous = create_root_document(
            root_keys=[root_key],
            targets_keys=[generate_key("ecdsa")],
            consistent_snapshot=True,
        )
        downgraded = create_root_document(
            root_keys=[root_key],
            targets_keys=[generate_key("ecdsa")],
            consistent_snapshot=False,
            version=2,
            expires=ROTATED_ROOT_EXPIRES,
        )
        downgrade_result = verify_tuf_root_metadata(
            root=downgraded["text"],
            previous_root=previous["text"],
            now=NOW,
        )
        assert downgrade_result.valid is False
        assert downgrade_result.reason == "TUF_CONSISTENT_SNAPSHOT_DOWNGRADE"
        assert downgrade_result.checks.consistent_snapshot_preserved is False

        invalid = json.loads(consistent_root["text"])
        invalid["signed"]["consistent_snapshot"] = "yes"
        invalid_text = json.dumps(invalid)
        invalid_result = verify_tuf_root_metadata(
            root=invalid_text,
            expected_sha256=sha256_hex(invalid_text),
            now=NOW,
        )
        assert invalid_result.valid is False
        assert invalid_result.reason == "TUF_CONSISTENT_SNAPSHOT_INVALID"

    def test_delegated_targets_verification_and_bindings(self):
        repo = self._delegated_repository()

        def verify(**overrides: Any) -> Any:
            kwargs: dict[str, Any] = {
                "root": repo["root"]["text"],
                "targets": repo["targets"]["text"],
                "snapshot": repo["snapshot"]["text"],
                "timestamp": repo["timestamp"]["text"],
                "delegated_roles": {"skill-targets": repo["delegated"]["text"]},
                "expected_root_sha256": repo["root"]["document_sha256"],
                "now": NOW,
            }
            kwargs.update(overrides)
            return verify_tuf_targets_metadata(**kwargs)

        verified = verify()
        assert verified.valid is True
        assert verified.reason == "verified"
        assert verified.checks.delegated_roles_verified is True
        assert len(verified.delegated_roles) == 1
        summary = verified.delegated_roles[0]
        assert summary.role_name == "skill-targets"
        assert summary.version == 1
        assert summary.document_sha256 == repo["delegated"]["document_sha256"]
        assert summary.threshold == 1
        assert summary.valid_signature_count == 1
        assert summary.targets_count == 1

        missing = verify(delegated_roles=None)
        assert missing.valid is False
        assert missing.reason == "TUF_DELEGATED_METADATA_REQUIRED"
        assert missing.checks.delegated_roles_verified is False

        wrong_role = create_targets_document(
            root=repo["root"],
            targets_keys=[repo["delegated_key"]],
            targets={"skill-publication.json": make_target()},
            role_name="other-role",
        )
        wrong_role_result = verify(delegated_roles={"skill-targets": wrong_role["text"]})
        assert wrong_role_result.valid is False
        assert wrong_role_result.reason == "TUF_DELEGATED_ROLE_MISMATCH"

        wrong_signer = create_targets_document(
            root=repo["root"],
            targets_keys=[repo["delegated_key"]],
            targets={"skill-publication.json": make_target()},
            role_name="skill-targets",
            signers=[repo["targets_key"]],
        )
        wrong_signer_result = verify(delegated_roles={"skill-targets": wrong_signer["text"]})
        assert wrong_signer_result.valid is False
        assert wrong_signer_result.reason == "TUF_THRESHOLD_NOT_MET"
        assert wrong_signer_result.checks.delegated_roles_verified is False

        missing_meta_snapshot = create_snapshot_document(
            root=repo["root"],
            targets=repo["targets"],
            snapshot_keys=[repo["snapshot_key"]],
        )
        missing_meta_timestamp = create_timestamp_document(
            root=repo["root"],
            snapshot=missing_meta_snapshot,
            timestamp_keys=[repo["timestamp_key"]],
        )
        missing_meta_result = verify(
            snapshot=missing_meta_snapshot["text"],
            timestamp=missing_meta_timestamp["text"],
        )
        assert missing_meta_result.valid is False
        assert missing_meta_result.reason == "TUF_SNAPSHOT_ROLE_SET_MISMATCH"

        wrong_digest_snapshot = create_snapshot_document(
            root=repo["root"],
            targets=repo["targets"],
            snapshot_keys=[repo["snapshot_key"]],
            delegated={"skill-targets": repo["delegated"]},
            delegated_meta={"skill-targets": {"sha256": "00" * 32}},
        )
        wrong_digest_timestamp = create_timestamp_document(
            root=repo["root"],
            snapshot=wrong_digest_snapshot,
            timestamp_keys=[repo["timestamp_key"]],
        )
        wrong_digest_result = verify(
            snapshot=wrong_digest_snapshot["text"],
            timestamp=wrong_digest_timestamp["text"],
        )
        assert wrong_digest_result.valid is False
        assert wrong_digest_result.reason == "TUF_SNAPSHOT_DELEGATED_MISMATCH"

        extra = create_targets_document(
            root=repo["root"],
            targets_keys=[repo["delegated_key"]],
            targets={},
            role_name="skill-targets",
        )
        extra_result = verify(
            delegated_roles={
                "skill-targets": repo["delegated"]["text"],
                "extra-role": extra["text"],
            }
        )
        assert extra_result.valid is False
        assert extra_result.reason == "TUF_DELEGATED_ROLE_UNEXPECTED"

        legacy = create_repository()
        legacy_key = generate_key("ed25519")
        legacy_targets = create_targets_document(
            root=legacy["root"],
            targets_keys=[legacy["targets_key"]],
            delegations={
                "keys": {key_id(legacy_key.key): legacy_key.key},
                "roles": [
                    {
                        "name": "skill-targets",
                        "keyids": [key_id(legacy_key.key)],
                        "threshold": 1,
                        "terminating": False,
                        "paths": ["*"],
                    }
                ],
            },
        )
        legacy_result = verify_tuf_targets_metadata(
            root=legacy["root"]["text"],
            targets=legacy_targets["text"],
            expected_root_sha256=legacy["root"]["document_sha256"],
            now=NOW,
        )
        assert legacy_result.valid is False
        assert legacy_result.reason == "TUF_SNAPSHOT_ROLE_NOT_CONFIGURED"

        cycle_key = generate_key("ed25519")
        cycle_key_id = key_id(cycle_key.key)
        cycle_delegations = {
            "keys": {cycle_key_id: cycle_key.key},
            "roles": [
                {
                    "name": "cycle-role",
                    "keyids": [cycle_key_id],
                    "threshold": 1,
                    "terminating": False,
                    "paths": ["*"],
                }
            ],
        }
        cycle_top = create_targets_document(
            root=repo["root"],
            targets_keys=[repo["targets_key"]],
            targets={},
            delegations=cycle_delegations,
        )
        cycle_role = create_targets_document(
            root=repo["root"],
            targets_keys=[cycle_key],
            targets={},
            role_name="cycle-role",
            delegations=cycle_delegations,
        )
        cycle_snapshot = create_snapshot_document(
            root=repo["root"],
            targets=cycle_top,
            snapshot_keys=[repo["snapshot_key"]],
            delegated={"cycle-role": cycle_role},
        )
        cycle_timestamp = create_timestamp_document(
            root=repo["root"],
            snapshot=cycle_snapshot,
            timestamp_keys=[repo["timestamp_key"]],
        )
        cycle_result = verify_tuf_targets_metadata(
            root=repo["root"]["text"],
            targets=cycle_top["text"],
            snapshot=cycle_snapshot["text"],
            timestamp=cycle_timestamp["text"],
            delegated_roles={"cycle-role": cycle_role["text"]},
            expected_root_sha256=repo["root"]["document_sha256"],
            now=NOW,
        )
        assert cycle_result.valid is False
        assert cycle_result.reason == "TUF_DELEGATION_CYCLE"
        assert cycle_result.checks.delegated_roles_verified is False

    def test_previous_delegated_role_progression(self):
        repo = self._delegated_repository()
        updated_delegated = create_targets_document(
            root=repo["root"],
            targets_keys=[repo["delegated_key"]],
            targets={"skill-publication.json": make_target()},
            role_name="skill-targets",
            version=2,
        )
        updated_snapshot = create_snapshot_document(
            root=repo["root"],
            targets=repo["targets"],
            snapshot_keys=[repo["snapshot_key"]],
            delegated={"skill-targets": updated_delegated},
        )
        updated_timestamp = create_timestamp_document(
            root=repo["root"],
            snapshot=updated_snapshot,
            timestamp_keys=[repo["timestamp_key"]],
        )

        def verify_updated(**overrides: Any) -> Any:
            kwargs: dict[str, Any] = {
                "root": repo["root"]["text"],
                "targets": repo["targets"]["text"],
                "snapshot": updated_snapshot["text"],
                "timestamp": updated_timestamp["text"],
                "delegated_roles": {"skill-targets": updated_delegated["text"]},
                "previous_delegated_roles": {"skill-targets": repo["delegated"]["text"]},
                "expected_root_sha256": repo["root"]["document_sha256"],
                "now": NOW,
            }
            kwargs.update(overrides)
            return verify_tuf_targets_metadata(**kwargs)

        verified = verify_updated()
        assert verified.valid is True
        assert verified.reason == "verified"
        assert verified.checks.delegated_roles_verified is True
        assert verified.checks.delegated_version_progression_verified is True

        without_previous = verify_updated(previous_delegated_roles=None)
        assert without_previous.valid is True
        assert without_previous.checks.delegated_version_progression_verified is None

        unchanged_replay = verify_updated(
            previous_delegated_roles={"skill-targets": updated_delegated["text"]}
        )
        assert unchanged_replay.valid is True
        assert unchanged_replay.checks.delegated_roles_verified is True
        assert unchanged_replay.checks.delegated_version_progression_verified is True

        equivocating_delegated = create_targets_document(
            root=repo["root"],
            targets_keys=[repo["delegated_key"]],
            targets={},
            role_name="skill-targets",
            version=2,
        )
        equivocation = verify_updated(
            previous_delegated_roles={"skill-targets": equivocating_delegated["text"]}
        )
        assert equivocation.valid is False
        assert equivocation.reason == "TUF_VERSION_ROLLBACK"
        assert equivocation.checks.delegated_roles_verified is True
        assert equivocation.checks.delegated_version_progression_verified is False
        assert len(equivocation.delegated_roles) == 1
        assert equivocation.delegated_roles[0].version == 2

        skipped_delegated = create_targets_document(
            root=repo["root"],
            targets_keys=[repo["delegated_key"]],
            targets={"skill-publication.json": make_target()},
            role_name="skill-targets",
            version=3,
        )
        skipped_snapshot = create_snapshot_document(
            root=repo["root"],
            targets=repo["targets"],
            snapshot_keys=[repo["snapshot_key"]],
            delegated={"skill-targets": skipped_delegated},
        )
        skipped_timestamp = create_timestamp_document(
            root=repo["root"],
            snapshot=skipped_snapshot,
            timestamp_keys=[repo["timestamp_key"]],
        )
        skipped = verify_tuf_targets_metadata(
            root=repo["root"]["text"],
            targets=repo["targets"]["text"],
            snapshot=skipped_snapshot["text"],
            timestamp=skipped_timestamp["text"],
            delegated_roles={"skill-targets": skipped_delegated["text"]},
            previous_delegated_roles={"skill-targets": repo["delegated"]["text"]},
            expected_root_sha256=repo["root"]["document_sha256"],
            now=NOW,
        )
        assert skipped.valid is False
        assert skipped.reason == "TUF_VERSION_ROLLBACK"
        assert skipped.checks.delegated_roles_verified is True
        assert skipped.checks.delegated_version_progression_verified is False

        wrong_previous_role = create_targets_document(
            root=repo["root"],
            targets_keys=[repo["delegated_key"]],
            targets={},
            role_name="other-role",
            version=1,
        )
        wrong_role = verify_updated(
            previous_delegated_roles={"skill-targets": wrong_previous_role["text"]}
        )
        assert wrong_role.valid is False
        assert wrong_role.reason == "TUF_DELEGATED_ROLE_MISMATCH"
        assert wrong_role.checks.delegated_version_progression_verified is False

        invalid_name = verify_updated(
            previous_delegated_roles={"root": repo["delegated"]["text"]}
        )
        assert invalid_name.valid is False
        assert invalid_name.reason == "TUF_DELEGATION_ROLE_INVALID"
        assert invalid_name.checks.delegated_version_progression_verified is False

        plain_targets = create_targets_document(
            root=repo["root"],
            targets_keys=[repo["targets_key"]],
            targets={},
        )
        plain_snapshot = create_snapshot_document(
            root=repo["root"],
            targets=plain_targets,
            snapshot_keys=[repo["snapshot_key"]],
        )
        plain_timestamp = create_timestamp_document(
            root=repo["root"],
            snapshot=plain_snapshot,
            timestamp_keys=[repo["timestamp_key"]],
        )
        removed_role = verify_tuf_targets_metadata(
            root=repo["root"]["text"],
            targets=plain_targets["text"],
            snapshot=plain_snapshot["text"],
            timestamp=plain_timestamp["text"],
            previous_delegated_roles={"skill-targets": repo["delegated"]["text"]},
            expected_root_sha256=repo["root"]["document_sha256"],
            now=NOW,
        )
        assert removed_role.valid is True
        assert removed_role.checks.delegated_roles_verified is None
        assert removed_role.checks.delegated_version_progression_verified is True

        legacy = create_repository()
        legacy_result = verify_tuf_targets_metadata(
            root=legacy["root"]["text"],
            targets=legacy["targets"]["text"],
            previous_delegated_roles={"skill-targets": repo["delegated"]["text"]},
            expected_root_sha256=legacy["root"]["document_sha256"],
            now=NOW,
        )
        assert legacy_result.valid is False
        assert legacy_result.reason == "TUF_SNAPSHOT_ROLE_NOT_CONFIGURED"
        assert legacy_result.checks.delegated_version_progression_verified is None


class TestVerifyTufMirrorsMetadata:
    @staticmethod
    def create_mirrors_repository(algorithm: str = "ed25519") -> dict[str, Any]:
        root_key = generate_key("ed25519")
        targets_key = generate_key("ecdsa")
        mirrors_key = generate_key(algorithm)
        root = create_root_document(
            root_keys=[root_key],
            targets_keys=[targets_key],
            mirrors_keys=[mirrors_key],
        )
        mirrors = create_mirrors_document(root=root, mirrors_keys=[mirrors_key])
        return {
            "root_key": root_key,
            "targets_key": targets_key,
            "mirrors_key": mirrors_key,
            "root": root,
            "mirrors": mirrors,
        }

    @pytest.mark.parametrize("algorithm", ["ed25519", "ecdsa", "ecdsa-p384", "ml-dsa-65"])
    def test_verifies_pinned_root_and_mirrors(self, algorithm):
        repo = self.create_mirrors_repository(algorithm)
        result = verify_tuf_mirrors_metadata(
            root=repo["root"]["text"],
            mirrors=repo["mirrors"]["text"],
            expected_root_sha256=repo["root"]["document_sha256"],
            now=NOW,
        )
        assert result.valid is True
        assert result.role == "mirrors"
        assert result.reason == "verified"
        assert result.repository_id == REPOSITORY_ID
        assert result.version == 1
        assert result.root_version == 1
        assert result.root_sha256 == repo["root"]["document_sha256"]
        assert result.document_sha256 == repo["mirrors"]["document_sha256"]
        assert result.expires == MIRRORS_EXPIRES
        assert result.threshold == 1
        assert result.valid_signature_count == 1
        assert result.mirror_count == 1
        assert result.signed_sha256 == sha256_hex(
            canonical_json(repo["mirrors"]["signed"])
        )
        assert result.checks == TufMirrorsChecks(
            root_sha256_matches=True,
            root_threshold_verified=True,
            root_not_expired=True,
            mirrors_role_configured=True,
            mirrors_threshold_verified=True,
            root_binding_verified=True,
            mirrors_expiry_within_root=True,
            not_expired=True,
            version_progression_verified=None,
        )
        assert len(result.signature_checks) == 1
        assert result.signature_checks[0].keyid == key_id(repo["mirrors_key"].key)
        assert result.signature_checks[0].status == "valid"

    def test_accepts_signet_mirrors_role_extension_and_rejects_ambiguous_or_reused_keys(self):
        root_key = generate_key("ed25519")
        targets_key = generate_key("ecdsa")
        mirrors_key = generate_key("ed25519")
        root = create_root_document(
            root_keys=[root_key],
            targets_keys=[targets_key],
            mirrors_keys=[mirrors_key],
            mirrors_role_encoding="signet_extension",
        )
        mirrors = create_mirrors_document(root=root, mirrors_keys=[mirrors_key])
        result = verify_tuf_mirrors_metadata(
            root=root["text"],
            mirrors=mirrors["text"],
            expected_root_sha256=root["document_sha256"],
            now=NOW,
        )
        assert result.valid is True
        assert result.checks.mirrors_role_configured is True
        assert result.checks.mirrors_threshold_verified is True

        parsed = json.loads(root["text"])
        assert "mirrors" not in parsed["signed"]["roles"]
        assert "mirrors_role" in parsed["signed"]["signet"]
        parsed["signed"]["roles"]["mirrors"] = parsed["signed"]["signet"]["mirrors_role"]
        dual_text = json.dumps(parsed, sort_keys=True, separators=(",", ":"))
        dual = verify_tuf_root_metadata(
            root=dual_text.encode("utf-8"),
            expected_sha256=sha256_hex(dual_text.encode("utf-8")),
            now=NOW,
        )
        assert dual.valid is False
        assert dual.reason == "TUF_ROLE_DEFINITION_INVALID"

        reused_root = create_root_document(
            root_keys=[root_key],
            targets_keys=[targets_key],
            mirrors_keys=[targets_key],
            mirrors_role_encoding="signet_extension",
        )
        reused = verify_tuf_root_metadata(
            root=reused_root["text"].encode("utf-8"),
            expected_sha256=reused_root["document_sha256"],
            now=NOW,
        )
        assert reused.valid is False
        assert reused.reason == "TUF_ROLE_KEY_REUSE"

    def test_checks_previous_version_progression_replay_and_conflicts(self):
        repo = self.create_mirrors_repository()
        second = create_mirrors_document(
            root=repo["root"],
            mirrors_keys=[repo["mirrors_key"]],
            version=2,
            mirrors=[make_mirror_entry(urlbase="https://mirror-2.example.test")],
        )

        progressed = verify_tuf_mirrors_metadata(
            root=repo["root"]["text"],
            mirrors=second["text"],
            previous_mirrors=repo["mirrors"]["text"],
            expected_root_sha256=repo["root"]["document_sha256"],
            now=NOW,
        )
        assert progressed.valid is True
        assert progressed.version == 2
        assert progressed.checks.version_progression_verified is True

        replay = verify_tuf_mirrors_metadata(
            root=repo["root"]["text"],
            mirrors=repo["mirrors"]["text"],
            previous_mirrors=repo["mirrors"]["text"],
            expected_root_sha256=repo["root"]["document_sha256"],
            now=NOW,
        )
        assert replay.valid is True
        assert replay.checks.version_progression_verified is True

        conflict_doc = create_mirrors_document(
            root=repo["root"],
            mirrors_keys=[repo["mirrors_key"]],
            version=1,
            mirrors=[make_mirror_entry(urlbase="https://other.example.test")],
        )
        conflict = verify_tuf_mirrors_metadata(
            root=repo["root"]["text"],
            mirrors=conflict_doc["text"],
            previous_mirrors=repo["mirrors"]["text"],
            expected_root_sha256=repo["root"]["document_sha256"],
            now=NOW,
        )
        assert conflict.valid is False
        assert conflict.reason == "TUF_VERSION_CONFLICT"
        assert conflict.checks.version_progression_verified is False

        skipped = create_mirrors_document(
            root=repo["root"],
            mirrors_keys=[repo["mirrors_key"]],
            version=3,
        )
        skipped_result = verify_tuf_mirrors_metadata(
            root=repo["root"]["text"],
            mirrors=skipped["text"],
            previous_mirrors=repo["mirrors"]["text"],
            expected_root_sha256=repo["root"]["document_sha256"],
            now=NOW,
        )
        assert skipped_result.valid is False
        assert skipped_result.reason == "TUF_VERSION_ROLLBACK"
        assert skipped_result.checks.version_progression_verified is False

    def test_rejects_pin_role_binding_threshold_expiry_and_mirror_failures(self):
        repo = self.create_mirrors_repository()

        def verify(**overrides):
            kwargs = {
                "root": repo["root"]["text"],
                "mirrors": repo["mirrors"]["text"],
                "expected_root_sha256": repo["root"]["document_sha256"],
                "now": NOW,
            }
            kwargs.update(overrides)
            return verify_tuf_mirrors_metadata(**kwargs)

        mismatch = verify(expected_root_sha256="cd" * 32)
        assert mismatch.valid is False
        assert mismatch.reason == "TUF_ROOT_SHA256_MISMATCH"
        assert mismatch.checks.root_sha256_matches is False

        invalid_pin = verify(expected_root_sha256="not-a-sha")
        assert invalid_pin.valid is False
        assert invalid_pin.reason == "TUF_ROOT_SHA256_INVALID"

        expired_root = verify(now=ROOT_EXPIRES)
        assert expired_root.valid is False
        assert expired_root.reason == "TUF_ROOT_EXPIRED"

        wrong_repo = verify(repository_id="other-repository")
        assert wrong_repo.valid is False
        assert wrong_repo.reason == "TUF_REPOSITORY_MISMATCH"

        no_role_root = create_root_document(
            root_keys=[repo["root_key"]],
            targets_keys=[repo["targets_key"]],
        )
        no_role_mirrors = create_mirrors_document(
            root=no_role_root,
            mirrors_keys=[repo["mirrors_key"]],
        )
        no_role = verify(
            root=no_role_root["text"],
            mirrors=no_role_mirrors["text"],
            expected_root_sha256=no_role_root["document_sha256"],
        )
        assert no_role.valid is False
        assert no_role.reason == "TUF_MIRRORS_ROLE_NOT_CONFIGURED"
        assert no_role.checks.mirrors_role_configured is False

        wrong_signer = create_mirrors_document(
            root=repo["root"],
            mirrors_keys=[repo["mirrors_key"]],
            signers=[repo["targets_key"]],
        )
        threshold = verify(mirrors=wrong_signer["text"])
        assert threshold.valid is False
        assert threshold.reason == "TUF_THRESHOLD_NOT_MET"
        assert threshold.checks.mirrors_threshold_verified is False

        for overrides in ({"root_version": 2}, {"root_sha256": "00" * 32}):
            binding_doc = create_mirrors_document(
                root=repo["root"],
                mirrors_keys=[repo["mirrors_key"]],
                **overrides,
            )
            binding = verify(mirrors=binding_doc["text"])
            assert binding.valid is False
            assert binding.reason == "TUF_MIRRORS_ROOT_MISMATCH"
            assert binding.checks.root_binding_verified is False

        expired_doc = create_mirrors_document(
            root=repo["root"],
            mirrors_keys=[repo["mirrors_key"]],
            expires="2029-12-31T23:59:59Z",
        )
        expired = verify(mirrors=expired_doc["text"])
        assert expired.valid is False
        assert expired.reason == "TUF_METADATA_EXPIRED"
        assert expired.checks.not_expired is False

        outlives = create_mirrors_document(
            root=repo["root"],
            mirrors_keys=[repo["mirrors_key"]],
            expires=ROTATED_ROOT_EXPIRES,
        )
        outlives_result = verify(mirrors=outlives["text"])
        assert outlives_result.valid is False
        assert outlives_result.reason == "TUF_MIRRORS_EXPIRY_INVALID"
        assert outlives_result.checks.mirrors_expiry_within_root is False

        empty = create_mirrors_document(
            root=repo["root"],
            mirrors_keys=[repo["mirrors_key"]],
            mirrors=[],
        )
        assert verify(mirrors=empty["text"]).reason == "TUF_MIRRORS_METADATA_INVALID"

        too_many = create_mirrors_document(
            root=repo["root"],
            mirrors_keys=[repo["mirrors_key"]],
            mirrors=[
                make_mirror_entry(urlbase=f"https://mirror-{index}.example.test")
                for index in range(65)
            ],
        )
        assert verify(mirrors=too_many["text"]).reason == "TUF_MIRRORS_COUNT_EXCEEDED"

        invalid_entries = [
            {"urlbase": "ftp://mirror.example.test"},
            {"urlbase": "https://user:pass@mirror.example.test"},
            {"urlbase": "https://mirror.example.test/?token=secret"},
            {"urlbase": "https://exa|mple.test"},
            {"urlbase": "https://exa%mple.test"},
            {"urlbase": "https://999.999.999.999/x"},
            {"urlbase": "http:///example.com"},
            {"urlbase": "https:////example.com"},
            {"metapath": "../escape"},
            {"targetspath": "bad segment"},
            {"metacontent": [], "targetscontent": []},
            {"targetscontent": ["dupe", "dupe"]},
            {"custom": "not-an-object"},
        ]
        for overrides in invalid_entries:
            invalid = create_mirrors_document(
                root=repo["root"],
                mirrors_keys=[repo["mirrors_key"]],
                mirrors=[make_mirror_entry(**overrides)],
            )
            result = verify(mirrors=invalid["text"])
            assert result.valid is False
            assert result.reason == "TUF_MIRROR_INVALID", overrides

    def test_enforces_multi_key_threshold_and_rotation_binding(self):
        root_key = generate_key("ed25519")
        targets_key = generate_key("ecdsa")
        mirror_key_a = generate_key("ed25519")
        mirror_key_b = generate_key("ecdsa")
        root = create_root_document(
            root_keys=[root_key],
            targets_keys=[targets_key],
            mirrors_keys=[mirror_key_a, mirror_key_b],
            mirrors_threshold=2,
        )

        def verify(root_doc, mirrors_doc):
            return verify_tuf_mirrors_metadata(
                root=root_doc["text"],
                mirrors=mirrors_doc["text"],
                expected_root_sha256=root_doc["document_sha256"],
                now=NOW,
            )

        under_threshold = create_mirrors_document(
            root=root,
            mirrors_keys=[mirror_key_a, mirror_key_b],
            signers=[mirror_key_a],
        )
        under_result = verify(root, under_threshold)
        assert under_result.valid is False
        assert under_result.reason == "TUF_THRESHOLD_NOT_MET"
        assert under_result.threshold == 2
        assert under_result.valid_signature_count == 1
        assert under_result.checks.mirrors_threshold_verified is False

        valid = create_mirrors_document(
            root=root,
            mirrors_keys=[mirror_key_a, mirror_key_b],
        )
        assert verify(root, valid).valid is True
        assert verify(root, valid).threshold == 2
        assert verify(root, valid).valid_signature_count == 2

        new_root_key = generate_key("ed25519")
        rotated_root = create_root_document(
            version=2,
            expires=ROTATED_ROOT_EXPIRES,
            root_keys=[new_root_key],
            targets_keys=[targets_key],
            mirrors_keys=[mirror_key_a, mirror_key_b],
            mirrors_threshold=2,
            signers=[root_key, new_root_key],
        )
        stale_result = verify(rotated_root, valid)
        assert stale_result.valid is False
        assert stale_result.reason == "TUF_MIRRORS_ROOT_MISMATCH"
        assert stale_result.checks.root_binding_verified is False

        reissued = create_mirrors_document(
            root=rotated_root,
            mirrors_keys=[mirror_key_a, mirror_key_b],
            version=2,
        )
        assert verify(rotated_root, reissued).valid is True
        assert verify(rotated_root, reissued).root_version == 2
        assert verify(rotated_root, reissued).version == 2



@contextlib.contextmanager
def local_mirror_server(
    routes: dict[str, tuple[Any, ...]]
) -> Iterator[tuple[str, list[str]]]:
    hits: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            hits.append(self.path)
            spec = routes.get(self.path, (404, {}, b"", 0.0))
            status, headers, body, delay = spec[:4]
            body_delay = spec[4] if len(spec) > 4 else 0.0
            if delay:
                time.sleep(delay)
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            if "Content-Length" not in headers:
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body_delay:
                time.sleep(body_delay)
            if body:
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", hits
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def create_fetch_repository(
    base_url: str,
    *,
    metapath: str = "meta/",
    targetspath: str = "targets/",
) -> dict[str, Any]:
    root_key = generate_key("ed25519")
    targets_key = generate_key("ecdsa")
    mirrors_key = generate_key("ed25519")
    root = create_root_document(
        root_keys=[root_key],
        targets_keys=[targets_key],
        mirrors_keys=[mirrors_key],
    )
    mirrors = create_mirrors_document(
        root=root,
        mirrors_keys=[mirrors_key],
        mirrors=[
            make_mirror_entry(
                urlbase=f"{base_url}/a",
                metapath=metapath,
                targetspath=targetspath,
                metacontent=["*.json"],
                targetscontent=["skill-*.json"],
                custom={"region": "a"},
            ),
            make_mirror_entry(
                urlbase=f"{base_url}/b",
                metapath=metapath,
                targetspath=targetspath,
                metacontent=["*.json"],
                targetscontent=["*.json"],
                custom={"region": "b"},
            ),
        ],
    )
    return {
        "root_key": root_key,
        "targets_key": targets_key,
        "mirrors_key": mirrors_key,
        "root": root,
        "mirrors": mirrors,
    }


class TestSelectTufMirrorCandidates:
    @staticmethod
    def create_selection_repository():
        root_key = generate_key("ed25519")
        targets_key = generate_key("ecdsa")
        mirrors_key = generate_key("ed25519")
        root = create_root_document(
            root_keys=[root_key],
            targets_keys=[targets_key],
            mirrors_keys=[mirrors_key],
        )
        mirrors = create_mirrors_document(
            root=root,
            mirrors_keys=[mirrors_key],
            mirrors=[
                make_mirror_entry(
                    urlbase="https://mirror-a.example.test/signet/",
                    metapath="metadata/",
                    targetspath="targets/",
                    metacontent=["root.json", "*.targets.json"],
                    targetscontent=["skill-?.json", "skill-*.json"],
                    custom={"region": "a"},
                ),
                make_mirror_entry(
                    urlbase="https://mirror-b.example.test",
                    metapath="repo/meta/",
                    targetspath="",
                    metacontent=["*.json", "nested/*.json"],
                    targetscontent=["*.json"],
                    custom={"region": "b"},
                ),
            ],
        )
        return {
            "root_key": root_key,
            "targets_key": targets_key,
            "mirrors_key": mirrors_key,
            "root": root,
            "mirrors": mirrors,
        }

    @staticmethod
    def select(repo, kind, path, mirrors=None, **overrides):
        kwargs = {
            "root": repo["root"]["text"],
            "mirrors": (mirrors or repo["mirrors"])["text"],
            "expected_root_sha256": repo["root"]["document_sha256"],
            "kind": kind,
            "path": path,
            "now": NOW,
        }
        kwargs.update(overrides)
        return select_tuf_mirror_candidates(**kwargs)

    def test_selects_ordered_candidates_and_constructs_urls(self):
        repo = self.create_selection_repository()
        result = self.select(repo, "metadata", "2.targets.json")
        assert result.valid is True
        assert result.role == "mirrors"
        assert result.reason == "selected"
        assert result.kind == "metadata"
        assert result.path == "2.targets.json"
        assert result.mirror_count == 2
        assert result.checks.mirrors_threshold_verified is True
        assert result.candidates == (
            TufMirrorCandidate(
                mirror_index=0,
                urlbase="https://mirror-a.example.test/signet/",
                path_prefix="metadata/",
                url="https://mirror-a.example.test/signet/metadata/2.targets.json",
                matched_pattern="*.targets.json",
                custom={"region": "a"},
            ),
            TufMirrorCandidate(
                mirror_index=1,
                urlbase="https://mirror-b.example.test",
                path_prefix="repo/meta/",
                url="https://mirror-b.example.test/repo/meta/2.targets.json",
                matched_pattern="*.json",
                custom={"region": "b"},
            ),
        )

        targets_only = self.select(repo, "metadata", "targets.json")
        assert targets_only.valid is True
        assert len(targets_only.candidates) == 1
        assert targets_only.candidates[0].mirror_index == 1
        assert targets_only.candidates[0].url == (
            "https://mirror-b.example.test/repo/meta/targets.json"
        )

        target_q = self.select(repo, "target", "skill-a.json")
        assert target_q.valid is True
        assert [c.matched_pattern for c in target_q.candidates] == [
            "skill-?.json",
            "*.json",
        ]
        assert [c.url for c in target_q.candidates] == [
            "https://mirror-a.example.test/signet/targets/skill-a.json",
            "https://mirror-b.example.test/skill-a.json",
        ]

        target_star = self.select(repo, "target", "skill-demo.json")
        assert target_star.valid is True
        assert target_star.candidates[0].matched_pattern == "skill-*.json"
        assert target_star.candidates[1].url == "https://mirror-b.example.test/skill-demo.json"

        no_match = self.select(repo, "target", "other.bin")
        assert no_match.valid is False
        assert no_match.reason == "TUF_MIRROR_NOT_FOUND"
        assert no_match.kind == "target"
        assert no_match.path == "other.bin"
        assert no_match.candidates == ()
        assert no_match.checks.mirrors_threshold_verified is True

        nested = self.select(repo, "metadata", "nested/2.targets.json")
        assert nested.valid is True
        assert len(nested.candidates) == 1
        assert nested.candidates[0].mirror_index == 1
        assert nested.candidates[0].matched_pattern == "nested/*.json"
        assert self.select(repo, "metadata", "other/2.targets.json").reason == (
            "TUF_MIRROR_NOT_FOUND"
        )
        assert self.select(repo, "target", "skill-/x.json").reason == (
            "TUF_MIRROR_NOT_FOUND"
        )
        assert self.select(repo, "target", "nested/skill-a.json").reason == (
            "TUF_MIRROR_NOT_FOUND"
        )

        sparse_mirrors = create_mirrors_document(
            root=repo["root"],
            mirrors_keys=[repo["mirrors_key"]],
            mirrors=[
                {
                    "urlbase": "https://mirror-1.example.test",
                    "metapath": "",
                    "targetspath": "",
                    "metacontent": ["*.json"],
                    "targetscontent": ["*.json"],
                },
                make_mirror_entry(
                    metacontent=["nope.txt"], targetscontent=["nope.txt"]
                ),
                make_mirror_entry(
                    urlbase="https://mirror-3.example.test",
                    metacontent=["*.json"],
                    targetscontent=["*.json"],
                    custom={"region": "c"},
                ),
            ],
        )
        sparse = self.select(repo, "metadata", "targets.json", mirrors=sparse_mirrors)
        assert sparse.valid is True
        assert [c.mirror_index for c in sparse.candidates] == [0, 2]
        assert sparse.candidates[0].custom is None
        assert sparse.candidates[1].custom == {"region": "c"}

        second = create_mirrors_document(
            root=repo["root"],
            mirrors_keys=[repo["mirrors_key"]],
            version=2,
            mirrors=[
                make_mirror_entry(
                    urlbase="https://mirror-c.example.test",
                    metapath="",
                    targetspath="",
                    metacontent=["*.json"],
                    targetscontent=["*.bin"],
                )
            ],
        )
        progressed = self.select(
            repo,
            "target",
            "other.bin",
            mirrors=second,
            previous_mirrors=repo["mirrors"]["text"],
        )
        assert progressed.valid is True
        assert progressed.version == 2
        assert progressed.checks.version_progression_verified is True
        assert progressed.candidates[0].url == "https://mirror-c.example.test/other.bin"

    def test_fails_closed_for_invalid_requests_and_unverified_mirrors(self):
        repo = self.create_selection_repository()

        invalid_kind = self.select(repo, "bogus", "targets.json")
        assert invalid_kind.valid is False
        assert invalid_kind.reason == "TUF_MIRROR_SELECTION_INVALID"
        assert invalid_kind.candidates == ()

        for path in [
            "",
            "/targets.json",
            "targets.json/",
            "../x",
            "./a",
            "a/./b",
            "a/../b",
            "a//b",
            "a b",
            "a\\b",
            "/".join("a" for _ in range(17)),
            "a" * 301,
            f"{'a' * 300}/{'b' * 300}/c",
        ]:
            result = self.select(repo, "metadata", path)
            assert result.valid is False, path
            assert result.reason == "TUF_MIRROR_SELECTION_INVALID", path
            assert result.candidates == ()

        max_path = f"{'a' * 200}/{'b' * 200}/{'c' * 110}"
        assert len(max_path) == 512
        max_result = self.select(repo, "metadata", max_path)
        assert max_result.valid is False
        assert max_result.reason == "TUF_MIRROR_NOT_FOUND"
        extended_path = f"{'a' * 300}/{'b' * 213}"
        assert len(extended_path) == 514
        extended_result = self.select(repo, "metadata", extended_path)
        assert extended_result.valid is False
        assert extended_result.reason == "TUF_MIRROR_NOT_FOUND"

        backtracking = create_mirrors_document(
            root=repo["root"],
            mirrors_keys=[repo["mirrors_key"]],
            mirrors=[
                make_mirror_entry(
                    metacontent=["*a" * 40 + "*b"],
                    targetscontent=["*"],
                )
            ],
        )
        assert self.select(
            repo,
            "metadata",
            "a" * 200,
            mirrors=backtracking,
        ).reason == "TUF_MIRROR_NOT_FOUND"

        wrong_signer = create_mirrors_document(
            root=repo["root"],
            mirrors_keys=[repo["mirrors_key"]],
            signers=[repo["targets_key"]],
        )
        invalid = self.select(
            repo,
            "metadata",
            "targets.json",
            mirrors=wrong_signer,
        )
        assert invalid.valid is False
        assert invalid.reason == "TUF_THRESHOLD_NOT_MET"
        assert invalid.kind == "metadata"
        assert invalid.path == "targets.json"
        assert invalid.candidates == ()
        assert invalid.checks.mirrors_threshold_verified is False

        precedence = self.select(
            repo,
            "bogus",
            "/invalid",
            mirrors=wrong_signer,
        )
        assert precedence.valid is False
        assert precedence.reason == "TUF_THRESHOLD_NOT_MET"
        assert precedence.kind == "bogus"
        assert precedence.path == "/invalid"
        assert precedence.candidates == ()


class TestFetchTufMirrorResource:
    def test_fetches_verified_candidates_in_order_and_checks_digest_and_length(self):
        content = b'{"signed":{"_type":"targets","version":2},"signatures":[]}'
        digest = hashlib.sha256(content).hexdigest()
        routes = {
            "/a/meta/2.targets.json": (404, {"Content-Type": "text/plain"}, b"missing", 0.0),
            "/b/meta/2.targets.json": (200, {"Content-Type": "application/json"}, content, 0.0),
            "/a/targets/skill-a.json": (200, {"Content-Type": "application/json"}, b'{"target":true}', 0.0),
        }
        with local_mirror_server(routes) as (base_url, hits):
            repo = create_fetch_repository(base_url)
            result = fetch_tuf_mirror_resource(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                kind="metadata",
                path="2.targets.json",
                expected_sha256=digest,
                expected_length=len(content),
                now=NOW,
            )
            assert hits == ["/a/meta/2.targets.json", "/b/meta/2.targets.json"]
            assert result.valid is True
            assert result.reason == "fetched"
            assert result.fetched is True
            assert result.kind == "metadata"
            assert result.path == "2.targets.json"
            assert result.url == f"{base_url}/b/meta/2.targets.json"
            assert result.sha256 == digest
            assert result.length == len(content)
            assert result.bytes == content
            assert result.message is None
            assert result.checks.root_binding_verified is True
            assert result.checks.mirrors_threshold_verified is True
            assert result.checks.not_expired is True
            assert result.attempts == (
                TufMirrorFetchAttempt(
                    mirror_index=0,
                    url=f"{base_url}/a/meta/2.targets.json",
                    reason="TUF_MIRROR_FETCH_HTTP_STATUS",
                    http_status=404,
                    message="Mirror returned HTTP 404.",
                ),
                TufMirrorFetchAttempt(
                    mirror_index=1,
                    url=f"{base_url}/b/meta/2.targets.json",
                    reason="fetched",
                    http_status=200,
                ),
            )
            assert isinstance(result, TufMirrorFetchResult)

            target = fetch_tuf_mirror_resource(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                kind="target",
                path="skill-a.json",
                now=NOW,
            )
            assert target.valid is True
            assert target.fetched is True
            assert target.url == f"{base_url}/a/targets/skill-a.json"
            assert target.bytes == b'{"target":true}'
            assert target.attempts == (
                TufMirrorFetchAttempt(
                    mirror_index=0,
                    url=f"{base_url}/a/targets/skill-a.json",
                    reason="fetched",
                    http_status=200,
                ),
            )

    def test_refuses_redirects_and_classifies_http_and_network_failures(self):
        routes = {
            "/a/meta/2.targets.json": (
                302,
                {"Location": "/elsewhere"},
                b"",
                0.0,
            ),
            "/elsewhere": (200, {}, b"should-not-be-fetched", 0.0),
        }
        with local_mirror_server(routes) as (base_url, hits):
            repo = create_fetch_repository(base_url)
            mirrors = create_mirrors_document(
                root=repo["root"],
                mirrors_keys=[repo["mirrors_key"]],
                mirrors=[
                    make_mirror_entry(
                        urlbase=f"{base_url}/a",
                        metapath="meta/",
                        targetspath="targets/",
                        metacontent=["*.json"],
                        targetscontent=["*.json"],
                    )
                ],
            )
            result = fetch_tuf_mirror_resource(
                root=repo["root"]["text"],
                mirrors=mirrors["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                kind="metadata",
                path="2.targets.json",
                now=NOW,
            )
            assert hits == ["/a/meta/2.targets.json"]
            assert result.valid is False
            assert result.reason == "TUF_MIRROR_FETCH_FAILED"
            assert result.fetched is False
            assert result.bytes == b""
            assert result.attempts == (
                TufMirrorFetchAttempt(
                    mirror_index=0,
                    url=f"{base_url}/a/meta/2.targets.json",
                    reason="TUF_MIRROR_FETCH_REDIRECT",
                    http_status=302,
                    message="Mirror redirect refused (HTTP 302).",
                ),
            )

        with local_mirror_server(
            {"/a/meta/2.targets.json": (503, {}, b"nope", 0.0)}
        ) as (base_url, _hits):
            repo = create_fetch_repository(base_url)
            mirrors = create_mirrors_document(
                root=repo["root"],
                mirrors_keys=[repo["mirrors_key"]],
                mirrors=[
                    make_mirror_entry(
                        urlbase=f"{base_url}/a",
                        metapath="meta/",
                        targetspath="targets/",
                        metacontent=["*.json"],
                        targetscontent=["*.json"],
                    )
                ],
            )
            failed = fetch_tuf_mirror_resource(
                root=repo["root"]["text"],
                mirrors=mirrors["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                kind="metadata",
                path="2.targets.json",
                now=NOW,
            )
            assert failed.reason == "TUF_MIRROR_FETCH_FAILED"
            assert failed.attempts[0].reason == "TUF_MIRROR_FETCH_HTTP_STATUS"
            assert failed.attempts[0].http_status == 503

        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        unused_port = probe.getsockname()[1]
        probe.close()
        base_url = f"http://127.0.0.1:{unused_port}"
        repo = create_fetch_repository(base_url)
        mirrors = create_mirrors_document(
            root=repo["root"],
            mirrors_keys=[repo["mirrors_key"]],
            mirrors=[
                make_mirror_entry(
                    urlbase=f"{base_url}/a",
                    metapath="meta/",
                    targetspath="targets/",
                    metacontent=["*.json"],
                    targetscontent=["*.json"],
                )
            ],
        )
        network = fetch_tuf_mirror_resource(
            root=repo["root"]["text"],
            mirrors=mirrors["text"],
            expected_root_sha256=repo["root"]["document_sha256"],
            kind="metadata",
            path="2.targets.json",
            now=NOW,
        )
        assert network.reason == "TUF_MIRROR_FETCH_FAILED"
        assert network.attempts[0].reason == "TUF_MIRROR_FETCH_NETWORK"

    def test_enforces_size_caps_digest_length_and_option_bounds(self):
        content = b"0123456789"
        digest = hashlib.sha256(content).hexdigest()
        routes = {
            "/b/meta/targets.json": (200, {}, content, 0.0),
            "/b/meta/declared-large.json": (
                200,
                {"Content-Length": "100"},
                b"abc",
                0.0,
            ),
        }
        with local_mirror_server(routes) as (base_url, hits):
            repo = create_fetch_repository(base_url)
            mirrors = create_mirrors_document(
                root=repo["root"],
                mirrors_keys=[repo["mirrors_key"]],
                mirrors=[
                    make_mirror_entry(
                        urlbase=f"{base_url}/b",
                        metapath="meta/",
                        targetspath="targets/",
                        metacontent=["*.json"],
                        targetscontent=["*.json"],
                    )
                ],
            )

            def run(path: str = "targets.json", **overrides: Any):
                kwargs = {
                    "root": repo["root"]["text"],
                    "mirrors": mirrors["text"],
                    "expected_root_sha256": repo["root"]["document_sha256"],
                    "kind": "metadata",
                    "path": path,
                    "now": NOW,
                }
                kwargs.update(overrides)
                return fetch_tuf_mirror_resource(**kwargs)

            assert run(max_bytes=5).attempts[0].reason == "TUF_MIRROR_FETCH_TOO_LARGE"
            assert (
                run("declared-large.json", max_bytes=5).attempts[0].reason
                == "TUF_MIRROR_FETCH_TOO_LARGE"
            )
            assert (
                run(expected_length=9).attempts[0].reason
                == "TUF_MIRROR_FETCH_LENGTH_MISMATCH"
            )
            assert (
                run(expected_sha256="0" * 64).attempts[0].reason
                == "TUF_MIRROR_FETCH_DIGEST_MISMATCH"
            )
            success = run(
                expected_sha256=digest,
                expected_length=len(content),
                max_bytes=len(content),
            )
            assert success.valid is True
            assert success.fetched is True
            assert success.sha256 == digest
            assert success.length == len(content)
            assert success.bytes == content

            hits.clear()
            for overrides in [
                {"max_bytes": 0},
                {"max_bytes": 16 * 1024 * 1024 + 1},
                {"timeout_ms": 0},
                {"timeout_ms": 60_001},
                {"expected_sha256": "not-hex"},
                {"expected_length": -1},
                {"expected_length": 6, "max_bytes": 5},
            ]:
                invalid = run(**overrides)
                assert invalid.valid is False, overrides
                assert invalid.reason == "TUF_MIRROR_FETCH_INVALID", overrides
                assert invalid.fetched is False
                assert invalid.attempts == ()
                assert invalid.bytes == b""
            assert hits == []

            wrong_signer = create_mirrors_document(
                root=repo["root"],
                mirrors_keys=[repo["mirrors_key"]],
                signers=[repo["targets_key"]],
            )
            precedence = fetch_tuf_mirror_resource(
                root=repo["root"]["text"],
                mirrors=wrong_signer["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                kind="metadata",
                path="targets.json",
                max_bytes=0,
                now=NOW,
            )
            assert precedence.valid is False
            assert precedence.reason == "TUF_THRESHOLD_NOT_MET"
            assert precedence.candidates == ()
            assert precedence.attempts == ()
            assert hits == []

    def test_bounds_the_whole_fetch_operation_with_a_timeout(self):
        routes = {
            "/b/meta/targets.json": (200, {}, b"slow", 0.3),
        }
        with local_mirror_server(routes) as (base_url, _hits):
            repo = create_fetch_repository(base_url)
            mirrors = create_mirrors_document(
                root=repo["root"],
                mirrors_keys=[repo["mirrors_key"]],
                mirrors=[
                    make_mirror_entry(
                        urlbase=f"{base_url}/b",
                        metapath="meta/",
                        targetspath="targets/",
                        metacontent=["*.json"],
                        targetscontent=["*.json"],
                    )
                ],
            )
            result = fetch_tuf_mirror_resource(
                root=repo["root"]["text"],
                mirrors=mirrors["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                kind="metadata",
                path="targets.json",
                timeout_ms=30,
                now=NOW,
            )
            assert result.valid is False
            assert result.reason == "TUF_MIRROR_FETCH_FAILED"
            assert result.fetched is False
            assert result.bytes == b""
            assert result.attempts[0].reason == "TUF_MIRROR_FETCH_TIMEOUT"
            assert result.attempts[0].message == "Mirror fetch timed out."

    def test_rejects_truncated_declared_bodies_and_fails_over(self):
        truncated = b"abc"
        full = b"full-content"
        routes = {
            "/a/meta/truncated.json": (
                200,
                {"Content-Length": "100"},
                truncated,
                0.0,
            ),
            "/b/meta/truncated.json": (200, {}, full, 0.0),
        }
        with local_mirror_server(routes) as (base_url, hits):
            repo = create_fetch_repository(base_url)
            result = fetch_tuf_mirror_resource(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                kind="metadata",
                path="truncated.json",
                now=NOW,
            )
            assert hits == ["/a/meta/truncated.json", "/b/meta/truncated.json"]
            assert result.valid is True
            assert result.fetched is True
            assert result.url == f"{base_url}/b/meta/truncated.json"
            assert result.bytes == full
            assert result.attempts[0].reason == "TUF_MIRROR_FETCH_NETWORK"
            assert "ended after 3 of 100 bytes" in (result.attempts[0].message or "")
            assert result.attempts[1].reason == "fetched"

    def test_enforces_shared_deadline_across_delayed_headers_and_body(self):
        routes = {
            "/b/meta/slow-body.json": (
                200,
                {},
                b"slow-body",
                0.4,
                0.4,
            ),
        }
        with local_mirror_server(routes) as (base_url, _hits):
            repo = create_fetch_repository(base_url)
            mirrors = create_mirrors_document(
                root=repo["root"],
                mirrors_keys=[repo["mirrors_key"]],
                mirrors=[
                    make_mirror_entry(
                        urlbase=f"{base_url}/b",
                        metapath="meta/",
                        targetspath="targets/",
                        metacontent=["*.json"],
                        targetscontent=["*.json"],
                    )
                ],
            )
            started = time.monotonic()
            result = fetch_tuf_mirror_resource(
                root=repo["root"]["text"],
                mirrors=mirrors["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                kind="metadata",
                path="slow-body.json",
                timeout_ms=500,
                now=NOW,
            )
            elapsed = time.monotonic() - started
            assert result.valid is False
            assert result.reason == "TUF_MIRROR_FETCH_FAILED"
            assert result.fetched is False
            assert result.bytes == b""
            assert result.attempts[0].reason == "TUF_MIRROR_FETCH_TIMEOUT"
            assert elapsed < 0.75

    def test_ignores_environment_proxies(self, monkeypatch):
        body = b"direct"
        routes = {"/b/meta/direct.json": (200, {}, body, 0.0)}
        with local_mirror_server(routes) as (base_url, _hits):
            monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
            monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
            repo = create_fetch_repository(base_url)
            mirrors = create_mirrors_document(
                root=repo["root"],
                mirrors_keys=[repo["mirrors_key"]],
                mirrors=[
                    make_mirror_entry(
                        urlbase=f"{base_url}/b",
                        metapath="meta/",
                        targetspath="targets/",
                        metacontent=["*.json"],
                        targetscontent=["*.json"],
                    )
                ],
            )
            result = fetch_tuf_mirror_resource(
                root=repo["root"]["text"],
                mirrors=mirrors["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                kind="metadata",
                path="direct.json",
                now=NOW,
            )
            assert result.valid is True
            assert result.fetched is True
            assert result.bytes == body


class TestVerifyTufSnapshotMetadata:
    @staticmethod
    def create_snapshot_repository(*, root_expires: str = ROOT_EXPIRES):
        root_key = generate_key("ed25519")
        targets_key = generate_key("ecdsa")
        snapshot_key = generate_key("ed25519")
        timestamp_key = generate_key("ecdsa")
        root = create_root_document(
            expires=root_expires,
            root_keys=[root_key],
            targets_keys=[targets_key],
            snapshot_keys=[snapshot_key],
            timestamp_keys=[timestamp_key],
        )
        targets = create_targets_document(root=root, targets_keys=[targets_key])
        snapshot = create_snapshot_document(
            root=root,
            targets=targets,
            snapshot_keys=[snapshot_key],
        )
        timestamp = create_timestamp_document(
            root=root,
            snapshot=snapshot,
            timestamp_keys=[timestamp_key],
        )
        return {
            "root_key": root_key,
            "targets_key": targets_key,
            "snapshot_key": snapshot_key,
            "timestamp_key": timestamp_key,
            "root": root,
            "targets": targets,
            "snapshot": snapshot,
            "timestamp": timestamp,
        }

    def test_verifies_pinned_snapshot_and_optional_bindings(self):
        repo = self.create_snapshot_repository()

        def verify(**overrides):
            kwargs = {
                "root": repo["root"]["text"],
                "snapshot": repo["snapshot"]["text"],
                "expected_root_sha256": repo["root"]["document_sha256"],
                "now": NOW,
            }
            kwargs.update(overrides)
            return verify_tuf_snapshot_metadata(**kwargs)

        import signet_registry as package

        for name in (
            "TufSnapshotChecks",
            "TufSnapshotVerification",
            "TufTimestampChecks",
            "TufTimestampVerification",
        ):
            assert name in package.__all__

        result = verify()
        assert isinstance(result, TufSnapshotVerification)
        assert isinstance(result.checks, TufSnapshotChecks)
        assert result.valid is True
        assert result.role == "snapshot"
        assert result.reason == "verified"
        assert result.repository_id == REPOSITORY_ID
        assert result.version == 1
        assert result.root_version == 1
        assert result.root_sha256 == repo["root"]["document_sha256"]
        assert result.document_sha256 == repo["snapshot"]["document_sha256"]
        assert result.threshold == 1
        assert result.valid_signature_count == 1
        assert result.checks.root_sha256_matches is True
        assert result.checks.root_threshold_verified is True
        assert result.checks.root_not_expired is True
        assert result.checks.snapshot_role_configured is True
        assert result.checks.snapshot_threshold_verified is True
        assert result.checks.root_binding_verified is True
        assert result.checks.snapshot_expiry_within_root is True
        assert result.checks.not_expired is True
        assert result.checks.version_progression_verified is None
        assert result.checks.targets_binding_verified is None
        assert result.checks.delegated_bindings_verified is None

        bound = verify(targets=repo["targets"]["text"])
        assert bound.valid is True
        assert bound.checks.targets_binding_verified is True

        other_targets = create_targets_document(
            root=repo["root"],
            targets_keys=[repo["targets_key"]],
            version=2,
        )
        mismatch = verify(targets=other_targets["text"])
        assert mismatch.valid is False
        assert mismatch.reason == "TUF_SNAPSHOT_TARGETS_MISMATCH"
        assert mismatch.checks.targets_binding_verified is False

        delegated_key = generate_key("ed25519")
        delegated = create_targets_document(
            root=repo["root"],
            targets_keys=[delegated_key],
            role_name="skill-targets",
            targets={},
        )
        snapshot_v2 = create_snapshot_document(
            root=repo["root"],
            targets=repo["targets"],
            version=2,
            snapshot_keys=[repo["snapshot_key"]],
            delegated={"skill-targets": delegated},
        )
        progressed = verify(
            snapshot=snapshot_v2["text"],
            previous_snapshot=repo["snapshot"]["text"],
            delegated_roles={"skill-targets": delegated["text"]},
        )
        assert progressed.valid is True
        assert progressed.version == 2
        assert progressed.checks.version_progression_verified is True
        assert progressed.checks.delegated_bindings_verified is True

        delegated_v2 = create_targets_document(
            root=repo["root"],
            targets_keys=[delegated_key],
            version=2,
            role_name="skill-targets",
            targets={},
        )
        bad_delegated = verify(
            snapshot=snapshot_v2["text"],
            delegated_roles={"skill-targets": delegated_v2["text"]},
        )
        assert bad_delegated.valid is False
        assert bad_delegated.reason == "TUF_SNAPSHOT_DELEGATED_MISMATCH"
        assert bad_delegated.checks.delegated_bindings_verified is False

        rollback = verify(previous_snapshot=repo["snapshot"]["text"])
        assert rollback.valid is False
        assert rollback.reason == "TUF_VERSION_ROLLBACK"
        assert rollback.checks.version_progression_verified is False

        empty = verify(delegated_roles={})
        assert empty.valid is True
        assert empty.checks.delegated_bindings_verified is None

        reserved = verify(delegated_roles={"targets": repo["targets"]["text"]})
        assert reserved.valid is False
        assert reserved.reason == "TUF_DELEGATION_ROLE_INVALID"

        mismatched_role = create_targets_document(
            root=repo["root"],
            targets_keys=[delegated_key],
            role_name="other-role",
            targets={},
        )
        snapshot_mismatched_role = create_snapshot_document(
            root=repo["root"],
            targets=repo["targets"],
            version=3,
            snapshot_keys=[repo["snapshot_key"]],
            delegated={"skill-targets": mismatched_role},
        )
        role_mismatch = verify(
            snapshot=snapshot_mismatched_role["text"],
            delegated_roles={"skill-targets": mismatched_role["text"]},
        )
        assert role_mismatch.valid is False
        assert role_mismatch.reason == "TUF_DELEGATED_ROLE_MISMATCH"
        assert role_mismatch.checks.delegated_bindings_verified is False

        role_named_targets = create_targets_document(
            root=repo["root"],
            targets_keys=[repo["targets_key"]],
            role_name="skill-targets",
        )
        targets_role_mismatch = verify(targets=role_named_targets["text"])
        assert targets_role_mismatch.valid is False
        assert targets_role_mismatch.reason == "TUF_TARGETS_ROLE_MISMATCH"
        assert targets_role_mismatch.checks.targets_binding_verified is False

    def test_fails_closed_for_role_binding_threshold_expiry_and_pin_failures(self):
        repo = self.create_snapshot_repository()

        def verify(**overrides):
            kwargs = {
                "root": repo["root"]["text"],
                "snapshot": repo["snapshot"]["text"],
                "expected_root_sha256": repo["root"]["document_sha256"],
                "now": NOW,
            }
            kwargs.update(overrides)
            return verify_tuf_snapshot_metadata(**kwargs)

        bad_pin = verify(expected_root_sha256="0" * 64)
        assert bad_pin.valid is False
        assert bad_pin.reason == "TUF_ROOT_SHA256_MISMATCH"
        assert verify(expected_root_sha256="bad").reason == "TUF_ROOT_SHA256_INVALID"

        expired_root_repo = self.create_snapshot_repository(
            root_expires="2020-01-01T00:00:00Z"
        )
        expired_root = verify_tuf_snapshot_metadata(
            root=expired_root_repo["root"]["text"],
            snapshot=expired_root_repo["snapshot"]["text"],
            expected_root_sha256=expired_root_repo["root"]["document_sha256"],
            now=NOW,
        )
        assert expired_root.valid is False
        assert expired_root.reason == "TUF_ROOT_EXPIRED"

        legacy_root = create_root_document(
            root_keys=[generate_key("ed25519")],
            targets_keys=[generate_key("ecdsa")],
        )
        missing_role = verify_tuf_snapshot_metadata(
            root=legacy_root["text"],
            snapshot=repo["snapshot"]["text"],
            expected_root_sha256=legacy_root["document_sha256"],
            now=NOW,
        )
        assert missing_role.valid is False
        assert missing_role.reason == "TUF_SNAPSHOT_ROLE_NOT_CONFIGURED"
        assert missing_role.checks.snapshot_role_configured is False

        wrong_signer = verify(
            snapshot=create_snapshot_document(
                root=repo["root"],
                targets=repo["targets"],
                snapshot_keys=[repo["snapshot_key"]],
                signers=[generate_key("ed25519")],
            )["text"]
        )
        assert wrong_signer.reason == "TUF_THRESHOLD_NOT_MET"

        wrong_root = verify(
            snapshot=create_snapshot_document(
                root=repo["root"],
                targets=repo["targets"],
                snapshot_keys=[repo["snapshot_key"]],
                root_version=2,
            )["text"]
        )
        assert wrong_root.reason == "TUF_SNAPSHOT_ROOT_MISMATCH"

        expired = verify(
            snapshot=create_snapshot_document(
                root=repo["root"],
                targets=repo["targets"],
                snapshot_keys=[repo["snapshot_key"]],
                expires="2020-01-01T00:00:00Z",
            )["text"]
        )
        assert expired.reason == "TUF_METADATA_EXPIRED"

        short_root = self.create_snapshot_repository(
            root_expires="2034-03-01T00:00:00Z"
        )
        outlives = verify_tuf_snapshot_metadata(
            root=short_root["root"]["text"],
            snapshot=short_root["snapshot"]["text"],
            expected_root_sha256=short_root["root"]["document_sha256"],
            now=NOW,
        )
        assert outlives.valid is False
        assert outlives.reason == "TUF_SNAPSHOT_EXPIRY_INVALID"
        assert outlives.checks.snapshot_expiry_within_root is False


class TestVerifyTufTimestampMetadata:
    @staticmethod
    def create_timestamp_repository():
        root_key = generate_key("ecdsa")
        targets_key = generate_key("ed25519")
        snapshot_key = generate_key("ecdsa")
        timestamp_key = generate_key("ed25519")
        root = create_root_document(
            root_keys=[root_key],
            targets_keys=[targets_key],
            snapshot_keys=[snapshot_key],
            timestamp_keys=[timestamp_key],
        )
        targets = create_targets_document(root=root, targets_keys=[targets_key])
        snapshot = create_snapshot_document(
            root=root,
            targets=targets,
            snapshot_keys=[snapshot_key],
        )
        timestamp = create_timestamp_document(
            root=root,
            snapshot=snapshot,
            timestamp_keys=[timestamp_key],
        )
        return {
            "root_key": root_key,
            "targets_key": targets_key,
            "snapshot_key": snapshot_key,
            "timestamp_key": timestamp_key,
            "root": root,
            "targets": targets,
            "snapshot": snapshot,
            "timestamp": timestamp,
        }

    def test_verifies_pinned_timestamp_and_optional_snapshot_binding(self):
        repo = self.create_timestamp_repository()

        def verify(**overrides):
            kwargs = {
                "root": repo["root"]["text"],
                "timestamp": repo["timestamp"]["text"],
                "expected_root_sha256": repo["root"]["document_sha256"],
                "now": NOW,
            }
            kwargs.update(overrides)
            return verify_tuf_timestamp_metadata(**kwargs)

        result = verify()
        assert isinstance(result, TufTimestampVerification)
        assert isinstance(result.checks, TufTimestampChecks)
        assert result.valid is True
        assert result.role == "timestamp"
        assert result.reason == "verified"
        assert result.repository_id == REPOSITORY_ID
        assert result.version == 1
        assert result.root_version == 1
        assert result.root_sha256 == repo["root"]["document_sha256"]
        assert result.document_sha256 == repo["timestamp"]["document_sha256"]
        assert result.threshold == 1
        assert result.valid_signature_count == 1
        assert result.checks.root_sha256_matches is True
        assert result.checks.root_threshold_verified is True
        assert result.checks.root_not_expired is True
        assert result.checks.timestamp_role_configured is True
        assert result.checks.timestamp_threshold_verified is True
        assert result.checks.root_binding_verified is True
        assert result.checks.timestamp_expiry_within_root is True
        assert result.checks.timestamp_expiry_within_snapshot is None
        assert result.checks.snapshot_binding_verified is None
        assert result.checks.not_expired is True
        assert result.checks.version_progression_verified is None

        bound = verify(snapshot=repo["snapshot"]["text"])
        assert bound.valid is True
        assert bound.checks.timestamp_expiry_within_snapshot is True
        assert bound.checks.snapshot_binding_verified is True

        other_snapshot = create_snapshot_document(
            root=repo["root"],
            targets=repo["targets"],
            version=2,
            snapshot_keys=[repo["snapshot_key"]],
        )
        mismatch = verify(snapshot=other_snapshot["text"])
        assert mismatch.valid is False
        assert mismatch.reason == "TUF_TIMESTAMP_SNAPSHOT_MISMATCH"
        assert mismatch.checks.snapshot_binding_verified is False

        early_snapshot = create_snapshot_document(
            root=repo["root"],
            targets=repo["targets"],
            snapshot_keys=[repo["snapshot_key"]],
            expires="2033-12-01T00:00:00Z",
        )
        early_timestamp = create_timestamp_document(
            root=repo["root"],
            snapshot=early_snapshot,
            timestamp_keys=[repo["timestamp_key"]],
        )
        outlives = verify(
            timestamp=early_timestamp["text"],
            snapshot=early_snapshot["text"],
        )
        assert outlives.valid is False
        assert outlives.reason == "TUF_TIMESTAMP_EXPIRY_INVALID"
        assert outlives.checks.timestamp_expiry_within_snapshot is False

        timestamp_v2 = create_timestamp_document(
            root=repo["root"],
            snapshot=repo["snapshot"],
            version=2,
            timestamp_keys=[repo["timestamp_key"]],
        )
        progressed = verify(
            timestamp=timestamp_v2["text"],
            previous_timestamp=repo["timestamp"]["text"],
        )
        assert progressed.valid is True
        assert progressed.version == 2
        assert progressed.checks.version_progression_verified is True

        rollback = verify(previous_timestamp=repo["timestamp"]["text"])
        assert rollback.valid is False
        assert rollback.reason == "TUF_VERSION_ROLLBACK"
        assert rollback.checks.version_progression_verified is False

    def test_fails_closed_for_role_binding_threshold_expiry_and_pin_failures(self):
        repo = self.create_timestamp_repository()

        def verify(**overrides):
            kwargs = {
                "root": repo["root"]["text"],
                "timestamp": repo["timestamp"]["text"],
                "expected_root_sha256": repo["root"]["document_sha256"],
                "now": NOW,
            }
            kwargs.update(overrides)
            return verify_tuf_timestamp_metadata(**kwargs)

        bad_pin = verify(expected_root_sha256="0" * 64)
        assert bad_pin.reason == "TUF_ROOT_SHA256_MISMATCH"
        assert verify(expected_root_sha256="bad").reason == "TUF_ROOT_SHA256_INVALID"

        expired_root_repo = self.create_timestamp_repository()
        expired_root = create_root_document(
            expires="2020-01-01T00:00:00Z",
            root_keys=[expired_root_repo["root_key"]],
            targets_keys=[expired_root_repo["targets_key"]],
            snapshot_keys=[expired_root_repo["snapshot_key"]],
            timestamp_keys=[expired_root_repo["timestamp_key"]],
        )
        expired_root_result = verify_tuf_timestamp_metadata(
            root=expired_root["text"],
            timestamp=expired_root_repo["timestamp"]["text"],
            expected_root_sha256=expired_root["document_sha256"],
            now=NOW,
        )
        assert expired_root_result.valid is False
        assert expired_root_result.reason == "TUF_ROOT_EXPIRED"

        short_root = create_root_document(
            expires="2033-12-15T00:00:00Z",
            root_keys=[expired_root_repo["root_key"]],
            targets_keys=[expired_root_repo["targets_key"]],
            snapshot_keys=[expired_root_repo["snapshot_key"]],
            timestamp_keys=[expired_root_repo["timestamp_key"]],
        )
        short_targets = create_targets_document(
            root=short_root, targets_keys=[expired_root_repo["targets_key"]]
        )
        short_snapshot = create_snapshot_document(
            root=short_root,
            targets=short_targets,
            snapshot_keys=[expired_root_repo["snapshot_key"]],
        )
        short_timestamp = create_timestamp_document(
            root=short_root,
            snapshot=short_snapshot,
            timestamp_keys=[expired_root_repo["timestamp_key"]],
        )
        outlives_root = verify_tuf_timestamp_metadata(
            root=short_root["text"],
            timestamp=short_timestamp["text"],
            expected_root_sha256=short_root["document_sha256"],
            now=NOW,
        )
        assert outlives_root.valid is False
        assert outlives_root.reason == "TUF_TIMESTAMP_EXPIRY_INVALID"
        assert outlives_root.checks.timestamp_expiry_within_root is False

        legacy_root = create_root_document(
            root_keys=[generate_key("ed25519")],
            targets_keys=[generate_key("ed25519")],
        )
        missing_role = verify_tuf_timestamp_metadata(
            root=legacy_root["text"],
            timestamp=repo["timestamp"]["text"],
            expected_root_sha256=legacy_root["document_sha256"],
            now=NOW,
        )
        assert missing_role.valid is False
        assert missing_role.reason == "TUF_TIMESTAMP_ROLE_NOT_CONFIGURED"
        assert missing_role.checks.timestamp_role_configured is False

        wrong_signer = verify(
            timestamp=create_timestamp_document(
                root=repo["root"],
                snapshot=repo["snapshot"],
                timestamp_keys=[repo["timestamp_key"]],
                signers=[generate_key("ed25519")],
            )["text"]
        )
        assert wrong_signer.reason == "TUF_THRESHOLD_NOT_MET"

        wrong_root = verify(
            timestamp=create_timestamp_document(
                root=repo["root"],
                snapshot=repo["snapshot"],
                timestamp_keys=[repo["timestamp_key"]],
                root_sha256="0" * 64,
            )["text"]
        )
        assert wrong_root.reason == "TUF_TIMESTAMP_ROOT_MISMATCH"

        expired = verify(
            timestamp=create_timestamp_document(
                root=repo["root"],
                snapshot=repo["snapshot"],
                timestamp_keys=[repo["timestamp_key"]],
                expires="2020-01-01T00:00:00Z",
            )["text"]
        )
        assert expired.reason == "TUF_METADATA_EXPIRED"


class TestFetchTufVerifiedMetadata:
    @staticmethod
    def create_sync_repository(
        base_url: str,
        *,
        consistent_snapshot: bool = True,
        with_chain: bool = True,
        with_delegated: bool = False,
    ) -> dict[str, Any]:
        root_key = generate_key("ed25519")
        targets_key = generate_key("ecdsa")
        snapshot_key = generate_key("ed25519")
        timestamp_key = generate_key("ecdsa")
        mirrors_key = generate_key("ed25519")
        delegated_key = generate_key("ed25519")
        delegated_key_id = key_id(delegated_key.key)
        root = create_root_document(
            consistent_snapshot=True if consistent_snapshot else None,
            root_keys=[root_key],
            targets_keys=[targets_key],
            snapshot_keys=[snapshot_key] if with_chain else None,
            timestamp_keys=[timestamp_key] if with_chain else None,
            mirrors_keys=[mirrors_key],
        )
        delegations = (
            {
                "keys": {delegated_key_id: delegated_key.key},
                "roles": [
                    {
                        "name": "skill-targets",
                        "keyids": [delegated_key_id],
                        "threshold": 1,
                        "terminating": False,
                        "paths": ["skill-*.json"],
                    }
                ],
            }
            if with_delegated
            else None
        )
        targets = create_targets_document(
            root=root,
            targets_keys=[targets_key],
            targets={} if with_delegated else None,
            delegations=delegations,
        )
        delegated = (
            create_targets_document(
                root=root,
                targets_keys=[delegated_key],
                version=2,
                role_name="skill-targets",
                targets={"skill-publication.json": make_target()},
            )
            if with_delegated
            else None
        )
        snapshot = (
            create_snapshot_document(
                root=root,
                targets=targets,
                snapshot_keys=[snapshot_key],
                delegated={"skill-targets": delegated} if delegated is not None else None,
            )
            if with_chain
            else None
        )
        timestamp = (
            create_timestamp_document(
                root=root,
                snapshot=snapshot,
                timestamp_keys=[timestamp_key],
            )
            if with_chain and snapshot is not None
            else None
        )
        mirrors = create_mirrors_document(
            root=root,
            mirrors_keys=[mirrors_key],
            mirrors=[
                make_mirror_entry(
                    urlbase=f"{base_url}/m",
                    metapath="meta/",
                    targetspath="targets/",
                    metacontent=["*.json"],
                    targetscontent=["*.json"],
                )
            ],
        )
        return {
            "root_key": root_key,
            "targets_key": targets_key,
            "snapshot_key": snapshot_key,
            "timestamp_key": timestamp_key,
            "mirrors_key": mirrors_key,
            "delegated_key": delegated_key,
            "root": root,
            "targets": targets,
            "delegated": delegated,
            "snapshot": snapshot,
            "timestamp": timestamp,
            "mirrors": mirrors,
        }

    @staticmethod
    def set_chain_routes(routes: dict[str, tuple[Any, ...]], repo: dict[str, Any]) -> None:
        positions = {
            "timestamp": "/m/meta/timestamp.json",
            "snapshot": "/m/meta/1.snapshot.json" if repo["snapshot"] else None,
            "targets": "/m/meta/1.targets.json",
        }
        for key, path in positions.items():
            if path is not None:
                routes[path] = (200, {}, repo[key]["text"].encode("utf-8"), 0.0)

        delegated = repo.get("delegated")
        if delegated is not None:
            routes["/m/meta/2.skill-targets.json"] = (
                200,
                {},
                delegated["text"].encode("utf-8"),
                0.0,
            )

    def test_fetches_and_verifies_consistent_snapshot_bundle_with_delegated_role(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_sync_repository(
                base_url, consistent_snapshot=True, with_delegated=True
            )
            self.set_chain_routes(routes, repo)
            routes["/m/meta/timestamp.json"] = (
                200,
                {},
                repo["timestamp"]["text"].encode("utf-8"),
                0.0,
            )
            routes["/m/meta/1.snapshot.json"] = (
                200,
                {},
                repo["snapshot"]["text"].encode("utf-8"),
                0.0,
            )
            routes["/m/meta/1.targets.json"] = (
                200,
                {},
                repo["targets"]["text"].encode("utf-8"),
                0.0,
            )
            routes["/m/meta/2.skill-targets.json"] = (
                200,
                {},
                repo["delegated"]["text"].encode("utf-8"),
                0.0,
            )
            result = fetch_tuf_verified_metadata(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                now=NOW,
            )
            assert isinstance(result, TufMetadataSyncResult)
            assert result.valid is True
            assert result.reason == "synced"
            assert result.root_sha256 == repo["root"]["document_sha256"]
            assert result.root_version == 1
            assert result.repository_id == REPOSITORY_ID
            assert result.consistent_snapshot is True
            assert isinstance(result.timestamp, TufSyncedMetadataDocument)
            assert result.timestamp.path == "timestamp.json"
            assert result.timestamp.url == f"{base_url}/m/meta/timestamp.json"
            assert result.timestamp.sha256 == repo["timestamp"]["document_sha256"]
            assert result.timestamp.bytes == repo["timestamp"]["text"].encode("utf-8")
            assert result.snapshot is not None
            assert result.snapshot.path == "1.snapshot.json"
            assert result.snapshot.sha256 == repo["snapshot"]["document_sha256"]
            assert result.targets is not None
            assert result.targets.path == "1.targets.json"
            assert result.targets.sha256 == repo["targets"]["document_sha256"]
            assert result.delegated is not None
            assert result.delegated["skill-targets"].path == "2.skill-targets.json"
            assert (
                result.delegated["skill-targets"].sha256
                == repo["delegated"]["document_sha256"]
            )
            assert result.verification is not None
            assert result.verification.valid is True
            assert len(result.verification.delegated_roles) == 1
            assert result.verification.delegated_roles[0].role_name == "skill-targets"
            assert result.verification.delegated_roles[0].version == 2
            assert len(result.attempts) == 4
            assert hits == [
                "/m/meta/timestamp.json",
                "/m/meta/1.snapshot.json",
                "/m/meta/1.targets.json",
                "/m/meta/2.skill-targets.json",
            ]

    def test_syncs_legacy_targets_and_checks_previous_progression(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_sync_repository(
                base_url, consistent_snapshot=False, with_chain=False
            )
            targets_v1 = create_targets_document(
                root=repo["root"], targets_keys=[repo["targets_key"]], version=1
            )
            targets_v2 = create_targets_document(
                root=repo["root"], targets_keys=[repo["targets_key"]], version=2
            )
            routes["/m/meta/targets.json"] = (
                200,
                {},
                targets_v2["text"].encode("utf-8"),
                0.0,
            )
            result = fetch_tuf_verified_metadata(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                previous_targets=targets_v1["text"],
                now=NOW,
            )
            assert result.valid is True
            assert result.reason == "synced"
            assert result.consistent_snapshot is False
            assert result.timestamp is None
            assert result.snapshot is None
            assert result.delegated is None
            assert result.targets is not None
            assert result.targets.path == "targets.json"
            assert result.verification is not None
            assert result.verification.valid is True
            assert result.verification.version == 2
            assert hits == ["/m/meta/targets.json"]

            rollback = fetch_tuf_verified_metadata(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                previous_targets=targets_v2["text"],
                now=NOW,
            )
            assert rollback.valid is False
            assert rollback.reason == "TUF_VERSION_ROLLBACK"
            assert rollback.verification is not None
            assert rollback.verification.reason == "TUF_VERSION_ROLLBACK"

    def test_fails_closed_for_root_options_fetch_tamper_progression_and_timeout(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_sync_repository(base_url, consistent_snapshot=True)
            no_chain = self.create_sync_repository(
                base_url, consistent_snapshot=True, with_chain=False
            )
            self.set_chain_routes(routes, repo)

            def run(**overrides):
                kwargs = {
                    "root": repo["root"]["text"],
                    "mirrors": repo["mirrors"]["text"],
                    "expected_root_sha256": repo["root"]["document_sha256"],
                    "now": NOW,
                }
                kwargs.update(overrides)
                return fetch_tuf_verified_metadata(**kwargs)

            bad_root = run(expected_root_sha256="0" * 64)
            assert bad_root.valid is False
            assert bad_root.reason == "TUF_ROOT_SHA256_MISMATCH"
            assert bad_root.attempts == ()
            assert hits == []

            invalid_options = run(max_bytes=0)
            assert invalid_options.valid is False
            assert invalid_options.reason == "TUF_METADATA_SYNC_INVALID"
            assert hits == []
            assert run(timeout_ms=60_001).reason == "TUF_METADATA_SYNC_INVALID"
            assert hits == []

            no_chain_result = fetch_tuf_verified_metadata(
                root=no_chain["root"]["text"],
                mirrors=no_chain["mirrors"]["text"],
                expected_root_sha256=no_chain["root"]["document_sha256"],
                now=NOW,
            )
            assert no_chain_result.valid is False
            assert no_chain_result.reason == "TUF_METADATA_SYNC_REQUIRES_SNAPSHOT_ROLES"
            assert hits == []

            rollback = run(previous_timestamp=repo["timestamp"]["text"])
            assert rollback.valid is False
            assert rollback.reason == "TUF_VERSION_ROLLBACK"
            assert rollback.failed_path == "timestamp.json"

            hits.clear()
            success = run()
            assert success.valid is True
            assert hits == [
                "/m/meta/timestamp.json",
                "/m/meta/1.snapshot.json",
                "/m/meta/1.targets.json",
            ]

        routes = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_sync_repository(base_url, consistent_snapshot=True)
            self.set_chain_routes(routes, repo)
            del routes["/m/meta/1.targets.json"]
            missing = fetch_tuf_verified_metadata(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                now=NOW,
            )
            assert missing.valid is False
            assert missing.reason == "TUF_MIRROR_FETCH_FAILED"
            assert missing.failed_path == "1.targets.json"
            assert missing.timestamp is None
            assert [attempt.reason for attempt in missing.attempts] == [
                "fetched",
                "fetched",
                "TUF_MIRROR_FETCH_HTTP_STATUS",
            ]

        routes = {}
        with local_mirror_server(routes) as (base_url, _hits):
            repo = self.create_sync_repository(base_url, consistent_snapshot=True)
            self.set_chain_routes(routes, repo)
            tampered_text = repo["targets"]["text"].replace(
                '"version": 1', '"version": 2'
            )
            assert len(tampered_text.encode("utf-8")) == len(
                repo["targets"]["text"].encode("utf-8")
            )
            routes["/m/meta/1.targets.json"] = (
                200,
                {},
                tampered_text.encode("utf-8"),
                0.0,
            )
            tampered_result = fetch_tuf_verified_metadata(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                now=NOW,
            )
            assert tampered_result.valid is False
            assert tampered_result.reason == "TUF_MIRROR_FETCH_FAILED"
            assert tampered_result.failed_path == "1.targets.json"
            assert tampered_result.verification is None
            assert [attempt.reason for attempt in tampered_result.attempts] == [
                "fetched",
                "fetched",
                "TUF_MIRROR_FETCH_DIGEST_MISMATCH",
            ]

        routes = {}
        with local_mirror_server(routes) as (base_url, _hits):
            repo = self.create_sync_repository(base_url, consistent_snapshot=True)
            self.set_chain_routes(routes, repo)
            routes["/m/meta/timestamp.json"] = (
                200,
                {},
                repo["timestamp"]["text"].encode("utf-8"),
                0.3,
            )
            timeout = fetch_tuf_verified_metadata(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                timeout_ms=30,
                now=NOW,
            )
            assert timeout.valid is False
            assert timeout.reason == "TUF_MIRROR_FETCH_FAILED"
            assert timeout.failed_path == "timestamp.json"
            assert timeout.attempts[0].reason == "TUF_MIRROR_FETCH_TIMEOUT"

        import signet_registry as package

        for name in ("TufMetadataSyncResult", "TufSyncedMetadataDocument"):
            assert name in package.__all__
        assert "fetch_tuf_verified_metadata" in package.__all__

    def test_syncs_chain_enabled_legacy_layout(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_sync_repository(
                base_url, consistent_snapshot=False, with_chain=True
            )
            routes["/m/meta/timestamp.json"] = (
                200,
                {},
                repo["timestamp"]["text"].encode("utf-8"),
                0.0,
            )
            routes["/m/meta/snapshot.json"] = (
                200,
                {},
                repo["snapshot"]["text"].encode("utf-8"),
                0.0,
            )
            routes["/m/meta/targets.json"] = (
                200,
                {},
                repo["targets"]["text"].encode("utf-8"),
                0.0,
            )
            result = fetch_tuf_verified_metadata(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                now=NOW,
            )
            assert result.valid is True
            assert result.consistent_snapshot is False
            assert result.timestamp is not None
            assert result.timestamp.path == "timestamp.json"
            assert result.snapshot is not None
            assert result.snapshot.path == "snapshot.json"
            assert result.targets is not None
            assert result.targets.path == "targets.json"
            assert hits == [
                "/m/meta/timestamp.json",
                "/m/meta/snapshot.json",
                "/m/meta/targets.json",
            ]

    def test_uses_signed_digests_for_mirror_failover(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_sync_repository(base_url, consistent_snapshot=True)
            mirrors = create_mirrors_document(
                root=repo["root"],
                mirrors_keys=[repo["mirrors_key"]],
                mirrors=[
                    make_mirror_entry(
                        urlbase=f"{base_url}/a",
                        metapath="meta/",
                        targetspath="targets/",
                        metacontent=["*.json"],
                        targetscontent=["*.json"],
                    ),
                    make_mirror_entry(
                        urlbase=f"{base_url}/b",
                        metapath="meta/",
                        targetspath="targets/",
                        metacontent=["*.json"],
                        targetscontent=["*.json"],
                    ),
                ],
            )
            tampered_text = repo["targets"]["text"].replace(
                '"version": 1', '"version": 2'
            )
            routes["/a/meta/timestamp.json"] = (
                200,
                {},
                repo["timestamp"]["text"].encode("utf-8"),
                0.0,
            )
            routes["/a/meta/1.snapshot.json"] = (
                200,
                {},
                repo["snapshot"]["text"].encode("utf-8"),
                0.0,
            )
            routes["/a/meta/1.targets.json"] = (
                200,
                {},
                tampered_text.encode("utf-8"),
                0.0,
            )
            routes["/b/meta/1.targets.json"] = (
                200,
                {},
                repo["targets"]["text"].encode("utf-8"),
                0.0,
            )
            result = fetch_tuf_verified_metadata(
                root=repo["root"]["text"],
                mirrors=mirrors["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                now=NOW,
            )
            assert result.valid is True
            assert result.targets is not None
            assert result.targets.url == f"{base_url}/b/meta/1.targets.json"
            assert hits == [
                "/a/meta/timestamp.json",
                "/a/meta/1.snapshot.json",
                "/a/meta/1.targets.json",
                "/b/meta/1.targets.json",
            ]
            assert any(
                attempt.reason == "TUF_MIRROR_FETCH_DIGEST_MISMATCH"
                for attempt in result.attempts
            )

    def test_creates_serializes_and_parses_client_state(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, _hits):
            repo = self.create_sync_repository(
                base_url, consistent_snapshot=True, with_delegated=True
            )
            self.set_chain_routes(routes, repo)
            sync = fetch_tuf_verified_metadata(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                now=NOW,
            )
            assert sync.valid is True
            state = create_tuf_client_state(sync)
            assert isinstance(state, TufClientState)
            assert state.state_version == 1
            assert state.repository_id == REPOSITORY_ID
            assert state.root_sha256 == repo["root"]["document_sha256"]
            assert state.root_version == 1
            assert state.consistent_snapshot is True
            assert isinstance(state.targets, TufClientStateEntry)
            assert state.timestamp is not None and state.timestamp.version == 1
            assert state.snapshot is not None and state.snapshot.version == 1
            assert state.targets.version == 1
            assert state.delegated is not None
            assert state.delegated["skill-targets"].version == 2
            serialized = serialize_tuf_client_state(state)
            assert serialized.endswith("\n")
            assert parse_tuf_client_state(serialized) == state
            assert parse_tuf_client_state(serialized.encode("utf-8")) == state
            previous = tuf_client_state_previous_inputs(state)
            assert previous["previous_targets"] == repo["targets"]["text"].encode("utf-8")
            assert previous["previous_timestamp"] == repo["timestamp"]["text"].encode("utf-8")
            assert previous["previous_snapshot"] == repo["snapshot"]["text"].encode("utf-8")
            assert (
                previous["previous_delegated_roles"]["skill-targets"]
                == repo["delegated"]["text"].encode("utf-8")
            )

        routes = {}
        with local_mirror_server(routes) as (base_url, _hits):
            legacy_repo = self.create_sync_repository(
                base_url, consistent_snapshot=False, with_chain=False
            )
            routes["/m/meta/targets.json"] = (
                200,
                {},
                legacy_repo["targets"]["text"].encode("utf-8"),
                0.0,
            )
            legacy_sync = fetch_tuf_verified_metadata(
                root=legacy_repo["root"]["text"],
                mirrors=legacy_repo["mirrors"]["text"],
                expected_root_sha256=legacy_repo["root"]["document_sha256"],
                now=NOW,
            )
            legacy_state = create_tuf_client_state(legacy_sync)
            assert legacy_state.consistent_snapshot is False
            assert legacy_state.timestamp is None
            assert legacy_state.snapshot is None
            assert legacy_state.delegated is None
            assert parse_tuf_client_state(serialize_tuf_client_state(legacy_state)) == legacy_state
            assert "previous_timestamp" not in tuf_client_state_previous_inputs(legacy_state)

        routes = {}
        with local_mirror_server(routes) as (base_url, _hits):
            legacy_chain_repo = self.create_sync_repository(
                base_url,
                consistent_snapshot=False,
                with_chain=True,
                with_delegated=True,
            )
            routes["/m/meta/timestamp.json"] = (
                200,
                {},
                legacy_chain_repo["timestamp"]["text"].encode("utf-8"),
                0.0,
            )
            routes["/m/meta/snapshot.json"] = (
                200,
                {},
                legacy_chain_repo["snapshot"]["text"].encode("utf-8"),
                0.0,
            )
            routes["/m/meta/targets.json"] = (
                200,
                {},
                legacy_chain_repo["targets"]["text"].encode("utf-8"),
                0.0,
            )
            routes["/m/meta/skill-targets.json"] = (
                200,
                {},
                legacy_chain_repo["delegated"]["text"].encode("utf-8"),
                0.0,
            )
            legacy_chain_sync = fetch_tuf_verified_metadata(
                root=legacy_chain_repo["root"]["text"],
                mirrors=legacy_chain_repo["mirrors"]["text"],
                expected_root_sha256=legacy_chain_repo["root"]["document_sha256"],
                now=NOW,
            )
            assert legacy_chain_sync.valid is True
            legacy_chain_state = create_tuf_client_state(legacy_chain_sync)
            assert legacy_chain_state.consistent_snapshot is False
            assert legacy_chain_state.timestamp is not None
            assert legacy_chain_state.snapshot is not None
            assert legacy_chain_state.delegated is not None
            assert legacy_chain_state.delegated["skill-targets"].version == 2
            assert (
                parse_tuf_client_state(serialize_tuf_client_state(legacy_chain_state))
                == legacy_chain_state
            )
            assert "previous_timestamp" in tuf_client_state_previous_inputs(legacy_chain_state)

        routes = {}
        with local_mirror_server(routes) as (base_url, _hits):
            legacy_chain_no_delegated_repo = self.create_sync_repository(
                base_url, consistent_snapshot=False, with_chain=True
            )
            routes["/m/meta/timestamp.json"] = (
                200,
                {},
                legacy_chain_no_delegated_repo["timestamp"]["text"].encode("utf-8"),
                0.0,
            )
            routes["/m/meta/snapshot.json"] = (
                200,
                {},
                legacy_chain_no_delegated_repo["snapshot"]["text"].encode("utf-8"),
                0.0,
            )
            routes["/m/meta/targets.json"] = (
                200,
                {},
                legacy_chain_no_delegated_repo["targets"]["text"].encode("utf-8"),
                0.0,
            )
            legacy_chain_no_delegated_sync = fetch_tuf_verified_metadata(
                root=legacy_chain_no_delegated_repo["root"]["text"],
                mirrors=legacy_chain_no_delegated_repo["mirrors"]["text"],
                expected_root_sha256=legacy_chain_no_delegated_repo["root"]["document_sha256"],
                now=NOW,
            )
            assert legacy_chain_no_delegated_sync.valid is True
            legacy_chain_no_delegated_state = create_tuf_client_state(
                legacy_chain_no_delegated_sync
            )
            assert legacy_chain_no_delegated_state.consistent_snapshot is False
            assert legacy_chain_no_delegated_state.timestamp is not None
            assert legacy_chain_no_delegated_state.snapshot is not None
            assert legacy_chain_no_delegated_state.delegated is None
            assert (
                parse_tuf_client_state(
                    serialize_tuf_client_state(legacy_chain_no_delegated_state)
                )
                == legacy_chain_no_delegated_state
            )

        with pytest.raises(TufClientStateError):
            create_tuf_client_state(TufMetadataSyncResult(valid=False, reason="x", root_sha256=""))
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state("{not-json")
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(b"\xff")
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(123)  # type: ignore[arg-type]
        payload = json.loads(serialized)
        payload["targets"]["sha256"] = "0" * 64
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(json.dumps(payload))
        payload = json.loads(serialized)
        del payload["snapshot"]
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(json.dumps(payload))
        payload = json.loads(serialized)
        payload["unexpected"] = True
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(json.dumps(payload))
        payload = json.loads(serialized)
        payload["snapshot"]["version"] = 2
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(json.dumps(payload))
        payload = json.loads(serialized)
        del payload["timestamp"]
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(json.dumps(payload))
        for field in ("timestamp", "snapshot", "delegated"):
            payload = json.loads(serialized)
            payload[field] = None
            with pytest.raises(TufClientStateError):
                parse_tuf_client_state(json.dumps(payload))
        payload = json.loads(serialized)
        payload["root_version"] = 10**100
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(json.dumps(payload))
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(
                serialized.replace('"root_version": 1', '"root_version": NaN', 1)
            )
        payload = json.loads(serialized)
        payload["root_sha256"] = "0" * 64
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(json.dumps(payload))
        payload = json.loads(serialized)
        payload["targets"]["unexpected"] = True
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(json.dumps(payload))
        payload = json.loads(serialized)
        payload["targets"]["length"] += 1
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(json.dumps(payload))

        import signet_registry as package

        for name in (
            "TufClientState",
            "TufClientStateEntry",
            "TufClientStateError",
            "TufClientStateVerification",
            "TufClientStateVerificationChecks",
            "create_tuf_client_state",
            "parse_tuf_client_state",
            "serialize_tuf_client_state",
            "tuf_client_state_previous_inputs",
            "verify_tuf_client_state",
        ):
            assert name in package.__all__


    def test_client_state_rejects_tampered_bindings_and_redelegation_mismatch(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, _hits):
            repo = self.create_sync_repository(
                base_url, consistent_snapshot=True, with_delegated=True
            )
            self.set_chain_routes(routes, repo)
            sync = fetch_tuf_verified_metadata(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                now=NOW,
            )
            assert sync.valid is True
            serialized = serialize_tuf_client_state(create_tuf_client_state(sync))

        def clone() -> dict[str, Any]:
            return json.loads(serialized)

        def update_entry(
            document: dict[str, Any],
            key: str,
            mutate: Any,
        ) -> None:
            entry = (
                document["delegated"]["skill-targets"]
                if key == "delegated"
                else document[key]
            )
            parsed = json.loads(entry["text"])
            mutate(parsed["signed"])
            text = json.dumps(parsed, indent=2)
            content = text.encode("utf-8")
            entry["text"] = text
            entry["length"] = len(content)
            entry["sha256"] = hashlib.sha256(content).hexdigest()

        for case in ("timestamp_snapshot", "snapshot_targets", "timestamp_expiry"):
            payload = clone()
            if case == "timestamp_snapshot":
                update_entry(
                    payload,
                    "timestamp",
                    lambda signed: signed["meta"]["snapshot.json"].__setitem__("version", 2),
                )
            elif case == "snapshot_targets":
                update_entry(
                    payload,
                    "snapshot",
                    lambda signed: signed["meta"]["targets.json"].__setitem__("version", 2),
                )
            else:
                def mutate_timestamp(signed: dict[str, Any]) -> None:
                    signed["expires"] = "2035-01-01T00:00:00Z"
                update_entry(payload, "timestamp", mutate_timestamp)
                payload["timestamp"]["expires"] = "2035-01-01T00:00:00Z"
            with pytest.raises(TufClientStateError):
                parse_tuf_client_state(json.dumps(payload))

        payload = clone()
        update_entry(
            payload,
            "snapshot",
            lambda signed: signed["meta"]["skill-targets.json"].__setitem__("version", 3),
        )
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(json.dumps(payload))

        payload = clone()
        update_entry(
            payload,
            "delegated",
            lambda signed: signed["signet"].__setitem__("role_name", "other-role"),
        )
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(json.dumps(payload))

        payload = clone()
        update_entry(
            payload,
            "targets",
            lambda signed: signed["signet"].__setitem__("role_name", "skill-targets"),
        )
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(json.dumps(payload))

        payload = clone()
        update_entry(
            payload,
            "delegated",
            lambda signed: signed["signet"].__setitem__("root_sha256", "0" * 64),
        )
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(json.dumps(payload))

        payload = clone()
        update_entry(payload, "targets", lambda signed: signed.pop("delegations", None))
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(json.dumps(payload))

        payload = clone()
        del payload["timestamp"]
        del payload["snapshot"]
        payload["consistent_snapshot"] = False
        with pytest.raises(TufClientStateError):
            parse_tuf_client_state(json.dumps(payload))


    def test_reauthenticates_persisted_client_state_against_pinned_root(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, _hits):
            repo = self.create_sync_repository(
                base_url, consistent_snapshot=True, with_delegated=True
            )
            self.set_chain_routes(routes, repo)
            sync = fetch_tuf_verified_metadata(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                now=NOW,
            )
            assert sync.valid is True
            state = create_tuf_client_state(sync)
            serialized = serialize_tuf_client_state(state)

        result = verify_tuf_client_state(
            state=serialized,
            root=repo["root"]["text"],
            expected_root_sha256=repo["root"]["document_sha256"],
            now=NOW,
        )
        assert isinstance(result, TufClientStateVerification)
        assert isinstance(result.checks, TufClientStateVerificationChecks)
        assert result.valid is True
        assert result.reason == "verified"
        assert result.state_version == 1
        assert result.repository_id == REPOSITORY_ID
        assert result.root_sha256 == repo["root"]["document_sha256"]
        assert result.root_version == 1
        assert result.consistent_snapshot is True
        assert result.checks.state_valid is True
        assert result.checks.root_sha256_matches_pin is True
        assert result.checks.state_root_sha256_matches is True
        assert result.checks.state_root_version_matches is True
        assert result.checks.state_repository_id_matches is True
        assert result.checks.state_consistent_snapshot_matches is True
        assert result.checks.metadata_verified is True
        assert result.chain is not None
        assert result.chain.valid is True
        assert result.chain.checks.delegated_roles_verified is True

        parsed_state = verify_tuf_client_state(
            state=state,
            root=repo["root"]["text"].encode("utf-8"),
            expected_root_sha256=repo["root"]["document_sha256"],
            now=NOW,
        )
        assert parsed_state.valid is True
        mapping_state = verify_tuf_client_state(
            state=json.loads(serialized),
            root=repo["root"]["text"],
            expected_root_sha256=repo["root"]["document_sha256"],
            now=NOW,
        )
        assert mapping_state.valid is True

        pin_mismatch = verify_tuf_client_state(
            state=serialized,
            root=repo["root"]["text"],
            expected_root_sha256="cd" * 32,
            now=NOW,
        )
        assert pin_mismatch.valid is False
        assert pin_mismatch.reason == "TUF_ROOT_SHA256_MISMATCH"
        assert pin_mismatch.checks.state_valid is True
        assert pin_mismatch.checks.root_sha256_matches_pin is False
        assert pin_mismatch.checks.metadata_verified is False

        other_routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(other_routes) as (other_base, _other_hits):
            other = self.create_sync_repository(other_base, consistent_snapshot=True)
        context_mismatch = verify_tuf_client_state(
            state=serialized,
            root=other["root"]["text"],
            expected_root_sha256=other["root"]["document_sha256"],
            now=NOW,
        )
        assert context_mismatch.valid is False
        assert context_mismatch.reason == "TUF_CLIENT_STATE_INVALID"
        assert context_mismatch.checks.state_valid is True
        assert context_mismatch.checks.root_sha256_matches_pin is True
        assert context_mismatch.checks.state_root_sha256_matches is False
        assert context_mismatch.checks.metadata_verified is False

        expired = verify_tuf_client_state(
            state=serialized,
            root=repo["root"]["text"],
            expected_root_sha256=repo["root"]["document_sha256"],
            now=ROOT_EXPIRES,
        )
        assert expired.valid is False
        assert expired.reason == "TUF_ROOT_EXPIRED"
        assert expired.checks.metadata_verified is False
        assert expired.chain is not None
        assert expired.chain.valid is False
        assert expired.chain.reason == "TUF_ROOT_EXPIRED"

        invalid_state = verify_tuf_client_state(
            state="{not-json",
            root=repo["root"]["text"],
            expected_root_sha256=repo["root"]["document_sha256"],
            now=NOW,
        )
        assert invalid_state.valid is False
        assert invalid_state.reason == "TUF_CLIENT_STATE_INVALID"
        assert invalid_state.checks.state_valid is False

        invalid_pin = verify_tuf_client_state(
            state=serialized,
            root=repo["root"]["text"],
            expected_root_sha256="not-a-sha",
            now=NOW,
        )
        assert invalid_pin.valid is False
        assert invalid_pin.reason == "TUF_ROOT_SHA256_INVALID"
        assert invalid_pin.checks.state_valid is True

        legacy_routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(legacy_routes) as (legacy_base, _legacy_hits):
            legacy_repo = self.create_sync_repository(
                legacy_base, consistent_snapshot=False, with_chain=False
            )
            legacy_routes["/m/meta/targets.json"] = (
                200,
                {},
                legacy_repo["targets"]["text"].encode("utf-8"),
                0.0,
            )
            legacy_sync = fetch_tuf_verified_metadata(
                root=legacy_repo["root"]["text"],
                mirrors=legacy_repo["mirrors"]["text"],
                expected_root_sha256=legacy_repo["root"]["document_sha256"],
                now=NOW,
            )
            legacy_state = serialize_tuf_client_state(create_tuf_client_state(legacy_sync))
        legacy = verify_tuf_client_state(
            state=legacy_state,
            root=legacy_repo["root"]["text"],
            expected_root_sha256=legacy_repo["root"]["document_sha256"],
            now=NOW,
        )
        assert legacy.valid is True
        assert legacy.reason == "verified"
        assert legacy.consistent_snapshot is False
        assert legacy.checks.metadata_verified is True

        wrong_repository = verify_tuf_client_state(
            state=legacy_state,
            root=legacy_repo["root"]["text"],
            expected_root_sha256=legacy_repo["root"]["document_sha256"],
            repository_id="other-repository",
            now=NOW,
        )
        assert wrong_repository.valid is False
        assert wrong_repository.checks.state_valid is True
        assert wrong_repository.checks.metadata_verified is False

        pqc_required = verify_tuf_client_state(
            state=legacy_state,
            root=legacy_repo["root"]["text"],
            expected_root_sha256=legacy_repo["root"]["document_sha256"],
            now=NOW,
            require_pqc=True,
        )
        assert pqc_required.valid is False
        assert pqc_required.reason == "TUF_PQC_THRESHOLD_NOT_MET"
        assert pqc_required.checks.state_valid is True
        assert pqc_required.checks.metadata_verified is False

        tampered = json.loads(legacy_state)
        tampered_targets = json.loads(tampered["targets"]["text"])
        original_sig = tampered_targets["signatures"][0]["sig"]
        tampered_targets["signatures"][0]["sig"] = (
            ("b" if original_sig[0] == "a" else "a") + original_sig[1:]
        )
        tampered_text = json.dumps(tampered_targets, indent=2)
        tampered_bytes = tampered_text.encode("utf-8")
        tampered["targets"]["text"] = tampered_text
        tampered["targets"]["length"] = len(tampered_bytes)
        tampered["targets"]["sha256"] = hashlib.sha256(tampered_bytes).hexdigest()
        forged = verify_tuf_client_state(
            state=json.dumps(tampered),
            root=legacy_repo["root"]["text"],
            expected_root_sha256=legacy_repo["root"]["document_sha256"],
            now=NOW,
        )
        assert forged.valid is False
        assert forged.reason == "TUF_THRESHOLD_NOT_MET"
        assert forged.checks.state_valid is True
        assert forged.checks.metadata_verified is False


class TestFetchTufVerifiedTargets:
    @staticmethod
    def create_batch_repository(
        base_url: str,
        *,
        consistent_snapshot: bool = True,
        alpha_content: str = '{"target":"alpha"}',
        beta_content: str = '{"target":"beta"}',
    ) -> dict[str, Any]:
        alpha_path = "alpha.json"
        beta_path = "skill-beta.json"
        alpha_bytes = alpha_content.encode("utf-8")
        beta_bytes = beta_content.encode("utf-8")
        alpha_sha = hashlib.sha256(alpha_bytes).hexdigest()
        beta_sha = hashlib.sha256(beta_bytes).hexdigest()
        alpha_entry = {
            **make_target(),
            "length": len(alpha_bytes),
            "hashes": {"sha256": alpha_sha},
        }
        beta_entry = {
            **make_target(),
            "length": len(beta_bytes),
            "hashes": {"sha256": beta_sha},
        }
        root_key = generate_key("ed25519")
        targets_key = generate_key("ecdsa")
        snapshot_key = generate_key("ed25519")
        timestamp_key = generate_key("ecdsa")
        mirrors_key = generate_key("ed25519")
        delegated_key = generate_key("ed25519")
        delegated_key_id = key_id(delegated_key.key)
        root = create_root_document(
            consistent_snapshot=True if consistent_snapshot else None,
            root_keys=[root_key],
            targets_keys=[targets_key],
            snapshot_keys=[snapshot_key],
            timestamp_keys=[timestamp_key],
            mirrors_keys=[mirrors_key],
        )
        targets = create_targets_document(
            root=root,
            targets_keys=[targets_key],
            targets={alpha_path: alpha_entry},
            delegations={
                "keys": {delegated_key_id: delegated_key.key},
                "roles": [
                    {
                        "name": "skill-targets",
                        "keyids": [delegated_key_id],
                        "threshold": 1,
                        "terminating": False,
                        "paths": ["skill-*.json"],
                    }
                ],
            },
        )
        delegated = create_targets_document(
            root=root,
            targets_keys=[delegated_key],
            version=2,
            role_name="skill-targets",
            targets={beta_path: beta_entry},
        )
        snapshot = create_snapshot_document(
            root=root,
            targets=targets,
            snapshot_keys=[snapshot_key],
            delegated={"skill-targets": delegated},
        )
        timestamp = create_timestamp_document(
            root=root,
            snapshot=snapshot,
            timestamp_keys=[timestamp_key],
        )
        mirrors = create_mirrors_document(
            root=root,
            mirrors_keys=[mirrors_key],
            mirrors=[
                make_mirror_entry(
                    urlbase=f"{base_url}/m",
                    metapath="meta/",
                    targetspath="targets/",
                    metacontent=["*.json"],
                    targetscontent=["*.json"],
                )
            ],
        )
        alpha_filename = (
            f"{alpha_sha}.{alpha_path}" if consistent_snapshot else alpha_path
        )
        beta_filename = (
            f"{beta_sha}.{beta_path}" if consistent_snapshot else beta_path
        )
        return {
            "consistent_snapshot": consistent_snapshot,
            "alpha_path": alpha_path,
            "beta_path": beta_path,
            "alpha_content": alpha_content,
            "beta_content": beta_content,
            "alpha_bytes": alpha_bytes,
            "beta_bytes": beta_bytes,
            "alpha_sha": alpha_sha,
            "beta_sha": beta_sha,
            "alpha_filename": alpha_filename,
            "beta_filename": beta_filename,
            "root": root,
            "targets": targets,
            "delegated": delegated,
            "snapshot": snapshot,
            "timestamp": timestamp,
            "mirrors": mirrors,
        }

    @staticmethod
    def set_batch_routes(
        routes: dict[str, tuple[Any, ...]],
        repo: dict[str, Any],
        *,
        beta_content: str | None = None,
    ) -> None:
        prefix = "" if repo["consistent_snapshot"] else ""
        if repo["consistent_snapshot"]:
            snapshot_path = "/m/meta/1.snapshot.json"
            targets_path = "/m/meta/1.targets.json"
            delegated_path = "/m/meta/2.skill-targets.json"
        else:
            snapshot_path = "/m/meta/snapshot.json"
            targets_path = "/m/meta/targets.json"
            delegated_path = "/m/meta/skill-targets.json"
        routes["/m/meta/timestamp.json"] = (
            200,
            {},
            repo["timestamp"]["text"].encode("utf-8"),
            0.0,
        )
        routes[snapshot_path] = (
            200,
            {},
            repo["snapshot"]["text"].encode("utf-8"),
            0.0,
        )
        routes[targets_path] = (
            200,
            {},
            repo["targets"]["text"].encode("utf-8"),
            0.0,
        )
        routes[delegated_path] = (
            200,
            {},
            repo["delegated"]["text"].encode("utf-8"),
            0.0,
        )
        routes[f"/m/targets/{repo['alpha_filename']}"] = (
            200,
            {},
            repo["alpha_bytes"],
            0.0,
        )
        routes[f"/m/targets/{repo['beta_filename']}"] = (
            200,
            {},
            (beta_content if beta_content is not None else repo["beta_content"]).encode(
                "utf-8"
            ),
            0.0,
        )

    def test_fetches_multiple_targets_with_one_metadata_sync_and_legacy_layout(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_batch_repository(base_url)
            self.set_batch_routes(routes, repo)
            result = fetch_tuf_verified_targets(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                target_paths=[repo["alpha_path"], repo["beta_path"]],
                now=NOW,
            )
            assert isinstance(result, TufVerifiedTargetsResult)
            assert result.valid is True
            assert result.reason == "fetched"
            assert result.repository_id == REPOSITORY_ID
            assert result.consistent_snapshot is True
            assert list(result.target_paths) == [repo["alpha_path"], repo["beta_path"]]
            assert len(result.targets) == 2
            assert all(isinstance(entry, TufVerifiedTargetEntry) for entry in result.targets)
            assert result.targets[0].targets_role == "targets"
            assert result.targets[0].targets_version == 1
            assert result.targets[0].target_sha256 == repo["alpha_sha"]
            assert result.targets[0].document is not None
            assert result.targets[0].document.bytes == repo["alpha_bytes"]
            assert result.targets[1].targets_role == "skill-targets"
            assert result.targets[1].targets_version == 2
            assert result.targets[1].target_sha256 == repo["beta_sha"]
            assert result.targets[1].document is not None
            assert result.targets[1].document.bytes == repo["beta_bytes"]
            assert len(result.targets[0].attempts) == 1
            assert len(result.attempts) == 6
            assert hits == [
                "/m/meta/timestamp.json",
                "/m/meta/1.snapshot.json",
                "/m/meta/1.targets.json",
                "/m/meta/2.skill-targets.json",
                f"/m/targets/{repo['alpha_filename']}",
                f"/m/targets/{repo['beta_filename']}",
            ]
            assert result.metadata is not None and result.metadata.valid is True

        routes = {}
        with local_mirror_server(routes) as (base_url, hits):
            legacy = self.create_batch_repository(
                base_url, consistent_snapshot=False
            )
            self.set_batch_routes(routes, legacy)
            result = fetch_tuf_verified_targets(
                root=legacy["root"]["text"],
                mirrors=legacy["mirrors"]["text"],
                expected_root_sha256=legacy["root"]["document_sha256"],
                target_paths=[legacy["beta_path"], legacy["alpha_path"]],
                now=NOW,
            )
            assert result.valid is True
            assert result.consistent_snapshot is False
            assert result.targets[0].document is not None
            assert result.targets[0].document.path == "skill-beta.json"
            assert result.targets[1].document is not None
            assert result.targets[1].document.path == "alpha.json"
            assert hits[-2:] == ["/m/targets/skill-beta.json", "/m/targets/alpha.json"]

    def test_validates_batches_resolves_before_download_and_reports_failures(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_batch_repository(base_url)
            for invalid in (
                [],
                [f"target-{index}.json" for index in range(33)],
                [repo["alpha_path"], repo["alpha_path"]],
                [123],
            ):
                result = fetch_tuf_verified_targets(
                    root=repo["root"]["text"],
                    mirrors=repo["mirrors"]["text"],
                    expected_root_sha256=repo["root"]["document_sha256"],
                    target_paths=invalid,  # type: ignore[arg-type]
                    now=NOW,
                )
                assert result.valid is False
                assert result.reason == "TUF_TARGET_PATHS_INVALID"
                assert result.target_paths == ()
                assert result.targets == ()
                assert result.attempts == ()
            invalid_path = fetch_tuf_verified_targets(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                target_paths=[repo["alpha_path"], "../escape.json"],
                now=NOW,
            )
            assert invalid_path.valid is False
            assert invalid_path.reason == "TUF_TARGET_PATH_INVALID"
            assert hits == []

            self.set_batch_routes(routes, repo)
            missing = fetch_tuf_verified_targets(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                target_paths=[repo["alpha_path"], "missing.json"],
                now=NOW,
            )
            assert missing.valid is False
            assert missing.reason == "TUF_TARGET_NOT_FOUND"
            assert missing.failed_target_path == "missing.json"
            assert missing.failed_path is None
            assert missing.targets == ()
            assert hits == [
                "/m/meta/timestamp.json",
                "/m/meta/1.snapshot.json",
                "/m/meta/1.targets.json",
                "/m/meta/2.skill-targets.json",
            ]

            hit_count = len(hits)
            tampered_content = repo["beta_content"].replace("beta", "betA")
            routes[f"/m/targets/{repo['beta_filename']}"] = (
                200,
                {},
                tampered_content.encode("utf-8"),
                0.0,
            )
            tampered = fetch_tuf_verified_targets(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                target_paths=[repo["alpha_path"], repo["beta_path"]],
                now=NOW,
            )
            assert tampered.valid is False
            assert tampered.reason == "TUF_MIRROR_FETCH_FAILED"
            assert tampered.failed_path == repo["beta_filename"]
            assert tampered.failed_target_path == repo["beta_path"]
            assert [entry.valid for entry in tampered.targets] == [True, False]
            assert tampered.targets[1].reason == "TUF_MIRROR_FETCH_FAILED"
            assert tampered.targets[1].attempts[0].reason == "TUF_MIRROR_FETCH_DIGEST_MISMATCH"
            assert tampered.attempts[-1].reason == "TUF_MIRROR_FETCH_DIGEST_MISMATCH"
            assert hits[hit_count:] == [
                "/m/meta/timestamp.json",
                "/m/meta/1.snapshot.json",
                "/m/meta/1.targets.json",
                "/m/meta/2.skill-targets.json",
                f"/m/targets/{repo['alpha_filename']}",
                f"/m/targets/{repo['beta_filename']}",
            ]

        routes = {}
        with local_mirror_server(routes) as (base_url, hits):
            large = self.create_batch_repository(
                base_url, beta_content="x" * 6000
            )
            self.set_batch_routes(routes, large)
            oversized = fetch_tuf_verified_targets(
                root=large["root"]["text"],
                mirrors=large["mirrors"]["text"],
                expected_root_sha256=large["root"]["document_sha256"],
                target_paths=[large["alpha_path"], large["beta_path"]],
                max_bytes=4096,
                now=NOW,
            )
            assert oversized.valid is False
            assert oversized.reason == "TUF_MIRROR_FETCH_TOO_LARGE"
            assert oversized.failed_path == large["beta_filename"]
            assert oversized.failed_target_path == large["beta_path"]
            assert [entry.valid for entry in oversized.targets] == [True, False]
            assert oversized.targets[1].length == 6000
            assert oversized.targets[1].attempts == ()
            assert hits[-1] == f"/m/targets/{large['alpha_filename']}"

        import signet_registry as package

        for name in (
            "TufVerifiedTargetEntry",
            "TufVerifiedTargetsResult",
            "fetch_tuf_verified_targets",
        ):
            assert name in package.__all__



class TestTufInstallState:
    @staticmethod
    def fetch_batch(
        routes: dict[str, tuple[Any, ...]], repo: dict[str, Any], target_paths: list[str]
    ) -> TufVerifiedTargetsResult:
        TestFetchTufVerifiedTargets.set_batch_routes(routes, repo)
        return fetch_tuf_verified_targets(
            root=repo["root"]["text"],
            mirrors=repo["mirrors"]["text"],
            expected_root_sha256=repo["root"]["document_sha256"],
            target_paths=target_paths,
            now=NOW,
        )

    def test_creates_serializes_parses_and_merges_install_inventory(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = TestFetchTufVerifiedTargets.create_batch_repository(base_url)
            result = self.fetch_batch(
                routes, repo, [repo["beta_path"], repo["alpha_path"]]
            )
            assert result.valid is True
            state = create_tuf_install_state(result)
            assert isinstance(state, TufInstallState)
            assert state.state_version == 1
            assert state.repository_id == REPOSITORY_ID
            assert list(state.targets) == [repo["alpha_path"], repo["beta_path"]]
            alpha_entry = state.targets[repo["alpha_path"]]
            beta_entry = state.targets[repo["beta_path"]]
            assert isinstance(alpha_entry, TufInstallStateTarget)
            assert alpha_entry.sha256 == repo["alpha_sha"]
            assert alpha_entry.length == len(repo["alpha_bytes"])
            assert alpha_entry.targets_role == "targets"
            assert alpha_entry.targets_version == 1
            assert alpha_entry.root_sha256 == repo["root"]["document_sha256"]
            assert alpha_entry.root_version == 1
            assert beta_entry.sha256 == repo["beta_sha"]
            assert beta_entry.length == len(repo["beta_bytes"])
            assert beta_entry.targets_role == "skill-targets"
            assert beta_entry.targets_version == 2
            assert beta_entry.root_sha256 == repo["root"]["document_sha256"]
            assert beta_entry.root_version == 1
            serialized = serialize_tuf_install_state(state)
            assert serialized.endswith("\n")
            assert serialized.index(repo["alpha_path"]) < serialized.index(
                repo["beta_path"]
            )
            assert parse_tuf_install_state(serialized) == state
            assert parse_tuf_install_state(serialized.encode("utf-8")) == state
            assert serialize_tuf_install_state(parse_tuf_install_state(serialized)) == serialized

        routes = {}
        with local_mirror_server(routes) as (base_url, hits):
            updated = TestFetchTufVerifiedTargets.create_batch_repository(
                base_url, alpha_content='{"target":"alpha-v2"}'
            )
            alpha_result = self.fetch_batch(routes, updated, [updated["alpha_path"]])
            assert alpha_result.valid is True
            merged = create_tuf_install_state(alpha_result, state)
            assert list(merged.targets) == [
                updated["alpha_path"],
                updated["beta_path"],
            ]
            assert merged.targets[updated["alpha_path"]].sha256 == updated["alpha_sha"]
            assert merged.targets[updated["alpha_path"]].sha256 != repo["alpha_sha"]
            assert merged.targets[updated["alpha_path"]].length == len(
                updated["alpha_bytes"]
            )
            assert (
                merged.targets[updated["alpha_path"]].root_sha256
                == updated["root"]["document_sha256"]
            )
            assert merged.targets[updated["beta_path"]] == state.targets[updated["beta_path"]]
            assert parse_tuf_install_state(serialize_tuf_install_state(merged)) == merged

    def test_rejects_invalid_results_merges_and_documents(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = TestFetchTufVerifiedTargets.create_batch_repository(base_url)
            result = self.fetch_batch(
                routes, repo, [repo["alpha_path"], repo["beta_path"]]
            )
            assert result.valid is True
            state = create_tuf_install_state(result)
            alpha_entry = result.targets[0]
            assert alpha_entry.document is not None
            tampered_bytes = bytearray(alpha_entry.document.bytes)
            tampered_bytes[0] = 0x5B if tampered_bytes[0] == 0x7B else 0x7B
            upper_alpha = repo["alpha_path"].upper()
            upper_entry = replace(
                alpha_entry,
                target_path=upper_alpha,
                document=replace(
                    alpha_entry.document,
                    path=f"{alpha_entry.target_sha256}.{upper_alpha}",
                ),
            )

            invalid_calls: list[Any] = [
                lambda: create_tuf_install_state(None),  # type: ignore[arg-type]
                lambda: create_tuf_install_state(replace(result, valid=False)),
                lambda: create_tuf_install_state(replace(result, targets=())),
                lambda: create_tuf_install_state(
                    replace(
                        result,
                        targets=(replace(alpha_entry, document=None),),
                    )
                ),
                lambda: create_tuf_install_state(
                    replace(
                        result,
                        targets=(
                            replace(
                                alpha_entry,
                                document=replace(
                                    alpha_entry.document,
                                    bytes=bytes(tampered_bytes),
                                ),
                            ),
                        ),
                    )
                ),
                lambda: create_tuf_install_state(
                    replace(result, targets=(alpha_entry, alpha_entry))
                ),
                lambda: create_tuf_install_state(
                    replace(result, targets=(alpha_entry, upper_entry))
                ),
                lambda: create_tuf_install_state(
                    result, replace(state, repository_id="other-repo")
                ),
                lambda: create_tuf_install_state(
                    result,
                    replace(
                        state,
                        targets={upper_alpha: state.targets[repo["alpha_path"]]},
                    ),
                ),
            ]
            many_entries = {
                f"target-{index}.json": {
                    "sha256": alpha_entry.target_sha256,
                    "length": alpha_entry.length,
                    "targets_role": alpha_entry.targets_role,
                    "targets_version": alpha_entry.targets_version,
                    "root_sha256": result.root_sha256,
                    "root_version": result.root_version,
                }
                for index in range(256)
            }
            full_state = parse_tuf_install_state(
                json.dumps(
                    {
                        "state_version": 1,
                        "repository_id": REPOSITORY_ID,
                        "targets": many_entries,
                    }
                )
            )
            assert len(full_state.targets) == 256
            invalid_calls.append(lambda: create_tuf_install_state(result, full_state))
            updated_full_entries = {
                f"target-{index}.json": many_entries[f"target-{index}.json"]
                for index in range(255)
            }
            updated_full_entries[repo["alpha_path"]] = many_entries["target-0.json"]
            updated_full_state = parse_tuf_install_state(
                json.dumps(
                    {
                        "state_version": 1,
                        "repository_id": REPOSITORY_ID,
                        "targets": updated_full_entries,
                    }
                )
            )
            assert len(updated_full_state.targets) == 256
            alpha_only_result = fetch_tuf_verified_targets(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                target_paths=[repo["alpha_path"]],
                now=NOW,
            )
            assert alpha_only_result.valid is True
            merged_full = create_tuf_install_state(alpha_only_result, updated_full_state)
            assert len(merged_full.targets) == 256
            assert (
                merged_full.targets[repo["alpha_path"]]
                == updated_full_state.targets[repo["alpha_path"]]
            )
            for call in invalid_calls:
                with pytest.raises(TufInstallStateError) as raised:
                    call()
                assert raised.value.code == "TUF_INSTALL_STATE_INVALID"

            base_payload = json.loads(serialize_tuf_install_state(state))
            alpha_payload = base_payload["targets"][repo["alpha_path"]]

            def mutated(payload: Any) -> str:
                return json.dumps(payload)

            invalid_documents: list[Any] = [
                "{not-json",
                "[]",
                json.dumps(
                    base_payload,
                    separators=(",", ":"),
                ).replace(
                    '"state_version":1',
                    '"state_version":1,"state_version":1',
                    1,
                ),
                mutated({**base_payload, "extra": True}),
                mutated({**base_payload, "state_version": 2}),
                mutated({**base_payload, "repository_id": "BAD"}),
                mutated({**base_payload, "targets": []}),
                mutated(
                    {
                        **base_payload,
                        "targets": {
                            repo["alpha_path"]: {**alpha_payload, "extra": True}
                        },
                    }
                ),
                mutated(
                    {
                        **base_payload,
                        "targets": {
                            repo["alpha_path"]: {
                                **alpha_payload,
                                "sha256": "0" * 63,
                            }
                        },
                    }
                ),
                mutated(
                    {
                        **base_payload,
                        "targets": {repo["alpha_path"]: {**alpha_payload, "length": -1}},
                    }
                ),
                mutated(
                    {
                        **base_payload,
                        "targets": {
                            repo["alpha_path"]: {
                                **alpha_payload,
                                "targets_role": "root",
                            }
                        },
                    }
                ),
                mutated(
                    {
                        **base_payload,
                        "targets": {
                            repo["alpha_path"]: {
                                **alpha_payload,
                                "targets_version": 0,
                            }
                        },
                    }
                ),
                mutated(
                    {
                        **base_payload,
                        "targets": {
                            repo["alpha_path"]: {
                                **alpha_payload,
                                "root_sha256": "0" * 63,
                            }
                        },
                    }
                ),
                mutated(
                    {
                        **base_payload,
                        "targets": {
                            repo["alpha_path"]: {
                                **alpha_payload,
                                "root_version": 0,
                            }
                        },
                    }
                ),
                mutated(
                    {
                        **base_payload,
                        "targets": {"../escape.json": alpha_payload},
                    }
                ),
                mutated(
                    {
                        **base_payload,
                        "targets": {
                            repo["alpha_path"]: alpha_payload,
                            repo["alpha_path"].upper(): alpha_payload,
                        },
                    }
                ),
                mutated(
                    {
                        "state_version": 1,
                        "repository_id": REPOSITORY_ID,
                        "targets": {
                            f"target-{index}.json": alpha_payload
                            for index in range(257)
                        },
                    }
                ),
                "x" * (1024 * 1024 + 1),
                b"\xff\xfe",
                123,
            ]
            for document in invalid_documents:
                with pytest.raises(TufInstallStateError) as raised:
                    parse_tuf_install_state(document)
                assert raised.value.code == "TUF_INSTALL_STATE_INVALID"
            with pytest.raises(TufInstallStateError):
                serialize_tuf_install_state(replace(state, state_version=2))

            import signet_registry as package

            for name in (
                "TufInstallState",
                "TufInstallStateError",
                "TufInstallStateTarget",
                "create_tuf_install_state",
                "parse_tuf_install_state",
                "serialize_tuf_install_state",
            ):
                assert name in package.__all__

    def test_verifies_supplied_installed_target_bytes_against_inventory(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = TestFetchTufVerifiedTargets.create_batch_repository(base_url)
            result = self.fetch_batch(
                routes, repo, [repo["alpha_path"], repo["beta_path"]]
            )
            state = create_tuf_install_state(result)
            verified = verify_tuf_install_state(
                state,
                {
                    repo["alpha_path"]: repo["alpha_content"],
                    repo["beta_path"]: repo["beta_bytes"],
                },
            )
            assert isinstance(verified, TufInstallStateVerificationResult)
            assert verified.valid is True
            assert verified.reason == "verified"
            assert verified.repository_id == REPOSITORY_ID
            assert verified.checked == 2
            assert verified.verified == 2
            assert verified.failed == 0
            assert verified.missing == 0
            assert len(verified.targets) == 2
            assert all(
                isinstance(entry, TufInstalledTargetVerdict)
                for entry in verified.targets
            )
            assert verified.targets[0].target_path == repo["alpha_path"]
            assert verified.targets[0].status == "verified"
            assert verified.targets[0].actual_sha256 == repo["alpha_sha"]
            assert verified.targets[0].actual_length == len(repo["alpha_bytes"])
            assert verified.targets[0].targets_role == "targets"
            assert verified.targets[0].targets_version == 1
            assert verified.targets[0].root_sha256 == repo["root"]["document_sha256"]
            assert verified.targets[1].target_path == repo["beta_path"]
            assert verified.targets[1].targets_role == "skill-targets"
            assert verified.targets[1].targets_version == 2

            missing = verify_tuf_install_state(
                state, {repo["alpha_path"]: repo["alpha_content"]}
            )
            assert missing.valid is False
            assert missing.reason == "TUF_INSTALLED_TARGET_MISSING"
            assert missing.checked == 2
            assert missing.verified == 1
            assert missing.failed == 1
            assert missing.missing == 1
            assert missing.targets[1].status == "missing"
            assert missing.targets[1].actual_sha256 is None

            short = verify_tuf_install_state(
                state,
                {
                    repo["alpha_path"]: "x",
                    repo["beta_path"]: repo["beta_bytes"],
                },
            )
            assert short.valid is False
            assert short.reason == "TUF_INSTALLED_TARGET_LENGTH_MISMATCH"
            assert short.targets[0].status == "length_mismatch"
            assert short.targets[0].actual_length == 1
            assert short.targets[0].expected_length == len(repo["alpha_bytes"])

            tampered = repo["alpha_content"].replace("alpha", "alphA")
            assert len(tampered.encode("utf-8")) == len(repo["alpha_bytes"])
            digest = verify_tuf_install_state(
                state,
                {
                    repo["alpha_path"]: tampered,
                    repo["beta_path"]: repo["beta_bytes"],
                },
            )
            assert digest.valid is False
            assert digest.reason == "TUF_INSTALLED_TARGET_DIGEST_MISMATCH"
            assert digest.targets[0].status == "digest_mismatch"
            assert digest.targets[0].actual_sha256 != repo["alpha_sha"]

            invalid_value = verify_tuf_install_state(
                state,
                {
                    repo["alpha_path"]: 123,
                    repo["beta_path"]: repo["beta_bytes"],
                },
            )
            assert invalid_value.valid is False
            assert invalid_value.reason == "TUF_INSTALLED_TARGET_INVALID"
            assert invalid_value.targets[0].status == "invalid"

            invalid_files = verify_tuf_install_state(state, [])  # type: ignore[arg-type]
            assert invalid_files.valid is False
            assert invalid_files.reason == "TUF_INSTALLED_TARGET_INVALID"
            assert invalid_files.checked == 0
            assert invalid_files.targets == ()

            extra = verify_tuf_install_state(
                state,
                {
                    repo["alpha_path"]: repo["alpha_content"],
                    repo["beta_path"]: repo["beta_bytes"],
                    "unrecorded.json": "ignored",
                },
            )
            assert extra.valid is True
            assert extra.checked == 2
            assert extra.verified == 2

            with pytest.raises(TufInstallStateError):
                verify_tuf_install_state(
                    replace(state, state_version=2), {}
                )

            import signet_registry as package

            for name in (
                "TufInstallStateVerificationResult",
                "TufInstalledTargetVerdict",
                "verify_tuf_install_state",
            ):
                assert name in package.__all__

    def test_orders_numeric_only_target_paths_consistently(self):
        entry = {
            "sha256": hashlib.sha256(b"ten").hexdigest(),
            "length": 3,
            "targets_role": "targets",
            "targets_version": 1,
            "root_sha256": "a" * 64,
            "root_version": 1,
        }
        state = parse_tuf_install_state(
            json.dumps(
                {
                    "state_version": 1,
                    "repository_id": REPOSITORY_ID,
                    "targets": {"10": entry, "2": entry},
                }
            )
        )
        result = verify_tuf_install_state(state, {"10": "xx", "2": 123})
        assert result.valid is False
        assert result.reason == "TUF_INSTALLED_TARGET_LENGTH_MISMATCH"
        assert result.checked == 2
        assert result.failed == 2
        assert [verdict.target_path for verdict in result.targets] == ["10", "2"]
        assert [verdict.status for verdict in result.targets] == [
            "length_mismatch",
            "invalid",
        ]

    def test_prunes_selected_install_state_entries_without_mutating_input(self):
        alpha_path = "alpha.json"
        beta_path = "beta.json"
        alpha = {
            "sha256": hashlib.sha256(b"alpha").hexdigest(),
            "length": 5,
            "targets_role": "targets",
            "targets_version": 1,
            "root_sha256": "a" * 64,
            "root_version": 1,
        }
        beta = {
            "sha256": hashlib.sha256(b"beta").hexdigest(),
            "length": 4,
            "targets_role": "skill-targets",
            "targets_version": 2,
            "root_sha256": "b" * 64,
            "root_version": 2,
        }
        state = parse_tuf_install_state(
            json.dumps(
                {
                    "state_version": 1,
                    "repository_id": REPOSITORY_ID,
                    "targets": {alpha_path: alpha, beta_path: beta},
                }
            )
        )
        original_targets = dict(state.targets)
        single = prune_tuf_install_state(state, [beta_path])
        assert isinstance(single, TufInstallStatePruneResult)
        assert single.state.repository_id == REPOSITORY_ID
        assert single.state.state_version == 1
        assert set(single.state.targets) == {alpha_path}
        assert single.state.targets[alpha_path] == state.targets[alpha_path]
        assert len(single.removed) == 1
        assert isinstance(single.removed[0], TufInstallStateRemovedTarget)
        assert single.removed[0].target_path == beta_path
        assert single.removed[0].sha256 == beta["sha256"]
        assert single.removed[0].length == 4
        assert single.removed[0].targets_role == "skill-targets"
        assert single.removed[0].targets_version == 2
        assert single.removed[0].root_sha256 == "b" * 64
        assert single.removed[0].root_version == 2
        assert tuple(single.remaining_target_paths) == (alpha_path,)
        assert dict(state.targets) == original_targets

        all_targets = prune_tuf_install_state(state, [beta_path, alpha_path])
        assert all_targets.state.targets == {}
        assert [entry.target_path for entry in all_targets.removed] == [
            alpha_path,
            beta_path,
        ]
        assert tuple(all_targets.remaining_target_paths) == ()
        assert parse_tuf_install_state(
            serialize_tuf_install_state(all_targets.state)
        ) == all_targets.state

    def test_rejects_invalid_prune_selections_and_states(self):
        alpha_path = "alpha.json"
        alpha = {
            "sha256": hashlib.sha256(b"alpha").hexdigest(),
            "length": 5,
            "targets_role": "targets",
            "targets_version": 1,
            "root_sha256": "a" * 64,
            "root_version": 1,
        }
        state = parse_tuf_install_state(
            json.dumps(
                {
                    "state_version": 1,
                    "repository_id": REPOSITORY_ID,
                    "targets": {alpha_path: alpha},
                }
            )
        )
        invalid_selections: list[Any] = [
            [],
            [alpha_path] * 33,
            ["unknown.json"],
            ["../alpha.json"],
            [alpha_path, alpha_path],
            [alpha_path, "ALPHA.JSON"],
            [123],
            alpha_path,
        ]
        for selection in invalid_selections:
            with pytest.raises(TufInstallPruneError) as raised:
                prune_tuf_install_state(state, selection)
            assert raised.value.code == "TUF_INSTALL_PRUNE_INVALID"
        empty_state = parse_tuf_install_state(
            json.dumps(
                {
                    "state_version": 1,
                    "repository_id": REPOSITORY_ID,
                    "targets": {},
                }
            )
        )
        with pytest.raises(TufInstallPruneError):
            prune_tuf_install_state(empty_state, [alpha_path])
        with pytest.raises(TufInstallStateError):
            prune_tuf_install_state(replace(state, state_version=2), [alpha_path])

    def test_prunes_numeric_only_target_paths_in_lexicographic_order(self):
        entry = {
            "sha256": hashlib.sha256(b"ten").hexdigest(),
            "length": 3,
            "targets_role": "targets",
            "targets_version": 1,
            "root_sha256": "a" * 64,
            "root_version": 1,
        }
        state = parse_tuf_install_state(
            json.dumps(
                {
                    "state_version": 1,
                    "repository_id": REPOSITORY_ID,
                    "targets": {"10": entry, "2": entry},
                }
            )
        )
        one = prune_tuf_install_state(state, ["2"])
        assert [entry.target_path for entry in one.removed] == ["2"]
        assert tuple(one.remaining_target_paths) == ("10",)
        assert list(one.state.targets) == ["10"]
        all_targets = prune_tuf_install_state(state, ["2", "10"])
        assert [entry.target_path for entry in all_targets.removed] == ["10", "2"]
        assert tuple(all_targets.remaining_target_paths) == ()

        import signet_registry as package

        for name in (
            "TufInstallPruneError",
            "TufInstallStatePruneResult",
            "TufInstallStateRemovedTarget",
            "prune_tuf_install_state",
        ):
            assert name in package.__all__


class TestFetchTufVerifiedRootUpdate:
    @staticmethod
    def create_root_update_repository(
        base_url: str, *, consistent_snapshot: bool = True
    ) -> dict[str, Any]:
        root_key_1 = generate_key("ed25519")
        root_key_2 = generate_key("ed25519")
        root_key_3 = generate_key("ed25519")
        targets_key = generate_key("ecdsa")
        mirrors_key = generate_key("ed25519")
        root_1 = create_root_document(
            consistent_snapshot=True if consistent_snapshot else None,
            root_keys=[root_key_1],
            targets_keys=[targets_key],
            mirrors_keys=[mirrors_key],
        )
        root_2 = create_root_document(
            version=2,
            expires="2036-01-02T03:04:05Z",
            consistent_snapshot=True if consistent_snapshot else None,
            root_keys=[root_key_2],
            targets_keys=[targets_key],
            mirrors_keys=[mirrors_key],
            signers=[root_key_1, root_key_2],
        )
        root_3 = create_root_document(
            version=3,
            expires="2037-01-02T03:04:05Z",
            consistent_snapshot=True if consistent_snapshot else None,
            root_keys=[root_key_3],
            targets_keys=[targets_key],
            mirrors_keys=[mirrors_key],
            signers=[root_key_2, root_key_3],
        )
        mirrors = create_mirrors_document(
            root=root_1,
            mirrors_keys=[mirrors_key],
            mirrors=[
                make_mirror_entry(
                    urlbase=f"{base_url}/m",
                    metapath="meta/",
                    targetspath="targets/",
                    metacontent=["*.json"],
                    targetscontent=["*.json"],
                )
            ],
        )
        return {
            "root_key_1": root_key_1,
            "root_key_2": root_key_2,
            "root_key_3": root_key_3,
            "targets_key": targets_key,
            "mirrors_key": mirrors_key,
            "root_1": root_1,
            "root_2": root_2,
            "root_3": root_3,
            "mirrors": mirrors,
        }

    def test_verifies_consistent_root_update_chain_and_stops_on_404(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_root_update_repository(base_url)
            routes["/m/meta/2.root.json"] = (200, {}, repo["root_2"]["text"].encode("utf-8"), 0.0)
            routes["/m/meta/3.root.json"] = (200, {}, repo["root_3"]["text"].encode("utf-8"), 0.0)
            result = fetch_tuf_verified_root_update(
                root=repo["root_1"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root_1"]["document_sha256"],
                now=NOW,
            )
            assert isinstance(result, TufRootUpdateResult)
            assert result.valid is True
            assert result.reason == "updated"
            assert result.repository_id == REPOSITORY_ID
            assert result.consistent_snapshot is True
            assert result.previous_root_sha256 == repo["root_1"]["document_sha256"]
            assert result.previous_root_version == 1
            assert result.root_sha256 == repo["root_3"]["document_sha256"]
            assert result.root_version == 3
            assert result.updated is True
            assert isinstance(result.root, TufVerifiedRootDocument)
            assert result.root.version == 3
            assert result.root.bytes == repo["root_3"]["text"].encode("utf-8")
            assert len(result.updates) == 2
            assert all(isinstance(item, TufSyncedRootDocument) for item in result.updates)
            assert [item.version for item in result.updates] == [2, 3]
            assert result.updates[0].path == "2.root.json"
            assert len(result.attempts) == 3
            assert hits == [
                "/m/meta/2.root.json",
                "/m/meta/3.root.json",
                "/m/meta/4.root.json",
            ]

        routes = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_root_update_repository(base_url)
            up_to_date = fetch_tuf_verified_root_update(
                root=repo["root_1"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root_1"]["document_sha256"],
                now=NOW,
            )
            assert up_to_date.valid is True
            assert up_to_date.reason == "up_to_date"
            assert up_to_date.updated is False
            assert up_to_date.updates == ()
            assert up_to_date.root_version == 1
            assert up_to_date.root is not None
            assert up_to_date.root.bytes == repo["root_1"]["text"].encode("utf-8")
            assert hits == ["/m/meta/2.root.json"]

    def test_supports_legacy_root_update_and_rejects_skipped_versions(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, _hits):
            repo = self.create_root_update_repository(
                base_url, consistent_snapshot=False
            )
            routes["/m/meta/root.json"] = (
                200,
                {},
                repo["root_2"]["text"].encode("utf-8"),
                0.0,
            )
            result = fetch_tuf_verified_root_update(
                root=repo["root_1"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root_1"]["document_sha256"],
                now=NOW,
            )
            assert result.valid is True
            assert result.reason == "updated"
            assert result.updated is True
            assert result.consistent_snapshot is False
            assert result.root_version == 2
            assert result.root_sha256 == repo["root_2"]["document_sha256"]
            assert result.updates[0].path == "root.json"

            routes["/m/meta/root.json"] = (
                200,
                {},
                repo["root_1"]["text"].encode("utf-8"),
                0.0,
            )
            same = fetch_tuf_verified_root_update(
                root=repo["root_1"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root_1"]["document_sha256"],
                now=NOW,
            )
            assert same.valid is True
            assert same.reason == "up_to_date"
            assert same.updated is False

            skipped_key = generate_key("ed25519")
            skipped_root = create_root_document(
                version=3,
                expires="2037-01-02T03:04:05Z",
                root_keys=[skipped_key],
                targets_keys=[repo["targets_key"]],
                mirrors_keys=[repo["mirrors_key"]],
                signers=[repo["root_key_1"], skipped_key],
            )
            routes["/m/meta/root.json"] = (
                200,
                {},
                skipped_root["text"].encode("utf-8"),
                0.0,
            )
            skipped = fetch_tuf_verified_root_update(
                root=repo["root_1"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root_1"]["document_sha256"],
                now=NOW,
            )
            assert skipped.valid is False
            assert skipped.reason == "TUF_VERSION_ROLLBACK"
            assert skipped.failed_path == "root.json"
            assert skipped.updated is False
            assert skipped.root is None
            assert skipped.root_version == 1

    def test_fails_closed_on_invalid_rotation_and_max_update_limit(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_root_update_repository(base_url)
            new_root_key = generate_key("ed25519")
            bad_root_2 = create_root_document(
                version=2,
                expires="2036-01-02T03:04:05Z",
                consistent_snapshot=True,
                root_keys=[new_root_key],
                targets_keys=[repo["targets_key"]],
                mirrors_keys=[repo["mirrors_key"]],
                signers=[new_root_key],
            )
            routes["/m/meta/2.root.json"] = (
                200,
                {},
                bad_root_2["text"].encode("utf-8"),
                0.0,
            )
            bad = fetch_tuf_verified_root_update(
                root=repo["root_1"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root_1"]["document_sha256"],
                now=NOW,
            )
            assert bad.valid is False
            assert bad.reason == "TUF_THRESHOLD_NOT_MET"
            assert bad.failed_path == "2.root.json"
            assert bad.updated is False
            assert bad.updates == ()
            assert hits == ["/m/meta/2.root.json"]

            hit_count = len(hits)
            routes["/m/meta/2.root.json"] = (
                200,
                {},
                repo["root_2"]["text"].encode("utf-8"),
                0.0,
            )
            routes["/m/meta/3.root.json"] = (
                200,
                {},
                repo["root_3"]["text"].encode("utf-8"),
                0.0,
            )
            limited = fetch_tuf_verified_root_update(
                root=repo["root_1"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root_1"]["document_sha256"],
                max_root_updates=1,
                now=NOW,
            )
            assert limited.valid is False
            assert limited.reason == "TUF_ROOT_UPDATE_LIMIT_EXCEEDED"
            assert limited.failed_path == "3.root.json"
            assert limited.updated is False
            assert hits[hit_count:] == [
                "/m/meta/2.root.json",
                "/m/meta/3.root.json",
            ]

            hit_count = len(hits)
            invalid_options = fetch_tuf_verified_root_update(
                root=repo["root_1"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root_1"]["document_sha256"],
                max_root_updates=0,
                now=NOW,
            )
            assert invalid_options.valid is False
            assert invalid_options.reason == "TUF_ROOT_UPDATE_INVALID"
            assert hits[hit_count:] == []

        import signet_registry as package

        for name in (
            "TufRootUpdateResult",
            "TufSyncedRootDocument",
            "TufVerifiedRootDocument",
            "fetch_tuf_verified_root_update",
        ):
            assert name in package.__all__


    def test_falls_back_to_versioned_roots_for_legacy_transition_and_lagging_clients(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_root_update_repository(
                base_url, consistent_snapshot=False
            )
            transition_root_2 = create_root_document(
                version=2,
                expires="2036-01-02T03:04:05Z",
                consistent_snapshot=True,
                root_keys=[repo["root_key_2"]],
                targets_keys=[repo["targets_key"]],
                mirrors_keys=[repo["mirrors_key"]],
                signers=[repo["root_key_1"], repo["root_key_2"]],
            )
            routes["/m/meta/root.json"] = (400, {}, b"layout invalid", 0.0)
            routes["/m/meta/2.root.json"] = (
                200,
                {},
                transition_root_2["text"].encode("utf-8"),
                0.0,
            )
            transitioned = fetch_tuf_verified_root_update(
                root=repo["root_1"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root_1"]["document_sha256"],
                now=NOW,
            )
            assert transitioned.valid is True
            assert transitioned.reason == "updated"
            assert transitioned.consistent_snapshot is True
            assert transitioned.root_version == 2
            assert transitioned.root_sha256 == transition_root_2["document_sha256"]
            assert [item.path for item in transitioned.updates] == ["2.root.json"]
            assert hits == [
                "/m/meta/root.json",
                "/m/meta/2.root.json",
                "/m/meta/3.root.json",
            ]
            assert [attempt.http_status for attempt in transitioned.attempts] == [
                400,
                200,
                404,
            ]

            lagging_root_2 = create_root_document(
                version=2,
                expires="2036-01-02T03:04:05Z",
                root_keys=[repo["root_key_2"]],
                targets_keys=[repo["targets_key"]],
                mirrors_keys=[repo["mirrors_key"]],
                signers=[repo["root_key_1"], repo["root_key_2"]],
            )
            lagging_root_3 = create_root_document(
                version=3,
                expires="2037-01-02T03:04:05Z",
                consistent_snapshot=True,
                root_keys=[repo["root_key_3"]],
                targets_keys=[repo["targets_key"]],
                mirrors_keys=[repo["mirrors_key"]],
                signers=[repo["root_key_2"], repo["root_key_3"]],
            )
            routes["/m/meta/2.root.json"] = (
                200,
                {},
                lagging_root_2["text"].encode("utf-8"),
                0.0,
            )
            routes["/m/meta/3.root.json"] = (
                200,
                {},
                lagging_root_3["text"].encode("utf-8"),
                0.0,
            )
            hit_count = len(hits)
            lagging = fetch_tuf_verified_root_update(
                root=repo["root_1"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root_1"]["document_sha256"],
                now=NOW,
            )
            assert lagging.valid is True
            assert lagging.consistent_snapshot is True
            assert lagging.root_version == 3
            assert lagging.root_sha256 == lagging_root_3["document_sha256"]
            assert [item.path for item in lagging.updates] == [
                "2.root.json",
                "3.root.json",
            ]
            assert hits[hit_count:] == [
                "/m/meta/root.json",
                "/m/meta/2.root.json",
                "/m/meta/root.json",
                "/m/meta/3.root.json",
                "/m/meta/4.root.json",
            ]

            routes["/m/meta/2.root.json"] = (
                200,
                {},
                lagging_root_2["text"].encode("utf-8"),
                0.0,
            )
            routes.pop("/m/meta/3.root.json")
            hit_count = len(hits)
            legacy_fallback = fetch_tuf_verified_root_update(
                root=repo["root_1"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root_1"]["document_sha256"],
                max_root_updates=1,
                now=NOW,
            )
            assert legacy_fallback.valid is True
            assert legacy_fallback.reason == "updated"
            assert legacy_fallback.consistent_snapshot is False
            assert legacy_fallback.root_version == 2
            assert legacy_fallback.root_sha256 == lagging_root_2["document_sha256"]
            assert [item.path for item in legacy_fallback.updates] == ["2.root.json"]
            assert hits[hit_count:] == [
                "/m/meta/root.json",
                "/m/meta/2.root.json",
                "/m/meta/root.json",
                "/m/meta/3.root.json",
            ]
            assert [attempt.http_status for attempt in legacy_fallback.attempts] == [
                400,
                200,
                400,
                404,
            ]

    def test_reports_all_or_nothing_failure_shape_exact_limit_and_timeout(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_root_update_repository(base_url)
            bad_root_3 = create_root_document(
                version=3,
                expires="2037-01-02T03:04:05Z",
                consistent_snapshot=True,
                root_keys=[repo["root_key_3"]],
                targets_keys=[repo["targets_key"]],
                mirrors_keys=[repo["mirrors_key"]],
                signers=[repo["root_key_3"]],
            )
            routes["/m/meta/2.root.json"] = (
                200,
                {},
                repo["root_2"]["text"].encode("utf-8"),
                0.0,
            )
            routes["/m/meta/3.root.json"] = (
                200,
                {},
                bad_root_3["text"].encode("utf-8"),
                0.0,
            )
            mid_chain = fetch_tuf_verified_root_update(
                root=repo["root_1"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root_1"]["document_sha256"],
                now=NOW,
            )
            assert mid_chain.valid is False
            assert mid_chain.reason == "TUF_THRESHOLD_NOT_MET"
            assert mid_chain.failed_path == "3.root.json"
            assert mid_chain.updated is False
            assert mid_chain.root is None
            assert mid_chain.root_version == 1
            assert mid_chain.previous_root_version == 1
            assert mid_chain.updates == ()
            assert len(mid_chain.attempts) == 2

            routes.pop("/m/meta/3.root.json")
            exact = fetch_tuf_verified_root_update(
                root=repo["root_1"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root_1"]["document_sha256"],
                max_root_updates=1,
                now=NOW,
            )
            assert exact.valid is True
            assert exact.reason == "updated"
            assert exact.root_version == 2
            assert exact.updated is True

            routes["/m/meta/2.root.json"] = (
                200,
                {},
                repo["root_2"]["text"].encode("utf-8"),
                0.3,
            )
            timed_out = fetch_tuf_verified_root_update(
                root=repo["root_1"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root_1"]["document_sha256"],
                timeout_ms=20,
                now=NOW,
            )
            assert timed_out.valid is False
            assert timed_out.reason == "TUF_MIRROR_FETCH_FAILED"
            assert timed_out.failed_path == "2.root.json"
            assert timed_out.attempts[0].reason == "TUF_MIRROR_FETCH_TIMEOUT"

            hit_count = len(hits)
            pinned = fetch_tuf_verified_root_update(
                root=repo["root_1"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256="0" * 64,
                now=NOW,
            )
            assert pinned.valid is False
            assert pinned.reason == "TUF_ROOT_SHA256_MISMATCH"
            assert pinned.failed_path is None
            assert pinned.updates == ()
            assert pinned.attempts == ()
            assert hits[hit_count:] == []


class TestFetchTufVerifiedTarget:
    @staticmethod
    def create_target_repository(
        base_url: str,
        *,
        consistent_snapshot: bool = True,
        with_delegated: bool = False,
        target_path: str = "skill-publication.json",
        target_content: str = '{"frozen":"publication-envelope"}',
        path_hash_prefixes: list[str] | None = None,
        mirror_targets_content: list[str] | None = None,
    ) -> dict[str, Any]:
        target_bytes = target_content.encode("utf-8")
        target_sha = hashlib.sha256(target_bytes).hexdigest()
        target_entry = {
            **make_target(),
            "length": len(target_bytes),
            "hashes": {"sha256": target_sha},
        }
        root_key = generate_key("ed25519")
        targets_key = generate_key("ecdsa")
        snapshot_key = generate_key("ed25519")
        timestamp_key = generate_key("ecdsa")
        mirrors_key = generate_key("ed25519")
        delegated_key = generate_key("ed25519")
        delegated_key_id = key_id(delegated_key.key)
        root = create_root_document(
            consistent_snapshot=True if consistent_snapshot else None,
            root_keys=[root_key],
            targets_keys=[targets_key],
            snapshot_keys=[snapshot_key],
            timestamp_keys=[timestamp_key],
            mirrors_keys=[mirrors_key],
        )
        role_def: dict[str, Any] = {
            "name": "skill-targets",
            "keyids": [delegated_key_id],
            "threshold": 1,
            "terminating": False,
        }
        if path_hash_prefixes is not None:
            role_def["path_hash_prefixes"] = path_hash_prefixes
        else:
            role_def["paths"] = ["skill-*.json"]
        delegations = (
            {
                "keys": {delegated_key_id: delegated_key.key},
                "roles": [role_def],
            }
            if with_delegated
            else None
        )
        targets = create_targets_document(
            root=root,
            targets_keys=[targets_key],
            targets={} if with_delegated else {target_path: target_entry},
            delegations=delegations,
        )
        delegated = (
            create_targets_document(
                root=root,
                targets_keys=[delegated_key],
                version=2,
                role_name="skill-targets",
                targets={target_path: target_entry},
            )
            if with_delegated
            else None
        )
        snapshot = create_snapshot_document(
            root=root,
            targets=targets,
            snapshot_keys=[snapshot_key],
            delegated={"skill-targets": delegated} if delegated is not None else None,
        )
        timestamp = create_timestamp_document(
            root=root,
            snapshot=snapshot,
            timestamp_keys=[timestamp_key],
        )
        mirrors = create_mirrors_document(
            root=root,
            mirrors_keys=[mirrors_key],
            mirrors=[
                make_mirror_entry(
                    urlbase=f"{base_url}/m",
                    metapath="meta/",
                    targetspath="targets/",
                    metacontent=["*.json"],
                    targetscontent=mirror_targets_content or ["*.json"],
                )
            ],
        )
        target_filename = (
            tuf_verify_module._tuf_consistent_target_filename(target_sha, target_path)
            if consistent_snapshot
            else target_path
        )
        return {
            "consistent_snapshot": consistent_snapshot,
            "with_delegated": with_delegated,
            "target_path": target_path,
            "target_content": target_content,
            "target_bytes": target_bytes,
            "target_sha": target_sha,
            "target_filename": target_filename,
            "root": root,
            "targets": targets,
            "delegated": delegated,
            "snapshot": snapshot,
            "timestamp": timestamp,
            "mirrors": mirrors,
        }

    @staticmethod
    def set_target_routes(routes: dict[str, tuple[Any, ...]], repo: dict[str, Any]) -> None:
        prefix = "/m/meta"
        snapshot_name = "1.snapshot.json" if repo["consistent_snapshot"] else "snapshot.json"
        targets_name = "1.targets.json" if repo["consistent_snapshot"] else "targets.json"
        routes[f"{prefix}/timestamp.json"] = (
            200,
            {},
            repo["timestamp"]["text"].encode("utf-8"),
            0.0,
        )
        routes[f"{prefix}/{snapshot_name}"] = (
            200,
            {},
            repo["snapshot"]["text"].encode("utf-8"),
            0.0,
        )
        routes[f"{prefix}/{targets_name}"] = (
            200,
            {},
            repo["targets"]["text"].encode("utf-8"),
            0.0,
        )
        if repo.get("delegated") is not None:
            routes[f"{prefix}/2.skill-targets.json"] = (
                200,
                {},
                repo["delegated"]["text"].encode("utf-8"),
                0.0,
            )
        routes[f"/m/targets/{repo['target_filename']}"] = (
            200,
            {},
            repo["target_bytes"],
            0.0,
        )

    def test_fetches_nested_target_paths_and_validates_nested_install_state(self):
        routes: dict[str, tuple[Any, ...]] = {}
        target_path = "nested/dir/skill-publication.json"
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_target_repository(
                base_url,
                target_path=target_path,
                mirror_targets_content=["nested/dir/*.json"],
            )
            self.set_target_routes(routes, repo)
            result = fetch_tuf_verified_target(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                target_path=target_path,
                now=NOW,
            )
            assert result.valid is True
            assert result.target_path == target_path
            expected_filename = (
                f"nested/dir/{repo['target_sha']}.skill-publication.json"
            )
            assert result.document is not None
            assert result.document.path == expected_filename
            assert hits[-1] == f"/m/targets/{expected_filename}"
            batch = fetch_tuf_verified_targets(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                target_paths=[target_path],
                now=NOW,
            )
            assert batch.valid is True
            install_state = create_tuf_install_state(batch)
            assert list(install_state.targets) == [target_path]
            verified = verify_tuf_install_state(
                install_state,
                {target_path: repo["target_bytes"]},
            )
            assert verified.valid is True
            assert verified.reason == "verified"
            pruned = prune_tuf_install_state(install_state, [target_path])
            assert pruned.remaining_target_paths == ()
            assert pruned.removed[0].target_path == target_path

    def test_fetches_verified_top_level_delegated_and_legacy_targets(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_target_repository(base_url, consistent_snapshot=True)
            self.set_target_routes(routes, repo)
            result = fetch_tuf_verified_target(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                target_path=repo["target_path"],
                now=NOW,
            )
            assert isinstance(result, TufVerifiedTargetResult)
            assert result.valid is True
            assert result.reason == "fetched"
            assert result.root_sha256 == repo["root"]["document_sha256"]
            assert result.root_version == 1
            assert result.repository_id == REPOSITORY_ID
            assert result.consistent_snapshot is True
            assert result.target_path == repo["target_path"]
            assert result.targets_role == "targets"
            assert result.targets_version == 1
            assert result.target_sha256 == repo["target_sha"]
            assert result.length == len(repo["target_bytes"])
            assert result.document is not None
            assert result.document.path == repo["target_filename"]
            assert result.document.url == f"{base_url}/m/targets/{repo['target_filename']}"
            assert result.document.sha256 == repo["target_sha"]
            assert result.document.bytes == repo["target_bytes"]
            assert result.metadata is not None
            assert result.metadata.valid is True
            assert len(result.attempts) == 4
            assert hits == [
                "/m/meta/timestamp.json",
                "/m/meta/1.snapshot.json",
                "/m/meta/1.targets.json",
                f"/m/targets/{repo['target_filename']}",
            ]

        routes = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_target_repository(
                base_url,
                consistent_snapshot=True,
                with_delegated=True,
                target_path="skill-demo.json",
            )
            self.set_target_routes(routes, repo)
            result = fetch_tuf_verified_target(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                target_path="skill-demo.json",
                now=NOW,
            )
            assert result.valid is True
            assert result.targets_role == "skill-targets"
            assert result.targets_version == 2
            assert result.document is not None
            assert result.document.path == f"{repo['target_sha']}.skill-demo.json"
            assert hits == [
                "/m/meta/timestamp.json",
                "/m/meta/1.snapshot.json",
                "/m/meta/1.targets.json",
                "/m/meta/2.skill-targets.json",
                f"/m/targets/{repo['target_sha']}.skill-demo.json",
            ]

        routes = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_target_repository(base_url, consistent_snapshot=False)
            self.set_target_routes(routes, repo)
            result = fetch_tuf_verified_target(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                target_path=repo["target_path"],
                now=NOW,
            )
            assert result.valid is True
            assert result.consistent_snapshot is False
            assert result.document is not None
            assert result.document.path == "skill-publication.json"
            assert result.document.url == f"{base_url}/m/targets/skill-publication.json"
            assert hits[-1] == "/m/targets/skill-publication.json"

    def test_fails_closed_for_path_resolution_metadata_digest_and_size(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_target_repository(base_url)
            self.set_target_routes(routes, repo)

            invalid_path = fetch_tuf_verified_target(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                target_path="../skill.json",
                now=NOW,
            )
            assert invalid_path.valid is False
            assert invalid_path.reason == "TUF_TARGET_PATH_INVALID"
            assert invalid_path.attempts == ()
            assert invalid_path.metadata is None
            assert hits == []

            missing_target = fetch_tuf_verified_target(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                target_path="skill-missing.json",
                now=NOW,
            )
            assert missing_target.valid is False
            assert missing_target.reason == "TUF_TARGET_NOT_FOUND"
            assert missing_target.metadata is not None
            assert missing_target.metadata.valid is True
            assert hits == [
                "/m/meta/timestamp.json",
                "/m/meta/1.snapshot.json",
                "/m/meta/1.targets.json",
            ]

        routes = {}
        with local_mirror_server(routes) as (base_url, _hits):
            repo = self.create_target_repository(base_url)
            self.set_target_routes(routes, repo)
            del routes["/m/meta/1.snapshot.json"]
            missing_metadata = fetch_tuf_verified_target(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                target_path=repo["target_path"],
                now=NOW,
            )
            assert missing_metadata.valid is False
            assert missing_metadata.reason == "TUF_MIRROR_FETCH_FAILED"
            assert missing_metadata.failed_path == "1.snapshot.json"
            assert missing_metadata.metadata is not None
            assert missing_metadata.metadata.valid is False

        routes = {}
        with local_mirror_server(routes) as (base_url, _hits):
            repo = self.create_target_repository(base_url)
            self.set_target_routes(routes, repo)
            tampered = repo["target_content"].replace("frozen", "frozeN").encode("utf-8")
            assert len(tampered) == len(repo["target_bytes"])
            routes[f"/m/targets/{repo['target_filename']}"] = (200, {}, tampered, 0.0)
            digest_failure = fetch_tuf_verified_target(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                target_path=repo["target_path"],
                now=NOW,
            )
            assert digest_failure.valid is False
            assert digest_failure.reason == "TUF_MIRROR_FETCH_FAILED"
            assert digest_failure.failed_path == repo["target_filename"]
            assert digest_failure.metadata is not None
            assert digest_failure.metadata.valid is True
            assert digest_failure.attempts[-1].reason == "TUF_MIRROR_FETCH_DIGEST_MISMATCH"

        routes = {}
        with local_mirror_server(routes) as (base_url, _hits):
            repo = self.create_target_repository(
                base_url, target_content="x" * 4096
            )
            self.set_target_routes(routes, repo)
            oversized = fetch_tuf_verified_target(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                target_path=repo["target_path"],
                max_bytes=2048,
                now=NOW,
            )
            assert oversized.valid is False
            assert oversized.reason == "TUF_MIRROR_FETCH_TOO_LARGE"
            assert oversized.failed_path == repo["target_filename"]
            assert oversized.metadata is not None
            assert oversized.metadata.valid is True

        import signet_registry as package

        for name in ("TufVerifiedTargetResult", "fetch_tuf_verified_target"):
            assert name in package.__all__
    def test_supports_long_consistent_target_paths_and_path_hash_prefixes(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            long_path = ("a" * 195) + ".json"
            assert len(long_path) == 200
            repo = self.create_target_repository(
                base_url, consistent_snapshot=True, target_path=long_path
            )
            self.set_target_routes(routes, repo)
            result = fetch_tuf_verified_target(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                target_path=long_path,
                now=NOW,
            )
            assert result.valid is True
            assert result.target_path == long_path
            assert result.document is not None
            assert result.document.path == f"{repo['target_sha']}.{long_path}"
            assert len(result.document.path) == 265
            assert hits[-1] == f"/m/targets/{repo['target_sha']}.{long_path}"

        routes = {}
        with local_mirror_server(routes) as (base_url, hits):
            hashed_path = "hashed-demo.json"
            prefix = hashlib.sha256(hashed_path.encode("utf-8")).hexdigest()[:12]
            repo = self.create_target_repository(
                base_url,
                consistent_snapshot=True,
                with_delegated=True,
                target_path=hashed_path,
                path_hash_prefixes=[prefix],
            )
            self.set_target_routes(routes, repo)
            result = fetch_tuf_verified_target(
                root=repo["root"]["text"],
                mirrors=repo["mirrors"]["text"],
                expected_root_sha256=repo["root"]["document_sha256"],
                target_path=hashed_path,
                now=NOW,
            )
            assert result.valid is True
            assert result.targets_role == "skill-targets"
            assert result.targets_version == 2
            assert result.document is not None
            assert result.document.path == f"{repo['target_sha']}.{hashed_path}"
            assert hits[-1] == f"/m/targets/{repo['target_sha']}.{hashed_path}"

class TestRefreshTufClient:
    @staticmethod
    def create_repository(
        base_url: str, *, consistent: bool = False
    ) -> dict[str, Any]:
        root_key1 = generate_key("ed25519")
        root_key2 = generate_key("ed25519")
        targets_key = generate_key("ecdsa")
        mirrors_key = generate_key("ed25519")
        snapshot_key = generate_key("ed25519")
        timestamp_key = generate_key("ecdsa")
        common_root_kwargs = {
            "targets_keys": [targets_key],
            "snapshot_keys": [snapshot_key] if consistent else [],
            "timestamp_keys": [timestamp_key] if consistent else [],
            "mirrors_keys": [mirrors_key],
        }
        root1 = create_root_document(
            consistent_snapshot=True if consistent else None,
            root_keys=[root_key1],
            **common_root_kwargs,
        )
        root2 = create_root_document(
            version=2,
            expires="2036-01-02T03:04:05Z",
            consistent_snapshot=True if consistent else None,
            root_keys=[root_key2],
            signers=[root_key1, root_key2],
            **common_root_kwargs,
        )
        mirror_entry = make_mirror_entry(
            urlbase=f"{base_url}/m",
            metapath="meta/",
            targetspath="targets/",
            metacontent=["*.json"],
            targetscontent=["*.json"],
        )
        targets1 = create_targets_document(root=root1, targets_keys=[targets_key])
        targets2 = create_targets_document(
            root=root2, targets_keys=[targets_key], version=2
        )
        mirrors1 = create_mirrors_document(
            root=root1,
            mirrors_keys=[mirrors_key],
            mirrors=[mirror_entry],
        )
        mirrors2 = create_mirrors_document(
            root=root2,
            mirrors_keys=[mirrors_key],
            version=2,
            mirrors=[mirror_entry],
        )
        snapshot1 = None
        snapshot2 = None
        timestamp1 = None
        timestamp2 = None
        if consistent:
            snapshot1 = create_snapshot_document(
                root=root1, targets=targets1, snapshot_keys=[snapshot_key]
            )
            snapshot2 = create_snapshot_document(
                root=root2,
                targets=targets2,
                snapshot_keys=[snapshot_key],
                version=2,
            )
            timestamp1 = create_timestamp_document(
                root=root1, snapshot=snapshot1, timestamp_keys=[timestamp_key]
            )
            timestamp2 = create_timestamp_document(
                root=root2,
                snapshot=snapshot2,
                timestamp_keys=[timestamp_key],
                version=2,
            )
        return {
            "consistent": consistent,
            "root1": root1,
            "root2": root2,
            "targets1": targets1,
            "targets2": targets2,
            "mirrors1": mirrors1,
            "mirrors2": mirrors2,
            "snapshot1": snapshot1,
            "snapshot2": snapshot2,
            "timestamp1": timestamp1,
            "timestamp2": timestamp2,
        }

    @staticmethod
    def put_route(routes: dict[str, tuple[Any, ...]], path: str, body: Any) -> None:
        routes[path] = (
            200,
            {},
            body.encode("utf-8") if isinstance(body, str) else body,
            0.0,
        )

    def initial_state(self, routes: dict[str, tuple[Any, ...]], repo: dict[str, Any]):
        if repo["consistent"]:
            self.put_route(routes, "/m/meta/timestamp.json", repo["timestamp1"]["text"])
            self.put_route(
                routes, "/m/meta/1.snapshot.json", repo["snapshot1"]["text"]
            )
            self.put_route(routes, "/m/meta/1.targets.json", repo["targets1"]["text"])
        else:
            self.put_route(routes, "/m/meta/targets.json", repo["targets1"]["text"])
        initial = fetch_tuf_verified_metadata(
            root=repo["root1"]["text"],
            mirrors=repo["mirrors1"]["text"],
            expected_root_sha256=repo["root1"]["document_sha256"],
            now=NOW,
        )
        assert initial.valid is True
        return create_tuf_client_state(initial)

    def test_rotates_legacy_root_fetches_mirrors_syncs_metadata_and_returns_state(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_repository(base_url)
            old_state = self.initial_state(routes, repo)
            self.put_route(routes, "/m/meta/root.json", repo["root2"]["text"])
            self.put_route(routes, "/m/meta/mirrors.json", repo["mirrors2"]["text"])
            self.put_route(routes, "/m/meta/targets.json", repo["targets2"]["text"])
            hit_count = len(hits)
            result = refresh_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                previous_state=old_state,
                now=NOW,
            )
            assert isinstance(result, TufClientRefreshResult)
            assert result.valid is True
            assert result.reason == "refreshed"
            assert result.repository_id == REPOSITORY_ID
            assert result.consistent_snapshot is False
            assert result.previous_root_sha256 == repo["root1"]["document_sha256"]
            assert result.previous_root_version == 1
            assert result.root_sha256 == repo["root2"]["document_sha256"]
            assert result.root_version == 2
            assert result.root_updated is True
            assert result.root_update is not None
            assert result.root_update.valid is True
            assert result.root_update.updated is True
            assert [update.version for update in result.root_update.updates] == [2]
            assert result.mirrors_verification is not None
            assert result.mirrors_verification.valid is True
            assert result.mirrors_verification.version == 2
            assert isinstance(result.mirrors, TufVerifiedMirrorsDocument)
            assert result.mirrors.version == 2
            assert result.mirrors.sha256 == repo["mirrors2"]["document_sha256"]
            assert result.mirrors.length == len(repo["mirrors2"]["text"].encode("utf-8"))
            assert result.metadata is not None and result.metadata.valid is True
            assert result.state is not None
            assert result.state.root_sha256 == repo["root2"]["document_sha256"]
            assert result.state.root_version == 2
            assert result.state.targets.version == 2
            assert result.state.targets.text == repo["targets2"]["text"]
            assert len(result.attempts) == 3
            assert hits[hit_count:] == [
                "/m/meta/root.json",
                "/m/meta/mirrors.json",
                "/m/meta/targets.json",
            ]

    def test_rotates_consistent_root_with_versioned_mirrors_and_metadata(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_repository(base_url, consistent=True)
            old_state = self.initial_state(routes, repo)
            self.put_route(routes, "/m/meta/2.root.json", repo["root2"]["text"])
            self.put_route(routes, "/m/meta/2.mirrors.json", repo["mirrors2"]["text"])
            self.put_route(routes, "/m/meta/timestamp.json", repo["timestamp2"]["text"])
            self.put_route(
                routes, "/m/meta/2.snapshot.json", repo["snapshot2"]["text"]
            )
            self.put_route(routes, "/m/meta/2.targets.json", repo["targets2"]["text"])
            hit_count = len(hits)
            result = refresh_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                previous_state=old_state,
                now=NOW,
            )
            assert result.valid is True
            assert result.root_updated is True
            assert result.root_version == 2
            assert result.root_sha256 == repo["root2"]["document_sha256"]
            assert result.consistent_snapshot is True
            assert result.mirrors_verification is not None
            assert result.mirrors_verification.version == 2
            assert result.metadata is not None and result.metadata.valid is True
            assert result.metadata.timestamp is not None
            assert result.metadata.timestamp.path == "timestamp.json"
            assert result.metadata.snapshot is not None
            assert result.metadata.snapshot.path == "2.snapshot.json"
            assert result.metadata.targets is not None
            assert result.metadata.targets.path == "2.targets.json"
            assert result.state is not None
            assert result.state.consistent_snapshot is True
            assert result.state.timestamp is not None and result.state.timestamp.version == 2
            assert result.state.snapshot is not None and result.state.snapshot.version == 2
            assert result.state.targets.version == 2
            assert len(result.attempts) == 6
            assert hits[hit_count:] == [
                "/m/meta/2.root.json",
                "/m/meta/3.root.json",
                "/m/meta/2.mirrors.json",
                "/m/meta/timestamp.json",
                "/m/meta/2.snapshot.json",
                "/m/meta/2.targets.json",
            ]

    def test_up_to_date_explicit_mirrors_failures_and_invalid_inputs(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_repository(base_url)
            old_state = self.initial_state(routes, repo)

            self.put_route(routes, "/m/meta/root.json", repo["root1"]["text"])
            self.put_route(routes, "/m/meta/targets.json", repo["targets1"]["text"])
            hit_count = len(hits)
            up_to_date = refresh_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                now=NOW,
            )
            assert up_to_date.valid is True
            assert up_to_date.root_updated is False
            assert up_to_date.root_version == 1
            assert up_to_date.mirrors_verification is not None
            assert up_to_date.mirrors_verification.version == 1
            assert up_to_date.metadata is not None and up_to_date.metadata.valid is True
            assert up_to_date.state is not None
            assert up_to_date.state.root_version == 1
            assert up_to_date.state.targets.version == 1
            assert len(up_to_date.attempts) == 2
            assert hits[hit_count:] == ["/m/meta/root.json", "/m/meta/targets.json"]

            self.put_route(routes, "/m/meta/root.json", repo["root2"]["text"])
            self.put_route(routes, "/m/meta/targets.json", repo["targets2"]["text"])
            hit_count = len(hits)
            explicit = refresh_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                updated_mirrors=repo["mirrors2"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                previous_state=old_state,
                now=NOW,
            )
            assert explicit.valid is True
            assert explicit.root_updated is True
            assert explicit.state is not None and explicit.state.root_version == 2
            assert explicit.mirrors_verification is not None
            assert explicit.mirrors_verification.version == 2
            assert len(explicit.attempts) == 2
            assert hits[hit_count:] == ["/m/meta/root.json", "/m/meta/targets.json"]

            hit_count = len(hits)
            missing_mirrors = refresh_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                now=NOW,
            )
            assert missing_mirrors.valid is False
            assert missing_mirrors.reason == "TUF_MIRROR_FETCH_FAILED"
            assert missing_mirrors.failed_path == "mirrors.json"
            assert missing_mirrors.root_updated is True
            assert missing_mirrors.root_update is not None
            assert missing_mirrors.root_update.valid is True
            assert missing_mirrors.metadata is None
            assert missing_mirrors.state is None
            assert missing_mirrors.mirrors_verification is None
            assert len(missing_mirrors.attempts) == 2
            assert hits[hit_count:] == ["/m/meta/root.json", "/m/meta/mirrors.json"]

            hit_count = len(hits)
            invalid_updated = refresh_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                updated_mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                now=NOW,
            )
            assert invalid_updated.valid is False
            assert invalid_updated.reason.startswith("TUF_MIRRORS_")
            assert invalid_updated.root_updated is True
            assert invalid_updated.mirrors_verification is not None
            assert invalid_updated.mirrors_verification.valid is False
            assert invalid_updated.metadata is None
            assert invalid_updated.state is None
            assert len(invalid_updated.attempts) == 1
            assert hits[hit_count:] == ["/m/meta/root.json"]

            self.put_route(routes, "/m/meta/targets.json", b"not-json")
            metadata_failure = refresh_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                updated_mirrors=repo["mirrors2"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                now=NOW,
            )
            assert metadata_failure.valid is False
            assert metadata_failure.root_updated is True
            assert metadata_failure.metadata is not None
            assert metadata_failure.metadata.valid is False
            assert metadata_failure.state is None
            assert len(metadata_failure.attempts) == 2

            hit_count = len(hits)
            conflict = refresh_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                previous_state=old_state,
                previous_targets=repo["targets1"]["text"],
                now=NOW,
            )
            assert conflict.valid is False
            assert conflict.reason == "TUF_CLIENT_REFRESH_INVALID"
            assert conflict.attempts == ()
            state_mismatch = refresh_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root2"]["document_sha256"],
                previous_state=old_state,
                now=NOW,
            )
            assert state_mismatch.valid is False
            assert state_mismatch.reason == "TUF_CLIENT_STATE_INVALID"
            invalid_timeout = refresh_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                timeout_ms=0,
                now=NOW,
            )
            assert invalid_timeout.valid is False
            assert invalid_timeout.reason == "TUF_ROOT_UPDATE_INVALID"
            assert invalid_timeout.root_update is not None
            assert invalid_timeout.root_update.valid is False
            assert hits[hit_count:] == []

            import signet_registry as package

            for name in (
                "TufClientRefreshResult",
                "TufVerifiedMirrorsDocument",
                "refresh_tuf_client",
            ):
                assert name in package.__all__

    @staticmethod
    def create_multi_root_repository(base_url: str) -> dict[str, Any]:
        root_key1 = generate_key("ed25519")
        root_key2 = generate_key("ed25519")
        root_key3 = generate_key("ed25519")
        targets_key = generate_key("ecdsa")
        mirrors_key = generate_key("ed25519")
        snapshot_key = generate_key("ed25519")
        timestamp_key = generate_key("ecdsa")
        common = {
            "consistent_snapshot": True,
            "targets_keys": [targets_key],
            "snapshot_keys": [snapshot_key],
            "timestamp_keys": [timestamp_key],
            "mirrors_keys": [mirrors_key],
        }
        root1 = create_root_document(root_keys=[root_key1], **common)
        root2 = create_root_document(
            version=2,
            expires="2036-01-02T03:04:05Z",
            root_keys=[root_key2],
            signers=[root_key1, root_key2],
            **common,
        )
        root3 = create_root_document(
            version=3,
            expires="2037-01-02T03:04:05Z",
            root_keys=[root_key3],
            signers=[root_key2, root_key3],
            **common,
        )
        mirror_entry = make_mirror_entry(
            urlbase=f"{base_url}/m",
            metapath="meta/",
            targetspath="targets/",
            metacontent=["*.json"],
            targetscontent=["*.json"],
        )
        mirrors1 = create_mirrors_document(
            root=root1, mirrors_keys=[mirrors_key], mirrors=[mirror_entry]
        )
        mirrors2 = create_mirrors_document(
            root=root2,
            mirrors_keys=[mirrors_key],
            version=2,
            mirrors=[mirror_entry],
        )
        mirrors3 = create_mirrors_document(
            root=root3,
            mirrors_keys=[mirrors_key],
            version=3,
            mirrors=[mirror_entry],
        )
        targets3 = create_targets_document(
            root=root3, targets_keys=[targets_key], version=3
        )
        snapshot3 = create_snapshot_document(
            root=root3,
            targets=targets3,
            snapshot_keys=[snapshot_key],
            version=3,
        )
        timestamp3 = create_timestamp_document(
            root=root3,
            snapshot=snapshot3,
            timestamp_keys=[timestamp_key],
            version=3,
        )
        return {
            "root1": root1,
            "root2": root2,
            "root3": root3,
            "mirrors1": mirrors1,
            "mirrors2": mirrors2,
            "mirrors3": mirrors3,
            "targets3": targets3,
            "snapshot3": snapshot3,
            "timestamp3": timestamp3,
        }

    def test_traverses_consistent_multi_root_chain_with_reissued_mirrors(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_multi_root_repository(base_url)
            self.put_route(routes, "/m/meta/2.root.json", repo["root2"]["text"])
            self.put_route(routes, "/m/meta/3.root.json", repo["root3"]["text"])
            self.put_route(routes, "/m/meta/2.mirrors.json", repo["mirrors2"]["text"])
            self.put_route(routes, "/m/meta/3.mirrors.json", repo["mirrors3"]["text"])
            self.put_route(routes, "/m/meta/timestamp.json", repo["timestamp3"]["text"])
            self.put_route(routes, "/m/meta/3.snapshot.json", repo["snapshot3"]["text"])
            self.put_route(routes, "/m/meta/3.targets.json", repo["targets3"]["text"])
            hit_count = len(hits)
            auto = refresh_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                now=NOW,
            )
            assert auto.valid is True
            assert auto.root_updated is True
            assert auto.root_version == 3
            assert auto.root_sha256 == repo["root3"]["document_sha256"]
            assert auto.consistent_snapshot is True
            assert auto.root_update is not None
            assert [(u.version, u.consistent_snapshot) for u in auto.root_update.updates] == [
                (2, True),
                (3, True),
            ]
            assert auto.mirrors_verification is not None
            assert auto.mirrors_verification.valid is True
            assert auto.mirrors_verification.version == 3
            assert auto.mirrors is not None
            assert auto.mirrors.version == 3
            assert auto.mirrors.sha256 == repo["mirrors3"]["document_sha256"]
            assert auto.metadata is not None and auto.metadata.valid is True
            assert auto.metadata.timestamp is not None
            assert auto.metadata.timestamp.path == "timestamp.json"
            assert auto.metadata.snapshot is not None
            assert auto.metadata.snapshot.path == "3.snapshot.json"
            assert auto.metadata.targets is not None
            assert auto.metadata.targets.path == "3.targets.json"
            assert auto.state is not None
            assert auto.state.root_version == 3
            assert auto.state.timestamp is not None and auto.state.timestamp.version == 3
            assert auto.state.snapshot is not None and auto.state.snapshot.version == 3
            assert auto.state.targets.version == 3
            assert len(auto.attempts) == 8
            assert hits[hit_count:] == [
                "/m/meta/2.root.json",
                "/m/meta/3.root.json",
                "/m/meta/4.root.json",
                "/m/meta/2.mirrors.json",
                "/m/meta/3.mirrors.json",
                "/m/meta/timestamp.json",
                "/m/meta/3.snapshot.json",
                "/m/meta/3.targets.json",
            ]

            routes.pop("/m/meta/3.mirrors.json", None)
            hit_count = len(hits)
            supplied = refresh_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                updated_mirrors=repo["mirrors3"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                now=NOW,
            )
            assert supplied.valid is True
            assert supplied.root_updated is True
            assert supplied.root_version == 3
            assert supplied.mirrors_verification is not None
            assert supplied.mirrors_verification.version == 3
            assert supplied.state is not None and supplied.state.root_version == 3
            assert len(supplied.attempts) == 7
            assert hits[hit_count:] == [
                "/m/meta/2.root.json",
                "/m/meta/3.root.json",
                "/m/meta/4.root.json",
                "/m/meta/2.mirrors.json",
                "/m/meta/timestamp.json",
                "/m/meta/3.snapshot.json",
                "/m/meta/3.targets.json",
            ]

    def test_multi_root_chain_fails_closed_when_intermediate_mirrors_missing_or_invalid(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_multi_root_repository(base_url)
            self.put_route(routes, "/m/meta/2.root.json", repo["root2"]["text"])
            self.put_route(routes, "/m/meta/3.root.json", repo["root3"]["text"])
            self.put_route(routes, "/m/meta/2.mirrors.json", repo["mirrors2"]["text"])
            hit_count = len(hits)
            missing = refresh_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                now=NOW,
            )
            assert missing.valid is False
            assert missing.reason == "TUF_MIRROR_FETCH_FAILED"
            assert missing.failed_path == "3.mirrors.json"
            assert missing.root_updated is True
            assert missing.root_version == 3
            assert missing.mirrors_verification is None
            assert missing.metadata is None
            assert missing.state is None
            assert len(missing.attempts) == 5
            assert hits[hit_count:] == [
                "/m/meta/2.root.json",
                "/m/meta/3.root.json",
                "/m/meta/4.root.json",
                "/m/meta/2.mirrors.json",
                "/m/meta/3.mirrors.json",
            ]

            routes.pop("/m/meta/2.mirrors.json", None)
            hit_count = len(hits)
            supplied_missing = refresh_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                updated_mirrors=repo["mirrors3"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                now=NOW,
            )
            assert supplied_missing.valid is False
            assert supplied_missing.reason == "TUF_MIRROR_FETCH_FAILED"
            assert supplied_missing.failed_path == "2.mirrors.json"
            assert supplied_missing.root_updated is True
            assert supplied_missing.root_version == 3
            assert supplied_missing.state is None
            assert len(supplied_missing.attempts) == 4
            assert hits[hit_count:] == [
                "/m/meta/2.root.json",
                "/m/meta/3.root.json",
                "/m/meta/4.root.json",
                "/m/meta/2.mirrors.json",
            ]

            self.put_route(routes, "/m/meta/2.mirrors.json", repo["mirrors3"]["text"])
            hit_count = len(hits)
            invalid = refresh_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                now=NOW,
            )
            assert invalid.valid is False
            assert invalid.reason == "TUF_MIRRORS_ROOT_MISMATCH"
            assert invalid.root_updated is True
            assert invalid.root_version == 3
            assert invalid.mirrors_verification is not None
            assert invalid.mirrors_verification.valid is False
            assert invalid.metadata is None
            assert invalid.state is None
            assert len(invalid.attempts) == 4
            assert hits[hit_count:] == [
                "/m/meta/2.root.json",
                "/m/meta/3.root.json",
                "/m/meta/4.root.json",
                "/m/meta/2.mirrors.json",
            ]


class TestUpdateTufClient:
    @staticmethod
    def create_repository(base_url: str) -> dict[str, Any]:
        root_key1 = generate_key("ed25519")
        root_key2 = generate_key("ed25519")
        targets_key = generate_key("ecdsa")
        mirrors_key = generate_key("ed25519")
        snapshot_key = generate_key("ed25519")
        timestamp_key = generate_key("ecdsa")
        alpha_path = "alpha.json"
        beta_path = "beta.json"
        alpha_content = '{"target":"alpha"}'
        beta_content = '{"target":"beta"}'
        alpha_bytes = alpha_content.encode("utf-8")
        beta_bytes = beta_content.encode("utf-8")
        alpha_sha = sha256_hex(alpha_bytes)
        beta_sha = sha256_hex(beta_bytes)
        common_root_kwargs = {
            "consistent_snapshot": True,
            "targets_keys": [targets_key],
            "snapshot_keys": [snapshot_key],
            "timestamp_keys": [timestamp_key],
            "mirrors_keys": [mirrors_key],
        }
        root1 = create_root_document(root_keys=[root_key1], **common_root_kwargs)
        root2 = create_root_document(
            version=2,
            expires=ROTATED_ROOT_EXPIRES,
            root_keys=[root_key2],
            signers=[root_key1, root_key2],
            **common_root_kwargs,
        )
        mirror_entry = make_mirror_entry(
            urlbase=f"{base_url}/m",
            metapath="meta/",
            targetspath="targets/",
            metacontent=["*.json"],
            targetscontent=["*.json"],
        )
        targets1 = create_targets_document(root=root1, targets_keys=[targets_key])
        targets2 = create_targets_document(
            root=root2,
            targets_keys=[targets_key],
            version=2,
            targets={
                alpha_path: {
                    **make_target(),
                    "length": len(alpha_bytes),
                    "hashes": {"sha256": alpha_sha},
                },
                beta_path: {
                    **make_target(),
                    "length": len(beta_bytes),
                    "hashes": {"sha256": beta_sha},
                },
            },
        )
        mirrors1 = create_mirrors_document(
            root=root1,
            mirrors_keys=[mirrors_key],
            mirrors=[mirror_entry],
        )
        mirrors2 = create_mirrors_document(
            root=root2,
            mirrors_keys=[mirrors_key],
            version=2,
            mirrors=[mirror_entry],
        )
        snapshot1 = create_snapshot_document(
            root=root1, targets=targets1, snapshot_keys=[snapshot_key]
        )
        snapshot2 = create_snapshot_document(
            root=root2, targets=targets2, snapshot_keys=[snapshot_key], version=2
        )
        timestamp1 = create_timestamp_document(
            root=root1, snapshot=snapshot1, timestamp_keys=[timestamp_key]
        )
        timestamp2 = create_timestamp_document(
            root=root2,
            snapshot=snapshot2,
            timestamp_keys=[timestamp_key],
            version=2,
        )
        return {
            "alpha_path": alpha_path,
            "beta_path": beta_path,
            "alpha_content": alpha_content,
            "beta_content": beta_content,
            "alpha_bytes": alpha_bytes,
            "beta_bytes": beta_bytes,
            "alpha_sha": alpha_sha,
            "beta_sha": beta_sha,
            "alpha_filename": f"{alpha_sha}.{alpha_path}",
            "beta_filename": f"{beta_sha}.{beta_path}",
            "root1": root1,
            "root2": root2,
            "targets1": targets1,
            "targets2": targets2,
            "mirrors1": mirrors1,
            "mirrors2": mirrors2,
            "snapshot1": snapshot1,
            "snapshot2": snapshot2,
            "timestamp1": timestamp1,
            "timestamp2": timestamp2,
        }

    @staticmethod
    def put_route(routes: dict[str, tuple[Any, ...]], path: str, body: Any) -> None:
        routes[path] = (
            200,
            {},
            body.encode("utf-8") if isinstance(body, str) else body,
            0.0,
        )

    def initial_state(self, routes: dict[str, tuple[Any, ...]], repo: dict[str, Any]):
        self.put_route(routes, "/m/meta/timestamp.json", repo["timestamp1"]["text"])
        self.put_route(routes, "/m/meta/1.snapshot.json", repo["snapshot1"]["text"])
        self.put_route(routes, "/m/meta/1.targets.json", repo["targets1"]["text"])
        initial = fetch_tuf_verified_metadata(
            root=repo["root1"]["text"],
            mirrors=repo["mirrors1"]["text"],
            expected_root_sha256=repo["root1"]["document_sha256"],
            now=NOW,
        )
        assert initial.valid is True
        return create_tuf_client_state(initial)

    def set_update_routes(
        self,
        routes: dict[str, tuple[Any, ...]],
        repo: dict[str, Any],
        *,
        overrides: dict[str, Any] | None = None,
    ) -> None:
        self.put_route(routes, "/m/meta/2.root.json", repo["root2"]["text"])
        self.put_route(routes, "/m/meta/2.mirrors.json", repo["mirrors2"]["text"])
        self.put_route(routes, "/m/meta/timestamp.json", repo["timestamp2"]["text"])
        self.put_route(routes, "/m/meta/2.snapshot.json", repo["snapshot2"]["text"])
        self.put_route(routes, "/m/meta/2.targets.json", repo["targets2"]["text"])
        self.put_route(
            routes,
            f"/m/targets/{repo['alpha_filename']}",
            repo["alpha_content"],
        )
        self.put_route(
            routes,
            f"/m/targets/{repo['beta_filename']}",
            repo["beta_content"],
        )
        for path, body in (overrides or {}).items():
            self.put_route(routes, path, body)

    def test_refreshes_across_root_rotation_and_fetches_targets_once(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_repository(base_url)
            old_state = self.initial_state(routes, repo)
            self.set_update_routes(routes, repo)
            hit_count = len(hits)
            result = update_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                previous_state=old_state,
                target_paths=[repo["alpha_path"], repo["beta_path"]],
                now=NOW,
            )
            assert isinstance(result, TufClientUpdateResult)
            assert result.valid is True
            assert result.reason == "updated"
            assert result.root_updated is True
            assert result.root_sha256 == repo["root2"]["document_sha256"]
            assert result.root_version == 2
            assert result.refresh is not None and result.refresh.valid is True
            assert result.targets is not None and result.targets.valid is True
            assert [entry.target_path for entry in result.targets.targets] == [
                repo["alpha_path"],
                repo["beta_path"],
            ]
            assert [entry.document.bytes for entry in result.targets.targets] == [
                repo["alpha_bytes"],
                repo["beta_bytes"],
            ]
            assert result.install_state is not None
            assert set(result.install_state.targets) == {
                repo["alpha_path"],
                repo["beta_path"],
            }
            alpha_install = result.install_state.targets[repo["alpha_path"]]
            assert alpha_install.sha256 == repo["alpha_sha"]
            assert alpha_install.root_version == 2
            assert alpha_install.root_sha256 == repo["root2"]["document_sha256"]
            assert hits[hit_count:] == [
                "/m/meta/2.root.json",
                "/m/meta/3.root.json",
                "/m/meta/2.mirrors.json",
                "/m/meta/timestamp.json",
                "/m/meta/2.snapshot.json",
                "/m/meta/2.targets.json",
                f"/m/targets/{repo['alpha_filename']}",
                f"/m/targets/{repo['beta_filename']}",
            ]

    def test_merges_previous_install_state_preserving_unrequested_targets(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, _hits):
            repo = self.create_repository(base_url)
            old_state = self.initial_state(routes, repo)
            self.set_update_routes(routes, repo)
            previous_install = parse_tuf_install_state(
                json.dumps(
                    {
                        "state_version": 1,
                        "repository_id": REPOSITORY_ID,
                        "targets": {
                            "keep.json": {
                                "sha256": SHA256_DIGEST,
                                "length": 17,
                                "targets_role": "targets",
                                "targets_version": 1,
                                "root_sha256": repo["root1"]["document_sha256"],
                                "root_version": 1,
                            }
                        },
                    }
                )
            )
            result = update_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                previous_state=old_state,
                previous_install_state=previous_install,
                target_paths=[repo["alpha_path"]],
                now=NOW,
            )
            assert result.valid is True
            assert result.install_state is not None
            assert sorted(result.install_state.targets) == sorted(
                [repo["alpha_path"], "keep.json"]
            )
            assert result.install_state.targets[repo["alpha_path"]].root_version == 2
            assert result.install_state.targets["keep.json"].root_version == 1

    def test_fails_closed_before_network_for_invalid_paths_or_previous_state(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_repository(base_url)
            invalid_path = update_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                target_paths=["../escape.json"],
                now=NOW,
            )
            assert invalid_path.valid is False
            assert invalid_path.reason == "TUF_TARGET_PATH_INVALID"
            assert invalid_path.target_paths == ()
            assert list(invalid_path.attempts) == []
            mismatched = parse_tuf_install_state(
                json.dumps(
                    {
                        "state_version": 1,
                        "repository_id": "other-repo",
                        "targets": {},
                    }
                )
            )
            invalid_install = update_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                repository_id=REPOSITORY_ID,
                previous_install_state=mismatched,
                target_paths=[repo["alpha_path"]],
                now=NOW,
            )
            assert invalid_install.valid is False
            assert invalid_install.reason == "TUF_INSTALL_STATE_INVALID"
            duplicate_case = update_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                target_paths=[repo["alpha_path"], "Alpha.json"],
                now=NOW,
            )
            assert duplicate_case.valid is False
            assert duplicate_case.reason == "TUF_TARGET_PATHS_INVALID"
            conflicting = parse_tuf_install_state(
                json.dumps(
                    {
                        "state_version": 1,
                        "repository_id": REPOSITORY_ID,
                        "targets": {
                            repo["alpha_path"]: {
                                "sha256": SHA256_DIGEST,
                                "length": 17,
                                "targets_role": "targets",
                                "targets_version": 1,
                                "root_sha256": repo["root1"]["document_sha256"],
                                "root_version": 1,
                            }
                        },
                    }
                )
            )
            conflict = update_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                previous_install_state=conflicting,
                target_paths=["Alpha.json"],
                now=NOW,
            )
            assert conflict.valid is False
            assert conflict.reason == "TUF_INSTALL_STATE_INVALID"
            full = parse_tuf_install_state(
                json.dumps(
                    {
                        "state_version": 1,
                        "repository_id": REPOSITORY_ID,
                        "targets": {
                            f"file-{index:03d}.json": {
                                "sha256": SHA256_DIGEST,
                                "length": 17,
                                "targets_role": "targets",
                                "targets_version": 1,
                                "root_sha256": repo["root1"]["document_sha256"],
                                "root_version": 1,
                            }
                            for index in range(256)
                        },
                    }
                )
            )
            overflow = update_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                previous_install_state=full,
                target_paths=[repo["alpha_path"]],
                now=NOW,
            )
            assert overflow.valid is False
            assert overflow.reason == "TUF_INSTALL_STATE_INVALID"
            bad_timeout = update_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                target_paths=[repo["alpha_path"]],
                timeout_ms=0,
                now=NOW,
            )
            assert bad_timeout.valid is False
            assert bad_timeout.reason == "TUF_CLIENT_UPDATE_INVALID"
            assert hits == []
            import signet_registry as package

            for name in ("TufClientUpdateResult", "update_tuf_client"):
                assert name in package.__all__

    def test_returns_refresh_success_but_no_install_state_on_target_tamper(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_repository(base_url)
            old_state = self.initial_state(routes, repo)
            self.set_update_routes(
                routes,
                repo,
                overrides={
                    f"/m/targets/{repo['alpha_filename']}": repo["alpha_content"].replace(
                        "alpha", "alpHa"
                    )
                },
            )
            hit_count = len(hits)
            result = update_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                previous_state=old_state,
                target_paths=[repo["alpha_path"], repo["beta_path"]],
                now=NOW,
            )
            assert result.valid is False
            assert result.reason == "TUF_MIRROR_FETCH_FAILED"
            assert result.failed_target_path == repo["alpha_path"]
            assert result.refresh is not None and result.refresh.valid is True
            assert result.targets is not None and result.targets.valid is False
            assert result.install_state is None
            assert hits[hit_count:] == [
                "/m/meta/2.root.json",
                "/m/meta/3.root.json",
                "/m/meta/2.mirrors.json",
                "/m/meta/timestamp.json",
                "/m/meta/2.snapshot.json",
                "/m/meta/2.targets.json",
                f"/m/targets/{repo['alpha_filename']}",
            ]

    def test_plans_staged_updates_without_writes_and_classifies_target_actions(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, hits):
            repo = self.create_repository(base_url)
            old_state = self.initial_state(routes, repo)
            self.set_update_routes(routes, repo)
            hit_count = len(hits)
            first = check_tuf_staged_update(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                previous_state=old_state,
                previous_generation_id=None,
                target_paths=[repo["alpha_path"]],
                now=NOW,
                require_pqc=False,
            )
            assert isinstance(first, TufStagedUpdatePlan)
            assert first.valid is True
            assert first.reason == "planned"
            assert first.previous_generation_id is None
            assert first.previous_root_sha256 == repo["root1"]["document_sha256"]
            assert first.root_sha256 == repo["root2"]["document_sha256"]
            assert first.root_version == 2
            assert first.repository_id == REPOSITORY_ID
            assert first.consistent_snapshot is True
            assert first.root_updated is True
            assert tuple(first.target_paths) == (repo["alpha_path"],)
            assert tuple(first.install_target_paths) == (repo["alpha_path"],)
            assert tuple(first.update_target_paths) == ()
            assert tuple(first.unchanged_target_paths) == ()
            assert first.versions == TufStagedUpdateVersions(
                root=2, targets=2, snapshot=2, timestamp=2, delegated={}
            )
            assert first.previous_versions == TufStagedUpdateVersions(
                root=1, targets=1, snapshot=1, timestamp=1, delegated={}
            )
            assert len(first.targets) == 1
            assert first.targets[0] == TufStagedUpdatePlanTarget(
                target_path=repo["alpha_path"],
                action="install",
                targets_role="targets",
                targets_version=2,
                target_sha256=repo["alpha_sha"],
                length=len(repo["alpha_bytes"]),
            )
            assert first.state is not None and first.state.root_version == 2
            assert hits[hit_count:] == [
                "/m/meta/2.root.json",
                "/m/meta/3.root.json",
                "/m/meta/2.mirrors.json",
                "/m/meta/timestamp.json",
                "/m/meta/2.snapshot.json",
                "/m/meta/2.targets.json",
            ]

            previous_install = parse_tuf_install_state(
                json.dumps(
                    {
                        "state_version": 1,
                        "repository_id": REPOSITORY_ID,
                        "targets": {
                            repo["alpha_path"]: {
                                "sha256": repo["alpha_sha"],
                                "length": len(repo["alpha_bytes"]),
                                "targets_role": "targets",
                                "targets_version": 1,
                                "root_sha256": repo["root1"]["document_sha256"],
                                "root_version": 1,
                            },
                            repo["beta_path"]: {
                                "sha256": SHA256_DIGEST,
                                "length": 7,
                                "targets_role": "targets",
                                "targets_version": 1,
                                "root_sha256": repo["root1"]["document_sha256"],
                                "root_version": 1,
                            },
                            "keep.json": {
                                "sha256": SHA256_DIGEST,
                                "length": 5,
                                "targets_role": "targets",
                                "targets_version": 1,
                                "root_sha256": repo["root1"]["document_sha256"],
                                "root_version": 1,
                            },
                        },
                    }
                )
            )
            second = check_tuf_staged_update(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                previous_state=old_state,
                previous_install_state=previous_install,
                previous_generation_id="a" * 64,
                target_paths=[repo["alpha_path"], repo["beta_path"]],
                now=NOW,
                require_pqc=False,
            )
            assert second.valid is True
            assert second.previous_generation_id == "a" * 64
            assert tuple(second.install_target_paths) == ()
            assert tuple(second.update_target_paths) == (repo["beta_path"],)
            assert tuple(second.unchanged_target_paths) == (repo["alpha_path"],)
            assert tuple(second.all_install_target_paths) == (
                "alpha.json",
                "beta.json",
                "keep.json",
            )
            assert tuple(second.preserved_target_paths) == ("keep.json",)
            assert [target.action for target in second.targets] == [
                "unchanged",
                "update",
            ]
            assert second.targets[1].previous_sha256 == SHA256_DIGEST

            before_invalid = len(hits)
            invalid_generation = check_tuf_staged_update(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                previous_state=old_state,
                previous_generation_id="not-a-digest",
                target_paths=[repo["alpha_path"]],
                now=NOW,
                require_pqc=False,
            )
            assert invalid_generation.valid is False
            assert invalid_generation.reason == "TUF_STAGED_UPDATE_INVALID"
            assert len(hits) == before_invalid
            tampered_state = replace(old_state, root_sha256="b" * 64)
            tampered = check_tuf_staged_update(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                previous_state=tampered_state,
                target_paths=[repo["alpha_path"]],
                now=NOW,
                require_pqc=False,
            )
            assert tampered.valid is False
            assert tampered.reason == "TUF_CLIENT_STATE_INVALID"
            assert len(hits) == before_invalid

    def test_creates_and_verifies_immutable_staged_generations(self):
        routes: dict[str, tuple[Any, ...]] = {}
        with local_mirror_server(routes) as (base_url, _hits):
            repo = self.create_repository(base_url)
            old_state = self.initial_state(routes, repo)
            previous_install = parse_tuf_install_state(
                json.dumps(
                    {
                        "state_version": 1,
                        "repository_id": REPOSITORY_ID,
                        "targets": {
                            repo["alpha_path"]: {
                                "sha256": repo["alpha_sha"],
                                "length": len(repo["alpha_bytes"]),
                                "targets_role": "targets",
                                "targets_version": 1,
                                "root_sha256": repo["root1"]["document_sha256"],
                                "root_version": 1,
                            },
                        },
                    }
                )
            )
            self.set_update_routes(routes, repo)
            update = update_tuf_client(
                root=repo["root1"]["text"],
                mirrors=repo["mirrors1"]["text"],
                expected_root_sha256=repo["root1"]["document_sha256"],
                previous_state=old_state,
                previous_install_state=previous_install,
                target_paths=[repo["beta_path"]],
                now=NOW,
            )
            assert update.valid is True
            assert update.reason == "updated"
            assert update.refresh is not None and update.refresh.state is not None
            assert validate_tuf_staged_update_high_water(
                update.refresh.state, update.refresh.state
            ) == {"valid": True, "reason": "verified"}
            assert validate_tuf_staged_update_high_water(
                old_state, update.refresh.state
            ) == {"valid": True, "reason": "verified"}
            rolled_back = validate_tuf_staged_update_high_water(
                update.refresh.state, old_state
            )
            assert rolled_back["valid"] is False
            assert rolled_back["reason"] == "TUF_VERSION_ROLLBACK"
            missing = create_tuf_staged_update(
                update=update,
                previous_generation_id="f" * 64,
                now=NOW,
                require_pqc=False,
            )
            assert missing.valid is False
            assert missing.reason == "TUF_STAGED_UPDATE_INVALID"
            staged = create_tuf_staged_update(
                update=update,
                previous_generation_id="f" * 64,
                previous_target_files={repo["alpha_path"]: repo["alpha_content"]},
                now=NOW,
                require_pqc=False,
            )
            assert isinstance(staged, TufStagedUpdateResult)
            assert staged.valid is True
            assert staged.reason == "staged"
            assert staged.repository_id == REPOSITORY_ID
            assert staged.root_sha256 == repo["root2"]["document_sha256"]
            assert staged.root_version == 2
            assert staged.consistent_snapshot is True
            assert staged.require_pqc is False
            assert staged.previous_generation_id == "f" * 64
            assert staged.previous_root_sha256 == repo["root1"]["document_sha256"]
            assert staged.root_updated is True
            assert staged.versions == TufStagedUpdateVersions(
                root=2, targets=2, snapshot=2, timestamp=2, delegated={}
            )
            assert staged.target_paths == (repo["alpha_path"], repo["beta_path"])
            assert staged.generation_id is not None and len(staged.generation_id) == 64
            assert staged.manifest_sha256 == staged.generation_id
            assert staged.files is not None
            assert sorted(staged.files) == [
                "client-state.json",
                "install-state.json",
                "metadata/2.snapshot.json",
                "metadata/2.targets.json",
                "metadata/timestamp.json",
                "mirrors.json",
                "root.json",
                "targets/alpha.json",
                "targets/beta.json",
            ]
            verified = verify_tuf_staged_update(
                manifest=staged.manifest_bytes,
                files=staged.files,
                generation_id=staged.generation_id,
                now=NOW,
                require_pqc=False,
            )
            assert isinstance(verified, TufStagedUpdateVerification)
            assert verified.valid is True
            assert verified.reason == "verified"
            assert verified.generation_id == staged.generation_id
            assert verified.repository_id == REPOSITORY_ID
            assert verified.root_version == 2
            assert verified.versions == TufStagedUpdateVersions(
                root=2, targets=2, snapshot=2, timestamp=2, delegated={}
            )
            assert verified.target_paths == (repo["alpha_path"], repo["beta_path"])
            assert verified.files_verified == 9
            assert (
                parse_tuf_generation_manifest(staged.manifest_bytes) == staged.manifest
            )
            pqc_mismatch = verify_tuf_staged_update(
                manifest=staged.manifest_bytes,
                files=staged.files,
                generation_id=staged.generation_id,
                now=NOW,
                require_pqc=True,
            )
            assert pqc_mismatch.valid is False
            assert pqc_mismatch.reason == "TUF_STAGED_UPDATE_PQC_MISMATCH"
            id_mismatch = verify_tuf_staged_update(
                manifest=staged.manifest_bytes,
                files=staged.files,
                generation_id="0" * 64,
                now=NOW,
                require_pqc=False,
            )
            assert id_mismatch.valid is False
            assert id_mismatch.reason == "TUF_STAGED_UPDATE_ID_MISMATCH"
            tampered_files = {
                **staged.files,
                "targets/alpha.json": b"tampered",
            }
            tampered = verify_tuf_staged_update(
                manifest=staged.manifest_bytes,
                files=tampered_files,
                generation_id=staged.generation_id,
                now=NOW,
                require_pqc=False,
            )
            assert tampered.valid is False
            assert tampered.reason == "TUF_GENERATION_CORRUPT"
            with pytest.raises(TufStagedUpdateError):
                parse_tuf_generation_manifest(
                    staged.manifest_bytes.decode("utf-8") + "\n"
                )
            manifest = json.loads(staged.manifest_bytes.decode("utf-8"))
            with pytest.raises(TufStagedUpdateError):
                parse_tuf_generation_manifest({**manifest, "extra": True})

            forged_target = b"forged-target-bytes"
            forged_target_sha = hashlib.sha256(forged_target).hexdigest()
            forged_install_state = parse_tuf_install_state(
                staged.files["install-state.json"]
            )
            forged_targets = dict(forged_install_state.targets)
            forged_targets[repo["alpha_path"]] = replace(
                forged_targets[repo["alpha_path"]],
                sha256=forged_target_sha,
                length=len(forged_target),
            )
            forged_install_bytes = serialize_tuf_install_state(
                replace(forged_install_state, targets=forged_targets)
            ).encode("utf-8")
            forged_files = {
                **staged.files,
                "targets/alpha.json": forged_target,
                "install-state.json": forged_install_bytes,
            }
            forged_manifest = json.loads(staged.manifest_bytes.decode("utf-8"))
            forged_manifest["install_state_sha256"] = hashlib.sha256(
                forged_install_bytes
            ).hexdigest()
            for entry in forged_manifest["targets"]:
                if entry["target_path"] == repo["alpha_path"]:
                    entry["sha256"] = forged_target_sha
                    entry["length"] = len(forged_target)
            for entry in forged_manifest["files"]:
                if entry["path"] == "install-state.json":
                    entry["sha256"] = hashlib.sha256(forged_install_bytes).hexdigest()
                    entry["length"] = len(forged_install_bytes)
                if entry["path"] == f"targets/{repo['alpha_path']}":
                    entry["sha256"] = forged_target_sha
                    entry["length"] = len(forged_target)
            forged_manifest_bytes = json.dumps(
                forged_manifest,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
            forged_verification = verify_tuf_staged_update(
                manifest=forged_manifest_bytes,
                files=forged_files,
                generation_id=hashlib.sha256(forged_manifest_bytes).hexdigest(),
                now=NOW,
                require_pqc=False,
            )
            assert forged_verification.valid is False
            assert forged_verification.reason == "TUF_GENERATION_CORRUPT"


            import signet_registry as package

            for name in (
                "check_tuf_staged_update",
                "create_tuf_staged_update",
                "verify_tuf_staged_update",
                "parse_tuf_generation_manifest",
                "TufStagedUpdatePlan",
                "TufStagedUpdateResult",
                "TufStagedUpdateVerification",
                "TufStagedUpdateVersions",
                "validate_tuf_staged_update_high_water",
            ):
                assert name in package.__all__


def _pqc_chain_repository(
    *,
    root_algorithm: str = "ml-dsa-65",
    targets_algorithm: str = "ml-dsa-65",
    snapshot_algorithm: str = "ml-dsa-65",
    timestamp_algorithm: str = "ml-dsa-65",
) -> dict[str, Any]:
    root_key = generate_key(root_algorithm)
    targets_key = generate_key(targets_algorithm)
    snapshot_key = generate_key(snapshot_algorithm)
    timestamp_key = generate_key(timestamp_algorithm)
    root = create_root_document(
        root_keys=[root_key],
        targets_keys=[targets_key],
        snapshot_keys=[snapshot_key],
        timestamp_keys=[timestamp_key],
    )
    targets = create_targets_document(root=root, targets_keys=[targets_key])
    snapshot = create_snapshot_document(
        root=root, targets=targets, snapshot_keys=[snapshot_key]
    )
    timestamp = create_timestamp_document(
        root=root, snapshot=snapshot, timestamp_keys=[timestamp_key]
    )
    return {
        "root": root,
        "targets": targets,
        "snapshot": snapshot,
        "timestamp": timestamp,
    }


def _pqc_delegated_repository(delegated_algorithm: str) -> dict[str, Any]:
    root_key = generate_key("ml-dsa-65")
    targets_key = generate_key("ml-dsa-65")
    snapshot_key = generate_key("ml-dsa-65")
    timestamp_key = generate_key("ml-dsa-65")
    delegated_key = generate_key(delegated_algorithm)
    delegated_key_id = key_id(delegated_key.key)
    root = create_root_document(
        root_keys=[root_key],
        targets_keys=[targets_key],
        snapshot_keys=[snapshot_key],
        timestamp_keys=[timestamp_key],
        consistent_snapshot=True,
    )
    delegations = {
        "keys": {delegated_key_id: delegated_key.key},
        "roles": [
            {
                "name": "skill-targets",
                "keyids": [delegated_key_id],
                "threshold": 1,
                "terminating": False,
                "paths": ["skill-*.json"],
            }
        ],
    }
    targets = create_targets_document(
        root=root,
        targets_keys=[targets_key],
        targets={},
        delegations=delegations,
    )
    delegated = create_targets_document(
        root=root,
        targets_keys=[delegated_key],
        targets={"skill-publication.json": make_target()},
        role_name="skill-targets",
    )
    snapshot = create_snapshot_document(
        root=root,
        targets=targets,
        snapshot_keys=[snapshot_key],
        delegated={"skill-targets": delegated},
    )
    timestamp = create_timestamp_document(
        root=root, snapshot=snapshot, timestamp_keys=[timestamp_key]
    )
    return {
        "root": root,
        "targets": targets,
        "delegated": delegated,
        "snapshot": snapshot,
        "timestamp": timestamp,
    }


def test_pqc_required_root_and_rotation():
    classical = create_repository()
    assert (
        _raw_verify_tuf_root_metadata(
            root=classical["root"]["text"],
            expected_sha256=classical["root"]["document_sha256"],
            now=NOW,
            require_pqc=True,
        ).reason
        == "TUF_PQC_THRESHOLD_NOT_MET"
    )
    assert (
        _raw_verify_tuf_root_metadata(
            root=classical["root"]["text"],
            expected_sha256=classical["root"]["document_sha256"],
            now=NOW,
            require_pqc=False,
        ).valid
        is True
    )
    assert (
        _raw_verify_tuf_root_metadata(
            root=classical["root"]["text"],
            expected_sha256=classical["root"]["document_sha256"],
            now=NOW,
            require_pqc="yes",  # type: ignore[arg-type]
        ).reason
        == "TUF_OPTION_INVALID"
    )
    pqc = create_repository("ml-dsa-65")
    assert (
        _raw_verify_tuf_root_metadata(
            root=pqc["root"]["text"],
            expected_sha256=pqc["root"]["document_sha256"],
            now=NOW,
            require_pqc=True,
        ).valid
        is True
    )

    old_key = generate_key("ml-dsa-65")
    new_key = generate_key("ml-dsa-65")
    targets_key = generate_key("ml-dsa-65")
    old_root = create_root_document(root_keys=[old_key], targets_keys=[targets_key])
    rotated = create_root_document(
        version=2,
        expires=ROTATED_ROOT_EXPIRES,
        root_keys=[new_key],
        targets_keys=[targets_key],
        signers=[old_key, new_key],
    )
    rotation = _raw_verify_tuf_root_metadata(
        root=rotated["text"],
        previous_root=old_root["text"],
        expected_sha256=rotated["document_sha256"],
        now=NOW,
        require_pqc=True,
    )
    assert rotation.valid is True
    assert rotation.checks.old_root_threshold_verified is True
    classical_rotation = _raw_verify_tuf_root_metadata(
        root=rotated["text"],
        previous_root=classical["root"]["text"],
        expected_sha256=rotated["document_sha256"],
        now=NOW,
        require_pqc=True,
    )
    assert classical_rotation.valid is False
    assert classical_rotation.reason == "TUF_PQC_THRESHOLD_NOT_MET"


def test_pqc_required_chain_roles_and_delegation():
    chain = _pqc_chain_repository()
    verify_chain = lambda repo, **extra: _raw_verify_tuf_targets_metadata(
        root=repo["root"]["text"],
        targets=repo["targets"]["text"],
        snapshot=repo["snapshot"]["text"],
        timestamp=repo["timestamp"]["text"],
        expected_root_sha256=repo["root"]["document_sha256"],
        now=NOW,
        require_pqc=True,
        **extra,
    )
    assert verify_chain(chain).valid is True
    role_options = {
        "root": "root_algorithm",
        "targets": "targets_algorithm",
        "snapshot": "snapshot_algorithm",
        "timestamp": "timestamp_algorithm",
    }
    for role, option in role_options.items():
        classical_role = _pqc_chain_repository(**{option: "ed25519"})
        result = verify_chain(classical_role)
        assert result.valid is False, role
        assert result.reason == "TUF_PQC_THRESHOLD_NOT_MET", role

    pqc = _raw_verify_tuf_snapshot_metadata(
        root=chain["root"]["text"],
        snapshot=chain["snapshot"]["text"],
        expected_root_sha256=chain["root"]["document_sha256"],
        now=NOW,
        require_pqc=True,
    )
    assert pqc.valid is True
    classical_snapshot = _pqc_chain_repository(snapshot_algorithm="ed25519")
    assert (
        _raw_verify_tuf_snapshot_metadata(
            root=classical_snapshot["root"]["text"],
            snapshot=classical_snapshot["snapshot"]["text"],
            expected_root_sha256=classical_snapshot["root"]["document_sha256"],
            now=NOW,
            require_pqc=True,
        ).reason
        == "TUF_PQC_THRESHOLD_NOT_MET"
    )
    pqc_timestamp = _raw_verify_tuf_timestamp_metadata(
        root=chain["root"]["text"],
        timestamp=chain["timestamp"]["text"],
        snapshot=chain["snapshot"]["text"],
        expected_root_sha256=chain["root"]["document_sha256"],
        now=NOW,
        require_pqc=True,
    )
    assert pqc_timestamp.valid is True
    classical_timestamp = _pqc_chain_repository(timestamp_algorithm="ed25519")
    assert (
        _raw_verify_tuf_timestamp_metadata(
            root=classical_timestamp["root"]["text"],
            timestamp=classical_timestamp["timestamp"]["text"],
            snapshot=classical_timestamp["snapshot"]["text"],
            expected_root_sha256=classical_timestamp["root"]["document_sha256"],
            now=NOW,
            require_pqc=True,
        ).reason
        == "TUF_PQC_THRESHOLD_NOT_MET"
    )

    pqc_delegated = _pqc_delegated_repository("ml-dsa-65")
    delegated_result = verify_chain(
        pqc_delegated,
        delegated_roles={"skill-targets": pqc_delegated["delegated"]["text"]},
    )
    assert delegated_result.valid is True
    classical_delegated = _pqc_delegated_repository("ed25519")
    classical_delegated_result = verify_chain(
        classical_delegated,
        delegated_roles={"skill-targets": classical_delegated["delegated"]["text"]},
    )
    assert classical_delegated_result.valid is False
    assert classical_delegated_result.reason == "TUF_PQC_THRESHOLD_NOT_MET"


def test_pqc_required_mirrors_and_high_level_helpers():
    root_key = generate_key("ml-dsa-65")
    targets_key = generate_key("ml-dsa-65")
    mirror_pqc_key = generate_key("ml-dsa-65")
    mirror_classical_key = generate_key("ed25519")
    root = create_root_document(
        root_keys=[root_key],
        targets_keys=[targets_key],
        mirrors_keys=[mirror_pqc_key, mirror_classical_key],
        mirrors_threshold=1,
    )
    pqc_mirrors = create_mirrors_document(
        root=root,
        mirrors_keys=[mirror_pqc_key, mirror_classical_key],
        signers=[mirror_pqc_key],
    )
    classical_mirrors = create_mirrors_document(
        root=root,
        mirrors_keys=[mirror_pqc_key, mirror_classical_key],
        signers=[mirror_classical_key],
    )
    assert (
        _raw_verify_tuf_mirrors_metadata(
            root=root["text"],
            mirrors=pqc_mirrors["text"],
            expected_root_sha256=root["document_sha256"],
            now=NOW,
            require_pqc=True,
        ).valid
        is True
    )
    assert (
        _raw_verify_tuf_mirrors_metadata(
            root=root["text"],
            mirrors=classical_mirrors["text"],
            expected_root_sha256=root["document_sha256"],
            now=NOW,
            require_pqc=True,
        ).reason
        == "TUF_PQC_THRESHOLD_NOT_MET"
    )
    assert (
        _raw_select_tuf_mirror_candidates(
            root=root["text"],
            mirrors=classical_mirrors["text"],
            expected_root_sha256=root["document_sha256"],
            kind="metadata",
            path="targets.json",
            now=NOW,
            require_pqc=True,
        ).reason
        == "TUF_PQC_THRESHOLD_NOT_MET"
    )
    assert (
        _raw_fetch_tuf_mirror_resource(
            root=root["text"],
            mirrors=classical_mirrors["text"],
            expected_root_sha256=root["document_sha256"],
            kind="metadata",
            path="targets.json",
            now=NOW,
            require_pqc=True,
        ).reason
        == "TUF_PQC_THRESHOLD_NOT_MET"
    )

    classical_root_key = generate_key("ed25519")
    classical_targets_key = generate_key("ed25519")
    classical_mirror_key = generate_key("ed25519")
    classical_root = create_root_document(
        root_keys=[classical_root_key],
        targets_keys=[classical_targets_key],
        mirrors_keys=[classical_mirror_key],
    )
    classical_targets = create_targets_document(
        root=classical_root, targets_keys=[classical_targets_key]
    )
    classical_mirror_doc = create_mirrors_document(
        root=classical_root, mirrors_keys=[classical_mirror_key]
    )
    assert (
        _raw_fetch_tuf_verified_root_update(
            root=classical_root["text"],
            mirrors=classical_mirror_doc["text"],
            expected_root_sha256=classical_root["document_sha256"],
            now=NOW,
            require_pqc=True,
        ).reason
        == "TUF_PQC_THRESHOLD_NOT_MET"
    )
    assert (
        _raw_refresh_tuf_client(
            root=classical_root["text"],
            mirrors=classical_mirror_doc["text"],
            expected_root_sha256=classical_root["document_sha256"],
            now=NOW,
            require_pqc=True,
        ).reason
        == "TUF_PQC_THRESHOLD_NOT_MET"
    )
    assert (
        _raw_fetch_tuf_verified_target(
            root=classical_root["text"],
            mirrors=classical_mirror_doc["text"],
            expected_root_sha256=classical_root["document_sha256"],
            target_path="skill-publication.json",
            now=NOW,
            require_pqc=True,
        ).reason
        == "TUF_PQC_THRESHOLD_NOT_MET"
    )
    assert (
        _raw_fetch_tuf_verified_targets(
            root=classical_root["text"],
            mirrors=classical_mirror_doc["text"],
            expected_root_sha256=classical_root["document_sha256"],
            target_paths=["skill-publication.json"],
            now=NOW,
            require_pqc=True,
        ).reason
        == "TUF_PQC_THRESHOLD_NOT_MET"
    )
    assert classical_targets["text"]

    routes: dict[str, tuple[Any, ...]] = {}
    with local_mirror_server(routes) as (base_url, hits):
        sync_root_key = generate_key("ml-dsa-65")
        sync_pqc_targets_key = generate_key("ml-dsa-65")
        sync_classical_targets_key = generate_key("ed25519")
        sync_mirror_key = generate_key("ml-dsa-65")
        sync_root = create_root_document(
            root_keys=[sync_root_key],
            targets_keys=[sync_pqc_targets_key, sync_classical_targets_key],
            targets_threshold=1,
            mirrors_keys=[sync_mirror_key],
        )
        sync_pqc_targets = create_targets_document(
            root=sync_root,
            targets_keys=[sync_pqc_targets_key, sync_classical_targets_key],
            signers=[sync_pqc_targets_key],
        )
        sync_classical_targets = create_targets_document(
            root=sync_root,
            targets_keys=[sync_pqc_targets_key, sync_classical_targets_key],
            signers=[sync_classical_targets_key],
        )
        sync_mirrors = create_mirrors_document(
            root=sync_root,
            mirrors_keys=[sync_mirror_key],
            mirrors=[
                make_mirror_entry(
                    urlbase=f"{base_url}/m",
                    metapath="meta/",
                    targetspath="targets/",
                    metacontent=["*.json"],
                    targetscontent=["*.json"],
                )
            ],
        )
        routes["/m/meta/targets.json"] = (
            200,
            {},
            sync_pqc_targets["text"].encode("utf-8"),
            0.0,
        )
        synced = _raw_fetch_tuf_verified_metadata(
            root=sync_root["text"],
            mirrors=sync_mirrors["text"],
            expected_root_sha256=sync_root["document_sha256"],
            now=NOW,
            require_pqc=True,
        )
        assert synced.valid is True
        assert synced.reason == "synced"
        routes["/m/meta/targets.json"] = (
            200,
            {},
            sync_classical_targets["text"].encode("utf-8"),
            0.0,
        )
        rejected = _raw_fetch_tuf_verified_metadata(
            root=sync_root["text"],
            mirrors=sync_mirrors["text"],
            expected_root_sha256=sync_root["document_sha256"],
            now=NOW,
            require_pqc=True,
        )
        assert rejected.valid is False
        assert rejected.reason == "TUF_PQC_THRESHOLD_NOT_MET"
        default_rejected = _raw_fetch_tuf_verified_metadata(
            root=sync_root["text"],
            mirrors=sync_mirrors["text"],
            expected_root_sha256=sync_root["document_sha256"],
            now=NOW,
        )
        assert default_rejected.valid is False
        assert default_rejected.reason == "TUF_PQC_THRESHOLD_NOT_MET"
        opt_out_compatible = _raw_fetch_tuf_verified_metadata(
            root=sync_root["text"],
            mirrors=sync_mirrors["text"],
            expected_root_sha256=sync_root["document_sha256"],
            now=NOW,
            require_pqc=False,
        )
        assert opt_out_compatible.valid is True
        assert hits == [
            "/m/meta/targets.json",
            "/m/meta/targets.json",
            "/m/meta/targets.json",
            "/m/meta/targets.json",
        ]


def test_pqc_required_by_default_and_explicit_opt_out():
    classical = create_repository()
    assert (
        _raw_verify_tuf_root_metadata(
            root=classical["root"]["text"],
            expected_sha256=classical["root"]["document_sha256"],
            now=NOW,
        ).reason
        == "TUF_PQC_THRESHOLD_NOT_MET"
    )
    assert (
        _raw_verify_tuf_root_metadata(
            root=classical["root"]["text"],
            expected_sha256=classical["root"]["document_sha256"],
            now=NOW,
            require_pqc=False,
        ).valid
        is True
    )
    assert (
        _raw_fetch_tuf_verified_metadata(
            root=classical["root"]["text"],
            mirrors=b"{}",
            expected_root_sha256=classical["root"]["document_sha256"],
            now=NOW,
        ).reason
        == "TUF_PQC_THRESHOLD_NOT_MET"
    )
    classical_chain = _pqc_chain_repository(
        root_algorithm="ed25519",
        targets_algorithm="ed25519",
        snapshot_algorithm="ed25519",
        timestamp_algorithm="ed25519",
    )
    assert (
        _raw_verify_tuf_snapshot_metadata(
            root=classical_chain["root"]["text"],
            snapshot=classical_chain["snapshot"]["text"],
            expected_root_sha256=classical_chain["root"]["document_sha256"],
            now=NOW,
        ).reason
        == "TUF_PQC_THRESHOLD_NOT_MET"
    )
    assert (
        _raw_verify_tuf_timestamp_metadata(
            root=classical_chain["root"]["text"],
            timestamp=classical_chain["timestamp"]["text"],
            snapshot=classical_chain["snapshot"]["text"],
            expected_root_sha256=classical_chain["root"]["document_sha256"],
            now=NOW,
        ).reason
        == "TUF_PQC_THRESHOLD_NOT_MET"
    )
    assert (
        _raw_verify_tuf_targets_metadata(
            root=classical_chain["root"]["text"],
            targets=classical_chain["targets"]["text"],
            snapshot=classical_chain["snapshot"]["text"],
            timestamp=classical_chain["timestamp"]["text"],
            expected_root_sha256=classical_chain["root"]["document_sha256"],
            now=NOW,
        ).reason
        == "TUF_PQC_THRESHOLD_NOT_MET"
    )
    pqc = create_repository("ml-dsa-65")
    assert (
        _raw_verify_tuf_root_metadata(
            root=pqc["root"]["text"],
            expected_sha256=pqc["root"]["document_sha256"],
            now=NOW,
        ).valid
        is True
    )

def test_tuf_path_and_glob_parity_vectors():
    vectors_path = (
        Path(__file__).resolve().parents[3]
        / "security"
        / "tuf-path-vectors"
        / "vectors.json"
    )
    vectors = json.loads(vectors_path.read_text())
    for path in vectors["valid_target_paths"]:
        assert tuf_verify_module._is_valid_target_path(path), path
    for path in vectors["invalid_target_paths"]:
        assert not tuf_verify_module._is_valid_target_path(path), path
    for pattern in vectors["valid_delegation_patterns"]:
        assert tuf_verify_module._is_valid_delegation_path_pattern(pattern), pattern
    for pattern in vectors["invalid_delegation_patterns"]:
        assert not tuf_verify_module._is_valid_delegation_path_pattern(pattern), pattern
    for sample in vectors["glob_matches"]:
        assert (
            tuf_verify_module._tuf_delegation_path_matches(
                sample["pattern"], sample["path"]
            )
            is sample["match"]
        ), sample
    sha = "ab" * 32
    assert tuf_verify_module._tuf_consistent_target_filename(sha, "file.json") == f"{sha}.file.json"
    assert (
        tuf_verify_module._tuf_consistent_target_filename(sha, "nested/dir/file.json")
        == f"nested/dir/{sha}.file.json"
    )


def test_external_python_tuf_interop_fixture_corpus():
    fixtures = json.loads(
        (
            Path(__file__).resolve().parents[3]
            / "security"
            / "tuf-interop-vectors"
            / "fixtures.json"
        ).read_text()
    )
    repo = fixtures["root_rotation"]
    malformed = fixtures["malformed"]
    expected = fixtures["expected"]
    now = fixtures["now"]

    def assert_expected(result, want):
        for key, value in want.items():
            if key == "checks":
                for check_key, check_value in value.items():
                    assert getattr(result.checks, check_key) is check_value, (
                        check_key,
                        getattr(result.checks, check_key),
                    )
            elif key == "delegated_roles":
                actual_roles = [
                    {
                        "role_name": role.role_name,
                        "version": role.version,
                        "document_sha256": role.document_sha256,
                    }
                    for role in result.delegated_roles
                ]
                assert actual_roles == value
            else:
                assert getattr(result, key) == value, (key, getattr(result, key), value)

    assert_expected(
        verify_tuf_root_metadata(
            root=repo["root1"]["text"],
            expected_sha256=repo["root1"]["sha256"],
            now=now,
            require_pqc=False,
        ),
        expected["root1"],
    )
    assert_expected(
        verify_tuf_root_metadata(
            root=repo["root2"]["text"],
            previous_root=repo["root1"]["text"],
            expected_sha256=repo["root2"]["sha256"],
            now=now,
            require_pqc=False,
        ),
        expected["root_rotation"],
    )
    assert_expected(
        verify_tuf_mirrors_metadata(
            root=repo["root1"]["text"],
            mirrors=repo["mirrors1"]["text"],
            expected_root_sha256=repo["root1"]["sha256"],
            now=now,
            require_pqc=False,
        ),
        expected["mirrors1"],
    )
    assert_expected(
        verify_tuf_mirrors_metadata(
            root=repo["root2"]["text"],
            mirrors=repo["mirrors2"]["text"],
            expected_root_sha256=repo["root2"]["sha256"],
            now=now,
            require_pqc=False,
        ),
        expected["mirrors2"],
    )
    assert_expected(
        verify_tuf_snapshot_metadata(
            root=repo["root1"]["text"],
            snapshot=repo["snapshot1"]["text"],
            targets=repo["targets1"]["text"],
            delegated_roles={"skill-targets": repo["delegated1"]["text"]},
            expected_root_sha256=repo["root1"]["sha256"],
            now=now,
            require_pqc=False,
        ),
        expected["snapshot1"],
    )
    assert_expected(
        verify_tuf_snapshot_metadata(
            root=repo["root2"]["text"],
            snapshot=repo["snapshot2"]["text"],
            targets=repo["targets2"]["text"],
            delegated_roles={"skill-targets": repo["delegated2"]["text"]},
            expected_root_sha256=repo["root2"]["sha256"],
            now=now,
            require_pqc=False,
        ),
        expected["snapshot2"],
    )
    assert_expected(
        verify_tuf_timestamp_metadata(
            root=repo["root1"]["text"],
            timestamp=repo["timestamp1"]["text"],
            snapshot=repo["snapshot1"]["text"],
            expected_root_sha256=repo["root1"]["sha256"],
            now=now,
            require_pqc=False,
        ),
        expected["timestamp1"],
    )
    assert_expected(
        verify_tuf_timestamp_metadata(
            root=repo["root2"]["text"],
            timestamp=repo["timestamp2"]["text"],
            snapshot=repo["snapshot2"]["text"],
            expected_root_sha256=repo["root2"]["sha256"],
            now=now,
            require_pqc=False,
        ),
        expected["timestamp2"],
    )
    assert_expected(
        verify_tuf_targets_metadata(
            root=repo["root1"]["text"],
            targets=repo["targets1"]["text"],
            snapshot=repo["snapshot1"]["text"],
            timestamp=repo["timestamp1"]["text"],
            delegated_roles={"skill-targets": repo["delegated1"]["text"]},
            expected_root_sha256=repo["root1"]["sha256"],
            now=now,
            require_pqc=False,
        ),
        expected["targets1"],
    )
    assert_expected(
        verify_tuf_targets_metadata(
            root=repo["root2"]["text"],
            targets=repo["targets2"]["text"],
            snapshot=repo["snapshot2"]["text"],
            timestamp=repo["timestamp2"]["text"],
            delegated_roles={"skill-targets": repo["delegated2"]["text"]},
            previous_targets=repo["targets1"]["text"],
            previous_snapshot=repo["snapshot1"]["text"],
            previous_timestamp=repo["timestamp1"]["text"],
            previous_delegated_roles={"skill-targets": repo["delegated1"]["text"]},
            expected_root_sha256=repo["root2"]["sha256"],
            now=now,
            require_pqc=False,
        ),
        expected["targets2"],
    )

    negative = expected["negative"]
    cases = [
        (
            "root_rollback",
            verify_tuf_root_metadata(
                root=repo["root1"]["text"],
                previous_root=repo["root1"]["text"],
                expected_sha256=repo["root1"]["sha256"],
                now=now,
                require_pqc=False,
            ),
        ),
        (
            "root_sha_mismatch",
            verify_tuf_root_metadata(
                root=repo["root2"]["text"],
                expected_sha256=repo["root1"]["sha256"],
                now=now,
                require_pqc=False,
            ),
        ),
        (
            "targets_rollback",
            verify_tuf_targets_metadata(
                root=repo["root1"]["text"],
                targets=repo["targets1"]["text"],
                snapshot=repo["snapshot1"]["text"],
                timestamp=repo["timestamp1"]["text"],
                previous_targets=repo["targets2"]["text"],
                expected_root_sha256=repo["root1"]["sha256"],
                now=now,
                require_pqc=False,
            ),
        ),
        (
            "targets_invalid_json",
            verify_tuf_targets_metadata(
                root=repo["root1"]["text"],
                targets=malformed["targets_invalid_json"]["text"],
                expected_root_sha256=repo["root1"]["sha256"],
                now=now,
                require_pqc=False,
            ),
        ),
        (
            "snapshot_targets_mismatch",
            verify_tuf_targets_metadata(
                root=repo["root2"]["text"],
                targets=repo["targets2"]["text"],
                snapshot=malformed["snapshot_wrong_targets"]["text"],
                timestamp=repo["timestamp2"]["text"],
                expected_root_sha256=repo["root2"]["sha256"],
                now=now,
                require_pqc=False,
            ),
        ),
        (
            "snapshot_rollback",
            verify_tuf_snapshot_metadata(
                root=repo["root1"]["text"],
                snapshot=repo["snapshot1"]["text"],
                previous_snapshot=repo["snapshot2"]["text"],
                expected_root_sha256=repo["root1"]["sha256"],
                now=now,
                require_pqc=False,
            ),
        ),
        (
            "timestamp_snapshot_mismatch",
            verify_tuf_timestamp_metadata(
                root=repo["root2"]["text"],
                timestamp=malformed["timestamp_wrong_snapshot"]["text"],
                snapshot=repo["snapshot1"]["text"],
                expected_root_sha256=repo["root2"]["sha256"],
                now=now,
                require_pqc=False,
            ),
        ),
        (
            "timestamp_rollback",
            verify_tuf_timestamp_metadata(
                root=repo["root1"]["text"],
                timestamp=repo["timestamp1"]["text"],
                snapshot=repo["snapshot1"]["text"],
                previous_timestamp=repo["timestamp2"]["text"],
                expected_root_sha256=repo["root1"]["sha256"],
                now=now,
                require_pqc=False,
            ),
        ),
        (
            "tampered_timestamp",
            verify_tuf_timestamp_metadata(
                root=repo["root2"]["text"],
                timestamp=malformed["tampered_timestamp"]["text"],
                snapshot=repo["snapshot2"]["text"],
                expected_root_sha256=repo["root2"]["sha256"],
                now=now,
                require_pqc=False,
            ),
        ),
        (
            "malformed_signature_timestamp",
            verify_tuf_timestamp_metadata(
                root=repo["root2"]["text"],
                timestamp=malformed["malformed_signature_timestamp"]["text"],
                snapshot=repo["snapshot2"]["text"],
                expected_root_sha256=repo["root2"]["sha256"],
                now=now,
                require_pqc=False,
            ),
        ),
        (
            "expired_timestamp",
            verify_tuf_timestamp_metadata(
                root=repo["root2"]["text"],
                timestamp=malformed["expired_timestamp"]["text"],
                snapshot=repo["snapshot2"]["text"],
                expected_root_sha256=repo["root2"]["sha256"],
                now=now,
                require_pqc=False,
            ),
        ),
    ]
    for name, result in cases:
        want = negative[name]
        assert result.valid is want["valid"], name
        assert result.reason == want["reason"], (name, result.reason, result.message)


def test_external_standard_updater_pem_fixture():
    fixture = json.loads(
        (
            Path(__file__).resolve().parents[3]
            / "security"
            / "tuf-interop-vectors"
            / "external-updater-pem-fixtures.json"
        ).read_text()
    )
    now = fixture["now"]
    root1 = fixture["releases"]["1"]["root"]
    root2 = fixture["releases"]["2"]["root"]
    for release in fixture["releases"].values():
        root = release["root"]
        targets = release["targets"]
        root_result = verify_tuf_root_metadata(
            root=root["text"],
            expected_sha256=root["sha256"],
            now=now,
            require_pqc=False,
        )
        assert root_result.valid is True, root_result.message
        targets_result = verify_tuf_targets_metadata(
            root=root["text"],
            targets=targets["text"],
            snapshot=release["snapshot"]["text"],
            timestamp=release["timestamp"]["text"],
            delegated_roles={
                "skill-targets": release["delegated"]["skill-targets"]["text"]
            },
            expected_root_sha256=root["sha256"],
            now=now,
            require_pqc=False,
        )
        assert targets_result.valid is True, targets_result.message
    rotation_result = verify_tuf_root_metadata(
        root=root2["text"],
        previous_root=root1["text"],
        expected_sha256=root2["sha256"],
        now=now,
        require_pqc=False,
    )
    assert rotation_result.valid is True, rotation_result.message
    for version, release in fixture["releases"].items():
        original = release["root"]["text"]
        mutated = original.replace(
            f'"version":{version}', f'"version":{version}.0'
        )
        assert mutated != original
        assert (
            verify_tuf_root_metadata(
                root=mutated,
                now=now,
                require_pqc=False,
            ).valid
            is False
        )


def test_standard_canonical_json_rejects_unpaired_surrogates() -> None:
    with pytest.raises(tuf_verify_module._TufError):
        tuf_verify_module._standard_canonical_json("\ud800")
    with pytest.raises(tuf_verify_module._TufError):
        tuf_verify_module._standard_canonical_json({"\udc00": True})
    assert (
        tuf_verify_module._standard_canonical_json("😀")
        == '"\U0001f600"'
    )



def test_standard_canonical_json_number_lexemes():
    assert (
        tuf_verify_module._standard_canonical_json(
            tuf_verify_module._parse_strict_json('{"version":1}')
        )
        == '{"version":1}'
    )
    for document in (
        '{"version":1.0}',
        '{"version":1e0}',
        '{"version":9007199254740993}',
    ):
        with pytest.raises(tuf_verify_module._TufError):
            tuf_verify_module._standard_canonical_json(
                tuf_verify_module._parse_strict_json(document)
            )
    for value in (1.0, 9007199254740992):
        with pytest.raises(tuf_verify_module._TufError):
            tuf_verify_module._standard_canonical_json(value)


def test_standard_key_id_hashes_only_securesystemslib_key_fields():
    key = {
        "keytype": "ed25519",
        "scheme": "ed25519",
        "keyval": {"public": "ab" * 32},
        "extension": {"ignored": True},
    }
    expected = hashlib.sha256(
        tuf_verify_module._standard_canonical_json(
            {
                "keytype": key["keytype"],
                "scheme": key["scheme"],
                "keyval": key["keyval"],
            }
        ).encode("utf-8")
    ).hexdigest()
    assert tuf_verify_module._compute_standard_tuf_key_id(key) == expected



def test_external_standard_updater_tap21_fixture():
    fixture = json.loads(
        (
            Path(__file__).resolve().parents[3]
            / "security"
            / "tuf-interop-vectors"
            / "external-updater-tap21-fixtures.json"
        ).read_text()
    )
    now = fixture["now"]
    for release in fixture["releases"].values():
        root = release["root"]
        targets = release["targets"]
        root_result = verify_tuf_root_metadata(
            root=root["text"],
            expected_sha256=root["sha256"],
            now=now,
            require_pqc=True,
        )
        assert root_result.valid is True, root_result.message
        targets_result = verify_tuf_targets_metadata(
            root=root["text"],
            targets=targets["text"],
            snapshot=release["snapshot"]["text"],
            timestamp=release["timestamp"]["text"],
            delegated_roles={
                "skill-targets": release["delegated"]["skill-targets"]["text"]
            },
            expected_root_sha256=root["sha256"],
            now=now,
            require_pqc=True,
        )
        assert targets_result.valid is True, targets_result.message
    root1 = fixture["releases"]["1"]["root"]
    root2 = fixture["releases"]["2"]["root"]
    rotation_result = verify_tuf_root_metadata(
        root=root2["text"],
        previous_root=root1["text"],
        expected_sha256=root2["sha256"],
        now=now,
        require_pqc=True,
    )
    assert rotation_result.valid is True, rotation_result.message
