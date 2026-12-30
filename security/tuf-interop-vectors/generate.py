#!/usr/bin/env python3
"""Generate the checked-in TUF interoperability fixture corpus.

The repository metadata structures (root rotation, consistent snapshot,
delegated targets, snapshot/timestamp bindings, expiry/version metadata) are
built with the external ``python-tuf`` metadata API and signed with
``securesystemslib`` Ed25519 signers. A small Signet profile adapter adds the
required ``signet`` fields, root-authorized ``mirrors`` role/metadata, and
cluster target binding before signing canonical JSON with the same external
signer implementation.

Pinned generator versions (see README.md):
    python-tuf 7.0.1
    securesystemslib 1.6.0
    cryptography (securesystemslib Ed25519 backend)

Usage:
    python security/tuf-interop-vectors/generate.py \
      > security/tuf-interop-vectors/fixtures.json
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from typing import Any

from securesystemslib.signer import CryptoSigner, Signature
from tuf.api.metadata import (
    DelegatedRole,
    Delegations,
    MetaFile,
    Root,
    Role,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)

REPOSITORY_ID = "signet-interop-fixture"
PROFILE = "signet-root-targets-v1"
SPEC_VERSION = "1.0.37"
NOW = "2030-01-01T00:00:00Z"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def expires(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def sign_signed(signed: dict[str, Any], signers: list[CryptoSigner]) -> list[dict[str, str]]:
    data = canonical_json_bytes(signed)
    signatures: list[dict[str, str]] = []
    for signer in signers:
        signature: Signature = signer.sign(data)
        signature_dict = signature.to_dict()
        signatures.append(
            {"keyid": signature_dict["keyid"], "sig": signature_dict["sig"]}
        )
    return signatures


def envelope_text(signed: dict[str, Any], signers: list[CryptoSigner]) -> str:
    envelope = {
        "signed": signed,
        "signatures": sign_signed(signed, signers),
    }
    return json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def document(text: str) -> dict[str, Any]:
    raw = text.encode("utf-8")
    return {"text": text, "sha256": sha256_hex(raw), "length": len(raw)}


def target_content(slug: str, revision: int) -> str:
    return json.dumps(
        {
            "publication_urn": f"urn:sg:skill-version:skill:interop-{slug}@v1",
            "fixture": slug,
            "revision": revision,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def signet_target(
    *,
    repository_id: str,
    path: str,
    content: str,
    slug: str,
) -> TargetFile:
    raw = content.encode("utf-8")
    digest = sha256_hex(raw)
    return TargetFile(
        length=len(raw),
        hashes={"sha256": digest},
        path=path,
        unrecognized_fields={
            "custom": {
                "signet": {
                    "profile": PROFILE,
                    "repository_id": repository_id,
                    "publication_urn": f"urn:sg:skill-version:skill:interop-{slug}@v1",
                    "entity_type": "SKILL_VERSION",
                    "publication_version": 1,
                    "publication_envelope_sha256": digest,
                    "artifact_sha256": [],
                }
            }
        },
    )


def root_bound_signet(
    *,
    repository_id: str,
    root_version: int,
    root_sha256: str,
    role_name: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "profile": PROFILE,
        "repository_id": repository_id,
        "root_version": root_version,
        "root_sha256": root_sha256,
    }
    if role_name is not None:
        payload["role_name"] = role_name
    return payload


def build_root(
    *,
    version: int,
    expires_at: str,
    root_signer: CryptoSigner,
    signers_for_threshold: list[CryptoSigner],
    targets_signer: CryptoSigner,
    snapshot_signer: CryptoSigner,
    timestamp_signer: CryptoSigner,
    mirrors_signer: CryptoSigner,
    consistent_snapshot: bool,
) -> dict[str, Any]:
    keys = {
        signer.public_key.keyid: signer.public_key
        for signer in [
            root_signer,
            targets_signer,
            snapshot_signer,
            timestamp_signer,
            mirrors_signer,
        ]
    }
    roles = {
        "root": Role([root_signer.public_key.keyid], 1),
        "targets": Role([targets_signer.public_key.keyid], 1),
        "snapshot": Role([snapshot_signer.public_key.keyid], 1),
        "timestamp": Role([timestamp_signer.public_key.keyid], 1),
    }
    root = Root(
        version=version,
        spec_version=SPEC_VERSION,
        expires=expires(expires_at),
        keys=keys,
        roles=roles,
        consistent_snapshot=consistent_snapshot,
        unrecognized_fields={
            "signet": {"profile": PROFILE, "repository_id": REPOSITORY_ID}
        },
    )
    signed = root.to_dict()
    # python-tuf Root validates top-level TUF roles only; the Signet profile
    # adds the root-authorized mirrors role/key to the signed payload.
    mirrors_key = mirrors_signer.public_key.to_dict()
    signed["keys"][mirrors_signer.public_key.keyid] = mirrors_key
    signed["roles"]["mirrors"] = {
        "keyids": [mirrors_signer.public_key.keyid],
        "threshold": 1,
    }
    return {
        "signed": signed,
        "text": envelope_text(signed, signers_for_threshold),
    }


def build_targets_document(
    *,
    version: int,
    expires_at: str,
    root_document: dict[str, Any],
    root_version: int,
    signer: CryptoSigner,
    targets: dict[str, TargetFile],
    role_name: str | None = None,
    delegations: Delegations | None = None,
) -> dict[str, Any]:
    targets_doc = Targets(
        version=version,
        spec_version=SPEC_VERSION,
        expires=expires(expires_at),
        targets=targets,
        delegations=delegations,
        unrecognized_fields={
            "signet": root_bound_signet(
                repository_id=REPOSITORY_ID,
                root_version=root_version,
                root_sha256=root_document["sha256"],
                role_name=role_name,
            )
        },
    )
    signed = targets_doc.to_dict()
    return {"signed": signed, "text": envelope_text(signed, [signer])}


def build_snapshot_document(
    *,
    version: int,
    expires_at: str,
    root_document: dict[str, Any],
    root_version: int,
    signer: CryptoSigner,
    meta: dict[str, MetaFile],
) -> dict[str, Any]:
    snapshot = Snapshot(
        version=version,
        spec_version=SPEC_VERSION,
        expires=expires(expires_at),
        meta=meta,
        unrecognized_fields={
            "signet": root_bound_signet(
                repository_id=REPOSITORY_ID,
                root_version=root_version,
                root_sha256=root_document["sha256"],
            )
        },
    )
    signed = snapshot.to_dict()
    return {"signed": signed, "text": envelope_text(signed, [signer])}


def build_timestamp_document(
    *,
    version: int,
    expires_at: str,
    root_document: dict[str, Any],
    root_version: int,
    signer: CryptoSigner,
    snapshot_document: dict[str, Any],
) -> dict[str, Any]:
    timestamp = Timestamp(
        version=version,
        spec_version=SPEC_VERSION,
        expires=expires(expires_at),
        snapshot_meta=MetaFile(
            version=snapshot_document["signed"]["version"],
            length=snapshot_document["length"],
            hashes={"sha256": snapshot_document["sha256"]},
        ),
        unrecognized_fields={
            "signet": root_bound_signet(
                repository_id=REPOSITORY_ID,
                root_version=root_version,
                root_sha256=root_document["sha256"],
            )
        },
    )
    signed = timestamp.to_dict()
    return {"signed": signed, "text": envelope_text(signed, [signer])}


def build_mirrors_document(
    *,
    version: int,
    expires_at: str,
    root_document: dict[str, Any],
    root_version: int,
    signer: CryptoSigner,
) -> dict[str, Any]:
    signed = {
        "_type": "mirrors",
        "spec_version": SPEC_VERSION,
        "version": version,
        "expires": expires_at,
        "mirrors": [
            {
                "urlbase": "https://mirror.example.test",
                "metapath": "meta/",
                "targetspath": "targets/",
                "metacontent": ["*.json", "*/*.json"],
                "targetscontent": ["*.json", "*/*", "*/*/*"],
            }
        ],
        "signet": root_bound_signet(
            repository_id=REPOSITORY_ID,
            root_version=root_version,
            root_sha256=root_document["sha256"],
        ),
    }
    return {"signed": signed, "text": envelope_text(signed, [signer])}


def resign_signed(
    base_signed: dict[str, Any],
    signers: list[CryptoSigner],
    **updates: Any,
) -> dict[str, Any]:
    signed = json.loads(json.dumps(base_signed))
    signed.update(updates)
    return {"signed": signed, "text": envelope_text(signed, signers)}


def main() -> None:
    root_key1 = CryptoSigner.generate_ed25519()
    root_key2 = CryptoSigner.generate_ed25519()
    targets_key = CryptoSigner.generate_ed25519()
    snapshot_key = CryptoSigner.generate_ed25519()
    timestamp_key = CryptoSigner.generate_ed25519()
    mirrors_key = CryptoSigner.generate_ed25519()
    delegated_key = CryptoSigner.generate_ed25519()

    root1 = build_root(
        version=1,
        expires_at="2035-01-01T00:00:00Z",
        root_signer=root_key1,
        signers_for_threshold=[root_key1],
        targets_signer=targets_key,
        snapshot_signer=snapshot_key,
        timestamp_signer=timestamp_key,
        mirrors_signer=mirrors_key,
        consistent_snapshot=True,
    )
    root1 = {**root1, **document(root1["text"])}

    root2 = build_root(
        version=2,
        expires_at="2036-01-01T00:00:00Z",
        root_signer=root_key2,
        signers_for_threshold=[root_key1, root_key2],
        targets_signer=targets_key,
        snapshot_signer=snapshot_key,
        timestamp_signer=timestamp_key,
        mirrors_signer=mirrors_key,
        consistent_snapshot=True,
    )
    root2 = {**root2, **document(root2["text"])}

    mirrors1 = build_mirrors_document(
        version=1,
        expires_at="2034-08-01T00:00:00Z",
        root_document=root1,
        root_version=1,
        signer=mirrors_key,
    )
    mirrors1 = {**mirrors1, **document(mirrors1["text"])}
    mirrors2 = build_mirrors_document(
        version=2,
        expires_at="2035-08-01T00:00:00Z",
        root_document=root2,
        root_version=2,
        signer=mirrors_key,
    )
    mirrors2 = {**mirrors2, **document(mirrors2["text"])}

    top_plain_path = "plain/top.json"
    nested_path = "nested/dir/skill-publication.json"
    delegated_path = "delegated/file.json"
    contents = {
        "plain_v1": target_content("plain", 1),
        "plain_v2": target_content("plain", 2),
        "nested_v1": target_content("nested", 1),
        "nested_v2": target_content("nested", 2),
        "delegated_v1": target_content("delegated", 1),
        "delegated_v2": target_content("delegated", 2),
    }
    delegations1 = Delegations(
        keys={delegated_key.public_key.keyid: delegated_key.public_key},
        roles={
            "skill-targets": DelegatedRole(
                name="skill-targets",
                keyids=[delegated_key.public_key.keyid],
                threshold=1,
                terminating=False,
                paths=["nested/**/skill-*.json", "delegated/file.json"],
            )
        },
    )
    delegations2 = Delegations(
        keys={delegated_key.public_key.keyid: delegated_key.public_key},
        roles={
            "skill-targets": DelegatedRole(
                name="skill-targets",
                keyids=[delegated_key.public_key.keyid],
                threshold=1,
                terminating=False,
                paths=["nested/**/skill-*.json", "delegated/file.json"],
            )
        },
    )

    delegated1 = build_targets_document(
        version=1,
        expires_at="2034-02-01T00:00:00Z",
        root_document=root1,
        root_version=1,
        signer=delegated_key,
        role_name="skill-targets",
        targets={
            nested_path: signet_target(
                repository_id=REPOSITORY_ID,
                path=nested_path,
                content=contents["nested_v1"],
                slug="nested",
            ),
            delegated_path: signet_target(
                repository_id=REPOSITORY_ID,
                path=delegated_path,
                content=contents["delegated_v1"],
                slug="delegated",
            ),
        },
    )
    delegated1 = {**delegated1, **document(delegated1["text"])}

    targets1 = build_targets_document(
        version=1,
        expires_at="2034-03-01T00:00:00Z",
        root_document=root1,
        root_version=1,
        signer=targets_key,
        delegations=delegations1,
        targets={
            top_plain_path: signet_target(
                repository_id=REPOSITORY_ID,
                path=top_plain_path,
                content=contents["plain_v1"],
                slug="plain",
            )
        },
    )
    targets1 = {**targets1, **document(targets1["text"])}

    snapshot1 = build_snapshot_document(
        version=1,
        expires_at="2034-06-01T00:00:00Z",
        root_document=root1,
        root_version=1,
        signer=snapshot_key,
        meta={
            "targets.json": MetaFile(
                version=targets1["signed"]["version"],
                length=targets1["length"],
                hashes={"sha256": targets1["sha256"]},
            ),
            "skill-targets.json": MetaFile(
                version=delegated1["signed"]["version"],
                length=delegated1["length"],
                hashes={"sha256": delegated1["sha256"]},
            ),
        },
    )
    snapshot1 = {**snapshot1, **document(snapshot1["text"])}

    timestamp1 = build_timestamp_document(
        version=1,
        expires_at="2034-01-01T00:00:00Z",
        root_document=root1,
        root_version=1,
        signer=timestamp_key,
        snapshot_document=snapshot1,
    )
    timestamp1 = {**timestamp1, **document(timestamp1["text"])}

    delegated2 = build_targets_document(
        version=2,
        expires_at="2035-02-01T00:00:00Z",
        root_document=root2,
        root_version=2,
        signer=delegated_key,
        role_name="skill-targets",
        targets={
            nested_path: signet_target(
                repository_id=REPOSITORY_ID,
                path=nested_path,
                content=contents["nested_v2"],
                slug="nested",
            ),
            delegated_path: signet_target(
                repository_id=REPOSITORY_ID,
                path=delegated_path,
                content=contents["delegated_v2"],
                slug="delegated",
            ),
        },
    )
    delegated2 = {**delegated2, **document(delegated2["text"])}

    targets2 = build_targets_document(
        version=2,
        expires_at="2035-06-01T00:00:00Z",
        root_document=root2,
        root_version=2,
        signer=targets_key,
        delegations=delegations2,
        targets={
            top_plain_path: signet_target(
                repository_id=REPOSITORY_ID,
                path=top_plain_path,
                content=contents["plain_v2"],
                slug="plain",
            )
        },
    )
    targets2 = {**targets2, **document(targets2["text"])}

    snapshot2 = build_snapshot_document(
        version=2,
        expires_at="2035-10-01T00:00:00Z",
        root_document=root2,
        root_version=2,
        signer=snapshot_key,
        meta={
            "targets.json": MetaFile(
                version=targets2["signed"]["version"],
                length=targets2["length"],
                hashes={"sha256": targets2["sha256"]},
            ),
            "skill-targets.json": MetaFile(
                version=delegated2["signed"]["version"],
                length=delegated2["length"],
                hashes={"sha256": delegated2["sha256"]},
            ),
        },
    )
    snapshot2 = {**snapshot2, **document(snapshot2["text"])}

    timestamp2 = build_timestamp_document(
        version=2,
        expires_at="2035-03-01T00:00:00Z",
        root_document=root2,
        root_version=2,
        signer=timestamp_key,
        snapshot_document=snapshot2,
    )
    timestamp2 = {**timestamp2, **document(timestamp2["text"])}

    expired_timestamp = resign_signed(
        timestamp2["signed"],
        [timestamp_key],
        expires="2029-01-01T00:00:00Z",
    )
    expired_timestamp = {**expired_timestamp, **document(expired_timestamp["text"])}

    tampered_envelope = json.loads(timestamp2["text"])
    signature = tampered_envelope["signatures"][0]["sig"]
    replacement = "0" if signature[0] != "0" else "1"
    tampered_envelope["signatures"][0]["sig"] = replacement + signature[1:]
    tampered_timestamp = document(
        json.dumps(tampered_envelope, sort_keys=True, separators=(",", ":"))
    )
    malformed_signature_envelope = json.loads(timestamp2["text"])
    malformed_signature_envelope["signatures"][0]["sig"] = "abc"
    malformed_signature_timestamp = document(
        json.dumps(malformed_signature_envelope, sort_keys=True, separators=(",", ":"))
    )
    malformed_targets = document('{"signed":')
    wrong_snapshot_signed = json.loads(json.dumps(snapshot2["signed"]))
    wrong_snapshot_signed["meta"]["targets.json"] = {
        "version": targets1["signed"]["version"],
        "length": targets1["length"],
        "hashes": {"sha256": targets1["sha256"]},
    }
    snapshot_wrong_targets = {
        "signed": wrong_snapshot_signed,
        **document(envelope_text(wrong_snapshot_signed, [snapshot_key])),
    }
    timestamp_wrong_snapshot = resign_signed(
        timestamp2["signed"],
        [timestamp_key],
        expires="2034-02-01T00:00:00Z",
    )
    timestamp_wrong_snapshot = {
        **timestamp_wrong_snapshot,
        **document(timestamp_wrong_snapshot["text"]),
    }

    fixtures = {
        "generator": {
            "tool": "python-tuf",
            "version": "7.0.1",
            "securesystemslib": "1.6.0",
            "script": "security/tuf-interop-vectors/generate.py",
            "note": (
                "TUF metadata structures and Ed25519 signatures are generated "
                "with python-tuf/securesystemslib; a Signet profile adapter adds "
                "the signet fields and root-authorized mirrors role/metadata."
            ),
        },
        "repository_id": REPOSITORY_ID,
        "profile": PROFILE,
        "now": NOW,
        "root_rotation": {
            "root1": root1,
            "root2": root2,
            "mirrors1": mirrors1,
            "mirrors2": mirrors2,
            "targets1": targets1,
            "targets2": targets2,
            "delegated1": delegated1,
            "delegated2": delegated2,
            "snapshot1": snapshot1,
            "snapshot2": snapshot2,
            "timestamp1": timestamp1,
            "timestamp2": timestamp2,
            "targets": {
                top_plain_path: {
                    "v1": contents["plain_v1"],
                    "v2": contents["plain_v2"],
                },
                nested_path: {
                    "v1": contents["nested_v1"],
                    "v2": contents["nested_v2"],
                },
                delegated_path: {
                    "v1": contents["delegated_v1"],
                    "v2": contents["delegated_v2"],
                },
            },
        },
        "malformed": {
            "targets_invalid_json": malformed_targets,
            "tampered_timestamp": tampered_timestamp,
            "malformed_signature_timestamp": malformed_signature_timestamp,
            "expired_timestamp": expired_timestamp,
            "snapshot_wrong_targets": snapshot_wrong_targets,
            "timestamp_wrong_snapshot": timestamp_wrong_snapshot,
        },
        "expected": {
            "root1": {
                "valid": True,
                "reason": "verified",
                "role": "root",
                "version": 1,
                "repository_id": REPOSITORY_ID,
                "consistent_snapshot": True,
                "document_sha256": root1["sha256"],
            },
            "root_rotation": {
                "valid": True,
                "reason": "verified",
                "version": 2,
                "repository_id": REPOSITORY_ID,
                "consistent_snapshot": True,
                "document_sha256": root2["sha256"],
                "checks": {
                    "sha256_matches": True,
                    "root_threshold_verified": True,
                    "old_root_threshold_verified": True,
                    "version_progression_verified": True,
                    "expiry_progression_verified": True,
                    "not_expired": True,
                },
            },
            "targets1": {
                "valid": True,
                "reason": "verified",
                "role": "targets",
                "version": 1,
                "root_version": 1,
                "repository_id": REPOSITORY_ID,
                "root_sha256": root1["sha256"],
                "document_sha256": targets1["sha256"],
                "delegated_roles": [
                    {
                        "role_name": "skill-targets",
                        "version": 1,
                        "document_sha256": delegated1["sha256"],
                    }
                ],
            },
            "targets2": {
                "valid": True,
                "reason": "verified",
                "role": "targets",
                "version": 2,
                "root_version": 2,
                "repository_id": REPOSITORY_ID,
                "root_sha256": root2["sha256"],
                "document_sha256": targets2["sha256"],
                "delegated_roles": [
                    {
                        "role_name": "skill-targets",
                        "version": 2,
                        "document_sha256": delegated2["sha256"],
                    }
                ],
            },
            "snapshot1": {
                "valid": True,
                "reason": "verified",
                "role": "snapshot",
                "version": 1,
                "root_version": 1,
                "root_sha256": root1["sha256"],
                "document_sha256": snapshot1["sha256"],
            },
            "snapshot2": {
                "valid": True,
                "reason": "verified",
                "role": "snapshot",
                "version": 2,
                "root_version": 2,
                "root_sha256": root2["sha256"],
                "document_sha256": snapshot2["sha256"],
            },
            "timestamp1": {
                "valid": True,
                "reason": "verified",
                "role": "timestamp",
                "version": 1,
                "root_version": 1,
                "root_sha256": root1["sha256"],
                "document_sha256": timestamp1["sha256"],
            },
            "timestamp2": {
                "valid": True,
                "reason": "verified",
                "role": "timestamp",
                "version": 2,
                "root_version": 2,
                "root_sha256": root2["sha256"],
                "document_sha256": timestamp2["sha256"],
            },
            "mirrors1": {
                "valid": True,
                "reason": "verified",
                "role": "mirrors",
                "version": 1,
                "root_version": 1,
                "root_sha256": root1["sha256"],
                "document_sha256": mirrors1["sha256"],
            },
            "mirrors2": {
                "valid": True,
                "reason": "verified",
                "role": "mirrors",
                "version": 2,
                "root_version": 2,
                "root_sha256": root2["sha256"],
                "document_sha256": mirrors2["sha256"],
            },
            "negative": {
                "root_rollback": {"valid": False, "reason": "TUF_VERSION_ROLLBACK"},
                "root_sha_mismatch": {"valid": False, "reason": "TUF_ROOT_SHA256_MISMATCH"},
                "targets_rollback": {"valid": False, "reason": "TUF_VERSION_ROLLBACK"},
                "targets_invalid_json": {
                    "valid": False,
                    "reason": "TUF_DOCUMENT_JSON_INVALID",
                },
                "snapshot_targets_mismatch": {
                    "valid": False,
                    "reason": "TUF_SNAPSHOT_TARGETS_MISMATCH",
                },
                "snapshot_rollback": {"valid": False, "reason": "TUF_VERSION_ROLLBACK"},
                "timestamp_snapshot_mismatch": {
                    "valid": False,
                    "reason": "TUF_TIMESTAMP_SNAPSHOT_MISMATCH",
                },
                "timestamp_rollback": {"valid": False, "reason": "TUF_VERSION_ROLLBACK"},
                "tampered_timestamp": {
                    "valid": False,
                    "reason": "TUF_THRESHOLD_NOT_MET",
                },
                "malformed_signature_timestamp": {
                    "valid": False,
                    "reason": "TUF_SIGNATURE_INVALID",
                },
                "expired_timestamp": {"valid": False, "reason": "TUF_METADATA_EXPIRED"},
            },
        },
    }
    json.dump(fixtures, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
