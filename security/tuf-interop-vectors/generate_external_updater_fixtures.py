#!/usr/bin/env python3
"""Generate the checked-in standard external TUF updater fixture corpus.

The repository uses Signet's ``signet-root-targets-v1`` metadata extensions but
keeps the root role set compatible with a standard TUF 1.0 updater: only
``root``, ``targets``, ``snapshot``, and ``timestamp`` top-level roles are
declared (no Signet-only ``mirrors`` role in ``roles``). Metadata structures
and Ed25519 signatures are generated with pinned ``python-tuf`` and
``securesystemslib`` releases.

Pinned generator versions (see README.md):
    tuf 7.0.1
    securesystemslib 1.6.0
    cryptography (securesystemslib Ed25519 backend)

Usage:
    python security/tuf-interop-vectors/generate_external_updater_fixtures.py \
      > security/tuf-interop-vectors/external-updater-fixtures.json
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
    Role,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)

REPOSITORY_ID = "signet-external-updater-fixture"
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
    envelope = {"signed": signed, "signatures": sign_signed(signed, signers)}
    return json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def document(text: str) -> dict[str, Any]:
    raw = text.encode("utf-8")
    return {"text": text, "sha256": sha256_hex(raw), "length": len(raw)}


def target_content(slug: str, revision: int) -> str:
    return json.dumps(
        {
            "publication_urn": f"urn:sg:skill-version:skill:external-{slug}@v{revision}",
            "fixture": slug,
            "revision": revision,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def target_layout_path(path: str, digest: str) -> str:
    parent, _, basename = path.rpartition("/")
    if not parent:
        return f"{digest}.{basename}"
    return f"{parent}/{digest}.{basename}"


def signet_target(
    *,
    path: str,
    content: str,
    slug: str,
    revision: int,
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
                    "repository_id": REPOSITORY_ID,
                    "publication_urn": f"urn:sg:skill-version:skill:external-{slug}@v{revision}",
                    "entity_type": "SKILL_VERSION",
                    "publication_version": revision,
                    "publication_envelope_sha256": digest,
                    "artifact_sha256": [],
                }
            }
        },
    )


def root_bound_signet(
    *,
    root_version: int,
    root_sha256: str,
    role_name: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "profile": PROFILE,
        "repository_id": REPOSITORY_ID,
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
    signers: list[CryptoSigner],
    targets_signer: CryptoSigner,
    snapshot_signer: CryptoSigner,
    timestamp_signer: CryptoSigner,
    mirrors_signer: CryptoSigner,
    consistent_snapshot: bool,
) -> dict[str, Any]:
    keys = {
        signer.public_key.keyid: signer.public_key
        for signer in [
            *signers,
            targets_signer,
            snapshot_signer,
            timestamp_signer,
            mirrors_signer,
        ]
    }
    # Deduplicate old/new root keys while preserving a deterministic map.
    root_role_keyids = list(dict.fromkeys(signer.public_key.keyid for signer in signers))
    root = Root(
        version=version,
        spec_version=SPEC_VERSION,
        expires=expires(expires_at),
        keys=keys,
        roles={
            "root": Role(root_role_keyids, 1),
            "targets": Role([targets_signer.public_key.keyid], 1),
            "snapshot": Role([snapshot_signer.public_key.keyid], 1),
            "timestamp": Role([timestamp_signer.public_key.keyid], 1),
        },
        consistent_snapshot=consistent_snapshot,
        unrecognized_fields={
            "signet": {
                "profile": PROFILE,
                "repository_id": REPOSITORY_ID,
                # Standard-compatible root shape: python-tuf rejects an extra
                # top-level `roles.mirrors`, so Signet stores it in `signet`.
                "mirrors_role": {
                    "keyids": [mirrors_signer.public_key.keyid],
                    "threshold": 1,
                },
            }
        },
    )
    signed = root.to_dict()
    text = envelope_text(signed, signers)
    return {"signed": signed, "text": text, **document(text)}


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
                root_version=root_version,
                root_sha256=root_document["sha256"],
                role_name=role_name,
            )
        },
    )
    signed = targets_doc.to_dict()
    text = envelope_text(signed, [signer])
    return {"signed": signed, "text": text, **document(text)}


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
                root_version=root_version,
                root_sha256=root_document["sha256"],
            )
        },
    )
    signed = snapshot.to_dict()
    text = envelope_text(signed, [signer])
    return {"signed": signed, "text": text, **document(text)}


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
                root_version=root_version,
                root_sha256=root_document["sha256"],
            )
        },
    )
    signed = timestamp.to_dict()
    text = envelope_text(signed, [signer])
    return {"signed": signed, "text": text, **document(text)}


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
            root_version=root_version,
            root_sha256=root_document["sha256"],
        ),
    }
    text = envelope_text(signed, [signer])
    return {"signed": signed, "text": text, **document(text)}


def meta_for(document: dict[str, Any]) -> MetaFile:
    return MetaFile(
        version=document["signed"]["version"],
        length=document["length"],
        hashes={"sha256": document["sha256"]},
    )


def build_release(
    *,
    version: int,
    root: dict[str, Any],
    targets_signer: CryptoSigner,
    snapshot_signer: CryptoSigner,
    timestamp_signer: CryptoSigner,
    mirrors_signer: CryptoSigner,
    delegated_signer: CryptoSigner,
    paths: dict[str, str],
    contents: dict[str, str],
    target_slugs: dict[str, str],
) -> dict[str, Any]:
    delegations = Delegations(
        keys={delegated_signer.public_key.keyid: delegated_signer.public_key},
        roles={
            "skill-targets": DelegatedRole(
                name="skill-targets",
                keyids=[delegated_signer.public_key.keyid],
                threshold=1,
                terminating=False,
                paths=["nested/**/skill-*.json", "delegated/file.json"],
            )
        },
    )
    targets_objects = {
        path: signet_target(
            path=path,
            content=contents[path],
            slug=target_slugs[path],
            revision=version,
        )
        for path in paths.values()
    }
    delegated = build_targets_document(
        version=version,
        expires_at=f"203{4 + version}-02-01T00:00:00Z",
        root_document=root,
        root_version=version,
        signer=delegated_signer,
        role_name="skill-targets",
        targets={
            paths["nested"]: targets_objects[paths["nested"]],
            paths["delegated"]: targets_objects[paths["delegated"]],
        },
    )
    targets = build_targets_document(
        version=version,
        expires_at=f"203{4 + version}-03-01T00:00:00Z",
        root_document=root,
        root_version=version,
        signer=targets_signer,
        delegations=delegations,
        targets={paths["plain"]: targets_objects[paths["plain"]]},
    )
    snapshot = build_snapshot_document(
        version=version,
        expires_at=f"203{4 + version}-06-01T00:00:00Z",
        root_document=root,
        root_version=version,
        signer=snapshot_signer,
        meta={
            "targets.json": meta_for(targets),
            "skill-targets.json": meta_for(delegated),
        },
    )
    timestamp = build_timestamp_document(
        version=version,
        expires_at=f"203{4 + version}-01-01T00:00:00Z",
        root_document=root,
        root_version=version,
        signer=timestamp_signer,
        snapshot_document=snapshot,
    )
    mirrors = build_mirrors_document(
        version=version,
        expires_at=f"203{3 + version}-08-01T00:00:00Z",
        root_document=root,
        root_version=version,
        signer=mirrors_signer,
    )
    target_files = {
        path: {
            "layout_path": target_layout_path(path, sha256_hex(contents[path].encode("utf-8"))),
            "content": contents[path],
            "sha256": sha256_hex(contents[path].encode("utf-8")),
            "length": len(contents[path].encode("utf-8")),
        }
        for path in paths.values()
    }
    return {
        "root": root,
        "targets": targets,
        "delegated": {"skill-targets": delegated},
        "snapshot": snapshot,
        "timestamp": timestamp,
        "mirrors": mirrors,
        "targets_files": target_files,
    }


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
        signers=[root_key1],
        targets_signer=targets_key,
        snapshot_signer=snapshot_key,
        timestamp_signer=timestamp_key,
        mirrors_signer=mirrors_key,
        consistent_snapshot=True,
    )
    root2 = build_root(
        version=2,
        expires_at="2036-01-01T00:00:00Z",
        signers=[root_key1, root_key2],
        targets_signer=targets_key,
        snapshot_signer=snapshot_key,
        timestamp_signer=timestamp_key,
        mirrors_signer=mirrors_key,
        consistent_snapshot=True,
    )

    paths = {
        "plain": "plain/top.json",
        "nested": "nested/dir/skill-publication.json",
        "delegated": "delegated/file.json",
    }
    target_slugs = {
        paths["plain"]: "plain",
        paths["nested"]: "nested",
        paths["delegated"]: "delegated",
    }
    contents_v1 = {
        paths["plain"]: target_content("plain", 1),
        paths["nested"]: target_content("nested", 1),
        paths["delegated"]: target_content("delegated", 1),
    }
    contents_v2 = {
        paths["plain"]: target_content("plain", 2),
        paths["nested"]: target_content("nested", 2),
        paths["delegated"]: target_content("delegated", 2),
    }
    releases = {
        "1": build_release(
            version=1,
            root=root1,
            targets_signer=targets_key,
            snapshot_signer=snapshot_key,
            timestamp_signer=timestamp_key,
            mirrors_signer=mirrors_key,
            delegated_signer=delegated_key,
            paths=paths,
            contents=contents_v1,
            target_slugs=target_slugs,
        ),
        "2": build_release(
            version=2,
            root=root2,
            targets_signer=targets_key,
            snapshot_signer=snapshot_key,
            timestamp_signer=timestamp_key,
            mirrors_signer=mirrors_key,
            delegated_signer=delegated_key,
            paths=paths,
            contents=contents_v2,
            target_slugs=target_slugs,
        ),
    }
    fixtures = {
        "generator": {
            "tool": "python-tuf",
            "version": "7.0.1",
            "securesystemslib": "1.6.0",
            "script": "security/tuf-interop-vectors/generate_external_updater_fixtures.py",
            "note": (
                "Signet-profile metadata extensions with standard root/targets/snapshot/"
                "timestamp top-level roles only; the mirrors role is carried inside the "
                "signed signet.mirrors_role extension so standard TUF 1.0 external updaters "
                "can parse roots that still authorize Signet mirrors metadata."
            ),
        },
        "repository_id": REPOSITORY_ID,
        "profile": PROFILE,
        "now": NOW,
        "releases": releases,
    }
    json.dump(fixtures, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
