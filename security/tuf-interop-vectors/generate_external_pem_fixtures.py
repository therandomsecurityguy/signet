#!/usr/bin/env python3
"""Generate the checked-in standard external TUF updater PEM-key fixture.

This fixture mirrors the standard external-updater corpus, but signs all
metadata with securesystemslib canonical JSON (the standard python-tuf signed
bytes) and uses ECDSA P-384 and RSA-PSS SHA-256 role keys (never P-256) to
exercise cross-canonicalization and PEM key-ID compatibility.

Pinned generator versions (see README.md):
    tuf 7.0.1
    securesystemslib 1.6.0
    cryptography

Usage:
    python security/tuf-interop-vectors/generate_external_pem_fixtures.py \
      > security/tuf-interop-vectors/external-updater-pem-fixtures.json
"""

from __future__ import annotations

import json
import sys

from securesystemslib import formats
from securesystemslib.signer import CryptoSigner

import generate_external_updater_fixtures as base

REPOSITORY_ID = "signet-external-pem-fixture"


def main() -> None:
    # Reuse the profile metadata builders with standard canonical signed bytes
    # and a distinct repository id.
    base.REPOSITORY_ID = REPOSITORY_ID
    base.canonical_json_bytes = lambda value: formats.encode_canonical(value).encode("utf-8")

    root_key1 = CryptoSigner.generate_ecdsa(scheme="ecdsa-sha2-nistp384")
    root_key2 = CryptoSigner.generate_rsa()
    targets_key = CryptoSigner.generate_rsa()
    snapshot_key = CryptoSigner.generate_ecdsa(scheme="ecdsa-sha2-nistp384")
    timestamp_key = CryptoSigner.generate_rsa()
    mirrors_key = CryptoSigner.generate_ecdsa(scheme="ecdsa-sha2-nistp384")
    delegated_key = CryptoSigner.generate_ecdsa(scheme="ecdsa-sha2-nistp384")

    root1 = base.build_root(
        version=1,
        expires_at="2036-01-01T00:00:00Z",
        signers=[root_key1],
        targets_signer=targets_key,
        snapshot_signer=snapshot_key,
        timestamp_signer=timestamp_key,
        mirrors_signer=mirrors_key,
        consistent_snapshot=True,
    )
    root2 = base.build_root(
        version=2,
        expires_at="2037-01-01T00:00:00Z",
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
        paths["plain"]: base.target_content("plain", 1),
        paths["nested"]: base.target_content("nested", 1),
        paths["delegated"]: base.target_content("delegated", 1),
    }
    contents_v2 = {
        paths["plain"]: base.target_content("plain", 2),
        paths["nested"]: base.target_content("nested", 2),
        paths["delegated"]: base.target_content("delegated", 2),
    }
    releases = {
        "1": base.build_release(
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
        "2": base.build_release(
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
            "script": "security/tuf-interop-vectors/generate_external_pem_fixtures.py",
            "note": (
                "Signet-profile metadata extensions signed with standard "
                "securesystemslib canonical JSON; ECDSA P-384 and RSA-PSS SHA-256 "
                "role keys only (P-256 intentionally excluded)."
            ),
        },
        "repository_id": REPOSITORY_ID,
        "profile": base.PROFILE,
        "now": base.NOW,
        "releases": releases,
    }
    json.dump(fixtures, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
