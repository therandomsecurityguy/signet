#!/usr/bin/env python3
"""Generate the checked-in TAP21 ML-DSA external TUF updater fixture.

This fixture mirrors the standard external-updater corpus, but signs all
metadata with securesystemslib canonical JSON (the standard python-tuf signed
bytes) using TAP21 ML-DSA keys: ``keytype: "ml-dsa"``, schemes
``ml-dsa-44/1``, ``ml-dsa-65/1``, and ``ml-dsa-87/1``, SPKI PEM key material,
and the TAP21 SHA-512 prehash payload (``tuf`` + version 1 + SHA-512(data)).
ECDSA P-256 is intentionally excluded; legacy Signet-native ``ml-dsa-44`` /
``ml-dsa-65`` / ``ml-dsa-87`` keytypes/schemes remain separate.

Pinned generator versions (see README.md):
    tuf 7.0.1
    securesystemslib 1.6.0
    cryptography

Usage:
    python security/tuf-interop-vectors/generate_external_tap21_fixtures.py \
      > security/tuf-interop-vectors/external-updater-tap21-fixtures.json
"""

from __future__ import annotations

import json
import sys

from securesystemslib import formats
from securesystemslib.signer import CryptoSigner

import generate_external_updater_fixtures as base

REPOSITORY_ID = "signet-external-tap21-fixture"


def main() -> None:
    base.REPOSITORY_ID = REPOSITORY_ID
    base.canonical_json_bytes = lambda value: formats.encode_canonical(value).encode("utf-8")

    root_key1 = CryptoSigner.generate_mldsa(scheme="ml-dsa-44/1")
    root_key2 = CryptoSigner.generate_mldsa(scheme="ml-dsa-65/1")
    targets_key = CryptoSigner.generate_mldsa(scheme="ml-dsa-87/1")
    snapshot_key = CryptoSigner.generate_mldsa(scheme="ml-dsa-44/1")
    timestamp_key = CryptoSigner.generate_mldsa(scheme="ml-dsa-65/1")
    mirrors_key = CryptoSigner.generate_mldsa(scheme="ml-dsa-44/1")
    delegated_key = CryptoSigner.generate_mldsa(scheme="ml-dsa-44/1")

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
            "script": "security/tuf-interop-vectors/generate_external_tap21_fixtures.py",
            "note": (
                "Signet-profile metadata extensions signed with standard "
                "securesystemslib canonical JSON using TAP21 ML-DSA keys "
                "(keytype ml-dsa, ml-dsa-44/1, ml-dsa-65/1, ml-dsa-87/1 SPKI "
                "PEM keys, SHA-512 prehash payload)."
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
