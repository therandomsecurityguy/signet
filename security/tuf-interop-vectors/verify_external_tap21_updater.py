#!/usr/bin/env python3
"""Verify the checked-in TAP21 ML-DSA fixture with python-tuf.

Exercises standard securesystemslib canonical JSON signed metadata and TAP21
ML-DSA (``ml-dsa`` keytype, ``ml-dsa-44/1`` / ``ml-dsa-65/1`` /
``ml-dsa-87/1`` schemes, SPKI PEM keys, prehashed payload) with the real
``python-tuf 7.0.1`` updater. ECDSA P-256 is intentionally excluded.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from tuf.api.metadata import Metadata
from tuf.ngclient import Updater

from verify_external_updater import (
    RepositoryServer,
    TARGET_PATHS,
    assert_requested_layouts,
    assert_targets,
)
from verify_external_pem_updater import iter_embedded_keys

HERE = Path(__file__).resolve().parent
FIXTURE_PATH = HERE / "external-updater-tap21-fixtures.json"
REPOSITORY_ID = "signet-external-tap21-fixture"


def load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def main() -> None:
    fixture = load_fixture()
    assert fixture["repository_id"] == REPOSITORY_ID
    release1 = fixture["releases"]["1"]
    release2 = fixture["releases"]["2"]
    root1_text = release1["root"]["text"]
    root1_signed = json.loads(root1_text)["signed"]
    assert set(root1_signed["roles"]) == {"root", "targets", "snapshot", "timestamp"}
    all_key_pairs: set[tuple[str, str]] = set()
    for release in fixture["releases"].values():
        metadata_texts = [
            release[role]["text"]
            for role in ("root", "targets", "snapshot", "timestamp")
        ] + [doc["text"] for doc in release["delegated"].values()]
        for text in metadata_texts:
            for key in iter_embedded_keys(json.loads(text)):
                all_key_pairs.add((key["keytype"], key["scheme"]))
                assert key["scheme"] != "ecdsa-sha2-nistp256"
                assert key["keytype"] == "ml-dsa"
                assert key["scheme"] in {
                    "ml-dsa-44/1",
                    "ml-dsa-65/1",
                    "ml-dsa-87/1",
                }
                assert key["keyval"]["public"].startswith(
                    "-----BEGIN PUBLIC KEY-----"
                )
    assert ("ml-dsa", "ml-dsa-44/1") in all_key_pairs
    assert ("ml-dsa", "ml-dsa-65/1") in all_key_pairs
    assert ("ml-dsa", "ml-dsa-87/1") in all_key_pairs

    server = RepositoryServer(fixture)
    base_url = server.start()
    try:
        with tempfile.TemporaryDirectory(prefix="signet-external-tap21-updater-") as tmp:
            root = Path(tmp)
            metadata_dir = root / "v1" / "metadata"
            target_dir = root / "v1" / "targets"
            metadata_dir.mkdir(parents=True)
            target_dir.mkdir(parents=True)
            updater_v1 = Updater(
                str(metadata_dir),
                f"{base_url}/repository/metadata/",
                str(target_dir),
                f"{base_url}/repository/targets/",
                bootstrap=root1_text.encode("utf-8"),
            )
            phase1_start = len(server.requests)
            updater_v1.refresh()
            assert_targets(updater_v1, release1, target_dir)
            phase1_requests = server.requests[phase1_start:]
            assert any(
                path == "/repository/metadata/2.root.json" and status == 404
                for path, status in phase1_requests
            )
            assert any(
                path == "/repository/metadata/1.skill-targets.json"
                for path, _status in phase1_requests
            )
            assert_requested_layouts(phase1_requests, release1)

            server.active_release = "2"
            metadata_dir_v2 = root / "v2" / "metadata"
            target_dir_v2 = root / "v2" / "targets"
            metadata_dir_v2.mkdir(parents=True)
            target_dir_v2.mkdir(parents=True)
            updater_v2 = Updater(
                str(metadata_dir_v2),
                f"{base_url}/repository/metadata/",
                str(target_dir_v2),
                f"{base_url}/repository/targets/",
                bootstrap=root1_text.encode("utf-8"),
            )
            phase2_start = len(server.requests)
            updater_v2.refresh()
            assert_targets(updater_v2, release2, target_dir_v2)
            phase2_requests = server.requests[phase2_start:]
            assert any(
                path == "/repository/metadata/2.root.json" and status == 200
                for path, status in phase2_requests
            )
            assert any(
                path == "/repository/metadata/2.skill-targets.json"
                for path, _status in phase2_requests
            )
            assert_requested_layouts(phase2_requests, release2)
            root_metadata = Metadata.from_file(str(metadata_dir_v2 / "root.json"))
            assert root_metadata.signed.version == 2, root_metadata.signed.version
    finally:
        server.stop()

    print(
        "python-tuf TAP21 ML-DSA external updater conformance OK: "
        f"{len(server.requests)} HTTP requests across v1 and v2 root rotation, "
        f"{len(TARGET_PATHS)} targets with ml-dsa-44/1, ml-dsa-65/1, ml-dsa-87/1"
    )


if __name__ == "__main__":
    main()
