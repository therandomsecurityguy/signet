#!/usr/bin/env python3
"""Verify the checked-in external-updater fixture with the real python-tuf client.

This exercises the standard TUF 1.0 updater request flow against the Signet
profile fixture: root rotation from v1 to v2, consistent-snapshot metadata,
top-level/delegated targets, nested target paths, and literal multi-segment
repository target URLs (the form external updaters request).

Requires the pinned external tooling listed in README.md:
    tuf 7.0.1
    securesystemslib 1.6.0
    cryptography
"""

from __future__ import annotations

import json
import re
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from tuf.api.metadata import Metadata
from tuf.ngclient import Updater

HERE = Path(__file__).resolve().parent
FIXTURE_PATH = HERE / "external-updater-fixtures.json"
SIGNET_FIXTURE_PATH = HERE / "fixtures.json"
REPOSITORY_ID = "signet-external-updater-fixture"
TARGET_PATHS = (
    "plain/top.json",
    "nested/dir/skill-publication.json",
    "delegated/file.json",
)


def load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def build_server_state(fixture: dict[str, Any]) -> tuple[dict[str, bytes], dict[str, bytes]]:
    metadata: dict[str, bytes] = {}
    targets: dict[str, bytes] = {}
    for version_key, release in fixture["releases"].items():
        for role in ("root", "targets", "snapshot", "timestamp"):
            metadata[f"{version_key}.{role}.json"] = release[role]["text"].encode("utf-8")
        for role_name, document in release["delegated"].items():
            metadata[f"{version_key}.{role_name}.json"] = document["text"].encode("utf-8")
        for entry in release["targets_files"].values():
            targets[entry["layout_path"]] = entry["content"].encode("utf-8")
    return metadata, targets


class RepositoryServer:
    def __init__(self, fixture: dict[str, Any]) -> None:
        self.fixture = fixture
        self.metadata, self.targets = build_server_state(fixture)
        self.active_release = "1"
        self.requests: list[tuple[str, int]] = []
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def resolve(self, path: str) -> bytes | None:
        metadata_prefix = "/repository/metadata/"
        target_prefix = "/repository/targets/"
        if path.startswith(metadata_prefix):
            relative = path[len(metadata_prefix) :]
            if relative == "timestamp.json":
                active = self.active_release
                return self.fixture["releases"][active]["timestamp"]["text"].encode("utf-8")
            version_match = re.fullmatch(r"(\d+)\.([a-z0-9_-]+)\.json", relative)
            if version_match is None or int(version_match.group(1)) > int(self.active_release):
                return None
            return self.metadata.get(relative)
        if path.startswith(target_prefix):
            relative = path[len(target_prefix) :]
            return self.targets.get(relative)
        return None

    def start(self) -> str:
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
                return

            def do_GET(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                body = owner.resolve(path)
                status = 200 if body is not None else 404
                owner.requests.append((path, status))
                if body is None:
                    body = b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        host, port = self._httpd.server_address
        return f"http://{host}:{port}"

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None


def assert_targets(updater: Updater, release: dict[str, Any], target_dir: Path) -> None:
    for target_path in TARGET_PATHS:
        target_info = updater.get_targetinfo(target_path)
        assert target_info is not None, f"python-tuf did not resolve target {target_path}"
        logical_file = target_dir / target_path
        downloaded = updater.download_target(target_info, filepath=str(logical_file))
        expected = release["targets_files"][target_path]["content"].encode("utf-8")
        actual = Path(downloaded).read_bytes()
        assert actual == expected, f"downloaded content mismatch for {target_path}"
        assert logical_file.read_bytes() == expected, f"logical target file mismatch for {target_path}"


def assert_requested_layouts(
    requests: list[tuple[str, int]],
    release: dict[str, Any],
) -> None:
    successful = [path for path, status in requests if status == 200]
    for entry in release["targets_files"].values():
        layout_path = entry["layout_path"]
        expected = f"/repository/targets/{layout_path}"
        assert expected in successful, f"python-tuf did not request {expected!r}: {successful!r}"
        assert "%2F" not in expected
    assert all("%2F" not in path for path, status in requests if status == 200)


def main() -> None:
    fixture = load_fixture()
    assert fixture["repository_id"] == REPOSITORY_ID
    release1 = fixture["releases"]["1"]
    release2 = fixture["releases"]["2"]
    root1_text = release1["root"]["text"]
    root1_signed = json.loads(root1_text)["signed"]
    assert set(root1_signed["roles"]) == {"root", "targets", "snapshot", "timestamp"}
    mirrors_role = root1_signed["signet"].get("mirrors_role")
    assert isinstance(mirrors_role, dict)
    assert len(mirrors_role["keyids"]) == 1
    assert mirrors_role["keyids"][0] in root1_signed["keys"]

    server = RepositoryServer(fixture)
    base_url = server.start()
    try:
        with tempfile.TemporaryDirectory(prefix="signet-external-updater-") as tmp:
            root = Path(tmp)

            # Phase 1: an up-to-date v1 client (2.root.json is not yet served).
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
            phase1_paths = [path for path, _ in phase1_requests]
            assert any(
                path == "/repository/metadata/2.root.json" and status == 404
                for path, status in phase1_requests
            )
            assert any(path == "/repository/metadata/1.skill-targets.json" for path in phase1_paths)
            assert_requested_layouts(phase1_requests, release1)

            # Phase 2: a fresh v1-root-pinned client sees root v2 published and
            # performs the standard root rotation, metadata refresh, and target
            # downloads against the same Signet-profile repository.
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
            phase2_paths = [path for path, _ in phase2_requests]
            assert any(
                path == "/repository/metadata/2.root.json" and status == 200
                for path, status in phase2_requests
            )
            assert any(path == "/repository/metadata/2.skill-targets.json" for path in phase2_paths)
            assert_requested_layouts(phase2_requests, release2)
            root_metadata = Metadata.from_file(str(metadata_dir_v2 / "root.json"))
            assert root_metadata.signed.version == 2, root_metadata.signed.version
    finally:
        server.stop()

    # The legacy corpus root includes the Signet-only top-level `roles.mirrors`,
    # which python-tuf rejects as an unknown top-level role. New roots can use
    # signed `signet.mirrors_role` (as in the external-updater fixture above)
    # to retain Signet mirrors authorization without breaking standard clients.
    existing = json.loads(SIGNET_FIXTURE_PATH.read_text(encoding="utf-8"))
    existing_root = json.loads(existing["root_rotation"]["root1"]["text"])
    try:
        Metadata.from_dict(existing_root)
    except ValueError as error:
        assert "Role names must be the top-level metadata roles" in str(error), str(error)
    else:
        raise AssertionError("expected python-tuf to reject the legacy mirrors top-level role")

    print(
        "python-tuf external updater conformance OK: "
        f"{len(server.requests)} HTTP requests across v1 and v2 root rotation, "
        f"{len(TARGET_PATHS)} targets incl. literal nested/delegated paths"
    )


if __name__ == "__main__":
    main()
