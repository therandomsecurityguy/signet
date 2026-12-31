from __future__ import annotations

import base64
import io
import json
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from signet_registry import (
    RegistryClient,
    RegistryClientError,
    content_digest_matches,
    parse_artifact_sha256,
    sha256_hex,
)


class FixtureHandler(BaseHTTPRequestHandler):
    content = b"# fixture artifact\n"
    sha = sha256_hex(content)

    def do_GET(self):  # noqa: N802 (stdlib naming)
        if self.path == f"/v1/artifacts/{self.sha}":
            self.send_response(200)
            self.send_header("content-type", "text/markdown")
            self.send_header(
                "content-digest",
                f"sha-256=:{base64.b64encode(bytes.fromhex(self.sha)).decode('ascii')}:",
            )
            self.end_headers()
            self.wfile.write(self.content)
            return
        if self.path == f"/v1/artifacts/{'c' * 64}":
            # Digest-verified but deliberately wrong bytes for the requested digest.
            self.send_response(200)
            self.send_header(
                "content-digest",
                f"sha-256=:{base64.b64encode(bytes.fromhex('c' * 64)).decode('ascii')}:",
            )
            self.end_headers()
            self.wfile.write(b"wrong bytes")
            return
        if self.path == f"/v1/artifacts/{'d' * 64}":
            body = json.dumps({"error": {"code": "ARTIFACT_NOT_FOUND", "message": "Artifact not found."}}).encode()
            self.send_response(404)
            self.send_header("content-type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(400)
        self.end_headers()

    def log_message(self, *_args):  # silence test output
        return


@pytest.fixture()
def server():
    httpd = HTTPServer(("127.0.0.1", 0), FixtureHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()
    thread.join(timeout=5)


class TestHelpers:
    def test_parse_artifact_sha256(self):
        sha = "a1" * 32
        assert parse_artifact_sha256(f"urn:sg:artifact:sha256:{sha}") == sha
        assert parse_artifact_sha256("urn:sg:artifact:sha256:zz") is None
        assert parse_artifact_sha256(sha) is None

    def test_content_digest_matches(self):
        sha = "ab" * 32
        header = f"sha-256=:{base64.b64encode(bytes.fromhex(sha)).decode('ascii')}:"
        assert content_digest_matches(header, sha)
        assert not content_digest_matches(header, "cd" * 32)
        # Header without a sha-256 field is treated as absent (match).
        assert content_digest_matches("unparseable", sha)


def test_artifact_retention_reads_and_validation():
    base = "https://registry.test"
    sha = "a" * 64
    payload = {
        "sha256": sha,
        "present": True,
        "object_lock": {
            "mode": "GOVERNANCE",
            "retain_until": "2030-01-01T00:00:00.000Z",
            "legal_hold": False,
        },
        "immutability_enforced": True,
    }
    routes = {f"{base}/v1/artifacts/{sha}/retention": payload}
    opener = RecordingOpener(routes)
    client = RegistryClient(base, headers={"CF-Access-Client-Id": "cf-id"}, opener=opener)

    assert client.get_artifact_retention(sha256=sha) == payload
    assert client.get_artifact_retention(artifact_urn=f"urn:sg:artifact:sha256:{sha}") == payload
    assert [request.full_url for request in opener.requests] == [
        f"{base}/v1/artifacts/{sha}/retention",
        f"{base}/v1/artifacts/{sha}/retention",
    ]
    for request in opener.requests:
        assert request.get_method() == "GET"
        assert request.get_header("Accept") == "application/json"
        assert request.get_header("Authorization") is None
        assert request.get_header("Cf-access-client-id") == "cf-id"

    for kwargs in (
        {},
        {"sha256": "short"},
        {"sha256": "A" * 64},
        {"artifact_urn": "urn:sg:artifact:sha256:short"},
        {"artifact_urn": "urn:sg:other:" + sha},
    ):
        with pytest.raises(RegistryClientError) as invalid_exc:
            client.get_artifact_retention(**kwargs)  # type: ignore[arg-type]
        assert invalid_exc.value.status == 400

    def missing_opener(request):
        raise urllib.error.HTTPError(
            request.full_url,
            404,
            "Not Found",
            {},
            io.BytesIO(
                json.dumps(
                    {"error": {"code": "ARTIFACT_NOT_FOUND", "message": "Artifact not found."}}
                ).encode()
            ),
        )

    missing = RegistryClient(base, opener=missing_opener)
    with pytest.raises(RegistryClientError) as exc_info:
        missing.get_artifact_retention(sha256="b" * 64)
    assert exc_info.value.status == 404
    assert exc_info.value.code == "ARTIFACT_NOT_FOUND"


class TestFetchArtifact:
    def test_verifies_bytes_and_header(self, server):
        client = RegistryClient(server)
        result = client.fetch_artifact(sha256=FixtureHandler.sha)
        assert result.digest_verified
        assert result.content == FixtureHandler.content
        assert result.content_digest is not None

        by_urn = client.fetch_artifact(artifact_urn=f"urn:sg:artifact:sha256:{FixtureHandler.sha}")
        assert by_urn.digest_verified
        assert by_urn.content == FixtureHandler.content

    def test_flags_wrong_bytes(self, server):
        client = RegistryClient(server)
        result = client.fetch_artifact(sha256="c" * 64)
        assert not result.digest_verified

    def test_requires_a_target(self, server):
        client = RegistryClient(server)
        with pytest.raises(RegistryClientError) as excinfo:
            client.fetch_artifact()
        assert excinfo.value.status == 400

    def test_maps_http_errors(self, server):
        client = RegistryClient(server)
        with pytest.raises(RegistryClientError) as excinfo:
            client.fetch_artifact(sha256="d" * 64)
        assert excinfo.value.status == 404
        assert excinfo.value.code == "ARTIFACT_NOT_FOUND"
        assert "Artifact not found." in str(excinfo.value)


class FakeResponse:
    def __init__(self, payload, headers=None):
        self._body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self.headers = {"content-type": "application/json"}
        if headers:
            self.headers.update(headers)

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class RecordingOpener:
    def __init__(self, routes):
        self.routes = routes
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        if request.full_url not in self.routes:
            raise urllib.error.HTTPError(
                request.full_url,
                404,
                "Not Found",
                {},
                io.BytesIO(json.dumps({"error": {"code": "NOT_FOUND", "message": f"Missing route: {request.full_url}"}}).encode()),
            )
        route = self.routes[request.full_url]
        return route if isinstance(route, FakeResponse) else FakeResponse(route)


def test_read_surface_parity_and_auth_headers():
    base = "https://registry.test"
    routes = {
        f"{base}/v1/skills?limit=1&offset=2": {"skills": []},
        f"{base}/v1/skills/skill%3Afoo": {"skill": {}},
        f"{base}/v1/skills/skill%3Afoo/versions": {"versions": []},
        f"{base}/v1/skills/skill%3Afoo/versions/1": {"skill_version": {}},
        f"{base}/v1/skills/skill%3Afoo/active": {"skill_version": {}},
        f"{base}/v1/skills/skill%3Afoo/versions/1/publication-envelope": {"envelope": True},
        f"{base}/v1/skills/skill%3Afoo/versions/1/verification": {"verified": True},
        f"{base}/v1/skills/skill%3Afoo/versions/1/gate-hints": {"gates": []},
        f"{base}/v1/skills/skill%3Afoo/versions/1/provenance": {"replay": []},
        f"{base}/v1/search?query=PII+handling&type=skill&mode=semantic&sort=trust&connector=kafka%3Aorders-%2A&limit=2": {"query": "PII handling"},
        f"{base}/v1/tasks?limit=1&offset=2&operation=publish&skill_key=skill%3Afoo&agent_key=agent%3Abar": {"tasks": []},
        f"{base}/v1/tasks/urn%3Asg%3Atask%3Aabc": {"task": {}},
        f"{base}/v1/agents?harness_name=cursor&limit=1&offset=2": {"agents": []},
        f"{base}/v1/agents/agent%3Afoo": {"agent": {}},
        f"{base}/v1/agents/agent%3Afoo/versions": {"versions": []},
        f"{base}/v1/agents/agent%3Afoo/active": {"agent_version": {}},
        f"{base}/v1/agents/agent%3Afoo/versions/2/publication-envelope": {"envelope": True},
        f"{base}/v1/agents/agent%3Afoo/versions/2/verification": {"verified": True},
        f"{base}/v1/agents/agent%3Afoo/versions/2/gate-hints": {"gates": []},
        f"{base}/v1/agents/agent%3Afoo/versions/2/provenance": {"replay": []},
        f"{base}/v1/public-keys": {"public_keys": []},
        f"{base}/v1/public-keys?limit=10&offset=2": {"public_keys": []},
        f"{base}/v1/public-keys/kms%3A%2F%2Fkeys%2Ftest": {"public_key": {}},
        f"{base}/v1/public-keys/trust-root-posture?expiring_within_days=30": {"keys": [], "attention": []},
        f"{base}/v1/recertification/queue": {"items": [], "total": 0},
        f"{base}/v1/recertification/queue?state=due&entity_type=agent&limit=10&offset=5": {
            "items": [],
            "total": 0,
        },
        f"{base}/v1/revalidation-jobs": {"jobs": []},
        f"{base}/v1/revalidation-jobs/job-1": {"revalidation_job": {"urn": "urn"}},
        f"{base}/v1/transparency-logs": {"transparency_logs": []},
        f"{base}/v1/transparency-logs/log-1": {"transparency_log": {}},
        f"{base}/v1/transparency-logs/log-1/verification": {"verified": True},
        f"{base}/v1/transparency-logs/log-1/timeline": {"events": []},
        f"{base}/v1/advisories": {"advisories": []},
        f"{base}/v1/advisories?limit=10&offset=2": {"advisories": []},
        f"{base}/v1/advisories/GHSA-test-0001": {"advisory": {"advisory_id": "GHSA-test-0001"}},
        f"{base}/v1/events": {"events": [], "latest_position": None},
        f"{base}/v1/events?event_type=publish&publication_urn=urn%3Atest&logical_key=skill%3Afoo&since=2026-01-01&until=2026-12-31&after_position=0&limit=10": {
            "events": [],
            "latest_position": None,
        },
        f"{base}/v1/policy-packages": {"policy_packages": []},
        f"{base}/v1/policy-packages/policy%2Fv1": {"policy_version": "policy/v1"},
        f"{base}/v1/ontology-packages": {"ontology_packages": []},
        f"{base}/v1/ontology-packages/skill-area%2Fv1": {"ontology_version": "skill-area/v1"},
        f"{base}/v1/reviews/pending": {"pending": []},
        f"{base}/v1/governance-log": {"tree_size": 0},
        f"{base}/v1/governance-log/proofs/2": {"leaf_index": 2},
        f"{base}/v1/governance-log/replay": {"consistent": True},
        f"{base}/v1/governance-log/transparency-comparison": {
            "log_id": "signet-governance",
            "internal_tree_size": 0,
            "companion_tree_size": 0,
            "internal_events_anchored": 0,
            "missing_anchors": [],
            "missing_anchor_count": 0,
            "companion_records_verified": 0,
            "companion_record_mismatches": [],
            "status": "consistent",
            "compared_at": "2026-12-20T00:00:00.000Z",
        },
        f"{base}/v1/graph/subgraph?root_urn=urn%3Asg%3Askill%3Afoo&depth=2": {"nodes": []},
        f"{base}/v1/time-aware/commits": {"commits": []},
        f"{base}/v1/time-aware/commits?valid_at=2026-03-03&transaction_as_of=2026-03-10": {"commits": []},
        f"{base}/v1/time-aware/commits/c%2F1?transaction_as_of=2026-03-10": {"commit": {}},
        f"{base}/v1/time-aware/commits/c%2F1/ancestry?max_depth=3&max_nodes=50&valid_at=2026-03-03&transaction_as_of=2026-03-10": {"ancestors": []},
        f"{base}/v1/time-aware/commits/c%2F0/descendants?max_depth=3&max_nodes=50&valid_at=2026-03-03&transaction_as_of=2026-03-10": {"descendants": []},
        f"{base}/v1/time-aware/commits/c%2F1/merge-base?other_commit_id=c%2F0&max_depth=3&max_nodes=50&valid_at=2026-03-03&transaction_as_of=2026-03-10": {"merge_bases": []},
        f"{base}/v1/time-aware/commits/c%2F1/range?base_commit_id=c%2F0&max_depth=3&max_nodes=50&valid_at=2026-03-03&transaction_as_of=2026-03-10": {"commits": []},
        f"{base}/v1/time-aware/timeline?pointer_kind=ref&pointer_name=main&author=alice&since=2026-03-01&until=2026-03-10&limit=10&offset=2&valid_at=2026-03-03&transaction_as_of=2026-03-10": {"entries": [], "total": 0, "limit": 10, "offset": 2, "has_more": False},
        f"{base}/v1/time-aware/refs?commit_urn=urn%3Asg%3Acommit%3Ac1": {"refs": []},
        f"{base}/v1/time-aware/refs/main?valid_at=2026-03-03": {"ref": {}},
        f"{base}/v1/time-aware/refs/refs%2Fmain/history?transaction_as_of=2026-03-10": {
            "ref": {},
            "pointer_version": 2,
            "history": [],
        },
        f"{base}/v1/time-aware/tags?valid_at=2026-03-03": {"tags": []},
        f"{base}/v1/time-aware/tags/release-1?transaction_as_of=2026-03-10": {"tag": {}},
        f"{base}/v1/time-aware/workspaces?base_commit_urn=urn%3Asg%3Acommit%3Ac1": {"workspaces": []},
        f"{base}/v1/time-aware/workspaces/team-alpha?valid_at=2026-03-03": {"workspace": {}},
        f"{base}/v1/time-aware/workspaces/team-alpha/history?transaction_as_of=2026-03-10": {
            "workspace": {},
            "pointer_version": 2,
            "history": [],
        },
        f"{base}/v1/time-aware/manifests": {"manifests": []},
        f"{base}/v1/time-aware/manifests/manifest-1": {"manifest": {}},
        f"{base}/v1/time-aware/retention-roots": {"retention_roots": []},
        f"{base}/v1/time-aware/retention-roots/root-1/analysis?valid_at=2026-03-03": {"retention_root": {}},
        f"{base}/v1/time-aware/retention-roots/root-1/gc-plan?transaction_as_of=2026-03-10": {"retention_root": {}},
        f"{base}/v1/time-aware/gc-jobs": {"gc_jobs": []},
        f"{base}/v1/time-aware/gc-jobs/job-1": {"gc_job": {}},
        f"{base}/v1/time-aware/gc-jobs/job-1/executions": {
            "gc_job": {},
            "execution_version": 1,
            "executions": [],
        },
        f"{base}/v1/time-aware/gc-jobs/job-1/reclamation-preview": {
            "gc_job": {},
            "execution_version": 1,
            "reclamation_version": 0,
            "reclaimable": False,
        },
        f"{base}/v1/time-aware/gc-jobs/job-1/reclamations": {
            "gc_job": {},
            "reclamation_version": 0,
            "reclamations": [],
        },
        f"{base}/v1/time-aware/gc-jobs/job-1/reclamation-approvals": {
            "gc_job": {},
            "approval_version": 0,
            "approvals": [],
        },
        f"{base}/v1/attention?category=recertification&severity=warning&expiring_within_days=7": {"items": []},
        f"{base}/v1/usage-feedback?publication_urn=urn%3Asg%3Askill-version%3Askill%3Afoo%40v1&window_days=90": {"report_count": 1},
        f"{base}/v1/usage-signals?publication_urn=urn%3Asg%3Askill-version%3Askill%3Afoo%40v1": {"usage": None},
        f"{base}/v1/ontology-current": {"ontology_current": []},
        f"{base}/v1/ontology-drift/skill-area%2Fv1?target_ontology_version=skill-area%2Fv2": {"advisory": True},
        f"{base}/v1/recertification/ontology-impact?ontology_kind=registry_shape&lifecycle=deprecated&entity_type=agent&base_ontology_version=skill-area%2Fv1&limit=25&offset=50": {"advisory": True},
        f"{base}/v1/recertification/published-ontology-impact?ontology_kind=skill_area&publication_urn=urn%3Asg%3Askill-version%3Askill%3Afoo%40v1&validation_report_artifact_urn=urn%3Asg%3Aartifact%3Asha256%3A{'a' * 64}&target_ontology_version=skill-area%2Fv2": {"advisory": True},
        f"{base}/v1/recertification/published-ontology-impact/latest": {"advisory": True},
        f"{base}/v1/recertification/published-ontology-impact/latest?ontology_kind=registry_shape&target_ontology_version=shape%2Fv2&entity_type=agent&limit=25&offset=10": {"advisory": True},
    }
    opener = RecordingOpener(routes)
    client = RegistryClient(
        base,
        api_token="agk_test",
        headers={"CF-Access-Client-Id": "cf-id"},
        opener=opener,
    )
    calls = [
        ("list_skills", (), {"limit": 1, "offset": 2}),
        ("get_skill", ("skill:foo",), {}),
        ("list_skill_versions", ("skill:foo",), {}),
        ("get_skill_version", ("skill:foo", 1), {}),
        ("get_active_skill_version", ("skill:foo",), {}),
        ("get_skill_publication_envelope", ("skill:foo", 1), {}),
        ("get_skill_verification", ("skill:foo", 1), {}),
        ("get_skill_gate_hints", ("skill:foo", 1), {}),
        ("get_skill_provenance", ("skill:foo", 1), {}),
        ("search", ("PII handling",), {"entity_type": "skill", "mode": "semantic", "connector": "kafka:orders-*", "limit": 2}),
        ("list_tasks", (), {"limit": 1, "offset": 2, "operation": "publish", "skill_key": "skill:foo", "agent_key": "agent:bar"}),
        ("get_task", ("urn:sg:task:abc",), {}),
        ("list_agents", (), {"harness_name": "cursor", "limit": 1, "offset": 2}),
        ("get_agent", ("agent:foo",), {}),
        ("list_agent_versions", ("agent:foo",), {}),
        ("get_active_agent_version", ("agent:foo",), {}),
        ("get_agent_publication_envelope", ("agent:foo", 2), {}),
        ("get_agent_verification", ("agent:foo", 2), {}),
        ("get_agent_gate_hints", ("agent:foo", 2), {}),
        ("get_agent_provenance", ("agent:foo", 2), {}),
        ("list_public_keys", (), {}),
        ("list_public_keys", (), {"limit": 10, "offset": 2}),
        ("get_public_key", ("kms://keys/test",), {}),
        ("get_trust_root_posture", (), {"expiring_within_days": 30}),
        ("list_transparency_logs", (), {}),
        ("get_transparency_log", ("log-1",), {}),
        ("get_transparency_log_verification", ("log-1",), {}),
        ("get_transparency_log_timeline", ("log-1",), {}),
        ("list_advisories", (), {}),
        ("list_advisories", (), {"limit": 10, "offset": 2}),
        ("get_advisory", ("GHSA-test-0001",), {}),
        ("list_events", (), {}),
        ("list_events", (), {
            "event_type": "publish",
            "publication_urn": "urn:test",
            "logical_key": "skill:foo",
            "since": "2026-01-01",
            "until": "2026-12-31",
            "after_position": 0,
            "limit": 10,
        }),
        ("list_policy_packages", (), {}),
        ("get_policy_package", ("policy/v1",), {}),
        ("list_ontology_packages", (), {}),
        ("get_ontology_package", ("skill-area/v1",), {}),
        ("list_pending_reviews", (), {}),
        ("get_governance_log", (), {}),
        ("get_governance_log_proof", (2,), {}),
        ("replay_governance_log", (), {}),
        ("get_governance_transparency_comparison", (), {}),
        ("get_graph_subgraph", ("urn:sg:skill:foo",), {"depth": 2}),
        ("list_commits", (), {}),
        ("list_commits", (), {"valid_at": "2026-03-03", "transaction_as_of": "2026-03-10"}),
        ("get_commit", ("c/1",), {"transaction_as_of": "2026-03-10"}),
        (
            "get_commit_ancestry",
            ("c/1",),
            {
                "max_depth": 3,
                "max_nodes": 50,
                "valid_at": "2026-03-03",
                "transaction_as_of": "2026-03-10",
            },
        ),
        (
            "get_commit_descendants",
            ("c/0",),
            {
                "max_depth": 3,
                "max_nodes": 50,
                "valid_at": "2026-03-03",
                "transaction_as_of": "2026-03-10",
            },
        ),
        (
            "get_commit_merge_base",
            ("c/1", "c/0"),
            {
                "max_depth": 3,
                "max_nodes": 50,
                "valid_at": "2026-03-03",
                "transaction_as_of": "2026-03-10",
            },
        ),
        (
            "get_commit_range",
            ("c/1", "c/0"),
            {
                "max_depth": 3,
                "max_nodes": 50,
                "valid_at": "2026-03-03",
                "transaction_as_of": "2026-03-10",
            },
        ),
        (
            "get_pointer_timeline",
            (),
            {
                "pointer_kind": "ref",
                "pointer_name": "main",
                "author": "alice",
                "since": "2026-03-01",
                "until": "2026-03-10",
                "limit": 10,
                "offset": 2,
                "valid_at": "2026-03-03",
                "transaction_as_of": "2026-03-10",
            },
        ),
        ("list_refs", (), {"commit_urn": "urn:sg:commit:c1"}),
        ("get_ref", ("main",), {"valid_at": "2026-03-03"}),
        ("get_ref_history", ("refs/main",), {"transaction_as_of": "2026-03-10"}),
        ("list_tags", (), {"valid_at": "2026-03-03"}),
        ("get_tag", ("release-1",), {"transaction_as_of": "2026-03-10"}),
        ("list_workspaces", (), {"base_commit_urn": "urn:sg:commit:c1"}),
        ("get_workspace", ("team-alpha",), {"valid_at": "2026-03-03"}),
        (
            "get_workspace_history",
            ("team-alpha",),
            {"transaction_as_of": "2026-03-10"},
        ),
        ("list_artifact_manifests", (), {}),
        ("get_artifact_manifest", ("manifest-1",), {}),
        ("list_retention_roots", (), {}),
        ("analyze_retention_root", ("root-1",), {"valid_at": "2026-03-03"}),
        ("preview_gc_plan", ("root-1",), {"transaction_as_of": "2026-03-10"}),
        ("list_gc_jobs", (), {}),
        ("get_gc_job", ("job-1",), {}),
        ("list_gc_job_executions", ("job-1",), {}),
        ("get_gc_job_reclamation_preview", ("job-1",), {}),
        ("list_gc_job_reclamations", ("job-1",), {}),
        ("list_gc_job_reclamation_approvals", ("job-1",), {}),
        ("get_attention", (), {"category": "recertification", "severity": "warning", "expiring_within_days": 7}),
        ("get_usage_feedback", ("urn:sg:skill-version:skill:foo@v1",), {"window_days": 90}),
        ("get_usage_signal", (), {"publication_urn": "urn:sg:skill-version:skill:foo@v1"}),
        ("get_ontology_current", (), {}),
        ("get_ontology_drift", ("skill-area/v1",), {"target_ontology_version": "skill-area/v2"}),
        ("get_ontology_impact", (), {
            "ontology_kind": "registry_shape",
            "lifecycle": "deprecated",
            "entity_type": "agent",
            "base_ontology_version": "skill-area/v1",
            "limit": 25,
            "offset": 50,
        }),
        ("get_published_ontology_impact", (
            "urn:sg:skill-version:skill:foo@v1",
            f"urn:sg:artifact:sha256:{'a' * 64}",
        ), {"target_ontology_version": "skill-area/v2"}),
        ("get_latest_published_ontology_impact", (), {
            "ontology_kind": "registry_shape",
            "target_ontology_version": "shape/v2",
            "entity_type": "agent",
            "limit": 25,
            "offset": 10,
        }),
        ("get_recertification_queue", (), {}),
        ("get_recertification_queue", (), {
            "state": "due",
            "entity_type": "agent",
            "limit": 10,
            "offset": 5,
        }),
        ("list_revalidation_jobs", (), {}),
        ("get_revalidation_job", ("job-1",), {}),
    ]
    for name, args, kwargs in calls:
        result = getattr(client, name)(*args, **kwargs)
        expected = routes[opener.requests[-1].full_url]
        assert result == (expected.get("usage") if name == "get_usage_signal" else expected), name
    assert len(opener.requests) == len(calls)
    for request in opener.requests:
        assert request.get_header("Authorization") == "Bearer agk_test"
        assert request.get_header("Accept") == "application/json"
        assert request.get_header("Cf-access-client-id") == "cf-id"


def test_time_aware_diff_and_opt_in_write_commands():
    base = "https://registry.test"
    routes = {
        f"{base}/v1/time-aware/commits/c%2F1/diff?base_commit_id=c0": {"commit": {}},
        f"{base}/v1/time-aware/manifests/m%2F2/diff?base_manifest_id=m%2F1": {"manifest": {}},
        f"{base}/v1/time-aware/manifests": {"manifest": {}},
        f"{base}/v1/time-aware/commits": {"commit": {}},
        f"{base}/v1/time-aware/retention-roots": {"retention_root": {}},
        f"{base}/v1/time-aware/refs": {"ref": {}},
        f"{base}/v1/time-aware/refs/refs%2Fmain/move": {"moved": True},
        f"{base}/v1/time-aware/tags": {"tag": {}},
        f"{base}/v1/time-aware/workspaces": {"workspace": {}},
        f"{base}/v1/time-aware/refs/main/workspaces/ws%2F2/draft": {"workspace": {}},
        f"{base}/v1/time-aware/workspaces/ws%2F2/transition": {"workspace": {}},
        f"{base}/v1/time-aware/workspaces/expire-due": {"expired": []},
        f"{base}/v1/time-aware/gc-jobs": {"gc_job": {}},
        f"{base}/v1/time-aware/gc-jobs/job%2F1/execute": {"gc_job": {}},
        f"{base}/v1/time-aware/gc-jobs/job%2F1/replan": {"gc_job": {}},
        f"{base}/v1/time-aware/gc-jobs/job%2F1/reclamation-approvals": {"gc_job": {}},
        f"{base}/v1/time-aware/gc-jobs/job%2F1/reclaim": {"gc_job": {}},
    }
    opener = RecordingOpener(routes)
    client = RegistryClient(base, api_token="agk_write", opener=opener)

    assert client.get_commit_diff("c/1", base_commit_id="c0") == {"commit": {}}
    assert client.get_artifact_manifest_diff("m/2", base_manifest_id="m/1") == {"manifest": {}}
    assert client.create_artifact_manifest(
        "m-1", "alice", [{"content": "hello", "encoding": "utf8"}]
    ) == {"manifest": {}}
    assert client.create_commit(
        "c1", "alice", "seed", manifest_urns=["urn:sg:artifact-manifest:m-1"]
    ) == {"commit": {}}
    assert client.create_retention_root("root-1", "release") == {"retention_root": {}}
    assert client.create_ref("main", "urn:sg:commit:c1", "alice") == {"ref": {}}
    assert client.move_ref(
        "refs/main", "urn:sg:commit:c2", "bob", 1
    ) == {"moved": True}
    assert client.create_tag("v1", "urn:sg:commit:c1", "alice") == {"tag": {}}
    assert client.create_workspace(
        "ws-1", "urn:sg:commit:c1", "alice"
    ) == {"workspace": {}}
    assert client.create_draft_workspace_from_ref("main", "ws/2", "alice") == {"workspace": {}}
    assert client.transition_workspace("ws/2", "promoted", "bob", 1) == {"workspace": {}}
    assert client.expire_due_workspaces("sweeper", limit=10) == {"expired": []}
    assert client.create_gc_job("job-1", "ops", ["root-1"]) == {"gc_job": {}}
    assert client.execute_gc_job("job/1", "ops") == {"gc_job": {}}
    assert client.replan_gc_job("job/1", "ops", 0) == {"gc_job": {}}
    approval = {
        "author": "approver",
        "decision": "approved",
        "expected_execution_version": 1,
        "expected_plan_digest": "a" * 64,
    }
    assert client.submit_gc_job_reclamation_approval(
        "job/1",
        "approver",
        "approved",
        1,
        "a" * 64,
        note="ticket-1",
        signature={
            "keyless_bundle": {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            }
        },
    ) == {"gc_job": {}}
    assert client.reclaim_gc_job("job/1", "reclaimer", 1, "a" * 64, "job/1") == {"gc_job": {}}

    assert [request.full_url for request in opener.requests] == [
        f"{base}/v1/time-aware/commits/c%2F1/diff?base_commit_id=c0",
        f"{base}/v1/time-aware/manifests/m%2F2/diff?base_manifest_id=m%2F1",
        f"{base}/v1/time-aware/manifests",
        f"{base}/v1/time-aware/commits",
        f"{base}/v1/time-aware/retention-roots",
        f"{base}/v1/time-aware/refs",
        f"{base}/v1/time-aware/refs/refs%2Fmain/move",
        f"{base}/v1/time-aware/tags",
        f"{base}/v1/time-aware/workspaces",
        f"{base}/v1/time-aware/refs/main/workspaces/ws%2F2/draft",
        f"{base}/v1/time-aware/workspaces/ws%2F2/transition",
        f"{base}/v1/time-aware/workspaces/expire-due",
        f"{base}/v1/time-aware/gc-jobs",
        f"{base}/v1/time-aware/gc-jobs/job%2F1/execute",
        f"{base}/v1/time-aware/gc-jobs/job%2F1/replan",
        f"{base}/v1/time-aware/gc-jobs/job%2F1/reclamation-approvals",
        f"{base}/v1/time-aware/gc-jobs/job%2F1/reclaim",
    ]
    assert [request.get_method() for request in opener.requests] == [
        "GET",
        "GET",
        *(["POST"] * 15),
    ]
    for request in opener.requests:
        assert request.get_header("Authorization") == "Bearer agk_write"
    post_bodies = [
        json.loads(request.data.decode("utf-8"))
        for request in opener.requests[2:]
    ]
    assert post_bodies[0] == {
        "manifest_id": "m-1",
        "author": "alice",
        "artifact_blobs": [{"content": "hello", "encoding": "utf8"}],
    }
    assert post_bodies[1] == {
        "commit_id": "c1",
        "author": "alice",
        "message": "seed",
        "manifest_urns": ["urn:sg:artifact-manifest:m-1"],
    }
    assert post_bodies[2] == {"root_id": "root-1", "root_kind": "release"}
    assert post_bodies[9] == {"author": "sweeper", "limit": 10}
    assert post_bodies[13] == {
        "author": "approver",
        "decision": "approved",
        "expected_execution_version": 1,
        "expected_plan_digest": "a" * 64,
        "note": "ticket-1",
        "signature": {
            "keyless_bundle": {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            }
        },
    }
    assert approval["decision"] == "approved"


def test_ontology_governance_optional_defaults():
    base = "https://registry.test"
    report_urn = f"urn:sg:artifact:sha256:{'b' * 64}"
    routes = {
        f"{base}/v1/ontology-drift/skill-area%2Fv1": {"advisory": True},
        f"{base}/v1/recertification/ontology-impact?ontology_kind=skill_area": {"advisory": True},
        f"{base}/v1/recertification/ontology-impact?ontology_kind=registry_shape": {"advisory": True},
        (
            f"{base}/v1/recertification/published-ontology-impact?ontology_kind=skill_area"
            "&publication_urn=urn%3Asg%3Askill-version%3Askill%3Afoo%40v1"
            f"&validation_report_artifact_urn=urn%3Asg%3Aartifact%3Asha256%3A{'b' * 64}"
        ): {"advisory": True},
        (
            f"{base}/v1/recertification/published-ontology-impact?ontology_kind=registry_shape"
            "&publication_urn=urn%3Asg%3Askill-version%3Askill%3Afoo%40v1"
            f"&validation_report_artifact_urn=urn%3Asg%3Aartifact%3Asha256%3A{'b' * 64}"
        ): {"advisory": True},
    }
    opener = RecordingOpener(routes)
    client = RegistryClient(base, headers={"CF-Access-Client-Id": "cf-id"}, opener=opener)
    assert client.get_ontology_drift("skill-area/v1") == {"advisory": True}
    assert client.get_ontology_impact() == {"advisory": True}
    assert client.get_ontology_impact(ontology_kind="registry_shape") == {"advisory": True}
    assert client.get_published_ontology_impact("urn:sg:skill-version:skill:foo@v1", report_urn) == {"advisory": True}
    assert client.get_published_ontology_impact(
        "urn:sg:skill-version:skill:foo@v1", report_urn, ontology_kind="registry_shape"
    ) == {"advisory": True}
    assert [request.full_url for request in opener.requests] == [
        f"{base}/v1/ontology-drift/skill-area%2Fv1",
        f"{base}/v1/recertification/ontology-impact?ontology_kind=skill_area",
        f"{base}/v1/recertification/ontology-impact?ontology_kind=registry_shape",
        (
            f"{base}/v1/recertification/published-ontology-impact?ontology_kind=skill_area"
            "&publication_urn=urn%3Asg%3Askill-version%3Askill%3Afoo%40v1"
            f"&validation_report_artifact_urn=urn%3Asg%3Aartifact%3Asha256%3A{'b' * 64}"
        ),
        (
            f"{base}/v1/recertification/published-ontology-impact?ontology_kind=registry_shape"
            "&publication_urn=urn%3Asg%3Askill-version%3Askill%3Afoo%40v1"
            f"&validation_report_artifact_urn=urn%3Asg%3Aartifact%3Asha256%3A{'b' * 64}"
        ),
    ]
    for request in opener.requests:
        assert request.get_header("Authorization") is None
        assert request.get_header("Cf-access-client-id") == "cf-id"


def test_latest_published_ontology_impact_validation_and_query():
    base = "https://registry.test"
    routes = {
        f"{base}/v1/recertification/published-ontology-impact/latest": {"advisory": True},
        f"{base}/v1/recertification/published-ontology-impact/latest?ontology_kind=skill_area": {"advisory": True},
        f"{base}/v1/recertification/published-ontology-impact/latest?ontology_kind=registry_shape&target_ontology_version=shape%2Fv2&entity_type=agent&limit=25&offset=10": {"advisory": True},
    }
    opener = RecordingOpener(routes)
    client = RegistryClient(base, opener=opener)
    assert client.get_latest_published_ontology_impact() == {"advisory": True}
    assert client.get_latest_published_ontology_impact(ontology_kind="skill_area") == {"advisory": True}
    assert client.get_latest_published_ontology_impact(
        ontology_kind="registry_shape",
        target_ontology_version="shape/v2",
        entity_type="agent",
        limit=25,
        offset=10,
    ) == {"advisory": True}
    assert [request.full_url for request in opener.requests] == list(routes.keys())
    for invalid_kwargs in [
        {"ontology_kind": "domain"},
        {"target_ontology_version": ""},
        {"target_ontology_version": "x" * 201},
        {"entity_type": "workspace"},
        {"limit": 0},
        {"limit": 201},
        {"limit": True},
        {"offset": -1},
        {"offset": 100_001},
    ]:
        try:
            client.get_latest_published_ontology_impact(**invalid_kwargs)
        except RegistryClientError as exc:
            assert exc.status == 400
        else:
            raise AssertionError(f"expected RegistryClientError for {invalid_kwargs}")


def test_trust_root_posture_optional_defaults():
    base = "https://registry.test"
    routes = {
        f"{base}/v1/public-keys/trust-root-posture": {
            "evaluated_at": "2026-12-20T00:00:00.000Z",
            "expiring_within_days": 30,
            "keys": [],
            "attention": [],
        },
        f"{base}/v1/public-keys/trust-root-posture?expiring_within_days=14": {
            "expiring_within_days": 14,
        },
    }
    opener = RecordingOpener(routes)
    client = RegistryClient(base, headers={"CF-Access-Client-Id": "cf-id"}, opener=opener)
    assert client.get_trust_root_posture()["expiring_within_days"] == 30
    assert client.get_trust_root_posture(expiring_within_days=14) == {
        "expiring_within_days": 14
    }
    assert [request.full_url for request in opener.requests] == [
        f"{base}/v1/public-keys/trust-root-posture",
        f"{base}/v1/public-keys/trust-root-posture?expiring_within_days=14",
    ]
    for request in opener.requests:
        assert request.get_method() == "GET"
        assert request.get_header("Authorization") is None
        assert request.get_header("Accept") == "application/json"
        assert request.get_header("Cf-access-client-id") == "cf-id"


def test_public_key_validation_and_404():
    base = "https://registry.test"

    def opener(request):
        raise urllib.error.HTTPError(
            request.full_url,
            404,
            "Not Found",
            {},
            io.BytesIO(
                json.dumps(
                    {
                        "error": {
                            "code": "PUBLIC_KEY_NOT_FOUND",
                            "message": "Trusted public key not found.",
                        }
                    }
                ).encode()
            ),
        )

    client = RegistryClient(base, opener=opener)
    for kwargs in (
        {"limit": 0},
        {"limit": 501},
        {"limit": True},
        {"limit": 1.5},
        {"limit": "10"},
        {"offset": -1},
        {"offset": True},
        {"offset": 1.5},
        {"offset": "0"},
    ):
        with pytest.raises(RegistryClientError) as invalid_exc:
            client.list_public_keys(**kwargs)  # type: ignore[arg-type]
        assert invalid_exc.value.status == 400
    with pytest.raises(RegistryClientError) as exc_info:
        client.get_public_key("kms://keys/missing")
    assert exc_info.value.status == 404
    assert exc_info.value.code == "PUBLIC_KEY_NOT_FOUND"


def test_witness_coverage_reads_and_scoring_flag():
    base = "https://registry.test"
    coverage = {"totals": {"logs": 0, "witnesses": 0, "cross_log_witnesses": 0}, "witnesses": []}
    routes = {
        f"{base}/v1/transparency-logs/witness/coverage": coverage,
        f"{base}/v1/transparency-logs/witness/coverage?include_scoring=true": {
            **coverage,
            "scored": True,
        },
        f"{base}/v1/transparency-logs/witness/coverage?include_scoring=false": {
            **coverage,
            "scored": False,
        },
    }
    opener = RecordingOpener(routes)
    client = RegistryClient(
        base, headers={"CF-Access-Client-Id": "cf-id"}, opener=opener
    )
    assert client.get_witness_coverage() == coverage
    assert client.get_witness_coverage(include_scoring=True)["scored"] is True
    assert client.get_witness_coverage(include_scoring=False)["scored"] is False
    assert [request.full_url for request in opener.requests] == [
        f"{base}/v1/transparency-logs/witness/coverage",
        f"{base}/v1/transparency-logs/witness/coverage?include_scoring=true",
        f"{base}/v1/transparency-logs/witness/coverage?include_scoring=false",
    ]
    for request in opener.requests:
        assert request.get_method() == "GET"
        assert request.get_header("Authorization") is None
        assert request.get_header("Accept") == "application/json"
        assert request.get_header("Cf-access-client-id") == "cf-id"


def test_advisory_validation_and_404():
    base = "https://registry.test"

    def opener(request):
        raise urllib.error.HTTPError(
            request.full_url,
            404,
            "Not Found",
            {},
            io.BytesIO(
                json.dumps(
                    {"error": {"code": "ADVISORY_NOT_FOUND", "message": "Advisory not found."}}
                ).encode()
            ),
        )

    client = RegistryClient(base, opener=opener)
    for kwargs in (
        {"limit": 0},
        {"limit": -1},
        {"limit": True},
        {"limit": 1.5},
        {"limit": "10"},
        {"offset": -1},
        {"offset": True},
        {"offset": 1.5},
        {"offset": "0"},
    ):
        with pytest.raises(RegistryClientError) as invalid_exc:
            client.list_advisories(**kwargs)  # type: ignore[arg-type]
        assert invalid_exc.value.status == 400
    with pytest.raises(RegistryClientError) as exc_info:
        client.get_advisory("GHSA-missing")
    assert exc_info.value.status == 404
    assert exc_info.value.code == "ADVISORY_NOT_FOUND"


def test_events_reads_and_validation():
    base = "https://registry.test"
    page = {"events": [], "latest_position": None}
    routes = {
        f"{base}/v1/events": page,
        f"{base}/v1/events?event_type=revoke&limit=200": page,
    }
    opener = RecordingOpener(routes)
    client = RegistryClient(base, headers={"CF-Access-Client-Id": "cf-id"}, opener=opener)
    assert client.list_events() == page
    assert client.list_events(event_type="revoke", limit=200) == page
    assert [request.full_url for request in opener.requests] == [
        f"{base}/v1/events",
        f"{base}/v1/events?event_type=revoke&limit=200",
    ]
    for request in opener.requests:
        assert request.get_method() == "GET"
        assert request.get_header("Authorization") is None
        assert request.get_header("Accept") == "application/json"
        assert request.get_header("Cf-access-client-id") == "cf-id"

    for kwargs in (
        {"after_position": -1},
        {"after_position": True},
        {"after_position": 1.5},
        {"after_position": "0"},
        {"limit": 0},
        {"limit": 201},
        {"limit": True},
        {"limit": 1.5},
        {"limit": "10"},
    ):
        with pytest.raises(RegistryClientError) as invalid_exc:
            client.list_events(**kwargs)  # type: ignore[arg-type]
        assert invalid_exc.value.status == 400


def test_webhook_reads_auth_and_validation():
    base = "https://registry.test"
    routes = {
        f"{base}/v1/webhook-subscriptions": {"subscriptions": []},
        f"{base}/v1/webhook-subscriptions?limit=10&offset=2": {"subscriptions": []},
        f"{base}/v1/webhook-subscriptions/team%2Frevocations": {
            "subscription_id": "team/revocations"
        },
        f"{base}/v1/webhook-subscriptions/team%2Frevocations/deliveries": {
            "deliveries": []
        },
        f"{base}/v1/webhook-subscriptions/team%2Frevocations/deliveries?limit=5&offset=0": {
            "deliveries": []
        },
    }
    opener = RecordingOpener(routes)
    client = RegistryClient(
        base,
        api_token="agk_test",
        headers={"CF-Access-Client-Id": "cf-id"},
        opener=opener,
    )
    assert client.list_webhook_subscriptions() == {"subscriptions": []}
    assert client.list_webhook_subscriptions(limit=10, offset=2) == {"subscriptions": []}
    assert client.get_webhook_subscription("team/revocations") == {
        "subscription_id": "team/revocations"
    }
    assert client.list_webhook_deliveries("team/revocations") == {"deliveries": []}
    assert client.list_webhook_deliveries(
        "team/revocations", limit=5, offset=0
    ) == {"deliveries": []}
    assert [request.full_url for request in opener.requests] == [
        f"{base}/v1/webhook-subscriptions",
        f"{base}/v1/webhook-subscriptions?limit=10&offset=2",
        f"{base}/v1/webhook-subscriptions/team%2Frevocations",
        f"{base}/v1/webhook-subscriptions/team%2Frevocations/deliveries",
        f"{base}/v1/webhook-subscriptions/team%2Frevocations/deliveries?limit=5&offset=0",
    ]
    for request in opener.requests:
        assert request.get_method() == "GET"
        assert request.get_header("Authorization") == "Bearer agk_test"
        assert request.get_header("Accept") == "application/json"
        assert request.get_header("Cf-access-client-id") == "cf-id"

    requests_before_invalid = len(opener.requests)
    for call in (
        lambda: client.list_webhook_subscriptions(limit=0),
        lambda: client.list_webhook_subscriptions(limit=201),
        lambda: client.list_webhook_subscriptions(limit=True),
        lambda: client.list_webhook_subscriptions(offset=-1),
        lambda: client.list_webhook_subscriptions(offset=True),
        lambda: client.list_webhook_subscriptions(offset=1.5),
        lambda: client.get_webhook_subscription(""),
        lambda: client.get_webhook_subscription("x" * 65),
        lambda: client.get_webhook_subscription(123),  # type: ignore[arg-type]
        lambda: client.list_webhook_deliveries(""),
        lambda: client.list_webhook_deliveries(123),  # type: ignore[arg-type]
        lambda: client.list_webhook_deliveries("team/revocations", limit=0),
        lambda: client.list_webhook_deliveries("team/revocations", limit=201),
        lambda: client.list_webhook_deliveries("team/revocations", offset=-1),
        lambda: client.list_webhook_deliveries("team/revocations", offset=True),
        lambda: client.list_webhook_deliveries("team/revocations", offset=1.5),
    ):
        with pytest.raises(RegistryClientError) as invalid_exc:
            call()
        assert invalid_exc.value.status == 400
    assert len(opener.requests) == requests_before_invalid

    def missing_opener(request):
        raise urllib.error.HTTPError(
            request.full_url,
            404,
            "Not Found",
            {},
            io.BytesIO(
                json.dumps(
                    {
                        "error": {
                            "code": "WEBHOOK_SUBSCRIPTION_NOT_FOUND",
                            "message": "Webhook subscription not found.",
                        }
                    }
                ).encode()
            ),
        )

    missing = RegistryClient(base, api_token="agk_test", opener=missing_opener)
    for call in (
        lambda: missing.get_webhook_subscription("missing"),
        lambda: missing.list_webhook_deliveries("missing"),
    ):
        with pytest.raises(RegistryClientError) as missing_exc:
            call()
        assert missing_exc.value.status == 404
        assert missing_exc.value.code == "WEBHOOK_SUBSCRIPTION_NOT_FOUND"


def test_package_reads_and_missing_404s():
    base = "https://registry.test"
    routes = {
        f"{base}/v1/policy-packages": {"policy_packages": []},
        f"{base}/v1/policy-packages/policy%2Fv1": {"policy_version": "policy/v1"},
        f"{base}/v1/policy-packages/policy%2Fv1/simulate": {
            "policy_version": "policy/v1",
            "policy_package_sha256": "a" * 64,
            "conforms": True,
            "targets": [],
        },
        f"{base}/v1/ontology-packages": {"ontology_packages": []},
        f"{base}/v1/ontology-packages/skill-area%2Fv1": {
            "ontology_version": "skill-area/v1"
        },
    }
    opener = RecordingOpener(routes)
    client = RegistryClient(base, headers={"CF-Access-Client-Id": "cf-id"}, opener=opener)
    assert client.list_policy_packages() == {"policy_packages": []}
    assert client.get_policy_package("policy/v1") == {"policy_version": "policy/v1"}
    assert client.list_ontology_packages() == {"ontology_packages": []}
    assert client.get_ontology_package("skill-area/v1") == {
        "ontology_version": "skill-area/v1"
    }
    simulation_client = RegistryClient(
        base,
        api_token="tok-1",
        headers={"CF-Access-Client-Id": "cf-id"},
        opener=opener,
    )
    assert simulation_client.simulate_policy_package("policy/v1", ["urn:one", "urn:two"]) == {
        "policy_version": "policy/v1",
        "policy_package_sha256": "a" * 64,
        "conforms": True,
        "targets": [],
    }
    assert [request.full_url for request in opener.requests] == [
        f"{base}/v1/policy-packages",
        f"{base}/v1/policy-packages/policy%2Fv1",
        f"{base}/v1/ontology-packages",
        f"{base}/v1/ontology-packages/skill-area%2Fv1",
        f"{base}/v1/policy-packages/policy%2Fv1/simulate",
    ]
    for request in opener.requests[:4]:
        assert request.get_method() == "GET"
        assert request.get_header("Authorization") is None
        assert request.get_header("Accept") == "application/json"
        assert request.get_header("Cf-access-client-id") == "cf-id"
    simulation_request = opener.requests[4]
    assert simulation_request.get_method() == "POST"
    assert simulation_request.get_header("Authorization") == "Bearer tok-1"
    assert simulation_request.get_header("Accept") == "application/json"
    assert simulation_request.get_header("Content-type") == "application/json"
    assert simulation_request.get_header("Cf-access-client-id") == "cf-id"
    assert json.loads(simulation_request.data.decode("utf-8")) == {
        "publication_urns": ["urn:one", "urn:two"]
    }
    for invalid_args in (
        ("", ["urn:one"]),
        ("x" * 201, ["urn:one"]),
        ("policy/v1", []),
        ("policy/v1", ["urn:one"] * 26),
        ("policy/v1", [""]),
        ("policy/v1", ["x" * 501]),
    ):
        with pytest.raises(RegistryClientError) as invalid_exc:
            simulation_client.simulate_policy_package(*invalid_args)  # type: ignore[arg-type]
        assert invalid_exc.value.status == 400

    def missing_opener(request):
        code = (
            "POLICY_PACKAGE_NOT_FOUND"
            if "/policy-packages/" in request.full_url
            else "ONTOLOGY_PACKAGE_NOT_FOUND"
        )
        raise urllib.error.HTTPError(
            request.full_url,
            404,
            "Not Found",
            {},
            io.BytesIO(
                json.dumps(
                    {"error": {"code": code, "message": f"{code}."}}
                ).encode()
            ),
        )

    missing_client = RegistryClient(base, opener=missing_opener)
    with pytest.raises(RegistryClientError) as policy_exc:
        missing_client.get_policy_package("missing")
    assert policy_exc.value.status == 404
    assert policy_exc.value.code == "POLICY_PACKAGE_NOT_FOUND"
    with pytest.raises(RegistryClientError) as ontology_exc:
        missing_client.get_ontology_package("missing")
    assert ontology_exc.value.status == 404
    assert ontology_exc.value.code == "ONTOLOGY_PACKAGE_NOT_FOUND"
    with pytest.raises(RegistryClientError) as simulation_exc:
        missing_client.simulate_policy_package("missing", ["urn:one"])
    assert simulation_exc.value.status == 404
    assert simulation_exc.value.code == "POLICY_PACKAGE_NOT_FOUND"

    non_object_client = RegistryClient(
        base,
        opener=RecordingOpener({f"{base}/v1/policy-packages/policy%2Fv1/simulate": [1, 2]}),
    )
    with pytest.raises(RegistryClientError) as non_object_exc:
        non_object_client.simulate_policy_package("policy/v1", ["urn:one"])
    assert non_object_exc.value.status == 502


def test_de_facto_terms_reads_and_validation():
    base = "https://registry.test"
    terms = {"terms": []}
    analysis = {
        "totals": {
            "versions_analyzed": 0,
            "versions_with_claims": 0,
            "versions_without_ontology": 0,
            "claims_total": 0,
            "distinct_claims": 0,
            "bound_claims": 0,
            "unbound_claims": 0,
        },
        "candidates": [],
        "ontology_versions": [],
    }
    routes = {
        f"{base}/v1/de-facto-terms": terms,
        f"{base}/v1/de-facto-terms?status=promoted": terms,
        f"{base}/v1/de-facto-terms/analysis": analysis,
        f"{base}/v1/de-facto-terms/analysis?ontology_version=skill-area%2Fv1": analysis,
        f"{base}/v1/de-facto-terms/analysis?origin=runtime_observation&since=2026-01-01T00%3A00%3A00Z&window_days=30": analysis,
    }
    opener = RecordingOpener(routes)
    client = RegistryClient(base, headers={"CF-Access-Client-Id": "cf-id"}, opener=opener)
    assert client.list_de_facto_terms() == terms
    assert client.list_de_facto_terms(status="promoted") == terms
    assert client.get_de_facto_terms_analysis() == analysis
    assert client.get_de_facto_terms_analysis(ontology_version="skill-area/v1") == analysis
    assert (
        client.get_de_facto_terms_analysis(
            origin="runtime_observation",
            since="2026-01-01T00:00:00Z",
            window_days=30,
        )
        == analysis
    )
    assert [request.full_url for request in opener.requests] == [
        f"{base}/v1/de-facto-terms",
        f"{base}/v1/de-facto-terms?status=promoted",
        f"{base}/v1/de-facto-terms/analysis",
        f"{base}/v1/de-facto-terms/analysis?ontology_version=skill-area%2Fv1",
        f"{base}/v1/de-facto-terms/analysis?origin=runtime_observation&since=2026-01-01T00%3A00%3A00Z&window_days=30",
    ]
    for request in opener.requests:
        assert request.get_method() == "GET"
        assert request.get_header("Authorization") is None
        assert request.get_header("Accept") == "application/json"
        assert request.get_header("Cf-access-client-id") == "cf-id"

    for status in ("bogus", "", 1, True):
        with pytest.raises(RegistryClientError) as status_exc:
            client.list_de_facto_terms(status=status)  # type: ignore[arg-type]
        assert status_exc.value.status == 400
    for ontology_version in ("", "x" * 201, 1, True):
        with pytest.raises(RegistryClientError) as version_exc:
            client.get_de_facto_terms_analysis(
                ontology_version=ontology_version  # type: ignore[arg-type]
            )
        assert version_exc.value.status == 400
    for origin in ("bogus", "", 1, True):
        with pytest.raises(RegistryClientError) as origin_exc:
            client.get_de_facto_terms_analysis(origin=origin)  # type: ignore[arg-type]
        assert origin_exc.value.status == 400
    for field_name in ("since", "until"):
        for value in ("", "x" * 101, 1, True):
            with pytest.raises(RegistryClientError) as time_exc:
                client.get_de_facto_terms_analysis(**{field_name: value})  # type: ignore[arg-type]
            assert time_exc.value.status == 400
    for window_days in (0, 366, 1.5, "30", True):
        with pytest.raises(RegistryClientError) as window_exc:
            client.get_de_facto_terms_analysis(
                window_days=window_days  # type: ignore[arg-type]
            )
        assert window_exc.value.status == 400


def test_governance_log_proof_validation_and_404():
    base = "https://registry.test"

    def opener(request):
        raise urllib.error.HTTPError(
            request.full_url,
            404,
            "Not Found",
            {},
            io.BytesIO(
                json.dumps(
                    {
                        "error": {
                            "code": "GOVERNANCE_LOG_LEAF_NOT_FOUND",
                            "message": "Governance log leaf not found.",
                        }
                    }
                ).encode()
            ),
        )

    client = RegistryClient(base, opener=opener)
    for invalid in (-1, 1.5, "0", True):
        with pytest.raises(RegistryClientError) as invalid_exc:
            client.get_governance_log_proof(invalid)  # type: ignore[arg-type]
        assert invalid_exc.value.status == 400
    with pytest.raises(RegistryClientError) as exc_info:
        client.get_governance_log_proof(99)
    assert exc_info.value.status == 404
    assert exc_info.value.code == "GOVERNANCE_LOG_LEAF_NOT_FOUND"


def test_governance_transparency_comparison_maps_409():
    base = "https://registry.test"

    def opener(request):
        raise urllib.error.HTTPError(
            request.full_url,
            409,
            "Conflict",
            {},
            io.BytesIO(
                json.dumps(
                    {
                        "error": {
                            "code": "TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED",
                            "message": "comparison requires a companion log",
                        }
                    }
                ).encode()
            ),
        )

    client = RegistryClient(base, opener=opener)
    with pytest.raises(RegistryClientError) as exc_info:
        client.get_governance_transparency_comparison()
    assert exc_info.value.status == 409
    assert exc_info.value.code == "TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED"
    assert "comparison requires a companion log" in str(exc_info.value)


def test_tuf_read_surface_and_local_digest_verification():
    base = "https://registry.test"
    root_text = '{\n  "signed": {"_type": "root", "version": 1},\n  "signatures": []\n}'
    targets_text = '{\n  "signed": {"_type": "targets", "version": 2},\n  "signatures": []\n}'
    delegated_text = '{\n  "signed": {"_type": "targets", "version": 3, "role_name": "skill-targets"},\n  "signatures": []\n}'
    snapshot_text = '{\n  "signed": {"_type": "snapshot", "version": 3},\n  "signatures": []\n}'
    timestamp_text = '{\n  "signed": {"_type": "timestamp", "version": 4},\n  "signatures": []\n}'
    mirrors_text = '{\n  "signed": {"_type": "mirrors", "version": 5, "mirrors": []},\n  "signatures": []\n}'
    target_text = '{"publication_urn": "urn:sg:skill-version:skill:demo@v1"}'

    def digest_header(text: str) -> str:
        digest = sha256_hex(text)
        return f"sha-256=:{base64.b64encode(bytes.fromhex(digest)).decode('ascii')}:"

    routes = {
        f"{base}/v1/tuf/repositories/signet/status": {
            "repository_id": "signet",
            "profile": "signet-root-targets-v1",
            "root_valid": True,
            "targets_valid": True,
            "snapshot_valid": True,
            "timestamp_valid": True,
            "mirrors_valid": True,
        },
        f"{base}/v1/tuf/repositories/signet/root": FakeResponse(
            root_text.encode("utf-8"),
            headers={"content-digest": digest_header(root_text)},
        ),
        f"{base}/v1/tuf/repositories/signet/targets/2": FakeResponse(
            targets_text.encode("utf-8"),
            headers={"content-digest": digest_header(targets_text)},
        ),
        f"{base}/v1/tuf/repositories/signet/delegated/skill-targets/3": FakeResponse(
            delegated_text.encode("utf-8"),
            headers={"content-digest": digest_header(delegated_text)},
        ),
        f"{base}/v1/tuf/repositories/signet/snapshot/3": FakeResponse(
            snapshot_text.encode("utf-8"),
            headers={"content-digest": digest_header(snapshot_text)},
        ),
        f"{base}/v1/tuf/repositories/signet/timestamp": FakeResponse(
            timestamp_text.encode("utf-8"),
            headers={"content-digest": digest_header(timestamp_text)},
        ),
        f"{base}/v1/tuf/repositories/signet/mirrors/5": FakeResponse(
            mirrors_text.encode("utf-8"),
            headers={"content-digest": digest_header(mirrors_text)},
        ),
        f"{base}/v1/tuf/repositories/signet/target-content/skill-demo-v1.json": FakeResponse(
            target_text.encode("utf-8"),
            headers={"content-digest": digest_header(target_text)},
        ),
        f"{base}/v1/tuf/repositories/signet/verify/skill-demo-v1.json": {
            "repository_id": "signet",
            "target_path": "skill-demo-v1.json",
            "valid": True,
            "reason": "verified",
        },
    }
    opener = RecordingOpener(routes)
    client = RegistryClient(
        base,
        api_token="agk_test",
        headers={"CF-Access-Client-Id": "cf-id"},
        opener=opener,
    )

    assert client.get_tuf_status("signet") == routes[f"{base}/v1/tuf/repositories/signet/status"]
    root = client.fetch_tuf_metadata("signet")
    assert root.repository_id == "signet"
    assert root.role == "root"
    assert root.content == root_text.encode("utf-8")
    assert root.document == json.loads(root_text)
    assert root.sha256 == sha256_hex(root_text)
    assert root.content_digest == digest_header(root_text)
    assert root.digest_verified
    assert client.get_tuf_metadata("signet", role="targets", version=2) == json.loads(
        targets_text
    )
    delegated = client.fetch_tuf_metadata(
        "signet", role="targets", role_name="skill-targets", version=3
    )
    assert delegated.role_name == "skill-targets"
    assert delegated.digest_verified
    assert delegated.document == json.loads(delegated_text)
    with pytest.raises(RegistryClientError) as role_error:
        client.get_tuf_metadata("signet", role="root", role_name="skill-targets")
    assert role_error.value.status == 400
    with pytest.raises(RegistryClientError) as bad_role_error:
        client.get_tuf_metadata("signet", role="targets", role_name="Bad")
    assert bad_role_error.value.status == 400
    with pytest.raises(RegistryClientError) as non_string_role_error:
        client.get_tuf_metadata("signet", role="targets", role_name=123)
    assert non_string_role_error.value.status == 400
    assert client.get_tuf_metadata("signet", role="snapshot", version=3) == json.loads(
        snapshot_text
    )
    assert client.get_tuf_metadata("signet", role="timestamp") == json.loads(
        timestamp_text
    )
    assert client.get_tuf_metadata("signet", role="mirrors", version=5) == json.loads(
        mirrors_text
    )
    content = client.fetch_tuf_target_content("signet", "skill-demo-v1.json")
    assert content.repository_id == "signet"
    assert content.target_path == "skill-demo-v1.json"
    assert content.content == target_text.encode("utf-8")
    assert content.sha256 == sha256_hex(target_text)
    assert content.content_digest == digest_header(target_text)
    assert content.digest_verified
    assert client.verify_tuf_target("signet", "skill-demo-v1.json") == routes[
        f"{base}/v1/tuf/repositories/signet/verify/skill-demo-v1.json"
    ]

    assert [request.full_url for request in opener.requests] == [
        f"{base}/v1/tuf/repositories/signet/status",
        f"{base}/v1/tuf/repositories/signet/root",
        f"{base}/v1/tuf/repositories/signet/targets/2",
        f"{base}/v1/tuf/repositories/signet/delegated/skill-targets/3",
        f"{base}/v1/tuf/repositories/signet/snapshot/3",
        f"{base}/v1/tuf/repositories/signet/timestamp",
        f"{base}/v1/tuf/repositories/signet/mirrors/5",
        f"{base}/v1/tuf/repositories/signet/target-content/skill-demo-v1.json",
        f"{base}/v1/tuf/repositories/signet/verify/skill-demo-v1.json",
    ]
    for request in opener.requests:
        assert request.get_method() == "GET"
        assert request.get_header("Authorization") == "Bearer agk_test"
        assert request.get_header("Accept") == "application/json"
        assert request.get_header("Cf-access-client-id") == "cf-id"


def test_tuf_client_state_custody_client_methods():
    base = "https://registry.test"
    state = {
        "state_version": 1,
        "repository_id": "signet",
        "root_sha256": "b" * 64,
        "root_version": 1,
        "consistent_snapshot": True,
        "targets": {},
    }
    record = {
        "repository_id": "signet",
        "revision": 2,
        "state_sha256": "c" * 64,
        "length": 123,
        "state": state,
        "created_at": "2026-01-01T00:00:00.000Z",
        "updated_at": "2026-01-01T00:01:00.000Z",
    }
    opened: list[tuple[str, str, dict[str, str], dict[str, Any] | None]] = []
    responses = [
        record,
        {**record, "created": True},
        {
            "repository_id": "signet",
            "cleared": True,
            "revision": 3,
            "cleared_at": "2026-01-01T00:02:00.000Z",
        },
    ]

    def opener(request):
        body = None if request.data is None else json.loads(request.data.decode("utf-8"))
        headers = {key.lower(): value for key, value in request.header_items()}
        opened.append((request.get_method(), request.full_url, headers, body))
        return FakeResponse(responses[len(opened) - 1])

    client = RegistryClient(
        base,
        api_token="agk_custody",
        headers={"CF-Access-Client-Id": "cf-id"},
        opener=opener,
    )
    assert client.get_tuf_client_state("signet") == record
    assert client.put_tuf_client_state("signet", state, expected_revision=2) == {
        **record,
        "created": True,
    }
    assert client.delete_tuf_client_state("signet", expected_revision=3) == {
        "repository_id": "signet",
        "cleared": True,
        "revision": 3,
        "cleared_at": "2026-01-01T00:02:00.000Z",
    }
    assert [(method, url, body) for method, url, _, body in opened] == [
        ("GET", f"{base}/v1/tuf-client-state/signet", None),
        ("PUT", f"{base}/v1/tuf-client-state/signet", {"state": state, "expected_revision": 2}),
        ("DELETE", f"{base}/v1/tuf-client-state/signet?expected_revision=3", None),
    ]
    for _, _, headers, _ in opened:
        assert headers.get("authorization") == "Bearer agk_custody"
        assert headers.get("cf-access-client-id") == "cf-id"
        assert headers.get("accept") == "application/json"

    with pytest.raises(RegistryClientError) as invalid_put:
        client.put_tuf_client_state("signet", state, expected_revision=0)
    assert invalid_put.value.status == 400
    with pytest.raises(RegistryClientError) as invalid_delete:
        client.delete_tuf_client_state("signet", expected_revision=0)
    assert invalid_delete.value.status == 400
    with pytest.raises(RegistryClientError) as too_large_put:
        client.put_tuf_client_state("signet", state, expected_revision=2_147_483_648)
    assert too_large_put.value.status == 400
    with pytest.raises(RegistryClientError) as too_large_delete:
        client.delete_tuf_client_state("signet", expected_revision=2_147_483_648)
    assert too_large_delete.value.status == 400
    with pytest.raises(RegistryClientError) as invalid_state:
        client.put_tuf_client_state("signet", ["not", "an", "object"])  # type: ignore[arg-type]
    assert invalid_state.value.status == 400
    assert len(opened) == 3

    def conflict(request):
        raise urllib.error.HTTPError(
            request.full_url,
            409,
            "Conflict",
            {},
            io.BytesIO(
                json.dumps(
                    {
                        "error": {
                            "code": "TUF_CLIENT_STATE_CONFLICT",
                            "message": "Revision conflict.",
                        }
                    }
                ).encode()
            ),
        )

    conflict_client = RegistryClient(base, api_token="agk_custody", opener=conflict)
    with pytest.raises(RegistryClientError) as conflict_exc:
        conflict_client.put_tuf_client_state("signet", state, expected_revision=1)
    assert conflict_exc.value.status == 409
    assert conflict_exc.value.code == "TUF_CLIENT_STATE_CONFLICT"


def test_tuf_reads_fail_closed_on_digest_or_input_errors():
    base = "https://registry.test"
    metadata_text = '{"signed": {"_type": "root", "version": 1}, "signatures": []}'
    wrong_digest = f"sha-256=:{base64.b64encode(bytes.fromhex('b' * 64)).decode('ascii')}:"
    routes = {
        f"{base}/v1/tuf/repositories/signet/root": FakeResponse(
            metadata_text.encode("utf-8"),
            headers={"content-digest": wrong_digest},
        ),
        f"{base}/v1/tuf/repositories/signet/targets": FakeResponse(
            metadata_text.encode("utf-8"),
        ),
        f"{base}/v1/tuf/repositories/signet/target-content/skill-demo-v1.json": FakeResponse(
            b'{"publication_urn": "urn:sg:skill-version:skill:demo@v1"}',
            headers={"content-digest": wrong_digest},
        ),
        f"{base}/v1/tuf/repositories/signet/targets/1": FakeResponse(
            b"not json",
            headers={
                "content-digest": f"sha-256=:{base64.b64encode(bytes.fromhex(sha256_hex('not json'))).decode('ascii')}:"
            },
        ),
    }
    opener = RecordingOpener(routes)
    client = RegistryClient(base, opener=opener)

    root = client.fetch_tuf_metadata("signet")
    assert not root.digest_verified
    with pytest.raises(RegistryClientError) as excinfo:
        client.get_tuf_metadata("signet")
    assert excinfo.value.status == 502
    assert "Content-Digest" in str(excinfo.value)

    targets = client.fetch_tuf_metadata("signet", role="targets")
    assert not targets.digest_verified
    with pytest.raises(RegistryClientError) as excinfo:
        client.get_tuf_metadata("signet", role="targets")
    assert excinfo.value.status == 502

    content = client.fetch_tuf_target_content("signet", "skill-demo-v1.json")
    assert not content.digest_verified

    with pytest.raises(RegistryClientError) as excinfo:
        client.fetch_tuf_metadata("signet", role="targets", version=1)
    assert excinfo.value.status == 502
    assert "valid JSON object" in str(excinfo.value)

    request_count = len(opener.requests)
    with pytest.raises(RegistryClientError) as excinfo:
        client.get_tuf_metadata("signet", role="mirror")
    assert excinfo.value.status == 400
    with pytest.raises(RegistryClientError) as excinfo:
        client.get_tuf_metadata("signet", role="targets", role_name="mirrors")
    assert excinfo.value.status == 400
    with pytest.raises(RegistryClientError) as excinfo:
        client.get_tuf_metadata("signet", version=0)
    assert excinfo.value.status == 400
    with pytest.raises(RegistryClientError) as excinfo:
        client.get_tuf_metadata("signet", version=True)
    assert excinfo.value.status == 400
    assert len(opener.requests) == request_count

    with pytest.raises(RegistryClientError) as excinfo:
        client.get_tuf_status("signet")
    assert excinfo.value.status == 404
    assert excinfo.value.code == "NOT_FOUND"


def test_json_read_maps_server_errors():
    opener = RecordingOpener({})
    client = RegistryClient("https://registry.test", opener=opener)
    with pytest.raises(RegistryClientError) as excinfo:
        client.get_skill("skill:missing")
    assert excinfo.value.status == 404
    assert excinfo.value.code == "NOT_FOUND"
    assert "Missing route" in str(excinfo.value)


def test_renew_tuf_timestamp_posts_bounded_input_and_validates_locally():
    base = "https://registry.test"
    seen = []

    def opener(request):
        seen.append(
            {
                "method": request.get_method(),
                "url": request.full_url,
                "body": json.loads(request.data.decode("utf-8")),
                "authorization": request.get_header("Authorization"),
                "content_type": request.get_header("Content-type"),
            }
        )
        return FakeResponse(
            {
                "repository_id": "signet-demo",
                "renewed": True,
                "skipped": False,
                "created": True,
                "reason": "renewed",
                "details": {"repository_id": "signet-demo", "role": "timestamp", "version": 2},
                "previous_version": 1,
                "version": 2,
                "expires": "2030-01-01T01:00:00Z",
                "root_version": 1,
                "root_sha256": "a" * 64,
                "snapshot_version": 1,
                "snapshot_sha256": "b" * 64,
                "lifetime_seconds": 3600,
                "max_lifetime_seconds": 7200,
                "clamped_by_root": False,
                "clamped_by_snapshot": False,
            }
        )

    client = RegistryClient(base, api_token="agk_renew", opener=opener)
    result = client.renew_tuf_timestamp(
        "signet-demo", min_remaining_seconds=1800, lifetime_seconds=3600
    )
    assert result["repository_id"] == "signet-demo"
    assert result["version"] == 2
    assert seen == [
        {
            "method": "POST",
            "url": f"{base}/v1/tuf/repositories/signet-demo/timestamp/renew",
            "body": {"min_remaining_seconds": 1800, "lifetime_seconds": 3600},
            "authorization": "Bearer agk_renew",
            "content_type": "application/json",
        }
    ]
    client.renew_tuf_timestamp("signet-demo", min_remaining_seconds=0)
    assert seen[1]["body"] == {"min_remaining_seconds": 0}

    count = len(seen)
    for repository_id, kwargs in [
        ("Bad", {}),
        ("signet-demo", {"min_remaining_seconds": -1}),
        ("signet-demo", {"min_remaining_seconds": 31_536_001}),
        ("signet-demo", {"lifetime_seconds": 0}),
        ("signet-demo", {"lifetime_seconds": True}),
        ("signet-demo", {"lifetime_seconds": 31_536_001}),
    ]:
        with pytest.raises(RegistryClientError) as excinfo:
            client.renew_tuf_timestamp(repository_id, **kwargs)
        assert excinfo.value.status == 400
    assert len(seen) == count
