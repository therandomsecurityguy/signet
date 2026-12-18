"""Typed read client for the Signet registry API (stdlib transport).

Discovery, lifecycle, verification, provenance, transparency, graph, task,
attention, feedback, and read-only advisory ontology governance reads use the
same contract as the TypeScript SDK.
Content-addressed artifact bytes are verified locally (re-hash +
``Content-Digest`` header), and the helpers in :mod:`signet_registry.verify`
can reproduce signature/transparency verdicts from plain bytes.
"""

from __future__ import annotations

import base64
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional

from .verify import sha256_hex

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_ARTIFACT_URN_PATTERN = re.compile(r"^urn:sg:artifact:sha256:([0-9a-f]{64})$")
# RFC 9530 Content-Digest structured field: sha-256=:BASE64:
_CONTENT_DIGEST_PATTERN = re.compile(r"sha-256=:([^:]+):")


class RegistryClientError(Exception):
    """Raised for HTTP-level failures against the registry API."""

    def __init__(self, message: str, status: int, code: Optional[str] = None):
        super().__init__(message)
        self.status = status
        self.code = code


@dataclass(frozen=True)
class ArtifactFetch:
    sha256: str
    content: bytes
    digest_verified: bool
    content_digest: Optional[str] = None


def parse_artifact_sha256(urn: str) -> Optional[str]:
    match = _ARTIFACT_URN_PATTERN.match(urn)
    return match.group(1) if match else None


def content_digest_matches(header: str, sha256_hex_value: str) -> bool:
    match = _CONTENT_DIGEST_PATTERN.search(header)
    if not match:
        return True
    expected = base64.b64encode(bytes.fromhex(sha256_hex_value)).decode("ascii")
    return match.group(1) == expected


class RegistryClient:
    """Read client for one registry deployment.

    ``headers`` can carry deployment-specific requirements, e.g. the
    Cloudflare Access service-token headers for the deployed tunnels.
    ``opener`` overrides the stdlib transport (tests, custom agents).
    """

    def __init__(
        self,
        base_url: str,
        *,
        api_token: Optional[str] = None,
        headers: Optional[Mapping[str, str]] = None,
        timeout: float = 30.0,
        opener: Optional[Callable[[urllib.request.Request], Any]] = None,
    ):
        self.base_url = base_url.rstrip("/")
        self._api_token = api_token
        self._headers = dict(headers or {})
        self._timeout = timeout
        self._opener = opener or (lambda request: urllib.request.urlopen(request, timeout=timeout))

    # ---- Skills ----

    def list_skills(
        self, *, limit: Optional[int] = None, offset: Optional[int] = None
    ) -> dict[str, Any]:
        return self._get_json(
            "/v1/skills",
            _without_none({"limit": limit, "offset": offset}),
        )

    def get_skill(self, skill_key: str) -> dict[str, Any]:
        return self._get_json(f"/v1/skills/{_segment(skill_key)}")

    def list_skill_versions(self, skill_key: str) -> dict[str, Any]:
        return self._get_json(f"/v1/skills/{_segment(skill_key)}/versions")

    def get_skill_version(self, skill_key: str, version: int) -> dict[str, Any]:
        return self._get_json(f"/v1/skills/{_segment(skill_key)}/versions/{version}")

    def get_active_skill_version(self, skill_key: str) -> dict[str, Any]:
        return self._get_json(f"/v1/skills/{_segment(skill_key)}/active")

    def get_skill_publication_envelope(
        self, skill_key: str, version: int
    ) -> dict[str, Any]:
        return self._get_json(
            f"/v1/skills/{_segment(skill_key)}/versions/{version}/publication-envelope"
        )

    def get_skill_verification(self, skill_key: str, version: int) -> dict[str, Any]:
        return self._get_json(
            f"/v1/skills/{_segment(skill_key)}/versions/{version}/verification"
        )

    def get_skill_gate_hints(self, skill_key: str, version: int) -> dict[str, Any]:
        return self._get_json(
            f"/v1/skills/{_segment(skill_key)}/versions/{version}/gate-hints"
        )

    def get_skill_provenance(self, skill_key: str, version: int) -> dict[str, Any]:
        return self._get_json(
            f"/v1/skills/{_segment(skill_key)}/versions/{version}/provenance"
        )

    # ---- Discovery ----

    def search(
        self,
        query: str,
        *,
        entity_type: str = "all",
        mode: str = "keyword",
        sort: str = "trust",
        connector: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> dict[str, Any]:
        """Keyword or semantic discovery, mirroring ``RegistryClient.search``."""
        return self._get_json(
            "/v1/search",
            _without_none(
                {
                    "query": query,
                    "type": entity_type,
                    "mode": mode,
                    "sort": sort,
                    "connector": connector,
                    "limit": limit,
                }
            ),
        )

    # ---- Activity / task lineage ----

    def list_tasks(
        self,
        *,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
        operation: Optional[str] = None,
        skill_key: Optional[str] = None,
        agent_key: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            "/v1/tasks",
            _without_none(
                {
                    "limit": limit,
                    "offset": offset,
                    "operation": operation,
                    "skill_key": skill_key,
                    "agent_key": agent_key,
                }
            ),
        )

    def get_task(self, task_urn: str) -> dict[str, Any]:
        return self._get_json(f"/v1/tasks/{_segment(task_urn)}")

    # ---- Agents ----

    def list_agents(
        self, *, harness_name: Optional[str] = None, limit: Optional[int] = None, offset: Optional[int] = None
    ) -> dict[str, Any]:
        return self._get_json(
            "/v1/agents",
            _without_none({"harness_name": harness_name, "limit": limit, "offset": offset}),
        )

    def get_agent(self, agent_key: str) -> dict[str, Any]:
        return self._get_json(f"/v1/agents/{_segment(agent_key)}")

    def list_agent_versions(self, agent_key: str) -> dict[str, Any]:
        return self._get_json(f"/v1/agents/{_segment(agent_key)}/versions")

    def get_active_agent_version(self, agent_key: str) -> dict[str, Any]:
        return self._get_json(f"/v1/agents/{_segment(agent_key)}/active")

    def get_agent_publication_envelope(
        self, agent_key: str, version: int
    ) -> dict[str, Any]:
        return self._get_json(
            f"/v1/agents/{_segment(agent_key)}/versions/{version}/publication-envelope"
        )

    def get_agent_verification(self, agent_key: str, version: int) -> dict[str, Any]:
        return self._get_json(
            f"/v1/agents/{_segment(agent_key)}/versions/{version}/verification"
        )

    def get_agent_gate_hints(self, agent_key: str, version: int) -> dict[str, Any]:
        return self._get_json(
            f"/v1/agents/{_segment(agent_key)}/versions/{version}/gate-hints"
        )

    def get_agent_provenance(self, agent_key: str, version: int) -> dict[str, Any]:
        return self._get_json(
            f"/v1/agents/{_segment(agent_key)}/versions/{version}/provenance"
        )

    # ---- Trust / transparency ----

    def list_public_keys(self) -> dict[str, Any]:
        return self._get_json("/v1/public-keys")

    def get_public_key(self, key_ref: str) -> dict[str, Any]:
        return self._get_json(f"/v1/public-keys/{_segment(key_ref)}")

    def list_transparency_logs(self) -> dict[str, Any]:
        return self._get_json("/v1/transparency-logs")

    def get_transparency_log(self, log_id: str) -> dict[str, Any]:
        return self._get_json(f"/v1/transparency-logs/{_segment(log_id)}")

    def get_transparency_log_verification(self, log_id: str) -> dict[str, Any]:
        return self._get_json(
            f"/v1/transparency-logs/{_segment(log_id)}/verification"
        )

    def get_transparency_log_timeline(self, log_id: str) -> dict[str, Any]:
        return self._get_json(f"/v1/transparency-logs/{_segment(log_id)}/timeline")

    def get_governance_log(self) -> dict[str, Any]:
        return self._get_json("/v1/governance-log")

    def get_graph_subgraph(
        self, root_urn: str, depth: Optional[int] = None
    ) -> dict[str, Any]:
        return self._get_json(
            "/v1/graph/subgraph", _without_none({"root_urn": root_urn, "depth": depth})
        )

    def get_attention(
        self,
        *,
        category: Optional[str] = None,
        severity: Optional[str] = None,
        expiring_within_days: Optional[int] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            "/v1/attention",
            _without_none(
                {
                    "category": category,
                    "severity": severity,
                    "expiring_within_days": expiring_within_days,
                }
            ),
        )

    def get_usage_feedback(
        self, publication_urn: str, *, window_days: Optional[int] = None
    ) -> dict[str, Any]:
        return self._get_json(
            "/v1/usage-feedback",
            _without_none({"publication_urn": publication_urn, "window_days": window_days}),
        )

    def get_usage_signal(
        self,
        *,
        publication_urn: Optional[str] = None,
        artifact_sha256: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        body = self._get_json(
            "/v1/usage-signals",
            _without_none(
                {"publication_urn": publication_urn, "artifact_sha256": artifact_sha256}
            ),
        )
        return body.get("usage")

    # ---- Ontology governance (read-only, advisory) ----

    def get_ontology_current(self) -> dict[str, Any]:
        return self._get_json("/v1/ontology-current")

    def get_ontology_drift(
        self,
        base_ontology_version: str,
        *,
        target_ontology_version: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            f"/v1/ontology-drift/{_segment(base_ontology_version)}",
            _without_none({"target_ontology_version": target_ontology_version}),
        )

    def get_ontology_impact(
        self,
        *,
        lifecycle: Optional[str] = None,
        entity_type: Optional[str] = None,
        base_ontology_version: Optional[str] = None,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            "/v1/recertification/ontology-impact",
            _without_none(
                {
                    "ontology_kind": "skill_area",
                    "lifecycle": lifecycle,
                    "entity_type": entity_type,
                    "base_ontology_version": base_ontology_version,
                    "limit": limit,
                    "offset": offset,
                }
            ),
        )

    def get_published_ontology_impact(
        self,
        publication_urn: str,
        validation_report_artifact_urn: str,
        *,
        target_ontology_version: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            "/v1/recertification/published-ontology-impact",
            _without_none(
                {
                    "ontology_kind": "skill_area",
                    "publication_urn": publication_urn,
                    "validation_report_artifact_urn": validation_report_artifact_urn,
                    "target_ontology_version": target_ontology_version,
                }
            ),
        )

    def _get_json(
        self,
        path: str,
        params: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        if params:
            url = f"{url}?{urllib.parse.urlencode(params)}"
        request = urllib.request.Request(url, method="GET")
        request.add_header("accept", "application/json")
        if self._api_token:
            request.add_header("authorization", f"Bearer {self._api_token}")
        for key, value in self._headers.items():
            request.add_header(key, value)
        try:
            with self._opener(request) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            raise _http_error(error, "Registry request failed") from error
        if not isinstance(payload, dict):
            raise RegistryClientError("Registry response was not a JSON object.", 502)
        return payload

    def fetch_artifact(
        self,
        *,
        sha256: Optional[str] = None,
        artifact_urn: Optional[str] = None,
    ) -> ArtifactFetch:
        """Fetch artifact bytes and verify them locally.

        The bytes are re-hashed and compared with the requested digest, and
        with the ``Content-Digest`` header when the server sends one.
        ``digest_verified == False`` means the bytes must not be trusted.
        """
        digest = sha256 if sha256 is not None else (parse_artifact_sha256(artifact_urn) if artifact_urn else None)
        if not digest or not _SHA256_PATTERN.match(digest):
            raise RegistryClientError("A sha256 or artifact_urn is required.", 400)
        request = urllib.request.Request(f"{self.base_url}/v1/artifacts/{digest}", method="GET")
        request.add_header("accept", "*/*")
        if self._api_token:
            request.add_header("authorization", f"Bearer {self._api_token}")
        for key, value in self._headers.items():
            request.add_header(key, value)
        try:
            with self._opener(request) as response:
                content = response.read()
                content_digest = response.headers.get("content-digest")
        except urllib.error.HTTPError as error:
            message = f"Artifact fetch failed ({error.code})"
            code: Optional[str] = None
            try:
                body = json.loads(error.read().decode("utf-8"))
                message = body.get("error", {}).get("message", message)
                code = body.get("error", {}).get("code")
            except Exception:
                pass
            raise RegistryClientError(message, error.code, code) from error
        header_matches = content_digest_matches(content_digest, digest) if content_digest else True
        return ArtifactFetch(
            sha256=digest,
            content=content,
            digest_verified=sha256_hex(content) == digest and header_matches,
            content_digest=content_digest,
        )


def _segment(value: str) -> str:
    """Percent-encode one path segment, including reserved characters."""
    return urllib.parse.quote(value, safe="")


def _without_none(values: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in values.items() if value is not None}


def _http_error(error: urllib.error.HTTPError, fallback: str) -> RegistryClientError:
    message = f"{fallback} ({error.code})"
    code: Optional[str] = None
    try:
        body = json.loads(error.read().decode("utf-8"))
        if isinstance(body, dict):
            detail = body.get("error")
            if isinstance(detail, dict):
                message = detail.get("message", message)
                code = detail.get("code")
    except Exception:
        pass
    return RegistryClientError(message, error.code, code)
