"""Typed read client for the Signet registry API (stdlib transport).

Discovery, lifecycle, verification, provenance, transparency, graph, task,
attention, feedback, recertification/revalidation, read-only advisory ontology
governance, and read-only TUF metadata inspection reads use the same contract
as the TypeScript SDK.
Content-addressed artifact and TUF metadata/target bytes are verified locally
(re-hash + ``Content-Digest`` header), and the helpers in
:mod:`signet_registry.verify` can reproduce signature/transparency verdicts
from plain bytes.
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
_TUF_REPOSITORY_ID_PATTERN = re.compile(r"^[a-z][a-z0-9-]{2,62}$")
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


@dataclass(frozen=True)
class TufMetadataFetch:
    """Exact TUF metadata bytes plus the parsed JSON document."""

    repository_id: str
    role: str
    content: bytes
    document: dict[str, Any]
    sha256: str
    digest_verified: bool
    content_digest: Optional[str] = None
    role_name: Optional[str] = None


@dataclass(frozen=True)
class TufTargetContentFetch:
    """Exact signed TUF target bytes with a local digest re-hash."""

    repository_id: str
    target_path: str
    content: bytes
    sha256: str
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


def _required_content_digest_matches(header: Optional[str], sha256_hex_value: str) -> bool:
    if header is None:
        return False
    match = _CONTENT_DIGEST_PATTERN.search(header)
    if not match:
        return False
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

    def list_public_keys(
        self, *, limit: Optional[int] = None, offset: Optional[int] = None
    ) -> dict[str, Any]:
        """List trusted public keys with optional pagination."""
        if limit is not None and (
            isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 500
        ):
            raise RegistryClientError("limit must be an integer between 1 and 500.", 400)
        if offset is not None and (
            isinstance(offset, bool) or not isinstance(offset, int) or offset < 0
        ):
            raise RegistryClientError("offset must be a non-negative integer.", 400)
        return self._get_json(
            "/v1/public-keys",
            _without_none({"limit": limit, "offset": offset}),
        )

    def get_public_key(self, key_ref: str) -> dict[str, Any]:
        return self._get_json(f"/v1/public-keys/{_segment(key_ref)}")

    def get_trust_root_posture(
        self, *, expiring_within_days: Optional[int] = None
    ) -> dict[str, Any]:
        """Read-only trust-root rotation posture and attention list."""
        return self._get_json(
            "/v1/public-keys/trust-root-posture",
            _without_none({"expiring_within_days": expiring_within_days}),
        )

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

    def get_transparency_witness_policy(self, log_id: str) -> dict[str, Any]:
        """Read-only current and historical transparency witness policy."""
        if not isinstance(log_id, str) or len(log_id) < 1 or len(log_id) > 500:
            raise RegistryClientError("log_id must be a string between 1 and 500.", 400)
        return self._get_json(
            f"/v1/transparency-logs/{_segment(log_id)}/witness-policy"
        )

    def list_gossip_peer_announcements(
        self,
        *,
        log_id: Optional[str] = None,
        active_only: Optional[bool] = None,
    ) -> dict[str, Any]:
        """Read-only discovery list of signed gossip peer announcements."""
        if log_id is not None and (
            not isinstance(log_id, str) or len(log_id) < 1 or len(log_id) > 500
        ):
            raise RegistryClientError("log_id must be a string between 1 and 500.", 400)
        if active_only is not None and not isinstance(active_only, bool):
            raise RegistryClientError("active_only must be a boolean.", 400)
        return self._get_json(
            "/v1/transparency-logs/gossip-peer-announcements",
            _without_none(
                {
                    "log_id": log_id,
                    "active_only": None
                    if active_only is None
                    else ("true" if active_only else "false"),
                }
            ),
        )

    def get_witness_coverage(
        self, *, include_scoring: Optional[bool] = None
    ) -> dict[str, Any]:
        """Read-only cross-log witness coverage; optional advisory scoring."""
        return self._get_json(
            "/v1/transparency-logs/witness/coverage",
            _without_none(
                {
                    "include_scoring": None
                    if include_scoring is None
                    else ("true" if include_scoring else "false")
                }
            ),
        )

    def list_advisories(
        self,
        *,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
    ) -> dict[str, Any]:
        """List recorded threat-intel advisories (newest ingest first)."""
        if limit is not None and (
            isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0
        ):
            raise RegistryClientError("limit must be a positive integer.", 400)
        if offset is not None and (
            isinstance(offset, bool) or not isinstance(offset, int) or offset < 0
        ):
            raise RegistryClientError("offset must be a non-negative integer.", 400)
        return self._get_json(
            "/v1/advisories",
            _without_none({"limit": limit, "offset": offset}),
        )

    def get_advisory(self, advisory_id: str) -> dict[str, Any]:
        """Read one recorded advisory by exact advisory_id."""
        return self._get_json(f"/v1/advisories/{_segment(advisory_id)}")

    # ---- Signed webhook delivery inspection (authenticated, read-only) ----

    def list_webhook_subscriptions(
        self,
        *,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
    ) -> dict[str, Any]:
        """List webhook subscriptions (requires an authenticated principal)."""
        if limit is not None and (
            isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 200
        ):
            raise RegistryClientError("limit must be an integer between 1 and 200.", 400)
        if offset is not None and (
            isinstance(offset, bool) or not isinstance(offset, int) or offset < 0
        ):
            raise RegistryClientError("offset must be a non-negative integer.", 400)
        return self._get_json(
            "/v1/webhook-subscriptions",
            _without_none({"limit": limit, "offset": offset}),
        )

    def get_webhook_subscription(self, subscription_id: str) -> dict[str, Any]:
        """Read one webhook subscription by exact subscription_id."""
        return self._get_json(
            f"/v1/webhook-subscriptions/{_webhook_subscription_segment(subscription_id)}"
        )

    def list_webhook_deliveries(
        self,
        subscription_id: str,
        *,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
    ) -> dict[str, Any]:
        """List durable delivery attempts for one webhook subscription."""
        if limit is not None and (
            isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 200
        ):
            raise RegistryClientError("limit must be an integer between 1 and 200.", 400)
        if offset is not None and (
            isinstance(offset, bool) or not isinstance(offset, int) or offset < 0
        ):
            raise RegistryClientError("offset must be a non-negative integer.", 400)
        return self._get_json(
            f"/v1/webhook-subscriptions/{_webhook_subscription_segment(subscription_id)}/deliveries",
            _without_none({"limit": limit, "offset": offset}),
        )

    def list_events(
        self,
        *,
        event_type: Optional[str] = None,
        publication_urn: Optional[str] = None,
        logical_key: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
        after_position: Optional[int] = None,
        limit: Optional[int] = None,
    ) -> dict[str, Any]:
        """List governance lifecycle events (newest first; ascending after_position)."""
        if after_position is not None and (
            isinstance(after_position, bool)
            or not isinstance(after_position, int)
            or after_position < 0
        ):
            raise RegistryClientError(
                "after_position must be a non-negative integer.", 400
            )
        if limit is not None and (
            isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 200
        ):
            raise RegistryClientError("limit must be an integer between 1 and 200.", 400)
        return self._get_json(
            "/v1/events",
            _without_none(
                {
                    "event_type": event_type,
                    "publication_urn": publication_urn,
                    "logical_key": logical_key,
                    "since": since,
                    "until": until,
                    "after_position": after_position,
                    "limit": limit,
                }
            ),
        )

    def get_governance_log(self) -> dict[str, Any]:
        return self._get_json("/v1/governance-log")

    def get_governance_log_proof(self, leaf_index: int) -> dict[str, Any]:
        """Read-only RFC 6962 inclusion proof for one governance log leaf."""
        if not isinstance(leaf_index, int) or isinstance(leaf_index, bool) or leaf_index < 0:
            raise RegistryClientError(
                "leaf_index must be a non-negative integer.", 400
            )
        return self._get_json(f"/v1/governance-log/proofs/{leaf_index}")

    def replay_governance_log(self) -> dict[str, Any]:
        """Read-only governance log replay/root-recomputation check."""
        return self._get_json("/v1/governance-log/replay")

    def get_governance_transparency_comparison(self) -> dict[str, Any]:
        """Read-only governance-log/companion-log anchoring comparison."""
        return self._get_json("/v1/governance-log/transparency-comparison")

    def get_graph_subgraph(
        self, root_urn: str, depth: Optional[int] = None
    ) -> dict[str, Any]:
        return self._get_json(
            "/v1/graph/subgraph", _without_none({"root_urn": root_urn, "depth": depth})
        )

    # ---- Time-aware reads (read-only) ----

    def list_commits(
        self,
        *,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            "/v1/time-aware/commits",
            _without_none(
                {"valid_at": valid_at, "transaction_as_of": transaction_as_of}
            ),
        )

    def get_commit(
        self,
        commit_id: str,
        *,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/commits/{_segment(commit_id)}",
            _without_none(
                {"valid_at": valid_at, "transaction_as_of": transaction_as_of}
            ),
        )

    def get_commit_diff(
        self,
        commit_id: str,
        *,
        base_commit_id: Optional[str] = None,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/commits/{_segment(commit_id)}/diff",
            _without_none(
                {
                    "base_commit_id": base_commit_id,
                    "valid_at": valid_at,
                    "transaction_as_of": transaction_as_of,
                }
            ),
        )

    def get_commit_ancestry(
        self,
        commit_id: str,
        *,
        max_depth: Optional[int] = None,
        max_nodes: Optional[int] = None,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/commits/{_segment(commit_id)}/ancestry",
            _without_none(
                {
                    "max_depth": max_depth,
                    "max_nodes": max_nodes,
                    "valid_at": valid_at,
                    "transaction_as_of": transaction_as_of,
                }
            ),
        )

    def get_commit_descendants(
        self,
        commit_id: str,
        *,
        max_depth: Optional[int] = None,
        max_nodes: Optional[int] = None,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/commits/{_segment(commit_id)}/descendants",
            _without_none(
                {
                    "max_depth": max_depth,
                    "max_nodes": max_nodes,
                    "valid_at": valid_at,
                    "transaction_as_of": transaction_as_of,
                }
            ),
        )

    def get_commit_merge_base(
        self,
        commit_id: str,
        other_commit_id: str,
        *,
        max_depth: Optional[int] = None,
        max_nodes: Optional[int] = None,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/commits/{_segment(commit_id)}/merge-base",
            _without_none(
                {
                    "other_commit_id": other_commit_id,
                    "max_depth": max_depth,
                    "max_nodes": max_nodes,
                    "valid_at": valid_at,
                    "transaction_as_of": transaction_as_of,
                }
            ),
        )

    def get_commit_range(
        self,
        commit_id: str,
        base_commit_id: str,
        *,
        max_depth: Optional[int] = None,
        max_nodes: Optional[int] = None,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/commits/{_segment(commit_id)}/range",
            _without_none(
                {
                    "base_commit_id": base_commit_id,
                    "max_depth": max_depth,
                    "max_nodes": max_nodes,
                    "valid_at": valid_at,
                    "transaction_as_of": transaction_as_of,
                }
            ),
        )

    def get_pointer_timeline(
        self,
        *,
        pointer_kind: Optional[str] = None,
        pointer_name: Optional[str] = None,
        author: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            "/v1/time-aware/timeline",
            _without_none(
                {
                    "pointer_kind": pointer_kind,
                    "pointer_name": pointer_name,
                    "author": author,
                    "since": since,
                    "until": until,
                    "limit": limit,
                    "offset": offset,
                    "valid_at": valid_at,
                    "transaction_as_of": transaction_as_of,
                }
            ),
        )

    def list_refs(
        self,
        *,
        commit_urn: Optional[str] = None,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            "/v1/time-aware/refs",
            _without_none(
                {
                    "commit_urn": commit_urn,
                    "valid_at": valid_at,
                    "transaction_as_of": transaction_as_of,
                }
            ),
        )

    def get_ref(
        self,
        ref_name: str,
        *,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/refs/{_segment(ref_name)}",
            _without_none(
                {"valid_at": valid_at, "transaction_as_of": transaction_as_of}
            ),
        )

    def get_ref_history(
        self,
        ref_name: str,
        *,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/refs/{_segment(ref_name)}/history",
            _without_none(
                {"valid_at": valid_at, "transaction_as_of": transaction_as_of}
            ),
        )

    def list_tags(
        self,
        *,
        commit_urn: Optional[str] = None,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            "/v1/time-aware/tags",
            _without_none(
                {
                    "commit_urn": commit_urn,
                    "valid_at": valid_at,
                    "transaction_as_of": transaction_as_of,
                }
            ),
        )

    def get_tag(
        self,
        tag_name: str,
        *,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/tags/{_segment(tag_name)}",
            _without_none(
                {"valid_at": valid_at, "transaction_as_of": transaction_as_of}
            ),
        )

    def list_workspaces(
        self,
        *,
        base_commit_urn: Optional[str] = None,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            "/v1/time-aware/workspaces",
            _without_none(
                {
                    "base_commit_urn": base_commit_urn,
                    "valid_at": valid_at,
                    "transaction_as_of": transaction_as_of,
                }
            ),
        )

    def get_workspace(
        self,
        workspace_id: str,
        *,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/workspaces/{_segment(workspace_id)}",
            _without_none(
                {"valid_at": valid_at, "transaction_as_of": transaction_as_of}
            ),
        )

    def get_workspace_history(
        self,
        workspace_id: str,
        *,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/workspaces/{_segment(workspace_id)}/history",
            _without_none(
                {"valid_at": valid_at, "transaction_as_of": transaction_as_of}
            ),
        )

    def list_artifact_manifests(self) -> dict[str, Any]:
        return self._get_json("/v1/time-aware/manifests")

    def get_artifact_manifest(self, manifest_id: str) -> dict[str, Any]:
        return self._get_json(f"/v1/time-aware/manifests/{_segment(manifest_id)}")

    def get_artifact_manifest_diff(
        self,
        manifest_id: str,
        *,
        base_manifest_id: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/manifests/{_segment(manifest_id)}/diff",
            _without_none({"base_manifest_id": base_manifest_id}),
        )

    def list_retention_roots(self) -> dict[str, Any]:
        return self._get_json("/v1/time-aware/retention-roots")

    def analyze_retention_root(
        self,
        root_id: str,
        *,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/retention-roots/{_segment(root_id)}/analysis",
            _without_none(
                {"valid_at": valid_at, "transaction_as_of": transaction_as_of}
            ),
        )

    def preview_gc_plan(
        self,
        root_id: str,
        *,
        valid_at: Optional[str] = None,
        transaction_as_of: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/retention-roots/{_segment(root_id)}/gc-plan",
            _without_none(
                {"valid_at": valid_at, "transaction_as_of": transaction_as_of}
            ),
        )

    def list_gc_jobs(self) -> dict[str, Any]:
        return self._get_json("/v1/time-aware/gc-jobs")

    def get_gc_job(self, job_id: str) -> dict[str, Any]:
        return self._get_json(f"/v1/time-aware/gc-jobs/{_segment(job_id)}")

    def list_gc_job_executions(self, job_id: str) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/gc-jobs/{_segment(job_id)}/executions"
        )

    def get_gc_job_reclamation_preview(self, job_id: str) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/gc-jobs/{_segment(job_id)}/reclamation-preview"
        )

    def list_gc_job_reclamations(self, job_id: str) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/gc-jobs/{_segment(job_id)}/reclamations"
        )

    def list_gc_job_reclamation_approvals(self, job_id: str) -> dict[str, Any]:
        return self._get_json(
            f"/v1/time-aware/gc-jobs/{_segment(job_id)}/reclamation-approvals"
        )

    # ---- Time-aware writes (opt-in; require an API token with time-aware:write) ----

    def create_artifact_manifest(
        self,
        manifest_id: str,
        author: str,
        artifact_blobs: list[dict[str, Any]],
    ) -> dict[str, Any]:
        return self._post_json(
            "/v1/time-aware/manifests",
            {
                "manifest_id": manifest_id,
                "author": author,
                "artifact_blobs": artifact_blobs,
            },
        )

    def create_commit(
        self,
        commit_id: str,
        author: str,
        message: str,
        *,
        parent_commit_urns: Optional[list[str]] = None,
        manifest_urns: Optional[list[str]] = None,
        ontology_version: Optional[str] = None,
        validation_rules_version: Optional[str] = None,
        transaction_time: Optional[str] = None,
        valid_from: Optional[str] = None,
        valid_to: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._post_json(
            "/v1/time-aware/commits",
            _without_none(
                {
                    "commit_id": commit_id,
                    "author": author,
                    "message": message,
                    "parent_commit_urns": parent_commit_urns,
                    "manifest_urns": manifest_urns,
                    "ontology_version": ontology_version,
                    "validation_rules_version": validation_rules_version,
                    "transaction_time": transaction_time,
                    "valid_from": valid_from,
                    "valid_to": valid_to,
                }
            ),
        )

    def create_retention_root(
        self,
        root_id: str,
        root_kind: str,
        *,
        description: Optional[str] = None,
        commit_urns: Optional[list[str]] = None,
        blob_urns: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        return self._post_json(
            "/v1/time-aware/retention-roots",
            _without_none(
                {
                    "root_id": root_id,
                    "root_kind": root_kind,
                    "description": description,
                    "commit_urns": commit_urns,
                    "blob_urns": blob_urns,
                }
            ),
        )

    def create_ref(
        self,
        ref_name: str,
        commit_urn: str,
        author: str,
        *,
        transaction_time: Optional[str] = None,
        valid_from: Optional[str] = None,
        valid_to: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._post_json(
            "/v1/time-aware/refs",
            _without_none(
                {
                    "ref_name": ref_name,
                    "commit_urn": commit_urn,
                    "author": author,
                    "transaction_time": transaction_time,
                    "valid_from": valid_from,
                    "valid_to": valid_to,
                }
            ),
        )

    def move_ref(
        self,
        ref_name: str,
        commit_urn: str,
        author: str,
        expected_version: int,
        *,
        transaction_time: Optional[str] = None,
        valid_from: Optional[str] = None,
        valid_to: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._post_json(
            f"/v1/time-aware/refs/{_segment(ref_name)}/move",
            _without_none(
                {
                    "commit_urn": commit_urn,
                    "author": author,
                    "expected_version": expected_version,
                    "transaction_time": transaction_time,
                    "valid_from": valid_from,
                    "valid_to": valid_to,
                }
            ),
        )

    def create_tag(
        self,
        tag_name: str,
        commit_urn: str,
        author: str,
        *,
        immutable_reason: Optional[str] = None,
        transaction_time: Optional[str] = None,
        valid_from: Optional[str] = None,
        valid_to: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._post_json(
            "/v1/time-aware/tags",
            _without_none(
                {
                    "tag_name": tag_name,
                    "commit_urn": commit_urn,
                    "author": author,
                    "immutable_reason": immutable_reason,
                    "transaction_time": transaction_time,
                    "valid_from": valid_from,
                    "valid_to": valid_to,
                }
            ),
        )

    def create_workspace(
        self,
        workspace_id: str,
        base_commit_urn: str,
        owner: str,
        *,
        expires_at: Optional[str] = None,
        promotion_path: Optional[str] = None,
        transaction_time: Optional[str] = None,
        valid_from: Optional[str] = None,
        valid_to: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._post_json(
            "/v1/time-aware/workspaces",
            _without_none(
                {
                    "workspace_id": workspace_id,
                    "base_commit_urn": base_commit_urn,
                    "owner": owner,
                    "expires_at": expires_at,
                    "promotion_path": promotion_path,
                    "transaction_time": transaction_time,
                    "valid_from": valid_from,
                    "valid_to": valid_to,
                }
            ),
        )

    def create_draft_workspace_from_ref(
        self,
        ref_name: str,
        workspace_id: str,
        owner: str,
        *,
        expires_at: Optional[str] = None,
        promotion_path: Optional[str] = None,
        transaction_time: Optional[str] = None,
        valid_from: Optional[str] = None,
        valid_to: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._post_json(
            f"/v1/time-aware/refs/{_segment(ref_name)}/workspaces/{_segment(workspace_id)}/draft",
            _without_none(
                {
                    "owner": owner,
                    "expires_at": expires_at,
                    "promotion_path": promotion_path,
                    "transaction_time": transaction_time,
                    "valid_from": valid_from,
                    "valid_to": valid_to,
                }
            ),
        )

    def transition_workspace(
        self,
        workspace_id: str,
        status: str,
        author: str,
        expected_version: int,
        *,
        promotion_path: Optional[str] = None,
        transaction_time: Optional[str] = None,
        valid_from: Optional[str] = None,
        valid_to: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._post_json(
            f"/v1/time-aware/workspaces/{_segment(workspace_id)}/transition",
            _without_none(
                {
                    "status": status,
                    "author": author,
                    "expected_version": expected_version,
                    "promotion_path": promotion_path,
                    "transaction_time": transaction_time,
                    "valid_from": valid_from,
                    "valid_to": valid_to,
                }
            ),
        )

    def expire_due_workspaces(
        self,
        author: str,
        *,
        as_of: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> dict[str, Any]:
        return self._post_json(
            "/v1/time-aware/workspaces/expire-due",
            _without_none({"author": author, "as_of": as_of, "limit": limit}),
        )

    def create_gc_job(
        self,
        job_id: str,
        author: str,
        retention_root_ids: list[str],
        *,
        grace_period_days: Optional[int] = None,
        reclamation_approval_required: Optional[bool] = None,
        reclamation_approval_quorum: Optional[int] = None,
        reclamation_approval_policy_id: Optional[str] = None,
        reclamation_approval_policy_version: Optional[str] = None,
        reclamation_approval_require_signatures: Optional[bool] = None,
    ) -> dict[str, Any]:
        return self._post_json(
            "/v1/time-aware/gc-jobs",
            _without_none(
                {
                    "job_id": job_id,
                    "author": author,
                    "retention_root_ids": retention_root_ids,
                    "grace_period_days": grace_period_days,
                    "reclamation_approval_required": reclamation_approval_required,
                    "reclamation_approval_quorum": reclamation_approval_quorum,
                    "reclamation_approval_policy_id": reclamation_approval_policy_id,
                    "reclamation_approval_policy_version": reclamation_approval_policy_version,
                    "reclamation_approval_require_signatures": reclamation_approval_require_signatures,
                }
            ),
        )

    def execute_gc_job(self, job_id: str, author: str) -> dict[str, Any]:
        return self._post_json(
            f"/v1/time-aware/gc-jobs/{_segment(job_id)}/execute",
            {"author": author},
        )

    def replan_gc_job(
        self, job_id: str, author: str, expected_version: int
    ) -> dict[str, Any]:
        return self._post_json(
            f"/v1/time-aware/gc-jobs/{_segment(job_id)}/replan",
            {"author": author, "expected_version": expected_version},
        )

    def submit_gc_job_reclamation_approval(
        self,
        job_id: str,
        author: str,
        decision: str,
        expected_execution_version: int,
        expected_plan_digest: str,
        *,
        note: Optional[str] = None,
        signature: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        return self._post_json(
            f"/v1/time-aware/gc-jobs/{_segment(job_id)}/reclamation-approvals",
            _without_none(
                {
                    "author": author,
                    "decision": decision,
                    "expected_execution_version": expected_execution_version,
                    "expected_plan_digest": expected_plan_digest,
                    "note": note,
                    "signature": dict(signature) if signature is not None else None,
                }
            ),
        )

    def reclaim_gc_job(
        self,
        job_id: str,
        author: str,
        expected_execution_version: int,
        expected_plan_digest: str,
        confirm_job_id: str,
    ) -> dict[str, Any]:
        return self._post_json(
            f"/v1/time-aware/gc-jobs/{_segment(job_id)}/reclaim",
            {
                "author": author,
                "expected_execution_version": expected_execution_version,
                "expected_plan_digest": expected_plan_digest,
                "confirm_job_id": confirm_job_id,
            },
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

    def list_pending_reviews(self) -> dict[str, Any]:
        """Read-only pending human-review queue."""
        return self._get_json("/v1/reviews/pending")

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

    # ---- Policy and ontology packages (read-only) ----

    def list_policy_packages(self) -> dict[str, Any]:
        """List registered policy packages sorted by policy_version."""
        return self._get_json("/v1/policy-packages")

    def get_policy_package(self, policy_version: str) -> dict[str, Any]:
        """Read one policy package by exact policy_version."""
        return self._get_json(f"/v1/policy-packages/{_segment(policy_version)}")

    def simulate_policy_package(
        self, policy_version: str, publication_urns: list[str]
    ) -> dict[str, Any]:
        """Dry-run one exact policy package against 1..25 publication URNs.

        Zero lifecycle side effects: no reports, artifacts, tasks, events, or
        node writes. The API route requires an authenticated principal with
        the ``policies:write`` scope.
        """
        if (
            not isinstance(policy_version, str)
            or len(policy_version) < 1
            or len(policy_version) > 200
        ):
            raise RegistryClientError(
                "policy_version must be a string between 1 and 200 characters.",
                400,
            )
        if (
            not isinstance(publication_urns, list)
            or len(publication_urns) < 1
            or len(publication_urns) > 25
        ):
            raise RegistryClientError(
                "publication_urns must be a list of 1 to 25 strings.",
                400,
            )
        for urn in publication_urns:
            if not isinstance(urn, str) or len(urn) < 1 or len(urn) > 500:
                raise RegistryClientError(
                    "Each publication_urn must be a string between 1 and 500 characters.",
                    400,
                )
        return self._post_json(
            f"/v1/policy-packages/{_segment(policy_version)}/simulate",
            {"publication_urns": publication_urns},
        )

    def list_ontology_packages(self) -> dict[str, Any]:
        """List registered ontology packages sorted by ontology_version."""
        return self._get_json("/v1/ontology-packages")

    def get_ontology_package(self, ontology_version: str) -> dict[str, Any]:
        """Read one ontology package by exact ontology_version."""
        return self._get_json(f"/v1/ontology-packages/{_segment(ontology_version)}")

    def list_de_facto_terms(
        self, *, status: Optional[str] = None
    ) -> dict[str, Any]:
        """List de facto vocabulary terms sorted by term."""
        if status is not None and status not in ("candidate", "promoted", "rejected"):
            raise RegistryClientError(
                "status must be one of: candidate, promoted, rejected.", 400
            )
        return self._get_json("/v1/de-facto-terms", _without_none({"status": status}))

    def get_de_facto_terms_analysis(
        self,
        *,
        ontology_version: Optional[str] = None,
        origin: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
        window_days: Optional[int] = None,
    ) -> dict[str, Any]:
        """Read-only advisory analysis of claims and bounded runtime observations."""
        if ontology_version is not None and (
            not isinstance(ontology_version, str)
            or len(ontology_version) < 1
            or len(ontology_version) > 200
        ):
            raise RegistryClientError(
                "ontology_version must be a string between 1 and 200 characters.",
                400,
            )
        if origin is not None and origin not in (
            "all",
            "draft_validation",
            "runtime_observation",
        ):
            raise RegistryClientError(
                "origin must be one of: all, draft_validation, runtime_observation.",
                400,
            )
        for field_name, value in (("since", since), ("until", until)):
            if value is not None and (
                not isinstance(value, str) or len(value) < 1 or len(value) > 100
            ):
                raise RegistryClientError(
                    f"{field_name} must be a string between 1 and 100 characters.",
                    400,
                )
        if window_days is not None and (
            not isinstance(window_days, int)
            or isinstance(window_days, bool)
            or window_days < 1
            or window_days > 365
        ):
            raise RegistryClientError(
                "window_days must be an integer between 1 and 365.",
                400,
            )
        return self._get_json(
            "/v1/de-facto-terms/analysis",
            _without_none(
                {
                    "ontology_version": ontology_version,
                    "origin": origin,
                    "since": since,
                    "until": until,
                    "window_days": window_days,
                }
            ),
        )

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
        ontology_kind: str = "skill_area",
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
                    "ontology_kind": ontology_kind,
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
        ontology_kind: str = "skill_area",
        target_ontology_version: Optional[str] = None,
    ) -> dict[str, Any]:
        return self._get_json(
            "/v1/recertification/published-ontology-impact",
            _without_none(
                {
                    "ontology_kind": ontology_kind,
                    "publication_urn": publication_urn,
                    "validation_report_artifact_urn": validation_report_artifact_urn,
                    "target_ontology_version": target_ontology_version,
                }
            ),
        )

    def get_latest_published_ontology_impact(
        self,
        *,
        ontology_kind: Optional[str] = None,
        target_ontology_version: Optional[str] = None,
        entity_type: Optional[str] = None,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
    ) -> dict[str, Any]:
        """Read-only corpus-wide latest strict validation-report selection."""
        if ontology_kind is not None and ontology_kind not in (
            "skill_area",
            "registry_shape",
        ):
            raise RegistryClientError(
                "ontology_kind must be one of: skill_area, registry_shape.", 400
            )
        if target_ontology_version is not None and (
            not isinstance(target_ontology_version, str)
            or len(target_ontology_version) < 1
            or len(target_ontology_version) > 200
        ):
            raise RegistryClientError(
                "target_ontology_version must be a string between 1 and 200 characters.",
                400,
            )
        if entity_type is not None and entity_type not in ("skill", "agent", "all"):
            raise RegistryClientError(
                "entity_type must be one of: skill, agent, all.", 400
            )
        if limit is not None and (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or limit < 1
            or limit > 200
        ):
            raise RegistryClientError("limit must be an integer between 1 and 200.", 400)
        if offset is not None and (
            not isinstance(offset, int)
            or isinstance(offset, bool)
            or offset < 0
            or offset > 100_000
        ):
            raise RegistryClientError(
                "offset must be an integer between 0 and 100000.", 400
            )
        return self._get_json(
            "/v1/recertification/published-ontology-impact/latest",
            _without_none(
                {
                    "ontology_kind": ontology_kind,
                    "target_ontology_version": target_ontology_version,
                    "entity_type": entity_type,
                    "limit": limit,
                    "offset": offset,
                }
            ),
        )

    # ---- Recertification queue + revalidation jobs (read-only) ----

    def get_recertification_queue(
        self,
        *,
        state: Optional[str] = None,
        entity_type: Optional[str] = None,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
    ) -> dict[str, Any]:
        """Read the recertification queue derived on read from freshness."""
        return self._get_json(
            "/v1/recertification/queue",
            _without_none(
                {
                    "state": state,
                    "entity_type": entity_type,
                    "limit": limit,
                    "offset": offset,
                }
            ),
        )

    def list_revalidation_jobs(self) -> dict[str, Any]:
        """List durable scheduled revalidation job records (read-only)."""
        return self._get_json("/v1/revalidation-jobs")

    def get_revalidation_job(self, job_id: str) -> dict[str, Any]:
        """Inspect one durable scheduled revalidation job (read-only)."""
        return self._get_json(f"/v1/revalidation-jobs/{_segment(job_id)}")

    # ---- TUF metadata (read-only) ----

    def get_tuf_status(self, repository_id: str) -> dict[str, Any]:
        """Read current TUF metadata details and validity posture."""
        return self._get_json(
            f"/v1/tuf/repositories/{_segment(repository_id)}/status"
        )

    def renew_tuf_timestamp(
        self,
        repository_id: str,
        *,
        min_remaining_seconds: Optional[int] = None,
        lifetime_seconds: Optional[int] = None,
    ) -> dict[str, Any]:
        """Request online timestamp renewal through the management-plane route."""
        if not isinstance(repository_id, str) or not _TUF_REPOSITORY_ID_PATTERN.fullmatch(
            repository_id
        ):
            raise RegistryClientError(
                "TUF repository ID must be 3-63 lowercase letters, digits, or dashes "
                "and start with a letter.",
                400,
            )
        if min_remaining_seconds is not None and (
            isinstance(min_remaining_seconds, bool)
            or not isinstance(min_remaining_seconds, int)
            or min_remaining_seconds < 0
            or min_remaining_seconds > 31_536_000
        ):
            raise RegistryClientError(
                "min_remaining_seconds must be an integer between 0 and 31536000.",
                400,
            )
        if lifetime_seconds is not None and (
            isinstance(lifetime_seconds, bool)
            or not isinstance(lifetime_seconds, int)
            or lifetime_seconds < 1
            or lifetime_seconds > 31_536_000
        ):
            raise RegistryClientError(
                "lifetime_seconds must be an integer between 1 and 31536000.",
                400,
            )
        return self._post_json(
            f"/v1/tuf/repositories/{_segment(repository_id)}/timestamp/renew",
            _without_none(
                {
                    "min_remaining_seconds": min_remaining_seconds,
                    "lifetime_seconds": lifetime_seconds,
                }
            ),
        )

    def fetch_tuf_metadata(
        self,
        repository_id: str,
        *,
        role: str = "root",
        version: Optional[int] = None,
        role_name: Optional[str] = None,
    ) -> TufMetadataFetch:
        """Fetch exact TUF metadata bytes and re-hash them locally.

        ``digest_verified`` is true only when the response carries a matching
        ``Content-Digest`` header for the local SHA-256. The parsed document
        preserves the original envelope fields for inspection or independent
        verification.
        """
        path = self._tuf_metadata_path(repository_id, role, version, role_name)
        content, content_digest = self._get_bytes(
            path,
            accept="application/json",
            fallback="TUF metadata fetch failed",
        )
        try:
            document = json.loads(content.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RegistryClientError(
                "TUF metadata response is not a valid JSON object.", 502
            ) from error
        if not isinstance(document, dict):
            raise RegistryClientError(
                "TUF metadata response is not a valid JSON object.", 502
            )
        digest = sha256_hex(content)
        return TufMetadataFetch(
            repository_id=repository_id,
            role=role,
            content=content,
            document=document,
            sha256=digest,
            digest_verified=_required_content_digest_matches(content_digest, digest),
            content_digest=content_digest,
            role_name=role_name,
        )

    def get_tuf_metadata(
        self,
        repository_id: str,
        *,
        role: str = "root",
        version: Optional[int] = None,
        role_name: Optional[str] = None,
    ) -> dict[str, Any]:
        """Read digest-verified TUF metadata as a parsed JSON document.

        Raises ``RegistryClientError`` when the response does not carry a
        matching ``Content-Digest`` header for the exact bytes.
        """
        fetched = self.fetch_tuf_metadata(
            repository_id, role=role, version=version, role_name=role_name
        )
        if not fetched.digest_verified:
            raise RegistryClientError(
                "TUF metadata response failed Content-Digest verification.", 502
            )
        return fetched.document

    def fetch_tuf_target_content(
        self, repository_id: str, target_path: str
    ) -> TufTargetContentFetch:
        """Fetch exact signed target bytes and re-hash them locally.

        ``digest_verified`` requires a matching ``Content-Digest`` header for
        the local SHA-256.
        """
        path = (
            f"/v1/tuf/repositories/{_segment(repository_id)}/target-content/"
            f"{_segment(target_path)}"
        )
        content, content_digest = self._get_bytes(
            path,
            accept="application/json",
            fallback="TUF target fetch failed",
        )
        digest = sha256_hex(content)
        return TufTargetContentFetch(
            repository_id=repository_id,
            target_path=target_path,
            content=content,
            sha256=digest,
            digest_verified=_required_content_digest_matches(content_digest, digest),
            content_digest=content_digest,
        )

    def verify_tuf_target(
        self, repository_id: str, target_path: str
    ) -> dict[str, Any]:
        """Read the opt-in TUF target publication/artifact verdict."""
        return self._get_json(
            f"/v1/tuf/repositories/{_segment(repository_id)}/verify/"
            f"{_segment(target_path)}"
        )

    # ---- TUF client-state custody (authenticated, per-principal) ----

    def get_tuf_client_state(self, repository_id: str) -> dict[str, Any]:
        """Read the caller's latest TUF client-state custody record."""
        return self._get_json(f"/v1/tuf-client-state/{_segment(repository_id)}")

    def put_tuf_client_state(
        self,
        repository_id: str,
        state: Mapping[str, Any],
        *,
        expected_revision: Optional[int] = None,
    ) -> dict[str, Any]:
        """Create or replace the caller's TUF client state at a revision."""
        if not isinstance(state, Mapping):
            raise RegistryClientError("TUF client state must be an object.", 400)
        if expected_revision is not None and (
            isinstance(expected_revision, bool)
            or not isinstance(expected_revision, int)
            or expected_revision <= 0
            or expected_revision > 2_147_483_647
        ):
            raise RegistryClientError("expected_revision must be a positive integer.", 400)
        payload: dict[str, Any] = {"state": dict(state)}
        if expected_revision is not None:
            payload["expected_revision"] = expected_revision
        return self._request_json(
            "PUT",
            f"/v1/tuf-client-state/{_segment(repository_id)}",
            payload=payload,
        )

    def delete_tuf_client_state(
        self,
        repository_id: str,
        *,
        expected_revision: int,
    ) -> dict[str, Any]:
        """Clear the caller's TUF client-state pointer at the expected revision."""
        if (
            isinstance(expected_revision, bool)
            or not isinstance(expected_revision, int)
            or expected_revision <= 0
            or expected_revision > 2_147_483_647
        ):
            raise RegistryClientError("expected_revision must be a positive integer.", 400)
        return self._request_json(
            "DELETE",
            f"/v1/tuf-client-state/{_segment(repository_id)}",
            params={"expected_revision": expected_revision},
        )

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: Optional[Mapping[str, Any]] = None,
        params: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        if params:
            url = f"{url}?{urllib.parse.urlencode(params)}"
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(url, data=data, method=method)
        request.add_header("accept", "application/json")
        if data is not None:
            request.add_header("content-type", "application/json")
        if self._api_token:
            request.add_header("authorization", f"Bearer {self._api_token}")
        for key, value in self._headers.items():
            request.add_header(key, value)
        try:
            with self._opener(request) as response:
                response_payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            raise _http_error(error, "Registry request failed") from error
        if not isinstance(response_payload, dict):
            raise RegistryClientError("Registry response was not a JSON object.", 502)
        return response_payload

    def _tuf_metadata_path(
        self,
        repository_id: str,
        role: str,
        version: Optional[int],
        role_name: Optional[str] = None,
    ) -> str:
        if role not in ("root", "targets", "snapshot", "timestamp", "mirrors"):
            raise RegistryClientError(
                "TUF role must be 'root', 'targets', 'snapshot', 'timestamp', or 'mirrors'.",
                400,
            )
        if role_name is not None:
            if role != "targets":
                raise RegistryClientError(
                    "TUF delegated role_name requires role targets.", 400
                )
            if (
                not isinstance(role_name, str)
                or re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", role_name) is None
                or role_name in ("root", "targets", "snapshot", "timestamp", "mirrors")
            ):
                raise RegistryClientError(
                    "TUF role_name must be a valid delegated role name.", 400
                )
        if role_name is not None:
            path = (
                f"/v1/tuf/repositories/{_segment(repository_id)}/delegated/"
                f"{_segment(role_name)}"
            )
        else:
            path = f"/v1/tuf/repositories/{_segment(repository_id)}/{role}"
        if version is not None:
            if (
                isinstance(version, bool)
                or not isinstance(version, int)
                or version <= 0
                or version > 2_147_483_647
            ):
                raise RegistryClientError(
                    "TUF metadata version must be a positive 32-bit integer.", 400
                )
            path = f"{path}/{version}"
        return path

    def _get_bytes(
        self,
        path: str,
        *,
        accept: str,
        fallback: str,
    ) -> tuple[bytes, Optional[str]]:
        request = urllib.request.Request(f"{self.base_url}{path}", method="GET")
        request.add_header("accept", accept)
        if self._api_token:
            request.add_header("authorization", f"Bearer {self._api_token}")
        for key, value in self._headers.items():
            request.add_header(key, value)
        try:
            with self._opener(request) as response:
                return response.read(), response.headers.get("content-digest")
        except urllib.error.HTTPError as error:
            raise _http_error(error, fallback) from error

    def _post_json(
        self,
        path: str,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
        )
        request.add_header("accept", "application/json")
        request.add_header("content-type", "application/json")
        if self._api_token:
            request.add_header("authorization", f"Bearer {self._api_token}")
        for key, value in self._headers.items():
            request.add_header(key, value)
        try:
            with self._opener(request) as response:
                response_payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            raise _http_error(error, "Registry request failed") from error
        if not isinstance(response_payload, dict):
            raise RegistryClientError("Registry response was not a JSON object.", 502)
        return response_payload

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

    def get_artifact_retention(
        self,
        *,
        sha256: Optional[str] = None,
        artifact_urn: Optional[str] = None,
    ) -> dict[str, Any]:
        """Read the WORM immutability report for one artifact."""
        digest = sha256 if sha256 is not None else (parse_artifact_sha256(artifact_urn) if artifact_urn else None)
        if not digest or not _SHA256_PATTERN.match(digest):
            raise RegistryClientError("A sha256 or artifact_urn is required.", 400)
        return self._get_json(f"/v1/artifacts/{_segment(digest)}/retention")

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
        content, content_digest = self._get_bytes(
            f"/v1/artifacts/{digest}",
            accept="*/*",
            fallback="Artifact fetch failed",
        )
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


def _webhook_subscription_segment(subscription_id: str) -> str:
    if (
        not isinstance(subscription_id, str)
        or len(subscription_id) < 1
        or len(subscription_id) > 64
    ):
        raise RegistryClientError(
            "subscription_id must be a string between 1 and 64 characters.", 400
        )
    return _segment(subscription_id)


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
