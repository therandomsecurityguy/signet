"""Offline verification of Signet TUF-style root, targets, and mirrors metadata.

Mirrors the registry core and the TypeScript SDK's ``verifyTufRootMetadata`` /
``verifyTufTargetsMetadata`` / ``verifyTufMirrorsMetadata`` semantics without
network access. The bounded
``signet-root-targets-v1`` parser enforces strict JSON/UTF-8, RFC 8785 JCS
over the signed member, canonical key IDs and signatures, Ed25519/Ed448/P-256/P-384/RSA-PSS/ML-DSA-44/65/87
threshold verification, expiry, root binding, and version progression.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import math
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Mapping, Optional, Sequence, Union
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, mldsa, padding, rsa

BytesLike = Union[str, bytes]

TUF_PROFILE = "signet-root-targets-v1"
TUF_SPEC_VERSION = "1.0.37"
TUF_METADATA_LIMITS = {
    "max_document_bytes": 1024 * 1024,
    "max_depth": 32,
    "max_nodes": 8192,
    "max_object_fields": 8192,
    "max_array_items": 2048,
    "max_json_string_characters": 16384,
    "max_keys": 64,
    "max_targets": 256,
    "max_signatures": 64,
    "max_target_hashes": 16,
    "max_target_artifact_digests": 64,
    "max_delegated_roles": 64,
    "max_delegation_depth": 8,
    "max_delegation_path_patterns": 64,
    "max_delegation_path_hash_prefixes": 64,
    "max_snapshot_meta_entries": 65,
    "max_mirrors": 64,
    "max_mirror_path_patterns": 64,
}
TUF_CLIENT_STATE_LIMITS = {
    "max_depth": 32,
    "max_nodes": 8192,
    "max_object_fields": 8192,
    "max_array_items": 2048,
    "max_json_string_characters": 8 * 1024 * 1024,
}

_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_CANONICAL_HEX_SIGNATURE = re.compile(r"^(?:[0-9a-f]{2}){1,4627}$")
_CANONICAL_HEX_DIGEST = re.compile(r"^(?:[0-9a-f]{2}){32,128}$")
_REPOSITORY_ID_PATTERN = re.compile(r"^[a-z][a-z0-9-]{2,62}$")
_TUF_TARGET_PATH_MAX_SEGMENTS = 16
_TUF_TARGET_PATH_MAX_LENGTH = 512
_TUF_TARGET_PATH_SEGMENT_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
_TUF_MIRROR_SELECTION_MAX_PATH_LENGTH = 600
_TUF_MIRROR_CONTENT_PATTERN_MAX_LENGTH = 600
_TUF_MIRROR_CONTENT_PATTERN_MAX_SEGMENTS = 16
_DELEGATED_ROLE_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_DELEGATION_PATH_SEGMENT_PATTERN = re.compile(r"^[A-Za-z0-9*?][A-Za-z0-9._*?-]{0,199}$")
_DELEGATION_PATH_HASH_PREFIX = re.compile(r"^[0-9a-f]{1,64}$")
_TOP_LEVEL_ROLES = ("root", "targets", "snapshot", "timestamp", "mirrors")
_PUBLICATION_URN_PATTERN = re.compile(r"^urn:sg:(skill|agent)-version:(.+)@v([1-9][0-9]*)$")
_EXPIRY_PATTERN = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$"
)
_CANONICAL_HEX = re.compile(r"^[0-9a-f]+$")
_PEM_PATTERN = re.compile(
    r"-----BEGIN PUBLIC KEY-----\n(?:[A-Za-z0-9+/=]{1,64}\n)+-----END PUBLIC KEY-----\n?"
)
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_ED448_SPKI_PREFIX = bytes.fromhex("3043300506032b6571033a00")
_ED448_PUBLIC_BYTES = 57
_ED448_PUBLIC_HEX_LENGTH = _ED448_PUBLIC_BYTES * 2
_ED448_SIGNATURE_BYTES = 114
_P256_CURVE_NAME = "secp256r1"
_P384_CURVE_NAME = "secp384r1"
_P256_SIGNATURE_MAX_BYTES = 72
_P384_SIGNATURE_MAX_BYTES = 104
_MLDSA44_SIGNATURE_BYTES = 2420
_MLDSA65_SIGNATURE_BYTES = 3309
_MLDSA87_SIGNATURE_BYTES = 4627
_MAX_SIGNATURE_BYTES = _MLDSA87_SIGNATURE_BYTES
_MIN_RSA_MODULUS_BITS = 2048
_MAX_RSA_MODULUS_BITS = 8192
_P256_SIGNATURE_MAX_INTEGER_BYTES = 33
_P384_SIGNATURE_MAX_INTEGER_BYTES = 49
_MLDSA_KEY_TYPES = ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87")
_MLDSA_SIGNATURE_BY_KEYTYPE = {
    "ml-dsa-44": _MLDSA44_SIGNATURE_BYTES,
    "ml-dsa-65": _MLDSA65_SIGNATURE_BYTES,
    "ml-dsa-87": _MLDSA87_SIGNATURE_BYTES,
}
_MLDSA_PUBLIC_KEY_CLASSES = {
    "ml-dsa-44": mldsa.MLDSA44PublicKey,
    "ml-dsa-65": mldsa.MLDSA65PublicKey,
    "ml-dsa-87": mldsa.MLDSA87PublicKey,
}
_TAP21_MLDSA_SCHEMES = {
    "ml-dsa-44/1": "ml-dsa-44",
    "ml-dsa-65/1": "ml-dsa-65",
    "ml-dsa-87/1": "ml-dsa-87",
}
_MAX_SAFE_INTEGER = 9007199254740991
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_WINDOWS_RESERVED_TARGET_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{index}" for index in range(1, 10)),
    *(f"LPT{index}" for index in range(1, 10)),
}


class _TufError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _fail(code: str, message: str) -> None:
    raise _TufError(code, message)


@dataclass(frozen=True)
class TufSignatureVerdict:
    keyid: str
    status: str
    reason: Optional[str] = None


@dataclass(frozen=True)
class TufRootChecks:
    sha256_matches: Optional[bool]
    root_threshold_verified: bool
    old_root_threshold_verified: Optional[bool]
    version_progression_verified: Optional[bool]
    expiry_progression_verified: Optional[bool]
    not_expired: bool
    consistent_snapshot_preserved: Optional[bool] = None


@dataclass(frozen=True)
class TufTargetsChecks:
    root_sha256_matches: bool
    root_threshold_verified: bool
    root_not_expired: bool
    targets_threshold_verified: bool
    root_binding_verified: bool
    targets_expiry_within_root: bool
    not_expired: bool
    version_progression_verified: Optional[bool]
    snapshot_threshold_verified: Optional[bool] = None
    snapshot_root_binding_verified: Optional[bool] = None
    snapshot_targets_binding_verified: Optional[bool] = None
    snapshot_not_expired: Optional[bool] = None
    snapshot_expiry_within_root: Optional[bool] = None
    snapshot_version_progression_verified: Optional[bool] = None
    timestamp_threshold_verified: Optional[bool] = None
    timestamp_root_binding_verified: Optional[bool] = None
    timestamp_snapshot_binding_verified: Optional[bool] = None
    timestamp_not_expired: Optional[bool] = None
    timestamp_expiry_within_root: Optional[bool] = None
    timestamp_expiry_within_snapshot: Optional[bool] = None
    timestamp_version_progression_verified: Optional[bool] = None
    delegated_roles_verified: Optional[bool] = None
    delegated_version_progression_verified: Optional[bool] = None


@dataclass(frozen=True)
class TufRootVerification:
    valid: bool
    role: str
    reason: str
    document_sha256: str
    checks: TufRootChecks
    message: Optional[str] = None
    repository_id: Optional[str] = None
    version: Optional[int] = None
    signed_sha256: Optional[str] = None
    expires: Optional[str] = None
    threshold: Optional[int] = None
    valid_signature_count: Optional[int] = None
    signature_checks: Sequence[TufSignatureVerdict] = ()
    consistent_snapshot: bool = False


@dataclass(frozen=True)
class TufMirrorsChecks:
    root_sha256_matches: bool
    root_threshold_verified: bool
    root_not_expired: bool
    mirrors_role_configured: bool
    mirrors_threshold_verified: bool
    root_binding_verified: bool
    mirrors_expiry_within_root: bool
    not_expired: bool
    version_progression_verified: Optional[bool] = None


@dataclass(frozen=True)
class TufMirrorsVerification:
    valid: bool
    role: str
    reason: str
    root_sha256: str
    document_sha256: str
    checks: TufMirrorsChecks
    message: Optional[str] = None
    repository_id: Optional[str] = None
    version: Optional[int] = None
    root_version: Optional[int] = None
    signed_sha256: Optional[str] = None
    expires: Optional[str] = None
    threshold: Optional[int] = None
    valid_signature_count: Optional[int] = None
    signature_checks: Sequence[TufSignatureVerdict] = ()
    mirror_count: Optional[int] = None


@dataclass(frozen=True)
class TufSnapshotChecks:
    root_sha256_matches: bool
    root_threshold_verified: bool
    root_not_expired: bool
    snapshot_role_configured: bool
    snapshot_threshold_verified: bool
    root_binding_verified: bool
    snapshot_expiry_within_root: bool
    not_expired: bool
    version_progression_verified: Optional[bool] = None
    targets_binding_verified: Optional[bool] = None
    delegated_bindings_verified: Optional[bool] = None


@dataclass(frozen=True)
class TufSnapshotVerification:
    valid: bool
    role: str
    reason: str
    root_sha256: str
    document_sha256: str
    checks: TufSnapshotChecks
    message: Optional[str] = None
    repository_id: Optional[str] = None
    version: Optional[int] = None
    root_version: Optional[int] = None
    signed_sha256: Optional[str] = None
    expires: Optional[str] = None
    threshold: Optional[int] = None
    valid_signature_count: Optional[int] = None
    signature_checks: Sequence[TufSignatureVerdict] = ()


@dataclass(frozen=True)
class TufTimestampChecks:
    root_sha256_matches: bool
    root_threshold_verified: bool
    root_not_expired: bool
    timestamp_role_configured: bool
    timestamp_threshold_verified: bool
    root_binding_verified: bool
    timestamp_expiry_within_root: bool
    timestamp_expiry_within_snapshot: Optional[bool] = None
    snapshot_binding_verified: Optional[bool] = None
    not_expired: bool = False
    version_progression_verified: Optional[bool] = None


@dataclass(frozen=True)
class TufTimestampVerification:
    valid: bool
    role: str
    reason: str
    root_sha256: str
    document_sha256: str
    checks: TufTimestampChecks
    message: Optional[str] = None
    repository_id: Optional[str] = None
    version: Optional[int] = None
    root_version: Optional[int] = None
    signed_sha256: Optional[str] = None
    expires: Optional[str] = None
    threshold: Optional[int] = None
    valid_signature_count: Optional[int] = None
    signature_checks: Sequence[TufSignatureVerdict] = ()


@dataclass(frozen=True)
class TufMirrorCandidate:
    mirror_index: int
    urlbase: str
    path_prefix: str
    url: str
    matched_pattern: str
    custom: Optional[dict[str, Any]] = None


@dataclass(frozen=True)
class TufMirrorSelectionResult:
    valid: bool
    role: str
    reason: str
    kind: str
    path: str
    root_sha256: str
    document_sha256: str
    checks: TufMirrorsChecks
    candidates: Sequence[TufMirrorCandidate] = ()
    message: Optional[str] = None
    repository_id: Optional[str] = None
    version: Optional[int] = None
    root_version: Optional[int] = None
    signed_sha256: Optional[str] = None
    expires: Optional[str] = None
    threshold: Optional[int] = None
    valid_signature_count: Optional[int] = None
    signature_checks: Sequence[TufSignatureVerdict] = ()
    mirror_count: Optional[int] = None


@dataclass(frozen=True)
class TufMirrorFetchAttempt:
    mirror_index: int
    url: str
    reason: str
    http_status: Optional[int] = None
    message: Optional[str] = None


@dataclass(frozen=True)
class TufMirrorFetchResult:
    valid: bool
    role: str
    reason: str
    kind: str
    path: str
    root_sha256: str
    document_sha256: str
    checks: TufMirrorsChecks
    candidates: Sequence[TufMirrorCandidate] = ()
    attempts: Sequence[TufMirrorFetchAttempt] = ()
    fetched: bool = False
    message: Optional[str] = None
    repository_id: Optional[str] = None
    version: Optional[int] = None
    root_version: Optional[int] = None
    signed_sha256: Optional[str] = None
    expires: Optional[str] = None
    threshold: Optional[int] = None
    valid_signature_count: Optional[int] = None
    signature_checks: Sequence[TufSignatureVerdict] = ()
    mirror_count: Optional[int] = None
    url: Optional[str] = None
    sha256: Optional[str] = None
    length: Optional[int] = None
    bytes: bytes = b""


@dataclass(frozen=True)
class TufSyncedMetadataDocument:
    path: str
    url: str
    sha256: str
    length: int
    attempts: Sequence[TufMirrorFetchAttempt]
    bytes: bytes


@dataclass(frozen=True)
class TufMetadataSyncResult:
    valid: bool
    reason: str
    root_sha256: str
    attempts: Sequence[TufMirrorFetchAttempt] = ()
    message: Optional[str] = None
    root_version: Optional[int] = None
    repository_id: Optional[str] = None
    consistent_snapshot: Optional[bool] = None
    failed_path: Optional[str] = None
    timestamp: Optional[TufSyncedMetadataDocument] = None
    snapshot: Optional[TufSyncedMetadataDocument] = None
    targets: Optional[TufSyncedMetadataDocument] = None
    delegated: Optional[Mapping[str, TufSyncedMetadataDocument]] = None
    verification: Optional[TufTargetsVerification] = None


@dataclass(frozen=True)
class TufVerifiedTargetResult:
    valid: bool
    reason: str
    root_sha256: str
    target_path: str
    attempts: Sequence[TufMirrorFetchAttempt] = ()
    message: Optional[str] = None
    root_version: Optional[int] = None
    repository_id: Optional[str] = None
    consistent_snapshot: Optional[bool] = None
    targets_role: Optional[str] = None
    targets_version: Optional[int] = None
    target_sha256: Optional[str] = None
    length: Optional[int] = None
    failed_path: Optional[str] = None
    document: Optional[TufSyncedMetadataDocument] = None
    metadata: Optional[TufMetadataSyncResult] = None



@dataclass(frozen=True)
class TufVerifiedTargetEntry:
    target_path: str
    valid: bool
    reason: str
    attempts: Sequence[TufMirrorFetchAttempt] = ()
    message: Optional[str] = None
    targets_role: Optional[str] = None
    targets_version: Optional[int] = None
    target_sha256: Optional[str] = None
    length: Optional[int] = None
    failed_path: Optional[str] = None
    document: Optional[TufSyncedMetadataDocument] = None


@dataclass(frozen=True)
class TufVerifiedTargetsResult:
    valid: bool
    reason: str
    root_sha256: str
    target_paths: Sequence[str] = ()
    targets: Sequence[TufVerifiedTargetEntry] = ()
    attempts: Sequence[TufMirrorFetchAttempt] = ()
    message: Optional[str] = None
    root_version: Optional[int] = None
    repository_id: Optional[str] = None
    consistent_snapshot: Optional[bool] = None
    failed_path: Optional[str] = None
    failed_target_path: Optional[str] = None
    metadata: Optional[TufMetadataSyncResult] = None


class TufClientStateError(ValueError):
    """Raised when a persisted TUF client state document is invalid."""

    code = "TUF_CLIENT_STATE_INVALID"

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


@dataclass(frozen=True)
class TufClientStateEntry:
    version: int
    sha256: str
    length: int
    expires: str
    text: str


@dataclass(frozen=True)
class TufClientState:
    state_version: int
    repository_id: str
    root_sha256: str
    root_version: int
    consistent_snapshot: bool
    targets: TufClientStateEntry
    timestamp: Optional[TufClientStateEntry] = None
    snapshot: Optional[TufClientStateEntry] = None
    delegated: Optional[Mapping[str, TufClientStateEntry]] = None


class TufInstallStateError(ValueError):
    """Raised when a persisted TUF install state document is invalid."""

    code = "TUF_INSTALL_STATE_INVALID"

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class TufInstallPruneError(ValueError):
    """Raised when a TUF install-state prune request is invalid."""

    code = "TUF_INSTALL_PRUNE_INVALID"

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


@dataclass(frozen=True)
class TufInstallStateTarget:
    sha256: str
    length: int
    targets_role: str
    targets_version: int
    root_sha256: str
    root_version: int


@dataclass(frozen=True)
class TufInstallState:
    state_version: int
    repository_id: str
    targets: Mapping[str, TufInstallStateTarget]



@dataclass(frozen=True)
class TufInstalledTargetVerdict:
    target_path: str
    valid: bool
    status: str
    reason: str
    expected_sha256: str
    expected_length: int
    targets_role: str
    targets_version: int
    root_sha256: str
    root_version: int
    message: Optional[str] = None
    actual_sha256: Optional[str] = None
    actual_length: Optional[int] = None


@dataclass(frozen=True)
class TufInstallStateVerificationResult:
    valid: bool
    reason: str
    checked: int
    verified: int
    failed: int
    missing: int
    targets: Sequence[TufInstalledTargetVerdict] = ()
    repository_id: Optional[str] = None
    message: Optional[str] = None


@dataclass(frozen=True)
class TufInstallStateRemovedTarget:
    target_path: str
    sha256: str
    length: int
    targets_role: str
    targets_version: int
    root_sha256: str
    root_version: int


@dataclass(frozen=True)
class TufInstallStatePruneResult:
    state: TufInstallState
    removed: Sequence[TufInstallStateRemovedTarget]
    remaining_target_paths: Sequence[str]


@dataclass(frozen=True)
class TufDelegatedRoleSummary:
    role_name: str
    document_sha256: str
    version: int
    expires: str
    threshold: int
    valid_signature_count: int
    signature_checks: Sequence[TufSignatureVerdict]
    targets_count: int


@dataclass(frozen=True)
class TufTargetsVerification:
    valid: bool
    role: str
    reason: str
    root_sha256: str
    document_sha256: str
    checks: TufTargetsChecks
    message: Optional[str] = None
    repository_id: Optional[str] = None
    version: Optional[int] = None
    root_version: Optional[int] = None
    signed_sha256: Optional[str] = None
    expires: Optional[str] = None
    threshold: Optional[int] = None
    valid_signature_count: Optional[int] = None
    signature_checks: Sequence[TufSignatureVerdict] = ()
    snapshot_document_sha256: Optional[str] = None
    snapshot_version: Optional[int] = None
    snapshot_signed_sha256: Optional[str] = None
    snapshot_expires: Optional[str] = None
    snapshot_threshold: Optional[int] = None
    snapshot_valid_signature_count: Optional[int] = None
    snapshot_signature_checks: Sequence[TufSignatureVerdict] = ()
    timestamp_document_sha256: Optional[str] = None
    timestamp_version: Optional[int] = None
    timestamp_signed_sha256: Optional[str] = None
    timestamp_expires: Optional[str] = None
    timestamp_threshold: Optional[int] = None
    timestamp_valid_signature_count: Optional[int] = None
    timestamp_signature_checks: Sequence[TufSignatureVerdict] = ()
    delegated_roles: Sequence[TufDelegatedRoleSummary] = ()


@dataclass(frozen=True)
class TufClientStateVerificationChecks:
    state_valid: bool
    root_sha256_matches_pin: bool
    state_root_sha256_matches: bool
    state_root_version_matches: bool
    state_repository_id_matches: bool
    state_consistent_snapshot_matches: bool
    metadata_verified: bool


@dataclass(frozen=True)
class TufClientStateVerification:
    valid: bool
    reason: str
    state_version: int
    repository_id: str
    root_sha256: str
    root_version: int
    consistent_snapshot: bool
    checks: TufClientStateVerificationChecks
    message: Optional[str] = None
    chain: Optional[TufTargetsVerification] = None


@dataclass(frozen=True)
class _ParsedMetadata:
    role: str
    envelope: dict[str, Any]
    signed: dict[str, Any]


@dataclass(frozen=True)
class _ParsedKeyMaterial:
    keyid: str
    standard_keyid: str
    material_id: str
    public_key: Any
    algorithm: str
    payload_mode: str


@dataclass(frozen=True)
class _ThresholdVerdict:
    role: str
    threshold: int
    valid_key_ids: tuple[str, ...]
    signatures: tuple[TufSignatureVerdict, ...]
    verified: bool


def _is_record(value: Any) -> bool:
    return isinstance(value, dict)


def _is_safe_integer(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        numeric = float(value)
    except (OverflowError, ValueError):
        return False
    if not math.isfinite(numeric):
        return False
    return numeric.is_integer() and abs(numeric) <= _MAX_SAFE_INTEGER


def _is_positive_safe_integer(value: Any) -> bool:
    return _is_safe_integer(value) and float(value) > 0


def _is_canonical_sha256(value: Any) -> bool:
    return isinstance(value, str) and _SHA256_HEX.fullmatch(value) is not None


def _sha256_hex(value: Union[str, bytes]) -> str:
    payload = value.encode("utf-8") if isinstance(value, str) else value
    return hashlib.sha256(payload).hexdigest()


def _to_bytes(value: BytesLike) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, str):
        try:
            return value.encode("utf-8")
        except UnicodeEncodeError as error:
            raise _TufError(
                "TUF_DOCUMENT_ENCODING_INVALID",
                "TUF metadata contains lossy UTF-8 text encoding.",
            ) from error
    _fail("TUF_DOCUMENT_INVALID", "TUF metadata must be bytes or UTF-8 text.")


def _decode_metadata_bytes(document: Any) -> str:
    if not isinstance(document, (bytes, bytearray)) or len(document) == 0:
        _fail("TUF_DOCUMENT_INVALID", "TUF metadata bytes must be nonempty.")
    if len(document) > TUF_METADATA_LIMITS["max_document_bytes"]:
        _fail(
            "TUF_DOCUMENT_TOO_LARGE",
            f"TUF metadata must not exceed {TUF_METADATA_LIMITS['max_document_bytes']} UTF-8 bytes.",
        )
    try:
        return bytes(document).decode("utf-8")
    except UnicodeDecodeError as error:
        raise _TufError(
            "TUF_DOCUMENT_ENCODING_INVALID",
            "TUF metadata is not valid UTF-8.",
        ) from error


def _js_number_to_string(value: Union[int, float]) -> str:
    if isinstance(value, bool):
        _fail("TUF_SIGNED_INVALID", "JCS cannot serialize boolean values as numbers.")
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        _fail("TUF_SIGNED_INVALID", "JCS cannot serialize non-finite numbers.")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    decimal_value = Decimal(repr(abs(value)))
    parts = decimal_value.as_tuple()
    digits = "".join(str(digit) for digit in parts.digits).lstrip("0") or "0"
    exponent = parts.exponent
    while len(digits) > 1 and digits.endswith("0"):
        digits = digits[:-1]
        exponent += 1
    k = len(digits)
    n = k + exponent
    if k <= n <= 21:
        rendered = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        rendered = f"{digits[:n]}.{digits[n:]}"
    elif -6 < n <= 0:
        rendered = f"0.{'0' * (-n)}{digits}"
    else:
        mantissa = digits[0] + (f".{digits[1:]}" if k > 1 else "")
        exp = n - 1
        rendered = f"{mantissa}e{'+' if exp >= 0 else '-'}{abs(exp)}"
    return sign + rendered


def _canonical_json(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _js_number_to_string(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, list):
        return "[" + ",".join(_canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        entries = []
        for key in sorted(value.keys(), key=lambda item: str(item).encode("utf-16-be")):
            entries.append(
                f"{json.dumps(str(key), ensure_ascii=False, separators=(',', ':'))}:"
                f"{_canonical_json(value[key])}"
            )
        return "{" + ",".join(entries) + "}"
    _fail("TUF_SIGNED_INVALID", f"JCS cannot serialize values of type {type(value).__name__}.")


def _compute_tuf_key_id(key: Any) -> str:
    return _sha256_hex(_canonical_json(key))


class _JsonNumber(float):
    """JSON number preserving whether its source token is a safe integer."""

    standard_integer: Optional[int]

    def __new__(cls, token: str) -> "_JsonNumber":
        number = float(token)
        if not math.isfinite(number):
            _fail("TUF_DOCUMENT_JSON_INVALID", "TUF metadata is not valid JSON.")
        instance = super().__new__(cls, number)
        if re.fullmatch(r"-?(?:0|[1-9][0-9]*)", token) is not None:
            integer = int(token)
            instance.standard_integer = (
                integer if abs(integer) <= _MAX_SAFE_INTEGER else None
            )
        else:
            instance.standard_integer = None
        return instance


def _standard_canonical_json(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, _JsonNumber):
        if value.standard_integer is None:
            _fail(
                "TUF_SIGNED_INVALID",
                "Standard canonical JSON only supports safe integer JSON tokens.",
            )
        return str(value.standard_integer)
    if isinstance(value, float):
        _fail(
            "TUF_SIGNED_INVALID",
            "Standard canonical JSON does not support floating-point numbers.",
        )
    if isinstance(value, int):
        if abs(value) > _MAX_SAFE_INTEGER:
            _fail(
                "TUF_SIGNED_INVALID",
                "Standard canonical JSON only supports safe integer numbers.",
            )
        return str(value)
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            _fail(
                "TUF_SIGNED_INVALID",
                "Standard canonical JSON cannot serialize unpaired surrogate code points.",
            )
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    if isinstance(value, list):
        return "[" + ",".join(_standard_canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                _fail("TUF_SIGNED_INVALID", "Standard canonical JSON keys must be strings.")
        entries = []
        for key in sorted(value):
            entries.append(
                f"{_standard_canonical_json(key)}:{_standard_canonical_json(value[key])}"
            )
        return "{" + ",".join(entries) + "}"
    _fail(
        "TUF_SIGNED_INVALID",
        f"Standard canonical JSON cannot serialize values of type {type(value).__name__}.",
    )


def _compute_standard_tuf_key_id(key: Any) -> str:
    if not isinstance(key, dict):
        _fail("TUF_KEY_INVALID", "TUF key must contain a keyval object.")
    canonical_key: dict[str, Any] = {}
    for field in ("keytype", "scheme", "keyval"):
        if field not in key:
            _fail("TUF_KEY_INVALID", "TUF key must contain keytype, scheme, and keyval.")
        canonical_key[field] = key[field]
    return _sha256_hex(_standard_canonical_json(canonical_key).encode("utf-8"))


def _strict_pairs(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _fail("TUF_DOCUMENT_DUPLICATE_KEY", f"Duplicate JSON key: {json.dumps(key)}.")
        result[key] = value
    return result


def _reject_constant(value: str) -> Any:
    _fail("TUF_DOCUMENT_JSON_INVALID", "TUF metadata is not valid JSON.")
    raise AssertionError(value)


def _parse_js_number(value: str) -> float:
    try:
        return _JsonNumber(value)
    except (OverflowError, ValueError) as error:
        raise _TufError("TUF_DOCUMENT_JSON_INVALID", "TUF metadata is not valid JSON.") from error


def _validate_string(
    value: str,
    max_characters: int = TUF_METADATA_LIMITS["max_json_string_characters"],
) -> None:
    try:
        utf16 = value.encode("utf-16-be")
    except UnicodeEncodeError as error:
        raise _TufError(
            "TUF_DOCUMENT_ENCODING_INVALID",
            "TUF JSON contains an unpaired Unicode surrogate.",
        ) from error
    if len(utf16) // 2 > max_characters:
        _fail(
            "TUF_DOCUMENT_LIMIT_EXCEEDED",
            "TUF metadata contains an excessively long JSON string.",
        )


def _validate_json_limits(
    value: Any,
    depth: int,
    state: dict[str, int],
    limits: Optional[dict[str, int]] = None,
) -> None:
    active_limits = limits if limits is not None else TUF_METADATA_LIMITS
    state["nodes"] += 1
    if state["nodes"] > active_limits["max_nodes"]:
        _fail("TUF_DOCUMENT_LIMIT_EXCEEDED", "TUF metadata exceeds the JSON value count limit.")
    if depth > active_limits["max_depth"]:
        _fail("TUF_DOCUMENT_DEPTH_EXCEEDED", "TUF metadata exceeds the JSON nesting depth limit.")
    if isinstance(value, dict):
        state["object_fields"] += len(value)
        if state["object_fields"] > active_limits["max_object_fields"]:
            _fail(
                "TUF_DOCUMENT_LIMIT_EXCEEDED",
                "TUF metadata exceeds the JSON object field count limit.",
            )
        for key, child in value.items():
            if isinstance(key, str):
                _validate_string(key, active_limits["max_json_string_characters"])
            _validate_json_limits(child, depth + 1, state, active_limits)
    elif isinstance(value, list):
        state["array_items"] += len(value)
        if state["array_items"] > active_limits["max_array_items"]:
            _fail("TUF_DOCUMENT_LIMIT_EXCEEDED", "TUF metadata exceeds the JSON array item limit.")
        for item in value:
            _validate_json_limits(item, depth + 1, state, active_limits)
    elif isinstance(value, str):
        _validate_string(value, active_limits["max_json_string_characters"])
    elif value is None or isinstance(value, bool):
        return
    elif isinstance(value, (int, float)):
        try:
            finite = math.isfinite(float(value))
        except (OverflowError, ValueError):
            finite = False
        if not finite:
            _fail("TUF_DOCUMENT_JSON_INVALID", "TUF metadata is not valid JSON.")
    else:
        _fail("TUF_DOCUMENT_JSON_INVALID", "TUF metadata is not valid JSON.")


def _parse_strict_json(document: str) -> Any:
    try:
        parsed = json.loads(
            document,
            object_pairs_hook=_strict_pairs,
            parse_constant=_reject_constant,
            parse_int=_parse_js_number,
            parse_float=_parse_js_number,
        )
    except _TufError:
        raise
    except RecursionError as error:
        raise _TufError(
            "TUF_DOCUMENT_DEPTH_EXCEEDED",
            "TUF metadata exceeds the JSON nesting depth limit.",
        ) from error
    except (json.JSONDecodeError, ValueError) as error:
        raise _TufError(
            "TUF_DOCUMENT_JSON_INVALID",
            "TUF metadata is not valid JSON.",
        ) from error
    _validate_json_limits(parsed, 0, {"nodes": 0, "object_fields": 0, "array_items": 0})
    return parsed


def _parse_tuf_expiry(expires: Any) -> int:
    if not isinstance(expires, str):
        raise _invalid_expiry()
    match = _EXPIRY_PATTERN.fullmatch(expires)
    if not match:
        raise _invalid_expiry()
    year, month, day, hour, minute, second = (int(part) for part in match.groups())
    try:
        parsed = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError as error:
        raise _invalid_expiry() from error
    delta = parsed - _EPOCH
    return delta.days * 86_400_000 + delta.seconds * 1000


def _invalid_expiry(
    message: str = "TUF expiry must be a valid UTC timestamp in YYYY-MM-DDTHH:MM:SSZ format.",
) -> _TufError:
    return _TufError("TUF_EXPIRES_INVALID", message)


def _is_expired(expires: str, now_ms: float) -> bool:
    return now_ms >= _parse_tuf_expiry(expires)


def _resolve_now_ms(now: Any) -> float:
    if now is None:
        return time.time() * 1000.0
    if isinstance(now, bool):
        raise _invalid_expiry("The current time is invalid.")
    if isinstance(now, datetime):
        try:
            value = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
            delta = value.astimezone(timezone.utc) - _EPOCH
            return delta.days * 86_400_000 + delta.seconds * 1000 + delta.microseconds / 1000
        except (OverflowError, ValueError, OSError) as error:
            raise _invalid_expiry("The current time is invalid.") from error
    if isinstance(now, str):
        return float(_parse_tuf_expiry(now))
    if isinstance(now, (int, float)):
        try:
            value = float(now)
        except OverflowError as error:
            raise _invalid_expiry("The current time is invalid.") from error
        if not math.isfinite(value):
            raise _invalid_expiry("The current time is invalid.")
        return value
    raise _invalid_expiry("The current time is invalid.")


def _parse_canonical_spki_pem(public: Any, label: str) -> tuple[str, bytes]:
    if not isinstance(public, str):
        _fail("TUF_KEY_PUBLIC_INVALID", f"{label} public keys must be SPKI PEM strings.")
    pem = public.replace("\r\n", "\n")
    if _PEM_PATTERN.fullmatch(pem) is None:
        _fail(
            "TUF_KEY_PUBLIC_INVALID",
            f"{label} public keys must contain exactly one SPKI PUBLIC KEY PEM block.",
        )
    der_base64 = (
        pem.replace("-----BEGIN PUBLIC KEY-----\n", "")
        .replace("-----END PUBLIC KEY-----", "")
        .replace("\n", "")
    )
    try:
        der = base64.b64decode(der_base64, validate=True)
    except Exception as error:
        raise _TufError(
            "TUF_KEY_PUBLIC_INVALID",
            f"{label} public key PEM does not contain canonical base64.",
        ) from error
    if base64.b64encode(der).decode("ascii") != der_base64:
        _fail(
            "TUF_KEY_PUBLIC_INVALID",
            f"{label} public key PEM does not contain canonical base64.",
        )
    return pem, der


def _choose_public_key(key: Any, keytype: str, scheme: str, public: Any) -> Any:
    if keytype == "ed25519":
        if scheme != "ed25519":
            _fail("TUF_KEY_ALGORITHM_INVALID", "An Ed25519 TUF key must use the ed25519 scheme.")
        if not isinstance(public, str) or _SHA256_HEX.fullmatch(public) is None or len(public) != 64:
            _fail(
                "TUF_KEY_PUBLIC_INVALID",
                "Ed25519 public keys must be 32 bytes encoded as lowercase hex.",
            )
        try:
            return ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(public))
        except Exception as error:
            raise _TufError(
                "TUF_KEY_PUBLIC_INVALID",
                "Ed25519 public key material is invalid.",
            ) from error
    if keytype == "ed448":
        if scheme != "ed448":
            _fail("TUF_KEY_ALGORITHM_INVALID", "An Ed448 TUF key must use the ed448 scheme.")
        if not isinstance(public, str) or _CANONICAL_HEX.fullmatch(public) is None or len(public) != _ED448_PUBLIC_HEX_LENGTH:
            _fail(
                "TUF_KEY_PUBLIC_INVALID",
                "Ed448 public keys must be 57 bytes encoded as lowercase hex.",
            )
        try:
            return ed448.Ed448PublicKey.from_public_bytes(bytes.fromhex(public))
        except Exception as error:
            raise _TufError(
                "TUF_KEY_PUBLIC_INVALID",
                "Ed448 public key material is invalid.",
            ) from error
    if keytype == "ecdsa":
        if scheme == "ecdsa-sha2-nistp256":
            expected_curve = _P256_CURVE_NAME
        elif scheme == "ecdsa-sha2-nistp384":
            expected_curve = _P384_CURVE_NAME
        else:
            _fail(
                "TUF_KEY_ALGORITHM_INVALID",
                "An ECDSA TUF key must use the ecdsa-sha2-nistp256 or ecdsa-sha2-nistp384 scheme.",
            )
        pem, der = _parse_canonical_spki_pem(public, "ECDSA")
        try:
            public_key = serialization.load_pem_public_key(pem.encode("utf-8"))
            exported = public_key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            if (
                not isinstance(public_key, ec.EllipticCurvePublicKey)
                or public_key.curve.name != expected_curve
                or exported != der
            ):
                raise ValueError("curve or encoding does not match the declared scheme")
            return public_key
        except Exception as error:
            raise _TufError(
                "TUF_KEY_PUBLIC_INVALID",
                "ECDSA public key material must be a valid canonical P-256 or P-384 SPKI key matching the declared scheme.",
            ) from error
    if keytype == "rsa":
        if scheme != "rsassa-pss-sha256":
            _fail(
                "TUF_KEY_ALGORITHM_INVALID",
                "An RSA TUF key must use the rsassa-pss-sha256 scheme.",
            )
        pem, der = _parse_canonical_spki_pem(public, "RSA")
        try:
            public_key = serialization.load_pem_public_key(pem.encode("utf-8"))
            exported = public_key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            if (
                not isinstance(public_key, rsa.RSAPublicKey)
                or exported != der
                or public_key.key_size < _MIN_RSA_MODULUS_BITS
                or public_key.key_size > _MAX_RSA_MODULUS_BITS
            ):
                raise ValueError("not a canonical RSA key in the supported modulus range")
            return public_key
        except Exception as error:
            raise _TufError(
                "TUF_KEY_PUBLIC_INVALID",
                "RSA public key material must be a valid canonical 2048-8192 bit RSASSA-PSS SPKI key.",
            ) from error
    if keytype == "ml-dsa":
        mldsa_type = (
            _TAP21_MLDSA_SCHEMES.get(scheme) if isinstance(scheme, str) else None
        )
        if mldsa_type is None:
            _fail(
                "TUF_KEY_ALGORITHM_INVALID",
                "A TAP21 ml-dsa TUF key must use the ml-dsa-44/1, ml-dsa-65/1, or ml-dsa-87/1 scheme.",
            )
        label = mldsa_type.upper()
        pem, der = _parse_canonical_spki_pem(public, label)
        try:
            public_key = serialization.load_pem_public_key(pem.encode("utf-8"))
            exported = public_key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            key_class = _MLDSA_PUBLIC_KEY_CLASSES[mldsa_type]
            if not isinstance(public_key, key_class) or exported != der:
                raise ValueError(f"not a canonical {mldsa_type} public key")
            return public_key
        except Exception as error:
            raise _TufError(
                "TUF_KEY_PUBLIC_INVALID",
                f"{label} public key material must be a valid canonical {label} SPKI key.",
            ) from error
    if keytype in _MLDSA_KEY_TYPES:
        if scheme != keytype:
            _fail(
                "TUF_KEY_ALGORITHM_INVALID",
                f"An {keytype.upper()} TUF key must use the {keytype} scheme.",
            )
        label = keytype.upper()
        pem, der = _parse_canonical_spki_pem(public, label)
        try:
            public_key = serialization.load_pem_public_key(pem.encode("utf-8"))
            exported = public_key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            key_class = _MLDSA_PUBLIC_KEY_CLASSES[keytype]
            if not isinstance(public_key, key_class) or exported != der:
                raise ValueError(f"not a canonical {keytype} public key")
            return public_key
        except Exception as error:
            raise _TufError(
                "TUF_KEY_PUBLIC_INVALID",
                f"{label} public key material must be a valid canonical {label} SPKI key.",
            ) from error
    _fail(
        "TUF_KEY_ALGORITHM_INVALID",
        "Only Ed25519, Ed448, ECDSA P-256/P-384, RSA-PSS SHA-256, ML-DSA-44/65/87, and TAP21 ml-dsa-44/65/87/1 TUF keys are supported.",
    )


def _parse_tuf_key_material(key: Any) -> _ParsedKeyMaterial:
    if not _is_record(key) or not _is_record(key.get("keyval")):
        _fail("TUF_KEY_INVALID", "TUF key must contain a keyval object.")
    keytype = key.get("keytype")
    scheme = key.get("scheme")
    public = key["keyval"].get("public")
    public_key = _choose_public_key(key, keytype, scheme, public)
    der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if keytype == "ml-dsa":
        algorithm = _TAP21_MLDSA_SCHEMES[scheme]
        payload_mode = "tap21"
    else:
        algorithm = keytype
        payload_mode = "raw"
    return _ParsedKeyMaterial(
        keyid=_compute_tuf_key_id(key),
        standard_keyid=_compute_standard_tuf_key_id(key),
        material_id=_sha256_hex(der),
        public_key=public_key,
        algorithm=algorithm,
        payload_mode=payload_mode,
    )


def _decode_canonical_hex_signature(value: Any) -> bytes:
    if (
        not isinstance(value, str)
        or len(value) == 0
        or len(value) > _MAX_SIGNATURE_BYTES * 2
        or len(value) % 2 != 0
        or _CANONICAL_HEX.fullmatch(value) is None
    ):
        _fail(
            "TUF_SIGNATURE_INVALID",
            f"TUF signatures must be nonempty lowercase hex of at most {_MAX_SIGNATURE_BYTES} bytes.",
        )
    return bytes.fromhex(value)


def _assert_strict_ecdsa_der(
    signature: bytes,
    *,
    max_integer_bytes: int,
    max_signature_bytes: int,
) -> None:
    if len(signature) < 8 or len(signature) > max_signature_bytes:
        _fail("TUF_SIGNATURE_INVALID", "ECDSA signature must be canonical DER-encoded (r, s).")
    if signature[0] != 0x30 or signature[1] != len(signature) - 2:
        _fail("TUF_SIGNATURE_INVALID", "ECDSA signature must be canonical DER-encoded (r, s).")
    offset = 2
    for _ in range(2):
        if offset + 2 > len(signature) or signature[offset] != 0x02:
            _fail("TUF_SIGNATURE_INVALID", "ECDSA signature must be canonical DER-encoded (r, s).")
        length = signature[offset + 1]
        if length < 1 or length > max_integer_bytes or offset + 2 + length > len(signature):
            _fail("TUF_SIGNATURE_INVALID", "ECDSA signature must be canonical DER-encoded (r, s).")
        first = signature[offset + 2]
        second = signature[offset + 3] if offset + 3 < len(signature) else None
        if (first & 0x80) != 0 or (
            first == 0 and (length == 1 or second is None or (second & 0x80) == 0)
        ):
            _fail("TUF_SIGNATURE_INVALID", "ECDSA signature must be canonical DER-encoded (r, s).")
        offset += 2 + length
    if offset != len(signature):
        _fail("TUF_SIGNATURE_INVALID", "ECDSA signature must be canonical DER-encoded (r, s).")


def _decode_tuf_signature_for_key(key: Any, signature: Any) -> bytes:
    bytes_value = _decode_canonical_hex_signature(signature)
    if not isinstance(key, dict):
        _fail("TUF_KEY_INVALID", "TUF key must be an object.")
    if key.get("keytype") == "ed25519":
        if key.get("scheme") != "ed25519":
            _fail("TUF_KEY_ALGORITHM_INVALID", "Ed25519 key scheme mismatch.")
        if len(bytes_value) != 64:
            _fail("TUF_SIGNATURE_INVALID", "Ed25519 signatures must be exactly 64 bytes.")
        return bytes_value
    if key.get("keytype") == "ed448":
        if key.get("scheme") != "ed448":
            _fail("TUF_KEY_ALGORITHM_INVALID", "Ed448 key scheme mismatch.")
        if len(bytes_value) != _ED448_SIGNATURE_BYTES:
            _fail("TUF_SIGNATURE_INVALID", "Ed448 signatures must be exactly 114 bytes.")
        return bytes_value
    if key.get("keytype") == "ecdsa":
        scheme = key.get("scheme")
        if scheme == "ecdsa-sha2-nistp256":
            _assert_strict_ecdsa_der(
                bytes_value,
                max_integer_bytes=_P256_SIGNATURE_MAX_INTEGER_BYTES,
                max_signature_bytes=_P256_SIGNATURE_MAX_BYTES,
            )
            return bytes_value
        if scheme == "ecdsa-sha2-nistp384":
            _assert_strict_ecdsa_der(
                bytes_value,
                max_integer_bytes=_P384_SIGNATURE_MAX_INTEGER_BYTES,
                max_signature_bytes=_P384_SIGNATURE_MAX_BYTES,
            )
            return bytes_value
        _fail("TUF_KEY_ALGORITHM_INVALID", "ECDSA key scheme mismatch.")
    if key.get("keytype") == "rsa":
        if key.get("scheme") != "rsassa-pss-sha256":
            _fail("TUF_KEY_ALGORITHM_INVALID", "RSA key scheme mismatch.")
        material = _parse_tuf_key_material(key)
        signature_bytes = (material.public_key.key_size + 7) // 8
        if len(bytes_value) != signature_bytes:
            _fail(
                "TUF_SIGNATURE_INVALID",
                f"RSA-PSS signatures must be exactly {signature_bytes} bytes.",
            )
        return bytes_value
    keytype = key.get("keytype")
    if keytype == "ml-dsa":
        scheme = key.get("scheme")
        mldsa_type = (
            _TAP21_MLDSA_SCHEMES.get(scheme) if isinstance(scheme, str) else None
        )
        if mldsa_type is None:
            _fail("TUF_KEY_ALGORITHM_INVALID", "TAP21 ml-dsa key scheme mismatch.")
        expected_bytes = _MLDSA_SIGNATURE_BY_KEYTYPE[mldsa_type]
        if len(bytes_value) != expected_bytes:
            _fail(
                "TUF_SIGNATURE_INVALID",
                f"{mldsa_type.upper()} signatures must be exactly {expected_bytes} bytes.",
            )
        return bytes_value
    if keytype in _MLDSA_KEY_TYPES:
        if key.get("scheme") != keytype:
            _fail("TUF_KEY_ALGORITHM_INVALID", f"{keytype} key scheme mismatch.")
        expected_bytes = _MLDSA_SIGNATURE_BY_KEYTYPE[keytype]
        if len(bytes_value) != expected_bytes:
            _fail(
                "TUF_SIGNATURE_INVALID",
                f"{keytype.upper()} signatures must be exactly {expected_bytes} bytes.",
            )
        return bytes_value
    _fail("TUF_KEY_ALGORITHM_INVALID", "Signature key algorithm is unsupported.")


def _parse_role_authorization(
    role_definition: Any,
    keys: Mapping[str, Any],
) -> tuple[list[str], set[str], int]:
    if not _is_record(role_definition) or not isinstance(role_definition.get("keyids"), list):
        _fail("TUF_ROLE_DEFINITION_INVALID", "TUF role definition must contain a keyids array.")
    keyids_raw = role_definition["keyids"]
    if len(keyids_raw) == 0 or len(keyids_raw) > TUF_METADATA_LIMITS["max_keys"]:
        _fail(
            "TUF_ROLE_KEYS_INVALID",
            f"A TUF role must authorize between 1 and {TUF_METADATA_LIMITS['max_keys']} keys.",
        )
    threshold_raw = role_definition.get("threshold")
    if (
        not _is_safe_integer(threshold_raw)
        or float(threshold_raw) < 1
        or float(threshold_raw) > len(keyids_raw)
    ):
        _fail(
            "TUF_THRESHOLD_INVALID",
            "TUF role threshold must be a positive integer no greater than its key count.",
        )
    threshold = int(float(threshold_raw))
    keyid_set: set[str] = set()
    keyids: list[str] = []
    for keyid in keyids_raw:
        if not isinstance(keyid, str) or _SHA256_HEX.fullmatch(keyid) is None:
            _fail(
                "TUF_KEY_ID_INVALID",
                "TUF role key IDs must be canonical lowercase SHA-256 hex strings.",
            )
        if keyid in keyid_set:
            _fail("TUF_ROLE_KEY_DUPLICATE", f"Duplicate key ID in TUF role definition: {keyid}.")
        if keyid not in keys:
            _fail("TUF_ROLE_KEY_UNDEFINED", f"TUF role references an undefined key ID: {keyid}.")
        keyid_set.add(keyid)
        keyids.append(keyid)
    return keyids, keyid_set, threshold


def _validate_signature_envelope(value: Any) -> dict[str, Any]:
    if (
        not isinstance(value, dict)
        or not isinstance(value.get("keyid"), str)
        or not isinstance(value.get("sig"), str)
    ):
        _fail("TUF_SIGNATURE_INVALID", "TUF signature must contain keyid and sig strings.")
    if _SHA256_HEX.fullmatch(value["keyid"]) is None:
        _fail(
            "TUF_KEY_ID_INVALID",
            "TUF signature key IDs must be canonical lowercase SHA-256 hex strings.",
        )
    return value


def _verify_tuf_threshold(
    envelope: Any,
    signed: Any,
    role_definition: Any,
    role: str,
    keys: Optional[Mapping[str, Any]] = None,
    require_pqc: bool = True,
) -> _ThresholdVerdict:
    if not isinstance(require_pqc, bool):
        _fail("TUF_OPTION_INVALID", "require_pqc must be a boolean.")
    if role not in ("root", "targets", "snapshot", "timestamp", "mirrors"):
        _fail(
            "TUF_ROLE_INVALID",
            "TUF role must be root, targets, snapshot, timestamp, or mirrors.",
        )
    if (
        not _is_record(envelope)
        or not isinstance(envelope.get("signatures"), list)
        or not _is_record(signed)
    ):
        _fail("TUF_ENVELOPE_INVALID", "TUF envelope must contain signed data and a signatures array.")
    if envelope.get("signed") is not signed:
        _fail(
            "TUF_ENVELOPE_MISMATCH",
            "The envelope and signed argument refer to different metadata objects.",
        )
    if signed.get("_type") != role:
        _fail(
            "TUF_ROLE_MISMATCH",
            f"Expected {role} metadata, received {signed.get('_type')}.",
        )
    requested_keys = keys if keys is not None else (signed.get("keys") if role == "root" else None)
    if not _is_record(requested_keys):
        _fail(
            "TUF_KEYS_REQUIRED",
            "Root threshold verification requires its root key map."
            if role == "root"
            else f"{role} threshold verification requires the explicitly supplied trusted root key map.",
        )
    trusted_keys: Mapping[str, Any] = requested_keys
    signatures_raw = envelope["signatures"]
    if len(signatures_raw) > TUF_METADATA_LIMITS["max_signatures"]:
        _fail(
            "TUF_SIGNATURE_COUNT_EXCEEDED",
            f"At most {TUF_METADATA_LIMITS['max_signatures']} signatures are allowed.",
        )

    keyids, keyid_set, threshold = _parse_role_authorization(role_definition, trusted_keys)
    jcs_bytes = _canonical_json(signed).encode("utf-8")
    standard_bytes: Optional[bytes] = None
    try:
        candidate = _standard_canonical_json(signed).encode("utf-8")
        if candidate != jcs_bytes:
            standard_bytes = candidate
    except (_TufError, UnicodeEncodeError):
        standard_bytes = None
    signed_candidates = (
        [jcs_bytes] if standard_bytes is None else [jcs_bytes, standard_bytes]
    )
    material_by_keyid: dict[str, _ParsedKeyMaterial] = {}
    material_id_by_keyid: dict[str, str] = {}
    for keyid in keyids:
        material = _parse_tuf_key_material(trusted_keys[keyid])
        if material.keyid != keyid and material.standard_keyid != keyid:
            _fail(
                "TUF_KEY_ID_MISMATCH",
                f"TUF key ID does not match its complete canonical key object: {keyid}.",
            )
        if material.material_id in material_id_by_keyid:
            _fail(
                "TUF_ROLE_KEY_REUSE",
                "A TUF role cannot count multiple key IDs with identical public material toward its threshold.",
            )
        material_id_by_keyid[material.material_id] = keyid
        material_by_keyid[keyid] = material

    signatures: list[TufSignatureVerdict] = []
    valid_key_ids: list[str] = []
    pqc_valid_key_ids: list[str] = []
    seen_signature_ids: set[str] = set()
    def verify_bytes(
        selected_material: _ParsedKeyMaterial,
        signature_bytes: bytes,
        signed_bytes: bytes,
    ) -> None:
        if selected_material.algorithm in _MLDSA_KEY_TYPES:
            payload = signed_bytes
            if selected_material.payload_mode == "tap21":
                payload = (
                    b"tuf"
                    + bytes([1])
                    + hashlib.sha512(signed_bytes).digest()
                )
            selected_material.public_key.verify(signature_bytes, payload)
        elif selected_material.algorithm in ("ed25519", "ed448"):
            selected_material.public_key.verify(signature_bytes, signed_bytes)
        elif selected_material.algorithm == "rsa":
            selected_material.public_key.verify(
                signature_bytes,
                signed_bytes,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.DIGEST_LENGTH,
                ),
                hashes.SHA256(),
            )
        else:
            hash_algorithm = (
                hashes.SHA384()
                if selected_material.public_key.curve.name == _P384_CURVE_NAME
                else hashes.SHA256()
            )
            selected_material.public_key.verify(
                signature_bytes,
                signed_bytes,
                ec.ECDSA(hash_algorithm),
            )
    for signature in signatures_raw:
        parsed_signature = _validate_signature_envelope(signature)
        keyid = parsed_signature["keyid"]
        sig = parsed_signature["sig"]
        if keyid in seen_signature_ids:
            _fail("TUF_SIGNATURE_DUPLICATE", f"Duplicate TUF signature key ID: {keyid}.")
        seen_signature_ids.add(keyid)
        _decode_canonical_hex_signature(sig)
        material = material_by_keyid.get(keyid)
        if material is None:
            signatures.append(
                TufSignatureVerdict(
                    keyid=keyid,
                    status="unknown",
                    reason=(
                        "authorized_key_material_unavailable"
                        if keyid in keyid_set
                        else "keyid_not_authorized"
                    ),
                )
            )
            continue

        try:
            signature_bytes = _decode_tuf_signature_for_key(trusted_keys[keyid], sig)
            valid = False
            for candidate in signed_candidates:
                try:
                    verify_bytes(material, signature_bytes, candidate)
                    valid = True
                    break
                except Exception:
                    continue
            if valid:
                valid_key_ids.append(keyid)
                if material.algorithm in _MLDSA_KEY_TYPES:
                    pqc_valid_key_ids.append(keyid)
                signatures.append(TufSignatureVerdict(keyid=keyid, status="valid"))
            else:
                signatures.append(
                    TufSignatureVerdict(
                        keyid=keyid,
                        status="invalid",
                        reason="signature_verification_failed",
                    )
                )
        except _TufError as error:
            signatures.append(
                TufSignatureVerdict(keyid=keyid, status="invalid", reason=error.code)
            )
        except Exception:
            signatures.append(
                TufSignatureVerdict(
                    keyid=keyid,
                    status="invalid",
                    reason="signature_verification_failed",
                )
            )

    has_invalid = any(signature.status == "invalid" for signature in signatures)
    if require_pqc and not has_invalid and len(pqc_valid_key_ids) < threshold:
        _fail(
            "TUF_PQC_THRESHOLD_NOT_MET",
            f"TUF {role} signature threshold requires {threshold} valid ML-DSA (FIPS 204) signature(s); found {len(pqc_valid_key_ids)}.",
        )
    threshold_key_count = len(pqc_valid_key_ids) if require_pqc else len(valid_key_ids)
    return _ThresholdVerdict(
        role=role,
        threshold=threshold,
        valid_key_ids=tuple(valid_key_ids),
        signatures=tuple(signatures),
        verified=not has_invalid and threshold_key_count >= threshold,
    )


def _assert_role(role: Any) -> None:
    if role not in ("root", "targets", "snapshot", "timestamp", "mirrors"):
        _fail(
            "TUF_ROLE_INVALID",
            "TUF role must be root, targets, snapshot, timestamp, or mirrors.",
        )


def _assert_repository_id(value: Any) -> str:
    if not isinstance(value, str) or _REPOSITORY_ID_PATTERN.fullmatch(value) is None:
        _fail(
            "TUF_REPOSITORY_INVALID",
            "TUF repository ID must be 3-63 lowercase letters, digits, or dashes and start with a letter.",
        )
    return value


def _assert_profile(value: Any) -> None:
    if value != TUF_PROFILE:
        _fail("TUF_PROFILE_INVALID", f"Signet TUF metadata must use profile {TUF_PROFILE}.")


def _require_record(value: Any, code: str, message: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(code, message)
    return value


def _parse_base_signed(value: dict[str, Any], role: str) -> None:
    if value.get("_type") != role:
        _fail(
            "TUF_ROLE_MISMATCH",
            f"Expected TUF {role} metadata, received {value.get('_type')}.",
        )
    if value.get("spec_version") != TUF_SPEC_VERSION:
        _fail(
            "TUF_SPEC_VERSION_INVALID",
            f"This profile only accepts TUF spec_version {TUF_SPEC_VERSION}.",
        )
    if not _is_positive_safe_integer(value.get("version")):
        _fail("TUF_VERSION_INVALID", "TUF metadata version must be a positive safe integer.")
    expires = value.get("expires")
    if not isinstance(expires, str):
        raise _invalid_expiry()
    _parse_tuf_expiry(expires)


def _parse_signet_binding(value: Any, expected_repository_id: str) -> dict[str, Any]:
    signet = _require_record(
        value,
        "TUF_PROFILE_INVALID",
        "TUF signed data must contain a Signet binding.",
    )
    _assert_profile(signet.get("profile"))
    repository_id = signet.get("repository_id")
    _assert_repository_id(repository_id)
    if repository_id != expected_repository_id:
        _fail("TUF_REPOSITORY_MISMATCH", "TUF metadata belongs to a different Signet repository.")
    return signet


def _parse_keys(
    value: Any,
    code: str = "TUF_KEYS_INVALID",
    message: str = "TUF root must contain a keys object.",
) -> tuple[dict[str, Any], dict[str, _ParsedKeyMaterial]]:
    raw_keys = _require_record(value, code, message)
    if len(raw_keys) == 0 or len(raw_keys) > TUF_METADATA_LIMITS["max_keys"]:
        _fail(
            "TUF_KEYS_INVALID",
            f"A TUF root must contain between 1 and {TUF_METADATA_LIMITS['max_keys']} keys.",
        )
    keys: dict[str, Any] = {}
    materials: dict[str, _ParsedKeyMaterial] = {}
    for declared_key_id, raw_key in raw_keys.items():
        if not isinstance(declared_key_id, str) or _SHA256_HEX.fullmatch(declared_key_id) is None:
            _fail(
                "TUF_KEY_ID_INVALID",
                "TUF key map IDs must be canonical lowercase SHA-256 hex strings.",
            )
        material = _parse_tuf_key_material(raw_key)
        if material.keyid != declared_key_id and material.standard_keyid != declared_key_id:
            _fail(
                "TUF_KEY_ID_MISMATCH",
                f"TUF key ID does not match its complete canonical key object: {declared_key_id}.",
            )
        keys[declared_key_id] = raw_key
        materials[declared_key_id] = material
    return keys, materials


def _parse_role_definition(
    value: Any,
    keys: Mapping[str, Any],
    materials: Mapping[str, _ParsedKeyMaterial],
    role: str,
) -> tuple[dict[str, Any], set[str]]:
    definition = _require_record(
        value,
        "TUF_ROLE_DEFINITION_INVALID",
        f"TUF {role} role definition must be an object.",
    )
    keyids = definition.get("keyids")
    if (
        not isinstance(keyids, list)
        or len(keyids) == 0
        or len(keyids) > TUF_METADATA_LIMITS["max_keys"]
    ):
        _fail(
            "TUF_ROLE_KEYS_INVALID",
            f"TUF {role} role must authorize between 1 and {TUF_METADATA_LIMITS['max_keys']} keys.",
        )
    threshold = definition.get("threshold")
    if (
        not _is_safe_integer(threshold)
        or float(threshold) < 1
        or float(threshold) > len(keyids)
    ):
        _fail(
            "TUF_THRESHOLD_INVALID",
            "TUF role threshold must be a positive integer no greater than its key count.",
        )
    seen: set[str] = set()
    material_ids: set[str] = set()
    for keyid in keyids:
        if not isinstance(keyid, str) or _SHA256_HEX.fullmatch(keyid) is None:
            _fail(
                "TUF_KEY_ID_INVALID",
                "TUF role key IDs must be canonical lowercase SHA-256 hex strings.",
            )
        if keyid in seen:
            _fail("TUF_ROLE_KEY_DUPLICATE", f"Duplicate key ID in TUF {role} role: {keyid}.")
        if keyid not in keys or keyid not in materials:
            _fail("TUF_ROLE_KEY_UNDEFINED", f"TUF {role} role references an undefined key ID: {keyid}.")
        material_id = materials[keyid].material_id
        if material_id in material_ids:
            _fail(
                "TUF_ROLE_KEY_REUSE",
                f"TUF {role} role must not assign multiple key IDs to the same public key material.",
            )
        seen.add(keyid)
        material_ids.add(material_id)
    return definition, material_ids


def _parse_root_signed(value: dict[str, Any], expected_repository_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    _parse_base_signed(value, "root")
    if "consistent_snapshot" in value and not isinstance(value["consistent_snapshot"], bool):
        _fail(
            "TUF_CONSISTENT_SNAPSHOT_INVALID",
            "TUF root consistent_snapshot must be a boolean when present.",
        )
    keys, materials = _parse_keys(value.get("keys"))
    roles = _require_record(
        value.get("roles"),
        "TUF_ROLE_DEFINITION_INVALID",
        "TUF root must contain a roles object.",
    )
    role_names = ("root", "targets", "snapshot", "timestamp", "mirrors")
    for role_name in roles:
        if role_name not in role_names:
            _fail(
                "TUF_ROLE_UNSUPPORTED",
                f"TUF role {json.dumps(role_name)} is outside the Signet v1 profile.",
            )
    if "root" not in roles or "targets" not in roles:
        _fail(
            "TUF_ROLE_DEFINITION_INVALID",
            "TUF root roles must contain root and targets.",
        )
    if ("snapshot" in roles) != ("timestamp" in roles):
        _fail(
            "TUF_ROLE_DEFINITION_INVALID",
            "TUF root roles must declare both snapshot and timestamp or neither.",
        )
    signet = _parse_signet_binding(value.get("signet"), expected_repository_id)
    has_legacy_mirrors_role = "mirrors" in roles
    has_extension_mirrors_role = "mirrors_role" in signet
    if has_legacy_mirrors_role and has_extension_mirrors_role:
        _fail(
            "TUF_ROLE_DEFINITION_INVALID",
            "TUF root must declare the mirrors role in exactly one of roles.mirrors or signet.mirrors_role.",
        )
    used_material_ids: set[str] = set()
    for role_name in role_names:
        if role_name not in roles:
            continue
        _, role_materials = _parse_role_definition(
            roles[role_name], keys, materials, role_name
        )
        if used_material_ids & role_materials:
            _fail(
                "TUF_ROLE_KEY_REUSE",
                "TUF root roles must use distinct public key material.",
            )
        used_material_ids |= role_materials
    if has_extension_mirrors_role:
        _, role_materials = _parse_role_definition(
            signet["mirrors_role"], keys, materials, "mirrors"
        )
        if used_material_ids & role_materials:
            _fail(
                "TUF_ROLE_KEY_REUSE",
                "TUF root roles must use distinct public key material.",
            )
        used_material_ids |= role_materials
    return value, keys


def _root_mirrors_role(root_signed: dict[str, Any]) -> Optional[dict[str, Any]]:
    role = root_signed["roles"].get("mirrors")
    if role is not None:
        return role
    signet = root_signed.get("signet")
    if isinstance(signet, dict):
        extension = signet.get("mirrors_role")
        if extension is not None:
            return extension
    return None


def _is_valid_target_path(path: Any) -> bool:
    if (
        not isinstance(path, str)
        or len(path) == 0
        or len(path) > _TUF_TARGET_PATH_MAX_LENGTH
        or "\\" in path
        or "\0" in path
    ):
        return False
    segments = path.split("/")
    if len(segments) < 1 or len(segments) > _TUF_TARGET_PATH_MAX_SEGMENTS:
        return False
    for segment in segments:
        if (
            _TUF_TARGET_PATH_SEGMENT_PATTERN.fullmatch(segment) is None
            or ".." in segment
            or segment.endswith(".")
        ):
            return False
        stem = segment.split(".")[0].upper()
        if stem in _WINDOWS_RESERVED_TARGET_NAMES:
            return False
    return True


def _assert_target_path(path: Any) -> None:
    if not isinstance(path, str):
        _fail("TUF_TARGET_PATH_INVALID", "TUF target path must be a string.")
    if not _is_valid_target_path(path):
        _fail(
            "TUF_TARGET_PATH_INVALID",
            'Target paths must be 1-16 unambiguous relative segments of 1-200 ASCII letters, digits, dots, underscores, or dashes (total length at most 512, no "..", no trailing ".", no Windows reserved device stem).',
        )


def _tuf_consistent_target_filename(target_sha256: str, target_path: str) -> str:
    slash = target_path.rfind("/")
    if slash == -1:
        return f"{target_sha256}.{target_path}"
    return f"{target_path[: slash + 1]}{target_sha256}.{target_path[slash + 1:]}"


def _parse_hashes(value: Any, code: str, subject: str) -> dict[str, Any]:
    hashes = _require_record(value, code, f"{subject} must contain a hashes object.")
    if not _is_canonical_sha256(hashes.get("sha256")):
        _fail(code, f"{subject} hashes.sha256 must be canonical lowercase SHA-256 hex.")
    if len(hashes) > TUF_METADATA_LIMITS["max_target_hashes"]:
        _fail(
            code,
            f"At most {TUF_METADATA_LIMITS['max_target_hashes']} hashes are allowed.",
        )
    for algorithm, digest in hashes.items():
        if (
            not isinstance(algorithm, str)
            or re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", algorithm) is None
            or not isinstance(digest, str)
            or _CANONICAL_HEX_DIGEST.fullmatch(digest) is None
        ):
            _fail(
                code,
                "Hash algorithms must be bounded lowercase names with canonical lowercase hex digests.",
            )
    return hashes


def _parse_target(value: Any, expected_repository_id: str) -> dict[str, Any]:
    target = _require_record(value, "TUF_TARGET_INVALID", "TUF target must be an object.")
    length = target.get("length")
    if not _is_safe_integer(length) or float(length) < 0:
        _fail("TUF_TARGET_INVALID", "TUF target length must be a nonnegative safe integer.")
    _parse_hashes(target.get("hashes"), "TUF_HASH_INVALID", "TUF target")
    custom = _require_record(
        target.get("custom"),
        "TUF_TARGET_METADATA_INVALID",
        "TUF target must contain a custom object.",
    )
    raw_signet = _require_record(
        custom.get("signet"),
        "TUF_TARGET_METADATA_INVALID",
        "TUF target custom data must contain a Signet binding.",
    )
    _assert_profile(raw_signet.get("profile"))
    repository_id = raw_signet.get("repository_id")
    _assert_repository_id(repository_id)
    if repository_id != expected_repository_id:
        _fail("TUF_REPOSITORY_MISMATCH", "TUF metadata belongs to a different Signet repository.")
    entity_type = raw_signet.get("entity_type")
    if entity_type not in ("SKILL_VERSION", "AGENT_VERSION"):
        _fail(
            "TUF_TARGET_METADATA_INVALID",
            "Target Signet entity_type must be SKILL_VERSION or AGENT_VERSION.",
        )
    publication_version = raw_signet.get("publication_version")
    if not _is_positive_safe_integer(publication_version):
        _fail(
            "TUF_TARGET_METADATA_INVALID",
            "Target publication_version must be a positive safe integer.",
        )
    if not _is_canonical_sha256(raw_signet.get("publication_envelope_sha256")):
        _fail(
            "TUF_TARGET_METADATA_INVALID",
            "Target publication_envelope_sha256 must be canonical lowercase SHA-256 hex.",
        )
    publication_urn = raw_signet.get("publication_urn")
    urn_match = (
        _PUBLICATION_URN_PATTERN.fullmatch(publication_urn)
        if isinstance(publication_urn, str) and len(publication_urn) <= 512
        else None
    )
    if urn_match is None:
        _fail(
            "TUF_TARGET_METADATA_INVALID",
            "Target publication_urn must be a bounded urn:sg:(skill|agent)-version:...@vN URN.",
        )
    if (
        int(urn_match.group(3)) != int(float(publication_version))
        or (entity_type == "SKILL_VERSION" and urn_match.group(1) != "skill")
        or (entity_type == "AGENT_VERSION" and urn_match.group(1) != "agent")
    ):
        _fail(
            "TUF_TARGET_METADATA_INVALID",
            "Target publication URN does not match entity_type and publication_version.",
        )
    artifacts = raw_signet.get("artifact_sha256")
    if not isinstance(artifacts, list) or len(artifacts) > TUF_METADATA_LIMITS[
        "max_target_artifact_digests"
    ]:
        _fail(
            "TUF_TARGET_METADATA_INVALID",
            f"Target artifact_sha256 must be an array of at most {TUF_METADATA_LIMITS['max_target_artifact_digests']} digests.",
        )
    artifact_digests: set[str] = set()
    for digest in artifacts:
        if not _is_canonical_sha256(digest) or digest in artifact_digests:
            _fail(
                "TUF_TARGET_METADATA_INVALID",
                "Target artifact_sha256 entries must be distinct canonical SHA-256 digests.",
            )
        artifact_digests.add(digest)
    return target


def _parse_root_bound_signet(
    value: Any,
    expected_repository_id: str,
    invalid_code: str,
    label: str,
) -> dict[str, Any]:
    signet = _parse_signet_binding(value, expected_repository_id)
    if not _is_positive_safe_integer(signet.get("root_version")) or not _is_canonical_sha256(
        signet.get("root_sha256")
    ):
        _fail(
            invalid_code,
            f"{label} Signet metadata must bind a positive root_version and canonical root_sha256.",
        )
    return signet


def _parse_meta_entry(
    value: Any,
    key: str,
    code: str,
    label: str,
) -> dict[str, Any]:
    entry = _require_record(value, code, f"{label} meta {key} entry must be an object.")
    if not _is_positive_safe_integer(entry.get("version")):
        _fail(code, f"{label} meta {key} version must be a positive safe integer.")
    length = entry.get("length")
    if not _is_safe_integer(length) or float(length) < 0:
        _fail(code, f"{label} meta {key} length must be a nonnegative safe integer.")
    _parse_hashes(entry.get("hashes"), "TUF_HASH_INVALID", f"{label} meta {key}")
    return entry


def _parse_single_meta_entry(
    value: Any,
    expected_key: str,
    code: str,
    label: str,
) -> dict[str, Any]:
    meta = _require_record(value, code, f"{label} must contain a meta object.")
    if list(meta.keys()) != [expected_key]:
        _fail(
            code,
            f"{label} meta must contain only {expected_key} in the Signet v1 profile.",
        )
    return _parse_meta_entry(meta.get(expected_key), expected_key, code, label)


def _parse_snapshot_meta_entries(value: Any) -> dict[str, Any]:
    code = "TUF_SNAPSHOT_META_INVALID"
    label = "TUF snapshot"
    meta = _require_record(value, code, f"{label} must contain a meta object.")
    entries = list(meta.items())
    if len(entries) == 0 or len(entries) > TUF_METADATA_LIMITS["max_snapshot_meta_entries"]:
        _fail(
            code,
            f"{label} meta must contain between 1 and {TUF_METADATA_LIMITS['max_snapshot_meta_entries']} entries.",
        )
    if "targets.json" not in meta:
        _fail(code, f"{label} meta must contain targets.json.")
    parsed: dict[str, Any] = {}
    for filename, raw_entry in entries:
        if filename != "targets.json":
            if not isinstance(filename, str) or not filename.endswith(".json"):
                _fail(code, f"{label} meta keys must be targets.json or <delegated-role>.json.")
            role_name = filename[: -len(".json")]
            if not _is_valid_delegated_role_name(role_name):
                _fail(
                    code,
                    f"{label} meta key {json.dumps(filename)} is not a valid delegated targets metadata filename.",
                )
        parsed[filename] = _parse_meta_entry(raw_entry, filename, code, label)
    return parsed


def _is_valid_delegated_role_name(value: Any) -> bool:
    return (
        isinstance(value, str)
        and _DELEGATED_ROLE_NAME_PATTERN.fullmatch(value) is not None
        and value not in _TOP_LEVEL_ROLES
    )


def _parse_delegated_role_name(value: Any, code: str) -> str:
    if not isinstance(value, str) or _DELEGATED_ROLE_NAME_PATTERN.fullmatch(value) is None:
        _fail(
            code,
            "TUF delegated role names must be 1-64 lowercase letters, digits, underscores, or dashes and start with a letter.",
        )
    if value in _TOP_LEVEL_ROLES:
        _fail(
            "TUF_DELEGATION_ROLE_RESERVED",
            f"TUF delegated role name {json.dumps(value)} is reserved for a top-level role.",
        )
    return value


def _is_valid_delegation_path_pattern(pattern: Any) -> bool:
    if (
        not isinstance(pattern, str)
        or len(pattern) == 0
        or len(pattern) > _TUF_TARGET_PATH_MAX_LENGTH
        or "\\" in pattern
        or "\0" in pattern
        or pattern.startswith("/")
        or pattern.endswith("/")
    ):
        return False
    segments = pattern.split("/")
    if len(segments) < 1 or len(segments) > _TUF_TARGET_PATH_MAX_SEGMENTS:
        return False
    for segment in segments:
        if segment == "**":
            continue
        if (
            _DELEGATION_PATH_SEGMENT_PATTERN.fullmatch(segment) is None
            or ".." in segment
            or segment.startswith(".")
            or segment.endswith(".")
            or "**" in segment
        ):
            return False
    return True


def _assert_delegation_path_pattern(pattern: Any, role_name: str) -> None:
    if not _is_valid_delegation_path_pattern(pattern):
        _fail(
            "TUF_DELEGATION_PATH_INVALID",
            f"TUF delegation role {role_name} paths must be 1-16 bounded relative path segments (total length at most 512) using ASCII letters, digits, dots, underscores, dashes, * and ?; ** is allowed only as a whole segment and matches zero or more whole segments.",
        )


def _parse_delegations(value: Any) -> dict[str, Any]:
    delegations = _require_record(
        value,
        "TUF_DELEGATIONS_INVALID",
        "TUF targets delegations must be an object.",
    )
    keys, materials = _parse_keys(
        delegations.get("keys"),
        "TUF_DELEGATIONS_INVALID",
        "TUF targets delegations must contain a keys object.",
    )
    raw_roles = delegations.get("roles")
    if (
        not isinstance(raw_roles, list)
        or len(raw_roles) == 0
        or len(raw_roles) > TUF_METADATA_LIMITS["max_delegated_roles"]
    ):
        _fail(
            "TUF_DELEGATIONS_INVALID",
            f"TUF targets delegations must contain between 1 and {TUF_METADATA_LIMITS['max_delegated_roles']} roles.",
        )
    roles: list[dict[str, Any]] = []
    names: set[str] = set()
    for raw_role in raw_roles:
        role = _require_record(
            raw_role,
            "TUF_DELEGATION_ROLE_INVALID",
            "TUF delegation role must be an object.",
        )
        name = _parse_delegated_role_name(role.get("name"), "TUF_DELEGATION_ROLE_INVALID")
        if name in names:
            _fail("TUF_DELEGATION_ROLE_DUPLICATE", f"Duplicate TUF delegation role name: {name}.")
        _parse_role_definition(role, keys, materials, f"delegation {name}")
        if not isinstance(role.get("terminating"), bool):
            _fail(
                "TUF_DELEGATION_TERMINATING_INVALID",
                f"TUF delegation role {name} must declare a boolean terminating flag.",
            )
        has_paths = "paths" in role
        has_prefixes = "path_hash_prefixes" in role
        if has_paths == has_prefixes:
            _fail(
                "TUF_DELEGATION_SCOPE_INVALID",
                f"TUF delegation role {name} must declare exactly one of paths or path_hash_prefixes.",
            )
        if has_paths:
            paths = role.get("paths")
            if (
                not isinstance(paths, list)
                or len(paths) == 0
                or len(paths) > TUF_METADATA_LIMITS["max_delegation_path_patterns"]
            ):
                _fail(
                    "TUF_DELEGATION_SCOPE_INVALID",
                    f"TUF delegation role {name} paths must contain 1-{TUF_METADATA_LIMITS['max_delegation_path_patterns']} patterns.",
                )
            seen: set[str] = set()
            for pattern in paths:
                _assert_delegation_path_pattern(pattern, name)
                if pattern in seen:
                    _fail(
                        "TUF_DELEGATION_PATH_INVALID",
                        f"Duplicate TUF delegation path pattern for role {name}.",
                    )
                seen.add(pattern)
        else:
            prefixes = role.get("path_hash_prefixes")
            if (
                not isinstance(prefixes, list)
                or len(prefixes) == 0
                or len(prefixes) > TUF_METADATA_LIMITS["max_delegation_path_hash_prefixes"]
            ):
                _fail(
                    "TUF_DELEGATION_SCOPE_INVALID",
                    f"TUF delegation role {name} path_hash_prefixes must contain 1-{TUF_METADATA_LIMITS['max_delegation_path_hash_prefixes']} prefixes.",
                )
            seen = set()
            for prefix in prefixes:
                if (
                    not isinstance(prefix, str)
                    or _DELEGATION_PATH_HASH_PREFIX.fullmatch(prefix) is None
                    or prefix in seen
                ):
                    _fail(
                        "TUF_DELEGATION_SCOPE_INVALID",
                        f"TUF delegation role {name} path_hash_prefixes must be distinct lowercase hex prefixes (1-64 characters).",
                    )
                seen.add(prefix)
        names.add(name)
        roles.append(role)
    result = dict(delegations)
    result["keys"] = keys
    result["roles"] = roles
    return result


def _parse_targets_signed(value: dict[str, Any], expected_repository_id: str) -> dict[str, Any]:
    _parse_base_signed(value, "targets")
    signet = _parse_root_bound_signet(
        value.get("signet"),
        expected_repository_id,
        "TUF_TARGET_METADATA_INVALID",
        "Targets",
    )
    if "role_name" in signet and not _is_valid_delegated_role_name(signet.get("role_name")):
        _fail(
            "TUF_TARGET_METADATA_INVALID",
            "Targets Signet role_name must be a valid delegated role name.",
        )
    raw_targets = _require_record(
        value.get("targets"),
        "TUF_TARGETS_COUNT_EXCEEDED",
        "TUF targets must be an object.",
    )
    if len(raw_targets) > TUF_METADATA_LIMITS["max_targets"]:
        _fail(
            "TUF_TARGETS_COUNT_EXCEEDED",
            f"At most {TUF_METADATA_LIMITS['max_targets']} TUF targets are allowed.",
        )
    normalized_targets: dict[str, Any] = {}
    for path, raw_target in raw_targets.items():
        _assert_target_path(path)
        normalized_targets[path] = _parse_target(raw_target, expected_repository_id)
    result = dict(value)
    result["targets"] = normalized_targets
    result["signet"] = signet
    if "delegations" in value:
        result["delegations"] = _parse_delegations(value.get("delegations"))
    return result


def _parse_snapshot_signed(value: dict[str, Any], expected_repository_id: str) -> dict[str, Any]:
    _parse_base_signed(value, "snapshot")
    signet = _parse_root_bound_signet(
        value.get("signet"),
        expected_repository_id,
        "TUF_SNAPSHOT_META_INVALID",
        "Snapshot",
    )
    meta = _parse_snapshot_meta_entries(value.get("meta"))
    result = dict(value)
    result["meta"] = meta
    result["signet"] = signet
    return result


def _parse_mirror_path_prefix(value: Any, label: str) -> str:
    code = "TUF_MIRROR_INVALID"
    if not isinstance(value, str) or len(value) > 200 or "\\" in value:
        _fail(
            code,
            f"{label} must be a bounded relative path prefix (at most 200 characters).",
        )
    if value == "":
        return value
    if value.startswith("/"):
        _fail(code, f"{label} must be relative.")
    segments = value.split("/")
    for index, segment in enumerate(segments):
        if segment == "":
            if index != len(segments) - 1:
                _fail(code, f"{label} must not contain empty path segments.")
            continue
        if segment in (".", "..") or re.fullmatch(r"[A-Za-z0-9._-]+", segment) is None:
            _fail(code, f"{label} segments must be safe relative path segments.")
    return value


def _parse_mirror_content_patterns(value: Any, label: str) -> list[str]:
    code = "TUF_MIRROR_INVALID"
    if not isinstance(value, list) or len(value) > TUF_METADATA_LIMITS["max_mirror_path_patterns"]:
        _fail(
            code,
            f"{label} must be an array of at most {TUF_METADATA_LIMITS['max_mirror_path_patterns']} patterns.",
        )
    patterns: list[str] = []
    seen: set[str] = set()
    for pattern in value:
        if (
            not isinstance(pattern, str)
            or len(pattern) == 0
            or len(pattern) > _TUF_MIRROR_CONTENT_PATTERN_MAX_LENGTH
            or pattern.startswith("/")
            or pattern.endswith("/")
            or "\\" in pattern
        ):
            _fail(code, f"{label} patterns must be bounded relative path patterns.")
        segments = pattern.split("/")
        if len(segments) > _TUF_MIRROR_CONTENT_PATTERN_MAX_SEGMENTS or any(
            len(segment) == 0
            or segment in (".", "..")
            or re.fullmatch(r"[A-Za-z0-9*?._-]+", segment) is None
            for segment in segments
        ):
            _fail(
                code,
                f"{label} patterns must contain safe relative path segments with optional * or ? globs.",
            )
        if pattern in seen:
            _fail(code, f"{label} patterns must be unique.")
        seen.add(pattern)
        patterns.append(pattern)
    return patterns


def _parse_mirror_entry(value: Any, index: int) -> dict[str, Any]:
    code = "TUF_MIRROR_INVALID"
    label = f"TUF mirror {index}"
    mirror = _require_record(value, code, f"{label} must be an object.")
    urlbase = mirror.get("urlbase")
    if (
        not isinstance(urlbase, str)
        or len(urlbase) == 0
        or len(urlbase) > 2000
        or urlbase.strip() != urlbase
        or any(character.isspace() for character in urlbase)
        or "?" in urlbase
        or "#" in urlbase
        or "\\" in urlbase
    ):
        _fail(
            code,
            f"{label} urlbase must be a bounded absolute URL string without whitespace, query, fragment, or backslash.",
        )
    try:
        parsed_url = urlsplit(urlbase)
        _ = parsed_url.port
    except ValueError:
        _fail(code, f"{label} urlbase must be a valid URL.")
    scheme = parsed_url.scheme.lower()
    if scheme not in ("http", "https") or not urlbase.lower().startswith(f"{scheme}://"):
        _fail(code, f"{label} urlbase must be an http(s) URL without credentials, query, or fragment.")
    authority = urlbase[len(scheme) + 3 :].split("/", 1)[0]
    if (
        not authority
        or not parsed_url.hostname
        or "@" in authority
        or parsed_url.username is not None
        or parsed_url.password is not None
        or parsed_url.query
        or parsed_url.fragment
    ):
        _fail(code, f"{label} urlbase must be an http(s) URL without credentials, query, or fragment.")
    hostname = parsed_url.hostname
    try:
        if ":" in hostname:
            ipaddress.IPv6Address(hostname)
        else:
            ascii_host = hostname.encode("idna").decode("ascii").lower()
            if re.fullmatch(r"[a-z0-9._-]+", ascii_host) is None:
                raise ValueError
            labels = ascii_host.rstrip(".").split(".")
            if labels and labels[-1].isdigit():
                if len(labels) != 4 or any(
                    not label.isdigit() or int(label) > 255 for label in labels
                ):
                    raise ValueError
                ipaddress.IPv4Address(ascii_host)
    except (UnicodeError, ValueError):
        _fail(code, f"{label} urlbase hostname is invalid.")
    metapath = _parse_mirror_path_prefix(mirror.get("metapath"), f"{label} metapath")
    targetspath = _parse_mirror_path_prefix(mirror.get("targetspath"), f"{label} targetspath")
    metacontent = _parse_mirror_content_patterns(mirror.get("metacontent"), f"{label} metacontent")
    targetscontent = _parse_mirror_content_patterns(
        mirror.get("targetscontent"), f"{label} targetscontent"
    )
    if len(metacontent) == 0 and len(targetscontent) == 0:
        _fail(code, f"{label} must declare at least one metacontent or targetscontent pattern.")
    custom = None
    if "custom" in mirror:
        custom = _require_record(
            mirror.get("custom"), code, f"{label} custom must be an object when present."
        )
    normalized = dict(mirror)
    normalized["urlbase"] = urlbase
    normalized["metapath"] = metapath
    normalized["targetspath"] = targetspath
    normalized["metacontent"] = metacontent
    normalized["targetscontent"] = targetscontent
    if custom is not None:
        normalized["custom"] = custom
    return normalized


def _parse_mirrors_signed(value: dict[str, Any], expected_repository_id: str) -> dict[str, Any]:
    _parse_base_signed(value, "mirrors")
    signet = _parse_root_bound_signet(
        value.get("signet"),
        expected_repository_id,
        "TUF_MIRRORS_METADATA_INVALID",
        "Mirrors",
    )
    raw_mirrors = value.get("mirrors")
    if not isinstance(raw_mirrors, list) or len(raw_mirrors) == 0:
        _fail(
            "TUF_MIRRORS_METADATA_INVALID",
            "TUF mirrors metadata must contain a nonempty mirrors array.",
        )
    if len(raw_mirrors) > TUF_METADATA_LIMITS["max_mirrors"]:
        _fail(
            "TUF_MIRRORS_COUNT_EXCEEDED",
            f"At most {TUF_METADATA_LIMITS['max_mirrors']} mirrors are allowed.",
        )
    mirrors = [
        _parse_mirror_entry(raw_mirror, index) for index, raw_mirror in enumerate(raw_mirrors)
    ]
    result = dict(value)
    result["mirrors"] = mirrors
    result["signet"] = signet
    return result


def _parse_timestamp_signed(value: dict[str, Any], expected_repository_id: str) -> dict[str, Any]:
    _parse_base_signed(value, "timestamp")
    _parse_root_bound_signet(
        value.get("signet"),
        expected_repository_id,
        "TUF_TIMESTAMP_META_INVALID",
        "Timestamp",
    )
    _parse_single_meta_entry(
        value.get("meta"),
        "snapshot.json",
        "TUF_TIMESTAMP_META_INVALID",
        "TUF timestamp",
    )
    return value


def _parse_signatures(value: list[Any], known_keys: Optional[Mapping[str, Any]]) -> list[dict[str, Any]]:
    signatures: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw_signature in value:
        signature = _require_record(
            raw_signature,
            "TUF_SIGNATURE_INVALID",
            "TUF signature must be an object.",
        )
        keyid = signature.get("keyid")
        sig = signature.get("sig")
        if not isinstance(keyid, str) or _SHA256_HEX.fullmatch(keyid) is None:
            _fail(
                "TUF_KEY_ID_INVALID",
                "TUF signature key IDs must be canonical lowercase SHA-256 hex strings.",
            )
        if not isinstance(sig, str) or _CANONICAL_HEX_SIGNATURE.fullmatch(sig) is None:
            _fail(
                "TUF_SIGNATURE_INVALID",
                "TUF signatures must be nonempty even-length lowercase hex of at most 3309 bytes.",
            )
        if keyid in seen:
            _fail("TUF_SIGNATURE_DUPLICATE", f"Duplicate TUF signature key ID: {keyid}.")
        if known_keys is not None and keyid in known_keys:
            _decode_tuf_signature_for_key(known_keys[keyid], sig)
        seen.add(keyid)
        signatures.append(signature)
    return signatures


def _parse_parsed_tuf_metadata(raw: Any, expected_repository_id: str, expected_role: str) -> _ParsedMetadata:
    _assert_role(expected_role)
    _assert_repository_id(expected_repository_id)
    envelope = _require_record(raw, "TUF_ENVELOPE_INVALID", "TUF metadata must be a JSON object.")
    if "signed" not in envelope or not isinstance(envelope.get("signatures"), list):
        _fail(
            "TUF_ENVELOPE_INVALID",
            "TUF envelope must contain signed data and a signatures array.",
        )
    raw_signatures = envelope["signatures"]
    if len(raw_signatures) > TUF_METADATA_LIMITS["max_signatures"]:
        _fail(
            "TUF_SIGNATURE_COUNT_EXCEEDED",
            f"At most {TUF_METADATA_LIMITS['max_signatures']} TUF signatures are allowed.",
        )
    signed = _require_record(
        envelope.get("signed"),
        "TUF_SIGNED_INVALID",
        "TUF signed data must be a JSON object.",
    )
    known_keys: Optional[Mapping[str, Any]]
    if expected_role == "root":
        signed, known_keys = _parse_root_signed(signed, expected_repository_id)
    elif expected_role == "targets":
        signed = _parse_targets_signed(signed, expected_repository_id)
        known_keys = None
    elif expected_role == "snapshot":
        signed = _parse_snapshot_signed(signed, expected_repository_id)
        known_keys = None
    elif expected_role == "timestamp":
        signed = _parse_timestamp_signed(signed, expected_repository_id)
        known_keys = None
    else:
        signed = _parse_mirrors_signed(signed, expected_repository_id)
        known_keys = None
    signatures = _parse_signatures(raw_signatures, known_keys)
    envelope["signatures"] = signatures
    envelope["signed"] = signed
    return _ParsedMetadata(role=expected_role, envelope=envelope, signed=signed)


def _parse_tuf_metadata_bytes(
    document: bytes,
    expected_repository_id: str,
    expected_role: str,
) -> _ParsedMetadata:
    decoded = _decode_metadata_bytes(document)
    parsed = _parse_strict_json(decoded)
    return _parse_parsed_tuf_metadata(parsed, expected_repository_id, expected_role)


def _parse_root_metadata_bytes(
    document: bytes,
    expected_repository_id: Optional[str] = None,
) -> _ParsedMetadata:
    decoded = _decode_metadata_bytes(document)
    parsed = _parse_strict_json(decoded)
    repository_id = expected_repository_id
    if repository_id is None:
        envelope = _require_record(
            parsed,
            "TUF_ENVELOPE_INVALID",
            "TUF metadata must be a JSON object.",
        )
        signed = _require_record(
            envelope.get("signed"),
            "TUF_SIGNED_INVALID",
            "TUF signed data must be a JSON object.",
        )
        signet = _require_record(
            signed.get("signet"),
            "TUF_PROFILE_INVALID",
            "TUF signed data must contain a Signet binding.",
        )
        repository_id = _assert_repository_id(signet.get("repository_id"))
    return _parse_parsed_tuf_metadata(parsed, repository_id, "root")


def _canonical_signed_sha256(signed: Any) -> str:
    return _sha256_hex(_canonical_json(signed).encode("utf-8"))


def _verify_previous_delegated_roles(
    *,
    previous: Optional[Mapping[str, BytesLike]],
    repository_id: str,
    active: Mapping[str, tuple[int, str]],
) -> Optional[bool]:
    if not previous:
        return None
    for role_name in previous:
        if not isinstance(role_name, str) or not _is_valid_delegated_role_name(role_name):
            _fail(
                "TUF_DELEGATION_ROLE_INVALID",
                "Previous delegated targets role name must be a valid delegated role name and not a top-level role.",
            )
        previous_bytes = _to_bytes(previous[role_name])
        parsed = _parse_tuf_metadata_bytes(
            previous_bytes,
            repository_id,
            "targets",
        )
        if parsed.signed.get("signet", {}).get("role_name") != role_name:
            _fail(
                "TUF_DELEGATED_ROLE_MISMATCH",
                f"Previous delegated targets metadata role_name must match delegated role {role_name}.",
            )
        current = active.get(role_name)
        if current is None:
            continue
        current_version, current_sha = current
        previous_version = int(float(parsed.signed["version"]))
        unchanged_replay = (
            current_version == previous_version
            and current_sha == _sha256_hex(previous_bytes)
        )
        if not unchanged_replay and current_version != previous_version + 1:
            _fail(
                "TUF_VERSION_ROLLBACK",
                f"TUF delegated targets versions for role {role_name} must advance by exactly one or replay identical bytes.",
            )
    return True


def _verify_delegated_targets_graph(
    *,
    root_parsed: _ParsedMetadata,
    root_sha: str,
    top_targets: _ParsedMetadata,
    snapshot: _ParsedMetadata,
    delegated_roles: Optional[Mapping[str, BytesLike]],
    now_ms: int,
    require_pqc: bool = True,
) -> tuple[tuple[TufDelegatedRoleSummary, ...], Optional[bool]]:
    delegations = top_targets.signed.get("delegations")
    provided = delegated_roles
    snapshot_meta = snapshot.signed["meta"]
    if delegations is None and (provided is None or len(provided) == 0):
        keys = sorted(snapshot_meta.keys())
        if keys != ["targets.json"]:
            _fail(
                "TUF_SNAPSHOT_ROLE_SET_MISMATCH",
                "Snapshot metadata meta entries must bind targets.json and exactly the active delegated targets roles.",
            )
        return (), None
    if delegations is None:
        _fail(
            "TUF_DELEGATED_ROLE_UNEXPECTED",
            "Delegated targets metadata was provided without active delegations.",
        )
    repository_id = root_parsed.signed["signet"]["repository_id"]
    verified_details: list[dict[str, Any]] = []
    seen: set[str] = set()
    active: set[str] = set()

    def walk(current: Optional[Mapping[str, Any]], parent_expires: str, depth: int) -> None:
        if not current:
            return
        if depth >= TUF_METADATA_LIMITS["max_delegation_depth"]:
            _fail(
                "TUF_DELEGATION_DEPTH_EXCEEDED",
                f"TUF delegation depth exceeds the limit of {TUF_METADATA_LIMITS['max_delegation_depth']}.",
            )
        for role_def in current["roles"]:
            role_name = role_def["name"]
            if role_name in active:
                _fail("TUF_DELEGATION_CYCLE", f"TUF delegation cycle detected at role {role_name}.")
            if role_name in seen:
                _fail(
                    "TUF_DELEGATION_ROLE_AMBIGUOUS",
                    f"TUF delegated role {role_name} is declared more than once.",
                )
            if len(verified_details) >= TUF_METADATA_LIMITS["max_delegated_roles"]:
                _fail(
                    "TUF_DELEGATION_ROLE_LIMIT",
                    f"At most {TUF_METADATA_LIMITS['max_delegated_roles']} delegated roles are allowed.",
                )
            if provided is None or role_name not in provided:
                _fail(
                    "TUF_DELEGATED_METADATA_REQUIRED",
                    f"Delegated targets metadata is required for role {role_name}.",
                )
            role_bytes = _to_bytes(provided[role_name])
            role_sha = _sha256_hex(role_bytes)
            role_parsed = _parse_tuf_metadata_bytes(role_bytes, repository_id, "targets")
            role_signed = role_parsed.signed
            if role_signed.get("signet", {}).get("role_name") != role_name:
                _fail(
                    "TUF_DELEGATED_ROLE_MISMATCH",
                    "Delegated targets metadata role_name must match the delegated role.",
                )
            if (
                float(role_signed["signet"]["root_version"]) != float(root_parsed.signed["version"])
                or role_signed["signet"]["root_sha256"] != root_sha
            ):
                _fail(
                    "TUF_DELEGATED_ROOT_MISMATCH",
                    "Delegated targets metadata is bound to a different root version or digest.",
                )
            role_verdict = _verify_tuf_threshold(
                role_parsed.envelope,
                role_signed,
                role_def,
                "targets",
                current["keys"],
                require_pqc=require_pqc,
            )
            if not role_verdict.verified:
                _fail(
                    "TUF_THRESHOLD_NOT_MET",
                    f"TUF delegated targets signature threshold was not met for role {role_name}.",
                )
            if _is_expired(role_signed["expires"], now_ms):
                _fail(
                    "TUF_METADATA_EXPIRED",
                    f"Delegated targets metadata for role {role_name} is expired.",
                )
            if (
                _parse_tuf_expiry(role_signed["expires"])
                > _parse_tuf_expiry(root_parsed.signed["expires"])
                or _parse_tuf_expiry(role_signed["expires"]) > _parse_tuf_expiry(parent_expires)
            ):
                _fail(
                    "TUF_DELEGATED_EXPIRY_INVALID",
                    "Delegated targets metadata cannot outlive its signing root or delegating targets metadata.",
                )
            summary = TufDelegatedRoleSummary(
                role_name=role_name,
                document_sha256=role_sha,
                version=int(float(role_signed["version"])),
                expires=role_signed["expires"],
                threshold=role_verdict.threshold,
                valid_signature_count=len(role_verdict.valid_key_ids),
                signature_checks=tuple(role_verdict.signatures),
                targets_count=len(role_signed["targets"]),
            )
            verified_details.append(
                {
                    "role_name": role_name,
                    "role_sha": role_sha,
                    "role_length": len(role_bytes),
                    "role_version": int(float(role_signed["version"])),
                    "summary": summary,
                }
            )
            seen.add(role_name)
            active.add(role_name)
            walk(role_signed.get("delegations"), role_signed["expires"], depth + 1)
            active.remove(role_name)

    walk(delegations, top_targets.signed["expires"], 0)
    expected_keys = sorted(
        ["targets.json", *(f"{entry['role_name']}.json" for entry in verified_details)]
    )
    actual_keys = sorted(snapshot_meta.keys())
    if expected_keys != actual_keys:
        _fail(
            "TUF_SNAPSHOT_ROLE_SET_MISMATCH",
            "Snapshot metadata meta entries must bind targets.json and exactly the active delegated targets roles.",
        )
    for entry in verified_details:
        meta = snapshot_meta.get(f"{entry['role_name']}.json")
        if (
            not isinstance(meta, dict)
            or float(meta["version"]) != float(entry["role_version"])
            or float(meta["length"]) != float(entry["role_length"])
            or meta["hashes"]["sha256"] != entry["role_sha"]
        ):
            _fail(
                "TUF_SNAPSHOT_DELEGATED_MISMATCH",
                f"Snapshot metadata is not bound to the current delegated targets metadata for role {entry['role_name']}.",
            )
    if provided is not None:
        for role_name in provided:
            if role_name not in seen:
                _fail(
                    "TUF_DELEGATED_ROLE_UNEXPECTED",
                    f"Delegated targets metadata for role {role_name} is not referenced by the active delegation graph.",
                )
    summaries = tuple(
        sorted(
            (entry["summary"] for entry in verified_details),
            key=lambda summary: summary.role_name,
        )
    )
    return summaries, bool(verified_details)


def verify_tuf_root_metadata(
    *,
    root: BytesLike,
    expected_sha256: Optional[str] = None,
    previous_root: Optional[BytesLike] = None,
    repository_id: Optional[str] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    require_pqc: bool = True,
) -> TufRootVerification:
    """Verify a local TUF root document offline.

    Requires at least one trust anchor: ``expected_sha256`` (exact root
    document digest) or ``previous_root`` (or both). Returns a structured
    verdict; profile/crypto failures return ``valid=False`` rather than
    raising. ``now`` accepts a datetime, strict UTC ``YYYY-MM-DDTHH:MM:SSZ``
    string, or milliseconds since the Unix epoch.
    """
    checks: dict[str, Any] = {
        "sha256_matches": False if expected_sha256 is not None else None,
        "root_threshold_verified": False,
        "old_root_threshold_verified": None,
        "version_progression_verified": None,
        "expiry_progression_verified": None,
        "not_expired": False,
        "consistent_snapshot_preserved": None,
    }
    details: dict[str, Any] = {
        "repository_id": None,
        "version": None,
        "consistent_snapshot": False,
        "signed_sha256": None,
        "expires": None,
        "threshold": None,
        "valid_signature_count": None,
        "signature_checks": (),
    }
    document_sha = ""
    try:
        root_bytes = _to_bytes(root)
        document_sha = _sha256_hex(root_bytes)
        if expected_sha256 is None and previous_root is None:
            _fail(
                "TUF_ROOT_ANCHOR_REQUIRED",
                "TUF root verification requires expected_sha256 or previous_root.",
            )
        if expected_sha256 is not None:
            if not isinstance(expected_sha256, str) or _SHA256_HEX.fullmatch(expected_sha256) is None:
                _fail(
                    "TUF_ROOT_SHA256_INVALID",
                    "Expected root SHA-256 must be 64 lowercase hex characters.",
                )
            checks["sha256_matches"] = document_sha == expected_sha256
            if not checks["sha256_matches"]:
                _fail(
                    "TUF_ROOT_SHA256_MISMATCH",
                    "Root document does not match the expected SHA-256.",
                )
        now_ms = _resolve_now_ms(now)
        parsed = _parse_root_metadata_bytes(root_bytes, repository_id)
        signed = parsed.signed
        details["repository_id"] = signed["signet"]["repository_id"]
        details["version"] = int(float(signed["version"]))
        details["consistent_snapshot"] = signed.get("consistent_snapshot") is True
        details["signed_sha256"] = _canonical_signed_sha256(signed)
        details["expires"] = signed["expires"]
        root_verdict = _verify_tuf_threshold(
            parsed.envelope,
            signed,
            signed["roles"]["root"],
            "root",
            require_pqc=require_pqc,
        )
        details["threshold"] = root_verdict.threshold
        details["valid_signature_count"] = len(root_verdict.valid_key_ids)
        details["signature_checks"] = root_verdict.signatures
        checks["root_threshold_verified"] = root_verdict.verified
        if not root_verdict.verified:
            _fail("TUF_THRESHOLD_NOT_MET", "TUF root signature threshold was not met.")
        checks["not_expired"] = not _is_expired(signed["expires"], now_ms)
        if not checks["not_expired"]:
            _fail("TUF_METADATA_EXPIRED", "TUF root metadata is expired.")
        if previous_root is not None:
            previous = _parse_root_metadata_bytes(
                _to_bytes(previous_root),
                signed["signet"]["repository_id"],
            )
            previous_signed = previous.signed
            previous_verdict = _verify_tuf_threshold(
                previous.envelope,
                previous_signed,
                previous_signed["roles"]["root"],
                "root",
                require_pqc=require_pqc,
            )
            if not previous_verdict.verified:
                _fail(
                    "TUF_THRESHOLD_NOT_MET",
                    "Previous TUF root signature threshold was not met.",
                )
            old_threshold_verdict = _verify_tuf_threshold(
                parsed.envelope,
                signed,
                previous_signed["roles"]["root"],
                "root",
                previous_signed["keys"],
                require_pqc=require_pqc,
            )
            checks["old_root_threshold_verified"] = old_threshold_verdict.verified
            if not old_threshold_verdict.verified:
                _fail(
                    "TUF_THRESHOLD_NOT_MET",
                    "TUF old-root signature threshold was not met.",
                )
            checks["version_progression_verified"] = (
                float(signed["version"]) == float(previous_signed["version"]) + 1
            )
            if not checks["version_progression_verified"]:
                _fail(
                    "TUF_VERSION_ROLLBACK",
                    "TUF root versions must advance by exactly one.",
                )
            checks["expiry_progression_verified"] = _parse_tuf_expiry(
                signed["expires"]
            ) > _parse_tuf_expiry(previous_signed["expires"])
            if not checks["expiry_progression_verified"]:
                _fail(
                    "TUF_ROOT_EXPIRY_REGRESSION",
                    "A new root must not shorten the root validity window.",
                )
            checks["consistent_snapshot_preserved"] = (
                previous_signed.get("consistent_snapshot") is not True
                or signed.get("consistent_snapshot") is True
            )
            if not checks["consistent_snapshot_preserved"]:
                _fail(
                    "TUF_CONSISTENT_SNAPSHOT_DOWNGRADE",
                    "A repository with consistent_snapshot enabled cannot rotate back to unversioned snapshots.",
                )
        return TufRootVerification(
            valid=True,
            role="root",
            reason="verified",
            document_sha256=document_sha,
            checks=TufRootChecks(**checks),
            **details,
        )
    except _TufError as error:
        return TufRootVerification(
            valid=False,
            role="root",
            reason=error.code,
            message=error.message,
            document_sha256=document_sha,
            checks=TufRootChecks(**checks),
            **details,
        )


def verify_tuf_targets_metadata(
    *,
    root: BytesLike,
    targets: BytesLike,
    expected_root_sha256: str,
    snapshot: Optional[BytesLike] = None,
    timestamp: Optional[BytesLike] = None,
    previous_targets: Optional[BytesLike] = None,
    previous_snapshot: Optional[BytesLike] = None,
    previous_timestamp: Optional[BytesLike] = None,
    delegated_roles: Optional[Mapping[str, BytesLike]] = None,
    previous_delegated_roles: Optional[Mapping[str, BytesLike]] = None,
    repository_id: Optional[str] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    require_pqc: bool = True,
) -> TufTargetsVerification:
    """Verify local TUF targets metadata against a pinned root digest.

    Checks root threshold/expiry, targets threshold under the root's targets
    role/keys, exact root version/document-digest binding, targets expiry
    within root expiry, and optional previous-targets version progression.
    For roots declaring snapshot/timestamp roles, also requires and verifies
    the snapshot/timestamp chain and optional previous-snapshot/timestamp
    version progression, plus delegated targets and optional
    previous-delegated version progression for still-active roles.
    """
    checks: dict[str, Any] = {
        "root_sha256_matches": False,
        "root_threshold_verified": False,
        "root_not_expired": False,
        "targets_threshold_verified": False,
        "root_binding_verified": False,
        "targets_expiry_within_root": False,
        "not_expired": False,
        "version_progression_verified": None,
        "snapshot_threshold_verified": None,
        "snapshot_root_binding_verified": None,
        "snapshot_targets_binding_verified": None,
        "snapshot_not_expired": None,
        "snapshot_expiry_within_root": None,
        "snapshot_version_progression_verified": None,
        "timestamp_threshold_verified": None,
        "timestamp_root_binding_verified": None,
        "timestamp_snapshot_binding_verified": None,
        "timestamp_not_expired": None,
        "timestamp_expiry_within_root": None,
        "timestamp_expiry_within_snapshot": None,
        "timestamp_version_progression_verified": None,
        "delegated_roles_verified": None,
        "delegated_version_progression_verified": None,
    }
    details: dict[str, Any] = {
        "repository_id": None,
        "version": None,
        "root_version": None,
        "signed_sha256": None,
        "expires": None,
        "threshold": None,
        "valid_signature_count": None,
        "signature_checks": (),
        "snapshot_document_sha256": None,
        "snapshot_version": None,
        "snapshot_signed_sha256": None,
        "snapshot_expires": None,
        "snapshot_threshold": None,
        "snapshot_valid_signature_count": None,
        "snapshot_signature_checks": (),
        "timestamp_document_sha256": None,
        "timestamp_version": None,
        "timestamp_signed_sha256": None,
        "timestamp_expires": None,
        "timestamp_threshold": None,
        "timestamp_valid_signature_count": None,
        "timestamp_signature_checks": (),
        "delegated_roles": (),
    }
    root_sha = ""
    document_sha = ""
    try:
        root_bytes = _to_bytes(root)
        targets_bytes = _to_bytes(targets)
        root_sha = _sha256_hex(root_bytes)
        document_sha = _sha256_hex(targets_bytes)
        if not isinstance(expected_root_sha256, str) or _SHA256_HEX.fullmatch(expected_root_sha256) is None:
            _fail(
                "TUF_ROOT_SHA256_INVALID",
                "Expected root SHA-256 must be 64 lowercase hex characters.",
            )
        checks["root_sha256_matches"] = root_sha == expected_root_sha256
        if not checks["root_sha256_matches"]:
            _fail(
                "TUF_ROOT_SHA256_MISMATCH",
                "Root document does not match the expected SHA-256.",
            )
        now_ms = _resolve_now_ms(now)
        root_parsed = _parse_root_metadata_bytes(root_bytes, repository_id)
        root_signed = root_parsed.signed
        details["repository_id"] = root_signed["signet"]["repository_id"]
        details["root_version"] = int(float(root_signed["version"]))
        root_verdict = _verify_tuf_threshold(
            root_parsed.envelope,
            root_signed,
            root_signed["roles"]["root"],
            "root",
            require_pqc=require_pqc,
        )
        checks["root_threshold_verified"] = root_verdict.verified
        if not root_verdict.verified:
            _fail("TUF_THRESHOLD_NOT_MET", "TUF root signature threshold was not met.")
        checks["root_not_expired"] = not _is_expired(root_signed["expires"], now_ms)
        if not checks["root_not_expired"]:
            _fail("TUF_ROOT_EXPIRED", "The TUF root metadata is expired.")
        parsed = _parse_tuf_metadata_bytes(
            targets_bytes,
            root_signed["signet"]["repository_id"],
            "targets",
        )
        signed = parsed.signed
        if signed.get("signet", {}).get("role_name") is not None:
            _fail(
                "TUF_TARGETS_ROLE_MISMATCH",
                "Top-level targets metadata must not declare a Signet role_name.",
            )
        details["version"] = int(float(signed["version"]))
        details["signed_sha256"] = _canonical_signed_sha256(signed)
        details["expires"] = signed["expires"]
        checks["root_binding_verified"] = (
            float(signed["signet"]["root_version"]) == float(root_signed["version"])
            and signed["signet"]["root_sha256"] == root_sha
        )
        if not checks["root_binding_verified"]:
            _fail(
                "TUF_TARGETS_ROOT_MISMATCH",
                "Targets metadata is bound to a different root version or digest.",
            )
        targets_verdict = _verify_tuf_threshold(
            parsed.envelope,
            signed,
            root_signed["roles"]["targets"],
            "targets",
            root_signed["keys"],
            require_pqc=require_pqc,
        )
        details["threshold"] = targets_verdict.threshold
        details["valid_signature_count"] = len(targets_verdict.valid_key_ids)
        details["signature_checks"] = targets_verdict.signatures
        checks["targets_threshold_verified"] = targets_verdict.verified
        if not targets_verdict.verified:
            _fail("TUF_THRESHOLD_NOT_MET", "TUF targets signature threshold was not met.")
        checks["not_expired"] = not _is_expired(signed["expires"], now_ms)
        if not checks["not_expired"]:
            _fail("TUF_METADATA_EXPIRED", "TUF targets metadata is expired.")
        checks["targets_expiry_within_root"] = _parse_tuf_expiry(
            signed["expires"]
        ) <= _parse_tuf_expiry(root_signed["expires"])
        if not checks["targets_expiry_within_root"]:
            _fail(
                "TUF_TARGETS_EXPIRY_INVALID",
                "Targets metadata cannot outlive its signing root.",
            )
        if previous_targets is not None:
            previous = _parse_tuf_metadata_bytes(
                _to_bytes(previous_targets),
                root_signed["signet"]["repository_id"],
                "targets",
            )
            checks["version_progression_verified"] = (
                float(signed["version"]) == float(previous.signed["version"]) + 1
            )
            if not checks["version_progression_verified"]:
                _fail(
                    "TUF_VERSION_ROLLBACK",
                    "TUF targets versions must advance by exactly one.",
                )
        roles = root_signed["roles"]
        snapshot_role = roles.get("snapshot")
        timestamp_role = roles.get("timestamp")
        has_chain_roles = bool(snapshot_role and timestamp_role)
        has_chain_inputs = (
            snapshot is not None
            or timestamp is not None
            or previous_snapshot is not None
            or previous_timestamp is not None
        )
        if not has_chain_roles:
            if has_chain_inputs:
                _fail(
                    "TUF_SNAPSHOT_TIMESTAMP_UNEXPECTED",
                    "Snapshot/timestamp verification inputs were provided for a root without snapshot/timestamp roles.",
                )
            if (
                signed.get("delegations") is not None
                or delegated_roles is not None
                or previous_delegated_roles is not None
            ):
                _fail(
                    "TUF_SNAPSHOT_ROLE_NOT_CONFIGURED",
                    "Delegated targets require a root with paired snapshot and timestamp roles.",
                )
        else:
            if snapshot is None:
                _fail(
                    "TUF_SNAPSHOT_REQUIRED",
                    "Root declares snapshot/timestamp roles; snapshot metadata is required.",
                )
            if timestamp is None:
                _fail(
                    "TUF_TIMESTAMP_REQUIRED",
                    "Root declares snapshot/timestamp roles; timestamp metadata is required.",
                )
            snapshot_bytes = _to_bytes(snapshot)
            snapshot_sha = _sha256_hex(snapshot_bytes)
            snapshot_parsed = _parse_tuf_metadata_bytes(
                snapshot_bytes,
                root_signed["signet"]["repository_id"],
                "snapshot",
            )
            snapshot_signed = snapshot_parsed.signed
            details["snapshot_document_sha256"] = snapshot_sha
            details["snapshot_version"] = int(float(snapshot_signed["version"]))
            details["snapshot_signed_sha256"] = _canonical_signed_sha256(snapshot_signed)
            details["snapshot_expires"] = snapshot_signed["expires"]
            checks["snapshot_root_binding_verified"] = (
                float(snapshot_signed["signet"]["root_version"])
                == float(root_signed["version"])
                and snapshot_signed["signet"]["root_sha256"] == root_sha
            )
            if not checks["snapshot_root_binding_verified"]:
                _fail(
                    "TUF_SNAPSHOT_ROOT_MISMATCH",
                    "Snapshot metadata is bound to a different root version or digest.",
                )
            snapshot_verdict = _verify_tuf_threshold(
                snapshot_parsed.envelope,
                snapshot_signed,
                snapshot_role,
                "snapshot",
                root_signed["keys"],
                require_pqc=require_pqc,
            )
            details["snapshot_threshold"] = snapshot_verdict.threshold
            details["snapshot_valid_signature_count"] = len(snapshot_verdict.valid_key_ids)
            details["snapshot_signature_checks"] = snapshot_verdict.signatures
            checks["snapshot_threshold_verified"] = snapshot_verdict.verified
            if not snapshot_verdict.verified:
                _fail(
                    "TUF_THRESHOLD_NOT_MET",
                    "TUF snapshot signature threshold was not met.",
                )
            checks["snapshot_not_expired"] = not _is_expired(
                snapshot_signed["expires"], now_ms
            )
            if not checks["snapshot_not_expired"]:
                _fail("TUF_METADATA_EXPIRED", "TUF snapshot metadata is expired.")
            checks["snapshot_expiry_within_root"] = _parse_tuf_expiry(
                snapshot_signed["expires"]
            ) <= _parse_tuf_expiry(root_signed["expires"])
            if not checks["snapshot_expiry_within_root"]:
                _fail(
                    "TUF_SNAPSHOT_EXPIRY_INVALID",
                    "Snapshot metadata cannot outlive its signing root.",
                )
            targets_meta = snapshot_signed["meta"]["targets.json"]
            checks["snapshot_targets_binding_verified"] = (
                float(targets_meta["version"]) == float(signed["version"])
                and float(targets_meta["length"]) == len(targets_bytes)
                and targets_meta["hashes"]["sha256"] == document_sha
            )
            if not checks["snapshot_targets_binding_verified"]:
                _fail(
                    "TUF_SNAPSHOT_TARGETS_MISMATCH",
                    "Snapshot metadata is not bound to the current targets version, length, and digest.",
                )
            try:
                summaries, delegated_verified = _verify_delegated_targets_graph(
                    root_parsed=root_parsed,
                    root_sha=root_sha,
                    top_targets=parsed,
                    snapshot=snapshot_parsed,
                    delegated_roles=delegated_roles,
                    now_ms=now_ms,
                    require_pqc=require_pqc,
                )
                checks["delegated_roles_verified"] = delegated_verified
                details["delegated_roles"] = summaries
            except _TufError:
                checks["delegated_roles_verified"] = False
                raise
            if previous_delegated_roles is not None:
                try:
                    checks["delegated_version_progression_verified"] = (
                        _verify_previous_delegated_roles(
                            previous=previous_delegated_roles,
                            repository_id=root_signed["signet"]["repository_id"],
                            active={
                                summary.role_name: (
                                    summary.version,
                                    summary.document_sha256,
                                )
                                for summary in summaries
                            },
                        )
                    )
                except _TufError:
                    checks["delegated_version_progression_verified"] = False
                    raise
            if previous_snapshot is not None:
                previous = _parse_tuf_metadata_bytes(
                    _to_bytes(previous_snapshot),
                    root_signed["signet"]["repository_id"],
                    "snapshot",
                )
                checks["snapshot_version_progression_verified"] = (
                    float(snapshot_signed["version"])
                    == float(previous.signed["version"]) + 1
                )
                if not checks["snapshot_version_progression_verified"]:
                    _fail(
                        "TUF_VERSION_ROLLBACK",
                        "TUF snapshot versions must advance by exactly one.",
                    )

            timestamp_bytes = _to_bytes(timestamp)
            timestamp_sha = _sha256_hex(timestamp_bytes)
            timestamp_parsed = _parse_tuf_metadata_bytes(
                timestamp_bytes,
                root_signed["signet"]["repository_id"],
                "timestamp",
            )
            timestamp_signed = timestamp_parsed.signed
            details["timestamp_document_sha256"] = timestamp_sha
            details["timestamp_version"] = int(float(timestamp_signed["version"]))
            details["timestamp_signed_sha256"] = _canonical_signed_sha256(timestamp_signed)
            details["timestamp_expires"] = timestamp_signed["expires"]
            checks["timestamp_root_binding_verified"] = (
                float(timestamp_signed["signet"]["root_version"])
                == float(root_signed["version"])
                and timestamp_signed["signet"]["root_sha256"] == root_sha
            )
            if not checks["timestamp_root_binding_verified"]:
                _fail(
                    "TUF_TIMESTAMP_ROOT_MISMATCH",
                    "Timestamp metadata is bound to a different root version or digest.",
                )
            timestamp_verdict = _verify_tuf_threshold(
                timestamp_parsed.envelope,
                timestamp_signed,
                timestamp_role,
                "timestamp",
                root_signed["keys"],
                require_pqc=require_pqc,
            )
            details["timestamp_threshold"] = timestamp_verdict.threshold
            details["timestamp_valid_signature_count"] = len(
                timestamp_verdict.valid_key_ids
            )
            details["timestamp_signature_checks"] = timestamp_verdict.signatures
            checks["timestamp_threshold_verified"] = timestamp_verdict.verified
            if not timestamp_verdict.verified:
                _fail(
                    "TUF_THRESHOLD_NOT_MET",
                    "TUF timestamp signature threshold was not met.",
                )
            checks["timestamp_not_expired"] = not _is_expired(
                timestamp_signed["expires"], now_ms
            )
            if not checks["timestamp_not_expired"]:
                _fail("TUF_METADATA_EXPIRED", "TUF timestamp metadata is expired.")
            checks["timestamp_expiry_within_root"] = _parse_tuf_expiry(
                timestamp_signed["expires"]
            ) <= _parse_tuf_expiry(root_signed["expires"])
            checks["timestamp_expiry_within_snapshot"] = _parse_tuf_expiry(
                timestamp_signed["expires"]
            ) <= _parse_tuf_expiry(snapshot_signed["expires"])
            if (
                not checks["timestamp_expiry_within_root"]
                or not checks["timestamp_expiry_within_snapshot"]
            ):
                _fail(
                    "TUF_TIMESTAMP_EXPIRY_INVALID",
                    "Timestamp metadata cannot outlive its signing root or bound snapshot.",
                )
            snapshot_meta = timestamp_signed["meta"]["snapshot.json"]
            checks["timestamp_snapshot_binding_verified"] = (
                float(snapshot_meta["version"]) == float(snapshot_signed["version"])
                and float(snapshot_meta["length"]) == len(snapshot_bytes)
                and snapshot_meta["hashes"]["sha256"] == snapshot_sha
            )
            if not checks["timestamp_snapshot_binding_verified"]:
                _fail(
                    "TUF_TIMESTAMP_SNAPSHOT_MISMATCH",
                    "Timestamp metadata is not bound to the current snapshot version, length, and digest.",
                )
            if previous_timestamp is not None:
                previous = _parse_tuf_metadata_bytes(
                    _to_bytes(previous_timestamp),
                    root_signed["signet"]["repository_id"],
                    "timestamp",
                )
                checks["timestamp_version_progression_verified"] = (
                    float(timestamp_signed["version"])
                    == float(previous.signed["version"]) + 1
                )
                if not checks["timestamp_version_progression_verified"]:
                    _fail(
                        "TUF_VERSION_ROLLBACK",
                        "TUF timestamp versions must advance by exactly one.",
                    )
        return TufTargetsVerification(
            valid=True,
            role="targets",
            reason="verified",
            root_sha256=root_sha,
            document_sha256=document_sha,
            checks=TufTargetsChecks(**checks),
            **details,
        )
    except _TufError as error:
        return TufTargetsVerification(
            valid=False,
            role="targets",
            reason=error.code,
            message=error.message,
            root_sha256=root_sha,
            document_sha256=document_sha,
            checks=TufTargetsChecks(**checks),
            **details,
        )



def verify_tuf_mirrors_metadata(
    *,
    root: BytesLike,
    mirrors: BytesLike,
    expected_root_sha256: str,
    previous_mirrors: Optional[BytesLike] = None,
    repository_id: Optional[str] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    require_pqc: bool = True,
) -> TufMirrorsVerification:
    """Verify local TUF mirrors metadata against a pinned root digest.

    Checks root threshold/expiry, root-configured mirrors role, exact root
    version/document-digest binding, mirrors threshold under the root's
    mirrors role/keys, mirrors expiry within root expiry, and optional
    previous-mirrors version progression or byte-identical replay.
    """
    checks: dict[str, Any] = {
        "root_sha256_matches": False,
        "root_threshold_verified": False,
        "root_not_expired": False,
        "mirrors_role_configured": False,
        "mirrors_threshold_verified": False,
        "root_binding_verified": False,
        "mirrors_expiry_within_root": False,
        "not_expired": False,
        "version_progression_verified": None,
    }
    details: dict[str, Any] = {
        "repository_id": None,
        "version": None,
        "root_version": None,
        "signed_sha256": None,
        "expires": None,
        "threshold": None,
        "valid_signature_count": None,
        "signature_checks": (),
        "mirror_count": None,
    }
    root_sha = ""
    document_sha = ""
    try:
        root_bytes = _to_bytes(root)
        mirrors_bytes = _to_bytes(mirrors)
        root_sha = _sha256_hex(root_bytes)
        document_sha = _sha256_hex(mirrors_bytes)
        if (
            not isinstance(expected_root_sha256, str)
            or _SHA256_HEX.fullmatch(expected_root_sha256) is None
        ):
            _fail(
                "TUF_ROOT_SHA256_INVALID",
                "Expected root SHA-256 must be 64 lowercase hex characters.",
            )
        checks["root_sha256_matches"] = root_sha == expected_root_sha256
        if not checks["root_sha256_matches"]:
            _fail(
                "TUF_ROOT_SHA256_MISMATCH",
                "Root document does not match the expected SHA-256.",
            )
        now_ms = _resolve_now_ms(now)
        root_parsed = _parse_root_metadata_bytes(root_bytes, repository_id)
        root_signed = root_parsed.signed
        details["repository_id"] = root_signed["signet"]["repository_id"]
        details["root_version"] = int(float(root_signed["version"]))
        root_verdict = _verify_tuf_threshold(
            root_parsed.envelope,
            root_signed,
            root_signed["roles"]["root"],
            "root",
            require_pqc=require_pqc,
        )
        checks["root_threshold_verified"] = root_verdict.verified
        if not root_verdict.verified:
            _fail("TUF_THRESHOLD_NOT_MET", "TUF root signature threshold was not met.")
        checks["root_not_expired"] = not _is_expired(root_signed["expires"], now_ms)
        if not checks["root_not_expired"]:
            _fail("TUF_ROOT_EXPIRED", "The TUF root metadata is expired.")
        mirrors_role = _root_mirrors_role(root_signed)
        checks["mirrors_role_configured"] = mirrors_role is not None
        if mirrors_role is None:
            _fail(
                "TUF_MIRRORS_ROLE_NOT_CONFIGURED",
                "Current TUF root does not configure a mirrors role.",
            )
        parsed = _parse_tuf_metadata_bytes(
            mirrors_bytes,
            root_signed["signet"]["repository_id"],
            "mirrors",
        )
        mirrors_signed = parsed.signed
        details["version"] = int(float(mirrors_signed["version"]))
        details["signed_sha256"] = _canonical_signed_sha256(mirrors_signed)
        details["expires"] = mirrors_signed["expires"]
        details["mirror_count"] = len(mirrors_signed["mirrors"])
        checks["root_binding_verified"] = (
            float(mirrors_signed["signet"]["root_version"]) == float(root_signed["version"])
            and mirrors_signed["signet"]["root_sha256"] == root_sha
        )
        if not checks["root_binding_verified"]:
            _fail(
                "TUF_MIRRORS_ROOT_MISMATCH",
                "Mirrors metadata is bound to a different root version or digest.",
            )
        mirrors_verdict = _verify_tuf_threshold(
            parsed.envelope,
            mirrors_signed,
            mirrors_role,
            "mirrors",
            root_signed["keys"],
            require_pqc=require_pqc,
        )
        details["threshold"] = mirrors_verdict.threshold
        details["valid_signature_count"] = len(mirrors_verdict.valid_key_ids)
        details["signature_checks"] = mirrors_verdict.signatures
        checks["mirrors_threshold_verified"] = mirrors_verdict.verified
        if not mirrors_verdict.verified:
            _fail("TUF_THRESHOLD_NOT_MET", "TUF mirrors signature threshold was not met.")
        checks["not_expired"] = not _is_expired(mirrors_signed["expires"], now_ms)
        if not checks["not_expired"]:
            _fail("TUF_METADATA_EXPIRED", "TUF mirrors metadata is expired.")
        checks["mirrors_expiry_within_root"] = _parse_tuf_expiry(
            mirrors_signed["expires"]
        ) <= _parse_tuf_expiry(root_signed["expires"])
        if not checks["mirrors_expiry_within_root"]:
            _fail(
                "TUF_MIRRORS_EXPIRY_INVALID",
                "Mirrors metadata cannot outlive its signing root.",
            )
        if previous_mirrors is not None:
            previous_bytes = _to_bytes(previous_mirrors)
            previous_sha = _sha256_hex(previous_bytes)
            previous = _parse_tuf_metadata_bytes(
                previous_bytes,
                root_signed["signet"]["repository_id"],
                "mirrors",
            )
            current_version = int(float(mirrors_signed["version"]))
            previous_version = int(float(previous.signed["version"]))
            unchanged_replay = (
                current_version == previous_version and document_sha == previous_sha
            )
            checks["version_progression_verified"] = unchanged_replay or (
                current_version == previous_version + 1
            )
            if not checks["version_progression_verified"]:
                if current_version == previous_version:
                    _fail(
                        "TUF_VERSION_CONFLICT",
                        "A different TUF mirrors metadata document already owns this version.",
                    )
                _fail(
                    "TUF_VERSION_ROLLBACK",
                    "TUF mirrors versions must advance by exactly one.",
                )
        return TufMirrorsVerification(
            valid=True,
            role="mirrors",
            reason="verified",
            root_sha256=root_sha,
            document_sha256=document_sha,
            checks=TufMirrorsChecks(**checks),
            **details,
        )
    except _TufError as error:
        return TufMirrorsVerification(
            valid=False,
            role="mirrors",
            reason=error.code,
            message=error.message,
            root_sha256=root_sha,
            document_sha256=document_sha,
            checks=TufMirrorsChecks(**checks),
            **details,
        )



def _validate_mirror_selection_path(value: Any) -> str:
    code = "TUF_MIRROR_SELECTION_INVALID"
    if (
        not isinstance(value, str)
        or len(value) == 0
        or len(value) > _TUF_MIRROR_SELECTION_MAX_PATH_LENGTH
        or value.startswith("/")
        or value.endswith("/")
        or "\\" in value
        or any(character.isspace() for character in value)
    ):
        _fail(code, "TUF mirror selection path must be a bounded safe relative path.")
    segments = value.split("/")
    if (
        len(segments) == 0
        or len(segments) > 16
        or any(
            len(segment) == 0
            or len(segment) > 300
            or segment in (".", "..")
            or re.fullmatch(r"[A-Za-z0-9._-]+", segment) is None
            for segment in segments
        )
    ):
        _fail(code, "TUF mirror selection path must be a bounded safe relative path.")
    return value


def _mirror_pattern_matches(pattern: str, path: str) -> bool:
    """Match segment-scoped * and ? globs without regex backtracking."""
    pattern_index = 0
    path_index = 0
    star_index = -1
    star_match_index = 0
    while path_index < len(path):
        pattern_character = pattern[pattern_index] if pattern_index < len(pattern) else None
        if (
            pattern_character is not None
            and pattern_character != "*"
            and (
                (path[path_index] != "/" if pattern_character == "?" else pattern_character == path[path_index])
            )
        ):
            pattern_index += 1
            path_index += 1
        elif pattern_character == "*":
            star_index = pattern_index
            star_match_index = path_index
            pattern_index += 1
        elif star_index != -1:
            if path[star_match_index] == "/":
                return False
            star_match_index += 1
            path_index = star_match_index
            pattern_index = star_index + 1
        else:
            return False
    while pattern_index < len(pattern) and pattern[pattern_index] == "*":
        pattern_index += 1
    return pattern_index == len(pattern)


def _tuf_segment_pattern_matches(pattern: str, value: str) -> bool:
    pattern_index = 0
    value_index = 0
    star_index = -1
    star_value_index = 0
    while value_index < len(value):
        pattern_character = pattern[pattern_index] if pattern_index < len(pattern) else None
        if (
            pattern_character is not None
            and (pattern_character == "?" or pattern_character == value[value_index])
        ):
            pattern_index += 1
            value_index += 1
        elif pattern_character == "*":
            star_index = pattern_index
            pattern_index += 1
            star_value_index = value_index
        elif star_index != -1:
            pattern_index = star_index + 1
            value_index = star_value_index + 1
            star_value_index += 1
        else:
            return False
    while pattern_index < len(pattern) and pattern[pattern_index] == "*":
        pattern_index += 1
    return pattern_index == len(pattern)


def _tuf_delegation_path_matches(pattern: str, target_path: str) -> bool:
    pattern_segments = pattern.split("/")
    target_segments = target_path.split("/")
    matches = [
        [False] * (len(target_segments) + 1)
        for _ in range(len(pattern_segments) + 1)
    ]
    matches[len(pattern_segments)][len(target_segments)] = True
    for pattern_index in range(len(pattern_segments) - 1, -1, -1):
        for target_index in range(len(target_segments), -1, -1):
            pattern_segment = pattern_segments[pattern_index]
            if pattern_segment == "**":
                matches[pattern_index][target_index] = matches[pattern_index + 1][target_index] or (
                    target_index < len(target_segments)
                    and matches[pattern_index][target_index + 1]
                )
            elif target_index < len(target_segments):
                matches[pattern_index][target_index] = (
                    _tuf_segment_pattern_matches(
                        pattern_segment, target_segments[target_index]
                    )
                    and matches[pattern_index + 1][target_index + 1]
                )
    return matches[0][0]


def _join_mirror_url(urlbase: str, prefix: str, path: str) -> str:
    base = urlbase.rstrip("/")
    normalized_prefix = prefix.rstrip("/")
    middle = f"{normalized_prefix}/" if normalized_prefix else ""
    return f"{base}/{middle}{path}"


def select_tuf_mirror_candidates(
    *,
    root: BytesLike,
    mirrors: BytesLike,
    expected_root_sha256: str,
    kind: str,
    path: str,
    previous_mirrors: Optional[BytesLike] = None,
    repository_id: Optional[str] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    require_pqc: bool = True,
) -> TufMirrorSelectionResult:
    """Select ordered offline mirror candidates for a verified metadata/target path.

    Runs full root-pinned mirrors verification first, then validates ``kind``
    (``"metadata"`` or ``"target"``) and a bounded safe relative ``path``.
    Returns matching mirrors in declared priority order with candidate URLs
    constructed from ``urlbase`` plus ``metapath``/``targetspath``. Never
    performs network requests or downloads.
    """
    verification = verify_tuf_mirrors_metadata(
        root=root,
        mirrors=mirrors,
        expected_root_sha256=expected_root_sha256,
        previous_mirrors=previous_mirrors,
        repository_id=repository_id,
        now=now,
        require_pqc=require_pqc,
    )

    def build_result(
        *,
        valid: bool,
        reason: str,
        message: Optional[str],
        kind_value: str,
        path_value: str,
        candidates: Sequence[TufMirrorCandidate],
    ) -> TufMirrorSelectionResult:
        return TufMirrorSelectionResult(
            valid=valid,
            role="mirrors",
            reason=reason,
            kind=kind_value,
            path=path_value,
            root_sha256=verification.root_sha256,
            document_sha256=verification.document_sha256,
            checks=verification.checks,
            candidates=tuple(candidates),
            message=message,
            repository_id=verification.repository_id,
            version=verification.version,
            root_version=verification.root_version,
            signed_sha256=verification.signed_sha256,
            expires=verification.expires,
            threshold=verification.threshold,
            valid_signature_count=verification.valid_signature_count,
            signature_checks=verification.signature_checks,
            mirror_count=verification.mirror_count,
        )

    if not verification.valid:
        return build_result(
            valid=False,
            reason=verification.reason,
            message=verification.message,
            kind_value=kind,
            path_value=path,
            candidates=(),
        )
    if kind not in ("metadata", "target"):
        return build_result(
            valid=False,
            reason="TUF_MIRROR_SELECTION_INVALID",
            message="TUF mirror selection kind must be metadata or target.",
            kind_value=kind,
            path_value=path,
            candidates=(),
        )
    try:
        selected_path = _validate_mirror_selection_path(path)
    except _TufError as error:
        return build_result(
            valid=False,
            reason=error.code,
            message=error.message,
            kind_value=kind,
            path_value=path,
            candidates=(),
        )
    if not verification.repository_id:
        return build_result(
            valid=False,
            reason="TUF_MIRRORS_METADATA_INVALID",
            message="Verified mirrors metadata is missing its repository binding.",
            kind_value=kind,
            path_value=path,
            candidates=(),
        )
    try:
        parsed = _parse_tuf_metadata_bytes(
            _to_bytes(mirrors),
            verification.repository_id,
            "mirrors",
        )
    except _TufError as error:
        return build_result(
            valid=False,
            reason=error.code,
            message=error.message,
            kind_value=kind,
            path_value=path,
            candidates=(),
        )
    candidates: list[TufMirrorCandidate] = []
    for index, mirror in enumerate(parsed.signed["mirrors"]):
        patterns = (
            mirror["targetscontent"] if kind == "target" else mirror["metacontent"]
        )
        matched_pattern = next(
            (
                pattern
                for pattern in patterns
                if _mirror_pattern_matches(pattern, selected_path)
            ),
            None,
        )
        if matched_pattern is None:
            continue
        prefix = mirror["targetspath"] if kind == "target" else mirror["metapath"]
        candidates.append(
            TufMirrorCandidate(
                mirror_index=index,
                urlbase=mirror["urlbase"],
                path_prefix=prefix,
                url=_join_mirror_url(mirror["urlbase"], prefix, selected_path),
                matched_pattern=matched_pattern,
                custom=mirror.get("custom"),
            )
        )
    if not candidates:
        return build_result(
            valid=False,
            reason="TUF_MIRROR_NOT_FOUND",
            message=f"No verified mirror advertises {kind} path {selected_path}.",
            kind_value=kind,
            path_value=path,
            candidates=(),
        )
    return build_result(
        valid=True,
        reason="selected",
        message=None,
        kind_value=kind,
        path_value=selected_path,
        candidates=candidates,
    )



_TUF_MIRROR_FETCH_MAX_BYTES = 16 * 1024 * 1024
_TUF_MIRROR_FETCH_DEFAULT_MAX_BYTES = 1024 * 1024
_TUF_MIRROR_FETCH_MAX_TIMEOUT_MS = 60_000
_TUF_MIRROR_FETCH_DEFAULT_TIMEOUT_MS = 10_000


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


@dataclass(frozen=True)
class _TufMirrorFetchOutcome:
    attempt: TufMirrorFetchAttempt
    fetched: bool
    bytes: bytes = b""
    sha256: Optional[str] = None
    length: Optional[int] = None


def _is_non_bool_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _fetch_error_message(error: Any) -> str:
    message = str(error)
    return f"{message[:200]}..." if len(message) > 200 else message


def _validate_tuf_mirror_fetch_options(
    *,
    expected_sha256: Any,
    expected_length: Any,
    max_bytes: Any,
    timeout_ms: Any,
) -> tuple[Optional[str], Optional[str], Optional[int], int, int]:
    resolved_max_bytes = (
        _TUF_MIRROR_FETCH_DEFAULT_MAX_BYTES if max_bytes is None else max_bytes
    )
    if (
        not _is_non_bool_int(resolved_max_bytes)
        or resolved_max_bytes < 1
        or resolved_max_bytes > _TUF_MIRROR_FETCH_MAX_BYTES
    ):
        return (
            f"TUF mirror fetch max_bytes must be an integer between 1 and "
            f"{_TUF_MIRROR_FETCH_MAX_BYTES}.",
            None,
            None,
            0,
            _TUF_MIRROR_FETCH_DEFAULT_TIMEOUT_MS,
        )
    resolved_timeout_ms = (
        _TUF_MIRROR_FETCH_DEFAULT_TIMEOUT_MS if timeout_ms is None else timeout_ms
    )
    if (
        not _is_non_bool_int(resolved_timeout_ms)
        or resolved_timeout_ms < 1
        or resolved_timeout_ms > _TUF_MIRROR_FETCH_MAX_TIMEOUT_MS
    ):
        return (
            f"TUF mirror fetch timeout_ms must be an integer between 1 and "
            f"{_TUF_MIRROR_FETCH_MAX_TIMEOUT_MS}.",
            None,
            None,
            resolved_max_bytes,
            0,
        )
    if expected_sha256 is not None and (
        not isinstance(expected_sha256, str)
        or _SHA256_HEX.fullmatch(expected_sha256) is None
    ):
        return (
            "TUF mirror fetch expected_sha256 must be 64 lowercase hex characters.",
            None,
            None,
            resolved_max_bytes,
            resolved_timeout_ms,
        )
    if expected_length is not None and (
        not _is_non_bool_int(expected_length)
        or expected_length < 0
        or expected_length > resolved_max_bytes
    ):
        return (
            "TUF mirror fetch expected_length must be an integer between 0 and max_bytes.",
            None,
            None,
            resolved_max_bytes,
            resolved_timeout_ms,
        )
    return (
        None,
        expected_sha256,
        expected_length,
        resolved_max_bytes,
        resolved_timeout_ms,
    )


def _set_response_socket_timeout(response: Any, timeout_seconds: float) -> None:
    try:
        sock = response.fp.raw._sock
    except Exception:
        return
    try:
        sock.settimeout(max(0.001, timeout_seconds))
    except Exception:
        return


def _attempt_fetch_tuf_mirror(
    candidate: TufMirrorCandidate,
    *,
    opener: urllib.request.OpenerDirector,
    deadline: float,
    max_bytes: int,
    expected_sha256: Optional[str],
    expected_length: Optional[int],
) -> _TufMirrorFetchOutcome:
    def failed(
        reason: str, message: str, http_status: Optional[int] = None
    ) -> _TufMirrorFetchOutcome:
        return _TufMirrorFetchOutcome(
            attempt=TufMirrorFetchAttempt(
                mirror_index=candidate.mirror_index,
                url=candidate.url,
                reason=reason,
                http_status=http_status,
                message=message,
            ),
            fetched=False,
        )

    response: Any = None
    watchdog: Optional[threading.Timer] = None
    timed_out = False
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return failed("TUF_MIRROR_FETCH_TIMEOUT", "Mirror fetch timed out.")
        request = urllib.request.Request(
            candidate.url,
            headers={"Accept": "*/*"},
            method="GET",
        )
        try:
            response = opener.open(request, timeout=remaining)
        except urllib.error.HTTPError as error:
            status = error.code
            try:
                error.close()
            except Exception:
                pass
            if 300 <= status < 400:
                return failed(
                    "TUF_MIRROR_FETCH_REDIRECT",
                    f"Mirror redirect refused (HTTP {status}).",
                    status,
                )
            return failed(
                "TUF_MIRROR_FETCH_HTTP_STATUS",
                f"Mirror returned HTTP {status}.",
                status,
            )
        except Exception as error:
            if time.monotonic() >= deadline or _is_timeout_error(error):
                return failed("TUF_MIRROR_FETCH_TIMEOUT", "Mirror fetch timed out.")
            return failed("TUF_MIRROR_FETCH_NETWORK", _fetch_error_message(error))

        if time.monotonic() >= deadline:
            return failed("TUF_MIRROR_FETCH_TIMEOUT", "Mirror fetch timed out.")
        status = getattr(response, "status", None)
        if status is None:
            status = response.getcode()
        if status is not None and 300 <= int(status) < 400:
            return failed(
                "TUF_MIRROR_FETCH_REDIRECT",
                f"Mirror redirect refused (HTTP {status}).",
                int(status),
            )
        if status != 200:
            return failed(
                "TUF_MIRROR_FETCH_HTTP_STATUS",
                f"Mirror returned HTTP {status}.",
                int(status) if isinstance(status, int) else None,
            )
        headers = response.headers
        content_length_header = headers.get("Content-Length") if headers is not None else None
        expected_content_length: Optional[int] = None
        if (
            isinstance(content_length_header, str)
            and content_length_header.strip().isdigit()
        ):
            expected_content_length = int(content_length_header.strip())
            if expected_content_length > max_bytes:
                return failed(
                    "TUF_MIRROR_FETCH_TOO_LARGE",
                    f"Mirror response exceeds {max_bytes} bytes.",
                )

        def on_deadline() -> None:
            nonlocal timed_out
            timed_out = True
            try:
                response.close()
            except Exception:
                pass

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return failed("TUF_MIRROR_FETCH_TIMEOUT", "Mirror fetch timed out.")
        watchdog = threading.Timer(remaining, on_deadline)
        watchdog.daemon = True
        watchdog.start()
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = deadline - time.monotonic()
            if timed_out or remaining <= 0:
                return failed("TUF_MIRROR_FETCH_TIMEOUT", "Mirror fetch timed out.")
            if expected_content_length is not None and total >= expected_content_length:
                break
            _set_response_socket_timeout(response, remaining)
            chunk = response.read(min(65536, max_bytes + 1 - total))
            if timed_out:
                return failed("TUF_MIRROR_FETCH_TIMEOUT", "Mirror fetch timed out.")
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return failed(
                    "TUF_MIRROR_FETCH_TOO_LARGE",
                    f"Mirror response exceeds {max_bytes} bytes.",
                )
            chunks.append(chunk)
        if timed_out or time.monotonic() >= deadline:
            return failed("TUF_MIRROR_FETCH_TIMEOUT", "Mirror fetch timed out.")
        if expected_content_length is not None and total != expected_content_length:
            return failed(
                "TUF_MIRROR_FETCH_NETWORK",
                f"Mirror response ended after {total} of {expected_content_length} bytes.",
            )
        content = b"".join(chunks)
        length = len(content)
        if expected_length is not None and length != expected_length:
            return failed(
                "TUF_MIRROR_FETCH_LENGTH_MISMATCH",
                f"Mirror response length {length} did not match expected {expected_length}.",
            )
        digest = hashlib.sha256(content).hexdigest()
        if expected_sha256 is not None and digest != expected_sha256:
            return failed(
                "TUF_MIRROR_FETCH_DIGEST_MISMATCH",
                "Mirror response SHA-256 did not match expected digest.",
            )
        return _TufMirrorFetchOutcome(
            attempt=TufMirrorFetchAttempt(
                mirror_index=candidate.mirror_index,
                url=candidate.url,
                reason="fetched",
                http_status=200,
            ),
            fetched=True,
            bytes=content,
            sha256=digest,
            length=length,
        )
    except Exception as error:
        if timed_out or time.monotonic() >= deadline or _is_timeout_error(error):
            return failed("TUF_MIRROR_FETCH_TIMEOUT", "Mirror fetch timed out.")
        return failed("TUF_MIRROR_FETCH_NETWORK", _fetch_error_message(error))
    finally:
        if watchdog is not None:
            watchdog.cancel()
        if response is not None:
            try:
                response.close()
            except Exception:
                pass


def _is_timeout_error(error: Any) -> bool:
    if isinstance(error, (TimeoutError, socket.timeout)):
        return True
    if isinstance(error, urllib.error.URLError):
        reason = getattr(error, "reason", None)
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return True
        return "timed out" in str(reason).lower()
    return False


def fetch_tuf_mirror_resource(
    *,
    root: BytesLike,
    mirrors: BytesLike,
    expected_root_sha256: str,
    kind: str,
    path: str,
    previous_mirrors: Optional[BytesLike] = None,
    repository_id: Optional[str] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    expected_sha256: Optional[str] = None,
    expected_length: Optional[int] = None,
    max_bytes: Optional[int] = None,
    timeout_ms: Optional[int] = None,
    require_pqc: bool = True,
) -> TufMirrorFetchResult:
    """Fetch one bounded metadata or target resource from verified mirrors.

    Runs full root-pinned mirrors verification and candidate selection first,
    then fetches the selected path in declared mirror order. Redirects are
    refused, responses are size-capped, the whole operation is time-bounded,
    and optional expected length/SHA-256 checks must pass before bytes are
    returned. No TUF metadata signatures are verified by this helper.
    """
    selection = select_tuf_mirror_candidates(
        root=root,
        mirrors=mirrors,
        expected_root_sha256=expected_root_sha256,
        kind=kind,
        path=path,
        previous_mirrors=previous_mirrors,
        repository_id=repository_id,
        now=now,
        require_pqc=require_pqc,
    )

    def build_result(
        *,
        valid: bool,
        reason: str,
        message: Optional[str],
        kind_value: str,
        path_value: str,
        candidates: Sequence[TufMirrorCandidate],
        attempts: Sequence[TufMirrorFetchAttempt] = (),
        fetched: bool = False,
        url: Optional[str] = None,
        sha256: Optional[str] = None,
        length: Optional[int] = None,
        content: bytes = b"",
    ) -> TufMirrorFetchResult:
        return TufMirrorFetchResult(
            valid=valid,
            role="mirrors",
            reason=reason,
            kind=kind_value,
            path=path_value,
            root_sha256=selection.root_sha256,
            document_sha256=selection.document_sha256,
            checks=selection.checks,
            candidates=tuple(candidates),
            attempts=tuple(attempts),
            fetched=fetched,
            message=message,
            repository_id=selection.repository_id,
            version=selection.version,
            root_version=selection.root_version,
            signed_sha256=selection.signed_sha256,
            expires=selection.expires,
            threshold=selection.threshold,
            valid_signature_count=selection.valid_signature_count,
            signature_checks=selection.signature_checks,
            mirror_count=selection.mirror_count,
            url=url,
            sha256=sha256,
            length=length,
            bytes=content,
        )

    if not selection.valid:
        return build_result(
            valid=False,
            reason=selection.reason,
            message=selection.message,
            kind_value=kind,
            path_value=path,
            candidates=(),
        )

    (
        option_error,
        resolved_expected_sha256,
        resolved_expected_length,
        resolved_max_bytes,
        resolved_timeout_ms,
    ) = _validate_tuf_mirror_fetch_options(
        expected_sha256=expected_sha256,
        expected_length=expected_length,
        max_bytes=max_bytes,
        timeout_ms=timeout_ms,
    )
    if option_error is not None:
        return build_result(
            valid=False,
            reason="TUF_MIRROR_FETCH_INVALID",
            message=option_error,
            kind_value=selection.kind,
            path_value=selection.path,
            candidates=selection.candidates,
        )

    attempts: list[TufMirrorFetchAttempt] = []
    deadline = time.monotonic() + resolved_timeout_ms / 1000.0
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
    )
    for index, candidate in enumerate(selection.candidates):
        if index > 0 and time.monotonic() >= deadline:
            break
        outcome = _attempt_fetch_tuf_mirror(
            candidate,
            opener=opener,
            deadline=deadline,
            max_bytes=resolved_max_bytes,
            expected_sha256=resolved_expected_sha256,
            expected_length=resolved_expected_length,
        )
        attempts.append(outcome.attempt)
        if outcome.fetched:
            return build_result(
                valid=True,
                reason="fetched",
                message=None,
                kind_value=selection.kind,
                path_value=selection.path,
                candidates=selection.candidates,
                attempts=attempts,
                fetched=True,
                url=candidate.url,
                sha256=outcome.sha256,
                length=outcome.length,
                content=outcome.bytes,
            )
    return build_result(
        valid=False,
        reason="TUF_MIRROR_FETCH_FAILED",
        message="All mirror candidates failed.",
        kind_value=selection.kind,
        path_value=selection.path,
        candidates=selection.candidates,
        attempts=attempts,
    )



def verify_tuf_snapshot_metadata(
    *,
    root: BytesLike,
    snapshot: BytesLike,
    expected_root_sha256: str,
    targets: Optional[BytesLike] = None,
    delegated_roles: Optional[Mapping[str, BytesLike]] = None,
    previous_snapshot: Optional[BytesLike] = None,
    repository_id: Optional[str] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    require_pqc: bool = True,
) -> TufSnapshotVerification:
    """Verify a local TUF snapshot document against a pinned root digest.

    Checks root threshold/expiry, the root-configured snapshot role,
    snapshot threshold/root binding/expiry bounds, optional previous-snapshot
    version ``+1`` progression, and optional exact bindings to supplied
    targets and delegated targets documents.
    """
    checks: dict[str, Any] = {
        "root_sha256_matches": False,
        "root_threshold_verified": False,
        "root_not_expired": False,
        "snapshot_role_configured": False,
        "snapshot_threshold_verified": False,
        "root_binding_verified": False,
        "snapshot_expiry_within_root": False,
        "not_expired": False,
        "version_progression_verified": None,
        "targets_binding_verified": None,
        "delegated_bindings_verified": None,
    }
    details: dict[str, Any] = {
        "repository_id": None,
        "version": None,
        "root_version": None,
        "signed_sha256": None,
        "expires": None,
        "threshold": None,
        "valid_signature_count": None,
        "signature_checks": (),
    }
    root_sha = ""
    document_sha = ""
    try:
        root_bytes = _to_bytes(root)
        snapshot_bytes = _to_bytes(snapshot)
        root_sha = _sha256_hex(root_bytes)
        document_sha = _sha256_hex(snapshot_bytes)
        if not isinstance(expected_root_sha256, str) or _SHA256_HEX.fullmatch(expected_root_sha256) is None:
            _fail(
                "TUF_ROOT_SHA256_INVALID",
                "Expected root SHA-256 must be 64 lowercase hex characters.",
            )
        checks["root_sha256_matches"] = root_sha == expected_root_sha256
        if not checks["root_sha256_matches"]:
            _fail(
                "TUF_ROOT_SHA256_MISMATCH",
                "Root document does not match the expected SHA-256.",
            )
        now_ms = _resolve_now_ms(now)
        root_parsed = _parse_root_metadata_bytes(root_bytes, repository_id)
        root_signed = root_parsed.signed
        details["repository_id"] = root_signed["signet"]["repository_id"]
        details["root_version"] = int(float(root_signed["version"]))
        root_verdict = _verify_tuf_threshold(
            root_parsed.envelope,
            root_signed,
            root_signed["roles"]["root"],
            "root",
            require_pqc=require_pqc,
        )
        checks["root_threshold_verified"] = root_verdict.verified
        if not root_verdict.verified:
            _fail("TUF_THRESHOLD_NOT_MET", "TUF root signature threshold was not met.")
        checks["root_not_expired"] = not _is_expired(root_signed["expires"], now_ms)
        if not checks["root_not_expired"]:
            _fail("TUF_ROOT_EXPIRED", "The TUF root metadata is expired.")

        snapshot_role = root_signed["roles"].get("snapshot")
        checks["snapshot_role_configured"] = bool(snapshot_role)
        if not snapshot_role:
            _fail(
                "TUF_SNAPSHOT_ROLE_NOT_CONFIGURED",
                "Root does not configure a snapshot role.",
            )

        parsed = _parse_tuf_metadata_bytes(
            snapshot_bytes,
            root_signed["signet"]["repository_id"],
            "snapshot",
        )
        signed = parsed.signed
        details["version"] = int(float(signed["version"]))
        details["signed_sha256"] = _canonical_signed_sha256(signed)
        details["expires"] = signed["expires"]
        checks["root_binding_verified"] = (
            float(signed["signet"]["root_version"]) == float(root_signed["version"])
            and signed["signet"]["root_sha256"] == root_sha
        )
        if not checks["root_binding_verified"]:
            _fail(
                "TUF_SNAPSHOT_ROOT_MISMATCH",
                "Snapshot metadata is bound to a different root version or digest.",
            )
        verdict = _verify_tuf_threshold(
            parsed.envelope,
            signed,
            snapshot_role,
            "snapshot",
            root_signed["keys"],
            require_pqc=require_pqc,
        )
        details["threshold"] = verdict.threshold
        details["valid_signature_count"] = len(verdict.valid_key_ids)
        details["signature_checks"] = verdict.signatures
        checks["snapshot_threshold_verified"] = verdict.verified
        if not verdict.verified:
            _fail(
                "TUF_THRESHOLD_NOT_MET",
                "TUF snapshot signature threshold was not met.",
            )
        checks["not_expired"] = not _is_expired(signed["expires"], now_ms)
        if not checks["not_expired"]:
            _fail("TUF_METADATA_EXPIRED", "TUF snapshot metadata is expired.")
        checks["snapshot_expiry_within_root"] = _parse_tuf_expiry(
            signed["expires"]
        ) <= _parse_tuf_expiry(root_signed["expires"])
        if not checks["snapshot_expiry_within_root"]:
            _fail(
                "TUF_SNAPSHOT_EXPIRY_INVALID",
                "Snapshot metadata cannot outlive its signing root.",
            )

        if previous_snapshot is not None:
            previous = _parse_tuf_metadata_bytes(
                _to_bytes(previous_snapshot),
                root_signed["signet"]["repository_id"],
                "snapshot",
            )
            checks["version_progression_verified"] = (
                float(signed["version"]) == float(previous.signed["version"]) + 1
            )
            if not checks["version_progression_verified"]:
                _fail(
                    "TUF_VERSION_ROLLBACK",
                    "TUF snapshot versions must advance by exactly one.",
                )

        if targets is not None:
            targets_bytes = _to_bytes(targets)
            targets_parsed = _parse_tuf_metadata_bytes(
                targets_bytes,
                root_signed["signet"]["repository_id"],
                "targets",
            )
            if targets_parsed.signed.get("signet", {}).get("role_name") is not None:
                checks["targets_binding_verified"] = False
                _fail(
                    "TUF_TARGETS_ROLE_MISMATCH",
                    "Supplied top-level targets metadata must not declare a Signet role_name.",
                )
            targets_meta = signed["meta"]["targets.json"]
            checks["targets_binding_verified"] = (
                float(targets_meta["version"])
                == float(targets_parsed.signed["version"])
                and float(targets_meta["length"]) == len(targets_bytes)
                and targets_meta["hashes"]["sha256"] == _sha256_hex(targets_bytes)
            )
            if not checks["targets_binding_verified"]:
                _fail(
                    "TUF_SNAPSHOT_TARGETS_MISMATCH",
                    "Snapshot metadata is not bound to the supplied targets version, length, and digest.",
                )

        if delegated_roles:
            verified = True
            for role_name, document in delegated_roles.items():
                if not isinstance(role_name, str) or not _is_valid_delegated_role_name(role_name):
                    _fail(
                        "TUF_DELEGATION_ROLE_INVALID",
                        "Delegated targets role name must be a valid delegated role name and not a top-level role.",
                    )
                role_bytes = _to_bytes(document)
                role_parsed = _parse_tuf_metadata_bytes(
                    role_bytes,
                    root_signed["signet"]["repository_id"],
                    "targets",
                )
                if role_parsed.signed.get("signet", {}).get("role_name") != role_name:
                    checks["delegated_bindings_verified"] = False
                    _fail(
                        "TUF_DELEGATED_ROLE_MISMATCH",
                        f"Delegated targets metadata role_name must match delegated role {role_name}.",
                    )
                meta = signed["meta"].get(f"{role_name}.json")
                if (
                    meta is None
                    or float(meta["version"]) != float(role_parsed.signed["version"])
                    or float(meta["length"]) != len(role_bytes)
                    or meta["hashes"]["sha256"] != _sha256_hex(role_bytes)
                ):
                    verified = False
                    break
            checks["delegated_bindings_verified"] = verified
            if not verified:
                _fail(
                    "TUF_SNAPSHOT_DELEGATED_MISMATCH",
                    "Snapshot metadata is not bound to the supplied delegated targets metadata.",
                )

        return TufSnapshotVerification(
            valid=True,
            role="snapshot",
            reason="verified",
            root_sha256=root_sha,
            document_sha256=document_sha,
            checks=TufSnapshotChecks(**checks),
            **details,
        )
    except _TufError as error:
        return TufSnapshotVerification(
            valid=False,
            role="snapshot",
            reason=error.code,
            message=error.message,
            root_sha256=root_sha,
            document_sha256=document_sha,
            checks=TufSnapshotChecks(**checks),
            **details,
        )


def verify_tuf_timestamp_metadata(
    *,
    root: BytesLike,
    timestamp: BytesLike,
    expected_root_sha256: str,
    snapshot: Optional[BytesLike] = None,
    previous_timestamp: Optional[BytesLike] = None,
    repository_id: Optional[str] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    require_pqc: bool = True,
) -> TufTimestampVerification:
    """Verify a local TUF timestamp document against a pinned root digest.

    Checks root threshold/expiry, the root-configured timestamp role,
    timestamp threshold/root binding/expiry bounds, optional previous-timestamp
    version ``+1`` progression, and optional exact binding to a supplied
    snapshot document.
    """
    checks: dict[str, Any] = {
        "root_sha256_matches": False,
        "root_threshold_verified": False,
        "root_not_expired": False,
        "timestamp_role_configured": False,
        "timestamp_threshold_verified": False,
        "root_binding_verified": False,
        "timestamp_expiry_within_root": False,
        "timestamp_expiry_within_snapshot": None,
        "snapshot_binding_verified": None,
        "not_expired": False,
        "version_progression_verified": None,
    }
    details: dict[str, Any] = {
        "repository_id": None,
        "version": None,
        "root_version": None,
        "signed_sha256": None,
        "expires": None,
        "threshold": None,
        "valid_signature_count": None,
        "signature_checks": (),
    }
    root_sha = ""
    document_sha = ""
    try:
        root_bytes = _to_bytes(root)
        timestamp_bytes = _to_bytes(timestamp)
        root_sha = _sha256_hex(root_bytes)
        document_sha = _sha256_hex(timestamp_bytes)
        if not isinstance(expected_root_sha256, str) or _SHA256_HEX.fullmatch(expected_root_sha256) is None:
            _fail(
                "TUF_ROOT_SHA256_INVALID",
                "Expected root SHA-256 must be 64 lowercase hex characters.",
            )
        checks["root_sha256_matches"] = root_sha == expected_root_sha256
        if not checks["root_sha256_matches"]:
            _fail(
                "TUF_ROOT_SHA256_MISMATCH",
                "Root document does not match the expected SHA-256.",
            )
        now_ms = _resolve_now_ms(now)
        root_parsed = _parse_root_metadata_bytes(root_bytes, repository_id)
        root_signed = root_parsed.signed
        details["repository_id"] = root_signed["signet"]["repository_id"]
        details["root_version"] = int(float(root_signed["version"]))
        root_verdict = _verify_tuf_threshold(
            root_parsed.envelope,
            root_signed,
            root_signed["roles"]["root"],
            "root",
            require_pqc=require_pqc,
        )
        checks["root_threshold_verified"] = root_verdict.verified
        if not root_verdict.verified:
            _fail("TUF_THRESHOLD_NOT_MET", "TUF root signature threshold was not met.")
        checks["root_not_expired"] = not _is_expired(root_signed["expires"], now_ms)
        if not checks["root_not_expired"]:
            _fail("TUF_ROOT_EXPIRED", "The TUF root metadata is expired.")

        timestamp_role = root_signed["roles"].get("timestamp")
        checks["timestamp_role_configured"] = bool(timestamp_role)
        if not timestamp_role:
            _fail(
                "TUF_TIMESTAMP_ROLE_NOT_CONFIGURED",
                "Root does not configure a timestamp role.",
            )

        parsed = _parse_tuf_metadata_bytes(
            timestamp_bytes,
            root_signed["signet"]["repository_id"],
            "timestamp",
        )
        signed = parsed.signed
        details["version"] = int(float(signed["version"]))
        details["signed_sha256"] = _canonical_signed_sha256(signed)
        details["expires"] = signed["expires"]
        checks["root_binding_verified"] = (
            float(signed["signet"]["root_version"]) == float(root_signed["version"])
            and signed["signet"]["root_sha256"] == root_sha
        )
        if not checks["root_binding_verified"]:
            _fail(
                "TUF_TIMESTAMP_ROOT_MISMATCH",
                "Timestamp metadata is bound to a different root version or digest.",
            )
        verdict = _verify_tuf_threshold(
            parsed.envelope,
            signed,
            timestamp_role,
            "timestamp",
            root_signed["keys"],
            require_pqc=require_pqc,
        )
        details["threshold"] = verdict.threshold
        details["valid_signature_count"] = len(verdict.valid_key_ids)
        details["signature_checks"] = verdict.signatures
        checks["timestamp_threshold_verified"] = verdict.verified
        if not verdict.verified:
            _fail(
                "TUF_THRESHOLD_NOT_MET",
                "TUF timestamp signature threshold was not met.",
            )
        checks["not_expired"] = not _is_expired(signed["expires"], now_ms)
        if not checks["not_expired"]:
            _fail("TUF_METADATA_EXPIRED", "TUF timestamp metadata is expired.")
        checks["timestamp_expiry_within_root"] = _parse_tuf_expiry(
            signed["expires"]
        ) <= _parse_tuf_expiry(root_signed["expires"])
        if not checks["timestamp_expiry_within_root"]:
            _fail(
                "TUF_TIMESTAMP_EXPIRY_INVALID",
                "Timestamp metadata cannot outlive its signing root.",
            )

        if snapshot is not None:
            snapshot_bytes = _to_bytes(snapshot)
            snapshot_parsed = _parse_tuf_metadata_bytes(
                snapshot_bytes,
                root_signed["signet"]["repository_id"],
                "snapshot",
            )
            checks["timestamp_expiry_within_snapshot"] = _parse_tuf_expiry(
                signed["expires"]
            ) <= _parse_tuf_expiry(snapshot_parsed.signed["expires"])
            if not checks["timestamp_expiry_within_snapshot"]:
                _fail(
                    "TUF_TIMESTAMP_EXPIRY_INVALID",
                    "Timestamp metadata cannot outlive its bound snapshot.",
                )
            snapshot_meta = signed["meta"]["snapshot.json"]
            checks["snapshot_binding_verified"] = (
                float(snapshot_meta["version"])
                == float(snapshot_parsed.signed["version"])
                and float(snapshot_meta["length"]) == len(snapshot_bytes)
                and snapshot_meta["hashes"]["sha256"] == _sha256_hex(snapshot_bytes)
            )
            if not checks["snapshot_binding_verified"]:
                _fail(
                    "TUF_TIMESTAMP_SNAPSHOT_MISMATCH",
                    "Timestamp metadata is not bound to the supplied snapshot version, length, and digest.",
                )

        if previous_timestamp is not None:
            previous = _parse_tuf_metadata_bytes(
                _to_bytes(previous_timestamp),
                root_signed["signet"]["repository_id"],
                "timestamp",
            )
            checks["version_progression_verified"] = (
                float(signed["version"]) == float(previous.signed["version"]) + 1
            )
            if not checks["version_progression_verified"]:
                _fail(
                    "TUF_VERSION_ROLLBACK",
                    "TUF timestamp versions must advance by exactly one.",
                )

        return TufTimestampVerification(
            valid=True,
            role="timestamp",
            reason="verified",
            root_sha256=root_sha,
            document_sha256=document_sha,
            checks=TufTimestampChecks(**checks),
            **details,
        )
    except _TufError as error:
        return TufTimestampVerification(
            valid=False,
            role="timestamp",
            reason=error.code,
            message=error.message,
            root_sha256=root_sha,
            document_sha256=document_sha,
            checks=TufTimestampChecks(**checks),
            **details,
        )



def fetch_tuf_verified_metadata(
    *,
    root: BytesLike,
    mirrors: BytesLike,
    expected_root_sha256: str,
    previous_mirrors: Optional[BytesLike] = None,
    previous_targets: Optional[BytesLike] = None,
    previous_snapshot: Optional[BytesLike] = None,
    previous_timestamp: Optional[BytesLike] = None,
    previous_delegated_roles: Optional[Mapping[str, BytesLike]] = None,
    repository_id: Optional[str] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    max_bytes: Optional[int] = None,
    timeout_ms: Optional[int] = None,
    require_pqc: bool = True,
) -> TufMetadataSyncResult:
    """Fetch and verify a repository metadata bundle from verified mirrors.

    Verifies the pinned root first, then fetches and verifies the current
    ``timestamp``/``snapshot``/``targets`` documents (and every snapshot-bound
    delegated targets role) in dependency order using the supplied verified
    mirrors metadata. Legacy root/targets repositories fetch unversioned
    ``targets.json``. The shared timeout budget bounds the whole operation.
    Root rotation, target-content installation, and online timestamp
    scheduling are not performed; the verified result can be persisted locally
    with ``create_tuf_client_state``.
    """
    root_verification = verify_tuf_root_metadata(
        root=root,
        expected_sha256=expected_root_sha256,
        repository_id=repository_id,
        now=now,
        require_pqc=require_pqc,
    )
    base_kwargs: dict[str, Any] = {
        "root_sha256": root_verification.document_sha256,
        "root_version": root_verification.version,
        "repository_id": root_verification.repository_id,
        "consistent_snapshot": root_verification.consistent_snapshot,
    }
    if not root_verification.valid:
        return TufMetadataSyncResult(
            valid=False,
            reason=root_verification.reason,
            message=root_verification.message,
            **base_kwargs,
        )

    root_bytes = _to_bytes(root)
    root_parsed = _parse_root_metadata_bytes(root_bytes, repository_id)
    root_signed = root_parsed.signed
    (
        option_error,
        _,
        _,
        resolved_max_bytes,
        resolved_timeout_ms,
    ) = _validate_tuf_mirror_fetch_options(
        expected_sha256=None,
        expected_length=None,
        max_bytes=max_bytes,
        timeout_ms=timeout_ms,
    )
    if option_error is not None:
        return TufMetadataSyncResult(
            valid=False,
            reason="TUF_METADATA_SYNC_INVALID",
            message=option_error,
            **base_kwargs,
        )

    attempts: list[TufMirrorFetchAttempt] = []
    deadline = time.monotonic() + resolved_timeout_ms / 1000.0

    def fail(
        reason: str,
        message: Optional[str] = None,
        failed_path: Optional[str] = None,
        verification: Optional[TufTargetsVerification] = None,
    ) -> TufMetadataSyncResult:
        return TufMetadataSyncResult(
            valid=False,
            reason=reason,
            message=message,
            failed_path=failed_path,
            verification=verification,
            attempts=tuple(attempts),
            **base_kwargs,
        )

    def fetch_document(
        path: str,
        expected_length: Optional[int] = None,
        expected_sha256: Optional[str] = None,
    ) -> tuple[Optional[TufSyncedMetadataDocument], Optional[TufMetadataSyncResult]]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return (
                None,
                fail(
                    "TUF_METADATA_SYNC_TIMEOUT",
                    f"Metadata sync timed out before fetching {path}.",
                    path,
                ),
            )
        attempt_timeout_ms = min(
            resolved_timeout_ms,
            max(1, int(math.ceil(remaining * 1000.0))),
        )
        fetched = fetch_tuf_mirror_resource(
            root=root,
            mirrors=mirrors,
            expected_root_sha256=expected_root_sha256,
            kind="metadata",
            path=path,
            previous_mirrors=previous_mirrors,
            repository_id=repository_id,
            now=now,
            expected_length=expected_length,
            expected_sha256=expected_sha256,
            max_bytes=resolved_max_bytes,
            timeout_ms=attempt_timeout_ms,
            require_pqc=require_pqc,
        )
        attempts.extend(fetched.attempts)
        if (
            not fetched.valid
            or not fetched.fetched
            or fetched.url is None
            or fetched.sha256 is None
            or fetched.length is None
        ):
            return (
                None,
                fail(
                    fetched.reason,
                    fetched.message or f"Failed to fetch metadata {path}.",
                    path,
                ),
            )
        return (
            TufSyncedMetadataDocument(
                path=path,
                url=fetched.url,
                sha256=fetched.sha256,
                length=fetched.length,
                attempts=tuple(fetched.attempts),
                bytes=fetched.bytes,
            ),
            None,
        )

    roles = root_signed["roles"]
    has_chain_roles = bool(roles.get("snapshot") and roles.get("timestamp"))
    if not has_chain_roles:
        if root_verification.consistent_snapshot:
            return fail(
                "TUF_METADATA_SYNC_REQUIRES_SNAPSHOT_ROLES",
                "Consistent-snapshot roots require paired snapshot and timestamp roles for metadata sync.",
            )
        targets_doc, targets_failure = fetch_document("targets.json")
        if targets_failure is not None:
            return targets_failure
        assert targets_doc is not None
        if time.monotonic() >= deadline:
            return fail(
                "TUF_METADATA_SYNC_TIMEOUT",
                "Metadata sync timed out before verifying targets.json.",
                targets_doc.path,
            )
        verification = verify_tuf_targets_metadata(
            root=root,
            targets=targets_doc.bytes,
            expected_root_sha256=expected_root_sha256,
            previous_targets=previous_targets,
            previous_snapshot=previous_snapshot,
            previous_timestamp=previous_timestamp,
            previous_delegated_roles=previous_delegated_roles,
            repository_id=repository_id,
            now=now,
            require_pqc=require_pqc,
        )
        if not verification.valid:
            return fail(
                verification.reason,
                verification.message or "Targets metadata verification failed.",
                targets_doc.path,
                verification=verification,
            )
        return TufMetadataSyncResult(
            valid=True,
            reason="synced",
            targets=targets_doc,
            verification=verification,
            attempts=tuple(attempts),
            **base_kwargs,
        )

    timestamp_doc, timestamp_failure = fetch_document("timestamp.json")
    if timestamp_failure is not None:
        return timestamp_failure
    assert timestamp_doc is not None
    timestamp_initial = verify_tuf_timestamp_metadata(
        root=root,
        timestamp=timestamp_doc.bytes,
        expected_root_sha256=expected_root_sha256,
        previous_timestamp=previous_timestamp,
        repository_id=repository_id,
        now=now,
        require_pqc=require_pqc,
    )
    if not timestamp_initial.valid:
        return fail(
            timestamp_initial.reason,
            timestamp_initial.message or "Timestamp metadata verification failed.",
            timestamp_doc.path,
        )
    repo_id = root_signed["signet"]["repository_id"]
    parsed_timestamp = _parse_tuf_metadata_bytes(
        timestamp_doc.bytes,
        repo_id,
        "timestamp",
    )
    snapshot_meta = parsed_timestamp.signed["meta"]["snapshot.json"]
    snapshot_version = int(float(snapshot_meta["version"]))
    snapshot_path = (
        f"{snapshot_version}.snapshot.json"
        if root_verification.consistent_snapshot
        else "snapshot.json"
    )
    snapshot_doc, snapshot_failure = fetch_document(
        snapshot_path,
        int(float(snapshot_meta["length"])),
        snapshot_meta["hashes"]["sha256"],
    )
    if snapshot_failure is not None:
        return snapshot_failure
    assert snapshot_doc is not None
    snapshot_verification = verify_tuf_snapshot_metadata(
        root=root,
        snapshot=snapshot_doc.bytes,
        expected_root_sha256=expected_root_sha256,
        previous_snapshot=previous_snapshot,
        repository_id=repository_id,
        now=now,
        require_pqc=require_pqc,
    )
    if not snapshot_verification.valid:
        return fail(
            snapshot_verification.reason,
            snapshot_verification.message or "Snapshot metadata verification failed.",
            snapshot_doc.path,
        )
    timestamp_bound = verify_tuf_timestamp_metadata(
        root=root,
        timestamp=timestamp_doc.bytes,
        snapshot=snapshot_doc.bytes,
        expected_root_sha256=expected_root_sha256,
        previous_timestamp=previous_timestamp,
        repository_id=repository_id,
        now=now,
        require_pqc=require_pqc,
    )
    if not timestamp_bound.valid:
        return fail(
            timestamp_bound.reason,
            timestamp_bound.message or "Timestamp metadata verification failed.",
            timestamp_doc.path,
        )

    parsed_snapshot = _parse_tuf_metadata_bytes(
        snapshot_doc.bytes,
        repo_id,
        "snapshot",
    )
    snapshot_entries = parsed_snapshot.signed["meta"]
    targets_meta = snapshot_entries["targets.json"]
    targets_version = int(float(targets_meta["version"]))
    targets_path = (
        f"{targets_version}.targets.json"
        if root_verification.consistent_snapshot
        else "targets.json"
    )
    targets_doc, targets_failure = fetch_document(
        targets_path,
        int(float(targets_meta["length"])),
        targets_meta["hashes"]["sha256"],
    )
    if targets_failure is not None:
        return targets_failure
    assert targets_doc is not None

    delegated_entries = sorted(
        (
            (
                name[:-5],
                int(float(meta["version"])),
                int(float(meta["length"])),
                meta["hashes"]["sha256"],
            )
            for name, meta in snapshot_entries.items()
            if name != "targets.json"
        ),
        key=lambda entry: entry[0],
    )
    delegated_docs: dict[str, TufSyncedMetadataDocument] = {}
    delegated_bytes: dict[str, bytes] = {}
    for role_name, version, expected_length, expected_sha256 in delegated_entries:
        path = (
            f"{version}.{role_name}.json"
            if root_verification.consistent_snapshot
            else f"{role_name}.json"
        )
        delegated_doc, delegated_failure = fetch_document(
            path,
            expected_length,
            expected_sha256,
        )
        if delegated_failure is not None:
            return delegated_failure
        assert delegated_doc is not None
        delegated_docs[role_name] = delegated_doc
        delegated_bytes[role_name] = delegated_doc.bytes

    if time.monotonic() >= deadline:
        return fail(
            "TUF_METADATA_SYNC_TIMEOUT",
            "Metadata sync timed out before verifying the metadata bundle.",
            targets_doc.path,
        )
    verification = verify_tuf_targets_metadata(
        root=root,
        targets=targets_doc.bytes,
        snapshot=snapshot_doc.bytes,
        timestamp=timestamp_doc.bytes,
        expected_root_sha256=expected_root_sha256,
        previous_targets=previous_targets,
        previous_snapshot=previous_snapshot,
        previous_timestamp=previous_timestamp,
        delegated_roles=delegated_bytes or None,
        previous_delegated_roles=previous_delegated_roles,
        repository_id=repository_id,
        now=now,
        require_pqc=require_pqc,
    )
    if not verification.valid:
        return fail(
            verification.reason,
            verification.message or "Metadata bundle verification failed.",
            verification=verification,
        )
    return TufMetadataSyncResult(
        valid=True,
        reason="synced",
        timestamp=timestamp_doc,
        snapshot=snapshot_doc,
        targets=targets_doc,
        delegated=delegated_docs or None,
        verification=verification,
        attempts=tuple(attempts),
        **base_kwargs,
    )



def _tuf_delegation_role_matches_path(role_def: Mapping[str, Any], target_path: str) -> bool:
    paths = role_def.get("paths")
    if paths is not None:
        return any(_tuf_delegation_path_matches(pattern, target_path) for pattern in paths)
    prefixes = role_def.get("path_hash_prefixes")
    if prefixes is not None:
        digest = _sha256_hex(target_path)
        return any(digest.startswith(prefix) for prefix in prefixes)
    return False


def _resolve_verified_tuf_target(
    *,
    targets: _ParsedMetadata,
    delegated: Mapping[str, _ParsedMetadata],
    target_path: str,
) -> tuple[dict[str, Any], str, int]:
    top_signed = targets.signed
    top_targets = top_signed["targets"]
    if target_path in top_targets:
        return top_targets[target_path], "targets", int(float(top_signed["version"]))
    visited: set[str] = set()

    def search(
        delegations: Optional[Mapping[str, Any]], depth: int
    ) -> Optional[Union[tuple[dict[str, Any], str, int], str]]:
        if not delegations:
            return None
        if depth >= TUF_METADATA_LIMITS["max_delegation_depth"]:
            _fail(
                "TUF_DELEGATION_DEPTH_EXCEEDED",
                f"TUF delegation depth exceeds the limit of {TUF_METADATA_LIMITS['max_delegation_depth']}.",
            )
        for role_def in delegations["roles"]:
            if not _tuf_delegation_role_matches_path(role_def, target_path):
                continue
            name = role_def["name"]
            if name in visited:
                continue
            role = delegated.get(name)
            if role is None:
                _fail(
                    "TUF_DELEGATED_METADATA_NOT_FOUND",
                    f"Delegated targets metadata was not found for role {name}.",
                )
            visited.add(name)
            role_signed = role.signed
            if target_path in role_signed["targets"]:
                return (
                    role_signed["targets"][target_path],
                    name,
                    int(float(role_signed["version"])),
                )
            nested = search(role_signed.get("delegations"), depth + 1)
            if nested == "terminated":
                return "terminated"
            if nested:
                return nested
            if role_def.get("terminating"):
                return "terminated"
        return None

    found = search(top_signed.get("delegations"), 0)
    if not found or found == "terminated":
        _fail(
            "TUF_TARGET_NOT_FOUND",
            "Target path is not present in current targets metadata.",
        )
    assert isinstance(found, tuple)
    return found


def fetch_tuf_verified_target(
    *,
    root: BytesLike,
    mirrors: BytesLike,
    expected_root_sha256: str,
    target_path: str,
    previous_mirrors: Optional[BytesLike] = None,
    previous_targets: Optional[BytesLike] = None,
    previous_snapshot: Optional[BytesLike] = None,
    previous_timestamp: Optional[BytesLike] = None,
    previous_delegated_roles: Optional[Mapping[str, BytesLike]] = None,
    repository_id: Optional[str] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    max_bytes: Optional[int] = None,
    timeout_ms: Optional[int] = None,
    require_pqc: bool = True,
) -> TufVerifiedTargetResult:
    """Sync verified metadata and fetch one verified target content resource.

    Verifies the pinned root and metadata bundle first (see
    ``fetch_tuf_verified_metadata``), resolves ``target_path`` through
    top-level targets or pre-order delegated targets with terminating and
    path-scope semantics, then downloads the hash-prefixed target filename
    (consistent snapshots) or plain target path (legacy) through verified
    mirrors with signed length/SHA-256 checks. Root rotation/update,
    installation state, and publication revocation/verification checks are
    not performed; ``result.metadata`` can be persisted locally with
    ``create_tuf_client_state``.
    """
    target_path_text = target_path if isinstance(target_path, str) else ""
    try:
        _assert_target_path(target_path)
    except _TufError as error:
        return TufVerifiedTargetResult(
            valid=False,
            reason=error.code,
            message=error.message,
            root_sha256="",
            target_path=target_path_text,
        )

    started = time.monotonic()
    metadata = fetch_tuf_verified_metadata(
        root=root,
        mirrors=mirrors,
        expected_root_sha256=expected_root_sha256,
        previous_mirrors=previous_mirrors,
        previous_targets=previous_targets,
        previous_snapshot=previous_snapshot,
        previous_timestamp=previous_timestamp,
        previous_delegated_roles=previous_delegated_roles,
        repository_id=repository_id,
        now=now,
        max_bytes=max_bytes,
        timeout_ms=timeout_ms,
        require_pqc=require_pqc,
    )
    metadata_context: dict[str, Any] = {
        "root_sha256": metadata.root_sha256,
        "root_version": metadata.root_version,
        "repository_id": metadata.repository_id,
        "consistent_snapshot": metadata.consistent_snapshot,
    }

    def fail(
        reason: str,
        message: Optional[str] = None,
        failed_path: Optional[str] = None,
        attempts: Optional[Sequence[TufMirrorFetchAttempt]] = None,
        target_fields: Optional[dict[str, Any]] = None,
    ) -> TufVerifiedTargetResult:
        return TufVerifiedTargetResult(
            valid=False,
            reason=reason,
            message=message,
            failed_path=failed_path,
            target_path=target_path_text,
            attempts=tuple(attempts if attempts is not None else metadata.attempts),
            metadata=metadata,
            **metadata_context,
            **(target_fields or {}),
        )

    if not metadata.valid:
        return fail(metadata.reason, metadata.message, metadata.failed_path)
    if metadata.repository_id is None or metadata.targets is None:
        return fail(
            "TUF_STATE_INVALID",
            "Verified TUF metadata bundle is missing targets metadata.",
        )
    repo_id = metadata.repository_id
    try:
        targets_parsed = _parse_tuf_metadata_bytes(
            metadata.targets.bytes,
            repo_id,
            "targets",
        )
        delegated_parsed = {
            role_name: _parse_tuf_metadata_bytes(
                document.bytes,
                repo_id,
                "targets",
            )
            for role_name, document in (metadata.delegated or {}).items()
        }
        target_record, targets_role, targets_version = _resolve_verified_tuf_target(
            targets=targets_parsed,
            delegated=delegated_parsed,
            target_path=target_path,
        )
    except _TufError as error:
        return fail(error.code, error.message)

    target_sha256 = target_record["hashes"]["sha256"]
    target_length = int(float(target_record["length"]))
    target_filename = (
        _tuf_consistent_target_filename(target_sha256, target_path)
        if metadata.consistent_snapshot
        else target_path
    )
    target_fields = {
        "targets_role": targets_role,
        "targets_version": targets_version,
        "target_sha256": target_sha256,
        "length": target_length,
    }
    resolved_timeout_ms = 10_000 if timeout_ms is None else int(timeout_ms)
    remaining = resolved_timeout_ms / 1000.0 - (time.monotonic() - started)
    if remaining <= 0:
        return fail(
            "TUF_TARGET_FETCH_TIMEOUT",
            "Verified target fetch timed out before downloading target content.",
            target_filename,
            metadata.attempts,
            target_fields,
        )
    effective_max_bytes = 1024 * 1024 if max_bytes is None else int(max_bytes)
    if target_length > effective_max_bytes:
        return fail(
            "TUF_MIRROR_FETCH_TOO_LARGE",
            f"Target content length {target_length} exceeds maxBytes {effective_max_bytes}.",
            target_filename,
            metadata.attempts,
            target_fields,
        )
    fetched = fetch_tuf_mirror_resource(
        root=root,
        mirrors=mirrors,
        expected_root_sha256=expected_root_sha256,
        kind="target",
        path=target_filename,
        previous_mirrors=previous_mirrors,
        repository_id=repository_id,
        now=now,
        expected_length=target_length,
        expected_sha256=target_sha256,
        max_bytes=effective_max_bytes,
        timeout_ms=min(
            60_000,
            max(1, int(math.ceil(remaining * 1000.0))),
        ),
        require_pqc=require_pqc,
    )
    attempts = tuple(list(metadata.attempts) + list(fetched.attempts))
    if (
        not fetched.valid
        or not fetched.fetched
        or fetched.url is None
        or fetched.sha256 is None
        or fetched.length is None
    ):
        return fail(
            fetched.reason,
            fetched.message,
            target_filename,
            attempts,
            target_fields,
        )
    return TufVerifiedTargetResult(
        valid=True,
        reason="fetched",
        target_path=target_path_text,
        attempts=attempts,
        document=TufSyncedMetadataDocument(
            path=target_filename,
            url=fetched.url,
            sha256=fetched.sha256,
            length=fetched.length,
            attempts=tuple(fetched.attempts),
            bytes=fetched.bytes,
        ),
        metadata=metadata,
        **metadata_context,
        **target_fields,
    )




_TUF_TARGET_BATCH_MAX_PATHS = 32


def _validate_tuf_target_batch_paths(
    value: Any,
) -> tuple[Optional[list[str]], Optional[str], Optional[str]]:
    if (
        isinstance(value, (str, bytes, bytearray))
        or not isinstance(value, Sequence)
        or len(value) < 1
        or len(value) > _TUF_TARGET_BATCH_MAX_PATHS
    ):
        return (
            None,
            "TUF_TARGET_PATHS_INVALID",
            f"target_paths must contain between 1 and {_TUF_TARGET_BATCH_MAX_PATHS} target paths.",
        )
    paths: list[str] = []
    seen: set[str] = set()
    seen_case_insensitive: set[str] = set()
    for index, entry in enumerate(value):
        if not isinstance(entry, str) or len(entry) == 0:
            return (
                None,
                "TUF_TARGET_PATHS_INVALID",
                f"target_paths[{index}] must be a non-empty string.",
            )
        if entry in seen:
            return (
                None,
                "TUF_TARGET_PATHS_INVALID",
                "target_paths must not contain duplicate paths.",
            )
        collision_key = entry.lower()
        if collision_key in seen_case_insensitive:
            return (
                None,
                "TUF_TARGET_PATHS_INVALID",
                "target_paths must not contain case-insensitive duplicate paths.",
            )
        try:
            _assert_target_path(entry)
        except _TufError as error:
            return (
                None,
                error.code,
                f"target_paths[{index}]: {error.message}",
            )
        seen.add(entry)
        seen_case_insensitive.add(collision_key)
        paths.append(entry)
    lower_paths = {path.lower() for path in paths}
    for path in paths:
        segments = path.lower().split("/")
        prefix = ""
        for index in range(len(segments) - 1):
            prefix = segments[index] if prefix == "" else f"{prefix}/{segments[index]}"
            if prefix in lower_paths:
                return (
                    None,
                    "TUF_TARGET_PATHS_INVALID",
                    "target_paths must not contain file/directory prefix conflicts case-insensitively.",
                )
    return paths, None, None


def _fetch_tuf_verified_targets_from_metadata(
    *,
    metadata: TufMetadataSyncResult,
    requested_paths: Sequence[str],
    root: BytesLike,
    mirrors: BytesLike,
    expected_root_sha256: str,
    previous_mirrors: Optional[BytesLike],
    repository_id: Optional[str],
    now: Optional[Union[datetime, str, int, float]],
    max_bytes: Optional[int],
    deadline: float,
    require_pqc: bool,
) -> TufVerifiedTargetsResult:
    def fail(
        reason: str,
        message: Optional[str] = None,
        failed_path: Optional[str] = None,
        failed_target_path: Optional[str] = None,
        attempts: Optional[Sequence[TufMirrorFetchAttempt]] = None,
        entries: Sequence[TufVerifiedTargetEntry] = (),
    ) -> TufVerifiedTargetsResult:
        return TufVerifiedTargetsResult(
            valid=False,
            reason=reason,
            message=message,
            root_sha256=metadata.root_sha256,
            root_version=metadata.root_version,
            repository_id=metadata.repository_id,
            consistent_snapshot=metadata.consistent_snapshot,
            target_paths=tuple(requested_paths),
            targets=tuple(entries),
            failed_path=failed_path,
            failed_target_path=failed_target_path,
            metadata=metadata,
            attempts=tuple(attempts if attempts is not None else metadata.attempts),
        )

    if not metadata.valid:
        return fail(metadata.reason, metadata.message, metadata.failed_path)
    if metadata.repository_id is None or metadata.targets is None:
        return fail(
            "TUF_STATE_INVALID",
            "Verified TUF metadata bundle is missing targets metadata.",
        )
    repo_id = metadata.repository_id
    try:
        targets_parsed = _parse_tuf_metadata_bytes(
            metadata.targets.bytes,
            repo_id,
            "targets",
        )
        delegated_parsed = {
            role_name: _parse_tuf_metadata_bytes(
                document.bytes,
                repo_id,
                "targets",
            )
            for role_name, document in (metadata.delegated or {}).items()
        }
    except _TufError as error:
        return fail(error.code, error.message)
    resolved_entries: list[dict[str, Any]] = []
    for target_path in requested_paths:
        try:
            target_record, targets_role, targets_version = _resolve_verified_tuf_target(
                targets=targets_parsed,
                delegated=delegated_parsed,
                target_path=target_path,
            )
        except _TufError as error:
            return fail(
                error.code,
                error.message,
                failed_target_path=target_path,
            )
        target_sha256 = target_record["hashes"]["sha256"]
        target_length = int(float(target_record["length"]))
        resolved_entries.append(
            {
                "target_path": target_path,
                "target_filename": (
                    _tuf_consistent_target_filename(target_sha256, target_path)
                    if metadata.consistent_snapshot
                    else target_path
                ),
                "target_sha256": target_sha256,
                "target_length": target_length,
                "targets_role": targets_role,
                "targets_version": targets_version,
            }
        )

    effective_max_bytes = 1024 * 1024 if max_bytes is None else int(max_bytes)
    entries: list[TufVerifiedTargetEntry] = []
    attempts: list[TufMirrorFetchAttempt] = list(metadata.attempts)
    for resolved in resolved_entries:
        target_path = resolved["target_path"]
        target_filename = resolved["target_filename"]
        target_sha256 = resolved["target_sha256"]
        target_length = resolved["target_length"]
        target_fields = {
            "targets_role": resolved["targets_role"],
            "targets_version": resolved["targets_version"],
            "target_sha256": target_sha256,
            "length": target_length,
        }
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            message = "Verified target fetch timed out before downloading target content."
            entries.append(
                TufVerifiedTargetEntry(
                    target_path=target_path,
                    valid=False,
                    reason="TUF_TARGET_FETCH_TIMEOUT",
                    message=message,
                    failed_path=target_filename,
                    attempts=(),
                    **target_fields,
                )
            )
            return fail(
                "TUF_TARGET_FETCH_TIMEOUT",
                message,
                target_filename,
                target_path,
                attempts,
                entries,
            )
        if target_length > effective_max_bytes:
            message = (
                f"Target content length {target_length} exceeds maxBytes {effective_max_bytes}."
            )
            entries.append(
                TufVerifiedTargetEntry(
                    target_path=target_path,
                    valid=False,
                    reason="TUF_MIRROR_FETCH_TOO_LARGE",
                    message=message,
                    failed_path=target_filename,
                    attempts=(),
                    **target_fields,
                )
            )
            return fail(
                "TUF_MIRROR_FETCH_TOO_LARGE",
                message,
                target_filename,
                target_path,
                attempts,
                entries,
            )
        fetched = fetch_tuf_mirror_resource(
            root=root,
            mirrors=mirrors,
            expected_root_sha256=expected_root_sha256,
            kind="target",
            path=target_filename,
            previous_mirrors=previous_mirrors,
            repository_id=repository_id,
            now=now,
            expected_length=target_length,
            expected_sha256=target_sha256,
            max_bytes=effective_max_bytes,
            timeout_ms=min(
                60_000,
                max(1, int(math.ceil(remaining * 1000.0))),
            ),
            require_pqc=require_pqc,
        )
        attempts.extend(fetched.attempts)
        target_attempts = tuple(fetched.attempts)
        if (
            not fetched.valid
            or not fetched.fetched
            or fetched.url is None
            or fetched.sha256 is None
            or fetched.length is None
        ):
            entries.append(
                TufVerifiedTargetEntry(
                    target_path=target_path,
                    valid=False,
                    reason=fetched.reason,
                    message=fetched.message,
                    failed_path=target_filename,
                    attempts=target_attempts,
                    **target_fields,
                )
            )
            return fail(
                fetched.reason,
                fetched.message,
                target_filename,
                target_path,
                attempts,
                entries,
            )
        entries.append(
            TufVerifiedTargetEntry(
                target_path=target_path,
                valid=True,
                reason="fetched",
                attempts=target_attempts,
                document=TufSyncedMetadataDocument(
                    path=target_filename,
                    url=fetched.url,
                    sha256=fetched.sha256,
                    length=fetched.length,
                    attempts=target_attempts,
                    bytes=fetched.bytes,
                ),
                **target_fields,
            )
        )

    return TufVerifiedTargetsResult(
        valid=True,
        reason="fetched",
        root_sha256=metadata.root_sha256,
        root_version=metadata.root_version,
        repository_id=metadata.repository_id,
        consistent_snapshot=metadata.consistent_snapshot,
        target_paths=tuple(requested_paths),
        targets=tuple(entries),
        metadata=metadata,
        attempts=tuple(attempts),
    )


def fetch_tuf_verified_targets(
    *,
    root: BytesLike,
    mirrors: BytesLike,
    expected_root_sha256: str,
    target_paths: Sequence[str],
    previous_mirrors: Optional[BytesLike] = None,
    previous_targets: Optional[BytesLike] = None,
    previous_snapshot: Optional[BytesLike] = None,
    previous_timestamp: Optional[BytesLike] = None,
    previous_delegated_roles: Optional[Mapping[str, BytesLike]] = None,
    repository_id: Optional[str] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    max_bytes: Optional[int] = None,
    timeout_ms: Optional[int] = None,
    require_pqc: bool = True,
) -> TufVerifiedTargetsResult:
    """Sync verified metadata and fetch up to 32 verified target resources.

    Validates and resolves all requested canonical ``target_paths`` first
    (1-16 safe relative segments, total at most 512 ASCII characters; no
    target downloads occur when any path is invalid, contains case-insensitive
    exact/prefix collisions, or is missing), then
    downloads each target through verified mirrors with signed length/SHA-256
    checks under one shared timeout budget across metadata sync and all target
    downloads. ``max_bytes`` applies per metadata document and per target.
    Registry publication verification/revocation and persistent install state
    are not performed; ``result.metadata`` can be persisted locally with
    ``create_tuf_client_state``.
    """
    validated_paths, path_reason, path_message = _validate_tuf_target_batch_paths(
        target_paths
    )
    if validated_paths is None:
        return TufVerifiedTargetsResult(
            valid=False,
            reason=path_reason or "TUF_TARGET_PATHS_INVALID",
            message=path_message,
            root_sha256="",
        )
    requested_paths = validated_paths
    started = time.monotonic()
    metadata = fetch_tuf_verified_metadata(
        root=root,
        mirrors=mirrors,
        expected_root_sha256=expected_root_sha256,
        previous_mirrors=previous_mirrors,
        previous_targets=previous_targets,
        previous_snapshot=previous_snapshot,
        previous_timestamp=previous_timestamp,
        previous_delegated_roles=previous_delegated_roles,
        repository_id=repository_id,
        now=now,
        max_bytes=max_bytes,
        timeout_ms=timeout_ms,
        require_pqc=require_pqc,
    )
    resolved_timeout_ms = 10_000 if timeout_ms is None else int(timeout_ms)
    return _fetch_tuf_verified_targets_from_metadata(
        metadata=metadata,
        requested_paths=requested_paths,
        root=root,
        mirrors=mirrors,
        expected_root_sha256=expected_root_sha256,
        previous_mirrors=previous_mirrors,
        repository_id=repository_id,
        now=now,
        max_bytes=max_bytes,
        deadline=started + resolved_timeout_ms / 1000.0,
        require_pqc=require_pqc,
    )


def _invalid_client_state(message: str) -> None:
    raise TufClientStateError(message)


def _parse_client_state_json(document: str) -> Any:
    try:
        parsed = json.loads(
            document,
            object_pairs_hook=_strict_pairs,
            parse_constant=_reject_constant,
            parse_int=_parse_js_number,
            parse_float=_parse_js_number,
        )
    except _TufError as error:
        raise TufClientStateError(f"TUF client state is invalid: {error.message}")
    except RecursionError:
        raise TufClientStateError("TUF client state exceeds JSON nesting limits.")
    except (json.JSONDecodeError, ValueError, OverflowError):
        raise TufClientStateError("TUF client state must be valid JSON.")
    try:
        _validate_json_limits(
            parsed,
            0,
            {"nodes": 0, "object_fields": 0, "array_items": 0},
            TUF_CLIENT_STATE_LIMITS,
        )
    except _TufError as error:
        raise TufClientStateError(f"TUF client state is invalid: {error.message}")
    return parsed


def _validate_client_state_entry(
    value: Any,
    *,
    label: str,
    repository_id: str,
    role: str,
    root_version: int,
    root_sha256: str,
    role_name: Optional[str] = None,
) -> TufClientStateEntry:
    if not isinstance(value, dict):
        _invalid_client_state(f"{label} must be an object.")
    allowed = {"version", "sha256", "length", "expires", "text"}
    if any(key not in allowed for key in value):
        _invalid_client_state(f"{label} contains an unsupported field.")
    version = value.get("version")
    sha256 = value.get("sha256")
    length = value.get("length")
    expires = value.get("expires")
    text = value.get("text")
    if not _is_positive_safe_integer(version):
        _invalid_client_state(f"{label}.version must be a positive integer.")
    if not isinstance(sha256, str) or _SHA256_HEX.fullmatch(sha256) is None:
        _invalid_client_state(f"{label}.sha256 must be 64 lowercase hex characters.")
    if not _is_safe_integer(length) or float(length) < 0:
        _invalid_client_state(f"{label}.length must be a non-negative integer.")
    if not isinstance(expires, str) or not isinstance(text, str):
        _invalid_client_state(f"{label} must contain expires and text strings.")
    try:
        content = text.encode("utf-8")
    except UnicodeEncodeError:
        _invalid_client_state(f"{label}.text must be valid UTF-8.")
    if len(content) != int(length) or _sha256_hex(content) != sha256:
        _invalid_client_state(f"{label} text does not match its recorded length/SHA-256.")
    try:
        parsed = _parse_tuf_metadata_bytes(content, repository_id, role)
    except _TufError as error:
        _invalid_client_state(f"{label} metadata is invalid: {error.code}.")
    signed = parsed.signed
    if int(float(signed["version"])) != int(version) or signed["expires"] != expires:
        _invalid_client_state(f"{label} version/expires does not match its metadata.")
    signet = signed.get("signet")
    if (
        not isinstance(signet, dict)
        or int(float(signet.get("root_version", 0))) != root_version
        or signet.get("root_sha256") != root_sha256
    ):
        _invalid_client_state(f"{label} metadata root binding does not match state root context.")
    if role == "targets":
        declared_role = signet.get("role_name")
        if role_name is None:
            if declared_role is not None:
                _invalid_client_state(
                    f"{label} top-level targets must not declare role_name."
                )
        elif declared_role != role_name:
            _invalid_client_state(
                f"{label} delegated role_name does not match its state key."
            )
    return TufClientStateEntry(
        version=int(version),
        sha256=sha256,
        length=int(length),
        expires=expires,
        text=text,
    )


def _collect_delegation_role_names(parsed: _ParsedMetadata, names: set[str]) -> None:
    delegations = parsed.signed.get("delegations")
    if not isinstance(delegations, dict):
        return
    roles = delegations.get("roles")
    if not isinstance(roles, list):
        return
    for role in roles:
        if isinstance(role, dict) and isinstance(role.get("name"), str):
            names.add(role["name"])


def _validate_client_state_value(value: Any) -> TufClientState:
    if not isinstance(value, dict):
        _invalid_client_state("TUF client state must be a JSON object.")
    allowed = {
        "state_version",
        "repository_id",
        "root_sha256",
        "root_version",
        "consistent_snapshot",
        "timestamp",
        "snapshot",
        "targets",
        "delegated",
    }
    if any(key not in allowed for key in value):
        _invalid_client_state("TUF client state contains an unsupported field.")
    if value.get("state_version") != 1 or isinstance(value.get("state_version"), bool):
        _invalid_client_state("TUF client state.state_version must be 1.")
    repository_id = value.get("repository_id")
    if (
        not isinstance(repository_id, str)
        or _REPOSITORY_ID_PATTERN.fullmatch(repository_id) is None
    ):
        _invalid_client_state("TUF client state.repository_id is invalid.")
    root_sha256 = value.get("root_sha256")
    if not isinstance(root_sha256, str) or _SHA256_HEX.fullmatch(root_sha256) is None:
        _invalid_client_state("TUF client state.root_sha256 is invalid.")
    root_version_raw = value.get("root_version")
    if not _is_positive_safe_integer(root_version_raw):
        _invalid_client_state("TUF client state.root_version must be a positive integer.")
    root_version = int(root_version_raw)
    consistent_snapshot = value.get("consistent_snapshot")
    if not isinstance(consistent_snapshot, bool):
        _invalid_client_state("TUF client state.consistent_snapshot must be a boolean.")
    targets = _validate_client_state_entry(
        value.get("targets"),
        label="targets",
        repository_id=repository_id,
        role="targets",
        root_version=root_version,
        root_sha256=root_sha256,
    )
    has_timestamp = "timestamp" in value
    has_snapshot = "snapshot" in value
    has_delegated = "delegated" in value
    if consistent_snapshot and (not has_timestamp or not has_snapshot):
        _invalid_client_state(
            "Consistent-snapshot TUF client state must contain timestamp and snapshot entries."
        )
    if has_timestamp != has_snapshot:
        _invalid_client_state(
            "TUF client state timestamp and snapshot entries must be present together."
        )
    snapshot = (
        _validate_client_state_entry(
            value.get("snapshot"),
            label="snapshot",
            repository_id=repository_id,
            role="snapshot",
            root_version=root_version,
            root_sha256=root_sha256,
        )
        if has_snapshot
        else None
    )
    timestamp = (
        _validate_client_state_entry(
            value.get("timestamp"),
            label="timestamp",
            repository_id=repository_id,
            role="timestamp",
            root_version=root_version,
            root_sha256=root_sha256,
        )
        if has_timestamp
        else None
    )
    delegated: Optional[dict[str, TufClientStateEntry]] = None
    if has_delegated:
        raw_delegated = value.get("delegated")
        if not isinstance(raw_delegated, dict):
            _invalid_client_state("TUF client state.delegated must be an object.")
        entries: dict[str, TufClientStateEntry] = {}
        for role_name in sorted(raw_delegated):
            if not _is_valid_delegated_role_name(role_name):
                _invalid_client_state(
                    "TUF client state.delegated contains an invalid role name."
                )
            entries[role_name] = _validate_client_state_entry(
                raw_delegated[role_name],
                label=f"delegated.{role_name}",
                repository_id=repository_id,
                role="targets",
                root_version=root_version,
                root_sha256=root_sha256,
                role_name=role_name,
            )
        if entries:
            delegated = entries
    if delegated is not None and not has_snapshot:
        _invalid_client_state(
            "TUF client state delegated roles require timestamp and snapshot entries."
        )

    targets_bytes = targets.text.encode("utf-8")
    targets_parsed = _parse_tuf_metadata_bytes(targets_bytes, repository_id, "targets")
    delegated_introduced_names: set[str] = set()
    _collect_delegation_role_names(targets_parsed, delegated_introduced_names)
    for entry in (delegated or {}).values():
        parsed = _parse_tuf_metadata_bytes(
            entry.text.encode("utf-8"), repository_id, "targets"
        )
        _collect_delegation_role_names(parsed, delegated_introduced_names)
    expected_delegated_names = sorted(delegated_introduced_names)
    actual_delegated_names = sorted((delegated or {}).keys())
    if expected_delegated_names != actual_delegated_names:
        _invalid_client_state(
            "TUF client state delegated roles do not match active delegation declarations."
        )

    if snapshot is not None:
        snapshot_bytes = snapshot.text.encode("utf-8")
        snapshot_parsed = _parse_tuf_metadata_bytes(
            snapshot_bytes, repository_id, "snapshot"
        )
        targets_meta = snapshot_parsed.signed["meta"]["targets.json"]
        if (
            float(targets_meta["version"]) != float(targets_parsed.signed["version"])
            or int(float(targets_meta["length"])) != targets.length
            or targets_meta["hashes"]["sha256"] != targets.sha256
        ):
            _invalid_client_state("TUF client state snapshot is not bound to targets.")
        delegated_entries = delegated or {}
        expected_meta_keys = sorted(
            ["targets.json"]
            + [f"{role_name}.json" for role_name in delegated_entries]
        )
        actual_meta_keys = sorted(snapshot_parsed.signed["meta"])
        if expected_meta_keys != actual_meta_keys:
            _invalid_client_state(
                "TUF client state snapshot meta must match state delegated roles."
            )
        for role_name, entry in delegated_entries.items():
            meta = snapshot_parsed.signed["meta"].get(f"{role_name}.json")
            if (
                meta is None
                or int(float(meta["version"])) != entry.version
                or int(float(meta["length"])) != entry.length
                or meta["hashes"]["sha256"] != entry.sha256
            ):
                _invalid_client_state(
                    f"TUF client state snapshot is not bound to delegated role {role_name}."
                )
    if timestamp is not None and snapshot is not None:
        timestamp_bytes = timestamp.text.encode("utf-8")
        timestamp_parsed = _parse_tuf_metadata_bytes(
            timestamp_bytes, repository_id, "timestamp"
        )
        snapshot_meta = timestamp_parsed.signed["meta"]["snapshot.json"]
        if (
            int(float(snapshot_meta["version"])) != snapshot.version
            or int(float(snapshot_meta["length"])) != snapshot.length
            or snapshot_meta["hashes"]["sha256"] != snapshot.sha256
        ):
            _invalid_client_state("TUF client state timestamp is not bound to snapshot.")
        if timestamp.expires > snapshot.expires:
            _invalid_client_state("TUF client state timestamp expires after snapshot.")
    return TufClientState(
        state_version=1,
        repository_id=repository_id,
        root_sha256=root_sha256,
        root_version=root_version,
        consistent_snapshot=consistent_snapshot,
        targets=targets,
        timestamp=timestamp,
        snapshot=snapshot,
        delegated=delegated,
    )


def _client_state_entry_payload(entry: TufClientStateEntry) -> dict[str, Any]:
    if not isinstance(entry, TufClientStateEntry):
        _invalid_client_state("TUF client state entry is invalid.")
    return {
        "version": entry.version,
        "sha256": entry.sha256,
        "length": entry.length,
        "expires": entry.expires,
        "text": entry.text,
    }


def _client_state_payload(state: TufClientState) -> dict[str, Any]:
    if not isinstance(state, TufClientState):
        _invalid_client_state("TUF client state is invalid.")
    payload: dict[str, Any] = {
        "state_version": state.state_version,
        "repository_id": state.repository_id,
        "root_sha256": state.root_sha256,
        "root_version": state.root_version,
        "consistent_snapshot": state.consistent_snapshot,
    }
    if state.timestamp is not None:
        payload["timestamp"] = _client_state_entry_payload(state.timestamp)
    if state.snapshot is not None:
        payload["snapshot"] = _client_state_entry_payload(state.snapshot)
    payload["targets"] = _client_state_entry_payload(state.targets)
    if state.delegated is not None:
        if not isinstance(state.delegated, Mapping):
            _invalid_client_state("TUF client state.delegated must be an object.")
        payload["delegated"] = {
            role_name: _client_state_entry_payload(entry)
            for role_name, entry in sorted(state.delegated.items())
        }
    return payload


def create_tuf_client_state(metadata: TufMetadataSyncResult) -> TufClientState:
    """Create a serializable client state from a successful verified metadata sync."""
    if (
        not isinstance(metadata, TufMetadataSyncResult)
        or not metadata.valid
        or metadata.repository_id is None
        or metadata.root_version is None
        or metadata.targets is None
        or metadata.consistent_snapshot is None
    ):
        _invalid_client_state(
            "A successful verified metadata sync result is required to create TUF client state."
        )
    if metadata.delegated is not None and not isinstance(metadata.delegated, Mapping):
        _invalid_client_state("delegated metadata must be a mapping.")
    repository_id = metadata.repository_id

    def entry_from_document(
        document: TufSyncedMetadataDocument, role: str
    ) -> dict[str, Any]:
        if (
            not isinstance(document, TufSyncedMetadataDocument)
            or not isinstance(document.bytes, (bytes, bytearray))
        ):
            _invalid_client_state(f"{role} metadata document is invalid.")
        document_bytes = bytes(document.bytes)
        try:
            parsed = _parse_tuf_metadata_bytes(document_bytes, repository_id, role)
        except _TufError as error:
            _invalid_client_state(f"{role} metadata is invalid: {error.code}.")
        try:
            text = document_bytes.decode("utf-8")
        except UnicodeDecodeError:
            _invalid_client_state(f"{role} metadata must be valid UTF-8.")
        return {
            "version": int(float(parsed.signed["version"])),
            "sha256": document.sha256,
            "length": document.length,
            "expires": parsed.signed["expires"],
            "text": text,
        }

    payload: dict[str, Any] = {
        "state_version": 1,
        "repository_id": repository_id,
        "root_sha256": metadata.root_sha256,
        "root_version": metadata.root_version,
        "consistent_snapshot": metadata.consistent_snapshot,
    }
    if metadata.timestamp is not None:
        payload["timestamp"] = entry_from_document(metadata.timestamp, "timestamp")
    if metadata.snapshot is not None:
        payload["snapshot"] = entry_from_document(metadata.snapshot, "snapshot")
    payload["targets"] = entry_from_document(metadata.targets, "targets")
    if metadata.delegated:
        payload["delegated"] = {
            role_name: entry_from_document(metadata.delegated[role_name], "targets")
            for role_name in sorted(metadata.delegated)
        }
    return _validate_client_state_value(payload)


def serialize_tuf_client_state(state: TufClientState) -> str:
    """Validate and serialize a TUF client state document deterministically."""
    normalized = _validate_client_state_value(_client_state_payload(state))
    return json.dumps(_client_state_payload(normalized), indent=2, ensure_ascii=False) + "\n"


def parse_tuf_client_state(document: BytesLike) -> TufClientState:
    """Parse and validate a persisted TUF client state document."""
    if isinstance(document, str):
        text = document
    elif isinstance(document, (bytes, bytearray)):
        try:
            text = bytes(document).decode("utf-8")
        except UnicodeDecodeError:
            raise TufClientStateError("TUF client state document must be valid UTF-8.")
    else:
        raise TufClientStateError(
            "TUF client state document must be bytes or valid UTF-8 text."
        )
    parsed = _parse_client_state_json(text)
    return _validate_client_state_value(parsed)


def tuf_client_state_previous_inputs(state: TufClientState) -> dict[str, Any]:
    """Return structurally validated previous metadata bytes for progression inputs."""
    normalized = _validate_client_state_value(_client_state_payload(state))
    result: dict[str, Any] = {
        "previous_targets": normalized.targets.text.encode("utf-8")
    }
    if normalized.snapshot is not None:
        result["previous_snapshot"] = normalized.snapshot.text.encode("utf-8")
    if normalized.timestamp is not None:
        result["previous_timestamp"] = normalized.timestamp.text.encode("utf-8")
    if normalized.delegated:
        result["previous_delegated_roles"] = {
            role_name: entry.text.encode("utf-8")
            for role_name, entry in normalized.delegated.items()
        }
    return result



def verify_tuf_client_state(
    *,
    state: Union[TufClientState, Mapping[str, Any], BytesLike],
    root: BytesLike,
    expected_root_sha256: str,
    repository_id: Optional[str] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    require_pqc: bool = True,
) -> TufClientStateVerification:
    """Re-authenticate a persisted TUF client state against a pinned root offline.

    Parses/validates the state document, matches its root context against the
    pinned root digest and root metadata, then runs the full TUF chain
    verification over the embedded timestamp/snapshot/targets/delegated
    metadata. Returns a structured verdict; profile/crypto failures return
    ``valid=False`` rather than raising.
    """
    checks: dict[str, Any] = {
        "state_valid": False,
        "root_sha256_matches_pin": False,
        "state_root_sha256_matches": False,
        "state_root_version_matches": False,
        "state_repository_id_matches": False,
        "state_consistent_snapshot_matches": False,
        "metadata_verified": False,
    }
    details: dict[str, Any] = {
        "state_version": 1,
        "repository_id": "",
        "root_sha256": "",
        "root_version": 0,
        "consistent_snapshot": False,
        "chain": None,
    }
    try:
        if isinstance(state, TufClientState):
            normalized = _validate_client_state_value(_client_state_payload(state))
        elif isinstance(state, Mapping):
            normalized = _validate_client_state_value(dict(state))
        elif isinstance(state, (str, bytes, bytearray)):
            normalized = parse_tuf_client_state(state)
        else:
            _invalid_client_state(
                "TUF client state verification input must be a TUF client state, object, or document."
            )
        checks["state_valid"] = True
        details.update(
            state_version=1,
            repository_id=normalized.repository_id,
            root_sha256=normalized.root_sha256,
            root_version=normalized.root_version,
            consistent_snapshot=normalized.consistent_snapshot,
        )

        if not isinstance(expected_root_sha256, str) or _SHA256_HEX.fullmatch(expected_root_sha256) is None:
            _fail(
                "TUF_ROOT_SHA256_INVALID",
                "Expected root SHA-256 must be 64 lowercase hex characters.",
            )
        root_bytes = _to_bytes(root)
        root_sha = _sha256_hex(root_bytes)
        checks["root_sha256_matches_pin"] = root_sha == expected_root_sha256
        checks["state_root_sha256_matches"] = normalized.root_sha256 == root_sha
        if not checks["root_sha256_matches_pin"]:
            _fail(
                "TUF_ROOT_SHA256_MISMATCH",
                "Root document does not match the expected SHA-256.",
            )
        if not checks["state_root_sha256_matches"]:
            _fail(
                "TUF_CLIENT_STATE_INVALID",
                "TUF client state root_sha256 does not match the pinned root document.",
            )

        root_parsed = _parse_root_metadata_bytes(root_bytes, repository_id)
        root_signed = root_parsed.signed
        checks["state_root_version_matches"] = (
            normalized.root_version == int(float(root_signed["version"]))
        )
        checks["state_repository_id_matches"] = (
            normalized.repository_id == root_signed["signet"]["repository_id"]
        )
        checks["state_consistent_snapshot_matches"] = (
            normalized.consistent_snapshot
            == (root_signed.get("consistent_snapshot") is True)
        )
        if not checks["state_root_version_matches"]:
            _fail(
                "TUF_CLIENT_STATE_INVALID",
                "TUF client state root_version does not match the pinned root version.",
            )
        if not checks["state_repository_id_matches"]:
            _fail(
                "TUF_CLIENT_STATE_INVALID",
                "TUF client state repository_id does not match the pinned root repository.",
            )
        if not checks["state_consistent_snapshot_matches"]:
            _fail(
                "TUF_CLIENT_STATE_INVALID",
                "TUF client state consistent_snapshot does not match the pinned root.",
            )

        chain = verify_tuf_targets_metadata(
            root=root_bytes,
            targets=normalized.targets.text.encode("utf-8"),
            expected_root_sha256=expected_root_sha256,
            snapshot=(
                normalized.snapshot.text.encode("utf-8")
                if normalized.snapshot is not None
                else None
            ),
            timestamp=(
                normalized.timestamp.text.encode("utf-8")
                if normalized.timestamp is not None
                else None
            ),
            delegated_roles=(
                {
                    role_name: entry.text.encode("utf-8")
                    for role_name, entry in normalized.delegated.items()
                }
                if normalized.delegated
                else None
            ),
            repository_id=repository_id,
            now=now,
            require_pqc=require_pqc,
        )
        details["chain"] = chain
        checks["metadata_verified"] = chain.valid
        if not chain.valid:
            return TufClientStateVerification(
                valid=False,
                reason=chain.reason,
                message=chain.message,
                checks=TufClientStateVerificationChecks(**checks),
                **details,
            )
        return TufClientStateVerification(
            valid=True,
            reason="verified",
            checks=TufClientStateVerificationChecks(**checks),
            **details,
        )
    except TufClientStateError as error:
        return TufClientStateVerification(
            valid=False,
            reason=error.code,
            message=error.message,
            checks=TufClientStateVerificationChecks(**checks),
            **details,
        )
    except _TufError as error:
        return TufClientStateVerification(
            valid=False,
            reason=error.code,
            message=error.message,
            checks=TufClientStateVerificationChecks(**checks),
            **details,
        )


_TUF_INSTALL_STATE_MAX_BYTES = 1024 * 1024
_TUF_INSTALL_STATE_MAX_TARGETS = 256
_TUF_INSTALL_STATE_LIMITS = {
    "max_depth": 32,
    "max_nodes": 8192,
    "max_object_fields": 4096,
    "max_array_items": 2048,
    "max_json_string_characters": 8 * 1024 * 1024,
}


def _invalid_install_state(message: str) -> None:
    raise TufInstallStateError(message)


def _parse_install_state_json(document: str) -> Any:
    try:
        parsed = json.loads(
            document,
            object_pairs_hook=_strict_pairs,
            parse_constant=_reject_constant,
            parse_int=_parse_js_number,
            parse_float=_parse_js_number,
        )
    except _TufError as error:
        raise TufInstallStateError(f"TUF install state is invalid: {error.message}")
    except RecursionError:
        raise TufInstallStateError("TUF install state exceeds JSON nesting limits.")
    except (json.JSONDecodeError, ValueError, OverflowError):
        raise TufInstallStateError("TUF install state must be valid JSON.")
    try:
        _validate_json_limits(
            parsed,
            0,
            {"nodes": 0, "object_fields": 0, "array_items": 0},
            _TUF_INSTALL_STATE_LIMITS,
        )
    except _TufError as error:
        raise TufInstallStateError(f"TUF install state is invalid: {error.message}")
    return parsed


def _is_valid_install_state_role(value: Any) -> bool:
    return value == "targets" or _is_valid_delegated_role_name(value)


def _validate_install_state_target(
    value: Any,
    label: str,
) -> TufInstallStateTarget:
    if not isinstance(value, dict):
        _invalid_install_state(f"{label} must be an object.")
    allowed = {
        "sha256",
        "length",
        "targets_role",
        "targets_version",
        "root_sha256",
        "root_version",
    }
    if any(key not in allowed for key in value):
        _invalid_install_state(f"{label} contains an unsupported field.")
    sha256 = value.get("sha256")
    length = value.get("length")
    targets_role = value.get("targets_role")
    targets_version = value.get("targets_version")
    root_sha256 = value.get("root_sha256")
    root_version = value.get("root_version")
    if not isinstance(sha256, str) or _SHA256_HEX.fullmatch(sha256) is None:
        _invalid_install_state(f"{label}.sha256 must be 64 lowercase hex characters.")
    if not _is_safe_integer(length) or float(length) < 0:
        _invalid_install_state(f"{label}.length must be a non-negative integer.")
    if not isinstance(targets_role, str) or not _is_valid_install_state_role(
        targets_role
    ):
        _invalid_install_state(f"{label}.targets_role is invalid.")
    if not _is_positive_safe_integer(targets_version):
        _invalid_install_state(f"{label}.targets_version must be a positive integer.")
    if (
        not isinstance(root_sha256, str)
        or _SHA256_HEX.fullmatch(root_sha256) is None
    ):
        _invalid_install_state(
            f"{label}.root_sha256 must be 64 lowercase hex characters."
        )
    if not _is_positive_safe_integer(root_version):
        _invalid_install_state(f"{label}.root_version must be a positive integer.")
    return TufInstallStateTarget(
        sha256=sha256,
        length=int(length),
        targets_role=targets_role,
        targets_version=int(targets_version),
        root_sha256=root_sha256,
        root_version=int(root_version),
    )


def _validate_install_state_value(value: Any) -> TufInstallState:
    if not isinstance(value, dict):
        _invalid_install_state("TUF install state must be a JSON object.")
    allowed = {"state_version", "repository_id", "targets"}
    if any(key not in allowed for key in value):
        _invalid_install_state("TUF install state contains an unsupported field.")
    state_version = value.get("state_version")
    if state_version != 1 or isinstance(state_version, bool):
        _invalid_install_state("TUF install state.state_version must be 1.")
    repository_id = value.get("repository_id")
    if (
        not isinstance(repository_id, str)
        or _REPOSITORY_ID_PATTERN.fullmatch(repository_id) is None
    ):
        _invalid_install_state("TUF install state.repository_id is invalid.")
    raw_targets = value.get("targets")
    if not isinstance(raw_targets, dict):
        _invalid_install_state("TUF install state.targets must be an object.")
    if len(raw_targets) > _TUF_INSTALL_STATE_MAX_TARGETS:
        _invalid_install_state(
            f"TUF install state.targets must contain at most {_TUF_INSTALL_STATE_MAX_TARGETS} entries."
        )
    if any(not isinstance(key, str) for key in raw_targets):
        _invalid_install_state("TUF install state.targets keys must be strings.")
    lower_target_paths = {target_path.lower() for target_path in raw_targets}
    for target_path in raw_targets:
        segments = target_path.lower().split("/")
        prefix = ""
        for index in range(len(segments) - 1):
            prefix = segments[index] if prefix == "" else f"{prefix}/{segments[index]}"
            if prefix in lower_target_paths:
                _invalid_install_state(
                    "TUF install state target paths must not contain file/directory prefix conflicts case-insensitively."
                )
    seen_paths: set[str] = set()
    targets: dict[str, TufInstallStateTarget] = {}
    for target_path in sorted(raw_targets):
        collision_key = target_path.lower()
        if collision_key in seen_paths:
            _invalid_install_state(
                "TUF install state target paths must be unique case-insensitively."
            )
        seen_paths.add(collision_key)
        try:
            _assert_target_path(target_path)
        except _TufError:
            _invalid_install_state(
                f"TUF install state target path {json.dumps(target_path)} is invalid."
            )
        targets[target_path] = _validate_install_state_target(
            raw_targets[target_path],
            f"TUF install state.targets.{target_path}",
        )
    return TufInstallState(
        state_version=1,
        repository_id=repository_id,
        targets=targets,
    )


def _install_state_target_payload(
    target: TufInstallStateTarget,
) -> dict[str, Any]:
    if not isinstance(target, TufInstallStateTarget):
        _invalid_install_state("TUF install state target entry is invalid.")
    return {
        "sha256": target.sha256,
        "length": target.length,
        "targets_role": target.targets_role,
        "targets_version": target.targets_version,
        "root_sha256": target.root_sha256,
        "root_version": target.root_version,
    }


def _install_state_payload(state: TufInstallState) -> dict[str, Any]:
    if not isinstance(state, TufInstallState):
        _invalid_install_state("TUF install state is invalid.")
    if not isinstance(state.targets, Mapping):
        _invalid_install_state("TUF install state.targets must be an object.")
    if any(not isinstance(path, str) for path in state.targets):
        _invalid_install_state("TUF install state.targets keys must be strings.")
    return {
        "state_version": state.state_version,
        "repository_id": state.repository_id,
        "targets": {
            target_path: _install_state_target_payload(state.targets[target_path])
            for target_path in sorted(state.targets)
        },
    }


def parse_tuf_install_state(document: BytesLike) -> TufInstallState:
    """Parse and structurally validate a persisted TUF install state document."""
    if isinstance(document, str):
        try:
            raw = document.encode("utf-8")
        except UnicodeEncodeError:
            raise TufInstallStateError(
                "TUF install state document must be valid UTF-8."
            )
        text = document
    elif isinstance(document, (bytes, bytearray)):
        raw = bytes(document)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise TufInstallStateError(
                "TUF install state document must be valid UTF-8."
            )
    else:
        raise TufInstallStateError(
            "TUF install state document must be bytes or valid UTF-8 text."
        )
    if len(raw) > _TUF_INSTALL_STATE_MAX_BYTES:
        raise TufInstallStateError(
            "TUF install state document exceeds the 1 MiB size limit."
        )
    parsed = _parse_install_state_json(text)
    return _validate_install_state_value(parsed)


def serialize_tuf_install_state(state: TufInstallState) -> str:
    """Validate and serialize a TUF install state document deterministically."""
    normalized = _validate_install_state_value(_install_state_payload(state))
    return json.dumps(_install_state_payload(normalized), indent=2, ensure_ascii=False) + "\n"


def create_tuf_install_state(
    result: TufVerifiedTargetsResult,
    previous_state: Optional[TufInstallState] = None,
) -> TufInstallState:
    """Create or merge bounded target install inventory from a verified batch result."""
    if not isinstance(result, TufVerifiedTargetsResult) or result.valid is not True:
        _invalid_install_state(
            "A successful verified TUF target batch fetch result is required to create TUF install state."
        )
    repository_id = result.repository_id
    if (
        not isinstance(repository_id, str)
        or _REPOSITORY_ID_PATTERN.fullmatch(repository_id) is None
    ):
        _invalid_install_state("TUF install state.repository_id is invalid.")
    root_sha256 = result.root_sha256
    if not isinstance(root_sha256, str) or _SHA256_HEX.fullmatch(root_sha256) is None:
        _invalid_install_state("TUF install state root_sha256 is invalid.")
    root_version = result.root_version
    if not _is_positive_safe_integer(root_version):
        _invalid_install_state(
            "TUF install state root_version must be a positive integer."
        )
    consistent_snapshot = result.consistent_snapshot
    if not isinstance(consistent_snapshot, bool):
        _invalid_install_state(
            "TUF install state consistent_snapshot must be a boolean."
        )
    targets_entries = result.targets
    if (
        isinstance(targets_entries, (str, bytes, bytearray))
        or not isinstance(targets_entries, Sequence)
        or len(targets_entries) < 1
        or len(targets_entries) > 32
    ):
        _invalid_install_state(
            "Verified TUF target batch result must contain between 1 and 32 target entries."
        )
    previous = (
        _validate_install_state_value(_install_state_payload(previous_state))
        if previous_state is not None
        else None
    )
    if previous is not None and previous.repository_id != repository_id:
        _invalid_install_state(
            "TUF install state.repository_id does not match the verified result repository."
        )
    merged: dict[str, TufInstallStateTarget] = (
        dict(previous.targets) if previous is not None else {}
    )
    paths_by_lower = {path.lower(): path for path in merged}
    seen_batch_paths: set[str] = set()
    for index, entry in enumerate(targets_entries):
        if not isinstance(entry, TufVerifiedTargetEntry) or entry.valid is not True:
            _invalid_install_state(
                f"Verified TUF target batch result entry {index} must be a successfully verified target."
            )
        target_path = entry.target_path
        if not isinstance(target_path, str):
            _invalid_install_state(
                f"Verified TUF target batch result entry {index} target_path must be a string."
            )
        try:
            _assert_target_path(target_path)
        except _TufError:
            _invalid_install_state(
                f"Verified TUF target batch result entry {index} target path is invalid."
            )
        collision_key = target_path.lower()
        if collision_key in seen_batch_paths:
            _invalid_install_state(
                "Verified TUF target batch result target paths must be unique case-insensitively."
            )
        seen_batch_paths.add(collision_key)
        target_sha256 = entry.target_sha256
        if (
            not isinstance(target_sha256, str)
            or _SHA256_HEX.fullmatch(target_sha256) is None
        ):
            _invalid_install_state(
                f"Verified TUF target batch result entry {index} target_sha256 is invalid."
            )
        length = entry.length
        if not _is_safe_integer(length) or float(length) < 0:
            _invalid_install_state(
                f"Verified TUF target batch result entry {index} length must be a non-negative integer."
            )
        targets_role = entry.targets_role
        if not isinstance(targets_role, str) or not _is_valid_install_state_role(
            targets_role
        ):
            _invalid_install_state(
                f"Verified TUF target batch result entry {index} targets_role is invalid."
            )
        targets_version = entry.targets_version
        if not _is_positive_safe_integer(targets_version):
            _invalid_install_state(
                f"Verified TUF target batch result entry {index} targets_version must be a positive integer."
            )
        document = entry.document
        if (
            not isinstance(document, TufSyncedMetadataDocument)
            or not isinstance(document.bytes, (bytes, bytearray))
        ):
            _invalid_install_state(
                f"Verified TUF target batch result entry {index} is missing its verified target document."
            )
        document_bytes = bytes(document.bytes)
        expected_path = (
            _tuf_consistent_target_filename(target_sha256, target_path)
            if consistent_snapshot
            else target_path
        )
        if (
            document.path != expected_path
            or document.sha256 != target_sha256
            or document.length != int(length)
            or len(document_bytes) != int(length)
            or _sha256_hex(document_bytes) != target_sha256
        ):
            _invalid_install_state(
                f"Verified TUF target batch result entry {index} document does not match its recorded target digest, length, and layout."
            )
        existing_path = paths_by_lower.get(collision_key)
        if existing_path is not None and existing_path != target_path:
            _invalid_install_state(
                f"Verified TUF target batch result entry {index} conflicts case-insensitively with existing install state entry {existing_path}."
            )
        paths_by_lower[collision_key] = target_path
        merged[target_path] = TufInstallStateTarget(
            sha256=target_sha256,
            length=int(length),
            targets_role=targets_role,
            targets_version=int(targets_version),
            root_sha256=root_sha256,
            root_version=int(root_version),
        )
    if len(merged) > _TUF_INSTALL_STATE_MAX_TARGETS:
        _invalid_install_state(
            f"TUF install state.targets must contain at most {_TUF_INSTALL_STATE_MAX_TARGETS} entries."
        )
    return _validate_install_state_value(
        {
            "state_version": 1,
            "repository_id": repository_id,
            "targets": {
                target_path: _install_state_target_payload(merged[target_path])
                for target_path in sorted(merged)
            },
        }
    )



def verify_tuf_install_state(
    state: TufInstallState,
    files: Mapping[str, Any],
) -> TufInstallStateVerificationResult:
    """Verify caller-supplied installed target bytes against install inventory.

    Structural verification only: the state is not re-authenticated and no
    metadata signatures or root trust are re-verified. Entries missing from
    ``files`` are reported missing; extra files not recorded in state are
    ignored.
    """
    normalized = _validate_install_state_value(_install_state_payload(state))

    def invalid_files(message: str) -> TufInstallStateVerificationResult:
        return TufInstallStateVerificationResult(
            valid=False,
            reason="TUF_INSTALLED_TARGET_INVALID",
            message=message,
            repository_id=normalized.repository_id,
            checked=0,
            verified=0,
            failed=0,
            missing=0,
        )

    if not isinstance(files, Mapping):
        return invalid_files(
            "Installed target files must be a mapping of target paths to bytes or UTF-8 text."
        )
    verdicts: list[TufInstalledTargetVerdict] = []
    for target_path in sorted(normalized.targets):
        expected = normalized.targets[target_path]
        shared = {
            "target_path": target_path,
            "expected_sha256": expected.sha256,
            "expected_length": expected.length,
            "targets_role": expected.targets_role,
            "targets_version": expected.targets_version,
            "root_sha256": expected.root_sha256,
            "root_version": expected.root_version,
        }
        if target_path not in files:
            verdicts.append(
                TufInstalledTargetVerdict(
                    **shared,
                    valid=False,
                    status="missing",
                    reason="TUF_INSTALLED_TARGET_MISSING",
                    message="Installed target file bytes were not provided.",
                )
            )
            continue
        raw = files[target_path]
        if isinstance(raw, (bytes, bytearray)):
            content = bytes(raw)
        elif isinstance(raw, str):
            try:
                content = raw.encode("utf-8")
            except UnicodeEncodeError:
                verdicts.append(
                    TufInstalledTargetVerdict(
                        **shared,
                        valid=False,
                        status="invalid",
                        reason="TUF_INSTALLED_TARGET_INVALID",
                        message="Installed target file text must be valid UTF-8.",
                    )
                )
                continue
        else:
            verdicts.append(
                TufInstalledTargetVerdict(
                    **shared,
                    valid=False,
                    status="invalid",
                    reason="TUF_INSTALLED_TARGET_INVALID",
                    message="Installed target file must be bytes or UTF-8 text.",
                )
            )
            continue
        actual_length = len(content)
        actual_sha256 = _sha256_hex(content)
        if actual_length != expected.length:
            verdicts.append(
                TufInstalledTargetVerdict(
                    **shared,
                    valid=False,
                    status="length_mismatch",
                    reason="TUF_INSTALLED_TARGET_LENGTH_MISMATCH",
                    message=(
                        f"Installed target length {actual_length} does not match expected length {expected.length}."
                    ),
                    actual_sha256=actual_sha256,
                    actual_length=actual_length,
                )
            )
        elif actual_sha256 != expected.sha256:
            verdicts.append(
                TufInstalledTargetVerdict(
                    **shared,
                    valid=False,
                    status="digest_mismatch",
                    reason="TUF_INSTALLED_TARGET_DIGEST_MISMATCH",
                    message="Installed target SHA-256 does not match the recorded digest.",
                    actual_sha256=actual_sha256,
                    actual_length=actual_length,
                )
            )
        else:
            verdicts.append(
                TufInstalledTargetVerdict(
                    **shared,
                    valid=True,
                    status="verified",
                    reason="verified",
                    actual_sha256=actual_sha256,
                    actual_length=actual_length,
                )
            )
    verified = sum(1 for verdict in verdicts if verdict.valid)
    failed = sum(1 for verdict in verdicts if not verdict.valid)
    missing = sum(1 for verdict in verdicts if verdict.status == "missing")
    first_failure = next((verdict for verdict in verdicts if not verdict.valid), None)
    return TufInstallStateVerificationResult(
        valid=failed == 0,
        reason=first_failure.reason if first_failure is not None else "verified",
        message=first_failure.message if first_failure is not None else None,
        repository_id=normalized.repository_id,
        checked=len(verdicts),
        verified=verified,
        failed=failed,
        missing=missing,
        targets=tuple(verdicts),
    )



_TUF_INSTALL_PRUNE_MAX_TARGETS = 32


def _invalid_install_prune(message: str) -> None:
    raise TufInstallPruneError(message)


def prune_tuf_install_state(
    state: TufInstallState,
    target_paths: Sequence[str],
) -> TufInstallStatePruneResult:
    """Remove recorded targets from an install-state inventory in memory.

    Structural state transformation only: validates state and target
    selection, requires every selected path to be recorded, and returns the
    pruned state plus removed entries. It does not inspect, verify, or delete
    files on disk.
    """
    normalized = _validate_install_state_value(_install_state_payload(state))
    if (
        isinstance(target_paths, (str, bytes, bytearray))
        or not isinstance(target_paths, Sequence)
        or len(target_paths) < 1
        or len(target_paths) > _TUF_INSTALL_PRUNE_MAX_TARGETS
    ):
        _invalid_install_prune(
            "TUF install prune target paths must contain between "
            f"1 and {_TUF_INSTALL_PRUNE_MAX_TARGETS} entries."
        )
    selected: list[str] = []
    seen_paths: set[str] = set()
    for index, entry in enumerate(target_paths):
        if not isinstance(entry, str) or len(entry) == 0:
            _invalid_install_prune(
                f"TUF install prune target path {index} must be a non-empty string."
            )
        try:
            _assert_target_path(entry)
        except _TufError:
            _invalid_install_prune(
                f"TUF install prune target path {json.dumps(entry)} is invalid."
            )
        collision_key = entry.lower()
        if collision_key in seen_paths:
            _invalid_install_prune(
                "TUF install prune target paths must be unique case-insensitively: "
                f"duplicate {entry}."
            )
        seen_paths.add(collision_key)
        if entry not in normalized.targets:
            _invalid_install_prune(
                f"TUF install prune target path {json.dumps(entry)} is not recorded in install state."
            )
        selected.append(entry)
    selected.sort()
    selected_set = set(selected)
    removed = tuple(
        TufInstallStateRemovedTarget(
            target_path=target_path,
            sha256=normalized.targets[target_path].sha256,
            length=normalized.targets[target_path].length,
            targets_role=normalized.targets[target_path].targets_role,
            targets_version=normalized.targets[target_path].targets_version,
            root_sha256=normalized.targets[target_path].root_sha256,
            root_version=normalized.targets[target_path].root_version,
        )
        for target_path in selected
    )
    remaining = {
        target_path: normalized.targets[target_path]
        for target_path in sorted(normalized.targets)
        if target_path not in selected_set
    }
    next_state = _validate_install_state_value(
        {
            "state_version": 1,
            "repository_id": normalized.repository_id,
            "targets": {
                target_path: _install_state_target_payload(entry)
                for target_path, entry in remaining.items()
            },
        }
    )
    return TufInstallStatePruneResult(
        state=next_state,
        removed=removed,
        remaining_target_paths=tuple(sorted(next_state.targets)),
    )



@dataclass(frozen=True)
class TufSyncedRootDocument:
    path: str
    url: str
    version: int
    sha256: str
    length: int
    attempts: Sequence[TufMirrorFetchAttempt]
    bytes: bytes
    consistent_snapshot: bool = False


@dataclass(frozen=True)
class TufVerifiedRootDocument:
    version: int
    sha256: str
    length: int
    bytes: bytes


@dataclass(frozen=True)
class TufRootUpdateResult:
    valid: bool
    reason: str
    root_sha256: str
    previous_root_sha256: str
    attempts: Sequence[TufMirrorFetchAttempt] = ()
    message: Optional[str] = None
    repository_id: Optional[str] = None
    consistent_snapshot: Optional[bool] = None
    previous_root_version: Optional[int] = None
    root_version: Optional[int] = None
    updated: bool = False
    root: Optional[TufVerifiedRootDocument] = None
    updates: Sequence[TufSyncedRootDocument] = ()
    failed_path: Optional[str] = None


_TUF_ROOT_UPDATE_DEFAULT_MAX_UPDATES = 8
_TUF_ROOT_UPDATE_MAX_UPDATES = 32



def fetch_tuf_verified_root_update(
    *,
    root: BytesLike,
    mirrors: BytesLike,
    expected_root_sha256: str,
    previous_mirrors: Optional[BytesLike] = None,
    repository_id: Optional[str] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    max_root_updates: Optional[int] = None,
    max_bytes: Optional[int] = None,
    timeout_ms: Optional[int] = None,
    require_pqc: bool = True,
) -> TufRootUpdateResult:
    """Fetch and verify bounded next-version TUF root updates from mirrors.

    Verifies the pinned current root first, then fetches and verifies the next
    root version(s) through root-pinned mirrors metadata. Consistent-snapshot
    repositories fetch sequential version-prefixed ``<n>.root.json`` filenames
    and stop when every matching mirror returns HTTP 404 for the next version.
    Legacy roots fetch unversioned ``root.json`` once; if every matching mirror
    returns HTTP 400 or 404, a bounded fallback probes the next version-prefixed
    root filename (supporting legacy-to-consistent transitions and lagging
    legacy clients where intermediate versioned roots remain available). Each
    update must pass old-root and new-root thresholds, version ``+1``, expiry
    progression, and consistent-snapshot downgrade checks. It does not
    automatically re-sync metadata/state under a rotated root.
    """
    root_verification = verify_tuf_root_metadata(
        root=root,
        expected_sha256=expected_root_sha256,
        repository_id=repository_id,
        now=now,
        require_pqc=require_pqc,
    )
    previous_root_sha256 = root_verification.document_sha256
    repository_id = root_verification.repository_id
    base_kwargs: dict[str, Any] = {
        "valid": False,
        "reason": root_verification.reason,
        "root_sha256": previous_root_sha256,
        "previous_root_sha256": previous_root_sha256,
        "message": root_verification.message,
        "repository_id": repository_id,
        "consistent_snapshot": root_verification.consistent_snapshot,
        "previous_root_version": root_verification.version,
        "root_version": root_verification.version,
        "attempts": (),
        "updated": False,
        "updates": (),
    }
    if not root_verification.valid:
        return TufRootUpdateResult(**base_kwargs)
    if root_verification.version is None:
        return TufRootUpdateResult(
            **{
                **base_kwargs,
                "reason": "TUF_ROOT_UPDATE_INVALID",
                "message": "Pinned root verification did not report a root version.",
            }
        )
    (
        option_error,
        _,
        _,
        resolved_max_bytes,
        resolved_timeout_ms,
    ) = _validate_tuf_mirror_fetch_options(
        expected_sha256=None,
        expected_length=None,
        max_bytes=max_bytes,
        timeout_ms=timeout_ms,
    )
    if option_error is not None:
        return TufRootUpdateResult(
            **{
                **base_kwargs,
                "reason": "TUF_ROOT_UPDATE_INVALID",
                "message": option_error,
            }
        )
    resolved_max_updates = (
        _TUF_ROOT_UPDATE_DEFAULT_MAX_UPDATES
        if max_root_updates is None
        else max_root_updates
    )
    if (
        not _is_non_bool_int(resolved_max_updates)
        or resolved_max_updates < 1
        or resolved_max_updates > _TUF_ROOT_UPDATE_MAX_UPDATES
    ):
        return TufRootUpdateResult(
            **{
                **base_kwargs,
                "reason": "TUF_ROOT_UPDATE_INVALID",
                "message": (
                    "TUF root update max_root_updates must be an integer between 1 and "
                    f"{_TUF_ROOT_UPDATE_MAX_UPDATES}."
                ),
            }
        )

    initial_version = int(root_verification.version)
    initial_consistent_snapshot = root_verification.consistent_snapshot
    root_bytes = _to_bytes(root)
    attempts: list[TufMirrorFetchAttempt] = []
    updates: list[TufSyncedRootDocument] = []
    deadline = time.monotonic() + resolved_timeout_ms / 1000.0
    previous_root_bytes = root_bytes
    current_version = initial_version
    current_sha256 = previous_root_sha256
    current_consistent_snapshot = initial_consistent_snapshot

    def fail(
        reason: str,
        message: Optional[str] = None,
        failed_path: Optional[str] = None,
    ) -> TufRootUpdateResult:
        return TufRootUpdateResult(
            **{
                **base_kwargs,
                "valid": False,
                "reason": reason,
                "message": message,
                "failed_path": failed_path,
                "attempts": tuple(attempts),
            }
        )

    def fetch_root_document(path: str) -> dict[str, Any]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {"kind": "timeout"}
        fetch_timeout_ms = min(
            resolved_timeout_ms,
            max(1, int(math.ceil(remaining * 1000))),
        )
        fetched = fetch_tuf_mirror_resource(
            root=root,
            mirrors=mirrors,
            expected_root_sha256=expected_root_sha256,
            kind="metadata",
            path=path,
            previous_mirrors=previous_mirrors,
            repository_id=root_verification.repository_id,
            now=now,
            max_bytes=resolved_max_bytes,
            timeout_ms=fetch_timeout_ms,
            require_pqc=require_pqc,
        )
        attempts.extend(fetched.attempts)
        if (
            fetched.valid
            and fetched.fetched
            and fetched.url is not None
            and fetched.sha256 is not None
            and fetched.length is not None
        ):
            return {
                "kind": "ok",
                "url": fetched.url,
                "sha256": fetched.sha256,
                "length": fetched.length,
                "bytes": fetched.bytes,
                "attempts": tuple(fetched.attempts),
            }
        all_candidates_failed = (
            fetched.reason == "TUF_MIRROR_FETCH_FAILED"
            and len(fetched.candidates) > 0
            and len(fetched.attempts) == len(fetched.candidates)
        )
        all_404 = all_candidates_failed and all(
            attempt.reason == "TUF_MIRROR_FETCH_HTTP_STATUS"
            and attempt.http_status == 404
            for attempt in fetched.attempts
        )
        all_400_or_404 = all_candidates_failed and all(
            attempt.reason == "TUF_MIRROR_FETCH_HTTP_STATUS"
            and attempt.http_status in (400, 404)
            for attempt in fetched.attempts
        )
        return {
            "kind": "failed",
            "reason": fetched.reason,
            "message": fetched.message
            or f"Failed to fetch root metadata {path}.",
            "all_404": all_404,
            "all_400_or_404": all_400_or_404,
        }

    def verify_and_apply(
        fetched: dict[str, Any], path: str
    ) -> Optional[TufRootUpdateResult]:
        nonlocal previous_root_bytes, current_version, current_sha256
        nonlocal current_consistent_snapshot
        verification = verify_tuf_root_metadata(
            root=fetched["bytes"],
            previous_root=previous_root_bytes,
            expected_sha256=fetched["sha256"],
            repository_id=root_verification.repository_id,
            now=now,
            require_pqc=require_pqc,
        )
        if not verification.valid:
            return fail(
                verification.reason,
                verification.message or "Root update verification failed.",
                path,
            )
        if verification.version is None:
            return fail(
                "TUF_ROOT_UPDATE_INVALID",
                "Verified root update did not report a root version.",
                path,
            )
        updates.append(
            TufSyncedRootDocument(
                path=path,
                url=fetched["url"],
                version=int(verification.version),
                sha256=fetched["sha256"],
                length=fetched["length"],
                attempts=fetched["attempts"],
                bytes=fetched["bytes"],
                consistent_snapshot=bool(verification.consistent_snapshot),
            )
        )
        previous_root_bytes = fetched["bytes"]
        current_version = int(verification.version)
        current_sha256 = fetched["sha256"]
        current_consistent_snapshot = verification.consistent_snapshot
        return None

    while True:
        if current_consistent_snapshot:
            path = f"{current_version + 1}.root.json"
            fetched = fetch_root_document(path)
            if fetched["kind"] == "timeout":
                return fail(
                    "TUF_ROOT_UPDATE_TIMEOUT",
                    f"Root update timed out before fetching {path}.",
                    path,
                )
            if fetched["kind"] == "failed":
                if fetched["all_404"]:
                    break
                return fail(fetched["reason"], fetched["message"], path)
            if len(updates) >= resolved_max_updates:
                return fail(
                    "TUF_ROOT_UPDATE_LIMIT_EXCEEDED",
                    f"Root update chain exceeds max_root_updates ({resolved_max_updates}).",
                    path,
                )
            failure = verify_and_apply(fetched, path)
            if failure is not None:
                return failure
            continue

        legacy_path = "root.json"
        legacy = fetch_root_document(legacy_path)
        if legacy["kind"] == "timeout":
            return fail(
                "TUF_ROOT_UPDATE_TIMEOUT",
                f"Root update timed out before fetching {legacy_path}.",
                legacy_path,
            )
        if legacy["kind"] == "failed":
            if not legacy["all_400_or_404"]:
                return fail(legacy["reason"], legacy["message"], legacy_path)
            fallback_path = f"{current_version + 1}.root.json"
            fallback = fetch_root_document(fallback_path)
            if fallback["kind"] == "timeout":
                return fail(
                    "TUF_ROOT_UPDATE_TIMEOUT",
                    f"Root update timed out before fetching {fallback_path}.",
                    fallback_path,
                )
            if fallback["kind"] == "failed":
                if fallback["all_404"] and updates:
                    break
                return fail(fallback["reason"], fallback["message"], fallback_path)
            if len(updates) >= resolved_max_updates:
                return fail(
                    "TUF_ROOT_UPDATE_LIMIT_EXCEEDED",
                    f"Root update chain exceeds max_root_updates ({resolved_max_updates}).",
                    fallback_path,
                )
            failure = verify_and_apply(fallback, fallback_path)
            if failure is not None:
                return failure
            continue
        if legacy["sha256"] == previous_root_sha256:
            break
        if len(updates) >= resolved_max_updates:
            return fail(
                "TUF_ROOT_UPDATE_LIMIT_EXCEEDED",
                f"Root update chain exceeds max_root_updates ({resolved_max_updates}).",
                legacy_path,
            )
        failure = verify_and_apply(legacy, legacy_path)
        if failure is not None:
            return failure
        if not current_consistent_snapshot:
            break

    return TufRootUpdateResult(
        valid=True,
        reason="updated" if updates else "up_to_date",
        root_sha256=current_sha256,
        previous_root_sha256=previous_root_sha256,
        attempts=tuple(attempts),
        repository_id=root_verification.repository_id,
        consistent_snapshot=current_consistent_snapshot,
        previous_root_version=initial_version,
        root_version=current_version,
        updated=bool(updates),
        root=TufVerifiedRootDocument(
            version=current_version,
            sha256=current_sha256,
            length=len(previous_root_bytes),
            bytes=previous_root_bytes,
        ),
        updates=tuple(updates),
    )


@dataclass(frozen=True)
class TufVerifiedMirrorsDocument:
    version: int
    sha256: str
    length: int
    bytes: bytes


@dataclass(frozen=True)
class TufClientRefreshResult:
    valid: bool
    reason: str
    root_sha256: str
    previous_root_sha256: str
    root_updated: bool
    attempts: Sequence[TufMirrorFetchAttempt] = ()
    message: Optional[str] = None
    previous_root_version: Optional[int] = None
    root_version: Optional[int] = None
    repository_id: Optional[str] = None
    consistent_snapshot: Optional[bool] = None
    root_update: Optional[TufRootUpdateResult] = None
    mirrors_verification: Optional[TufMirrorsVerification] = None
    mirrors: Optional[TufVerifiedMirrorsDocument] = None
    metadata: Optional[TufMetadataSyncResult] = None
    state: Optional[TufClientState] = None
    failed_path: Optional[str] = None


@dataclass(frozen=True)
class TufClientUpdateResult:
    valid: bool
    reason: str
    root_sha256: str
    previous_root_sha256: str
    root_updated: bool
    target_paths: Sequence[str] = ()
    attempts: Sequence[TufMirrorFetchAttempt] = ()
    message: Optional[str] = None
    previous_root_version: Optional[int] = None
    root_version: Optional[int] = None
    repository_id: Optional[str] = None
    consistent_snapshot: Optional[bool] = None
    refresh: Optional[TufClientRefreshResult] = None
    targets: Optional[TufVerifiedTargetsResult] = None
    install_state: Optional[TufInstallState] = None
    failed_path: Optional[str] = None
    failed_target_path: Optional[str] = None


def _refresh_root_context(
    root_update: TufRootUpdateResult,
    attempts: Sequence[TufMirrorFetchAttempt],
) -> dict[str, Any]:
    return {
        "root_sha256": root_update.root_sha256,
        "previous_root_sha256": root_update.previous_root_sha256,
        "root_updated": root_update.updated,
        "attempts": tuple(attempts),
        **(
            {"previous_root_version": root_update.previous_root_version}
            if root_update.previous_root_version is not None
            else {}
        ),
        **(
            {"root_version": root_update.root_version}
            if root_update.root_version is not None
            else {}
        ),
        **(
            {"repository_id": root_update.repository_id}
            if root_update.repository_id is not None
            else {}
        ),
        **(
            {"consistent_snapshot": root_update.consistent_snapshot}
            if root_update.consistent_snapshot is not None
            else {}
        ),
        "root_update": root_update,
    }


def refresh_tuf_client(
    *,
    root: BytesLike,
    mirrors: BytesLike,
    expected_root_sha256: str,
    updated_mirrors: Optional[BytesLike] = None,
    previous_state: Optional[TufClientState] = None,
    previous_mirrors: Optional[BytesLike] = None,
    previous_targets: Optional[BytesLike] = None,
    previous_snapshot: Optional[BytesLike] = None,
    previous_timestamp: Optional[BytesLike] = None,
    previous_delegated_roles: Optional[Mapping[str, BytesLike]] = None,
    repository_id: Optional[str] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    max_root_updates: Optional[int] = None,
    max_bytes: Optional[int] = None,
    timeout_ms: Optional[int] = None,
    require_pqc: bool = True,
) -> TufClientRefreshResult:
    """Run bounded root update, metadata sync, and state transition.

    Verifies the pinned root and applies a bounded verified root-update chain.
    For each applied root update it fetches the next-version reissued mirrors
    document through the currently verified mirrors/root pair and verifies it
    under that intermediate root with previous-mirrors progression, carrying
    the verified document into the next step; ``updated_mirrors`` replaces only
    the final step's fetch. It then fetches/verifies the metadata bundle under
    the final root and returns a new ``TufClientState``. One shared fetch-attempt
    timeout budget spans root update, all reissued mirror fetches, and metadata
    sync. When the root is unchanged and ``updated_mirrors`` is omitted, the
    input mirrors metadata is reused under the same root; supplied
    ``updated_mirrors`` on an unchanged root verifies against input mirrors.
    State is created but not persisted; callers serialize/write it themselves.
    Target content and install inventory are not touched.
    """
    expected = expected_root_sha256 if isinstance(expected_root_sha256, str) else ""
    invalid_base: dict[str, Any] = {
        "valid": False,
        "reason": "TUF_CLIENT_REFRESH_INVALID",
        "root_sha256": expected,
        "previous_root_sha256": expected,
        "root_updated": False,
        "attempts": (),
    }
    has_raw_previous = any(
        value is not None
        for value in (
            previous_mirrors,
            previous_targets,
            previous_snapshot,
            previous_timestamp,
            previous_delegated_roles,
        )
    )
    if previous_state is not None and has_raw_previous:
        return TufClientRefreshResult(
            **invalid_base,
            message="previous_state cannot be combined with previous metadata or mirrors inputs.",
        )
    previous_inputs: Optional[dict[str, Any]] = None
    if previous_state is not None:
        try:
            previous_inputs = tuf_client_state_previous_inputs(previous_state)
        except TufClientStateError as error:
            invalid_base["reason"] = error.code
            return TufClientRefreshResult(**invalid_base, message=error.message)
        if previous_state.root_sha256 != expected_root_sha256:
            invalid_base["reason"] = "TUF_CLIENT_STATE_INVALID"
            return TufClientRefreshResult(
                **invalid_base,
                message="Previous TUF client state root_sha256 does not match expected_root_sha256.",
            )
        if repository_id is not None and previous_state.repository_id != repository_id:
            invalid_base["reason"] = "TUF_CLIENT_STATE_INVALID"
            return TufClientRefreshResult(
                **invalid_base,
                message="Previous TUF client state repository_id does not match repository_id.",
            )

    started = time.monotonic()
    root_update = fetch_tuf_verified_root_update(
        root=root,
        mirrors=mirrors,
        expected_root_sha256=expected_root_sha256,
        previous_mirrors=previous_mirrors,
        repository_id=repository_id,
        now=now,
        max_root_updates=max_root_updates,
        max_bytes=max_bytes,
        timeout_ms=timeout_ms,
        require_pqc=require_pqc,
    )
    attempts: list[TufMirrorFetchAttempt] = list(root_update.attempts)
    if not root_update.valid:
        return TufClientRefreshResult(
            valid=False,
            reason=root_update.reason,
            message=root_update.message,
            failed_path=root_update.failed_path,
            **_refresh_root_context(root_update, attempts),
        )
    final_root = root_update.root
    if (
        final_root is None
        or root_update.root_version is None
        or root_update.consistent_snapshot is None
    ):
        return TufClientRefreshResult(
            valid=False,
            reason="TUF_CLIENT_REFRESH_INVALID",
            message="Verified root update result is missing final root context.",
            **_refresh_root_context(root_update, attempts),
        )
    final_root_bytes = final_root.bytes
    final_root_sha256 = root_update.root_sha256
    final_consistent_snapshot = root_update.consistent_snapshot

    initial_mirrors_verification = verify_tuf_mirrors_metadata(
        root=root,
        mirrors=mirrors,
        expected_root_sha256=expected_root_sha256,
        previous_mirrors=previous_mirrors,
        repository_id=repository_id,
        now=now,
        require_pqc=require_pqc,
    )
    if (
        not initial_mirrors_verification.valid
        or initial_mirrors_verification.version is None
    ):
        return TufClientRefreshResult(
            valid=False,
            reason=initial_mirrors_verification.reason,
            message=initial_mirrors_verification.message,
            mirrors_verification=initial_mirrors_verification,
            **_refresh_root_context(root_update, attempts),
        )

    resolved_timeout_ms = 10_000 if timeout_ms is None else int(timeout_ms)
    attempts: list[TufMirrorFetchAttempt] = list(root_update.attempts)
    selected_verification: Optional[TufMirrorsVerification] = None
    selected_mirrors_bytes: Optional[bytes] = None
    selected_mirrors_previous_raw: Any = None

    if len(root_update.updates) == 0:
        selected_mirrors_raw = (
            updated_mirrors if updated_mirrors is not None else mirrors
        )
        selected_previous_raw = (
            mirrors if updated_mirrors is not None else previous_mirrors
        )
        try:
            selected_document_bytes = _to_bytes(selected_mirrors_raw)
        except _TufError as error:
            return TufClientRefreshResult(
                valid=False,
                reason=error.code,
                message=error.message,
                **_refresh_root_context(root_update, attempts),
            )
        verification = verify_tuf_mirrors_metadata(
            root=final_root_bytes,
            mirrors=selected_document_bytes,
            expected_root_sha256=final_root_sha256,
            previous_mirrors=selected_previous_raw,
            repository_id=repository_id,
            now=now,
            require_pqc=require_pqc,
        )
        if not verification.valid or verification.version is None:
            return TufClientRefreshResult(
                valid=False,
                reason=verification.reason,
                message=verification.message,
                mirrors_verification=verification,
                **_refresh_root_context(root_update, attempts),
            )
        selected_verification = verification
        selected_mirrors_bytes = selected_document_bytes
        selected_mirrors_previous_raw = selected_previous_raw
    else:
        current_root_input: Any = root
        current_root_sha256 = expected_root_sha256
        current_mirrors_input: Any = mirrors
        current_mirrors_previous_raw: Any = previous_mirrors
        current_mirrors_version = int(initial_mirrors_verification.version)
        update_count = len(root_update.updates)
        for index, update in enumerate(root_update.updates):
            is_final = index == update_count - 1
            previous_mirrors_input_raw = current_mirrors_input
            next_mirrors_version = current_mirrors_version + 1
            if is_final and updated_mirrors is not None:
                selected_raw: Any = updated_mirrors
            else:
                mirrors_path = (
                    f"{next_mirrors_version}.mirrors.json"
                    if update.consistent_snapshot
                    else "mirrors.json"
                )
                remaining_before_mirrors = (
                    resolved_timeout_ms - (time.monotonic() - started) * 1000.0
                )
                if remaining_before_mirrors <= 0:
                    return TufClientRefreshResult(
                        valid=False,
                        reason="TUF_CLIENT_REFRESH_TIMEOUT",
                        message="TUF client refresh timed out before fetching reissued mirrors metadata.",
                        failed_path=mirrors_path,
                        **_refresh_root_context(root_update, attempts),
                    )
                fetched_mirrors = fetch_tuf_mirror_resource(
                    root=current_root_input,
                    mirrors=current_mirrors_input,
                    expected_root_sha256=current_root_sha256,
                    kind="metadata",
                    path=mirrors_path,
                    previous_mirrors=current_mirrors_previous_raw,
                    repository_id=repository_id,
                    now=now,
                    max_bytes=max_bytes,
                    timeout_ms=min(
                        60_000,
                        max(1, int(math.ceil(remaining_before_mirrors))),
                    ),
                    require_pqc=require_pqc,
                )
                attempts.extend(fetched_mirrors.attempts)
                if (
                    not fetched_mirrors.valid
                    or not fetched_mirrors.fetched
                    or fetched_mirrors.sha256 is None
                    or fetched_mirrors.length is None
                ):
                    return TufClientRefreshResult(
                        valid=False,
                        reason=fetched_mirrors.reason,
                        message=fetched_mirrors.message,
                        failed_path=mirrors_path,
                        **_refresh_root_context(root_update, attempts),
                    )
                selected_raw = fetched_mirrors.bytes
            try:
                selected_document_bytes = _to_bytes(selected_raw)
            except _TufError as error:
                return TufClientRefreshResult(
                    valid=False,
                    reason=error.code,
                    message=error.message,
                    **_refresh_root_context(root_update, attempts),
                )
            verification = verify_tuf_mirrors_metadata(
                root=update.bytes,
                mirrors=selected_document_bytes,
                expected_root_sha256=update.sha256,
                previous_mirrors=previous_mirrors_input_raw,
                repository_id=repository_id,
                now=now,
                require_pqc=require_pqc,
            )
            if not verification.valid or verification.version is None:
                return TufClientRefreshResult(
                    valid=False,
                    reason=verification.reason,
                    message=verification.message,
                    mirrors_verification=verification,
                    **_refresh_root_context(root_update, attempts),
                )
            if is_final:
                selected_verification = verification
                selected_mirrors_bytes = selected_document_bytes
                selected_mirrors_previous_raw = previous_mirrors_input_raw
            current_root_input = update.bytes
            current_root_sha256 = update.sha256
            current_mirrors_input = selected_document_bytes
            current_mirrors_previous_raw = previous_mirrors_input_raw
            current_mirrors_version = int(verification.version)
    if (
        selected_verification is None
        or selected_verification.version is None
        or selected_mirrors_bytes is None
    ):
        return TufClientRefreshResult(
            valid=False,
            reason="TUF_CLIENT_REFRESH_INVALID",
            message="Verified mirrors result is missing final context.",
            **_refresh_root_context(root_update, attempts),
        )
    mirrors_verification = selected_verification
    mirrors_document = TufVerifiedMirrorsDocument(
        version=int(mirrors_verification.version),
        sha256=mirrors_verification.document_sha256,
        length=len(selected_mirrors_bytes),
        bytes=selected_mirrors_bytes,
    )

    remaining_before_metadata = (
        resolved_timeout_ms - (time.monotonic() - started) * 1000.0
    )
    if remaining_before_metadata <= 0:
        return TufClientRefreshResult(
            valid=False,
            reason="TUF_CLIENT_REFRESH_TIMEOUT",
            message="TUF client refresh timed out before metadata sync.",
            mirrors_verification=mirrors_verification,
            mirrors=mirrors_document,
            **_refresh_root_context(root_update, attempts),
        )
    previous_targets_value = (
        previous_inputs.get("previous_targets")
        if previous_inputs is not None
        else previous_targets
    )
    previous_snapshot_value = (
        previous_inputs.get("previous_snapshot")
        if previous_inputs is not None
        else previous_snapshot
    )
    previous_timestamp_value = (
        previous_inputs.get("previous_timestamp")
        if previous_inputs is not None
        else previous_timestamp
    )
    previous_delegated_roles_value = (
        previous_inputs.get("previous_delegated_roles")
        if previous_inputs is not None
        else previous_delegated_roles
    )
    metadata = fetch_tuf_verified_metadata(
        root=final_root_bytes,
        mirrors=selected_mirrors_bytes,
        expected_root_sha256=final_root_sha256,
        previous_mirrors=selected_mirrors_previous_raw,
        previous_targets=previous_targets_value,
        previous_snapshot=previous_snapshot_value,
        previous_timestamp=previous_timestamp_value,
        previous_delegated_roles=previous_delegated_roles_value,
        repository_id=repository_id,
        now=now,
        max_bytes=max_bytes,
        timeout_ms=min(
            60_000,
            max(1, int(math.ceil(remaining_before_metadata))),
        ),
        require_pqc=require_pqc,
    )
    attempts.extend(metadata.attempts)
    metadata_context: dict[str, Any] = {
        "mirrors_verification": mirrors_verification,
        "mirrors": mirrors_document,
        "metadata": metadata,
        **_refresh_root_context(root_update, attempts),
    }
    if not metadata.valid:
        return TufClientRefreshResult(
            valid=False,
            reason=metadata.reason,
            message=metadata.message,
            failed_path=metadata.failed_path,
            **metadata_context,
        )
    try:
        state = create_tuf_client_state(metadata)
    except TufClientStateError as error:
        return TufClientRefreshResult(
            valid=False,
            reason=error.code,
            message=error.message,
            **metadata_context,
        )
    return TufClientRefreshResult(
        valid=True,
        reason="refreshed",
        root_sha256=metadata.root_sha256,
        previous_root_sha256=root_update.previous_root_sha256,
        previous_root_version=root_update.previous_root_version,
        root_version=metadata.root_version,
        repository_id=metadata.repository_id,
        consistent_snapshot=metadata.consistent_snapshot,
        state=state,
        root_updated=root_update.updated,
        root_update=root_update,
        attempts=tuple(attempts),
        mirrors_verification=mirrors_verification,
        mirrors=mirrors_document,
        metadata=metadata,
    )


def update_tuf_client(
    *,
    root: BytesLike,
    mirrors: BytesLike,
    expected_root_sha256: str,
    target_paths: Sequence[str],
    updated_mirrors: Optional[BytesLike] = None,
    previous_state: Optional[TufClientState] = None,
    previous_install_state: Optional[TufInstallState] = None,
    previous_mirrors: Optional[BytesLike] = None,
    previous_targets: Optional[BytesLike] = None,
    previous_snapshot: Optional[BytesLike] = None,
    previous_timestamp: Optional[BytesLike] = None,
    previous_delegated_roles: Optional[Mapping[str, BytesLike]] = None,
    repository_id: Optional[str] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    max_root_updates: Optional[int] = None,
    max_bytes: Optional[int] = None,
    timeout_ms: Optional[int] = None,
    require_pqc: bool = True,
) -> TufClientUpdateResult:
    """Run bounded refresh plus verified multi-target fetch and install-state merge.

    Combines ``refresh_tuf_client`` (root rotation, reissued/auto-fetched
    mirrors, metadata sync, client state creation) with verified target
    resolution and content fetch from the already verified metadata under one
    shared timeout budget. Creates or merges bounded install inventory from the
    successful target batch. Does not schedule timestamps, persist files,
    prune/unrecorded-delete targets, or claim complete TUF updater
    interoperability.
    """
    expected = expected_root_sha256 if isinstance(expected_root_sha256, str) else ""
    validated_paths, path_reason, path_message = _validate_tuf_target_batch_paths(
        target_paths
    )
    if validated_paths is None:
        return TufClientUpdateResult(
            valid=False,
            reason=path_reason or "TUF_TARGET_PATHS_INVALID",
            message=path_message,
            root_sha256=expected,
            previous_root_sha256=expected,
            root_updated=False,
        )
    requested_paths = validated_paths
    if (
        timeout_ms is not None
        and (
            not _is_non_bool_int(timeout_ms)
            or timeout_ms < 1
            or timeout_ms > _TUF_MIRROR_FETCH_MAX_TIMEOUT_MS
        )
    ):
        return TufClientUpdateResult(
            valid=False,
            reason="TUF_CLIENT_UPDATE_INVALID",
            message=(
                "TUF client update timeout_ms must be an integer between 1 and "
                f"{_TUF_MIRROR_FETCH_MAX_TIMEOUT_MS}."
            ),
            root_sha256=expected,
            previous_root_sha256=expected,
            root_updated=False,
        )
    resolved_timeout_ms = (
        _TUF_MIRROR_FETCH_DEFAULT_TIMEOUT_MS if timeout_ms is None else int(timeout_ms)
    )
    validated_previous_install: Optional[TufInstallState] = None
    if previous_install_state is not None:
        try:
            validated_previous_install = _validate_install_state_value(
                _install_state_payload(previous_install_state)
            )
        except TufInstallStateError as error:
            return TufClientUpdateResult(
                valid=False,
                reason=error.code,
                message=error.message,
                root_sha256=expected,
                previous_root_sha256=expected,
                root_updated=False,
            )
        if (
            repository_id is not None
            and validated_previous_install.repository_id != repository_id
        ):
            return TufClientUpdateResult(
                valid=False,
                reason="TUF_INSTALL_STATE_INVALID",
                message="Previous install state repository_id does not match repository_id.",
                root_sha256=expected,
                previous_root_sha256=expected,
                root_updated=False,
            )
        if (
            previous_state is not None
            and validated_previous_install.repository_id != previous_state.repository_id
        ):
            return TufClientUpdateResult(
                valid=False,
                reason="TUF_INSTALL_STATE_INVALID",
                message=(
                    "Previous install state repository_id does not match "
                    "previous_state.repository_id."
                ),
                root_sha256=expected,
                previous_root_sha256=expected,
                root_updated=False,
            )
        existing_by_lower = {
            target_path.lower(): target_path
            for target_path in validated_previous_install.targets
        }
        merged_keys = set(existing_by_lower)
        for target_path in requested_paths:
            collision_key = target_path.lower()
            existing_path = existing_by_lower.get(collision_key)
            if existing_path is not None and existing_path != target_path:
                return TufClientUpdateResult(
                    valid=False,
                    reason="TUF_INSTALL_STATE_INVALID",
                    message=(
                        f"Requested target path {target_path} conflicts "
                        "case-insensitively with existing install state entry "
                        f"{existing_path}."
                    ),
                    root_sha256=expected,
                    previous_root_sha256=expected,
                    root_updated=False,
                )
            merged_keys.add(collision_key)
        if len(merged_keys) > _TUF_INSTALL_STATE_MAX_TARGETS:
            return TufClientUpdateResult(
                valid=False,
                reason="TUF_INSTALL_STATE_INVALID",
                message=(
                    "TUF install state.targets must contain at most "
                    f"{_TUF_INSTALL_STATE_MAX_TARGETS} entries."
                ),
                root_sha256=expected,
                previous_root_sha256=expected,
                root_updated=False,
            )
    started = time.monotonic()
    refresh = refresh_tuf_client(
        root=root,
        mirrors=mirrors,
        expected_root_sha256=expected_root_sha256,
        updated_mirrors=updated_mirrors,
        previous_state=previous_state,
        previous_mirrors=previous_mirrors,
        previous_targets=previous_targets,
        previous_snapshot=previous_snapshot,
        previous_timestamp=previous_timestamp,
        previous_delegated_roles=previous_delegated_roles,
        repository_id=repository_id,
        now=now,
        max_root_updates=max_root_updates,
        max_bytes=max_bytes,
        timeout_ms=resolved_timeout_ms,
        require_pqc=require_pqc,
    )

    def with_refresh(**overrides: Any) -> TufClientUpdateResult:
        data: dict[str, Any] = {
            "valid": False,
            "reason": refresh.reason,
            "message": refresh.message,
            "previous_root_sha256": refresh.previous_root_sha256,
            "previous_root_version": refresh.previous_root_version,
            "root_sha256": refresh.root_sha256,
            "root_version": refresh.root_version,
            "repository_id": refresh.repository_id,
            "consistent_snapshot": refresh.consistent_snapshot,
            "root_updated": refresh.root_updated,
            "target_paths": tuple(requested_paths),
            "refresh": refresh,
            "failed_path": refresh.failed_path,
            "attempts": tuple(refresh.attempts),
        }
        data.update(overrides)
        return TufClientUpdateResult(**data)

    if not refresh.valid:
        return with_refresh()
    final_root = refresh.root_update.root if refresh.root_update is not None else None
    if (
        final_root is None
        or refresh.mirrors is None
        or refresh.metadata is None
        or refresh.state is None
    ):
        return with_refresh(
            reason="TUF_CLIENT_UPDATE_INVALID",
            message="Verified client refresh result is missing final root, mirrors, metadata, or state.",
        )
    if (
        validated_previous_install is not None
        and refresh.metadata.repository_id is not None
        and validated_previous_install.repository_id
        != refresh.metadata.repository_id
    ):
        return with_refresh(
            reason="TUF_INSTALL_STATE_INVALID",
            message="Previous install state repository_id does not match the refreshed repository.",
        )
    remaining = resolved_timeout_ms / 1000.0 - (time.monotonic() - started)
    if remaining <= 0:
        return with_refresh(
            reason="TUF_CLIENT_UPDATE_TIMEOUT",
            message="TUF client update timed out before fetching target content.",
        )
    targets = _fetch_tuf_verified_targets_from_metadata(
        metadata=refresh.metadata,
        requested_paths=requested_paths,
        root=final_root.bytes,
        mirrors=refresh.mirrors.bytes,
        expected_root_sha256=refresh.root_sha256,
        previous_mirrors=None,
        repository_id=refresh.metadata.repository_id,
        now=now,
        max_bytes=max_bytes,
        deadline=started + resolved_timeout_ms / 1000.0,
        require_pqc=require_pqc,
    )
    metadata_attempts = len(refresh.metadata.attempts)
    combined_attempts = tuple(
        list(refresh.attempts) + list(targets.attempts[metadata_attempts:])
    )
    if not targets.valid:
        return with_refresh(
            reason=targets.reason,
            message=targets.message,
            failed_path=targets.failed_path,
            failed_target_path=targets.failed_target_path,
            targets=targets,
            attempts=combined_attempts,
        )
    try:
        install_state = create_tuf_install_state(
            targets,
            validated_previous_install,
        )
    except TufInstallStateError as error:
        return with_refresh(
            reason=error.code,
            message=error.message,
            targets=targets,
            attempts=combined_attempts,
        )
    return with_refresh(
        valid=True,
        reason="updated",
        targets=targets,
        install_state=install_state,
        attempts=combined_attempts,
    )


__all__ = [
    "TufClientState",
    "TufClientRefreshResult",
    "TufClientUpdateResult",
    "TufClientStateEntry",
    "TufClientStateError",
    "TufDelegatedRoleSummary",
    "TufInstallState",
    "TufInstallPruneError",
    "TufInstallStateError",
    "TufInstallStatePruneResult",
    "TufInstallStateRemovedTarget",
    "TufInstallStateTarget",
    "TufInstallStateVerificationResult",
    "TufInstalledTargetVerdict",
    "TufMirrorCandidate",
    "TufMirrorFetchAttempt",
    "TufMirrorFetchResult",
    "TufMirrorSelectionResult",
    "TufMirrorsChecks",
    "TufMetadataSyncResult",
    "TufSyncedMetadataDocument",
    "TufSyncedRootDocument",
    "TufMirrorsVerification",
    "TufRootChecks",
    "TufRootUpdateResult",
    "TufRootVerification",
    "TufSignatureVerdict",
    "TufSnapshotChecks",
    "TufSnapshotVerification",
    "TufTargetsChecks",
    "TufTargetsVerification",
    "TufTimestampChecks",
    "TufTimestampVerification",
    "TufVerifiedMirrorsDocument",
    "TufVerifiedRootDocument",
    "TufVerifiedTargetEntry",
    "TufVerifiedTargetResult",
    "TufVerifiedTargetsResult",
    "create_tuf_client_state",
    "create_tuf_install_state",
    "fetch_tuf_mirror_resource",
    "fetch_tuf_verified_target",
    "fetch_tuf_verified_metadata",
    "fetch_tuf_verified_root_update",
    "fetch_tuf_verified_targets",
    "parse_tuf_client_state",
    "refresh_tuf_client",
    "update_tuf_client",
    "parse_tuf_install_state",
    "select_tuf_mirror_candidates",
    "serialize_tuf_client_state",
    "serialize_tuf_install_state",
    "prune_tuf_install_state",
    "verify_tuf_install_state",
    "verify_tuf_mirrors_metadata",
    "verify_tuf_root_metadata",
    "verify_tuf_snapshot_metadata",
    "verify_tuf_targets_metadata",
    "tuf_client_state_previous_inputs",
    "verify_tuf_timestamp_metadata",
]



class TufStagedUpdateError(ValueError):
    """Raised when a TUF staged update manifest or request is invalid."""

    def __init__(self, message: str, code: str = "TUF_STAGED_UPDATE_INVALID"):
        super().__init__(message)
        self.code = code
        self.message = message


TUF_STAGED_GENERATION_FORMAT = "signet-tuf-generation-v1"
TUF_STAGED_GENERATION_MAX_MANIFEST_BYTES = 1024 * 1024
TUF_STAGED_GENERATION_MAX_FILES = 512
TUF_STAGED_GENERATION_MAX_FILE_BYTES = 16 * 1024 * 1024
TUF_STAGED_GENERATION_MAX_TOTAL_BYTES = 256 * 1024 * 1024
_STAGED_METADATA_FILENAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
_STAGED_MANIFEST_LIMITS = {
    "max_depth": 32,
    "max_nodes": 8192,
    "max_object_fields": 4096,
    "max_array_items": 2048,
    "max_json_string_characters": 65536,
}


@dataclass(frozen=True)
class TufStagedUpdateVersions:
    root: int
    targets: int
    snapshot: Optional[int]
    timestamp: Optional[int]
    delegated: Mapping[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class TufStagedUpdatePlanTarget:
    target_path: str
    action: str
    targets_role: str
    targets_version: int
    target_sha256: str
    length: int
    previous_sha256: Optional[str] = None
    previous_length: Optional[int] = None


@dataclass(frozen=True)
class TufStagedUpdatePlan:
    valid: bool
    reason: str
    previous_generation_id: Optional[str]
    previous_root_sha256: str
    root_sha256: str
    root_updated: bool
    target_paths: Sequence[str] = ()
    targets: Sequence[TufStagedUpdatePlanTarget] = ()
    install_target_paths: Sequence[str] = ()
    update_target_paths: Sequence[str] = ()
    unchanged_target_paths: Sequence[str] = ()
    all_install_target_paths: Sequence[str] = ()
    preserved_target_paths: Sequence[str] = ()
    attempts: Sequence[TufMirrorFetchAttempt] = ()
    message: Optional[str] = None
    previous_root_version: Optional[int] = None
    root_version: Optional[int] = None
    repository_id: Optional[str] = None
    consistent_snapshot: Optional[bool] = None
    versions: Optional[TufStagedUpdateVersions] = None
    previous_versions: Optional[TufStagedUpdateVersions] = None
    state: Optional[TufClientState] = None
    failed_path: Optional[str] = None


@dataclass(frozen=True)
class TufStagedUpdateResult:
    valid: bool
    reason: str
    message: Optional[str] = None
    generation_id: Optional[str] = None
    manifest_sha256: Optional[str] = None
    repository_id: Optional[str] = None
    root_sha256: Optional[str] = None
    root_version: Optional[int] = None
    consistent_snapshot: Optional[bool] = None
    require_pqc: Optional[bool] = None
    previous_generation_id: Optional[str] = None
    previous_root_sha256: Optional[str] = None
    root_updated: Optional[bool] = None
    versions: Optional[TufStagedUpdateVersions] = None
    target_paths: Optional[Sequence[str]] = None
    file_count: Optional[int] = None
    total_bytes: Optional[int] = None
    manifest: Optional[Mapping[str, Any]] = None
    manifest_bytes: Optional[bytes] = None
    files: Optional[Mapping[str, bytes]] = None
    client_state: Optional[TufClientState] = None
    install_state: Optional[TufInstallState] = None


@dataclass(frozen=True)
class TufStagedUpdateVerification:
    valid: bool
    reason: str
    target_paths: Sequence[str] = ()
    files_verified: int = 0
    total_bytes: int = 0
    message: Optional[str] = None
    generation_id: Optional[str] = None
    manifest_sha256: Optional[str] = None
    repository_id: Optional[str] = None
    root_sha256: Optional[str] = None
    root_version: Optional[int] = None
    consistent_snapshot: Optional[bool] = None
    require_pqc: Optional[bool] = None
    previous_generation_id: Optional[str] = None
    previous_root_sha256: Optional[str] = None
    root_updated: Optional[bool] = None
    versions: Optional[TufStagedUpdateVersions] = None


def _staged_is_sha256(value: Any) -> bool:
    return isinstance(value, str) and _SHA256_HEX.fullmatch(value) is not None


def _staged_is_positive_int(value: Any) -> bool:
    return _is_positive_safe_integer(value)


def _staged_is_non_negative_int(value: Any) -> bool:
    return _is_safe_integer(value) and float(value) >= 0


def _staged_is_generation_id(value: Any) -> bool:
    return _staged_is_sha256(value)


def _staged_is_safe_metadata_filename(value: Any) -> bool:
    return (
        isinstance(value, str)
        and _STAGED_METADATA_FILENAME_PATTERN.fullmatch(value) is not None
        and ".." not in value
        and not value.endswith(".")
    )


def _staged_bytes(value: Any, label: str) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, str):
        try:
            return value.encode("utf-8")
        except UnicodeEncodeError as error:
            raise TufStagedUpdateError(f"{label} must be valid UTF-8.") from error
    raise TufStagedUpdateError(f"{label} must be bytes or UTF-8 text.")


def _staged_failure(reason: str, message: Optional[str] = None) -> TufStagedUpdateVerification:
    return TufStagedUpdateVerification(
        valid=False,
        reason=reason,
        message=message,
    )


def _staged_versions_to_dict(versions: TufStagedUpdateVersions) -> dict[str, Any]:
    return {
        "root": int(versions.root),
        "targets": int(versions.targets),
        "snapshot": None if versions.snapshot is None else int(versions.snapshot),
        "timestamp": None if versions.timestamp is None else int(versions.timestamp),
        "delegated": {
            role_name: int(version)
            for role_name, version in sorted(versions.delegated.items())
        },
    }


def _staged_versions_from_dict(value: Mapping[str, Any]) -> TufStagedUpdateVersions:
    return TufStagedUpdateVersions(
        root=int(value["root"]),
        targets=int(value["targets"]),
        snapshot=None if value["snapshot"] is None else int(value["snapshot"]),
        timestamp=None if value["timestamp"] is None else int(value["timestamp"]),
        delegated={
            role_name: int(version)
            for role_name, version in sorted(value["delegated"].items())
        },
    )


def _staged_version_summary(state: TufClientState) -> TufStagedUpdateVersions:
    return TufStagedUpdateVersions(
        root=state.root_version,
        targets=state.targets.version,
        snapshot=None if state.snapshot is None else state.snapshot.version,
        timestamp=None if state.timestamp is None else state.timestamp.version,
        delegated={
            role_name: state.delegated[role_name].version
            for role_name in sorted(state.delegated)
        }
        if state.delegated
        else {},
    )


def _normalize_staged_versions(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise TufStagedUpdateError("Manifest versions must be an object.")
    allowed = {"root", "targets", "snapshot", "timestamp", "delegated"}
    if any(key not in allowed for key in raw):
        raise TufStagedUpdateError("Manifest versions contains an unsupported field.")
    if not _staged_is_positive_int(raw.get("root")):
        raise TufStagedUpdateError("Manifest versions.root must be a positive integer.")
    if not _staged_is_positive_int(raw.get("targets")):
        raise TufStagedUpdateError("Manifest versions.targets must be a positive integer.")
    snapshot = raw.get("snapshot")
    if snapshot is not None and not _staged_is_positive_int(snapshot):
        raise TufStagedUpdateError("Manifest versions.snapshot must be null or a positive integer.")
    timestamp = raw.get("timestamp")
    if timestamp is not None and not _staged_is_positive_int(timestamp):
        raise TufStagedUpdateError("Manifest versions.timestamp must be null or a positive integer.")
    delegated_raw = raw.get("delegated")
    if not isinstance(delegated_raw, dict):
        raise TufStagedUpdateError("Manifest versions.delegated must be an object.")
    delegated: dict[str, int] = {}
    for role_name in sorted(delegated_raw):
        version = delegated_raw[role_name]
        if not _is_valid_delegated_role_name(role_name) or not _staged_is_positive_int(version):
            raise TufStagedUpdateError(
                "Manifest versions.delegated must map delegated role names to positive integers."
            )
        delegated[role_name] = int(float(version))
    return {
        "root": int(float(raw["root"])),
        "targets": int(float(raw["targets"])),
        "snapshot": None if snapshot is None else int(float(snapshot)),
        "timestamp": None if timestamp is None else int(float(timestamp)),
        "delegated": delegated,
    }


def _normalize_staged_manifest(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise TufStagedUpdateError("TUF generation manifest must be a JSON object.")
    allowed = {
        "format",
        "repository_id",
        "root_sha256",
        "root_version",
        "consistent_snapshot",
        "require_pqc",
        "previous_generation_id",
        "previous_root_sha256",
        "root_updated",
        "versions",
        "metadata",
        "targets",
        "client_state_sha256",
        "install_state_sha256",
        "files",
    }
    if any(key not in allowed for key in raw):
        raise TufStagedUpdateError("Manifest contains an unsupported field.")
    if raw.get("format") != TUF_STAGED_GENERATION_FORMAT:
        raise TufStagedUpdateError(f"Manifest format must be {TUF_STAGED_GENERATION_FORMAT}.")
    repository_id = raw.get("repository_id")
    if not isinstance(repository_id, str) or _REPOSITORY_ID_PATTERN.fullmatch(repository_id) is None:
        raise TufStagedUpdateError("Manifest repository_id is invalid.")
    root_sha256 = raw.get("root_sha256")
    if not _staged_is_sha256(root_sha256):
        raise TufStagedUpdateError("Manifest root_sha256 is invalid.")
    root_version_raw = raw.get("root_version")
    if not _staged_is_positive_int(root_version_raw):
        raise TufStagedUpdateError("Manifest root_version must be a positive integer.")
    root_version = int(float(root_version_raw))
    consistent_snapshot = raw.get("consistent_snapshot")
    if not isinstance(consistent_snapshot, bool):
        raise TufStagedUpdateError("Manifest consistent_snapshot must be a boolean.")
    require_pqc = raw.get("require_pqc")
    if not isinstance(require_pqc, bool):
        raise TufStagedUpdateError("Manifest require_pqc must be a boolean.")
    previous_generation_id = raw.get("previous_generation_id")
    if previous_generation_id is not None and not _staged_is_generation_id(previous_generation_id):
        raise TufStagedUpdateError(
            "Manifest previous_generation_id must be null or a SHA-256 hex digest."
        )
    previous_root_sha256 = raw.get("previous_root_sha256")
    if not _staged_is_sha256(previous_root_sha256):
        raise TufStagedUpdateError("Manifest previous_root_sha256 is invalid.")
    root_updated = raw.get("root_updated")
    if not isinstance(root_updated, bool):
        raise TufStagedUpdateError("Manifest root_updated must be a boolean.")
    if not root_updated and previous_root_sha256 != root_sha256:
        raise TufStagedUpdateError(
            "Manifest previous_root_sha256 must equal root_sha256 when root_updated is false."
        )
    if root_updated and previous_root_sha256 == root_sha256:
        raise TufStagedUpdateError(
            "Manifest previous_root_sha256 must differ from root_sha256 when root_updated is true."
        )
    client_state_sha256 = raw.get("client_state_sha256")
    if not _staged_is_sha256(client_state_sha256):
        raise TufStagedUpdateError("Manifest client_state_sha256 is invalid.")
    install_state_sha256 = raw.get("install_state_sha256")
    if not _staged_is_sha256(install_state_sha256):
        raise TufStagedUpdateError("Manifest install_state_sha256 is invalid.")
    versions = _normalize_staged_versions(raw.get("versions"))
    if versions["root"] != root_version:
        raise TufStagedUpdateError("Manifest versions.root must match root_version.")
    if consistent_snapshot and (versions["snapshot"] is None or versions["timestamp"] is None):
        raise TufStagedUpdateError(
            "Consistent-snapshot manifests must include snapshot and timestamp versions."
        )

    raw_metadata = raw.get("metadata")
    if not isinstance(raw_metadata, list) or len(raw_metadata) > 129:
        raise TufStagedUpdateError("Manifest metadata must be an array with at most 129 entries.")
    metadata: list[dict[str, Any]] = []
    metadata_keys: set[str] = set()
    metadata_paths: set[str] = set()
    for item in raw_metadata:
        if not isinstance(item, dict):
            raise TufStagedUpdateError("Manifest metadata entries must be objects.")
        entry_allowed = {"role", "role_name", "version", "sha256", "length", "path"}
        if any(key not in entry_allowed for key in item):
            raise TufStagedUpdateError("Manifest metadata entry contains an unsupported field.")
        role = item.get("role")
        role_name = item.get("role_name")
        if role not in ("targets", "snapshot", "timestamp"):
            raise TufStagedUpdateError(
                "Manifest metadata role must be targets, snapshot, or timestamp."
            )
        if role_name is not None and not _is_valid_delegated_role_name(role_name):
            raise TufStagedUpdateError(
                "Manifest metadata role_name must be null or a delegated role name."
            )
        if role != "targets" and role_name is not None:
            raise TufStagedUpdateError(
                "Manifest metadata role_name is only valid for targets metadata."
            )
        if not _staged_is_positive_int(item.get("version")):
            raise TufStagedUpdateError("Manifest metadata version must be a positive integer.")
        if not _staged_is_sha256(item.get("sha256")):
            raise TufStagedUpdateError("Manifest metadata sha256 is invalid.")
        if not _staged_is_non_negative_int(item.get("length")):
            raise TufStagedUpdateError("Manifest metadata length must be a non-negative integer.")
        path_value = item.get("path")
        if (
            not isinstance(path_value, str)
            or not path_value.startswith("metadata/")
            or not _staged_is_safe_metadata_filename(path_value[len("metadata/"):])
        ):
            raise TufStagedUpdateError("Manifest metadata path must be metadata/<safe filename>.")
        key = f"{role}:{role_name or ''}"
        if key in metadata_keys:
            raise TufStagedUpdateError(f"Manifest contains duplicate metadata role entry: {key}.")
        if path_value in metadata_paths:
            raise TufStagedUpdateError(f"Manifest contains duplicate metadata path: {path_value}.")
        metadata_keys.add(key)
        metadata_paths.add(path_value)
        metadata.append(
            {
                "role": role,
                "role_name": role_name,
                "version": int(float(item["version"])),
                "sha256": item["sha256"],
                "length": int(float(item["length"])),
                "path": path_value,
            }
        )
    for index in range(1, len(metadata)):
        if metadata[index - 1]["path"] >= metadata[index]["path"]:
            raise TufStagedUpdateError("Manifest metadata entries must be sorted by path.")

    raw_targets = raw.get("targets")
    if not isinstance(raw_targets, list) or len(raw_targets) > 256:
        raise TufStagedUpdateError("Manifest targets must be an array with at most 256 entries.")
    targets: list[dict[str, Any]] = []
    target_paths: set[str] = set()
    for item in raw_targets:
        if not isinstance(item, dict):
            raise TufStagedUpdateError("Manifest target entries must be objects.")
        entry_allowed = {
            "target_path",
            "sha256",
            "length",
            "targets_role",
            "targets_version",
            "path",
        }
        if any(key not in entry_allowed for key in item):
            raise TufStagedUpdateError("Manifest target entry contains an unsupported field.")
        target_path = item.get("target_path")
        if not _is_valid_target_path(target_path):
            raise TufStagedUpdateError("Manifest target_path is invalid.")
        if not _staged_is_sha256(item.get("sha256")):
            raise TufStagedUpdateError("Manifest target sha256 is invalid.")
        if not _staged_is_non_negative_int(item.get("length")):
            raise TufStagedUpdateError("Manifest target length must be a non-negative integer.")
        targets_role = item.get("targets_role")
        if not _is_valid_install_state_role(targets_role):
            raise TufStagedUpdateError("Manifest target targets_role is invalid.")
        if not _staged_is_positive_int(item.get("targets_version")):
            raise TufStagedUpdateError(
                "Manifest target targets_version must be a positive integer."
            )
        if item.get("path") != f"targets/{target_path}":
            raise TufStagedUpdateError("Manifest target path must be targets/<target_path>.")
        if target_path in target_paths:
            raise TufStagedUpdateError(f"Manifest contains duplicate target path: {target_path}.")
        target_paths.add(target_path)
        targets.append(
            {
                "target_path": target_path,
                "sha256": item["sha256"],
                "length": int(float(item["length"])),
                "targets_role": targets_role,
                "targets_version": int(float(item["targets_version"])),
                "path": item["path"],
            }
        )
    for index in range(1, len(targets)):
        if targets[index - 1]["target_path"] >= targets[index]["target_path"]:
            raise TufStagedUpdateError("Manifest targets must be sorted by target_path.")

    raw_files = raw.get("files")
    if not isinstance(raw_files, list) or len(raw_files) > TUF_STAGED_GENERATION_MAX_FILES:
        raise TufStagedUpdateError(
            f"Manifest files must be an array with at most {TUF_STAGED_GENERATION_MAX_FILES} entries."
        )
    expected_kinds: dict[str, str] = {
        "root.json": "root",
        "mirrors.json": "mirrors",
        "client-state.json": "client_state",
        "install-state.json": "install_state",
    }
    for entry in metadata:
        expected_kinds[entry["path"]] = "metadata"
    for entry in targets:
        expected_kinds[entry["path"]] = "target"
    files: list[dict[str, Any]] = []
    file_paths: set[str] = set()
    total_bytes = 0
    for item in raw_files:
        if not isinstance(item, dict):
            raise TufStagedUpdateError("Manifest file entries must be objects.")
        entry_allowed = {"path", "sha256", "length", "kind"}
        if any(key not in entry_allowed for key in item):
            raise TufStagedUpdateError("Manifest file entry contains an unsupported field.")
        path_value = item.get("path")
        kind = item.get("kind")
        if not isinstance(path_value, str) or not path_value or len(path_value) > 600:
            raise TufStagedUpdateError("Manifest file path is invalid.")
        if kind not in (
            "root",
            "mirrors",
            "metadata",
            "target",
            "client_state",
            "install_state",
        ):
            raise TufStagedUpdateError("Manifest file kind is invalid.")
        if not _staged_is_sha256(item.get("sha256")):
            raise TufStagedUpdateError("Manifest file sha256 is invalid.")
        length = item.get("length")
        if (
            not _staged_is_non_negative_int(length)
            or float(length) > TUF_STAGED_GENERATION_MAX_FILE_BYTES
        ):
            raise TufStagedUpdateError(
                f"Manifest file length must be between 0 and {TUF_STAGED_GENERATION_MAX_FILE_BYTES}."
            )
        length_int = int(float(length))
        if expected_kinds.get(path_value) != kind:
            raise TufStagedUpdateError(f"Manifest file entry path/kind mismatch: {path_value}.")
        if path_value in file_paths:
            raise TufStagedUpdateError(f"Manifest contains duplicate file path: {path_value}.")
        file_paths.add(path_value)
        total_bytes += length_int
        if total_bytes > TUF_STAGED_GENERATION_MAX_TOTAL_BYTES:
            raise TufStagedUpdateError(
                f"Manifest total file bytes exceed {TUF_STAGED_GENERATION_MAX_TOTAL_BYTES}."
            )
        files.append(
            {
                "path": path_value,
                "sha256": item["sha256"],
                "length": length_int,
                "kind": kind,
            }
        )
    for index in range(1, len(files)):
        if files[index - 1]["path"] >= files[index]["path"]:
            raise TufStagedUpdateError("Manifest files must be sorted by path.")
    for expected_path in expected_kinds:
        if expected_path not in file_paths:
            raise TufStagedUpdateError(
                f"Manifest files is missing required path: {expected_path}."
            )
    by_path = {entry["path"]: entry for entry in files}
    if by_path["root.json"]["sha256"] != root_sha256:
        raise TufStagedUpdateError("Manifest root.json file digest must equal root_sha256.")
    if by_path["client-state.json"]["sha256"] != client_state_sha256:
        raise TufStagedUpdateError(
            "Manifest client-state.json file digest must equal client_state_sha256."
        )
    if by_path["install-state.json"]["sha256"] != install_state_sha256:
        raise TufStagedUpdateError(
            "Manifest install-state.json file digest must equal install_state_sha256."
        )
    for entry in metadata:
        file_entry = by_path[entry["path"]]
        if file_entry["sha256"] != entry["sha256"] or file_entry["length"] != entry["length"]:
            raise TufStagedUpdateError(
                f"Manifest metadata file entry does not match {entry['path']}."
            )
    for entry in targets:
        file_entry = by_path[entry["path"]]
        if file_entry["sha256"] != entry["sha256"] or file_entry["length"] != entry["length"]:
            raise TufStagedUpdateError(
                f"Manifest target file entry does not match {entry['path']}."
            )
    normalized = {
        "format": TUF_STAGED_GENERATION_FORMAT,
        "repository_id": repository_id,
        "root_sha256": root_sha256,
        "root_version": root_version,
        "consistent_snapshot": consistent_snapshot,
        "require_pqc": require_pqc,
        "previous_generation_id": previous_generation_id,
        "previous_root_sha256": previous_root_sha256,
        "root_updated": root_updated,
        "versions": versions,
        "metadata": metadata,
        "targets": targets,
        "client_state_sha256": client_state_sha256,
        "install_state_sha256": install_state_sha256,
        "files": files,
    }
    canonical_bytes = len(_canonical_json(normalized).encode("utf-8"))
    if canonical_bytes > TUF_STAGED_GENERATION_MAX_MANIFEST_BYTES:
        raise TufStagedUpdateError(
            f"Manifest exceeds {TUF_STAGED_GENERATION_MAX_MANIFEST_BYTES} bytes."
        )
    return normalized


def parse_tuf_generation_manifest(document: Union[Mapping[str, Any], bytes, bytearray, str]) -> dict[str, Any]:
    if isinstance(document, (bytes, bytearray, str)):
        raw_bytes = _staged_bytes(document, "TUF generation manifest")
        if len(raw_bytes) > TUF_STAGED_GENERATION_MAX_MANIFEST_BYTES:
            raise TufStagedUpdateError(
                f"Manifest exceeds {TUF_STAGED_GENERATION_MAX_MANIFEST_BYTES} bytes."
            )
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as error:
            raise TufStagedUpdateError("TUF generation manifest must be valid UTF-8.") from error
        try:
            parsed = json.loads(
                text,
                object_pairs_hook=_strict_pairs,
                parse_constant=_reject_constant,
                parse_int=_parse_js_number,
                parse_float=_parse_js_number,
            )
        except _TufError as error:
            raise TufStagedUpdateError("TUF generation manifest must be valid JSON.") from error
        except RecursionError as error:
            raise TufStagedUpdateError("TUF generation manifest exceeds JSON nesting limits.") from error
        except (json.JSONDecodeError, ValueError, OverflowError) as error:
            raise TufStagedUpdateError("TUF generation manifest must be valid JSON.") from error
        try:
            _validate_json_limits(
                parsed,
                0,
                {"nodes": 0, "object_fields": 0, "array_items": 0},
                _STAGED_MANIFEST_LIMITS,
            )
        except _TufError as error:
            raise TufStagedUpdateError("TUF generation manifest exceeds JSON limits.") from error
        normalized = _normalize_staged_manifest(parsed)
        if text != _canonical_json(normalized):
            raise TufStagedUpdateError("TUF generation manifest must be canonical JSON.")
        return normalized
    if isinstance(document, Mapping):
        return _normalize_staged_manifest(dict(document))
    raise TufStagedUpdateError("TUF generation manifest must be bytes, text, or an object.")


def _staged_file_bytes(
    files: Mapping[str, Any], entry: Mapping[str, Any]
) -> bytes:
    path = entry["path"]
    if path not in files:
        raise TufStagedUpdateError(
            f"Generation file is missing: {path}.", code="TUF_GENERATION_CORRUPT"
        )
    try:
        data = _staged_bytes(files[path], f"Generation file {path}")
    except TufStagedUpdateError as error:
        raise TufStagedUpdateError(error.message, code="TUF_GENERATION_CORRUPT") from error
    if len(data) != entry["length"]:
        raise TufStagedUpdateError(
            f"Generation file length mismatch: {path}.", code="TUF_GENERATION_CORRUPT"
        )
    if _sha256_hex(data) != entry["sha256"]:
        raise TufStagedUpdateError(
            f"Generation file digest mismatch: {path}.", code="TUF_GENERATION_CORRUPT"
        )
    return data


def verify_tuf_staged_update(
    *,
    manifest: Union[Mapping[str, Any], bytes, bytearray, str],
    files: Mapping[str, Any],
    generation_id: Optional[str] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    require_pqc: Optional[bool] = None,
) -> TufStagedUpdateVerification:
    """Verify an immutable TUF staged generation manifest and file bundle offline."""
    try:
        normalized = parse_tuf_generation_manifest(manifest)
        canonical_bytes = _canonical_json(normalized).encode("utf-8")
        computed_id = _sha256_hex(canonical_bytes)
        if generation_id is not None:
            if not _staged_is_generation_id(generation_id) or generation_id != computed_id:
                return _staged_failure(
                    "TUF_STAGED_UPDATE_ID_MISMATCH",
                    "Generation directory id does not match the manifest digest.",
                )
        if require_pqc is not None:
            if not isinstance(require_pqc, bool):
                raise TufStagedUpdateError("require_pqc must be a boolean when provided.")
            if require_pqc != normalized["require_pqc"]:
                return _staged_failure(
                    "TUF_STAGED_UPDATE_PQC_MISMATCH",
                    f"Manifest requires require_pqc={normalized['require_pqc']}, not {require_pqc}.",
                )
        if not isinstance(files, Mapping):
            return _staged_failure(
                "TUF_GENERATION_CORRUPT",
                "Generation files must map relative paths to bytes or UTF-8 text.",
            )
        bytes_by_path: dict[str, bytes] = {}
        total_bytes = 0
        for entry in normalized["files"]:
            data = _staged_file_bytes(files, entry)
            total_bytes += len(data)
            bytes_by_path[entry["path"]] = data
        root_bytes = bytes_by_path["root.json"]
        mirrors_bytes = bytes_by_path["mirrors.json"]
        client_state_bytes = bytes_by_path["client-state.json"]
        install_state_bytes = bytes_by_path["install-state.json"]

        root_verification = verify_tuf_root_metadata(
            root=root_bytes,
            expected_sha256=normalized["root_sha256"],
            repository_id=normalized["repository_id"],
            now=now,
            require_pqc=normalized["require_pqc"],
        )
        if not root_verification.valid:
            return _staged_failure(root_verification.reason, root_verification.message)
        if (
            root_verification.version != normalized["root_version"]
            or root_verification.repository_id != normalized["repository_id"]
            or root_verification.consistent_snapshot != normalized["consistent_snapshot"]
        ):
            return _staged_failure(
                "TUF_GENERATION_CORRUPT",
                "Manifest root context does not match root metadata.",
            )
        mirrors_verification = verify_tuf_mirrors_metadata(
            root=root_bytes,
            mirrors=mirrors_bytes,
            expected_root_sha256=normalized["root_sha256"],
            repository_id=normalized["repository_id"],
            now=now,
            require_pqc=normalized["require_pqc"],
        )
        if not mirrors_verification.valid:
            return _staged_failure(mirrors_verification.reason, mirrors_verification.message)

        try:
            client_state = parse_tuf_client_state(client_state_bytes)
        except TufClientStateError as error:
            return _staged_failure(error.code, error.message)
        if (
            client_state.repository_id != normalized["repository_id"]
            or client_state.root_sha256 != normalized["root_sha256"]
            or client_state.root_version != normalized["root_version"]
            or client_state.consistent_snapshot != normalized["consistent_snapshot"]
        ):
            return _staged_failure(
                "TUF_GENERATION_CORRUPT",
                "Client state root context does not match the manifest.",
            )
        state_verification = verify_tuf_client_state(
            state=client_state,
            root=root_bytes,
            expected_root_sha256=normalized["root_sha256"],
            repository_id=normalized["repository_id"],
            now=now,
            require_pqc=normalized["require_pqc"],
        )
        if not state_verification.valid:
            return _staged_failure(state_verification.reason, state_verification.message)

        state_versions = _staged_versions_to_dict(_staged_version_summary(client_state))
        if state_versions != normalized["versions"]:
            return _staged_failure(
                "TUF_GENERATION_CORRUPT",
                "Manifest versions do not match client state metadata versions.",
            )
        state_entries: dict[str, TufClientStateEntry] = {
            "targets:": client_state.targets,
        }
        if client_state.timestamp is not None:
            state_entries["timestamp:"] = client_state.timestamp
        if client_state.snapshot is not None:
            state_entries["snapshot:"] = client_state.snapshot
        if client_state.delegated:
            for role_name, entry in client_state.delegated.items():
                state_entries[f"targets:{role_name}"] = entry
        seen_metadata_keys: set[str] = set()
        for entry in normalized["metadata"]:
            key = f"{entry['role']}:{entry['role_name'] or ''}"
            state_entry = state_entries.get(key)
            if state_entry is None:
                return _staged_failure(
                    "TUF_GENERATION_CORRUPT",
                    f"Manifest metadata entry is missing from client state: {key}.",
                )
            text_bytes = state_entry.text.encode("utf-8")
            if (
                state_entry.version != entry["version"]
                or state_entry.sha256 != entry["sha256"]
                or state_entry.length != entry["length"]
                or _sha256_hex(text_bytes) != entry["sha256"]
                or len(text_bytes) != entry["length"]
            ):
                return _staged_failure(
                    "TUF_GENERATION_CORRUPT",
                    f"Manifest metadata entry does not match client state: {key}.",
                )
            if bytes_by_path[entry["path"]] != text_bytes:
                return _staged_failure(
                    "TUF_GENERATION_CORRUPT",
                    f"Metadata file bytes do not match client state text: {entry['path']}.",
                )
            seen_metadata_keys.add(key)
        if len(seen_metadata_keys) != len(state_entries):
            return _staged_failure(
                "TUF_GENERATION_CORRUPT",
                "Manifest metadata entries do not cover every client state metadata role.",
            )

        try:
            install_state = parse_tuf_install_state(install_state_bytes)
        except TufInstallStateError as error:
            return _staged_failure(error.code, error.message)
        if install_state.repository_id != normalized["repository_id"]:
            return _staged_failure(
                "TUF_GENERATION_CORRUPT",
                "Install state repository_id does not match the manifest.",
            )
        install_paths = sorted(install_state.targets)
        manifest_target_paths = [entry["target_path"] for entry in normalized["targets"]]
        if install_paths != manifest_target_paths:
            return _staged_failure(
                "TUF_GENERATION_CORRUPT",
                "Manifest targets do not match install state targets.",
            )
        target_files: dict[str, bytes] = {}
        for entry in normalized["targets"]:
            state_target = install_state.targets[entry["target_path"]]
            if (
                state_target.sha256 != entry["sha256"]
                or state_target.length != entry["length"]
                or state_target.targets_role != entry["targets_role"]
                or state_target.targets_version != entry["targets_version"]
            ):
                return _staged_failure(
                    "TUF_GENERATION_CORRUPT",
                    f"Manifest target entry does not match install state: {entry['target_path']}.",
                )
            target_files[entry["target_path"]] = bytes_by_path[entry["path"]]
        install_verification = verify_tuf_install_state(install_state, target_files)
        if not install_verification.valid:
            return _staged_failure(
                install_verification.reason, install_verification.message
            )
        try:
            targets_parsed = _parse_tuf_metadata_bytes(
                client_state.targets.text.encode("utf-8"),
                normalized["repository_id"],
                "targets",
            )
            delegated_parsed = {}
            for role_name, entry in (client_state.delegated or {}).items():
                role_parsed = _parse_tuf_metadata_bytes(
                    entry.text.encode("utf-8"),
                    normalized["repository_id"],
                    "targets",
                )
                role_label = role_parsed.signed.get("signet", {}).get("role_name")
                if role_label != role_name:
                    return _staged_failure(
                        "TUF_DELEGATED_ROLE_MISMATCH",
                        f"Delegated targets metadata role_name must match role {role_name}.",
                    )
                delegated_parsed[role_name] = role_parsed
            allow_missing = normalized["previous_generation_id"] is not None
            for target_path in sorted(install_state.targets):
                state_target = install_state.targets[target_path]
                try:
                    target_record, targets_role, targets_version = _resolve_verified_tuf_target(
                        targets=targets_parsed,
                        delegated=delegated_parsed,
                        target_path=target_path,
                    )
                except _TufError as error:
                    if allow_missing and error.code == "TUF_TARGET_NOT_FOUND":
                        continue
                    raise
                if (
                    state_target.sha256 != target_record["hashes"]["sha256"]
                    or state_target.length != int(float(target_record["length"]))
                    or state_target.targets_role != targets_role
                    or state_target.targets_version > targets_version
                ):
                    return _staged_failure(
                        "TUF_GENERATION_CORRUPT",
                        f"Install state target does not match verified targets metadata: {target_path}.",
                    )
        except _TufError as error:
            return _staged_failure(error.code, error.message)
        return TufStagedUpdateVerification(
            valid=True,
            reason="verified",
            generation_id=computed_id,
            manifest_sha256=computed_id,
            repository_id=normalized["repository_id"],
            root_sha256=normalized["root_sha256"],
            root_version=normalized["root_version"],
            consistent_snapshot=normalized["consistent_snapshot"],
            require_pqc=normalized["require_pqc"],
            previous_generation_id=normalized["previous_generation_id"],
            previous_root_sha256=normalized["previous_root_sha256"],
            root_updated=normalized["root_updated"],
            versions=_staged_versions_from_dict(normalized["versions"]),
            target_paths=tuple(manifest_target_paths),
            files_verified=len(normalized["files"]),
            total_bytes=total_bytes,
        )
    except TufStagedUpdateError as error:
        return _staged_failure(error.code, error.message)
    except _TufError as error:
        return _staged_failure(error.code, error.message)


def validate_tuf_staged_update_high_water(
    previous_state: TufClientState,
    next_state: TufClientState,
) -> dict[str, Any]:
    """Validate that a newly verified client state does not regress a previous state."""
    try:
        previous = _validate_client_state_value(_client_state_payload(previous_state))
        next_state_normalized = _validate_client_state_value(_client_state_payload(next_state))
    except TufClientStateError as error:
        return {"valid": False, "reason": error.code, "message": error.message}
    if previous.repository_id != next_state_normalized.repository_id:
        return {
            "valid": False,
            "reason": "TUF_CLIENT_STATE_INVALID",
            "message": "TUF client state repository_id changed between generations.",
        }
    if next_state_normalized.root_version < previous.root_version:
        return {
            "valid": False,
            "reason": "TUF_VERSION_ROLLBACK",
            "message": "TUF root version regressed relative to the previous client state.",
        }
    if (
        next_state_normalized.root_version == previous.root_version
        and next_state_normalized.root_sha256 != previous.root_sha256
    ):
        return {
            "valid": False,
            "reason": "TUF_VERSION_ROLLBACK",
            "message": "TUF root bytes changed without advancing the root version.",
        }
    if previous.consistent_snapshot and not next_state_normalized.consistent_snapshot:
        return {
            "valid": False,
            "reason": "TUF_CONSISTENT_SNAPSHOT_DOWNGRADE",
            "message": "TUF consistent_snapshot cannot be disabled after it is enabled.",
        }

    def check_entry(
        label: str,
        previous_entry: Optional[TufClientStateEntry],
        next_entry: Optional[TufClientStateEntry],
    ) -> Optional[dict[str, Any]]:
        if previous_entry is None:
            return None
        if next_entry is None:
            return {
                "valid": False,
                "reason": "TUF_VERSION_ROLLBACK",
                "message": f"TUF {label} metadata is missing relative to the previous client state.",
            }
        if next_entry.version == previous_entry.version:
            if (
                next_entry.text != previous_entry.text
                or next_entry.sha256 != previous_entry.sha256
                or next_entry.length != previous_entry.length
            ):
                return {
                    "valid": False,
                    "reason": "TUF_VERSION_ROLLBACK",
                    "message": f"TUF {label} metadata replay differs from the previous client state.",
                }
            return None
        if next_entry.version == previous_entry.version + 1:
            return None
        return {
            "valid": False,
            "reason": "TUF_VERSION_ROLLBACK",
            "message": (
                f"TUF {label} metadata versions must advance by exactly one or replay identical bytes."
            ),
        }

    targets_check = check_entry("targets", previous.targets, next_state_normalized.targets)
    if targets_check is not None:
        return targets_check
    if previous.timestamp is not None or previous.snapshot is not None:
        snapshot_check = check_entry(
            "snapshot", previous.snapshot, next_state_normalized.snapshot
        )
        if snapshot_check is not None:
            return snapshot_check
        timestamp_check = check_entry(
            "timestamp", previous.timestamp, next_state_normalized.timestamp
        )
        if timestamp_check is not None:
            return timestamp_check
    elif (
        next_state_normalized.timestamp is not None
        or next_state_normalized.snapshot is not None
    ) and next_state_normalized.root_version <= previous.root_version:
        return {
            "valid": False,
            "reason": "TUF_VERSION_ROLLBACK",
            "message": "TUF snapshot/timestamp metadata cannot appear without root rotation.",
        }
    next_delegated = next_state_normalized.delegated or {}
    for role_name, previous_role in (previous.delegated or {}).items():
        next_role = next_delegated.get(role_name)
        if next_role is None:
            if next_state_normalized.targets.version <= previous.targets.version:
                return {
                    "valid": False,
                    "reason": "TUF_VERSION_ROLLBACK",
                    "message": (
                        f"Delegated role {role_name} was removed without advancing targets metadata."
                    ),
                }
            continue
        role_check = check_entry(
            f"delegated targets role {role_name}", previous_role, next_role
        )
        if role_check is not None:
            return role_check
    return {"valid": True, "reason": "verified"}


def _staged_create_invalid(message: str) -> TufStagedUpdateResult:
    return TufStagedUpdateResult(
        valid=False, reason="TUF_STAGED_UPDATE_INVALID", message=message
    )


def create_tuf_staged_update(
    *,
    update: TufClientUpdateResult,
    previous_generation_id: Optional[str] = None,
    previous_state: Optional[TufClientState] = None,
    previous_target_files: Optional[Mapping[str, BytesLike]] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    require_pqc: Optional[bool] = True,
) -> TufStagedUpdateResult:
    """Create an immutable verifiable TUF staged generation bundle from a verified update."""
    try:
        if not isinstance(require_pqc, bool):
            return _staged_create_invalid("require_pqc must be a boolean.")
        if previous_generation_id is not None and not _staged_is_generation_id(
            previous_generation_id
        ):
            return _staged_create_invalid(
                "previous_generation_id must be null or 64 lowercase hex characters."
            )
        if (
            not isinstance(update, TufClientUpdateResult)
            or not update.valid
            or update.reason != "updated"
            or update.refresh is None
            or update.targets is None
            or update.install_state is None
            or update.refresh.root_update is None
            or update.refresh.root_update.root is None
            or update.refresh.mirrors is None
            or update.refresh.metadata is None
            or update.refresh.state is None
            or not update.targets.valid
        ):
            return _staged_create_invalid(
                "TUF staged update creation requires a successful verified client update result."
            )
        root_bytes = update.refresh.root_update.root.bytes
        mirrors_bytes = update.refresh.mirrors.bytes
        metadata = update.refresh.metadata
        state = update.refresh.state
        if previous_state is not None:
            high_water = validate_tuf_staged_update_high_water(previous_state, state)
            if not high_water["valid"]:
                return TufStagedUpdateResult(
                    valid=False,
                    reason=high_water["reason"],
                    message=high_water.get("message"),
                )
        try:
            client_state_bytes = serialize_tuf_client_state(state).encode("utf-8")
            install_state = _validate_install_state_value(
                _install_state_payload(update.install_state)
            )
            install_state_bytes = serialize_tuf_install_state(install_state).encode("utf-8")
        except (TufClientStateError, TufInstallStateError) as error:
            return TufStagedUpdateResult(valid=False, reason=error.code, message=error.message)
        previous_files: dict[str, bytes] = {}
        if previous_target_files is not None:
            if not isinstance(previous_target_files, Mapping):
                return _staged_create_invalid("previous_target_files must be a mapping.")
            for target_path, value in previous_target_files.items():
                if not _is_valid_target_path(target_path):
                    return _staged_create_invalid(
                        f"previous_target_files contains an invalid target path: {target_path}."
                    )
                previous_files[target_path] = _staged_bytes(
                    value, f"previous_target_files[{target_path}]"
                )
        fetched_targets: dict[str, bytes] = {}
        for entry in update.targets.targets:
            if (
                not entry.valid
                or entry.document is None
                or not _is_valid_target_path(entry.target_path)
            ):
                return _staged_create_invalid(
                    f"Verified target result is incomplete for {entry.target_path}."
                )
            fetched_targets[entry.target_path] = entry.document.bytes
        target_bytes: dict[str, bytes] = {}
        for target_path in sorted(install_state.targets):
            expected = install_state.targets[target_path]
            data = fetched_targets.get(target_path, previous_files.get(target_path))
            if data is None:
                return _staged_create_invalid(
                    f"Staged update is missing preserved target bytes for {target_path}."
                )
            if len(data) != expected.length or _sha256_hex(data) != expected.sha256:
                return _staged_create_invalid(
                    f"Staged update target bytes do not match install state for {target_path}."
                )
            target_bytes[target_path] = data
        for target_path in fetched_targets:
            if target_path not in install_state.targets:
                return _staged_create_invalid(
                    f"Fetched target {target_path} is not present in the merged install state."
                )
        files: dict[str, bytes] = {
            "root.json": root_bytes,
            "mirrors.json": mirrors_bytes,
            "client-state.json": client_state_bytes,
            "install-state.json": install_state_bytes,
        }
        for target_path, data in target_bytes.items():
            files[f"targets/{target_path}"] = data
        metadata_entries: list[tuple[dict[str, Any], bytes]] = []
        metadata_mismatch = False

        def add_metadata_doc(
            role: str,
            role_name: Optional[str],
            document: Optional[TufSyncedMetadataDocument],
            state_entry: Optional[TufClientStateEntry],
        ) -> None:
            nonlocal metadata_mismatch
            if document is None and state_entry is None:
                return
            if document is None or state_entry is None:
                metadata_mismatch = True
                return
            if not _staged_is_safe_metadata_filename(document.path):
                metadata_mismatch = True
                return
            metadata_entries.append(
                (
                    {
                        "role": role,
                        "role_name": role_name,
                        "version": state_entry.version,
                        "sha256": document.sha256,
                        "length": document.length,
                        "path": f"metadata/{document.path}",
                    },
                    document.bytes,
                )
            )

        add_metadata_doc("timestamp", None, metadata.timestamp, state.timestamp)
        add_metadata_doc("snapshot", None, metadata.snapshot, state.snapshot)
        add_metadata_doc("targets", None, metadata.targets, state.targets)
        metadata_delegated = metadata.delegated or {}
        state_delegated = state.delegated or {}
        for role_name in sorted(set(metadata_delegated) | set(state_delegated)):
            add_metadata_doc(
                "targets",
                role_name,
                metadata_delegated.get(role_name),
                state_delegated.get(role_name),
            )
        if metadata_mismatch:
            return _staged_create_invalid(
                "Update metadata documents do not match client state roles."
            )
        metadata_entries.sort(key=lambda item: item[0]["path"])
        for entry, data in metadata_entries:
            if entry["path"] in files:
                return _staged_create_invalid(
                    f"Staged update contains duplicate metadata filename: {entry['path']}."
                )
            files[entry["path"]] = data
        manifest_metadata = [entry for entry, _ in metadata_entries]
        manifest_targets = [
            {
                "target_path": target_path,
                "sha256": install_state.targets[target_path].sha256,
                "length": install_state.targets[target_path].length,
                "targets_role": install_state.targets[target_path].targets_role,
                "targets_version": install_state.targets[target_path].targets_version,
                "path": f"targets/{target_path}",
            }
            for target_path in sorted(install_state.targets)
        ]
        file_entries = []
        for path_value in sorted(files):
            if path_value == "root.json":
                kind = "root"
            elif path_value == "mirrors.json":
                kind = "mirrors"
            elif path_value == "client-state.json":
                kind = "client_state"
            elif path_value == "install-state.json":
                kind = "install_state"
            elif path_value.startswith("metadata/"):
                kind = "metadata"
            else:
                kind = "target"
            data = files[path_value]
            file_entries.append(
                {
                    "path": path_value,
                    "sha256": _sha256_hex(data),
                    "length": len(data),
                    "kind": kind,
                }
            )
        versions = _staged_versions_to_dict(_staged_version_summary(state))
        if not _staged_is_sha256(update.previous_root_sha256):
            return _staged_create_invalid("Update previous_root_sha256 is invalid.")
        manifest = {
            "format": TUF_STAGED_GENERATION_FORMAT,
            "repository_id": install_state.repository_id,
            "root_sha256": update.root_sha256,
            "root_version": int(update.root_version or state.root_version),
            "consistent_snapshot": state.consistent_snapshot,
            "require_pqc": require_pqc,
            "previous_generation_id": previous_generation_id,
            "previous_root_sha256": update.previous_root_sha256,
            "root_updated": update.root_updated,
            "versions": versions,
            "metadata": manifest_metadata,
            "targets": manifest_targets,
            "client_state_sha256": _sha256_hex(client_state_bytes),
            "install_state_sha256": _sha256_hex(install_state_bytes),
            "files": file_entries,
        }
        manifest_bytes = _canonical_json(manifest).encode("utf-8")
        generation_id = _sha256_hex(manifest_bytes)
        files_record = {path_value: files[path_value] for path_value in sorted(files)}
        verification = verify_tuf_staged_update(
            manifest=manifest_bytes,
            files=files_record,
            generation_id=generation_id,
            now=now,
            require_pqc=require_pqc,
        )
        if not verification.valid:
            return TufStagedUpdateResult(
                valid=False,
                reason=verification.reason,
                message=verification.message,
            )
        return TufStagedUpdateResult(
            valid=True,
            reason="staged",
            generation_id=generation_id,
            manifest_sha256=generation_id,
            repository_id=manifest["repository_id"],
            root_sha256=manifest["root_sha256"],
            root_version=manifest["root_version"],
            consistent_snapshot=manifest["consistent_snapshot"],
            require_pqc=manifest["require_pqc"],
            previous_generation_id=manifest["previous_generation_id"],
            previous_root_sha256=manifest["previous_root_sha256"],
            root_updated=manifest["root_updated"],
            versions=_staged_versions_from_dict(manifest["versions"]),
            target_paths=tuple(entry["target_path"] for entry in manifest["targets"]),
            file_count=len(manifest["files"]),
            total_bytes=verification.total_bytes,
            manifest=manifest,
            manifest_bytes=manifest_bytes,
            files=files_record,
            client_state=state,
            install_state=install_state,
        )
    except TufStagedUpdateError as error:
        return TufStagedUpdateResult(valid=False, reason=error.code, message=error.message)
    except _TufError as error:
        return TufStagedUpdateResult(valid=False, reason=error.code, message=error.message)


def check_tuf_staged_update(
    *,
    root: BytesLike,
    mirrors: BytesLike,
    expected_root_sha256: str,
    target_paths: Sequence[str],
    updated_mirrors: Optional[BytesLike] = None,
    previous_state: Optional[TufClientState] = None,
    previous_install_state: Optional[TufInstallState] = None,
    previous_generation_id: Optional[str] = None,
    repository_id: Optional[str] = None,
    now: Optional[Union[datetime, str, int, float]] = None,
    max_root_updates: Optional[int] = None,
    max_bytes: Optional[int] = None,
    timeout_ms: Optional[int] = None,
    require_pqc: bool = True,
) -> TufStagedUpdatePlan:
    """Authenticate metadata and compute a staged-update plan without writing outputs."""
    expected = expected_root_sha256 if isinstance(expected_root_sha256, str) else ""
    base_kwargs: dict[str, Any] = {
        "valid": False,
        "previous_generation_id": previous_generation_id,
        "previous_root_sha256": expected,
        "root_sha256": expected,
        "root_updated": False,
    }
    if previous_generation_id is not None and not _staged_is_generation_id(previous_generation_id):
        return TufStagedUpdatePlan(
            **base_kwargs,
            reason="TUF_STAGED_UPDATE_INVALID",
            message="previous_generation_id must be null or 64 lowercase hex characters.",
        )
    validated_paths, path_reason, path_message = _validate_tuf_target_batch_paths(target_paths)
    if validated_paths is None:
        return TufStagedUpdatePlan(
            **base_kwargs,
            reason=path_reason or "TUF_TARGET_PATHS_INVALID",
            message=path_message,
        )
    requested_paths = validated_paths
    validated_previous_install: Optional[TufInstallState] = None
    if previous_install_state is not None:
        try:
            validated_previous_install = _validate_install_state_value(
                _install_state_payload(previous_install_state)
            )
        except TufInstallStateError as error:
            return TufStagedUpdatePlan(
                **base_kwargs, reason=error.code, message=error.message
            )
        if (
            repository_id is not None
            and validated_previous_install.repository_id != repository_id
        ):
            return TufStagedUpdatePlan(
                **base_kwargs,
                reason="TUF_INSTALL_STATE_INVALID",
                message="Previous install state repository_id does not match repository_id.",
            )
    if previous_state is not None:
        state_verification = verify_tuf_client_state(
            state=previous_state,
            root=root,
            expected_root_sha256=expected_root_sha256,
            repository_id=repository_id,
            now=now,
            require_pqc=require_pqc,
        )
        if not state_verification.valid:
            return TufStagedUpdatePlan(
                **base_kwargs,
                reason=state_verification.reason,
                message=state_verification.message,
            )
        if (
            validated_previous_install is not None
            and validated_previous_install.repository_id != previous_state.repository_id
        ):
            return TufStagedUpdatePlan(
                **base_kwargs,
                reason="TUF_INSTALL_STATE_INVALID",
                message=(
                    "Previous install state repository_id does not match "
                    "previous_state.repository_id."
                ),
            )
    refresh = refresh_tuf_client(
        root=root,
        mirrors=mirrors,
        expected_root_sha256=expected_root_sha256,
        updated_mirrors=updated_mirrors,
        repository_id=repository_id,
        now=now,
        max_root_updates=max_root_updates,
        max_bytes=max_bytes,
        timeout_ms=timeout_ms,
        require_pqc=require_pqc,
    )

    def failed(reason: str, message: Optional[str] = None) -> TufStagedUpdatePlan:
        return TufStagedUpdatePlan(
            valid=False,
            reason=reason,
            message=message,
            previous_generation_id=previous_generation_id,
            previous_root_sha256=refresh.previous_root_sha256,
            previous_root_version=refresh.previous_root_version,
            root_sha256=refresh.root_sha256,
            root_version=refresh.root_version,
            repository_id=refresh.repository_id,
            consistent_snapshot=refresh.consistent_snapshot,
            root_updated=refresh.root_updated,
            target_paths=tuple(requested_paths),
            failed_path=refresh.failed_path,
            attempts=tuple(refresh.attempts),
        )

    if not refresh.valid:
        return failed(refresh.reason, refresh.message)
    if refresh.state is None or refresh.metadata is None:
        return failed(
            "TUF_STAGED_UPDATE_INVALID",
            "Verified refresh result is missing state or metadata.",
        )
    if previous_state is not None:
        high_water = validate_tuf_staged_update_high_water(previous_state, refresh.state)
        if not high_water["valid"]:
            return failed(high_water["reason"], high_water.get("message"))
    state = refresh.state
    try:
        targets_parsed = _parse_tuf_metadata_bytes(
            state.targets.text.encode("utf-8"), state.repository_id, "targets"
        )
        delegated_parsed = {
            role_name: _parse_tuf_metadata_bytes(
                entry.text.encode("utf-8"), state.repository_id, "targets"
            )
            for role_name, entry in (state.delegated or {}).items()
        }
    except _TufError as error:
        return failed(error.code, error.message)
    plan_targets: list[TufStagedUpdatePlanTarget] = []
    install_paths: list[str] = []
    update_paths: list[str] = []
    unchanged_paths: list[str] = []
    for target_path in requested_paths:
        try:
            record, role_name, role_version = _resolve_verified_tuf_target(
                targets=targets_parsed,
                delegated=delegated_parsed,
                target_path=target_path,
            )
        except _TufError as error:
            return failed(error.code, error.message)
        sha256 = record["hashes"]["sha256"]
        length = int(float(record["length"]))
        previous = (
            validated_previous_install.targets.get(target_path)
            if validated_previous_install is not None
            else None
        )
        if previous is None:
            action = "install"
            install_paths.append(target_path)
        elif previous.sha256 == sha256 and previous.length == length:
            action = "unchanged"
            unchanged_paths.append(target_path)
        else:
            action = "update"
            update_paths.append(target_path)
        plan_targets.append(
            TufStagedUpdatePlanTarget(
                target_path=target_path,
                action=action,
                targets_role=role_name,
                targets_version=role_version,
                target_sha256=sha256,
                length=length,
                previous_sha256=previous.sha256 if previous is not None else None,
                previous_length=previous.length if previous is not None else None,
            )
        )
    requested_set = set(requested_paths)
    previous_paths = (
        sorted(validated_previous_install.targets)
        if validated_previous_install is not None
        else []
    )
    all_install = sorted(set(previous_paths) | requested_set)
    preserved = [path for path in previous_paths if path not in requested_set]
    return TufStagedUpdatePlan(
        valid=True,
        reason="planned",
        previous_generation_id=previous_generation_id,
        previous_root_sha256=refresh.previous_root_sha256,
        previous_root_version=refresh.previous_root_version,
        root_sha256=refresh.root_sha256,
        root_version=refresh.root_version,
        repository_id=state.repository_id,
        consistent_snapshot=state.consistent_snapshot,
        root_updated=refresh.root_updated,
        target_paths=tuple(requested_paths),
        targets=tuple(plan_targets),
        install_target_paths=tuple(sorted(install_paths)),
        update_target_paths=tuple(sorted(update_paths)),
        unchanged_target_paths=tuple(sorted(unchanged_paths)),
        all_install_target_paths=tuple(all_install),
        preserved_target_paths=tuple(preserved),
        versions=_staged_version_summary(state),
        previous_versions=(
            _staged_version_summary(previous_state)
            if previous_state is not None
            else None
        ),
        state=state,
        attempts=tuple(refresh.attempts),
    )
