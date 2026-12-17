"""Offline bounded ingestion for pre-existing authorized or synthetic ``fxapk.ebpf-events.v1`` JSONL.

Security and forensic invariants:
- Offline ingestion only: no live collector, kernel probes, device actions, or interception.
- Authenticated provenance and target identity MUST be supplied by the offline caller via
  :class:`EbpfCallerProvenance` (including expected artifact SHA-256, sample SHA-256,
  package name, target Android UID, authenticated capture window, unmodified runtime
  variant, and non-self-attested authority). Self-attested JSONL fields and capture
  booleans are never trusted.
- Provenance-verified unmodified-runtime only: modified-runtime or non-original APK
  identities fail closed.
- Review-only without exclusive ownership proof: UID and report SHA equality do not prove
  window-scoped exclusive UID or per-process ownership. Without an existing trusted proof
  mechanism, matching records remain review-only in a bounded receipt and never emit
  positive endpoints or attribution.
- Strict privacy minimization: raw TLS plaintext, keys, session tokens, headers, payload
  digests/hashes, arbitrary SNI labels, and process/connection identifiers are rejected,
  never retained, never emitted, never plain-hashed as a substitute, and never logged.
  Only numerical counters, required bounded tuple metadata, and closed protocol enums are
  retained.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import math
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeGuard

from fxapk.core.json_contract import (
    JsonContractError,
    parse_finite_json_float,
    reject_nonfinite_json_constant,
)
from fxapk.core.json_io import BoundedJsonError, loads_bounded
from fxapk.core.models import Endpoint, EvidenceScope
from fxapk.dynamic.capabilities import offline_ebpf_capability_summary
from fxapk.dynamic.capture_provenance import scoped_evidence
from fxapk.network.fingerprints import (
    DNS_SERVICE_PORTS,
    is_authoritative_dns_host,
    is_infrastructure_endpoint,
    is_known_intercept_ip,
)

logger = logging.getLogger(__name__)

EBPF_EVENTS_SCHEMA = "fxapk.ebpf-events.v1"
EBPF_RUNTIME_SOURCE = "runtime-ebpf"
UNMODIFIED_RUNTIME_VARIANT = "original-runtime"
MODIFIED_RUNTIME_VARIANT = "modified-runtime"
ALLOWED_RUNTIME_VARIANTS: frozenset[str] = frozenset({
    UNMODIFIED_RUNTIME_VARIANT,
    MODIFIED_RUNTIME_VARIANT,
})
ORIGINAL_APK_IDENTITY = "original"
WRAPPER_APK_IDENTITY = "wrapper"
ALLOWED_APK_IDENTITIES: frozenset[str] = frozenset({
    ORIGINAL_APK_IDENTITY,
    WRAPPER_APK_IDENTITY,
})
REVIEW_ONLY_OWNERSHIP_REASON = "unverified_exclusive_uid_ownership"
EBPF_PCAP_CORRELATION_UNSUPPORTED = "ebpf_pcap_correlation_unverified_capture_clock"

# Explicit private/local CIDR denylist instead of ipaddress.is_private:
# Python 3.12 marks RFC 5737 TEST-NET ranges (192.0.2.0/24, 198.51.100.0/24,
# 203.0.113.0/24, 2001:db8::/32) as is_private=True, while leakscan requires
# synthetic tests to use those ranges as public-routable remote peers.
_PRIVATE_REMOTE_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)
_NAT64_WKP = ipaddress.IPv6Network("64:ff9b::/96")  # leak-scan: allow RFC 6052/8215 NAT64 前缀，协议常量非主机地址
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")

DEFAULT_MAX_TOTAL_BYTES = 16 * 1024 * 1024
HARD_MAX_TOTAL_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_LINE_BYTES = 16 * 1024
HARD_MAX_LINE_BYTES = 64 * 1024
DEFAULT_MAX_RECORDS = 10_000
HARD_MAX_RECORDS = 50_000
DEFAULT_MAX_JSON_DEPTH = 16
HARD_MAX_JSON_DEPTH = 32
DEFAULT_MAX_REPORTED_LENGTH = 64 * 1024 * 1024
HARD_MAX_REPORTED_LENGTH = 256 * 1024 * 1024

DEFAULT_MAX_WINDOW_SECONDS = 7 * 24 * 3600.0
DEFAULT_CLOCK_SKEW_TOLERANCE_S = 2.0
MAX_CLOCK_SKEW_TOLERANCE_S = 30.0
MIN_ANDROID_APP_UID = 10_000
MAX_UINT32_UID = (1 << 32) - 1
MIN_VALID_EPOCH_INT = 1_000_000_000
MAX_VALID_EPOCH_INT = 253_402_300_799
MIN_VALID_EPOCH_S = float(MIN_VALID_EPOCH_INT)
MAX_VALID_EPOCH_S = float(MAX_VALID_EPOCH_INT)
MIN_VALID_EPOCH_NS = MIN_VALID_EPOCH_INT * 1_000_000_000
MAX_VALID_EPOCH_NS = MAX_VALID_EPOCH_INT * 1_000_000_000
_MAX_RECEIPT_SUMMARIES = 200

SOCKET_EVENT_TYPES: frozenset[str] = frozenset({
    "socket_connect",
    "socket_send",
    "socket_recv",
    "socket_close",
})
TLS_EVENT_TYPES: frozenset[str] = frozenset({
    "tls_handshake",
    "tls_read",
    "tls_write",
})
ALLOWED_EVENT_TYPES: frozenset[str] = SOCKET_EVENT_TYPES | TLS_EVENT_TYPES

ALLOWED_PROTOS: frozenset[str] = frozenset({"tcp", "tcp6", "udp", "udp6"})
ALLOWED_SOCKET_STATES: frozenset[str] = frozenset({
    "established",
    "syn_sent",
    "syn_recv",
    "fin_wait1",
    "fin_wait2",
    "time_wait",
    "close",
    "close_wait",
    "last_ack",
    "listen",
    "closing",
    "unknown",
})
_TLS_DIRECTION_BY_TYPE: dict[str, str] = {
    "tls_handshake": "handshake",
    "tls_read": "read",
    "tls_write": "write",
}

_COMMON_ALLOWED_FIELDS: frozenset[str] = frozenset({
    "schema",
    "event_type",
    "ts",
    "ts_ns",
    "uid",
    "proto",
    "local_ip",
    "local_port",
    "remote_ip",
    "remote_port",
})
_SOCKET_ALLOWED_FIELDS: frozenset[str] = _COMMON_ALLOWED_FIELDS | frozenset({
    "state",
    "byte_length",
    "length",
})
_TLS_ALLOWED_FIELDS: frozenset[str] = _COMMON_ALLOWED_FIELDS | frozenset({
    "direction",
    "byte_length",
    "length",
    "tls_library",
    "tls_version",
    "alpn",
})

_FORBIDDEN_PLAINTEXT_KEYS: frozenset[str] = frozenset({
    "auth_token",
    "authorization",
    "access_token",
    "body",
    "buf",
    "buffer",
    "bytes",
    "cleartext",
    "client_random",
    "content",
    "cookie",
    "credential",
    "credentials",
    "data",
    "decrypted",
    "digest",
    "digest_sha256",
    "excerpt",
    "extract",
    "headers",
    "hex_payload",
    "http_body",
    "key",
    "keylog",
    "master_secret",
    "message",
    "nss_keylog",
    "password",
    "payload",
    "payload_b64",
    "payload_bytes",
    "payload_excerpt",
    "payload_extract",
    "payload_hash",
    "payload_hex",
    "payload_md5",
    "payload_preview",
    "payload_sha1",
    "payload_sha256",
    "payload_snippet",
    "payload_text",
    "plaintext",
    "preview",
    "private_key",
    "raw",
    "raw_bytes",
    "raw_headers",
    "raw_payload",
    "refresh_token",
    "request_body",
    "response_body",
    "secret",
    "session_key",
    "session_secret",
    "session_token",
    "set_cookie",
    "snippet",
    "text",
    "tls_key",
    "tls_plaintext",
    "tls_secret",
    "token",
})
_FORBIDDEN_PLAINTEXT_SUBSTRINGS: tuple[str, ...] = (
    "plaintext",
    "cleartext",
    "keylog",
    "secret",
    "token",
    "cookie",
    "password",
    "credential",
    "authorization",
    "header",
    "excerpt",
    "extract",
    "preview",
    "snippet",
    "raw_bytes",
    "request_body",
    "response_body",
    "http_body",
    "session_key",
    "session_id",
    "master_key",
    "private_key",
    "tls_key",
    "traffic_secret",
    "key_material",
    "api_key",
    "apikey",
    "jwt",
    "bearer",
)

_FORBIDDEN_SELF_ATTESTATION_KEYS: frozenset[str] = frozenset({
    "apk_identity",
    "apk_identity_which",
    "authenticated",
    "authority",
    "capture_verified",
    "clock_synced",
    "exclusive_uid",
    "exclusive_uid_verified",
    "is_target_app",
    "original_runtime",
    "ownership_verified",
    "package_name",
    "process_verified",
    "provenance",
    "provenance_authority",
    "provenance_verified",
    "runtime_variant",
    "same_capture",
    "sample_sha256",
    "target_app_attribution_verified",
    "target_uid",
    "trusted",
    "uid_exclusive",
    "unmodified_runtime",
    "verified",
})

_FORBIDDEN_PRIVACY_KEYS: frozenset[str] = frozenset({
    "argv",
    "cmdline",
    "comm",
    "comm_hash",
    "comm_sha256",
    "conn_id",
    "conn_id_hash",
    "conn_id_sha256",
    "connection_id",
    "domain",
    "exe",
    "fd",
    "flow_id",
    "fqdn",
    "host",
    "hostname",
    "http_host",
    "http_path",
    "path",
    "pid",
    "ppid",
    "proc_name",
    "process",
    "process_hash",
    "process_name",
    "process_sha256",
    "query",
    "seq",
    "server_name",
    "server_name_indication",
    "sni",
    "sni_hash",
    "sni_sha256",
    "sock_id",
    "socket_id",
    "sockfd",
    "stream_id",
    "tgid",
    "tid",
    "uri",
    "url",
})

_REJECTED_PROVENANCE_AUTHORITIES: frozenset[str] = frozenset({
    "",
    "boolean",
    "capture_boolean",
    "false",
    "jsonl",
    "jsonl_meta",
    "none",
    "producer",
    "producer_declared",
    "self",
    "self_attested",
    "true",
    "unknown",
    "unverified",
})

ALLOWED_TLS_LIBRARIES: frozenset[str] = frozenset({
    "boringssl",
    "conscrypt",
    "cronet",
    "gnutls",
    "gotls",
    "libssl",
    "mbedtls",
    "nss",
    "openssl",
    "rustls",
    "s2n",
    "wolfssl",
})
_CANONICAL_TLS_LIBRARIES: dict[str, str] = {name: name for name in ALLOWED_TLS_LIBRARIES}

_CANONICAL_TLS_VERSIONS: dict[str, str] = {
    "sslv3": "SSLv3",
    "tlsv1": "TLSv1",
    "tlsv1.0": "TLSv1.0",
    "tlsv1.1": "TLSv1.1",
    "tlsv1.2": "TLSv1.2",
    "tlsv1.3": "TLSv1.3",
    "dtlsv1": "DTLSv1",
    "dtlsv1.0": "DTLSv1.0",
    "dtlsv1.2": "DTLSv1.2",
    "dtlsv1.3": "DTLSv1.3",
    "quicv1": "QUICv1",
    "quicv2": "QUICv2",
}
ALLOWED_TLS_VERSIONS: frozenset[str] = frozenset(_CANONICAL_TLS_VERSIONS.values())

ALLOWED_ALPN_PROTOCOLS: frozenset[str] = frozenset({
    "dot",
    "doq",
    "grpc",
    "h2",
    "h2c",
    "h3",
    "http/1.0",
    "http/1.1",
    "mqtt",
    "spdy/3.1",
})
_CANONICAL_ALPN_PROTOCOLS: dict[str, str] = {proto: proto for proto in ALLOWED_ALPN_PROTOCOLS}

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,128}$")


def is_valid_sha256(value: object) -> bool:
    """Return True iff *value* is a canonical lowercase 64-hex SHA-256 string."""
    return isinstance(value, str) and bool(_HEX64_RE.fullmatch(value))


def is_valid_package_name(value: object) -> bool:
    """Return True iff *value* is a syntactically valid Android package name."""
    return isinstance(value, str) and bool(_PACKAGE_RE.fullmatch(value))


class _DuplicateKeyError(ValueError):
    """Raised when a JSON object repeats a key."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKeyError("duplicate_json_key")
        result[key] = value
    return result


def _path_log_tag(path: object) -> str:
    return hashlib.sha256(str(path).encode("utf-8", "replace")).hexdigest()[:12]


def _is_strict_int(value: object) -> TypeGuard[int]:
    return type(value) is int


def _bounded_finite_float(
    value: object,
    *,
    min_int: int,
    max_int: int,
    min_float: float,
    max_float: float,
) -> float | None:
    """Validate bounded integer/float ranges before any float conversion (no OverflowError)."""
    if type(value) is int:
        if value < min_int or value > max_int:
            return None
        out = float(value)
    elif type(value) is float:
        if not math.isfinite(value):
            return None
        out = value
    else:
        return None
    if not math.isfinite(out) or out < min_float or out > max_float:
        return None
    return out


def _normalize_ip(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or "%" in text or len(text) > 64:
        return None
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return addr.compressed


def _is_private_remote_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if addr.is_multicast or addr.is_loopback or addr.is_link_local or addr.is_unspecified:
        return True
    if isinstance(addr, ipaddress.IPv6Address):
        if addr in _NAT64_LOCAL or addr.sixtofour is not None:
            return True
        if addr in _NAT64_WKP:
            embedded_v4 = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
            return _is_private_remote_ip(str(embedded_v4))
        if addr.teredo is not None and any(_is_private_remote_ip(str(v4)) for v4 in addr.teredo):
            return True
    return any(addr in net for net in _PRIVATE_REMOTE_NETWORKS)


def _is_excluded_non_business_remote(remote_ip: str, remote_port: int) -> bool:
    """Return True for known intercept nodes or public/authoritative DNS service ports."""
    return (
        is_known_intercept_ip(remote_ip)
        or is_infrastructure_endpoint(remote_ip, remote_port)
        or (remote_port in DNS_SERVICE_PORTS and is_authoritative_dns_host(remote_ip))
    )


def _canon_proto(proto: str | None) -> str | None:
    if proto in ("tcp", "tcp6"):
        return "tcp"
    if proto in ("udp", "udp6"):
        return "udp"
    return proto


def _find_exclusive_bidirectional_tuples(
    accepted: list[EbpfEvent],
    target_uid: int,
) -> tuple[tuple[str, str, int, str, int], ...]:
    """Return 5-tuples owned exclusively by *target_uid* with bidirectional non-private payload."""
    uids_by_tuple: dict[tuple[str, str, int, str, int], set[int]] = {}
    out_bytes_by_tuple: dict[tuple[str, str, int, str, int], int] = {}
    in_bytes_by_tuple: dict[tuple[str, str, int, str, int], int] = {}

    for ev in accepted:
        proto = _canon_proto(ev.proto)
        if (
            proto is None
            or ev.local_ip is None
            or ev.local_port is None
            or ev.remote_ip is None
            or ev.remote_port is None
        ):
            continue
        key = (proto, ev.local_ip, ev.local_port, ev.remote_ip, ev.remote_port)
        uids_by_tuple.setdefault(key, set()).add(ev.uid)
        if ev.uid != target_uid or ev.byte_length is None or ev.byte_length <= 0:
            continue
        if ev.event_type in ("socket_send", "tls_write"):
            out_bytes_by_tuple[key] = out_bytes_by_tuple.get(key, 0) + ev.byte_length
        elif ev.event_type in ("socket_recv", "tls_read"):
            in_bytes_by_tuple[key] = in_bytes_by_tuple.get(key, 0) + ev.byte_length

    verified: list[tuple[str, str, int, str, int]] = []
    for key, uids in uids_by_tuple.items():
        if uids != {target_uid}:
            continue
        if _is_private_remote_ip(key[3]):
            continue
        if _is_excluded_non_business_remote(key[3], key[4]):
            continue
        if out_bytes_by_tuple.get(key, 0) > 0 and in_bytes_by_tuple.get(key, 0) > 0:
            verified.append(key)
    return tuple(sorted(verified))


def _is_forbidden_plaintext_key(key: str) -> bool:
    norm = key.strip().lower()
    if norm in _FORBIDDEN_PLAINTEXT_KEYS:
        return True
    if "payload" in norm:
        return True
    return any(tok in norm for tok in _FORBIDDEN_PLAINTEXT_SUBSTRINGS)


def _contains_forbidden_keys(obj: Any) -> str | None:
    """Iteratively inspect keys across nested structures; returns fixed violation code or None."""
    stack: list[Any] = [obj]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str):
                    norm = k.strip().lower()
                    if _is_forbidden_plaintext_key(k):
                        return "forbidden_plaintext_field"
                    if norm in _FORBIDDEN_SELF_ATTESTATION_KEYS:
                        return "self_attested_field"
                    if norm in _FORBIDDEN_PRIVACY_KEYS:
                        return "forbidden_privacy_field"
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    stack.append(item)
    return None


@dataclass(frozen=True)
class EbpfIngestLimits:
    """Explicit hard bounds for offline ``fxapk.ebpf-events.v1`` ingestion."""

    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES
    max_records: int = DEFAULT_MAX_RECORDS
    max_json_depth: int = DEFAULT_MAX_JSON_DEPTH
    max_reported_length: int = DEFAULT_MAX_REPORTED_LENGTH

    def __post_init__(self) -> None:
        checks = (
            ("max_total_bytes", self.max_total_bytes, HARD_MAX_TOTAL_BYTES),
            ("max_line_bytes", self.max_line_bytes, HARD_MAX_LINE_BYTES),
            ("max_records", self.max_records, HARD_MAX_RECORDS),
            ("max_json_depth", self.max_json_depth, HARD_MAX_JSON_DEPTH),
            ("max_reported_length", self.max_reported_length, HARD_MAX_REPORTED_LENGTH),
        )
        for name, val, ceiling in checks:
            if not _is_strict_int(val) or val <= 0 or val > ceiling:
                raise ValueError(f"invalid_{name}")


@dataclass(frozen=True)
class EbpfCallerProvenance:
    """Authenticated provenance and target identity supplied by the offline caller.

    Caller provenance is validated from concrete cryptographic/identity/window bindings
    rather than any boolean flag or JSONL self-attestation.
    """

    artifact_sha256: str
    sample_sha256: str
    package_name: str
    target_uid: int
    capture_id: str
    window_start_ts: float
    window_end_ts: float
    runtime_variant: str
    apk_identity_which: str
    provenance_authority: str
    clock_skew_tolerance_s: float = DEFAULT_CLOCK_SKEW_TOLERANCE_S
    evidence_namespace: str | None = None


@dataclass(frozen=True)
class EbpfEvent:
    """Single validated, strictly minimized ``fxapk.ebpf-events.v1`` observation."""

    line_no: int
    event_type: str
    ts: float
    uid: int
    is_target_uid: bool
    proto: str | None = None
    local_ip: str | None = None
    local_port: int | None = None
    remote_ip: str | None = None
    remote_port: int | None = None
    state: str | None = None
    direction: str | None = None
    byte_length: int | None = None
    tls_library: str | None = None
    tls_version: str | None = None
    alpn: str | None = None


@dataclass(frozen=True)
class EbpfIngestResult:
    """Structured result of bounded ``fxapk.ebpf-events.v1`` ingestion."""

    status: str  # attributed | review_only | partial | rejected
    reason: str
    schema: str = EBPF_EVENTS_SCHEMA
    artifact_sha256: str = ""
    artifact_bytes: int = 0
    artifact_hash_matched: bool = False
    provenance_verified: bool = False
    unmodified_runtime: bool = False
    review_only: bool = True
    exclusive_uid_ownership_verified: bool = False
    provenance_errors: tuple[str, ...] = field(default_factory=tuple)
    provenance: EbpfCallerProvenance | None = None
    total_lines: int = 0
    accepted_events: tuple[EbpfEvent, ...] = field(default_factory=tuple)
    target_events: tuple[EbpfEvent, ...] = field(default_factory=tuple)
    verified_tuples: tuple[tuple[str, str, int, str, int], ...] = field(default_factory=tuple)
    non_target_uid_events: int = 0
    observed_uids: tuple[int, ...] = field(default_factory=tuple)
    rejected_counts: dict[str, int] = field(default_factory=dict)
    gaps: tuple[str, ...] = field(default_factory=tuple)
    truncated: bool = False

    @property
    def eligible_for_attribution(self) -> bool:
        """True iff provenance + exclusive target-UID bidirectional non-private 5-tuple payload verified."""
        return bool(
            self.provenance_verified
            and self.exclusive_uid_ownership_verified
            and not self.review_only
            and self.verified_tuples
            and self.status in ("attributed", "partial")
        )

    def to_receipt(self) -> dict[str, Any]:
        """Return a JSON-serializable, strictly minimized review-only metadata receipt."""
        socket_events = [ev for ev in self.target_events if ev.event_type in SOCKET_EVENT_TYPES]
        socket_total_bytes = sum(ev.byte_length for ev in socket_events if ev.byte_length is not None)
        socket_summaries: list[dict[str, Any]] = []
        for ev in socket_events[:_MAX_RECEIPT_SUMMARIES]:
            s_item: dict[str, Any] = {
                "line_no": ev.line_no,
                "event_type": ev.event_type,
                "ts": ev.ts,
                "uid": ev.uid,
            }
            if ev.proto is not None:
                s_item["proto"] = ev.proto
            if ev.local_ip is not None and ev.local_port is not None:
                s_item["local"] = f"{ev.local_ip}:{ev.local_port}"
            if ev.remote_ip is not None and ev.remote_port is not None:
                s_item["remote"] = f"{ev.remote_ip}:{ev.remote_port}"
            if ev.state is not None:
                s_item["state"] = ev.state
            if ev.byte_length is not None:
                s_item["byte_length"] = ev.byte_length
            socket_summaries.append(s_item)

        tls_events = [ev for ev in self.target_events if ev.event_type in TLS_EVENT_TYPES]
        tls_total_bytes = sum(ev.byte_length for ev in tls_events if ev.byte_length is not None)
        tls_summaries: list[dict[str, Any]] = []
        for ev in tls_events[:_MAX_RECEIPT_SUMMARIES]:
            item: dict[str, Any] = {
                "line_no": ev.line_no,
                "event_type": ev.event_type,
                "ts": ev.ts,
                "uid": ev.uid,
            }
            if ev.direction is not None:
                item["direction"] = ev.direction
            if ev.byte_length is not None:
                item["byte_length"] = ev.byte_length
            if ev.tls_library is not None:
                item["tls_library"] = ev.tls_library
            if ev.tls_version is not None:
                item["tls_version"] = ev.tls_version
            if ev.alpn is not None:
                item["alpn"] = ev.alpn
            if ev.proto is not None:
                item["proto"] = ev.proto
            if ev.remote_ip is not None and ev.remote_port is not None:
                item["remote"] = f"{ev.remote_ip}:{ev.remote_port}"
            tls_summaries.append(item)

        prov = (
            self.provenance
            if (self.provenance_verified and isinstance(self.provenance, EbpfCallerProvenance))
            else None
        )
        cap = offline_ebpf_capability_summary(
            provenance_verified=self.provenance_verified,
            unmodified_runtime=self.unmodified_runtime,
            exclusive_uid_ownership_proven=self.exclusive_uid_ownership_verified,
            pcap_correlation_granted=self.eligible_for_attribution,
            positive_attribution_granted=self.eligible_for_attribution,
        )
        return {
            "schema": self.schema,
            "status": self.status,
            "reason": self.reason,
            "closure_status_effect": "none",
            "review_only": self.review_only,
            "exclusive_uid_ownership_verified": self.exclusive_uid_ownership_verified,
            "artifact_sha256": self.artifact_sha256,
            "artifact_bytes": self.artifact_bytes,
            "artifact_hash_matched": self.artifact_hash_matched,
            "provenance_verified": self.provenance_verified,
            "unmodified_runtime": self.unmodified_runtime,
            "eligible_for_attribution": self.eligible_for_attribution,
            "verified_tuple_count": len(self.verified_tuples),
            "provenance_errors": list(self.provenance_errors),
            "provenance_authority": prov.provenance_authority if prov is not None else "",
            "capture_id": prov.capture_id if prov is not None else "",
            "package_name": prov.package_name if prov is not None else "",
            "sample_sha256": prov.sample_sha256 if prov is not None else "",
            "target_uid": prov.target_uid if prov is not None else None,
            "window_start_ts": prov.window_start_ts if prov is not None else None,
            "window_end_ts": prov.window_end_ts if prov is not None else None,
            "total_lines": self.total_lines,
            "accepted_count": len(self.accepted_events),
            "target_event_count": len(self.target_events),
            "non_target_uid_events": self.non_target_uid_events,
            "observed_uid_count": len(self.observed_uids),
            "socket_metadata_event_count": len(socket_events),
            "socket_total_bytes": socket_total_bytes,
            "socket_metadata_summaries": socket_summaries,
            "socket_summaries_truncated": len(socket_events) > _MAX_RECEIPT_SUMMARIES,
            "tls_metadata_event_count": len(tls_events),
            "tls_total_bytes": tls_total_bytes,
            "tls_metadata_summaries": tls_summaries,
            "tls_summaries_truncated": len(tls_events) > _MAX_RECEIPT_SUMMARIES,
            "rejected_counts": dict(sorted(self.rejected_counts.items())),
            "gaps": list(self.gaps),
            "truncated": self.truncated,
            "capabilities": cap,
        }


def validate_caller_provenance(provenance: object) -> tuple[bool, tuple[str, ...]]:
    """Validate caller-supplied authenticated provenance without trusting any boolean."""
    if not isinstance(provenance, EbpfCallerProvenance):
        return False, ("invalid_provenance_type",)

    errors: list[str] = []
    if not isinstance(provenance.artifact_sha256, str) or not _HEX64_RE.fullmatch(provenance.artifact_sha256):
        errors.append("invalid_artifact_sha256")
    if not isinstance(provenance.sample_sha256, str) or not _HEX64_RE.fullmatch(provenance.sample_sha256):
        errors.append("invalid_sample_sha256")
    if not isinstance(provenance.package_name, str) or not _PACKAGE_RE.fullmatch(provenance.package_name):
        errors.append("invalid_package_name")
    if (
        not _is_strict_int(provenance.target_uid)
        or provenance.target_uid < MIN_ANDROID_APP_UID
        or provenance.target_uid > MAX_UINT32_UID
    ):
        errors.append("invalid_target_uid")
    if not isinstance(provenance.capture_id, str) or not _SAFE_ID_RE.fullmatch(provenance.capture_id):
        errors.append("invalid_capture_id")

    start_ts = _bounded_finite_float(
        provenance.window_start_ts,
        min_int=MIN_VALID_EPOCH_INT,
        max_int=MAX_VALID_EPOCH_INT,
        min_float=MIN_VALID_EPOCH_S,
        max_float=MAX_VALID_EPOCH_S,
    )
    end_ts = _bounded_finite_float(
        provenance.window_end_ts,
        min_int=MIN_VALID_EPOCH_INT,
        max_int=MAX_VALID_EPOCH_INT,
        min_float=MIN_VALID_EPOCH_S,
        max_float=MAX_VALID_EPOCH_S,
    )
    if (
        start_ts is None
        or end_ts is None
        or end_ts < start_ts
        or (end_ts - start_ts) > DEFAULT_MAX_WINDOW_SECONDS
    ):
        errors.append("invalid_time_window")

    skew = _bounded_finite_float(
        provenance.clock_skew_tolerance_s,
        min_int=0,
        max_int=int(MAX_CLOCK_SKEW_TOLERANCE_S),
        min_float=0.0,
        max_float=MAX_CLOCK_SKEW_TOLERANCE_S,
    )
    if skew is None:
        errors.append("invalid_clock_skew_tolerance")

    auth = provenance.provenance_authority
    if (
        not isinstance(auth, str)
        or not _SAFE_ID_RE.fullmatch(auth)
        or auth.strip().lower() in _REJECTED_PROVENANCE_AUTHORITIES
    ):
        errors.append("invalid_provenance_authority")

    if provenance.apk_identity_which not in ALLOWED_APK_IDENTITIES:
        errors.append("apk_identity_not_original")
    if provenance.runtime_variant not in ALLOWED_RUNTIME_VARIANTS:
        errors.append("modified_runtime_not_permitted")

    if provenance.evidence_namespace is not None and (
        not isinstance(provenance.evidence_namespace, str)
        or not _SAFE_ID_RE.fullmatch(provenance.evidence_namespace)
    ):
        errors.append("invalid_evidence_namespace")

    return len(errors) == 0, tuple(errors)


def _parse_event_timestamp(
    obj: Mapping[str, Any],
    *,
    window_start: float,
    window_end: float,
    tolerance: float,
) -> tuple[float | None, str | None]:
    has_ts = "ts" in obj and obj["ts"] is not None
    has_ns = "ts_ns" in obj and obj["ts_ns"] is not None
    if not has_ts and not has_ns:
        return None, "missing_timestamp"

    ts_val: float | None = None
    if has_ts:
        ts_val = _bounded_finite_float(
            obj["ts"],
            min_int=MIN_VALID_EPOCH_INT,
            max_int=MAX_VALID_EPOCH_INT,
            min_float=MIN_VALID_EPOCH_S,
            max_float=MAX_VALID_EPOCH_S,
        )
        if ts_val is None:
            return None, "invalid_timestamp"

    ns_ts: float | None = None
    if has_ns:
        raw_ns = obj["ts_ns"]
        if not _is_strict_int(raw_ns) or raw_ns < MIN_VALID_EPOCH_NS or raw_ns > MAX_VALID_EPOCH_NS:
            return None, "invalid_timestamp"
        lower_num, lower_den = (window_start - tolerance).as_integer_ratio()
        upper_num, upper_den = (window_end + tolerance).as_integer_ratio()
        if (
            raw_ns * lower_den < lower_num * 1_000_000_000
            or raw_ns * upper_den > upper_num * 1_000_000_000
        ):
            return None, "out_of_window"
        sec, rem = divmod(raw_ns, 1_000_000_000)
        ns_ts = float(sec) + (rem / 1_000_000_000.0)
        if not math.isfinite(ns_ts) or ns_ts < MIN_VALID_EPOCH_S or ns_ts > MAX_VALID_EPOCH_S:
            return None, "invalid_timestamp"

    if ts_val is not None and ns_ts is not None and abs(ts_val - ns_ts) > 1.0:
        return None, "timestamp_mismatch"

    chosen = ts_val if ts_val is not None else ns_ts
    if chosen is None:
        return None, "invalid_timestamp"
    for supplied in (ts_val, ns_ts):
        if supplied is not None and not window_start - tolerance <= supplied <= window_end + tolerance:
            return None, "out_of_window"
    return chosen, None


def _parse_optional_uint(obj: Mapping[str, Any], key: str, *, min_val: int = 0, max_val: int = MAX_UINT32_UID) -> tuple[int | None, bool]:
    if key not in obj or obj[key] is None:
        return None, True
    val = obj[key]
    if not _is_strict_int(val) or val < min_val or val > max_val:
        return None, False
    return val, True


def _parse_allowlisted_protocol_metadata(
    obj: Mapping[str, Any], key: str, lookup: Mapping[str, str]
) -> tuple[str | None, bool]:
    """Accept only closed-allowlist protocol metadata tokens; reject unknown values."""
    if key not in obj or obj[key] is None:
        return None, True
    val = obj[key]
    if not isinstance(val, str) or len(val) > 64:
        return None, False
    canonical = lookup.get(val.strip().lower())
    if canonical is None:
        return None, False
    return canonical, True


def _iter_jsonl_byte_lines(data: bytes) -> Iterator[tuple[int, bytes]]:
    """Incrementally yield (1-based line_no, raw line bytes without trailing CR/LF)."""
    n = len(data)
    pos = 0
    line_no = 0
    while pos < n:
        nl = data.find(b"\n", pos)
        if nl == -1:
            raw_line = data[pos:n]
            pos = n
        else:
            raw_line = data[pos:nl]
            pos = nl + 1
        if raw_line.endswith(b"\r"):
            raw_line = raw_line[:-1]
        line_no += 1
        yield line_no, raw_line


def _parse_record(
    line_no: int,
    line: str,
    provenance: EbpfCallerProvenance,
    limits: EbpfIngestLimits,
) -> tuple[EbpfEvent | None, str | None]:
    if len(line.encode("utf-8")) > limits.max_line_bytes:
        return None, "line_size_limit"

    try:
        obj = loads_bounded(
            line,
            depth_limit=limits.max_json_depth,
            object_pairs_hook=_unique_object,
            parse_float=parse_finite_json_float,
            parse_constant=reject_nonfinite_json_constant,
        )
    except BoundedJsonError:
        return None, "json_depth_limit"
    except JsonContractError:
        return None, "non_finite_json"
    except _DuplicateKeyError:
        return None, "duplicate_json_key"
    except (ValueError, RecursionError):
        return None, "malformed_json"

    if not isinstance(obj, dict):
        return None, "non_object_record"

    forbidden = _contains_forbidden_keys(obj)
    if forbidden is not None:
        return None, forbidden

    schema = obj.get("schema")
    if schema != EBPF_EVENTS_SCHEMA:
        return None, "invalid_schema"

    event_type = obj.get("event_type")
    if not isinstance(event_type, str) or event_type not in ALLOWED_EVENT_TYPES:
        return None, "unknown_event_type"

    if event_type in SOCKET_EVENT_TYPES:
        allowed_fields = _SOCKET_ALLOWED_FIELDS
    else:
        allowed_fields = _TLS_ALLOWED_FIELDS

    for key in obj:
        if key not in allowed_fields:
            return None, "unknown_field"

    uid = obj.get("uid")
    if not _is_strict_int(uid) or uid < 0 or uid > MAX_UINT32_UID:
        return None, "invalid_uid"
    is_target_uid = uid == provenance.target_uid

    win_start = _bounded_finite_float(
        provenance.window_start_ts,
        min_int=MIN_VALID_EPOCH_INT,
        max_int=MAX_VALID_EPOCH_INT,
        min_float=MIN_VALID_EPOCH_S,
        max_float=MAX_VALID_EPOCH_S,
    )
    win_end = _bounded_finite_float(
        provenance.window_end_ts,
        min_int=MIN_VALID_EPOCH_INT,
        max_int=MAX_VALID_EPOCH_INT,
        min_float=MIN_VALID_EPOCH_S,
        max_float=MAX_VALID_EPOCH_S,
    )
    skew = _bounded_finite_float(
        provenance.clock_skew_tolerance_s,
        min_int=0,
        max_int=int(MAX_CLOCK_SKEW_TOLERANCE_S),
        min_float=0.0,
        max_float=MAX_CLOCK_SKEW_TOLERANCE_S,
    )
    if win_start is None or win_end is None or skew is None:
        return None, "invalid_time_window"

    ts, ts_err = _parse_event_timestamp(
        obj,
        window_start=win_start,
        window_end=win_end,
        tolerance=skew,
    )
    if ts_err is not None or ts is None:
        return None, ts_err or "invalid_timestamp"

    raw_proto = obj.get("proto")
    proto: str | None = None
    if raw_proto is not None:
        if not isinstance(raw_proto, str) or raw_proto.lower() not in ALLOWED_PROTOS:
            return None, "invalid_protocol_enum"
        proto = raw_proto.lower()

    local_ip: str | None = None
    if obj.get("local_ip") is not None:
        local_ip = _normalize_ip(obj.get("local_ip"))
        if local_ip is None:
            return None, "invalid_field"

    local_port, ok_lport = _parse_optional_uint(obj, "local_port", min_val=0, max_val=65535)
    if not ok_lport:
        return None, "invalid_field"

    remote_ip: str | None = None
    if obj.get("remote_ip") is not None:
        remote_ip = _normalize_ip(obj.get("remote_ip"))
        if remote_ip is None:
            return None, "invalid_field"

    remote_port, ok_rport = _parse_optional_uint(obj, "remote_port", min_val=1, max_val=65535)
    if not ok_rport:
        return None, "invalid_field"

    # Network endpoint pair coherence: if either side of a tuple is set, require both.
    if (local_ip is None) != (local_port is None):
        return None, "invalid_field"
    if (remote_ip is None) != (remote_port is None):
        return None, "invalid_field"

    # Length metadata (accept canonical byte_length or length, never both disagreeing).
    byte_length: int | None = None
    has_blen = "byte_length" in obj and obj["byte_length"] is not None
    has_len = "length" in obj and obj["length"] is not None
    if has_blen:
        blen, ok_blen = _parse_optional_uint(obj, "byte_length", min_val=0, max_val=limits.max_reported_length)
        if not ok_blen:
            return None, "invalid_byte_length"
        byte_length = blen
    if has_len:
        alt_len, ok_alt = _parse_optional_uint(obj, "length", min_val=0, max_val=limits.max_reported_length)
        if not ok_alt:
            return None, "invalid_byte_length"
        if byte_length is not None and alt_len != byte_length:
            return None, "invalid_byte_length"
        byte_length = alt_len

    state: str | None = None
    direction: str | None = None
    tls_library: str | None = None
    tls_version: str | None = None
    alpn: str | None = None

    if event_type in SOCKET_EVENT_TYPES:
        if proto is None or local_ip is None or local_port is None or remote_ip is None or remote_port is None:
            return None, "missing_socket_tuple"
        raw_state = obj.get("state")
        if raw_state is not None:
            if not isinstance(raw_state, str) or raw_state.lower() not in ALLOWED_SOCKET_STATES:
                return None, "invalid_protocol_enum"
            state = raw_state.lower()
        else:
            state = "close" if event_type == "socket_close" else "established"
    else:
        expected_dir = _TLS_DIRECTION_BY_TYPE[event_type]
        raw_dir = obj.get("direction")
        if raw_dir is not None:
            if not isinstance(raw_dir, str) or raw_dir.lower() != expected_dir:
                return None, "invalid_protocol_enum"
            direction = raw_dir.lower()
        else:
            direction = expected_dir

        if event_type in {"tls_read", "tls_write"} and byte_length is None:
            return None, "missing_byte_length"

        tls_library, ok_lib = _parse_allowlisted_protocol_metadata(
            obj, "tls_library", _CANONICAL_TLS_LIBRARIES
        )
        tls_version, ok_ver = _parse_allowlisted_protocol_metadata(
            obj, "tls_version", _CANONICAL_TLS_VERSIONS
        )
        alpn, ok_alpn = _parse_allowlisted_protocol_metadata(
            obj, "alpn", _CANONICAL_ALPN_PROTOCOLS
        )
        if not (ok_lib and ok_ver and ok_alpn):
            return None, "invalid_protocol_enum"

    return (
        EbpfEvent(
            line_no=line_no,
            event_type=event_type,
            ts=ts,
            uid=uid,
            is_target_uid=is_target_uid,
            proto=proto,
            local_ip=local_ip,
            local_port=local_port,
            remote_ip=remote_ip,
            remote_port=remote_port,
            state=state,
            direction=direction,
            byte_length=byte_length,
            tls_library=tls_library,
            tls_version=tls_version,
            alpn=alpn,
        ),
        None,
    )


def ingest_ebpf_bytes(
    raw: bytes,
    provenance: EbpfCallerProvenance,
    *,
    limits: EbpfIngestLimits | None = None,
) -> EbpfIngestResult:
    """Parse and validate pre-existing ``fxapk.ebpf-events.v1`` JSONL bytes offline."""
    if limits is not None and not isinstance(limits, EbpfIngestLimits):
        return EbpfIngestResult(
            status="rejected",
            reason="ebpf_invalid_limits",
            provenance=None,
            gaps=("ebpf_invalid_limits",),
        )
    cfg = limits if limits is not None else EbpfIngestLimits()
    if not isinstance(raw, (bytes, bytearray)):
        return EbpfIngestResult(
            status="rejected",
            reason="ebpf_invalid_input_type",
            provenance=None,
            gaps=("ebpf_invalid_input_type",),
        )

    raw_len = len(raw)
    if raw_len > cfg.max_total_bytes:
        logger.warning("[ebpf_ingest] 输入超过总字节上限，拒绝接纳")
        return EbpfIngestResult(
            status="rejected",
            reason="ebpf_size_limit",
            artifact_bytes=raw_len,
            provenance=None,
            gaps=("ebpf_size_limit",),
            truncated=True,
        )

    raw_bytes = bytes(raw)
    if len(raw_bytes) > cfg.max_total_bytes:
        logger.warning("[ebpf_ingest] 输入超过总字节上限，拒绝接纳")
        return EbpfIngestResult(
            status="rejected",
            reason="ebpf_size_limit",
            artifact_bytes=len(raw_bytes),
            provenance=None,
            gaps=("ebpf_size_limit",),
            truncated=True,
        )

    computed_sha = hashlib.sha256(raw_bytes).hexdigest()
    prov_ok, base_errors = validate_caller_provenance(provenance)
    prov_errors = list(base_errors)
    if isinstance(provenance, EbpfCallerProvenance):
        if (
            isinstance(provenance.artifact_sha256, str)
            and _HEX64_RE.fullmatch(provenance.artifact_sha256)
            and computed_sha != provenance.artifact_sha256
        ):
            prov_errors.append("artifact_sha256_mismatch")

    if not prov_ok or prov_errors:
        primary = prov_errors[0] if prov_errors else "invalid_provenance"
        logger.warning(
            "[ebpf_ingest] 离线来源核验未通过：reason=%s artifact=%s",
            primary,
            computed_sha[:12],
        )
        return EbpfIngestResult(
            status="rejected",
            reason=primary,
            artifact_sha256=computed_sha,
            artifact_bytes=len(raw_bytes),
            provenance_verified=False,
            unmodified_runtime=False,
            provenance_errors=tuple(prov_errors),
            provenance=None,
            gaps=tuple(sorted(set(prov_errors))),
        )

    accepted: list[EbpfEvent] = []
    rejected_counts: dict[str, int] = {}
    total_lines = 0

    for line_no, raw_line in _iter_jsonl_byte_lines(raw_bytes):
        if not raw_line or (len(raw_line) <= cfg.max_line_bytes and not raw_line.strip()):
            continue
        total_lines += 1
        if total_lines > cfg.max_records:
            logger.warning(
                "[ebpf_ingest] 记录数超过上限，整份拒绝：limit=%d artifact=%s",
                cfg.max_records,
                computed_sha[:12],
            )
            return EbpfIngestResult(
                status="rejected",
                reason="ebpf_record_limit",
                artifact_sha256=computed_sha,
                artifact_bytes=len(raw_bytes),
                artifact_hash_matched=True,
                provenance=provenance,
                total_lines=total_lines,
                rejected_counts=dict(rejected_counts),
                gaps=tuple(sorted({*rejected_counts.keys(), "ebpf_record_limit"})),
                truncated=True,
            )

        if len(raw_line) > cfg.max_line_bytes:
            rejected_counts["line_size_limit"] = rejected_counts.get("line_size_limit", 0) + 1
            continue

        try:
            line_text = raw_line.decode("utf-8")
        except UnicodeDecodeError:
            logger.warning(
                "[ebpf_ingest] UTF-8 解码失败，整份拒绝：line=%d artifact=%s",
                line_no,
                computed_sha[:12],
            )
            return EbpfIngestResult(
                status="rejected",
                reason="ebpf_invalid_utf8",
                artifact_sha256=computed_sha,
                artifact_bytes=len(raw_bytes),
                artifact_hash_matched=True,
                provenance=provenance,
                total_lines=total_lines,
                rejected_counts=dict(rejected_counts),
                gaps=tuple(sorted({*rejected_counts.keys(), "ebpf_invalid_utf8"})),
            )

        ev, err = _parse_record(line_no, line_text, provenance, cfg)
        if err is not None or ev is None:
            code = err or "invalid_record"
            rejected_counts[code] = rejected_counts.get(code, 0) + 1
            continue
        accepted.append(ev)

    if total_lines == 0:
        return EbpfIngestResult(
            status="rejected",
            reason="ebpf_empty_input",
            artifact_sha256=computed_sha,
            artifact_bytes=len(raw_bytes),
            artifact_hash_matched=True,
            provenance=provenance,
            gaps=("ebpf_empty_input",),
        )

    target_events = tuple(ev for ev in accepted if ev.is_target_uid)
    non_target_count = len(accepted) - len(target_events)
    observed_uids = tuple(sorted({ev.uid for ev in accepted}))
    gaps = set(rejected_counts.keys())
    if accepted and not target_events:
        gaps.add("no_target_uid_events")

    if not accepted:
        primary_reason = sorted(
            rejected_counts.items(),
            key=lambda kv: (-kv[1], kv[0]),
        )[0][0] if rejected_counts else "ebpf_no_valid_events"
        logger.warning(
            "[ebpf_ingest] 无有效事件被接纳：reason=%s lines=%d artifact=%s",
            primary_reason,
            total_lines,
            computed_sha[:12],
        )
        return EbpfIngestResult(
            status="rejected",
            reason=primary_reason,
            artifact_sha256=computed_sha,
            artifact_bytes=len(raw_bytes),
            artifact_hash_matched=True,
            provenance=provenance,
            total_lines=total_lines,
            rejected_counts=rejected_counts,
            gaps=tuple(sorted(gaps)),
        )

    unmodified = (
        provenance.runtime_variant == UNMODIFIED_RUNTIME_VARIANT
        and provenance.apk_identity_which == ORIGINAL_APK_IDENTITY
    )
    verified_tuples = _find_exclusive_bidirectional_tuples(accepted, provenance.target_uid)
    exclusive_ok = bool(verified_tuples)
    review_only = not exclusive_ok
    if not exclusive_ok:
        gaps.add(REVIEW_ONLY_OWNERSHIP_REASON)
    if rejected_counts:
        status = "partial"
        reason = "ebpf_partial_records"
    elif exclusive_ok:
        status = "attributed"
        reason = "exclusive_uid_bidirectional_verified"
    else:
        status = "review_only"
        reason = REVIEW_ONLY_OWNERSHIP_REASON
    logger.info(
        "[ebpf_ingest] eBPF 事件接纳完成：status=%s accepted=%d target=%d non_target=%d verified_tuples=%d rejected=%d artifact=%s",
        status,
        len(accepted),
        len(target_events),
        non_target_count,
        len(verified_tuples),
        sum(rejected_counts.values()),
        computed_sha[:12],
    )
    return EbpfIngestResult(
        status=status,
        reason=reason,
        artifact_sha256=computed_sha,
        artifact_bytes=len(raw_bytes),
        artifact_hash_matched=True,
        provenance_verified=True,
        unmodified_runtime=unmodified,
        review_only=review_only,
        exclusive_uid_ownership_verified=exclusive_ok,
        provenance=provenance,
        total_lines=total_lines,
        accepted_events=tuple(accepted),
        target_events=target_events,
        verified_tuples=verified_tuples,
        non_target_uid_events=non_target_count,
        observed_uids=observed_uids,
        rejected_counts=rejected_counts,
        gaps=tuple(sorted(gaps)),
    )


def ingest_ebpf_file(
    path: Path | str,
    provenance: EbpfCallerProvenance,
    *,
    limits: EbpfIngestLimits | None = None,
) -> EbpfIngestResult:
    """Bounded safe offline reader for a pre-existing ``fxapk.ebpf-events.v1`` JSONL file."""
    if limits is not None and not isinstance(limits, EbpfIngestLimits):
        return EbpfIngestResult(
            status="rejected",
            reason="ebpf_invalid_limits",
            provenance=None,
            gaps=("ebpf_invalid_limits",),
        )
    cfg = limits if limits is not None else EbpfIngestLimits()
    if not isinstance(path, (str, Path)) or not str(path):
        return EbpfIngestResult(
            status="rejected",
            reason="ebpf_invalid_input_type",
            provenance=None,
            gaps=("ebpf_invalid_input_type",),
        )

    raw_path = str(path)
    tag = _path_log_tag(raw_path)

    from fxapk.core.evidence_archive import ArchiveError, read_reference

    try:
        raw = read_reference(path, cfg.max_total_bytes)
    except ArchiveError as error:
        code = error.code
        if code in {"archive_member_budget", "archive_total_budget"}:
            logger.warning("[ebpf_ingest] 归档成员超过大小上限：%s", tag)
            return EbpfIngestResult(
                status="rejected",
                reason="ebpf_size_limit",
                provenance=None,
                gaps=("ebpf_size_limit",),
                truncated=True,
            )
        if code == "archive_member_missing":
            logger.warning("[ebpf_ingest] 归档成员不存在：%s", tag)
            return EbpfIngestResult(
                status="rejected",
                reason="ebpf_file_missing",
                provenance=None,
                gaps=("ebpf_file_missing",),
            )
        if code in {"archive_links_not_supported", "archive_input_not_regular", "archive_changed"}:
            logger.warning("[ebpf_ingest] 拒绝不安全文件或归档输入：%s", tag)
            return EbpfIngestResult(
                status="rejected",
                reason="ebpf_unsafe_file",
                provenance=None,
                gaps=("ebpf_unsafe_file",),
            )
        logger.warning("[ebpf_ingest] 归档成员读取失败：%s", tag)
        return EbpfIngestResult(
            status="rejected",
            reason="ebpf_archive_read_failed",
            provenance=None,
            gaps=("ebpf_archive_read_failed",),
        )
    except ValueError as error:
        code = str(error.args[0]) if error.args else ""
        if code == "input_byte_budget":
            logger.warning("[ebpf_ingest] 文件超过大小上限：%s", tag)
            return EbpfIngestResult(
                status="rejected",
                reason="ebpf_size_limit",
                provenance=None,
                gaps=("ebpf_size_limit",),
                truncated=True,
            )
        if isinstance(error.__cause__, FileNotFoundError):
            logger.warning("[ebpf_ingest] 文件不存在：%s", tag)
            return EbpfIngestResult(
                status="rejected",
                reason="ebpf_file_missing",
                provenance=None,
                gaps=("ebpf_file_missing",),
            )
        logger.warning("[ebpf_ingest] 拒绝非常规或非法文件输入：%s", tag)
        return EbpfIngestResult(
            status="rejected",
            reason="ebpf_unsafe_file",
            provenance=None,
            gaps=("ebpf_unsafe_file",),
        )
    except FileNotFoundError:
        logger.warning("[ebpf_ingest] 文件不存在：%s", tag)
        return EbpfIngestResult(
            status="rejected",
            reason="ebpf_file_missing",
            provenance=None,
            gaps=("ebpf_file_missing",),
        )
    except OSError:
        logger.warning("[ebpf_ingest] 文件读取失败：%s", tag)
        return EbpfIngestResult(
            status="rejected",
            reason="ebpf_read_failed",
            provenance=None,
            gaps=("ebpf_read_failed",),
        )

    return ingest_ebpf_bytes(raw, provenance, limits=cfg)


def endpoints_from_ebpf(result: EbpfIngestResult) -> list[Endpoint]:
    """Emit attributed IP endpoints only when exclusive target-UID bidirectional payload is verified."""
    if not isinstance(result, EbpfIngestResult) or not result.eligible_for_attribution:
        return []
    if not result.verified_tuples or result.provenance is None:
        return []

    verified_set = set(result.verified_tuples)
    by_remote_ip: dict[str, dict[str, Any]] = {}
    for ev in result.target_events:
        proto = _canon_proto(ev.proto)
        if (
            proto is None
            or ev.local_ip is None
            or ev.local_port is None
            or ev.remote_ip is None
            or ev.remote_port is None
        ):
            continue
        key = (proto, ev.local_ip, ev.local_port, ev.remote_ip, ev.remote_port)
        if key not in verified_set:
            continue
        if _is_excluded_non_business_remote(ev.remote_ip, ev.remote_port):
            continue
        bucket = by_remote_ip.setdefault(
            ev.remote_ip,
            {
                "remote_endpoints": set(),
                "ports": set(),
                "first_ts": ev.ts,
                "first_line_no": ev.line_no,
                "line_numbers": set(),
                "out_bytes": 0,
                "in_bytes": 0,
                "tls_libraries": set(),
                "tls_versions": set(),
                "alpns": set(),
            },
        )
        bucket["remote_endpoints"].add(f"{proto}/{ev.remote_ip}:{ev.remote_port}")
        bucket["ports"].add(ev.remote_port)
        bucket["line_numbers"].add(ev.line_no)
        if (ev.ts, ev.line_no) < (bucket["first_ts"], bucket["first_line_no"]):
            bucket["first_ts"] = ev.ts
            bucket["first_line_no"] = ev.line_no
        if ev.byte_length is not None and ev.byte_length > 0:
            if ev.event_type in ("socket_send", "tls_write"):
                bucket["out_bytes"] += ev.byte_length
            elif ev.event_type in ("socket_recv", "tls_read"):
                bucket["in_bytes"] += ev.byte_length
        if ev.tls_library:
            bucket["tls_libraries"].add(ev.tls_library)
        if ev.tls_version:
            bucket["tls_versions"].add(ev.tls_version)
        if ev.alpn:
            bucket["alpns"].add(ev.alpn)

    endpoints: list[Endpoint] = []
    art_tag = result.artifact_sha256[:12] or "ebpf"
    ns_prefix = f"{result.provenance.evidence_namespace}::" if result.provenance.evidence_namespace else ""
    for remote_ip in sorted(by_remote_ip):
        bucket = by_remote_ip[remote_ip]
        min_port = min(bucket["ports"])
        remote_list = sorted(bucket["remote_endpoints"])
        snippet = (
            f"eBPF exclusive UID {result.provenance.target_uid} bidirectional payload "
            f"(out={bucket['out_bytes']}B, in={bucket['in_bytes']}B, endpoints={len(remote_list)})"
        )
        first_ts = float(bucket["first_ts"])
        observed_at = first_ts if (math.isfinite(first_ts) and 0.0 <= first_ts <= MAX_VALID_EPOCH_S) else None
        ev_provenance: dict[str, Any] = {
            "artifact_sha256": result.artifact_sha256,
            "artifact_kind": "ebpf_events",
            "schema": result.schema,
            "capture_id": result.provenance.capture_id,
            "provenance_authority": result.provenance.provenance_authority,
            "sample_sha256": result.provenance.sample_sha256,
            "target_uid": result.provenance.target_uid,
            "runtime_variant": result.provenance.runtime_variant,
            "apk_identity_which": result.provenance.apk_identity_which,
            "event_time_semantics": "producer_reported_unix_seconds" if observed_at is not None else "unavailable",
        }
        ev_locator: dict[str, Any] = {
            "coordinate_system": "jsonl_line",
            "line_number": int(bucket["first_line_no"]),
            "line_numbers": sorted(bucket["line_numbers"])[:32],
        }
        ev_obj = scoped_evidence(
            source=EBPF_RUNTIME_SOURCE,
            location=f"{ns_prefix}ebpf:{art_tag}:{remote_ip}:{min_port}",
            snippet=snippet,
            observed_at=observed_at,
            scope=EvidenceScope.CASE_EVIDENCE,
            provenance=ev_provenance,
            locator=ev_locator,
        )
        runtime_meta: dict[str, Any] = {
            "target_attributed": True,
            "has_payload": True,
            "variant": result.provenance.runtime_variant,
            "remote_endpoints": remote_list,
            "first_contact_ts": bucket["first_ts"],
            "attribution": ["ebpf_exclusive_uid"],
            "ebpf_out_bytes": bucket["out_bytes"],
            "ebpf_in_bytes": bucket["in_bytes"],
        }
        if bucket["tls_libraries"]:
            runtime_meta["tls_libraries"] = sorted(bucket["tls_libraries"])
        if bucket["tls_versions"]:
            runtime_meta["tls_versions"] = sorted(bucket["tls_versions"])
        if bucket["alpns"]:
            runtime_meta["alpn"] = sorted(bucket["alpns"])
        endpoints.append(
            Endpoint(
                value=remote_ip,
                kind="ip",
                evidences=[ev_obj],
                is_private=False,
                is_suspicious=True,
                enrichment={"runtime": runtime_meta},
            )
        )
    return endpoints


__all__ = [
    "ALLOWED_ALPN_PROTOCOLS",
    "ALLOWED_APK_IDENTITIES",
    "ALLOWED_EVENT_TYPES",
    "ALLOWED_PROTOS",
    "ALLOWED_RUNTIME_VARIANTS",
    "ALLOWED_SOCKET_STATES",
    "ALLOWED_TLS_LIBRARIES",
    "ALLOWED_TLS_VERSIONS",
    "DEFAULT_CLOCK_SKEW_TOLERANCE_S",
    "DEFAULT_MAX_JSON_DEPTH",
    "DEFAULT_MAX_LINE_BYTES",
    "DEFAULT_MAX_RECORDS",
    "DEFAULT_MAX_REPORTED_LENGTH",
    "DEFAULT_MAX_TOTAL_BYTES",
    "DEFAULT_MAX_WINDOW_SECONDS",
    "EBPF_EVENTS_SCHEMA",
    "EBPF_PCAP_CORRELATION_UNSUPPORTED",
    "EBPF_RUNTIME_SOURCE",
    "EbpfCallerProvenance",
    "EbpfEvent",
    "EbpfIngestLimits",
    "EbpfIngestResult",
    "MAX_CLOCK_SKEW_TOLERANCE_S",
    "MIN_ANDROID_APP_UID",
    "MODIFIED_RUNTIME_VARIANT",
    "ORIGINAL_APK_IDENTITY",
    "REVIEW_ONLY_OWNERSHIP_REASON",
    "SOCKET_EVENT_TYPES",
    "TLS_EVENT_TYPES",
    "UNMODIFIED_RUNTIME_VARIANT",
    "WRAPPER_APK_IDENTITY",
    "endpoints_from_ebpf",
    "ingest_ebpf_bytes",
    "ingest_ebpf_file",
    "is_valid_package_name",
    "is_valid_sha256",
    "validate_caller_provenance",
]
