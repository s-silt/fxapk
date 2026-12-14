"""Optional CLI plugin for isolated offline Hermes bytecode inspection."""

from __future__ import annotations

import ipaddress
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import typer

from fxapk.core.proctree import OwnedRun, run_owned
from fxapk.plugins.contracts import PLUGIN_API_VERSION

_DEFAULT_TIMEOUT = 30
_MAX_TIMEOUT = 300
_MAX_STDOUT_BYTES = 256 * 1024
_MAX_RICH_STDOUT_BYTES = 1024 * 1024
_MAX_STDERR_BYTES = 64 * 1024
_EXPECTED_KEYS = frozenset({"status", "coverage_gap", "endpoint_candidates"})
_EXPECTED_RICH_KEYS = frozenset({
    "status",
    "coverage_gap",
    "coverage_gaps",
    "bytecode_versions",
    "member_count",
    "inspected_members",
    "member_results",
    "skipped_members",
    "endpoint_candidates",
    "host_candidates",
    "url_candidates",
    "feature_candidates",
})
_EXPECTED_URL_ITEM_KEYS = frozenset({"url", "host", "member"})
_EXPECTED_HOST_ITEM_KEYS = frozenset({"host", "member"})
_EXPECTED_MEMBER_RESULT_KEYS = frozenset({
    "member",
    "status",
    "bytecode_version",
    "coverage_gap",
    "url_count",
    "host_count",
    "feature_count",
})
_ALLOWED_STATUSES = frozenset({"ok", "failed"})
_ALLOWED_RICH_STATUSES = frozenset({"ok", "partial", "failed"})
_ALLOWED_MEMBER_STATUSES = frozenset({"ok", "failed"})
_MAX_ENDPOINT_CANDIDATES = 512
_MAX_URL_CANDIDATES = 256
_MAX_URL_LENGTH = 512
_MAX_FEATURE_CANDIDATES = 64
_MAX_FEATURE_LENGTH = 64
_MAX_INSPECTED_MEMBERS = 4
_MAX_COVERAGE_GAPS = 32
_MAX_APK_MEMBERS = 100_000
_SUPPORTED_VERSIONS = frozenset(range(84, 100))
_GAP_CODE_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_FORBIDDEN_FEATURE_CHARS = frozenset('<>{}[]"\';=\\|`@\r\n\t')
_FORBIDDEN_URL_CHARS = frozenset("#|\\<>{}")
_DISALLOWED_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn"})

app = typer.Typer(help="Isolated offline Hermes bytecode inspection.")


def _emit(payload: dict[str, Any]) -> None:
    typer.echo(json.dumps(payload, ensure_ascii=False))


def _fail_payload(reason: str) -> dict[str, Any]:
    return {
        "status": "failed",
        "coverage_gap": reason,
        "endpoint_candidates": [],
    }


def _fail_rich_payload(reason: str) -> dict[str, Any]:
    return {
        "status": "failed",
        "coverage_gap": reason,
        "coverage_gaps": [reason],
        "bytecode_versions": [],
        "member_count": 0,
        "inspected_members": [],
        "member_results": [],
        "skipped_members": [],
        "endpoint_candidates": [],
        "host_candidates": [],
        "url_candidates": [],
        "feature_candidates": [],
    }


def _format_ip_address(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return f"::ffff:{addr.ipv4_mapped}"
    return str(addr)


def _is_sanitized_host(value: str) -> bool:
    if not value or not value.isascii() or len(value) > 253 or any(ch.isspace() for ch in value):
        return False
    if any(ch in value for ch in ("://", "/", "\\", "?", "#", "@", "%")):
        return False
    try:
        addr = ipaddress.ip_address(value)
        return value == _format_ip_address(addr)
    except ValueError:
        pass
    if ":" in value or "." not in value or value != value.lower():
        return False
    labels = value.split(".")
    if not all(_HOST_LABEL_RE.fullmatch(label) is not None for label in labels):
        return False
    tld = labels[-1]
    return (tld.isalpha() and len(tld) >= 2) or (tld.startswith("xn--") and len(tld) > 4)


def _is_safe_member_name(value: object) -> bool:
    if not isinstance(value, str) or not (1 <= len(value) <= 256):
        return False
    if "\x00" in value or "\\" in value or value.startswith("/"):
        return False
    parts = value.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _is_sanitized_url(url: object, expected_host: str) -> bool:
    if not isinstance(url, str) or not (1 <= len(url) <= _MAX_URL_LENGTH):
        return False
    if not url.startswith(("http://", "https://", "ws://", "wss://")):
        return False
    if any(
        ch in _FORBIDDEN_URL_CHARS
        or ch.isspace()
        or unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES
        for ch in url
    ):
        return False
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https", "ws", "wss") or not parsed.netloc:
        return False
    if not parsed.netloc.isascii():
        return False
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        return False
    if parsed.fragment:
        return False
    try:
        _ = parsed.port
    except ValueError:
        return False
    if parsed.hostname is None:
        return False
    normalized_host = parsed.hostname.lower().rstrip(".")
    try:
        normalized_host = _format_ip_address(ipaddress.ip_address(normalized_host))
    except ValueError:
        pass
    return _is_sanitized_host(normalized_host) and normalized_host == expected_host


def _is_valid_feature_cue(value: object) -> bool:
    if not isinstance(value, str) or not (2 <= len(value) <= _MAX_FEATURE_LENGTH):
        return False
    if value != value.strip() or "://" in value:
        return False
    return not any(
        ch in _FORBIDDEN_FEATURE_CHARS or unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES
        for ch in value
    )


def _validate_coverage_gap(value: Any) -> bool:
    if value is None or isinstance(value, bool):
        return True
    if isinstance(value, str):
        return _GAP_CODE_RE.fullmatch(value) is not None
    if isinstance(value, list):
        return all(isinstance(item, str) and _GAP_CODE_RE.fullmatch(item) is not None for item in value)
    return False


def _validate_child_payload(raw_stdout: str) -> dict[str, Any]:
    try:
        parsed = json.loads(raw_stdout)
    except (ValueError, TypeError):
        return _fail_payload("worker_invalid_json")

    if not isinstance(parsed, dict) or set(parsed.keys()) != _EXPECTED_KEYS:
        return _fail_payload("worker_unexpected_shape")

    status = parsed["status"]
    coverage_gap = parsed["coverage_gap"]
    candidates = parsed["endpoint_candidates"]

    if not isinstance(status, str) or status not in _ALLOWED_STATUSES:
        return _fail_payload("worker_unexpected_shape")
    if not _validate_coverage_gap(coverage_gap):
        return _fail_payload("worker_unexpected_shape")
    if not isinstance(candidates, list) or len(candidates) > _MAX_ENDPOINT_CANDIDATES:
        return _fail_payload("worker_unexpected_shape")
    if status == "failed" and candidates:
        return _fail_payload("worker_unexpected_shape")

    sanitized_hosts: list[str] = []
    for item in candidates:
        if not isinstance(item, str) or not _is_sanitized_host(item):
            return _fail_payload("worker_unexpected_shape")
        sanitized_hosts.append(item)

    return {
        "status": status,
        "coverage_gap": coverage_gap,
        "endpoint_candidates": list(dict.fromkeys(sanitized_hosts)),
    }


def _validate_rich_child_payload(raw_stdout: str) -> dict[str, Any]:
    try:
        parsed = json.loads(raw_stdout)
    except (ValueError, TypeError):
        return _fail_rich_payload("worker_invalid_json")

    if not isinstance(parsed, dict) or set(parsed.keys()) != _EXPECTED_RICH_KEYS:
        return _fail_rich_payload("worker_unexpected_shape")

    status = parsed["status"]
    coverage_gap = parsed["coverage_gap"]
    coverage_gaps = parsed["coverage_gaps"]
    versions = parsed["bytecode_versions"]
    member_count = parsed["member_count"]
    members = parsed["inspected_members"]
    member_results = parsed["member_results"]
    skipped_members = parsed["skipped_members"]
    candidates = parsed["endpoint_candidates"]
    host_candidates = parsed["host_candidates"]
    url_candidates = parsed["url_candidates"]
    feature_candidates = parsed["feature_candidates"]

    if not isinstance(status, str) or status not in _ALLOWED_RICH_STATUSES:
        return _fail_rich_payload("worker_unexpected_shape")
    if coverage_gap is not None and (
        not isinstance(coverage_gap, str) or _GAP_CODE_RE.fullmatch(coverage_gap) is None
    ):
        return _fail_rich_payload("worker_unexpected_shape")
    if (
        not isinstance(coverage_gaps, list)
        or len(coverage_gaps) > _MAX_COVERAGE_GAPS
        or any(
            not isinstance(item, str) or _GAP_CODE_RE.fullmatch(item) is None
            for item in coverage_gaps
        )
    ):
        return _fail_rich_payload("worker_unexpected_shape")
    if (
        not isinstance(versions, list)
        or len(versions) > len(_SUPPORTED_VERSIONS)
        or any(type(v) is not int or v not in _SUPPORTED_VERSIONS for v in versions)
    ):
        return _fail_rich_payload("worker_unexpected_shape")
    if type(member_count) is not int or not 0 <= member_count <= _MAX_APK_MEMBERS:
        return _fail_rich_payload("worker_unexpected_shape")
    if (
        not isinstance(members, list)
        or len(members) > _MAX_INSPECTED_MEMBERS
        or not all(_is_safe_member_name(m) for m in members)
    ):
        return _fail_rich_payload("worker_unexpected_shape")
    if (
        not isinstance(member_results, list)
        or len(member_results) > _MAX_INSPECTED_MEMBERS
    ):
        return _fail_rich_payload("worker_unexpected_shape")
    if (
        not isinstance(skipped_members, list)
        or len(skipped_members) > _MAX_INSPECTED_MEMBERS
        or not all(_is_safe_member_name(m) for m in skipped_members)
    ):
        return _fail_rich_payload("worker_unexpected_shape")
    if not isinstance(candidates, list) or len(candidates) > _MAX_ENDPOINT_CANDIDATES:
        return _fail_rich_payload("worker_unexpected_shape")
    if not isinstance(host_candidates, list) or len(host_candidates) > _MAX_ENDPOINT_CANDIDATES:
        return _fail_rich_payload("worker_unexpected_shape")
    if not isinstance(url_candidates, list) or len(url_candidates) > _MAX_URL_CANDIDATES:
        return _fail_rich_payload("worker_unexpected_shape")
    if not isinstance(feature_candidates, list) or len(feature_candidates) > _MAX_FEATURE_CANDIDATES:
        return _fail_rich_payload("worker_unexpected_shape")
    if status == "failed" and (
        versions or members or candidates or host_candidates or url_candidates or feature_candidates
    ):
        return _fail_rich_payload("worker_unexpected_shape")

    sanitized_member_results: list[dict[str, Any]] = []
    seen_result_members: set[str] = set()
    for row in member_results:
        if not isinstance(row, dict) or set(row.keys()) != _EXPECTED_MEMBER_RESULT_KEYS:
            return _fail_rich_payload("worker_unexpected_shape")
        m_name = row["member"]
        m_status = row["status"]
        m_ver = row["bytecode_version"]
        m_gap = row["coverage_gap"]
        u_cnt, h_cnt, f_cnt = row["url_count"], row["host_count"], row["feature_count"]
        if (
            not _is_safe_member_name(m_name)
            or m_name in seen_result_members
            or not isinstance(m_status, str)
            or m_status not in _ALLOWED_MEMBER_STATUSES
            or (m_ver is not None and (type(m_ver) is not int or m_ver not in _SUPPORTED_VERSIONS))
            or (m_gap is not None and (not isinstance(m_gap, str) or _GAP_CODE_RE.fullmatch(m_gap) is None))
            or type(u_cnt) is not int
            or type(h_cnt) is not int
            or type(f_cnt) is not int
            or not 0 <= u_cnt <= _MAX_URL_CANDIDATES
            or not 0 <= h_cnt <= _MAX_ENDPOINT_CANDIDATES
            or not 0 <= f_cnt <= 1024
        ):
            return _fail_rich_payload("worker_unexpected_shape")
        if m_status == "failed" and (m_ver is not None or u_cnt or h_cnt or f_cnt):
            return _fail_rich_payload("worker_unexpected_shape")
        if m_status == "ok" and m_ver is None:
            return _fail_rich_payload("worker_unexpected_shape")
        if status == "failed" and m_status != "failed":
            return _fail_rich_payload("worker_unexpected_shape")
        seen_result_members.add(m_name)
        sanitized_member_results.append({
            "member": m_name,
            "status": m_status,
            "bytecode_version": m_ver,
            "coverage_gap": m_gap,
            "url_count": u_cnt,
            "host_count": h_cnt,
            "feature_count": f_cnt,
        })

    ok_members = {row["member"] for row in sanitized_member_results if row["status"] == "ok"}
    dedup_members = list(dict.fromkeys(members))
    dedup_skipped = list(dict.fromkeys(skipped_members))
    if (
        len(dedup_members) != len(members)
        or set(dedup_members) != ok_members
        or len(dedup_skipped) != len(skipped_members)
        or bool(set(dedup_skipped) & seen_result_members)
        or member_count < len(sanitized_member_results) + len(dedup_skipped)
    ):
        return _fail_rich_payload("worker_unexpected_shape")

    expected_versions = sorted({
        row["bytecode_version"]
        for row in sanitized_member_results
        if row["status"] == "ok" and row["bytecode_version"] is not None
    })
    if sorted(set(versions)) != expected_versions:
        return _fail_rich_payload("worker_unexpected_shape")

    sanitized_hosts: list[str] = []
    for item in candidates:
        if not isinstance(item, str) or not _is_sanitized_host(item):
            return _fail_rich_payload("worker_unexpected_shape")
        sanitized_hosts.append(item)
    dedup_hosts = list(dict.fromkeys(sanitized_hosts))
    host_set = set(dedup_hosts)

    sanitized_host_rows: list[dict[str, str]] = []
    seen_host_rows: set[tuple[str, str]] = set()
    member_host_counts: dict[str, int] = {m: 0 for m in ok_members}
    for row in host_candidates:
        if not isinstance(row, dict) or set(row.keys()) != _EXPECTED_HOST_ITEM_KEYS:
            return _fail_rich_payload("worker_unexpected_shape")
        host_val, member_val = row["host"], row["member"]
        if (
            not isinstance(host_val, str)
            or not _is_sanitized_host(host_val)
            or member_val not in ok_members
            or host_val not in host_set
        ):
            return _fail_rich_payload("worker_unexpected_shape")
        key = (host_val, member_val)
        if key in seen_host_rows:
            return _fail_rich_payload("worker_unexpected_shape")
        seen_host_rows.add(key)
        sanitized_host_rows.append({"host": host_val, "member": member_val})
        member_host_counts[member_val] += 1

    if {row["host"] for row in sanitized_host_rows} != host_set:
        return _fail_rich_payload("worker_unexpected_shape")

    sanitized_urls: list[dict[str, str]] = []
    seen_urls: set[tuple[str, str]] = set()
    member_url_counts: dict[str, int] = {m: 0 for m in ok_members}
    for row in url_candidates:
        if not isinstance(row, dict) or set(row.keys()) != _EXPECTED_URL_ITEM_KEYS:
            return _fail_rich_payload("worker_unexpected_shape")
        url_val, host_val, member_val = row["url"], row["host"], row["member"]
        if (
            not isinstance(host_val, str)
            or not _is_sanitized_host(host_val)
            or member_val not in ok_members
            or host_val not in host_set
            or (host_val, member_val) not in seen_host_rows
            or not _is_sanitized_url(url_val, host_val)
        ):
            return _fail_rich_payload("worker_unexpected_shape")
        key = (url_val, member_val)
        if key in seen_urls:
            return _fail_rich_payload("worker_unexpected_shape")
        seen_urls.add(key)
        sanitized_urls.append({"url": url_val, "host": host_val, "member": member_val})
        member_url_counts[member_val] += 1

    for row in sanitized_member_results:
        if row["status"] == "ok":
            m_name = row["member"]
            if row["url_count"] != member_url_counts[m_name] or row["host_count"] != member_host_counts[m_name]:
                return _fail_rich_payload("worker_unexpected_shape")

    sanitized_features: list[str] = []
    for cue in feature_candidates:
        if not _is_valid_feature_cue(cue):
            return _fail_rich_payload("worker_unexpected_shape")
        sanitized_features.append(cue)

    dedup_gaps = list(dict.fromkeys(coverage_gaps))
    if coverage_gap is not None and coverage_gap not in dedup_gaps:
        dedup_gaps = [coverage_gap, *dedup_gaps][:_MAX_COVERAGE_GAPS]

    if status == "ok" and (
        dedup_gaps
        or dedup_skipped
        or member_count != len(sanitized_member_results)
        or any(row["status"] != "ok" or row["coverage_gap"] is not None for row in sanitized_member_results)
    ):
        return _fail_rich_payload("worker_unexpected_shape")

    return {
        "status": status,
        "coverage_gap": coverage_gap if coverage_gap is not None else (dedup_gaps[0] if dedup_gaps else None),
        "coverage_gaps": dedup_gaps,
        "bytecode_versions": expected_versions,
        "member_count": member_count,
        "inspected_members": dedup_members,
        "member_results": sanitized_member_results,
        "skipped_members": dedup_skipped,
        "endpoint_candidates": dedup_hosts,
        "host_candidates": sanitized_host_rows,
        "url_candidates": sanitized_urls,
        "feature_candidates": list(dict.fromkeys(sanitized_features)),
    }


def _evaluate_run(run: OwnedRun) -> dict[str, Any]:
    if run.timed_out:
        return _fail_payload("worker_timeout")
    if not run.ownership_complete or not run.termination_complete or run.forced_tree_kill:
        return _fail_payload("worker_ownership_unverified")
    if run.reason_codes:
        return _fail_payload("worker_output_unverified")
    if run.returncode != 0:
        return _fail_payload("worker_nonzero_exit")
    return _validate_child_payload(run.stdout)


def _evaluate_rich_run(run: OwnedRun) -> dict[str, Any]:
    if run.timed_out:
        return _fail_rich_payload("worker_timeout")
    if not run.ownership_complete or not run.termination_complete or run.forced_tree_kill:
        return _fail_rich_payload("worker_ownership_unverified")
    if run.reason_codes:
        return _fail_rich_payload("worker_output_unverified")
    if run.returncode != 0:
        return _fail_rich_payload("worker_nonzero_exit")
    return _validate_rich_child_payload(run.stdout)


def inspect_local(path: Path, *, timeout: int = _DEFAULT_TIMEOUT) -> dict[str, Any]:
    cmd = [sys.executable, "-I", "-m", "fxapk_hermes.worker", str(path)]
    run = run_owned(
        cmd,
        timeout=float(timeout),
        max_stdout_bytes=_MAX_STDOUT_BYTES,
        max_stderr_bytes=_MAX_STDERR_BYTES,
    )
    return _evaluate_run(run)


def inspect_local_rich(
    path: Path,
    *,
    timeout: int = _DEFAULT_TIMEOUT,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Inspect a standalone HBC file or APK archive in an isolated ``python -I`` subprocess."""
    cmd = [sys.executable, "-I", "-m", "fxapk_hermes.worker", "--rich"]
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or _SHA256_RE.fullmatch(expected_sha256) is None:
            return _fail_rich_payload("sample_sha256_missing_or_invalid")
        cmd.extend(["--expected-sha256", expected_sha256])
    cmd.append(str(path))
    run = run_owned(
        cmd,
        timeout=float(timeout),
        max_stdout_bytes=_MAX_RICH_STDOUT_BYTES,
        max_stderr_bytes=_MAX_STDERR_BYTES,
    )
    return _evaluate_rich_run(run)


@app.command("inspect")
def inspect_command(
    path: Path,
    timeout: int = typer.Option(_DEFAULT_TIMEOUT, "--timeout", min=1, max=_MAX_TIMEOUT),
) -> None:
    result = inspect_local(path, timeout=timeout)
    _emit(result)
    if result["status"] == "failed":
        raise typer.Exit(1)


class HermesPlugin:
    name = "hermes"
    api_version = PLUGIN_API_VERSION

    def register_cli(self, parent: Any) -> None:
        parent.add_typer(app, name="hermes")


def plugin_factory() -> HermesPlugin:
    return HermesPlugin()
