"""Bounded subprocess bridge for APK parsing and isolated lazy reads."""

from __future__ import annotations

import atexit
import base64
import binascii
import contextlib
import gc
import hashlib
import io
import json
import logging
import os
import re
import stat
import struct
import sys
import tempfile
import threading
import time
import weakref
import zipfile
import zlib
from collections.abc import Iterable
from dataclasses import asdict
from pathlib import Path
from typing import Any

from fxapk.core.models import AnalysisConfig, CertInfo, Component, ComponentSet
from fxapk.core.observations import DexStringRecord
from fxapk.core.parser_limits import ParserLimits

logger = logging.getLogger(__name__)

IPC_VERSION = 1
_REQUEST_MAX_BYTES = 8 * 1024 * 1024
_SESSION_LINE_MAX_BYTES = 64 * 1024
_SESSION_REHASH_THRESHOLD_BYTES = 4 * 1024 * 1024
_SESSION_CHUNK_BYTES = 256 * 1024
_SESSION_MEMBER_FILE_RE = re.compile(r"m-[A-Za-z0-9_-]+\.bin")
_ENV_SESSION_TEMP_ROOT = "FXAPK_SESSION_TEMP_ROOT"
_SPAN_HEX_RE = re.compile(r"[0-9a-f]{64}")


class _ResponseOutputLimitError(Exception):
    """Raised when streaming snapshot JSON exceeds limits.max_output_bytes."""


class _BoundedUtf8Writer:
    """File-like text writer enforcing a strict cumulative UTF-8 byte ceiling."""

    __slots__ = ("_fh", "_max_bytes", "written")

    def __init__(self, fh: Any, max_bytes: int) -> None:
        self._fh = fh
        self._max_bytes = max_bytes
        self.written = 0

    def write(self, text: str) -> int:
        encoded = text.encode("utf-8")
        next_total = self.written + len(encoded)
        if next_total > self._max_bytes:
            raise _ResponseOutputLimitError("Parser worker snapshot exceeded max_output_bytes.")
        self._fh.write(encoded)
        self.written = next_total
        return len(text)
# Fixed log vocabulary. Keep backend detail out of persisted receipts and never log arbitrary codes.
_LOG_TREE_REASON_CODES = frozenset({
    "process_exit_unverified",
    "survivors_after_kill",
    "tree_state_unverified",
})
# A clean exit cannot vouch for a response whose pipe drain or read was not verified.
_OUTPUT_UNVERIFIED_CODES = frozenset({"output_drain_unverified", "output_read_failed"})


class ParserBridgeError(RuntimeError):
    def __init__(
        self, message: str, receipt: dict[str, Any], *, read_diagnostic: str | None = None,
    ) -> None:
        super().__init__(message)
        self.receipt = receipt
        self.read_diagnostic = read_diagnostic


def _backend() -> tuple[str, str]:
    if sys.platform == "win32":
        return "windows_job_object", "job_memory"
    if sys.platform == "darwin":
        return "posix_process_group", "unavailable"
    if sys.platform.startswith("linux"):
        return "posix_process_group_rlimit_as", "address_space"
    return "posix_process_group", "platform_dependent"


def _receipt(
    limits: ParserLimits,
    *,
    status: str,
    reason: str | None = None,
    ownership_complete: bool = False,
    termination_complete: bool = False,
    forced_tree_kill: bool = False,
    memory_limit_enforced: bool = False,
) -> dict[str, Any]:
    backend, memory_scope = _backend()
    value: dict[str, Any] = {
        "schema_version": IPC_VERSION,
        "status": status,
        "parser_isolation": (
            "enforced" if ownership_complete and memory_limit_enforced else "not_enforced"
        ),
        "policy": limits.to_dict(),
        "backend": backend,
        "platform": sys.platform,
        "memory_limit_scope": memory_scope,
        "memory_limit_enforced": memory_limit_enforced,
        "ownership_complete": ownership_complete,
        "termination_complete": termination_complete,
        "forced_tree_kill": forced_tree_kill,
        "tree_cleanup_complete": termination_complete,
    }
    if reason:
        value["reason"] = reason
        value["blocked_claims"] = ["parser_derived_observations"]
    return value


def _fail_reason(run: Any) -> str | None:
    codes = set(run.reason_codes)
    if run.timed_out or "timeout" in codes:
        return "parser_timeout"
    if "output_limit" in codes:
        return "parser_output_limit"
    if "memory_limit_unavailable" in codes:
        return "parser_memory_limit_unavailable"
    if (
        not run.ownership_complete
        or not run.termination_complete
        or run.forced_tree_kill
        or "survivors_after_kill" in codes
        or "internal_error" in codes
    ):
        return "parser_worker_failed"
    if not run.memory_limit_enforced:
        return "parser_memory_limit_unavailable"
    if run.returncode != 0:
        return "parser_worker_failed"
    return None


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON constant: {value}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _loads(data: str | bytes) -> Any:
    return json.loads(
        data,
        parse_constant=_reject_constant,
        object_pairs_hook=_reject_duplicate_keys,
    )


def _read_request(path: str) -> dict[str, Any]:
    request_path = Path(path)
    size = request_path.stat().st_size
    if size <= 0 or size > _REQUEST_MAX_BYTES:
        raise ValueError("parser_invalid_request")
    value = _loads(request_path.read_bytes())
    if (
        not isinstance(value, dict)
        or type(value.get("version")) is not int
        or value.get("version") != IPC_VERSION
    ):
        raise ValueError("parser_invalid_request")
    operation = value.get("operation")
    if not isinstance(operation, str) or operation not in {"load", "read_file"}:
        raise ValueError("parser_invalid_request")
    if operation == "load":
        required = {
            "version", "operation", "path", "config", "extra_dex",
            "jadx_cache_root", "jadx_baseline_index", "parser_limits",
        }
        keys = set(value)
        if not (required <= keys <= (required | {"response_path", "sample_mode"})):
            raise ValueError("parser_invalid_request")
        resp_path = value.get("response_path")
        if resp_path is not None and (not isinstance(resp_path, str) or not resp_path):
            raise ValueError("parser_invalid_request")
        sample_mode = value.get("sample_mode", "apk")
        if not isinstance(sample_mode, str) or sample_mode not in {"apk", "auto"}:
            raise ValueError("parser_invalid_request")
    else:
        expected = {
            "version", "operation", "apk_path", "expected_sha256", "file_path",
            "declared_sizes", "parser_limits", "max_bytes",
        }
        keys = set(value)
        if not (expected <= keys <= (expected | {"platform"})):
            raise ValueError("parser_invalid_request")
        req_plat = value.get("platform", "android")
        if not isinstance(req_plat, str) or req_plat not in {"android", "ios", "windows"}:
            raise ValueError("parser_invalid_request")
    return value


def _limits_from_request(value: object) -> ParserLimits:
    keys = {"timeout_sec", "memory_bytes", "max_output_bytes", "max_stderr_bytes"}
    if not isinstance(value, dict) or set(value) != keys:
        raise ValueError("parser_invalid_request")
    return ParserLimits(**value)


_REVIEW_ONLY_FIELDS = frozenset({"upload_config", "upload_peer", "upload_trace", "upload_vdex"})


def _parser_config(config: AnalysisConfig) -> dict[str, Any]:
    """Keep the v2.10.0 wire shape. The parser has no authority over review attachments."""
    return {name: field for name, field in asdict(config).items() if name not in _REVIEW_ONLY_FIELDS}


def _config_from_request(value: object) -> AnalysisConfig:
    if not isinstance(value, dict):
        raise ValueError("parser_invalid_request")
    allowed = set(AnalysisConfig.__dataclass_fields__)
    # Accept both the original wire shape and a full, default-valued dataclass.
    if set(value) not in (allowed - _REVIEW_ONLY_FIELDS, allowed):
        raise ValueError("parser_invalid_request")
    if (
        type(value.get("online", True)) is not bool
        or not isinstance(value.get("out_dir", "out"), str)
        or not isinstance(value.get("formats", ["html", "json"]), list)
        or any(not isinstance(fmt, str) for fmt in value.get("formats", ["html", "json"]))
        or not isinstance(value.get("mode", "passive"), str)
        or type(value.get("enrich_max_targets", 32)) is not int
        or type(value.get("enrich_static_ip_max_targets", 16)) is not int
        or type(value.get("enrichment_dry_run", False)) is not bool
        or not isinstance(value.get("flutter"), str)
        or value.get("flutter") not in {"auto", "off", "required"}
        or type(value.get("flutter_timeout")) is not int
        or not 1 <= value.get("flutter_timeout", 0) <= 1800
        or (value.get("flutter_toolchain") is not None and not isinstance(value.get("flutter_toolchain"), str))
        or not isinstance(value.get("hermes"), str)
        or value.get("hermes") not in {"auto", "off", "required"}
        or type(value.get("hermes_timeout")) is not int
        or not 1 <= value.get("hermes_timeout", 0) <= 300
        or any(value.get(key) is not None for key in _REVIEW_ONLY_FIELDS)
        or (
            value.get("web_supplement") is not None
            and not isinstance(value.get("web_supplement"), str)
        )
        or (
            value.get("web_supplement_request") is not None
            and not isinstance(value.get("web_supplement_request"), dict)
        )
        or (
            value.get("deep_enrich") is not None
            and type(value.get("deep_enrich")) is not bool
        )
        or not isinstance(value.get("enrich_profile"), str)
        or value.get("enrich_profile") not in {"all", "attribution-only", "offline"}
    ):
        raise ValueError("parser_invalid_request")
    return AnalysisConfig(**value)


def _component_set_to_dict(components: ComponentSet) -> dict[str, list[dict[str, Any]]]:
    return {
        name: [asdict(item) for item in getattr(components, name)]
        for name in ("activities", "services", "receivers", "providers")
    }


def _records_to_wire(records: Iterable[DexStringRecord]) -> dict[str, list[Any]]:
    """``provenances`` holds each distinct provenance once; a row is ``[value, provenance_index, locator]``.

    A ``{"byte_offset": n, "offset_unit": "dex-bytes"}`` locator travels as the bare integer ``n``.
    """
    provenances: list[dict] = []
    index: dict[str, int] = {}
    by_id: dict[int, int] = {}
    alive: list[dict] = []
    rows: list[list[Any]] = []
    for record in records:
        prov = record.provenance
        if (slot := by_id.get(id(prov))) is None:
            key = json.dumps(prov, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"))
            if (slot := index.get(key)) is None:
                slot = index[key] = len(provenances)
                provenances.append(prov)
            by_id[id(prov)] = slot
            alive.append(prov)
        loc = record.locator
        offset = loc.get("byte_offset")
        rows.append([record.value, slot, offset if len(loc) == 2 and loc.get("offset_unit") == "dex-bytes" and type(offset) is int and offset >= 0 else loc])
    return {"provenances": provenances, "rows": rows}


def _records_from_wire(value: object) -> list[DexStringRecord]:
    if not isinstance(value, dict) or set(value) != {"provenances", "rows"}:
        raise ValueError("parser_invalid_response:records")
    provenances, rows = value["provenances"], value["rows"]
    if not isinstance(provenances, list) or not isinstance(rows, list) or not all(isinstance(p, dict) for p in provenances):
        raise ValueError("parser_invalid_response:records")
    records: list[DexStringRecord] = []
    for row in rows:
        if not (isinstance(row, list) and len(row) == 3 and isinstance(row[0], str)
                and type(row[1]) is int and 0 <= row[1] < len(provenances)):
            raise ValueError("parser_invalid_response:record")
        loc = row[2]
        if type(loc) is int and loc >= 0:
            locator: dict = {"byte_offset": loc, "offset_unit": "dex-bytes"}
        elif isinstance(loc, dict):
            locator = loc
        else:
            raise ValueError("parser_invalid_response:record")
        records.append(DexStringRecord(row[0], dict(provenances[row[1]]), locator))
    return records


def snapshot_to_dict(snapshot: Any) -> dict[str, Any]:
    components = snapshot.components()
    files = snapshot._files
    labels = getattr(snapshot, "application_label_record", None)
    return {
        "package_name": snapshot.package_name,
        "manifest_xml": snapshot.manifest_xml,
        **({"application_labels": labels} if labels else {}),
        "platform": snapshot.platform,
        "config": _parser_config(snapshot.config),
        "apk_path": snapshot.apk_path,
        "sample_sha256": snapshot.sample_sha256,
        "extra_dex_paths": snapshot.extra_dex_paths,
        "jadx_cache_root": snapshot.jadx_cache_root,
        "jadx_baseline_index": snapshot.jadx_baseline_index,
        "permissions": snapshot.permissions(),
        "components": _component_set_to_dict(components),
        "records": _records_to_wire(snapshot.dex_string_records()),
        "file_list": snapshot.list_files(),
        "native_libs": snapshot.native_libs(),
        "certificates": [asdict(item) for item in snapshot.certificates()],
        "files": {
            path: base64.b64encode(data).decode("ascii")
            for path, data in files.items()
        },
        "read_failures": snapshot.file_read_ledger.failure_reasons,
        "dex_available": snapshot.dex_available,
        "apk_validation_ok": snapshot.apk_validation_ok,
        "manifest_anomaly": snapshot.manifest_anomaly,
        "main_dex_report": snapshot.main_dex_report,
        "extra_dex_report": snapshot.extra_dex_report,
        "dex_decode_report": snapshot.dex_decode_report,
        "parser_limits": snapshot.parser_limits,
        "parser_execution": snapshot.parser_execution,
        "declared_sizes": snapshot.declared_sizes,
        "hiddenapi_relaxation": snapshot.hiddenapi_relaxation,
        "prefetch_decode_overhead": dict(snapshot._prefetch_decode_overhead),
        "bounded_capture_failures": {
            path: [reason, cap] for path, (reason, cap) in snapshot._bounded_capture_failures.items()
        },
    }


def _require_dict(value: object, name: str) -> dict[str, Any]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise ValueError(f"parser_invalid_response:{name}")
    return value


def _require_string(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"parser_invalid_response:{name}")
    return value


def _require_string_list(value: object, name: str) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ValueError(f"parser_invalid_response:{name}")
    return value


def _decode_components(value: object) -> ComponentSet:
    raw = _require_dict(value, "components")
    names = ("activities", "services", "receivers", "providers")
    if set(raw) != set(names):
        raise ValueError("parser_invalid_response:components")
    result: dict[str, list[Component]] = {}
    for name in names:
        rows = raw[name]
        if not isinstance(rows, list):
            raise ValueError("parser_invalid_response:components")
        parsed: list[Component] = []
        for row in rows:
            item = _require_dict(row, "component")
            if (
                set(item) != {"name", "exported", "kind"}
                or not isinstance(item["name"], str)
                or type(item["exported"]) is not bool
                or not isinstance(item["kind"], str)
            ):
                raise ValueError("parser_invalid_response:component")
            parsed.append(Component(**item))
        result[name] = parsed
    return ComponentSet(**result)


def snapshot_from_dict(value: object) -> Any:
    from fxapk.core.app_label_table import decode_label_record
    from fxapk.core.snapshot import SnapshotContext

    raw = _require_dict(value, "snapshot")
    required = {
        "package_name", "manifest_xml", "platform", "config", "apk_path",
        "sample_sha256", "extra_dex_paths", "jadx_cache_root", "jadx_baseline_index",
        "permissions", "components", "records", "file_list", "native_libs",
        "certificates", "files", "read_failures", "dex_available",
        "apk_validation_ok", "manifest_anomaly", "main_dex_report",
        "extra_dex_report", "dex_decode_report", "parser_limits", "parser_execution",
        "declared_sizes", "hiddenapi_relaxation",
    }
    # Optional for payloads that predate decode-cost replay / bounded capture receipts.
    if set(raw) - {"prefetch_decode_overhead", "bounded_capture_failures", "application_labels"} != required:
        raise ValueError("parser_invalid_response:snapshot_fields")
    config = _config_from_request(raw["config"])
    package_name = _require_string(raw["package_name"], "package_name")
    manifest_xml = _require_string(raw["manifest_xml"], "manifest_xml")
    platform = _require_string(raw["platform"], "platform")
    apk_path = _require_string(raw["apk_path"], "apk_path")
    sample_sha256 = _require_string(raw["sample_sha256"], "sample_sha256")
    extra_dex_paths = _require_string_list(raw["extra_dex_paths"], "extra_dex_paths")
    permissions = _require_string_list(raw["permissions"], "permissions")
    file_list = _require_string_list(raw["file_list"], "file_list")
    native_libs = _require_string_list(raw["native_libs"], "native_libs")
    if raw["jadx_cache_root"] is not None and not isinstance(raw["jadx_cache_root"], str):
        raise ValueError("parser_invalid_response:jadx_cache_root")
    if raw["jadx_baseline_index"] is not None and not isinstance(
        raw["jadx_baseline_index"], str
    ):
        raise ValueError("parser_invalid_response:jadx_baseline_index")
    if type(raw["dex_available"]) is not bool or type(raw["apk_validation_ok"]) is not bool:
        raise ValueError("parser_invalid_response:status")
    if raw["manifest_anomaly"] is not None and not isinstance(raw["manifest_anomaly"], str):
        raise ValueError("parser_invalid_response:manifest_anomaly")
    records = _records_from_wire(raw["records"])
    certificates_raw = raw["certificates"]
    if not isinstance(certificates_raw, list):
        raise ValueError("parser_invalid_response:certificates")
    certificates: list[CertInfo] = []
    for row in certificates_raw:
        item = _require_dict(row, "certificate")
        expected = {
            "subject", "issuer", "sha256", "not_before", "not_after",
            "is_debug", "schemes",
        }
        if (
            set(item) != expected
            or any(not isinstance(item[key], str) for key in (
                "subject", "issuer", "sha256", "not_before", "not_after",
            ))
            or type(item["is_debug"]) is not bool
            or not isinstance(item["schemes"], list)
            or any(not isinstance(scheme, str) for scheme in item["schemes"])
        ):
            raise ValueError("parser_invalid_response:certificate")
        certificates.append(CertInfo(**item))
    encoded_files = _require_dict(raw["files"], "files")
    files: dict[str, bytes] = {}
    for path, encoded in encoded_files.items():
        if not isinstance(encoded, str):
            raise ValueError("parser_invalid_response:files")
        try:
            files[path] = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError("parser_invalid_response:files") from exc
    overhead = _require_dict(raw.get("prefetch_decode_overhead", {}), "prefetch_decode_overhead")
    if any(
        path not in files or type(extra) is not int or extra < 0
        for path, extra in overhead.items()
    ):
        raise ValueError("parser_invalid_response:prefetch_decode_overhead")
    capture_raw = _require_dict(raw.get("bounded_capture_failures", {}), "bounded_capture_failures")
    capture_failures: dict[str, tuple[str, int]] = {}
    for path, receipt in capture_raw.items():
        if (
            path in files
            or not isinstance(receipt, list)
            or len(receipt) != 2
            or not isinstance(receipt[0], str)
            or type(receipt[1]) is not int
            or receipt[1] < 0
        ):
            raise ValueError("parser_invalid_response:bounded_capture_failures")
        capture_failures[path] = (receipt[0], receipt[1])
    failures = _require_dict(raw["read_failures"], "read_failures")
    if any(not isinstance(key, str) or not isinstance(reason, str) for key, reason in failures.items()):
        raise ValueError("parser_invalid_response:read_failures")
    reports = {
        key: _require_dict(raw[key], key)
        for key in ("main_dex_report", "extra_dex_report", "dex_decode_report")
    }
    limits = raw["parser_limits"]
    if not isinstance(limits, dict):
        raise ValueError("parser_invalid_response:parser_limits")
    _limits_from_request(limits)
    parser_execution = _require_dict(raw["parser_execution"], "parser_execution")
    if not isinstance(raw["declared_sizes"], dict):
        raise ValueError("parser_invalid_response:declared_sizes")
    if any(
        not isinstance(key, str) or type(size) is not int or size < 0
        for key, size in raw["declared_sizes"].items()
    ):
        raise ValueError("parser_invalid_response:declared_sizes")
    hiddenapi = _require_dict(raw["hiddenapi_relaxation"], "hiddenapi_relaxation")
    return SnapshotContext(
        package_name=package_name,
        manifest_xml=manifest_xml,
        application_label_record=decode_label_record(raw.get("application_labels")),
        platform=platform,
        config=config,
        apk_path=apk_path,
        extra_dex_paths=extra_dex_paths,
        jadx_cache_root=raw["jadx_cache_root"],
        jadx_baseline_index=raw["jadx_baseline_index"],
        permissions=permissions,
        components=_decode_components(raw["components"]),
        dex_strings=(),  # SnapshotContext derives this tuple from records, even when empty.
        records=tuple(records),
        file_list=file_list,
        native_libs=native_libs,
        certificates=certificates,
        files=files,
        read_failures=failures,
        dex_available=raw["dex_available"],
        apk_validation_ok=raw["apk_validation_ok"],
        manifest_anomaly=raw["manifest_anomaly"],
        main_dex_report=reports["main_dex_report"],
        extra_dex_report=reports["extra_dex_report"],
        dex_decode_report=reports["dex_decode_report"],
        sample_sha256=sample_sha256,
        parser_limits=limits,
        parser_execution=parser_execution,
        declared_sizes=raw["declared_sizes"],
        hiddenapi_relaxation=hiddenapi,
        prefetch_decode_overhead=overhead,
        bounded_capture_failures=capture_failures,
    )


def _run_operation(request: dict[str, Any], limits: ParserLimits) -> dict[str, Any]:
    from fxapk.core.proctree import run_owned

    try:
        with tempfile.TemporaryDirectory(prefix="fxapk-parser-") as directory:
            req_to_send = dict(request)
            response_file: Path | None = None
            if request.get("operation") == "load":
                response_file = Path(directory) / "response.json"
                req_to_send["response_path"] = str(response_file)
            try:
                payload = json.dumps(
                    req_to_send, ensure_ascii=False, allow_nan=False, separators=(",", ":")
                ).encode("utf-8")
            except (TypeError, ValueError) as exc:
                raise ParserBridgeError(
                    "Parser request is not JSON-compatible.",
                    _receipt(limits, status="failed", reason="parser_worker_failed"),
                ) from exc
            if len(payload) > _REQUEST_MAX_BYTES:
                raise ParserBridgeError(
                    "Parser request exceeds the IPC request cap.",
                    _receipt(limits, status="failed", reason="parser_worker_failed"),
                )
            request_path = Path(directory) / "request.json"
            request_path.write_bytes(payload)
            run = run_owned(
                [sys.executable, "-m", "fxapk.core.parser_worker", str(request_path)],
                timeout=limits.timeout_sec,
                memory_bytes=limits.memory_bytes,
                max_stdout_bytes=limits.max_output_bytes,
                max_stderr_bytes=limits.max_stderr_bytes,
            )
            reason = _fail_reason(run)
            if reason is None and not _OUTPUT_UNVERIFIED_CODES.isdisjoint(run.reason_codes):
                reason = "parser_invalid_response"
            if reason:
                read_diagnostic = None
                if request["operation"] == "read_file" and reason == "parser_worker_failed":
                    if not run.ownership_complete or not run.termination_complete:
                        read_diagnostic = "worker_tree_unverified"
                    elif run.forced_tree_kill:
                        read_diagnostic = "worker_tree_forced_cleanup"
                    elif run.returncode not in (None, 0):
                        read_diagnostic = "worker_nonzero_exit"
                    # Log bounded operational fields, not sample data or child output.
                    tree_codes = _LOG_TREE_REASON_CODES.intersection(run.reason_codes)
                    logger.warning(
                        "isolated parser read failed phase=owned_run returncode=%s "
                        "ownership_complete=%s termination_complete=%s forced_tree_kill=%s "
                        "memory_limit_enforced=%s tree_reason_codes=%s",
                        run.returncode, run.ownership_complete, run.termination_complete,
                        run.forced_tree_kill, run.memory_limit_enforced,
                        ",".join(sorted(tree_codes)) or "none",
                    )
                raise ParserBridgeError(
                    "Parser worker did not complete within its configured policy.",
                    _receipt(
                        limits,
                        status="failed",
                        reason=reason,
                        ownership_complete=run.ownership_complete,
                        termination_complete=run.termination_complete,
                        forced_tree_kill=run.forced_tree_kill,
                        memory_limit_enforced=run.memory_limit_enforced,
                    ),
                    read_diagnostic=read_diagnostic,
                )
            try:
                response = _loads(run.stdout)
            except (json.JSONDecodeError, UnicodeDecodeError, ValueError, RecursionError) as exc:
                raise ParserBridgeError(
                    "Parser worker returned invalid JSON.",
                    _receipt(
                        limits,
                        status="failed",
                        reason="parser_invalid_response",
                        ownership_complete=run.ownership_complete,
                        termination_complete=run.termination_complete,
                        forced_tree_kill=run.forced_tree_kill,
                        memory_limit_enforced=run.memory_limit_enforced,
                    ),
                ) from exc
            if (
                not isinstance(response, dict)
                or type(response.get("version")) is not int
                or response.get("version") != IPC_VERSION
                or not isinstance(response.get("kind"), str)
                or response.get("kind") not in {"snapshot", "read_file", "error", "file_ref"}
            ):
                raise ParserBridgeError(
                    "Parser worker response failed schema validation.",
                    _receipt(
                        limits,
                        status="failed",
                        reason="parser_invalid_response",
                        ownership_complete=run.ownership_complete,
                        termination_complete=run.termination_complete,
                        forced_tree_kill=run.forced_tree_kill,
                        memory_limit_enforced=run.memory_limit_enforced,
                    ),
                )
            if response["kind"] == "file_ref":
                if (
                    set(response) != {"version", "kind"}
                    or request.get("operation") != "load"
                    or response_file is None
                    or not response_file.exists()
                    or response_file.is_symlink()
                ):
                    raise ParserBridgeError(
                        "Parser worker returned an invalid file_ref response.",
                        _receipt(
                            limits,
                            status="failed",
                            reason="parser_invalid_response",
                            ownership_complete=run.ownership_complete,
                            termination_complete=run.termination_complete,
                            forced_tree_kill=run.forced_tree_kill,
                            memory_limit_enforced=run.memory_limit_enforced,
                        ),
                    )
                resp_size = response_file.stat().st_size
                max_resp_file = limits.max_output_bytes
                if resp_size <= 0:
                    raise ParserBridgeError(
                        "Parser worker produced an empty response file.",
                        _receipt(
                            limits,
                            status="failed",
                            reason="parser_invalid_response",
                            ownership_complete=run.ownership_complete,
                            termination_complete=run.termination_complete,
                            forced_tree_kill=run.forced_tree_kill,
                            memory_limit_enforced=run.memory_limit_enforced,
                        ),
                    )
                if resp_size > max_resp_file:
                    raise ParserBridgeError(
                        "Parser worker response file exceeded maximum size budget.",
                        _receipt(
                            limits,
                            status="failed",
                            reason="parser_output_limit",
                            ownership_complete=run.ownership_complete,
                            termination_complete=run.termination_complete,
                            forced_tree_kill=run.forced_tree_kill,
                            memory_limit_enforced=run.memory_limit_enforced,
                        ),
                    )
                try:
                    with response_file.open("r", encoding="utf-8") as resp_fh:
                        response = json.load(
                            resp_fh,
                            parse_constant=_reject_constant,
                            object_pairs_hook=_reject_duplicate_keys,
                        )
                except (
                    OSError,
                    json.JSONDecodeError,
                    UnicodeDecodeError,
                    ValueError,
                    RecursionError,
                ) as exc:
                    raise ParserBridgeError(
                        "Parser worker response file contained invalid JSON.",
                        _receipt(
                            limits,
                            status="failed",
                            reason="parser_invalid_response",
                            ownership_complete=run.ownership_complete,
                            termination_complete=run.termination_complete,
                            forced_tree_kill=run.forced_tree_kill,
                            memory_limit_enforced=run.memory_limit_enforced,
                        ),
                    ) from exc
                if (
                    not isinstance(response, dict)
                    or type(response.get("version")) is not int
                    or response.get("version") != IPC_VERSION
                    or not isinstance(response.get("kind"), str)
                    or response.get("kind") not in {"snapshot", "error"}
                ):
                    raise ParserBridgeError(
                        "Parser worker response file failed schema validation.",
                        _receipt(
                            limits,
                            status="failed",
                            reason="parser_invalid_response",
                            ownership_complete=run.ownership_complete,
                            termination_complete=run.termination_complete,
                            forced_tree_kill=run.forced_tree_kill,
                            memory_limit_enforced=run.memory_limit_enforced,
                        ),
                    )
            if response["kind"] == "error":
                if (
                    set(response) != {"version", "kind", "reason", "message"}
                    or not isinstance(response["reason"], str)
                    or not isinstance(response["message"], str)
                ):
                    raise ParserBridgeError(
                        "Parser worker returned an invalid failure response.",
                        _receipt(
                            limits,
                            status="failed",
                            reason="parser_invalid_response",
                            ownership_complete=run.ownership_complete,
                            termination_complete=run.termination_complete,
                            forced_tree_kill=run.forced_tree_kill,
                            memory_limit_enforced=run.memory_limit_enforced,
                        ),
                    )
                worker_reason = response.get("reason")
                reason = worker_reason if worker_reason in {
                    "parser_memory_limit", "parser_input_changed",
                    "parser_invalid_response", "parser_output_limit",
                    "sample_backend_unavailable",
                } else "parser_worker_failed"
                raise ParserBridgeError(
                    response.get("message", "Parser worker failed."),
                    _receipt(
                        limits,
                        status="failed",
                        reason=reason,
                        ownership_complete=run.ownership_complete,
                        termination_complete=run.termination_complete,
                        forced_tree_kill=run.forced_tree_kill,
                        memory_limit_enforced=run.memory_limit_enforced,
                    ),
                )
            response["_run_receipt"] = {
                "ownership_complete": run.ownership_complete,
                "termination_complete": run.termination_complete,
                "forced_tree_kill": run.forced_tree_kill,
                "memory_limit_enforced": run.memory_limit_enforced,
            }
            return response
    except ParserBridgeError:
        raise
    except OSError as exc:
        raise ParserBridgeError(
            "Parser worker could not be started.",
            _receipt(limits, status="failed", reason="parser_worker_failed"),
        ) from exc


def _safe_lstat_auto(path_str: str) -> os.stat_result | None:
    """Reject symlinks, NTFS reparse points, and unsafe ancestors before touching ``path_str``."""
    from fxapk.core.bounded_io import has_unsafe_link_in_chain, is_symlink_or_reparse_stat

    candidate = Path(path_str)
    try:
        st = os.lstat(candidate)
    except OSError:
        logger.debug("parser_worker auto lstat failed")
        return None
    if is_symlink_or_reparse_stat(st) or has_unsafe_link_in_chain(candidate):
        logger.debug("parser_worker auto rejected symlink or reparse point")
        return None
    return st


def _hash_regular_nofollow(path_str: str, expected_st: os.stat_result) -> str | None:
    """Hash a verified regular file without following symlinks or blocking on FIFOs."""
    from fxapk.core.bounded_io import is_symlink_or_reparse_stat

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path_str, flags)
    except OSError:
        logger.debug("parser_worker auto open failed")
        return None
    try:
        fst = os.fstat(fd)
        if (
            not stat.S_ISREG(fst.st_mode)
            or is_symlink_or_reparse_stat(fst)
            or (expected_st.st_ino != 0 and (fst.st_dev, fst.st_ino) != (expected_st.st_dev, expected_st.st_ino))
        ):
            return None
        hasher = hashlib.sha256()
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
        return hasher.hexdigest()
    except OSError:
        logger.debug("parser_worker auto hash read failed")
        return None
    finally:
        os.close(fd)


def run_parser_load(
    path: str,
    config: AnalysisConfig,
    extra_dex: list[str] | None,
    jadx_cache_root: str | None,
    jadx_baseline_index: str | None,
    limits: ParserLimits,
    *,
    sample_mode: str = "apk",
) -> Any:
    if sample_mode not in {"apk", "auto"}:
        raise ValueError("parser_invalid_request")
    if sample_mode == "auto":
        pre_st = _safe_lstat_auto(path)
        if pre_st is None or not (stat.S_ISDIR(pre_st.st_mode) or stat.S_ISREG(pre_st.st_mode)):
            raise ParserBridgeError(
                "Sample input is missing, non-regular, or traverses a symlink/reparse point.",
                _receipt(limits, status="failed", reason="parser_input_changed"),
            )
        directory_input = stat.S_ISDIR(pre_st.st_mode)
    else:
        directory_input = Path(path).is_dir()
    request: dict[str, Any] = {
        "version": IPC_VERSION,
        "operation": "load",
        "path": path,
        "config": _parser_config(config),
        "extra_dex": list(extra_dex or []),
        "jadx_cache_root": jadx_cache_root,
        "jadx_baseline_index": jadx_baseline_index,
        "parser_limits": limits.to_dict(),
    }
    if sample_mode != "apk":
        request["sample_mode"] = sample_mode
    response = _run_operation(request, limits)
    run_receipt = response.pop("_run_receipt")
    if response["kind"] != "snapshot" or set(response) != {
        "version", "kind", "snapshot",
    }:
        raise ParserBridgeError(
            "Parser worker returned an unexpected result.",
            _receipt(
                limits, status="failed", reason="parser_invalid_response",
                **run_receipt,
            ),
        )
    try:
        snapshot = snapshot_from_dict(response["snapshot"])
    except (TypeError, ValueError, KeyError, RecursionError) as exc:
        raise ParserBridgeError(
            "Parser worker snapshot failed schema validation.",
            _receipt(
                limits, status="failed", reason="parser_invalid_response",
                **run_receipt,
            ),
        ) from exc
    if snapshot.parser_limits != limits.to_dict():
        raise ParserBridgeError(
            "Parser worker returned a snapshot with a different parser policy.",
            _receipt(
                limits, status="failed", reason="parser_invalid_response",
                **run_receipt,
            ),
        )
    snap_platform = (
        (snapshot.platform.strip().lower() if isinstance(snapshot.platform, str) else "")
        or "android"
    )
    allowed_platforms = {"android"} if sample_mode == "apk" else {"android", "ios", "windows"}
    if snap_platform not in allowed_platforms or (
        sample_mode == "apk" and "directory_bundle" in (snapshot.main_dex_report or {})
    ):
        raise ParserBridgeError(
            "Parser worker returned a snapshot for a disallowed platform or bundle type.",
            _receipt(limits, status="failed", reason="parser_invalid_response", **run_receipt),
        )
    if _is_directory_snapshot(snapshot) != directory_input or (
        directory_input and not _closed_directory_snapshot(snapshot, sample_mode=sample_mode)
    ):
        raise ParserBridgeError(
            "Parser worker returned a snapshot for a different input kind.",
            _receipt(limits, status="failed", reason="parser_invalid_response", **run_receipt),
        )
    snapshot.parser_execution = _receipt(
        limits, status="completed_under_limits", **run_receipt
    )
    # Caller-only options are intentionally absent from the wire. Reuse the
    # parent's trusted configuration, including an explicit opt-out, just as
    # the in-process loader does. Never accept attachment paths from a child.
    snapshot.config = config
    return snapshot


def _is_directory_snapshot(snapshot: Any) -> bool:
    report = snapshot.main_dex_report or {}
    split = report.get("split_bundle")
    if isinstance(split, dict) and split.get("input_kind") == "directory":
        return True
    bundle = report.get("directory_bundle")
    return isinstance(bundle, dict) and bundle.get("input_kind") == "directory"


def _closed_directory_snapshot(snapshot: Any, *, sample_mode: str = "apk") -> bool:
    if not _is_directory_snapshot(snapshot) or snapshot.apk_path:
        return False
    report = snapshot.main_dex_report or {}
    has_split = "split_bundle" in report
    has_dir = "directory_bundle" in report
    if has_split == has_dir:
        return False
    snap_platform = (
        (snapshot.platform.strip().lower() if isinstance(snapshot.platform, str) else "")
        or "android"
    )
    if has_split:
        split = report.get("split_bundle")
        if not isinstance(split, dict) or split.get("input_kind") != "directory" or snap_platform != "android":
            return False
        digests = (snapshot.sample_sha256, split.get("verified_signer_sha256"))
        return all(
            isinstance(digest, str) and len(digest) == 64
            and all(char in "0123456789abcdef" for char in digest)
            for digest in digests
        )
    if sample_mode != "auto":
        return False
    bundle = report.get("directory_bundle")
    if not isinstance(bundle, dict) or bundle.get("input_kind") != "directory":
        return False
    if not set(bundle) <= {"input_kind", "platform", "member_count"}:
        return False
    bundle_platform = bundle.get("platform")
    digest = snapshot.sample_sha256
    return (
        bundle_platform in {"ios", "windows"}
        and snap_platform == bundle_platform
        and isinstance(digest, str)
        and len(digest) == 64
        and all(char in "0123456789abcdef" for char in digest)
    )


def _charge_child_decode_work(
    file_path: str, data: bytes | None, decode_bytes: int, failure_reason: str | None,
) -> bool:
    """Replay the child's measured decode work against the caller's analyzer budget.

    SnapshotContext._lazy_read then admits the returned bytes with no extra decode
    cost, so only work beyond ``len(data)`` is charged here. Together the two
    admits equal the in-process ``admit(data, work.bytes_used, denied=...)``.
    """
    from fxapk.core.apk import _active_resource_budget

    budget = _active_resource_budget(file_path)
    if budget is None:
        return True
    returned = 0 if data is None else len(data)
    return budget.admit(
        None,
        max(0, decode_bytes - returned),
        denied=failure_reason == "decompression_budget",
    )


def run_parser_read(
    *,
    apk_path: str,
    expected_sha256: str,
    file_path: str,
    limits: ParserLimits,
    declared_sizes: dict[str, int],
    max_bytes: int | None = None,
    platform: str = "android",
) -> tuple[bytes | None, str | None, str | None]:
    norm_plat = (platform.strip().lower() if isinstance(platform, str) else "") or "android"
    request: dict[str, Any] = {
        "version": IPC_VERSION,
        "operation": "read_file",
        "apk_path": apk_path,
        "expected_sha256": expected_sha256,
        "file_path": file_path,
        "declared_sizes": (
            {file_path: declared_sizes[file_path]} if file_path in declared_sizes else {}
        ),
        "parser_limits": limits.to_dict(),
        # Caller's per-member cap, enforced by the child at actual decode (None = generic limits).
        "max_bytes": max_bytes,
    }
    if norm_plat != "android":
        request["platform"] = norm_plat
    try:
        response = _run_operation(request, limits)
    except ParserBridgeError as exc:
        return (
            None, str(exc.receipt.get("reason") or "parser_worker_failed"), exc.read_diagnostic,
        )
    response.pop("_run_receipt", None)
    if response["kind"] == "error":
        reason = response.get("reason")
        if reason not in {
            "parser_timeout", "parser_output_limit", "parser_memory_limit_unavailable",
            "parser_worker_failed", "parser_invalid_response", "parser_input_changed",
            "parser_memory_limit",
        }:
            reason = "parser_worker_failed"
        return None, reason, None
    base_keys = {"version", "kind", "data", "failure_reason", "parser_limits"}
    # decode_bytes is optional for older children; absent means no replayable work.
    if response["kind"] != "read_file" or set(response) - {"decode_bytes"} != base_keys:
        return None, "parser_invalid_response", None
    if response["parser_limits"] != limits.to_dict():
        return None, "parser_invalid_response", None
    decode_bytes = response.get("decode_bytes", 0)
    if type(decode_bytes) is not int or decode_bytes < 0:
        return None, "parser_invalid_response", None
    failure_reason = response["failure_reason"]
    if failure_reason is not None and not isinstance(failure_reason, str):
        return None, "parser_invalid_response", None
    encoded = response["data"]
    if encoded is not None and failure_reason is not None:
        return None, "parser_invalid_response", None
    data: bytes | None = None
    if encoded is not None:
        if not isinstance(encoded, str) or len(encoded) > limits.max_output_bytes:
            return None, "parser_invalid_response", None
        try:
            # Strictly decode the JSON string without first copying it into an ASCII bytes buffer.
            data = binascii.a2b_base64(encoded, strict_mode=True)
        except (ValueError, binascii.Error):
            return None, "parser_invalid_response", None
    if not _charge_child_decode_work(file_path, data, decode_bytes, failure_reason):
        return None, "decompression_budget", None
    if data is None:
        return None, failure_reason or "unavailable_context", None
    return data, None, None


def _handle_request(request: dict[str, Any]) -> dict[str, Any]:
    limits = _limits_from_request(request.get("parser_limits"))
    operation = request["operation"]
    if operation == "load":
        if not isinstance(request.get("path"), str):
            raise ValueError("parser_invalid_request")
        extra_dex = request.get("extra_dex")
        if not isinstance(extra_dex, list) or any(not isinstance(path, str) for path in extra_dex):
            raise ValueError("parser_invalid_request")
        from fxapk.core.apk import _load_apk_inprocess, hiddenapi_relax_report
        from fxapk.core.integrity import sha256_file
        from fxapk.core.snapshot import SnapshotContext, build_snapshot

        config = _config_from_request(request.get("config"))
        cache_root = request.get("jadx_cache_root")
        baseline_index = request.get("jadx_baseline_index")
        if cache_root is not None and not isinstance(cache_root, str):
            raise ValueError("parser_invalid_request")
        if baseline_index is not None and not isinstance(baseline_index, str):
            raise ValueError("parser_invalid_request")
        sample_mode = request.get("sample_mode", "apk")
        auto_stat: os.stat_result | None = None
        if sample_mode == "auto":
            auto_stat = _safe_lstat_auto(request["path"])
            if auto_stat is None or not (
                stat.S_ISDIR(auto_stat.st_mode) or stat.S_ISREG(auto_stat.st_mode)
            ):
                return {
                    "version": IPC_VERSION,
                    "kind": "error",
                    "reason": "parser_input_changed",
                    "message": "Parser worker could not verify the sample input before parsing.",
                }
            directory_input = stat.S_ISDIR(auto_stat.st_mode)
            if directory_input:
                initial_digest = ""
            else:
                hashed = _hash_regular_nofollow(request["path"], auto_stat)
                if hashed is None:
                    return {
                        "version": IPC_VERSION,
                        "kind": "error",
                        "reason": "parser_input_changed",
                        "message": "Parser worker could not verify the sample input before parsing.",
                    }
                initial_digest = hashed
        else:
            directory_input = Path(request["path"]).is_dir()
            try:
                initial_digest = "" if directory_input else sha256_file(request["path"])
            except OSError:
                return {
                    "version": IPC_VERSION,
                    "kind": "error",
                    "reason": "parser_input_changed",
                    "message": "Parser worker could not verify the APK input before parsing.",
                }
        if sample_mode == "auto":
            from fxapk.core.sample_loader import load_sample_inprocess

            ctx: Any = load_sample_inprocess(
                request["path"],
                config,
                extra_dex=extra_dex,
                jadx_cache_root=cache_root,
                jadx_baseline_index=baseline_index,
            )
        else:
            ctx = _load_apk_inprocess(
                request["path"],
                config,
                extra_dex=extra_dex,
                jadx_cache_root=cache_root,
                jadx_baseline_index=baseline_index,
            )
        ctx.parser_limits = limits.to_dict()
        ctx.hiddenapi_relaxation = hiddenapi_relax_report(
            getattr(ctx, "hiddenapi_flags_baseline", None)
        )
        raw_declared = getattr(ctx, "_declared_sizes", None)
        if raw_declared is None:
            raw_declared = getattr(ctx, "declared_sizes", None) or {}
        ctx.declared_sizes = dict(raw_declared)
        snapshot = build_snapshot(ctx)
        release = getattr(ctx, "release_heavy_state", None)
        if callable(release):
            release()
        if directory_input:
            # Only the verified split loader can return this closed, in-memory
            # view. Its digest covers the captured member names and bytes,
            # not a separate walk of the (possibly since changed) directory.
            is_closed_dir = isinstance(ctx, SnapshotContext) and _closed_directory_snapshot(
                snapshot, sample_mode=sample_mode
            )
            del ctx
            gc.collect()
            if is_closed_dir:
                return {"version": IPC_VERSION, "kind": "snapshot", "snapshot": snapshot_to_dict(snapshot)}
            return {
                "version": IPC_VERSION,
                "kind": "error",
                "reason": "parser_input_changed",
                "message": "Directory input did not produce a verified split snapshot.",
            }
        if sample_mode == "auto":
            final_stat = _safe_lstat_auto(request["path"])
            final_digest = (
                (_hash_regular_nofollow(request["path"], final_stat) or "")
                if (
                    final_stat is not None
                    and auto_stat is not None
                    and stat.S_ISREG(final_stat.st_mode)
                    and (auto_stat.st_ino == 0 or (final_stat.st_dev, final_stat.st_ino) == (auto_stat.st_dev, auto_stat.st_ino))
                )
                else ""
            )
        else:
            try:
                final_digest = sha256_file(request["path"])
            except OSError:
                final_digest = ""
        if (
            final_digest != initial_digest
            or snapshot.sample_sha256 != initial_digest
        ):
            del ctx
            gc.collect()
            return {
                "version": IPC_VERSION,
                "kind": "error",
                "reason": "parser_input_changed",
                "message": "APK input changed while the parser snapshot was being created.",
            }
        # The verified snapshot owns its payload. Drop the parser's reference
        # and run GC before allocating the base64/record projection.
        del ctx
        gc.collect()
        return {"version": IPC_VERSION, "kind": "snapshot", "snapshot": snapshot_to_dict(snapshot)}
    if operation == "read_file":
        apk_path = request.get("apk_path")
        expected_sha256 = request.get("expected_sha256")
        file_path = request.get("file_path")
        declared_sizes = request.get("declared_sizes")
        max_bytes = request.get("max_bytes")
        raw_plat = request.get("platform", "android")
        if (
            not isinstance(apk_path, str)
            or not isinstance(expected_sha256, str)
            or not isinstance(file_path, str)
            or not isinstance(declared_sizes, dict)
            or any(
                not isinstance(key, str) or type(size) is not int or size < 0
                for key, size in declared_sizes.items()
            )
            or (max_bytes is not None and (type(max_bytes) is not int or max_bytes < 0))
            or not isinstance(raw_plat, str)
            or raw_plat not in {"android", "ios", "windows"}
        ):
            raise ValueError("parser_invalid_request")
        from fxapk.core.apk import (
            ApkInputChangedError,
            _MEMBER_READ_CAP,
            _MemberReadCap,
            _open_shared_readonly,
        )
        from fxapk.core.bounded_io import has_unsafe_link_in_chain, is_symlink_or_reparse_stat
        from fxapk.core.integrity import sha256_file
        from fxapk.core.snapshot import SnapshotContext

        if raw_plat != "android":
            try:
                st_before = os.lstat(apk_path)
                if (
                    is_symlink_or_reparse_stat(st_before)
                    or has_unsafe_link_in_chain(Path(apk_path))
                    or not stat.S_ISREG(st_before.st_mode)
                ):
                    raise OSError("non-regular sample path")
                stat_sig_before = _stat_signature(st_before)
                fh = _open_shared_readonly(apk_path)
                try:
                    fst_open = os.fstat(fh.fileno())
                    if (
                        not stat.S_ISREG(fst_open.st_mode)
                        or is_symlink_or_reparse_stat(fst_open)
                        or fst_open.st_size != st_before.st_size
                        or (fst_open.st_dev, fst_open.st_ino) != (st_before.st_dev, st_before.st_ino)
                    ):
                        raise OSError("sample identity changed on open")
                except OSError:
                    fh.close()
                    raise
            except OSError:
                return {
                    "version": IPC_VERSION,
                    "kind": "error",
                    "reason": "parser_input_changed",
                    "message": "Sample input changed since the parser snapshot was created.",
                }
            try:
                hasher = hashlib.sha256()
                chunk_hashes: list[bytes] = []
                fh.seek(0)
                while True:
                    chunk = _read_exact_up_to(fh, _SESSION_CHUNK_BYTES)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    chunk_hashes.append(hashlib.sha256(chunk).digest())
                fsize = fh.tell()
                if (
                    fsize != st_before.st_size
                    or not expected_sha256
                    or hasher.hexdigest() != expected_sha256
                ):
                    return {
                        "version": IPC_VERSION,
                        "kind": "error",
                        "reason": "parser_input_changed",
                        "message": "Sample input changed since the parser snapshot was created.",
                    }
                init_vstream = _ChunkVerifiedBinaryStream(fh, chunk_hashes, fsize)
                zip_stream = _open_zip_compat_stream(init_vstream, fsize, raw_fd=fh.fileno())
                if zip_stream is init_vstream:
                    init_vstream.seek(0)
                oneshot_norm_holder: list[dict[str, zipfile.ZipInfo | None] | None] = [None]
                with _open_verified_zip(zip_stream) as zf:
                    cd_chunks = set(init_vstream.touched_chunks)
                    init_vstream.verify_chunks(cd_chunks)
                    init_vstream._cache.clear()
                    init_vstream._cache_order.clear()
                    data, failure_reason, decode_bytes = _session_extract_member(
                        zf,
                        zip_stream,
                        [None],
                        declared_sizes,
                        file_path,
                        max_bytes,
                        chunk_hashes=chunk_hashes,
                        file_size=fsize,
                        cd_chunks_holder=cd_chunks,
                        platform=raw_plat,
                        norm_index_holder=oneshot_norm_holder,
                    )
            except ApkInputChangedError:
                return {
                    "version": IPC_VERSION,
                    "kind": "error",
                    "reason": "parser_input_changed",
                    "message": "Sample input changed while the parser read was running.",
                }
            except (OSError, zipfile.BadZipFile):
                data, failure_reason, decode_bytes = None, "read_failure", 0
            finally:
                fh.close()
            try:
                st_after = os.lstat(apk_path)
                if (
                    is_symlink_or_reparse_stat(st_after)
                    or has_unsafe_link_in_chain(Path(apk_path))
                    or not stat.S_ISREG(st_after.st_mode)
                    or _stat_signature(st_after) != stat_sig_before
                    or st_after.st_size != st_before.st_size
                ):
                    digest_after = ""
                else:
                    digest_after = sha256_file(apk_path)
            except OSError:
                digest_after = ""
            if digest_after != expected_sha256:
                return {
                    "version": IPC_VERSION,
                    "kind": "error",
                    "reason": "parser_input_changed",
                    "message": "Sample input changed while the parser read was running.",
                }
            return {
                "version": IPC_VERSION,
                "kind": "read_file",
                "data": base64.b64encode(data).decode("ascii") if data is not None else None,
                "failure_reason": failure_reason,
                "parser_limits": limits.to_dict(),
                "decode_bytes": decode_bytes,
            }

        try:
            digest = sha256_file(apk_path)
        except OSError:
            digest = ""
        if not expected_sha256 or digest != expected_sha256:
            return {
                "version": IPC_VERSION,
                "kind": "error",
                "reason": "parser_input_changed",
                "message": "APK input changed since the parser snapshot was created.",
            }
        snapshot = SnapshotContext(
            package_name="",
            manifest_xml="",
            platform="android",
            config=AnalysisConfig(online=False),
            apk_path=apk_path,
            extra_dex_paths=[],
            jadx_cache_root=None,
            jadx_baseline_index=None,
            permissions=[],
            components=ComponentSet(),
            dex_strings=(),
            file_list=[],
            native_libs=[],
            certificates=[],
            files={},
            sample_sha256=expected_sha256,
            parser_limits=None,
            declared_sizes=declared_sizes,
        )
        member = None if max_bytes is None else _MemberReadCap(max_bytes)
        token = _MEMBER_READ_CAP.set(member)
        try:
            data = snapshot._lazy_read(file_path)
        finally:
            _MEMBER_READ_CAP.reset(token)
        try:
            digest_after_read = sha256_file(apk_path)
        except OSError:
            digest_after_read = ""
        if digest_after_read != expected_sha256:
            return {
                "version": IPC_VERSION,
                "kind": "error",
                "reason": "parser_input_changed",
                "message": "APK input changed while the parser read was running.",
            }
        return {
            "version": IPC_VERSION,
            "kind": "read_file",
            "data": base64.b64encode(data).decode("ascii") if data is not None else None,
            "failure_reason": (
                "member_cap" if member is not None and member.hit
                else snapshot.file_read_ledger.failure_for(file_path)
            ),
            "parser_limits": limits.to_dict(),
            # Fresh standalone context: this counter is exactly this read's decode work.
            "decode_bytes": snapshot._lazy_other_extract_bytes,
        }
    raise ValueError("parser_invalid_request")


_ORIG_RUN_OPERATION = _run_operation

# ---- Persistent Job-Object Read Session -----------------------------------

_SESSION_STARTUP_LOCK = threading.Lock()
_ACTIVE_SESSION_LOCK = threading.Lock()
_ACTIVE_SESSION: ParserReadSession | None = None


def _use_persistent_session() -> bool:
    """Use persistent ParserReadSession unless a test hooked the one-shot runner seams."""
    from fxapk.core import proctree

    return _run_operation is _ORIG_RUN_OPERATION and proctree.run_owned is proctree._ORIG_RUN_OWNED


def _stat_signature(st: os.stat_result) -> tuple[int, int, int, int]:
    return (int(st.st_dev), int(st.st_ino), int(st.st_size), int(st.st_mtime_ns))


def _check_apk_fresh(
    apk_path: str,
    expected_stat_sig: tuple[int, int, int, int],
    expected_sha256: str,
    *,
    span_check: tuple[int, int, int, tuple[bytes, ...]] | None = None,
) -> bool:
    from fxapk.core.apk import _open_shared_readonly
    from fxapk.core.bounded_io import is_symlink_or_reparse_stat
    from fxapk.core.integrity import sha256_file

    try:
        st = os.lstat(apk_path)
    except OSError:
        return False
    if is_symlink_or_reparse_stat(st) or not stat.S_ISREG(st.st_mode):
        return False
    if _stat_signature(st) != expected_stat_sig:
        return False
    if st.st_size <= _SESSION_REHASH_THRESHOLD_BYTES:
        try:
            if sha256_file(apk_path) != expected_sha256:
                return False
        except OSError:
            return False
        return True
    if span_check is not None:
        file_size, chunk_size, first_chunk, expected_hashes = span_check
        if st.st_size != file_size or chunk_size <= 0 or not expected_hashes:
            return False
        try:
            with _open_shared_readonly(apk_path, buffering=0) as check_fh:
                fst = os.fstat(check_fh.fileno())
                if not stat.S_ISREG(fst.st_mode) or fst.st_size != file_size:
                    return False
                for idx_off, expected_digest in enumerate(expected_hashes):
                    cidx = first_chunk + idx_off
                    chunk_start = cidx * chunk_size
                    expected_len = min(chunk_size, file_size - chunk_start)
                    if expected_len <= 0:
                        return False
                    check_fh.seek(chunk_start)
                    raw_chunk = _read_exact_up_to(check_fh, expected_len)
                    if (
                        len(raw_chunk) != expected_len
                        or hashlib.sha256(raw_chunk).digest() != expected_digest
                    ):
                        return False
        except OSError:
            return False
    return True


def _wire_output_budget_ok(data_len: int, max_output_bytes: int) -> bool:
    """Match legacy base64-over-JSON wire budget so output limits remain identical."""
    return ((data_len + 2) // 3) * 4 + 96 <= max_output_bytes


def _write_session_line(proto_out: Any, obj: dict[str, Any]) -> None:
    line = (
        json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n"
    ).encode("utf-8")
    proto_out.write(line)
    proto_out.flush()


class _ChunkVerifiedBinaryStream:
    """Seekable binary stream wrapper verifying every 256 KiB chunk against startup digests.

    Every byte returned to ``ZipEntry.parse`` or ``_bounded_extract_file_based_on_header_info``
    is sliced directly from a chunk whose live SHA-256 matched the startup acquisition digest,
    eliminating any TOCTOU window between verification and consumption.
    """

    def __init__(
        self,
        fh: Any,
        chunk_hashes: list[bytes],
        file_size: int,
        *,
        chunk_size: int = _SESSION_CHUNK_BYTES,
    ) -> None:
        self._fh = fh
        self._fd = fh.fileno()
        self._chunk_hashes = chunk_hashes
        self._file_size = file_size
        self._chunk_size = chunk_size
        self._pos = 0
        self._cache: dict[int, bytes] = {}
        self._cache_order: list[int] = []
        self.touched_chunks: set[int] = set()

    def _read_verified_chunk(self, cidx: int, *, bypass_cache: bool = False) -> bytes:
        from fxapk.core.apk import ApkInputChangedError, _read_exact_fd

        if not bypass_cache and cidx in self._cache:
            return self._cache[cidx]
        if cidx < 0 or cidx >= len(self._chunk_hashes):
            raise ApkInputChangedError("APK chunk index out of bounds")
        try:
            fst = os.fstat(self._fd)
        except OSError as exc:
            raise ApkInputChangedError("APK stream fstat failed") from exc
        if not stat.S_ISREG(fst.st_mode) or fst.st_size != self._file_size:
            raise ApkInputChangedError("APK file size changed after session startup")
        chunk_start = cidx * self._chunk_size
        expected_len = min(self._chunk_size, self._file_size - chunk_start)
        if expected_len <= 0:
            raise ApkInputChangedError("APK chunk range out of bounds")
        try:
            raw_chunk = _read_exact_fd(self._fd, chunk_start, expected_len)
        except OSError as exc:
            raise ApkInputChangedError("APK stream read error") from exc
        if (
            len(raw_chunk) != expected_len
            or hashlib.sha256(raw_chunk).digest() != self._chunk_hashes[cidx]
        ):
            raise ApkInputChangedError("APK bytes modified after session startup")
        self.touched_chunks.add(cidx)
        if not bypass_cache:
            if len(self._cache_order) >= 4:
                evict = self._cache_order.pop(0)
                self._cache.pop(evict, None)
            self._cache[cidx] = raw_chunk
            self._cache_order.append(cidx)
        return raw_chunk

    def verify_chunks(self, indices: set[int]) -> None:
        for cidx in sorted(indices):
            self._read_verified_chunk(cidx, bypass_cache=True)

    def fileno(self) -> int:
        return self._fd

    def readable(self) -> bool:
        return self._fh.readable()

    def seekable(self) -> bool:
        return self._fh.seekable()

    def writable(self) -> bool:
        return False

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            target = offset
        elif whence == io.SEEK_CUR:
            target = self._pos + offset
        elif whence == io.SEEK_END:
            target = self._file_size + offset
        else:
            raise ValueError(f"Unsupported whence: {whence}")
        if target < 0:
            raise ValueError("Negative seek position")
        self._pos = target
        return self._pos

    def read(self, n: int | None = -1) -> bytes:
        if self._pos >= self._file_size:
            return b""
        if n is None or n < 0:
            end = self._file_size
        elif n == 0:
            return b""
        else:
            end = min(self._file_size, self._pos + n)
        if end <= self._pos:
            return b""
        first_chunk = self._pos // self._chunk_size
        last_chunk = (end - 1) // self._chunk_size
        if first_chunk == last_chunk:
            chunk = self._read_verified_chunk(first_chunk)
            cstart = first_chunk * self._chunk_size
            res = chunk[self._pos - cstart : end - cstart]
            self._pos = end
            return res
        out = bytearray()
        cur = self._pos
        for cidx in range(first_chunk, last_chunk + 1):
            chunk = self._read_verified_chunk(cidx)
            cstart = cidx * self._chunk_size
            lo = max(cur, cstart) - cstart
            hi = min(end, cstart + len(chunk)) - cstart
            out.extend(chunk[lo:hi])
        self._pos = end
        return bytes(out)


class _TrimmedZipStream:
    """Expose a prefix [0, limit) of a seekable binary stream for archives with trailing bytes."""

    def __init__(
        self, raw: Any, limit: int, *, comment_len_off: int | None = None
    ) -> None:
        self._raw = raw
        self._limit = max(0, int(limit))
        self._comment_len_off = comment_len_off
        self._pos = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def writable(self) -> bool:
        return False

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_SET:
            target = offset
        elif whence == os.SEEK_CUR:
            target = self._pos + offset
        elif whence == os.SEEK_END:
            target = self._limit + offset
        else:
            raise ValueError("invalid whence")
        if target < 0:
            raise ValueError("negative seek")
        self._pos = target
        return self._pos

    def read(self, n: int | None = -1) -> bytes:
        if self._pos >= self._limit:
            return b""
        rem = self._limit - self._pos
        want = rem if (n is None or n < 0 or n > rem) else n
        if want <= 0:
            return b""
        start = self._pos
        self._raw.seek(start)
        data = _read_exact_up_to(self._raw, want)
        self._pos += len(data)
        if self._comment_len_off is not None and data:
            c_lo = self._comment_len_off
            c_hi = min(c_lo + 2, self._limit)
            end = start + len(data)
            if start < c_hi and end > c_lo:
                buf = bytearray(data)
                for idx in range(max(start, c_lo), min(end, c_hi)):
                    buf[idx - start] = 0
                return bytes(buf)
        return data


def _zip_preflight_from_stream(
    stream: Any, file_size: int
) -> tuple[list[tuple[str, int]], int] | None:
    """Use the intake EOCD and ZIP64 parsers with the worker's verified reads."""
    from types import FunctionType

    from fxapk.core import sample_intake

    def read_at(source: Any, offset: int, size: int) -> bytes:
        source.seek(offset)
        return _read_exact_up_to(source, size)

    # Both intake functions use a module-level fd-only _pread. Bind it locally so
    # every candidate consumes verified bytes without changing other intake calls.
    scope = dict(vars(sample_intake), _pread=read_at)
    scope["_zip64_directory"] = FunctionType(sample_intake._zip64_directory.__code__, scope)
    scan = FunctionType(sample_intake._zip_entries_with_eocd.__code__, scope)
    return scan(stream, file_size)


def _open_zip_compat_stream(
    raw_fh: Any, file_size: int, *, raw_fd: int | None = None
) -> Any:
    try:
        if file_size >= 22 and (raw_fd is not None or isinstance(raw_fh, _ChunkVerifiedBinaryStream)):
            try:
                preflight = _zip_preflight_from_stream(raw_fh, file_size)
            except ValueError as exc:
                raise zipfile.BadZipFile(str(exc)) from exc
            if preflight is not None:
                _entries, eocd_off = preflight
                raw_fh.seek(eocd_off)
                eocd_bytes = _read_exact_up_to(raw_fh, 22)
                raw_fh.seek(0)
                if len(eocd_bytes) == 22 and eocd_bytes[:4] == b"PK\x05\x06":
                    if eocd_off + 22 < file_size:
                        return _TrimmedZipStream(
                            raw_fh, eocd_off + 22, comment_len_off=eocd_off + 20
                        )
                    return raw_fh
        if file_size >= 22:
            raw_fh.seek(file_size - 22)
            tail22 = _read_exact_up_to(raw_fh, 22)
            if len(tail22) == 22 and tail22[:4] == b"PK\x05\x06":
                comment_len = struct.unpack_from("<H", tail22, 20)[0]
                if comment_len == 0:
                    raw_fh.seek(0)
                    return raw_fh
            win_len = min(file_size, 2 * 1024 * 1024)
            win_start = file_size - win_len
            raw_fh.seek(win_start)
            window = _read_exact_up_to(raw_fh, win_len)
            pos = len(window) - 22
            while pos >= 0:
                idx = window.rfind(b"PK\x05\x06", 0, pos + 4)
                if idx < 0:
                    break
                pos = idx - 1
                if idx + 22 > len(window):
                    continue
                disk_no, cd_disk, _d_ent, total_ent, cd_size, cd_off, c_len = struct.unpack_from(
                    "<HHHHIIH", window, idx + 4
                )
                eocd_abs = win_start + idx
                trimmed_end = eocd_abs + 22 + c_len
                if trimmed_end > file_size:
                    continue
                valid_anchor = False
                if cd_off == 0xFFFFFFFF or cd_size == 0xFFFFFFFF or total_ent == 0xFFFF:
                    if eocd_abs >= 20:
                        raw_fh.seek(eocd_abs - 20)
                        loc = _read_exact_up_to(raw_fh, 20)
                        if len(loc) == 20 and loc[:4] == b"PK\x06\x07":
                            z64_off = struct.unpack_from("<Q", loc, 8)[0]
                            if 0 <= z64_off <= eocd_abs - 56:
                                raw_fh.seek(z64_off)
                                z64 = _read_exact_up_to(raw_fh, 4)
                                valid_anchor = z64 == b"PK\x06\x06"
                elif disk_no == 0 and cd_disk == 0 and cd_off + cd_size <= eocd_abs:
                    if total_ent == 0 and cd_size == 0:
                        valid_anchor = True
                    else:
                        raw_fh.seek(cd_off)
                        valid_anchor = _read_exact_up_to(raw_fh, 4) == b"PK\x01\x02"
                if valid_anchor:
                    raw_fh.seek(0)
                    if eocd_abs + 22 < file_size:
                        return _TrimmedZipStream(
                            raw_fh, eocd_abs + 22, comment_len_off=eocd_abs + 20
                        )
                    return raw_fh
        raw_fh.seek(0)
        return raw_fh
    finally:
        if isinstance(raw_fh, _ChunkVerifiedBinaryStream):
            raw_fh.verify_chunks(set(raw_fh.touched_chunks))


def _open_verified_zip(stream: Any) -> zipfile.ZipFile:
    # The ZIP64 probe seeks 20 bytes before the 22-byte EOCD, even for an empty archive.
    size = stream.seek(0, io.SEEK_END)
    stream.seek(0)
    return zipfile.ZipFile(io.BytesIO(stream.read(size)) if size < 42 else stream, "r")


def _normalize_non_android_zip_name(
    raw_name: str, *, platform: str, info: zipfile.ZipInfo | None = None
) -> str | None:
    if "\x00" in raw_name:
        return None
    if info is not None:
        if "\x00" in info.orig_filename or info.orig_filename.replace("\\", "/") != raw_name.replace("\\", "/"):
            return None
        mode = stat.S_IFMT(info.external_attr >> 16)
        if mode == stat.S_IFLNK:
            return None
        if mode not in (0, stat.S_IFREG, stat.S_IFDIR) or (info.external_attr & 0x400):
            return None
    if platform == "windows" and re.match(r"^[A-Za-z]:", raw_name):
        return None
    norm = raw_name.replace("\\", "/")
    if not norm or norm.endswith("/") or norm.startswith("/"):
        return None
    if norm.lower().startswith(".fxapk-internal/"):
        return None
    parts = norm.split("/")
    if any(
        not p
        or p in {".", ".."}
        or (platform == "windows" and ":" in p)
        or p.lower() == ".fxapk-internal"
        for p in parts
    ):
        return None
    return norm


def _resolve_zip_member_info(
    zf: zipfile.ZipFile,
    file_path: str,
    *,
    platform: str = "android",
    norm_index_holder: list[dict[str, zipfile.ZipInfo | None] | None] | None = None,
) -> tuple[zipfile.ZipInfo | None, str | None]:
    if platform == "android":
        try:
            info = zf.getinfo(file_path)
            return info, info.filename
        except KeyError:
            return None, None
    default_holder: list[dict[str, zipfile.ZipInfo | None] | None] = [None]
    holder = norm_index_holder if norm_index_holder is not None else default_holder
    idx_map = holder[0]
    if idx_map is None:
        idx_map = {}
        fold_groups: dict[str, list[zipfile.ZipInfo]] = {}
        for item in zf.infolist():
            norm = _normalize_non_android_zip_name(item.filename, platform=platform)
            if norm is not None:
                fold_groups.setdefault(norm.casefold(), []).append(item)
        # A rejected member still makes its normalized name ambiguous.
        for group in fold_groups.values():
            if len(group) != 1:
                continue
            item = group[0]
            norm = _normalize_non_android_zip_name(item.filename, platform=platform, info=item)
            if norm is not None:
                idx_map[norm] = item
        holder[0] = idx_map
    matched = idx_map.get(file_path)
    if matched is None:
        return None, None
    return matched, matched.orig_filename


def _parse_zip64_lh_sizes(
    extra: bytes, l_comp: int, l_uncomp: int
) -> tuple[int, int] | None:
    """Resolve 0xFFFFFFFF ZIP64 sentinel sizes from a local header extra field (tag 0x0001)."""
    need_uncomp = l_uncomp == 0xFFFFFFFF
    need_comp = l_comp == 0xFFFFFFFF
    if not need_uncomp and not need_comp:
        return l_comp, l_uncomp
    pos = 0
    end = len(extra)
    while pos + 4 <= end:
        tag, sz = struct.unpack_from("<HH", extra, pos)
        pos += 4
        if pos + sz > end:
            return None
        if tag == 0x0001:
            off = pos
            out_uncomp = l_uncomp
            out_comp = l_comp
            if need_uncomp:
                if off + 8 > pos + sz:
                    return None
                out_uncomp = struct.unpack_from("<Q", extra, off)[0]
                off += 8
            if need_comp:
                if off + 8 > pos + sz:
                    return None
                out_comp = struct.unpack_from("<Q", extra, off)[0]
                off += 8
            return out_comp, out_uncomp
        pos += sz
    return None


def _session_extract_member(
    zf: zipfile.ZipFile,
    fh: Any,
    zip_entry_holder: list[Any],
    declared_sizes: dict[str, int],
    file_path: str,
    max_bytes: int | None,
    *,
    chunk_hashes: list[bytes] | None = None,
    file_size: int | None = None,
    cd_chunks_holder: set[int] | None = None,
    platform: str = "android",
    norm_index_holder: list[dict[str, zipfile.ZipInfo | None] | None] | None = None,
) -> tuple[bytes | None, str | None, int]:
    from fxapk.core.apk import (
        ApkInputChangedError,
        ZipEntryTooLargeError,
        _MAX_DECOMPRESSED_FILE_BYTES,
        _MEMBER_READ_CAP,
        _OTHER_TOTAL_LIMIT_BYTES,
        _MemberReadCap,
        _bounded_extract_file_based_on_header_info,
        _is_dex_entry_name,
        _measure_other_decoding,
    )

    untrimmed_fh = fh._raw if isinstance(fh, _TrimmedZipStream) else fh
    base_fh = (
        untrimmed_fh._fh
        if isinstance(untrimmed_fh, _ChunkVerifiedBinaryStream)
        else untrimmed_fh
    )
    vstream: _ChunkVerifiedBinaryStream | None = (
        _ChunkVerifiedBinaryStream(base_fh, chunk_hashes, file_size)
        if chunk_hashes is not None and file_size is not None
        else None
    )
    read_fh: Any = (
        _TrimmedZipStream(vstream, fh._limit, comment_len_off=fh._comment_len_off)
        if vstream is not None and isinstance(fh, _TrimmedZipStream)
        else (vstream if vstream is not None else fh)
    )

    try:
        if platform != "android" and file_path not in declared_sizes:
            return None, "unavailable_context", 0
        declared = declared_sizes.get(file_path)
        if declared is not None and declared > _MAX_DECOMPRESSED_FILE_BYTES:
            return None, "declared_limit", 0
        is_dex = (platform == "android") and _is_dex_entry_name(file_path)
        generic_cap = (
            _MAX_DECOMPRESSED_FILE_BYTES
            if is_dex
            else min(_MAX_DECOMPRESSED_FILE_BYTES, _OTHER_TOTAL_LIMIT_BYTES)
        )
        if max_bytes is not None and not is_dex and max_bytes <= generic_cap:
            cap = max_bytes
            member_bound = True
        else:
            cap = generic_cap
            member_bound = False

        info, actual_zip_name = _resolve_zip_member_info(
            zf, file_path, platform=platform, norm_index_holder=norm_index_holder
        )
        if info is None or actual_zip_name is None:
            return None, "read_failure", 0

        def _checked_return(data: bytes, decoded_bytes: int) -> tuple[bytes | None, str | None, int]:
            if platform != "android" and (
                len(data) != info.file_size or (zlib.crc32(data) & 0xFFFFFFFF) != info.CRC
            ):
                return None, "read_failure", decoded_bytes
            return data, None, decoded_bytes

        effective_limit: int | None = (
            fh._limit if isinstance(fh, _TrimmedZipStream) else file_size
        )
        if info.header_offset < 0 or (
            effective_limit is not None and info.header_offset + 30 > effective_limit
        ):
            return None, "read_failure", 0

        expected_lh_name: bytes | None = None
        if platform != "android":
            # 非 Android 回读的全部成功出口共用这一道校验：本地头必须存在，其文件名与中央目录
            # 原始文件名（按中央目录标志位 bit 11 选 UTF-8 或 cp437 编码）逐字节一致。
            try:
                expected_lh_name = info.orig_filename.encode(
                    "utf-8" if info.flag_bits & 0x800 else "cp437"
                )
                read_fh.seek(info.header_offset)
                name_lh = _read_exact_up_to(read_fh, 30)
                if len(name_lh) != 30 or name_lh[:4] != b"PK\x03\x04":
                    return None, "read_failure", 0
                (name_lh_len,) = struct.unpack_from("<H", name_lh, 26)
                if (
                    name_lh_len != len(expected_lh_name)
                    or _read_exact_up_to(read_fh, name_lh_len) != expected_lh_name
                ):
                    return None, "read_failure", 0
            except ApkInputChangedError:
                raise
            except (OSError, UnicodeEncodeError):
                return None, "read_failure", 0

        # Fast path only when local header and central directory agree on method and sizes;
        # any disagreement delegates to the shared local-header-aware bounded extractor so
        # isolated reads produce identical bytes to ApkContext.
        lh_compatible = False
        l_fname_len = 0
        l_extra_len = 0
        if (
            info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
            and not (info.flag_bits & 0x01)
        ):
            try:
                read_fh.seek(info.header_offset)
                lh = _read_exact_up_to(read_fh, 30)
            except ApkInputChangedError:
                raise
            except OSError:
                lh = b""
            if len(lh) == 30 and lh[:4] == b"PK\x03\x04":
                l_flags, l_method = struct.unpack_from("<HH", lh, 6)
                l_comp, l_uncomp = struct.unpack_from("<II", lh, 18)
                l_fname_len, l_extra_len = struct.unpack_from("<HH", lh, 26)
                data_start_off = info.header_offset + 30 + l_fname_len + l_extra_len
                if effective_limit is not None and data_start_off > effective_limit:
                    return None, "read_failure", 0
                if l_comp == 0xFFFFFFFF or l_uncomp == 0xFFFFFFFF:
                    try:
                        read_fh.seek(info.header_offset + 30 + l_fname_len)
                        extra_bytes = _read_exact_up_to(read_fh, l_extra_len)
                    except ApkInputChangedError:
                        raise
                    except OSError:
                        return None, "read_failure", 0
                    if len(extra_bytes) != l_extra_len:
                        return None, "read_failure", 0
                    resolved_sizes = _parse_zip64_lh_sizes(extra_bytes, l_comp, l_uncomp)
                    # 没有 ZIP64 扩展信息时保留原始取值：与中央目录不一致，交回退路径按声明上限读取。
                    if resolved_sizes is not None:
                        l_comp, l_uncomp = resolved_sizes
                sizes_match = (
                    (l_comp == info.compress_size and l_uncomp == info.file_size)
                    or (
                        bool(l_flags & 0x08)
                        and l_comp == 0
                        and l_uncomp == 0
                        and info.compress_size > 0
                    )
                )
                stored_consistent = (
                    l_method != zipfile.ZIP_STORED or info.compress_size == info.file_size
                )
                eff_comp = info.compress_size if (l_comp == 0 or l_uncomp == 0) else l_comp
                eff_uncomp = info.file_size if (l_comp == 0 or l_uncomp == 0) else l_uncomp
                # DEFLATE 以流结束为准，声明的压缩长度只是读取上限，不据此拒读（读取流自身不会越过
                # 已校验边界）。按 STORED 读取（方法 0，或非标准方法且两长度相等）时读取字节数就是声明的
                # 未压缩长度：非 Android 越界即拒（注定通不过长度 / CRC 校验）；Android 交给共享提取器，
                # 与一次性请求的读取结果保持一致。
                if (
                    platform != "android"
                    and effective_limit is not None
                    and (
                        l_method == zipfile.ZIP_STORED
                        or (l_method != zipfile.ZIP_DEFLATED and eff_comp == eff_uncomp)
                    )
                    and data_start_off + eff_uncomp > effective_limit
                ):
                    return None, "read_failure", 0
                lh_compatible = (
                    l_method == info.compress_type
                    and not (l_flags & 0x01)
                    and sizes_match
                    and stored_consistent
                )

        if lh_compatible:
            comp_size = info.compress_size
            decoded = 0
            try:
                read_fh.seek(info.header_offset + 30 + l_fname_len + l_extra_len)
                if info.compress_type == zipfile.ZIP_STORED:
                    buf = bytearray()
                    rem = comp_size
                    while rem > 0:
                        room = cap + 1 - decoded
                        if room <= 0:
                            if member_bound:
                                return None, "member_cap", decoded
                            if not is_dex and decoded > _OTHER_TOTAL_LIMIT_BYTES:
                                return None, "decompression_budget", decoded
                            return None, "actual_decompression_limit", decoded
                        chunk = read_fh.read(min(65_536, rem, room))
                        if not chunk:
                            return None, "read_failure", decoded
                        decoded += len(chunk)
                        rem -= len(chunk)
                        buf.extend(chunk)
                        if decoded > cap:
                            if member_bound:
                                return None, "member_cap", decoded
                            if not is_dex and decoded > _OTHER_TOTAL_LIMIT_BYTES:
                                return None, "decompression_budget", decoded
                            return None, "actual_decompression_limit", decoded
                    return _checked_return(bytes(buf), decoded)

                # Inflate the COMPLETE raw DEFLATE stream without truncating at CD uncompressed_size.
                decomp = zlib.decompressobj(-15)
                buf = bytearray()
                rem = comp_size
                pending = b""
                while not decomp.eof:
                    if not pending:
                        if rem <= 0:
                            break
                        raw_in = read_fh.read(min(65_536, rem))
                        if not raw_in:
                            return None, "read_failure", decoded
                        rem -= len(raw_in)
                        pending = raw_in
                    room = cap + 1 - decoded
                    if room <= 0:
                        if member_bound:
                            return None, "member_cap", decoded
                        if not is_dex and decoded > _OTHER_TOTAL_LIMIT_BYTES:
                            return None, "decompression_budget", decoded
                        return None, "actual_decompression_limit", decoded
                    out = decomp.decompress(pending, min(65_536, room))
                    pending = decomp.unconsumed_tail
                    if out:
                        decoded += len(out)
                        buf.extend(out)
                        if decoded > cap:
                            if member_bound:
                                return None, "member_cap", decoded
                            if not is_dex and decoded > _OTHER_TOTAL_LIMIT_BYTES:
                                return None, "decompression_budget", decoded
                            return None, "actual_decompression_limit", decoded
                # Never call decomp.flush(cap): CPython treats length as an initial allocation size.
                # Unconsumed output was drained via unconsumed_tail; non-EOF here is a truncated stream.
                if not decomp.eof:
                    return None, "read_failure", decoded
                return _checked_return(bytes(buf), decoded)
            except ApkInputChangedError:
                raise
            except (zlib.error, OSError, EOFError, RuntimeError, ValueError) as exc:
                logger.debug("Session raw ZIP read failed (%s): %s", type(exc).__name__, file_path)
                return None, "read_failure", decoded

        # Non-standard/tampered compression method or header disagreement: fall back to apkInspector
        # bounded extractor over the chunk-verified stream so ZERO unverified bytes can be consumed.
        member = None if max_bytes is None or is_dex else _MemberReadCap(max_bytes)
        token = _MEMBER_READ_CAP.set(member)
        try:
            if zip_entry_holder[0] is None:
                from apkInspector.headers import ZipEntry

                zip_entry_holder[0] = ZipEntry.parse(read_fh, True)
                if vstream is not None and cd_chunks_holder is not None:
                    cd_chunks_holder.update(vstream.touched_chunks)
            elif vstream is not None and cd_chunks_holder:
                vstream.verify_chunks(cd_chunks_holder)
            ze = zip_entry_holder[0]
            try:
                try:
                    lh_dict = ze.get_local_header_dict(actual_zip_name)
                except KeyError:
                    lh_dict = None
                else:
                    if not isinstance(lh_dict, dict):
                        return None, "read_failure", 0
                cd_dict = ze.get_central_directory_entry_dict(actual_zip_name)
                if not isinstance(cd_dict, dict):
                    return None, "read_failure", 0
                raw_fb_off = int(cd_dict["relative_offset_of_local_file_header"])
                fb_off = info.header_offset if raw_fb_off == 0xFFFFFFFF else raw_fb_off
                if lh_dict is None:
                    # apkInspector seeks to the raw ZIP64 sentinel instead of the resolved offset.
                    if raw_fb_off != 0xFFFFFFFF:
                        return None, "read_failure", 0
                    read_fh.seek(fb_off)
                    header = _read_exact_up_to(read_fh, 30)
                    if len(header) != 30 or header[:4] != b"PK\x03\x04":
                        return None, "read_failure", 0
                    flags, method = struct.unpack_from("<HH", header, 6)
                    compressed, uncompressed = struct.unpack_from("<II", header, 18)
                    name_len, extra_len = struct.unpack_from("<HH", header, 26)
                    if effective_limit is not None and fb_off + 30 + name_len > effective_limit:
                        return None, "read_failure", 0
                    expected_name = (
                        expected_lh_name
                        if expected_lh_name is not None
                        else actual_zip_name.encode("utf-8" if flags & 0x800 else "cp437")
                    )
                    if len(expected_name) != name_len or _read_exact_up_to(read_fh, name_len) != expected_name:
                        return None, "read_failure", 0
                    lh_dict = {
                        "file_name_length": name_len, "extra_field_length": extra_len,
                        "compression_method": method, "compressed_size": compressed,
                        "uncompressed_size": uncompressed,
                    }
                fb_fname_len = int(lh_dict["file_name_length"])
                fb_extra_len = int(lh_dict["extra_field_length"])
                fb_start = fb_off + 30 + fb_fname_len + fb_extra_len
                if min(fb_off, fb_fname_len, fb_extra_len) < 0 or (
                    effective_limit is not None and fb_start > effective_limit
                ):
                    return None, "read_failure", 0
                fb_l_comp = int(lh_dict["compressed_size"])
                fb_l_uncomp = int(lh_dict["uncompressed_size"])
                raw_cd_comp = int(cd_dict["compressed_size"])
                raw_cd_uncomp = int(cd_dict["uncompressed_size"])
                if min(fb_l_comp, fb_l_uncomp, raw_cd_comp, raw_cd_uncomp) < 0:
                    return None, "read_failure", 0
                if fb_l_comp == 0xFFFFFFFF or fb_l_uncomp == 0xFFFFFFFF:
                    read_fh.seek(fb_off + 30 + fb_fname_len)
                    fb_extra_bytes = _read_exact_up_to(read_fh, fb_extra_len)
                    if len(fb_extra_bytes) != fb_extra_len:
                        return None, "read_failure", 0
                    fb_resolved = _parse_zip64_lh_sizes(fb_extra_bytes, fb_l_comp, fb_l_uncomp)
                    if fb_resolved is not None:
                        fb_l_comp, fb_l_uncomp = fb_resolved
                fb_cd_comp = info.compress_size if raw_cd_comp == 0xFFFFFFFF else raw_cd_comp
                fb_cd_uncomp = info.file_size if raw_cd_uncomp == 0xFFFFFFFF else raw_cd_uncomp
                if fb_l_comp == 0 or fb_l_uncomp == 0:
                    fb_comp = fb_cd_comp
                    fb_uncomp = fb_cd_uncomp
                else:
                    fb_comp = fb_l_comp
                    fb_uncomp = fb_l_uncomp
                fb_method = int(lh_dict["compression_method"])
                # 与预检块同一口径：只有非 Android 按 STORED 读取时，声明的未压缩范围越界才提前拒读。
                if (
                    platform != "android"
                    and effective_limit is not None
                    and (fb_method == 0 or (fb_method != 8 and fb_comp == fb_uncomp))
                    and fb_start + fb_uncomp > effective_limit
                ):
                    return None, "read_failure", 0
                eff_lh_dict = dict(lh_dict)
                eff_lh_dict["compressed_size"] = fb_l_comp
                eff_lh_dict["uncompressed_size"] = fb_l_uncomp
                eff_cd_dict = dict(cd_dict)
                eff_cd_dict["relative_offset_of_local_file_header"] = fb_off
                eff_cd_dict["compressed_size"] = fb_cd_comp
                eff_cd_dict["uncompressed_size"] = fb_cd_uncomp
            except ApkInputChangedError:
                raise
            except (KeyError, ValueError, TypeError, OverflowError, OSError):
                return None, "read_failure", 0
            result_data: bytes | None = None
            result_reason: str | None = None
            with _measure_other_decoding(0) as work:
                try:
                    result_data, _ind = _bounded_extract_file_based_on_header_info(
                        read_fh,
                        eff_lh_dict,
                        eff_cd_dict,
                    )
                except ApkInputChangedError:
                    raise
                except ZipEntryTooLargeError as exc:
                    result_reason = (
                        "member_cap"
                        if exc.member_cap
                        else "decompression_budget"
                        if exc.resource_budget
                        else "actual_decompression_limit"
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Session fallback read failed (%s)", type(exc).__name__)
                    result_reason = "read_failure"
            if result_data is not None and result_reason is None:
                return _checked_return(result_data, work.bytes_used)
            return result_data, result_reason, work.bytes_used
        finally:
            _MEMBER_READ_CAP.reset(token)
    finally:
        if vstream is not None:
            vstream.verify_chunks(vstream.touched_chunks | (cd_chunks_holder or set()))


def _read_exact_up_to(stream: Any, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        part = stream.read(n - len(buf))
        if not part:
            break
        buf.extend(part)
    return bytes(buf)


def _verify_member_span_chunks(
    apk_path: str,
    zf: zipfile.ZipFile,
    file_path: str,
    chunk_hashes: list[bytes],
    file_size: int,
    expected_sha256: str,
    *,
    platform: str = "android",
    norm_index_holder: list[dict[str, zipfile.ZipInfo | None] | None] | None = None,
) -> tuple[bool, dict[str, Any] | None]:
    """Verify the 256 KiB chunk(s) spanning *file_path* and return (ok, span_receipt)."""
    from fxapk.core.apk import _open_shared_readonly
    from fxapk.core.bounded_io import is_symlink_or_reparse_stat
    from fxapk.core.integrity import sha256_file

    info, _ = _resolve_zip_member_info(
        zf, file_path, platform=platform, norm_index_holder=norm_index_holder
    )
    if info is None:
        return True, None
    lh_off = info.header_offset
    if lh_off < 0 or lh_off + 30 > file_size:
        return False, None
    try:
        st = os.lstat(apk_path)
        if is_symlink_or_reparse_stat(st) or not stat.S_ISREG(st.st_mode) or st.st_size != file_size:
            return False, None
        if (info.flag_bits & 0x08) and info.compress_size == 0 and info.file_size > 0:
            ok = sha256_file(apk_path) == expected_sha256
            return ok, None
        with _open_shared_readonly(apk_path, buffering=0) as check_fh:
            fst = os.fstat(check_fh.fileno())
            if not stat.S_ISREG(fst.st_mode) or fst.st_size != file_size:
                return False, None
            check_fh.seek(lh_off)
            lh = _read_exact_up_to(check_fh, 30)
            if len(lh) < 30 or lh[:4] != b"PK\x03\x04":
                return False, None
            l_flags, l_method = struct.unpack_from("<HH", lh, 6)
            l_comp, l_uncomp = struct.unpack_from("<II", lh, 18)
            fname_len, extra_len = struct.unpack_from("<HH", lh, 26)
            cd_comp, cd_uncomp = info.compress_size, info.file_size
            if l_comp == 0 or l_uncomp == 0:
                eff_comp, eff_uncomp = cd_comp, cd_uncomp
            else:
                eff_comp, eff_uncomp = l_comp, l_uncomp
            data_start = lh_off + 30 + fname_len + extra_len
            if data_start > file_size:
                return False, None
            if l_method == 0:
                span_len = max(eff_uncomp, eff_comp, l_uncomp, l_comp, cd_uncomp, cd_comp)
            elif l_method == 8:
                span_len = max(eff_comp, l_comp, cd_comp)
            else:
                span_len = max(eff_comp, eff_uncomp, l_comp, l_uncomp, cd_comp, cd_uncomp)
            if (
                ((info.flag_bits | l_flags) & 0x08)
                and span_len == 0
                and max(cd_uncomp, eff_uncomp, l_uncomp) > 0
            ):
                ok = sha256_file(apk_path) == expected_sha256
                return ok, None
            data_end = min(file_size, data_start + span_len)
            verify_end = max(data_start, data_end)
            if verify_end <= lh_off or verify_end > file_size:
                return False, None
            first_chunk = lh_off // _SESSION_CHUNK_BYTES
            last_chunk = (verify_end - 1) // _SESSION_CHUNK_BYTES
            if last_chunk >= len(chunk_hashes):
                return False, None
            for cidx in range(first_chunk, last_chunk + 1):
                chunk_start = cidx * _SESSION_CHUNK_BYTES
                expected_len = min(_SESSION_CHUNK_BYTES, file_size - chunk_start)
                check_fh.seek(chunk_start)
                raw_chunk = _read_exact_up_to(check_fh, expected_len)
                if len(raw_chunk) != expected_len:
                    return False, None
                if hashlib.sha256(raw_chunk).digest() != chunk_hashes[cidx]:
                    return False, None
            span_count = last_chunk - first_chunk + 1
            span_receipt: dict[str, Any] | None = None
            if span_count <= 256:
                span_receipt = {
                    "file_size": file_size,
                    "chunk_size": _SESSION_CHUNK_BYTES,
                    "first_chunk": first_chunk,
                    "hashes": [chunk_hashes[c].hex() for c in range(first_chunk, last_chunk + 1)],
                }
            return True, span_receipt
    except OSError:
        return False, None


def _run_session_worker(startup_path: str) -> int:
    # Isolate the JSON-lines protocol channel on a duplicated private FD and redirect OS fd 1
    # to fd 2 so direct C/OS fd-1 writes can never corrupt the parent's protocol stream.
    try:
        sys.stdout.flush()
    except OSError:
        logger.debug("Ignoring stdout flush error before session FD isolation")
    proto_fd = os.dup(1)
    os.dup2(2, 1)
    proto_out = os.fdopen(proto_fd, "wb", closefd=True)
    proto_in = sys.stdin.buffer
    try:
        return _run_session_worker_loop(startup_path, proto_in, proto_out)
    finally:
        try:
            proto_out.flush()
        except OSError:
            logger.debug("Ignoring proto_out flush error in session worker")
        try:
            os.dup2(proto_out.fileno(), 1)
        except OSError:
            logger.debug("Ignoring fd-1 restore error in session worker")
        try:
            proto_out.close()
        except OSError:
            logger.debug("Ignoring proto_out close error in session worker")


def _run_session_worker_loop(startup_path: str, proto_in: Any, proto_out: Any) -> int:
    with contextlib.redirect_stdout(sys.stderr):
        try:
            raw_cfg = Path(startup_path).read_bytes()
            if not raw_cfg or len(raw_cfg) > _REQUEST_MAX_BYTES:
                raise ValueError("parser_invalid_request")
            cfg = _loads(raw_cfg)
            req_base_keys = {
                "version",
                "apk_path",
                "expected_sha256",
                "declared_sizes_path",
                "temp_dir",
                "parser_limits",
            }
            raw_session_plat = cfg.get("platform", "android") if isinstance(cfg, dict) else None
            if (
                not isinstance(cfg, dict)
                or not (req_base_keys <= set(cfg) <= (req_base_keys | {"platform"}))
                or cfg.get("version") != IPC_VERSION
                or not isinstance(cfg.get("apk_path"), str)
                or not isinstance(cfg.get("expected_sha256"), str)
                or not isinstance(cfg.get("declared_sizes_path"), str)
                or not isinstance(cfg.get("temp_dir"), str)
                or not isinstance(raw_session_plat, str)
                or raw_session_plat not in {"android", "ios", "windows"}
            ):
                raise ValueError("parser_invalid_request")
            session_platform: str = raw_session_plat
            limits = _limits_from_request(cfg["parser_limits"])
            declared_raw = _loads(Path(cfg["declared_sizes_path"]).read_bytes())
            if not isinstance(declared_raw, dict) or any(
                not isinstance(k, str) or type(v) is not int or v < 0
                for k, v in declared_raw.items()
            ):
                raise ValueError("parser_invalid_request")
            declared_sizes: dict[str, int] = declared_raw
            apk_path: str = cfg["apk_path"]
            expected_sha256: str = cfg["expected_sha256"]
            temp_dir: str = cfg["temp_dir"]
        except Exception as exc:  # noqa: BLE001 - report startup validation failure explicitly
            _write_session_line(
                proto_out,
                {
                    "version": IPC_VERSION,
                    "kind": "error",
                    "reason": "parser_worker_failed",
                    "message": str(exc),
                },
            )
            return 0

        from fxapk.core.apk import ApkInputChangedError, _open_shared_readonly
        from fxapk.core.bounded_io import has_unsafe_link_in_chain, is_symlink_or_reparse_stat

        try:
            st = os.lstat(apk_path)
            if (
                is_symlink_or_reparse_stat(st)
                or has_unsafe_link_in_chain(Path(apk_path))
                or not stat.S_ISREG(st.st_mode)
            ):
                raise OSError("APK path is symlink or non-regular file")
            stat_sig = _stat_signature(st)
            fh = _open_shared_readonly(apk_path)
            try:
                fst_open = os.fstat(fh.fileno())
                if (
                    not stat.S_ISREG(fst_open.st_mode)
                    or is_symlink_or_reparse_stat(fst_open)
                    or fst_open.st_size != st.st_size
                    or (
                        (session_platform != "android" or st.st_ino != 0)
                        and (fst_open.st_dev, fst_open.st_ino) != (st.st_dev, st.st_ino)
                    )
                ):
                    raise OSError("APK identity changed on open")
            except OSError:
                fh.close()
                raise
        except OSError:
            _write_session_line(
                proto_out,
                {
                    "version": IPC_VERSION,
                    "kind": "error",
                    "reason": "parser_input_changed",
                    "message": "Parser session could not open APK input.",
                },
            )
            return 0

        try:
            hasher = hashlib.sha256()
            chunk_hashes: list[bytes] = []
            fh.seek(0)
            while True:
                chunk = _read_exact_up_to(fh, _SESSION_CHUNK_BYTES)
                if not chunk:
                    break
                hasher.update(chunk)
                chunk_hashes.append(hashlib.sha256(chunk).digest())
            file_size = fh.tell()
            digest = hasher.hexdigest()
            if file_size != st.st_size or not expected_sha256 or digest != expected_sha256:
                fh.close()
                _write_session_line(
                    proto_out,
                    {
                        "version": IPC_VERSION,
                        "kind": "error",
                        "reason": "parser_input_changed",
                        "message": "APK digest did not match expected snapshot digest.",
                    },
                )
                return 0
            st_after = os.lstat(apk_path)
            if (
                is_symlink_or_reparse_stat(st_after)
                or has_unsafe_link_in_chain(Path(apk_path))
                or _stat_signature(st_after) != stat_sig
                or st_after.st_size != file_size
            ):
                fh.close()
                _write_session_line(
                    proto_out,
                    {
                        "version": IPC_VERSION,
                        "kind": "error",
                        "reason": "parser_input_changed",
                        "message": "APK changed during session initialization.",
                    },
                )
                return 0
            init_vstream = _ChunkVerifiedBinaryStream(fh, chunk_hashes, file_size)
            zip_stream = (
                _open_zip_compat_stream(init_vstream, file_size, raw_fd=fh.fileno())
                if session_platform != "android"
                else init_vstream
            )
            if zip_stream is init_vstream:
                init_vstream.seek(0)
            zf = _open_verified_zip(zip_stream)
            cd_chunks_holder: set[int] = set(init_vstream.touched_chunks)
            init_vstream.verify_chunks(cd_chunks_holder)
            init_vstream._cache.clear()
            init_vstream._cache_order.clear()
        except ApkInputChangedError:
            fh.close()
            _write_session_line(
                proto_out,
                {
                    "version": IPC_VERSION,
                    "kind": "error",
                    "reason": "parser_input_changed",
                    "message": "APK changed during session initialization.",
                },
            )
            return 0
        except (OSError, zipfile.BadZipFile) as exc:
            fh.close()
            _write_session_line(
                proto_out,
                {
                    "version": IPC_VERSION,
                    "kind": "error",
                    "reason": "parser_worker_failed",
                    "message": str(exc),
                },
            )
            return 0

        zip_entry_holder: list[Any] = [None]
        norm_index_holder: list[dict[str, zipfile.ZipInfo | None] | None] = [None]
        limits_dict = limits.to_dict()
        try:
            _write_session_line(
                proto_out,
                {
                    "version": IPC_VERSION,
                    "kind": "ready",
                    "stat_sig": list(stat_sig),
                },
            )
            while True:
                raw_line = proto_in.readline(_SESSION_LINE_MAX_BYTES + 1)
                if not raw_line:
                    break
                if len(raw_line) > _SESSION_LINE_MAX_BYTES:
                    _write_session_line(
                        proto_out,
                        {
                            "version": IPC_VERSION,
                            "kind": "error",
                            "req_id": 0,
                            "reason": "parser_invalid_response",
                            "message": "Session request exceeded line limit.",
                            "decode_bytes": 0,
                        },
                    )
                    break
                req_id: int | None = None
                decode_bytes = 0
                data: bytes | None = None
                try:
                    req = _loads(raw_line)
                    if (
                        not isinstance(req, dict)
                        or type(req.get("version")) is not int
                        or req.get("version") != IPC_VERSION
                        or not isinstance(req.get("operation"), str)
                    ):
                        raise ValueError("parser_invalid_request")
                    op = req["operation"]
                    if op == "shutdown":
                        _write_session_line(proto_out, {"version": IPC_VERSION, "kind": "bye"})
                        break
                    if op != "read_file":
                        raise ValueError("parser_invalid_request")
                    req_id = req.get("req_id")
                    file_path = req.get("file_path")
                    max_bytes = req.get("max_bytes")
                    if (
                        set(req) != {"version", "operation", "req_id", "file_path", "max_bytes"}
                        or type(req_id) is not int
                        or req_id <= 0
                        or not isinstance(file_path, str)
                        or (max_bytes is not None and (type(max_bytes) is not int or max_bytes < 0))
                    ):
                        raise ValueError("parser_invalid_request")

                    span_ok_before, _ = _verify_member_span_chunks(
                        apk_path,
                        zf,
                        file_path,
                        chunk_hashes,
                        file_size,
                        expected_sha256,
                        platform=session_platform,
                        norm_index_holder=norm_index_holder,
                    )
                    if not _check_apk_fresh(
                        apk_path, stat_sig, expected_sha256
                    ) or not span_ok_before:
                        _write_session_line(
                            proto_out,
                            {
                                "version": IPC_VERSION,
                                "kind": "error",
                                "req_id": req_id,
                                "reason": "parser_input_changed",
                                "message": "APK input changed since session started.",
                                "decode_bytes": 0,
                            },
                        )
                        continue

                    from fxapk.core.apk import ApkInputChangedError

                    try:
                        data, failure_reason, decode_bytes = _session_extract_member(
                            zf,
                            zip_stream,
                            zip_entry_holder,
                            declared_sizes,
                            file_path,
                            max_bytes,
                            chunk_hashes=chunk_hashes,
                            file_size=file_size,
                            cd_chunks_holder=cd_chunks_holder,
                            platform=session_platform,
                            norm_index_holder=norm_index_holder,
                        )
                    except ApkInputChangedError:
                        data = None
                        _write_session_line(
                            proto_out,
                            {
                                "version": IPC_VERSION,
                                "kind": "error",
                                "req_id": req_id,
                                "reason": "parser_input_changed",
                                "message": "APK input changed during chunk-verified session extraction.",
                                "decode_bytes": decode_bytes,
                            },
                        )
                        continue

                    span_ok_after, span_receipt = _verify_member_span_chunks(
                        apk_path,
                        zf,
                        file_path,
                        chunk_hashes,
                        file_size,
                        expected_sha256,
                        platform=session_platform,
                        norm_index_holder=norm_index_holder,
                    )
                    if not _check_apk_fresh(
                        apk_path, stat_sig, expected_sha256
                    ) or not span_ok_after:
                        data = None
                        _write_session_line(
                            proto_out,
                            {
                                "version": IPC_VERSION,
                                "kind": "error",
                                "req_id": req_id,
                                "reason": "parser_input_changed",
                                "message": "APK input changed during session read.",
                                "decode_bytes": decode_bytes,
                            },
                        )
                        continue

                    if data is not None:
                        data_len = len(data)
                        if not _wire_output_budget_ok(data_len, limits.max_output_bytes):
                            data = None
                            _write_session_line(
                                proto_out,
                                {
                                    "version": IPC_VERSION,
                                    "kind": "error",
                                    "req_id": req_id,
                                    "reason": "parser_output_limit",
                                    "message": "Member exceeds parser output budget.",
                                    "decode_bytes": decode_bytes,
                                },
                            )
                            continue
                        fd, out_path = tempfile.mkstemp(prefix="m-", suffix=".bin", dir=temp_dir)
                        try:
                            with os.fdopen(fd, "wb") as out_fh:
                                out_fh.write(data)
                        except OSError:
                            try:
                                Path(out_path).unlink(missing_ok=True)
                            except OSError:
                                logger.debug("Ignoring temp file unlink error in session worker")
                            raise
                        finally:
                            data = None
                        out_name = os.path.basename(out_path)
                        reply_obj: dict[str, Any] = {
                            "version": IPC_VERSION,
                            "kind": "read_file",
                            "req_id": req_id,
                            "file_name": out_name,
                            "size": data_len,
                            "failure_reason": None,
                            "decode_bytes": decode_bytes,
                            "parser_limits": limits_dict,
                        }
                        if span_receipt is not None:
                            reply_obj["span"] = span_receipt
                        _write_session_line(proto_out, reply_obj)
                    else:
                        _write_session_line(
                            proto_out,
                            {
                                "version": IPC_VERSION,
                                "kind": "read_file",
                                "req_id": req_id,
                                "file_name": None,
                                "size": 0,
                                "failure_reason": failure_reason,
                                "decode_bytes": decode_bytes,
                                "parser_limits": limits_dict,
                            },
                        )
                except MemoryError:
                    data = None
                    _write_session_line(
                        proto_out,
                        {
                            "version": IPC_VERSION,
                            "kind": "error",
                            "req_id": req_id,
                            "reason": "parser_memory_limit",
                            "message": "Parser session worker raised MemoryError.",
                            "decode_bytes": decode_bytes,
                        },
                    )
                    return 1
                except Exception as exc:  # noqa: BLE001 - isolate per-request error
                    data = None
                    _write_session_line(
                        proto_out,
                        {
                            "version": IPC_VERSION,
                            "kind": "error",
                            "req_id": req_id,
                            "reason": "parser_worker_failed",
                            "message": str(exc),
                            "decode_bytes": decode_bytes,
                        },
                    )
                finally:
                    # Release payload eagerly so consecutive large member reads do not overlap in RAM.
                    data = None
        finally:
            try:
                zf.close()
            except OSError:
                logger.debug("Ignoring ZipFile close error in session worker")
            try:
                fh.close()
            except OSError:
                logger.debug("Ignoring APK stream close error in session worker")
    return 0


def _cleanup_session_resources(
    proc_holder: list[Any], temp_dir: tempfile.TemporaryDirectory[str]
) -> None:
    proc = proc_holder[0]
    proc_holder[0] = None
    if proc is not None:
        try:
            proc.kill_and_reap()
        except Exception:  # noqa: BLE001 - finalizer cleanup must not raise
            logger.debug("Ignoring process reap error in session finalizer", exc_info=True)
    try:
        temp_dir.cleanup()
    except OSError:
        logger.debug("Ignoring temp_dir cleanup error in session finalizer")


def _send_line_bounded(proc: Any, payload: bytes, timeout: float) -> str:
    """Call proc.send_line(payload) within *timeout* seconds ('ok' | 'timeout' | 'error')."""
    if timeout <= 0.0:
        return "timeout"
    outcome: list[str] = []

    def _writer() -> None:
        try:
            proc.send_line(payload)
            outcome.append("ok")
        except (OSError, ValueError):
            outcome.append("error")

    worker = threading.Thread(target=_writer, name="fxapk-session-send", daemon=True)
    worker.start()
    worker.join(timeout=timeout)
    if worker.is_alive():
        return "timeout"
    return outcome[0] if outcome else "error"


def _parse_member_span_receipt(raw: Any) -> tuple[int, int, int, tuple[bytes, ...]] | None:
    if raw is None:
        return None
    if (
        not isinstance(raw, dict)
        or set(raw) != {"file_size", "chunk_size", "first_chunk", "hashes"}
        or type(raw.get("file_size")) is not int
        or raw["file_size"] <= 0
        or type(raw.get("chunk_size")) is not int
        or raw["chunk_size"] != _SESSION_CHUNK_BYTES
        or type(raw.get("first_chunk")) is not int
        or raw["first_chunk"] < 0
        or not isinstance(raw.get("hashes"), list)
        or not raw["hashes"]
        or len(raw["hashes"]) > 256
    ):
        return None
    digests: list[bytes] = []
    for item in raw["hashes"]:
        if not isinstance(item, str) or _SPAN_HEX_RE.fullmatch(item) is None:
            return None
        digests.append(bytes.fromhex(item))
    return (raw["file_size"], raw["chunk_size"], raw["first_chunk"], tuple(digests))


class ParserReadSession:
    """Persistent Job-Object/process-group isolated worker for lazy member reads.

    At most one active session is allowed per Python process so nested execution
    respects the outer ``max_processes=4`` Job Object constraint.
    """

    def __init__(
        self,
        *,
        apk_path: str,
        expected_sha256: str,
        declared_sizes: dict[str, int],
        limits: ParserLimits,
        deadline: float | None = None,
        platform: str = "android",
    ) -> None:
        from fxapk.core.proctree import OwnedProcessSession, OwnedSessionError

        self._apk_path = apk_path
        self._expected_sha256 = expected_sha256
        self._limits = limits
        self._lock = threading.Lock()
        self._req_id = 0
        self._closed = False
        self._proc_holder: list[Any] = [None]
        self._proc: Any = None
        self._temp_dir: tempfile.TemporaryDirectory[str] | None = None
        self.stat_sig: tuple[int, int, int, int] | None = None
        self.startup_error_reason: str | None = None
        self.startup_diagnostic: str | None = None
        self.ownership_complete: bool = False
        self.termination_complete: bool | None = None
        self.last_cleanup_diagnostic: str | None = None
        self.last_member_span: tuple[int, int, int, tuple[bytes, ...]] | None = None
        self.stderr_limit_exceeded: bool = False
        self.output_drain_complete: bool | None = None

        effective_deadline = (
            deadline if deadline is not None else (time.monotonic() + limits.timeout_sec)
        )

        # Serialize startup across concurrent callers so peak live persistent workers never exceeds 1
        # (enforcing the outer max_processes=4 Windows Job Object constraint even during startup).
        with _SESSION_STARTUP_LOCK:
            if effective_deadline - time.monotonic() <= 0.0:
                self._closed = True
                self.startup_error_reason = "parser_timeout"
                return

            if not close_active_read_session():
                self._closed = True
                self.termination_complete = False
                self.last_cleanup_diagnostic = "worker_tree_unverified"
                self.startup_error_reason = "parser_worker_failed"
                self.startup_diagnostic = "worker_tree_unverified"
                return

            if effective_deadline - time.monotonic() <= 0.0:
                self._closed = True
                self.startup_error_reason = "parser_timeout"
                return

            base_dir = os.environ.get(_ENV_SESSION_TEMP_ROOT) or None
            if base_dir and not os.path.isdir(base_dir):
                base_dir = None
            self._temp_dir = tempfile.TemporaryDirectory(prefix="fxapk-session-", dir=base_dir)
            weakref.finalize(self, _cleanup_session_resources, self._proc_holder, self._temp_dir)

            try:
                temp_root = Path(self._temp_dir.name)
                declared_path = temp_root / "declared_sizes.json"
                declared_path.write_bytes(
                    json.dumps(
                        declared_sizes,
                        ensure_ascii=False,
                        allow_nan=False,
                        separators=(",", ":"),
                    ).encode("utf-8")
                )
                norm_plat = (platform.strip().lower() if isinstance(platform, str) else "") or "android"
                startup_payload: dict[str, Any] = {
                    "version": IPC_VERSION,
                    "apk_path": apk_path,
                    "expected_sha256": expected_sha256,
                    "declared_sizes_path": str(declared_path),
                    "temp_dir": str(temp_root),
                    "parser_limits": limits.to_dict(),
                }
                if norm_plat != "android":
                    startup_payload["platform"] = norm_plat
                startup_path = temp_root / "startup.json"
                startup_path.write_bytes(
                    json.dumps(
                        startup_payload,
                        ensure_ascii=False,
                        allow_nan=False,
                        separators=(",", ":"),
                    ).encode("utf-8")
                )
                proc = OwnedProcessSession.start(
                    [sys.executable, "-m", "fxapk.core.parser_worker", "--session", str(startup_path)],
                    memory_bytes=limits.memory_bytes,
                    max_processes=2,
                    max_line_bytes=_SESSION_LINE_MAX_BYTES,
                    max_stderr_bytes=limits.max_stderr_bytes,
                )
            except OwnedSessionError as exc:
                self._closed = True
                self._temp_dir.cleanup()
                self.startup_error_reason = (
                    "parser_memory_limit_unavailable"
                    if exc.reason_code == "memory_limit_unavailable"
                    else "parser_worker_failed"
                )
                if exc.reason_code in ("job_assignment_failed", "exit_tracking_unavailable"):
                    self.startup_diagnostic = "worker_tree_unverified"
                return
            except (OSError, TypeError, ValueError):
                self._closed = True
                self._temp_dir.cleanup()
                self.startup_error_reason = "parser_worker_failed"
                return

            self._proc = proc
            self._proc_holder[0] = proc
            self.ownership_complete = bool(getattr(proc, "ownership_complete", False))
            if not self.ownership_complete:
                self.kill_and_reap()
                self.startup_error_reason = "parser_worker_failed"
                self.startup_diagnostic = "worker_tree_unverified"
                return

            # Wait for ready handshake within the shared monotonic deadline.
            rem_ready = max(0.0, effective_deadline - time.monotonic())
            kind, line = proc.recv_line(timeout=rem_ready)
            if kind == "timeout":
                terminated = self.kill_and_reap()
                if not terminated:
                    self.startup_error_reason = "parser_worker_failed"
                    self.startup_diagnostic = "worker_tree_unverified"
                else:
                    self.startup_error_reason = "parser_timeout"
                return
            if kind in ("oversize", "stderr_oversize"):
                terminated = self.kill_and_reap()
                if not terminated:
                    self.startup_error_reason = "parser_worker_failed"
                    self.startup_diagnostic = "worker_tree_unverified"
                else:
                    self.startup_error_reason = "parser_output_limit"
                return
            if kind != "line" or line is None:
                oom = proc.detect_oom()
                terminated = self.kill_and_reap()
                if not terminated:
                    self.startup_error_reason = "parser_worker_failed"
                    self.startup_diagnostic = "worker_tree_unverified"
                else:
                    self.startup_error_reason = "parser_memory_limit" if oom else "parser_crashed"
                return
            sync_fn = getattr(proc, "sync_stderr", None)
            if callable(sync_fn):
                sync_fn()
            if getattr(proc, "stderr_limit_exceeded", False):
                terminated = self.kill_and_reap()
                if not terminated:
                    self.startup_error_reason = "parser_worker_failed"
                    self.startup_diagnostic = "worker_tree_unverified"
                else:
                    self.startup_error_reason = "parser_output_limit"
                return
            try:
                msg = _loads(line)
            except (json.JSONDecodeError, UnicodeDecodeError, ValueError, RecursionError):
                terminated = self.kill_and_reap()
                self.startup_error_reason = (
                    "parser_worker_failed" if not terminated else "parser_invalid_response"
                )
                if not terminated:
                    self.startup_diagnostic = "worker_tree_unverified"
                return
            if not isinstance(msg, dict) or msg.get("version") != IPC_VERSION:
                terminated = self.kill_and_reap()
                self.startup_error_reason = (
                    "parser_worker_failed" if not terminated else "parser_invalid_response"
                )
                if not terminated:
                    self.startup_diagnostic = "worker_tree_unverified"
                return
            if msg.get("kind") == "error":
                reason = msg.get("reason")
                terminated = self.kill_and_reap()
                if not terminated:
                    self.startup_error_reason = "parser_worker_failed"
                    self.startup_diagnostic = "worker_tree_unverified"
                    return
                self.startup_error_reason = (
                    reason
                    if reason
                    in {
                        "parser_input_changed",
                        "parser_memory_limit",
                        "parser_invalid_response",
                        "parser_output_limit",
                    }
                    else "parser_worker_failed"
                )
                return
            raw_sig = msg.get("stat_sig")
            if (
                msg.get("kind") != "ready"
                or not isinstance(raw_sig, list)
                or len(raw_sig) != 4
                or any(type(v) is not int for v in raw_sig)
            ):
                terminated = self.kill_and_reap()
                self.startup_error_reason = (
                    "parser_worker_failed" if not terminated else "parser_invalid_response"
                )
                if not terminated:
                    self.startup_diagnostic = "worker_tree_unverified"
                return
            self.stat_sig = (raw_sig[0], raw_sig[1], raw_sig[2], raw_sig[3])
            with _ACTIVE_SESSION_LOCK:
                global _ACTIVE_SESSION
                if not self._closed:
                    _ACTIVE_SESSION = self

    @property
    def closed(self) -> bool:
        return self._closed

    def is_alive(self) -> bool:
        return not self._closed and self._proc is not None and self._proc.is_alive()

    def read_file(
        self,
        file_path: str,
        *,
        max_bytes: int | None = None,
        deadline: float | None = None,
    ) -> tuple[bytes | None, str | None, str | None, int]:
        with self._lock:
            self.last_member_span = None
            if self.startup_error_reason is not None:
                return None, self.startup_error_reason, self.startup_diagnostic, 0
            if not self.is_alive():
                return None, "parser_crashed", None, 0
            if getattr(self._proc, "stderr_limit_exceeded", False):
                terminated = self._kill_locked()
                if not terminated:
                    return None, "parser_worker_failed", "worker_tree_unverified", 0
                return None, "parser_output_limit", None, 0
            effective_deadline = (
                deadline
                if deadline is not None
                else (time.monotonic() + self._limits.timeout_sec)
            )
            rem_send = effective_deadline - time.monotonic()
            if rem_send <= 0.0:
                terminated = self._kill_locked()
                if not terminated:
                    return None, "parser_worker_failed", "worker_tree_unverified", 0
                return None, "parser_timeout", None, 0
            self._req_id += 1
            req_id = self._req_id
            payload = (
                json.dumps(
                    {
                        "version": IPC_VERSION,
                        "operation": "read_file",
                        "req_id": req_id,
                        "file_path": file_path,
                        "max_bytes": max_bytes,
                    },
                    ensure_ascii=False,
                    allow_nan=False,
                    separators=(",", ":"),
                )
                + "\n"
            ).encode("utf-8")
            send_status = _send_line_bounded(self._proc, payload, rem_send)
            if send_status == "timeout":
                terminated = self._kill_locked()
                if not terminated:
                    return None, "parser_worker_failed", "worker_tree_unverified", 0
                return None, "parser_timeout", None, 0
            if send_status != "ok":
                oom = self._proc.detect_oom()
                terminated = self._kill_locked()
                if not terminated:
                    return None, "parser_worker_failed", "worker_tree_unverified", 0
                return None, "parser_memory_limit" if oom else "parser_crashed", None, 0

            rem_recv = max(0.0, effective_deadline - time.monotonic())
            kind, line = self._proc.recv_line(timeout=rem_recv)
            if kind == "timeout":
                terminated = self._kill_locked()
                if not terminated:
                    return None, "parser_worker_failed", "worker_tree_unverified", 0
                return None, "parser_timeout", None, 0
            if kind in ("oversize", "stderr_oversize"):
                terminated = self._kill_locked()
                if not terminated:
                    return None, "parser_worker_failed", "worker_tree_unverified", 0
                return None, "parser_output_limit", None, 0
            if kind != "line" or line is None:
                oom = self._proc.detect_oom()
                terminated = self._kill_locked()
                if not terminated:
                    return None, "parser_worker_failed", "worker_tree_unverified", 0
                return None, "parser_memory_limit" if oom else "parser_crashed", None, 0
            sync_fn = getattr(self._proc, "sync_stderr", None)
            if callable(sync_fn):
                sync_fn()
            if getattr(self._proc, "stderr_limit_exceeded", False):
                terminated = self._kill_locked()
                if not terminated:
                    return None, "parser_worker_failed", "worker_tree_unverified", 0
                return None, "parser_output_limit", None, 0

            try:
                resp = _loads(line)
            except (json.JSONDecodeError, UnicodeDecodeError, ValueError, RecursionError):
                terminated = self._kill_locked()
                if not terminated:
                    return None, "parser_worker_failed", "worker_tree_unverified", 0
                return None, "parser_invalid_response", None, 0

            if (
                not isinstance(resp, dict)
                or type(resp.get("version")) is not int
                or resp.get("version") != IPC_VERSION
                or not isinstance(resp.get("kind"), str)
            ):
                terminated = self._kill_locked()
                if not terminated:
                    return None, "parser_worker_failed", "worker_tree_unverified", 0
                return None, "parser_invalid_response", None, 0

            if resp["kind"] == "error":
                allowed_err_keys = {"version", "kind", "req_id", "reason", "message", "decode_bytes"}
                required_err_keys = {"version", "kind", "req_id", "reason", "message"}
                resp_keys = set(resp)
                err_req_id = resp.get("req_id")
                err_decode = resp.get("decode_bytes", 0)
                if (
                    not (required_err_keys <= resp_keys <= allowed_err_keys)
                    or type(err_req_id) is not int
                    or err_req_id != req_id
                    or type(err_decode) is not int
                    or err_decode < 0
                    or not isinstance(resp.get("reason"), str)
                    or not isinstance(resp.get("message"), str)
                ):
                    terminated = self._kill_locked()
                    if not terminated:
                        return None, "parser_worker_failed", "worker_tree_unverified", 0
                    return None, "parser_invalid_response", None, 0
                reason = resp["reason"]
                if reason == "parser_output_limit":
                    return None, "parser_output_limit", None, err_decode
                if reason == "parser_input_changed":
                    terminated = self._close_locked()
                    if not terminated:
                        return None, "parser_worker_failed", "worker_tree_unverified", err_decode
                    return None, "parser_input_changed", None, err_decode
                if reason == "parser_memory_limit":
                    terminated = self._kill_locked()
                    if not terminated:
                        return None, "parser_worker_failed", "worker_tree_unverified", err_decode
                    return None, "parser_memory_limit", None, err_decode
                terminated = self._kill_locked()
                diag = "worker_tree_unverified" if not terminated else None
                return None, "parser_worker_failed", diag, err_decode

            required_keys = {
                "version",
                "kind",
                "req_id",
                "file_name",
                "size",
                "failure_reason",
                "decode_bytes",
                "parser_limits",
            }
            resp_keys = set(resp)
            if (
                resp["kind"] != "read_file"
                or not (required_keys <= resp_keys <= (required_keys | {"span"}))
                or resp["req_id"] != req_id
                or resp["parser_limits"] != self._limits.to_dict()
            ):
                terminated = self._kill_locked()
                if not terminated:
                    return None, "parser_worker_failed", "worker_tree_unverified", 0
                return None, "parser_invalid_response", None, 0

            decode_bytes = resp["decode_bytes"]
            size = resp["size"]
            file_name = resp["file_name"]
            failure_reason = resp["failure_reason"]
            if (
                type(decode_bytes) is not int
                or decode_bytes < 0
                or type(size) is not int
                or size < 0
                or (failure_reason is not None and not isinstance(failure_reason, str))
                or (file_name is not None and failure_reason is not None)
            ):
                terminated = self._kill_locked()
                if not terminated:
                    return None, "parser_worker_failed", "worker_tree_unverified", 0
                return None, "parser_invalid_response", None, 0

            if file_name is None:
                return None, failure_reason or "unavailable_context", None, decode_bytes

            parsed_span: tuple[int, int, int, tuple[bytes, ...]] | None = None
            if "span" in resp:
                parsed_span = _parse_member_span_receipt(resp["span"])
                if parsed_span is None:
                    terminated = self._kill_locked()
                    if not terminated:
                        return None, "parser_worker_failed", "worker_tree_unverified", 0
                    return None, "parser_invalid_response", None, 0

            if (
                not isinstance(file_name, str)
                or _SESSION_MEMBER_FILE_RE.fullmatch(file_name) is None
                or not _wire_output_budget_ok(size, self._limits.max_output_bytes)
            ):
                terminated = self._kill_locked()
                if not terminated:
                    return None, "parser_worker_failed", "worker_tree_unverified", 0
                return None, "parser_invalid_response", None, 0

            from fxapk.core.bounded_io import is_symlink_or_reparse_stat

            out_temp_dir = self._temp_dir
            if out_temp_dir is None:
                terminated = self._kill_locked()
                if not terminated:
                    return None, "parser_worker_failed", "worker_tree_unverified", 0
                return None, "parser_invalid_response", None, 0
            out_path = Path(out_temp_dir.name) / file_name
            try:
                st = os.lstat(out_path)
                if (
                    is_symlink_or_reparse_stat(st)
                    or not stat.S_ISREG(st.st_mode)
                    or st.st_size != size
                    or not _wire_output_budget_ok(st.st_size, self._limits.max_output_bytes)
                ):
                    terminated = self._kill_locked()
                    if not terminated:
                        return None, "parser_worker_failed", "worker_tree_unverified", 0
                    return None, "parser_invalid_response", None, 0
                open_flags = (
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_BINARY", 0)
                )
                fd = os.open(str(out_path), open_flags)
                fd_owned = True
                try:
                    fst = os.fstat(fd)
                    if not stat.S_ISREG(fst.st_mode) or fst.st_size != size:
                        terminated = self._kill_locked()
                        if not terminated:
                            return None, "parser_worker_failed", "worker_tree_unverified", 0
                        return None, "parser_invalid_response", None, 0
                    out_fh = os.fdopen(fd, "rb")
                    fd_owned = False
                    with out_fh:
                        data = out_fh.read(size + 1)
                finally:
                    if fd_owned:
                        try:
                            os.close(fd)
                        except OSError:
                            logger.debug("Ignoring fd close error on session read")
            except OSError:
                terminated = self._kill_locked()
                if not terminated:
                    return None, "parser_worker_failed", "worker_tree_unverified", 0
                return None, "parser_invalid_response", None, 0
            finally:
                try:
                    out_path.unlink(missing_ok=True)
                except OSError:
                    logger.debug("Ignoring session member temp file unlink error")

            if len(data) != size or not _wire_output_budget_ok(
                len(data), self._limits.max_output_bytes
            ):
                terminated = self._kill_locked()
                if not terminated:
                    return None, "parser_worker_failed", "worker_tree_unverified", 0
                return None, "parser_invalid_response", None, 0
            self.last_member_span = parsed_span
            return data, None, None, decode_bytes

    def _unregister(self) -> None:
        with _ACTIVE_SESSION_LOCK:
            global _ACTIVE_SESSION
            if _ACTIVE_SESSION is self:
                _ACTIVE_SESSION = None

    def _close_locked(self) -> bool:
        if self._closed:
            return self.termination_complete is not False
        self._closed = True
        self._unregister()
        proc = self._proc
        self._proc = None
        self._proc_holder[0] = None
        terminated = True
        if proc is not None:
            shutdown_status = _send_line_bounded(
                proc, b'{"version":1,"operation":"shutdown"}\n', 0.5
            )
            if shutdown_status == "timeout":
                terminated = bool(proc.kill_and_reap())
            else:
                terminated = bool(proc.close_graceful(timeout=1.5))
            if hasattr(proc, "termination_complete") and not proc.termination_complete:
                terminated = False
            self.stderr_limit_exceeded = bool(getattr(proc, "stderr_limit_exceeded", False))
            self.output_drain_complete = getattr(proc, "output_drain_complete", None)
        self.termination_complete = terminated
        if not terminated:
            self.last_cleanup_diagnostic = "worker_tree_unverified"
            logger.warning("isolated parser session close unverified (worker_tree_unverified)")
        temp_dir = getattr(self, "_temp_dir", None)
        if temp_dir is not None:
            try:
                temp_dir.cleanup()
            except OSError:
                logger.debug("Ignoring temp_dir cleanup error on session close")
        return terminated

    def _kill_locked(self) -> bool:
        if self._closed:
            return self.termination_complete is not False
        self._closed = True
        self._unregister()
        proc = self._proc
        self._proc = None
        self._proc_holder[0] = None
        terminated = True
        if proc is not None:
            terminated = bool(proc.kill_and_reap())
            if hasattr(proc, "termination_complete") and not proc.termination_complete:
                terminated = False
            self.stderr_limit_exceeded = bool(getattr(proc, "stderr_limit_exceeded", False))
            self.output_drain_complete = getattr(proc, "output_drain_complete", None)
        self.termination_complete = terminated
        if not terminated:
            self.last_cleanup_diagnostic = "worker_tree_unverified"
            logger.warning("isolated parser session kill unverified (worker_tree_unverified)")
        temp_dir = getattr(self, "_temp_dir", None)
        if temp_dir is not None:
            try:
                temp_dir.cleanup()
            except OSError:
                logger.debug("Ignoring temp_dir cleanup error on session kill")
        return terminated

    def close(self) -> bool:
        with self._lock:
            return self._close_locked()

    def kill_and_reap(self) -> bool:
        with self._lock:
            return self._kill_locked()


def close_active_read_session() -> bool:
    """Close the process-global active ParserReadSession; returns whether cleanup was verified."""
    with _ACTIVE_SESSION_LOCK:
        global _ACTIVE_SESSION
        active = _ACTIVE_SESSION
        _ACTIVE_SESSION = None
    if active is not None:
        return active.close()
    return True


atexit.register(close_active_read_session)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) == 2 and args[0] == "--session":
        return _run_session_worker(args[1])
    if len(args) != 1:
        return 2
    try:
        request = _read_request(args[0])
        response_path = (
            request.get("response_path") if request.get("operation") == "load" else None
        )
        with contextlib.redirect_stdout(sys.stderr):
            response = _handle_request(request)
        if (
            isinstance(response_path, str)
            and response_path
            and isinstance(response, dict)
            and response.get("kind") == "snapshot"
        ):
            req_limits = _limits_from_request(request.get("parser_limits"))
            try:
                with open(response_path, "wb") as out_fh:
                    writer = _BoundedUtf8Writer(out_fh, req_limits.max_output_bytes)
                    json.dump(
                        response,
                        writer,
                        ensure_ascii=False,
                        allow_nan=False,
                        separators=(",", ":"),
                    )
            except _ResponseOutputLimitError:
                try:
                    Path(response_path).unlink(missing_ok=True)
                except OSError:
                    logger.debug("Ignoring oversized response_path unlink error")
                del response
                gc.collect()
                encoded = json.dumps(
                    {
                        "version": IPC_VERSION,
                        "kind": "error",
                        "reason": "parser_output_limit",
                        "message": "Parser worker snapshot exceeded max_output_bytes.",
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
            else:
                del response
                gc.collect()
                encoded = json.dumps(
                    {"version": IPC_VERSION, "kind": "file_ref"},
                    separators=(",", ":"),
                ).encode("utf-8")
        else:
            encoded = json.dumps(
                response, ensure_ascii=False, allow_nan=False, separators=(",", ":")
            ).encode("utf-8")
    except MemoryError:
        encoded = json.dumps({
            "version": IPC_VERSION,
            "kind": "error",
            "reason": "parser_memory_limit",
            "message": "Parser worker raised MemoryError.",
        }, separators=(",", ":")).encode("utf-8")
    except Exception as exc:  # noqa: BLE001 - child errors cross the IPC as a stable failure
        from fxapk.core.sample_loader import SampleBackendUnavailableError

        if isinstance(exc, SampleBackendUnavailableError):
            reason = "sample_backend_unavailable"
            message = exc.sample_kind
        else:
            message = str(exc)
            reason = "parser_invalid_response" if message.startswith("parser_invalid_response") else (
                "parser_worker_failed"
            )
        encoded = json.dumps({
            "version": IPC_VERSION,
            "kind": "error",
            "reason": reason,
            "message": message,
        }, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
