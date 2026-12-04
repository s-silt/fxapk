"""Offline PCAP/HAR decoding in an owned, bounded child process.

The child runs the same pure decoders as the in-process path and writes one
canonical JSON envelope. The parent accepts it only after ``run_owned`` proves
the tree was owned, terminated, memory-limited and fully drained, then rebuilds
the value and re-encodes it: a round trip that does not reproduce the child's
bytes is rejected. Nothing here touches the network.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import sys
import tempfile
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
# _pcap_wire imported lazily inside the child compute path: the fixed worker
# bootstrap resolves fxapk from the trusted root, and this module is already
# in the package, so no extra sys.path or network access is involved.
from typing import TYPE_CHECKING, Any

from fxapk.core.proctree import OwnedRun, run_owned

if TYPE_CHECKING:
    from fxapk.core.webctx import WebBodyInput
    from fxapk.dynamic.pcap_ingest import PcapSummary

SCHEMA_VERSION = 1
KINDS = ("pcap", "har")
_REQUEST_MAX_BYTES = 1024 * 1024
_OUTPUT_UNVERIFIED_CODES = ("output_drain_unverified", "output_read_failed")
_TREE_FAILURE_CODES = frozenset({"survivors_after_kill", "internal_error", "spawn_failed"})


def _windows_venv_launcher() -> bool:
    """True when ``sys.executable`` is a venv redirector (stdlib/uv) that spawns the base interpreter."""
    base = getattr(sys, "_base_executable", None) or sys.executable
    if sys.prefix == sys.base_prefix:
        return False
    return os.path.normcase(os.path.abspath(base)) != os.path.normcase(os.path.abspath(sys.executable))


def default_max_processes() -> int:
    """Exact owned-tree size: worker (+ Windows Job gate) (+ Windows venv launcher -> base interpreter).

    The worker itself never spawns; any extra process still fails with the Job/rlimit cap.
    """
    if sys.platform != "win32":
        return 2
    return 3 if _windows_venv_launcher() else 2


@dataclass(frozen=True)
class IngestLimits:
    timeout_sec: float = 300.0
    memory_bytes: int = 2 * 1024 * 1024 * 1024
    max_processes: int = field(default_factory=default_max_processes)
    max_stdout_bytes: int = 128 * 1024 * 1024
    max_stderr_bytes: int = 64 * 1024
    max_input_bytes: int = 256 * 1024 * 1024

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HarDecode:
    """HAR coverage meta, derived body inputs, and collector endpoints rebuilt by the parent."""

    meta: dict[str, Any]
    bodies: tuple[WebBodyInput, ...]
    error: str | None = None
    endpoints: tuple = ()


@dataclass(frozen=True)
class IsolatedOutcome:
    #: ``PcapSummary`` / ``HarDecode`` on success, else ``None``.
    value: Any
    #: Canonical result bytes, identical to ``encode_result`` of the in-process value.
    result_bytes: bytes | None
    receipt: dict[str, Any]


def _backend() -> tuple[str, str]:
    if sys.platform == "win32":
        return "windows_job_object", "job_memory"
    if sys.platform == "darwin":
        return "posix_process_group", "unavailable"
    if sys.platform.startswith("linux"):
        return "posix_process_group_rlimit_as", "address_space"
    return "posix_process_group", "platform_dependent"


def build_receipt(
    kind: str,
    limits: IngestLimits,
    *,
    reason: str | None,
    run: OwnedRun | None = None,
) -> dict[str, Any]:
    backend, scope = _backend()
    ok = reason is None
    receipt: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": kind,
        "status": "ok" if ok else "failed",
        "isolation": "enforced" if ok else "not_enforced",
        "backend": backend,
        "platform": sys.platform,
        "memory_limit_scope": scope,
        "memory_limit_enforced": bool(run and run.memory_limit_enforced),
        "ownership_complete": bool(run and run.ownership_complete),
        "termination_complete": bool(run and run.termination_complete),
        "forced_tree_kill": bool(run and run.forced_tree_kill),
        "output_verified": ok,
        "reason": reason,
        "policy": limits.to_dict(),
    }
    if not ok:
        receipt["blocked_claims"] = ["isolated_ingest_output"]
    return receipt


def _fail_reason(run: OwnedRun) -> str | None:
    codes = set(run.reason_codes)
    if run.timed_out or "timeout" in codes:
        return "timeout"
    if "output_limit" in codes:
        return "output_limit"
    if "memory_limit_unavailable" in codes:
        return "memory_limit_unavailable"
    # A clean exit cannot vouch for bytes whose drain or read was not verified.
    for code in _OUTPUT_UNVERIFIED_CODES:
        if code in codes:
            return code
    if (
        not run.ownership_complete
        or not run.termination_complete
        or run.forced_tree_kill
        or codes & _TREE_FAILURE_CODES
    ):
        return "worker_tree_unverified"
    if not run.memory_limit_enforced:
        return "memory_limit_unavailable"
    if run.returncode != 0:
        return "worker_failed"
    return None


# ---------------------------------------------------------------------------
# Canonical encoding (shared by child, parent and in-process parity checks)
# ---------------------------------------------------------------------------


def _checked_text(value: Any, max_len: int = 65536) -> str:
    """Untrusted JSON str. ``ensure_ascii`` escaping round-trips any str losslessly, so only type/size are checked."""
    if not isinstance(value, str) or len(value) > max_len:
        raise ValueError("invalid_output")
    return value

def _checked_float(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("invalid_output")
    return float(value)

def _checked_int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("invalid_output")
    return int(value)

def _checked_bool(value: Any) -> bool:
    if not isinstance(value, bool):
        raise ValueError("invalid_output")
    return bool(value)

def _checked_opt_float(value: Any) -> float | None:
    if value is None:
        return None
    return _checked_float(value)

def _checked_opt_text(value: Any) -> str | None:
    if value is None:
        return None
    return _checked_text(value)

def _validated_meta(value: Any) -> dict:
    """HAR coverage meta: keys must be strings; every string member is size-bounded."""
    if not isinstance(value, dict):
        raise ValueError("invalid_output")
    def walk(node: Any) -> None:
        if isinstance(node, str):
            _checked_text(node)
        elif isinstance(node, dict):
            for key, item in node.items():
                _checked_text(key)
                walk(item)
        elif isinstance(node, list):
            for item in node:
                walk(item)
    walk(value)
    return dict(value)

def _dumps(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False,
    ).encode("ascii")


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON constant: {value}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _loads(data: bytes) -> Any:
    return json.loads(data, parse_constant=_reject_constant, object_pairs_hook=_reject_duplicate_keys)

_EVIDENCE_KEYS = frozenset({
    "source", "location", "snippet", "observed_at", "scope", "provenance", "locator",
    "structure_status", "reference_status", "reachability", "suspicions",
})
_ENDPOINT_KEYS = frozenset({
    "value", "kind", "is_cleartext", "is_private", "is_suspicious", "enrichment", "evidences",
})


def _har_endpoints_doc(endpoints: Any) -> list[dict[str, Any]]:
    """Ordered and complete: every ``Endpoint``/``Evidence`` field, duplicates preserved."""
    return [
        {
            "value": endpoint.value, "kind": endpoint.kind, "is_cleartext": endpoint.is_cleartext,
            "is_private": endpoint.is_private, "is_suspicious": endpoint.is_suspicious,
            "enrichment": endpoint.enrichment,
            "evidences": [
                {
                    "source": evidence.source, "location": evidence.location,
                    "snippet": evidence.snippet, "observed_at": evidence.observed_at,
                    "scope": evidence.scope.value, "provenance": evidence.provenance,
                    "locator": evidence.locator, "structure_status": evidence.structure_status,
                    "reference_status": evidence.reference_status,
                    "reachability": evidence.reachability, "suspicions": evidence.suspicions,
                }
                for evidence in endpoint.evidences
            ],
        }
        for endpoint in endpoints
    ]

def _har_endpoint_from_doc(doc: object) -> Any:
    from fxapk.core.models import Endpoint, Evidence, EvidenceScope

    if not isinstance(doc, dict) or set(doc) != _ENDPOINT_KEYS or not isinstance(doc["evidences"], list):
        raise ValueError("invalid_output")
    evidences = []
    for item in doc["evidences"]:
        if not isinstance(item, dict) or set(item) != _EVIDENCE_KEYS:
            raise ValueError("invalid_output")
        suspicions = item["suspicions"]
        if not isinstance(suspicions, list):
            raise ValueError("invalid_output")
        evidences.append(Evidence(
            source=_checked_text(item["source"]), location=_checked_text(item["location"]),
            snippet=_checked_text(item["snippet"]), observed_at=_checked_opt_float(item["observed_at"]),
            scope=EvidenceScope(_checked_text(item["scope"])),
            provenance=_validated_meta(item["provenance"]), locator=_validated_meta(item["locator"]),
            structure_status=_checked_text(item["structure_status"]),
            reference_status=_checked_text(item["reference_status"]),
            reachability=_checked_text(item["reachability"]),
            suspicions=[_validated_meta(entry) for entry in suspicions],
        ))
    return Endpoint(
        value=_checked_text(doc["value"]), kind=_checked_text(doc["kind"]),
        is_cleartext=_checked_bool(doc["is_cleartext"]), is_private=_checked_bool(doc["is_private"]),
        is_suspicious=_checked_bool(doc["is_suspicious"]), enrichment=_validated_meta(doc["enrichment"]),
        evidences=evidences,
    )


def _flow_set_fields() -> frozenset[str]:
    from fxapk.dynamic.pcap_ingest import Flow

    return frozenset(f.name for f in fields(Flow) if str(f.type).startswith("set"))


def _pcap_doc(summary: PcapSummary) -> dict[str, Any]:
    return {
        "flows": [
            {f.name: sorted(v) if isinstance(v := getattr(flow, f.name), set) else v for f in fields(flow)}
            for flow in summary.flows
        ],
        "dns_queries": sorted(summary.dns_queries),
        "dns_records": [asdict(record) for record in summary.dns_records],
        "parse_status": summary.parse_status,
        "error": summary.error,
    }


def _checked_flow_shape_lengths(value: object) -> list[tuple[float, int]]:
    if not isinstance(value, list) or len(value) > 32:
        raise ValueError("invalid_output")
    checked: list[tuple[float, int]] = []
    for item in value:
        if not isinstance(item, list) or len(item) != 2:
            raise ValueError("invalid_output")
        timestamp, length = item
        if (
            not isinstance(timestamp, (int, float)) or isinstance(timestamp, bool)
            or not 0 <= timestamp <= 2**64
            or not isinstance(length, int) or isinstance(length, bool)
            or not 1 <= length <= 65535
        ):
            raise ValueError("invalid_output")
        checked.append((float(timestamp), length))
    return checked


def _pcap_from_doc(doc: object) -> PcapSummary:
    from fxapk.dynamic.pcap_ingest import DnsRecord, Flow, PcapSummary

    if not isinstance(doc, dict) or set(doc) != {"flows", "dns_queries", "dns_records", "parse_status", "error"}:
        raise ValueError("invalid_output")
    flows, queries, records = doc["flows"], doc["dns_queries"], doc["dns_records"]
    if not isinstance(flows, list) or not isinstance(queries, list) or not isinstance(records, list):
        raise ValueError("invalid_output")
    set_fields = _flow_set_fields()
    rebuilt: list[Flow] = []
    shape_flow_count = 0
    for item in flows:
        if not isinstance(item, dict):
            raise ValueError("invalid_output")
        values = {}
        for key, value in item.items():
            if key in set_fields:
                if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                    raise ValueError("invalid_output")
                value = set(value)
            elif key == "flow_shape_lengths":
                value = _checked_flow_shape_lengths(value)
                if value:
                    shape_flow_count += 1
                    if shape_flow_count > 256:
                        raise ValueError("invalid_output")
            values[key] = value
        rebuilt.append(Flow(**values))
    if any(not isinstance(item, dict) for item in records) or not all(isinstance(q, str) for q in queries):
        raise ValueError("invalid_output")
    return PcapSummary(
        flows=rebuilt,
        dns_queries=set(queries),
        dns_records=[DnsRecord(**item) for item in records],
        parse_status=doc["parse_status"],
        error=doc["error"],
    )


def _har_doc(decoded: HarDecode) -> dict[str, Any]:
    import base64

    return {
        "meta": decoded.meta,
        "error": decoded.error,
        "endpoints": _har_endpoints_doc(decoded.endpoints),
        "bodies": [
            {
                "location": body.location,
                "data_b64": base64.b64encode(body.data).decode("ascii"),
                "source_file": body.source_file,
                "source_sha256": body.source_sha256,
                "entry_ref": body.entry_ref,
                "body_sha256": body.body_sha256,
                "body_truncated": body.body_truncated,
            }
            for body in decoded.bodies
        ],
    }



def _har_from_doc(doc: object) -> HarDecode:
    import base64
    import binascii

    from fxapk.core.webctx import WebBodyInput

    if not isinstance(doc, dict) or set(doc) != {"meta", "error", "endpoints", "bodies"}:
        raise ValueError("invalid_output")
    meta, bodies, endpoints = doc["meta"], doc["bodies"], doc["endpoints"]
    if not isinstance(meta, dict) or not isinstance(bodies, list) or not isinstance(endpoints, list):
        raise ValueError("invalid_output")
    keys = {"location", "data_b64", "source_file", "source_sha256", "entry_ref", "body_sha256", "body_truncated"}
    rebuilt = []
    for item in bodies:
        if not isinstance(item, dict) or set(item) != keys or not isinstance(item["data_b64"], str):
            raise ValueError("invalid_output")
        try:
            data = base64.b64decode(item["data_b64"], validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError("invalid_output") from exc
        rebuilt.append(WebBodyInput(
            location=_checked_text(item["location"]), data=data,
            source_file=_checked_text(item["source_file"]),
            source_sha256=_checked_text(item["source_sha256"]),
            entry_ref=_checked_text(item["entry_ref"]),
            body_sha256=_checked_text(item["body_sha256"]),
            body_truncated=_checked_bool(item["body_truncated"]),
        ))
    rebuilt_endpoints = tuple(_har_endpoint_from_doc(endpoint_doc) for endpoint_doc in endpoints)
    return HarDecode(
        meta=_validated_meta(meta), bodies=tuple(rebuilt),
        error=_checked_opt_text(doc["error"]), endpoints=rebuilt_endpoints,
    )



def encode_result(kind: str, value: Any) -> bytes:
    """Canonical result bytes for an in-process ``PcapSummary`` or ``HarDecode``."""
    if kind == "pcap":
        return _dumps(_pcap_doc(value))
    if kind == "har":
        return _dumps(_har_doc(value))
    raise ValueError("unsupported_kind")


def _decode_result(kind: str, doc: object) -> Any:
    return _pcap_from_doc(doc) if kind == "pcap" else _har_from_doc(doc)


def decode_har_in_process(files: Mapping[str, bytes]) -> HarDecode:
    from fxapk.analyzers.web_har import _decode_har_raw
    from fxapk.core.models import AnalysisConfig
    from fxapk.core.webctx import WebContext

    result, bodies = _decode_har_raw(WebContext(AnalysisConfig(), files=dict(files)))
    return HarDecode(meta=result.meta, bodies=bodies, error=result.error, endpoints=tuple(result.endpoints))


def _compute_pcap_streaming(staged: Path, declared_size: int) -> Any:
    """Parse a staged PCAP input streaming from one verified opened handle, never whole.

    The staged file is opened exactly once inside the parent-owned private temp
    dir and parsed through ``_BoundedReader`` chunks, so peak memory tracks the
    parser working set rather than capture size. Consumed bytes are counted on
    the same handle during streaming and must equal the parent-declared size:
    a mismatch means the bytes parsed are not the bytes staged, and the run
    fails instead of shipping output describing unverified content.
    """
    from fxapk.dynamic._pcap_wire import _BoundedReader
    from fxapk.dynamic.pcap_ingest import MAX_CAPTURE_BYTES, PcapSummary, _parse_reader

    import os
    import stat

    class _CountingStream:
        """Thin pass-through over the verified handle counting bytes; never buffers."""

        __slots__ = ("_handle", "count")

        def __init__(self, handle: Any) -> None:
            self._handle = handle
            self.count = 0

        def read(self, n: int = -1) -> bytes:
            chunk = self._handle.read(n)
            self.count += len(chunk)
            return chunk

    def _identity(st: os.stat_result) -> tuple[int, int, int, int]:
        return (st.st_size, st.st_mtime_ns, st.st_ino, st.st_dev)

    with staged.open("rb") as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size != declared_size:
            raise ValueError("invalid_request")
        counter = _CountingStream(handle)
        if declared_size > MAX_CAPTURE_BYTES:
            # Same verdict as parse_pcap_bytes, but only after the actual staged
            # bytes on this handle are measured in bounded chunks.
            while counter.read(1 << 20):
                pass
            summary = PcapSummary(parse_status="resource_limit", error="capture exceeds byte budget")
        else:
            reader = _BoundedReader(counter, MAX_CAPTURE_BYTES)
            summary = _parse_reader(reader)
            # drain() 与 parse_pcap 路径同理：解析提前停也要量完整份输入，
            # 使下面的字节数核验覆盖整份暂存内容，而非解析器消费的前缀。
            reader.drain()
        after = os.fstat(handle.fileno())
        if counter.count != declared_size or _identity(after) != _identity(before):
            raise ValueError("invalid_request")
    return summary


def _compute(kind: str, inputs: list[tuple[str, bytes]]) -> Any:
    if kind == "pcap":
        from fxapk.dynamic.pcap_ingest import parse_pcap_bytes

        if len(inputs) != 1:
            raise ValueError("invalid_request")
        return parse_pcap_bytes(inputs[0][1])
    return decode_har_in_process(dict(inputs))




# ---------------------------------------------------------------------------
# Parent side
# ---------------------------------------------------------------------------


def _parse_envelope(kind: str, stdout: str) -> tuple[Any, bytes]:
    try:
        raw = stdout.encode("ascii")
        envelope = _loads(raw)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError("invalid_output") from exc
    if (
        not isinstance(envelope, dict)
        or set(envelope) != {"version", "kind", "result"}
        or type(envelope["version"]) is not int
        or envelope["version"] != SCHEMA_VERSION
        or envelope["kind"] != kind
    ):
        raise ValueError("invalid_output")
    result_bytes = _dumps(envelope["result"])
    try:
        value = _decode_result(kind, envelope["result"])
        reencoded = encode_result(kind, value)
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError("invalid_output") from exc
    if reencoded != result_bytes:
        raise ValueError("invalid_output")
    return value, result_bytes


# fxapk-private startup key carrying the trusted package root to the worker. The parent always
# sets it itself (any same-name value in its own environment is never read or forwarded); the
# bootstrap removes it before touching sys.path, so it never reaches decoding code or grandchildren.
_WORKER_ROOT_ENV = "FXAPK_PRIVATE_ISOLATED_INGEST_ROOT"

# Fixed bootstrap for ``python -I -B -c``: the trusted root comes from ``_WORKER_ROOT_ENV``,
# argv[1:] is the worker argv. Values never reach this source; only the fixed key name is literal.
_WORKER_BOOTSTRAP = (
    "import os, sys; root = os.environ.pop('FXAPK_PRIVATE_ISOLATED_INGEST_ROOT'); "
    "sys.path.insert(0, root); del root; "
    "from fxapk.core.isolated_ingest import _worker_main; "
    "raise SystemExit(_worker_main(sys.argv[1:]))"
)


def _trusted_root() -> str:
    """Directory containing the ``fxapk`` package this module was loaded from (site-packages or checkout)."""
    return str(Path(__file__).resolve().parents[2])


def _worker_command(request: Path) -> list[str]:
    return [sys.executable, "-I", "-B", "-c", _WORKER_BOOTSTRAP, str(request)]


def _worker_env() -> dict[str, str]:
    """Minimal explicit allowlist of nonsecret OS/temp settings; nothing else crosses the boundary.

    The interpreter path and trusted package root are absolute, so PATH and every
    credential/config/search-path variable stay in the parent. Each key is a literal
    fixed access; unrelated variables and all ``PYTHON*`` overrides are never forwarded.
    The trusted root is set last, unconditionally, from this module's own location.
    """
    env: dict[str, str] = {}
    # Windows: the loader and winsock need the system root.
    system_root = os.environ.get("SystemRoot")
    if system_root is not None:
        env["SystemRoot"] = system_root
    windir = os.environ.get("WINDIR")
    if windir is not None:
        env["WINDIR"] = windir
    # Same temp selection as the parent (user CLI or platform default) on both platforms.
    tmp = os.environ.get("TMP")
    if tmp is not None:
        env["TMP"] = tmp
    temp = os.environ.get("TEMP")
    if temp is not None:
        env["TEMP"] = temp
    tmpdir = os.environ.get("TMPDIR")
    if tmpdir is not None:
        env["TMPDIR"] = tmpdir
    env[_WORKER_ROOT_ENV] = _trusted_root()
    return env


_COPY_CHUNK = 1024 * 1024


def _stage_file(source: Path, target: Path, budget: int) -> int:
    """Stream ``source`` into ``target`` without holding it in memory; ``-1`` past ``budget``."""
    copied = 0
    with source.open("rb") as src, target.open("wb") as dst:
        while chunk := src.read(min(_COPY_CHUNK, budget - copied + 1)):
            copied += len(chunk)
            if copied > budget:
                return -1
            dst.write(chunk)
    return copied


def run_isolated(kind: str, inputs: Mapping[str, bytes | Path], limits: IngestLimits | None = None) -> IsolatedOutcome:
    """Decode ``inputs`` in an owned child. Never raises; failures carry a reason in the receipt.

    ``Path`` values are streamed to the child's staging dir under the shared input budget,
    so the parent never loads the untrusted file whole.
    """
    if kind not in KINDS:
        raise ValueError("unsupported_kind")
    bounds = limits or IngestLimits()
    if sum(len(data) for data in inputs.values() if isinstance(data, bytes)) > bounds.max_input_bytes:
        return IsolatedOutcome(None, None, build_receipt(kind, bounds, reason="input_limit"))
    try:
        temp_name = tempfile.mkdtemp(prefix="fxapk-ingest-")
    except OSError:
        return IsolatedOutcome(None, None, build_receipt(kind, bounds, reason="input_staging_failed"))
    early_reason: str | None = None
    run: OwnedRun | None = None
    cleanup_verified = False
    try:
        try:
            temp = Path(temp_name)
            entries = []
            remaining = bounds.max_input_bytes
            for ordinal, (name, data) in enumerate(inputs.items()):
                file_name = f"input-{ordinal}.bin"
                if isinstance(data, Path):
                    size = _stage_file(data, temp / file_name, remaining)
                else:
                    (temp / file_name).write_bytes(data)
                    size = len(data)
                remaining -= size
                if size < 0 or remaining < 0:
                    early_reason = "input_limit"
                    break
                entries.append({"path": name, "file": file_name, "size": size})
            if early_reason is None:
                request = temp / "request.json"
                request.write_bytes(_dumps({"version": SCHEMA_VERSION, "kind": kind, "inputs": entries}))
                run = run_owned(
                    _worker_command(request),
                    timeout=bounds.timeout_sec,
                    env=_worker_env(),
                    memory_bytes=bounds.memory_bytes,
                    max_processes=bounds.max_processes,
                    max_stdout_bytes=bounds.max_stdout_bytes,
                    max_stderr_bytes=bounds.max_stderr_bytes,
                )
        except OSError:
            early_reason = "input_staging_failed"
    finally:
        # Teardown runs on every path, including unexpected staging/encoding errors,
        # so staged input bytes never outlive this call. Unverified removal is a
        # distinct fail-closed outcome, never reported as a staging failure, and
        # releases nothing. No temporary path or raw exception is disclosed.
        cleanup_verified = True
        try:
            shutil.rmtree(temp_name)
        except OSError:
            cleanup_verified = False
        if os.path.lexists(temp_name):
            cleanup_verified = False
    if not cleanup_verified:
        return IsolatedOutcome(None, None, build_receipt(kind, bounds, reason="cleanup_failed"))
    if early_reason is not None:
        return IsolatedOutcome(None, None, build_receipt(kind, bounds, reason=early_reason, run=run))
    if run is None:
        # Invariant: no early reason means run_owned returned; fail closed otherwise.
        return IsolatedOutcome(None, None, build_receipt(kind, bounds, reason="input_staging_failed"))
    reason = _fail_reason(run)
    if reason is not None:
        return IsolatedOutcome(None, None, build_receipt(kind, bounds, reason=reason, run=run))
    try:
        value, result_bytes = _parse_envelope(kind, run.stdout)
    except ValueError:
        return IsolatedOutcome(None, None, build_receipt(kind, bounds, reason="invalid_output", run=run))
    return IsolatedOutcome(value, result_bytes, build_receipt(kind, bounds, reason=None, run=run))


# ---------------------------------------------------------------------------
# Child side
# ---------------------------------------------------------------------------


def _validated_request_items(request: object) -> tuple[str, list[tuple[str, str, int]]]:
    """Validate the request envelope; return ``(kind, [(name, file_name, size), ...])``.

    Split out so the PCAP child can stream staged files instead of loading
    them whole: validation here is identical for both kinds.
    """
    if (
        not isinstance(request, dict)
        or set(request) != {"version", "kind", "inputs"}
        or request["version"] != SCHEMA_VERSION
        or request["kind"] not in KINDS
        or not isinstance(request["inputs"], list)
    ):
        raise ValueError("invalid_request")
    items: list[tuple[str, str, int]] = []
    for item in request["inputs"]:
        if not isinstance(item, dict) or set(item) != {"path", "file", "size"}:
            raise ValueError("invalid_request")
        name, file_name, size = item["path"], item["file"], item["size"]
        if not isinstance(name, str) or not isinstance(file_name, str) or type(size) is not int:
            raise ValueError("invalid_request")
        if Path(file_name).name != file_name:
            raise ValueError("invalid_request")
        items.append((name, file_name, size))
    return request["kind"], items


def _read_request(path: Path) -> tuple[str, list[tuple[str, bytes]]]:
    if path.stat().st_size > _REQUEST_MAX_BYTES:
        raise ValueError("invalid_request")
    request = _loads(path.read_bytes())
    kind, items = _validated_request_items(request)
    inputs: list[tuple[str, bytes]] = []
    for name, file_name, size in items:
        data = (path.parent / file_name).read_bytes()
        if len(data) != size:
            raise ValueError("invalid_request")
        inputs.append((name, data))
    return kind, inputs


def _compute_child(request_path: Path) -> tuple[str, Any]:
    """Validate the request and dispatch per kind; returns ``(kind, result)``.

    PCAP: the staged file is opened once and parsed through bounded chunks
    with byte-count verification — never ``read_bytes`` whole. Output
    equivalence holds because the parser consumes byte-identical input in
    the same order; ``parse_status``/``error``/flows are unchanged.
    HAR: untouched — inputs are small web captures read into memory exactly
    as before.
    """
    if request_path.stat().st_size > _REQUEST_MAX_BYTES:
        raise ValueError("invalid_request")
    request = _loads(request_path.read_bytes())
    kind, items = _validated_request_items(request)
    if kind == "pcap":
        if len(items) != 1:
            raise ValueError("invalid_request")
        _name, file_name, size = items[0]
        return kind, _compute_pcap_streaming(request_path.parent / file_name, size)
    inputs: list[tuple[str, bytes]] = []
    for name, file_name, size in items:
        data = (request_path.parent / file_name).read_bytes()
        if len(data) != size:
            raise ValueError("invalid_request")
        inputs.append((name, data))
    return kind, _compute(kind, inputs)


def _worker_main(argv: list[str]) -> int:
    # Hostile input must not be able to grow stderr past its cap through log records.
    logging.disable(logging.CRITICAL)
    if len(argv) != 1:
        return 2
    try:
        kind, result = _compute_child(Path(argv[0]))
        payload = _dumps({"version": SCHEMA_VERSION, "kind": kind, "result": _dumps_ready(kind, result)})
    except Exception:  # noqa: BLE001 - the parent only needs a non-zero exit
        sys.stderr.write("isolated_ingest_worker_failed\n")
        return 3
    sys.stdout.buffer.write(payload)
    sys.stdout.buffer.flush()
    return 0


def _dumps_ready(kind: str, value: Any) -> dict[str, Any]:
    return _pcap_doc(value) if kind == "pcap" else _har_doc(value)


if __name__ == "__main__":
    raise SystemExit(_worker_main(sys.argv[1:]))
