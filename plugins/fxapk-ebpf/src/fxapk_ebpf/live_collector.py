"""Explicit opt-in Root tracefs uprobe live collector emitting plaintext-free fxapk.ebpf-events.v1 JSONL.

Security and forensic controls:
- Only invoked via explicit ``fxapk ebpf collect`` (never imported by ``capabilities`` or ``locate-offsets``).
- Uses ``proctree.run_owned`` with ``shell=False`` list-argv only; validates serial, package, and output path.
- Registers tracefs ``uprobe_events`` and ALWAYS unregisters every ``fxapk_*`` probe in a ``finally:`` block.
- Strictly plaintext-free ``fxapk.ebpf-events.v1`` schema: emits ONLY numeric counters, 5-tuple metadata,
  timestamps, UID, and closed protocol enums (never plaintext, keys, SNI, PID, comm, or fd).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from pathlib import Path
from typing import Any

from fxapk.core import device, tools
from fxapk.core.atomic import atomic_create_bytes
from fxapk.core.proctree import run_owned
from fxapk.dynamic.ebpf_ingest import (
    DEFAULT_MAX_RECORDS,
    EBPF_EVENTS_SCHEMA,
    MIN_ANDROID_APP_UID,
)
from fxapk.dynamic.socket_attr import _parse_proc_line

logger = logging.getLogger(__name__)

_SERIAL_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_SAFE_REMOTE_SO_RE = re.compile(r"^/[A-Za-z0-9._/+:@-]{1,512}\.so$")
_TRACEFS_CANDIDATES: tuple[str, ...] = (
    "/sys/kernel/tracing",
    "/sys/kernel/debug/tracing",
)
_ABI_LEN_FETCHARG: dict[str, str] = {
    "arm64-v8a": "len=%x2",
    "armeabi-v7a": "len=%r2",
    "x86_64": "len=%dx",
}
_TRACE_PREFIX_PID_RE = re.compile(r"^\s*\S+?-(\d+)\s+\[\d+\]")
_MAX_DURATION_SEC = 600
_POLL_INTERVAL_SEC = 0.5


class LiveCollectorError(ValueError):
    """Machine-readable error code for live tracefs uprobe collection."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _adb_prefix(serial: str) -> list[str]:
    adb = tools.adb_path() or "adb"
    return [adb, "-s", serial]


def _run_root(serial: str, root_mode: str, cmd: str, *, timeout: float = 10.0) -> tuple[int, str, str]:
    remote = device.root_shell_command(cmd, root_mode)
    res = run_owned([*_adb_prefix(serial), "shell", remote], timeout=timeout)
    rc = res.returncode if res.returncode is not None else -1
    return rc, res.stdout or "", res.stderr or ""


def _detect_tracefs(serial: str, root_mode: str) -> str | None:
    for root in _TRACEFS_CANDIDATES:
        rc, out, _ = _run_root(serial, root_mode, f"test -w {root}/uprobe_events && echo ok", timeout=5.0)
        if rc == 0 and "ok" in out:
            return root
    return None


def _resolve_device_so_path(serial: str, root_mode: str, package: str, so_basename: str) -> str | None:
    rc, out, _ = _run_root(serial, root_mode, f"pm path {package}", timeout=8.0)
    if rc != 0 or not out:
        return None
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("package:"):
            continue
        apk_remote = line[len("package:"):].strip()
        base_dir = str(Path(apk_remote).parent).replace("\\", "/")
        for abi_dir in ("arm64", "arm", "arm64-v8a", "armeabi-v7a"):
            candidate = f"{base_dir}/lib/{abi_dir}/{so_basename}"
            if not _SAFE_REMOTE_SO_RE.fullmatch(candidate):
                continue
            chk_rc, chk_out, _ = _run_root(serial, root_mode, f"test -f {candidate} && echo ok", timeout=5.0)
            if chk_rc == 0 and "ok" in chk_out:
                return candidate
    return None


def _snapshot_proc_net_events(
    serial: str,
    root_mode: str,
    target_uids: set[int],
    ts: float,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    tables = (
        ("/proc/net/tcp", "tcp"),
        ("/proc/net/tcp6", "tcp6"),
        ("/proc/net/udp", "udp"),
        ("/proc/net/udp6", "udp6"),
    )
    for proc_path, proto in tables:
        rc, out, _ = _run_root(serial, root_mode, f"cat {proc_path}", timeout=5.0)
        if rc != 0 or not out:
            continue
        for line in out.splitlines():
            entry = _parse_proc_line(line, proto)
            if entry is None:
                continue
            if entry.uid not in target_uids:
                continue
            if entry.remote_port <= 0 or entry.remote_ip in ("0.0.0.0", "::", "127.0.0.1", "::1"):
                continue
            state = entry.state if entry.state in (
                "established", "syn_sent", "syn_recv", "fin_wait1", "fin_wait2",
                "time_wait", "close", "close_wait", "last_ack", "listen", "closing", "unknown",
            ) else "unknown"
            records.append({
                "schema": EBPF_EVENTS_SCHEMA,
                "event_type": "socket_connect",
                "ts": round(ts, 6),
                "uid": int(entry.uid),
                "proto": proto,
                "local_ip": entry.local_ip,
                "local_port": int(entry.local_port),
                "remote_ip": entry.remote_ip,
                "remote_port": int(entry.remote_port),
                "state": state,
            })
    return records


def _resolve_target_pid_uids(
    serial: str,
    root_mode: str,
    package: str,
    target_uids: set[int],
) -> dict[int, int]:
    """Collect live PID -> verified UID mappings strictly owned by *target_uids*."""
    pid_uids: dict[int, int] = {}
    rc, out, _ = _run_root(serial, root_mode, f"pidof {package}", timeout=5.0)
    if rc != 0 or not out:
        return pid_uids
    for tok in out.split():
        if not tok.isdigit():
            continue
        pid = int(tok)
        if pid <= 0 or pid > 2**31 - 1 or pid in pid_uids:
            continue
        st_rc, st_out, _ = _run_root(serial, root_mode, f"cat /proc/{pid}/status", timeout=5.0)
        if st_rc != 0 or not st_out:
            continue
        uid_m = re.search(r"^Uid:\s*(\d+)", st_out, re.MULTILINE)
        if uid_m is None:
            continue
        uid_val = int(uid_m.group(1))
        if uid_val in target_uids:
            pid_uids[pid] = uid_val
    return pid_uids


def _parse_uprobe_trace_lines(
    raw_trace: str,
    *,
    probe_events: dict[str, tuple[str, str]],
    target_pid_uids: dict[int, int],
    base_ts: float,
    limit: int,
) -> tuple[list[dict[str, Any]], int]:
    """Parse tracefs uprobe hits into strictly plaintext-free fxapk.ebpf-events.v1 TLS records.

    Drops any hit whose ``<comm>-<pid>`` prefix cannot be parsed or whose PID is not
    verified in ``target_pid_uids`` (preventing cross-UID misattribution).
    """
    records: list[dict[str, Any]] = []
    dropped_non_target = 0
    for idx, line in enumerate(raw_trace.splitlines()):
        if len(records) >= limit:
            break
        if not line or line.startswith("#"):
            continue
        matched_probe: tuple[str, str] | None = None
        for probe_name, spec in probe_events.items():
            if f"{probe_name}:" in line:
                matched_probe = spec
                break
        if matched_probe is None:
            continue
        pid_m = _TRACE_PREFIX_PID_RE.match(line)
        if pid_m is None:
            dropped_non_target += 1
            continue
        pid = int(pid_m.group(1))
        uid_val = target_pid_uids.get(pid)
        if uid_val is None:
            dropped_non_target += 1
            continue
        ev_type, direction = matched_probe
        rec: dict[str, Any] = {
            "schema": EBPF_EVENTS_SCHEMA,
            "event_type": ev_type,
            "ts": round(base_ts + idx * 0.001, 6),
            "uid": uid_val,
            "direction": direction,
            "tls_library": "boringssl",
        }
        if ev_type in ("tls_read", "tls_write"):
            len_match = re.search(r"\blen=(?:0x([0-9a-fA-F]+)|(\d+))\b", line)
            if len_match is not None:
                raw_len = int(len_match.group(1), 16) if len_match.group(1) else int(len_match.group(2))
                rec["byte_length"] = max(0, min(raw_len, 64 * 1024 * 1024))
            else:
                rec["byte_length"] = 0
        records.append(rec)
    return records, dropped_non_target


def collect_uprobe_events(
    *,
    serial: str,
    package: str,
    out: Path,
    apk: Path | None = None,
    member: str | None = None,
    duration: int = 10,
) -> dict[str, Any]:
    """Run opt-in Root tracefs uprobe live collection and atomically write plaintext-free JSONL."""
    if not isinstance(serial, str) or not _SERIAL_RE.fullmatch(serial):
        raise LiveCollectorError("invalid_serial")
    if not device.is_valid_package(package):
        raise LiveCollectorError("invalid_package")
    if type(duration) is not int or not 1 <= duration <= _MAX_DURATION_SEC:
        raise LiveCollectorError("invalid_duration")
    from .plugin import EbpfPluginError, _is_reparse, _reject_reparse_ancestors

    try:
        _reject_reparse_ancestors(out)
        _reject_reparse_ancestors(out.parent)
    except EbpfPluginError as exc:
        raise LiveCollectorError(exc.code) from exc
    if out.exists() or _is_reparse(out):
        raise LiveCollectorError("output_exists")

    root_mode = device.probe_root_su_mode(serial)
    if root_mode is None:
        raise LiveCollectorError("root_unavailable")

    raw_uids = device.resolve_package_uids(package, serial)
    target_uids = {int(u) for u in raw_uids if u.isdigit() and int(u) >= MIN_ANDROID_APP_UID}
    if not target_uids:
        raise LiveCollectorError("target_uid_unresolved")
    primary_uid = min(target_uids)

    tracefs = _detect_tracefs(serial, root_mode)
    if tracefs is None:
        raise LiveCollectorError("tracefs_uprobe_events_unavailable")

    # Optionally resolve verified static uprobe offsets from the provided APK + member.
    probe_specs: list[tuple[str, str, int, str, str, str]] = []
    if apk is not None and member is not None:
        from .plugin import locate_offsets

        loc = locate_offsets(apk, member=member)
        abi = str(loc.get("abi") or "") if isinstance(loc, dict) else ""
        len_fetcharg = _ABI_LEN_FETCHARG.get(abi, "")
        handoff = loc.get("ebpf_ingest_handoff") if isinstance(loc, dict) else None
        points = handoff.get("verified_uprobe_points") if isinstance(handoff, dict) else None
        if isinstance(points, list) and points:
            so_name = Path(member).name
            remote_so = _resolve_device_so_path(serial, root_mode, package, so_name)
            if remote_so is not None:
                for idx, pt in enumerate(points[:4]):
                    off = pt.get("uprobe_register_offset")
                    ev_type = str(pt.get("ingest_event_type") or "tls_handshake")
                    direction = str(pt.get("ingest_direction") or "handshake")
                    if type(off) is int and off >= 0:
                        probe_name = f"fxapk_{primary_uid}_{idx}"
                        fetcharg = len_fetcharg if ev_type in ("tls_read", "tls_write") else ""
                        probe_specs.append((probe_name, remote_so, off, ev_type, direction, fetcharg))

    registered: list[str] = []
    unregistered: list[str] = []
    probe_event_map: dict[str, tuple[str, str]] = {}
    records: list[dict[str, Any]] = []
    target_pid_uids: dict[int, int] = _resolve_target_pid_uids(serial, root_mode, package, target_uids)
    dropped_non_target_pid_hits = 0
    window_start = time.time()
    window_end = window_start

    try:
        for probe_name, remote_so, offset, ev_type, direction, fetcharg in probe_specs:
            probe_def = f"p:{probe_name} {remote_so}:0x{offset:x}" + (f" {fetcharg}" if fetcharg else "")
            reg_cmd = f"printf '{probe_def}\\n' >> {tracefs}/uprobe_events"
            rc, _, err = _run_root(serial, root_mode, reg_cmd, timeout=5.0)
            if rc != 0 and fetcharg:
                # Fallback without fetcharg if kernel rejects register syntax (byte_length stays 0 / review_only).
                fallback_def = f"p:{probe_name} {remote_so}:0x{offset:x}"
                rc, _, err = _run_root(
                    serial,
                    root_mode,
                    f"printf '{fallback_def}\\n' >> {tracefs}/uprobe_events",
                    timeout=5.0,
                )
            if rc != 0:
                logger.warning("[ebpf-collect] 注册 uprobe %s 失败：%s", probe_name, err.strip()[:120])
                continue
            registered.append(probe_name)
            probe_event_map[probe_name] = (ev_type, direction)
            _run_root(serial, root_mode, f"echo 1 > {tracefs}/events/uprobes/{probe_name}/enable", timeout=5.0)

        if registered:
            _run_root(serial, root_mode, f"echo > {tracefs}/trace", timeout=5.0)
            _run_root(serial, root_mode, f"echo 1 > {tracefs}/tracing_on", timeout=5.0)

        deadline = time.monotonic() + float(duration)
        seen_socket_keys: set[tuple[str, str, int, str, int, int]] = set()
        while len(records) < DEFAULT_MAX_RECORDS:
            now_ts = time.time()
            target_pid_uids.update(_resolve_target_pid_uids(serial, root_mode, package, target_uids))
            for srec in _snapshot_proc_net_events(serial, root_mode, target_uids, now_ts):
                skey = (
                    srec["proto"], srec["local_ip"], srec["local_port"],
                    srec["remote_ip"], srec["remote_port"], srec["uid"],
                )
                if skey not in seen_socket_keys:
                    seen_socket_keys.add(skey)
                    records.append(srec)
                    if len(records) >= DEFAULT_MAX_RECORDS:
                        break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(_POLL_INTERVAL_SEC, remaining))

        window_end = time.time()
        if registered:
            _run_root(serial, root_mode, f"echo 0 > {tracefs}/tracing_on", timeout=5.0)
            target_pid_uids.update(_resolve_target_pid_uids(serial, root_mode, package, target_uids))
            rc, trace_out, _ = _run_root(serial, root_mode, f"cat {tracefs}/trace", timeout=8.0)
            if rc == 0 and trace_out:
                budget = max(0, DEFAULT_MAX_RECORDS - len(records))
                uprobe_recs, dropped_non_target_pid_hits = _parse_uprobe_trace_lines(
                    trace_out,
                    probe_events=probe_event_map,
                    target_pid_uids=target_pid_uids,
                    base_ts=window_start,
                    limit=budget,
                )
                records.extend(uprobe_recs)
    finally:
        # Guaranteed teardown of every registered tracefs uprobe event.
        if registered:
            _run_root(serial, root_mode, f"echo 0 > {tracefs}/tracing_on", timeout=5.0)
        for probe_name in reversed(registered):
            _run_root(serial, root_mode, f"echo 0 > {tracefs}/events/uprobes/{probe_name}/enable", timeout=5.0)
            rc_rm, _, err_rm = _run_root(
                serial,
                root_mode,
                f"printf -- '-:{probe_name}\\n' >> {tracefs}/uprobe_events",
                timeout=5.0,
            )
            if rc_rm == 0:
                unregistered.append(probe_name)
            else:
                logger.warning("[ebpf-collect] 注销 uprobe %s 失败：%s", probe_name, err_rm.strip()[:120])

    jsonl_text = "\n".join(json.dumps(rec, ensure_ascii=False, sort_keys=True) for rec in records)
    if jsonl_text:
        jsonl_text += "\n"
    raw_bytes = jsonl_text.encode("utf-8")
    try:
        _reject_reparse_ancestors(out)
        _reject_reparse_ancestors(out.parent)
    except EbpfPluginError as exc:
        raise LiveCollectorError(exc.code) from exc
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        _reject_reparse_ancestors(out.parent)
    except EbpfPluginError as exc:
        raise LiveCollectorError(exc.code) from exc
    if not atomic_create_bytes(out, raw_bytes):
        raise LiveCollectorError("output_exists")

    return {
        "schema": EBPF_EVENTS_SCHEMA,
        "status": "ok",
        "serial": serial,
        "package_name": package,
        "target_uid": primary_uid,
        "target_uids": sorted(target_uids),
        "tracefs_root": tracefs,
        "registered_probes": registered,
        "unregistered_probes": unregistered,
        "event_count": len(records),
        "dropped_non_target_pid_hits": dropped_non_target_pid_hits,
        "window_start_ts": window_start,
        "window_end_ts": max(window_end, window_start),
        "artifact_path": str(out),
        "artifact_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "plaintext_free": True,
    }
