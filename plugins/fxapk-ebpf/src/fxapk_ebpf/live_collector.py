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
import secrets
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
    MIN_VALID_EPOCH_S,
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
_TRACE_HEADER_RE = re.compile(r"^\s*.+?-(\d+)\s+\[\d+\]\s+(?:\S+\s+)?(\d+(?:\.\d+)?):")
_TRACE_PREFIX_PID_RE = re.compile(r"^\s*.+?-(\d+)\s+\[\d+\]")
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


def _record_gap(gaps: list[str] | None, code: str) -> None:
    if gaps is not None and code not in gaps:
        gaps.append(code)


def _run_root(
    serial: str,
    root_mode: str,
    cmd: str,
    *,
    timeout: float = 10.0,
    gaps: list[str] | None = None,
    step: str = "",
) -> tuple[int, str, str, bool]:
    remote = device.root_shell_command(cmd, root_mode)
    res = run_owned([*_adb_prefix(serial), "shell", remote], timeout=timeout)
    rc = res.returncode if res.returncode is not None else -1
    timed_out = bool(getattr(res, "timed_out", False))
    if timed_out and step:
        _record_gap(gaps, f"command_timeout:{step}")
    return rc, res.stdout or "", res.stderr or "", timed_out


def _detect_tracefs(
    serial: str,
    root_mode: str,
    *,
    gaps: list[str] | None = None,
) -> str | None:
    for root in _TRACEFS_CANDIDATES:
        rc, out, _, _ = _run_root(
            serial,
            root_mode,
            f"test -w {root}/uprobe_events && echo ok",
            timeout=5.0,
            gaps=gaps,
            step=f"detect_tracefs:{root}",
        )
        if rc == 0 and "ok" in out:
            return root
    return None


def _resolve_device_so_path(
    serial: str,
    root_mode: str,
    package: str,
    so_basename: str,
    *,
    gaps: list[str] | None = None,
) -> str | None:
    rc, out, _, timed_out = _run_root(
        serial, root_mode, f"pm path {package}", timeout=8.0, gaps=gaps, step="pm_path"
    )
    if rc != 0 or not out or timed_out:
        _record_gap(gaps, "pm_path_failed")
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
            chk_rc, chk_out, _, _ = _run_root(
                serial,
                root_mode,
                f"test -f {candidate} && echo ok",
                timeout=5.0,
                gaps=gaps,
                step=f"check_device_so:{abi_dir}",
            )
            if chk_rc == 0 and "ok" in chk_out:
                return candidate
    _record_gap(gaps, "device_so_not_found")
    return None


def _snapshot_proc_net_events(
    serial: str,
    root_mode: str,
    target_uids: set[int],
    ts: float,
    *,
    gaps: list[str] | None = None,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    tables = (
        ("/proc/net/tcp", "tcp"),
        ("/proc/net/tcp6", "tcp6"),
        ("/proc/net/udp", "udp"),
        ("/proc/net/udp6", "udp6"),
    )
    for proc_path, proto in tables:
        rc, out, _, timed_out = _run_root(
            serial,
            root_mode,
            f"cat {proc_path}",
            timeout=5.0,
            gaps=gaps,
            step=f"proc_net_{proto}",
        )
        if rc != 0 or timed_out:
            _record_gap(gaps, f"proc_net_read_failed:{proto}")
            continue
        if not out:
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
    *,
    gaps: list[str] | None = None,
) -> dict[int, int]:
    """Collect live PID -> verified UID mappings strictly owned by *target_uids*."""
    pid_uids: dict[int, int] = {}
    rc, out, _, to_pid = _run_root(
        serial, root_mode, f"pidof {package}", timeout=5.0, gaps=gaps, step="pidof"
    )
    if rc != 0 or not out or to_pid:
        if (rc not in (0, 1) and not to_pid) or to_pid:
            _record_gap(gaps, "pidof_failed")
        return pid_uids
    for tok in out.split():
        if not tok.isdigit():
            continue
        pid = int(tok)
        if pid <= 0 or pid > 2**31 - 1 or pid in pid_uids:
            continue
        st_rc, st_out, _, to_st = _run_root(
            serial, root_mode, f"cat /proc/{pid}/status", timeout=5.0, gaps=gaps, step="proc_status"
        )
        if st_rc != 0 or not st_out or to_st:
            _record_gap(gaps, "proc_status_read_failed")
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
    window_start: float,
    window_end: float,
    max_span: float,
    limit: int,
    gaps: list[str] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Parse tracefs uprobe hits into strictly plaintext-free fxapk.ebpf-events.v1 TLS records.

    Drops any hit whose ``<comm>-<pid>`` prefix cannot be parsed or whose PID is not
    verified in ``target_pid_uids`` (preventing cross-UID misattribution).
    Preserves parsed kernel trace timestamps (anchoring monotonic/boot clocks to
    ``window_start`` so relative inter-event deltas remain accurate).
    """
    records: list[dict[str, Any]] = []
    dropped_non_target = 0
    first_kernel_ts: float | None = None
    win_hi = max(window_end, window_start)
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
        hdr_m = _TRACE_HEADER_RE.match(line)
        kernel_ts: float | None = None
        if hdr_m is not None:
            pid = int(hdr_m.group(1))
            try:
                kernel_ts = float(hdr_m.group(2))
            except ValueError:
                kernel_ts = None
        else:
            pid_m = _TRACE_PREFIX_PID_RE.match(line)
            if pid_m is None:
                dropped_non_target += 1
                continue
            pid = int(pid_m.group(1))
        uid_val = target_pid_uids.get(pid)
        if uid_val is None:
            dropped_non_target += 1
            continue
        if kernel_ts is not None:
            if kernel_ts >= MIN_VALID_EPOCH_S:
                if window_start - 1.0 <= kernel_ts <= win_hi + 1.0:
                    ev_ts = kernel_ts
                else:
                    _record_gap(gaps, "trace_timestamp_out_of_window")
                    ev_ts = min(max(kernel_ts, window_start), win_hi)
            else:
                if first_kernel_ts is None:
                    first_kernel_ts = kernel_ts
                raw_delta = kernel_ts - first_kernel_ts
                if raw_delta < 0.0 or raw_delta > max_span:
                    _record_gap(gaps, "trace_timestamp_clamped")
                delta = min(max(0.0, raw_delta), max_span)
                ev_ts = window_start + delta
        else:
            _record_gap(gaps, "trace_timestamp_unparsed")
            ev_ts = window_start + min(idx * 0.001, max_span)
        ev_type, direction = matched_probe
        rec: dict[str, Any] = {
            "schema": EBPF_EVENTS_SCHEMA,
            "event_type": ev_type,
            "ts": round(ev_ts, 6),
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

    gaps: list[str] = []
    tracefs = _detect_tracefs(serial, root_mode, gaps=gaps)
    if tracefs is None:
        raise LiveCollectorError("tracefs_uprobe_events_unavailable")

    nonce = secrets.token_hex(6)
    instance_name = f"fxapk_{nonce}"
    instance_dir = f"{tracefs}/instances/{instance_name}"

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
            remote_so = _resolve_device_so_path(serial, root_mode, package, so_name, gaps=gaps)
            if remote_so is not None:
                for idx, pt in enumerate(points[:4]):
                    off = pt.get("uprobe_register_offset")
                    ev_type = str(pt.get("ingest_event_type") or "tls_handshake")
                    direction = str(pt.get("ingest_direction") or "handshake")
                    if type(off) is int and off >= 0:
                        probe_name = f"fxapk_{nonce}_{primary_uid}_{idx}"
                        fetcharg = len_fetcharg if ev_type in ("tls_read", "tls_write") else ""
                        probe_specs.append((probe_name, remote_so, off, ev_type, direction, fetcharg))

    registered: list[str] = []
    maybe_registered: list[str] = []
    unregistered: list[str] = []
    instance_created = False
    instance_maybe_created = False
    probe_event_map: dict[str, tuple[str, str]] = {}
    records: list[dict[str, Any]] = []
    target_pid_uids: dict[int, int] = _resolve_target_pid_uids(
        serial, root_mode, package, target_uids, gaps=gaps
    )
    dropped_non_target_pid_hits = 0
    window_start = time.time()
    window_end = window_start

    try:
        if probe_specs:
            rc_mk, _, err_mk, to_mk = _run_root(
                serial, root_mode, f"mkdir {instance_dir}", timeout=5.0, gaps=gaps, step="instance_mkdir"
            )
            if rc_mk == 0 and not to_mk:
                instance_created = True
            else:
                if to_mk:
                    instance_maybe_created = True
                _record_gap(gaps, "tracefs_instance_mkdir_failed")
                logger.warning(
                    "[ebpf-collect] 创建隔离 tracefs 实例 %s 失败：%s", instance_name, err_mk.strip()[:120]
                )

        if instance_created:
            for probe_name, remote_so, offset, ev_type, direction, fetcharg in probe_specs:
                probe_def = f"p:{probe_name} {remote_so}:0x{offset:x}" + (f" {fetcharg}" if fetcharg else "")
                reg_cmd = f"printf '{probe_def}\\n' >> {tracefs}/uprobe_events"
                rc, _, err, to_reg = _run_root(
                    serial, root_mode, reg_cmd, timeout=5.0, gaps=gaps, step=f"uprobe_register:{probe_name}"
                )
                if rc != 0 and not to_reg and fetcharg:
                    # Record fetcharg failure before retrying without fetcharg (byte_length stays 0 / review_only).
                    _record_gap(gaps, f"uprobe_fetcharg_fallback:{probe_name}")
                    fallback_def = f"p:{probe_name} {remote_so}:0x{offset:x}"
                    rc, _, err, to_reg = _run_root(
                        serial,
                        root_mode,
                        f"printf '{fallback_def}\\n' >> {tracefs}/uprobe_events",
                        timeout=5.0,
                        gaps=gaps,
                        step=f"uprobe_register_fallback:{probe_name}",
                    )
                if rc != 0 or to_reg:
                    if to_reg and probe_name not in maybe_registered:
                        maybe_registered.append(probe_name)
                    _record_gap(gaps, f"uprobe_register_failed:{probe_name}")
                    logger.warning("[ebpf-collect] 注册 uprobe %s 失败：%s", probe_name, err.strip()[:120])
                    continue
                registered.append(probe_name)
                probe_event_map[probe_name] = (ev_type, direction)
                rc_en, _, _, to_en = _run_root(
                    serial,
                    root_mode,
                    f"echo 1 > {instance_dir}/events/uprobes/{probe_name}/enable",
                    timeout=5.0,
                    gaps=gaps,
                    step=f"uprobe_enable:{probe_name}",
                )
                if rc_en != 0 or to_en:
                    _record_gap(gaps, f"uprobe_enable_failed:{probe_name}")

        if instance_created and registered:
            rc_clr, _, _, to_clr = _run_root(
                serial, root_mode, f"echo > {instance_dir}/trace", timeout=5.0, gaps=gaps, step="trace_clear"
            )
            if rc_clr != 0 or to_clr:
                _record_gap(gaps, "trace_clear_failed")
            rc_on, _, _, to_on = _run_root(
                serial, root_mode, f"echo 1 > {instance_dir}/tracing_on", timeout=5.0, gaps=gaps, step="tracing_on"
            )
            if rc_on != 0 or to_on:
                _record_gap(gaps, "tracing_on_failed")

        deadline = time.monotonic() + float(duration)
        seen_socket_keys: set[tuple[str, str, int, str, int, int]] = set()
        while len(records) < DEFAULT_MAX_RECORDS:
            now_ts = time.time()
            target_pid_uids.update(
                _resolve_target_pid_uids(serial, root_mode, package, target_uids, gaps=gaps)
            )
            for srec in _snapshot_proc_net_events(serial, root_mode, target_uids, now_ts, gaps=gaps):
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

        window_end = max(time.time(), window_start)
        if instance_created and registered:
            _run_root(
                serial, root_mode, f"echo 0 > {instance_dir}/tracing_on", timeout=5.0, gaps=gaps, step="tracing_off"
            )
            target_pid_uids.update(
                _resolve_target_pid_uids(serial, root_mode, package, target_uids, gaps=gaps)
            )
            rc_rd, trace_out, _, to_rd = _run_root(
                serial, root_mode, f"cat {instance_dir}/trace", timeout=8.0, gaps=gaps, step="trace_read"
            )
            if rc_rd == 0 and not to_rd and trace_out:
                budget = max(0, DEFAULT_MAX_RECORDS - len(records))
                max_span = max(float(duration) + 1.0, window_end - window_start + 1.0)
                uprobe_recs, dropped_non_target_pid_hits = _parse_uprobe_trace_lines(
                    trace_out,
                    probe_events=probe_event_map,
                    target_pid_uids=target_pid_uids,
                    window_start=window_start,
                    window_end=window_end,
                    max_span=max_span,
                    limit=budget,
                    gaps=gaps,
                )
                if uprobe_recs:
                    window_end = max(window_end, max(float(r["ts"]) for r in uprobe_recs))
                    records.extend(uprobe_recs)
            elif rc_rd != 0 or to_rd:
                _record_gap(gaps, "trace_read_failed")
    finally:
        # Guaranteed teardown order: verify any timed-out nonce-scoped resources,
        # disable instance tracing/probes, remove instance dir, then unregister
        # global tracefs uprobe_events to avoid kernel EBUSY.
        instance_needs_teardown = instance_created
        if not instance_needs_teardown and instance_maybe_created:
            rc_chk, chk_out, _, to_chk = _run_root(
                serial,
                root_mode,
                f"test -d {instance_dir} && echo exists",
                timeout=5.0,
                gaps=gaps,
                step="teardown_verify_instance",
            )
            if to_chk or (rc_chk == 0 and "exists" in chk_out):
                if to_chk:
                    _record_gap(gaps, f"instance_verify_after_timeout_failed:{instance_name}")
                instance_needs_teardown = True

        probes_to_unregister: list[str] = list(reversed(registered))
        if maybe_registered:
            rc_ls, ls_out, _, to_ls = _run_root(
                serial,
                root_mode,
                f"cat {tracefs}/uprobe_events",
                timeout=5.0,
                gaps=gaps,
                step="teardown_verify_uprobes",
            )
            if rc_ls == 0 and not to_ls:
                first_tokens = [line.split()[0] for line in ls_out.splitlines() if line.split()]
                for probe_name in reversed(maybe_registered):
                    if probe_name not in registered and probe_name.startswith(f"fxapk_{nonce}_"):
                        if any(tok.endswith((f":{probe_name}", f"/{probe_name}")) for tok in first_tokens):
                            probes_to_unregister.append(probe_name)
            else:
                _record_gap(gaps, "uprobe_verify_after_timeout_failed")
                for probe_name in reversed(maybe_registered):
                    if probe_name not in registered and probe_name.startswith(f"fxapk_{nonce}_"):
                        probes_to_unregister.append(probe_name)

        if instance_needs_teardown:
            rc_off, _, _, to_off = _run_root(
                serial,
                root_mode,
                f"echo 0 > {instance_dir}/tracing_on",
                timeout=5.0,
                gaps=gaps,
                step="teardown_tracing_off",
            )
            if rc_off != 0 or to_off:
                _record_gap(gaps, "teardown_tracing_off_failed")
            for probe_name in probes_to_unregister:
                rc_dis, _, _, to_dis = _run_root(
                    serial,
                    root_mode,
                    f"echo 0 > {instance_dir}/events/uprobes/{probe_name}/enable",
                    timeout=5.0,
                    gaps=gaps,
                    step=f"teardown_disable:{probe_name}",
                )
                if rc_dis != 0 or to_dis:
                    _record_gap(gaps, f"uprobe_disable_failed:{probe_name}")
            rc_rmdir, _, err_rmdir, to_rmdir = _run_root(
                serial,
                root_mode,
                f"rmdir {instance_dir}",
                timeout=5.0,
                gaps=gaps,
                step=f"instance_rmdir:{instance_name}",
            )
            if rc_rmdir != 0 or to_rmdir:
                _record_gap(gaps, f"instance_rmdir_failed:{instance_name}")
                logger.warning(
                    "[ebpf-collect] 删除隔离 tracefs 实例 %s 失败：%s",
                    instance_name,
                    err_rmdir.strip()[:120],
                )
        for probe_name in probes_to_unregister:
            rc_rm, _, err_rm, to_rm = _run_root(
                serial,
                root_mode,
                f"printf -- '-:{probe_name}\\n' >> {tracefs}/uprobe_events",
                timeout=5.0,
                gaps=gaps,
                step=f"uprobe_unregister:{probe_name}",
            )
            if rc_rm == 0 and not to_rm:
                unregistered.append(probe_name)
            else:
                _record_gap(gaps, f"uprobe_unregister_failed:{probe_name}")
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
        "closure_status_effect": "none",
        "serial": serial,
        "package_name": package,
        "target_uid": primary_uid,
        "target_uids": sorted(target_uids),
        "tracefs_root": tracefs,
        "trace_instance": instance_dir if instance_created else "",
        "registered_probes": registered,
        "unregistered_probes": unregistered,
        "gaps": gaps,
        "event_count": len(records),
        "dropped_non_target_pid_hits": dropped_non_target_pid_hits,
        "window_start_ts": window_start,
        "window_end_ts": max(window_end, window_start),
        "artifact_path": str(out),
        "artifact_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "plaintext_free": True,
    }
