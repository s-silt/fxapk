"""Runtime memory DEX recovery -> immutable DEX -> offline --extra-dex reanalysis -> receipts.

Supports both explicit JSON plans (serial/PID/ranges) and package-based automatic
`/proc/<pid>/maps` selection on rooted Android devices with strict 32 MiB capture caps
and before/after PID + start_ticks verification.
"""
from __future__ import annotations

import base64
import json
import logging
import re
import struct
import sys
import tempfile
import time
import uuid
from importlib.resources import files
from pathlib import Path
from typing import Any

from fxapk.core import device, tools
from fxapk.core.fetch_intake import _process, file_hash
from fxapk.core.offline_review.common import integer, json_value, read_bytes, sha256
from fxapk.core.offline_review.runner import run as review_run, write_json
from fxapk.core.proctree import run_owned

logger = logging.getLogger(__name__)

_SERIAL_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_SAFE_REMOTE_APK_RE = re.compile(r"^/[A-Za-z0-9._/+:@-]{1,512}\.apk$")
_MAX_PULLED_APK_BYTES = 256 * 1024**2
_MAX_CHUNK_BYTES = 8 * 1024**2
_MAX_TOTAL_BYTES = 32 * 1024**2
_MAX_RANGES = 32
_PAGE_SIZE = 4096
_MIN_PAGE_SIZE = 4096
_MAX_PAGE_SIZE = 65536
_ROOT_MODE_CACHE: dict[str, str] = {}

_EXCLUDED_MAP_PREFIXES: tuple[str, ...] = (
    "/system/",
    "/apex/",
    "/vendor/",
    "/product/",
    "/system_ext/",
    "/odm/",
)
_EXCLUDED_MAP_TOKENS: tuple[str, ...] = (
    "boot.art",
    "boot.oat",
    "boot.vdex",
    "boot-framework",
    "[vdso]",
    "[vvar]",
    "[vsyscall]",
    "[stack]",
    "[vectors]",
)
_EXCLUDED_MAP_SUFFIXES: tuple[str, ...] = (
    ".ttf",
    ".otf",
    ".ttc",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".ogg",
    ".mp3",
    ".mp4",
    ".hyb",
    ".pak",
    ".dat",
)


def _resolve_root_mode(executable: str, serial: str) -> str:
    cached = _ROOT_MODE_CACHE.get(serial)
    if cached in device.ROOT_SU_MODES:
        return cached
    for mode in device.ROOT_SU_MODES:
        remote = device.root_shell_command("id", mode)
        probe = run_owned(
            [executable, "-s", serial, "shell", remote],
            timeout=10,
            max_stdout_bytes=4096,
            max_stderr_bytes=4096,
        )
        combined = (probe.stdout or "") + " " + (probe.stderr or "")
        if (
            probe.returncode == 0
            and not probe.timed_out
            and not probe.reason_codes
            and probe.ownership_complete
            and probe.termination_complete
            and not probe.forced_tree_kill
            and "uid=0" in combined
        ):
            _ROOT_MODE_CACHE[serial] = mode
            return mode
    return "su_c"


def _adb(serial: str, command: str, limit: int = 1024**2) -> str:
    executable = tools.adb_path()
    if not executable:
        raise ValueError("adb_unavailable")
    mode = _resolve_root_mode(executable, serial)
    remote = device.root_shell_command(command, mode)
    run = run_owned([executable, "-s", serial, "shell", remote], timeout=15,
                    max_stdout_bytes=limit, max_stderr_bytes=65536)
    if run.returncode != 0 or run.timed_out or run.reason_codes or not run.ownership_complete or not run.termination_complete or run.forced_tree_kill:
        raise ValueError("adb_command_failed")
    return run.stdout


def _adb_shell_plain(serial: str, argv_after_shell: list[str], *, timeout: float = 15.0, limit: int = 262144) -> str:
    executable = tools.adb_path()
    if not executable:
        raise ValueError("adb_unavailable")
    run = run_owned(
        [executable, "-s", serial, "shell", *argv_after_shell],
        timeout=timeout,
        max_stdout_bytes=limit,
        max_stderr_bytes=65536,
    )
    if run.returncode != 0 or run.timed_out or run.reason_codes or not run.ownership_complete or not run.termination_complete or run.forced_tree_kill:
        raise ValueError("adb_command_failed")
    return run.stdout


def _validate_page_size(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("invalid_page_size")
    if not (_MIN_PAGE_SIZE <= value <= _MAX_PAGE_SIZE) or (value & (value - 1)) != 0:
        raise ValueError("invalid_page_size")
    return value


def probe_device_page_size_info(serial: str | None) -> tuple[int, str, str | None]:
    """Query device kernel page size via ``getconf PAGESIZE`` and return ``(size, source, error)``."""
    if not isinstance(serial, str) or not _SERIAL_RE.fullmatch(serial):
        return (_PAGE_SIZE, "fallback_default", "invalid_serial")
    try:
        tok = _adb(serial, "getconf PAGESIZE", 4096).strip()
        if tok.isascii() and tok.isdigit() and len(tok) <= 6:
            parsed = int(tok)
            if _MIN_PAGE_SIZE <= parsed <= _MAX_PAGE_SIZE and (parsed & (parsed - 1)) == 0:
                return (parsed, "probed", None)
        return (_PAGE_SIZE, "fallback_default", "probe_empty_or_malformed")
    except Exception:  # noqa: BLE001 — offline or unsupported getconf falls back to 4096
        logger.debug("[recovery] 探测设备页大小失败，回退 4096", exc_info=True)
        return (_PAGE_SIZE, "fallback_default", "probe_failed")


def probe_device_page_size(serial: str | None) -> int:
    """Query device kernel page size via ``getconf PAGESIZE`` (4096..65536 power of two; fallback 4096)."""
    return probe_device_page_size_info(serial)[0]


def _resolve_page_size(serial: str, plan_value: Any) -> tuple[int, str, str | None]:
    probed_ps, ps_source, ps_err = probe_device_page_size_info(serial)
    if plan_value is not None:
        plan_ps = _validate_page_size(plan_value)
        if ps_source == "probed" and plan_ps != probed_ps:
            raise ValueError("runtime_page_size_mismatch")
        return (plan_ps, ps_source if ps_source == "probed" else "plan_unverified", ps_err)
    return (probed_ps, ps_source, ps_err)


def select_memory_ranges_from_maps(
    raw_maps: str,
    package: str = "",
    *,
    max_ranges: int = _MAX_RANGES,
    max_chunk_bytes: int = _MAX_CHUNK_BYTES,
    max_total_bytes: int = _MAX_TOTAL_BYTES,
    page_size: int = _PAGE_SIZE,
) -> list[dict[str, int]]:
    """Prioritize readable DEX/memfd/app-dalvik/anon regions from ``/proc/<pid>/maps``.

    Excludes ``/system/``, ``/apex/``, ``/vendor/``, ``boot.art/oat/vdex``, and chunks
    regions larger than ``max_chunk_bytes`` into page-aligned slices capped at
    ``max_ranges`` and ``max_total_bytes`` (default 32 chunks / 32 MiB).
    """
    ps = _validate_page_size(page_size)
    candidates: list[tuple[int, int, int]] = []  # (priority_tier, start, end)
    pkg_token = package.strip()
    for line in raw_maps.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5 or not parts[1].startswith("r"):
            continue
        bounds = parts[0].split("-", 1)
        if len(bounds) != 2:
            continue
        try:
            start = int(bounds[0], 16)
            end = int(bounds[1], 16)
        except ValueError:
            logger.debug("[recovery] 跳过无法解析的 maps 地址段：%s", parts[0])
            continue
        size = end - start
        if size < ps or start % ps != 0 or size % ps != 0:
            continue
        name = parts[5].strip() if len(parts) > 5 else ""
        lower = name.lower()
        if any(lower.startswith(prefix) for prefix in _EXCLUDED_MAP_PREFIXES):
            continue
        if any(tok in lower for tok in _EXCLUDED_MAP_TOKENS):
            continue
        if lower.endswith(_EXCLUDED_MAP_SUFFIXES):
            continue
        if lower.endswith(".so") and "(deleted)" not in lower:
            continue

        if "(deleted)" in lower and any(k in lower for k in (".dex", ".jar", ".apk", ".vdex")):
            tier = 0
        elif lower.startswith("memfd:") or "/memfd:" in lower:
            tier = 1
        elif "(deleted)" in lower:
            tier = 1
        elif (
            (pkg_token and pkg_token.lower() in lower)
            or any(k in lower for k in (".dex", ".vdex", ".odex", "dalvik-classes", "dalvik-main", "anon:dalvik"))
        ):
            tier = 2
        elif not name or lower.startswith("[anon:"):
            tier = 3
        else:
            continue
        candidates.append((tier, start, end))

    candidates.sort(key=lambda item: (item[0], item[1]))
    selected: list[dict[str, int]] = []
    total = 0
    for _tier, start, end in candidates:
        cursor = start
        while cursor < end and len(selected) < max_ranges and total < max_total_bytes:
            remaining_region = end - cursor
            remaining_budget = max_total_bytes - total
            chunk = min(remaining_region, max_chunk_bytes, remaining_budget)
            chunk = (chunk // ps) * ps
            if chunk < ps:
                break
            selected.append({"address": cursor, "size": chunk})
            cursor += chunk
            total += chunk
        if len(selected) >= max_ranges or total >= max_total_bytes:
            break
    return selected


def locate_apk_mapped_native_libs(raw_maps: str, apk: Path, package: str, *, max_rows: int = 64) -> list[dict[str, Any]]:
    """``extractNativeLibs="false"`` 时 ``.so`` 直接从 ``base.apk`` 映射：按 maps 的文件偏移定位成员。

    只认 ``…/base.apk`` 的映射行（``apk`` 须为同一 base APK）；偏移落在某个未压缩 ``lib/<abi>/*.so`` 成员的数据区内
    才记一行（``map_start`` 即该 ``.so`` 在进程内的基址 + ``member_offset``）。读不到 APK 或无命中返回空表。
    """
    import zipfile

    try:
        with zipfile.ZipFile(apk) as archive:
            spans = []
            with apk.open("rb") as stream:
                for info in archive.infolist():
                    if not (info.filename.startswith("lib/") and info.filename.endswith(".so")) or info.compress_type != 0:
                        continue
                    stream.seek(info.header_offset)
                    header = stream.read(30)
                    if len(header) != 30 or header[:4] != b"PK\x03\x04":
                        continue
                    name_len, extra_len = struct.unpack_from("<HH", header, 26)
                    data = info.header_offset + 30 + name_len + extra_len
                    spans.append((data, data + info.file_size, info.filename))
    except (OSError, zipfile.BadZipFile, ValueError):
        return []
    rows: list[dict[str, Any]] = []
    for line in raw_maps.splitlines():
        parts = line.split(None, 5)
        # 只有 base.apk 的成员表可用：split_*.apk 的同偏移不属于 base.apk 的成员。
        mapped = parts[5].strip() if len(parts) >= 6 else ""
        # 安装目录形如 /data/app/[~~x/]<package>-<suffix>/base.apk：只认目标包的安装目录。
        if not mapped.endswith("/base.apk") or not mapped.rsplit("/", 2)[-2].startswith(package + "-"):
            continue
        try:
            start, end = (int(v, 16) for v in parts[0].split("-", 1))
            offset = int(parts[2], 16)
        except ValueError:
            logger.debug("[recovery] 跳过无法解析的 maps 行：%s", parts[0])
            continue
        for lo, hi, member in spans:
            if lo <= offset < hi:
                rows.append({"member": member, "member_offset": offset - lo, "map_start": hex(start),
                             "map_end": hex(end), "perms": parts[1], "file_offset": hex(offset),
                             "mapped_apk": parts[5].strip()})
                break
        if len(rows) >= max_rows:
            break
    return rows


_CDEX_MAX_STRINGS = 65536
_CDEX_MAX_STRING_BYTES = 4096
_CDEX_MAX_TOTAL_BYTES = 4 * 1024**2


def _mutf8(data: bytes) -> str | None:
    """Modified UTF-8 (``C0 80`` 表示 NUL、补充平面用代理对) → str；不合法返回 None。"""
    try:
        text = data.replace(b"\xc0\x80", b"\x00").decode("utf-8", errors="surrogatepass")
        return text.encode("utf-16-le", errors="surrogatepass").decode("utf-16-le")
    except UnicodeError:
        return None


def extract_compact_dex_strings(raw: bytes, start: int, *, budget: list[int] | None = None,
                                count_budget: list[int] | None = None) -> tuple[list[str], dict[str, Any]]:
    """读 ``raw[start:]`` 处 CompactDex 的字符串表（Android 12–16 vdex 内 cdex 共享数据区）。

    CompactDex 的 ``string_data_off`` 相对 ``begin + data_off``（多个 cdex 共用的共享数据区）。
    只读落在已采集字节内的条目；越界计入 ``out_of_range``，不猜测、不补读。``budget`` 为
    跨文件共享的剩余字节数，``count_budget`` 为跨文件共享的剩余条数（均为单元素列表）。
    """
    stats: dict[str, Any] = {"string_ids": 0, "strings_extracted": 0, "out_of_range": 0, "invalid": 0,
                             "truncated": False}
    if start + 0x70 > len(raw):
        stats["invalid"] = 1
        return [], stats
    ids_size, ids_off = struct.unpack_from("<II", raw, start + 0x38)
    data_size, data_off = struct.unpack_from("<II", raw, start + 0x68)
    stats["string_ids"] = ids_size
    remaining = budget if budget is not None else [_CDEX_MAX_TOTAL_BYTES]
    left = count_budget if count_budget is not None else [_CDEX_MAX_STRINGS]
    out: list[str] = []
    data_base = start + data_off
    data_end = data_base + data_size
    for i in range(ids_size):
        if left[0] <= 0:
            stats["truncated"] = True
            break
        id_pos = start + ids_off + 4 * i
        if id_pos + 4 > len(raw):
            stats["out_of_range"] += ids_size - i
            break
        pos = data_base + struct.unpack_from("<I", raw, id_pos)[0]
        if not data_base <= pos < data_end:
            stats["invalid"] += 1  # 指向共享数据区之外：表本身不一致
            continue
        if pos >= len(raw):
            stats["out_of_range"] += 1
            continue
        uleb_end = pos
        while uleb_end < len(raw) and raw[uleb_end] & 0x80 and uleb_end - pos < 4:  # uleb128 utf16_size（≤5 字节）
            uleb_end += 1
        if uleb_end >= len(raw) or raw[uleb_end] & 0x80:
            stats["invalid"] += 1
            continue
        pos = uleb_end + 1
        end = raw.find(b"\x00", pos, min(len(raw), data_end, pos + _CDEX_MAX_STRING_BYTES + 1))
        if end < 0:
            stats["out_of_range" if pos + _CDEX_MAX_STRING_BYTES >= len(raw) else "invalid"] += 1
            continue
        if end - pos > remaining[0]:
            stats["truncated"] = True
            break
        text = _mutf8(raw[pos:end])
        if text is None:
            stats["invalid"] += 1
            continue
        remaining[0] -= end - pos
        left[0] -= 1
        out.append(text)
    stats["strings_extracted"] = len(out)
    return out, stats


def _identity(serial: str, pid: int, process_name: str) -> dict:
    name = _adb(serial, f"cat /proc/{pid}/cmdline", 65536).split("\x00")[0].strip()
    if name != process_name:
        raise ValueError("runtime_process_name_mismatch")
    stat = _adb(serial, f"cat /proc/{pid}/stat", 65536)
    start = stat[stat.rfind(")") + 2:].split()[19]
    return {"pid": pid, "process_name": name, "start_ticks": start}


def _ranges(
    serial: str,
    pid: int,
    config: dict,
    folder: Path,
    *,
    page_size: int | None = None,
) -> list[dict]:
    if page_size is not None:
        ps = _validate_page_size(page_size)
    else:
        ps, _, _ = _resolve_page_size(serial, config.get("page_size"))
    raw_maps = _adb(serial, f"cat /proc/{pid}/maps")
    (folder / "maps.txt").write_text(raw_maps, encoding="utf-8")
    readable = []
    for line in raw_maps.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5 or not parts[1].startswith("r"):
            continue
        start, end = (int(v, 16) for v in parts[0].split("-"))
        readable.append({"start": start, "end": end, "name": parts[5] if len(parts) > 5 else ""})
    selections = config.get("ranges")
    if selections is None:
        if config.get("auto_select_maps") is True:
            selections = select_memory_ranges_from_maps(
                raw_maps,
                str(config.get("process_name") or ""),
                page_size=ps,
            )
            if not selections:
                raise ValueError("no_candidate_memory_ranges")
        else:
            match = config.get("map_name_contains")
            if not isinstance(match, str) or not 4 <= len(match) <= 256:
                raise ValueError("explicit_runtime_ranges_required")
            selections = [{"address": row["start"], "size": row["end"] - row["start"]}
                          for row in readable if match in row["name"]]
    if not isinstance(selections, list) or not 1 <= len(selections) <= 32:
        raise ValueError("runtime_ranges_missing_or_budget")
    ranges, total = [], 0
    for selection in selections:
        address = integer(selection.get("address"))
        size = integer(selection.get("size"), 112, 8 * 1024**2)
        if address % ps or size % ps:
            raise ValueError("runtime_ranges_require_page_alignment")
        if not any(row["start"] <= address and address + size <= row["end"] for row in readable):
            raise ValueError("runtime_range_not_readable")
        total += size
        if total > 32 * 1024**2:
            raise ValueError("runtime_range_byte_budget")
        ranges.append({"address": hex(address), "size": size})
    return ranges


def _record_capture_failure(path: Path, error: Exception) -> None:
    failed: dict[str, Any] = json_value(read_bytes(path)) if path.exists() else {"dex_files": []}
    code = str(error) if isinstance(error, ValueError) and re.fullmatch(r"[a-z_]{1,80}", str(error)) else "runtime_capture_failed"
    if isinstance(error, ImportError):
        code = "optional_dependency_unavailable"
    failed.update(
        state="unsupported" if isinstance(error, ImportError) else "failed",
        reason_codes=sorted(set(failed.get("reason_codes", []) + [code])),
        exception_type=type(error).__name__,
    )
    write_json(path, failed)


def capture(config: dict, folder: Path) -> dict:
    serial = config.get("serial")
    name = config.get("process_name")
    if not isinstance(serial, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", serial):
        raise ValueError("runtime_serial_required")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.:$-]{1,200}", name):
        raise ValueError("runtime_process_name_required")
    pid = integer(config.get("pid"), 1, 2**31 - 1)
    seconds = integer(config.get("seconds", 5), 1, 60)
    if config.get("backend") not in {"proc_mem", "frida"}:
        raise ValueError("runtime_backend_unsupported")
    modules = config.get("modules", [])
    if config.get("backend") == "frida":
        if not isinstance(modules, list) or len(modules) > 16 or not all(isinstance(m, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", m) for m in modules):
            raise ValueError("runtime_module_selection_invalid")
        import frida  # type: ignore[import-not-found]  # optional dynamic extra; checked before device access
    before = _identity(serial, pid, name)
    page_size, ps_source, ps_err = _resolve_page_size(serial, config.get("page_size"))
    run_id = uuid.uuid4().hex
    reason_codes = ["page_size_probe_fallback"] if ps_err is not None else []
    receipt: dict[str, Any] = {
        "state": "running", "reason_codes": reason_codes, "run_id": run_id, "serial": serial,
        "identity": before, "page_size": page_size, "page_size_source": ps_source,
        "ranges": [], "backend": config.get("backend"),
        "dex_files": [], "compact_dex_inventory": [], "source_binding_verified": False,
        "started_unix_ns": time.time_ns(),
    }
    if ps_err is not None:
        receipt["page_size_probe_error"] = ps_err
    capture_path = folder / "capture.json"
    write_json(capture_path, receipt)
    try:
        ranges = _ranges(serial, pid, config, folder, page_size=page_size)
    except Exception as error:
        _record_capture_failure(capture_path, error)
        raise
    receipt["ranges"] = ranges
    write_json(capture_path, receipt)
    output = folder / "dex"
    output.mkdir()
    events = folder / "events.jsonl"
    seen: dict[str, str] = {}
    received_bytes = 0
    cdex_budget = [_CDEX_MAX_TOTAL_BYTES]
    cdex_count_budget = [_CDEX_MAX_STRINGS]

    def save_dex(data: bytes, address: str) -> None:
        nonlocal received_bytes
        if len(data) > 8 * 1024**2 or received_bytes + len(data) > 32 * 1024**2 or len(receipt["dex_files"]) >= 32:
            receipt["reason_codes"].append("dex_capture_budget")
            return
        received_bytes += len(data)
        digest = sha256(data)
        path = output / (digest + ".dex")
        if digest not in seen:
            path.write_bytes(data)
        receipt["dex_files"].append({"path": str(path.resolve()), "sha256": digest, "size": len(data),
                                     "address": address, "duplicate_of": seen.get(digest)})
        seen[digest] = str(path.resolve())
        write_json(folder / "capture.json", receipt)

    if config.get("backend") == "proc_mem":
        # Root, ptrace-free reads of only preselected pages; no SIGSTOP or process changes.
        for region in ranges:
            address, size = int(region["address"], 16), region["size"]
            text = _adb(
                serial,
                f"dd if=/proc/{pid}/mem bs={page_size} skip={address // page_size} count={size // page_size} 2>/dev/null | base64",
                12 * 1024**2,
            )
            raw = base64.b64decode("".join(text.split()), validate=True)
            if len(raw) != size:
                receipt["reason_codes"].append("proc_memory_short_read")
                continue
            for match in re.finditer(rb"dex\n0[0-9]{2}\x00", raw):
                start = match.start()
                if start + 36 > len(raw):
                    continue
                length = int.from_bytes(raw[start + 32:start + 36], "little")
                if length < 112 or start + length > len(raw):
                    receipt["reason_codes"].append("dex_outside_selected_range")
                else:
                    save_dex(raw[start:start + length], hex(address + start))
            for cmatch in re.finditer(rb"cdex(?:0[0-9]{2}|\n0[0-9]{2})\x00", raw):
                if len(receipt["compact_dex_inventory"]) >= 64:
                    break
                cstart = cmatch.start()
                clen = int.from_bytes(raw[cstart + 32:cstart + 36], "little") if cstart + 36 <= len(raw) else 0
                strings, cstats = extract_compact_dex_strings(raw, cstart, budget=cdex_budget,
                                                              count_budget=cdex_count_budget)
                row: dict[str, Any] = {
                    "address": hex(address + cstart),
                    "magic": cmatch.group(0).rstrip(b"\x00").decode("ascii", errors="replace"),
                    "file_size": clen,
                    **cstats,
                }
                if strings:
                    strings_path = folder / "cdex_strings" / f"{address + cstart:x}.json"
                    strings_path.parent.mkdir(exist_ok=True)
                    payload = json.dumps(strings, ensure_ascii=False).encode("utf-8")
                    strings_path.write_bytes(payload)
                    row.update(strings_file=str(strings_path.resolve()), strings_sha256=sha256(payload))
                if cstats["out_of_range"]:
                    receipt["reason_codes"].append("cdex_shared_data_outside_selected_range")
                if cstats["truncated"]:
                    receipt["reason_codes"].append("cdex_string_budget")
                receipt["compact_dex_inventory"].append(row)
        events.write_text(json.dumps({"type": "end", "run_id": run_id, "seq": 1, "backend": "proc_mem"}) + "\n", encoding="utf-8")
        if config.get("jni"):
            receipt["reason_codes"].append("proc_mem_does_not_observe_jni")
    elif config.get("backend") == "frida":
        settings = {"run_id": run_id, "ranges": ranges, "jni": config.get("jni") is True,
                    "modules": modules, "event_limit": 10000, "max_dex_size": 8 * 1024**2,
                    "byte_limit": 32 * 1024**2}
        source = "const CONFIG = " + json.dumps(settings) + ";\n" + files("fxapk.dynamic").joinpath("frida_js/recovery_observer.js").read_text(encoding="utf-8")
        session = script = None
        count = 0
        with events.open("w", encoding="utf-8") as stream:
            def message(value, binary):
                nonlocal count
                if count >= 10001:
                    receipt["reason_codes"].append("host_event_budget")
                    return
                count += 1
                try:
                    payload = value.get("payload") if value.get("type") == "send" else None
                    if not isinstance(payload, dict):
                        receipt["reason_codes"].append("frida_script_error")
                        return
                    encoded = json.dumps(payload, ensure_ascii=False)
                    if len(encoded.encode("utf-8")) > 65536:
                        receipt["reason_codes"].append("host_event_size_budget")
                        return
                    stream.write(encoded + "\n")
                    stream.flush()
                    if payload.get("type") == "error":
                        receipt["reason_codes"].append(str(payload.get("reason_code", "observer_error")))
                    if payload.get("type") == "dex" and binary is not None:
                        save_dex(bytes(binary), str(payload.get("address")))
                except Exception:
                    receipt["reason_codes"].append("observer_message_failed")
            try:
                device = frida.get_device(serial, timeout=5)
                session = device.attach(pid)
                script = session.create_script(source)
                script.on("message", message)
                script.load()
                time.sleep(seconds)
                end = script.exports_sync.finish()
                if end.get("truncated"):
                    receipt["reason_codes"].append("observer_event_budget")
            finally:
                if script is not None:
                    try:
                        script.unload()
                    except Exception:
                        receipt["reason_codes"].append("observer_unload_failed")
                if session is not None:
                    try:
                        session.detach()
                    except Exception:
                        receipt["reason_codes"].append("observer_detach_failed")
    else:
        raise ValueError("runtime_backend_unsupported")
    # Preserve collected bytes and errors even if the process exits before the final identity check.
    write_json(folder / "capture.json", receipt)
    after = _identity(serial, pid, name)
    if after != before:
        receipt["reason_codes"].append("runtime_identity_changed")
    if not seen:
        receipt["reason_codes"].append("no_dex_in_selected_ranges")
    receipt.update(state="partial" if receipt["reason_codes"] else "ok", finished_unix_ns=time.time_ns(),
                   reason_codes=sorted(set(receipt["reason_codes"])), events_sha256=sha256(events.read_bytes()))
    write_json(folder / "capture.json", receipt)
    return receipt


def _run(plan_path: Path, output: Path, progress=None, *, retain_review_inputs: bool = False) -> dict:
    raw = read_bytes(plan_path, 1024**2)
    plan = json_value(raw)
    if not isinstance(plan, dict) or plan.get("schema_version") != "fxapk.runtime-recovery.v1":
        raise ValueError("runtime_plan_schema_invalid")
    apk = Path(plan["apk"])
    if not apk.is_absolute():
        apk = plan_path.parent / apk
    sample = file_hash(apk, 1024**3)
    if sample != plan.get("sample_sha256"):
        raise ValueError("runtime_sample_hash_mismatch")
    if output.exists() or output.is_symlink():
        raise ValueError("runtime_output_exists")
    output.mkdir(parents=True)
    (output / "plan.json").write_bytes(raw)
    capture_dir = output / "capture"
    capture_dir.mkdir()
    config_path = capture_dir / "config.json"
    write_json(config_path, plan["capture"])
    receipt = {"schema_version": "fxapk.runtime-recovery-result.v1", "sample_sha256": sample,
               "state": "running", "source_binding_verified": False, "stages": []}
    write_json(output / "recovery.json", receipt)

    def stage(identifier, state, reasons=None, **extra):
        row = {"id": identifier, "state": state, "reason_codes": reasons or [], **extra}
        receipt["stages"].append(row)
        write_json(output / "recovery.json", receipt)
        if progress:
            progress(row)

    if progress:
        progress({"id": "capture", "state": "running"})
    execution = _process([sys.executable, "-m", "fxapk.dynamic.recovery", str(config_path.resolve()), str(capture_dir.resolve())],
                         output / "capture-process", time.monotonic() + 180, allow_device=True)
    capture_path = capture_dir / "capture.json"
    captured = json_value(read_bytes(capture_path)) if capture_path.exists() else {"state": "failed", "reason_codes": ["capture_receipt_missing"], "dex_files": []}
    if execution["state"] != "ok":
        captured.update(state=execution["state"], reason_codes=sorted(set(captured.get("reason_codes", []) + execution["reason_codes"])))
        write_json(capture_path, captured)
    maps_path = capture_dir / "maps.txt"
    target_package = str(plan["capture"].get("process_name") or "").split(":", 1)[0]
    apk_native = (locate_apk_mapped_native_libs(maps_path.read_text(encoding="utf-8"), apk, target_package)
                  if maps_path.is_file() and target_package else [])
    stage("capture", captured["state"], captured.get("reason_codes", []),
          **({"apk_mapped_native_libs": apk_native} if apk_native else {}))
    tasks = []
    seen = set()
    identity_changed = "runtime_identity_changed" in (captured.get("reason_codes") or [])
    if captured["state"] in {"ok", "partial"} and not identity_changed:
        for row in captured.get("dex_files", []):
            if row["sha256"] in seen:
                continue
            seen.add(row["sha256"])
            tasks.append({"id": "dex_" + str(len(seen)), "kind": "dex", "input": row["path"],
                          "sha256": row["sha256"], "targets": plan.get("targets", []), "jadx": True})
        if plan["capture"].get("jni"):
            tasks.append({"id": "jni_observation", "kind": "jni", "input": str((capture_dir / "events.jsonl").resolve()),
                          "sha256": captured["events_sha256"], "run_id": captured["run_id"]})
    report_path = None
    if seen:
        report_dir = output / "reanalyzed"
        execution = _process([sys.executable, "-m", "fxapk.cli", "analyze", str(apk.resolve()), "--offline", "--extra-dex",
                              str((capture_dir / "dex").resolve()), "--fmt", "json,html", "--out", str(report_dir.resolve())],
                             output / "reanalyze-process", time.monotonic() + 300)
        candidates = list(report_dir.glob("*.json")) if report_dir.exists() else []
        for candidate in candidates:
            value = json_value(read_bytes(candidate))
            if isinstance(value, dict) and value.get("meta", {}).get("sample_sha256") == sample:
                report_path = candidate
                extra_dex = value.get("meta", {}).get("extra_dex_visibility")
                expected_count = len(seen)
                counts = {key: extra_dex.get(key) for key in ("requested", "loaded", "failed")} if isinstance(extra_dex, dict) else {}
                execution["extra_dex_visibility"] = counts
                if (any(type(counts.get(key)) is not int for key in ("requested", "loaded", "failed"))
                        or counts.get("requested") != expected_count or counts.get("loaded") != expected_count
                        or counts.get("failed") != 0):
                    if execution["state"] == "ok":
                        execution["state"] = "partial"
                    execution["reason_codes"] = sorted(set([*execution["reason_codes"], "reanalyzed_extra_dex_not_loaded"]))
                analysis_status = value.get("analysis_status")
                if analysis_status != "complete":
                    state = "partial" if analysis_status == "partial" else "failed"
                    if execution["state"] == "ok" or state == "failed":
                        execution["state"] = state
                    reason = ("reanalyzed_report_" + analysis_status
                              if analysis_status in {"partial", "failed"} else "reanalyzed_report_status_invalid")
                    execution["reason_codes"] = sorted(set([*execution["reason_codes"], reason]))
                break
        if report_path is None:
            execution.update(state="failed", reason_codes=sorted(set([
                *execution["reason_codes"], "reanalyzed_report_missing"])))
        stage("reanalyze", execution["state"], execution["reason_codes"],
              extra_dex_visibility=execution.get("extra_dex_visibility", {}))
    else:
        stage("reanalyze", "not_run", ["runtime_identity_changed"] if identity_changed else ["no_verified_capture_dex"])
    for task in plan.get("tasks", []):
        task = dict(task)
        source = Path(task["input"])
        task["input"] = str((source if source.is_absolute() else plan_path.parent / source).resolve())
        tasks.append(task)
    # A failed capture remains a report task even if independent offline tasks succeed.
    acquisition_path = output / "acquisition.json"
    write_json(acquisition_path, receipt)
    tasks.insert(0, {"id": "runtime_acquisition", "kind": "acquisition", "input": str(acquisition_path.resolve()),
                     "sha256": sha256(acquisition_path.read_bytes())})
    independent_result = False
    if tasks:
        manifest = output / "review-plan.json"
        write_json(manifest, {"schema_version": "fxapk.offline-review.v1", "sample_sha256": sample, "tasks": tasks})
        try:
            reviewed = review_run(manifest, output / "reviewed", report_path, progress,
                                  retain_inputs=retain_review_inputs)
            independent_result = any(row["id"] != "runtime_acquisition" and row["state"] in {"ok", "partial"}
                                     for row in reviewed["tasks"])
            stage("review", reviewed["state"], sorted({reason for row in reviewed["tasks"] for reason in row["reason_codes"]}))
        except Exception as error:
            stage("review", "failed", ["runtime_review_failed"], exception_type=type(error).__name__)
    else:
        stage("review", "not_run", ["no_review_inputs"])
    receipt["state"] = "ok" if all(s["state"] == "ok" for s in receipt["stages"]) else "partial"
    if not independent_result and not any(s["id"] != "review" and s["state"] in {"ok", "partial"} for s in receipt["stages"]):
        receipt["state"] = "failed"
    write_json(output / "recovery.json", receipt)
    return receipt


def _resolve_package_pid(serial: str, package: str) -> tuple[int, str] | None:
    """Resolve live PID and verified ``/proc/<pid>/cmdline`` for *package* (main process preferred)."""
    try:
        raw_pids = _adb(serial, f"pidof {package}", 16384)
    except ValueError:
        return None
    fallback: tuple[int, str] | None = None
    for tok in raw_pids.split():
        if not tok.isdigit():
            continue
        pid = int(tok)
        if pid <= 0 or pid > 2**31 - 1:
            continue
        try:
            cmdline = _adb(serial, f"cat /proc/{pid}/cmdline", 65536).split("\x00")[0].strip()
        except ValueError:
            logger.debug("[recovery] 跳过无法读取 cmdline 的 PID=%d", pid)
            continue
        if cmdline == package:
            return pid, cmdline
        if cmdline.startswith(package + ":") and fallback is None:
            fallback = (pid, cmdline)
    return fallback


def _launch_package_for_recovery(serial: str, package: str) -> None:
    """Best-effort launch *package* on *serial* via list-argv ``adb shell monkey``."""
    try:
        _adb_shell_plain(
            serial,
            ["monkey", "-p", package, "-c", "android.intent.category.LAUNCHER", "1"],
            timeout=15.0,
        )
    except ValueError:
        logger.debug("[recovery] monkey 启动 %s 失败，尝试 resolve-activity", package, exc_info=True)
        try:
            resolved = _adb_shell_plain(
                serial,
                ["cmd", "package", "resolve-activity", "--brief", package],
                timeout=10.0,
            )
            activity = next(
                (line.strip() for line in reversed(resolved.splitlines()) if "/" in line and not line.startswith("priority=")),
                "",
            )
            if activity and re.fullmatch(r"[A-Za-z0-9_./$:-]{3,256}", activity):
                _adb_shell_plain(serial, [f"am start -n {device._shq(activity)}"], timeout=10.0)
        except ValueError:
            logger.debug("[recovery] am start %s 失败", package, exc_info=True)


def _pull_base_apk(serial: str, package: str, destination: Path) -> Path:
    """Pull installed base APK via ``pm path`` with strict 256 MiB cap and no-symlink check."""
    executable = tools.adb_path()
    if not executable:
        raise ValueError("adb_unavailable")
    pm_out = _adb(serial, f"pm path {package}", 65536)
    candidates: list[str] = []
    for line in pm_out.splitlines():
        line = line.strip()
        if line.startswith("package:"):
            remote = line[len("package:"):].strip()
            if _SAFE_REMOTE_APK_RE.fullmatch(remote):
                candidates.append(remote)
    if not candidates:
        raise ValueError("package_apk_path_not_found")
    chosen = next((p for p in candidates if p.endswith("/base.apk")), candidates[0])
    size_out = _adb(serial, f"wc -c < {chosen}", 4096).strip()
    size_tok = size_out.split()[0] if size_out else ""
    if not size_tok.isdigit() or int(size_tok) <= 0:
        raise ValueError("apk_size_unreadable")
    if int(size_tok) > _MAX_PULLED_APK_BYTES:
        raise ValueError("pulled_apk_oversize")
    if destination.exists() or destination.is_symlink():
        raise ValueError("pulled_apk_destination_exists")
    pull_res = run_owned(
        [executable, "-s", serial, "pull", chosen, str(destination)],
        timeout=60,
        max_stdout_bytes=65536,
        max_stderr_bytes=65536,
    )
    if (
        pull_res.returncode != 0
        or pull_res.timed_out
        or pull_res.reason_codes
        or not pull_res.ownership_complete
        or not pull_res.termination_complete
        or pull_res.forced_tree_kill
        or destination.is_symlink()
        or not destination.is_file()
    ):
        raise ValueError("apk_pull_failed")
    if destination.stat().st_size <= 0 or destination.stat().st_size > _MAX_PULLED_APK_BYTES:
        raise ValueError("pulled_apk_oversize")
    return destination


def run_package(
    package: str,
    output: Path,
    *,
    serial: str | None = None,
    apk: Path | None = None,
    backend: str = "proc_mem",
    launch: bool = True,
    wait_seconds: int = 5,
    progress=None,
    retain_review_inputs: bool = False,
) -> dict:
    """Package-based automatic runtime DEX recovery + offline ``--extra-dex`` reanalysis."""
    if not device.is_valid_package(package):
        raise ValueError("invalid_package_name")
    target_serial = serial or device.select_target_serial()
    if not isinstance(target_serial, str) or not _SERIAL_RE.fullmatch(target_serial):
        raise ValueError("runtime_serial_required")
    if backend not in {"proc_mem", "frida"}:
        raise ValueError("runtime_backend_unsupported")
    seconds = integer(wait_seconds, 1, 60)
    if output.exists() or output.is_symlink():
        raise ValueError("runtime_output_exists")

    resolved = _resolve_package_pid(target_serial, package)
    if resolved is None and launch:
        _launch_package_for_recovery(target_serial, package)
        deadline = time.monotonic() + float(seconds)
        while time.monotonic() < deadline:
            resolved = _resolve_package_pid(target_serial, package)
            if resolved is not None:
                break
            time.sleep(0.5)
    if resolved is None:
        raise ValueError("runtime_package_pid_not_found")
    pid, proc_name = resolved

    with tempfile.TemporaryDirectory(prefix="fxapk-recover-pkg-") as staging:
        stage_dir = Path(staging)
        if apk is not None:
            if apk.is_symlink() or not apk.is_file():
                raise ValueError("runtime_apk_invalid")
            base_apk = apk
        else:
            base_apk = _pull_base_apk(target_serial, package, stage_dir / "base.apk")
        sample_sha = file_hash(base_apk, _MAX_PULLED_APK_BYTES)
        plan_payload = {
            "schema_version": "fxapk.runtime-recovery.v1",
            "apk": str(base_apk.resolve()),
            "sample_sha256": sample_sha,
            "capture": {
                "serial": target_serial,
                "pid": pid,
                "process_name": proc_name,
                "backend": backend,
                "seconds": seconds,
                "auto_select_maps": True,
            },
        }
        plan_path = stage_dir / "package-plan.json"
        write_json(plan_path, plan_payload)
        return run(plan_path, output, progress=progress, retain_review_inputs=retain_review_inputs)


def run(plan_path: Path, output: Path, progress=None, *, retain_review_inputs: bool = False) -> dict:
    existed = output.exists()
    try:
        return _run(plan_path, output, progress, retain_review_inputs=retain_review_inputs)
    except Exception as error:
        if not existed and (output / "recovery.json").exists():
            receipt = json_value(read_bytes(output / "recovery.json"))
            code = str(error) if isinstance(error, ValueError) and re.fullmatch(r"[a-z_]{1,80}", str(error)) else "runtime_chain_failed"
            receipt.update(state="failed")
            receipt["stages"].append({"id": "pipeline", "state": "failed", "reason_codes": [code],
                                       "exception_type": type(error).__name__})
            write_json(output / "recovery.json", receipt)
            return receipt
        raise


if __name__ == "__main__":
    config_file, capture_folder = map(Path, sys.argv[1:3])
    try:
        capture(json_value(read_bytes(config_file)), capture_folder)
    except Exception as error:
        _record_capture_failure(capture_folder / "capture.json", error)
        sys.exit(6)
