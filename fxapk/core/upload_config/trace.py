"""Offline correlation of authorised Android observations. Nothing is sent to a device."""

from __future__ import annotations

import json
import re
import struct
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .android import dex_header
from .model import Gap, Row, gap, sha
from .package import bounded


def _object(pairs: list[tuple[str, Any]]) -> Row:
    item = dict(pairs)
    if len(item) != len(pairs):
        raise Gap("ambiguous_trace_field")
    return item


@dataclass
class _Open:
    line: int
    ms: int
    when: datetime
    ids: list[int]
    frames: list[str]
    method: tuple[str, int, int, datetime] | None = None
    ambiguous_method: bool = False


def _frame_match(
    frames: list[str],
    matches: list[int],
    targets: list[Row],
    methods: dict[tuple[str, int], Row],
    owners: set[str],
) -> tuple[str | None, list[int]]:
    """Only a method referenced by this candidate can corroborate a frame.

    Older inventories with owners alone can identify a frame but provide no
    target-specific method evidence. They never populate dex_matches.
    """
    linked: dict[str, set[int]] = {}
    for j in matches:
        target = targets[j]
        for ref in target.get("dex_references", []):
            method = methods.get((ref["member"], ref["method_id"]))
            if method and method["name"] in target["markers"].get(method["role"], []):
                linked.setdefault(method["owner"], set()).add(j)
    fallback = None
    for frame in frames:
        owner = frame.rsplit(".", 1)[0].split("$", 1)[0]
        if owner in linked:
            return frame, sorted(linked[owner])
        if not methods and owner in owners and fallback is None:
            fallback = frame
    return fallback, []


def _time(text: str) -> datetime:
    dt = datetime.fromisoformat(text)
    if not dt.tzinfo:
        raise Gap("missing_time_zone")
    return dt


def _maps(result: Row, path: Path, digest: str) -> Row:
    data = bounded(path, 256 << 20)
    if not data.startswith(b"vdex") or sha(data) != digest:
        raise Gap("unbound_vdex")
    headers = {(d["signature"], tuple(d["counts"])): d for d in result["dex"]}
    rows = []
    for idx, m in enumerate(re.finditer(rb"(?:cdex001|dex\n0[0-9][0-9])\0", data)):
        if idx >= 512:
            raise Gap("vdex_scan_limit")
        off = m.start()
        try:
            record = headers.get(dex_header(data, off))
        except ValueError:
            # Magic bytes may also occur in string data. Account for these
            # without treating them as an observed DEX file.
            result["invalid_vdex_header_candidates"] = (
                result.get("invalid_vdex_header_candidates", 0) + 1
            )
            continue
        if not record:
            continue
        length = struct.unpack_from("<I", data, off + 32)[0]
        if length < 112 or off + length > len(data):
            continue
        compact = m[0].startswith(b"cdex")
        exact = not compact and sha(data[off : off + length]) == record["sha256"]
        rows.append(
            {
                "member": record["member"],
                "offset": off,
                "compact": compact,
                "match": "sha256" if exact else "header_only",
            }
        )
    if not rows or len({r["member"] for r in rows}) != len(result["dex"]):
        gap(result, "incomplete_vdex")
    return {"sha256": digest, "matches": rows, "scope": "original_dex_comparison_only"}


def review(result: Row, trace: Path, vdex: Path | None, package_name: str) -> None:
    if result["platform"] != "android":
        raise Gap("android_trace_only")

    def read(name: str) -> bytes:
        path = trace / name
        if path.is_symlink() or path.resolve().parent != trace.resolve():
            raise Gap("invalid_trace_path")
        return bounded(path, 8 << 20)

    records = {name: read(name) for name in ("log.json", "runtime-check.json", "confirm.json")}
    log, runtime, action = (
        json.loads(data, object_pairs_hook=_object) for data in records.values()
    )
    pid = str(log["pid"])
    if (
        not pid.isdigit()
        or int(pid) < 1
        or not str(log["process_start"]).isdigit()
        or type(log["uid"]) is not int
        or log["uid"] < 0
        or not package_name
        or log["app_proc"] != package_name
        or any(
            str(record.get("uid", log["uid"])) != str(log["uid"]) for record in (runtime, action)
        )
        or action.get("vector_match") is not True
        or {log["sha256"], runtime["sample_sha"], action["sha"]} != {result["sample_sha256"]}
        or {
            str(q)
            for q in (
                log["end_pid"],
                runtime["pid"],
                runtime["end_pid"],
                action["pid"],
                action["pid_end"],
            )
        }
        != {pid}
        or not str(log["process_start"])
        == str(runtime["process_ticks"])
        == str(action["process_start"])
    ):
        raise Gap("trace_identity_mismatch")
    begin, end, tap = map(_time, (runtime["start"], runtime["end"], action["tap_end"]))
    if (
        not _time(log["start"])
        <= begin
        <= _time(action["tap_start"])
        <= tap
        < end
        <= _time(log["end"])
    ):
        raise Gap("trace_window_mismatch")
    loaded = {v["sha"] for v in runtime["libs"].values()}
    owners = {m["owner"] for dex in result["dex"] for m in dex["methods"]}
    methods = {
        (d["member"], m["method_id"]): m
        for d in result["dex"]
        for m in d["methods"]
        if "member" in d and "method_id" in m
    }
    raw = read("connections.jsonl")
    trace_info: Row = {
        "sha256": sha(raw),
        "source_sha256": {name: sha(data) for name, data in records.items()},
        "process_start": str(log["process_start"]),
        "pid": pid,
        "uid": log["uid"],
        "action_at": tap.isoformat(),
        "source": "supplied_log",
        "events": [],
        "scope": "connect_attempt_only",
    }
    active: dict[int, _Open] = {}
    ready = False
    rows = []
    for line, text in enumerate(raw.splitlines(), 1):
        if line > 20000:
            raise Gap("event_limit")
        entry = json.loads(text, object_pairs_hook=_object)
        kind = entry["kind"]
        if kind not in ("observer_ready", "url_open", "connect", "request_method"):
            continue
        when = _time(entry["host_time"])
        if kind != "observer_ready" and not tap <= when <= end:
            continue
        if (
            any(
                key in entry and str(entry[key]) != str(log[key])
                for key in ("pid", "uid", "process_start", "app_proc")
            )
            or entry.get("sample_sha", log["sha256"]) != log["sha256"]
        ):
            raise Gap("event_process_mismatch")
        if kind == "observer_ready":
            if ready or not begin <= when <= tap or str(entry.get("pid")) != pid:
                raise Gap("event_process_mismatch")
            ready = True
            trace_info["ready_line"] = line
            continue
        if not ready:
            raise Gap("event_process_mismatch")
        tid, host, ms = entry["tid"], entry["peer"], entry["ms"]
        if type(tid) is not int or tid <= 0:
            continue
        if not isinstance(host, str) or type(ms) is not int or ms < 0:
            active.pop(tid, None)
            continue
        key = tid
        if kind == "url_open":
            active.pop(key, None)
            ids = [
                j
                for j, x in enumerate(result["targets"])
                if x["host"] == host
                and x["ip"] == host
                and x["path"]
                and x["path"] == entry.get("matched_path")
                and x["scheme"] == entry.get("proto")
                and (
                    "port" not in entry
                    or entry["port"] == x["port"]
                    or (entry["port"] == -1 and not x["explicit_port"])
                )
                and not x["redacted"]
                and x["source"] == "native_window"
                and x["member_sha256"] in loaded
            ]
            if ids:
                frames = entry.get("frames", [])
                valid = (
                    [
                        f
                        for f in frames[:24]
                        if isinstance(f, str)
                        and re.fullmatch(
                            r"[a-zA-Z_$][\w.$]{0,195}\.[a-zA-Z_$][\w$]{0,23}", f, re.ASCII
                        )
                    ]
                    if isinstance(frames, list)
                    else []
                )
                active[key] = _Open(line, ms, when, ids, valid)
            continue
        if key not in active:
            continue
        opened = active[key]
        target = result["targets"][opened.ids[0]]
        if (
            target["host"] != host
            or not 0 <= ms - opened.ms <= 1500
            or not 0 <= (when - opened.when).total_seconds() <= 3
        ):
            active.pop(key, None)
            continue
        if kind == "request_method":
            if (
                entry.get("matched_path") != target["path"]
                or entry.get("proto", target["scheme"]) != target["scheme"]
            ):
                active.pop(key, None)
            elif opened.method or entry.get("method") not in ("POST", "PUT", "PATCH", "GET"):
                opened.ambiguous_method = True
            else:
                opened.method = (entry["method"], line, ms, when)
            continue
        active.pop(key)
        if type(entry.get("port")) is not int:
            continue
        matches = [j for j in opened.ids if result["targets"][j]["port"] == entry["port"]]
        if not matches:
            continue
        method = method_line = None
        if opened.ambiguous_method or (
            opened.method and (opened.method[2] > ms or opened.method[3] > when)
        ):
            gap(result, "trace_method_ambiguous")
        elif opened.method:
            method, method_line = opened.method[:2]
        frame, dex_matches = _frame_match(
            opened.frames, matches, result["targets"], methods, owners
        )
        if len(rows) >= 64:
            raise Gap("trace_matches_limit")
        rows.append(
            {
                "thread": tid,
                "open_line": opened.line,
                "connect_line": line,
                "method": method,
                "method_line": method_line,
                "dex_frame": frame,
                "dex_matches": dex_matches,
                "elapsed_ms": ms - opened.ms,
                "matches": matches,
                "observed_at": when.isoformat(),
            }
        )
    if not ready:
        raise Gap("observer_not_bound")
    if not rows:
        gap(result, "no_correlated_connect")
    trace_info["events"] = rows
    result["trace"] = trace_info
    if vdex:
        result["vdex"] = _maps(result, vdex, runtime["vdex_memory_sha256"])
