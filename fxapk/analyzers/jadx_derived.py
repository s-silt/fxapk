"""Optional independent rendering of DEX-verified methods via selected JVM classes.

Only the trusted distribution is on the JVM class path. The sample and its
derivatives are data. A syntactically valid listing does not establish scope,
types, equivalence of exceptional paths, or successful original decompilation.
"""
from __future__ import annotations

import base64
import io
import os
import re
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import BinaryIO, cast

from fxapk.core import dex_query as dq
from fxapk.core import proctree
from fxapk.core.bounded_io import has_unsafe_link_in_chain, read_limited

from . import jadx_method_proof as proof
from .jadx_focused import _has_method_code, _read, _sha

_MIB = 1024 * 1024
_MAX_GROUPS = 8
_OWNER = re.compile(r"L[A-Za-z0-9_$]+(?:/[A-Za-z0-9_$]+)*;")
_SYNTAX = ("parse_errors", "tries", "catches", "throws", "finally_blocks", "empty_finally")
_COMMON = ("target_index", "method_descriptor_sha256", "code_item_offset", "dex_ordinal", "dex_sha256")


def _check(value: object) -> None:
    if not value:
        raise ValueError("invalid_derived_evidence")


def _prepare(
    folder: Path, apk: str, extras: list[str], identity: str, descriptors: dict[int, str], records: list[dict],
) -> tuple[dict[int, set[str]], list[str], dict[Path, str]]:
    groups: dict[int, set[str]] = {}
    requests = bytearray()
    owners: dict[str, int] = {}
    seen: set[str] = set()
    _check(0 < len(records) == len(descriptors) <= 64)
    for row in records:
        desc = descriptors[row["target_index"]]
        owner, delim, method = desc.partition("->")
        ordinal = row["dex_ordinal"]
        _check(type(ordinal) is int and 0 <= ordinal < 32)
        _check(delim and method and len(owner) <= 1024 and _OWNER.fullmatch(owner))
        _check(owners.setdefault(owner, ordinal) == ordinal and desc not in seen)
        seen.add(desc)
        data = desc.encode()
        _check(len(data) <= 8192 and _sha(data) == row["method_descriptor_sha256"])
        requests.extend(base64.b64encode(data) + b"\n")
        groups.setdefault(ordinal, set()).add(owner)
    _check(len(groups) <= _MAX_GROUPS)
    members = proof._snapshot(apk, extras, identity)
    arguments = []
    hashes = {}
    req = folder / "requests.txt"
    req.write_bytes(requests)
    hashes[req] = _sha(bytes(requests))
    for ordinal, names in groups.items():
        member = members[ordinal]
        _check(ordinal == member.ordinal and member.sha256 == _sha(member.data))
        methods = dq._parse_dex(member.data).methods
        for row in records:
            if row["dex_ordinal"] != ordinal:
                continue
            code = methods[descriptors[row["target_index"]]]
            _check(member.sha256 == row["dex_sha256"])
            _check(code.insns_off == row["insns_offset"] == row["code_item_offset"] + 16)
            _check(len(code.insns) == row["insns_bytes"] and _sha(code.insns) == row["insns_sha256"])
        del methods
        raw, allow, jar = (folder / f"group-{ordinal}.{ext}" for ext in ("dex", "txt", "jar"))
        lines = "\n".join(sorted(names)).encode("ascii")
        raw.write_bytes(member.data)
        allow.write_bytes(lines)
        hashes[raw], hashes[allow] = member.sha256, _sha(lines)
        arguments.extend((str(raw), str(allow), str(jar)))
    return groups, arguments, hashes


def _archives(
    folder: Path, groups: dict[int, set[str]], records: list[dict], hashes: dict[Path, str],
) -> tuple[list[dict], dict[str, str], list[str]]:
    info, classes, inputs = [], {}, []
    packed = unpacked = 32 * _MIB
    for ordinal, names in groups.items():
        path = folder / f"group-{ordinal}.jar"
        data = _read(path, packed)
        packed -= len(data)
        hashes[path] = _sha(data)
        inputs.append(str(path))
        expected = {owner[1:-1] + ".class": owner for owner in names}
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            _check(len(entries) <= 1024)
            files = [entry for entry in entries if not entry.is_dir()]
            _check(len(files) == len(expected) and set(expected) == {e.filename for e in files})
            for entry in files:
                limit = min(unpacked, 2 * _MIB)
                _check(0 < entry.file_size <= limit and entry.filename == entry.orig_filename)
                with archive.open(entry) as stream:
                    buf = read_limited(cast(BinaryIO, stream), limit)
                _check(len(buf) == entry.file_size and buf.startswith(b"\xca\xfe\xba\xbe"))
                unpacked -= len(buf)
                classes[expected[entry.filename]] = _sha(buf)
        digest = next(r["dex_sha256"] for r in records if r["dex_ordinal"] == ordinal)
        info.append({"dex_ordinal": ordinal, "dex_sha256": digest, "jar_sha256": hashes[path],
                     "class_count": len(names)})
    return info, classes, inputs


def _execute(state: dict, mode: str, command: list[str], env: dict[str, str]) -> bool:
    task = proctree.run_owned(
        command, timeout=80, env=env, max_stdout_bytes=262144, max_stderr_bytes=262144,
    )
    state["runs"].append({
        "mode": mode, "returncode": task.returncode, "timed_out": task.timed_out,
        "ownership_complete": task.ownership_complete, "termination_complete": task.termination_complete,
        "forced_tree_kill": task.forced_tree_kill,
    })
    if (task.returncode != 0 or task.reason_codes or task.timed_out or task.forced_tree_kill
            or not task.ownership_complete or not task.termination_complete):
        state.update(status="timeout" if task.timed_out else "failed", reason_codes=[mode + "_incomplete"])
        return False
    return True


def _decode(
    out: Path, descriptors: dict[int, str], records: list[dict], groups: list[dict], classes: dict[str, str],
) -> list[tuple[dict, str, bool]]:
    lines = _read(out / "index.txt", 16384).decode("ascii").splitlines()
    _check(len(lines) == len(records) + 1 and lines[0] == "DERIVED 0")
    jars = {g["dex_ordinal"]: g["jar_sha256"] for g in groups}
    rows = []
    budget = 2 * _MIB
    for n, (line, original) in enumerate(zip(lines[1:], records)):
        number, descriptor, digest, *counts = line.split(" ")
        _check(number == str(n) and descriptor == original["method_descriptor_sha256"])
        _check(len(counts) == len(_SYNTAX) and all(re.fullmatch(r"[0-9]{1,6}", v) for v in counts))
        buf = _read(out / f"{n}.body", min(budget, 131072))
        budget -= len(buf)
        _check(_sha(buf) == digest)
        text = buf.decode("utf8")
        if not _has_method_code(text) or any(token in text for token in (
            "JADX ERROR", "Method not decompiled:", "UnsupportedOperationException",
            "Method dump skipped", "JADX INFO: Failed",
        )):
            continue
        owner = descriptors[original["target_index"]].partition("->")[0]
        row = {k: original[k] for k in _COMMON}
        row.update(zip(_SYNTAX, map(int, counts)))
        _check(row["empty_finally"] <= row["finally_blocks"] <= row["tries"] <= len(buf))
        _check(all(row[k] <= len(buf) for k in _SYNTAX))
        row.update(jar_sha256=jars[row["dex_ordinal"]], class_sha256=classes[owner],
                   body_sha256=digest, body_bytes=len(buf), lines=len(text.splitlines()),
                   warnings=text.count("JADX WARN"), jumps=len(re.findall(r"\bgoto\s+", text)), scanned=False)
        flow = original.get("control_flow", {})
        eligible = False
        if flow.get("status") == "ok":
            handlers = flow["graph"]["handlers"]
            regions = {(h["start"], h["end"]) for h in handlers}
            eligible = (not row["parse_errors"] and not row["finally_blocks"]
                        and len(regions) == row["tries"] and len(handlers) == row["catches"])
        rows.append((row, text, eligible))
    return rows


def review(
    folder: Path, sample: str, extra: list[str], identity: str, descriptors: dict[int, str],
    records: list[dict], runtime: tuple[Path, Path, dict[str, str]], check: Callable[[], bool],
    consume: Callable[[str, str], int],
) -> dict:
    state: dict = {"scope": "dex2jar_jadx_java/1", "status": "skipped", "reason_codes": [],
                   "target_count": len(records), "groups": [], "runs": [], "records": [], "scanned": 0}
    try:
        from fxapk.core.dex2jar_runtime import dex2jar_jars

        tools = dex2jar_jars()
        if not tools:
            state["reason_codes"] = ["dex2jar_unavailable"]
            return state
        java, jar, env = runtime
        convert = Path(__file__).with_name("DexMethodConvert.java")
        driver = convert.with_name("JadxMethodReview.java")
        _check(all(p.is_file() and not has_unsafe_link_in_chain(p) for p in (convert, driver, jar)))
        folder.mkdir()
        output = folder / "render"
        output.mkdir()
        _check(check())
        groups, args, hashes = _prepare(folder, sample, extra, identity, descriptors, records)

        def verified() -> bool:
            return check() and all(_sha(_read(p, 32 * _MIB)) == h for p, h in hashes.items())

        command = [str(java), "-Xmx1g", "-XX:ActiveProcessorCount=2", f"-Duser.home={folder}",
                   f"-Djava.io.tmpdir={folder}", "-Dfile.encoding=UTF-8", "-cp"]
        _check(verified())
        if not _execute(state, "convert", [*command, os.pathsep.join(tools), "--source", "17",
                                          str(convert), *args], env):
            return state
        _check(verified())
        info, classes, jars = _archives(folder, groups, records, hashes)
        state["groups"] = info
        _check(verified())
        if not _execute(state, "restructure", [*command, str(jar), "--source", "17", str(driver),
                                              "DERIVED", str(output), str(folder / "requests.txt"), *jars], env):
            return state
        _check(verified())
        rows = _decode(output, descriptors, records, info, classes)
        reasons = {"derived_not_original"}
        if len(rows) != len(records):
            reasons.add("missing_method_body")
        for row, body, eligible in rows:
            if row["warnings"]:
                reasons.add("method_warning")
            if row["jumps"]:
                reasons.add("unstructured_jumps")
            if row["parse_errors"]:
                reasons.add("syntax_error")
            if not eligible:
                reasons.add("derived_scan_not_eligible")
            else:
                try:
                    row["scanned"] = consume(body, f"jadx-derived/method-{row['target_index']}.java") == 0
                except Exception:
                    row["scanned"] = False
                if not row["scanned"]:
                    reasons.add("method_scan_failed")
            state["scanned"] += int(row["scanned"])
            state["records"].append(row)
        state.update(status="partial", reason_codes=sorted(reasons), producer_errors=0)
    except Exception:
        # This optional pass must neither change prior results nor expose tool text.
        state.update(status="failed", reason_codes=["derived_review_failed"], records=[], scanned=0)
    return state
