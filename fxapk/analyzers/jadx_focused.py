"""Read exact DEX-verified methods using the installed JADX distribution.

The tool's structured pass and its linear rendering have separate receipts.
Only an error-free process may contribute to the extraction queue. Even then,
the generated representation is never labelled as original source.
"""
from __future__ import annotations

import base64
import hashlib
import os
import re
import tempfile
from collections.abc import Callable
from pathlib import Path

from fxapk.core import proctree, tools
from fxapk.core.bounded_io import has_unsafe_link_in_chain, read_limited

_LIMIT = 64
_PER_BODY = 128 * 1024
_TOTAL = 2 * 1024 * 1024
_TIMEOUT = 100.0
_JAR = re.compile(r"jadx-(?:[0-9]+(?:\.[0-9]+){1,3}-)?all\.jar\Z")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read(file: Path, limit: int) -> bytes:
    if has_unsafe_link_in_chain(file) or not file.is_file():
        raise ValueError("unsafe_method_output")
    with file.open("rb") as stream:
        data = read_limited(stream, limit)
    if len(data) > limit:
        raise ValueError("method_output_limit")
    return data


def _runtime(resolved: object) -> tuple[Path, Path, dict[str, str]] | None:
    if not isinstance(resolved, tuple) or len(resolved) != 2:
        return None
    commands, extra = resolved
    if not isinstance(extra, dict) or not isinstance(commands, list) or len(commands) != 1:
        return None
    launcher = Path(commands[0])
    # Do not search the APK directory, the CWD or ambiguous installation trees.
    if not launcher.is_absolute() or launcher.stem.lower() != "jadx" or launcher.parent.name != "bin":
        return None
    jars = [f for f in (launcher.parent.parent / "lib").glob("jadx-*.jar") if _JAR.fullmatch(f.name)]
    if len(jars) != 1 or not jars[0].is_file() or has_unsafe_link_in_chain(jars[0]):
        return None
    if not launcher.is_file() or jars[0].name.encode("ascii") not in _read(launcher, 128 * 1024):
        return None
    home = extra.get("JAVA_HOME") or os.environ.get("JAVA_HOME")
    executable = "java.exe" if os.name == "nt" else "java"
    java = Path(home) / "bin" / executable if home else Path(tools.safe_which("java") or "")
    if not java.is_absolute() or not java.is_file():
        return None
    if not java.resolve().with_name("javac.exe" if os.name == "nt" else "javac").is_file():
        return None
    return java, jars[0], {**os.environ, **extra}


def _has_method_code(text: str) -> bool:
    """Check for content in a balanced body, without altering the text consumed.

    Move only forward. Comment markers and braces inside quoted literals
    (including Java text blocks) must not affect the lexical boundaries.
    """
    i = depth = parens = 0
    content = False
    while i < len(text):
        char = text[i]
        if text.startswith("//", i):
            i += 2
            while i < len(text) and text[i] not in "\r\n":
                i += 1
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                return False
            i = end + 2
            continue
        if char in "\"'":
            delimiter = '"""' if text.startswith('"""', i) else char
            i += len(delimiter)
            while i < len(text) and not text.startswith(delimiter, i):
                i += 2 if text[i] == "\\" else 1
            if i >= len(text):
                return False
            i += len(delimiter)
            continue
        if not depth and char in "()":
            parens += 1 if char == "(" else -1
        elif char == "{" and not parens:
            depth += 1
        elif char == "}" and not parens:
            depth -= 1
            if depth <= 0:
                return depth == 0 and content and not text[i + 1:].strip()
        elif depth and char != ";" and not char.isspace():
            content = True
        i += 1
    return False


def _decode(
    folder: Path, mode: str, expected: list[dict], code: int,
) -> tuple[int, list[tuple[dict, str]]]:
    lines = _read(folder / "index.txt", 16 * 1024).decode("ascii").splitlines()
    if not lines or len(lines) > len(expected) + 1 or not re.fullmatch(mode + r" [0-9]{1,9}", lines[0]):
        raise ValueError("invalid_method_index")
    errors = int(lines[0].split()[1])
    if code != (3 if errors else 4 if len(lines) != len(expected) + 1 else 0):
        raise ValueError("inconsistent_tool_exit")
    seen: set[int] = set()
    result = []
    budget = _TOTAL
    for line in lines[1:]:
        number, descriptor, offset, body_hash = line.split(" ")
        n = int(number)
        if not 0 <= n < len(expected) or n in seen or str(n) != number:
            raise ValueError("ambiguous_method_index")
        seen.add(n)
        item = expected[n]
        if descriptor != item["method_descriptor_sha256"] or str(item["code_item_offset"]) != offset:
            raise ValueError("method_identity_mismatch")
        buf = _read(folder / f"{n}.body", min(_PER_BODY, budget))
        if _sha(buf) != body_hash:
            raise ValueError("method_digest_mismatch")
        budget -= len(buf)
        text = buf.decode("utf-8")
        if (
            not _has_method_code(text)
            or any(token in text for token in (
                "JADX ERROR", "Method not decompiled:", "UnsupportedOperationException",
                "Method dump skipped", "JADX INFO: Failed",
            ))
        ):
            continue
        result.append(({
            "target_index": item["target_index"], "code_item_offset": int(offset),
            "method_descriptor_sha256": descriptor, "body_sha256": body_hash, "body_bytes": len(buf),
            "lines": len(text.splitlines()), "jumps": len(re.findall(r"\bgoto\s+", text)),
            "warnings": text.count("JADX WARN"),
        }, text))
    return errors, result


def _one(
    folder: Path, mode: str, command: list[str], env: dict[str, str], inputs: list[str],
    expected: list[dict], check: Callable[[], bool], consume: Callable[[str, str], int],
) -> dict:
    output = folder / mode
    output.mkdir()
    row: dict = {
        "mode": mode.lower(), "status": "failed", "returncode": None, "records": [],
        "scanned": 0, "reason_codes": [], "target_count": len(expected),
    }
    if not check():
        row["reason_codes"] = ["input_identity_mismatch"]
        return row
    proc = proctree.run_owned(
        [*command, mode, str(output), str(folder / "requests.txt"), *inputs],
        timeout=_TIMEOUT, env=env, max_stdout_bytes=262144, max_stderr_bytes=262144,
    )
    row.update(
        returncode=proc.returncode, timed_out=proc.timed_out,
        ownership_complete=proc.ownership_complete, termination_complete=proc.termination_complete,
        forced_tree_kill=proc.forced_tree_kill,
    )
    if (
        proc.reason_codes or not proc.ownership_complete or not proc.termination_complete
        or proc.timed_out or proc.forced_tree_kill or proc.returncode not in (0, 3, 4)
    ):
        row.update(status="timeout" if proc.timed_out else "failed", reason_codes=["process_incomplete"])
        return row
    if not check():
        row["reason_codes"] = ["input_identity_mismatch"]
        return row
    try:
        errors, rows = _decode(output, mode, expected, proc.returncode)
    except (OSError, ValueError, OverflowError):
        row["reason_codes"] = ["invalid_method_output"]
        return row
    row.update(producer_errors=errors, records=[record for record, _ in rows])
    reasons: list[str] = []
    if proc.returncode or errors:
        reasons.append("producer_incomplete")
    if len(rows) != len(expected):
        reasons.append("missing_method_body")
    if any(record["warnings"] for record, _ in rows):
        reasons.append("method_warning")
    if mode == "RESTRUCTURE" and any(record["jumps"] for record, _ in rows):
        reasons.append("unstructured_jumps")
    if not proc.returncode and not errors:
        for record, text in rows:
            if consume(text, f"jadx-{mode.lower()}/method-{record['target_index']}.java"):
                reasons.append("method_scan_failed")
            else:
                row["scanned"] += 1
    row.update(status="partial" if reasons else "ok", reason_codes=sorted(set(reasons)))
    return row


def review(
    apk: str, dex: list[str], identity: str, resolved: object, tmp_dirs: list[str],
    descriptors: dict[int, str], records: list[dict], consume: Callable[[str, str], int],
) -> dict:
    from .jadx import _stage_jadx_inputs, _staged_identity

    answer: dict = {
        "scope": "dex_bound_jadx_api/1", "target_count": len(records), "status": "skipped",
        "runs": [], "reason_codes": [],
    }
    if not records or len(records) > _LIMIT:
        answer["reason_codes"] = ["method_count_out_of_bounds"]
        return answer
    try:
        runtime = _runtime(resolved)
        if not runtime:
            answer["reason_codes"] = ["matching_jadx_jar_or_jdk_unavailable"]
            return answer
        java, jar, env = runtime
        driver = Path(__file__).with_name("JadxMethodReview.java")
        if not driver.is_file() or has_unsafe_link_in_chain(driver):
            answer["reason_codes"] = ["driver_unavailable"]
            return answer
        requests = []
        for record in records:
            data = descriptors[record["target_index"]].encode("utf-8")
            if (not 0 < len(data) <= 8192 or _sha(data) != record["method_descriptor_sha256"]
                    or not data.startswith(b"L") or b";->" not in data):
                raise ValueError("method_descriptor_mismatch")
            requests.append(base64.b64encode(data) + b"\n")
        if len(set(requests)) != len(records) or len(descriptors) != len(records):
            raise ValueError("duplicate_method")
        folder = Path(tempfile.mkdtemp(prefix="fxapk_method_review_"))
        tmp_dirs.append(str(folder))
        stage = folder / "inputs"
        stage.mkdir()
        sample, extra = _stage_jadx_inputs(stage, apk, dex)
        with (folder / "requests.txt").open("xb") as stream:
            stream.writelines(requests)

        def check() -> bool:
            return bool(identity and identity == _staged_identity(sample, extra))

        command = [
            str(java), "-Xmx3g", "-XX:ActiveProcessorCount=4", "-Dfile.encoding=UTF-8",
            "-cp", str(jar), "--source", "17", str(driver),
        ]
        for mode in ("SIMPLE", "RESTRUCTURE"):
            run = _one(folder, mode, command, env, [sample, *extra], records, check, consume)
            answer["runs"].append(run)
            if run["status"] in ("failed", "timeout"):
                break
        if len(answer["runs"]) == 2 and all(run["status"] == "ok" for run in answer["runs"]):
            answer["status"] = "ok"
        else:
            answer.update(status="partial", reason_codes=["focused_pass_incomplete"])
        if len(answer["runs"]) == 2 and answer["runs"][1]["status"] == "partial":
            from . import jadx_derived

            answer["derived"] = jadx_derived.review(
                folder / "derived", sample, extra, identity, descriptors, records, runtime, check, consume,
            )
    except (OSError, ValueError, RuntimeError, KeyError, TypeError):
        answer.update(status="failed", reason_codes=["method_review_failed"])
    return answer
