"""Attacks against the optional derived reader. No sample or JVM is required."""
from __future__ import annotations

import json
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from fxapk.analyzers import jadx_derived as der
from fxapk.core import dex2jar_runtime
from fxapk.core.proctree import OwnedRun

_DESC = "Ldemo/Example;->run()V"
_BODY = b"/* JADX WARN: test */ void run() { try { a(); } catch (Exception e) { throw e; } }"


def _case(tmp_path, monkeypatch, change):
    data = b"mock authenticated input"
    code = SimpleNamespace(insns=b"\x0e\x00", insns_off=144)
    member = SimpleNamespace(ordinal=0, sha256=der._sha(data), data=data)
    handlers = [{"start": 0, "end": 1}]
    row: dict = {
        "target_index": 9, "dex_ordinal": 0, "dex_sha256": member.sha256, "code_item_offset": 128,
        "insns_offset": 144, "insns_bytes": 2, "insns_sha256": der._sha(code.insns),
        "method_descriptor_sha256": der._sha(_DESC.encode()),
        "control_flow": {"status": "ok", "graph": {"handlers": handlers}},
    }
    folder = tmp_path / "attempt"
    tools = tmp_path / "known_converter.jar"
    jar = tmp_path / "known_jadx.jar"
    jar.write_bytes(b"mock")
    calls, scanned = [], []
    monkeypatch.setattr(dex2jar_runtime, "dex2jar_jars", lambda: () if change == "missing" else (str(tools),))
    monkeypatch.setattr(der.proof, "_snapshot", lambda *_: [member])
    monkeypatch.setattr(der.dq, "_parse_dex", lambda _: SimpleNamespace(methods={_DESC: code}))
    if change in ("dex_sha256", "insns_sha256", "method_descriptor_sha256"):
        row[change] = "0" * 64
    if change == "offset":
        row["code_item_offset"] = 112
    if change == "flow_unavailable":
        row["control_flow"] = {"status": "failed"}
    if change == "merged":
        handlers.append({"start": 8, "end": 12})

    def run(argv, **kwargs):
        calls.append(argv)
        second = len(calls) == 2
        assert kwargs["max_stdout_bytes"] == kwargs["max_stderr_bytes"] == 262144
        assert argv[argv.index("-cp") + 1] == str(jar if second else tools)
        dest = folder / "group-0.jar"
        if not second:
            with zipfile.ZipFile(dest, "w") as archive:
                archive.writestr("demo/Example.class", b"\xca\xfe\xba\xbe\x01")
                if change == "extra_class":
                    archive.writestr("other.class", b"\xca\xfe\xba\xbe\x02")
            if change == "swapped_input":
                (folder / "group-0.dex").write_bytes(b"other")
        else:
            if change == "swapped_jar":
                dest.write_bytes(b"other")
            out = folder / "render"
            body = b"void run() { /* empty */ }" if change == "empty_body" else _BODY
            (out / "0.body").write_bytes(b"other" if change == "swapped_body" else body)
            syntax = {"parse": "1 1 1 1 0 0", "finally": "0 1 1 1 1 1", "fake": "0 1 1 1 0 1"}.get(
                change, "0 1 1 1 0 0",
            )
            h = "a" * 64 if change == "mismatch" else row["method_descriptor_sha256"]
            header = "DERIVED 1" if change == "hidden_error" else "DERIVED 0"
            (out / "index.txt").write_text(f"{header}\n0 {h} {der._sha(body)} {syntax}\n", "ascii")
        failed = change == ("jadx_nonzero" if second else "converter_nonzero")
        return OwnedRun(
            returncode=3 if failed else 0, stdout="private_output", stderr="private_error",
            timed_out=change == "timeout", termination_complete=change != "termination",
            ownership_complete=change != "ownership", forced_tree_kill=change == "forced",
            reason_codes=("output_limit",) if change == "truncated" else (),
        )

    def consume(text, tag):
        scanned.append((text, tag))
        if change == "raise":
            raise RuntimeError("private_error")
        return int(change == "scan_error")

    monkeypatch.setattr(der.proctree, "run_owned", run)
    result = der.review(
        folder, "data.apk", [], "sha", {9: _DESC}, [row], (Path("java"), jar, {}),
        lambda: change != "changed" or not calls, consume,
    )
    safe = json.dumps(result)
    assert all(secret not in safe for secret in ("private_", "demo", "void run", "attempt"))
    return result, calls, scanned


@pytest.mark.parametrize("change", [
    "missing", "dex_sha256", "insns_sha256", "method_descriptor_sha256", "offset", "extra_class",
    "swapped_input", "swapped_jar", "swapped_body", "changed", "hidden_error", "mismatch", "fake",
    "timeout", "termination", "ownership", "forced", "truncated", "converter_nonzero", "jadx_nonzero",
])
def test_untrusted_derivatives_never_enter_the_scanner(tmp_path, monkeypatch, change):
    result, calls, scanned = _case(tmp_path, monkeypatch, change)
    assert result["status"] == {"missing": "skipped", "timeout": "timeout"}.get(change, "failed")
    assert not result["records"] and not result["scanned"] and not scanned
    if change in ("missing", "dex_sha256", "insns_sha256", "method_descriptor_sha256", "offset"):
        assert not calls


@pytest.mark.parametrize("change", ["normal", "parse", "finally", "merged", "flow_unavailable",
                                    "scan_error", "raise", "empty_body"])
def test_partial_text_and_real_scanner_results_stay_separate(tmp_path, monkeypatch, change):
    result, calls, scanned = _case(tmp_path, monkeypatch, change)
    assert len(calls) == 2 and result["status"] == "partial" and result["producer_errors"] == 0
    assert "derived_not_original" in result["reason_codes"]
    assert result["scanned"] == int(change == "normal")
    if change == "empty_body":
        assert not result["records"] and not scanned
        assert "missing_method_body" in result["reason_codes"]
        return
    row, = result["records"]
    assert row["scanned"] is (change == "normal") and row["warnings"] == 1
    assert row["body_sha256"] == der._sha(_BODY) and row["jar_sha256"] == result["groups"][0]["jar_sha256"]
    if change in ("normal", "scan_error", "raise"):
        assert scanned == [(_BODY.decode(), "jadx-derived/method-9.java")]
        assert ("method_scan_failed" in result["reason_codes"]) is (change != "normal")
    else:
        assert not scanned and "derived_scan_not_eligible" in result["reason_codes"]
