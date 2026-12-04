"""Isolated offline PCAP/HAR ingest: parity with in-process decoding and fail-closed receipts.

Synthetic in-memory fixtures only. Real-child tests spawn the fixed worker module; no network.
"""
from __future__ import annotations

import base64
import json
import os
import struct
import sys
from pathlib import Path

import pytest

from fxapk.analyzers import web_har
from fxapk.core import isolated_ingest
from fxapk.core.isolated_ingest import (
    SCHEMA_VERSION, decode_har_in_process, encode_result, run_isolated,
)
from fxapk.core.models import AnalysisConfig
from fxapk.core.proctree import OwnedRun
from fxapk.core.webctx import WebContext
from fxapk.dynamic import pcap_ingest

needs_memory_limit = pytest.mark.skipif(
    sys.platform == "darwin", reason="macOS has no enforced child memory limit; isolation degrades",
)

# Classic little-endian pcap global header, Ethernet linktype, no records.
PCAP = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def _har_files() -> dict[str, bytes]:
    js = b"fetch('https://api.example.test/v1/\xe6\x95\xb0\xe6\x8d\xae')"
    entries = [
        {
            "startedDateTime": "2026-01-01T00:00:00Z",
            "serverIPAddress": "192.0.2.7",
            "request": {"method": "get", "url": "https://example.test/\u8def\u5f84?q=1"},
            "response": {"status": 302, "redirectURL": "/next",
                         "content": {"mimeType": "text/html"}},
        },
        {
            "startedDateTime": "2026-01-01T00:00:01.25+00:00",
            "request": {"method": "GET", "url": "http://10.0.0.1/app.js"},
            "response": {"status": 200, "content": {
                "mimeType": "application/javascript; charset=utf-8",
                "encoding": "base64", "text": base64.b64encode(js).decode("ascii"),
            }},
        },
        {"request": {"url": "ftp://bad"}, "response": {}},
    ]
    doc = json.dumps({"log": {"entries": entries}}, ensure_ascii=False).encode("utf-8")
    return {"web/capture.har": doc, "web/broken.har": b"{not json"}


def _owned(stdout: str, *, codes: tuple[str, ...] = (), memory: bool = True) -> OwnedRun:
    return OwnedRun(
        returncode=0, stdout=stdout, stderr="", timed_out=False, ownership_complete=True,
        termination_complete=True, forced_tree_kill=False, reason_codes=codes,
        memory_limit_enforced=memory,
    )


def _envelope(kind: str, value) -> str:
    result = json.loads(encode_result(kind, value))
    return json.dumps({"version": SCHEMA_VERSION, "kind": kind, "result": result})


@needs_memory_limit
def test_pcap_isolated_matches_in_process(tmp_path: Path) -> None:
    path = tmp_path / "synthetic.pcap"
    path.write_bytes(PCAP)
    summary, receipt = pcap_ingest.parse_pcap_isolated(str(path))
    assert receipt["status"] == "ok" and receipt["output_verified"] is True
    assert encode_result("pcap", summary) == encode_result("pcap", pcap_ingest.parse_pcap_bytes(PCAP))


@needs_memory_limit
def test_har_isolated_matches_in_process_losslessly() -> None:
    files = _har_files()
    expected = decode_har_in_process(files)
    assert expected.bodies and expected.endpoints  # fixture exercises bodies and evidence
    outcome = run_isolated("har", files)
    assert outcome.receipt["status"] == "ok", outcome.receipt
    assert outcome.result_bytes == encode_result("har", expected)
    assert outcome.value.meta == expected.meta
    assert outcome.value.bodies == expected.bodies
    assert outcome.value.endpoints == expected.endpoints
    assert outcome.value.error == expected.error


@needs_memory_limit
def test_large_har_analysis_reaches_isolation_with_same_result(monkeypatch) -> None:
    files = _har_files()
    baseline = web_har.WebHarAnalyzer().analyze(WebContext(AnalysisConfig(), files=dict(files)))
    monkeypatch.setattr(web_har, "ISOLATION_MIN_INPUT_BYTES", 1)
    isolated = web_har.WebHarAnalyzer().analyze(WebContext(AnalysisConfig(), files=dict(files)))
    receipt = isolated.meta.pop("web_har_isolation")
    assert receipt["status"] == "ok"
    assert isolated.meta == baseline.meta
    assert isolated.endpoints == baseline.endpoints
    assert isolated.evidence_inputs == baseline.evidence_inputs
    assert isolated.error == baseline.error


@pytest.mark.parametrize("kind", ["pcap", "har"])
def test_unverified_drain_fails_closed_despite_exit_zero(monkeypatch, kind) -> None:
    files = _har_files()
    value = pcap_ingest.parse_pcap_bytes(PCAP) if kind == "pcap" else decode_har_in_process(files)
    stdout = _envelope(kind, value)
    monkeypatch.setattr(isolated_ingest, "run_owned",
                        lambda *a, **k: _owned(stdout, codes=("output_drain_unverified",)))
    outcome = run_isolated(kind, {"web/x.pcap": PCAP} if kind == "pcap" else files)
    assert outcome.value is None and outcome.result_bytes is None
    assert outcome.receipt["reason"] == "output_drain_unverified"
    assert outcome.receipt["output_verified"] is False
    assert outcome.receipt["blocked_claims"] == ["isolated_ingest_output"]


def test_tampered_output_is_rejected(monkeypatch) -> None:
    files = _har_files()
    doc = json.loads(_envelope("har", decode_har_in_process(files)))
    doc["result"]["bodies"][0]["body_sha256"] = "0" * 64 + "extra"
    doc["result"]["endpoints"][0]["unexpected"] = True
    monkeypatch.setattr(isolated_ingest, "run_owned", lambda *a, **k: _owned(json.dumps(doc)))
    assert run_isolated("har", files).receipt["reason"] == "invalid_output"


def test_large_pcap_without_memory_limit_degrades_without_fallback(tmp_path, monkeypatch) -> None:
    path = tmp_path / "synthetic.pcap"
    path.write_bytes(PCAP)
    stdout = _envelope("pcap", pcap_ingest.parse_pcap_bytes(PCAP))
    monkeypatch.setattr(isolated_ingest, "run_owned", lambda *a, **k: _owned(stdout, memory=False))
    monkeypatch.setattr(pcap_ingest, "ISOLATION_MIN_CAPTURE_BYTES", 1)
    monkeypatch.setattr(pcap_ingest, "parse_pcap_bytes", lambda data: pytest.fail("in-process fallback"))
    summary = pcap_ingest.parse_pcap(str(path))
    assert summary.parse_status == "isolation_failed"
    assert summary.error == "memory_limit_unavailable"


def test_large_pcap_over_input_budget_is_resource_limit(tmp_path, monkeypatch) -> None:
    path = tmp_path / "synthetic.pcap"
    path.write_bytes(PCAP)
    monkeypatch.setattr(isolated_ingest, "run_owned", lambda *a, **k: pytest.fail("must not spawn"))
    bounds = isolated_ingest.IngestLimits(max_input_bytes=len(PCAP) - 1)
    summary, receipt = pcap_ingest.parse_pcap_isolated(str(path), bounds)
    assert summary.parse_status == "resource_limit" and receipt["reason"] == "input_limit"


def test_large_har_isolation_failure_is_explicit_without_fallback(monkeypatch) -> None:
    files = _har_files()
    monkeypatch.setattr(isolated_ingest, "run_owned",
                        lambda *a, **k: _owned("", codes=("output_limit",)))
    monkeypatch.setattr(web_har, "ISOLATION_MIN_INPUT_BYTES", 1)
    monkeypatch.setattr(web_har, "_decode_har_raw", lambda ctx: pytest.fail("in-process fallback"))
    result = web_har.WebHarAnalyzer().analyze(WebContext(AnalysisConfig(), files=dict(files)))
    assert result.error == "isolation_failed: output_limit"
    assert result.endpoints == [] and result.evidence_inputs == {}
    assert result.meta["web_har_summary"]["gaps"] == {"isolation_failed": 1}
    assert result.meta["web_har_isolation"]["isolation"] == "not_enforced"
    # Public consumers (web_evidence imports decode_har_evidence) take the same bounded path.
    public, bodies = web_har.decode_har_evidence(WebContext(AnalysisConfig(), files=dict(files)))
    assert public.error == "isolation_failed: output_limit" and bodies == ()
    assert public.meta["web_har_read_failed"] == len(files)


def test_windows_uv_venv_launcher_budget_counts_gate_launcher_worker(monkeypatch) -> None:
    # uv/stdlib venv on Windows: Job gate + venv python.exe redirector + base interpreter worker.
    monkeypatch.setattr(isolated_ingest.sys, "platform", "win32")
    monkeypatch.setattr(isolated_ingest.sys, "prefix", r"C:\proj\.venv")
    monkeypatch.setattr(isolated_ingest.sys, "base_prefix", r"C:\uv\python\cpython-3.12")
    monkeypatch.setattr(isolated_ingest.sys, "executable", r"C:\proj\.venv\Scripts\python.exe")
    monkeypatch.setattr(isolated_ingest.sys, "_base_executable", r"C:\uv\python\cpython-3.12\python.exe",
                        raising=False)
    assert isolated_ingest.IngestLimits().max_processes == 3
    seen = {}
    monkeypatch.setattr(isolated_ingest, "run_owned",
                        lambda *a, **k: seen.update(k) or _owned("", codes=("output_limit",)))
    run_isolated("har", _har_files())
    assert seen["max_processes"] == 3
    # Without the redirector only gate + worker exist; the budget does not widen.
    monkeypatch.setattr(isolated_ingest.sys, "prefix", r"C:\uv\python\cpython-3.12")
    assert isolated_ingest.IngestLimits().max_processes == 2


def test_worker_launch_is_isolated_with_trusted_root_out_of_argv(monkeypatch) -> None:
    monkeypatch.setenv("PYTHONPATH", "untrusted-search-path")
    monkeypatch.setenv("PYTHONSTARTUP", "untrusted-startup")
    monkeypatch.setenv("PYTHONUSERBASE", "untrusted-userbase")
    monkeypatch.setenv("FXAPK_KEEP_ME", "1")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "untrusted-credential")
    seen = {}
    monkeypatch.setattr(isolated_ingest, "run_owned",
                        lambda cmd, **k: seen.update(k, cmd=cmd) or _owned("", codes=("output_limit",)))
    outcome = run_isolated("har", _har_files())
    cmd = seen["cmd"]
    root = str(Path(isolated_ingest.__file__).resolve().parents[2])
    key = isolated_ingest._WORKER_ROOT_ENV
    assert cmd[:4] == [sys.executable, "-I", "-B", "-c"]
    assert cmd[4] == isolated_ingest._WORKER_BOOTSTRAP
    assert len(cmd) == 6 and Path(cmd[5]).name == "request.json"
    # The install path never appears in the command vector; the bootstrap names only the fixed key.
    assert not any(root in arg for arg in cmd)
    assert f"os.environ.pop({key!r})" in cmd[4] and cmd[5] not in cmd[4]
    env = seen["env"]
    assert env[key] == root and Path(root, "fxapk", "core", "isolated_ingest.py").is_file()
    # No Python overrides, no arbitrary unrelated variables, no credentials.
    assert not any(k.upper().startswith("PYTHON") for k in env)
    assert "FXAPK_KEEP_ME" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert set(env) <= {"SystemRoot", "WINDIR", "TMP", "TEMP", "TMPDIR", key}
    # Normal temp variables the parent holds are still forwarded verbatim.
    for name in ("TMP", "TEMP", "TMPDIR"):
        if name in os.environ:
            assert env[name] == os.environ[name]
    # The receipt discloses neither the install path nor the internal key.
    receipt_text = json.dumps(outcome.receipt)
    assert root not in receipt_text and key not in receipt_text


def test_worker_env_keeps_temp_and_drops_everything_else(monkeypatch) -> None:
    monkeypatch.setenv("TMP", "E:/fxapk-tmp")
    monkeypatch.setenv("TEMP", "E:/fxapk-tmp")
    monkeypatch.setenv("TMPDIR", "E:/fxapk-tmp")
    monkeypatch.setenv("PYTHONPATH", "x")
    monkeypatch.setenv("FXAPK_UNRELATED", "x")
    monkeypatch.setenv("HOME", "/home/should-not-cross")
    monkeypatch.delenv("SystemRoot", raising=False)
    monkeypatch.delenv("WINDIR", raising=False)
    env = isolated_ingest._worker_env()
    assert env == {
        "TMP": "E:/fxapk-tmp", "TEMP": "E:/fxapk-tmp", "TMPDIR": "E:/fxapk-tmp",
        isolated_ingest._WORKER_ROOT_ENV: isolated_ingest._trusted_root(),
    }


def test_external_same_name_root_override_is_ignored(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv(isolated_ingest._WORKER_ROOT_ENV, str(tmp_path / "attacker-root"))
    env = isolated_ingest._worker_env()
    assert env[isolated_ingest._WORKER_ROOT_ENV] == str(Path(isolated_ingest.__file__).resolve().parents[2])


def _own_staging_dir(monkeypatch, tmp_path) -> Path:
    """Route staging into one unique dir owned by this test; pytest's tmp_path teardown removes it."""
    staging = tmp_path / "owned-staging"

    def owned_mkdtemp(*args, **kwargs):
        staging.mkdir()
        return str(staging)

    monkeypatch.setattr(isolated_ingest.tempfile, "mkdtemp", owned_mkdtemp)
    return staging


def test_cleanup_failure_is_distinct_fail_closed_reason(monkeypatch, tmp_path) -> None:
    # Synthetic ordinary OSError from teardown, unrelated to any attack reproduction.
    import shutil as real_shutil
    original_rmtree = real_shutil.rmtree

    def failing_rmtree(path, *args, **kwargs):
        original_rmtree(path, *args, **kwargs)
        raise OSError("synthetic teardown failure")

    staging = _own_staging_dir(monkeypatch, tmp_path)
    monkeypatch.setattr(isolated_ingest.shutil, "rmtree", failing_rmtree)
    monkeypatch.setattr(isolated_ingest, "run_owned",
                        lambda cmd, **k: _owned(_envelope("har", decode_har_in_process(_har_files()))))
    outcome = run_isolated("har", _har_files())
    assert outcome.value is None and outcome.result_bytes is None
    assert outcome.receipt["reason"] == "cleanup_failed"
    assert outcome.receipt["status"] == "failed"
    assert outcome.receipt["isolation"] == "not_enforced"
    assert outcome.receipt["blocked_claims"] == ["isolated_ingest_output"]
    assert not staging.exists()


def test_cleanup_leftover_path_is_fail_closed_even_without_error(monkeypatch, tmp_path) -> None:
    staging = _own_staging_dir(monkeypatch, tmp_path)
    monkeypatch.setattr(isolated_ingest.shutil, "rmtree", lambda *a, **k: None)
    monkeypatch.setattr(isolated_ingest, "run_owned",
                        lambda cmd, **k: _owned("", codes=("output_limit",)))
    outcome = run_isolated("har", _har_files())
    assert outcome.receipt["reason"] == "cleanup_failed"
    # The leftover lives only under this test's tmp_path; fixture teardown owns its removal.
    assert staging.is_dir()


def test_input_limit_still_reported_after_successful_cleanup(monkeypatch, tmp_path) -> None:
    path = tmp_path / "big.pcap"
    path.write_bytes(b"\x00" * 16)
    limits = isolated_ingest.IngestLimits(max_input_bytes=1)
    outcome = run_isolated("pcap", {"big.pcap": path}, limits)
    assert outcome.receipt["reason"] == "input_limit"


def test_pcap_streaming_checks_actual_size_before_over_budget_verdict(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(pcap_ingest, "MAX_CAPTURE_BYTES", 8)
    staged = tmp_path / "in.pcap"
    staged.write_bytes(b"\x00" * 16)
    with pytest.raises(ValueError, match="invalid_request"):
        isolated_ingest._compute_pcap_streaming(staged, 1 << 40)
    with pytest.raises(ValueError, match="invalid_request"):
        isolated_ingest._compute_pcap_streaming(staged, 15)
    summary = isolated_ingest._compute_pcap_streaming(staged, 16)
    assert summary.parse_status == "resource_limit"


def _shape_wire_row() -> dict:
    summary = pcap_ingest.PcapSummary(
        flows=[pcap_ingest.Flow("TCP", "192.0.2.1", 1, "192.0.2.2", 2)]
    )
    return json.loads(isolated_ingest.encode_result("pcap", summary))


def test_isolated_pcap_shape_lengths_restore_pairs() -> None:
    doc = _shape_wire_row()
    doc["flows"][0]["flow_shape_lengths"] = [[0, 1], [1.25, 65535]]
    result = isolated_ingest._pcap_from_doc(doc)
    assert result.flows[0].flow_shape_lengths == [(0.0, 1), (1.25, 65535)]


@pytest.mark.parametrize("metadata", [
    None, [[0, 1]] * 33, [[0]], [[0, 1, 2]], [[True, 1]], [[0, True]],
    [["0", 1]], [[0, 1.0]], [[0, 0]], [[0, 65536]], [[-1, 1]],
    [[float("nan"), 1]], [[float("inf"), 1]], [[2**65, 1]],
])
def test_isolated_pcap_rejects_invalid_shape_lengths(metadata: object) -> None:
    doc = _shape_wire_row()
    doc["flows"][0]["flow_shape_lengths"] = metadata
    with pytest.raises(ValueError, match="invalid_output"):
        isolated_ingest._pcap_from_doc(doc)


def test_isolated_pcap_rejects_too_many_flows_with_shape_lengths() -> None:
    doc = _shape_wire_row()
    doc["flows"][0]["flow_shape_lengths"] = [[0, 1]]
    doc["flows"] *= 257
    with pytest.raises(ValueError, match="invalid_output"):
        isolated_ingest._pcap_from_doc(doc)
