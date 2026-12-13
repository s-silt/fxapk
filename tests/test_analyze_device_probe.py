"""Exercise analyze's ADB ownership check and the real registry/adb_path gates, with mocked ports and tools."""

from __future__ import annotations

import socket
import subprocess
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from fxapk import cli
from fxapk.core import integrity, pipeline, tools


@pytest.mark.real_adb_path
@pytest.mark.parametrize(
    ("flag", "case", "code", "expected"),
    [
        ("1", "static", 0, []),
        ("1", "dynamic", 0, []),
        ("1", "split", 0, []),
        ("1", "split-dynamic", 2, []),
        ("1", "parse-error", 2, []),
        ("1", "changed", 4, []),
        ("1", "output-conflict", 2, []),
        (None, "static", 0, ["port:5037", "kill"]),
        ("0", "external", 0, ["port:5037"]),
        (None, "dynamic", 0, ["port:5037", "dynamic", "kill"]),
    ],
)
def test_analyze_device_probe_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flag: str | None, case: str,
    code: int, expected: list[str],
) -> None:
    if flag is None:
        monkeypatch.delenv("FXAPK_NO_DEVICE_PROBE", raising=False)
    else:
        monkeypatch.setenv("FXAPK_NO_DEVICE_PROBE", flag)
    events: list[str] = []
    commands: list[str] = []
    apk = tmp_path / "local.apk"
    apk.touch()

    def connect(address, **kwargs):
        events.append(f"port:{address[1]}")
        if case == "external":
            return nullcontext()
        raise ConnectionRefusedError

    def run(args, **kwargs):
        if args[0] != "mock":
            pytest.fail("unexpected subprocess")
        commands.append(args[1])
        return subprocess.CompletedProcess(args, 0, "List of devices attached\nmock\tdevice\n", "")

    def load(*args, **kwargs):
        if case == "parse-error":
            raise cli.ApkParseError("synthetic")
        split = {"split_bundle": {"input_kind": "apks"}} if case.startswith("split") else {}
        return SimpleNamespace(package_name="synthetic", main_dex_report=split, sample_sha256="0" * 64)

    monkeypatch.setattr(socket, "create_connection", connect)
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(tools, "executable_path", lambda name: "mock" if name == "adb" else "")
    monkeypatch.setattr(tools, "has_jadx", lambda: False)
    monkeypatch.setattr(tools, "kill_adb_server", lambda: events.append("kill"))
    monkeypatch.setattr(cli, "load_apk", load)
    monkeypatch.setattr(pipeline, "_run_stage", lambda *a: None)
    monkeypatch.setattr(pipeline, "classify_app", lambda report: None)
    digest = "1" * 64 if case == "changed" else "0" * 64
    monkeypatch.setattr(integrity, "sample_fingerprint", lambda *a, **k: {"sha256": digest})
    saved = []
    monkeypatch.setattr(cli, "_write_reports", lambda report, *a, **k: saved.append(report))
    monkeypatch.setattr(cli, "_publish_offline_local_artifacts", lambda *a, **k: True)
    monkeypatch.setattr(cli, "_run_dynamic_after_static", lambda *a, **k: events.append("dynamic"))
    if case == "output-conflict":
        (tmp_path / "out").mkdir()
        (tmp_path / "out" / "local.json").touch()
    args = ["analyze", str(apk), "--offline"]
    if case.endswith("dynamic"):
        args.append("--dynamic")
    result = CliRunner().invoke(cli.app, args)
    assert result.exit_code == code, result.output
    assert events == expected
    if flag == "1" and case == "dynamic":
        assert "已禁用设备探测（FXAPK_NO_DEVICE_PROBE=1），跳过 --dynamic。" in result.output
        assert "未检测到在线设备" not in result.output
    assert bool(commands) == (flag != "1")
    assert len(saved) == int(code in {0, 4})
    if saved:
        assert ("device_detected" in saved[0].meta) == (flag != "1")
