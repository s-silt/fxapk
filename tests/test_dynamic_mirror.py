from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from fxapk import cli
from fxapk.core import device, tools
from fxapk.core.models import Report
from fxapk.dynamic import auto, batch, capture, mirror, unpack
from fxapk.dynamic.actions import ActionResult, AndroidActions

SERIAL = "synthetic-device"
PACKAGE = "com.example.synthetic"


@dataclass
class Preview:
    launches: list[list[str]] = field(default_factory=list)
    devices: list[str] = field(default_factory=lambda: [SERIAL])
    ended: bool = False
    reaped: int = 0
    lines: list[bytes] = field(default_factory=list)

    def start(self, cmd: list[str], *, env: dict[str, str], max_processes: int | None) -> Preview:
        self.launches.append(cmd)
        assert env["ADB"] == "/trusted/tools/adb.exe"
        assert env["ANDROID_SERIAL"] == SERIAL
        assert max_processes is None
        self.ended = False
        return self

    def poll(self) -> int | None:
        return 0 if self.ended else None

    def recv_line(self, timeout: float) -> tuple[str, bytes | None]:
        return ("line", self.lines.pop(0)) if self.lines else ("timeout", None)

    def kill_and_reap(self) -> bool:
        self.reaped += 1
        self.ended = True
        return True


@pytest.fixture
def preview(monkeypatch: pytest.MonkeyPatch) -> Preview:
    fake = Preview()
    monkeypatch.setenv("ADB", "unrelated-adb")
    monkeypatch.delenv("ANDROID_SERIAL", raising=False)
    monkeypatch.setattr(device, "_online_serials_quiet", lambda: fake.devices)
    monkeypatch.setattr(tools, "adb_path", lambda: "/trusted/tools/adb.exe")
    monkeypatch.setattr(tools, "executable_path", lambda name: f"/trusted/tools/{name}.exe")
    monkeypatch.setattr(mirror.OwnedProcessSession, "start", fake.start)
    return fake


def test_read_only_preview_selects_only_the_requested_device(preview: Preview) -> None:
    preview.devices.insert(0, "other")
    with mirror.mirror_session(SERIAL, enabled=True) as selected:
        assert selected == SERIAL
        assert preview.launches == [[
            "/trusted/tools/scrcpy.exe", f"--serial={SERIAL}", "--no-control",
            "--no-audio", "--no-power-on", "--max-size=1280", "--max-fps=30",
            "--window-title=fxapk 实时观察", "--verbosity=error",
        ]]
        assert os.environ["ADB"] == "unrelated-adb"
        assert "ANDROID_SERIAL" not in os.environ
        assert not preview.ended
    assert preview.reaped == 1


@pytest.mark.parametrize(("online", "serial"), [
    ([], None), ([SERIAL, "other"], None), (["other"], SERIAL), ([SERIAL, SERIAL], SERIAL),
])
def test_unconfirmed_target_never_opens_another_screen(
    preview: Preview, online: list[str], serial: str | None,
) -> None:
    preview.devices = online
    with mirror.mirror_session(serial, enabled=True) as selected:
        assert selected == serial
    assert not preview.launches


def test_disabled_preview_skips_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tools, "adb_path", lambda: pytest.fail("disabled mirror looked up adb"))
    with mirror.mirror_session(None, enabled=False) as selected:
        assert selected is None


@pytest.mark.real_adb_path
@pytest.mark.parametrize("missing", [None, "adb", "scrcpy"])
def test_mirror_uses_configured_pair_despite_bundled_adb(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing: str | None,
) -> None:
    host = tmp_path / "platform tools"
    viewer = tmp_path / "viewer"
    host.mkdir()
    viewer.mkdir()
    adb, scrcpy = host / "adb.exe", viewer / "scrcpy.exe"
    for file in (adb, scrcpy, viewer / "adb.exe"):
        file.touch(mode=0o755)
    config = tmp_path / "fxapk-tools.json"
    config.write_text(json.dumps({
        "schema": 1, "tools": {"adb": str(adb), "scrcpy": str(scrcpy)},
    }), encoding="utf-8")
    if missing:
        (adb if missing == "adb" else scrcpy).unlink()
    monkeypatch.setattr(tools, "_toolchain_file", lambda: config)
    monkeypatch.delenv("FXAPK_NO_DEVICE_PROBE", raising=False)
    monkeypatch.setenv("PATH", str(viewer))
    monkeypatch.setenv("ADB", str(viewer / "adb.exe"))
    probes: list[list[str]] = []
    launches: list[tuple[str, str, str]] = []

    def devices(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        probes.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, f"List of devices attached\n{SERIAL}\tdevice\n")

    def launch(cmd: list[str], *, env: dict[str, str], **kwargs: Any) -> Preview:
        launches.append((cmd[0], env["ADB"], env["ANDROID_SERIAL"]))
        return Preview()

    monkeypatch.setattr(device.subprocess, "run", devices)
    monkeypatch.setattr(mirror.OwnedProcessSession, "start", launch)
    with mirror.mirror_session(SERIAL, enabled=True) as selected:
        assert selected == SERIAL
    assert probes == ([] if missing else [[str(adb), "devices"]])
    assert launches == ([] if missing else [(str(scrcpy), str(adb), SERIAL)])
    assert os.environ["ADB"] == str(viewer / "adb.exe")


@pytest.mark.parametrize("cancel", [False, True])
def test_owned_viewer_process_reaped_on_close_and_cancel(
    monkeypatch: pytest.MonkeyPatch, cancel: bool,
) -> None:
    monkeypatch.setattr(device, "_online_serials_quiet", lambda: [SERIAL])
    monkeypatch.setattr(tools, "adb_path", lambda: "adb.exe")
    monkeypatch.setattr(tools, "executable_path", lambda name: "scrcpy.exe")
    start = mirror.OwnedProcessSession.start
    sessions: list[mirror.OwnedProcessSession] = []

    def launch(cmd: list[str], **kwargs: Any) -> mirror.OwnedProcessSession:
        code = "import sys; print('Texture: 320x240', flush=True); sys.stdin.readline()"
        session = start([sys.executable, "-I", "-c", code], **kwargs)
        sessions.append(session)
        return session

    monkeypatch.setattr(mirror.OwnedProcessSession, "start", launch)
    if cancel:
        with pytest.raises(KeyboardInterrupt):
            with mirror.mirror_session(SERIAL, enabled=True, wait_for_frame=True):
                assert len(sessions) == 1 and sessions[0].is_alive()
                raise KeyboardInterrupt
    else:
        with mirror.mirror_session(SERIAL, enabled=True, wait_for_frame=True):
            assert len(sessions) == 1 and sessions[0].is_alive()
            sessions[0].send_line(b"close\n")
            assert sessions[0]._proc.wait(timeout=5) == 0
    assert sessions[0].closed and sessions[0].poll() is not None


@pytest.mark.parametrize("code", [0, 1, 2])
def test_viewer_exit_status_never_changes_analysis(
    preview: Preview, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, code: int,
) -> None:
    monkeypatch.setattr(preview, "poll", lambda: code)
    caplog.set_level("INFO", logger=mirror.__name__)
    with mirror.mirror_session(SERIAL, enabled=True) as selected:
        assert selected == SERIAL
    assert preview.reaped == 1
    assert ("设备已断开" in caplog.text) == (code == 2)
    assert ("退出码" in caplog.text) == (code == 1)
    assert (any(r.levelname == "WARNING" for r in caplog.records)) == (code == 1)


def test_explicit_adb_environment_prevents_fallback(
    preview: Preview, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANDROID_SERIAL", "other")
    with mirror.mirror_session(None, enabled=True) as serial:
        assert serial is None
    assert not preview.launches
    preview.devices.append("other")
    monkeypatch.setenv("ANDROID_SERIAL", SERIAL)
    with mirror.mirror_session(None, enabled=True) as serial:
        assert serial == SERIAL
    assert len(preview.launches) == preview.reaped == 1


def test_preview_failure_preserves_body_and_original_exception(
    preview: Preview, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    def fail(*args: Any, **kwargs: Any) -> None:
        raise OSError("private-device-diagnostic")

    monkeypatch.setattr(preview, "kill_and_reap", fail)
    with pytest.raises(KeyboardInterrupt):
        with mirror.mirror_session(None, enabled=True):
            raise KeyboardInterrupt
    monkeypatch.setattr(mirror.OwnedProcessSession, "start", fail)
    with mirror.mirror_session(SERIAL, enabled=True) as selected:
        assert selected == SERIAL
    monkeypatch.setattr(tools, "executable_path", lambda _: "")
    with mirror.mirror_session(None, enabled=True) as selected:
        assert selected is None
    assert "清理失败" in caplog.text and "启动失败" in caplog.text and "未找到 scrcpy" in caplog.text
    assert "private-device-diagnostic" not in caplog.text


def test_capture_mirrors_only_after_preflight(
    tmp_path: Path, preview: Preview, monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing = ["adb"]
    monkeypatch.setattr(capture.capability_probe, "probe_available", lambda _: {})
    monkeypatch.setattr(capture, "_detect_missing", lambda *a, **kw: missing)
    monkeypatch.setattr(capture, "_proxy_startup_notice", lambda _: "")
    calls: list[str] = []

    def collect(package: str, out: Path, duration: int, serial: str, **kwargs: Any) -> dict:
        calls.append(serial)
        assert len(preview.launches) == 1 and not preview.ended
        return {"status": "done"}

    monkeypatch.setattr(capture, "_capture", collect)
    assert capture.run(PACKAGE, out=str(tmp_path))["status"] == "skipped"
    assert not preview.launches
    missing.clear()
    assert capture.run(PACKAGE, out=str(tmp_path), android_ui=False) == {"status": "done"}
    assert calls == [SERIAL] and preview.reaped == 1


@pytest.mark.parametrize("cancel", [False, True])
def test_auto_shares_one_window_across_rounds_and_reaps_on_cancel(
    tmp_path: Path, preview: Preview, monkeypatch: pytest.MonkeyPatch, cancel: bool,
) -> None:
    report = Report(package_name=PACKAGE, meta={"crypto_recipe": {"synthetic": True}},
                    leads=[], endpoints=[], findings=[], analyzer_status=[])
    step = auto._step("test", "done", "")
    events: list[str] = []
    monkeypatch.setattr(device, "select_target_serial", lambda: SERIAL)
    monkeypatch.setattr(auto, "_run_doctor", lambda **kw: step)
    monkeypatch.setattr(auto, "_ensure_root_frida_server", lambda **kw: None)
    monkeypatch.setattr(auto, "_run_install_app", lambda *a, **kw: step)
    monkeypatch.setattr(auto, "_run_closure", lambda *a, **kw: (step, {"status": "partial"}, []))
    monkeypatch.setattr(auto, "_write_reports", lambda *a, **kw: [])
    monkeypatch.setattr(capture.capability_probe, "probe_available", lambda _: {})
    monkeypatch.setattr(capture, "_detect_missing", lambda *a, **kw: [])
    monkeypatch.setattr(capture, "_discover_android_ui_interaction", lambda *a, **kw: None)

    def static(*args: Any, **kw: Any) -> tuple:
        events.append(f"static:{len(preview.launches)}")
        return step, report, PACKAGE, [], "synthetic"

    def unpack_app(*args: Any, **kw: Any) -> tuple:
        events.append(f"unpack:{len(preview.launches)}")
        return step, [], report

    def collect(package: str, out: Path, duration: int, serial: str, **kw: Any) -> dict:
        events.append(f"{kw['pass_tag']}:{serial}")
        preview.ended = True
        return {"status": "done", "report_paths": []}

    monkeypatch.setattr(auto, "_run_static", static)
    monkeypatch.setattr(auto, "_run_unpack", unpack_app)
    monkeypatch.setattr(capture, "_capture", collect)
    result = auto.run("synthetic.apk", out_dir=str(tmp_path), three_rounds=True, online=False,
                      android_ui=False, auto_bypass=False, confirm=lambda _: not cancel)
    assert result["status"] == ("cancelled" if cancel else "partial")
    assert events == ["static:0", "unpack:1"] + (
        [] if cancel else [f"round{i}:{SERIAL}" for i in range(1, 4)]
    )
    assert len(preview.launches) == preview.reaped == 1


@pytest.mark.parametrize("enabled", [True, False])
def test_batch_owns_one_preview_per_apk(
    tmp_path: Path, preview: Preview, monkeypatch: pytest.MonkeyPatch, enabled: bool,
) -> None:
    for name in ("first", "second"):
        (tmp_path / f"{name}.apk").write_bytes(name.encode())
    step = auto._step("test", "done", "")
    observed: list[tuple[str, int, int]] = []

    def static(*args: Any, **kw: Any) -> tuple:
        report = Report(package_name=PACKAGE, meta={}, leads=[], endpoints=[], findings=[], analyzer_status=[])
        return step, report, PACKAGE, [], "synthetic"

    def collect(package: str, **kw: Any) -> tuple:
        observed.append((kw["serial"], len(preview.launches), preview.reaped))
        return step, ""

    monkeypatch.setattr(auto, "_run_static", static)
    monkeypatch.setattr(auto, "_run_doctor", lambda **kw: step)
    monkeypatch.setattr(auto, "_ensure_root_frida_server", lambda **kw: None)
    monkeypatch.setattr(auto, "_run_install_app", lambda *a, **kw: step)
    monkeypatch.setattr(auto, "_run_unpack", lambda *a, **kw: (step, [], None))
    monkeypatch.setattr(auto, "_run_capture", collect)
    monkeypatch.setattr(auto, "_run_closure", lambda *a, **kw: (step, {"status": "partial"}, []))
    monkeypatch.setattr(auto, "_write_reports", lambda *a, **kw: ["synthetic.json"])
    monkeypatch.setattr(batch, "_run_correlation", lambda *a: [])
    monkeypatch.setattr(batch.provision, "uninstall_app", lambda *a, **kw: {"ok": True})
    result = batch.run_folder(
        str(tmp_path), out_dir=str(tmp_path / "out"), serial=SERIAL, online=False, mirror=enabled,
    )
    assert result["summary"]["analyzed"] == 2
    expected = [(SERIAL, 1, 0), (SERIAL, 2, 1)] if enabled else [(SERIAL, 0, 0)] * 2
    assert observed == expected
    assert len(preview.launches) == preview.reaped == (2 if enabled else 0)


@pytest.mark.parametrize("command", ["batch", "auto", "capture"])
@pytest.mark.parametrize("flags", [[], ["--no-mirror"]])
def test_cli_mirror_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, flags: list[str],
) -> None:
    apk = tmp_path / "synthetic.apk"
    apk.write_bytes(b"PK\x03\x04 synthetic")
    received: list[bool] = []

    def run(*args: Any, **kw: Any) -> dict:
        received.append(kw["mirror"])
        return {"status": "done"}

    target, entry, arg = {
        "auto": (auto, "run", str(apk)),
        "capture": (capture, "run", PACKAGE),
        "batch": (batch, "run_folder", str(tmp_path)),
    }[command]
    monkeypatch.setattr(target, entry, run)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: False)
    monkeypatch.setattr(cli, "_print_auto_result", lambda *_: None)
    monkeypatch.setattr(cli, "_print_batch_result", lambda *_: None)
    result = CliRunner().invoke(cli.app, [command, arg, "--out", str(tmp_path / "out"), *flags])
    assert result.exit_code == 0, (result.output, result.exception)
    assert received == [not flags]


@pytest.mark.parametrize("flags", [[], ["--dynamic"], ["--dynamic", "--no-mirror"]])
def test_analyze_only_mirrors_dynamic_phase(
    tmp_path: Path, preview: Preview, monkeypatch: pytest.MonkeyPatch, flags: list[str],
) -> None:
    from tests.test_cli_dynamic import _analyze_dynamic_env

    _analyze_dynamic_env(monkeypatch)
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: False)
    monkeypatch.delenv("FXAPK_NO_DEVICE_PROBE", raising=False)
    seen: list[tuple[str | None, bool | None]] = []

    def observe(*args: Any, **kw: Any) -> dict:
        seen.append((kw.get("serial"), kw.get("mirror")))
        return {"status": "skipped", "reason": "synthetic"}

    monkeypatch.setattr(unpack, "run", observe)
    monkeypatch.setattr(capture, "run", observe)
    apk = tmp_path / "synthetic.apk"
    apk.write_bytes(b"PK\x03\x04 synthetic")
    result = CliRunner().invoke(cli.app, [
        "analyze", str(apk), "--offline", "--out", str(tmp_path / "out"), *flags,
    ])
    assert result.exit_code == 0, (result.output, result.exception)
    enabled = flags == ["--dynamic"]
    serial = SERIAL if enabled else None
    assert seen == ([(serial, None), (serial, False)] if flags else [])
    assert len(preview.launches) == preview.reaped == int(enabled)


@pytest.mark.parametrize("mode", ["default", "fps", "disabled", "invalid", "timeout"])
def test_ui_plan_only_opens_after_validation(
    tmp_path: Path, preview: Preview, monkeypatch: pytest.MonkeyPatch, mode: str,
) -> None:
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-android-ui/src"))
    plugin = importlib.import_module("fxapk_android_ui.plugin")
    steps = [{"kind": "launch"}]
    if mode == "invalid":
        steps.append({"kind": "unknown"})
    if mode in {"default", "fps"}:
        signal = b"INFO: Texture: 160x288" if mode == "default" else b"INFO: 12 fps"
        preview.lines = [b"INFO: 0 fps", signal, b"later"]
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({
        "schema_version": "ui-plan/1", "serial": SERIAL, "package": PACKAGE,
        "actions": steps, "max_steps": 2, "max_duration_sec": 1,
    }), encoding="utf-8")
    observations: list[tuple[bool, list[bytes]]] = []

    def launch(actions: AndroidActions) -> ActionResult:
        observations.append((bool(preview.launches) and not preview.ended, preview.lines.copy()))
        return ActionResult("launch", True)

    monkeypatch.setattr(AndroidActions, "launch_package", launch)
    result = CliRunner().invoke(plugin.ui_app, [
        "run-plan", "--serial", SERIAL, "--package", PACKAGE,
        "--plan", str(plan), "--out", str(tmp_path / "out"),
        *(["--no-mirror"] if mode == "disabled" else []),
    ])
    assert result.exit_code == int(mode == "invalid"), (result.output, result.exception)
    enabled = mode in {"default", "fps", "timeout"}
    assert len(preview.launches) == preview.reaped == int(enabled)
    if enabled:
        assert "--print-fps" in preview.launches[0]
    assert observations == ([] if mode == "invalid" else [
        (enabled, [b"later"] if mode in {"default", "fps"} else []),
    ])
