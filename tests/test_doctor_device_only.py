"""Only canned adb replies; no host lifecycle, provision or actual device access."""

from __future__ import annotations

import re
import subprocess

import pytest
from typer.testing import CliRunner

from fxapk import cli
from fxapk.core import device
from fxapk.dynamic import doctor

_SERIAL = "synthetic-transport"
_HEADER = "List of devices attached\n"
_ONLINE = f"{_HEADER}{_SERIAL}\tdevice\n"


def _plain(text: str) -> str:
    # Rich can style even the two hyphens of one option separately in CI.
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


@pytest.fixture(autouse=True)
def _guard(monkeypatch):
    lifecycle = []
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: lifecycle.append("start") or False)
    monkeypatch.setattr(cli, "_cleanup_adb_quiet", lambda owned: lifecycle.append("cleanup"))
    monkeypatch.setattr(doctor, "_run_impl", lambda **kw: pytest.fail("entered full diagnostics"))
    monkeypatch.setattr(device, "_run", lambda *a, **kw: pytest.fail("unexpected adb command"))
    return lifecycle


def _replies(monkeypatch, devices=_ONLINE, **updates):
    fields = {
        "ro.build.version.sdk": "34",
        "ro.product.cpu.abi": "arm64-v8a",
        "ro.mi.os.version.name": "",
        "ro.miui.ui.version.name": "",
        "ro.product.brand": "Redmi",
        "get-current-user": "999",
        **updates,
    }
    calls = []

    def run(args, timeout=5, *, log_args=None):
        calls.append(args)
        if args == ["adb", "devices"]:
            return subprocess.CompletedProcess(args, 0, devices, "")
        assert args[:4] == ["adb", "-s", _SERIAL, "shell"]
        assert log_args == ["adb", "device-only"]
        assert len(args) == 6 and args[4] == ("am" if args[5] == "get-current-user" else "getprop")
        return subprocess.CompletedProcess(args, 0, fields[args[5]] + "\r\n", "")

    monkeypatch.setattr(device, "_run", run)
    return calls


@pytest.mark.parametrize("value", ["device-onyl", "device-only ", "FULL", ""])
def test_unknown_cli_profile_is_rejected_before_adb(_guard, value):
    result = CliRunner().invoke(cli.app, ["doctor", "--profile", value, "--fix"])
    assert result.exit_code == 2 and "--profile" in _plain(result.output)
    assert not _guard


@pytest.mark.parametrize("args", [[], ["--fix"], ["--no-fix"]])
def test_device_only_never_repairs_or_claims_full_readiness(monkeypatch, _guard, args):
    calls = _replies(monkeypatch, **{"ro.mi.os.version.name": "OS2.0"})
    result = CliRunner().invoke(cli.app, ["doctor", "--profile", "device-only", *args])
    assert result.exit_code == 0 and "HyperOS" in result.output
    assert "未执行修复" in result.output and "不代表采集条件满足" in result.output
    assert "已修复" not in result.output and "全部关键项通过" not in result.output
    assert _SERIAL not in result.output and "999" not in result.output
    assert len(calls) == 5 and _guard == ["start", "cleanup"]


@pytest.mark.parametrize(
    "devices", [_HEADER, _HEADER + "other\tunauthorized\n", _ONLINE + "other\tdevice\n"],
)
def test_no_unique_transport_stops_before_shell(monkeypatch, devices):
    calls = _replies(monkeypatch, devices)
    result = CliRunner().invoke(cli.app, ["doctor", "--profile", "device-only", "--fix"])
    assert result.exit_code == 1 and "未执行修复" in result.output
    assert _SERIAL not in result.output and calls == [["adb", "devices"]]


@pytest.mark.parametrize(("version", "hint"), [("V14", "MIUI"), ("", "小米系")])
def test_api_ignores_fix_and_never_echoes_identifiers(monkeypatch, version, hint):
    _replies(monkeypatch, _ONLINE + "other\tdevice\n", **{"ro.miui.ui.version.name": version})
    report = doctor.run(profile="device-only", serial=_SERIAL, auto_fix=True)
    assert report["ok"] and hint in repr(report) and "非零用户" in repr(report)
    assert _SERIAL not in repr(report) and "999" not in repr(report)
    assert all(not item["fix_cmd"] for item in report["items"])


def test_invalid_fields_are_unknown_not_raw_output(monkeypatch):
    bad = "PRIVATE-DO-NOT-ECHO"
    _replies(monkeypatch, **{"get-current-user": bad, "ro.build.version.sdk": bad,
                             "ro.product.cpu.abi": bad, "ro.product.brand": bad})
    report = doctor.run(profile="device-only")
    assert not report["ok"] and bad not in repr(report)
    assert sum(not item["ok"] for item in report["items"]) == 3


@pytest.mark.parametrize("profile", ["full", "floor-only"])
def test_ordinary_profiles_still_reach_their_own_dispatch(monkeypatch, profile):
    seen = []

    def impl(**kwargs):
        seen.append((kwargs["profile"], kwargs["auto_fix"]))
        return {"profile": profile, "ok": True, "items": []}

    monkeypatch.setattr(doctor, "_run_impl", impl)
    result = CliRunner().invoke(cli.app, ["doctor", "--profile", profile, "--no-fix"])
    assert result.exit_code == 0 and seen == [(profile, False)]


def test_help_discloses_host_adb_and_fix_scope(_guard):
    result = CliRunner().invoke(cli.app, ["doctor", "--help"])
    assert result.exit_code == 0 and not _guard
    # Rich inserts borders and whitespace at terminal-dependent wrap positions.
    text = "".join(ch for ch in _plain(result.output) if ch.isalnum() or ch == "-")
    assert "device-only" in text and "本机adb服务" in text
    assert "忽略--fix" in text and "不检查采集条件" in text
