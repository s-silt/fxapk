"""抓包能力探测（dynamic/capability_probe）测试 —— mock 掉 adb / 设备探测，不碰真机。

覆盖：主机侧 adb/frida/mitm/tshark；有设备才探设备侧 root/tcpdump；tcpdump 可 push 兜底；
CA 暂不探（保守）；探测异常绝不抛。
"""

from __future__ import annotations

import pytest

import fxapk.dynamic.capability_probe as P
from fxapk.dynamic import capabilities as C


def _patch(
    monkeypatch: pytest.MonkeyPatch,
    *,
    adb: bool = False,
    frida: bool = False,
    mitm: bool = False,
    tshark: bool = False,
    dev: bool = False,
    root: bool = False,
    tcpdump: bool = False,
    abi: str = "arm64-v8a",
    ecapture_remote: bool = False,
    ecapture_remote_sha256: str = "",
) -> None:
    from fxapk.core import device, tools
    from fxapk.dynamic import provision

    monkeypatch.delenv("FXAPK_ECAPTURE_BIN", raising=False)
    monkeypatch.delenv("FXAPK_ECAPTURE_SHA256", raising=False)
    monkeypatch.setattr(tools, "has_adb", lambda: adb)
    monkeypatch.setattr(device, "has_frida", lambda: frida)
    monkeypatch.setattr(device, "has_mitmproxy", lambda: mitm)
    monkeypatch.setattr(device, "has_device", lambda: dev)
    monkeypatch.setattr(P, "_has_tshark", lambda: tshark)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: abi)

    def _root_shell(cmd: str, serial: str | None = None) -> bool:
        if cmd == '[ "$(id -u)" = 0 ]':
            return root
        if "tcpdump" in cmd:
            return tcpdump
        if ecapture_remote_sha256 and cmd == P.ecapture_remote_sha256_cmd(ecapture_remote_sha256):
            return root
        if cmd == P.ECAPTURE_REMOTE_CHECK_CMD:
            return root and ecapture_remote
        return False

    monkeypatch.setattr(provision, "_adb_root_shell", _root_shell)


def test_host_side_caps_only_when_no_device(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, adb=True, frida=True, mitm=True, tshark=True, dev=False)
    caps = P.probe_available()
    assert caps == {C.CAP_ADB, C.CAP_FRIDA, C.CAP_MITMPROXY, C.CAP_TSHARK}
    assert C.CAP_DEVICE not in caps and C.CAP_ROOT_CAPTURE not in caps


def test_device_side_root_and_tcpdump(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, adb=True, dev=True, root=True, tcpdump=True)
    caps = P.probe_available("serial1")
    assert {C.CAP_ADB, C.CAP_DEVICE, C.CAP_ROOT_CAPTURE, C.CAP_DEVICE_TCPDUMP} <= caps


def test_device_present_but_no_root_no_tcpdump(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, adb=True, dev=True, root=False, tcpdump=False)
    caps = P.probe_available()
    assert C.CAP_DEVICE in caps
    assert C.CAP_ROOT_CAPTURE not in caps and C.CAP_DEVICE_TCPDUMP not in caps


def test_tcpdump_via_pushable_bin(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:  # type: ignore[no-untyped-def]
    """设备无 tcpdump（command -v 不命中）但配了可 push 的 FXAPK_TCPDUMP_BIN → 算 device_tcpdump 可用。"""
    _patch(monkeypatch, adb=True, dev=True, root=True, tcpdump=False)
    binf = tmp_path / "tcpdump"
    binf.write_bytes(b"\x7fELF")
    monkeypatch.setenv("FXAPK_TCPDUMP_BIN", str(binf))
    assert C.CAP_DEVICE_TCPDUMP in P.probe_available()


def test_no_ca_trusted_probed(monkeypatch: pytest.MonkeyPatch) -> None:
    """CA 暂不探（保守）：即便 mitmproxy 在、有设备，也不会加 ca_trusted。"""
    _patch(monkeypatch, adb=True, mitm=True, dev=True, root=True, tcpdump=True)
    assert C.CAP_CA_TRUSTED not in P.probe_available()


def test_probe_never_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    """探测中途异常 → 吞掉、返回已探到的部分，绝不抛。"""
    from fxapk.core import tools

    def _boom() -> bool:
        raise RuntimeError("boom")

    monkeypatch.setattr(tools, "has_adb", _boom)
    assert P.probe_available() == set()


def test_ecapture_requires_arm64_abi_root_and_trusted_identity(
    monkeypatch: pytest.MonkeyPatch, tmp_path  # type: ignore[no-untyped-def]
) -> None:
    """PR-4 #2 & #13: CAP_ECAPTURE requires root + ARM64 ABI + pinned/verified binary identity."""
    import struct

    elf = tmp_path / "ecapture"
    elf.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 3, 183) + b"\x00" * 16)
    pinned = "a" * 64

    # 1) Unverified remote without FXAPK_ECAPTURE_BIN or FXAPK_ECAPTURE_SHA256 -> NOT advertised
    _patch(monkeypatch, adb=True, dev=True, root=True, abi="arm64-v8a", ecapture_remote=True)
    assert C.CAP_ECAPTURE not in P.probe_available("dev1")

    # 2) Remote matching pinned FXAPK_ECAPTURE_SHA256 on ARM64 root -> advertised
    _patch(monkeypatch, adb=True, dev=True, root=True, abi="arm64-v8a", ecapture_remote=True, ecapture_remote_sha256=pinned)
    monkeypatch.setenv("FXAPK_ECAPTURE_SHA256", pinned)
    assert C.CAP_ECAPTURE in P.probe_available("dev1")

    # 3) Non-ARM64 ABI (x86_64, armeabi-v7a, empty) -> NOT advertised even with valid FXAPK_ECAPTURE_BIN
    for bad_abi in ("x86_64", "armeabi-v7a", "x86", ""):
        _patch(monkeypatch, adb=True, dev=True, root=True, abi=bad_abi, ecapture_remote=True, ecapture_remote_sha256=pinned)
        monkeypatch.setenv("FXAPK_ECAPTURE_BIN", str(elf))
        assert C.CAP_ECAPTURE not in P.probe_available("dev1"), f"unexpected CAP_ECAPTURE for abi={bad_abi!r}"

    # 4) Valid FXAPK_ECAPTURE_BIN on ARM64 root -> advertised; without root -> NOT advertised
    _patch(monkeypatch, adb=True, dev=True, root=True, abi="arm64-v8a")
    monkeypatch.setenv("FXAPK_ECAPTURE_BIN", str(elf))
    assert C.CAP_ECAPTURE in P.probe_available("dev1")

    _patch(monkeypatch, adb=True, dev=True, root=False, abi="arm64-v8a")
    monkeypatch.setenv("FXAPK_ECAPTURE_BIN", str(elf))
    assert C.CAP_ECAPTURE not in P.probe_available("dev1")

    # 5) Invalid FXAPK_ECAPTURE_BIN takes precedence over remote (no fallback to unverified or remote)
    bad_elf = tmp_path / "stub"
    bad_elf.write_bytes(b"\x7fELF")
    _patch(monkeypatch, adb=True, dev=True, root=True, abi="arm64-v8a", ecapture_remote=True, ecapture_remote_sha256=pinned)
    monkeypatch.setenv("FXAPK_ECAPTURE_BIN", str(bad_elf))
    assert C.CAP_ECAPTURE not in P.probe_available("dev1")
