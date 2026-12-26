"""PB-2c：拆出的 ``_capture_*`` 运行期经门面 ``fxapk.dynamic.capture`` 取可打桩函数（早绑定变异 C7 / C8 原先存活）。"""

from __future__ import annotations

from pathlib import Path

import pytest

from fxapk.dynamic import capture


def test_db_pull_size_gate_uses_the_facade_probe(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(capture, "_adb_db_size", lambda *_a, **_k: capture._DB_PULL_MAX_BYTES + 1)
    # adb 可用、真实的大小探测拿不到结果（不触达真实设备）：若不经门面取打桩的探测，就会继续 pull。
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "adb")
    monkeypatch.setattr(capture, "_adb_capture", lambda *_a, **_k: None)

    def must_not_pull(*_a: object, **_k: object) -> bool:
        pytest.fail("oversized database was pulled")

    monkeypatch.setattr(capture, "_adb_pull_to", must_not_pull)
    assert capture._adb_pull_db("/data/data/com.x/databases/a.db", tmp_path) is None


def test_floor_pcap_pull_goes_through_the_facade(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    pulls: list[str] = []
    monkeypatch.setattr(capture, "_wait", lambda *_a, **_k: None)
    monkeypatch.setattr(capture.provision, "_adb_root_shell", lambda cmd, serial=None: True)
    monkeypatch.setattr(capture, "_adb", lambda extra, serial=None: True)

    def pull_to(remote: str, local: Path, serial: str | None = None) -> bool:
        pulls.append(remote)
        local.write_bytes(b"\xa1\xb2\xc3\xd4" + b"\x00" * 40)
        return True

    monkeypatch.setattr(capture, "_adb_pull_to", pull_to)
    handle = capture._FloorPcap(remote_path="/data/local/tmp/x.pcap", pid_path="/data/local/tmp/x.pid", serial=None)
    assert capture._stop_floor_pcap(handle, tmp_path) == tmp_path / capture._FLOOR_LOCAL_NAME
    assert pulls == ["/data/local/tmp/x.pcap"]
