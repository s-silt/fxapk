"""C2：``fxapk-flutter`` Windows 桌面 Flutter（``data/app.so`` + ``flutter_windows.dll``）AOT 字符串提取。"""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import zipfile

import pytest

from fxapk.core.models import AnalysisConfig

URL = "https://flutter-win.synthetic.test/api/v1"


def _app_so(*, machine: int = 62, iso_extent: int | None = None) -> bytes:
    snap = b"d" * 32
    flags = b"product x64 windows\x00"
    iso_payload = flags + b"\x00\x00" + URL.encode() + b"\x00\x00" + "提现审核中".encode("utf-16-le") + b"\x00\x00"
    vm_blob = struct.pack("<Iqq", 0xDCDCF5F5, 48 + len(flags), 3) + snap + flags
    iso_blob = struct.pack("<Iqq", 0xDCDCF5F5, 48 + len(iso_payload), 3) + snap + iso_payload
    rodata_off, vm_off, iso_off = 0x200, 0x200, 0x300
    rodata_size = 0x300
    dynsym_off = rodata_off + rodata_size
    dynstr = b"\x00_kDartVmSnapshotData\x00_kDartIsolateSnapshotData\x00"
    dynstr_off = dynsym_off + 3 * 24
    sh_off = (dynstr_off + len(dynstr) + 7) & ~7
    buf = bytearray(sh_off + 4 * 64)
    buf[:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into("<HHI", buf, 16, 3, machine, 1)
    struct.pack_into("<Q", buf, 40, sh_off)
    struct.pack_into("<HHHHHH", buf, 52, 64, 56, 0, 64, 4, 0)
    buf[vm_off:vm_off + len(vm_blob)] = vm_blob
    buf[iso_off:iso_off + len(iso_blob)] = iso_blob
    struct.pack_into("<IBBHQQ", buf, dynsym_off + 24, 1, 0x11, 0, 1, vm_off, len(vm_blob))
    struct.pack_into("<IBBHQQ", buf, dynsym_off + 48, 1 + len(b"_kDartVmSnapshotData\x00"), 0x11, 0, 1,
                     iso_off, len(iso_blob) if iso_extent is None else iso_extent)
    buf[dynstr_off:dynstr_off + len(dynstr)] = dynstr
    sections = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (1, 1, 2, rodata_off, rodata_off, rodata_size, 0, 0, 64, 0),
        (11, 11, 2, dynsym_off, dynsym_off, 3 * 24, 3, 1, 8, 24),
        (21, 3, 2, dynstr_off, dynstr_off, len(dynstr), 0, 0, 1, 0),
    ]
    for i, sec in enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", buf, sh_off + i * 64, *sec)
    return bytes(buf)


def _plugin(monkeypatch: pytest.MonkeyPatch):  # type: ignore[no-untyped-def]
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "plugins" / "fxapk-flutter" / "src"))
    from fxapk_flutter.plugin import FlutterPlugin

    return FlutterPlugin()


def _zip(tmp_path: Path, app_so: bytes, *, engine: bytes = b"MZ" + b"\x00" * 62) -> Path:
    path = tmp_path / "win_flutter.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("App/App.exe", b"MZ" + b"\x00" * 62)
        zf.writestr("App/flutter_windows.dll", engine)
        zf.writestr("App/data/app.so", app_so)
    return path


def test_windows_elf_extractor_reads_isolate_strings(monkeypatch: pytest.MonkeyPatch) -> None:
    _plugin(monkeypatch)
    from fxapk_flutter.aot_unicode import extract_windows_elf_aot_candidates

    out = extract_windows_elf_aot_candidates(_app_so())
    assert out["available"] is True and out["status"] == "partial"
    assert out["reason"] == "windows_isolate_heuristic_scan" and out["platform"] == "windows"
    assert out["urls"] == [URL]
    assert "提现审核中" in out["business_terms"]  # type: ignore[operator]
    assert extract_windows_elf_aot_candidates(_app_so(machine=40))["reason"] == "snapshot_symbols"
    # 快照头声明的长度超出符号范围：不扫描符号之外的字节。
    assert extract_windows_elf_aot_candidates(_app_so(iso_extent=64))["reason"] == "invalid_layout"


def test_plugin_windows_fallback_binds_member_and_identity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    plugin = _plugin(monkeypatch)
    sample = _zip(tmp_path, _app_so())
    sha = hashlib.sha256(sample.read_bytes()).hexdigest()
    res = plugin.run_static({"apk": str(sample), "expected_apk_sha256": sha, "platform": "windows",
                             "expected_app_member": "App/data/app.so"})
    meta = res["metadata"]
    assert meta["status"] == "partial" and "windows_isolate_heuristic_scan" in meta["coverage_gaps"]
    assert meta["source"]["libapp"]["member"] == "App/data/app.so"
    ev = next(ep for ep in res["endpoints"] if ep.value == URL).evidences[0]
    assert ev.source == "derived-native" and ev.provenance["basis"] == "heuristic_static"
    assert ev.provenance["apk_sha256"] == sha
    bad_engine = _zip(tmp_path, _app_so(), engine=b"\x7fELF" + b"\x00" * 60)
    res = plugin.run_static({"apk": str(bad_engine), "expected_apk_sha256": hashlib.sha256(bad_engine.read_bytes()).hexdigest(),
                             "platform": "windows", "expected_app_member": "App/data/app.so"})
    assert res["metadata"]["reason"] == "windows_flutter_engine_invalid"


def test_stage_admits_windows_partial_result(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.core import flutter_analysis
    from fxapk.core.windows_loader import load_windows_sample

    plugin = _plugin(monkeypatch)
    sample = _zip(tmp_path, _app_so())
    ctx = load_windows_sample(sample, AnalysisConfig(online=False), "windows_zip")
    monkeypatch.setattr(flutter_analysis, "discover_plugins", lambda _names: ([plugin], []))
    state = type("S", (), {"platform": "windows", "config": AnalysisConfig(online=False), "ctx": ctx,
                           "meta": {}, "analyzer_status": [], "endpoints": []})()
    flutter_analysis.run_flutter_stage(state)
    meta = state.meta["flutter_analysis"]
    assert meta["status"] == "partial", meta
    assert "windows_isolate_heuristic_scan" in meta["coverage_gaps"]
    assert "canonical_isolate_only" not in meta["coverage_gaps"]
    assert URL in [ep.value for ep in state.endpoints]
