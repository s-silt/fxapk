"""Tests for IosBundleAnalyzer, iOS cross-platform unlocks (UniApp/Hermes/Flutter), and PR-1 R6 polish."""

from __future__ import annotations

import hashlib
import json
import plistlib
import struct
import zipfile
from pathlib import Path
from typing import Any

import pytest

from fxapk.analyzers.ios_bundle import IosBundleAnalyzer
from fxapk.analyzers.uniapp import UniAppAnalyzer
from fxapk.core.ios_loader import IOS_BUNDLE_META_KEY, load_ios_sample
from fxapk.core.models import AnalysisConfig, ComponentSet, LeadCategory
from fxapk.core.snapshot import SnapshotContext


def _ctx_with_ios_bundle(
    bundle: dict[str, Any],
    *,
    file_list: list[str] | None = None,
    extra_files: dict[str, bytes] | None = None,
    records: tuple[Any, ...] = (),
) -> SnapshotContext:
    files = dict(extra_files or {})
    files[IOS_BUNDLE_META_KEY] = json.dumps(bundle, ensure_ascii=False).encode("utf-8")
    return SnapshotContext(
        package_name=str(bundle.get("bundle_id") or "com.synthetic.demo"),
        manifest_xml="",
        platform="ios",
        config=AnalysisConfig(online=False),
        apk_path="",
        extra_dex_paths=[],
        jadx_cache_root=None,
        jadx_baseline_index=None,
        permissions=[],
        components=ComponentSet(),
        dex_strings=(),
        records=records,
        file_list=list(file_list or []),
        native_libs=[],
        certificates=[],
        files=files,
        dex_available=bool(records),
    )


def test_ios_bundle_enterprise_encrypted_injection_and_entitlements() -> None:
    bundle = {
        "input_kind": "ios_ipa",
        "app_root": "Payload/Demo.app/",
        "bundle_id": "com.synthetic.ent",
        "app_name": "EntDemo",
        "version_name": "2.0.0",
        "version_code": "10",
        "min_os_version": "15.0",
        "executable": "Demo",
        "main_executable": "Payload/Demo.app/Demo",
        "info_plist": {
            "NSAppTransportSecurity": {
                "NSAllowsArbitraryLoads": True,
                "NSExceptionDomains": {"ats.synthetic.test": {}},
            },
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["entdemo"]}],
        },
        "mobileprovision": {
            "provision_type": "enterprise",
            "TeamIdentifier": ["TEAM123456"],
            "TeamName": "Synthetic Ent Ltd",
            "UUID": "00000000-1111-2222-3333-444444444444",
            "AppIDName": "EntDemo",
            "ExpirationDate": "2028-01-01T00:00:00Z",
            "DeveloperCertificates": [{"sha256": "a" * 64}],
            "Entitlements": {
                "com.apple.developer.associated-domains": ["applinks:profile-cap.synthetic.test"],
            },
        },
        "macho": {
            "architectures": ["arm64"],
            "is_encrypted": True,
            "cryptid": 1,
            "cryptoff": 16384,
            "cryptsize": 65536,
            "dylibs": ["/usr/lib/libSystem.B.dylib", "@executable_path/Frameworks/FridaGadget.dylib"],
            "code_directory": {"cdhash": "b" * 40, "team_id": "TEAM123456"},
            "entitlements": {
                "com.apple.developer.associated-domains": ["applinks:deep.synthetic.test?mode=developer"],
            },
        },
        "hermes_members": ["Payload/Demo.app/main.jsbundle"],
    }
    res = IosBundleAnalyzer().analyze(_ctx_with_ios_bundle(bundle))
    fids = {f.id for f in res.findings}
    assert {"IOS-ENTERPRISE-PROVISION", "IOS-ENCRYPTED-BINARY", "IOS-DYLIB-INJECTION", "IOS-ATS-ARBITRARY-LOADS"} <= fids
    ep_vals = {e.value for e in res.endpoints}
    assert {"ats.synthetic.test", "deep.synthetic.test"} <= ep_vals
    assert any(ld.category == LeadCategory.SIGNING and "TEAM123456" in ld.value for ld in res.leads)
    summary = res.meta["ios_bundle"]
    assert summary["provision_type"] == "enterprise"
    assert summary["team_id"] == "TEAM123456"
    assert summary["url_schemes"] == ["entdemo"]
    assert summary["hermes_member_count"] == 1
    assert "encrypted_macho_payload" in summary["coverage_gaps"]


def test_ios_bundle_adhoc_and_mobileconfig_full_pipeline_and_digest(tmp_path: Path) -> None:
    from fxapk.core import pipeline
    from fxapk.report.digest import build_digest
    from fxapk.report.html import render_to_string
    from tests.test_macho_static import make_cert

    mc_plist = {
        "PayloadType": "Configuration",
        "PayloadIdentifier": "com.synthetic.cfg",
        "PayloadUUID": "11111111-1111-1111-1111-111111111111",
        "PayloadDisplayName": "Synthetic Config",
        "PayloadRemovalDisallowed": True,
        "PayloadContent": [
            {
                "PayloadType": "com.apple.webClip.managed",
                "Label": "VIP",
                "URL": "https://clip.synthetic.test/app?token=abc123&mode=1",
                "FullScreen": True,
                "IsRemovable": False,
            },
            {
                "PayloadType": "com.apple.mdm",
                "ServerURL": "https://mdm.synthetic.test/cmd",
                "CheckInURL": "https://mdm.synthetic.test/checkin",
                "Topic": "com.apple.mgmt.External.synth",
                "AccessRights": 4095,
            },
            {
                "PayloadType": "com.apple.dnsSettings.managed",
                "DNSSettings": {"DNSProtocol": "HTTPS", "ServerURL": "https://doh.synthetic.test/dns-query"},
            },
            {
                "PayloadType": "com.apple.vpn.managed",
                "VPNType": "IKEv2",
                "IKEv2": {"RemoteAddress": "vpn.synthetic.test"},
            },
            {
                "PayloadType": "com.apple.security.root",
                "PayloadCertificateFileName": "rogue.cer",
                "PayloadContent": make_cert("Rogue Root CA", serial=0x234567),
            },
        ],
    }
    mc_path = tmp_path / "test.mobileconfig"
    mc_path.write_bytes(b"<!-- leading comment -->\n" + plistlib.dumps(mc_plist, fmt=plistlib.FMT_XML))
    ctx = load_ios_sample(mc_path, AnalysisConfig(online=False), "ios_profile")
    report = pipeline.run(ctx, AnalysisConfig(online=False))
    fids = {f.id for f in report.findings}
    assert {
        "IOS-MOBILECONFIG-LOCKED-WEBCLIP",
        "IOS-MOBILECONFIG-MDM-ENROLL",
        "IOS-MOBILECONFIG-ENCRYPTED-DNS",
        "IOS-MOBILECONFIG-VPN",
        "IOS-MOBILECONFIG-CUSTOM-CA",
    } <= fids
    ep_vals = {e.value for e in report.endpoints}
    assert "https://clip.synthetic.test/app?token=abc123&mode=1" in ep_vals
    assert "https://mdm.synthetic.test/cmd" in ep_vals
    assert "vpn.synthetic.test" in ep_vals
    # WebClip and MDM URLs must NOT be classified as REMOTE_CONFIG (no live fetch in authorized-active).
    assert not any(
        ld.category == LeadCategory.REMOTE_CONFIG and ("clip.synthetic.test" in ld.value or "mdm.synthetic.test" in ld.value)
        for ld in report.leads
    )
    assert any(ld.category == LeadCategory.CHANNEL and "clip.synthetic.test" in ld.value for ld in report.leads)
    assert any(ld.category == LeadCategory.ADMIN_PANEL and "mdm.synthetic.test" in ld.value for ld in report.leads)
    # Redacted digest omits raw mobileconfigs list while preserving ios_bundle summary.
    raw_report = report.to_dict() if hasattr(report, "to_dict") else None
    assert raw_report is not None or "ios_bundle" in report.meta
    dig_redacted = build_digest({"meta": report.meta, "findings": [], "leads": [], "endpoints": []}, redact=True)
    assert "ios_bundle" in dig_redacted
    assert "mobileconfigs" not in dig_redacted["ios_bundle"]
    assert dig_redacted["ios_bundle"]["webclip_count"] == 1
    assert dig_redacted["ios_bundle"]["mdm_count"] == 1
    html_out = render_to_string(report)
    assert "iOS 样本与描述文件" in html_out

    # AdHoc supersign branch
    adhoc_res = IosBundleAnalyzer().analyze(
        _ctx_with_ios_bundle({
            "input_kind": "ios_profile",
            "mobileprovision": {
                "provision_type": "adhoc",
                "TeamIdentifier": ["ADHOC999"],
                "TeamName": "Ind Dev",
                "provisioned_device_count": 87,
                "UUID": "22222222-2222-2222-2222-222222222222",
            },
        })
    )
    assert any(f.id == "IOS-ADHOC-SUPERSIGN" for f in adhoc_res.findings)


def test_ios_uniapp_and_hermes_and_flutter_unlocks(tmp_path: Path) -> None:
    from fxapk.core import hermes_analysis

    # 1. UniApp under Payload/Demo.app/Pandora/apps/__UNI__IOS0001/www/
    uni_path = "Payload/Demo.app/Pandora/apps/__UNI__IOS0001/www/manifest.json"
    uni_bytes = json.dumps({"id": "__UNI__IOS0001", "name": "Demo"}).encode("utf-8")
    ctx_uni = _ctx_with_ios_bundle(
        {"input_kind": "ios_ipa"},
        file_list=[uni_path],
        extra_files={uni_path: uni_bytes},
    )
    ctx_uni.declared_sizes = {uni_path: len(uni_bytes)}
    uni_res = UniAppAnalyzer().analyze(ctx_uni)
    assert any(item["appid"] == "__UNI__IOS0001" for item in uni_res.meta["uniapp_appids"])

    # 2. Hermes candidate discovery for iOS Payload/Demo.app/main.jsbundle
    ipa = tmp_path / "rn.ipa"
    hbc_magic = (0x1F1903C103BC1FC6).to_bytes(8, "little")
    with zipfile.ZipFile(ipa, "w") as zf:
        zf.writestr("Payload/Demo.app/Info.plist", b"<plist version=\"1.0\"><dict/></plist>")
        zf.writestr("Payload/Demo.app/main.jsbundle", hbc_magic + b"\x00" * 64)
    cands, err = hermes_analysis.probe_hermes_candidates(ipa, limit=4)
    assert err is None
    assert cands == ["Payload/Demo.app/main.jsbundle"]

    # Non-ZIP iOS profile cleanly returns without error in auto mode.
    raw_mc = tmp_path / "p.mobileconfig"
    raw_mc.write_bytes(b"<plist version=\"1.0\"><dict/></plist>")
    dummy_state = type("S", (), {
        "platform": "ios",
        "config": AnalysisConfig(online=False),
        "ctx": type("C", (), {"apk_path": str(raw_mc), "main_dex_report": {}, "sample_sha256": hashlib.sha256(raw_mc.read_bytes()).hexdigest(), "list_files": lambda _s: []})(),
        "meta": {},
        "analyzer_status": [],
        "endpoints": [],
    })()
    hermes_analysis.run_hermes_stage(dummy_state)
    assert "hermes_analysis" not in dummy_state.meta

    # 3. Flutter iOS ARM64 Mach-O Dart AOT extractor
    import sys
    flutter_src = str(Path(__file__).resolve().parents[1] / "plugins" / "fxapk-flutter" / "src")
    if flutter_src not in sys.path:
        sys.path.insert(0, flutter_src)
    from fxapk_flutter.aot_unicode import extract_ios_macho_aot_candidates

    snap_hash = b"a" * 32
    flags = b"product arm64 ios\x00"
    iso_payload = (
        flags
        + b"\x00\x00https://flutter-ios.synthetic.test/api/v1\x00\x00"
        + b"\x00\x00https://flutter.dev/docs\x00\x00"  # leak-scan: allow 测试 Flutter 官方域名过滤
        + b"\x00\x00"
        + "提现审核中".encode("utf-16-le")
        + b"\x00\x00"
        + "星期一".encode("utf-16-le")
        + b"\x00\x00"
    )
    vm_blob = struct.pack("<Iqq", 0xDCDCF5F5, 48 + len(flags), 3) + snap_hash + flags
    iso_blob = struct.pack("<Iqq", 0xDCDCF5F5, 48 + len(iso_payload), 3) + snap_hash + iso_payload
    # Build minimal Thin 64-bit ARM64 Mach-O with 1 LC_SEGMENT_64 (72B) + 1 LC_SYMTAB (24B)
    hdr_size = 32
    sizeofcmds = 72 + 24
    data_off = 0x100
    vm_off = data_off
    iso_off = vm_off + len(vm_blob)
    if iso_off % 16:
        iso_off += 16 - (iso_off % 16)
    strtab = b"\x00__kDartVmSnapshotData\x00__kDartIsolateSnapshotData\x00"
    vm_strx = 1
    iso_strx = 1 + len(b"__kDartVmSnapshotData\x00")
    sym_off = iso_off + len(iso_blob)
    if sym_off % 8:
        sym_off += 8 - (sym_off % 8)
    str_off = sym_off + 32
    total_size = str_off + len(strtab)
    buf = bytearray(total_size)
    struct.pack_into("<8I", buf, 0, 0xFEEDFACF, 0x0100000C, 0, 6, 2, sizeofcmds, 0, 0)
    struct.pack_into("<II16sQQQQiiII", buf, hdr_size, 0x19, 72, b"__TEXT", 0x10000, total_size, 0, total_size, 5, 5, 0, 0)
    struct.pack_into("<6I", buf, hdr_size + 72, 0x2, 24, sym_off, 2, str_off, len(strtab))
    buf[vm_off : vm_off + len(vm_blob)] = vm_blob
    buf[iso_off : iso_off + len(iso_blob)] = iso_blob
    struct.pack_into("<IBBHQ", buf, sym_off, vm_strx, 0x0F, 1, 0, 0x10000 + vm_off)
    struct.pack_into("<IBBHQ", buf, sym_off + 16, iso_strx, 0x0F, 1, 0, 0x10000 + iso_off)
    buf[str_off : str_off + len(strtab)] = strtab

    out = extract_ios_macho_aot_candidates(bytes(buf))
    assert out["available"] is True
    assert out["urls"] == ["https://flutter-ios.synthetic.test/api/v1"]
    assert "提现审核中" in out["business_terms"]  # type: ignore[operator]
    assert "星期一" not in out["business_terms"]  # type: ignore[operator]
    assert out["reason"] == "ios_isolate_heuristic_scan"
    assert out["canonical_strings"] == 0


def test_ios_flutter_plugin_and_stage_e2e(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("elftools")
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "plugins" / "fxapk-flutter" / "src"))
    from fxapk.core import flutter_analysis
    from fxapk_flutter.plugin import FlutterPlugin

    snap_hash = b"c" * 32
    flags = b"product arm64 ios\x00"
    iso_payload = flags + b"\x00\x00https://flutter-stage.synthetic.test/api/v1\x00\x00"
    vm_blob = struct.pack("<Iqq", 0xDCDCF5F5, 48 + len(flags), 3) + snap_hash + flags
    iso_blob = struct.pack("<Iqq", 0xDCDCF5F5, 48 + len(iso_payload), 3) + snap_hash + iso_payload
    vm_off, iso_off = 0x100, 0x200
    strtab = b"\x00__kDartVmSnapshotData\x00__kDartIsolateSnapshotData\x00"
    sym_off, str_off = 0x400, 0x420
    tbuf = bytearray(str_off + len(strtab))
    struct.pack_into("<8I", tbuf, 0, 0xFEEDFACF, 0x0100000C, 0, 6, 2, 96, 0, 0)
    struct.pack_into("<II16sQQQQiiII", tbuf, 32, 0x19, 72, b"__TEXT", 0x10000, len(tbuf), 0, len(tbuf), 5, 5, 0, 0)
    struct.pack_into("<6I", tbuf, 104, 0x2, 24, sym_off, 2, str_off, len(strtab))
    tbuf[vm_off : vm_off + len(vm_blob)] = vm_blob
    tbuf[iso_off : iso_off + len(iso_blob)] = iso_blob
    struct.pack_into("<IBBHQ", tbuf, sym_off, 1, 0x0F, 1, 0, 0x10000 + vm_off)
    struct.pack_into("<IBBHQ", tbuf, sym_off + 16, 1 + len(b"__kDartVmSnapshotData\x00"), 0x0F, 1, 0, 0x10000 + iso_off)
    tbuf[str_off:] = strtab
    thin_bytes = bytes(tbuf)
    fat_off = 0x1000
    fat_buf = bytearray(fat_off + len(thin_bytes))
    struct.pack_into(">II", fat_buf, 0, 0xCAFEBABE, 1)
    struct.pack_into(">IIIII", fat_buf, 8, 0x0100000C, 0, fat_off, len(thin_bytes), 12)
    fat_buf[fat_off:] = thin_bytes
    fl_ipa = tmp_path / "flutter_demo.ipa"
    with zipfile.ZipFile(fl_ipa, "w") as zf:
        for dname in (
            "Payload/",
            "Payload/Fl.app/",
            "Payload/Fl.app/Frameworks/",
            "Payload/Fl.app/Frameworks/App.framework/",
            "Payload/Fl.app/Frameworks/Flutter.framework/",
        ):
            zf.writestr(dname, b"")
        zf.writestr("Payload/Fl.app/Info.plist", b"<plist version=\"1.0\"><dict/></plist>")
        zf.writestr("Payload/Fl.app/Frameworks/App.framework/App", bytes(fat_buf))
        zf.writestr("Payload/Fl.app/Frameworks/Flutter.framework/Flutter", b"\xcf\xfa\xed\xfe" + b"\x00" * 64)
    fl_sha = hashlib.sha256(fl_ipa.read_bytes()).hexdigest()
    plugin = FlutterPlugin()
    fl_res = plugin.run_static({"apk": str(fl_ipa), "expected_apk_sha256": fl_sha, "platform": "ios"})
    assert fl_res["metadata"]["status"] == "partial"
    assert "ios_isolate_heuristic_scan" in fl_res["metadata"]["coverage_gaps"]
    url_ep = next(ep for ep in fl_res["endpoints"] if ep.value == "https://flutter-stage.synthetic.test/api/v1")
    assert url_ep.evidences[0].locator["elf_offset"] >= fat_off

    # Pipeline stage admits the iOS heuristic partial result (Codex R2 P1-1).
    ctx = load_ios_sample(fl_ipa, AnalysisConfig(online=False), "ios_ipa")
    monkeypatch.setattr(flutter_analysis, "discover_plugins", lambda _names: ([plugin], []))
    state = type("S", (), {
        "platform": "ios",
        "config": AnalysisConfig(online=False),
        "ctx": ctx,
        "meta": {},
        "analyzer_status": [],
        "endpoints": [],
    })()
    flutter_analysis.run_flutter_stage(state)
    assert state.meta["flutter_analysis"]["status"] == "partial"
    assert any(ep.value == "https://flutter-stage.synthetic.test/api/v1" for ep in state.endpoints)
    assert "ios_isolate_heuristic_scan" in state.meta["flutter_analysis"]["coverage_gaps"]
    assert "canonical_isolate_only" not in state.meta["flutter_analysis"]["coverage_gaps"]


def test_pr1_r6_polish_regressions(monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.analyzers import _common, endpoints as ep_mod
    from fxapk.core import closure, cms_pkcs7, visibility, web_observation_plan
    from fxapk.core.models import AnalysisConfig, ComponentSet
    from fxapk.core.snapshot import SnapshotContext

    # 1. URL ending right at EOF within extension budget without trailing delimiter is preserved.
    monkeypatch.setattr(ep_mod, "_CHUNK_THRESHOLD_BYTES", 128)
    monkeypatch.setattr(ep_mod, "_SCAN_CHUNK_BYTES", 128)
    monkeypatch.setattr(ep_mod, "_SCAN_OVERLAP_BYTES", 32)
    eof_url = "https://eof.synthetic.test/" + ("x" * 200)
    ctx_eof = _ctx_with_ios_bundle(
        {"input_kind": "ios_ipa"},
        file_list=["u16.txt", "l1.txt"],
        extra_files={
            "u16.txt": b"\xff\xfe" + (" " * 10 + eof_url).encode("utf-16-le"),
            "l1.txt": (" " * 10 + eof_url).encode("latin-1"),
        },
    )
    res_eof = ep_mod.EndpointsAnalyzer().analyze(ctx_eof)
    assert eof_url in {e.value for e in res_eof.endpoints}

    # 2. Unrecognized platform ("win32") keeps dex unknown and blocks negative claims.
    saved: dict[str, object] = {"platform": "windows", "package_name": "app.exe", "dex_scanned": True}
    closure.refresh_visibility_snapshot(saved)
    saved["platform"] = "win32"
    closure.refresh_visibility_snapshot(saved)
    vis = saved["visibility"]
    assert isinstance(vis, dict)
    assert vis["sources"]["dex"]["visibility"] == visibility.VIS_UNKNOWN
    assert "no_sms_interception" in vis["blocked_claims"]

    # 3. Malformed UTF-8 DN & truncated AlgorithmIdentifier params rejected by stdlib X.509 parser.
    def _tlv(tag: int, body: bytes) -> bytes:
        n = len(body)
        if n < 128:
            return bytes([tag, n]) + body
        ln = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([tag, 0x80 | len(ln)]) + ln + body

    good_alg = _tlv(0x30, _tlv(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"))
    bad_dn = _tlv(0x30, _tlv(0x31, _tlv(0x30, _tlv(0x06, b"\x55\x04\x03") + _tlv(0x0C, b"A\xff"))))
    good_dn = _tlv(0x30, _tlv(0x31, _tlv(0x30, _tlv(0x06, b"\x55\x04\x03") + _tlv(0x0C, b"ok"))))
    val = _tlv(0x30, _tlv(0x17, b"260101000000Z") + _tlv(0x17, b"270101000000Z"))
    spki = _tlv(0x30, good_alg + _tlv(0x03, b"\x00\x01\x02"))
    tbs_bad_dn = _tlv(0x30, _tlv(0x02, b"\x01") + good_alg + bad_dn + val + bad_dn + spki)
    assert cms_pkcs7.parse_x509_der_stdlib(_tlv(0x30, tbs_bad_dn + good_alg + _tlv(0x03, b"\x00\x05")), scheme="cms") is None
    bad_alg = _tlv(0x30, _tlv(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b") + _tlv(0x30, b"\x02\x05\x00"))
    tbs_bad_alg = _tlv(0x30, _tlv(0x02, b"\x01") + bad_alg + good_dn + val + good_dn + spki)
    assert cms_pkcs7.parse_x509_der_stdlib(_tlv(0x30, tbs_bad_alg + good_alg + _tlv(0x03, b"\x00\x05")), scheme="cms") is None

    # 4. Malformed BOM resources count against max_files in collect_text_resource_corpus.
    reads: list[str] = []
    ctx_bom = SnapshotContext(
        package_name="demo", manifest_xml="", platform="windows",
        config=AnalysisConfig(online=False), apk_path="", extra_dex_paths=[],
        jadx_cache_root=None, jadx_baseline_index=None, permissions=[],
        components=ComponentSet(), dex_strings=(),
        file_list=["bad1.ps1", "good.ps1"], native_libs=[], certificates=[],
        files={"bad1.ps1": b"\xff\xfeA", "good.ps1": b"hello"}, dex_available=False,
    )
    # 监视有界读取入口 read_file_bounded（A38 后共享读取不再经 read_file）。
    orig_bounded = ctx_bom.read_file_bounded

    def _spy_bounded(p: str, max_bytes: int) -> tuple[bytes | None, str | None]:
        reads.append(p)
        return orig_bounded(p, max_bytes)

    monkeypatch.setattr(ctx_bom, "read_file_bounded", _spy_bounded)
    corpus = _common.collect_text_resource_corpus(
        ctx_bom, "test", ["bad1.ps1", "good.ps1"], max_files=1, max_bytes=1024, is_text=lambda _p: True
    )
    assert corpus == []
    assert reads == ["bad1.ps1"]

    # 5. web_observation_plan recognizes ios and windows.
    assert {"android", "ios", "windows", "web"} <= web_observation_plan.PLATFORMS


@pytest.mark.wallclock
def test_pr2_redteam_and_codex_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import io
    import sys
    import time

    from fxapk.analyzers.endpoints import EndpointsAnalyzer
    from fxapk.analyzers.js_bundle import JsBundleAnalyzer
    from fxapk.core import ios_loader, macho_static, pipeline
    from fxapk.core.models import AnalysisConfig, ComponentSet
    from fxapk.core.snapshot import SnapshotContext

    # P0-1: XML plist preflight is linear-time on unclosed "<array " sequences (no ReDoS).
    t0 = time.monotonic()
    obj, reason = macho_static.load_plist_safely(b"<array " * 8000, max_bytes=4 * 1024 * 1024)
    assert obj is None and reason == "plist_decode_failed"
    assert time.monotonic() - t0 < 2.0

    # P2-1: BOM-less UTF-16LE XML plist is rejected.
    u16_xml = '<?xml version="1.0" encoding="utf-16le"?><plist><dict/></plist>'.encode("utf-16-le")
    obj2, reason2 = macho_static.load_plist_safely(u16_xml, max_bytes=1024 * 1024)
    assert obj2 is None and reason2 == "plist_utf16_rejected"

    # P0-2: bplist00 DAG byte amplification is blocked by plist_shape_ok.
    leaf = "A" * 4000
    inner = [leaf] * 50
    dag_bplist = plistlib.dumps([inner] * 50, fmt=plistlib.FMT_BINARY)
    assert len(dag_bplist) < 20_000
    obj3, reason3 = macho_static.load_plist_safely(dag_bplist, max_bytes=4 * 1024 * 1024)
    assert obj3 is None and reason3 == "plist_depth_exceeded"

    # P0-3 & P1-7: Overlapping __cstring sections are deduplicated & trailing cryptid=0 does not clear encryption.
    n_sects = 20
    seg_cmd_size = 72 + n_sects * 80
    enc_cmd_size = 24
    sizeofcmds = seg_cmd_size + enc_cmd_size * 2
    data_off = 0x1000
    sec_bytes = b"https://overlap.synthetic.test/a\x00" + b"\x00" * (16384 - 33)
    buf = bytearray(data_off + len(sec_bytes))
    struct.pack_into("<8I", buf, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 3, sizeofcmds, 0, 0)
    struct.pack_into("<II16sQQQQiiII", buf, 32, 0x19, seg_cmd_size, b"__TEXT", 0x10000, len(buf), 0, len(buf), 5, 5, n_sects, 0)
    for i in range(n_sects):
        struct.pack_into("<16s16sQQIIIII", buf, 32 + 72 + i * 80, b"__cstring", b"__TEXT", 0x10000 + data_off, len(sec_bytes), data_off, 0, 0, 0, 2)
    enc1_off = 32 + seg_cmd_size
    struct.pack_into("<6I", buf, enc1_off, 0x2C, enc_cmd_size, data_off, 64, 1, 0)
    struct.pack_into("<6I", buf, enc1_off + enc_cmd_size, 0x2C, enc_cmd_size, 0, 0, 0, 0)
    buf[data_off:] = sec_bytes
    mres = macho_static.parse_macho(bytes(buf))
    assert mres.is_encrypted is True
    assert not any("overlap.synthetic.test" in s.value for s in mres.strings)
    assert "duplicate_encryption_info" in mres.warnings
    assert any(w.startswith("section_overlap_skipped:") for w in mres.warnings)

    # P2-3: comment_eocd.ipa loads consistently (Python 3.11-3.14) without empty directory mismatch.
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("Payload/Demo.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.synthetic.eocd", "CFBundleExecutable": "Demo"}))
        zf.writestr("Payload/Demo.app/Demo", b"\xcf\xfa\xed\xfe" + b"\x00" * 60)
        zf.comment = b"note" + b"PK\x05\x06" + b"\x00" * 18
    eocd_ipa = tmp_path / "comment_eocd.ipa"
    eocd_ipa.write_bytes(zbuf.getvalue())
    ctx_eocd = load_ios_sample(eocd_ipa, AnalysisConfig(online=False), "ios_ipa")
    assert ctx_eocd.package_name == "com.synthetic.eocd"

    # Codex P1 #5: _load_dir excludes uncaptured over-budget members from file_list & bundle digest.
    d1 = tmp_path / "d1.app"
    d1.mkdir()
    (d1 / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.synthetic.dir"}))
    (d1 / "z_huge.bin").write_bytes(b"X" * 2048)
    d2 = tmp_path / "d2.app"
    d2.mkdir()
    (d2 / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.synthetic.dir"}))
    (d2 / "Frameworks" / "App.framework").mkdir(parents=True)
    (d2 / "Frameworks" / "App.framework" / "App").write_bytes(b"X" * 2048)
    monkeypatch.setattr(ios_loader, "MAX_TOTAL_DECOMPRESSED", 512)
    c1 = load_ios_sample(d1, AnalysisConfig(online=False), "ios_dir")
    c2 = load_ios_sample(d2, AnalysisConfig(online=False), "ios_dir")
    assert c1.sample_sha256 == c2.sample_sha256
    assert c1.list_files() == c2.list_files() == ["Info.plist"]
    monkeypatch.undo()

    # Codex P1 #6 + P1-9: XML/bplist '&' preserved without '&amp' duplicate, 0 read failures, plain main.jsbundle scanned, binary HBC skipped.
    amp_url = "https://amp.synthetic.test/v1?a=1&b=2"
    js_url = "https://jsb.synthetic.test/api"
    str_url = "https://loc.synthetic.test/path"
    ipa_full = tmp_path / "full_text.ipa"
    with zipfile.ZipFile(ipa_full, "w") as zf:
        zf.writestr("Payload/Full.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.synthetic.full", "Api": amp_url}, fmt=plistlib.FMT_BINARY))
        zf.writestr("Payload/Full.app/main.jsbundle", f'var u = "{js_url}";'.encode("utf-8"))
        zf.writestr("Payload/Full.app/other.jsbundle", (0x1F1903C103BC1FC6).to_bytes(8, "little") + b"\x00" * 64)
        zf.writestr("Payload/Full.app/Localizable.strings", f'"u" = "{str_url}";'.encode("utf-16"))
    ctx_full = load_ios_sample(ipa_full, AnalysisConfig(online=False), "ios_ipa")
    ep_res = EndpointsAnalyzer().analyze(ctx_full)
    ep_vals = {e.value for e in ep_res.endpoints}
    assert amp_url in ep_vals
    assert not any(v.endswith("&amp") for v in ep_vals)
    assert js_url in ep_vals
    assert str_url in ep_vals
    assert ep_res.meta.get("resource_files_read_failed", 0) == 0
    assert ctx_full.file_read_ledger.failure_reasons == {}
    js_res = JsBundleAnalyzer().analyze(ctx_full)
    assert js_url in {e.value for e in js_res.endpoints}

    # P1-9: OTA Profile Service dict PayloadContent yields IOS-MOBILECONFIG-OTA-ENROLL.
    ota_path = tmp_path / "ota.mobileconfig"
    ota_path.write_bytes(plistlib.dumps({
        "PayloadType": "Profile Service",
        "PayloadIdentifier": "com.synthetic.ota",
        "PayloadContent": {"URL": "https://ota.synthetic.test/udid", "Challenge": "abc", "DeviceAttributes": ["UDID"]},
    }, fmt=plistlib.FMT_XML))
    ota_rep = pipeline.run(load_ios_sample(ota_path, AnalysisConfig(online=False), "ios_profile"), AnalysisConfig(online=False))
    assert any(f.id == "IOS-MOBILECONFIG-OTA-ENROLL" for f in ota_rep.findings)
    assert "https://ota.synthetic.test/udid" in {e.value for e in ota_rep.endpoints}

    # P1-10: Parity-locked UTF-16LE catches "登录密码" right after b"\x20\x00\x01".
    flutter_src = str(Path(__file__).resolve().parents[1] / "plugins" / "fxapk-flutter" / "src")
    if flutter_src not in sys.path:
        sys.path.insert(0, flutter_src)
    from fxapk_flutter.aot_unicode import extract_ios_macho_aot_candidates

    snap_hash = b"b" * 32
    flags = b"product arm64 ios\x00"
    iso_payload = flags + b"\x20\x00\x01" + "登录密码".encode("utf-16-le") + b"\x00\x00"
    vm_blob = struct.pack("<Iqq", 0xDCDCF5F5, 48 + len(flags), 3) + snap_hash + flags
    iso_blob = struct.pack("<Iqq", 0xDCDCF5F5, 48 + len(iso_payload), 3) + snap_hash + iso_payload
    vm_off, iso_off = 0x100, 0x200
    strtab = b"\x00__kDartVmSnapshotData\x00__kDartIsolateSnapshotData\x00"
    sym_off, str_off = 0x400, 0x420
    fbuf = bytearray(str_off + len(strtab))
    struct.pack_into("<8I", fbuf, 0, 0xFEEDFACF, 0x0100000C, 0, 6, 2, 96, 0, 0)
    struct.pack_into("<II16sQQQQiiII", fbuf, 32, 0x19, 72, b"__TEXT", 0x10000, len(fbuf), 0, len(fbuf), 5, 5, 0, 0)
    struct.pack_into("<6I", fbuf, 104, 0x2, 24, sym_off, 2, str_off, len(strtab))
    fbuf[vm_off : vm_off + len(vm_blob)] = vm_blob
    fbuf[iso_off : iso_off + len(iso_blob)] = iso_blob
    struct.pack_into("<IBBHQ", fbuf, sym_off, 1, 0x0F, 1, 0, 0x10000 + vm_off)
    struct.pack_into("<IBBHQ", fbuf, sym_off + 16, 1 + len(b"__kDartVmSnapshotData\x00"), 0x0F, 1, 0, 0x10000 + iso_off)
    fbuf[str_off:] = strtab
    fout = extract_ios_macho_aot_candidates(bytes(fbuf))
    assert "登录密码" in fout["business_terms"]  # type: ignore[operator]

    # Codex P2: Android UniApp ignores Pandora/ paths so 32 Pandora manifests cannot starve assets/apps/.
    and_files = [f"Pandora/apps/__UNI__P{i:02d}/www/manifest.json" for i in range(40)]
    and_files.append("assets/apps/__UNI__REAL01/www/manifest.json")
    and_map = {p: b'{"id":"__UNI__FAKE"}' for p in and_files[:-1]}
    and_map[and_files[-1]] = b'{"id":"__UNI__REAL01"}'
    ctx_and = SnapshotContext(
        package_name="com.synthetic.and", manifest_xml="", platform="android",
        config=AnalysisConfig(online=False), apk_path="", extra_dex_paths=[],
        jadx_cache_root=None, jadx_baseline_index=None, permissions=[],
        components=ComponentSet(), dex_strings=(),
        file_list=and_files, native_libs=[], certificates=[],
        files=and_map, declared_sizes={p: len(v) for p, v in and_map.items()},
    )
    and_res = UniAppAnalyzer().analyze(ctx_and)
    ids = {item["appid"] for item in and_res.meta["uniapp_appids"]}
    assert ids == {"__UNI__REAL01"}

    # Codex R2 P1-2: CMS signer resolution ignores certificate-set ordering.
    from fxapk.core import cms_pkcs7
    from fxapk.core.apk import ApkParseError
    from tests.test_macho_static import cms_signed, make_cert

    interm = make_cert("Synthetic Intermediate CA", serial=0x111111)
    leaf_c = make_cert("Synthetic Leaf Signer", serial=0x222222)
    c_ab = cms_pkcs7.parse_cms_signed_data(cms_signed(b"hi", [interm, leaf_c], signer_index=1), scheme="cms")
    c_ba = cms_pkcs7.parse_cms_signed_data(cms_signed(b"hi", [leaf_c, interm], signer_index=0), scheme="cms")
    assert [d.sha256 for d in c_ab.signer_cert_details] == [hashlib.sha256(leaf_c).hexdigest()]
    assert [d.sha256 for d in c_ba.signer_cert_details] == [hashlib.sha256(leaf_c).hexdigest()]

    # Codex R2 P1-3: Signerless CMS provisioning envelope is marked cms_signerless, advice 待核.
    sl_prov = tmp_path / "signerless.mobileprovision"
    sl_prov.write_bytes(cms_signed(plistlib.dumps({
        "AppIDName": "SL", "TeamIdentifier": ["T1"], "ProvisionsAllDevices": True,
    }), [leaf_c], include_signer=False))
    sl_rep = pipeline.run(load_ios_sample(sl_prov, AnalysisConfig(online=False), "ios_profile"), AnalysisConfig(online=False))
    assert sl_rep.meta["ios_bundle"]["provision_verification"] == "cms_signerless"
    assert all(ld.advice == "待核" for ld in sl_rep.leads if ld.category == LeadCategory.SIGNING)

    # Codex R2 P1-4 & P2-8: WebClip URL ending in /config.json yields 0 REMOTE_CONFIG leads; "https://" yields 0 leads.
    rc_mc = tmp_path / "rc.mobileconfig"
    rc_mc.write_bytes(plistlib.dumps({
        "PayloadType": "Configuration",
        "PayloadIdentifier": "com.synthetic.rc",
        "PayloadContent": [
            {"PayloadType": "com.apple.webClip.managed", "URL": "https://clip.synthetic.test/app/config.json?a=1&b=2"},
            {"PayloadType": "com.apple.webClip.managed", "URL": "https://"},
        ],
    }, fmt=plistlib.FMT_XML))
    rc_rep = pipeline.run(load_ios_sample(rc_mc, AnalysisConfig(online=False), "ios_profile"), AnalysisConfig(online=False))
    assert not any(ld.category == LeadCategory.REMOTE_CONFIG for ld in rc_rep.leads)
    assert not any(ld.value == "https://" for ld in rc_rep.leads)

    # Codex R2 P1-5: Ambiguous top-level .app roots fail closed.
    two_ipa = tmp_path / "two.ipa"
    with zipfile.ZipFile(two_ipa, "w") as zf:
        zf.writestr("Payload/A.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "a"}))
        zf.writestr("Payload/B.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "b"}))
    with pytest.raises(ApkParseError, match="ambiguous_app_roots"):
        load_ios_sample(two_ipa, AnalysisConfig(online=False), "ios_ipa")

    # Codex R3 P1-1: Empty SignerInfo SEQUENCE is rejected (not counted as signed).
    from tests.test_macho_static import oid as _oid, seq as _seq, tlv as _tlv

    empty_si_cms = _seq(
        _oid("1.2.840.113549.1.7.2"),
        _tlv(0xA0, _seq(
            _tlv(0x02, b"\x01"),
            _tlv(0x31, _seq(_oid("2.16.840.1.101.3.4.2.1"), _tlv(0x05, b""))),
            _seq(_oid("1.2.840.113549.1.7.1"), _tlv(0xA0, _tlv(0x04, plistlib.dumps({"TeamIdentifier": ["T2"], "ProvisionsAllDevices": True})))),
            _tlv(0x31, _seq()),  # malformed empty SignerInfo
        )),
    )
    bad_si_res = cms_pkcs7.parse_cms_signed_data(empty_si_cms, scheme="mobileprovision-cms")
    assert bad_si_res.signer_count == 0
    assert "cms_signer_info_malformed" in bad_si_res.warnings

    # Codex R3 P1-2: Mach-O string clipped at MAX_SECTION_SCAN_BYTES is discarded (no fabricated prefix domain).
    url_full = b"https://api.synthetic.test.example/path\x00"
    mbuf = bytearray(0x200 + len(url_full))
    struct.pack_into("<8I", mbuf, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 1, 152, 0, 0)
    struct.pack_into("<II16sQQQQiiII", mbuf, 32, 0x19, 152, b"__TEXT", 0x10000, len(mbuf), 0, len(mbuf), 5, 5, 1, 0)
    struct.pack_into("<16s16sQQIIIII", mbuf, 104, b"__cstring", b"__TEXT", 0x10200, len(url_full), 0x200, 0, 0, 0, 2)
    mbuf[0x200:] = url_full
    monkeypatch.setattr(macho_static, "MAX_SECTION_SCAN_BYTES", len(b"https://api.synthetic.test"))
    clipped = macho_static.parse_macho(bytes(mbuf))
    assert not any("api.synthetic.test" in s.value for s in clipped.strings)
    monkeypatch.undo()

    # Codex R3 P1-3: Full iOS pipeline emits zero source="dex" evidence & remote_config_dex_candidate_count == 0.
    ios_rep = pipeline.run(ctx_full, AnalysisConfig(online=False))
    for ep in ios_rep.endpoints:
        assert all(ev.source != "dex" for ev in ep.evidences)
    for ld in ios_rep.leads:
        assert all(ev.source != "dex" for ev in ld.source_refs)
    for fd in ios_rep.findings:
        assert all(ev.source != "dex" for ev in fd.evidences)
    assert ios_rep.meta.get("remote_config_dex_candidate_count", 0) == 0

    # Codex R3 P2-3 & P2-4: Private WebClip URL -> 无需调证; signed .mobileconfig -> profile_signed=True, provision_signed=None.
    smc_path = tmp_path / "signed_priv.mobileconfig"
    smc_path.write_bytes(cms_signed(plistlib.dumps({
        "PayloadType": "Configuration",
        "PayloadIdentifier": "com.synthetic.priv",
        "PayloadContent": [{"PayloadType": "com.apple.webClip.managed", "URL": "http://127.0.0.1/panel"}],
    }), [leaf_c]))
    smc_rep = pipeline.run(load_ios_sample(smc_path, AnalysisConfig(online=False), "ios_profile"), AnalysisConfig(online=False))
    assert smc_rep.meta["ios_bundle"]["provision_signed"] is None
    assert smc_rep.meta["ios_bundle"]["profile_signed"] is True
    assert all(ld.advice == "无需调证" for ld in smc_rep.leads if ld.value == "http://127.0.0.1/panel")


def test_pr2_codex_r4_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    from fxapk.analyzers.api_surface import ApiSurfaceAnalyzer
    from fxapk.analyzers.endpoints import EndpointsAnalyzer
    from fxapk.core import cms_pkcs7, ios_loader, pipeline, visibility
    from fxapk.core.apk import ApkParseError
    from fxapk.core.models import AnalysisConfig, LeadCategory, Severity
    from fxapk.report.digest import build_digest
    from tests.test_macho_static import (
        _extract_issuer_and_serial_tlv,
        cms_signed,
        make_cert,
        oid as _oid,
        seq as _seq,
        tlv as _tlv,
    )

    # P1-2: CMS SignerInfo with empty signature OCTET STRING or bad AlgorithmIdentifier is rejected.
    leaf = make_cert("Synthetic EmptySig Signer", serial=0x333333)
    iss_tlv, ser_tlv = _extract_issuer_and_serial_tlv(leaf)
    sha256_alg = _seq(_oid("2.16.840.1.101.3.4.2.1"), _tlv(0x05, b""))
    rsa_alg = _seq(_oid("1.2.840.113549.1.1.1"), _tlv(0x05, b""))
    prov_bytes = plistlib.dumps({"TeamIdentifier": ["T9"], "ProvisionsAllDevices": True})
    empty_sig_cms = _seq(
        _oid("1.2.840.113549.1.7.2"),
        _tlv(0xA0, _seq(
            _tlv(0x02, b"\x01"),
            _tlv(0x31, sha256_alg),
            _seq(_oid("1.2.840.113549.1.7.1"), _tlv(0xA0, _tlv(0x04, prov_bytes))),
            _tlv(0xA0, leaf),
            _tlv(0x31, _seq(_tlv(0x02, b"\x01"), _seq(iss_tlv, ser_tlv), sha256_alg, rsa_alg, _tlv(0x04, b""))),
        )),
    )
    es_res = cms_pkcs7.parse_cms_signed_data(empty_sig_cms, scheme="mobileprovision-cms")
    assert es_res.signer_count == 0
    assert es_res.signer_certificates == ()
    assert "cms_signer_info_malformed" in es_res.warnings
    bad_alg_cms = _seq(
        _oid("1.2.840.113549.1.7.2"),
        _tlv(0xA0, _seq(
            _tlv(0x02, b"\x01"),
            _tlv(0x31, sha256_alg),
            _seq(_oid("1.2.840.113549.1.7.1"), _tlv(0xA0, _tlv(0x04, b"ok"))),
            _tlv(0xA0, leaf),
            _tlv(0x31, _seq(_tlv(0x02, b"\x01"), _seq(iss_tlv, ser_tlv), _seq(), rsa_alg, _tlv(0x04, b"\x01"))),
        )),
    )
    assert cms_pkcs7.parse_cms_signed_data(bad_alg_cms, scheme="cms").signer_count == 0

    # P1-3: Ambiguous CMS signer identifier (two distinct certs sharing issuer+serial) leaves signer unresolved.
    cert_a = make_cert("Synthetic Renewed", serial=0x444444)
    cert_b = cert_a[:-1] + bytes([cert_a[-1] ^ 0xFF])  # distinct signature byte & SHA-256, identical TBS/IAS
    amb_ab = cms_pkcs7.parse_cms_signed_data(cms_signed(b"x", [cert_a, cert_b]), scheme="cms")
    amb_ba = cms_pkcs7.parse_cms_signed_data(cms_signed(b"x", [cert_b, cert_a]), scheme="cms")
    assert amb_ab.signer_certificates == () and amb_ba.signer_certificates == ()
    assert "cms_signer_cert_ambiguous" in amb_ab.warnings
    assert "cms_signer_cert_ambiguous" in amb_ba.warnings

    # P1-4: Flutter iOS isolate scan discards ASCII and UTF-16LE runs clipped by _MAX_CLUSTER_BYTES.
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "plugins" / "fxapk-flutter" / "src"))
    from fxapk_flutter import aot_unicode

    snap_hash = b"d" * 32
    flags = b"product arm64 ios\x00"
    u16_tail = "https://u16cut.synthetic.test.example/p".encode("utf-16-le")
    iso_payload = flags + b"\x00" + b"https://asciicut.synthetic.test.example/p\x00" + u16_tail + b"\x00\x00"
    vm_blob = struct.pack("<Iqq", 0xDCDCF5F5, 48 + len(flags), 3) + snap_hash + flags
    iso_blob = struct.pack("<Iqq", 0xDCDCF5F5, 48 + len(iso_payload), 3) + snap_hash + iso_payload
    vm_off, iso_off = 0x100, 0x200
    strtab = b"\x00__kDartVmSnapshotData\x00__kDartIsolateSnapshotData\x00"
    sym_off, str_off = 0x500, 0x520
    fbuf = bytearray(str_off + len(strtab))
    struct.pack_into("<8I", fbuf, 0, 0xFEEDFACF, 0x0100000C, 0, 6, 2, 96, 0, 0)
    struct.pack_into("<II16sQQQQiiII", fbuf, 32, 0x19, 72, b"__TEXT", 0x10000, len(fbuf), 0, len(fbuf), 5, 5, 0, 0)
    struct.pack_into("<6I", fbuf, 104, 0x2, 24, sym_off, 2, str_off, len(strtab))
    fbuf[vm_off : vm_off + len(vm_blob)] = vm_blob
    fbuf[iso_off : iso_off + len(iso_blob)] = iso_blob
    struct.pack_into("<IBBHQ", fbuf, sym_off, 1, 0x0F, 1, 0, 0x10000 + vm_off)
    struct.pack_into("<IBBHQ", fbuf, sym_off + 16, 1 + len(b"__kDartVmSnapshotData\x00"), 0x0F, 1, 0, 0x10000 + iso_off)
    fbuf[str_off:] = strtab
    ascii_cut = 52 + len(flags) + 1 + len(b"https://asciicut.synthetic.test")
    monkeypatch.setattr(aot_unicode, "_MAX_CLUSTER_BYTES", ascii_cut)
    out_ac = aot_unicode.extract_ios_macho_aot_candidates(bytes(fbuf))
    assert out_ac["urls"] == [] and out_ac["scan_truncated"] is True
    u16_cut = 52 + len(flags) + 1 + len(b"https://asciicut.synthetic.test.example/p\x00") + len("https://u16cut.synthetic.test".encode("utf-16-le")) + 1
    monkeypatch.setattr(aot_unicode, "_MAX_CLUSTER_BYTES", u16_cut)
    out_uc = aot_unicode.extract_ios_macho_aot_candidates(bytes(fbuf))
    assert "https://asciicut.synthetic.test.example/p" in out_uc["urls"]  # type: ignore[operator]
    assert not any("u16cut.synthetic.test" in str(u) for u in out_uc["urls"])  # type: ignore[union-attr]
    monkeypatch.undo()
    if str(Path(__file__).resolve().parents[1] / "plugins" / "fxapk-flutter" / "src") not in sys.path:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugins" / "fxapk-flutter" / "src"))

    # P2-1: ApiSurfaceAnalyzer preserves resource provenance for Info.plist-only IPA (no dex or fake native).
    plist_ipa = tmp_path / "plist_only.ipa"
    with zipfile.ZipFile(plist_ipa, "w") as zf:
        zf.writestr("Payload/Only.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": "com.synthetic.only",
            "Endpoint": "/api/v1/user/profile",
        }, fmt=plistlib.FMT_XML))
    ctx_only = load_ios_sample(plist_ipa, AnalysisConfig(online=False), "ios_ipa")
    api_res = ApiSurfaceAnalyzer().analyze(ctx_only)
    api_eps = api_res.meta["api_surface"]["endpoints"]
    assert any(e["path"] == "/api/v1/user/profile" and e["source"] == "asset" for e in api_eps)
    for fd in api_res.findings:
        assert all(ev.source == "resource" and "Info.plist" in ev.location for ev in fd.evidences)

    # P2-2: Truncated plist prevents resource visibility from reporting complete.
    monkeypatch.setattr(ios_loader, "MAX_PLIST_STRINGS", 2)
    trunc_ipa = tmp_path / "trunc.ipa"
    with zipfile.ZipFile(trunc_ipa, "w") as zf:
        zf.writestr("Payload/T.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": "com.synthetic.t",
            "K1": "one", "K2": "two", "K3": "https://missed.synthetic.test/x",
        }, fmt=plistlib.FMT_XML))
    ctx_trunc = load_ios_sample(trunc_ipa, AnalysisConfig(online=False), "ios_ipa")
    ep_trunc = EndpointsAnalyzer().analyze(ctx_trunc)
    assert ep_trunc.meta.get("resource_files_read_failed", 0) >= 1
    rep_trunc = pipeline.run(ctx_trunc, AnalysisConfig(online=False))
    vis_status, _vis_reasons = visibility._resource_visibility(rep_trunc.meta)
    assert vis_status == visibility.VIS_PARTIAL
    assert "plist_strings_truncated" in rep_trunc.meta["ios_bundle"]["coverage_gaps"]
    monkeypatch.undo()

    # P2-4: Redacted iOS digest scrubs embedded URLs inside app_name & list entries.
    dig = build_digest({
        "meta": {"ios_bundle": {
            "app_name": "Demo https://display.synthetic.test/x?ref=dl#more",
            "associated_domains": ["https://user:pass@assoc.synthetic.test/secret?tok=1#frag"],
        }},
        "findings": [], "leads": [], "endpoints": [],
    }, redact=True)
    assert "ref=dl" not in dig["ios_bundle"]["app_name"] and "#more" not in dig["ios_bundle"]["app_name"]
    assert "[url:" in dig["ios_bundle"]["app_name"]
    ad0 = dig["ios_bundle"]["associated_domains"][0]
    assert "user:pass" not in ad0 and "tok=1" not in ad0 and "#frag" not in ad0 and "[url:" in ad0

    # P2-5: _flutter_native_gap_reason does not claim canonical scan for iOS heuristic results.
    gap_text = visibility._flutter_native_gap_reason({
        "flutter_analysis": {
            "status": "partial",
            "mode": "aot_static_only",
            "aot_static": {"platform": "ios", "reason": "ios_isolate_heuristic_scan"},
            "coverage_gaps": ["ios_isolate_heuristic_scan"],
        }
    })
    assert gap_text is not None and "启发式" in gap_text and "canonical" not in gap_text.lower()

    # P2-6: Failed IPA read (CRC error) charges decompression budget.
    bad_crc_ipa = tmp_path / "bad_crc.ipa"
    with zipfile.ZipFile(bad_crc_ipa, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("Payload/C.app/a.bin", b"A" * 128)
    raw_zip = bytearray(bad_crc_ipa.read_bytes())
    idx_a = raw_zip.find(b"A" * 128)
    raw_zip[idx_a] ^= 0xFF
    bad_crc_ipa.write_bytes(bytes(raw_zip))
    with zipfile.ZipFile(bad_crc_ipa) as zf:
        zb = ios_loader._ZipBundle(zf)
        assert zb.read("Payload/C.app/a.bin", 1024) is None
        assert zb.used == 128

    # P2-7: Unreadable embedded.mobileprovision emits explicit coverage gap (not silent None).
    monkeypatch.setattr(ios_loader, "MAX_PROFILE_BYTES", 16)
    big_prov_ipa = tmp_path / "big_prov.ipa"
    with zipfile.ZipFile(big_prov_ipa, "w") as zf:
        zf.writestr("Payload/P.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.synthetic.p"}))
        zf.writestr("Payload/P.app/embedded.mobileprovision", b"X" * 64)
    bp_rep = pipeline.run(load_ios_sample(big_prov_ipa, AnalysisConfig(online=False), "ios_ipa"), AnalysisConfig(online=False))
    assert "mobileprovision_unreadable" in bp_rep.meta["ios_bundle"]["coverage_gaps"]
    assert bp_rep.meta["ios_bundle"]["provision_signed"] is None
    monkeypatch.undo()

    # P2-8: Unpacked dir with unrelated top-level Info.plist selects nested Payload/Real.app.
    unpacked = tmp_path / "unpacked"
    (unpacked / "Payload" / "Real.app").mkdir(parents=True)
    (unpacked / "Info.plist").write_bytes(plistlib.dumps({"Comment": "not an app bundle"}))
    (unpacked / "Payload" / "Real.app" / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.synthetic.real"}))
    ctx_unp = load_ios_sample(unpacked, AnalysisConfig(online=False), "ios_dir")
    assert ctx_unp.package_name == "com.synthetic.real"
    assert ctx_unp.list_files() == ["Payload/Real.app/Info.plist"]
    two_dir = tmp_path / "two_apps_dir"
    (two_dir / "Payload" / "A.app").mkdir(parents=True)
    (two_dir / "Payload" / "B.app").mkdir(parents=True)
    (two_dir / "Payload" / "A.app" / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.synthetic.a"}))
    (two_dir / "Payload" / "B.app" / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.synthetic.b"}))
    with pytest.raises(ApkParseError, match="ambiguous_app_roots"):
        load_ios_sample(two_dir, AnalysisConfig(online=False), "ios_dir")

    # P2-9: Rootless IPA is rejected; sibling .mobileconfig outside app root is excluded from app evidence.
    rootless = tmp_path / "rootless.ipa"
    with zipfile.ZipFile(rootless, "w") as zf:
        zf.writestr("stray.mobileconfig", plistlib.dumps({"PayloadType": "Configuration", "PayloadContent": []}))
    with pytest.raises(ApkParseError, match="missing_app_bundle"):
        load_ios_sample(rootless, AnalysisConfig(online=False), "ios_ipa")
    sib_ipa = tmp_path / "sibling.ipa"
    with zipfile.ZipFile(sib_ipa, "w") as zf:
        zf.writestr("Payload/S.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.synthetic.s"}))
        zf.writestr("stray.mobileconfig", plistlib.dumps({
            "PayloadType": "Configuration",
            "PayloadContent": [{"PayloadType": "com.apple.webClip.managed", "URL": "https://stray.synthetic.test/x"}],
        }))
    sib_rep = pipeline.run(load_ios_sample(sib_ipa, AnalysisConfig(online=False), "ios_ipa"), AnalysisConfig(online=False))
    assert not any(ld.category == LeadCategory.CHANNEL and "stray.synthetic.test" in ld.value for ld in sib_rep.leads)
    assert "unbound_members_outside_app_root" in sib_rep.meta["ios_bundle"]["coverage_gaps"]

    # P2-10, P2-11, P2-12: Removable WebClip under locked profile, inspect-only MDM, Mach-O budget gap past 16 warnings.
    ctx_pol = _ctx_with_ios_bundle({
        "input_kind": "ios_profile",
        "mobileconfig": {
            "PayloadRemovalDisallowed": True,
            "payloads": [
                {"PayloadType": "com.apple.webClip.managed", "Label": "Rem", "URL": "https://rem.synthetic.test/a", "FullScreen": False, "IsRemovable": True},
                {"PayloadType": "com.apple.mdm", "ServerURL": "https://mdm-ro.synthetic.test/s", "Topic": "t", "AccessRights": 1},
            ],
        },
        "macho": {"warnings": [f"w{i}" for i in range(20)] + ["string_budget_reached", "section_scan_budget_reached:__TEXT,__cstring"]},
    })
    pol_res = IosBundleAnalyzer().analyze(ctx_pol)
    wc_f = next(f for f in pol_res.findings if f.id.startswith("IOS-MOBILECONFIG-") and "WEBCLIP" in f.id)
    assert wc_f.id == "IOS-MOBILECONFIG-WEBCLIP" and wc_f.severity == Severity.MEDIUM
    assert "PayloadRemovalDisallowed=true" in wc_f.description
    mdm_f = next(f for f in pol_res.findings if f.id == "IOS-MOBILECONFIG-MDM-ENROLL")
    assert mdm_f.severity == Severity.MEDIUM
    assert "擦除" not in mdm_f.description and "查看描述文件" in mdm_f.description
    assert "macho_string_budget_reached" in pol_res.meta["ios_bundle"]["coverage_gaps"]
    assert "macho_section_scan_budget_reached" in pol_res.meta["ios_bundle"]["coverage_gaps"]

    # P2-3: parsed_plist_members is lossless beyond MAX_LISTED * 4 (no duplicate &amp raw scan).
    monkeypatch.setattr(ios_loader, "MAX_LISTED", 2)
    many_ipa = tmp_path / "many_plists.ipa"
    with zipfile.ZipFile(many_ipa, "w") as zf:
        zf.writestr("Payload/M.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.synthetic.m"}))
        for i in range(12):
            zf.writestr(
                f"Payload/M.app/cfg_{i:02d}.plist",
                plistlib.dumps({"Url": f"https://p{i}.synthetic.test/q?a=1&b=2"}, fmt=plistlib.FMT_XML),
            )
    ctx_many = load_ios_sample(many_ipa, AnalysisConfig(online=False), "ios_ipa")
    ep_many = EndpointsAnalyzer().analyze(ctx_many)
    many_vals = {e.value for e in ep_many.endpoints}
    assert "https://p11.synthetic.test/q?a=1&b=2" in many_vals
    assert not any(v.endswith("&amp") for v in many_vals)
    monkeypatch.undo()


def test_pr2_codex_r5_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    from fxapk.analyzers.api_surface import ApiSurfaceAnalyzer
    from fxapk.analyzers.endpoints import EndpointsAnalyzer
    from fxapk.core import cms_pkcs7, hermes_analysis, pipeline, visibility
    from fxapk.core.models import (
        AnalysisConfig,
        AnalyzerResult,
        ComponentSet,
        Evidence,
        Finding,
        LeadCategory,
        Severity,
    )
    from fxapk.core.observations import DexStringRecord
    from fxapk.core.snapshot import SnapshotContext
    from fxapk.report.digest import build_digest
    from tests.test_macho_static import (
        build_macho,
        cms_signed,
        oid as _oid,
        seq as _seq,
        tlv as _tlv,
    )

    # P1-1: Hermes worker & stage exclude Extras/stray.hbc outside selected Payload/*.app/.
    hermes_src = str(Path(__file__).resolve().parents[1] / "plugins" / "fxapk-hermes" / "src")
    if hermes_src not in sys.path:
        sys.path.insert(0, hermes_src)
    from fxapk_hermes import worker as h_worker

    hbc_magic = (0x1F1903C103BC1FC6).to_bytes(8, "little")
    stray_ipa = tmp_path / "stray_hbc.ipa"
    with zipfile.ZipFile(stray_ipa, "w") as zf:
        zf.writestr("Payload/Real.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.synthetic.real"}))
        zf.writestr("Extras/stray.hbc", hbc_magic + b"\x00" * 128)
        zf.writestr("assets/index.android.bundle", hbc_magic + b"\x00" * 128)
    w_res = h_worker._inspect_apk_zip_rich(stray_ipa.read_bytes())
    assert w_res["inspected_members"] == []
    assert w_res["member_count"] == 0
    ctx_stray = load_ios_sample(stray_ipa, AnalysisConfig(online=False), "ios_ipa")
    cands, _err = hermes_analysis.probe_hermes_candidates(
        stray_ipa, allowed_members=frozenset(ctx_stray.list_files()), platform="ios",
    )
    assert cands == []
    # Also verify run_hermes_stage post-admission filtering strips stray member even if worker returned it.
    fake_rich = {
        "status": "ok",
        "coverage_gap": None,
        "coverage_gaps": [],
        "bytecode_versions": [96],
        "inspected_members": ["Payload/Real.app/main.jsbundle", "Extras/stray.hbc"],
        "member_results": [
            {"member": "Payload/Real.app/main.jsbundle", "status": "ok", "bytecode_version": 96, "coverage_gap": None, "url_count": 1, "host_count": 1, "feature_count": 0},
            {"member": "Extras/stray.hbc", "status": "ok", "bytecode_version": 96, "coverage_gap": None, "url_count": 1, "host_count": 1, "feature_count": 1},
        ],
        "skipped_members": [],
        "member_count": 2,
        "endpoint_candidates": ["real-hbc.synthetic.test", "stray-hbc.synthetic.test"],
        "host_candidates": [
            {"host": "real-hbc.synthetic.test", "member": "Payload/Real.app/main.jsbundle"},
            {"host": "stray-hbc.synthetic.test", "member": "Extras/stray.hbc"},
        ],
        "url_candidates": [
            {"url": "https://real-hbc.synthetic.test/a", "host": "real-hbc.synthetic.test", "member": "Payload/Real.app/main.jsbundle"},
            {"url": "https://stray-hbc.synthetic.test/b", "host": "stray-hbc.synthetic.test", "member": "Extras/stray.hbc"},
        ],
        "feature_candidates": ["stray_cue"],
    }
    monkeypatch.setattr(hermes_analysis, "_resolve_hermes_inspector", lambda: ("rich", lambda *_a, **_kw: fake_rich, ""))
    monkeypatch.setattr(hermes_analysis, "probe_hermes_candidates", lambda *_a, **_kw: (["Payload/Real.app/main.jsbundle"], None))
    ctx_stray._file_list = ["Payload/Real.app/Info.plist", "Payload/Real.app/main.jsbundle"]
    h_state = type("S", (), {
        "platform": "ios", "config": AnalysisConfig(online=False), "ctx": ctx_stray,
        "meta": {}, "analyzer_status": [], "endpoints": [],
    })()
    hermes_analysis.run_hermes_stage(h_state)
    h_urls = {ep.value for ep in h_state.endpoints}
    assert "https://real-hbc.synthetic.test/a" in h_urls
    assert "https://stray-hbc.synthetic.test/b" not in h_urls
    assert "stray-hbc.synthetic.test" not in h_urls
    assert h_state.meta["hermes_analysis"]["feature_candidates"] == []
    assert "hermes_unbound_members_excluded" in h_state.meta["hermes_analysis"]["coverage_gaps"]
    monkeypatch.undo()

    # P1-2: Android main.jsbundle containing HBC magic is skipped by EndpointsAnalyzer.
    ctx_and_hbc = SnapshotContext(
        package_name="com.synthetic.andhbc", manifest_xml="", platform="android",
        config=AnalysisConfig(online=False), apk_path="", extra_dex_paths=[],
        jadx_cache_root=None, jadx_baseline_index=None, permissions=[],
        components=ComponentSet(), dex_strings=(),
        file_list=["assets/main.jsbundle"], native_libs=[], certificates=[],
        files={"assets/main.jsbundle": hbc_magic + b"https://raw-hbc.synthetic.test/leak\x00"},
        declared_sizes={"assets/main.jsbundle": 8 + 36},
    )
    ep_hbc = EndpointsAnalyzer().analyze(ctx_and_hbc)
    assert not any("raw-hbc.synthetic.test" in e.value for e in ep_hbc.endpoints)

    # P1-3: Plist version fields with 4-part version strings do not emit bare IP endpoints/leads.
    ver_ipa = tmp_path / "ver_ip.ipa"
    with zipfile.ZipFile(ver_ipa, "w") as zf:
        zf.writestr("Payload/V.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": "com.synthetic.ver",
            "CFBundleVersion": "11.22.33.44",  # leak-scan: allow 合成四段版本号（验证非版本号才出裸 IP）
            "CFBundleShortVersionString": "198.51.100.22",
            "ServerIp": "11.22.33.45",  # leak-scan: allow 合成对照 IP（RFC5737 在裸 IP 过滤中被跳过）
            "ApiUrl": "https://192.0.2.99/api",
        }))
    ver_rep = pipeline.run(load_ios_sample(ver_ipa, AnalysisConfig(online=False), "ios_ipa"), AnalysisConfig(online=False))
    ver_ips = {e.value for e in ver_rep.endpoints if e.kind == "ip"}
    assert "11.22.33.44" not in ver_ips  # leak-scan: allow 同上合成四段版本号断言
    assert "198.51.100.22" not in ver_ips
    assert "11.22.33.45" in ver_ips  # leak-scan: allow 同上合成对照 IP 断言
    assert "192.0.2.99" in ver_ips

    # P1-4: URL copied into WebClip lead notes is redacted in default digest.
    dig_notes = build_digest({
        "meta": {},
        "findings": [],
        "endpoints": [],
        "leads": [{
            "category": "CHANNEL",
            "value": "https://clip.synthetic.test/go?secret=tok123",
            "notes": "WebClip label=https://clip.synthetic.test/go?secret=tok123#frag FullScreen=True",
            "advice": "建议调证",
            "confidence": "HIGH",
        }],
    }, redact=True)
    assert "secret=tok123" not in dig_notes["leads"][0]["notes"]
    assert "#frag" not in dig_notes["leads"][0]["notes"]
    assert "[url:" in dig_notes["leads"][0]["notes"]

    # P2-1: Executable CodeDirectory team_id never bleeds into unsigned profile enterprise lead.
    ctx_team = _ctx_with_ios_bundle({
        "input_kind": "ios_ipa",
        "bundle_id": "com.synthetic.tm",
        "macho": {"architectures": ["arm64"], "is_encrypted": False, "code_directory": {"team_id": "EXECTEAM01"}},
        "mobileprovision": {"provision_type": "enterprise", "ProvisionsAllDevices": True, "UUID": "U-1"},
        "mobileprovision_cms": {"signed": False},
    })
    tm_res = IosBundleAnalyzer().analyze(ctx_team)
    tm_meta = tm_res.meta["ios_bundle"]
    assert tm_meta["executable_team_id"] == "EXECTEAM01"
    assert tm_meta["profile_team_id"] == ""
    assert not any("EXECTEAM01" in ld.value for ld in tm_res.leads)
    assert not any("EXECTEAM01" in ev.snippet for f in tm_res.findings if f.id == "IOS-ENTERPRISE-PROVISION" for ev in f.evidences)

    # P2-2: Standalone .mobileconfig with EncryptedPayloadContent sets coverage gap & VIS_PARTIAL.
    enc_mc = tmp_path / "enc.mobileconfig"
    enc_mc.write_bytes(plistlib.dumps({
        "PayloadType": "Configuration",
        "PayloadIdentifier": "com.synthetic.enc",
        "EncryptedPayloadContent": b"\x30\x82\x00\x10" + b"\xaa" * 16,
    }))
    enc_rep = pipeline.run(load_ios_sample(enc_mc, AnalysisConfig(online=False), "ios_profile"), AnalysisConfig(online=False))
    assert "mobileconfig_encrypted_payload_content" in enc_rep.meta["ios_bundle"]["coverage_gaps"]
    enc_vis, _ = visibility._resource_visibility(enc_rep.meta)
    assert enc_vis == visibility.VIS_PARTIAL

    # P2-3 & P2-7: Malformed plist -> VIS_PARTIAL; XML .strings decoded without &amp.
    mix_ipa = tmp_path / "bad_and_xmlstr.ipa"
    with zipfile.ZipFile(mix_ipa, "w") as zf:
        zf.writestr("Payload/M.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.synthetic.m"}))
        zf.writestr("Payload/M.app/bad.plist", b"<plist><broken")
        zf.writestr(
            "Payload/M.app/InfoPlist.strings",
            plistlib.dumps({"u": "https://xmlstr.synthetic.test/p?x=3&y=4"}, fmt=plistlib.FMT_XML),
        )
    mix_rep = pipeline.run(load_ios_sample(mix_ipa, AnalysisConfig(online=False), "ios_ipa"), AnalysisConfig(online=False))
    mix_vis, _ = visibility._resource_visibility(mix_rep.meta)
    assert mix_vis == visibility.VIS_PARTIAL
    assert "plist_decode_failed" in mix_rep.meta["ios_bundle"]["coverage_gaps"]
    mix_urls = {e.value for e in mix_rep.endpoints}
    assert "https://xmlstr.synthetic.test/p?x=3&y=4" in mix_urls
    assert not any(u.endswith("&amp") for u in mix_urls)

    # P2-4: Wildcard associated domain preserved in summary without creating apex endpoint.
    ctx_wc = _ctx_with_ios_bundle({
        "input_kind": "ios_ipa",
        "macho": {"entitlements": {"com.apple.developer.associated-domains": ["applinks:*.wild.synthetic.test", "applinks:exact.synthetic.test"]}},
    })
    wc_res = IosBundleAnalyzer().analyze(ctx_wc)
    assert "*.wild.synthetic.test" in wc_res.meta["ios_bundle"]["associated_domains"]
    wc_hosts = {e.value for e in wc_res.endpoints}
    assert "wild.synthetic.test" not in wc_hosts and "exact.synthetic.test" in wc_hosts

    # P2-5: Per-string provenance fallback attributes Info.plist-only URL to resource in mixed IPA.
    ctx_ps = _ctx_with_ios_bundle(
        {"input_kind": "ios_ipa"},
        records=(
            DexStringRecord("https://only-plist.synthetic.test/admin", provenance={"source": "plist", "member": "Payload/A.app/Info.plist"}, locator={"member": "Payload/A.app/Info.plist", "plist_path": "$/Admin"}),
            DexStringRecord("https://only-macho.synthetic.test/bin", provenance={"source": "macho", "member": "Payload/A.app/A"}, locator={"member": "Payload/A.app/A", "section": "__cstring"}),
        ),
    )
    ar = AnalyzerResult(analyzer="admin_panel", findings=[
        Finding(id="ADM", title="t", severity=Severity.MEDIUM, category="c", description="d", recommendation="r",
                evidences=[Evidence(source="dex", location="dex_strings", snippet="https://only-plist.synthetic.test/admin")]),
    ])
    pipeline._normalize_non_android_evidence(ar, ctx_ps)
    assert ar.findings[0].evidences[0].source == "resource"
    assert "Info.plist" in ar.findings[0].evidences[0].location

    # P2-6: ApiSurfaceAnalyzer pairs locator with canonical native source (not plist) when path is in both.
    ctx_api = _ctx_with_ios_bundle(
        {"input_kind": "ios_ipa"},
        records=(
            DexStringRecord("/v1/login", provenance={"source": "plist", "member": "Payload/A.app/Info.plist"}, locator={"member": "Payload/A.app/Info.plist", "plist_path": "$/Api"}),
            DexStringRecord("/v1/login", provenance={"source": "macho", "member": "Payload/A.app/A"}, locator={"member": "Payload/A.app/A", "section": "__TEXT,__cstring"}),
        ),
    )
    api_r = ApiSurfaceAnalyzer().analyze(ctx_api)
    login_ep = next(e for e in api_r.meta["api_surface"]["endpoints"] if e["path"] == "/v1/login")
    assert "native" in login_ep["source"]
    assert "Info.plist" not in login_ep.get("locator", "")
    assert "Payload/A.app/A" in login_ep.get("locator", "")

    # P2-8: Negative ASN.1 INTEGER serial matches between cert and CMS SignerInfo.
    subj = _seq(_tlv(0x31, _seq(_oid("2.5.4.3"), _tlv(0x0C, b"Synthetic NegSerial"))))
    alg = _seq(_oid("1.2.840.113549.1.1.11"), _tlv(0x05, b""))
    spki = _seq(_seq(_oid("1.2.840.113549.1.1.1"), _tlv(0x05, b"")), _tlv(0x03, b"\x00" + _seq(_tlv(0x02, b"\x00" + b"\xc1" * 64), _tlv(0x02, b"\x01\x00\x01"))))
    neg_cert = _seq(
        _seq(_tlv(0xA0, _tlv(0x02, b"\x02")), _tlv(0x02, b"\x80\x01"), alg, subj,
             _seq(_tlv(0x17, b"200101000000Z"), _tlv(0x18, b"20500101000000Z")), subj, spki),
        alg, _tlv(0x03, b"\x00" + b"\x5a" * 32),
    )
    neg_cms = cms_pkcs7.parse_cms_signed_data(cms_signed(b"hi", [neg_cert]), scheme="cms")
    assert neg_cms.signer_count == 1
    assert len(neg_cms.signer_certificates) == 1

    # P2-9: Encrypted Mach-O propagates into _native_visibility as VIS_OPAQUE; standalone profile stays VIS_UNKNOWN; unencrypted with frameworks -> VIS_PARTIAL.
    nat_enc, _ = visibility._native_visibility({"ios_bundle": {"is_encrypted": True, "architectures": ["arm64"], "coverage_gaps": ["encrypted_macho_payload"]}})
    assert nat_enc == visibility.VIS_OPAQUE
    nat_fw, _ = visibility._native_visibility({"ios_bundle": {"is_encrypted": False, "architectures": ["arm64"], "embedded_framework_count": 2, "coverage_gaps": []}})
    assert nat_fw == visibility.VIS_PARTIAL
    nat_ok, _ = visibility._native_visibility({"ios_bundle": {"is_encrypted": False, "architectures": ["arm64"], "embedded_framework_count": 0, "coverage_gaps": []}})
    assert nat_ok == visibility.VIS_COMPLETE
    nat_prof, _ = visibility._native_visibility({"ios_bundle": {"kind": "ios_profile", "is_encrypted": None, "architectures": [], "coverage_gaps": []}})
    assert nat_prof == visibility.VIS_UNKNOWN
    _ = (LeadCategory, build_macho)


def test_pr2_codex_r6_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    from fxapk.analyzers.admin_panel import AdminPanelAnalyzer
    from fxapk.analyzers.api_surface import ApiSurfaceAnalyzer
    from fxapk.analyzers.endpoints import EndpointsAnalyzer
    from fxapk.analyzers.remote_config import RemoteConfigAnalyzer
    from fxapk.core import enrichment, hermes_analysis, infra, ios_loader, leads, pipeline, redact, visibility
    from fxapk.core.models import AnalysisConfig, AnalyzerResult, Endpoint, Evidence
    from fxapk.core.observations import DexStringRecord
    from fxapk.report.digest import build_digest
    from tests.test_macho_static import cms_signed, make_cert

    # P1-1: Private iOS domains (.internal/.lan) stay local evidence, blocked from enrichment & registrar leads.
    priv_ipa = tmp_path / "priv_ats.ipa"
    with zipfile.ZipFile(priv_ipa, "w") as zf:
        zf.writestr("Payload/P.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": "com.synthetic.priv",
            "NSAppTransportSecurity": {
                "NSExceptionDomains": {
                    "portal.internal": {"NSExceptionAllowsInsecureHTTPLoads": True},
                },
            },
        }))
    priv_rep = pipeline.run(load_ios_sample(priv_ipa, AnalysisConfig(online=False), "ios_ipa"), AnalysisConfig(online=False))
    priv_ep = next(e for e in priv_rep.endpoints if e.value == "portal.internal")
    assert priv_ep.is_private is True
    assert enrichment._enrichment_targets([priv_ep]) == []
    assert priv_ep.enrichment["evidence_admission"]["passive_enrichment"]["state"] == "blocked"
    assert "private_or_internal_endpoint" in priv_ep.enrichment["evidence_admission"]["passive_enrichment"]["reason_codes"]
    priv_lead = leads._domain_lead(priv_ep, online=False)
    assert priv_lead.advice == infra.ADVICE_SKIP
    assert priv_lead.evidence_to_obtain == []

    # P1-2: scrub_urls redacts bracketed IPv6 and balanced-paren paths while preserving unbalanced outer parens.
    s_v6, ch_v6 = redact.scrub_urls("App https://[2001:db8::1]/app?token=demo end")
    assert ch_v6 and "token=demo" not in s_v6 and "[url:" in s_v6
    s_par, ch_par = redact.scrub_urls("Go (https://svc.synthetic.test/home(v2)?token=demo) ok")
    assert ch_par and "token=demo" not in s_par and s_par.endswith(") ok") and "/home(v2)" in s_par
    dig_v6 = build_digest({
        "meta": {"ios_bundle": {"kind": "ios_ipa", "app_name": "https://[2001:db8::1]/app?token=demo", "selected_arch": "arm64", "plugin_count": 2}},
        "findings": [], "endpoints": [], "leads": [],
    }, redact=True)
    assert "token=demo" not in dig_v6["ios_bundle"]["app_name"]
    assert dig_v6["ios_bundle"]["selected_arch"] == "arm64"
    assert dig_v6["ios_bundle"]["plugin_count"] == 2

    # P1-3: Failed binary CMS .mobileconfig does not fall through to Latin-1 raw scan (cert URL ignored).
    bad_mc_cms = cms_signed(b"NOT_A_VALID_PLIST", [make_cert("https://cert-meta.synthetic.test/ca")])
    bad_mc_ipa = tmp_path / "bad_mc.ipa"
    with zipfile.ZipFile(bad_mc_ipa, "w") as zf:
        zf.writestr("Payload/B.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.synthetic.badmc"}))
        zf.writestr("Payload/B.app/broken.mobileconfig", bad_mc_cms)
    bad_mc_rep = pipeline.run(load_ios_sample(bad_mc_ipa, AnalysisConfig(online=False), "ios_ipa"), AnalysisConfig(online=False))
    assert "mobileconfig_parse_failed" in bad_mc_rep.meta["ios_bundle"]["coverage_gaps"]
    assert not any("cert-meta.synthetic.test" in e.value for e in bad_mc_rep.endpoints)
    assert visibility._resource_visibility(bad_mc_rep.meta)[0] == visibility.VIS_PARTIAL

    # P1-4: Legacy Hermes plugin inspector is rejected on iOS instead of inspecting unscoped stray .hbc.
    hermes_src = str(Path(__file__).resolve().parents[1] / "plugins" / "fxapk-hermes" / "src")
    if hermes_src not in sys.path:
        sys.path.insert(0, hermes_src)
    from fxapk_hermes import worker as h_worker

    hbc_magic = (0x1F1903C103BC1FC6).to_bytes(8, "little")
    leg_ipa = tmp_path / "leg.ipa"
    with zipfile.ZipFile(leg_ipa, "w") as zf:
        zf.writestr("Payload/R.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.synthetic.leg"}))
        zf.writestr("Payload/R.app/main.jsbundle", hbc_magic + b"\x00" * 128)
        zf.writestr("Extras/stray.hbc", hbc_magic + b"\x00" * 128)
    leg_ctx = load_ios_sample(leg_ipa, AnalysisConfig(online=False), "ios_ipa")
    monkeypatch.setattr(hermes_analysis, "_resolve_hermes_inspector", lambda: ("legacy", lambda *_a, **_kw: {"status": "ok"}, ""))
    leg_state = type("S", (), {
        "platform": "ios", "config": AnalysisConfig(online=False, hermes="required"),
        "ctx": leg_ctx, "meta": {}, "analyzer_status": [], "endpoints": [],
    })()
    hermes_analysis.run_hermes_stage(leg_state)
    assert leg_state.meta["hermes_analysis"]["status"] == "unavailable"
    assert leg_state.meta["hermes_analysis"]["reason"] == "legacy_plugin_ios_unsupported"
    monkeypatch.undo()

    # P2-2: Android APK containing Payload/Example.app/Info.plist retains Android precedence in Hermes worker.
    poly_apk = tmp_path / "poly.apk"
    with zipfile.ZipFile(poly_apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 32)
        zf.writestr("Payload/Example.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.synthetic.decoy"}))
        zf.writestr("assets/index.android.bundle", hbc_magic + b"\x00" * 128)
    poly_res = h_worker._inspect_apk_zip_rich(poly_apk.read_bytes())
    assert poly_res.get("coverage_gap") != "no_hbc_members"
    assert poly_res["member_count"] >= 1 or any(
        m.get("member") == "assets/index.android.bundle" for m in (poly_res.get("member_results") or [])
    )

    # P2-3: Provenance preserved beyond 20,000 strings (both AdminPanelAnalyzer and _normalize_non_android_evidence).
    filler = tuple(
        DexStringRecord(f"pad_{i}", provenance={"source": "plist", "member": "Payload/A.app/a.plist"}, locator={"member": "Payload/A.app/a.plist", "plist_path": f"$/k{i}"})
        for i in range(20_050)
    )
    tail_url = "https://panel-late.synthetic.test/admin/login"
    ctx_big = _ctx_with_ios_bundle(
        {"input_kind": "ios_ipa"},
        records=filler + (
            DexStringRecord("macho_marker", provenance={"source": "macho", "member": "Payload/A.app/A"}),
            DexStringRecord(f"prefix {tail_url} suffix", provenance={"source": "plist", "member": "Payload/A.app/b.plist"}, locator={"member": "Payload/A.app/b.plist", "plist_path": "$/Admin"}),
        ),
    )
    adm_res = AdminPanelAnalyzer().analyze(ctx_big)
    assert adm_res.leads
    assert adm_res.leads[0].source_refs[0].source == "resource"
    assert "b.plist" in adm_res.leads[0].source_refs[0].location
    norm_res = AnalyzerResult(analyzer="dummy", endpoints=[
        Endpoint(value="panel-late.synthetic.test", kind="domain", evidences=[
            Evidence(source="dex", location="dex_strings", snippet=f"prefix {tail_url} suffix"),
        ]),
    ])
    pipeline._normalize_non_android_evidence(norm_res, ctx_big)
    assert norm_res.endpoints[0].evidences[0].source == "resource"
    assert "b.plist" in norm_res.endpoints[0].evidences[0].location

    # P2-4 & P2-5: section_out_of_bounds -> macho_parse_incomplete; multi-arch / plugins -> VIS_PARTIAL.
    ctx_oob = _ctx_with_ios_bundle({
        "input_kind": "ios_ipa",
        "macho": {"architectures": ["arm64", "x86_64"], "selected_arch": "arm64", "is_encrypted": False, "warnings": ["section_out_of_bounds:__TEXT,__cstring"]},
        "plugins": ["Share.appex"],
    })
    oob_meta = IosBundleAnalyzer().analyze(ctx_oob).meta["ios_bundle"]
    assert "macho_parse_incomplete" in oob_meta["coverage_gaps"]
    assert oob_meta["selected_arch"] == "arm64"
    assert oob_meta["plugin_count"] == 1
    assert visibility._native_visibility({"ios_bundle": oob_meta})[0] == visibility.VIS_PARTIAL
    assert visibility._native_visibility({"ios_bundle": {"is_encrypted": False, "architectures": ["arm64"], "plugin_count": 1, "coverage_gaps": []}})[0] == visibility.VIS_PARTIAL
    assert visibility._native_visibility({"ios_bundle": {"is_encrypted": False, "architectures": ["arm64", "x86_64"], "plugin_count": 0, "coverage_gaps": []}})[0] == visibility.VIS_PARTIAL

    # P2-6: Flutter iOS isolate scan discards URL prefixes split by non-ASCII/unsupported continuation chars.
    flutter_src = str(Path(__file__).resolve().parents[1] / "plugins" / "fxapk-flutter" / "src")
    if flutter_src not in sys.path:
        sys.path.insert(0, flutter_src)
    from fxapk_flutter.aot_unicode import extract_ios_macho_aot_candidates

    snap_hash = b"e" * 32
    flags = b"product arm64 ios\x00"
    iso_payload = (
        flags
        + b"\x00https://service.caf" + "é".encode("utf-8") + b".synthetic.test/page\x00"
        + b"\x00https://good-split.synthetic.test/ok https://bad-tail.caf\xe9.synthetic.test/x\x00"
        + "https://u16.café.synthetic.test/page".encode("utf-16-le")
        + b"\x00\x00"
    )
    vm_blob = struct.pack("<Iqq", 0xDCDCF5F5, 48 + len(flags), 3) + snap_hash + flags
    iso_blob = struct.pack("<Iqq", 0xDCDCF5F5, 48 + len(iso_payload), 3) + snap_hash + iso_payload
    vm_off, iso_off = 0x100, 0x200
    strtab = b"\x00__kDartVmSnapshotData\x00__kDartIsolateSnapshotData\x00"
    sym_off, str_off = 0x500, 0x520
    fbuf = bytearray(str_off + len(strtab))
    struct.pack_into("<8I", fbuf, 0, 0xFEEDFACF, 0x0100000C, 0, 6, 2, 96, 0, 0)
    struct.pack_into("<II16sQQQQiiII", fbuf, 32, 0x19, 72, b"__TEXT", 0x10000, len(fbuf), 0, len(fbuf), 5, 5, 0, 0)
    struct.pack_into("<6I", fbuf, 104, 0x2, 24, sym_off, 2, str_off, len(strtab))
    fbuf[vm_off : vm_off + len(vm_blob)] = vm_blob
    fbuf[iso_off : iso_off + len(iso_blob)] = iso_blob
    struct.pack_into("<IBBHQ", fbuf, sym_off, 1, 0x0F, 1, 0, 0x10000 + vm_off)
    struct.pack_into("<IBBHQ", fbuf, sym_off + 16, 1 + len(b"__kDartVmSnapshotData\x00"), 0x0F, 1, 0, 0x10000 + iso_off)
    fbuf[str_off:] = strtab
    fout = extract_ios_macho_aot_candidates(bytes(fbuf))
    furls = set(fout["urls"])  # type: ignore[arg-type]
    assert "https://good-split.synthetic.test/ok" in furls
    assert not any(".caf" in u for u in furls)

    # P2-7 & P2-9: Profile WebClip URL with ';' kept verbatim (no '/a' endpoint) & standalone filename preserved.
    ex_mc = tmp_path / "example.mobileconfig"
    ex_mc.write_bytes(plistlib.dumps({
        "PayloadType": "Configuration",
        "PayloadIdentifier": "com.synthetic.semi",
        "PayloadContent": [{
            "PayloadType": "com.apple.webclip.managed",
            "PayloadIdentifier": "com.synthetic.semi.wc",
            "Label": "Demo",
            "URL": "https://service.synthetic.test/a;b?x=3",
        }],
    }))
    ex_rep = pipeline.run(load_ios_sample(ex_mc, AnalysisConfig(online=False), "ios_profile"), AnalysisConfig(online=False))
    ex_urls = {e.value for e in ex_rep.endpoints if e.kind == "url"}
    assert "https://service.synthetic.test/a;b?x=3" in ex_urls
    assert "https://service.synthetic.test/a" not in ex_urls
    wc_finding = next(f for f in ex_rep.findings if f.id.startswith("IOS-MOBILECONFIG-"))
    assert wc_finding.evidences[0].location.startswith("example.mobileconfig#payload[0]")

    # P2-8: Plaintext iOS .jsbundle scanned by AdminPanel, ApiSurface, and RemoteConfig (while HBC magic skipped).
    jsb_ipa = tmp_path / "plain_jsb.ipa"
    with zipfile.ZipFile(jsb_ipa, "w") as zf:
        zf.writestr("Payload/J.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.synthetic.jsb"}))
        zf.writestr(
            "Payload/J.app/main.jsbundle",
            b'const a="https://jsb-adm.synthetic.test/admin/login";const p="/api/v1/user/order";const c="https://raw.githubusercontent.com/org/repo/main/config.json";',
        )
        zf.writestr(
            "Payload/J.app/bytecode.jsbundle",
            hbc_magic + b'https://hbc-skip.synthetic.test/admin/login /api/v1/user/secret https://raw.githubusercontent.com/org/repo/main/secret.json',
        )
    jsb_ctx = load_ios_sample(jsb_ipa, AnalysisConfig(online=False), "ios_ipa")
    jsb_adm = AdminPanelAnalyzer().analyze(jsb_ctx)
    assert any(ld.value == "jsb-adm.synthetic.test" for ld in jsb_adm.leads)
    assert not any(ld.value == "hbc-skip.synthetic.test" for ld in jsb_adm.leads)
    jsb_api = ApiSurfaceAnalyzer().analyze(jsb_ctx)
    api_paths = {e["path"] for e in jsb_api.meta["api_surface"]["endpoints"]}
    assert "/api/v1/user/order" in api_paths and "/api/v1/user/secret" not in api_paths
    jsb_rc = RemoteConfigAnalyzer().analyze(jsb_ctx)
    assert any("raw.githubusercontent.com/org/repo/main/config.json" in ld.value for ld in jsb_rc.leads)
    assert not any("secret.json" in ld.value for ld in jsb_rc.leads)

    # P2-10: DNS TXT evidence in Info.plist-only IPA retains resource/plist provenance (not native).
    dns_ctx = _ctx_with_ios_bundle(
        {"input_kind": "ios_ipa"},
        records=(
            DexStringRecord("javax.naming.directory.InitialDirContext", provenance={"source": "plist", "member": "Payload/D.app/Info.plist"}, locator={"member": "Payload/D.app/Info.plist", "plist_path": "$/a"}),
            DexStringRecord("TXT", provenance={"source": "plist", "member": "Payload/D.app/Info.plist"}, locator={"member": "Payload/D.app/Info.plist", "plist_path": "$/b"}),
            DexStringRecord("dns:///demo-txt.synthetic.test", provenance={"source": "plist", "member": "Payload/D.app/Info.plist"}, locator={"member": "Payload/D.app/Info.plist", "plist_path": "$/c"}),
        ),
    )
    dns_rc = RemoteConfigAnalyzer().analyze(dns_ctx)
    dns_ep = next(e for e in dns_rc.endpoints if e.value == "demo-txt.synthetic.test")
    assert all(ev.source == "resource" and "Info.plist" in ev.location for ev in dns_ep.evidences)

    # P2-11: Excluded in-root directory resource downgrades resource visibility; outside-app-root exclusion does not.
    app_dir = tmp_path / "DirBudget.app"
    app_dir.mkdir()
    (app_dir / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.synthetic.db", "CFBundleExecutable": "DB"}))
    (app_dir / "DB").write_bytes(b"\x00" * 64)
    (app_dir / "cfg.json").write_bytes(b'{"k":"' + b"x" * 2048 + b'"}')
    monkeypatch.setattr(ios_loader, "MAX_TOTAL_DECOMPRESSED", 1024)
    db_rep = pipeline.run(load_ios_sample(app_dir, AnalysisConfig(online=False), "ios_dir"), AnalysisConfig(online=False))
    assert "directory_members_excluded" in db_rep.meta["ios_bundle"]["coverage_gaps"]
    assert visibility._resource_visibility(db_rep.meta)[0] == visibility.VIS_PARTIAL
    monkeypatch.undo()
    wrap_dir = tmp_path / "WrapDir"
    (wrap_dir / "App.app").mkdir(parents=True)
    (wrap_dir / "App.app" / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.synthetic.wd"}))
    (wrap_dir / "outside.txt").write_bytes(b"ignored")
    wd_rep = pipeline.run(load_ios_sample(wrap_dir, AnalysisConfig(online=False), "ios_dir"), AnalysisConfig(online=False))
    assert "directory_members_excluded" not in wd_rep.meta["ios_bundle"]["coverage_gaps"]
    assert visibility._resource_visibility(wd_rep.meta)[0] == visibility.VIS_COMPLETE

    # P2-12: Plist string budget enforced in UTF-8 encoded bytes, not Python characters.
    out_b = ios_loader._Out("ios_ipa")
    monkeypatch.setattr(ios_loader, "MAX_PLIST_STRING_BYTES", 300)
    cjk_trunc = out_b.add_plist_strings({"a": "汉" * 60, "b": "字" * 60}, "Payload/C.app/Info.plist", "0" * 64, kind="xml")
    assert cjk_trunc is True
    assert len(out_b.records) == 1
    assert out_b.plist_record_bytes == 183
    monkeypatch.undo()
    _ = EndpointsAnalyzer


def test_pr2_codex_r7_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    from fxapk.analyzers.crypto import CryptoAnalyzer
    from fxapk.core import ios_loader, macho_static, pipeline, redact, visibility
    from fxapk.core.models import AnalysisConfig, AnalyzerResult, Evidence, Finding, Severity
    from fxapk.core.observations import DexStringRecord
    from fxapk.report.digest import build_digest

    # P1-1: Reverse-DNS plist identifiers (CFBundleIdentifier / PayloadIdentifier) do not emit bare domain leads.
    id_ipa = tmp_path / "id_only.ipa"
    with zipfile.ZipFile(id_ipa, "w") as zf:
        zf.writestr("Payload/Id.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": "de.synthetic.app",
            "CFBundleURLTypes": [{"CFBundleURLName": "de.synthetic.scheme.app", "CFBundleURLSchemes": ["demo"]}],
        }))
    id_rep = pipeline.run(load_ios_sample(id_ipa, AnalysisConfig(online=False), "ios_ipa"), AnalysisConfig(online=False))
    assert not any(e.value == "de.synthetic.app" for e in id_rep.endpoints)
    assert not any(e.value == "de.synthetic.scheme.app" for e in id_rep.endpoints)

    # P1-2: scrub_urls redacts adjacent parenthesized URLs independently without leaking second userinfo.
    adj_in = "(https://first.test/a)(https://name:demo@[2001:db8::1]/path)"
    adj_out, adj_ch = redact.scrub_urls(adj_in)
    assert adj_ch is True
    assert "name:demo" not in adj_out
    assert adj_out.count("[url:") == 2
    assert adj_out.startswith("(") and adj_out.endswith(")") and ")(" in adj_out

    # P1-3: add_plist_strings bounds expanded locator bytes and long keys lazily without exceeding budget.
    out_loc = ios_loader._Out("ios_ipa")
    monkeypatch.setattr(ios_loader, "MAX_PLIST_STRING_BYTES", 2048)
    big_key = "K" * 20_000
    trunc_loc = out_loc.add_plist_strings({big_key: ["v"] * 200}, "Payload/L.app/Info.plist", "0" * 64, kind="xml")
    assert trunc_loc is True
    assert out_loc.plist_record_bytes <= 2048
    assert all(len((r.locator or {}).get("plist_path", "").encode("utf-8")) <= 200 for r in out_loc.records)
    monkeypatch.undo()

    # P1-4: build_digest redacts URL tokens and phone numbers in top-level profile-derived package identifier.
    d_url = build_digest({"meta": {"package_name": "https://id.synthetic.test/p?tok=secret123"}, "findings": [], "endpoints": [], "leads": []}, redact=True)
    assert "secret123" not in d_url["package"]
    d_ph = build_digest({"meta": {"package_name": "App 13800138000"}, "findings": [], "endpoints": [], "leads": []}, redact=True)
    assert "13800138000" not in d_ph["package"]
    d_raw = build_digest({"meta": {"package_name": "https://id.synthetic.test/p?tok=secret123"}, "findings": [], "endpoints": [], "leads": []}, redact=False)
    assert "secret123" in d_raw["package"]
    d_norm = build_digest({"meta": {"package_name": "com.synthetic.normal"}, "findings": [], "endpoints": [], "leads": []}, redact=True)
    assert d_norm["package"] == "com.synthetic.normal"

    # P2-1: CryptoAnalyzer preserves plist provenance on non-Android; mixed ambiguous fallback does not claim native.
    import base64

    b64_blob = base64.b64encode(bytes(range(256)) * 2).decode("ascii")
    ctx_cr = _ctx_with_ios_bundle(
        {"input_kind": "ios_ipa"},
        records=(
            DexStringRecord(b64_blob, provenance={"source": "plist", "member": "Payload/C.app/Info.plist"}, locator={"member": "Payload/C.app/Info.plist", "plist_path": "$/Blob"}),
            DexStringRecord("unrelated_macho", provenance={"source": "macho", "member": "Payload/C.app/C"}),
        ),
    )
    cr_res = CryptoAnalyzer().analyze(ctx_cr)
    assert cr_res.findings
    assert all(ev.source == "resource" and "Info.plist" in ev.location for f in cr_res.findings for ev in f.evidences)
    amb_res = AnalyzerResult(analyzer="dummy", findings=[
        Finding(id="X", title="t", severity=Severity.LOW, category="c", description="d", recommendation="r",
                evidences=[Evidence(source="dex", location="dex_strings", snippet="unmatched formatted snippet")]),
    ])
    pipeline._normalize_non_android_evidence(amb_res, ctx_cr)
    assert amb_res.findings[0].evidences[0].source == "static"

    # P2-2 & P2-3 & P2-9: Invalid port 99999 WebClip rejected completely; ordinary plist URL with ';' kept verbatim; reserved domains marked ADVICE_SKIP.
    port_mc = tmp_path / "port_and_reserved.mobileconfig"
    port_mc.write_bytes(plistlib.dumps({
        "PayloadType": "Configuration",
        "PayloadIdentifier": "com.synthetic.port",
        "PayloadContent": [
            {"PayloadType": "com.apple.webclip.managed", "PayloadIdentifier": "com.synthetic.p1", "Label": "BadPort", "URL": "https://badport.synthetic.test:99999/x"},
            {"PayloadType": "com.apple.webclip.managed", "PayloadIdentifier": "com.synthetic.p2", "Label": "HomeArpa", "URL": "https://router.home.arpa/ui"},
            {"PayloadType": "com.apple.webclip.managed", "PayloadIdentifier": "com.synthetic.p3", "Label": "SubLocal", "URL": "https://app.localhost/ui"},
        ],
    }))
    port_rep = pipeline.run(load_ios_sample(port_mc, AnalysisConfig(online=False), "ios_profile"), AnalysisConfig(online=False))
    assert not any("badport.synthetic.test" in e.value for e in port_rep.endpoints)
    assert not any("badport.synthetic.test" in ld.value for ld in port_rep.leads)
    for res_host in ("router.home.arpa", "app.localhost"):
        res_leads = [ld for ld in port_rep.leads if res_host in ld.value]
        assert res_leads and all(ld.advice == "无需调证" for ld in res_leads)

    semi_ipa = tmp_path / "semi_plist.ipa"
    with zipfile.ZipFile(semi_ipa, "w") as zf:
        zf.writestr("Payload/S.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": "com.synthetic.semi2",
            "ApiEndpoint": "https://api.synthetic.test/a;v=1/entry?abc=123",
            "TwoUrls": "https://u1.synthetic.test/x,https://u2.synthetic.test/y",
        }))
    semi_rep = pipeline.run(load_ios_sample(semi_ipa, AnalysisConfig(online=False), "ios_ipa"), AnalysisConfig(online=False))
    semi_urls = {e.value for e in semi_rep.endpoints if e.kind == "url"}
    assert "https://api.synthetic.test/a;v=1/entry?abc=123" in semi_urls
    assert "https://api.synthetic.test/a" not in semi_urls
    assert "https://u1.synthetic.test/x" in semi_urls and "https://u2.synthetic.test/y" in semi_urls

    # P2-4: Overlong Mach-O string skip downgrades native visibility to VIS_PARTIAL.
    ctx_ov = _ctx_with_ios_bundle({
        "input_kind": "ios_macho",
        "macho": {"architectures": ["arm64"], "is_encrypted": False, "warnings": ["strings_skipped:overlong=1"]},
    })
    ov_meta = IosBundleAnalyzer().analyze(ctx_ov).meta["ios_bundle"]
    assert "macho_overlong_strings_skipped" in ov_meta["coverage_gaps"]
    assert visibility._native_visibility({"ios_bundle": ov_meta})[0] == visibility.VIS_PARTIAL

    # P2-5: Excluded oversized embedded framework downgrades native visibility to VIS_PARTIAL.
    fw_dir = tmp_path / "FwBig.app"
    (fw_dir / "Frameworks" / "Big.framework").mkdir(parents=True)
    (fw_dir / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.synthetic.fwb", "CFBundleExecutable": "F"}))
    (fw_dir / "F").write_bytes(struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0) + b"\x00" * 32)
    (fw_dir / "Frameworks" / "Big.framework" / "Big").write_bytes(b"\x00" * 4096)
    monkeypatch.setattr(ios_loader, "MAX_TOTAL_DECOMPRESSED", 1024)
    fw_rep = pipeline.run(load_ios_sample(fw_dir, AnalysisConfig(online=False), "ios_dir"), AnalysisConfig(online=False))
    assert "directory_native_members_excluded" in fw_rep.meta["ios_bundle"]["coverage_gaps"]
    assert visibility._native_visibility(fw_rep.meta)[0] == visibility.VIS_PARTIAL
    monkeypatch.undo()

    # P2-6: Truncated LC_ENCRYPTION_INFO_64 sets warning, leaves is_encrypted=None, and prevents VIS_COMPLETE.
    trunc_enc = bytearray(40)
    struct.pack_into("<8I", trunc_enc, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 1, 8, 0, 0)
    struct.pack_into("<II", trunc_enc, 32, 0x2C, 8)
    te_res = macho_static.parse_macho(bytes(trunc_enc))
    assert "encryption_info_truncated" in te_res.warnings
    assert "load_command_truncated:0x2c" in te_res.warnings
    te_meta = IosBundleAnalyzer().analyze(_ctx_with_ios_bundle({"input_kind": "ios_macho", "macho": te_res.summary()})).meta["ios_bundle"]
    assert te_meta["is_encrypted"] is None
    assert "macho_parse_incomplete" in te_meta["coverage_gaps"]
    assert visibility._native_visibility({"ios_bundle": te_meta})[0] == visibility.VIS_PARTIAL

    # P2-7: Fat Mach-O declaring ARM64 but holding x86_64 thin header is rejected with fat_slice_arch_mismatch.
    x86_thin = bytearray(64)
    struct.pack_into("<8I", x86_thin, 0, 0xFEEDFACF, 0x01000007, 3, 2, 0, 0, 0, 0)
    fat_bad = bytearray(0x1000 + len(x86_thin))
    struct.pack_into(">II", fat_bad, 0, 0xCAFEBABE, 1)
    struct.pack_into(">IIIII", fat_bad, 8, 0x0100000C, 0, 0x1000, len(x86_thin), 12)
    fat_bad[0x1000:] = x86_thin
    fb_res = macho_static.parse_macho(bytes(fat_bad))
    assert not fb_res.ok and "fat_slice_arch_mismatch:0" in fb_res.warnings

    # P2-8: Android APK containing both assets/index.android.bundle and Payload/Example.app/main.jsbundle ignores iOS bundle in worker.
    hermes_src = str(Path(__file__).resolve().parents[1] / "plugins" / "fxapk-hermes" / "src")
    if hermes_src not in sys.path:
        sys.path.insert(0, hermes_src)
    from fxapk_hermes import worker as h_worker

    hbc_magic = (0x1F1903C103BC1FC6).to_bytes(8, "little")
    dual_apk = tmp_path / "dual_hbc.apk"
    with zipfile.ZipFile(dual_apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 32)
        zf.writestr("assets/index.android.bundle", hbc_magic + b"\x00" * 128)
        zf.writestr("Payload/Example.app/main.jsbundle", hbc_magic + b"\x00" * 128)
    dual_res = h_worker._inspect_apk_zip_rich(dual_apk.read_bytes())
    dual_members = {m.get("member") for m in (dual_res.get("member_results") or [])}
    assert "Payload/Example.app/main.jsbundle" not in dual_members


def test_pr2_codex_r8_regressions(tmp_path: Path) -> None:
    from fxapk.analyzers import _common
    from fxapk.analyzers.admin_panel import AdminPanelAnalyzer
    from fxapk.analyzers.api_surface import ApiSurfaceAnalyzer
    from fxapk.analyzers.remote_config import RemoteConfigAnalyzer
    from fxapk.core import pipeline, redact, visibility
    from fxapk.core.models import AnalysisConfig
    from fxapk.report.digest import build_digest
    from fxapk.report.html import render_to_string
    from tests.test_macho_static import cms_signed, make_cert

    # P1-1: scrub_urls redacts URLs directly adjacent to Chinese/non-ASCII prose (incl. digest app_name/package/notes).
    cjk_out, cjk_ch = redact.scrub_urls("请看https://example.test/a?token=demo")
    assert cjk_ch is True and "token=demo" not in cjk_out and "[url:" in cjk_out
    dig_cjk = build_digest({
        "meta": {"package_name": "包名https://p.example.test/x?k=1", "ios_bundle": {"kind": "ios_ipa", "app_name": "请看https://a.example.test/y?t=secret"}},
        "findings": [], "endpoints": [],
        "leads": [{"category": "CHANNEL", "value": "x", "notes": "说明https://n.example.test/z?tok=9", "advice": "待核", "confidence": "LOW"}],
    }, redact=True)
    assert "k=1" not in dig_cjk["package"]
    assert "t=secret" not in dig_cjk["ios_bundle"]["app_name"]
    assert "tok=9" not in dig_cjk["leads"][0]["notes"]

    # P1-2: Nested URL inside balanced parens (with or without outer query) never leaks inner credentials or outer query.
    nest_out, nest_ch = redact.scrub_urls("https://example.test/a(https://user:pass@localhost/x)")
    assert nest_ch is True and "user:pass" not in nest_out and "<redacted-url>" in nest_out
    nest_q, _ = redact.scrub_urls("https://example.test/a(https://user:pass@localhost/x)?outer=secret")
    assert "user:pass" not in nest_q and "outer=secret" not in nest_q
    # Query-embedded URL still preserves outer host+path while scrubbing query.
    q_embed, _ = redact.scrub_urls("https://example.test/go?next=https://user:pass@b.test/y")
    assert "user:pass" not in q_embed and "https://example.test/go?***" in q_embed

    # P1-3: is_valid_network_url rejects malformed numeric IPv4 (999.999.999.999) and wildcard hosts.
    assert _common.is_valid_network_url("https://999.999.999.999/login") is False
    assert _common.is_valid_network_url("https://*.synthetic.test/login") is False
    assert _common.is_valid_network_url("https://1.2.3.4.5/login") is False
    assert _common.is_valid_network_url("https://valid.synthetic.test:8443/ok") is True

    # P1-4: Failed binary plist is excluded from shared text scanners (RemoteConfig, ApiSurface, AdminPanel, scan_text_resources).
    bad_bp_ipa = tmp_path / "bad_bplist.ipa"
    with zipfile.ZipFile(bad_bp_ipa, "w") as zf:
        zf.writestr("Payload/BP.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.synthetic.bp"}))
        zf.writestr(
            "Payload/BP.app/corrupt.plist",
            b"bplist00\x00https://raw.githubusercontent.com/org/repo/main/cfg.json /api/v1/user/leak https://bad-adm.synthetic.test/admin/login",
        )
    bp_ctx = load_ios_sample(bad_bp_ipa, AnalysisConfig(online=False), "ios_ipa")
    bp_rc = RemoteConfigAnalyzer().analyze(bp_ctx)
    assert bp_rc.leads == []
    assert bp_rc.meta.get("remote_config_read_failed", 0) >= 1
    bp_api = ApiSurfaceAnalyzer().analyze(bp_ctx)
    assert not any(e["path"] == "/api/v1/user/leak" for e in bp_api.meta["api_surface"]["endpoints"])
    assert bp_api.meta.get("api_surface_asset_read_failed", 0) >= 1
    bp_adm = AdminPanelAnalyzer().analyze(bp_ctx)
    assert not any(ld.value == "bad-adm.synthetic.test" for ld in bp_adm.leads)
    assert bp_adm.meta.get("admin_panel_read_failed", 0) >= 1

    # P2-1 & P2-2: Invalid-port profile URL does not emit ADMIN_PANEL lead; reserved .invalid WebClip graded 待核; 999.999.999.999 rejected.
    mc_r8 = tmp_path / "r8.mobileconfig"
    mc_r8.write_bytes(plistlib.dumps({
        "PayloadType": "Configuration",
        "PayloadIdentifier": "com.synthetic.r8",
        "PayloadContent": [
            {"PayloadType": "com.apple.webclip.managed", "PayloadIdentifier": "p1", "Label": "BadP", "URL": "https://bad.example.com:99999/admin/login"},  # leak-scan: allow 合成 RFC2606 域名单测
            {"PayloadType": "com.apple.webclip.managed", "PayloadIdentifier": "p2", "Label": "BadH", "URL": "https://999.999.999.999/login"},
            {"PayloadType": "com.apple.webclip.managed", "PayloadIdentifier": "p3", "Label": "Inv", "URL": "https://demo.invalid/start"},
        ],
    }))
    r8_rep = pipeline.run(load_ios_sample(mc_r8, AnalysisConfig(online=False), "ios_profile"), AnalysisConfig(online=False))
    assert all(ld.value not in {"bad.example.com", "https://bad.example.com:99999/admin/login"} for ld in r8_rep.leads)  # leak-scan: allow 同上 RFC2606 断言
    assert all(ld.category != LeadCategory.ADMIN_PANEL for ld in r8_rep.leads)
    assert not any("999.999.999.999" in e.value for e in r8_rep.endpoints)
    inv_leads = [ld for ld in r8_rep.leads if "demo.invalid" in ld.value]
    assert inv_leads and all(ld.advice == "待核" for ld in inv_leads)

    # P2-3 & P2-4: Root-level Plug.dylib downgrades native visibility to VIS_PARTIAL; embedded mobileconfig keeps cms_verification receipt.
    emb_mc_bytes = cms_signed(
        plistlib.dumps({
            "PayloadType": "Configuration",
            "PayloadIdentifier": "com.synthetic.emb",
            "PayloadContent": [{"PayloadType": "com.apple.webclip.managed", "PayloadIdentifier": "e1", "Label": "E", "URL": "https://demo.invalid/e"}],
        }),
        [make_cert("Synthetic Embedded Profile", serial=0x123456)],
    )
    dylib_ipa = tmp_path / "root_dylib.ipa"
    with zipfile.ZipFile(dylib_ipa, "w") as zf:
        zf.writestr("Payload/D.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.synthetic.d", "CFBundleExecutable": "D"}))
        zf.writestr("Payload/D.app/D", struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0) + b"\x00" * 32)
        zf.writestr("Payload/D.app/Plug.dylib", struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 6, 0, 0, 0, 0) + b"\x00" * 32)
        zf.writestr("Payload/D.app/extra.mobileconfig", emb_mc_bytes)
    dy_rep = pipeline.run(load_ios_sample(dylib_ipa, AnalysisConfig(online=False), "ios_ipa"), AnalysisConfig(online=False))
    assert dy_rep.meta["ios_bundle"]["embedded_framework_count"] == 1
    assert visibility._native_visibility(dy_rep.meta)[0] == visibility.VIS_PARTIAL
    mcs = dy_rep.meta["ios_bundle"]["mobileconfigs"]
    assert mcs and mcs[0]["cms_verification"]["signed"] is True
    assert mcs[0]["cms_verification"]["verification"] == "cms_envelope_unverified"

    # P2-5: HTML renders profile_team_id + team_name separately from executable_team_id.
    html = render_to_string(pipeline.run(_ctx_with_ios_bundle({
        "input_kind": "ios_ipa",
        "macho": {"architectures": ["arm64"], "is_encrypted": False, "code_directory": {"team_id": "EXECTEAM99"}},
        "mobileprovision": {"provision_type": "enterprise", "ProvisionsAllDevices": True, "TeamName": "ProfileOrgOnly", "UUID": "U-2"},
        "mobileprovision_cms": {"signed": False},
    }), AnalysisConfig(online=False)))
    assert "EXECTEAM99" in html and "ProfileOrgOnly" in html
    assert "EXECTEAM99 · ProfileOrgOnly" not in html


def test_pr2_codex_r9_regressions(tmp_path: Path) -> None:
    from fxapk.analyzers.remote_config import RemoteConfigAnalyzer
    from fxapk.core import ios_loader, pipeline, redact, visibility
    from fxapk.core.models import AnalysisConfig, AnalyzerResult, Confidence, Evidence, Finding, Severity
    from fxapk.core.observations import DexStringRecord

    # P1-1: scrub_urls redacts unmatched ')' inside URL query while still stripping trailing prose ')' and splitting adjacent URLs.
    q_paren, q_ch = redact.scrub_urls("label=https://example.test/a?x=1)&token=demo FullScreen=False")
    assert q_ch is True and "token=demo" not in q_paren and "x=1" not in q_paren and "FullScreen=False" in q_paren
    q_wrap, _ = redact.scrub_urls("(https://example.test/a?x=1)&token=demo) ok")
    assert "token=demo" not in q_wrap and q_wrap.endswith(") ok") and q_wrap.startswith("(")
    q_adj, _ = redact.scrub_urls("(https://first.test/a?k=1)(https://u:p@second.test/b)")
    assert "u:p" not in q_adj and "k=1" not in q_adj and q_adj.count("[url:") == 2

    # P1-2: RemoteConfigAnalyzer preserves complete plist URL with ';' in query without truncating.
    rc_ipa = tmp_path / "rc_semi.ipa"
    with zipfile.ZipFile(rc_ipa, "w") as zf:
        zf.writestr("Payload/RC.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": "com.synthetic.rc",
            "ApiEndpoint": "https://raw.githubusercontent.com/org/repo/main/config.json?query=one;two",
        }))
    rc_ctx = load_ios_sample(rc_ipa, AnalysisConfig(online=False), "ios_ipa")
    rc_res = RemoteConfigAnalyzer().analyze(rc_ctx)
    rc_vals = {ld.value for ld in rc_res.leads}
    assert "https://raw.githubusercontent.com/org/repo/main/config.json?query=one;two" in rc_vals
    assert "https://raw.githubusercontent.com/org/repo/main/config.json?query=one" not in rc_vals

    # P1-3, P2-9, P2-10, P2-11: Structural Apple/identifier plist key suppression; IPv6 privacy & companion IP; IDN xn-- TLD; nested query redirect URL.
    ep_ipa = tmp_path / "ep_r9.ipa"
    with zipfile.ZipFile(ep_ipa, "w") as zf:
        zf.writestr("Payload/E.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": "de.synthetic.app",
            "BGTaskSchedulerPermittedIdentifiers": ["de.synthetic.bg.app"],
            "CFBundleDocumentTypes": [{"LSItemContentTypes": ["de.synthetic.doc.app"]}],
            "UISceneConfigurationName": "de.synthetic.scene.app",
            "NSAppTransportSecurity": {"NSExceptionDomains": {"999.999.999.999": {"NSExceptionAllowsInsecureHTTPLoads": True}}},
            "Ipv6Api": "https://[fd00::1]/a",
            "IdnApi": "https://xn--e1afmkfd.xn--p1ai/path",  # leak-scan: allow 合成/标准 punycode TLD 单测
            "RedirApi": "https://api.synthetic.test/a;b?q=https://sub.synthetic.test/",
        }))
    ep_rep = pipeline.run(load_ios_sample(ep_ipa, AnalysisConfig(online=False), "ios_ipa"), AnalysisConfig(online=False))
    ep_map = {(e.kind, e.value): e for e in ep_rep.endpoints}
    for bad_dom in ("de.synthetic.app", "de.synthetic.bg.app", "de.synthetic.doc.app", "de.synthetic.scene.app", "999.999.999.999"):
        assert ("domain", bad_dom) not in ep_map
    assert ("url", "https://[fd00::1]/a") in ep_map and ep_map[("url", "https://[fd00::1]/a")].is_private is True
    assert ("ip", "fd00::1") in ep_map and ep_map[("ip", "fd00::1")].is_private is True
    assert ("url", "https://xn--e1afmkfd.xn--p1ai/path") in ep_map  # leak-scan: allow 同上 punycode 断言
    assert ("domain", "xn--e1afmkfd.xn--p1ai") in ep_map  # leak-scan: allow 同上 punycode 断言
    assert ("url", "https://api.synthetic.test/a;b?q=https://sub.synthetic.test/") in ep_map
    assert ("url", "https://api.synthetic.test/a") not in ep_map

    # P1-4, P2-6, P2-7, P2-8: Invalid MDM ServerURL & AccessRights=-1 stay MEDIUM/LOW; empty DNSSettings ignored; DNS ServerAddresses rejects domain/999.999.999.999; known-infra WebClip -> 无需调证.
    mc_r9 = tmp_path / "r9.mobileconfig"
    mc_r9.write_bytes(plistlib.dumps({
        "PayloadType": "Configuration",
        "PayloadIdentifier": "com.synthetic.r9",
        "PayloadContent": [
            {"PayloadType": "com.apple.mdm", "PayloadIdentifier": "m1", "ServerURL": "invalid text", "Topic": "com.apple.mgmt.x", "AccessRights": -1},
            {"PayloadType": "com.apple.dnsSettings.managed", "PayloadIdentifier": "d1", "DNSSettings": {}},
            {"PayloadType": "com.apple.dnsSettings.managed", "PayloadIdentifier": "d2", "DNSSettings": {"DNSProtocol": "TLS", "ServerAddresses": ["999.999.999.999", "not-an-ip.synthetic.test"]}},
            {"PayloadType": "com.apple.dnsSettings.managed", "PayloadIdentifier": "d3", "DNSSettings": {"DNSProtocol": "HTTPS", "ServerURL": "https://doh.synthetic.test/dns-query"}},
            {"PayloadType": "com.apple.webclip.managed", "PayloadIdentifier": "w1", "Label": "Apple", "URL": "https://www.apple.com/a"},  # leak-scan: allow 已知公共基础设施分级单测
        ],
    }))
    r9_rep = pipeline.run(load_ios_sample(mc_r9, AnalysisConfig(online=False), "ios_profile"), AnalysisConfig(online=False))
    mdm_f = next(f for f in r9_rep.findings if f.id == "IOS-MOBILECONFIG-MDM-ENROLL")
    assert mdm_f.severity == Severity.MEDIUM and mdm_f.confidence == Confidence.LOW
    assert "未声明有效 AccessRights" in mdm_f.description
    assert r9_rep.meta["ios_bundle"]["encrypted_dns_count"] == 1
    dns_f = [f for f in r9_rep.findings if f.id == "IOS-MOBILECONFIG-ENCRYPTED-DNS"]
    assert len(dns_f) == 1 and "静态声明" in dns_f[0].description
    assert not any(e.value in {"999.999.999.999", "not-an-ip.synthetic.test"} for e in r9_rep.endpoints)
    apple_leads = [ld for ld in r9_rep.leads if ld.value == "https://www.apple.com/a"]  # leak-scan: allow 同上公共基础设施断言
    assert apple_leads and all(ld.advice == "无需调证" for ld in apple_leads)

    # P2-1: Reverse substring check removed; truncated snippet containing short Mach-O symbol stays unresolved static, not native.
    ctx_rev = _ctx_with_ios_bundle(
        {"input_kind": "ios_ipa"},
        records=(
            DexStringRecord("DemoViewController", provenance={"source": "macho", "member": "Payload/R.app/R"}),
            DexStringRecord("DemoViewController contact long value", provenance={"source": "plist", "member": "Payload/R.app/Info.plist"}),
        ),
    )
    rev_ar = AnalyzerResult(analyzer="contacts", findings=[
        Finding(id="C", title="t", severity=Severity.LOW, category="c", description="d", recommendation="r",
                evidences=[Evidence(source="dex", location="dex_strings", snippet="DemoViewController ...truncated...")]),
    ])
    pipeline._normalize_non_android_evidence(rev_ar, ctx_rev)
    assert rev_ar.findings[0].evidences[0].source == "static"

    # P2-2: Provisioning profile associated-domains are kept separate from executable entitlements (no manifest endpoint fabricated).
    ctx_assoc = _ctx_with_ios_bundle({
        "input_kind": "ios_ipa",
        "main_executable": "Payload/A.app/A",
        "macho": {"entitlements": {"com.apple.developer.associated-domains": ["applinks:exec.synthetic.test"]}},
        "mobileprovision": {"Entitlements": {"com.apple.developer.associated-domains": ["applinks:profile-only.synthetic.test"]}},
    })
    assoc_res = IosBundleAnalyzer().analyze(ctx_assoc)
    assert assoc_res.meta["ios_bundle"]["associated_domains"] == ["exec.synthetic.test"]
    assert assoc_res.meta["ios_bundle"]["profile_associated_domains"] == ["profile-only.synthetic.test"]
    assoc_hosts = {e.value for e in assoc_res.endpoints}
    assert "exec.synthetic.test" in assoc_hosts and "profile-only.synthetic.test" not in assoc_hosts

    # P2-4: CFString overlong and unresolved propagate to native VIS_PARTIAL.
    ctx_cf = _ctx_with_ios_bundle({
        "input_kind": "ios_macho",
        "macho": {"architectures": ["arm64"], "is_encrypted": False, "warnings": ["strings_skipped:cfstring_unresolved=2"]},
    })
    cf_meta = IosBundleAnalyzer().analyze(ctx_cf).meta["ios_bundle"]
    assert "macho_cfstring_unresolved" in cf_meta["coverage_gaps"]
    assert visibility._native_visibility({"ios_bundle": cf_meta})[0] == visibility.VIS_PARTIAL

    # P2-5: Truncated mobileconfig payloads (> MAX_MOBILECONFIG_PAYLOADS) downgrade resource visibility to VIS_PARTIAL.
    many_mc = tmp_path / "many.mobileconfig"
    many_mc.write_bytes(plistlib.dumps({
        "PayloadType": "Configuration",
        "PayloadIdentifier": "com.synthetic.many",
        "PayloadContent": [{"PayloadType": "com.apple.noop", "PayloadIdentifier": f"p{i}"} for i in range(260)],
    }))
    many_rep = pipeline.run(load_ios_sample(many_mc, AnalysisConfig(online=False), "ios_profile"), AnalysisConfig(online=False))
    assert "mobileconfig_payloads_truncated" in many_rep.meta["ios_bundle"]["coverage_gaps"]
    assert visibility._resource_visibility(many_rep.meta)[0] == visibility.VIS_PARTIAL
    _ = ios_loader


def test_pr2_codex_r10_regressions(tmp_path: Path) -> None:
    import sys

    from fxapk.analyzers.self_hosted_im import SelfHostedImAnalyzer
    from fxapk.core import macho_static, pipeline, redact, visibility
    from fxapk.core.models import AnalysisConfig, Confidence, Severity
    from fxapk.core.observations import DexStringRecord

    # P1-1: redact_url directly masks nested URLs inside path (covering digest._compact_lead values).
    assert "user:pass" not in redact.redact_url("https://example.test/a(https://user:pass@localhost/x)")
    assert "<redacted-url>" in redact.redact_url("https://example.test/a(https://user:pass@localhost/x)")

    # P1-2 & P2-8: scrub_urls keeps apostrophe inside URL query and runs linearly on trailing parens.
    ap_out, ap_ch = redact.scrub_urls("label=https://demo.test/go?name=O'Brien&token=ordinary end")
    assert ap_ch is True and "Brien" not in ap_out and "token=ordinary" not in ap_out and ap_out.endswith(" end")
    sq_out, _ = redact.scrub_urls("'https://demo.test/go?k=1' ok")
    assert "k=1" not in sq_out and sq_out.startswith("'") and sq_out.endswith("' ok")
    many_par, _ = redact.scrub_urls("https://demo.test/go?k=1" + ")" * 5000 + " end")
    assert "k=1" not in many_par and many_par.endswith(")" * 5000 + " end")

    # P1-3, P2-2, P2-3, P2-5: ServerAddresses non-IP never emits domain; MDM/DoH require HTTPS; RFC6598 CGNAT graded 无需调证; pkcs1/pem non-CA != custom_ca_count.
    mc_r10 = tmp_path / "r10.mobileconfig"
    mc_r10.write_bytes(plistlib.dumps({
        "PayloadType": "Configuration",
        "PayloadIdentifier": "com.synthetic.r10",
        "PayloadContent": [
            {"PayloadType": "com.apple.dnsSettings.managed", "PayloadIdentifier": "d1", "DNSSettings": {"DNSProtocol": "HTTPS", "ServerURL": "http://plain.synthetic.test/dns", "ServerAddresses": ["not-an-ip.example.com"]}},  # leak-scan: allow RFC2606 合成非 IP 域名单测
            {"PayloadType": "com.apple.mdm", "PayloadIdentifier": "m1", "ServerURL": "wss://mdm.synthetic.test/ws", "Topic": "com.apple.mgmt.x", "AccessRights": 4095},
            {"PayloadType": "com.apple.webclip.managed", "PayloadIdentifier": "w1", "Label": "CGNAT", "URL": "https://100.64.0.1/ui"},  # leak-scan: allow RFC6598 共享地址单测
            {"PayloadType": "com.apple.security.pkcs1", "PayloadIdentifier": "c1", "PayloadCertificateFileName": "leaf.cer", "PayloadContent": b"\x30\x00"},
        ],
    }))
    r10_rep = pipeline.run(load_ios_sample(mc_r10, AnalysisConfig(online=False), "ios_profile"), AnalysisConfig(online=False))
    assert not any(e.kind == "domain" and e.value == "not-an-ip.example.com" for e in r10_rep.endpoints)  # leak-scan: allow 同上 RFC2606 断言
    assert r10_rep.meta["ios_bundle"]["encrypted_dns_count"] == 0
    assert r10_rep.meta["ios_bundle"]["custom_ca_count"] == 0
    mdm_f = next(f for f in r10_rep.findings if f.id == "IOS-MOBILECONFIG-MDM-ENROLL")
    assert mdm_f.severity == Severity.MEDIUM and mdm_f.confidence == Confidence.LOW
    assert any(f.id == "IOS-MOBILECONFIG-EMBEDDED-CERT" for f in r10_rep.findings)
    assert not any(f.id == "IOS-MOBILECONFIG-CUSTOM-CA" for f in r10_rep.findings)
    cgnat_leads = [ld for ld in r10_rep.leads if "100.64.0.1" in ld.value]  # leak-scan: allow 同上 RFC6598 断言
    assert cgnat_leads and all(ld.advice == "无需调证" for ld in cgnat_leads)

    # P2-1: Nested AppClips/*.app executable downgrades native visibility to VIS_PARTIAL.
    clip_ipa = tmp_path / "appclip.ipa"
    with zipfile.ZipFile(clip_ipa, "w") as zf:
        zf.writestr("Payload/M.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.synthetic.m", "CFBundleExecutable": "M"}))
        zf.writestr("Payload/M.app/M", struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0) + b"\x00" * 32)
        zf.writestr("Payload/M.app/AppClips/Clip.app/Clip", struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0) + b"\x00" * 32)
    clip_rep = pipeline.run(load_ios_sample(clip_ipa, AnalysisConfig(online=False), "ios_ipa"), AnalysisConfig(online=False))
    assert clip_rep.meta["ios_bundle"]["plugin_count"] >= 1
    assert visibility._native_visibility(clip_rep.meta)[0] == visibility.VIS_PARTIAL

    # P2-4: SelfHostedImAnalyzer validates plist channel URLs (rejects invalid port & private IPv6).
    ctx_im = _ctx_with_ios_bundle(
        {"input_kind": "ios_ipa"},
        records=(
            DexStringRecord("wss://bad-im.example.com:99999/x", provenance={"source": "plist", "member": "Payload/I.app/Info.plist"}),  # leak-scan: allow RFC2606 无效端口单测
            DexStringRecord("wss://[fd00::1]/foo", provenance={"source": "plist", "member": "Payload/I.app/Info.plist"}),
        ),
    )
    im_res = SelfHostedImAnalyzer().analyze(ctx_im)
    assert im_res.leads == []

    # P2-6: Mach-O with ncmds=0 and sizeofcmds=24 emits load_commands_size_mismatch and prevents VIS_COMPLETE.
    bad_lc = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 24, 0, 0) + b"\x00" * 24
    bl_res = macho_static.parse_macho(bad_lc)
    assert "load_commands_size_mismatch" in bl_res.warnings
    bl_meta = IosBundleAnalyzer().analyze(_ctx_with_ios_bundle({"input_kind": "ios_macho", "macho": bl_res.summary()})).meta["ios_bundle"]
    assert bl_meta["is_encrypted"] is None
    assert visibility._native_visibility({"ios_bundle": bl_meta})[0] == visibility.VIS_PARTIAL

    # P2-7: Flutter iOS isolate scan rejects snapshot overlapping LC_ENCRYPTION_INFO_64 encrypted range.
    flutter_src = str(Path(__file__).resolve().parents[1] / "plugins" / "fxapk-flutter" / "src")
    if flutter_src not in sys.path:
        sys.path.insert(0, flutter_src)
    from fxapk_flutter.aot_unicode import extract_ios_macho_aot_candidates

    snap_hash = b"f" * 32
    flags = b"product arm64 ios\x00"
    iso_payload = flags + b"\x00https://enc-leak.synthetic.test/a\x00"
    vm_blob = struct.pack("<Iqq", 0xDCDCF5F5, 48 + len(flags), 3) + snap_hash + flags
    iso_blob = struct.pack("<Iqq", 0xDCDCF5F5, 48 + len(iso_payload), 3) + snap_hash + iso_payload
    vm_off, iso_off = 0x100, 0x200
    strtab = b"\x00__kDartVmSnapshotData\x00__kDartIsolateSnapshotData\x00"
    sym_off, str_off = 0x400, 0x420
    ebuf = bytearray(str_off + len(strtab))
    # 3 cmds: LC_SEGMENT_64 (72) + LC_SYMTAB (24) + LC_ENCRYPTION_INFO_64 (24) = 120
    struct.pack_into("<8I", ebuf, 0, 0xFEEDFACF, 0x0100000C, 0, 6, 3, 120, 0, 0)
    struct.pack_into("<II16sQQQQiiII", ebuf, 32, 0x19, 72, b"__TEXT", 0x10000, len(ebuf), 0, len(ebuf), 5, 5, 0, 0)
    struct.pack_into("<6I", ebuf, 104, 0x2, 24, sym_off, 2, str_off, len(strtab))
    struct.pack_into("<6I", ebuf, 128, 0x2C, 24, iso_off + 64, 64, 1, 0)
    ebuf[vm_off : vm_off + len(vm_blob)] = vm_blob
    ebuf[iso_off : iso_off + len(iso_blob)] = iso_blob
    struct.pack_into("<IBBHQ", ebuf, sym_off, 1, 0x0F, 1, 0, 0x10000 + vm_off)
    struct.pack_into("<IBBHQ", ebuf, sym_off + 16, 1 + len(b"__kDartVmSnapshotData\x00"), 0x0F, 1, 0, 0x10000 + iso_off)
    ebuf[str_off:] = strtab
    eout = extract_ios_macho_aot_candidates(bytes(ebuf))
    assert eout["available"] is False and eout["reason"] == "encrypted_macho_payload" and eout["urls"] == []


def test_pr2_codex_r11_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import ipaddress

    from fxapk.analyzers import _common
    from fxapk.analyzers.remote_config import RemoteConfigAnalyzer
    from fxapk.core import cms_pkcs7, ios_loader, pipeline, redact, visibility
    from fxapk.core.models import AnalysisConfig, Confidence, Severity
    from fxapk.core.observations import DexStringRecord
    from tests.test_macho_static import oid, seq, tlv

    def _cert_with_bc(cn: str, *, is_ca: bool, serial: int) -> bytes:
        subject = seq(
            tlv(0x31, seq(oid("2.5.4.10"), tlv(0x0C, b"Synthetic Corp"))),
            tlv(0x31, seq(oid("2.5.4.3"), tlv(0x0C, cn.encode()))),
        )
        alg = seq(oid("1.2.840.113549.1.1.11"), tlv(0x05, b""))
        spki = seq(
            seq(oid("1.2.840.113549.1.1.1"), tlv(0x05, b"")),
            tlv(0x03, b"\x00" + seq(tlv(0x02, b"\x00" + b"\xc1" * 64), tlv(0x02, b"\x01\x00\x01"))),
        )
        bc_val = seq(tlv(0x01, b"\xff")) if is_ca else seq()
        ext = seq(oid("2.5.29.19"), tlv(0x01, b"\xff"), tlv(0x04, bc_val))
        tbs = seq(
            tlv(0xA0, tlv(0x02, b"\x02")), tlv(0x02, serial.to_bytes(3, "big")), alg, subject,
            seq(tlv(0x17, b"200101000000Z"), tlv(0x18, b"20500101000000Z")), subject, spki,
            tlv(0xA3, seq(ext)),
        )
        return seq(tbs, alg, tlv(0x03, b"\x00" + b"\x5a" * 32))

    # P1-1: scrub_urls keeps apostrophe in path and inside single-quoted URL, while stopping at backtick.
    s_path, ch_path = redact.scrub_urls("label=https://example.test/O'Reilly?key=ABC end")
    assert ch_path is True and "key=ABC" not in s_path and s_path.endswith(" end")
    s_quoted, ch_quoted = redact.scrub_urls("'https://example.test/O'Reilly?key=ABC' ok")
    assert ch_quoted is True and "key=ABC" not in s_quoted and s_quoted.startswith("'") and s_quoted.endswith("' ok")
    s_bt, ch_bt = redact.scrub_urls("`https://example.test/a?k=1` tail")
    assert ch_bt is True and "k=1" not in s_bt and s_bt.startswith("`") and s_bt.endswith("` tail")

    # P1-2: Info.plist URL with apostrophe in query preserved verbatim in endpoints and RemoteConfigAnalyzer.
    apos_url = "https://raw.githubusercontent.com/org/repo/main/config.json?name=O'Brien&mode=1"
    apos_ipa = tmp_path / "apos_rc.ipa"
    with zipfile.ZipFile(apos_ipa, "w") as zf:
        zf.writestr("Payload/A.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": "com.synthetic.apos",
            "ConfigUrl": apos_url,
        }))
    apos_ctx = load_ios_sample(apos_ipa, AnalysisConfig(online=False), "ios_ipa")
    apos_rep = pipeline.run(apos_ctx, AnalysisConfig(online=False))
    apos_urls = {e.value for e in apos_rep.endpoints if e.kind == "url"}
    assert apos_url in apos_urls
    assert not any(u.endswith("name=O") for u in apos_urls)
    rc_vals = {ld.value for ld in RemoteConfigAnalyzer().analyze(apos_ctx).leads}
    assert apos_url in rc_vals

    # P1-3: Known bundle ID suppressed as bare domain in Mach-O strings, while explicit URL still emits URL + domain.
    ctx_bid_bare = _ctx_with_ios_bundle(
        {"input_kind": "ios_ipa", "bundle_id": "de.synthetic.app"},
        records=(DexStringRecord("de.synthetic.app", provenance={"source": "macho", "member": "Payload/B.app/B"}),),
    )
    rep_bid_bare = pipeline.run(ctx_bid_bare, AnalysisConfig(online=False))
    assert not any(e.kind == "domain" and e.value == "de.synthetic.app" for e in rep_bid_bare.endpoints)
    ctx_bid_url = _ctx_with_ios_bundle(
        {"input_kind": "ios_ipa", "bundle_id": "de.synthetic.app"},
        records=(DexStringRecord("https://de.synthetic.app/api", provenance={"source": "macho", "member": "Payload/B.app/B"}),),
    )
    rep_bid_url = pipeline.run(ctx_bid_url, AnalysisConfig(online=False))
    bid_eps = {(e.kind, e.value) for e in rep_bid_url.endpoints}
    assert ("url", "https://de.synthetic.app/api") in bid_eps and ("domain", "de.synthetic.app") in bid_eps

    # P2-1, P2-2, P2-3, P2-6, P2-7: Port 0 rejected; IPv6 multicast private; BasicConstraints CA vs leaf vs unparsed root;
    # non-URL DNS ServerAddresses skipped across analyzers; L2TP PPP.CommRemoteAddress extracted.
    assert _common.is_valid_network_url("https://mdm.example.test:0/x") is False
    mcast_v6 = "ff02::1"  # leak-scan: allow RFC4291 链路本地多播地址单测
    assert _common.parse_ip_any(mcast_v6) == (ipaddress.IPv6Address(mcast_v6), True)
    ca_der = _cert_with_bc("Synthetic CA", is_ca=True, serial=0x345678)
    leaf_der = _cert_with_bc("Synthetic Leaf", is_ca=False, serial=0x456789)
    p_ca = cms_pkcs7.parse_x509_der(ca_der, scheme="mobileconfig")
    p_ca_std = cms_pkcs7.parse_x509_der_stdlib(ca_der, scheme="mobileconfig")
    p_leaf = cms_pkcs7.parse_x509_der(leaf_der, scheme="mobileconfig")
    p_leaf_std = cms_pkcs7.parse_x509_der_stdlib(leaf_der, scheme="mobileconfig")
    assert p_ca is not None and p_ca[1].is_ca is True and p_ca_std is not None and p_ca_std[1].is_ca is True
    assert p_leaf is not None and p_leaf[1].is_ca is False and p_leaf_std is not None and p_leaf_std[1].is_ca is False

    mc_r11 = tmp_path / "r11.mobileconfig"
    mc_r11.write_bytes(plistlib.dumps({
        "PayloadType": "Configuration",
        "PayloadIdentifier": "com.synthetic.r11",
        "PayloadContent": [
            {"PayloadType": "com.apple.mdm", "PayloadIdentifier": "m0", "ServerURL": "https://mdm.example.test:0/x", "Topic": "com.apple.mgmt.x", "AccessRights": 4095},
            {"PayloadType": "com.apple.webclip.managed", "PayloadIdentifier": "wm", "Label": "MCast", "URL": f"https://[{mcast_v6}]/ui"},
            {"PayloadType": "com.apple.security.root", "PayloadIdentifier": "r_bad", "PayloadCertificateFileName": "empty.cer", "PayloadContent": b"\x30\x00"},
            {"PayloadType": "com.apple.security.root", "PayloadIdentifier": "r_leaf", "PayloadCertificateFileName": "leaf_in_root.cer", "PayloadContent": leaf_der},
            {"PayloadType": "com.apple.security.pkcs1", "PayloadIdentifier": "p_ca", "PayloadCertificateFileName": "ca.cer", "PayloadContent": ca_der},
            {"PayloadType": "com.apple.security.pkcs1", "PayloadIdentifier": "p_leaf", "PayloadCertificateFileName": "leaf.cer", "PayloadContent": leaf_der},
            {"PayloadType": "com.apple.dnsSettings.managed", "PayloadIdentifier": "dn", "DNSSettings": {"DNSProtocol": "HTTPS", "ServerAddresses": ["https://not-an-ip.synthetic.test/admin/login"]}},
            {"PayloadType": "com.apple.vpn.managed", "PayloadIdentifier": "vp", "VPNType": "L2TP", "PPP": {"CommRemoteAddress": "l2tp.synthetic.test"}},
        ],
    }))
    r11_rep = pipeline.run(load_ios_sample(mc_r11, AnalysisConfig(online=False), "ios_profile"), AnalysisConfig(online=False))
    mdm_f = next(f for f in r11_rep.findings if f.id == "IOS-MOBILECONFIG-MDM-ENROLL")
    assert mdm_f.severity == Severity.MEDIUM and mdm_f.confidence == Confidence.LOW
    assert not any("mdm.example.test" in ld.value for ld in r11_rep.leads)
    mcast_eps = [e for e in r11_rep.endpoints if mcast_v6 in e.value]
    assert mcast_eps and all(e.is_private is True for e in mcast_eps)
    mcast_leads = [ld for ld in r11_rep.leads if mcast_v6 in ld.value]
    assert mcast_leads and all(ld.advice == "无需调证" for ld in mcast_leads)
    assert r11_rep.meta["ios_bundle"]["custom_ca_count"] == 1
    assert any(f.id == "IOS-MOBILECONFIG-ROOT-CA-DECLARED" and f.severity == Severity.LOW and f.confidence == Confidence.LOW for f in r11_rep.findings)
    assert sum(1 for f in r11_rep.findings if f.id == "IOS-MOBILECONFIG-CUSTOM-CA") == 1
    assert sum(1 for f in r11_rep.findings if f.id == "IOS-MOBILECONFIG-EMBEDDED-CERT") == 2
    assert not any("not-an-ip.synthetic.test" in e.value for e in r11_rep.endpoints)
    assert not any("not-an-ip.synthetic.test" in ld.value for ld in r11_rep.leads)
    assert any(e.kind == "domain" and e.value == "l2tp.synthetic.test" for e in r11_rep.endpoints)

    # P2-4 & P2-8: entitlements_* warning -> native VIS_PARTIAL; flutter_detected requires both app and engine.
    for warn in ("entitlements_der_only", "entitlements_plist_too_large"):
        ent_meta = IosBundleAnalyzer().analyze(_ctx_with_ios_bundle({
            "input_kind": "ios_macho",
            "macho": {"architectures": ["arm64"], "is_encrypted": False, "warnings": [warn]},
        })).meta["ios_bundle"]
        assert "macho_entitlements_incomplete" in ent_meta["coverage_gaps"]
        assert visibility._native_visibility({"ios_bundle": ent_meta})[0] == visibility.VIS_PARTIAL
    fl_app_only = IosBundleAnalyzer().analyze(_ctx_with_ios_bundle({
        "input_kind": "ios_ipa", "flutter_app_member": "Payload/F.app/Frameworks/App.framework/App",
    })).meta["ios_bundle"]
    assert fl_app_only["flutter_detected"] is False
    fl_both = IosBundleAnalyzer().analyze(_ctx_with_ios_bundle({
        "input_kind": "ios_ipa",
        "flutter_app_member": "Payload/F.app/Frameworks/App.framework/App",
        "flutter_engine_member": "Payload/F.app/Frameworks/Flutter.framework/Flutter",
    })).meta["ios_bundle"]
    assert fl_both["flutter_detected"] is True

    # P2-5: _encode_bundle dropping info_plist triggers resource visibility gap (VIS_PARTIAL).
    monkeypatch.setattr(ios_loader, "MAX_BUNDLE_JSON_BYTES", 512)
    encoded_omit = ios_loader._encode_bundle({
        "platform": "ios", "input_kind": "ios_ipa", "bundle_id": "com.synthetic.omit",
        "info_plist": {"BigKey": "x" * 2048},
    })
    monkeypatch.undo()
    omit_dict = json.loads(encoded_omit.decode("utf-8"))
    assert "info_plist" in omit_dict.get("omitted_keys", [])
    ctx_omit = _ctx_with_ios_bundle(omit_dict)
    assert _common.ios_directory_resource_gap_count(ctx_omit) >= 1
    omit_rep = pipeline.run(ctx_omit, AnalysisConfig(online=False))
    assert visibility._resource_visibility(omit_rep.meta)[0] == visibility.VIS_PARTIAL

    # P3-1: UniAppAnalyzer skipped on web and windows, executed on android and ios.
    for plat in ("web", "windows"):
        plat_ctx = SnapshotContext(
            package_name="com.synthetic.plat", manifest_xml="", platform=plat,
            config=AnalysisConfig(online=False), apk_path="", extra_dex_paths=[],
            jadx_cache_root=None, jadx_baseline_index=None, permissions=[],
            components=ComponentSet(), dex_strings=(), records=(), file_list=[],
            native_libs=[], certificates=[], files={}, dex_available=False,
        )
        plat_rep = pipeline.run(plat_ctx, AnalysisConfig(online=False))
        assert any(st.get("name") == UniAppAnalyzer.name and st.get("status") == "skipped" for st in plat_rep.analyzer_status)
    for plat in ("android", "ios"):
        plat_ctx = SnapshotContext(
            package_name="com.synthetic.plat", manifest_xml="", platform=plat,
            config=AnalysisConfig(online=False), apk_path="", extra_dex_paths=[],
            jadx_cache_root=None, jadx_baseline_index=None, permissions=[],
            components=ComponentSet(), dex_strings=(), records=(), file_list=[],
            native_libs=[], certificates=[], files={}, dex_available=False,
        )
        plat_rep = pipeline.run(plat_ctx, AnalysisConfig(online=False))
        assert any(st.get("name") == UniAppAnalyzer.name and st.get("status") != "skipped" for st in plat_rep.analyzer_status)


def test_pr2_codex_r12_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    from fxapk.analyzers.self_hosted_im import SelfHostedImAnalyzer
    from fxapk.core import ios_loader, pipeline, redact, visibility
    from fxapk.core.models import AnalysisConfig, Confidence, LeadCategory, Severity
    from fxapk.core.observations import DexStringRecord
    from fxapk.report.digest import build_digest
    from tests.test_macho_static import oid, seq, tlv

    def _make_intermediate_ca(subject_cn: str, issuer_cn: str, *, serial: int) -> bytes:
        def _name(cn: str) -> bytes:
            return seq(
                tlv(0x31, seq(oid("2.5.4.10"), tlv(0x0C, b"Synthetic Corp"))),
                tlv(0x31, seq(oid("2.5.4.3"), tlv(0x0C, cn.encode()))),
            )

        alg = seq(oid("1.2.840.113549.1.1.11"), tlv(0x05, b""))
        spki = seq(
            seq(oid("1.2.840.113549.1.1.1"), tlv(0x05, b"")),
            tlv(0x03, b"\x00" + seq(tlv(0x02, b"\x00" + b"\xc1" * 64), tlv(0x02, b"\x01\x00\x01"))),
        )
        ext = seq(oid("2.5.29.19"), tlv(0x01, b"\xff"), tlv(0x04, seq(tlv(0x01, b"\xff"))))
        tbs = seq(
            tlv(0xA0, tlv(0x02, b"\x02")), tlv(0x02, serial.to_bytes(3, "big")), alg, _name(issuer_cn),
            seq(tlv(0x17, b"200101000000Z"), tlv(0x18, b"20500101000000Z")), _name(subject_cn), spki,
            tlv(0xA3, seq(ext)),
        )
        return seq(tbs, alg, tlv(0x03, b"\x00" + b"\x5a" * 32))

    # P1-1: scrub_urls redacts queries after unmatched ')', ']', '}' in path, even before nested URL, while trimming trailing prose delimiters.
    for delim in (")", "]", "}"):
        u_out, u_ch = redact.scrub_urls(f"https://members.example.test/path{delim}more?test=abc")
        assert u_ch is True and "test=abc" not in u_out
    nest_out, _ = redact.scrub_urls("https://example.test/path)more(https://u:p@localhost/x)?outer=secret")
    assert "u:p" not in nest_out and "outer=secret" not in nest_out
    comma_out, _ = redact.scrub_urls("(https://svc.synthetic.test/home?token=demo), ok")
    assert "token=demo" not in comma_out and comma_out.startswith("(") and comma_out.endswith("), ok")
    adj_c, _ = redact.scrub_urls("(https://first.test/a),(https://u:p@second.test/b)")
    assert "u:p" not in adj_c and adj_c.count("[url:") == 2
    dig = build_digest({
        "meta": {"ios_bundle": {"kind": "ios_ipa", "app_name": "https://members.example.test/path)more?test=abc"}},
        "findings": [], "endpoints": [],
        "leads": [{"category": "CHANNEL", "value": "x", "notes": "see https://members.example.test/path)more?test=abc", "advice": "待核", "confidence": "LOW"}],
    }, redact=True)
    assert "test=abc" not in dig["ios_bundle"]["app_name"]
    assert "test=abc" not in dig["leads"][0]["notes"]

    # P2-1: Oversized info_plist is dropped before macho.dylibs; omitted macho.dylibs falls back to native_libs and sets VIS_PARTIAL.
    monkeypatch.setattr(ios_loader, "MAX_BUNDLE_JSON_BYTES", 2048)
    enc = ios_loader._encode_bundle({
        "platform": "ios", "input_kind": "ios_ipa", "bundle_id": "com.synthetic.trim",
        "info_plist": {"Huge": "z" * 8192},
        "macho": {"architectures": ["arm64"], "is_encrypted": False, "dylibs": ["@executable_path/Frameworks/FridaGadget.dylib"]},
    })
    monkeypatch.undo()
    enc_d = json.loads(enc.decode("utf-8"))
    assert "info_plist" in enc_d.get("omitted_keys", [])
    assert "macho.dylibs" not in enc_d.get("omitted_keys", [])
    trim_res = IosBundleAnalyzer().analyze(_ctx_with_ios_bundle(enc_d))
    assert trim_res.meta["ios_bundle"]["dylib_count"] == 1
    assert any(f.id == "IOS-DYLIB-INJECTION" for f in trim_res.findings)

    ctx_omitted_dylib = SnapshotContext(
        package_name="com.synthetic.od", manifest_xml="", platform="ios",
        config=AnalysisConfig(online=False), apk_path="", extra_dex_paths=[],
        jadx_cache_root=None, jadx_baseline_index=None, permissions=[],
        components=ComponentSet(), dex_strings=(), records=(), file_list=[],
        native_libs=["@executable_path/Frameworks/FridaGadget.dylib"], certificates=[],
        files={IOS_BUNDLE_META_KEY: json.dumps({
            "platform": "ios", "input_kind": "ios_ipa", "bundle_id": "com.synthetic.od",
            "omitted_keys": ["macho.dylibs"],
            "macho_dylib_count": 1,
            "macho_suspicious_dylibs": ["@executable_path/Frameworks/FridaGadget.dylib"],
            "macho": {"architectures": ["arm64"], "is_encrypted": False, "dylibs": []},
        }).encode("utf-8")},
        dex_available=False,
    )
    od_res = IosBundleAnalyzer().analyze(ctx_omitted_dylib)
    assert od_res.meta["ios_bundle"]["dylib_count"] == 1
    assert any(f.id == "IOS-DYLIB-INJECTION" for f in od_res.findings)
    assert visibility._native_visibility(od_res.meta)[0] == visibility.VIS_PARTIAL

    # P2-2, P2-3, P2-4, P3-1: Intermediate CA != root CA; MDM/DoH scheme rules enforced across shared analyzers;
    # OnDemandRules/URLStringProbe retained; unsigned bplist00 mobileconfig records bplist_decoded.
    inter_der = _make_intermediate_ca("Synthetic Sub CA", "Synthetic Root CA", serial=0x567890)
    mc_payload = {
        "PayloadType": "Configuration",
        "PayloadIdentifier": "com.synthetic.r12",
        "PayloadContent": [
            {"PayloadType": "com.apple.security.pkcs1", "PayloadIdentifier": "sub", "PayloadCertificateFileName": "sub.cer", "PayloadContent": inter_der},
            {"PayloadType": "com.apple.mdm", "PayloadIdentifier": "m_ws", "ServerURL": "wss://mdm-ws.synthetic.test/ws", "Topic": "com.apple.mgmt.x", "AccessRights": 4095},
            {"PayloadType": "com.apple.dnsSettings.managed", "PayloadIdentifier": "d_http", "DNSSettings": {"DNSProtocol": "HTTPS", "ServerURL": "http://plain-doh.synthetic.test/dns"}},
            {"PayloadType": "com.apple.vpn.managed", "PayloadIdentifier": "v_od", "VPNType": "IKEv2", "OnDemandRules": [
                {"Action": "Connect", "URLStringProbe": "https://probe.synthetic.test/check", "DNSServerAddressMatch": ["https://bad-dns.synthetic.test/admin"]},
            ]},
        ],
    }
    mc_bin = tmp_path / "r12.mobileconfig"
    mc_bin.write_bytes(plistlib.dumps(mc_payload, fmt=plistlib.FMT_BINARY))
    mc_ctx = load_ios_sample(mc_bin, AnalysisConfig(online=False), "ios_profile")
    assert any(r.provenance.get("kind") == "bplist_decoded" for r in mc_ctx.dex_string_records())
    assert not any(r.provenance.get("kind") == "xml_plist_decoded" for r in mc_ctx.dex_string_records())
    mc_rep = pipeline.run(mc_ctx, AnalysisConfig(online=False))
    assert mc_rep.meta["ios_bundle"]["custom_ca_count"] == 0
    assert any(f.id == "IOS-MOBILECONFIG-INTERMEDIATE-CA" and f.severity == Severity.MEDIUM and f.confidence == Confidence.HIGH for f in mc_rep.findings)
    assert not any(f.id == "IOS-MOBILECONFIG-CUSTOM-CA" for f in mc_rep.findings)
    for blocked in ("mdm-ws.synthetic.test", "plain-doh.synthetic.test", "bad-dns.synthetic.test"):
        assert not any(blocked in e.value for e in mc_rep.endpoints)
        assert not any(blocked in ld.value for ld in mc_rep.leads)
    assert not any(ld.category == LeadCategory.SELF_HOSTED_IM and "mdm-ws.synthetic.test" in ld.value for ld in mc_rep.leads)
    assert any(e.kind == "url" and e.value == "https://probe.synthetic.test/check" for e in mc_rep.endpoints)

    emb_bp_ipa = tmp_path / "emb_bp.ipa"
    with zipfile.ZipFile(emb_bp_ipa, "w") as zf:
        zf.writestr("Payload/E.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.synthetic.embbp"}))
        zf.writestr("Payload/E.app/cfg.mobileconfig", plistlib.dumps(mc_payload, fmt=plistlib.FMT_BINARY))
    emb_ctx = load_ios_sample(emb_bp_ipa, AnalysisConfig(online=False), "ios_ipa")
    cfg_recs = [r for r in emb_ctx.dex_string_records() if (r.provenance or {}).get("member") == "Payload/E.app/cfg.mobileconfig"]
    assert cfg_recs and all(r.provenance.get("kind") == "bplist_decoded" for r in cfg_recs)

    # P2-5: SelfHostedImAnalyzer validates all channel schemes (incl. mqtts bracketed IPv6 & port 0) without truncating to [fd00.
    ctx_im = _ctx_with_ios_bundle(
        {"input_kind": "ios_ipa"},
        records=(
            DexStringRecord("mqtts://[fd00::1]:8883", provenance={"source": "plist", "member": "Payload/I.app/Info.plist"}),
            DexStringRecord("connect mqtts://[fd00::1]:8883 now", provenance={"source": "plist", "member": "Payload/I.app/Info.plist"}),
            DexStringRecord("mqtts://broker-bad.synthetic.test:0", provenance={"source": "plist", "member": "Payload/I.app/Info.plist"}),
            DexStringRecord("mqtts://broker-ok.synthetic.test:8883/chat", provenance={"source": "plist", "member": "Payload/I.app/Info.plist"}),
        ),
    )
    im_res = SelfHostedImAnalyzer().analyze(ctx_im)
    im_vals = {ld.value for ld in im_res.leads}
    assert not any("[fd00" in v or "fd00::1" in v or "broker-bad" in v for v in im_vals)
    assert "broker-ok.synthetic.test" in im_vals

    # P2-6: Unscanned in-root directory link (e.g. Frameworks) downgrades native & resource visibility to VIS_PARTIAL.
    link_app = tmp_path / "Link.app"
    link_app.mkdir()
    (link_app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.synthetic.lnk", "CFBundleExecutable": "L"}))
    (link_app / "L").write_bytes(struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0) + b"\x00" * 32)
    ext_fw = tmp_path / "ext_fw"
    ext_fw.mkdir()
    try:
        os.symlink(ext_fw, link_app / "Frameworks", target_is_directory=True)
    except (OSError, NotImplementedError):
        orig_walk = ios_loader._walk_dir

        def _fake_walk(root_p: Path, bnd: Any) -> Any:
            res = orig_walk(root_p, bnd)
            bnd.notes["Frameworks"] = "symlink_or_reparse_point"
            return res

        monkeypatch.setattr(ios_loader, "_walk_dir", _fake_walk)
    lnk_rep = pipeline.run(load_ios_sample(link_app, AnalysisConfig(online=False), "ios_dir"), AnalysisConfig(online=False))
    monkeypatch.undo()
    assert "directory_enumeration_incomplete" in lnk_rep.meta["ios_bundle"]["coverage_gaps"]
    assert "directory_native_members_excluded" in lnk_rep.meta["ios_bundle"]["coverage_gaps"]
    assert visibility._native_visibility(lnk_rep.meta)[0] == visibility.VIS_PARTIAL
    assert visibility._resource_visibility(lnk_rep.meta)[0] == visibility.VIS_PARTIAL

    # P2-7: Filename-stem fallback package_name does not suppress bare domain extraction when no bundle/code-directory ID exists.
    stem_ipa = tmp_path / "service.synthetic.app.ipa"
    with zipfile.ZipFile(stem_ipa, "w") as zf:
        zf.writestr("Payload/S.app/Info.plist", plistlib.dumps({"CFBundleExecutable": "S"}))
        zf.writestr("Payload/S.app/S", struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0) + b"\x00" * 32)
    stem_ctx = load_ios_sample(stem_ipa, AnalysisConfig(online=False), "ios_ipa")
    assert stem_ctx.package_name == "service.synthetic.app"
    stem_ctx_with_rec = SnapshotContext(
        package_name=stem_ctx.package_name, manifest_xml="", platform="ios",
        config=AnalysisConfig(online=False), apk_path="", extra_dex_paths=[],
        jadx_cache_root=None, jadx_baseline_index=None, permissions=[],
        components=ComponentSet(), dex_strings=(),
        records=(DexStringRecord("service.synthetic.app", provenance={"source": "macho", "member": "Payload/S.app/S"}),),
        file_list=stem_ctx.list_files(), native_libs=[], certificates=[],
        files={IOS_BUNDLE_META_KEY: stem_ctx.read_file(IOS_BUNDLE_META_KEY) or b"{}"},
        dex_available=True,
    )
    stem_rep = pipeline.run(stem_ctx_with_rec, AnalysisConfig(online=False))
    assert any(e.kind == "domain" and e.value == "service.synthetic.app" for e in stem_rep.endpoints)


def test_pr2_codex_r13_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.analyzers import _common
    from fxapk.analyzers.remote_config import RemoteConfigAnalyzer
    from fxapk.core import flutter_analysis, ios_loader, macho_static, pipeline, redact, visibility
    from fxapk.core.models import AnalysisConfig, Endpoint, Evidence
    from fxapk.core.observations import DexStringRecord
    from fxapk.report.digest import build_digest

    # P1-1: build_digest scrubs iOS strings and list items BEFORE truncating at 512/256 (userinfo never exposed).
    long_name = ("A" * 495) + " https://restricted_to:secretpass@host.synthetic.test/p?tok=xyz"
    long_item = ("B" * 240) + " https://item_secret:pw@host.synthetic.test/q"
    dig = build_digest({
        "meta": {"ios_bundle": {"kind": "ios_ipa", "app_name": long_name, "coverage_gaps": [long_item]}},
        "findings": [], "endpoints": [], "leads": [],
    }, redact=True)
    assert "restricted_to" not in dig["ios_bundle"]["app_name"]
    assert "secretpass" not in dig["ios_bundle"]["app_name"]
    assert len(dig["ios_bundle"]["app_name"]) <= 512
    assert "item_secret" not in dig["ios_bundle"]["coverage_gaps"][0]
    assert len(dig["ios_bundle"]["coverage_gaps"][0]) <= 256

    # P1-2: scrub_urls & redact_url mask messaging/channel schemes (incl. mqtts, xmpp, amqp, empty path).
    mq_out, mq_ch = redact.scrub_urls("label=mqtts://u:p@broker.synthetic.test/chat?key=sample ok")
    assert mq_ch is True and "u:p" not in mq_out and "key=sample" not in mq_out and "[url:" in mq_out
    mq_empty, _ = redact.scrub_urls("mqtts://u:p@broker.synthetic.test?key=sample")
    assert "u:p" not in mq_empty and "key=sample" not in mq_empty
    xm_out, _ = redact.scrub_urls("xmpp://user:pass@chat.synthetic.test/room?tok=9")
    assert "user:pass" not in xm_out and "tok=9" not in xm_out
    nest_mq = redact.redact_url("https://example.test/a(mqtts://u:p@broker.synthetic.test/x)")
    assert "u:p" not in nest_mq and "<redacted-url>" in nest_mq

    # P1-3: Mach-O section outside its parent segment is rejected from string extraction and triggers VIS_PARTIAL.
    buf = bytearray(0x300)
    payload = b"https://outside-seg.synthetic.test/leak\x00"
    buf[0x200 : 0x200 + len(payload)] = payload
    # 1 LC_SEGMENT_64 (72) + 1 section_64 (80) = 152 bytes; segment filesize is only 0x180, section offset is 0x200.
    struct.pack_into("<8I", buf, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 1, 152, 0, 0)
    struct.pack_into("<II16sQQQQiiII", buf, 32, 0x19, 152, b"__TEXT", 0x100000000, 0x180, 0, 0x180, 5, 5, 1, 0)
    struct.pack_into("<16s16sQQIIIIIIII", buf, 104, b"__cstring", b"__TEXT", 0x100000200, len(payload), 0x200, 0, 0, 0, 2, 0, 0, 0)
    m_out = macho_static.parse_macho(bytes(buf))
    assert any(w.startswith("section_outside_segment:") for w in m_out.warnings)
    assert not any("outside-seg.synthetic.test" in s.value for s in m_out.strings)
    m_meta = IosBundleAnalyzer().analyze(_ctx_with_ios_bundle({"input_kind": "ios_macho", "macho": m_out.summary()})).meta["ios_bundle"]
    assert "macho_parse_incomplete" in m_meta["coverage_gaps"]
    assert visibility._native_visibility({"ios_bundle": m_meta})[0] == visibility.VIS_PARTIAL

    # P2-1: ARM64 MH_EXECUTE header with 0 load commands (no mapped segments) yields VIS_PARTIAL, not VIS_COMPLETE.
    empty_mh = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0)
    em_parsed = macho_static.parse_macho(empty_mh)
    assert em_parsed.summary()["mapped_segment_count"] == 0
    em_meta = IosBundleAnalyzer().analyze(_ctx_with_ios_bundle({"input_kind": "ios_macho", "macho": em_parsed.summary()})).meta["ios_bundle"]
    assert em_meta["has_mapped_segments"] is False
    assert "macho_no_mapped_segments" in em_meta["coverage_gaps"]
    assert visibility._native_visibility({"ios_bundle": em_meta})[0] == visibility.VIS_PARTIAL

    # P2-2: Plist dictionary keys containing '/', '~', '[', ']' are escaped unambiguously and round-trip via unescape_plist_path_segments.
    out_p = ios_loader._Out("ios_ipa")
    out_p.add_plist_strings(
        {"k/v": "https://flat.synthetic.test/1", "k": {"v": "https://nested.synthetic.test/2"}, "a[0]": "https://lit.synthetic.test/3", "a": ["https://idx.synthetic.test/4"]},
        "Payload/P.app/Info.plist", "0" * 64, kind="xml_plist_decoded",
    )
    paths_by_val = {r.value: (r.locator or {})["plist_path"] for r in out_p.records}
    assert paths_by_val["https://flat.synthetic.test/1"] != paths_by_val["https://nested.synthetic.test/2"]
    assert paths_by_val["https://lit.synthetic.test/3"] != paths_by_val["https://idx.synthetic.test/4"]
    assert _common.unescape_plist_path_segments(paths_by_val["https://flat.synthetic.test/1"]) == ["k/v"]
    assert _common.unescape_plist_path_segments(paths_by_val["https://nested.synthetic.test/2"]) == ["k", "v"]
    assert _common.unescape_plist_path_segments(paths_by_val["https://lit.synthetic.test/3"]) == ["a[0]"]
    assert _common.unescape_plist_path_segments(paths_by_val["https://idx.synthetic.test/4"]) == ["a"]

    # P2-3: Standalone Mach-O URL literals preserve ';' and bracketed IPv6 URLs across endpoints & RemoteConfigAnalyzer.
    semi_macho = "https://api.synthetic.test/orders;version=2?id=7"
    v6_macho = "https://[2001:db8::1]:8443/v1"
    rc_macho = "https://raw.githubusercontent.com/org/repo/main/cfg.json?a=1;b=2"
    ctx_mu = _ctx_with_ios_bundle(
        {"input_kind": "ios_macho"},
        records=(
            DexStringRecord(semi_macho, provenance={"source": "macho", "member": "Demo"}, locator={"member": "Demo", "section": "__TEXT,__cstring"}),
            DexStringRecord(v6_macho, provenance={"source": "macho", "member": "Demo"}, locator={"member": "Demo", "section": "__TEXT,__cstring"}),
            DexStringRecord(rc_macho, provenance={"source": "macho", "member": "Demo"}, locator={"member": "Demo", "section": "__TEXT,__cstring"}),
        ),
    )
    mu_rep = pipeline.run(ctx_mu, AnalysisConfig(online=False))
    mu_urls = {e.value for e in mu_rep.endpoints if e.kind == "url"}
    assert semi_macho in mu_urls and "https://api.synthetic.test/orders" not in mu_urls
    assert v6_macho in mu_urls
    assert any(ld.value == rc_macho for ld in RemoteConfigAnalyzer().analyze(ctx_mu).leads)

    # P2-4: UTF-16 and UTF-32 BOM-encoded non-plist text resources are retained without read failure.
    for enc_name, enc_codec in (("u16le", "utf-16"), ("u16be", "utf-16-be"), ("u32le", "utf-32")):
        raw_txt = (b"\xfe\xff" + "https://bom.synthetic.test/login".encode(enc_codec)) if enc_name == "u16be" else "https://bom.synthetic.test/login".encode(enc_codec)
        bom_ipa = tmp_path / f"bom_{enc_name}.ipa"
        with zipfile.ZipFile(bom_ipa, "w") as zf:
            zf.writestr("Payload/B.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.synthetic.bom"}))
            zf.writestr("Payload/B.app/api.txt", raw_txt)
        bom_rep = pipeline.run(load_ios_sample(bom_ipa, AnalysisConfig(online=False), "ios_ipa"), AnalysisConfig(online=False))
        assert any(e.kind == "url" and e.value == "https://bom.synthetic.test/login" for e in bom_rep.endpoints)
        assert bom_rep.meta.get("resource_files_read_failed", 0) == 0

    # P2-5: Unlinked Frameworks/FridaGadget.dylib in native_libs does NOT fire IOS-DYLIB-INJECTION when macho.dylibs is omitted.
    ctx_unlinked = SnapshotContext(
        package_name="com.synthetic.ul", manifest_xml="", platform="ios",
        config=AnalysisConfig(online=False), apk_path="", extra_dex_paths=[],
        jadx_cache_root=None, jadx_baseline_index=None, permissions=[],
        components=ComponentSet(), dex_strings=(), records=(), file_list=[],
        native_libs=["Payload/U.app/Frameworks/FridaGadget.dylib"], certificates=[],
        files={IOS_BUNDLE_META_KEY: json.dumps({
            "platform": "ios", "input_kind": "ios_ipa", "bundle_id": "com.synthetic.ul",
            "omitted_keys": ["macho.dylibs"],
            "macho_dylib_count": 0,
            "macho_suspicious_dylibs": [],
            "macho": {"architectures": ["arm64"], "is_encrypted": False, "dylibs": []},
        }).encode("utf-8")},
        dex_available=False,
    )
    ul_res = IosBundleAnalyzer().analyze(ctx_unlinked)
    assert not any(f.id == "IOS-DYLIB-INJECTION" for f in ul_res.findings)
    assert ul_res.meta["ios_bundle"]["dylib_count"] == 0
    assert visibility._native_visibility(ul_res.meta)[0] == visibility.VIS_PARTIAL

    # P2-6: Flutter iOS stage rejects evidence whose member does not match the selected IPA framework member.
    apk_sha = "1" * 64
    lib_sha = "2" * 64
    fl_ctx = SnapshotContext(
        package_name="com.synthetic.fl", manifest_xml="", platform="ios",
        config=AnalysisConfig(online=False), apk_path=str(tmp_path / "dummy.ipa"), extra_dex_paths=[],
        jadx_cache_root=None, jadx_baseline_index=None, permissions=[],
        components=ComponentSet(), dex_strings=(), records=(),
        file_list=[
            "Payload/A.app/Frameworks/App.framework/App",
            "Payload/A.app/Frameworks/Flutter.framework/Flutter",
        ],
        native_libs=[], certificates=[],
        files={IOS_BUNDLE_META_KEY: json.dumps({"app_root": "Payload/A.app/"}).encode("utf-8")},
        dex_available=False, sample_sha256=apk_sha,
    )
    bad_ep = Endpoint(
        value="https://fl.synthetic.test/x", kind="url",
        evidences=[Evidence(
            source="derived-native",
            location="Payload/B.app/Frameworks/App.framework/App@0x10#str0:ascii+c0",
            snippet="s", reachability="unknown",
            provenance={"mode": "aot_static_only", "basis": "heuristic_static", "runtime_observed": False, "apk_sha256": apk_sha, "binary_sha256": lib_sha},
            locator={"member": "Payload/B.app/Frameworks/App.framework/App", "string_index": 0, "elf_offset": 16, "encoding": "ascii", "char_offset": 0},
        )],
    )
    fake_plugin = type("P", (), {
        "name": "flutter",
        "run_static": lambda _self, req: {
            "metadata": {
                "schema_version": "fxapk-flutter/1", "status": "partial", "mode": "aot_static_only",
                "reason": "toolchain_not_configured_aot_static_fallback", "runtime_observed": False,
                "source": {"apk_sha256": apk_sha, "libapp": {"member": req.get("expected_app_member"), "sha256": lib_sha}},
                "aot_static": {"available": True, "status": "partial", "reason": "ios_isolate_heuristic_scan"},
            },
            "endpoints": [bad_ep],
        },
    })()
    monkeypatch.setattr(flutter_analysis, "discover_plugins", lambda _names: ([fake_plugin], []))
    fl_state = type("S", (), {
        "platform": "ios", "config": AnalysisConfig(online=False, flutter="auto"),
        "ctx": fl_ctx, "meta": {}, "analyzer_status": [], "endpoints": [],
    })()
    flutter_analysis.run_flutter_stage(fl_state)
    monkeypatch.undo()
    assert fl_state.meta["flutter_analysis"]["status"] == "failed"
    assert fl_state.meta["flutter_analysis"]["reason"] == "invalid_endpoint_provenance"
    assert fl_state.endpoints == []

    # P2-7 & P2-8: DNSProtocol=TLS selects ServerName (not conflicting ServerURL); Profile Service without UDID avoids UDID claim.
    mc_r13 = tmp_path / "r13.mobileconfig"
    mc_r13.write_bytes(plistlib.dumps({
        "PayloadType": "Configuration",
        "PayloadIdentifier": "com.synthetic.r13",
        "PayloadContent": [
            {
                "PayloadType": "com.apple.dnsSettings.managed",
                "PayloadIdentifier": "d_tls",
                "DNSSettings": {
                    "DNSProtocol": "TLS",
                    "ServerName": "dot.synthetic.test",
                    "ServerURL": "https://wrong-doh.synthetic.test/dns-query",
                },
            },
            {
                "PayloadType": "Profile Service",
                "PayloadIdentifier": "ota_no_udid",
                "URL": "https://ota-noudid.synthetic.test/enroll",
                "DeviceAttributes": ["PRODUCT", "VERSION"],
            },
            {
                "PayloadType": "Profile Service",
                "PayloadIdentifier": "ota_udid",
                "URL": "https://ota-udid.synthetic.test/enroll",
                "DeviceAttributes": ["UDID", "VERSION"],
            },
        ],
    }))
    r13_rep = pipeline.run(load_ios_sample(mc_r13, AnalysisConfig(online=False), "ios_profile"), AnalysisConfig(online=False))
    dns_f = next(f for f in r13_rep.findings if f.id == "IOS-MOBILECONFIG-ENCRYPTED-DNS")
    assert "目标=dot.synthetic.test" in dns_f.description
    assert not any("wrong-doh.synthetic.test" in e.value for e in r13_rep.endpoints)
    assert any(e.value == "dot.synthetic.test" for e in r13_rep.endpoints)
    ota_fs = [f for f in r13_rep.findings if f.id == "IOS-MOBILECONFIG-OTA-ENROLL"]
    f_no_udid = next(f for f in ota_fs if "ota-noudid.synthetic.test" in f.description)
    f_udid = next(f for f in ota_fs if "ota-udid.synthetic.test" in f.description)
    assert "UDID" not in f_no_udid.title and "未声明 UDID" in f_no_udid.description
    assert "UDID" in f_udid.title
    ld_no_udid = next(ld for ld in r13_rep.leads if ld.value == "https://ota-noudid.synthetic.test/enroll")
    assert all("UDID" not in item for item in ld_no_udid.evidence_to_obtain)


def test_non_android_evidence_lookup_scans_once_per_text_and_stops_at_budget(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """非 Android 证据来源回查：相同文本只扫一遍采样记录；子串扫描有预算上限，用尽后按兜底来源标注，精确匹配不受影响。"""
    import logging

    from fxapk.core import pipeline
    from fxapk.core.models import AnalyzerResult, Endpoint, Evidence
    from fxapk.core.observations import DexStringRecord

    class _CountingStr(str):
        checks = 0

        def __contains__(self, item: object) -> bool:
            type(self).checks += 1
            return super().__contains__(item)  # type: ignore[arg-type]

    def _record(index: int) -> DexStringRecord:
        if index % 2:
            member = f"Payload/A.app/p{index}.plist"
            return DexStringRecord(
                _CountingStr(f"https://h{index}.synthetic.test/path/{index}"),
                provenance={"source": "plist", "member": member},
                locator={"member": member, "plist_path": "$/Url"},
            )
        return DexStringRecord(
            _CountingStr(f"https://h{index}.synthetic.test/path/{index}"),
            provenance={"source": "macho", "member": "Payload/A.app/A"},
            locator={"member": "Payload/A.app/A", "section": "__cstring"},
        )

    records = tuple(_record(index) for index in range(10))
    ctx = _ctx_with_ios_bundle({"input_kind": "ios_ipa"}, records=records)

    def _result(snippets: list[str]) -> AnalyzerResult:
        return AnalyzerResult(analyzer="dummy", endpoints=[
            Endpoint(value=f"e{position}.synthetic.test", kind="domain", evidences=[
                Evidence(source="dex", location="dex_strings", snippet=snippet),
            ])
            for position, snippet in enumerate(snippets)
        ])

    assert pipeline._NON_ANDROID_LOOKUP_SCAN_BUDGET == 40_000_000

    # 1. 六条证据的片段相同（都是记录 3 的子串）：只扫一遍 10 条采样记录，六条都拿到精确出处。
    repeated = _result(["h3.synthetic.test/path"] * 6)
    _CountingStr.checks = 0
    pipeline._normalize_non_android_evidence(repeated, ctx)
    assert _CountingStr.checks == len(records)
    assert [(ep.evidences[0].source, ep.evidences[0].location) for ep in repeated.endpoints] == [
        ("resource", "Payload/A.app/p3.plist#$/Url")
    ] * 6

    # 2. 预算只够扫两遍：前两个不同片段拿到精确出处，其后的按兜底来源标注并记一条告警；
    #    与记录完全相同的片段走精确匹配，不占预算。
    monkeypatch.setattr(pipeline, "_NON_ANDROID_LOOKUP_SCAN_BUDGET", 2 * len(records) + 5)
    bounded = _result([
        "h1.synthetic.test/path",
        "h4.synthetic.test/path",
        "h5.synthetic.test/path",
        "h6.synthetic.test/path",
        "https://h7.synthetic.test/path/7",
    ])
    _CountingStr.checks = 0
    with caplog.at_level(logging.WARNING, logger=pipeline.logger.name):
        pipeline._normalize_non_android_evidence(bounded, ctx)
    assert _CountingStr.checks == 2 * len(records)
    assert [(ep.evidences[0].source, ep.evidences[0].location) for ep in bounded.endpoints] == [
        ("resource", "Payload/A.app/p1.plist#$/Url"),
        ("native", "Payload/A.app/A#__cstring"),
        ("static", "unresolved_static_strings"),
        ("static", "unresolved_static_strings"),
        ("resource", "Payload/A.app/p7.plist#$/Url"),
    ]
    assert sum("回查达到上限" in record.getMessage() for record in caplog.records) == 1
