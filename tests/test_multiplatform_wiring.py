"""End-to-end wiring & security regression tests for PR-1 multi-platform intake."""

from __future__ import annotations

import hashlib
import json
import struct
import zipfile
from dataclasses import asdict
from pathlib import Path

import pytest
from typer.testing import CliRunner

from fxapk import cli
from fxapk.analyzers.certificate import CertificateAnalyzer
from fxapk.analyzers.endpoints import EndpointsAnalyzer
from fxapk.analyzers.rtc_screen_share import RtcScreenShareAnalyzer
from fxapk.core import apk as apk_mod
from fxapk.core import device, pipeline, registry, sample_loader, visibility
from fxapk.core.apk import ApkParseError, load_sample
from fxapk.core.models import AnalysisConfig, CertInfo, ComponentSet
from fxapk.core.observations import DexStringRecord
from fxapk.core.parser_limits import ParserLimits
from fxapk.core.parser_worker import (
    _closed_directory_snapshot,
    _is_directory_snapshot,
    _read_request,
)
from fxapk.core.sample_intake import KIND_WINDOWS_PE
from fxapk.core.snapshot import SnapshotContext
from tests.conftest import FakeContext


def _minimal_pe() -> bytes:
    pe_bytes = bytearray(0x80)
    pe_bytes[0:2] = b"MZ"
    struct.pack_into("<I", pe_bytes, 60, 0x40)
    pe_bytes[0x40:0x44] = b"PE\x00\x00"
    return bytes(pe_bytes)


def _make_snapshot(
    *,
    platform: str,
    apk_path: str = "",
    sample_sha256: str = "a" * 64,
    files: dict[str, bytes] | None = None,
    file_list: list[str] | None = None,
    read_failures: dict[str, str] | None = None,
    main_dex_report: dict | None = None,
    dex_available: bool = False,
    records: tuple[DexStringRecord, ...] = (),
    certificates: list[CertInfo] | None = None,
) -> SnapshotContext:
    default_certs = [
        CertInfo(
            subject="CN=Synthetic Signer, O=Synthetic Corp",
            issuer="CN=Apple Worldwide Developer Relations Certification Authority",
            sha256="b" * 64,
            not_before="2025-01-01T00:00:00+00:00",
            not_after="2026-06-01T00:00:00+00:00",
            is_debug=False,
            schemes=["authenticode" if platform.strip().lower() == "windows" else "mobileprovision"],
        )
    ]
    return SnapshotContext(
        package_name="com.synthetic.demo",
        manifest_xml="",
        platform=platform,
        config=AnalysisConfig(online=False),
        apk_path=apk_path,
        extra_dex_paths=[],
        jadx_cache_root=None,
        jadx_baseline_index=None,
        permissions=[],
        components=ComponentSet(),
        dex_strings=(),
        records=records,
        file_list=list(file_list) if file_list is not None else sorted(files or {}),
        native_libs=[],
        certificates=default_certs if certificates is None else certificates,
        files=dict(files or {}),
        read_failures=read_failures,
        dex_available=dex_available,
        main_dex_report=main_dex_report,
        sample_sha256=sample_sha256,
        declared_sizes={k: len(v) for k, v in (files or {}).items()},
    )


def test_certificate_analyzer_runs_on_ios_and_windows_not_web(monkeypatch) -> None:
    monkeypatch.setattr(pipeline, "discover_analyzers", lambda: [CertificateAnalyzer()])
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [])
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())

    for platform, expected in (
        ("android", "ran"),
        ("ios", "ran"),
        ("windows", "ran"),
        ("web", "skipped"),
    ):
        report = pipeline.run(FakeContext(platform=platform), AnalysisConfig(online=False))
        status = {row["name"]: row["status"] for row in report.analyzer_status}
        assert status["certificate"] == expected


def test_certificate_apple_wwdr_no_false_positive_and_rdn_boundary() -> None:
    apple_cert = CertInfo(
        subject="CN=Apple Distribution: Synthetic Corp (TEAM000001), OU=TEAM000001, O=Synthetic Corp",
        issuer="CN=Apple Worldwide Developer Relations Certification Authority, OU=G3, O=Apple Inc.",
        sha256="c" * 64,
        not_before="2025-01-01T00:00:00+00:00",
        not_after="2025-06-01T00:00:00+00:00",  # < 365 days is valid for iOS
        is_debug=False,
        schemes=["mobileprovision"],
    )
    res_ios = CertificateAnalyzer().analyze(FakeContext(platform="ios", certificates=[apple_cert]))
    assert len(res_ios.leads) == 1
    assert res_ios.findings == []
    assert "template_review_hint" not in res_ios.meta["certificates"][0]

    # Even on Android, CN=app must not match CN=Apple... (RDN boundary anchor), while exact CN=app still hits.
    res_android_apple = CertificateAnalyzer().analyze(
        FakeContext(platform="android", certificates=[apple_cert])
    )
    assert not any(f.id.startswith("CERT-SUSPICIOUS") for f in res_android_apple.findings)

    exact_placeholder = CertInfo(
        subject="CN=app, O=Synthetic Corp",
        issuer="CN=app, O=Synthetic Corp",
        sha256="d" * 64,
        not_before="2020-01-01T00:00:00+00:00",
        not_after="2050-01-01T00:00:00+00:00",
    )
    res_android_ph = CertificateAnalyzer().analyze(
        FakeContext(platform="android", certificates=[exact_placeholder])
    )
    assert any(f.id.startswith("CERT-SUSPICIOUS") for f in res_android_ph.findings)

    # Empty RDN rule "OU=, " / "O=, " (trailing whitespace after comma) must keep matching on Android.
    empty_ou = CertInfo(
        subject="CN=Synthetic User, OU=, C=US",
        issuer="CN=Synthetic User, OU=, C=US",
        sha256="e" * 64,
        not_before="2020-01-01T00:00:00+00:00",
        not_after="2050-01-01T00:00:00+00:00",
    )
    res_empty_ou = CertificateAnalyzer().analyze(
        FakeContext(platform="android", certificates=[empty_ou])
    )
    assert any(f.id.startswith("CERT-WEAK") for f in res_empty_ou.findings)


def test_non_android_snapshot_records_missing_listed_member_and_never_opens_zip(
    tmp_path: Path,
) -> None:
    fake_exe = tmp_path / "sample.exe"
    fake_exe.write_bytes(b"MZ" + b"\x00" * 128)
    snap = _make_snapshot(
        platform="  Windows ",
        apk_path=str(fake_exe),
        files={"asar/pkg.json": b"{}"},
        file_list=["asar/pkg.json", "asar/missing.js", "asar/failed.js"],
        read_failures={"asar/failed.js": "decompression_budget"},
    )
    assert snap.read_file("asar/pkg.json") == b"{}"
    assert snap.read_file("asar/missing.js") is None
    assert snap.file_read_ledger.failure_for("asar/missing.js") == "unavailable_context"
    assert snap.read_file("asar/failed.js") is None
    assert snap.file_read_ledger.failure_for("asar/failed.js") == "decompression_budget"
    # Unlisted optional probe path returns None without recording a bogus ledger failure.
    assert snap.read_file("assets/not_listed.json") is None
    assert snap.file_read_ledger.failure_for("assets/not_listed.json") is None
    assert snap.declared_size("asar/pkg.json") == 2
    assert snap.declared_size("asar/missing.js") is None


def test_closed_directory_snapshot_enforces_sample_mode_and_mutual_exclusion() -> None:
    valid_win = _make_snapshot(
        platform="windows",
        apk_path="",
        main_dex_report={"directory_bundle": {"input_kind": "directory", "platform": "windows"}},
    )
    assert _is_directory_snapshot(valid_win) is True
    assert _closed_directory_snapshot(valid_win, sample_mode="auto") is True
    # MUST fail closed under sample_mode="apk" (cannot bypass split_bundle check!).
    assert _closed_directory_snapshot(valid_win, sample_mode="apk") is False

    # Mutual exclusion: coexisting split_bundle and directory_bundle must fail closed.
    both = _make_snapshot(
        platform="windows",
        apk_path="",
        main_dex_report={
            "split_bundle": {"input_kind": "apks"},
            "directory_bundle": {"input_kind": "directory", "platform": "windows"},
        },
    )
    assert _closed_directory_snapshot(both, sample_mode="auto") is False

    # Split bundle requires android platform.
    non_android_split = _make_snapshot(
        platform="windows",
        apk_path="",
        main_dex_report={
            "split_bundle": {"input_kind": "directory", "verified_signer_sha256": "e" * 64}
        },
    )
    assert _closed_directory_snapshot(non_android_split, sample_mode="auto") is False

    # Unexpected extra key in directory_bundle must fail closed.
    extra_key = _make_snapshot(
        platform="ios",
        apk_path="",
        main_dex_report={
            "directory_bundle": {"input_kind": "directory", "platform": "ios", "evil": True}
        },
    )
    assert _closed_directory_snapshot(extra_key, sample_mode="auto") is False


def test_parser_worker_read_request_accepts_sample_mode(tmp_path: Path) -> None:
    req_file = tmp_path / "req.json"
    req_file.write_text(
        json.dumps({
            "version": 1,
            "operation": "load",
            "path": str(tmp_path / "x.exe"),
            "config": asdict(AnalysisConfig(online=False)),
            "extra_dex": [],
            "jadx_cache_root": None,
            "jadx_baseline_index": None,
            "parser_limits": ParserLimits(
                timeout_sec=30.0,
                memory_bytes=256 * 1024 * 1024,
                max_output_bytes=16 * 1024 * 1024,
                max_stderr_bytes=64 * 1024,
            ).to_dict(),
            "sample_mode": "auto",
        }),
        encoding="utf-8",
    )
    assert _read_request(str(req_file))["sample_mode"] == "auto"

    bad_file = tmp_path / "bad.json"
    bad_data = json.loads(req_file.read_text(encoding="utf-8"))
    bad_data["sample_mode"] = "bogus"
    bad_file.write_text(json.dumps(bad_data), encoding="utf-8")
    with pytest.raises(ValueError, match="parser_invalid_request"):
        _read_request(str(bad_file))


def test_visibility_non_android_preserves_worst_gap_and_unknown_default() -> None:
    for platform in ("ios", "windows", "  Windows "):
        vis_unscanned = visibility.assess({"meta": {"platform": platform, "dex_scanned": False}})
        assert vis_unscanned["sources"]["dex"]["visibility"] == visibility.VIS_UNKNOWN
        assert "platform" in vis_unscanned["sources"]["dex"]["inputs_seen"]

        # Missing dex_scanned must not default to VIS_COMPLETE on ios/windows.
        vis_absent = visibility.assess({"meta": {"platform": platform}})
        assert vis_absent["sources"]["dex"]["visibility"] == visibility.VIS_UNKNOWN

        # Even when dex_scanned=True on ios/windows, negative Android DEX claims remain blocked (VIS_UNKNOWN).
        vis_scanned = visibility.assess({"meta": {"platform": platform, "dex_scanned": True}})
        assert vis_scanned["sources"]["dex"]["visibility"] == visibility.VIS_UNKNOWN
        assert vis_scanned["claims"]["no_sms_interception"]["eligible"] is False
        assert vis_scanned["claims"]["no_contact_harvesting"]["eligible"] is False

        # Explicit truncation must override dex_scanned=False (worst-gap monotonicity!).
        vis_trunc = visibility.assess({
            "meta": {"platform": platform, "dex_strings_truncated": True, "dex_scanned": False}
        })
        assert vis_trunc["sources"]["dex"]["visibility"] == visibility.VIS_PARTIAL


def test_detect_capabilities_skips_adb_on_non_android(monkeypatch) -> None:
    def _forbid() -> bool:
        raise AssertionError("Android device/tool probe must not run on non-Android platforms")

    monkeypatch.setattr(device, "has_device", _forbid)
    monkeypatch.setattr(registry.tools, "has_adb", _forbid)
    monkeypatch.setattr(registry.tools, "has_jadx", _forbid)

    assert registry.detect_capabilities(online=False, platform="ios") == set()
    assert registry.detect_capabilities(online=False, platform="windows") == set()
    assert registry.detect_capabilities(online=False, platform="web") == set()


def test_rtc_analyzer_never_opens_non_android_apk_path(tmp_path: Path, monkeypatch) -> None:
    fake_pe = tmp_path / "app.exe"
    fake_pe.write_bytes(_minimal_pe())
    called = False

    def _forbid(*_a, **_k):
        nonlocal called
        called = True
        raise AssertionError("verify_apk_v2_v3_signature must not run on non-Android")

    monkeypatch.setattr("fxapk.core.apk_sig_verify.verify_apk_v2_v3_signature", _forbid)
    snap = _make_snapshot(platform="windows", apk_path=str(fake_pe))
    RtcScreenShareAnalyzer().analyze(snap)
    assert called is False


def test_apple_dtd_noise_filter_is_anchored() -> None:
    analyzer = EndpointsAnalyzer()
    rules = analyzer._load_rules()
    assert analyzer._is_noise(
        "http://www.apple.com/DTDs/PropertyList-1.0.dtd",  # leak-scan: allow Apple PropertyList 标准 DTD 单测输入
        "www.apple.com",  # leak-scan: allow Apple PropertyList 标准 DTD host 单测输入
        rules,
    )
    # Lookalike host or attacker path containing the Apple DTD path must NOT be suppressed!
    assert not analyzer._is_noise(
        "https://evil-apple.synthetic.test/apple.com/DTDs/c2",  # leak-scan: allow 验证伪造路径含 apple.com DTD 不被误过滤
        "evil-apple.synthetic.test",
        rules,
    )
    assert not analyzer._is_noise(
        "https://c2.synthetic.test/schemas.microsoft.com/SMI/payload",  # leak-scan: allow 验证伪造路径含 microsoft SMI 不被误过滤
        "c2.synthetic.test",
        rules,
    )


def test_cli_analyze_routes_windows_without_adb_and_reports_unavailable_backend(
    tmp_path: Path, monkeypatch,
) -> None:
    for var in (
        "FXAPK_PARSER_TIMEOUT_SEC",
        "FXAPK_PARSER_MEMORY_MB",
        "FXAPK_PARSER_MAX_OUTPUT_MB",
        "FXAPK_PARSER_OUTPUT_MB",
        "FXAPK_PARSER_MAX_STDERR_KB",
        "FXAPK_NO_DEVICE_PROBE",
    ):
        monkeypatch.delenv(var, raising=False)

    def _forbid_adb() -> bool:
        raise AssertionError("ADB must never be probed during Windows/iOS analysis")

    monkeypatch.setattr(device, "has_device", _forbid_adb)
    monkeypatch.setattr(registry.tools, "has_adb", _forbid_adb)
    monkeypatch.setattr(registry.tools, "has_jadx", _forbid_adb)

    pe_bytes = _minimal_pe()
    pe_path = tmp_path / "demo.exe"
    pe_path.write_bytes(pe_bytes)
    digest = hashlib.sha256(pe_bytes).hexdigest()

    from fxapk.core.sample_intake import KIND_WINDOWS_MSI

    msi_path = tmp_path / "demo.msi"
    msi_path.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 504)
    runner = CliRunner()
    # Without override (and before PR-4), CLI emits distinct backend-unavailable message naming windows_msi.
    res_unavail = runner.invoke(
        cli.app, ["analyze", str(msi_path), "--offline", "--no-companion", "--out", str(tmp_path / "out_u")]
    )
    assert res_unavail.exit_code == 2
    assert "windows_msi" in res_unavail.output
    assert "尚未启用" in res_unavail.output

    # iOS IPA backend is enabled in PR-2 and completes without probing ADB.
    ipa_path = tmp_path / "demo.ipa"
    with zipfile.ZipFile(ipa_path, "w") as zf:
        zf.writestr("Payload/Demo.app/Info.plist", b"<plist version='1.0'><dict/></plist>")
    ipa_out = tmp_path / "out_i"
    res_ipa = runner.invoke(
        cli.app, ["analyze", str(ipa_path), "--offline", "--no-companion", "--out", str(ipa_out)]
    )
    assert res_ipa.exit_code == 0, res_ipa.output
    assert any(ipa_out.glob("*.json"))

    def _fake_win_loader(path: Path, config: AnalysisConfig, kind: str) -> SnapshotContext:
        assert kind == KIND_WINDOWS_PE
        return _make_snapshot(
            platform="windows",
            apk_path=str(path),
            sample_sha256=digest,
            files={"asar/config.json": b'{"api":"https://api.synthetic.test/v1/ping"}'},
            dex_available=True,
            records=(DexStringRecord("https://c2.synthetic.test/beacon"),),
        )

    # Under parser limits without override, isolated worker reports sample_backend_unavailable cleanly.
    monkeypatch.setenv("FXAPK_PARSER_TIMEOUT_SEC", "30")
    monkeypatch.setenv("FXAPK_PARSER_MEMORY_MB", "512")
    monkeypatch.setitem(sample_loader._TEST_LOADERS, KIND_WINDOWS_PE, _fake_win_loader)
    assert sample_loader.has_test_loader_overrides() is True
    with pytest.raises(ApkParseError, match="not supported when parser limits"):
        apk_mod.load_sample(str(pe_path), AnalysisConfig(online=False))
    monkeypatch.delitem(sample_loader._TEST_LOADERS, KIND_WINDOWS_PE)
    if __import__("sys").platform != "darwin":
        with pytest.raises(sample_loader.SampleBackendUnavailableError) as exc_info:
            apk_mod.load_sample(str(msi_path), AnalysisConfig(online=False))
        assert exc_info.value.sample_kind == KIND_WINDOWS_MSI
        assert exc_info.value.parser_receipt is not None
        assert exc_info.value.parser_receipt["reason"] == "sample_backend_unavailable"
    monkeypatch.delenv("FXAPK_PARSER_TIMEOUT_SEC")
    monkeypatch.delenv("FXAPK_PARSER_MEMORY_MB")
    monkeypatch.setitem(sample_loader._TEST_LOADERS, KIND_WINDOWS_PE, _fake_win_loader)

    # --dynamic and --extra-dex (even nonexistent path) rejected on non-Android with exit code 2.
    res_dyn = runner.invoke(
        cli.app,
        ["analyze", str(pe_path), "--offline", "--dynamic", "--no-companion", "--out", str(tmp_path / "out_dyn")],
    )
    assert res_dyn.exit_code == 2
    assert "--dynamic" in res_dyn.output

    res_dex = runner.invoke(
        cli.app,
        ["analyze", str(pe_path), "--offline", "--extra-dex", "missing.dex", "--no-companion", "--out", str(tmp_path / "out_dex")],
    )
    assert res_dex.exit_code == 2

    # Normal offline analyze succeeds via load_sample without touching ADB!
    out_dir = tmp_path / "out_ok"
    res_ok = runner.invoke(
        cli.app,
        ["analyze", str(pe_path), "--offline", "--no-companion", "--fmt", "json", "--out", str(out_dir)],
    )
    assert res_ok.exit_code == 0, res_ok.output
    assert "平台：windows" in res_ok.output
    payload = next(out_dir.glob("*.json")).read_text(encoding="utf-8")
    assert "c2.synthetic.test" in payload
    assert "api.synthetic.test" in payload
    assert "b" * 64 in payload
    assert "CERT-SUSPICIOUS" not in payload
    assert load_sample(str(pe_path), AnalysisConfig(online=False)).platform == "windows"


def test_pr1_r2_cms_version_and_bom_profile_and_dir_cap(tmp_path: Path, monkeypatch) -> None:
    from fxapk.core import cms_pkcs7, sample_intake

    # Empty INTEGER SignedData.version and non-minimal 0x00 0x01 must be rejected.
    bad_empty_ver = b"\x30\x09\x02\x00\x31\x00\x30\x03\x06\x01\x2a"
    assert not cms_pkcs7.parse_cms_signed_data(bad_empty_ver, scheme="cms").ok
    bad_nonmin_ver = b"\x30\x0b\x02\x02\x00\x01\x31\x00\x30\x03\x06\x01\x2a"
    assert not cms_pkcs7.parse_cms_signed_data(bad_nonmin_ver, scheme="cms").ok

    # UTF-8 BOM-prefixed XML .mobileconfig must be detected as ios_profile.
    bom_mc = tmp_path / "bom.mobileconfig"
    bom_mc.write_bytes(
        b'\xef\xbb\xbf<?xml version="1.0" encoding="UTF-8"?>'
        b"<plist version=\"1.0\"><dict><key>PayloadType</key><string>Configuration</string>"
        b"<key>PayloadUUID</key><string>00000000-0000-0000-0000-000000000001</string></dict></plist>"
    )
    assert sample_intake.detect_sample_kind(bom_mc) == sample_intake.KIND_IOS_PROFILE

    # Truncated directory scan falls back to apk_split_dir rather than misrouting to windows_dir.
    cap_dir = tmp_path / "capped"
    cap_dir.mkdir()
    (cap_dir / "helper.exe").write_bytes(b"x")
    (cap_dir / "a.txt").write_bytes(b"x")
    (cap_dir / "b.txt").write_bytes(b"x")
    monkeypatch.setattr(sample_intake, "MAX_DIR_SCAN_ENTRIES", 2)
    assert sample_intake.detect_sample_kind(cap_dir) == sample_intake.KIND_APK_SPLIT_DIR


def test_pr1_r3_zip_budget_eocd_doctype_utf16_visibility_x509(
    tmp_path: Path, monkeypatch
) -> None:
    import io
    import zipfile

    import pytest

    from fxapk.analyzers.endpoints import EndpointsAnalyzer
    from fxapk.core import closure, cms_pkcs7, sample_intake, visibility
    from fxapk.core.models import AnalysisConfig, ComponentSet
    from fxapk.core.snapshot import SnapshotContext

    # 1. Valid IPA whose comment ends with a fake empty EOCD still routes to ios_ipa.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("Payload/Demo.app/Info.plist", b"<plist version=\"1.0\"><dict/></plist>")
        zf.writestr("Payload/Demo.app/Demo", b"\xcf\xfa\xed\xfe")
        zf.comment = b"note" + b"PK\x05\x06" + b"\x00" * 18
    ipa_path = tmp_path / "comment_eocd.ipa"
    ipa_path.write_bytes(buf.getvalue())
    assert sample_intake.detect_sample_kind(ipa_path) == sample_intake.KIND_IOS_IPA

    # 2. Over-budget structurally valid ZIP is rejected instead of routed to android_apk.
    monkeypatch.setattr(sample_intake, "MAX_ZIP_FILE_BYTES", len(buf.getvalue()) - 1)
    with pytest.raises(ValueError, match="zip_size_limit_exceeded"):
        sample_intake.detect_sample_kind(ipa_path)
    monkeypatch.setattr(sample_intake, "MAX_ZIP_FILE_BYTES", 2 * 1024 * 1024 * 1024)
    monkeypatch.setattr(sample_intake, "MAX_ZIP_ENTRIES", 1)
    with pytest.raises(ValueError, match="zip_entries_limit_exceeded"):
        sample_intake.detect_sample_kind(ipa_path)
    monkeypatch.setattr(sample_intake, "MAX_ZIP_ENTRIES", 100_000)
    monkeypatch.setattr(sample_intake, "MAX_ZIP_CD_BYTES", 10)
    with pytest.raises(ValueError, match="zip_cd_size_limit_exceeded"):
        sample_intake.detect_sample_kind(ipa_path)
    monkeypatch.setattr(sample_intake, "MAX_ZIP_CD_BYTES", 32 * 1024 * 1024)

    # 3. XML profile with leading whitespace and DOCTYPE (no <?xml) parses with explicit FMT_XML.
    doctype_mc = tmp_path / "doctype.mobileconfig"
    doctype_mc.write_bytes(
        b"\n  <!DOCTYPE plist><plist version=\"1.0\"><dict>"
        b"<key>PayloadType</key><string>Configuration</string>"
        b"<key>PayloadUUID</key><string>00000000-0000-0000-0000-000000000002</string>"
        b"</dict></plist>"
    )
    assert sample_intake.detect_sample_kind(doctype_mc) == sample_intake.KIND_IOS_PROFILE

    # 4. platform-only metadata does not fabricate visibility snapshot; explicit deobf gap stays partial.
    legacy: dict[str, object] = {"platform": "android"}
    closure.refresh_visibility_snapshot(legacy)
    assert "visibility" not in legacy
    assert visibility.input_keys_seen({"platform": "android"}, "dex", receipt=True) == ("platform",)
    assessed = visibility.assess({
        "meta": {
            "platform": "ios",
            "dex_scanned": False,
            "dex_decode_visibility": {"deobf_budget_exhausted": True},
        }
    })
    assert assessed["sources"]["dex"]["visibility"] == visibility.VIS_PARTIAL

    # 5. BOM-marked UTF-16LE PowerShell script extracts URLs with decoded-text-codepoint locator,
    #    and malformed truncated UTF-16LE counts as resource_files_read_failed instead of scanned.
    ps1_text = "$u = 'https://ps1.synthetic.test/drop'\r\n"
    ctx = SnapshotContext(
        package_name="demo",
        manifest_xml="",
        platform="windows",
        config=AnalysisConfig(online=False),
        apk_path="",
        extra_dex_paths=[],
        jadx_cache_root=None,
        jadx_baseline_index=None,
        permissions=[],
        components=ComponentSet(),
        dex_strings=(),
        file_list=["run.ps1", "broken.ps1"],
        native_libs=[],
        certificates=[],
        files={
            "run.ps1": b"\xff\xfe" + ps1_text.encode("utf-16-le"),
            "broken.ps1": b"\xff\xfeA",
        },
        dex_available=False,
    )
    res = EndpointsAnalyzer().analyze(ctx)
    assert any(ep.value == "https://ps1.synthetic.test/drop" for ep in res.endpoints)
    assert res.meta["resource_files_scanned"] == 1
    assert res.meta["resource_files_read_failed"] == 1
    url_ep = next(ep for ep in res.endpoints if ep.value == "https://ps1.synthetic.test/drop")
    assert url_ep.evidences[0].locator["offset_unit"] == "decoded-text-codepoint"
    assert url_ep.evidences[0].locator["char_offset"] == ps1_text.index("https://")

    # 6. Stdlib X.509 parser accepts v1-v3 (0..2) and rejects unsupported version values (-1, 3, 4).
    def _tlv(tag: int, body: bytes) -> bytes:
        n = len(body)
        if n < 128:
            return bytes([tag, n]) + body
        ln = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([tag, 0x80 | len(ln)]) + ln + body

    alg = _tlv(0x30, _tlv(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"))
    name = _tlv(0x30, _tlv(0x31, _tlv(0x30, _tlv(0x06, b"\x55\x04\x03") + _tlv(0x0C, b"demo"))))
    validity = _tlv(0x30, _tlv(0x17, b"260101000000Z") + _tlv(0x17, b"270101000000Z"))
    spki = _tlv(0x30, alg + _tlv(0x03, b"\x00\x01\x02"))
    for ver_bytes, ok in ((b"\x00", True), (b"\x01", True), (b"\x02", True), (b"\xff", False), (b"\x03", False), (b"\x04", False)):
        tbs = _tlv(
            0x30,
            _tlv(0xA0, _tlv(0x02, ver_bytes)) + _tlv(0x02, b"\x01") + alg + name + validity + name + spki,
        )
        cert_der = _tlv(0x30, tbs + alg + _tlv(0x03, b"\x00\x05"))
        assert (cms_pkcs7.parse_x509_der_stdlib(cert_der, scheme="cms") is not None) is ok


def test_pr1_r4_chunk_boundary_visibility_cms_bom_and_prologue(
    tmp_path: Path, monkeypatch
) -> None:
    from fxapk.analyzers import _common, endpoints as ep_mod
    from fxapk.core import closure, cms_pkcs7, sample_intake, visibility
    from fxapk.core.models import AnalysisConfig, ComponentSet
    from fxapk.core.snapshot import SnapshotContext

    # 1. UTF-16LE & Latin-1 chunked scan never emits truncated URLs/domains at chunk boundary.
    monkeypatch.setattr(ep_mod, "_CHUNK_THRESHOLD_BYTES", 128)
    monkeypatch.setattr(ep_mod, "_SCAN_CHUNK_BYTES", 128)
    monkeypatch.setattr(ep_mod, "_SCAN_OVERLAP_BYTES", 80)
    full_url = "https://sub.synthetic.test.real.synthetic.test/v1"
    cut_prefix = "https://sub.synthetic.test"
    # UTF-16LE: 128-byte chunk holds 64 code units; place cut_prefix right at index 64.
    pad_u16 = " " * (64 - len(cut_prefix))
    u16_text = pad_u16 + full_url + " " * 40
    # Latin-1: 128-byte chunk holds 128 bytes; place cut_prefix right at byte 128.
    pad_l1 = " " * (128 - len(cut_prefix))
    l1_text = pad_l1 + full_url + " " * 80
    ctx = SnapshotContext(
        package_name="demo",
        manifest_xml="",
        platform="windows",
        config=AnalysisConfig(online=False),
        apk_path="",
        extra_dex_paths=[],
        jadx_cache_root=None,
        jadx_baseline_index=None,
        permissions=[],
        components=ComponentSet(),
        dex_strings=(),
        file_list=["big_u16.ps1", "big_l1.ps1"],
        native_libs=[],
        certificates=[],
        files={
            "big_u16.ps1": b"\xff\xfe" + u16_text.encode("utf-16-le"),
            "big_l1.ps1": l1_text.encode("latin-1"),
        },
        dex_available=False,
    )
    res = ep_mod.EndpointsAnalyzer().analyze(ctx)
    vals = {ep.value for ep in res.endpoints}
    assert vals == {full_url, "sub.synthetic.test.real.synthetic.test"}
    assert res.meta["resource_files_scanned"] == 2
    assert res.meta["resource_files_read_failed"] == 0

    # 2. Non-Android manifest & dex stay unknown even with package_name/dex_scanned=True,
    #    and stripping platform before refresh_visibility_snapshot cannot upgrade either to complete.
    saved_meta: dict[str, object] = {
        "platform": "windows",
        "package_name": "demo.exe",
        "dex_scanned": True,
    }
    closure.refresh_visibility_snapshot(saved_meta)
    vis = saved_meta["visibility"]
    assert isinstance(vis, dict)
    assert vis["sources"]["manifest"]["visibility"] == visibility.VIS_UNKNOWN
    assert vis["sources"]["dex"]["visibility"] == visibility.VIS_UNKNOWN
    saved_meta.pop("platform")
    closure.refresh_visibility_snapshot(saved_meta)
    vis2 = saved_meta["visibility"]
    assert isinstance(vis2, dict)
    assert vis2["sources"]["manifest"]["visibility"] == visibility.VIS_UNKNOWN
    assert vis2["sources"]["dex"]["visibility"] == visibility.VIS_UNKNOWN
    assert "no_sms_interception" in vis2["blocked_claims"]
    assert "no_contact_harvesting" in vis2["blocked_claims"]

    # 3. CMS SignedData rejects truncated child TLVs inside digestAlgorithms and signerInfos.
    bad_digest_alg = b"\x30\x0e\x02\x01\x01\x31\x04\x30\x05\x06\x01\x30\x03\x06\x01\x2a"
    bad_digest_alg = b"\x30" + bytes([len(bad_digest_alg) - 2]) + bad_digest_alg[2:]
    assert not cms_pkcs7.parse_cms_signed_data(bad_digest_alg, scheme="cms").ok
    bad_signer_body = b"\x02\x01\x01\x31\x00\x30\x03\x06\x01\x2a\x31\x03\x30\x05\x00"
    assert not cms_pkcs7.parse_cms_signed_data(
        b"\x30" + bytes([len(bad_signer_body)]) + bad_signer_body, scheme="cms"
    ).ok

    # 4. Shared text resource readers decode UTF-16LE BOM and report malformed UTF-16LE as read_failed.
    seen: dict[str, str] = {}
    ctx_bom = SnapshotContext(
        package_name="demo",
        manifest_xml="",
        platform="windows",
        config=AnalysisConfig(online=False),
        apk_path="",
        extra_dex_paths=[],
        jadx_cache_root=None,
        jadx_baseline_index=None,
        permissions=[],
        components=ComponentSet(),
        dex_strings=(),
        file_list=["ok.ps1", "bad.ps1"],
        native_libs=[],
        certificates=[],
        files={
            "ok.ps1": b"\xff\xfe" + "contact@synthetic.test".encode("utf-16-le"),
            "bad.ps1": b"\xff\xfeZ",
        },
        dex_available=False,
    )
    gaps = _common.scan_text_resources(
        ctx_bom, "test", lambda t, p: seen.__setitem__(p, t), max_bytes=4096, max_total_bytes=8192
    )
    assert seen == {"ok.ps1": "contact@synthetic.test"}
    assert gaps.get("read_failed") == 1
    corpus = _common.collect_text_resource_corpus(
        ctx_bom, "test", ["ok.ps1", "bad.ps1"], max_files=10, max_bytes=4096, is_text=lambda _p: True
    )
    assert corpus == [("resource", "ok.ps1", "contact@synthetic.test")]

    # 5. XML .mobileconfig with >2 KiB comment before <plist> still routes to ios_profile.
    long_mc = tmp_path / "long_prologue.mobileconfig"
    long_mc.write_bytes(
        b'<?xml version="1.0" encoding="UTF-8"?>\n<!-- ' + b"c" * 3000 + b" -->\n"
        b'<plist version="1.0"><dict>'
        b"<key>PayloadType</key><string>Configuration</string>"
        b"<key>PayloadUUID</key><string>00000000-0000-0000-0000-000000000003</string>"
        b"</dict></plist>"
    )
    assert sample_intake.detect_sample_kind(long_mc) == sample_intake.KIND_IOS_PROFILE


def test_pr1_r5_and_ci_regressions(tmp_path: Path, monkeypatch) -> None:
    from fxapk.analyzers import endpoints as ep_mod
    from fxapk.core import closure, cms_pkcs7, sample_intake, visibility
    from fxapk.core.file_read import FileReadLedger
    from fxapk.core.models import AnalysisConfig, ComponentSet
    from fxapk.core.snapshot import SnapshotContext

    # 1. SnapshotContext.__new__ without platform defaults to android; non-Android uses O(1) _file_set.
    bare = SnapshotContext.__new__(SnapshotContext)
    assert bare._is_non_android() is False
    bare_win = SnapshotContext.__new__(SnapshotContext)
    bare_win.platform = "windows"
    bare_win._files = {}
    bare_win._file_list = ["a.bin"]
    bare_win.file_read_ledger = FileReadLedger()
    assert bare_win.read_file("a.bin") is None
    assert bare_win.file_read_ledger.failure_for("a.bin") == "unavailable_context"

    # 2. Replacing platform with None/blank on a saved Windows snapshot cannot upgrade to complete.
    saved: dict[str, object] = {"platform": "windows", "package_name": "app.exe", "dex_scanned": True}
    closure.refresh_visibility_snapshot(saved)
    for blank in (None, "", "   "):
        mutated = dict(saved)
        mutated["platform"] = blank
        closure.refresh_visibility_snapshot(mutated)
        vis = mutated["visibility"]
        assert isinstance(vis, dict)
        assert vis["sources"]["manifest"]["visibility"] == visibility.VIS_UNKNOWN
        assert vis["sources"]["dex"]["visibility"] == visibility.VIS_UNKNOWN
        assert "no_sms_interception" in vis["blocked_claims"]

    # 3. Long UTF-16LE URL (> overlap) crossing chunk boundary is preserved intact via delimiter extension.
    monkeypatch.setattr(ep_mod, "_CHUNK_THRESHOLD_BYTES", 256)
    monkeypatch.setattr(ep_mod, "_SCAN_CHUNK_BYTES", 256)
    monkeypatch.setattr(ep_mod, "_SCAN_OVERLAP_BYTES", 64)
    long_url = "https://long.synthetic.test/" + ("p" * 4300)
    u16 = (" " * 40) + long_url + " end"
    ctx = SnapshotContext(
        package_name="demo",
        manifest_xml="",
        platform="windows",
        config=AnalysisConfig(online=False),
        apk_path="",
        extra_dex_paths=[],
        jadx_cache_root=None,
        jadx_baseline_index=None,
        permissions=[],
        components=ComponentSet(),
        dex_strings=(),
        file_list=["long.ps1"],
        native_libs=[],
        certificates=[],
        files={"long.ps1": b"\xff\xfe" + u16.encode("utf-16-le")},
        dex_available=False,
    )
    res = ep_mod.EndpointsAnalyzer().analyze(ctx)
    assert {ep.value for ep in res.endpoints} == {long_url, "long.synthetic.test"}

    # 4. Malformed SpcIndirectDataContent SEQUENCE eContent and X.509 extension TLV are rejected.
    bad_econtent = b"\x02\x01\x01\x31\x00\x30\x0a\x06\x01\x2a\xa0\x05\x30\x03\x02\x05\x00"
    assert not cms_pkcs7.parse_cms_signed_data(
        b"\x30" + bytes([len(bad_econtent)]) + bad_econtent, scheme="authenticode"
    ).ok

    def _tlv(tag: int, body: bytes) -> bytes:
        n = len(body)
        if n < 128:
            return bytes([tag, n]) + body
        ln = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([tag, 0x80 | len(ln)]) + ln + body

    alg = _tlv(0x30, _tlv(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"))
    name = _tlv(0x30, _tlv(0x31, _tlv(0x30, _tlv(0x06, b"\x55\x04\x03") + _tlv(0x0C, b"demo"))))
    validity = _tlv(0x30, _tlv(0x17, b"260101000000Z") + _tlv(0x17, b"270101000000Z"))
    spki = _tlv(0x30, alg + _tlv(0x03, b"\x00\x01\x02"))
    bad_ext = _tlv(0xA3, _tlv(0x30, b"\x30\x09\x06\x01"))
    tbs = _tlv(
        0x30,
        _tlv(0xA0, _tlv(0x02, b"\x02")) + _tlv(0x02, b"\x01") + alg + name + validity + name + spki + bad_ext,
    )
    assert cms_pkcs7.parse_x509_der_stdlib(_tlv(0x30, tbs + alg + _tlv(0x03, b"\x00\x05")), scheme="cms") is None

    # 5. Leading-comment unsigned XML .mobileconfig (without <?xml) routes to ios_profile.
    cmt_mc = tmp_path / "comment_first.mobileconfig"
    cmt_mc.write_bytes(
        b"<!-- managed profile -->\n<plist version=\"1.0\"><dict>"
        b"<key>PayloadType</key><string>Configuration</string>"
        b"<key>PayloadUUID</key><string>00000000-0000-0000-0000-000000000004</string>"
        b"</dict></plist>"
    )
    assert sample_intake.detect_sample_kind(cmt_mc) == sample_intake.KIND_IOS_PROFILE
