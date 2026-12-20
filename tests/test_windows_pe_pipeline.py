"""End-to-end tests for Windows PE, .NET, Electron ASAR, and PyInstaller loader + pipeline."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from fxapk.analyzers import _common
from fxapk.analyzers.windows_pe import WindowsPeAnalyzer
from fxapk.core import ios_loader, pipeline, visibility, windows_loader
from fxapk.core.models import AnalysisConfig, ComponentSet, LeadCategory
from fxapk.core.observations import DexStringRecord
from fxapk.core.sample_intake import (
    KIND_WINDOWS_DIR,
    KIND_WINDOWS_MSI,
    KIND_WINDOWS_PE,
    KIND_WINDOWS_ZIP,
)
from fxapk.core.apk import ApkParseError
from fxapk.core.snapshot import SnapshotContext
from fxapk.report.digest import build_digest
from fxapk.report.html import render_to_string
from tests.test_asar_pyinstaller import valid_asar, valid_overlay
from tests.test_pe_static import (
    LEAF,
    MANIFEST,
    RDATA_CHARS,
    RSRC_CHARS,
    TEXT_CHARS,
    S,
    Sec,
    add_imports,
    authenticode_cms,
    build_full_pe,
    build_pe,
    build_rsrc,
    version_blob,
    win_cert,
)


def _ctx_with_win_bundle(
    bundle: dict[str, Any],
    *,
    package_name: str = "demo",
    records: tuple[Any, ...] = (),
    file_list: list[str] | None = None,
    extra_files: dict[str, bytes] | None = None,
) -> SnapshotContext:
    files = dict(extra_files or {})
    files[windows_loader.WINDOWS_BUNDLE_META_KEY] = json.dumps(bundle, ensure_ascii=False).encode("utf-8")
    return SnapshotContext(
        package_name=package_name,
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
        records=records,
        file_list=list(file_list or []),
        native_libs=[],
        certificates=[],
        files=files,
        dex_available=bool(records),
    )


def test_windows_msi_truncated_and_zip_empty_fail_closed(tmp_path: Path) -> None:
    msi = tmp_path / "pkg.msi"
    msi.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 504)
    ctx_msi = windows_loader.load_windows_sample(msi, AnalysisConfig(online=False), KIND_WINDOWS_MSI)
    assert ctx_msi.platform == "windows"
    assert ctx_msi.apk_validation_ok is False
    rep_msi = pipeline.run(ctx_msi, AnalysisConfig(online=False))
    assert "msi_parse_incomplete" in rep_msi.meta["windows_pe"]["coverage_gaps"]
    z = tmp_path / "pkg.zip"
    z.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    with pytest.raises(ApkParseError, match="windows_zip_empty"):
        windows_loader.load_windows_sample(z, AnalysisConfig(online=False), KIND_WINDOWS_ZIP)


def test_windows_full_pe_pipeline_digest_and_html(tmp_path: Path) -> None:
    pe_path = tmp_path / "synthetic.exe"
    pe_path.write_bytes(build_full_pe())
    ctx = windows_loader.load_windows_sample(pe_path, AnalysisConfig(online=False), KIND_WINDOWS_PE)
    assert ctx.platform == "windows"
    assert windows_loader.WINDOWS_BUNDLE_META_KEY not in ctx.list_files()
    # Structurally signed CMS envelopes populate ctx.certificates() just like ios_loader.py.
    assert len(ctx.certificates()) == 1

    rep = pipeline.run(ctx, AnalysisConfig(online=False))
    wp = rep.meta["windows_pe"]
    assert wp["is_64"] is True
    assert wp["is_signed"] is True
    assert wp["authenticode_status"] == "cms_envelope_unverified"
    assert len(wp["signer_sha256s"]) == 1
    assert rep.meta.get("cert_count") == 1
    assert wp["imphash"]
    assert wp["requested_execution_level"] == "requireAdministrator"
    assert wp["version_info"]["OriginalFilename"] == "synthetic.exe"
    assert wp["pdb_paths"]

    # Local report keeps PDB paths unredacted; zero 'dex' source evidences on Windows.
    fids = {f.id for f in rep.findings}
    assert {"WIN-PDB-BUILD-PATH", "WIN-ELEVATION-REQUIRE-ADMIN"} <= fids
    assert "WIN-FILENAME-MASQUERADE" not in fids
    assert "WIN-UNSIGNED-VENDOR-SPOOF" not in fids
    for ep in rep.endpoints:
        assert all(ev.source != "dex" for ev in ep.evidences)
    for f in rep.findings:
        assert all(ev.source != "dex" for ev in f.evidences)
    assert any(ld.category == LeadCategory.SIGNING for ld in rep.leads)
    # UniAppAnalyzer must be skipped on Windows.
    assert any(st.get("name") == "uniapp" and st.get("status") == "skipped" for st in rep.analyzer_status)

    # Full PE has unrecognized test OVERLAY bytes -> native VIS_PARTIAL.
    assert visibility._native_visibility(rep.meta)[0] == visibility.VIS_PARTIAL

    # Redacted digest masks C:\Users\<name>\ and scrubs URLs BEFORE truncating at 512/256.
    long_url_pdb = ("C:\\Users\\analyst_demo\\proj\\" + ("x" * 230)) + " https://secret_user:pw@host.synthetic.test/p?k=1"
    raw_meta = {
        "windows_pe": {
            **wp,
            "pdb_paths": [long_url_pdb, "C:/Users/bob_dev/build/app.pdb"],
            "version_info": {"Comments": ("A" * 240) + " https://v_secret:pw@host.synthetic.test/q"},
        }
    }
    dig_red = build_digest({"meta": raw_meta, "findings": [], "endpoints": [], "leads": []}, redact=True)
    dig_wp = dig_red["windows_pe"]
    assert "analyst_demo" not in dig_wp["pdb_paths"][0]
    assert "C:\\Users\\[REDACTED]\\" in dig_wp["pdb_paths"][0]
    assert "secret_user" not in dig_wp["pdb_paths"][0]
    assert len(dig_wp["pdb_paths"][0]) <= 256
    assert "bob_dev" not in dig_wp["pdb_paths"][1]
    assert "C:/Users/[REDACTED]/" in dig_wp["pdb_paths"][1]
    assert "v_secret" not in dig_wp["version_info"]["Comments"]
    assert len(dig_wp["version_info"]["Comments"]) <= 256

    # SIGNING lead uses sha256 as value and scrubs email in subject during redacted digest.
    signing_leads = [ld for ld in rep.leads if ld.category == LeadCategory.SIGNING]
    assert signing_leads and all(len(ld.value) == 64 for ld in signing_leads)
    dig_pii = build_digest({
        "meta": {
            "windows_pe": {
                **wp,
                "primary_member": "C:\\Users\\eve_local",
                "version_info": {"owner_ceo@example.com": "C:\\Users\\alice_end"},
            }
        },
        "findings": [],
        "endpoints": [],
        "leads": [{"category": "SIGNING", "value": signing_leads[0].value, "subject": "CN=Dev,emailAddress=ceo@example.com"}],
    }, redact=True)
    assert "eve_local" not in dig_pii["windows_pe"]["primary_member"]
    assert "alice_end" not in " ".join(dig_pii["windows_pe"]["version_info"].values())
    assert "ceo@example.com" not in " ".join(dig_pii["windows_pe"]["version_info"].keys())
    assert "ceo@example.com" not in str(dig_pii["leads"][0])
    # Single coherent SIGNING lead per fingerprint on Windows (no conflict with CertificateAnalyzer).
    assert len(signing_leads) == 1
    assert "无直接调证对象" not in str(signing_leads[0].where_to_request)

    # Top-level digest package field scrubs Windows user paths; valid hex imphash/sha256 survive scrub_pii.
    fp32 = "13800" + "138000" + "1234567890123456789ab"
    fp64 = "13800" + "138000" + ("a" * 53)
    dig_pkg = build_digest({
        "meta": {
            "package_name": "C:\\Users\\synthetic_build\\demo.exe",
            "windows_pe": {
                **wp,
                "imphash": fp32,
                "signer_sha256s": [fp64],
            },
        },
        "findings": [], "endpoints": [], "leads": [],
    }, redact=True)
    assert "synthetic_build" not in str(dig_pkg["package"])
    assert dig_pkg["windows_pe"]["imphash"] == fp32
    assert dig_pkg["windows_pe"]["signer_sha256s"] == [fp64]

    dig_raw = build_digest({"meta": raw_meta, "findings": [], "endpoints": [], "leads": []}, redact=False)
    assert "bob_dev" in dig_raw["windows_pe"]["pdb_paths"][1]
    assert dig_raw["windows_pe"]["version_info"]["Comments"].endswith("https://v_secre")

    html = render_to_string(rep)
    assert "Windows 样本与 PE 结构" in html
    assert wp["imphash"] in html


def test_windows_behavior_findings_and_mui_exemption(tmp_path: Path) -> None:
    rd = Sec(0x2000)
    imp_dir = add_imports(
        rd,
        [
            ("KERNEL32.dll", ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "OpenProcess"]),
            ("dbghelp.dll", ["MiniDumpWriteDump"]),
            ("advapi32.dll", ["CreateServiceW", "StartServiceW"]),
        ],
        is64=True,
    )
    ver = version_blob({
        "CompanyName": "Microsoft Corporation",
        "OriginalFilename": "notepad.exe.mui",
        "ProductVersion": "10.0.19041.1",
        "FileVersion": "10.0.19041.1",
    })
    rsrc = build_rsrc(0x3000, [(16, ver), (24, MANIFEST)])
    raw = build_pe(
        [S(b"UPX0", 0x1000, b"\x90" * 64, TEXT_CHARS), S(b".rdata", 0x2000, rd.data(), RDATA_CHARS), S(b".rsrc", 0x3000, rsrc, RSRC_CHARS)],
        dirs={1: imp_dir, 2: (0x3000, len(rsrc))},
    )
    # Matching stem (ignoring .mui) -> no masquerade; unsigned Microsoft -> vendor spoof.
    p_same = tmp_path / "notepad.exe"
    p_same.write_bytes(raw)
    rep_same = pipeline.run(windows_loader.load_windows_sample(p_same, AnalysisConfig(online=False), KIND_WINDOWS_PE), AnalysisConfig(online=False))
    fids = {f.id for f in rep_same.findings}
    assert {
        "WIN-PACKED-BINARY",
        "WIN-PROCESS-INJECTION",
        "WIN-CREDENTIAL-ACCESS",
        "WIN-PERSISTENCE-EXEC",
        "WIN-ELEVATION-REQUIRE-ADMIN",
        "WIN-UNSIGNED-VENDOR-SPOOF",
    } <= fids
    assert "WIN-FILENAME-MASQUERADE" not in fids
    assert visibility._native_visibility(rep_same.meta)[0] == visibility.VIS_OPAQUE
    # VersionInfo ProductVersion/FileVersion must not emit bare IP 10.0.19041.1 or OriginalFilename bare domain.
    assert not any(e.kind == "ip" and e.value == "10.0.19041.1" for e in rep_same.endpoints)
    assert not any(e.kind == "domain" and e.value == "notepad.exe" for e in rep_same.endpoints)

    # Renamed to totally different non-generic name -> WIN-FILENAME-MASQUERADE fires.
    p_ren = tmp_path / "invoice_viewer.exe"
    p_ren.write_bytes(raw)
    rep_ren = pipeline.run(windows_loader.load_windows_sample(p_ren, AnalysisConfig(online=False), KIND_WINDOWS_PE), AnalysisConfig(online=False))
    assert any(f.id == "WIN-FILENAME-MASQUERADE" for f in rep_ren.findings)

    # Signed PE without packer or overlay reports VIS_COMPLETE and 0 HIGH/CRITICAL when benign.
    rd_ok = Sec(0x2000)
    imp_ok = add_imports(rd_ok, [("KERNEL32.dll", ["ExitProcess"]), ("advapi32.dll", ["RegSetValueExW"])], is64=True)
    cms = authenticode_cms([LEAF])
    benign = build_pe(
        [S(b".text", 0x1000, b"\x90" * 64, TEXT_CHARS), S(b".rdata", 0x2000, rd_ok.data(), RDATA_CHARS)],
        dirs={1: imp_ok},
        win_certs=win_cert(cms),
    )
    p_ok = tmp_path / "benign.exe"
    p_ok.write_bytes(benign)
    rep_ok = pipeline.run(windows_loader.load_windows_sample(p_ok, AnalysisConfig(online=False), KIND_WINDOWS_PE), AnalysisConfig(online=False))
    assert rep_ok.meta["windows_pe"]["overlay_size"] == 0
    assert not any(f.severity.value in {"HIGH", "CRITICAL"} for f in rep_ok.findings)
    assert "WIN-PERSISTENCE-EXEC" not in {f.id for f in rep_ok.findings}
    assert visibility._native_visibility(rep_ok.meta)[0] == visibility.VIS_COMPLETE


def test_windows_electron_dir_pyinstaller_and_surrogate_bom(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Electron directory with resources/app.asar + UTF-16LE file with surrogate pair crossing byte 8190..8193.
    app_dir = tmp_path / "SynthElectron"
    (app_dir / "resources").mkdir(parents=True)
    minimal = build_pe([S(b".text", 0x1000, b"\x90" * 16, TEXT_CHARS)])
    (app_dir / "SynthElectron.exe").write_bytes(minimal)
    (app_dir / "helper.dll").write_bytes(minimal)
    (app_dir / "resources" / "app.asar").write_bytes(valid_asar())
    # 4095 ASCII chars = 8190 UTF-16LE bytes, then U+1F680 (4 bytes: 8190..8193), then URL.
    bom_text = ("a" * 4095) + "\U0001f680 https://surrogate-bom.synthetic.test/ok\n"
    (app_dir / "notes.txt").write_bytes(b"\xff\xfe" + bom_text.encode("utf-16-le"))

    dir_ctx = windows_loader.load_windows_sample(app_dir, AnalysisConfig(online=False), KIND_WINDOWS_DIR)
    assert "asar/main.js" in dir_ctx.list_files()
    assert "notes.txt" in dir_ctx.list_files()
    dir_rep = pipeline.run(dir_ctx, AnalysisConfig(online=False))
    dir_urls = {e.value for e in dir_rep.endpoints if e.kind == "url"}
    assert "https://electron-c2.synthetic.test/api" in dir_urls
    assert "https://cfg.synthetic.test/v1" in dir_urls
    assert "https://surrogate-bom.synthetic.test/ok" in dir_urls
    assert dir_rep.meta["windows_pe"]["packager"] == "electron"
    assert dir_rep.meta["windows_pe"]["secondary_pe_count"] == 1
    assert "secondary_pe_uninspected" in dir_rep.meta["windows_pe"]["coverage_gaps"]
    assert visibility._native_visibility(dir_rep.meta)[0] == visibility.VIS_PARTIAL

    # 2. Directory symlink/reparse point downgrades native and resource visibility.
    ext = tmp_path / "ext_bin"
    ext.mkdir()
    try:
        os.symlink(ext, app_dir / "bin", target_is_directory=True)
    except (OSError, NotImplementedError):
        orig_walk = ios_loader._walk_dir

        def _fake_walk(rp: Path, bnd: Any) -> Any:
            res = orig_walk(rp, bnd)
            bnd.notes["bin"] = "symlink_or_reparse_point"
            return res

        monkeypatch.setattr(ios_loader, "_walk_dir", _fake_walk)
    lnk_rep = pipeline.run(windows_loader.load_windows_sample(app_dir, AnalysisConfig(online=False), KIND_WINDOWS_DIR), AnalysisConfig(online=False))
    monkeypatch.undo()
    assert "directory_enumeration_incomplete" in lnk_rep.meta["windows_pe"]["coverage_gaps"]
    assert visibility._resource_visibility(lnk_rep.meta)[0] == visibility.VIS_PARTIAL

    # 3. PyInstaller overlay + trailing Authenticode signature.
    pyi_pe = build_pe(
        [S(b".text", 0x1000, b"\x90" * 16, TEXT_CHARS)],
        overlay=valid_overlay(),
        win_certs=win_cert(authenticode_cms([LEAF])),
    )
    pyi_path = tmp_path / "pyi_app.exe"
    pyi_path.write_bytes(pyi_pe)
    pyi_rep = pipeline.run(windows_loader.load_windows_sample(pyi_path, AnalysisConfig(online=False), KIND_WINDOWS_PE), AnalysisConfig(online=False))
    assert pyi_rep.meta["windows_pe"]["packager"] == "pyinstaller"
    pyi_urls = {e.value for e in pyi_rep.endpoints if e.kind == "url"}
    assert "https://pyi-c2.synthetic.test/beacon" in pyi_urls
    assert "https://cfg.synthetic.test/api/v1" in pyi_urls
    assert all(ev.source != "dex" for e in pyi_rep.endpoints for ev in e.evidences)


def test_windows_identifier_suppression_and_whole_pe_urls(tmp_path: Path) -> None:
    # Filename stem fallback MUST NOT suppress bare domain extraction when PE lacks verified OriginalFilename.
    stem_ctx = _ctx_with_win_bundle(
        {"input_kind": "windows_pe", "primary_member": "service.synthetic.app.exe"},
        package_name="service.synthetic.app",
        records=(
            DexStringRecord("service.synthetic.app", provenance={"source": "pe", "binary": "x.exe", "section": ".rdata"}),
            DexStringRecord("https://api.synthetic.test/orders;version=2?id=7", provenance={"source": "pe", "binary": "x.exe", "section": ".rdata"}),
            DexStringRecord("https://[2001:db8::1]:8443/v1", provenance={"source": "dotnet", "binary": "x.exe", "section": ".NET:#US"}),
        ),
    )
    assert _common.windows_known_binary_identifiers(stem_ctx) == frozenset()
    rep = pipeline.run(stem_ctx, AnalysisConfig(online=False))
    assert any(e.kind == "domain" and e.value == "service.synthetic.app" for e in rep.endpoints)
    urls = {e.value for e in rep.endpoints if e.kind == "url"}
    assert "https://api.synthetic.test/orders;version=2?id=7" in urls
    assert "https://api.synthetic.test/orders" not in urls
    assert "https://[2001:db8::1]:8443/v1" in urls

    # Unlinked packaged DLL in native_libs never triggers WIN-PROCESS-INJECTION when imports are omitted.
    omitted_ctx = _ctx_with_win_bundle({
        "input_kind": "windows_pe",
        "primary_member": "x.exe",
        "omitted_keys": ["pe.imports"],
        "pe_import_count": 0,
        "pe_suspicious_imports": [],
        "pe_mapped_section_count": 1,
        "pe": {"ok": True, "arch": "x86_64", "imports": {}},
    })
    res_om = WindowsPeAnalyzer().analyze(omitted_ctx)
    assert not any(f.id == "WIN-PROCESS-INJECTION" for f in res_om.findings)
    assert visibility._native_visibility(res_om.meta)[0] == visibility.VIS_PARTIAL

    # >512 imports per DLL still trigger WIN-PROCESS-INJECTION via unconditional pe_suspicious_imports merge.
    many_ctx = _ctx_with_win_bundle({
        "input_kind": "windows_pe",
        "primary_member": "many.exe",
        "pe_suspicious_imports": ["kernel32.dll!VirtualAllocEx", "kernel32.dll!WriteProcessMemory"],
        "pe": {"ok": True, "arch": "x86_64", "imports": {"kernel32.dll": ["Benign0"]}},
    })
    res_many = WindowsPeAnalyzer().analyze(many_ctx)
    assert any(f.id == "WIN-PROCESS-INJECTION" for f in res_many.findings)

    # Absent PE (e.g. app.asar-only Electron dir) reports not_applicable and empty primary_member.
    asar_only = tmp_path / "AsarOnly"
    asar_only.mkdir()
    (asar_only / "app.asar").write_bytes(b"NOT_AN_ASAR")
    (asar_only / "readme.txt").write_text("hello https://sidecar.synthetic.test/a\n", encoding="utf-8")
    ao_rep = pipeline.run(windows_loader.load_windows_sample(asar_only, AnalysisConfig(online=False), KIND_WINDOWS_DIR), AnalysisConfig(online=False))
    ao_wp = ao_rep.meta["windows_pe"]
    assert ao_wp["primary_member"] == ""
    assert ao_wp["is_signed"] is None
    assert ao_wp["authenticode_status"] == "not_applicable"
    assert "asar_parse_failed" in ao_wp["coverage_gaps"]
    assert visibility._resource_visibility(ao_rep.meta)[0] == visibility.VIS_PARTIAL

    # Multi-vendor CompanyName spoof cannot hijack Microsoft catalog-sign exemption.
    spoof_ctx = _ctx_with_win_bundle({
        "input_kind": "windows_pe",
        "primary_member": "notepad.exe",
        "sample_filename": "notepad.exe",
        "pe_ok": True,
        "pe_is_signed": False,
        "pe_authenticode_status": "unsigned",
        "pe": {
            "ok": True,
            "arch": "x86_64",
            "version_info": {
                "CompanyName": "Tencent Microsoft Alipay",
                "ProductName": "My Windows RAT",
                "OriginalFilename": "notepad.exe",
            },
        },
    })
    res_spoof = WindowsPeAnalyzer().analyze(spoof_ctx)
    spoof_f = [f for f in res_spoof.findings if f.id == "WIN-UNSIGNED-VENDOR-SPOOF"]
    assert len(spoof_f) == 1 and spoof_f[0].severity.value == "HIGH"

    # Non-PE extension in OriginalFilename never enters cross-record suppression; .exe does.
    non_pe_id_ctx = _ctx_with_win_bundle({"verified_original_filename": "c2.synthetic." + "com"})
    assert _common.windows_known_binary_identifiers(non_pe_id_ctx) == frozenset()
    pe_id_ctx = _ctx_with_win_bundle({"verified_original_filename": "Tool.EXE.MUI"})
    assert _common.windows_known_binary_identifiers(pe_id_ctx) == frozenset({"tool.exe.mui", "tool.exe"})

    # pyinstaller_truncated and CLR header warnings downgrade native visibility.
    assert visibility._native_visibility({
        "windows_pe": {"arch": "x86_64", "mapped_section_count": 1, "coverage_gaps": ["pyinstaller_truncated"]}
    })[0] == visibility.VIS_PARTIAL
    clr_ctx = _ctx_with_win_bundle({
        "input_kind": "windows_pe",
        "primary_member": "badclr.exe",
        "pe_ok": True,
        "pe_mapped_section_count": 1,
        "pe": {"ok": True, "arch": "x86_64", "warnings": ["dotnet_header_out_of_bounds"]},
    })
    res_clr = WindowsPeAnalyzer().analyze(clr_ctx)
    assert "pe_parse_incomplete" in res_clr.meta["windows_pe"]["coverage_gaps"]
    assert visibility._native_visibility(res_clr.meta)[0] == visibility.VIS_PARTIAL

    # Unexamined CMS does NOT emit WIN-UNSIGNED-VENDOR-SPOOF.
    unex_ctx = _ctx_with_win_bundle({
        "input_kind": "windows_pe",
        "primary_member": "big.exe",
        "pe_ok": True,
        "pe_authenticode_status": "cms_unexamined",
        "pe": {"ok": True, "arch": "x86_64", "version_info": {"CompanyName": "Microsoft Corporation"}},
    })
    res_unex = WindowsPeAnalyzer().analyze(unex_ctx)
    assert res_unex.meta["windows_pe"]["authenticode_status"] == "cms_unexamined"
    assert res_unex.meta["windows_pe"]["is_signed"] is None
    assert not any(f.id == "WIN-UNSIGNED-VENDOR-SPOOF" for f in res_unex.findings)

    # Single ASAR omission is not double-counted (asar_skipped_entries + asar_truncated).
    assert _common.windows_resource_gap_count(_ctx_with_win_bundle({"asar_skipped_entries": 1, "asar_truncated": True})) == 1

    # Word-bounded vendor-spoof check rejects incidental substrings ("Photo360 Studio", "DrawPS Design").
    for benign_co in ("Photo360 Studio", "DrawPS Design"):
        b_ctx = _ctx_with_win_bundle({
            "input_kind": "windows_pe", "primary_member": "tool.exe",
            "pe_ok": True, "pe_is_signed": False, "pe_authenticode_status": "unsigned",
            "pe": {"ok": True, "arch": "x86_64", "version_info": {"CompanyName": benign_co}},
        })
        assert not any(f.id == "WIN-UNSIGNED-VENDOR-SPOOF" for f in WindowsPeAnalyzer().analyze(b_ctx).findings)

    # Squirrel-style layout prefers app-2.1/Demo.exe over root Update.exe and discovers nested app.asar.
    sq = tmp_path / "SquirrelApp"
    (sq / "app-2.1" / "resources").mkdir(parents=True)
    minimal_pe = build_pe([S(b".text", 0x1000, b"\x90" * 16, TEXT_CHARS)])
    (sq / "Update.exe").write_bytes(minimal_pe)
    (sq / "app-2.1" / "Demo.exe").write_bytes(minimal_pe)
    (sq / "app-2.1" / "resources" / "app.asar").write_bytes(valid_asar())
    sq_rep = pipeline.run(windows_loader.load_windows_sample(sq, AnalysisConfig(online=False), KIND_WINDOWS_DIR), AnalysisConfig(online=False))
    assert sq_rep.meta["windows_pe"]["primary_member"] == "app-2.1/Demo.exe"
    assert sq_rep.meta["windows_pe"]["packager"] == "electron"


def test_codex_r8_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.analyzers.endpoints import EndpointsAnalyzer
    from fxapk.analyzers.js_bundle import JsBundleAnalyzer
    from fxapk.core.models import ADVICE_INVESTIGATE, ADVICE_REVIEW

    # Version masking suppresses JSON buildVersion (incl. prerelease) and XML/INF attrs,
    # while keeping URL query parameters intact and preserving exact lengths.
    pkg_json = '{"build":{"buildVersion":"192.0.2.41","nextVersion":"198.51.100.9-rc1","url":"https://api.synthetic.test/p?version=192.0.2.41"}}'
    masked_json = _common.mask_windows_version_text(pkg_json, kind="json")
    assert len(masked_json) == len(pkg_json)
    assert masked_json.count("192.0.2.41") == 1
    assert "198.51.100.9" not in masked_json
    assert _common.mask_windows_version_bytes(pkg_json.encode("utf-8"), kind="json") == masked_json.encode("utf-8")

    xml_cfg = '<cfg version="192.0.2.41" href="https://demo.synthetic.test/dl?version=192.0.2.9"/>'
    masked_xml = _common.mask_windows_version_text(xml_cfg, kind="xml")
    assert len(masked_xml) == len(xml_cfg)
    assert "192.0.2.41" not in masked_xml and "?version=192.0.2.9" in masked_xml

    inf_txt = "DriverVer=01/01/2026,192.0.2.41\nAppVersion=198.51.100.2\nUrl=https://demo.synthetic.test/i?version=203.0.113.5\n"
    masked_inf = _common.mask_windows_version_text(inf_txt, kind="inf")
    assert len(masked_inf) == len(inf_txt)
    assert "192.0.2.41" not in masked_inf and "198.51.100.2" not in masked_inf
    assert "?version=203.0.113.5" in masked_inf

    # EndpointsAnalyzer preserves query version in Windows .config; JsBundleAnalyzer skips
    # invalid Latin-1 JS (no fabricated "caf.synthetic.test") and decodes UTF-16LE BOM strictly.
    cfg_ctx = _ctx_with_win_bundle(
        {"input_kind": "windows_pe", "primary_member": "demo.exe"},
        file_list=["app.config", "asar/latin1.js", "asar/u16.js"],
        extra_files={
            "app.config": xml_cfg.encode("utf-8"),
            "asar/latin1.js": b'const u = "https://caf\xe9.synthetic.test/p";',
            "asar/u16.js": b"\xff\xfe" + 'const ok = "https://u16ok.synthetic.test/ok";'.encode("utf-16-le"),
        },
    )
    ep_vals = {e.value for e in EndpointsAnalyzer().analyze(cfg_ctx).endpoints}
    assert "https://demo.synthetic.test/dl?version=192.0.2.9" in ep_vals
    js_res = JsBundleAnalyzer().analyze(cfg_ctx)
    js_vals = {e.value for e in js_res.endpoints}
    assert "https://u16ok.synthetic.test/ok" in js_vals
    assert "https://caf.synthetic.test/p" not in js_vals
    assert "caf.synthetic.test" not in js_vals

    # Mixed invalid Authenticode with non-self-issued signer stays ADVICE_REVIEW (no letter).
    inv_ctx = _ctx_with_win_bundle({
        "input_kind": "windows_pe",
        "primary_member": "mixed.exe",
        "pe_ok": True,
        "pe_is_signed": False,
        "pe_authenticode_status": "cms_invalid",
        "pe": {
            "ok": True,
            "arch": "x86_64",
            "cert_details": [{
                "subject": "CN=Synthetic Publisher",
                "issuer": "CN=Synthetic Root CA",
                "sha256": "a" * 64,
                "is_self_issued": False,
            }],
        },
    })
    inv_leads = [ld for ld in WindowsPeAnalyzer().analyze(inv_ctx).leads if ld.category == LeadCategory.SIGNING]
    assert len(inv_leads) == 1 and inv_leads[0].advice == ADVICE_REVIEW
    assert inv_leads[0].confidence.value == "LOW"

    # Oversized app.asar is skipped before charging directory budget so primary .exe still loads.
    big_dir = tmp_path / "BigAsarApp"
    (big_dir / "resources").mkdir(parents=True)
    exe_bytes = build_pe([S(b".text", 0x1000, b"\x90" * 16, TEXT_CHARS)])
    (big_dir / "demo.exe").write_bytes(exe_bytes)
    (big_dir / "resources" / "app.asar").write_bytes(valid_asar())
    monkeypatch.setattr(windows_loader, "MAX_ASAR_BYTES", 100)
    monkeypatch.setattr(windows_loader, "MAX_TOTAL_DIR_BYTES", len(exe_bytes) + 32)
    bd_rep = pipeline.run(
        windows_loader.load_windows_sample(big_dir, AnalysisConfig(online=False), KIND_WINDOWS_DIR),
        AnalysisConfig(online=False),
    )
    assert bd_rep.meta["windows_pe"]["primary_member"] == "demo.exe"
    assert bd_rep.meta["windows_pe"]["arch"] == "x86_64"
    assert "asar_too_large" in bd_rep.meta["windows_pe"]["coverage_gaps"]

    # Unverified Authenticode envelope (no PE digest verification) stays ADVICE_REVIEW / LOW,
    # and invalid ASAR does not claim packager="electron".
    unver_ctx = _ctx_with_win_bundle({
        "input_kind": "windows_pe",
        "primary_member": "signed.exe",
        "pe_ok": True,
        "pe_is_signed": True,
        "pe_authenticode_status": "cms_envelope_unverified",
        "pe": {
            "ok": True,
            "arch": "x86_64",
            "cert_details": [{
                "subject": "CN=Synthetic Publisher",
                "issuer": "CN=Synthetic Root CA",
                "sha256": "b" * 64,
                "is_self_issued": False,
            }],
        },
    })
    unver_leads = [ld for ld in WindowsPeAnalyzer().analyze(unver_ctx).leads if ld.category == LeadCategory.SIGNING]
    assert len(unver_leads) == 1 and unver_leads[0].advice == ADVICE_INVESTIGATE
    assert unver_leads[0].confidence.value == "MEDIUM"

    bad_dir = tmp_path / "BadAsar"
    (bad_dir / "resources").mkdir(parents=True)
    (bad_dir / "demo.exe").write_bytes(exe_bytes)
    (bad_dir / "resources" / "app.asar").write_bytes(b"NOT_AN_ASAR_PAYLOAD")
    bad_rep = pipeline.run(
        windows_loader.load_windows_sample(bad_dir, AnalysisConfig(online=False), KIND_WINDOWS_DIR),
        AnalysisConfig(online=False),
    )
    assert bad_rep.meta["windows_pe"]["packager"] == ""

    # Bare X.509 OID literals in .NET/#US are suppressed as bare IPs, while URL hosts & UTF-8 BOM INF masking work.
    oid_ctx = _ctx_with_win_bundle(
        {"input_kind": "windows_pe", "primary_member": "lib.dll"},
        records=(
            DexStringRecord(
                value="2.5.29.14",  # leak-scan: allow standard RFC 5280 X.509 SubjectKeyIdentifier OID
                provenance={"source": "dotnet", "kind": "pe_static", "binary": "lib.dll", "section": ".NET:#US"},
                locator={"member": "lib.dll", "section": ".NET:#US"},
            ),
            DexStringRecord(
                value="https://oidhost.synthetic.test/cfg",
                provenance={"source": "dotnet", "kind": "pe_static", "binary": "lib.dll", "section": ".NET:#US"},
                locator={"member": "lib.dll", "section": ".NET:#US"},
            ),
        ),
        file_list=["driver.inf"],
        extra_files={"driver.inf": b"\xef\xbb\xbfDriverVer=01/01/2026,192.0.2.88\n"},
    )
    oid_eps = {e.value for e in EndpointsAnalyzer().analyze(oid_ctx).endpoints}
    assert "2.5.29.14" not in oid_eps  # leak-scan: allow standard RFC 5280 OID assertion
    assert "https://oidhost.synthetic.test/cfg" in oid_eps

    # R11 regressions: JS identifier "electron.app" is not a bare domain (while real URL stays),
    # iOS does not select Windows-only .inf/.reg/.manifest/.env.* targets, oversized app.asar is
    # counted once in windows_dir, and PyInstaller trailing non-zero bytes flag unrecognized overlay.
    js_id_ctx = _ctx_with_win_bundle(
        {"input_kind": "windows_pe", "primary_member": "demo.exe"},
        file_list=["asar/main.js", "asar/index.html", "asar/main.ts", "standalone.js"],
        extra_files={
            "asar/main.js": b'const app = electron.app; const u = "https://real.synthetic.test/x";',
            "asar/index.html": b'<script>const app = electron.app;</script><a href="https://html.synthetic.test/a">x</a>',
            "asar/main.ts": b'export const host = "https://ts.synthetic.test/t";',
            "standalone.js": b'const host2 = "https://solo.synthetic.test/s"; const pkg = {"version":"192.0.2.77"};',
        },
    )
    js_id_eps = {e.value for e in EndpointsAnalyzer().analyze(js_id_ctx).endpoints}
    assert "electron.app" not in js_id_eps
    assert "https://real.synthetic.test/x" in js_id_eps
    assert "https://html.synthetic.test/a" in js_id_eps
    js_lit_eps = {e.value for e in JsBundleAnalyzer().analyze(js_id_ctx).endpoints}
    assert "https://ts.synthetic.test/t" in js_lit_eps
    assert "https://solo.synthetic.test/s" in js_lit_eps
    assert "electron.app" not in js_lit_eps

    ep_rules = EndpointsAnalyzer()._load_rules()
    assert not EndpointsAnalyzer()._is_resource_target("Payload/App.app/.env.production", ep_rules, is_windows=False)
    assert not EndpointsAnalyzer()._is_resource_target("Payload/App.app/setup.inf", ep_rules, is_windows=False)
    assert EndpointsAnalyzer()._is_resource_target("setup.inf", ep_rules, is_windows=True)

    assert _common.windows_resource_gap_count(_ctx_with_win_bundle({
        "input_kind": "windows_dir", "in_root_excluded_count": 1, "asar_too_large": True,
    })) == 1

    # Invalid/mixed Authenticode does not leak into generic ctx.certificates() linkage anchors.
    bad_sig_out = windows_loader._WinOut(KIND_WINDOWS_PE)
    bad_sig_pe = windows_loader.pe_static.PeParseResult(
        ok=True, is_signed=False, authenticode_status="cms_invalid",
        certificates=list(windows_loader.pe_static.parse_pe(build_full_pe()).certificates),
    )
    bad_sig_out.attach_pe(bad_sig_pe, "mixed.exe", "mixed.exe")
    assert bad_sig_out.certs == []

    # Independent excluded-member and enumeration-only gaps sum without losing either.
    assert _common.windows_resource_gap_count(_ctx_with_win_bundle({
        "input_kind": "windows_dir", "in_root_excluded_count": 1, "directory_enum_only_gap_count": 1,
    })) == 2

    # A42: 隔离会话按需回读成功的预载排除成员不再计入资源读取失败；读不出的仍计缺口。
    reclaimed_bundle = {
        "input_kind": "windows_pe", "primary_member": "demo.exe",
        "zip_excluded_count": 1, "zip_excluded_declared": ["resources/app/late.js"],
        "zip_budget_excluded_count": 1,
        "zip_budget_excluded_tokens": [windows_loader.zip_member_token("resources/app/late.js")],
    }
    reclaimed_ctx = _ctx_with_win_bundle(
        reclaimed_bundle,
        file_list=["resources/app/late.js"],
        extra_files={"resources/app/late.js": b'const lateUrl = "https://late.synthetic.test/x";'},
    )
    reclaimed_res = EndpointsAnalyzer().analyze(reclaimed_ctx)
    assert reclaimed_res.meta["resource_files_read_failed"] == 0
    assert visibility._resource_visibility(reclaimed_res.meta)[0] == visibility.VIS_COMPLETE
    assert "https://late.synthetic.test/x" in {e.value for e in reclaimed_res.endpoints}
    failed_ctx = _ctx_with_win_bundle(reclaimed_bundle, file_list=["resources/app/late.js"])
    failed_res = EndpointsAnalyzer().analyze(failed_ctx)
    assert failed_res.meta["resource_files_read_failed"] == 1

    # A42：加载阶段因 CRC/读取失败被排除的成员，即使隔离回读返回了字节，也不得冲销失败计数。
    integrity_bundle = {
        "input_kind": "windows_pe", "primary_member": "demo.exe",
        "zip_excluded_count": 1, "zip_excluded_declared": ["resources/app/crc.js"],
    }
    integrity_ctx = _ctx_with_win_bundle(
        integrity_bundle,
        file_list=["resources/app/crc.js"],
        extra_files={"resources/app/crc.js": b'const badUrl = "https://crc.synthetic.test/x";'},
    )
    integrity_res = EndpointsAnalyzer().analyze(integrity_ctx)
    assert integrity_res.meta["resource_files_read_failed"] == 1
    assert visibility._resource_visibility(integrity_res.meta)[0] != visibility.VIS_COMPLETE

    # GBK Windows scripts decode cleanly (preserving C2 URLs without Latin-1 mojibake),
    # and invalid mixed bytes still extract ASCII C2 URLs without fabricating caf.synthetic.test.
    gbk_ctx = _ctx_with_win_bundle(
        {"input_kind": "windows_pe", "primary_member": "demo.exe"},
        file_list=["asar/run.bat", "asar/mixed.txt"],
        extra_files={
            "asar/run.bat": "@echo \u6b63\u5728\u66f4\u65b0\r\ncurl https://c2gbk.synthetic.test/p.exe\r\n".encode("gbk"),
            "asar/mixed.txt": b"https://caf\xe9.synthetic.test/p\nhttps://abc.example.com\xfe.test/foo\nhttps://okascii.synthetic.test/ok\n",
        },
    )
    gbk_res = EndpointsAnalyzer().analyze(gbk_ctx)
    gbk_vals = {e.value for e in gbk_res.endpoints}
    assert "https://c2gbk.synthetic.test/p.exe" in gbk_vals
    assert "https://okascii.synthetic.test/ok" in gbk_vals
    assert "caf.synthetic.test" not in gbk_vals
    assert "abc.example.com" not in gbk_vals
    dig_sec = build_digest({"meta": {"windows_pe": {"version_info": {"PASSWORD": "synth-secret-val", "CompanyName": "Synth"}}}, "findings": [], "endpoints": [], "leads": []}, redact=True)
    assert dig_sec["windows_pe"]["version_info"]["PASSWORD"] == "[REDACTED]"
    assert dig_sec["windows_pe"]["version_info"]["CompanyName"] == "Synth"
    js_obj = 'const opts = {buildVersion: "192.0.2.89", url: "https://ok.synthetic.test/?version=192.0.2.89"}; app.version = "192.0.2.90";'
    masked_js = _common.mask_windows_version_text(js_obj, kind="js")
    assert masked_js.count("192.0.2.89") == 1 and "192.0.2.90" not in masked_js and "?version=192.0.2.89" in masked_js
    assert "192.0.2.91" not in _common.mask_windows_version_text('<add key="example_version" value="192.0.2.91"/>', kind="xml")
    xml_tag = "system." + "net"
    assert xml_tag not in _common.mask_windows_version_text(f"<configuration><{xml_tag}><settings/></{xml_tag}></configuration>", kind="xml")
    assert "192.0.2.92" not in _common.mask_windows_version_text('APP_VERSION="192.0.2.92"\n', kind="inf")


@pytest.mark.skipif(not Path(r"C:\Windows\System32\notepad.exe").is_file(), reason="Windows notepad.exe absent")
def test_windows_system_notepad_positive_control() -> None:
    candidates = [
        Path(r"C:\Windows\System32") / name for name in ("notepad.exe", "cmd.exe", "calc.exe", "msiexec.exe")
    ] + [Path(r"C:\Windows\explorer.exe")]
    for sys_pe in candidates:
        name = sys_pe.name
        if not sys_pe.is_file():
            continue
        ctx = windows_loader.load_windows_sample(sys_pe, AnalysisConfig(online=False), KIND_WINDOWS_PE)
        rep = pipeline.run(ctx, AnalysisConfig(online=False))
        wp = rep.meta["windows_pe"]
        assert wp["kind"] == KIND_WINDOWS_PE
        assert wp["mapped_section_count"] > 0
        severe = [f for f in rep.findings if f.severity.value in {"HIGH", "CRITICAL"}]
        assert not severe, f"Unexpected severe findings on {name}: {severe}"
        assert "WIN-FILENAME-MASQUERADE" not in {f.id for f in rep.findings}
        for ep in rep.endpoints:
            assert all(ev.source != "dex" for ev in ep.evidences)

def _lazy_win_ctx(
    bundle: dict[str, Any], lazy: dict[str, bytes | None], *, prefetched: dict[str, bytes] | None = None
) -> SnapshotContext:
    ctx = _ctx_with_win_bundle(
        bundle,
        file_list=[*lazy, *(prefetched or {})],
        extra_files=prefetched,
    )
    original_read = ctx.read_file
    original_declared = ctx.declared_size
    ctx.read_file = lambda path: lazy[path] if path in lazy else original_read(path)  # type: ignore[method-assign]
    ctx.declared_size = lambda path: (  # type: ignore[method-assign]
        len(blob) if (blob := lazy.get(path)) is not None else original_declared(path)
    )
    return ctx


def _budget_members(count: int) -> dict[str, bytes]:
    return {f"resources/app/m{i:05d}.js": b"var a = 1;" for i in range(count)}


def _failed_count(ctx: SnapshotContext) -> int:
    from fxapk.analyzers.endpoints import EndpointsAnalyzer

    return int(EndpointsAnalyzer().analyze(ctx).meta["resource_files_read_failed"])


def test_a42_budget_exclusions_beyond_list_cap_are_reclaimed() -> None:
    tok = windows_loader.zip_member_token
    members = _budget_members(4097)
    names = sorted(members)
    bundle = {
        "input_kind": "windows_zip", "primary_member": "demo.exe",
        "zip_excluded_count": 4097, "zip_excluded_declared": names[:4096],
        "zip_budget_excluded_count": 4097, "zip_budget_excluded_tokens": [tok(n) for n in names],
    }
    assert _failed_count(_lazy_win_ctx(bundle, members)) == 0


def test_a42_integrity_exclusion_is_never_reclaimed() -> None:
    tok = windows_loader.zip_member_token
    members = _budget_members(4097)
    names = sorted(members)
    members["resources/app/zz_crc.js"] = b"var b = 2;"
    bundle = {
        "input_kind": "windows_zip", "primary_member": "demo.exe",
        "zip_excluded_count": 4098, "zip_excluded_declared": names[:4096],
        "zip_budget_excluded_count": 4097, "zip_budget_excluded_tokens": [tok(n) for n in names],
    }
    assert _failed_count(_lazy_win_ctx(bundle, members)) == 1


def test_a42_snapshot_without_budget_index_reclaims_nothing() -> None:
    tok = windows_loader.zip_member_token
    members = {f"resources/app/n{i}.js": b"var a = 1;" for i in range(3)}
    names = sorted(members)
    base = {
        "input_kind": "windows_zip", "primary_member": "demo.exe",
        "zip_excluded_count": 3, "zip_excluded_declared": names,
    }
    assert _failed_count(_lazy_win_ctx(base, members)) == 3
    tokens_only = dict(base, zip_budget_excluded_tokens=[tok(n) for n in names])
    assert _failed_count(_lazy_win_ctx(tokens_only, members)) == 3


def test_a42_reclaim_is_capped_by_budget_count_and_ignores_unindexed_members() -> None:
    tok = windows_loader.zip_member_token
    lazy: dict[str, bytes | None] = {"resources/app/a.js": b"var a = 1;", "resources/app/b.js": b"var b = 1;"}
    prefetched = {"resources/app/p.js": b"var p = 1;"}
    bundle = {
        "input_kind": "windows_zip", "primary_member": "demo.exe",
        "zip_excluded_count": 3, "zip_excluded_declared": ["resources/app/a.js"],
        "zip_budget_excluded_count": 1, "zip_budget_excluded_tokens": [tok("resources/app/a.js")],
    }
    assert _failed_count(_lazy_win_ctx(bundle, lazy, prefetched=prefetched)) == 2

    many: dict[str, bytes | None] = {f"resources/app/c{i}.js": b"var c = 1;" for i in range(3)}
    capped = {
        "input_kind": "windows_zip", "primary_member": "demo.exe",
        "zip_excluded_count": 3, "zip_budget_excluded_count": 1,
        "zip_budget_excluded_tokens": [tok(n) for n in many],
    }
    assert _failed_count(_lazy_win_ctx(capped, many)) == 2


def test_a42_unlisted_budget_member_failing_readback_counts_once() -> None:
    from fxapk.analyzers.endpoints import EndpointsAnalyzer

    tok = windows_loader.zip_member_token
    members: dict[str, bytes | None] = dict(_budget_members(4097))
    names = sorted(members)
    bundle = {
        "input_kind": "windows_zip", "primary_member": "demo.exe",
        "zip_excluded_count": 4097, "zip_excluded_declared": names[:4096],
        "zip_budget_excluded_count": 4097, "zip_budget_excluded_tokens": [tok(n) for n in names],
    }
    unlisted_failing = dict(members)
    unlisted_failing[names[4096]] = None
    assert _failed_count(_lazy_win_ctx(bundle, unlisted_failing)) == 1

    listed_failing = dict(members)
    listed_failing[names[7]] = None
    assert _failed_count(_lazy_win_ctx(bundle, listed_failing)) == 1

    blob_path = "assets/blob.unknownext"
    assert EndpointsAnalyzer()._is_resource_target(blob_path, EndpointsAnalyzer()._load_rules(), is_windows=True)
    with_blob = dict(listed_failing)
    with_blob[blob_path] = b"opaque-bytes"
    assert _failed_count(_lazy_win_ctx(bundle, with_blob)) == 1


def test_a42_real_zip_loader_emits_complete_budget_index(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import zipfile

    from fxapk.analyzers.endpoints import EndpointsAnalyzer

    tok = windows_loader.zip_member_token
    archive = tmp_path / "many.zip"
    member_names = [f"resources/app/m{i:05d}.js" for i in range(4200)]
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("resources/app/package.json", b'{"name":"demo"}')
        for name in member_names:
            zf.writestr(name, b"var a = 1;")
    monkeypatch.setattr(windows_loader, "MAX_FILES_SNAPSHOT_BYTES", 64)
    snap = windows_loader.load_windows_sample(archive, AnalysisConfig(online=False), "windows_zip")
    try:
        index = json.loads(snap._files[windows_loader.WINDOWS_BUNDLE_META_KEY].decode("utf-8"))
        excluded = [n for n in ["resources/app/package.json", *member_names] if n not in snap._files]
        assert index["zip_budget_excluded_count"] > 4096
        assert len(index["zip_budget_excluded_tokens"]) == index["zip_budget_excluded_count"]
        assert len(index["zip_excluded_declared"]) == 4096
        assert index["zip_budget_excluded_tokens"] == sorted(tok(n) for n in excluded)
        for gone in ("zip_budget_excluded_declared", "zip_integrity_excluded_declared", "zip_integrity_excluded_count"):
            assert gone not in index
        assert "zip_other_excluded_tokens" not in index

        original_read = snap.read_file
        with zipfile.ZipFile(archive) as zf_read:
            snap.read_file = lambda path: (  # type: ignore[method-assign]
                original_read(path) if path in snap._files else zf_read.read(path)
            )
            res = EndpointsAnalyzer().analyze(snap)
        assert res.meta["resource_files_read_failed"] == 0
    finally:
        snap.close_read_session()

def test_a42_long_member_names_keep_budget_index_when_bundle_json_is_capped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import zipfile

    from fxapk.analyzers.endpoints import EndpointsAnalyzer

    tok = windows_loader.zip_member_token
    archive = tmp_path / "long_names.zip"
    member_names = [f"resources/app/{'长' * 160}{i:05d}.js" for i in range(4097)]
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("resources/app/package.json", b'{"name":"demo"}')
        for name in member_names:
            zf.writestr(name, b"var a = 1;")
    monkeypatch.setattr(windows_loader, "MAX_FILES_SNAPSHOT_BYTES", 64)
    snap = windows_loader.load_windows_sample(archive, AnalysisConfig(online=False), "windows_zip")
    try:
        index = json.loads(snap._files[windows_loader.WINDOWS_BUNDLE_META_KEY].decode("utf-8"))
        excluded = [n for n in ["resources/app/package.json", *member_names] if n not in snap._files]
        assert index["omitted_keys"] == ["member_notes"]
        assert "omitted" not in index
        assert "zip_excluded_declared" not in index
        assert index["zip_budget_excluded_count"] == len(index["zip_budget_excluded_tokens"])
        assert index["zip_budget_excluded_tokens"] == sorted(tok(n) for n in excluded)
        assert index["zip_excluded_count"] >= index["zip_budget_excluded_count"]

        original_read = snap.read_file
        with zipfile.ZipFile(archive) as zf_read:
            snap.read_file = lambda path: (  # type: ignore[method-assign]
                original_read(path) if path in snap._files else zf_read.read(path)
            )
            res = EndpointsAnalyzer().analyze(snap)
        assert res.meta["resource_files_read_failed"] == 0
    finally:
        snap.close_read_session()

def test_a42_capped_bundle_dedupes_non_budget_exclusions_by_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import struct
    import zipfile

    from fxapk.analyzers.endpoints import EndpointsAnalyzer

    tok = windows_loader.zip_member_token
    archive = tmp_path / "long_names_crc.zip"
    crc_name = "resources/app/aaa_crc.js"
    member_names = [f"resources/app/{'长' * 160}{i:05d}.js" for i in range(4097)]
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("resources/app/package.json", b'{"name":"demo"}')
        crc_info = zipfile.ZipInfo(crc_name)
        crc_info.compress_type = zipfile.ZIP_STORED
        zf.writestr(crc_info, b"var c = 3;")
        for name in member_names:
            zf.writestr(name, b"var a = 1;")
    raw = bytearray(archive.read_bytes())
    with zipfile.ZipFile(archive) as zf_probe:
        header_offset = zf_probe.getinfo(crc_name).header_offset
    name_len, extra_len = struct.unpack_from("<HH", raw, header_offset + 26)
    data_start = header_offset + 30 + name_len + extra_len
    raw[data_start] = (raw[data_start] + 1) % 256
    archive.write_bytes(bytes(raw))

    monkeypatch.setattr(windows_loader, "MAX_FILES_SNAPSHOT_BYTES", 64)
    snap = windows_loader.load_windows_sample(archive, AnalysisConfig(online=False), "windows_zip")
    try:
        index = json.loads(snap._files[windows_loader.WINDOWS_BUNDLE_META_KEY].decode("utf-8"))
        excluded = [
            n for n in ["resources/app/package.json", *member_names] if n not in snap._files
        ]
        assert index["omitted_keys"] == ["member_notes"]
        assert "omitted" not in index
        assert "zip_excluded_declared" not in index
        assert index["zip_other_excluded_tokens"] == [tok(crc_name)]
        assert index["zip_budget_excluded_count"] == len(index["zip_budget_excluded_tokens"])
        assert index["zip_budget_excluded_tokens"] == sorted(tok(n) for n in excluded)
        assert index["zip_excluded_count"] == index["zip_budget_excluded_count"] + 1

        original_read = snap.read_file
        with zipfile.ZipFile(archive) as zf_read:
            snap.read_file = lambda path: (  # type: ignore[method-assign]
                original_read(path)
                if path in snap._files
                else (None if path == crc_name else zf_read.read(path))
            )
            res = EndpointsAnalyzer().analyze(snap)
        assert res.meta["resource_files_read_failed"] == 1
    finally:
        snap.close_read_session()


def test_a42_capped_bundle_drops_name_list_before_budget_tokens() -> None:
    names = [f"resources/app/{'x' * 600}{i:05d}.js" for i in range(4096)]
    tokens = sorted(windows_loader.zip_member_token(f"resources/app/b{i}.js") for i in range(8))
    data = windows_loader._encode_bundle({
        "platform": "windows", "input_kind": "windows_zip", "zip_excluded_count": 4104,
        "zip_excluded_declared": names, "zip_budget_excluded_count": 8,
        "zip_budget_excluded_tokens": tokens,
        "zip_other_excluded_tokens": sorted(windows_loader.zip_member_token(n) for n in names),
    })
    assert len(data) <= windows_loader.MAX_BUNDLE_JSON_BYTES
    index = json.loads(data.decode("utf-8"))
    assert index["omitted_keys"] == ["*"]
    assert "zip_excluded_declared" not in index
    assert index["zip_budget_excluded_tokens"] == tokens
    assert index["zip_budget_excluded_count"] == 8
    assert index["zip_excluded_count"] == 4104
    assert index["zip_other_excluded_tokens"] == sorted(windows_loader.zip_member_token(n) for n in names)


def test_a42_readback_index_never_displaces_baseline_bundle_content() -> None:
    def summary_with_imports(dll_count: int) -> dict[str, Any]:
        names = [f"resources/app/n{i:05d}.js" for i in range(3000)]
        return {
            "platform": "windows", "input_kind": "windows_zip",
            "pe": {
                "imports": {f"lib{i:04d}.dll": ["f" * 40 for _ in range(40)] for i in range(dll_count)},
                "exports": [],
            },
            "zip_excluded_count": 3000, "zip_excluded_declared": names,
            "zip_budget_excluded_count": 3000,
            "zip_budget_excluded_tokens": sorted(windows_loader.zip_member_token(n) for n in names),
        }

    def baseline_encoding(summary: dict[str, Any]) -> bytes:
        return windows_loader._encode_bundle(
            {k: v for k, v in summary.items() if k not in windows_loader._ZIP_READBACK_INDEX_KEYS}
        )

    summary = summary_with_imports(1130)
    baseline = baseline_encoding(summary)
    assert len(baseline) <= windows_loader.MAX_BUNDLE_JSON_BYTES
    assert len(baseline) + 3000 * 35 > windows_loader.MAX_BUNDLE_JSON_BYTES
    data = windows_loader._encode_bundle(summary)
    assert len(data) <= windows_loader.MAX_BUNDLE_JSON_BYTES
    index = json.loads(data.decode("utf-8"))
    assert "omitted_keys" not in index
    assert len(index["pe"]["imports"]) == 1130
    assert "zip_excluded_declared" not in index
    assert len(index["zip_budget_excluded_tokens"]) == 3000
    assert index["zip_budget_excluded_count"] == 3000

    summary = summary_with_imports(1155)
    baseline = baseline_encoding(summary)
    data = windows_loader._encode_bundle(summary)
    assert data == baseline
    index = json.loads(data.decode("utf-8"))
    assert len(index["pe"]["imports"]) == 1155
    assert len(index["zip_excluded_declared"]) == 3000
    for key in windows_loader._ZIP_READBACK_INDEX_KEYS:
        assert key not in index


def test_a42_many_long_named_integrity_exclusions_keep_both_token_lists() -> None:
    tok = windows_loader.zip_member_token
    names = [f"resources/app/{'长' * 160}{i:05d}.js" for i in range(4096)]
    budget = [f"resources/app/zz{i:05d}.js" for i in range(1000)]
    data = windows_loader._encode_bundle({
        "platform": "windows", "input_kind": "windows_zip", "zip_excluded_count": 5096,
        "zip_excluded_declared": names, "zip_budget_excluded_count": 1000,
        "zip_budget_excluded_tokens": sorted(tok(n) for n in budget),
        "zip_other_excluded_tokens": sorted(tok(n) for n in names),
    })
    assert len(data) <= windows_loader.MAX_BUNDLE_JSON_BYTES
    index = json.loads(data.decode("utf-8"))
    assert "omitted_keys" not in index
    assert "zip_excluded_declared" not in index
    assert index["zip_budget_excluded_tokens"] == sorted(tok(n) for n in budget)
    assert index["zip_other_excluded_tokens"] == sorted(tok(n) for n in names)
    assert index["zip_budget_excluded_count"] == 1000
    assert index["zip_excluded_count"] == 5096


def test_a42_non_budget_exclusions_are_deduped_by_token_and_never_reclaimed() -> None:
    tok = windows_loader.zip_member_token
    bundle = {
        "input_kind": "windows_zip", "primary_member": "demo.exe",
        "zip_excluded_count": 3, "zip_budget_excluded_count": 1,
        "zip_budget_excluded_tokens": [tok("resources/app/a.js")],
        "zip_other_excluded_tokens": sorted([tok("resources/app/crc1.js"), tok("resources/app/crc2.js")]),
    }
    members: dict[str, bytes | None] = {
        "resources/app/a.js": b"var a = 1;",
        "resources/app/crc1.js": None,
        "resources/app/crc2.js": b"var c = 2;",
    }
    assert _failed_count(_lazy_win_ctx(bundle, members)) == 2
