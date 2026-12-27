"""End-to-end tests for Windows MSI, portable ZIP, DLL sideloading, shortcuts, and digest redaction."""

from __future__ import annotations

import hashlib
import struct
import zipfile
from pathlib import Path
from typing import Any

import pytest

from fxapk.analyzers import _common
from fxapk.analyzers.windows_pe import WindowsPeAnalyzer
from fxapk.core import msi_ole_loader as mol
from fxapk.core import pe_static, pipeline, visibility, windows_loader
from fxapk.core.models import (
    ADVICE_INVESTIGATE,
    ADVICE_REVIEW,
    AnalysisConfig,
    ComponentSet,
    Confidence,
    LeadCategory,
    Severity,
)
from fxapk.core.observations import DexStringRecord
from fxapk.core.sample_intake import KIND_WINDOWS_DIR, KIND_WINDOWS_MSI, KIND_WINDOWS_ZIP
from fxapk.core.snapshot import SnapshotContext
from fxapk.report.digest import build_digest
from fxapk.report.html import render_to_string
from tests.test_asar_pyinstaller import valid_asar
from tests.test_macho_static import make_cert, oid, seq, tlv
from tests.test_msi_ole_loader import (
    COLUMNS,
    I2,
    I4,
    S72,
    Pool,
    build_cab,
    build_cfb,
    build_lnk,
    encode_msi_name,
    mszip_folder,
    stored_folder,
    summary_stream,
    table,
    tname,
)
from tests.test_pe_static import (
    INTER,
    LEAF,
    TEXT_CHARS,
    S,
    Sec,
    add_imports,
    authenticode_cms,
    build_pe,
    win_cert,
)


def _make_ca_issued_cert(subject_cn: str, issuer_cn: str, *, serial: int = 0x223344) -> bytes:
    subject = seq(
        tlv(0x31, seq(oid("2.5.4.10"), tlv(0x0C, b"Synthetic Corp"))),
        tlv(0x31, seq(oid("2.5.4.3"), tlv(0x0C, subject_cn.encode()))),
    )
    issuer = seq(
        tlv(0x31, seq(oid("2.5.4.10"), tlv(0x0C, b"Synthetic CA"))),
        tlv(0x31, seq(oid("2.5.4.3"), tlv(0x0C, issuer_cn.encode()))),
    )
    alg = seq(oid("1.2.840.113549.1.1.11"), tlv(0x05, b""))
    spki = seq(
        seq(oid("1.2.840.113549.1.1.1"), tlv(0x05, b"")),
        tlv(0x03, b"\x00" + seq(tlv(0x02, b"\x00" + b"\xc1" * 64), tlv(0x02, b"\x01\x00\x01"))),
    )
    tbs = seq(
        tlv(0xA0, tlv(0x02, b"\x02")), tlv(0x02, serial.to_bytes(3, "big")), alg, issuer,
        seq(tlv(0x17, b"200101000000Z"), tlv(0x18, b"20500101000000Z")), subject, spki,
    )
    return seq(tbs, alg, tlv(0x03, b"\x00" + b"\x5a" * 32))


def _make_pe(
    imports: list[tuple[str, list[str | int]]] | None = None,
    *,
    signed_certs: list[bytes] | None = None,
    signer_index: int = 0,
    is_dll: bool = False,
    strings: list[bytes] | None = None,
) -> bytes:
    rd = Sec(0x2000)
    for item in strings or [b"synthetic-pe-marker"]:
        rd.add(b"\x00" + item + b"\x00")
    dirs: dict[int, tuple[int, int]] = {}
    if imports:
        dirs[1] = add_imports(rd, imports, is64=True)
    wc = b""
    if signed_certs is not None:
        wc = win_cert(authenticode_cms(signed_certs, signer_index=signer_index))
    return build_pe(
        [S(b".text", 0x1000, b"\x48\x31\xc0\xc3", TEXT_CHARS), S(b".rdata", 0x2000, rd.data())],
        dirs=dirs,
        characteristics=0x2022 if is_dll else 0x0022,
        win_certs=wc,
    )


def _endpoint_values(rep: Any) -> set[str]:
    return {str(ep.value) for ep in rep.endpoints}


def _finding_ids(rep: Any) -> set[str]:
    return {f.id for f in rep.findings}


def test_msi_pipeline_file_table_signatures_findings_and_digest(tmp_path: Path) -> None:
    inner_pe = _make_pe(
        [("KERNEL32.dll", ["ExitProcess"])],
        strings=[b"https://inner.synthetic.test/beacon?k=1"],
    )
    lnk_bytes = build_lnk()
    url_bytes = (
        b"[InternetShortcut]\r\n"
        b"URL=https://shortcut.synthetic.test/dl?a=1&b=2\r\n"
        b"IconFile=C:\\Users\\alice_dev\\app.ico\r\n"
    )
    folder_data = inner_pe + lnk_bytes + url_bytes
    cab = build_cab(
        [mszip_folder(folder_data)],
        [
            (b"AppExe", len(inner_pe), 0, 0),
            (b"LaunchLnk", len(lnk_bytes), len(inner_pe), 0),
            (b"PortalUrl", len(url_bytes), len(inner_pe) + len(lnk_bytes), 0),
        ],
    )

    pool = Pool(codepage=65001, long_refs=False)
    cols = list(COLUMNS) + [
        ("File", 1, "File", S72),
        ("File", 2, "Component_", S72),
        ("File", 3, "FileName", 0x0DFF),
        ("File", 4, "FileSize", I4),
        ("File", 5, "Version", 0x1D48),
        ("File", 6, "Language", 0x1D14),
        ("File", 7, "Attributes", I2),
        ("File", 8, "Sequence", I2),
    ]
    props = [
        ("ProductName", "Synthetic Suite"),
        ("Manufacturer", "Synthetic Labs"),
        ("ProductVersion", "192.0.2.99"),
        ("UpdateUrl", "https://update.synthetic.test/pkg?v=1"),
        ("ApiToken", "tok_synthetic_value_999"),
    ]
    ca_rows: list[tuple[str | int | None, ...]] = [
        ("RunVbs", 6, "DropScript", "Main", None),
        ("RunCmd", 2, "Helper", "powershell.exe -nop -enc AAAA C:\\Users\\alice_dev\\x.ps1", None),
        ("SetProp", 51, "INSTALLDIR", "C:\\Program Files\\Synthetic", None),
    ]
    file_rows: list[tuple[str | int | None, ...]] = [
        ("AppExe", "Comp1", "APP~1.EXE|app.exe", len(inner_pe), "", "", 0, 1),
        ("LaunchLnk", "Comp1", "RUN~1.LNK|run.lnk", len(lnk_bytes), "", "", 0, 2),
        ("PortalUrl", "Comp1", "WEB~1.URL|portal.url", len(url_bytes), "", "", 0, 3),
    ]
    media_rows: list[tuple[str | int | None, ...]] = [
        (1, 3, "", "#disk1.cab", "", ""),
        (2, 5, "", "missing_ext.cab", "", ""),
    ]
    streams: list[tuple[str, bytes]] = [
        (tname("_Columns"), table(pool, ["str", "i2", "str", "i2"], [tuple(c) for c in cols])),
        (tname("Property"), table(pool, ["str", "str"], list(props))),
        (tname("CustomAction"), table(pool, ["str", "i2", "str", "str", "i4"], ca_rows)),
        (tname("File"), table(pool, ["str", "str", "str", "i4", "str", "str", "i2", "i2"], file_rows)),
        (tname("Media"), table(pool, ["i2", "i4", "str", "str", "str", "str"], media_rows)),
    ]
    streams = pool.streams() + streams
    ca_leaf = _make_ca_issued_cert("Synthetic Publisher", "Synthetic Root CA")
    streams.extend([
        ("\x05SummaryInformation", summary_stream("Synthetic Installer", "Author One")),
        ("\x05DigitalSignature", authenticode_cms([INTER, ca_leaf], signer_index=1)),
        (encode_msi_name("disk1.cab"), cab),
        (encode_msi_name("Binary.DropScript"), b'url = "https://vbs.synthetic.test/stage?t=9"\r\n'),
    ])

    msi_path = tmp_path / "installer.msi"
    msi_path.write_bytes(build_cfb(streams))

    ctx = windows_loader.load_windows_sample(msi_path, AnalysisConfig(online=False), KIND_WINDOWS_MSI)
    assert ctx.platform == "windows"
    assert ctx.apk_validation_ok is True
    assert len(ctx.certificates()) == 1

    # Provenance source mapping for msi / lnk / url records.
    for src in ("msi", "lnk", "url"):
        ev_src, _ = _common.record_evidence_source(DexStringRecord("x", provenance={"source": src, "member": "m"}))
        assert ev_src == "resource"

    rep = pipeline.run(ctx, AnalysisConfig(online=False))
    wp = rep.meta["windows_pe"]
    assert wp["kind"] == KIND_WINDOWS_MSI
    assert wp["primary_member"] == "AppExe"
    assert wp["msi_is_signed"] is True
    assert wp["msi_authenticode_status"] == "cms_envelope_unverified"
    assert wp["pe_authenticode_status"] == "unsigned"
    assert wp["is_signed"] is False
    assert wp["msi"]["cab_compression_types"] == ["MSZIP"]
    assert wp["msi"]["properties"]["ApiToken"] == "tok_synthetic_value_999"

    # Outer CA-signed MSI yields 1 actionable SIGNING lead; unsigned inner PE must not borrow it.
    sig_leads = [ld for ld in rep.leads if ld.category == LeadCategory.SIGNING]
    assert len(sig_leads) == 1
    assert sig_leads[0].value == hashlib.sha256(ca_leaf).hexdigest()
    assert sig_leads[0].advice == ADVICE_INVESTIGATE
    assert sig_leads[0].confidence == Confidence.MEDIUM
    assert any(ref.location == "installer.msi#msi-authenticode" for ref in sig_leads[0].source_refs)

    fids = _finding_ids(rep)
    assert {"WIN-MSI-CUSTOM-ACTION-SCRIPT", "WIN-LNK-SUSPICIOUS-LAUNCH"} <= fids
    assert "msi_external_cab_missing" in wp["coverage_gaps"]

    eps = _endpoint_values(rep)
    assert "192.0.2.99" not in eps
    assert {
        "https://inner.synthetic.test/beacon?k=1",
        "https://update.synthetic.test/pkg?v=1",
        "https://vbs.synthetic.test/stage?t=9",
        "https://shortcut.synthetic.test/dl?a=1&b=2",
    } <= eps

    # Visibility marks native and resource partial due to external CAB missing gap.
    assert visibility._native_visibility(rep.meta)[0] == visibility.VIS_PARTIAL  # pyright: ignore[reportPrivateUsage]
    assert visibility._resource_visibility(rep.meta)[0] == visibility.VIS_PARTIAL  # pyright: ignore[reportPrivateUsage]

    # Digest redacts secret MSI property and user paths; unredacted digest retains originals.
    dig_red = build_digest({"meta": rep.meta, "findings": [], "endpoints": [], "leads": []}, redact=True)
    d_msi = dig_red["windows_pe"]["msi"]
    assert d_msi["properties"]["ApiToken"] == "[REDACTED]"
    assert "tok_synthetic_value_999" not in str(dig_red)
    assert "alice_dev" not in str(dig_red)
    dig_raw = build_digest({"meta": rep.meta, "findings": [], "endpoints": [], "leads": []}, redact=False)
    assert dig_raw["windows_pe"]["msi"]["properties"]["ApiToken"] == "tok_synthetic_value_999"

    html = render_to_string(rep)
    assert "MSI 签名" in html
    assert "Synthetic Suite" in html
    assert "快捷方式" in html


def test_msi_self_issued_cert_stays_review(tmp_path: Path) -> None:
    self_cert = make_cert("Self Synthetic", serial=0x112233)
    raw = build_cfb([("\x05DigitalSignature", authenticode_cms([self_cert]))])
    msi_path = tmp_path / "self.msi"
    msi_path.write_bytes(raw)
    ctx = windows_loader.load_windows_sample(msi_path, AnalysisConfig(online=False), KIND_WINDOWS_MSI)
    rep = pipeline.run(ctx, AnalysisConfig(online=False))
    sig_leads = [ld for ld in rep.leads if ld.category == LeadCategory.SIGNING]
    assert len(sig_leads) == 1
    assert sig_leads[0].advice == ADVICE_REVIEW
    assert sig_leads[0].confidence == Confidence.LOW


def test_portable_zip_sideload_shortcuts_asar_and_gaps(tmp_path: Path) -> None:
    host_pe = _make_pe(
        [("KERNEL32.dll", ["ExitProcess"]), ("helper.dll", ["Run"]), ("big.dll", ["Init"])],
        signed_certs=[INTER, LEAF],
        signer_index=1,
    )
    unsigned_dll = _make_pe([("KERNEL32.dll", ["Sleep"])], is_dll=True)
    sys_dll = _make_pe([("KERNEL32.dll", ["Sleep"])], is_dll=True)
    asar_bytes = valid_asar()
    url_bytes = b"[InternetShortcut]\r\nURL=https://zip.synthetic.test/go?id=9\r\n"

    zpath = tmp_path / "portable.zip"
    with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("App/app.exe", host_pe)
        zf.writestr("App/helper.dll", unsigned_dll)
        zf.writestr("App/kernel32.dll", sys_dll)
        zf.writestr("App/sub/helper.dll", unsigned_dll)
        zf.writestr("App/resources/app.asar", asar_bytes)
        zf.writestr("App/launch.lnk", build_lnk())
        zf.writestr("App/web.url", url_bytes)
        zf.writestr("../escape.txt", b"nope")
        zf.writestr("App/secret.txt", b"ciphertext")

    # Python's zipfile.writestr resets flag_bits; set the encrypted bit (0x1) in LFH & CDH directly.
    zraw = bytearray(zpath.read_bytes())
    target_name = b"App/secret.txt"
    cd_pos = 0
    while True:
        cd_pos = zraw.find(b"PK\x01\x02", cd_pos)
        assert cd_pos >= 0
        nlen = struct.unpack_from("<H", zraw, cd_pos + 28)[0]
        if zraw[cd_pos + 46 : cd_pos + 46 + nlen] == target_name:
            struct.pack_into("<H", zraw, cd_pos + 8, struct.unpack_from("<H", zraw, cd_pos + 8)[0] | 0x1)
            lfh_off = struct.unpack_from("<I", zraw, cd_pos + 42)[0]
            struct.pack_into("<H", zraw, lfh_off + 6, struct.unpack_from("<H", zraw, lfh_off + 6)[0] | 0x1)
            break
        cd_pos += 4
    zpath.write_bytes(bytes(zraw))

    ctx = windows_loader.load_windows_sample(zpath, AnalysisConfig(online=False), KIND_WINDOWS_ZIP)
    assert ctx.platform == "windows"
    rep = pipeline.run(ctx, AnalysisConfig(online=False))
    wp = rep.meta["windows_pe"]
    assert wp["kind"] == KIND_WINDOWS_ZIP
    assert wp["packager"] == "electron"
    assert [d["dll"] for d in wp["sideload_candidates"]] == ["helper.dll"]
    assert wp["zip_encrypted_count"] == 1
    assert {"zip_encrypted_members", "zip_unsafe_members_excluded", "zip_members_excluded"} <= set(wp["coverage_gaps"])
    assert {"WIN-DLL-SIDELOADING-PAIR", "WIN-LNK-SUSPICIOUS-LAUNCH"} <= _finding_ids(rep)

    eps = _endpoint_values(rep)
    assert {"https://electron-c2.synthetic.test/api", "https://zip.synthetic.test/go?id=9"} <= eps

    assert visibility._native_visibility(rep.meta)[0] == visibility.VIS_PARTIAL  # pyright: ignore[reportPrivateUsage]
    assert visibility._resource_visibility(rep.meta)[0] == visibility.VIS_PARTIAL  # pyright: ignore[reportPrivateUsage]

    html = render_to_string(rep)
    assert "伴生导入 DLL" in html
    assert "加密成员" in html


def test_windows_dir_sideload_and_lnk(tmp_path: Path) -> None:
    app_dir = tmp_path / "bundle"
    app_dir.mkdir()
    host_pe = _make_pe([("proxy.dll", ["Init"])], signed_certs=[INTER, LEAF], signer_index=1)
    bad_dll = _make_pe([("KERNEL32.dll", ["Sleep"])], is_dll=True)
    (app_dir / "client.exe").write_bytes(host_pe)
    (app_dir / "proxy.dll").write_bytes(bad_dll)
    (app_dir / "run.lnk").write_bytes(build_lnk())
    (app_dir / "go.url").write_bytes(b"[InternetShortcut]\nURL=https://dir.synthetic.test/x\n")

    ctx = windows_loader.load_windows_sample(app_dir, AnalysisConfig(online=False), KIND_WINDOWS_DIR)
    rep = pipeline.run(ctx, AnalysisConfig(online=False))
    assert {"WIN-DLL-SIDELOADING-PAIR", "WIN-LNK-SUSPICIOUS-LAUNCH"} <= _finding_ids(rep)
    sl_finding = next(f for f in rep.findings if f.id == "WIN-DLL-SIDELOADING-PAIR")
    assert sl_finding.severity == Severity.HIGH
    assert "https://dir.synthetic.test/x" in _endpoint_values(rep)


def test_subdir_dll_not_flagged_as_sideload(tmp_path: Path) -> None:
    zpath = tmp_path / "subdir.zip"
    host_pe = _make_pe([("helper.dll", ["Run"])], signed_certs=[INTER, LEAF], signer_index=1)
    bad_dll = _make_pe([("KERNEL32.dll", ["Sleep"])], is_dll=True)
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("app.exe", host_pe)
        zf.writestr("nested/helper.dll", bad_dll)
    ctx = windows_loader.load_windows_sample(zpath, AnalysisConfig(online=False), KIND_WINDOWS_ZIP)
    rep = pipeline.run(ctx, AnalysisConfig(online=False))
    assert "WIN-DLL-SIDELOADING-PAIR" not in _finding_ids(rep)


def test_cms_unexamined_sibling_dll_never_flagged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    host_pe = _make_pe([("big.dll", ["Run"])], signed_certs=[INTER, LEAF], signer_index=1)
    signed_dll = _make_pe([("KERNEL32.dll", ["Sleep"])], signed_certs=[LEAF], is_dll=True)
    zpath = tmp_path / "unex.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("app.exe", host_pe)
        zf.writestr("big.dll", signed_dll)

    # Lower CMS limit only when parsing the sibling DLL via analyzer-level direct check as well.
    monkeypatch.setattr(pe_static, "MAX_CMS_BLOB_BYTES", 64)
    dll_res = pe_static.parse_pe(signed_dll, extract_strings=False)
    assert dll_res.authenticode_status == "cms_unexamined"

    bundle = {
        "platform": "windows",
        "input_kind": KIND_WINDOWS_ZIP,
        "primary_member": "app.exe",
        "pe_ok": True,
        "pe_is_signed": True,
        "pe_authenticode_status": "cms_envelope_unverified",
        "sideload_candidates": [
            {
                "member": "big.dll",
                "dll": "big.dll",
                "pe_ok": True,
                "is_signed": None,
                "authenticode_status": "cms_unexamined",
                "sha256": hashlib.sha256(signed_dll).hexdigest(),
            }
        ],
    }
    import json

    ctx = SnapshotContext(
        package_name="app",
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
        records=(),
        file_list=[],
        native_libs=[],
        certificates=[],
        files={windows_loader.WINDOWS_BUNDLE_META_KEY: json.dumps(bundle).encode("utf-8")},
        dex_available=False,
    )
    res = WindowsPeAnalyzer().analyze(ctx)
    assert all(f.id != "WIN-DLL-SIDELOADING-PAIR" for f in res.findings)


def test_cab_overlapping_slice_budget_and_shortcut_fixes() -> None:
    payload = b"A" * 4096
    files = [(f"f{i}.bin".encode(), 4096, 0, 0) for i in range(10)]
    cab = build_cab([stored_folder(payload)], files)
    res = mol.parse_cab(cab, max_total_bytes=8192)
    assert "cab_extracted_budget_exhausted" in res.warnings
    assert res.truncated is True
    assert len(res.files) == 2

    # GB18030 .url without BOM preserves Chinese path.
    gb_url = "https://cn.synthetic.test/\u6d4b\u8bd5?q=1"
    gb_raw = f"[InternetShortcut]\r\nURL={gb_url}\r\n".encode("gb18030")
    assert mol.parse_url_shortcut(gb_raw) == {"URL": gb_url}

    # LNK local base path without trailing backslash joins suffix cleanly.
    flags = 0x02 | 0x80
    hdr = bytearray(struct.pack("<I16sIIQQQIiIHHII", 0x4C,
                                b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46",
                                flags, 0x20, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0))
    vol = struct.pack("<IIII", 0x11, 3, 1, 0x10) + b"\x00"
    local = b"C:\\Tools\x00"
    suffix = b"run.exe\x00"
    info_hdr_size = 0x1C
    vol_off = info_hdr_size
    local_off = vol_off + len(vol)
    suffix_off = local_off + len(local)
    info = struct.pack("<7I", info_hdr_size + len(vol) + len(local) + len(suffix),
                       info_hdr_size, 0x01, vol_off, local_off, 0, suffix_off) + vol + local + suffix
    lnk = mol.parse_lnk(bytes(hdr) + info)
    assert lnk.ok is True
    assert lnk.target_path == "C:\\Tools\\run.exe"


@pytest.mark.wallclock
def test_audit_regressions_cfb_cab_redaction_and_sideload(tmp_path: Path) -> None:
    import json
    import time

    from fxapk.core.redact import scrub_pii

    # 1) _safe_rel_path rejects >256-char paths before truncation (no synthetic '/..' tail).
    _, r_dotdot = mol._safe_rel_path("a" * 253 + "/..x")  # pyright: ignore[reportPrivateUsage]
    _, r_int = mol._safe_rel_path("a" * 240 + "/.fxapk-internalX")  # pyright: ignore[reportPrivateUsage]
    assert r_dotdot == "too_long" and r_int == "too_long"

    # 2) Nested CFB substorage \x05DigitalSignature is NOT attributed to outer MSI.
    ca_leaf = _make_ca_issued_cert("Nested Pub", "Nested CA")
    cms_blob = authenticode_cms([INTER, ca_leaf], signer_index=1)
    # Build 512B CFB v3 with Root -> Storage("Sub") -> Stream("\x05DigitalSignature") (nested child).
    ss = 512
    nostream = 0xFFFFFFFF
    endchain = 0xFFFFFFFE
    fatsect = 0xFFFFFFFD
    n_cms_sec = -(-len(cms_blob) // ss)
    fat = [fatsect, endchain] + list(range(3, 2 + n_cms_sec)) + [endchain]
    fat += [nostream] * (128 - len(fat))

    def _dentry(name: str, otype: int, start: int, size: int, left: int, right: int, child: int) -> bytes:
        raw_n = name.encode("utf-16-le") + b"\x00\x00"
        return (raw_n.ljust(64, b"\x00") + struct.pack("<HBB3I", len(raw_n), otype, 1, left, right, child)
                + b"\x00" * 36 + struct.pack("<IQ", start, size))

    dirb = (
        _dentry("Root Entry", 5, endchain, 0, nostream, nostream, 1)
        + _dentry("Sub", 1, 0, 0, nostream, nostream, 2)
        + _dentry("\x05DigitalSignature", 2, 2, len(cms_blob), nostream, nostream, nostream)
    ).ljust(ss, b"\x00")
    hdr = bytearray(ss)
    hdr[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<5H", hdr, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<9I", hdr, 40, 0, 1, 1, 0, 4096, endchain, 0, endchain, 0)
    struct.pack_into("<109I", hdr, 76, 0, *([nostream] * 108))
    nested_cfb = bytes(hdr) + struct.pack("<128I", *fat) + dirb + cms_blob.ljust(n_cms_sec * ss, b"\x00")
    nested_res = mol.parse_msi(nested_cfb)
    assert nested_res.is_signed is False
    assert nested_res.authenticode_status == "unsigned"
    assert "cfb_substorage_ignored:Sub" in nested_res.warnings

    # 3) Shifted overlapping NONE CFFOLDERs are stopped and flagged.
    f0 = (0, [(b"", 0), (b"", 0), (b"", 0)])
    f1 = (0, [(b"", 0), (b"", 0)])
    ov_cab = bytearray(build_cab([f0, f1], [(b"a", 0, 0, 0), (b"b", 0, 0, 1)]))
    first_coff = struct.unpack_from("<I", ov_cab, 36)[0]
    struct.pack_into("<I", ov_cab, 44, first_coff + 8)
    ov_res = mol.parse_cab(bytes(ov_cab))
    assert "cab_overlapping_folder" in ov_res.warnings and ov_res.truncated is True

    # 4) Linear-time scrub_pii on long string without '@'.
    t0 = time.monotonic()
    assert scrub_pii("a" * 40_000) == ("a" * 40_000, False)
    assert time.monotonic() - t0 < 0.5

    # 5) digest redacts Type 51 CustomAction.source, MsiHiddenProperties, and UNC user paths while preserving flags.
    dig = build_digest({
        "meta": {
            "windows_pe": {
                "kind": KIND_WINDOWS_MSI,
                "primary_member": "app.exe",
                "msi": {
                    "ok": True,
                    "properties": {
                        "MsiHiddenProperties": "CUSTOM_PASS",
                        "CUSTOM_PASS": "hidden_val_42",
                        "Share": r"\\srv.synthetic.test\Users\alice_dev\drop.exe",
                        "Cmd": r"C:\Users\bob_dev --keep-flag",
                    },
                    "custom_actions": [
                        {"action": "SetCfg", "action_type": 51, "source": "API_TOKEN", "target": "tok_ca_99"},
                        {"action": "SetHid", "action_type": 51, "source": "CUSTOM_PASS", "target": "hid_ca_88"},
                    ],
                },
            }
        },
        "findings": [], "endpoints": [], "leads": [],
    }, redact=True)
    dm = dig["windows_pe"]["msi"]
    assert dm["properties"]["CUSTOM_PASS"] == "[REDACTED]"
    assert "alice_dev" not in dm["properties"]["Share"]
    assert "bob_dev" not in dm["properties"]["Cmd"]
    assert "--keep-flag" in dm["properties"]["Cmd"]
    assert dm["custom_actions"][0]["target"] == "[REDACTED]"
    assert dm["custom_actions"][1]["target"] == "[REDACTED]"

    # 6) Semicolon URL in MSI Property & .url shortcut stays intact with NO truncated duplicate.
    semi_url = "https://api.synthetic.test/orders;version=2?id=7"
    z_semi = tmp_path / "semi.zip"
    with zipfile.ZipFile(z_semi, "w") as zf:
        zf.writestr("go.url", f"[InternetShortcut]\r\nURL={semi_url}\r\n".encode())
        zf.writestr("bad:ads.txt", b"ads")
        zf.writestr("secret.txt", b"enc")
    zraw = bytearray(z_semi.read_bytes())
    cd_pos = zraw.find(b"PK\x01\x02")
    while cd_pos >= 0:
        nlen = struct.unpack_from("<H", zraw, cd_pos + 28)[0]
        if zraw[cd_pos + 46 : cd_pos + 46 + nlen] == b"secret.txt":
            struct.pack_into("<H", zraw, cd_pos + 8, struct.unpack_from("<H", zraw, cd_pos + 8)[0] | 0x1)
            lfh = struct.unpack_from("<I", zraw, cd_pos + 42)[0]
            struct.pack_into("<H", zraw, lfh + 6, struct.unpack_from("<H", zraw, lfh + 6)[0] | 0x1)
            break
        cd_pos = zraw.find(b"PK\x01\x02", cd_pos + 4)
    z_semi.write_bytes(bytes(zraw))
    rep_s = pipeline.run(
        windows_loader.load_windows_sample(z_semi, AnalysisConfig(online=False), KIND_WINDOWS_ZIP),
        AnalysisConfig(online=False),
    )
    eps_s = _endpoint_values(rep_s)
    assert semi_url in eps_s
    assert "https://api.synthetic.test/orders" not in eps_s
    # 1 rejected ADS path (not in declared) + 1 encrypted text (in declared) = 2 total (no double-count).
    assert rep_s.meta.get("resource_files_read_failed") == 2

    # 7) Path-qualified DLL import ignored; case-ambiguous Helper.dll/helper.dll inspects unsigned variant at MEDIUM.
    host_qual = _make_pe([("sub\\helper.dll", ["Run"])], signed_certs=[INTER, ca_leaf], signer_index=1)
    host_amb = _make_pe([("helper.dll", ["Run"])], signed_certs=[INTER, ca_leaf], signer_index=1)
    dll_sig = _make_pe([("KERNEL32.dll", ["Sleep"])], signed_certs=[INTER, ca_leaf], signer_index=1, is_dll=True)
    dll_unsig = _make_pe([("KERNEL32.dll", ["Sleep"])], is_dll=True)
    z_q = tmp_path / "qual.zip"
    with zipfile.ZipFile(z_q, "w") as zf:
        zf.writestr("app.exe", host_qual)
        zf.writestr("helper.dll", dll_unsig)
    rep_q = pipeline.run(windows_loader.load_windows_sample(z_q, AnalysisConfig(online=False), KIND_WINDOWS_ZIP), AnalysisConfig(online=False))
    assert "WIN-DLL-SIDELOADING-PAIR" not in _finding_ids(rep_q)

    z_a = tmp_path / "ambig.zip"
    with zipfile.ZipFile(z_a, "w") as zf:
        zf.writestr("app.exe", host_amb)
        zf.writestr("Helper.dll", dll_sig)
        zf.writestr("helper.dll", dll_unsig)
    rep_a = pipeline.run(windows_loader.load_windows_sample(z_a, AnalysisConfig(online=False), KIND_WINDOWS_ZIP), AnalysisConfig(online=False))
    sl_a = [f for f in rep_a.findings if f.id == "WIN-DLL-SIDELOADING-PAIR"]
    assert len(sl_a) == 1 and sl_a[0].confidence == Confidence.MEDIUM

    # 8) Outer MSI signer stays separate from unsigned inner PE; same CA cert upgrades cms_invalid PE lead.
    sep_bundle = {
        "platform": "windows",
        "input_kind": KIND_WINDOWS_MSI,
        "container_filename": "outer.msi",
        "primary_member": "inner.exe",
        "pe_ok": True,
        "pe_is_signed": False,
        "pe_authenticode_status": "cms_invalid",
        "pe": {"ok": True, "arch": "x86_64", "cert_details": [{"subject": "CN=Pub", "issuer": "CN=CA", "sha256": "c" * 64, "is_self_issued": False}]},
        "msi_ok": True,
        "msi_is_signed": True,
        "msi_authenticode_status": "cms_envelope_unverified",
        "msi": {"ok": True, "cert_details": [{"subject": "CN=Pub", "issuer": "CN=CA", "sha256": "c" * 64, "is_self_issued": False}]},
    }
    ctx_sep = SnapshotContext(
        package_name="outer", manifest_xml="", platform="windows", config=AnalysisConfig(online=False),
        apk_path="", extra_dex_paths=[], jadx_cache_root=None, jadx_baseline_index=None,
        permissions=[], components=ComponentSet(), dex_strings=(), records=(),
        file_list=[], native_libs=[], certificates=[],
        files={windows_loader.WINDOWS_BUNDLE_META_KEY: json.dumps(sep_bundle).encode()}, dex_available=False,
    )
    res_sep = WindowsPeAnalyzer().analyze(ctx_sep)
    assert len(res_sep.leads) == 1 and res_sep.leads[0].advice == ADVICE_INVESTIGATE
    assert len(res_sep.leads[0].source_refs) == 2

    # 9) WordDocument-only OLE2 gets valid=False and msi_tables_missing.
    doc_path = tmp_path / "note.msi"
    doc_path.write_bytes(build_cfb([("WordDocument", b"doc-body")]))
    ctx_doc = windows_loader.load_windows_sample(doc_path, AnalysisConfig(online=False), KIND_WINDOWS_MSI)
    assert ctx_doc.apk_validation_ok is False
    rep_doc = pipeline.run(ctx_doc, AnalysisConfig(online=False))
    assert "msi_tables_missing" in rep_doc.meta["windows_pe"]["coverage_gaps"]
    assert rep_doc.meta["windows_pe"]["msi"]["ok"] is False

    # 10) cms_signer_cert_missing sibling DLL is NOT flagged as unsigned sideloading.
    unres_bundle = {
        "platform": "windows", "input_kind": KIND_WINDOWS_ZIP, "primary_member": "app.exe",
        "pe_ok": True, "pe_is_signed": True, "pe_authenticode_status": "cms_envelope_unverified",
        "sideload_candidates": [{"member": "x.dll", "dll": "x.dll", "pe_ok": True, "is_signed": False, "authenticode_status": "cms_signer_cert_missing", "sha256": "d" * 64}],
    }
    ctx_unres = SnapshotContext(
        package_name="app", manifest_xml="", platform="windows", config=AnalysisConfig(online=False),
        apk_path="", extra_dex_paths=[], jadx_cache_root=None, jadx_baseline_index=None,
        permissions=[], components=ComponentSet(), dex_strings=(), records=(),
        file_list=[], native_libs=[], certificates=[],
        files={windows_loader.WINDOWS_BUNDLE_META_KEY: json.dumps(unres_bundle).encode()}, dex_available=False,
    )
    res_unres = WindowsPeAnalyzer().analyze(ctx_unres)
    assert all(f.id != "WIN-DLL-SIDELOADING-PAIR" for f in res_unres.findings)
    assert "sideload_dll_sig_unresolved" in res_unres.meta["windows_pe"]["coverage_gaps"]

    # 11) Binary.* PE does not trigger WIN-FILENAME-MASQUERADE.
    from tests.test_pe_static import RSRC_CHARS, build_rsrc, version_blob
    rd = Sec(0x2000)
    rsrc = build_rsrc(0x3000, [(16, version_blob({"OriginalFilename": "realtool.exe"}))])
    bin_pe = build_pe(
        [S(b".text", 0x1000, b"\x90" * 16, TEXT_CHARS), S(b".rdata", 0x2000, rd.data()), S(b".rsrc", 0x3000, rsrc, RSRC_CHARS)],
        dirs={2: (0x3000, len(rsrc))},
    )
    bin_msi = tmp_path / "binonly.msi"
    bin_msi.write_bytes(build_cfb([(encode_msi_name("Binary.InstallHelper"), bin_pe)]))
    rep_bin = pipeline.run(windows_loader.load_windows_sample(bin_msi, AnalysisConfig(online=False), KIND_WINDOWS_MSI), AnalysisConfig(online=False))
    assert "WIN-FILENAME-MASQUERADE" not in _finding_ids(rep_bin)


@pytest.mark.wallclock
def test_pr4_codex_inc_regressions(tmp_path: Path) -> None:
    """Cover the 10 incremental Codex regressions fixed after 7f3cbb8."""
    import tracemalloc

    from fxapk.report.digest import _redact_user_paths
    from tests.test_pe_static import RSRC_CHARS, build_rsrc, version_blob

    # 1) Capped 66-column MSI Property table must NOT fall back to 2-col layout and fabricate rows.
    p1 = Pool()
    col_rows: list[tuple[str | int | None, ...]] = [
        ("Property", 1, "Property", S72),
        ("Property", 2, "Value", 0x0F00),
        *[("Property", i + 3, f"C{i}", 0x0F00) for i in range(64)],
    ]
    cols_blob = table(p1, ["str", "i2", "str", "i2"], col_rows)
    prop_row: tuple[str | int | None, ...] = tuple(["K1", "V1"] + ["C0"] * 64)
    prop_blob = table(p1, ["str"] * 66, [prop_row])
    capped_msi = build_cfb([
        *p1.streams(),
        (tname("_Columns"), cols_blob),
        (tname("Property"), prop_blob),
    ])
    cap_res = mol.parse_msi(capped_msi)
    assert cap_res.properties == {}
    assert "msi_table_column_cap_reached:Property" in cap_res.warnings
    assert "msi_columns_missing:Property" not in cap_res.warnings
    assert cap_res.truncated is True

    # 2) .url shortcut: >2048-char URL and extra sections stay scanned; semicolon URL has no truncated duplicate.
    long_url = "https://long-url.synthetic.test/" + ("x" * 2100)
    semi_url = "https://semi-url.synthetic.test/p;v=2?k=1"
    extra_url = "https://extra-sec.synthetic.test/hook"
    z_url = tmp_path / "urls.zip"
    with zipfile.ZipFile(z_url, "w") as zf:
        zf.writestr("long.url", f"[InternetShortcut]\r\nURL={long_url}\r\n".encode())
        zf.writestr("multi.url", f"[InternetShortcut]\r\nURL={semi_url}\r\n[Extra]\r\nURL={extra_url}\r\n".encode())
    rep_u = pipeline.run(
        windows_loader.load_windows_sample(z_url, AnalysisConfig(online=False), KIND_WINDOWS_ZIP),
        AnalysisConfig(online=False),
    )
    eps_u = _endpoint_values(rep_u)
    assert long_url in eps_u
    assert semi_url in eps_u
    assert extra_url in eps_u
    assert "https://semi-url.synthetic.test/p" not in eps_u

    # 3) _redact_user_paths masks spaces/apostrophes and keeps trailing CLI flags/URLs intact.
    assert _redact_user_paths(r"C:\Users\Synth User\src") == r"C:\Users\[REDACTED]\src"
    assert _redact_user_paths(r"C:\Users\Synth'User\src") == r"C:\Users\[REDACTED]\src"
    assert _redact_user_paths(r"C:\Users\Synth User") == r"C:\Users\[REDACTED]"
    assert _redact_user_paths(r"C:\Users\user_b --flag C:\other\dir") == r"C:\Users\[REDACTED] --flag C:\other\dir"
    assert _redact_user_paths(r"C:\Users\user_b /quiet") == r"C:\Users\[REDACTED] /quiet"
    assert _redact_user_paths(r"C:\Users\user_b https://c2.synthetic.test/a") == r"C:\Users\[REDACTED] https://c2.synthetic.test/a"
    assert _redact_user_paths(r"'C:\Users\user_a'") == r"'C:\Users\[REDACTED]'"
    assert _redact_user_paths(r"'--dir=C:\Users\Synth'User'") == r"'--dir=C:\Users\[REDACTED]'"

    # 4) A single 2,049-char PE version comment must NOT block indexing MSI properties.
    rd = Sec(0x2000)
    rsrc = build_rsrc(0x3000, [(16, version_blob({"Comments": "z" * 2049}))])
    pe_long = build_pe(
        [S(b".text", 0x1000, b"\x90" * 16, TEXT_CHARS), S(b".rdata", 0x2000, rd.data()), S(b".rsrc", 0x3000, rsrc, RSRC_CHARS)],
        dirs={2: (0x3000, len(rsrc))},
    )
    portal = "https://portal-msi.synthetic.test/v1"
    p2 = Pool()
    prop2 = table(p2, ["str", "str"], [("PortalUrl", portal)])
    msi_2049 = tmp_path / "comment2049.msi"
    msi_2049.write_bytes(build_cfb([
        *p2.streams(),
        (tname("Property"), prop2),
        (encode_msi_name("Binary.App"), pe_long),
    ]))
    rep_2049 = pipeline.run(
        windows_loader.load_windows_sample(msi_2049, AnalysisConfig(online=False), KIND_WINDOWS_MSI),
        AnalysisConfig(online=False),
    )
    assert portal in _endpoint_values(rep_2049)

    # 5) Broken CFB sibling link marks traversal incomplete (truncated=True).
    def _dentry(name: str, obj_type: int, start: int, size: int, left: int, right: int, child: int) -> bytes:
        enc = name.encode("utf-16-le") + b"\x00\x00"
        return struct.pack(
            "<64sHBBIII16sIQQII4s",
            enc.ljust(64, b"\x00"), len(enc), obj_type, 1, left, right, child,
            b"\x00" * 16, 0, 0, 0, start, size, b"\x00" * 4,
        )

    ss, nostream, endchain = 512, 0xFFFFFFFF, 0xFFFFFFFE
    fat = [0xFFFFFFFD, endchain] + [nostream] * 126
    dirb = (
        _dentry("Root Entry", 5, endchain, 0, nostream, nostream, 1)
        + _dentry("Keep", 2, endchain, 0, nostream, 99, nostream)
    ).ljust(ss, b"\x00")
    hdr = bytearray(ss)
    hdr[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<5H", hdr, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<9I", hdr, 40, 0, 1, 1, 0, 4096, endchain, 0, endchain, 0)
    struct.pack_into("<109I", hdr, 76, 0, *([nostream] * 108))
    sib_res = mol.parse_msi(bytes(hdr) + struct.pack("<128I", *fat) + dirb)
    assert "cfb_dir_bad_sibling" in sib_res.warnings and sib_res.truncated is True

    # 6) tables_missing remains True even after 2,048 ignored root substorages fill warnings cap.
    many_entries = [(f"S{i:04d}", b"") for i in range(mol.MAX_MSI_WARNINGS + 5)]
    # Construct substorage directory chain (4 entries/sector) with no MSI table streams.
    n_subs = mol.MAX_MSI_WARNINGS + 5
    dir_secs = (n_subs + 1 + 3) // 4
    fat_secs = (dir_secs + 16 + 127) // 128
    fat_table = [0xFFFFFFFD] * fat_secs + [fat_secs + i + 1 for i in range(dir_secs - 1)] + [endchain]
    fat_table += [nostream] * (fat_secs * 128 - len(fat_table))
    d_chunks = [_dentry("Root Entry", 5, endchain, 0, nostream, nostream, 1)]
    for i, (nm, _) in enumerate(many_entries, start=1):
        d_chunks.append(_dentry(nm, 1, 0, 0, nostream, i + 1 if i < n_subs else nostream, nostream))
    hdr_m = bytearray(ss)
    hdr_m[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<5H", hdr_m, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<9I", hdr_m, 40, 0, fat_secs, fat_secs, 0, 4096, endchain, 0, endchain, 0)
    struct.pack_into("<109I", hdr_m, 76, *(list(range(fat_secs)) + [nostream] * (109 - fat_secs)))
    raw_many = bytes(hdr_m) + struct.pack(f"<{len(fat_table)}I", *fat_table) + b"".join(d_chunks).ljust(dir_secs * ss, b"\x00")
    many_path = tmp_path / "many_sub.msi"
    many_path.write_bytes(raw_many)
    many_ctx = windows_loader.load_windows_sample(many_path, AnalysisConfig(online=False), KIND_WINDOWS_MSI)
    assert many_ctx.apk_validation_ok is False

    # 7) Rejected binary .css (not an EndpointsAnalyzer resource target) stays counted as a failed resource.
    z_css = tmp_path / "css_bin.zip"
    with zipfile.ZipFile(z_css, "w") as zf:
        zf.writestr("base.txt", b"hello https://base.synthetic.test/ok")
        zf.writestr("style.css", b"\x00\x01\x02\x03\x04\x05binary-css")
    rep_css = pipeline.run(
        windows_loader.load_windows_sample(z_css, AnalysisConfig(online=False), KIND_WINDOWS_ZIP),
        AnalysisConfig(online=False),
    )
    assert rep_css.meta.get("resource_files_read_failed") == 1
    assert visibility._resource_visibility(rep_css.meta)[0] == visibility.VIS_PARTIAL

    # 8) Reversed-order overlapping CAB folder (later folder starts before earlier but extends into it) is rejected.
    rev_cab = bytearray(build_cab([(0, [(b"", 0), (b"", 0)]), (0, [(b"", 0), (b"", 0), (b"", 0)])], [(b"a", 0, 0, 0), (b"b", 0, 0, 1)]))
    c0 = struct.unpack_from("<I", rev_cab, 36)[0]
    struct.pack_into("<I", rev_cab, 36, c0 + 8)
    struct.pack_into("<I", rev_cab, 44, c0)
    rev_res = mol.parse_cab(bytes(rev_cab))
    assert "cab_overlapping_folder" in rev_res.warnings and rev_res.truncated is True

    # 9) Rejected >256-char ZIP members do not collide with a valid 256-char member or with each other.
    valid_256 = ("a" * 252) + ".txt"
    assert len(valid_256) == 256
    z_len = tmp_path / "long_names.zip"
    with zipfile.ZipFile(z_len, "w") as zf:
        zf.writestr(valid_256, b"https://keep256.synthetic.test/live")
        zf.writestr(valid_256 + "1111", b"bad1")
        zf.writestr(valid_256 + "2222", b"bad2")
    rep_len = pipeline.run(
        windows_loader.load_windows_sample(z_len, AnalysisConfig(online=False), KIND_WINDOWS_ZIP),
        AnalysisConfig(online=False),
    )
    assert "https://keep256.synthetic.test/live" in _endpoint_values(rep_len)
    assert rep_len.meta["windows_pe"]["zip_excluded_count"] == 2

    # 10) Noncontiguous 2 MiB strided memoryview stays bounded in parse_url_shortcut.
    backing = bytearray(b"A" * (4 * 1024 * 1024))
    strided = memoryview(backing)[slice(None, None, 2)]
    tracemalloc.start()
    try:
        mol.parse_url_shortcut(strided)
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 512 * 1024
    # 11) Multidimensional noncontiguous memoryviews preserve raw bytes in bounded memory,
    #     digest scrubs URLs before user-path redaction (incl. IPv6), still redacts non-scrubbed smb://,
    #     and stays linear on long space runs and repeated /home/ segments.
    import ctypes
    import time

    step2 = slice(None, None, 2)
    mv2d = memoryview(bytearray(48)).cast("B", (6, 8))[step2]
    assert mol.parse_url_shortcut(mv2d) == {}
    ini_row = b"[InternetShortcut]\r\nURL=https://mv.synthetic.test/ok\r\n".ljust(64, b" ")
    raw_q = bytearray(ini_row + (b"Z" * 64))
    assert mol.parse_url_shortcut(memoryview(raw_q).cast("?", (2, 64))[step2]) == {"URL": "https://mv.synthetic.test/ok"}
    raw_ct = (ctypes.c_ubyte * 64 * 2).from_buffer(raw_q)
    assert mol.parse_url_shortcut(memoryview(raw_ct)[step2]) == {"URL": "https://mv.synthetic.test/ok"}
    big2d = memoryview(bytearray(2 * 524_288)).cast("B", (2, 524_288))[step2]
    tracemalloc.start()
    try:
        assert mol.parse_url_shortcut(big2d) == {}
        _c2, peak2 = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak2 < 512 * 1024
    dig_u = build_digest({
        "meta": {"windows_pe": {"url_shortcuts": [
            {"URL": "https://portal.synthetic.test/users/a?sig=prefix:private"},
            {"URL": "https://[2001:db8::1]/users/a?sig=private"},
            {"URL": "smb://server.synthetic.test/Users/demo?token=private"},
        ]}},
        "endpoints": [], "leads": [], "findings": [],
    }, redact=True)
    red_list = [item["URL"] for item in dig_u["windows_pe"]["url_shortcuts"]]
    assert "private" not in red_list[0] and "prefix" not in red_list[0]
    assert "private" not in red_list[1] and "[url:" in red_list[1] and "[REDACTED]:" not in red_list[1]
    assert "demo" not in red_list[2] and "private" not in red_list[2]
    t_ws = time.monotonic()
    padded = r"C:\Users\user_a" + (" " * 4000) + "tail"
    assert _redact_user_paths(padded) == r"C:\Users\[REDACTED]"
    assert "[REDACTED]" in _redact_user_paths("/home/u" * 8000)
    assert time.monotonic() - t_ws < 0.5


def test_a42_isolated_lazy_readback_for_ipa_and_windows_zip_beyond_24mib(tmp_path, monkeypatch) -> None:
    """A42: .ipa 与 Windows .zip 超预取预算省略成员可在 parser_worker 隔离会话与单次 worker 中按需有界回读。"""
    import hashlib
    import json
    import sys
    import zipfile

    if sys.platform == "darwin":
        pytest.skip("macOS parser memory enforcement is fail-closed")

    from fxapk.core import parser_worker
    from fxapk.core.models import AnalysisConfig, ComponentSet
    from fxapk.core.parser_limits import ParserLimits
    from fxapk.core.snapshot import SnapshotContext

    # 1) iOS .ipa（附尾部签名 padding 字节）+ 预取期 decompression_budget 省略成员 + 越界成员封锁
    ipa_path = tmp_path / "sample.ipa"
    expected_js = b"const endpoint = 'node.synthetic.test';"
    with zipfile.ZipFile(ipa_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Payload/Demo.app/main.jsbundle", expected_js)
        zf.writestr("Payload/Other.app/secret.js", b"forbidden")
    ipa_path.write_bytes(ipa_path.read_bytes() + b"\x00SIGNPAD" * 8)
    ipa_sha = hashlib.sha256(ipa_path.read_bytes()).hexdigest()

    limits = ParserLimits(
        timeout_sec=15,
        memory_bytes=512 * 1024 * 1024,
        max_output_bytes=32 * 1024 * 1024,
        max_stderr_bytes=1 * 1024 * 1024,
    )
    ios_snap = SnapshotContext(
        package_name="demo.ios.app",
        manifest_xml="",
        platform="ios",
        config=AnalysisConfig(online=False),
        apk_path=str(ipa_path),
        extra_dex_paths=[],
        jadx_cache_root=None,
        jadx_baseline_index=None,
        permissions=[],
        components=ComponentSet(),
        dex_strings=(),
        file_list=["Payload/Demo.app/main.jsbundle"],
        native_libs=[],
        certificates=[],
        files={"__fxapk_ios_bundle__.json": json.dumps({"input_kind": "ios_ipa"}).encode("utf-8")},
        sample_sha256=ipa_sha,
        parser_limits=limits.to_dict(),
        read_failures={"Payload/Demo.app/main.jsbundle": "decompression_budget"},
        declared_sizes={"Payload/Demo.app/main.jsbundle": len(expected_js)},
    )
    try:
        data_bounded, reason = ios_snap.read_file_bounded("Payload/Demo.app/main.jsbundle", 1024)
        assert reason is None and data_bounded == expected_js
        assert ios_snap.file_read_ledger.failure_for("Payload/Demo.app/main.jsbundle") is None
        # 越出 app_root 白名单的条目绝不允许回读
        assert ios_snap.read_file("Payload/Other.app/secret.js") is None
    finally:
        ios_snap.close_read_session()

    # 2) Windows .zip（含反斜杠原始条目名）走单次隔离 worker 回读 + windows_pe 非压缩包严格拒绝
    win_zip = tmp_path / "app.zip"
    win_js = b"export const host = 'win.synthetic.test';"
    with zipfile.ZipFile(win_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("resources\\app\\bundle.js", win_js)
    win_sha = hashlib.sha256(win_zip.read_bytes()).hexdigest()

    monkeypatch.setattr(parser_worker, "_use_persistent_session", lambda: False)
    win_snap = SnapshotContext(
        package_name="demo.win.app",
        manifest_xml="",
        platform="windows",
        config=AnalysisConfig(online=False),
        apk_path=str(win_zip),
        extra_dex_paths=[],
        jadx_cache_root=None,
        jadx_baseline_index=None,
        permissions=[],
        components=ComponentSet(),
        dex_strings=(),
        file_list=["resources/app/bundle.js"],
        native_libs=[],
        certificates=[],
        files={"__fxapk_windows_pe__.json": json.dumps({"input_kind": "windows_zip"}).encode("utf-8")},
        sample_sha256=win_sha,
        parser_limits=limits.to_dict(),
        declared_sizes={"resources/app/bundle.js": len(win_js)},
    )
    assert win_snap.read_file("resources/app/bundle.js") == win_js
    raw_over, over_reason = win_snap.read_file_bounded("resources/app/bundle.js", 8)
    assert raw_over is None and over_reason == "declared_over_cap"

    pe_snap = SnapshotContext(
        package_name="demo.pe",
        manifest_xml="",
        platform="windows",
        config=AnalysisConfig(online=False),
        apk_path=str(win_zip),
        extra_dex_paths=[],
        jadx_cache_root=None,
        jadx_baseline_index=None,
        permissions=[],
        components=ComponentSet(),
        dex_strings=(),
        file_list=["resources/app/bundle.js"],
        native_libs=[],
        certificates=[],
        files={"__fxapk_windows_pe__.json": json.dumps({"input_kind": "windows_pe"}).encode("utf-8")},
        sample_sha256=win_sha,
        parser_limits=limits.to_dict(),
        declared_sizes={"resources/app/bundle.js": len(win_js)},
    )
    assert pe_snap.read_file("resources/app/bundle.js") is None
    assert pe_snap.file_read_ledger.failure_for("resources/app/bundle.js") == "unavailable_context"


