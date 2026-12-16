"""Magic-first sample-kind detection and loader dispatch (synthetic fixtures only)."""

from __future__ import annotations

import io
import os
import plistlib
import struct
import types
import zipfile
from pathlib import Path
from typing import Any

import pytest

from fxapk.core import bounded_io, sample_intake, sample_loader
from fxapk.core.apk import ApkParseError
from fxapk.core.models import AnalysisConfig
from fxapk.core.sample_intake import (
    ANDROID_KINDS,
    IOS_KINDS,
    KIND_ANDROID_APK,
    KIND_APK_SPLIT_DIR,
    KIND_IOS_DIR,
    KIND_IOS_IPA,
    KIND_IOS_MACHO,
    KIND_IOS_PROFILE,
    KIND_WINDOWS_DIR,
    KIND_WINDOWS_MSI,
    KIND_WINDOWS_PE,
    KIND_WINDOWS_ZIP,
    WINDOWS_KINDS,
    detect_sample_kind,
    is_android_kind,
    platform_for_kind,
)
from fxapk.core.sample_loader import (
    KNOWN_SAMPLE_KINDS,
    SampleBackendUnavailableError,
    compute_directory_bundle_digest,
    has_test_loader_overrides,
    load_sample_inprocess,
)


def _write(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _zip(members: dict[str, bytes], *, comment: bytes = b"") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for member, data in members.items():
            zf.writestr(member, data)
        zf.comment = comment
    return buf.getvalue()


def _entries(path: Path) -> list[tuple[str, int]] | None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        return sample_intake._zip_entries(fd, os.fstat(fd).st_size)
    finally:
        os.close(fd)


def _pe() -> bytes:
    hdr = bytearray(b"MZ" + b"\x00" * 126)
    struct.pack_into("<I", hdr, 60, 0x80)
    return bytes(hdr) + b"PE\x00\x00" + b"\x00" * 64


def _pe_far_header() -> bytes:
    hdr = bytearray(b"MZ" + b"\x00" * 62)
    struct.pack_into("<I", hdr, 60, 70_000)
    return bytes(hdr) + b"\x00" * (70_000 - 64) + b"PE\x00\x00" + b"\x00" * 16


def _thin_macho(magic: bytes, cputype: int, *, size: int = 64) -> bytes:
    fmt = "<I" if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else ">I"
    data = magic + struct.pack(fmt, cputype)
    return data + b"\x00" * (size - len(data))


THIN64_ARM64 = _thin_macho(b"\xcf\xfa\xed\xfe", 0x0100000C)


def _fat_macho(
    archs: list[tuple[int, int, int, int]] | None = None, *, size: int = 12288,
    nfat: int | None = None,
) -> bytes:
    archs = archs if archs is not None else [
        (0x0100000C, 4096, 4096, 12), (0x01000007, 8192, 4096, 12),
    ]
    head = struct.pack(">II", 0xCAFEBABE, len(archs) if nfat is None else nfat)
    table = b"".join(struct.pack(">IIIII", cpu, 0, off, sz, al) for cpu, off, sz, al in archs)
    data = head + table
    return data + b"\x00" * max(0, size - len(data))


def _fat64_macho() -> bytes:
    head = struct.pack(">II", 0xCAFEBABF, 1)
    entry = struct.pack(">IIQQII", 0x0100000C, 0, 4096, 4096, 12, 0)
    data = head + entry
    return data + b"\x00" * (8192 - len(data))


# --- minimal DER / BER for signed profiles -------------------------------------------------

def _tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        return bytes([tag, n]) + value
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + value


def _ber(tag: int, *parts: bytes) -> bytes:
    return bytes([tag, 0x80]) + b"".join(parts) + b"\x00\x00"


_OID_SIGNED = _tlv(0x06, bytes.fromhex("2a864886f70d010702"))
_OID_DATA = _tlv(0x06, bytes.fromhex("2a864886f70d010701"))


def _cms(content: bytes) -> bytes:
    sd = _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x31, b"")
              + _tlv(0x30, _OID_DATA + _tlv(0xA0, _tlv(0x04, content))) + _tlv(0x31, b""))
    return _tlv(0x30, _OID_SIGNED + _tlv(0xA0, sd))


def _ber_cms(content: bytes | None, *, chunk: int = 64) -> bytes:
    """Apple-style indefinite-length CMS with a multi-chunk constructed OCTET STRING."""
    encap = [_OID_DATA]
    if content is not None:
        pieces = [_tlv(0x04, content[i:i + chunk]) for i in range(0, len(content), chunk)]
        encap.append(_ber(0xA0, _ber(0x24, *pieces)))
    sd = _ber(0x30, _tlv(0x02, b"\x01"), _tlv(0x31, b""), _ber(0x30, *encap), _tlv(0x31, b""))
    return _ber(0x30, _OID_SIGNED, _ber(0xA0, sd))


MOBILECONFIG = {
    "PayloadContent": [], "PayloadType": "Configuration",
    "PayloadIdentifier": "test.synthetic.profile",
    "PayloadUUID": "00000000-0000-0000-0000-000000000001",
}
PROVISION = {
    "AppIDName": "Synthetic Demo", "TeamIdentifier": ["TEAM000001"],
    "Entitlements": {"application-identifier": "TEAM000001.test.synthetic.demo"},
}
BUNDLE_INFO = plistlib.dumps({"CFBundleExecutable": "Demo",
                              "CFBundleIdentifier": "test.synthetic.demo"})


# --- kind helpers --------------------------------------------------------------------------

def test_kind_sets_and_platforms() -> None:
    assert ANDROID_KINDS.isdisjoint(IOS_KINDS) and IOS_KINDS.isdisjoint(WINDOWS_KINDS)
    assert KNOWN_SAMPLE_KINDS == ANDROID_KINDS | IOS_KINDS | WINDOWS_KINDS
    assert is_android_kind(KIND_APK_SPLIT_DIR) and not is_android_kind(KIND_IOS_IPA)
    assert platform_for_kind(KIND_ANDROID_APK) == "android"
    assert platform_for_kind(KIND_IOS_PROFILE) == "ios"
    assert platform_for_kind(KIND_WINDOWS_MSI) == "windows"
    with pytest.raises(ValueError):
        platform_for_kind("unknown")


# --- single-file magic ---------------------------------------------------------------------

@pytest.mark.parametrize("fname", ["app.exe", "app.bin", "disguised.apk"])
def test_windows_pe(tmp_path: Path, fname: str) -> None:
    assert detect_sample_kind(_write(tmp_path / fname, _pe())) == KIND_WINDOWS_PE


def test_windows_pe_header_beyond_first_read(tmp_path: Path) -> None:
    assert detect_sample_kind(_write(tmp_path / "far.bin", _pe_far_header())) == KIND_WINDOWS_PE


def test_mz_without_pe_signature_is_not_pe(tmp_path: Path) -> None:
    data = bytearray(_pe())
    data[0x80:0x84] = b"NE\x00\x00"
    assert detect_sample_kind(_write(tmp_path / "dos.bin", bytes(data))) == KIND_ANDROID_APK


@pytest.mark.parametrize("fname", ["setup.msi", "blob.bin"])
def test_windows_msi(tmp_path: Path, fname: str) -> None:
    data = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" + b"\x00" * 504
    assert detect_sample_kind(_write(tmp_path / fname, data)) == KIND_WINDOWS_MSI


@pytest.mark.parametrize(
    "data",
    [
        THIN64_ARM64,
        _thin_macho(b"\xfe\xed\xfa\xcf", 0x01000007),
        _thin_macho(b"\xce\xfa\xed\xfe", 12),
        _thin_macho(b"\xfe\xed\xfa\xce", 7),
        _thin_macho(b"\xce\xfa\xed\xfe", 18, size=28),
        _fat_macho(),
        _fat64_macho(),
    ],
    ids=["thin64le", "thin64be", "thin32le", "thin32be", "thin32-min", "fat", "fat64"],
)
def test_ios_macho(tmp_path: Path, data: bytes) -> None:
    assert detect_sample_kind(_write(tmp_path / "Demo", data)) == KIND_IOS_MACHO


@pytest.mark.parametrize(
    "data",
    [
        b"\xcf\xfa\xed\xfe",
        _thin_macho(b"\xcf\xfa\xed\xfe", 0x0100000C, size=31),
        _thin_macho(b"\xce\xfa\xed\xfe", 12, size=27),
        _thin_macho(b"\xcf\xfa\xed\xfe", 0),
        _thin_macho(b"\xcf\xfa\xed\xfe", 0xFF00000C),
        _thin_macho(b"\xfe\xed\xfa\xce", 99),
        _fat_macho([(0x0100000C, 4096, 8192 + 4096, 12)], size=8192),
        _fat_macho([(0xFF000007, 4096, 4096, 12)], size=8192),
        _fat_macho([], nfat=16, size=28),
        _fat_macho([(0x0100000C, 16, 4096, 12)], size=8192),
        _fat_macho([(0x0100000C, 4096, 16, 12)], size=8192),
        _fat_macho([(0x0100000C, 4096, 4096, 32)], size=8192),
        _fat_macho([(0x0100000C, 4096, 4096, 12), (0x99, 4096, 4096, 12)], size=8192),
    ],
    ids=[
        "thin-4-bytes", "thin64-short", "thin32-short", "thin-cpu-zero", "thin-cpu-abi",
        "thin-cpu-unknown", "fat-slice-out-of-bounds", "fat-cpu-ff-abi", "fat-16-on-28-bytes",
        "fat-slice-overlaps-table", "fat-slice-too-small", "fat-align-too-big",
        "fat-second-arch-bad",
    ],
)
def test_malformed_macho_rejected(tmp_path: Path, data: bytes) -> None:
    assert detect_sample_kind(_write(tmp_path / "Demo", data)) != KIND_IOS_MACHO


def test_java_class_is_not_macho(tmp_path: Path) -> None:
    data = b"\xca\xfe\xba\xbe\x00\x00\x00\x3d" + b"\x00" * 64
    assert detect_sample_kind(_write(tmp_path / "Main.class", data)) != KIND_IOS_MACHO


def test_fat_header_with_unknown_cpu_is_not_macho(tmp_path: Path) -> None:
    data = struct.pack(">IIIIIII", 0xCAFEBABE, 1, 0x99, 0, 0, 0, 0) + b"\x00" * 64
    assert detect_sample_kind(_write(tmp_path / "x.bin", data)) != KIND_IOS_MACHO


# --- ZIP containers ------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("fname", "members"),
    [
        ("a.apk", {"AndroidManifest.xml": b"\x03\x00", "classes.dex": b"dex\n035\x00"}),
        ("a.zip", {"classes2.dex": b"dex\n035\x00"}),
        ("bundle.xapk", {"base.apk": b"PK", "manifest.json": b"{}"}),
        ("bundle.apks", {"base.apk": b"PK", "split_config.arm64_v8a.apk": b"PK"}),
    ],
)
def test_android_apk_zip(tmp_path: Path, fname: str, members: dict[str, bytes]) -> None:
    assert detect_sample_kind(_write(tmp_path / fname, _zip(members))) == KIND_ANDROID_APK


def test_zip_with_nested_apk_needs_split_suffix(tmp_path: Path) -> None:
    data = _zip({"base.apk": b"PK", "manifest.json": b"{}"})
    assert detect_sample_kind(_write(tmp_path / "bundle.zip", data)) == KIND_WINDOWS_ZIP


@pytest.mark.parametrize("data", [b"", b"not a zip at all", b"PK\x03\x04trunc"])
def test_empty_or_corrupt_apk_falls_back_to_android(tmp_path: Path, data: bytes) -> None:
    assert detect_sample_kind(_write(tmp_path / "broken.apk", data)) == KIND_ANDROID_APK


@pytest.mark.parametrize("fname", ["Demo.ipa", "Demo.zip", "Demo.apk"])
def test_ios_ipa(tmp_path: Path, fname: str) -> None:
    data = _zip({"Payload/Demo.app/Info.plist": b"<plist/>", "Payload/Demo.app/Demo": b"\xcf"})
    assert detect_sample_kind(_write(tmp_path / fname, data)) == KIND_IOS_IPA


def test_ipa_suffix_with_only_directories(tmp_path: Path) -> None:
    data = _zip({"Payload/": b"", "Payload/Demo.app/": b""})
    assert detect_sample_kind(_write(tmp_path / "Demo.ipa", data)) == KIND_IOS_IPA


@pytest.mark.parametrize(
    "members",
    [
        {"app/app.exe": b"MZ"},
        {"resources/app.asar": b"\x04\x00"},
        {"run.ps1": b"Write-Output 1"},
        {"resources/app/package.json": b"{}"},
        {"readme.txt": b"synthetic"},
    ],
)
def test_windows_zip(tmp_path: Path, members: dict[str, bytes]) -> None:
    assert detect_sample_kind(_write(tmp_path / "pkg.zip", _zip(members))) == KIND_WINDOWS_ZIP


def test_zip_entries_full_central_directory(tmp_path: Path) -> None:
    path = _write(tmp_path / "ok.zip", _zip({"a.txt": b"abc", "b/c.txt": b""}))
    assert _entries(path) == [("a.txt", 3), ("b/c.txt", 0)]


def test_prefixed_zip_with_unadjusted_offsets_is_not_parsed(tmp_path: Path) -> None:
    path = _write(tmp_path / "sfx.zip", b"\x00" * 512 + _zip({"run.ps1": b"synthetic"}))
    assert _entries(path) is None
    assert detect_sample_kind(path) == KIND_ANDROID_APK


def test_central_directory_bomb_rejected_before_allocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eocd = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, 500 * 1024 * 1024, 0, 0)
    path = _write(tmp_path / "bomb.zip", b"PK\x03\x04" + b"\x00" * 64 + eocd)
    sizes: list[int] = []
    real_pread = sample_intake._pread

    def spy(fd: int, offset: int, size: int) -> bytes:
        sizes.append(size)
        return real_pread(fd, offset, size)

    monkeypatch.setattr(sample_intake, "_pread", spy)
    assert detect_sample_kind(path) == KIND_ANDROID_APK  # invalid CD: never a ZIP verdict
    assert max(sizes) < 1024 * 1024


def test_spoofed_eocd_in_comment_does_not_hijack(tmp_path: Path) -> None:
    members = {"AndroidManifest.xml": b"\x03\x00"}
    trailing = b"PK\x05\x06" + b"\x00" * 18 + b"synthetic"
    path = _write(tmp_path / "c1.bin", _zip(members, comment=trailing))
    assert _entries(path) == [("AndroidManifest.xml", 2)]
    assert detect_sample_kind(path) == KIND_ANDROID_APK
    multi_disk = b"PK\x05\x06" + struct.pack("<HHHHIIH", 1, 0, 0, 0, 0, 0, 0)
    path = _write(tmp_path / "c2.zip", _zip({"run.ps1": b"x"}, comment=multi_disk))
    assert _entries(path) == [("run.ps1", 1)]
    assert detect_sample_kind(path) == KIND_WINDOWS_ZIP


def _locate_cd(data: bytes) -> int:
    return data.index(b"PK\x01\x02")


def test_truncated_central_directory_entry_rejected(tmp_path: Path) -> None:
    data = bytearray(_zip({"run.ps1": b"x"}))
    struct.pack_into("<H", data, _locate_cd(bytes(data)) + 28, 0xFFFF)  # name_len past CD end
    path = _write(tmp_path / "t.zip", bytes(data))
    assert _entries(path) is None
    assert detect_sample_kind(path) == KIND_ANDROID_APK


def test_central_directory_entry_count_mismatch_rejected(tmp_path: Path) -> None:
    data = bytearray(_zip({"run.ps1": b"x"}))
    eocd = bytes(data).rindex(b"PK\x05\x06")
    struct.pack_into("<HH", data, eocd + 8, 2, 2)
    assert _entries(_write(tmp_path / "n.zip", bytes(data))) is None
    data = bytearray(_zip({"run.ps1": b"x"}))
    data[_locate_cd(bytes(data)):_locate_cd(bytes(data)) + 4] = b"PK\x09\x09"
    assert _entries(_write(tmp_path / "s.zip", bytes(data))) is None


def _zip64(members: dict[str, bytes], *, total_disks: int = 1) -> bytes:
    plain = _zip(members)
    eocd = plain.rindex(b"PK\x05\x06")
    _d, _cd, _dt, total, cd_size, cd_offset, _c = struct.unpack_from("<HHHHIIH", plain, eocd + 4)
    z64_off = cd_offset + cd_size
    record = (b"PK\x06\x06" + struct.pack("<Q", 44) + struct.pack("<HH", 45, 45)
              + struct.pack("<LL", 0, 0) + struct.pack("<QQQQ", total, total, cd_size, cd_offset))
    locator = b"PK\x06\x07" + struct.pack("<LQL", 0, z64_off, total_disks)
    end = b"PK\x05\x06" + struct.pack(
        "<HHHHIIH", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0
    )
    return plain[:z64_off] + record + locator + end


def test_zip64_end_records_validated(tmp_path: Path) -> None:
    good = _write(tmp_path / "z64.zip", _zip64({"AndroidManifest.xml": b"\x03\x00"}))
    assert _entries(good) == [("AndroidManifest.xml", 2)]
    assert detect_sample_kind(good) == KIND_ANDROID_APK
    bad = _write(tmp_path / "z64bad.zip", _zip64({"run.ps1": b"x"}, total_disks=2))
    assert _entries(bad) is None


# --- iOS profiles --------------------------------------------------------------------------

@pytest.mark.parametrize("fmt", [plistlib.FMT_XML, plistlib.FMT_BINARY])
def test_mobileconfig_plain(tmp_path: Path, fmt: plistlib.PlistFormat) -> None:
    data = plistlib.dumps(MOBILECONFIG, fmt=fmt)
    assert detect_sample_kind(_write(tmp_path / "p.mobileconfig", data)) == KIND_IOS_PROFILE


@pytest.mark.parametrize(
    ("fname", "obj"), [("p.mobileprovision", PROVISION), ("s.mobileconfig", MOBILECONFIG)]
)
def test_cms_signed_profiles(tmp_path: Path, fname: str, obj: dict[str, Any]) -> None:
    data = _cms(plistlib.dumps(obj))
    assert detect_sample_kind(_write(tmp_path / fname, data)) == KIND_IOS_PROFILE


def test_ber_signed_provisioning_profile(tmp_path: Path) -> None:
    body = plistlib.dumps(PROVISION)
    data = (b"\x30\x80" + _OID_SIGNED + b"\xa0\x80\x30\x80\x02\x01\x01\x31\x00\x30\x80"
            + _OID_DATA + b"\xa0\x80\x24\x80" + _tlv(0x04, body) + b"\x00" * 12)
    assert detect_sample_kind(_write(tmp_path / "p.mobileprovision", data)) == KIND_IOS_PROFILE


@pytest.mark.parametrize(("fname", "obj"),
                         [("m.mobileprovision", PROVISION), ("m.mobileconfig", MOBILECONFIG)])
def test_ber_multi_chunk_profile_accepted(tmp_path: Path, fname: str, obj: dict[str, Any]) -> None:
    body = plistlib.dumps(obj)
    data = _ber_cms(body, chunk=50)
    assert data.count(b"\x04\x32") >= 3  # really split into several primitive chunks
    assert detect_sample_kind(_write(tmp_path / fname, data)) == KIND_IOS_PROFILE


def test_ber_detached_profile_with_appended_plist_rejected(tmp_path: Path) -> None:
    data = _ber_cms(None) + plistlib.dumps(PROVISION)
    assert detect_sample_kind(_write(tmp_path / "d.mobileprovision", data)) != KIND_IOS_PROFILE
    opaque = _ber_cms(b"synthetic opaque content") + plistlib.dumps(MOBILECONFIG)
    assert detect_sample_kind(_write(tmp_path / "o.mobileconfig", opaque)) != KIND_IOS_PROFILE


def test_ber_profile_with_plist_outside_encap_rejected(tmp_path: Path) -> None:
    body = plistlib.dumps(PROVISION)
    sd = _ber(0x30, _tlv(0x02, b"\x01"), _tlv(0x31, b""), _ber(0x30, _OID_DATA),
              _ber(0xA1, _tlv(0x04, body)), _tlv(0x31, b""))
    data = _ber(0x30, _OID_SIGNED, _ber(0xA0, sd))
    assert detect_sample_kind(_write(tmp_path / "x.mobileprovision", data)) != KIND_IOS_PROFILE


def test_profile_with_stray_eocd_stays_profile(tmp_path: Path) -> None:
    obj = dict(PROVISION, DeveloperCertificates=[b"PK\x05\x06" + b"\x00" * 18])
    for fname, data in [
        ("s.mobileprovision", _cms(plistlib.dumps(obj, fmt=plistlib.FMT_BINARY))),
        ("b.mobileprovision", _ber_cms(plistlib.dumps(obj, fmt=plistlib.FMT_BINARY))),
        ("u.mobileprovision", plistlib.dumps(obj, fmt=plistlib.FMT_BINARY)),
    ]:
        assert b"PK\x05\x06" + b"\x00" * 18 in data
        path = _write(tmp_path / fname, data)
        assert _entries(path) is None
        assert detect_sample_kind(path) == KIND_IOS_PROFILE


def test_plist_without_profile_keys_is_not_profile(tmp_path: Path) -> None:
    data = plistlib.dumps({"CFBundleIdentifier": "test.synthetic.demo"})
    assert detect_sample_kind(_write(tmp_path / "Info.plist", data)) == KIND_ANDROID_APK


@pytest.mark.parametrize("decl", [b"<!ENTITY", b"<!entity"])
def test_xml_entity_rejected(tmp_path: Path, decl: bytes) -> None:
    data = (b'<?xml version="1.0"?>\n<!DOCTYPE plist [' + decl + b' x "PayloadUUID">]>\n'
            b"<plist><dict><key>PayloadType</key><string>&x;</string>"
            b"<key>PayloadUUID</key><string>u</string></dict></plist>")
    assert detect_sample_kind(_write(tmp_path / "e.mobileconfig", data)) != KIND_IOS_PROFILE
    assert sample_intake._profile_dict(data) is None


def test_profile_dict_encoding_gate() -> None:
    xml = plistlib.dumps(MOBILECONFIG)
    assert sample_intake._profile_dict(xml) == MOBILECONFIG
    assert sample_intake._profile_dict(b"\xef\xbb\xbf" + xml) == MOBILECONFIG
    utf16 = xml.decode("utf-8").encode("utf-16")
    assert utf16[:2] in (b"\xff\xfe", b"\xfe\xff")
    assert sample_intake._profile_dict(utf16) is None
    assert sample_intake._profile_dict(b"junk" + xml) is None


def test_cms_with_trailing_forged_plist_is_not_profile(tmp_path: Path) -> None:
    data = _cms(b"opaque") + plistlib.dumps(MOBILECONFIG)
    assert detect_sample_kind(_write(tmp_path / "f.mobileconfig", data)) != KIND_IOS_PROFILE


# --- directories ---------------------------------------------------------------------------

def test_ios_dir_bundle_and_payload(tmp_path: Path) -> None:
    app = tmp_path / "Demo.app"
    _write(app / "Info.plist", plistlib.dumps({"CFBundleExecutable": "Demo"}))
    _write(app / "Demo", b"\xcf\xfa\xed\xfe")
    assert detect_sample_kind(app) == KIND_IOS_DIR
    unpacked = tmp_path / "unpacked"
    _write(unpacked / "Payload" / "Demo.app" / "embedded.mobileprovision", b"\x30")
    assert detect_sample_kind(unpacked) == KIND_IOS_DIR
    info_only = tmp_path / "info_only"
    _write(info_only / "Payload" / "Demo.app" / "Info.plist", BUNDLE_INFO)
    assert detect_sample_kind(info_only) == KIND_IOS_DIR


def test_literal_dot_app_dir_rejected(tmp_path: Path) -> None:
    bare = tmp_path / ".app"
    _write(bare / "Info.plist", BUNDLE_INFO)
    _write(bare / "Demo", b"\xcf\xfa\xed\xfe")
    assert detect_sample_kind(bare) != KIND_IOS_DIR
    payload = tmp_path / "payload_root"
    _write(payload / "Payload" / ".app" / "Info.plist", BUNDLE_INFO)
    _write(payload / "Payload" / ".app" / "embedded.mobileprovision", b"\x30")
    assert detect_sample_kind(payload) != KIND_IOS_DIR


@pytest.mark.parametrize(
    "info", [b"", b"not a plist", plistlib.dumps({"Unrelated": "synthetic"})],
    ids=["empty", "garbage", "no-bundle-keys"],
)
def test_ios_dir_requires_bundle_info_plist(tmp_path: Path, info: bytes) -> None:
    app = tmp_path / "Demo.app"
    _write(app / "Info.plist", info)
    _write(app / "Demo", b"\xcf\xfa\xed\xfe")
    _write(app / "embedded.mobileprovision", b"\x30")
    assert detect_sample_kind(app) != KIND_IOS_DIR
    payload = tmp_path / "unpacked"
    _write(payload / "Payload" / "Demo.app" / "Info.plist", info)
    assert detect_sample_kind(payload) != KIND_IOS_DIR


def test_windows_dir(tmp_path: Path) -> None:
    electron = tmp_path / "electron"
    _write(electron / "resources" / "app.asar", b"\x04\x00")
    assert detect_sample_kind(electron) == KIND_WINDOWS_DIR
    native = tmp_path / "native"
    _write(native / "Demo.exe", _pe())
    assert detect_sample_kind(native) == KIND_WINDOWS_DIR


def test_apk_split_dir(tmp_path: Path) -> None:
    splits = tmp_path / "splits"
    _write(splits / "base.apk", b"PK")
    _write(splits / "split_config.arm64_v8a.apk", b"PK")
    assert detect_sample_kind(splits) == KIND_APK_SPLIT_DIR
    single = tmp_path / "single"
    _write(single / "base.apk", b"PK")
    assert detect_sample_kind(single) == KIND_APK_SPLIT_DIR
    empty = tmp_path / "empty"
    empty.mkdir()
    assert detect_sample_kind(empty) == KIND_APK_SPLIT_DIR


@pytest.mark.parametrize(
    "extra",
    [
        {"adb.exe": _pe()},
        {"Info.plist": b""},
        {"Info.plist": BUNDLE_INFO, "embedded.mobileprovision": b"\x30"},
        {"resources/app.asar": b"\x04\x00"},
    ],
    ids=["helper-exe", "empty-info-plist", "valid-info-plist", "asar"],
)
def test_split_dir_wins_over_helpers(tmp_path: Path, extra: dict[str, bytes]) -> None:
    splits = tmp_path / "splits"
    _write(splits / "base.apk", b"PK")
    _write(splits / "split_config.en.apk", b"PK")
    for rel, data in extra.items():
        _write(splits / rel, data)
    assert detect_sample_kind(splits) == KIND_APK_SPLIT_DIR


def test_symlink_rejected(tmp_path: Path) -> None:
    target = _write(tmp_path / "real.exe", _pe())
    link = tmp_path / "link.exe"
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks unavailable: {exc}")
    with pytest.raises(ValueError, match="symlink_or_reparse_point_rejected"):
        detect_sample_kind(link)
    assert bounded_io.is_symlink_or_reparse_stat(os.lstat(link))
    assert not bounded_io.is_symlink_or_reparse_stat(os.lstat(target))


def test_symlinked_ancestor_rejected(tmp_path: Path) -> None:
    real_dir = tmp_path / "real"
    _write(real_dir / "app.exe", _pe())
    link_dir = tmp_path / "linked"
    try:
        os.symlink(real_dir, link_dir, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks unavailable: {exc}")
    with pytest.raises(ValueError, match="symlink_or_reparse_point_rejected"):
        detect_sample_kind(link_dir / "app.exe")


def test_file_identity_change_rejected(tmp_path: Path) -> None:
    first = _write(tmp_path / "first.exe", _pe())
    second = _write(tmp_path / "second.exe", _pe())
    other_st = os.lstat(second)
    if other_st.st_ino == 0:
        pytest.skip("filesystem without inode numbers")
    with pytest.raises(ValueError, match="file_identity_changed"):
        sample_intake._detect_file(first, other_st)
    assert sample_intake._detect_file(first, os.lstat(first)) == KIND_WINDOWS_PE


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs unavailable")
def test_fifo_rejected_without_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "pipe.apk"
    getattr(os, "mkfifo")(fifo)
    with pytest.raises(ValueError, match="not_a_regular_file"):
        detect_sample_kind(fifo)
    assert sample_intake._read_bounded(fifo, 1024) is None


def test_read_bounded_rejects_non_regular_and_oversized(tmp_path: Path) -> None:
    assert sample_intake._read_bounded(tmp_path, 1024) is None
    assert sample_intake._read_bounded(tmp_path / "absent", 1024) is None
    big = _write(tmp_path / "big.plist", b"x" * 64)
    assert sample_intake._read_bounded(big, 63) is None
    assert sample_intake._read_bounded(big, 64) == b"x" * 64


def test_missing_path_raises_oserror(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        detect_sample_kind(tmp_path / "absent.apk")


# --- loader dispatch -----------------------------------------------------------------------

class _FakeCtx:
    def __init__(self) -> None:
        self.declared_sizes: dict[str, int] | None = {"Info.plist": 3}


def test_loader_rejects_extra_dex_for_non_android(tmp_path: Path) -> None:
    path = _write(tmp_path / "app.exe", _pe())
    with pytest.raises(ApkParseError, match="--extra-dex"):
        load_sample_inprocess(str(path), AnalysisConfig(), extra_dex=["x.dex"])


def test_loader_dispatches_to_test_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[Path, str]] = []

    def fake(p: Path, _config: AnalysisConfig, kind: str) -> Any:
        calls.append((p, kind))
        return _FakeCtx()

    monkeypatch.setitem(sample_loader._TEST_LOADERS, KIND_WINDOWS_PE, fake)
    assert has_test_loader_overrides()
    path = _write(tmp_path / "app.exe", _pe())
    ctx = load_sample_inprocess(str(path), AnalysisConfig())
    assert calls == [(path, KIND_WINDOWS_PE)]
    assert ctx._declared_sizes == {"Info.plist": 3}


def test_test_loader_overrides_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sample_loader, "_TEST_LOADERS", {})
    assert has_test_loader_overrides() is False
    monkeypatch.setitem(sample_loader._TEST_LOADERS, KIND_IOS_IPA, lambda *_a: _FakeCtx())
    assert has_test_loader_overrides() is True
    assert not hasattr(sample_loader, "register_loader")
    assert not hasattr(sample_loader, "unregister_loader")


def test_loader_normalizes_backend_exceptions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(_p: Path, _c: AnalysisConfig, _k: str) -> Any:
        raise KeyError("synthetic")

    monkeypatch.setitem(sample_loader._TEST_LOADERS, KIND_WINDOWS_MSI, boom)
    path = _write(tmp_path / "s.msi", b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" + b"\x00" * 504)
    with pytest.raises(ApkParseError, match="KeyError"):
        load_sample_inprocess(str(path), AnalysisConfig())


def test_loader_backend_missing_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(
        sample_loader._PLATFORM_LOADER_TARGETS, "ios",
        ("fxapk.core._synthetic_absent_backend", "load_ios_sample"),
    )
    path = _write(tmp_path / "Demo", THIN64_ARM64)
    with pytest.raises(SampleBackendUnavailableError, match="尚未启用 ios_macho") as info:
        load_sample_inprocess(str(path), AnalysisConfig())
    assert info.value.sample_kind == KIND_IOS_MACHO
    assert isinstance(info.value, ApkParseError)


def test_backend_unavailable_error_validates_kind() -> None:
    err = SampleBackendUnavailableError(KIND_WINDOWS_ZIP, "synthetic")
    assert err.sample_kind == KIND_WINDOWS_ZIP and str(err) == "synthetic"
    with pytest.raises(ValueError, match="unknown_sample_kind"):
        SampleBackendUnavailableError("nope", "synthetic")


@pytest.mark.parametrize(
    "exc",
    [ImportError("synthetic broken backend"),
     ModuleNotFoundError("synthetic missing dependency", name="synthetic_dependency")],
    ids=["import-error", "missing-dependency"],
)
def test_backend_import_failure_is_parse_error(
    monkeypatch: pytest.MonkeyPatch, exc: ImportError
) -> None:
    def fail(_name: str) -> Any:
        raise exc

    monkeypatch.setattr(sample_loader, "importlib", types.SimpleNamespace(import_module=fail))
    with pytest.raises(ApkParseError, match="依赖加载失败") as info:
        sample_loader.get_platform_loader(KIND_WINDOWS_PE)
    assert not isinstance(info.value, SampleBackendUnavailableError)


def test_backend_without_callable_is_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    module = types.SimpleNamespace(load_windows_sample=None)
    monkeypatch.setattr(sample_loader, "importlib",
                        types.SimpleNamespace(import_module=lambda _n: module))
    with pytest.raises(SampleBackendUnavailableError) as info:
        sample_loader.get_platform_loader(KIND_WINDOWS_DIR)
    assert info.value.sample_kind == KIND_WINDOWS_DIR


def test_loader_android_delegates_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import fxapk.core.apk as apk_mod

    seen: list[tuple[Any, ...]] = []

    def fake_apk(path: str, config: AnalysisConfig, extra_dex: Any = None, **kw: Any) -> str:
        seen.append((path, extra_dex, kw))
        return "android-ctx"

    monkeypatch.setattr(apk_mod, "_load_apk_inprocess", fake_apk)
    path = _write(tmp_path / "a.apk", _zip({"AndroidManifest.xml": b"\x03\x00"}))
    assert load_sample_inprocess(str(path), AnalysisConfig(), extra_dex=["d.dex"]) == "android-ctx"
    assert seen == [(str(path), ["d.dex"],
                     {"jadx_cache_root": None, "jadx_baseline_index": None})]


def test_loader_missing_path_is_parse_error(tmp_path: Path) -> None:
    with pytest.raises(ApkParseError):
        load_sample_inprocess(str(tmp_path / "absent.exe"), AnalysisConfig())


def test_platform_loader_unknown_kind() -> None:
    with pytest.raises(ValueError):
        sample_loader.get_platform_loader("nope")


# --- directory bundle digest ---------------------------------------------------------------

def test_directory_bundle_digest_deterministic_and_order_independent() -> None:
    entries = [("Info.plist", b"<plist/>"), ("Demo", b"\xcf\xfa"), ("a/b.txt", b"")]
    first = compute_directory_bundle_digest(entries)
    assert first == compute_directory_bundle_digest(list(reversed(entries)))
    assert len(first) == 64
    assert first != compute_directory_bundle_digest([("Info.plist", b"<plist/>")])
    # Length framing: moving bytes between name and content changes the digest.
    assert compute_directory_bundle_digest([("ab", b"c")]) != compute_directory_bundle_digest(
        [("a", b"bc")]
    )
    with pytest.raises(ValueError, match="duplicate_bundle_entry"):
        compute_directory_bundle_digest([("x", b"1"), ("x", b"2")])


def test_directory_bundle_digest_nfc_and_input_validation() -> None:
    nfd, nfc = "Re\u0301sume\u0301.txt", "R\u00e9sum\u00e9.txt"
    assert compute_directory_bundle_digest([(nfd, b"1")]) == compute_directory_bundle_digest(
        [(nfc, b"1")]
    )
    with pytest.raises(ValueError, match="duplicate_bundle_entry"):
        compute_directory_bundle_digest([(nfd, b"1"), (nfc, b"2")])
    with pytest.raises(ValueError, match="empty_directory_bundle"):
        compute_directory_bundle_digest([])
    for bad in ("", "a\x00b"):
        with pytest.raises(ValueError, match="invalid_bundle_entry_name"):
            compute_directory_bundle_digest([(bad, b"1")])


def test_intake_module_is_stdlib_only() -> None:
    import ast

    for module in (sample_intake, sample_loader):
        tree = ast.parse(Path(str(module.__file__)).read_text(encoding="utf-8"))
        names = {
            alias.name.split(".")[0]
            for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names
        } | {
            (node.module or "").split(".")[0]
            for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
        }
        assert not names & {"androguard", "requests", "marshal", "pickle"}
