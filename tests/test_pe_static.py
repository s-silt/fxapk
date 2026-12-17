"""Bounded PE static parsing (synthetic fixtures only; no real binaries or identities)."""

from __future__ import annotations

import ast
import hashlib
import json
import random
import struct
import uuid
from dataclasses import dataclass
from pathlib import Path

import pytest

from fxapk.core import pe_static
from fxapk.core.pe_static import SPC_INDIRECT_DATA_OID, parse_pe
from tests.test_macho_static import _extract_issuer_and_serial_tlv, make_cert, oid, seq, tlv

HDR = 0x400
SEC_RAW = 0x1000
TEXT_CHARS = 0x60000020
RDATA_CHARS = 0x40000040
DATA_CHARS = 0xC0000040
RSRC_CHARS = 0x40000040
PDB_GUID = uuid.UUID("3f2504e0-4f89-11d3-9a0c-0305e82c3301")
MVID = uuid.UUID("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")
OVERLAY = b"FXOVLSYN" * 2


# --- synthetic PE builder -----------------------------------------------------------------------


@dataclass
class S:
    name: bytes
    va: int
    data: bytes
    chars: int = RDATA_CHARS
    raw_off: int | None = None
    raw_size: int | None = None


class Sec:
    def __init__(self, va: int) -> None:
        self.va = va
        self.buf = bytearray()

    def add(self, data: bytes, align: int = 4) -> int:
        while len(self.buf) % align:
            self.buf.append(0)
        rva = self.va + len(self.buf)
        self.buf += data
        return rva

    def patch(self, rva: int, data: bytes) -> None:
        off = rva - self.va
        self.buf[off:off + len(data)] = data

    def data(self) -> bytes:
        return bytes(self.buf)


def file_off(index: int, rva: int, va: int) -> int:
    return HDR + SEC_RAW * index + (rva - va)


def build_pe(sections: list[S], *, is64: bool = True, dirs: dict[int, tuple[int, int]] | None = None,
             characteristics: int = 0x0022, overlay: bytes = b"", win_certs: bytes | None = None,
             nrva: int = 16, nsec_override: int | None = None) -> bytes:
    dd = dict(dirs or {})
    body = bytearray(SEC_RAW * len(sections))
    if win_certs is not None:
        dd[4] = (HDR + len(body) + len(overlay), len(win_certs))
    size_opt = 0xF0 if is64 else 0xE0
    if is64:
        opt = struct.pack("<HBBIIIII", 0x20B, 14, 0, 0, 0, 0, 0x1000, 0x1000)
        opt += struct.pack("<Q", 0x140000000)
    else:
        opt = struct.pack("<HBBIIIIII", 0x10B, 14, 0, 0, 0, 0, 0x1000, 0x1000, 0x2000)
        opt += struct.pack("<I", 0x400000)
    opt += struct.pack("<IIHHHHHHIIIIHH", 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x10000, HDR,
                       0, 2, 0x8160)
    tail_fmt = "<QQQQII" if is64 else "<IIIIII"
    opt += struct.pack(tail_fmt, 0x100000, 0x1000, 0x100000, 0x1000, 0, nrva)
    for index in range(16):
        opt += struct.pack("<II", *dd.get(index, (0, 0)))
    assert len(opt) == size_opt
    header = bytearray(HDR)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x80)
    header[0x80:0x84] = b"PE\x00\x00"
    nsec = len(sections) if nsec_override is None else nsec_override
    struct.pack_into("<HHIIIHH", header, 0x84, 0x8664 if is64 else 0x14C, nsec, 0x5F5E1000,
                     0, 0, size_opt, characteristics)
    header[0x98:0x98 + size_opt] = opt
    sec_tab = 0x98 + size_opt
    for index, sec in enumerate(sections):
        raw_off = HDR + SEC_RAW * index if sec.raw_off is None else sec.raw_off
        raw_size = SEC_RAW if sec.raw_size is None else sec.raw_size
        struct.pack_into("<8sIIIIIIHHI", header, sec_tab + 40 * index, sec.name,
                         max(len(sec.data), 1), sec.va, raw_size, raw_off, 0, 0, 0, 0, sec.chars)
        if sec.raw_off is None:
            body[SEC_RAW * index:SEC_RAW * index + len(sec.data)] = sec.data
    return bytes(header) + bytes(body) + overlay + (win_certs or b"")


def add_imports(sec: Sec, imports: list[tuple[str, list[str | int]]], *, is64: bool,
                use_int: bool = True) -> tuple[int, int]:
    desc_rva = sec.add(b"\x00" * 20 * (len(imports) + 1))
    tsz = 8 if is64 else 4
    flag = 1 << 63 if is64 else 1 << 31
    for index, (dll, syms) in enumerate(imports):
        name_rva = sec.add(dll.encode() + b"\x00", 2)
        values = [
            flag | sym if isinstance(sym, int) else sec.add(b"\x00\x00" + sym.encode() + b"\x00", 2)
            for sym in syms
        ]
        packed = b"".join(v.to_bytes(tsz, "little") for v in values) + b"\x00" * tsz
        int_rva = sec.add(packed, 8) if use_int else 0
        iat_rva = sec.add(packed, 8)
        sec.patch(desc_rva + 20 * index, struct.pack("<IIIII", int_rva, 0, 0, name_rva, iat_rva))
    return desc_rva, 20 * (len(imports) + 1)


def expected_imphash(imports: list[tuple[str, list[str | int]]]) -> str:
    parts: list[str] = []
    for dll, syms in imports:
        lib = dll.lower()
        base, _, ext = lib.rpartition(".")
        if base and ext in {"dll", "ocx", "sys"}:
            lib = base
        parts.extend(f"{lib}.{f'ord{s}' if isinstance(s, int) else s.lower()}" for s in syms)
    import_symbols_csv = ",".join(parts)
    return hashlib.md5(import_symbols_csv.encode("ascii"), usedforsecurity=False).hexdigest()


def add_exports(sec: Sec, dll_name: str, names: list[str]) -> tuple[int, int]:
    name_rvas = [sec.add(n.encode() + b"\x00", 1) for n in names]
    dll_rva = sec.add(dll_name.encode() + b"\x00", 1)
    funcs = sec.add(b"".join(struct.pack("<I", 0x1000 + i) for i in range(len(names))))
    names_arr = sec.add(b"".join(struct.pack("<I", r) for r in name_rvas))
    ords = sec.add(b"".join(struct.pack("<H", i) for i in range(len(names))), 2)
    exp = sec.add(struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, dll_rva, 1, len(names), len(names),
                              funcs, names_arr, ords))
    return exp, 40


def rsrc_dir(entries: list[tuple[int, int]]) -> bytes:
    return struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(entries)) + b"".join(
        struct.pack("<II", a, b) for a, b in entries
    )


def build_rsrc(va: int, leaves: list[tuple[int, bytes]]) -> bytes:
    root_size = 16 + 8 * len(leaves)
    per = 24 + 24 + 16
    blob_base = root_size + per * len(leaves)
    out = bytearray(rsrc_dir([(t, 0x80000000 | (root_size + per * i))
                              for i, (t, _) in enumerate(leaves)]))
    blobs = bytearray()
    blob_offs: list[int] = []
    for _, data in leaves:
        while (blob_base + len(blobs)) % 4:
            blobs.append(0)
        blob_offs.append(blob_base + len(blobs))
        blobs += data
    for index, (_, data) in enumerate(leaves):
        t_off = root_size + per * index
        out += rsrc_dir([(1, 0x80000000 | (t_off + 24))])
        out += rsrc_dir([(0x409, t_off + 48)])
        out += struct.pack("<IIII", va + blob_offs[index], len(data), 0, 0)
    return bytes(out + blobs)


def _pad4(data: bytes) -> bytes:
    return data + b"\x00" * (-len(data) % 4)


def ver_node(key: str, value: bytes = b"", wtype: int = 1,
             children: tuple[bytes, ...] = ()) -> bytes:
    body = _pad4(b"\x00" * 6 + key.encode("utf-16-le") + b"\x00\x00") + value
    if children:
        body = _pad4(body) + b"".join(_pad4(c) for c in children)
    vlen = len(value) // 2 if wtype == 1 else len(value)
    return struct.pack("<HHH", len(body), vlen, wtype) + body[6:]


def version_blob(strings: dict[str, str]) -> bytes:
    kids = tuple(ver_node(k, (v + "\x00").encode("utf-16-le")) for k, v in strings.items())
    sfi = ver_node("StringFileInfo", children=(ver_node("040904b0", children=kids),))
    var = ver_node("VarFileInfo", children=(ver_node("Translation", b"\x09\x04\xb0\x04", 0),))
    fixed = struct.pack("<13I", 0xFEEF04BD, 0x10000, *([0] * 11))
    return ver_node("VS_VERSION_INFO", fixed, 0, (var, sfi))


MANIFEST = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    b'<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">'
    b'<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>'
    b'<requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>'
    b"</requestedPrivileges></security></trustInfo></assembly>"
)
DTD_MANIFEST = (
    b'<?xml version="1.0"?><!DOCTYPE assembly [<!ENTITY x "requireAdministrator">]>'
    b'<assembly><requestedExecutionLevel level="&x;" uiAccess="true"/></assembly>'
)


def authenticode_cms(certs: list[bytes], *, include_signer: bool = True, signer_index: int = 0,
                     content_oid: str = SPC_INDIRECT_DATA_OID) -> bytes:
    sha256_alg = seq(oid("2.16.840.1.101.3.4.2.1"), tlv(0x05, b""))
    spc = seq(seq(oid("1.3.6.1.4.1.311.2.1.15"), seq()), seq(sha256_alg, tlv(0x04, b"\x11" * 32)))
    fields = [tlv(0x02, b"\x01"), tlv(0x31, sha256_alg), seq(oid(content_oid), tlv(0xA0, spc))]
    if certs:
        fields.append(tlv(0xA0, b"".join(certs)))
    signer_infos = b""
    if certs and include_signer:
        issuer_tlv, serial_tlv = _extract_issuer_and_serial_tlv(certs[signer_index])
        rsa_alg = seq(oid("1.2.840.113549.1.1.1"), tlv(0x05, b""))
        signer_infos = seq(tlv(0x02, b"\x01"), seq(issuer_tlv, serial_tlv), sha256_alg, rsa_alg,
                           tlv(0x04, b"\x5a" * 32))
    fields.append(tlv(0x31, signer_infos))
    return seq(oid("1.2.840.113549.1.7.2"), tlv(0xA0, seq(*fields)))


def win_cert(blob: bytes, ctype: int = 2) -> bytes:
    rec = struct.pack("<IHH", 8 + len(blob), 0x0200, ctype) + blob
    return rec + b"\x00" * (-len(rec) % 8)


LEAF = make_cert("Synthetic Leaf", serial=0x123456)
INTER = make_cert("Synthetic Intermediate", serial=0x234567)
IMPORTS: list[tuple[str, list[str | int]]] = [
    ("KERNEL32.dll", ["CreateFileW", "ReadFile"]),
    ("WS2_32.dll", ["connect"]),
    ("SYNTHHOOK.ocx", [7]),
    ("advapi32", ["RegOpenKeyExW"]),
]
VERSION = {
    "CompanyName": "Synthetic Corp \u5408\u6210",
    "OriginalFilename": "synthetic.exe",
    "ProductVersion": "1.2.3.4",
}
U16_URL = "https://cdn.synthetic.test/u16"
CJK = "\u6d4b\u8bd5\u4e2d\u6587\u5b57\u7b26\u4e32"


def build_full_pe() -> bytes:
    rd = Sec(0x2000)
    rd.add(b"\x00https://api.synthetic.test/v1/login\x00")
    rd.add(U16_URL.encode("utf-16-le") + b"\x00\x00", 2)
    rd.add(CJK.encode("utf-16-le") + b"\x00\x00", 2)
    imp = add_imports(rd, IMPORTS, is64=True)
    exp = add_exports(rd, "synthetic.dll", ["ExportAlpha", "ExportBeta"])
    cv = b"RSDS" + PDB_GUID.bytes_le + struct.pack("<I", 3) + b"C:\\build\\synthetic\\app.pdb\x00"
    cv_rva = rd.add(cv)
    dbg_rva = rd.add(struct.pack("<IIHHIIII", 0, 0, 0, 0, 2, len(cv), cv_rva,
                                 file_off(1, cv_rva, 0x2000)))
    rsrc = build_rsrc(0x3000, [(16, version_blob(VERSION)), (24, MANIFEST)])
    cms = authenticode_cms([INTER, LEAF], signer_index=1)
    return build_pe(
        [S(b".text", 0x1000, b"\x48\x31\xc0\xc3", TEXT_CHARS), S(b".rdata", 0x2000, rd.data()),
         S(b".rsrc", 0x3000, rsrc, RSRC_CHARS)],
        dirs={0: exp, 1: imp, 2: (0x3000, len(rsrc)), 6: (dbg_rva, 28)},
        characteristics=0x2022, overlay=OVERLAY, win_certs=win_cert(cms),
    )


def _values(res: pe_static.PeParseResult) -> set[str]:
    return {s.value for s in res.strings}


# --- tests --------------------------------------------------------------------------------------


def test_full_pe32_plus_headers_imports_exports_debug_resources_and_signature() -> None:
    raw = build_full_pe()
    res = parse_pe(raw)
    assert res.ok and not res.errors
    assert (res.is_64, res.is_dll, res.arch, res.subsystem_name) == (True, True, "x86_64",
                                                                      "windows_gui")
    assert res.image_base == 0x140000000 and res.entry_point_rva == 0x1000
    assert [s["name"] for s in res.sections] == [".text", ".rdata", ".rsrc"]
    assert res.sections[0]["executable"] and not res.sections[1]["executable"]
    assert res.imports == {
        "kernel32.dll": ["CreateFileW", "ReadFile"], "ws2_32.dll": ["connect"],
        "synthhook.ocx": ["ord7"], "advapi32": ["RegOpenKeyExW"],
    }
    assert res.import_count == 5
    assert res.imphash == expected_imphash(IMPORTS)
    assert res.exports == ["ExportAlpha", "ExportBeta"] and res.export_dll_name == "synthetic.dll"
    assert res.pdb_paths == ["C:\\build\\synthetic\\app.pdb"]
    assert res.pdb_guids == [str(PDB_GUID)]
    assert res.version_info == VERSION
    assert res.requested_execution_level == "requireAdministrator" and res.ui_access is False
    assert "requestedExecutionLevel" in res.manifest_xml
    # Authenticode: leaf signer separated from the intermediate chain certificate.
    assert res.is_signed and res.authenticode_status == "cms_envelope_unverified"
    assert [d.sha256 for d in res.cert_details] == [hashlib.sha256(LEAF).hexdigest()]
    assert [d.sha256 for d in res.cert_chain_details] == [hashlib.sha256(INTER).hexdigest()]
    assert len(res.certificates) == 1 and "Synthetic Leaf" in res.certificates[0].subject
    # Overlay excludes the trailing WIN_CERTIFICATE.
    assert res.overlay_offset == HDR + 3 * SEC_RAW
    assert res.overlay_size == len(OVERLAY) and res.overlay_magic_hex == OVERLAY.hex()
    assert res.security_dir_offset == HDR + 3 * SEC_RAW + len(OVERLAY)
    assert res.security_dir_offset + res.security_dir_size == len(raw)
    values = _values(res)
    assert {"https://api.synthetic.test/v1/login", U16_URL, CJK} <= values
    by_value = {s.value: s for s in res.strings}
    assert by_value[U16_URL].encoding == "utf-16le" and by_value[U16_URL].section == ".rdata"
    login = by_value["https://api.synthetic.test/v1/login"]
    assert raw[login.file_offset:login.file_offset + 8] == b"https://"
    assert res.is_go is False and res.is_rust is False and res.is_dotnet is False


def test_summary_is_json_projection_without_strings_certs_or_xml() -> None:
    res = parse_pe(build_full_pe())
    summary = res.summary()
    json.dumps(summary)
    assert not {"strings", "certificates", "manifest_xml"} & set(summary)
    assert summary["string_count"] == len(res.strings) > 0
    assert summary["mapped_section_count"] == 3
    assert summary["cert_details"][0]["sha256"] == hashlib.sha256(LEAF).hexdigest()


def test_pe32_iat_fallback_and_ordinal_import() -> None:
    imports: list[tuple[str, list[str | int]]] = [("KERNEL32.dll", ["GetProcAddress", 5])]
    idata = Sec(0x2000)
    imp = add_imports(idata, imports, is64=False, use_int=False)
    res = parse_pe(build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS),
                             S(b".idata", 0x2000, idata.data(), DATA_CHARS)],
                            is64=False, dirs={1: imp}))
    assert res.ok and not res.is_64 and res.arch == "x86" and res.image_base == 0x400000
    assert res.imports == {"kernel32.dll": ["GetProcAddress", "ord5"]}
    assert res.imphash == expected_imphash(imports)
    assert res.authenticode_status == "unsigned" and not res.is_signed


def _signed_stub(records: bytes) -> pe_static.PeParseResult:
    return parse_pe(build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS)], win_certs=records))


def test_authenticode_signerless_empty_wrong_oid_and_ambiguous() -> None:
    signerless = _signed_stub(win_cert(authenticode_cms([LEAF], include_signer=False)))
    assert not signerless.is_signed and signerless.authenticode_status == "cms_signerless"
    assert signerless.certificates == []
    assert [d.sha256 for d in signerless.cert_chain_details] == [hashlib.sha256(LEAF).hexdigest()]

    empty = _signed_stub(win_cert(b""))
    assert not empty.is_signed and empty.authenticode_status in {"cms_invalid", "cms_signerless"}
    assert "authenticode:cms_empty" in empty.warnings

    wrong = _signed_stub(win_cert(authenticode_cms([LEAF], content_oid="1.2.840.113549.1.7.1")))
    assert not wrong.is_signed and wrong.authenticode_status == "cms_invalid"
    assert "authenticode_unexpected_content_type:1.2.840.113549.1.7.1" in wrong.warnings
    assert wrong.certificates == []

    twin = LEAF[:-32] + b"\x5b" * 32  # same issuer/serial, different DER
    ambiguous = _signed_stub(win_cert(authenticode_cms([LEAF, twin])))
    assert "authenticode:cms_signer_cert_ambiguous" in ambiguous.warnings
    assert not ambiguous.is_signed and ambiguous.authenticode_status == "cms_signer_cert_missing"
    assert ambiguous.certificates == [] and ambiguous.cert_details == []

    other_type = _signed_stub(win_cert(b"\x01\x02\x03\x04", ctype=0x0001))
    assert other_type.authenticode_status == "cms_unexamined"
    assert "win_certificate_type_unsupported:0x0001" in other_type.warnings


def _us_entry(text: str) -> bytes:
    data = text.encode("utf-16-le")
    blen = len(data) + 1
    hdr = bytes([blen]) if blen < 0x80 else bytes([0x80 | (blen >> 8), blen & 0xFF])
    return hdr + data + b"\x01"


DOTNET_URL = "https://dotnet.synthetic.test/api/v2/report-endpoint"
DOTNET_CJK = "\u914d\u7f6e\u4e2d\u5fc3\u5730\u5740"


def build_dotnet_pe(
    *,
    include_module_row: bool = True,
    mvid_index: int = 2,
    blob: bytes = b"\x00\x03abc",
    version_strings: dict[str, str] | None = None,
) -> bytes:
    if include_module_row:
        # #~ header (24B) + 1 table row count (Module=1) + Module row (Gen=0, Name=0, Mvid, EncId=0, EncBaseId=0).
        tilde = (
            struct.pack("<IBBBBQQ", 0, 2, 0, 0, 0, 1, 0)
            + struct.pack("<I", 1)
            + struct.pack("<HHHHH", 0, 0, mvid_index, 0, 0)
        )
    else:
        tilde = b"\x00" * 24
    decoy_guid = uuid.UUID("11111111-2222-3333-4444-555555555555").bytes_le
    streams = [
        ("#~", tilde),
        ("#Strings", b"\x00<Module>\x00https://dotnet-strings.synthetic.test/cfg\x00System.Runtime\x00"),
        ("#US", b"\x00" + _us_entry(DOTNET_URL) + _us_entry(DOTNET_CJK) + _us_entry("ab")),
        ("#GUID", decoy_guid + MVID.bytes_le),
        ("#Blob", blob),
    ]
    version = b"v4.0.30319\x00\x00"
    head = b"BSJB" + struct.pack("<HHII", 1, 1, 0, len(version)) + version
    head += struct.pack("<HH", 0, len(streams))
    hdr_len = len(head) + sum(8 + len(_pad4(n.encode() + b"\x00")) for n, _ in streams)
    offset = len(_pad4(b"\x00" * hdr_len))
    headers, payload = b"", b""
    for name, data in streams:
        headers += struct.pack("<II", offset + len(payload), len(data)) + _pad4(name.encode() + b"\x00")
        payload += _pad4(data)
    md = _pad4(head + headers) + payload
    text = Sec(0x1000)
    text.add(b"\xff\x25\x00\x20\x40\x00\x00\x00")
    md_rva = text.add(md)
    cor_rva = text.add(struct.pack("<IHHII", 72, 2, 5, md_rva, len(md)) + b"\x00" * 56)
    sections = [S(b".text", 0x1000, text.data(), TEXT_CHARS)]
    dirs: dict[int, tuple[int, int]] = {14: (cor_rva, 72)}
    if version_strings:
        rsrc = build_rsrc(0x3000, [(16, version_blob(version_strings))])
        sections.append(S(b".rsrc", 0x3000, rsrc, RSRC_CHARS))
        dirs[2] = (0x3000, len(rsrc))
    return build_pe(sections, dirs=dirs)


def test_dotnet_metadata_user_strings_and_mvid() -> None:
    raw = build_dotnet_pe()
    res = parse_pe(raw)
    assert res.ok and res.is_dotnet
    assert res.dotnet_runtime_version == "v4.0.30319"
    assert res.dotnet_mvid == str(MVID)
    assert res.dotnet_streams == ["#~", "#Strings", "#US", "#GUID", "#Blob"]
    assert res.dotnet_user_strings_count == 3
    us = {s.value: s for s in res.strings if s.section == ".NET:#US"}
    assert set(us) == {DOTNET_URL, DOTNET_CJK, "ab"}
    assert us[DOTNET_URL].encoding == "utf-16le"
    off = us[DOTNET_URL].file_offset
    assert raw[off:off + 16] == "https://".encode("utf-16-le")
    heap = {s.value for s in res.strings if s.section == ".NET:#Strings"}
    assert heap == {"https://dotnet-strings.synthetic.test/cfg"}
    quiet = parse_pe(raw, extract_strings=False)
    assert quiet.strings == [] and quiet.dotnet_user_strings_count == 3
    no_mod = parse_pe(build_dotnet_pe(include_module_row=False))
    assert no_mod.dotnet_mvid == ""


def test_dotnet_blob_version_quad_excluded_and_bad_wincert_unexamined() -> None:
    quad = b"192.0.2.41"
    quad_suf = b"192.0.2.41+build.9"
    other = b"198.51.100.7"
    blob = (
        b"\x00\x01\x00" + bytes([len(quad)]) + quad + b"\x00\x00"
        + b"\x01\x00" + bytes([len(quad_suf)]) + quad_suf + b"\x00\x00"
        + b"\x01\x00" + bytes([len(other)]) + other + b"\x00\x00"
    )
    res = parse_pe(build_dotnet_pe(blob=blob, version_strings={"FileVersion": "192.0.2.41", "ProductVersion": "192.0.2.41+build.9"}))
    vals = _values(res)
    assert "192.0.2.41" not in vals
    assert "198.51.100.7" in vals
    assert DOTNET_URL in vals

    bad_len = _signed_stub(struct.pack("<IHH", 4, 0x0200, 0x0002))
    assert bad_len.authenticode_status == "cms_unexamined"
    assert "win_certificate_bad_length" in bad_len.warnings

    short_tbl = _signed_stub(b"\x01\x02\x03\x04")
    assert short_tbl.authenticode_status == "cms_unexamined"
    assert "win_certificate_trailing_bytes" in short_tbl.warnings

    # Nested DER attributes (depth ~30, matching dual-signed Authenticode timestamps) parse cleanly,
    # while nesting beyond MAX_DER_DEPTH stays bounded as cms_unexamined.
    from fxapk.core.cms_pkcs7 import MAX_DER_DEPTH

    deep_ok = tlv(0x04, b"\x00")
    for _ in range(28):
        deep_ok = b"\x30\x80" + deep_ok + b"\x00\x00"
    assert pe_static.cms_pkcs7.MAX_DER_DEPTH >= 48
    sha256_alg = seq(oid("2.16.840.1.101.3.4.2.1"), tlv(0x05, b""))
    spc = seq(seq(oid("1.3.6.1.4.1.311.2.1.15"), seq()), seq(sha256_alg, tlv(0x04, b"\x11" * 32)))
    iss_tlv, ser_tlv = _extract_issuer_and_serial_tlv(LEAF)
    rsa_alg = seq(oid("1.2.840.113549.1.1.1"), tlv(0x05, b""))
    unauth = tlv(0xA1, seq(oid("1.3.6.1.4.1.311.3.3.1"), tlv(0x31, deep_ok)))
    si = seq(tlv(0x02, b"\x01"), seq(iss_tlv, ser_tlv), sha256_alg, rsa_alg, tlv(0x04, b"\x5a" * 32), unauth)
    nested_cms = seq(
        oid("1.2.840.113549.1.7.2"),
        tlv(0xA0, seq(tlv(0x02, b"\x01"), tlv(0x31, sha256_alg), seq(oid(SPC_INDIRECT_DATA_OID), tlv(0xA0, spc)), tlv(0xA0, LEAF), tlv(0x31, si))),
    )
    nested_res = _signed_stub(win_cert(nested_cms))
    assert nested_res.authenticode_status == "cms_envelope_unverified"
    assert len(nested_res.certificates) == 1

    too_deep = b"\x05\x00"
    for _ in range(MAX_DER_DEPTH + 2):
        too_deep = b"\x30\x80" + too_deep + b"\x00\x00"
    over_res = _signed_stub(win_cert(too_deep))
    assert over_res.authenticode_status == "cms_unexamined"
    assert "authenticode:der_depth_exceeded" in over_res.warnings

    # Truncated VS_VERSION_INFO string value is rejected (even when it is the sole entry),
    # warns version_bad_length, and stays excluded from generic section scanning.
    full_ver = bytearray(version_blob({"CompanyName": "Microsoft Corp Synthetic"}))
    # Inflate the lone String node's wValueLength beyond its node boundary.
    co_u16 = "CompanyName\x00".encode("utf-16-le")
    co_pos = full_ver.index(co_u16)
    struct.pack_into("<H", full_ver, co_pos - 4, 200)
    trunc_rsrc = build_rsrc(0x2000, [(16, bytes(full_ver))])
    trunc_pe = build_pe(
        [S(b".text", 0x1000, b"\xc3", TEXT_CHARS), S(b".rsrc", 0x2000, trunc_rsrc, RSRC_CHARS)],
        dirs={2: (0x2000, len(trunc_rsrc))},
    )
    trunc_res = parse_pe(trunc_pe)
    assert trunc_res.version_info == {}
    assert "version_bad_length" in trunc_res.warnings
    assert not any("Microsoft" in s.value for s in trunc_res.strings)

    # Empty SpcIndirectDataContent SEQUENCE is rejected as cms_invalid.
    empty_spc_cms = seq(
        oid("1.2.840.113549.1.7.2"),
        tlv(0xA0, seq(tlv(0x02, b"\x01"), tlv(0x31, sha256_alg), seq(oid(SPC_INDIRECT_DATA_OID), tlv(0xA0, seq())), tlv(0xA0, LEAF), tlv(0x31, si))),
    )
    empty_spc_res = _signed_stub(win_cert(empty_spc_cms))
    assert empty_spc_res.is_signed is False and empty_spc_res.authenticode_status == "cms_invalid"


def test_go_buildinfo_and_rust_markers() -> None:
    go_data = (b"\x00" * 32 + b"\xff Go buildinf:" + bytes([8, 2]) + b"\x00" * 16
               + bytes([8]) + b"go1.22.1" + bytes([5]) + b"synth")
    go = parse_pe(build_pe([S(b".text", 0x1000, b'\xc3Go build ID: "synthetic"', TEXT_CHARS),
                            S(b".data", 0x2000, go_data, DATA_CHARS)]))
    assert go.is_go and go.go_version == "go1.22.1" and not go.is_rust
    rust_data = (b"\x00/rustc/90b35a6239c3d8bdabc530a6a0816f7ff89a0aaf/library\\core\\src\\"
                 b"panicking.rs\x00")
    rust = parse_pe(build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS),
                              S(b".rdata", 0x2000, rust_data)]))
    assert rust.is_rust and not rust.is_go


def test_cyclic_resource_directory_terminates() -> None:
    rsrc = rsrc_dir([(16, 0x80000000 | 0)])
    res = parse_pe(build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS),
                             S(b".rsrc", 0x2000, rsrc, RSRC_CHARS)],
                            dirs={2: (0x2000, len(rsrc))}))
    assert res.ok and "resource_cycle_detected" in res.warnings and res.version_info == {}


def test_manifest_with_dtd_entity_is_rejected() -> None:
    rsrc = build_rsrc(0x2000, [(24, DTD_MANIFEST)])
    res = parse_pe(build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS),
                             S(b".rsrc", 0x2000, rsrc, RSRC_CHARS)],
                            dirs={2: (0x2000, len(rsrc))}))
    assert res.ok and res.requested_execution_level == "" and res.ui_access is None
    assert res.manifest_xml == ""
    assert any(w.startswith("manifest:manifest_") for w in res.warnings)


def test_overlapping_section_raw_spans_are_scanned_once() -> None:
    url = b"\x00https://overlap.synthetic.test/a\x00"
    res = parse_pe(build_pe([S(b".text", 0x1000, url, TEXT_CHARS),
                             S(b".alias", 0x2000, b"", raw_off=HDR, raw_size=SEC_RAW)]))
    hits = [s for s in res.strings if s.value == "https://overlap.synthetic.test/a"]
    assert [s.section for s in hits] == [".text"]
    assert "section_overlap_skipped:.alias" in res.warnings


def test_win_certificate_overlap_and_trailing_exclusion() -> None:
    # Security dir pointing inside .rdata warns and does NOT hide .rdata strings.
    normal = b"\x00https://normal.synthetic.test/ok\x00".ljust(64, b"\x00")
    rec = win_cert(b"\x00https://cert-url.synthetic.test/crl.pem\x00\x00\x00")
    overlap_raw = build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS),
                            S(b".rdata", 0x2000, normal + rec + b"\x00tail-padding-here\x00")],
                           dirs={4: (HDR + SEC_RAW + 64, len(rec))})
    res = parse_pe(overlap_raw)
    values = _values(res)
    assert "https://normal.synthetic.test/ok" in values
    assert "https://cert-url.synthetic.test/crl.pem" in values
    assert "security_dir_overlaps_section" in res.warnings
    assert res.authenticode_status == "cms_invalid" and not res.is_signed

    # Non-EOF validated WIN_CERTIFICATE followed by overlay warns and keeps overlay span exact.
    valid_rec = win_cert(authenticode_cms([LEAF]))
    sec_off = HDR + SEC_RAW
    tail = b"TRAILING_OVERLAY_BYTES!!"
    raw_mid = build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS)],
                       overlay=valid_rec + tail, dirs={4: (sec_off, len(valid_rec))})
    mid_res = parse_pe(raw_mid)
    assert "security_dir_not_trailing" in mid_res.warnings
    assert mid_res.overlay_spans == [(sec_off + len(valid_rec), len(raw_mid))]
    assert mid_res.overlay_offset == sec_off + len(valid_rec)
    assert mid_res.overlay_size == len(tail)

    # Bogus trailing WIN_CERTIFICATE (dw_len=0) does NOT mask trailing overlay bytes.
    bogus = b"\x00\x00\x00\x00\x00\x02\x02\x00" + b"X" * 56
    raw_bogus = build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS)], win_certs=bogus)
    bogus_res = parse_pe(raw_bogus)
    assert "win_certificate_bad_length" in bogus_res.warnings
    assert bogus_res.overlay_size == len(bogus)


def test_pr3_review_regressions_utf16_surrogate_version_span_and_imports() -> None:
    # 1. UTF-16LE URL preceded by a supplementary emoji preserves exact byte offset and isn't dropped.
    url = "https://after-emoji.synthetic.test/v1"
    u16_blob = ("\U0001f680\x00" + url + "\x00").encode("utf-16-le")
    res_u16 = parse_pe(build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS),
                                 S(b".rdata", 0x2000, b"\x00\x00" + u16_blob)]))
    hit = [s for s in res_u16.strings if s.value == url and s.encoding == "utf-16le"]
    assert len(hit) == 1
    assert hit[0].file_offset == HDR + SEC_RAW + 8

    # 2. Parsed FileVersion IPv4-like value (including alternate localized table) and manifest version are excluded
    #    without triggering false truncated_at_boundary warnings on adjacent strings.
    t1 = ver_node("040904b0", children=(
        ver_node("FileVersion", ("198.51.100.7\x00").encode("utf-16-le")),
        ver_node("ProductVersion", ("1.2.3.4\x00").encode("utf-16-le")),
    ))
    t2 = ver_node("080404b0", children=(
        ver_node("FileVersion", ("203.0.113.9\x00").encode("utf-16-le")),
    ))
    ver = ver_node("VS_VERSION_INFO", struct.pack("<13I", 0xFEEF04BD, 0x10000, *([0] * 11)), 0, (
        ver_node("StringFileInfo", children=(t1, t2)),
    ))
    man_ver = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">'
        b'<assemblyIdentity version="192.0.2.23" name="Synth"/>'
        b'<description>https://man.synthetic.test/ok</description></assembly>'
    )
    rsrc = build_rsrc(0x2000, [(16, ver), (24, man_ver)])
    res_ver = parse_pe(build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS),
                                 S(b".rsrc", 0x2000, rsrc, RSRC_CHARS)],
                                dirs={2: (0x2000, len(rsrc))}))
    assert res_ver.version_info["FileVersion"] == "198.51.100.7"
    assert not {"198.51.100.7", "203.0.113.9"} & _values(res_ver)
    assert all("192.0.2.23" not in v for v in _values(res_ver))
    assert not any(w.startswith("strings_skipped:truncated_at_boundary=") for w in res_ver.warnings)

    # 3. Repeated invalid RT_MANIFEST leaf is deduplicated.
    bad_xml = b"<r>" + b"<a/>" * 500
    root_sz = 16 + 8
    lvl1_entries = [(i, 0x80000000 | (root_sz + 16 + 8 * 100)) for i in range(100)]
    lvl1_sz = 16 + 8 * 100
    lvl2_sz = 16 + 8
    leaf_off = root_sz + lvl1_sz + lvl2_sz
    blob_off = leaf_off + 16
    rsrc_dup = (
        rsrc_dir([(24, 0x80000000 | root_sz)])
        + rsrc_dir(lvl1_entries)
        + rsrc_dir([(0x409, leaf_off)])
        + struct.pack("<IIII", 0x2000 + blob_off, len(bad_xml), 0, 0)
        + bad_xml
    )
    res_dup = parse_pe(build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS),
                                 S(b".rsrc", 0x2000, rsrc_dup, RSRC_CHARS)],
                                dirs={2: (0x2000, len(rsrc_dup))}))
    assert res_dup.ok and "manifest:manifest_xml_invalid" in res_dup.warnings

    # 4. Import descriptor with oft == 0 and first_thunk == 0 warns instead of reading DOS header.
    rd = Sec(0x2000)
    dll_rva = rd.add(b"zero.dll\x00", 2)
    desc_rva = rd.add(struct.pack("<IIIII", 0, 0, 0, dll_rva, 0) + b"\x00" * 20)
    res_imp = parse_pe(build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS),
                                 S(b".rdata", 0x2000, rd.data())],
                                dirs={1: (desc_rva, 40)}))
    assert "import_thunk_missing:zero.dll" in res_imp.warnings
    assert res_imp.imports == {}

    # 5. Cert-less CMS with SignerInfo cannot mark is_signed=True; mixed invalid+valid stays cms_invalid.
    sha256_alg = seq(oid("2.16.840.1.101.3.4.2.1"), tlv(0x05, b""))
    spc = seq(seq(oid("1.3.6.1.4.1.311.2.1.15"), seq()), seq(sha256_alg, tlv(0x04, b"\x11" * 32)))
    issuer_tlv, serial_tlv = _extract_issuer_and_serial_tlv(LEAF)
    rsa_alg = seq(oid("1.2.840.113549.1.1.1"), tlv(0x05, b""))
    si = seq(tlv(0x02, b"\x01"), seq(issuer_tlv, serial_tlv), sha256_alg, rsa_alg, tlv(0x04, b"\x01"))
    certless_cms = seq(oid("1.2.840.113549.1.7.2"), tlv(0xA0, seq(
        tlv(0x02, b"\x01"), tlv(0x31, sha256_alg), seq(oid(SPC_INDIRECT_DATA_OID), tlv(0xA0, spc)), tlv(0x31, si),
    )))
    cl = _signed_stub(win_cert(certless_cms))
    assert not cl.is_signed and cl.authenticode_status == "cms_signer_cert_missing"
    mixed = _signed_stub(win_cert(b"\x01\x02") + win_cert(authenticode_cms([LEAF])))
    assert not mixed.is_signed and mixed.authenticode_status == "cms_invalid"
    assert "authenticode_mixed_valid_invalid" in mixed.warnings

    # 6. Oversized CMS blob is reported as cms_unexamined (not cms_invalid).
    orig_max = pe_static.MAX_CMS_BLOB_BYTES
    pe_static.MAX_CMS_BLOB_BYTES = 16
    try:
        big = _signed_stub(win_cert(authenticode_cms([LEAF])))
    finally:
        pe_static.MAX_CMS_BLOB_BYTES = orig_max
    assert not big.is_signed and big.authenticode_status == "cms_unexamined"

    # 7. Ordinal-only DLL exports are counted in export_count.
    er = Sec(0x2000)
    funcs = er.add(struct.pack("<III", 0x1000, 0, 0x1010))
    dll_r = er.add(b"ordonly.dll\x00", 1)
    exp_r = er.add(struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, dll_r, 1, 3, 0, funcs, 0, 0))
    res_ord = parse_pe(build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS), S(b".rdata", 0x2000, er.data())], dirs={0: (exp_r, 40)}))
    assert res_ord.export_count == 2 and res_ord.exports == []

    # 8. Second localized RT_VERSION resource leaf is also excluded from raw scan.
    v_en = version_blob({"ProductVersion": "198.51.100.10"})
    v_zh = version_blob({"ProductVersion": "198.51.100.20"})
    r_sz = 24
    l1_sz = 24
    l2_sz = 16 + 16
    leaf_en = r_sz + l1_sz + l2_sz
    leaf_zh = leaf_en + 16
    b_en = leaf_zh + 16
    b_zh = b_en + len(v_en)
    while b_zh % 4:
        b_zh += 1
    rsrc_two = (
        rsrc_dir([(16, 0x80000000 | r_sz)])
        + rsrc_dir([(1, 0x80000000 | (r_sz + l1_sz))])
        + rsrc_dir([(0x0409, leaf_en), (0x0804, leaf_zh)])
        + struct.pack("<IIII", 0x2000 + b_en, len(v_en), 0, 0)
        + struct.pack("<IIII", 0x2000 + b_zh, len(v_zh), 0, 0)
        + v_en + b"\x00" * (b_zh - b_en - len(v_en)) + v_zh
    )
    res_two = parse_pe(build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS), S(b".rsrc", 0x2000, rsrc_two, RSRC_CHARS)], dirs={2: (0x2000, len(rsrc_two))}))
    assert res_two.version_info["ProductVersion"] == "198.51.100.10"
    assert not {"198.51.100.10", "198.51.100.20"} & _values(res_two)

    # 9. Detached Authenticode CMS (no embedded SpcIndirectDataContent) is rejected.
    detached = seq(oid("1.2.840.113549.1.7.2"), tlv(0xA0, seq(
        tlv(0x02, b"\x01"), tlv(0x31, sha256_alg), seq(oid(SPC_INDIRECT_DATA_OID)), tlv(0xA0, LEAF), tlv(0x31, si),
    )))
    det_res = _signed_stub(win_cert(detached))
    assert not det_res.is_signed and det_res.authenticode_status == "cms_invalid"
    assert "authenticode_missing_content" in det_res.warnings

    # 10. .NET #Strings URL is not duplicated in generic .text section scan.
    dn_res = parse_pe(build_dotnet_pe())
    dn_hits = [s for s in dn_res.strings if s.value == "https://dotnet-strings.synthetic.test/cfg"]
    assert [s.section for s in dn_hits] == [".NET:#Strings"]

    # 11. CodeView PDB path is excluded from generic section string scanning.
    full_res = parse_pe(build_full_pe())
    assert full_res.pdb_paths == ["C:\\build\\synthetic\\app.pdb"]
    assert "C:\\build\\synthetic\\app.pdb" not in _values(full_res)

    # 12. Symmetric leading non-ASCII boundary prevents truncated hostname fragments.
    idn_u8 = b"\x00https://b\xc3\xbccher.synthetic.test/help\x00"
    idn_u16 = "https://b\u00fccher.synthetic.test/help".encode("utf-16-le") + b"\x00\x00"
    idn_res = parse_pe(build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS), S(b".rdata", 0x2000, idn_u8 + b"\x00" + idn_u16)]))
    assert not any(v.startswith(("cher.", "https://b")) for v in _values(idn_res))

    # 13. Zero export Name RVA does not read 'MZ' DOS header; OOB security dir yields cms_unexamined.
    er2 = Sec(0x2000)
    exp2 = er2.add(struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0))
    res_z = parse_pe(build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS), S(b".rdata", 0x2000, er2.data())], dirs={0: (exp2, 40), 4: (0x999999, 64)}))
    assert res_z.export_dll_name == ""
    assert res_z.authenticode_status == "cms_unexamined" and not res_z.is_signed


def test_section_scan_budget_discards_clipped_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pe_static, "MAX_SECTION_SCAN_BYTES", 40)
    text = b"\x00" * 16 + b"https://clip.synthetic.test/full/path\x00"
    res = parse_pe(build_pe([S(b".text", 0x1000, text, TEXT_CHARS),
                             S(b".rdata", 0x2000, b"\x00https://later.synthetic.test/x\x00")]))
    assert not [v for v in _values(res) if v.startswith("https://clip")]
    assert "https://later.synthetic.test/x" not in _values(res)
    assert "section_scan_budget_reached:.text" in res.warnings
    assert "section_scan_budget_reached:.rdata" in res.warnings

    u16 = b"\x00" * 16 + "https://clip16.synthetic.test/p".encode("utf-16-le") + b"\x00\x00"
    res16 = parse_pe(build_pe([S(b".text", 0x1000, u16, TEXT_CHARS)]))
    assert not [v for v in _values(res16) if v.startswith("https://clip")]
    assert any(w.startswith("strings_skipped:truncated_at_boundary=") for w in res16.warnings)


def test_non_ascii_continuation_never_yields_truncated_host() -> None:
    data = (b"\x00https://caf\xc3\xa9.synthetic.test/x\x00 keep me https://ok.synthetic.test/a"
            b"\xc3\xa9b\x00" + "https://u16caf\u00e9.synthetic.test".encode("utf-16-le") + b"\x00\x00")
    res = parse_pe(build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS),
                             S(b".rdata", 0x2000, data)]))
    values = _values(res)
    assert not [v for v in values if v.startswith(("https://caf", "https://u16caf"))]
    assert "https://ok.synthetic.test/a" not in values
    assert " keep me" in values


def test_overlong_runs_are_skipped_and_reported() -> None:
    data = b"\x00" + b"A" * 3000 + b"\x00https://short.synthetic.test/ok\x00"
    res = parse_pe(build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS), S(b".rdata", 0x2000, data)]))
    assert "https://short.synthetic.test/ok" in _values(res)
    assert not [v for v in _values(res) if v.startswith("AAAA")]
    assert any(w.startswith("strings_skipped:overlong=") for w in res.warnings)


def test_string_budget_is_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pe_static, "MAX_STRINGS", 2)
    data = b"".join(f"\x00string-number-{i}\x00".encode() for i in range(10))
    res = parse_pe(build_pe([S(b".rdata", 0x1000, data)]))
    assert len(res.strings) == 2 and "string_budget_reached" in res.warnings


def test_truncated_and_corrupt_inputs_fail_closed() -> None:
    full = build_full_pe()
    truncated = parse_pe(full[:200])
    assert not truncated.ok and truncated.errors == ["pe_optional_header_truncated"]
    assert parse_pe(b"").errors == ["pe_truncated"]
    assert parse_pe(b"ZM" + b"\x00" * 100).errors == ["pe_not_mz"]
    assert parse_pe(b"MZ" + b"\x00" * 100).errors == ["pe_bad_signature"]
    bad_lfanew = bytearray(full)
    struct.pack_into("<i", bad_lfanew, 0x3C, -4)
    assert parse_pe(bytes(bad_lfanew)).errors == ["pe_bad_e_lfanew"]
    many = parse_pe(build_pe([S(b".text", 0x1000, b"\xc3")], nsec_override=200))
    assert not many.ok and many.errors == ["pe_too_many_sections:200"]
    clamped = parse_pe(build_pe([S(b".text", 0x1000, b"\xc3")], nrva=40))
    assert clamped.ok and "pe_rva_count_clamped:40" in clamped.warnings


def test_random_mutations_never_raise() -> None:
    base = build_full_pe()
    rng = random.Random(20261217)
    for _ in range(60):
        mutated = bytearray(base)
        for _ in range(rng.randint(1, 24)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        res = parse_pe(bytes(mutated))
        assert isinstance(res.summary(), dict)


def test_module_hygiene_no_deserialisers_and_single_md5() -> None:
    source = (Path(__file__).resolve().parents[1] / "fxapk" / "core" / "pe_static.py").read_text(
        encoding="utf-8"
    )
    assert "hashlib.sha1" not in source and source.count("hashlib.md5(") == 1
    tree = ast.parse(source)
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert not imported & {"marshal", "pickle", "pefile", "lief", "cryptography", "capstone"}
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    assert not names & {"eval", "exec", "marshal", "pickle"}
