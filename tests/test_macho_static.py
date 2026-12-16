"""Bounded Mach-O static parsing (synthetic fixtures only; no real binaries or identities)."""

from __future__ import annotations

import hashlib
import plistlib
import struct
from pathlib import Path
from typing import Callable

import pytest

from fxapk.core import macho_static
from fxapk.core.macho_static import (
    CSMAGIC_BLOBWRAPPER,
    CSMAGIC_CODEDIRECTORY,
    CSMAGIC_EMBEDDED_ENTITLEMENTS,
    CSMAGIC_EMBEDDED_ENTITLEMENTS_DER,
    find_macho_symbol_offsets,
    load_plist_safely,
    parse_macho,
)

# --- minimal DER helpers (synthetic certificates / CMS) --------------------------------------


def tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        return bytes([tag, n]) + value
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + value


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def oid(dotted: str) -> bytes:
    arcs = [int(a) for a in dotted.split(".")]
    out = bytearray()
    for arc in [arcs[0] * 40 + arcs[1], *arcs[2:]]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out.extend(reversed(chunk))
    return tlv(0x06, bytes(out))


def make_cert(common_name: str, *, serial: int = 0x1234) -> bytes:
    subject = seq(
        tlv(0x31, seq(oid("2.5.4.10"), tlv(0x0C, b"Synthetic Corp"))),
        tlv(0x31, seq(oid("2.5.4.3"), tlv(0x0C, common_name.encode()))),
    )
    alg = seq(oid("1.2.840.113549.1.1.11"), tlv(0x05, b""))
    spki = seq(
        seq(oid("1.2.840.113549.1.1.1"), tlv(0x05, b"")),
        tlv(0x03, b"\x00" + seq(tlv(0x02, b"\x00" + b"\xc1" * 64), tlv(0x02, b"\x01\x00\x01"))),
    )
    tbs = seq(
        tlv(0xA0, tlv(0x02, b"\x02")), tlv(0x02, serial.to_bytes(3, "big")), alg, subject,
        seq(tlv(0x17, b"200101000000Z"), tlv(0x18, b"20500101000000Z")), subject, spki,
    )
    return seq(tbs, alg, tlv(0x03, b"\x00" + b"\x5a" * 32))


def _extract_issuer_and_serial_tlv(cert_der: bytes) -> tuple[bytes, bytes]:
    from fxapk.core import cms_pkcs7

    mv = memoryview(cert_der)
    _, o_vs, o_ve, _ = cms_pkcs7.read_der_tlv(mv, 0, len(mv))
    _, t_vs, t_ve, _ = cms_pkcs7.read_der_tlv(mv, o_vs, o_ve)
    f_tag, _, _, f_next = cms_pkcs7.read_der_tlv(mv, t_vs, t_ve)
    ser_off = f_next if f_tag == 0xA0 else t_vs
    _, _, _, ser_next = cms_pkcs7.read_der_tlv(mv, ser_off, t_ve)
    _, _, _, alg_next = cms_pkcs7.read_der_tlv(mv, ser_next, t_ve)
    _, _, _, iss_next = cms_pkcs7.read_der_tlv(mv, alg_next, t_ve)
    return bytes(mv[alg_next:iss_next]), bytes(mv[ser_off:ser_next])


def cms_signed(content: bytes, certs: list[bytes], *, include_signer: bool = True,
               signer_index: int = 0) -> bytes:
    encap = seq(oid("1.2.840.113549.1.7.1"), tlv(0xA0, tlv(0x04, content)))
    sha256_alg = seq(oid("2.16.840.1.101.3.4.2.1"), tlv(0x05, b""))
    fields = [tlv(0x02, b"\x01"), tlv(0x31, sha256_alg), encap]
    if certs:
        fields.append(tlv(0xA0, b"".join(certs)))
    signer_infos = b""
    if certs and include_signer:
        issuer_tlv, serial_tlv = _extract_issuer_and_serial_tlv(certs[signer_index])
        rsa_alg = seq(oid("1.2.840.113549.1.1.1"), tlv(0x05, b""))
        signer_infos = seq(
            tlv(0x02, b"\x01"),
            seq(issuer_tlv, serial_tlv),
            sha256_alg,
            rsa_alg,
            tlv(0x04, b"\x5a" * 32),
        )
    fields.append(tlv(0x31, signer_infos))
    return seq(oid("1.2.840.113549.1.7.2"), tlv(0xA0, seq(*fields)))


# --- synthetic Mach-O builder ----------------------------------------------------------------

BASE = 0x100000000
IDENTIFIER = "test.synthetic.demo"
TEAM = "TEAMSYN001"
CSTRINGS = (b"https://api.synthetic.test/v1/login\x00hi\x00198.51.100.7:8443\x00"
            b"\x01\x02\x03\x04\x05\x00")
USTRING = "\u6d4b\u8bd5\u4e2d\u6587".encode("utf-16-le") + b"\x00\x00"
ENTITLEMENTS = {
    "application-identifier": f"{TEAM}.{IDENTIFIER}",
    "com.apple.developer.associated-domains": ["applinks:link.synthetic.test"],
    "get-task-allow": False,
}


def _lc(cmd: int, body: bytes) -> bytes:
    size = 8 + len(body)
    pad = (-size) % 8
    return struct.pack("<II", cmd, size + pad) + body + b"\x00" * pad


def _seg64(name: bytes, vmaddr: int, fileoff: int, filesize: int,
           sections: list[tuple[bytes, int, int, int]]) -> bytes:
    sects = b"".join(
        struct.pack("<16s16sQQIIIIIIII", sn, name, vmaddr + off - fileoff, size, off, 0, 0, 0,
                    flags, 0, 0, 0)
        for sn, off, size, flags in sections
    )
    body = struct.pack("<16sQQQQiiII", name, vmaddr, filesize, fileoff, filesize, 7, 5,
                       len(sections), 0) + sects
    return struct.pack("<II", 0x19, 8 + len(body)) + body


def _dylib(cmd: int, path: str) -> bytes:
    return _lc(cmd, struct.pack("<IIII", 24, 2, 0x10000, 0x10000) + path.encode() + b"\x00")


def blob(magic: int, payload: bytes) -> bytes:
    return struct.pack(">II", magic, 8 + len(payload)) + payload


def superblob(blobs: list[tuple[int, bytes]]) -> bytes:
    off = 12 + 8 * len(blobs)
    index, body = b"", b""
    for slot, item in blobs:
        index += struct.pack(">II", slot, off)
        body += item
        off += len(item)
    return struct.pack(">III", 0xFADE0CC0, off, len(blobs)) + index + body


def code_dir(identifier: str = IDENTIFIER, team: str = TEAM, *, hash_type: int = 2) -> bytes:
    ident, team_b = identifier.encode() + b"\x00", team.encode() + b"\x00"
    total = 52 + len(ident) + len(team_b)
    hdr = struct.pack(">IIIIIIIIIBBBBIII", CSMAGIC_CODEDIRECTORY, total, 0x20400, 0x10000, total,
                      52, 0, 0, 0x3000, 32, hash_type, 0, 12, 0, 0, 52 + len(ident))
    return hdr + ident + team_b


def default_signature(*, hash_type: int = 2, entitlements: bytes | None = None,
                      cert_cn: str = "Apple Development: Synthetic Signer") -> bytes:
    ent = entitlements if entitlements is not None else plistlib.dumps(ENTITLEMENTS)
    cms = cms_signed(b"", [make_cert(cert_cn, serial=0x0A0B0C)])
    return superblob([
        (0, code_dir(hash_type=hash_type)),
        (5, blob(CSMAGIC_EMBEDDED_ENTITLEMENTS, ent)),
        (7, blob(CSMAGIC_EMBEDDED_ENTITLEMENTS_DER, b"\x70\x00")),
        (0x10000, blob(CSMAGIC_BLOBWRAPPER, cms)),
    ])


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def _trie(symbol: str, addr: int) -> bytes:
    edge = symbol.encode() + b"\x00"
    child_off = 2 + len(edge) + 1
    info = b"\x00" + _uleb(addr)
    return b"\x00\x01" + edge + bytes([child_off]) + _uleb(len(info)) + info + b"\x00"


def build_macho(*, cryptid: int = 0, signature: bytes | None = None,
                cstrings: bytes = CSTRINGS) -> bytes:
    """Little-endian arm64 executable with text/data/linkedit content at fixed offsets."""
    sig = default_signature() if signature is None else signature
    content = bytearray(0x3400)
    content[0x1000:0x1000 + len(cstrings)] = cstrings
    content[0x1400:0x1400 + len(USTRING)] = USTRING
    content[0x1600:0x1600 + 19] = b"DemoViewController\x00"
    content[0x1700:0x1700 + 12] = b"viewDidLoad\x00"
    content[0x1900:0x1900 + 29] = b"https://cf.synthetic.test/api"
    content[0x1A00:0x1A00 + 8] = "\u7ba1\u7406\u540e\u53f0".encode("utf-16-le")
    content[0x1B00:0x1B00 + 26] = b"wss://ws.synthetic.test/ch"
    cfs = (struct.pack("<QIIQQ", 0, 0x7C8, 0, BASE + 0x1900, 29)
           + struct.pack("<QIIQQ", 0, 0x7D0, 0, BASE + 0x1A00, 4)
           + struct.pack("<QIIQQ", 0, 0x7C8, 0, (1 << 51) | (BASE + 0x1B00), 26))
    content[0x2000:0x2000 + len(cfs)] = cfs
    content[0x3000:0x3020] = (struct.pack("<IBBHQ", 1, 0x0F, 1, 0, BASE + 0x1810)
                              + struct.pack("<IBBHQ", 22, 0x0E, 1, 0, BASE + 0x1820))
    strtab = b"\x00_kDartVmSnapshotData\x00_localThing\x00"
    content[0x3100:0x3100 + len(strtab)] = strtab
    trie = _trie("_kDartIsolateSnapshotData", 0x1800)
    content[0x3200:0x3200 + len(trie)] = trie
    total = 0x3400 + len(sig)
    cmds = b"".join([
        _seg64(b"__TEXT", BASE, 0, 0x2000, [
            (b"__cstring", 0x1000, len(cstrings), 2), (b"__ustring", 0x1400, len(USTRING), 0),
            (b"__objc_classname", 0x1600, 19, 2), (b"__objc_methname", 0x1700, 12, 2),
        ]),
        _seg64(b"__DATA", BASE + 0x2000, 0x2000, 0x1000, [(b"__cfstring", 0x2000, len(cfs), 0)]),
        _seg64(b"__LINKEDIT", BASE + 0x3000, 0x3000, total - 0x3000, []),
        _dylib(0xC, "@rpath/Flutter.framework/Flutter"),
        _dylib(0x80000018, "/usr/lib/libz.1.dylib"),
        _lc(0x8000001C, struct.pack("<I", 12) + b"@executable_path/Frameworks\x00"),
        _lc(0x1B, bytes(range(16))),
        _lc(0x32, struct.pack("<IIII", 2, 0x000F0000, 0x00110200, 0)),
        _lc(0x2C, struct.pack("<IIII", 0x1000, 0x1000, cryptid, 0)),
        _lc(0x80000028, struct.pack("<QQ", 0x1800, 0)),
        _lc(0x2, struct.pack("<IIII", 0x3000, 2, 0x3100, len(strtab))),
        _lc(0x80000033, struct.pack("<II", 0x3200, len(trie))),
        _lc(0x1D, struct.pack("<II", 0x3400, len(sig))),
    ])
    ncmds = 13
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, ncmds, len(cmds), 0, 0)
    content[0:len(header) + len(cmds)] = header + cmds
    return bytes(content) + sig


def thin_stub(cputype: int) -> bytes:
    return struct.pack("<IIIIIIII", 0xFEEDFACF, cputype, 0, 2, 0, 0, 0, 0) + b"\x00" * 32


def fat(slices: list[tuple[int, bytes]], *, fat64: bool = False) -> bytes:
    entry = 32 if fat64 else 20
    off = 0x1000
    table, body = b"", b""
    for cpu, data in slices:
        table += (struct.pack(">IIQQII", cpu, 0, off, len(data), 12, 0) if fat64
                  else struct.pack(">IIIII", cpu, 0, off, len(data), 12))
        body += data + b"\x00" * ((-len(data)) % 0x1000)
        off += len(data) + ((-len(data)) % 0x1000)
    head = struct.pack(">II", 0xCAFEBABF if fat64 else 0xCAFEBABE, len(slices)) + table
    assert len(head) <= 0x1000 and entry in (20, 32)
    return head + b"\x00" * (0x1000 - len(head)) + body


# --- tests -----------------------------------------------------------------------------------


def _values(res: macho_static.MachoParseResult) -> dict[str, str]:
    return {s.value: s.section for s in res.strings}


def test_thin_macho_header_and_load_commands() -> None:
    res = parse_macho(build_macho())
    assert res.ok, res.errors
    assert (res.is_fat, res.is_64, res.endian, res.filetype) == (False, True, "little", "execute")
    assert res.selected_arch == "arm64" and res.architectures == ["arm64"]
    assert res.uuid == "00010203-0405-0607-0809-0A0B0C0D0E0F"
    assert (res.platform_name, res.min_os_version, res.sdk_version) == ("ios", "15.0.0", "17.2.0")
    assert res.dylibs == ["@rpath/Flutter.framework/Flutter", "/usr/lib/libz.1.dylib"]
    assert res.rpaths == ["@executable_path/Frameworks"]
    assert res.entryoff == 0x1800 and not res.is_encrypted
    assert [s["name"] for s in res.segments] == ["__TEXT", "__DATA", "__LINKEDIT"]
    assert res.segments[0]["sections"][0]["sectname"] == "__cstring"


def test_code_signature_code_directory_entitlements_and_cms() -> None:
    data = build_macho()
    res = parse_macho(data)
    cd = res.code_directory
    assert cd is not None
    assert cd["identifier"] == IDENTIFIER and cd["team_id"] == TEAM and cd["hash_type"] == 2
    expected = hashlib.sha256(code_dir()).hexdigest()
    assert cd["cd_blob_sha256"] == expected and cd["cdhash"] == expected[:40]
    assert res.entitlements == ENTITLEMENTS
    assert "applinks:link.synthetic.test" in res.entitlements_xml
    assert res.entitlements_der_present
    assert len(res.certificates) == 1 and len(res.cert_details) == 1
    assert res.cert_details[0].sha256 == hashlib.sha256(make_cert(
        "Apple Development: Synthetic Signer", serial=0x0A0B0C)).hexdigest()
    assert "Synthetic Signer" in res.certificates[0].subject


def test_sha1_code_directory_never_gets_a_weak_cdhash() -> None:
    res = parse_macho(build_macho(signature=superblob([(0, code_dir(hash_type=1))])))
    assert res.code_directory is not None
    assert res.code_directory["cdhash"] == ""
    assert len(res.code_directory["cd_blob_sha256"]) == 64


def test_string_extraction_all_sections_and_cfstrings() -> None:
    res = parse_macho(build_macho())
    values = _values(res)
    assert values["https://api.synthetic.test/v1/login"] == "__TEXT,__cstring"
    assert values["198.51.100.7:8443"] == "__TEXT,__cstring"
    assert values["\u6d4b\u8bd5\u4e2d\u6587"] == "__TEXT,__ustring"
    assert values["DemoViewController"] == "__TEXT,__objc_classname"
    assert values["viewDidLoad"] == "__TEXT,__objc_methname"
    assert values["https://cf.synthetic.test/api"] == "__DATA,__cfstring"
    assert values["\u7ba1\u7406\u540e\u53f0"] == "__DATA,__cfstring"
    assert values["wss://ws.synthetic.test/ch"] == "__DATA,__cfstring"  # chained-fixup pointer
    assert "hi" not in values and not any("\x01" in v for v in values)
    login = next(s for s in res.strings if s.value.endswith("/v1/login"))
    assert (login.file_offset, login.encoding) == (0x1000, "utf-8")
    order = [s.section for s in res.strings]
    assert order.index("__TEXT,__cstring") < order.index("__TEXT,__objc_classname")


def test_encrypted_range_is_skipped() -> None:
    res = parse_macho(build_macho(cryptid=1))
    assert res.is_encrypted and (res.cryptoff, res.cryptsize) == (0x1000, 0x1000)
    values = _values(res)
    assert "https://api.synthetic.test/v1/login" not in values
    assert "DemoViewController" not in values
    assert "https://cf.synthetic.test/api" not in values  # cfstring target inside the range
    assert "section_encrypted_skipped:__TEXT,__cstring" in res.warnings


def test_string_budget_is_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(macho_static, "MAX_STRINGS", 2)
    res = parse_macho(build_macho())
    assert len(res.strings) == 2 and "string_budget_reached" in res.warnings


def test_fat_prefers_arm64_and_offsets_are_file_relative() -> None:
    thin = build_macho()
    for fat64 in (False, True):
        data = fat([(0x01000007, thin_stub(0x01000007)), (0x0100000C, thin)], fat64=fat64)
        res = parse_macho(data)
        assert res.ok and res.is_fat
        assert res.architectures == ["x86_64", "arm64"] and res.selected_arch == "arm64"
        login = next(s for s in res.strings if s.value.endswith("/v1/login"))
        assert login.file_offset == res.slice_offset + 0x1000 == 0x2000 + 0x1000


def test_fat_rejects_bad_and_nested_slices() -> None:
    nested = fat([(0x0100000C, fat([(0x0100000C, thin_stub(0x0100000C))]))])
    res = parse_macho(nested)
    assert not res.ok and "fat_slice_not_thin:0" in res.warnings
    oob = bytearray(fat([(0x0100000C, thin_stub(0x0100000C))]))
    struct.pack_into(">I", oob, 16, 0x7FFFFFFF)
    res = parse_macho(bytes(oob))
    assert "fat_no_valid_slice" in res.errors
    too_many = struct.pack(">II", 0xCAFEBABE, 17) + b"\x00" * 400
    assert "fat_arch_table_invalid" in parse_macho(too_many).errors


@pytest.mark.parametrize("mutate,expected", [
    (lambda b: struct.pack_into("<I", b, 16, 5000), "load_commands_out_of_bounds"),
    (lambda b: struct.pack_into("<I", b, 20, 0xFFFFFF), "load_commands_out_of_bounds"),
    (lambda b: struct.pack_into("<I", b, 36, 0), "load_command_bad_size:0x19"),
    (lambda b: struct.pack_into("<I", b, 36, 6), "load_command_bad_size:0x19"),
])
def test_malformed_load_commands_fail_closed(
    mutate: Callable[[bytearray], None], expected: str
) -> None:
    data = bytearray(build_macho())
    mutate(data)
    res = parse_macho(bytes(data))
    assert not res.ok and expected in res.errors


def test_garbage_and_truncated_inputs_never_raise() -> None:
    for data in (b"", b"\x00" * 10, b"\xcf\xfa\xed\xfe" + b"\x00" * 8, b"\x00" * 64):
        assert not parse_macho(data).ok
    assert parse_macho(build_macho()[:200]).errors


def test_dylib_name_offset_is_validated() -> None:
    data = bytearray(build_macho())
    pos = bytes(data).index(b"@rpath/Flutter") - 24
    struct.pack_into("<I", data, pos + 8, 4)
    res = parse_macho(bytes(data))
    assert "load_command_bad_name_offset:0xc" in res.warnings
    assert "@rpath/Flutter.framework/Flutter" not in res.dylibs


def test_superblob_count_and_entity_entitlements_are_rejected() -> None:
    bad_count = struct.pack(">III", 0xFADE0CC0, 12 + 65 * 8, 65) + b"\x00" * (65 * 8)
    assert "code_signature_blob_count_invalid" in parse_macho(build_macho(signature=bad_count)).warnings
    evil = (b'<?xml version="1.0"?><!DOCTYPE p [<!ENTITY x "y">]>'
            b"<plist><dict><key>a</key><string>&x;</string></dict></plist>")
    res = parse_macho(build_macho(signature=superblob([(5, blob(CSMAGIC_EMBEDDED_ENTITLEMENTS, evil))])))
    assert res.entitlements is None and res.entitlements_xml == evil.decode()
    assert "entitlements_plist_entity_rejected" in res.warnings


def test_load_plist_safely_guards() -> None:
    xml = plistlib.dumps({"k": "v"})
    assert load_plist_safely(b"\xef\xbb\xbf  \n" + xml, max_bytes=1 << 20) == ({"k": "v"}, None)
    assert load_plist_safely(plistlib.dumps({"k": 1}, fmt=plistlib.FMT_BINARY),
                             max_bytes=1 << 20) == ({"k": 1}, None)
    assert load_plist_safely(b"\xff\xfe<\x00", max_bytes=99)[1] == "plist_utf16_rejected"
    assert load_plist_safely(xml, max_bytes=8)[1] == "plist_too_large"
    deep = b"<plist>" + b"<array>" * 40 + b"</array>" * 40 + b"</plist>"
    assert load_plist_safely(deep, max_bytes=1 << 20)[1] == "plist_depth_exceeded"
    nested: object = 1
    for _ in range(40):
        nested = [nested]
    binary = plistlib.dumps(nested, fmt=plistlib.FMT_BINARY)
    assert load_plist_safely(binary, max_bytes=1 << 20)[1] == "plist_depth_exceeded"
    assert load_plist_safely(b"<plist><dict><key>", max_bytes=99)[1] == "plist_decode_failed"


def test_symbol_offsets_from_symtab_and_export_trie() -> None:
    thin = build_macho()
    sl, found = find_macho_symbol_offsets(
        thin, {"kDartVmSnapshotData", "kDartIsolateSnapshotData", "localThing"})
    assert len(sl) == len(thin)
    assert found == {"kDartVmSnapshotData": 0x1810, "kDartIsolateSnapshotData": 0x1800}
    sl, found = find_macho_symbol_offsets(
        fat([(0x01000007, thin_stub(0x01000007)), (0x0100000C, thin)]), {"kDartVmSnapshotData"})
    assert bytes(sl[:4]) == b"\xcf\xfa\xed\xfe" and found == {"kDartVmSnapshotData": 0x1810}
    assert find_macho_symbol_offsets(b"\x00" * 8, {"x"})[1] == {}


def test_summary_is_json_projection_without_strings() -> None:
    summary = parse_macho(build_macho()).summary()
    assert "strings" not in summary and summary["string_count"] > 5
    assert summary["code_directory"]["team_id"] == TEAM


def test_modules_never_use_weak_hashes() -> None:
    root = Path(__file__).resolve().parents[1] / "fxapk" / "core"
    for name in ("macho_static.py", "ios_loader.py"):
        source = (root / name).read_text(encoding="utf-8")
        assert "hashlib.sha1" not in source and "hashlib.md5" not in source
        assert "marshal" not in source and "pickle" not in source
