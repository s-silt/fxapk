"""Bounded Electron ASAR / PyInstaller CArchive readers (synthetic fixtures only)."""

from __future__ import annotations

import ast
import json
import struct
import zlib
from pathlib import Path
from typing import Any

import pytest

from fxapk.core import asar_pyinstaller
from fxapk.core.asar_pyinstaller import (
    MAX_ASAR_TOC_DEPTH,
    PYINSTALLER_COOKIE_MAGIC,
    find_embedded_asar,
    parse_asar,
    parse_asar_file,
    parse_pyinstaller_overlay,
)

# --- ASAR builders ------------------------------------------------------------------------------


class Payload:
    def __init__(self) -> None:
        self.buf = bytearray()

    def add(self, data: bytes) -> dict[str, Any]:
        off = len(self.buf)
        self.buf += data
        return {"size": len(data), "offset": str(off)}


def asar_from_json(js: bytes, payload: bytes = b"") -> bytes:
    pad = (-len(js)) % 4
    header_obj = 4 + len(js) + pad
    return struct.pack("<IIII", 4, header_obj + 4, header_obj, len(js)) + js + b"\x00" * pad + payload


def build_asar(header: dict[str, Any], payload: Payload) -> bytes:
    return asar_from_json(json.dumps(header, ensure_ascii=False).encode(), bytes(payload.buf))


MAIN_JS = b"fetch('https://electron-c2.synthetic.test/api');\n"
PACKAGE_JSON = b'{"name":"synthetic-app","main":"main.js"}'
CFG_JSON = '{"endpoint":"https://cfg.synthetic.test/v1","note":"\u914d\u7f6e"}'.encode()


def valid_asar() -> bytes:
    p = Payload()
    header = {"files": {
        "package.json": p.add(PACKAGE_JSON),
        "main.js": p.add(MAIN_JS),
        "src": {"files": {"cfg.json": p.add(CFG_JSON)}},
        "native.node": p.add(b"\x7fELF\x02\x01\x01\x00binary-node-addon"),
        "blob.js": p.add(b"\x00\x01\x02\x03binary-with-js-suffix"),
        "big.dll": {"size": 100, "offset": "0", "unpacked": True},
        "link.js": {"link": "main.js"},
    }}
    return build_asar(header, p)


def test_valid_asar_extracts_text_files_only() -> None:
    res = parse_asar(valid_asar())
    assert res.ok and not res.errors
    assert res.files == {
        "asar/package.json": PACKAGE_JSON, "asar/main.js": MAIN_JS, "asar/src/cfg.json": CFG_JSON,
    }
    assert res.unpacked_files == ["asar/big.dll"]
    assert res.file_count == 6
    assert "asar_link_skipped:link.js" in res.warnings
    assert "asar_binary_text_skipped=1" in res.warnings
    assert not res.truncated


def test_asar_file_and_stream_and_embedded_offset(tmp_path: Path) -> None:
    raw = valid_asar()
    path = tmp_path / "app.asar"
    path.write_bytes(raw)
    from_file = parse_asar_file(path)
    assert from_file.ok and from_file.files == parse_asar(raw).files
    missing = parse_asar_file(tmp_path / "missing.asar")
    assert not missing.ok and missing.errors[0].startswith("asar_open_failed:")
    exe = b"MZ" + b"\x90" * 62 + raw
    assert find_embedded_asar(exe, 64) == 64
    assert find_embedded_asar(exe, 0) is None
    assert find_embedded_asar(exe, len(exe) - 4) is None


def _nested(depth: int, leaf: dict[str, Any]) -> dict[str, Any]:
    node: dict[str, Any] = {"files": {"deep.js": leaf}}
    for _ in range(depth - 1):
        node = {"files": {"d": node}}
    return node


def test_adversarial_asar_paths_collisions_overlaps_and_depth() -> None:
    p = Payload()
    shared = p.add(b"console.log('shared slice');\n")
    header = {"files": {
        "..": {"files": {"evil.js": p.add(b"evil-dotdot")}},
        "../evil.js": p.add(b"evil-traversal"),
        "back\\slash.js": p.add(b"evil-backslash"),
        "c:evil.js": p.add(b"evil-drive"),
        "nul\x00.js": p.add(b"evil-nul"),
        ".FXAPK-Internal": {"files": {"windows_pe.json": p.add(b'{"forged":true}')}},
        "Readme.txt": p.add(b"first readme"),
        "README.TXT": p.add(b"second readme"),
        "a.js": shared,
        "b.js": {"size": 10, "offset": str(int(shared["offset"]) + 5)},
        "neg.js": {"size": 5, "offset": "-1"},
        "far.js": {"size": 5, "offset": "999999"},
        "bool.js": {"size": True, "offset": "0"},
        "deep": _nested(MAX_ASAR_TOC_DEPTH + 6, p.add(b"too-deep")),
        "ok.js": p.add(b"ok"),
    }}
    res = parse_asar(build_asar(header, p))
    assert res.ok and res.truncated
    keys = set(res.files)
    assert keys == {"asar/Readme.txt", "asar/a.js", "asar/b.js", "asar/ok.js"}
    assert not any(".." in k or "\\" in k or "fxapk-internal" in k.casefold() for k in keys)
    joined = "\n".join(res.warnings)
    for marker in ("asar_unsafe_path:dot:", "asar_unsafe_path:separator:../evil.js",
                   "asar_unsafe_path:separator:back\\slash.js", "asar_unsafe_path:drive_or_stream:",
                   "asar_unsafe_path:nul:", "asar_unsafe_path:reserved:.FXAPK-Internal",
                   "asar_path_collision:README.TXT", "asar_overlapping_slice:b.js",
                   "asar_bad_entry:neg.js", "asar_out_of_range:far.js", "asar_bad_entry:bool.js",
                   "asar_toc_depth_exceeded:deep/"):
        assert marker in joined


def test_asar_byte_budgets_truncate(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(asar_pyinstaller, "MAX_ASAR_TOTAL_TEXT_BYTES", 64)
    monkeypatch.setattr(asar_pyinstaller, "MAX_ASAR_SINGLE_FILE_BYTES", 48)
    p = Payload()
    header = {"files": {
        "one.js": p.add(b"a" * 40), "two.js": p.add(b"b" * 40), "huge.js": p.add(b"c" * 60),
    }}
    res = parse_asar(build_asar(header, p))
    assert res.ok and res.truncated and set(res.files) == {"asar/one.js"}
    assert "asar_text_budget_reached" in res.warnings
    assert "asar_file_too_large:huge.js" in res.warnings


def test_asar_header_rejections() -> None:
    deep_json = (b'{"files":' + b'{"d":{"files":' * 200 + b"{}" + b"}}" * 200 + b"}")
    assert parse_asar(asar_from_json(deep_json)).errors == ["asar_header_too_deep"]
    assert parse_asar(asar_from_json(b"{not json")).errors == ["asar_header_invalid_json"]
    assert parse_asar(asar_from_json(b"[1, 2]")).errors == ["asar_header_bad_root"]
    assert parse_asar(asar_from_json(b'{"files": {}}\xff')).errors == ["asar_header_not_utf8"]
    bad_magic = struct.pack("<IIII", 5, 8, 4, 0)
    assert parse_asar(bad_magic).errors == ["asar_bad_magic"]
    assert parse_asar(b"\x04\x00").errors == ["asar_truncated"]
    huge = struct.pack("<IIII", 4, 0xFFFFFFF0, 0xFFFFFFEC, 0x0FFFFFFF)
    assert parse_asar(huge).errors == ["asar_header_too_large"]
    dup = asar_from_json(b'{"files": {"x.js": {"size": 0, "offset": "0"}, "x.js": {"size": 0}}}')
    dup_res = parse_asar(dup)
    assert dup_res.ok and "asar_duplicate_json_key=1" in dup_res.warnings

    # Zero inner header_obj and excess padding are rejected independently.
    js = b'{"files":{}}'
    zero_inner = struct.pack("<IIII", 4, len(js) + 8, 0, len(js)) + js
    assert parse_asar(zero_inner).errors == ["asar_bad_header_sizes"]
    excess_pad = struct.pack("<IIII", 4, len(js) + 20, len(js) + 16, len(js)) + js + b"\x00" * 12
    assert parse_asar(excess_pad).errors == ["asar_bad_header_sizes"]

    # Lone UTF-16 surrogate in filename is rejected and warnings serialize cleanly to UTF-8.
    sur_js = b'{"files":{"\\ud800.js":{"unpacked":true}}}'
    sur_res = parse_asar(asar_from_json(sur_js))
    assert sur_res.ok and sur_res.truncated and sur_res.unpacked_files == []
    json.dumps(sur_res.warnings, ensure_ascii=False).encode("utf-8")
    assert any(w.startswith("asar_unsafe_path:surrogate:") for w in sur_res.warnings)

    # Aliased binary slices are deduplicated rather than re-read repeatedly.
    alias_files = {f"f{i}.js": {"size": 8192, "offset": "0"} for i in range(50)}
    alias_res = parse_asar(asar_from_json(json.dumps({"files": alias_files}).encode(), b"\x00" * 8192))
    assert alias_res.ok and alias_res.files == {}
    assert any(w.startswith("asar_duplicate_slice:") for w in alias_res.warnings)

    # Nonempty packed entry without explicit offset is rejected rather than defaulting to offset 0.
    no_off = asar_from_json(
        b'{"files":{"payload.bin":{"size":12,"offset":"0"},"settings.json":{"size":12}}}',
        b"SECRET_BYTES",
    )
    no_off_res = parse_asar(no_off)
    assert no_off_res.ok and no_off_res.truncated and "asar/settings.json" not in no_off_res.files
    assert "asar_bad_entry:settings.json" in no_off_res.warnings

    # Environment-specific dotenv file (.env.production) is retained.
    env_payload = b"API=https://env-prod.synthetic.test/v1\n"
    env_res = parse_asar(asar_from_json(
        json.dumps({"files": {".env.production": {"size": len(env_payload), "offset": "0"}}}).encode(),
        env_payload,
    ))
    assert env_res.ok and env_res.files == {"asar/.env.production": env_payload}


# --- PyInstaller builders -----------------------------------------------------------------------

C2_URL = "https://pyi-c2.synthetic.test/beacon"
CJK_TEXT = "\u8bbf\u95ee\u63a7\u5236\u53f0"
STUB = b"MZ" + b"\x00" * 510


def carchive(entries: list[tuple[str, bytes, bool, bytes]], *, pyver: int = 312,
             v20: bool = False) -> bytes:
    data, toc = bytearray(), bytearray()
    for name, payload, compress, typecd in entries:
        stored = zlib.compress(payload) if compress else payload
        dpos = len(data)
        data += stored
        nm = name.encode() + b"\x00"
        nm += b"\x00" * (-(18 + len(nm)) % 16)
        toc += struct.pack("!iIIIBc", 18 + len(nm), dpos, len(stored), len(payload),
                           1 if compress else 0, typecd) + nm
    toc_off = len(data)
    cookie_size = 24 if v20 else 88
    pkg_len = len(data) + len(toc) + cookie_size
    cookie = struct.pack("!8siiii", PYINSTALLER_COOKIE_MAGIC, pkg_len, toc_off, len(toc), pyver)
    if not v20:
        cookie += b"python312.dll".ljust(64, b"\x00")
    return bytes(data + toc) + cookie


def pyz(*codes: bytes) -> bytes:
    streams = b"".join(zlib.compress(c) for c in codes)
    return b"PYZ\x00" + b"\xcb\x0d\x0d\x0a" + struct.pack("!i", 12 + len(streams)) + streams + b"TOC"


def code_blob() -> bytes:
    cjk = CJK_TEXT.encode()
    return (b"\xe3" + b"\x00" * 16 + b"z" + bytes([len(C2_URL)]) + C2_URL.encode() + b"N"
            + b"\xf5" + struct.pack("<I", len(cjk)) + cjk + b")\x02")


def valid_overlay() -> bytes:
    archive = carchive([
        ("pyiboot01_bootstrap", b"\xe3\x00\x00import sys", True, b"s"),
        ("main", b"\x00\x00print('x')\x00api_key_name=SYNTHETIC_PLACEHOLDER\x00", True, b"s"),
        ("config.json", b'{"server": "https://cfg.synthetic.test/api/v1", "port": 8443}', True, b"x"),
        ("..\\evil.json", b'{"x": 1}', False, b"x"),
        ("python312.dll", b"MZbinary", True, b"b"),
        ("PYZ-00.pyz", pyz(code_blob(), b"\x00\x00plain=1.2.3\x00"), False, b"z"),
        ("pyi-runtime-tmpdir .", b"", False, b"o"),
    ])
    return STUB + archive


def test_valid_pyinstaller_v21_overlay() -> None:
    raw = valid_overlay() + b"\x00" * 24  # trailing bytes after the cookie are ignored
    res = parse_pyinstaller_overlay(raw, len(STUB))
    assert res.detected and res.ok and not res.errors
    assert res.python_version == "3.12" and res.python_libname == "python312.dll"
    assert res.entry_count == 7 and "PYZ-00.pyz" in res.entries
    assert set(res.data_files) == {"pyi/config.json"}
    assert res.data_files["pyi/config.json"].startswith(b'{"server"')
    values = {(s.value, s.encoding) for s in res.strings}
    assert (C2_URL, "ascii") in values
    assert (CJK_TEXT, "utf-8") in values
    assert ('{"server": "https://cfg.synthetic.test/api/v1", "port": 8443}', "ascii") not in values
    assert "api_key_name=SYNTHETIC_PLACEHOLDER" in {v for v, _ in values}
    assert "pyi_unsafe_name:..\\evil.json" in res.warnings
    assert not any(".." in k for k in res.data_files)
    assert not [s for s in res.strings if s.value.startswith(("z$", "$http"))]


def test_pyinstaller_v20_cookie_and_end_offset() -> None:
    archive = carchive([("cfg.ini", b"[c2]\nurl=https://v20.synthetic.test/x\n", True, b"x")],
                       pyver=27, v20=True)
    signature = b"\x00" * 8 + PYINSTALLER_COOKIE_MAGIC + b"\x00" * 16  # decoy after archive end
    raw = STUB + archive + signature
    res = parse_pyinstaller_overlay(raw, len(STUB), end_offset=len(STUB) + len(archive))
    assert res.ok and res.python_version == "2.7" and res.python_libname == ""
    assert set(res.data_files) == {"pyi/cfg.ini"}


def test_no_cookie_is_not_detected() -> None:
    res = parse_pyinstaller_overlay(STUB + b"plain overlay bytes", len(STUB))
    assert not res.detected and not res.ok and res.errors == []
    assert parse_pyinstaller_overlay(b"abc", 10).errors == ["pyi_bad_overlay_offset"]


def test_truncated_or_invalid_cookie() -> None:
    truncated = parse_pyinstaller_overlay(STUB + PYINSTALLER_COOKIE_MAGIC + b"\x00" * 4, len(STUB))
    assert truncated.detected and not truncated.ok and truncated.errors == ["pyi_cookie_truncated"]
    bogus = STUB + PYINSTALLER_COOKIE_MAGIC + struct.pack("!iiii", 0x7FFFFFFF, 0, 0, 312)
    bad = parse_pyinstaller_overlay(bogus + b"\x00" * 64, len(STUB))
    assert bad.detected and bad.errors == ["pyi_cookie_invalid"]


def test_zlib_bomb_and_corrupt_entries_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(asar_pyinstaller, "MAX_PYI_SINGLE_ENTRY_BYTES", 256 * 1024)
    monkeypatch.setattr(asar_pyinstaller, "MAX_PYI_TOTAL_BYTES", 600 * 1024)
    bomb = b"\x00" * (8 * 1024 * 1024)
    corrupt = zlib.compress(b"x" * 4096)[:2] + b"\xde\xad\xbe\xef" * 64
    archive = carchive([
        ("bomb1", bomb, True, b"x"), ("bomb2", bomb, True, b"m"), ("bomb3", bomb, True, b"s"),
        ("late.json", b'{"url": "https://late.synthetic.test/x"}', True, b"x"),
    ])
    res = parse_pyinstaller_overlay(STUB + archive, len(STUB))
    assert res.ok and res.truncated and res.entry_count == 4
    assert "pyi_entry_truncated:bomb1" in res.warnings
    assert "pyi_total_budget_reached" in res.warnings
    assert "pyi/late.json" not in res.data_files

    # Corrupt zlib stream: flagged, charged, and later entries still parse.
    data = bytearray()
    entries = [("broken.json", corrupt, 1), ("good.json", zlib.compress(b'{"k": "v=1.0"}'), 1)]
    toc = bytearray()
    for name, stored, cflag in entries:
        nm = name.encode() + b"\x00" * 14
        toc += struct.pack("!iIIIBc", 18 + len(nm), len(data), len(stored), 999, cflag, b"x") + nm
        data += stored
    cookie = struct.pack("!8siiii", PYINSTALLER_COOKIE_MAGIC, len(data) + len(toc) + 88,
                         len(data), len(toc), 311) + b"python311.dll".ljust(64, b"\x00")
    broken = parse_pyinstaller_overlay(STUB + bytes(data + toc) + cookie, len(STUB))
    assert broken.ok and "pyi_zlib_error:broken.json" in broken.warnings
    assert set(broken.data_files) == {"pyi/good.json"}

    # Truncated zlib stream (missing EOF) is rejected from data_files and sets truncated=True.
    full_z = zlib.compress(b'{"secret":"https://trunc.synthetic.test/a"}' * 20)
    short_z = full_z[:-6]
    d2, t2 = bytearray(short_z), bytearray()
    nm2 = b"short.js" + b"\x00" * 6
    t2 += struct.pack("!iIIIBc", 18 + len(nm2), 0, len(short_z), 800, 1, b"x") + nm2
    c2 = struct.pack("!8siiii", PYINSTALLER_COOKIE_MAGIC, len(d2) + len(t2) + 88,
                     len(d2), len(t2), 312) + b"python312.dll".ljust(64, b"\x00")
    inc = parse_pyinstaller_overlay(STUB + bytes(d2 + t2) + c2, len(STUB))
    assert inc.ok and inc.truncated and "pyi_zlib_incomplete:short.js" in inc.warnings
    assert "pyi/short.js" not in inc.data_files

    # Decoy cookie after a valid cookie still recovers the valid CArchive; .js is preserved; collisions skip overwrite.
    real_arc = carchive([
        ("app.js", b"const u = 'https://pyi-js.synthetic.test/x';\n", True, b"x"),
        ("APP.JS", b"const u = 'https://dup.synthetic.test/y';\n", True, b"x"),
        ("u16", ("\U0001f680\x00" + CJK_TEXT + "\x00").encode("utf-16-le"), False, b"s"),
    ])
    decoy = real_arc + PYINSTALLER_COOKIE_MAGIC + b"\x00" * 16
    dec_res = parse_pyinstaller_overlay(STUB + decoy, len(STUB))
    assert dec_res.ok and "pyi_decoy_cookie_skipped=1" in dec_res.warnings
    assert set(dec_res.data_files) == {"pyi/app.js"}
    assert "pyi_data_collision:APP.JS" in dec_res.warnings
    assert CJK_TEXT in {s.value for s in dec_res.strings}

    # Unreadable PYZ (bad magic or zero valid zlib streams) sets truncated=True.
    bad_pyz = parse_pyinstaller_overlay(STUB + carchive([("PYZ-00.pyz", b"NOPE" + b"\x78\x9c\xff\xff" * 4, False, b"z")]), len(STUB))
    assert bad_pyz.truncated and any(w.startswith("pyi_pyz_bad_magic:") for w in bad_pyz.warnings)

    # Distinct PYZ streams produce distinct stream_offset coordinates, and an incomplete second stream sets truncated=True.
    s1 = zlib.compress(b"\x00https://one.synthetic.test/v1\x00")
    s2 = zlib.compress(b"\x00https://two.synthetic.test/v2\x00")
    two_pyz = b"PYZ\x00\xcb\x0d\x0d\x0a" + struct.pack("!i", 12 + len(s1) + len(s2)) + s1 + s2
    two_res = parse_pyinstaller_overlay(STUB + carchive([("PYZ-00.pyz", two_pyz, False, b"z")]), len(STUB))
    u_hits = {s.value: s for s in two_res.strings}
    assert u_hits["https://one.synthetic.test/v1"].stream_offset != u_hits["https://two.synthetic.test/v2"].stream_offset
    part_pyz = b"PYZ\x00\xcb\x0d\x0d\x0a" + struct.pack("!i", 12 + len(s1) + len(s2) - 4) + s1 + s2[:-4]
    part_res = parse_pyinstaller_overlay(STUB + carchive([("PYZ-00.pyz", part_pyz, False, b"z")]), len(STUB))
    assert part_res.truncated and any(w.startswith("pyi_pyz_zlib_candidates_rejected=") for w in part_res.warnings)

    # Cookie with pkg_start before supplied overlay_offset is rejected.
    raw_ok = valid_overlay()
    oob = parse_pyinstaller_overlay(raw_ok, len(STUB) + 4)
    assert oob.detected and not oob.ok and oob.errors == ["pyi_cookie_invalid"]

    # Uncompressed length mismatch flags pyi_entry_size_mismatch and truncated=True.
    comp_ok = zlib.compress(b"short")
    nm_m = b"m.json" + b"\x00" * 8
    toc_m = struct.pack("!iIIIBc", 18 + len(nm_m), 0, len(comp_ok), 999, 1, b"x") + nm_m
    ck_m = struct.pack("!8siiii", PYINSTALLER_COOKIE_MAGIC, len(comp_ok) + len(toc_m) + 88, len(comp_ok), len(toc_m), 312) + b"python312.dll".ljust(64, b"\x00")
    mm = parse_pyinstaller_overlay(STUB + comp_ok + toc_m + ck_m, len(STUB))
    assert mm.ok and mm.truncated and "pyi_entry_size_mismatch:m.json" in mm.warnings

    # PyInstaller _TEXT_RUN rejects hostname fragments split on non-ASCII bytes.
    idn_arc = carchive([("m", b"\x00https://b\xc3\xbccher.synthetic.test/ok\x00", False, b"s")])
    idn_res = parse_pyinstaller_overlay(STUB + idn_arc, len(STUB))
    assert not any(s.value.startswith(("cher.", "https://b")) for s in idn_res.strings)


def test_corrupt_pyz_streams_are_skipped() -> None:
    noisy = b"PYZ\x00\xcb\x0d\x0d\x0a" + struct.pack("!i", 0) + b"\x78\x9c\xff\xff\xff" * 8
    noisy += zlib.compress(b"\x00\x00" + C2_URL.encode() + b"\x00")
    res = parse_pyinstaller_overlay(STUB + carchive([("PYZ-00.pyz", noisy, False, b"z")]),
                                    len(STUB))
    assert res.ok and C2_URL in {s.value for s in res.strings}
    assert any(w.startswith("pyi_pyz_zlib_candidates_rejected=") for w in res.warnings)


def test_compressed_pyz_entry_is_inflated_before_scanning() -> None:
    inner = pyz(b"\x00" + C2_URL.encode("ascii") + b"\x00")
    res = parse_pyinstaller_overlay(STUB + carchive([("PYZ-00.pyz", inner, True, b"z")]), len(STUB))
    assert res.ok
    assert C2_URL in {s.value for s in res.strings}
    assert not any(w.startswith("pyi_pyz_bad_magic:") for w in res.warnings)


def test_asar_path_budget_and_pyi_toc_overlap(monkeypatch: pytest.MonkeyPatch) -> None:
    p = Payload()
    big_dir = "d" * 120
    header = {"files": {big_dir: {"files": {f"f{i}.js": p.add(b"1") for i in range(12)}}}}
    raw = build_asar(header, p)
    monkeypatch.setattr(asar_pyinstaller, "MAX_ASAR_TOTAL_PATH_BYTES", 500)
    capped = asar_pyinstaller.parse_asar(raw)
    assert capped.ok and capped.truncated and "asar_path_budget_reached" in capped.warnings
    assert len(capped.files) < 12

    monkeypatch.setattr(asar_pyinstaller, "MAX_ASAR_TOTAL_PATH_BYTES", 8 * 1024 * 1024)
    monkeypatch.setattr(asar_pyinstaller, "MAX_ASAR_PATH_BYTES", 64)
    too_long = asar_pyinstaller.parse_asar(raw)
    assert too_long.ok and too_long.truncated and any(w.startswith("asar_path_too_long:") for w in too_long.warnings)

    # PyInstaller entry extending past toc_start into TOC is rejected.
    payload = b"ok"
    nm = b"overlap.json" + b"\x00" * 6
    toc = struct.pack("!iIIIBc", 18 + len(nm), 0, len(payload) + 10, len(payload) + 10, 0, b"x") + nm
    ck = struct.pack("!8siiii", PYINSTALLER_COOKIE_MAGIC, len(payload) + len(toc) + 88, len(payload), len(toc), 312) + b"python312.dll".ljust(64, b"\x00")
    ov = parse_pyinstaller_overlay(STUB + payload + toc + ck, len(STUB))
    assert ov.ok and ov.truncated and "pyi_entry_out_of_range:overlap.json" in ov.warnings
    assert "pyi/overlap.json" not in ov.data_files

    # Speculative 'z' header inside a URL (with leading newline in the real short ASCII constant)
    # must NOT split the URL into a fabricated prefix domain.
    full_url = b"https://api.synthetic.testz1.example.com/" + (b"a" * 40)
    const_payload = b"\n" + full_url
    framed = b"\x00z" + bytes([len(const_payload)]) + const_payload + b"\x00"
    res_z = parse_pyinstaller_overlay(STUB + carchive([("mod", framed, False, b"s")]), len(STUB))
    z_vals = {s.value for s in res_z.strings}
    assert not any(v == "https://api.synthetic.test" for v in z_vals)
    assert any(v.strip() == full_url.decode("ascii") for v in z_vals)


def test_string_budget_is_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(asar_pyinstaller, "MAX_PYI_STRINGS", 3)
    blob = b"".join(f"\x00https://n{i}.synthetic.test/x\x00".encode() for i in range(10))
    res = parse_pyinstaller_overlay(STUB + carchive([("main_mod", blob, True, b"s")]), len(STUB))
    assert len(res.strings) == 3 and res.truncated
    assert "pyi_string_budget_reached" in res.warnings


def test_module_never_imports_deserialisers() -> None:
    source = (Path(__file__).resolve().parents[1] / "fxapk" / "core" / "asar_pyinstaller.py"
              ).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert not imported & {"marshal", "pickle", "dill", "shelve"}
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    assert not names & {"marshal", "pickle", "eval", "exec"}
    for call in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
        func = call.func
        if isinstance(func, ast.Attribute) and func.attr in {"loads", "load"}:
            assert isinstance(func.value, ast.Name) and func.value.id == "json"
    assert "hashlib" not in imported
