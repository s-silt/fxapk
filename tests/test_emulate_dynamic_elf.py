"""C2：``offline_review/emulate`` 跑 PT_DYNAMIC 共享库里的 JNI 解密函数 —— RELA 重定位、``.bss`` 零页、外部导入陷阱页。"""

from __future__ import annotations

import struct
import sys

import pytest

from fxapk.core.offline_review import emulate

pytestmark = pytest.mark.skipif(sys.platform == "darwin", reason="unicorn availability")

CODE = 0x1000
GOT_IMPORT, GOT_LOCAL = 0x2000, 0x2008
DATA, BSS = 0x3000, 0x4000
FILE_SIZE, MEM_SIZE = 0x3008, 0x5000


def _ins(*words: int) -> bytes:
    return b"".join(struct.pack("<I", w) for w in words)


def _ldr_literal(rt: int, pc: int, target: int) -> int:
    return 0x58000000 | ((((target - pc) // 4) & 0x7FFFF) << 5) | rt


def _so() -> bytes:
    buf = bytearray(FILE_SIZE + 0x400)
    buf[:16] = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    # f0：调用外部导入 getkey()，返回值 +1。
    buf[CODE:CODE + 24] = _ins(0xA9BF7BFD, _ldr_literal(16, CODE + 4, GOT_IMPORT), 0xD63F0200,
                               0x91000400, 0xA8C17BFD, 0xD65F03C0)
    # f1：经 RELATIVE 重定位的 GOT 槽读本地数据。f2：读 .bss（零页）。
    buf[CODE + 0x40:CODE + 0x4C] = _ins(_ldr_literal(1, CODE + 0x40, GOT_LOCAL), 0xF9400020, 0xD65F03C0)
    buf[CODE + 0x80:CODE + 0x8C] = _ins(_ldr_literal(1, CODE + 0x80, CODE + 0x90), 0xF9400020, 0xD65F03C0)
    struct.pack_into("<Q", buf, CODE + 0x90, 0)  # 由下面的 RELATIVE 改写成 base + BSS
    struct.pack_into("<Q", buf, DATA, 5)
    dynstr = b"\0getkey\0"
    shstr = b"\0.dynsym\0.dynstr\0.rela.dyn\0.dynamic\0.shstrtab\0"
    meta = FILE_SIZE
    dynsym_off, dynstr_off = meta, meta + 48
    rela_off = dynstr_off + 16
    dyn_off = rela_off + 3 * 24
    shstr_off = dyn_off + 16
    sh_off = (shstr_off + len(shstr) + 7) & ~7
    buf.extend(b"\0" * (sh_off + 6 * 64 - len(buf)))
    struct.pack_into("<IBBHQQ", buf, dynsym_off + 24, 1, 0x12, 0, 0, 0, 0)
    buf[dynstr_off:dynstr_off + len(dynstr)] = dynstr
    for i, (off, info, addend) in enumerate([(GOT_IMPORT, (1 << 32) | 1026, 0), (GOT_LOCAL, 1027, DATA),
                                             (CODE + 0x90, 1027, BSS)]):
        struct.pack_into("<QQq", buf, rela_off + 24 * i, off, info, addend)
    buf[shstr_off:shstr_off + len(shstr)] = shstr
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 3, 183, 1, CODE, 64, sh_off, 0, 64, 56, 2, 64, 6, 5)
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, 7, 0, 0, 0, FILE_SIZE, MEM_SIZE, 0x1000)
    struct.pack_into("<IIQQQQQQ", buf, 120, 2, 6, dyn_off, dyn_off, dyn_off, 16, 16, 8)
    sections = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (1, 11, 2, dynsym_off, dynsym_off, 48, 2, 1, 8, 24),
        (9, 3, 2, dynstr_off, dynstr_off, len(dynstr), 0, 0, 1, 0),
        (17, 4, 2, rela_off, rela_off, 3 * 24, 1, 0, 8, 24),
        (27, 6, 3, dyn_off, dyn_off, 16, 2, 0, 8, 16),
        (36, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
    ]
    for i, sec in enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", buf, sh_off + 64 * i, *sec)
    return bytes(buf)


def _run(entry: int, expected: list[int], **extra: object) -> dict:
    pytest.importorskip("unicorn")
    pytest.importorskip("elftools")
    vectors = [{"args": [i], "expected_return": e} for i, e in enumerate(expected)]
    return emulate.review(_so(), {"format": "elf", "entry": entry, "vectors": vectors, **extra})


def test_import_trap_returns_declared_stub_value() -> None:
    out = _run(CODE, [42, 42], stubs=[{"symbol": "getkey", "return_value": 41, "reason": "key getter"}])
    assert [row["returned"] and row["output_matches"] for row in out["vectors"]] == [True, True]
    assert out["relocations_applied"] == 3
    assert "declared_stubs_limit_equivalence" in out["reason_codes"]


def test_unresolved_import_stops_with_named_reason() -> None:
    out = _run(CODE, [42, 42])
    assert out["state"] == "failed"
    row = out["vectors"][0]
    assert row["unresolved_imports"] == ["getkey"]
    # 在陷阱槽被截停，而不是跑进陷阱页取指失败。
    assert row["reason_codes"] == ["unresolved_import_called"] and row["fault_code"] is None


def test_relative_relocation_and_zeroed_bss() -> None:
    assert all(row["output_matches"] for row in _run(CODE + 0x40, [5, 5])["vectors"])
    assert all(row["output_matches"] for row in _run(CODE + 0x80, [0, 0])["vectors"])


def test_symbol_stub_requires_dynamic_elf() -> None:
    pytest.importorskip("unicorn")
    with pytest.raises(ValueError, match="emulation_stub_symbol_requires_dynamic_elf"):
        emulate.review(b"\x00\x00\x01\x8b\xc0\x03\x5f\xd6", {
            "format": "raw_aarch64", "entry": 0, "vectors": [{"args": [1, 2], "expected_return": 3}],
            "stubs": [{"symbol": "getkey", "return_value": 1, "reason": "x"}]})


def test_dynamic_relocations_without_section_headers_are_unsupported() -> None:
    pytest.importorskip("unicorn")
    pytest.importorskip("elftools")
    buf = bytearray(0x2000)
    buf[:16] = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 3, 183, 1, CODE, 64, 0, 0, 64, 56, 2, 64, 0, 0)
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0, 0, 0, len(buf), len(buf), 0x1000)
    dyn = 0x1800
    struct.pack_into("<IIQQQQQQ", buf, 120, 2, 6, dyn, dyn, dyn, 80, 80, 8)
    # DT_STRTAB, DT_STRSZ, DT_RELA, DT_RELASZ, DT_NULL
    struct.pack_into("<qQqQqQqQqQ", buf, dyn, 5, 0x1A00, 10, 1, 7, 0x1900, 8, 24, 0, 0)
    buf[CODE:CODE + 8] = _ins(0x91000400, 0xD65F03C0)
    out = emulate.review(bytes(buf), {"format": "elf", "entry": CODE,
                                      "vectors": [{"args": [1], "expected_return": 2}, {"args": [2], "expected_return": 3}]})
    assert out["state"] == "unsupported" and out["reason_codes"] == ["dynamic_relocations_without_sections"]


@pytest.mark.parametrize("tag", [36, 0x6FFFE000], ids=["DT_RELR", "DT_ANDROID_RELR"])
def test_relr_declared_alongside_rela_is_unsupported(tag: int) -> None:
    pytest.importorskip("unicorn")
    pytest.importorskip("elftools")
    so = bytearray(_so())
    # .dynamic 首条改成 DT_RELR（36）：节表里仍有 RELA，但动态段还声明了 RELR。
    dyn_off = FILE_SIZE + 48 + 16 + 3 * 24
    struct.pack_into("<qQ", so, dyn_off, tag, 0)
    out = emulate.review(bytes(so), {"format": "elf", "entry": CODE + 0x40,
                                     "vectors": [{"args": [0], "expected_return": 5}, {"args": [1], "expected_return": 5}]})
    assert out["state"] == "unsupported" and out["reason_codes"] == ["unsupported_relocation_format"]
