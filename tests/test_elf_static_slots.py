"""Synthetic ELF-only tests. The compiled fixture is inspected as bytes, never loaded."""

import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from fxapk.core.elf_static_slots import ElfStaticSlots, inspect_elf_static_slots


def _synthetic(payload: bytes, *, flags: int = 2) -> bytes:
    names = b"\0.shstrtab\0.rodata\0"
    names_off = 64 + 3 * 64
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 3, 183, 1, 0, 0, 64, 0, 64, 0, 0, 64, 3, 1)
    sections = (
        bytes(64)
        + struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, names_off, len(names), 0, 0, 1, 0)
        + struct.pack(
            "<IIQQQQIIQQ", 11, 1, flags, 0, names_off + len(names), len(payload), 0, 0, 1, 0
        )
    )
    return header + sections + names + payload


def test_marker_requires_exact_fixture_bytes_and_readonly_section():
    marker = b"\0FXAPK_FIXTURE_SLOT=PUBLIC_PLACEHOLDER_V1\0"
    assert inspect_elf_static_slots(_synthetic(marker)) == ElfStaticSlots(
        "complete", "aarch64", True, False
    )
    for blob in (_synthetic(marker, flags=3), _synthetic(marker[:-1]), _synthetic(b"JNI_OnLoad\0")):
        assert inspect_elf_static_slots(blob) == ElfStaticSlots("complete", "aarch64", False, False)


def test_gaps_do_not_turn_into_negative_claims():
    valid = _synthetic(b"x")
    assert inspect_elf_static_slots(valid[:-1]) == ElfStaticSlots("invalid")
    assert inspect_elf_static_slots(_synthetic(bytes(262145))) == ElfStaticSlots("scan_budget")
    assert inspect_elf_static_slots(bytes(8 * 1024 * 1024 + 1)) == ElfStaticSlots("input_budget")


@pytest.mark.skipif(sys.platform != "linux", reason="native Linux ELF toolchain only")
def test_public_shared_object_built_on_linux(tmp_path: Path):
    cc = shutil.which("cc")
    if not cc:
        pytest.skip("no system C compiler")
    source = Path(__file__).parent / "fixtures" / "train_a_native" / "public_placeholder.c"
    out = tmp_path / "fixture.so"
    subprocess.run(
        [cc, "-shared", "-fPIC", "-nostdlib", str(source), "-o", str(out)], check=True, timeout=15
    )
    result = inspect_elf_static_slots(out.read_bytes())
    assert result.coverage == "complete"
    assert result.public_fixture_placeholder is True
    assert result.jni_onload_definition is True


def _dynsym(*, defined_index: int = 4, visibility: int = 0, sym_value: int = 4096) -> bytes:
    names = b"\0.shstrtab\0.dynstr\0.dynsym\0.text\0"
    strings = b"\0JNI_OnLoad\0"
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    symbols = bytes(24) + struct.pack("<IBBHQQ", 1, 0x12, visibility, defined_index, sym_value, 1)
    n = 64 + 5 * 64
    sections = bytes(64)
    for name, typ, flags, address, raw, link, stride in [
        (b".shstrtab", 3, 0, 0, names, 0, 0),
        (b".dynstr", 3, 2, 0, strings, 0, 0),
        (b".dynsym", 11, 2, 0, symbols, 2, 24),
        (b".text", 1, 6, 4096, b"\0", 0, 0),
    ]:
        sections += struct.pack(
            "<IIQQQQIIQQ", names.index(name), typ, flags, address, n, len(raw), link, 0, 1, stride
        )
        n += len(raw)
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 3, 183, 1, 0, 0, 64, 0, 64, 0, 0, 64, 5, 1)
    return header + sections + names + strings + symbols + b"\0"


def test_symbol_requires_a_visible_definition_inside_code_not_just_a_string():
    assert inspect_elf_static_slots(_dynsym()).jni_onload_definition is True
    for raw in (_dynsym(defined_index=0), _dynsym(visibility=2), _dynsym(sym_value=4097)):
        assert inspect_elf_static_slots(raw).jni_onload_definition is False
