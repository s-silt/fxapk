"""Bounded ELF64 metadata for offline review. Never decode or return arbitrary contents."""

from __future__ import annotations

from dataclasses import dataclass
from struct import Struct

_HEADER = Struct("<16sHHIQQQIHHHHHH")
_SECTION = Struct("<IIQQQQIIQQ")
_SYMBOL = Struct("<IBBHQQ")
_MAX_INPUT = 8 * 1024 * 1024
_MAX_SECTIONS = 512
_MAX_SCAN = 256 * 1024
_MARKER = b"\x00FXAPK_FIXTURE_SLOT=PUBLIC_PLACEHOLDER_V1\x00"


@dataclass(frozen=True)
class ElfStaticSlots:
    """None for a coverage gap is distinct from a completed negative observation."""

    coverage: str
    architecture: str | None = None
    public_fixture_placeholder: bool | None = None
    jni_onload_definition: bool | None = None


def inspect_elf_static_slots(data: bytes) -> ElfStaticSlots:
    """Inspect only bounded ELF64 LE shared objects, never map or execute them."""
    if len(data) > _MAX_INPUT:
        return ElfStaticSlots("input_budget")
    if len(data) < _HEADER.size:
        return ElfStaticSlots("invalid")
    ident, kind, arch, ver, _, _, off, _, eh, _, _, stride, count, names = _HEADER.unpack_from(data)
    if ident[:4] != b"\x7fELF":
        return ElfStaticSlots("invalid")
    if ident[4:7] != b"\x02\x01\x01" or kind != 3 or arch not in (62, 183):
        return ElfStaticSlots("unsupported")
    if ver != 1 or eh != _HEADER.size or stride != _SECTION.size:
        return ElfStaticSlots("invalid")
    if count == 0 or names == 0xFFFF:
        return ElfStaticSlots("unsupported")
    if count > _MAX_SECTIONS:
        return ElfStaticSlots("section_budget")
    if not 0 < names < count or off < eh or off + stride * count > len(data):
        return ElfStaticSlots("invalid")
    sections = [_SECTION.unpack_from(data, off + i * stride) for i in range(count)]

    def span(index: int) -> tuple[int, int]:
        start, size = sections[index][4:6]
        return start, start + size

    for section in sections:
        if section[1] not in (0, 8) and section[4] + section[5] > len(data):
            return ElfStaticSlots("invalid")
    if sections[names][1] != 3:
        return ElfStaticSlots("invalid")
    name_start, name_end = span(names)
    scanned = 0
    marker = False
    jni = False
    for i, section in enumerate(sections):
        name, typ, flags = section[:3]
        if name_start + name >= name_end:
            return ElfStaticSlots("invalid")
        n = name_start + name
        if typ == 1 and flags == 2 and n + 8 <= name_end and data.startswith(b".rodata\x00", n):
            start, end = span(i)
            scanned += end - start
            if scanned > _MAX_SCAN:
                return ElfStaticSlots("scan_budget")
            marker |= data.find(_MARKER, start, end) >= 0
        elif typ == 11:
            start, end = span(i)
            link, entry_size = section[6], section[9]
            if entry_size != _SYMBOL.size or (end - start) % entry_size:
                return ElfStaticSlots("invalid")
            if not 0 < link < count or sections[link][1] != 3:
                return ElfStaticSlots("invalid")
            scanned += end - start
            if scanned > _MAX_SCAN:
                return ElfStaticSlots("scan_budget")
            ss, se = span(link)
            for p in range(start, end, entry_size):
                sn, info, visibility, index, value, size = _SYMBOL.unpack_from(data, p)
                if ss + sn >= se:
                    return ElfStaticSlots("invalid")
                if (
                    info not in (0x12, 0x22)
                    or visibility & 3 not in (0, 3)
                    or not 0 < index < count
                ):
                    continue
                target = sections[index]
                if (
                    target[1] != 1
                    or target[2] & 6 != 6
                    or not target[3] <= value < target[3] + target[5]
                    or value + size > target[3] + target[5]
                ):
                    continue
                jni |= ss + sn + 11 <= se and data.startswith(b"JNI_OnLoad\x00", ss + sn)
    return ElfStaticSlots("complete", {62: "x86_64", 183: "aarch64"}[arch], marker, jni)
