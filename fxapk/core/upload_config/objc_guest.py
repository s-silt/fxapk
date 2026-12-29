"""Restricted, image-local Objective-C metadata and ARM64 return verification.

No dynamic class loading or replacement methods. Addresses are interpreted only
inside the isolated guest. Unsupported metadata never falls back to a guessed IMP.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct

from .ios import _pair, _signed
from .macho import Image
from .model import Gap


def _check(ok: bool) -> None:
    if not ok:
        raise Gap("objc_metadata_unsupported")


def executable(image: Image, addr: int) -> bool:
    return not addr % 4 and image.contains("__text", addr, 4) and any(
        s.prot == 5 and s.va <= addr and addr + 4 <= s.va + s.file_size for s in image.segments
    )


def _u64(image: Image, addr: int) -> int:
    return int.from_bytes(image.read(addr, 8), "little")


def _selector(image: Image, address: int) -> str:
    for section in ("__objc_methname", "__cstring"):
        if image.contains(section, address):
            start, size = image.sections[section]
            raw = image.read(address, min(257, start + size - address))
            text, end, _ = raw.partition(b"\0")
            _check(bool(text and end and text.isascii()))
            return text.decode("ascii")
    raise Gap("objc_metadata_unsupported")


@dataclass(frozen=True)
class LocalClass:
    address: int
    size: int
    instance: dict[str, int]
    meta: dict[str, int]


class Classes:
    """Support direct NSObject subclasses with unauthenticated file-backed metadata."""

    def __init__(self, image: Image):
        self.image = image
        self.cache: dict[int, LocalClass] = {}
        self.instances: dict[int, LocalClass] = {}
        self.declared: set[int] = set()
        self.categories: set[int] = set()
        self.budget = 8192
        for section in ("__objc_classlist", "__objc_catlist"):
            base, size = image.sections.get(section, (0, 0))
            _check(size <= 4096 * 8 and size % 8 == 0)
            for addr in range(base, base + size, 8):
                v = _u64(image, addr)
                if section == "__objc_classlist":
                    _check(v not in self.declared)
                    self.declared.add(v)
                else:
                    _check(image.contains("__objc_const", v, 16))
                    self.categories.add(_u64(image, v + 8))

    def _methods(self, desc: int) -> dict[str, int]:
        image = self.image
        table = _u64(image, desc + 32)
        if not table:
            return {}
        _check(image.contains("__objc_const", table, 8))
        flags, n = struct.unpack("<II", image.read(table, 8))
        self.budget -= n
        relative = bool(flags & 0x80000000)
        direct = bool(flags & 0x40000000)
        step = 12 if relative else 24
        _check(self.budget >= 0 and flags & 0x3FFFFFFC == step)
        _check(image.contains("__objc_const", table, 8 + n * step))
        methods: dict[str, int] = {}
        for i in range(n):
            p = table + 8 + i * step
            if relative:
                name_off, _, impl_off = struct.unpack("<iii", image.read(p, 12))
                name_ptr = p + name_off
                if not direct:
                    _check(image.contains("__objc_selrefs", name_ptr, 8))
                    name_ptr = _u64(image, name_ptr)
                imp = p + 8 + impl_off
            else:
                name_ptr, _, imp = struct.unpack("<3Q", image.read(p, 24))
            sel = _selector(image, name_ptr)
            _check(sel not in methods and executable(image, imp))
            methods[sel] = imp
        return methods

    def resolve(self, addr: int) -> LocalClass | None:
        if addr in self.instances:
            return self.instances[addr]
        if addr not in self.declared:
            return None
        if addr not in self.cache:
            image = self.image
            _check(addr not in self.categories and image.contains("__objc_data", addr, 40))
            _check(image.bindings.get(addr + 8) == "_OBJC_CLASS_$_NSObject")
            meta = _u64(image, addr)
            _check(image.contains("__objc_data", meta, 40))
            instance, cls = (_u64(image, v + 32) & ~7 for v in (addr, meta))
            for desc in (instance, cls):
                _check(image.contains("__objc_const", desc, 40))
            _check(_u64(image, instance + 24) == _u64(image, cls + 24))
            size = int.from_bytes(image.read(instance + 8, 4), "little")
            _check(8 <= size <= 65536)
            class_methods = self._methods(cls)
            _check(not {"initialize", "resolveInstanceMethod:", "resolveClassMethod:"}.intersection(class_methods))
            self.cache[addr] = LocalClass(addr, size, self._methods(instance), class_methods)
        return self.cache[addr]


def tail_binding(image: Image, site: int, stub: int) -> str | None:
    """Validate a direct B to a standard ARM64 import stub, including its bound slot."""
    if not executable(image, site) or not image.contains("__stubs", stub, 12):
        return None
    word = int.from_bytes(image.read(site, 4), "little")
    if word >> 26 != 0b000101 or site + 4 * _signed(word & 0x3FFFFFF, 26) != stub:
        return None
    page, load, branch = struct.unpack("<3I", image.read(stub, 12))
    if branch != 0xD61F0200 or page & 31 != 16 or load & 31 != 16:
        return None
    slot = _pair(stub, page, load)
    return image.bindings.get(slot) if slot is not None else None
