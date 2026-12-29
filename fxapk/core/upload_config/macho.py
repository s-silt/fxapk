"""Read-only arm64 image description. VA, sections and import slots all come from the file."""

from __future__ import annotations

from bisect import bisect_left
import struct
from dataclasses import dataclass
from typing import Iterator

from fxapk.core.macho_static import parse_macho

from .model import Gap, role, tokens

PAGE = 4096
LIMIT = 16 << 20


@dataclass(frozen=True)
class Segment:
    va: int
    size: int
    offset: int
    file_size: int
    prot: int


def _uleb(stream: bytes, pos: int) -> tuple[int, int]:
    out = 0
    for shift in range(0, 64, 7):
        if pos >= len(stream):
            break
        v = stream[pos]
        pos += 1
        out |= (v & 127) << shift
        if v < 128:
            return out, pos
    raise Gap("invalid_bind_integer")


def _cstring(data: bytes, pos: int, limit: int = 512) -> tuple[str, int]:
    end = data.find(b"\0", pos, pos + limit)
    if end < 0:
        raise Gap("unterminated_name")
    return data[pos:end].decode("utf8"), end + 1


def _bindings(stream: bytes, segments: list[Segment]) -> Iterator[tuple[int, str]]:
    # dyld legacy standard/lazy pointer bindings. No resolver calls or native loading.
    pos = 0
    seg = None
    off = 0
    sym = ""
    budget = 65536
    while pos < len(stream):
        op, imm = stream[pos] & 0xF0, stream[pos] & 15
        pos += 1
        if op == 0:
            seg = None
            sym = ""
        elif op in (0x10, 0x30):
            continue
        elif op in (0x20, 0x60):
            _, pos = _uleb(stream, pos)
        elif op == 0x40:
            sym, pos = _cstring(stream, pos)
        elif op == 0x50:
            if imm != 1:
                raise Gap("unsupported_bind_type")
        elif op == 0x70:
            if imm >= len(segments):
                raise Gap("invalid_segment_index")
            seg = segments[imm]
            off, pos = _uleb(stream, pos)
        elif op == 0x80:
            delta, pos = _uleb(stream, pos)
            off = (off + delta) & 0xFFFFFFFFFFFFFFFF
        elif op in (0x90, 0xA0, 0xB0, 0xC0):
            count = 1
            skip = imm * 8 if op == 0xB0 else 0
            if op == 0xC0:
                count, pos = _uleb(stream, pos)
            if op in (0xC0, 0xA0):
                skip, pos = _uleb(stream, pos)
            budget -= count
            if budget < 0:
                raise Gap("binding_limit")
            for _ in range(count):
                if seg is None or not sym or off + 8 > seg.size or not seg.prot & 2:
                    raise Gap("invalid_bind_slot")
                yield seg.va + off, sym
                off = (off + 8 + skip) & 0xFFFFFFFFFFFFFFFF
        else:
            raise Gap("unsupported_bind_opcode")


class Image:
    def __init__(self, data: bytes):
        head = parse_macho(data, extract_strings=False)
        if head.is_encrypted or head.cryptid:
            raise Gap("encrypted_image_not_run")
        if not head.ok or head.errors or head.selected_arch != "arm64":
            raise Gap("unsupported_macho")
        self.blob = b = data[head.slice_offset : head.slice_offset + head.slice_size]
        if not b.startswith(b"\xcf\xfa\xed\xfe") or len(b) > LIMIT:
            raise Gap("unsupported_slice")
        kind, ncmds, sizeofcmds = struct.unpack_from("<3I", b, 12)
        if kind != 6 or ncmds > 1024 or sizeofcmds + 32 > len(b):
            raise Gap("not_arm64_dylib")
        self.segments: list[Segment] = []
        self.sections: dict[str, tuple[int, int]] = {}
        self.bindings: dict[int, str] = {}
        self.symbols: dict[int, str] = {}
        self.roles: dict[int, str] = {}
        self.labels: set[int] = set()
        self.initializers: list[int | None] = []
        self.function_starts: list[int] = []
        functions = None
        init_tables: list[tuple[int, int, int]] = []
        self.dependencies = head.dylibs
        pos = 32
        tables = None
        binds = []
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", b, pos)
            if size < 8 or pos + size > sizeofcmds + 32:
                raise Gap("invalid_load_command")
            if cmd == 0x19:
                va, length, fo, fs, _, prot, ns = struct.unpack_from("<4Q3I", b, pos + 24)
                if (
                    ns > 256
                    or 72 + ns * 80 > size
                    or va % PAGE
                    or length == 0
                    or va + length > LIMIT
                    or fs > length
                    or fo + fs > len(b)
                    or prot not in (1, 3, 5)
                    or any(va < s.va + s.size and va + length > s.va for s in self.segments)
                ):
                    raise Gap("unsupported_segment")
                self.segments.append(Segment(va, length, fo, fs, prot))
                for j in range(ns):
                    p = pos + 72 + 80 * j
                    name = b[p : p + 16].split(b"\0")[0].decode("ascii")
                    addr, sz = struct.unpack_from("<QQ", b, p + 32)
                    if addr < va or addr + sz > va + length:
                        raise Gap("section_bounds")
                    if name == "__text" and name in self.sections:
                        raise Gap("ambiguous_text_section")
                    if name in (
                        "__stubs", "__objc_stubs", "__objc_selrefs", "__objc_classrefs",
                        "__objc_methname", "__got", "__la_symbol_ptr", "__nl_symbol_ptr",
                    ) and name in self.sections:
                        raise Gap("ambiguous_import_section")
                    if name in ("__mod_init_func", "__init_offsets"):
                        kind = struct.unpack_from("<I", b, p + 64)[0] & 255
                        if (name, kind) not in (("__mod_init_func", 9), ("__init_offsets", 0x16)):
                            raise Gap("unsupported_initializer_table")
                        init_tables.append((addr, sz, 8 if kind == 9 else 4))
                    self.sections[name] = (addr, sz)
            elif cmd == 0x26:  # LC_FUNCTION_STARTS
                if size < 16 or functions is not None:
                    raise Gap("invalid_function_starts")
                functions = struct.unpack_from("<II", b, pos + 8)
            elif cmd == 2 and size >= 24:
                tables = struct.unpack_from("<4I", b, pos + 8)
            elif cmd in (0x22, 0x80000022) and size >= 48:
                binds.extend(struct.unpack_from("<II", b, pos + delta) for delta in (16, 32))
            elif cmd == 0x80000034:
                raise Gap("unsupported_chained_fixups")
            pos += size
        if tables is None or not binds:
            raise Gap("missing_dynamic_tables")
        for off, sz in binds:
            if sz > 2 << 20 or off + sz > len(b):
                raise Gap("binding_table_bounds")
            for addr, sym in _bindings(b[off : off + sz], self.segments):
                if addr in self.bindings and self.bindings[addr] != sym:
                    raise Gap("ambiguous_import_binding")
                self.bindings[addr] = sym
        syms, n, strings, ss = tables
        if n > 150000 or syms + n * 16 > len(b) or strings + ss > len(b):
            raise Gap("symbol_table_bounds")
        for i in range(n):
            idx, typ, sect, _, addr = struct.unpack_from("<IBBHQ", b, syms + i * 16)
            if not idx or idx >= ss or not sect or typ & 0xE0 or typ & 0xE != 0xE:
                continue
            name, _ = _cstring(b, strings + idx, min(4096, ss - idx))
            if not any(
                s.va <= addr and addr + 8 <= s.va + s.size and s.prot == 3 for s in self.segments
            ):
                continue
            tag = role(name)
            words = set(tokens(name))
            if tag and not words.intersection(
                {"enc", "encrypted", "cipher", "iv", "hash", "salt", "token", "secret", "password"}
            ):
                self.roles[addr] = tag
                self.symbols[addr] = name
            if "channel" in words or {"code", "val"} <= words:
                self.labels.add(addr)
        self._initializers(init_tables)
        if functions and functions[1]:
            off, amount = functions
            bases = [s.va for s in self.segments if s.offset == 0 and s.file_size >= 32]
            if len(bases) != 1 or amount > 2 << 20 or off + amount > len(b):
                raise Gap("invalid_function_starts")
            current = bases[0]
            data = b[off:off + amount]
            at = 0
            while at < len(data):
                delta, at = _uleb(data, at)
                if not delta:
                    if any(data[at:]):
                        raise Gap("invalid_function_starts")
                    break
                current += delta
                if len(self.function_starts) >= 262144 or current >= LIMIT:
                    raise Gap("invalid_function_starts")
                self.function_starts.append(current)

    def function_limit(self, entry: int) -> int:
        """Never attribute a return in another function to this constructor."""
        limit = sum(self.sections.get("__text", (0, 0)))
        if self.function_starts:
            i = bisect_left(self.function_starts, entry)
            if i == len(self.function_starts) or self.function_starts[i] != entry:
                raise Gap("unknown_function_boundary")
            if i + 1 < len(self.function_starts):
                limit = min(limit, self.function_starts[i + 1])
        return min([limit, *(p for p in self.initializers if p and p > entry)])

    def _initializers(self, tables: list[tuple[int, int, int]]) -> None:
        # Follow only loader-declared constructors, in section/table order.
        # Preserve an unavailable entry's position without executing its address.
        bases = [s.va for s in self.segments if s.offset == 0 and s.file_size >= 32]
        for va, sz, width in tables:
            if width not in (4, 8) or sz % width or len(self.initializers) + sz // width > 64:
                raise Gap("initializer_table_bounds")
            if width == 4 and len(bases) != 1:
                raise Gap("ambiguous_initializer_base")
            data = self.read(va, sz) if sz else b""
            for off in range(0, sz, width):
                addr = int.from_bytes(data[off : off + width], "little")
                if width == 4:
                    addr += bases[0]
                executable = any(
                    s.prot == 5 and s.va <= addr and addr + 4 <= s.va + s.file_size
                    for s in self.segments
                )
                self.initializers.append(
                    addr
                    if executable and not addr % 4 and self.contains("__text", addr, 4)
                    else None
                )

    def contains(self, name: str, addr: int, size: int = 1) -> bool:
        va, sz = self.sections.get(name, (0, 0))
        return va <= addr and addr + size <= va + sz

    def read(self, addr: int, size: int) -> bytes:
        for s in self.segments:
            if s.va <= addr and addr + size <= s.va + s.file_size:
                offset = s.offset + addr - s.va
                return self.blob[offset : offset + size]
        raise Gap("unmapped_file_address")
