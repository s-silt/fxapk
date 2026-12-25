"""Scope tests for defensive ELF structural fingerprinting and linkage integration.

Uses purely synthetic ELF binaries and synthetic manifest entries; no network or
subprocess execution.
"""

from __future__ import annotations

import hashlib
import importlib
import io
import json
import struct
import zipfile
from pathlib import Path
from typing import Any

import pytest

from fxapk.analyzers import native_fingerprint as nf
from fxapk.analyzers.native_fingerprint import (
    NativeFingerprintAnalyzer,
    compute_elf_struct_fingerprint,
)
from fxapk.core import corpus, linkage, linkage_ml, linkage_review
from fxapk.core.apk import ApkContext, _bounded_extract_file_based_on_header_info
from fxapk.core.context import BoundedReadContext
from fxapk.core.models import AnalysisConfig
from tests.conftest import FakeContext


_SAMPLE_A = "1" * 64
_BYTE_A = "a" * 64
_BYTE_B = "b" * 64
_BYTE_C = "c" * 64
_STRUCT_1 = "e" * 64
_STRUCT_2 = "f" * 64
_SIGN = "9" * 64
_CONFIG = "8" * 64


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sample(label: str) -> str:
    if len(label) == 64:
        return label
    return hashlib.sha256(label.encode("ascii")).hexdigest()


def _fixture_measurements(entries):
    """Model independently verified inputs for the existing scoring-logic fixtures."""
    out = linkage.VerifiedNativeMeasurements()
    if type(entries) is list or type(entries) is tuple:
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("sample_sha256_synthetic") is True:
                continue
            sample = entry.get("sample_sha256")
            items = entry.get("native_lib_hashes")
            if not isinstance(sample, str) or type(items) is not list:
                continue
            output = out.setdefault(sample.lower(), {})
            for item in items:
                if not isinstance(item, dict):
                    continue
                native_sha = item.get("sha256")
                struct_sha = item.get("struct_sha256")
                if isinstance(native_sha, str):
                    names, _ = corpus.native_measured_aliases(item)
                    candidate = struct_sha.strip().lower() if isinstance(struct_sha, str) else None
                    key = (native_sha.strip().lower(), candidate)
                    output[key] = output.get(key, frozenset()) | frozenset(names)
            out.positive_bytes[sample.lower()] = frozenset(digest for digest, _ in output)
    return out


def _rank_measured_fixture(entries, **options):
    return linkage.rank_link_candidates(entries, native_measurements=_fixture_measurements(entries), **options)


def _collapse_measured_fixture(entries, **options):
    return linkage.collapse_manifest_entries(entries, native_measurements=_fixture_measurements(entries), **options)


def _build_synthetic_elf64(
    *,
    symbols: list[tuple[str, str, str, str, bool]] | None = None,
    imports: list[str] | None = None,
    text_payload: bytes = b"\xc0\x03\x5f\xd6" * 4,
    rodata_payload: bytes = b"synthetic-rodata\x00",
    extra_sections: list[tuple[str, int, int, bytes]] | None = None,
    trailing_overlay: bytes = b"",
    include_symtab: bool = False,
) -> bytes:
    """Build a minimal spec-compliant ELF64 little-endian AArch64 shared object."""
    bind_map = {"local": 0, "global": 1, "weak": 2}
    type_map = {"notype": 0, "object": 1, "func": 2, "ifunc": 10}
    vis_map = {"default": 0, "internal": 1, "hidden": 2, "protected": 3}

    dynstr = bytearray(b"\x00")
    dynstr_offsets: dict[str, int] = {}

    def _add_dynstr(text: str) -> int:
        if text not in dynstr_offsets:
            dynstr_offsets[text] = len(dynstr)
            dynstr.extend(text.encode("utf-8") + b"\x00")
        return dynstr_offsets[text]

    ordered_syms = sorted(
        list(symbols or []),
        key=lambda row: 0 if row[1] == "local" else 1,
    )
    sym_specs: list[tuple[int, int, int, int, int]] = []
    local_count = 1
    for name, bind, sym_type, vis, defined in ordered_syms:
        name_off = _add_dynstr(name)
        b_val = bind_map[bind]
        if b_val == 0:
            local_count += 1
        t_val = type_map[sym_type]
        v_val = vis_map[vis]
        shndx = (2 if sym_type == "object" else 1) if defined else 0
        sym_specs.append((name_off, (b_val << 4) | (t_val & 0xF), v_val, shndx, int(defined)))

    import_offsets = [_add_dynstr(lib) for lib in imports or []]
    dynsym_count = 1 + len(sym_specs)
    dynsym_size = dynsym_count * 24
    # DT_NEEDED entries + DT_HASH/DT_STRTAB/DT_SYMTAB/DT_STRSZ/DT_SYMENT + DT_NULL
    dynamic_size = (len(import_offsets) + 6) * 16

    bucket_count = max(1, dynsym_count - local_count)
    buckets = [0] * bucket_count
    chains = [0] * dynsym_count
    for sym_idx in range(dynsym_count - 1, local_count - 1, -1):
        name = ordered_syms[sym_idx - 1][0]
        hash_value = 0
        for byte in name.encode("utf-8"):
            hash_value = (hash_value << 4) + byte
            high_bits = hash_value & 0xF0000000
            hash_value ^= high_bits >> 24
            hash_value &= ~high_bits
        bucket_idx = hash_value % bucket_count
        chains[sym_idx] = buckets[bucket_idx]
        buckets[bucket_idx] = sym_idx
    hash_table = struct.pack("<II", bucket_count, dynsym_count)
    hash_table += struct.pack(f"<{bucket_count}I", *buckets)
    hash_table += struct.pack(f"<{dynsym_count}I", *chains)

    # Tuple layout: (name, sh_type, sh_flags, body_bytes, sh_link, sh_info, align, entsize, nobits_size)
    sections: list[tuple[str, int, int, bytes, int, int, int, int, int]] = [
        ("", 0, 0, b"", 0, 0, 0, 0, 0),
        (".text", 1, 0x6, text_payload, 0, 0, 16, 0, 0),
        (".rodata", 1, 0x2, rodata_payload, 0, 0, 8, 0, 0),
        (".dynstr", 3, 0x2, bytes(dynstr), 0, 0, 1, 0, 0),
        (".dynsym", 11, 0x2, b"\x00" * dynsym_size, 3, local_count, 8, 24, 0),
        (".dynamic", 6, 0x3, b"\x00" * dynamic_size, 3, 0, 8, 16, 0),
    ]

    for sec_name, sh_type, sh_flags, content in extra_sections or []:
        if sh_type == 8:  # SHT_NOBITS
            sections.append((sec_name, sh_type, sh_flags, b"", 0, 0, 8, 0, len(content)))
        else:
            sections.append((sec_name, sh_type, sh_flags, content, 0, 0, 1, 0, 0))

    symtab_idx: int | None = None
    if include_symtab:
        strtab_idx = len(sections)
        strtab_bytes = b"\x00local_debug_helper\x00"
        sections.append((".strtab", 3, 0, strtab_bytes, 0, 0, 1, 0, 0))
        symtab_idx = len(sections)
        sections.append((".symtab", 2, 0, b"\x00" * 48, strtab_idx, 2, 8, 24, 0))

    shstrndx = len(sections)
    shstrtab = bytearray(b"\x00")
    sh_name_offsets: list[int] = []
    for sec in sections:
        if not sec[0]:
            sh_name_offsets.append(0)
        else:
            sh_name_offsets.append(len(shstrtab))
            shstrtab.extend(sec[0].encode("utf-8") + b"\x00")
    shstr_name_off = len(shstrtab)
    shstrtab.extend(b".shstrtab\x00")
    hash_name_off = len(shstrtab)
    shstrtab.extend(b".hash\x00")
    sections.append((".shstrtab", 3, 0, bytes(shstrtab), 0, 0, 1, 0, 0))
    sh_name_offsets.append(shstr_name_off)
    hash_idx = len(sections)
    sections.append((".hash", 5, 0x2, hash_table, 4, 0, 4, 4, 0))
    sh_name_offsets.append(hash_name_off)

    e_phoff = 64
    e_phentsize = 56
    e_phnum = 2  # PT_LOAD, PT_DYNAMIC
    body = bytearray(e_phoff + e_phentsize * e_phnum)
    sec_meta: list[tuple[int, int, int]] = [(0, 0, 0)] * len(sections)

    # Pass 1: lay out all SHF_ALLOC file-backed sections inside PT_LOAD with vaddr == offset.
    for idx, sec in enumerate(sections):
        sh_type, sh_flags, content, align = sec[1], sec[2], sec[3], sec[6]
        if sh_type == 0 or not (sh_flags & 0x2) or sh_type == 8:
            continue
        if align > 1 and len(body) % align:
            body.extend(b"\x00" * (align - (len(body) % align)))
        off = len(body)
        body.extend(content)
        sec_meta[idx] = (off, off, len(content))

    load_filesz = len(body)
    load_memsz = load_filesz

    # Lay out any SHF_ALLOC SHT_NOBITS sections in the PT_LOAD memory tail (delta >= p_filesz).
    for idx, sec in enumerate(sections):
        sh_type, sh_flags, align, nobits_size = sec[1], sec[2], sec[6], sec[8]
        if sh_type != 8 or not (sh_flags & 0x2):
            continue
        if align > 1 and load_memsz % align:
            load_memsz += align - (load_memsz % align)
        sec_meta[idx] = (load_memsz, load_filesz, nobits_size)
        load_memsz += nobits_size

    text_addr, _text_off, text_size = sec_meta[1]
    rodata_addr, _rodata_off, rodata_size = sec_meta[2]
    dynstr_addr, _dynstr_off, dynstr_size = sec_meta[3]
    dynsym_addr, dynsym_off, _dynsym_sz = sec_meta[4]
    dyn_addr, dyn_off, dyn_size = sec_meta[5]

    dynsym = bytearray(b"\x00" * 24)  # Index 0: STN_UNDEF
    for name_off, st_info, v_val, shndx, is_defined in sym_specs:
        if is_defined:
            sym_val = rodata_addr if shndx == 2 else text_addr
            sym_len = min(16, rodata_size if shndx == 2 else text_size)
        else:
            sym_val = 0
            sym_len = 0
        dynsym.extend(struct.pack("<IBBHQQ", name_off, st_info, v_val, shndx, sym_val, sym_len))
    body[dynsym_off : dynsym_off + dynsym_size] = dynsym

    dynamic = bytearray()
    for lib_off in import_offsets:
        dynamic.extend(struct.pack("<QQ", 1, lib_off))  # DT_NEEDED
    dynamic.extend(struct.pack("<QQ", 5, dynstr_addr))  # DT_STRTAB
    dynamic.extend(struct.pack("<QQ", 6, dynsym_addr))  # DT_SYMTAB
    dynamic.extend(struct.pack("<QQ", 10, dynstr_size))  # DT_STRSZ
    dynamic.extend(struct.pack("<QQ", 11, 24))  # DT_SYMENT
    dynamic.extend(struct.pack("<QQ", 4, sec_meta[hash_idx][0]))  # DT_HASH
    dynamic.extend(struct.pack("<QQ", 0, 0))  # DT_NULL
    body[dyn_off : dyn_off + dyn_size] = dynamic

    # Pass 2: lay out non-allocated sections after PT_LOAD file contents.
    for idx, sec in enumerate(sections):
        sh_type, sh_flags, content, nobits_size = sec[1], sec[2], sec[3], sec[8]
        if sh_type == 0 or (sh_flags & 0x2):
            continue
        if sh_type == 8:
            sec_meta[idx] = (0, len(body), nobits_size)
        else:
            off = len(body)
            if idx == symtab_idx:
                symtab_bytes = b"\x00" * 24 + struct.pack(
                    "<IBBHQQ", 1, (0 << 4) | 2, 0, 1, text_addr, min(8, text_size)
                )
                body.extend(symtab_bytes)
                sec_meta[idx] = (0, off, len(symtab_bytes))
            else:
                body.extend(content)
                sec_meta[idx] = (0, off, len(content))

    while len(body) % 8:
        body.append(0)
    e_shoff = len(body)

    sh_headers = bytearray()
    for sec, name_off, (sh_addr, sh_off, sh_size) in zip(sections, sh_name_offsets, sec_meta):
        _name, sh_type, sh_flags, _raw, sh_link, sh_info, align, entsize, _nb = sec
        sh_headers.extend(
            struct.pack(
                "<IIQQQQIIQQ",
                name_off,
                sh_type,
                sh_flags,
                sh_addr,
                sh_off,
                sh_size,
                sh_link,
                sh_info,
                align,
                entsize,
            )
        )

    body.extend(sh_headers)
    body.extend(trailing_overlay)

    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        3,  # ET_DYN
        183,  # EM_AARCH64
        1,  # EV_CURRENT
        0,  # e_entry
        e_phoff,
        e_shoff,
        0,  # e_flags
        64,  # e_ehsize
        e_phentsize,
        e_phnum,
        64,  # e_shentsize
        len(sections),
        shstrndx,
    )
    phdrs = (
        struct.pack(  # PT_LOAD
            "<IIQQQQQQ", 1, 7, 0, 0, 0, load_filesz, load_memsz, 0x1000
        )
        + struct.pack(  # PT_DYNAMIC
            "<IIQQQQQQ", 2, 6, dyn_off, dyn_addr, dyn_addr, dyn_size, dyn_size, 8
        )
    )
    body[0:64] = ehdr
    body[e_phoff : e_phoff + e_phentsize * e_phnum] = phdrs
    return bytes(body)


class _BoundedFakeContext(FakeContext):
    """FakeContext implementing BoundedReadContext for declared & measured cap tests."""

    def __init__(
        self,
        *,
        original_declared: dict[str, int | None] | None = None,
        forced_reasons: dict[str, str] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._original_declared = dict(original_declared or {})
        self._forced_reasons = dict(forced_reasons or {})
        self.bounded_calls: list[tuple[str, int]] = []

    def original_declared_size(self, path: str) -> int | None:
        if path in self._original_declared:
            return self._original_declared[path]
        return self.declared_size(path)

    def read_file_bounded(self, path: str, max_bytes: int) -> tuple[bytes | None, str | None]:
        self.bounded_calls.append((path, max_bytes))
        if path in self._forced_reasons:
            return None, self._forced_reasons[path]
        data = self.read_file(path)
        if data is None:
            return None, "unavailable_context"
        if len(data) > max_bytes:
            return None, "actual_over_cap"
        return data, None


def _struct_entry(
    name: str,
    sha256: str,
    struct_sha256: str,
    *,
    status: str = "ok",
    schema: str = nf._STRUCT_SCHEMA_VERSION,
) -> dict[str, Any]:
    return {
        "name": name,
        "sha256": sha256,
        "struct_sha256": struct_sha256,
        "struct_status": status,
        "struct_schema": schema,
    }


def _manifest_row(
    sample: str,
    *,
    cases: tuple[str, ...] = (),
    sign: object = None,
    native: object = None,
    builds: object = None,
    configs: object = None,
    iocs: object = None,
    repack_verdict: object = "unknown",
    record_state: str = "active",
) -> dict[str, Any]:
    return {
        "sample_sha256": _sample(sample),
        "sample_sha256_synthetic": False,
        "tool_version": "2.2.1",
        "ruleset_digest": "rules",
        "evidence_surface": "static",
        "case_ids": list(cases),
        "record_state": record_state,
        "sign_sha256": sign,
        "native_lib_hashes": [] if native is None else native,
        "build_environments": [] if builds is None else builds,
        "remote_config_objects": [] if configs is None else configs,
        "key_iocs": [] if iocs is None else iocs,
        "finding_ids": [],
        "case_ioc_scope_indexed": True,
        "relation_index_version": corpus.RELATION_INDEX_VERSION,
        "relation_status": "qualified_candidates",
        "visibility": {},
        "repack_identity_verdict": repack_verdict,
    }


# ---------------------------------------------------------------------------
# 1. Bounded archive reads & 64 MiB declared/measured limits
# ---------------------------------------------------------------------------


def test_bounded_context_enforces_64mib_declared_missing_and_measured_limits() -> None:
    over_declared = "lib/arm64-v8a/libover_declared.so"
    missing_decl = "lib/arm64-v8a/libmissing_decl.so"
    over_measured = "lib/arm64-v8a/libover_measured.so"
    ok_lib = "lib/arm64-v8a/libok.so"
    ok_bytes = _build_synthetic_elf64(
        symbols=[("Java_com_acme_Vault_sign", "global", "func", "default", True)],
        imports=["libc.so"],
    )

    ctx = _BoundedFakeContext(
        files={
            over_declared: ok_bytes,
            missing_decl: ok_bytes,
            over_measured: ok_bytes,
            ok_lib: ok_bytes,
        },
        native_libs=[over_declared, missing_decl, over_measured, ok_lib],
        original_declared={
            over_declared: 64 * 1024 * 1024 + 1,
            missing_decl: None,
            over_measured: len(ok_bytes),
            ok_lib: len(ok_bytes),
        },
        forced_reasons={over_measured: "actual_over_cap"},
    )

    hashes = NativeFingerprintAnalyzer().analyze(ctx).meta["native_lib_hashes"]

    called_paths = {path for path, _cap in ctx.bounded_calls}
    assert over_declared not in called_paths
    assert missing_decl not in called_paths
    assert (over_measured, 64 * 1024 * 1024) in ctx.bounded_calls
    assert (ok_lib, 64 * 1024 * 1024) in ctx.bounded_calls
    assert [row["name"] for row in hashes] == ["libok.so"]
    assert hashes[0]["sha256"] == _sha(ok_bytes)


def _build_synthetic_elf32(
    *,
    symbols: list[tuple[str, str, str, str, bool]] | None = None,
    imports: list[str] | None = None,
) -> bytes:
    """Build a minimal spec-compliant ELF32 little-endian ARM shared object."""
    bind_map = {"local": 0, "global": 1, "weak": 2}
    type_map = {"notype": 0, "object": 1, "func": 2, "ifunc": 10}
    vis_map = {"default": 0, "internal": 1, "hidden": 2, "protected": 3}

    dynstr = bytearray(b"\x00")
    dynstr_offsets: dict[str, int] = {}

    def _add_dynstr(text: str) -> int:
        if text not in dynstr_offsets:
            dynstr_offsets[text] = len(dynstr)
            dynstr.extend(text.encode("utf-8") + b"\x00")
        return dynstr_offsets[text]

    ordered_syms = sorted(
        list(symbols or []),
        key=lambda row: 0 if row[1] == "local" else 1,
    )
    sym_specs: list[tuple[int, int, int, int, int]] = []
    local_count = 1
    for name, bind, sym_type, vis, defined in ordered_syms:
        name_off = _add_dynstr(name)
        b_val = bind_map[bind]
        if b_val == 0:
            local_count += 1
        t_val = type_map[sym_type]
        v_val = vis_map[vis]
        shndx = (2 if sym_type == "object" else 1) if defined else 0
        sym_specs.append((name_off, (b_val << 4) | (t_val & 0xF), v_val, shndx, int(defined)))

    import_offsets = [_add_dynstr(lib) for lib in imports or []]
    dynsym_count = 1 + len(sym_specs)
    dynsym_size = dynsym_count * 16
    # One SysV bucket holds every non-null symbol in dynsym order.
    bucket = 1 if sym_specs else 0
    chains = [0]
    if sym_specs:
        chains.extend(range(2, dynsym_count))
        chains.append(0)
    sysv_hash = struct.pack(f"<{3 + dynsym_count}I", 1, dynsym_count, bucket, *chains)
    # DT_NEEDED entries + DT_HASH/DT_STRTAB/DT_SYMTAB/DT_STRSZ/DT_SYMENT + DT_NULL
    dynamic_size = (len(import_offsets) + 6) * 8

    sections: list[tuple[str, int, int, bytes, int, int, int, int]] = [
        ("", 0, 0, b"", 0, 0, 0, 0),
        (".text", 1, 0x6, b"\x1e\xff\x2f\xe1" * 4, 0, 0, 4, 0),
        (".rodata", 1, 0x2, b"elf32-rodata\x00", 0, 0, 4, 0),
        (".dynstr", 3, 0x2, bytes(dynstr), 0, 0, 1, 0),
        (".dynsym", 11, 0x2, b"\x00" * dynsym_size, 3, local_count, 4, 16),
        (".dynamic", 6, 0x3, b"\x00" * dynamic_size, 3, 0, 4, 8),
    ]
    shstrndx = len(sections)
    shstrtab = bytearray(b"\x00")
    sh_name_offsets: list[int] = []
    for sec in sections:
        if not sec[0]:
            sh_name_offsets.append(0)
        else:
            sh_name_offsets.append(len(shstrtab))
            shstrtab.extend(sec[0].encode("utf-8") + b"\x00")
    shstr_name_off = len(shstrtab)
    shstrtab.extend(b".shstrtab\x00")
    hash_name_off = len(shstrtab)
    shstrtab.extend(b".hash\x00")
    sections.append((".shstrtab", 3, 0, bytes(shstrtab), 0, 0, 1, 0))
    sh_name_offsets.append(shstr_name_off)
    hash_idx = len(sections)
    sections.append((".hash", 5, 0x2, sysv_hash, 4, 0, 4, 4))
    sh_name_offsets.append(hash_name_off)

    e_phoff = 52
    e_phentsize = 32
    e_phnum = 2  # PT_LOAD, PT_DYNAMIC
    body = bytearray(e_phoff + e_phentsize * e_phnum)
    sec_meta: list[tuple[int, int, int]] = [(0, 0, 0)] * len(sections)

    # Pass 1: lay out all SHF_ALLOC file-backed sections inside PT_LOAD with vaddr == offset.
    for idx, sec in enumerate(sections):
        sh_type, sh_flags, content, align = sec[1], sec[2], sec[3], sec[6]
        if sh_type == 0 or not (sh_flags & 0x2):
            continue
        if align > 1 and len(body) % align:
            body.extend(b"\x00" * (align - (len(body) % align)))
        off = len(body)
        body.extend(content)
        sec_meta[idx] = (off, off, len(content))

    load_filesz = len(body)
    load_memsz = load_filesz

    text_addr, _text_off, text_size = sec_meta[1]
    rodata_addr, _rodata_off, rodata_size = sec_meta[2]
    dynstr_addr, _dynstr_off, dynstr_size = sec_meta[3]
    dynsym_addr, dynsym_off, _dynsym_sz = sec_meta[4]
    dyn_addr, dyn_off, dyn_size = sec_meta[5]

    dynsym = bytearray(b"\x00" * 16)  # Index 0: STN_UNDEF
    for name_off, st_info, v_val, shndx, is_defined in sym_specs:
        if is_defined:
            sym_val = rodata_addr if shndx == 2 else text_addr
            sym_len = min(16, rodata_size if shndx == 2 else text_size)
        else:
            sym_val = 0
            sym_len = 0
        dynsym.extend(struct.pack("<IIIBBH", name_off, sym_val, sym_len, st_info, v_val, shndx))
    body[dynsym_off : dynsym_off + dynsym_size] = dynsym

    dynamic = bytearray()
    for lib_off in import_offsets:
        dynamic.extend(struct.pack("<II", 1, lib_off))  # DT_NEEDED
    hash_addr, _, _ = sec_meta[hash_idx]
    dynamic.extend(struct.pack("<II", 4, hash_addr))  # DT_HASH
    dynamic.extend(struct.pack("<II", 5, dynstr_addr))  # DT_STRTAB
    dynamic.extend(struct.pack("<II", 6, dynsym_addr))  # DT_SYMTAB
    dynamic.extend(struct.pack("<II", 10, dynstr_size))  # DT_STRSZ
    dynamic.extend(struct.pack("<II", 11, 16))  # DT_SYMENT
    dynamic.extend(struct.pack("<II", 0, 0))  # DT_NULL
    body[dyn_off : dyn_off + dyn_size] = dynamic

    # Pass 2: lay out non-allocated sections after PT_LOAD file contents.
    for idx, sec in enumerate(sections):
        sh_type, sh_flags, content = sec[1], sec[2], sec[3]
        if sh_type == 0 or (sh_flags & 0x2):
            continue
        off = len(body)
        body.extend(content)
        sec_meta[idx] = (0, off, len(content))

    while len(body) % 4:
        body.append(0)
    e_shoff = len(body)

    for sec, name_off, (sh_addr, sh_off, sh_size) in zip(sections, sh_name_offsets, sec_meta):
        _name, sh_type, sh_flags, _raw, sh_link, sh_info, align, entsize = sec
        body.extend(
            struct.pack(
                "<IIIIIIIIII",
                name_off,
                sh_type,
                sh_flags,
                sh_addr,
                sh_off,
                sh_size,
                sh_link,
                sh_info,
                align,
                entsize,
            )
        )

    e_ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
    body[0:52] = struct.pack(
        "<16sHHIIIIIHHHHHH",
        e_ident,
        3,  # ET_DYN
        40,  # EM_ARM
        1,  # EV_CURRENT
        0,
        e_phoff,
        e_shoff,
        0,
        52,
        e_phentsize,
        e_phnum,
        40,
        len(sections),
        shstrndx,
    )
    body[e_phoff : e_phoff + e_phentsize * e_phnum] = (
        struct.pack(  # PT_LOAD
            "<IIIIIIII", 1, 0, 0, 0, load_filesz, load_memsz, 7, 0x1000
        )
        + struct.pack(  # PT_DYNAMIC
            "<IIIIIIII", 2, dyn_off, dyn_addr, dyn_addr, dyn_size, dyn_size, 6, 4
        )
    )
    return bytes(body)


def _elf64_section_table(data: bytes) -> tuple[int, int, list[dict[str, int]]]:
    """Parse ELF64 little-endian section headers for targeted mutation tests."""
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    assert e_shentsize == 64
    rows: list[dict[str, int]] = []
    for idx in range(e_shnum):
        hdr_off = e_shoff + idx * e_shentsize
        sh = struct.unpack_from("<IIQQQQIIQQ", data, hdr_off)
        rows.append({
            "index": idx,
            "hdr_off": hdr_off,
            "sh_name": sh[0],
            "sh_type": sh[1],
            "sh_flags": sh[2],
            "sh_offset": sh[4],
            "sh_size": sh[5],
            "sh_link": sh[6],
            "sh_entsize": sh[9],
        })
    return e_shoff, e_shstrndx, rows


def test_real_production_apk_context_bounded_reader_enforces_low_cap_on_normal_archive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise real ApkContext.read_file_bounded + _bounded_extract_file_based_on_header_info."""
    ok_path = "lib/arm64-v8a/libok.so"
    over_cap_path = "lib/arm64-v8a/libover_cap.so"
    ok_bytes = _build_synthetic_elf64(
        symbols=[("Java_com_acme_Vault_sign", "global", "func", "default", True)],
        imports=["libc.so"],
    )
    larger_bytes = _build_synthetic_elf64(
        symbols=[("Java_com_acme_Vault_verify", "global", "func", "default", True)],
        imports=["libc.so"],
        rodata_payload=bytes((i * 37) % 251 + 1 for i in range(4096)) + b"\x00",
    )
    cap = len(ok_bytes) + 128
    assert len(ok_bytes) <= cap < len(larger_bytes)
    monkeypatch.setattr(nf, "_MAX_LIB_BYTES", cap)

    apk_path = tmp_path / "bounded.apk"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(over_cap_path, larger_bytes)
        zf.writestr(ok_path, ok_bytes)

    zip_bytes = apk_path.read_bytes()
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        infos = {info.filename: info for info in zf.infolist()}

    class _RealZipApkAdapter:
        def __init__(self) -> None:
            self.get_file_calls: list[str] = []

        def get_files(self) -> list[str]:
            return list(infos.keys())

        def get_file(self, path: str) -> bytes:
            self.get_file_calls.append(path)
            info = infos[path]
            fname_len, extra_len = struct.unpack_from("<HH", zip_bytes, info.header_offset + 26)
            local_hdr = {
                "file_name_length": fname_len,
                "extra_field_length": extra_len,
                "compression_method": info.compress_type,
                "compressed_size": info.compress_size,
                "uncompressed_size": info.file_size,
            }
            cd_hdr = {
                "filename": path,
                "compressed_size": info.compress_size,
                "uncompressed_size": info.file_size,
                "relative_offset_of_local_file_header": info.header_offset,
            }
            extracted, _indicator = _bounded_extract_file_based_on_header_info(
                io.BytesIO(zip_bytes), local_hdr, cd_hdr
            )
            return extracted

    adapter = _RealZipApkAdapter()
    ctx = ApkContext(
        apk=adapter,
        dex_objs=[],
        config=AnalysisConfig(online=False),
        apk_path=str(apk_path),
    )
    assert isinstance(ctx, BoundedReadContext)

    zlib_module = importlib.import_module("zlib")
    real_decompressobj = zlib_module.decompressobj
    max_lengths: list[int] = []

    class _ObservedDecompressor:
        def __init__(self, *args, **kwargs) -> None:
            self._real = real_decompressobj(*args, **kwargs)

        def decompress(self, data: bytes, max_length: int = 0) -> bytes:
            max_lengths.append(max_length)
            return self._real.decompress(data, max_length)

        def __getattr__(self, name: str):
            return getattr(self._real, name)

    with monkeypatch.context() as patch:
        patch.setattr(zlib_module, "decompressobj", _ObservedDecompressor)
        hashes = NativeFingerprintAnalyzer().analyze(ctx).meta["native_lib_hashes"]

    assert max_lengths
    assert all(0 < max_length <= cap + 1 for max_length in max_lengths)
    assert over_cap_path not in adapter.get_file_calls
    assert ok_path in adapter.get_file_calls
    assert ctx._serial_resource_bytes == len(ok_bytes)
    assert ctx.read_file_bounded(over_cap_path, cap) == (None, "declared_over_cap")
    # Caller-local member cap must not pollute the global file_read_ledger.
    assert ctx.file_read_ledger.failure_reasons == {}
    assert [row["name"] for row in hashes] == ["libok.so"]
    assert hashes[0]["sha256"] == _sha(ok_bytes)
    assert hashes[0]["size"] == len(ok_bytes)
    assert hashes[0]["struct_schema"] == nf._STRUCT_SCHEMA_VERSION


def test_attempted_so_reads_and_scanned_paths_are_bounded_independently_of_unique_outputs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    elf_bytes = _build_synthetic_elf64(
        symbols=[("Java_com_acme_Vault_sign", "global", "func", "default", True)],
        imports=["libc.so"],
    )

    # 1. Duplicate .so flood: unique output count stays at 1, attempted reads still stop at cap.
    dup_total = nf._MAX_ATTEMPTED_READS + 25
    dup_paths = [f"lib/arm64-v8a/libdup_{i:03d}.so" for i in range(dup_total)]
    dup_ctx = _BoundedFakeContext(
        files={p: elf_bytes for p in dup_paths},
        native_libs=dup_paths,
    )
    dup_hashes = NativeFingerprintAnalyzer().analyze(dup_ctx).meta["native_lib_hashes"]
    assert len(dup_hashes) == 1
    assert len(dup_ctx.bounded_calls) == nf._MAX_ATTEMPTED_READS

    # 2. Failing .so flood with unknown failed work conservatively charges full per-call cap
    #    (never the ZIP declaration), stopping at the aggregate byte budget.
    fail_paths = [f"lib/arm64-v8a/libfail_{i:03d}.so" for i in range(dup_total)]
    fail_ctx = _BoundedFakeContext(
        files={p: elf_bytes for p in fail_paths},
        native_libs=fail_paths,
        forced_reasons={p: "read_failure" for p in fail_paths},
    )
    fail_hashes = NativeFingerprintAnalyzer().analyze(fail_ctx).meta["native_lib_hashes"]
    assert fail_hashes == []
    assert len(fail_ctx.bounded_calls) == nf._MAX_TOTAL_READ_BYTES // nf._MAX_LIB_BYTES

    # 3. Declared-oversize path flood: stops at _MAX_SCANNED_SO_PATHS without reaching later entries.
    oversize_paths = [
        f"lib/a/libbig_{i:04d}.so" for i in range(nf._MAX_SCANNED_SO_PATHS)
    ]
    trailing_ok = "lib/z/libafter_cap.so"
    flood_ctx = _BoundedFakeContext(
        files={**{p: elf_bytes for p in oversize_paths}, trailing_ok: elf_bytes},
        native_libs=[*oversize_paths, trailing_ok],
        original_declared={
            **{p: nf._MAX_LIB_BYTES + 1 for p in oversize_paths},
            trailing_ok: len(elf_bytes),
        },
    )
    flood_hashes = NativeFingerprintAnalyzer().analyze(flood_ctx).meta["native_lib_hashes"]
    assert flood_hashes == []
    assert flood_ctx.bounded_calls == []

    # 4. Aggregate byte budget caps total read work across multiple distinct .so entries.
    monkeypatch.setattr(nf, "_MAX_LIB_BYTES", 2048)
    monkeypatch.setattr(nf, "_MAX_TOTAL_READ_BYTES", 3072)
    blobs = {
        f"lib/arm64-v8a/libchunk_{i}.so": (b"\x7fELF" + bytes([i]) * 1020)
        for i in range(5)
    }
    budget_ctx = _BoundedFakeContext(files=blobs, native_libs=list(blobs))
    budget_hashes = NativeFingerprintAnalyzer().analyze(budget_ctx).meta["native_lib_hashes"]
    assert len(budget_ctx.bounded_calls) == 3
    assert len(budget_hashes) == 3


def test_failed_extraction_charges_full_per_call_cap_not_zip_declaration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Failed reads with unknown work conservatively charge per-call cap, never ZIP declarations."""
    monkeypatch.setattr(nf, "_MAX_LIB_BYTES", 1024)
    monkeypatch.setattr(nf, "_MAX_TOTAL_READ_BYTES", 2560)

    tiny_blob = b"\x7fELF" + b"a" * 12
    fail_paths = [f"lib/arm64-v8a/libfail_{i}.so" for i in range(5)]

    class _RaisingBoundedContext(_BoundedFakeContext):
        def __init__(self, *, raise_paths: set[str], **kwargs: Any) -> None:
            super().__init__(**kwargs)
            self._raise_paths = raise_paths

        def read_file_bounded(self, path: str, max_bytes: int) -> tuple[bytes | None, str | None]:
            if path in self._raise_paths:
                self.bounded_calls.append((path, max_bytes))
                raise RuntimeError("simulated decode failure")
            return super().read_file_bounded(path, max_bytes)

    ctx = _RaisingBoundedContext(
        files={p: tiny_blob for p in fail_paths},
        native_libs=fail_paths,
        original_declared={p: 16 for p in fail_paths},
        forced_reasons={fail_paths[0]: "read_failure", fail_paths[2]: "corrupt_stream"},
        raise_paths={fail_paths[1]},
    )

    hashes = NativeFingerprintAnalyzer().analyze(ctx).meta["native_lib_hashes"]
    assert hashes == []
    assert ctx.bounded_calls == [
        (fail_paths[0], 1024),
        (fail_paths[1], 1024),
        (fail_paths[2], 512),
    ]
    assert sum(cap for _path, cap in ctx.bounded_calls) == 2560

    # A complete read charges its measured length, which must match the member declaration.
    measured_blob = b"\x7fELF" + b"m" * 996  # 1000 bytes
    ok_paths = [f"lib/arm64-v8a/libok_{i}.so" for i in range(4)]
    payloads = {p: measured_blob + bytes([i]) for i, p in enumerate(ok_paths)}
    mismatch_ctx = _BoundedFakeContext(
        files=payloads, native_libs=ok_paths, original_declared={p: 16 for p in ok_paths},
    )
    assert NativeFingerprintAnalyzer().analyze(mismatch_ctx).meta["native_lib_hashes"] == []
    ok_ctx = _BoundedFakeContext(
        files=payloads, native_libs=ok_paths, original_declared={p: len(v) for p, v in payloads.items()},
    )
    ok_hashes = NativeFingerprintAnalyzer().analyze(ok_ctx).meta["native_lib_hashes"]
    assert ok_ctx.bounded_calls == [
        (ok_paths[0], 1024),
        (ok_paths[1], 1024),
    ]
    assert len(ok_hashes) == 2

    # Legacy context with read_file_bounded (without original_declared_size / BoundedReadContext)
    # also charges full per-call cap on failures, never the smaller declared_size.
    class _FailingBoundCapableLegacyContext(FakeContext):
        def __init__(self, **kwargs: Any) -> None:
            super().__init__(**kwargs)
            self.bounded_calls: list[tuple[str, int]] = []

        def read_file_bounded(
            self, path: str, max_bytes: int
        ) -> tuple[bytes | None, str | None]:
            self.bounded_calls.append((path, max_bytes))
            if path.endswith("_1.so"):
                raise OSError("simulated read error")
            return None, "read_failure"

    legacy_paths = [f"lib/arm64-v8a/liblegacy_{i}.so" for i in range(5)]
    legacy_ctx = _FailingBoundCapableLegacyContext(
        files={p: tiny_blob for p in legacy_paths},
        native_libs=legacy_paths,
        declared_sizes={p: 16 for p in legacy_paths},
    )
    assert not isinstance(legacy_ctx, BoundedReadContext)
    assert not hasattr(legacy_ctx, "original_declared_size")
    legacy_hashes = NativeFingerprintAnalyzer().analyze(legacy_ctx).meta["native_lib_hashes"]
    assert legacy_hashes == []
    assert legacy_ctx.bounded_calls == [
        (legacy_paths[0], 1024),
        (legacy_paths[1], 1024),
        (legacy_paths[2], 512),
    ]
    assert sum(cap for _path, cap in legacy_ctx.bounded_calls) == 2560

    # Truly unbounded-only legacy context (read_file only, no read_file_bounded) is refused
    # before any extraction and emits no hash.
    class _UnboundedOnlyLegacyContext(FakeContext):
        def __init__(self, **kwargs: Any) -> None:
            super().__init__(**kwargs)
            self.read_calls: list[str] = []

        def read_file(self, path: str) -> bytes | None:
            self.read_calls.append(path)
            return super().read_file(path)

    unbounded_ctx = _UnboundedOnlyLegacyContext(
        files={p: tiny_blob for p in legacy_paths},
        native_libs=legacy_paths,
        declared_sizes={p: 16 for p in legacy_paths},
    )
    assert not isinstance(unbounded_ctx, BoundedReadContext)
    assert not hasattr(unbounded_ctx, "read_file_bounded")
    assert not hasattr(unbounded_ctx, "original_declared_size")
    unbounded_hashes = (
        NativeFingerprintAnalyzer().analyze(unbounded_ctx).meta["native_lib_hashes"]
    )
    assert unbounded_hashes == []
    assert unbounded_ctx.read_calls == []


def test_prevalidation_rejects_invalid_and_unterminated_string_refs_before_pyelftools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pytest.importorskip("elftools")

    real_load = nf._load_elftools
    loaded = real_load()
    assert loaded is not None
    real_elf_cls, symtab_cls, dynamic_cls, elf_error_cls = loaded
    elf_file_calls = 0

    def _spy_elf_cls(*args: Any, **kwargs: Any) -> Any:
        nonlocal elf_file_calls
        elf_file_calls += 1
        return real_elf_cls(*args, **kwargs)

    monkeypatch.setattr(
        nf,
        "_load_elftools",
        lambda: (_spy_elf_cls, symtab_cls, dynamic_cls, elf_error_cls),
    )

    base = _build_synthetic_elf64(
        symbols=[
            ("Java_com_acme_Vault_sign", "global", "func", "default", True),
            ("local_ignored_fn", "local", "func", "default", True),
        ],
        imports=["libc.so"],
        trailing_overlay=b"\x00" * 64,
    )
    _shoff, shstrndx, secs = _elf64_section_table(base)
    shstr = secs[shstrndx]
    dynstr = secs[3]
    dynsym = secs[4]
    dynamic = secs[5]

    crafted_cases: list[bytes] = []

    # 1. Section name out of bounds of .shstrtab
    sec_oob = bytearray(base)
    struct.pack_into("<I", sec_oob, secs[1]["hdr_off"], shstr["sh_size"])
    crafted_cases.append(bytes(sec_oob))

    # 2. Section name missing NUL terminator inside declared .shstrtab (NUL exists only after table)
    sec_unterm = bytearray(base)
    for pos in range(shstr["sh_offset"], shstr["sh_offset"] + shstr["sh_size"]):
        if sec_unterm[pos] == 0:
            sec_unterm[pos] = ord("x")
    crafted_cases.append(bytes(sec_unterm))

    # 3. Section name exceeds short terminator bound
    crafted_cases.append(
        _build_synthetic_elf64(
            symbols=[("Java_com_acme_Vault_sign", "global", "func", "default", True)],
            imports=["libc.so"],
            extra_sections=[(".sec_" + "a" * (nf._MAX_SECTION_CSTRING_BYTES + 16), 1, 0x2, b"x")],
        )
    )

    # 4. Dynamic import (DT_NEEDED) offset out of bounds of linked .dynstr
    dyn_oob = bytearray(base)
    struct.pack_into("<Q", dyn_oob, dynamic["sh_offset"] + 8, dynstr["sh_size"])
    crafted_cases.append(bytes(dyn_oob))

    # 5. Dynamic import missing NUL inside declared .dynstr (even though .dynsym NUL bytes follow)
    import_only = bytearray(
        _build_synthetic_elf64(symbols=[], imports=["libc.so"], trailing_overlay=b"\x00" * 32)
    )
    _io_shoff, _io_shstrndx, io_secs = _elf64_section_table(bytes(import_only))
    io_dynstr = io_secs[3]
    for pos in range(io_dynstr["sh_offset"] + 1, io_dynstr["sh_offset"] + io_dynstr["sh_size"]):
        if import_only[pos] == 0:
            import_only[pos] = ord("q")
    crafted_cases.append(bytes(import_only))

    # 6. Dynamic import exceeds short terminator bound
    crafted_cases.append(
        _build_synthetic_elf64(
            symbols=[("Java_com_acme_Vault_sign", "global", "func", "default", True)],
            imports=["lib" + "b" * (nf._MAX_DYNAMIC_CSTRING_BYTES + 16) + ".so"],
        )
    )

    # 7. Non-DT_NEEDED dynamic string tag (DT_SONAME=14) out of bounds of .dynstr
    soname_oob = bytearray(base)
    struct.pack_into("<QQ", soname_oob, dynamic["sh_offset"], 14, dynstr["sh_size"])
    crafted_cases.append(bytes(soname_oob))

    # 8. Non-empty .dynamic missing DT_NULL terminator
    no_dt_null = bytearray(base)
    struct.pack_into("<QQ", no_dt_null, dynamic["sh_offset"] + dynamic["sh_size"] - 16, 1, 0)
    crafted_cases.append(bytes(no_dt_null))

    # 9. Dynamic symbol st_name out of bounds (on an ignored STB_LOCAL symbol!)
    sym_oob = bytearray(base)
    struct.pack_into("<I", sym_oob, dynsym["sh_offset"] + 24, dynstr["sh_size"])
    crafted_cases.append(bytes(sym_oob))

    # 10. Dynamic symbol missing NUL inside declared .dynstr (on an ignored STB_LOCAL symbol!)
    local_only = bytearray(
        _build_synthetic_elf64(
            symbols=[("local_ignored_fn", "local", "func", "default", True)],
            imports=[],
            trailing_overlay=b"\x00" * 32,
        )
    )
    _lo_shoff, _lo_shstrndx, lo_secs = _elf64_section_table(bytes(local_only))
    lo_dynstr = lo_secs[3]
    for pos in range(lo_dynstr["sh_offset"] + 1, lo_dynstr["sh_offset"] + lo_dynstr["sh_size"]):
        if local_only[pos] == 0:
            local_only[pos] = ord("r")
    crafted_cases.append(bytes(local_only))

    # 11. Dynamic symbol exceeds short terminator bound (even on ignored STB_LOCAL symbol)
    crafted_cases.append(
        _build_synthetic_elf64(
            symbols=[
                ("Java_com_acme_Vault_sign", "global", "func", "default", True),
                ("local_" + "z" * (nf._MAX_SYMBOL_CSTRING_BYTES + 16), "local", "func", "default", True),
            ],
            imports=["libc.so"],
        )
    )

    # 12. Cyclic sh_link chain
    cyclic = bytearray(base)
    struct.pack_into("<I", cyclic, secs[1]["hdr_off"] + 40, 2)
    struct.pack_into("<I", cyclic, secs[2]["hdr_off"] + 40, 1)
    crafted_cases.append(bytes(cyclic))

    for crafted in crafted_cases:
        assert compute_elf_struct_fingerprint(crafted) == (None, "malformed")

    assert elf_file_calls == 0


@pytest.mark.parametrize("unassessed", [True, {"sha256": "unassessed", "name": "libshared.so"}])
def test_unassessable_native_report_rows_preserve_alias_holdout(unassessed: object) -> None:
    native = _struct_entry("libcase.so", _BYTE_A, _STRUCT_1)
    cert = _sample("independent signing when native aliases are unassessable")
    submitted = _manifest_row("unassessable row", native=[native, unassessed], sign=cert)
    measured = corpus.manifest_entry({"meta": submitted})
    assert measured["native_alias_coverage"] == "incomplete"
    assert [item["sha256"] for item in measured["native_lib_hashes"]] == [_BYTE_A]
    peer = _manifest_row("valid peer", native=[native], sign=cert)
    ranked = _rank_measured_fixture([measured, peer], limit=None)
    (pair,) = ranked["candidates"]
    assert ranked["candidate_generation"]["status"] == "partial"
    assert [item["family"] for item in pair["supporting_evidence"]] == ["signing"]
    assert pair["excluded_evidence"][0]["value"] == _BYTE_A


def test_truncated_native_inventory_cannot_consume_signing_pair_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(linkage, "_MAX_SAMPLE_EXACT_NATIVE", 2)
    monkeypatch.setattr(linkage, "_MAX_CANDIDATE_PAIRS", 1)
    shared = {"name": "libcase.so", "sha256": _sample("shared capped digest")}
    noisy = [{"name": "libextra.so", "sha256": _sample(f"extra {i}")} for i in range(3)]
    cert = _sample("signing-only pair outside native budget")
    rows = [
        _manifest_row("truncated native inventory", native=[shared, *noisy]),
        _manifest_row("native-only left", native=[shared]),
        _manifest_row("native-only right", native=[shared]),
        _manifest_row("signed left", sign=cert),
        _manifest_row("signed right", sign=cert),
    ]
    for inventory_cap in (2, 8):
        monkeypatch.setattr(linkage, "_MAX_SAMPLE_EXACT_NATIVE", inventory_cap)
        monkeypatch.setattr(linkage, "_MAX_EXACT_NATIVE_SCORE_WORK", 0)
        ranked = _rank_measured_fixture(rows, limit=None)
        assert ranked["candidate_generation"]["status"] == "partial"
        (candidate,) = ranked["candidates"]
        assert [row["family"] for row in candidate["supporting_evidence"]] == ["signing"]


def test_native_sample_and_pair_work_budgets_preserve_signing(monkeypatch: pytest.MonkeyPatch) -> None:
    cert = _sample("independent signing for exact budget")
    central = "1" * 64
    native = [{"name": "libcase.so", "sha256": _sample(f"library {i}")} for i in range(8)]
    revisions = [
        {**_manifest_row("multi revision", sign=cert, native=[row]),
         "sample_sha256": central, "tool_version": str(i)}
        for i, row in enumerate(native)
    ]
    peers = [
        {**_manifest_row("signed peer", sign=cert, native=native[:2]),
         "sample_sha256": str(i) * 64}
        for i in range(2, 5)
    ]
    monkeypatch.setattr(linkage, "_MAX_SAMPLE_EXACT_NATIVE", 4)
    features = _collapse_measured_fixture([*revisions, *peers])
    retained = next(sample for sample in features if sample.sample_sha256 == central)
    assert not retained.native_sha256 and not retained.weak_native
    assert retained.native_observations_truncated is True
    capped = _rank_measured_fixture([*revisions, *peers], limit=None)
    assert capped["candidate_generation"]["status"] == "partial"
    assert len(capped["candidates"]) == 6
    assert all({item["family"] for item in row["supporting_evidence"]} == {"signing"} for row in capped["candidates"])
    monkeypatch.setattr(linkage, "_MAX_SAMPLE_EXACT_NATIVE", 9)
    monkeypatch.setattr(linkage, "_MAX_EXACT_NATIVE_SCORE_WORK", 90)
    ranked = _rank_measured_fixture([*revisions, *peers], limit=None)
    assert ranked["candidate_generation"]["status"] == "partial"
    assert len(ranked["candidates"]) == 6
    support = [
        {item["family"] for item in pair["supporting_evidence"]}
        for pair in ranked["candidates"]
    ]
    assert sum("native" in families for families in support) == 1
    assert all("signing" in families for families in support)


def test_reused_truncated_fit_never_restores_exact_native_weight(monkeypatch: pytest.MonkeyPatch) -> None:
    cert = _sample("truncated fit signing")
    native = {"name": "libcase.so", "sha256": _BYTE_A}
    rows = [_manifest_row(label, sign=cert, native=[native]) for label in ("fit left", "fit right")]
    more = _manifest_row("fit overflow", native=[{"name": "x" * 512, "sha256": _BYTE_B}])
    monkeypatch.setattr(linkage, "_MAX_EXACT_NATIVE_INPUT", 150)
    fitted = linkage.fit_linkage_preprocessing_context([*rows, more])
    assert fitted.native_exact_fit_truncated is True
    ranked = _rank_measured_fixture(rows, limit=None, preprocessing_context=fitted)
    (pair,) = ranked["candidates"]
    assert ranked["candidate_generation"]["status"] == "partial"
    assert [item["family"] for item in pair["supporting_evidence"]] == ["signing"]
    assert pair["excluded_evidence"][0]["value"] == _BYTE_A
    assert pair["excluded_evidence"][0]["weight"] == 0


def test_linkage_stops_consuming_envelopes_at_the_lookahead(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(linkage, "_MAX_NATIVE_ENVELOPES", 2)
    cert = _sample("bounded envelope signing")
    advanced = 0

    def rows():
        nonlocal advanced
        for label in ["one envelope", "second envelope", "lookahead only"]:
            advanced += 1
            yield _manifest_row(label, sign=cert)
        pytest.fail("production ranking advanced beyond the single cap lookahead")

    result = _rank_measured_fixture(rows(), limit=None)
    assert advanced == 3
    assert result["candidate_generation"]["status"] == "partial"
    (pair,) = result["candidates"]
    assert any(item["family"] == "signing" for item in pair["supporting_evidence"])
    assert pair["review_priority_score"] > 0


def test_gnu_hash_android_library_keeps_exact_bytes_and_partial_coverage() -> None:
    pytest.importorskip("elftools")
    data = bytearray(_build_synthetic_elf64(
        symbols=[(f"Java_com_demo_Test_fn{i}", "global", "func", "default", True) for i in range(6)],
        imports=["libc.so"],
    ))
    program_table = struct.unpack_from("<Q", data, 32)[0]
    dynamic_offset = struct.unpack_from("<Q", data, program_table + 56 + 8)[0]
    hash_tag_offset = dynamic_offset + 5 * 16
    tag, offset = struct.unpack_from("<QQ", data, hash_tag_offset)
    assert tag == 4
    struct.pack_into("<Q", data, hash_tag_offset, 0x6FFFFEF5)  # DT_GNU_HASH
    # The fixture's load segment maps offset == address. Install a small
    # GNU hash table header; the current parser deliberately leaves it unassessed.
    struct.pack_into("<IIIIQ", data, offset, 1, 1, 1, 5, 0)
    elf = bytes(data)
    path = "lib/arm64-v8a/libgnu.so"
    native = NativeFingerprintAnalyzer().analyze(_BoundedFakeContext(files={path: elf}, native_libs=[path]))
    (library,) = native.meta["native_lib_hashes"]
    assert library["sha256"] == _sha(elf)
    assert library["struct_status"] == "unavailable"
    projected = corpus.manifest_entry({"meta": {**_manifest_row("GNU archive"), **native.meta}})
    assert projected["native_structure_unavailable"] is True
    same = _manifest_row("GNU exact match", native=[{"name": "libgnu.so", "sha256": _sha(elf)}])
    result = _rank_measured_fixture([projected, same], limit=None)
    assert result["candidate_generation"]["status"] == "partial"
    (pair,) = result["candidates"]
    assert [match["kind"] for item in pair["supporting_evidence"] for match in item["matches"]] == ["sha256"]


def test_archive_shares_structure_work_budget_without_losing_exact_digests(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("elftools")
    data = _build_synthetic_elf64(
        symbols=[("Java_com_demo_Test_run", "global", "func", "default", True)], imports=["libc.so"],
    )
    meter = nf._ElfWork(1_000_000)
    token = nf._elf_work.set(meter)
    try:
        assert compute_elf_struct_fingerprint(data)[1] == "ok"
    finally:
        nf._elf_work.reset(token)
    charge = 1_000_000 - meter.remaining
    assert charge > 0
    monkeypatch.setattr(nf, "_MAX_APK_ELF_WORK", charge)
    files = {
        "lib/arm64-v8a/liba.so": data,
        "lib/arm64-v8a/libb.so": data + b"\x00",
    }
    result = NativeFingerprintAnalyzer().analyze(_BoundedFakeContext(files=files, native_libs=list(files)))
    records = {row["sha256"]: row for row in result.meta["native_lib_hashes"]}
    assert set(records) == {_sha(value) for value in files.values()}
    assert records[_sha(data)]["struct_status"] == "ok"
    assert records[_sha(data + b"\x00")]["struct_status"] == "unavailable"
    assert records[_sha(data + b"\x00")]["struct_sha256"] is None
    exhausted = corpus.manifest_entry({
        "meta": {**_manifest_row("metered archive"), **result.meta},
    })
    assert exhausted["native_struct_budget_exhausted"] is True
    assert {row["sha256"] for row in exhausted["native_lib_hashes"]} == set(records)
    exact = _manifest_row("exact peer", native=[{"name": "liba.so", "sha256": _sha(data)}])
    ranked = _rank_measured_fixture([exhausted, exact], limit=None)
    assert ranked["candidate_generation"]["status"] == "partial"
    (case,) = ranked["candidates"]
    assert [m["kind"] for item in case["supporting_evidence"] for m in item["matches"]] == ["sha256"]


def test_aggregate_iteration_budgets_cap_before_advancing_and_emit_no_struct_hash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pytest.importorskip("elftools")

    real_loaded = nf._load_elftools()
    assert real_loaded is not None
    _real_elf_cls, real_symtab_cls, real_dynamic_cls, _real_elf_error_cls = real_loaded

    # Build an ELF with 4 total dynsym entries (STN_UNDEF + 3 symbols) and 7 dynamic tags
    # (1 DT_NEEDED + DT_STRTAB/DT_SYMTAB/DT_STRSZ/DT_SYMENT + DT_HASH + DT_NULL).
    at_limit_elf = _build_synthetic_elf64(
        symbols=[
            ("Java_com_acme_A_one", "global", "func", "default", True),
            ("Java_com_acme_A_two", "global", "func", "default", True),
            ("Java_com_acme_A_three", "global", "func", "default", True),
        ],
        imports=["libc.so"],
    )
    over_sym_elf = _build_synthetic_elf64(
        symbols=[
            ("Java_com_acme_A_one", "global", "func", "default", True),
            ("Java_com_acme_A_two", "global", "func", "default", True),
            ("Java_com_acme_A_three", "global", "func", "default", True),
            ("Java_com_acme_A_four", "global", "func", "default", True),
        ],
        imports=["libc.so"],
    )
    over_tag_elf = _build_synthetic_elf64(
        symbols=[("Java_com_acme_A_one", "global", "func", "default", True)],
        imports=["libc.so", "liblog.so"],
    )

    monkeypatch.setattr(nf, "_MAX_SCANNED_SYMBOLS", 4)
    monkeypatch.setattr(nf, "_MAX_SCANNED_DYNAMIC_TAGS", 7)

    ok_hash, ok_status = compute_elf_struct_fingerprint(at_limit_elf)
    assert ok_status == "ok" and ok_hash is not None

    # Pre-validation rejects over-budget symbol and dynamic-tag counts before pyelftools runs.
    assert compute_elf_struct_fingerprint(over_sym_elf) == (None, "unavailable")
    assert compute_elf_struct_fingerprint(over_tag_elf) == (None, "unavailable")

    # Defense-in-depth inside compute_elf_struct_fingerprint: even if pre-validation is bypassed,
    # aggregate symbol/tag caps stop BEFORE advancing past the limit and return no struct hash.
    over_sym_shnum = struct.unpack_from("<H", over_sym_elf, 60)[0]
    over_tag_shnum = struct.unpack_from("<H", over_tag_elf, 60)[0]

    sym_yields = 0
    orig_iter_symbols = real_symtab_cls.iter_symbols

    def _counting_iter_symbols(self: Any) -> Any:
        nonlocal sym_yields
        for sym in orig_iter_symbols(self):
            sym_yields += 1
            yield sym

    monkeypatch.setattr(real_symtab_cls, "iter_symbols", _counting_iter_symbols)
    monkeypatch.setattr(nf, "_validate_elf_structure", lambda _d: (True, over_sym_shnum))
    assert compute_elf_struct_fingerprint(over_sym_elf) == (None, "unavailable")
    assert sym_yields == 0

    tag_yields = 0
    orig_iter_tags = real_dynamic_cls.iter_tags

    def _counting_iter_tags(self: Any) -> Any:
        nonlocal tag_yields
        for tag in orig_iter_tags(self):
            tag_yields += 1
            yield tag

    monkeypatch.setattr(real_dynamic_cls, "iter_tags", _counting_iter_tags)
    monkeypatch.setattr(nf, "_validate_elf_structure", lambda _d: (True, over_tag_shnum))
    assert compute_elf_struct_fingerprint(over_tag_elf) == (None, "unavailable")
    # Budget is 7 tags; loop must stop before advancing to tag #8.
    assert tag_yields == 7


def test_benign_elf_regressions_and_exact_sha_path_behavior_preserved() -> None:
    pytest.importorskip("elftools")

    # 1. Benign ELF64 with long C++ mangled symbol (> _MAX_SYMBOL_LEN, <= short terminator)
    #    and long compiler function-section name (> _MAX_SECTION_NAME_LEN, <= short terminator)
    #    still produces the clean structural hash.
    baseline_elf = _build_synthetic_elf64(
        symbols=[("Java_com_acme_Vault_sign", "global", "func", "default", True)],
        imports=["libc.so", "liblog.so"],
    )
    long_cpp_sym = "_ZNSt6__ndk113unordered_map" + ("I10AcmeRecord" * 28) + "E"
    assert nf._MAX_SYMBOL_LEN < len(long_cpp_sym) <= nf._MAX_SYMBOL_CSTRING_BYTES
    long_text_sec = ".text." + ("acme_hot_helper_" * 8)
    assert nf._MAX_SECTION_NAME_LEN < len(long_text_sec) <= nf._MAX_SECTION_CSTRING_BYTES

    benign_noisy_elf = _build_synthetic_elf64(
        symbols=[
            ("Java_com_acme_Vault_sign", "global", "func", "default", True),
            (long_cpp_sym, "global", "func", "default", True),
        ],
        imports=["libc.so", "liblog.so"],
        extra_sections=[(long_text_sec, 1, 0x6, b"\xc0\x03\x5f\xd6")],
    )
    h_base, st_base = compute_elf_struct_fingerprint(baseline_elf)
    h_noisy, st_noisy = compute_elf_struct_fingerprint(benign_noisy_elf)
    assert st_base == st_noisy == "ok"
    assert h_base is not None and h_base == h_noisy

    # 2. Benign 32-bit ARM ELF parses and hashes cleanly.
    elf32 = _build_synthetic_elf32(
        symbols=[("Java_com_acme_Vault_sign", "global", "func", "default", True)],
        imports=["libc.so", "liblog.so"],
    )
    h32, st32 = compute_elf_struct_fingerprint(elf32)
    assert st32 == "ok" and h32 is not None and len(h32) == 64

    # 3. Old exact SHA path behavior stays intact for legitimate multi-ABI, duplicate, and
    #    malformed/non-ELF .so inputs (sorted deterministically by byte sha256).
    non_elf_blob = b"\x7fELF" + b"opaque-stub-bytes" * 20
    ctx = _BoundedFakeContext(
        files={
            "lib/arm64-v8a/libvault.so": baseline_elf,
            "lib/armeabi-v7a/libvault.so": elf32,
            "lib/x86_64/libvault_dup.so": baseline_elf,
            "lib/arm64-v8a/libstub.so": non_elf_blob,
        },
        native_libs=[
            "lib/arm64-v8a/libvault.so",
            "lib/armeabi-v7a/libvault.so",
            "lib/x86_64/libvault_dup.so",
            "lib/arm64-v8a/libstub.so",
        ],
    )
    rows = NativeFingerprintAnalyzer().analyze(ctx).meta["native_lib_hashes"]
    assert [row["sha256"] for row in rows] == sorted(
        [_sha(baseline_elf), _sha(elf32), _sha(non_elf_blob)]
    )
    by_sha = {row["sha256"]: row for row in rows}
    assert by_sha[_sha(baseline_elf)]["size"] == len(baseline_elf)
    assert by_sha[_sha(baseline_elf)]["struct_status"] == "ok"
    assert by_sha[_sha(elf32)]["struct_status"] == "ok"
    assert by_sha[_sha(non_elf_blob)]["name"] == "libstub.so"
    assert by_sha[_sha(non_elf_blob)]["struct_sha256"] is None
    assert by_sha[_sha(non_elf_blob)]["struct_status"] == "malformed"


# ---------------------------------------------------------------------------
# 2. Optional pyelftools absent/unusable + defensive validation + normalization
# ---------------------------------------------------------------------------


def test_absent_or_unusable_pyelftools_reports_unavailable_without_guessing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_import = importlib.import_module

    def _missing_elftools(name: str, package: str | None = None) -> Any:
        if name.startswith("elftools"):
            raise ModuleNotFoundError("No module named 'elftools'", name="elftools")
        return real_import(name, package)

    monkeypatch.setattr(nf.importlib, "import_module", _missing_elftools)
    assert compute_elf_struct_fingerprint(b"\x7fELF" + b"\0" * 64) == (None, "malformed")

    elf_bytes = _build_synthetic_elf64(
        symbols=[("Java_com_acme_Vault_sign", "global", "func", "default", True)],
        imports=["libc.so"],
    )
    ctx = _BoundedFakeContext(
        files={"lib/arm64-v8a/libvault.so": elf_bytes},
        native_libs=["lib/arm64-v8a/libvault.so"],
    )

    hashes = NativeFingerprintAnalyzer().analyze(ctx).meta["native_lib_hashes"]
    assert len(hashes) == 1
    assert hashes[0]["sha256"] == _sha(elf_bytes)
    assert hashes[0]["struct_sha256"] is None
    assert hashes[0]["struct_status"] == "unavailable"


def test_defensive_elf_validator_rejects_malformed_and_crafted_headers() -> None:
    assert nf._validate_elf_structure(b"") == (False, 0)
    assert nf._validate_elf_structure(b"not-an-elf" * 10) == (False, 0)
    assert nf._validate_elf_structure(b"\x7fELF" + b"\x00" * 60) == (False, 0)

    valid = bytearray(
        _build_synthetic_elf64(
            symbols=[("Java_com_acme_Vault_sign", "global", "func", "default", True)],
            imports=["libc.so"],
        )
    )
    assert nf._validate_elf_structure(bytes(valid))[0] is True

    # Out-of-bounds e_shoff
    oob = bytearray(valid)
    struct.pack_into("<Q", oob, 40, len(oob) + 1024)
    assert nf._validate_elf_structure(bytes(oob)) == (False, 0)

    # Excessive e_shnum
    huge_shnum = bytearray(valid)
    struct.pack_into("<H", huge_shnum, 60, 0xFF00)
    assert nf._validate_elf_structure(bytes(huge_shnum)) == (False, 0)

    # Invalid e_shentsize
    bad_entsize = bytearray(valid)
    struct.pack_into("<H", bad_entsize, 58, 12)
    assert nf._validate_elf_structure(bytes(bad_entsize)) == (False, 0)


def test_structural_fingerprint_requires_consistent_allocated_sections() -> None:
    pytest.importorskip("elftools")
    valid = _build_synthetic_elf64(
        symbols=[("Java_com_demo_Core_nativeOperation", "global", "func", "default", True)],
        imports=["libc.so"],
    )
    assert compute_elf_struct_fingerprint(valid)[1] == "ok"

    _, _, section_rows = _elf64_section_table(valid)
    without_execute = bytearray(valid)
    struct.pack_into("<I", without_execute, 68, 0x6)  # PF_R | PF_W, without PF_X
    assert compute_elf_struct_fingerprint(bytes(without_execute)) == (None, "malformed")

    overlap = bytearray(valid)
    text_address, text_offset = struct.unpack_from("<QQ", valid, section_rows[1]["hdr_off"] + 16)
    struct.pack_into("<QQ", overlap, section_rows[2]["hdr_off"] + 16, text_address, text_offset)
    assert compute_elf_struct_fingerprint(bytes(overlap)) == (None, "malformed")


def test_normalization_filters_standard_exports_imports_and_noise_sections() -> None:
    assert nf._normalize_export_name("Java_com_acme_Core_decrypt@@VERS_1.0") == (
        "Java_com_acme_Core_decrypt"
    )
    assert nf._normalize_export_name("biz_sign_packet.llvm.12345.constprop.0") == (
        "biz_sign_packet"
    )
    for standard in (
        "JNI_OnLoad",
        "JNI_OnUnload",
        "_init",
        "_fini",
        "__cxa_finalize",
        "__aeabi_memcpy",
        "_Unwind_Resume",
        "_ZNSt6__ndk112basic_stringIcEE",
        "_Znwm",
        "malloc",
        "pthread_create",
    ):
        assert nf._normalize_export_name(standard) is None

    assert nf._normalize_import_name("/system/lib64/libCrypto.so.1.2") == "libcrypto.so"
    assert nf._normalize_import_name("liblog.so") == "liblog.so"

    assert nf._normalize_section_descriptor(".text.hot", "SHT_PROGBITS", 0x6) == (
        ".text:SHT_PROGBITS:AX"
    )
    assert nf._normalize_section_descriptor(".rodata.str1.1", "SHT_PROGBITS", 0x2) == (
        ".rodata:SHT_PROGBITS:A"
    )
    assert nf._normalize_section_descriptor(".data.rel.ro.local", "SHT_PROGBITS", 0x3) == (
        ".data.rel.ro:SHT_PROGBITS:AW"
    )
    for noise_name, noise_type, noise_flags in (
        (".debug_info", "SHT_PROGBITS", 0x0),
        (".zdebug_str", "SHT_PROGBITS", 0x0),
        (".comment", "SHT_PROGBITS", 0x0),
        (".note.gnu.build-id", "SHT_NOTE", 0x2),
        (".symtab", "SHT_SYMTAB", 0x0),
        (".shstrtab", "SHT_STRTAB", 0x0),
        (".payload", "SHT_PROGBITS", 0x2),
        (".watermark", "SHT_PROGBITS", 0x2),
        (".text", "SHT_PROGBITS", 0x806),  # SHF_COMPRESSED
    ):
        assert nf._normalize_section_descriptor(noise_name, noise_type, noise_flags) is None


def test_deterministic_bounded_suffix_normalization_caps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Suffix normalization is deterministic, linear, and honors lowered per-name/token/aggregate caps."""
    assert nf._normalize_export_name("biz_sign.llvm.1.constprop.0") == "biz_sign"
    assert nf._normalize_export_name("biz_sign.llvm.bar-baz.constprop.0") == "biz_sign.llvm.bar-baz"
    assert nf._normalize_export_name(".llvm.123") is None
    assert nf._normalize_export_name("biz_sign.llvm.") == "biz_sign.llvm."
    assert nf._normalize_import_name("libcrypto.so.1.2") == "libcrypto.so"
    assert nf._normalize_import_name("libcrypto.so.1a") == "libcrypto.so.1a"
    assert nf._normalize_import_name("libcrypto.so.") == "libcrypto.so."

    # Lowered per-name suffix token count cap.
    monkeypatch.setattr(nf, "_MAX_SUFFIX_TOKENS", 2)
    assert nf._normalize_export_name("biz_sign.llvm.1") == "biz_sign"
    assert nf._normalize_export_name("biz_sign.llvm.1.constprop.0") is None
    assert nf._normalize_import_name("libcrypto.so.1.2") == "libcrypto.so"
    assert nf._normalize_import_name("libcrypto.so.1.2.3") is None

    # Lowered per-token length cap.
    monkeypatch.setattr(nf, "_MAX_SUFFIX_TOKENS", 8)
    monkeypatch.setattr(nf, "_MAX_SUFFIX_TOKEN_LEN", 6)
    assert nf._normalize_export_name("biz_sign.llvm.123456") == "biz_sign"
    assert nf._normalize_export_name("biz_sign.llvm.1234567") is None
    assert nf._normalize_import_name("libcrypto.so.123456") == "libcrypto.so"
    assert nf._normalize_import_name("libcrypto.so.1234567") is None

    # Lowered aggregate name byte cap inside compute_elf_struct_fingerprint (defense-in-depth).
    pytest.importorskip("elftools")
    tiny_elf = _build_synthetic_elf64(
        symbols=[("Java_com_acme_Vault_sign", "global", "func", "default", True)],
        imports=["libc.so"],
    )
    shnum = struct.unpack_from("<H", tiny_elf, 60)[0]
    monkeypatch.setattr(nf, "_MAX_TOTAL_CSTRING_BYTES", 32)
    assert compute_elf_struct_fingerprint(tiny_elf) == (None, "unavailable")
    monkeypatch.setattr(nf, "_validate_elf_structure", lambda _d: (True, shnum))
    assert compute_elf_struct_fingerprint(tiny_elf) == (None, "unavailable")


# ---------------------------------------------------------------------------
# 3. Synthetic ELF structural hashing (requires optional pyelftools)
# ---------------------------------------------------------------------------


def test_synthetic_elf_struct_hash_is_invariant_to_payload_debug_build_noise() -> None:
    pytest.importorskip("elftools")

    base_elf = _build_synthetic_elf64(
        symbols=[
            ("Java_com_acme_Bridge_signRequest", "global", "func", "default", True),
            ("acme_derive_session_key", "global", "func", "default", True),
            ("JNI_OnLoad", "global", "func", "default", True),
            ("external_dep_call", "global", "func", "default", False),  # SHN_UNDEF -> ignored
            ("internal_hidden_fn", "global", "func", "hidden", True),  # STV_HIDDEN -> ignored
            ("file_local_fn", "local", "func", "default", True),  # STB_LOCAL -> ignored
        ],
        imports=["libc.so", "liblog.so", "libacme_helper.so.1"],
        rodata_payload=b"https://c2-alpha.example/v1\x00",
        extra_sections=[
            (".data", 1, 0x3, b"v1-data"),
            (".note.gnu.build-id", 7, 0x2, b"build-id-1111"),
            (".comment", 1, 0x0, b"clang version 17.0.0"),
        ],
    )

    rebuilt_elf = _build_synthetic_elf64(
        symbols=[
            # Different symbol order, compiler clone + version suffix, extra standard noise
            ("acme_derive_session_key.llvm.99123@@ACME_1", "weak", "func", "protected", True),
            ("Java_com_acme_Bridge_signRequest.constprop.0", "global", "func", "default", True),
            ("JNI_OnLoad", "global", "func", "default", True),
            ("__cxa_finalize", "global", "func", "default", True),
        ],
        imports=["libacme_helper.so.2", "liblog.so", "libc.so"],  # Reordered + minor SO bump
        rodata_payload=b"https://c2-beta.example/v2/totally-different-bulk-payload\x00" * 5,
        text_payload=b"\xd5\x03\x20\x1f" * 32,  # Different machine code size/bytes
        extra_sections=[
            (".data.hot", 1, 0x3, b"v2-different-data" * 10),
            (".note.gnu.build-id", 7, 0x2, b"build-id-9999-changed"),
            (".comment", 1, 0x0, b"clang version 18.1.3"),
            (".debug_info", 1, 0x0, b"dwarf-debug-noise" * 20),
            (".payload", 1, 0x2, b"embedded-bulk-payload" * 20),
        ],
        include_symtab=True,
        trailing_overlay=b"appended-watermark-overlay-bytes",
    )

    different_business_elf = _build_synthetic_elf64(
        symbols=[("Java_com_other_Wallet_transfer", "global", "func", "default", True)],
        imports=["libc.so", "liblog.so"],
    )

    assert _sha(base_elf) != _sha(rebuilt_elf)
    s_base, st_base = compute_elf_struct_fingerprint(base_elf)
    s_rebuilt, st_rebuilt = compute_elf_struct_fingerprint(rebuilt_elf)
    s_other, st_other = compute_elf_struct_fingerprint(different_business_elf)

    assert st_base == st_rebuilt == st_other == "ok"
    assert s_base is not None and len(s_base) == 64
    assert s_base == s_rebuilt
    assert s_base != s_other
    assert s_base != _sha(base_elf)


def test_generic_only_and_malformed_synthetic_elfs_produce_explicit_states() -> None:
    pytest.importorskip("elftools")

    generic_elf = _build_synthetic_elf64(
        symbols=[
            ("JNI_OnLoad", "global", "func", "default", True),
            ("JNI_OnUnload", "global", "func", "default", True),
            ("_init", "global", "func", "default", True),
            ("__cxa_finalize", "global", "func", "default", True),
        ],
        imports=["libc.so", "liblog.so", "libm.so"],
    )

    s_gen, st_gen = compute_elf_struct_fingerprint(generic_elf)
    assert s_gen is None
    assert st_gen == "generic_only"

    s_bad, st_bad = compute_elf_struct_fingerprint(b"\x7fELF" + b"truncated-garbage")
    assert s_bad is None
    assert st_bad == "malformed"


# ---------------------------------------------------------------------------
# 4. corpus.py pass-through only (no migrations)
# ---------------------------------------------------------------------------


def test_corpus_passes_valid_struct_sha256_and_omits_absent_or_malformed() -> None:
    report = {
        "meta": {
            "sample_sha256": _SAMPLE_A,
            "tool_version": "2.2.1",
            "ruleset_digest": "rules",
            "native_lib_hashes": [
                {
                    "name": "libbiz.so",
                    "sha256": _BYTE_A,
                    "size": 100,
                    "struct_sha256": _STRUCT_1.upper(),
                    "struct_status": "ok",
                    "struct_schema": nf._STRUCT_SCHEMA_VERSION,
                },
                {
                    "name": "liblegacy.so",
                    "sha256": _BYTE_B,
                    "size": 200,
                },
                {
                    "name": "libbadstruct.so",
                    "sha256": _BYTE_C,
                    "size": 300,
                    "struct_sha256": "not-a-sha256",
                    "struct_status": "malformed",
                    "struct_schema": nf._STRUCT_SCHEMA_VERSION,
                },
            ],
        }
    }

    entry = corpus.manifest_entry(report)
    by_sha = {row["sha256"]: row for row in entry["native_lib_hashes"]}

    assert by_sha[_BYTE_A] == {
        "name": "libbiz.so",
        "sha256": _BYTE_A,
        "size": 100,
        "struct_sha256": _STRUCT_1,
        "struct_status": "ok",
        "struct_schema": nf._STRUCT_SCHEMA_VERSION,
    }
    assert by_sha[_BYTE_B] == {
        "name": "liblegacy.so",
        "sha256": _BYTE_B,
        "size": 200,
    }
    assert by_sha[_BYTE_C] == {
        "name": "libbadstruct.so",
        "sha256": _BYTE_C,
        "size": 300,
        "struct_status": "conflict",
        "struct_schema": nf._STRUCT_SCHEMA_VERSION,
        "struct_invalid_shape": True,
    }
    assert "struct_sha256" not in by_sha[_BYTE_C]


# ---------------------------------------------------------------------------
# 5. linkage.py structural evidence, caps, dedup, and compatibility
# ---------------------------------------------------------------------------


def test_struct_match_is_distinct_weaker_evidence_and_exact_byte_match_stays_strongest() -> None:
    # Variant pair: different byte SHA-256, same struct_sha256
    variant_entries = [
        _manifest_row(
            "s1",
            native=[_struct_entry("libbiz.so", _BYTE_A, _STRUCT_1)],
        ),
        _manifest_row(
            "s2",
            native=[_struct_entry("libbiz.so", _BYTE_B, _STRUCT_1)],
        ),
    ]
    variant_res = _rank_measured_fixture(variant_entries, limit=None)
    assert variant_res == _rank_measured_fixture(list(reversed(variant_entries)), limit=None)
    assert variant_res["count"] == 1
    variant = variant_res["candidates"][0]
    assert variant["review_priority_score"] == 25
    assert variant["strong_family_count"] == 0
    assert variant["support_family_count"] == 1
    assert variant["level"] == "single_anchor_review"
    assert any(cap["code"] == "no_strong_anchor" for cap in variant["score_caps"])
    assert "不代表同一运营主体" in variant["conclusion"]
    [support] = variant["supporting_evidence"]
    assert support["family"] == "native"
    assert support["strength"] == "weak"
    assert support["weight"] == 25
    assert [(m["kind"], m["value"]) for m in support["matches"]] == [
        ("struct_sha256", _STRUCT_1)
    ]

    # Exact byte match pair (with struct_sha256 also present): byte SHA dominates & dedups struct
    exact_entries = [
        _manifest_row(
            "s1",
            native=[_struct_entry("libbiz.so", _BYTE_A, _STRUCT_1)],
        ),
        _manifest_row(
            "s2",
            native=[_struct_entry("libbiz.so", _BYTE_A, _STRUCT_1)],
        ),
    ]
    exact = _rank_measured_fixture(exact_entries, limit=None)["candidates"][0]
    assert exact["review_priority_score"] == 50
    assert exact["strong_family_count"] == 1
    assert exact["review_priority_score"] > variant["review_priority_score"]
    [exact_support] = exact["supporting_evidence"]
    assert exact_support["strength"] == "strong"
    assert exact_support["weight"] == 50
    assert [(m["kind"], m["value"]) for m in exact_support["matches"]] == [("sha256", _BYTE_A)]
    assert exact["excluded_evidence"] == []


def test_mixed_byte_match_and_distinct_struct_match_dedups_only_byte_matched_struct() -> None:
    entries = [
        _manifest_row(
            "s1",
            native=[
                _struct_entry("libexact.so", _BYTE_A, _STRUCT_1),
                _struct_entry("libvariant.so", _BYTE_B, _STRUCT_2),
            ],
        ),
        _manifest_row(
            "s2",
            native=[
                _struct_entry("libexact.so", _BYTE_A, _STRUCT_1),
                _struct_entry("libvariant.so", _BYTE_C, _STRUCT_2),
            ],
        ),
    ]
    candidate = _rank_measured_fixture(entries, limit=None)["candidates"][0]
    assert candidate["review_priority_score"] == 50
    [support] = candidate["supporting_evidence"]
    assert support["strength"] == "strong"
    assert support["weight"] == 50
    assert [(m["kind"], m["value"]) for m in support["matches"]] == [("sha256", _BYTE_A)]
    [supplemental] = candidate["supplemental_evidence"]
    assert supplemental["family"] == "native"
    assert supplemental["strength"] == "weak"
    assert supplemental["weight"] == 0
    assert [(m["kind"], m["value"]) for m in supplemental["matches"]] == [
        ("struct_sha256", _STRUCT_2)
    ]


def test_shared_sdk_and_packer_struct_hashes_are_excluded_including_one_side_weak() -> None:
    # Both sides SDK: does not generate candidate alone
    sdk_only = [
        _manifest_row(
            "s1",
            native=[_struct_entry("libhermes.so", _BYTE_A, _STRUCT_1)],
        ),
        _manifest_row(
            "s2",
            native=[_struct_entry("libhermes.so", _BYTE_B, _STRUCT_1)],
        ),
    ]
    assert _rank_measured_fixture(sdk_only, limit=None)["candidates"] == []

    # One side packer, other side renamed to business name, paired via build anchor
    one_side_weak = [
        _manifest_row(
            "s1",
            native=[_struct_entry("libDexHelper.so", _BYTE_A, _STRUCT_1)],
            builds=[{"identifier": "shared-build", "root": "/ws"}],
        ),
        _manifest_row(
            "s2",
            native=[_struct_entry("libbusiness.so", _BYTE_B, _STRUCT_1)],
            builds=[{"identifier": "shared-build", "root": "/ws"}],
        ),
    ]
    candidate = _rank_measured_fixture(one_side_weak, limit=None)["candidates"][0]
    assert candidate["review_priority_score"] == 30
    assert [row["family"] for row in candidate["supporting_evidence"]] == ["build"]
    assert len(candidate["excluded_evidence"]) == 1
    excl = candidate["excluded_evidence"][0]
    assert excl["family"] == "native"
    assert excl["kind"] == "struct_sha256"
    assert excl["value"] == _STRUCT_1
    assert excl["weight"] == 0
    assert excl["reason"].startswith("packer:")


def test_renamed_struct_component_across_three_samples_is_demoted_and_freezable() -> None:
    entries = [
        _manifest_row(
            "s1",
            native=[_struct_entry("libalpha.so", _BYTE_A, _STRUCT_1)],
            builds=[{"identifier": "shared-build", "root": "/ws"}],
        ),
        _manifest_row(
            "s2",
            native=[_struct_entry("libbravo.so", _BYTE_B, _STRUCT_1)],
            builds=[{"identifier": "shared-build", "root": "/ws"}],
        ),
        _manifest_row(
            "s3",
            native=[_struct_entry("libcharlie.so", _BYTE_C, _STRUCT_1)],
        ),
    ]
    ctx = linkage.fit_linkage_preprocessing_context(entries)
    assert _STRUCT_1 in ctx.renamed_native_struct_sha256

    result = _rank_measured_fixture(entries, limit=None)
    assert result["total_before_limit"] == 1
    candidate = result["candidates"][0]
    assert candidate["review_priority_score"] == 30
    assert candidate["excluded_evidence"] == [
        {
            "family": "native",
            "kind": "struct_sha256",
            "value": _STRUCT_1,
            "weight": 0,
            "reason": "renamed-shared-component",
        }
    ]

    frozen = _rank_measured_fixture(entries[:2], preprocessing_context=ctx, limit=None)
    assert frozen["candidates"][0]["review_priority_score"] == 30


def test_broad_shared_struct_anchor_is_capped_and_cannot_unlock_single_strong_cap() -> None:
    # 5 unrelated samples across 5 cases sharing struct_sha256 + build -> capped at 49
    broad_entries = [
        _manifest_row(
            f"s{i}",
            cases=(f"case-{i}",),
            native=[_struct_entry("libsharedbiz.so", _sample(f"byte-{i}"), _STRUCT_1)],
            builds=[{"identifier": "sdk-build", "root": "/ws"}],
        )
        for i in range(1, 6)
    ]
    result = _rank_measured_fixture(broad_entries, limit=None)
    candidate = result["candidates"][0]
    assert candidate["uncapped_score"] == 55  # 25 struct + 30 build
    assert candidate["review_priority_score"] == 49
    caps = {cap["code"]: cap for cap in candidate["score_caps"]}
    assert caps["broad_shared_anchor_only"]["cap"] == 49
    assert any(
        anchor["kind"] == "struct_sha256" and anchor["value"] == _STRUCT_1
        for anchor in caps["broad_shared_anchor_only"]["anchors"]
    )

    mixed = broad_entries[:2] + [
        {
            **entry,
            "native_lib_hashes": [
                {**native, "alias_coverage": "incomplete"}
                for native in entry["native_lib_hashes"]
            ],
        }
        for entry in broad_entries[2:]
    ]
    structural_pairs = [
        pair
        for pair in _rank_measured_fixture(mixed, limit=None)["candidates"]
        if any(
            match["kind"] == "struct_sha256"
            for evidence in pair["supporting_evidence"]
            for match in evidence["matches"]
        )
    ]
    assert len(structural_pairs) == 1
    assert structural_pairs[0]["review_priority_score"] == 49

    # Broad struct_sha256 cannot unlock single_strong_family 69 -> 89
    corroborated = [
        _manifest_row(
            f"c{i}",
            cases=(f"case-{i}",),
            configs=[{"url": "https://cfg.example/a", "sha256": _CONFIG}] if i <= 2 else [],
            native=[_struct_entry("libsharedbiz.so", _sample(f"cbyte-{i}"), _STRUCT_2)],
        )
        for i in range(1, 7)
    ]
    corroborated_res = _rank_measured_fixture(corroborated, limit=None)
    pair = next(
        row
        for row in corroborated_res["candidates"]
        if row["strong_family_count"] == 1 and row["support_family_count"] == 2
    )
    assert pair["uncapped_score"] == 85  # 60 remote_config + 25 struct
    assert pair["review_priority_score"] == 69
    pair_caps = {cap["code"]: cap["cap"] for cap in pair["score_caps"]}
    assert pair_caps["single_strong_family"] == 69


def test_structural_candidate_pressure_keeps_existing_signing_pair(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(linkage, "_MAX_CANDIDATE_PAIRS", 1)
    cert = _sample("independent signing pair")
    rows = [
        _manifest_row("signing-one", sign=cert), _manifest_row("signing-two", sign=cert),
        _manifest_row("structure-one", native=[_struct_entry("libcase.so", _BYTE_A, _STRUCT_1)]),
        _manifest_row("structure-two", native=[_struct_entry("libcase.so", _BYTE_B, _STRUCT_1)]),
    ]
    (pair,) = _rank_measured_fixture(rows, limit=None)["candidates"]
    assert {pair["left"]["sample_sha256"], pair["right"]["sample_sha256"]} == {
        _sample("signing-one"), _sample("signing-two"),
    }


def test_structural_input_limit_preserves_exact_byte_anchor_and_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(linkage, "_MAX_STRUCTURAL_FIT_WORK", 1)
    entries = [
        _manifest_row(
            f"exact under limited structure {i}",
            native=[{"name": "libcase.so", "sha256": _BYTE_A, "struct_status": "bad"}],
        )
        for i in range(2)
    ]
    ranked = _rank_measured_fixture(entries, limit=None)
    (pair,) = ranked["candidates"]
    assert ranked["status"] == "partial"
    assert "malformed" in ranked["candidate_generation"]["note"]
    assert "invalid_feature_fields" not in {cap["code"] for cap in pair["score_caps"]}
    assert any(
        match["kind"] == "sha256"
        for evidence in pair["supporting_evidence"] for match in evidence["matches"]
    )


def test_legacy_rename_exclusion_survives_structural_input_exhaustion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rows = [
        _manifest_row(
            f"renamed byte {i}", native=[{"name": f"libexample{i}.so", "sha256": _BYTE_A}],
        )
        for i in range(3)
    ]
    monkeypatch.setattr(linkage, "_MAX_STRUCTURAL_FIT_WORK", 1)
    fitted = linkage.fit_linkage_preprocessing_context(rows)
    assert fitted.native_structure_fit_truncated is True
    assert _BYTE_A in fitted.renamed_native_sha256
    assert not _rank_measured_fixture(rows, limit=None)["candidates"]


@pytest.mark.parametrize("synthetic_value", ["nosha-" + "a" * 16, "a" * 64])
def test_synthetic_native_is_never_traversed_or_scored(
    monkeypatch: pytest.MonkeyPatch, synthetic_value: str,
) -> None:
    class UnmeasuredRows(list):
        def __iter__(self):
            pytest.fail("unattributable native items must not reach evidence processing")

    cert = _sample("authoritative signing")
    real = [_manifest_row(label, sign=cert) for label in ["one real", "another real"]]
    synthetic = {
        **_manifest_row("synthetic peer"),
        "sample_sha256": synthetic_value,
        "sample_sha256_synthetic": True,
        "native_lib_hashes": UnmeasuredRows([{}] * 9000),
    }
    monkeypatch.setattr(linkage, "_MAX_STRUCTURAL_FIT_WORK", 128)
    result = _rank_measured_fixture([*real, synthetic], limit=None)
    (candidate,) = result["candidates"]
    if synthetic_value.startswith("nosha-"):
        assert result["candidate_generation"]["status"] == _rank_measured_fixture(real, limit=None)["candidate_generation"]["status"]
    else:
        assert result["input"]["invalid_sample_identity_record_count"] == 1
    assert [item["family"] for item in candidate["supporting_evidence"]] == ["signing"]


@pytest.mark.parametrize("budget_field", ["_MAX_EXACT_NATIVE_INPUT", "_MAX_STRUCTURAL_FIT_WORK"])
def test_unattributable_native_rows_do_not_consume_evidence_budget(
    monkeypatch: pytest.MonkeyPatch, budget_field: str,
) -> None:
    monkeypatch.setattr(linkage, budget_field, 800)
    rows = [
        _manifest_row("valid budget peer 1", native=[
            _struct_entry("libbiz.so", _BYTE_A, _STRUCT_1), {"name": "libother.so", "sha256": _BYTE_C},
        ]),
        _manifest_row("valid budget peer 2", native=[
            _struct_entry("libbiz.so", _BYTE_B, _STRUCT_1), {"name": "libother.so", "sha256": _BYTE_C},
        ]),
    ]
    invalid = {"sample_sha256": "missing", "native_lib_hashes": [
        {"name": "z" * 512, "sha256": _BYTE_A},
    ] * 12}
    (before,) = _rank_measured_fixture(rows, limit=None)["candidates"]
    (after,) = _rank_measured_fixture([invalid, *rows], limit=None)["candidates"]
    assert after["review_priority_score"] == before["review_priority_score"] > 0
    assert after["supporting_evidence"] == before["supporting_evidence"]


def test_unattributable_native_row_cannot_demote_valid_pair() -> None:
    rows = [
        _manifest_row("valid-native-one", native=[{"name": "libcase.so", "sha256": _BYTE_A}]),
        _manifest_row("valid-native-two", native=[{"name": "libcase.so", "sha256": _BYTE_A}]),
    ]
    unidentified = {"sample_sha256": "bad", "native_lib_hashes": [{"name": "libhermes.so", "sha256": _BYTE_A}]}
    before = _rank_measured_fixture(rows, limit=None)["candidates"]
    after = _rank_measured_fixture([*rows, unidentified], limit=None)["candidates"]
    assert len(before) == len(after) == 1
    assert before[0]["review_priority_score"] == after[0]["review_priority_score"]
    assert before[0]["supporting_evidence"] == after[0]["supporting_evidence"]


def test_unattributed_conflict_overflow_does_not_disable_valid_structure() -> None:
    rows = [
        _manifest_row("valid overflow peer 1", native=[_struct_entry("libbiz.so", _BYTE_A, _STRUCT_1)]),
        _manifest_row("valid overflow peer 2", native=[_struct_entry("libbiz.so", _BYTE_B, _STRUCT_1)]),
    ]
    invalid = {
        "sample_sha256": "missing",
        "native_lib_hashes": [{
            "sha256": _BYTE_C, "struct_schema": nf._STRUCT_SCHEMA_VERSION,
            "struct_status": "conflict", "struct_conflict_exclusions_truncated": True,
        }],
    }
    before = _rank_measured_fixture(rows, limit=None)
    after = _rank_measured_fixture([*rows, invalid], limit=None)
    assert len(before["candidates"]) == 1
    assert before["candidates"] == after["candidates"]


def test_projection_keeps_recognized_overflow_marker_without_digests() -> None:
    marker = {
        "name": "libcase.so", "sha256": _BYTE_C,
        "struct_schema": nf._STRUCT_SCHEMA_VERSION, "struct_status": "conflict",
        "struct_conflict_exclusions_truncated": True,
    }
    raw = _manifest_row("truncation without digests", native=[marker])
    (projected,) = corpus.manifest_entry({"meta": raw})["native_lib_hashes"]
    assert projected["struct_schema"] == nf._STRUCT_SCHEMA_VERSION
    assert linkage._has_truncated_native_exclusions([raw])
    assert linkage._has_truncated_native_exclusions([{**raw, "native_lib_hashes": [projected]}])


def test_native_fit_global_budget_keeps_existing_signing_pair(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(linkage, "_MAX_STRUCTURAL_FIT_WORK", 8)
    cert = _sample("signing unaffected by fit limit")
    rows = [
        _manifest_row(
            f"global-fit-{i}", sign=cert if i < 2 else None,
            native=[_struct_entry("libcase.so", _sample(f"global-bytes-{i}"), _STRUCT_1)],
        )
        for i in range(20)
    ]
    fitted = linkage.fit_linkage_preprocessing_context(rows)
    assert fitted.native_structure_fit_truncated is True
    (pair,) = _rank_measured_fixture(rows, limit=None)["candidates"]
    assert {pair["left"]["sample_sha256"], pair["right"]["sample_sha256"]} == {
        _sample("global-fit-0"), _sample("global-fit-1"),
    }


def test_capped_alias_projection_preserves_shared_component_veto() -> None:
    peers = [
        _manifest_row("prefix peer one", native=[_struct_entry("libbiz.so", _BYTE_A, _STRUCT_1)]),
        _manifest_row("prefix peer two", native=[_struct_entry("libbiz.so", _BYTE_B, _STRUCT_1)]),
    ]
    known = _struct_entry("libbiz.so", _BYTE_C, _STRUCT_1)
    raw = _manifest_row("prefix shared", native=[
        {**known, "native_aliases": [f"aaa-{i:03}.so" for i in range(32)]},
        {**known, "native_aliases": ["libhermes.so"]},
    ])
    (projected,) = corpus.manifest_entry({"meta": raw})["native_lib_hashes"]
    assert projected["alias_coverage"] == "incomplete"
    assert "libhermes.so" in projected["native_aliases"]
    assert _rank_measured_fixture(peers, limit=None)["count"] == 1
    assert _rank_measured_fixture([*peers, raw], limit=None)["count"] == 0
    assert _rank_measured_fixture([*peers, {**raw, "native_lib_hashes": [projected]}], limit=None)["count"] == 0
    single = {**raw, "native_lib_hashes": [{**known, "native_aliases": [
        *(f"aaa-{i:03}.so" for i in range(32)), "libhermes.so",
    ]}]}
    (bounded,) = corpus.manifest_entry({"meta": single})["native_lib_hashes"]
    assert bounded["native_aliases_overflow"] is True
    assert _rank_measured_fixture([*peers, {**single, "native_lib_hashes": [bounded]}], limit=None)["count"] == 0


@pytest.mark.parametrize("original,proposed", [(None, "incomplete"), ("incomplete", None), ("incomplete", "complete")])
def test_catalog_cannot_mutate_native_alias_coverage(tmp_path: Path, original: str | None, proposed: str | None) -> None:
    import json

    meta = _manifest_row("immutable native alias data", native=[])
    if original is not None:
        meta["native_alias_coverage"] = original
    report = {"schema_version": "1.3", "meta": meta}
    corpus.add_report(tmp_path, report, json.dumps(report))
    rows, revision = corpus.load_manifest_snapshot(tmp_path)
    replacement = dict(rows[0])
    if proposed is None:
        replacement.pop("native_alias_coverage")
    else:
        replacement["native_alias_coverage"] = proposed
    with pytest.raises(corpus.ManifestAuthorityMutationError, match="native_alias_coverage"):
        corpus.save_manifest(tmp_path, [replacement], expected_revision=revision)
    assert corpus.load_manifest_snapshot(tmp_path) == (rows, revision)


def test_manifest_budget_preserves_only_bounded_unscored_exact_native(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(corpus, "_MAX_NATIVE_PROJECTION_ROWS", 1)
    first = _struct_entry("libcase.so", _BYTE_A, _STRUCT_1)
    unassessed = _struct_entry("libother.so", _BYTE_B, _STRUCT_2)
    left = corpus.manifest_entry({"meta": _manifest_row("left project", native=[first, unassessed])})
    right = corpus.manifest_entry({"meta": _manifest_row("right project", native=[first])})
    assert left["native_input_truncated"] is True
    assert [row["sha256"] for row in left["native_lib_hashes"]] == [_BYTE_A]
    assert "native_input_truncated" not in right
    result = _rank_measured_fixture([left, right], limit=None)
    (pair,) = result["candidates"]
    assert result["candidate_generation"]["status"] == "partial"
    assert pair["review_priority_score"] == 0
    assert pair["excluded_evidence"][0]["value"] == _BYTE_A


def test_malformed_conflict_list_withholds_structure_not_exact_bytes() -> None:
    conflict = {
        "name": "libcase.so", "sha256": _BYTE_C,
        "struct_schema": nf._STRUCT_SCHEMA_VERSION, "struct_status": "conflict",
        "struct_conflict_exclusions": [_STRUCT_2, False],
    }
    left = corpus.manifest_entry({"meta": _manifest_row("left conflict", native=[
        conflict, _struct_entry("libcase.so", _BYTE_A, _STRUCT_1),
    ])})
    right = corpus.manifest_entry({"meta": _manifest_row("right conflict", native=[
        {"name": "libcase.so", "sha256": _BYTE_A}, _struct_entry("libcase.so", _BYTE_B, _STRUCT_1),
    ])})
    projected = next(row for row in left["native_lib_hashes"] if row["sha256"] == _BYTE_C)
    assert projected["struct_conflict_exclusions_truncated"] is True
    result = _rank_measured_fixture([left, right], limit=None)
    (pair,) = result["candidates"]
    assert result["candidate_generation"]["status"] == "partial"
    assert any(item["family"] == "native" for item in pair["supporting_evidence"])
    matches = [
        (match["kind"], match["value"])
        for evidence in pair["supporting_evidence"] if evidence["family"] == "native"
        for match in evidence["matches"]
    ]
    assert matches == [("sha256", _BYTE_A)]


def test_exact_native_budget_is_invariant_under_revision_reordering(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(linkage, "_MAX_EXACT_NATIVE_INPUT", 130)
    early = _manifest_row("ordered left", native=[{"name": "x" * 513, "sha256": _BYTE_A}])
    early["sample_sha256"] = "1" * 64
    early["tool_version"] = "a"
    late = {**early, "tool_version": "z", "native_lib_hashes": [
        {"name": "x" * 513, "sha256": _BYTE_B},
        {"name": "x" * 513, "sha256": _BYTE_C},
    ]}
    right = _manifest_row("ordered right", native=[{"name": "libcase.so", "sha256": _BYTE_A}])
    right["sample_sha256"] = "2" * 64
    before = _rank_measured_fixture([late, early, right], limit=None)
    after = _rank_measured_fixture([right, early, late], limit=None)
    assert before == after
    (pair,) = before["candidates"]
    assert pair["excluded_evidence"][0]["value"] == _BYTE_A


def test_exact_native_budget_retains_unscored_validated_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(linkage, "_MAX_EXACT_NATIVE_INPUT", 130)
    measured = _struct_entry("libcase.so", _BYTE_A, _STRUCT_1)
    inflated = _struct_entry("x" * 4000, _BYTE_B, _STRUCT_2)
    rows = [
        _manifest_row("digest budget left", native=[measured]),
        _manifest_row("digest budget right", native=[measured]),
    ]
    # The extra row exceeds the normal name budget without affecting which
    # two digest rows fall inside the deterministic review-only prefix.
    later = _manifest_row("digest budget later", native=[inflated])
    later["sample_sha256"] = "f" * 64
    result = _rank_measured_fixture([later, *rows], limit=None)
    (pair,) = result["candidates"]
    assert result["candidate_generation"]["status"] == "partial"
    assert pair["review_priority_score"] == 0
    assert pair["excluded_evidence"][0]["value"] == _BYTE_A
    assert pair["excluded_evidence"][0]["reason"] == "exact-native-input-budget"
    assert not pair["supporting_evidence"]


def test_cross_revision_native_associations_disable_only_structural_lane(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(linkage, "_MAX_SAMPLE_NATIVE_ASSOCIATIONS", 2)
    revisions = [
        _manifest_row("same sample", native=[_struct_entry("libcase.so", _sample(f"a{i}"), _STRUCT_1)])
        for i in range(6)
    ]
    peer = _manifest_row("separate sample", native=[_struct_entry("libcase.so", _BYTE_B, _STRUCT_1)])
    assert _rank_measured_fixture([revisions[0], peer], limit=None)["count"] == 1
    assert _rank_measured_fixture([*revisions, peer], limit=None)["count"] == 0


def test_structural_scoring_budget_preserves_existing_signing_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(linkage, "_MAX_STRUCTURAL_SCORE_WORK", 1)
    cert = _sample("bounded signing anchor")
    rows = [
        _manifest_row(
            "signing pair one", sign=cert, native=[_struct_entry("libcase.so", _BYTE_A, _STRUCT_1)],
        ),
        _manifest_row(
            "signing pair two", sign=cert, native=[_struct_entry("libcase.so", _BYTE_B, _STRUCT_1)],
        ),
    ]
    (pair,) = _rank_measured_fixture(rows, limit=None)["candidates"]
    assert pair["review_priority_score"] > 0
    assert all(evidence["family"] != "native" for evidence in pair["supporting_evidence"])
    assert all(entry["kind"] != "struct_sha256" for entry in pair["excluded_evidence"])


@pytest.mark.parametrize("schema", [None, "unknown-structure"])
def test_unrecognized_conflict_exclusions_cannot_demote_valid_structure(schema: str | None) -> None:
    first = _manifest_row("excluded schema peer one", native=[_struct_entry("libcase.so", _BYTE_A, _STRUCT_1)])
    second = _manifest_row("excluded schema peer two", native=[_struct_entry("libcase.so", _BYTE_B, _STRUCT_1)])
    conflict = {
        "name": "libhermes.so", "sha256": _BYTE_C,
        "struct_status": "conflict", "struct_conflict_exclusions": [_STRUCT_1],
    }
    if schema is not None:
        conflict["struct_schema"] = schema
    raw = _manifest_row("unknown exclusion schema", native=[conflict])
    projected = corpus.manifest_entry({"meta": raw})["native_lib_hashes"]
    assert "struct_conflict_exclusions" not in projected[0]
    for item in (raw, {**raw, "native_lib_hashes": projected}):
        assert _rank_measured_fixture([first, second, item], limit=None)["count"] == 1


def test_scoring_budget_omits_structural_only_candidates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(linkage, "_MAX_STRUCTURAL_SCORE_WORK", 1)
    rows = [
        _manifest_row("struct left", native=[_struct_entry("libcase.so", _BYTE_A, _STRUCT_1)]),
        _manifest_row("struct right", native=[_struct_entry("libcase.so", _BYTE_B, _STRUCT_1)]),
    ]
    result = _rank_measured_fixture(rows, limit=None)
    assert result["count"] == 0
    assert not result["candidates"]


def test_native_rename_fit_bounds_many_revisions_of_same_byte_member() -> None:
    revisions = [
        _manifest_row(
            "one sample",
            native=[_struct_entry(f"libcase{i}.so", _BYTE_A, _sample(f"digest{i}"))],
        )
        for i in range(40)
    ]
    forward = linkage.fit_linkage_preprocessing_context(revisions)
    reverse = linkage.fit_linkage_preprocessing_context(list(reversed(revisions)))
    assert forward == reverse
    assert forward.native_structure_fit_truncated is True
    assert _BYTE_A in forward.renamed_native_sha256


def test_oversized_struct_cluster_is_truncated_and_invalid_struct_fails_closed() -> None:
    big = [
        _manifest_row(
            f"m{i:03d}",
            native=[_struct_entry("libcommon.so", _sample(f"mb-{i}"), _STRUCT_1)],
        )
        for i in range(51)
    ]
    res = _rank_measured_fixture(big, limit=None)
    assert res["status"] == "partial"
    assert res["candidates"] == []
    assert len(res["truncated_anchors"]) == 1
    assert res["truncated_anchors"][0]["kind"] == "native_struct_sha256"
    assert res["truncated_anchors"][0]["value"] == _STRUCT_1

    malformed = [
        _manifest_row(
            "bad1",
            sign=_SIGN,
            native=[{"name": "libbiz.so", "sha256": _BYTE_A, "struct_sha256": "invalid"}],
        ),
        _manifest_row(
            "bad2",
            sign=_SIGN,
            native=[{"name": "libbiz.so", "sha256": _BYTE_A}],
        ),
    ]
    bad = _rank_measured_fixture(malformed, limit=None)
    bad_cand = bad["candidates"][0]
    assert bad["status"] == "partial"
    clean = _rank_measured_fixture([_manifest_row("bad1", sign=_SIGN, native=malformed[1]["native_lib_hashes"]),
                                    malformed[1]], limit=None)["candidates"][0]
    assert bad_cand["review_priority_score"] == clean["review_priority_score"]
    assert not any(cap["code"] == "invalid_feature_fields" for cap in bad_cand["score_caps"])

    projected = corpus.manifest_entry({
        "meta": {
            "sample_sha256": _SAMPLE_A,
            "tool_version": "2.2.1",
            "ruleset_digest": "rules",
            "native_lib_hashes": malformed[0]["native_lib_hashes"],
        }
    })
    projected_native = projected["native_lib_hashes"][0]
    assert projected_native["struct_invalid_shape"] is True
    assert "struct_sha256" not in projected_native

    projected_rows = [
        _manifest_row("bad1", sign=_SIGN, native=[projected_native]),
        malformed[1],
    ]
    projected_cand = _rank_measured_fixture(projected_rows, limit=None)["candidates"][0]
    assert projected_cand["review_priority_score"] == bad_cand["review_priority_score"]
    assert projected_cand["score_caps"] == bad_cand["score_caps"]


def test_invalid_native_struct_sibling_suppresses_structural_matching() -> None:
    valid_sibling = _struct_entry('libbiz.so', _BYTE_A, _STRUCT_1)
    invalid_sibling = {'name':'libbiz.so','sha256':_BYTE_A,'struct_sha256':'invalid'}
    baseline = _manifest_row('subject', sign=_SIGN, native=[valid_sibling])
    direct = _manifest_row('subject', sign=_SIGN, native=[valid_sibling, invalid_sibling])
    peers = [
        _manifest_row('struct-peer', native=[_struct_entry('libbiz.so', _BYTE_B, _STRUCT_1)]),
        _manifest_row('byte-peer', sign=_SIGN, native=[{'name': 'libbiz.so', 'sha256': _BYTE_A}]),
    ]
    projected = corpus.manifest_entry({
        'meta': {
            'sample_sha256': _SAMPLE_A,
            'tool_version': '2.2.1',
            'ruleset_digest': 'rules',
            'native_lib_hashes': [valid_sibling, invalid_sibling],
        }
    })
    projected_native = projected['native_lib_hashes']
    assert any(entry.get('struct_invalid_shape') is True for entry in projected_native)
    projected_row = _manifest_row('subject', sign=_SIGN, native=projected_native)

    for subject_rows, expected in (
        ([baseline], True),
        ([direct], False),
        ([projected_row], False),
        ([baseline, direct], False),
    ):
        candidates = _rank_measured_fixture([*subject_rows, *peers], limit=None)['candidates']
        assert candidates
        assert any(
            any(match['kind'] == 'struct_sha256' for evidence in candidate['supporting_evidence'] for match in evidence['matches'])
            for candidate in candidates
        ) is expected


def test_projected_incomplete_alias_conflict_suppresses_structural_matching() -> None:
    complete_rows = [
        _manifest_row('original', native=[_struct_entry('libbiz.so', _BYTE_A, _STRUCT_1)]),
        _manifest_row('struct-peer', native=[_struct_entry('libbiz.so', _BYTE_B, _STRUCT_1)]),
    ]
    raw_conflict = _struct_entry('libbiz.so', _BYTE_A, _STRUCT_2)
    raw_conflict['alias_coverage'] = 'incomplete'
    projected = corpus.manifest_entry({
        'meta': {
            'sample_sha256': _SAMPLE_A,
            'tool_version': '2.2.1',
            'ruleset_digest': 'rules',
            'native_lib_hashes': [raw_conflict],
        }
    })
    projected_native = projected['native_lib_hashes'][0]
    assert projected_native['sha256'] == _BYTE_A
    assert projected_native['struct_exclusion_sha256'] == _STRUCT_2
    assert 'struct_sha256' not in projected_native

    conflict_row = _manifest_row('alias-conflict', native=[projected_native])
    for rows, expected in (
        (complete_rows, True),
        ([*complete_rows, conflict_row], False),
    ):
        result = _rank_measured_fixture(rows, limit=None)
        assert any(
            match['kind'] == 'struct_sha256'
            for candidate in result['candidates']
            for evidence in candidate['supporting_evidence']
            for match in evidence['matches']
        ) is expected


@pytest.mark.parametrize("reverse_rows", [False, True])
def test_corpus_preserves_weak_exclusion_across_sibling_rows(reverse_rows: bool) -> None:
    peers = [
        _manifest_row("weak-peer-one", native=[_struct_entry("libbiz.so", _BYTE_A, _STRUCT_1)]),
        _manifest_row("weak-peer-two", native=[_struct_entry("libbiz.so", _BYTE_B, _STRUCT_1)]),
    ]
    byte_sha = hashlib.sha256(b"distinct synthetic weak library").hexdigest()
    measured = _struct_entry("libhermes.so", byte_sha, _STRUCT_1)
    incomplete = {"name": "libhermes.so", "sha256": byte_sha, "alias_coverage": "incomplete"}
    rows = [measured, incomplete]
    if reverse_rows:
        rows.reverse()
    raw = _manifest_row("weak-siblings", native=rows)
    projected = corpus.manifest_entry({"meta": {**raw, "native_lib_hashes": rows}})
    (entry,) = projected["native_lib_hashes"]
    assert entry["struct_exclusion_sha256"] == _STRUCT_1
    assert "struct_sha256" not in entry

    def has_struct_match(entries: list[dict[str, Any]]) -> bool:
        return any(
            match["kind"] == "struct_sha256"
            for candidate in _rank_measured_fixture(entries, limit=None)["candidates"]
            for evidence in candidate["supporting_evidence"]
            for match in evidence["matches"]
        )

    assert has_struct_match(peers)
    assert not has_struct_match([*peers, raw])
    assert not has_struct_match([*peers, {**raw, "native_lib_hashes": [entry]}])


def test_incomplete_alias_still_counts_for_rename_exclusion() -> None:
    rows = [
        _manifest_row("rename-one", native=[{"name": "libone.so", "sha256": _BYTE_A}]),
        _manifest_row("rename-two", native=[{"name": "libtwo.so", "sha256": _BYTE_A}]),
        _manifest_row(
            "rename-incomplete",
            native=[{"name": "libthree.so", "sha256": _BYTE_A, "alias_coverage": "incomplete"}],
        ),
    ]

    def kinds(entries: list[dict[str, Any]]) -> set[str]:
        return {
            match["kind"]
            for candidate in _rank_measured_fixture(entries, limit=None)["candidates"]
            for evidence in candidate["supporting_evidence"]
            for match in evidence["matches"]
        }

    assert "sha256" in kinds(rows[:2])
    assert "sha256" not in kinds(rows)

    unnamed = {
        "sha256": _BYTE_A, "name": None, "alias_coverage": "unknown",
    }
    raw = _manifest_row("unnamed", native=[unnamed])
    (projected,) = corpus.manifest_entry({"meta": {**raw, "native_lib_hashes": [unnamed]}})["native_lib_hashes"]
    assert projected["alias_coverage"] == "incomplete"
    for row in (raw, {**raw, "native_lib_hashes": [projected]}):
        assert "sha256" not in kinds([rows[0], row])


def test_corpus_preserves_singleton_alias_without_primary_name() -> None:
    measured = {
        **_struct_entry("libhermes.so", _BYTE_A, _STRUCT_1),
        "name": None, "native_aliases": ["libhermes.so"],
    }
    other = _struct_entry("libcase.so", _BYTE_A, _STRUCT_1)
    variant = _struct_entry("libcase.so", _BYTE_B, _STRUCT_1)
    peers = [
        _manifest_row("single-alias-exact", native=[other]),
        _manifest_row("single-alias-variant", native=[variant]),
    ]
    raw = _manifest_row("single-alias-source", native=[measured])
    projection = corpus.manifest_entry({"meta": {**raw, "native_lib_hashes": [measured]}})
    (projected,) = projection["native_lib_hashes"]
    assert projected["native_aliases"] == ["libhermes.so"]
    for row in (raw, {**raw, "native_lib_hashes": [projected]}):
        assert _rank_measured_fixture([*peers, row], limit=None)["count"] == 0


def test_later_conflict_does_not_restore_known_shared_structure() -> None:
    weak_bytes = _sample("weak measurements")
    peers = [
        _manifest_row("weak structure peer one", native=[_struct_entry("libbiz.so", _BYTE_A, _STRUCT_1)]),
        _manifest_row("weak structure peer two", native=[_struct_entry("libbiz.so", _BYTE_B, _STRUCT_1)]),
    ]
    weak = _manifest_row("weak structure", native=[_struct_entry("libhermes.so", weak_bytes, _STRUCT_1)])
    later = _manifest_row("later disagreement", native=[_struct_entry("libhermes.so", weak_bytes, _STRUCT_2)])
    assert _rank_measured_fixture(peers, limit=None)["count"] == 1
    assert _rank_measured_fixture([*peers, weak], limit=None)["count"] == 0
    assert _rank_measured_fixture([*peers, weak, later], limit=None)["count"] == 0
    (merged,) = corpus.manifest_entry({
        "meta": {**weak, "native_lib_hashes": [*weak["native_lib_hashes"], *later["native_lib_hashes"]]},
    })["native_lib_hashes"]
    assert merged["struct_status"] == "conflict"
    assert set(merged["struct_conflict_exclusions"]) == {_STRUCT_1, _STRUCT_2}
    assert _rank_measured_fixture(
        [*peers, {**weak, "native_lib_hashes": [merged]}], limit=None,
    )["count"] == 0
    malformed = {**later["native_lib_hashes"][0], "struct_status": "ok", "struct_sha256": "bad"}
    (invalid,) = corpus.manifest_entry({
        "meta": {**weak, "native_lib_hashes": [*weak["native_lib_hashes"], malformed]},
    })["native_lib_hashes"]
    assert invalid["struct_invalid_shape"] is True
    assert invalid["struct_conflict_exclusions"] == [_STRUCT_1]
    assert _rank_measured_fixture(
        [*peers, {**weak, "native_lib_hashes": [invalid]}], limit=None,
    )["count"] == 0


def test_projection_retains_exclusions_alongside_failure_and_marks_overflow() -> None:
    weak_byte = _sample("exclusion observations")
    claims = [
        {
            "name": "libhermes.so", "sha256": weak_byte, "alias_coverage": "incomplete",
            "struct_schema": nf._STRUCT_SCHEMA_VERSION, "struct_status": "unavailable",
            "struct_exclusion_sha256": digest,
        }
        for digest in [_STRUCT_1, *(_sample(f"another exclusion {i}") for i in range(17))]
    ]
    failure = {
        "name": "libhermes.so", "sha256": weak_byte,
        "struct_schema": nf._STRUCT_SCHEMA_VERSION, "struct_status": "malformed",
    }
    peers = [
        _manifest_row("excluded peer one", native=[_struct_entry("libbiz.so", _BYTE_A, _STRUCT_1)]),
        _manifest_row("excluded peer two", native=[_struct_entry("libbiz.so", _BYTE_B, _STRUCT_1)]),
    ]
    for observed in (claims[:1] + [failure], claims):
        raw = _manifest_row("exclusion observations", native=observed)
        (entry,) = corpus.manifest_entry({"meta": raw})["native_lib_hashes"]
        assert entry["struct_status"] == "conflict"
        if len(observed) > 2:
            assert entry["struct_conflict_exclusions_truncated"] is True
        else:
            assert entry["struct_conflict_exclusions"] == [_STRUCT_1]
        projected = {**raw, "native_lib_hashes": [entry]}
        assert _rank_measured_fixture([*peers, raw], limit=None)["count"] == 0
        assert _rank_measured_fixture([*peers, projected], limit=None)["count"] == 0


def test_raw_and_projected_disagreeing_exclusion_invalidates_structure() -> None:
    original = _struct_entry("libcase.so", _BYTE_A, _STRUCT_1)
    peer = _struct_entry("libcase.so", _BYTE_B, _STRUCT_1)
    contradictory = {
        **original, "alias_coverage": "incomplete", "struct_exclusion_sha256": _STRUCT_2,
    }
    peers = [
        _manifest_row("disagreement-one", native=[original]),
        _manifest_row("disagreement-two", native=[peer]),
    ]
    raw = _manifest_row("incomplete-disagreement", native=[contradictory])
    projected = corpus.manifest_entry({"meta": {**raw, "native_lib_hashes": [contradictory]}})
    assert projected["native_lib_hashes"][0]["struct_invalid_shape"] is True
    for row in (raw, {**raw, "native_lib_hashes": projected["native_lib_hashes"]}):
        assert not any(
            match["kind"] == "struct_sha256"
            for candidate in _rank_measured_fixture([*peers, row], limit=None)["candidates"]
            for evidence in candidate["supporting_evidence"]
            for match in evidence["matches"]
        )


def test_non_success_and_unknown_version_struct_claims_are_ignored() -> None:
    report = {
        "meta": {
            "sample_sha256": _SAMPLE_A,
            "tool_version": "2.2.1",
            "ruleset_digest": "rules",
            "native_lib_hashes": [
                {
                    "name": "libnonok.so",
                    "sha256": _BYTE_A,
                    "size": 100,
                    "struct_sha256": _STRUCT_1,
                    "struct_status": "malformed",
                    "struct_schema": nf._STRUCT_SCHEMA_VERSION,
                },
                {
                    "name": "libunknownver.so",
                    "sha256": _BYTE_B,
                    "size": 200,
                    "struct_sha256": _STRUCT_1,
                    "struct_status": "ok",
                    "struct_schema": "elf-struct-v99",
                },
                {
                    "name": "libunversioned.so",
                    "sha256": _BYTE_C,
                    "size": 300,
                    "struct_sha256": _STRUCT_1,
                },
            ],
        }
    }
    entry = corpus.manifest_entry(report)
    by_sha = {row["sha256"]: row for row in entry["native_lib_hashes"]}
    assert by_sha[_BYTE_A] == {
        "name": "libnonok.so",
        "sha256": _BYTE_A,
        "size": 100,
        "struct_status": "conflict",
        "struct_schema": nf._STRUCT_SCHEMA_VERSION,
        "struct_invalid_shape": True,
    }
    assert "struct_sha256" not in by_sha[_BYTE_A]
    for sha in (_BYTE_B, _BYTE_C):
        assert "struct_sha256" not in by_sha[sha]
        assert "struct_status" not in by_sha[sha]
        assert "struct_schema" not in by_sha[sha]
    assert "struct_invalid_shape" not in by_sha[_BYTE_B]
    assert by_sha[_BYTE_C]["struct_invalid_shape"] is True

    for bad_a, bad_b, expected_invalid_shape in (
        (
            _struct_entry("libbiz.so", _BYTE_A, _STRUCT_1, status="malformed"),
            _struct_entry("libbiz.so", _BYTE_B, _STRUCT_1, status="malformed"),
            True,
        ),
        (
            _struct_entry("libbiz.so", _BYTE_A, _STRUCT_1, schema="elf-struct-v99"),
            _struct_entry("libbiz.so", _BYTE_B, _STRUCT_1, schema="elf-struct-v99"),
            False,
        ),
        (
            {"name": "libbiz.so", "sha256": _BYTE_A, "struct_sha256": _STRUCT_1},
            {"name": "libbiz.so", "sha256": _BYTE_B, "struct_sha256": _STRUCT_1},
            True,
        ),
    ):
        standalone = [
            _manifest_row("s1", native=[bad_a]),
            _manifest_row("s2", native=[bad_b]),
        ]
        assert _rank_measured_fixture(standalone, limit=None)["candidates"] == []

        paired = [
            _manifest_row("s1", sign=_SIGN, native=[bad_a]),
            _manifest_row("s2", sign=_SIGN, native=[bad_b]),
        ]
        ranked = _rank_measured_fixture(paired, limit=None)
        cand = ranked["candidates"][0]
        assert cand["review_priority_score"] == 45
        assert [row["family"] for row in cand["supporting_evidence"]] == ["signing"]
        assert not any(cap["code"] == "invalid_feature_fields" for cap in cand["score_caps"])
        assert ("optional native structure claims were malformed" in (ranked["candidate_generation"]["note"] or "")) is expected_invalid_shape


def test_conflicting_valid_struct_claims_for_same_byte_sha_are_ignored_in_both_orders() -> None:
    claim_1 = {
        "name": "libbiz.so",
        "sha256": _BYTE_A,
        "size": 100,
        "struct_sha256": _STRUCT_1,
        "struct_status": "ok",
        "struct_schema": nf._STRUCT_SCHEMA_VERSION,
    }
    claim_2 = {
        "name": "libbiz.so",
        "sha256": _BYTE_A,
        "size": 100,
        "struct_sha256": _STRUCT_2,
        "struct_status": "ok",
        "struct_schema": nf._STRUCT_SCHEMA_VERSION,
    }
    for claims in ([claim_1, claim_2], [claim_2, claim_1]):
        report = {
            "meta": {
                "sample_sha256": _SAMPLE_A,
                "tool_version": "2.2.1",
                "ruleset_digest": "rules",
                "native_lib_hashes": claims,
            }
        }
        entry = corpus.manifest_entry(report)
        assert entry["native_lib_hashes"] == [
            {
                "name": "libbiz.so",
                "sha256": _BYTE_A,
                "size": 100,
                "struct_status": "conflict",
                "struct_schema": nf._STRUCT_SCHEMA_VERSION,
                "struct_conflict_exclusions": [_STRUCT_1, _STRUCT_2],
            }
        ]

    rev1 = _manifest_row("s1", native=[_struct_entry("libbiz.so", _BYTE_A, _STRUCT_1)])
    rev2 = _manifest_row("s1", native=[_struct_entry("libbiz.so", _BYTE_A, _STRUCT_2)])
    peer1 = _manifest_row("s2", native=[_struct_entry("libbiz.so", _BYTE_B, _STRUCT_1)])
    peer2 = _manifest_row("s3", native=[_struct_entry("libbiz.so", _BYTE_C, _STRUCT_2)])

    res_fwd = _rank_measured_fixture([rev1, rev2, peer1, peer2], limit=None)
    res_rev = _rank_measured_fixture([rev2, rev1, peer1, peer2], limit=None)
    assert res_fwd["candidates"] == []
    assert res_rev["candidates"] == []
    assert res_fwd == res_rev

    collapsed_fwd = _collapse_measured_fixture([rev1, rev2])
    collapsed_rev = _collapse_measured_fixture([rev2, rev1])
    assert collapsed_fwd == collapsed_rev
    assert collapsed_fwd[0].native_sha256 == (_BYTE_A,)
    assert collapsed_fwd[0].native_struct_sha256 == ()


def test_only_attributable_cross_sample_conflicts_veto_structure() -> None:
    """Conflicting recognized structure claims for the same byte SHA fail closed corpus-wide."""
    byte_d = _sample("byte-d")
    entries = [
        _manifest_row("s1", native=[_struct_entry("libalpha.so", _BYTE_A, _STRUCT_1)]),
        _manifest_row("s2", native=[_struct_entry("libbravo.so", _BYTE_A, _STRUCT_2)]),
        _manifest_row("s3", native=[_struct_entry("libcharlie.so", _BYTE_B, _STRUCT_1)]),
        _manifest_row("s4", native=[_struct_entry("libdelta.so", _BYTE_C, _STRUCT_2)]),
        _manifest_row("s5", native=[_struct_entry("libecho.so", byte_d, _STRUCT_1)]),
    ]
    ctx = linkage.fit_linkage_preprocessing_context(entries)
    assert _BYTE_A not in ctx.renamed_native_sha256
    assert _STRUCT_1 in ctx.renamed_native_struct_sha256
    assert _STRUCT_2 not in ctx.renamed_native_struct_sha256

    with_third_byte_rename = [
        *entries,
        _manifest_row("s6", native=[_struct_entry("libfoxtrot.so", _BYTE_A, _STRUCT_1)]),
    ]
    ctx_renamed = linkage.fit_linkage_preprocessing_context(with_third_byte_rename)
    assert _BYTE_A in ctx_renamed.renamed_native_sha256
    assert _STRUCT_1 in ctx_renamed.renamed_native_struct_sha256

    res_fwd = _rank_measured_fixture(entries, limit=None)
    res_rev = _rank_measured_fixture(list(reversed(entries)), limit=None)
    assert res_fwd == res_rev

    by_pair = {
        frozenset((c["left"]["sample_sha256"], c["right"]["sample_sha256"])): c
        for c in res_fwd["candidates"]
    }
    assert set(by_pair) == {
        frozenset((_sample("s1"), _sample("s2"))),
    }
    exact_cand = by_pair[frozenset((_sample("s1"), _sample("s2")))]
    assert exact_cand["review_priority_score"] == 50
    assert [(m["kind"], m["value"]) for m in exact_cand["supporting_evidence"][0]["matches"]] == [
        ("sha256", _BYTE_A)
    ]
    assert all(cap["code"] != "invalid_feature_fields" for cap in exact_cand["score_caps"])
    before_conflict = [entries[index] for index in (0, 2, 4)]
    assert _rank_measured_fixture(before_conflict, limit=None)["count"] == 0

    # Synthetic sample identity claiming conflicting struct for _BYTE_A rejects _BYTE_A's struct
    # on real samples too while preserving exact-byte evidence.
    synthetic_row = {
        **_manifest_row("s1", native=[_struct_entry("libalpha.so", _BYTE_A, _STRUCT_2)]),
        "sample_sha256": "nosha-0123456789abcdef",
        "sample_sha256_synthetic": True,
    }
    real_a = _manifest_row("s1", native=[_struct_entry("libalpha.so", _BYTE_A, _STRUCT_1)])
    real_b = _manifest_row("s2", native=[_struct_entry("libbravo.so", _BYTE_B, _STRUCT_1)])
    syn_res = _rank_measured_fixture([synthetic_row, real_a, real_b], limit=None)
    valid_only = _rank_measured_fixture([real_a, real_b], limit=None)
    assert len(valid_only["candidates"]) == 1
    assert syn_res["candidates"] == valid_only["candidates"]
    collapsed_syn = {
        s.sample_sha256: s
        for s in _collapse_measured_fixture([synthetic_row, real_a, real_b])
    }
    assert collapsed_syn[_sample("s1")].native_sha256 == (_BYTE_A,)
    assert collapsed_syn[_sample("s1")].native_struct_sha256 == (_STRUCT_1,)

    # Recognized non-ok claim (malformed) conflicts with ok claim on the same byte SHA.
    malformed_peer = _manifest_row(
        "s2",
        native=[
            {
                "name": "libalpha.so",
                "sha256": _BYTE_A,
                "struct_sha256": None,
                "struct_status": "malformed",
                "struct_schema": nf._STRUCT_SCHEMA_VERSION,
            }
        ],
    )
    peer_variant = _manifest_row("s3", native=[_struct_entry("libalpha.so", _BYTE_B, _STRUCT_1)])
    nonok_res = _rank_measured_fixture([real_a, malformed_peer, peer_variant], limit=None)
    assert len(nonok_res["candidates"]) == 1
    nonok_cand = nonok_res["candidates"][0]
    assert {
        nonok_cand["left"]["sample_sha256"],
        nonok_cand["right"]["sample_sha256"],
    } == {_sample("s1"), _sample("s2")}
    assert nonok_cand["review_priority_score"] == 50

    # Unassessed legacy / unavailable sibling does NOT conflict with a recognized ok claim.
    legacy_peer = _manifest_row(
        "s2",
        native=[{"name": "libalpha.so", "sha256": _BYTE_A}],
    )
    unavail_peer = _manifest_row(
        "s4",
        native=[
            {
                "name": "libalpha.so",
                "sha256": _BYTE_A,
                "struct_sha256": None,
                "struct_status": "unavailable",
                "struct_schema": nf._STRUCT_SCHEMA_VERSION,
            }
        ],
    )
    unassessed_res = _rank_measured_fixture(
        [real_a, legacy_peer, unavail_peer, peer_variant], limit=None
    )
    unassessed_pairs = {
        frozenset((c["left"]["sample_sha256"], c["right"]["sample_sha256"])): c
        for c in unassessed_res["candidates"]
    }
    assert frozenset((_sample("s1"), _sample("s3"))) in unassessed_pairs
    assert unassessed_pairs[frozenset((_sample("s1"), _sample("s3")))]["review_priority_score"] == 25
    assert frozenset((_sample("s1"), _sample("s2"))) in unassessed_pairs
    assert unassessed_pairs[frozenset((_sample("s1"), _sample("s2")))]["review_priority_score"] == 50


def test_report_to_manifest_preserves_struct_conflict_and_failure_across_revisions_and_samples() -> None:
    def _report_manifest(
        sample_label: str,
        native_rows: list[dict[str, Any]],
        *,
        tool_version: str = "2.2.1",
    ) -> dict[str, Any]:
        return corpus.manifest_entry(
            {
                "meta": {
                    "sample_sha256": _sample(sample_label),
                    "tool_version": tool_version,
                    "ruleset_digest": "rules",
                    "repack_identity": {"verdict": "self_built"},
                    "native_lib_hashes": native_rows,
                }
            }
        )

    ok_a_1 = {
        "name": "libbiz.so",
        "sha256": _BYTE_A,
        "size": 100,
        "struct_sha256": _STRUCT_1,
        "struct_status": "ok",
        "struct_schema": nf._STRUCT_SCHEMA_VERSION,
    }
    ok_a_2 = {**ok_a_1, "struct_sha256": _STRUCT_2}
    ok_b_1 = {**ok_a_1, "sha256": _BYTE_B}

    # Contradictory recognized rows in one report project a safe conflict marker (no digest)
    # that suppresses conflicting ok structure across revisions/samples while keeping byte SHA.
    conflict_rev1 = _report_manifest("r_s1", [ok_a_1, ok_a_2], tool_version="2.2.1")
    assert conflict_rev1["native_lib_hashes"] == [
        {
            "name": "libbiz.so",
            "sha256": _BYTE_A,
            "size": 100,
            "struct_status": "conflict",
            "struct_schema": nf._STRUCT_SCHEMA_VERSION,
            "struct_conflict_exclusions": [_STRUCT_1, _STRUCT_2],
        }
    ]
    ok_rev2 = _report_manifest("r_s1", [ok_a_1], tool_version="2.2.2")
    ok_peer = _report_manifest("r_s2", [ok_a_1])
    variant_peer = _report_manifest("r_s3", [ok_b_1])
    conflict_rows = [conflict_rev1, ok_rev2, ok_peer, variant_peer]
    res_fwd = _rank_measured_fixture(conflict_rows, limit=None)
    res_rev = _rank_measured_fixture(list(reversed(conflict_rows)), limit=None)
    assert res_fwd == res_rev
    assert res_fwd["count"] == 1
    cand = res_fwd["candidates"][0]
    assert {cand["left"]["sample_sha256"], cand["right"]["sample_sha256"]} == {
        _sample("r_s1"),
        _sample("r_s2"),
    }
    assert cand["review_priority_score"] == 50
    assert [(m["kind"], m["value"]) for m in cand["supporting_evidence"][0]["matches"]] == [
        ("sha256", _BYTE_A)
    ]
    assert all(cap["code"] != "invalid_feature_fields" for cap in cand["score_caps"])

    # Clean recognized failure markers (malformed / generic_only) also survive manifest projection
    # without a digest and suppress conflicting ok structure while retaining exact byte SHA.
    for failure_status in ("malformed", "generic_only"):
        fail_row = _report_manifest(
            "f_s1",
            [
                {
                    "name": "libbiz.so",
                    "sha256": _BYTE_A,
                    "size": 100,
                    "struct_sha256": None,
                    "struct_status": failure_status,
                    "struct_schema": nf._STRUCT_SCHEMA_VERSION,
                }
            ],
        )
        assert fail_row["native_lib_hashes"] == [
            {
                "name": "libbiz.so",
                "sha256": _BYTE_A,
                "size": 100,
                "struct_status": failure_status,
                "struct_schema": nf._STRUCT_SCHEMA_VERSION,
            }
        ]
        fail_res = _rank_measured_fixture(
            [fail_row, _report_manifest("f_s2", [ok_a_1]), _report_manifest("f_s3", [ok_b_1])],
            limit=None,
        )
        assert fail_res["count"] == 1
        fail_cand = fail_res["candidates"][0]
        assert {fail_cand["left"]["sample_sha256"], fail_cand["right"]["sample_sha256"]} == {
            _sample("f_s1"),
            _sample("f_s2"),
        }
        assert fail_cand["review_priority_score"] == 50
        assert all(cap["code"] != "invalid_feature_fields" for cap in fail_cand["score_caps"])

    # Truly unassessed unavailable and legacy rows remain bare exact-byte and non-conflicting.
    unavail_row = _report_manifest(
        "u_s1",
        [
            {
                "name": "libbiz.so",
                "sha256": _BYTE_A,
                "size": 100,
                "struct_sha256": None,
                "struct_status": "unavailable",
                "struct_schema": nf._STRUCT_SCHEMA_VERSION,
            }
        ],
    )
    legacy_row = _report_manifest("u_s2", [{"name": "libbiz.so", "sha256": _BYTE_A, "size": 100}])
    assert unavail_row["native_lib_hashes"] == [{"name": "libbiz.so", "sha256": _BYTE_A, "size": 100}]
    assert legacy_row["native_lib_hashes"] == [{"name": "libbiz.so", "sha256": _BYTE_A, "size": 100}]
    unassessed_manifest_res = _rank_measured_fixture(
        [unavail_row, legacy_row, _report_manifest("u_s3", [ok_a_1]), _report_manifest("u_s4", [ok_b_1])],
        limit=None,
    )
    by_pair = {
        frozenset((c["left"]["sample_sha256"], c["right"]["sample_sha256"])): c
        for c in unassessed_manifest_res["candidates"]
    }
    assert by_pair[frozenset((_sample("u_s3"), _sample("u_s4")))]["review_priority_score"] == 25
    assert by_pair[frozenset((_sample("u_s1"), _sample("u_s3")))]["review_priority_score"] == 50
    assert by_pair[frozenset((_sample("u_s2"), _sample("u_s3")))]["review_priority_score"] == 50


def test_weak_struct_match_does_not_lift_broad_exact_byte_cap() -> None:
    entries = [
        _manifest_row(
            f"s{i}",
            cases=(f"case-{i}",),
            native=[
                _struct_entry("libbroad.so", _BYTE_A, _STRUCT_1),
                *(
                    [_struct_entry("libvariant.so", _BYTE_B if i == 1 else _BYTE_C, _STRUCT_2)]
                    if i in (1, 2)
                    else []
                ),
            ],
        )
        for i in range(1, 6)
    ]
    result = _rank_measured_fixture(entries, limit=None)
    pair_ids = {_sample("s1"), _sample("s2")}
    pair = next(
        row
        for row in result["candidates"]
        if {row["left"]["sample_sha256"], row["right"]["sample_sha256"]} == pair_ids
    )
    assert pair["uncapped_score"] == 50
    assert pair["review_priority_score"] == 49
    caps = {cap["code"]: cap for cap in pair["score_caps"]}
    assert caps["broad_shared_anchor_only"]["cap"] == 49
    assert [a["kind"] for a in caps["broad_shared_anchor_only"]["anchors"]] == ["sha256"]
    [supplemental] = pair["supplemental_evidence"]
    assert supplemental["family"] == "native"
    assert supplemental["strength"] == "weak"
    assert supplemental["weight"] == 0
    assert [(m["kind"], m["value"]) for m in supplemental["matches"]] == [
        ("struct_sha256", _STRUCT_2)
    ]


def test_evidence_values_omit_hides_structural_digests(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(linkage_review, "rank_link_candidates", _rank_measured_fixture)
    packer_struct = _sample("packer-struct-digest")
    weak_entries = [
        _manifest_row(
            "s1",
            cases=("case-a",),
            native=[_struct_entry("libbiz.so", _BYTE_A, _STRUCT_1)],
        ),
        _manifest_row(
            "s2",
            cases=("case-b",),
            native=[_struct_entry("libbiz.so", _BYTE_B, _STRUCT_1)],
        ),
    ]
    weak_omitted = linkage_review.explain_link_candidate(
        weak_entries, _sample("s1"), _sample("s2"), evidence_values="omit"
    )
    assert weak_omitted["lookup_status"] == "found"
    assert _STRUCT_1 not in json.dumps(weak_omitted)
    assert weak_omitted["candidate"]["supporting_evidence"] == [
        {
            "family": "native",
            "strength": "weak",
            "weight": 25,
            "match_count": 1,
            "values_omitted": True,
        }
    ]

    mixed_entries = [
        _manifest_row(
            "m1",
            cases=("case-a",),
            native=[
                _struct_entry("libexact.so", _BYTE_A, _STRUCT_1),
                _struct_entry("libvariant.so", _BYTE_B, _STRUCT_2),
                _struct_entry("libDexHelper.so", _sample("pbyte-1"), packer_struct),
            ],
        ),
        _manifest_row(
            "m2",
            cases=("case-b",),
            native=[
                _struct_entry("libexact.so", _BYTE_A, _STRUCT_1),
                _struct_entry("libvariant.so", _BYTE_C, _STRUCT_2),
                _struct_entry("librenamed.so", _sample("pbyte-2"), packer_struct),
            ],
        ),
    ]
    raw = linkage_review.explain_link_candidate(
        mixed_entries, _sample("m1"), _sample("m2"), evidence_values="raw"
    )
    raw_text = json.dumps(raw)
    assert _BYTE_A in raw_text
    assert _STRUCT_2 in raw_text
    assert packer_struct in raw_text

    omitted = linkage_review.explain_link_candidate(
        mixed_entries, _sample("m1"), _sample("m2"), evidence_values="omit"
    )
    omitted_text = json.dumps(omitted)
    for secret in (_BYTE_A, _STRUCT_1, _STRUCT_2, packer_struct):
        assert secret not in omitted_text
    assert all(item["values_omitted"] is True and "matches" not in item
               for item in omitted["candidate"].get("supplemental_evidence", []))
    assert omitted["candidate"]["excluded_evidence"] == [
        {
            "family": "native",
            "kind": "struct_sha256",
            "weight": 0,
            "reason_category": "packer",
            "value_omitted": True,
        }
    ]

    groups = linkage_review.build_review_groups(
        mixed_entries, min_score=50, evidence_values="omit"
    )
    assert groups["review_group_count"] == 1
    groups_text = json.dumps(groups)
    for secret in (_BYTE_A, _STRUCT_1, _STRUCT_2, packer_struct):
        assert secret not in groups_text


def test_struct_linkage_is_compatible_with_ml_features_and_review_projections(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(linkage_review, "rank_link_candidates", _rank_measured_fixture)
    entries = [
        _manifest_row(
            "s1",
            cases=("case-a",),
            native=[_struct_entry("libbiz.so", _BYTE_A, _STRUCT_1)],
        ),
        _manifest_row(
            "s2",
            cases=("case-b",),
            native=[_struct_entry("libbiz.so", _BYTE_B, _STRUCT_1)],
        ),
    ]
    result = _rank_measured_fixture(entries, limit=None)
    candidate = result["candidates"][0]

    features = linkage_ml.extract_pair_features(candidate)
    assert tuple(features) == linkage_ml.PAIR_FEATURE_NAMES
    assert features["support_native"] == 1.0
    assert features["weight_native"] == 25.0

    explained = linkage_review.explain_link_candidate(
        entries,
        _sample("s1"),
        _sample("s2"),
        evidence_values="omit",
    )
    assert explained["lookup_status"] == "found"
    assert explained["candidate"]["review_priority_score"] == 25
    assert _STRUCT_1 not in json.dumps(explained)


def test_elf_struct_fingerprint_unavailable_when_export_limit_is_exceeded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pytest.importorskip("elftools")

    shared_export = ("Java_com_demo_Core_alpha", "global", "func", "default", True)
    elf_v1 = _build_synthetic_elf64(
        symbols=[
            shared_export,
            ("Java_com_demo_Core_beta", "global", "func", "default", True),
        ],
        imports=["libc.so"],
        rodata_payload=b"fixture\x00",
    )
    elf_v2 = _build_synthetic_elf64(
        symbols=[
            shared_export,
            ("Java_com_demo_Core_gamma", "global", "func", "default", True),
        ],
        imports=["libc.so"],
        rodata_payload=b"fixture\x00",
    )

    with monkeypatch.context() as scoped:
        scoped.setattr(nf, "_MAX_EXPORTS", 1)
        assert compute_elf_struct_fingerprint(elf_v1) == (None, "unavailable")
        assert compute_elf_struct_fingerprint(elf_v2) == (None, "unavailable")


def test_later_sample_alias_coverage_suppresses_older_native_evidence() -> None:
    def revision(version: str, native: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "schema_version": "1.2",
            "analysis_status": "complete",
            "completeness": 1.0,
            "package_name": "com.demo.revised",
            "meta": {
                "sample_sha256": _sample("revised"),
                "tool_version": version,
                "ruleset_digest": "rules",
                "repack_identity": {"verdict": "self_built"},
                "native_lib_hashes": native,
            },
            "leads": [],
            "endpoints": [],
            "findings": [],
        }

    older = corpus.manifest_entry(
        revision("2.2.1", [_struct_entry("libbiz.so", _BYTE_A, _STRUCT_1)])
    )
    later_report = revision("2.2.2", [])
    baseline_later = corpus.manifest_entry(later_report)
    later_report["meta"]["native_alias_coverage"] = "incomplete"
    marked_later = corpus.manifest_entry(later_report)
    exact_peer = _manifest_row(
        "exact-peer",
        cases=("case-b",),
        native=[_struct_entry("libbiz.so", _BYTE_A, _STRUCT_1)],
    )
    structural_peer = _manifest_row(
        "structural-peer",
        cases=("case-c",),
        native=[_struct_entry("libbiz.so", _BYTE_B, _STRUCT_1)],
    )

    def has_native_support(rows: list[dict[str, Any]]) -> bool:
        ranked = _rank_measured_fixture(rows, limit=None)
        return any(
            evidence["family"] == "native" and evidence["weight"] > 0
            for candidate in ranked["candidates"]
            for evidence in candidate["supporting_evidence"]
        )

    for peer in (exact_peer, structural_peer):
        assert has_native_support([older, baseline_later, peer])
        assert not has_native_support([older, marked_later, peer])
        assert not has_native_support([marked_later, older, peer])


def test_end_to_end_synthetic_elf_to_corpus_to_linkage() -> None:
    pytest.importorskip("elftools")

    elf_v1 = _build_synthetic_elf64(
        symbols=[("Java_com_demo_Core_decryptConfig", "global", "func", "default", True)],
        imports=["libc.so", "liblog.so"],
        rodata_payload=b"https://v1.example/cfg\x00",
    )
    elf_v2 = _build_synthetic_elf64(
        symbols=[("Java_com_demo_Core_decryptConfig", "global", "func", "default", True)],
        imports=["liblog.so", "libc.so"],
        rodata_payload=b"https://v2.example/cfg-updated-payload\x00",
        trailing_overlay=b"repack-watermark",
    )

    def _analyze_to_manifest(
        sample_label: str,
        so_bytes: bytes,
        paths: tuple[str, ...] = ("lib/arm64-v8a/libdemocore.so",),
        *,
        independent_raw_rows: bool = False,
        expect_incomplete_alias_coverage: bool = False,
        legacy_native_hash: bool = False,
        unknown_struct_schema: bool = False,
        failed_path: str | None = None,
    ) -> dict[str, Any]:
        ctx = _BoundedFakeContext(
            files={path: so_bytes for path in paths},
            native_libs=list(paths),
            forced_reasons={failed_path: "read_failure"} if failed_path else {},
        )
        res = NativeFingerprintAnalyzer().analyze(ctx)
        report = {
            "schema_version": "1.2",
            "analysis_status": "complete",
            "completeness": 1.0,
            "package_name": f"com.demo.{sample_label}",
            "meta": {
                "sample_sha256": _sample(sample_label),
                "tool_version": "2.2.1",
                "ruleset_digest": "rules",
                "repack_identity": {"verdict": "self_built"},
                **res.meta,
            },
            "leads": [],
            "endpoints": [],
            "findings": [],
        }
        if independent_raw_rows:
            raw_rows = []
            for path in paths:
                single_ctx = _BoundedFakeContext(files={path: so_bytes}, native_libs=[path])
                single_res = NativeFingerprintAnalyzer().analyze(single_ctx)
                (raw_row,) = single_res.meta["native_lib_hashes"]
                raw_rows.append(raw_row)
            first, second = raw_rows
            assert first["sha256"] == second["sha256"]
            assert first["struct_sha256"] == second["struct_sha256"]
            report["meta"]["native_lib_hashes"] = raw_rows
        if expect_incomplete_alias_coverage:
            (report_hash,) = report["meta"]["native_lib_hashes"]
            assert report_hash["alias_coverage"] == "incomplete"
            assert report_hash["struct_status"] == "unavailable"
            assert not report_hash.get("struct_sha256")
        if legacy_native_hash:
            (report_hash,) = report["meta"]["native_lib_hashes"]
            legacy_hash = {key: report_hash[key] for key in ("name", "sha256", "size")}
            if "alias_coverage" in report_hash:
                legacy_hash["alias_coverage"] = report_hash["alias_coverage"]
            report["meta"]["native_lib_hashes"] = [legacy_hash]
        if unknown_struct_schema:
            (report_hash,) = report["meta"]["native_lib_hashes"]
            report_hash["struct_schema"] = "unknown-test-schema"
        return corpus.manifest_entry(report)

    row1 = _analyze_to_manifest("e2e-v1", elf_v1)
    row2 = _analyze_to_manifest("e2e-v2", elf_v2)

    aliases = tuple(f"lib/arm64-v8a/liboverflow{i:02}.so" for i in range(34))
    alias_overflow_row = _analyze_to_manifest(
        "known-alias-overflow", elf_v1, aliases, expect_incomplete_alias_coverage=True,
    )
    (measured_overflow,) = alias_overflow_row["native_lib_hashes"]
    assert measured_overflow["native_aliases_overflow"] is True
    assert len(measured_overflow["native_aliases"]) <= corpus.NATIVE_ALIAS_LIMIT
    assert _rank_measured_fixture([row1, row2], limit=None)["count"] == 1
    assert _rank_measured_fixture([row1, row2, alias_overflow_row], limit=None)["count"] == 0

    unread_path = "lib/x86_64/libother.so"
    with_unread_alias = _analyze_to_manifest(
        "e2e-unresolved-alias",
        elf_v1,
        ("lib/arm64-v8a/libdemocore.so", unread_path),
        failed_path=unread_path,
        expect_incomplete_alias_coverage=True,
    )
    assert _rank_measured_fixture([with_unread_alias, row2], limit=None)["count"] == 0

    shared_byte = hashlib.sha256(b"third-sample associated bytes").hexdigest()
    marker = {"name": "libdemocore.so", "sha256": shared_byte, "alias_coverage": "incomplete"}
    left = {**row1, "native_lib_hashes": [*row1["native_lib_hashes"], marker]}
    right = {
        **row2, "native_lib_hashes": [
            *row2["native_lib_hashes"], {"name": marker["name"], "sha256": shared_byte},
        ],
    }
    digest = row1["native_lib_hashes"][0]["struct_sha256"]
    elsewhere = _manifest_row(
        "third-association", native=[_struct_entry("libdemocore.so", shared_byte, digest)],
    )

    def has_variant_match(entries: list[dict[str, Any]]) -> bool:
        pair_ids = {left["sample_sha256"], right["sample_sha256"]}
        for candidate in _rank_measured_fixture(entries, limit=None)["candidates"]:
            if pair_ids != {candidate[side]["sample_sha256"] for side in ("left", "right")}:
                continue
            return any(
                match["kind"] == "struct_sha256"
                for evidence in candidate["supporting_evidence"]
                for match in evidence["matches"]
            )
        return False

    assert has_variant_match([left, right])
    assert not has_variant_match([left, right, elsewhere])

    (excluded_row,) = with_unread_alias["native_lib_hashes"]
    padded = {
        **excluded_row, "struct_status": " unavailable ", "struct_schema": " elf-struct-v1 ",
    }
    assert nf._STRUCT_SCHEMA_VERSION == padded["struct_schema"].strip()
    assert linkage._native_struct_negative_digest(padded) == excluded_row["struct_exclusion_sha256"]

    first_name = _analyze_to_manifest("struct-rename-one", elf_v1, ("lib/arm64-v8a/libone.so",))
    second_name = _analyze_to_manifest("struct-rename-two", elf_v2, ("lib/arm64-v8a/libtwo.so",))
    third_name = _analyze_to_manifest(
        "struct-rename-three",
        elf_v1 + b"unrelated fixture metadata",
        ("lib/arm64-v8a/libthree.so", unread_path),
        expect_incomplete_alias_coverage=True,
        failed_path=unread_path,
    )
    assert _rank_measured_fixture([first_name, second_name], limit=None)["count"] == 1
    assert _rank_measured_fixture([first_name, second_name, third_name], limit=None)["count"] == 0

    for aliases in (("libone.so", "libthree.so"), ("libthree.so", "libone.so")):
        aliased = _analyze_to_manifest(
            "struct-observed-aliases", elf_v1 + b"different synthetic bytes",
            (f"lib/arm64-v8a/{aliases[0]}", f"lib/x86_64/{aliases[1]}"),
        )
        (alias_entry,) = aliased["native_lib_hashes"]
        assert alias_entry["native_aliases"] == ["libone.so", "libthree.so"]
        assert _rank_measured_fixture([first_name, second_name, aliased], limit=None)["count"] == 0

    (excluded,) = third_name["native_lib_hashes"]
    base_left = {
        **row1, "native_lib_hashes": [*row1["native_lib_hashes"], excluded],
    }
    base_right = {
        **row2,
        "native_lib_hashes": [
            *row2["native_lib_hashes"],
            {"name": excluded["name"], "sha256": excluded["sha256"]},
        ],
    }
    pair = _rank_measured_fixture([base_left, base_right], limit=None)
    assert not any(
        match["kind"] == "struct_sha256"
        for candidate in pair["candidates"]
        for evidence in candidate["supporting_evidence"]
        for match in evidence["matches"]
    )

    assert row1["native_lib_hashes"][0]["sha256"] != row2["native_lib_hashes"][0]["sha256"]
    assert (
        row1["native_lib_hashes"][0]["struct_sha256"]
        == row2["native_lib_hashes"][0]["struct_sha256"]
    )

    ranked = _rank_measured_fixture([row1, row2], limit=None)
    assert ranked["count"] == 1
    cand = ranked["candidates"][0]
    assert cand["review_priority_score"] == 25
    assert cand["supporting_evidence"][0]["strength"] == "weak"
    assert cand["supporting_evidence"][0]["matches"][0]["kind"] == "struct_sha256"

    row3 = _analyze_to_manifest(
        "e2e-hermes-distinct",
        elf_v1 + b"fixture metadata",
        ("lib/arm64-v8a/libhermes.so",),
    )
    (row3_hash,) = row3["native_lib_hashes"]
    assert row3_hash["name"] == "libhermes.so"
    for row in (row1, row2):
        (native_hash,) = row["native_lib_hashes"]
        assert row3_hash["sha256"] != native_hash["sha256"]
        assert row3_hash["struct_sha256"] == native_hash["struct_sha256"]

    ranked_with_hermes = _rank_measured_fixture([row1, row2, row3], limit=None)
    assert not any(
        match["kind"] == "struct_sha256"
        for candidate in ranked_with_hermes["candidates"]
        for evidence in candidate["supporting_evidence"]
        for match in evidence["matches"]
    )

    row3_later = corpus.manifest_entry(
        {
            "meta": {
                "sample_sha256": row3["sample_sha256"],
                "version": "99.0.0",
                "ruleset_digest": "rules",
                "native_lib_hashes": [],
                "native_alias_coverage": "incomplete",
            },
        }
    )
    assert row3_later["sample_sha256"] == row3["sample_sha256"]
    assert row3_later["native_alias_coverage"] == "incomplete"

    for revisions in ([row3, row3_later], [row3_later, row3]):
        ranked = _rank_measured_fixture([row1, row2, *revisions], limit=None)
        assert not any(
            match["kind"] == "struct_sha256"
            for candidate in ranked["candidates"]
            for evidence in candidate["supporting_evidence"]
            for match in evidence["matches"]
        )

    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(nf, "_MAX_ATTEMPTED_READS", 1)
        monkeypatch.setattr(
            nf, "compute_elf_struct_fingerprint", lambda *args, **kwargs: (None, "generic_only")
        )
        row_generic = _analyze_to_manifest(
            "e2e-hermes-generic",
            elf_v1,
            ("lib/arm64-v8a/libdemocore.so", "lib/x86_64/libdemocore.so"),
        )
    (generic_hash,) = row_generic["native_lib_hashes"]
    assert generic_hash["sha256"] == row1["native_lib_hashes"][0]["sha256"]
    assert generic_hash["alias_coverage"] == "incomplete"
    assert generic_hash["struct_status"] == "generic_only"
    assert not generic_hash.get("struct_sha256")

    ranked_with_generic = _rank_measured_fixture([row1, row2, row_generic], limit=None)
    assert not any(
        match["kind"] == "struct_sha256"
        for candidate in ranked_with_generic["candidates"]
        for evidence in candidate["supporting_evidence"]
        for match in evidence["matches"]
    )

    for legacy_native_hash in (False, True):
        row3 = _analyze_to_manifest(
            "e2e-hermes-independent",
            elf_v1,
            ("lib/arm64-v8a/libhermes.so",),
            legacy_native_hash=legacy_native_hash,
        )
        (row3_hash,) = row3["native_lib_hashes"]
        assert row3_hash["name"] == "libhermes.so"
        assert row3_hash["sha256"] == row1["native_lib_hashes"][0]["sha256"]
        ranked_with_hermes = _rank_measured_fixture([row1, row2, row3], limit=None)
        assert not any(
            match["kind"] == "struct_sha256"
            for candidate in ranked_with_hermes["candidates"]
            for evidence in candidate["supporting_evidence"]
            for match in evidence["matches"]
        )

    for label, paths in (
        ("hermes-first", ("lib/arm64-v8a/libhermes.so", "lib/x86_64/libdemocore.so")),
        ("hermes-last", ("lib/x86_64/libhermes.so", "lib/arm64-v8a/libdemocore.so")),
    ):
        mixed = _analyze_to_manifest(f"e2e-{label}", elf_v1, paths)
        (mixed_hash,) = mixed["native_lib_hashes"]
        assert mixed_hash["sha256"] == row1["native_lib_hashes"][0]["sha256"]
        assert mixed_hash["struct_sha256"] == row1["native_lib_hashes"][0]["struct_sha256"]
        assert _rank_measured_fixture([mixed, row2], limit=None)["count"] == 0

    from importlib import import_module

    analyzer_module = import_module(NativeFingerprintAnalyzer.__module__)
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(analyzer_module, "_MAX_ATTEMPTED_READS", 1)
        capped_distinct = _analyze_to_manifest(
            "e2e-hermes-distinct-capped",
            elf_v1 + b"fixture metadata",
            ("lib/arm64-v8a/libhermes.so", "lib/x86_64/libdemocore.so"),
            expect_incomplete_alias_coverage=True,
        )
    (capped_distinct_hash,) = capped_distinct["native_lib_hashes"]
    assert capped_distinct_hash["name"] == "libhermes.so"
    assert capped_distinct_hash["alias_coverage"] == "incomplete"
    assert capped_distinct_hash["struct_status"] == "unavailable"
    assert not capped_distinct_hash.get("struct_sha256")
    for row in (row1, row2):
        (native_hash,) = row["native_lib_hashes"]
        assert capped_distinct_hash["sha256"] != native_hash["sha256"]
        assert capped_distinct_hash["struct_exclusion_sha256"] == native_hash["struct_sha256"]

    ranked_with_capped = _rank_measured_fixture([row1, row2, capped_distinct], limit=None)
    assert not any(
        match["kind"] == "struct_sha256"
        for candidate in ranked_with_capped["candidates"]
        for evidence in candidate["supporting_evidence"]
        for match in evidence["matches"]
    )

    raw_measured = dict(capped_distinct_hash)
    raw_measured["struct_status"] = "ok"
    raw_measured["struct_sha256"] = raw_measured.pop("struct_exclusion_sha256")
    raw_row = {**capped_distinct, "native_lib_hashes": [raw_measured]}
    ranked_with_raw = _rank_measured_fixture([row1, row2, raw_row], limit=None)
    assert ranked_with_raw == ranked_with_capped

    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(analyzer_module, "_MAX_ATTEMPTED_READS", 1)
        ordinary_capped = _analyze_to_manifest(
            "e2e-ordinary-distinct-capped",
            elf_v1 + b"fixture metadata",
            ("lib/arm64-v8a/libdemocore.so", "lib/x86_64/libdemocore.so"),
            expect_incomplete_alias_coverage=True,
        )
    (ordinary_capped_hash,) = ordinary_capped["native_lib_hashes"]
    assert ordinary_capped_hash["name"] == "libdemocore.so"
    assert ordinary_capped_hash["alias_coverage"] == "incomplete"
    assert ordinary_capped_hash["sha256"] == capped_distinct_hash["sha256"]
    assert (
        ordinary_capped_hash["struct_exclusion_sha256"]
        == capped_distinct_hash["struct_exclusion_sha256"]
    )
    assert not ordinary_capped_hash.get("struct_sha256")

    rows_with_ordinary = [row1, row2, ordinary_capped]
    ranked_with_ordinary = _rank_measured_fixture(rows_with_ordinary, limit=None)
    assert ranked_with_ordinary["candidate_generation"]["status"] == "partial"
    # Even with an ordinary basename, an uninspected APK member has unknown identity.
    assert not any(
        match["kind"] == "struct_sha256"
        for candidate in ranked_with_ordinary["candidates"]
        for evidence in candidate["supporting_evidence"]
        for match in evidence["matches"]
    )

    legacy_hermes = _manifest_row(
        "e2e-legacy-hermes-distinct",
        native=[{"name": "libhermes.so", "sha256": ordinary_capped_hash["sha256"]}],
    )
    ranked_with_legacy = _rank_measured_fixture([*rows_with_ordinary, legacy_hermes], limit=None)
    assert not any(
        match["kind"] == "struct_sha256"
        for candidate in ranked_with_legacy["candidates"]
        for evidence in candidate["supporting_evidence"]
        for match in evidence["matches"]
    )

    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(analyzer_module, "_MAX_ATTEMPTED_READS", 1)
        capped = _analyze_to_manifest(
            "e2e-hermes-last-capped",
            elf_v1,
            paths,
            expect_incomplete_alias_coverage=True,
        )
    (capped_hash,) = capped["native_lib_hashes"]
    assert capped_hash["sha256"] == row1["native_lib_hashes"][0]["sha256"]
    assert capped_hash["alias_coverage"] == "incomplete"
    capped_result = _rank_measured_fixture([capped, row2], limit=None)
    assert capped_result["count"] == 0
    assert capped_result["candidate_generation"]["status"] == "partial"
    capped_features = next(
        view for view in _collapse_measured_fixture([capped, row2])
        if view.sample_sha256 == capped["sample_sha256"]
    )
    assert capped_features.coverage_dict()["native_lib_hashes"] == "observed_with_invalid_siblings"

    uncapped = _analyze_to_manifest("e2e-hermes-last-capped", elf_v1, paths)
    (uncapped_hash,) = uncapped["native_lib_hashes"]
    (row2_hash,) = row2["native_lib_hashes"]
    assert capped_hash["sha256"] == uncapped_hash["sha256"] != row2_hash["sha256"]
    assert uncapped_hash["struct_sha256"] == row2_hash["struct_sha256"]
    for first, second in ((capped, uncapped), (uncapped, capped)):
        assert _rank_measured_fixture([first, second, row2], limit=None)["count"] == 0

    for legacy_native_hash in (True, False):
        with pytest.MonkeyPatch.context() as monkeypatch:
            monkeypatch.setattr(analyzer_module, "_MAX_ATTEMPTED_READS", 1)
            projected = _analyze_to_manifest(
                "e2e-hermes-last-capped",
                elf_v1,
                paths,
                expect_incomplete_alias_coverage=True,
                legacy_native_hash=legacy_native_hash,
                unknown_struct_schema=not legacy_native_hash,
            )
        (projected_hash,) = projected["native_lib_hashes"]
        assert projected_hash["alias_coverage"] == "incomplete"
        assert projected_hash["sha256"] == capped_hash["sha256"]
        for first, second in ((projected, row1), (row1, projected)):
            assert _rank_measured_fixture([first, second], limit=None)["count"] == 0
        for first, second in ((projected, uncapped), (uncapped, projected)):
            assert _rank_measured_fixture([first, second, row2], limit=None)["count"] == 0

    demo_path = "lib/arm64-v8a/libdemocore.so"
    hermes_path = "lib/arm64-v8a/libhermes.so"
    for label, paths in (
        ("raw-hermes-first", (hermes_path, demo_path)),
        ("raw-hermes-last", (demo_path, hermes_path)),
    ):
        mixed = _analyze_to_manifest(f"e2e-{label}", elf_v1, paths, independent_raw_rows=True)
        assert _rank_measured_fixture([mixed, row2], limit=None)["count"] == 0
