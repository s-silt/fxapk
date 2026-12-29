"""Bounded AArch64 function execution; no host syscalls or implicit import stubs."""
from __future__ import annotations

import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from .common import hex_bytes, integer, result, sha256
from .native import review as elf_review

#: 外部导入的陷阱页：声明了 ``symbol`` 的桩与未解析导入各占一个 4 字节槽，执行即被代码钩子截获。
_IMPORT_TRAP_BASE = 0x7300000000
_MAX_RELOCATIONS = 65536
_R_ABS64, _R_GLOB_DAT, _R_JUMP_SLOT, _R_RELATIVE = 257, 1025, 1026, 1027
_MAX_VECTORS, _MAX_ARGUMENTS, _MAX_BUFFER = 16, 8, 65536
# Both input and expected buffers use two hexadecimal characters per byte.
_VECTOR_JSON_BYTES = _MAX_VECTORS * _MAX_ARGUMENTS * _MAX_BUFFER * 2 * 2


def _dynamic_relocations(elf: object, base: int, symbol_stubs: dict[str, int]) -> tuple[list[tuple[int, int]], dict[int, str]] | str:
    """解出 PT_DYNAMIC 共享库的 RELA 重定位：本地符号与 RELATIVE 按 ``base`` 落址，外部导入指向陷阱槽。

    返回 ``(写入列表[(vaddr, value)], {陷阱地址: 未解析导入名})``；遇到不支持的类型返回原因码。
    """
    from elftools.elf.relocation import RelocationSection

    writes: list[tuple[int, int]] = []
    unresolved: dict[int, str] = {}
    slots: dict[str, int] = {}
    count = 0
    from elftools.common.exceptions import ELFError
    from elftools.elf.dynamic import DynamicSegment

    has_rela_sections = any(isinstance(sec, RelocationSection) for sec in elf.iter_sections())  # type: ignore[attr-defined]
    try:
        tags = {tag.entry.d_tag for seg in elf.iter_segments()  # type: ignore[attr-defined]
                if isinstance(seg, DynamicSegment) for tag in seg.iter_tags()}
    except ELFError:
        return "dynamic_segment_unparsable"
    # 只按节表应用 RELA；动态段里声明了其它格式（REL / RELR / Android 压缩重定位）就不可靠。
    if tags & {"DT_REL", "DT_RELR", 36, "DT_ANDROID_REL", "DT_ANDROID_RELA", "DT_ANDROID_RELR",
                0x6000000F, 0x60000011, 0x6FFFE000}:
        return "unsupported_relocation_format"
    if not has_rela_sections and tags & {"DT_RELA", "DT_JMPREL"}:
        return "dynamic_relocations_without_sections"
    for section in elf.iter_sections():  # type: ignore[attr-defined]
        if not isinstance(section, RelocationSection):
            continue
        if not section.is_RELA():
            return "rel_relocations_unsupported"
        symtab = elf.get_section(section["sh_link"]) if section["sh_link"] else None  # type: ignore[attr-defined]
        for rel in section.iter_relocations():
            count += 1
            if count > _MAX_RELOCATIONS:
                return "relocation_budget"
            kind, offset, addend = rel["r_info_type"], rel["r_offset"], rel["r_addend"]
            if kind == _R_RELATIVE:
                writes.append((offset, base + addend))
                continue
            if kind not in (_R_ABS64, _R_GLOB_DAT, _R_JUMP_SLOT) or symtab is None:
                return "unsupported_relocation_type"
            sym = symtab.get_symbol(rel["r_info_sym"])
            if sym["st_shndx"] != "SHN_UNDEF":
                writes.append((offset, base + sym["st_value"] + (addend if kind == _R_ABS64 else 0)))
                continue
            name = sym.name
            if name in symbol_stubs:
                writes.append((offset, symbol_stubs[name]))
                continue
            if name not in slots:
                slots[name] = _IMPORT_TRAP_BASE + 4 * (len(symbol_stubs) + len(slots))
                unresolved[slots[name]] = name
            writes.append((offset, slots[name]))
    return writes, unresolved


def _input_lists(options: dict) -> tuple[list, list]:
    vectors = options.get("vectors")
    if not isinstance(vectors, list) or not 1 <= len(vectors) <= _MAX_VECTORS:
        raise ValueError("emulation_vectors_required")
    stubs = options.get("stubs", [])
    if not isinstance(stubs, list) or len(stubs) > 32:
        raise ValueError("emulation_stub_budget")
    for vector in vectors:
        args = vector.get("args", [])
        if not isinstance(args, list) or len(args) > _MAX_ARGUMENTS:
            raise ValueError("emulation_argument_budget")
    return vectors, stubs


def _validate_direct_transport(options: dict) -> None:
    """Reject values JSON would silently coerce into acceptable worker input."""
    vectors, stubs = _input_lists(options)  # tuples would become lists
    # json.dumps serializes int subclasses (including IntEnum) as exact ints.
    # Apply the same integer contract before serialization. The worker still
    # enforces every field's own range on all platforms.
    for name in ("entry", "base", "instruction_limit", "timeout_ms"):
        if options.get(name) is not None:
            integer(options[name])
    for stub in stubs:
        if isinstance(stub, dict):
            for name in ("address", "return_value"):
                if name in stub:
                    integer(stub[name])
    for vector in vectors:
        if "expected_return" in vector:
            integer(vector["expected_return"])
        for arg in vector.get("args", []):
            if isinstance(arg, dict):
                if "size" in arg:
                    integer(arg["size"])
            else:
                integer(arg)


def review(data: bytes, options: dict) -> dict:
    """Run direct Windows callers in the same owned job as manifest reviews.

    Unicorn's Windows JIT commits reserved pages on first write.  Its handled
    first-chance exception can reach a host application's crash reporter before
    Unicorn handles it.  Keep native faults in the worker, including for direct
    library use.  No exception handler or diagnostic stream is disabled here.
    """
    if sys.platform != "win32":
        return _review_in_worker(data, options)

    from .runner import isolated_review

    _validate_direct_transport(options)
    # Never accept a caller-supplied task ID, artifact path or dispatch key.
    fields = ("format", "entry", "base", "vectors", "stubs", "instruction_limit", "timeout_ms")
    task = {key: options[key] for key in fields if key in options}
    task.update(id="emulate", kind="emulate")
    with TemporaryDirectory(prefix="fxapk-emulate-") as directory:
        detail = isolated_review(data, task, Path(directory), direct_emulation=True)
    # The manifest API records validation failures. Direct callers expect exceptions.
    if detail.get("exception_type") == "ValueError":
        raise ValueError(detail["reason_codes"][0])
    if detail.get("reason_codes") == ["optional_dependency_unavailable"]:
        raise ImportError("optional_dependency_unavailable")
    return detail


def _review_in_worker(data: bytes, options: dict) -> dict:
    from fxapk.core.unicorn_runtime import arm64_engine, load_unicorn, runtime_identity

    uc = load_unicorn()
    from unicorn import arm64_const as reg

    vectors, stubs = _input_lists(options)
    budget = integer(options.get("instruction_limit", 100000), 1, 1000000)
    timeout = integer(options.get("timeout_ms", 1000), 1, 5000)
    explicit_base = "base" in options and options.get("base") is not None
    base = integer(options["base"] if explicit_base else 0x100000, 4096, 2**48 - 1)
    entry = integer(options.get("entry"), 0, 2**48 - 1)
    segments = []
    dynamic_elf = None
    if options.get("format") == "raw_aarch64":
        if not data or len(data) % 4 or base % 4096:
            raise ValueError("emulation_code_alignment")
        segments = [{"elf_va": 0, "file_offset": 0, "file_size": len(data),
                     "memory_size": len(data), "flags": 5}]
    elif options.get("format") == "elf":
        info = elf_review(data, {"query": "info"})
        if info["state"] != "ok" or info["machine"] != "EM_AARCH64" or not info["little_endian"]:
            return result("unsupported", ["emulation_requires_aarch64_le"])
        # Dynamic relocations/TLS are not silently treated as zeros or valid pointers.
        import io
        from elftools.elf.elffile import ELFFile
        elf = ELFFile(io.BytesIO(data))
        if any(s["p_type"] == "PT_TLS" for s in elf.iter_segments()):
            return result("unsupported", ["dynamic_linker_or_tls_required"])
        dynamic_elf = elf if any(s["p_type"] == "PT_DYNAMIC" for s in elf.iter_segments()) else None
        segments = info["segments"]
        max_align = max((int(s.get("align", 0)) for s in segments), default=0)
        if max_align < 0 or (max_align > 1 and (max_align & (max_align - 1)) != 0):
            raise ValueError("emulation_code_alignment")
        required_align = max(4096, max_align)
        if base % required_align:
            if explicit_base:
                raise ValueError("emulation_code_alignment")
            base = ((base + required_align - 1) // required_align) * required_align
            if base >= 2**48:
                raise ValueError("emulation_code_alignment")
    else:
        raise ValueError("explicit_emulation_format_required")
    if entry % 4 or not any(s["flags"] & 1 and s["elf_va"] <= entry < s["elf_va"] + s["file_size"] for s in segments):
        raise ValueError("entry_not_file_backed_executable")
    mapped_size = sum((s["memory_size"] + 8191) // 4096 * 4096 for s in segments)
    if mapped_size > 32 * 1024**2:
        raise ValueError("emulation_memory_budget")
    stack, arena, sentinel = 0x7000000000, 0x7100000000, 0x7200000000
    rows = []
    stub_map = {}
    symbol_stubs: dict[str, int] = {}
    for stub in stubs:
        if not isinstance(stub, dict) or not isinstance(stub.get("reason"), str) or not stub["reason"].strip():
            raise ValueError("explicit_stub_reason_required")
        symbol = stub.get("symbol")
        if symbol is not None:
            # 外部导入按符号名声明：重定位把 GOT / PLT 槽指到陷阱页，调用即返回声明值。
            if not isinstance(symbol, str) or not 1 <= len(symbol) <= 256 or "address" in stub:
                raise ValueError("emulation_stub_symbol_invalid")
            if symbol in symbol_stubs:
                raise ValueError("duplicate_stub_address")
            symbol_stubs[symbol] = _IMPORT_TRAP_BASE + 4 * len(symbol_stubs)
            stub_map[symbol_stubs[symbol]] = integer(stub.get("return_value"))
            continue
        address = base + integer(stub.get("address"))
        if address % 4:
            raise ValueError("emulation_stub_alignment")
        if address in stub_map:
            raise ValueError("duplicate_stub_address")
        stub_map[address] = integer(stub.get("return_value"))
    # Stubs outside PT_LOAD get execute-only trap pages so the code hook runs before a fetch fault.
    segment_pages = {page for s in segments
                     for page in range((base + s["elf_va"]) & ~4095,
                                       (base + s["elf_va"] + s["memory_size"] + 4095) & ~4095, 4096)}
    relocations: list[tuple[int, int]] = []
    unresolved_imports: dict[int, str] = {}
    if options.get("format") == "elf" and dynamic_elf is not None:
        resolved = _dynamic_relocations(dynamic_elf, base, symbol_stubs)
        if isinstance(resolved, str):
            return result("unsupported", [resolved])
        relocations, unresolved_imports = resolved
        if any(not any(s["elf_va"] <= off and off + 8 <= s["elf_va"] + s["memory_size"] for s in segments)
               for off, _ in relocations):
            raise ValueError("relocation_outside_segments")
    elif symbol_stubs:
        raise ValueError("emulation_stub_symbol_requires_dynamic_elf")
    trap_pages = sorted({address & ~4095 for address in (*stub_map, *unresolved_imports)} - segment_pages)
    for page in trap_pages:
        if page + 4096 > 2**48 or any(page < fixed + 1024**2 and page + 4096 > fixed
                                      for fixed in (stack, arena, sentinel)):
            raise ValueError("emulation_mapping_overlap")
    if mapped_size + 4096 * len(trap_pages) > 32 * 1024**2:
        raise ValueError("emulation_memory_budget")
    distinct_inputs: set[tuple[int | tuple[int, str], ...]] = set()
    for index, vector in enumerate(vectors):
        machine = arm64_engine(uc)
        pages: dict[int, int] = {}
        for segment in segments:
            start = base + segment["elf_va"]
            end = start + segment["memory_size"]
            if end > 2**48 or any(start < fixed + 1024**2 and end > fixed for fixed in (stack, arena, sentinel)):
                raise ValueError("emulation_mapping_overlap")
            for page in range(start & ~4095, (end + 4095) & ~4095, 4096):
                if page in pages:
                    raise ValueError("emulation_mapping_overlap")
                pages[page] = segment["flags"]
                machine.mem_map(page, 4096)
            machine.mem_write(start, data[segment["file_offset"]:segment["file_offset"] + segment["file_size"]])
        # .bss（memory_size > file_size 的尾部）由 mem_map 置零；重定位在落保护属性前写入。
        for offset, value in relocations:
            machine.mem_write(base + offset, (value & (2**64 - 1)).to_bytes(8, "little"))
        for page, flags in pages.items():
            machine.mem_protect(page, 4096, ((uc.UC_PROT_READ if flags & 4 else 0)
                                          | (uc.UC_PROT_WRITE if flags & 2 else 0)
                                          | (uc.UC_PROT_EXEC if flags & 1 else 0)))
        for page in trap_pages:
            machine.mem_map(page, 4096, uc.UC_PROT_EXEC)
        machine.mem_map(stack, 0x10000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        machine.mem_map(arena, 0x100000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        machine.mem_map(sentinel, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        machine.reg_write(reg.UC_ARM64_REG_SP, stack + 0xfff0)
        machine.reg_write(reg.UC_ARM64_REG_LR, sentinel)
        args = vector.get("args", [])
        inputs: list[int | tuple[int, str]] = []
        output_buffers = []
        offset = 0
        for number, arg in enumerate(args):
            if isinstance(arg, dict):
                initial = hex_bytes(arg.get("hex", ""), _MAX_BUFFER)
                size = integer(arg.get("size", len(initial)), max(1, len(initial)), _MAX_BUFFER)
                pointer = arena + offset
                offset += (size + 15) & ~15
                machine.mem_write(pointer, initial)
                # Unwritten bytes of the newly mapped argument arena are zero.
                # Expectations and textual spellings are not execution inputs.
                inputs.append((size, sha256(initial.ljust(size, b"\0"))))
                if "expected_hex" in arg:
                    expected = hex_bytes(arg["expected_hex"], size)
                    if len(expected) != size:
                        raise ValueError("emulation_expected_buffer_size")
                    output_buffers.append((pointer, expected))
                value = pointer
            else:
                value = integer(arg)
                inputs.append(value)
            machine.reg_write(getattr(reg, f"UC_ARM64_REG_X{number}"), value)
        distinct_inputs.add(tuple(inputs))
        expected_return = integer(vector["expected_return"]) if "expected_return" in vector else None
        if expected_return is None and not output_buffers:
            raise ValueError("emulation_expected_output_required")
        counts = {"instructions": 0, "stub_calls": 0}
        reason = []
        unresolved_calls: set[str] = set()

        def hook(engine, address, size, user):
            counts["instructions"] += 1
            if address in unresolved_imports:
                reason.append("unresolved_import_called")
                unresolved_calls.add(unresolved_imports[address])
                engine.emu_stop()
                return
            if address in stub_map:
                return_address = engine.reg_read(reg.UC_ARM64_REG_LR)
                if return_address == address:
                    reason.append("emulation_stub_self_return")
                    engine.emu_stop()
                    return
                counts["stub_calls"] += 1
                engine.reg_write(reg.UC_ARM64_REG_X0, stub_map[address])
                engine.reg_write(reg.UC_ARM64_REG_PC, return_address)
                return
            instruction = bytes(engine.mem_read(address, 4))
            word = int.from_bytes(instruction, "little")
            if word & 0xff000000 == 0xd4000000:
                reason.append("system_instruction_unsupported")
                engine.emu_stop()

        machine.hook_add(uc.UC_HOOK_CODE, hook)
        try:
            machine.emu_start(base + entry, sentinel, timeout=timeout * 1000, count=budget)
        except uc.UcError as error:  # pyright: ignore[reportPrivateImportUsage]
            reason.append("emulation_fault")
            fault = error.errno
        else:
            fault = None
        returned = machine.reg_read(reg.UC_ARM64_REG_PC) == sentinel
        if not returned and not reason:
            reason.append("emulation_budget_exhausted")
        actual_return = machine.reg_read(reg.UC_ARM64_REG_X0)
        matches = [(expected_return == actual_return)] if expected_return is not None else []
        buffers = []
        for pointer, expected in output_buffers:
            actual = bytes(machine.mem_read(pointer, len(expected)))
            matches.append(actual == expected)
            buffers.append({"size": len(actual), "sha256": sha256(actual), "matches": actual == expected})
        if returned and not all(matches):
            reason.append("emulation_output_mismatch")
        rows.append({"index": index, "returned": returned, "output_matches": all(matches),
                     "reason_codes": reason, "fault_code": fault, **counts, "outputs": buffers,
                     **({"unresolved_imports": sorted(unresolved_calls)} if unresolved_calls else {})})
    reasons = sorted({code for row in rows for code in row["reason_codes"]})
    if stubs:
        reasons.append("declared_stubs_limit_equivalence")
    if len(vectors) < 2:
        reasons.append("single_vector_only")
    elif len(distinct_inputs) < 2:
        reasons.append("distinct_validation_inputs_required")
    failed = any(row["reason_codes"] for row in rows)
    return result("failed" if failed else "partial" if reasons else "ok", reasons,
                  vectors=rows, emulation_executed=True, independent_algorithm=False,
                  unicorn_runtime=runtime_identity(uc),
                  abi="aapcs64", instruction_limit=budget, timeout_ms=timeout,
                  stub_count=len(stubs), memory_limit_bytes=32 * 1024**2,
                  relocations_applied=len(relocations),
                  source_equivalence="not_proven", network_access="not_implemented")
