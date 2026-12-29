"""Verify unresolved JADX declarations against the exact staged DEX instruction bytes.

This is an independent, bounded static observation. No DEX is executed. Its counters
never replace counts from the Java or fallback listings.
"""
from __future__ import annotations

import hashlib
import re
import struct
import zlib
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from fxapk.core import dex_query as dq
from fxapk.core import dex_flow

_INPUT_BYTES = 192 * 1024 * 1024
_DEX_BYTES = 128 * 1024 * 1024
_MEMBER_BYTES = 32 * 1024 * 1024
_MAX_MEMBERS = 32
_MAX_TARGETS = 256
_MAX_CODE_UNITS = 262_144
_MAX_INSPECTED_BYTES = 8 * 1024 * 1024
_TYPE = re.compile(r"[\w$]+(?:\.[\w$]+)*")
_PRIMITIVES = {
    "void": "V", "boolean": "Z", "byte": "B", "char": "C", "short": "S",
    "int": "I", "long": "J", "float": "F", "double": "D",
}


class _Invalid(Exception):
    """Fixed reason codes only. Never expose a raw method name or literal."""


def _type(name: str) -> str:
    dimensions = 0
    while name.endswith("[]"):
        dimensions += 1
        name = name[:-2]
    if (
        not _TYPE.fullmatch(name) or len(name) > 1024 or dimensions > 255
        or (name == "void" and dimensions)
    ):
        raise _Invalid("invalid_descriptor")
    return "[" * dimensions + _PRIMITIVES.get(name, "L" + name.replace(".", "/") + ";")


def _descriptor(key: tuple[str, str, tuple[str, ...], str]) -> str:
    owner, method, parameters, returns = key
    if (
        not _TYPE.fullmatch(owner) or owner in _PRIMITIVES or not re.fullmatch(r"[\w$]+|<init>|<clinit>", method)
        or "void" in parameters or len(parameters) > 255 or len(method) > 1024
    ):
        raise _Invalid("invalid_descriptor")
    return _type(owner) + "->" + method + "(" + "".join(_type(t) for t in parameters) + ")" + _type(returns)


def _snapshot(apk: str, extras: list[str], expected: str, *, receipt: dict | None = None) -> list[dq.DexMember]:
    if len(extras) > _MAX_MEMBERS:
        raise _Invalid("dex_member_limit")
    blob = dq._stable_snapshot(Path(apk), _INPUT_BYTES)
    sample = hashlib.sha256(blob)
    identity = hashlib.sha256(sample.digest())
    limits = dq.DexQueryLimits(input_bytes=_INPUT_BYTES, uncompressed_bytes=_DEX_BYTES,
                               max_dex_members=_MAX_MEMBERS)
    members, skipped, truncated = dq.inventory_dex_bytes(blob, limits)
    del blob
    if skipped or truncated or len(members) + len(extras) > _MAX_MEMBERS:
        raise _Invalid("dex_inventory_incomplete")
    remaining = _DEX_BYTES - sum(len(member.data) for member in members)
    for extra in extras:
        data = dq._stable_snapshot(Path(extra), min(_MEMBER_BYTES, remaining))
        digest = hashlib.sha256(data)
        identity.update(digest.digest())
        members.append(dq.DexMember("", len(members), digest.hexdigest(), data))
        remaining -= len(data)
    if identity.hexdigest() != expected:
        raise _Invalid("dex_input_identity_mismatch")
    if not members or any(len(member.data) > _MEMBER_BYTES for member in members):
        raise _Invalid("dex_inventory_unavailable")
    if receipt is not None:
        receipt["sample_sha256"] = sample.hexdigest()
    return members


def _class_codes(data: bytes, start: int, class_index: int, parsed: dq._ParsedDex) -> dict[str, tuple[int, int]]:
    """Cross-check declared method IDs and code_item offsets in the declaring class itself."""
    methods: dict[str, tuple[int, int]] = {}
    if not start:
        return methods
    size = len(data)
    counts = []
    for _ in range(4):
        count, start = dq._uleb128(data, start, size)
        counts.append(count)
    if sum(counts) > 262_144:
        raise _Invalid("class_member_limit")
    for _ in range(2 * (counts[0] + counts[1])):
        _, start = dq._uleb128(data, start, size)
    type_count, types, proto_count, protos = struct.unpack_from("<4I", data, 64)
    method_count, method_ids = struct.unpack_from("<II", data, 88)

    def type_name(idx: int) -> str:
        if idx >= type_count:
            raise _Invalid("dex_type_invalid")
        return parsed.strings[dq._u32(data, types + 4 * idx)]

    for n in counts[2:]:
        method_index = 0
        for _ in range(n):
            delta, start = dq._uleb128(data, start, size)
            flags, start = dq._uleb128(data, start, size)
            code_off, start = dq._uleb128(data, start, size)
            method_index += delta
            if method_index >= method_count:
                raise _Invalid("dex_method_invalid")
            owner, proto, name = struct.unpack_from("<HHI", data, method_ids + method_index * 8)
            if owner != class_index or proto >= proto_count:
                raise _Invalid("dex_owner_mismatch")
            _, returns, params = struct.unpack_from("<III", data, protos + proto * 12)
            count = dq._u32(data, params) if params else 0
            if count > 255:
                raise _Invalid("dex_proto_limit")
            args = "".join(type_name(idx) for idx in struct.unpack_from(f"<{count}H", data, params + 4))
            signature = type_name(owner) + "->" + parsed.strings[name] + "(" + args + ")" + type_name(returns)
            if signature in methods:
                raise _Invalid("duplicate_method")
            methods[signature] = code_off, flags
    return methods


def _walk(code: dq._DexCode, data: bytes, strings: tuple[str, ...]) -> int:
    """Traverse actual opcode boundaries. Payloads are data, not executable instructions."""
    if not 0 < code.insns_size <= _MAX_CODE_UNITS or len(code.insns) != 2 * code.insns_size:
        raise _Invalid("dex_code_size")
    offset = count = 0
    positions: set[int] = set()
    branches: set[int] = set()
    payloads: dict[int, int] = {}
    references: list[tuple[int, int]] = []
    raw = code.insns
    while offset < code.insns_size:
        width = dq._instruction_width(raw, offset)
        pos = offset * 2
        op = raw[pos]
        if op == 0 and raw[pos + 1]:
            payloads[offset] = raw[pos + 1]
            offset += width
            continue
        positions.add(offset)
        count += 1
        if op in (0x1A, 0x1B):
            idx = struct.unpack_from("<H" if op == 0x1A else "<I", raw, pos + 2)[0]
            if idx >= len(strings) or strings[idx].startswith("Method not decompiled:"):
                raise _Invalid("dex_literal_invalid")
        elif op == 0x28:
            branches.add(offset + struct.unpack_from("<b", raw, pos + 1)[0])
        elif op == 0x29 or 0x32 <= op <= 0x3D:
            branches.add(offset + struct.unpack_from("<h", raw, pos + 2)[0])
        elif op == 0x2A:
            branches.add(offset + struct.unpack_from("<i", raw, pos + 2)[0])
        elif op in (0x26, 0x2B, 0x2C):
            references.append((offset, offset + struct.unpack_from("<i", raw, pos + 2)[0]))
        elif 0x6E <= op <= 0x72 or 0x74 <= op <= 0x78:
            if struct.unpack_from("<H", raw, pos + 2)[0] >= dq._u32(data, 88):
                raise _Invalid("dex_invoke_invalid")
        offset += width
    if not count or 0 not in positions or offset != code.insns_size or not branches.issubset(positions):
        raise _Invalid("dex_code_invalid")
    remaining = _MAX_CODE_UNITS
    for origin, target in references:
        kind = {0x26: 3, 0x2B: 1, 0x2C: 2}[raw[origin * 2]]
        if payloads.get(target) != kind:
            raise _Invalid("dex_payload_invalid")
        if kind == 3:
            continue
        n = struct.unpack_from("<H", raw, target * 2 + 2)[0]
        remaining -= n
        if remaining < 0:
            raise _Invalid("dex_payload_limit")
        start = target * 2 + (8 if kind == 1 else 4 + n * 4)
        if any(origin + delta not in positions for delta in struct.unpack_from(f"<{n}i", raw, start)):
            raise _Invalid("dex_switch_target_invalid")
    return count


def verify_code(
    apk: str, extras: list[str], expected: str,
    targets: dict[int, tuple[str, str, tuple[str, ...], str]],
    *, emit: Callable[[int, str], None] | None = None, overlap: set[int] | None = None,
) -> dict:
    """Return only hashes and byte coordinates, after checking all members for duplicates."""
    state: dict = {
        "status": "skipped", "reason_codes": [], "dex_files": 0, "bytes_scanned": 0,
        "targets": len(targets), "records": [], "flow_version": dex_flow.VERSION,
    }
    if not targets:
        state["reason_codes"] = ["no_unique_dex_target"]
        return state
    if len(targets) > _MAX_TARGETS:
        state["reason_codes"] = ["dex_target_limit"]
        return state
    reasons: set[str] = set()
    matches: dict[int, dict] = {}
    owners: Counter[str] = Counter()
    try:
        descriptors = {i: _descriptor(key) for i, key in targets.items()}
        unique = Counter(descriptors.values())
        by_owner: dict[str, list[int]] = {}
        for i, descriptor in descriptors.items():
            if unique[descriptor] == 1:
                by_owner.setdefault(descriptor.partition("->")[0], []).append(i)
            else:
                reasons.add("duplicate_target")
        members = _snapshot(apk, extras, expected, receipt=state)
        budget = _MAX_INSPECTED_BYTES
        graph_budget = [dex_flow.MAX_TOTAL_UNITS]
        for member in members:
            data = member.data
            if len(data) < 112 or dq._u32(data, 32) != len(data):
                raise _Invalid("dex_integrity_failed")
            if member.name and (
                dq._u32(data, 8) != zlib.adler32(data[12:])
                or data[12:32] != hashlib.sha1(data[32:], usedforsecurity=False).digest()
            ):
                raise _Invalid("dex_integrity_failed")
            parsed = dq._parse_dex(data)
            state["dex_files"] += 1
            state["bytes_scanned"] += len(data)
            types = dq._u32(data, 68)
            class_count, classes = struct.unpack_from("<II", data, 96)
            for ordinal in range(class_count):
                base = classes + ordinal * 32
                class_idx = dq._u32(data, base)
                if class_idx >= dq._u32(data, 64):
                    raise _Invalid("dex_class_invalid")
                owner = parsed.strings[dq._u32(data, types + class_idx * 4)]
                if owner not in by_owner:
                    continue
                owners[owner] += 1
                if owners[owner] > 1:
                    reasons.add("duplicate_dex_class")
                    continue
                definitions = _class_codes(data, dq._u32(data, base + 24), class_idx, parsed)
                for i in by_owner[owner]:
                    sig = descriptors[i]
                    code = parsed.methods.get(sig)
                    code_off, flags = definitions.get(sig, (0, 0))
                    if not code or not code_off or code.insns_off != code_off + 16 or flags & 0x500:
                        reasons.add("dex_code_not_bound")
                        continue
                    registers, ins = struct.unpack_from("<HH", data, code_off)
                    words = sum(2 if t in ("long", "double") else 1 for t in targets[i][2]) + int(not flags & 8)
                    if registers < ins or ins != words:
                        reasons.add("dex_parameters_invalid")
                        continue
                    budget -= len(code.insns)
                    if budget < 0:
                        raise _Invalid("dex_instruction_limit")
                    try:
                        count = _walk(code, data, parsed.strings)
                    except (_Invalid, dq._DexParseError):
                        reasons.add("dex_instructions_invalid")
                        continue
                    matches[i] = {
                        "target_index": i, "dex_ordinal": member.ordinal,
                        "also_in_fallback": overlap is not None and i in overlap,
                        "dex_sha256": member.sha256,
                        "method_descriptor_sha256": hashlib.sha256(sig.encode("utf-8")).hexdigest(),
                        "code_item_offset": code_off, "insns_offset": code.insns_off,
                        "insns_bytes": len(code.insns), "insns_sha256": hashlib.sha256(code.insns).hexdigest(),
                        "instruction_count": count,
                    }
                    matches[i]["control_flow"] = dex_flow.restore(data, parsed.strings, matches[i], graph_budget)
            del parsed
    except _Invalid as exc:
        state.update(status="failed", reason_codes=[str(exc)])
        return state
    except (dq.DexQueryError, dq._DexParseError, IndexError, struct.error, OSError, ValueError, OverflowError):
        state.update(status="failed", reason_codes=["dex_parse_failed"])
        return state
    records = [
        record for i, record in sorted(matches.items())
        if owners[descriptors[i].partition("->")[0]] == 1
    ]
    # An aliased or overlapping code item is not independent evidence for either target.
    conflicted: set[int] = set()
    for i, left in enumerate(records):
        for right in records[i + 1:]:
            if (
                left["dex_ordinal"] == right["dex_ordinal"]
                and left["code_item_offset"] < right["insns_offset"] + right["insns_bytes"]
                and right["code_item_offset"] < left["insns_offset"] + left["insns_bytes"]
            ):
                conflicted.update((left["target_index"], right["target_index"]))
    if conflicted:
        reasons.add("dex_code_overlap")
        records = [row for row in records if row["target_index"] not in conflicted]
    if len(records) != len(targets):
        reasons.add("dex_targets_unverified")
    state.update(status="partial" if reasons else "ok", reason_codes=sorted(reasons), records=records)
    if emit is not None:
        for record in records:
            i = record["target_index"]
            emit(i, descriptors[i])
    return state
