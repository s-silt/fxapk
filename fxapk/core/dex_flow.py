"""DEX method control flow. Addresses are 16-bit code units relative to insns.

Only control metadata is serialized. No guest code, inline data or strings enter
the analyzer as executable code. Normal and exceptional successors stay separate.
"""
from __future__ import annotations

import hashlib
import json
import struct
from bisect import bisect_left
from collections.abc import Mapping
from typing import Any

from . import dex_query as dq

VERSION = "dex-control-flow/1"
MAX_TOTAL_UNITS = 32_768
_MAX_UNITS = 8192
_MAX_TRIES = 256
_MAX_HANDLERS = 512
_MAX_EDGES = 16384
_MAX_SWITCH = 2048
_MAX_TABLE = 65536
_SMALL = ("control_flow_limit", "control_flow_total_limit")
_FAILED = ("control_flow_invalid", "control_flow_decoder_unavailable")
_BIND = ("dex_sha256", "method_descriptor_sha256", "code_item_offset", "insns_offset",
         "insns_bytes", "insns_sha256", "instruction_count", "target_index", "dex_ordinal")
Row = Mapping[str, Any]


def _check(ok: object) -> None:
    if not ok:
        raise ValueError("invalid_dex_control_flow")


def _number(n: Any, high: int = _MAX_UNITS) -> int:
    _check(type(n) is int and 0 <= n <= high)
    return n


def _list(obj: Any, limit: int) -> list:
    _check(isinstance(obj, list) and len(obj) <= limit)
    return obj


def _digest(obj: Any) -> str:
    data = json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode("ascii")).hexdigest()


def _signed(data: bytes, pos: int, end: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 35, 7):
        _check(pos < end)
        b = data[pos]
        pos += 1
        value |= (b & 127) << shift
        if not b & 128:
            if b & 64:
                value -= 1 << (shift + 7)
            _check(-(1 << 31) <= value < (1 << 31))
            return value, pos
    raise ValueError("bad_handler_count")


def _exceptions(
    data: bytes, row: Row, strings: tuple[str, ...], units: int,
) -> tuple[list[dict], int]:
    """Parse try_item offsets relative to the beginning of encoded_catch_handler_list."""
    count = struct.unpack_from("<H", data, row["code_item_offset"] + 6)[0]
    start = row["insns_offset"] + units * 2
    if not count:
        return [], start
    _check(count <= _MAX_TRIES)
    if units & 1:
        _check(data[start:start + 2] == b"\0\0")
        start += 2
    base = start + 8 * count
    end = min(len(data), base + _MAX_TABLE)
    total, pos = dq._uleb128(data, base, end)
    _check(1 <= total <= _MAX_HANDLERS)
    types, table = struct.unpack_from("<II", data, 64)
    _check(table + types * 4 <= len(data))
    targets: dict[int, list[dict]] = {}
    budget = _MAX_HANDLERS
    for _ in range(total):
        key = pos - base
        n, pos = _signed(data, pos, end)
        budget -= abs(n) + int(n <= 0)
        _check(budget >= 0)
        entries = []
        known: set[int] = set()
        for _ in range(abs(n)):
            idx, pos = dq._uleb128(data, pos, end)
            pc, pos = dq._uleb128(data, pos, end)
            _check(idx < types and idx not in known)
            known.add(idx)
            desc = strings[dq._u32(data, table + idx * 4)]
            _check(desc.startswith("L") and desc.endswith(";") and len(desc) <= 2048)
            entries.append({"handler": pc, "type_sha256": hashlib.sha256(desc.encode()).hexdigest()})
        if n <= 0:
            pc, pos = dq._uleb128(data, pos, end)
            entries.append({"handler": pc, "type_sha256": None})
        targets[key] = entries
    output = []
    last = 0
    references: set[int] = set()
    for i in range(count):
        pc, size, key = struct.unpack_from("<IHH", data, start + i * 8)
        _check(pc >= last and size and pc + size <= units and key in targets)
        last = pc + size
        references.add(key)
        _check(len(output) + len(targets[key]) <= _MAX_HANDLERS)
        output.extend({"start": pc, "end": last, **entry} for entry in targets[key])
    _check(references == targets.keys())
    return output, pos


def _branch(raw: bytes, at: int, op: int) -> list[int]:
    if op == 0x28:
        return [at + struct.unpack_from("<b", raw, at * 2 + 1)[0]]
    if op == 0x29 or 0x32 <= op <= 0x3D:
        return [at + struct.unpack_from("<h", raw, at * 2 + 2)[0]]
    if op == 0x2A:
        return [at + struct.unpack_from("<i", raw, at * 2 + 2)[0]]
    return []


def _decode(raw: bytes) -> list[dict]:
    """Decode branches and both switch formats, leaving data payloads non-executable."""
    rows = []
    pc = 0
    budget = _MAX_EDGES
    while pc < len(raw) // 2:
        width = dq._instruction_width(raw, pc)
        op = raw[pc * 2]
        kind = raw[pc * 2 + 1] if not op else 0
        targets = _branch(raw, pc, op)
        ref = None
        if op in (0x26, 0x2B, 0x2C):
            ref = pc + struct.unpack_from("<i", raw, pc * 2 + 2)[0]
            _check(0 <= ref and ref * 2 + 4 <= len(raw))
            if op != 0x26:
                n = struct.unpack_from("<H", raw, ref * 2 + 2)[0]
                _check(n <= _MAX_SWITCH)
                index = ref * 2 + (8 if op == 0x2B else 4 + n * 4)
                if op == 0x2C:
                    keys = struct.unpack_from(f"<{n}i", raw, ref * 2 + 4)
                    _check(all(a < b for a, b in zip(keys, keys[1:])))
                else:
                    first = struct.unpack_from("<i", raw, ref * 2 + 4)[0]
                    _check(first + n <= 1 << 31)
                targets = [pc + v for v in struct.unpack_from(f"<{n}i", raw, index)]
        budget -= len(targets)
        _check(budget >= 0)
        rows.append({"pc": pc, "opcode": op, "size": width, "payload": kind, "ref": ref, "targets": targets})
        pc += width
    return rows


def _topology(items: list, handlers: list, units: int, count: int) -> dict:
    """Rebuild successors and blocks from instruction boundaries, including unreachable blocks."""
    from androguard.core.dex import DALVIK_OPCODES_FORMAT

    cursor = 0
    ops: dict[int, dict] = {}
    lengths: dict[int, int] = {}
    payloads: dict[int, int] = {}
    remaining = _MAX_EDGES
    for r in items:
        _check(isinstance(r, dict) and set(r) == {"pc", "opcode", "size", "payload", "ref", "targets"})
        pc, op = _number(r["pc"]), _number(r["opcode"], 255)
        size, kind = _number(r["size"]), _number(r["payload"], 3)
        _check(pc == cursor and size > 0)
        cursor += size
        if kind:
            _check(not op and not pc % 2 and size >= (4 if kind != 2 else 2))
            _check(r["ref"] is None and r["targets"] == [])
            payloads[pc] = kind
            lengths[pc] = size
            continue
        fmt, info = DALVIK_OPCODES_FORMAT[op]
        _check(fmt.length == size * 2)
        tgts = _list(r["targets"], _MAX_SWITCH)
        _check(all(_number(t) < units for t in tgts))
        expected = int(0x28 <= op <= 0x2A or 0x32 <= op <= 0x3D)
        if op not in (0x2B, 0x2C):
            _check(len(tgts) == expected)
        if op in (0x26, 0x2B, 0x2C):
            _number(r["ref"])
        else:
            _check(r["ref"] is None)
        ends = 0x0E <= op <= 0x11 or 0x27 <= op <= 0x2A
        to = list(tgts)
        if not ends:
            to.append(cursor)
        remaining -= len(to)
        _check(remaining >= 0)
        ops[pc] = {"op": info[0], "size": size, "to": to, "protected_by": []}
    _check(cursor == units and len(ops) == count and 0 in ops)
    starts = {0}
    padding: set[int] = set()
    moves: set[int] = set()
    incoming: set[int] = set()
    referenced: set[int] = set()
    for r in items:
        at, op = r["pc"], r["opcode"]
        if r["payload"]:
            continue
        tail = at + r["size"]
        if r["ref"] is not None:
            ref = r["ref"]
            referenced.add(ref)
            _check(payloads.get(ref) == {0x26: 3, 0x2B: 1, 0x2C: 2}[op])
            if op != 0x26:
                n = len(r["targets"])
                _check(lengths[ref] == (4 + 2 * n if op == 0x2B else 2 + 4 * n))
        if op == 0x0D:
            moves.add(at)
        if op in (0x28, 0x29) or 0x32 <= op <= 0x3D:
            _check(at not in r["targets"])
        if op == 0x28:
            _check(-128 <= r["targets"][0] - at < 128)
        following = ops[at]["to"]
        # An odd final instruction may be followed by an alignment nop and data.
        if op == 0 and tail in payloads and at % 2:
            padding.add(at)
            ops[at]["to"] = []
        else:
            _check(all(target in ops for target in following))
            incoming.update(following)
        starts.update(r["targets"])
        if tail in ops and (0x0E <= op <= 0x11 or 0x27 <= op <= 0x2C or 0x32 <= op <= 0x3D):
            starts.add(tail)
    _check(payloads.keys() == referenced)
    _check(not padding.intersection(incoming) and not moves.intersection(incoming) and 0 not in moves)
    pcs = list(ops)
    destinations: set[int] = set()
    protected_ends: set[int] = set()
    last_start = last_end = -1
    seen: set[str | None] = set()
    for rec in handlers:
        _check(isinstance(rec, dict) and set(rec) == {"start", "end", "handler", "type_sha256"})
        a, b, dest = (_number(rec[k]) for k in ("start", "end", "handler"))
        _check(a in ops and a < b and (b in ops or b == units or b in payloads) and dest in ops)
        if (a, b) != (last_start, last_end):
            _check(last_end <= a)
            last_start, last_end, seen = a, b, set()
        token = rec["type_sha256"]
        _check(token is None or (type(token) is str and len(token) == 64 and all(c in "0123456789abcdef" for c in token)))
        _check(None not in seen and token not in seen)
        seen.add(token)
        _check(dest not in padding and a not in padding)
        starts.update((a, dest))
        destinations.add(dest)
        if b in ops:
            protected_ends.add(b)
        lo, hi = bisect_left(pcs, a), bisect_left(pcs, b)
        remaining -= hi - lo
        _check(remaining >= 0)
        for i in range(lo, hi):
            ops[pcs[i]]["protected_by"].append(dest)
    _check(moves <= destinations)
    blocks = []
    begin = 0
    for i, pc in enumerate(pcs):
        opdata = ops[pc]
        end = pc + opdata["size"]
        if i + 1 == len(pcs) or pcs[i + 1] in starts or pcs[i + 1] != end:
            blocks.append({"start": begin, "end": end, "next": sorted(set(opdata["to"]))})
            if i + 1 < len(pcs):
                begin = pcs[i + 1]
    heads = {b["start"] for b in blocks}
    _check(all(all(k in heads for k in b["next"]) for b in blocks))
    # Normal basic blocks follow the bytecode analyzer convention. Expose exact
    # exception-scope splits separately so a block never extends a try range.
    split = protected_ends | heads
    scoped = []
    begin = 0
    for i, pc in enumerate(pcs):
        end = pc + ops[pc]["size"]
        if i + 1 == len(pcs) or pcs[i + 1] in split:
            scoped.append({"start": begin, "end": end, "next": sorted(set(ops[pc]["to"])),
                           "protected_by": ops[pc]["protected_by"]})
            if i + 1 < len(pcs):
                begin = pcs[i + 1]
    return {"blocks": blocks, "scope_blocks": scoped, "instructions": {str(k): v for k, v in ops.items()}}


def _binding(row: Row, graph: dict) -> str:
    return _digest([{k: row[k] for k in _BIND}, row.get("also_in_fallback"), graph])


def restore(data: bytes, strings: tuple[str, ...], row: Row, budget: list[int]) -> dict:
    """Recover one graph. A rejected graph must not erase the independently verified bytes."""
    units = row["insns_bytes"] // 2
    if units > _MAX_UNITS or units > budget[0]:
        return {"status": "skipped", "reason": _SMALL[0 if units > _MAX_UNITS else 1]}
    budget[0] -= units
    try:
        start = row["insns_offset"]
        raw = data[start:start + units * 2]
        _check(len(raw) == units * 2 and hashlib.sha256(raw).hexdigest() == row["insns_sha256"])
        items = _decode(raw)
        handlers, end = _exceptions(data, row, strings, units)
        graph = {
            "items": items, "handlers": handlers, "code_end": end,
            "code_sha256": hashlib.sha256(data[row["code_item_offset"]:end]).hexdigest(),
            **_topology(items, handlers, units, row["instruction_count"]),
        }
        return {"status": "ok", "graph": graph, "binding_sha256": _binding(row, graph)}
    except ImportError:
        return {"status": "failed", "reason": _FAILED[1]}
    except (IndexError, KeyError, ValueError, struct.error, dq._DexParseError, OverflowError):
        return {"status": "failed", "reason": _FAILED[0]}


def _identical(left: Any, right: Any) -> bool:
    """Only descend into a value of the exact shape of the bounded, reconstructed graph."""
    if type(left) is not type(right):
        return False
    if isinstance(right, dict):
        return len(left) == len(right) and all(k in left and _identical(left[k], v) for k, v in right.items())
    if isinstance(right, list):
        return len(left) == len(right) and all(_identical(x, y) for x, y in zip(left, right))
    return left == right


def project(records: list[Row], targets: int, version: object) -> dict:
    """Validate the saved binding and recompute the graph before rendering any counts."""
    _check(version == VERSION)
    methods = blocks = catches = intervals = insns = skipped = failed = units = 0
    rows = []
    path_budget = 512
    segments = 0
    byte_ranges: list[tuple[int, int, int]] = []
    for row in records:
        result = row["control_flow"]
        _check(isinstance(result, dict))
        status = result["status"]
        if status != "ok":
            _check(set(result) == {"status", "reason"})
            _check((status == "failed" and result["reason"] in _FAILED)
                   or (status == "skipped" and result["reason"] in _SMALL))
            failed += int(status == "failed")
            skipped += int(status == "skipped")
            continue
        _check(set(result) == {"status", "graph", "binding_sha256"})
        graph = result["graph"]
        _check(isinstance(graph, dict) and set(graph) ==
               {"code_end", "code_sha256", "items", "handlers", "blocks", "instructions", "scope_blocks"})
        length = _number(row["insns_bytes"], _MAX_UNITS * 2) // 2
        units += length
        _check(units <= MAX_TOTAL_UNITS)
        items = _list(graph["items"], length)
        handlers = _list(graph["handlers"], _MAX_HANDLERS)
        end = _number(graph["code_end"], 32 * 1024**2)
        extra = end - row["insns_offset"] - 2 * length
        _check(0 <= extra <= _MAX_TABLE + 2 + 8 * _MAX_TRIES and bool(extra) == bool(handlers))
        sha = graph["code_sha256"]
        _check(type(sha) is str and len(sha) == 64 and all(c in "0123456789abcdef" for c in sha))
        rebuilt = _topology(items, handlers, length, row["instruction_count"])
        _check(all(_identical(graph[k], v) for k, v in rebuilt.items()))
        _check(result["binding_sha256"] == _binding(row, graph))
        byte_ranges.append((row["dex_ordinal"], row["code_item_offset"], end))
        segments += len(rebuilt["scope_blocks"])
        count = len(rebuilt["blocks"])
        protected = len({(x["start"], x["end"]) for x in handlers})
        _check(protected <= _MAX_TRIES)
        if protected:
            _check(extra >= 2 * (length % 2) + 8 * protected + 3)
        show = min(count, path_budget)
        path_budget -= show
        rules = min(len(handlers), path_budget)
        path_budget -= rules
        rows.append({
            "target_index": row["target_index"], "dex_ordinal": row["dex_ordinal"],
            "code_offset": row["code_item_offset"], "instructions": row["instruction_count"],
            "blocks": count, "try_ranges": protected, "handlers": len(handlers),
            "scope_blocks": len(rebuilt["scope_blocks"]),
            "path_preview": rebuilt["blocks"][:show],
            "exception_preview": [[h["start"], h["end"], h["handler"]] for h in handlers[:rules]],
            "preview_limited": show < count or rules < len(handlers),
        })
        methods += 1
        blocks += count
        intervals += protected
        catches += len(handlers)
        insns += row["instruction_count"]
    byte_ranges.sort()
    _check(all(a[0] != b[0] or a[2] <= b[1] for a, b in zip(byte_ranges, byte_ranges[1:])))
    return {
        "scope_blocks": segments,
        "status": "ok" if methods == targets and targets else "partial" if methods else "failed" if failed else "skipped",
        "targets": targets, "methods": methods, "blocks": blocks, "instructions": insns,
        "try_ranges": intervals, "handlers": catches, "failed": failed, "skipped": skipped,
        "unbound": targets - len(records), "methods_detail": rows,
    }
