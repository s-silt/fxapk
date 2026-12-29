"""Read-only evidence for a blocked initializer. Never resume or replace a call.

The guest observation and static function graph deliberately use separate records.
Graph edges describe local instruction layout, not execution, successful external
calls, request data flow or server reachability.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import Counter
import struct

from .ios import _RESOURCE_SELECTORS, _pair, _selector, _signed, _words
from .macho import Image
from .model import Gap, Row, target

_MAX_WORDS = 1024
_MAX_SITES = 64
_OBJECT_NAMES = {
    **_RESOURCE_SELECTORS,
    b"sharedApplication\0": "application",
    b"scheduledTimerWithTimeInterval:target:selector:userInfo:repeats:\0": "timer",
    b"scheduledTimerWithTimeInterval:repeats:block:\0": "timer",
}
_IMPORT_KINDS = {
    "_MSHookMessageEx": "registration",
    "_method_setImplementation": "registration",
    "_method_exchangeImplementations": "registration",
    "_dispatch_source_set_timer": "timer",
    "_dispatch_source_set_event_handler": "event_handler",
    "_dispatch_source_set_cancel_handler": "event_handler",
    "_dispatch_source_create": "scheduler",
    "_dispatch_queue_create": "scheduler",
    "_dispatch_resume": "scheduler",
    "__Unwind_Resume": "unwind",
}


def _conditional(pc: int, word: int) -> tuple[str, int] | None:
    if word & 0xFF000010 == 0x54000000 and word & 15 < 14:
        return "b.cond", pc + 4 * _signed((word >> 5) & 0x7FFFF, 19)
    if word & 0x7E000000 == 0x34000000:
        kind = "cbnz" if word & 0x01000000 else "cbz"
        return kind, pc + 4 * _signed((word >> 5) & 0x7FFFF, 19)
    if word & 0x7E000000 == 0x36000000:
        kind = "tbnz" if word & 0x01000000 else "tbz"
        return kind, pc + 4 * _signed((word >> 5) & 0x3FFF, 14)
    return None


def _direct(pc: int, word: int) -> int:
    return pc + 4 * _signed(word & 0x3FFFFFF, 26)


def _stub_binding(image: Image, stub: int) -> str | None:
    page, load, indirect = _words(image, stub, 12)
    if indirect != 0xD61F0200 or page & 31 != 16 or load & 31 != 16:
        return None
    slot = _pair(stub, page, load)
    if slot is None or not any(
        image.contains(sec, slot, 8) for sec in ("__got", "__la_symbol_ptr", "__nl_symbol_ptr")
    ):
        return None
    return image.bindings.get(slot)


def _callee(image: Image, dest: int) -> str:
    if not any(s.prot == 5 and s.va <= dest < s.va + s.file_size for s in image.segments):
        return "unknown"
    if image.contains("__objc_stubs", dest, 20):
        if _stub_binding(image, dest + 8) != "_objc_msgSend":
            return "unknown"
        return _selector(image, dest, _OBJECT_NAMES) or "objc"
    if image.contains("__stubs", dest, 12):
        tag = _stub_binding(image, dest)
        return _IMPORT_KINDS.get(tag, "import") if tag else "unknown"
    if image.contains("__text", dest, 4):
        return "local"
    return "unknown"


def observed_boundary(
    image: Image, blocks: list[tuple[int, int]], service: int, site: int
) -> Row | None:
    """Require consecutive translated blocks and the matching direct call.

    A link register alone can point at a stale caller. Only record a branch
    decision when both its block and the following block were entered.
    """
    if len(blocks) < 3 or blocks[-1][0] != service:
        return None
    (start, end), (stub, stub_end) = blocks[-3:-1]
    if (
        end != site
        or start > site
        or not image.contains("__text", start, site - start + 4)
        or not (
            image.contains("__stubs", stub, 12)
            and stub_end == stub + 8
            or image.contains("__objc_stubs", stub, 20)
            and stub_end == stub + 16
        )
    ):
        return None
    word = _words(image, site, 4)[0]
    if word >> 26 not in (0b000101, 0b100101) or _direct(site, word) != stub:
        return None
    result: Row = {
        "scope": "offline_guest_blocks/1",
        "site": hex(site),
        "stub": hex(stub),
        "block_start": hex(start),
    }
    if len(blocks) >= 4:
        previous = blocks[-4][1]
        if image.contains("__text", previous, 4):
            word = _words(image, previous, 4)[0]
            edge = _conditional(previous, word)
            if edge and edge[1] != previous + 4 and start in (edge[1], previous + 4):
                result.update(
                    branch_site=hex(previous),
                    branch_opcode=word,
                    branch_target=hex(edge[1]),
                    branch_next=hex(start),
                    branch_taken=start == edge[1],
                )
    return result


def _literal(image: Image, ref: int) -> bool:
    # Only classify direct literal references. Never export their contents.
    count = None
    if image.contains("__cfstring", ref, 32):
        if (ref - image.sections["__cfstring"][0]) % 32:
            return False
        flags, ref, count = struct.unpack("<QQQ", image.read(ref + 8, 24))
        if not 1 <= count <= 2048 or flags & 16:
            return False
    if not image.contains("__cstring", ref):
        return False
    length = min(2049, sum(image.sections["__cstring"]) - ref)
    if count is not None:
        if count > length:
            return False
        literal = image.read(ref, count)
    else:
        literal, nul, _ = image.read(ref, length).partition(b"\0")
        if not nul:
            return False
    if not literal.isascii() or (b"." not in literal and b":" not in literal):
        return False
    return target(literal.decode("ascii"), allow_literal=True) is not None


def _address(pc: int, page: int, word: int) -> tuple[int, str] | None:
    if word & 0xFFC00000 in (0xF9400000, 0xF9000000):
        slot = _pair(pc - 4, page, word | 0x00400000)
        if slot is not None:
            return slot, "read" if word & 0x00400000 else "write"
    if (
        page & 0x9F000000 == 0x90000000
        and word & 0xFFC00000 == 0x91000000
        and page & 31 == (word >> 5) & 31 != 31
    ):
        delta = _signed(((page >> 5) & 0x7FFFF) << 2 | (page >> 29) & 3, 21)
        return ((pc - 4) & ~4095) + (delta << 12) + ((word >> 10) & 4095), "address"
    if word & 0x9F000000 == 0x10000000:  # ADR
        delta = _signed(((word >> 5) & 0x7FFFF) << 2 | (word >> 29) & 3, 21)
        return pc + delta, "address"
    if word & 0xFF000000 == 0x58000000:  # LDR Xt, literal
        return pc + 4 * _signed((word >> 5) & 0x7FFFF, 19), "read"
    return None


def _walk(graph: dict[int, set[int]], roots: set[int], omit: int = -1) -> set[int]:
    pending = list(roots)
    seen = set()
    while pending:
        node = pending.pop()
        if node == omit or node in seen or node not in graph:
            continue
        seen.add(node)
        pending.extend(graph[node] - seen)
    return seen


def _analyze(image: Image, entry: int, site: int, observed: set[int], result: Row) -> None:
    i = bisect_right(image.function_starts, site)
    if not i or i == len(image.function_starts):
        raise Gap("function_bounds_unavailable")
    start, limit = image.function_starts[i - 1 : i + 1]
    if (
        (start | site | limit) & 3
        or limit != image.function_limit(start)
        or not image.contains("__text", start, limit - start)
        or not any(
            s.prot == 5 and s.va <= start < limit <= s.va + s.file_size for s in image.segments
        )
    ):
        raise Gap("function_bounds_invalid")
    if limit - start > _MAX_WORDS * 4:
        raise Gap("function_window_limit")
    words = _words(image, start, limit - start)
    pcs = range(start, limit, 4)
    graph: dict[int, set[int]] = {pc: set() for pc in pcs}
    calls: list[Row] = []
    branches: list[Row] = []
    data: list[Row] = []
    unresolved: set[int] = set()
    returns: set[int] = set()
    for j, word in enumerate(words):
        pc = start + j * 4
        ref = _address(pc, words[j - 1] if j else 0, word)
        if ref:
            addr, access = ref
            kind = None
            if addr in image.roles:
                kind = "destination" if addr in observed else "candidate"
            elif _literal(image, addr):
                kind = "address_literal"
            if kind:
                data.append({"site": hex(pc), "ref": hex(addr), "kind": kind, "access": access})
        edge = _conditional(pc, word)
        if edge:
            branches.append(
                {
                    "site": hex(pc),
                    "opcode": word,
                    "target": hex(edge[1]),
                    "fallthrough": hex(pc + 4),
                    "kind": edge[0],
                }
            )
            graph[pc].add(edge[1])
        elif word >> 26 in (0b000101, 0b100101):
            dest = _direct(pc, word)
            link = word >> 26 == 0b100101
            if not link and dest in pcs:
                graph[pc].add(dest)
                continue
            tag = _callee(image, dest)
            calls.append({"site": hex(pc), "kind": tag, "transfer": "bl" if link else "b"})
            if tag == "unknown":
                unresolved.add(pc)
            if not link or tag == "unwind":
                continue
        elif word & 0xFFFFFC1F == 0xD65F0000:
            returns.add(pc)
            continue
        elif (
            word & 0xFE000000 == 0xD6000000
            or word & 0xFF000000 in (0xD4000000, 0x54000000)
            or word & 0xFFFF0000 == 0
        ):
            unresolved.add(pc)
            continue
        # A direct call's sequential successor is structural only. Its return
        # value and whether the callee returns at all are unknown.
        graph[pc].add(pc + 4)
        if any(target not in pcs for target in graph[pc]):
            unresolved.add(pc)
            graph[pc] = {target for target in graph[pc] if target in pcs}

    hit = next((c for c in calls if c["site"] == hex(site)), None)
    required = "application" if result["boundary"] == "application_lifecycle" else "registration"
    if hit is None or hit["kind"] != required:
        raise Gap("boundary_call_unconfirmed")
    if required == "application":
        idx = (site - start) // 4
        receiver = _pair(site - 8, words[idx - 2], words[idx - 1]) if idx >= 2 else None
        if (
            receiver is None
            or words[idx - 1] & 31
            or not image.contains("__objc_classrefs", receiver, 8)
            or image.bindings.get(receiver)
            not in ("_OBJC_CLASS_$_UIApplication", "_OBJC_CLASS_$_NSApplication")
        ):
            result["issues"].append("application_receiver_unconfirmed")
    if unresolved:
        result["issues"].append("unresolved_control_transfer")
    if site not in _walk(graph, {start}):
        result["issues"].append("boundary_path_unresolved")
    after = _walk(graph, graph[site], site)
    # Half-open disjoint ranges let a saved receipt be checked instruction by
    # instruction without copying code bytes into the report.
    ranges: list[Row] = []
    previous = -8
    for pc in sorted(after):
        if pc != previous + 4:
            ranges.append({"start": hex(pc), "limit": hex(pc + 4)})
        else:
            ranges[-1]["limit"] = hex(pc + 4)
        previous = pc
    for record in calls + data:
        record["after_stop"] = int(record["site"], 16) in after
    stats = Counter(e["kind"] for e in calls + data)
    imports = [c for c in calls if c["kind"] == "registration"]
    result.update(
        function_start=hex(start),
        function_limit=hex(limit),
        relation="entry" if start == entry else "nested",
        instruction_count=len(words),
        direct_calls=sum(c["transfer"] == "bl" for c in calls),
        conditionals=len(branches),
        after_stop_instructions=len(after),
        after_stop_calls=sum(c["transfer"] == "bl" and c["after_stop"] for c in calls),
        registrations=len(imports),
        registrations_after_stop=sum(c["after_stop"] for c in imports),
        registration_tail_calls=sum(c["transfer"] == "b" for c in imports),
        application_calls=stats["application"],
        timer_calls=stats["timer"],
        resource_calls=stats["resource"],
        destination_refs=stats["destination"],
        candidate_refs=stats["candidate"],
        address_literals=stats["address_literal"],
        branch_around_stop=bool(returns & _walk(graph, {start}, site)),
        unresolved_transfers=len(unresolved),
    )
    for field, items in (
        ("call_sites", calls),
        ("branch_sites", branches),
        ("data_sites", data),
        ("unresolved_sites", [hex(pc) for pc in sorted(unresolved)]),
        ("after_stop_ranges", ranges),
    ):
        result[field] = items[:_MAX_SITES]
        if len(items) > _MAX_SITES:
            result["issues"].append(field + "_limit")
    result["status"] = "partial" if result["issues"] else "analyzed"


def review_boundary(image: Image, entry: int, row: Row, observed: set[int]) -> Row:
    result: Row = {
        "scope": "stopped_function_static/1",
        "status": "unavailable",
        "boundary": row["runtime_boundary"],
        "site": row.get("stop_site"),
        "runtime_observed": False,
        "reachability": "unknown",
        "issues": [],
    }
    try:
        permitted = {
            "application_lifecycle": "application_state_unavailable",
            "method_registration": "external_runtime_registration",
        }
        if (
            not row["started"]
            or row["completed"]
            or permitted.get(row["runtime_boundary"]) != row["stop"]
        ):
            raise Gap("boundary_state_inconsistent")
        if not row.get("stop_site"):
            raise Gap("boundary_site_missing")
        witness = row.get("boundary_observation") or {}
        site = int(row["stop_site"], 16)
        if (
            witness.get("scope") != "offline_guest_blocks/1"
            or witness.get("site") != row["stop_site"]
            or not image.contains("__text", site, 4)
            or witness.get("stub") != hex(_direct(site, _words(image, site, 4)[0]))
        ):
            result["issues"].append("guest_block_not_bound")
        _analyze(image, entry, site, observed, result)
        if "guest_block_not_bound" not in result["issues"]:
            from .ios_arguments import static_binding

            binding = static_binding(image, site, int(witness["stub"], 16), row["runtime_boundary"])
            if binding is not None:
                result["argument_binding"] = binding
    except Gap as exc:
        result["issues"].append(str(exc))
    except (KeyError, ValueError, TypeError, IndexError, struct.error):
        result["issues"].append("boundary_metadata_invalid")
    return result
