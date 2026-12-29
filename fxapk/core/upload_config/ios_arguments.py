"""Inspect registers only at an already blocked call. Never resume the guest."""

from __future__ import annotations

import logging
import struct
from typing import Any

from .ios import _branch, _pair, _words
from .ios_boundary import _address, _conditional, _stub_binding, observed_boundary
from .model import Gap, Row, sha
from .objc_guest import _selector, executable


def _check(value: object) -> None:
    if not value:
        raise ValueError("argument_not_bound")


def _binding(vm: Any, stub: int, service: int, symbol: str) -> int:
    image = vm.image
    page, load = _words(image, stub, 8)
    slot = _pair(stub, page, load)
    if slot is None:
        raise ValueError("unbound_slot")
    _check(not slot % 8 and _stub_binding(image, stub) == symbol)
    _check(vm.ptr(slot) == vm.arg(16) == service and vm.bound.get(service) == symbol)
    return slot


def record_lookup(vm: Any, service: int, value: int) -> tuple[int, int, int] | None:
    """Keep only one transient class lookup, with its observed caller and argument."""
    try:
        blocks = list(vm.block_history)
        site = blocks[-3][1]
        obs = observed_boundary(vm.image, blocks, service, site)
        if obs and int(obs["block_start"], 16) <= site - 8:
            _binding(vm, int(obs["stub"], 16), service, "_objc_getClass")
            return site, vm.arg(0), value
    except Exception as exc:
        # Return no evidence, without exposing the guest's argument or changing execution.
        logging.getLogger(__name__).debug("iOS class lookup not verified (%s)", type(exc).__name__)
        return None
    return None


def _load(image: Any, pc: int, register: int) -> int:
    page, load = _words(image, pc, 8)
    slot = _pair(pc, page, load)
    if slot is None or slot % 8 or load & 31 != register:
        raise ValueError("load_unconfirmed")
    return slot


def _materialized(image: Any, pc: int, register: int) -> int:
    page, add = _words(image, pc, 8)
    ref = _address(pc + 4, page, add)
    if not ref or ref[1] != "address" or add & 0xFFC0001F != 0x91000000 | register:
        raise ValueError("address_unconfirmed")
    return ref[0]


def static_binding(image: Any, site: int, stub: int, boundary: str) -> Row | None:
    """Independently derive stop operands from file bytes, without guest registers."""
    try:
        application = boundary == "application_lifecycle"
        _check(_branch(site, _words(image, site, 4)[0]) == stub)
        if application:
            _check(image.contains("__objc_stubs", stub, 20))
            _check(_stub_binding(image, stub + 8) == "_objc_msgSend")
            source = _load(image, site - 8, 0)
            _check(image.contains("__objc_classrefs", source, 8))
            symbol = image.bindings.get(source)
            _check(symbol in ("_OBJC_CLASS_$_UIApplication", "_OBJC_CLASS_$_NSApplication"))
            name = symbol.partition("$_")[2].encode("ascii")
            selector = _load(image, stub, 1)
            result: Row = {"service": "shared_application"}
        else:
            _check(boundary == "method_registration" and image.contains("__stubs", stub, 12))
            _check(_stub_binding(image, stub) == "_MSHookMessageEx")
            call = site - 32
            _check(image.contains("__text", call - 8, 44))
            lookup = _branch(call, _words(image, call, 4)[0])
            if lookup is None or not image.contains("__stubs", lookup, 12):
                return None
            _check(_stub_binding(image, lookup) == "_objc_getClass")
            _check(_words(image, call + 4, 4)[0] == 0xAA0003F3)
            source = _materialized(image, call - 8, 0)
            _check(source and image.contains("__cstring", source))
            raw = image.read(source, min(128, sum(image.sections["__cstring"]) - source))
            name, nul, _ = raw.partition(b"\0")
            _check(nul and name.startswith(b"NS") and name.isascii())
            _check("_OBJC_CLASS_$_" + name.decode("ascii") in image.bindings.values())
            selector = _load(image, site - 24, 1)
            impl = _materialized(image, site - 16, 2)
            output = _materialized(image, site - 8, 3)
            _check(executable(image, impl) and impl in image.function_starts)
            _check(not output % 8 and any(image.contains(s, output, 8) for s in ("__bss", "__data")))
            _check(any(s.prot == 3 and s.va <= output <= s.va + s.size - 8 for s in image.segments))
            result = {"service": "message_registration", "lookup_site": hex(call),
                      "implementation_site": hex(impl), "output_slot": hex(output)}
        _check(image.contains("__objc_selrefs", selector, 8))
        address = int.from_bytes(image.read(selector, 8), "little")
        text = _selector(image, address).encode("ascii")
        _check(not application or text == b"sharedApplication")
        result.update(site=hex(site), stub=hex(stub), class_source=hex(source), class_sha256=sha(name),
                      import_slot=hex(_load(image, stub + 8 if application else stub, 16)),
                      selector_slot=hex(selector), selector_sha256=sha(text))
        return result
    except (IndexError, KeyError, ValueError, TypeError, AttributeError, Gap, struct.error):
        return None


def _inspect(vm: Any, service: int, obs: Row, lookup: tuple[int, int, int] | None) -> Row:
    image = vm.image
    site, stub, start = (int(obs[k], 16) for k in ("site", "stub", "block_start"))
    receiver = vm.obj.get(vm.arg(0))
    _check(isinstance(receiver, tuple) and receiver[0] == "NSClass")
    name = receiver[1]
    _check(vm.classes.get(name) == vm.arg(0))
    application = vm.boundary == "application_lifecycle"
    slot = _binding(vm, stub + 8 if application else stub, service,
                    "_objc_msgSend" if application else "_MSHookMessageEx")
    result: Row = {
        "status": "verified", "site": obs["site"], "stub": obs["stub"],
        "service": "shared_application" if application else "message_registration",
        "import_slot": hex(slot), "class_sha256": sha(name.encode("ascii")),
    }
    if application:
        _check(start == site - 8 and image.contains("__objc_stubs", stub, 20))
        source = _load(image, start, 0)
        _check(image.contains("__objc_classrefs", source, 8) and vm.ptr(source) == vm.arg(0))
        _check(name in ("UIApplication", "NSApplication"))
        _check(image.bindings.get(source) == "_OBJC_CLASS_$_" + name)
        selector = _load(image, stub, 1)
        # The observed fallthrough and these two loads must leave the tested
        # register untouched through to the trap, including the selector stub.
        pc = start - 4
        word = _words(image, pc, 4)[0]
        cond = _conditional(pc, word)
        if cond and cond[0] in ("cbz", "cbnz") and obs.get("branch_site") == hex(pc):
            _check(obs.get("branch_opcode") == word)
            reg = word & 31
            _check(19 <= reg <= 28 and obs["branch_next"] == hex(start))
            _check(obs["branch_target"] == hex(cond[1]) and obs["branch_taken"] is False)
            _check(all(_words(image, loc, 4)[0] & 31 != reg for loc in (start, stub)))
            bits = 64 if word >> 31 else 32
            zero = vm.arg(reg) & ((1 << bits) - 1) == 0
            _check(zero == (cond[0] == "cbnz"))
            result["condition"] = {"site": hex(pc), "kind": cond[0], "register": reg,
                                   "width": bits, "zero": zero}
    else:
        _check(vm.boundary == "method_registration" and image.contains("__stubs", stub, 12))
        # Restrict the proof to a consecutive class lookup and unmodified X0
        # followed by three independent, file-backed argument preparations.
        if lookup is None:
            raise ValueError("lookup_unobserved")
        call, source, value = lookup
        _check(start == call + 4 == site - 28 and vm.arg(0) == value)
        _check(_materialized(image, call - 8, 0) == source)
        _check(image.contains("__cstring", source, len(name) + 1))
        _check(image.read(source, len(name) + 1) == name.encode("ascii") + b"\0")
        _check(_words(image, start, 4)[0] == 0xAA0003F3 and vm.arg(19) == value)
        selector = _load(image, site - 24, 1)
        _check(all(_words(image, loc, 4)[0] & 31 not in (0, 1, 2, 19)
                   for loc in (site - 24, site - 8)))
        _check(_words(image, site - 16, 4)[0] & 31 not in (0, 1, 19))
        impl, output = vm.arg(2), vm.arg(3)
        _check(_materialized(image, site - 16, 2) == impl and impl in image.function_starts)
        _check(executable(image, impl) and _materialized(image, site - 8, 3) == output)
        _check(not output % 8 and any(image.contains(s, output, 8) for s in ("__bss", "__data")))
        _check(any(s.prot == 3 and s.va <= output <= s.va + s.size - 8 for s in image.segments))
        result.update(lookup_site=hex(call), implementation_site=hex(impl), output_slot=hex(output))
    _check(image.contains("__objc_selrefs", selector, 8))
    address = int.from_bytes(image.read(selector, 8), "little")
    _check(vm.ptr(selector) == vm.arg(1) == address)
    text = _selector(image, address).encode("ascii")
    _check(vm.cstr(address, 256) == text and (not application or text == b"sharedApplication"))
    result.update(class_source=hex(source), selector_slot=hex(selector), selector_sha256=sha(text))
    _check(static_binding(image, site, stub, vm.boundary) == {
        k: v for k, v in result.items() if k not in ("status", "condition")
    })
    return result


def inspect_arguments(vm: Any, service: int, obs: Row, lookup: tuple[int, int, int] | None) -> Row:
    base: Row = {"scope": "offline_boundary_arguments/1", "service_executed": False}
    try:
        return {**base, **_inspect(vm, service, obs, lookup)}
    except Exception:
        return {**base, "status": "unavailable"}
