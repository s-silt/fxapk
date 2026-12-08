"""Bounded folding for an already validated, straight-line DEX literal expression.

This helper does not parse APKs, execute code, or establish origin or attribution.
The caller must independently verify instruction order, control flow, types, and
the original DEX bytes. An inferred value must never be promoted to a literal hit.
"""
from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from typing import Literal

_MAX_STEPS = 256
_MAX_BYTES = 65536


@dataclass(frozen=True)
class FoldResult:
    value: bytes | None
    gap: Literal["unsupported", "budget", "invalid"] | None


def fold_literal_expression(
    ops: tuple[tuple[str, bytes | int | None], ...],
    *,
    max_steps: int = _MAX_STEPS,
    max_bytes: int = _MAX_BYTES,
) -> FoldResult:
    """Fold literal, concat, xor_byte and canonical RFC 4648 base64 operations.

    The byte budget charges every literal and every intermediate output;
    successful empty bytes are distinct from a coverage gap. A gap never
    includes a partial output.
    """
    if (type(max_steps) is not int or not 1 <= max_steps <= _MAX_STEPS
            or type(max_bytes) is not int or not 0 <= max_bytes <= _MAX_BYTES):
        return FoldResult(None, "budget")
    if type(ops) is not tuple:
        return FoldResult(None, "invalid")
    if len(ops) > max_steps:
        return FoldResult(None, "budget")
    stack: list[bytes] = []
    left = max_bytes
    for step in ops:
        if type(step) is not tuple or len(step) != 2:
            return FoldResult(None, "invalid")
        op, arg = step
        if type(op) is not str:
            return FoldResult(None, "invalid")
        if op == "literal" and type(arg) is bytes:
            size = len(arg)
            if size > left:
                return FoldResult(None, "budget")
            stack.append(arg)
        elif op == "concat" and arg is None and len(stack) >= 2:
            b, a = stack.pop(), stack.pop()
            size = len(a) + len(b)
            if size > left:
                return FoldResult(None, "budget")
            stack.append(a + b)
        elif op == "xor_byte" and type(arg) is int and 0 <= arg <= 255 and stack:
            a = stack.pop()
            size = len(a)
            if size > left:
                return FoldResult(None, "budget")
            stack.append(bytes(byte ^ arg for byte in a))
        elif op == "base64" and arg is None and stack:
            a = stack.pop()
            if len(a) % 4:
                return FoldResult(None, "invalid")
            size = len(a) // 4 * 3 - int(a.endswith(b"=")) - int(a.endswith(b"=="))
            if size > left:
                return FoldResult(None, "budget")
            try:
                decoded = base64.b64decode(a, validate=True)
            except (ValueError, binascii.Error):
                return FoldResult(None, "invalid")
            if base64.b64encode(decoded) != a:
                return FoldResult(None, "invalid")
            stack.append(decoded)
        elif op not in ("literal", "concat", "xor_byte", "base64"):
            return FoldResult(None, "unsupported")
        else:
            return FoldResult(None, "invalid")
        left -= size
    return FoldResult(stack[0], None) if len(stack) == 1 else FoldResult(None, "invalid")
