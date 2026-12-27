"""Phase C 新增模块不用浮点：评分、阈值、时间差一律整数。"""

from __future__ import annotations

import ast
import base64
import inspect
import textwrap
from collections.abc import Callable
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
RecordProperty = Callable[[str, object], None]
PHASE_C_NEW_MODULES = (
    "fxapk/core/authenticode.py",
    "fxapk/core/container_time.py",
    "fxapk/core/closure/expansion.py",
    "fxapk/core/closure/historical.py",
    "fxapk/core/closure/routing.py",
)


def float_uses(source: str) -> list[str]:
    hits: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Constant) and isinstance(node.value, float):
            hits.append(f"L{node.lineno}: float literal {node.value!r}")
        elif isinstance(node, (ast.BinOp, ast.AugAssign)) and isinstance(node.op, ast.Div):
            hits.append(f"L{node.lineno}: true division")
        elif isinstance(node, ast.Name) and node.id == "float":
            hits.append(f"L{node.lineno}: float")
    return hits


def test_phase_c_new_modules_use_no_float(record_property: RecordProperty) -> None:
    files = [REPO / rel for rel in PHASE_C_NEW_MODULES]
    record_property("scanned_files", len(files))
    assert len(files) == 5 and all(path.is_file() for path in files)
    bad = {
        rel: hits
        for rel in PHASE_C_NEW_MODULES
        if (hits := float_uses((REPO / rel).read_text(encoding="utf-8")))
    }
    assert bad == {}


def test_float_scanner_catches_each_form() -> None:
    assert float_uses("x = 0.95 * n\n")
    assert float_uses("x = a / b\n")
    assert float_uses("x /= 2\n")
    assert float_uses("def f(x: float) -> int:\n    return int(x)\n")
    assert float_uses("y = float(x)\n")
    assert not float_uses("x = a // b\ny = 95 * n >= 100 * m\nz = 10_000\n")


def test_encoded_command_keeps_the_95_percent_printable_threshold_without_float() -> None:
    from fxapk.analyzers.windows_pe import _decode_encoded_command

    def token(text: str) -> str:
        return base64.b64encode(text.encode("utf-16-le")).decode("ascii")

    at_threshold = "a" * 19 + "\x01"
    below = "a" * 18 + "\x01\x02"
    assert _decode_encoded_command(token(at_threshold)) == at_threshold
    assert _decode_encoded_command(token(below)) is None
    assert float_uses(textwrap.dedent(inspect.getsource(_decode_encoded_command))) == []
