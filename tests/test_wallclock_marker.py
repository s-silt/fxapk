"""Every test that bounds measured elapsed time from above carries ``@pytest.mark.wallclock``.

Windows, macOS and Linux py3.11 CI run ``-m wallclock`` serially before the parallel
``-m "not wallclock"`` step, so an unmarked timing assertion would compete with other workers for
CPU. A test is timing-bound when an
``assert`` compares, as the smaller side, an expression that subtracts from a ``time.monotonic`` /
``time.perf_counter`` / ``time.time`` reading (directly or through a local name assigned from one).
"""

from __future__ import annotations

import ast
from pathlib import Path

TESTS = Path(__file__).resolve().parent
_CLOCKS = frozenset({"monotonic", "perf_counter", "time", "monotonic_ns", "perf_counter_ns"})


def _is_clock(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    f = node.func
    if isinstance(f, ast.Attribute):
        return f.attr in _CLOCKS and isinstance(f.value, ast.Name) and f.value.id == "time"
    return isinstance(f, ast.Name) and f.id in {"monotonic", "perf_counter", "monotonic_ns", "perf_counter_ns"}


def _measures(node: ast.AST, names: set[str]) -> bool:
    for n in ast.walk(node):
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Sub) and _is_clock(n.left):
            return True
        if isinstance(n, ast.Name) and n.id in names:
            return True
    return False


def _upper_bounds_elapsed(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    names: set[str] = set()
    nodes = sorted(ast.walk(fn), key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)))
    for n in nodes:
        if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and n.value is not None and _measures(n.value, names):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            names.update(t.id for target in targets for t in ast.walk(target) if isinstance(t, ast.Name))
        if isinstance(n, ast.Assert) and isinstance(n.test, ast.Compare):
            sides = [n.test.left, *n.test.comparators]
            for i, op in enumerate(n.test.ops):
                small = sides[i] if isinstance(op, (ast.Lt, ast.LtE)) else sides[i + 1] if isinstance(op, (ast.Gt, ast.GtE)) else None
                if small is not None and _measures(small, names):
                    return True
    return False


def _has_mark(decorators: list[ast.expr]) -> bool:
    for d in decorators:
        target = d.func if isinstance(d, ast.Call) else d
        if isinstance(target, ast.Attribute) and target.attr == "wallclock":
            return True
    return False


def _module_marked(tree: ast.Module) -> bool:
    for n in tree.body:
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "pytestmark" for t in n.targets):
            vals = n.value.elts if isinstance(n.value, (ast.List, ast.Tuple)) else [n.value]
            if _has_mark(list(vals)):
                return True
    return False


def _tests(tree: ast.Module) -> list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, bool]]:
    out: list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, bool]] = []
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_"):
            out.append((n, False))
        elif isinstance(n, ast.ClassDef) and n.name.startswith("Test"):
            cls_marked = _has_mark(n.decorator_list)
            out += [(m, cls_marked) for m in n.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and m.name.startswith("test_")]
    return out


def scan() -> tuple[list[str], list[str]]:
    """Return (timing-bound tests without the mark, marked tests with no timing bound)."""
    missing: list[str] = []
    stale: list[str] = []
    for path in sorted(TESTS.rglob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        module_marked = _module_marked(tree)
        for fn, cls_marked in _tests(tree):
            where = f"{path.relative_to(TESTS.parent).as_posix()}::{fn.name}"
            bound, marked = _upper_bounds_elapsed(fn), _has_mark(fn.decorator_list) or cls_marked or module_marked
            if bound and not marked:
                missing.append(where)
            elif marked and not bound and not (cls_marked or module_marked):
                stale.append(where)
    return missing, stale


def test_timing_bound_tests_are_marked_wallclock() -> None:
    missing, stale = scan()
    assert missing == [], "add @pytest.mark.wallclock to:\n" + "\n".join(missing)
    assert stale == [], "@pytest.mark.wallclock on a test with no elapsed-time upper bound:\n" + "\n".join(stale)


def _flags(src: str) -> bool:
    fn = ast.parse(src).body[0]
    assert isinstance(fn, ast.FunctionDef)
    return _upper_bounds_elapsed(fn)


def test_detector_covers_direct_named_and_reversed_bounds() -> None:
    assert _flags("def test_a():\n    t0 = time.monotonic()\n    assert time.monotonic() - t0 < 0.5\n")
    assert _flags("def test_a():\n    t0 = time.perf_counter()\n    dt = (time.perf_counter() - t0) * 1e3\n    assert dt <= 50\n")
    assert _flags("def test_a():\n    t0 = perf_counter()\n    best = min(9.0, perf_counter() - t0)\n    assert 0.5 > best\n")


def test_detector_ignores_lower_bounds_and_deadlines() -> None:
    assert not _flags("def test_a():\n    t0 = time.monotonic()\n    assert time.monotonic() - t0 >= 0.04\n")
    assert not _flags("def test_a():\n    assert not wait(root, time.monotonic() + 5)\n")
    assert not _flags("def test_a():\n    assert not fresh({'at': time.time() + 1000})\n")
