"""Every test that bounds measured elapsed time from above carries ``@pytest.mark.wallclock``.

Windows, macOS and Linux py3.11 and py3.12 CI run ``-m wallclock`` serially before the parallel
``-m "not wallclock"`` step, so an unmarked timing assertion would compete with other workers for
CPU. A test is timing-bound when an
``assert`` compares, as the smaller side, an expression that subtracts from a ``time.monotonic`` /
``time.perf_counter`` / ``time.time`` reading (directly or through a local name assigned from one).
Elapsed time returned by a same-file helper, and a subscript whose key contains ``elapsed``, count as measured too.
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


def _ordered(fn: ast.AST) -> list[ast.AST]:
    return sorted(ast.walk(fn), key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)))


def _measures(node: ast.AST, names: set[str]) -> bool:
    for n in ast.walk(node):
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Sub) and _is_clock(n.left):
            return True
        if isinstance(n, ast.Name) and n.id in names:
            return True
        if (isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant)
                and isinstance(n.slice.value, str) and "elapsed" in n.slice.value):
            return True
    return False


def _track(n: ast.AST, names: set[str]) -> None:
    if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and n.value is not None and _measures(n.value, names):
        targets = n.targets if isinstance(n, ast.Assign) else [n.target]
        names.update(t.id for target in targets for t in ast.walk(target) if isinstance(t, ast.Name))


def _returns_elapsed(fn: ast.FunctionDef | ast.AsyncFunctionDef, helpers: frozenset[str]) -> bool:
    names: set[str] = set(helpers)
    for n in _ordered(fn):
        _track(n, names)
        if isinstance(n, ast.Return) and n.value is not None and _measures(n.value, names):
            return True
    return False


def _module_helpers(tree: ast.Module) -> frozenset[str]:
    return frozenset(
        n.name for n in tree.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not n.name.startswith("test_")
        and _returns_elapsed(n, frozenset())
    )


def _upper_bounds_elapsed(fn: ast.FunctionDef | ast.AsyncFunctionDef, helpers: frozenset[str] = frozenset()) -> bool:
    names: set[str] = set(helpers)
    names.update(
        n.name for n in ast.walk(fn)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n is not fn and _returns_elapsed(n, helpers)
    )
    for n in _ordered(fn):
        _track(n, names)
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
        helpers = _module_helpers(tree)
        for fn, cls_marked in _tests(tree):
            where = f"{path.relative_to(TESTS.parent).as_posix()}::{fn.name}"
            bound, marked = _upper_bounds_elapsed(fn, helpers), _has_mark(fn.decorator_list) or cls_marked or module_marked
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


def test_detector_follows_same_file_helpers_and_reported_elapsed() -> None:
    assert _flags("def test_a():\n    def elapsed(n):\n        t0 = time.monotonic()\n        work(n)\n        return time.monotonic() - t0\n    par = elapsed(8)\n    assert par < 0.5\n")
    assert _flags("def test_a():\n    report = run()\n    assert report['deobf_elapsed_ms'] < 300.0\n")
    assert _flags("def test_a():\n    ms = stats['elapsed_ms']\n    assert ms <= 50\n")
    tree = ast.parse("def _timed(fn):\n    t0 = time.perf_counter()\n    fn()\n    return (time.perf_counter() - t0) * 1000\n\n\ndef test_a():\n    assert _timed(work) < 5\n")
    helpers = _module_helpers(tree)
    assert helpers == frozenset({"_timed"})
    fn = tree.body[1]
    assert isinstance(fn, ast.FunctionDef)
    assert _upper_bounds_elapsed(fn, helpers)
    assert not _upper_bounds_elapsed(fn)


def test_detector_ignores_helpers_and_fields_that_are_not_elapsed_bounds() -> None:
    assert not _flags("def test_a():\n    def count(n):\n        return n * 2\n    assert count(3) < 10\n")
    assert not _flags("def test_a():\n    def deadline():\n        return time.monotonic() + 5\n    assert not expired(deadline())\n")
    assert not _flags("def test_a():\n    assert stats['elapsed_ms'] >= 0\n")
