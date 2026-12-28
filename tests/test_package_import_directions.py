"""fxapk 顶层子包之间的导入方向只许与基线一致：新增或消失的方向都要显式更新。"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from tests.test_architecture_boundaries import _imports_from_source

REPO = Path(__file__).resolve().parents[1]
FXAPK = REPO / "fxapk"
RecordProperty = Callable[[str, object], None]
_NON_PACKAGE_TARGETS = frozenset({"__version__", "_version", "_FALLBACK_VERSION"})

PACKAGE_EDGES: frozenset[tuple[str, str]] = frozenset({
    ("analyzers", "config"),
    ("analyzers", "core"),
    ("analyzers", "enrichers"),
    ("analyzers", "network"),
    ("attribution", "core"),
    ("attribution", "network"),
    ("calibration", "core"),
    ("cli", "commands"),
    ("cli", "core"),
    ("cli", "dynamic"),
    ("cli", "plugins"),
    ("cli", "report"),
    ("cli", "selfcheck"),
    ("commands", "analyzers"),
    ("commands", "cli"),
    ("commands", "config"),
    ("commands", "core"),
    ("commands", "dynamic"),
    ("commands", "plugins"),
    ("commands", "report"),
    ("commands", "selfcheck"),
    ("config", "attribution"),
    ("config", "core"),
    ("config", "dynamic"),
    ("core", "analyzers"),
    ("core", "attribution"),
    ("core", "calibration"),
    ("core", "commands"),
    ("core", "config"),
    ("core", "dynamic"),
    ("core", "enrichers"),
    ("core", "network"),
    ("core", "plugins"),
    ("core", "report"),
    ("dynamic", "analyzers"),
    ("dynamic", "config"),
    ("dynamic", "core"),
    ("dynamic", "network"),
    ("dynamic", "plugins"),
    ("dynamic", "report"),
    ("enrichers", "config"),
    ("enrichers", "core"),
    ("network", "attribution"),
    ("network", "core"),
    ("report", "attribution"),
    ("report", "commands"),
    ("report", "core"),
    ("selfcheck", "core"),
    ("selfcheck", "enrichers"),
    ("selfcheck", "plugins"),
})


def _layer(parts: list[str]) -> str | None:
    if len(parts) < 2 or parts[0] != "fxapk" or parts[1] in _NON_PACKAGE_TARGETS:
        return None
    return parts[1]


def direction_edges(source: str, package: str, own_layer: str) -> set[tuple[str, str]]:
    edges: set[tuple[str, str]] = set()
    for name in _imports_from_source(source, package):
        target = _layer(name.split("."))
        if target is not None and target != own_layer:
            edges.add((own_layer, target))
    return edges


def scan() -> tuple[set[tuple[str, str]], int, dict[tuple[str, str], set[str]]]:
    edges: set[tuple[str, str]] = set()
    files: dict[tuple[str, str], set[str]] = {}
    paths = sorted(FXAPK.rglob("*.py"))
    for path in paths:
        rel = path.relative_to(REPO)
        package = ".".join(rel.parent.parts)
        own = rel.parts[1] if len(rel.parts) > 2 else rel.stem
        for edge in direction_edges(path.read_text(encoding="utf-8"), package, own):
            edges.add(edge)
            files.setdefault(edge, set()).add(rel.as_posix())
    return edges, len(paths), files


def test_package_level_import_directions_match_the_baseline(record_property: RecordProperty) -> None:
    edges, scanned, _ = scan()
    record_property("scanned_files", scanned)
    assert scanned > 300
    added, removed = sorted(edges - PACKAGE_EDGES), sorted(PACKAGE_EDGES - edges)
    assert added == [], f"新增跨包依赖方向：{added}"
    assert removed == [], f"请从基线删除：{removed}"


def test_direction_scanner_sees_a_function_level_import() -> None:
    source = "def f():\n    from fxapk.dynamic import capture\n    return capture\n"
    assert ("network", "dynamic") in direction_edges(source, "fxapk.network", "network")
