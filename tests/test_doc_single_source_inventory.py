"""Tie documented inventories to production source without installing optional SDKs."""

import ast
from pathlib import Path
import re
import tomllib

import pytest

from tools.release_preflight import PROJECTS

ROOT = Path(__file__).resolve().parents[1]


def _read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def test_documented_mcp_tools_match_production_registrations() -> None:
    tree = ast.parse(_read("plugins/fxapk-mcp/src/fxapk_mcp/server.py"))
    names = [
        ast.literal_eval(kw.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
        for decorator in node.decorator_list
        if isinstance(decorator, ast.Call)
        and isinstance(decorator.func, ast.Attribute)
        and isinstance(decorator.func.value, ast.Name)
        and decorator.func.value.id == "server"
        and decorator.func.attr == "tool"
        for kw in decorator.keywords
        if kw.arg == "name"
    ]
    assert names and len(set(names)) == len(names)

    readme = _read("plugins/fxapk-mcp/README.md").split("## Exposed Tools")[1].split("## Properties")[0]
    assert f"Exactly {len(names)} read-only, redacted tools" in readme
    assert re.findall(r"^- `(\w+)`", readme, re.MULTILINE) == names
    for path in (".github/release-notes-template.md", "AGENTS.md"):
        listing = "、".join(f"`{name}`" for name in names)
        assert f"{len(names)} 个只读脱敏工具（{listing}）" in _read(path)
    for path in ("ARCHITECTURE.md", "SECURITY_MODEL.md"):
        assert f"{len(names)} 个" in _read(path)
        assert all(f"`{name}`" in _read(path) for name in names[-3:])


@pytest.mark.parametrize("path", [
    ".github/release-notes-template.md", "AGENTS.md", "ARCHITECTURE.md", "SECURITY_MODEL.md",
])
def test_documented_release_counts_match_preflight_inventory(path: str) -> None:
    doc = _read(path)
    assert set(re.findall(r"(\d+) 个发行包", doc)) == {str(len(PROJECTS))}
    assert set(re.findall(r"(\d+) 份(?:经核验)?(?:\s+`\.whl`/`\.tar\.gz`)?\s*(?:wheel/sdist 的 )?归档", doc)) == {
        str(2 * len(PROJECTS)),
    }
    assert "`SHA256SUMS.txt`" in doc


def test_release_notes_list_each_plugin_wheel_in_preflight_inventory() -> None:
    notes = _read(".github/release-notes-template.md")
    expected = {
        tomllib.loads(_read(path))["project"]["name"].replace("-", "_")
        for path in PROJECTS[1:]
    }
    assert set(re.findall(r"\./(fxapk_\w+)-\$\w+-py3-none-any\.whl", notes)) == expected
