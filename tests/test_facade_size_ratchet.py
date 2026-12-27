"""门面文件与钉死函数的体量只减不增：新逻辑放进紧邻的 ``_*.py``。"""

from __future__ import annotations

import ast
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

FILE_CEILINGS: dict[str, int] = {
    "fxapk/core/apk.py": 1619,
    "fxapk/core/corpus.py": 1596,
    "fxapk/dynamic/capture.py": 5551,
    "fxapk/dynamic/pcap_ingest.py": 2947,
    "fxapk/dynamic/merge.py": 3048,
    "fxapk/cli.py": 1995,
}
FUNCTION_CEILINGS: dict[str, int] = {
    "fxapk/dynamic/capture.py::_capture": 968,
    "fxapk/cli.py::analyze": 497,
    "fxapk/dynamic/pcap_ingest.py::merge_into_report_json": 404,
}
FILE_SLACK = 40
FUNCTION_SLACK = 20
_GROW = "新逻辑放进紧邻的 `_*.py`；确需增加时调高本表并在提交说明写原因"


def _file_lines(rel: str) -> int:
    path = REPO / rel
    assert path.is_file(), f"{rel} 不存在"
    return len(path.read_text(encoding="utf-8").splitlines())


def _function_lines(key: str) -> int:
    rel, name = key.split("::")
    path = REPO / rel
    assert path.is_file(), f"{rel} 不存在"
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            assert node.end_lineno is not None
            return node.end_lineno - node.lineno + 1
    raise AssertionError(f"{key} 不存在")


def test_facades_do_not_grow() -> None:
    for rel, ceiling in FILE_CEILINGS.items():
        actual = _file_lines(rel)
        assert actual <= ceiling, f"{rel} 增长到 {actual} 行，上限 {ceiling}：{_GROW}"
        assert ceiling - actual <= FILE_SLACK, f"{rel} 已瘦身到 {actual} 行，请把上限调低到 {actual}"


def test_pinned_functions_do_not_grow() -> None:
    for key, ceiling in FUNCTION_CEILINGS.items():
        actual = _function_lines(key)
        assert actual <= ceiling, f"{key} 增长到 {actual} 行，上限 {ceiling}：{_GROW}"
        assert ceiling - actual <= FUNCTION_SLACK, f"{key} 已瘦身到 {actual} 行，请把上限调低到 {actual}"
