"""Phase B 静态边界（七层补充第 1.4、2 节）：导入方向、旧路径导入、门面寻址、钉死函数留驻、
阶段 meta 写入声明与拆出模块的死私有符号。

每个扫描都断言实际扫描的文件集合非空，并配一条喂构造违规源码的自检用例。扫描文件数经
``record_property`` 写入 junit 报告，空扫描在报告里可见。
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path

import pytest

from fxapk.core import pipeline
from tests.test_architecture_boundaries import _hits, _imports_from_source

REPO = Path(__file__).resolve().parents[1]
FXAPK = REPO / "fxapk"
#: pytest 的 ``record_property`` fixture（pytest 未导出其类型）。
RecordProperty = Callable[[str, object], None]


def _rel(path: Path) -> str:
    return path.relative_to(REPO).as_posix()


def _package_of(path: Path) -> str:
    return ".".join(path.relative_to(REPO).parent.parts)


def _imports(path: Path) -> list[str]:
    return list(_imports_from_source(path.read_text(encoding="utf-8"), _package_of(path)))


# ---------------------------------------------------------------------------
# 导入方向
# ---------------------------------------------------------------------------

#: ``fxapk.core`` → ``fxapk.dynamic`` 的既有边，PB-1 未消除（PCAP 隔离解码要用 dynamic 的解析器与
#: 数据类型，改指 ``network.fingerprints`` 不适用）。只许减少：新增边或名单里已消失的边都会报红。
CORE_TO_DYNAMIC_ALLOWED: frozenset[tuple[str, str]] = frozenset({
    ("fxapk/core/isolated_ingest.py", "fxapk.dynamic._pcap_wire"),
    ("fxapk/core/isolated_ingest.py", "fxapk.dynamic.pcap_ingest"),
})


def _edges(paths: Iterable[Path], forbidden: tuple[str, ...]) -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    for path in paths:
        for name in _imports(path):
            for prefix in forbidden:
                if _hits(name, (prefix,)):
                    found.add((_rel(path), _trim(name)))
    return found


def _trim(name: str) -> str:
    """``from fxapk.dynamic.pcap_ingest import Flow`` 会同时产出 ``…pcap_ingest`` 与 ``…pcap_ingest.Flow``；
    边按模块记，去掉首字母大写或非模块的叶子。"""
    parts = name.split(".")
    while len(parts) > 2 and not (FXAPK.parent / Path(*parts)).with_suffix(".py").is_file() \
            and not (FXAPK.parent / Path(*parts) / "__init__.py").is_file():
        parts.pop()
    return ".".join(parts)


def test_network_layer_never_imports_dynamic_or_closure(record_property: RecordProperty) -> None:
    files = sorted((FXAPK / "network").rglob("*.py"))
    record_property("scanned_files", len(files))
    assert files
    assert _edges(files, ("fxapk.dynamic", "fxapk.core.closure")) == set()


def test_core_layer_imports_of_dynamic_are_limited_to_the_frozen_list(record_property: RecordProperty) -> None:
    files = sorted((FXAPK / "core").rglob("*.py"))
    record_property("scanned_files", len(files))
    assert len(files) > 50
    assert _edges(files, ("fxapk.dynamic",)) == CORE_TO_DYNAMIC_ALLOWED


def test_pcap_split_modules_never_import_closure(record_property: RecordProperty) -> None:
    files = sorted((FXAPK / "dynamic").glob("_pcap_*.py"))
    record_property("scanned_files", len(files))
    assert len(files) >= 2
    assert _edges(files, ("fxapk.core.closure",)) == set()


def test_import_direction_scanner_catches_a_synthetic_edge() -> None:
    source = "def f():\n    from ..dynamic.pcap_ingest import is_known_intercept_ip\n"
    names = list(_imports_from_source(source, "fxapk.core"))
    assert any(_hits(n, ("fxapk.dynamic",)) for n in names)


# ---------------------------------------------------------------------------
# 旧路径导入（第 1.4 节）
# ---------------------------------------------------------------------------

#: 已下沉到 ``fxapk.network.fingerprints`` 的符号 → 旧模块。旧模块只为仓外调用方 re-export。
MOVED_SYMBOLS: dict[str, frozenset[str]] = {
    "is_known_intercept_ip": frozenset({"fxapk.dynamic.pcap_ingest"}),
    "favicon_hash": frozenset({"fxapk.dynamic.fingerprint"}),
    "mmh3_x86_32": frozenset({"fxapk.dynamic.fingerprint"}),
}


def old_path_imports(source: str, package: str) -> list[str]:
    """``from <旧模块> import <已下沉符号>`` 与 ``import <旧 fingerprint 模块>``。属性访问
    （``pcap_ingest.is_known_intercept_ip``）是门面打桩点，不在此列。"""
    hits: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom):
            resolved = list(_imports_from_source(ast.unparse(node), package))
            base = resolved[0] if node.module else ""
            for alias in node.names:
                if alias.name in MOVED_SYMBOLS and base in MOVED_SYMBOLS[alias.name]:
                    hits.append(f"from {base} import {alias.name}")
                if f"{base}.{alias.name}" == "fxapk.dynamic.fingerprint":
                    hits.append("from fxapk.dynamic import fingerprint")
        elif isinstance(node, ast.Import):
            hits.extend(f"import {a.name}" for a in node.names if a.name == "fxapk.dynamic.fingerprint")
    return hits


def test_repo_code_imports_moved_fingerprints_only_from_network(record_property: RecordProperty) -> None:
    reexports = {"fxapk/dynamic/fingerprint.py"}
    files = [p for p in sorted(FXAPK.rglob("*.py")) if _rel(p) not in reexports]
    record_property("scanned_files", len(files))
    assert len(files) > 300
    bad = {
        _rel(p): hits
        for p in files
        if (hits := old_path_imports(p.read_text(encoding="utf-8"), _package_of(p)))
    }
    assert bad == {}


def test_old_path_scanner_catches_absolute_relative_and_module_forms() -> None:
    assert old_path_imports("from fxapk.dynamic.pcap_ingest import is_known_intercept_ip\n", "fxapk.core")
    assert old_path_imports("def f():\n    from ..dynamic.fingerprint import favicon_hash\n", "fxapk.core")
    assert old_path_imports("from fxapk.dynamic import fingerprint\n", "fxapk.analyzers")
    assert old_path_imports("import fxapk.dynamic.fingerprint\n", "fxapk.analyzers")
    assert not old_path_imports("from fxapk.network.fingerprints import favicon_hash\n", "fxapk.analyzers")
    assert not old_path_imports("from fxapk.dynamic import pcap_ingest\n", "fxapk.dynamic")


# ---------------------------------------------------------------------------
# 门面寻址（原计划 Phase B 铁律 3）
# ---------------------------------------------------------------------------

FACADES = (
    "fxapk.core.apk", "fxapk.core.corpus", "fxapk.dynamic.capture",
    "fxapk.dynamic.pcap_ingest", "fxapk.dynamic.merge", "fxapk.cli",
)
SPLIT_GLOBS = (
    "core/_apk_*.py", "core/_corpus_*.py", "dynamic/_capture_*.py", "dynamic/_pcap_*.py", "dynamic/_merge_*.py",
)
COMMAND_SPLITS = ("analyze_cmd", "dynamic_cmd", "probe_cmd", "case_cmd")


def split_modules() -> list[Path]:
    files = [p for pattern in SPLIT_GLOBS for p in sorted(FXAPK.glob(pattern))]
    files += [p for name in COMMAND_SPLITS if (p := FXAPK / "commands" / f"{name}.py").is_file()]
    return files


def facade_violations(source: str, package: str) -> list[str]:
    """``sys.modules[...]``、模块顶层 ``from <门面> import <符号>``（导入时早绑定）与默认参数捕获门面。

    函数体内的 ``from <门面> import <符号>`` 在每次调用时取值，能看到打桩后的属性，不算早绑定。
    """
    tree = ast.parse(source)
    out: list[str] = []
    facade_names: set[str] = set()
    top_level = {id(node) for node in tree.body}
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and ast.unparse(node.value) == "sys.modules":
            out.append(f"line {node.lineno}: sys.modules[...]")
        elif isinstance(node, ast.ImportFrom):
            resolved = list(_imports_from_source(ast.unparse(node), package))
            base = resolved[0] if node.module else ""
            for alias in node.names:
                if base in FACADES and id(node) in top_level:
                    out.append(f"line {node.lineno}: from {base} import {alias.name}")
                elif f"{base}.{alias.name}" in FACADES:
                    facade_names.add(alias.asname or alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in FACADES:
                    facade_names.add(alias.asname or alias.name.split(".")[0])
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            defaults = [*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)]
            for default in defaults:
                for sub in ast.walk(default):
                    root = sub
                    while isinstance(root, ast.Attribute):
                        root = root.value
                    captured = isinstance(root, ast.Name) and (root.id in facade_names or root.id == "_facade")
                    if captured or (isinstance(sub, ast.Call) and ast.unparse(sub.func) == "_facade"):
                        out.append(f"line {default.lineno}: default captures facade ({ast.unparse(default)})")
                        break
    return out


def test_split_modules_address_facades_only_at_call_time(record_property: RecordProperty) -> None:
    files = split_modules()
    record_property("scanned_files", len(files))
    assert len(files) >= 5
    bad = {
        _rel(p): hits
        for p in files
        if (hits := facade_violations(p.read_text(encoding="utf-8"), _package_of(p)))
    }
    assert bad == {}


def test_facade_scanner_catches_each_forbidden_form() -> None:
    pkg = "fxapk.dynamic"
    assert facade_violations("import sys\nx = sys.modules['fxapk.dynamic.capture']\n", pkg)
    assert facade_violations("from fxapk.dynamic.capture import _adb\n", pkg)
    assert facade_violations("from .merge import _load_events_field\n", pkg)
    assert not facade_violations("def f():\n    from .merge import _load_events_field\n", pkg)
    assert facade_violations("from fxapk.dynamic import capture\ndef f(n=capture.LIMIT):\n    pass\n", pkg)
    assert facade_violations("def f(n=_facade().LIMIT):\n    pass\n", pkg)
    assert not facade_violations(
        "import importlib\ndef _facade():\n    return importlib.import_module('fxapk.dynamic.capture')\n"
        "def f(n=None):\n    return _facade().LIMIT if n is None else n\n", pkg)


# ---------------------------------------------------------------------------
# 钉死函数留驻（原计划 Phase B 铁律 2）
# ---------------------------------------------------------------------------

PINNED: dict[str, tuple[str, ...]] = {
    "fxapk/core/pipeline.py": (
        "run", "_run_stage", "_stage_build_leads", "_stage_remote_config_fetch",
        "reconcile_hermes_identity_mismatch", "_dependency_versions",
    ),
    "fxapk/dynamic/capture.py": ("_capture",),
    "fxapk/core/corpus.py": ("reconcile_inventory", "snapshot_manifest"),
    "fxapk/dynamic/merge.py": ("_build_runtime_leads", "_quarantine_leads"),
    "fxapk/cli.py": ("_merge_config_probe_into_report",),
}

#: 基准提交 e7ab870 的 ``pipeline.run`` 阶段调用序列（阶段名, 阶段函数）。
BASELINE_STAGE_CALLS: tuple[tuple[str, str], ...] = (
    ("analyze", "_stage_run_analyzers"),
    ("degradation_flags", "_stage_degradation_flags"),
    ("flutter", "run_flutter_stage"),
    ("hermes", "run_hermes_stage"),
    ("upload_config", "_stage_upload_config"),
    ("web_supplement", "_stage_web_supplement"),
    ("remote_config_fetch", "_stage_remote_config_fetch"),
    ("enrich", "_stage_enrich"),
    ("attribution", "_stage_attribution"),
    ("build_leads", "_stage_build_leads"),
    ("overseas_targets", "_stage_overseas_targets"),
    ("credibility", "_stage_credibility"),
    ("network_attribution", "_stage_network_attribution"),
    ("control_chain", "_stage_control_chain"),
    ("asset_score", "_stage_asset_score"),
    ("config_probe_plan", "_stage_config_probe_plan"),
    ("visibility", "_stage_visibility"),
    ("judgment_ledger", "_stage_judgment_ledger"),
)


def _top_level_functions(path: Path) -> dict[str, ast.FunctionDef]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}


def stage_calls(run: ast.FunctionDef) -> list[tuple[str, str]]:
    calls: list[tuple[str, str]] = []
    for stmt in run.body:
        node = stmt.value if isinstance(stmt, ast.Expr) else None
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_run_stage":
            first, name, fn = node.args
            assert isinstance(first, ast.Name) and first.id == "state", ast.unparse(node)
            assert isinstance(name, ast.Constant) and isinstance(name.value, str), ast.unparse(node)
            calls.append((name.value, ast.unparse(fn)))
    return calls


@pytest.mark.parametrize("file", sorted(PINNED))
def test_pinned_functions_stay_in_their_facade(file: str) -> None:
    defined = _top_level_functions(REPO / file)
    assert [name for name in PINNED[file] if name not in defined] == []


def test_pipeline_run_keeps_the_literal_stage_sequence() -> None:
    run = _top_level_functions(REPO / "fxapk/core/pipeline.py")["run"]
    calls = stage_calls(run)
    assert tuple(calls) == BASELINE_STAGE_CALLS
    assert pipeline.STAGES.names() == tuple(name for name, _fn in calls)


def test_stage_sequence_scanner_sees_reordering() -> None:
    src = "def run(ctx, config):\n    _run_stage(state, 'b', fb)\n    _run_stage(state, 'a', fa)\n"
    run = ast.parse(src).body[0]
    assert isinstance(run, ast.FunctionDef)
    assert stage_calls(run) == [("b", "fb"), ("a", "fa")]


# ---------------------------------------------------------------------------
# 阶段 meta 写入声明（第 2 节“meta 写入权限”）
# ---------------------------------------------------------------------------


def _literal(node: ast.expr, constants: Mapping[str, object]) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and isinstance(constants.get(node.id), str):
        return str(constants[node.id])
    return None


_MUTATORS = frozenset({
    "append", "extend", "insert", "remove", "add", "discard", "update", "setdefault", "pop", "popitem", "clear", "sort",
})


def _is_meta(expr: ast.expr) -> bool:
    text = ast.unparse(expr)
    return text == "meta" or text.endswith(".meta")


def _meta_root_key(expr: ast.expr, constants: Mapping[str, object]) -> tuple[bool, str | None]:
    """沿下标 / 属性 / 方法调用链往下找 ``meta[<键>]``、``meta.get(<键>…)``、``meta.setdefault(<键>…)``。

    返回 (是否落在 meta 的某个值上, 字面键或 None)。
    """
    node = expr
    while True:
        if isinstance(node, ast.Subscript):
            if _is_meta(node.value):
                return True, _literal(node.slice, constants)
            node = node.value
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if _is_meta(node.func.value) and node.func.attr in {"get", "setdefault"} and node.args:
                return True, _literal(node.args[0], constants)
            node = node.func.value
        elif isinstance(node, ast.Attribute):
            node = node.value
        else:
            return False, None


def meta_writes(fn: ast.FunctionDef, constants: Mapping[str, object]) -> tuple[set[str], list[str]]:
    """函数体内对 ``*.meta`` / ``meta`` 的顶层键写入，含对某个键取值的原地修改
    （``meta["k"]["x"] = …``、``meta["k"].append(…)``、``meta.setdefault("k", []).append(…)``）。

    返回字面键与无法静态判定的动态写入。经局部别名（``v = meta["k"]; v.append(…)``）的原地修改
    不在静态范围内。
    """
    keys: set[str] = set()
    dynamic: list[str] = []

    def note(found: bool, key: str | None, node: ast.AST) -> None:
        if found:
            (keys.add(key) if key is not None else dynamic.append(ast.unparse(node)))

    for node in ast.walk(fn):
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            targets = list(node.targets)
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign)):
            targets = [node.target]
        elif isinstance(node, ast.Delete):
            targets = list(node.targets)
        for target in targets:
            if isinstance(target, (ast.Subscript, ast.Attribute)):
                note(*_meta_root_key(target, constants), target)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            owner = node.func.value
            if _is_meta(owner):
                if node.func.attr in {"setdefault", "pop"} and node.args:
                    note(True, _literal(node.args[0], constants), node)
                elif node.func.attr in {"update", "clear", "popitem"}:
                    dynamic.append(ast.unparse(node))
            elif node.func.attr in _MUTATORS:
                note(*_meta_root_key(owner, constants), node)
    return keys, dynamic


def _pipeline_local_closure(fn: ast.FunctionDef, local: dict[str, ast.FunctionDef]) -> list[ast.FunctionDef]:
    """阶段函数及其（传递）调用的 pipeline.py 顶层函数。"""
    seen: dict[str, ast.FunctionDef] = {fn.name: fn}
    stack = [fn]
    while stack:
        current = stack.pop()
        for node in ast.walk(current):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                callee = local.get(node.func.id)
                if callee is not None and callee.name not in seen and callee.name != "_run_stage":
                    seen[callee.name] = callee
                    stack.append(callee)
    return list(seen.values())


def _stage_literal_writes() -> dict[str, tuple[set[str], list[str]]]:
    path = REPO / "fxapk/core/pipeline.py"
    local = _top_level_functions(path)
    constants = {name: value for name, value in vars(pipeline).items() if isinstance(value, str)}
    result: dict[str, tuple[set[str], list[str]]] = {}
    for name, fn_name in stage_calls(local["run"]):
        fn = local.get(fn_name)
        if fn is None:  # 委托到别的模块（flutter/hermes）：由运行时核对与模块 META_WRITE_KEYS 覆盖
            continue
        keys: set[str] = set()
        dynamic: list[str] = []
        for member in _pipeline_local_closure(fn, local):
            k, d = meta_writes(member, constants)
            keys |= k
            dynamic += d
        result[name] = (keys, dynamic)
    return result


#: 静态判定不了键名的写入：只允许 analyze 把分析器结果按键合并（键由聚合门按注册表准入）。
#: 新增动态写入必须在这里登记并说明由谁核对。
DYNAMIC_META_WRITES: dict[str, list[str]] = {"analyze": ["meta[k]", "meta[k]"]}


def test_stage_literal_meta_writes_are_declared(record_property: RecordProperty) -> None:
    writes = _stage_literal_writes()
    record_property("scanned_stage_functions", len(writes))
    assert len(writes) == len(BASELINE_STAGE_CALLS) - 2
    assert sum(len(keys) for keys, _ in writes.values()) >= 30
    undeclared = {
        name: sorted(keys - pipeline.STAGES[name].writes_meta)
        for name, (keys, _dynamic) in writes.items()
        if keys - pipeline.STAGES[name].writes_meta
    }
    assert undeclared == {}
    assert {name: dynamic for name, (_keys, dynamic) in writes.items() if dynamic} == DYNAMIC_META_WRITES


def test_meta_write_scanner_resolves_constants_and_flags_dynamic_keys() -> None:
    src = (
        "def stage(state):\n"
        "    state.meta['a'] = 1\n"
        "    meta = state.meta\n"
        "    meta[KEY] = 2\n"
        "    meta.setdefault('c', [])\n"
        "    meta[k] = 3\n"
        "    meta.update(other)\n"
        "    state.meta['d']['x'] = 4\n"
        "    meta['e'].append(5)\n"
        "    meta.setdefault('f', []).extend([6])\n"
        "    meta.get('g', {}).update({'y': 7})\n"
        "    state.meta['h'].items.sort()\n"
        "    value = meta.get('read_only')\n"
        "    print(meta['read_only_too'])\n"
    )
    fn = ast.parse(src).body[0]
    assert isinstance(fn, ast.FunctionDef)
    keys, dynamic = meta_writes(fn, {"KEY": "b"})
    assert keys == {"a", "b", "c", "d", "e", "f", "g", "h"}
    assert dynamic == ["meta[k]", "meta.update(other)"]


# ---------------------------------------------------------------------------
# 拆出模块的死私有符号（第 1.4 节）
# ---------------------------------------------------------------------------


def _private_top_level(tree: ast.Module) -> dict[str, int]:
    names: dict[str, int] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names[node.name] = node.lineno
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    names[target.id] = node.lineno
    return {n: line for n, line in names.items() if n.startswith("_") and not n.startswith("__")}


def _module_uses(module: str, tree: ast.Module, package: str) -> set[str]:
    """某个文件对 ``module`` 的私有符号引用：``from module import _x``、经模块别名的 ``alias._x``、
    全限定 ``module._x``、``monkeypatch.setattr(alias, "_x", …)`` 与 ``mock.patch("module._x")``。"""
    aliases: set[str] = set()
    used: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == module and alias.asname:
                    aliases.add(alias.asname)
        elif isinstance(node, ast.ImportFrom):
            resolved = list(_imports_from_source(ast.unparse(node), package))
            base = resolved[0] if node.module else package_base(node, package)
            for alias in node.names:
                if base == module:
                    used.add(alias.name)
                elif f"{base}.{alias.name}" == module:
                    aliases.add(alias.asname or alias.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            owner = ast.unparse(node.value)
            if owner in aliases or owner == module:
                used.add(node.attr)
        elif isinstance(node, ast.Call) and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
            if ast.unparse(node.args[0]) in aliases and isinstance(node.args[1].value, str):
                used.add(node.args[1].value)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.startswith(module + "."):
            used.add(node.value[len(module) + 1:].split(".")[0])
    return used


def package_base(node: ast.ImportFrom, package: str) -> str:
    """``from . import x`` / ``from .. import x`` 的包名。"""
    parts = package.split(".") if package else []
    return ".".join(parts[: max(len(parts) - (node.level - 1), 0)])


def dead_private_names(targets: Mapping[str, tuple[str, str]],
                       corpus: Mapping[str, tuple[str, str]]) -> dict[str, list[str]]:
    """``targets`` / ``corpus``：{模块名: (源码, 所在包)}；corpus 含全部模块与测试（targets 也在内）。

    模块内的私有符号只有被本模块用到（Name 读取），或被别的文件按模块解析后引用，才算有人用。
    别的模块里的同名符号、无关的同名字符串不算。
    """
    trees: dict[str, ast.Module] = {}
    dead: dict[str, list[str]] = {}
    for module, (source, _package) in targets.items():
        tree = ast.parse(source)
        local = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
        leaf = module.rsplit(".", 1)[-1]
        external: set[str] = set()
        for other, (other_source, other_package) in corpus.items():
            if other == module or leaf not in other_source:  # 不出现模块名的文件不可能引用它
                continue
            if other not in trees:
                trees[other] = ast.parse(other_source)
            external |= _module_uses(module, trees[other], other_package)
        missing = sorted(name for name in _private_top_level(tree) if name not in local | external)
        if missing:
            dead[module] = missing
    return dead


def _module_name(path: Path) -> str:
    parts = list(path.relative_to(REPO).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def test_split_modules_have_no_unreferenced_private_symbols(record_property: RecordProperty) -> None:
    files = split_modules()
    record_property("scanned_files", len(files))
    assert len(files) >= 5
    corpus = {
        _module_name(p): (p.read_text(encoding="utf-8"), _package_of(p))
        for root in (FXAPK, REPO / "tests", REPO / "plugins") for p in root.rglob("*.py")
    }
    targets = {_module_name(p): corpus[_module_name(p)] for p in files}
    assert dead_private_names(targets, corpus) == {}


def test_dead_private_scanner_resolves_references_by_module() -> None:
    target = "def _used():\n    return 1\n\ndef _orphan():\n    return 2\n\ndef _patched():\n    return 3\n\n" \
             "def _imported():\n    return 4\n\nVALUE = _used()\n"
    corpus = {
        "pkg.m": (target, "pkg"),
        # 另一个模块的同名函数与无关字符串不算引用 _orphan。
        "pkg.other": ("def _orphan():\n    return 'x'\nNAME = '_orphan'\n", "pkg"),
        "tests.t": ("from pkg import m\ndef test(monkeypatch):\n    monkeypatch.setattr(m, '_patched', 1)\n",
                    "tests"),
        "pkg.user": ("from .m import _imported\n", "pkg"),
    }
    assert dead_private_names({"pkg.m": corpus["pkg.m"]}, corpus) == {"pkg.m": ["_orphan"]}
