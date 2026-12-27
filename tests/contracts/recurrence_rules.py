"""从修复历史归纳的五条复发规则：每类高频根因一条最简单的静态检查。

用法（改动经评审确认后更新基线）::

    python -m tests.contracts.recurrence_rules --write

规则只看语法形态，不做数据流分析；存量写法逐条记在 ``recurrence_rules_baseline.json``，
由 ``test_recurrence_rules.py`` 与现实做双向比对：新增立刻变红，消除后也要同步基线。
"""

from __future__ import annotations

import ast
import json
import re
import sys
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BASELINE_PATH = Path(__file__).with_name("recurrence_rules_baseline.json")
_README = [
    "复发规则基线：五条规则在仓库里的存量写法。",
    "键 = 文件::函数限定名::形态；count = 出现次数（不含行号）。",
    "reason 只对 REASONED_RULES 里的规则必填：写明这一处为什么可以保留，或它是哪一种待补的存量缺口。",
    "本文件由 python -m tests.contracts.recurrence_rules --write 生成，",
    "由 test_recurrence_rules.py 与现实做双向严格比对。",
    "不要为了变绿直接重生成：新增项先按各规则的 remedy 改代码。",
]
_UPPER = re.compile(r"^_*[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$")
Found = list[str]


def _production(rel: str) -> bool:
    return rel.endswith(".py") and (rel.startswith("fxapk/") or (rel.startswith("plugins/") and "/src/" in rel))


def _inner(node: ast.AST, qual: str) -> str:
    name = getattr(node, "name", "")
    return name if qual == "<module>" else f"{qual}.{name}"


_LIMIT_PARTS = frozenset({"MAX", "MAXIMUM", "LIMIT", "LIMITS", "CAP", "BUDGET", "CEILING"})
_LOGGING_ROOTS = frozenset({"logger", "logging", "log", "_log", "_logger", "LOG", "LOGGER", "warnings"})


def _limit_name(expr: ast.AST) -> str | None:
    for node in ast.walk(expr):
        name = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else None
        if name and _UPPER.match(name) and _LIMIT_PARTS & set(name.strip("_").split("_")):
            return name
    return None


def _limit_in_test(test: ast.AST) -> str | None:
    for node in ast.walk(test):
        if isinstance(node, ast.Compare) and any(isinstance(op, (ast.Gt, ast.GtE, ast.Lt, ast.LtE)) for op in node.ops):
            for side in (node.left, *node.comparators):
                if name := _limit_name(side):
                    return name
    return None


def _only_logs(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Pass):
        return True
    if not isinstance(stmt, ast.Expr):
        return False
    value = stmt.value
    if isinstance(value, ast.Constant):
        return True
    if not isinstance(value, ast.Call):
        return False
    root = value.func
    if isinstance(root, ast.Name):
        return root.id == "print"
    while isinstance(root, ast.Attribute):
        root = root.value
    return isinstance(root, ast.Name) and root.id in _LOGGING_ROOTS


def silent_limit_exit(node: ast.AST, qual: str, text: str) -> Found:
    """循环里因限额 ``break`` / ``continue``，分支内除了日志什么都没记。"""
    if not isinstance(node, ast.If) or not isinstance(node.body[-1], (ast.Break, ast.Continue)):
        return []
    limit = _limit_in_test(node.test)
    if not limit or not all(_only_logs(stmt) for stmt in node.body[:-1]):
        return []
    return [f"{qual}::{limit}::{'break' if isinstance(node.body[-1], ast.Break) else 'continue'}"]


_JSON_IMPORT = re.compile(r"^[ \t]*import[ \t]+json(?:[ \t]+as[ \t]+(\w+))?[ \t]*$", re.MULTILINE)


def unbounded_read(node: ast.AST, qual: str, text: str) -> Found:
    """整件读入：``read_text()`` / ``read_bytes()`` / ``json.load()`` / 不带长度的 ``read()``。"""
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        return []
    attr, receiver = node.func.attr, node.func.value
    if attr in {"read_text", "read_bytes"}:
        return [f"{qual}::{attr}"]
    if attr == "read" and not node.args and not node.keywords:
        return [f"{qual}::read"]
    if attr == "load" and isinstance(receiver, ast.Name):
        if receiver.id in {alias or "json" for alias in _JSON_IMPORT.findall(text)}:
            return [f"{qual}::json.load"]
    return []


_EVIDENCE_FIELDS = frozenset({"source", "location", "snippet", "scope", "observed_at", "provenance"})
_HAND_COPY_FIELDS = 3


def _field_base(value: ast.AST, field: str) -> str | None:
    for sub in ast.walk(value):
        if (
            isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "get"
            and isinstance(sub.func.value, ast.Name) and sub.args
            and isinstance(sub.args[0], ast.Constant) and sub.args[0].value == field
        ):
            return sub.func.value.id
        if (
            isinstance(sub, ast.Subscript) and isinstance(sub.value, ast.Name)
            and isinstance(sub.slice, ast.Constant) and sub.slice.value == field
        ):
            return sub.value.id
        if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name) and sub.attr == field:
            return sub.value.id
    return None


def evidence_hand_copy(node: ast.AST, qual: str, text: str) -> Found:
    """``Evidence(...)`` / ``scoped_evidence(...)`` 有三个以上字段从同一个对象逐字段抄来。"""
    if not isinstance(node, ast.Call):
        return []
    func = node.func
    name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
    if name not in {"Evidence", "scoped_evidence"}:
        return []
    bases = Counter(
        base for kw in node.keywords
        if kw.arg in _EVIDENCE_FIELDS and (base := _field_base(kw.value, kw.arg))
    )
    return [f"{qual}::{name}"] if any(count >= _HAND_COPY_FIELDS for count in bases.values()) else []


_STATUS_WORDS = r"(?:status|state|verdict|outcome|health|completeness)"
_STATUS_KEY = re.compile(rf"(?:^|_){_STATUS_WORDS}$")
_NO_CLAIM_WORDS = frozenset({
    "", "unknown", "unavailable", "missing", "absent", "not_recorded", "unrecorded", "unspecified",
    "legacy_unspecified", "not_applicable", "n/a", "?", "-", "none", "null", "未记录", "未知",
})
_NO_CLAIM_NAME = re.compile(r"UNKNOWN|UNAVAILABLE|MISSING|ABSENT|NOT_RECORDED|UNRECORDED|UNSPECIFIED|NOT_APPLICABLE|SENTINEL")
_STATUS_GET = rf"""\.get\(\s*["'](?P<key>[a-z_]*{_STATUS_WORDS})["']\s*"""
_TEMPLATE_DEFAULTS = (
    re.compile(_STATUS_GET + r"""\)\s+or\s+["'](?P<claim>[^"']*)["']"""),
    re.compile(_STATUS_GET + r""",\s*["'](?P<claim>[^"']*)["']\s*\)"""),
    re.compile(_STATUS_GET + r"""\)\s*\|\s*default\(\s*["'](?P<claim>[^"']*)["']"""),
)


def _claim(default: ast.AST) -> str | None:
    if isinstance(default, ast.Constant):
        value = default.value
        if isinstance(value, str):
            return None if value.strip().lower() in _NO_CLAIM_WORDS else repr(value)
        return repr(value) if isinstance(value, (bool, int, float)) else None
    name = default.id if isinstance(default, ast.Name) else default.attr if isinstance(default, ast.Attribute) else None
    return name if name and _UPPER.match(name) and not _NO_CLAIM_NAME.search(name) else None


def _status_get(node: ast.AST) -> tuple[str, list[ast.expr]] | None:
    if (
        isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get"
        and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)
        and _STATUS_KEY.search(node.args[0].value)
    ):
        return node.args[0].value, list(node.args[1:])
    return None


def status_default(node: ast.AST, qual: str, text: str) -> Found:
    """状态类键缺失时给了确定取值：``.get("status", "failed")`` 或 ``.get("status") or "ok"``。"""
    if isinstance(node, ast.Call):
        hit = _status_get(node)
        if hit and len(hit[1]) == 1 and (claim := _claim(hit[1][0])):
            return [f"{qual}::get({hit[0]!r}, {claim})"]
    elif isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        first = _status_get(node.values[0])
        if first and not first[1] and (claim := _claim(node.values[-1])):
            return [f"{qual}::get({first[0]!r}) or {claim}"]
    return []


def status_default_in_template(text: str) -> Found:
    return [
        f"<template>::get({match['key']!r}) default {match['claim']!r}"
        for pattern in _TEMPLATE_DEFAULTS for match in pattern.finditer(text)
        if match["claim"].strip().lower() not in _NO_CLAIM_WORDS
    ]


_REAL_CLOCKS = frozenset({"time", "monotonic", "perf_counter", "time_ns", "monotonic_ns", "perf_counter_ns"})
_FAKED_CLOCK_NAMES = frozenset({
    "time", "_time", "monotonic", "_monotonic", "now", "_now", "clock", "_clock", "perf_counter",
    "time_ns", "monotonic_ns", "perf_counter_ns",
})


def fake_clock_reads_real_clock(node: ast.AST, qual: str, text: str) -> Found:
    """用例把被测模块的时钟换成了假的，同一个用例里又读真实时钟。"""
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not node.name.startswith("test_"):
        return []
    fakes, real = False, 0
    for sub in ast.walk(node):
        if not isinstance(sub, ast.Call) or not isinstance(sub.func, ast.Attribute):
            continue
        func = sub.func
        if func.attr == "setattr" and len(sub.args) >= 2:
            target = sub.args[1] if len(sub.args) >= 3 else sub.args[0]
            if (
                isinstance(target, ast.Constant) and isinstance(target.value, str)
                and target.value.rsplit(".", 1)[-1] in _FAKED_CLOCK_NAMES
            ):
                fakes = True
        if isinstance(func.value, ast.Name) and func.value.id == "time" and func.attr in _REAL_CLOCKS:
            real += 1
    return [f"{_inner(node, qual)}::time"] * real if fakes else []


@dataclass(frozen=True)
class Rule:
    name: str
    category: str
    remedy: str
    scope: Callable[[str], bool]
    prefilter: Callable[[str], object]
    node_types: tuple[type[ast.AST], ...]
    check: Callable[[ast.AST, str, str], Found]
    check_template: Callable[[str], Found] | None = None


_WHOLE_READ = re.compile(r"\.read_text\(|\.read_bytes\(|\.read\(\s*\)")
_STATUS_DEFAULTED = re.compile(_STATUS_GET + r"(?:,\s*(?!None\s*\))|\)[\s)]*or\b|\)\s*\|\s*default\()")
_QUOTED_CLOCK = re.compile(r"""["'](?:[\w.]*\.)?(?:""" + "|".join(sorted(_FAKED_CLOCK_NAMES)) + r""")["']""")
_REAL_CLOCK_CALL = re.compile(r"\btime\.(?:" + "|".join(sorted(_REAL_CLOCKS)) + r")\(")

RULES: tuple[Rule, ...] = (
    Rule(
        "silent_limit_exit", "覆盖信息漏报",
        "在这个分支里先记一笔（计数或置位，再写进该分析器的覆盖缺口键），再 break / continue",
        lambda rel: rel.startswith("fxapk/analyzers/") and rel.endswith(".py"),
        lambda text: "break" in text or "continue" in text,
        (ast.If,), silent_limit_exit,
    ),
    Rule(
        "unbounded_read", "资源预算",
        "改用 fxapk.core.json_io 的 load_json_file / read_text_bounded / read_bytes_bounded 并给出上限",
        _production,
        lambda text: _WHOLE_READ.search(text) or (".load(" in text and _JSON_IMPORT.search(text)),
        (ast.Call,), unbounded_read,
    ),
    Rule(
        "evidence_hand_copy", "证据身份绑定",
        "用 dataclasses.replace(evidence, ...) 或 report_io._evidence_from_dict，别逐字段手抄（会丢 scope / observed_at / provenance）",
        _production,
        lambda text: "Evidence(" in text or "scoped_evidence(" in text,
        (ast.Call,), evidence_hand_copy,
    ),
    Rule(
        "status_default", "缺失值默认",
        "缺失就保留 None（或“未记录”类取值），由展示层说明没有记录，别替它填一个确定状态",
        lambda rel: _production(rel) or (rel.startswith("fxapk/") and rel.endswith(".j2")),
        _STATUS_DEFAULTED.search,
        (ast.Call, ast.BoolOp), status_default, status_default_in_template,
    ),
    Rule(
        "fake_clock_reads_real_clock", "测试依赖真实时钟",
        "假时钟的起点用固定数值（例如 100.0），用例里不再调用 time.monotonic() / time.time()",
        lambda rel: rel.startswith("tests/") and rel.endswith(".py"),
        lambda text: "setattr(" in text and _QUOTED_CLOCK.search(text) and _REAL_CLOCK_CALL.search(text),
        (ast.FunctionDef, ast.AsyncFunctionDef), fake_clock_reads_real_clock,
    ),
)
REASONED_RULES = frozenset({"silent_limit_exit", "evidence_hand_copy", "fake_clock_reads_real_clock"})
_SCOPE_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def scan_file(text: str, rel: str) -> dict[str, list[str]]:
    """对单个文件跑适用的规则：``.py`` 至多解析一次、遍历一次；键 = ``文件::限定名::形态``。"""
    wanted = [rule for rule in RULES if rule.scope(rel) and rule.prefilter(text)]
    found: dict[str, list[str]] = {rule.name: [] for rule in wanted}
    if not wanted:
        return found
    if not rel.endswith(".py"):
        for rule in wanted:
            if rule.check_template is not None:
                found[rule.name].extend(f"{rel}::{key}" for key in rule.check_template(text))
        return found
    dispatch: dict[type[ast.AST], list[Rule]] = {}
    for rule in wanted:
        for node_type in rule.node_types:
            dispatch.setdefault(node_type, []).append(rule)
    stack: list[tuple[ast.AST, str]] = [(ast.parse(text), "<module>")]
    while stack:
        node, qual = stack.pop()
        for rule in dispatch.get(type(node), ()):
            for key in rule.check(node, qual, text):
                found[rule.name].append(f"{rel}::{key}")
        inner = _inner(node, qual) if isinstance(node, _SCOPE_NODES) else qual
        stack.extend((child, inner) for child in ast.iter_child_nodes(node))
    return found


def _candidate_files(root: Path) -> Iterator[Path]:
    for pattern in ("fxapk/**/*.py", "fxapk/**/*.j2", "plugins/*/src/**/*.py", "tests/**/*.py"):
        yield from root.glob(pattern)


def scan_repository(root: Path = REPO) -> dict[str, dict[str, int]]:
    totals: dict[str, Counter[str]] = {rule.name: Counter() for rule in RULES}
    for path in sorted(_candidate_files(root)):
        rel = path.relative_to(root).as_posix()
        if not any(rule.scope(rel) for rule in RULES):
            continue
        for name, keys in scan_file(path.read_text(encoding="utf-8"), rel).items():
            totals[name].update(keys)
    return {name: dict(sorted(counter.items())) for name, counter in totals.items()}


def load_baseline() -> dict[str, dict[str, dict[str, object]]]:
    return json.loads(BASELINE_PATH.read_text(encoding="utf-8"))["rules"]


def baseline_counts(baseline: dict[str, dict[str, dict[str, object]]]) -> dict[str, dict[str, int]]:
    return {
        name: {key: int(str(entry["count"])) for key, entry in entries.items()}
        for name, entries in baseline.items()
    }


def diff_against_baseline(current: dict[str, int], baseline: dict[str, int]) -> list[str]:
    problems = []
    for key in sorted(set(current) | set(baseline)):
        now, before = current.get(key, 0), baseline.get(key, 0)
        if now > before:
            problems.append(f"新增 {key}（{before} → {now}）")
        elif now < before:
            problems.append(f"已消除 {key}（{before} → {now}），请同步基线")
    return problems


def write_baseline(root: Path = REPO) -> dict[str, dict[str, int]]:
    previous = load_baseline() if BASELINE_PATH.exists() else {}
    current = scan_repository(root)
    rules: dict[str, dict[str, dict[str, object]]] = {}
    for name, entries in current.items():
        rules[name] = {}
        for key, count in entries.items():
            entry: dict[str, object] = {"count": count}
            if name in REASONED_RULES:
                entry["reason"] = str(previous.get(name, {}).get(key, {}).get("reason", ""))
            rules[name][key] = entry
    BASELINE_PATH.write_text(
        json.dumps({"readme": _README, "rules": rules}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8", newline="\n",
    )
    return current


def main(argv: list[str]) -> int:
    if argv != ["--write"]:
        print("用法：python -m tests.contracts.recurrence_rules --write", file=sys.stderr)
        return 2
    current = write_baseline()
    summary = "、".join(f"{name} {sum(entries.values())}" for name, entries in current.items())
    print(f"已写入 {BASELINE_PATH.name}：{summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
