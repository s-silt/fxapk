"""Phase B 门面瘦身 codemod 引擎（仅标准库 ast / symtable）。

把门面模块里指定的顶层语句原样搬到同目录私有模块：

1. 搬走代码里对“门面属性”的全局引用改写为 ``_facade().<名>``，运行期经
   ``importlib.import_module`` 取门面属性，测试对门面打的桩照样生效。门面属性 =
   留在门面的顶层名 ∪ 搬到其他私有模块的名字（门面 re-export，避免私有模块之间循环导入）
   ∪ 测试打桩的名字 ∪ 被 ``global`` 改写的模块状态。``logger`` 例外：
   拆出模块用 ``logging.getLogger(<门面模块名>)``，与门面是同一个 logger 对象。
2. 搬走函数里的 ``global X``（X 留在门面）整行删除，``X = …`` / ``X += …`` 随第 1 条改写为
   对门面属性赋值。
3. 门面删除被搬走的语句（连同紧邻上方的注释），在导入段之后以
   ``from <私有模块> import (名 as 名, …)`` 显式 re-export；被打桩的导入名改写成 ``名 as 名``。

语句按 AST 给出的行区间搬迁（含装饰器与紧邻上方的注释行）；``ast.get_source_segment`` 只取节点
本身，会丢掉这些注释。改写按 AST 节点位置拼接源码，不用正则。注解里的门面名不改写，改为在私有模块的
``if TYPE_CHECKING:`` 里从门面导入。导入时就求值的代码（模块级、类体、默认值、装饰器）
引用门面属性、或调用本模块的函数，会直接报错：那会在门面尚未初始化完时访问它。
"""

from __future__ import annotations

import ast
import subprocess
import symtable
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class SplitPlan:
    facade_path: Path
    facade_module: str
    #: 私有模块名（不含包）→ (模块文档, 要搬入的顶层名)
    targets: Mapping[str, tuple[str, tuple[str, ...]]]
    #: 测试对门面打桩的名字（含 import 进门面的模块名，如 ``os``）
    patched: frozenset[str]
    #: 搬迁后随位置失效的注释 / 文档措辞：{模块全名: ((原文, 新文), …)}，每条原文在该模块里必须恰好出现一次。
    #: 只用于注释与文档字符串，不改符号名与 import。
    text_edits: Mapping[str, tuple[tuple[str, str], ...]] = field(default_factory=dict)
    #: 拆出模块所在的包；缺省为门面所在包（同目录私有模块）。
    target_package: str | None = None
    #: 注册型装饰器的根名（如 Typer 的 ``app``）。带这类装饰器的搬迁函数拆成两半：门面原位置保留装饰器、
    #: 签名（含参数默认值）与文档字符串，函数体换成 ``return <名>_impl(参数=参数, …)``；拆出模块得到
    #: 无默认值、同注解的 ``<名>_impl``，函数体原样搬迁。命令注册顺序、参数与帮助文本都留在门面。
    registrars: frozenset[str] = frozenset()


@dataclass
class _Stmt:
    node: ast.stmt
    start: int  # 0-based，含紧邻上方的注释行
    end: int    # 0-based，含
    names: tuple[str, ...]


@dataclass
class _Module:
    name: str
    doc: str
    stmts: list[_Stmt] = field(default_factory=list)


def _bound_names(node: ast.stmt) -> tuple[str, ...]:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return (node.name,)
    if isinstance(node, ast.Assign):
        return tuple(t.id for t in node.targets if isinstance(t, ast.Name))
    if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        return (node.target.id,)
    return ()


def _top_level(tree: ast.Module, lines: list[str]) -> list[_Stmt]:
    out: list[_Stmt] = []
    prev_end = -1
    for node in tree.body:
        start = min([node.lineno, *(d.lineno for d in getattr(node, "decorator_list", []))]) - 1
        while start - 1 > prev_end and lines[start - 1].lstrip().startswith("#"):
            start -= 1
        end = (node.end_lineno or node.lineno) - 1
        out.append(_Stmt(node, start, end, _bound_names(node)))
        prev_end = end
    return out


def _leading_imports(stmts: list[_Stmt]) -> list[_Stmt]:
    block: list[_Stmt] = []
    for index, stmt in enumerate(stmts):
        if index == 0 and isinstance(stmt.node, ast.Expr) and isinstance(stmt.node.value, ast.Constant):
            continue  # 模块文档
        if not isinstance(stmt.node, (ast.Import, ast.ImportFrom)):
            break
        block.append(stmt)
    return block


def _annotation_ids(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        anns: list[ast.expr | None] = []
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            a = node.args
            anns += [x.annotation for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)]
            anns += [a.vararg.annotation if a.vararg else None, a.kwarg.annotation if a.kwarg else None, node.returns]
        elif isinstance(node, ast.AnnAssign):
            anns.append(node.annotation)
        for ann in anns:
            if ann is not None:
                ids |= {id(sub) for sub in ast.walk(ann)}
    return ids


def _tables(table: symtable.SymbolTable) -> dict[tuple[str, int], symtable.SymbolTable]:
    found: dict[tuple[str, int], symtable.SymbolTable] = {}
    for child in table.get_children():
        found[(child.get_name(), child.get_lineno())] = child
        found.update(_tables(child))
    return found


class _Rewriter(ast.NodeVisitor):
    """收集一条搬迁语句里需要改写成 ``_facade().X`` 的全局引用。"""

    def __init__(self, facade_names: set[str], tables: dict[tuple[str, int], symtable.SymbolTable],
                 module_table: symtable.SymbolTable, annotations: set[int],
                 module_functions: frozenset[str] = frozenset()) -> None:
        self.facade_names = facade_names
        self.module_functions = module_functions
        self.tables = tables
        self.stack: list[symtable.SymbolTable] = [module_table]
        self.annotations = annotations
        self.edits: list[tuple[int, int, int, str]] = []
        self.globals: list[ast.Global] = []
        self.annotation_refs: set[str] = set()
        self.import_time_refs: list[str] = []
        self.in_function = 0

    def _scoped(self, node: ast.AST, name: str, body: Iterable[ast.AST], function: bool) -> None:
        table = self.tables.get((name, getattr(node, "lineno", 0)))
        if table is None:
            raise SystemExit(f"symtable scope not found: {name}@{getattr(node, 'lineno', '?')}")
        self.stack.append(table)
        self.in_function += function
        for child in body:
            self.visit(child)
        self.in_function -= function
        self.stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for expr in (*node.decorator_list, *node.args.defaults, *(d for d in node.args.kw_defaults if d)):
            self.visit(expr)
        for owner in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs, node.args.vararg,
                      node.args.kwarg):
            if owner is not None and owner.annotation is not None:
                self.visit(owner.annotation)
        if node.returns is not None:
            self.visit(node.returns)
        self._scoped(node, node.name, node.body, True)

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for expr in (*node.args.defaults, *(d for d in node.args.kw_defaults if d)):
            self.visit(expr)
        self._scoped(node, "lambda", [node.body], True)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for expr in (*node.bases, *(k.value for k in node.keywords), *node.decorator_list):
            self.visit(expr)
        self._scoped(node, node.name, node.body, False)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        # 第一个 iter 在外层作用域求值，其余在生成器作用域。
        self.visit(node.generators[0].iter)
        rest: list[ast.AST] = [node.elt, *node.generators[0].ifs, node.generators[0].target]
        for gen in node.generators[1:]:
            rest += [gen.target, gen.iter, *gen.ifs]
        self._scoped(node, "genexpr", rest, self.in_function > 0)

    def visit_Global(self, node: ast.Global) -> None:
        self.globals.append(node)

    def visit_Call(self, node: ast.Call) -> None:
        # 导入时调用本模块的函数：函数体可能经 _facade() 读门面，而门面此时尚未初始化完。
        if not self.in_function and isinstance(node.func, ast.Name) and node.func.id in self.module_functions:
            self.import_time_refs.append(f"call {node.func.id}()@{node.lineno}")
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if node.id not in self.facade_names:
            return
        if id(node) in self.annotations:
            self.annotation_refs.add(node.id)
            return
        scope = self.stack[-1]
        try:
            symbol = scope.lookup(node.id)
            is_global = symbol.is_global() or scope.get_type() == "module"
        except KeyError:
            is_global = True  # 3.12 内联推导式：名字不在当前表里，来自外层
        if not is_global:
            return
        if not self.in_function:
            self.import_time_refs.append(f"{node.id}@{node.lineno}")
        self.edits.append((node.lineno - 1, node.col_offset, node.end_col_offset or 0, f"_facade().{node.id}"))


def _apply(lines: list[str], edits: Iterable[tuple[int, int, int, str]]) -> list[str]:
    out = list(lines)
    for line, start, end, text in sorted(edits, reverse=True):
        raw = out[line].encode("utf-8")  # ast 列偏移是 UTF-8 字节偏移
        out[line] = (raw[:start] + text.encode("utf-8") + raw[end:]).decode("utf-8")
    return out


def _shell_body(node: ast.FunctionDef) -> list[ast.stmt]:
    """函数体去掉文档字符串（文档字符串留在门面签名壳里，供 Typer 生成帮助）。"""
    first = node.body[0]
    if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
        if len(node.body) == 1:
            raise SystemExit(f"{node.name}: command shell has no body besides its docstring")
        return node.body[1:]
    return node.body


def _shell_body_from(node: ast.FunctionDef) -> int:
    """搬走部分的起始行（0-based）：文档字符串之后；无文档字符串时为首条语句所在行。"""
    first = node.body[0]
    if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
        return first.end_lineno or first.lineno
    return first.lineno - 1


def _impl_header(source: str, node: ast.FunctionDef) -> str:
    """``def <名>_impl(参数: 注解, …) -> 返回注解:``：同注解、无默认值，默认值只在门面签名里求值。"""
    def one(arg: ast.arg) -> str:
        return arg.arg + (f": {ast.get_source_segment(source, arg.annotation)}" if arg.annotation else "")
    params = [one(a) for a in node.args.args]
    if node.args.kwonlyargs:
        params += ["*", *(one(a) for a in node.args.kwonlyargs)]
    returns = f" -> {ast.get_source_segment(source, node.returns)}" if node.returns else ""
    return f"def {node.name}_impl(\n" + "".join(f"    {p},\n" for p in params) + f"){returns}:\n"


def run(plan: SplitPlan) -> dict[str, str]:
    """返回 {模块全名: 新源码}；不写盘。"""
    source = plan.facade_path.read_text(encoding="utf-8")
    lines = source.splitlines(keepends=True)
    tree = ast.parse(source)
    stmts = _top_level(tree, lines)
    by_name = {name: s for s in stmts for name in s.names}
    package = plan.target_package or plan.facade_module.rsplit(".", 1)[0]

    modules: dict[str, _Module] = {}
    owner: dict[int, str] = {}
    for module, (doc, names) in plan.targets.items():
        modules[module] = _Module(module, doc)
        for name in names:
            stmt = by_name.get(name)
            if stmt is None:
                raise SystemExit(f"{name}: not a top-level binding of {plan.facade_path}")
            if set(stmt.names) - set(names):
                raise SystemExit(f"{name}: shares one statement with {stmt.names}; move them together")
            if owner.setdefault(id(stmt), module) != module:
                raise SystemExit(f"{name}: assigned to two modules")
    for stmt in stmts:
        if id(stmt) in owner:
            modules[owner[id(stmt)]].stmts.append(stmt)
    moved_ids = set(owner)

    def _root(expr: ast.expr) -> str | None:
        while isinstance(expr, (ast.Call, ast.Attribute)):
            expr = expr.func if isinstance(expr, ast.Call) else expr.value
        return expr.id if isinstance(expr, ast.Name) else None

    #: 拆成“门面签名壳 + 拆出实现”的注册函数：{语句 id: 函数节点}。
    shells: dict[int, ast.FunctionDef] = {}
    for stmt in stmts:
        node = stmt.node
        if id(stmt) not in moved_ids or not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not any(_root(d) in plan.registrars for d in node.decorator_list):
            continue
        if isinstance(node, ast.AsyncFunctionDef) or node.args.posonlyargs or node.args.vararg or node.args.kwarg:
            raise SystemExit(f"{node.name}: command shell needs a plain def with named parameters only")
        shells[id(stmt)] = node
    shell_names = {node.name for node in shells.values()}

    staying = {name for s in stmts if id(s) not in moved_ids for name in s.names} | shell_names
    moved_names = {name for s in stmts if id(s) in moved_ids for name in s.names} - shell_names
    mutated = {name for s in stmts if id(s) in moved_ids for node in ast.walk(s.node)
               if isinstance(node, ast.Global) for name in node.names}
    if mutated & moved_names:
        raise SystemExit(f"module state rebound via `global` must stay in the facade: {sorted(mutated & moved_names)}")
    facade_names = (staying | plan.patched | mutated) - {"logger"}
    module_functions = frozenset(name for s in stmts if isinstance(s.node, (ast.FunctionDef, ast.AsyncFunctionDef))
                                 for name in s.names)

    module_table = symtable.symtable(source, str(plan.facade_path), "exec")
    tables = _tables(module_table)
    annotations = _annotation_ids(tree)
    imports = _leading_imports(stmts)
    type_checking = [s for s in stmts if isinstance(s.node, ast.If) and ast.unparse(s.node.test) == "TYPE_CHECKING"]
    tc_aliases = [(alias, node) for s in type_checking for node in ast.walk(s.node)
                  if isinstance(node, ast.ImportFrom) for alias in node.names]

    outputs: dict[str, str] = {}
    for module in modules.values():
        body: list[str] = []
        annotation_refs: set[str] = set()
        used: set[str] = set()
        any_edit = False
        own = {name for s in module.stmts for name in s.names} - shell_names
        module_facade_names = facade_names | (moved_names - own)
        for stmt in module.stmts:
            rewriter = _Rewriter(module_facade_names, tables, module_table, annotations, module_functions)
            shell = shells.get(id(stmt))
            if shell is not None:
                body_nodes = _shell_body(shell)
                rewriter._scoped(shell, shell.name, body_nodes, True)
                params = [*shell.args.args, *shell.args.kwonlyargs]
                for arg in params:
                    if arg.annotation is not None:
                        rewriter.annotation_refs |= {n.id for n in ast.walk(arg.annotation)
                                                     if isinstance(n, ast.Name) and n.id in module_facade_names}
                if shell.returns is not None:
                    rewriter.annotation_refs |= {n.id for n in ast.walk(shell.returns)
                                                 if isinstance(n, ast.Name) and n.id in module_facade_names}
            else:
                rewriter.visit(stmt.node)
            if rewriter.import_time_refs:
                raise SystemExit(f"{module.name}: import-time use of facade attributes {rewriter.import_time_refs}")
            annotation_refs |= rewriter.annotation_refs
            used |= {n.id for n in ast.walk(stmt.node) if isinstance(n, ast.Name)}
            any_edit |= bool(rewriter.edits)
            drop: set[int] = set()
            for node in rewriter.globals:
                if not set(node.names) <= module_facade_names:
                    raise SystemExit(f"{module.name}: `global {', '.join(node.names)}` mixes facade and local state")
                if lines[node.lineno - 1].strip() != ast.unparse(node):
                    raise SystemExit(f"{module.name}: `global` shares line {node.lineno}")
                drop.add(node.lineno - 1)
            if shell is not None:
                body_from = _shell_body_from(shell)
                chunk = _apply(lines, rewriter.edits)[body_from:stmt.end + 1]
                body.append(_impl_header(source, shell)
                            + "".join(line for offset, line in enumerate(chunk) if body_from + offset not in drop))
                used |= {n.id for n in ast.walk(stmt.node) if isinstance(n, ast.Name)}
                continue
            chunk = _apply(lines, rewriter.edits)[stmt.start:stmt.end + 1]
            body.append("".join(line for offset, line in enumerate(chunk) if stmt.start + offset not in drop))
        parts = [f'"""{module.doc}"""\n\n', "from __future__ import annotations\n\n"]
        if any_edit:
            parts.append("import importlib\n")
        header_imports = [s for s in imports if not (isinstance(s.node, ast.ImportFrom) and s.node.module == "__future__")]
        for s in header_imports:
            # 门面里 ``名 as 名`` 形式的显式 re-export 不会被 ruff F401 删；若该名经 ``_facade()`` 取，
            # 拆出模块里这条导入只是另一份导入时绑定，去掉。其余导入原文照抄，未用到的交给 F401。
            node = s.node
            stale = [a for a in node.names  # type: ignore[attr-defined]
                     if a.asname is not None and a.asname == a.name and a.name in module_facade_names]
            if not stale:
                parts.append(ast.get_source_segment(source, node) + "\n")
                continue
            # 重建的导入里 ``名 as 名`` 改回 ``名``：拆出模块不是 re-export 方，没用到的由 F401 删除。
            kept = [a.name if a.asname in (None, a.name) else f"{a.name} as {a.asname}"
                    for a in node.names if a not in stale]  # type: ignore[attr-defined]
            if kept and isinstance(node, ast.ImportFrom):
                parts.append(f"from {'.' * node.level}{node.module or ''} import (\n"
                             + "".join(f"    {k},\n" for k in kept) + ")\n")
            elif kept:
                parts += [f"import {k}\n" for k in kept]
        header_names = {(a.asname or a.name).split(".")[0] for s in header_imports
                        for a in s.node.names}  # type: ignore[attr-defined]
        tc_lines = [f"    from {node.module} import {alias.name}{f' as {alias.asname}' if alias.asname else ''}\n"
                    for alias, node in tc_aliases if (alias.asname or alias.name) in used]
        tc_lines += [f"    from {plan.facade_module} import {name}\n" for name in sorted(annotation_refs - header_names)]
        if any_edit:
            # 类型检查时把门面当作已知模块，_facade().X 保留门面上 X 的类型；运行时照常延迟导入。
            tc_lines.append(f"    import {plan.facade_module} as _facade_module\n")
        if tc_lines:
            if "TYPE_CHECKING" not in header_names:
                parts.append("from typing import TYPE_CHECKING\n")
            parts.append("\nif TYPE_CHECKING:\n" + "".join(tc_lines))
        if "logger" in used:
            parts.append(f'\nlogger = logging.getLogger("{plan.facade_module}")\n')
        if any_edit:
            doc = f'"""门面 ``{plan.facade_module}``：运行期取属性，对门面打的桩照样生效。"""'
            parts.append("\n\nif TYPE_CHECKING:\n\n"
                         f"    def _facade():\n        {doc}\n        return _facade_module\n\n"
                         "else:\n\n"
                         f"    def _facade():\n        {doc}\n"
                         f'        return importlib.import_module("{plan.facade_module}")\n')
        parts.append("\n\n")
        outputs[f"{package}.{module.name}"] = "".join(parts) + "\n\n".join(b.strip("\n") + "\n" for b in body)

    # 被打桩的导入名（如 ``os``）改成 ``os as os`` 显式 re-export：门面自己不再用时也不能被删。
    keep_edits = [(a.lineno - 1, a.col_offset, a.end_col_offset or 0, f"{a.name} as {a.name}")
                  for s in imports for a in s.node.names  # type: ignore[attr-defined]
                  if a.asname is None and a.name in plan.patched]
    lines = _apply(lines, keep_edits)
    removed = {i for s in stmts if id(s) in moved_ids for i in range(s.start, s.end + 1)}
    insert_after = imports[-1].end
    reexports = "".join(
        f"from {package}.{m.name} import (\n"
        + "".join(f"    {n} as {n},\n" for s in m.stmts
                  for n in ((f"{s.names[0]}_impl",) if id(s) in shells else s.names))
        + ")\n"
        for m in modules.values()
    )
    # 注册函数的签名壳留在门面原位置（装饰器、签名、文档字符串原文不动）。
    shell_at: dict[int, str] = {}
    for stmt in stmts:
        shell = shells.get(id(stmt))
        if shell is not None:
            params = [a.arg for a in (*shell.args.args, *shell.args.kwonlyargs)]
            call = f"{shell.name}_impl({', '.join(f'{p}={p}' for p in params)})"
            shell_at[stmt.start] = "".join(lines[stmt.start:_shell_body_from(shell)]) + f"    return {call}\n"
    facade_lines = [line for i, line in enumerate(lines[:insert_after + 1]) if i not in removed]
    facade_lines.append(reexports)
    for i, line in enumerate(lines):
        if i <= insert_after:
            continue
        if i in shell_at:
            facade_lines.append(shell_at[i])
        if i not in removed:
            facade_lines.append(line)
    outputs[plan.facade_module] = "".join(facade_lines)
    for module_name, edits in plan.text_edits.items():
        text = outputs[module_name]
        for old, new in edits:
            if text.count(old) != 1:
                raise SystemExit(f"{module_name}: text edit must match exactly once: {old!r}")
            text = text.replace(old, new)
        outputs[module_name] = text
    return outputs


def write(plan: SplitPlan, outputs: Mapping[str, str], python: str = sys.executable) -> list[Path]:
    root = plan.facade_path.parents[len(plan.facade_module.split(".")) - 1]
    paths = []
    for module_name, text in outputs.items():
        path = (root / Path(*module_name.split("."))).with_suffix(".py")
        path.write_text(text, encoding="utf-8", newline="\n")
        paths.append(path)
    # 删除没用到的导入（ruff F401 自动修复，基于 AST）；re-export 用 `名 as 名`，不会被删。
    subprocess.run([python, "-m", "ruff", "check", "--select", "F401", "--fix", "--quiet", *map(str, paths)],
                   check=True)
    return paths
