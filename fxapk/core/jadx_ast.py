"""可选 tree-sitter Java AST 后端：对 JADX 静态产出的 Java 源码做有界声明提取。

只依赖可选 extra ``fxapk[jadx]``（官方 ``tree-sitter`` Python 绑定 + ``tree-sitter-java``
语法）。导入是惰性的（``importlib``），版本经校验；任何缺失/不支持/解析错误都返回
``None`` 或不可用状态，由调用方退回既有正则路径。本模块只读源码文本：不执行、不解析
值、不拼接字符串、不推断动态目标；字符串字面量按源码原样（含引号与转义）记录。
"""

from __future__ import annotations

import importlib
import importlib.metadata
import re
from dataclasses import dataclass, replace
from functools import lru_cache

#: 支持的版本区间 [min, max)；与 pyproject 的 jadx extra 一致。
_SUPPORTED = {
    "tree-sitter": ((0, 23), (0, 27, 1)),
    "tree-sitter-java": ((0, 23), (0, 24)),
}
_TYPE_DECLS = frozenset(
    {"class_declaration", "interface_declaration", "enum_declaration", "record_declaration"}
)
_TYPE_BODIES = frozenset({"class_body", "interface_body", "enum_body_declarations"})
_PARAM_TYPES = frozenset({"formal_parameter", "spread_parameter"})
_METHOD_BODIES = frozenset({"block", "constructor_body"})
#: 与 jadx_index._IDENTIFIER_RE 同款：落盘校验按它 fullmatch callee / 方法名 / 接收者。
_IDENTIFIER_RE = re.compile(r"[A-Za-z_$][\w$]*")
#: 每源字节允许访问的节点数上界（tree-sitter 节点数本就随源长线性；此为防御帽）。
_NODES_PER_BYTE = 4
_NODE_BUDGET_FLOOR = 1024


@dataclass(frozen=True, slots=True)
class AstBackendStatus:
    available: bool
    reason: str
    versions: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class AstCall:
    line: int
    callee: str
    qualifier: str  # "" / "this" / "super" / 简单标识符 / "<expr>"
    scope: str  # "method" / "lambda" / "nested_type"（最内层优先）


@dataclass(frozen=True, slots=True)
class AstMethod:
    name: str  # 构造器为 "<init>"
    arity: int
    start_line: int  # 名字所在行（与正则路径的签名行同口径）
    end_line: int
    calls: tuple[AstCall, ...] = ()  # 按 (line, callee, qualifier, scope) 排序


@dataclass(frozen=True, slots=True)
class AstType:
    chain: tuple[str, ...]  # 外层→内层的简单名链
    methods: tuple[AstMethod, ...]


@dataclass(frozen=True, slots=True)
class AstStringLiteral:
    line: int
    raw: str  # 源码原文，不解转义


@dataclass(frozen=True, slots=True)
class AstInvocation:
    line: int
    name: str
    qualified: bool  # 有显式接收者（a.b() / X.b()）；不解析接收者类型


@dataclass(frozen=True, slots=True)
class AstFileResult:
    package: str
    types: tuple[AstType, ...]
    strings: tuple[AstStringLiteral, ...]
    invocations: tuple[AstInvocation, ...]
    declarations_limited: bool  # 类型/方法/调用截断（影响结构 coverage）
    evidence_limited: bool  # 字符串/调用证据截断


def _version_tuple(text: str) -> tuple[int, ...]:
    parts: list[int] = []
    for piece in text.split("."):
        digits = ""
        for ch in piece:
            if not ch.isdigit():
                break
            digits += ch
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


@lru_cache(maxsize=1)
def _load() -> tuple[AstBackendStatus, tuple[object, object] | None]:
    """校验版本并缓存 (Parser 类, Language)；Parser 实例绝不缓存（见 parse_java_source）。"""
    versions: list[tuple[str, str]] = []
    for dist, (low, high) in _SUPPORTED.items():
        try:
            version = importlib.metadata.version(dist)
        except importlib.metadata.PackageNotFoundError:
            return AstBackendStatus(False, f"missing:{dist}"), None
        versions.append((dist, version))
        parsed = _version_tuple(version)
        if not parsed or not (low <= parsed < high):
            return AstBackendStatus(False, f"unsupported:{dist}", tuple(versions)), None
    try:
        core = importlib.import_module("tree_sitter")
        java = importlib.import_module("tree_sitter_java")
        language = core.Language(java.language())
        core.Parser(language)  # 探测：构造故障在加载期即稳定为 load_failed
    except Exception as exc:  # noqa: BLE001 - 可选后端任何加载故障都退回正则
        return AstBackendStatus(False, f"load_failed:{type(exc).__name__}", tuple(versions)), None
    return AstBackendStatus(True, "ok", tuple(versions)), (core.Parser, language)


def backend_status() -> AstBackendStatus:
    return _load()[0]


def _text(node: object) -> str:
    raw = getattr(node, "text", None)
    return raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else ""


def _line(node: object) -> int:
    return int(getattr(node, "start_point")[0]) + 1


def _method(node: object, owner: str, max_identifier_len: int) -> AstMethod | None:
    kind = getattr(node, "type")
    body = node.child_by_field_name("body")  # type: ignore[attr-defined]
    name_node = node.child_by_field_name("name")  # type: ignore[attr-defined]
    params = node.child_by_field_name("parameters")  # type: ignore[attr-defined]
    if body is None or name_node is None or params is None:
        return None  # 无体（abstract/interface）声明与正则路径同样不入结构段
    name = _text(name_node)
    if kind == "constructor_declaration":
        if name != owner:
            return None
        name = "<init>"
    elif _IDENTIFIER_RE.fullmatch(name) is None:
        return None  # 与正则路径同口径：非 ASCII 首字符的名字不入结构段
    if not name or len(name) > max_identifier_len:
        return None
    arity = sum(1 for child in params.named_children if child.type in _PARAM_TYPES)
    return AstMethod(name, arity, _line(name_node), int(node.end_point[0]) + 1)  # type: ignore[attr-defined]


def _qualifier(node: object, max_identifier_len: int) -> str:
    """与正则 ``qualifier_at`` 同口径：无接收者 ""，this/super 原样，单个标识符取名，其余 <expr>。"""
    if node.child_by_field_name("super") is not None:  # type: ignore[attr-defined]
        return "super"  # X.super.f()
    receiver = node.child_by_field_name("object")  # type: ignore[attr-defined]
    if receiver is None:
        return ""
    kind = receiver.type
    if kind in ("this", "super"):
        return kind
    if kind == "identifier":
        text = _text(receiver)
        if len(text) <= max_identifier_len and _IDENTIFIER_RE.fullmatch(text) is not None:
            return text
    return "<expr>"


#: 调用归属：(所属成员方法的调用列表, scope)；None 表示无唯一成员方法归属。
_CallContext = tuple[list[AstCall], str] | None


def parse_java_source(
    data: bytes,
    *,
    max_types: int,
    max_methods_per_type: int,
    max_methods_total: int,
    max_calls_per_method: int,
    max_calls_total: int,
    max_identifier_len: int,
    max_evidence: int,
) -> AstFileResult | None:
    """单文件 AST 提取；后端不可用、语法含 ERROR/MISSING 或超节点预算时返回 ``None``。

    调用点只收归属无歧义的 ``method_invocation``：位于某个已收录成员方法 body 内者
    （最内层 lambda 记 ``lambda``、匿名类体记 ``nested_type``，否则 ``method``）。
    丢弃：字段初始化器、初始化块、枚举常量参数/类体、签名/注解内的调用（无唯一成员
    方法归属），局部类型内部的调用不归外层方法；callee 非标识符或超长者同正则路径静默
    不收。方法/调用数触帽置 ``declarations_limited``。
    """
    status, grammar = _load()
    if not status.available or grammar is None:
        return None
    parser_type, language = grammar
    try:
        # ★每次调用新建 Parser：Parser 带可变解析状态，不得跨并发调用共享；
        # 只读的 Language 随 _load 缓存复用。构造/解析任何故障都稳定退回 None。
        tree = parser_type(language).parse(data)  # type: ignore[operator]
    except Exception:  # noqa: BLE001
        return None
    root = tree.root_node
    if root.has_error:
        return None  # 保守：不对部分可解析的文件给出 AST 证据

    budget = max(_NODE_BUDGET_FLOOR, _NODES_PER_BYTE * len(data))
    package = ""
    types: list[AstType] = []
    pending: dict[int, list[tuple[AstMethod, list[AstCall]]]] = {}
    chains: list[tuple[str, ...]] = []
    strings: list[AstStringLiteral] = []
    invocations: list[AstInvocation] = []
    declarations_limited = False
    evidence_limited = False
    visited = 0
    method_count = 0
    call_count = 0
    # 栈元素：(节点, 外围类型链, 外围类型下标或 -1, flag, 调用归属)。flag 为真表示该节点
    # 是外围类型的成员容器（class_body/interface_body/enum_body/enum_body_declarations）
    # 或其直接成员；调用归属为 (所属成员方法的调用列表, scope) 或 None（无唯一归属）。
    stack: list[tuple[object, tuple[str, ...], int, bool, _CallContext]] = [
        (root, (), -1, False, None)
    ]
    while stack:
        node, chain, owner_index, in_member_body, ctx = stack.pop()
        visited += 1
        if visited > budget:
            return None
        kind = getattr(node, "type")
        child_chain, child_owner, child_member = chain, owner_index, False
        child_ctx: _CallContext = ctx
        body_ctx: _CallContext = None
        anon_ctx: _CallContext = None

        if kind == "package_declaration" and not package:
            for child in node.named_children:  # type: ignore[attr-defined]
                if child.type in ("scoped_identifier", "identifier"):
                    package = _text(child)
                    break
        elif kind in _TYPE_DECLS:
            name_node = node.child_by_field_name("name")  # type: ignore[attr-defined]
            simple = _text(name_node) if name_node is not None else ""
            full = chain + (simple,)
            qualified_len = len(package) + 1 + sum(len(p) + 1 for p in full)
            if (
                _IDENTIFIER_RE.fullmatch(simple) is None
                or len(chains) >= max_types
                or qualified_len > max_identifier_len
            ):
                declarations_limited = True
                continue  # 与正则路径一致：触界类型及其内容不入结构段
            chains.append(full)
            pending[len(chains) - 1] = []
            child_chain, child_owner = full, len(chains) - 1
            child_ctx = None  # 类型内部的调用不归外层方法
        elif kind in _TYPE_BODIES or kind == "enum_body":
            child_member = in_member_body  # 成员容器的直接子节点才是成员
        elif kind in ("method_declaration", "constructor_declaration") and in_member_body:
            methods = pending[owner_index]
            found = _method(node, chain[-1], max_identifier_len)
            if found is not None:
                if len(methods) >= max_methods_per_type or method_count >= max_methods_total:
                    declarations_limited = True
                else:
                    calls: list[AstCall] = []
                    methods.append((found, calls))
                    method_count += 1
                    body_ctx = (calls, "method")
        elif kind == "lambda_expression" and ctx is not None:
            child_ctx = (ctx[0], "lambda")
        elif kind == "object_creation_expression" and ctx is not None:
            anon_ctx = (ctx[0], "nested_type")
        elif kind == "string_literal":
            if len(strings) >= max_evidence:
                evidence_limited = True
            else:
                strings.append(AstStringLiteral(_line(node), _text(node)))
            continue  # 字面量内部无需下探
        elif kind == "method_invocation":
            name_node = node.child_by_field_name("name")  # type: ignore[attr-defined]
            name = _text(name_node) if name_node is not None else ""
            if name and len(name) <= max_identifier_len:
                if len(invocations) >= max_evidence:
                    evidence_limited = True
                else:
                    qualified = node.child_by_field_name("object") is not None  # type: ignore[attr-defined]
                    invocations.append(AstInvocation(_line(name_node), name, qualified))
                if ctx is not None and _IDENTIFIER_RE.fullmatch(name) is not None:
                    owner_calls, scope = ctx
                    if len(owner_calls) >= max_calls_per_method or call_count >= max_calls_total:
                        declarations_limited = True
                    else:
                        owner_calls.append(
                            AstCall(
                                _line(name_node), name, _qualifier(node, max_identifier_len), scope
                            )
                        )
                        call_count += 1

        children = node.children  # type: ignore[attr-defined]
        for child in reversed(children):
            member = child_member
            pushed_ctx = child_ctx
            if kind in _TYPE_DECLS:
                # 只有类型自身的 body 是成员容器；匿名类/局部块的 class_body 不是
                member = child.type in ("class_body", "interface_body", "enum_body")
            elif body_ctx is not None:
                # 只有方法 body 归属该方法；签名/注解/参数内的调用无归属
                pushed_ctx = body_ctx if child.type in _METHOD_BODIES else None
            elif anon_ctx is not None and child.type == "class_body":
                pushed_ctx = anon_ctx
            stack.append((child, child_chain, child_owner, member, pushed_ctx))

    def call_key(call: AstCall) -> tuple[int, str, str, str]:
        return (call.line, call.callee, call.qualifier, call.scope)

    for index, full in enumerate(chains):
        methods_out = [
            replace(method, calls=tuple(sorted(calls, key=call_key)))
            for method, calls in pending[index]
        ]
        methods_out.sort(key=lambda m: (m.start_line, m.name, m.arity))
        types.append(AstType(full, tuple(methods_out)))
    return AstFileResult(
        package,
        tuple(types),
        tuple(strings),
        tuple(invocations),
        declarations_limited,
        evidence_limited,
    )
