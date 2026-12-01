"""DEX 字符串的只读、确定性预索引（离线源视图）。

★ 动机：~20 个分析器各自经 ``analyzers._common.collect_dex_strings`` 把同一份 dex 字符串池重新遍历、
过滤（``isinstance(s, str) and s``）、按同一 200_000 上限截断、再物化成新 list。本模块把「遍历 + 过滤 +
截断」做成一次性、按上限缓存的不可变视图，供同一上下文内的多个消费者共享。

不变量（与 ``collect_dex_strings`` 逐项一致，tests/test_dex_scan_index.py 钉死）：
- 顺序 = 源迭代顺序；重复值原样保留（不去重——去重/计数语义属于各分析器）。
- 上限按**原始条目**计（含被过滤的空串/非 str），超出即 ``truncated=True``。
- 只读：缓存的是 tuple；``collect`` 每次返回新 list，调用方可自由修改而不污染共享视图。
- 纯离线：只读内存中的字符串，无 IO、无网络、不抽取任何新数据。

本视图不参与 pickle：快照在 worker 内按需从同一份 records 重建（结果确定、与串行逐字节一致），
避免改变快照体积（worker 内存封顶公式的输入）。
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

logger = logging.getLogger(__name__)

#: 只有**生产 ApkContext 原生实现**（未被子类/实例覆盖 dex_strings 与 _dex_strings_tuple）才建串行视图：
#: 其源是已物化的不可变 tuple，直接复用（不复制、不调用 dex_strings()）。其余上下文一律不探测，
#: 交回 collect_dex_strings 的流式逐条路径，保留其原有调用次数、迭代与异常口径。


def _native_tuple_owner(ctx: object) -> bool:
    from fxapk.core.apk import ApkContext

    if not isinstance(ctx, ApkContext):
        return False
    cls = type(ctx)
    if cls.dex_strings is not ApkContext.dex_strings:
        return False
    if getattr(cls, "_dex_strings_tuple", None) is not ApkContext.__dict__["_dex_strings_tuple"]:
        return False
    return "dex_strings" not in getattr(ctx, "__dict__", {})


class DexScanIndex:
    """不可变 dex 字符串源视图；``collect(max_strings)`` 与 ``collect_dex_strings`` 同返回形状。"""

    __slots__ = ("_raw", "_views", "_stats")

    def __init__(self, values: Iterable[object]) -> None:
        self._raw: tuple[object, ...] = tuple(values)
        # max_strings → (truncated, filtered tuple)。仅内部缓存；对外不暴露可变引用。
        self._views: dict[int, tuple[bool, tuple[str, ...]]] = {}
        # 共享证明计数：view_builds=按上限过滤的实际遍历次数，view_hits=命中缓存次数。
        self._stats: dict[str, int] = {"view_builds": 0, "view_hits": 0}

    def __len__(self) -> int:
        return len(self._raw)

    def __setattr__(self, name: str, value: object) -> None:
        if hasattr(self, name):
            raise AttributeError(f"DexScanIndex is immutable: {name}")
        object.__setattr__(self, name, value)

    def stats(self) -> dict[str, int]:
        return dict(self._stats)

    def view(self, max_strings: int) -> tuple[bool, tuple[str, ...]]:
        """``(truncated, strings)``：前 ``max_strings`` 个原始条目中的非空 str，保序保重复。"""
        cap = max(0, int(max_strings))
        cached = self._views.get(cap)
        if cached is None:
            head = self._raw[:cap]
            cached = (
                len(self._raw) > cap,
                tuple(s for s in head if isinstance(s, str) and s),
            )
            self._views[cap] = cached
            self._stats["view_builds"] += 1
        else:
            self._stats["view_hits"] += 1
        return cached

    def collect(self, max_strings: int) -> tuple[bool, list[str]]:
        """``collect_dex_strings`` 兼容形状 ``(ok, list)``；ok 恒 True（源已物化，遍历不会失败）。

        截断事实请用 :meth:`view` 读取（写 meta 属调用方职责，本视图不触碰分析器结果）。
        """
        return True, list(self.view(max_strings)[1])

    def digest(self) -> str:
        """源视图内容摘要（sha256，按条目长度前缀编码，区分边界；非 str 条目以 repr 计）。"""
        h = hashlib.sha256()
        for item in self._raw:
            data = (item if isinstance(item, str) else repr(item)).encode("utf-8", "surrogatepass")
            h.update(len(data).to_bytes(8, "big"))
            h.update(b"s" if isinstance(item, str) else b"o")
            h.update(data)
        return h.hexdigest()


class SerialDexScanScope:
    """串行管线内绑定到**一个**上下文的惰性共享视图（父进程 ApkContext 无 dex_scan_index 方法）。

    ``source_passes``：读取 ApkContext 原生 tuple 源的次数（共享成立时恒 ≤1）。
    ``unbounded``：非原生源 → 不建视图、不调用 ``dex_strings()``，各调用方走原流式路径。
    原生源物化失败时异常原样上抛（不缓存失败），由 collect_dex_strings 按流式口径记录。
    """

    __slots__ = ("ctx", "index", "source_passes", "unbounded")

    def __init__(self, ctx: object) -> None:
        self.ctx = ctx
        self.index: DexScanIndex | None = None
        self.source_passes = 0
        self.unbounded = False

    def resolve(self) -> DexScanIndex | None:
        if self.index is not None or self.unbounded:
            return self.index
        if not _native_tuple_owner(self.ctx):
            self.unbounded = True
            return None
        source = self.ctx._dex_strings_tuple  # type: ignore[attr-defined]
        if type(source) is not tuple:
            self.unbounded = True
            return None
        self.index = DexScanIndex(source)  # tuple(tuple) 返回同一对象，不复制
        self.source_passes += 1
        return self.index


_ACTIVE_SCOPE: ContextVar[SerialDexScanScope | None] = ContextVar(
    "fxapk_dex_scan_scope", default=None
)


@contextmanager
def shared_dex_scan(ctx: object) -> Iterator[SerialDexScanScope]:
    """在本作用域内让 ``collect_dex_strings(ctx, ...)`` 共享同一视图（仅对同一 ctx 对象生效）。"""
    scope = SerialDexScanScope(ctx)
    token = _ACTIVE_SCOPE.set(scope)
    try:
        yield scope
    finally:
        _ACTIVE_SCOPE.reset(token)


def resolve_dex_scan_index(ctx: object) -> DexScanIndex | None:
    """上下文自带视图（快照/worker）优先；否则取绑定到同一 ctx 的串行作用域；都没有 → None。"""
    getter = getattr(ctx, "dex_scan_index", None)
    if callable(getter):
        try:
            index = getter()
        except Exception:  # noqa: BLE001 — 视图故障不得改变结果：回退流式
            logger.exception("dex_scan_index 构建失败，回退流式扫描")
            return None
        return index if isinstance(index, DexScanIndex) else None
    scope = _ACTIVE_SCOPE.get()
    if scope is None or scope.ctx is not ctx:
        return None
    return scope.resolve()
