"""DexScanIndex：与 collect_dex_strings 逐项等价（顺序/重复/过滤/上限/截断）、只读、确定性。"""

from __future__ import annotations

import pickle

import pytest

from fxapk.analyzers._common import DEX_TRUNCATED_META_KEY, collect_dex_strings
from fxapk.core.dex_scan_index import DexScanIndex
from fxapk.core.models import AnalyzerResult
from fxapk.core.snapshot import build_snapshot
from tests.conftest import FakeContext

# 合成语料：含重复、空串、非 str、顺序敏感值；无真实样本/网络。
_CORPUS = ["b://x", "", "a://y", "b://x", None, "c", "a://y", 7, "z"]


def _expected(values: list, cap: int) -> tuple[bool, list[str]]:
    ctx = FakeContext(dex_strings=values)
    result = AnalyzerResult(analyzer="t")
    ok, out = collect_dex_strings(ctx, "t", max_strings=cap, result=result)
    return result.meta.get(DEX_TRUNCATED_META_KEY, False), out if ok else []


@pytest.mark.parametrize("cap", [0, 1, 3, 4, 8, 9, 10, 200_000])
def test_view_matches_collect_dex_strings(cap: int) -> None:
    index = DexScanIndex(_CORPUS)
    truncated, strings = index.view(cap)
    exp_truncated, exp = _expected(_CORPUS, cap)
    assert (truncated, list(strings)) == (exp_truncated, exp)
    assert index.collect(cap) == (True, exp)


def test_duplicates_and_order_preserved_no_dedup() -> None:
    _, strings = DexScanIndex(_CORPUS).view(200_000)
    assert strings == ("b://x", "a://y", "b://x", "c", "a://y", "z")


def test_empty_source_no_hit() -> None:
    index = DexScanIndex([])
    assert index.view(5) == (False, ())
    assert index.collect(5) == (True, [])


def test_collect_returns_fresh_list_and_index_immutable() -> None:
    index = DexScanIndex(["a", "b"])
    first = index.collect(10)[1]
    first.append("poison")
    assert index.collect(10)[1] == ["a", "b"]
    with pytest.raises(AttributeError):
        index._raw = ()  # type: ignore[misc]


def test_digest_is_deterministic_and_boundary_sensitive() -> None:
    assert DexScanIndex(["ab", "c"]).digest() == DexScanIndex(["ab", "c"]).digest()
    assert DexScanIndex(["ab", "c"]).digest() != DexScanIndex(["a", "bc"]).digest()
    assert DexScanIndex(["7"]).digest() != DexScanIndex([7]).digest()


def test_snapshot_index_shared_not_pickled_and_rebuilt_identically() -> None:
    snap = build_snapshot(FakeContext(platform="android", apk_path="/x/a.apk", dex_strings=_CORPUS[:4]))
    index = snap.dex_scan_index()
    assert snap.dex_scan_index() is index
    assert list(index.view(200_000)[1]) == [s for s in snap.dex_strings() if s]
    payload = pickle.dumps(snap)
    restored = pickle.loads(payload)
    assert restored._dex_scan_index is None
    assert restored.dex_scan_index().digest() == index.digest()
    # 视图建立与否不改变快照序列化字节（内存封顶输入不变）。
    fresh = build_snapshot(FakeContext(platform="android", apk_path="/x/a.apk", dex_strings=_CORPUS[:4]))
    assert pickle.dumps(fresh) == payload


class _CountingCtx(FakeContext):
    def __init__(self, values, *, as_tuple: bool = True, **kw) -> None:  # type: ignore[no-untyped-def]
        super().__init__(dex_strings=list(values), **kw)
        self._values = values
        self._as_tuple = as_tuple
        self.calls = 0
        self.pulled = 0

    def dex_strings(self):  # type: ignore[no-untyped-def]
        self.calls += 1
        if self._as_tuple:
            return iter(tuple(self._values))

        def gen():  # type: ignore[no-untyped-def]
            for v in self._values:
                self.pulled += 1
                yield v
        return gen()


def _native_ctx(values, *, fail: bool = False):  # type: ignore[no-untyped-def]
    """生产 ApkContext（dex_strings/_dex_strings_tuple 原生）；仅替换底层 records 解码以计数。"""
    from functools import cached_property
    from types import SimpleNamespace

    from fxapk.core.apk import ApkContext
    from fxapk.core.models import AnalysisConfig

    class _Native(ApkContext):
        decodes = 0

        @cached_property
        def _dex_records_tuple(self):  # type: ignore[no-untyped-def]
            type(self).decodes += 1
            if fail:
                raise OSError("bad dex")
            return tuple(SimpleNamespace(value=v) for v in values)

    return _Native(None, [], AnalysisConfig())


@pytest.mark.parametrize("cap", [0, 3, 8, 9, 200_000])
def test_serial_scope_shares_native_tuple_once_with_exact_truncation(cap: int) -> None:
    from fxapk.core.dex_scan_index import shared_dex_scan

    ctx = _native_ctx(_CORPUS)
    with shared_dex_scan(ctx) as scope:
        outs = []
        for _ in range(4):
            result = AnalyzerResult(analyzer="t")
            ok, out = collect_dex_strings(ctx, "t", max_strings=cap, result=result)
            outs.append((ok, out, result.meta.get(DEX_TRUNCATED_META_KEY, False)))
    exp_truncated, exp = _expected(_CORPUS, cap)
    assert outs == [(True, exp, exp_truncated)] * 4
    assert type(ctx).decodes == 1 and scope.source_passes == 1
    assert scope.index is not None and scope.index.stats() == {"view_builds": 1, "view_hits": 3}
    assert scope.index._raw is ctx._dex_strings_tuple  # 复用原 tuple，未复制
    outs[0][1].append("poison")
    assert collect_dex_strings(ctx, "t", max_strings=cap)[1] == exp  # 作用域外：流式且未被污染


def test_serial_scope_never_probes_custom_tuple_source() -> None:
    from fxapk.core.dex_scan_index import shared_dex_scan

    ctx = _CountingCtx(_CORPUS)
    with shared_dex_scan(ctx) as scope:
        outs = [collect_dex_strings(ctx, "t", max_strings=4) for _ in range(3)]
    assert outs == [(True, ["b://x", "a://y", "b://x"])] * 3
    # 每个调用方恰好一次 dex_strings()，与无作用域时相同；作用域零额外调用。
    assert ctx.calls == 3 and scope.index is None and scope.unbounded and scope.source_passes == 0


def test_serial_scope_leaves_generator_source_streaming_and_unexhausted() -> None:
    from fxapk.core.dex_scan_index import shared_dex_scan

    ctx = _CountingCtx(["a", "b", "c", "d", "e"], as_tuple=False)
    with shared_dex_scan(ctx) as scope:
        result = AnalyzerResult(analyzer="t")
        assert collect_dex_strings(ctx, "t", max_strings=2, result=result) == (True, ["a", "b"])
    assert scope.index is None and scope.unbounded and scope.source_passes == 0
    assert ctx.calls == 1
    # 流式只拉 cap+1 条即停，不耗尽源。
    assert ctx.pulled == 3
    assert result.meta[DEX_TRUNCATED_META_KEY] is True


def test_scope_ignores_other_ctx_and_malformed_index_falls_back() -> None:
    from fxapk.core.dex_scan_index import shared_dex_scan

    bound, other = _native_ctx(["x"]), _CountingCtx(["y"])
    with shared_dex_scan(bound) as scope:
        assert collect_dex_strings(other, "t") == (True, ["y"])
    assert scope.index is None and type(bound).decodes == 0 and other.calls == 1

    class _Broken(FakeContext):
        def dex_scan_index(self):  # type: ignore[no-untyped-def]
            raise RuntimeError("boom")

    class _Wrong(FakeContext):
        def dex_scan_index(self):  # type: ignore[no-untyped-def]
            return ["not", "an", "index"]

    for cls in (_Broken, _Wrong):
        assert collect_dex_strings(cls(dex_strings=["p", "", "q"]), "t") == (True, ["p", "q"])


def test_source_failure_inside_scope_keeps_streaming_failure_shape(caplog: pytest.LogCaptureFixture) -> None:
    from fxapk.core.dex_scan_index import shared_dex_scan

    class _Raising(FakeContext):
        calls = 0

        def dex_strings(self):  # type: ignore[no-untyped-def]
            type(self).calls += 1
            raise OSError("bad dex")

    custom = _Raising()
    with shared_dex_scan(custom):
        assert collect_dex_strings(custom, "t") == (False, [])
    assert _Raising.calls == 1
    assert [r.getMessage() for r in caplog.records].count("[t] 遍历 dex_strings 失败") == 1
    caplog.clear()

    # 原生源解码失败：每个调用方各尝试一次（与流式相同，失败不缓存），同一日志口径。
    native = _native_ctx(_CORPUS, fail=True)
    with shared_dex_scan(native) as scope, caplog.at_level("ERROR"):
        assert [collect_dex_strings(native, "t") for _ in range(2)] == [(False, [])] * 2
    assert type(native).decodes == 2 and scope.index is None and not scope.unbounded
    assert [r.getMessage() for r in caplog.records].count("[t] 遍历 dex_strings 失败") == 2
