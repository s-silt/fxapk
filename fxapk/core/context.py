"""分析器共享上下文的依赖倒置抽象。

分析器**只准依赖** AnalysisContext 的公开成员，禁止直接 import androguard。
测试用 FakeContext（tests/conftest.py）实现同一接口 → 单测无需 androguard、无需联网。
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Protocol, runtime_checkable

from fxapk.core.models import AnalysisConfig, CertInfo, ComponentSet
from fxapk.core.observations import DexStringRecord


@runtime_checkable
class AnalysisContext(Protocol):
    """分析器共享上下文协议。

    实现：fxapk.core.apk.ApkContext（真实，androguard 驱动）
          tests.conftest.FakeContext（测试，合成数据）
    """

    # package_name / manifest_xml 声明为只读 property：既能被实现方用普通属性
    # （FakeContext）满足，也能被 @cached_property（ApkContext 惰性解析）满足。
    @property
    def package_name(self) -> str:
        """APK 包名。"""
        ...

    @property
    def manifest_xml(self) -> str:
        """解码后的 AndroidManifest.xml 文本（解不出 → 空串）。"""
        ...

    @property
    def platform(self) -> str:
        """包平台（当前仅 ``"android"``）。

        消费方一律 ``getattr(ctx, "platform", "android")`` 兼容读取（对标 ``dex_available``
        的既有做法），故不强制破坏现有构造契约。
        """
        ...

    config: AnalysisConfig
    # A real single APK path for consumers such as JADX. A verified split set
    # exposes an in-memory static view and leaves this empty (not installable).
    apk_path: str
    #: 脱壳 dump 的额外 .dex 文件路径列表（供 jadx 一并反编译；无则空列表）。
    #: 消费方一律 ``getattr(ctx, "extra_dex_paths", None) or []`` 兼容读取（对标 apk_path 的
    #: 既有做法），故不强制破坏手搓 ctx 的构造契约。
    extra_dex_paths: list[str]
    #: jadx 持久索引的 cache root（opt-in：None/空串 = 不启用，jadx 增强器保持现行为）。
    #: 消费方一律 ``getattr(ctx, "jadx_cache_root", None)`` 兼容读取，手搓 ctx 可不带此属性。
    jadx_cache_root: str | None
    #: 调用方断言为官方参照的 jadx 索引 key（opt-in；须同时启用 cache root 才生效）。
    #: 「official」身份由调用方断言、非鉴真——消费方 getattr 兼容读取。
    jadx_baseline_index: str | None

    def permissions(self) -> list[str]:
        """声明的权限列表。"""
        ...

    def components(self) -> ComponentSet:
        """四大组件集合（含 exported 标志）。"""
        ...

    def dex_strings(self) -> Iterator[str]:
        """DEX 字符串池（惰性迭代）。"""
        ...
    def list_files(self) -> list[str]:
        """APK member paths or a deterministic split-set projection.

        Split paths are virtual, never extraction destinations. Colliding
        members use the loader's split-qualified namespace. Split snapshots
        carry source locators for all of these paths in the optional
        main_dex_report["split_bundle"]["file_sources"] receipt.
        """
        ...

    def read_file(self, path: str) -> bytes | None:
        """按路径读取 APK 内文件，缺失返回 None。"""
        ...

    def declared_size(self, path: str) -> int | None:
        """zip 中央目录声明的解压后大小（纯元数据、不解压）；查不到/不适用返回 None。

        供分析器在 ``read_file`` 前拦截超大/zip 炸弹条目——避免把「小压缩、巨解压」的文件
        先膨胀进内存再判长。返回 None 表示「无法判断」，调用方应保守放行、退回读后判长。
        """
        ...

    def native_libs(self) -> list[str]:
        """.so 原生库路径列表。"""
        ...

    def certificates(self) -> list[CertInfo]:
        """签名证书列表。"""
        ...


@runtime_checkable
class BoundedReadContext(Protocol):
    """Opt-in capability (not part of AnalysisContext): original ZIP declaration + capped read.

    ``read_file_bounded`` returns ``(bytes, None)`` or ``(None, reason)``. Cap denials
    (``missing_declaration``/``declared_over_cap``/``actual_over_cap``) are caller-local:
    the decode stops at ``max_bytes`` output and nothing is cached or ledgered as global.
    """

    def original_declared_size(self, path: str) -> int | None: ...

    def read_file_bounded(self, path: str, max_bytes: int) -> tuple[bytes | None, str | None]: ...


def iter_dex_records(ctx: object) -> Iterator[DexStringRecord]:
    """Adapt new occurrence-aware contexts without tightening old context protocols."""
    getter = getattr(ctx, "dex_string_records", None)
    if callable(getter):
        records = getter()
        if not isinstance(records, Iterable):
            return
        for record in records:
            if isinstance(record, DexStringRecord):
                yield record
            elif isinstance(record, str):
                yield DexStringRecord(record)
        return
    getter = getattr(ctx, "dex_strings")
    values = getter()
    if not isinstance(values, Iterable):
        return
    for value in values:
        if isinstance(value, str):
            yield DexStringRecord(value)
