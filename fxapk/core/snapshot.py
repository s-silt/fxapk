"""可 pickle 的分析上下文快照（供分析器进程池并行）。

★ 动机：分析器串行跑（~11 个对 12 万 dex 字符串各自正则扫描）是全链 CPU 地板。要并行只能走
**进程池**（Python GIL 使线程对纯正则无效；re2 与项目 lookbehind/lookahead 正则不兼容、取证准确性
不可冒险）。本模块把真实 ApkContext 物化成**可 pickle、满足 AnalysisContext 协议**的快照，发给 worker
进程，使分析器在多核上真并行。

可 pickle 的小快照（实测 示例应用 ~12MB）：
- dex_strings（tuple，4.1MB）+ manifest/components/permissions/certs/native_libs/config/list_files（小）；
- **文本资源 dict**（.js/.json/.xml/… 共 ~8MB；59.5MB 的大头是图片/字体/.so 等分析器不读的二进制，不收）。

read_file 正确性保证：预读与惰性读取同用逐分析器预算；未命中（罕见二进制读）按模式惰性读取。遗留模式在
分析器 worker 内重开 APK；隔离模式则启动受同一策略约束的 parser child。APK 句柄不 pickle。

仅 **android（APK）** 走并行快照；无 apk_path 由 pipeline 回退串行。iOS ``.ipa`` 与 Windows ``.zip``
的 SnapshotContext 由 ``ios_loader`` / ``windows_loader`` 构造；超出 24 MiB 预取预算而被省略的成员，
只在 ``parser_worker`` 隔离会话里按需有界回读，默认模式下登记读取失败。
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
import weakref
import zipfile
from typing import TYPE_CHECKING, Any, Callable, cast
from copy import deepcopy
from fxapk.core.context import iter_dex_records
from fxapk.core.file_read import FileReadLedger
from fxapk.core.observations import DexStringRecord
from fxapk.core.dex_scan_index import DexScanIndex

logger = logging.getLogger(__name__)


def _max_decompressed_file_bytes() -> int:
    """惰性取 ApkContext 的 zip 炸弹上限（与串行路同一常量，避免 drift）；模块已缓存、调用开销可忽略。
    惰性 import 保持 snapshot 轻量：避免 top-level 拉 apk.py/androguard 进 pickle-load 路径。"""
    from fxapk.core.apk import _MAX_DECOMPRESSED_FILE_BYTES

    return _MAX_DECOMPRESSED_FILE_BYTES

#: 预读进快照的文本资源后缀（分析器实际扫描的；二进制不收以控快照体积）。
_TEXT_SUFFIXES: tuple[str, ...] = (
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".json", ".xml", ".html", ".htm",
    ".txt", ".css", ".properties", ".yaml", ".yml", ".toml", ".env", ".ini", ".cfg",
    ".conf", ".config", ".smali", ".java", ".kt", ".vue", ".map", ".md", ".csv",
    ".sql", ".plist", ".pem", ".crt", ".key", ".ps1", ".bat", ".cmd", ".vbs",
)

#: 单文件预读上限：内容超过则不收进快照（worker 惰性兜底仍可读完整字节）。后缀属文本白名单不代表
#: 内容是小文本——被分析 APK 可塞个几百 MB 的二进制 keystore 命名 *.key、或巨型 *.map，仅凭文件名
#: 就把它物化进快照，随 pickle ×worker 数放大致 OOM（正是本工具针对的混淆涉诈样本）。32MB 远超正常
#: 文本资源（实测整包文本 ~8MB），只挡病态超大单文件。
_MAX_PREREAD_BYTES = 32 * 1024 * 1024

#: 预读总体积上限：累计预读文本资源超过此值即停止预读（剩余文件落 worker 惰性兜底）。与单文件
#: 32MB 上限并存——单文件上限挡不住"许多接近上限的伪装大文件累加把快照撑到上百 MB"。快照体积是
#: worker 内存封顶公式的输入(snapshot_size)，恶意样本可借此放大反噬封顶（pipeline._decide_workers）。
#: 64MB 远超实测整包文本 ~8MB，只挡病态累加。
_MAX_SNAPSHOT_TOTAL_BYTES = 64 * 1024 * 1024

#: 预读失败/超大丢弃读数上限：读异常、返回 None、解压后超 _MAX_PREREAD_BYTES 被丢弃都计一次。
#: 聚合解压预算管真实膨胀工作量，但「快速失败」的条目不耗解压预算——条目数本身无上限，
#: 仍需一个有界停止条件（正确性不受影响：剩余文件落 worker 惰性兜底）。
_MAX_BAD_PREREAD_READS = 64

#: Single-APK binary dedup cache limits for SnapshotContext lazy reads.
_MAX_LAZY_CACHE_MEMBER_BYTES = 32 * 1024 * 1024
_MAX_LAZY_CACHE_TOTAL_BYTES = 128 * 1024 * 1024
_NON_ANDROID_LAZY_ZIP_KINDS = frozenset({"ios_ipa", "windows_zip"})


def _extract_input_kind_from_meta(raw: bytes) -> str | None:
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError):
        return None
    if not isinstance(doc, dict):
        return None
    direct = doc.get("input_kind")
    if isinstance(direct, str) and direct:
        return direct
    summary = doc.get("summary")
    if isinstance(summary, dict):
        nested = summary.get("input_kind")
        if isinstance(nested, str) and nested:
            return nested
    return None


def _finalize_snapshot_session(holder: list[Any]) -> None:
    session = holder[0]
    holder[0] = None
    if session is not None:
        try:
            session.close()
        except Exception:  # noqa: BLE001 - finalizer must never raise
            logger.debug("Ignoring session close error in SnapshotContext finalizer", exc_info=True)


class SnapshotContext:
    """可 pickle 的 AnalysisContext 快照；未预读文件按解析策略惰性读取。"""

    def __init__(
        self,
        *,
        package_name: str,
        manifest_xml: str,
        platform: str,
        config: Any,
        apk_path: str,
        extra_dex_paths: list[str],
        jadx_cache_root: str | None,
        jadx_baseline_index: str | None,
        permissions: list[str],
        components: Any,
        dex_strings: tuple[str, ...],
        file_list: list[str],
        native_libs: list[str],
        certificates: list,
        files: dict[str, bytes],
        records: tuple[DexStringRecord, ...] | None = None,
        dex_available: bool = True,
        apk_validation_ok: bool = True,
        manifest_anomaly: str | None = None,
        main_dex_report: dict | None = None,
        extra_dex_report: dict | None = None,
        dex_decode_report: dict | None = None,
        sample_sha256: str = "",
        read_failures: dict[str, str] | None = None,
        parser_limits: dict | None = None,
        parser_execution: dict | None = None,
        declared_sizes: dict[str, int] | None = None,
        hiddenapi_relaxation: dict | None = None,
        prefetch_decode_overhead: dict[str, int] | None = None,
        bounded_capture_failures: dict[str, tuple[str, int]] | None = None,
        application_label_record: LabelRecord | None = None,
    ) -> None:
        # AnalysisContext 协议的 property/属性。
        self.package_name = package_name
        self.manifest_xml = manifest_xml
        self.application_label_record = deepcopy(application_label_record)
        self.platform = platform
        self.config = config
        self.apk_path = apk_path
        self.sample_sha256 = sample_sha256
        self.parser_limits = deepcopy(parser_limits) if parser_limits is not None else None
        self.parser_execution = deepcopy(parser_execution or {})
        self.declared_sizes = (
            dict(declared_sizes) if declared_sizes is not None else None
        )
        self.hiddenapi_relaxation = (
            deepcopy(hiddenapi_relaxation) if hiddenapi_relaxation is not None else None
        )
        self.main_dex_report = deepcopy(main_dex_report or {})
        self.extra_dex_report = deepcopy(extra_dex_report or {})
        self.dex_decode_report = deepcopy(dex_decode_report or {})
        # 脱壳 dump 的额外 .dex 文件路径（jadx 增强器在 worker 内读取、一并反编译）。曾漏带：
        # 消费方 `getattr(ctx, "extra_dex_paths", None) or []` 静默退化成空列表，串行生效、
        # 并行失效（加固样本在实际使用路径只反编译出壳桩）。故设为**必填参数**——build_snapshot
        # 漏传直接 TypeError，而非无声丢字段。协议新增数据字段照此办理（见文件底部静态校验）。
        self.extra_dex_paths = extra_dex_paths
        # jadx 持久索引 cache root（opt-in）。同 extra_dex_paths 的教训：协议数据字段
        # 必填过并行边界，漏传直接 TypeError，不许 getattr 静默退化成"未启用"。
        self.jadx_cache_root = jadx_cache_root
        # 调用方断言为官方参照的 jadx 索引 key（同上纪律：必填过并行边界）。
        self.jadx_baseline_index = jadx_baseline_index
        self.dex_available = dex_available
        self.apk_validation_ok = apk_validation_ok
        # 清单包名交叉校验异常（None=正常）；随快照过并行边界，供 manifest 分析器发 Finding。
        self.manifest_anomaly = manifest_anomaly
        # 方法返回的数据。
        self._permissions = permissions
        self._components = components
        self._dex_records = records if records is not None else tuple(
            DexStringRecord(value) for value in dex_strings
        )
        self._dex_strings = tuple(record.value for record in self._dex_records)
        self._file_list = file_list
        # 共享只读 dex 扫描视图：worker/主进程内惰性建，不 pickle（不改变快照体积与封顶输入）。
        self._dex_scan_index: DexScanIndex | None = None
        self._native_libs = native_libs
        self._certificates = certificates
        self._files = files  # 预读文本资源 path→bytes
        self._prefetch_decode_overhead = dict(prefetch_decode_overhead or {})
        # (reason, cap) receipts of capped UniApp target captures that produced no bytes.
        self._bounded_capture_failures = dict(bounded_capture_failures or {})
        self.file_read_ledger = FileReadLedger(read_failures)
        # worker 内惰性 APK 句柄（不 pickle）：None=未建，False=建过但失败，否则为 APK 实例。
        self._worker_apk: Any = None
        # Defensive actual-work counter for standalone callers outside an
        # analyzer scope (e.g. the isolated parser's one-read entry point).
        self._lazy_other_extract_bytes = 0
        # 遗留模式可在 worker 惰性建表；隔离模式接收 parser child 物化的表。
        self._worker_declared_sizes: dict[str, int] | None = (
            dict(declared_sizes) if declared_sizes is not None else None
        )
        # Persistent isolated read session & single-APK binary dedup cache (never pickled).
        self._init_runtime_session_state()

    def _init_runtime_session_state(self) -> None:
        self._read_session: Any = None
        self._session_lock = threading.Lock()
        self._session_holder: list[Any] = [None]
        self._lazy_cache: dict[str, bytes] = {}
        self._lazy_cache_spans: dict[str, tuple[int, int, int, tuple[bytes, ...]]] = {}
        self._lazy_overhead: dict[str, int] = {}
        self._lazy_cache_bytes: int = 0
        self._lazy_stat_sig: tuple[int, int, int, int] | None = None
        self._last_session_cleanup_diagnostic: str | None = None
        weakref.finalize(self, _finalize_snapshot_session, self._session_holder)

    def _latch_unverified_tree_cleanup(self, diagnostic: str | None = None) -> None:
        """Permanently record unverified worker-tree cleanup on this snapshot's receipt."""
        diag = diagnostic or "worker_tree_unverified"
        self._last_session_cleanup_diagnostic = diag
        if isinstance(self.parser_execution, dict):
            self.parser_execution["termination_complete"] = False
            self.parser_execution["tree_cleanup_complete"] = False

    def close_read_session(self) -> None:
        """Deterministically close the active ParserReadSession if open."""
        lock = getattr(self, "_session_lock", None)
        if lock is None:
            return
        with lock:
            session = getattr(self, "_read_session", None)
            self._read_session = None
            holder = getattr(self, "_session_holder", None)
            if isinstance(holder, list) and holder:
                holder[0] = None
        if session is not None:
            terminated = session.close()
            if terminated is False:
                diag = (
                    getattr(session, "last_cleanup_diagnostic", None)
                    or "worker_tree_unverified"
                )
                self._latch_unverified_tree_cleanup(diag)
                self.file_read_ledger.request("<parser_session>")
                self.file_read_ledger.record_failure(
                    "<parser_session>",
                    "parser_worker_failed",
                    diagnostic=diag,
                )

    # ---- pickle：排除不可 pickle 的 APK 句柄、锁、持久会话与运行时缓存 ----
    def __getstate__(self) -> dict:
        state = self.__dict__.copy()
        state["_worker_apk"] = None
        state["_worker_declared_sizes"] = (
            dict(self.declared_sizes) if self.declared_sizes is not None else None
        )
        state["_dex_scan_index"] = None
        for transient in (
            "_read_session",
            "_session_lock",
            "_session_holder",
            "_lazy_cache",
            "_lazy_cache_spans",
            "_lazy_overhead",
            "_lazy_cache_bytes",
            "_lazy_stat_sig",
            "_last_session_cleanup_diagnostic",
            "_file_set",
            "_cached_non_android_zip_kind",
        ):
            state.pop(transient, None)
        return state

    def __setstate__(self, state: dict) -> None:
        self.__dict__.update(state)
        self._init_runtime_session_state()

    # ---- AnalysisContext 协议方法 ----
    def permissions(self) -> list[str]:
        return self._permissions

    def components(self) -> Any:
        return self._components

    def dex_strings(self):
        return iter(self._dex_strings)

    def dex_scan_index(self) -> DexScanIndex:
        """同一快照内共享的不可变 dex 字符串视图（与 dex_strings() 同序、同内容）。"""
        index = getattr(self, "_dex_scan_index", None)
        if index is None:
            index = DexScanIndex(self._dex_strings)
            self._dex_scan_index = index
        return index

    def dex_string_records(self):
        return iter(self._dex_records)

    def list_files(self) -> list[str]:
        return self._file_list

    def native_libs(self) -> list[str]:
        return self._native_libs

    def certificates(self) -> list:
        return self._certificates

    def is_prefetched(self, path: str) -> bool:
        """成员是否由加载器收进预读快照（不计费、不触发惰性读）。"""
        return path in self._files

    def read_file(self, path: str) -> bytes | None:
        """命中预读按同一额度计费；未命中惰性重开 APK。"""
        self.file_read_ledger.request(path)
        if path in self._files:
            from fxapk.core.apk import _active_resource_budget

            data = self._files[path]
            budget = _active_resource_budget(path)
            decoded = (0 if data is None else len(data)) + self._prefetch_decode_overhead.get(path, 0)
            if budget is not None and (budget.exhausted or not budget.admit(data, decoded)):
                self.file_read_ledger.record_failure(path, "decompression_budget")
                return None
            if data is None:
                self.file_read_ledger.record_failure(
                    path,
                    self.file_read_ledger.failure_for(path) or "unavailable_context",
                )
            return data
        return self._lazy_read(path)

    def declared_size(self, path: str) -> int | None:
        """预读命中返回其字节数；否则查 worker 惰性声明大小表（不解压）。查不到 → None。

        与串行 ApkContext.declared_size 同口径，供分析器在 read_file 前拦截超大 .so。
        """
        pre = self._files.get(path)
        if pre is not None:
            return len(pre)
        try:
            return self._ensure_declared_sizes().get(path)
        except Exception:  # noqa: BLE001 — 声明大小表构建失败退回「无法判断」
            logger.debug("snapshot 查声明大小失败：%s", path, exc_info=True)
            return None

    def original_declared_size(self, path: str) -> int | None:
        """Opt-in BoundedReadContext: the ZIP declaration, never ``len(prefetched)``."""
        try:
            return self._ensure_declared_sizes().get(path)
        except Exception:  # noqa: BLE001 — 无法判断
            logger.debug("snapshot 查原始声明大小失败：%s", path, exc_info=True)
            return None

    def read_file_bounded(self, path: str, max_bytes: int) -> tuple[bytes | None, str | None]:
        """Opt-in BoundedReadContext: same gates/reasons as ApkContext.read_file_bounded."""
        from fxapk.core.apk import _read_member_bounded

        known = self._files.get(path)
        overhead = self._prefetch_decode_overhead.get(path, 0)
        cap_failure = self._bounded_capture_failures.get(path)
        if (
            known is None
            and cap_failure is not None
            and cap_failure[0] == "decompression_budget"
            and self._can_lazy_read_non_android_member(path)
        ):
            cap_failure = None
        return _read_member_bounded(
            self, path, max_bytes, self.original_declared_size(path), known,
            overhead if known is not None else 0, cap_failure,
            failed_work=overhead if known is None else 0,
        )

    def _is_non_android(self) -> bool:
        raw = getattr(self, "platform", "android")
        norm = (raw.strip().lower() if isinstance(raw, str) else "") or "android"
        return norm != "android"

    def _is_directory_bundle(self) -> bool:
        report = getattr(self, "main_dex_report", None) or {}
        if not isinstance(report, dict):
            return False
        for key in ("split_bundle", "directory_bundle"):
            sub = report.get(key)
            if isinstance(sub, dict) and sub.get("input_kind") == "directory":
                return True
        return False

    def _resolve_non_android_zip_kind(self) -> str | None:
        if not self._is_non_android():
            return None
        if getattr(self, "parser_limits", None) is None or not getattr(self, "apk_path", "") or self._is_directory_bundle():
            return None
        cached = getattr(self, "_cached_non_android_zip_kind", False)
        if cached is None or isinstance(cached, str):
            return cached
        raw_platform = getattr(self, "platform", "")
        norm_platform = raw_platform.strip().lower() if isinstance(raw_platform, str) else ""
        resolved: str | None = None
        if norm_platform == "ios":
            meta_bytes = self._files.get(".fxapk-internal/ios_bundle.json")
            if meta_bytes is None:
                meta_bytes = self._files.get("__fxapk_ios_bundle__.json")
            if meta_bytes is not None:
                if _extract_input_kind_from_meta(meta_bytes) == "ios_ipa":
                    resolved = "ios_ipa"
            elif str(self.apk_path).lower().endswith(".ipa"):
                resolved = "ios_ipa"
        elif norm_platform == "windows":
            meta_bytes = self._files.get(".fxapk-internal/windows_pe.json")
            if meta_bytes is None:
                meta_bytes = self._files.get("__fxapk_windows_pe__.json")
            if meta_bytes is not None:
                if _extract_input_kind_from_meta(meta_bytes) == "windows_zip":
                    resolved = "windows_zip"
            elif str(self.apk_path).lower().endswith(".zip"):
                resolved = "windows_zip"
        self._cached_non_android_zip_kind = resolved
        return resolved

    def _can_lazy_read_non_android_member(self, path: str) -> bool:
        if not path or path.startswith("__fxapk_"):
            return False
        norm_low = path.replace("\\", "/").lower()
        if norm_low.startswith(".fxapk-internal/") or "/.fxapk-internal/" in norm_low:
            return False
        if self._resolve_non_android_zip_kind() not in _NON_ANDROID_LAZY_ZIP_KINDS:
            return False
        existing = self.file_read_ledger.failure_for(path)
        if existing is not None and existing != "decompression_budget":
            return False
        file_set = getattr(self, "_file_set", None)
        if file_set is None:
            file_set = frozenset(getattr(self, "_file_list", ()) or ())
            self._file_set = file_set
        declared = getattr(self, "declared_sizes", None)
        return path in file_set and isinstance(declared, dict) and path in declared

    def _clear_prefetch_budget_failure(self, path: str) -> None:
        failures = getattr(self.file_read_ledger, "_failures", None)
        if isinstance(failures, dict) and failures.get(path) == "decompression_budget":
            failures.pop(path, None)
        cap_failure = self._bounded_capture_failures.get(path)
        if cap_failure is not None and cap_failure[0] == "decompression_budget":
            self._bounded_capture_failures.pop(path, None)

    def _lazy_read(self, path: str) -> bytes | None:
        non_android = self._is_non_android()
        had_prefetch_budget_gap = False
        if non_android:
            existing = self.file_read_ledger.failure_for(path)
            if not self._can_lazy_read_non_android_member(path):
                file_set = getattr(self, "_file_set", None)
                if file_set is None:
                    file_set = frozenset(getattr(self, "_file_list", ()) or ())
                    self._file_set = file_set
                declared = getattr(self, "declared_sizes", None)
                if (
                    existing is not None
                    or path in file_set
                    or (declared is not None and path in declared)
                ):
                    self.file_read_ledger.record_failure(path, existing or "unavailable_context")
                return None
            had_prefetch_budget_gap = existing == "decompression_budget"
        from fxapk.core.apk import (
            ZipEntryTooLargeError,
            _MEMBER_READ_CAP,
            _OTHER_TOTAL_LIMIT_BYTES,
            _active_resource_budget,
            _is_dex_entry_name,
            _measure_other_decoding,
        )

        member = _MEMBER_READ_CAP.get()
        budget = _active_resource_budget(path)
        if budget is not None and budget.exhausted:
            self.file_read_ledger.record_failure(path, "decompression_budget")
            return None
        raw_limits = getattr(self, "parser_limits", None)
        if raw_limits is not None:
            from fxapk.core.parser_limits import ParserLimits
            from fxapk.core.parser_worker import (
                ParserReadSession,
                _charge_child_decode_work,
                _check_apk_fresh,
                _use_persistent_session,
                run_parser_read,
            )

            limits_obj = ParserLimits(
                timeout_sec=raw_limits["timeout_sec"],
                memory_bytes=raw_limits["memory_bytes"],
                max_output_bytes=raw_limits.get("max_output_bytes", 64 * 1024 * 1024),
                max_stderr_bytes=raw_limits.get("max_stderr_bytes", 64 * 1024),
            )
            max_member_bytes = (
                None if member is None or (not non_android and _is_dex_entry_name(path)) else member.limit
            )
            if _use_persistent_session():
                deadline = time.monotonic() + limits_obj.timeout_sec
                with self._session_lock:
                    cached = self._lazy_cache.get(path)
                    cached_span = self._lazy_cache_spans.get(path)
                    cached_overhead = self._lazy_overhead.get(path, 0)
                    cached_sig = self._lazy_stat_sig
                if cached is not None and cached_sig is not None:
                    # For >4 MiB APKs, require verified member-span chunk digests before trusting cache.
                    span_fresh_ok = cached_sig[2] <= 4 * 1024 * 1024 or cached_span is not None
                    if span_fresh_ok and _check_apk_fresh(
                        self.apk_path,
                        cached_sig,
                        self.sample_sha256,
                        span_check=cached_span,
                    ):
                        if (
                            max_member_bytes is not None
                            and len(cached) + cached_overhead > max_member_bytes
                        ):
                            assert member is not None
                            member.hit = True
                            return None
                        if budget is not None and not budget.admit(
                            cached, len(cached) + cached_overhead
                        ):
                            self.file_read_ledger.record_failure(path, "decompression_budget")
                            return None
                        if had_prefetch_budget_gap and (
                            member is None or (not member.hit and len(cached) <= member.limit)
                        ):
                            self._clear_prefetch_budget_failure(path)
                        return cached
                    with self._session_lock:
                        self._lazy_cache.clear()
                        self._lazy_cache_spans.clear()
                        self._lazy_overhead.clear()
                        self._lazy_cache_bytes = 0
                        self._lazy_stat_sig = None
                    self.close_read_session()
                    self.file_read_ledger.record_failure(path, "parser_input_changed")
                    return None

                data: bytes | None = None
                reason: str | None = None
                diagnostic: str | None = None
                decode_bytes = 0
                try:
                    with self._session_lock:
                        session = self._read_session
                        if session is None or not session.is_alive():
                            session = ParserReadSession(
                                apk_path=self.apk_path,
                                expected_sha256=self.sample_sha256,
                                declared_sizes=self.declared_sizes or {},
                                limits=limits_obj,
                                deadline=deadline,
                                **({"platform": self.platform} if non_android else {}),
                            )
                            if session.startup_error_reason is not None or not session.is_alive():
                                self._read_session = None
                                self._session_holder[0] = None
                                reason = session.startup_error_reason or "parser_worker_failed"
                                diagnostic = getattr(session, "startup_diagnostic", None)
                                if (
                                    diagnostic == "worker_tree_unverified"
                                    or getattr(session, "termination_complete", None) is False
                                ):
                                    self._latch_unverified_tree_cleanup(diagnostic)
                                session = None
                            else:
                                self._read_session = session
                                self._session_holder[0] = session
                    if session is not None:
                        data, reason, diagnostic, decode_bytes = session.read_file(
                            path, max_bytes=max_member_bytes, deadline=deadline
                        )
                        member_span = getattr(session, "last_member_span", None)
                        if (
                            diagnostic == "worker_tree_unverified"
                            or getattr(session, "termination_complete", None) is False
                            or getattr(session, "last_cleanup_diagnostic", None)
                            == "worker_tree_unverified"
                        ):
                            self._latch_unverified_tree_cleanup(
                                diagnostic or getattr(session, "last_cleanup_diagnostic", None)
                            )
                        if not session.is_alive():
                            with self._session_lock:
                                if self._read_session is session:
                                    self._read_session = None
                                    self._session_holder[0] = None
                        elif (
                            data is not None
                            and session.stat_sig is not None
                            and len(data) <= _MAX_LAZY_CACHE_MEMBER_BYTES
                            and (
                                session.stat_sig[2] <= 4 * 1024 * 1024
                                or member_span is not None
                            )
                        ):
                            with self._session_lock:
                                if (
                                    path not in self._lazy_cache
                                    and self._lazy_cache_bytes + len(data)
                                    <= _MAX_LAZY_CACHE_TOTAL_BYTES
                                ):
                                    self._lazy_stat_sig = session.stat_sig
                                    self._lazy_cache[path] = data
                                    if member_span is not None:
                                        self._lazy_cache_spans[path] = member_span
                                    self._lazy_cache_bytes += len(data)
                                    extra = max(0, decode_bytes - len(data))
                                    if extra:
                                        self._lazy_overhead[path] = extra
                except Exception:  # noqa: BLE001 — isolated read failures become explicit ledger gaps
                    logger.exception("snapshot isolated read session failed: %s", path)
                    self.close_read_session()
                    data, reason, diagnostic, decode_bytes = (
                        None,
                        "parser_worker_failed",
                        None,
                        0,
                    )

                if not _charge_child_decode_work(path, data, decode_bytes, reason):
                    self.file_read_ledger.record_failure(path, "decompression_budget")
                    return None
                if budget is not None and not budget.admit(data, 0):
                    self.file_read_ledger.record_failure(path, "decompression_budget")
                    return None
                if data is None:
                    if reason == "member_cap" and member is not None:
                        member.hit = True  # caller-local: no ledger entry
                        return None
                    self.file_read_ledger.record_failure(
                        path, reason or "unavailable_context", diagnostic=diagnostic
                    )
                elif had_prefetch_budget_gap and (
                    member is None or (not member.hit and len(data) <= member.limit)
                ):
                    self._clear_prefetch_budget_failure(path)
                return data

            try:
                data, reason, diagnostic = run_parser_read(
                    apk_path=self.apk_path,
                    expected_sha256=self.sample_sha256,
                    file_path=path,
                    limits=limits_obj,
                    declared_sizes=self.declared_sizes or {},
                    max_bytes=max_member_bytes,
                    **({"platform": self.platform} if non_android else {}),
                )
            except Exception:  # noqa: BLE001 — isolated read failures become explicit ledger gaps
                logger.exception("snapshot isolated read worker failed: %s", path)
                data, reason, diagnostic = None, "parser_worker_failed", None
            if diagnostic == "worker_tree_unverified":
                self._latch_unverified_tree_cleanup(diagnostic)
            # The isolated process's own physical limits are independent;
            # caller-side logical bytes still count just like a cache hit.
            if budget is not None and not budget.admit(data, 0):
                self.file_read_ledger.record_failure(path, "decompression_budget")
                return None
            if data is None:
                if reason == "member_cap" and member is not None:
                    member.hit = True  # caller-local: no ledger entry
                    return None
                self.file_read_ledger.record_failure(
                    path, reason or "unavailable_context", diagnostic=diagnostic
                )
            elif had_prefetch_budget_gap and (
                member is None or (not member.hit and len(data) <= member.limit)
            ):
                self._clear_prefetch_budget_failure(path)
            return data
        if non_android:
            self.file_read_ledger.record_failure(path, "unavailable_context")
            return None
        # zip 炸弹前置拦截（与串行 ApkContext.read_file 同口径）：声明解压后大小超上限即跳过、不解压。
        # 并行 worker 惰性读 .so（native_obfuscation / re_toolkit 的 .so 扫描）走本路，必须复刻此闸——
        # 否则 zip 炸弹 .so（小压缩、巨解压）会在 worker 内被 androguard get_file 全量解压致 OOM。
        declared = self._ensure_declared_sizes().get(path)
        if declared is not None and declared > _max_decompressed_file_bytes():
            logger.warning(
                "snapshot 惰性 read_file 跳过（声明解压后 %d 字节超上限，疑 zip 炸弹）：%s",
                declared,
                path,
            )
            self.file_read_ledger.record_failure(path, "declared_limit")
            return None
        standalone_work = getattr(self, "_lazy_other_extract_bytes", 0)
        start = budget.decode_bytes if budget is not None else standalone_work
        # Analyzer work never advances the standalone counter. An explicitly
        # exhausted standalone context must still not perform new physical reads.
        if max(standalone_work, start) >= _OTHER_TOTAL_LIMIT_BYTES and not _is_dex_entry_name(path):
            self.file_read_ledger.record_failure(path, "decompression_budget")
            return None
        # Opening the APK decodes unrelated members (AndroidManifest.xml, resources); that
        # work must not spend the caller's per-member cap for the target.
        cap_token = _MEMBER_READ_CAP.set(None)
        try:
            apk = self._ensure_worker_apk()
        finally:
            _MEMBER_READ_CAP.reset(cap_token)
        if apk is None:
            self.file_read_ledger.record_failure(path, "unavailable_context")
            return None
        failure = None
        with _measure_other_decoding(start) as work:
            try:
                data = apk.get_file(path)
            except ZipEntryTooLargeError as exc:
                logger.warning(
                    "snapshot 惰性 read_file 跳过（实际解压产出超 %d 字节上限，疑 zip 炸弹）：%s",
                    exc.limit,
                    path,
                )
                failure = (
                    "member_cap" if exc.member_cap
                    else "decompression_budget" if exc.resource_budget
                    else "actual_decompression_limit"
                )
                data = None
            except Exception:  # noqa: BLE001 — 同串行，保留可定位缺口
                logger.debug("snapshot 惰性 read_file 未命中：%s", path, exc_info=True)
                failure = "read_failure"
                data = None
        if budget is None:
            self._lazy_other_extract_bytes = start + work.bytes_used
        elif not budget.admit(data, work.bytes_used, denied=failure == "decompression_budget"):
            self.file_read_ledger.record_failure(path, "decompression_budget")
            return None
        if failure == "member_cap":
            return None  # caller-local cap: no ledger entry
        if data is None:
            self.file_read_ledger.record_failure(path, failure or "unavailable_context")
        return data

    def _ensure_declared_sizes(self) -> dict[str, int]:
        """按模式取得 zip 声明大小表并缓存；隔离模式只用父进程传入的表。

        与 ApkContext._declared_sizes 同口径：单独对 apk_path 开只读 zip 句柄读 infolist；打不开 /
        无 apk_path → 空 dict（查不到=「无法判断」，_lazy_read 照原逻辑放行，不误伤）。绝不抛。
        """
        if self._worker_declared_sizes is not None:
            return self._worker_declared_sizes
        if self._is_non_android():
            self._worker_declared_sizes = dict(getattr(self, "declared_sizes", None) or {})
            return self._worker_declared_sizes
        if getattr(self, "parser_limits", None) is not None:
            self._worker_declared_sizes = dict(getattr(self, "declared_sizes", None) or {})
            return self._worker_declared_sizes
        sizes: dict[str, int] = {}
        if getattr(self, "apk_path", ""):
            try:
                with zipfile.ZipFile(self.apk_path) as zf:
                    sizes = {info.filename: info.file_size for info in zf.infolist()}
            except Exception:  # noqa: BLE001 — 打不开/损坏 zip → 空表，放行（不误伤合法读）
                logger.debug("snapshot worker 声明大小表构建失败，跳过 zip 炸弹前置校验", exc_info=True)
                sizes = {}
        self._worker_declared_sizes = sizes
        return sizes

    def _ensure_worker_apk(self) -> Any:
        """worker 内惰性建 androguard APK（按 apk_path），缓存；失败标 False 不再重试。

        三态用 ``is None`` / ``is False`` 显式判别，不靠 APK 实例真值：未来 androguard 若给 APK
        定义在空档案上为假的 ``__bool__``/``__len__``，``self._worker_apk or None`` 会把已建好的
        句柄误判为失败丢弃，导致 worker 内所有非预读读取静默返 None（仅并行路出错，与串行分叉）。
        """
        if self._worker_apk is False:  # 建过且失败：不再重试
            return None
        if self._worker_apk is not None:  # 已建好的 APK 句柄
            return self._worker_apk
        if self._is_non_android() or not self.apk_path:
            self._worker_apk = False
            return None
        try:
            from androguard.core.apk import APK

            from fxapk.core.apk import (
                _build_streaming_apk,
                _install_axml_nsmap_shim,
                _install_bounded_zip_extract_shim,
                _silence_androguard_logging,
            )

            # 用 androguard 前先禁其 loguru（与 ApkContext.load_apk 同口径）：否则首次惰性重开会
            # 刷上百 MB DEBUG 到 worker stderr，淹没取证日志。
            _silence_androguard_logging()
            # 与 load_apk 保持一致：worker 是独立进程，惰性重开 APK 前必须自己装两道进程级
            # shim——AXML 投毒净化 + apkInspector 有界解压（zip 炸弹 Level 2）。
            _install_axml_nsmap_shim()
            _install_bounded_zip_extract_shim()
            self._worker_apk = _build_streaming_apk(self.apk_path, APK)
        except Exception:  # noqa: BLE001 — worker 内重开失败兜底为 None（极罕见非文本读才走到）
            logger.warning(
                "snapshot worker 重开 APK 失败，非文本 read_file 将返 None", exc_info=True
            )
            self._worker_apk = False
            return None
        return self._worker_apk


# Members the UniApp analyzer reads via read_file_bounded; kept in sync with
# fxapk.analyzers.uniapp._UNIAPP_TARGET_RE.
_UNIAPP_BOUNDED_TARGET_RE = re.compile(
    r"assets/apps/__UNI__[A-Za-z0-9_-]+/www/(?:manifest\.json|app-service\.js|__uniappservice\.html)"
)


def build_snapshot(ctx: Any, *, max_prefetch_bytes: int | None = None) -> SnapshotContext:
    """把真实 ApkContext 物化成可 pickle 的 SnapshotContext（仅 android/APK 用；预读文本资源）。绝不抛。"""
    if isinstance(ctx, SnapshotContext):
        return ctx
    snapshot_total_cap = _MAX_SNAPSHOT_TOTAL_BYTES
    if max_prefetch_bytes is not None:
        snapshot_total_cap = min(_MAX_SNAPSHOT_TOTAL_BYTES, max(1 * 1024 * 1024, max_prefetch_bytes))
    else:
        ctx_limits = getattr(ctx, "parser_limits", None)
        if isinstance(ctx_limits, dict) and type(ctx_limits.get("max_output_bytes")) is int:
            snapshot_total_cap = min(
                _MAX_SNAPSHOT_TOTAL_BYTES,
                max(1 * 1024 * 1024, (ctx_limits["max_output_bytes"] * 3) // 8),
            )
    files: dict[str, bytes] = {}
    decode_overhead: dict[str, int] = {}
    ledger = getattr(ctx, "file_read_ledger", None)
    file_list: list[str] = []
    try:
        # 只枚举一次文件表并复用：ApkContext.list_files() 未缓存，每次重走 androguard get_files()，
        # 大 APK（数千 zip 项）上三倍枚举（预读循环 + file_list + native_libs）是串行热路浪费。
        # 预读循环与下方 file_list 共用此份；native_libs() 语义独立，保守不在此重导。
        file_list = list(ctx.list_files())
    except Exception:  # noqa: BLE001 — 枚举失败不致命（worker 惰性兜底）
        logger.warning("snapshot 枚举文件表失败，依赖 worker 惰性 read_file 兜底", exc_info=True)

    from fxapk.core.apk import ApkContext, _other_extract_total_bytes

    total = 0
    bad_reads = 0
    # ★聚合解压预算作用域：预读循环内所有非 DEX read_file 的真实解压产出计入同一
    #   预算（含被丢弃与失败的读）。中央目录声明可低报骗过前置检查，只有 shim 按
    #   实际产出累计才可信——「每条都不超单文件上限、条目数无上限」的聚合炸弹在此截停。
    extract_token = _other_extract_total_bytes.set(0)
    capture_failures: dict[str, tuple[str, int]] = {}
    try:
        bounded_reader = cast(
            Callable[[str, int], "tuple[bytes | None, str | None]"] | None,
            getattr(ctx, "read_file_bounded", None),
        )
        if callable(bounded_reader) and getattr(ctx, "parser_limits", None) is None:
            # Capture UniApp targets from this same context in the analyzer's own target
            # order, gates and budget accounting, so the worker never re-opens the APK for
            # them and cold/warm/snapshot runs see identical original bytes and decode cost.
            # Isolated load skips this: the capture would add wire bytes outside the
            # snapshot output budgets; targets use the capped, sample-checked read IPC.
            from fxapk.analyzers import uniapp as uniapp_analyzer

            used = 0
            attempted = 0
            for path in uniapp_analyzer.bounded_target_paths(file_list):
                if attempted >= uniapp_analyzer.MAX_FILES:
                    break
                try:
                    declared = ctx.original_declared_size(path)
                except Exception:  # noqa: BLE001 — analyzer skips the member identically
                    declared = None
                cap = uniapp_analyzer.bounded_read_cap(used, declared)
                if cap is None:
                    continue
                # bounded_read_cap 仅对非负 int declared 返回非 None；cap 非 None 即不变量成立的窄化点。
                declared_int = cast(int, declared)
                attempted += 1
                if path in files:
                    # Duplicate entry: the analyzer re-reads it from this capture.
                    known = files[path]
                    if len(known) + decode_overhead.get(path, 0) > cap:
                        data, reason = None, "actual_over_cap"
                    else:
                        data, reason = known, None
                elif path in capture_failures:
                    # Caps never grow along the target order, so the receipt answers it,
                    # unless the failed read's measured work exceeds this smaller cap.
                    if decode_overhead.get(path, 0) > cap:
                        data, reason = None, "actual_over_cap"
                    else:
                        data, reason = None, capture_failures[path][0]
                else:
                    try:
                        data, reason = bounded_reader(path, cap)
                    except Exception:  # noqa: BLE001 — capture failure stays an explicit receipt
                        data, reason = None, "read_failure"
                    if data is None:
                        # Declaration gates are recomputed identically by the bounded reader.
                        if reason not in ("missing_declaration", "declared_over_cap"):
                            capture_failures[path] = (reason or "unavailable_context", cap)
                            if reason != "actual_over_cap" and isinstance(ctx, ApkContext):
                                work = ctx._read_cache_receipts.get(path, (0, None))[0]
                                if work:
                                    decode_overhead[path] = work
                    else:
                        files[path] = data
                        if isinstance(ctx, ApkContext) and ctx._last_resource_decode_overhead:
                            decode_overhead[path] = ctx._last_resource_decode_overhead
                used += uniapp_analyzer.bounded_read_charge(declared_int, cap, data, reason)
        for path in file_list:
            if not isinstance(path, str):
                continue
            low = path.lower()
            if low.endswith(".dex") or not low.endswith(_TEXT_SUFFIXES):
                continue
            if _UNIAPP_BOUNDED_TARGET_RE.fullmatch(path):
                # Captured above under the opt-in cap (or left to capped lazy reads); an
                # eager generic prefetch would decode it uncapped.
                continue
            if total >= snapshot_total_cap or bad_reads >= _MAX_BAD_PREREAD_READS:
                break
            size_getter = getattr(ctx, "declared_size", None)
            if callable(size_getter):
                try:
                    declared = size_getter(path)
                except Exception:
                    declared = None
                if isinstance(declared, int) and declared > min(
                    _MAX_PREREAD_BYTES, snapshot_total_cap - total,
                ):
                    continue
            try:
                data = ctx.read_file(path)
            except Exception:  # noqa: BLE001 — 单文件预读失败跳过，worker 内惰性兜底仍可读
                bad_reads += 1
                if isinstance(ledger, FileReadLedger):
                    ledger.record_failure(path, "read_failure")
                continue
            if data is None:
                bad_reads += 1
                if isinstance(ledger, FileReadLedger):
                    if ledger.failure_for(path) is None:
                        ledger.record_failure(path, "unavailable_context")
                continue
            # ★真实解压产出无论收不收进快照都计入预读总预算——被丢弃的大文件同样
            #   是真实解压工作，不能让「解压后丢弃」绕过 64MiB 总量闸。
            total += len(data)
            if len(data) > _MAX_PREREAD_BYTES:
                # 后缀属文本白名单但内容超大（如伪装成 *.key/*.map 的二进制）：不收进快照，避免随
                # pickle ×worker 数放大致 OOM；worker 惰性兜底仍可按需读到完整字节，正确性不受影响。
                bad_reads += 1
                logger.debug("snapshot 跳过超大预读文件（worker 惰性兜底）：%s（%d 字节）", path, len(data))
                continue
            if total > snapshot_total_cap:
                # 预读累计达总上限：停止预读，剩余文件落 worker 惰性兜底。防恶意样本用多个伪装大文件
                # 把快照（= worker 内存封顶公式输入）撑大反噬封顶。正确性不受影响（惰性仍可读）。
                logger.debug(
                    "snapshot 预读累计达总上限 %d 字节，剩余文件落 worker 惰性兜底", snapshot_total_cap
                )
                break
            files[path] = data
            if isinstance(ctx, ApkContext) and ctx._last_resource_decode_overhead:
                decode_overhead[path] = ctx._last_resource_decode_overhead
    finally:
        _other_extract_total_bytes.reset(extract_token)

    records = tuple(iter_dex_records(ctx))
    return SnapshotContext(
        package_name=getattr(ctx, "package_name", "") or "",
        application_label_record=getattr(ctx, "application_label_record", None),
        manifest_xml=getattr(ctx, "manifest_xml", "") or "",
        platform=getattr(ctx, "platform", "android"),
        config=ctx.config,
        apk_path=getattr(ctx, "apk_path", "") or "",
        extra_dex_paths=list(getattr(ctx, "extra_dex_paths", None) or []),
        jadx_cache_root=getattr(ctx, "jadx_cache_root", None),
        jadx_baseline_index=getattr(ctx, "jadx_baseline_index", None),
        permissions=list(ctx.permissions()),
        components=ctx.components(),
        # records 非 None 时 SnapshotContext 只由 records 派生 dex 字符串；不再额外物化一份等长 tuple。
        dex_strings=(),
        records=records,
        file_list=file_list,
        native_libs=list(ctx.native_libs()),
        certificates=list(ctx.certificates()),
        files=files,
        prefetch_decode_overhead=decode_overhead,
        bounded_capture_failures=capture_failures,
        read_failures=(
            ledger.failure_reasons if isinstance(ledger, FileReadLedger) else None
        ),
        dex_available=getattr(ctx, "dex_available", True),
        apk_validation_ok=getattr(ctx, "apk_validation_ok", True),
        manifest_anomaly=getattr(ctx, "manifest_anomaly", None),
        main_dex_report=getattr(ctx, "main_dex_report", None),
        extra_dex_report=getattr(ctx, "extra_dex_report", None),
        dex_decode_report=getattr(ctx, "dex_decode_report", None),
        sample_sha256=getattr(ctx, "sample_sha256", ""),
        parser_limits=getattr(ctx, "parser_limits", None),
        parser_execution=getattr(ctx, "parser_execution", None),
        declared_sizes=getattr(ctx, "declared_sizes", None),
        hiddenapi_relaxation=getattr(ctx, "hiddenapi_relaxation", None),
    )


if TYPE_CHECKING:
    from fxapk.core.app_label_table import LabelRecord
    from fxapk.core.context import AnalysisContext

    # 静态结构校验（pyright，运行期零成本）：SnapshotContext 必须**完整**实现 AnalysisContext
    # 协议——含数据字段。协议加字段而快照漏带时，类型检查关直接变红，而不是等分析器在并行
    # worker 里用 getattr 兜底静默拿到空值（extra_dex_paths 曾如此漏带：串行生效、并行失效）。
    # 运行期的同口径闸在 tests/test_parallel_analyzers.py::test_snapshot_satisfies_analysis_context_protocol。
    _PROTOCOL_CHECK: type[AnalysisContext] = SnapshotContext
