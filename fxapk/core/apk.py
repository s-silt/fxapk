"""androguard 驱动的 AnalysisContext 实现。

★ 接口契约：androguard 的 import 只允许出现在本文件与同目录的 ``_apk_*.py`` 私有模块。
分析器一律通过 AnalysisContext 协议访问数据，禁止直接依赖 androguard。

懒解析：DEX / 证书等昂贵操作按需触发并缓存。
"""

from __future__ import annotations

import hashlib
import io
import logging
import os as os
import struct
import subprocess
import sys
import zipfile
from collections.abc import Iterable, Iterator
from contextvars import ContextVar
from functools import cached_property
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO, cast

from fxapk.core import proctree as proctree, tools
from fxapk.core.dex_records import DecodeLimits, collect_dex_records
from fxapk.core.file_read import FileReadLedger
from fxapk.core.integrity import sha256_file
from fxapk.core.observations import DexStringRecord
from fxapk.core.models import (
    AnalysisConfig,
    CertInfo,
    Component,
    ComponentSet,
)
from fxapk.core._apk_manifest import (
    _PKG_RE as _PKG_RE,
    _looks_like_package as _looks_like_package,
    _parse_aapt_package as _parse_aapt_package,
    _AXML_TYPE as _AXML_TYPE,
    _RES_STRING_POOL as _RES_STRING_POOL,
    _RES_XML_START_ELEMENT as _RES_XML_START_ELEMENT,
    _UTF8_FLAG as _UTF8_FLAG,
    _read_axml_member as _read_axml_member,
    _axml_package_from_bytes as _axml_package_from_bytes,
    _decide_manifest_package as _decide_manifest_package,
    _NCNAME_RE as _NCNAME_RE,
    _uri_lxml_ok as _uri_lxml_ok,
    _sanitize_nsmap as _sanitize_nsmap,
    _install_axml_nsmap_shim as _install_axml_nsmap_shim,
    _StreamedAXMLAdapter as _StreamedAXMLAdapter,
    _manifest_stream_candidates as _manifest_stream_candidates,
)
from fxapk.core._apk_streaming import (
    ZipEntryTooLargeError as ZipEntryTooLargeError,
    _AnalyzerResourceBudget as _AnalyzerResourceBudget,
    _analyzer_file_read_scope as _analyzer_file_read_scope,
    _active_resource_budget as _active_resource_budget,
    _MemberReadCap as _MemberReadCap,
    _read_member_bounded as _read_member_bounded,
    _DecodingWork as _DecodingWork,
    _measure_other_decoding as _measure_other_decoding,
    _bounded_extract_file_based_on_header_info as _bounded_extract_file_based_on_header_info,
    _install_bounded_zip_extract_shim as _install_bounded_zip_extract_shim,
    ApkInputChangedError as ApkInputChangedError,
    _read_exact_fd as _read_exact_fd,
    _read_stream_exact_up_to as _read_stream_exact_up_to,
    _open_shared_readonly as _open_shared_readonly,
    _close_file_quietly as _close_file_quietly,
    _hash_pinned_stream_with_chunks as _hash_pinned_stream_with_chunks,
    _sha256_pinned_stream as _sha256_pinned_stream,
    _build_streaming_apk as _build_streaming_apk,
)
from fxapk.core._apk_dex import (
    _relax_hiddenapi_flags as _relax_hiddenapi_flags,
    hiddenapi_flags_snapshot as hiddenapi_flags_snapshot,
    hiddenapi_relax_report as hiddenapi_relax_report,
    _DetachedStringItem as _DetachedStringItem,
    _DetachedStringSeq as _DetachedStringSeq,
    _DetachedDexSource as _DetachedDexSource,
    _run_dex_string_deobf as _run_dex_string_deobf,
    _attach_deobf as _attach_deobf,
    _merge_deobf_records as _merge_deobf_records,
    _detach_dex_object as _detach_dex_object,
    _iter_dex_strings as _iter_dex_strings,
    _load_extra_dex as _load_extra_dex,
    build_extra_dex_report as build_extra_dex_report,
    _EAGERLY_DECOMPRESSED_RE as _EAGERLY_DECOMPRESSED_RE,
    _ANDROGUARD_DEX_NAME_RE as _ANDROGUARD_DEX_NAME_RE,
    _is_dex_entry_name as _is_dex_entry_name,
    _read_central_directory as _read_central_directory,
    _reject_if_dex_budget_exceeded as _reject_if_dex_budget_exceeded,
    _reject_if_zip_bomb as _reject_if_zip_bomb,
)
from fxapk.core._apk_split import (
    _SPLIT_PREFIX as _SPLIT_PREFIX,
    _ANDROID_NS as _ANDROID_NS,
    _split_input as _split_input,
    _anchored_split_dirs_supported as _anchored_split_dirs_supported,
    _open_split_directory as _open_split_directory,
    _split_payloads as _split_payloads,
    _verified_split_signer as _verified_split_signer,
    _require_unrotated_v3 as _require_unrotated_v3,
    _VerifiedSplit as _VerifiedSplit,
    _AXML_ABSENT as _AXML_ABSENT,
    _preflight_split_manifest as _preflight_split_manifest,
    _split_identity_attributes as _split_identity_attributes,
    _split_manifest as _split_manifest,
    _split_static_manifest as _split_static_manifest,
    _load_split_bundle as _load_split_bundle,
)

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from fxapk.core.app_label_table import LabelRecord
    from fxapk.core.snapshot import SnapshotContext


_ANDROGUARD_SILENCED = False

# ---------------------------------------------------------------------------
# 清单包名交叉校验（对抗“清单投毒”：构造 AndroidManifest 让 androguard 静默 mis-parse，
# 而 aapt / Android 运行时照常识别 → fxapk 拿到错的包名，动态抓包/脱壳打错目标）。
# ---------------------------------------------------------------------------
_AAPT_TIMEOUT = 30.0














def _silence_androguard_logging() -> None:
    """关闭 androguard 4.x 的 loguru 噪音（解析大 APK 会刷出上百 MB DEBUG）。

    androguard 用 loguru 而非 stdlib logging，stdlib 的 level 配置管不到它，故显式 disable。

    **启动提速**：本函数会 import loguru（拉起 loguru→asyncio ~114ms）；故**不在模块导入期
    调用**，而是延迟到真正 import androguard 之前（load_apk / _load_extra_dex 内）才调一次。
    这样 ``import fxapk.cli``（doctor/gui/--version/--help 等不分析的命令）不再白付 loguru。
    幂等：只在首次（androguard 用到前）执行 import+disable。loguru 缺失则跳过并记 debug。
    """
    global _ANDROGUARD_SILENCED
    if _ANDROGUARD_SILENCED:
        return
    try:
        from loguru import logger as _loguru_logger

        _loguru_logger.disable("androguard")
        _ANDROGUARD_SILENCED = True
    except Exception:
        logger.debug("禁用 androguard loguru 失败（忽略）", exc_info=True)


_HIDDENAPI_FLAGS_RELAXED = False
#: 本次进程里每一次放行事件。必须保留重复项：样本 B 使用了与样本 A 相同的未知 flag，
#: 仍是 B 自己的解析事实；若只存 set，再做集合差会把 B 的事件误删。
_HIDDENAPI_UNKNOWN_FLAG_EVENTS: list[str] = []














_AXML_NSMAP_PATCHED = False




class ApkParseError(RuntimeError):
    """APK 无法解析（损坏 / 非 APK）。fail fast 用。"""

    def __init__(
        self,
        *args: object,
        parser_receipt: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(*args)
        self.parser_receipt = dict(parser_receipt) if parser_receipt is not None else None


def _parser_not_enforced_receipt(*, status: str, reason: str) -> dict[str, Any]:
    receipt = {
        "schema_version": 1,
        "status": status,
        "parser_isolation": "not_enforced",
        "policy": None,
        "backend": "in_process",
        "platform": sys.platform,
        "memory_limit_scope": "not_applicable",
        "memory_limit_enforced": False,
        "ownership_complete": False,
        "termination_complete": False,
        "forced_tree_kill": False,
        "tree_cleanup_complete": False,
        "reason": reason,
    }
    if status == "failed":
        receipt["blocked_claims"] = ["parser_derived_observations"]
    return receipt


#: read_file 缓存的单文件上限：超过此值的文件（大 .so / 大资源）读到后不进 _read_cache，
#: 避免巨型二进制随分析常驻内存（缓存本意是让多个分析器重复读小文本资源命中，大文件重复读
#: 罕见，收益远不抵内存代价）。与 snapshot.py 的 _MAX_PREREAD_BYTES（预读进快照的单文件上限）
#: 同口径 32MB：两处都在挡"病态超大单文件把内存撑爆"，取相同阈值保持一致。正确性不受影响——
#: 未缓存只是每次重读，read_file 返回的字节完全一致。
_MAX_READ_CACHE_BYTES = 32 * 1024 * 1024

#: 单文件解压后大小硬上限：防 zip 炸弹（zip 条目声明的解压后体积可与压缩体积严重不成比例，
#: 恶意构造的样本可让单个条目声明解压到几 GB 甚至更大，真正读取时才会真正解压——"读"这个
#: 动作本身就会把分析机内存打爆）。与 _MAX_READ_CACHE_BYTES（是否缓存的软阈值）不同，这是
#: "允不允许读"的硬性红线，须远大于任何合法单文件（正常 APK 内最大的 .so/资源文件通常在几十
#: 到一两百 MB 量级），故取 500MB：既能拦住典型 zip 炸弹，又不误伤合法大文件。
_MAX_DECOMPRESSED_FILE_BYTES = 500 * 1024 * 1024

#: AndroidManifest.xml 兜底直读的独立上限：合法清单通常 <1MB，16MB 已极宽；
#: 不沿用 500MB 通用上限——兜底路径只做包名/AXML 解析，不值得为它分配大缓冲。
_MAX_MANIFEST_XML_BYTES = 16 * 1024 * 1024

#: 单实例生命周期内 _read_cache 累计缓存总量上限：防"许多个体各自都在
#: _MAX_READ_CACHE_BYTES 以下"的文件累加撑爆内存——zip 炸弹的另一变体，不是单文件超大，
#: 是数量多（如几千个刚好卡在 32MB 以下的伪装文本资源）。单文件上限挡不住这种累加。与
#: snapshot.py 的 _MAX_SNAPSHOT_TOTAL_BYTES（64MB，那是"预读进快照"场景）同思路，这里
#: 覆盖主路径；256MB 远超正常样本全部文本资源实测量级（snapshot.py 注释：实测整包文本
#: ~8MB），只挡病态累加，不误伤真实场景。
_MAX_TOTAL_CACHE_BYTES = 256 * 1024 * 1024

#: 有界解压时每次从 zip 读取压缩输入的块大小：压缩输入分块流式喂 decompressobj，不再一次性
#: 按（可伪造的）compressed_size 物化——伪造巨大 compressed_size 此前可逼出 ≤ 整个 APK 体积的
#: 一份额外拷贝。1MiB 兼顾吞吐与瞬时内存。
_INFLATE_CHUNK_BYTES = 1024 * 1024




_ZIP_EXTRACT_PATCHED = False

#: DEX 实际解压累计器（Level 2.5）：每次 ``load_apk`` 建立独立作用域，兼容并发/嵌套调用；
#: ``None`` 表示当前调用不在 fxapk 的 APK 加载生命周期内，不启用跨条目聚合。
_dex_extract_total_bytes: ContextVar[int | None] = ContextVar(
    "dex_extract_total_bytes", default=None
)

#: 非 DEX 条目实际解压累计器（跨条目聚合）：classes*.dex 之外的所有条目按真实解压
#: 产出计入同一预算。中央目录声明可低报骗过 Level 1——「每条不超单文件上限、条目数
#: 无上限」的聚合炸弹只有按实际产出累计才能约束。读取作用域（build_snapshot 预读、
#: SnapshotContext 惰性读）各自 set(0) 建立独立预算；None=不在受控作用域内，不聚合。
_other_extract_total_bytes: ContextVar[int | None] = ContextVar(
    "other_extract_total_bytes", default=None
)

#: 非 DEX 实际解压总量上限：与 DEX 聚合上限同量级。触顶按 ZipEntryTooLargeError 拒绝；
#: 被丢弃的解压产出（含触发 ZipEntryTooLargeError 的 cap+1 字节）同样计入。
_OTHER_TOTAL_LIMIT_BYTES = 1024 * 1024 * 1024




_ANALYZER_RESOURCE_BUDGET: ContextVar[_AnalyzerResourceBudget | None] = ContextVar(
    "analyzer_resource_budget", default=None,
)








_MEMBER_READ_CAP: ContextVar[_MemberReadCap | None] = ContextVar("member_read_cap", default=None)












_BLOATED_MANIFEST_STREAM_THRESHOLD = 2 * 1024 * 1024
_PINNED_CHUNK_BYTES = 256 * 1024




































class ApkContext:
    """AnalysisContext 的真实实现，由 androguard 驱动。

    通过 load_apk() 构造，不要直接实例化。
    """

    platform: str = "android"  # 包平台

    def __init__(
        self,
        apk: Any,  # androguard.core.apk.APK；动态访问其方法，故标 Any
        dex_objs: list[Any],
        config: AnalysisConfig,
        *,
        apk_path: str = "",
        extra_dex_objs: list[Any] | None = None,
        extra_dex_paths: list[str] | None = None,
        dex_available: bool = True,
        apk_validation_ok: bool = True,
        extra_dex_report: dict[str, object] | None = None,
        main_dex_report: dict[str, object] | None = None,
        sample_sha256: str = "",
        hiddenapi_flags_baseline: int | None = None,
        jadx_cache_root: str | None = None,
        jadx_baseline_index: str | None = None,
        parser_execution: dict[str, Any] | None = None,
        central_directory_sizes: dict[str, int] | None = None,
    ) -> None:
        # apk: androguard.core.apk.APK；dex_objs: list[DEX]
        self._apk: Any = apk
        self._dex_objs = dex_objs
        self.file_read_ledger = FileReadLedger()
        # _read_cache 累计已缓存字节数（防病态多文件累加撑爆内存，见 _MAX_TOTAL_CACHE_BYTES）。
        self._cached_bytes = 0
        self._serial_resource_bytes = 0
        # Usual cached bytes carry exactly their length in decode cost. Store
        # only exceptions (failed reads or extra work before a fallback).
        self._read_cache_receipts: dict[str, tuple[int, str | None]] = {}
        self._last_resource_decode_overhead = 0
        # extra_dex_objs: 脱壳 dump 出来、外部传入的额外 DEX（androguard DEX 实例）。
        # 其字符串并入 dex_strings() 产出，使脱壳后的隐藏端点/SDK 也能被静态分析命中。
        self._extra_dex_objs = list(extra_dex_objs or [])
        # extra_dex_paths: 上述额外 DEX 的**原始文件路径**（androguard 只吃字节流、不保留路径）。
        # jadx 增强器需要文件路径把这些 dump DEX 一并喂进反编译——否则加固样本只反编译出壳桩、
        # 真实代码只以字符串池形式可见。注意与 _extra_dex_objs 的区别：这里存路径（含 androguard
        # 解析失败、但 jadx 更宽容的解析器可能仍能反编译的那些），供 jadx 自行取用。
        self.extra_dex_paths: list[str] = list(extra_dex_paths or [])
        # jadx 持久索引 cache root（opt-in：None=不启用；jadx 增强器 getattr 兼容读取）。
        self.jadx_cache_root: str | None = jadx_cache_root
        # 调用方断言为官方参照的 jadx 索引 key（opt-in，须同时启用 cache root）。
        self.jadx_baseline_index: str | None = jadx_baseline_index
        self.config = config
        # apk_path: APK 原始文件绝对路径（jadx/unpack 等增强器需要；无则空串，增强器应优雅跳过）。
        self.apk_path = apk_path
        self.sample_sha256 = sample_sha256
        # 供 pipeline 写入 Report.meta，使"加固导致 DEX 不可见 / 合法性校验异常"
        # 这类降级在报告里显式可见，而非静默当成"扫描完毕无命中"。
        self.dex_available = dex_available
        self.apk_validation_ok = apk_validation_ok
        # 额外 DEX 的加载账目（requested/loaded/failed + 失败样例）。脱壳产物成批不兼容
        # 是常态，"请求了几个"与"真解析成功几个"必须分开呈现，否则报告会把"没看见"
        # 说成"看过了没有"。pipeline 写进 meta.extra_dex_visibility。
        self.extra_dex_report: dict[str, object] = dict(extra_dex_report or {})
        self.main_dex_report = dict(main_dex_report or {})
        self.dex_decode_report: dict = {}
        # 本样本加载**前**已放行的 hidden-api flag 取值。放行记录攒在进程级集合里，而 batch
        # 单进程顺序跑多个样本，不减这条基线就会把上一个样本的账写进这一份报告（见
        # hiddenapi_relax_report 的 since 参数）。缺省 0：单样本路径本就无前账。
        self.hiddenapi_flags_baseline: int = hiddenapi_flags_baseline or 0
        self.parser_execution = dict(parser_execution or {})
        # load 前置闸已读过的中央目录声明大小：直接作 _declared_sizes 缓存，不再重开 zip。
        # None（未提供/前置扫描打不开）→ 保持惰性构建原行为。
        if central_directory_sizes is not None:
            self.__dict__["_declared_sizes"] = central_directory_sizes

    # ---- 标量属性 -------------------------------------------------------

    @cached_property
    def _andro_package(self) -> str:
        """androguard 直接解析出的原始包名（未交叉校验）。"""
        try:
            return self._apk.get_package() or ""
        except Exception:  # noqa: BLE001 - 协议要求始终返回值
            logger.exception("get_package 失败")
            return ""

    @cached_property
    def _aapt_package(self) -> str | None:
        """用 aapt/aapt2 拿“第二意见”包名（与 Android 运行时一致）；aapt 不可用 → None（不改判）。"""
        exe = tools.aapt_path()
        if not exe or not self.apk_path:
            return None
        try:
            proc = subprocess.run(
                [exe, "dump", "badging", self.apk_path],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=_AAPT_TIMEOUT,
                check=False,
            )
        except Exception:  # noqa: BLE001 - 第二意见拿不到不影响主流程
            logger.debug("aapt dump badging 失败（忽略，无第二意见）", exc_info=True)
            return None
        return _parse_aapt_package(proc.stdout or "")

    @cached_property
    def _axml_package(self) -> str:
        """AXML 字符串池容错直读的 package（不经 androguard，兜底清单投毒）；读不到 → ""。"""
        declared = self._declared_sizes.get("AndroidManifest.xml")
        pinned_getter = getattr(self._apk, "get_pinned_stream", None)
        pinned = cast(BinaryIO | None, pinned_getter() if callable(pinned_getter) else None)
        span_verifier = getattr(self._apk, "_verify_member_span_on_fh", None)

        if declared is not None and declared > _BLOATED_MANIFEST_STREAM_THRESHOLD:
            from fxapk.core.axml_stream import (
                ZipMemberStream,
                ZipSliceStream,
                parse_axml_manifest_identity,
            )

            if pinned is not None:
                prev_pos = pinned.tell()
                try:
                    if callable(span_verifier):
                        span_verifier("AndroidManifest.xml")
                    try:
                        with zipfile.ZipFile(pinned, "r") as zf:
                            info = zf.getinfo("AndroidManifest.xml")
                            pkg, _split = parse_axml_manifest_identity(
                                lambda: ZipMemberStream(zf, info),
                                expected_uncomp_size=None,
                            )
                        if callable(span_verifier):
                            span_verifier("AndroidManifest.xml")
                        return pkg if _looks_like_package(pkg) else ""
                    except ApkInputChangedError:
                        raise
                    except Exception as exc:  # noqa: BLE001 - fall back to pinned local-header slice
                        logger.debug("Pinned ZipFile AXML package fallback: %s", type(exc).__name__)
                    zip_obj = getattr(self._apk, "zip", None)
                    cd_map = getattr(getattr(zip_obj, "central_directory", None), "entries", None)
                    lh_map = getattr(zip_obj, "local_headers", None)
                    cd_e = cd_map.get("AndroidManifest.xml") if isinstance(cd_map, dict) else None
                    lh_e = lh_map.get("AndroidManifest.xml") if isinstance(lh_map, dict) else None
                    if cd_e is None or lh_e is None:
                        return ""
                    pinned.seek(0, io.SEEK_END)
                    total_len = pinned.tell()
                    if callable(span_verifier):
                        span_verifier("AndroidManifest.xml")
                    candidates = _manifest_stream_candidates(pinned, cd_e, lh_e, total_len)
                    if not candidates:
                        return ""
                    from fxapk.core.axml_stream import AxmlStreamError, ManifestSizeExceededError

                    for data_off, slice_len, cand_method in candidates:
                        try:
                            pkg, _split = parse_axml_manifest_identity(
                                lambda off=data_off, length=slice_len, m=cand_method: ZipSliceStream.from_file_slice(
                                    pinned,
                                    off,
                                    length,
                                    m,
                                    expected_uncomp_size=None,
                                    verify_integrity=False,
                                ),
                                expected_uncomp_size=None,
                            )
                            if callable(span_verifier):
                                span_verifier("AndroidManifest.xml")
                            return pkg if _looks_like_package(pkg) else ""
                        except (ApkInputChangedError, ManifestSizeExceededError):
                            raise
                        except AxmlStreamError as exc:
                            logger.debug(
                                "Pinned _axml_package candidate method=%d failed (%s)",
                                cand_method,
                                exc.reason_code,
                            )
                    return ""
                except ApkInputChangedError:
                    logger.warning("_axml_package 拒绝（APK 在加载后被原地修改）")
                    self.file_read_ledger.request("AndroidManifest.xml")
                    self.file_read_ledger.record_failure("AndroidManifest.xml", "parser_input_changed")
                    return ""
                except Exception:  # noqa: BLE001 - 读不到就放弃兜底，绝不重开未绑定路径
                    logger.debug("流式 AXML 兜底读包名失败（忽略）", exc_info=True)
                    return ""
                finally:
                    pinned.seek(prev_pos)

            raw_getter = getattr(self._apk, "get_raw", None)
            if callable(raw_getter):
                try:
                    raw_apk = raw_getter()
                    if isinstance(raw_apk, (bytes, bytearray)) and raw_apk:
                        with zipfile.ZipFile(io.BytesIO(raw_apk), "r") as zf:
                            info = zf.getinfo("AndroidManifest.xml")
                            pkg, _split = parse_axml_manifest_identity(
                                lambda: ZipMemberStream(zf, info),
                                expected_uncomp_size=None,
                            )
                            return pkg if _looks_like_package(pkg) else ""
                except ApkInputChangedError:
                    self.file_read_ledger.request("AndroidManifest.xml")
                    self.file_read_ledger.record_failure("AndroidManifest.xml", "parser_input_changed")
                    return ""
                except Exception:  # noqa: BLE001 - 读不到就放弃兜底
                    logger.debug("内存流式 AXML 兜底读包名失败（忽略）", exc_info=True)
                    return ""
            if self.apk_path:
                try:
                    with zipfile.ZipFile(self.apk_path) as zf:
                        info = zf.getinfo("AndroidManifest.xml")
                        pkg, _split = parse_axml_manifest_identity(
                            lambda: ZipMemberStream(zf, info),
                            expected_uncomp_size=None,
                        )
                        return pkg if _looks_like_package(pkg) else ""
                except Exception:  # noqa: BLE001 - 读不到就放弃兜底
                    logger.debug("流式 AXML 兜底读包名失败（忽略）", exc_info=True)
            return ""
        raw: bytes | bytearray = b""
        try:
            raw = self._apk.get_file("AndroidManifest.xml") or b""
        except ApkInputChangedError:
            logger.warning("_axml_package 拒绝（APK 在加载后被原地修改）")
            self.file_read_ledger.request("AndroidManifest.xml")
            self.file_read_ledger.record_failure("AndroidManifest.xml", "parser_input_changed")
            return ""
        except Exception:  # noqa: BLE001 - 拿不到原始字节则仅在无绑定句柄时退回 apk_path
            raw = b""
        if not raw and pinned is None and self.apk_path:
            try:
                with zipfile.ZipFile(self.apk_path) as zf:
                    raw = _read_axml_member(zf)
            except Exception:  # noqa: BLE001 - 读不到就放弃兜底
                logger.debug("读取 AndroidManifest.xml 原始字节失败（忽略）", exc_info=True)
                raw = b""
        return _axml_package_from_bytes(raw) if raw else ""

    @cached_property
    def _pkg_decision(self) -> tuple[str, str | None]:
        andro = self._andro_package
        aapt = self._aapt_package
        valid = self.apk_validation_ok
        # Match the final fallback in _decide_manifest_package, including whitespace.
        needs_axml = (
            valid and not (aapt or "").strip() and not _looks_like_package((andro or "").strip())
        )
        return _decide_manifest_package(
            andro, aapt, valid, axml=self._axml_package if needs_axml else "",
        )

    @property
    def package_name(self) -> str:
        """权威包名（androguard × aapt 交叉校验后的值）——治清单投毒导致的错包名。"""
        return self._pkg_decision[0]

    @cached_property
    def manifest_anomaly(self) -> str | None:
        """清单解析异常描述（包名交叉校验不一致 / androguard 畸形）；正常 → None，供 manifest 分析器发 Finding。"""
        return self._pkg_decision[1]

    @cached_property
    def application_label_record(self) -> LabelRecord | None:
        """Metadata-only Android label lookup for the standard report.

        Read only the selected string from the original resource table; never
        introduce the general ARSC/UI scan into the in-process default path.
        """
        from fxapk.core.app_label_table import TABLE_CAP, direct_application_labels, label_declaration
        from fxapk.core.appframework import _StaticMemberInventory, _bound_static_directory

        try:
            if not self.apk_validation_ok or self.manifest_anomaly:
                return None
            package = self.package_name
            root = self._apk.get_android_manifest_xml()
            if root is None or not package or root.get("package") != package:
                return None
            applications = root.findall("application")
            if len(applications) != 1:
                return None
            label = applications[0].get("{http://schemas.android.com/apk/res/android}label", "")
            decl = label_declaration(label)
            if not decl:
                return None
            # APK retains a pinned stream or raw byte view from this acquisition.
            # Never reopen an unpinned source path or choose a rival ZIP entry.
            pinned_getter = getattr(self._apk, "get_pinned_stream", None)
            pinned = cast(BinaryIO | None, pinned_getter() if callable(pinned_getter) else None)
            if pinned is not None:
                from fxapk.core.appframework import _STATIC_DIRECTORY_LIMITS
                from fxapk.core.evidence_archive import ArchiveError, _directory_budget

                span_verifier = getattr(self._apk, "_verify_member_span_on_fh", None)
                prev_pos = pinned.tell()
                try:
                    pinned.seek(0, io.SEEK_END)
                    total_size = pinned.tell()
                    _directory_budget(pinned, total_size, _STATIC_DIRECTORY_LIMITS)
                    tail_len = min(total_size, 65557)
                    pinned.seek(total_size - tail_len)
                    tail_bytes = pinned.read(tail_len)
                    end = tail_bytes.rfind(b"PK\x05\x06")
                    if end >= 20 and tail_bytes[end - 20 : end - 16] == b"PK\x06\x07":
                        count, size, offset = struct.unpack_from("<HII", tail_bytes, end + 10)
                        if count != 65535 and size != 0xFFFFFFFF and offset != 0xFFFFFFFF:
                            raise ArchiveError("archive_directory_invalid")
                    if callable(span_verifier):
                        span_verifier("AndroidManifest.xml")
                    with zipfile.ZipFile(pinned) as archive:
                        inventory = _StaticMemberInventory(archive)
                        manifest = inventory.entries.get("AndroidManifest.xml")
                        if manifest is None:
                            return None
                        with archive.open(manifest):
                            pass  # Validate local header too, without another manifest decode.
                        if callable(span_verifier):
                            span_verifier("AndroidManifest.xml")
                        if not decl.startswith("@"):
                            return {"declaration": decl, "labels": {"manifest": decl}}
                        if callable(span_verifier):
                            span_verifier("resources.arsc")
                        budget = _active_resource_budget("resources.arsc") or _AnalyzerResourceBudget()
                        remaining = _OTHER_TOTAL_LIMIT_BYTES - max(budget.logical_bytes, budget.decode_bytes)
                        if remaining <= 0:
                            return None
                        data, _ = inventory.read(archive, {"resources.arsc": min(remaining, TABLE_CAP)})["resources.arsc"]
                        if callable(span_verifier):
                            span_verifier("resources.arsc")
                        if data is None or not budget.admit(data, len(data)):
                            return None
                finally:
                    pinned.seek(prev_pos)
            else:
                raw = self._apk.get_raw()
                if not isinstance(raw, bytes):
                    return None
                with io.BytesIO(raw) as stream:
                    _bound_static_directory(stream, raw)
                    with zipfile.ZipFile(stream) as archive:
                        inventory = _StaticMemberInventory(archive)
                        manifest = inventory.entries.get("AndroidManifest.xml")
                        if manifest is None:
                            return None
                        with archive.open(manifest):
                            pass  # Validate local header too, without another manifest decode.
                        if not decl.startswith("@"):
                            return {"declaration": decl, "labels": {"manifest": decl}}
                        budget = _active_resource_budget("resources.arsc") or _AnalyzerResourceBudget()
                        remaining = _OTHER_TOTAL_LIMIT_BYTES - max(budget.logical_bytes, budget.decode_bytes)
                        if remaining <= 0:
                            return None
                        data, _ = inventory.read(archive, {"resources.arsc": min(remaining, TABLE_CAP)})["resources.arsc"]
                        if data is None or not budget.admit(data, len(data)):
                            return None
            labels = direct_application_labels(data, decl, package)
            return {"declaration": decl, "labels": labels} if labels else None
        except Exception:  # noqa: BLE001 - optional bounded metadata, never log specimen text
            logger.debug("Native application label unavailable")
            return None

    @cached_property
    def manifest_xml(self) -> str:
        """解码后的 AndroidManifest.xml 文本。"""
        try:
            axml = self._apk.get_android_manifest_axml()
            raw = axml.get_xml()
            if isinstance(raw, bytes):
                return raw.decode("utf-8", errors="replace")
            return str(raw)
        except Exception:  # noqa: BLE001
            logger.exception("解码 AndroidManifest.xml 失败")
            return ""

    # ---- 协议方法 -------------------------------------------------------

    def permissions(self) -> list[str]:
        try:
            return list(self._apk.get_permissions() or [])
        except Exception:
            logger.exception("get_permissions 失败")
            return []

    def components(self) -> ComponentSet:
        return self._components

    @cached_property
    def _components(self) -> ComponentSet:
        return ComponentSet(
            activities=self._collect_components("activity", self._apk.get_activities),
            services=self._collect_components("service", self._apk.get_services),
            receivers=self._collect_components("receiver", self._apk.get_receivers),
            providers=self._collect_components("provider", self._apk.get_providers),
        )

    def _collect_components(self, kind: str, getter) -> list[Component]:
        out: list[Component] = []
        try:
            names = getter() or []
        except Exception:
            logger.exception("枚举组件失败：kind=%s", kind)
            return out
        # androguard 4.1 的 find_tags_from_xml 用 set 收集节点，同一份 manifest 每次调用返回的组件顺序都可能不同。
        # https://github.com/androguard/androguard/pull/1053
        for name in sorted(names, key=str):
            out.append(Component(name=name, exported=self._is_exported(kind, name), kind=kind))
        return out

    def _is_exported(self, kind: str, name: str) -> bool:
        """组件是否导出（含 intent-filter 隐式导出）。无法判定时返回 False。

        androguard 4.x 已无 get_element，且 exported 的隐式导出语义需自行判定，
        故统一从 manifest XML 解析（见 _exported_map），版本无关。
        """
        m = self._exported_map
        if name in m:
            return m[name]
        resolved = _resolve_name(name, self.package_name or "")
        return m.get(resolved, False)

    @cached_property
    def _exported_map(self) -> dict[str, bool]:
        """构造 {组件名: exported}（FQN 与原始名双键）。

        直接用 androguard 已从二进制 AXML 解析好的 manifest 树（lxml Element），
        不再用 stdlib 解析字符串：AXML 结构上不含 DTD/外部实体，无 XXE 面，
        且省去再解析一次。androguard 4.x 已无 get_element，故自行判定 exported。

        判定规则：显式 android:exported 优先；未声明时，含 <intent-filter> 视为
        （潜在）导出——对调证更安全：不漏报可被外部触发的攻击面。
        """
        mapping: dict[str, bool] = {}
        try:
            root = self._apk.get_android_manifest_xml()
        except Exception:
            logger.exception("获取 manifest 解析树失败，exported 判定降级为全 False")
            return mapping
        if root is None:
            return mapping

        ns = "{http://schemas.android.com/apk/res/android}"
        try:
            pkg = root.get("package") or self.package_name or ""
            app = root.find("application")
        except Exception:
            logger.exception("遍历 manifest 树失败")
            return mapping
        if app is None:
            return mapping

        for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for el in app.findall(tag):
                try:
                    name = el.get(ns + "name") or el.get("name")
                    if not name:
                        continue
                    exported_attr = el.get(ns + "exported")
                    if exported_attr is None:
                        exported_attr = el.get("exported")
                    if exported_attr is not None:
                        exported = str(exported_attr).strip().lower() == "true"
                    else:
                        exported = el.find("intent-filter") is not None
                    mapping[_resolve_name(name, pkg)] = exported
                    mapping[name] = exported  # 兼容以相对名查询
                except Exception:
                    logger.exception("解析单个组件 exported 失败，跳过：tag=%s", tag)
        return mapping

    def dex_strings(self) -> Iterator[str]:
        """产出全部 DEX 字符串池（主 DEX + 外部脱壳 DEX）。

        逐个 DEX 取，单个失败不影响其余。外部 extra dex（脱壳 dump）紧随主 DEX 产出。
        首次访问解码并缓存为 tuple（见 _dex_strings_tuple）；多个分析器重复遍历时直接
        命中缓存，避免对同一 DEX 反复做 mutf8 解码。迭代顺序/内容与逐 DEX 直出完全一致。
        """
        return iter(self._dex_strings_tuple)

    @cached_property
    def _dex_strings_tuple(self) -> tuple[str, ...]:
        """全部 DEX 字符串的不可变快照：主 DEX 在前、extra 脱壳 DEX 在后。

        一次性解码并缓存，使 dex_strings() 的重复遍历（6+ 个分析器）只解码一次。
        顺序与 _dex_objs → _extra_dex_objs 逐 DEX 产出严格一致。
        """
        return tuple(record.value for record in self._dex_records_tuple)

    def dex_string_records(self) -> Iterator[DexStringRecord]:
        return iter(self._dex_records_tuple)

    @cached_property
    def _dex_records_tuple(self) -> tuple[DexStringRecord, ...]:
        from fxapk.core.dex_string_deobf import merge_deobf_stats

        sources = []
        deobf_records: list[DexStringRecord] = []
        deobf_stats: dict[str, Any] = {}
        for kind, objects in (("main", self._dex_objs), ("extra", self._extra_dex_objs)):
            for index, dex in enumerate(objects):
                origin = getattr(dex, "_fxapk_provenance", None)
                provenance = dict(origin) if isinstance(origin, dict) else {
                    "source_kind": kind, "member_status": "unknown",
                    "context_ordinal": index,
                }
                provenance["extractor"] = "androguard-string-data-v1"
                sources.append((dex, provenance))
                extra_recs = getattr(dex, "_fxapk_deobf_records", ())
                if extra_recs:
                    deobf_records.extend(extra_recs)
                stats = getattr(dex, "_fxapk_deobf_stats", None)
                if isinstance(stats, dict):
                    merge_deobf_stats(deobf_stats, stats)
        limits = DecodeLimits()
        records, decode_report = collect_dex_records(sources, limits)
        records, self.dex_decode_report = _merge_deobf_records(
            records,
            decode_report,
            deobf_records,
            limits,
            stats=deobf_stats,
        )
        return records

    def list_files(self) -> list[str]:
        try:
            return list(self._apk.get_files() or [])
        except Exception:
            logger.exception("get_files 失败")
            return []

    @cached_property
    def _read_cache(self) -> dict[str, bytes | None]:
        """read_file 的按需字节缓存：path -> bytes|None（None 也缓存，避免重复未命中查询）。

        bytes 不可变，缓存返回值语义不变；多个分析器对同一文本资源的重复读取直接命中。
        """
        return {}

    @cached_property
    def _declared_sizes(self) -> dict[str, int]:
        """zip 中央目录里每个条目「声明的解压后大小」（不解压，纯元数据读取，代价小）。

        供 read_file 读取前拦截 zip 炸弹用。androguard 的 ``self._apk.zip`` 是未文档化的内部
        实现（可能是标准库 zipfile 或 androguard 自研 ZipEntry，视内部路径而定），不直接依赖它
        ——改用标准库单独对 apk_path 开一次只读句柄，接口稳定。只在有 apk_path 时可用；打不开 /
        无 apk_path 时返回空 dict（查不到视为「无法判断」，read_file 照原逻辑放行，不误伤）。
        load 路径由构造参数 ``central_directory_sizes`` 预置（复用前置闸那次 infolist）。
        """
        if not self.apk_path:
            return {}
        try:
            with zipfile.ZipFile(self.apk_path) as zf:
                return {info.filename: info.file_size for info in zf.infolist()}
        except Exception:
            logger.debug("[apk] 声明大小映射构建失败，跳过 zip 炸弹前置校验", exc_info=True)
            return {}

    def declared_size(self, path: str) -> int | None:
        """zip 声明的解压后大小（读中央目录元数据、不解压）；无 apk_path/查不到 → None。

        供分析器（如 native_fingerprint）在 read_file 前拦截超大 .so——read_file 自身的 500MB
        上限远高于单分析器的按需阈值，故须让调用方拿到声明大小自行卡更严的门。
        """
        return self._declared_sizes.get(path)

    def original_declared_size(self, path: str) -> int | None:
        """Opt-in BoundedReadContext: the central-directory declaration (same as declared_size)."""
        return self._declared_sizes.get(path)

    def read_file_bounded(self, path: str, max_bytes: int) -> tuple[bytes | None, str | None]:
        """Opt-in BoundedReadContext: read_file with the decode capped at ``max_bytes``."""
        cache = self._read_cache
        known = cache.get(path)
        receipt_work = self._read_cache_receipts.get(path, (0, None))[0]
        extra = receipt_work if known is not None else 0
        failed_work = receipt_work if path in cache and known is None else 0
        return _read_member_bounded(
            self, path, max_bytes, self._declared_sizes.get(path), known, extra,
            failed_work=failed_work,
        )

    def read_file(self, path: str) -> bytes | None:
        ledger = self.file_read_ledger
        ledger.request(path)
        cache = self._read_cache
        budget = _active_resource_budget(path)
        if budget is not None and budget.exhausted:
            ledger.record_failure(path, "decompression_budget")
            return None
        if path in cache:
            cached = cache[path]
            extra, failure = self._read_cache_receipts.get(path, (0, None))
            decode_cost = extra + (0 if cached is None else len(cached))
            if budget is not None and not budget.admit(cached, decode_cost):
                ledger.record_failure(path, "decompression_budget")
                return None
            self._last_resource_decode_overhead = extra
            if cached is None:
                ledger.record_failure(path, failure or "unavailable_context")
            return cached
        declared = self._declared_sizes.get(path)
        if declared is not None and declared > _MAX_DECOMPRESSED_FILE_BYTES:
            logger.warning(
                "read_file 跳过（声明解压后 %d 字节超过 %d 上限，疑 zip 炸弹）：%s",
                declared,
                _MAX_DECOMPRESSED_FILE_BYTES,
                path,
            )
            ledger.record_failure(path, "declared_limit")
            cache[path] = None
            self._read_cache_receipts[path] = (0, "declared_limit")
            return None
        outer = _other_extract_total_bytes.get()
        # Snapshot materialization has its own actual-work limit. Neither it
        # nor earlier analyzers contributes to the active analyzer allowance.
        start = (budget.decode_bytes if budget is not None
                 else max(outer or 0, self._serial_resource_bytes))
        if start >= _OTHER_TOTAL_LIMIT_BYTES and not _is_dex_entry_name(path):
            ledger.record_failure(path, "decompression_budget")
            return None
        failure = None
        with _measure_other_decoding(start) as work:
            try:
                data = self._apk.get_file(path)
            except ZipEntryTooLargeError as exc:
                logger.warning(
                    "read_file 跳过（实际解压产出超 %d 字节上限，疑 zip 炸弹）：%s",
                    exc.limit,
                    path,
                )
                failure = (
                    "member_cap" if exc.member_cap
                    else "decompression_budget" if exc.resource_budget
                    else "actual_decompression_limit"
                )
                data = None
            except ApkInputChangedError:
                logger.warning("read_file 拒绝（APK 在加载后被原地修改）：%s", path)
                failure = "parser_input_changed"
                data = None
            except Exception:
                # androguard 对缺失文件抛 FileNotPresent；视为正常缺失但仍记录
                logger.debug("read_file 未命中：%s", path, exc_info=True)
                failure = "read_failure"
                data = None
        if budget is None:
            self._serial_resource_bytes += work.bytes_used
            if outer is not None:
                _other_extract_total_bytes.set(outer + work.bytes_used)
        elif not budget.admit(data, work.bytes_used, denied=failure == "decompression_budget"):
            failure = "decompression_budget"
        if failure == "decompression_budget":
            # This resource can still be readable in another analyzer's scope.
            ledger.record_failure(path, failure)
            return None
        if failure == "member_cap":
            # Caller-local cap: no ledger entry, no cached None.
            return None
        if failure == "parser_input_changed":
            ledger.record_failure(path, "parser_input_changed")
            return None
        extra = max(0, work.bytes_used - (0 if data is None else len(data)))
        self._last_resource_decode_overhead = extra
        # 超大文件（大 .so / 大资源）不进缓存，避免常驻内存。None（未命中）仍缓存以避免重复
        # 未命中查询；小文件照常缓存供多分析器重复读命中。未缓存的文件（无论何种原因）仍
        # 返回完整字节，只是每次重读——不缓存只影响性能，不影响正确性。
        if data is None:
            reason = failure or "unavailable_context"
            ledger.record_failure(path, reason)
            cache[path] = data
            self._read_cache_receipts[path] = (extra, reason)
        elif len(data) > _MAX_READ_CACHE_BYTES:
            logger.debug(
                "read_file 跳过缓存（超 %d 字节，避免常驻内存）：%s（%d 字节）",
                _MAX_READ_CACHE_BYTES,
                path,
                len(data),
            )
        elif self._cached_bytes + len(data) > _MAX_TOTAL_CACHE_BYTES:
            # 单文件不大，但累计缓存量将超总量上限——防"许多个体都在阈值以下"的病态累加。
            logger.debug(
                "read_file 跳过缓存（累计缓存量将超总量上限 %d 字节）：%s（%d 字节，当前已缓存 %d 字节）",
                _MAX_TOTAL_CACHE_BYTES,
                path,
                len(data),
                self._cached_bytes,
            )
        else:
            cache[path] = data
            self._cached_bytes += len(data)
            if extra:
                self._read_cache_receipts[path] = (extra, None)
        return data

    def native_libs(self) -> list[str]:
        """APK 内所有 .so 路径（含 lib/<abi>/ 下）。"""
        return [f for f in self.list_files() if f.endswith(".so")]

    def certificates(self) -> list[CertInfo]:
        return self._certificates

    @cached_property
    def _certificates(self) -> list[CertInfo]:
        out: list[CertInfo] = []
        try:
            certs = self._apk.get_certificates() or []
            schemes = self._signature_schemes()
        except ApkInputChangedError:
            logger.warning("get_certificates 拒绝（APK 在加载后被原地修改）")
            self.file_read_ledger.request("<apk_signature>")
            self.file_read_ledger.record_failure("<apk_signature>", "parser_input_changed")
            return out
        except Exception:
            logger.exception("get_certificates 失败")
            return out

        for cert in certs:
            try:
                out.append(self._to_certinfo(cert, schemes))
            except Exception:
                logger.exception("解析证书失败：%r", cert)
        return out

    def _signature_schemes(self) -> list[str]:
        schemes: list[str] = []
        for scheme, checker in (
            ("v1", getattr(self._apk, "is_signed_v1", None)),
            ("v2", getattr(self._apk, "is_signed_v2", None)),
            ("v3", getattr(self._apk, "is_signed_v3", None)),
        ):
            if checker is None:
                continue
            try:
                if checker():
                    schemes.append(scheme)
            except ApkInputChangedError:
                raise
            except Exception:
                logger.exception("签名方案检测失败：%s", scheme)
        return schemes

    @staticmethod
    def _to_certinfo(cert: Any, schemes: list[str]) -> CertInfo:
        """把 asn1crypto x509.Certificate 转成 CertInfo。"""
        subject = _human(getattr(cert, "subject", None))
        issuer = _human(getattr(cert, "issuer", None))

        sha256 = ""
        digest = getattr(cert, "sha256", None)
        if isinstance(digest, (bytes, bytearray)):
            sha256 = digest.hex()
        else:
            try:
                der = cert.dump()  # asn1crypto: DER bytes
                sha256 = hashlib.sha256(der).hexdigest()
            except Exception:
                logger.exception("计算证书 SHA256 失败")

        not_before = _dt(getattr(cert, "not_valid_before", None))
        not_after = _dt(getattr(cert, "not_valid_after", None))

        is_debug = "Android Debug" in subject or "Android Debug" in issuer

        return CertInfo(
            subject=subject,
            issuer=issuer,
            sha256=sha256,
            not_before=not_before,
            not_after=not_after,
            is_debug=is_debug,
            schemes=list(schemes),
        )

    def release_heavy_state(self) -> None:
        """Release heavy androguard APK/DEX/cache state after snapshot materialization."""
        self._dex_objs = []
        self._extra_dex_objs = []
        cache = self.__dict__.pop("_read_cache", None)
        if isinstance(cache, dict):
            cache.clear()
        self._read_cache_receipts.clear()
        self._cached_bytes = 0
        for attr in (
            "_dex_records_tuple",
            "_dex_strings_tuple",
            "manifest_xml",
            "_exported_map",
            "_components",
            "_certificates",
            "application_label_record",
        ):
            self.__dict__.pop(attr, None)
        apk_obj = self._apk
        self._apk = None
        if apk_obj is not None:
            closer = getattr(apk_obj, "close", None)
            if callable(closer):
                try:
                    closer()
                except Exception:  # noqa: BLE001 - best-effort cleanup
                    logger.debug("Ignoring APK close error during release_heavy_state", exc_info=True)
            else:
                for field_name in ("xml", "axml", "arsc"):
                    mapping = getattr(apk_obj, field_name, None)
                    if isinstance(mapping, dict):
                        mapping.clear()
                if hasattr(apk_obj, "_APK__raw"):
                    try:
                        setattr(apk_obj, "_APK__raw", b"")
                    except Exception:  # noqa: BLE001
                        logger.debug("Ignoring _APK__raw reset error during release_heavy_state")






#: meta.extra_dex_visibility 里保留的失败明细上限——成批不兼容时逐条列会把 meta 撑肿，
#: 失败**总数**与错误类型分布才是判读要用的，逐条只留头几条做样例。
_MAX_EXTRA_DEX_FAILURE_SAMPLES = 10




def _resolve_name(name: str, pkg: str) -> str:
    """把 manifest 里的组件名解析为全限定名（FQN）。

    ".Foo" -> pkg+".Foo"；"Foo"（无点）-> pkg+".Foo"；已是 FQN 原样返回。
    """
    name = name.strip()
    if not name:
        return name
    if name.startswith("."):
        return pkg + name if pkg else name
    if "." not in name and pkg:
        return f"{pkg}.{name}"
    return name


def _human(name: Any) -> str:
    """从 asn1crypto Name 取人类可读字符串。"""
    if name is None:
        return ""
    human = getattr(name, "human_friendly", None)
    if human is not None:
        return str(human)
    return str(name)


def _dt(value: Any) -> str:
    """日期时间转 ISO 字符串。"""
    if value is None:
        return ""
    iso = getattr(value, "isoformat", None)
    if callable(iso):
        try:
            return str(iso())
        except Exception:
            logger.exception("日期 isoformat 失败")
    return str(value)



_DEX_SINGLE_LIMIT_BYTES = 256 * 1024 * 1024
_DEX_TOTAL_LIMIT_BYTES = 1024 * 1024 * 1024
_DEX_COUNT_LIMIT = 200










_SPLIT_COUNT_LIMIT = 32
_SPLIT_APK_BYTES = 64 * 1024**2
_SPLIT_TOTAL_BYTES = 128 * 1024**2
_SPLIT_ENTRY_LIMIT = 8192
















_SPLIT_MANIFEST_BYTES = 1024**2
_SPLIT_AXML_WORK = 2 * 1024**2












def _load_apk_inprocess(
    path: str,
    config: AnalysisConfig,
    extra_dex: list[str] | None = None,
    jadx_cache_root: str | None = None,
    jadx_baseline_index: str | None = None,
) -> ApkContext | SnapshotContext:
    """加载 APK 并构造 ApkContext。

    APK 无法解析时抛 ApkParseError（fail fast）。

    extra_dex: 额外的 .dex 文件路径列表（脱壳 dump 出来的）。其字符串并入 dex_strings()
               产出，使脱壳后的隐藏端点/SDK 也能被静态分析命中。单个 dex 失败不影响主流程。
    jadx_cache_root: jadx 持久索引 cache root（opt-in；None=不启用，jadx 增强器现行为不变）。
    """
    if _split_input(Path(path)):
        if extra_dex or jadx_cache_root or jadx_baseline_index:
            raise ApkParseError("Split static view does not support external DEX or JADX options.")
        return _load_split_bundle(Path(path), config)
    # androguard 的 import 只允许出现在 apk.py 与同目录的 _apk_*.py。
    _silence_androguard_logging()  # 用 androguard 前才禁其 loguru（避免启动期白付 loguru）
    # 加固壳常在二进制 manifest 注入非法 namespace URI（反分析投毒），会让 APK() 构造期
    # 的 lxml etree.Element 抛 ValueError 致整体 fail-fast。装幂等 shim 净化 nsmap，对齐
    # apktool 的宽容降级，让 manifest 可解（包名/组件/权限/证书等不再因此全丢）。
    _install_axml_nsmap_shim()
    # apkInspector 信 local header 且 DEFLATE 无界；任何 APK 构造前先装实际产出闸（Level 2）。
    _install_bounded_zip_extract_shim()
    # 本样本放行了哪些 hidden-api flag，要从**此刻**起算：集合是进程级的，batch 顺序跑多个
    # 样本时，不取基线就会把前一个样本的放行记录算到这一个头上。在任何 DEX 解析之前抓。
    hiddenapi_baseline = hiddenapi_flags_snapshot()
    # zip 炸弹前置拦截：在 androguard 全量解析（内部解压 DEX/manifest）前先按声明大小拒炸弹。
    # DEX 聚合预算（codex 复审 P2）：单条不超限、总量击穿内存的矩阵炸弹在 get_all_dex 前拦。
    # 两闸与 ApkContext 的 read_file 声明大小闸共用同一次中央目录读取（每档案一次 infolist）；
    # 首次打不开（罕见）→ 沿用原口径：zip 炸弹闸放行，DEX 聚合预算独立再试读一次，仍打不开才放行；
    # 声明大小表留给 ApkContext 惰性构建。
    central_infos = _read_central_directory(path, log_failure=True)
    central_sizes: dict[str, int] | None = None
    if central_infos is not None:
        _reject_if_zip_bomb(path, central_infos)
        _reject_if_dex_budget_exceeded(path, central_infos)
        central_sizes = {info.filename: info.file_size for info in central_infos}
        del central_infos  # 只留声明大小表，ZipInfo 列表不随 androguard 解析常驻
    else:
        _reject_if_dex_budget_exceeded(path)
    from androguard.core.apk import APK
    from androguard.core.dex import DEX

    sample_sha256 = ""
    main_failures: list[dict[str, str]] = []
    attempted = total_dex_bytes = 0
    enumeration_failed = False
    dex_names: list[str] = []
    budget_token = _dex_extract_total_bytes.set(0)
    try:
        try:
            apk = _build_streaming_apk(path, APK)
        except Exception as exc:  # noqa: BLE001 - 转成清晰的领域异常
            logger.exception("APK 解析失败：%s", path)
            raise ApkParseError(f"无法解析 APK：{path}（{exc}）") from exc

        # Hash directly from the pinned stream or raw bytes used by the ZIP parser.
        # Never reopen the source path to assign a digest to that view.
        acq_getter = getattr(apk, "get_acquisition_sha256", None)
        acq_sha = acq_getter() if callable(acq_getter) else ""
        pinned_getter = getattr(apk, "get_pinned_stream", None)
        pinned = cast(BinaryIO | None, pinned_getter() if callable(pinned_getter) else None)
        raw = None
        if isinstance(acq_sha, str) and acq_sha:
            sample_sha256 = acq_sha
        elif pinned is not None:
            sample_sha256, chunk_hashes, verified_size = _hash_pinned_stream_with_chunks(pinned)
            chunk_setter = getattr(apk, "set_verified_chunks", None)
            if callable(chunk_setter):
                chunk_setter(chunk_hashes, verified_size)
        else:
            raw = getattr(apk, "get_raw", lambda: None)()
            if isinstance(raw, (bytes, bytearray)):
                sample_sha256 = hashlib.sha256(raw).hexdigest()
        # Keep the legacy DEX receipt for parser adapters without raw access,
        # but do not expose an independently read digest as the sample identity.
        dex_sample_sha256 = sample_sha256
        if pinned is None and raw is None:
            try:
                dex_sample_sha256 = sha256_file(path)
            except OSError:
                logger.debug("Legacy DEX input fingerprint unavailable", exc_info=True)

        apk_validation_ok = True
        try:
            if not apk.is_valid_APK():
                # Manifest 字符串池/资源头投毒会令 Androguard 判整包 invalid，但 ZIP 与
                # classes*.dex 仍可被 JADX 正常消费。这里降级而非整体拒绝，使 DEX/JADX
                # 观察面不被一个坏 Manifest 静默压掉；最终报告通过 apk_validation_ok 明示
                # Manifest/包名/组件面不可信。真正的 ZIP/核心 DEX 炸弹仍在前后两层硬拒绝。
                logger.warning("APK 结构校验未通过，降级继续 DEX/JADX 分析：%s", path)
                apk_validation_ok = False
        except Exception:  # noqa: BLE001 - is_valid_APK 自身异常不应阻塞，但要记录并标记
            logger.exception("is_valid_APK 检测异常，继续尝试加载：%s", path)
            apk_validation_ok = False

        dex_objs: list = []
        dex_available = True
        from fxapk.core.dex_string_deobf import DeobfBudget

        apk_deobf_budget = DeobfBudget()
        try:
            names_getter = getattr(apk, "get_dex_names", None)
            if callable(names_getter):
                dex_names = list(cast(Iterable[str], names_getter()))
            # ★ 提速（实测 22.8s→8.8s，2.6x）：只建 DEX 对象（字符串池/类/方法即够静态分析），
            #   从已解析的 apk 直接取各 classes*.dex 字节构造 DEX。**不走 AnalyzeAPK**——后者会
            #   重复解析一遍 APK，还构建并丢弃最耗时的 Analysis 交叉引用图（本项目从不使用 dx）。
            for index, dex_bytes in enumerate(cast(Iterable[bytes], apk.get_all_dex())):
                attempted += 1
                total_dex_bytes += len(dex_bytes)
                member_path = dex_names[index] if index < len(dex_names) else ""
                digest = hashlib.sha256(dex_bytes).hexdigest()
                try:
                    dex = DEX(dex_bytes)
                    dex_provenance = {
                        "sample_sha256": dex_sample_sha256, "source_kind": "main",
                        "member_path": member_path, "member_sha256": digest,
                        "member_resolution": "name-lookup",
                    }
                    setattr(dex, "_fxapk_provenance", dex_provenance)
                    deobf_name = member_path or (
                        "classes.dex" if index == 0 else f"classes{index + 1}.dex"
                    )
                    deobf_recs, deobf_stats = _run_dex_string_deobf(
                        dex_bytes, deobf_name, apk_deobf_budget,
                        base_provenance=dex_provenance,
                    )
                    detached = _detach_dex_object(
                        dex, deobf_records=deobf_recs, deobf_stats=deobf_stats,
                    )
                    del dex, dex_bytes
                    dex_objs.append(detached)
                except Exception as exc:
                    main_failures.append({"path": member_path, "sha256": digest,
                                          "error_type": type(exc).__name__})
                    logger.exception("单个 DEX 解析失败，跳过：%s", path)
        except ApkInputChangedError as exc:
            raise ApkParseError(f"APK 在解析期间被修改：{path}") from exc
        except ZipEntryTooLargeError as exc:
            # DEX 是核心条目：Level 2/2.5 实际产出拒读与 Level 1 声明超限同为 fail-fast，
            # 不能落进下面的「可能加固」降级，否则可借 classes2.dex 清空已解析主 DEX。
            raise ApkParseError(
                f"拒绝加载 APK（DEX 条目 {exc.entry or '<未知条目>'} 实际解压超 {exc.limit} 字节上限，"
                f"疑 zip 炸弹）：{path}"
            ) from exc
        except Exception:
            # DEX 不可见（加固）不应使整体失败：manifest/资源/证书仍可用
            logger.exception("DEX 解析失败（可能加固），降级为无 DEX 字符串：%s", path)
            enumeration_failed = True

        # End-of-load full acquisition check: fail closed if the file mutated anywhere during load.
        verify_all = getattr(apk, "_verify_all_chunks_on_fh", None)
        if callable(verify_all):
            try:
                verify_all()
            except ApkInputChangedError as exc:
                close_apk = getattr(apk, "close", None)
                if callable(close_apk):
                    close_apk()
                raise ApkParseError(f"APK 在解析期间被修改：{path}") from exc
    finally:
        # 异常、连续样本、并发/嵌套调用都恢复调用前状态，不把实际产出账串到别的样本。
        _dex_extract_total_bytes.reset(budget_token)
    # 额外 DEX（脱壳 dump）解析；失败的单个 dex 已在 _load_extra_dex 内跳过，
    # 失败明细随 context 带出，最终落到 meta.extra_dex_visibility 与 visibility.dex。
    requested_extra = list(extra_dex or [])
    extra_dex_objs, extra_dex_failures = (
        _load_extra_dex(
            requested_extra, byte_budget=max(0, _DEX_TOTAL_LIMIT_BYTES - total_dex_bytes),
            count_budget=max(0, _DEX_COUNT_LIMIT - attempted),
            deobf_budget=apk_deobf_budget,
        ) if requested_extra else ([], [])
    )

    # DEX 解析成功但为空（典型加固/无 dex）同样视为"静态 DEX 不可用"，需在报告显式告警。
    # 注意：仅主 DEX 为空时才告警；若 extra dex（脱壳）补回了字符串，则视为可用。
    if not dex_objs and not extra_dex_objs:
        dex_available = False

    try:
        apk_path = str(Path(path).resolve())
    except Exception:
        logger.exception("解析 APK 绝对路径失败，回退原始路径：%s", path)
        apk_path = path

    return ApkContext(
        apk=apk,
        dex_objs=dex_objs,
        config=config,
        apk_path=apk_path,
        sample_sha256=sample_sha256,
        extra_dex_objs=extra_dex_objs,
        # jadx 要按路径把 dump DEX 一并反编译。传**全部请求路径**（含 androguard 解析失败的）：
        # androguard 因不认 Android 10+ hidden-api flag 拒载的 DEX，jadx 的解析器往往仍能反编译。
        extra_dex_paths=requested_extra,
        dex_available=dex_available,
        apk_validation_ok=apk_validation_ok,
        extra_dex_report=build_extra_dex_report(
            requested_extra, len(extra_dex_objs), extra_dex_failures
        ),
        main_dex_report={
            "requested": len(dex_names) if dex_names else attempted,
            "loaded": len(dex_objs), "failed": len(main_failures),
            "enumeration_failed": enumeration_failed,
            "duplicate_names": len(dex_names) != len(set(dex_names)),
            "complete": not main_failures and not enumeration_failed
            and len(dex_names) == len(set(dex_names)),
            "failure_samples": main_failures[:_MAX_EXTRA_DEX_FAILURE_SAMPLES],
        },
        hiddenapi_flags_baseline=hiddenapi_baseline,
        jadx_cache_root=jadx_cache_root,
        jadx_baseline_index=jadx_baseline_index,
        central_directory_sizes=central_sizes,
    )


def _load_with_limits(
    path: str,
    config: AnalysisConfig,
    extra_dex: list[str] | None = None,
    jadx_cache_root: str | None = None,
    jadx_baseline_index: str | None = None,
    *,
    sample_mode: str = "apk",
) -> ApkContext | SnapshotContext:
    """Load an APK or auto-detected sample under the configured parser policy."""
    from fxapk.core.parser_limits import ParserConfigurationError, ParserLimits

    try:
        limits = ParserLimits.from_environment()
    except ParserConfigurationError as exc:
        receipt = _parser_not_enforced_receipt(
            status="failed",
            reason="parser_configuration_invalid",
        )
        raise ApkParseError(
            "Parser limit configuration is incomplete or invalid.",
            parser_receipt=receipt,
        ) from exc
    if limits is None:
        if sample_mode == "auto":
            from fxapk.core.sample_loader import load_sample_inprocess

            ctx = load_sample_inprocess(
                path,
                config,
                extra_dex=extra_dex,
                jadx_cache_root=jadx_cache_root,
                jadx_baseline_index=jadx_baseline_index,
            )
        else:
            ctx = _load_apk_inprocess(
                path,
                config,
                extra_dex=extra_dex,
                jadx_cache_root=jadx_cache_root,
                jadx_baseline_index=jadx_baseline_index,
            )
        ctx.parser_execution = _parser_not_enforced_receipt(
            status="not_enforced",
            reason="parser_limits_unconfigured",
        )
        return ctx
    if Path(path).suffix.lower() in {".xapk", ".apks"} and not Path(path).is_dir():
        from fxapk.core.evidence_archive import ArchiveError, _regular

        try:
            if _regular(Path(path)).st_size > _SPLIT_TOTAL_BYTES:
                raise ApkParseError("Split archive input budget exceeded.")
        except (ArchiveError, OSError) as exc:
            raise ApkParseError("Split archive must be a regular file.") from exc
    if sample_mode == "auto":
        from fxapk.core.sample_loader import has_test_loader_overrides

        if has_test_loader_overrides():
            raise ApkParseError(
                "In-process test loader overrides are not supported when parser limits are configured."
            )
    from fxapk.core.parser_worker import ParserBridgeError, run_parser_load

    try:
        if sample_mode == "apk":
            return run_parser_load(
                path,
                config,
                extra_dex,
                jadx_cache_root,
                jadx_baseline_index,
                limits,
            )
        return run_parser_load(
            path,
            config,
            extra_dex,
            jadx_cache_root,
            jadx_baseline_index,
            limits,
            sample_mode=sample_mode,
        )
    except ParserBridgeError as exc:
        if exc.receipt.get("reason") == "sample_backend_unavailable":
            from fxapk.core.sample_loader import KNOWN_SAMPLE_KINDS, SampleBackendUnavailableError

            kind = str(exc).strip()
            if kind in KNOWN_SAMPLE_KINDS:
                raise SampleBackendUnavailableError(
                    kind,
                    f"当前版本尚未启用 {kind} 解析后端。",
                    parser_receipt=exc.receipt,
                ) from exc
        raise ApkParseError(
            str(exc),
            parser_receipt=exc.receipt,
        ) from exc
    except Exception as exc:  # noqa: BLE001 — configured parsing must never fall back in-process
        from fxapk.core.parser_worker import _receipt

        receipt = _receipt(
            limits,
            status="failed",
            reason="parser_worker_failed",
        )
        raise ApkParseError(
            "Parser worker failed before returning a snapshot.",
            parser_receipt=receipt,
        ) from exc


def load_apk(
    path: str,
    config: AnalysisConfig,
    extra_dex: list[str] | None = None,
    jadx_cache_root: str | None = None,
    jadx_baseline_index: str | None = None,
) -> ApkContext | SnapshotContext:
    """Load a regular APK or a bounded static split view under the parser policy."""
    return _load_with_limits(
        path,
        config,
        extra_dex=extra_dex,
        jadx_cache_root=jadx_cache_root,
        jadx_baseline_index=jadx_baseline_index,
        sample_mode="apk",
    )


def load_sample(
    path: str,
    config: AnalysisConfig,
    extra_dex: list[str] | None = None,
    jadx_cache_root: str | None = None,
    jadx_baseline_index: str | None = None,
) -> ApkContext | SnapshotContext:
    """Load an Android APK, iOS (.ipa/.mobileconfig/Mach-O), or Windows (.exe/.dll/.msi/.zip/dir) sample."""
    return _load_with_limits(
        path,
        config,
        extra_dex=extra_dex,
        jadx_cache_root=jadx_cache_root,
        jadx_baseline_index=jadx_baseline_index,
        sample_mode="auto",
    )
