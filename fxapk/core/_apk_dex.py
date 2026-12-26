"""DEX 加载、字符串反混淆合并、hiddenapi 标志放行与 DEX / 压缩炸弹预算（自 ``fxapk.core.apk`` 拆出）。"""

from __future__ import annotations

import importlib
import array
import hashlib
import logging
import re
import zipfile
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any
from fxapk.core.redact import safe_exception_diagnostic, safe_exception_text
from fxapk.core.dex_records import DecodeLimits
from fxapk.core.observations import DexStringRecord

if TYPE_CHECKING:
    import fxapk.core.apk as _facade_module

logger = logging.getLogger("fxapk.core.apk")


if TYPE_CHECKING:

    def _facade():
        """门面 ``fxapk.core.apk``：运行期取属性，对门面打的桩照样生效。"""
        return _facade_module

else:

    def _facade():
        """门面 ``fxapk.core.apk``：运行期取属性，对门面打的桩照样生效。"""
        return importlib.import_module("fxapk.core.apk")


def _relax_hiddenapi_flags() -> None:
    """让 androguard 容忍它不认识的 hidden-api flag 取值，而不是整个 DEX 拒载。

    ★这是 androguard 的建模错误，不是 DEX 坏了。AOSP 的 hiddenapi flag 里，低三位是访问限制
      档（0-6），**高位是可叠加的位掩码**（core-platform-api、test-api，新版本还在加）。
      androguard 4.1.4 把高位建成了互斥 IntEnum（只有 0/1/2），于是 3/4/6 这些完全合法的
      组合一律 ``ValueError``，整个 DEX 随之拒载。

    ★实测代价：四次脱壳各抓到 33 个 DEX，只有 10 个载入，23 个卡在这里——静态可见性凭空
      少了约七成，而报告里只是一行 warning。放行是安全的：本工具从不读这些 flag（要的是
      字符串/类/方法），且 DEX 各 map 段按各自偏移独立解析，一个 hiddenapi 段不合预期不会
      污染其余段。

    容错生效过就记下来（``hiddenapi_flags_relaxed``），别让"载进来了"看着像"本来就没问题"。
    幂等；androguard 结构变了（拿不到那两个枚举）则跳过并记 debug，绝不抛。
    """
    if _facade()._HIDDENAPI_FLAGS_RELAXED:
        return
    try:
        from androguard.core.dex import HiddenApiClassDataItem

        for enum_name in ("RestrictionApiFlag", "DomapiApiFlag"):
            enum_cls = getattr(HiddenApiClassDataItem, enum_name)

            def _missing_(cls, value, _label: str = enum_name):  # noqa: ANN001
                # 放宽的是"库还不认识的合法档位"，不是"什么都收"：非整数/负数仍走原来的
                # ValueError——把解析错误也放行，等于把坏数据伪装成正常数据。
                # （bool 不必单列：True/False 恒等于已有成员 1/0，压根到不了这里。）
                if not isinstance(value, int) or value < 0:
                    return None
                _facade()._HIDDENAPI_UNKNOWN_FLAG_EVENTS.append(f"{_label}={value}")
                # 造伪成员保留原值：调用方拿到的仍是个 int，语义"未知档位"如实体现在名字里。
                pseudo = int.__new__(cls, value)
                pseudo._name_ = f"UNKNOWN_{value}"
                pseudo._value_ = value
                return pseudo

            enum_cls._missing_ = classmethod(_missing_)
        _facade()._HIDDENAPI_FLAGS_RELAXED = True
    except Exception:  # noqa: BLE001 - 兼容垫失败不得影响主流程（大不了回到成批拒载）
        logger.debug("放宽 androguard hidden-api flag 校验失败（忽略）", exc_info=True)


def hiddenapi_flags_snapshot() -> int:
    """返回放行事件游标，用作“本样本从哪里开始”的基线。"""
    return len(_facade()._HIDDENAPI_UNKNOWN_FLAG_EVENTS)


def hiddenapi_relax_report(since: int | None = None) -> dict[str, object]:
    """有没有用到 hidden-api flag 容错、放行了哪些取值。供 meta 如实登记。

    ★``since``（本样本加载前的事件游标）必须传：batch 是单进程顺序跑多个样本，不切片就会把
      前一个样本的放行写进后一个报告。不能用 set 快照做差——后一个样本若碰到**相同取值**，
      集合差会误判为零；事件游标既隔离样本，也保留重复取值在后续样本中的真实出现。

    ``applied`` 仍是进程级事实（垫子装没装），不按样本收窄：垫子本身幂等、一次性，不该回退
    （回退等于让后面的样本重新成批拒载）。判读"这份报告要不要提容错"看的是 ``unknown_flags``
    非空——那才是本样本自己的账。
    """
    start = since if isinstance(since, int) and since >= 0 else 0
    waved = set(_facade()._HIDDENAPI_UNKNOWN_FLAG_EVENTS[start:])
    return {
        "applied": _facade()._HIDDENAPI_FLAGS_RELAXED,
        "unknown_flags": sorted(waved),
    }


class _DetachedStringItem:
    """Lightweight StringDataItem view holding only raw MUTF-8 bytes + DEX offset."""

    __slots__ = ("data", "offset")

    def __init__(self, data: bytes, offset: int) -> None:
        self.data = data
        self.offset = offset

    def get(self) -> str:
        from androguard.core import mutf8

        try:
            return mutf8.decode(self.data)
        except UnicodeDecodeError:
            logger.debug("Impossible to decode MUTF-8 DEX string at offset=%d", self.offset)
            return f"ANDROGUARD[INVALID_STRING] {self.data!r}"


class _DetachedStringSeq(list):
    """Compact list subclass preserving true available_records without pinning DEX objects."""

    __slots__ = ("_raw_items", "_offsets", "_total_len")

    def __init__(self, raw_items: list[bytes], offsets: array.array, total_len: int) -> None:
        super().__init__()
        self._raw_items = raw_items
        self._offsets = offsets
        self._total_len = total_len

    def __len__(self) -> int:
        return self._total_len

    def __bool__(self) -> bool:
        return self._total_len > 0

    def __iter__(self) -> Iterator[_DetachedStringItem]:
        for data, offset in zip(self._raw_items, self._offsets):
            yield _DetachedStringItem(data, int(offset))


class _DetachedDexSource:
    """Minimal DEX string source detached from heavy androguard DEX/ClassManager state."""

    __slots__ = ("strings", "_fxapk_provenance", "_fxapk_deobf_records", "_fxapk_deobf_stats")

    def __init__(
        self,
        strings: _DetachedStringSeq,
        provenance: dict[str, Any] | None,
        *,
        deobf_records: tuple[DexStringRecord, ...] = (),
        deobf_stats: dict[str, Any] | None = None,
    ) -> None:
        self.strings = strings
        if provenance is not None:
            self._fxapk_provenance = provenance
        self._fxapk_deobf_records = deobf_records
        self._fxapk_deobf_stats = deobf_stats

    def get_strings(self) -> list[str]:
        return [item.get() for item in self.strings]


def _run_dex_string_deobf(
    raw_bytes: bytes,
    dex_name: str,
    budget: Any,
    *,
    base_provenance: Mapping[str, Any] | None = None,
) -> tuple[tuple[DexStringRecord, ...], dict[str, Any]]:
    """Best-effort bounded pure-stdlib static DEX string deobfuscation before raw bytes free."""
    try:
        from fxapk.core.dex_string_deobf import deobfuscate_dex_bytes

        return deobfuscate_dex_bytes(
            raw_bytes, dex_name=dex_name, budget=budget, base_provenance=base_provenance,
        )
    except Exception:  # noqa: BLE001 - static deobf must never fail DEX loading
        logger.warning("[apk] DEX 静态字符串反混淆异常中止，已记覆盖缺口：%s", dex_name, exc_info=True)
        return (), {
            "recovered_count": 0, "elapsed_ms": 0.0, "budget_exhausted": True,
            "coverage_gaps": {"dex": {"internal_error": 1}}, "largest_skipped_code_units": 0,
        }


def _attach_deobf(
    dex: Any,
    deobf_records: tuple[DexStringRecord, ...],
    deobf_stats: dict[str, Any] | None,
) -> Any:
    """Attach recovered static deobf records/stats onto a DEX source object."""
    if deobf_records:
        setattr(dex, "_fxapk_deobf_records", deobf_records)
    if deobf_stats is not None:
        setattr(dex, "_fxapk_deobf_stats", deobf_stats)
    return dex


def _merge_deobf_records(
    records: tuple[DexStringRecord, ...],
    decode_report: dict[str, Any],
    deobf_records: list[DexStringRecord],
    limits: DecodeLimits,
    *,
    stats: Mapping[str, Any],
) -> tuple[tuple[DexStringRecord, ...], dict[str, Any]]:
    """Merge statically deobfuscated DEX records with priority under DecodeLimits.

    ``stats`` is the APK-level :func:`merge_deobf_stats` aggregate; its coverage gaps, per-outcome
    method counts (``deobf_methods_*``) and largest skipped method are copied into the decode report
    next to the recovered count.
    """
    from fxapk.core.dex_string_deobf import METHOD_COUNT_KEYS

    budget_exhausted = bool(stats.get("budget_exhausted"))
    gaps = {scope: dict(reasons) for scope, reasons in dict(stats.get("coverage_gaps") or {}).items()}
    visited = int(decode_report.get("visited", len(records)))
    reserved = int(decode_report.get("reserved_chars", 0))
    kept: list[DexStringRecord] = []
    deobf_chars = 0
    for rec in deobf_records:
        val_len = len(rec.value)
        if (
            len(kept) >= limits.records
            or val_len > limits.record_chars
            or deobf_chars + val_len > limits.total_chars
        ):
            budget_exhausted = True
            gaps.setdefault("records", {})["decode_limit"] = len(deobf_records) - len(kept)
            break
        kept.append(rec)
        deobf_chars += val_len
    if kept:
        retained = list(records)
        trimmed = False
        max_raw = max(0, limits.records - len(kept))
        if len(retained) > max_raw:
            retained = retained[:max_raw]
            trimmed = True
        if trimmed or reserved + deobf_chars > limits.total_chars:
            raw_chars = sum(len(r.value) for r in retained)
            while retained and raw_chars + deobf_chars > limits.total_chars:
                raw_chars -= len(retained.pop().value)
                trimmed = True
            reserved = raw_chars + deobf_chars
        else:
            reserved += deobf_chars
        merged = tuple(retained) + tuple(kept)
        if trimmed:
            decode_report["status"] = "partial"
        visited = min(limits.records, max(len(merged), visited + len(kept)))
    else:
        merged = records
    decode_report["decoded"] = len(merged)
    decode_report["visited"] = visited
    decode_report["reserved_chars"] = reserved
    decode_report["deobf_recovered_count"] = len(kept)
    decode_report["deobf_elapsed_ms"] = round(float(stats.get("elapsed_ms", 0.0) or 0.0), 2)
    decode_report["deobf_budget_exhausted"] = budget_exhausted
    for key in METHOD_COUNT_KEYS:
        decode_report[f"deobf_{key}"] = int(stats.get(key, 0) or 0)
    decode_report["deobf_coverage_gaps"] = gaps
    decode_report["deobf_largest_skipped_code_units"] = int(stats.get("largest_skipped_code_units", 0) or 0)
    return merged, decode_report


def _detach_dex_object(
    dex: Any,
    *,
    deobf_records: tuple[DexStringRecord, ...] = (),
    deobf_stats: dict[str, Any] | None = None,
) -> Any:
    """Detach string data from a real androguard DEX so the heavy DEX object frees immediately."""
    if getattr(type(dex), "__module__", "") != "androguard.core.dex":
        return _attach_deobf(dex, deobf_records, deobf_stats)
    items = getattr(dex, "strings", None)
    if not isinstance(items, (list, tuple)):
        return _attach_deobf(dex, deobf_records, deobf_stats)
    max_records = DecodeLimits().records
    total_len = len(items)
    raw_items: list[bytes] = []
    offsets = array.array("Q")
    for idx, item in enumerate(items):
        if idx >= max_records:
            break
        raw = getattr(item, "data", None)
        off = getattr(item, "offset", None)
        if not isinstance(raw, bytes) or type(off) is not int or off < 0:
            return _attach_deobf(dex, deobf_records, deobf_stats)
        raw_items.append(raw)
        offsets.append(off)
    provenance = getattr(dex, "_fxapk_provenance", None)
    return _DetachedDexSource(
        _DetachedStringSeq(raw_items, offsets, total_len),
        dict(provenance) if isinstance(provenance, dict) else None,
        deobf_records=deobf_records,
        deobf_stats=deobf_stats,
    )


def _iter_dex_strings(dex: Any) -> Iterator[str]:
    """惰性产出单个 DEX 的字符串池，bytes 解码为 str。单个 DEX 失败记录后跳过。

    坏 DEX 只跳过自身：get_strings() 抛错、返回 None、或返回非可迭代/迭代中途抛错，
    都记日志后中断本 DEX，不让异常冒泡中断整个 dex_strings 生成器（否则后续含 extra
    脱壳 DEX 全产不出，与"单 DEX 失败跳过"的契约不符）。
    """
    try:
        strings = dex.get_strings()
    except Exception:
        logger.exception("get_strings 失败：dex=%r", dex)
        return
    if strings is None:
        logger.warning("get_strings 返回 None，跳过该 DEX：dex=%r", dex)
        return
    try:
        for s in strings:
            if isinstance(s, bytes):
                yield s.decode("utf-8", errors="replace")
            else:
                yield str(s)
    except Exception:
        logger.exception("遍历 DEX 字符串失败，跳过该 DEX：dex=%r", dex)
        return


def _load_extra_dex(
    extra_dex: list[str], *, byte_budget: int | None = None,
    count_budget: int | None = None,
    deobf_budget: Any = None,
) -> tuple[list, list[dict[str, str]]]:
    """把 extra_dex 路径列表（脱壳 dump 的 .dex 文件）解析为 androguard DEX 实例列表。

    返回 ``(DEX 实例列表, 失败明细列表)``。失败明细每项含 ``path`` / ``sha256`` /
    ``error_type`` / ``error``。

    ★为什么要把失败带出去：脱壳产物成批不兼容是常态——实测两个样本各 dump 33 个 DEX，
    androguard 因不认 Android 10+ 的 hidden-api flag 抛 ValueError，各只解析成功 10 个。
    只记 warning 的话，报告里看到的是"33 个并入 + 分析器 0 error"，读的人会以为
    33 个都分析过了。失败数必须走到 meta 与 visibility，否则"没看见"会被当成"没有"。

    - 单个文件读取/解析失败 → try/except + logging 跳过，不影响主流程（不裸 pass、不吞错）。
    - androguard 的 import 只允许出现在 ``fxapk/core/apk.py`` 与同目录的 ``_apk_*.py``。
    """
    _facade()._silence_androguard_logging()  # 用 androguard 前才禁其 loguru（避免启动期白付 loguru）
    _relax_hiddenapi_flags()  # 别让 androguard 不认识的 hidden-api flag 把整个 DEX 拒在门外
    from androguard.core.dex import DEX
    from fxapk.core.dex_string_deobf import DeobfBudget

    out: list = []
    failures: list[dict[str, str]] = []
    remaining = _facade()._DEX_TOTAL_LIMIT_BYTES if byte_budget is None else byte_budget
    count_budget = _facade()._DEX_COUNT_LIMIT if count_budget is None else count_budget
    active_deobf_budget = deobf_budget if deobf_budget is not None else DeobfBudget()
    for index, path in enumerate(extra_dex):
        digest = ""
        try:
            if index >= count_budget or remaining <= 0:
                raise _facade().ZipEntryTooLargeError(str(path), max(0, remaining))
            limit = min(_facade()._DEX_SINGLE_LIMIT_BYTES, remaining)
            with Path(path).open("rb") as stream:
                buff = stream.read(limit + 1)
            if len(buff) > limit:
                raise _facade().ZipEntryTooLargeError(str(path), limit)
            remaining -= len(buff)
            digest = hashlib.sha256(buff).hexdigest()
            dex = DEX(buff)
            dex_provenance = {
                "source_kind": "extra", "member_path": str(path),
                "member_sha256": digest, "member_resolution": "external-file",
            }
            setattr(dex, "_fxapk_provenance", dex_provenance)
            deobf_recs, deobf_stats = _run_dex_string_deobf(
                buff, Path(path).name or str(path), active_deobf_budget,
                base_provenance=dex_provenance,
            )
            detached = _detach_dex_object(
                dex, deobf_records=deobf_recs, deobf_stats=deobf_stats,
            )
            del dex, buff
            out.append(detached)
        except Exception as exc:  # noqa: BLE001 - 坏/不兼容 DEX 跳过即可，不炸主流程
            # 收敛成一行 warning + 异常摘要（不打整坨 traceback）：frida-dexdump dump 的
            # Android 10+ DEX 常因 androguard 不认 hidden-api flag 抛 ValueError
            # （HiddenApiClassDataItem.*ApiFlag），是已知库限制、会成批出现，整坨 traceback
            # 纯噪音。仍如实记录（不 swallow），只是不再刷屏。
            logger.warning(
                "解析额外 DEX 失败，跳过：%s（%s）", path, safe_exception_diagnostic(exc)
            )
            failures.append({
                "path": str(path),
                "sha256": digest,
                "error_type": type(exc).__name__,
                "error": safe_exception_text(exc),
            })
    return out, failures


def build_extra_dex_report(
    requested: list[str], loaded: int, failures: list[dict[str, str]]
) -> dict[str, object]:
    """把额外 DEX 的加载结果整理成可写进 ``meta.extra_dex_visibility`` 的结构。

    ``complete`` 表示请求的 DEX 全部解析成功——只有它为真时，"额外 DEX 已并入分析"
    才是一句完整的话。
    """
    by_error: dict[str, int] = {}
    for item in failures:
        key = item.get("error_type") or "Unknown"
        by_error[key] = by_error.get(key, 0) + 1
    return {
        "requested": len(requested),
        "loaded": loaded,
        "failed": len(failures),
        "complete": bool(requested) and not failures,
        "failures_by_error": by_error,
        "failure_samples": failures[:_facade()._MAX_EXTRA_DEX_FAILURE_SAMPLES],
    }


#: androguard 的 ``APK(path)`` 构造期 / ``get_all_dex()`` 会**急切解压**的条目。只有这些条目声明
#: 超上限才真能把我们炸出 OOM；其余条目由 read_file 的逐条闸拦住即可。
#: ★DEX 一支必须与 androguard ``get_dex_names`` 同口径（``.` 不转义、``$`` 容许尾换行），
#:   否则 ``classes2_dex`` / ``classes3.dex\n`` 这类 look-alike 名会绕过全部预算闸。
_EAGERLY_DECOMPRESSED_RE = re.compile(
    r"^(AndroidManifest\.xml|resources\.arsc|classes(\d*).dex)$"
)


# DEX 聚合预算（Level 1.5）：单个核心条目没超 zip-bomb 上限、但大量 classesN.dex 的
# **总解压量**仍可击穿内存。口径须与 analyzers/jadx.py 的物化预算常量同步
# （_MAX_MATERIALIZE_DEX_BYTES / _MAX_MATERIALIZE_TOTAL_BYTES / _MAX_MATERIALIZE_DEX_COUNT），
# 改任何一处必须同步另一处（doctor 模式的「须与权威同步」注释）。
#: 与 androguard ``APK.get_dex_names`` 完全同口径：``re.compile(r"^classes(\d*).dex$").match``
#: ——``.`` 不转义匹配任意字符、``$`` 容许末尾换行（故不能用 fullmatch + ``\.`` 严格式）。
_ANDROGUARD_DEX_NAME_RE = re.compile(r"^classes(\d*).dex$")


def _is_dex_entry_name(name: str) -> bool:
    """androguard 会当作 DEX 加载的条目名（含 look-alike 与尾换行形态）。"""
    return _ANDROGUARD_DEX_NAME_RE.match(name) is not None


def _read_central_directory(path: str, *, log_failure: bool) -> list[zipfile.ZipInfo] | None:
    """只读打开一次 zip 取中央目录条目（不解压）；打不开/非 zip → None。"""
    try:
        with zipfile.ZipFile(path) as zf:
            return zf.infolist()
    except Exception:  # noqa: BLE001 - 打不开/非 zip：交 androguard 走既有错误路径，不在此提前判死
        if log_failure:
            logger.debug("[apk] zip 炸弹前置扫描失败（忽略，交 androguard）：%s", path, exc_info=True)
        return None


def _reject_if_dex_budget_exceeded(
    path: str, infos: list[zipfile.ZipInfo] | None = None
) -> None:
    """按声明大小预检 DEX 聚合预算，防单条不超限、总量击穿内存的矩阵炸弹。

    androguard ``get_all_dex()`` 一次性解压全部 classes*.dex，循环前内存已付出；
    预算必须在它之前按中央目录声明拦（与 _reject_if_zip_bomb 同一 Level 1 思路）。
    无效 Manifest 降级路径同样走到 get_all_dex，此闸两路共保。
    ``infos``：调用方已读的中央目录（load 路径与 _reject_if_zip_bomb 共用）；缺省自行读取。
    """
    if infos is None:
        infos = _facade()._read_central_directory(path, log_failure=False)
        if infos is None:  # 打不开/非 zip：交既有错误路径，不在此提前判死
            return
    total = 0
    count = 0
    for info in infos:
        if not _is_dex_entry_name(info.filename):
            continue
        if info.file_size > _facade()._DEX_SINGLE_LIMIT_BYTES:
            raise _facade().ApkParseError(
                f"拒绝加载 APK（DEX 条目 {info.filename} 声明解压 {info.file_size} 字节 > "
                f"{_facade()._DEX_SINGLE_LIMIT_BYTES} 上限）：{path}"
            )
        total += info.file_size
        count += 1
    if count > _facade()._DEX_COUNT_LIMIT or total > _facade()._DEX_TOTAL_LIMIT_BYTES:
        raise _facade().ApkParseError(
            f"拒绝加载 APK（{count} 个 DEX 条目共声明解压 {total} 字节，超出 "
            f"{_facade()._DEX_COUNT_LIMIT} 个 / {_facade()._DEX_TOTAL_LIMIT_BYTES} 字节聚合预算）：{path}"
        )


def _reject_if_zip_bomb(path: str, infos: list[zipfile.ZipInfo] | None = None) -> None:
    """交给 androguard 全量解析前的 zip 炸弹前置拦截（Level 1：信中央目录声明大小）。

    Level 2（按实际解压产出封顶）见 :func:`_install_bounded_zip_extract_shim`，两者互补。

    androguard 的 ``APK(path)`` 在构造期解压 manifest / resources.arsc，``get_all_dex()`` 解压各 dex
    ——这些绕过 read_file 的逐条 file_size 闸，声明超上限时能炸出 OOM，故对**这些条目**仍 fail-fast。

    ★但只对它们（实测修正）：原实现对**任意**条目超限就拒绝整个 APK，反被当成「拒绝分析」式反制——
    真实语料里 多个样本各塞了一对 ``res/1.xml`` + ``assets/1.xml``，声明 1000MB、压缩仅 5.5MB（180 倍），
    参数三样本完全一致，显然是同一工具注入的诱饵炸弹。它们不是 androguard 急切解压的对象，却让整个
    样本被判死、什么都分析不到——攻击者用我们的防护达成了完全的分析拒绝。现改为：非急切解压的超限
    条目只 **warning + 跳过**（read_file 的逐条闸本就拒读它们），分析照常进行。

    打不开/非 zip → 不在此判死，交由 androguard 报既有领域错误。
    ``infos``：调用方已读的中央目录（load 路径共用一次 infolist）；缺省自行读取。
    """
    if infos is None:
        infos = _facade()._read_central_directory(path, log_failure=True)
        if infos is None:
            return

    deferred: list[str] = []
    for info in infos:
        if info.file_size <= _facade()._MAX_DECOMPRESSED_FILE_BYTES:
            continue
        if _EAGERLY_DECOMPRESSED_RE.match(info.filename):
            raise _facade().ApkParseError(
                f"拒绝加载 APK（核心条目 {info.filename} 声明解压 {info.file_size} 字节 > "
                f"{_facade()._MAX_DECOMPRESSED_FILE_BYTES} 上限，疑 zip 炸弹）：{path}"
            )
        deferred.append(f"{info.filename}({info.file_size}B)")
    if deferred:
        logger.warning(
            "[apk] %d 个非核心条目声明解压超 %d 上限，已跳过该条目、继续分析（疑「拒绝分析」式诱饵炸弹）：%s",
            len(deferred), _facade()._MAX_DECOMPRESSED_FILE_BYTES, "、".join(deferred[:5]),
        )
